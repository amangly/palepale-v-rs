//! Post-`ExitBootServices` Hyper-V VMEXIT hook installation and `BootInfo`
//! handoff for `uefi-boot`.
//!
//! Reference sources:
//! - `reference-hyper-reV/uefi-boot/src/hyperv/hyperv.hpp` (8 lines)
//! - `reference-hyper-reV/uefi-boot/src/hyperv/hyperv.cpp` (118 lines)
//! - `docs/PORTING.md` §3.6, §5 #1, #41, #42, #73
//! - `docs/LIFETIMES.tsv` row 64 (`uefi_boot::hyperv::*`)
//!
//! # Post-`ExitBootServices` & Borrow Discipline
//!
//! This module runs after `ExitBootServices` under Hyper-V's `CR3` (with the
//! temporary identity map in PML4 slot `0` and the persistent HVA identity map
//! in PML4 slot `255`). It performs **zero** Boot Services calls, **zero**
//! `ConOut` logging, and **zero** heap allocations.
//!
//! All read-only `&[u8]` signature scans over the discovered [`CodeRange`] are
//! strictly scoped and dropped before any raw-pointer mutation (`Hook::create`
//! on the 16-byte `0xCC` code cave and `util::scan::patch_rel` on the VMEXIT
//! `call rel32` site). Every code write routes through `CR0.WP`-guarded
//! [`crate::arch::write_protected`] via [`Hook::create`] and
//! [`crate::util::scan::patch_rel`].

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::hyperv is x86_64-only");

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::slice;

use shared::boot_info::{BootInfo, PhysRange};

use crate::efi::boot;
use crate::efi::status::EfiStatus;
use crate::hook::{Hook, STUB_SIZE};
use crate::mem::heap;
use crate::mem::range::{self, CodeRange};
use crate::sig::{self, Rel};
use crate::util::scan;

/// Single-core / externally synchronized interior-mutable static wrapper
/// (`docs/PORTING.md` §1).
///
/// Replaces Rust 2024's forbidden `&mut static mut` references without using
/// unstable `core::cell::SyncUnsafeCell`. Access exclusively via `.get()`.
#[repr(transparent)]
struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: `uefi-boot` executes single-core on the BSP post-`ExitBootServices`,
// and host/Miri unit tests serialize access via `test_sync::HypervTestGuard`.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Detected hypervisor architecture flag (`is_amd` in `hyperv.cpp:12`).
static IS_AMD: SyncCell<bool> = SyncCell::new(false);

/// Near-trampoline inline hook placed inside Hyper-V's 16-byte `0xCC` code
/// cave (`code_cave_hk` in `hyperv.cpp:13`).
static CODE_CAVE_HK: SyncCell<Hook> = SyncCell::new(Hook::empty());

/// Last diagnostic snapshot recorded by [`place_hooks_with`], flushed to the
/// `JonasInfo` UEFI runtime variable once `orig_cr3` is restored.
static LAST_INFO: SyncCell<Option<crate::efi::JonasInfo>> = SyncCell::new(None);

/// Records the diagnostic snapshot for the active [`place_hooks_with`] exit.
///
/// # Safety
/// Must execute in single-core BSP context (or serialized host tests) with no
/// concurrent readers or writers of [`LAST_INFO`].
#[inline]
unsafe fn record_branch_info(
    branch_id: u8,
    entry_point: u64,
    code_base: u64,
    code_size: u64,
    handler_off: u64,
) {
    // SAFETY: Caller guarantees single-core BSP (or serialized test) exclusive
    // access to `LAST_INFO`.
    unsafe {
        ptr::write(
            LAST_INFO.get(),
            Some(crate::efi::JonasInfo::new(
                branch_id,
                entry_point,
                code_base,
                code_size,
                handler_off,
            )),
        );
    }
}

/// Returns the last [`crate::efi::JonasInfo`] recorded by [`place_hooks_with`].
///
/// # Safety
/// Must execute in single-core BSP context (or serialized host tests) with no
/// concurrent writers to [`LAST_INFO`].
#[cfg(any(feature = "debug-markers", test))]
#[must_use]
#[inline]
pub(crate) unsafe fn last_info() -> Option<crate::efi::JonasInfo> {
    // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
    unsafe { ptr::read(LAST_INFO.get()) }
}

/// Pure boot-environment snapshot fed into [`BootInfo`] during
/// [`place_hooks_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BootEnv {
    pub boot_img_base: usize,
    pub boot_img_size: usize,
    pub heap_base: usize,
    pub heap_size: usize,
    pub usable_heap_base: usize,
    pub cpu_count: usize,
    pub ram_map_phys: usize,
    pub ram_map_count: usize,
    pub hypercall_key: u64,
}

/// Returns the relative-displacement descriptor for the detected VMEXIT call
/// site (`AMD_VMEXIT_HANDLER` vs `INTEL_VMEXIT_HANDLER`).
#[must_use]
#[inline]
const fn vmexit_rel(amd: bool) -> Rel {
    if amd {
        match sig::AMD_VMEXIT_HANDLER.rel {
            Some(rel) => rel,
            None => panic!("AMD_VMEXIT_HANDLER must carry Rel metadata"),
        }
    } else {
        match sig::INTEL_VMEXIT_HANDLER.rel {
            Some(rel) => rel,
            None => panic!("INTEL_VMEXIT_HANDLER must carry Rel metadata"),
        }
    }
}

/// Validates `[rng.begin, rng.end)` and returns its non-zero byte length
/// bounded by `isize::MAX` for safe `slice::from_raw_parts` construction.
#[must_use]
#[inline]
fn range_byte_len(rng: CodeRange) -> Option<usize> {
    if rng.begin.is_null() || rng.end.is_null() {
        return None;
    }
    let begin = rng.begin.addr();
    let end = rng.end.addr();
    let len = end.checked_sub(begin)?;
    if len == 0 || len > isize::MAX as usize {
        return None;
    }
    Some(len)
}

/// Scans `bytes` for `sig::AMD_VMEXIT_HANDLER` first, recording `IS_AMD`, and
/// falls back to `sig::INTEL_VMEXIT_HANDLER` when AMD does not match
/// (`find_vmexit_handler_and_arch` in `hyperv.cpp:15-24`).
///
/// # Safety
/// Must execute in single-core BSP context (or serialized host tests) with no
/// concurrent readers or writers of [`IS_AMD`].
#[must_use]
unsafe fn find_vmexit_handler_and_arch(bytes: &[u8]) -> Option<usize> {
    let amd_off = sig::AMD_VMEXIT_HANDLER.find_range(bytes);
    let amd = amd_off.is_some();

    // SAFETY: Caller guarantees single-core BSP (or serialized test) exclusive
    // access to `IS_AMD`.
    unsafe {
        ptr::write(IS_AMD.get(), amd);
    }

    if amd {
        amd_off
    } else {
        sig::INTEL_VMEXIT_HANDLER.find_range(bytes)
    }
}

/// Minimum readable byte span required from the discovered AMD VMCB gadget
/// start: `hyperv-attachment`'s `arch::amd::init` copies bytes `0..23` and
/// inspects byte `25` (`gadget[25] == 0x08`, `arch/amd.cpp:20`), requiring at
/// least 26 in-bounds bytes inside Hyper-V's executable range.
const AMD_VMCB_GADGET_MIN_LEN: usize = 26;

/// Finds the AMD VMCB retrieval gadget offset inside `bytes` when `amd` is
/// `true` (`find_amd_vmcb_gadget` in `hyperv.cpp:33-39`), verifying that at
/// least [`AMD_VMCB_GADGET_MIN_LEN`] (26) bytes remain in `bytes` so
/// `hyperv-attachment`'s `gadget[25]` read (`arch/amd.cpp:20`) stays in bounds.
#[must_use]
#[inline]
fn find_amd_vmcb_gadget_off(bytes: &[u8], amd: bool) -> Option<usize> {
    if !amd {
        return None;
    }
    let off = sig::AMD_VMCB_GADGET.find_range(bytes)?;
    if off
        .checked_add(AMD_VMCB_GADGET_MIN_LEN)
        .is_none_or(|end| end > bytes.len())
    {
        return None;
    }
    Some(off)
}

/// Scans `bytes` for `sig::CURR_CPU_ID_GS_OFF` and decodes the 4-byte
/// little-endian `u32` GS-relative CPU-ID offset at
/// `match_off + CURR_CPU_ID_GS_OFF.rel.unwrap().rva_off`, returning `0` if
/// absent (`find_curr_cpu_id_gs_off` in `hyperv.cpp:60-73`, `PORTING.md` §5 #73).
#[must_use]
fn find_curr_cpu_id_gs_off(bytes: &[u8]) -> u32 {
    let Some(match_off) = sig::CURR_CPU_ID_GS_OFF.find_range(bytes) else {
        return 0;
    };
    let rel = match sig::CURR_CPU_ID_GS_OFF.rel {
        Some(r) => r,
        None => return 0,
    };
    let Some(disp_start) = match_off.checked_add(rel.rva_off_u32() as usize) else {
        return 0;
    };
    let Some(disp_end) = disp_start.checked_add(size_of::<u32>()) else {
        return 0;
    };
    let Some(disp_bytes) = bytes.get(disp_start..disp_end) else {
        return 0;
    };
    u32::from_le_bytes([disp_bytes[0], disp_bytes[1], disp_bytes[2], disp_bytes[3]])
}

/// Locates `sig::CODE_CAVE_16` inside `[rng.begin, rng.begin + len)`, ends all
/// shared `&[u8]` borrows before writing, installs the 14-byte jump thunk to
/// `vmexit_detour` via `create_hook`, stores the resulting [`Hook`] in
/// [`CODE_CAVE_HK`], and returns the code-cave trampoline pointer
/// (`setup_near_trampoline` in `hyperv.cpp:41-51`).
///
/// # Safety
/// - `[rng.begin, rng.begin + len)` must be a live, initialized, readable and
///   writable executable mapping with valid raw provenance and no active Rust
///   references or concurrent accesses.
/// - Must execute in single-core BSP context (or serialized host tests) with no
///   concurrent readers or writers of [`CODE_CAVE_HK`].
/// - `create_hook` must safely install a 14-byte jump thunk at the discovered
///   code-cave pointer targeting `vmexit_detour`.
#[must_use]
unsafe fn setup_near_trampoline_with(
    rng: CodeRange,
    len: usize,
    vmexit_detour: *mut u8,
    create_hook: impl FnOnce(*mut u8, *const u8) -> Hook,
) -> Option<*mut u8> {
    let code_cave_off = {
        // SAFETY: Caller guarantees `[rng.begin, rng.begin + len)` is a live,
        // initialized, readable range with no concurrent writes during this
        // bounded scan scope.
        let bytes = unsafe { slice::from_raw_parts(rng.begin.cast_const(), len) };
        sig::CODE_CAVE_16.find_range(bytes)?
    };
    // All shared `&[u8]` borrows over `rng` have ended before mutating `code_cave`.

    if code_cave_off
        .checked_add(STUB_SIZE)
        .is_none_or(|end| end > len)
    {
        return None;
    }

    // SAFETY: `code_cave_off + STUB_SIZE <= len` stays within `rng`'s single
    // live mapping and retains `rng.begin`'s mutable raw provenance.
    let code_cave = unsafe { rng.begin.add(code_cave_off) };
    let hk = create_hook(code_cave, vmexit_detour.cast_const());

    // SAFETY: Caller guarantees single-core BSP (or serialized test) exclusive
    // access to `CODE_CAVE_HK`.
    unsafe {
        ptr::write(CODE_CAVE_HK.get(), hk);
    }

    Some(code_cave)
}

/// Shared injectable core for [`place_hooks`] and host/Miri unit tests
/// (`hyperv::place_hooks` in `hyperv.cpp:97-118`, `PORTING.md` §5 #73).
///
/// # Safety
/// - Must execute in single-core BSP context (or serialized host tests) with no
///   concurrent readers or writers of [`IS_AMD`] or [`CODE_CAVE_HK`].
/// - Whenever `entry_point` is non-null and `find_exec_range` returns a
///   non-empty `CodeRange` with byte length `<= isize::MAX`, `[rng.begin,
///   rng.end)` must span a single live, initialized, readable mapping carrying
///   valid mutable provenance on `rng.begin` for subsequent raw writes, with no
///   conflicting Rust references or concurrent CPU/DMA accesses.
/// - `call_hva_entry`, `create_hook`, and `patch_rel_fn` must uphold their
///   respective target/hardware contracts.
pub(crate) unsafe fn place_hooks_with(
    entry_point: *mut c_void,
    find_exec_range: impl FnOnce(*const u8) -> CodeRange,
    read_env: impl FnOnce() -> BootEnv,
    call_hva_entry: impl FnOnce(&BootInfo) -> *mut u8,
    create_hook: impl FnOnce(*mut u8, *const u8) -> Hook,
    patch_rel_fn: impl FnOnce(*mut u8, *const u8, u32, u32),
) -> EfiStatus {
    let ep_addr = entry_point.addr() as u64;
    // SAFETY: Caller guarantees single-core BSP (or serialized test) exclusive
    // access to `LAST_INFO`.
    unsafe {
        ptr::write(LAST_INFO.get(), None);
    }

    if entry_point.is_null() {
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            crate::hvloader::com1_write_bytes(b"ib-payload: hyper-v entry_point null\r\n");
        }
        // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
        unsafe {
            record_branch_info(1, ep_addr, 0, 0, 0);
        }
        return EfiStatus::NOT_FOUND;
    }

    #[cfg(target_os = "uefi")]
    // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
    unsafe {
        crate::hvloader::com1_write_hex_line(
            b"ib-payload: hyper-v entry_point = ",
            entry_point.addr(),
        );
    }

    let rng = find_exec_range(entry_point.cast::<u8>().cast_const());
    let Some(len) = range_byte_len(rng) else {
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            crate::hvloader::com1_write_bytes(b"ib-payload: hyper-v exec range invalid\r\n");
        }
        // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
        unsafe {
            record_branch_info(2, ep_addr, rng.begin.addr() as u64, rng.len() as u64, 0);
        }
        return EfiStatus::NOT_FOUND;
    };

    let code_base = rng.begin.addr() as u64;
    let code_size = len as u64;

    #[cfg(target_os = "uefi")]
    // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
    unsafe {
        crate::hvloader::com1_write_hex_line(b"ib-payload: hyper-v exec_begin = ", rng.begin.addr());
        crate::hvloader::com1_write_hex_line(b"ib-payload: hyper-v exec_len = ", len);
    }

    // Bounded read-only scan phase: all `&[u8]` borrows drop at the end of
    // this block before any raw pointer resolution, HVA handoff, or patching.
    let scan_res = {
        // SAFETY: Caller guarantees `[rng.begin, rng.begin + len)` is a live,
        // initialized, readable mapping with no concurrent writes during this
        // bounded scan scope.
        let bytes = unsafe { slice::from_raw_parts(rng.begin.cast_const(), len) };
        // SAFETY: Caller guarantees single-core BSP (or serialized test) access
        // to `IS_AMD`.
        let vmexit_off = unsafe { find_vmexit_handler_and_arch(bytes) };
        match vmexit_off {
            Some(off) => {
                // SAFETY: `IS_AMD` was just written by `find_vmexit_handler_and_arch`.
                let amd = unsafe { ptr::read(IS_AMD.get()) };
                let vmcb_off = find_amd_vmcb_gadget_off(bytes, amd);
                let gs_off = find_curr_cpu_id_gs_off(bytes);
                Some((off, amd, vmcb_off, gs_off))
            }
            None => None,
        }
    };

    let Some((vmexit_off, amd, vmcb_off, curr_cpu_id_gs_off)) = scan_res else {
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            crate::hvloader::com1_write_bytes(b"ib-payload: hyper-v vmexit sig not found\r\n");
        }
        // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
        unsafe {
            record_branch_info(3, ep_addr, code_base, code_size, 0);
        }
        return EfiStatus::NOT_FOUND;
    };

    #[cfg(target_os = "uefi")]
    // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
    unsafe {
        crate::hvloader::com1_write_hex_line(b"ib-payload: hyper-v amd = ", usize::from(amd));
        crate::hvloader::com1_write_hex_line(b"ib-payload: hyper-v vmexit_off = ", vmexit_off);
        crate::hvloader::com1_write_hex_line(
            b"ib-payload: hyper-v gs_off = ",
            curr_cpu_id_gs_off as usize,
        );
    }

    let rel = vmexit_rel(amd);
    let rva_off = rel.rva_off_u32();
    let rip_off = rel.rip_off_u32();
    if vmexit_off
        .checked_add(rva_off as usize)
        .and_then(|start| start.checked_add(size_of::<i32>()))
        .is_none_or(|end| end > len)
    {
        // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
        unsafe {
            record_branch_info(4, ep_addr, code_base, code_size, vmexit_off as u64);
        }
        return EfiStatus::NOT_FOUND;
    }

    // SAFETY: `vmexit_off < len` inside `rng`; pointer is derived directly from
    // `rng.begin` (`*mut u8`) after all shared `&[u8]` borrows ended.
    let vmexit_handler = unsafe { rng.begin.add(vmexit_off) };
    // SAFETY: `[vmexit_handler, vmexit_handler + rva_off + 4)` lies within
    // `[rng.begin, rng.begin + len)` and holds 4 initialized readable bytes.
    let orig_vmexit_handler = unsafe { scan::resolve_rel_mut(vmexit_handler, rva_off, rip_off) };

    let vmcb_gadget = match vmcb_off {
        Some(off) => {
            // SAFETY: `off + AMD_VMCB_GADGET_MIN_LEN <= len` within `rng`.
            unsafe { rng.begin.add(off) }
        }
        None => ptr::null_mut(),
    };

    let env = read_env();
    let bi = BootInfo {
        orig_vmexit_handler,
        vmcb_gadget,
        boot_img: PhysRange {
            base: env.boot_img_base,
            size: env.boot_img_size,
        },
        heap_range: PhysRange {
            base: env.heap_base,
            size: env.heap_size,
        },
        usable_heap_base: env.usable_heap_base,
        curr_cpu_id_gs_off,
        cpu_count: env.cpu_count,
        ram_map_phys: env.ram_map_phys,
        ram_map_count: env.ram_map_count,
        hypercall_key: env.hypercall_key,
    };

    let vmexit_detour = call_hva_entry(&bi);
    if vmexit_detour.is_null() {
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            crate::hvloader::com1_write_bytes(b"ib-payload: hyper-v vmexit_detour null\r\n");
        }
        // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
        unsafe {
            record_branch_info(5, ep_addr, code_base, code_size, vmexit_off as u64);
        }
        return EfiStatus::NOT_FOUND;
    }

    // SAFETY: `[rng.begin, rng.begin + len)` remains live and free of active
    // Rust references; `setup_near_trampoline_with` drops its `&[u8]` borrow
    // before invoking `create_hook`.
    let Some(trampoline) =
        (unsafe { setup_near_trampoline_with(rng, len, vmexit_detour, create_hook) })
    else {
        #[cfg(target_os = "uefi")]
        // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
        unsafe {
            crate::hvloader::com1_write_bytes(b"ib-payload: hyper-v code cave not found\r\n");
        }
        // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
        unsafe {
            record_branch_info(6, ep_addr, code_base, code_size, vmexit_off as u64);
        }
        return EfiStatus::NOT_FOUND;
    };

    #[cfg(target_os = "uefi")]
    // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
    unsafe {
        crate::hvloader::com1_write_hex_line(
            b"ib-payload: hyper-v trampoline = ",
            trampoline.addr(),
        );
    }

    patch_rel_fn(vmexit_handler, trampoline.cast_const(), rva_off, rip_off);

    // SAFETY: Caller guarantees single-core BSP (or serialized test) access.
    unsafe {
        record_branch_info(0, ep_addr, code_base, code_size, vmexit_off as u64);
    }

    EfiStatus::SUCCESS
}

/// Discovers Hyper-V's contiguous executable range from `entry_point`, detects
/// AMD vs Intel VMEXIT call site and optional AMD VMCB gadget / GS CPU-ID
/// offset, initializes `hyperv-attachment` via [`crate::hva::call_entry_point`],
/// installs a 14-byte jump thunk in Hyper-V's 16-byte `0xCC` code cave, and
/// redirects the VMEXIT `call rel32` site to that trampoline
/// (`hyperv::place_hooks` in `hyperv.cpp:97-118`, `PORTING.md` §5 #73).
///
/// # Safety
/// - Must execute post-`ExitBootServices` on the single-core BSP at CPL 0 with
///   Hyper-V's `CR3` active (carrying the temporary identity map in PML4[0] and
///   persistent HVA identity map in PML4[255]).
/// - `entry_point` must be null or point into Hyper-V's live mapped executable
///   code section whose page tables satisfy [`range::find_exec_range`].
/// - `efi::boot::find_boot_info`, `mem::init_with`, and `hva::load_from_disk`
///   must have completed prior to `ExitBootServices`.
/// - All [`crate::arch::write_protected`], [`Hook::create`], and
///   [`scan::patch_rel`] CPL 0 `CR0.WP` and quiescence preconditions must hold.
pub unsafe fn place_hooks(entry_point: *mut c_void) -> EfiStatus {
    // SAFETY: Caller upholds all post-ExitBootServices CPL 0, Hyper-V CR3,
    // executable range, HVA, and `CR0.WP` preconditions.
    unsafe {
        place_hooks_with(
            entry_point,
            |start| {
                // SAFETY: Caller guarantees active Hyper-V `CR3` and reachable
                // page tables are live, identity-mapped, and stable.
                range::find_exec_range(start)
            },
            || BootEnv {
                boot_img_base: boot::curr_phys_base() as usize,
                boot_img_size: boot::curr_img_size() as usize,
                heap_base: heap::base() as usize,
                heap_size: heap::size(),
                usable_heap_base: heap::curr() as usize,
                cpu_count: boot::cpu_count(),
                ram_map_phys: crate::mem::ram_map::phys_addr() as usize,
                ram_map_count: crate::mem::ram_map::count(),
                hypercall_key: crate::efi::boot_key::key(),
            },
            |bi| {
                // SAFETY: Caller guarantees `hyperv-attachment` is mapped in
                // PML4[255] and `bi` remains live for `call_entry_point`.
                crate::hva::call_entry_point(bi)
            },
            |target, detour| {
                // SAFETY: `target` is a discovered 16-byte `0xCC` code cave
                // inside Hyper-V's executable range; caller upholds CPL 0
                // `CR0.WP` and quiescence contracts.
                Hook::create(target, detour)
            },
            |base, target, rva_off, rip_off| {
                // SAFETY: `base` is the discovered VMEXIT call site inside
                // Hyper-V's executable range with 4 displacement bytes in
                // bounds; caller upholds CPL 0 `CR0.WP` and quiescence.
                scan::patch_rel(base, target, rva_off, rip_off)
            },
        )
    }
}

#[cfg(test)]
mod test_sync {
    extern crate std;

    use self::std::sync::{Mutex, MutexGuard};
    use core::ptr;

    use crate::hook::Hook;

    static HYPERV_TEST_LOCK: Mutex<()> = Mutex::new(());

    pub(super) struct HypervTestGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl HypervTestGuard {
        pub(super) fn acquire() -> Self {
            let lock = HYPERV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: `lock` exclusively serializes all host tests touching
            // `hyperv` statics.
            unsafe {
                ptr::write(super::IS_AMD.get(), false);
                ptr::write(super::CODE_CAVE_HK.get(), Hook::empty());
                ptr::write(super::LAST_INFO.get(), None);
            }
            Self { _lock: lock }
        }
    }

    impl Drop for HypervTestGuard {
        fn drop(&mut self) {
            // SAFETY: `self._lock` remains held until after `drop` finishes.
            unsafe {
                ptr::write(super::IS_AMD.get(), false);
                ptr::write(super::CODE_CAVE_HK.get(), Hook::empty());
                ptr::write(super::LAST_INFO.get(), None);
            }
        }
    }
}

// Compile-time signature, ABI, and signature-metadata pins.
const _: () = {
    assert!(size_of::<BootInfo>() == 96);
    assert!(size_of::<PhysRange>() == 16);
    assert!(sig::CODE_CAVE_16.pattern.len() == 16);
    assert!(sig::CODE_CAVE_16.pattern.len() >= STUB_SIZE);
    assert!(sig::AMD_VMCB_GADGET.pattern.len() == 25);
    assert!(AMD_VMCB_GADGET_MIN_LEN == 26);

    let amd_rel = vmexit_rel(true);
    assert!(amd_rel.rva_off == 1);
    assert!(amd_rel.rip_off == 5);
    assert!(!amd_rel.deref);

    let intel_rel = vmexit_rel(false);
    assert!(intel_rel.rva_off == 1);
    assert!(intel_rel.rip_off == 5);
    assert!(!intel_rel.deref);

    let gs_rel = match sig::CURR_CPU_ID_GS_OFF.rel {
        Some(r) => r,
        None => panic!("CURR_CPU_ID_GS_OFF must carry Rel metadata"),
    };
    assert!(gs_rel.rva_off == 4);
    assert!(gs_rel.rip_off == 0);
    assert!(!gs_rel.deref);

    // Pin exact production public entrypoint signature without invoking CPL 0 code.
    let _: unsafe fn(*mut c_void) -> EfiStatus = place_hooks;
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::cell::RefCell;
    use self::std::vec::Vec;
    use core::cell::UnsafeCell;
    use core::ptr;

    use crate::arch::PAGE_SIZE;
    use crate::hook::{Hook, STUB_SIZE, encode_stub};

    use super::test_sync::HypervTestGuard;
    use super::*;

    const SAMPLE_ENV: BootEnv = BootEnv {
        boot_img_base: 0x0000_0000_2000_0000,
        boot_img_size: 0x0001_8000,
        heap_base: 0x0000_0000_4000_0000,
        heap_size: 0x0200_0000,
        usable_heap_base: 0x0000_0000_4002_2000,
        cpu_count: 16,
        ram_map_phys: 0x0000_0000_4000_2000,
        ram_map_count: 5,
        hypercall_key: 0x0000_CAFE_BABE_1234,
    };

    #[repr(align(4096))]
    struct AlignedExecBuf<const N: usize>(UnsafeCell<[u8; N]>);

    impl<const N: usize> AlignedExecBuf<N> {
        const fn filled(byte: u8) -> Self {
            Self(UnsafeCell::new([byte; N]))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn code_range(&self) -> CodeRange {
            let begin = self.as_mut_ptr();
            // SAFETY: `N` is the exact byte length of the `UnsafeCell` array.
            let end = unsafe { begin.add(N) };
            CodeRange::new(begin, end)
        }

        fn write_bytes(&self, offset: usize, src: &[u8]) {
            assert!(offset + src.len() <= N);
            let dst = self.as_mut_ptr();
            let mut i = 0usize;
            while i < src.len() {
                // SAFETY: `offset + i < N`, accessed solely through `UnsafeCell::get`.
                unsafe {
                    ptr::write(dst.add(offset + i), src[i]);
                }
                i += 1;
            }
        }

        fn read_slice(&self, offset: usize, len: usize) -> Vec<u8> {
            assert!(offset + len <= N);
            let src = self.as_mut_ptr().cast_const();
            let mut out = Vec::with_capacity(len);
            let mut i = 0usize;
            while i < len {
                // SAFETY: `offset + i < N`, initialized byte.
                out.push(unsafe { ptr::read(src.add(offset + i)) });
                i += 1;
            }
            out
        }
    }

    /// Concrete Intel VMEXIT handler call-site pattern (`E8 <rel32> E9 <rel32> 74 0D`).
    fn intel_vmexit_bytes(rel32: i32) -> [u8; 12] {
        let d = rel32.to_le_bytes();
        [
            0xE8, d[0], d[1], d[2], d[3], 0xE9, 0x11, 0x22, 0x33, 0x44, 0x74, 0x0D,
        ]
    }

    /// Concrete AMD VMEXIT handler call-site pattern (`E8 <rel32> 48 89 04 24 E9`).
    fn amd_vmexit_bytes(rel32: i32) -> [u8; 10] {
        let d = rel32.to_le_bytes();
        [0xE8, d[0], d[1], d[2], d[3], 0x48, 0x89, 0x04, 0x24, 0xE9]
    }

    /// Concrete AMD VMCB gadget pattern (25 bytes matching `sig::AMD_VMCB_GADGET`).
    fn amd_vmcb_gadget_bytes() -> [u8; 25] {
        [
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, // mov rax, gs:[0x10]
            0x48, 0x8B, 0x88, 0x20, 0x01, 0x00, 0x00, // mov rcx, [rax+0x120]
            0x48, 0x8B, 0x81, 0x30, 0x02, 0x00, 0x00, // mov rax, [rcx+0x230]
            0x48, 0x8B,
        ]
    }

    /// Concrete `CURR_CPU_ID_GS_OFF` pattern embedding `gs_off` at `+4..+8`.
    fn curr_cpu_id_gs_off_bytes(gs_off: u32) -> [u8; 18] {
        let g = gs_off.to_le_bytes();
        [
            0x65, 0x8B, 0x14, 0x25, g[0], g[1], g[2], g[3], // mov edx, gs:[gs_off]
            0x48, 0x8D, 0x0D, 0xAA, 0xBB, 0xCC, 0xDD, // lea rcx, [rip+...]
            0x44, 0x8B, 0x05, // mov r8d, [rip+...]
        ]
    }

    /// Mock protected hook writer (avoids CPL 0 `CR0` while writing the exact
    /// 14-byte jump thunk via raw volatile writes and validating provenance).
    unsafe fn mock_write_hook_stub(target: *mut u8, detour: *const u8) -> Hook {
        let stub = encode_stub(detour.addr());
        let mut i = 0usize;
        while i < STUB_SIZE {
            // SAFETY: Caller guarantees `[target, target + STUB_SIZE)` is
            // writable inside `AlignedExecBuf` with no active Rust references.
            unsafe {
                ptr::write_volatile(target.add(i), stub[i]);
            }
            i += 1;
        }
        Hook::empty()
    }

    /// Mock protected `patch_rel` writer (writes exact little-endian `i32`
    /// displacement without touching CPL 0 `CR0`).
    unsafe fn mock_patch_rel(base: *mut u8, target: *const u8, rva_off: u32, rip_off: u32) {
        let rip = base.addr().wrapping_add(rip_off as usize);
        let disp = target.addr().wrapping_sub(rip) as i32;
        let bytes = disp.to_le_bytes();
        let mut i = 0usize;
        while i < 4 {
            // SAFETY: Caller guarantees `[base + rva_off, base + rva_off + 4)`
            // is writable inside `AlignedExecBuf` with no active Rust references.
            unsafe {
                ptr::write_volatile(base.add(rva_off as usize + i), bytes[i]);
            }
            i += 1;
        }
    }

    #[test]
    fn place_hooks_intel_end_to_end_populates_boot_info_hooks_cave_and_patches_vmexit() {
        let _guard = HypervTestGuard::acquire();

        let buf = AlignedExecBuf::<{ 2 * PAGE_SIZE }>::filled(0x90);
        let base = buf.as_mut_ptr();

        // Layout inside 2-page executable range:
        // - Intel VMEXIT call site at +0x120 calling original handler at +0x640
        //   (rip = 0x125 -> rel32 = +0x51B).
        // - Decoy AMD VMCB gadget at +0x300 (MUST be ignored on Intel!).
        // - `CURR_CPU_ID_GS_OFF` at +0x480 with immediate `0x0000_0184`.
        // - 16-byte `0xCC` code cave at +0x1200 (forward relative to VMEXIT site).
        let vmexit_off = 0x120usize;
        let orig_handler_off = 0x640usize;
        let orig_rel32 = (orig_handler_off as isize - (vmexit_off + 5) as isize) as i32;
        let gs_off_val = 0x0000_0184u32;
        let cave_off = 0x1200usize;

        buf.write_bytes(vmexit_off, &intel_vmexit_bytes(orig_rel32));
        buf.write_bytes(0x300, &amd_vmcb_gadget_bytes());
        buf.write_bytes(0x480, &curr_cpu_id_gs_off_bytes(gs_off_val));
        buf.write_bytes(cave_off, &[0xCC; 16]);

        let fake_detour: *mut u8 = ptr::without_provenance_mut(0x0000_7F80_4001_2345);
        // SAFETY: `0x080 < 2 * PAGE_SIZE`.
        let entry_point = unsafe { base.add(0x080) }.cast::<c_void>();

        let events = RefCell::new(Vec::<&'static str>::new());
        let captured_bi = RefCell::new(None::<BootInfo>);
        let captured_hook = RefCell::new(None::<(*mut u8, *const u8)>);
        let captured_patch = RefCell::new(None::<(*mut u8, *const u8, u32, u32)>);

        // SAFETY: Serialized by `HypervTestGuard`; `buf` is a live 2-page
        // initialized `UnsafeCell` backing allocation.
        let stat = unsafe {
            place_hooks_with(
                entry_point,
                |start| {
                    assert_eq!(start, entry_point.cast::<u8>().cast_const());
                    events.borrow_mut().push("find_exec_range");
                    buf.code_range()
                },
                || {
                    events.borrow_mut().push("read_env");
                    SAMPLE_ENV
                },
                |bi| {
                    events.borrow_mut().push("call_hva_entry");
                    *captured_bi.borrow_mut() = Some(*bi);
                    fake_detour
                },
                |target, detour| {
                    events.borrow_mut().push("create_hook");
                    *captured_hook.borrow_mut() = Some((target, detour));
                    // SAFETY: `target` points to the 16-byte code cave in `buf`.
                    mock_write_hook_stub(target, detour)
                },
                |site, trampoline, rva_off, rip_off| {
                    events.borrow_mut().push("patch_rel");
                    *captured_patch.borrow_mut() = Some((site, trampoline, rva_off, rip_off));
                    // SAFETY: `site` points to the VMEXIT call site in `buf`.
                    mock_patch_rel(site, trampoline, rva_off, rip_off)
                },
            )
        };

        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(
            *events.borrow(),
            [
                "find_exec_range",
                "read_env",
                "call_hva_entry",
                "create_hook",
                "patch_rel",
            ]
        );
        // SAFETY: Serialized by `HypervTestGuard`.
        assert!(!unsafe { ptr::read(IS_AMD.get()) });

        let bi = captured_bi.borrow().expect("BootInfo must be passed to HVA");
        // SAFETY: `orig_handler_off < 2 * PAGE_SIZE`.
        assert_eq!(bi.orig_vmexit_handler, unsafe { base.add(orig_handler_off) });
        assert!(
            bi.vmcb_gadget.is_null(),
            "Intel path must leave vmcb_gadget null even if pattern is present"
        );
        assert_eq!(
            bi.boot_img,
            PhysRange {
                base: SAMPLE_ENV.boot_img_base,
                size: SAMPLE_ENV.boot_img_size,
            }
        );
        assert_eq!(
            bi.heap_range,
            PhysRange {
                base: SAMPLE_ENV.heap_base,
                size: SAMPLE_ENV.heap_size,
            }
        );
        assert_eq!(bi.usable_heap_base, SAMPLE_ENV.usable_heap_base);
        assert_eq!(bi.curr_cpu_id_gs_off, gs_off_val);
        assert_eq!(bi.hypercall_key, SAMPLE_ENV.hypercall_key);
        assert_eq!(bi.cpu_count, SAMPLE_ENV.cpu_count);
        assert_eq!(bi.ram_map_phys, SAMPLE_ENV.ram_map_phys);
        assert_eq!(bi.ram_map_count, SAMPLE_ENV.ram_map_count);
        assert_eq!(bi.hypercall_key, SAMPLE_ENV.hypercall_key);

        // SAFETY: `cave_off` and `vmexit_off` are within `buf`.
        let expected_cave = unsafe { base.add(cave_off) };
        let expected_vmexit = unsafe { base.add(vmexit_off) };
        assert_eq!(
            *captured_hook.borrow(),
            Some((expected_cave, fake_detour.cast_const()))
        );
        assert_eq!(
            *captured_patch.borrow(),
            Some((expected_vmexit, expected_cave.cast_const(), 1, 5))
        );

        // Verify the 14-byte jump thunk was written to the cave and trailing 2
        // `0xCC` bytes were untouched.
        assert_eq!(
            buf.read_slice(cave_off, STUB_SIZE),
            encode_stub(fake_detour.addr())
        );
        assert_eq!(buf.read_slice(cave_off + STUB_SIZE, 2), [0xCC, 0xCC]);

        // Verify the patched VMEXIT `call rel32` resolves directly to `code_cave`.
        // SAFETY: `expected_vmexit` holds the patched 5-byte `call rel32`.
        let resolved_after = unsafe { scan::resolve_rel_mut(expected_vmexit, 1, 5) };
        assert_eq!(resolved_after, expected_cave);
    }

    #[test]
    fn place_hooks_amd_end_to_end_prefers_amd_resolves_vmcb_gadget_and_backward_cave() {
        let _guard = HypervTestGuard::acquire();

        let buf = AlignedExecBuf::<{ 2 * PAGE_SIZE }>::filled(0x90);
        let base = buf.as_mut_ptr();

        // Place code cave BEFORE VMEXIT call site (testing negative rel32 patch),
        // and place BOTH Intel (earlier) and AMD (later) VMEXIT patterns to verify
        // AMD detection takes precedence (`hyperv.cpp:17-23`).
        let cave_off = 0x090usize;
        let intel_decoy_off = 0x200usize;
        let orig_amd_handler_off = 0x380usize;
        let amd_vmexit_off = 0x900usize;
        let amd_rel32 = (orig_amd_handler_off as isize - (amd_vmexit_off + 5) as isize) as i32;
        let vmcb_off = 0xB40usize;
        let gs_site_off = 0xD10usize;
        let gs_off_val = 0x0001_0020u32;

        buf.write_bytes(cave_off, &[0xCC; 16]);
        buf.write_bytes(intel_decoy_off, &intel_vmexit_bytes(0x100));
        buf.write_bytes(amd_vmexit_off, &amd_vmexit_bytes(amd_rel32));
        buf.write_bytes(vmcb_off, &amd_vmcb_gadget_bytes());
        buf.write_bytes(gs_site_off, &curr_cpu_id_gs_off_bytes(gs_off_val));

        let fake_detour: *mut u8 = ptr::without_provenance_mut(0x0000_7F80_5555_AA00);
        // SAFETY: `0x010 < 2 * PAGE_SIZE`.
        let entry_point = unsafe { base.add(0x010) }.cast::<c_void>();
        let captured_bi = RefCell::new(None::<BootInfo>);

        // SAFETY: Serialized by `HypervTestGuard`; `buf` is a live 2-page buffer.
        let stat = unsafe {
            place_hooks_with(
                entry_point,
                |_| buf.code_range(),
                || SAMPLE_ENV,
                |bi| {
                    *captured_bi.borrow_mut() = Some(*bi);
                    fake_detour
                },
                |target, detour| {
                    // SAFETY: `target` is inside `buf`.
                    mock_write_hook_stub(target, detour)
                },
                |site, trampoline, rva_off, rip_off| {
                    // SAFETY: `site` is inside `buf`.
                    mock_patch_rel(site, trampoline, rva_off, rip_off)
                },
            )
        };

        assert_eq!(stat, EfiStatus::SUCCESS);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert!(unsafe { ptr::read(IS_AMD.get()) });

        let bi = captured_bi.borrow().expect("BootInfo must be captured");
        // SAFETY: All offsets lie inside `buf`.
        unsafe {
            assert_eq!(bi.orig_vmexit_handler, base.add(orig_amd_handler_off));
            assert_eq!(bi.vmcb_gadget, base.add(vmcb_off));
        }
        assert_eq!(bi.curr_cpu_id_gs_off, gs_off_val);
        assert_eq!(bi.hypercall_key, SAMPLE_ENV.hypercall_key);

        // Verify negative displacement resolves back to `cave_off`, while decoy
        // Intel call site remains untouched.
        // SAFETY: `amd_vmexit_off` and `cave_off` lie inside `buf`.
        unsafe {
            let resolved = scan::resolve_rel_mut(base.add(amd_vmexit_off), 1, 5);
            assert_eq!(resolved, base.add(cave_off));
        }
        assert_eq!(
            buf.read_slice(intel_decoy_off, 12),
            intel_vmexit_bytes(0x100)
        );
        assert_eq!(
            buf.read_slice(cave_off, STUB_SIZE),
            encode_stub(fake_detour.addr())
        );
    }

    #[test]
    fn place_hooks_amd_without_optional_vmcb_gadget_or_gs_off_sets_defaults() {
        let _guard = HypervTestGuard::acquire();

        let buf = AlignedExecBuf::<PAGE_SIZE>::filled(0x90);
        let base = buf.as_mut_ptr();

        let amd_vmexit_off = 0x100usize;
        let orig_handler_off = 0x300usize;
        let amd_rel32 = (orig_handler_off as isize - (amd_vmexit_off + 5) as isize) as i32;
        let cave_off = 0x500usize;

        buf.write_bytes(amd_vmexit_off, &amd_vmexit_bytes(amd_rel32));
        buf.write_bytes(cave_off, &[0xCC; 16]);

        let fake_detour: *mut u8 = ptr::without_provenance_mut(0x0000_7F80_1000_0040);
        let captured_bi = RefCell::new(None::<BootInfo>);

        // SAFETY: Serialized by `HypervTestGuard`; `buf` is a live 1-page buffer.
        let stat = unsafe {
            place_hooks_with(
                base.cast::<c_void>(),
                |_| buf.code_range(),
                || SAMPLE_ENV,
                |bi| {
                    *captured_bi.borrow_mut() = Some(*bi);
                    fake_detour
                },
                |target, detour| {
                    // SAFETY: `target` is inside `buf`.
                    mock_write_hook_stub(target, detour)
                },
                |site, trampoline, rva_off, rip_off| {
                    // SAFETY: `site` is inside `buf`.
                    mock_patch_rel(site, trampoline, rva_off, rip_off)
                },
            )
        };

        assert_eq!(stat, EfiStatus::SUCCESS);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert!(unsafe { ptr::read(IS_AMD.get()) });

        let bi = captured_bi.borrow().expect("BootInfo must be captured");
        assert!(bi.vmcb_gadget.is_null());
        assert_eq!(bi.curr_cpu_id_gs_off, 0);
        // SAFETY: `orig_handler_off < PAGE_SIZE`.
        assert_eq!(bi.orig_vmexit_handler, unsafe { base.add(orig_handler_off) });
    }

    #[test]
    fn place_hooks_rejects_null_empty_missing_handler_null_detour_and_missing_cave() {
        let _guard = HypervTestGuard::acquire();

        // Case A: null entry_point short-circuits before calling `find_exec_range`.
        // SAFETY: Serialized by `HypervTestGuard`; null pointer never dereferenced.
        let stat_null = unsafe {
            place_hooks_with(
                ptr::null_mut(),
                |_| panic!("find_exec_range must not run for null entry_point"),
                || panic!("read_env must not run"),
                |_| panic!("call_hva_entry must not run"),
                |_, _| panic!("create_hook must not run"),
                |_, _, _, _| panic!("patch_rel must not run"),
            )
        };
        assert_eq!(stat_null, EfiStatus::NOT_FOUND);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert_eq!(
            unsafe { last_info() },
            Some(crate::efi::JonasInfo::new(1, 0, 0, 0, 0))
        );

        // Case B: empty, null, and inverted `CodeRange` values all return NOT_FOUND.
        let buf = AlignedExecBuf::<PAGE_SIZE>::filled(0x90);
        let base = buf.as_mut_ptr();
        // SAFETY: `0x100 < PAGE_SIZE`.
        let mid = unsafe { base.add(0x100) };
        for bad_rng in [
            CodeRange::empty(),
            CodeRange::new(base, base),
            CodeRange::new(mid, base),
        ] {
            // SAFETY: Serialized by `HypervTestGuard`; bad range rejected before slice creation.
            let stat = unsafe {
                place_hooks_with(
                    base.cast::<c_void>(),
                    |_| bad_rng,
                    || panic!("read_env must not run"),
                    |_| panic!("call_hva_entry must not run"),
                    |_, _| panic!("create_hook must not run"),
                    |_, _, _, _| panic!("patch_rel must not run"),
                )
            };
            assert_eq!(stat, EfiStatus::NOT_FOUND);
            // SAFETY: Serialized by `HypervTestGuard`.
            assert_eq!(
                unsafe { last_info() },
                Some(crate::efi::JonasInfo::new(
                    2,
                    base.addr() as u64,
                    bad_rng.begin.addr() as u64,
                    bad_rng.len() as u64,
                    0,
                ))
            );
        }

        // Case C: valid range with code cave + GS offset, but NO VMEXIT handler.
        buf.write_bytes(0x200, &curr_cpu_id_gs_off_bytes(0x88));
        buf.write_bytes(0x400, &[0xCC; 16]);
        // SAFETY: Serialized by `HypervTestGuard`; `buf` is live.
        let stat_no_handler = unsafe {
            place_hooks_with(
                base.cast::<c_void>(),
                |_| buf.code_range(),
                || panic!("read_env must not run on handler miss"),
                |_| panic!("call_hva_entry must not run on handler miss"),
                |_, _| panic!("create_hook must not run on handler miss"),
                |_, _, _, _| panic!("patch_rel must not run on handler miss"),
            )
        };
        assert_eq!(stat_no_handler, EfiStatus::NOT_FOUND);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert!(!unsafe { ptr::read(IS_AMD.get()) });
        assert_eq!(
            unsafe { last_info() },
            Some(crate::efi::JonasInfo::new(
                3,
                base.addr() as u64,
                base.addr() as u64,
                PAGE_SIZE as u64,
                0,
            ))
        );

        // Case D: valid Intel VMEXIT handler + code cave, but HVA returns null detour.
        // Neither code cave nor VMEXIT call site may be modified.
        let vmexit_off = 0x100usize;
        let orig_site = intel_vmexit_bytes(0x40);
        buf.write_bytes(vmexit_off, &orig_site);
        // SAFETY: Serialized by `HypervTestGuard`; `buf` is live.
        let stat_null_detour = unsafe {
            place_hooks_with(
                base.cast::<c_void>(),
                |_| buf.code_range(),
                || SAMPLE_ENV,
                |_| ptr::null_mut(),
                |_, _| panic!("create_hook must not run when vmexit_detour is null"),
                |_, _, _, _| panic!("patch_rel must not run when vmexit_detour is null"),
            )
        };
        assert_eq!(stat_null_detour, EfiStatus::NOT_FOUND);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert_eq!(
            unsafe { last_info() },
            Some(crate::efi::JonasInfo::new(
                5,
                base.addr() as u64,
                base.addr() as u64,
                PAGE_SIZE as u64,
                vmexit_off as u64,
            ))
        );
        assert_eq!(buf.read_slice(0x400, 16), [0xCC; 16]);
        assert_eq!(buf.read_slice(vmexit_off, 12), orig_site);

        // Case E: valid Intel VMEXIT handler + non-null detour, but only 15 `0xCC`
        // bytes (1 byte shy of `CODE_CAVE_16`) -> NOT_FOUND and unmodified site.
        buf.write_bytes(0x400 + 15, &[0x90]);
        let fake_detour: *mut u8 = ptr::without_provenance_mut(0x0000_7F80_0010_0000);
        // SAFETY: Serialized by `HypervTestGuard`; `buf` is live.
        let stat_short_cave = unsafe {
            place_hooks_with(
                base.cast::<c_void>(),
                |_| buf.code_range(),
                || SAMPLE_ENV,
                |_| fake_detour,
                |_, _| panic!("create_hook must not run when code cave is missing"),
                |_, _, _, _| panic!("patch_rel must not run when code cave is missing"),
            )
        };
        assert_eq!(stat_short_cave, EfiStatus::NOT_FOUND);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert_eq!(
            unsafe { last_info() },
            Some(crate::efi::JonasInfo::new(
                6,
                base.addr() as u64,
                base.addr() as u64,
                PAGE_SIZE as u64,
                vmexit_off as u64,
            ))
        );
        assert_eq!(buf.read_slice(vmexit_off, 12), orig_site);

        // Positive control for Case E: restoring the 16th `0xCC` byte makes the
        // exact same fixture succeed.
        buf.write_bytes(0x400 + 15, &[0xCC]);
        // SAFETY: Serialized by `HypervTestGuard`; `buf` is live.
        let stat_fixed = unsafe {
            place_hooks_with(
                base.cast::<c_void>(),
                |_| buf.code_range(),
                || SAMPLE_ENV,
                |_| fake_detour,
                |target, detour| {
                    // SAFETY: `target` is inside `buf`.
                    mock_write_hook_stub(target, detour)
                },
                |site, trampoline, rva_off, rip_off| {
                    // SAFETY: `site` is inside `buf`.
                    mock_patch_rel(site, trampoline, rva_off, rip_off)
                },
            )
        };
        assert_eq!(stat_fixed, EfiStatus::SUCCESS);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert_eq!(
            unsafe { last_info() },
            Some(crate::efi::JonasInfo::new(
                0,
                base.addr() as u64,
                base.addr() as u64,
                PAGE_SIZE as u64,
                vmexit_off as u64,
            ))
        );
        // SAFETY: `vmexit_off` and `0x400` are inside `buf`.
        unsafe {
            assert_eq!(
                scan::resolve_rel_mut(base.add(vmexit_off), 1, 5),
                base.add(0x400)
            );
        }
    }

    #[test]
    fn place_hooks_retains_native_production_entrypoint() {
        let public_place_hooks: unsafe fn(*mut c_void) -> EfiStatus = place_hooks;

        // Bounded native-only non-invoked function-pointer retention block so
        // native test compilation emits and validates the full production
        // `place_hooks` path without executing CPL 0 instructions or excluding
        // any semantic assertions from Miri.
        #[cfg(not(miri))]
        {
            let retained: *const () = core::hint::black_box(public_place_hooks as *const ());
            assert!(!retained.is_null());
        }

        // Keep `public_place_hooks` used under Miri without direct fn-ptr null check.
        let _ = core::hint::black_box(public_place_hooks);
    }

    #[test]
    fn place_hooks_amd_vmcb_gadget_requires_26_bytes_in_range() {
        let _guard = HypervTestGuard::acquire();

        // 1. Direct helper boundary check: exact 25-byte signature slice has no
        //    26th byte (`gadget[25]`), so it is rejected; 26-byte slice succeeds
        //    on AMD and stays `None` on Intel.
        let pat25 = amd_vmcb_gadget_bytes();
        assert_eq!(find_amd_vmcb_gadget_off(&pat25, true), None);
        let mut pat26 = [0u8; 26];
        pat26[..25].copy_from_slice(&pat25);
        pat26[25] = 0x08;
        assert_eq!(find_amd_vmcb_gadget_off(&pat26, true), Some(0));
        assert_eq!(find_amd_vmcb_gadget_off(&pat26, false), None);

        // 2. End-to-end negative control: 25-byte VMCB gadget placed at exact
        //    `PAGE_SIZE - 25` (`off + 26 == PAGE_SIZE + 1 > len`) must NOT be
        //    published into `BootInfo::vmcb_gadget`.
        let buf_oob = AlignedExecBuf::<PAGE_SIZE>::filled(0x90);
        let base_oob = buf_oob.as_mut_ptr();
        let amd_vmexit_off = 0x100usize;
        let orig_handler_off = 0x300usize;
        let amd_rel32 = (orig_handler_off as isize - (amd_vmexit_off + 5) as isize) as i32;
        let cave_off = 0x500usize;
        let oob_vmcb_off = PAGE_SIZE - 25;

        buf_oob.write_bytes(amd_vmexit_off, &amd_vmexit_bytes(amd_rel32));
        buf_oob.write_bytes(cave_off, &[0xCC; 16]);
        buf_oob.write_bytes(oob_vmcb_off, &pat25);

        let fake_detour: *mut u8 = ptr::without_provenance_mut(0x0000_7F80_2222_0000);
        let captured_oob = RefCell::new(None::<BootInfo>);

        // SAFETY: Serialized by `HypervTestGuard`; `buf_oob` is a live 1-page buffer.
        let stat_oob = unsafe {
            place_hooks_with(
                base_oob.cast::<c_void>(),
                |_| buf_oob.code_range(),
                || SAMPLE_ENV,
                |bi| {
                    *captured_oob.borrow_mut() = Some(*bi);
                    fake_detour
                },
                |target, detour| mock_write_hook_stub(target, detour),
                |site, trampoline, rva_off, rip_off| {
                    mock_patch_rel(site, trampoline, rva_off, rip_off)
                },
            )
        };
        assert_eq!(stat_oob, EfiStatus::SUCCESS);
        // SAFETY: Serialized by `HypervTestGuard`.
        assert!(unsafe { ptr::read(IS_AMD.get()) });
        let bi_oob = captured_oob.borrow().expect("BootInfo must be captured");
        assert!(
            bi_oob.vmcb_gadget.is_null(),
            "match at len-25 must be rejected because gadget[25] is out of range"
        );

        // 3. End-to-end positive boundary control: shifting the exact same
        //    25-byte signature back by 1 byte to `PAGE_SIZE - 26` leaves byte 25
        //    (`0x08`) inside `buf_ok` and publishes `base_ok.add(PAGE_SIZE - 26)`.
        let buf_ok = AlignedExecBuf::<PAGE_SIZE>::filled(0x90);
        let base_ok = buf_ok.as_mut_ptr();
        let ok_vmcb_off = PAGE_SIZE - 26;

        buf_ok.write_bytes(amd_vmexit_off, &amd_vmexit_bytes(amd_rel32));
        buf_ok.write_bytes(cave_off, &[0xCC; 16]);
        buf_ok.write_bytes(ok_vmcb_off, &pat26);

        let captured_ok = RefCell::new(None::<BootInfo>);

        // SAFETY: Serialized by `HypervTestGuard`; `buf_ok` is a live 1-page buffer.
        let stat_ok = unsafe {
            place_hooks_with(
                base_ok.cast::<c_void>(),
                |_| buf_ok.code_range(),
                || SAMPLE_ENV,
                |bi| {
                    *captured_ok.borrow_mut() = Some(*bi);
                    fake_detour
                },
                |target, detour| mock_write_hook_stub(target, detour),
                |site, trampoline, rva_off, rip_off| {
                    mock_patch_rel(site, trampoline, rva_off, rip_off)
                },
            )
        };
        assert_eq!(stat_ok, EfiStatus::SUCCESS);
        let bi_ok = captured_ok.borrow().expect("BootInfo must be captured");
        // SAFETY: `ok_vmcb_off + 26 == PAGE_SIZE` stays inside `buf_ok`.
        unsafe {
            assert_eq!(bi_ok.vmcb_gadget, base_ok.add(ok_vmcb_off));
            assert_eq!(ptr::read(bi_ok.vmcb_gadget.add(25)), 0x08);
        }
    }
}
