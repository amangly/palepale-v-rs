//! UEFI `hyperv-attachment` PE32+ mapper, base relocator, and entry-point
//! dispatcher for `uefi-boot`.
//!
//! Reference sources (read-only):
//! - `reference-hyper-reV/uefi-boot/src/hyperv_attachment/hva.hpp`
//! - `reference-hyper-reV/uefi-boot/src/hyperv_attachment/hva.cpp`
//! - `docs/PORTING.md` §3.6, §5 #1, #17, #20, #41, #72
//! - `docs/LIFETIMES.tsv` row 65 (`uefi_boot::hva::HVA_ENTRY_POINT`)
//!
//! # Boot-Stage Separation (`docs/PORTING.md` §3.6)
//!
//! - [`load_from_disk`] runs **strictly before `ExitBootServices`**: it opens
//!   and reads `hyperv-attachment.dll` via UEFI Boot Services (`alloc` +
//!   `SimpleFileSystem`), maps the PE32+ image into the `EfiRuntimeServicesData`
//!   bump heap, applies validated `RelocType::Dir64` base relocations into the
//!   PML4\[255\] identity-map virtual base, and publishes the relocated entry
//!   point in [`HVA_ENTRY_POINT`].
//! - [`entry_point_addr`] and [`call_entry_point`] execute **after
//!   `ExitBootServices`** (zero Boot Services calls, zero `alloc`, zero
//!   `ConOut`).
//!
//! # Protected Write & Unaligned Relocation Notes (`docs/PORTING.md` §5 #1, #72)
//!
//! - Zeroing the allocated image (`size_of_image`), copying PE headers and
//!   non-empty sections, and writing every relocated 8-byte `Dir64` value route
//!   through [`crate::arch::fill_protected`] / [`crate::arch::write_protected`]
//!   (`CR0.WP` guarded via [`crate::arch::WpGuard`]).
//! - Reading pre-relocation 8-byte values uses raw byte `read_volatile` and
//!   explicit little-endian decoding (`u64::from_le_bytes`), eliminating
//!   unaligned pointer-cast UB while keeping every write protected.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("uefi-boot::hva is x86_64-only");

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::ptr;
use core::slice;

use pe::{DataDirectory, ImageRef, NtHeaders, RelocType, SectionHeader};
use shared::boot_info::BootInfo;
use shared::identity_map::hva_identity_map_base;

use crate::arch::{PAGE_MASK, PAGE_SIZE, PhysAddr};
use crate::efi::file::{File, FileAttr, FileMode};
use crate::efi::status::EfiStatus;

/// Standard UEFI boot-partition path for `hyperv-attachment.dll`
/// (`HVA_PATH` when `HYPERREV_STANDALONE_BOOT` is not defined, `hva.cpp:13`).
///
/// Exact UTF-16LE NUL-terminated string: `\efi\microsoft\boot\hyperv-attachment.dll\0`.
pub const HVA_PATH_STANDARD: &[u16] = &[
    b'\\' as u16, b'e' as u16, b'f' as u16, b'i' as u16, b'\\' as u16,
    b'm' as u16, b'i' as u16, b'c' as u16, b'r' as u16, b'o' as u16,
    b's' as u16, b'o' as u16, b'f' as u16, b't' as u16, b'\\' as u16,
    b'b' as u16, b'o' as u16, b'o' as u16, b't' as u16, b'\\' as u16,
    b'h' as u16, b'y' as u16, b'p' as u16, b'e' as u16, b'r' as u16,
    b'v' as u16, b'-' as u16, b'a' as u16, b't' as u16, b't' as u16,
    b'a' as u16, b'c' as u16, b'h' as u16, b'm' as u16, b'e' as u16,
    b'n' as u16, b't' as u16, b'.' as u16, b'd' as u16, b'l' as u16,
    b'l' as u16, 0,
];

/// Standalone UEFI boot-partition path for `hyperv-attachment.dll`
/// (`HVA_PATH` when `HYPERREV_STANDALONE_BOOT` is defined, `hva.cpp:11`).
///
/// Exact UTF-16LE NUL-terminated string: `\EFI\hyper-reV\hyperv-attachment.dll\0`.
pub const HVA_PATH_STANDALONE: &[u16] = &[
    b'\\' as u16, b'E' as u16, b'F' as u16, b'I' as u16, b'\\' as u16,
    b'h' as u16, b'y' as u16, b'p' as u16, b'e' as u16, b'r' as u16,
    b'-' as u16, b'r' as u16, b'e' as u16, b'V' as u16, b'\\' as u16,
    b'h' as u16, b'y' as u16, b'p' as u16, b'e' as u16, b'r' as u16,
    b'v' as u16, b'-' as u16, b'a' as u16, b't' as u16, b't' as u16,
    b'a' as u16, b'c' as u16, b'h' as u16, b'm' as u16, b'e' as u16,
    b'n' as u16, b't' as u16, b'.' as u16, b'd' as u16, b'l' as u16,
    b'l' as u16, 0,
];

/// `ib-payload` (Phase H `insecure-boot`) UEFI boot-partition path for
/// `hyperv-attachment.dll`.
///
/// Matches `insecure-boot`'s self-erasing ESP-root naming convention
/// (`\ib-load.efi`, `\ib-bootmgfw.efi`, `\ib-config.bin`) and the ESP staging
/// path (`\ib-hva.dll`). Verified via a
/// read-only existence probe, then reopened with [`FileMode::ALL`] and deleted
/// immediately after reading so zero staged files remain on the ESP before
/// `ib-loader` starts `bootmgfw.efi`.
///
/// Exact UTF-16LE NUL-terminated string: `\ib-hva.dll\0`.
pub const HVA_PATH_IB_PAYLOAD: &[u16] = &[
    b'\\' as u16, b'i' as u16, b'b' as u16, b'-' as u16, b'h' as u16,
    b'v' as u16, b'a' as u16, b'.' as u16, b'd' as u16, b'l' as u16,
    b'l' as u16, 0,
];

/// Boot-mode selection governing which ESP path `hva` reads and whether it
/// deletes the attachment file after reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadMode {
    /// Default (`hyper-reV` in-place `bootmgfw` replacement):
    /// `\efi\microsoft\boot\hyperv-attachment.dll`, [`FileMode::ALL`], delete after read.
    Standard,
    /// `standalone-boot` (clean-BCD persistent ESP directory):
    /// `\EFI\hyper-reV\hyperv-attachment.dll`, [`FileMode::READ`], keep on disk.
    Standalone,
    /// `ib-payload` (Phase H `insecure-boot` self-erasing ESP root):
    /// `\ib-hva.dll`, [`FileMode::ALL`], delete after read.
    IbPayload,
}

/// Active UEFI payload path selected by the mutually exclusive
/// `standalone-boot` and `ib-payload` Cargo features.
#[cfg(feature = "standalone-boot")]
pub const HVA_PATH: &[u16] = HVA_PATH_STANDALONE;

/// Active UEFI payload path selected by the mutually exclusive
/// `standalone-boot` and `ib-payload` Cargo features.
#[cfg(all(feature = "ib-payload", not(feature = "standalone-boot")))]
pub const HVA_PATH: &[u16] = HVA_PATH_IB_PAYLOAD;

/// Active UEFI payload path selected by the mutually exclusive
/// `standalone-boot` and `ib-payload` Cargo features.
#[cfg(not(any(feature = "standalone-boot", feature = "ib-payload")))]
pub const HVA_PATH: &[u16] = HVA_PATH_STANDARD;

#[cfg(feature = "standalone-boot")]
const ACTIVE_PAYLOAD_MODE: PayloadMode = PayloadMode::Standalone;

#[cfg(all(feature = "ib-payload", not(feature = "standalone-boot")))]
const ACTIVE_PAYLOAD_MODE: PayloadMode = PayloadMode::IbPayload;

#[cfg(not(any(feature = "standalone-boot", feature = "ib-payload")))]
const ACTIVE_PAYLOAD_MODE: PayloadMode = PayloadMode::Standard;

/// Win64 ABI signature of `hyperv-attachment`'s `/ENTRY:entry_point`
/// (`entry_point_fn` in `hva.cpp:93`, `docs/PORTING.md` §5 #72).
pub type EntryPointFn = unsafe extern "win64" fn(*const BootInfo) -> *mut u8;

/// Single-core / externally synchronized interior-mutable static wrapper
/// (`docs/PORTING.md` §1).
///
/// Replaces Rust 2024's forbidden `&mut static mut` references without using
/// unstable `core::cell::SyncUnsafeCell`. Access exclusively via `.get()`.
#[repr(transparent)]
struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: `uefi-boot` executes single-core on the BSP (write-once during Boot
// Services in `load_from_disk`, read-only post-ExitBootServices in
// `call_entry_point`), and host/Miri unit tests serialize access via
// `HvaTestGuard`.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Published relocated virtual address of `hyperv-attachment`'s entry point
/// within the PML4\[255\] identity map (`hva_entry_point` in `hva.cpp:18`).
static HVA_ENTRY_POINT: SyncCell<usize> = SyncCell::new(0);

/// Returns the published relocated `hyperv-attachment` entry-point virtual
/// address, or `0` if [`load_from_disk`] has not succeeded.
///
/// Safe to read after `ExitBootServices`.
#[must_use]
#[inline]
pub fn entry_point_addr() -> usize {
    // SAFETY: Single-core BSP execution (or host tests serialized by `HvaTestGuard`).
    unsafe { ptr::read(HVA_ENTRY_POINT.get()) }
}

/// Upper exclusive physical-address bound mapped by the 512-GiB 1-GiB-page
/// PML4\[255\] identity map (`512 * 1 GiB = 1 << 39`, `mem/page_tables.rs`).
const HVA_IDENTITY_MAP_LIMIT: u64 = 1u64 << 39;

/// Returns `(path_utf16_nul, open_mode, open_attr, delete_after_read)` for the
/// given [`PayloadMode`].
#[must_use]
#[inline]
pub const fn payload_open_params_for_mode(mode: PayloadMode) -> (&'static [u16], u64, u64, bool) {
    match mode {
        PayloadMode::Standalone => (
            HVA_PATH_STANDALONE,
            FileMode::READ,
            FileAttr::FILE_SYSTEM,
            false,
        ),
        PayloadMode::Standard => (
            HVA_PATH_STANDARD,
            FileMode::ALL,
            FileAttr::FILE_SYSTEM,
            true,
        ),
        PayloadMode::IbPayload => (
            HVA_PATH_IB_PAYLOAD,
            FileMode::ALL,
            FileAttr::FILE_SYSTEM,
            true,
        ),
    }
}

/// Returns `(path_utf16_nul, open_mode, open_attr, delete_after_read)` for
/// standard (`standalone == false`) vs standalone (`standalone == true`) boot
/// (`hva.cpp:10-38`, `efi/file.hpp:90-92`).
#[must_use]
#[inline]
pub const fn payload_open_params(standalone: bool) -> (&'static [u16], u64, u64, bool) {
    payload_open_params_for_mode(if standalone {
        PayloadMode::Standalone
    } else {
        PayloadMode::Standard
    })
}

/// Injectable core for reading `hyperv-attachment.dll` bytes from disk for any
/// [`PayloadMode`] (`read_payload` in `hva.cpp:20-38`).
///
/// - [`PayloadMode::Standalone`]: opens [`HVA_PATH_STANDALONE`] with
///   [`FileMode::READ`] and [`FileAttr::FILE_SYSTEM`], reads all bytes via
///   `read_file`, and does **not** invoke `delete_file`.
/// - [`PayloadMode::Standard`]: probes [`HVA_PATH_STANDARD`] with
///   [`FileMode::READ`] and [`FileAttr::FILE_SYSTEM`] (returning any error
///   immediately without creating the file), closes that probe handle, reopens
///   the same path with [`FileMode::ALL`] and [`FileAttr::FILE_SYSTEM`], reads
///   all bytes via `read_file`, and unconditionally invokes `delete_file`
///   before returning the read result.
/// - [`PayloadMode::IbPayload`]: probes [`HVA_PATH_IB_PAYLOAD`] (`\ib-hva.dll`)
///   with [`FileMode::READ`] and [`FileAttr::FILE_SYSTEM`] (returning any error
///   immediately without creating the file), closes that probe handle, reopens
///   the same path with [`FileMode::ALL`] and [`FileAttr::FILE_SYSTEM`], reads
///   all bytes via `read_file`, and unconditionally invokes `delete_file`
///   before returning the read result.
pub fn read_payload_for_mode_with<FHandle>(
    mode: PayloadMode,
    mut open_file: impl FnMut(&'static [u16], u64, u64) -> Result<FHandle, EfiStatus>,
    read_file: impl FnOnce(&FHandle) -> Result<Vec<u8>, EfiStatus>,
    delete_file: impl FnOnce(&mut FHandle) -> EfiStatus,
) -> Result<Vec<u8>, EfiStatus> {
    let (path, open_mode, attr, should_delete) = payload_open_params_for_mode(mode);
    if (open_mode & FileMode::CREATE) != 0 {
        let probe = match open_file(path, FileMode::READ, attr) {
            Ok(f) => {
                crate::uefi_log!(
                    "hva: probe open mode=0x{:x} attr=0x{:x} ok",
                    FileMode::READ,
                    attr
                );
                f
            }
            Err(stat) => {
                crate::uefi_log!("hva: probe open stat=0x{:x}", stat.value());
                return Err(stat);
            }
        };
        drop(probe);
    }
    let mut file = match open_file(path, open_mode, attr) {
        Ok(f) => {
            crate::uefi_log!("hva: open mode=0x{:x} attr=0x{:x} ok", open_mode, attr);
            f
        }
        Err(stat) => {
            crate::uefi_log!("hva: open stat=0x{:x}", stat.value());
            return Err(stat);
        }
    };
    let file_buf = read_file(&file);
    if should_delete {
        let del_stat = delete_file(&mut file);
        crate::uefi_log!("hva: delete stat=0x{:x}", del_stat.value());
    }
    file_buf
}

/// Injectable core for reading `hyperv-attachment.dll` bytes from disk
/// (`read_payload` in `hva.cpp:20-38`).
///
/// - When `standalone == true`: opens [`HVA_PATH_STANDALONE`] with
///   [`FileMode::READ`] and [`FileAttr::FILE_SYSTEM`], reads all bytes via
///   `read_file`, and does **not** invoke `delete_file`.
/// - When `standalone == false`: probes [`HVA_PATH_STANDARD`] with
///   [`FileMode::READ`] and [`FileAttr::FILE_SYSTEM`], closes the probe handle,
///   reopens with [`FileMode::ALL`] and [`FileAttr::FILE_SYSTEM`], reads all
///   bytes via `read_file`, and unconditionally invokes `delete_file` before
///   returning the read result (matching `hva.cpp:31-37`).
pub fn read_payload_with<FHandle>(
    standalone: bool,
    open_file: impl FnMut(&'static [u16], u64, u64) -> Result<FHandle, EfiStatus>,
    read_file: impl FnOnce(&FHandle) -> Result<Vec<u8>, EfiStatus>,
    delete_file: impl FnOnce(&mut FHandle) -> EfiStatus,
) -> Result<Vec<u8>, EfiStatus> {
    read_payload_for_mode_with(
        if standalone {
            PayloadMode::Standalone
        } else {
            PayloadMode::Standard
        },
        open_file,
        read_file,
        delete_file,
    )
}

fn read_payload() -> Result<Vec<u8>, EfiStatus> {
    read_payload_for_mode_with(
        ACTIVE_PAYLOAD_MODE,
        |path, mode, attr| crate::efi::boot::open_boot_file(path, mode, attr),
        File::read_all,
        File::delete,
    )
}

/// Checks heap initialization and remaining capacity before invoking
/// [`crate::mem::heap::alloc_page_aligned`] so exhaustion returns
/// `Err(EfiStatus::OUT_OF_RESOURCES)` without panicking.
fn alloc_from_heap(size: usize) -> Result<PhysAddr, EfiStatus> {
    let base = crate::mem::heap::base();
    if base == 0 {
        return Err(EfiStatus::OUT_OF_RESOURCES);
    }

    let page_count = size.div_ceil(PAGE_SIZE);
    let bytes = page_count
        .checked_mul(PAGE_SIZE)
        .ok_or(EfiStatus::OUT_OF_RESOURCES)? as u64;
    let end = base
        .checked_add(crate::mem::heap::size() as u64)
        .ok_or(EfiStatus::OUT_OF_RESOURCES)?;
    let curr = crate::mem::heap::curr();
    let next = curr.checked_add(bytes).ok_or(EfiStatus::OUT_OF_RESOURCES)?;
    if curr < base || next > end {
        return Err(EfiStatus::OUT_OF_RESOURCES);
    }

    Ok(crate::mem::heap::alloc_page_aligned(size))
}

struct HexBytes<'a>(&'a [u8]);

impl core::fmt::Display for HexBytes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Best-effort PE header summary extracted via bounds-checked reads for
/// failure diagnostics (safe on truncated or malformed buffers).
struct PeDiag {
    total_size: usize,
    dos_magic: u16,
    lfanew: i32,
    pe_sig: u32,
    opt_magic: u16,
    machine: u16,
    num_sections: u16,
    ep_rva: u32,
    size_of_image: u32,
    size_of_headers: u32,
}

fn inspect_pe_diag(bytes: &[u8]) -> PeDiag {
    let read_u16 = |off: usize| -> u16 {
        off.checked_add(2)
            .and_then(|end| bytes.get(off..end))
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .unwrap_or(0)
    };
    let read_u32 = |off: usize| -> u32 {
        off.checked_add(4)
            .and_then(|end| bytes.get(off..end))
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .unwrap_or(0)
    };

    let dos_magic = read_u16(0);
    let lfanew = read_u32(0x3c) as i32;
    let (pe_sig, machine, num_sections, opt_magic, ep_rva, size_of_image, size_of_headers) =
        if let Ok(off) = usize::try_from(lfanew) {
            let pe_sig = read_u32(off);
            let machine = off.checked_add(0x04).map_or(0, read_u16);
            let num_sections = off.checked_add(0x06).map_or(0, read_u16);
            let opt_magic = off.checked_add(0x18).map_or(0, read_u16);
            let ep_rva = off.checked_add(0x28).map_or(0, read_u32);
            let size_of_image = off.checked_add(0x50).map_or(0, read_u32);
            let size_of_headers = off.checked_add(0x54).map_or(0, read_u32);
            (
                pe_sig,
                machine,
                num_sections,
                opt_magic,
                ep_rva,
                size_of_image,
                size_of_headers,
            )
        } else {
            (0, 0, 0, 0, 0, 0, 0)
        };

    PeDiag {
        total_size: bytes.len(),
        dos_magic,
        lfanew,
        pe_sig,
        opt_magic,
        machine,
        num_sections,
        ep_rva,
        size_of_image,
        size_of_headers,
    }
}

fn log_aborted(check: &str, bytes: &[u8]) -> EfiStatus {
    let status = EfiStatus::ABORTED;
    let d = inspect_pe_diag(bytes);
    let head = HexBytes(&bytes[..bytes.len().min(8)]);
    crate::uefi_log!(
        "hva: abort [{check}] bytes_read={} (0x{:x}) head8={head} dos=0x{:x} lfanew=0x{:x} pe=0x{:x} opt_magic=0x{:x} machine=0x{:x} sections={} ep_rva=0x{:x} size_of_image=0x{:x} hdrs=0x{:x} status=0x{:x}",
        d.total_size,
        d.total_size,
        d.dos_magic,
        d.lfanew as u32,
        d.pe_sig,
        d.opt_magic,
        d.machine,
        d.num_sections,
        d.ep_rva,
        d.size_of_image,
        d.size_of_headers,
        status.value(),
    );
    status
}

/// Validates PE32+ file headers, declared section table, header span, and every
/// non-empty section's file and virtual spans before allocating from the
/// monotonic runtime bump heap.
fn prevalidate_file_pe(file_bytes: &[u8]) -> Result<(ImageRef<'_>, usize, usize), EfiStatus> {
    let file_img = ImageRef::from_bytes(file_bytes)
        .ok_or_else(|| log_aborted("prevalidate:from_bytes", file_bytes))?;
    let nt = file_img.nt_headers();

    let size_of_image = nt.optional_hdr.size_of_image as usize;
    let hdrs_size = nt.optional_hdr.size_of_headers as usize;
    let ep_rva = nt.optional_hdr.address_of_entry_point as usize;
    if size_of_image == 0 || hdrs_size == 0 || ep_rva == 0 || ep_rva >= size_of_image {
        return Err(log_aborted("prevalidate:hdr_or_ep", file_bytes));
    }

    let opt_size = usize::from(nt.file_hdr.size_of_optional_header);
    let sec_table_start = file_img
        .lfanew()
        .checked_add(NtHeaders::OPTIONAL_HEADER_OFFSET)
        .and_then(|off| off.checked_add(opt_size))
        .ok_or_else(|| log_aborted("prevalidate:sec_table_start_overflow", file_bytes))?;
    let sec_table_bytes = usize::from(nt.file_hdr.number_of_sections)
        .checked_mul(SectionHeader::SIZE)
        .ok_or_else(|| log_aborted("prevalidate:sec_table_bytes_overflow", file_bytes))?;
    let sec_table_end = sec_table_start
        .checked_add(sec_table_bytes)
        .ok_or_else(|| log_aborted("prevalidate:sec_table_end_overflow", file_bytes))?;

    if sec_table_end > file_bytes.len()
        || hdrs_size < sec_table_end
        || hdrs_size > file_bytes.len()
        || hdrs_size > size_of_image
    {
        return Err(log_aborted("prevalidate:sec_table_or_hdrs_bounds", file_bytes));
    }

    for sec in file_img.sections() {
        let raw_size = sec.size_of_raw_data as usize;
        if raw_size == 0 {
            continue;
        }
        let raw_end = (sec.pointer_to_raw_data as usize)
            .checked_add(raw_size)
            .ok_or_else(|| log_aborted("prevalidate:sec_raw_overflow", file_bytes))?;
        if raw_end > file_bytes.len() {
            return Err(log_aborted("prevalidate:sec_raw_bounds", file_bytes));
        }
        let virt_end = (sec.virtual_address as usize)
            .checked_add(raw_size)
            .ok_or_else(|| log_aborted("prevalidate:sec_virt_overflow", file_bytes))?;
        if virt_end > size_of_image {
            return Err(log_aborted("prevalidate:sec_virt_bounds", file_bytes));
        }
    }

    Ok((file_img, size_of_image, hdrs_size))
}

/// Injectable PE32+ mapping and base-relocation core (`alloc_and_map` in
/// `hva.cpp:41-74`, `docs/PORTING.md` §5 #72).
///
/// 1. Validates `file_bytes` via [`pe::ImageRef::from_bytes`] plus header,
///    non-zero in-bounds `entry_point_rva`, section-table, and non-empty
///    section raw/virtual bounds **before** calling `alloc_page_aligned`.
/// 2. Allocates `size_of_image` bytes via `alloc_page_aligned`, validating
///    that the returned physical base is non-zero, 4-KiB aligned, and that
///    `base_addr + size_of_image <= (1 << 39)` (the 512-GiB PML4\[255\]
///    identity-map ceiling), then maps it via `map_phys(base_addr, size_of_image)`.
/// 3. Zeroes the full `size_of_image` bytes via `fill_protected`.
/// 4. Copies PE headers (`size_of_headers`) and each section with
///    `size_of_raw_data > 0` via `write_protected`.
/// 5. Computes `hva_base = hva_identity_map_base().wrapping_add(base_addr as usize)`
///    and `delta = (hva_base as u64).wrapping_sub(file_img.image_base())`.
/// 6. In a scoped read-only borrow of the mapped image (ended strictly before
///    any relocation write), validates the mapped PE headers, rejects any
///    mapped `entry_point_rva == 0 || entry_point_rva >= size_of_image` with
///    [`EfiStatus::ABORTED`], validates any used `BASERELOC` data directory
///    span, and collects all `RelocType::Dir64` RVAs (rejecting any
///    `RelocError` or out-of-bounds 8-byte target without partial relocation
///    writes).
/// 7. Applies unaligned little-endian `u64::wrapping_add(delta)` for each
///    collected `Dir64` RVA through `write_protected`.
/// 8. Returns `Ok(hva_base.wrapping_add(entry_point_rva))`.
///
/// # Safety
/// - `map_phys(base_addr, size_of_image)` must return either null (rejected
///   with `Err(EfiStatus::ABORTED)`) or a writable raw pointer valid for
///   `size_of_image` contiguous bytes within a single live allocation/mapping
///   with valid read/write raw provenance and no conflicting Rust references or
///   concurrent accesses during this call.
/// - `fill_protected(dst, 0, size_of_image)` must initialize all
///   `size_of_image` bytes at `dst` to `0u8`.
/// - `write_protected(dst, src, len)` must copy `len` initialized bytes from
///   `src` to `dst` safely under the active memory/hardware contract.
pub unsafe fn alloc_and_map_with<FAlloc, FMap, FFill, FWrite>(
    file_bytes: &[u8],
    alloc_page_aligned: FAlloc,
    map_phys: FMap,
    mut fill_protected: FFill,
    mut write_protected: FWrite,
) -> Result<usize, EfiStatus>
where
    FAlloc: FnOnce(usize) -> Result<PhysAddr, EfiStatus>,
    FMap: FnOnce(PhysAddr, usize) -> *mut u8,
    FFill: FnMut(*mut u8, u8, usize),
    FWrite: FnMut(*mut u8, *const u8, usize),
{
    let (file_img, size_of_image, hdrs_size) = prevalidate_file_pe(file_bytes)?;
    let preferred_base = file_img.image_base();

    let base_addr = match alloc_page_aligned(size_of_image) {
        Ok(addr) => addr,
        Err(stat) => {
            return Err(if stat.is_error() {
                if stat == EfiStatus::ABORTED {
                    log_aborted("map:alloc_aborted", file_bytes);
                }
                stat
            } else {
                log_aborted("map:alloc_non_error", file_bytes)
            });
        }
    };
    if base_addr == 0 || (base_addr & (PAGE_MASK as u64)) != 0 {
        return Err(log_aborted("map:base_addr_invalid", file_bytes));
    }
    let image_phys_end = base_addr
        .checked_add(size_of_image as u64)
        .ok_or(EfiStatus::OUT_OF_RESOURCES)?;
    if image_phys_end > HVA_IDENTITY_MAP_LIMIT {
        return Err(EfiStatus::OUT_OF_RESOURCES);
    }

    let dst_base = map_phys(base_addr, size_of_image);
    if dst_base.is_null() {
        return Err(log_aborted("map:map_phys_null", file_bytes));
    }

    // AllocatePages leaves contents unspecified; PE virtual tails require zeroes.
    fill_protected(dst_base, 0u8, size_of_image);

    // Copy PE headers (`size_of_headers` already validated against both file and image).
    write_protected(dst_base, file_bytes.as_ptr(), hdrs_size);

    // Copy each non-empty section from its raw file offset to its virtual RVA.
    for sec in file_img.sections() {
        let raw_size = sec.size_of_raw_data as usize;
        if raw_size == 0 {
            continue;
        }
        let raw_off = sec.pointer_to_raw_data as usize;
        let virt_off = sec.virtual_address as usize;
        // SAFETY: `prevalidate_file_pe` verified `raw_off + raw_size <= file_bytes.len()`
        // and `virt_off + raw_size <= size_of_image`.
        unsafe {
            write_protected(
                dst_base.add(virt_off),
                file_bytes.as_ptr().add(raw_off),
                raw_size,
            );
        }
    }

    let hva_base = hva_identity_map_base().wrapping_add(base_addr as usize);
    let delta = (hva_base as u64).wrapping_sub(preferred_base);

    // Collect and validate all Dir64 relocation targets inside a scoped shared
    // borrow that ends strictly before any protected relocation write occurs.
    let (dir64_rvas, entry_point_rva) = {
        // SAFETY: `fill_protected` initialized all `size_of_image` bytes at
        // `dst_base`; caller guarantees single-allocation raw provenance and no
        // concurrent writers during this scoped read-only borrow.
        let mapped_slice =
            unsafe { slice::from_raw_parts(dst_base.cast_const(), size_of_image) };
        let mapped_img = ImageRef::from_bytes(mapped_slice)
            .ok_or_else(|| log_aborted("map:mapped_from_bytes", file_bytes))?;
        let ep_rva = mapped_img.entry_point_rva() as usize;
        if ep_rva == 0 || ep_rva >= size_of_image {
            return Err(log_aborted("map:mapped_ep_bounds", file_bytes));
        }

        if let Some(reloc_dir) = mapped_img.data_directory(DataDirectory::BASERELOC_INDEX) {
            if reloc_dir.used() {
                let dir_end = (reloc_dir.virtual_address as usize)
                    .checked_add(reloc_dir.size as usize)
                    .ok_or_else(|| log_aborted("map:reloc_dir_overflow", file_bytes))?;
                if dir_end > size_of_image {
                    return Err(log_aborted("map:reloc_dir_bounds", file_bytes));
                }
            }
        }

        let mut rvas: Vec<usize> = Vec::new();
        for reloc_res in mapped_img.relocs() {
            let reloc = reloc_res
                .map_err(|_| log_aborted("map:reloc_parse_err", file_bytes))?;
            if reloc.reloc_type != RelocType::Dir64 {
                continue;
            }
            let rva = reloc.rva as usize;
            let end = rva
                .checked_add(size_of::<u64>())
                .ok_or_else(|| log_aborted("map:reloc_rva_overflow", file_bytes))?;
            if end > size_of_image {
                return Err(log_aborted("map:reloc_rva_bounds", file_bytes));
            }
            rvas.try_reserve(1)
                .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
            rvas.push(rva);
        }

        (rvas, ep_rva)
    };

    for rva in dir64_rvas {
        // SAFETY: `rva + size_of::<u64>() <= size_of_image` was validated above
        // and the scoped `&[u8]` borrow over `dst_base` has ended.
        let target_ptr = unsafe { dst_base.add(rva) };
        let mut raw_bytes = [0u8; size_of::<u64>()];
        let mut i = 0usize;
        while i < size_of::<u64>() {
            // SAFETY: `target_ptr.add(i)` stays within the initialized mapped
            // image; byte-by-byte volatile reads are unaligned-safe and form no
            // Rust references over `dst_base`.
            raw_bytes[i] = unsafe { ptr::read_volatile(target_ptr.add(i)) };
            i += 1;
        }
        let patched_bytes = u64::from_le_bytes(raw_bytes)
            .wrapping_add(delta)
            .to_le_bytes();
        write_protected(target_ptr, patched_bytes.as_ptr(), patched_bytes.len());
    }

    Ok(hva_base.wrapping_add(entry_point_rva))
}

/// Injectable orchestration core for [`load_from_disk`] (`hva.cpp:77-89`).
///
/// Publishes the relocated entry point via `publish_entry_point` ONLY when both
/// `read_payload` and `alloc_and_map` succeed; otherwise returns the error
/// status (converting any non-error `Err` to [`EfiStatus::ABORTED`]) without
/// publishing.
pub fn load_from_disk_with(
    read_payload: impl FnOnce() -> Result<Vec<u8>, EfiStatus>,
    alloc_and_map: impl FnOnce(&[u8]) -> Result<usize, EfiStatus>,
    publish_entry_point: impl FnOnce(usize),
) -> EfiStatus {
    let file_buf = match read_payload() {
        Ok(buf) => buf,
        Err(stat) => {
            return if stat.is_error() {
                if stat == EfiStatus::ABORTED {
                    log_aborted("load:read_payload_aborted", &[]);
                }
                stat
            } else {
                log_aborted("load:read_payload_non_error", &[])
            };
        }
    };

    let ep = match alloc_and_map(&file_buf) {
        Ok(ep) => ep,
        Err(stat) => {
            return if stat.is_error() {
                stat
            } else {
                log_aborted("load:alloc_and_map_non_error", &file_buf)
            };
        }
    };

    publish_entry_point(ep);
    EfiStatus::SUCCESS
}

/// Reads `hyperv-attachment.dll` from the boot volume, maps and relocates it
/// into the `EfiRuntimeServicesData` heap targeting the PML4\[255\] identity
/// map, and publishes its relocated entry point into [`HVA_ENTRY_POINT`]
/// (`hva::load_from_disk` in `hva.cpp:77-89`).
///
/// # Safety
/// - Must be called in single-core BSP UEFI Boot Services context (strictly
///   before `ExitBootServices`) after `efi::boot::find_boot_info()` and
///   `mem::init_with(...)` have succeeded.
/// - Physical addresses returned by `mem::heap::alloc_page_aligned` must be
///   identity-mapped writable RAM in the active Boot Services address space.
/// - All [`crate::arch::fill_protected`] and [`crate::arch::write_protected`]
///   CPL 0 `CR0.WP` preconditions must hold on the current logical processor.
/// - No concurrent readers or writers of [`HVA_ENTRY_POINT`] or `mem::heap`
///   may execute during this call.
pub unsafe fn load_from_disk() -> EfiStatus {
    load_from_disk_with(
        read_payload,
        |file_bytes| {
            // SAFETY: Caller guarantees pre-ExitBootServices single-core BSP
            // context with identity-mapped runtime heap memory and CPL 0
            // `CR0.WP` preconditions for `fill_protected` / `write_protected`.
            unsafe {
                alloc_and_map_with(
                    file_bytes,
                    alloc_from_heap,
                    |phys, _len| crate::mem::page_tables::map_phys::<u8>(phys),
                    |dst, val, len| crate::arch::fill_protected(dst, val, len),
                    |dst, src, len| crate::arch::write_protected(dst, src, len),
                )
            }
        },
        |ep| {
            // SAFETY: Caller guarantees exclusive single-core BSP access to
            // `HVA_ENTRY_POINT`.
            unsafe {
                ptr::write(HVA_ENTRY_POINT.get(), ep);
            }
        },
    )
}

/// Injectable core for [`call_entry_point`] returning `null_mut()` when
/// `ep_addr == 0` without invoking `invoke`.
#[must_use]
#[inline]
pub fn call_entry_point_with(
    ep_addr: usize,
    bi: &BootInfo,
    invoke: impl FnOnce(usize, *const BootInfo) -> *mut u8,
) -> *mut u8 {
    if ep_addr == 0 {
        return ptr::null_mut();
    }
    invoke(ep_addr, ptr::from_ref(bi))
}

/// Invokes the published `hyperv-attachment` entry point with `bi` and returns
/// the VMEXIT handler detour address (`hva::call_entry_point` in
/// `hva.cpp:91-100`).
///
/// Fail-closed null check: returns `core::ptr::null_mut()` without jumping if
/// [`HVA_ENTRY_POINT`] is `0`.
///
/// Post-`ExitBootServices` safe (performs zero Boot Services calls, zero
/// `alloc`, and zero `ConOut` accesses).
///
/// # Safety
/// - If [`entry_point_addr()`] is non-zero, it must point to a valid, mapped,
///   executable Win64-ABI [`EntryPointFn`] in the active address space (i.e.,
///   the PML4\[255\] identity map has been inserted into the active `CR3`).
/// - Caller must uphold all `hyperv-attachment` `entry_point` preconditions for
///   `bi` and execute single-core on the BSP with no concurrent mutations to
///   [`HVA_ENTRY_POINT`].
#[must_use]
pub unsafe fn call_entry_point(bi: &BootInfo) -> *mut u8 {
    call_entry_point_with(entry_point_addr(), bi, |ep_addr, bi_ptr| {
        #[cfg(feature = "no-attach-start")]
        {
            let _ = (ep_addr, bi_ptr);
            #[cfg(target_os = "uefi")]
            // SAFETY: `call_entry_point` executes post-ExitBootServices at
            // CPL 0 where UEFI `ConOut` is unavailable; write directly to COM1
            // matching `hvloader::com1_write_bytes`.
            unsafe {
                crate::hvloader::com1_write_bytes(
                    b"ib-payload: attachment loaded, not started\r\n",
                );
            }
            ptr::null_mut()
        }
        #[cfg(not(feature = "no-attach-start"))]
        {
            #[cfg(target_os = "uefi")]
            // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
            unsafe {
                crate::hvloader::com1_write_hex_line(b"ib-payload: hva calling entry = ", ep_addr);
            }
            let ep_ptr: *const () = ptr::with_exposed_provenance(ep_addr);
            // SAFETY: `ep_addr` is non-zero (checked by `call_entry_point_with`);
            // caller guarantees `HVA_ENTRY_POINT` holds a valid, mapped, executable
            // Win64-ABI `EntryPointFn` address and `size_of::<*const ()>() ==
            // size_of::<EntryPointFn>()` is asserted at compile time.
            let ep: EntryPointFn =
                unsafe { core::mem::transmute::<*const (), EntryPointFn>(ep_ptr) };
            #[cfg(feature = "debug-markers")]
            crate::efi::queue_stage(0x41);
            // SAFETY: Forwarded from caller's `call_entry_point` contract; `bi_ptr`
            // points to a live, initialized `BootInfo`.
            let ret = unsafe { ep(bi_ptr) };
            #[cfg(feature = "debug-markers")]
            crate::efi::queue_stage(0x42);
            #[cfg(target_os = "uefi")]
            // SAFETY: Post-ExitBootServices CPL 0 COM1 diagnostic log.
            unsafe {
                crate::hvloader::com1_write_hex_line(
                    b"ib-payload: hva entry returned = ",
                    ret.addr(),
                );
            }
            ret
        }
    })
}

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<*const ()>() == 8);
    assert!(size_of::<EntryPointFn>() == 8);
    assert!(align_of::<EntryPointFn>() == 8);
    assert!(size_of::<Option<EntryPointFn>>() == 8);
    assert!(size_of::<BootInfo>() == 96);
    assert!(align_of::<BootInfo>() == 8);
    assert!(hva_identity_map_base() == 0x0000_7F80_0000_0000);
    assert!(HVA_IDENTITY_MAP_LIMIT == 0x0000_0080_0000_0000);

    let std_ascii = b"\\efi\\microsoft\\boot\\hyperv-attachment.dll";
    assert!(HVA_PATH_STANDARD.len() == std_ascii.len() + 1);
    assert!(HVA_PATH_STANDARD[std_ascii.len()] == 0);
    let mut i = 0usize;
    while i < std_ascii.len() {
        assert!(HVA_PATH_STANDARD[i] == std_ascii[i] as u16);
        i += 1;
    }

    let standalone_ascii = b"\\EFI\\hyper-reV\\hyperv-attachment.dll";
    assert!(HVA_PATH_STANDALONE.len() == standalone_ascii.len() + 1);
    assert!(HVA_PATH_STANDALONE[standalone_ascii.len()] == 0);
    let mut j = 0usize;
    while j < standalone_ascii.len() {
        assert!(HVA_PATH_STANDALONE[j] == standalone_ascii[j] as u16);
        j += 1;
    }

    let ib_ascii = b"\\ib-hva.dll";
    assert!(HVA_PATH_IB_PAYLOAD.len() == ib_ascii.len() + 1);
    assert!(HVA_PATH_IB_PAYLOAD[ib_ascii.len()] == 0);
    let mut k = 0usize;
    while k < ib_ascii.len() {
        assert!(HVA_PATH_IB_PAYLOAD[k] == ib_ascii[k] as u16);
        k += 1;
    }

    let (std_path, std_mode, std_attr, std_del) = payload_open_params(false);
    assert!(std_path.len() == HVA_PATH_STANDARD.len());
    assert!(std_mode == FileMode::ALL);
    assert!(std_attr == FileAttr::FILE_SYSTEM);
    assert!(std_del);

    let (sa_path, sa_mode, sa_attr, sa_del) = payload_open_params(true);
    assert!(sa_path.len() == HVA_PATH_STANDALONE.len());
    assert!(sa_mode == FileMode::READ);
    assert!(sa_attr == FileAttr::FILE_SYSTEM);
    assert!(!sa_del);

    let (ib_path, ib_mode, ib_attr, ib_del) =
        payload_open_params_for_mode(PayloadMode::IbPayload);
    assert!(ib_path.len() == HVA_PATH_IB_PAYLOAD.len());
    assert!(ib_mode == FileMode::ALL);
    assert!(ib_attr == FileAttr::FILE_SYSTEM);
    assert!(ib_del);

    let (active_path, _, _, _) = payload_open_params_for_mode(ACTIVE_PAYLOAD_MODE);
    assert!(HVA_PATH.len() == active_path.len());
    let mut m = 0usize;
    while m < HVA_PATH.len() {
        assert!(HVA_PATH[m] == active_path[m]);
        m += 1;
    }
};

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::cell::{Cell, RefCell};
    use self::std::sync::{Mutex, MutexGuard};
    use alloc::vec;
    use core::ffi::c_void;
    use core::mem::offset_of;

    use pe::{
        DosHeader, FileHeader, OptionalHeader64, RelocBlock, RelocEntry, SectionCharacteristics,
    };
    use shared::boot_info::PhysRange;

    use crate::efi::{file_info, raw};

    use super::*;

    static HVA_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct HvaTestGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl HvaTestGuard {
        fn acquire() -> Self {
            let lock = HVA_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: `lock` exclusively serializes all host tests touching
            // `HVA_ENTRY_POINT`.
            unsafe {
                ptr::write(HVA_ENTRY_POINT.get(), 0);
            }
            Self { _lock: lock }
        }
    }

    impl Drop for HvaTestGuard {
        fn drop(&mut self) {
            // SAFETY: `self._lock` remains held until after `Drop::drop`.
            unsafe {
                ptr::write(HVA_ENTRY_POINT.get(), 0);
            }
        }
    }

    #[repr(align(4096))]
    struct AlignedPages<const N: usize>(UnsafeCell<[u8; N]>);

    impl<const N: usize> AlignedPages<N> {
        const fn filled(byte: u8) -> Self {
            Self(UnsafeCell::new([byte; N]))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn snapshot(&self) -> [u8; N] {
            let mut out = [0u8; N];
            let base = self.as_mut_ptr().cast_const();
            let mut i = 0usize;
            while i < N {
                // SAFETY: `self.0` is a live initialized `[u8; N]` accessed
                // solely through raw pointers derived from `UnsafeCell::get`.
                out[i] = unsafe { ptr::read(base.add(i)) };
                i += 1;
            }
            out
        }
    }

    #[repr(align(8))]
    struct AlignedBytes<const N: usize>([u8; N]);

    fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn read_u64_le(buf: &[u8], off: usize) -> u64 {
        u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ])
    }

    struct TestPeConfig {
        lfanew: usize,
        image_base: u64,
        entry_point_rva: u32,
        size_of_image: u32,
        size_of_headers: u32,
        reloc_entries: Vec<(u32, Vec<u16>)>,
        include_reloc_dir: bool,
    }

    /// Builds a valid PE32+ file image with:
    /// - `.text`  VA `0x1000`, raw off `0x0400`, raw size `0x0200`, virt size `0x0200`
    /// - `.data`  VA `0x2000`, raw off `0x0600`, raw size `0x0100`, virt size `0x0800`
    ///   (virtual tail `[0x2100..0x2800)` must be zeroed by `fill_protected`)
    /// - `.bss`   VA `0x3000`, raw off `0x0000`, raw size `0x0000`, virt size `0x0400`
    ///   (zero raw bytes: skipped by section copy, zeroed by `fill_protected`)
    /// - `.reloc` VA `0x4000`, raw off `0x0700`, raw size `0x0200`, virt size `0x0200`
    /// Total file size: `0x0900`; default `size_of_image`: `0x5000`.
    fn build_test_pe(cfg: &TestPeConfig) -> Vec<u8> {
        let mut buf = vec![0u8; 0x0900];

        // DOS header
        write_u16_le(&mut buf, 0x00, DosHeader::DOS_MAGIC);
        write_u32_le(&mut buf, 0x3C, cfg.lfanew as u32);

        // NT signature + FileHeader (20B) + OptionalHeader64 (0xF0 = 240B)
        let nt = cfg.lfanew;
        write_u32_le(&mut buf, nt, NtHeaders::NT_SIGNATURE);
        let fh = nt + NtHeaders::FILE_HEADER_OFFSET;
        write_u16_le(&mut buf, fh, FileHeader::MACHINE_X64);
        write_u16_le(&mut buf, fh + 2, 4); // number_of_sections
        write_u16_le(&mut buf, fh + 16, size_of::<OptionalHeader64>() as u16);

        let opt = nt + NtHeaders::OPTIONAL_HEADER_OFFSET;
        write_u16_le(&mut buf, opt, OptionalHeader64::HDR64_MAGIC);
        write_u32_le(&mut buf, opt + 0x10, cfg.entry_point_rva);
        write_u64_le(&mut buf, opt + 0x18, cfg.image_base);
        write_u32_le(&mut buf, opt + 0x20, 0x1000); // section_alignment
        write_u32_le(&mut buf, opt + 0x24, 0x0200); // file_alignment
        write_u32_le(&mut buf, opt + 0x38, cfg.size_of_image);
        write_u32_le(&mut buf, opt + 0x3C, cfg.size_of_headers);
        write_u32_le(&mut buf, opt + 0x6C, DataDirectory::COUNT as u32);

        // Build relocation stream in `.reloc` (raw off 0x0700, VA 0x4000)
        let mut reloc_cursor = 0x0700usize;
        for (page_rva, raw_entries) in &cfg.reloc_entries {
            let block_size = (RelocBlock::SIZE + raw_entries.len() * 2) as u32;
            write_u32_le(&mut buf, reloc_cursor, *page_rva);
            write_u32_le(&mut buf, reloc_cursor + 4, block_size);
            reloc_cursor += RelocBlock::SIZE;
            for &entry in raw_entries {
                write_u16_le(&mut buf, reloc_cursor, entry);
                reloc_cursor += 2;
            }
        }
        let reloc_total_size = (reloc_cursor - 0x0700) as u32;
        if cfg.include_reloc_dir && reloc_total_size > 0 {
            let basereloc_off = opt + OptionalHeader64::FIXED_SIZE + DataDirectory::BASERELOC_INDEX * 8;
            write_u32_le(&mut buf, basereloc_off, 0x4000);
            write_u32_le(&mut buf, basereloc_off + 4, reloc_total_size);
        }

        // Section table immediately after NT headers
        let sec_base = opt + size_of::<OptionalHeader64>();
        let write_sec = |b: &mut [u8],
                         idx: usize,
                         name: &[u8; 8],
                         vsize: u32,
                         va: u32,
                         rsize: u32,
                         rptr: u32,
                         chars: u32| {
            let s = sec_base + idx * SectionHeader::SIZE;
            b[s..s + 8].copy_from_slice(name);
            write_u32_le(b, s + 8, vsize);
            write_u32_le(b, s + 12, va);
            write_u32_le(b, s + 16, rsize);
            write_u32_le(b, s + 20, rptr);
            write_u32_le(b, s + 36, chars);
        };

        write_sec(
            &mut buf,
            0,
            b".text\0\0\0",
            0x0200,
            0x1000,
            0x0200,
            0x0400,
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
        );
        write_sec(
            &mut buf,
            1,
            b".data\0\0\0",
            0x0800,
            0x2000,
            0x0100,
            0x0600,
            SectionCharacteristics::CNT_INIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_WRITE,
        );
        write_sec(
            &mut buf,
            2,
            b".bss\0\0\0\0",
            0x0400,
            0x3000,
            0x0000,
            0x0000,
            SectionCharacteristics::CNT_UNINIT_DATA
                | SectionCharacteristics::MEM_READ
                | SectionCharacteristics::MEM_WRITE,
        );
        write_sec(
            &mut buf,
            3,
            b".reloc\0\0",
            0x0200,
            0x4000,
            0x0200,
            0x0700,
            SectionCharacteristics::CNT_INIT_DATA | SectionCharacteristics::MEM_READ,
        );

        // Seed recognizable bytes in `.text` and `.data`
        buf[0x0400] = 0x48;
        buf[0x0401] = 0x89;
        buf[0x0402] = 0xC8;
        buf[0x0403] = 0xC3;

        // Aligned Dir64 target at `.data + 0x08` (RVA 0x2008)
        write_u64_le(&mut buf, 0x0608, cfg.image_base.wrapping_add(0x1120));
        // Odd-offset unaligned Dir64 target at `.data + 0x13` (RVA 0x2013)
        write_u64_le(&mut buf, 0x0613, cfg.image_base.wrapping_add(0x2233));
        // Non-Dir64 (HighLow) target at `.data + 0x40` (RVA 0x2040) - must stay untouched
        write_u64_le(&mut buf, 0x0640, 0x1122_3344_5566_7788);
        // Trailing `.reloc` boundary Dir64 target at RVA `0x4FF8` (written via `.reloc` tail if mapped)
        // Here `.reloc` raw size is 0x200 (`0x4000..0x4200`), so test exact-end RVA `0x4FF8` in zeroed image tail.

        buf
    }

    fn default_valid_pe_cfg() -> TestPeConfig {
        TestPeConfig {
            lfanew: 0x40,
            image_base: 0x0000_0001_4000_0000,
            entry_point_rva: 0x1000,
            size_of_image: 0x5000,
            size_of_headers: 0x0400,
            reloc_entries: vec![
                (
                    0x2000,
                    vec![
                        RelocEntry::new(RelocType::Absolute, 0x000).raw(),
                        RelocEntry::new(RelocType::Dir64, 0x008).raw(),
                        RelocEntry::new(RelocType::HighLow, 0x040).raw(),
                        RelocEntry::new(RelocType::Dir64, 0x013).raw(),
                    ],
                ),
                (
                    0x4000,
                    vec![
                        // Exact final 8 bytes of the 0x5000-byte image (`0x4FF8..0x5000`)
                        RelocEntry::new(RelocType::Dir64, 0xFF8).raw(),
                        RelocEntry::new(RelocType::Absolute, 0x000).raw(),
                    ],
                ),
            ],
            include_reloc_dir: true,
        }
    }

    unsafe fn test_fill_raw(dst: *mut u8, val: u8, len: usize) {
        let mut i = 0usize;
        while i < len {
            // SAFETY: Test harness passes in-bounds raw `AlignedPages` pointers.
            unsafe {
                ptr::write_volatile(dst.add(i), val);
            }
            i += 1;
        }
    }

    unsafe fn test_write_raw(dst: *mut u8, src: *const u8, len: usize) {
        let mut i = 0usize;
        while i < len {
            // SAFETY: Test harness passes in-bounds raw pointers over initialized src / writable dst.
            unsafe {
                let b = ptr::read_volatile(src.add(i));
                ptr::write_volatile(dst.add(i), b);
            }
            i += 1;
        }
    }

    #[repr(C)]
    struct MockEfiFile {
        protocol: raw::FileProtocol,
        payload: Vec<u8>,
        read_pos: usize,
        read_status: EfiStatus,
        delete_status: EfiStatus,
        read_calls: usize,
        delete_calls: usize,
        close_calls: usize,
    }

    unsafe extern "efiapi" fn mock_efi_get_info(
        this: *mut raw::FileProtocol,
        info_type: *const raw::Guid,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus {
        let mock_ptr = this.cast::<MockEfiFile>();
        // SAFETY: `info_type` points to `FILE_INFO_GUID`.
        assert_eq!(unsafe { ptr::read(info_type) }, raw::FILE_INFO_GUID);

        let required = file_info::MIN_RECORD_SIZE;
        // SAFETY: `buffer_size` is a valid caller out-pointer.
        let cap = unsafe { ptr::read(buffer_size) };
        if buffer.is_null() || cap < required {
            // SAFETY: `buffer_size` is a valid caller out-pointer.
            unsafe {
                ptr::write(buffer_size, required);
            }
            return EfiStatus::BUFFER_TOO_SMALL;
        }

        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0; `payload`
        // is initialized and immutable during this call.
        let payload_len = unsafe { (&*ptr::addr_of!((*mock_ptr).payload)).len() };
        let mut rec = [0u8; file_info::MIN_RECORD_SIZE];
        write_u64_le(&mut rec, 0, required as u64);
        write_u64_le(&mut rec, 8, payload_len as u64);
        // Bytes [80..82] are already `[0, 0]` (UTF-16LE NUL file name).
        // SAFETY: `buffer` has at least `required` writable bytes.
        unsafe {
            ptr::copy_nonoverlapping(rec.as_ptr(), buffer.cast::<u8>(), required);
            ptr::write(buffer_size, required);
        }
        EfiStatus::SUCCESS
    }

    unsafe extern "efiapi" fn mock_efi_read(
        this: *mut raw::FileProtocol,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus {
        let mock_ptr = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        unsafe {
            *ptr::addr_of_mut!((*mock_ptr).read_calls) += 1;
            let stat = ptr::addr_of!((*mock_ptr).read_status).read();
            if !stat.is_ok() {
                return stat;
            }
            let payload_ref = &*ptr::addr_of!((*mock_ptr).payload);
            let pos_ptr = ptr::addr_of_mut!((*mock_ptr).read_pos);
            let pos = ptr::read(pos_ptr);
            let avail = payload_ref.len().saturating_sub(pos);
            let cap = ptr::read(buffer_size);
            let n = cap.min(avail);
            if n > 0 {
                ptr::copy_nonoverlapping(payload_ref.as_ptr().add(pos), buffer.cast::<u8>(), n);
                ptr::write(pos_ptr, pos + n);
            }
            ptr::write(buffer_size, n);
            EfiStatus::SUCCESS
        }
    }

    unsafe extern "efiapi" fn mock_efi_delete(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock_ptr = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        unsafe {
            *ptr::addr_of_mut!((*mock_ptr).delete_calls) += 1;
            ptr::addr_of!((*mock_ptr).delete_status).read()
        }
    }

    unsafe extern "efiapi" fn mock_efi_close(this: *mut raw::FileProtocol) -> EfiStatus {
        let mock_ptr = this.cast::<MockEfiFile>();
        // SAFETY: `this` points to `MockEfiFile.protocol` at offset 0.
        unsafe {
            *ptr::addr_of_mut!((*mock_ptr).close_calls) += 1;
        }
        EfiStatus::SUCCESS
    }

    fn make_mock_efi_file(payload: Vec<u8>, read_status: EfiStatus) -> UnsafeCell<MockEfiFile> {
        let mut proto = raw::FileProtocol::stub();
        proto.get_info = mock_efi_get_info;
        proto.read = mock_efi_read;
        proto.delete = mock_efi_delete;
        proto.close = mock_efi_close;
        UnsafeCell::new(MockEfiFile {
            protocol: proto,
            payload,
            read_pos: 0,
            read_status,
            delete_status: EfiStatus::SUCCESS,
            read_calls: 0,
            delete_calls: 0,
            close_calls: 0,
        })
    }

    #[test]
    fn paths_constants_and_abi_layout() {
        let expected_std: Vec<u16> = "\\efi\\microsoft\\boot\\hyperv-attachment.dll\0"
            .encode_utf16()
            .collect();
        let expected_standalone: Vec<u16> = "\\EFI\\hyper-reV\\hyperv-attachment.dll\0"
            .encode_utf16()
            .collect();

        assert_eq!(HVA_PATH_STANDARD, expected_std.as_slice());
        assert_eq!(HVA_PATH_STANDARD.len(), 42);
        assert_eq!(HVA_PATH_STANDARD.last().copied(), Some(0));

        assert_eq!(HVA_PATH_STANDALONE, expected_standalone.as_slice());
        assert_eq!(HVA_PATH_STANDALONE.len(), 37);
        assert_eq!(HVA_PATH_STANDALONE.last().copied(), Some(0));

        assert_eq!(
            payload_open_params(false),
            (HVA_PATH_STANDARD, FileMode::ALL, FileAttr::FILE_SYSTEM, true)
        );
        assert_eq!(
            payload_open_params(true),
            (
                HVA_PATH_STANDALONE,
                FileMode::READ,
                FileAttr::FILE_SYSTEM,
                false
            )
        );

        #[cfg(feature = "standalone-boot")]
        assert_eq!(HVA_PATH, HVA_PATH_STANDALONE);
        #[cfg(all(feature = "ib-payload", not(feature = "standalone-boot")))]
        assert_eq!(HVA_PATH, HVA_PATH_IB_PAYLOAD);
        #[cfg(not(any(feature = "standalone-boot", feature = "ib-payload")))]
        assert_eq!(HVA_PATH, HVA_PATH_STANDARD);

        assert_eq!(size_of::<EntryPointFn>(), 8);
        assert_eq!(align_of::<EntryPointFn>(), 8);
        assert_eq!(size_of::<Option<EntryPointFn>>(), 8);
        assert_eq!(size_of::<BootInfo>(), 96);
        assert_eq!(hva_identity_map_base(), 0x0000_7F80_0000_0000);
    }

    #[test]
    fn read_payload_standard_and_standalone_file_lifecycle() {
        assert_eq!(offset_of!(MockEfiFile, protocol), 0);

        struct DropTag<'a> {
            id: u32,
            drop_event: &'static str,
            events: &'a RefCell<Vec<&'static str>>,
        }
        impl Drop for DropTag<'_> {
            fn drop(&mut self) {
                self.events.borrow_mut().push(self.drop_event);
            }
        }

        // 1. Standard mode: probes HVA_PATH_STANDARD with FileMode::READ, closes probe,
        //    reopens with FileMode::ALL, reads, then deletes.
        let events = RefCell::new(Vec::<&'static str>::new());
        let seen_opens = RefCell::new(Vec::<(&'static [u16], u64, u64)>::new());
        let res = read_payload_with(
            false,
            |path, mode, attr| {
                seen_opens.borrow_mut().push((path, mode, attr));
                if seen_opens.borrow().len() == 1 {
                    events.borrow_mut().push("probe_open");
                    Ok(DropTag {
                        id: 41,
                        drop_event: "probe_close",
                        events: &events,
                    })
                } else {
                    events.borrow_mut().push("open");
                    Ok(DropTag {
                        id: 42,
                        drop_event: "rw_drop",
                        events: &events,
                    })
                }
            },
            |handle| {
                assert_eq!(handle.id, 42);
                events.borrow_mut().push("read");
                Ok(vec![0x4D, 0x5A, 0x90])
            },
            |handle| {
                assert_eq!(handle.id, 42);
                events.borrow_mut().push("delete");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(res, Ok(vec![0x4D, 0x5A, 0x90]));
        assert_eq!(
            *seen_opens.borrow(),
            [
                (HVA_PATH_STANDARD, FileMode::READ, FileAttr::FILE_SYSTEM),
                (HVA_PATH_STANDARD, FileMode::ALL, FileAttr::FILE_SYSTEM),
            ]
        );
        assert_eq!(
            *events.borrow(),
            ["probe_open", "probe_close", "open", "read", "delete", "rw_drop"]
        );

        // 2. Standard mode with read failure STILL deletes opened handle and returns read error.
        let events_err = RefCell::new(Vec::<&'static str>::new());
        let open_count_err = Cell::new(0usize);
        let res_err = read_payload_with(
            false,
            |_, mode, _| {
                let n = open_count_err.get();
                open_count_err.set(n + 1);
                if n == 0 {
                    assert_eq!(mode, FileMode::READ);
                    events_err.borrow_mut().push("probe_open");
                    Ok(6u32)
                } else {
                    assert_eq!(mode, FileMode::ALL);
                    events_err.borrow_mut().push("open");
                    Ok(7u32)
                }
            },
            |handle| {
                assert_eq!(*handle, 7);
                events_err.borrow_mut().push("read");
                Err(raw::EFI_DEVICE_ERROR)
            },
            |handle| {
                assert_eq!(*handle, 7);
                events_err.borrow_mut().push("delete");
                EfiStatus::ABORTED // delete status must not overwrite read error
            },
        );
        assert_eq!(res_err, Err(raw::EFI_DEVICE_ERROR));
        assert_eq!(*events_err.borrow(), ["probe_open", "open", "read", "delete"]);

        // 3. Probe open failure returns immediately without attempting FileMode::ALL (never creates),
        //    and skips read and delete.
        let events_open_err = RefCell::new(Vec::<&'static str>::new());
        let seen_err_opens = RefCell::new(Vec::<(&'static [u16], u64, u64)>::new());
        let res_open_err: Result<Vec<u8>, EfiStatus> = read_payload_with(
            false,
            |path, mode, attr| {
                seen_err_opens.borrow_mut().push((path, mode, attr));
                events_open_err.borrow_mut().push("probe_open");
                Err(EfiStatus::NOT_FOUND)
            },
            |_: &u32| {
                events_open_err.borrow_mut().push("read");
                Ok(Vec::new())
            },
            |_: &mut u32| {
                events_open_err.borrow_mut().push("delete");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(res_open_err, Err(EfiStatus::NOT_FOUND));
        assert_eq!(
            *seen_err_opens.borrow(),
            [(HVA_PATH_STANDARD, FileMode::READ, FileAttr::FILE_SYSTEM)]
        );
        assert_eq!(*events_open_err.borrow(), ["probe_open"]);

        // 3b. Reopen failure after probe closes probe and skips read and delete.
        const WRITE_PROTECTED: EfiStatus = EfiStatus::from_raw((1usize << (usize::BITS - 1)) | 8);
        let events_reopen_err = RefCell::new(Vec::<&'static str>::new());
        let reopen_calls = Cell::new(0usize);
        let res_reopen_err: Result<Vec<u8>, EfiStatus> = read_payload_with(
            false,
            |_, mode, _| {
                let n = reopen_calls.get();
                reopen_calls.set(n + 1);
                if n == 0 {
                    assert_eq!(mode, FileMode::READ);
                    events_reopen_err.borrow_mut().push("probe_open");
                    Ok(DropTag {
                        id: 1,
                        drop_event: "probe_close",
                        events: &events_reopen_err,
                    })
                } else {
                    assert_eq!(mode, FileMode::ALL);
                    events_reopen_err.borrow_mut().push("open_err");
                    Err(WRITE_PROTECTED)
                }
            },
            |_: &DropTag<'_>| {
                events_reopen_err.borrow_mut().push("read");
                Ok(Vec::new())
            },
            |_: &mut DropTag<'_>| {
                events_reopen_err.borrow_mut().push("delete");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(res_reopen_err, Err(WRITE_PROTECTED));
        assert_eq!(
            *events_reopen_err.borrow(),
            ["probe_open", "probe_close", "open_err"]
        );

        // 4. Standalone mode: opens HVA_PATH_STANDALONE once with FileMode::READ, never deletes.
        let events_sa = RefCell::new(Vec::<&'static str>::new());
        let seen_sa_opens = RefCell::new(Vec::<(&'static [u16], u64, u64)>::new());
        let res_sa = read_payload_with(
            true,
            |path, mode, attr| {
                seen_sa_opens.borrow_mut().push((path, mode, attr));
                events_sa.borrow_mut().push("open");
                Ok(99u32)
            },
            |handle| {
                assert_eq!(*handle, 99);
                events_sa.borrow_mut().push("read");
                Ok(vec![0xDE, 0xAD])
            },
            |_| {
                events_sa.borrow_mut().push("delete");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(res_sa, Ok(vec![0xDE, 0xAD]));
        assert_eq!(
            *seen_sa_opens.borrow(),
            [(HVA_PATH_STANDALONE, FileMode::READ, FileAttr::FILE_SYSTEM)]
        );
        assert_eq!(*events_sa.borrow(), ["open", "read"]);

        // 5. Real `efi::file::File` integration with mock `FileProtocol` vtable:
        //    Standard mode closes probe BEFORE reopening with FileMode::ALL, then calls
        //    `Delete` (0 `Close` on rw handle); standalone mode calls `Close` on Drop (0 `Delete`).
        let mock_std_probe = make_mock_efi_file(vec![1, 2, 3, 4, 5], EfiStatus::SUCCESS);
        let mock_std = make_mock_efi_file(vec![1, 2, 3, 4, 5], EfiStatus::SUCCESS);
        let std_open_step = Cell::new(0usize);
        let std_bytes = read_payload_with(
            false,
            |path, mode, attr| {
                assert_eq!(path, HVA_PATH_STANDARD);
                assert_eq!(attr, FileAttr::FILE_SYSTEM);
                let step = std_open_step.get();
                std_open_step.set(step + 1);
                if step == 0 {
                    assert_eq!(mode, FileMode::READ);
                    // SAFETY: `mock_std_probe` outlives `File`; `protocol` is at offset 0.
                    Ok(unsafe { File::from_raw(mock_std_probe.get().cast::<raw::FileProtocol>()) })
                } else {
                    assert_eq!(mode, FileMode::ALL);
                    // Probe handle must already be closed before reopening for write+delete.
                    // SAFETY: `probe` was already dropped before this second open.
                    unsafe {
                        assert_eq!(ptr::addr_of!((*mock_std_probe.get()).close_calls).read(), 1);
                        assert_eq!(ptr::addr_of!((*mock_std_probe.get()).read_calls).read(), 0);
                        assert_eq!(ptr::addr_of!((*mock_std_probe.get()).delete_calls).read(), 0);
                    }
                    // SAFETY: `mock_std` outlives `File`; `protocol` is at offset 0.
                    Ok(unsafe { File::from_raw(mock_std.get().cast::<raw::FileProtocol>()) })
                }
            },
            File::read_all,
            File::delete,
        );
        assert_eq!(std_open_step.get(), 2);
        assert_eq!(std_bytes, Ok(vec![1, 2, 3, 4, 5]));
        // SAFETY: `File` dropped; no live raw references remain.
        unsafe {
            assert_eq!(ptr::addr_of!((*mock_std_probe.get()).read_calls).read(), 0);
            assert_eq!(ptr::addr_of!((*mock_std_probe.get()).delete_calls).read(), 0);
            assert_eq!(ptr::addr_of!((*mock_std_probe.get()).close_calls).read(), 1);
            assert_eq!(ptr::addr_of!((*mock_std.get()).read_calls).read(), 2);
            assert_eq!(ptr::addr_of!((*mock_std.get()).delete_calls).read(), 1);
            assert_eq!(ptr::addr_of!((*mock_std.get()).close_calls).read(), 0);
        }

        let mock_sa = make_mock_efi_file(vec![9, 8, 7], EfiStatus::SUCCESS);
        let sa_bytes = read_payload_with(
            true,
            |path, mode, attr| {
                assert_eq!(path, HVA_PATH_STANDALONE);
                assert_eq!(mode, FileMode::READ);
                assert_eq!(attr, FileAttr::FILE_SYSTEM);
                // SAFETY: `mock_sa` outlives `File`; `protocol` is at offset 0.
                Ok(unsafe { File::from_raw(mock_sa.get().cast::<raw::FileProtocol>()) })
            },
            File::read_all,
            File::delete,
        );
        assert_eq!(sa_bytes, Ok(vec![9, 8, 7]));
        // SAFETY: `File` dropped; no live raw references remain.
        unsafe {
            assert_eq!(ptr::addr_of!((*mock_sa.get()).read_calls).read(), 2);
            assert_eq!(ptr::addr_of!((*mock_sa.get()).delete_calls).read(), 0);
            assert_eq!(ptr::addr_of!((*mock_sa.get()).close_calls).read(), 1);
        }
    }

    #[test]
    fn alloc_and_map_maps_sections_zeroes_tails_and_applies_dir64_relocs() {
        // Positive-delta case (hva_base > preferred image_base) with unaligned input slice & lfanew % 8 == 4.
        let mut cfg = default_valid_pe_cfg();
        cfg.lfanew = 0x44;
        let pe_vec = build_test_pe(&cfg);
        assert_eq!(pe_vec.len(), 0x0900);

        let mut unaligned_holder = AlignedBytes([0xEEu8; 0x0904]);
        unaligned_holder.0[1..1 + pe_vec.len()].copy_from_slice(&pe_vec);
        let unaligned_input = &unaligned_holder.0[1..1 + pe_vec.len()];
        assert_eq!(unaligned_input.as_ptr().addr() % 8, 1);

        // Allocate 6 pages (5 image pages + 1 trailing canary page), pre-poisoned with 0xCC.
        let backing = AlignedPages::<0x6000>::filled(0xCC);
        const SYNTH_PHYS: PhysAddr = 0x0000_0000_2400_0000;
        let expected_hva_base = hva_identity_map_base() + (SYNTH_PHYS as usize);
        let expected_delta = (expected_hva_base as u64).wrapping_sub(cfg.image_base);
        let expected_ep = expected_hva_base + (cfg.entry_point_rva as usize);

        let write_log = RefCell::new(Vec::<(&'static str, usize, usize)>::new());

        // SAFETY: `backing` is a live 4-KiB-aligned `UnsafeCell` of 0x6000 bytes
        // (>= `size_of_image` = 0x5000); all callbacks access in-bounds raw pointers.
        let ep_res = unsafe {
            alloc_and_map_with(
                unaligned_input,
                |size| {
                    assert_eq!(size, 0x5000);
                    Ok(SYNTH_PHYS)
                },
                |phys, len| {
                    assert_eq!(phys, SYNTH_PHYS);
                    assert_eq!(len, 0x5000);
                    backing.as_mut_ptr()
                },
                |dst, val, len| {
                    let off = dst.addr() - backing.as_mut_ptr().addr();
                    assert_eq!(val, 0);
                    write_log.borrow_mut().push(("fill", off, len));
                    test_fill_raw(dst, val, len);
                },
                |dst, src, len| {
                    let off = dst.addr() - backing.as_mut_ptr().addr();
                    write_log.borrow_mut().push(("write", off, len));
                    test_write_raw(dst, src, len);
                },
            )
        };
        assert_eq!(ep_res, Ok(expected_ep));

        // Verify exact protected-write order:
        // fill(0, 0x5000) -> headers(0, 0x400) -> .text(0x1000, 0x200) -> .data(0x2000, 0x100)
        // -> (.bss skipped!) -> .reloc(0x4000, 0x200) -> 3 Dir64 8-byte writes!
        assert_eq!(
            *write_log.borrow(),
            [
                ("fill", 0x0000, 0x5000),
                ("write", 0x0000, 0x0400),
                ("write", 0x1000, 0x0200),
                ("write", 0x2000, 0x0100),
                ("write", 0x4000, 0x0200),
                ("write", 0x2008, 8),
                ("write", 0x2013, 8),
                ("write", 0x4FF8, 8),
            ]
        );

        let snap = backing.snapshot();
        // Headers copied verbatim
        assert_eq!(&snap[0x0000..0x0400], &pe_vec[0x0000..0x0400]);
        // Inter-header/section gap zeroed (was 0xCC)
        assert!(snap[0x0400..0x1000].iter().all(|&b| b == 0));
        // `.text` copied verbatim
        assert_eq!(&snap[0x1000..0x1004], &[0x48, 0x89, 0xC8, 0xC3]);
        // `.data` virtual tail `[0x2100..0x2800)` and `.bss` `[0x3000..0x3400)` zeroed
        assert!(snap[0x2100..0x2800].iter().all(|&b| b == 0));
        assert!(snap[0x3000..0x3400].iter().all(|&b| b == 0));
        // Relocated aligned Dir64 at 0x2008
        assert_eq!(
            read_u64_le(&snap, 0x2008),
            (expected_hva_base as u64).wrapping_add(0x1120)
        );
        // Relocated odd-offset unaligned Dir64 at 0x2013
        assert_eq!(
            read_u64_le(&snap, 0x2013),
            (expected_hva_base as u64).wrapping_add(0x2233)
        );
        // HighLow entry at 0x2040 left completely untouched
        assert_eq!(read_u64_le(&snap, 0x2040), 0x1122_3344_5566_7788);
        // Final-8-byte boundary Dir64 at 0x4FF8 (was zeroed -> 0 + delta)
        assert_eq!(read_u64_le(&snap, 0x4FF8), expected_delta);
        // Trailing canary page `[0x5000..0x6000)` untouched (still 0xCC)
        assert!(snap[0x5000..0x6000].iter().all(|&b| b == 0xCC));

        // Negative / wrapping delta case (preferred high-canonical image_base > hva_base).
        let mut neg_cfg = default_valid_pe_cfg();
        neg_cfg.image_base = 0xFFFF_F800_1000_0000;
        let neg_pe = build_test_pe(&neg_cfg);
        let neg_backing = AlignedPages::<0x5000>::filled(0xAA);
        const NEG_PHYS: PhysAddr = 0x0000_0000_0010_0000;
        let neg_hva_base = hva_identity_map_base() + (NEG_PHYS as usize);
        let neg_delta = (neg_hva_base as u64).wrapping_sub(neg_cfg.image_base);
        assert!(neg_hva_base < (neg_cfg.image_base as usize));

        // SAFETY: `neg_backing` is a live 0x5000-byte `UnsafeCell`.
        let neg_res = unsafe {
            alloc_and_map_with(
                &neg_pe,
                |_| Ok(NEG_PHYS),
                |_, _| neg_backing.as_mut_ptr(),
                |dst, val, len| test_fill_raw(dst, val, len),
                |dst, src, len| test_write_raw(dst, src, len),
            )
        };
        assert_eq!(neg_res, Ok(neg_hva_base + 0x1000));
        let neg_snap = neg_backing.snapshot();
        assert_eq!(
            read_u64_le(&neg_snap, 0x2008),
            (neg_hva_base as u64).wrapping_add(0x1120)
        );
        assert_eq!(
            read_u64_le(&neg_snap, 0x2013),
            (neg_hva_base as u64).wrapping_add(0x2233)
        );
        assert_eq!(read_u64_le(&neg_snap, 0x4FF8), neg_delta);
    }

    #[test]
    fn alloc_and_map_rejects_malformed_pe_and_span_bounds_before_alloc() {
        let base_cfg = default_valid_pe_cfg();
        let valid_pe = build_test_pe(&base_cfg);

        // Positive control first: valid PE succeeds.
        let pos_backing = AlignedPages::<0x5000>::filled(0x55);
        // SAFETY: `pos_backing` backs 0x5000 bytes.
        assert!(
            unsafe {
                alloc_and_map_with(
                    &valid_pe,
                    |_| Ok(0x0010_0000),
                    |_, _| pos_backing.as_mut_ptr(),
                    |dst, val, len| test_fill_raw(dst, val, len),
                    |dst, src, len| test_write_raw(dst, src, len),
                )
            }
            .is_ok()
        );

        let expect_prealloc_abort = |bad_bytes: &[u8]| {
            let alloc_called = Cell::new(false);
            // SAFETY: Allocator is never expected to run; rejects before allocation.
            let res = unsafe {
                alloc_and_map_with(
                    bad_bytes,
                    |_| {
                        alloc_called.set(true);
                        Ok(0x0010_0000)
                    },
                    |_, _| ptr::null_mut(),
                    |_, _, _| panic!("fill must not run on invalid PE"),
                    |_, _, _| panic!("write must not run on invalid PE"),
                )
            };
            assert_eq!(res, Err(EfiStatus::ABORTED));
            assert!(!alloc_called.get());
        };

        // 1. Empty / bad DOS / bad NT / PE32 (0x010B) / overlapping DOS+NT
        expect_prealloc_abort(&[]);
        {
            let mut b = valid_pe.clone();
            b[0] = 0x00;
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            b[0x40] = 0x00;
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            write_u16_le(&mut b, 0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET, 0x010B);
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            write_u32_le(&mut b, 0x3C, 0x20); // overlaps DOS header
            expect_prealloc_abort(&b);
        }

        // 2. size_of_image == 0, size_of_headers == 0, size_of_headers < sec_table_end,
        //    size_of_headers > file_bytes.len(), size_of_headers > size_of_image
        let opt = 0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET;
        {
            let mut b = valid_pe.clone();
            write_u32_le(&mut b, opt + 0x38, 0);
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            write_u32_le(&mut b, opt + 0x3C, 0);
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            // sec_table_end = 0x40 + 0x108 + 4 * 0x28 = 0x1E8; 0x1E7 is 1 byte short
            write_u32_le(&mut b, opt + 0x3C, 0x1E7);
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            let file_len_u32 = b.len() as u32;
            write_u32_le(&mut b, opt + 0x3C, file_len_u32 + 1);
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            write_u32_le(&mut b, opt + 0x38, 0x03FF); // size_of_image < size_of_headers (0x400)
            expect_prealloc_abort(&b);
        }

        // 3. Truncated section table (number_of_sections exceeds file bytes)
        {
            let mut b = valid_pe.clone();
            write_u16_le(&mut b, 0x40 + NtHeaders::FILE_HEADER_OFFSET + 2, 100);
            expect_prealloc_abort(&b);
        }

        // 4. Section raw span out of file bounds (+1 byte past end) vs exact-end positive control
        let sec0 = opt + size_of::<OptionalHeader64>();
        {
            let mut b = valid_pe.clone();
            // `.text` raw_ptr = 0x0400, file len = 0x0900 -> raw_size = 0x0501 exceeds file by 1
            write_u32_le(&mut b, sec0 + 16, 0x0501);
            expect_prealloc_abort(&b);
        }
        {
            let mut b = valid_pe.clone();
            // Exact-end positive control: 0x0400 + 0x0500 == 0x0900 (and VA 0x1000 + 0x500 <= 0x5000)
            write_u32_le(&mut b, sec0 + 16, 0x0500);
            let exact_backing = AlignedPages::<0x5000>::filled(0x11);
            // SAFETY: `exact_backing` backs 0x5000 bytes.
            assert!(
                unsafe {
                    alloc_and_map_with(
                        &b,
                        |_| Ok(0x0010_0000),
                        |_, _| exact_backing.as_mut_ptr(),
                        |dst, val, len| test_fill_raw(dst, val, len),
                        |dst, src, len| test_write_raw(dst, src, len),
                    )
                }
                .is_ok()
            );
        }

        // 5. Section virtual span out of image bounds (+1 byte past size_of_image)
        //    vs exact-end virtual-span positive control
        {
            let mut b = valid_pe.clone();
            // `.reloc` is sec 3 at VA 0x4000, raw_ptr 0x0700, raw_size 0x0200.
            // Move VA to 0x4E01 -> 0x4E01 + 0x0200 = 0x5001 > 0x5000.
            let sec3 = sec0 + 3 * SectionHeader::SIZE;
            write_u32_le(&mut b, sec3 + 12, 0x4E01);
            expect_prealloc_abort(&b);
        }
        {
            let mut no_reloc_cfg = default_valid_pe_cfg();
            no_reloc_cfg.include_reloc_dir = false;
            let mut b = build_test_pe(&no_reloc_cfg);
            // `.data` is sec 1 with raw_size = 0x0100.
            // VA = 0x4F01 -> 0x5001 > 0x5000 (rejected); VA = 0x4F00 -> 0x5000 == size_of_image (succeeds).
            let sec1 = sec0 + SectionHeader::SIZE;
            write_u32_le(&mut b, sec1 + 12, 0x4F01);
            expect_prealloc_abort(&b);

            write_u32_le(&mut b, sec1 + 12, 0x4F00);
            let exact_virt_backing = AlignedPages::<0x5000>::filled(0x22);
            // SAFETY: `exact_virt_backing` backs 0x5000 bytes.
            assert!(
                unsafe {
                    alloc_and_map_with(
                        &b,
                        |_| Ok(0x0010_0000),
                        |_, _| exact_virt_backing.as_mut_ptr(),
                        |dst, val, len| test_fill_raw(dst, val, len),
                        |dst, src, len| test_write_raw(dst, src, len),
                    )
                }
                .is_ok()
            );
        }

        // 6. Allocator failure, non-error Err, invalid physical base, and null map_phys
        // SAFETY: Allocator returns errors / invalid bases before any dereference.
        unsafe {
            assert_eq!(
                alloc_and_map_with(
                    &valid_pe,
                    |_| Err(EfiStatus::OUT_OF_RESOURCES),
                    |_, _| ptr::null_mut(),
                    |_, _, _| panic!("fill must not run"),
                    |_, _, _| panic!("write must not run"),
                ),
                Err(EfiStatus::OUT_OF_RESOURCES)
            );
            assert_eq!(
                alloc_and_map_with(
                    &valid_pe,
                    |_| Err(EfiStatus::SUCCESS),
                    |_, _| ptr::null_mut(),
                    |_, _, _| panic!("fill must not run"),
                    |_, _, _| panic!("write must not run"),
                ),
                Err(EfiStatus::ABORTED)
            );
            for bad_phys in [0u64, 0x0010_0001u64, 0x0010_0FFF_u64] {
                assert_eq!(
                    alloc_and_map_with(
                        &valid_pe,
                        |_| Ok(bad_phys),
                        |_, _| ptr::null_mut(),
                        |_, _, _| panic!("fill must not run"),
                        |_, _, _| panic!("write must not run"),
                    ),
                    Err(EfiStatus::ABORTED)
                );
            }
            assert_eq!(
                alloc_and_map_with(
                    &valid_pe,
                    |_| Ok(0x0010_0000),
                    |_, _| ptr::null_mut(),
                    |_, _, _| panic!("fill must not run"),
                    |_, _, _| panic!("write must not run"),
                ),
                Err(EfiStatus::ABORTED)
            );
        }
    }

    #[test]
    fn alloc_and_map_rejects_reloc_errors_and_oob_targets_transactionally() {
        let assert_no_reloc_writes = |pe_bytes: &[u8]| {
            let backing = AlignedPages::<0x5000>::filled(0xEE);
            let reloc_writes = Cell::new(0usize);
            // SAFETY: `backing` backs 0x5000 bytes.
            let res = unsafe {
                alloc_and_map_with(
                    pe_bytes,
                    |_| Ok(0x0020_0000),
                    |_, _| backing.as_mut_ptr(),
                    |dst, val, len| test_fill_raw(dst, val, len),
                    |dst, src, len| {
                        if len == 8 {
                            reloc_writes.set(reloc_writes.get() + 1);
                        }
                        test_write_raw(dst, src, len);
                    },
                )
            };
            assert_eq!(res, Err(EfiStatus::ABORTED));
            assert_eq!(reloc_writes.get(), 0);
            // First valid Dir64 target at 0x2008 must retain its original unrelocated value.
            let snap = backing.snapshot();
            assert_eq!(read_u64_le(&snap, 0x2008), 0x0000_0001_4000_1120);
        };

        // 1. Unknown relocation type nibble (11 and 15) AFTER a valid Dir64 entry
        for bad_nibble in [11u16, 15u16] {
            let mut cfg = default_valid_pe_cfg();
            cfg.reloc_entries = vec![(
                0x2000,
                vec![
                    RelocEntry::new(RelocType::Dir64, 0x008).raw(),
                    (bad_nibble << 12) | 0x010,
                ],
            )];
            let pe = build_test_pe(&cfg);
            assert_no_reloc_writes(&pe);
        }

        // 2. RelocError::RvaOverflow (`0xFFFF_F800 + 0x800` overflows u32) AFTER a valid Dir64
        {
            let mut cfg = default_valid_pe_cfg();
            cfg.reloc_entries = vec![
                (0x2000, vec![RelocEntry::new(RelocType::Dir64, 0x008).raw()]),
                (
                    0xFFFF_F800,
                    vec![RelocEntry::new(RelocType::Dir64, 0x800).raw()],
                ),
            ];
            let pe = build_test_pe(&cfg);
            assert_no_reloc_writes(&pe);
        }

        // 3. Out-of-bounds Dir64 target (`0x4FF9 + 8 == 0x5001 > 0x5000`, 1 byte past end)
        //    contrasted against `0x4FF8` positive control in previous test!
        {
            let mut cfg = default_valid_pe_cfg();
            cfg.reloc_entries = vec![
                (0x2000, vec![RelocEntry::new(RelocType::Dir64, 0x008).raw()]),
                (0x4000, vec![RelocEntry::new(RelocType::Dir64, 0xFF9).raw()]),
            ];
            let pe = build_test_pe(&cfg);
            assert_no_reloc_writes(&pe);
        }

        // 4. Out-of-bounds BASERELOC data directory span (`0x4000 + 0x1001 == 0x5001 > 0x5000`)
        {
            let cfg = default_valid_pe_cfg();
            let mut pe = build_test_pe(&cfg);
            let basereloc_off =
                0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET + OptionalHeader64::FIXED_SIZE
                    + DataDirectory::BASERELOC_INDEX * 8;
            write_u32_le(&mut pe, basereloc_off + 4, 0x1001);
            assert_no_reloc_writes(&pe);
        }

        // 5. Section overlapping headers corrupting mapped PE signature is rejected
        {
            let cfg = default_valid_pe_cfg();
            let mut pe = build_test_pe(&cfg);
            let sec0 = 0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET + size_of::<OptionalHeader64>();
            // Redirect `.text` to VA 0x0000 (overwriting MZ header with 0x48 0x89 ...)
            write_u32_le(&mut pe, sec0 + 12, 0x0000);
            let backing = AlignedPages::<0x5000>::filled(0xEE);
            // SAFETY: `backing` backs 0x5000 bytes.
            let res = unsafe {
                alloc_and_map_with(
                    &pe,
                    |_| Ok(0x0020_0000),
                    |_, _| backing.as_mut_ptr(),
                    |dst, val, len| test_fill_raw(dst, val, len),
                    |dst, src, len| test_write_raw(dst, src, len),
                )
            };
            assert_eq!(res, Err(EfiStatus::ABORTED));
        }

        // 6. Valid PE with NO relocation directory succeeds cleanly
        {
            let mut cfg = default_valid_pe_cfg();
            cfg.include_reloc_dir = false;
            let pe = build_test_pe(&cfg);
            let backing = AlignedPages::<0x5000>::filled(0xEE);
            let expected_ep = hva_identity_map_base() + 0x0030_0000 + 0x1000;
            // SAFETY: `backing` backs 0x5000 bytes.
            let res = unsafe {
                alloc_and_map_with(
                    &pe,
                    |_| Ok(0x0030_0000),
                    |_, _| backing.as_mut_ptr(),
                    |dst, val, len| test_fill_raw(dst, val, len),
                    |dst, src, len| test_write_raw(dst, src, len),
                )
            };
            assert_eq!(res, Ok(expected_ep));
            // Original unrelocated pointer preserved
            let snap = backing.snapshot();
            assert_eq!(read_u64_le(&snap, 0x2008), 0x0000_0001_4000_1120);
        }
    }

    #[test]
    fn load_from_disk_publication_and_null_safe_call_entry_point() {
        let _guard = HvaTestGuard::acquire();

        let bi = BootInfo {
            orig_vmexit_handler: ptr::without_provenance_mut(0xFFFF_F801_0000_1234),
            vmcb_gadget: ptr::without_provenance_mut(0xFFFF_F801_0000_5678),
            boot_img: PhysRange {
                base: 0x0010_0000,
                size: 0x0002_0000,
            },
            heap_range: PhysRange {
                base: 0x0200_0000,
                size: 0x0200_0000,
            },
            usable_heap_base: 0x0201_0000,
            curr_cpu_id_gs_off: 0x0184,
            cpu_count: 16,
            ram_map_phys: 0x0200_2000,
            ram_map_count: 4,
            hypercall_key: 0x0000_1234_5678_9ABC,
        };

        // 1. Null-safe `call_entry_point` when unpublished (`HVA_ENTRY_POINT == 0`).
        assert_eq!(entry_point_addr(), 0);
        // SAFETY: `HVA_ENTRY_POINT == 0` takes the fail-closed null return path
        // without dereferencing or transmuting.
        assert!(unsafe { call_entry_point(&bi) }.is_null());

        // 2. Injectable `call_entry_point_with`: 0 skips invoke; non-zero forwards exact args.
        let invoked = Cell::new(false);
        assert!(
            call_entry_point_with(0, &bi, |_, _| {
                invoked.set(true);
                ptr::without_provenance_mut(0xCAFE)
            })
            .is_null()
        );
        assert!(!invoked.get());

        let expected_detour: *mut u8 = ptr::without_provenance_mut(0x0000_7F80_0055_ABCD);
        let got_detour = call_entry_point_with(0x0000_7F80_0010_1000, &bi, |ep, bi_ptr| {
            assert_eq!(ep, 0x0000_7F80_0010_1000);
            assert_eq!(bi_ptr, ptr::from_ref(&bi));
            expected_detour
        });
        assert_eq!(got_detour, expected_detour);

        // 3. `load_from_disk_with` error short-circuits never publish `HVA_ENTRY_POINT`.
        let published = Cell::new(false);
        assert_eq!(
            load_from_disk_with(
                || Err(EfiStatus::NOT_FOUND),
                |_| panic!("alloc_and_map must not run on read error"),
                |_| published.set(true),
            ),
            EfiStatus::NOT_FOUND
        );
        assert!(!published.get());
        assert_eq!(entry_point_addr(), 0);

        assert_eq!(
            load_from_disk_with(
                || Err(EfiStatus::SUCCESS),
                |_| panic!("alloc_and_map must not run on Err(SUCCESS)"),
                |_| published.set(true),
            ),
            EfiStatus::ABORTED
        );
        assert!(!published.get());

        assert_eq!(
            load_from_disk_with(
                || Ok(vec![0x4D, 0x5A]),
                |_| Err(EfiStatus::OUT_OF_RESOURCES),
                |_| published.set(true),
            ),
            EfiStatus::OUT_OF_RESOURCES
        );
        assert!(!published.get());

        assert_eq!(
            load_from_disk_with(
                || Ok(vec![0x4D, 0x5A]),
                |_| Err(EfiStatus::from_raw(1)),
                |_| published.set(true),
            ),
            EfiStatus::ABORTED
        );
        assert!(!published.get());

        // 4. `load_from_disk_with` success maps real PE and publishes exact relocated entry point.
        let cfg = default_valid_pe_cfg();
        let pe_bytes = build_test_pe(&cfg);
        let backing = AlignedPages::<0x5000>::filled(0xCC);
        const LOAD_PHYS: PhysAddr = 0x0000_0000_4000_0000;
        let expected_ep = hva_identity_map_base() + (LOAD_PHYS as usize) + 0x1000;

        let stat = load_from_disk_with(
            || Ok(pe_bytes),
            |bytes| {
                // SAFETY: `backing` is a live 0x5000-byte `UnsafeCell`.
                unsafe {
                    alloc_and_map_with(
                        bytes,
                        |_| Ok(LOAD_PHYS),
                        |_, _| backing.as_mut_ptr(),
                        |dst, val, len| test_fill_raw(dst, val, len),
                        |dst, src, len| test_write_raw(dst, src, len),
                    )
                }
            },
            |ep| {
                // SAFETY: Serialized by `HvaTestGuard`.
                unsafe {
                    ptr::write(HVA_ENTRY_POINT.get(), ep);
                }
            },
        );
        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(entry_point_addr(), expected_ep);

        // 5. Native-only live `extern "win64"` `call_entry_point` witness and non-invoked
        //    function-pointer retention for public `load_from_disk` / `call_entry_point`.
        #[cfg(not(miri))]
        {
            static OBSERVED_BI: SyncCell<BootInfo> = SyncCell::new(BootInfo {
                orig_vmexit_handler: ptr::null_mut(),
                vmcb_gadget: ptr::null_mut(),
                boot_img: PhysRange { base: 0, size: 0 },
                heap_range: PhysRange { base: 0, size: 0 },
                usable_heap_base: 0,
                curr_cpu_id_gs_off: 0,
                cpu_count: 0,
                ram_map_phys: 0,
                ram_map_count: 0,
                hypercall_key: 0,
            });
            static ENTRY_CALLS: SyncCell<usize> = SyncCell::new(0);

            unsafe extern "win64" fn mock_win64_entry(bi_ptr: *const BootInfo) -> *mut u8 {
                // SAFETY: Serialized by `HvaTestGuard`; `bi_ptr` points to `&bi`.
                unsafe {
                    ptr::write(OBSERVED_BI.get(), ptr::read(bi_ptr));
                    let n = ptr::read(ENTRY_CALLS.get());
                    ptr::write(ENTRY_CALLS.get(), n + 1);
                }
                ptr::without_provenance_mut(0x0000_7F80_0099_1337)
            }

            let entry_fn: EntryPointFn = mock_win64_entry;
            let entry_addr = (entry_fn as *const ()).expose_provenance();
            // SAFETY: Serialized by `HvaTestGuard`; `mock_win64_entry` is a valid
            // executable Win64-ABI `EntryPointFn`.
            unsafe {
                ptr::write(ENTRY_CALLS.get(), 0);
                ptr::write(HVA_ENTRY_POINT.get(), entry_addr);
            }
            assert_eq!(entry_point_addr(), entry_addr);

            // SAFETY: `HVA_ENTRY_POINT` holds `mock_win64_entry`.
            let ret = unsafe { call_entry_point(&bi) };
            assert_eq!(ret, ptr::without_provenance_mut(0x0000_7F80_0099_1337));
            // SAFETY: Serialized by `HvaTestGuard`.
            unsafe {
                assert_eq!(ptr::read(ENTRY_CALLS.get()), 1);
                assert_eq!(ptr::read(OBSERVED_BI.get()), bi);
            }

            let public_load: unsafe fn() -> EfiStatus = load_from_disk;
            let public_call: unsafe fn(&BootInfo) -> *mut u8 = call_entry_point;
            let load_ptr: *const () = core::hint::black_box(public_load as *const ());
            let call_ptr: *const () = core::hint::black_box(public_call as *const ());
            assert!(!load_ptr.is_null());
            assert!(!call_ptr.is_null());
        }
    }

    #[test]
    fn alloc_and_map_rejects_invalid_entry_point_rva() {
        // 1. Pre-allocation rejection for entryless PE (`ep_rva == 0`),
        //    exact-end (`ep_rva == size_of_image`), and past-end (`ep_rva > size_of_image`).
        for bad_ep in [0u32, 0x5000u32, 0x5001u32, u32::MAX] {
            let mut cfg = default_valid_pe_cfg();
            cfg.entry_point_rva = bad_ep;
            let pe = build_test_pe(&cfg);
            let alloc_called = Cell::new(false);
            // SAFETY: Rejected before allocation; callbacks are never entered.
            let res = unsafe {
                alloc_and_map_with(
                    &pe,
                    |_| {
                        alloc_called.set(true);
                        Ok(0x0010_0000)
                    },
                    |_, _| ptr::null_mut(),
                    |_, _, _| panic!("fill must not run for invalid entry_point_rva"),
                    |_, _, _| panic!("write must not run for invalid entry_point_rva"),
                )
            };
            assert_eq!(res, Err(EfiStatus::ABORTED), "ep_rva={bad_ep:#x}");
            assert!(!alloc_called.get(), "ep_rva={bad_ep:#x} must reject pre-alloc");
        }

        // 2. Positive boundary control: `ep_rva == size_of_image - 1` (`0x4FFF`) succeeds.
        {
            let mut cfg = default_valid_pe_cfg();
            cfg.entry_point_rva = 0x4FFF;
            let pe = build_test_pe(&cfg);
            let backing = AlignedPages::<0x5000>::filled(0xEE);
            const PHYS: PhysAddr = 0x0000_0000_0010_0000;
            // SAFETY: `backing` backs 0x5000 bytes.
            let res = unsafe {
                alloc_and_map_with(
                    &pe,
                    |_| Ok(PHYS),
                    |_, _| backing.as_mut_ptr(),
                    |dst, val, len| test_fill_raw(dst, val, len),
                    |dst, src, len| test_write_raw(dst, src, len),
                )
            };
            assert_eq!(res, Ok(hva_identity_map_base() + (PHYS as usize) + 0x4FFF));
        }

        // 3. Post-map rejection: file PE passes prevalidation with valid
        //    `ep_rva = 0x1000`, while a mapped section overwrites the mapped
        //    optional header's `address_of_entry_point` (`0x40 + 0x18 + 0x10 = 0x68`)
        //    with `0` or `0x5000`. Must reject with `ABORTED` and perform ZERO
        //    8-byte Dir64 relocation writes; positive control (`0x4FFF`) succeeds.
        let ep_hdr_rva = (0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET + 0x10) as u32;
        let sec0 = 0x40 + NtHeaders::OPTIONAL_HEADER_OFFSET + size_of::<OptionalHeader64>();
        for bad_mapped_ep in [0u32, 0x5000u32] {
            let cfg = default_valid_pe_cfg();
            let mut pe = build_test_pe(&cfg);
            // Redirect `.text` (raw_off 0x0400) to overwrite just the 4-byte
            // `address_of_entry_point` field in the mapped header.
            write_u32_le(&mut pe, 0x0400, bad_mapped_ep);
            write_u32_le(&mut pe, sec0 + 12, ep_hdr_rva);
            write_u32_le(&mut pe, sec0 + 16, 4);

            let backing = AlignedPages::<0x5000>::filled(0xEE);
            let reloc_writes = Cell::new(0usize);
            // SAFETY: `backing` backs 0x5000 bytes.
            let res = unsafe {
                alloc_and_map_with(
                    &pe,
                    |_| Ok(0x0020_0000),
                    |_, _| backing.as_mut_ptr(),
                    |dst, val, len| test_fill_raw(dst, val, len),
                    |dst, src, len| {
                        if len == 8 {
                            reloc_writes.set(reloc_writes.get() + 1);
                        }
                        test_write_raw(dst, src, len);
                    },
                )
            };
            assert_eq!(res, Err(EfiStatus::ABORTED), "mapped ep={bad_mapped_ep:#x}");
            assert_eq!(reloc_writes.get(), 0, "no reloc writes on bad mapped ep");
        }
        {
            let cfg = default_valid_pe_cfg();
            let mut pe = build_test_pe(&cfg);
            write_u32_le(&mut pe, 0x0400, 0x4FFF);
            write_u32_le(&mut pe, sec0 + 12, ep_hdr_rva);
            write_u32_le(&mut pe, sec0 + 16, 4);

            let backing = AlignedPages::<0x5000>::filled(0xEE);
            const PHYS: PhysAddr = 0x0000_0000_0020_0000;
            // SAFETY: `backing` backs 0x5000 bytes.
            let res = unsafe {
                alloc_and_map_with(
                    &pe,
                    |_| Ok(PHYS),
                    |_, _| backing.as_mut_ptr(),
                    |dst, val, len| test_fill_raw(dst, val, len),
                    |dst, src, len| test_write_raw(dst, src, len),
                )
            };
            assert_eq!(res, Ok(hva_identity_map_base() + (PHYS as usize) + 0x4FFF));
        }
    }

    #[test]
    fn alloc_and_map_rejects_512gib_identity_map_ceiling() {
        let cfg = default_valid_pe_cfg();
        let pe = build_test_pe(&cfg);
        let img_size = cfg.size_of_image as u64; // 0x5000

        // 1. Exact ceiling fit: `base_addr + size_of_image == (1u64 << 39)` succeeds.
        let exact_fit_phys = HVA_IDENTITY_MAP_LIMIT - img_size;
        assert_eq!(exact_fit_phys & (PAGE_MASK as u64), 0);
        let backing = AlignedPages::<0x5000>::filled(0xDD);
        // SAFETY: `backing` backs 0x5000 bytes.
        let ok_res = unsafe {
            alloc_and_map_with(
                &pe,
                |_| Ok(exact_fit_phys),
                |phys, len| {
                    assert_eq!(phys, exact_fit_phys);
                    assert_eq!(len, cfg.size_of_image as usize);
                    backing.as_mut_ptr()
                },
                |dst, val, len| test_fill_raw(dst, val, len),
                |dst, src, len| test_write_raw(dst, src, len),
            )
        };
        let expected_ep = hva_identity_map_base()
            .wrapping_add(exact_fit_phys as usize)
            .wrapping_add(cfg.entry_point_rva as usize);
        assert_eq!(ok_res, Ok(expected_ep));

        // 2. One page past ceiling (`(1 << 39) - 0x4000 + 0x5000 > 1 << 39`),
        //    at ceiling (`1 << 39`), above ceiling, and u64 addition overflow
        //    all reject strictly before `map_phys`, `fill`, or `write`.
        for bad_phys in [
            HVA_IDENTITY_MAP_LIMIT - img_size + (PAGE_SIZE as u64),
            HVA_IDENTITY_MAP_LIMIT,
            HVA_IDENTITY_MAP_LIMIT + (PAGE_SIZE as u64),
            u64::MAX & !(PAGE_MASK as u64),
        ] {
            let map_called = Cell::new(false);
            // SAFETY: Rejected before `map_phys` / `fill` / `write`.
            let res = unsafe {
                alloc_and_map_with(
                    &pe,
                    |_| Ok(bad_phys),
                    |_, _| {
                        map_called.set(true);
                        backing.as_mut_ptr()
                    },
                    |_, _, _| panic!("fill must not run above 512 GiB ceiling"),
                    |_, _, _| panic!("write must not run above 512 GiB ceiling"),
                )
            };
            assert_eq!(res, Err(EfiStatus::OUT_OF_RESOURCES), "phys={bad_phys:#x}");
            assert!(!map_called.get(), "phys={bad_phys:#x} must reject before map");
        }
    }

    #[test]
    fn ib_payload_path_constant_and_self_deleting_lifecycle() {
        let expected_ib: Vec<u16> = "\\ib-hva.dll\0".encode_utf16().collect();
        let expected_standalone: Vec<u16> = "\\EFI\\hyper-reV\\hyperv-attachment.dll\0"
            .encode_utf16()
            .collect();

        // Pin exact UTF-16LE NUL-terminated Phase H HVA path and confirm
        // standalone-boot remains untouched and distinct.
        assert_eq!(HVA_PATH_IB_PAYLOAD, expected_ib.as_slice());
        assert_eq!(HVA_PATH_IB_PAYLOAD.len(), 12);
        assert_eq!(HVA_PATH_IB_PAYLOAD.last().copied(), Some(0));
        assert_eq!(HVA_PATH_STANDALONE, expected_standalone.as_slice());
        assert_ne!(HVA_PATH_IB_PAYLOAD, HVA_PATH_STANDARD);
        assert_ne!(HVA_PATH_IB_PAYLOAD, HVA_PATH_STANDALONE);

        assert_eq!(
            payload_open_params_for_mode(PayloadMode::IbPayload),
            (
                HVA_PATH_IB_PAYLOAD,
                FileMode::ALL,
                FileAttr::FILE_SYSTEM,
                true
            )
        );
        assert_eq!(
            payload_open_params_for_mode(PayloadMode::Standalone),
            (
                HVA_PATH_STANDALONE,
                FileMode::READ,
                FileAttr::FILE_SYSTEM,
                false
            )
        );
        assert_eq!(
            payload_open_params_for_mode(PayloadMode::Standard),
            (HVA_PATH_STANDARD, FileMode::ALL, FileAttr::FILE_SYSTEM, true)
        );

        #[cfg(feature = "ib-payload")]
        {
            assert_eq!(ACTIVE_PAYLOAD_MODE, PayloadMode::IbPayload);
            assert_eq!(HVA_PATH, HVA_PATH_IB_PAYLOAD);
        }
        #[cfg(feature = "standalone-boot")]
        {
            assert_eq!(ACTIVE_PAYLOAD_MODE, PayloadMode::Standalone);
            assert_eq!(HVA_PATH, HVA_PATH_STANDALONE);
        }
        #[cfg(not(any(feature = "standalone-boot", feature = "ib-payload")))]
        {
            assert_eq!(ACTIVE_PAYLOAD_MODE, PayloadMode::Standard);
            assert_eq!(HVA_PATH, HVA_PATH_STANDARD);
        }

        struct IbDropTag<'a> {
            id: u32,
            drop_event: &'static str,
            events: &'a RefCell<Vec<&'static str>>,
        }
        impl Drop for IbDropTag<'_> {
            fn drop(&mut self) {
                self.events.borrow_mut().push(self.drop_event);
            }
        }

        // 1. Success lifecycle: probes `\ib-hva.dll` with FileMode::READ, closes probe,
        //    reopens with FileMode::ALL, reads, then deletes.
        let events = RefCell::new(Vec::<&'static str>::new());
        let seen_opens = RefCell::new(Vec::<(&'static [u16], u64, u64)>::new());
        let res = read_payload_for_mode_with(
            PayloadMode::IbPayload,
            |path, mode, attr| {
                seen_opens.borrow_mut().push((path, mode, attr));
                if seen_opens.borrow().len() == 1 {
                    events.borrow_mut().push("probe_open");
                    Ok(IbDropTag {
                        id: 100,
                        drop_event: "probe_close",
                        events: &events,
                    })
                } else {
                    events.borrow_mut().push("open");
                    Ok(IbDropTag {
                        id: 101,
                        drop_event: "rw_drop",
                        events: &events,
                    })
                }
            },
            |handle| {
                assert_eq!(handle.id, 101);
                events.borrow_mut().push("read");
                Ok(vec![0x4D, 0x5A, 0x00, 0x01])
            },
            |handle| {
                assert_eq!(handle.id, 101);
                events.borrow_mut().push("delete");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(res, Ok(vec![0x4D, 0x5A, 0x00, 0x01]));
        assert_eq!(
            *seen_opens.borrow(),
            [
                (HVA_PATH_IB_PAYLOAD, FileMode::READ, FileAttr::FILE_SYSTEM),
                (HVA_PATH_IB_PAYLOAD, FileMode::ALL, FileAttr::FILE_SYSTEM),
            ]
        );
        assert_eq!(
            *events.borrow(),
            ["probe_open", "probe_close", "open", "read", "delete", "rw_drop"]
        );

        // 2. Read failure STILL deletes the reopened `\ib-hva.dll` handle and preserves read error.
        let err_events = RefCell::new(Vec::<&'static str>::new());
        let err_open_step = Cell::new(0usize);
        let res_err = read_payload_for_mode_with(
            PayloadMode::IbPayload,
            |path, mode, _| {
                assert_eq!(path, HVA_PATH_IB_PAYLOAD);
                let step = err_open_step.get();
                err_open_step.set(step + 1);
                if step == 0 {
                    assert_eq!(mode, FileMode::READ);
                    err_events.borrow_mut().push("probe_open");
                    Ok(101u32)
                } else {
                    assert_eq!(mode, FileMode::ALL);
                    err_events.borrow_mut().push("open");
                    Ok(102u32)
                }
            },
            |handle| {
                assert_eq!(*handle, 102);
                err_events.borrow_mut().push("read");
                Err(raw::EFI_DEVICE_ERROR)
            },
            |handle| {
                assert_eq!(*handle, 102);
                err_events.borrow_mut().push("delete");
                EfiStatus::ABORTED
            },
        );
        assert_eq!(res_err, Err(raw::EFI_DEVICE_ERROR));
        assert_eq!(*err_events.borrow(), ["probe_open", "open", "read", "delete"]);

        // 3. Missing `\ib-hva.dll` probe failure returns immediately without falling back
        //    to FileMode::ALL (never creates), and skips read and delete.
        let open_err_events = RefCell::new(Vec::<&'static str>::new());
        let open_err_modes = RefCell::new(Vec::<u64>::new());
        let res_open_err: Result<Vec<u8>, EfiStatus> = read_payload_for_mode_with(
            PayloadMode::IbPayload,
            |path, mode, _| {
                assert_eq!(path, HVA_PATH_IB_PAYLOAD);
                open_err_modes.borrow_mut().push(mode);
                open_err_events.borrow_mut().push("probe_open");
                Err(EfiStatus::NOT_FOUND)
            },
            |_: &u32| {
                open_err_events.borrow_mut().push("read");
                Ok(Vec::new())
            },
            |_: &mut u32| {
                open_err_events.borrow_mut().push("delete");
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(res_open_err, Err(EfiStatus::NOT_FOUND));
        assert_eq!(*open_err_modes.borrow(), [FileMode::READ]);
        assert_eq!(*open_err_events.borrow(), ["probe_open"]);

        // 4. Real `efi::file::File` integration: IbPayload probes read-only, closes probe
        //    before reopening with FileMode::ALL, reads, and invokes Delete (1) with 0 Close on rw.
        let mock_ib_probe = make_mock_efi_file(vec![0x4D, 0x5A, 0x90, 0x00], EfiStatus::SUCCESS);
        let mock_ib = make_mock_efi_file(vec![0x4D, 0x5A, 0x90, 0x00], EfiStatus::SUCCESS);
        let ib_open_step = Cell::new(0usize);
        let ib_bytes = read_payload_for_mode_with(
            PayloadMode::IbPayload,
            |path, mode, attr| {
                assert_eq!(path, HVA_PATH_IB_PAYLOAD);
                assert_eq!(attr, FileAttr::FILE_SYSTEM);
                let step = ib_open_step.get();
                ib_open_step.set(step + 1);
                if step == 0 {
                    assert_eq!(mode, FileMode::READ);
                    // SAFETY: `mock_ib_probe` outlives `File`; `protocol` is at offset 0.
                    Ok(unsafe { File::from_raw(mock_ib_probe.get().cast::<raw::FileProtocol>()) })
                } else {
                    assert_eq!(mode, FileMode::ALL);
                    // Probe handle must be closed before reopening with read+write+create.
                    // SAFETY: `probe` was already dropped before this reopen.
                    unsafe {
                        assert_eq!(ptr::addr_of!((*mock_ib_probe.get()).close_calls).read(), 1);
                        assert_eq!(ptr::addr_of!((*mock_ib_probe.get()).read_calls).read(), 0);
                        assert_eq!(ptr::addr_of!((*mock_ib_probe.get()).delete_calls).read(), 0);
                    }
                    // SAFETY: `mock_ib` outlives `File`; `protocol` is at offset 0.
                    Ok(unsafe { File::from_raw(mock_ib.get().cast::<raw::FileProtocol>()) })
                }
            },
            File::read_all,
            File::delete,
        );
        assert_eq!(ib_open_step.get(), 2);
        assert_eq!(ib_bytes, Ok(vec![0x4D, 0x5A, 0x90, 0x00]));
        // SAFETY: `File` dropped; no live raw references remain.
        unsafe {
            assert_eq!(ptr::addr_of!((*mock_ib_probe.get()).read_calls).read(), 0);
            assert_eq!(ptr::addr_of!((*mock_ib_probe.get()).delete_calls).read(), 0);
            assert_eq!(ptr::addr_of!((*mock_ib_probe.get()).close_calls).read(), 1);
            assert_eq!(ptr::addr_of!((*mock_ib.get()).read_calls).read(), 2);
            assert_eq!(ptr::addr_of!((*mock_ib.get()).delete_calls).read(), 1);
            assert_eq!(ptr::addr_of!((*mock_ib.get()).close_calls).read(), 0);
        }
    }
}
