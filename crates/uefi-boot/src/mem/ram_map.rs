//! UEFI `GetMemoryMap` usable-RAM extraction and persistent runtime-heap
//! publication for `uefi-boot`.
//!
//! # Boot-Stage Separation (`docs/PORTING.md` §3.6)
//!
//! - [`init`] executes **strictly before `ExitBootServices`** (after
//!   `mem::init_with` has allocated the 32 MiB `EfiRuntimeServicesData` bump
//!   heap and built the identity page tables): it queries
//!   `BootServices::GetMemoryMap` into a transient Boot Services pool buffer,
//!   filters UEFI memory descriptors to usable RAM types, sorts and coalesces
//!   adjacent/overlapping ranges, copies the resulting [`PhysRange`] array into
//!   a persistent page allocated from [`super::heap`] via `CR0.WP`-guarded
//!   writes, drops all transient buffers, and publishes the physical address
//!   and descriptor count in [`RAM_MAP_PHYS`] / [`RAM_MAP_COUNT`].
//! - [`phys_addr`] and [`count`] execute **after `ExitBootServices`** (zero
//!   Boot Services calls, zero `alloc`, zero `ConOut`) to populate
//!   `BootInfo::ram_map_phys` and `BootInfo::ram_map_count`.
//!
//! Because the published descriptor array resides inside the reserved prefix
//! `[heap_range.base, usable_heap_base)` of the `EfiRuntimeServicesData` bump
//! heap, it remains valid after `ExitBootServices`, is excluded from
//! `hyperv-attachment`'s page allocator free list, is never wiped by
//! `vmexit::first::wipe_boot_img`, and is protected from guest memory
//! hypercalls by `PhysMemGuard::heap_range`.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};
use core::ptr;
use core::slice;

use shared::boot_info::{MAX_RAM_RANGES, PhysRange};

use crate::arch::{PAGE_MASK, PAGE_SIZE, PhysAddr};
use crate::efi::raw;
use crate::efi::status::EfiStatus;

use super::SyncCell;

/// Upper exclusive physical-address bound mapped by `hyperv-attachment`'s
/// 512-GiB PML4\[255\] identity map (`1 << 39`).
const HVA_IDENTITY_MAP_LIMIT: u64 = 1u64 << 39;

/// Maximum `BootServices::GetMemoryMap` retry attempts after `BUFFER_TOO_SMALL`.
const MAX_GET_MMAP_RETRIES: usize = 8;

/// Extra descriptor slack added when allocating the transient `GetMemoryMap`
/// buffer, because `AllocatePool` may split a free memory region and increase
/// the map size before the second `GetMemoryMap` call.
const MMAP_SLACK_DESCRIPTORS: usize = 8;

/// Published physical address of the persistent [`PhysRange`] array inside
/// [`super::heap`] (`0` before [`init`] succeeds).
static RAM_MAP_PHYS: SyncCell<PhysAddr> = SyncCell::new(0);

/// Published count of [`PhysRange`] descriptors at [`RAM_MAP_PHYS`] (`0` before
/// [`init`] succeeds).
static RAM_MAP_COUNT: SyncCell<usize> = SyncCell::new(0);

/// Returns the published physical address of the persistent usable-RAM
/// [`PhysRange`] array, or `0` if [`init`] has not succeeded.
///
/// Safe to read after `ExitBootServices`.
#[must_use]
#[inline]
pub fn phys_addr() -> PhysAddr {
    // SAFETY: Single-core BSP execution (or host tests serialized by `MemTestGuard`).
    unsafe { ptr::read(RAM_MAP_PHYS.get()) }
}

/// Returns the published count of usable-RAM [`PhysRange`] descriptors at
/// [`phys_addr`], or `0` if [`init`] has not succeeded.
///
/// Safe to read after `ExitBootServices`.
#[must_use]
#[inline]
pub fn count() -> usize {
    // SAFETY: Single-core BSP execution (or host tests serialized by `MemTestGuard`).
    unsafe { ptr::read(RAM_MAP_COUNT.get()) }
}

/// Returns `true` iff a UEFI `EFI_MEMORY_TYPE` describes ordinary usable system
/// RAM available to the OS / Hyper-V guests after `ExitBootServices`.
///
/// Admits:
/// - `EfiLoaderCode` (`1`) and `EfiLoaderData` (`2`)
/// - `EfiBootServicesCode` (`3`) and `EfiBootServicesData` (`4`)
/// - `EfiConventionalMemory` (`7`)
/// - `EfiACPIReclaimMemory` (`9`)
///
/// Rejects fail-closed:
/// - `EfiReservedMemoryType` (`0`)
/// - `EfiRuntimeServicesCode` (`5`) and `EfiRuntimeServicesData` (`6`)
/// - `EfiUnusableMemory` (`8`)
/// - `EfiACPIMemoryNVS` (`10`)
/// - `EfiMemoryMappedIO` (`11`) and `EfiMemoryMappedIOPortSpace` (`12`)
/// - `EfiPalCode` (`13`), `EfiPersistentMemory` (`14`), `EfiUnacceptedMemoryType` (`15`),
///   and any unknown/OEM memory types (`>= 16`).
#[must_use]
#[inline]
pub const fn is_usable_ram_type(mem_type: u32) -> bool {
    matches!(
        mem_type,
        raw::MEMORY_TYPE_LOADER_CODE
            | raw::MEMORY_TYPE_LOADER_DATA
            | raw::MEMORY_TYPE_BOOT_SERVICES_CODE
            | raw::MEMORY_TYPE_BOOT_SERVICES_DATA
            | raw::MEMORY_TYPE_CONVENTIONAL
            | raw::MEMORY_TYPE_ACPI_RECLAIM
    )
}

/// Queries the UEFI memory map using an injectable `GetMemoryMap` callback,
/// retrying with added descriptor slack on `EFI_BUFFER_TOO_SMALL` up to
/// [`MAX_GET_MMAP_RETRIES`] times.
///
/// Allocates an 8-byte-aligned backing buffer (`Vec<u64>`) for firmware writes
/// and returns `(raw_bytes, descriptor_size, descriptor_version)` truncated to
/// the exact byte length reported by `GetMemoryMap`.
pub fn query_uefi_memory_map_with<FGetMap>(
    mut get_memory_map: FGetMap,
) -> Result<(Vec<u8>, usize, u32), EfiStatus>
where
    FGetMap: FnMut(*mut usize, *mut c_void, *mut usize, *mut usize, *mut u32) -> EfiStatus,
{
    let mut map_size: usize = 0;
    let mut map_key: usize = 0;
    let mut desc_size: usize = 0;
    let mut desc_ver: u32 = 0;

    let probe_stat = get_memory_map(
        &raw mut map_size,
        ptr::null_mut(),
        &raw mut map_key,
        &raw mut desc_size,
        &raw mut desc_ver,
    );
    if probe_stat != EfiStatus::BUFFER_TOO_SMALL {
        return Err(if probe_stat.is_error() {
            probe_stat
        } else {
            EfiStatus::ABORTED
        });
    }
    if map_size == 0 {
        return Err(EfiStatus::ABORTED);
    }

    let min_desc = size_of::<raw::MemoryDescriptor>();
    for _ in 0..MAX_GET_MMAP_RETRIES {
        let stride_hint = desc_size.max(min_desc);
        let slack = stride_hint
            .checked_mul(MMAP_SLACK_DESCRIPTORS)
            .ok_or(EfiStatus::OUT_OF_RESOURCES)?;
        let alloc_size = map_size
            .checked_add(slack)
            .ok_or(EfiStatus::OUT_OF_RESOURCES)?;
        if alloc_size > isize::MAX as usize {
            return Err(EfiStatus::OUT_OF_RESOURCES);
        }

        let words = alloc_size.div_ceil(size_of::<u64>());
        let mut aligned_buf: Vec<u64> = Vec::new();
        aligned_buf
            .try_reserve_exact(words)
            .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
        aligned_buf.resize(words, 0u64);

        let mut call_size = alloc_size;
        let stat = get_memory_map(
            &raw mut call_size,
            aligned_buf.as_mut_ptr().cast::<c_void>(),
            &raw mut map_key,
            &raw mut desc_size,
            &raw mut desc_ver,
        );
        if stat.is_ok() {
            if call_size == 0 || call_size > alloc_size {
                return Err(EfiStatus::ABORTED);
            }
            let mut out: Vec<u8> = Vec::new();
            out.try_reserve_exact(call_size)
                .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
            // SAFETY: `aligned_buf` holds `words * 8 >= alloc_size >= call_size`
            // initialized bytes with no concurrent writers.
            let raw_bytes =
                unsafe { slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), call_size) };
            out.extend_from_slice(raw_bytes);
            return Ok((out, desc_size, desc_ver));
        }

        if stat == EfiStatus::BUFFER_TOO_SMALL {
            map_size = call_size.max(alloc_size);
            continue;
        }

        return Err(if stat.is_error() {
            stat
        } else {
            EfiStatus::ABORTED
        });
    }

    Err(EfiStatus::BUFFER_TOO_SMALL)
}

/// Parses a raw UEFI `GetMemoryMap` buffer, filters to usable RAM types via
/// [`is_usable_ram_type`], sorts ascending by physical base, and coalesces
/// adjacent and overlapping ranges into at most [`MAX_RAM_RANGES`] [`PhysRange`]
/// descriptors.
///
/// Strides by `descriptor_size` (which may exceed `size_of::<MemoryDescriptor>()`
/// such as 48 bytes on EDK2/OVMF x64) and decodes descriptor fields from bytes
/// without assuming alignment.
///
/// Rejects unsupported `descriptor_version != EFI_MEMORY_DESCRIPTOR_VERSION`,
/// undersized `descriptor_size`, empty/misaligned buffers, overflowing page
/// counts or physical ends, maps containing zero usable RAM descriptors
/// (`EfiStatus::NOT_FOUND`), or maps exceeding [`MAX_RAM_RANGES`] coalesced
/// regions (`EfiStatus::BUFFER_TOO_SMALL`).
pub fn extract_usable_ram_ranges(
    raw_map: &[u8],
    descriptor_size: usize,
    descriptor_version: u32,
) -> Result<Vec<PhysRange>, EfiStatus> {
    const MIN_DESC_SIZE: usize = size_of::<raw::MemoryDescriptor>();
    const TYPE_OFF: usize = offset_of!(raw::MemoryDescriptor, r#type);
    const PHYS_START_OFF: usize = offset_of!(raw::MemoryDescriptor, physical_start);
    const NUM_PAGES_OFF: usize = offset_of!(raw::MemoryDescriptor, number_of_pages);

    if descriptor_version != raw::EFI_MEMORY_DESCRIPTOR_VERSION
        || descriptor_size < MIN_DESC_SIZE
        || raw_map.is_empty()
        || !raw_map.len().is_multiple_of(descriptor_size)
    {
        return Err(EfiStatus::ABORTED);
    }

    let mut intervals: Vec<(u64, u64)> = Vec::new();
    let mut offset = 0usize;
    while offset < raw_map.len() {
        let entry = &raw_map[offset..offset + MIN_DESC_SIZE];
        let mem_type = u32::from_le_bytes([
            entry[TYPE_OFF],
            entry[TYPE_OFF + 1],
            entry[TYPE_OFF + 2],
            entry[TYPE_OFF + 3],
        ]);
        let phys_start = u64::from_le_bytes([
            entry[PHYS_START_OFF],
            entry[PHYS_START_OFF + 1],
            entry[PHYS_START_OFF + 2],
            entry[PHYS_START_OFF + 3],
            entry[PHYS_START_OFF + 4],
            entry[PHYS_START_OFF + 5],
            entry[PHYS_START_OFF + 6],
            entry[PHYS_START_OFF + 7],
        ]);
        let num_pages = u64::from_le_bytes([
            entry[NUM_PAGES_OFF],
            entry[NUM_PAGES_OFF + 1],
            entry[NUM_PAGES_OFF + 2],
            entry[NUM_PAGES_OFF + 3],
            entry[NUM_PAGES_OFF + 4],
            entry[NUM_PAGES_OFF + 5],
            entry[NUM_PAGES_OFF + 6],
            entry[NUM_PAGES_OFF + 7],
        ]);

        if is_usable_ram_type(mem_type) && num_pages > 0 {
            let byte_len = num_pages
                .checked_mul(PAGE_SIZE as u64)
                .ok_or(EfiStatus::ABORTED)?;
            let phys_end = phys_start.checked_add(byte_len).ok_or(EfiStatus::ABORTED)?;
            intervals
                .try_reserve(1)
                .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
            intervals.push((phys_start, phys_end));
        }

        offset += descriptor_size;
    }

    if intervals.is_empty() {
        return Err(EfiStatus::NOT_FOUND);
    }

    intervals.sort_unstable();

    let mut merged: Vec<PhysRange> = Vec::new();
    let mut push_range = |start: u64, end: u64| -> Result<(), EfiStatus> {
        if merged.len() >= MAX_RAM_RANGES {
            return Err(EfiStatus::BUFFER_TOO_SMALL);
        }
        let base = usize::try_from(start).map_err(|_| EfiStatus::ABORTED)?;
        let size = usize::try_from(end - start).map_err(|_| EfiStatus::ABORTED)?;
        merged
            .try_reserve(1)
            .map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
        merged.push(PhysRange { base, size });
        Ok(())
    };

    let mut cur_start = intervals[0].0;
    let mut cur_end = intervals[0].1;
    for &(start, end) in &intervals[1..] {
        if start <= cur_end {
            if end > cur_end {
                cur_end = end;
            }
        } else {
            push_range(cur_start, cur_end)?;
            cur_start = start;
            cur_end = end;
        }
    }
    push_range(cur_start, cur_end)?;

    Ok(merged)
}

/// Injectable core that allocates persistent page-aligned runtime-heap storage
/// for `ranges`, validates `< 512 GiB` identity-map bounds, zeroes the
/// allocated page(s) via `fill_protected`, and copies `ranges` via
/// `write_protected`.
///
/// # Safety
/// - `map_phys(phys_base, alloc_bytes)` must return either null (rejected with
///   `Err(EfiStatus::ABORTED)`) or an aligned writable pointer covering
///   `alloc_bytes` contiguous bytes within a single live allocation/mapping
///   with valid write raw provenance and no conflicting Rust references or
///   concurrent accesses.
/// - `fill_protected(dst, 0, alloc_bytes)` must safely zero all `alloc_bytes`
///   bytes at `dst`.
/// - `write_protected(dst, src, byte_len)` must safely copy `byte_len` bytes
///   from `src` to `dst`.
pub unsafe fn publish_ram_map_with<FAlloc, FMap, FFill, FWrite>(
    ranges: &[PhysRange],
    alloc_page_aligned: FAlloc,
    map_phys: FMap,
    mut fill_protected: FFill,
    mut write_protected: FWrite,
) -> Result<(PhysAddr, usize), EfiStatus>
where
    FAlloc: FnOnce(usize) -> Result<PhysAddr, EfiStatus>,
    FMap: FnOnce(PhysAddr, usize) -> *mut u8,
    FFill: FnMut(*mut u8, u8, usize),
    FWrite: FnMut(*mut u8, *const u8, usize),
{
    if ranges.is_empty() {
        return Err(EfiStatus::NOT_FOUND);
    }
    if ranges.len() > MAX_RAM_RANGES {
        return Err(EfiStatus::BUFFER_TOO_SMALL);
    }

    let byte_len = ranges
        .len()
        .checked_mul(size_of::<PhysRange>())
        .ok_or(EfiStatus::OUT_OF_RESOURCES)?;
    let alloc_bytes = byte_len
        .div_ceil(PAGE_SIZE)
        .checked_mul(PAGE_SIZE)
        .ok_or(EfiStatus::OUT_OF_RESOURCES)?;

    let phys_base = match alloc_page_aligned(byte_len) {
        Ok(addr) => addr,
        Err(stat) => {
            return Err(if stat.is_error() {
                stat
            } else {
                EfiStatus::ABORTED
            });
        }
    };

    if phys_base == 0 || (phys_base & (PAGE_MASK as u64)) != 0 {
        return Err(EfiStatus::ABORTED);
    }
    let phys_end = phys_base
        .checked_add(alloc_bytes as u64)
        .ok_or(EfiStatus::OUT_OF_RESOURCES)?;
    if phys_end > HVA_IDENTITY_MAP_LIMIT {
        return Err(EfiStatus::OUT_OF_RESOURCES);
    }

    let dst = map_phys(phys_base, alloc_bytes);
    if dst.is_null() || !dst.addr().is_multiple_of(align_of::<PhysRange>()) {
        return Err(EfiStatus::ABORTED);
    }

    fill_protected(dst, 0u8, alloc_bytes);
    // `PhysRange` is `#[repr(C)]` with two `usize` fields and zero padding bytes
    // (asserted at compile time), so its raw byte representation is fully initialized.
    write_protected(dst, ranges.as_ptr().cast::<u8>(), byte_len);

    Ok((phys_base, ranges.len()))
}

/// Injectable orchestration core for [`init`]: queries the memory map, extracts
/// coalesced usable RAM ranges, publishes them into persistent runtime-heap
/// pages, and invokes `publish_state(phys, count)` ONLY on full success.
pub fn init_with(
    query_map: impl FnOnce() -> Result<(Vec<u8>, usize, u32), EfiStatus>,
    publish_ranges: impl FnOnce(&[PhysRange]) -> Result<(PhysAddr, usize), EfiStatus>,
    publish_state: impl FnOnce(PhysAddr, usize),
) -> EfiStatus {
    let (raw_map, desc_size, desc_ver) = match query_map() {
        Ok(v) => v,
        Err(stat) => {
            return if stat.is_error() {
                stat
            } else {
                EfiStatus::ABORTED
            };
        }
    };

    let ranges = match extract_usable_ram_ranges(&raw_map, desc_size, desc_ver) {
        Ok(r) => r,
        Err(stat) => {
            return if stat.is_error() {
                stat
            } else {
                EfiStatus::ABORTED
            };
        }
    };
    drop(raw_map);

    let (phys, count) = match publish_ranges(&ranges) {
        Ok(v) => v,
        Err(stat) => {
            return if stat.is_error() {
                stat
            } else {
                EfiStatus::ABORTED
            };
        }
    };
    drop(ranges);

    publish_state(phys, count);
    EfiStatus::SUCCESS
}

/// Captures the UEFI platform memory map via `BootServices::GetMemoryMap`,
/// filters and coalesces usable RAM descriptors, copies them into persistent
/// [`super::heap`] memory (`EfiRuntimeServicesData`), and publishes
/// [`phys_addr`] / [`count`] for post-`ExitBootServices` `BootInfo` handoff.
///
/// # Safety
/// - Must be called once in single-core BSP UEFI Boot Services context
///   (strictly before `ExitBootServices`) after `efi::init_tables` and
///   `mem::init_with` have succeeded.
/// - Physical addresses returned by [`super::heap::try_alloc_page_aligned`]
///   must be identity-mapped writable RAM in the active Boot Services address
///   space.
/// - All [`crate::arch::fill_protected`] and [`crate::arch::write_protected`]
///   CPL 0 `CR0.WP` preconditions must hold on the current logical processor.
/// - No concurrent readers or writers of `mem::heap` or `mem::ram_map` globals
///   may execute during this call.
pub unsafe fn init() -> EfiStatus {
    let bs = crate::efi::boot_services();
    if bs.is_null() {
        return EfiStatus::ABORTED;
    }

    init_with(
        || {
            // SAFETY: `bs` was verified non-null and caller guarantees Boot
            // Services are live on the single-core BSP.
            let get_memory_map = unsafe { ptr::addr_of!((*bs).get_memory_map).read() };
            query_uefi_memory_map_with(|sz, buf, key, dsz, dver| {
                // SAFETY: `get_memory_map` belongs to the live UEFI Boot Services
                // table and all out-pointers and `buf` are valid for the call.
                unsafe { get_memory_map(sz, buf, key, dsz, dver) }
            })
        },
        |ranges| {
            // SAFETY: Caller guarantees pre-ExitBootServices single-core BSP
            // context with identity-mapped runtime heap memory and CPL 0
            // `CR0.WP` preconditions.
            unsafe {
                publish_ram_map_with(
                    ranges,
                    super::heap::try_alloc_page_aligned,
                    |phys, _len| super::page_tables::map_phys::<u8>(phys),
                    |dst, val, len| crate::arch::fill_protected(dst, val, len),
                    |dst, src, len| crate::arch::write_protected(dst, src, len),
                )
            }
        },
        |phys, count| {
            // SAFETY: Caller guarantees exclusive single-core BSP access to
            // `RAM_MAP_PHYS` and `RAM_MAP_COUNT`.
            unsafe {
                ptr::write(RAM_MAP_PHYS.get(), phys);
                ptr::write(RAM_MAP_COUNT.get(), count);
            }
        },
    )
}

#[cfg(test)]
pub(super) unsafe fn reset_for_test() {
    // SAFETY: Caller holds `super::test_sync::MemTestGuard` exclusively.
    unsafe {
        ptr::write(RAM_MAP_PHYS.get(), 0);
        ptr::write(RAM_MAP_COUNT.get(), 0);
    }
}

const _: () = {
    assert!(size_of::<PhysRange>() == 16);
    assert!(align_of::<PhysRange>() == 8);
    assert!(size_of::<PhysRange>() == 2 * size_of::<usize>());
    assert!(MAX_RAM_RANGES == 256);
    assert!(MAX_RAM_RANGES * size_of::<PhysRange>() == PAGE_SIZE);
    assert!(HVA_IDENTITY_MAP_LIMIT == (1u64 << 39));

    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_RESERVED));
    assert!(is_usable_ram_type(raw::MEMORY_TYPE_LOADER_CODE));
    assert!(is_usable_ram_type(raw::MEMORY_TYPE_LOADER_DATA));
    assert!(is_usable_ram_type(raw::MEMORY_TYPE_BOOT_SERVICES_CODE));
    assert!(is_usable_ram_type(raw::MEMORY_TYPE_BOOT_SERVICES_DATA));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_RUNTIME_SERVICES_CODE));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_RUNTIME_SERVICES_DATA));
    assert!(is_usable_ram_type(raw::MEMORY_TYPE_CONVENTIONAL));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_UNUSABLE));
    assert!(is_usable_ram_type(raw::MEMORY_TYPE_ACPI_RECLAIM));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_ACPI_NVS));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_MMIO));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_MMIO_PORT_SPACE));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_PAL_CODE));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_PERSISTENT_MEMORY));
    assert!(!is_usable_ram_type(raw::MEMORY_TYPE_UNACCEPTED));
    assert!(!is_usable_ram_type(0x8000_0000));
};

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::{Cell, UnsafeCell};
    use core::ptr;

    use super::super::test_sync::MemTestGuard;
    use super::*;

    #[repr(align(4096))]
    struct AlignedPageBuf(UnsafeCell<[u8; PAGE_SIZE]>);

    impl AlignedPageBuf {
        const fn filled(byte: u8) -> Self {
            Self(UnsafeCell::new([byte; PAGE_SIZE]))
        }

        fn as_mut_ptr(&self) -> *mut u8 {
            self.0.get().cast::<u8>()
        }

        fn read_ranges(&self, count: usize) -> Vec<PhysRange> {
            assert!(count * size_of::<PhysRange>() <= PAGE_SIZE);
            let base = self.0.get().cast::<PhysRange>().cast_const();
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                // SAFETY: `i < count` stays inside the 4 KiB 4096-aligned backing page.
                out.push(unsafe { ptr::read(base.add(i)) });
            }
            out
        }

        fn read_bytes(&self, offset: usize, len: usize) -> Vec<u8> {
            assert!(offset + len <= PAGE_SIZE);
            let base = self.0.get().cast::<u8>().cast_const();
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                // SAFETY: `offset + i < PAGE_SIZE`.
                out.push(unsafe { ptr::read(base.add(offset + i)) });
            }
            out
        }
    }

    fn encode_descriptors(descs: &[(u32, u64, u64)], stride: usize) -> Vec<u8> {
        assert!(stride >= size_of::<raw::MemoryDescriptor>());
        let mut buf = vec![0xAAu8; descs.len() * stride];
        for (i, &(ty, phys_start, num_pages)) in descs.iter().enumerate() {
            let base = i * stride;
            buf[base..base + 4].copy_from_slice(&ty.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&0u32.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&phys_start.to_le_bytes());
            buf[base + 16..base + 24].copy_from_slice(&0u64.to_le_bytes());
            buf[base + 24..base + 32].copy_from_slice(&num_pages.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&0x0Fu64.to_le_bytes());
        }
        buf
    }

    unsafe fn test_fill_raw(dst: *mut u8, val: u8, len: usize) {
        let mut i = 0usize;
        while i < len {
            // SAFETY: Caller guarantees `[dst, dst + len)` is writable inside `AlignedPageBuf`.
            unsafe {
                ptr::write_volatile(dst.add(i), val);
            }
            i += 1;
        }
    }

    unsafe fn test_write_raw(dst: *mut u8, src: *const u8, len: usize) {
        let mut i = 0usize;
        while i < len {
            // SAFETY: Caller guarantees disjoint readable `src` and writable `dst` for `len` bytes.
            unsafe {
                ptr::write_volatile(dst.add(i), ptr::read(src.add(i)));
            }
            i += 1;
        }
    }

    #[test]
    fn extract_filters_sorts_and_coalesces_usable_ram_with_48_byte_stride() {
        // EDK2/OVMF x64 uses 48-byte DescriptorSize (larger than 40-byte struct).
        // Supply unsorted, overlapping, adjacent, zero-page, and non-RAM/MMIO descriptors.
        let raw = encode_descriptors(
            &[
                // High RAM above 4 GiB (split across two adjacent Conventional descriptors)
                (raw::MEMORY_TYPE_CONVENTIONAL, 0x1_0000_0000, 0x1000),
                (raw::MEMORY_TYPE_CONVENTIONAL, 0x1_0100_0000, 0x2000),
                // MMIO & ACPI NVS & RuntimeServicesData (MUST be excluded)
                (raw::MEMORY_TYPE_MMIO, 0xFEE0_0000, 1),
                (raw::MEMORY_TYPE_MMIO_PORT_SPACE, 0xFEC0_0000, 1),
                (raw::MEMORY_TYPE_ACPI_NVS, 0x7FFF_0000, 16),
                (raw::MEMORY_TYPE_RUNTIME_SERVICES_DATA, 0x4000_0000, 8192),
                (raw::MEMORY_TYPE_RUNTIME_SERVICES_CODE, 0x7F00_0000, 32),
                (raw::MEMORY_TYPE_RESERVED, 0x000A_0000, 0x60),
                (raw::MEMORY_TYPE_UNUSABLE, 0x0050_0000, 4),
                (raw::MEMORY_TYPE_PERSISTENT_MEMORY, 0x2_0000_0000, 1024),
                (raw::MEMORY_TYPE_UNACCEPTED, 0x3_0000_0000, 1024),
                // Low RAM: adjacent LoaderCode + BootServicesData + Conventional + ACPIReclaim
                (raw::MEMORY_TYPE_BOOT_SERVICES_DATA, 0x0010_4000, 4),
                (raw::MEMORY_TYPE_LOADER_CODE, 0x0010_0000, 4),
                (raw::MEMORY_TYPE_CONVENTIONAL, 0x0010_8000, 8),
                (raw::MEMORY_TYPE_ACPI_RECLAIM, 0x0011_0000, 2),
                // Overlapping LoaderData extending [0x0010_0000, 0x0011_2000) to 0x0011_4000
                (raw::MEMORY_TYPE_LOADER_DATA, 0x0011_1000, 3),
                // BootServicesCode separate region
                (raw::MEMORY_TYPE_BOOT_SERVICES_CODE, 0x0000_1000, 0x9E),
                // Zero-page descriptor (must be ignored)
                (raw::MEMORY_TYPE_CONVENTIONAL, 0x0090_0000, 0),
            ],
            48,
        );

        let ranges = extract_usable_ram_ranges(&raw, 48, raw::EFI_MEMORY_DESCRIPTOR_VERSION)
            .expect("valid UEFI memory map must parse");

        assert_eq!(
            ranges,
            vec![
                PhysRange {
                    base: 0x0000_1000,
                    size: 0x0009_E000,
                },
                PhysRange {
                    base: 0x0010_0000,
                    size: 0x0001_4000,
                },
                PhysRange {
                    base: 0x1_0000_0000,
                    size: 0x0300_0000,
                },
            ]
        );
    }

    #[test]
    fn extract_rejects_bad_version_stride_overflow_empty_and_over_max_ranges() {
        let valid_one = encode_descriptors(&[(raw::MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 16)], 40);

        // Wrong descriptor version.
        assert_eq!(
            extract_usable_ram_ranges(&valid_one, 40, 2),
            Err(EfiStatus::ABORTED)
        );
        assert_eq!(
            extract_usable_ram_ranges(&valid_one, 40, 0),
            Err(EfiStatus::ABORTED)
        );
        // Undersized descriptor stride.
        assert_eq!(
            extract_usable_ram_ranges(&valid_one, 39, 1),
            Err(EfiStatus::ABORTED)
        );
        // Empty map or non-multiple buffer length.
        assert_eq!(
            extract_usable_ram_ranges(&[], 40, 1),
            Err(EfiStatus::ABORTED)
        );
        assert_eq!(
            extract_usable_ram_ranges(&valid_one[..39], 40, 1),
            Err(EfiStatus::ABORTED)
        );
        // Only non-RAM/MMIO descriptors -> NOT_FOUND.
        let mmio_only = encode_descriptors(
            &[
                (raw::MEMORY_TYPE_MMIO, 0xFEE0_0000, 1),
                (raw::MEMORY_TYPE_RESERVED, 0x000A_0000, 16),
                (raw::MEMORY_TYPE_RUNTIME_SERVICES_DATA, 0x4000_0000, 64),
            ],
            48,
        );
        assert_eq!(
            extract_usable_ram_ranges(&mmio_only, 48, 1),
            Err(EfiStatus::NOT_FOUND)
        );
        // Overflowing page count (`num_pages * 4096` overflows u64).
        let mul_overflow = encode_descriptors(
            &[(raw::MEMORY_TYPE_CONVENTIONAL, 0x10_0000, u64::MAX)],
            40,
        );
        assert_eq!(
            extract_usable_ram_ranges(&mul_overflow, 40, 1),
            Err(EfiStatus::ABORTED)
        );
        // Overflowing `physical_start + byte_len`.
        let add_overflow = encode_descriptors(
            &[(raw::MEMORY_TYPE_CONVENTIONAL, u64::MAX - 0x0FFF, 2)],
            40,
        );
        assert_eq!(
            extract_usable_ram_ranges(&add_overflow, 40, 1),
            Err(EfiStatus::ABORTED)
        );

        // Exact MAX_RAM_RANGES (256) disjoint regions succeed; 257 fails closed with BUFFER_TOO_SMALL.
        let mut disjoint_256 = Vec::with_capacity(MAX_RAM_RANGES);
        for i in 0..MAX_RAM_RANGES {
            // Leave a 1-page gap between each 1-page RAM region so none coalesce.
            let phys = ((i as u64) + 1) * 2 * (PAGE_SIZE as u64);
            disjoint_256.push((raw::MEMORY_TYPE_CONVENTIONAL, phys, 1));
        }
        let raw_256 = encode_descriptors(&disjoint_256, 48);
        let parsed_256 =
            extract_usable_ram_ranges(&raw_256, 48, 1).expect("exact MAX_RAM_RANGES must succeed");
        assert_eq!(parsed_256.len(), MAX_RAM_RANGES);

        let mut disjoint_257 = disjoint_256;
        disjoint_257.push((
            raw::MEMORY_TYPE_CONVENTIONAL,
            ((MAX_RAM_RANGES as u64) + 1) * 2 * (PAGE_SIZE as u64),
            1,
        ));
        let raw_257 = encode_descriptors(&disjoint_257, 48);
        assert_eq!(
            extract_usable_ram_ranges(&raw_257, 48, 1),
            Err(EfiStatus::BUFFER_TOO_SMALL)
        );
    }

    #[test]
    fn query_uefi_memory_map_retries_on_growth_and_bounds_failures() {
        let initial_bytes = encode_descriptors(
            &[(raw::MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 0x100)],
            48,
        );
        let grown_bytes = encode_descriptors(
            &[
                (raw::MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 0x100),
                (raw::MEMORY_TYPE_LOADER_DATA, 0x20_0000, 0x40),
                (raw::MEMORY_TYPE_MMIO, 0xFEE0_0000, 1),
            ],
            48,
        );

        // Call 1 (probe): BUFFER_TOO_SMALL requiring `initial_bytes.len()`.
        // Call 2 (first fill): simulates AllocatePool growth -> BUFFER_TOO_SMALL requiring `grown_bytes.len() + 2048`.
        // Call 3 (second fill): SUCCESS with `grown_bytes` and verifies 8-byte alignment of `buf`.
        let calls = Cell::new(0usize);
        let (got, dsz, dver) = query_uefi_memory_map_with(|sz, buf, key, dsz_out, dver_out| {
            let n = calls.get() + 1;
            calls.set(n);
            // SAFETY: `query_uefi_memory_map_with` passes valid writable out-pointers.
            unsafe {
                match n {
                    1 => {
                        assert!(buf.is_null());
                        assert_eq!(*sz, 0);
                        *sz = initial_bytes.len();
                        *dsz_out = 48;
                        *dver_out = 1;
                        EfiStatus::BUFFER_TOO_SMALL
                    }
                    2 => {
                        assert!(!buf.is_null());
                        assert_eq!(buf.addr() % align_of::<raw::MemoryDescriptor>(), 0);
                        *sz = *sz + 1024;
                        *dsz_out = 48;
                        *dver_out = 1;
                        EfiStatus::BUFFER_TOO_SMALL
                    }
                    3 => {
                        assert!(!buf.is_null());
                        assert_eq!(buf.addr() % align_of::<raw::MemoryDescriptor>(), 0);
                        assert!(*sz >= grown_bytes.len());
                        ptr::copy_nonoverlapping(
                            grown_bytes.as_ptr(),
                            buf.cast::<u8>(),
                            grown_bytes.len(),
                        );
                        *sz = grown_bytes.len();
                        *key = 42;
                        *dsz_out = 48;
                        *dver_out = 1;
                        EfiStatus::SUCCESS
                    }
                    _ => panic!("unexpected retry call {n}"),
                }
            }
        })
        .expect("growth retry must converge");

        assert_eq!(calls.get(), 3);
        assert_eq!(dsz, 48);
        assert_eq!(dver, 1);
        assert_eq!(got, grown_bytes);

        // Endless BUFFER_TOO_SMALL terminates after MAX_GET_MMAP_RETRIES + 1 probe call.
        let retry_calls = Cell::new(0usize);
        let endless = query_uefi_memory_map_with(|sz, _buf, _key, dsz_out, dver_out| {
            retry_calls.set(retry_calls.get() + 1);
            // SAFETY: Valid writable out-pointers.
            unsafe {
                *sz = (*sz).max(48) + 48;
                *dsz_out = 48;
                *dver_out = 1;
            }
            EfiStatus::BUFFER_TOO_SMALL
        });
        assert_eq!(endless, Err(EfiStatus::BUFFER_TOO_SMALL));
        assert_eq!(retry_calls.get(), MAX_GET_MMAP_RETRIES + 1);
    }

    #[test]
    fn publish_ram_map_copies_into_runtime_heap_zeroes_tail_and_rejects_bad_bounds() {
        let _guard = MemTestGuard::acquire();

        let sample = [
            PhysRange {
                base: 0x0010_0000,
                size: 0x0FF0_0000,
            },
            PhysRange {
                base: 0x1_0000_0000,
                size: 0x8000_0000,
            },
        ];

        // 1. Empty slice and oversized (> MAX_RAM_RANGES) slice fail before allocator runs.
        // SAFETY: Allocator closure must not run on invalid slice counts.
        unsafe {
            assert_eq!(
                publish_ram_map_with(
                    &[],
                    |_| panic!("allocator must not run on empty ranges"),
                    |_, _| panic!("map_phys must not run"),
                    |_, _, _| panic!("fill must not run"),
                    |_, _, _| panic!("write must not run"),
                ),
                Err(EfiStatus::NOT_FOUND)
            );
            let oversized = vec![
                PhysRange {
                    base: 0x1000,
                    size: 0x1000
                };
                MAX_RAM_RANGES + 1
            ];
            assert_eq!(
                publish_ram_map_with(
                    &oversized,
                    |_| panic!("allocator must not run on oversized ranges"),
                    |_, _| panic!("map_phys must not run"),
                    |_, _, _| panic!("fill must not run"),
                    |_, _, _| panic!("write must not run"),
                ),
                Err(EfiStatus::BUFFER_TOO_SMALL)
            );
        }

        // 2. Zero, misaligned, and >= 512 GiB physical bases are rejected before mapping/writing.
        for (bad_phys, expected) in [
            (0u64, EfiStatus::ABORTED),
            (0x0010_0008, EfiStatus::ABORTED),
            (HVA_IDENTITY_MAP_LIMIT, EfiStatus::OUT_OF_RESOURCES),
            (HVA_IDENTITY_MAP_LIMIT - 0x0800, EfiStatus::ABORTED),
        ] {
            // SAFETY: Rejected before mapping or writing.
            let res = unsafe {
                publish_ram_map_with(
                    &sample,
                    |_| Ok(bad_phys),
                    |_, _| panic!("map_phys must not run for invalid phys {bad_phys:#x}"),
                    |_, _, _| panic!("fill must not run"),
                    |_, _, _| panic!("write must not run"),
                )
            };
            assert_eq!(res, Err(expected));
        }

        // 3. Valid end-to-end allocation from `mem::heap` + protected zero/copy + publication.
        const SYNTH_HEAP_BASE: PhysAddr = 0x0000_0000_4000_0000;
        // SAFETY: Serialized by `MemTestGuard`; synthetic heap address is mapped via `page`.
        assert_eq!(
            unsafe { super::super::heap::init_with(|_| Ok(SYNTH_HEAP_BASE)) },
            EfiStatus::SUCCESS
        );

        let page = AlignedPageBuf::filled(0xEE);
        let raw_map = encode_descriptors(
            &[
                (raw::MEMORY_TYPE_CONVENTIONAL, 0x0010_0000, 0xFF00),
                (raw::MEMORY_TYPE_MMIO, 0xFEE0_0000, 1),
                (raw::MEMORY_TYPE_CONVENTIONAL, 0x1_0000_0000, 0x8_0000),
            ],
            48,
        );

        let stat = init_with(
            || Ok((raw_map, 48, raw::EFI_MEMORY_DESCRIPTOR_VERSION)),
            |ranges| {
                // SAFETY: `page` is a live 4 KiB-aligned `UnsafeCell` backing page.
                unsafe {
                    publish_ram_map_with(
                        ranges,
                        super::super::heap::try_alloc_page_aligned,
                        |phys, len| {
                            assert_eq!(phys, SYNTH_HEAP_BASE);
                            assert_eq!(len, PAGE_SIZE);
                            page.as_mut_ptr()
                        },
                        |dst, val, len| test_fill_raw(dst, val, len),
                        |dst, src, len| test_write_raw(dst, src, len),
                    )
                }
            },
            |phys, cnt| {
                // SAFETY: Serialized by `MemTestGuard`.
                unsafe {
                    ptr::write(RAM_MAP_PHYS.get(), phys);
                    ptr::write(RAM_MAP_COUNT.get(), cnt);
                }
            },
        );

        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(phys_addr(), SYNTH_HEAP_BASE);
        assert_eq!(count(), 2);
        // Bump cursor advanced by 1 page, so `usable_heap_base` reserves this page.
        assert_eq!(super::super::heap::curr(), SYNTH_HEAP_BASE + PAGE_SIZE as u64);
        assert_eq!(page.read_ranges(2), sample);
        // Trailing page bytes past the 2 descriptors (32 bytes) must be zeroed.
        assert!(page.read_bytes(32, PAGE_SIZE - 32).iter().all(|&b| b == 0));

        // 4. Native retention of production `init` and fail-closed null `boot_services`.
        let init_fn: unsafe fn() -> EfiStatus = init;
        let _ = core::hint::black_box(init_fn);

        // `init_with` error paths leave published state untouched.
        // SAFETY: Serialized by `MemTestGuard`.
        unsafe { reset_for_test() };
        assert_eq!(
            init_with(
                || Err(raw::EFI_DEVICE_ERROR),
                |_| panic!("publish_ranges must not run on query error"),
                |_, _| panic!("publish_state must not run on query error"),
            ),
            raw::EFI_DEVICE_ERROR
        );
        assert_eq!(phys_addr(), 0);
        assert_eq!(count(), 0);

        assert_eq!(
            init_with(
                || Ok((
                    encode_descriptors(&[(raw::MEMORY_TYPE_MMIO, 0xFEE0_0000, 1)], 48),
                    48,
                    raw::EFI_MEMORY_DESCRIPTOR_VERSION,
                )),
                |_| panic!("publish_ranges must not run when no usable RAM exists"),
                |_, _| panic!("publish_state must not run when no usable RAM exists"),
            ),
            EfiStatus::NOT_FOUND
        );
        assert_eq!(phys_addr(), 0);
        assert_eq!(count(), 0);
    }

    #[test]
    fn init_rejects_null_boot_services_fail_closed() {
        let _efi_guard = crate::efi::test_sync::EfiTestGuard::acquire();
        let _mem_guard = MemTestGuard::acquire();

        // SAFETY: Serialized by both guards; `boot_services()` is null so `init` returns
        // `EfiStatus::ABORTED` without dereferencing firmware tables or heap memory.
        assert_eq!(unsafe { init() }, EfiStatus::ABORTED);
        assert_eq!(phys_addr(), 0);
        assert_eq!(count(), 0);
    }
}
