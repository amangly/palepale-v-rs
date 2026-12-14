//! Overflow-safe FAT32 BPB classification and UEFI volume probing.
//!
//! Classification follows the Microsoft FAT32 File System Specification strictly
//! from `CountofClusters` (`>= 65525` for FAT32), never trusting `BS_FilSysType`
//! or volume label strings.

use core::ffi::c_void;
use core::ptr;
use core::slice;

use uefi_boot::efi::Handle;
use uefi_boot::efi::raw::{
    ALLOCATE_ANY_PAGES, BootServices, EFI_DEVICE_ERROR, EFI_UNSUPPORTED,
    MEMORY_TYPE_BOOT_SERVICES_DATA, PhysicalAddress,
};
use uefi_boot::efi::status::EfiStatus;

use crate::efi_ext::{
    BLOCK_IO_PROTOCOL_GUID, BlockIoProtocol, DISK_IO_PROTOCOL_GUID, DiskIoProtocol,
    EFI_OPEN_PROTOCOL_GET_PROTOCOL, UEFI_PAGE_SIZE,
};

/// Minimum valid FAT boot sector size in bytes.
pub const FAT_MIN_SECTOR_BYTES: usize = 512;

/// Maximum cluster count classified as FAT12 (Microsoft FAT specification).
pub const FAT12_MAX_CLUSTERS: u64 = 4084;

/// Minimum cluster count classified as FAT32 (Microsoft FAT specification).
pub const FAT32_MIN_CLUSTERS: u64 = 65525;

/// Maximum media block size accepted when reading LBA 0.
const MAX_BLOCK_SIZE: u32 = 65536;

/// Maximum `IoAlign` accepted when allocating the sector buffer.
const MAX_IO_ALIGN: u64 = 65536;

/// FAT volume type derived strictly from `CountofClusters`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatType {
    Fat12,
    Fat16,
    Fat32,
}

/// Errors reported by FAT BPB inspection and FAT32 validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatError {
    Truncated,
    BadMagic,
    BadAlignment,
    OutOfBounds,
    Overflow,
    Unsupported,
    NotFat32,
}

/// Decoded FAT BIOS Parameter Block summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatBpbInfo {
    pub fat_type: FatType,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub root_entry_count: u16,
    pub total_sectors: u32,
    pub fat_size_sectors: u32,
    pub root_dir_sectors: u32,
    pub first_data_sector: u64,
    pub data_sectors: u64,
    pub cluster_count: u64,
    pub fat32_root_cluster: u32,
    pub fat32_fs_version: u16,
    pub volume_bytes: u64,
}

#[inline]
const fn is_valid_fat_sector_size(bytes_per_sector: u16) -> bool {
    matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
}

#[inline]
fn read_u8(buf: &[u8], off: usize) -> Option<u8> {
    buf.get(off).copied()
}

#[inline]
fn read_le16(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_le32(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Inspects and classifies a FAT boot sector using overflow-checked arithmetic.
///
/// If `media_bytes > 0`, verifies that the BPB's total volume byte span does
/// not exceed `media_bytes`. Performs zero I/O.
pub fn inspect_bpb(sector: &[u8], media_bytes: u64) -> Result<FatBpbInfo, FatError> {
    if sector.len() < FAT_MIN_SECTOR_BYTES {
        return Err(FatError::Truncated);
    }

    let jmp0 = read_u8(sector, 0).ok_or(FatError::Truncated)?;
    let sig0 = read_u8(sector, 510).ok_or(FatError::Truncated)?;
    let sig1 = read_u8(sector, 511).ok_or(FatError::Truncated)?;
    if (jmp0 != 0xEB && jmp0 != 0xE9) || sig0 != 0x55 || sig1 != 0xAA {
        return Err(FatError::BadMagic);
    }

    let byts_per_sec = read_le16(sector, 11).ok_or(FatError::Truncated)?;
    let sec_per_clus = read_u8(sector, 13).ok_or(FatError::Truncated)?;
    let resvd_sec_cnt = read_le16(sector, 14).ok_or(FatError::Truncated)?;
    let num_fats = read_u8(sector, 16).ok_or(FatError::Truncated)?;
    let root_ent_cnt = read_le16(sector, 17).ok_or(FatError::Truncated)?;
    let tot_sec16 = read_le16(sector, 19).ok_or(FatError::Truncated)?;
    let fat_sz16 = read_le16(sector, 22).ok_or(FatError::Truncated)?;
    let tot_sec32 = read_le32(sector, 32).ok_or(FatError::Truncated)?;
    let fat_sz32 = read_le32(sector, 36).ok_or(FatError::Truncated)?;

    if !is_valid_fat_sector_size(byts_per_sec) {
        return Err(FatError::BadAlignment);
    }
    if sec_per_clus == 0 || sec_per_clus > 128 || !sec_per_clus.is_power_of_two() {
        return Err(FatError::BadAlignment);
    }
    if resvd_sec_cnt == 0 || num_fats == 0 {
        return Err(FatError::OutOfBounds);
    }

    let tot_sec = if tot_sec16 != 0 {
        u32::from(tot_sec16)
    } else {
        tot_sec32
    };
    let fat_sz = if fat_sz16 != 0 {
        u32::from(fat_sz16)
    } else {
        fat_sz32
    };
    if tot_sec == 0 || fat_sz == 0 {
        return Err(FatError::OutOfBounds);
    }

    let root_dir_bytes = u64::from(root_ent_cnt)
        .checked_mul(32)
        .ok_or(FatError::Overflow)?
        .checked_add(u64::from(byts_per_sec - 1))
        .ok_or(FatError::Overflow)?;
    let root_dir_sectors = root_dir_bytes / u64::from(byts_per_sec);

    let fat_total_sectors = u64::from(num_fats)
        .checked_mul(u64::from(fat_sz))
        .ok_or(FatError::Overflow)?;
    let first_data_sector = u64::from(resvd_sec_cnt)
        .checked_add(fat_total_sectors)
        .ok_or(FatError::Overflow)?
        .checked_add(root_dir_sectors)
        .ok_or(FatError::Overflow)?;

    if first_data_sector >= u64::from(tot_sec) {
        return Err(FatError::OutOfBounds);
    }

    let data_sectors = u64::from(tot_sec) - first_data_sector;
    let cluster_count = data_sectors / u64::from(sec_per_clus);

    let volume_bytes = u64::from(tot_sec)
        .checked_mul(u64::from(byts_per_sec))
        .ok_or(FatError::Overflow)?;
    if media_bytes > 0 && volume_bytes > media_bytes {
        return Err(FatError::OutOfBounds);
    }

    let (fat_type, fat32_root_cluster, fat32_fs_version) = if cluster_count < FAT32_MIN_CLUSTERS {
        if fat_sz16 == 0 || root_ent_cnt == 0 {
            return Err(FatError::OutOfBounds);
        }
        let kind = if cluster_count <= FAT12_MAX_CLUSTERS {
            FatType::Fat12
        } else {
            FatType::Fat16
        };
        (kind, 0, 0)
    } else {
        if root_ent_cnt != 0 || fat_sz16 != 0 || fat_sz32 == 0 || tot_sec16 != 0 || tot_sec32 == 0 {
            return Err(FatError::OutOfBounds);
        }

        let fat32_fs_ver = read_le16(sector, 42).ok_or(FatError::Truncated)?;
        let fat32_root_clus = read_le32(sector, 44).ok_or(FatError::Truncated)?;
        let fat32_fs_info = read_le16(sector, 48).ok_or(FatError::Truncated)?;
        let fat32_bk_boot = read_le16(sector, 50).ok_or(FatError::Truncated)?;

        if fat32_fs_ver != 0 {
            return Err(FatError::Unsupported);
        }

        let max_cluster_num_plus_one = cluster_count.checked_add(2).ok_or(FatError::Overflow)?;
        if fat32_root_clus < 2 || u64::from(fat32_root_clus) >= max_cluster_num_plus_one {
            return Err(FatError::OutOfBounds);
        }

        let fat_bytes = u64::from(fat_sz32)
            .checked_mul(u64::from(byts_per_sec))
            .ok_or(FatError::Overflow)?;
        let max_fat_entries = fat_bytes / 4;
        if max_fat_entries < max_cluster_num_plus_one {
            return Err(FatError::OutOfBounds);
        }

        if fat32_fs_info != 0 && fat32_fs_info != 0xFFFF && fat32_fs_info >= resvd_sec_cnt {
            return Err(FatError::OutOfBounds);
        }
        if fat32_bk_boot != 0 && fat32_bk_boot != 0xFFFF && fat32_bk_boot >= resvd_sec_cnt {
            return Err(FatError::OutOfBounds);
        }

        (FatType::Fat32, fat32_root_clus, fat32_fs_ver)
    };

    Ok(FatBpbInfo {
        fat_type,
        bytes_per_sector: byts_per_sec,
        sectors_per_cluster: sec_per_clus,
        reserved_sectors: resvd_sec_cnt,
        num_fats,
        root_entry_count: root_ent_cnt,
        total_sectors: tot_sec,
        fat_size_sectors: fat_sz,
        root_dir_sectors: root_dir_sectors as u32,
        first_data_sector,
        data_sectors,
        cluster_count,
        fat32_root_cluster,
        fat32_fs_version,
        volume_bytes,
    })
}

/// Validates that `sector` describes a valid FAT32 volume (`CountofClusters >= 65525`
/// plus FAT32 BPB invariants).
pub fn validate_fat32_bpb(sector: &[u8], media_bytes: u64) -> Result<FatBpbInfo, FatError> {
    let info = inspect_bpb(sector, media_bytes)?;
    if info.fat_type != FatType::Fat32 {
        return Err(FatError::NotFat32);
    }
    Ok(info)
}

/// RAII guard that releases temporary Boot Services pages on every exit path.
struct TempPagesGuard {
    bs: *mut BootServices,
    phys: PhysicalAddress,
    pages: usize,
}

impl Drop for TempPagesGuard {
    fn drop(&mut self) {
        if !self.bs.is_null() && self.pages > 0 {
            // SAFETY: `self.phys` was allocated via `AllocatePages` on `self.bs`
            // with `self.pages` pages and has not yet been freed.
            unsafe {
                let free_pages = ptr::addr_of!((*self.bs).free_pages).read();
                let _ = free_pages(self.phys, self.pages);
            }
        }
    }
}

/// Probes a UEFI volume handle via `EFI_BLOCK_IO_PROTOCOL` (and optional
/// `EFI_DISK_IO_PROTOCOL`), reads LBA 0 into an `IoAlign`-aligned page buffer,
/// validates the FAT32 BPB (`CountofClusters >= 65525`), and releases the
/// temporary page buffer before returning.
///
/// # Safety
/// - `bs` must point to a valid, live UEFI `BootServices` table during Boot
///   Services on the single-core BSP.
/// - `volume_handle` and `agent_handle` must be valid UEFI handles.
pub unsafe fn is_volume_fat32(
    bs: *mut BootServices,
    volume_handle: Handle,
    agent_handle: Handle,
) -> Result<Option<FatBpbInfo>, EfiStatus> {
    if bs.is_null() || volume_handle.is_null() {
        return Err(EFI_UNSUPPORTED);
    }

    // SAFETY: Caller guarantees `bs` is a valid live `BootServices` table.
    let open_protocol = unsafe { ptr::addr_of!((*bs).open_protocol).read() };

    let bio_guid = BLOCK_IO_PROTOCOL_GUID;
    let mut bio_iface: *mut c_void = ptr::null_mut();
    // SAFETY: Querying `EFI_BLOCK_IO_PROTOCOL` via `GET_PROTOCOL`.
    let st = unsafe {
        open_protocol(
            volume_handle,
            &raw const bio_guid,
            &raw mut bio_iface,
            agent_handle,
            ptr::null_mut(),
            EFI_OPEN_PROTOCOL_GET_PROTOCOL,
        )
    };
    if !st.is_ok() || bio_iface.is_null() {
        return Err(if st.is_error() { st } else { EFI_UNSUPPORTED });
    }
    let block_io = bio_iface.cast::<BlockIoProtocol>();

    // Optional `EFI_DISK_IO_PROTOCOL`.
    let dio_guid = DISK_IO_PROTOCOL_GUID;
    let mut dio_iface: *mut c_void = ptr::null_mut();
    // SAFETY: Best-effort query of `EFI_DISK_IO_PROTOCOL` via `GET_PROTOCOL`.
    let dio_st = unsafe {
        open_protocol(
            volume_handle,
            &raw const dio_guid,
            &raw mut dio_iface,
            agent_handle,
            ptr::null_mut(),
            EFI_OPEN_PROTOCOL_GET_PROTOCOL,
        )
    };
    let disk_io = if dio_st.is_ok() && !dio_iface.is_null() {
        dio_iface.cast::<DiskIoProtocol>()
    } else {
        ptr::null_mut()
    };

    // SAFETY: `block_io` is a live firmware protocol instance.
    let media_ptr = unsafe { ptr::addr_of!((*block_io).media).read() };
    if media_ptr.is_null() {
        return Err(EFI_UNSUPPORTED);
    }
    // SAFETY: `media_ptr` points to a live `EFI_BLOCK_IO_MEDIA`.
    let media = unsafe { ptr::read(media_ptr) };
    if media.media_present == 0 {
        return Err(EfiStatus::NO_MEDIA);
    }

    let block_size = media.block_size;
    if (block_size as usize) < FAT_MIN_SECTOR_BYTES
        || block_size > MAX_BLOCK_SIZE
        || !block_size.is_power_of_two()
    {
        return Err(EFI_UNSUPPORTED);
    }

    let align: u64 = if media.io_align <= 1 {
        1
    } else {
        u64::from(media.io_align)
    };
    if !align.is_power_of_two() || align > MAX_IO_ALIGN {
        return Err(EFI_UNSUPPORTED);
    }

    let total_blocks = media.last_block.checked_add(1).ok_or(EFI_DEVICE_ERROR)?;
    let media_bytes = total_blocks
        .checked_mul(u64::from(block_size))
        .ok_or(EFI_DEVICE_ERROR)?;

    let alloc_bytes = if align <= UEFI_PAGE_SIZE {
        u64::from(block_size)
    } else {
        u64::from(block_size)
            .checked_add(align)
            .ok_or(EfiStatus::OUT_OF_RESOURCES)?
    };
    let pages_u64 = alloc_bytes.div_ceil(UEFI_PAGE_SIZE);
    let pages = usize::try_from(pages_u64).map_err(|_| EfiStatus::OUT_OF_RESOURCES)?;
    if pages == 0 {
        return Err(EfiStatus::OUT_OF_RESOURCES);
    }

    let mut raw_phys: PhysicalAddress = 0;
    // SAFETY: `bs` is live; allocating temporary Boot Services data pages.
    let alloc_st = unsafe {
        let allocate_pages = ptr::addr_of!((*bs).allocate_pages).read();
        allocate_pages(
            ALLOCATE_ANY_PAGES,
            MEMORY_TYPE_BOOT_SERVICES_DATA,
            pages,
            &raw mut raw_phys,
        )
    };
    if !alloc_st.is_ok() {
        return Err(alloc_st);
    }
    let _guard = TempPagesGuard {
        bs,
        phys: raw_phys,
        pages,
    };

    let aligned_addr = if align <= UEFI_PAGE_SIZE {
        raw_phys
    } else {
        let mask = align - 1;
        raw_phys
            .checked_add(mask)
            .ok_or(EfiStatus::OUT_OF_RESOURCES)?
            & !mask
    };
    let sector_ptr = aligned_addr as usize as *mut u8;
    let block_size_usize = block_size as usize;

    // Zero buffer before firmware I/O so partial reads cannot expose stale bytes.
    // SAFETY: `[sector_ptr, sector_ptr + block_size_usize)` lies inside the
    // freshly allocated `pages * 4096` byte Boot Services buffer.
    unsafe {
        ptr::write_bytes(sector_ptr, 0u8, block_size_usize);
    }

    let mut read_st = EFI_UNSUPPORTED;
    if !disk_io.is_null() {
        // SAFETY: `disk_io` is a live `EFI_DISK_IO_PROTOCOL`.
        if let Some(read_disk) = unsafe { ptr::addr_of!((*disk_io).read_disk).read() } {
            // SAFETY: Buffer is aligned and holds `block_size_usize` writable bytes.
            read_st = unsafe {
                read_disk(
                    disk_io,
                    media.media_id,
                    0,
                    block_size_usize,
                    sector_ptr.cast::<c_void>(),
                )
            };
        }
    }
    if read_st == EFI_UNSUPPORTED {
        // SAFETY: `block_io` is a live `EFI_BLOCK_IO_PROTOCOL`.
        if let Some(read_blocks) = unsafe { ptr::addr_of!((*block_io).read_blocks).read() } {
            // SAFETY: Buffer satisfies `IoAlign` and holds `block_size_usize` bytes.
            read_st = unsafe {
                read_blocks(
                    block_io,
                    media.media_id,
                    0,
                    block_size_usize,
                    sector_ptr.cast::<c_void>(),
                )
            };
        }
    }

    if !read_st.is_ok() {
        return Err(read_st);
    }

    // SAFETY: Firmware populated `[sector_ptr, sector_ptr + block_size_usize)`.
    let sector_slice = unsafe { slice::from_raw_parts(sector_ptr.cast_const(), block_size_usize) };
    match validate_fat32_bpb(sector_slice, media_bytes) {
        Ok(info) => Ok(Some(info)),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fat32_sector(
        byts_per_sec: u16,
        sec_per_clus: u8,
        resvd: u16,
        num_fats: u8,
        fat_sz32: u32,
        tot_sec32: u32,
        root_clus: u32,
    ) -> [u8; 512] {
        let mut s = [0u8; 512];
        s[0] = 0xEB;
        s[1] = 0x58;
        s[2] = 0x90;
        s[11..13].copy_from_slice(&byts_per_sec.to_le_bytes());
        s[13] = sec_per_clus;
        s[14..16].copy_from_slice(&resvd.to_le_bytes());
        s[16] = num_fats;
        s[17..19].copy_from_slice(&0u16.to_le_bytes()); // root_ent_cnt = 0
        s[19..21].copy_from_slice(&0u16.to_le_bytes()); // tot_sec16 = 0
        s[22..24].copy_from_slice(&0u16.to_le_bytes()); // fat_sz16 = 0
        s[32..36].copy_from_slice(&tot_sec32.to_le_bytes());
        s[36..40].copy_from_slice(&fat_sz32.to_le_bytes());
        s[42..44].copy_from_slice(&0u16.to_le_bytes()); // fs_ver = 0
        s[44..48].copy_from_slice(&root_clus.to_le_bytes());
        s[48..50].copy_from_slice(&1u16.to_le_bytes()); // fs_info = 1
        s[50..52].copy_from_slice(&6u16.to_le_bytes()); // bk_boot = 6
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    #[test]
    fn valid_fat32_at_exact_65525_boundary_and_make_esp_geometry() {
        // Exact boundary: first_data = 32 + 2*512 = 1056; data_sectors = 65525 -> 65525 clusters.
        let s = make_fat32_sector(512, 1, 32, 2, 512, 1056 + 65525, 2);
        let info = validate_fat32_bpb(&s, (1056u64 + 65525u64) * 512)
            .expect("exact 65525-cluster FAT32 must pass");
        assert_eq!(info.fat_type, FatType::Fat32);
        assert_eq!(info.cluster_count, 65525);
        assert_eq!(info.fat32_root_cluster, 2);

        // make_esp.py geometry: 128991 sectors, 32 reserved, 2 FATs of 1000 sectors -> 126959 clusters.
        let esp = make_fat32_sector(512, 1, 32, 2, 1000, 128_991, 2);
        let esp_info =
            validate_fat32_bpb(&esp, 128_991 * 512).expect("make_esp.py FAT32 geometry must pass");
        assert_eq!(esp_info.fat_type, FatType::Fat32);
        assert_eq!(esp_info.cluster_count, 126_959);
    }

    #[test]
    fn rejects_fat16_fat12_and_malformed_bpb() {
        // Valid FAT16 with 65524 clusters (one below FAT32 threshold).
        let mut fat16 = [0u8; 512];
        fat16[0] = 0xEB;
        fat16[11..13].copy_from_slice(&512u16.to_le_bytes());
        fat16[13] = 1;
        fat16[14..16].copy_from_slice(&1u16.to_le_bytes());
        fat16[16] = 2;
        fat16[17..19].copy_from_slice(&512u16.to_le_bytes()); // root_dir_sectors = 32
        fat16[22..24].copy_from_slice(&256u16.to_le_bytes());
        let first_data = 1 + 2 * 256 + 32;
        let tot = first_data + 65524;
        fat16[32..36].copy_from_slice(&(tot as u32).to_le_bytes());
        fat16[510] = 0x55;
        fat16[511] = 0xAA;

        let inspected = inspect_bpb(&fat16, 0).expect("valid FAT16 must inspect");
        assert_eq!(inspected.fat_type, FatType::Fat16);
        assert_eq!(inspected.cluster_count, 65524);
        assert_eq!(validate_fat32_bpb(&fat16, 0), Err(FatError::NotFat32));

        // Bad boot signature.
        let mut bad_sig = make_fat32_sector(512, 1, 32, 2, 512, 1056 + 65525, 2);
        bad_sig[511] = 0x00;
        assert_eq!(validate_fat32_bpb(&bad_sig, 0), Err(FatError::BadMagic));

        // Truncated sector.
        assert_eq!(validate_fat32_bpb(&bad_sig[..511], 0), Err(FatError::Truncated));

        // Volume exceeds media_bytes.
        let valid = make_fat32_sector(512, 1, 32, 2, 512, 1056 + 65525, 2);
        assert_eq!(
            validate_fat32_bpb(&valid, (1056 + 65525) * 512 - 1),
            Err(FatError::OutOfBounds)
        );

        // Non-zero FAT32 FS version rejected.
        let mut bad_ver = valid;
        bad_ver[42..44].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(validate_fat32_bpb(&bad_ver, 0), Err(FatError::Unsupported));

        // Root cluster out of range (< 2).
        let bad_root = make_fat32_sector(512, 1, 32, 2, 512, 1056 + 65525, 1);
        assert_eq!(validate_fat32_bpb(&bad_root, 0), Err(FatError::OutOfBounds));

        // FAT32 table too small for cluster_count + 2 entries.
        let tiny_fat = make_fat32_sector(512, 1, 32, 2, 100, 32 + 200 + 65525, 2);
        assert_eq!(validate_fat32_bpb(&tiny_fat, 0), Err(FatError::OutOfBounds));
    }
}
