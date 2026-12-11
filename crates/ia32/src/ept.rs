//! Intel Extended Page Table (EPT) paging structure entries.
//!
//! Reference: `vendor/ia32-doc/out/ia32.hpp`
//! (`ept_pml4e`, `ept_pdpte`, `ept_pdpte_1gb`, `ept_pde`, `ept_pde_2mb`, `ept_pte`).

use core::mem::{align_of, size_of};

/// EPT PML4 Entry referencing an EPT Page-Directory-Pointer Table.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct EptPml4e(pub u64);

impl_bitfield_wrapper!(EptPml4e, u64);

impl EptPml4e {
    bitfield_bool!(read_access, set_read_access, 0, u64);
    bitfield_bool!(write_access, set_write_access, 1, u64);
    bitfield_bool!(execute_access, set_execute_access, 2, u64);
    bitfield_bool!(accessed, set_accessed, 8, u64);
    bitfield_bool!(user_mode_execute, set_user_mode_execute, 10, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
}

/// EPT Page-Directory-Pointer-Table Entry referencing an EPT Page Directory.
///
/// Exposes [`Self::large_page`] at bit 7 to distinguish 1-GiB leaf entries (`(flags >> 7) & 1`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct EptPdpte(pub u64);

impl_bitfield_wrapper!(EptPdpte, u64);

impl EptPdpte {
    bitfield_bool!(read_access, set_read_access, 0, u64);
    bitfield_bool!(write_access, set_write_access, 1, u64);
    bitfield_bool!(execute_access, set_execute_access, 2, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bool!(accessed, set_accessed, 8, u64);
    bitfield_bool!(user_mode_execute, set_user_mode_execute, 10, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
}

/// EPT Page-Directory-Pointer-Table Entry mapping a 1-GiB page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct EptPdpte1Gb(pub u64);

impl_bitfield_wrapper!(EptPdpte1Gb, u64);

impl EptPdpte1Gb {
    bitfield_bool!(read_access, set_read_access, 0, u64);
    bitfield_bool!(write_access, set_write_access, 1, u64);
    bitfield_bool!(execute_access, set_execute_access, 2, u64);
    bitfield_bits!(memory_type, set_memory_type, 3, 3, u8, u64);
    bitfield_bool!(ignore_pat, set_ignore_pat, 6, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bool!(accessed, set_accessed, 8, u64);
    bitfield_bool!(dirty, set_dirty, 9, u64);
    bitfield_bool!(user_mode_execute, set_user_mode_execute, 10, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 30, 18, u64, u64);
    bitfield_bool!(verify_guest_paging, set_verify_guest_paging, 57, u64);
    bitfield_bool!(paging_write_access, set_paging_write_access, 58, u64);
    bitfield_bool!(supervisor_shadow_stack, set_supervisor_shadow_stack, 60, u64);
    bitfield_bool!(suppress_ve, set_suppress_ve, 63, u64);
}

/// EPT Page-Directory Entry referencing an EPT Page Table.
///
/// Exposes [`Self::large_page`] at bit 7 to distinguish 2-MiB leaf entries (`(flags >> 7) & 1`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct EptPde(pub u64);

impl_bitfield_wrapper!(EptPde, u64);

impl EptPde {
    bitfield_bool!(read_access, set_read_access, 0, u64);
    bitfield_bool!(write_access, set_write_access, 1, u64);
    bitfield_bool!(execute_access, set_execute_access, 2, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bool!(accessed, set_accessed, 8, u64);
    bitfield_bool!(user_mode_execute, set_user_mode_execute, 10, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
}

/// EPT Page-Directory Entry mapping a 2-MiB page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct EptPde2Mb(pub u64);

impl_bitfield_wrapper!(EptPde2Mb, u64);

impl EptPde2Mb {
    bitfield_bool!(read_access, set_read_access, 0, u64);
    bitfield_bool!(write_access, set_write_access, 1, u64);
    bitfield_bool!(execute_access, set_execute_access, 2, u64);
    bitfield_bits!(memory_type, set_memory_type, 3, 3, u8, u64);
    bitfield_bool!(ignore_pat, set_ignore_pat, 6, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bool!(accessed, set_accessed, 8, u64);
    bitfield_bool!(dirty, set_dirty, 9, u64);
    bitfield_bool!(user_mode_execute, set_user_mode_execute, 10, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 21, 27, u64, u64);
    bitfield_bool!(verify_guest_paging, set_verify_guest_paging, 57, u64);
    bitfield_bool!(paging_write_access, set_paging_write_access, 58, u64);
    bitfield_bool!(supervisor_shadow_stack, set_supervisor_shadow_stack, 60, u64);
    bitfield_bool!(suppress_ve, set_suppress_ve, 63, u64);
}

/// EPT Page-Table Entry mapping a 4-KiB page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct EptPte(pub u64);

impl_bitfield_wrapper!(EptPte, u64);

impl EptPte {
    bitfield_bool!(read_access, set_read_access, 0, u64);
    bitfield_bool!(write_access, set_write_access, 1, u64);
    bitfield_bool!(execute_access, set_execute_access, 2, u64);
    bitfield_bits!(memory_type, set_memory_type, 3, 3, u8, u64);
    bitfield_bool!(ignore_pat, set_ignore_pat, 6, u64);
    bitfield_bool!(accessed, set_accessed, 8, u64);
    bitfield_bool!(dirty, set_dirty, 9, u64);
    bitfield_bool!(user_mode_execute, set_user_mode_execute, 10, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
    bitfield_bool!(verify_guest_paging, set_verify_guest_paging, 57, u64);
    bitfield_bool!(paging_write_access, set_paging_write_access, 58, u64);
    bitfield_bool!(supervisor_shadow_stack, set_supervisor_shadow_stack, 60, u64);
    bitfield_bool!(sub_page_write_permissions, set_sub_page_write_permissions, 61, u64);
    bitfield_bool!(suppress_ve, set_suppress_ve, 63, u64);
}

const _: () = {
    assert!(size_of::<EptPml4e>() == 8);
    assert!(align_of::<EptPml4e>() == 8);
    assert!(size_of::<EptPdpte>() == 8);
    assert!(align_of::<EptPdpte>() == 8);
    assert!(size_of::<EptPdpte1Gb>() == 8);
    assert!(align_of::<EptPdpte1Gb>() == 8);
    assert!(size_of::<EptPde>() == 8);
    assert!(align_of::<EptPde>() == 8);
    assert!(size_of::<EptPde2Mb>() == 8);
    assert!(align_of::<EptPde2Mb>() == 8);
    assert!(size_of::<EptPte>() == 8);
    assert!(align_of::<EptPte>() == 8);
};
