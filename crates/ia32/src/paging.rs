//! 4-level x86-64 paging structure entries (also used for AMD NPT).
//!
//! Reference: `vendor/ia32-doc/out/ia32.hpp`
//! (`pml4e_64`, `pdpte_64`, `pdpte_1gb_64`, `pde_64`, `pde_2mb_64`, `pte_64`).

use core::mem::{align_of, size_of};

/// 4-Level PML4 Entry referencing a Page-Directory-Pointer Table.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Pml4e64(pub u64);

impl_bitfield_wrapper!(Pml4e64, u64);

impl Pml4e64 {
    bitfield_bool!(present, set_present, 0, u64);
    bitfield_bool!(write, set_write, 1, u64);
    bitfield_bool!(supervisor, set_supervisor, 2, u64);
    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bool!(accessed, set_accessed, 5, u64);
    bitfield_bool!(must_be_zero, set_must_be_zero, 7, u64);
    bitfield_bits!(ignored_1, set_ignored_1, 8, 3, u8, u64);
    bitfield_bool!(restart, set_restart, 11, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
    bitfield_bits!(ignored_2, set_ignored_2, 52, 11, u16, u64);
    bitfield_bool!(execute_disable, set_execute_disable, 63, u64);
}

/// 4-Level Page-Directory-Pointer-Table Entry referencing a Page Directory.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Pdpte64(pub u64);

impl_bitfield_wrapper!(Pdpte64, u64);

impl Pdpte64 {
    bitfield_bool!(present, set_present, 0, u64);
    bitfield_bool!(write, set_write, 1, u64);
    bitfield_bool!(supervisor, set_supervisor, 2, u64);
    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bool!(accessed, set_accessed, 5, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bits!(ignored_1, set_ignored_1, 8, 3, u8, u64);
    bitfield_bool!(restart, set_restart, 11, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
    bitfield_bits!(ignored_2, set_ignored_2, 52, 11, u16, u64);
    bitfield_bool!(execute_disable, set_execute_disable, 63, u64);
}

/// 4-Level Page-Directory-Pointer-Table Entry mapping a 1-GiB page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Pdpte1Gb64(pub u64);

impl_bitfield_wrapper!(Pdpte1Gb64, u64);

impl Pdpte1Gb64 {
    bitfield_bool!(present, set_present, 0, u64);
    bitfield_bool!(write, set_write, 1, u64);
    bitfield_bool!(supervisor, set_supervisor, 2, u64);
    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bool!(accessed, set_accessed, 5, u64);
    bitfield_bool!(dirty, set_dirty, 6, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bool!(global, set_global, 8, u64);
    bitfield_bits!(ignored_1, set_ignored_1, 9, 2, u8, u64);
    bitfield_bool!(restart, set_restart, 11, u64);
    bitfield_bool!(pat, set_pat, 12, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 30, 18, u64, u64);
    bitfield_bits!(ignored_2, set_ignored_2, 52, 7, u8, u64);
    bitfield_bits!(protection_key, set_protection_key, 59, 4, u8, u64);
    bitfield_bool!(execute_disable, set_execute_disable, 63, u64);
}

/// 4-Level Page-Directory Entry referencing a Page Table.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Pde64(pub u64);

impl_bitfield_wrapper!(Pde64, u64);

impl Pde64 {
    bitfield_bool!(present, set_present, 0, u64);
    bitfield_bool!(write, set_write, 1, u64);
    bitfield_bool!(supervisor, set_supervisor, 2, u64);
    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bool!(accessed, set_accessed, 5, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bits!(ignored_1, set_ignored_1, 8, 3, u8, u64);
    bitfield_bool!(restart, set_restart, 11, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
    bitfield_bits!(ignored_2, set_ignored_2, 52, 11, u16, u64);
    bitfield_bool!(execute_disable, set_execute_disable, 63, u64);
}

/// 4-Level Page-Directory Entry mapping a 2-MiB page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Pde2Mb64(pub u64);

impl_bitfield_wrapper!(Pde2Mb64, u64);

impl Pde2Mb64 {
    bitfield_bool!(present, set_present, 0, u64);
    bitfield_bool!(write, set_write, 1, u64);
    bitfield_bool!(supervisor, set_supervisor, 2, u64);
    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bool!(accessed, set_accessed, 5, u64);
    bitfield_bool!(dirty, set_dirty, 6, u64);
    bitfield_bool!(large_page, set_large_page, 7, u64);
    bitfield_bool!(global, set_global, 8, u64);
    bitfield_bits!(ignored_1, set_ignored_1, 9, 2, u8, u64);
    bitfield_bool!(restart, set_restart, 11, u64);
    bitfield_bool!(pat, set_pat, 12, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 21, 27, u64, u64);
    bitfield_bits!(ignored_2, set_ignored_2, 52, 7, u8, u64);
    bitfield_bits!(protection_key, set_protection_key, 59, 4, u8, u64);
    bitfield_bool!(execute_disable, set_execute_disable, 63, u64);
}

/// 4-Level Page-Table Entry mapping a 4-KiB page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Pte64(pub u64);

impl_bitfield_wrapper!(Pte64, u64);

impl Pte64 {
    bitfield_bool!(present, set_present, 0, u64);
    bitfield_bool!(write, set_write, 1, u64);
    bitfield_bool!(supervisor, set_supervisor, 2, u64);
    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bool!(accessed, set_accessed, 5, u64);
    bitfield_bool!(dirty, set_dirty, 6, u64);
    bitfield_bool!(pat, set_pat, 7, u64);
    bitfield_bool!(global, set_global, 8, u64);
    bitfield_bits!(ignored_1, set_ignored_1, 9, 2, u8, u64);
    bitfield_bool!(restart, set_restart, 11, u64);
    bitfield_bits!(page_frame_number, set_page_frame_number, 12, 36, u64, u64);
    bitfield_bits!(ignored_2, set_ignored_2, 52, 7, u8, u64);
    bitfield_bits!(protection_key, set_protection_key, 59, 4, u8, u64);
    bitfield_bool!(execute_disable, set_execute_disable, 63, u64);
}

const _: () = {
    assert!(size_of::<Pml4e64>() == 8);
    assert!(align_of::<Pml4e64>() == 8);
    assert!(size_of::<Pdpte64>() == 8);
    assert!(align_of::<Pdpte64>() == 8);
    assert!(size_of::<Pdpte1Gb64>() == 8);
    assert!(align_of::<Pdpte1Gb64>() == 8);
    assert!(size_of::<Pde64>() == 8);
    assert!(align_of::<Pde64>() == 8);
    assert!(size_of::<Pde2Mb64>() == 8);
    assert!(align_of::<Pde2Mb64>() == 8);
    assert!(size_of::<Pte64>() == 8);
    assert!(align_of::<Pte64>() == 8);
};
