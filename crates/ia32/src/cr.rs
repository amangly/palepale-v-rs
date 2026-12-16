//! x86-64 control register definitions (`CR0`, `CR3`).
//!
//! Reference: `vendor/ia32-doc/out/ia32.hpp` (`cr0`, `cr3`).

use core::mem::{align_of, size_of};

/// Control Register 0 (`CR0`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Cr0(pub u64);

impl_bitfield_wrapper!(Cr0, u64);

impl Cr0 {
    bitfield_bool!(protection_enable, set_protection_enable, 0, u64);
    bitfield_bool!(monitor_coprocessor, set_monitor_coprocessor, 1, u64);
    bitfield_bool!(emulate_fpu, set_emulate_fpu, 2, u64);
    bitfield_bool!(task_switched, set_task_switched, 3, u64);
    bitfield_bool!(extension_type, set_extension_type, 4, u64);
    bitfield_bool!(numeric_error, set_numeric_error, 5, u64);
    bitfield_bool!(write_protect, set_write_protect, 16, u64);
    bitfield_bool!(alignment_mask, set_alignment_mask, 18, u64);
    bitfield_bool!(not_write_through, set_not_write_through, 29, u64);
    bitfield_bool!(cache_disable, set_cache_disable, 30, u64);
    bitfield_bool!(paging_enable, set_paging_enable, 31, u64);
}

/// Control Register 3 (`CR3`).
///
/// Holds the 36-bit page-directory / PML4 physical frame number in bits `[47:12]`
/// (also used by `palepale-v` to transport EPTP / AMD nested CR3 values).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Cr3(pub u64);

impl_bitfield_wrapper!(Cr3, u64);

impl Cr3 {
    /// Bitmask covering the 36-bit page-directory / PML4 physical frame field in bits `[47:12]`,
    /// agreeing with `shared::hypercall::CR3_PAGE_TABLE_MASK` (`0x0000_FFFF_FFFF_F000`).
    pub const PAGE_DIRECTORY_MASK: u64 = 0x0000_FFFF_FFFF_F000;

    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bits!(address_of_page_directory, set_address_of_page_directory, 12, 36, u64, u64);
    bitfield_bool!(lam57_user_pointer_enable, set_lam57_user_pointer_enable, 61, u64);
    bitfield_bool!(lam48_user_pointer_enable, set_lam48_user_pointer_enable, 62, u64);

    /// Returns the 4 KiB-aligned 48-bit physical address of the PML4 page directory
    /// (`self.address_of_page_directory() << 12 == self.raw() & Self::PAGE_DIRECTORY_MASK`).
    #[inline]
    pub const fn page_directory_phys(self) -> u64 {
        self.address_of_page_directory() << 12
    }

    /// Alias for [`Self::page_level_write_through`] (bit 3).
    #[inline]
    pub const fn pwt(self) -> bool {
        self.page_level_write_through()
    }

    /// Alias for [`Self::set_page_level_write_through`] (bit 3).
    #[inline]
    pub const fn set_pwt(&mut self, value: bool) {
        self.set_page_level_write_through(value);
    }

    /// Alias for [`Self::page_level_cache_disable`] (bit 4).
    #[inline]
    pub const fn pcd(self) -> bool {
        self.page_level_cache_disable()
    }

    /// Alias for [`Self::set_page_level_cache_disable`] (bit 4).
    #[inline]
    pub const fn set_pcd(&mut self, value: bool) {
        self.set_page_level_cache_disable(value);
    }
}

const _: () = {
    assert!(size_of::<Cr0>() == 8);
    assert!(align_of::<Cr0>() == 8);
    assert!(size_of::<Cr3>() == 8);
    assert!(align_of::<Cr3>() == 8);
    assert!(Cr3::PAGE_DIRECTORY_MASK == 0x0000_FFFF_FFFF_F000);
    assert!(Cr3(u64::MAX).page_directory_phys() == Cr3::PAGE_DIRECTORY_MASK);
    assert!(Cr3(0x000F_0000_0000_0018).page_directory_phys() == 0);
};
