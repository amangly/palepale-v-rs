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
/// (also used by `hyper-v-rs` to transport EPTP / AMD nested CR3 values).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Cr3(pub u64);

impl_bitfield_wrapper!(Cr3, u64);

impl Cr3 {
    bitfield_bool!(page_level_write_through, set_page_level_write_through, 3, u64);
    bitfield_bool!(page_level_cache_disable, set_page_level_cache_disable, 4, u64);
    bitfield_bits!(address_of_page_directory, set_address_of_page_directory, 12, 36, u64, u64);
    bitfield_bool!(lam57_user_pointer_enable, set_lam57_user_pointer_enable, 61, u64);
    bitfield_bool!(lam48_user_pointer_enable, set_lam48_user_pointer_enable, 62, u64);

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
};
