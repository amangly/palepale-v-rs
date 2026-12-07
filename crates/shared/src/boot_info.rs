//! Boot-time handoff structures passed from `uefi-boot` to `hyperv-attachment`.
//!
//! Reference source: `reference-hyper-reV/shared/boot_info.hpp`.

use core::mem::{align_of, offset_of, size_of};
use core::ptr;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhysRange {
    pub base: usize,
    pub size: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfo {
    pub orig_vmexit_handler: *mut u8,
    pub vmcb_gadget: *mut u8,
    pub boot_img: PhysRange,
    pub heap_range: PhysRange,
    pub usable_heap_base: usize,
    pub curr_cpu_id_gs_off: u32,
    pub cpu_count: usize,
}

impl Default for BootInfo {
    fn default() -> Self {
        Self {
            orig_vmexit_handler: ptr::null_mut(),
            vmcb_gadget: ptr::null_mut(),
            boot_img: PhysRange::default(),
            heap_range: PhysRange::default(),
            usable_heap_base: 0,
            curr_cpu_id_gs_off: 0,
            cpu_count: 0,
        }
    }
}

const _: () = assert!(size_of::<PhysRange>() == 16);
const _: () = assert!(align_of::<PhysRange>() == 8);
const _: () = assert!(offset_of!(PhysRange, base) == 0);
const _: () = assert!(offset_of!(PhysRange, size) == 8);

const _: () = assert!(size_of::<BootInfo>() == 72);
const _: () = assert!(align_of::<BootInfo>() == 8);
const _: () = assert!(offset_of!(BootInfo, orig_vmexit_handler) == 0);
const _: () = assert!(offset_of!(BootInfo, vmcb_gadget) == 8);
const _: () = assert!(offset_of!(BootInfo, boot_img) == 16);
const _: () = assert!(offset_of!(BootInfo, heap_range) == 32);
const _: () = assert!(offset_of!(BootInfo, usable_heap_base) == 48);
const _: () = assert!(offset_of!(BootInfo, curr_cpu_id_gs_off) == 56);
const _: () = assert!(offset_of!(BootInfo, cpu_count) == 64);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phys_range_layout() {
        assert_eq!(size_of::<PhysRange>(), 16);
        assert_eq!(align_of::<PhysRange>(), 8);
        assert_eq!(offset_of!(PhysRange, base), 0);
        assert_eq!(offset_of!(PhysRange, size), 8);
    }

    #[test]
    fn boot_info_layout() {
        assert_eq!(size_of::<BootInfo>(), 72);
        assert_eq!(align_of::<BootInfo>(), 8);
        assert_eq!(offset_of!(BootInfo, orig_vmexit_handler), 0);
        assert_eq!(offset_of!(BootInfo, vmcb_gadget), 8);
        assert_eq!(offset_of!(BootInfo, boot_img), 16);
        assert_eq!(offset_of!(BootInfo, heap_range), 32);
        assert_eq!(offset_of!(BootInfo, usable_heap_base), 48);
        assert_eq!(offset_of!(BootInfo, curr_cpu_id_gs_off), 56);
        assert_eq!(offset_of!(BootInfo, cpu_count), 64);
    }
}
