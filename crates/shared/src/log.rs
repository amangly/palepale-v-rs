//! Hypervisor execution log ring constants and entry layout.
//!
//! Reference source: `reference-hyper-reV/shared/log.hpp`.

use core::mem::{align_of, offset_of, size_of};

use crate::guest_regs::GuestRegs;

pub const RING_CAPACITY: usize = 800;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogEntry {
    pub regs: GuestRegs,
    pub rip: u64,
    pub cr3: u64,
    pub stack_data: [u64; 5],
}

const _: () = assert!(RING_CAPACITY == 800);
const _: () = assert!(size_of::<LogEntry>() == 184);
const _: () = assert!(align_of::<LogEntry>() == 8);
const _: () = assert!(offset_of!(LogEntry, regs) == 0);
const _: () = assert!(offset_of!(LogEntry, rip) == 128);
const _: () = assert!(offset_of!(LogEntry, cr3) == 136);
const _: () = assert!(offset_of!(LogEntry, stack_data) == 144);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_entry_layout_and_constants() {
        assert_eq!(RING_CAPACITY, 800);
        assert_eq!(size_of::<LogEntry>(), 184);
        assert_eq!(align_of::<LogEntry>(), 8);
        assert_eq!(offset_of!(LogEntry, regs), 0);
        assert_eq!(offset_of!(LogEntry, rip), 128);
        assert_eq!(offset_of!(LogEntry, cr3), 136);
        assert_eq!(offset_of!(LogEntry, stack_data), 144);
    }
}
