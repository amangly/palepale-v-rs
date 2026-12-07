//! Guest general-purpose register snapshot layout.
//!
//! Reference source: `reference-hyper-reV/shared/guest_regs.hpp`.

use core::mem::{align_of, offset_of, size_of};

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestRegs {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

const _: () = assert!(size_of::<GuestRegs>() == 128);
const _: () = assert!(align_of::<GuestRegs>() == 8);
const _: () = assert!(offset_of!(GuestRegs, rax) == 0);
const _: () = assert!(offset_of!(GuestRegs, rcx) == 8);
const _: () = assert!(offset_of!(GuestRegs, rdx) == 16);
const _: () = assert!(offset_of!(GuestRegs, rbx) == 24);
const _: () = assert!(offset_of!(GuestRegs, rsp) == 32);
const _: () = assert!(offset_of!(GuestRegs, rbp) == 40);
const _: () = assert!(offset_of!(GuestRegs, rsi) == 48);
const _: () = assert!(offset_of!(GuestRegs, rdi) == 56);
const _: () = assert!(offset_of!(GuestRegs, r8) == 64);
const _: () = assert!(offset_of!(GuestRegs, r9) == 72);
const _: () = assert!(offset_of!(GuestRegs, r10) == 80);
const _: () = assert!(offset_of!(GuestRegs, r11) == 88);
const _: () = assert!(offset_of!(GuestRegs, r12) == 96);
const _: () = assert!(offset_of!(GuestRegs, r13) == 104);
const _: () = assert!(offset_of!(GuestRegs, r14) == 112);
const _: () = assert!(offset_of!(GuestRegs, r15) == 120);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_regs_layout() {
        assert_eq!(size_of::<GuestRegs>(), 128);
        assert_eq!(align_of::<GuestRegs>(), 8);
        assert_eq!(offset_of!(GuestRegs, rax), 0);
        assert_eq!(offset_of!(GuestRegs, rcx), 8);
        assert_eq!(offset_of!(GuestRegs, rdx), 16);
        assert_eq!(offset_of!(GuestRegs, rbx), 24);
        assert_eq!(offset_of!(GuestRegs, rsp), 32);
        assert_eq!(offset_of!(GuestRegs, rbp), 40);
        assert_eq!(offset_of!(GuestRegs, rsi), 48);
        assert_eq!(offset_of!(GuestRegs, rdi), 56);
        assert_eq!(offset_of!(GuestRegs, r8), 64);
        assert_eq!(offset_of!(GuestRegs, r9), 72);
        assert_eq!(offset_of!(GuestRegs, r10), 80);
        assert_eq!(offset_of!(GuestRegs, r11), 88);
        assert_eq!(offset_of!(GuestRegs, r12), 96);
        assert_eq!(offset_of!(GuestRegs, r13), 104);
        assert_eq!(offset_of!(GuestRegs, r14), 112);
        assert_eq!(offset_of!(GuestRegs, r15), 120);
    }
}
