//! Address and permission layouts from `hyperv-attachment/src/arch/defs.hpp`.

use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

pub type PhysAddr = u64;
pub const PAGE_SHIFT: usize = 12;
pub const LARGE_PAGE_SHIFT: usize = 21;
pub const LARGE_PAGE_1GB_SHIFT: usize = 30;
pub const PAGE_SIZE: usize = 0x1000;
pub const PAGE_MASK: usize = PAGE_SIZE - 1;
pub const PAGING_ENTRY_COUNT: usize = 512;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtAddr(pub u64);

impl VirtAddr {
    pub const fn off(self) -> usize {
        (self.0 & 0xfff) as usize
    }
    pub const fn pte(self) -> usize {
        ((self.0 >> 12) & 0x1ff) as usize
    }
    pub const fn pde(self) -> usize {
        ((self.0 >> 21) & 0x1ff) as usize
    }
    pub const fn pdpte(self) -> usize {
        ((self.0 >> 30) & 0x1ff) as usize
    }
    pub const fn pml4e(self) -> usize {
        ((self.0 >> 39) & 0x1ff) as usize
    }
    pub const fn reserved(self) -> u16 {
        (self.0 >> 48) as u16
    }
    pub const fn set_off(&mut self, value: usize) {
        self.0 = (self.0 & !0xfffu64) | ((value as u64) & 0xfff);
    }
    pub const fn set_pte(&mut self, value: usize) {
        self.0 = (self.0 & !(0x1ffu64 << 12)) | (((value as u64) & 0x1ff) << 12);
    }
    pub const fn set_pde(&mut self, value: usize) {
        self.0 = (self.0 & !(0x1ffu64 << 21)) | (((value as u64) & 0x1ff) << 21);
    }
    pub const fn set_pdpte(&mut self, value: usize) {
        self.0 = (self.0 & !(0x1ffu64 << 30)) | (((value as u64) & 0x1ff) << 30);
    }
    pub const fn set_pml4e(&mut self, value: usize) {
        self.0 = (self.0 & !(0x1ffu64 << 39)) | (((value as u64) & 0x1ff) << 39);
    }
    pub const fn set_reserved(&mut self, value: u16) {
        self.0 = (self.0 & !(0xffffu64 << 48)) | (((value as u64) & 0xffff) << 48);
    }
}

/// Raw byte permissions: complement preserves all eight bits, as in C++.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagePerm(pub u8);

impl PagePerm {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const EXECUTE: Self = Self(4);
    pub const RW: Self = Self(3);
    pub const RX: Self = Self(5);
    pub const RWX: Self = Self(7);
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}
impl BitAnd for PagePerm {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}
impl BitOr for PagePerm {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}
impl Not for PagePerm {
    type Output = Self;
    fn not(self) -> Self {
        Self(!self.0)
    }
}
impl BitAndAssign for PagePerm {
    fn bitand_assign(&mut self, rhs: Self) {
        *self = *self & rhs;
    }
}
impl BitOrAssign for PagePerm {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = *self | rhs;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlatViolation {
    pub gpa: PhysAddr,
    pub access: PagePerm,
    pub caused_by_translation: bool,
}

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<VirtAddr>() == 8);
    assert!(core::mem::align_of::<VirtAddr>() == 8);
    assert!(core::mem::size_of::<PagePerm>() == 1);
    assert!(core::mem::size_of::<SlatViolation>() == 16);
    assert!(core::mem::align_of::<SlatViolation>() == 8);
    assert!(core::mem::offset_of!(SlatViolation, gpa) == 0);
    assert!(core::mem::offset_of!(SlatViolation, access) == 8);
    assert!(core::mem::offset_of!(SlatViolation, caused_by_translation) == 9);
};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_bitwalk() {
        for bit in 0..64 {
            let a = VirtAddr(1 << bit);
            let parts = [
                a.off() as u64,
                a.pte() as u64,
                a.pde() as u64,
                a.pdpte() as u64,
                a.pml4e() as u64,
                a.reserved() as u64,
            ];
            let mut expected = [0; 6];
            let (field, start) = match bit {
                0..=11 => (0, 0),
                12..=20 => (1, 12),
                21..=29 => (2, 21),
                30..=38 => (3, 30),
                39..=47 => (4, 39),
                _ => (5, 48),
            };
            expected[field] = 1 << (bit - start);
            assert_eq!(parts, expected);
        }
        let a = VirtAddr(u64::MAX);
        assert_eq!(
            [a.off(), a.pte(), a.pde(), a.pdpte(), a.pml4e()],
            [4095, 511, 511, 511, 511]
        );
        assert_eq!(a.reserved(), 65535);
    }
    #[test]
    fn address_setters_preserve_truncate_clear_and_idempotent() {
        type UsizeField = (
            u64,
            u32,
            usize,
            usize,
            fn(VirtAddr) -> usize,
            fn(&mut VirtAddr, usize),
        );
        let usize_fields: [UsizeField; 5] = [
            (
                0x0000_0000_0000_0fff,
                0,
                0xfff,
                0xabc,
                VirtAddr::off,
                VirtAddr::set_off,
            ),
            (
                0x0000_0000_001f_f000,
                12,
                0x1ff,
                0x123,
                VirtAddr::pte,
                VirtAddr::set_pte,
            ),
            (
                0x0000_0000_3fe0_0000,
                21,
                0x1ff,
                0x145,
                VirtAddr::pde,
                VirtAddr::set_pde,
            ),
            (
                0x0000_007f_c000_0000,
                30,
                0x1ff,
                0x167,
                VirtAddr::pdpte,
                VirtAddr::set_pdpte,
            ),
            (
                0x0000_ff80_0000_0000,
                39,
                0x1ff,
                0x189,
                VirtAddr::pml4e,
                VirtAddr::set_pml4e,
            ),
        ];
        let mut combined_mask = 0u64;
        for (mask, shift, max_val, sample, get, set) in usize_fields {
            assert_eq!(combined_mask & mask, 0);
            combined_mask |= mask;

            // Set from 0 and idempotence.
            let mut a = VirtAddr(0);
            set(&mut a, sample);
            assert_eq!(a.0, (sample as u64) << shift);
            assert_eq!(get(a), sample);
            set(&mut a, sample);
            assert_eq!(a.0, (sample as u64) << shift);
            assert_eq!(get(a), sample);

            // Clear back to 0 and idempotence on 0.
            set(&mut a, 0);
            assert_eq!(a.0, 0);
            assert_eq!(get(a), 0);
            set(&mut a, 0);
            assert_eq!(a.0, 0);

            // Clear from MAX preserves all other bits.
            let mut b = VirtAddr(u64::MAX);
            set(&mut b, 0);
            assert_eq!(b.0, !mask);
            assert_eq!(get(b), 0);
            set(&mut b, 0);
            assert_eq!(b.0, !mask);

            // Set to max from !mask restores MAX and is idempotent.
            set(&mut b, max_val);
            assert_eq!(b.0, u64::MAX);
            assert_eq!(get(b), max_val);
            set(&mut b, max_val);
            assert_eq!(b.0, u64::MAX);

            // Preserve all other bits on a mixed pattern.
            let base = 0xa55a_5a5a_a55a_5a5au64;
            let mut c = VirtAddr(base);
            set(&mut c, sample);
            assert_eq!(c.0, (base & !mask) | ((sample as u64) << shift));
            assert_eq!(get(c), sample);
            set(&mut c, sample);
            assert_eq!(c.0, (base & !mask) | ((sample as u64) << shift));

            // Width-mask truncation: max_val + 1 wraps to 0 without spilling.
            let overflow_zero = max_val + 1;
            let mut d = VirtAddr(0);
            set(&mut d, overflow_zero);
            assert_eq!(d.0, 0);
            assert_eq!(get(d), 0);
            let mut e = VirtAddr(u64::MAX);
            set(&mut e, overflow_zero);
            assert_eq!(e.0, !mask);
            assert_eq!(get(e), 0);

            // Width-mask truncation: usize::MAX sets only the field bits.
            let mut f = VirtAddr(0);
            set(&mut f, usize::MAX);
            assert_eq!(f.0, mask);
            assert_eq!(get(f), max_val);
            let mut g = VirtAddr(!mask);
            set(&mut g, usize::MAX);
            assert_eq!(g.0, u64::MAX);
            assert_eq!(get(g), max_val);

            // Width-mask truncation: high bits above field width are discarded.
            let high_only = usize::MAX ^ max_val;
            let mut h = VirtAddr(base);
            set(&mut h, high_only);
            assert_eq!(h.0, base & !mask);
            assert_eq!(get(h), 0);
            set(&mut h, high_only | sample);
            assert_eq!(h.0, (base & !mask) | ((sample as u64) << shift));
            assert_eq!(get(h), sample);
        }

        // Reserved field (bits [63:48], 16-bit u16).
        let res_mask = 0xffff_0000_0000_0000u64;
        assert_eq!(combined_mask & res_mask, 0);
        assert_eq!(combined_mask | res_mask, u64::MAX);

        let mut r = VirtAddr(0);
        r.set_reserved(0xbeef);
        assert_eq!(r.0, 0xbeef_0000_0000_0000);
        assert_eq!(r.reserved(), 0xbeef);
        r.set_reserved(0xbeef);
        assert_eq!(r.0, 0xbeef_0000_0000_0000);
        r.set_reserved(0);
        assert_eq!(r.0, 0);
        assert_eq!(r.reserved(), 0);
        r.set_reserved(0);
        assert_eq!(r.0, 0);

        let mut r_max = VirtAddr(u64::MAX);
        r_max.set_reserved(0);
        assert_eq!(r_max.0, !res_mask);
        assert_eq!(r_max.reserved(), 0);
        r_max.set_reserved(u16::MAX);
        assert_eq!(r_max.0, u64::MAX);
        assert_eq!(r_max.reserved(), u16::MAX);
        r_max.set_reserved(u16::MAX);
        assert_eq!(r_max.0, u64::MAX);

        let base = 0xa55a_5a5a_a55a_5a5au64;
        let mut r_mix = VirtAddr(base);
        r_mix.set_reserved(0x1234);
        assert_eq!(r_mix.0, (base & !res_mask) | 0x1234_0000_0000_0000);
        assert_eq!(r_mix.reserved(), 0x1234);
        r_mix.set_reserved(0x1234);
        assert_eq!(r_mix.0, (base & !res_mask) | 0x1234_0000_0000_0000);

        // Const-context evaluation across all six setters (including oversized inputs).
        const BUILT: VirtAddr = {
            let mut a = VirtAddr(0);
            a.set_off(0x1_0abc);
            a.set_pte(0x2_0123);
            a.set_pde(0x4_0145);
            a.set_pdpte(0x8_0167);
            a.set_pml4e(0x10_0189);
            a.set_reserved(0xbeef);
            a
        };
        assert_eq!(BUILT.0, 0xbeef_c4d9_e8b2_3abc);
        assert_eq!(
            [
                BUILT.off(),
                BUILT.pte(),
                BUILT.pde(),
                BUILT.pdpte(),
                BUILT.pml4e(),
            ],
            [0xabc, 0x123, 0x145, 0x167, 0x189]
        );
        assert_eq!(BUILT.reserved(), 0xbeef);

        const CLEARED: VirtAddr = {
            let mut a = VirtAddr(u64::MAX);
            a.set_off(0);
            a.set_pte(0);
            a.set_pde(0);
            a.set_pdpte(0);
            a.set_pml4e(0);
            a.set_reserved(0);
            a
        };
        assert_eq!(CLEARED, VirtAddr(0));

        // Const-context compile-time evaluation across all six getters.
        const BUILT_FIELDS: [usize; 5] = [
            BUILT.off(),
            BUILT.pte(),
            BUILT.pde(),
            BUILT.pdpte(),
            BUILT.pml4e(),
        ];
        const BUILT_RESERVED: u16 = BUILT.reserved();
        const CLEARED_FIELDS: [usize; 5] = [
            CLEARED.off(),
            CLEARED.pte(),
            CLEARED.pde(),
            CLEARED.pdpte(),
            CLEARED.pml4e(),
        ];
        const CLEARED_RESERVED: u16 = CLEARED.reserved();
        const _: () = {
            assert!(BUILT.0 == 0xbeef_c4d9_e8b2_3abc);
            assert!(BUILT_FIELDS[0] == 0xabc);
            assert!(BUILT_FIELDS[1] == 0x123);
            assert!(BUILT_FIELDS[2] == 0x145);
            assert!(BUILT_FIELDS[3] == 0x167);
            assert!(BUILT_FIELDS[4] == 0x189);
            assert!(BUILT_RESERVED == 0xbeef);
            assert!(CLEARED.0 == 0);
            assert!(CLEARED_FIELDS[0] == 0);
            assert!(CLEARED_FIELDS[1] == 0);
            assert!(CLEARED_FIELDS[2] == 0);
            assert!(CLEARED_FIELDS[3] == 0);
            assert!(CLEARED_FIELDS[4] == 0);
            assert!(CLEARED_RESERVED == 0);
        };
        assert_eq!(BUILT_FIELDS, [0xabc, 0x123, 0x145, 0x167, 0x189]);
        assert_eq!(BUILT_RESERVED, 0xbeef);
        assert_eq!(CLEARED_FIELDS, [0; 5]);
        assert_eq!(CLEARED_RESERVED, 0);
    }
    #[test]
    #[allow(
        clippy::assertions_on_constants,
        reason = "retain runtime witnesses alongside const-evaluation checks"
    )]
    fn permission_raw_byte_operations() {
        assert_eq!(
            [
                PagePerm::NONE.0,
                PagePerm::READ.0,
                PagePerm::WRITE.0,
                PagePerm::EXECUTE.0,
                PagePerm::RW.0,
                PagePerm::RX.0,
                PagePerm::RWX.0,
            ],
            [0, 1, 2, 4, 3, 5, 7]
        );
        assert_eq!(PagePerm::READ | PagePerm::WRITE, PagePerm::RW);
        assert_eq!(PagePerm::READ | PagePerm::EXECUTE, PagePerm::RX);
        assert_eq!(PagePerm::RW | PagePerm::EXECUTE, PagePerm::RWX);
        assert_eq!(!PagePerm::RWX, PagePerm(0xf8));

        // Partial vs whole containment for multi-bit RW, RX, RWX.
        assert!(!PagePerm::NONE.contains(PagePerm::RW));
        assert!(!PagePerm::READ.contains(PagePerm::RW));
        assert!(!PagePerm::WRITE.contains(PagePerm::RW));
        assert!(PagePerm::RW.contains(PagePerm::RW));
        assert!(PagePerm::RWX.contains(PagePerm::RW));

        assert!(!PagePerm::NONE.contains(PagePerm::RX));
        assert!(!PagePerm::READ.contains(PagePerm::RX));
        assert!(!PagePerm::EXECUTE.contains(PagePerm::RX));
        assert!(!PagePerm::RW.contains(PagePerm::RX));
        assert!(PagePerm::RX.contains(PagePerm::RX));
        assert!(PagePerm::RWX.contains(PagePerm::RX));

        assert!(!PagePerm::NONE.contains(PagePerm::RWX));
        assert!(!PagePerm::RW.contains(PagePerm::RWX));
        assert!(!PagePerm::RX.contains(PagePerm::RWX));
        assert!(!(PagePerm::WRITE | PagePerm::EXECUTE).contains(PagePerm::RWX));
        assert!(PagePerm::RWX.contains(PagePerm::RWX));
        assert!(PagePerm(0xff).contains(PagePerm::RWX));

        // Const-context compile-time evaluation of PagePerm::contains (subset true and false).
        const RWX_CONTAINS_RW: bool = PagePerm::RWX.contains(PagePerm::RW);
        const RWX_CONTAINS_RX: bool = PagePerm::RWX.contains(PagePerm::RX);
        const RWX_CONTAINS_RWX: bool = PagePerm::RWX.contains(PagePerm::RWX);
        const RW_CONTAINS_NONE: bool = PagePerm::RW.contains(PagePerm::NONE);
        const READ_CONTAINS_RW: bool = PagePerm::READ.contains(PagePerm::RW);
        const RW_CONTAINS_RX: bool = PagePerm::RW.contains(PagePerm::RX);
        const RX_CONTAINS_RWX: bool = PagePerm::RX.contains(PagePerm::RWX);
        const NONE_CONTAINS_READ: bool = PagePerm::NONE.contains(PagePerm::READ);
        const _: () = {
            assert!(RWX_CONTAINS_RW);
            assert!(RWX_CONTAINS_RX);
            assert!(RWX_CONTAINS_RWX);
            assert!(RW_CONTAINS_NONE);
            assert!(!READ_CONTAINS_RW);
            assert!(!RW_CONTAINS_RX);
            assert!(!RX_CONTAINS_RWX);
            assert!(!NONE_CONTAINS_READ);
        };
        assert!(RWX_CONTAINS_RW);
        assert!(RWX_CONTAINS_RX);
        assert!(RWX_CONTAINS_RWX);
        assert!(RW_CONTAINS_NONE);
        assert!(!READ_CONTAINS_RW);
        assert!(!RW_CONTAINS_RX);
        assert!(!RX_CONTAINS_RWX);
        assert!(!NONE_CONTAINS_READ);

        // BitOrAssign and BitAndAssign.
        let mut perm = PagePerm::NONE;
        perm |= PagePerm::READ;
        assert_eq!(perm, PagePerm::READ);
        perm |= PagePerm::WRITE;
        assert_eq!(perm, PagePerm::RW);
        perm |= PagePerm::EXECUTE;
        assert_eq!(perm, PagePerm::RWX);
        perm &= !PagePerm::WRITE;
        assert_eq!(perm, PagePerm::RX);
        perm &= PagePerm::READ;
        assert_eq!(perm, PagePerm::READ);
        perm &= PagePerm::NONE;
        assert_eq!(perm, PagePerm::NONE);

        let mut high = PagePerm(0xf0);
        high |= PagePerm::RX;
        assert_eq!(high, PagePerm(0xf5));
        high &= PagePerm(0xf1);
        assert_eq!(high, PagePerm(0xf1));

        for byte in 0..=255u8 {
            assert_eq!((!PagePerm(byte)).0, byte ^ 255);
            assert_eq!((PagePerm(byte) & PagePerm::RWX).0, byte & 7);
            assert!(PagePerm(byte).contains(PagePerm::NONE));
            assert_eq!(PagePerm(byte).contains(PagePerm::READ), byte & 1 == 1);
            assert_eq!(PagePerm(byte).contains(PagePerm::WRITE), byte & 2 == 2);
            assert_eq!(PagePerm(byte).contains(PagePerm::EXECUTE), byte & 4 != 0);
            assert_eq!(PagePerm(byte).contains(PagePerm::RW), byte & 3 == 3);
            assert_eq!(PagePerm(byte).contains(PagePerm::RX), byte & 5 == 5);
            assert_eq!(PagePerm(byte).contains(PagePerm::RWX), byte & 7 == 7);
        }
        assert_eq!(PAGE_SHIFT, 12);
        assert_eq!(PAGE_SIZE, 4096);
        assert_eq!(PAGE_SIZE, 1 << PAGE_SHIFT);
        assert_eq!(PAGE_MASK, 0xfff);
        assert_eq!(
            (LARGE_PAGE_SHIFT, LARGE_PAGE_1GB_SHIFT, PAGING_ENTRY_COUNT),
            (21, 30, 512)
        );
    }
}
