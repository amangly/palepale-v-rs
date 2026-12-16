//! AMD SVM hardware layouts from `arch/amd_def.hpp`.
//! Values are copied metadata, not references to a live VMCB.

use core::mem::{align_of, offset_of, size_of};
use ia32::cr::Cr3;

/// A hardware byte may contain reserved values; it is not a Rust enum.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlbControl(pub u8);
impl TlbControl {
    pub const DO_NOT_FLUSH: Self = Self(0);
    pub const FLUSH_ENTIRE_TLB: Self = Self(1);
    pub const FLUSH_GUEST_TLB_ENTRIES: Self = Self(3);
    pub const FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES: Self = Self(7);
}

macro_rules! bit {
    ($get:ident, $set:ident, $shift:literal, $int:ty) => {
        pub const fn $get(self) -> bool {
            self.0 & (1 << $shift) != 0
        }
        pub const fn $set(&mut self, value: bool) {
            self.0 = (self.0 & !(1 << $shift)) | ((value as $int) << $shift);
        }
    };
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmcbClean(pub u32);
impl VmcbClean {
    bit!(i, set_i, 0, u32);
    bit!(iopm, set_iopm, 1, u32);
    bit!(asid, set_asid, 2, u32);
    bit!(tpr, set_tpr, 3, u32);
    bit!(nested_paging, set_nested_paging, 4, u32);
    bit!(cr, set_cr, 5, u32);
    bit!(dr, set_dr, 6, u32);
    bit!(dt, set_dt, 7, u32);
    bit!(seg, set_seg, 8, u32);
    bit!(cr2, set_cr2, 9, u32);
    bit!(lbr, set_lbr, 10, u32);
    bit!(avic, set_avic, 11, u32);
    bit!(cet, set_cet, 12, u32);
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmcbControl {
    pub pad_one: [u8; 0xC],
    pub intercept_misc_vector_3: u32,
    pub pad_two: [u8; 0x4C],
    pub tlb_control: TlbControl,
    pub pad_three: [u8; 0x13],
    pub vmexit_reason: u64,
    pub first_exit_info: u64,
    pub second_exit_info: u64,
    pub pad_four: [u8; 0x28],
    pub nested_cr3: Cr3,
    pub pad_five: [u8; 8],
    pub clean: VmcbClean,
    pub pad_six: [u8; 4],
    pub next_rip: u64,
    pub pad_seven: [u8; 0x330],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmcbSaveState {
    pub pad_one: [u8; 0xCB],
    pub cpl: u8,
    pub pad_after_cpl: [u8; 0x84],
    pub cr3: u64,
    pub pad_two: [u8; 0x20],
    pub rip: u64,
    pub pad_three: [u8; 0x58],
    pub rsp: u64,
    pub pad_four: [u8; 0x18],
    pub rax: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vmcb {
    pub control: VmcbControl,
    pub save_state: VmcbSaveState,
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpfExitInfo(pub u64);
impl NpfExitInfo {
    bit!(present, set_present, 0, u64);
    bit!(write_access, set_write_access, 1, u64);
    bit!(user_access, set_user_access, 2, u64);
    bit!(npte_reserved_set, set_npte_reserved_set, 3, u64);
    bit!(execute_access, set_execute_access, 4, u64);
    bit!(shadow_stack_access, set_shadow_stack_access, 6, u64);
    bit!(final_gpa_translation, set_final_gpa_translation, 32, u64);
    bit!(gpt_translation, set_gpt_translation, 33, u64);
    bit!(
        supervisor_shadow_stack,
        set_supervisor_shadow_stack,
        37,
        u64
    );
}

pub const SVM_EXIT_REASON_PHYSICAL_NMI: u64 = 0x61;
pub const SVM_EXIT_REASON_CPUID: u64 = 0x72;
pub const SVM_EXIT_REASON_NPF: u64 = 0x400;

const _: () = {
    assert!(size_of::<TlbControl>() == 1);
    assert!(align_of::<TlbControl>() == 1);
    assert!(size_of::<VmcbClean>() == 4);
    assert!(align_of::<VmcbClean>() == 4);
    assert!(size_of::<NpfExitInfo>() == 8);
    assert!(align_of::<NpfExitInfo>() == 8);
    assert!(size_of::<VmcbControl>() == 0x400);
    assert!(size_of::<VmcbSaveState>() == 0x200);
    assert!(size_of::<Vmcb>() == 0x600);
    assert!(align_of::<VmcbControl>() == 8);
    assert!(align_of::<VmcbSaveState>() == 8);
    assert!(align_of::<Vmcb>() == 8);
    assert!(offset_of!(VmcbControl, intercept_misc_vector_3) == 0x0C);
    assert!(offset_of!(VmcbControl, tlb_control) == 0x5C);
    assert!(offset_of!(VmcbControl, vmexit_reason) == 0x70);
    assert!(offset_of!(VmcbControl, first_exit_info) == 0x78);
    assert!(offset_of!(VmcbControl, second_exit_info) == 0x80);
    assert!(offset_of!(VmcbControl, nested_cr3) == 0xB0);
    assert!(offset_of!(VmcbControl, clean) == 0xC0);
    assert!(offset_of!(VmcbControl, next_rip) == 0xC8);
    assert!(offset_of!(Vmcb, control) == 0);
    assert!(offset_of!(Vmcb, save_state) == 0x400);
    assert!(offset_of!(VmcbSaveState, cpl) == 0xCB);
    assert!(offset_of!(VmcbSaveState, cr3) == 0x150);
    assert!(offset_of!(VmcbSaveState, rip) == 0x178);
    assert!(offset_of!(VmcbSaveState, rsp) == 0x1D8);
    assert!(offset_of!(VmcbSaveState, rax) == 0x1F8);
};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hardware_layout_golden() {
        assert_eq!(
            [
                size_of::<VmcbControl>(),
                size_of::<VmcbSaveState>(),
                size_of::<Vmcb>()
            ],
            [0x400, 0x200, 0x600]
        );
        assert_eq!(
            [
                offset_of!(VmcbControl, intercept_misc_vector_3),
                offset_of!(VmcbControl, tlb_control),
                offset_of!(VmcbControl, vmexit_reason),
                offset_of!(VmcbControl, first_exit_info),
                offset_of!(VmcbControl, second_exit_info),
                offset_of!(VmcbControl, nested_cr3),
                offset_of!(VmcbControl, clean),
                offset_of!(VmcbControl, next_rip)
            ],
            [0xC, 0x5C, 0x70, 0x78, 0x80, 0xB0, 0xC0, 0xC8]
        );
        assert_eq!(
            [
                offset_of!(Vmcb, save_state.cpl),
                offset_of!(Vmcb, save_state.cr3),
                offset_of!(Vmcb, save_state.rip),
                offset_of!(Vmcb, save_state.rsp),
                offset_of!(Vmcb, save_state.rax)
            ],
            [0x4CB, 0x550, 0x578, 0x5D8, 0x5F8]
        );
    }
    #[test]
    fn clean_bitwalk_preserves_other_bits() {
        type Accessor = (u32, fn(VmcbClean) -> bool, fn(&mut VmcbClean, bool));
        let fields: [Accessor; 13] = [
            (0x0001, VmcbClean::i, VmcbClean::set_i),
            (0x0002, VmcbClean::iopm, VmcbClean::set_iopm),
            (0x0004, VmcbClean::asid, VmcbClean::set_asid),
            (0x0008, VmcbClean::tpr, VmcbClean::set_tpr),
            (
                0x0010,
                VmcbClean::nested_paging,
                VmcbClean::set_nested_paging,
            ),
            (0x0020, VmcbClean::cr, VmcbClean::set_cr),
            (0x0040, VmcbClean::dr, VmcbClean::set_dr),
            (0x0080, VmcbClean::dt, VmcbClean::set_dt),
            (0x0100, VmcbClean::seg, VmcbClean::set_seg),
            (0x0200, VmcbClean::cr2, VmcbClean::set_cr2),
            (0x0400, VmcbClean::lbr, VmcbClean::set_lbr),
            (0x0800, VmcbClean::avic, VmcbClean::set_avic),
            (0x1000, VmcbClean::cet, VmcbClean::set_cet),
        ];
        const RESERVED_ONLY: u32 = 0xffff_e000;
        const MIXED_SEEDS: [u32; 2] = [0xa55a_5a5a, 0x5aa5_a5a5];
        assert_eq!(MIXED_SEEDS[0], !MIXED_SEEDS[1]);
        assert_eq!(MIXED_SEEDS[0] ^ MIXED_SEEDS[1], u32::MAX);
        let mut all_named = 0u32;
        for (idx, (mask, get, set)) in fields.into_iter().enumerate() {
            assert_eq!(all_named & mask, 0);
            all_named |= mask;

            // true from 0 -> mask, already-set -> same, false from mask -> 0, false from 0 -> 0.
            let mut clean = VmcbClean(0);
            assert!(!get(clean));
            set(&mut clean, true);
            assert_eq!(clean.0, mask);
            assert!(get(clean));
            for (other_idx, (_, other_get, _)) in fields.into_iter().enumerate() {
                assert_eq!(other_get(clean), other_idx == idx);
            }
            set(&mut clean, true);
            assert_eq!(clean.0, mask);
            assert!(get(clean));
            set(&mut clean, false);
            assert_eq!(clean.0, 0);
            assert!(!get(clean));
            set(&mut clean, false);
            assert_eq!(clean.0, 0);
            assert!(!get(clean));

            // false from MAX -> !mask, already-clear -> same, true from !mask -> MAX, already-set -> MAX.
            clean = VmcbClean(u32::MAX);
            assert!(get(clean));
            set(&mut clean, false);
            assert_eq!(clean.0, !mask);
            assert!(!get(clean));
            for (other_idx, (_, other_get, _)) in fields.into_iter().enumerate() {
                assert_eq!(other_get(clean), other_idx != idx);
            }
            set(&mut clean, false);
            assert_eq!(clean.0, !mask);
            assert!(!get(clean));
            set(&mut clean, true);
            assert_eq!(clean.0, u32::MAX);
            assert!(get(clean));
            set(&mut clean, true);
            assert_eq!(clean.0, u32::MAX);
            assert!(get(clean));

            // Reserved-only pattern preservation.
            let mut reserved = VmcbClean(RESERVED_ONLY);
            assert!(!get(reserved));
            set(&mut reserved, true);
            assert_eq!(reserved.0, RESERVED_ONLY | mask);
            assert!(get(reserved));
            for (other_idx, (_, other_get, _)) in fields.into_iter().enumerate() {
                assert_eq!(other_get(reserved), other_idx == idx);
            }
            set(&mut reserved, true);
            assert_eq!(reserved.0, RESERVED_ONLY | mask);
            set(&mut reserved, false);
            assert_eq!(reserved.0, RESERVED_ONLY);
            assert!(!get(reserved));
            set(&mut reserved, false);
            assert_eq!(reserved.0, RESERVED_ONLY);

            // Mixed seed and complement preservation (set true twice / set false twice, both orders).
            for seed in MIXED_SEEDS {
                let mut v = VmcbClean(seed);
                assert_eq!(get(v), seed & mask != 0);
                set(&mut v, true);
                assert_eq!(v.0, seed | mask);
                assert!(get(v));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v),
                        if other_idx == idx {
                            true
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v, true);
                assert_eq!(v.0, seed | mask);
                assert!(get(v));
                set(&mut v, false);
                assert_eq!(v.0, seed & !mask);
                assert!(!get(v));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v),
                        if other_idx == idx {
                            false
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v, false);
                assert_eq!(v.0, seed & !mask);
                assert!(!get(v));

                let mut v_rev = VmcbClean(seed);
                set(&mut v_rev, false);
                assert_eq!(v_rev.0, seed & !mask);
                assert!(!get(v_rev));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v_rev),
                        if other_idx == idx {
                            false
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v_rev, false);
                assert_eq!(v_rev.0, seed & !mask);
                assert!(!get(v_rev));
                set(&mut v_rev, true);
                assert_eq!(v_rev.0, seed | mask);
                assert!(get(v_rev));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v_rev),
                        if other_idx == idx {
                            true
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v_rev, true);
                assert_eq!(v_rev.0, seed | mask);
                assert!(get(v_rev));
            }
        }
        assert_eq!(all_named, 0x0000_1fff);
        assert_eq!(all_named & RESERVED_ONLY, 0);
        assert_eq!(all_named | RESERVED_ONLY, u32::MAX);
    }
    #[test]
    fn npf_golden_masks_and_reserved_bits() {
        type Accessor = (u64, fn(NpfExitInfo) -> bool, fn(&mut NpfExitInfo, bool));
        let fields: [Accessor; 9] = [
            (
                0x0000_0000_0000_0001,
                NpfExitInfo::present,
                NpfExitInfo::set_present,
            ),
            (
                0x0000_0000_0000_0002,
                NpfExitInfo::write_access,
                NpfExitInfo::set_write_access,
            ),
            (
                0x0000_0000_0000_0004,
                NpfExitInfo::user_access,
                NpfExitInfo::set_user_access,
            ),
            (
                0x0000_0000_0000_0008,
                NpfExitInfo::npte_reserved_set,
                NpfExitInfo::set_npte_reserved_set,
            ),
            (
                0x0000_0000_0000_0010,
                NpfExitInfo::execute_access,
                NpfExitInfo::set_execute_access,
            ),
            (
                0x0000_0000_0000_0040,
                NpfExitInfo::shadow_stack_access,
                NpfExitInfo::set_shadow_stack_access,
            ),
            (
                0x0000_0001_0000_0000,
                NpfExitInfo::final_gpa_translation,
                NpfExitInfo::set_final_gpa_translation,
            ),
            (
                0x0000_0002_0000_0000,
                NpfExitInfo::gpt_translation,
                NpfExitInfo::set_gpt_translation,
            ),
            (
                0x0000_0020_0000_0000,
                NpfExitInfo::supervisor_shadow_stack,
                NpfExitInfo::set_supervisor_shadow_stack,
            ),
        ];
        const RESERVED_ONLY: u64 = 0xffff_ffdc_ffff_ffa0;
        const RESERVED_GAPS: [u64; 4] = [
            0x0000_0000_0000_0020,
            0x0000_0000_ffff_ff80,
            0x0000_001c_0000_0000,
            0xffff_ffc0_0000_0000,
        ];
        const MIXED_SEEDS: [u64; 2] = [0xa55a_5a5a_a55a_5a5a, 0x5aa5_a5a5_5aa5_a5a5];
        assert_eq!(MIXED_SEEDS[0], !MIXED_SEEDS[1]);
        assert_eq!(MIXED_SEEDS[0] ^ MIXED_SEEDS[1], u64::MAX);
        assert_eq!(
            RESERVED_GAPS[0] | RESERVED_GAPS[1] | RESERVED_GAPS[2] | RESERVED_GAPS[3],
            RESERVED_ONLY
        );
        let mut all_named = 0u64;
        for (idx, (mask, get, set)) in fields.into_iter().enumerate() {
            assert_eq!(all_named & mask, 0);
            all_named |= mask;

            // true from 0 -> mask, already-set -> same, false from mask -> 0, false from 0 -> 0.
            let mut v = NpfExitInfo(0);
            assert!(!get(v));
            set(&mut v, true);
            assert_eq!(v.0, mask);
            assert!(get(v));
            for (other_idx, (_, other_get, _)) in fields.into_iter().enumerate() {
                assert_eq!(other_get(v), other_idx == idx);
            }
            set(&mut v, true);
            assert_eq!(v.0, mask);
            assert!(get(v));
            set(&mut v, false);
            assert_eq!(v.0, 0);
            assert!(!get(v));
            set(&mut v, false);
            assert_eq!(v.0, 0);
            assert!(!get(v));

            // false from MAX -> !mask, already-clear -> same, true from !mask -> MAX, already-set -> MAX.
            v = NpfExitInfo(u64::MAX);
            assert!(get(v));
            set(&mut v, false);
            assert_eq!(v.0, !mask);
            assert!(!get(v));
            for (other_idx, (_, other_get, _)) in fields.into_iter().enumerate() {
                assert_eq!(other_get(v), other_idx != idx);
            }
            set(&mut v, false);
            assert_eq!(v.0, !mask);
            assert!(!get(v));
            set(&mut v, true);
            assert_eq!(v.0, u64::MAX);
            assert!(get(v));
            set(&mut v, true);
            assert_eq!(v.0, u64::MAX);
            assert!(get(v));

            // Reserved-only pattern preservation (combined and per gap).
            for gap in RESERVED_GAPS {
                assert!(!get(NpfExitInfo(gap)));
            }
            let mut reserved = NpfExitInfo(RESERVED_ONLY);
            assert!(!get(reserved));
            set(&mut reserved, true);
            assert_eq!(reserved.0, RESERVED_ONLY | mask);
            assert!(get(reserved));
            for (other_idx, (_, other_get, _)) in fields.into_iter().enumerate() {
                assert_eq!(other_get(reserved), other_idx == idx);
            }
            set(&mut reserved, true);
            assert_eq!(reserved.0, RESERVED_ONLY | mask);
            set(&mut reserved, false);
            assert_eq!(reserved.0, RESERVED_ONLY);
            assert!(!get(reserved));
            set(&mut reserved, false);
            assert_eq!(reserved.0, RESERVED_ONLY);

            // Mixed seed, complement, and each individual reserved-gap pattern preservation
            // (set true twice / set false twice, both orders).
            let seeds = [
                MIXED_SEEDS[0],
                MIXED_SEEDS[1],
                RESERVED_GAPS[0],
                RESERVED_GAPS[1],
                RESERVED_GAPS[2],
                RESERVED_GAPS[3],
            ];
            for seed in seeds {
                let mut v = NpfExitInfo(seed);
                assert_eq!(get(v), seed & mask != 0);
                set(&mut v, true);
                assert_eq!(v.0, seed | mask);
                assert!(get(v));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v),
                        if other_idx == idx {
                            true
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v, true);
                assert_eq!(v.0, seed | mask);
                assert!(get(v));
                set(&mut v, false);
                assert_eq!(v.0, seed & !mask);
                assert!(!get(v));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v),
                        if other_idx == idx {
                            false
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v, false);
                assert_eq!(v.0, seed & !mask);
                assert!(!get(v));

                let mut v_rev = NpfExitInfo(seed);
                set(&mut v_rev, false);
                assert_eq!(v_rev.0, seed & !mask);
                assert!(!get(v_rev));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v_rev),
                        if other_idx == idx {
                            false
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v_rev, false);
                assert_eq!(v_rev.0, seed & !mask);
                assert!(!get(v_rev));
                set(&mut v_rev, true);
                assert_eq!(v_rev.0, seed | mask);
                assert!(get(v_rev));
                for (other_idx, (other_mask, other_get, _)) in fields.into_iter().enumerate() {
                    assert_eq!(
                        other_get(v_rev),
                        if other_idx == idx {
                            true
                        } else {
                            seed & other_mask != 0
                        }
                    );
                }
                set(&mut v_rev, true);
                assert_eq!(v_rev.0, seed | mask);
                assert!(get(v_rev));
            }
        }
        assert_eq!(all_named, 0x0000_0023_0000_005f);
        assert_eq!(all_named & RESERVED_ONLY, 0);
        assert_eq!(all_named | RESERVED_ONLY, u64::MAX);
        assert_eq!(
            [
                TlbControl::DO_NOT_FLUSH.0,
                TlbControl::FLUSH_ENTIRE_TLB.0,
                TlbControl::FLUSH_GUEST_TLB_ENTRIES.0,
                TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES.0
            ],
            [0, 1, 3, 7]
        );
        assert_eq!(
            [
                SVM_EXIT_REASON_PHYSICAL_NMI,
                SVM_EXIT_REASON_CPUID,
                SVM_EXIT_REASON_NPF
            ],
            [0x61, 0x72, 0x400]
        );
        for byte in 0..=255u8 {
            assert_eq!(TlbControl(byte).0, byte);
        }
    }
    #[test]
    fn const_eval_vmcb_clean_and_npf_exit_info() {
        const CLEAN_SET_ALL: VmcbClean = {
            let mut c = VmcbClean(0xa55a_4000);
            c.set_i(true);
            c.set_iopm(true);
            c.set_asid(true);
            c.set_tpr(true);
            c.set_nested_paging(true);
            c.set_cr(true);
            c.set_dr(true);
            c.set_dt(true);
            c.set_seg(true);
            c.set_cr2(true);
            c.set_lbr(true);
            c.set_avic(true);
            c.set_cet(true);
            c
        };
        const CLEAN_SET_GETS: [bool; 13] = [
            CLEAN_SET_ALL.i(),
            CLEAN_SET_ALL.iopm(),
            CLEAN_SET_ALL.asid(),
            CLEAN_SET_ALL.tpr(),
            CLEAN_SET_ALL.nested_paging(),
            CLEAN_SET_ALL.cr(),
            CLEAN_SET_ALL.dr(),
            CLEAN_SET_ALL.dt(),
            CLEAN_SET_ALL.seg(),
            CLEAN_SET_ALL.cr2(),
            CLEAN_SET_ALL.lbr(),
            CLEAN_SET_ALL.avic(),
            CLEAN_SET_ALL.cet(),
        ];

        const CLEAN_CLEAR_ALL: VmcbClean = {
            let mut c = VmcbClean(0x5aa5_bfff);
            c.set_i(false);
            c.set_iopm(false);
            c.set_asid(false);
            c.set_tpr(false);
            c.set_nested_paging(false);
            c.set_cr(false);
            c.set_dr(false);
            c.set_dt(false);
            c.set_seg(false);
            c.set_cr2(false);
            c.set_lbr(false);
            c.set_avic(false);
            c.set_cet(false);
            c
        };
        const CLEAN_CLEAR_GETS: [bool; 13] = [
            CLEAN_CLEAR_ALL.i(),
            CLEAN_CLEAR_ALL.iopm(),
            CLEAN_CLEAR_ALL.asid(),
            CLEAN_CLEAR_ALL.tpr(),
            CLEAN_CLEAR_ALL.nested_paging(),
            CLEAN_CLEAR_ALL.cr(),
            CLEAN_CLEAR_ALL.dr(),
            CLEAN_CLEAR_ALL.dt(),
            CLEAN_CLEAR_ALL.seg(),
            CLEAN_CLEAR_ALL.cr2(),
            CLEAN_CLEAR_ALL.lbr(),
            CLEAN_CLEAR_ALL.avic(),
            CLEAN_CLEAR_ALL.cet(),
        ];

        const CLEAN_MIXED: VmcbClean = VmcbClean(0xa55a_5a5a);
        const CLEAN_MIXED_GETS: [bool; 13] = [
            CLEAN_MIXED.i(),
            CLEAN_MIXED.iopm(),
            CLEAN_MIXED.asid(),
            CLEAN_MIXED.tpr(),
            CLEAN_MIXED.nested_paging(),
            CLEAN_MIXED.cr(),
            CLEAN_MIXED.dr(),
            CLEAN_MIXED.dt(),
            CLEAN_MIXED.seg(),
            CLEAN_MIXED.cr2(),
            CLEAN_MIXED.lbr(),
            CLEAN_MIXED.avic(),
            CLEAN_MIXED.cet(),
        ];

        const NPF_SET_ALL: NpfExitInfo = {
            let mut v = NpfExitInfo(0xa55a_5a58_a55a_5a00);
            v.set_present(true);
            v.set_write_access(true);
            v.set_user_access(true);
            v.set_npte_reserved_set(true);
            v.set_execute_access(true);
            v.set_shadow_stack_access(true);
            v.set_final_gpa_translation(true);
            v.set_gpt_translation(true);
            v.set_supervisor_shadow_stack(true);
            v
        };
        const NPF_SET_GETS: [bool; 9] = [
            NPF_SET_ALL.present(),
            NPF_SET_ALL.write_access(),
            NPF_SET_ALL.user_access(),
            NPF_SET_ALL.npte_reserved_set(),
            NPF_SET_ALL.execute_access(),
            NPF_SET_ALL.shadow_stack_access(),
            NPF_SET_ALL.final_gpa_translation(),
            NPF_SET_ALL.gpt_translation(),
            NPF_SET_ALL.supervisor_shadow_stack(),
        ];

        const NPF_CLEAR_ALL: NpfExitInfo = {
            let mut v = NpfExitInfo(0x5aa5_a5a7_5aa5_a5ff);
            v.set_present(false);
            v.set_write_access(false);
            v.set_user_access(false);
            v.set_npte_reserved_set(false);
            v.set_execute_access(false);
            v.set_shadow_stack_access(false);
            v.set_final_gpa_translation(false);
            v.set_gpt_translation(false);
            v.set_supervisor_shadow_stack(false);
            v
        };
        const NPF_CLEAR_GETS: [bool; 9] = [
            NPF_CLEAR_ALL.present(),
            NPF_CLEAR_ALL.write_access(),
            NPF_CLEAR_ALL.user_access(),
            NPF_CLEAR_ALL.npte_reserved_set(),
            NPF_CLEAR_ALL.execute_access(),
            NPF_CLEAR_ALL.shadow_stack_access(),
            NPF_CLEAR_ALL.final_gpa_translation(),
            NPF_CLEAR_ALL.gpt_translation(),
            NPF_CLEAR_ALL.supervisor_shadow_stack(),
        ];

        const NPF_MIXED: NpfExitInfo = NpfExitInfo(0xa55a_5a5a_a55a_5a5a);
        const NPF_MIXED_GETS: [bool; 9] = [
            NPF_MIXED.present(),
            NPF_MIXED.write_access(),
            NPF_MIXED.user_access(),
            NPF_MIXED.npte_reserved_set(),
            NPF_MIXED.execute_access(),
            NPF_MIXED.shadow_stack_access(),
            NPF_MIXED.final_gpa_translation(),
            NPF_MIXED.gpt_translation(),
            NPF_MIXED.supervisor_shadow_stack(),
        ];
        const NPF_MIXED_COMPLEMENT: NpfExitInfo = NpfExitInfo(0x5aa5_a5a5_5aa5_a5a5);
        const NPF_MIXED_COMPLEMENT_GETS: [bool; 9] = [
            NPF_MIXED_COMPLEMENT.present(),
            NPF_MIXED_COMPLEMENT.write_access(),
            NPF_MIXED_COMPLEMENT.user_access(),
            NPF_MIXED_COMPLEMENT.npte_reserved_set(),
            NPF_MIXED_COMPLEMENT.execute_access(),
            NPF_MIXED_COMPLEMENT.shadow_stack_access(),
            NPF_MIXED_COMPLEMENT.final_gpa_translation(),
            NPF_MIXED_COMPLEMENT.gpt_translation(),
            NPF_MIXED_COMPLEMENT.supervisor_shadow_stack(),
        ];

        const _: () = {
            assert!(CLEAN_SET_ALL.0 == 0xa55a_5fff);
            assert!(CLEAN_CLEAR_ALL.0 == 0x5aa5_a000);
            let mut i = 0;
            while i < 13 {
                assert!(CLEAN_SET_GETS[i]);
                assert!(!CLEAN_CLEAR_GETS[i]);
                i += 1;
            }
            assert!(!CLEAN_MIXED_GETS[0]);
            assert!(CLEAN_MIXED_GETS[1]);
            assert!(!CLEAN_MIXED_GETS[2]);
            assert!(CLEAN_MIXED_GETS[3]);
            assert!(CLEAN_MIXED_GETS[4]);
            assert!(!CLEAN_MIXED_GETS[5]);
            assert!(CLEAN_MIXED_GETS[6]);
            assert!(!CLEAN_MIXED_GETS[7]);
            assert!(!CLEAN_MIXED_GETS[8]);
            assert!(CLEAN_MIXED_GETS[9]);
            assert!(!CLEAN_MIXED_GETS[10]);
            assert!(CLEAN_MIXED_GETS[11]);
            assert!(CLEAN_MIXED_GETS[12]);

            assert!(NPF_SET_ALL.0 == 0xa55a_5a7b_a55a_5a5f);
            assert!(NPF_CLEAR_ALL.0 == 0x5aa5_a584_5aa5_a5a0);
            let mut j = 0;
            while j < 9 {
                assert!(NPF_SET_GETS[j]);
                assert!(!NPF_CLEAR_GETS[j]);
                assert!(NPF_MIXED_GETS[j] != NPF_MIXED_COMPLEMENT_GETS[j]);
                j += 1;
            }
            assert!(!NPF_MIXED_GETS[0]);
            assert!(NPF_MIXED_GETS[1]);
            assert!(!NPF_MIXED_GETS[2]);
            assert!(NPF_MIXED_GETS[3]);
            assert!(NPF_MIXED_GETS[4]);
            assert!(NPF_MIXED_GETS[5]);
            assert!(!NPF_MIXED_GETS[6]);
            assert!(NPF_MIXED_GETS[7]);
            assert!(!NPF_MIXED_GETS[8]);
        };

        assert_eq!(CLEAN_SET_ALL.0, 0xa55a_5fff);
        assert_eq!(CLEAN_CLEAR_ALL.0, 0x5aa5_a000);
        assert_eq!(CLEAN_SET_GETS, [true; 13]);
        assert_eq!(CLEAN_CLEAR_GETS, [false; 13]);
        assert_eq!(
            CLEAN_MIXED_GETS,
            [
                false, true, false, true, true, false, true, false, false, true, false, true, true,
            ]
        );
        assert_eq!(NPF_SET_ALL.0, 0xa55a_5a7b_a55a_5a5f);
        assert_eq!(NPF_CLEAR_ALL.0, 0x5aa5_a584_5aa5_a5a0);
        assert_eq!(NPF_SET_GETS, [true; 9]);
        assert_eq!(NPF_CLEAR_GETS, [false; 9]);
        assert_eq!(
            NPF_MIXED_GETS,
            [false, true, false, true, true, true, false, true, false]
        );
        assert_eq!(
            NPF_MIXED_COMPLEMENT_GETS,
            [true, false, true, false, false, false, true, false, true]
        );
    }
}
