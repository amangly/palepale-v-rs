//! Host and Miri unit tests for `arch::{ArchBackend, Intel, Amd, current}`.
//!
//! Covers pure SLAT bitfield/split/merge helpers, VMX/SVM exit-reason and violation
//! decoders, VMCB gadget construction, and raw-volatile VMCB/guest-register operations.
//! Hardware-only instructions (`vmread`, `vmwrite`, `invept`, executing `VMCB_GADGET`)
//! require live Ring -1 VT-x / SVM hardware and are not executed on host/Miri.

use super::amd::{
    Amd, CPUID_EXT_FEATURES_ECX_SVM, CPUID_EXT_FEATURES_LEAF, CPUID_EXT_MAX_LEAF,
    CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID, CPUID_SVM_FEATURES_LEAF, CpuidRegs,
    VMCB_GADGET_DEREF_CHECK_OFFSET, VMCB_GADGET_DEREF_MARKER, VMCB_GADGET_DEREF_RET,
    VMCB_GADGET_PLAIN_RET, VMCB_GADGET_PREFIX_LEN, VMCB_GADGET_SIZE, VMCB_GADGET_SRC_LEN,
    test_support as amd_test_support,
};
use super::amd_def::{
    NpfExitInfo, SVM_EXIT_REASON_CPUID, SVM_EXIT_REASON_NPF, SVM_EXIT_REASON_PHYSICAL_NMI,
    TlbControl, Vmcb, VmcbClean, VmcbControl, VmcbSaveState,
};
use super::defs::{PagePerm, SlatViolation};
use super::exit_reason::ExitReason;
use super::intel::{
    CPUID_01_ECX_VMX, IA32_VMX_EPT_VPID_CAP, IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
    IA32_VMX_PROCBASED_CTLS, IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS, IA32_VMX_PROCBASED_CTLS2,
    IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT, IA32_VMX_PROCBASED_CTLS2_ENABLE_VPID, Intel, InveptPlan,
    VmcsFieldValue, test_support as intel_test_support,
};
use super::{
    Arch, ArchBackend, SlatEntry, SlatLargeEntry, SlatPde, SlatPde2Mb, SlatPdpte, SlatPdpte1Gb,
    SlatPml4e, SlatPte, current, flush_slat_both as arch_flush_slat_both,
    flush_slat_cache as arch_flush_slat_cache,
    flush_slat_on_root_switch as arch_flush_slat_on_root_switch,
    flush_slat_single as arch_flush_slat_single, init as arch_init, slat_init_merge_pde,
    slat_init_split_pde, slat_init_split_pte, slat_is_large, slat_is_present, slat_perm,
    slat_set_perm, slat_set_table_pde, slat_set_table_pdpte,
};
use amd_test_support::AmdGlobalsGuard;
use core::any::TypeId;
use core::cell::UnsafeCell;
use core::mem::{MaybeUninit, size_of};
use core::ptr::{addr_of, addr_of_mut};
use ia32::cr::Cr3;
use ia32::ept::{EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb, EptPml4e, EptPte};
use ia32::paging::{Pde2Mb64, Pde64, Pdpte1Gb64, Pdpte64, Pml4e64, Pte64};
use ia32::vmx::{
    InterruptionType, InveptDescriptor, InveptType, VMCS_GUEST_SS_ACCESS_RIGHTS,
    VMX_EXIT_REASON_EPT_VIOLATION, VMX_EXIT_REASON_EXCEPTION_OR_NMI,
    VMX_EXIT_REASON_EXECUTE_CPUID, VmexitInterruptInformation, VmxExitQualificationEptViolation,
};
use intel_test_support::IntelGlobalsGuard;
use shared::boot_info::BootInfo;
use shared::guest_regs::GuestRegs;
use std::vec::Vec;

fn zeroed_vmcb() -> Vmcb {
    Vmcb {
        control: VmcbControl {
            pad_one: [0; 0xC],
            intercept_misc_vector_3: 0,
            pad_two: [0; 0x4C],
            tlb_control: TlbControl::DO_NOT_FLUSH,
            pad_three: [0; 0x13],
            vmexit_reason: 0,
            first_exit_info: 0,
            second_exit_info: 0,
            pad_four: [0; 0x28],
            nested_cr3: Cr3::new(),
            pad_five: [0; 8],
            clean: VmcbClean(0),
            pad_six: [0; 4],
            next_rip: 0,
            pad_seven: [0; 0x330],
        },
        save_state: VmcbSaveState {
            pad_one: [0; 0xCB],
            cpl: 0,
            pad_after_cpl: [0; 0x84],
            cr3: 0,
            pad_two: [0; 0x20],
            rip: 0,
            pad_three: [0; 0x58],
            rsp: 0,
            pad_four: [0; 0x18],
            rax: 0,
        },
    }
}

fn sample_regs(seed: u64) -> GuestRegs {
    GuestRegs {
        rax: seed.wrapping_add(1),
        rcx: seed.wrapping_add(2),
        rdx: seed.wrapping_add(3),
        rbx: seed.wrapping_add(4),
        rsp: seed.wrapping_add(5),
        rbp: seed.wrapping_add(6),
        rsi: seed.wrapping_add(7),
        rdi: seed.wrapping_add(8),
        r8: seed.wrapping_add(9),
        r9: seed.wrapping_add(10),
        r10: seed.wrapping_add(11),
        r11: seed.wrapping_add(12),
        r12: seed.wrapping_add(13),
        r13: seed.wrapping_add(14),
        r14: seed.wrapping_add(15),
        r15: seed.wrapping_add(16),
    }
}

#[test]
fn current_arch_feature_selection_and_zst_layout() {
    assert_eq!(size_of::<Intel>(), 0);
    assert_eq!(size_of::<Amd>(), 0);
    assert_eq!(size_of::<Arch>(), 0);
    assert_eq!(amd_test_support::gadget_buf_size(), 27);
    assert_eq!(amd_test_support::gadget_buf_align(), 1);
    assert!(amd_test_support::gadget_ptr_is_non_null());

    assert_eq!(TypeId::of::<Arch>(), TypeId::of::<current::Arch>());
    assert_eq!(TypeId::of::<SlatPte>(), TypeId::of::<current::SlatPte>());
    assert_eq!(TypeId::of::<SlatPde>(), TypeId::of::<current::SlatPde>());
    assert_eq!(
        TypeId::of::<SlatPde2Mb>(),
        TypeId::of::<current::SlatPde2Mb>()
    );
    assert_eq!(
        TypeId::of::<SlatPdpte>(),
        TypeId::of::<current::SlatPdpte>()
    );
    assert_eq!(
        TypeId::of::<SlatPdpte1Gb>(),
        TypeId::of::<current::SlatPdpte1Gb>()
    );
    assert_eq!(
        TypeId::of::<SlatPml4e>(),
        TypeId::of::<current::SlatPml4e>()
    );

    #[cfg(feature = "intel")]
    {
        assert_eq!(TypeId::of::<Arch>(), TypeId::of::<Intel>());
        assert_eq!(TypeId::of::<SlatPte>(), TypeId::of::<EptPte>());
        assert_eq!(TypeId::of::<SlatPde>(), TypeId::of::<EptPde>());
        assert_eq!(TypeId::of::<SlatPde2Mb>(), TypeId::of::<EptPde2Mb>());
        assert_eq!(TypeId::of::<SlatPdpte>(), TypeId::of::<EptPdpte>());
        assert_eq!(TypeId::of::<SlatPdpte1Gb>(), TypeId::of::<EptPdpte1Gb>());
        assert_eq!(TypeId::of::<SlatPml4e>(), TypeId::of::<EptPml4e>());
    }

    #[cfg(feature = "amd")]
    {
        assert_eq!(TypeId::of::<Arch>(), TypeId::of::<Amd>());
        assert_eq!(TypeId::of::<SlatPte>(), TypeId::of::<Pte64>());
        assert_eq!(TypeId::of::<SlatPde>(), TypeId::of::<Pde64>());
        assert_eq!(TypeId::of::<SlatPde2Mb>(), TypeId::of::<Pde2Mb64>());
        assert_eq!(TypeId::of::<SlatPdpte>(), TypeId::of::<Pdpte64>());
        assert_eq!(TypeId::of::<SlatPdpte1Gb>(), TypeId::of::<Pdpte1Gb64>());
        assert_eq!(TypeId::of::<SlatPml4e>(), TypeId::of::<Pml4e64>());
    }
}

fn check_intel_slat_entry_perm<E>()
where
    E: Copy + Eq + core::fmt::Debug + From<u64> + Into<u64> + SlatEntry<Intel>,
{
    const PERM_MASK: u64 = 0x7;
    const MBEC_UME_BIT: u64 = 1u64 << 10;
    const SET_PERM_MASK: u64 = PERM_MASK | MBEC_UME_BIT;
    const SEEDS: [u64; 5] = [
        0,
        u64::MAX,
        !PERM_MASK,
        0xA55A_5A5A_A55A_5A5A,
        0x5AA5_A5A5_5AA5_A5A5,
    ];

    // Exhaustive 8-state presence & permission table including execute-only (`0b100`).
    for rwx in 0u64..8 {
        let entry = E::from(rwx);
        assert_eq!(Intel::slat_is_present(entry), rwx != 0);
        assert_eq!(Intel::slat_perm(entry), PagePerm(rwx as u8));

        // High bits alone never make an EPT entry present.
        let high_plus = E::from((!PERM_MASK) | rwx);
        assert_eq!(Intel::slat_is_present(high_plus), rwx != 0);
        assert_eq!(Intel::slat_perm(high_plus), PagePerm(rwx as u8));
    }

    for seed in SEEDS {
        for target_bits in 0u8..8 {
            let perm = PagePerm(target_bits);
            let mut entry = E::from(seed);
            Intel::slat_set_perm(&mut entry, perm);
            let ume = if (target_bits & 4) != 0 {
                MBEC_UME_BIT
            } else {
                0
            };
            let expected = (seed & !SET_PERM_MASK) | u64::from(target_bits) | ume;
            assert_eq!(Into::<u64>::into(entry), expected);
            assert_eq!(Intel::slat_perm(entry), perm);
            assert_eq!(Intel::slat_is_present(entry), target_bits != 0);

            // Idempotence on repeated write.
            Intel::slat_set_perm(&mut entry, perm);
            assert_eq!(Into::<u64>::into(entry), expected);

            // High bits [7:3] of PagePerm must be ignored without clobbering upper entry bits.
            let mut noisy = E::from(seed);
            Intel::slat_set_perm(&mut noisy, PagePerm(0xF8 | target_bits));
            assert_eq!(Into::<u64>::into(noisy), expected);
            assert_eq!(Intel::slat_perm(noisy), perm);
        }
    }
}

fn check_intel_mbec_user_mode_execute_consistency<E>()
where
    E: Copy + Eq + core::fmt::Debug + From<u64> + Into<u64> + SlatEntry<Intel>,
{
    const BIT_X: u64 = 1u64 << 2;
    const BIT_UME: u64 = 1u64 << 10;
    const SET_PERM_MASK: u64 = 0x7 | BIT_UME;
    // Arbitrary non-permission metadata bits (PFN, memory type, A/D, suppress #VE, etc.).
    const PRESERVED_META: u64 = 0x9600_0001_2345_6378;
    const _: () = assert!((PRESERVED_META & SET_PERM_MASK) == 0);

    // Exercise all four initial (execute_access, user_mode_execute) combinations, including the
    // asymmetric MBEC states (X=0, UME=1) for user-only code and (X=1, UME=0) for kernel-only code.
    for init_x in [false, true] {
        for init_ume in [false, true] {
            let init_raw = PRESERVED_META
                | 0x3
                | if init_x { BIT_X } else { 0 }
                | if init_ume { BIT_UME } else { 0 };

            // Clearing execute must clear BOTH bit 2 and bit 10 (even from X=0, UME=1).
            for no_exec in [
                PagePerm::NONE,
                PagePerm::READ,
                PagePerm::WRITE,
                PagePerm::RW,
            ] {
                let mut e = E::from(init_raw);
                Intel::slat_set_perm(&mut e, no_exec);
                let raw: u64 = e.into();
                assert_eq!(raw & BIT_X, 0, "execute bit must be 0 for {no_exec:?}");
                assert_eq!(
                    raw & BIT_UME,
                    0,
                    "MBEC user_mode_execute bit must be 0 when execute is cleared"
                );
                assert_eq!(raw & !SET_PERM_MASK, PRESERVED_META);
                assert_eq!(Intel::slat_perm(e), no_exec);
            }

            // Enabling execute must set BOTH bit 2 and bit 10 (even from X=1, UME=0 or X=0, UME=0).
            for with_exec in [
                PagePerm::EXECUTE,
                PagePerm::RX,
                PagePerm::WRITE | PagePerm::EXECUTE,
                PagePerm::RWX,
            ] {
                let mut e = E::from(init_raw);
                Intel::slat_set_perm(&mut e, with_exec);
                let raw: u64 = e.into();
                assert_eq!(raw & BIT_X, BIT_X, "execute bit must be 1 for {with_exec:?}");
                assert_eq!(
                    raw & BIT_UME,
                    BIT_UME,
                    "MBEC user_mode_execute bit must be 1 when execute is enabled"
                );
                assert_eq!(raw & !SET_PERM_MASK, PRESERVED_META);
                assert_eq!(Intel::slat_perm(e), with_exec);
            }
        }
    }
}

fn check_intel_slat_large<E>()
where
    E: Copy + From<u64> + SlatLargeEntry<Intel>,
{
    assert!(!Intel::slat_is_large(E::from(0)));
    assert!(Intel::slat_is_large(E::from(0x80)));
    assert!(!Intel::slat_is_large(E::from(!0x80u64)));
    assert!(Intel::slat_is_large(E::from(u64::MAX)));
}

#[test]
fn intel_slat_present_perm_and_large_all_levels() {
    check_intel_slat_entry_perm::<EptPte>();
    check_intel_slat_entry_perm::<EptPde>();
    check_intel_slat_entry_perm::<EptPde2Mb>();
    check_intel_slat_entry_perm::<EptPdpte>();
    check_intel_slat_entry_perm::<EptPdpte1Gb>();
    check_intel_slat_entry_perm::<EptPml4e>();

    check_intel_slat_large::<EptPde>();
    check_intel_slat_large::<EptPde2Mb>();
    check_intel_slat_large::<EptPdpte>();
    check_intel_slat_large::<EptPdpte1Gb>();
}

#[test]
fn intel_slat_set_perm_keeps_mbec_user_mode_execute_consistent() {
    check_intel_mbec_user_mode_execute_consistency::<EptPte>();
    check_intel_mbec_user_mode_execute_consistency::<EptPde>();
    check_intel_mbec_user_mode_execute_consistency::<EptPde2Mb>();
    check_intel_mbec_user_mode_execute_consistency::<EptPdpte>();
    check_intel_mbec_user_mode_execute_consistency::<EptPdpte1Gb>();
    check_intel_mbec_user_mode_execute_consistency::<EptPml4e>();
}

#[test]
fn intel_slat_split_table_and_merge_bit_exact() {
    // Independent golden for 2 MiB -> 4 KiB split.
    let mut large_2mb = EptPde2Mb::new();
    large_2mb.set_read_access(true);
    large_2mb.set_write_access(false);
    large_2mb.set_execute_access(true);
    large_2mb.set_memory_type(6); // WB
    large_2mb.set_ignore_pat(true);
    large_2mb.set_large_page(true);
    large_2mb.set_accessed(true);
    large_2mb.set_dirty(true);
    large_2mb.set_user_mode_execute(true);
    large_2mb.set_page_frame_number(0x0012_3456);
    large_2mb.set_verify_guest_paging(true);
    large_2mb.set_paging_write_access(true);
    large_2mb.set_supervisor_shadow_stack(true);
    large_2mb.set_suppress_ve(true);

    let expected_attr_mask: u64 = 0x01
        | 0x04
        | (6u64 << 3)
        | (1u64 << 6)
        | (1u64 << 8)
        | (1u64 << 9)
        | (1u64 << 10)
        | (1u64 << 57)
        | (1u64 << 58)
        | (1u64 << 60)
        | (1u64 << 63);

    for idx in [0u64, 1, 255, 511] {
        // Start from all-ones to verify stale bits (including bit 7 & bit 61) are cleared.
        let mut pte = EptPte(u64::MAX);
        Intel::slat_init_split_pte(&mut pte, large_2mb, idx);
        let expected_pfn = (0x0012_3456u64 << 9) + idx;
        assert_eq!(pte.raw(), expected_attr_mask | (expected_pfn << 12));
        assert!(!pte.sub_page_write_permissions());
        assert_eq!(pte.raw() & 0x80, 0);
        assert_eq!(pte.page_frame_number(), expected_pfn);
    }

    // Max 27-bit PFN boundary + idx 511 fills all 36 PTE PFN bits cleanly.
    let mut max_2mb = EptPde2Mb::new();
    max_2mb.set_page_frame_number(0x07FF_FFFF);
    let mut max_pte = EptPte(u64::MAX);
    Intel::slat_init_split_pte(&mut max_pte, max_2mb, 511);
    assert_eq!(max_pte.raw(), 0x0000_FFFF_FFFF_F000);
    assert_eq!(max_pte.page_frame_number(), 0x000F_FFFF_FFFF);

    // Per-attribute single-bit isolation for split_pte (including individual memory_type bits).
    let split_pte_bits: [u64; 14] = [
        1 << 0,
        1 << 1,
        1 << 2,
        1 << 3,
        1 << 4,
        1 << 5,
        1 << 6,
        1 << 8,
        1 << 9,
        1 << 10,
        1 << 57,
        1 << 58,
        1 << 60,
        1 << 63,
    ];
    let mut split_pte_copied_union = 0u64;
    for bit_mask in split_pte_bits {
        assert_eq!(split_pte_copied_union & bit_mask, 0);
        split_pte_copied_union |= bit_mask;
        let mut pte = EptPte(u64::MAX);
        Intel::slat_init_split_pte(&mut pte, EptPde2Mb(bit_mask), 0);
        assert_eq!(pte.raw(), bit_mask);
    }
    // Multi-bit memory_type all-ones check (`7 << 3`).
    let mut pte_mt_all = EptPte(u64::MAX);
    Intel::slat_init_split_pte(&mut pte_mt_all, EptPde2Mb(7 << 3), 0);
    assert_eq!(pte_mt_all.raw(), 7 << 3);

    // Non-copied flags on EptPde2Mb (bit 7 large_page, reserved/unused bits) must NOT propagate.
    let split_pte_noncopied: [u64; 7] = [
        1 << 7,
        1 << 11,
        0x001F_F000,
        0x01FF_0000_0000_0000,
        1 << 59,
        1 << 61,
        1 << 62,
    ];
    let mut split_pte_noncopied_union = 0u64;
    for mask in split_pte_noncopied {
        assert_eq!(split_pte_noncopied_union & mask, 0);
        split_pte_noncopied_union |= mask;
        let mut pte = EptPte(u64::MAX);
        Intel::slat_init_split_pte(&mut pte, EptPde2Mb(mask), 0);
        assert_eq!(pte.raw(), 0);
    }
    let mut pte_all_noncopied = EptPte(u64::MAX);
    Intel::slat_init_split_pte(
        &mut pte_all_noncopied,
        EptPde2Mb(split_pte_noncopied_union),
        0,
    );
    assert_eq!(pte_all_noncopied.raw(), 0);
    assert_eq!(
        split_pte_copied_union | 0x0000_FFFF_FFE0_0000 | split_pte_noncopied_union,
        u64::MAX
    );

    // Independent golden for 1 GiB -> 2 MiB split.
    let mut large_1gb = EptPdpte1Gb::new();
    large_1gb.set_read_access(true);
    large_1gb.set_write_access(true);
    large_1gb.set_execute_access(false);
    large_1gb.set_memory_type(4); // WT
    large_1gb.set_ignore_pat(true);
    large_1gb.set_large_page(false); // split_pde must still force large_page = 1
    large_1gb.set_accessed(true);
    large_1gb.set_dirty(true);
    large_1gb.set_user_mode_execute(true);
    large_1gb.set_page_frame_number(0x2_ABCD);
    large_1gb.set_verify_guest_paging(true);
    large_1gb.set_paging_write_access(true);
    large_1gb.set_supervisor_shadow_stack(true);
    large_1gb.set_suppress_ve(true);

    let expected_1gb_attr: u64 = 0x01
        | 0x02
        | (4u64 << 3)
        | (1u64 << 6)
        | (1u64 << 7)
        | (1u64 << 8)
        | (1u64 << 9)
        | (1u64 << 10)
        | (1u64 << 57)
        | (1u64 << 58)
        | (1u64 << 60)
        | (1u64 << 63);

    for idx in [0u64, 1, 255, 511] {
        let mut pde = EptPde2Mb(u64::MAX);
        Intel::slat_init_split_pde(&mut pde, large_1gb, idx);
        let expected_pfn = (0x2_ABCDu64 << 9) + idx;
        assert_eq!(pde.raw(), expected_1gb_attr | (expected_pfn << 21));
        assert!(pde.large_page());
        assert_eq!(pde.page_frame_number(), expected_pfn);
    }

    // Per-attribute single-bit isolation for Intel::slat_init_split_pde (incl. memory_type bits).
    let split_pde_bits: [u64; 14] = [
        1 << 0,
        1 << 1,
        1 << 2,
        1 << 3,
        1 << 4,
        1 << 5,
        1 << 6,
        1 << 8,
        1 << 9,
        1 << 10,
        1 << 57,
        1 << 58,
        1 << 60,
        1 << 63,
    ];
    let mut split_pde_copied_union = 0u64;
    for bit_mask in split_pde_bits {
        assert_eq!(split_pde_copied_union & bit_mask, 0);
        split_pde_copied_union |= bit_mask;
        let mut pde = EptPde2Mb(u64::MAX);
        Intel::slat_init_split_pde(&mut pde, EptPdpte1Gb(bit_mask), 0);
        assert_eq!(pde.raw(), bit_mask | (1u64 << 7));
    }
    let mut pde_mt_all = EptPde2Mb(u64::MAX);
    Intel::slat_init_split_pde(&mut pde_mt_all, EptPdpte1Gb(7 << 3), 0);
    assert_eq!(pde_mt_all.raw(), (7 << 3) | (1u64 << 7));

    // Non-copied flags on EptPdpte1Gb must leave only forced bit 7 (`large_page`).
    let split_pde_noncopied: [u64; 7] = [
        1 << 7,
        1 << 11,
        0x3FFF_F000,
        0x01FF_0000_0000_0000,
        1 << 59,
        1 << 61,
        1 << 62,
    ];
    let mut split_pde_noncopied_union = 0u64;
    for mask in split_pde_noncopied {
        assert_eq!(split_pde_noncopied_union & mask, 0);
        split_pde_noncopied_union |= mask;
        let mut pde = EptPde2Mb(u64::MAX);
        Intel::slat_init_split_pde(&mut pde, EptPdpte1Gb(mask), 0);
        assert_eq!(pde.raw(), 1u64 << 7);
    }
    let mut pde_all_noncopied = EptPde2Mb(u64::MAX);
    Intel::slat_init_split_pde(
        &mut pde_all_noncopied,
        EptPdpte1Gb(split_pde_noncopied_union),
        0,
    );
    assert_eq!(pde_all_noncopied.raw(), 1u64 << 7);
    assert_eq!(
        split_pde_copied_union | 0x0000_FFFF_C000_0000 | split_pde_noncopied_union,
        u64::MAX
    );

    // Max 18-bit PFN boundary + idx 511 fills all 27 PDE2MB PFN bits cleanly.
    let mut max_1gb = EptPdpte1Gb::new();
    max_1gb.set_page_frame_number(0x3_FFFF);
    let mut max_2mb_out = EptPde2Mb(u64::MAX);
    Intel::slat_init_split_pde(&mut max_2mb_out, max_1gb, 511);
    assert_eq!(max_2mb_out.raw(), 0x0000_FFFF_FFE0_0080);
    assert_eq!(max_2mb_out.page_frame_number(), 0x07FF_FFFF);

    // Table PDE & PDPTE builders wipe stale bits and set R|W|X|user_mode_execute (0x407).
    let mut pde_tbl = EptPde(u64::MAX);
    Intel::slat_set_table_pde(&mut pde_tbl, 0x1_2345_6789);
    assert_eq!(pde_tbl.raw(), (0x1_2345_6789u64 << 12) | 0x407);
    assert!(!Intel::slat_is_large(pde_tbl));

    let mut pdpte_tbl = EptPdpte(u64::MAX);
    Intel::slat_set_table_pdpte(&mut pdpte_tbl, 0x1_2345_6789);
    assert_eq!(pdpte_tbl.raw(), (0x1_2345_6789u64 << 12) | 0x407);
    assert!(!Intel::slat_is_large(pdpte_tbl));

    // Oversized child_pfn must truncate to 36 bits [47:12].
    Intel::slat_set_table_pde(&mut pde_tbl, u64::MAX);
    assert_eq!(pde_tbl.raw(), 0x0000_FFFF_FFFF_F407);
    Intel::slat_set_table_pdpte(&mut pdpte_tbl, u64::MAX);
    assert_eq!(pdpte_tbl.raw(), 0x0000_FFFF_FFFF_F407);

    // Merge 4 KiB PTE -> 2 MiB PDE: copies 10 attributes, drops accessed/dirty/sub_page_write.
    let mut merge_src = EptPte::new();
    merge_src.set_read_access(true);
    merge_src.set_write_access(true);
    merge_src.set_execute_access(true);
    merge_src.set_memory_type(6);
    merge_src.set_ignore_pat(true);
    merge_src.set_accessed(true);
    merge_src.set_dirty(true);
    merge_src.set_user_mode_execute(true);
    merge_src.set_page_frame_number((0x0012_3456u64 << 9) | 0x155);
    merge_src.set_verify_guest_paging(true);
    merge_src.set_paging_write_access(true);
    merge_src.set_supervisor_shadow_stack(true);
    merge_src.set_sub_page_write_permissions(true);
    merge_src.set_suppress_ve(true);

    let mut merged = EptPde2Mb(u64::MAX);
    Intel::slat_init_merge_pde(&mut merged, merge_src);
    let expected_merge: u64 = 0x07
        | (6u64 << 3)
        | (1u64 << 6)
        | (1u64 << 7)
        | (1u64 << 10)
        | (0x0012_3456u64 << 21)
        | (1u64 << 57)
        | (1u64 << 58)
        | (1u64 << 60)
        | (1u64 << 63);
    assert_eq!(merged.raw(), expected_merge);
    assert!(!merged.accessed());
    assert!(!merged.dirty());
    assert!(merged.large_page());
    assert_eq!(merged.page_frame_number(), 0x0012_3456);

    // Per-attribute single-bit isolation for Intel::slat_init_merge_pde (incl. memory_type bits).
    let merge_pde_bits: [u64; 12] = [
        1 << 0,
        1 << 1,
        1 << 2,
        1 << 3,
        1 << 4,
        1 << 5,
        1 << 6,
        1 << 10,
        1 << 57,
        1 << 58,
        1 << 60,
        1 << 63,
    ];
    let mut merge_copied_union = 0u64;
    for bit_mask in merge_pde_bits {
        assert_eq!(merge_copied_union & bit_mask, 0);
        merge_copied_union |= bit_mask;
        let mut out = EptPde2Mb(u64::MAX);
        Intel::slat_init_merge_pde(&mut out, EptPte(bit_mask));
        assert_eq!(out.raw(), bit_mask | (1u64 << 7));
    }
    let mut merged_mt_all = EptPde2Mb(u64::MAX);
    Intel::slat_init_merge_pde(&mut merged_mt_all, EptPte(7 << 3));
    assert_eq!(merged_mt_all.raw(), (7 << 3) | (1u64 << 7));

    // Non-copied flags on EptPte (accessed, dirty, sub_page_write_permissions, low-9 PFN, reserved)
    // must NOT propagate into merged EptPde2Mb (output has only forced bit 7).
    let merge_noncopied: [u64; 9] = [
        1 << 7,
        1 << 8,
        1 << 9,
        1 << 11,
        0x001F_F000,
        0x01FF_0000_0000_0000,
        1 << 59,
        1 << 61,
        1 << 62,
    ];
    let mut merge_noncopied_union = 0u64;
    for mask in merge_noncopied {
        assert_eq!(merge_noncopied_union & mask, 0);
        merge_noncopied_union |= mask;
        let mut out = EptPde2Mb(u64::MAX);
        Intel::slat_init_merge_pde(&mut out, EptPte(mask));
        assert_eq!(out.raw(), 1u64 << 7);
    }
    let mut merged_all_noncopied = EptPde2Mb(u64::MAX);
    Intel::slat_init_merge_pde(&mut merged_all_noncopied, EptPte(merge_noncopied_union));
    assert_eq!(merged_all_noncopied.raw(), 1u64 << 7);
    assert_eq!(
        merge_copied_union | 0x0000_FFFF_FFE0_0000 | merge_noncopied_union,
        u64::MAX
    );

    // Max 36-bit PTE PFN boundary merges cleanly into max 27-bit PDE2MB PFN.
    let mut merged_max = EptPde2Mb(u64::MAX);
    Intel::slat_init_merge_pde(&mut merged_max, EptPte(0x0000_FFFF_FFFF_F000));
    assert_eq!(merged_max.raw(), 0x0000_FFFF_FFE0_0080);
    assert_eq!(merged_max.page_frame_number(), 0x07FF_FFFF);
}

fn check_amd_slat_entry_perm<E>()
where
    E: Copy + Eq + core::fmt::Debug + From<u64> + Into<u64> + SlatEntry<Amd>,
{
    const PERM_MASK: u64 = (1u64 << 0) | (1u64 << 1) | (1u64 << 63);
    const NON_PERM_MASK: u64 = !PERM_MASK;
    const SEEDS: [u64; 5] = [
        0,
        u64::MAX,
        NON_PERM_MASK,
        0xA55A_5A5A_A55A_5A5A,
        0x5AA5_A5A5_5AA5_A5A5,
    ];

    // Present checks only bit 0.
    assert!(!Amd::slat_is_present(E::from(0)));
    assert!(Amd::slat_is_present(E::from(1)));
    assert!(!Amd::slat_is_present(E::from(!1u64)));
    assert!(Amd::slat_is_present(E::from(u64::MAX)));

    // Zero entry has execute_disable == 0 -> PagePerm::EXECUTE (matches amd.hpp:37).
    assert_eq!(Amd::slat_perm(E::from(0)), PagePerm::EXECUTE);
    // Bit 63 set with P=0, W=0 -> PagePerm::NONE.
    assert_eq!(Amd::slat_perm(E::from(1u64 << 63)), PagePerm::NONE);

    for seed in SEEDS {
        for target_bits in 0u8..8 {
            let perm = PagePerm(target_bits);
            let mut entry = E::from(seed);
            Amd::slat_set_perm(&mut entry, perm);

            let mut expected_perm_bits = 0u64;
            if (target_bits & 1) != 0 {
                expected_perm_bits |= 1u64 << 0;
            }
            if (target_bits & 2) != 0 {
                expected_perm_bits |= 1u64 << 1;
            }
            if (target_bits & 4) == 0 {
                expected_perm_bits |= 1u64 << 63;
            }
            let expected = (seed & NON_PERM_MASK) | expected_perm_bits;
            assert_eq!(Into::<u64>::into(entry), expected);
            assert_eq!(Amd::slat_perm(entry), perm);
            assert_eq!(Amd::slat_is_present(entry), (target_bits & 1) != 0);

            // Idempotence.
            Amd::slat_set_perm(&mut entry, perm);
            assert_eq!(Into::<u64>::into(entry), expected);

            // Upper bits [7:3] of PagePerm must be ignored.
            let mut noisy = E::from(seed);
            Amd::slat_set_perm(&mut noisy, PagePerm(0xF8 | target_bits));
            assert_eq!(Into::<u64>::into(noisy), expected);
            assert_eq!(Amd::slat_perm(noisy), perm);
        }
    }
}

fn check_amd_slat_large<E>()
where
    E: Copy + From<u64> + SlatLargeEntry<Amd>,
{
    assert!(!Amd::slat_is_large(E::from(0)));
    assert!(Amd::slat_is_large(E::from(0x80)));
    assert!(!Amd::slat_is_large(E::from(!0x80u64)));
    assert!(Amd::slat_is_large(E::from(u64::MAX)));
}

#[test]
fn amd_slat_present_perm_and_large_all_levels() {
    check_amd_slat_entry_perm::<Pte64>();
    check_amd_slat_entry_perm::<Pde64>();
    check_amd_slat_entry_perm::<Pde2Mb64>();
    check_amd_slat_entry_perm::<Pdpte64>();
    check_amd_slat_entry_perm::<Pdpte1Gb64>();
    check_amd_slat_entry_perm::<Pml4e64>();

    check_amd_slat_large::<Pde64>();
    check_amd_slat_large::<Pde2Mb64>();
    check_amd_slat_large::<Pdpte64>();
    check_amd_slat_large::<Pdpte1Gb64>();
}

#[test]
fn amd_slat_split_table_and_merge_bit_exact_including_pat_relocation() {
    // 2 MiB -> 4 KiB split: PAT relocates from bit 12 (Pde2Mb64) to bit 7 (Pte64),
    // and large_page (bit 7 on Pde2Mb64) must NOT leak into Pte64::pat!
    let mut large_only = Pde2Mb64::new();
    large_only.set_large_page(true);
    let mut pte_no_pat = Pte64(u64::MAX);
    Amd::slat_init_split_pte(&mut pte_no_pat, large_only, 0);
    assert_eq!(pte_no_pat.raw(), 0);
    assert!(!pte_no_pat.pat());

    let mut pat_only = Pde2Mb64::new();
    pat_only.set_pat(true);
    assert_eq!(pat_only.raw(), 1u64 << 12);
    let mut pte_with_pat = Pte64(u64::MAX);
    Amd::slat_init_split_pte(&mut pte_with_pat, pat_only, 0);
    assert_eq!(pte_with_pat.raw(), 1u64 << 7);
    assert!(pte_with_pat.pat());

    // Full golden for 2 MiB -> 4 KiB split (ignored_1, restart, ignored_2 must be cleared).
    let mut large_2mb = Pde2Mb64::new();
    large_2mb.set_present(true);
    large_2mb.set_write(true);
    large_2mb.set_supervisor(true);
    large_2mb.set_page_level_write_through(true);
    large_2mb.set_page_level_cache_disable(true);
    large_2mb.set_accessed(true);
    large_2mb.set_dirty(true);
    large_2mb.set_large_page(true);
    large_2mb.set_global(true);
    large_2mb.set_ignored_1(0x3);
    large_2mb.set_restart(true);
    large_2mb.set_pat(true);
    large_2mb.set_page_frame_number(0x0012_3456);
    large_2mb.set_ignored_2(0x7F);
    large_2mb.set_protection_key(0xB);
    large_2mb.set_execute_disable(true);

    let expected_pte_attr: u64 = 0x01
        | 0x02
        | 0x04
        | 0x08
        | 0x10
        | 0x20
        | 0x40
        | 0x80 // PAT relocated from bit 12 -> bit 7
        | 0x100
        | (0xBu64 << 59)
        | (1u64 << 63);

    for idx in [0u64, 1, 255, 511] {
        let mut pte = Pte64(u64::MAX);
        Amd::slat_init_split_pte(&mut pte, large_2mb, idx);
        let expected_pfn = (0x0012_3456u64 << 9) + idx;
        assert_eq!(pte.raw(), expected_pte_attr | (expected_pfn << 12));
        assert_eq!(pte.ignored_1(), 0);
        assert!(!pte.restart());
        assert_eq!(pte.ignored_2(), 0);
        assert_eq!(pte.page_frame_number(), expected_pfn);
    }

    // Max 27-bit PFN boundary + idx 511 fills all 36 PTE PFN bits cleanly.
    let mut max_2mb = Pde2Mb64::new();
    max_2mb.set_page_frame_number(0x07FF_FFFF);
    let mut max_pte = Pte64(u64::MAX);
    Amd::slat_init_split_pte(&mut max_pte, max_2mb, 511);
    assert_eq!(max_pte.raw(), 0x0000_FFFF_FFFF_F000);

    // Per-attribute single-bit isolation for Amd::slat_init_split_pte
    // (including PAT bit 12 -> bit 7 relocation and individual protection_key bits [62:59]).
    let amd_split_pte_bits: [(u64, u64); 14] = [
        (1 << 0, 1 << 0),
        (1 << 1, 1 << 1),
        (1 << 2, 1 << 2),
        (1 << 3, 1 << 3),
        (1 << 4, 1 << 4),
        (1 << 5, 1 << 5),
        (1 << 6, 1 << 6),
        (1 << 8, 1 << 8),
        (1 << 12, 1 << 7),
        (1 << 59, 1 << 59),
        (1 << 60, 1 << 60),
        (1 << 61, 1 << 61),
        (1 << 62, 1 << 62),
        (1 << 63, 1 << 63),
    ];
    let mut amd_split_pte_copied_union = 0u64;
    for (in_mask, out_mask) in amd_split_pte_bits {
        assert_eq!(amd_split_pte_copied_union & in_mask, 0);
        amd_split_pte_copied_union |= in_mask;
        let mut pte = Pte64(u64::MAX);
        Amd::slat_init_split_pte(&mut pte, Pde2Mb64(in_mask), 0);
        assert_eq!(pte.raw(), out_mask);
    }
    let mut pte_pk_all = Pte64(u64::MAX);
    Amd::slat_init_split_pte(&mut pte_pk_all, Pde2Mb64(0xFu64 << 59), 0);
    assert_eq!(pte_pk_all.raw(), 0xFu64 << 59);

    // Non-copied flags on Pde2Mb64 (large_page bit 7, ignored_1, restart, reserved, ignored_2)
    // must NOT propagate into Pte64.
    let amd_split_pte_noncopied: [u64; 7] = [
        1 << 7,
        1 << 9,
        1 << 10,
        1 << 11,
        0x001F_E000,
        0x000F_0000_0000_0000,
        0x07F0_0000_0000_0000,
    ];
    let mut amd_split_pte_noncopied_union = 0u64;
    for mask in amd_split_pte_noncopied {
        assert_eq!(amd_split_pte_noncopied_union & mask, 0);
        amd_split_pte_noncopied_union |= mask;
        let mut pte = Pte64(u64::MAX);
        Amd::slat_init_split_pte(&mut pte, Pde2Mb64(mask), 0);
        assert_eq!(pte.raw(), 0);
    }
    let mut pte_all_noncopied = Pte64(u64::MAX);
    Amd::slat_init_split_pte(
        &mut pte_all_noncopied,
        Pde2Mb64(amd_split_pte_noncopied_union),
        0,
    );
    assert_eq!(pte_all_noncopied.raw(), 0);
    assert_eq!(
        amd_split_pte_copied_union | 0x0000_FFFF_FFE0_0000 | amd_split_pte_noncopied_union,
        u64::MAX
    );

    // 1 GiB -> 2 MiB split: PAT stays at bit 12, large_page forced to 1, ignored/restart cleared.
    let mut large_1gb = Pdpte1Gb64::new();
    large_1gb.set_present(true);
    large_1gb.set_write(true);
    large_1gb.set_supervisor(true);
    large_1gb.set_page_level_write_through(true);
    large_1gb.set_page_level_cache_disable(true);
    large_1gb.set_accessed(true);
    large_1gb.set_dirty(true);
    large_1gb.set_large_page(false); // must be forced to 1 in output
    large_1gb.set_global(true);
    large_1gb.set_ignored_1(0x3);
    large_1gb.set_restart(true);
    large_1gb.set_pat(true);
    large_1gb.set_page_frame_number(0x2_ABCD);
    large_1gb.set_ignored_2(0x7F);
    large_1gb.set_protection_key(0x5);
    large_1gb.set_execute_disable(true);

    let expected_pde_attr: u64 = 0x01
        | 0x02
        | 0x04
        | 0x08
        | 0x10
        | 0x20
        | 0x40
        | 0x80 // large_page = 1
        | 0x100
        | (1u64 << 12) // PAT at bit 12
        | (0x5u64 << 59)
        | (1u64 << 63);

    for idx in [0u64, 1, 255, 511] {
        let mut pde = Pde2Mb64(u64::MAX);
        Amd::slat_init_split_pde(&mut pde, large_1gb, idx);
        let expected_pfn = (0x2_ABCDu64 << 9) + idx;
        assert_eq!(pde.raw(), expected_pde_attr | (expected_pfn << 21));
        assert!(pde.large_page());
        assert_eq!(pde.ignored_1(), 0);
        assert!(!pde.restart());
        assert_eq!(pde.ignored_2(), 0);
    }

    // Max 18-bit PFN boundary (0x3_FFFF) + idx 511 fills all 27 PDE2MB PFN bits cleanly.
    let mut max_1gb = Pdpte1Gb64::new();
    max_1gb.set_page_frame_number(0x3_FFFF);
    let mut max_2mb_out = Pde2Mb64(u64::MAX);
    Amd::slat_init_split_pde(&mut max_2mb_out, max_1gb, 511);
    assert_eq!(max_2mb_out.raw(), 0x0000_FFFF_FFE0_0080);
    assert_eq!(max_2mb_out.page_frame_number(), 0x07FF_FFFF);

    // Per-attribute single-bit isolation for Amd::slat_init_split_pde
    // (including PAT bit 12 and individual protection_key bits [62:59]).
    let amd_split_pde_bits: [u64; 14] = [
        1 << 0,
        1 << 1,
        1 << 2,
        1 << 3,
        1 << 4,
        1 << 5,
        1 << 6,
        1 << 8,
        1 << 12,
        1 << 59,
        1 << 60,
        1 << 61,
        1 << 62,
        1 << 63,
    ];
    let mut amd_split_pde_copied_union = 0u64;
    for bit_mask in amd_split_pde_bits {
        assert_eq!(amd_split_pde_copied_union & bit_mask, 0);
        amd_split_pde_copied_union |= bit_mask;
        let mut pde = Pde2Mb64(u64::MAX);
        Amd::slat_init_split_pde(&mut pde, Pdpte1Gb64(bit_mask), 0);
        assert_eq!(pde.raw(), bit_mask | (1u64 << 7));
    }
    let mut pde_pk_all = Pde2Mb64(u64::MAX);
    Amd::slat_init_split_pde(&mut pde_pk_all, Pdpte1Gb64(0xFu64 << 59), 0);
    assert_eq!(pde_pk_all.raw(), (0xFu64 << 59) | (1u64 << 7));

    // Non-copied flags on Pdpte1Gb64 must leave only forced bit 7 (`large_page`).
    let amd_split_pde_noncopied: [u64; 7] = [
        1 << 7,
        1 << 9,
        1 << 10,
        1 << 11,
        0x3FFF_E000,
        0x000F_0000_0000_0000,
        0x07F0_0000_0000_0000,
    ];
    let mut amd_split_pde_noncopied_union = 0u64;
    for mask in amd_split_pde_noncopied {
        assert_eq!(amd_split_pde_noncopied_union & mask, 0);
        amd_split_pde_noncopied_union |= mask;
        let mut pde = Pde2Mb64(u64::MAX);
        Amd::slat_init_split_pde(&mut pde, Pdpte1Gb64(mask), 0);
        assert_eq!(pde.raw(), 1u64 << 7);
    }
    let mut pde_all_noncopied = Pde2Mb64(u64::MAX);
    Amd::slat_init_split_pde(
        &mut pde_all_noncopied,
        Pdpte1Gb64(amd_split_pde_noncopied_union),
        0,
    );
    assert_eq!(pde_all_noncopied.raw(), 1u64 << 7);
    assert_eq!(
        amd_split_pde_copied_union | 0x0000_FFFF_C000_0000 | amd_split_pde_noncopied_union,
        u64::MAX
    );

    // Table PDE & PDPTE builders set present | write | supervisor (0x7), clear XD & large_page.
    let mut pde_tbl = Pde64(u64::MAX);
    Amd::slat_set_table_pde(&mut pde_tbl, 0x1_2345_6789);
    assert_eq!(pde_tbl.raw(), (0x1_2345_6789u64 << 12) | 0x7);
    assert!(!Amd::slat_is_large(pde_tbl));
    assert!(!pde_tbl.execute_disable());

    let mut pdpte_tbl = Pdpte64(u64::MAX);
    Amd::slat_set_table_pdpte(&mut pdpte_tbl, 0x1_2345_6789);
    assert_eq!(pdpte_tbl.raw(), (0x1_2345_6789u64 << 12) | 0x7);
    assert!(!Amd::slat_is_large(pdpte_tbl));
    assert!(!pdpte_tbl.execute_disable());

    Amd::slat_set_table_pde(&mut pde_tbl, u64::MAX);
    assert_eq!(pde_tbl.raw(), 0x0000_FFFF_FFFF_F007);
    Amd::slat_set_table_pdpte(&mut pdpte_tbl, u64::MAX);
    assert_eq!(pdpte_tbl.raw(), 0x0000_FFFF_FFFF_F007);

    // Merge 4 KiB PTE -> 2 MiB PDE: PAT relocates bit 7 -> bit 12, accessed/dirty/ignored dropped.
    let mut merge_src = Pte64::new();
    merge_src.set_present(true);
    merge_src.set_write(true);
    merge_src.set_supervisor(true);
    merge_src.set_page_level_write_through(true);
    merge_src.set_page_level_cache_disable(true);
    merge_src.set_accessed(true);
    merge_src.set_dirty(true);
    merge_src.set_pat(true);
    merge_src.set_global(true);
    merge_src.set_ignored_1(0x3);
    merge_src.set_restart(true);
    merge_src.set_page_frame_number((0x0012_3456u64 << 9) | 0x1AB);
    merge_src.set_ignored_2(0x7F);
    merge_src.set_protection_key(0xE);
    merge_src.set_execute_disable(true);

    let mut merged = Pde2Mb64(u64::MAX);
    Amd::slat_init_merge_pde(&mut merged, merge_src);
    let expected_merge: u64 = 0x01
        | 0x02
        | 0x04
        | 0x08
        | 0x10
        | 0x80 // large_page = 1
        | 0x100
        | (1u64 << 12) // PAT relocated from bit 7 -> bit 12
        | (0x0012_3456u64 << 21)
        | (0xEu64 << 59)
        | (1u64 << 63);
    assert_eq!(merged.raw(), expected_merge);
    assert!(!merged.accessed());
    assert!(!merged.dirty());
    assert!(merged.large_page());
    assert!(merged.pat());
    assert_eq!(merged.page_frame_number(), 0x0012_3456);

    // Per-attribute single-bit isolation for Amd::slat_init_merge_pde
    // (including PAT bit 7 -> bit 12 relocation and individual protection_key bits [62:59]).
    let amd_merge_bits: [(u64, u64); 12] = [
        (1 << 0, 1 << 0),
        (1 << 1, 1 << 1),
        (1 << 2, 1 << 2),
        (1 << 3, 1 << 3),
        (1 << 4, 1 << 4),
        (1 << 7, 1 << 12),
        (1 << 8, 1 << 8),
        (1 << 59, 1 << 59),
        (1 << 60, 1 << 60),
        (1 << 61, 1 << 61),
        (1 << 62, 1 << 62),
        (1 << 63, 1 << 63),
    ];
    let mut amd_merge_copied_union = 0u64;
    for (in_mask, out_mask) in amd_merge_bits {
        assert_eq!(amd_merge_copied_union & in_mask, 0);
        amd_merge_copied_union |= in_mask;
        let mut out = Pde2Mb64(u64::MAX);
        Amd::slat_init_merge_pde(&mut out, Pte64(in_mask));
        assert_eq!(out.raw(), out_mask | (1u64 << 7));
    }
    let mut merged_pk_all = Pde2Mb64(u64::MAX);
    Amd::slat_init_merge_pde(&mut merged_pk_all, Pte64(0xFu64 << 59));
    assert_eq!(merged_pk_all.raw(), (0xFu64 << 59) | (1u64 << 7));

    // Non-copied flags on Pte64 (accessed, dirty, ignored_1, restart, low-9 PFN, reserved, ignored_2)
    // must NOT propagate into merged Pde2Mb64 (output has only forced bit 7).
    let amd_merge_noncopied: [u64; 8] = [
        1 << 5,
        1 << 6,
        1 << 9,
        1 << 10,
        1 << 11,
        0x001F_F000,
        0x000F_0000_0000_0000,
        0x07F0_0000_0000_0000,
    ];
    let mut amd_merge_noncopied_union = 0u64;
    for mask in amd_merge_noncopied {
        assert_eq!(amd_merge_noncopied_union & mask, 0);
        amd_merge_noncopied_union |= mask;
        let mut out = Pde2Mb64(u64::MAX);
        Amd::slat_init_merge_pde(&mut out, Pte64(mask));
        assert_eq!(out.raw(), 1u64 << 7);
    }
    let mut merged_all_noncopied = Pde2Mb64(u64::MAX);
    Amd::slat_init_merge_pde(&mut merged_all_noncopied, Pte64(amd_merge_noncopied_union));
    assert_eq!(merged_all_noncopied.raw(), 1u64 << 7);
    assert_eq!(
        amd_merge_copied_union | 0x0000_FFFF_FFE0_0000 | amd_merge_noncopied_union,
        u64::MAX
    );

    // Max 36-bit PTE PFN boundary merges cleanly into max 27-bit PDE2MB PFN.
    let mut merged_max = Pde2Mb64(u64::MAX);
    Amd::slat_init_merge_pde(&mut merged_max, Pte64(0x0000_FFFF_FFFF_F000));
    assert_eq!(merged_max.raw(), 0x0000_FFFF_FFE0_0080);
    assert_eq!(merged_max.page_frame_number(), 0x07FF_FFFF);

    // Merging a PTE with PAT=0 still sets large_page=1 and clears PAT (bit 12).
    let mut pte_zero = Pte64::new();
    pte_zero.set_present(true);
    let mut merged_no_pat = Pde2Mb64(u64::MAX);
    Amd::slat_init_merge_pde(&mut merged_no_pat, pte_zero);
    assert_eq!(merged_no_pat.raw(), 0x81);
    assert!(!merged_no_pat.pat());
    assert!(merged_no_pat.large_page());
}

#[test]
fn intel_decoders_and_guest_regs_helpers() {
    // EPT violation decoder: exhaustive 2x8 matrix + unrelated noise bits ignored.
    const UNRELATED_QUAL_NOISE: u64 = !(0x7u64 | (1u64 << 8));
    for rwx in 0u64..8 {
        for caused in [false, true] {
            let raw = rwx | if caused { 1u64 << 8 } else { 0 };
            let gpa = 0x0000_0001_2345_6000u64 | (rwx << 4);
            let clean_v =
                Intel::decode_slat_violation(gpa, VmxExitQualificationEptViolation::from_raw(raw));
            assert_eq!(
                clean_v,
                SlatViolation {
                    gpa,
                    access: PagePerm(rwx as u8),
                    caused_by_translation: caused,
                }
            );
            let noisy_v = Intel::decode_slat_violation(
                gpa,
                VmxExitQualificationEptViolation::from_raw(raw | UNRELATED_QUAL_NOISE),
            );
            assert_eq!(noisy_v, clean_v);
        }
    }

    // Exit-reason decoder: upper 48 bits masked, interruption info read ONLY on EXCEPTION_OR_NMI.
    for upper in [0u64, 0x8000_0000, 0xFFFF_DEAD_BEEF_0000] {
        let mut called = false;
        let mut nmi_info = VmexitInterruptInformation::new();
        nmi_info.set_interruption_type(InterruptionType::NonMaskableInterrupt);

        let cpuid = Intel::decode_exit_reason_with(upper | VMX_EXIT_REASON_EXECUTE_CPUID, || {
            called = true;
            VmexitInterruptInformation::new()
        });
        assert_eq!(cpuid, ExitReason::Cpuid);
        assert!(!called);
        assert_eq!(
            Intel::decode_exit_reason(upper | VMX_EXIT_REASON_EXECUTE_CPUID, nmi_info),
            ExitReason::Cpuid
        );

        let ept = Intel::decode_exit_reason_with(upper | VMX_EXIT_REASON_EPT_VIOLATION, || {
            called = true;
            VmexitInterruptInformation::new()
        });
        assert_eq!(ept, ExitReason::SlatViolation);
        assert!(!called);
        assert_eq!(
            Intel::decode_exit_reason(upper | VMX_EXIT_REASON_EPT_VIOLATION, nmi_info),
            ExitReason::SlatViolation
        );

        let unk = Intel::decode_exit_reason_with(upper | 0x0012, || {
            called = true;
            VmexitInterruptInformation::new()
        });
        assert_eq!(unk, ExitReason::Unknown);
        assert!(!called);
        assert_eq!(
            Intel::decode_exit_reason(upper | 0x0012, nmi_info),
            ExitReason::Unknown
        );

        for raw_itype in 0u32..8 {
            for valid in [false, true] {
                let mut info = VmexitInterruptInformation::new();
                info.set_vector(2);
                info.set_interruption_type_raw(raw_itype);
                info.set_valid(valid);

                let mut calls = 0usize;
                let got = Intel::decode_exit_reason_with(
                    upper | VMX_EXIT_REASON_EXCEPTION_OR_NMI,
                    || {
                        calls += 1;
                        info
                    },
                );
                let expected = if raw_itype == InterruptionType::NonMaskableInterrupt as u32 {
                    ExitReason::Nmi
                } else {
                    ExitReason::Unknown
                };
                assert_eq!(calls, 1);
                assert_eq!(got, expected);
                assert_eq!(
                    Intel::decode_exit_reason(upper | VMX_EXIT_REASON_EXCEPTION_OR_NMI, info),
                    expected
                );
            }
        }
    }

    // Const evaluation of Intel::decode_exit_reason (all branches + upper bits) and decode_slat_violation.
    const CONST_NMI_INFO: VmexitInterruptInformation = {
        let mut info = VmexitInterruptInformation::new();
        info.set_interruption_type(InterruptionType::NonMaskableInterrupt);
        info
    };
    const CONST_EXT_INFO: VmexitInterruptInformation = {
        let mut info = VmexitInterruptInformation::new();
        info.set_interruption_type(InterruptionType::ExternalInterrupt);
        info
    };
    const CONST_NMI: ExitReason = Intel::decode_exit_reason(
        0x8000_0000 | VMX_EXIT_REASON_EXCEPTION_OR_NMI,
        CONST_NMI_INFO,
    );
    const CONST_EXC_NON_NMI: ExitReason = Intel::decode_exit_reason(
        0xFFFF_DEAD_BEEF_0000 | VMX_EXIT_REASON_EXCEPTION_OR_NMI,
        CONST_EXT_INFO,
    );
    const CONST_CPUID_PLAIN: ExitReason = Intel::decode_exit_reason(
        VMX_EXIT_REASON_EXECUTE_CPUID,
        VmexitInterruptInformation::new(),
    );
    const CONST_CPUID_UPPER: ExitReason = Intel::decode_exit_reason(
        0xFFFF_DEAD_BEEF_0000 | VMX_EXIT_REASON_EXECUTE_CPUID,
        CONST_NMI_INFO,
    );
    const CONST_EPT_PLAIN: ExitReason = Intel::decode_exit_reason(
        VMX_EXIT_REASON_EPT_VIOLATION,
        VmexitInterruptInformation::new(),
    );
    const CONST_EPT_UPPER: ExitReason =
        Intel::decode_exit_reason(0x8000_0000 | VMX_EXIT_REASON_EPT_VIOLATION, CONST_NMI_INFO);
    const CONST_UNK_PLAIN: ExitReason = Intel::decode_exit_reason(0x0012, CONST_NMI_INFO);
    const CONST_UNK_UPPER: ExitReason =
        Intel::decode_exit_reason(0xFFFF_DEAD_BEEF_0012, CONST_NMI_INFO);
    const CONST_VIOL: SlatViolation =
        Intel::decode_slat_violation(0x2000, VmxExitQualificationEptViolation::from_raw(0x105));
    const _: () = {
        assert!(matches!(CONST_NMI, ExitReason::Nmi));
        assert!(matches!(CONST_EXC_NON_NMI, ExitReason::Unknown));
        assert!(matches!(CONST_CPUID_PLAIN, ExitReason::Cpuid));
        assert!(matches!(CONST_CPUID_UPPER, ExitReason::Cpuid));
        assert!(matches!(CONST_EPT_PLAIN, ExitReason::SlatViolation));
        assert!(matches!(CONST_EPT_UPPER, ExitReason::SlatViolation));
        assert!(matches!(CONST_UNK_PLAIN, ExitReason::Unknown));
        assert!(matches!(CONST_UNK_UPPER, ExitReason::Unknown));
        assert!(CONST_VIOL.gpa == 0x2000);
        assert!(CONST_VIOL.access.0 == PagePerm::RX.0);
        assert!(CONST_VIOL.caused_by_translation);
    };
    assert_eq!(CONST_NMI, ExitReason::Nmi);
    assert_eq!(CONST_EXC_NON_NMI, ExitReason::Unknown);
    assert_eq!(CONST_CPUID_PLAIN, ExitReason::Cpuid);
    assert_eq!(CONST_CPUID_UPPER, ExitReason::Cpuid);
    assert_eq!(CONST_EPT_PLAIN, ExitReason::SlatViolation);
    assert_eq!(CONST_EPT_UPPER, ExitReason::SlatViolation);
    assert_eq!(CONST_UNK_PLAIN, ExitReason::Unknown);
    assert_eq!(CONST_UNK_UPPER, ExitReason::Unknown);
    assert_eq!(
        CONST_VIOL,
        SlatViolation {
            gpa: 0x2000,
            access: PagePerm::RX,
            caused_by_translation: true,
        }
    );

    // VmcsFieldValue round-trip & u32 truncation across all five implementations.
    assert_eq!(
        u64::from_vmcs_raw(0x1234_5678_9ABC_DEF0),
        0x1234_5678_9ABC_DEF0
    );
    assert_eq!(
        u64::to_vmcs_raw(0x1234_5678_9ABC_DEF0),
        0x1234_5678_9ABC_DEF0
    );
    assert_eq!(u32::from_vmcs_raw(0xDEAD_BEEF_8000_0202), 0x8000_0202);
    assert_eq!(u32::to_vmcs_raw(0x8000_0202), 0x0000_0000_8000_0202);
    assert_eq!(
        VmexitInterruptInformation::from_vmcs_raw(0xFFFF_FFFF_8000_0202).raw(),
        0x8000_0202
    );
    assert_eq!(
        VmexitInterruptInformation::from_raw(0x8000_0202).to_vmcs_raw(),
        0x8000_0202
    );
    assert_eq!(
        Cr3::from_vmcs_raw(0x0000_1234_5678_9000).to_vmcs_raw(),
        0x0000_1234_5678_9000
    );
    for raw_qual in [0u64, u64::MAX, 0xA55A_5A5A_1234_5785] {
        let qual = VmxExitQualificationEptViolation::from_vmcs_raw(raw_qual);
        assert_eq!(qual.raw(), raw_qual);
        assert_eq!(qual.to_vmcs_raw(), raw_qual);
    }
    let mixed_qual = VmxExitQualificationEptViolation::from_vmcs_raw(0xA55A_5A5A_1234_5785);
    assert!(mixed_qual.read_access());
    assert!(!mixed_qual.write_access());
    assert!(mixed_qual.execute_access());
    assert!(mixed_qual.caused_by_translation());

    // Double-indirected GuestRegs read/write under Miri (UnsafeCell preserves provenance).
    let slot = UnsafeCell::new(sample_regs(0x100));
    let outer_const: *const GuestRegs = slot.get().cast_const();
    let guest_rsp = 0xFFFF_F800_DEAD_BEE0u64;
    // SAFETY: `outer_const` and `slot` are live, aligned, initialized, race-free, stable local
    // allocations with no conflicting `&mut` references.
    let read_back = unsafe { Intel::read_guest_regs_with(&outer_const, guest_rsp) };
    let mut expected_read = sample_regs(0x100);
    expected_read.rsp = guest_rsp;
    assert_eq!(read_back, expected_read);

    let outer_mut: *mut GuestRegs = slot.get();
    let updated = sample_regs(0x900);
    // SAFETY: `outer_mut` is a live, aligned, initialized, race-free, stable local pointer slot;
    // `slot` is exclusively accessible with no live `&`/`&mut` references; `updated` is a
    // disjoint local allocation that does not alias `slot`.
    unsafe { Intel::write_guest_regs_to(&outer_mut, &updated) };
    // SAFETY: No other references to `slot` exist.
    assert_eq!(unsafe { slot.get().read() }, updated);
}

#[test]
fn amd_vmcb_gadget_builder_and_write_semantics() {
    // Const-eval check of both branches.
    const SRC_DEREF: [u8; VMCB_GADGET_SRC_LEN] = {
        let mut s = [0u8; VMCB_GADGET_SRC_LEN];
        let mut i = 0;
        while i < VMCB_GADGET_PREFIX_LEN {
            s[i] = (0x10 + i) as u8;
            i += 1;
        }
        s[23] = 0xEE;
        s[24] = 0xDD;
        s[VMCB_GADGET_DEREF_CHECK_OFFSET] = VMCB_GADGET_DEREF_MARKER;
        s
    };
    const BUILT_DEREF: [u8; VMCB_GADGET_SIZE] = Amd::build_vmcb_gadget(&SRC_DEREF);

    const SRC_PLAIN: [u8; VMCB_GADGET_SRC_LEN] = {
        let mut s = SRC_DEREF;
        s[VMCB_GADGET_DEREF_CHECK_OFFSET] = 0x07;
        s
    };
    const BUILT_PLAIN: [u8; VMCB_GADGET_SIZE] = Amd::build_vmcb_gadget(&SRC_PLAIN);

    const _: () = {
        assert!(BUILT_DEREF[0] == 0x10);
        assert!(BUILT_DEREF[22] == 0x26);
        assert!(BUILT_DEREF[23] == 0x48);
        assert!(BUILT_DEREF[24] == 0x8B);
        assert!(BUILT_DEREF[25] == 0x00);
        assert!(BUILT_DEREF[26] == 0xC3);

        assert!(BUILT_PLAIN[0] == 0x10);
        assert!(BUILT_PLAIN[22] == 0x26);
        assert!(BUILT_PLAIN[23] == 0xC3);
        assert!(BUILT_PLAIN[24] == 0x00);
        assert!(BUILT_PLAIN[25] == 0x00);
        assert!(BUILT_PLAIN[26] == 0x00);
    };

    assert_eq!(&BUILT_DEREF[..23], &SRC_DEREF[..23]);
    assert_eq!(&BUILT_DEREF[23..], &VMCB_GADGET_DEREF_RET);
    assert_eq!(&BUILT_PLAIN[..23], &SRC_PLAIN[..23]);
    assert_eq!(&BUILT_PLAIN[23..], &[VMCB_GADGET_PLAIN_RET, 0, 0, 0]);

    // Verify `write_vmcb_gadget` reads ONLY bytes 0..23 and byte [25] (bytes 23..25 stay
    // uninitialized under Miri) and overwrites stale tail bytes cleanly on re-write.
    let dst = UnsafeCell::new([0xAAu8; VMCB_GADGET_SIZE]);
    for marker in [0x08u8, 0x00, 0x07, 0x09, 0xFF] {
        let mut partial_src = [MaybeUninit::<u8>::uninit(); VMCB_GADGET_SRC_LEN];
        for (i, slot) in partial_src
            .iter_mut()
            .enumerate()
            .take(VMCB_GADGET_PREFIX_LEN)
        {
            slot.write((0x40 + i) as u8);
        }
        partial_src[VMCB_GADGET_DEREF_CHECK_OFFSET].write(marker);

        // SAFETY: `partial_src` has bytes `0..23` and `[25]` initialized; `dst` is exclusive.
        unsafe {
            Amd::write_vmcb_gadget(dst.get(), partial_src.as_ptr().cast::<u8>());
        }
        // SAFETY: No references to `dst` exist.
        let got = unsafe { dst.get().read() };
        for (i, &byte) in got[..23].iter().enumerate() {
            assert_eq!(byte, (0x40 + i) as u8);
        }
        if marker == VMCB_GADGET_DEREF_MARKER {
            assert_eq!(&got[23..], &VMCB_GADGET_DEREF_RET);
        } else {
            assert_eq!(&got[23..], &[VMCB_GADGET_PLAIN_RET, 0, 0, 0]);
        }
    }
}

#[test]
fn amd_decoders_and_raw_volatile_vmcb_operations() {
    let _amd_guard = AmdGlobalsGuard::acquire();

    // NPF exit-info decoder: exhaustive 64-state matrix over all 6 inspected bits
    // (present[0], write[1], npte_reserved_set[3], execute[4], final_gpa[32], gpt[33])
    // plus unrelated noise bits ignored.
    const UNRELATED_NPF_NOISE: u64 =
        !((1u64 << 0) | (1u64 << 1) | (1u64 << 3) | (1u64 << 4) | (1u64 << 32) | (1u64 << 33));
    for present in [false, true] {
        for write in [false, true] {
            for exec in [false, true] {
                for npte_reserved in [false, true] {
                    for final_gpa in [false, true] {
                        for gpt in [false, true] {
                            let mut info = NpfExitInfo(0);
                            info.set_present(present);
                            info.set_write_access(write);
                            info.set_npte_reserved_set(npte_reserved);
                            info.set_execute_access(exec);
                            info.set_final_gpa_translation(final_gpa);
                            info.set_gpt_translation(gpt);

                            let mut expected_perm = PagePerm::NONE;
                            if present {
                                expected_perm |= PagePerm::READ;
                            }
                            if write {
                                expected_perm |= PagePerm::WRITE;
                            }
                            if exec {
                                expected_perm |= PagePerm::EXECUTE;
                            }
                            let expected_caused = present && final_gpa && !gpt && !npte_reserved;

                            let gpa = 0x0000_0007_6543_2000u64;
                            let clean = Amd::decode_slat_violation(gpa, info);
                            assert_eq!(
                                clean,
                                SlatViolation {
                                    gpa,
                                    access: expected_perm,
                                    caused_by_translation: expected_caused,
                                }
                            );
                            let noisy = Amd::decode_slat_violation(
                                gpa,
                                NpfExitInfo(info.0 | UNRELATED_NPF_NOISE),
                            );
                            assert_eq!(noisy, clean);
                        }
                    }
                }
            }
        }
    }

    // SVM exit-reason decoder: exact u64 match (upper bits are NOT masked).
    assert_eq!(
        Amd::decode_exit_reason(SVM_EXIT_REASON_CPUID),
        ExitReason::Cpuid
    );
    assert_eq!(
        Amd::decode_exit_reason(SVM_EXIT_REASON_NPF),
        ExitReason::SlatViolation
    );
    assert_eq!(
        Amd::decode_exit_reason(SVM_EXIT_REASON_PHYSICAL_NMI),
        ExitReason::Nmi
    );
    for unknown in [
        0u64,
        0x60,
        0x62,
        0x71,
        0x73,
        0x3FF,
        0x401,
        0x1_0000 | SVM_EXIT_REASON_CPUID,
        0x1_0000 | SVM_EXIT_REASON_NPF,
        0x1_0000 | SVM_EXIT_REASON_PHYSICAL_NMI,
        u64::MAX,
    ] {
        assert_eq!(Amd::decode_exit_reason(unknown), ExitReason::Unknown);
    }

    // Full raw-volatile VMCB round-trip using UnsafeCell (zero &mut Vmcb references under Miri).
    let mut init_vmcb = zeroed_vmcb();
    init_vmcb.control.pad_two.fill(0xAA);
    init_vmcb.control.pad_three.fill(0x55);
    init_vmcb.control.tlb_control = TlbControl::DO_NOT_FLUSH;
    init_vmcb.control.vmexit_reason = SVM_EXIT_REASON_NPF;
    init_vmcb.control.first_exit_info = (1u64 << 0) | (1u64 << 4) | (1u64 << 32);
    init_vmcb.control.second_exit_info = 0x0000_0000_CAFE_B000;
    init_vmcb.control.nested_cr3 = Cr3::from_raw(0x0000_0001_0000_0000);
    init_vmcb.control.clean = VmcbClean(u32::MAX);
    init_vmcb.control.next_rip = 0xFFFF_F800_0000_1237;
    init_vmcb.save_state.cr3 = 0x0000_0002_3456_7000;
    init_vmcb.save_state.rip = 0xFFFF_F800_0000_1234;
    init_vmcb.save_state.rsp = 0xFFFF_F800_1111_2220;
    init_vmcb.save_state.rax = 0xDEAD_BEEF_CAFE_BABE;

    let vmcb_cell = UnsafeCell::new(init_vmcb);
    let vmcb_ptr: *mut Vmcb = vmcb_cell.get();

    // SAFETY: `vmcb_ptr` points to our exclusive, 8-byte-aligned, live, fully initialized local
    // `UnsafeCell<Vmcb>` (including `control.next_rip` and `control.clean`) with no live `&`/`&mut`
    // references; `reg_slot`, `outer_const`/`outer_mut`, and `new_regs` below are mutually
    // disjoint, aligned, initialized local allocations (so `&new_regs` never aliases `reg_slot`
    // or `vmcb_cell`).
    unsafe {
        assert_eq!(
            Amd::rip_from_vmcb(vmcb_ptr.cast_const()),
            0xFFFF_F800_0000_1234
        );
        assert_eq!(
            Amd::guest_cr3_from_vmcb(vmcb_ptr.cast_const()),
            Cr3::from_raw(0x0000_0002_3456_7000)
        );
        assert_eq!(
            Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()),
            Cr3::from_raw(0x0000_0001_0000_0000)
        );
        assert_eq!(
            Amd::exit_reason_from_vmcb(vmcb_ptr.cast_const()),
            ExitReason::SlatViolation
        );
        assert_eq!(
            Amd::slat_violation_from_vmcb(vmcb_ptr.cast_const()),
            SlatViolation {
                gpa: 0x0000_0000_CAFE_B000,
                access: PagePerm::RX,
                caused_by_translation: true,
            }
        );

        // Verify VMCB NPF rejection cases (missing bit 32, bit 33 gpt_translation,
        // bit 3 npte_reserved_set, bit 0 present clear), then restore valid EXITINFO1.
        for (raw_info, expected_access) in [
            (0x0000_0000_0000_0011u64, PagePerm::RX), // missing final_gpa_translation (bit 32)
            (0x0000_0002_0000_0011u64, PagePerm::RX), // gpt_translation (bit 33) only
            (0x0000_0003_0000_0011u64, PagePerm::RX), // bit 32 + bit 33 both set
            (0x0000_0001_0000_0019u64, PagePerm::RX), // npte_reserved_set (bit 3) set
            (0x0000_0001_0000_0010u64, PagePerm::EXECUTE), // present (bit 0) clear
        ] {
            addr_of_mut!((*vmcb_ptr).control.first_exit_info).write_volatile(raw_info);
            assert_eq!(
                Amd::slat_violation_from_vmcb(vmcb_ptr.cast_const()),
                SlatViolation {
                    gpa: 0x0000_0000_CAFE_B000,
                    access: expected_access,
                    caused_by_translation: false,
                }
            );
        }
        addr_of_mut!((*vmcb_ptr).control.first_exit_info)
            .write_volatile((1u64 << 0) | (1u64 << 4) | (1u64 << 32));

        // `advance_rip_in_vmcb` copies `control.next_rip` -> `save_state.rip`.
        Amd::advance_rip_in_vmcb(vmcb_ptr);
        assert_eq!(
            Amd::rip_from_vmcb(vmcb_ptr.cast_const()),
            0xFFFF_F800_0000_1237
        );
        assert_eq!(
            addr_of!((*vmcb_ptr).control.next_rip).read_volatile(),
            0xFFFF_F800_0000_1237
        );

        // `set_rip_in_vmcb` overwrites `save_state.rip`.
        Amd::set_rip_in_vmcb(vmcb_ptr, 0xFFFF_F800_0000_9999);
        assert_eq!(
            Amd::rip_from_vmcb(vmcb_ptr.cast_const()),
            0xFFFF_F800_0000_9999
        );

        // `set_slat_cr3_in_vmcb` updates `nested_cr3` and clears ONLY `clean.nested_paging` (bit 4).
        let new_ncr3 = Cr3::from_raw(0x0000_0009_8765_4000);
        Amd::set_slat_cr3_in_vmcb(vmcb_ptr, new_ncr3);
        assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), new_ncr3);
        assert_eq!(
            addr_of!((*vmcb_ptr).control.clean).read_volatile(),
            VmcbClean(0xFFFF_FFEF)
        );

        // Test mixed clean pattern preservation (`0xA55A_5A5A` -> `0xA55A_5A4A`) and clear idempotence.
        addr_of_mut!((*vmcb_ptr).control.clean).write_volatile(VmcbClean(0xA55A_5A5A));
        Amd::set_slat_cr3_in_vmcb(vmcb_ptr, Cr3::from_raw(0x0000_0005_0000_0000));
        assert_eq!(
            addr_of!((*vmcb_ptr).control.clean).read_volatile(),
            VmcbClean(0xA55A_5A4A)
        );
        // Repeat call on already-clear mixed value keeps bit 4 cleared (catches XOR/toggle bugs).
        let repeat_ncr3 = Cr3::from_raw(0x0000_0006_0000_0000);
        Amd::set_slat_cr3_in_vmcb(vmcb_ptr, repeat_ncr3);
        assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), repeat_ncr3);
        assert_eq!(
            addr_of!((*vmcb_ptr).control.clean).read_volatile(),
            VmcbClean(0xA55A_5A4A)
        );

        // Clear-idempotence from zero, already-clear complement (`0x5AA5_A5A5`), `0xFFFF_FFEF`,
        // and isolated nested_paging bit (`0x10` -> `0` -> repeat `0`).
        for (initial, expected_clean) in [
            (0x0000_0000u32, 0x0000_0000u32),
            (0x5AA5_A5A5u32, 0x5AA5_A5A5u32),
            (0xFFFF_FFEFu32, 0xFFFF_FFEFu32),
            (0x0000_0010u32, 0x0000_0000u32),
        ] {
            addr_of_mut!((*vmcb_ptr).control.clean).write_volatile(VmcbClean(initial));
            let cr3_first = Cr3::from_raw(0x0000_0007_0000_0000 | u64::from(initial & 0xF000));
            Amd::set_slat_cr3_in_vmcb(vmcb_ptr, cr3_first);
            assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), cr3_first);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.clean).read_volatile(),
                VmcbClean(expected_clean)
            );
            let cr3_second = Cr3::from_raw(0x0000_0008_0000_0000 | u64::from(initial & 0xF000));
            Amd::set_slat_cr3_in_vmcb(vmcb_ptr, cr3_second);
            assert_eq!(Amd::slat_cr3_from_vmcb(vmcb_ptr.cast_const()), cr3_second);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.clean).read_volatile(),
                VmcbClean(expected_clean)
            );
        }

        // `flush_slat_cache_in_vmcb` defaults to `FLUSH_ENTIRE_TLB` (0x01) before init without
        // disturbing adjacent pads, and `flush_slat_cache_in_vmcb_with` selects 0x03 or 0x01
        // without downgrading an already-pending `FLUSH_ENTIRE_TLB`.
        Amd::flush_slat_cache_in_vmcb(vmcb_ptr);
        assert_eq!(
            addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
            TlbControl::FLUSH_ENTIRE_TLB
        );
        // Existing FLUSH_ENTIRE_TLB (0x01) must NOT be downgraded to FLUSH_GUEST_TLB_ENTRIES (0x03).
        Amd::flush_slat_cache_in_vmcb_with(vmcb_ptr, TlbControl::FLUSH_GUEST_TLB_ENTRIES);
        assert_eq!(
            addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
            TlbControl::FLUSH_ENTIRE_TLB
        );
        // From DO_NOT_FLUSH (0x00) or non-global (0x07), writes FLUSH_GUEST_TLB_ENTRIES (0x03).
        for start in [
            TlbControl::DO_NOT_FLUSH,
            TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES,
        ] {
            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(start);
            Amd::flush_slat_cache_in_vmcb_with(vmcb_ptr, TlbControl::FLUSH_GUEST_TLB_ENTRIES);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_GUEST_TLB_ENTRIES
            );
        }
        assert_eq!(
            addr_of!((*vmcb_ptr).control.pad_two).read_volatile(),
            [0xAA; 0x4C]
        );
        assert_eq!(
            addr_of!((*vmcb_ptr).control.pad_three).read_volatile(),
            [0x55; 0x13]
        );

        // Guest register snapshot pulls `rax` & `rsp` from VMCB and pushes both back on write.
        let reg_slot = UnsafeCell::new(sample_regs(0x200));
        let outer_const: *const GuestRegs = reg_slot.get().cast_const();
        let got_regs = Amd::guest_regs_from_vmcb(vmcb_ptr.cast_const(), &outer_const);
        let mut expected_regs = sample_regs(0x200);
        expected_regs.rax = 0xDEAD_BEEF_CAFE_BABE;
        expected_regs.rsp = 0xFFFF_F800_1111_2220;
        assert_eq!(got_regs, expected_regs);

        let outer_mut: *mut GuestRegs = reg_slot.get();
        let new_regs = sample_regs(0x700);
        Amd::set_guest_regs_in_vmcb(vmcb_ptr, &outer_mut, &new_regs);
        assert_eq!(reg_slot.get().read(), new_regs);
        assert_eq!(
            addr_of!((*vmcb_ptr).save_state.rax).read_volatile(),
            new_regs.rax
        );
        assert_eq!(
            addr_of!((*vmcb_ptr).save_state.rsp).read_volatile(),
            new_regs.rsp
        );

        // Re-check all SVM exit-reason classifications through VMCB volatile reads.
        addr_of_mut!((*vmcb_ptr).control.vmexit_reason).write_volatile(SVM_EXIT_REASON_CPUID);
        assert_eq!(
            Amd::exit_reason_from_vmcb(vmcb_ptr.cast_const()),
            ExitReason::Cpuid
        );
        addr_of_mut!((*vmcb_ptr).control.vmexit_reason)
            .write_volatile(SVM_EXIT_REASON_PHYSICAL_NMI);
        assert_eq!(
            Amd::exit_reason_from_vmcb(vmcb_ptr.cast_const()),
            ExitReason::Nmi
        );
        addr_of_mut!((*vmcb_ptr).control.vmexit_reason).write_volatile(0x1_0072);
        assert_eq!(
            Amd::exit_reason_from_vmcb(vmcb_ptr.cast_const()),
            ExitReason::Unknown
        );
    }
}

fn verify_generic_backend_slat_lifecycle<B: ArchBackend>(
    rwx_flags: u64,
    rx_flags: u64,
    table_flags: u64,
) {
    // 1 GiB -> 2 MiB -> 4 KiB -> merge back to 2 MiB via generic `ArchBackend` trait methods.
    let mut pdpte_1gb = B::SlatPdpte1Gb::default();
    B::slat_set_perm(&mut pdpte_1gb, PagePerm::RWX);
    assert!(B::slat_is_present(pdpte_1gb));
    assert_eq!(B::slat_perm(pdpte_1gb), PagePerm::RWX);
    assert_eq!(Into::<u64>::into(pdpte_1gb), rwx_flags);

    let mut pde_2mb = B::SlatPde2Mb::default();
    B::slat_init_split_pde(&mut pde_2mb, pdpte_1gb, 5);
    assert!(B::slat_is_large(pde_2mb));
    assert!(B::slat_is_present(pde_2mb));
    assert_eq!(B::slat_perm(pde_2mb), PagePerm::RWX);
    assert_eq!(Into::<u64>::into(pde_2mb), (5u64 << 21) | 0x80 | rwx_flags);

    let mut pte = B::SlatPte::default();
    B::slat_init_split_pte(&mut pte, pde_2mb, 17);
    assert!(B::slat_is_present(pte));
    assert_eq!(B::slat_perm(pte), PagePerm::RWX);
    assert_eq!(
        Into::<u64>::into(pte),
        (((5u64 << 9) + 17) << 12) | rwx_flags
    );

    B::slat_set_perm(&mut pte, PagePerm::RX);
    assert_eq!(B::slat_perm(pte), PagePerm::RX);
    assert!(B::slat_is_present(pte));
    assert_eq!(
        Into::<u64>::into(pte),
        (((5u64 << 9) + 17) << 12) | rx_flags
    );

    let mut merged = B::SlatPde2Mb::default();
    B::slat_init_merge_pde(&mut merged, pte);
    assert!(B::slat_is_large(merged));
    assert_eq!(B::slat_perm(merged), PagePerm::RX);
    assert_eq!(Into::<u64>::into(merged), (5u64 << 21) | 0x80 | rx_flags);

    let mut pde_tbl = B::SlatPde::default();
    B::slat_set_table_pde(&mut pde_tbl, 0xABC);
    assert!(B::slat_is_present(pde_tbl));
    assert!(!B::slat_is_large(pde_tbl));
    assert_eq!(B::slat_perm(pde_tbl), PagePerm::RWX);
    assert_eq!(Into::<u64>::into(pde_tbl), (0xABCu64 << 12) | table_flags);

    let mut pdpte_tbl = B::SlatPdpte::default();
    B::slat_set_table_pdpte(&mut pdpte_tbl, 0xDEF);
    assert!(B::slat_is_present(pdpte_tbl));
    assert!(!B::slat_is_large(pdpte_tbl));
    assert_eq!(B::slat_perm(pdpte_tbl), PagePerm::RWX);
    assert_eq!(Into::<u64>::into(pdpte_tbl), (0xDEFu64 << 12) | table_flags);

    // Non-zero base 1 GiB PFN + distinct split indices + multi-byte & max child PFNs.
    const BASE_1GB_PFN: u64 = 0x1_2345;
    let mut nz_pdpte = B::SlatPdpte1Gb::from(BASE_1GB_PFN << 30);
    B::slat_set_perm(&mut nz_pdpte, PagePerm::RWX);
    assert_eq!(
        Into::<u64>::into(nz_pdpte),
        (BASE_1GB_PFN << 30) | rwx_flags
    );

    for pde_idx in [5u64, 511] {
        let mut nz_pde = B::SlatPde2Mb::from(u64::MAX);
        B::slat_init_split_pde(&mut nz_pde, nz_pdpte, pde_idx);
        let expected_2mb_pfn = (BASE_1GB_PFN << 9) + pde_idx;
        assert_eq!(
            Into::<u64>::into(nz_pde),
            (expected_2mb_pfn << 21) | 0x80 | rwx_flags
        );

        for pte_idx in [17u64, 511] {
            let mut nz_pte = B::SlatPte::from(u64::MAX);
            B::slat_init_split_pte(&mut nz_pte, nz_pde, pte_idx);
            let expected_4k_pfn = (expected_2mb_pfn << 9) + pte_idx;
            assert_eq!(
                Into::<u64>::into(nz_pte),
                (expected_4k_pfn << 12) | rwx_flags
            );

            let mut nz_merged = B::SlatPde2Mb::from(u64::MAX);
            B::slat_init_merge_pde(&mut nz_merged, nz_pte);
            assert_eq!(
                Into::<u64>::into(nz_merged),
                (expected_2mb_pfn << 21) | 0x80 | rwx_flags
            );
        }
    }

    let mut nz_pde_tbl = B::SlatPde::from(u64::MAX);
    B::slat_set_table_pde(&mut nz_pde_tbl, 0x1_2345_6ABC);
    assert_eq!(
        Into::<u64>::into(nz_pde_tbl),
        (0x1_2345_6ABCu64 << 12) | table_flags
    );
    B::slat_set_table_pde(&mut nz_pde_tbl, u64::MAX);
    assert_eq!(
        Into::<u64>::into(nz_pde_tbl),
        0x0000_FFFF_FFFF_F000 | table_flags
    );

    let mut nz_pdpte_tbl = B::SlatPdpte::from(u64::MAX);
    B::slat_set_table_pdpte(&mut nz_pdpte_tbl, 0x9_8765_4DEF);
    assert_eq!(
        Into::<u64>::into(nz_pdpte_tbl),
        (0x9_8765_4DEFu64 << 12) | table_flags
    );
    B::slat_set_table_pdpte(&mut nz_pdpte_tbl, u64::MAX);
    assert_eq!(
        Into::<u64>::into(nz_pdpte_tbl),
        0x0000_FFFF_FFFF_F000 | table_flags
    );
}

#[test]
fn generic_arch_backend_trait_and_module_forwarders() {
    const INTEL_RWX: u64 = 0x407;
    const INTEL_RX: u64 = 0x405;
    const INTEL_TABLE: u64 = 0x407;

    const AMD_RWX: u64 = 0x3;
    const AMD_RX: u64 = 0x1;
    const AMD_TABLE: u64 = 0x7;

    verify_generic_backend_slat_lifecycle::<Intel>(INTEL_RWX, INTEL_RX, INTEL_TABLE);
    verify_generic_backend_slat_lifecycle::<Amd>(AMD_RWX, AMD_RX, AMD_TABLE);

    #[cfg(feature = "intel")]
    let (active_rwx, active_rx, active_rw, active_table) =
        (INTEL_RWX, INTEL_RX, 0x3u64, INTEL_TABLE);
    #[cfg(feature = "amd")]
    let (active_rwx, active_rx, active_rw, active_table) =
        (AMD_RWX, AMD_RX, (1u64 << 63) | 0x3u64, AMD_TABLE);

    verify_generic_backend_slat_lifecycle::<Arch>(active_rwx, active_rx, active_table);

    // Verify module-level forwarding functions in `crate::arch` produce exact raw PFN & flag
    // outputs matching both independent literals and `<Arch as ArchBackend>::*`.
    let mut pdpte_1gb = SlatPdpte1Gb::default();
    slat_set_perm(&mut pdpte_1gb, PagePerm::RW);
    assert!(slat_is_present(pdpte_1gb));
    assert_eq!(slat_perm(pdpte_1gb), PagePerm::RW);
    assert_eq!(Into::<u64>::into(pdpte_1gb), active_rw);

    let mut pde_2mb = SlatPde2Mb::default();
    slat_init_split_pde(&mut pde_2mb, pdpte_1gb, 3);
    assert!(slat_is_large(pde_2mb));
    assert_eq!(slat_perm(pde_2mb), PagePerm::RW);
    assert_eq!(Into::<u64>::into(pde_2mb), (3u64 << 21) | 0x80 | active_rw);

    let mut pte = SlatPte::default();
    slat_init_split_pte(&mut pte, pde_2mb, 9);
    assert_eq!(slat_perm(pte), PagePerm::RW);
    assert_eq!(
        Into::<u64>::into(pte),
        (((3u64 << 9) + 9) << 12) | active_rw
    );

    let mut merged = SlatPde2Mb::default();
    slat_init_merge_pde(&mut merged, pte);
    assert!(slat_is_large(merged));
    assert_eq!(slat_perm(merged), PagePerm::RW);
    assert_eq!(Into::<u64>::into(merged), (3u64 << 21) | 0x80 | active_rw);

    let mut pde_tbl = SlatPde::default();
    slat_set_table_pde(&mut pde_tbl, 0x123);
    assert!(slat_is_present(pde_tbl));
    assert!(!slat_is_large(pde_tbl));
    assert_eq!(Into::<u64>::into(pde_tbl), (0x123u64 << 12) | active_table);

    let mut pdpte_tbl = SlatPdpte::default();
    slat_set_table_pdpte(&mut pdpte_tbl, 0x456);
    assert!(slat_is_present(pdpte_tbl));
    assert!(!slat_is_large(pdpte_tbl));
    assert_eq!(
        Into::<u64>::into(pdpte_tbl),
        (0x456u64 << 12) | active_table
    );

    // Non-zero base PFN + multi-byte child PFN verification through module forwarders.
    const FWD_BASE_1GB_PFN: u64 = 0x2_ABCD;
    const FWD_PDE_IDX: u64 = 259;
    const FWD_PTE_IDX: u64 = 413;
    const FWD_CHILD_PDE_PFN: u64 = 0x1_2345_0123;
    const FWD_CHILD_PDPTE_PFN: u64 = 0x4_5678_0456;

    let expected_2mb_pfn = (FWD_BASE_1GB_PFN << 9) + FWD_PDE_IDX;
    let expected_4k_pfn = (expected_2mb_pfn << 9) + FWD_PTE_IDX;

    let mut fwd_pdpte = SlatPdpte1Gb::from(FWD_BASE_1GB_PFN << 30);
    slat_set_perm(&mut fwd_pdpte, PagePerm::RW);
    assert_eq!(
        Into::<u64>::into(fwd_pdpte),
        (FWD_BASE_1GB_PFN << 30) | active_rw
    );

    let mut fwd_pde = SlatPde2Mb::from(u64::MAX);
    slat_init_split_pde(&mut fwd_pde, fwd_pdpte, FWD_PDE_IDX);
    let mut ref_pde = SlatPde2Mb::from(u64::MAX);
    <Arch as ArchBackend>::slat_init_split_pde(&mut ref_pde, fwd_pdpte, FWD_PDE_IDX);
    assert_eq!(fwd_pde, ref_pde);
    assert_eq!(
        Into::<u64>::into(fwd_pde),
        (expected_2mb_pfn << 21) | 0x80 | active_rw
    );

    let mut fwd_pte = SlatPte::from(u64::MAX);
    slat_init_split_pte(&mut fwd_pte, fwd_pde, FWD_PTE_IDX);
    let mut ref_pte = SlatPte::from(u64::MAX);
    <Arch as ArchBackend>::slat_init_split_pte(&mut ref_pte, fwd_pde, FWD_PTE_IDX);
    assert_eq!(fwd_pte, ref_pte);
    assert_eq!(
        Into::<u64>::into(fwd_pte),
        (expected_4k_pfn << 12) | active_rw
    );

    let mut fwd_merged = SlatPde2Mb::from(u64::MAX);
    slat_init_merge_pde(&mut fwd_merged, fwd_pte);
    let mut ref_merged = SlatPde2Mb::from(u64::MAX);
    <Arch as ArchBackend>::slat_init_merge_pde(&mut ref_merged, fwd_pte);
    assert_eq!(fwd_merged, ref_merged);
    assert_eq!(
        Into::<u64>::into(fwd_merged),
        (expected_2mb_pfn << 21) | 0x80 | active_rw
    );

    let mut fwd_pde_tbl = SlatPde::from(u64::MAX);
    slat_set_table_pde(&mut fwd_pde_tbl, FWD_CHILD_PDE_PFN);
    let mut ref_pde_tbl = SlatPde::from(u64::MAX);
    <Arch as ArchBackend>::slat_set_table_pde(&mut ref_pde_tbl, FWD_CHILD_PDE_PFN);
    assert_eq!(fwd_pde_tbl, ref_pde_tbl);
    assert_eq!(
        Into::<u64>::into(fwd_pde_tbl),
        (FWD_CHILD_PDE_PFN << 12) | active_table
    );

    let mut fwd_pdpte_tbl = SlatPdpte::from(u64::MAX);
    slat_set_table_pdpte(&mut fwd_pdpte_tbl, FWD_CHILD_PDPTE_PFN);
    let mut ref_pdpte_tbl = SlatPdpte::from(u64::MAX);
    <Arch as ArchBackend>::slat_set_table_pdpte(&mut ref_pdpte_tbl, FWD_CHILD_PDPTE_PFN);
    assert_eq!(fwd_pdpte_tbl, ref_pdpte_tbl);
    assert_eq!(
        Into::<u64>::into(fwd_pdpte_tbl),
        (FWD_CHILD_PDPTE_PFN << 12) | active_table
    );
}

#[test]
fn amd_npf_decode_golden_bitfields() {
    const GPA: u64 = 0x0000_0004_1234_5000;

    // Golden compile-time & runtime witnesses for exact EXITINFO1 bitmasks:
    // bit 0 = present, bit 1 = write_access, bit 2 = user_access, bit 3 = npte_reserved_set,
    // bit 4 = execute_access, bit 32 = final_gpa_translation, bit 33 = gpt_translation.
    const VALID_EXEC_FINAL: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0001_0000_0011));
    const VALID_USER_EXEC_FINAL: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0001_0000_0015));
    const VALID_RWX_FINAL: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0001_0000_0013));
    const REJECT_MISSING_FINAL_GPA: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0000_0000_0011));
    const REJECT_PRESENT_ONLY: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0000_0000_0001));
    const REJECT_GPT_ONLY: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0002_0000_0011));
    const REJECT_FINAL_AND_GPT: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0003_0000_0011));
    const REJECT_NPTE_RESERVED: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0001_0000_0019));
    const REJECT_GPT_AND_RESERVED: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0003_0000_0019));
    const REJECT_NOT_PRESENT_FINAL: SlatViolation =
        Amd::decode_slat_violation(GPA, NpfExitInfo(0x0000_0001_0000_0010));

    const _: () = {
        assert!(VALID_EXEC_FINAL.gpa == GPA);
        assert!(VALID_EXEC_FINAL.access.0 == PagePerm::RX.0);
        assert!(VALID_EXEC_FINAL.caused_by_translation);

        assert!(VALID_USER_EXEC_FINAL.access.0 == PagePerm::RX.0);
        assert!(VALID_USER_EXEC_FINAL.caused_by_translation);

        assert!(VALID_RWX_FINAL.access.0 == PagePerm::RWX.0);
        assert!(VALID_RWX_FINAL.caused_by_translation);

        assert!(REJECT_MISSING_FINAL_GPA.access.0 == PagePerm::RX.0);
        assert!(!REJECT_MISSING_FINAL_GPA.caused_by_translation);

        assert!(REJECT_PRESENT_ONLY.access.0 == PagePerm::READ.0);
        assert!(!REJECT_PRESENT_ONLY.caused_by_translation);

        assert!(REJECT_GPT_ONLY.access.0 == PagePerm::RX.0);
        assert!(!REJECT_GPT_ONLY.caused_by_translation);

        assert!(REJECT_FINAL_AND_GPT.access.0 == PagePerm::RX.0);
        assert!(!REJECT_FINAL_AND_GPT.caused_by_translation);

        assert!(REJECT_NPTE_RESERVED.access.0 == PagePerm::RX.0);
        assert!(!REJECT_NPTE_RESERVED.caused_by_translation);

        assert!(REJECT_GPT_AND_RESERVED.access.0 == PagePerm::RX.0);
        assert!(!REJECT_GPT_AND_RESERVED.caused_by_translation);

        assert!(REJECT_NOT_PRESENT_FINAL.access.0 == PagePerm::EXECUTE.0);
        assert!(!REJECT_NOT_PRESENT_FINAL.caused_by_translation);
    };

    assert_eq!(
        VALID_EXEC_FINAL,
        SlatViolation {
            gpa: GPA,
            access: PagePerm::RX,
            caused_by_translation: true,
        }
    );
    assert_eq!(VALID_USER_EXEC_FINAL, VALID_EXEC_FINAL);
    assert_eq!(
        VALID_RWX_FINAL,
        SlatViolation {
            gpa: GPA,
            access: PagePerm::RWX,
            caused_by_translation: true,
        }
    );
    assert!(!REJECT_MISSING_FINAL_GPA.caused_by_translation);
    assert!(!REJECT_PRESENT_ONLY.caused_by_translation);
    assert!(!REJECT_GPT_ONLY.caused_by_translation);
    assert!(!REJECT_FINAL_AND_GPT.caused_by_translation);
    assert!(!REJECT_NPTE_RESERVED.caused_by_translation);
    assert!(!REJECT_GPT_AND_RESERVED.caused_by_translation);
    assert!(!REJECT_NOT_PRESENT_FINAL.caused_by_translation);
    assert_eq!(REJECT_NOT_PRESENT_FINAL.access, PagePerm::EXECUTE);
}

#[test]
fn amd_tlb_flush_cpuid_probe_and_selection() {
    // 1. Const & runtime bit decoding and TlbControl selection (0x03 vs 0x01; never 0x07).
    const DECODE_ZERO: bool = Amd::decode_flush_by_asid(0);
    const DECODE_BIT6: bool = Amd::decode_flush_by_asid(1u32 << 6);
    const DECODE_ALL_EXCEPT_BIT6: bool = Amd::decode_flush_by_asid(!(1u32 << 6));
    const DECODE_ALL: bool = Amd::decode_flush_by_asid(u32::MAX);
    const CTRL_SUPPORTED: TlbControl = Amd::select_tlb_control(true);
    const CTRL_FALLBACK: TlbControl = Amd::select_tlb_control(false);
    const _: () = {
        assert!(!DECODE_ZERO);
        assert!(DECODE_BIT6);
        assert!(!DECODE_ALL_EXCEPT_BIT6);
        assert!(DECODE_ALL);
        assert!(CTRL_SUPPORTED.0 == TlbControl::FLUSH_GUEST_TLB_ENTRIES.0);
        assert!(CTRL_SUPPORTED.0 == 0x03);
        assert!(CTRL_FALLBACK.0 == TlbControl::FLUSH_ENTIRE_TLB.0);
        assert!(CTRL_FALLBACK.0 == 0x01);
        assert!(CTRL_SUPPORTED.0 != TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES.0);
        assert!(CTRL_FALLBACK.0 != TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES.0);
    };
    assert!(!DECODE_ZERO);
    assert!(DECODE_BIT6);
    assert!(!DECODE_ALL_EXCEPT_BIT6);
    assert!(DECODE_ALL);
    assert_eq!(CTRL_SUPPORTED, TlbControl::FLUSH_GUEST_TLB_ENTRIES);
    assert_eq!(CTRL_FALLBACK, TlbControl::FLUSH_ENTIRE_TLB);

    // 2. CPUID leaf-order & short-circuit probe checks.
    for max_ext in [0u32, 0x8000_0000, 0x8000_0008, 0x8000_0009] {
        let mut leaves = Vec::new();
        let supported = Amd::probe_flush_by_asid_with(|leaf| {
            leaves.push(leaf);
            match leaf {
                CPUID_EXT_MAX_LEAF => CpuidRegs {
                    eax: max_ext,
                    ..CpuidRegs::default()
                },
                _ => panic!("must not query leaf {leaf:#x} when max_ext={max_ext:#x}"),
            }
        });
        assert!(!supported);
        assert_eq!(leaves, [CPUID_EXT_MAX_LEAF]);
    }

    // Max extended leaf >= 0x8000_000A, but SVM bit (Fn8000_0001 ECX[2]) clear -> stop before 0x8000_000A.
    for max_ext in [CPUID_SVM_FEATURES_LEAF, 0x8000_0021] {
        let mut leaves = Vec::new();
        let supported = Amd::probe_flush_by_asid_with(|leaf| {
            leaves.push(leaf);
            match leaf {
                CPUID_EXT_MAX_LEAF => CpuidRegs {
                    eax: max_ext,
                    ..CpuidRegs::default()
                },
                CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                    ecx: !CPUID_EXT_FEATURES_ECX_SVM,
                    ..CpuidRegs::default()
                },
                _ => panic!("must not query Fn8000_000A when SVM ECX[2] is 0"),
            }
        });
        assert!(!supported);
        assert_eq!(leaves, [CPUID_EXT_MAX_LEAF, CPUID_EXT_FEATURES_LEAF]);
    }

    // SVM present, Fn8000_000A EDX[6] clear vs set.
    for (edx, expected) in [
        (0u32, false),
        (!CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID, false),
        (CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID, true),
        (0x000F_A47F, true), // typical AMD Zen SVM features EDX (NP | LbrVirt | FlushByAsid | ...)
        (u32::MAX, true),
    ] {
        let mut leaves = Vec::new();
        let supported = Amd::probe_flush_by_asid_with(|leaf| {
            leaves.push(leaf);
            match leaf {
                CPUID_EXT_MAX_LEAF => CpuidRegs {
                    eax: 0x8000_0021,
                    ..CpuidRegs::default()
                },
                CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                    ecx: CPUID_EXT_FEATURES_ECX_SVM,
                    ..CpuidRegs::default()
                },
                CPUID_SVM_FEATURES_LEAF => CpuidRegs {
                    edx,
                    ..CpuidRegs::default()
                },
                _ => panic!("unexpected CPUID leaf {leaf:#x}"),
            }
        });
        assert_eq!(supported, expected);
        assert_eq!(
            leaves,
            [
                CPUID_EXT_MAX_LEAF,
                CPUID_EXT_FEATURES_LEAF,
                CPUID_SVM_FEATURES_LEAF,
            ]
        );
    }

    // 3. Cached init_with -> flush_slat_cache_in_vmcb end-to-end VMCB selection.
    let _amd_guard = AmdGlobalsGuard::acquire();
    assert!(!Amd::flush_by_asid_supported());
    assert_eq!(Amd::tlb_flush_control(), TlbControl::FLUSH_ENTIRE_TLB);

    let mut gadget_src = [0x90u8; VMCB_GADGET_SRC_LEN];
    gadget_src[VMCB_GADGET_DEREF_CHECK_OFFSET] = VMCB_GADGET_DEREF_MARKER;
    let bi = BootInfo {
        vmcb_gadget: gadget_src.as_mut_ptr(),
        ..BootInfo::default()
    };

    let mut init_vmcb = zeroed_vmcb();
    init_vmcb.control.pad_two.fill(0xAA);
    init_vmcb.control.pad_three.fill(0x55);
    let vmcb_cell = UnsafeCell::new(init_vmcb);
    let vmcb_ptr: *mut Vmcb = vmcb_cell.get();

    // FlushByAsid supported -> selects FLUSH_GUEST_TLB_ENTRIES (0x03).
    // SAFETY: `gadget_src` is 26 initialized bytes; serialized under `AmdGlobalsGuard`.
    unsafe {
        Amd::init_with(&bi, |leaf| match leaf {
            CPUID_EXT_MAX_LEAF => CpuidRegs {
                eax: CPUID_SVM_FEATURES_LEAF,
                ..CpuidRegs::default()
            },
            CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                ecx: CPUID_EXT_FEATURES_ECX_SVM,
                ..CpuidRegs::default()
            },
            CPUID_SVM_FEATURES_LEAF => CpuidRegs {
                edx: CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID,
                ..CpuidRegs::default()
            },
            _ => CpuidRegs::default(),
        });
    }
    assert!(Amd::flush_by_asid_supported());
    assert_eq!(
        Amd::tlb_flush_control(),
        TlbControl::FLUSH_GUEST_TLB_ENTRIES
    );

    // SAFETY: `vmcb_ptr` points to our exclusive live local `UnsafeCell<Vmcb>`.
    unsafe {
        for initial in [
            TlbControl::DO_NOT_FLUSH,
            TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES,
            TlbControl::FLUSH_GUEST_TLB_ENTRIES,
        ] {
            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_cache_in_vmcb(vmcb_ptr);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_GUEST_TLB_ENTRIES
            );
        }

        // Already-pending FLUSH_ENTIRE_TLB (0x01) must be preserved, never downgraded to 0x03.
        addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(TlbControl::FLUSH_ENTIRE_TLB);
        Amd::flush_slat_cache_in_vmcb(vmcb_ptr);
        assert_eq!(
            addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
            TlbControl::FLUSH_ENTIRE_TLB
        );
    }

    // FlushByAsid unsupported -> falls back to FLUSH_ENTIRE_TLB (0x01).
    // SAFETY: `gadget_src` is 26 initialized bytes; serialized under `AmdGlobalsGuard`.
    unsafe {
        Amd::init_with(&bi, |leaf| match leaf {
            CPUID_EXT_MAX_LEAF => CpuidRegs {
                eax: CPUID_SVM_FEATURES_LEAF,
                ..CpuidRegs::default()
            },
            CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                ecx: CPUID_EXT_FEATURES_ECX_SVM,
                ..CpuidRegs::default()
            },
            CPUID_SVM_FEATURES_LEAF => CpuidRegs {
                edx: !CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID,
                ..CpuidRegs::default()
            },
            _ => CpuidRegs::default(),
        });
    }
    assert!(!Amd::flush_by_asid_supported());
    assert_eq!(Amd::tlb_flush_control(), TlbControl::FLUSH_ENTIRE_TLB);

    // SAFETY: `vmcb_ptr` points to our exclusive live local `UnsafeCell<Vmcb>`.
    unsafe {
        for initial in [
            TlbControl::DO_NOT_FLUSH,
            TlbControl::FLUSH_GUEST_TLB_ENTRIES,
            TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES,
        ] {
            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_cache_in_vmcb(vmcb_ptr);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_ENTIRE_TLB
            );
        }
        assert_eq!(
            addr_of!((*vmcb_ptr).control.pad_two).read_volatile(),
            [0xAA; 0x4C]
        );
        assert_eq!(
            addr_of!((*vmcb_ptr).control.pad_three).read_volatile(),
            [0x55; 0x13]
        );
    }
}

#[test]
fn intel_invept_cap_probe_descriptor_and_flush_plan() {
    const HV_EPTP: Cr3 = Cr3::from_raw(0x0000_0001_2345_601E); // WB (6) | 4-level walk (3 << 3)
    const SH_EPTP: Cr3 = Cr3::from_raw(0x0000_0009_8765_401E);
    const ZERO_CR3: Cr3 = Cr3::from_raw(0);

    // 1. Const & runtime bit-25 decode, InveptType selection, descriptor build, and flush plan.
    const CAP_ZERO: bool = Intel::decode_single_context_invept(0);
    const CAP_BIT25: bool =
        Intel::decode_single_context_invept(IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT);
    const CAP_ALL_EXCEPT_BIT25: bool =
        Intel::decode_single_context_invept(!IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT);
    const CAP_REALISTIC_INVEPT: bool =
        Intel::decode_single_context_invept((1u64 << 20) | (1u64 << 25) | (1u64 << 26));
    const CAP_ALL: bool = Intel::decode_single_context_invept(u64::MAX);

    const TYPE_SINGLE: InveptType = Intel::select_invept_type(true);
    const TYPE_ALL: InveptType = Intel::select_invept_type(false);
    const DESC_SINGLE: InveptDescriptor =
        Intel::build_invept_descriptor(InveptType::SingleContext, HV_EPTP);
    const DESC_ALL: InveptDescriptor =
        Intel::build_invept_descriptor(InveptType::AllContext, HV_EPTP);

    const PLAN_FALLBACK: InveptPlan = Intel::plan_slat_flush(false, HV_EPTP, SH_EPTP);
    const PLAN_UNINIT_HV: InveptPlan = Intel::plan_slat_flush(true, ZERO_CR3, ZERO_CR3);
    const PLAN_UNINIT_HV_WITH_SH: InveptPlan = Intel::plan_slat_flush(true, ZERO_CR3, SH_EPTP);
    const PLAN_HV_ONLY: InveptPlan = Intel::plan_slat_flush(true, HV_EPTP, ZERO_CR3);
    const PLAN_DEDUP: InveptPlan = Intel::plan_slat_flush(true, HV_EPTP, HV_EPTP);
    const PLAN_BOTH: InveptPlan = Intel::plan_slat_flush(true, HV_EPTP, SH_EPTP);

    const _: () = {
        assert!(!CAP_ZERO);
        assert!(CAP_BIT25);
        assert!(!CAP_ALL_EXCEPT_BIT25);
        assert!(CAP_REALISTIC_INVEPT);
        assert!(CAP_ALL);

        assert!(TYPE_SINGLE as u32 == 1);
        assert!(TYPE_ALL as u32 == 2);
        assert!(DESC_SINGLE.ept_pointer == 0x0000_0001_2345_601E);
        assert!(DESC_SINGLE.reserved == 0);
        assert!(DESC_ALL.ept_pointer == 0);
        assert!(DESC_ALL.reserved == 0);

        assert!(matches!(
            PLAN_FALLBACK,
            InveptPlan::AllContext(InveptDescriptor {
                ept_pointer: 0,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_UNINIT_HV,
            InveptPlan::AllContext(InveptDescriptor {
                ept_pointer: 0,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_UNINIT_HV_WITH_SH,
            InveptPlan::AllContext(InveptDescriptor {
                ept_pointer: 0,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_HV_ONLY,
            InveptPlan::Single(InveptDescriptor {
                ept_pointer: 0x0000_0001_2345_601E,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_DEDUP,
            InveptPlan::Single(InveptDescriptor {
                ept_pointer: 0x0000_0001_2345_601E,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_BOTH,
            InveptPlan::Both(
                InveptDescriptor {
                    ept_pointer: 0x0000_0001_2345_601E,
                    reserved: 0
                },
                InveptDescriptor {
                    ept_pointer: 0x0000_0009_8765_401E,
                    reserved: 0
                }
            )
        ));
    };

    assert!(!CAP_ZERO);
    assert!(CAP_BIT25);
    assert!(!CAP_ALL_EXCEPT_BIT25);
    assert!(CAP_REALISTIC_INVEPT);
    assert!(CAP_ALL);
    assert_eq!(TYPE_SINGLE, InveptType::SingleContext);
    assert_eq!(TYPE_ALL, InveptType::AllContext);
    assert_eq!(DESC_SINGLE, InveptDescriptor::new(HV_EPTP.raw()));
    assert_eq!(DESC_ALL, InveptDescriptor::default());

    // 2. MSR existence precondition checks in `probe_ept_vpid_cap_with`.
    // 2a. CPUID.01H:ECX[5] (VMX) clear -> zero MSR reads, returns 0.
    let mut msrs_read = Vec::new();
    let cap = Intel::probe_ept_vpid_cap_with(
        || !CPUID_01_ECX_VMX,
        |msr| {
            msrs_read.push(msr);
            u64::MAX
        },
    );
    assert_eq!(cap, 0);
    assert!(msrs_read.is_empty());

    // 2b. IA32_VMX_PROCBASED_CTLS[63] clear -> reads only 0x482, returns 0.
    msrs_read.clear();
    let cap = Intel::probe_ept_vpid_cap_with(
        || CPUID_01_ECX_VMX,
        |msr| {
            msrs_read.push(msr);
            match msr {
                IA32_VMX_PROCBASED_CTLS => !IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
                _ => panic!("must not read MSR {msr:#x} when secondary controls unsupported"),
            }
        },
    );
    assert_eq!(cap, 0);
    assert_eq!(msrs_read, [IA32_VMX_PROCBASED_CTLS]);

    // 2c. IA32_VMX_PROCBASED_CTLS2 EPT (bit 33) and VPID (bit 37) both clear -> stops at 0x48B.
    msrs_read.clear();
    let cap = Intel::probe_ept_vpid_cap_with(
        || CPUID_01_ECX_VMX,
        |msr| {
            msrs_read.push(msr);
            match msr {
                IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
                IA32_VMX_PROCBASED_CTLS2 => {
                    !(IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT | IA32_VMX_PROCBASED_CTLS2_ENABLE_VPID)
                }
                _ => panic!("must not read MSR 0x48C when neither EPT nor VPID is advertised"),
            }
        },
    );
    assert_eq!(cap, 0);
    assert_eq!(
        msrs_read,
        [IA32_VMX_PROCBASED_CTLS, IA32_VMX_PROCBASED_CTLS2]
    );

    // 2d. EPT-only, VPID-only, and both set -> reads [0x482, 0x48B, 0x48C] and returns 0x48C value.
    for ctls2_bits in [
        IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
        IA32_VMX_PROCBASED_CTLS2_ENABLE_VPID,
        IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT | IA32_VMX_PROCBASED_CTLS2_ENABLE_VPID,
    ] {
        msrs_read.clear();
        let expected_cap = 0x0000_0F01_0611_4141u64; // realistic Intel EPT/VPID cap (includes bit 25)
        let cap = Intel::probe_ept_vpid_cap_with(
            || CPUID_01_ECX_VMX,
            |msr| {
                msrs_read.push(msr);
                match msr {
                    IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
                    IA32_VMX_PROCBASED_CTLS2 => ctls2_bits,
                    IA32_VMX_EPT_VPID_CAP => expected_cap,
                    _ => panic!("unexpected MSR {msr:#x}"),
                }
            },
        );
        assert_eq!(cap, expected_cap);
        assert_eq!(
            msrs_read,
            [
                IA32_VMX_PROCBASED_CTLS,
                IA32_VMX_PROCBASED_CTLS2,
                IA32_VMX_EPT_VPID_CAP,
            ]
        );
    }

    // 3. Cached `Intel::init_with` -> `Intel::flush_slat_cache_with` end-to-end dispatch.
    let _intel_guard = IntelGlobalsGuard::acquire();
    assert!(!Intel::single_context_invept_supported());

    let record_flush = |hv: Cr3, sh: Cr3| -> Vec<(InveptType, InveptDescriptor)> {
        let mut calls = Vec::new();
        Intel::flush_slat_cache_with(hv, sh, |ty, desc| calls.push((ty, *desc)));
        calls
    };

    // Before init: conservative fallback to AllContext with zero descriptor.
    assert_eq!(
        record_flush(HV_EPTP, SH_EPTP),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );

    let default_bi = BootInfo::default();

    // Init with single-context INVEPT supported (bit 25 = 1).
    Intel::init_with(
        &default_bi,
        || CPUID_01_ECX_VMX,
        |msr| match msr {
            IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
            IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
            IA32_VMX_EPT_VPID_CAP => IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
            _ => 0,
        },
    );
    assert!(Intel::single_context_invept_supported());

    // HYPERV only (SHADOW unpublished = 0) -> single SingleContext call with HYPERV EPTP.
    assert_eq!(
        record_flush(HV_EPTP, ZERO_CR3),
        [(
            InveptType::SingleContext,
            InveptDescriptor::new(HV_EPTP.raw())
        )]
    );
    // Distinct HYPERV and SHADOW -> two SingleContext calls in order (HYPERV then SHADOW).
    assert_eq!(
        record_flush(HV_EPTP, SH_EPTP),
        [
            (
                InveptType::SingleContext,
                InveptDescriptor::new(HV_EPTP.raw())
            ),
            (
                InveptType::SingleContext,
                InveptDescriptor::new(SH_EPTP.raw())
            ),
        ]
    );
    // Equal HYPERV and SHADOW -> deduplicated to one SingleContext call.
    assert_eq!(
        record_flush(HV_EPTP, HV_EPTP),
        [(
            InveptType::SingleContext,
            InveptDescriptor::new(HV_EPTP.raw())
        )]
    );
    // Unpublished HYPERV (0) -> fails safe to AllContext even when bit 25 is set.
    assert_eq!(
        record_flush(ZERO_CR3, ZERO_CR3),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );
    assert_eq!(
        record_flush(ZERO_CR3, SH_EPTP),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );

    // Init with bit 25 clear (even with bit 20 INVEPT + bit 26 AllContext set) -> fallback AllContext.
    Intel::init_with(
        &default_bi,
        || CPUID_01_ECX_VMX,
        |msr| match msr {
            IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
            IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
            IA32_VMX_EPT_VPID_CAP => (1u64 << 20) | (1u64 << 26),
            _ => 0,
        },
    );
    assert!(!Intel::single_context_invept_supported());
    assert_eq!(
        record_flush(HV_EPTP, SH_EPTP),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );
    assert_eq!(
        record_flush(HV_EPTP, ZERO_CR3),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );
}

#[test]
fn init_wrappers_update_and_preserve_state_without_hardware_exec() {
    // Serialize access to process-global AMD (`VMCB_GADGET`, `FLUSH_BY_ASID`) and Intel
    // (`SINGLE_CONTEXT_INVEPT`) statics, asserting clean defaults strictly before arming
    // unwind-safe teardown guards. No privileged Ring 0 MSR (`rdmsr`), Ring -1 VMX/INVEPT, or
    // AMD gadget execution (`Amd::vmcb`) is invoked on host/Miri.
    let _amd_guard = AmdGlobalsGuard::acquire();
    let _intel_guard = IntelGlobalsGuard::acquire();

    // 1. Intel::init_with updates ONLY `SINGLE_CONTEXT_INVEPT` and leaves `VMCB_GADGET` untouched.
    let default_bi = BootInfo::default();
    Intel::init_with(
        &default_bi,
        || CPUID_01_ECX_VMX,
        |msr| match msr {
            IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
            IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
            IA32_VMX_EPT_VPID_CAP => IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
            _ => 0,
        },
    );
    assert!(Intel::single_context_invept_supported());
    // SAFETY: Serialized under `AMD_GLOBALS_TEST_LOCK`.
    assert_eq!(
        unsafe { amd_test_support::read_gadget() },
        [0u8; VMCB_GADGET_SIZE]
    );
    assert!(!Amd::flush_by_asid_supported());

    // 2. Amd::init_with with synthetic bytes (marker == 0x08, bytes 23..25 deliberately
    //    uninitialized for Miri) + FlushByAsid enabled.
    let mut partial_deref = [MaybeUninit::<u8>::uninit(); VMCB_GADGET_SRC_LEN];
    for (i, slot) in partial_deref
        .iter_mut()
        .enumerate()
        .take(VMCB_GADGET_PREFIX_LEN)
    {
        slot.write((0x20 + i) as u8);
    }
    partial_deref[VMCB_GADGET_DEREF_CHECK_OFFSET].write(VMCB_GADGET_DEREF_MARKER);

    let bi_deref = BootInfo {
        vmcb_gadget: partial_deref.as_mut_ptr().cast::<u8>(),
        ..BootInfo::default()
    };
    // SAFETY: `partial_deref` has bytes 0..23 and [25] initialized; serialized under lock;
    // gadget is never executed on host.
    unsafe {
        Amd::init_with(&bi_deref, |leaf| match leaf {
            CPUID_EXT_MAX_LEAF => CpuidRegs {
                eax: CPUID_SVM_FEATURES_LEAF,
                ..CpuidRegs::default()
            },
            CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                ecx: CPUID_EXT_FEATURES_ECX_SVM,
                ..CpuidRegs::default()
            },
            CPUID_SVM_FEATURES_LEAF => CpuidRegs {
                edx: CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID,
                ..CpuidRegs::default()
            },
            _ => CpuidRegs::default(),
        });
    }

    // SAFETY: Serialized under `AMD_GLOBALS_TEST_LOCK`.
    let after_deref = unsafe { amd_test_support::read_gadget() };
    for (i, &byte) in after_deref[..VMCB_GADGET_PREFIX_LEN].iter().enumerate() {
        assert_eq!(byte, (0x20 + i) as u8);
    }
    assert_eq!(
        &after_deref[VMCB_GADGET_PREFIX_LEN..],
        &VMCB_GADGET_DEREF_RET
    );
    assert!(Amd::flush_by_asid_supported());
    assert_eq!(
        Amd::tlb_flush_control(),
        TlbControl::FLUSH_GUEST_TLB_ENTRIES
    );

    // 3. Second Amd::init_with with plain-ret marker and FlushByAsid disabled overwrites prefix,
    //    clears stale tail bytes, and flips cached FlushByAsid back to fallback (0x01).
    let mut synthetic_plain = [0xCCu8; VMCB_GADGET_SRC_LEN];
    for (i, slot) in synthetic_plain
        .iter_mut()
        .enumerate()
        .take(VMCB_GADGET_PREFIX_LEN)
    {
        *slot = (0x60 + i) as u8;
    }
    synthetic_plain[VMCB_GADGET_DEREF_CHECK_OFFSET] = 0x07;

    let bi_plain = BootInfo {
        vmcb_gadget: synthetic_plain.as_mut_ptr(),
        ..BootInfo::default()
    };
    // SAFETY: `synthetic_plain` is a live 26-byte initialized array; serialized under lock;
    // gadget is never executed on host.
    unsafe {
        Amd::init_with(&bi_plain, |_| CpuidRegs::default());
    }

    // SAFETY: Serialized under `AMD_GLOBALS_TEST_LOCK`.
    let after_plain = unsafe { amd_test_support::read_gadget() };
    for (i, &byte) in after_plain[..VMCB_GADGET_PREFIX_LEN].iter().enumerate() {
        assert_eq!(byte, (0x60 + i) as u8);
    }
    assert_eq!(
        &after_plain[VMCB_GADGET_PREFIX_LEN..],
        &[VMCB_GADGET_PLAIN_RET, 0, 0, 0]
    );
    assert!(!Amd::flush_by_asid_supported());
    assert_eq!(Amd::tlb_flush_control(), TlbControl::FLUSH_ENTIRE_TLB);

    // 4. Bounded native-only non-invoked function-pointer retention block pinning the real
    //    hardware `init` / `flush_slat_*` / `cpuid` entrypoints without invoking Ring 0
    //    `rdmsr`, Ring -1 `invept`, or `VMCB_GADGET` on host.
    #[cfg(not(miri))]
    {
        let intel_init_fn: unsafe fn(&BootInfo) = Intel::init;
        let intel_trait_init_fn: unsafe fn(&BootInfo) = <Intel as ArchBackend>::init;
        let amd_init_fn: unsafe fn(&BootInfo) = Amd::init;
        let amd_trait_init_fn: unsafe fn(&BootInfo) = <Amd as ArchBackend>::init;
        let active_init_fn: unsafe fn(&BootInfo) = arch_init;
        let intel_root_switch_fn: unsafe fn() = Intel::flush_slat_on_root_switch;
        let intel_trait_root_switch_fn: unsafe fn() =
            <Intel as ArchBackend>::flush_slat_on_root_switch;
        let intel_single_fn: unsafe fn(Cr3) = Intel::flush_slat_single;
        let intel_trait_single_fn: unsafe fn(Cr3) = <Intel as ArchBackend>::flush_slat_single;
        let intel_both_fn: unsafe fn() = Intel::flush_slat_both;
        let intel_trait_both_fn: unsafe fn() = <Intel as ArchBackend>::flush_slat_both;
        let intel_flush_fn: unsafe fn() = Intel::flush_slat_cache;
        let intel_trait_flush_fn: unsafe fn() = <Intel as ArchBackend>::flush_slat_cache;
        let amd_root_switch_fn: unsafe fn() = Amd::flush_slat_on_root_switch;
        let amd_trait_root_switch_fn: unsafe fn() = <Amd as ArchBackend>::flush_slat_on_root_switch;
        let amd_single_fn: unsafe fn(Cr3) = Amd::flush_slat_single;
        let amd_trait_single_fn: unsafe fn(Cr3) = <Amd as ArchBackend>::flush_slat_single;
        let amd_both_fn: unsafe fn() = Amd::flush_slat_both;
        let amd_trait_both_fn: unsafe fn() = <Amd as ArchBackend>::flush_slat_both;
        let amd_flush_fn: unsafe fn() = Amd::flush_slat_cache;
        let amd_trait_flush_fn: unsafe fn() = <Amd as ArchBackend>::flush_slat_cache;
        let active_root_switch_fn: unsafe fn() = arch_flush_slat_on_root_switch;
        let active_single_fn: unsafe fn(Cr3) = arch_flush_slat_single;
        let active_both_fn: unsafe fn() = arch_flush_slat_both;
        let active_flush_fn: unsafe fn() = arch_flush_slat_cache;
        let amd_cpuid_fn: fn(u32) -> CpuidRegs = Amd::cpuid;

        for ptr in [
            core::hint::black_box(intel_init_fn as *const ()),
            core::hint::black_box(intel_trait_init_fn as *const ()),
            core::hint::black_box(amd_init_fn as *const ()),
            core::hint::black_box(amd_trait_init_fn as *const ()),
            core::hint::black_box(active_init_fn as *const ()),
            core::hint::black_box(intel_root_switch_fn as *const ()),
            core::hint::black_box(intel_trait_root_switch_fn as *const ()),
            core::hint::black_box(intel_single_fn as *const ()),
            core::hint::black_box(intel_trait_single_fn as *const ()),
            core::hint::black_box(intel_both_fn as *const ()),
            core::hint::black_box(intel_trait_both_fn as *const ()),
            core::hint::black_box(intel_flush_fn as *const ()),
            core::hint::black_box(intel_trait_flush_fn as *const ()),
            core::hint::black_box(amd_root_switch_fn as *const ()),
            core::hint::black_box(amd_trait_root_switch_fn as *const ()),
            core::hint::black_box(amd_single_fn as *const ()),
            core::hint::black_box(amd_trait_single_fn as *const ()),
            core::hint::black_box(amd_both_fn as *const ()),
            core::hint::black_box(amd_trait_both_fn as *const ()),
            core::hint::black_box(amd_flush_fn as *const ()),
            core::hint::black_box(amd_trait_flush_fn as *const ()),
            core::hint::black_box(active_root_switch_fn as *const ()),
            core::hint::black_box(active_single_fn as *const ()),
            core::hint::black_box(active_both_fn as *const ()),
            core::hint::black_box(active_flush_fn as *const ()),
            core::hint::black_box(amd_cpuid_fn as *const ()),
        ] {
            assert!(!ptr.is_null());
        }
    }
}

#[test]
fn intel_flush_split_root_switch_noop_single_context_and_both_mutation() {
    const HV_EPTP: Cr3 = Cr3::from_raw(0x0000_0001_2345_601E);
    const SH_EPTP: Cr3 = Cr3::from_raw(0x0000_0009_8765_401E);
    const ZERO_CR3: Cr3 = Cr3::from_raw(0);

    // 1. Const & runtime flush planning for root-switch, single-root, and both-root primitives.
    const PLAN_SWITCH: InveptPlan = Intel::plan_slat_root_switch();
    const PLAN_SINGLE_SH: InveptPlan = Intel::plan_slat_single_flush(true, SH_EPTP);
    const PLAN_SINGLE_ZERO: InveptPlan = Intel::plan_slat_single_flush(true, ZERO_CR3);
    const PLAN_SINGLE_FALLBACK: InveptPlan = Intel::plan_slat_single_flush(false, SH_EPTP);
    const PLAN_SINGLE_FALLBACK_ZERO: InveptPlan = Intel::plan_slat_single_flush(false, ZERO_CR3);
    const PLAN_BOTH: InveptPlan = Intel::plan_slat_flush(true, HV_EPTP, SH_EPTP);

    const _: () = {
        assert!(matches!(PLAN_SWITCH, InveptPlan::None));
        assert!(matches!(
            PLAN_SINGLE_SH,
            InveptPlan::Single(InveptDescriptor {
                ept_pointer: 0x0000_0009_8765_401E,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_SINGLE_ZERO,
            InveptPlan::AllContext(InveptDescriptor {
                ept_pointer: 0,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_SINGLE_FALLBACK,
            InveptPlan::AllContext(InveptDescriptor {
                ept_pointer: 0,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_SINGLE_FALLBACK_ZERO,
            InveptPlan::AllContext(InveptDescriptor {
                ept_pointer: 0,
                reserved: 0
            })
        ));
        assert!(matches!(
            PLAN_BOTH,
            InveptPlan::Both(
                InveptDescriptor {
                    ept_pointer: 0x0000_0001_2345_601E,
                    reserved: 0
                },
                InveptDescriptor {
                    ept_pointer: 0x0000_0009_8765_401E,
                    reserved: 0
                }
            )
        ));
    };

    assert_eq!(PLAN_SWITCH, InveptPlan::None);

    // 2. Real hardware no-op entrypoints execute zero privileged instructions (safe on host/Miri).
    // SAFETY: `Intel::flush_slat_on_root_switch` is a pure no-op issuing zero VMX instructions.
    unsafe {
        Intel::flush_slat_on_root_switch();
        <Intel as ArchBackend>::flush_slat_on_root_switch();
        #[cfg(feature = "intel")]
        arch_flush_slat_on_root_switch();
    }

    // 3. End-to-end stateful dispatch across all three primitives before init, with bit 25 set,
    //    and with bit 25 clear.
    let _intel_guard = IntelGlobalsGuard::acquire();
    let default_bi = BootInfo::default();

    let record_root_switch = || -> Vec<(InveptType, InveptDescriptor)> {
        let mut calls = Vec::new();
        Intel::flush_slat_on_root_switch_with(|ty, desc| calls.push((ty, *desc)));
        calls
    };
    let record_single = |root: Cr3| -> Vec<(InveptType, InveptDescriptor)> {
        let mut calls = Vec::new();
        Intel::flush_slat_single_with(root, |ty, desc| calls.push((ty, *desc)));
        calls
    };
    let record_both = |hv: Cr3, sh: Cr3| -> Vec<(InveptType, InveptDescriptor)> {
        let mut calls = Vec::new();
        Intel::flush_slat_both_with(hv, sh, |ty, desc| calls.push((ty, *desc)));
        calls
    };

    // Before init (single-context unsupported): pure switch STILL performs zero INVEPT;
    // single and both fall back safely to AllContext.
    assert!(record_root_switch().is_empty());
    assert_eq!(
        record_single(SH_EPTP),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );
    assert_eq!(
        record_both(HV_EPTP, SH_EPTP),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );

    // Init with single-context INVEPT supported (bit 25 = 1).
    Intel::init_with(
        &default_bi,
        || CPUID_01_ECX_VMX,
        |msr| match msr {
            IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
            IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
            IA32_VMX_EPT_VPID_CAP => IA32_VMX_EPT_VPID_CAP_SINGLE_CONTEXT_INVEPT,
            _ => 0,
        },
    );
    assert!(Intel::single_context_invept_supported());

    // Pure switch performs ZERO INVEPT.
    assert!(record_root_switch().is_empty());

    // Single-root flush performs EXACTLY ONE SingleContext(SHADOW) (never flushes HYPERV).
    assert_eq!(
        record_single(SH_EPTP),
        [(
            InveptType::SingleContext,
            InveptDescriptor::new(SH_EPTP.raw())
        )]
    );
    // Single-root flush with zero EPTP falls back safely to AllContext.
    assert_eq!(
        record_single(ZERO_CR3),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );

    // Mutation flush (`flush_slat_both_with` & `flush_slat_cache_with`) still flushes BOTH roots.
    assert_eq!(
        record_both(HV_EPTP, SH_EPTP),
        [
            (
                InveptType::SingleContext,
                InveptDescriptor::new(HV_EPTP.raw())
            ),
            (
                InveptType::SingleContext,
                InveptDescriptor::new(SH_EPTP.raw())
            ),
        ]
    );
    let mut cache_alias_calls = Vec::new();
    Intel::flush_slat_cache_with(HV_EPTP, SH_EPTP, |ty, desc| {
        cache_alias_calls.push((ty, *desc))
    });
    assert_eq!(cache_alias_calls, record_both(HV_EPTP, SH_EPTP));

    // Init with bit 25 clear -> pure switch STILL performs zero INVEPT; single & both fall back
    // to AllContext.
    Intel::init_with(
        &default_bi,
        || CPUID_01_ECX_VMX,
        |msr| match msr {
            IA32_VMX_PROCBASED_CTLS => IA32_VMX_PROCBASED_CTLS_SECONDARY_CONTROLS,
            IA32_VMX_PROCBASED_CTLS2 => IA32_VMX_PROCBASED_CTLS2_ENABLE_EPT,
            IA32_VMX_EPT_VPID_CAP => (1u64 << 20) | (1u64 << 26),
            _ => 0,
        },
    );
    assert!(!Intel::single_context_invept_supported());
    assert!(record_root_switch().is_empty());
    assert_eq!(
        record_single(SH_EPTP),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );
    assert_eq!(
        record_both(HV_EPTP, SH_EPTP),
        [(InveptType::AllContext, InveptDescriptor::default())]
    );
}

#[test]
fn amd_flush_split_pure_switch_single_and_both_write_tlb_control_0x03_and_0x01() {
    let _amd_guard = AmdGlobalsGuard::acquire();

    let mut gadget_src = [0x90u8; VMCB_GADGET_SRC_LEN];
    gadget_src[VMCB_GADGET_DEREF_CHECK_OFFSET] = VMCB_GADGET_DEREF_MARKER;
    let bi = BootInfo {
        vmcb_gadget: gadget_src.as_mut_ptr(),
        ..BootInfo::default()
    };

    let mut init_vmcb = zeroed_vmcb();
    init_vmcb.control.pad_two.fill(0xA5);
    init_vmcb.control.pad_three.fill(0x5A);
    let vmcb_cell = UnsafeCell::new(init_vmcb);
    let vmcb_ptr: *mut Vmcb = vmcb_cell.get();
    let shadow_root = Cr3::from_raw(0x0000_0009_8765_4000);

    // 1. FlushByAsid supported -> pure root switch, single-root flush, and both-root flush MUST
    //    all write `TlbControl::FLUSH_GUEST_TLB_ENTRIES` (`0x03`) without downgrading `0x01`.
    // SAFETY: `gadget_src` is 26 initialized bytes; serialized under `AmdGlobalsGuard`.
    unsafe {
        Amd::init_with(&bi, |leaf| match leaf {
            CPUID_EXT_MAX_LEAF => CpuidRegs {
                eax: CPUID_SVM_FEATURES_LEAF,
                ..CpuidRegs::default()
            },
            CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                ecx: CPUID_EXT_FEATURES_ECX_SVM,
                ..CpuidRegs::default()
            },
            CPUID_SVM_FEATURES_LEAF => CpuidRegs {
                edx: CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID,
                ..CpuidRegs::default()
            },
            _ => CpuidRegs::default(),
        });
    }
    assert!(Amd::flush_by_asid_supported());

    // SAFETY: `vmcb_ptr` points to our exclusive live local `UnsafeCell<Vmcb>`.
    unsafe {
        for initial in [
            TlbControl::DO_NOT_FLUSH,
            TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES,
            TlbControl::FLUSH_GUEST_TLB_ENTRIES,
        ] {
            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_on_root_switch_in_vmcb(vmcb_ptr);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_GUEST_TLB_ENTRIES
            );

            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_single_in_vmcb(vmcb_ptr, shadow_root);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_GUEST_TLB_ENTRIES
            );

            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_both_in_vmcb(vmcb_ptr);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_GUEST_TLB_ENTRIES
            );
        }

        // Already-pending `FLUSH_ENTIRE_TLB` (`0x01`) must never be downgraded to `0x03`.
        for op in 0..3 {
            addr_of_mut!((*vmcb_ptr).control.tlb_control)
                .write_volatile(TlbControl::FLUSH_ENTIRE_TLB);
            match op {
                0 => Amd::flush_slat_on_root_switch_in_vmcb(vmcb_ptr),
                1 => Amd::flush_slat_single_in_vmcb(vmcb_ptr, shadow_root),
                _ => Amd::flush_slat_both_in_vmcb(vmcb_ptr),
            }
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_ENTIRE_TLB
            );
        }
    }

    // 2. FlushByAsid unsupported -> pure root switch, single-root flush, and both-root flush all
    //    fall back to `TlbControl::FLUSH_ENTIRE_TLB` (`0x01`).
    // SAFETY: `gadget_src` is 26 initialized bytes; serialized under `AmdGlobalsGuard`.
    unsafe {
        Amd::init_with(&bi, |leaf| match leaf {
            CPUID_EXT_MAX_LEAF => CpuidRegs {
                eax: CPUID_SVM_FEATURES_LEAF,
                ..CpuidRegs::default()
            },
            CPUID_EXT_FEATURES_LEAF => CpuidRegs {
                ecx: CPUID_EXT_FEATURES_ECX_SVM,
                ..CpuidRegs::default()
            },
            CPUID_SVM_FEATURES_LEAF => CpuidRegs {
                edx: !CPUID_SVM_FEATURES_EDX_FLUSH_BY_ASID,
                ..CpuidRegs::default()
            },
            _ => CpuidRegs::default(),
        });
    }
    assert!(!Amd::flush_by_asid_supported());

    // SAFETY: `vmcb_ptr` points to our exclusive live local `UnsafeCell<Vmcb>`.
    unsafe {
        for initial in [
            TlbControl::DO_NOT_FLUSH,
            TlbControl::FLUSH_GUEST_TLB_ENTRIES,
            TlbControl::FLUSH_GUEST_NON_GLOBAL_TLB_ENTRIES,
        ] {
            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_on_root_switch_in_vmcb(vmcb_ptr);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_ENTIRE_TLB
            );

            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_single_in_vmcb(vmcb_ptr, shadow_root);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_ENTIRE_TLB
            );

            addr_of_mut!((*vmcb_ptr).control.tlb_control).write_volatile(initial);
            Amd::flush_slat_both_in_vmcb(vmcb_ptr);
            assert_eq!(
                addr_of!((*vmcb_ptr).control.tlb_control).read_volatile(),
                TlbControl::FLUSH_ENTIRE_TLB
            );
        }

        assert_eq!(
            addr_of!((*vmcb_ptr).control.pad_two).read_volatile(),
            [0xA5; 0x4C]
        );
        assert_eq!(
            addr_of!((*vmcb_ptr).control.pad_three).read_volatile(),
            [0x5A; 0x13]
        );
    }
}

#[test]
fn intel_and_amd_guest_cpl_decoders_and_vmcb_offset() {
    // Intel: bits [6:5] (`SS.DPL`) of `VMCS_GUEST_SS_ACCESS_RIGHTS` (`0x4818`).
    assert_eq!(VMCS_GUEST_SS_ACCESS_RIGHTS, 0x4818);
    assert_eq!(Intel::decode_guest_cpl(0x0000_C093), 0); // Windows x64 kernel SS (DPL 0)
    assert_eq!(Intel::decode_guest_cpl(0x0001_0000), 0); // Unusable null SS in 64-bit CPL 0
    assert_eq!(Intel::decode_guest_cpl(0x0000_C0B3), 1); // DPL 1
    assert_eq!(Intel::decode_guest_cpl(0x0000_C0D3), 2); // DPL 2
    assert_eq!(Intel::decode_guest_cpl(0x0000_C0F3), 3); // Windows x64 user SS (DPL 3)
    assert_eq!(Intel::decode_guest_cpl(0x0001_0060), 3); // Unusable SS with DPL 3
    // Bits outside [6:5] (including low segment-type bits [3:0] = 0x3) must not leak into CPL.
    assert_eq!(Intel::decode_guest_cpl(0x0000_0003), 0);
    assert_eq!(Intel::decode_guest_cpl(!(0x3u64 << 5)), 0);
    for dpl in 0u8..=3 {
        let shifted = u64::from(dpl) << 5;
        assert_eq!(Intel::decode_guest_cpl(shifted), dpl);
        assert_eq!(Intel::decode_guest_cpl((!(0x3u64 << 5)) | shifted), dpl);
    }
    assert_eq!(Intel::decode_guest_cpl(u64::MAX), 3);

    // AMD: `Vmcb.save_state.cpl` at VMCB offset `0x4CB` (`save_state + 0xCB`), masked to `& 0x3`.
    assert_eq!(core::mem::offset_of!(Vmcb, save_state.cpl), 0x4CB);
    let vmcb_cell = core::cell::UnsafeCell::new(zeroed_vmcb());
    let vmcb_ptr = vmcb_cell.get();
    for (raw, expected) in [
        (0x00u8, 0u8),
        (0x01, 1),
        (0x02, 2),
        (0x03, 3),
        (0xFC, 0),
        (0xFD, 1),
        (0xFF, 3),
    ] {
        // SAFETY: `vmcb_ptr` points to our exclusive live local `UnsafeCell<Vmcb>`.
        unsafe {
            addr_of_mut!((*vmcb_ptr).save_state.cpl).write_volatile(raw);
            assert_eq!(Amd::guest_cpl_from_vmcb(vmcb_ptr.cast_const()), expected);
        }
    }

    #[cfg(not(miri))]
    {
        let intel_cpl_fn: unsafe fn() -> u8 = Intel::guest_cpl;
        let intel_trait_cpl_fn: unsafe fn() -> u8 = <Intel as ArchBackend>::guest_cpl;
        let amd_cpl_fn: unsafe fn() -> u8 = Amd::guest_cpl;
        let amd_trait_cpl_fn: unsafe fn() -> u8 = <Amd as ArchBackend>::guest_cpl;
        let active_cpl_fn: unsafe fn() -> u8 = crate::arch::guest_cpl;
        for ptr in [
            core::hint::black_box(intel_cpl_fn as *const ()),
            core::hint::black_box(intel_trait_cpl_fn as *const ()),
            core::hint::black_box(amd_cpl_fn as *const ()),
            core::hint::black_box(amd_trait_cpl_fn as *const ()),
            core::hint::black_box(active_cpl_fn as *const ()),
        ] {
            assert!(!ptr.is_null());
        }
    }
}
