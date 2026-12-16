#![no_std]

//! Minimal verified x86-64, paging, VMX/EPT, and IDT register/structure definitions.
//!
//! Reference source: `reference-hyper-reV/vendor/ia32-doc/out/ia32.hpp`
//! (exact 35 referenced symbols; see `docs/PORTING.md` §3.2).

macro_rules! impl_bitfield_wrapper {
    ($name:ident, $raw:ty) => {
        impl $name {
            #[inline]
            pub const fn new() -> Self {
                Self(0)
            }

            #[inline]
            pub const fn from_raw(raw: $raw) -> Self {
                Self(raw)
            }

            #[inline]
            pub const fn raw(self) -> $raw {
                self.0
            }
        }

        impl From<$raw> for $name {
            #[inline]
            fn from(raw: $raw) -> Self {
                Self(raw)
            }
        }

        impl From<$name> for $raw {
            #[inline]
            fn from(val: $name) -> Self {
                val.0
            }
        }
    };
}

macro_rules! bitfield_bool {
    ($getter:ident, $setter:ident, $bit:expr, $raw:ty) => {
        #[inline]
        pub const fn $getter(self) -> bool {
            ((self.0 >> $bit) & 1) != 0
        }

        #[inline]
        pub const fn $setter(&mut self, value: bool) {
            let mask = (1 as $raw) << $bit;
            if value {
                self.0 |= mask;
            } else {
                self.0 &= !mask;
            }
        }
    };
}

macro_rules! bitfield_bits {
    ($getter:ident, $setter:ident, $shift:expr, $width:expr, $ret:ty, $raw:ty) => {
        #[inline]
        pub const fn $getter(self) -> $ret {
            const MASK: $raw = ((1 as $raw) << $width) - 1;
            ((self.0 >> $shift) & MASK) as $ret
        }

        #[inline]
        pub const fn $setter(&mut self, value: $ret) {
            const MASK: $raw = ((1 as $raw) << $width) - 1;
            self.0 = (self.0 & !(MASK << $shift)) | (((value as $raw) & MASK) << $shift);
        }
    };
}

pub mod cr;
pub mod ept;
pub mod idt;
pub mod paging;
pub mod vmx;

pub use cr::{Cr0, Cr3};
pub use ept::{EptPde, EptPde2Mb, EptPdpte, EptPdpte1Gb, EptPml4e, EptPte};
pub use idt::{
    SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE, SegmentDescriptorInterruptGate64,
    SegmentDescriptorRegister64, SegmentSelector,
};
pub use paging::{Pde2Mb64, Pde64, Pdpte1Gb64, Pdpte64, Pml4e64, Pte64};
pub use vmx::{
    InveptDescriptor, InveptType, InterruptionType, VMCS_CTRL_EPT_POINTER, VMCS_EXIT_QUALIFICATION,
    VMCS_EXIT_REASON, VMCS_GUEST_CR3, VMCS_GUEST_CS_SELECTOR, VMCS_GUEST_PHYSICAL_ADDRESS,
    VMCS_GUEST_RIP, VMCS_GUEST_RSP, VMCS_GUEST_SS_ACCESS_RIGHTS, VMCS_VMEXIT_INSTRUCTION_LENGTH,
    VMCS_VMEXIT_INTERRUPTION_INFORMATION, VMX_EXIT_REASON_EPT_VIOLATION,
    VMX_EXIT_REASON_EXCEPTION_OR_NMI, VMX_EXIT_REASON_EXECUTE_CPUID, VmexitInterruptInformation,
    VmxExitQualificationEptViolation,
};

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn all_20_type_sizes_and_struct_offsets() {
        assert_eq!(size_of::<Cr0>(), 8);
        assert_eq!(size_of::<Cr3>(), 8);

        assert_eq!(size_of::<Pml4e64>(), 8);
        assert_eq!(size_of::<Pdpte64>(), 8);
        assert_eq!(size_of::<Pdpte1Gb64>(), 8);
        assert_eq!(size_of::<Pde64>(), 8);
        assert_eq!(size_of::<Pde2Mb64>(), 8);
        assert_eq!(size_of::<Pte64>(), 8);

        assert_eq!(size_of::<EptPml4e>(), 8);
        assert_eq!(size_of::<EptPdpte>(), 8);
        assert_eq!(size_of::<EptPdpte1Gb>(), 8);
        assert_eq!(size_of::<EptPde>(), 8);
        assert_eq!(size_of::<EptPde2Mb>(), 8);
        assert_eq!(size_of::<EptPte>(), 8);

        assert_eq!(size_of::<InveptDescriptor>(), 16);
        assert_eq!(offset_of!(InveptDescriptor, ept_pointer), 0);
        assert_eq!(offset_of!(InveptDescriptor, reserved), 8);

        assert_eq!(size_of::<VmxExitQualificationEptViolation>(), 8);
        assert_eq!(size_of::<VmexitInterruptInformation>(), 4);

        assert_eq!(size_of::<SegmentDescriptorRegister64>(), 10);
        assert_eq!(align_of::<SegmentDescriptorRegister64>(), 1);
        assert_eq!(offset_of!(SegmentDescriptorRegister64, limit), 0);
        assert_eq!(offset_of!(SegmentDescriptorRegister64, base_address), 2);

        assert_eq!(size_of::<SegmentDescriptorInterruptGate64>(), 16);
        assert_eq!(align_of::<SegmentDescriptorInterruptGate64>(), 4);
        assert_eq!(offset_of!(SegmentDescriptorInterruptGate64, offset_low), 0);
        assert_eq!(
            offset_of!(SegmentDescriptorInterruptGate64, segment_selector),
            2
        );
        assert_eq!(offset_of!(SegmentDescriptorInterruptGate64, flags), 4);
        assert_eq!(offset_of!(SegmentDescriptorInterruptGate64, offset_high), 8);
        assert_eq!(offset_of!(SegmentDescriptorInterruptGate64, reserved), 12);

        assert_eq!(size_of::<SegmentSelector>(), 2);
    }

    #[test]
    fn all_13_constants_exact_hex() {
        assert_eq!(SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE, 0x0E);

        assert_eq!(VMCS_GUEST_CS_SELECTOR, 0x0802);
        assert_eq!(VMCS_CTRL_EPT_POINTER, 0x201A);
        assert_eq!(VMCS_GUEST_PHYSICAL_ADDRESS, 0x2400);
        assert_eq!(VMCS_EXIT_REASON, 0x4402);
        assert_eq!(VMCS_VMEXIT_INTERRUPTION_INFORMATION, 0x4404);
        assert_eq!(VMCS_VMEXIT_INSTRUCTION_LENGTH, 0x440C);
        assert_eq!(VMCS_GUEST_SS_ACCESS_RIGHTS, 0x4818);
        assert_eq!(VMCS_EXIT_QUALIFICATION, 0x6400);
        assert_eq!(VMCS_GUEST_CR3, 0x6802);
        assert_eq!(VMCS_GUEST_RSP, 0x681C);
        assert_eq!(VMCS_GUEST_RIP, 0x681E);

        assert_eq!(VMX_EXIT_REASON_EXCEPTION_OR_NMI, 0x00);
        assert_eq!(VMX_EXIT_REASON_EXECUTE_CPUID, 0x0A);
        assert_eq!(VMX_EXIT_REASON_EPT_VIOLATION, 0x30);
    }

    #[test]
    fn enums_discriminants_and_try_from() {
        assert_eq!(InveptType::SingleContext as u32, 1);
        assert_eq!(InveptType::AllContext as u32, 2);
        assert_eq!(InveptType::try_from(0), Err(0));
        assert_eq!(InveptType::try_from(1), Ok(InveptType::SingleContext));
        assert_eq!(InveptType::try_from(2), Ok(InveptType::AllContext));
        assert_eq!(InveptType::try_from(3), Err(3));

        assert_eq!(InterruptionType::ExternalInterrupt as u32, 0);
        assert_eq!(InterruptionType::NonMaskableInterrupt as u32, 2);
        assert_eq!(InterruptionType::HardwareException as u32, 3);
        assert_eq!(InterruptionType::SoftwareInterrupt as u32, 4);
        assert_eq!(InterruptionType::PrivilegedSoftwareException as u32, 5);
        assert_eq!(InterruptionType::SoftwareException as u32, 6);
        assert_eq!(InterruptionType::OtherEvent as u32, 7);

        assert_eq!(
            InterruptionType::try_from(0),
            Ok(InterruptionType::ExternalInterrupt)
        );
        assert_eq!(InterruptionType::try_from(1), Err(1));
        assert_eq!(
            InterruptionType::try_from(2),
            Ok(InterruptionType::NonMaskableInterrupt)
        );
        assert_eq!(
            InterruptionType::try_from(3),
            Ok(InterruptionType::HardwareException)
        );
        assert_eq!(
            InterruptionType::try_from(4),
            Ok(InterruptionType::SoftwareInterrupt)
        );
        assert_eq!(
            InterruptionType::try_from(5),
            Ok(InterruptionType::PrivilegedSoftwareException)
        );
        assert_eq!(
            InterruptionType::try_from(6),
            Ok(InterruptionType::SoftwareException)
        );
        assert_eq!(
            InterruptionType::try_from(7),
            Ok(InterruptionType::OtherEvent)
        );
        assert_eq!(InterruptionType::try_from(8), Err(8));
    }

    #[test]
    fn cr0_and_cr3_bitfields() {
        let mut cr0 = Cr0::new();
        cr0.set_write_protect(true);
        assert_eq!(cr0.raw(), 0x0001_0000);
        assert!(cr0.write_protect());

        cr0.set_protection_enable(true);
        cr0.set_monitor_coprocessor(true);
        cr0.set_emulate_fpu(true);
        cr0.set_task_switched(true);
        cr0.set_extension_type(true);
        cr0.set_numeric_error(true);
        cr0.set_alignment_mask(true);
        cr0.set_not_write_through(true);
        cr0.set_cache_disable(true);
        cr0.set_paging_enable(true);
        assert_eq!(
            cr0.raw(),
            0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x1_0000 | 0x4_0000 | 0x2000_0000
                | 0x4000_0000 | 0x8000_0000
        );

        cr0.set_write_protect(false);
        assert!(!cr0.write_protect());
        assert_eq!(cr0.raw() & 0x0001_0000, 0);
        assert!(cr0.paging_enable());

        let mut cr3 = Cr3::new();
        cr3.set_address_of_page_directory(0x000F_FFFF_FFFF);
        assert_eq!(cr3.raw(), 0x0000_FFFF_FFFF_F000);
        assert_eq!(cr3.address_of_page_directory(), 0x000F_FFFF_FFFF);

        // Overflowing input must be masked to 36 bits so reserved/LAM bits stay intact.
        cr3.set_address_of_page_directory(u64::MAX);
        assert_eq!(cr3.raw(), 0x0000_FFFF_FFFF_F000);
        assert_eq!(cr3.page_directory_phys(), Cr3::PAGE_DIRECTORY_MASK);
        // Bits [51:48] and low PCID/flags [11:0] are excluded from the 48-bit physical address.
        let with_upper_bits = Cr3::from_raw(0xFFFF_0001_2345_6789);
        assert_eq!(with_upper_bits.address_of_page_directory(), 0x0000_0001_2345_6);
        assert_eq!(with_upper_bits.page_directory_phys(), 0x0000_0001_2345_6000);
        assert_eq!(Cr3::from_raw(0x000F_0000_0000_0018).page_directory_phys(), 0);

        cr3.set_pwt(true);
        cr3.set_pcd(true);
        cr3.set_lam57_user_pointer_enable(true);
        cr3.set_lam48_user_pointer_enable(true);
        assert!(cr3.page_level_write_through());
        assert!(cr3.page_level_cache_disable());
        assert!(cr3.lam57_user_pointer_enable());
        assert!(cr3.lam48_user_pointer_enable());
        assert_eq!(
            cr3.raw(),
            0x08 | 0x10 | 0x0000_FFFF_FFFF_F000 | (1u64 << 61) | (1u64 << 62)
        );
    }

    #[test]
    fn paging_entries_bitfields() {
        // Pml4e64
        let mut pml4e = Pml4e64::new();
        pml4e.set_present(true);
        pml4e.set_write(true);
        pml4e.set_supervisor(true);
        pml4e.set_page_level_write_through(true);
        pml4e.set_page_level_cache_disable(true);
        pml4e.set_accessed(true);
        pml4e.set_must_be_zero(true);
        pml4e.set_ignored_1(0x5);
        pml4e.set_restart(true);
        pml4e.set_page_frame_number(0x1_2345_6789);
        pml4e.set_ignored_2(0x5A5);
        pml4e.set_execute_disable(true);
        assert_eq!(
            pml4e.raw(),
            0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x80
                | (0x5u64 << 8)
                | (1u64 << 11)
                | (0x1_2345_6789u64 << 12)
                | (0x5A5u64 << 52)
                | (1u64 << 63)
        );
        assert_eq!(pml4e.page_frame_number(), 0x1_2345_6789);
        assert_eq!(pml4e.ignored_1(), 0x5);
        assert_eq!(pml4e.ignored_2(), 0x5A5);
        assert!(pml4e.execute_disable());

        // Pdpte64
        let mut pdpte = Pdpte64::new();
        pdpte.set_present(true);
        pdpte.set_large_page(true);
        pdpte.set_page_frame_number(0xA_BCDE_F012);
        pdpte.set_execute_disable(true);
        assert_eq!(
            pdpte.raw(),
            0x01 | 0x80 | (0xA_BCDE_F012u64 << 12) | (1u64 << 63)
        );
        assert!(pdpte.large_page());
        assert_eq!(pdpte.page_frame_number(), 0xA_BCDE_F012);

        // Pdpte1Gb64 (18-bit PFN in [47:30])
        let mut pdpte_1gb = Pdpte1Gb64::new();
        pdpte_1gb.set_present(true);
        pdpte_1gb.set_write(true);
        pdpte_1gb.set_dirty(true);
        pdpte_1gb.set_large_page(true);
        pdpte_1gb.set_global(true);
        pdpte_1gb.set_pat(true);
        pdpte_1gb.set_page_frame_number(0x3_FFFF);
        pdpte_1gb.set_protection_key(0xA);
        pdpte_1gb.set_execute_disable(true);
        assert_eq!(
            pdpte_1gb.raw(),
            0x01 | 0x02 | 0x40 | 0x80 | 0x100 | 0x1000
                | 0x0000_FFFF_C000_0000
                | (0xAu64 << 59)
                | (1u64 << 63)
        );
        assert_eq!(pdpte_1gb.page_frame_number(), 0x3_FFFF);
        assert_eq!(pdpte_1gb.protection_key(), 0xA);

        // Pde64
        let mut pde = Pde64::new();
        pde.set_present(true);
        pde.set_large_page(true);
        pde.set_page_frame_number(0xF_FFFF_FFFF);
        assert_eq!(pde.raw(), 0x01 | 0x80 | 0x0000_FFFF_FFFF_F000);

        // Pde2Mb64 (27-bit PFN in [47:21])
        let mut pde_2mb = Pde2Mb64::new();
        pde_2mb.set_present(true);
        pde_2mb.set_large_page(true);
        pde_2mb.set_pat(true);
        pde_2mb.set_page_frame_number(0x7FF_FFFF);
        pde_2mb.set_protection_key(0xF);
        pde_2mb.set_execute_disable(true);
        assert_eq!(
            pde_2mb.raw(),
            0x01 | 0x80 | 0x1000 | 0x0000_FFFF_FFE0_0000 | (0xFu64 << 59) | (1u64 << 63)
        );
        assert_eq!(pde_2mb.page_frame_number(), 0x7FF_FFFF);

        // Pte64 (execute_disable at bit 63, PAT at bit 7, PFN in [47:12])
        let mut pte = Pte64::new();
        pte.set_present(true);
        pte.set_write(true);
        pte.set_supervisor(true);
        pte.set_dirty(true);
        pte.set_pat(true);
        pte.set_global(true);
        pte.set_page_frame_number(0x1_0000_0001);
        pte.set_protection_key(0x7);
        pte.set_execute_disable(true);
        assert_eq!(
            pte.raw(),
            0x01 | 0x02 | 0x04 | 0x40 | 0x80 | 0x100
                | (0x1_0000_0001u64 << 12)
                | (0x7u64 << 59)
                | 0x8000_0000_0000_0000
        );
        assert!(pte.execute_disable());
        assert_eq!(pte.page_frame_number(), 0x1_0000_0001);
        assert_eq!(pte.protection_key(), 0x7);
    }

    #[test]
    fn ept_entries_bitfields() {
        // EptPml4e
        let mut pml4e = EptPml4e::new();
        pml4e.set_read_access(true);
        pml4e.set_write_access(true);
        pml4e.set_execute_access(true);
        pml4e.set_accessed(true);
        pml4e.set_user_mode_execute(true);
        pml4e.set_page_frame_number(0x12345);
        assert_eq!(
            pml4e.raw(),
            0x01 | 0x02 | 0x04 | 0x100 | 0x400 | (0x12345u64 << 12)
        );

        // Non-leaf EptPdpte & EptPde large_page bit 7 check
        let mut pdpte = EptPdpte::new();
        pdpte.set_read_access(true);
        pdpte.set_large_page(true);
        pdpte.set_user_mode_execute(true);
        pdpte.set_page_frame_number(0xABC);
        assert_eq!(pdpte.raw(), 0x01 | 0x80 | 0x400 | (0xABCu64 << 12));
        assert!(pdpte.large_page());

        let mut pde = EptPde::new();
        pde.set_execute_access(true);
        pde.set_large_page(true);
        assert_eq!(pde.raw(), 0x04 | 0x80);
        assert!(pde.large_page());

        // EptPdpte1Gb
        let mut pdpte_1gb = EptPdpte1Gb::new();
        pdpte_1gb.set_read_access(true);
        pdpte_1gb.set_write_access(true);
        pdpte_1gb.set_execute_access(true);
        pdpte_1gb.set_memory_type(6); // WB
        pdpte_1gb.set_ignore_pat(true);
        pdpte_1gb.set_large_page(true);
        pdpte_1gb.set_accessed(true);
        pdpte_1gb.set_dirty(true);
        pdpte_1gb.set_user_mode_execute(true);
        pdpte_1gb.set_page_frame_number(0x2_AAAA);
        pdpte_1gb.set_verify_guest_paging(true);
        pdpte_1gb.set_paging_write_access(true);
        pdpte_1gb.set_supervisor_shadow_stack(true);
        pdpte_1gb.set_suppress_ve(true);
        assert_eq!(
            pdpte_1gb.raw(),
            0x01 | 0x02 | 0x04 | (6u64 << 3) | 0x40 | 0x80 | 0x100 | 0x200 | 0x400
                | (0x2_AAAAu64 << 30)
                | (1u64 << 57)
                | (1u64 << 58)
                | (1u64 << 60)
                | (1u64 << 63)
        );
        assert_eq!(pdpte_1gb.memory_type(), 6);
        assert_eq!(pdpte_1gb.page_frame_number(), 0x2_AAAA);
        assert!(pdpte_1gb.suppress_ve());

        // EptPde2Mb
        let mut pde_2mb = EptPde2Mb::new();
        pde_2mb.set_read_access(true);
        pde_2mb.set_memory_type(6);
        pde_2mb.set_large_page(true);
        pde_2mb.set_user_mode_execute(true);
        pde_2mb.set_page_frame_number(0x555_5555);
        pde_2mb.set_suppress_ve(true);
        assert_eq!(
            pde_2mb.raw(),
            0x01 | (6u64 << 3) | 0x80 | 0x400 | (0x555_5555u64 << 21) | (1u64 << 63)
        );
        assert_eq!(pde_2mb.memory_type(), 6);
        assert_eq!(pde_2mb.page_frame_number(), 0x555_5555);

        // EptPte
        let mut pte = EptPte::new();
        pte.set_read_access(true);
        pte.set_write_access(true);
        pte.set_execute_access(true);
        pte.set_memory_type(6);
        pte.set_ignore_pat(true);
        pte.set_accessed(true);
        pte.set_dirty(true);
        pte.set_user_mode_execute(true);
        pte.set_page_frame_number(0x9_8765_4321);
        pte.set_verify_guest_paging(true);
        pte.set_paging_write_access(true);
        pte.set_supervisor_shadow_stack(true);
        pte.set_sub_page_write_permissions(true);
        pte.set_suppress_ve(true);
        assert_eq!(
            pte.raw(),
            0x01 | 0x02 | 0x04 | (6u64 << 3) | 0x40 | 0x100 | 0x200 | 0x400
                | (0x9_8765_4321u64 << 12)
                | (1u64 << 57)
                | (1u64 << 58)
                | (1u64 << 60)
                | (1u64 << 61)
                | (1u64 << 63)
        );
        assert_eq!(pte.memory_type(), 6);
        assert_eq!(pte.page_frame_number(), 0x9_8765_4321);
        assert!(pte.sub_page_write_permissions());
        assert!(pte.suppress_ve());
    }

    #[test]
    fn vmx_exit_qualification_and_interrupt_info() {
        let mut qual = VmxExitQualificationEptViolation::new();
        qual.set_read_access(true);
        qual.set_write_access(true);
        qual.set_execute_access(true);
        qual.set_caused_by_translation(true);
        assert_eq!(qual.raw(), 0x01 | 0x02 | 0x04 | 0x100);
        assert!(qual.read_access());
        assert!(qual.write_access());
        assert!(qual.execute_access());
        assert!(qual.caused_by_translation());
        assert!(!qual.ept_readable());

        qual.set_ept_readable(true);
        qual.set_ept_writeable(true);
        qual.set_ept_executable(true);
        qual.set_ept_executable_for_user_mode(true);
        qual.set_valid_guest_linear_address(true);
        qual.set_user_mode_linear_address(true);
        qual.set_readable_writable_page(true);
        qual.set_execute_disable_page(true);
        qual.set_nmi_unblocking(true);
        qual.set_shadow_stack_access(true);
        qual.set_supervisor_shadow_stack(true);
        qual.set_guest_paging_verification(true);
        qual.set_asynchronous_to_instruction(true);
        assert_eq!(qual.raw(), 0x1_FFFF);

        let mut info = VmexitInterruptInformation::new();
        info.set_vector(2);
        info.set_interruption_type(InterruptionType::NonMaskableInterrupt);
        info.set_valid(true);
        assert_eq!(info.raw(), 0x8000_0202);
        assert_eq!(info.vector(), 2);
        assert_eq!(
            info.interruption_type(),
            Some(InterruptionType::NonMaskableInterrupt)
        );
        assert_eq!(info.interruption_type_raw(), 2);
        assert!(info.valid());
        assert!(!info.error_code_valid());
        assert!(!info.nmi_unblocking());

        info.set_interruption_type_raw(1);
        assert_eq!(info.interruption_type(), None);
        info.set_error_code_valid(true);
        info.set_nmi_unblocking(true);
        assert_eq!(info.raw(), 0x8000_1902);
    }

    #[test]
    fn idt_selector_register_and_gate() {
        let sel = SegmentSelector::from_index(1);
        assert_eq!(sel.raw(), 0x0008);
        assert_eq!(sel.index(), 1);
        assert_eq!(sel.rpl(), 0);
        assert!(!sel.table());

        let mut sel2 = SegmentSelector::new();
        sel2.set_rpl(3);
        sel2.set_table(true);
        sel2.set_index(0x1FFF);
        assert_eq!(sel2.raw(), 0xFFFF);

        let idtr = SegmentDescriptorRegister64::new(0x0FFF, 0xFFFF_F800_1234_5678);
        assert_eq!(idtr.limit(), 0x0FFF);
        assert_eq!(idtr.base_address(), 0xFFFF_F800_1234_5678);

        let mut gate = SegmentDescriptorInterruptGate64::new();
        let addr: u64 = 0xFFFF_F807_9ABC_DEF0;
        gate.set_handler_address(addr);
        gate.segment_selector = sel.raw();
        gate.set_ist(3);
        gate.set_gate_type(SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE);
        gate.set_dpl(0);
        gate.set_present(true);

        assert_eq!(gate.offset_low, 0xDEF0);
        assert_eq!(gate.offset_middle(), 0x9ABC);
        assert_eq!(gate.offset_high, 0xFFFF_F807);
        assert_eq!(gate.handler_address(), addr);
        assert_eq!(gate.ist(), 3);
        assert_eq!(gate.gate_type(), 0x0E);
        assert_eq!(gate.dpl(), 0);
        assert!(gate.present());
        assert_eq!(gate.flags, 0x9ABC_8E03);
        assert_eq!(gate.reserved, 0);

        // Changing flags must not clobber offset_middle, and vice versa.
        gate.set_dpl(3);
        assert_eq!(gate.offset_middle(), 0x9ABC);
        assert_eq!(gate.flags, 0x9ABC_EE03);
        gate.set_handler_address(0x0123_4567_89AB_CDEF);
        assert_eq!(gate.handler_address(), 0x0123_4567_89AB_CDEF);
        assert_eq!(gate.ist(), 3);
        assert_eq!(gate.gate_type(), 0x0E);
        assert_eq!(gate.dpl(), 3);
        assert!(gate.present());
    }
}
