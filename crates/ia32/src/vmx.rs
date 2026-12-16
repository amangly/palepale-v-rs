//! Intel VMX / VMCS constants, enums, and exit-information structures.
//!
//! Reference: `vendor/ia32-doc/out/ia32.hpp`
//! (`VMCS_*`, `VMX_EXIT_REASON_*`, `invept_type`, `interruption_type`,
//! `invept_descriptor`, `vmx_exit_qualification_ept_violation`,
//! `vmexit_interrupt_information`).

use core::mem::{align_of, offset_of, size_of};

// VMCS field encodings
pub const VMCS_GUEST_CS_SELECTOR: u64 = 0x0000_0802;
pub const VMCS_CTRL_EPT_POINTER: u64 = 0x0000_201A;
pub const VMCS_GUEST_PHYSICAL_ADDRESS: u64 = 0x0000_2400;
pub const VMCS_EXIT_REASON: u64 = 0x0000_4402;
pub const VMCS_VMEXIT_INTERRUPTION_INFORMATION: u64 = 0x0000_4404;
pub const VMCS_VMEXIT_INSTRUCTION_LENGTH: u64 = 0x0000_440C;
pub const VMCS_GUEST_SS_ACCESS_RIGHTS: u64 = 0x0000_4818;
pub const VMCS_EXIT_QUALIFICATION: u64 = 0x0000_6400;
pub const VMCS_GUEST_CR3: u64 = 0x0000_6802;
pub const VMCS_GUEST_RSP: u64 = 0x0000_681C;
pub const VMCS_GUEST_RIP: u64 = 0x0000_681E;

// VMX basic exit reasons
pub const VMX_EXIT_REASON_EXCEPTION_OR_NMI: u64 = 0x0000_0000;
pub const VMX_EXIT_REASON_EXECUTE_CPUID: u64 = 0x0000_000A;
pub const VMX_EXIT_REASON_EPT_VIOLATION: u64 = 0x0000_0030;

/// `INVEPT` invalidation type operand.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum InveptType {
    SingleContext = 1,
    AllContext = 2,
}

impl InveptType {
    #[inline]
    pub const fn from_raw(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::SingleContext),
            2 => Some(Self::AllContext),
            _ => None,
        }
    }
}

impl TryFrom<u32> for InveptType {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::from_raw(value).ok_or(value)
    }
}

/// VMX interruption types (VM-entry / VM-exit interruption information bits `[10:8]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum InterruptionType {
    ExternalInterrupt = 0,
    NonMaskableInterrupt = 2,
    HardwareException = 3,
    SoftwareInterrupt = 4,
    PrivilegedSoftwareException = 5,
    SoftwareException = 6,
    OtherEvent = 7,
}

impl InterruptionType {
    #[inline]
    pub const fn from_raw(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::ExternalInterrupt),
            2 => Some(Self::NonMaskableInterrupt),
            3 => Some(Self::HardwareException),
            4 => Some(Self::SoftwareInterrupt),
            5 => Some(Self::PrivilegedSoftwareException),
            6 => Some(Self::SoftwareException),
            7 => Some(Self::OtherEvent),
            _ => None,
        }
    }
}

impl TryFrom<u32> for InterruptionType {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::from_raw(value).ok_or(value)
    }
}

/// 128-bit memory operand for the `INVEPT` instruction.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct InveptDescriptor {
    pub ept_pointer: u64,
    pub reserved: u64,
}

impl InveptDescriptor {
    #[inline]
    pub const fn new(ept_pointer: u64) -> Self {
        Self {
            ept_pointer,
            reserved: 0,
        }
    }
}

/// Exit Qualification for EPT Violations (`VMCS_EXIT_QUALIFICATION`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct VmxExitQualificationEptViolation(pub u64);

impl_bitfield_wrapper!(VmxExitQualificationEptViolation, u64);

impl VmxExitQualificationEptViolation {
    bitfield_bool!(read_access, set_read_access, 0, u64);
    bitfield_bool!(write_access, set_write_access, 1, u64);
    bitfield_bool!(execute_access, set_execute_access, 2, u64);
    bitfield_bool!(ept_readable, set_ept_readable, 3, u64);
    bitfield_bool!(ept_writeable, set_ept_writeable, 4, u64);
    bitfield_bool!(ept_executable, set_ept_executable, 5, u64);
    bitfield_bool!(
        ept_executable_for_user_mode,
        set_ept_executable_for_user_mode,
        6,
        u64
    );
    bitfield_bool!(
        valid_guest_linear_address,
        set_valid_guest_linear_address,
        7,
        u64
    );
    bitfield_bool!(caused_by_translation, set_caused_by_translation, 8, u64);
    bitfield_bool!(
        user_mode_linear_address,
        set_user_mode_linear_address,
        9,
        u64
    );
    bitfield_bool!(readable_writable_page, set_readable_writable_page, 10, u64);
    bitfield_bool!(execute_disable_page, set_execute_disable_page, 11, u64);
    bitfield_bool!(nmi_unblocking, set_nmi_unblocking, 12, u64);
    bitfield_bool!(shadow_stack_access, set_shadow_stack_access, 13, u64);
    bitfield_bool!(
        supervisor_shadow_stack,
        set_supervisor_shadow_stack,
        14,
        u64
    );
    bitfield_bool!(
        guest_paging_verification,
        set_guest_paging_verification,
        15,
        u64
    );
    bitfield_bool!(
        asynchronous_to_instruction,
        set_asynchronous_to_instruction,
        16,
        u64
    );
}

/// VM-Exit Interruption Information (`VMCS_VMEXIT_INTERRUPTION_INFORMATION`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct VmexitInterruptInformation(pub u32);

impl_bitfield_wrapper!(VmexitInterruptInformation, u32);

impl VmexitInterruptInformation {
    bitfield_bits!(vector, set_vector, 0, 8, u8, u32);
    bitfield_bits!(
        interruption_type_raw,
        set_interruption_type_raw,
        8,
        3,
        u32,
        u32
    );
    bitfield_bool!(error_code_valid, set_error_code_valid, 11, u32);
    bitfield_bool!(nmi_unblocking, set_nmi_unblocking, 12, u32);
    bitfield_bool!(valid, set_valid, 31, u32);

    /// Decodes bits `[10:8]` as an [`InterruptionType`], returning `None` for the reserved encoding `1`.
    #[inline]
    pub const fn interruption_type(self) -> Option<InterruptionType> {
        InterruptionType::from_raw(self.interruption_type_raw())
    }

    /// Sets bits `[10:8]` from an [`InterruptionType`].
    #[inline]
    pub const fn set_interruption_type(&mut self, value: InterruptionType) {
        self.set_interruption_type_raw(value as u32);
    }
}

const _: () = {
    assert!(size_of::<InveptType>() == 4);
    assert!(align_of::<InveptType>() == 4);
    assert!(size_of::<InterruptionType>() == 4);
    assert!(align_of::<InterruptionType>() == 4);

    assert!(size_of::<InveptDescriptor>() == 16);
    assert!(align_of::<InveptDescriptor>() == 8);
    assert!(offset_of!(InveptDescriptor, ept_pointer) == 0);
    assert!(offset_of!(InveptDescriptor, reserved) == 8);

    assert!(size_of::<VmxExitQualificationEptViolation>() == 8);
    assert!(align_of::<VmxExitQualificationEptViolation>() == 8);

    assert!(size_of::<VmexitInterruptInformation>() == 4);
    assert!(align_of::<VmexitInterruptInformation>() == 4);
};
