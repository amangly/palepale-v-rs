//! x86-64 IDT / segment descriptor register, interrupt gate, and selector types.
//!
//! Reference: `vendor/ia32-doc/out/ia32.hpp`
//! (`SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE`, `segment_descriptor_register_64`,
//! `segment_descriptor_interrupt_gate_64`, `segment_selector`).

use core::fmt;
use core::hash::{Hash, Hasher};
use core::mem::{align_of, offset_of, size_of};

/// 64-bit interrupt gate descriptor type (`0x0E`).
pub const SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE: u8 = 0x0E;

/// 64-bit Pseudo-Descriptor format (`IDTR` / `GDTR`, 10 bytes packed).
#[derive(Copy, Clone, Default)]
#[repr(C, packed)]
pub struct SegmentDescriptorRegister64 {
    pub limit: u16,
    pub base_address: u64,
}

impl SegmentDescriptorRegister64 {
    #[inline]
    pub const fn new(limit: u16, base_address: u64) -> Self {
        Self {
            limit,
            base_address,
        }
    }

    #[inline]
    pub const fn limit(self) -> u16 {
        self.limit
    }

    #[inline]
    pub const fn set_limit(&mut self, limit: u16) {
        self.limit = limit;
    }

    #[inline]
    pub const fn base_address(self) -> u64 {
        self.base_address
    }

    #[inline]
    pub const fn set_base_address(&mut self, base_address: u64) {
        self.base_address = base_address;
    }
}

impl PartialEq for SegmentDescriptorRegister64 {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        let a_limit = self.limit;
        let b_limit = other.limit;
        let a_base = self.base_address;
        let b_base = other.base_address;
        a_limit == b_limit && a_base == b_base
    }
}

impl Eq for SegmentDescriptorRegister64 {}

impl Hash for SegmentDescriptorRegister64 {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        let limit = self.limit;
        let base_address = self.base_address;
        limit.hash(state);
        base_address.hash(state);
    }
}

impl fmt::Debug for SegmentDescriptorRegister64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let limit = self.limit;
        let base_address = self.base_address;
        f.debug_struct("SegmentDescriptorRegister64")
            .field("limit", &limit)
            .field("base_address", &base_address)
            .finish()
    }
}

/// 64-bit IDT Interrupt Gate Descriptor (16 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct SegmentDescriptorInterruptGate64 {
    pub offset_low: u16,
    pub segment_selector: u16,
    pub flags: u32,
    pub offset_high: u32,
    pub reserved: u32,
}

impl SegmentDescriptorInterruptGate64 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            offset_low: 0,
            segment_selector: 0,
            flags: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    /// `[Bits 2:0]` Index into the TSS Interrupt Stack Table (`IST`).
    #[inline]
    pub const fn ist(self) -> u8 {
        (self.flags & 0x07) as u8
    }

    /// Sets `[Bits 2:0]` (`IST`).
    #[inline]
    pub const fn set_ist(&mut self, value: u8) {
        self.flags = (self.flags & !0x07) | ((value as u32) & 0x07);
    }

    /// `[Bits 11:8]` Gate type (e.g. [`SEGMENT_DESCRIPTOR_TYPE_INTERRUPT_GATE`]).
    #[inline]
    pub const fn gate_type(self) -> u8 {
        ((self.flags >> 8) & 0x0F) as u8
    }

    /// Sets `[Bits 11:8]` (`gate_type`).
    #[inline]
    pub const fn set_gate_type(&mut self, value: u8) {
        self.flags = (self.flags & !(0x0F << 8)) | (((value as u32) & 0x0F) << 8);
    }

    /// `[Bits 14:13]` Descriptor privilege level (`DPL`).
    #[inline]
    pub const fn dpl(self) -> u8 {
        ((self.flags >> 13) & 0x03) as u8
    }

    /// Sets `[Bits 14:13]` (`DPL`).
    #[inline]
    pub const fn set_dpl(&mut self, value: u8) {
        self.flags = (self.flags & !(0x03 << 13)) | (((value as u32) & 0x03) << 13);
    }

    /// `[Bit 15]` Segment present flag.
    #[inline]
    pub const fn present(self) -> bool {
        ((self.flags >> 15) & 1) != 0
    }

    /// Sets `[Bit 15]` (`present`).
    #[inline]
    pub const fn set_present(&mut self, value: bool) {
        let mask = 1u32 << 15;
        if value {
            self.flags |= mask;
        } else {
            self.flags &= !mask;
        }
    }

    /// `[Bits 31:16]` Middle 16 bits of the handler entry point (`[31:16]`).
    #[inline]
    pub const fn offset_middle(self) -> u16 {
        ((self.flags >> 16) & 0xFFFF) as u16
    }

    /// Sets `[Bits 31:16]` (`offset_middle`).
    #[inline]
    pub const fn set_offset_middle(&mut self, value: u16) {
        self.flags = (self.flags & 0x0000_FFFF) | ((value as u32) << 16);
    }

    /// Reassembles the full 64-bit interrupt handler virtual address from
    /// `offset_low`, `offset_middle`, and `offset_high`.
    #[inline]
    pub const fn handler_address(self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_middle() as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }

    /// Splits a 64-bit interrupt handler virtual address across
    /// `offset_low`, `offset_middle`, and `offset_high`.
    #[inline]
    pub const fn set_handler_address(&mut self, addr: u64) {
        self.offset_low = (addr & 0xFFFF) as u16;
        self.set_offset_middle(((addr >> 16) & 0xFFFF) as u16);
        self.offset_high = (addr >> 32) as u32;
    }
}

/// 16-bit x86-64 Segment Selector.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct SegmentSelector(pub u16);

impl_bitfield_wrapper!(SegmentSelector, u16);

impl SegmentSelector {
    bitfield_bits!(rpl, set_rpl, 0, 2, u8, u16);
    bitfield_bool!(table, set_table, 2, u16);
    bitfield_bits!(index, set_index, 3, 13, u16, u16);

    /// Constructs a GDT ring-0 segment selector from a 13-bit descriptor table index.
    #[inline]
    pub const fn from_index(index: u16) -> Self {
        let mut sel = Self::new();
        sel.set_index(index);
        sel
    }
}

const _: () = {
    assert!(size_of::<SegmentDescriptorRegister64>() == 10);
    assert!(align_of::<SegmentDescriptorRegister64>() == 1);
    assert!(offset_of!(SegmentDescriptorRegister64, limit) == 0);
    assert!(offset_of!(SegmentDescriptorRegister64, base_address) == 2);

    assert!(size_of::<SegmentDescriptorInterruptGate64>() == 16);
    assert!(align_of::<SegmentDescriptorInterruptGate64>() == 4);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, offset_low) == 0);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, segment_selector) == 2);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, flags) == 4);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, offset_high) == 8);
    assert!(offset_of!(SegmentDescriptorInterruptGate64, reserved) == 12);

    assert!(size_of::<SegmentSelector>() == 2);
    assert!(align_of::<SegmentSelector>() == 2);
};
