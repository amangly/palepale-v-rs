//! xAPIC / x2APIC register bitfields, constants, and enumerations.
//!
//! Reference source: `reference-hyper-reV/vendor/apic/src/apic_def.h`.

use core::mem::{align_of, offset_of, size_of};

/// IA32_APIC_BASE MSR index (Intel SDM Vol. 3 §12.4.4).
pub const BASE_MSR: u32 = 0x1B;

/// Default local APIC base physical frame number (`0xFEE0_0000 >> 12`).
pub const DEFAULT_APIC_PFN: u64 = 0xFEE00;

/// APIC software enable bit in the Spurious Interrupt Vector Register (SVR bit 8).
pub const SVR_ENABLE_BIT: u32 = 1 << 8;

/// Default spurious interrupt vector matching C++ `software_enable(0xFF)`.
pub const DEFAULT_SPURIOUS_VECTOR: u8 = 0xFF;

/// APIC register identifier encoding its xAPIC MMIO offset and x2APIC MSR index.
///
/// The inner offset is private and validated to lie within the 4 KiB local APIC
/// register page (`< 0x1000`) on a 16-byte boundary (`offset % 0x10 == 0`), which
/// guarantees that xAPIC MMIO offsets stay in-bounds and 4-byte aligned, and that
/// x2APIC MSR indices (`0x800 + offset / 0x10`) stay within `0x800..=0x8FF`.
///
/// ```compile_fail,E0423
/// use apic::Field;
/// let _bad = Field(0x1004);
/// ```
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Field(u16);

impl Field {
    /// Creates a validated register `Field` from its xAPIC MMIO byte offset.
    ///
    /// Returns `None` if `xapic_offset >= 0x1000` or is not 16-byte aligned.
    #[inline]
    pub const fn try_new(xapic_offset: u16) -> Option<Self> {
        if xapic_offset < 0x1000 && (xapic_offset & 0xF) == 0 {
            Some(Self(xapic_offset))
        } else {
            None
        }
    }

    /// Creates a validated register `Field` from its xAPIC MMIO byte offset.
    ///
    /// # Panics
    /// Panics (or fails evaluation in `const` contexts) if `xapic_offset >= 0x1000`
    /// or `xapic_offset` is not 16-byte aligned (`xapic_offset & 0xF != 0`).
    ///
    /// ```compile_fail,E0080
    /// use apic::Field;
    /// const OOB: Field = Field::new(0x1000);
    /// ```
    ///
    /// ```compile_fail,E0080
    /// use apic::Field;
    /// const UNALIGNED: Field = Field::new(0x004);
    /// ```
    #[inline]
    pub const fn new(xapic_offset: u16) -> Self {
        match Self::try_new(xapic_offset) {
            Some(field) => field,
            None => panic!("APIC register offset must be < 0x1000 and 16-byte aligned"),
        }
    }

    /// Returns the xAPIC MMIO byte offset (`0x000..=0xFF0`, 16-byte aligned).
    #[inline]
    pub const fn xapic(self) -> u16 {
        self.0
    }

    /// Returns the corresponding x2APIC MSR address (`0x800 + offset / 0x10`, in `0x800..=0x8FF`).
    #[inline]
    pub const fn x2apic(self) -> u32 {
        0x800 + (self.0 as u32 / 0x10)
    }
}

pub const APIC_ID_REG: Field = Field::new(0x020);
pub const EOI_REG: Field = Field::new(0x0B0);
pub const SVR_REG: Field = Field::new(0x0F0);
pub const ICR_REG: Field = Field::new(0x300);
pub const LVT_TIMER_REG: Field = Field::new(0x320);
pub const LVT_LINT0_REG: Field = Field::new(0x350);
pub const LVT_LINT1_REG: Field = Field::new(0x360);
pub const INITIAL_COUNT_REG: Field = Field::new(0x380);
pub const CURRENT_COUNT_REG: Field = Field::new(0x390);
pub const DIVIDE_CONFIG_REG: Field = Field::new(0x3E0);

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IcrDeliveryMode {
    Fixed = 0b000,
    LowestPriority = 0b001,
    Smi = 0b010,
    Nmi = 0b100,
    Init = 0b101,
    StartUp = 0b110,
}

impl TryFrom<u32> for IcrDeliveryMode {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b000 => Ok(Self::Fixed),
            0b001 => Ok(Self::LowestPriority),
            0b010 => Ok(Self::Smi),
            0b100 => Ok(Self::Nmi),
            0b101 => Ok(Self::Init),
            0b110 => Ok(Self::StartUp),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IcrDestinationMode {
    Physical = 0b0,
    Logical = 0b1,
}

impl TryFrom<u32> for IcrDestinationMode {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b0 => Ok(Self::Physical),
            0b1 => Ok(Self::Logical),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IcrDeliveryStatus {
    Idle = 0b0,
    SendPending = 0b1,
}

impl TryFrom<u32> for IcrDeliveryStatus {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b0 => Ok(Self::Idle),
            0b1 => Ok(Self::SendPending),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IcrLevel {
    DeAssert = 0b0,
    Assert = 0b1,
}

impl TryFrom<u32> for IcrLevel {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b0 => Ok(Self::DeAssert),
            0b1 => Ok(Self::Assert),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IcrTriggerMode {
    Edge = 0b0,
    Level = 0b1,
}

impl TryFrom<u32> for IcrTriggerMode {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b0 => Ok(Self::Edge),
            0b1 => Ok(Self::Level),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IcrDestinationShorthand {
    NoShorthand = 0b00,
    Self_ = 0b01,
    AllIncludingSelf = 0b10,
    AllButSelf = 0b11,
}

impl TryFrom<u32> for IcrDestinationShorthand {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b00 => Ok(Self::NoShorthand),
            0b01 => Ok(Self::Self_),
            0b10 => Ok(Self::AllIncludingSelf),
            0b11 => Ok(Self::AllButSelf),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerMode {
    OneShot = 0b00,
    Periodic = 0b01,
}

impl TryFrom<u32> for TimerMode {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b00 => Ok(Self::OneShot),
            0b01 => Ok(Self::Periodic),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LvtDeliveryMode {
    Fixed = 0b000,
    Smi = 0b010,
    Nmi = 0b100,
    Init = 0b101,
    ExtInt = 0b111,
}

impl TryFrom<u32> for LvtDeliveryMode {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b000 => Ok(Self::Fixed),
            0b010 => Ok(Self::Smi),
            0b100 => Ok(Self::Nmi),
            0b101 => Ok(Self::Init),
            0b111 => Ok(Self::ExtInt),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LvtPinPolarity {
    ActiveHigh = 0b0,
    ActiveLow = 0b1,
}

impl TryFrom<u32> for LvtPinPolarity {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b0 => Ok(Self::ActiveHigh),
            0b1 => Ok(Self::ActiveLow),
            other => Err(other),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LvtTriggerMode {
    Edge = 0b0,
    Level = 0b1,
}

impl TryFrom<u32> for LvtTriggerMode {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b0 => Ok(Self::Edge),
            0b1 => Ok(Self::Level),
            other => Err(other),
        }
    }
}

/// Intel SDM Vol. 3 §11.5.4 Table 11-10: bits 3, 1, 0 concatenated (bit 2 is reserved).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerDivide {
    By2 = 0b0000,
    By4 = 0b0001,
    By8 = 0b0010,
    By16 = 0b0011,
    By32 = 0b1000,
    By64 = 0b1001,
    By128 = 0b1010,
    By1 = 0b1011,
}

impl TryFrom<u32> for TimerDivide {
    type Error = u32;

    #[inline]
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0b0000 => Ok(Self::By2),
            0b0001 => Ok(Self::By4),
            0b0010 => Ok(Self::By8),
            0b0011 => Ok(Self::By16),
            0b1000 => Ok(Self::By32),
            0b1001 => Ok(Self::By64),
            0b1010 => Ok(Self::By128),
            0b1011 => Ok(Self::By1),
            other => Err(other),
        }
    }
}

/// Low 32 bits of the Interrupt Command Register (Intel SDM Vol. 3 §12.6.1).
///
/// Layout (LSB-first):
/// - `[7:0]`   `vector`
/// - `[10:8]`  `delivery_mode`
/// - `[11]`    `destination_mode`
/// - `[12]`    `delivery_status`
/// - `[13]`    reserved
/// - `[14]`    `level`
/// - `[15]`    `trigger_mode`
/// - `[17:16]` reserved
/// - `[19:18]` `destination_shorthand`
/// - `[31:20]` reserved
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IcrLow(pub u32);

impl IcrLow {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn vector(self) -> u8 {
        (self.0 & 0xFF) as u8
    }

    #[inline]
    pub const fn set_vector(&mut self, vector: u8) {
        self.0 = (self.0 & !0xFF) | (vector as u32);
    }

    #[inline]
    pub const fn delivery_mode_raw(self) -> u32 {
        (self.0 >> 8) & 0b111
    }

    #[inline]
    pub fn delivery_mode(self) -> Result<IcrDeliveryMode, u32> {
        IcrDeliveryMode::try_from(self.delivery_mode_raw())
    }

    #[inline]
    pub const fn set_delivery_mode(&mut self, mode: IcrDeliveryMode) {
        self.0 = (self.0 & !(0b111 << 8)) | (((mode as u32) & 0b111) << 8);
    }

    #[inline]
    pub const fn destination_mode(self) -> IcrDestinationMode {
        if ((self.0 >> 11) & 1) == 0 {
            IcrDestinationMode::Physical
        } else {
            IcrDestinationMode::Logical
        }
    }

    #[inline]
    pub const fn set_destination_mode(&mut self, mode: IcrDestinationMode) {
        self.0 = (self.0 & !(1 << 11)) | (((mode as u32) & 1) << 11);
    }

    #[inline]
    pub const fn delivery_status(self) -> IcrDeliveryStatus {
        if ((self.0 >> 12) & 1) == 0 {
            IcrDeliveryStatus::Idle
        } else {
            IcrDeliveryStatus::SendPending
        }
    }

    #[inline]
    pub const fn set_delivery_status(&mut self, status: IcrDeliveryStatus) {
        self.0 = (self.0 & !(1 << 12)) | (((status as u32) & 1) << 12);
    }

    #[inline]
    pub const fn level(self) -> IcrLevel {
        if ((self.0 >> 14) & 1) == 0 {
            IcrLevel::DeAssert
        } else {
            IcrLevel::Assert
        }
    }

    #[inline]
    pub const fn set_level(&mut self, level: IcrLevel) {
        self.0 = (self.0 & !(1 << 14)) | (((level as u32) & 1) << 14);
    }

    #[inline]
    pub const fn trigger_mode(self) -> IcrTriggerMode {
        if ((self.0 >> 15) & 1) == 0 {
            IcrTriggerMode::Edge
        } else {
            IcrTriggerMode::Level
        }
    }

    #[inline]
    pub const fn set_trigger_mode(&mut self, mode: IcrTriggerMode) {
        self.0 = (self.0 & !(1 << 15)) | (((mode as u32) & 1) << 15);
    }

    #[inline]
    pub const fn destination_shorthand(self) -> IcrDestinationShorthand {
        match (self.0 >> 18) & 0b11 {
            0b00 => IcrDestinationShorthand::NoShorthand,
            0b01 => IcrDestinationShorthand::Self_,
            0b10 => IcrDestinationShorthand::AllIncludingSelf,
            _ => IcrDestinationShorthand::AllButSelf,
        }
    }

    #[inline]
    pub const fn set_destination_shorthand(&mut self, shorthand: IcrDestinationShorthand) {
        self.0 = (self.0 & !(0b11 << 18)) | (((shorthand as u32) & 0b11) << 18);
    }
}

/// High 32 bits of the Interrupt Command Register (Intel SDM Vol. 3 §12.6.1).
///
/// - xAPIC: `[31:24]` destination field (`[23:0]` reserved)
/// - x2APIC: `[31:0]` destination field
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IcrHigh(pub u32);

impl IcrHigh {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn xapic_destination(self) -> u8 {
        ((self.0 >> 24) & 0xFF) as u8
    }

    #[inline]
    pub const fn set_xapic_destination(&mut self, destination: u8) {
        self.0 = (self.0 & 0x00FF_FFFF) | ((destination as u32) << 24);
    }

    #[inline]
    pub const fn x2apic_destination(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn set_x2apic_destination(&mut self, destination: u32) {
        self.0 = destination;
    }
}

/// Full 64-bit Interrupt Command Register combining `IcrLow` (bits `[31:0]`) and `IcrHigh` (bits `[63:32]`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Icr(pub u64);

impl Icr {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_parts(low: IcrLow, high: IcrHigh) -> Self {
        Self((low.0 as u64) | ((high.0 as u64) << 32))
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn low(self) -> IcrLow {
        IcrLow(self.0 as u32)
    }

    #[inline]
    pub const fn high(self) -> IcrHigh {
        IcrHigh((self.0 >> 32) as u32)
    }

    #[inline]
    pub const fn set_low(&mut self, low: IcrLow) {
        self.0 = (self.0 & 0xFFFF_FFFF_0000_0000) | (low.0 as u64);
    }

    #[inline]
    pub const fn set_high(&mut self, high: IcrHigh) {
        self.0 = (self.0 & 0x0000_0000_FFFF_FFFF) | ((high.0 as u64) << 32);
    }
}

/// Local Vector Table Timer Register (Intel SDM Vol. 3 §11.5.1).
///
/// Layout (LSB-first):
/// - `[7:0]`   `vector`
/// - `[11:8]`  reserved
/// - `[12]`    `delivery_status`
/// - `[15:13]` reserved
/// - `[16]`    `mask`
/// - `[18:17]` `mode`
/// - `[31:19]` reserved
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LvtTimer(pub u32);

impl LvtTimer {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn vector(self) -> u8 {
        (self.0 & 0xFF) as u8
    }

    #[inline]
    pub const fn set_vector(&mut self, vector: u8) {
        self.0 = (self.0 & !0xFF) | (vector as u32);
    }

    #[inline]
    pub const fn delivery_status(self) -> bool {
        ((self.0 >> 12) & 1) != 0
    }

    #[inline]
    pub const fn set_delivery_status(&mut self, pending: bool) {
        self.0 = (self.0 & !(1 << 12)) | ((pending as u32) << 12);
    }

    #[inline]
    pub const fn is_masked(self) -> bool {
        ((self.0 >> 16) & 1) != 0
    }

    #[inline]
    pub const fn set_masked(&mut self, masked: bool) {
        self.0 = (self.0 & !(1 << 16)) | ((masked as u32) << 16);
    }

    #[inline]
    pub const fn mode_raw(self) -> u32 {
        (self.0 >> 17) & 0b11
    }

    #[inline]
    pub fn mode(self) -> Result<TimerMode, u32> {
        TimerMode::try_from(self.mode_raw())
    }

    #[inline]
    pub const fn set_mode(&mut self, mode: TimerMode) {
        self.0 = (self.0 & !(0b11 << 17)) | (((mode as u32) & 0b11) << 17);
    }
}

/// Local Vector Table LINT0 / LINT1 Register (Intel SDM Vol. 3 §11.5.1).
///
/// Layout (LSB-first):
/// - `[7:0]`   `vector`
/// - `[10:8]`  `delivery_mode`
/// - `[11]`    reserved
/// - `[12]`    `delivery_status`
/// - `[13]`    `pin_polarity`
/// - `[14]`    `remote_irr`
/// - `[15]`    `trigger_mode`
/// - `[16]`    `mask`
/// - `[31:17]` reserved
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LvtLint(pub u32);

impl LvtLint {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn vector(self) -> u8 {
        (self.0 & 0xFF) as u8
    }

    #[inline]
    pub const fn set_vector(&mut self, vector: u8) {
        self.0 = (self.0 & !0xFF) | (vector as u32);
    }

    #[inline]
    pub const fn delivery_mode_raw(self) -> u32 {
        (self.0 >> 8) & 0b111
    }

    #[inline]
    pub fn delivery_mode(self) -> Result<LvtDeliveryMode, u32> {
        LvtDeliveryMode::try_from(self.delivery_mode_raw())
    }

    #[inline]
    pub const fn set_delivery_mode(&mut self, mode: LvtDeliveryMode) {
        self.0 = (self.0 & !(0b111 << 8)) | (((mode as u32) & 0b111) << 8);
    }

    #[inline]
    pub const fn delivery_status(self) -> bool {
        ((self.0 >> 12) & 1) != 0
    }

    #[inline]
    pub const fn set_delivery_status(&mut self, pending: bool) {
        self.0 = (self.0 & !(1 << 12)) | ((pending as u32) << 12);
    }

    #[inline]
    pub const fn pin_polarity(self) -> LvtPinPolarity {
        if ((self.0 >> 13) & 1) == 0 {
            LvtPinPolarity::ActiveHigh
        } else {
            LvtPinPolarity::ActiveLow
        }
    }

    #[inline]
    pub const fn set_pin_polarity(&mut self, polarity: LvtPinPolarity) {
        self.0 = (self.0 & !(1 << 13)) | (((polarity as u32) & 1) << 13);
    }

    #[inline]
    pub const fn remote_irr(self) -> bool {
        ((self.0 >> 14) & 1) != 0
    }

    #[inline]
    pub const fn set_remote_irr(&mut self, irr: bool) {
        self.0 = (self.0 & !(1 << 14)) | ((irr as u32) << 14);
    }

    #[inline]
    pub const fn trigger_mode(self) -> LvtTriggerMode {
        if ((self.0 >> 15) & 1) == 0 {
            LvtTriggerMode::Edge
        } else {
            LvtTriggerMode::Level
        }
    }

    #[inline]
    pub const fn set_trigger_mode(&mut self, mode: LvtTriggerMode) {
        self.0 = (self.0 & !(1 << 15)) | (((mode as u32) & 1) << 15);
    }

    #[inline]
    pub const fn is_masked(self) -> bool {
        ((self.0 >> 16) & 1) != 0
    }

    #[inline]
    pub const fn set_masked(&mut self, masked: bool) {
        self.0 = (self.0 & !(1 << 16)) | ((masked as u32) << 16);
    }
}

/// APIC Timer Divide Configuration Register (Intel SDM Vol. 3 §11.5.4).
///
/// Layout (LSB-first):
/// - `[1:0]`   `divide_low`
/// - `[2]`     reserved (always 0)
/// - `[3]`     `divide_high`
/// - `[31:4]`  reserved
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DivideConfig(pub u32);

impl DivideConfig {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_divide(divide: TimerDivide) -> Self {
        let raw = divide as u32;
        let mut dcr = Self::new();
        dcr.set_divide_low(raw & 0b11);
        dcr.set_divide_high((raw >> 3) & 0b1);
        dcr
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn divide_low(self) -> u32 {
        self.0 & 0b11
    }

    #[inline]
    pub const fn set_divide_low(&mut self, low: u32) {
        self.0 = (self.0 & !0b11) | (low & 0b11);
    }

    #[inline]
    pub const fn divide_high(self) -> u32 {
        (self.0 >> 3) & 0b1
    }

    #[inline]
    pub const fn set_divide_high(&mut self, high: u32) {
        self.0 = (self.0 & !(1 << 3)) | ((high & 0b1) << 3);
    }

    #[inline]
    pub fn divide(self) -> Result<TimerDivide, u32> {
        let encoded = (self.divide_high() << 3) | self.divide_low();
        TimerDivide::try_from(encoded)
    }
}

/// `IA32_APIC_BASE` MSR (`0x1B`) layout (Intel SDM Vol. 3 §12.4.4).
///
/// Layout (LSB-first):
/// - `[7:0]`   reserved
/// - `[8]`     `is_boot_strap_processor`
/// - `[9]`     reserved
/// - `[10]`    `is_x2apic`
/// - `[11]`    `is_apic_globally_enabled`
/// - `[35:12]` `apic_pfn` (24-bit PFN; shift left by 12 for physical base address)
/// - `[63:36]` reserved
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Base(pub u64);

impl Base {
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_boot_strap_processor(self) -> bool {
        ((self.0 >> 8) & 1) != 0
    }

    #[inline]
    pub const fn set_boot_strap_processor(&mut self, bsp: bool) {
        self.0 = (self.0 & !(1u64 << 8)) | ((bsp as u64) << 8);
    }

    #[inline]
    pub const fn is_x2apic(self) -> bool {
        ((self.0 >> 10) & 1) != 0
    }

    #[inline]
    pub const fn set_x2apic(&mut self, x2apic: bool) {
        self.0 = (self.0 & !(1u64 << 10)) | ((x2apic as u64) << 10);
    }

    #[inline]
    pub const fn is_apic_globally_enabled(self) -> bool {
        ((self.0 >> 11) & 1) != 0
    }

    #[inline]
    pub const fn set_apic_globally_enabled(&mut self, enabled: bool) {
        self.0 = (self.0 & !(1u64 << 11)) | ((enabled as u64) << 11);
    }

    #[inline]
    pub const fn apic_pfn(self) -> u64 {
        (self.0 >> 12) & 0xFF_FFFF
    }

    #[inline]
    pub const fn set_apic_pfn(&mut self, pfn: u64) {
        self.0 = (self.0 & !(0xFF_FFFFu64 << 12)) | ((pfn & 0xFF_FFFF) << 12);
    }

    #[inline]
    pub const fn apic_physical_address(self) -> u64 {
        self.apic_pfn() << 12
    }
}

/// `CPUID` leaf `0x01` output registers (`eax`, `ebx`, `ecx`, `edx`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cpuid01 {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

impl Cpuid01 {
    /// Initial 8-bit xAPIC ID (`CPUID.01H:EBX[31:24]`).
    #[inline]
    pub const fn initial_apic_id(self) -> u8 {
        ((self.ebx >> 24) & 0xFF) as u8
    }

    /// x2APIC feature flag (`CPUID.01H:ECX[21]`).
    #[inline]
    pub const fn x2apic_supported(self) -> bool {
        ((self.ecx >> 21) & 1) != 0
    }
}

// Compile-time ABI & layout assertions for all register wrappers and enums.
const _: () = {
    assert!(size_of::<IcrDeliveryMode>() == 4);
    assert!(size_of::<IcrDestinationMode>() == 4);
    assert!(size_of::<IcrDeliveryStatus>() == 4);
    assert!(size_of::<IcrLevel>() == 4);
    assert!(size_of::<IcrTriggerMode>() == 4);
    assert!(size_of::<IcrDestinationShorthand>() == 4);
    assert!(size_of::<TimerMode>() == 4);
    assert!(size_of::<LvtDeliveryMode>() == 4);
    assert!(size_of::<LvtPinPolarity>() == 4);
    assert!(size_of::<LvtTriggerMode>() == 4);
    assert!(size_of::<TimerDivide>() == 4);

    assert!(size_of::<IcrLow>() == 4);
    assert!(size_of::<IcrHigh>() == 4);
    assert!(size_of::<Icr>() == 8);
    assert!(size_of::<LvtTimer>() == 4);
    assert!(size_of::<LvtLint>() == 4);
    assert!(size_of::<DivideConfig>() == 4);
    assert!(size_of::<Base>() == 8);
    assert!(size_of::<Field>() == 2);

    assert!(size_of::<Cpuid01>() == 16);
    assert!(align_of::<Cpuid01>() == 4);
    assert!(offset_of!(Cpuid01, eax) == 0);
    assert!(offset_of!(Cpuid01, ebx) == 4);
    assert!(offset_of!(Cpuid01, ecx) == 8);
    assert!(offset_of!(Cpuid01, edx) == 12);
};
