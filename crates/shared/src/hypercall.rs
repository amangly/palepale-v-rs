//! Hypercall protocol definitions shared between `hyperv-attachment` and `usermode`.
//!
//! Reference source: `reference-hyper-reV/shared/hypercall.hpp`.

use core::mem::{align_of, offset_of, size_of};

pub const ALLOWED_KEY: u64 = 0x08A3_B55C_7927;

const TYPE_MASK: u64 = 0xFFFF;
const KEY_SHIFT: u32 = 16;
const KEY_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HcType {
    Test = 0,
    CurrCr3 = 1,
    PhysMemOp = 2,
    VirtMemOp = 3,
    TranslateVa = 4,
    HookAdd = 5,
    HookRemove = 6,
    HidePage = 7,
    RemHeapSize = 8,
    AddLog = 9,
    FlushLogs = 10,
}

impl HcType {
    const fn from_raw(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::Test),
            1 => Some(Self::CurrCr3),
            2 => Some(Self::PhysMemOp),
            3 => Some(Self::VirtMemOp),
            4 => Some(Self::TranslateVa),
            5 => Some(Self::HookAdd),
            6 => Some(Self::HookRemove),
            7 => Some(Self::HidePage),
            8 => Some(Self::RemHeapSize),
            9 => Some(Self::AddLog),
            10 => Some(Self::FlushLogs),
            _ => None,
        }
    }
}

impl TryFrom<u64> for HcType {
    type Error = u64;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::from_raw(value).ok_or(value)
    }
}

/// Packed 64-bit hypercall descriptor: bits `[15:0]` = `HcType`, bits `[63:16]` = 48-bit key.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HcInfo(pub u64);

impl HcInfo {
    pub const fn new(hc_type: HcType, key: u64) -> Self {
        Self(((key & KEY_MASK) << KEY_SHIFT) | ((hc_type as u64) & TYPE_MASK))
    }

    pub const fn from_raw(val: u64) -> Self {
        Self(val)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn hc_type(self) -> Option<HcType> {
        HcType::from_raw(self.0 & TYPE_MASK)
    }

    pub const fn key(self) -> u64 {
        self.0 >> KEY_SHIFT
    }

    pub const fn is_valid_key(self) -> bool {
        self.key() == ALLOWED_KEY
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HcParams {
    pub info: HcInfo,
    pub args: [u64; 5],
}

const _: () = assert!(ALLOWED_KEY == 0x08A3_B55C_7927);
const _: () = assert!(ALLOWED_KEY <= KEY_MASK);
const _: () = assert!(size_of::<HcType>() == 8);
const _: () = assert!(align_of::<HcType>() == 8);
const _: () = assert!(size_of::<HcInfo>() == 8);
const _: () = assert!(align_of::<HcInfo>() == 8);
const _: () = assert!(size_of::<HcParams>() == 48);
const _: () = assert!(align_of::<HcParams>() == 8);
const _: () = assert!(offset_of!(HcParams, info) == 0);
const _: () = assert!(offset_of!(HcParams, args) == 8);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hypercall_layout_and_constants() {
        assert_eq!(ALLOWED_KEY, 0x08A3_B55C_7927);
        assert_eq!(size_of::<HcType>(), 8);
        assert_eq!(align_of::<HcType>(), 8);
        assert_eq!(size_of::<HcInfo>(), 8);
        assert_eq!(align_of::<HcInfo>(), 8);
        assert_eq!(size_of::<HcParams>(), 48);
        assert_eq!(align_of::<HcParams>(), 8);
        assert_eq!(offset_of!(HcParams, info), 0);
        assert_eq!(offset_of!(HcParams, args), 8);
    }

    #[test]
    fn hc_type_discriminants_and_try_from() {
        let all = [
            (0u64, HcType::Test),
            (1, HcType::CurrCr3),
            (2, HcType::PhysMemOp),
            (3, HcType::VirtMemOp),
            (4, HcType::TranslateVa),
            (5, HcType::HookAdd),
            (6, HcType::HookRemove),
            (7, HcType::HidePage),
            (8, HcType::RemHeapSize),
            (9, HcType::AddLog),
            (10, HcType::FlushLogs),
        ];

        for (raw, expected) in all {
            assert_eq!(expected as u64, raw);
            assert_eq!(HcType::try_from(raw), Ok(expected));
        }

        assert_eq!(HcType::try_from(11), Err(11));
        assert_eq!(HcType::try_from(0xFFFF), Err(0xFFFF));
        assert_eq!(HcType::try_from(u64::MAX), Err(u64::MAX));
    }

    #[test]
    fn hc_info_bitfield_round_trip() {
        let packed = (ALLOWED_KEY << 16) | (HcType::FlushLogs as u64);
        let from_raw = HcInfo::from_raw(packed);
        assert_eq!(from_raw.raw(), packed);
        assert_eq!(from_raw.hc_type(), Some(HcType::FlushLogs));
        assert_eq!(from_raw.key(), ALLOWED_KEY);
        assert!(from_raw.is_valid_key());

        let constructed = HcInfo::new(HcType::FlushLogs, ALLOWED_KEY);
        assert_eq!(constructed, from_raw);
        assert_eq!(constructed.raw(), packed);

        let wrong_key = HcInfo::new(HcType::Test, ALLOWED_KEY ^ 1);
        assert_eq!(wrong_key.hc_type(), Some(HcType::Test));
        assert_eq!(wrong_key.key(), ALLOWED_KEY ^ 1);
        assert!(!wrong_key.is_valid_key());

        let invalid_type = HcInfo::from_raw((ALLOWED_KEY << 16) | 11);
        assert_eq!(invalid_type.hc_type(), None);
        assert_eq!(invalid_type.key(), ALLOWED_KEY);
        assert!(invalid_type.is_valid_key());

        // Upper 16 bits of key argument are truncated to the 48-bit key field.
        let truncated_key = HcInfo::new(HcType::AddLog, 0xDEAD_0000_0000_0000 | ALLOWED_KEY);
        assert_eq!(truncated_key.key(), ALLOWED_KEY);
        assert_eq!(truncated_key.hc_type(), Some(HcType::AddLog));
        assert!(truncated_key.is_valid_key());
    }
}
