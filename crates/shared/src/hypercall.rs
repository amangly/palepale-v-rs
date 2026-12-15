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
    MemRead = 11,
    MemWrite = 12,
}

impl HcType {
    pub const fn from_raw(value: u64) -> Option<Self> {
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
            11 => Some(Self::MemRead),
            12 => Some(Self::MemWrite),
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

/// Maximum byte length permitted for a single `HcType::MemRead` or `HcType::MemWrite` request.
pub const MAX_MEM_OP_LEN: u64 = 64 * 1024;
/// Request flag selecting physical-address (`target_addr` as GPA) mode instead of virtual-address mode.
pub const MEM_OP_FLAG_PHYSICAL: u64 = 1 << 0;
/// Bitmask of all defined `MemOpRequest::flags` bits.
pub const MEM_OP_FLAG_MASK: u64 = MEM_OP_FLAG_PHYSICAL;

/// Bitmask extracting the 16-bit `HcMemStatus` field from `MemOpResponse`.
pub const MEM_OP_RESP_STATUS_MASK: u64 = 0xFFFF;
/// Bit 31 set by the hypervisor in `MemOpResponse` to distinguish handled responses from raw `CPUID` leaf 0.
pub const MEM_OP_RESP_ACK_BIT: u64 = 1 << 31;
/// Bit shift of the 32-bit `bytes_transferred` field in `MemOpResponse`.
pub const MEM_OP_RESP_BYTES_SHIFT: u32 = 32;

/// Register argument payload for `HcType::MemRead` and `HcType::MemWrite` (`args[0..5]` / `rdx..r11`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemOpRequest {
    pub target_cr3: u64,
    pub target_addr: u64,
    pub buf_va: u64,
    pub len: u64,
    pub flags: u64,
}

impl MemOpRequest {
    pub const fn to_args(self) -> [u64; 5] {
        [
            self.target_cr3,
            self.target_addr,
            self.buf_va,
            self.len,
            self.flags,
        ]
    }

    pub const fn from_args(args: [u64; 5]) -> Self {
        Self {
            target_cr3: args[0],
            target_addr: args[1],
            buf_va: args[2],
            len: args[3],
            flags: args[4],
        }
    }
}

/// Status code returned in bits `[15:0]` of `MemOpResponse`.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HcMemStatus {
    Ok = 0,
    InvalidAddress = 1,
    InvalidLength = 2,
    TargetTranslationFailed = 3,
    BufferTranslationFailed = 4,
    InvalidFlags = 5,
}

impl HcMemStatus {
    pub const fn from_raw(value: u16) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidAddress),
            2 => Some(Self::InvalidLength),
            3 => Some(Self::TargetTranslationFailed),
            4 => Some(Self::BufferTranslationFailed),
            5 => Some(Self::InvalidFlags),
            _ => None,
        }
    }
}

impl TryFrom<u16> for HcMemStatus {
    type Error = u16;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::from_raw(value).ok_or(value)
    }
}

/// Packed 64-bit memory hypercall response: bits `[15:0]` = `HcMemStatus`, bits `[30:16]` = 0,
/// bit `31` = hypervisor ACK bit, bits `[63:32]` = `bytes_transferred`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemOpResponse(pub u64);

impl MemOpResponse {
    pub const fn new(status: HcMemStatus, bytes: u32) -> Self {
        Self(
            ((bytes as u64) << MEM_OP_RESP_BYTES_SHIFT)
                | MEM_OP_RESP_ACK_BIT
                | ((status as u64) & MEM_OP_RESP_STATUS_MASK),
        )
    }

    pub const fn from_raw(val: u64) -> Self {
        Self(val)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn is_acknowledged(self) -> bool {
        (self.0 & MEM_OP_RESP_ACK_BIT) != 0
    }

    /// Returns the decoded `HcMemStatus` when `is_acknowledged()` is `true` and bits `[15:0]`
    /// hold a known discriminant, or `None` otherwise.
    pub const fn status(self) -> Option<HcMemStatus> {
        if !self.is_acknowledged() {
            return None;
        }
        HcMemStatus::from_raw((self.0 & MEM_OP_RESP_STATUS_MASK) as u16)
    }

    pub const fn bytes_transferred(self) -> u32 {
        (self.0 >> MEM_OP_RESP_BYTES_SHIFT) as u32
    }
}

const _: () = assert!(ALLOWED_KEY == 0x08A3_B55C_7927);
const _: () = assert!(ALLOWED_KEY <= KEY_MASK);
const _: () = assert!(size_of::<HcType>() == 8);
const _: () = assert!(align_of::<HcType>() == 8);
const _: () = assert!(HcType::MemRead as u64 == 11);
const _: () = assert!(HcType::MemWrite as u64 == 12);
const _: () = assert!(size_of::<HcInfo>() == 8);
const _: () = assert!(align_of::<HcInfo>() == 8);
const _: () = assert!(size_of::<HcParams>() == 48);
const _: () = assert!(align_of::<HcParams>() == 8);
const _: () = assert!(offset_of!(HcParams, info) == 0);
const _: () = assert!(offset_of!(HcParams, args) == 8);

const _: () = assert!(MAX_MEM_OP_LEN == 64 * 1024);
const _: () = assert!(MAX_MEM_OP_LEN <= u32::MAX as u64);
const _: () = assert!(MEM_OP_FLAG_PHYSICAL == 1);
const _: () = assert!(MEM_OP_FLAG_MASK == MEM_OP_FLAG_PHYSICAL);
const _: () = assert!((MEM_OP_RESP_STATUS_MASK & MEM_OP_RESP_ACK_BIT) == 0);
const _: () = assert!((MEM_OP_RESP_ACK_BIT >> MEM_OP_RESP_BYTES_SHIFT) == 0);

const _: () = assert!(size_of::<MemOpRequest>() == 40);
const _: () = assert!(align_of::<MemOpRequest>() == 8);
const _: () = assert!(offset_of!(MemOpRequest, target_cr3) == 0);
const _: () = assert!(offset_of!(MemOpRequest, target_addr) == 8);
const _: () = assert!(offset_of!(MemOpRequest, buf_va) == 16);
const _: () = assert!(offset_of!(MemOpRequest, len) == 24);
const _: () = assert!(offset_of!(MemOpRequest, flags) == 32);

const _: () = assert!(size_of::<HcMemStatus>() == 2);
const _: () = assert!(align_of::<HcMemStatus>() == 2);
const _: () = assert!(HcMemStatus::Ok as u16 == 0);
const _: () = assert!(HcMemStatus::InvalidAddress as u16 == 1);
const _: () = assert!(HcMemStatus::InvalidLength as u16 == 2);
const _: () = assert!(HcMemStatus::TargetTranslationFailed as u16 == 3);
const _: () = assert!(HcMemStatus::BufferTranslationFailed as u16 == 4);
const _: () = assert!(HcMemStatus::InvalidFlags as u16 == 5);

const _: () = assert!(size_of::<MemOpResponse>() == 8);
const _: () = assert!(align_of::<MemOpResponse>() == 8);

const _: () = {
    let info_r = HcInfo::new(HcType::MemRead, ALLOWED_KEY);
    assert!(info_r.is_valid_key());
    assert!(matches!(info_r.hc_type(), Some(HcType::MemRead)));

    let info_w = HcInfo::new(HcType::MemWrite, ALLOWED_KEY);
    assert!(info_w.is_valid_key());
    assert!(matches!(info_w.hc_type(), Some(HcType::MemWrite)));

    let req = MemOpRequest {
        target_cr3: 0x1000,
        target_addr: 0x2000,
        buf_va: 0x3000,
        len: MAX_MEM_OP_LEN,
        flags: MEM_OP_FLAG_PHYSICAL,
    };
    let rt = MemOpRequest::from_args(req.to_args());
    assert!(rt.target_cr3 == 0x1000);
    assert!(rt.target_addr == 0x2000);
    assert!(rt.buf_va == 0x3000);
    assert!(rt.len == MAX_MEM_OP_LEN);
    assert!(rt.flags == MEM_OP_FLAG_PHYSICAL);

    let ok = MemOpResponse::new(HcMemStatus::Ok, 4096);
    assert!(ok.is_acknowledged());
    assert!(matches!(ok.status(), Some(HcMemStatus::Ok)));
    assert!(ok.bytes_transferred() == 4096);
    assert!(ok.raw() == ((4096u64 << MEM_OP_RESP_BYTES_SHIFT) | MEM_OP_RESP_ACK_BIT));

    let err = MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0x1234);
    assert!(err.is_acknowledged());
    assert!(matches!(
        err.status(),
        Some(HcMemStatus::TargetTranslationFailed)
    ));
    assert!(err.bytes_transferred() == 0x1234);

    let unacked = MemOpResponse::from_raw(0x20);
    assert!(!unacked.is_acknowledged());
    assert!(unacked.status().is_none());
};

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

        assert_eq!(MAX_MEM_OP_LEN, 64 * 1024);
        assert_eq!(MEM_OP_FLAG_PHYSICAL, 1 << 0);
        assert_eq!(MEM_OP_FLAG_MASK, MEM_OP_FLAG_PHYSICAL);
        assert_eq!(MEM_OP_RESP_STATUS_MASK, 0xFFFF);
        assert_eq!(MEM_OP_RESP_ACK_BIT, 1 << 31);
        assert_eq!(MEM_OP_RESP_BYTES_SHIFT, 32);

        assert_eq!(size_of::<MemOpRequest>(), 40);
        assert_eq!(align_of::<MemOpRequest>(), 8);
        assert_eq!(offset_of!(MemOpRequest, target_cr3), 0);
        assert_eq!(offset_of!(MemOpRequest, target_addr), 8);
        assert_eq!(offset_of!(MemOpRequest, buf_va), 16);
        assert_eq!(offset_of!(MemOpRequest, len), 24);
        assert_eq!(offset_of!(MemOpRequest, flags), 32);

        assert_eq!(size_of::<HcMemStatus>(), 2);
        assert_eq!(align_of::<HcMemStatus>(), 2);
        assert_eq!(size_of::<MemOpResponse>(), 8);
        assert_eq!(align_of::<MemOpResponse>(), 8);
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
            (11, HcType::MemRead),
            (12, HcType::MemWrite),
        ];

        for (raw, expected) in all {
            assert_eq!(expected as u64, raw);
            assert_eq!(HcType::from_raw(raw), Some(expected));
            assert_eq!(HcType::try_from(raw), Ok(expected));
        }

        assert_eq!(HcType::from_raw(13), None);
        assert_eq!(HcType::try_from(13), Err(13));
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

        for hc_type in [HcType::MemRead, HcType::MemWrite] {
            let info = HcInfo::new(hc_type, ALLOWED_KEY);
            assert_eq!(info.hc_type(), Some(hc_type));
            assert_eq!(info.key(), ALLOWED_KEY);
            assert!(info.is_valid_key());
        }

        let wrong_key = HcInfo::new(HcType::Test, ALLOWED_KEY ^ 1);
        assert_eq!(wrong_key.hc_type(), Some(HcType::Test));
        assert_eq!(wrong_key.key(), ALLOWED_KEY ^ 1);
        assert!(!wrong_key.is_valid_key());

        let invalid_type = HcInfo::from_raw((ALLOWED_KEY << 16) | 13);
        assert_eq!(invalid_type.hc_type(), None);
        assert_eq!(invalid_type.key(), ALLOWED_KEY);
        assert!(invalid_type.is_valid_key());

        // Upper 16 bits of key argument are truncated to the 48-bit key field.
        let truncated_key = HcInfo::new(HcType::AddLog, 0xDEAD_0000_0000_0000 | ALLOWED_KEY);
        assert_eq!(truncated_key.key(), ALLOWED_KEY);
        assert_eq!(truncated_key.hc_type(), Some(HcType::AddLog));
        assert!(truncated_key.is_valid_key());
    }

    #[test]
    fn mem_op_request_args_round_trip() {
        assert_eq!(MemOpRequest::default().to_args(), [0; 5]);
        assert_eq!(MemOpRequest::from_args([0; 5]), MemOpRequest::default());

        let req = MemOpRequest {
            target_cr3: 0x0000_0001_2345_0000,
            target_addr: 0xFFFF_F800_1234_5678,
            buf_va: 0x0000_7FF6_ABCD_EF00,
            len: MAX_MEM_OP_LEN,
            flags: MEM_OP_FLAG_PHYSICAL,
        };
        let args = req.to_args();
        assert_eq!(
            args,
            [
                req.target_cr3,
                req.target_addr,
                req.buf_va,
                req.len,
                req.flags,
            ]
        );
        assert_eq!(MemOpRequest::from_args(args), req);
    }

    #[test]
    fn hc_mem_status_discriminants_and_try_from() {
        let all = [
            (0u16, HcMemStatus::Ok),
            (1, HcMemStatus::InvalidAddress),
            (2, HcMemStatus::InvalidLength),
            (3, HcMemStatus::TargetTranslationFailed),
            (4, HcMemStatus::BufferTranslationFailed),
            (5, HcMemStatus::InvalidFlags),
        ];

        for (raw, expected) in all {
            assert_eq!(expected as u16, raw);
            assert_eq!(HcMemStatus::from_raw(raw), Some(expected));
            assert_eq!(HcMemStatus::try_from(raw), Ok(expected));
        }

        assert_eq!(HcMemStatus::from_raw(6), None);
        assert_eq!(HcMemStatus::try_from(6), Err(6));
        assert_eq!(HcMemStatus::try_from(0x20), Err(0x20));
        assert_eq!(HcMemStatus::try_from(u16::MAX), Err(u16::MAX));
    }

    #[test]
    fn mem_op_response_packing_and_ack_bit() {
        let statuses = [
            HcMemStatus::Ok,
            HcMemStatus::InvalidAddress,
            HcMemStatus::InvalidLength,
            HcMemStatus::TargetTranslationFailed,
            HcMemStatus::BufferTranslationFailed,
            HcMemStatus::InvalidFlags,
        ];
        let lengths = [0u32, 1, 4096, MAX_MEM_OP_LEN as u32, u32::MAX];

        for status in statuses {
            for bytes in lengths {
                let resp = MemOpResponse::new(status, bytes);
                let expected_raw = ((bytes as u64) << MEM_OP_RESP_BYTES_SHIFT)
                    | MEM_OP_RESP_ACK_BIT
                    | (status as u64);

                assert_eq!(resp.raw(), expected_raw);
                assert_eq!(MemOpResponse::from_raw(expected_raw), resp);
                assert_eq!(MemOpResponse(expected_raw), resp);
                assert!(resp.is_acknowledged());
                assert_eq!(resp.status(), Some(status));
                assert_eq!(resp.bytes_transferred(), bytes);
                assert_eq!(resp.raw() & 0x7FFF_0000, 0);
            }
        }

        // Acknowledged response with an unknown status discriminant decodes to `None`.
        let unknown_status = MemOpResponse::from_raw(MEM_OP_RESP_ACK_BIT | 6);
        assert!(unknown_status.is_acknowledged());
        assert_eq!(unknown_status.status(), None);
        assert_eq!(unknown_status.bytes_transferred(), 0);

        // Raw CPUID leaf-0 style values (bit 31 clear) must never be treated as acknowledged.
        for cpuid_val in [0x0u64, 0x1, 0x0D, 0x16, 0x20] {
            let resp = MemOpResponse::from_raw(cpuid_val);
            assert!(!resp.is_acknowledged());
            assert_eq!(resp.status(), None);
            assert_eq!(resp.bytes_transferred(), 0);
        }

        // Default zero value and unacknowledged value with non-zero bytes must not be acknowledged.
        let default_resp = MemOpResponse::default();
        assert!(!default_resp.is_acknowledged());
        assert_eq!(default_resp.status(), None);
        assert_eq!(default_resp.bytes_transferred(), 0);

        let missing_ack = MemOpResponse::from_raw(
            (4096u64 << MEM_OP_RESP_BYTES_SHIFT) | (HcMemStatus::Ok as u64),
        );
        assert!(!missing_ack.is_acknowledged());
        assert_eq!(missing_ack.status(), None);
        assert_eq!(missing_ack.bytes_transferred(), 4096);
    }
}
