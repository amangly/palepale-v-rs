//! Hypercall protocol definitions shared between `hyperv-attachment` and `usermode`.
//!
//! Reference source: `reference-hyper-reV/shared/hypercall.hpp`.

use core::mem::{align_of, offset_of, size_of};

/// Width in bits of the per-boot hypercall authentication key packed in `HcInfo[63:16]`.
pub const HYPERCALL_KEY_BITS: u32 = 48;
/// Bitmask for a valid 48-bit hypercall authentication key (`0x0000_FFFF_FFFF_FFFF`).
pub const HYPERCALL_KEY_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Fixed 64-bit acknowledgement written to `regs.rax` by `HcType::BindSession` (`15`).
///
/// The upper 32 bits (`0x4856_4249`, ASCII `"HVBI"`) are non-zero so raw hardware `CPUID`
/// leaf 0 (which zero-extends 32-bit `EAX` into `RAX`) can never produce a false-positive ACK.
pub const BIND_SESSION_ACK: u64 = 0x4856_4249_4E44_0001;

/// Fixed 64-bit acknowledgement written to `regs.rax` by `HcType::UnbindSession` (`16`).
///
/// The upper 32 bits (`0x4856_554E`, ASCII `"HVUN"`) are non-zero and distinct from
/// [`BIND_SESSION_ACK`] so raw hardware `CPUID` leaf 0 can never produce a false-positive ACK.
pub const UNBIND_SESSION_ACK: u64 = 0x4856_554E_4244_0001;

/// Bitmask extracting the 4 KiB-aligned 48-bit PML4 physical base from a guest `CR3` value
/// (bits `[47:12]`), stripping low 12-bit PCID / PWT / PCD flags and upper bits `[63:48]`.
///
/// Matches `ia32::Cr3::address_of_page_directory` (`36`-bit PFN in `[47:12]`) and 4-level
/// x86-64 physical address bounds (`< 2^48`).
pub const CR3_PAGE_TABLE_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// Normalizes a raw `CR3` register value to its 4 KiB-aligned 48-bit PML4 physical page address
/// (`raw & CR3_PAGE_TABLE_MASK`, matching `ia32::Cr3::address_of_page_directory() << 12`).
#[inline]
pub const fn normalize_cr3(raw: u64) -> u64 {
    raw & CR3_PAGE_TABLE_MASK
}

/// Returns `true` iff `key` is a non-zero 48-bit hypercall authentication key
/// (`1 <= key <= HYPERCALL_KEY_MASK`).
#[inline]
pub const fn is_valid_key_value(key: u64) -> bool {
    key != 0 && (key & !HYPERCALL_KEY_MASK) == 0
}

/// UEFI runtime variable name used to pass the volatile per-boot hypercall key from
/// `uefi-boot` to the elevated `palepale-v-rs.exe` controller.
pub const BOOT_KEY_VAR_NAME: &str = "PalePaleHcKey";

/// NUL-terminated UTF-16LE encoding of [`BOOT_KEY_VAR_NAME`] (`L"PalePaleHcKey"`).
pub const BOOT_KEY_VAR_NAME_UTF16: [u16; 14] = [
    b'P' as u16,
    b'a' as u16,
    b'l' as u16,
    b'e' as u16,
    b'P' as u16,
    b'a' as u16,
    b'l' as u16,
    b'e' as u16,
    b'H' as u16,
    b'c' as u16,
    b'K' as u16,
    b'e' as u16,
    b'y' as u16,
    0,
];

/// Vendor GUID string for [`BOOT_KEY_VAR_NAME`] in the brace-enclosed form expected by
/// Windows `GetFirmwareEnvironmentVariableExW` (read-only at OS runtime per UEFI Spec §8.2
/// because the variable is volatile `BS | RT` without `NV`).
pub const BOOT_KEY_VENDOR_GUID_STR: &str = "{9B6C4A1E-73D2-4F85-A419-5E2B8C61D307}";

/// Vendor GUID fields `(data1, data2, data3, data4)` matching [`BOOT_KEY_VENDOR_GUID_STR`]
/// for UEFI `EFI_GUID` (`uefi-boot`).
pub const BOOT_KEY_VENDOR_GUID_PARTS: (u32, u16, u16, [u8; 8]) = (
    0x9B6C_4A1E,
    0x73D2,
    0x4F85,
    [0xA4, 0x19, 0x5E, 0x2B, 0x8C, 0x61, 0xD3, 0x07],
);

/// UEFI variable attributes for [`BOOT_KEY_VAR_NAME`]:
/// `EFI_VARIABLE_BOOTSERVICE_ACCESS (0x2) | EFI_VARIABLE_RUNTIME_ACCESS (0x4)`.
///
/// Explicitly **omits** `EFI_VARIABLE_NON_VOLATILE (0x1)` so the per-boot secret stays
/// volatile in firmware runtime RAM and is never persisted to SPI flash / NVRAM.
pub const BOOT_KEY_VAR_ATTRS: u32 = 0x0000_0002 | 0x0000_0004;

/// Exact byte length of the little-endian `u64` payload stored in [`BOOT_KEY_VAR_NAME`].
pub const BOOT_KEY_VAR_SIZE: usize = 8;

const TYPE_MASK: u64 = 0xFFFF;
const KEY_SHIFT: u32 = 16;
const KEY_MASK: u64 = HYPERCALL_KEY_MASK;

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
    HookSwap = 13,
    HookSwapPair = 14,
    BindSession = 15,
    UnbindSession = 16,
    KernelCr3 = 17,
    DualMapSet = 18,
    DualMapRemove = 19,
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
            13 => Some(Self::HookSwap),
            14 => Some(Self::HookSwapPair),
            15 => Some(Self::BindSession),
            16 => Some(Self::UnbindSession),
            17 => Some(Self::KernelCr3),
            18 => Some(Self::DualMapSet),
            19 => Some(Self::DualMapRemove),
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

    /// Returns `true` iff `expected_key` is a valid non-zero 48-bit key and equals `self.key()`.
    #[inline]
    pub const fn matches_key(self, expected_key: u64) -> bool {
        is_valid_key_value(expected_key) && self.key() == expected_key
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HcParams {
    pub info: HcInfo,
    pub args: [u64; 5],
}

/// Request flag for `HcType::KernelCr3` (`17`) instructing Ring -1 to clear any cached
/// captured kernel `CR3`, bypass the caller-CR3 fast path, and arm on-demand CPL-0 capture
/// for the supplied kernel `probe_va`.
pub const KERNEL_CR3_FLAG_REFRESH: u64 = 1 << 0;
/// Bitmask of all defined `HcType::KernelCr3` (`17`) flag bits.
pub const KERNEL_CR3_FLAG_MASK: u64 = KERNEL_CR3_FLAG_REFRESH;

/// Exact byte length required for Ring -1 SLAT shadow-page staging buffers (`4 KiB`).
pub const HOOK_SHADOW_PAGE_SIZE: u64 = 4096;
/// Bitmask of all defined `HookShadowRequest::flags` bits (none defined; non-zero fails closed).
pub const HOOK_SHADOW_FLAG_MASK: u64 = 0;

/// Register argument payload for `HcType::HookAdd` (`5`) and `HcType::HookSwap` (`13`)
/// (`args[0..5]` / `rdx..r11`).
///
/// The caller provides a transient, pre-faulted, working-set-locked 4 KiB staging buffer at
/// `staging_va` (resolved under the calling vCPU's active guest CR3). Ring -1 validates and copies
/// the staging page into a newly allocated 4 KiB page from its own hidden heap before publishing
/// the `SHADOW` leaf PTE.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookShadowRequest {
    pub target_gpa: u64,
    pub staging_va: u64,
    pub staging_len: u64,
    pub flags: u64,
    pub reserved: u64,
}

impl HookShadowRequest {
    pub const fn to_args(self) -> [u64; 5] {
        [
            self.target_gpa,
            self.staging_va,
            self.staging_len,
            self.flags,
            self.reserved,
        ]
    }

    pub const fn from_args(args: [u64; 5]) -> Self {
        Self {
            target_gpa: args[0],
            staging_va: args[1],
            staging_len: args[2],
            flags: args[3],
            reserved: args[4],
        }
    }
}

/// Register argument payload for `HcType::HookSwapPair` (`14`) (`args[0..5]` / `rdx..r11`).
///
/// Atomically stages and publishes two distinct 4 KiB shadow pages (`target0_gpa` from
/// `staging0_va`, `target1_gpa` from `staging1_va`, each of length `staging_len == 4096`) into
/// Ring -1 hidden-heap pages under a single lock acquisition and single SLAT shootdown.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookSwapPairRequest {
    pub target0_gpa: u64,
    pub staging0_va: u64,
    pub target1_gpa: u64,
    pub staging1_va: u64,
    pub staging_len: u64,
}

impl HookSwapPairRequest {
    pub const fn to_args(self) -> [u64; 5] {
        [
            self.target0_gpa,
            self.staging0_va,
            self.target1_gpa,
            self.staging1_va,
            self.staging_len,
        ]
    }

    pub const fn from_args(args: [u64; 5]) -> Self {
        Self {
            target0_gpa: args[0],
            staging0_va: args[1],
            target1_gpa: args[2],
            staging1_va: args[3],
            staging_len: args[4],
        }
    }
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

/// Request flag for `HcType::DualMapSet` (`18`) selecting guest virtual-address mode
/// (translated via the calling vCPU's `CR3`) for `backing_a` and `backing_b` instead of GPA mode.
pub const DUAL_MAP_FLAG_BACKING_VA: u64 = 1 << 0;
/// Request flag for `HcType::DualMapSet` (`18`) permitting `backing_a`'s resolved HPA to equal
/// the target GPA's original HPA (`A == original_hpa`).
pub const DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG: u64 = 1 << 1;
/// Request flag for `HcType::DualMapSet` (`18`) mapping the `SHADOW` leaf for `backing_b` as
/// `RX` (read + execute, non-writable) instead of the default `RWX`.
pub const DUAL_MAP_FLAG_SHADOW_RX: u64 = 1 << 2;
/// Bitmask of all defined [`DualMapRequest::flags`] bits.
pub const DUAL_MAP_FLAG_MASK: u64 =
    DUAL_MAP_FLAG_BACKING_VA | DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG | DUAL_MAP_FLAG_SHADOW_RX;

/// Bitmask extracting the 16-bit [`DualMapStatus`] field from [`DualMapResponse`] (`bits [15:0]`).
pub const DUAL_MAP_RESP_STATUS_MASK: u64 = 0xFFFF;
/// Bit 16 set in [`DualMapResponse`] when the post-mutation cross-vCPU SLAT shootdown was
/// acknowledged by every active vCPU within the bounded quiesce wait.
pub const DUAL_MAP_RESP_QUIESCED_BIT: u64 = 1 << 16;
/// Bit 31 set by the hypervisor in [`DualMapResponse`] to distinguish handled responses from
/// raw `CPUID` leaf 0.
pub const DUAL_MAP_RESP_ACK_BIT: u64 = 1 << 31;
/// Bit shift of the 32-bit shootdown `epoch` field in [`DualMapResponse`] (`bits [63:32]`).
pub const DUAL_MAP_RESP_EPOCH_SHIFT: u32 = 32;

/// Register argument payload for `HcType::DualMapSet` (`18`) (`args[0..5]` / `rdx..r11`).
///
/// Maps `target_gpa` (4 KiB-aligned `< 2^48`) to backing HPA `A` (`backing_a`, RW/NX) in the
/// `HYPERV` SLAT root and backing HPA `B` (`backing_b`, RWX or RX) in the `SHADOW` SLAT root.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DualMapRequest {
    pub target_gpa: u64,
    pub backing_a: u64,
    pub backing_b: u64,
    pub flags: u64,
    pub reserved: u64,
}

impl DualMapRequest {
    pub const fn to_args(self) -> [u64; 5] {
        [
            self.target_gpa,
            self.backing_a,
            self.backing_b,
            self.flags,
            self.reserved,
        ]
    }

    pub const fn from_args(args: [u64; 5]) -> Self {
        Self {
            target_gpa: args[0],
            backing_a: args[1],
            backing_b: args[2],
            flags: args[3],
            reserved: args[4],
        }
    }
}

/// Status code returned in bits `[15:0]` of [`DualMapResponse`].
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualMapStatus {
    Ok = 0,
    InvalidFlags = 1,
    InvalidAddress = 2,
    TranslationFailed = 3,
    GuardRejected = 4,
    AliasConflict = 5,
    AlreadyMapped = 6,
    NotFound = 7,
    OutOfMemory = 8,
}

impl DualMapStatus {
    pub const fn from_raw(value: u16) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidFlags),
            2 => Some(Self::InvalidAddress),
            3 => Some(Self::TranslationFailed),
            4 => Some(Self::GuardRejected),
            5 => Some(Self::AliasConflict),
            6 => Some(Self::AlreadyMapped),
            7 => Some(Self::NotFound),
            8 => Some(Self::OutOfMemory),
            _ => None,
        }
    }
}

impl TryFrom<u16> for DualMapStatus {
    type Error = u16;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::from_raw(value).ok_or(value)
    }
}

/// Packed 64-bit dual-map hypercall response:
/// - bits `[15:0]`: [`DualMapStatus`]
/// - bit `16`: `QUIESCED` (every active vCPU acknowledged the shootdown epoch)
/// - bits `[30:17]`: `0` (reserved)
/// - bit `31`: hypervisor `ACK` bit
/// - bits `[63:32]`: 32-bit shootdown `epoch`
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DualMapResponse(pub u64);

impl DualMapResponse {
    pub const fn new(status: DualMapStatus, quiesced: bool, epoch: u32) -> Self {
        let quiesced_bit = if quiesced {
            DUAL_MAP_RESP_QUIESCED_BIT
        } else {
            0
        };
        Self(
            ((epoch as u64) << DUAL_MAP_RESP_EPOCH_SHIFT)
                | DUAL_MAP_RESP_ACK_BIT
                | quiesced_bit
                | ((status as u64) & DUAL_MAP_RESP_STATUS_MASK),
        )
    }

    pub const fn ok(quiesced: bool, epoch: u32) -> Self {
        Self::new(DualMapStatus::Ok, quiesced, epoch)
    }

    pub const fn err(status: DualMapStatus) -> Self {
        Self::new(status, false, 0)
    }

    pub const fn from_raw(val: u64) -> Self {
        Self(val)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn is_acknowledged(self) -> bool {
        (self.0 & DUAL_MAP_RESP_ACK_BIT) != 0
    }

    pub const fn is_quiesced(self) -> bool {
        self.is_acknowledged() && (self.0 & DUAL_MAP_RESP_QUIESCED_BIT) != 0
    }

    /// Returns the decoded [`DualMapStatus`] when `is_acknowledged()` is `true` and bits `[15:0]`
    /// hold a known discriminant, or `None` otherwise.
    pub const fn status(self) -> Option<DualMapStatus> {
        if !self.is_acknowledged() {
            return None;
        }
        DualMapStatus::from_raw((self.0 & DUAL_MAP_RESP_STATUS_MASK) as u16)
    }

    pub const fn is_ok(self) -> bool {
        matches!(self.status(), Some(DualMapStatus::Ok))
    }

    pub const fn epoch(self) -> u32 {
        (self.0 >> DUAL_MAP_RESP_EPOCH_SHIFT) as u32
    }
}

const _: () = assert!(HYPERCALL_KEY_BITS == 48);
const _: () = assert!(HYPERCALL_KEY_MASK == ((1u64 << HYPERCALL_KEY_BITS) - 1));
const _: () = assert!(!is_valid_key_value(0));
const _: () = assert!(is_valid_key_value(1));
const _: () = assert!(is_valid_key_value(HYPERCALL_KEY_MASK));
const _: () = assert!(!is_valid_key_value(HYPERCALL_KEY_MASK + 1));
const _: () = assert!((BIND_SESSION_ACK >> 32) != 0);
const _: () = assert!((UNBIND_SESSION_ACK >> 32) != 0);
const _: () = assert!(UNBIND_SESSION_ACK != BIND_SESSION_ACK);
const _: () = assert!(CR3_PAGE_TABLE_MASK == 0x0000_FFFF_FFFF_F000);
const _: () = assert!(BOOT_KEY_VAR_ATTRS == 0x6);
const _: () = assert!((BOOT_KEY_VAR_ATTRS & 0x1) == 0);
const _: () = assert!(BOOT_KEY_VAR_SIZE == 8);
const _: () = assert!(BOOT_KEY_VAR_NAME_UTF16.len() == BOOT_KEY_VAR_NAME.len() + 1);
const _: () = assert!(BOOT_KEY_VAR_NAME_UTF16[BOOT_KEY_VAR_NAME.len()] == 0);
const _: () = assert!(size_of::<HcType>() == 8);
const _: () = assert!(align_of::<HcType>() == 8);
const _: () = assert!(HcType::MemRead as u64 == 11);
const _: () = assert!(HcType::MemWrite as u64 == 12);
const _: () = assert!(HcType::HookSwap as u64 == 13);
const _: () = assert!(HcType::HookSwapPair as u64 == 14);
const _: () = assert!(HcType::BindSession as u64 == 15);
const _: () = assert!(HcType::UnbindSession as u64 == 16);
const _: () = assert!(HcType::KernelCr3 as u64 == 17);
const _: () = assert!(HcType::DualMapSet as u64 == 18);
const _: () = assert!(HcType::DualMapRemove as u64 == 19);
const _: () = assert!(KERNEL_CR3_FLAG_REFRESH == 1);
const _: () = assert!(KERNEL_CR3_FLAG_MASK == KERNEL_CR3_FLAG_REFRESH);
const _: () = assert!(size_of::<HcInfo>() == 8);
const _: () = assert!(align_of::<HcInfo>() == 8);
const _: () = assert!(size_of::<HcParams>() == 48);
const _: () = assert!(align_of::<HcParams>() == 8);
const _: () = assert!(offset_of!(HcParams, info) == 0);
const _: () = assert!(offset_of!(HcParams, args) == 8);

const _: () = assert!(HOOK_SHADOW_PAGE_SIZE == 4096);
const _: () = assert!(HOOK_SHADOW_FLAG_MASK == 0);
const _: () = assert!(size_of::<HookShadowRequest>() == 40);
const _: () = assert!(align_of::<HookShadowRequest>() == 8);
const _: () = assert!(offset_of!(HookShadowRequest, target_gpa) == 0);
const _: () = assert!(offset_of!(HookShadowRequest, staging_va) == 8);
const _: () = assert!(offset_of!(HookShadowRequest, staging_len) == 16);
const _: () = assert!(offset_of!(HookShadowRequest, flags) == 24);
const _: () = assert!(offset_of!(HookShadowRequest, reserved) == 32);

const _: () = assert!(size_of::<HookSwapPairRequest>() == 40);
const _: () = assert!(align_of::<HookSwapPairRequest>() == 8);
const _: () = assert!(offset_of!(HookSwapPairRequest, target0_gpa) == 0);
const _: () = assert!(offset_of!(HookSwapPairRequest, staging0_va) == 8);
const _: () = assert!(offset_of!(HookSwapPairRequest, target1_gpa) == 16);
const _: () = assert!(offset_of!(HookSwapPairRequest, staging1_va) == 24);
const _: () = assert!(offset_of!(HookSwapPairRequest, staging_len) == 32);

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

const _: () = assert!(DUAL_MAP_FLAG_BACKING_VA == (1u64 << 0));
const _: () = assert!(DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG == (1u64 << 1));
const _: () = assert!(DUAL_MAP_FLAG_SHADOW_RX == (1u64 << 2));
const _: () = assert!(DUAL_MAP_FLAG_MASK == 0x7);
const _: () = assert!(DUAL_MAP_RESP_STATUS_MASK == 0xFFFF);
const _: () = assert!(DUAL_MAP_RESP_QUIESCED_BIT == (1u64 << 16));
const _: () = assert!(DUAL_MAP_RESP_ACK_BIT == (1u64 << 31));
const _: () = assert!(DUAL_MAP_RESP_EPOCH_SHIFT == 32);
const _: () = assert!((DUAL_MAP_RESP_STATUS_MASK & DUAL_MAP_RESP_QUIESCED_BIT) == 0);
const _: () = assert!((DUAL_MAP_RESP_STATUS_MASK & DUAL_MAP_RESP_ACK_BIT) == 0);
const _: () = assert!((DUAL_MAP_RESP_QUIESCED_BIT & DUAL_MAP_RESP_ACK_BIT) == 0);
const _: () = assert!((DUAL_MAP_RESP_ACK_BIT >> DUAL_MAP_RESP_EPOCH_SHIFT) == 0);

const _: () = assert!(size_of::<DualMapRequest>() == 40);
const _: () = assert!(align_of::<DualMapRequest>() == 8);
const _: () = assert!(offset_of!(DualMapRequest, target_gpa) == 0);
const _: () = assert!(offset_of!(DualMapRequest, backing_a) == 8);
const _: () = assert!(offset_of!(DualMapRequest, backing_b) == 16);
const _: () = assert!(offset_of!(DualMapRequest, flags) == 24);
const _: () = assert!(offset_of!(DualMapRequest, reserved) == 32);

const _: () = assert!(size_of::<DualMapStatus>() == 2);
const _: () = assert!(align_of::<DualMapStatus>() == 2);
const _: () = assert!(DualMapStatus::Ok as u16 == 0);
const _: () = assert!(DualMapStatus::InvalidFlags as u16 == 1);
const _: () = assert!(DualMapStatus::InvalidAddress as u16 == 2);
const _: () = assert!(DualMapStatus::TranslationFailed as u16 == 3);
const _: () = assert!(DualMapStatus::GuardRejected as u16 == 4);
const _: () = assert!(DualMapStatus::AliasConflict as u16 == 5);
const _: () = assert!(DualMapStatus::AlreadyMapped as u16 == 6);
const _: () = assert!(DualMapStatus::NotFound as u16 == 7);
const _: () = assert!(DualMapStatus::OutOfMemory as u16 == 8);

const _: () = assert!(size_of::<DualMapResponse>() == 8);
const _: () = assert!(align_of::<DualMapResponse>() == 8);

const _: () = {
    const SAMPLE_KEY: u64 = 0xA1B2_C3D4_E5F6;
    assert!(is_valid_key_value(SAMPLE_KEY));

    let info_r = HcInfo::new(HcType::MemRead, SAMPLE_KEY);
    assert!(info_r.matches_key(SAMPLE_KEY));
    assert!(!info_r.matches_key(0));
    assert!(matches!(info_r.hc_type(), Some(HcType::MemRead)));

    let info_w = HcInfo::new(HcType::MemWrite, SAMPLE_KEY);
    assert!(info_w.matches_key(SAMPLE_KEY));
    assert!(matches!(info_w.hc_type(), Some(HcType::MemWrite)));

    let info_swap = HcInfo::new(HcType::HookSwap, SAMPLE_KEY);
    assert!(info_swap.matches_key(SAMPLE_KEY));
    assert!(matches!(info_swap.hc_type(), Some(HcType::HookSwap)));

    let info_swap_pair = HcInfo::new(HcType::HookSwapPair, SAMPLE_KEY);
    assert!(info_swap_pair.matches_key(SAMPLE_KEY));
    assert!(matches!(
        info_swap_pair.hc_type(),
        Some(HcType::HookSwapPair)
    ));

    let info_bind = HcInfo::new(HcType::BindSession, SAMPLE_KEY);
    assert!(info_bind.matches_key(SAMPLE_KEY));
    assert!(matches!(info_bind.hc_type(), Some(HcType::BindSession)));

    let info_unbind = HcInfo::new(HcType::UnbindSession, SAMPLE_KEY);
    assert!(info_unbind.matches_key(SAMPLE_KEY));
    assert!(matches!(info_unbind.hc_type(), Some(HcType::UnbindSession)));

    let info_kcr3 = HcInfo::new(HcType::KernelCr3, SAMPLE_KEY);
    assert!(info_kcr3.matches_key(SAMPLE_KEY));
    assert!(matches!(info_kcr3.hc_type(), Some(HcType::KernelCr3)));

    let info_dm_set = HcInfo::new(HcType::DualMapSet, SAMPLE_KEY);
    assert!(info_dm_set.matches_key(SAMPLE_KEY));
    assert!(matches!(info_dm_set.hc_type(), Some(HcType::DualMapSet)));

    let info_dm_rm = HcInfo::new(HcType::DualMapRemove, SAMPLE_KEY);
    assert!(info_dm_rm.matches_key(SAMPLE_KEY));
    assert!(matches!(info_dm_rm.hc_type(), Some(HcType::DualMapRemove)));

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

    let hreq = HookShadowRequest {
        target_gpa: 0x0000_0001_2345_0000,
        staging_va: 0x0000_7FF6_0001_0000,
        staging_len: HOOK_SHADOW_PAGE_SIZE,
        flags: 0,
        reserved: 0,
    };
    let hrt = HookShadowRequest::from_args(hreq.to_args());
    assert!(hrt.target_gpa == 0x0000_0001_2345_0000);
    assert!(hrt.staging_va == 0x0000_7FF6_0001_0000);
    assert!(hrt.staging_len == HOOK_SHADOW_PAGE_SIZE);
    assert!(hrt.flags == 0);
    assert!(hrt.reserved == 0);

    let preq = HookSwapPairRequest {
        target0_gpa: 0x0000_0001_0000_0000,
        staging0_va: 0x0000_7FF6_0002_0000,
        target1_gpa: 0x0000_0001_0000_1000,
        staging1_va: 0x0000_7FF6_0003_0000,
        staging_len: HOOK_SHADOW_PAGE_SIZE,
    };
    let prt = HookSwapPairRequest::from_args(preq.to_args());
    assert!(prt.target0_gpa == 0x0000_0001_0000_0000);
    assert!(prt.staging0_va == 0x0000_7FF6_0002_0000);
    assert!(prt.target1_gpa == 0x0000_0001_0000_1000);
    assert!(prt.staging1_va == 0x0000_7FF6_0003_0000);
    assert!(prt.staging_len == HOOK_SHADOW_PAGE_SIZE);

    let dm_req = DualMapRequest {
        target_gpa: 0x0000_0001_0000_0000,
        backing_a: 0x0000_0002_0000_0000,
        backing_b: 0x0000_0003_0000_0000,
        flags: DUAL_MAP_FLAG_BACKING_VA | DUAL_MAP_FLAG_SHADOW_RX,
        reserved: 0,
    };
    let dm_rt = DualMapRequest::from_args(dm_req.to_args());
    assert!(dm_rt.target_gpa == 0x0000_0001_0000_0000);
    assert!(dm_rt.backing_a == 0x0000_0002_0000_0000);
    assert!(dm_rt.backing_b == 0x0000_0003_0000_0000);
    assert!(dm_rt.flags == (DUAL_MAP_FLAG_BACKING_VA | DUAL_MAP_FLAG_SHADOW_RX));
    assert!(dm_rt.reserved == 0);

    let dm_ok = DualMapResponse::ok(true, 42);
    assert!(dm_ok.is_acknowledged());
    assert!(dm_ok.is_quiesced());
    assert!(dm_ok.is_ok());
    assert!(matches!(dm_ok.status(), Some(DualMapStatus::Ok)));
    assert!(dm_ok.epoch() == 42);
    assert!(
        dm_ok.raw()
            == ((42u64 << DUAL_MAP_RESP_EPOCH_SHIFT)
                | DUAL_MAP_RESP_ACK_BIT
                | DUAL_MAP_RESP_QUIESCED_BIT)
    );

    let dm_err = DualMapResponse::err(DualMapStatus::AliasConflict);
    assert!(dm_err.is_acknowledged());
    assert!(!dm_err.is_quiesced());
    assert!(!dm_err.is_ok());
    assert!(matches!(dm_err.status(), Some(DualMapStatus::AliasConflict)));
    assert!(dm_err.epoch() == 0);

    let dm_unacked = DualMapResponse::from_raw(0x20);
    assert!(!dm_unacked.is_acknowledged());
    assert!(!dm_unacked.is_quiesced());
    assert!(!dm_unacked.is_ok());
    assert!(dm_unacked.status().is_none());
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hypercall_layout_and_constants() {
        assert_eq!(HYPERCALL_KEY_BITS, 48);
        assert_eq!(HYPERCALL_KEY_MASK, 0x0000_FFFF_FFFF_FFFF);
        assert!(!is_valid_key_value(0));
        assert!(is_valid_key_value(1));
        assert!(is_valid_key_value(HYPERCALL_KEY_MASK));
        assert!(!is_valid_key_value(1u64 << 48));
        assert!(!is_valid_key_value(u64::MAX));
        assert_eq!(BIND_SESSION_ACK, 0x4856_4249_4E44_0001);
        assert_ne!(BIND_SESSION_ACK >> 32, 0);
        assert_eq!(UNBIND_SESSION_ACK, 0x4856_554E_4244_0001);
        assert_ne!(UNBIND_SESSION_ACK >> 32, 0);
        assert_ne!(UNBIND_SESSION_ACK, BIND_SESSION_ACK);
        assert_eq!(CR3_PAGE_TABLE_MASK, 0x0000_FFFF_FFFF_F000);
        assert_eq!(normalize_cr3(0xFFFF_0001_2345_6789), 0x0000_0001_2345_6000);
        assert_eq!(normalize_cr3(0x000F_0000_0000_0018), 0);
        assert_eq!(normalize_cr3(u64::MAX), 0x0000_FFFF_FFFF_F000);
        assert_eq!(BOOT_KEY_VAR_ATTRS, 0x6);
        assert_eq!(BOOT_KEY_VAR_ATTRS & 0x1, 0);
        assert_eq!(BOOT_KEY_VAR_SIZE, 8);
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

        assert_eq!(HOOK_SHADOW_PAGE_SIZE, 4096);
        assert_eq!(HOOK_SHADOW_FLAG_MASK, 0);
        assert_eq!(KERNEL_CR3_FLAG_REFRESH, 1 << 0);
        assert_eq!(KERNEL_CR3_FLAG_MASK, KERNEL_CR3_FLAG_REFRESH);
        assert_eq!(KERNEL_CR3_FLAG_REFRESH & !KERNEL_CR3_FLAG_MASK, 0);
        assert_ne!((1u64 << 1) & !KERNEL_CR3_FLAG_MASK, 0);
        assert_eq!(size_of::<HookShadowRequest>(), 40);
        assert_eq!(align_of::<HookShadowRequest>(), 8);
        assert_eq!(offset_of!(HookShadowRequest, target_gpa), 0);
        assert_eq!(offset_of!(HookShadowRequest, staging_va), 8);
        assert_eq!(offset_of!(HookShadowRequest, staging_len), 16);
        assert_eq!(offset_of!(HookShadowRequest, flags), 24);
        assert_eq!(offset_of!(HookShadowRequest, reserved), 32);

        assert_eq!(size_of::<HookSwapPairRequest>(), 40);
        assert_eq!(align_of::<HookSwapPairRequest>(), 8);
        assert_eq!(offset_of!(HookSwapPairRequest, target0_gpa), 0);
        assert_eq!(offset_of!(HookSwapPairRequest, staging0_va), 8);
        assert_eq!(offset_of!(HookSwapPairRequest, target1_gpa), 16);
        assert_eq!(offset_of!(HookSwapPairRequest, staging1_va), 24);
        assert_eq!(offset_of!(HookSwapPairRequest, staging_len), 32);

        assert_eq!(DUAL_MAP_FLAG_BACKING_VA, 1 << 0);
        assert_eq!(DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG, 1 << 1);
        assert_eq!(DUAL_MAP_FLAG_SHADOW_RX, 1 << 2);
        assert_eq!(
            DUAL_MAP_FLAG_MASK,
            DUAL_MAP_FLAG_BACKING_VA | DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG | DUAL_MAP_FLAG_SHADOW_RX
        );
        assert_eq!(DUAL_MAP_RESP_STATUS_MASK, 0xFFFF);
        assert_eq!(DUAL_MAP_RESP_QUIESCED_BIT, 1 << 16);
        assert_eq!(DUAL_MAP_RESP_ACK_BIT, 1 << 31);
        assert_eq!(DUAL_MAP_RESP_EPOCH_SHIFT, 32);

        assert_eq!(size_of::<DualMapRequest>(), 40);
        assert_eq!(align_of::<DualMapRequest>(), 8);
        assert_eq!(offset_of!(DualMapRequest, target_gpa), 0);
        assert_eq!(offset_of!(DualMapRequest, backing_a), 8);
        assert_eq!(offset_of!(DualMapRequest, backing_b), 16);
        assert_eq!(offset_of!(DualMapRequest, flags), 24);
        assert_eq!(offset_of!(DualMapRequest, reserved), 32);

        assert_eq!(size_of::<DualMapStatus>(), 2);
        assert_eq!(align_of::<DualMapStatus>(), 2);
        assert_eq!(size_of::<DualMapResponse>(), 8);
        assert_eq!(align_of::<DualMapResponse>(), 8);
    }

    #[test]
    fn hook_shadow_request_and_pair_args_round_trip() {
        assert_eq!(HookShadowRequest::default().to_args(), [0; 5]);
        assert_eq!(
            HookShadowRequest::from_args([0; 5]),
            HookShadowRequest::default()
        );

        let req = HookShadowRequest {
            target_gpa: 0x0000_0001_2345_6000,
            staging_va: 0x0000_7FF6_ABCD_0000,
            staging_len: HOOK_SHADOW_PAGE_SIZE,
            flags: 0,
            reserved: 0,
        };
        let args = req.to_args();
        assert_eq!(
            args,
            [
                req.target_gpa,
                req.staging_va,
                req.staging_len,
                req.flags,
                req.reserved,
            ]
        );
        assert_eq!(HookShadowRequest::from_args(args), req);

        assert_eq!(HookSwapPairRequest::default().to_args(), [0; 5]);
        assert_eq!(
            HookSwapPairRequest::from_args([0; 5]),
            HookSwapPairRequest::default()
        );

        let pair = HookSwapPairRequest {
            target0_gpa: 0x0000_0001_1111_0000,
            staging0_va: 0x0000_7FF6_0010_0000,
            target1_gpa: 0x0000_0001_2222_0000,
            staging1_va: 0x0000_7FF6_0020_0000,
            staging_len: HOOK_SHADOW_PAGE_SIZE,
        };
        let pair_args = pair.to_args();
        assert_eq!(
            pair_args,
            [
                pair.target0_gpa,
                pair.staging0_va,
                pair.target1_gpa,
                pair.staging1_va,
                pair.staging_len,
            ]
        );
        assert_eq!(HookSwapPairRequest::from_args(pair_args), pair);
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
            (13, HcType::HookSwap),
            (14, HcType::HookSwapPair),
            (15, HcType::BindSession),
            (16, HcType::UnbindSession),
            (17, HcType::KernelCr3),
            (18, HcType::DualMapSet),
            (19, HcType::DualMapRemove),
        ];

        for (raw, expected) in all {
            assert_eq!(expected as u64, raw);
            assert_eq!(HcType::from_raw(raw), Some(expected));
            assert_eq!(HcType::try_from(raw), Ok(expected));
        }

        assert_eq!(HcType::from_raw(20), None);
        assert_eq!(HcType::try_from(20), Err(20));
        assert_eq!(HcType::try_from(0xFFFF), Err(0xFFFF));
        assert_eq!(HcType::try_from(u64::MAX), Err(u64::MAX));
    }

    #[test]
    fn hc_info_bitfield_round_trip() {
        const TEST_KEY: u64 = 0xB4E1_92D3_47A5;
        let packed = (TEST_KEY << 16) | (HcType::FlushLogs as u64);
        let from_raw = HcInfo::from_raw(packed);
        assert_eq!(from_raw.raw(), packed);
        assert_eq!(from_raw.hc_type(), Some(HcType::FlushLogs));
        assert_eq!(from_raw.key(), TEST_KEY);
        assert!(from_raw.matches_key(TEST_KEY));
        assert!(!from_raw.matches_key(TEST_KEY ^ 1));
        assert!(!from_raw.matches_key(0));
        assert!(!from_raw.matches_key((1u64 << 48) | TEST_KEY));

        let constructed = HcInfo::new(HcType::FlushLogs, TEST_KEY);
        assert_eq!(constructed, from_raw);
        assert_eq!(constructed.raw(), packed);

        for hc_type in [
            HcType::MemRead,
            HcType::MemWrite,
            HcType::HookSwap,
            HcType::HookSwapPair,
            HcType::BindSession,
            HcType::UnbindSession,
            HcType::KernelCr3,
            HcType::DualMapSet,
            HcType::DualMapRemove,
        ] {
            let info = HcInfo::new(hc_type, TEST_KEY);
            assert_eq!(info.hc_type(), Some(hc_type));
            assert_eq!(info.key(), TEST_KEY);
            assert!(info.matches_key(TEST_KEY));
        }

        let wrong_key = HcInfo::new(HcType::Test, TEST_KEY ^ 1);
        assert_eq!(wrong_key.hc_type(), Some(HcType::Test));
        assert_eq!(wrong_key.key(), TEST_KEY ^ 1);
        assert!(!wrong_key.matches_key(TEST_KEY));

        // Zero key must fail closed even when expected key is also 0.
        let zero_key = HcInfo::new(HcType::Test, 0);
        assert_eq!(zero_key.key(), 0);
        assert!(!zero_key.matches_key(0));
        assert!(!zero_key.matches_key(TEST_KEY));

        let invalid_type = HcInfo::from_raw((TEST_KEY << 16) | 20);
        assert_eq!(invalid_type.hc_type(), None);
        assert_eq!(invalid_type.key(), TEST_KEY);
        assert!(invalid_type.matches_key(TEST_KEY));

        // Upper 16 bits of key argument are truncated to the 48-bit key field.
        let truncated_key = HcInfo::new(HcType::AddLog, 0xDEAD_0000_0000_0000 | TEST_KEY);
        assert_eq!(truncated_key.key(), TEST_KEY);
        assert_eq!(truncated_key.hc_type(), Some(HcType::AddLog));
        assert!(truncated_key.matches_key(TEST_KEY));
    }

    #[test]
    fn boot_key_uefi_var_constants_are_consistent() {
        // Verify UTF-16LE array matches ASCII `BOOT_KEY_VAR_NAME` + NUL terminator.
        let expected_utf16: [u16; 14] = [
            b'P' as u16,
            b'a' as u16,
            b'l' as u16,
            b'e' as u16,
            b'P' as u16,
            b'a' as u16,
            b'l' as u16,
            b'e' as u16,
            b'H' as u16,
            b'c' as u16,
            b'K' as u16,
            b'e' as u16,
            b'y' as u16,
            0,
        ];
        assert_eq!(BOOT_KEY_VAR_NAME_UTF16, expected_utf16);
        for (i, b) in BOOT_KEY_VAR_NAME.bytes().enumerate() {
            assert_eq!(BOOT_KEY_VAR_NAME_UTF16[i], u16::from(b));
        }
        assert_eq!(BOOT_KEY_VAR_NAME_UTF16[BOOT_KEY_VAR_NAME.len()], 0);

        extern crate std;
        // Verify GUID string matches `BOOT_KEY_VENDOR_GUID_PARTS`.
        let (d1, d2, d3, d4) = BOOT_KEY_VENDOR_GUID_PARTS;
        let formatted = std::format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            d1,
            d2,
            d3,
            d4[0],
            d4[1],
            d4[2],
            d4[3],
            d4[4],
            d4[5],
            d4[6],
            d4[7]
        );
        assert_eq!(formatted, BOOT_KEY_VENDOR_GUID_STR);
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

    #[test]
    fn dual_map_request_args_round_trip() {
        assert_eq!(DualMapRequest::default().to_args(), [0; 5]);
        assert_eq!(
            DualMapRequest::from_args([0; 5]),
            DualMapRequest::default()
        );

        let req = DualMapRequest {
            target_gpa: 0x0000_0001_2345_6000,
            backing_a: 0x0000_0002_3456_7000,
            backing_b: 0x0000_7FF6_ABCD_0000,
            flags: DUAL_MAP_FLAG_MASK,
            reserved: 0,
        };
        let args = req.to_args();
        assert_eq!(
            args,
            [
                req.target_gpa,
                req.backing_a,
                req.backing_b,
                req.flags,
                req.reserved,
            ]
        );
        assert_eq!(DualMapRequest::from_args(args), req);
    }

    #[test]
    fn dual_map_status_discriminants_and_try_from() {
        let all = [
            (0u16, DualMapStatus::Ok),
            (1, DualMapStatus::InvalidFlags),
            (2, DualMapStatus::InvalidAddress),
            (3, DualMapStatus::TranslationFailed),
            (4, DualMapStatus::GuardRejected),
            (5, DualMapStatus::AliasConflict),
            (6, DualMapStatus::AlreadyMapped),
            (7, DualMapStatus::NotFound),
            (8, DualMapStatus::OutOfMemory),
        ];

        for (raw, expected) in all {
            assert_eq!(expected as u16, raw);
            assert_eq!(DualMapStatus::from_raw(raw), Some(expected));
            assert_eq!(DualMapStatus::try_from(raw), Ok(expected));
        }

        assert_eq!(DualMapStatus::from_raw(9), None);
        assert_eq!(DualMapStatus::try_from(9), Err(9));
        assert_eq!(DualMapStatus::try_from(0x20), Err(0x20));
        assert_eq!(DualMapStatus::try_from(u16::MAX), Err(u16::MAX));
    }

    #[test]
    fn dual_map_response_packing_and_ack_quiesce_bits() {
        let statuses = [
            DualMapStatus::Ok,
            DualMapStatus::InvalidFlags,
            DualMapStatus::InvalidAddress,
            DualMapStatus::TranslationFailed,
            DualMapStatus::GuardRejected,
            DualMapStatus::AliasConflict,
            DualMapStatus::AlreadyMapped,
            DualMapStatus::NotFound,
            DualMapStatus::OutOfMemory,
        ];
        let epochs = [0u32, 1, 42, 0x1234_5678, u32::MAX];

        for status in statuses {
            for quiesced in [false, true] {
                for epoch in epochs {
                    let resp = DualMapResponse::new(status, quiesced, epoch);
                    let expected_raw = ((epoch as u64) << DUAL_MAP_RESP_EPOCH_SHIFT)
                        | DUAL_MAP_RESP_ACK_BIT
                        | if quiesced {
                            DUAL_MAP_RESP_QUIESCED_BIT
                        } else {
                            0
                        }
                        | (status as u64);

                    assert_eq!(resp.raw(), expected_raw);
                    assert_eq!(DualMapResponse::from_raw(expected_raw), resp);
                    assert_eq!(DualMapResponse(expected_raw), resp);
                    assert!(resp.is_acknowledged());
                    assert_eq!(resp.is_quiesced(), quiesced);
                    assert_eq!(resp.status(), Some(status));
                    assert_eq!(resp.is_ok(), status == DualMapStatus::Ok);
                    assert_eq!(resp.epoch(), epoch);
                    // Reserved bits [30:17] must always be zero.
                    assert_eq!(resp.raw() & 0x7FFE_0000, 0);
                }
            }
        }

        // Convenience constructors.
        let ok_q = DualMapResponse::ok(true, 7);
        assert_eq!(ok_q, DualMapResponse::new(DualMapStatus::Ok, true, 7));
        assert!(ok_q.is_ok());
        assert!(ok_q.is_quiesced());
        assert_eq!(ok_q.epoch(), 7);

        let ok_nq = DualMapResponse::ok(false, 9);
        assert_eq!(ok_nq, DualMapResponse::new(DualMapStatus::Ok, false, 9));
        assert!(ok_nq.is_ok());
        assert!(!ok_nq.is_quiesced());
        assert_eq!(ok_nq.epoch(), 9);

        let err = DualMapResponse::err(DualMapStatus::GuardRejected);
        assert_eq!(
            err,
            DualMapResponse::new(DualMapStatus::GuardRejected, false, 0)
        );
        assert!(err.is_acknowledged());
        assert!(!err.is_quiesced());
        assert!(!err.is_ok());
        assert_eq!(err.status(), Some(DualMapStatus::GuardRejected));
        assert_eq!(err.epoch(), 0);

        // Acknowledged response with an unknown status discriminant decodes to `None`.
        let unknown = DualMapResponse::from_raw(DUAL_MAP_RESP_ACK_BIT | 9);
        assert!(unknown.is_acknowledged());
        assert!(!unknown.is_quiesced());
        assert!(!unknown.is_ok());
        assert_eq!(unknown.status(), None);

        // Raw CPUID leaf-0 style values (bit 31 clear) must never be treated as acknowledged.
        for cpuid_val in [0x0u64, 0x1, 0x0D, 0x16, 0x20, DUAL_MAP_RESP_QUIESCED_BIT] {
            let resp = DualMapResponse::from_raw(cpuid_val);
            assert!(!resp.is_acknowledged());
            assert!(!resp.is_quiesced());
            assert!(!resp.is_ok());
            assert_eq!(resp.status(), None);
            assert_eq!(resp.epoch(), 0);
        }

        let missing_ack = DualMapResponse::from_raw(
            (77u64 << DUAL_MAP_RESP_EPOCH_SHIFT)
                | DUAL_MAP_RESP_QUIESCED_BIT
                | (DualMapStatus::Ok as u64),
        );
        assert!(!missing_ack.is_acknowledged());
        assert!(!missing_ack.is_quiesced());
        assert!(!missing_ack.is_ok());
        assert_eq!(missing_ack.status(), None);
        assert_eq!(missing_ack.epoch(), 77);
    }
}
