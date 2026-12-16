//! Pure byte encoders for x86-64 absolute jumps and monitor stubs.
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/encode.hpp`.

use core::mem::size_of;
use shared::hypercall::{HcInfo, HcType};

/// Size in bytes of the encoded 64-bit absolute jump thunk.
pub const ABS_JMP_SIZE: usize = 14;

/// Size in bytes of the encoded monitor hypercall stub.
pub const MONITOR_STUB_SIZE: usize = 14;

const _: () = assert!(size_of::<usize>() == 8);
const _: () = assert!(ABS_JMP_SIZE == 14);
const _: () = assert!(MONITOR_STUB_SIZE == 14);

/// Encodes a 14-byte x86-64 absolute jump to `target`:
/// `push imm32(lo); mov dword ptr [rsp + 4], imm32(hi); ret`.
pub const fn encode_abs_jmp(target: usize) -> [u8; ABS_JMP_SIZE] {
    let target = target as u64;
    let lo = (target as u32).to_le_bytes();
    let hi = ((target >> 32) as u32).to_le_bytes();

    [
        0x68, lo[0], lo[1], lo[2], lo[3], // push imm32(lo)
        0xC7, 0x44, 0x24, 0x04, hi[0], hi[1], hi[2],
        hi[3], // mov dword ptr [rsp + 4], imm32(hi)
        0xC3,  // ret
    ]
}

/// Encodes the 14-byte monitor stub carrying the per-boot 48-bit hypercall `key`:
/// `push rcx; mov rcx, imm64; cpuid; pop rcx`.
///
/// `add_log` only reads the guest registers, so `rcx` is the only register the stub
/// has to preserve. It stays on top of the stack across `cpuid`, which is where the
/// log reader recovers the caller's original `rcx`.
pub const fn encode_monitor_stub(key: u64) -> [u8; MONITOR_STUB_SIZE] {
    let v = HcInfo::new(HcType::AddLog, key).raw().to_le_bytes();

    [
        0x51, // push rcx
        0x48, 0xB9, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], // mov rcx, imm64
        0x0F, 0xA2, // cpuid
        0x59, // pop rcx
    ]
}
