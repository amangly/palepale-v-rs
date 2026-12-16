use iced_x86::{Decoder, DecoderOptions, MemorySize, Mnemonic, OpKind, Register};
use shared::hypercall::{HcInfo, HcType};
use usermode::hook::encode::{
    ABS_JMP_SIZE, MONITOR_STUB_SIZE, encode_abs_jmp, encode_monitor_stub,
};

const TEST_BOOT_KEY: u64 = 0x0000_B4E1_92D3_47A5;
const CONST_ABS_JMP_MIXED: [u8; ABS_JMP_SIZE] = encode_abs_jmp(0x0123_4567_89AB_CDEF);
const CONST_ABS_JMP_KERNEL: [u8; ABS_JMP_SIZE] = encode_abs_jmp(0xFFFF_F801_8000_1234);
const CONST_ABS_JMP_LOW_SIGN_ONLY: [u8; ABS_JMP_SIZE] = encode_abs_jmp(0x0000_0000_8000_0000);
const CONST_MONITOR_STUB: [u8; MONITOR_STUB_SIZE] = encode_monitor_stub(TEST_BOOT_KEY);

#[test]
fn size_constants_and_output_lengths() {
    assert_eq!(ABS_JMP_SIZE, 14);
    assert_eq!(MONITOR_STUB_SIZE, 14);
    assert_eq!(encode_abs_jmp(0).len(), 14);
    assert_eq!(encode_monitor_stub(TEST_BOOT_KEY).len(), 14);
}

#[test]
fn abs_jmp_golden_all_distinct_bytes() {
    // Low half has bit 31 set (0x89AB_CDEF); high half is distinct and non-sign-extended.
    let expected_asc: [u8; 14] = [
        0x68, 0xEF, 0xCD, 0xAB, 0x89, 0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0x0123_4567_89AB_CDEF), expected_asc);

    // Low half has bit 31 clear (0x7654_3210); high half has bit 63 set.
    let expected_desc: [u8; 14] = [
        0x68, 0x10, 0x32, 0x54, 0x76, 0xC7, 0x44, 0x24, 0x04, 0x98, 0xBA, 0xDC, 0xFE, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0xFEDC_BA98_7654_3210), expected_desc);
}

#[test]
fn abs_jmp_golden_zero_and_all_ones() {
    let expected_zero: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0), expected_zero);

    let expected_max: [u8; 14] = [
        0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(usize::MAX), expected_max);
}

#[test]
fn abs_jmp_golden_boundaries_and_canonical_high_addresses() {
    // Just below low bit 31 (sign bit clear) -> low bit 31 set (sign bit set) transition.
    let expected_low_max_signed: [u8; 14] = [
        0x68, 0xFF, 0xFF, 0xFF, 0x7F, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
    ];
    assert_eq!(
        encode_abs_jmp(0x0000_0000_7FFF_FFFF),
        expected_low_max_signed
    );

    // Low bit 31 set while high half is zero: `mov dword [rsp+4], 0` must clear push sign-extension.
    let expected_low_bit31: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x80, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0x0000_0000_8000_0000), expected_low_bit31);

    // Low 32 bits all ones, high 32 bits all zeros.
    let expected_low_max: [u8; 14] = [
        0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0x0000_0000_FFFF_FFFF), expected_low_max);

    // High 32 bits LSB boundary (1 << 32).
    let expected_high_lsb: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x01, 0x00, 0x00, 0x00, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0x0000_0001_0000_0000), expected_high_lsb);

    // High 32 bits MSB boundary (1 << 63).
    let expected_high_msb: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x80, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0x8000_0000_0000_0000), expected_high_msb);

    // High 32 bits all ones, low 32 bits all zeros.
    let expected_high_max: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0xFFFF_FFFF_0000_0000), expected_high_max);

    // Canonical high-half boundary (first canonical kernel address on 48-bit paging).
    let expected_canonical_start: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x80, 0xFF, 0xFF, 0xC3,
    ];
    assert_eq!(
        encode_abs_jmp(0xFFFF_8000_0000_0000),
        expected_canonical_start
    );

    // Typical Windows x64 kernel VA (`ntoskrnl` range).
    let expected_kernel_va: [u8; 14] = [
        0x68, 0x89, 0x67, 0x45, 0x23, 0xC7, 0x44, 0x24, 0x04, 0x01, 0xF8, 0xFF, 0xFF, 0xC3,
    ];
    assert_eq!(encode_abs_jmp(0xFFFF_F801_2345_6789), expected_kernel_va);
}

#[test]
fn abs_jmp_independent_high_half_variation() {
    let base = encode_abs_jmp(0x0000_0000_8000_0001);
    let expected_base: [u8; 14] = [
        0x68, 0x01, 0x00, 0x00, 0x80, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
    ];
    assert_eq!(base, expected_base);

    let variants: [(usize, [u8; 4]); 4] = [
        (0x0000_0001_8000_0001, [0x01, 0x00, 0x00, 0x00]),
        (0x1234_5678_8000_0001, [0x78, 0x56, 0x34, 0x12]),
        (0xFFFF_F800_8000_0001, [0x00, 0xF8, 0xFF, 0xFF]),
        (0xFFFF_FFFF_8000_0001, [0xFF, 0xFF, 0xFF, 0xFF]),
    ];

    for (target, expected_hi) in variants {
        let encoded = encode_abs_jmp(target);
        assert_eq!(&encoded[0..9], &base[0..9]);
        assert_eq!(&encoded[9..13], &expected_hi);
        assert_eq!(encoded[13], 0xC3);
    }
}

#[test]
fn monitor_stub_golden_exact_bytes() {
    // Literal golden for `TEST_BOOT_KEY = 0xB4E1_92D3_47A5`:
    //   push rcx                              -> 51
    //   mov rcx, 0xB4E1_92D3_47A5_0009        -> 48 B9 09 00 A5 47 D3 92 E1 B4
    //     type (AddLog = 9)                   -> 09 00
    //     key  (0xB4E1_92D3_47A5)             -> A5 47 D3 92 E1 B4
    //   cpuid                                 -> 0F A2
    //   pop rcx                               -> 59
    let expected: [u8; 14] = [
        0x51, 0x48, 0xB9, 0x09, 0x00, 0xA5, 0x47, 0xD3, 0x92, 0xE1, 0xB4, 0x0F, 0xA2, 0x59,
    ];
    let stub = encode_monitor_stub(TEST_BOOT_KEY);
    assert_eq!(stub, expected);

    // Explicit byte-slice assertions for the type and 48-bit key fields.
    assert_eq!(&stub[3..5], &[0x09, 0x00]);
    assert_eq!(&stub[5..11], &[0xA5, 0x47, 0xD3, 0x92, 0xE1, 0xB4]);

    // Cross-check decoded immediate against `shared::hypercall`.
    let imm_bytes: [u8; 8] = stub[3..11].try_into().unwrap();
    let imm = u64::from_le_bytes(imm_bytes);
    assert_eq!(imm, 0xB4E1_92D3_47A5_0009);

    let info = HcInfo::from_raw(imm);
    assert_eq!(info, HcInfo::new(HcType::AddLog, TEST_BOOT_KEY));
    assert_eq!(info.hc_type(), Some(HcType::AddLog));
    assert_eq!(info.key(), TEST_BOOT_KEY);
    assert!(info.matches_key(TEST_BOOT_KEY));
    assert!(!info.matches_key(TEST_BOOT_KEY ^ 1));

    // Upper 16 bits of key argument are masked to 48 bits, and distinct keys produce distinct stubs.
    let truncated = encode_monitor_stub(0xDEAD_0000_0000_0000 | TEST_BOOT_KEY);
    assert_eq!(truncated, stub);
    let other = encode_monitor_stub(0x0000_1234_5678_9ABC);
    assert_ne!(other, stub);
    assert_eq!(
        &other[5..11],
        &[0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12]
    );
}

#[test]
fn const_evaluation_matches_literal_goldens() {
    let expected_mixed: [u8; 14] = [
        0x68, 0xEF, 0xCD, 0xAB, 0x89, 0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, 0xC3,
    ];
    let expected_kernel: [u8; 14] = [
        0x68, 0x34, 0x12, 0x00, 0x80, 0xC7, 0x44, 0x24, 0x04, 0x01, 0xF8, 0xFF, 0xFF, 0xC3,
    ];
    let expected_low_sign: [u8; 14] = [
        0x68, 0x00, 0x00, 0x00, 0x80, 0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0xC3,
    ];
    let expected_monitor: [u8; 14] = [
        0x51, 0x48, 0xB9, 0x09, 0x00, 0xA5, 0x47, 0xD3, 0x92, 0xE1, 0xB4, 0x0F, 0xA2, 0x59,
    ];

    assert_eq!(CONST_ABS_JMP_MIXED, expected_mixed);
    assert_eq!(CONST_ABS_JMP_KERNEL, expected_kernel);
    assert_eq!(CONST_ABS_JMP_LOW_SIGN_ONLY, expected_low_sign);
    assert_eq!(CONST_MONITOR_STUB, expected_monitor);
}

#[test]
fn abs_jmp_bit_walk_all_64_bits() {
    for bit in 0u32..64 {
        let single_bit = 1usize << bit;
        for target in [single_bit, !single_bit] {
            let encoded = encode_abs_jmp(target);
            assert_eq!(encoded[0], 0x68);
            assert_eq!(&encoded[5..9], &[0xC7, 0x44, 0x24, 0x04]);
            assert_eq!(encoded[13], 0xC3);

            let lo = u32::from_le_bytes(encoded[1..5].try_into().unwrap());
            let hi = u32::from_le_bytes(encoded[9..13].try_into().unwrap());
            let reconstructed = ((hi as u64) << 32) | (lo as u64);
            assert_eq!(reconstructed, target as u64, "bit {bit} target {target:#x}");
        }
    }
}

// Run under Miri with `MIRIFLAGS=-Zmiri-tree-borrows` (`iced-x86 1.22.0` fails default Stacked Borrows).
#[test]
fn iced_x86_decode_abs_jmp_shape_and_stack_effect() {
    let targets: [usize; 7] = [
        0,
        0x0000_0000_7FFF_FFFF,
        0x0000_0000_8000_0000,
        0x0000_0001_0000_0000,
        0x0123_4567_89AB_CDEF,
        0xFFFF_F801_2345_6789,
        usize::MAX,
    ];

    for target in targets {
        let bytes = encode_abs_jmp(target);
        let base_ip = 0xFFFF_F800_0000_1000u64;
        let mut decoder = Decoder::with_ip(64, &bytes, base_ip, DecoderOptions::NONE);

        let insn0 = decoder.decode();
        let off0 = decoder.get_constant_offsets(&insn0);
        assert_eq!(insn0.mnemonic(), Mnemonic::Push);
        assert_eq!(insn0.len(), 5);
        assert_eq!(insn0.op_count(), 1);
        assert_eq!(insn0.op0_kind(), OpKind::Immediate32to64);
        assert_eq!(insn0.immediate32to64() as u32, target as u32);
        assert!(off0.has_immediate());
        assert_eq!(off0.immediate_offset(), 1);
        assert_eq!(off0.immediate_size(), 4);

        let insn1 = decoder.decode();
        let off1 = decoder.get_constant_offsets(&insn1);
        assert_eq!(insn1.mnemonic(), Mnemonic::Mov);
        assert_eq!(insn1.len(), 8);
        assert_eq!(insn1.op_count(), 2);
        assert_eq!(insn1.op0_kind(), OpKind::Memory);
        assert_eq!(insn1.op1_kind(), OpKind::Immediate32);
        assert_eq!(insn1.memory_base(), Register::RSP);
        assert_eq!(insn1.memory_index(), Register::None);
        assert_eq!(insn1.memory_displacement64(), 4);
        assert_eq!(insn1.memory_size(), MemorySize::UInt32);
        assert_eq!(insn1.immediate32(), ((target as u64) >> 32) as u32);
        assert!(off1.has_displacement());
        assert_eq!(off1.displacement_offset(), 3);
        assert_eq!(off1.displacement_size(), 1);
        assert!(off1.has_immediate());
        assert_eq!(off1.immediate_offset(), 4);
        assert_eq!(off1.immediate_size(), 4);

        let insn2 = decoder.decode();
        assert_eq!(insn2.mnemonic(), Mnemonic::Ret);
        assert_eq!(insn2.len(), 1);
        assert_eq!(insn2.op_count(), 0);

        assert!(!decoder.can_decode());
        assert_eq!(decoder.position(), ABS_JMP_SIZE);

        // Purely architectural value-level check of stack slot `[rsp..rsp+8]` before `ret`:
        // `push imm32` writes sign-extended 64-bit value, then `mov dword [rsp+4], hi` overwrites upper 32 bits.
        let mut stack_qword = (insn0.immediate32to64() as u64).to_le_bytes();
        stack_qword[4..8].copy_from_slice(&insn1.immediate32().to_le_bytes());
        assert_eq!(u64::from_le_bytes(stack_qword), target as u64);
    }
}

#[test]
fn iced_x86_decode_monitor_stub_shape_and_offsets() {
    let bytes = encode_monitor_stub(TEST_BOOT_KEY);
    let base_ip = 0xFFFF_F800_0000_2000u64;
    let mut decoder = Decoder::with_ip(64, &bytes, base_ip, DecoderOptions::NONE);

    let insn0 = decoder.decode();
    assert_eq!(insn0.mnemonic(), Mnemonic::Push);
    assert_eq!(insn0.len(), 1);
    assert_eq!(insn0.op_count(), 1);
    assert_eq!(insn0.op0_kind(), OpKind::Register);
    assert_eq!(insn0.op0_register(), Register::RCX);

    let insn1 = decoder.decode();
    let off1 = decoder.get_constant_offsets(&insn1);
    assert_eq!(insn1.mnemonic(), Mnemonic::Mov);
    assert_eq!(insn1.len(), 10);
    assert_eq!(insn1.op_count(), 2);
    assert_eq!(insn1.op0_kind(), OpKind::Register);
    assert_eq!(insn1.op0_register(), Register::RCX);
    assert_eq!(insn1.op1_kind(), OpKind::Immediate64);
    assert_eq!(insn1.immediate64(), 0xB4E1_92D3_47A5_0009);
    assert!(off1.has_immediate());
    assert_eq!(off1.immediate_offset(), 2);
    assert_eq!(off1.immediate_size(), 8);

    let insn2 = decoder.decode();
    assert_eq!(insn2.mnemonic(), Mnemonic::Cpuid);
    assert_eq!(insn2.len(), 2);
    assert_eq!(insn2.op_count(), 0);

    let insn3 = decoder.decode();
    assert_eq!(insn3.mnemonic(), Mnemonic::Pop);
    assert_eq!(insn3.len(), 1);
    assert_eq!(insn3.op_count(), 1);
    assert_eq!(insn3.op0_kind(), OpKind::Register);
    assert_eq!(insn3.op0_register(), Register::RCX);

    assert!(!decoder.can_decode());
    assert_eq!(decoder.position(), MONITOR_STUB_SIZE);
}
