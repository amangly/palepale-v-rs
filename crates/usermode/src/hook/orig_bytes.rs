//! Original-byte collection and RIP-relative relocation for inline kernel hooks.
//!
//! Reference source: `reference-hyper-reV/usermode/src/hook/orig_bytes.hpp`.

use crate::arch::MAX_INSN_SIZE;
use iced_x86::{
    Code, Decoder, DecoderError, DecoderOptions, Encoder, Instruction, Mnemonic, OpKind, Register,
};

const _: () = assert!(core::mem::size_of::<usize>() == 8);

/// A 32-bit relative displacement field inside relocated bytes that can only be
/// patched once the stub's final virtual address is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fixup {
    /// Byte offset of the 4-byte `rel32` field within `Relocated::bytes`.
    pub at: usize,
    /// Byte offset immediately after the instruction containing the `rel32` field.
    pub end: usize,
    /// Absolute 64-bit target virtual address referenced by the instruction.
    pub target: usize,
}

/// Displaced original prologue bytes rewritten for execution from a hook stub.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Relocated {
    pub bytes: Vec<u8>,
    pub fixups: Vec<Fixup>,
    pub consumed: usize,
}

/// Branches that exist only with an 8-bit displacement and can never be widened
/// to a `rel32` encoding.
fn is_blacklisted_short_branch(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Jcxz
            | Mnemonic::Jecxz
            | Mnemonic::Jrcxz
            | Mnemonic::Loop
            | Mnemonic::Loope
            | Mnemonic::Loopne
    )
}

enum RelocKind {
    None,
    Blacklisted,
    Unsupported,
    RipRelMem { target: usize },
    NearBranch64 { target: usize },
}

fn classify_reloc(insn: &Instruction) -> RelocKind {
    if is_blacklisted_short_branch(insn.mnemonic()) {
        return RelocKind::Blacklisted;
    }

    let has_mem_op = insn.op_kinds().any(|kind| kind == OpKind::Memory);
    let is_ip_rel_mem = has_mem_op && insn.is_ip_rel_memory_operand();

    let mut near_branch: Option<OpKind> = None;
    for kind in insn.op_kinds() {
        match kind {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                near_branch = Some(kind);
                break;
            }
            _ => {}
        }
    }

    if is_ip_rel_mem && near_branch.is_some() {
        return RelocKind::Unsupported;
    }

    if is_ip_rel_mem {
        if insn.memory_base() == Register::RIP {
            return RelocKind::RipRelMem {
                target: insn.ip_rel_memory_address() as usize,
            };
        }
        return RelocKind::Unsupported;
    }

    if let Some(kind) = near_branch {
        if kind == OpKind::NearBranch64 && insn.op0_kind() == OpKind::NearBranch64 {
            return RelocKind::NearBranch64 {
                target: insn.near_branch_target() as usize,
            };
        }
        return RelocKind::Unsupported;
    }

    RelocKind::None
}

fn widen_near_branch(code: Code) -> Code {
    match code {
        Code::Xbegin_rel16 => Code::Xbegin_rel32,
        other => other.as_near_branch(),
    }
}

fn relocate_rip_rel_mem(insn: &Instruction, target: usize, out: &mut Relocated) -> bool {
    let mut rewritten = *insn;
    // Encode at placeholder IP 0 with target 0 so the temporary displacement
    // always fits in `i32`; the true `target` is recorded in `Fixup`.
    rewritten.set_memory_displacement64(0);

    let mut encoder = Encoder::new(64);
    let Ok(encoded_len) = encoder.encode(&rewritten, 0) else {
        crate::log_err!("hook: failed to encode {:?}", insn.mnemonic());
        return false;
    };

    let co = encoder.get_constant_offsets();
    let emitted = encoder.take_buffer();
    let rel_off = co.displacement_offset();

    if !co.has_displacement()
        || co.displacement_size() != 4
        || emitted.len() != encoded_len
        || rel_off
            .checked_add(4)
            .is_none_or(|end| end > emitted.len())
    {
        crate::log_err!(
            "hook: re-encoded {:?} has no rel32 to aim",
            insn.mnemonic()
        );
        return false;
    }

    let base = out.bytes.len();
    out.bytes.extend_from_slice(&emitted);
    out.fixups.push(Fixup {
        at: base + rel_off,
        end: out.bytes.len(),
        target,
    });
    true
}

fn relocate_near_branch(insn: &Instruction, target: usize, out: &mut Relocated) -> bool {
    let mut rewritten = *insn;
    rewritten.set_code(widen_near_branch(rewritten.code()));
    // Encode at placeholder IP 0 with target 0 so the temporary displacement
    // always fits in `i32`; the true `target` is recorded in `Fixup`.
    rewritten.set_near_branch64(0);

    let mut encoder = Encoder::new(64);
    let Ok(encoded_len) = encoder.encode(&rewritten, 0) else {
        crate::log_err!("hook: failed to encode {:?}", insn.mnemonic());
        return false;
    };

    let co = encoder.get_constant_offsets();
    let emitted = encoder.take_buffer();
    let rel_off = co.immediate_offset();

    if !co.has_immediate()
        || co.immediate_size() != 4
        || emitted.len() != encoded_len
        || rel_off
            .checked_add(4)
            .is_none_or(|end| end > emitted.len())
    {
        crate::log_err!(
            "hook: re-encoded {:?} has no rel32 to aim",
            insn.mnemonic()
        );
        return false;
    }

    let base = out.bytes.len();
    out.bytes.extend_from_slice(&emitted);
    out.fixups.push(Fixup {
        at: base + rel_off,
        end: out.bytes.len(),
        target,
    });
    true
}

/// Reads bytes starting at `va` using `read_mem`, decodes complete 64-bit
/// instructions until at least `min_size` bytes have been consumed, and rewrites
/// position-dependent instructions so they can execute from a relocated stub.
pub fn collect_orig_bytes(
    va: usize,
    min_size: usize,
    mut read_mem: impl FnMut(u64, &mut [u8]) -> bool,
) -> Option<Relocated> {
    let window_len = min_size.checked_add(MAX_INSN_SIZE)?;
    let mut window = vec![0u8; window_len];

    if !read_mem(va as u64, &mut window) {
        crate::log_err!("hook: failed to read bytes at {:#x}", va);
        return None;
    }

    let mut decoder = Decoder::with_ip(64, &window, va as u64, DecoderOptions::NONE);
    let mut out = Relocated::default();

    while out.consumed < min_size {
        if !decoder.can_decode() {
            crate::log_err!("hook: decode failed at offset {}", out.consumed);
            return None;
        }

        let insn = decoder.decode();
        let insn_len = insn.len();

        if insn.is_invalid()
            || decoder.last_error() != DecoderError::None
            || insn_len == 0
            || insn_len > window.len() - out.consumed
        {
            crate::log_err!("hook: decode failed at offset {}", out.consumed);
            return None;
        }

        match classify_reloc(&insn) {
            RelocKind::Blacklisted => {
                crate::log_err!(
                    "hook: {:?} has no rel32 form, pick another target",
                    insn.mnemonic()
                );
                return None;
            }
            RelocKind::Unsupported => {
                crate::log_err!(
                    "hook: no relocatable operand on {:?} at offset {}",
                    insn.mnemonic(),
                    out.consumed
                );
                return None;
            }
            RelocKind::RipRelMem { target } => {
                if !relocate_rip_rel_mem(&insn, target, &mut out) {
                    return None;
                }
            }
            RelocKind::NearBranch64 { target } => {
                if !relocate_near_branch(&insn, target, &mut out) {
                    return None;
                }
            }
            RelocKind::None => {
                out.bytes
                    .extend_from_slice(&window[out.consumed..out.consumed + insn_len]);
            }
        }

        out.consumed += insn_len;
    }

    Some(out)
}

enum PatchError {
    OutOfBounds,
    OutOfRange,
}

fn compute_patch(
    stub_len: usize,
    base: usize,
    fixup: &Fixup,
    stub_va: usize,
) -> Result<(usize, i32), PatchError> {
    let min_end = fixup.at.checked_add(4).ok_or(PatchError::OutOfBounds)?;
    if fixup.end < min_end {
        return Err(PatchError::OutOfBounds);
    }

    let patch_at = base.checked_add(fixup.at).ok_or(PatchError::OutOfBounds)?;
    let patch_end = patch_at.checked_add(4).ok_or(PatchError::OutOfBounds)?;
    if patch_end > stub_len {
        return Err(PatchError::OutOfBounds);
    }

    let from = (stub_va as u64)
        .wrapping_add(base as u64)
        .wrapping_add(fixup.end as u64);
    let delta = (fixup.target as u64).wrapping_sub(from) as i64;
    let rel = i32::try_from(delta).map_err(|_| PatchError::OutOfRange)?;
    Ok((patch_at, rel))
}

/// Patches every `rel32` fixup inside `stub` (where relocated bytes start at
/// `base`) for execution at `stub_va`.
///
/// Validation runs across all fixups before any byte is written, guaranteeing
/// zero partial mutation if any fixup is out of bounds or out of `i32` range.
pub fn resolve_fixups(
    stub: &mut [u8],
    base: usize,
    fixups: &[Fixup],
    stub_va: usize,
) -> bool {
    let stub_len = stub.len();

    for fixup in fixups {
        match compute_patch(stub_len, base, fixup, stub_va) {
            Ok(_) => {}
            Err(PatchError::OutOfBounds) => {
                crate::log_err!(
                    "hook: fixup at {:#x} (base {:#x}) is out of stub bounds ({:#x})",
                    fixup.at,
                    base,
                    stub_len
                );
                return false;
            }
            Err(PatchError::OutOfRange) => {
                crate::log_err!(
                    "hook: {:#x} is out of rel32 range from the stub",
                    fixup.target
                );
                return false;
            }
        }
    }

    for fixup in fixups {
        if let Ok((patch_at, rel)) = compute_patch(stub_len, base, fixup, stub_va) {
            stub[patch_at..patch_at + 4].copy_from_slice(&rel.to_le_bytes());
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::{
        Fixup, Relocated, collect_orig_bytes, is_blacklisted_short_branch, resolve_fixups,
    };
    use crate::arch::MAX_INSN_SIZE;
    use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    const KERNEL_VA: usize = 0xFFFF_F801_2000_1000;

    fn make_reader(code: &[u8]) -> impl FnMut(u64, &mut [u8]) -> bool + '_ {
        move |_addr, out| {
            out.fill(0x90);
            let copy_len = code.len().min(out.len());
            out[..copy_len].copy_from_slice(&code[..copy_len]);
            true
        }
    }

    fn decode_all(bytes: &[u8], ip: usize) -> Vec<iced_x86::Instruction> {
        let mut decoder = Decoder::with_ip(64, bytes, ip as u64, DecoderOptions::NONE);
        let mut insns = Vec::new();
        while decoder.can_decode() {
            let insn = decoder.decode();
            assert!(!insn.is_invalid(), "decoded invalid instruction at {ip:#x}");
            insns.push(insn);
        }
        assert_eq!(decoder.position(), bytes.len());
        insns
    }

    #[test]
    fn collect_non_relative_verbatim_and_instruction_boundaries() {
        // 5 + 5 + 1 + 4 = 15 bytes (crosses min_size = 14 on the final 4-byte `sub rsp, 0x28`).
        let prologue: [u8; 15] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], rbx      (5)
            0x48, 0x89, 0x74, 0x24, 0x10, // mov [rsp+0x10], rsi   (5)
            0x57, // push rdi              (1)
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28         (4)
        ];

        let mut observed_va = None;
        let mut observed_len = None;
        let mut all_zero_on_entry = false;
        let mut call_count = 0usize;

        let reloc = collect_orig_bytes(KERNEL_VA, 14, |addr, buf| {
            call_count += 1;
            observed_va = Some(addr);
            observed_len = Some(buf.len());
            all_zero_on_entry = buf.iter().all(|&b| b == 0);
            buf.fill(0xCC);
            buf[..prologue.len()].copy_from_slice(&prologue);
            true
        })
        .expect("non-relative prologue should collect cleanly");

        assert_eq!(call_count, 1);
        assert_eq!(observed_va, Some(KERNEL_VA as u64));
        assert_eq!(observed_len, Some(14 + MAX_INSN_SIZE));
        assert!(all_zero_on_entry);
        assert_eq!(reloc.consumed, 15);
        assert_eq!(reloc.bytes, prologue);
        assert!(reloc.fixups.is_empty());

        // Non-relative memory/indirect forms: `[rbp+disp32]`, SIB `[disp32]`, `call rax`, `jmp [rax]`.
        let non_rel_mem: [u8; 19] = [
            0x48, 0x8B, 0x85, 0x00, 0x01, 0x00, 0x00, // mov rax, [rbp+0x100]  (7)
            0x48, 0x8B, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, // mov rax, [0x10]       (8)
            0xFF, 0xD0, // call rax              (2)
            0xFF, 0x20, // jmp qword ptr [rax]   (2)
        ];
        let reloc_mem_14 = collect_orig_bytes(KERNEL_VA, 14, make_reader(&non_rel_mem))
            .expect("non-relative memory operands should be copied verbatim");
        assert_eq!(reloc_mem_14.consumed, 15);
        assert_eq!(reloc_mem_14.bytes, non_rel_mem[..15]);
        assert!(reloc_mem_14.fixups.is_empty());

        let reloc_mem_all =
            collect_orig_bytes(KERNEL_VA, non_rel_mem.len(), make_reader(&non_rel_mem))
                .expect("all non-relative memory and indirect forms should copy verbatim");
        assert_eq!(reloc_mem_all.consumed, non_rel_mem.len());
        assert_eq!(reloc_mem_all.bytes, non_rel_mem);
        assert!(reloc_mem_all.fixups.is_empty());

        // Exact 14-byte boundary: `mov rax, [rbp+0x100]` (7) + `mov rax, [rbp+0x100]` (7) = 14.
        let exact14: [u8; 14] = [
            0x48, 0x8B, 0x85, 0x00, 0x01, 0x00, 0x00, 0x48, 0x8B, 0x85, 0x00, 0x01, 0x00, 0x00,
        ];
        let reloc_exact = collect_orig_bytes(KERNEL_VA, 14, make_reader(&exact14))
            .expect("exact 14-byte boundary should succeed");
        assert_eq!(reloc_exact.consumed, 14);
        assert_eq!(reloc_exact.bytes, exact14);
        assert!(reloc_exact.fixups.is_empty());

        // `min_size == 0` performs the 15-byte read and returns an empty `Relocated`.
        let mut zero_len = 0usize;
        let reloc_zero = collect_orig_bytes(KERNEL_VA, 0, |_addr, buf| {
            zero_len = buf.len();
            true
        });
        assert_eq!(zero_len, MAX_INSN_SIZE);
        assert_eq!(reloc_zero, Some(Relocated::default()));

        // `min_size + MAX_INSN_SIZE` overflow fails without invoking `read_mem`.
        let mut overflow_called = false;
        let overflow_res = collect_orig_bytes(KERNEL_VA, usize::MAX, |_addr, _buf| {
            overflow_called = true;
            true
        });
        assert_eq!(overflow_res, None);
        assert!(!overflow_called);
    }

    #[test]
    fn relocate_rip_relative_memory_loads_stores_and_trailing_immediates() {
        // Sequence exercising RIP-relative load, negative LEA, store, disp32+imm8, disp32+imm32,
        // and RIP-relative indirect jmp/call.
        let code: [u8; 50] = [
            // 0..7: mov rax, [rip + 0x1234] -> target = VA + 7 + 0x1234
            0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00,
            // 7..14: lea rcx, [rip - 0x200] -> target = VA + 14 - 0x200
            0x48, 0x8D, 0x0D, 0x00, 0xFE, 0xFF, 0xFF,
            // 14..21: mov [rip + 0x0400], rdx -> target = VA + 21 + 0x0400
            0x48, 0x89, 0x15, 0x00, 0x04, 0x00, 0x00,
            // 21..28: cmp dword ptr [rip + 0x0050], 0 (imm8 after disp32) -> target = VA + 28 + 0x50
            0x83, 0x3D, 0x50, 0x00, 0x00, 0x00, 0x00,
            // 28..38: cmp dword ptr [rip + 0x0080], 0x1234_5678 (imm32 after disp32) -> target = VA + 38 + 0x80
            0x81, 0x3D, 0x80, 0x00, 0x00, 0x00, 0x78, 0x56, 0x34, 0x12,
            // 38..44: jmp qword ptr [rip + 0x0300] -> target = VA + 44 + 0x0300
            0xFF, 0x25, 0x00, 0x03, 0x00, 0x00,
            // 44..50: call qword ptr [rip - 0x0100] -> target = VA + 50 - 0x0100
            0xFF, 0x15, 0x00, 0xFF, 0xFF, 0xFF,
        ];

        let expected_targets: [usize; 7] = [
            KERNEL_VA + 7 + 0x1234,
            KERNEL_VA + 14 - 0x0200,
            KERNEL_VA + 21 + 0x0400,
            KERNEL_VA + 28 + 0x0050,
            KERNEL_VA + 38 + 0x0080,
            KERNEL_VA + 44 + 0x0300,
            KERNEL_VA + 50 - 0x0100,
        ];

        let reloc = collect_orig_bytes(KERNEL_VA, code.len(), make_reader(&code))
            .expect("RIP-relative memory sequence should relocate");
        assert_eq!(reloc.consumed, code.len());
        assert_eq!(reloc.bytes.len(), code.len());
        assert_eq!(reloc.fixups.len(), 7);

        // Verify exact `at` and `end` boundaries, especially when trailing immediates follow disp32.
        assert_eq!(
            reloc.fixups[3],
            Fixup {
                at: 21 + 2,
                end: 28,
                target: expected_targets[3],
            }
        );
        assert_eq!(
            reloc.fixups[4],
            Fixup {
                at: 28 + 2,
                end: 38,
                target: expected_targets[4],
            }
        );

        let base = 16usize;
        let suffix_len = 8usize;
        let stub_vas: [usize; 2] = [
            KERNEL_VA.wrapping_add(0x0123_4000), // higher kernel VA
            KERNEL_VA.wrapping_sub(0x0234_5000), // lower kernel VA
        ];

        for stub_va in stub_vas {
            let mut stub = vec![0xA5u8; base + reloc.bytes.len() + suffix_len];
            stub[base..base + reloc.bytes.len()].copy_from_slice(&reloc.bytes);

            assert!(resolve_fixups(&mut stub, base, &reloc.fixups, stub_va));
            assert!(stub[..base].iter().all(|&b| b == 0xA5));
            assert!(stub[base + reloc.bytes.len()..].iter().all(|&b| b == 0xA5));

            let decoded = decode_all(
                &stub[base..base + reloc.bytes.len()],
                stub_va.wrapping_add(base),
            );
            assert_eq!(decoded.len(), 7);

            let expected_mnemonics = [
                Mnemonic::Mov,
                Mnemonic::Lea,
                Mnemonic::Mov,
                Mnemonic::Cmp,
                Mnemonic::Cmp,
                Mnemonic::Jmp,
                Mnemonic::Call,
            ];

            for (i, insn) in decoded.iter().enumerate() {
                assert_eq!(insn.mnemonic(), expected_mnemonics[i], "insn {i}");
                assert!(insn.is_ip_rel_memory_operand(), "insn {i}");
                assert_eq!(insn.memory_base(), Register::RIP, "insn {i}");
                assert_eq!(
                    insn.ip_rel_memory_address(),
                    expected_targets[i] as u64,
                    "insn {i} at stub_va {stub_va:#x}"
                );
            }

            // Confirm trailing immediates after disp32 survived patching verbatim.
            assert_eq!(decoded[3].op1_kind(), OpKind::Immediate8to32);
            assert_eq!(decoded[3].immediate8to32(), 0);
            assert_eq!(decoded[4].op1_kind(), OpKind::Immediate32);
            assert_eq!(decoded[4].immediate32(), 0x1234_5678);
        }
    }

    #[test]
    fn relocate_short_and_near_branches_and_calls() {
        // Explicit coverage for `jmp short`, `je short`, `jne short`, `jg short`, `jl short`,
        // `call rel32`, `jmp rel32`, and `je rel32` with positive and negative deltas.
        let code: [u8; 28] = [
            0xEB, 0x10, // 0..2:   jmp short +0x10   -> VA + 2 + 0x10
            0xEB, 0xF8, // 2..4:   jmp short -0x08   -> VA + 4 - 8
            0x74, 0x10, // 4..6:   je short +0x10    -> VA + 6 + 0x10
            0x75, 0xF8, // 6..8:   jne short -0x08   -> VA + 8 - 8
            0x7F, 0x7F, // 8..10:  jg short +0x7F    -> VA + 10 + 127
            0x7C, 0x80, // 10..12: jl short -0x80    -> VA + 12 - 128
            0xE8, 0x00, 0x20, 0x00, 0x00, // 12..17: call rel32 +0x2000 -> VA + 17 + 0x2000
            0xE9, 0x00, 0xD0, 0xFF, 0xFF, // 17..22: jmp rel32 -0x3000  -> VA + 22 - 0x3000
            0x0F, 0x84, 0x00, 0x40, 0x00, 0x00, // 22..28: je rel32 +0x4000   -> VA + 28 + 0x4000
        ];

        let expected_targets: [usize; 9] = [
            KERNEL_VA + 2 + 0x10,
            KERNEL_VA + 4 - 8,
            KERNEL_VA + 6 + 0x10,
            KERNEL_VA + 8 - 8,
            KERNEL_VA + 10 + 127,
            KERNEL_VA + 12 - 128,
            KERNEL_VA + 17 + 0x2000,
            KERNEL_VA + 22 - 0x3000,
            KERNEL_VA + 28 + 0x4000,
        ];

        let expected_codes: [Code; 9] = [
            Code::Jmp_rel32_64,
            Code::Jmp_rel32_64,
            Code::Je_rel32_64,
            Code::Jne_rel32_64,
            Code::Jg_rel32_64,
            Code::Jl_rel32_64,
            Code::Call_rel32_64,
            Code::Jmp_rel32_64,
            Code::Je_rel32_64,
        ];

        let reloc = collect_orig_bytes(KERNEL_VA, code.len(), make_reader(&code))
            .expect("branch sequence should relocate");
        assert_eq!(reloc.consumed, code.len());
        // 2x jmp(5) + 4x jcc(6) + call(5) + jmp(5) + je(6) = 50 bytes.
        assert_eq!(reloc.bytes.len(), 50);
        assert_eq!(reloc.fixups.len(), 9);

        for stub_va in [
            KERNEL_VA.wrapping_add(0x0080_0000),
            KERNEL_VA.wrapping_sub(0x0080_0000),
        ] {
            let mut stub = reloc.bytes.clone();
            assert!(resolve_fixups(&mut stub, 0, &reloc.fixups, stub_va));

            let decoded = decode_all(&stub, stub_va);
            assert_eq!(decoded.len(), 9);
            for (i, insn) in decoded.iter().enumerate() {
                assert_eq!(insn.code(), expected_codes[i], "branch {i}");
                assert_eq!(insn.op0_kind(), OpKind::NearBranch64, "branch {i}");
                assert_eq!(
                    insn.near_branch_target(),
                    expected_targets[i] as u64,
                    "branch {i} at stub_va {stub_va:#x}"
                );
            }
        }

        // Exhaustively verify all 16 short conditional jump opcodes `0x70..=0x7F` (`jo`..`jg`)
        // for both positive and negative 8-bit displacements.
        for opcode in 0x70u8..=0x7Fu8 {
            for disp in [0x24i8, -0x1Ci8] {
                let raw = [opcode, disp as u8];
                let orig_insn =
                    Decoder::with_ip(64, &raw, KERNEL_VA as u64, DecoderOptions::NONE).decode();
                let expected_target = (KERNEL_VA as u64)
                    .wrapping_add(2)
                    .wrapping_add(disp as i64 as u64);
                assert_eq!(orig_insn.near_branch_target(), expected_target);

                let reloc_jcc = collect_orig_bytes(KERNEL_VA, 2, make_reader(&raw))
                    .expect("all 16 Jcc rel8 forms must widen to rel32");
                assert_eq!(reloc_jcc.consumed, 2);
                assert_eq!(reloc_jcc.bytes.len(), 6);
                assert_eq!(reloc_jcc.bytes[0], 0x0F);
                assert_eq!(reloc_jcc.bytes[1], opcode + 0x10);
                assert_eq!(
                    reloc_jcc.fixups,
                    vec![Fixup {
                        at: 2,
                        end: 6,
                        target: expected_target as usize,
                    }]
                );

                let stub_va = KERNEL_VA.wrapping_add(0x0010_0000);
                let mut stub = reloc_jcc.bytes.clone();
                assert!(resolve_fixups(&mut stub, 0, &reloc_jcc.fixups, stub_va));

                let widened =
                    Decoder::with_ip(64, &stub, stub_va as u64, DecoderOptions::NONE).decode();
                assert_eq!(widened.len(), 6);
                assert_eq!(widened.mnemonic(), orig_insn.mnemonic());
                assert_eq!(widened.near_branch_target(), expected_target);
            }
        }
    }

    #[test]
    fn relocate_mixed_kernel_prologue_with_stub_base_offset() {
        // Real-world kernel prologue shape:
        //   mov [rsp+8], rbx          (5B, verbatim)
        //   mov rax, [rip + 0x1000]   (7B, RIP-relative load)
        //   je short +0x10            (2B, widened to 6B rel32)
        // Total consumed = 14B, relocated = 18B.
        let prologue: [u8; 14] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], rbx
            0x48, 0x8B, 0x05, 0x00, 0x10, 0x00, 0x00, // mov rax, [rip+0x1000]
            0x74, 0x10, // je short +0x10
        ];

        let target_mem = KERNEL_VA + 12 + 0x1000;
        let target_br = KERNEL_VA + 14 + 0x10;

        let reloc = collect_orig_bytes(KERNEL_VA, 14, make_reader(&prologue))
            .expect("mixed prologue should relocate");
        assert_eq!(reloc.consumed, 14);
        assert_eq!(reloc.bytes.len(), 18);
        assert_eq!(
            reloc.fixups,
            vec![
                Fixup {
                    at: 5 + 3,
                    end: 5 + 7,
                    target: target_mem,
                },
                Fixup {
                    at: 12 + 2,
                    end: 12 + 6,
                    target: target_br,
                },
            ]
        );

        // Place relocated bytes after a 14-byte monitor prefix and before a 14-byte return jmp suffix.
        let base = 14usize;
        let stub_va = KERNEL_VA.wrapping_add(0x0040_0000);
        let mut stub = vec![0x5Au8; base + reloc.bytes.len() + 14];
        stub[base..base + reloc.bytes.len()].copy_from_slice(&reloc.bytes);

        assert!(resolve_fixups(&mut stub, base, &reloc.fixups, stub_va));
        assert!(stub[..base].iter().all(|&b| b == 0x5A));
        assert!(stub[base + reloc.bytes.len()..].iter().all(|&b| b == 0x5A));

        let decoded = decode_all(
            &stub[base..base + reloc.bytes.len()],
            stub_va.wrapping_add(base),
        );
        assert_eq!(decoded.len(), 3);
        assert_eq!(&stub[base..base + 5], &prologue[..5]);
        assert_eq!(decoded[0].mnemonic(), Mnemonic::Mov);
        assert_eq!(decoded[1].mnemonic(), Mnemonic::Mov);
        assert_eq!(decoded[1].ip_rel_memory_address(), target_mem as u64);
        assert_eq!(decoded[2].code(), Code::Je_rel32_64);
        assert_eq!(decoded[2].near_branch_target(), target_br as u64);
    }

    #[test]
    fn reject_blacklisted_short_branches_and_eip_relative() {
        // Explicit predicate coverage for all 6 blacklisted mnemonics (including 16/32-bit `Jcxz`)
        // plus positive non-blacklisted controls.
        for mnemonic in [
            Mnemonic::Jcxz,
            Mnemonic::Jecxz,
            Mnemonic::Jrcxz,
            Mnemonic::Loop,
            Mnemonic::Loope,
            Mnemonic::Loopne,
        ] {
            assert!(is_blacklisted_short_branch(mnemonic), "{mnemonic:?}");
        }
        for allowed in [Mnemonic::Jmp, Mnemonic::Je, Mnemonic::Call, Mnemonic::Mov] {
            assert!(!is_blacklisted_short_branch(allowed), "{allowed:?}");
        }

        // All 64-bit-decodable blacklisted encodings: jrcxz, jecxz, loop, loope, loopne (RCX & ECX).
        let blacklisted_cases: [&[u8]; 8] = [
            &[0xE3, 0x04],       // jrcxz +4
            &[0x67, 0xE3, 0x04], // jecxz +4
            &[0xE2, 0xFE],       // loop -2 (rcx)
            &[0x67, 0xE2, 0xFE], // loop -2 (ecx)
            &[0xE1, 0x02],       // loope +2 (rcx)
            &[0x67, 0xE1, 0x02], // loope +2 (ecx)
            &[0xE0, 0xFC],       // loopne -4 (rcx)
            &[0x67, 0xE0, 0xFC], // loopne -4 (ecx)
        ];

        let prefix: [u8; 5] = [0x48, 0x89, 0x5C, 0x24, 0x08]; // mov [rsp+8], rbx

        for insn_bytes in blacklisted_cases {
            // Rejected at offset 0.
            assert_eq!(
                collect_orig_bytes(KERNEL_VA, 14, make_reader(insn_bytes)),
                None,
                "offset-0 blacklisted bytes {insn_bytes:02x?} must be rejected"
            );

            // Rejected mid-prologue after a valid non-relative instruction.
            let mut mid = Vec::from(prefix);
            mid.extend_from_slice(insn_bytes);
            assert_eq!(
                collect_orig_bytes(KERNEL_VA, 14, make_reader(&mid)),
                None,
                "mid-prologue blacklisted bytes {insn_bytes:02x?} must be rejected"
            );
        }

        // Positive control: replacing the blacklisted instruction with `je short +4` succeeds.
        let mut positive = Vec::from(prefix);
        positive.extend_from_slice(&[0x74, 0x04]);
        let positive_reloc = collect_orig_bytes(KERNEL_VA, 14, make_reader(&positive))
            .expect("positive control with `je short +4` must succeed");
        assert_eq!(positive_reloc.fixups.len(), 1);

        // 32-bit EIP-relative memory operand (`67` address-size override) must be rejected cleanly.
        let eip_rel: [u8; 8] = [0x67, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00];
        assert_eq!(
            collect_orig_bytes(KERNEL_VA, 14, make_reader(&eip_rel)),
            None
        );

        // Positive control without `0x67` is a valid RIP-relative load and succeeds.
        let rip_rel = &eip_rel[1..];
        let rip_reloc = collect_orig_bytes(KERNEL_VA, 14, make_reader(rip_rel))
            .expect("RIP-relative positive control must succeed");
        assert_eq!(rip_reloc.fixups.len(), 1);
    }

    #[test]
    fn reject_read_failure_and_invalid_opcodes() {
        // Read callback failure returns `None`.
        let failed_read = collect_orig_bytes(KERNEL_VA, 14, |_addr, _buf| false);
        assert_eq!(failed_read, None);

        // `0x06` (`push es`) is invalid in 64-bit mode: reject at offset 0 and mid-prologue.
        let invalid_at_0 = [0x06u8];
        assert_eq!(
            collect_orig_bytes(KERNEL_VA, 14, make_reader(&invalid_at_0)),
            None
        );

        let invalid_mid = [0x48, 0x89, 0x5C, 0x24, 0x08, 0x06];
        assert_eq!(
            collect_orig_bytes(KERNEL_VA, 14, make_reader(&invalid_mid)),
            None
        );

        // Invalid `lock nop` (`0xF0 0x90`).
        let invalid_lock = [0xF0u8, 0x90];
        assert_eq!(
            collect_orig_bytes(KERNEL_VA, 14, make_reader(&invalid_lock)),
            None
        );

        // Overlong >15-byte prefix sequence is invalid.
        let overlong_prefixes = [0x66u8; 29];
        assert_eq!(
            collect_orig_bytes(KERNEL_VA, 14, make_reader(&overlong_prefixes)),
            None
        );

        // Positive control: replacing `0x06` at offset 5 with `0x90` succeeds.
        let valid_mid = [0x48, 0x89, 0x5C, 0x24, 0x08, 0x90];
        assert!(collect_orig_bytes(KERNEL_VA, 14, make_reader(&valid_mid)).is_some());
    }

    #[test]
    fn resolve_fixups_exact_i32_boundaries_and_overflow_rejection() {
        // Empty fixup list succeeds without touching `stub`.
        let mut untouched = [0xAAu8; 8];
        assert!(resolve_fixups(&mut untouched, 0, &[], KERNEL_VA));
        assert_eq!(untouched, [0xAAu8; 8]);

        // Exact `i32::MAX` (+0x7FFF_FFFF) boundary on a 5-byte `jmp rel32` (`E9 <rel32>`).
        let stub_va: usize = 0xFFFF_F801_0000_0000;
        let base = 3usize;
        let from = stub_va + base + 5;

        let max_target = (from as u64).wrapping_add(i32::MAX as u64) as usize;
        let mut stub_max = [0xCC, 0xCC, 0xCC, 0xE9, 0x00, 0x00, 0x00, 0x00, 0xCC];
        let max_fixup = Fixup {
            at: 1,
            end: 5,
            target: max_target,
        };
        assert!(resolve_fixups(&mut stub_max, base, &[max_fixup], stub_va));
        assert_eq!(&stub_max[base + 1..base + 5], &[0xFF, 0xFF, 0xFF, 0x7F]);
        let decoded_max = decode_all(&stub_max[base..base + 5], stub_va + base);
        assert_eq!(decoded_max[0].near_branch_target(), max_target as u64);

        // Exact `i32::MIN` (-0x8000_0000) boundary.
        let min_target = (from as u64).wrapping_add(i32::MIN as i64 as u64) as usize;
        let mut stub_min = [0xCC, 0xCC, 0xCC, 0xE9, 0x00, 0x00, 0x00, 0x00, 0xCC];
        let min_fixup = Fixup {
            at: 1,
            end: 5,
            target: min_target,
        };
        assert!(resolve_fixups(&mut stub_min, base, &[min_fixup], stub_va));
        assert_eq!(&stub_min[base + 1..base + 5], &[0x00, 0x00, 0x00, 0x80]);
        let decoded_min = decode_all(&stub_min[base..base + 5], stub_va + base);
        assert_eq!(decoded_min[0].near_branch_target(), min_target as u64);

        // `i32::MAX + 1` (+0x8000_0000) must be rejected with zero mutation.
        let over_max = (from as u64).wrapping_add((i32::MAX as u64) + 1) as usize;
        let orig = [0x11, 0x22, 0x33, 0xE9, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut stub = orig;
        assert!(!resolve_fixups(
            &mut stub,
            base,
            &[Fixup {
                at: 1,
                end: 5,
                target: over_max,
            }],
            stub_va
        ));
        assert_eq!(stub, orig);

        // `i32::MIN - 1` (-0x8000_0001) must be rejected with zero mutation.
        let under_min = (from as u64).wrapping_sub(0x8000_0001) as usize;
        assert!(!resolve_fixups(
            &mut stub,
            base,
            &[Fixup {
                at: 1,
                end: 5,
                target: under_min,
            }],
            stub_va
        ));
        assert_eq!(stub, orig);

        // Cross-half low-to-high VA delta must be rejected.
        assert!(!resolve_fixups(
            &mut stub,
            base,
            &[Fixup {
                at: 1,
                end: 5,
                target: 0x0000_7FF7_0000_1000,
            }],
            stub_va
        ));
        assert_eq!(stub, orig);

        // OOB: `base + at + 4 == stub.len() + 1` (1 byte past end).
        let stub_len = stub.len();
        assert!(!resolve_fixups(
            &mut stub,
            stub_len - 3,
            &[Fixup {
                at: 0,
                end: 4,
                target: stub_va,
            }],
            stub_va
        ));
        assert_eq!(stub, orig);

        // Checked arithmetic overflow on `base` and `at`.
        assert!(!resolve_fixups(
            &mut stub,
            usize::MAX,
            &[Fixup {
                at: 1,
                end: 5,
                target: stub_va,
            }],
            stub_va
        ));
        assert_eq!(stub, orig);

        assert!(!resolve_fixups(
            &mut stub,
            0,
            &[Fixup {
                at: usize::MAX,
                end: usize::MAX,
                target: stub_va,
            }],
            stub_va
        ));
        assert_eq!(stub, orig);

        // Malformed fixup where `end < at + 4`.
        assert!(!resolve_fixups(
            &mut stub,
            0,
            &[Fixup {
                at: 2,
                end: 5,
                target: stub_va,
            }],
            stub_va
        ));
        assert_eq!(stub, orig);
    }

    #[test]
    fn resolve_fixups_is_transactional_on_later_fixup_failure() {
        let stub_va: usize = 0xFFFF_F801_2000_0000;
        let base = 2usize;
        let initial: [u8; 16] = [
            0xAA, 0xBB, // prefix (0..2)
            0xE9, 0x11, 0x22, 0x33, 0x44, // fixup #1 slot at base+1..base+5 (3..7)
            0x0F, 0x84, 0x55, 0x66, 0x77, 0x88, // fixup #2 slot at base+7..base+11 (9..13)
            0xCC, 0xDD, 0xEE, // suffix (13..16)
        ];

        let valid_first = Fixup {
            at: 1,
            end: 5,
            target: stub_va + base + 5 + 0x1234,
        };

        // Failure case A: fixup #1 valid, fixup #2 out of `i32` range -> zero bytes modified.
        let out_of_range_second = Fixup {
            at: 7,
            end: 11,
            target: (stub_va as u64)
                .wrapping_add((base + 11) as u64)
                .wrapping_add((i32::MAX as u64) + 1) as usize,
        };
        let mut stub_range_fail = initial;
        assert!(!resolve_fixups(
            &mut stub_range_fail,
            base,
            &[valid_first, out_of_range_second],
            stub_va
        ));
        assert_eq!(
            stub_range_fail, initial,
            "fixup #1 must not be written when fixup #2 fails range validation"
        );

        // Failure case B: fixup #1 valid, fixup #2 out of `stub` bounds -> zero bytes modified.
        let oob_second = Fixup {
            at: 11, // base(2) + 11 + 4 = 17 > 16
            end: 15,
            target: stub_va + base + 15 + 0x20,
        };
        let mut stub_oob_fail = initial;
        assert!(!resolve_fixups(
            &mut stub_oob_fail,
            base,
            &[valid_first, oob_second],
            stub_va
        ));
        assert_eq!(
            stub_oob_fail, initial,
            "fixup #1 must not be written when fixup #2 fails bounds validation"
        );

        // Failure case C: fixup #1 valid, fixup #2 malformed (`end < at + 4`) -> zero bytes modified.
        let bad_end_second = Fixup {
            at: 7,
            end: 10,
            target: stub_va + base + 10,
        };
        let mut stub_end_fail = initial;
        assert!(!resolve_fixups(
            &mut stub_end_fail,
            base,
            &[valid_first, bad_end_second],
            stub_va
        ));
        assert_eq!(stub_end_fail, initial);

        // Positive control: both fixups valid -> both slots patched accurately, neighbors intact.
        let valid_second = Fixup {
            at: 7,
            end: 11,
            target: stub_va + base + 11 - 0x456,
        };
        let mut stub_ok = initial;
        assert!(resolve_fixups(
            &mut stub_ok,
            base,
            &[valid_first, valid_second],
            stub_va
        ));
        assert_eq!(&stub_ok[..3], &initial[..3]);
        assert_eq!(&stub_ok[3..7], &(0x1234i32).to_le_bytes());
        assert_eq!(&stub_ok[7..9], &initial[7..9]);
        assert_eq!(&stub_ok[9..13], &(-0x456i32).to_le_bytes());
        assert_eq!(&stub_ok[13..], &initial[13..]);
    }
}
