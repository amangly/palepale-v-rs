//! Pure-Rust hook script preprocessor and Intel-syntax x86-64 assembler.
//!
//! Reference source: `reference-hyper-reV/usermode/src/script/script.{hpp,cpp}`
//! (signed specification in `docs/PORTING.md` §3.7, §5 #14, and §5 #60).

use std::collections::HashMap;
use std::path::Path;

use iced_x86::code_asm::registers::{gpr8, gpr16, gpr32, gpr64, xmm};
use iced_x86::code_asm::{
    AsmMemoryOperand, AsmRegister8, AsmRegister16, AsmRegister32, AsmRegister64, AsmRegisterXmm,
    CodeAssembler, CodeLabel, byte_ptr, dword_ptr, ptr, qword_ptr, word_ptr, xmmword_ptr,
};
use iced_x86::{BlockEncoderOptions, Register};

use crate::cmd::alias::AliasMap;

/// Placeholder target IP used for literal `[rip + disp32]` / `[rip - disp32]`
/// operands during `BlockEncoder` layout before patching the exact signed
/// 32-bit displacement. Must stay above every generated `CodeLabel` id and
/// within +/-2 GiB of IP 0.
const RIP_PLACEHOLDER_TARGET: i64 = 0x4000_0000;

/// Assembles an Intel-syntax x86-64 hook script, preprocessing
/// `limp <reg>, <symbol>` lines against `aliases`.
///
/// Returns an empty `Vec` on empty/comment-only input or on assembly failure
/// (logging an error message on unresolved aliases or assembly errors).
pub fn compile(src: &str, aliases: &AliasMap) -> Vec<u8> {
    let resolved = preprocess(src, aliases);
    match assemble_script(&resolved) {
        Ok(bytes) => bytes,
        Err(()) => {
            crate::log_err!("script: assembly failed");
            Vec::new()
        }
    }
}

/// Reads a hook script file as raw bytes and compiles it with [`compile`].
///
/// Logs `"script: empty or missing: <path>"` and returns an empty `Vec` if the
/// file cannot be read or is empty. Returns an empty `Vec` and logs
/// `"script: assembly failed"` if the file bytes are not valid UTF-8.
pub fn compile_file(path: impl AsRef<Path>, aliases: &AliasMap) -> Vec<u8> {
    let path = path.as_ref();
    let bytes = crate::util::file::read_bytes(path);
    if bytes.is_empty() {
        crate::log_err!("script: empty or missing: {}", path.display());
        return Vec::new();
    }
    let Ok(src) = std::str::from_utf8(&bytes) else {
        crate::log_err!("script: assembly failed");
        return Vec::new();
    };
    compile(src, aliases)
}

fn is_c_ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

/// Rewrites `limp <reg>, <symbol>` -> `mov <reg>, 0x<hex>` matching
/// `reference-hyper-reV/usermode/src/script/script.cpp:15-36`.
fn resolve_line(line: &str, aliases: &AliasMap) -> String {
    let mut tokens = line.split(is_c_ascii_space).filter(|s| !s.is_empty());
    let tok0 = tokens.next().unwrap_or("");
    let tok1 = tokens.next().unwrap_or("");
    let tok2 = tokens.next().unwrap_or("");

    if !tok0.eq_ignore_ascii_case("limp") {
        return line.to_string();
    }

    let reg = tok1.strip_suffix(',').unwrap_or(tok1);
    match aliases.get(tok2.as_bytes()) {
        Some(&addr) => format!("mov {reg}, 0x{addr:x}"),
        None => {
            crate::log_err!("script: unresolved alias '{}'", tok2);
            line.to_string()
        }
    }
}

fn preprocess(src: &str, aliases: &AliasMap) -> String {
    let mut out = String::with_capacity(src.len().saturating_add(1));
    for line in src.split('\n') {
        out.push_str(&resolve_line(line, aliases));
        out.push('\n');
    }
    out
}

fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b';' | b'#' => return &line[..i],
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => return &line[..i],
            _ => i += 1,
        }
    }
    line
}

fn trim_c_space(s: &str) -> &str {
    s.trim_matches(is_c_ascii_space)
}

fn is_valid_label_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'.') {
        return false;
    }
    if first == b'.' && bytes.len() < 2 {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn is_reserved_name(s: &str) -> bool {
    if parse_register(s).is_some() {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "rip"
            | "eip"
            | "ip"
            | "es"
            | "cs"
            | "ss"
            | "ds"
            | "fs"
            | "gs"
            | "byte"
            | "word"
            | "dword"
            | "qword"
            | "xmmword"
            | "oword"
            | "ptr"
    )
}

#[derive(Debug)]
enum Item<'a> {
    Label(&'a str),
    Stmt(&'a str),
}

fn collect_items(src: &str) -> Vec<Item<'_>> {
    let mut items = Vec::new();
    for raw_line in src.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let mut rest = trim_c_space(strip_comment(line));
        while !rest.is_empty() {
            if let Some(colon) = rest.find(':') {
                let candidate = &rest[..colon];
                if is_valid_label_name(candidate) && !is_reserved_name(candidate) {
                    items.push(Item::Label(candidate));
                    rest = trim_c_space(&rest[colon + 1..]);
                    continue;
                }
            }
            items.push(Item::Stmt(rest));
            break;
        }
    }
    items
}

fn assemble_script(src: &str) -> Result<Vec<u8>, ()> {
    let items = collect_items(src);
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let mut a = CodeAssembler::new(64).map_err(|_| ())?;
    let mut labels: HashMap<&str, CodeLabel> = HashMap::new();

    // Pass 1: register all label definitions and reject duplicates.
    for item in &items {
        if let Item::Label(name) = *item {
            if labels.contains_key(name) {
                return Err(());
            }
            let lbl = a.create_label();
            labels.insert(name, lbl);
        }
    }
    if (labels.len() as i64) >= RIP_PLACEHOLDER_TARGET {
        return Err(());
    }

    // Pass 2: emit labels, raw data directives, and instructions.
    let mut rip_patches: Vec<(usize, i32)> = Vec::new();
    for item in items {
        match item {
            Item::Label(name) => {
                let lbl = labels.get_mut(name).ok_or(())?;
                a.set_label(lbl).map_err(|_| ())?;
                a.zero_bytes().map_err(|_| ())?;
            }
            Item::Stmt(stmt) => {
                emit_statement(&mut a, stmt, &labels, &mut rip_patches)?;
            }
        }
    }

    let options =
        BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS | BlockEncoderOptions::RETURN_CONSTANT_OFFSETS;
    let result = a.assemble_options(0, options).map_err(|_| ())?;
    let mut code = result.inner.code_buffer;

    for (instr_idx, disp32) in rip_patches {
        let insn_off = *result
            .inner
            .new_instruction_offsets
            .get(instr_idx)
            .ok_or(())?;
        let co = *result.inner.constant_offsets.get(instr_idx).ok_or(())?;
        if insn_off == u32::MAX || !co.has_displacement() || co.displacement_size() != 4 {
            return Err(());
        }
        let patch_at = (insn_off as usize)
            .checked_add(co.displacement_offset())
            .ok_or(())?;
        let patch_end = patch_at.checked_add(4).ok_or(())?;
        if patch_end > code.len() {
            return Err(());
        }
        code[patch_at..patch_end].copy_from_slice(&disp32.to_le_bytes());
    }

    Ok(code)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemSize {
    None,
    Byte,
    Word,
    Dword,
    Qword,
    Xmmword,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegOverride {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
}

#[derive(Clone, Copy, Debug)]
struct ParsedMem {
    operand: AsmMemoryOperand,
    size: MemSize,
    rip_disp: Option<i32>,
}

#[derive(Clone, Copy, Debug)]
enum Operand {
    Reg8(AsmRegister8),
    Reg16(AsmRegister16),
    Reg32(AsmRegister32),
    Reg64(AsmRegister64),
    Xmm(AsmRegisterXmm),
    Mem(ParsedMem),
    Imm(i128),
    Label(CodeLabel),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddrReg {
    R32(AsmRegister32),
    R64(AsmRegister64),
}

fn is_rsp_or_esp(reg: AddrReg) -> bool {
    matches!(reg, AddrReg::R64(r) if r == gpr64::rsp)
        || matches!(reg, AddrReg::R32(r) if r == gpr32::esp)
}

fn parse_register(s: &str) -> Option<Operand> {
    if !s.is_ascii() || s.len() > 5 {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let op = match lower.as_str() {
        // 64-bit GPRs
        "rax" => Operand::Reg64(gpr64::rax),
        "rcx" => Operand::Reg64(gpr64::rcx),
        "rdx" => Operand::Reg64(gpr64::rdx),
        "rbx" => Operand::Reg64(gpr64::rbx),
        "rsp" => Operand::Reg64(gpr64::rsp),
        "rbp" => Operand::Reg64(gpr64::rbp),
        "rsi" => Operand::Reg64(gpr64::rsi),
        "rdi" => Operand::Reg64(gpr64::rdi),
        "r8" => Operand::Reg64(gpr64::r8),
        "r9" => Operand::Reg64(gpr64::r9),
        "r10" => Operand::Reg64(gpr64::r10),
        "r11" => Operand::Reg64(gpr64::r11),
        "r12" => Operand::Reg64(gpr64::r12),
        "r13" => Operand::Reg64(gpr64::r13),
        "r14" => Operand::Reg64(gpr64::r14),
        "r15" => Operand::Reg64(gpr64::r15),

        // 32-bit GPRs
        "eax" => Operand::Reg32(gpr32::eax),
        "ecx" => Operand::Reg32(gpr32::ecx),
        "edx" => Operand::Reg32(gpr32::edx),
        "ebx" => Operand::Reg32(gpr32::ebx),
        "esp" => Operand::Reg32(gpr32::esp),
        "ebp" => Operand::Reg32(gpr32::ebp),
        "esi" => Operand::Reg32(gpr32::esi),
        "edi" => Operand::Reg32(gpr32::edi),
        "r8d" => Operand::Reg32(gpr32::r8d),
        "r9d" => Operand::Reg32(gpr32::r9d),
        "r10d" => Operand::Reg32(gpr32::r10d),
        "r11d" => Operand::Reg32(gpr32::r11d),
        "r12d" => Operand::Reg32(gpr32::r12d),
        "r13d" => Operand::Reg32(gpr32::r13d),
        "r14d" => Operand::Reg32(gpr32::r14d),
        "r15d" => Operand::Reg32(gpr32::r15d),

        // 16-bit GPRs
        "ax" => Operand::Reg16(gpr16::ax),
        "cx" => Operand::Reg16(gpr16::cx),
        "dx" => Operand::Reg16(gpr16::dx),
        "bx" => Operand::Reg16(gpr16::bx),
        "sp" => Operand::Reg16(gpr16::sp),
        "bp" => Operand::Reg16(gpr16::bp),
        "si" => Operand::Reg16(gpr16::si),
        "di" => Operand::Reg16(gpr16::di),
        "r8w" => Operand::Reg16(gpr16::r8w),
        "r9w" => Operand::Reg16(gpr16::r9w),
        "r10w" => Operand::Reg16(gpr16::r10w),
        "r11w" => Operand::Reg16(gpr16::r11w),
        "r12w" => Operand::Reg16(gpr16::r12w),
        "r13w" => Operand::Reg16(gpr16::r13w),
        "r14w" => Operand::Reg16(gpr16::r14w),
        "r15w" => Operand::Reg16(gpr16::r15w),

        // 8-bit GPRs
        "al" => Operand::Reg8(gpr8::al),
        "cl" => Operand::Reg8(gpr8::cl),
        "dl" => Operand::Reg8(gpr8::dl),
        "bl" => Operand::Reg8(gpr8::bl),
        "ah" => Operand::Reg8(gpr8::ah),
        "ch" => Operand::Reg8(gpr8::ch),
        "dh" => Operand::Reg8(gpr8::dh),
        "bh" => Operand::Reg8(gpr8::bh),
        "spl" => Operand::Reg8(gpr8::spl),
        "bpl" => Operand::Reg8(gpr8::bpl),
        "sil" => Operand::Reg8(gpr8::sil),
        "dil" => Operand::Reg8(gpr8::dil),
        "r8b" => Operand::Reg8(gpr8::r8b),
        "r9b" => Operand::Reg8(gpr8::r9b),
        "r10b" => Operand::Reg8(gpr8::r10b),
        "r11b" => Operand::Reg8(gpr8::r11b),
        "r12b" => Operand::Reg8(gpr8::r12b),
        "r13b" => Operand::Reg8(gpr8::r13b),
        "r14b" => Operand::Reg8(gpr8::r14b),
        "r15b" => Operand::Reg8(gpr8::r15b),

        // XMM registers
        "xmm0" => Operand::Xmm(xmm::xmm0),
        "xmm1" => Operand::Xmm(xmm::xmm1),
        "xmm2" => Operand::Xmm(xmm::xmm2),
        "xmm3" => Operand::Xmm(xmm::xmm3),
        "xmm4" => Operand::Xmm(xmm::xmm4),
        "xmm5" => Operand::Xmm(xmm::xmm5),
        "xmm6" => Operand::Xmm(xmm::xmm6),
        "xmm7" => Operand::Xmm(xmm::xmm7),
        "xmm8" => Operand::Xmm(xmm::xmm8),
        "xmm9" => Operand::Xmm(xmm::xmm9),
        "xmm10" => Operand::Xmm(xmm::xmm10),
        "xmm11" => Operand::Xmm(xmm::xmm11),
        "xmm12" => Operand::Xmm(xmm::xmm12),
        "xmm13" => Operand::Xmm(xmm::xmm13),
        "xmm14" => Operand::Xmm(xmm::xmm14),
        "xmm15" => Operand::Xmm(xmm::xmm15),

        _ => return None,
    };
    Some(op)
}

fn parse_addr_reg(s: &str) -> Option<AddrReg> {
    match parse_register(s)? {
        Operand::Reg64(r) => Some(AddrReg::R64(r)),
        Operand::Reg32(r) => Some(AddrReg::R32(r)),
        _ => None,
    }
}

fn parse_imm(s: &str) -> Result<i128, ()> {
    let s = trim_c_space(s);
    if s.is_empty() {
        return Err(());
    }
    let (negative, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };

    let (radix, digits) = if let Some(d) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"))
    {
        (16, d)
    } else if let Some(d) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
        (2, d)
    } else if let Some(d) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
        (8, d)
    } else {
        (10, rest)
    };

    if digits.is_empty()
        || !digits.bytes().all(|b| match radix {
            2 => b == b'0' || b == b'1',
            8 => (b'0'..=b'7').contains(&b),
            10 => b.is_ascii_digit(),
            16 => b.is_ascii_hexdigit(),
            _ => false,
        })
    {
        return Err(());
    }

    let mag = u128::from_str_radix(digits, radix).map_err(|_| ())?;
    if negative {
        let max_neg = (i64::MIN as i128).unsigned_abs();
        if mag > max_neg {
            return Err(());
        }
        Ok(-(mag as i128))
    } else {
        if mag > u64::MAX as u128 {
            return Err(());
        }
        Ok(mag as i128)
    }
}

fn parse_scale(s: &str) -> Option<u8> {
    match parse_imm(s).ok()? {
        1 => Some(1),
        2 => Some(2),
        4 => Some(4),
        8 => Some(8),
        _ => None,
    }
}

fn parse_seg_override(s: &str) -> Option<SegOverride> {
    match s.to_ascii_lowercase().as_str() {
        "es" => Some(SegOverride::Es),
        "cs" => Some(SegOverride::Cs),
        "ss" => Some(SegOverride::Ss),
        "ds" => Some(SegOverride::Ds),
        "fs" => Some(SegOverride::Fs),
        "gs" => Some(SegOverride::Gs),
        _ => None,
    }
}

fn parse_mem_size_prefix(prefix: &str) -> Result<MemSize, ()> {
    let toks: Vec<&str> = prefix
        .split(is_c_ascii_space)
        .filter(|t| !t.is_empty())
        .collect();
    match toks.as_slice() {
        [] => Ok(MemSize::None),
        [a] if a.eq_ignore_ascii_case("ptr") => Ok(MemSize::None),
        [a] => parse_size_kw(a),
        [a, b] if b.eq_ignore_ascii_case("ptr") => parse_size_kw(a),
        _ => Err(()),
    }
}

fn parse_size_kw(kw: &str) -> Result<MemSize, ()> {
    match kw.to_ascii_lowercase().as_str() {
        "byte" => Ok(MemSize::Byte),
        "word" => Ok(MemSize::Word),
        "dword" => Ok(MemSize::Dword),
        "qword" => Ok(MemSize::Qword),
        "xmmword" | "oword" => Ok(MemSize::Xmmword),
        _ => Err(()),
    }
}

fn apply_mem_size_and_seg(
    raw: AsmMemoryOperand,
    size: MemSize,
    seg: Option<SegOverride>,
) -> AsmMemoryOperand {
    let sized = match size {
        MemSize::None => ptr(raw),
        MemSize::Byte => byte_ptr(raw),
        MemSize::Word => word_ptr(raw),
        MemSize::Dword => dword_ptr(raw),
        MemSize::Qword => qword_ptr(raw),
        MemSize::Xmmword => xmmword_ptr(raw),
    };
    match seg {
        None => sized,
        Some(SegOverride::Es) => sized.es(),
        Some(SegOverride::Cs) => sized.cs(),
        Some(SegOverride::Ss) => sized.ss(),
        Some(SegOverride::Ds) => sized.ds(),
        Some(SegOverride::Fs) => sized.fs(),
        Some(SegOverride::Gs) => sized.gs(),
    }
}

fn split_mem_terms(inner: &str) -> Result<Vec<(i8, &str)>, ()> {
    let bytes = inner.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len && is_c_ascii_space(bytes[i] as char) {
        i += 1;
    }
    if i == len {
        return Err(());
    }

    let mut sign: i8 = 1;
    if bytes[i] == b'+' || bytes[i] == b'-' {
        sign = if bytes[i] == b'-' { -1 } else { 1 };
        i += 1;
        while i < len && is_c_ascii_space(bytes[i] as char) {
            i += 1;
        }
        if i == len {
            return Err(());
        }
    }

    let mut terms = Vec::new();
    loop {
        let start = i;
        while i < len && bytes[i] != b'+' && bytes[i] != b'-' {
            i += 1;
        }
        let term = trim_c_space(&inner[start..i]);
        if term.is_empty() {
            return Err(());
        }
        terms.push((sign, term));

        if i == len {
            break;
        }
        sign = if bytes[i] == b'-' { -1 } else { 1 };
        i += 1;
        while i < len && is_c_ascii_space(bytes[i] as char) {
            i += 1;
        }
        if i == len {
            return Err(());
        }
    }

    Ok(terms)
}

fn parse_mem_operand(s: &str, labels: &HashMap<&str, CodeLabel>) -> Result<ParsedMem, ()> {
    let open = s.find('[').ok_or(())?;
    if !s.ends_with(']') {
        return Err(());
    }
    let prefix = trim_c_space(&s[..open]);
    let inner = trim_c_space(&s[open + 1..s.len() - 1]);
    if inner.is_empty() || inner.contains('[') || inner.contains(']') {
        return Err(());
    }

    let (size_prefix, seg) = if let Some(before_colon) = prefix.strip_suffix(':') {
        let before_colon = before_colon.trim_end_matches(is_c_ascii_space);
        let (size_part, seg_tok) = match before_colon.rfind(is_c_ascii_space) {
            Some(pos) => (trim_c_space(&before_colon[..pos]), &before_colon[pos + 1..]),
            None => ("", before_colon),
        };
        let seg_ov = parse_seg_override(seg_tok).ok_or(())?;
        (size_part, Some(seg_ov))
    } else {
        (prefix, None)
    };
    let size = parse_mem_size_prefix(size_prefix)?;

    let terms = split_mem_terms(inner)?;
    let mut base: Option<AddrReg> = None;
    let mut index: Option<(AddrReg, u8)> = None;
    let mut is_rip = false;
    let mut mem_label: Option<CodeLabel> = None;
    let mut disp: i128 = 0;
    let mut has_disp = false;

    for (sign, term) in terms {
        if let Some((lhs, rhs)) = term.split_once('*') {
            if sign != 1 || rhs.contains('*') || is_rip || mem_label.is_some() {
                return Err(());
            }
            let lhs = trim_c_space(lhs);
            let rhs = trim_c_space(rhs);
            let (idx_reg, scale) = if let (Some(r), Some(sc)) =
                (parse_addr_reg(lhs), parse_scale(rhs))
            {
                (r, sc)
            } else if let (Some(sc), Some(r)) = (parse_scale(lhs), parse_addr_reg(rhs)) {
                (r, sc)
            } else {
                return Err(());
            };
            if is_rsp_or_esp(idx_reg) {
                if scale == 1 && base.is_none() {
                    base = Some(idx_reg);
                } else {
                    return Err(());
                }
            } else {
                if index.is_some() {
                    return Err(());
                }
                index = Some((idx_reg, scale));
            }
        } else if term.eq_ignore_ascii_case("rip") {
            if sign != 1 || is_rip || base.is_some() || index.is_some() {
                return Err(());
            }
            is_rip = true;
        } else if let Some(reg) = parse_addr_reg(term) {
            if sign != 1 || is_rip || mem_label.is_some() {
                return Err(());
            }
            if base.is_none() {
                base = Some(reg);
            } else if index.is_none() {
                let prev = base.ok_or(())?;
                if is_rsp_or_esp(reg) {
                    if is_rsp_or_esp(prev) {
                        return Err(());
                    }
                    base = Some(reg);
                    index = Some((prev, 1));
                } else {
                    index = Some((reg, 1));
                }
            } else {
                return Err(());
            }
        } else if let Ok(val) = parse_imm(term) {
            disp = if sign == 1 {
                disp.checked_add(val).ok_or(())?
            } else {
                disp.checked_sub(val).ok_or(())?
            };
            has_disp = true;
        } else if is_valid_label_name(term) && !is_reserved_name(term) {
            if sign != 1 || mem_label.is_some() || base.is_some() || index.is_some() {
                return Err(());
            }
            let &lbl = labels.get(term).ok_or(())?;
            mem_label = Some(lbl);
        } else {
            return Err(());
        }
    }

    if let Some(lbl) = mem_label {
        if base.is_some() || index.is_some() || (has_disp && disp != 0) {
            return Err(());
        }
        let raw = AsmMemoryOperand::from(lbl);
        return Ok(ParsedMem {
            operand: apply_mem_size_and_seg(raw, size, seg),
            size,
            rip_disp: None,
        });
    }

    if is_rip {
        if base.is_some() || index.is_some() {
            return Err(());
        }
        let disp32 = i32::try_from(disp).map_err(|_| ())?;
        let raw = AsmMemoryOperand::from(Register::RIP) + RIP_PLACEHOLDER_TARGET;
        return Ok(ParsedMem {
            operand: apply_mem_size_and_seg(raw, size, seg),
            size,
            rip_disp: Some(disp32),
        });
    }

    let raw = match (base, index) {
        (Some(AddrReg::R64(b)), Some((AddrReg::R64(idx), sc))) => {
            let disp32 = i32::try_from(disp).map_err(|_| ())?;
            (b + idx * sc) + disp32
        }
        (Some(AddrReg::R32(b)), Some((AddrReg::R32(idx), sc))) => {
            if !(i32::MIN as i128..=u32::MAX as i128).contains(&disp) {
                return Err(());
            }
            (b + idx * sc) + (disp as i64)
        }
        (Some(AddrReg::R64(_)), Some((AddrReg::R32(_), _)))
        | (Some(AddrReg::R32(_)), Some((AddrReg::R64(_), _))) => return Err(()),
        (Some(AddrReg::R64(b)), None) => {
            let disp32 = i32::try_from(disp).map_err(|_| ())?;
            b + disp32
        }
        (Some(AddrReg::R32(b)), None) => {
            if !(i32::MIN as i128..=u32::MAX as i128).contains(&disp) {
                return Err(());
            }
            b + (disp as i64)
        }
        (None, Some((AddrReg::R64(idx), sc))) => {
            let disp32 = i32::try_from(disp).map_err(|_| ())?;
            (idx * sc) + disp32
        }
        (None, Some((AddrReg::R32(idx), sc))) => {
            if !(i32::MIN as i128..=u32::MAX as i128).contains(&disp) {
                return Err(());
            }
            (idx * sc) + (disp as i64)
        }
        (None, None) => {
            if !has_disp {
                return Err(());
            }
            if let Ok(u) = u64::try_from(disp) {
                AsmMemoryOperand::from(u)
            } else if let Ok(i) = i64::try_from(disp) {
                AsmMemoryOperand::from(i)
            } else {
                return Err(());
            }
        }
    };

    Ok(ParsedMem {
        operand: apply_mem_size_and_seg(raw, size, seg),
        size,
        rip_disp: None,
    })
}

fn parse_operand(s: &str, labels: &HashMap<&str, CodeLabel>) -> Result<Operand, ()> {
    let s = trim_c_space(s);
    if s.is_empty() {
        return Err(());
    }
    if s.contains('[') {
        return parse_mem_operand(s, labels).map(Operand::Mem);
    }
    if let Some(reg) = parse_register(s) {
        return Ok(reg);
    }
    if let Ok(val) = parse_imm(s) {
        return Ok(Operand::Imm(val));
    }
    if is_valid_label_name(s) && !is_reserved_name(s) {
        let &lbl = labels.get(s).ok_or(())?;
        return Ok(Operand::Label(lbl));
    }
    Err(())
}

fn split_operands(rest: &str) -> Result<Vec<&str>, ()> {
    let rest = trim_c_space(rest);
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in rest.split(',') {
        let p = trim_c_space(part);
        if p.is_empty() {
            return Err(());
        }
        out.push(p);
    }
    Ok(out)
}

fn emit_statement(
    a: &mut CodeAssembler,
    stmt: &str,
    labels: &HashMap<&str, CodeLabel>,
    rip_patches: &mut Vec<(usize, i32)>,
) -> Result<(), ()> {
    let (mnemonic_raw, rest) = match stmt.find(is_c_ascii_space) {
        Some(pos) => (&stmt[..pos], &stmt[pos + 1..]),
        None => (stmt, ""),
    };
    let mnemonic = mnemonic_raw.to_ascii_lowercase();
    let op_strs = split_operands(rest)?;

    if mnemonic == ".byte" || mnemonic == "db" {
        if op_strs.is_empty() {
            return Err(());
        }
        let mut bytes = Vec::with_capacity(op_strs.len());
        for tok in op_strs {
            let v = parse_imm(tok)?;
            let b = u8::try_from(v).map_err(|_| ())?;
            bytes.push(b);
        }
        a.db(&bytes).map_err(|_| ())?;
        return Ok(());
    }

    let mut ops = Vec::with_capacity(op_strs.len());
    for tok in op_strs {
        ops.push(parse_operand(tok, labels)?);
    }

    let rip_disp = ops.iter().find_map(|op| match op {
        Operand::Mem(m) => m.rip_disp,
        _ => None,
    });
    let instr_idx = a.instructions().len();
    emit_instruction(a, &mnemonic, &ops)?;
    if let Some(disp32) = rip_disp {
        if a.instructions().len() != instr_idx + 1 {
            return Err(());
        }
        rip_patches.push((instr_idx, disp32));
    }
    Ok(())
}

fn check_mem_size(actual: MemSize, expected: MemSize) -> Result<(), ()> {
    if actual == MemSize::None || actual == expected {
        Ok(())
    } else {
        Err(())
    }
}

fn imm_for_8(v: i128) -> Result<i32, ()> {
    if (i8::MIN as i128..=u8::MAX as i128).contains(&v) {
        Ok(v as i32)
    } else {
        Err(())
    }
}

fn imm_for_16(v: i128) -> Result<i32, ()> {
    if (i16::MIN as i128..=u16::MAX as i128).contains(&v) {
        Ok(v as i32)
    } else {
        Err(())
    }
}

macro_rules! emit_alu2 {
    ($a:expr, $method:ident, $op0:expr, $op1:expr) => {
        match ($op0, $op1) {
            (Operand::Reg8(d), Operand::Reg8(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Reg16(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg32(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg64(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg8(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Byte)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            (Operand::Reg16(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Word)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            (Operand::Reg32(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            (Operand::Reg64(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Qword)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg8(s)) => {
                check_mem_size(m.size, MemSize::Byte)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg16(s)) => {
                check_mem_size(m.size, MemSize::Word)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg32(s)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg64(s)) => {
                check_mem_size(m.size, MemSize::Qword)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            (Operand::Reg8(d), Operand::Imm(v)) => $a.$method(d, imm_for_8(v)?).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Imm(v)) => $a.$method(d, imm_for_16(v)?).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Imm(v)) => {
                if let Ok(iv) = i32::try_from(v) {
                    $a.$method(d, iv).map_err(|_| ())
                } else if let Ok(uv) = u32::try_from(v) {
                    $a.$method(d, uv).map_err(|_| ())
                } else {
                    Err(())
                }
            }
            (Operand::Reg64(d), Operand::Imm(v)) => {
                let iv = i32::try_from(v).map_err(|_| ())?;
                $a.$method(d, iv).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Imm(v)) => match m.size {
                MemSize::Byte => $a.$method(m.operand, imm_for_8(v)?).map_err(|_| ()),
                MemSize::Word => $a.$method(m.operand, imm_for_16(v)?).map_err(|_| ()),
                MemSize::Dword => {
                    if let Ok(iv) = i32::try_from(v) {
                        $a.$method(m.operand, iv).map_err(|_| ())
                    } else if let Ok(uv) = u32::try_from(v) {
                        $a.$method(m.operand, uv).map_err(|_| ())
                    } else {
                        Err(())
                    }
                }
                MemSize::Qword => {
                    let iv = i32::try_from(v).map_err(|_| ())?;
                    $a.$method(m.operand, iv).map_err(|_| ())
                }
                MemSize::None | MemSize::Xmmword => Err(()),
            },
            _ => Err(()),
        }
    };
}

macro_rules! emit_unary_rm {
    ($a:expr, $method:ident, $op0:expr) => {
        match $op0 {
            Operand::Reg8(r) => $a.$method(r).map_err(|_| ()),
            Operand::Reg16(r) => $a.$method(r).map_err(|_| ()),
            Operand::Reg32(r) => $a.$method(r).map_err(|_| ()),
            Operand::Reg64(r) => $a.$method(r).map_err(|_| ()),
            Operand::Mem(m) => match m.size {
                MemSize::Byte | MemSize::Word | MemSize::Dword | MemSize::Qword => {
                    $a.$method(m.operand).map_err(|_| ())
                }
                MemSize::None | MemSize::Xmmword => Err(()),
            },
            _ => Err(()),
        }
    };
}

macro_rules! emit_r16_32_64_rm {
    ($a:expr, $method:ident, $op0:expr, $op1:expr) => {
        match ($op0, $op1) {
            (Operand::Reg16(d), Operand::Reg16(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg32(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg64(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Word)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            (Operand::Reg32(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            (Operand::Reg64(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Qword)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            _ => Err(()),
        }
    };
}

macro_rules! emit_setcc {
    ($a:expr, $method:ident, $op0:expr) => {
        match $op0 {
            Operand::Reg8(r) => $a.$method(r).map_err(|_| ()),
            Operand::Mem(m) => {
                check_mem_size(m.size, MemSize::Byte)?;
                $a.$method(m.operand).map_err(|_| ())
            }
            _ => Err(()),
        }
    };
}

macro_rules! emit_shift {
    ($a:expr, $method:ident, $op0:expr, $op1:expr) => {
        match ($op0, $op1) {
            (Operand::Reg8(d), Operand::Reg8(c)) if c == gpr8::cl => {
                $a.$method(d, c).map_err(|_| ())
            }
            (Operand::Reg16(d), Operand::Reg8(c)) if c == gpr8::cl => {
                $a.$method(d, c).map_err(|_| ())
            }
            (Operand::Reg32(d), Operand::Reg8(c)) if c == gpr8::cl => {
                $a.$method(d, c).map_err(|_| ())
            }
            (Operand::Reg64(d), Operand::Reg8(c)) if c == gpr8::cl => {
                $a.$method(d, c).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg8(c)) if c == gpr8::cl => match m.size {
                MemSize::Byte | MemSize::Word | MemSize::Dword | MemSize::Qword => {
                    $a.$method(m.operand, c).map_err(|_| ())
                }
                MemSize::None | MemSize::Xmmword => Err(()),
            },
            (Operand::Reg8(d), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                $a.$method(d, u32::from(c)).map_err(|_| ())
            }
            (Operand::Reg16(d), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                $a.$method(d, u32::from(c)).map_err(|_| ())
            }
            (Operand::Reg32(d), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                $a.$method(d, u32::from(c)).map_err(|_| ())
            }
            (Operand::Reg64(d), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                $a.$method(d, u32::from(c)).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                match m.size {
                    MemSize::Byte | MemSize::Word | MemSize::Dword | MemSize::Qword => {
                        $a.$method(m.operand, u32::from(c)).map_err(|_| ())
                    }
                    MemSize::None | MemSize::Xmmword => Err(()),
                }
            }
            _ => Err(()),
        }
    };
}

macro_rules! emit_bt {
    ($a:expr, $method:ident, $op0:expr, $op1:expr) => {
        match ($op0, $op1) {
            (Operand::Reg16(d), Operand::Reg16(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg32(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg64(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Mem(m), Operand::Reg16(s)) => {
                check_mem_size(m.size, MemSize::Word)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg32(s)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg64(s)) => {
                check_mem_size(m.size, MemSize::Qword)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            (Operand::Reg16(d), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                $a.$method(d, u32::from(c)).map_err(|_| ())
            }
            (Operand::Reg32(d), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                $a.$method(d, u32::from(c)).map_err(|_| ())
            }
            (Operand::Reg64(d), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                $a.$method(d, u32::from(c)).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Imm(v)) => {
                let c = u8::try_from(v).map_err(|_| ())?;
                match m.size {
                    MemSize::Word | MemSize::Dword | MemSize::Qword => {
                        $a.$method(m.operand, u32::from(c)).map_err(|_| ())
                    }
                    MemSize::None | MemSize::Byte | MemSize::Xmmword => Err(()),
                }
            }
            _ => Err(()),
        }
    };
}

macro_rules! emit_jcc {
    ($a:expr, $method:ident, $op0:expr) => {
        match $op0 {
            Operand::Label(lbl) => $a.$method(lbl).map_err(|_| ()),
            _ => Err(()),
        }
    };
}

macro_rules! emit_xmm_mov128 {
    ($a:expr, $method:ident, $op0:expr, $op1:expr) => {
        match ($op0, $op1) {
            (Operand::Xmm(d), Operand::Xmm(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Xmm(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Xmmword)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Xmm(s)) => {
                check_mem_size(m.size, MemSize::Xmmword)?;
                $a.$method(m.operand, s).map_err(|_| ())
            }
            _ => Err(()),
        }
    };
}

macro_rules! emit_xmm_rm128 {
    ($a:expr, $method:ident, $op0:expr, $op1:expr) => {
        match ($op0, $op1) {
            (Operand::Xmm(d), Operand::Xmm(s)) => $a.$method(d, s).map_err(|_| ()),
            (Operand::Xmm(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Xmmword)?;
                $a.$method(d, m.operand).map_err(|_| ())
            }
            _ => Err(()),
        }
    };
}

fn emit_mov(a: &mut CodeAssembler, op0: Operand, op1: Operand) -> Result<(), ()> {
    match (op0, op1) {
        (Operand::Reg8(d), Operand::Reg8(s)) => a.mov(d, s).map_err(|_| ()),
        (Operand::Reg16(d), Operand::Reg16(s)) => a.mov(d, s).map_err(|_| ()),
        (Operand::Reg32(d), Operand::Reg32(s)) => a.mov(d, s).map_err(|_| ()),
        (Operand::Reg64(d), Operand::Reg64(s)) => a.mov(d, s).map_err(|_| ()),
        (Operand::Reg8(d), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Byte)?;
            a.mov(d, m.operand).map_err(|_| ())
        }
        (Operand::Reg16(d), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Word)?;
            a.mov(d, m.operand).map_err(|_| ())
        }
        (Operand::Reg32(d), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Dword)?;
            a.mov(d, m.operand).map_err(|_| ())
        }
        (Operand::Reg64(d), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Qword)?;
            a.mov(d, m.operand).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Reg8(s)) => {
            check_mem_size(m.size, MemSize::Byte)?;
            a.mov(m.operand, s).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Reg16(s)) => {
            check_mem_size(m.size, MemSize::Word)?;
            a.mov(m.operand, s).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Reg32(s)) => {
            check_mem_size(m.size, MemSize::Dword)?;
            a.mov(m.operand, s).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Reg64(s)) => {
            check_mem_size(m.size, MemSize::Qword)?;
            a.mov(m.operand, s).map_err(|_| ())
        }
        (Operand::Reg8(d), Operand::Imm(v)) => a.mov(d, imm_for_8(v)?).map_err(|_| ()),
        (Operand::Reg16(d), Operand::Imm(v)) => a.mov(d, imm_for_16(v)?).map_err(|_| ()),
        (Operand::Reg32(d), Operand::Imm(v)) => {
            if let Ok(iv) = i32::try_from(v) {
                a.mov(d, iv).map_err(|_| ())
            } else if let Ok(uv) = u32::try_from(v) {
                a.mov(d, uv).map_err(|_| ())
            } else {
                Err(())
            }
        }
        (Operand::Reg64(d), Operand::Imm(v)) => {
            if let Ok(uv) = u64::try_from(v) {
                a.mov(d, uv).map_err(|_| ())
            } else if let Ok(iv) = i64::try_from(v) {
                a.mov(d, iv).map_err(|_| ())
            } else {
                Err(())
            }
        }
        (Operand::Mem(m), Operand::Imm(v)) => match m.size {
            MemSize::Byte => a.mov(m.operand, imm_for_8(v)?).map_err(|_| ()),
            MemSize::Word => a.mov(m.operand, imm_for_16(v)?).map_err(|_| ()),
            MemSize::Dword => {
                if let Ok(iv) = i32::try_from(v) {
                    a.mov(m.operand, iv).map_err(|_| ())
                } else if let Ok(uv) = u32::try_from(v) {
                    a.mov(m.operand, uv).map_err(|_| ())
                } else {
                    Err(())
                }
            }
            MemSize::Qword => {
                let iv = i32::try_from(v).map_err(|_| ())?;
                a.mov(m.operand, iv).map_err(|_| ())
            }
            MemSize::None | MemSize::Xmmword => Err(()),
        },
        _ => Err(()),
    }
}

fn emit_test(a: &mut CodeAssembler, op0: Operand, op1: Operand) -> Result<(), ()> {
    match (op0, op1) {
        (Operand::Reg8(d), Operand::Reg8(s)) => a.test(d, s).map_err(|_| ()),
        (Operand::Reg16(d), Operand::Reg16(s)) => a.test(d, s).map_err(|_| ()),
        (Operand::Reg32(d), Operand::Reg32(s)) => a.test(d, s).map_err(|_| ()),
        (Operand::Reg64(d), Operand::Reg64(s)) => a.test(d, s).map_err(|_| ()),
        (Operand::Mem(m), Operand::Reg8(s)) | (Operand::Reg8(s), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Byte)?;
            a.test(m.operand, s).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Reg16(s)) | (Operand::Reg16(s), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Word)?;
            a.test(m.operand, s).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Reg32(s)) | (Operand::Reg32(s), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Dword)?;
            a.test(m.operand, s).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Reg64(s)) | (Operand::Reg64(s), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Qword)?;
            a.test(m.operand, s).map_err(|_| ())
        }
        (Operand::Reg8(d), Operand::Imm(v)) => a.test(d, imm_for_8(v)?).map_err(|_| ()),
        (Operand::Reg16(d), Operand::Imm(v)) => a.test(d, imm_for_16(v)?).map_err(|_| ()),
        (Operand::Reg32(d), Operand::Imm(v)) => {
            if let Ok(iv) = i32::try_from(v) {
                a.test(d, iv).map_err(|_| ())
            } else if let Ok(uv) = u32::try_from(v) {
                a.test(d, uv).map_err(|_| ())
            } else {
                Err(())
            }
        }
        (Operand::Reg64(d), Operand::Imm(v)) => {
            let iv = i32::try_from(v).map_err(|_| ())?;
            a.test(d, iv).map_err(|_| ())
        }
        (Operand::Mem(m), Operand::Imm(v)) => match m.size {
            MemSize::Byte => a.test(m.operand, imm_for_8(v)?).map_err(|_| ()),
            MemSize::Word => a.test(m.operand, imm_for_16(v)?).map_err(|_| ()),
            MemSize::Dword => {
                if let Ok(iv) = i32::try_from(v) {
                    a.test(m.operand, iv).map_err(|_| ())
                } else if let Ok(uv) = u32::try_from(v) {
                    a.test(m.operand, uv).map_err(|_| ())
                } else {
                    Err(())
                }
            }
            MemSize::Qword => {
                let iv = i32::try_from(v).map_err(|_| ())?;
                a.test(m.operand, iv).map_err(|_| ())
            }
            MemSize::None | MemSize::Xmmword => Err(()),
        },
        _ => Err(()),
    }
}

fn emit_imul3(
    a: &mut CodeAssembler,
    op0: Operand,
    op1: Operand,
    op2: Operand,
) -> Result<(), ()> {
    let Operand::Imm(v) = op2 else {
        return Err(());
    };
    match (op0, op1) {
        (Operand::Reg16(d), Operand::Reg16(s)) => a.imul_3(d, s, imm_for_16(v)?).map_err(|_| ()),
        (Operand::Reg32(d), Operand::Reg32(s)) => {
            if let Ok(iv) = i32::try_from(v) {
                a.imul_3(d, s, iv).map_err(|_| ())
            } else if let Ok(uv) = u32::try_from(v) {
                a.imul_3(d, s, uv).map_err(|_| ())
            } else {
                Err(())
            }
        }
        (Operand::Reg64(d), Operand::Reg64(s)) => {
            let iv = i32::try_from(v).map_err(|_| ())?;
            a.imul_3(d, s, iv).map_err(|_| ())
        }
        (Operand::Reg16(d), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Word)?;
            a.imul_3(d, m.operand, imm_for_16(v)?).map_err(|_| ())
        }
        (Operand::Reg32(d), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Dword)?;
            if let Ok(iv) = i32::try_from(v) {
                a.imul_3(d, m.operand, iv).map_err(|_| ())
            } else if let Ok(uv) = u32::try_from(v) {
                a.imul_3(d, m.operand, uv).map_err(|_| ())
            } else {
                Err(())
            }
        }
        (Operand::Reg64(d), Operand::Mem(m)) => {
            check_mem_size(m.size, MemSize::Qword)?;
            let iv = i32::try_from(v).map_err(|_| ())?;
            a.imul_3(d, m.operand, iv).map_err(|_| ())
        }
        _ => Err(()),
    }
}

fn emit_instruction(a: &mut CodeAssembler, mnemonic: &str, ops: &[Operand]) -> Result<(), ()> {
    match (mnemonic, ops) {
        // Control / misc (0-operand)
        ("nop", []) => a.nop().map_err(|_| ()),
        ("ret", []) => a.ret().map_err(|_| ()),
        ("int3", []) => a.int3().map_err(|_| ()),
        ("cpuid", []) => a.cpuid().map_err(|_| ()),
        ("rdtsc", []) => a.rdtsc().map_err(|_| ()),
        ("pause", []) => a.pause().map_err(|_| ()),
        ("cli", []) => a.cli().map_err(|_| ()),
        ("sti", []) => a.sti().map_err(|_| ()),
        ("clc", []) => a.clc().map_err(|_| ()),
        ("stc", []) => a.stc().map_err(|_| ()),
        ("cld", []) => a.cld().map_err(|_| ()),
        ("std", []) => a.std().map_err(|_| ()),
        ("lfence", []) => a.lfence().map_err(|_| ()),
        ("mfence", []) => a.mfence().map_err(|_| ()),
        ("sfence", []) => a.sfence().map_err(|_| ()),
        ("syscall", []) => a.syscall().map_err(|_| ()),
        ("ud2", []) => a.ud2().map_err(|_| ()),
        ("cdq", []) => a.cdq().map_err(|_| ()),
        ("cqo", []) => a.cqo().map_err(|_| ()),
        ("cdqe", []) => a.cdqe().map_err(|_| ()),
        ("leave", []) => a.leave().map_err(|_| ()),
        ("pushfq", []) => a.pushfq().map_err(|_| ()),
        ("popfq", []) => a.popfq().map_err(|_| ()),

        // Control (1-operand immediate)
        ("ret", [Operand::Imm(v)]) => {
            let imm = u16::try_from(*v).map_err(|_| ())?;
            a.ret_1(u32::from(imm)).map_err(|_| ())
        }
        ("int", [Operand::Imm(v)]) => {
            let imm = u8::try_from(*v).map_err(|_| ())?;
            a.int(u32::from(imm)).map_err(|_| ())
        }

        // Data movement
        ("mov", [op0, op1]) => emit_mov(a, *op0, *op1),
        ("movzx", [op0, op1]) => match (*op0, *op1) {
            (Operand::Reg16(d), Operand::Reg8(s)) => a.movzx(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg8(s)) => a.movzx(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg8(s)) => a.movzx(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Reg16(s)) => a.movzx(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg16(s)) => a.movzx(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg16(s)) => a.movzx(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Mem(m)) => a.movzx(d, m.operand).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Mem(m)) => a.movzx(d, m.operand).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Mem(m)) => a.movzx(d, m.operand).map_err(|_| ()),
            _ => Err(()),
        },
        ("movsx", [op0, op1]) => match (*op0, *op1) {
            (Operand::Reg16(d), Operand::Reg8(s)) => a.movsx(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg8(s)) => a.movsx(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg8(s)) => a.movsx(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Reg16(s)) => a.movsx(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg16(s)) => a.movsx(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg16(s)) => a.movsx(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Mem(m)) => a.movsx(d, m.operand).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Mem(m)) => a.movsx(d, m.operand).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Mem(m)) => a.movsx(d, m.operand).map_err(|_| ()),
            _ => Err(()),
        },
        ("movsxd", [op0, op1]) => match (*op0, *op1) {
            (Operand::Reg16(d), Operand::Reg16(s)) => a.movsxd(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg32(s)) => a.movsxd(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg32(s)) => a.movsxd(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Word)?;
                a.movsxd(d, m.operand).map_err(|_| ())
            }
            (Operand::Reg32(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                a.movsxd(d, m.operand).map_err(|_| ())
            }
            (Operand::Reg64(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                a.movsxd(d, m.operand).map_err(|_| ())
            }
            _ => Err(()),
        },
        ("lea", [op0, Operand::Mem(m)]) => match *op0 {
            Operand::Reg16(d) => a.lea(d, m.operand).map_err(|_| ()),
            Operand::Reg32(d) => a.lea(d, m.operand).map_err(|_| ()),
            Operand::Reg64(d) => a.lea(d, m.operand).map_err(|_| ()),
            _ => Err(()),
        },
        ("xchg", [op0, op1]) => match (*op0, *op1) {
            (Operand::Reg8(d), Operand::Reg8(s)) => a.xchg(d, s).map_err(|_| ()),
            (Operand::Reg16(d), Operand::Reg16(s)) => a.xchg(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Reg32(s)) => a.xchg(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Reg64(s)) => a.xchg(d, s).map_err(|_| ()),
            (Operand::Mem(m), Operand::Reg8(s)) | (Operand::Reg8(s), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Byte)?;
                a.xchg(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg16(s)) | (Operand::Reg16(s), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Word)?;
                a.xchg(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg32(s)) | (Operand::Reg32(s), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                a.xchg(m.operand, s).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Reg64(s)) | (Operand::Reg64(s), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Qword)?;
                a.xchg(m.operand, s).map_err(|_| ())
            }
            _ => Err(()),
        },
        ("push", [op0]) => match *op0 {
            Operand::Reg64(r) => a.push(r).map_err(|_| ()),
            Operand::Reg16(r) => a.push(r).map_err(|_| ()),
            Operand::Mem(m) => match m.size {
                MemSize::None => a.push(qword_ptr(m.operand)).map_err(|_| ()),
                MemSize::Qword | MemSize::Word => a.push(m.operand).map_err(|_| ()),
                _ => Err(()),
            },
            Operand::Imm(v) => {
                let iv = i32::try_from(v).map_err(|_| ())?;
                a.push(iv).map_err(|_| ())
            }
            _ => Err(()),
        },
        ("pop", [op0]) => match *op0 {
            Operand::Reg64(r) => a.pop(r).map_err(|_| ()),
            Operand::Reg16(r) => a.pop(r).map_err(|_| ()),
            Operand::Mem(m) => match m.size {
                MemSize::None => a.pop(qword_ptr(m.operand)).map_err(|_| ()),
                MemSize::Qword | MemSize::Word => a.pop(m.operand).map_err(|_| ()),
                _ => Err(()),
            },
            _ => Err(()),
        },

        // Conditional moves
        ("cmove" | "cmovz", [op0, op1]) => emit_r16_32_64_rm!(a, cmove, *op0, *op1),
        ("cmovne" | "cmovnz", [op0, op1]) => emit_r16_32_64_rm!(a, cmovne, *op0, *op1),
        ("cmovb" | "cmovc" | "cmovnae", [op0, op1]) => emit_r16_32_64_rm!(a, cmovb, *op0, *op1),
        ("cmovae" | "cmovnb" | "cmovnc", [op0, op1]) => emit_r16_32_64_rm!(a, cmovae, *op0, *op1),
        ("cmova" | "cmovnbe", [op0, op1]) => emit_r16_32_64_rm!(a, cmova, *op0, *op1),
        ("cmovbe" | "cmovna", [op0, op1]) => emit_r16_32_64_rm!(a, cmovbe, *op0, *op1),
        ("cmovl" | "cmovnge", [op0, op1]) => emit_r16_32_64_rm!(a, cmovl, *op0, *op1),
        ("cmovge" | "cmovnl", [op0, op1]) => emit_r16_32_64_rm!(a, cmovge, *op0, *op1),
        ("cmovg" | "cmovnle", [op0, op1]) => emit_r16_32_64_rm!(a, cmovg, *op0, *op1),
        ("cmovle" | "cmovng", [op0, op1]) => emit_r16_32_64_rm!(a, cmovle, *op0, *op1),

        // Set byte on condition
        ("sete" | "setz", [op0]) => emit_setcc!(a, sete, *op0),
        ("setne" | "setnz", [op0]) => emit_setcc!(a, setne, *op0),
        ("setb" | "setc" | "setnae", [op0]) => emit_setcc!(a, setb, *op0),
        ("setae" | "setnb" | "setnc", [op0]) => emit_setcc!(a, setae, *op0),
        ("seta" | "setnbe", [op0]) => emit_setcc!(a, seta, *op0),
        ("setbe" | "setna", [op0]) => emit_setcc!(a, setbe, *op0),
        ("setl" | "setnge", [op0]) => emit_setcc!(a, setl, *op0),
        ("setge" | "setnl", [op0]) => emit_setcc!(a, setge, *op0),
        ("setg" | "setnle", [op0]) => emit_setcc!(a, setg, *op0),
        ("setle" | "setng", [op0]) => emit_setcc!(a, setle, *op0),

        // ALU / Bit
        ("add", [op0, op1]) => emit_alu2!(a, add, *op0, *op1),
        ("sub", [op0, op1]) => emit_alu2!(a, sub, *op0, *op1),
        ("adc", [op0, op1]) => emit_alu2!(a, adc, *op0, *op1),
        ("sbb", [op0, op1]) => emit_alu2!(a, sbb, *op0, *op1),
        ("and", [op0, op1]) => emit_alu2!(a, and, *op0, *op1),
        ("or", [op0, op1]) => emit_alu2!(a, or, *op0, *op1),
        ("xor", [op0, op1]) => emit_alu2!(a, xor, *op0, *op1),
        ("cmp", [op0, op1]) => emit_alu2!(a, cmp, *op0, *op1),
        ("test", [op0, op1]) => emit_test(a, *op0, *op1),

        ("inc", [op0]) => emit_unary_rm!(a, inc, *op0),
        ("dec", [op0]) => emit_unary_rm!(a, dec, *op0),
        ("neg", [op0]) => emit_unary_rm!(a, neg, *op0),
        ("not", [op0]) => emit_unary_rm!(a, not, *op0),
        ("mul", [op0]) => emit_unary_rm!(a, mul, *op0),
        ("idiv", [op0]) => emit_unary_rm!(a, idiv, *op0),
        ("div", [op0]) => emit_unary_rm!(a, div, *op0),

        ("imul", [op0]) => emit_unary_rm!(a, imul, *op0),
        ("imul", [op0, Operand::Imm(v)]) => emit_imul3(a, *op0, *op0, Operand::Imm(*v)),
        ("imul", [op0, op1]) => emit_r16_32_64_rm!(a, imul_2, *op0, *op1),
        ("imul", [op0, op1, op2]) => emit_imul3(a, *op0, *op1, *op2),

        ("shl", [op0, op1]) => emit_shift!(a, shl, *op0, *op1),
        ("sal", [op0, op1]) => emit_shift!(a, sal, *op0, *op1),
        ("shr", [op0, op1]) => emit_shift!(a, shr, *op0, *op1),
        ("sar", [op0, op1]) => emit_shift!(a, sar, *op0, *op1),
        ("rol", [op0, op1]) => emit_shift!(a, rol, *op0, *op1),
        ("ror", [op0, op1]) => emit_shift!(a, ror, *op0, *op1),

        ("bswap", [op0]) => match *op0 {
            Operand::Reg16(r) => a.bswap(r).map_err(|_| ()),
            Operand::Reg32(r) => a.bswap(r).map_err(|_| ()),
            Operand::Reg64(r) => a.bswap(r).map_err(|_| ()),
            _ => Err(()),
        },
        ("bt", [op0, op1]) => emit_bt!(a, bt, *op0, *op1),
        ("bts", [op0, op1]) => emit_bt!(a, bts, *op0, *op1),
        ("btr", [op0, op1]) => emit_bt!(a, btr, *op0, *op1),
        ("btc", [op0, op1]) => emit_bt!(a, btc, *op0, *op1),
        ("bsf", [op0, op1]) => emit_r16_32_64_rm!(a, bsf, *op0, *op1),
        ("bsr", [op0, op1]) => emit_r16_32_64_rm!(a, bsr, *op0, *op1),

        // Branches / Calls
        ("jmp", [op0]) => match *op0 {
            Operand::Label(lbl) => a.jmp(lbl).map_err(|_| ()),
            Operand::Reg64(r) => a.jmp(r).map_err(|_| ()),
            Operand::Reg16(r) => a.jmp(r).map_err(|_| ()),
            Operand::Mem(m) => match m.size {
                MemSize::None => a.jmp(qword_ptr(m.operand)).map_err(|_| ()),
                MemSize::Qword | MemSize::Word => a.jmp(m.operand).map_err(|_| ()),
                _ => Err(()),
            },
            _ => Err(()),
        },
        ("call", [op0]) => match *op0 {
            Operand::Label(lbl) => a.call(lbl).map_err(|_| ()),
            Operand::Reg64(r) => a.call(r).map_err(|_| ()),
            Operand::Reg16(r) => a.call(r).map_err(|_| ()),
            Operand::Mem(m) => match m.size {
                MemSize::None => a.call(qword_ptr(m.operand)).map_err(|_| ()),
                MemSize::Qword | MemSize::Word => a.call(m.operand).map_err(|_| ()),
                _ => Err(()),
            },
            _ => Err(()),
        },
        ("je" | "jz", [op0]) => emit_jcc!(a, je, *op0),
        ("jne" | "jnz", [op0]) => emit_jcc!(a, jne, *op0),
        ("ja" | "jnbe", [op0]) => emit_jcc!(a, ja, *op0),
        ("jae" | "jnb" | "jnc", [op0]) => emit_jcc!(a, jae, *op0),
        ("jb" | "jnae" | "jc", [op0]) => emit_jcc!(a, jb, *op0),
        ("jbe" | "jna", [op0]) => emit_jcc!(a, jbe, *op0),
        ("jg" | "jnle", [op0]) => emit_jcc!(a, jg, *op0),
        ("jge" | "jnl", [op0]) => emit_jcc!(a, jge, *op0),
        ("jl" | "jnge", [op0]) => emit_jcc!(a, jl, *op0),
        ("jle" | "jng", [op0]) => emit_jcc!(a, jle, *op0),
        ("js", [op0]) => emit_jcc!(a, js, *op0),
        ("jns", [op0]) => emit_jcc!(a, jns, *op0),
        ("jo", [op0]) => emit_jcc!(a, jo, *op0),
        ("jno", [op0]) => emit_jcc!(a, jno, *op0),
        ("jp" | "jpe", [op0]) => emit_jcc!(a, jp, *op0),
        ("jnp" | "jpo", [op0]) => emit_jcc!(a, jnp, *op0),

        // Basic SSE / XMM
        ("movaps", [op0, op1]) => emit_xmm_mov128!(a, movaps, *op0, *op1),
        ("movups", [op0, op1]) => emit_xmm_mov128!(a, movups, *op0, *op1),
        ("movdqa", [op0, op1]) => emit_xmm_mov128!(a, movdqa, *op0, *op1),
        ("movdqu", [op0, op1]) => emit_xmm_mov128!(a, movdqu, *op0, *op1),
        ("movq", [op0, op1]) => match (*op0, *op1) {
            (Operand::Xmm(d), Operand::Xmm(s)) => a.movq(d, s).map_err(|_| ()),
            (Operand::Xmm(d), Operand::Reg64(s)) => a.movq(d, s).map_err(|_| ()),
            (Operand::Reg64(d), Operand::Xmm(s)) => a.movq(d, s).map_err(|_| ()),
            (Operand::Xmm(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Qword)?;
                a.movq(d, m.operand).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Xmm(s)) => {
                check_mem_size(m.size, MemSize::Qword)?;
                a.movq(m.operand, s).map_err(|_| ())
            }
            _ => Err(()),
        },
        ("movd", [op0, op1]) => match (*op0, *op1) {
            (Operand::Xmm(d), Operand::Reg32(s)) => a.movd(d, s).map_err(|_| ()),
            (Operand::Reg32(d), Operand::Xmm(s)) => a.movd(d, s).map_err(|_| ()),
            (Operand::Xmm(d), Operand::Mem(m)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                a.movd(d, m.operand).map_err(|_| ())
            }
            (Operand::Mem(m), Operand::Xmm(s)) => {
                check_mem_size(m.size, MemSize::Dword)?;
                a.movd(m.operand, s).map_err(|_| ())
            }
            _ => Err(()),
        },
        ("pxor", [op0, op1]) => emit_xmm_rm128!(a, pxor, *op0, *op1),
        ("xorps", [op0, op1]) => emit_xmm_rm128!(a, xorps, *op0, *op1),
        ("xorpd", [op0, op1]) => emit_xmm_rm128!(a, xorpd, *op0, *op1),

        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use iced_x86::{Decoder, DecoderOptions, MemorySize, Mnemonic, OpKind, Register};

    use super::{compile, compile_file, preprocess};
    use crate::cmd::alias::AliasMap;

    struct TempFileGuard(PathBuf);

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn unique_temp_path(tag: &str) -> PathBuf {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "hyper_v_rs_script_test_{}_{}_{}.asm",
            std::process::id(),
            id,
            tag
        ))
    }

    #[test]
    fn limp_preprocess_case_insensitive_keyword_optional_comma_and_case_sensitive_alias() {
        let aliases = AliasMap::from([
            (b"ntoskrnl.exe!NtClose".to_vec(), 0xFFFF_F800_0100_1110_u64),
            (b"monitor_hc".to_vec(), 0x08A3_B55C_7927_0009_u64),
            (b"KernelTarget".to_vec(), 0x0123_4567_89AB_CDEF_u64),
        ]);

        // Direct preprocessor parity: case-insensitive limp, optional comma, CRLF, non-limp preserved.
        let pre = preprocess(
            "  limp rax, ntoskrnl.exe!NtClose\r\nLIMP r11 KernelTarget ; trailing comment\nLiMp rcx, monitor_hc\nnop\n",
            &aliases,
        );
        assert_eq!(
            pre,
            "mov rax, 0xfffff80001001110\nmov r11, 0x123456789abcdef\nmov rcx, 0x8a3b55c79270009\nnop\n\n"
        );

        // Exact 10-byte mov r64, imm64 encodings & decoded verification.
        let rax_bytes = compile("limp rax, ntoskrnl.exe!NtClose\r\n", &aliases);
        assert_eq!(
            rax_bytes,
            vec![0x48, 0xB8, 0x10, 0x11, 0x00, 0x01, 0x00, 0xF8, 0xFF, 0xFF]
        );
        let mut dec = Decoder::with_ip(64, &rax_bytes, 0, DecoderOptions::NONE);
        let insn = dec.decode();
        assert_eq!(insn.mnemonic(), Mnemonic::Mov);
        assert_eq!(insn.op0_kind(), OpKind::Register);
        assert_eq!(insn.op0_register(), Register::RAX);
        assert_eq!(insn.op1_kind(), OpKind::Immediate64);
        assert_eq!(insn.immediate64(), 0xFFFF_F800_0100_1110);
        assert!(!dec.can_decode());

        // Optional comma + uppercase LIMP + extended register r11.
        let r11_bytes = compile("LIMP r11 KernelTarget", &aliases);
        assert_eq!(
            r11_bytes,
            vec![0x49, 0xBB, 0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01]
        );

        // Monitor stub assembled via limp matches exact 14-byte golden and hook::encode.
        let monitor_bytes = compile(
            "; monitor stub\npush rcx\nLiMp rcx, monitor_hc\ncpuid\npop rcx\n",
            &aliases,
        );
        assert_eq!(
            monitor_bytes,
            vec![
                0x51, 0x48, 0xB9, 0x09, 0x00, 0x27, 0x79, 0x5C, 0xB5, 0xA3, 0x08, 0x0F, 0xA2, 0x59,
            ]
        );
        assert_eq!(
            monitor_bytes,
            crate::hook::encode::encode_monitor_stub(0x08A3_B55C_7927).to_vec()
        );

        // Case-sensitive alias miss: wrong case leaves original `limp` line, failing assembly.
        let wrong_case = compile("limp rax, ntoskrnl.exe!ntclose", &aliases);
        assert!(wrong_case.is_empty());

        // Unresolved symbol leaves `limp` intact and fails assembly.
        let unresolved = compile("nop\nlimp rax, does_not_exist\nret", &aliases);
        assert!(unresolved.is_empty());

        // Commented-out `limp` is ignored by preprocessor and assembler.
        let commented = compile("; limp rax, does_not_exist\n# limp rbx, missing\n// limp rcx, missing\nnop", &aliases);
        assert_eq!(commented, vec![0x90]);
    }

    #[test]
    fn empty_and_comment_only_scripts_return_empty_vec() {
        let aliases = AliasMap::new();
        assert!(compile("", &aliases).is_empty());
        assert!(compile("   \t \r\n\n  \r\n", &aliases).is_empty());
        assert!(compile("; intel comment\n# hash comment\n// slash comment\n", &aliases).is_empty());
    }

    #[test]
    fn common_hook_snippets_exact_goldens_and_decode() {
        let aliases = AliasMap::new();
        let src = "\
            ; prologue & common hook operations\r\n\
            nop\n\
            push rcx\n\
            sub rsp, 0x28\n\
            mov rax, qword ptr [rsp + 0x20]\n\
            mov dword ptr [rsp + 4], 0x01234567\n\
            lea rax, [rax + rcx*8 - 0x10]\n\
            xor eax, eax\n\
            cmp rcx, 0\n\
            movdqu [rsp + 0x10], xmm0\n\
            movdqu xmm0, xmmword ptr [rsp + 0x10]\n\
            cpuid\n\
            add rsp, 0x28\n\
            pop rcx\n\
            ret\n";
        let bytes = compile(src, &aliases);

        let expected: Vec<u8> = vec![
            0x90,                                           // nop
            0x51,                                           // push rcx
            0x48, 0x83, 0xEC, 0x28,                         // sub rsp, 0x28
            0x48, 0x8B, 0x44, 0x24, 0x20,                   // mov rax, qword ptr [rsp + 0x20]
            0xC7, 0x44, 0x24, 0x04, 0x67, 0x45, 0x23, 0x01, // mov dword ptr [rsp + 4], 0x01234567
            0x48, 0x8D, 0x44, 0xC8, 0xF0,                   // lea rax, [rax + rcx*8 - 0x10]
            0x31, 0xC0,                                     // xor eax, eax
            0x48, 0x83, 0xF9, 0x00,                         // cmp rcx, 0
            0xF3, 0x0F, 0x7F, 0x44, 0x24, 0x10,             // movdqu [rsp + 0x10], xmm0
            0xF3, 0x0F, 0x6F, 0x44, 0x24, 0x10,             // movdqu xmm0, xmmword ptr [rsp + 0x10]
            0x0F, 0xA2,                                     // cpuid
            0x48, 0x83, 0xC4, 0x28,                         // add rsp, 0x28
            0x59,                                           // pop rcx
            0xC3,                                           // ret
        ];
        assert_eq!(bytes, expected);

        let mut dec = Decoder::with_ip(64, &bytes, 0, DecoderOptions::NONE);
        let insns: Vec<_> = (0..14).map(|_| dec.decode()).collect();
        assert!(!dec.can_decode());
        assert_eq!(dec.position(), bytes.len());

        assert_eq!(insns[0].mnemonic(), Mnemonic::Nop);
        assert_eq!(insns[1].mnemonic(), Mnemonic::Push);
        assert_eq!(insns[1].op0_register(), Register::RCX);
        assert_eq!(insns[2].mnemonic(), Mnemonic::Sub);
        assert_eq!(insns[2].immediate8to64(), 0x28);
        assert_eq!(insns[3].mnemonic(), Mnemonic::Mov);
        assert_eq!(insns[3].memory_base(), Register::RSP);
        assert_eq!(insns[3].memory_displacement64(), 0x20);
        assert_eq!(insns[3].memory_size(), MemorySize::UInt64);
        assert_eq!(insns[4].mnemonic(), Mnemonic::Mov);
        assert_eq!(insns[4].immediate32(), 0x0123_4567);
        assert_eq!(insns[5].mnemonic(), Mnemonic::Lea);
        assert_eq!(insns[5].memory_base(), Register::RAX);
        assert_eq!(insns[5].memory_index(), Register::RCX);
        assert_eq!(insns[5].memory_index_scale(), 8);
        assert_eq!(insns[5].memory_displacement64(), (-0x10_i64) as u64);
        assert_eq!(insns[6].mnemonic(), Mnemonic::Xor);
        assert_eq!(insns[7].mnemonic(), Mnemonic::Cmp);
        assert_eq!(insns[8].mnemonic(), Mnemonic::Movdqu);
        assert_eq!(insns[9].mnemonic(), Mnemonic::Movdqu);
        assert_eq!(insns[10].mnemonic(), Mnemonic::Cpuid);
        assert_eq!(insns[11].mnemonic(), Mnemonic::Add);
        assert_eq!(insns[12].mnemonic(), Mnemonic::Pop);
        assert_eq!(insns[13].mnemonic(), Mnemonic::Ret);

        // RIP-relative positive & negative displacements, SIB index-only, abs disp, and segment override.
        let rip_src = "\
            nop\n\
            mov rax, [rip + 0x10]\n\
            lea rcx, [rip - 0x07]\n\
            mov rdx, [rcx*4 + 0x10]\n\
            mov rbx, qword ptr [0x1234]\n\
            mov rax, qword ptr gs:[0x30]\n\
            ret 0x10\n";
        let rip_bytes = compile(rip_src, &aliases);
        assert_eq!(&rip_bytes[0..1], &[0x90]);
        assert_eq!(&rip_bytes[1..8], &[0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00]);
        assert_eq!(&rip_bytes[8..15], &[0x48, 0x8D, 0x0D, 0xF9, 0xFF, 0xFF, 0xFF]);

        let mut rip_dec = Decoder::with_ip(64, &rip_bytes, 0, DecoderOptions::NONE);
        let d0 = rip_dec.decode();
        let d1 = rip_dec.decode();
        let d2 = rip_dec.decode();
        let d3 = rip_dec.decode();
        let d4 = rip_dec.decode();
        let d5 = rip_dec.decode();
        let d6 = rip_dec.decode();
        assert!(!rip_dec.can_decode());
        assert_eq!(d0.mnemonic(), Mnemonic::Nop);
        assert!(d1.is_ip_rel_memory_operand());
        assert_eq!(d1.memory_base(), Register::RIP);
        assert_eq!(d1.ip_rel_memory_address(), 8 + 0x10);
        assert!(d2.is_ip_rel_memory_operand());
        assert_eq!(d2.memory_base(), Register::RIP);
        assert_eq!(d2.ip_rel_memory_address(), 15 - 7);
        assert_eq!(d3.memory_base(), Register::None);
        assert_eq!(d3.memory_index(), Register::RCX);
        assert_eq!(d3.memory_index_scale(), 4);
        assert_eq!(d3.memory_displacement64(), 0x10);
        assert_eq!(d4.memory_base(), Register::None);
        assert_eq!(d4.memory_index(), Register::None);
        assert_eq!(d4.memory_displacement64(), 0x1234);
        assert_eq!(d5.segment_prefix(), Register::GS);
        assert_eq!(d5.memory_displacement64(), 0x30);
        assert_eq!(d6.mnemonic(), Mnemonic::Ret);
        assert_eq!(d6.immediate16(), 0x10);
    }

    #[test]
    fn raw_byte_directives_dot_byte_and_db() {
        let aliases = AliasMap::new();
        let bytes = compile(
            ".byte 0x90, 0b11001100, 0o303, 144\nDB 0x48, 0x89, 0xC8\n.BYTE 0x00, 255\n",
            &aliases,
        );
        assert_eq!(
            bytes,
            vec![0x90, 0xCC, 0xC3, 0x90, 0x48, 0x89, 0xC8, 0x00, 0xFF]
        );

        let mut dec = Decoder::with_ip(64, &bytes[4..7], 0, DecoderOptions::NONE);
        let insn = dec.decode();
        assert_eq!(insn.mnemonic(), Mnemonic::Mov);
        assert_eq!(insn.op0_register(), Register::RAX);
        assert_eq!(insn.op1_register(), Register::RCX);
        assert!(!dec.can_decode());

        // Reject empty and out-of-range byte literals.
        assert!(compile(".byte", &aliases).is_empty());
        assert!(compile("db", &aliases).is_empty());
        assert!(compile(".byte 256", &aliases).is_empty());
        assert!(compile(".byte -1", &aliases).is_empty());
        assert!(compile("db 0x100", &aliases).is_empty());
    }

    #[test]
    fn forward_and_backward_labels_and_calls() {
        let aliases = AliasMap::new();
        let src = "\
            loop_top:\n\
                cmp rcx, 0\n\
                je done\n\
                dec rcx\n\
                jmp loop_top\n\
            done:\n\
                call helper\n\
                ret\n\
            helper:\n\
                nop\n\
                ret\n";
        let bytes = compile(src, &aliases);
        assert_eq!(
            bytes,
            vec![
                0x48, 0x83, 0xF9, 0x00,       // cmp rcx, 0       @ 0..4
                0x74, 0x05,                   // je done (11)     @ 4..6
                0x48, 0xFF, 0xC9,             // dec rcx          @ 6..9
                0xEB, 0xF5,                   // jmp loop_top (0) @ 9..11
                0xE8, 0x01, 0x00, 0x00, 0x00, // call helper (17) @ 11..16
                0xC3,                         // ret              @ 16..17
                0x90,                         // nop              @ 17..18
                0xC3,                         // ret              @ 18..19
            ]
        );

        let mut dec = Decoder::with_ip(64, &bytes, 0, DecoderOptions::NONE);
        let i0 = dec.decode();
        let i1 = dec.decode();
        let i2 = dec.decode();
        let i3 = dec.decode();
        let i4 = dec.decode();
        let i5 = dec.decode();
        let i6 = dec.decode();
        let i7 = dec.decode();
        assert!(!dec.can_decode());
        assert_eq!(i0.mnemonic(), Mnemonic::Cmp);
        assert_eq!(i1.mnemonic(), Mnemonic::Je);
        assert_eq!(i1.near_branch64(), 11);
        assert_eq!(i2.mnemonic(), Mnemonic::Dec);
        assert_eq!(i3.mnemonic(), Mnemonic::Jmp);
        assert_eq!(i3.near_branch64(), 0);
        assert_eq!(i4.mnemonic(), Mnemonic::Call);
        assert_eq!(i4.near_branch64(), 17);
        assert_eq!(i5.mnemonic(), Mnemonic::Ret);
        assert_eq!(i6.mnemonic(), Mnemonic::Nop);
        assert_eq!(i7.mnemonic(), Mnemonic::Ret);

        // Consecutive labels, inline prefix label, RIP-relative label load, and trailing EOF label.
        let edge_src = "\
            a:\n\
            b: jmp skip\n\
            payload: .byte 0xDE, 0xAD\n\
            skip: lea rax, [payload]\n\
            jne after_end\n\
            nop\n\
            after_end:\n";
        let edge_bytes = compile(edge_src, &aliases);
        assert!(!edge_bytes.is_empty());
        let mut edge_dec = Decoder::with_ip(64, &edge_bytes, 0, DecoderOptions::NONE);
        let j0 = edge_dec.decode();
        assert_eq!(j0.mnemonic(), Mnemonic::Jmp);
        assert_eq!(j0.near_branch64(), 4); // 2-byte jmp + 2-byte payload
        assert_eq!(&edge_bytes[2..4], &[0xDE, 0xAD]);
        let mut tail_dec = Decoder::with_ip(64, &edge_bytes[4..], 4, DecoderOptions::NONE);
        let lea_insn = tail_dec.decode();
        let jne_insn = tail_dec.decode();
        let nop_insn = tail_dec.decode();
        assert!(!tail_dec.can_decode());
        assert_eq!(lea_insn.mnemonic(), Mnemonic::Lea);
        assert_eq!(lea_insn.ip_rel_memory_address(), 2);
        assert_eq!(jne_insn.mnemonic(), Mnemonic::Jne);
        assert_eq!(jne_insn.near_branch64(), edge_bytes.len() as u64);
        assert_eq!(nop_insn.mnemonic(), Mnemonic::Nop);
    }

    #[test]
    fn alu_bit_cmov_setcc_shift_sse_instruction_coverage() {
        let aliases = AliasMap::new();
        let src = "\
            start:\n\
            int3\n\
            int 0x2e\n\
            rdtsc\n\
            pause\n\
            cli\n\
            sti\n\
            clc\n\
            stc\n\
            cld\n\
            std\n\
            lfence\n\
            mfence\n\
            sfence\n\
            syscall\n\
            ud2\n\
            cdq\n\
            cqo\n\
            cdqe\n\
            leave\n\
            pushfq\n\
            popfq\n\
            movzx rax, bl\n\
            movzx ecx, word ptr [rdx]\n\
            movsx r8, byte ptr [rsi + 1]\n\
            movsxd r9, eax\n\
            movsxd r10, dword ptr [rdi]\n\
            xchg rax, rbx\n\
            xchg qword ptr [rsp], rcx\n\
            xchg rdx, qword ptr [rsp + 8]\n\
            cmove rax, rbx\n\
            cmovz rax, [rcx]\n\
            cmovne rcx, rdx\n\
            cmovnz rcx, rdx\n\
            cmovb r8, r9\n\
            cmovae r8, r9\n\
            cmova r8, r9\n\
            cmovbe r8, r9\n\
            cmovl r8, r9\n\
            cmovge r8, r9\n\
            cmovg r8, r9\n\
            cmovle r8, r9\n\
            sete al\n\
            setz byte ptr [rsp]\n\
            setne bl\n\
            setnz cl\n\
            setb dl\n\
            setae r8b\n\
            seta r9b\n\
            setbe r10b\n\
            setl r11b\n\
            setge sil\n\
            setg dil\n\
            setle bpl\n\
            adc rax, rcx\n\
            sbb rdx, 1\n\
            and eax, 0x80000000\n\
            or qword ptr [rsp], 0x10\n\
            test rax, rax\n\
            test byte ptr [rcx], 0xFF\n\
            inc dword ptr [rsp]\n\
            dec r15\n\
            neg r14\n\
            not r13\n\
            shl rax, 1\n\
            sal rax, 4\n\
            shr rbx, cl\n\
            sar dword ptr [rsp], 2\n\
            rol rcx, 3\n\
            ror rdx, cl\n\
            imul rcx\n\
            imul rax, rbx\n\
            imul rax, rbx, -5\n\
            imul rcx, 7\n\
            mul r8\n\
            idiv r9\n\
            div r10\n\
            bswap eax\n\
            bswap rax\n\
            bt rax, 5\n\
            bts qword ptr [rsp], rcx\n\
            btr rbx, 1\n\
            btc rdx, rcx\n\
            bsf rax, rbx\n\
            bsr rcx, [rdx]\n\
            movaps xmm0, xmm1\n\
            movups xmm2, xmmword ptr [rsp]\n\
            movdqa oword ptr [rsp + 0x10], xmm3\n\
            movdqu xmm4, [rsp + 0x20]\n\
            movq xmm5, rax\n\
            movq rbx, xmm5\n\
            movq xmm6, qword ptr [rsp]\n\
            movd xmm7, eax\n\
            movd ecx, xmm7\n\
            movd xmm8, dword ptr [rsp]\n\
            pxor xmm0, xmm0\n\
            xorps xmm1, xmm2\n\
            xorpd xmm3, [rsp]\n\
            jmp rax\n\
            jmp qword ptr [rsp]\n\
            call rbx\n\
            call [rsp + 8]\n\
            je target\n\
            jz target\n\
            jne target\n\
            jnz target\n\
            ja target\n\
            jnbe target\n\
            jae target\n\
            jnb target\n\
            jnc target\n\
            jb target\n\
            jnae target\n\
            jc target\n\
            jbe target\n\
            jna target\n\
            jg target\n\
            jnle target\n\
            jge target\n\
            jnl target\n\
            jl target\n\
            jnge target\n\
            jle target\n\
            jng target\n\
            js target\n\
            jns target\n\
            jo target\n\
            jno target\n\
            jp target\n\
            jpe target\n\
            jnp target\n\
            jpo target\n\
            target:\n\
            ret\n";
        let bytes = compile(src, &aliases);
        assert!(!bytes.is_empty());

        let mut dec = Decoder::with_ip(64, &bytes, 0, DecoderOptions::NONE);
        let mut count = 0usize;
        while dec.can_decode() {
            let insn = dec.decode();
            assert!(!insn.is_invalid(), "decoded invalid instruction at index {count}");
            count += 1;
        }
        assert_eq!(dec.position(), bytes.len());
        assert_eq!(count, 132);
    }

    #[test]
    fn rejects_duplicate_undefined_labels_and_syntax_errors() {
        let aliases = AliasMap::new();
        let invalid_cases = [
            "dup:\nnop\ndup:\nret",
            "jmp missing_label",
            "je missing_label",
            "call missing_label",
            "lea rax, [missing_label]",
            "bogus_mnemonic rax, rbx",
            "nop rax",
            "mov rax",
            "mov rax, eax",
            "mov rax, byte ptr [rcx]",
            "mov [rax], 1",
            "inc [rax]",
            "shl rax, al",
            "mov rax, [rcx*3]",
            "mov rax, [rax + rsp*2]",
            "mov rax, [rax + ecx]",
            "mov rax, [rip + rax]",
            "mov rax, [rax +]",
            "mov rax, []",
            "mov rax, [rax] trailing",
            "mov rax,",
            "mov , rax",
            "mov rax, 0x10000000000000000",
            "mov rax, -0x8000000000000001",
            "push eax",
            "pop eax",
            "int 256",
            "ret 0x10000",
            "limp rax, unresolved_sym",
        ];

        for case in invalid_cases {
            assert!(
                compile(case, &aliases).is_empty(),
                "expected empty vec for invalid script: {case:?}"
            );
        }
    }

    #[test]
    fn compile_file_missing_empty_invalid_utf8_and_valid_temp_file() {
        let aliases = AliasMap::from([(b"ntoskrnl.exe!NtClose".to_vec(), 0xFFFF_F800_0100_1110_u64)]);

        // Missing file fails cleanly.
        let missing_path = unique_temp_path("missing");
        assert!(!missing_path.exists());
        assert!(compile_file(&missing_path, &aliases).is_empty());

        // Existing empty (0-byte) file fails cleanly.
        let empty_guard = TempFileGuard(unique_temp_path("empty"));
        std::fs::write(&empty_guard.0, b"").unwrap();
        assert!(compile_file(&empty_guard.0, &aliases).is_empty());

        // Existing invalid UTF-8 file fails cleanly without panicking.
        let invalid_utf8_guard = TempFileGuard(unique_temp_path("bad_utf8"));
        std::fs::write(&invalid_utf8_guard.0, &[0xFF, 0xFE, 0x80]).unwrap();
        assert!(compile_file(&invalid_utf8_guard.0, &aliases).is_empty());

        // Valid script file compiles identically to in-memory `compile`.
        let valid_guard = TempFileGuard(unique_temp_path("valid"));
        let script = "; hook script from disk\r\nlimp rax, ntoskrnl.exe!NtClose\r\ncmp rax, 0\r\nje done\r\nnop\r\ndone:\r\nret\r\n";
        std::fs::write(&valid_guard.0, script.as_bytes()).unwrap();
        let from_file = compile_file(&valid_guard.0, &aliases);
        let from_mem = compile(script, &aliases);
        assert!(!from_file.is_empty());
        assert_eq!(from_file, from_mem);

        let mut dec = Decoder::with_ip(64, &from_file, 0, DecoderOptions::NONE);
        let first = dec.decode();
        assert_eq!(first.mnemonic(), Mnemonic::Mov);
        assert_eq!(first.op0_register(), Register::RAX);
        assert_eq!(first.immediate64(), 0xFFFF_F800_0100_1110);
    }
}
