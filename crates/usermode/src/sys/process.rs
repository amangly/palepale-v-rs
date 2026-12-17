//! Target-process CR3 (page-table root) resolution via kernel `EPROCESS` list traversal.
//!
//! Derives `EPROCESS` / `KPROCESS` offsets dynamically from `ntoskrnl.exe` exports using
//! `iced-x86` disassembly rather than hardcoding Windows build offsets:
//! - `PsInitialSystemProcess`: global pointer to the System `EPROCESS`.
//! - `PsGetProcessId`: getter stub revealing `EPROCESS.UniqueProcessId` (with
//!   `EPROCESS.ActiveProcessLinks` immediately adjacent at `+ 8`, validated structurally).
//! - `KeStackAttachProcess` (with fallback to `KeAttachProcess`): bounded CFG register
//!   dataflow tracing from the `Process` argument to `mov cr3, reg`, revealing
//!   `KPROCESS.DirectoryTableBase`.
//!
//! Every offset derivation runs a mandatory self-check against the current process
//! (`current_pid`) and enforces a strict process-list walk bound against corrupted or cyclic
//! links:
//! - On non-KVA systems (`user_cr3 == kernel_cr3`), the derived `KPROCESS.DirectoryTableBase`
//!   must equal `normalize_cr3(kernel.user_cr3)`.
//! - Under Windows KVA Shadow / KPTI (`user_cr3 != kernel_cr3`), kernel structures are read
//!   under `kernel.kernel_cr3` and the derived `KPROCESS.DirectoryTableBase` (`self_proc.cr3`)
//!   is validated by confirming that it maps both a resident controller stack sentinel VA
//!   identically to `user_cr3` (non-zero) and `ntoskrnl.exe` base identically to `kernel_cr3`
//!   (non-zero).

use core::fmt;
use core::mem::size_of;
use std::collections::{HashMap, HashSet, VecDeque};

use iced_x86::{
    Decoder, DecoderError, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};
pub use shared::hypercall::{CR3_PAGE_TABLE_MASK, normalize_cr3};

use crate::hypercall::MemOpError;
use crate::sys::kernel::KernelState;

/// Default maximum number of `ActiveProcessLinks` nodes visited before aborting a walk.
pub const DEFAULT_MAX_PROCESS_WALK: usize = 16_384;

const EXPORT_PS_INITIAL_SYSTEM_PROCESS: &[u8] = b"PsInitialSystemProcess";
const EXPORT_PS_GET_PROCESS_ID: &[u8] = b"PsGetProcessId";
const EXPORT_PS_GET_PROCESS_CREATE_TIME: &[u8] = b"PsGetProcessCreateTimeQuadPart";
const EXPORT_KE_STACK_ATTACH_PROCESS: &[u8] = b"KeStackAttachProcess";
const EXPORT_KE_ATTACH_PROCESS: &[u8] = b"KeAttachProcess";

const GETTER_SCAN_WINDOW: usize = 64;
const GETTER_MAX_INSNS: usize = 16;
const ATTACH_SCAN_WINDOW: usize = 2048;
const ATTACH_CHUNK_SIZE: usize = 64;
const ATTACH_MAX_CALL_DEPTH: usize = 1;
const ATTACH_MAX_STEPS: usize = 2048;
const ATTACH_MAX_ENQUEUES: usize = 256;
const ATTACH_MAX_OFFSET_VISITS: u8 = 4;

const MAX_UNIQUE_PROCESS_ID_OFFSET: u64 = 0x2000;
const MAX_CREATE_TIME_OFFSET: u64 = 0x2000;
const MAX_DTB_OFFSET: u64 = 0x1000;

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(cfg!(target_endian = "little"));
    assert!(CR3_PAGE_TABLE_MASK == 0x0000_FFFF_FFFF_F000);
};

/// Dynamically derived kernel `EPROCESS` / `KPROCESS` offsets validated against the live
/// current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EprocessOffsets {
    /// Kernel virtual address of the System `EPROCESS` (`*PsInitialSystemProcess`).
    pub system_eprocess: u64,
    /// Byte offset of `EPROCESS.UniqueProcessId`.
    pub unique_process_id: usize,
    /// Byte offset of `EPROCESS.ActiveProcessLinks` (`LIST_ENTRY`).
    pub active_process_links: usize,
    /// Byte offset of `KPROCESS.DirectoryTableBase`.
    pub directory_table_base: usize,
}

/// Resolved kernel process identity and page-table root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedProcess {
    /// Target process ID.
    pub pid: u32,
    /// Kernel virtual address of the target `EPROCESS`.
    pub eprocess: u64,
    /// Normalized physical PML4 base address (`raw_directory_table_base & CR3_PAGE_TABLE_MASK`).
    pub cr3: u64,
    /// Unmasked `KPROCESS.DirectoryTableBase` value read from kernel memory.
    pub raw_directory_table_base: u64,
}

/// Fallible errors returned during offset derivation, self-check, or process-list traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessResolveError {
    /// Target or current PID was `0`.
    InvalidPid(u32),
    /// `KernelState::user_cr3` or `KernelState::kernel_cr3` is zero or masks to a zero physical
    /// PML4 root.
    InvalidCurrentCr3,
    /// `KernelState` does not have `ntoskrnl.exe` metadata cached.
    MissingNtoskrnl,
    /// Required `ntoskrnl.exe` export is missing from the cached export table.
    MissingExport(&'static str),
    /// Reading guest kernel virtual memory failed.
    KernelReadFailed {
        va: u64,
        len: usize,
        detail: Option<MemOpError>,
    },
    /// `*PsInitialSystemProcess` resolved to null or an invalid address.
    InvalidSystemProcessPointer(u64),
    /// Disassembly/dataflow analysis could not derive a required offset from an export.
    OffsetDerivationFailed {
        export: &'static str,
        reason: &'static str,
    },
    /// Encountered a null or underflowing `ActiveProcessLinks` pointer while walking.
    InvalidProcessListLink { eprocess: u64, link_va: u64 },
    /// Walking `ActiveProcessLinks` hit `max_steps` without wrapping back to the System node
    /// (corrupted cycle or oversized list).
    ProcessListBoundExceeded { max_steps: usize },
    /// Completed a full ring traversal without finding `pid`.
    ProcessNotFound { pid: u32, visited: usize },
    /// Matched `EPROCESS` had a zero/invalid `DirectoryTableBase`.
    InvalidDirectoryTableBase {
        pid: u32,
        eprocess: u64,
        raw_cr3: u64,
    },
    /// Self-check could not locate the current process in the kernel process list.
    SelfCheckProcessNotFound { current_pid: u32, visited: usize },
    /// Unified-CR3 self-check located the current process, but its derived `DirectoryTableBase`
    /// did not match `KernelState::user_cr3` / `KernelState::kernel_cr3`.
    SelfCheckCr3Mismatch {
        current_pid: u32,
        expected_cr3: u64,
        observed_cr3: u64,
    },
    /// Split-CR3 (KVA Shadow) self-check located the current process, but its derived
    /// `DirectoryTableBase` failed to translate either the controller's stack sentinel VA
    /// identically to `user_cr3` (non-zero) or `ntoskrnl.exe` identically to `kernel_cr3`
    /// (non-zero).
    SelfCheckSplitTranslationMismatch {
        current_pid: u32,
        user_cr3: u64,
        kernel_cr3: u64,
        observed_cr3: u64,
        user_sentinel_gpa: u64,
        observed_sentinel_gpa: u64,
        kernel_nt_gpa: u64,
        observed_nt_gpa: u64,
    },
}

impl fmt::Display for ProcessResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPid(pid) => write!(f, "invalid process id: {pid}"),
            Self::InvalidCurrentCr3 => {
                write!(f, "KernelState user_cr3 or kernel_cr3 is zero or invalid")
            }
            Self::MissingNtoskrnl => write!(f, "ntoskrnl.exe metadata is not cached in KernelState"),
            Self::MissingExport(name) => write!(f, "ntoskrnl.exe export missing: {name}"),
            Self::KernelReadFailed { va, len, detail } => match detail {
                Some(err) => write!(f, "kernel read failed at va=0x{va:016x} len={len}: {err}"),
                None => write!(f, "kernel read failed at va=0x{va:016x} len={len}"),
            },
            Self::InvalidSystemProcessPointer(va) => {
                write!(f, "PsInitialSystemProcess pointer is invalid: 0x{va:016x}")
            }
            Self::OffsetDerivationFailed { export, reason } => {
                write!(f, "failed to derive offset from {export}: {reason}")
            }
            Self::InvalidProcessListLink { eprocess, link_va } => write!(
                f,
                "invalid ActiveProcessLinks link at 0x{link_va:016x} (eprocess=0x{eprocess:016x})"
            ),
            Self::ProcessListBoundExceeded { max_steps } => write!(
                f,
                "kernel process list walk exceeded bound of {max_steps} steps (possible cycle)"
            ),
            Self::ProcessNotFound { pid, visited } => {
                write!(f, "process pid={pid} not found after visiting {visited} nodes")
            }
            Self::InvalidDirectoryTableBase {
                pid,
                eprocess,
                raw_cr3,
            } => write!(
                f,
                "process pid={pid} at eprocess=0x{eprocess:016x} has invalid DirectoryTableBase=0x{raw_cr3:016x}"
            ),
            Self::SelfCheckProcessNotFound {
                current_pid,
                visited,
            } => write!(
                f,
                "self-check failed: current process pid={current_pid} not found after {visited} nodes"
            ),
            Self::SelfCheckCr3Mismatch {
                current_pid,
                expected_cr3,
                observed_cr3,
            } => write!(
                f,
                "self-check failed for pid={current_pid}: expected cr3=0x{expected_cr3:016x}, observed=0x{observed_cr3:016x}"
            ),
            Self::SelfCheckSplitTranslationMismatch {
                current_pid,
                user_cr3,
                kernel_cr3,
                observed_cr3,
                user_sentinel_gpa,
                observed_sentinel_gpa,
                kernel_nt_gpa,
                observed_nt_gpa,
            } => write!(
                f,
                "split self-check failed for pid={current_pid}: user_cr3=0x{user_cr3:016x} kernel_cr3=0x{kernel_cr3:016x} observed_cr3=0x{observed_cr3:016x} sentinel_gpa(user=0x{user_sentinel_gpa:016x}, self=0x{observed_sentinel_gpa:016x}) nt_gpa(kernel=0x{kernel_nt_gpa:016x}, self=0x{observed_nt_gpa:016x})"
            ),
        }
    }
}

impl std::error::Error for ProcessResolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::KernelReadFailed {
                detail: Some(err), ..
            } => Some(err),
            _ => None,
        }
    }
}

fn read_u64<FRead>(va: u64, read_virt: &mut FRead) -> Result<u64, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), Option<MemOpError>>,
{
    let mut bytes = [0u8; 8];
    if let Err(detail) = read_virt(va, &mut bytes) {
        return Err(ProcessResolveError::KernelReadFailed {
            va,
            len: 8,
            detail,
        });
    }
    Ok(u64::from_le_bytes(bytes))
}

/// Reads up to `max_len` bytes of executable kernel code starting at `va`.
///
/// Attempts a single contiguous read first; if the tail crosses an unmapped page or short
/// mapping, reads decreasing power-of-two chunks (`64`, `32`, `16`, `8`, `4`, `1`) up to the
/// exact readable boundary.
fn read_code_window<FRead>(
    va: u64,
    max_len: usize,
    read_virt: &mut FRead,
) -> Result<Vec<u8>, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), Option<MemOpError>>,
{
    let mut full = vec![0u8; max_len];
    let first_err = match read_virt(va, &mut full) {
        Ok(()) => return Ok(full),
        Err(detail) => detail,
    };

    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut chunk_size = ATTACH_CHUNK_SIZE.min(max_len);
    let mut scratch = [0u8; ATTACH_CHUNK_SIZE];
    let mut last_err = first_err;

    while offset < max_len && chunk_size > 0 {
        let step = (max_len - offset).min(chunk_size);
        let Some(chunk_va) = va.checked_add(offset as u64) else {
            break;
        };
        match read_virt(chunk_va, &mut scratch[..step]) {
            Ok(()) => {
                out.extend_from_slice(&scratch[..step]);
                offset += step;
            }
            Err(detail) => {
                if detail.is_some() {
                    last_err = detail;
                }
                chunk_size /= 2;
            }
        }
    }

    if out.is_empty() {
        return Err(ProcessResolveError::KernelReadFailed {
            va,
            len: max_len,
            detail: last_err.or(first_err),
        });
    }
    Ok(out)
}

#[inline]
fn gpr64_index(reg: Register) -> Option<usize> {
    match reg.full_register() {
        Register::RAX => Some(0),
        Register::RCX => Some(1),
        Register::RDX => Some(2),
        Register::RBX => Some(3),
        Register::RSP => Some(4),
        Register::RBP => Some(5),
        Register::RSI => Some(6),
        Register::RDI => Some(7),
        Register::R8 => Some(8),
        Register::R9 => Some(9),
        Register::R10 => Some(10),
        Register::R11 => Some(11),
        Register::R12 => Some(12),
        Register::R13 => Some(13),
        Register::R14 => Some(14),
        Register::R15 => Some(15),
        _ => None,
    }
}

const REG_RCX: usize = 1;
const REG_RDX: usize = 2;
const REG_R8: usize = 8;
const REG_R9: usize = 9;

const ARG_REGS_MASK: u16 = (1 << REG_RCX) | (1 << REG_RDX) | (1 << REG_R8) | (1 << REG_R9);
const VOLATILE_REGS_MASK: u16 = (1 << 0) // RAX
    | (1 << REG_RCX)
    | (1 << REG_RDX)
    | (1 << REG_R8)
    | (1 << REG_R9)
    | (1 << 10) // R10
    | (1 << 11); // R11

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
struct RegState {
    process_regs: u16,
    loaded_offsets: [u16; 16],
}

impl RegState {
    const fn with_process_mask(mask: u16) -> Self {
        Self {
            process_regs: mask,
            loaded_offsets: [0; 16],
        }
    }

    #[inline]
    const fn has_process(&self, idx: usize) -> bool {
        (self.process_regs & (1u16 << idx)) != 0
    }

    #[inline]
    fn set_process(&mut self, idx: usize, present: bool) {
        if present {
            self.process_regs |= 1u16 << idx;
        } else {
            self.process_regs &= !(1u16 << idx);
        }
    }

    #[inline]
    fn clear_reg(&mut self, idx: usize) {
        self.set_process(idx, false);
        self.loaded_offsets[idx] = 0;
    }

    #[inline]
    fn clear_volatile(&mut self) {
        self.process_regs &= !VOLATILE_REGS_MASK;
        for (idx, slot) in self.loaded_offsets.iter_mut().enumerate() {
            if (VOLATILE_REGS_MASK & (1u16 << idx)) != 0 {
                *slot = 0;
            }
        }
    }
}

#[inline]
const fn is_cmov(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Cmova
            | Mnemonic::Cmovae
            | Mnemonic::Cmovb
            | Mnemonic::Cmovbe
            | Mnemonic::Cmove
            | Mnemonic::Cmovg
            | Mnemonic::Cmovge
            | Mnemonic::Cmovl
            | Mnemonic::Cmovle
            | Mnemonic::Cmovne
            | Mnemonic::Cmovno
            | Mnemonic::Cmovnp
            | Mnemonic::Cmovns
            | Mnemonic::Cmovo
            | Mnemonic::Cmovp
            | Mnemonic::Cmovs
    )
}

#[inline]
fn is_plain_qword_base_mem(insn: &Instruction) -> Option<(usize, u64)> {
    if insn.op1_kind() != OpKind::Memory
        || insn.is_ip_rel_memory_operand()
        || insn.memory_index() != Register::None
        || !matches!(insn.memory_segment(), Register::DS | Register::SS)
        || insn.memory_size().size() != 8
    {
        return None;
    }
    let base = insn.memory_base();
    if !base.is_gpr64() {
        return None;
    }
    let base_idx = gpr64_index(base)?;
    Some((base_idx, insn.memory_displacement64()))
}

/// Decodes a short Windows x64 getter stub (`mov rax, qword ptr [rcx + disp]; ret`) to extract
/// an 8-byte-aligned field offset relative to the first argument (`RCX`).
fn derive_getter_qword_offset<FRead>(
    export_name: &'static str,
    export_va: u64,
    max_offset: u64,
    read_virt: &mut FRead,
) -> Result<usize, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), Option<MemOpError>>,
{
    let code = read_code_window(export_va, GETTER_SCAN_WINDOW, read_virt)?;
    let mut decoder = Decoder::with_ip(64, &code, export_va, DecoderOptions::NONE);
    let mut info_factory = InstructionInfoFactory::new();

    let mut state = RegState::with_process_mask(1u16 << REG_RCX);
    let mut steps = 0usize;

    while decoder.can_decode() && steps < GETTER_MAX_INSNS {
        let insn = decoder.decode();
        steps += 1;
        if insn.is_invalid() || decoder.last_error() != DecoderError::None {
            break;
        }

        if insn.flow_control() == FlowControl::Return {
            let found = usize::from(state.loaded_offsets[0]);
            if found != 0 {
                return Ok(found);
            }
            break;
        }

        if matches!(
            insn.flow_control(),
            FlowControl::UnconditionalBranch
                | FlowControl::ConditionalBranch
                | FlowControl::Call
                | FlowControl::IndirectBranch
                | FlowControl::IndirectCall
        ) {
            break;
        }

        if insn.mnemonic() == Mnemonic::Mov && insn.op0_kind() == OpKind::Register {
            let dst_reg = insn.op0_register();
            if dst_reg.is_gpr64()
                && let Some(dst) = gpr64_index(dst_reg)
            {
                if insn.op1_kind() == OpKind::Register
                    && insn.op1_register().is_gpr64()
                    && let Some(src) = gpr64_index(insn.op1_register())
                {
                    let is_proc = state.has_process(src);
                    let loaded = state.loaded_offsets[src];
                    state.set_process(dst, is_proc);
                    state.loaded_offsets[dst] = loaded;
                    continue;
                } else if let Some((base_idx, disp)) = is_plain_qword_base_mem(&insn) {
                    state.set_process(dst, false);
                    if state.has_process(base_idx)
                        && disp > 0
                        && disp <= max_offset
                        && disp % 8 == 0
                    {
                        state.loaded_offsets[dst] = disp as u16;
                    } else {
                        state.loaded_offsets[dst] = 0;
                    }
                    continue;
                }
            }
        }

        for ur in info_factory.info(&insn).used_registers() {
            if matches!(
                ur.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            ) && let Some(idx) = gpr64_index(ur.register())
            {
                state.clear_reg(idx);
            }
        }
    }

    Err(ProcessResolveError::OffsetDerivationFailed {
        export: export_name,
        reason: "no `mov rax, [rcx + disp]; ret` pattern found",
    })
}

/// Applies one non-control-flow instruction to `state`, returning `Some(offset)` if this
/// instruction is `mov cr3, reg` consuming a qword loaded from a `Process`-holding register.
fn step_dataflow(
    insn: &Instruction,
    state: &mut RegState,
    info_factory: &mut InstructionInfoFactory,
) -> Option<usize> {
    let mnemonic = insn.mnemonic();

    if mnemonic == Mnemonic::Mov {
        // Target sink: `mov cr3, src_reg`
        if insn.op0_kind() == OpKind::Register
            && insn.op0_register() == Register::CR3
            && insn.op1_kind() == OpKind::Register
        {
            if let Some(src) = gpr64_index(insn.op1_register()) {
                let off = usize::from(state.loaded_offsets[src]);
                if off != 0 {
                    return Some(off);
                }
            }
            return None;
        }

        if insn.op0_kind() == OpKind::Register {
            let dst_reg = insn.op0_register();
            if dst_reg.is_gpr64()
                && let Some(dst) = gpr64_index(dst_reg)
            {
                if insn.op1_kind() == OpKind::Register
                    && insn.op1_register().is_gpr64()
                    && let Some(src) = gpr64_index(insn.op1_register())
                {
                    let is_proc = state.has_process(src);
                    let loaded = state.loaded_offsets[src];
                    state.set_process(dst, is_proc);
                    state.loaded_offsets[dst] = loaded;
                    return None;
                } else if let Some((base_idx, disp)) = is_plain_qword_base_mem(insn) {
                    state.set_process(dst, false);
                    if state.has_process(base_idx)
                        && disp > 0
                        && disp <= MAX_DTB_OFFSET
                        && disp % 8 == 0
                    {
                        state.loaded_offsets[dst] = disp as u16;
                    } else {
                        state.loaded_offsets[dst] = 0;
                    }
                    return None;
                }
            }
        }
    }

    if is_cmov(mnemonic)
        && insn.op0_kind() == OpKind::Register
        && insn.op1_kind() == OpKind::Register
        && insn.op0_register().is_gpr64()
        && insn.op1_register().is_gpr64()
        && let (Some(dst), Some(src)) = (
            gpr64_index(insn.op0_register()),
            gpr64_index(insn.op1_register()),
        )
    {
        let both_proc = state.has_process(dst) && state.has_process(src);
        state.set_process(dst, both_proc);
        if state.loaded_offsets[dst] == 0 && state.loaded_offsets[src] != 0 {
            state.loaded_offsets[dst] = state.loaded_offsets[src];
        }
        return None;
    }

    // Preserve CR3 lineage across PCID/KVA-shadow bit manipulation (`or`/`and`/`bts`/`btr`/`btc`).
    if matches!(
        mnemonic,
        Mnemonic::Or | Mnemonic::And | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
    ) && insn.op0_kind() == OpKind::Register
        && let Some(dst) = gpr64_index(insn.op0_register())
    {
        state.set_process(dst, false);
        return None;
    }

    for ur in info_factory.info(insn).used_registers() {
        if matches!(
            ur.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) && let Some(idx) = gpr64_index(ur.register())
        {
            state.clear_reg(idx);
        }
    }

    None
}

/// Bounded intra-function CFG + one-level callee tracer that locates `KPROCESS.DirectoryTableBase`
/// by following `Process` from an attach export (`KeStackAttachProcess` / `KeAttachProcess`)
/// to `mov cr3, reg`.
fn scan_attach_for_dtb_offset<FRead>(
    func_va: u64,
    initial_process_mask: u16,
    depth: usize,
    read_virt: &mut FRead,
) -> Result<Option<usize>, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), Option<MemOpError>>,
{
    let code = read_code_window(func_va, ATTACH_SCAN_WINDOW, read_virt)?;
    let code_end_va = func_va.saturating_add(code.len() as u64);

    let mut info_factory = InstructionInfoFactory::new();
    let mut worklist = VecDeque::<(usize, RegState)>::new();
    let mut visited_states = HashSet::<(usize, RegState)>::new();
    let mut offset_visits = HashMap::<usize, u8>::new();

    worklist.push_back((0, RegState::with_process_mask(initial_process_mask)));
    let mut enqueued = 1usize;
    let mut total_steps = 0usize;

    while let Some((start_off, mut state)) = worklist.pop_front() {
        if start_off >= code.len() {
            continue;
        }
        let mut decoder = Decoder::with_ip(
            64,
            &code[start_off..],
            func_va.wrapping_add(start_off as u64),
            DecoderOptions::NONE,
        );

        while decoder.can_decode() && total_steps < ATTACH_MAX_STEPS {
            let cur_off = start_off + decoder.position();
            if !visited_states.insert((cur_off, state)) {
                break;
            }
            let visits = offset_visits.entry(cur_off).or_insert(0);
            if *visits >= ATTACH_MAX_OFFSET_VISITS {
                break;
            }
            *visits += 1;

            let insn = decoder.decode();
            total_steps += 1;

            if insn.is_invalid()
                || decoder.last_error() != DecoderError::None
                || insn.mnemonic() == Mnemonic::Int3
            {
                break;
            }

            if let Some(dtb_off) = step_dataflow(&insn, &mut state, &mut info_factory) {
                return Ok(Some(dtb_off));
            }

            match insn.flow_control() {
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception => {
                    break;
                }
                FlowControl::UnconditionalBranch => {
                    if insn.op0_kind() == OpKind::NearBranch64 {
                        let target = insn.near_branch_target();
                        if target >= func_va && target < code_end_va {
                            if enqueued < ATTACH_MAX_ENQUEUES {
                                worklist.push_back(((target - func_va) as usize, state));
                                enqueued += 1;
                            }
                        } else if depth < ATTACH_MAX_CALL_DEPTH {
                            let callee_mask = state.process_regs & ARG_REGS_MASK;
                            if callee_mask != 0
                                && let Ok(Some(dtb_off)) = scan_attach_for_dtb_offset(
                                    target,
                                    callee_mask,
                                    depth + 1,
                                    read_virt,
                                )
                            {
                                return Ok(Some(dtb_off));
                            }
                        }
                    }
                    break;
                }
                FlowControl::ConditionalBranch => {
                    if insn.op0_kind() == OpKind::NearBranch64 {
                        let target = insn.near_branch_target();
                        if target >= func_va
                            && target < code_end_va
                            && enqueued < ATTACH_MAX_ENQUEUES
                        {
                            worklist.push_back(((target - func_va) as usize, state));
                            enqueued += 1;
                        }
                    }
                }
                FlowControl::Call => {
                    if insn.op0_kind() == OpKind::NearBranch64 && depth < ATTACH_MAX_CALL_DEPTH {
                        let callee_mask = state.process_regs & ARG_REGS_MASK;
                        if callee_mask != 0 {
                            let target = insn.near_branch_target();
                            if let Ok(Some(dtb_off)) = scan_attach_for_dtb_offset(
                                target,
                                callee_mask,
                                depth + 1,
                                read_virt,
                            ) {
                                return Ok(Some(dtb_off));
                            }
                        }
                    }
                    state.clear_volatile();
                }
                FlowControl::IndirectCall => {
                    state.clear_volatile();
                }
                _ => {}
            }
        }
    }

    Ok(None)
}

fn derive_dtb_offset<FRead>(
    nt_exports: &HashMap<Vec<u8>, u64>,
    read_virt: &mut FRead,
) -> Result<usize, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), Option<MemOpError>>,
{
    let candidates: [(&'static str, &[u8]); 2] = [
        ("KeStackAttachProcess", EXPORT_KE_STACK_ATTACH_PROCESS),
        ("KeAttachProcess", EXPORT_KE_ATTACH_PROCESS),
    ];

    let mut saw_export = false;
    let mut last_err: Option<ProcessResolveError> = None;

    for (name, key) in candidates {
        let Some(&export_va) = nt_exports.get(key) else {
            continue;
        };
        saw_export = true;
        match scan_attach_for_dtb_offset(export_va, 1u16 << REG_RCX, 0, read_virt) {
            Ok(Some(off)) => return Ok(off),
            Ok(None) => {
                last_err = Some(ProcessResolveError::OffsetDerivationFailed {
                    export: name,
                    reason: "no `mov cr3, reg` traceable from Process argument",
                });
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    if !saw_export {
        return Err(ProcessResolveError::MissingExport("KeStackAttachProcess"));
    }

    Err(last_err.unwrap_or(ProcessResolveError::OffsetDerivationFailed {
        export: "KeStackAttachProcess",
        reason: "no DirectoryTableBase offset derived",
    }))
}

#[inline]
fn nt_image_range(kernel: &KernelState) -> Option<(u64, u64)> {
    let nt = kernel.nt()?;
    if nt.base == 0 || nt.size == 0 {
        return None;
    }
    Some((nt.base, nt.base.saturating_add(u64::from(nt.size))))
}

#[inline]
fn is_in_range(addr: u64, range: Option<(u64, u64)>) -> bool {
    range.is_some_and(|(start, end)| addr >= start && addr < end)
}

fn walk_process_list<FRead>(
    offsets: &EprocessOffsets,
    nt_range: Option<(u64, u64)>,
    target_pid: u32,
    max_steps: usize,
    read_virt: &mut FRead,
) -> Result<ResolvedProcess, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), Option<MemOpError>>,
{
    if target_pid == 0 {
        return Err(ProcessResolveError::InvalidPid(target_pid));
    }
    if max_steps == 0 {
        return Err(ProcessResolveError::ProcessListBoundExceeded { max_steps: 0 });
    }

    let links_off = offsets.active_process_links as u64;
    let pid_off = offsets.unique_process_id as u64;
    let dtb_off = offsets.directory_table_base as u64;

    let start_links_va = offsets.system_eprocess.checked_add(links_off).ok_or(
        ProcessResolveError::InvalidProcessListLink {
            eprocess: offsets.system_eprocess,
            link_va: 0,
        },
    )?;

    let mut curr_links_va = start_links_va;
    let mut visited = 0usize;

    loop {
        if visited >= max_steps {
            return Err(ProcessResolveError::ProcessListBoundExceeded { max_steps });
        }
        visited += 1;

        // `PsActiveProcessHead` is a static `LIST_ENTRY` inside `ntoskrnl.exe` (not an
        // `EPROCESS`). Skip PID inspection when stepping through that sentinel head.
        if !is_in_range(curr_links_va, nt_range) {
            let eprocess = curr_links_va.checked_sub(links_off).ok_or(
                ProcessResolveError::InvalidProcessListLink {
                    eprocess: 0,
                    link_va: curr_links_va,
                },
            )?;
            if eprocess == 0 {
                return Err(ProcessResolveError::InvalidProcessListLink {
                    eprocess: 0,
                    link_va: curr_links_va,
                });
            }

            let pid_va =
                eprocess
                    .checked_add(pid_off)
                    .ok_or(ProcessResolveError::InvalidProcessListLink {
                        eprocess,
                        link_va: curr_links_va,
                    })?;
            let raw_pid = read_u64(pid_va, read_virt)?;
            if raw_pid == u64::from(target_pid) {
                let dtb_va = eprocess.checked_add(dtb_off).ok_or(
                    ProcessResolveError::InvalidProcessListLink {
                        eprocess,
                        link_va: curr_links_va,
                    },
                )?;
                let raw_dtb = read_u64(dtb_va, read_virt)?;
                let cr3 = normalize_cr3(raw_dtb);
                if cr3 == 0 {
                    return Err(ProcessResolveError::InvalidDirectoryTableBase {
                        pid: target_pid,
                        eprocess,
                        raw_cr3: raw_dtb,
                    });
                }
                return Ok(ResolvedProcess {
                    pid: target_pid,
                    eprocess,
                    cr3,
                    raw_directory_table_base: raw_dtb,
                });
            }
        }

        let next_links_va = read_u64(curr_links_va, read_virt)?;
        if next_links_va == 0 {
            return Err(ProcessResolveError::InvalidProcessListLink {
                eprocess: curr_links_va.saturating_sub(links_off),
                link_va: curr_links_va,
            });
        }
        if next_links_va == start_links_va {
            return Err(ProcessResolveError::ProcessNotFound {
                pid: target_pid,
                visited,
            });
        }

        curr_links_va = next_links_va;
    }
}

/// Derives `EPROCESS` / `KPROCESS` offsets from cached `ntoskrnl.exe` exports via an
/// injectable kernel virtual-memory reader and VA translator, validates them against
/// `current_pid`, and returns both the derived [`EprocessOffsets`] and the controller's own
/// [`ResolvedProcess`] (so [`KernelState::init`] can pin `kernel_cr3` to
/// `KPROCESS.DirectoryTableBase` under KVA Shadow).
///
/// Self-check policy:
/// - Unified (`normalize_cr3(kernel.user_cr3) == normalize_cr3(kernel.kernel_cr3)`):
///   enforces exact equality `self_proc.cr3 == user_cr3` without calling `translate_va`.
/// - Split (`normalize_cr3(kernel.user_cr3) != normalize_cr3(kernel.kernel_cr3)`):
///   verifies `translate_va(self_proc.cr3, sentinel_va) == translate_va(user_cr3, sentinel_va) != 0`
///   for a live resident stack sentinel VA and
///   `translate_va(self_proc.cr3, nt.base) == translate_va(kernel_cr3, nt.base) != 0`.
fn derive_offsets_and_self_core<FRead, FTranslate>(
    kernel: &KernelState,
    current_pid: u32,
    max_steps: usize,
    mut read_virt: FRead,
    mut translate_va: FTranslate,
) -> Result<(EprocessOffsets, ResolvedProcess), ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), Option<MemOpError>>,
    FTranslate: FnMut(u64, u64) -> u64,
{
    if current_pid == 0 {
        return Err(ProcessResolveError::InvalidPid(current_pid));
    }

    let user_cr3 = normalize_cr3(kernel.user_cr3);
    let kernel_cr3 = normalize_cr3(kernel.kernel_cr3);
    if user_cr3 == 0 || kernel_cr3 == 0 {
        return Err(ProcessResolveError::InvalidCurrentCr3);
    }

    let nt = kernel.nt().ok_or(ProcessResolveError::MissingNtoskrnl)?;

    let ps_initial_va = *nt
        .exports
        .get(EXPORT_PS_INITIAL_SYSTEM_PROCESS)
        .ok_or(ProcessResolveError::MissingExport("PsInitialSystemProcess"))?;
    let system_eprocess = read_u64(ps_initial_va, &mut read_virt)?;
    if system_eprocess == 0 {
        return Err(ProcessResolveError::InvalidSystemProcessPointer(0));
    }

    let ps_get_pid_va = *nt
        .exports
        .get(EXPORT_PS_GET_PROCESS_ID)
        .ok_or(ProcessResolveError::MissingExport("PsGetProcessId"))?;
    let unique_process_id = derive_getter_qword_offset(
        "PsGetProcessId",
        ps_get_pid_va,
        MAX_UNIQUE_PROCESS_ID_OFFSET,
        &mut read_virt,
    )?;

    let active_process_links = unique_process_id.checked_add(size_of::<u64>()).ok_or(
        ProcessResolveError::OffsetDerivationFailed {
            export: "PsGetProcessId",
            reason: "ActiveProcessLinks offset overflow",
        },
    )?;

    // Optional structural cross-check when `PsGetProcessCreateTimeQuadPart` is present:
    // `ActiveProcessLinks` (16-byte `LIST_ENTRY`) must precede `CreateTime`.
    if let Some(&create_time_va) = nt.exports.get(EXPORT_PS_GET_PROCESS_CREATE_TIME)
        && let Ok(create_time_off) = derive_getter_qword_offset(
            "PsGetProcessCreateTimeQuadPart",
            create_time_va,
            MAX_CREATE_TIME_OFFSET,
            &mut read_virt,
        )
        && active_process_links.saturating_add(16) > create_time_off
    {
        return Err(ProcessResolveError::OffsetDerivationFailed {
            export: "PsGetProcessId",
            reason: "ActiveProcessLinks overlaps CreateTime",
        });
    }

    let directory_table_base = derive_dtb_offset(&nt.exports, &mut read_virt)?;

    let offsets = EprocessOffsets {
        system_eprocess,
        unique_process_id,
        active_process_links,
        directory_table_base,
    };

    // Structural sanity check on System's `ActiveProcessLinks` (`Flink` and `Blink` non-null).
    let start_links_va = system_eprocess
        .checked_add(active_process_links as u64)
        .ok_or(ProcessResolveError::InvalidProcessListLink {
            eprocess: system_eprocess,
            link_va: 0,
        })?;
    let flink = read_u64(start_links_va, &mut read_virt)?;
    let blink_va = start_links_va.checked_add(8).ok_or(
        ProcessResolveError::InvalidProcessListLink {
            eprocess: system_eprocess,
            link_va: start_links_va,
        },
    )?;
    let blink = read_u64(blink_va, &mut read_virt)?;
    if flink == 0 || blink == 0 {
        return Err(ProcessResolveError::InvalidProcessListLink {
            eprocess: system_eprocess,
            link_va: start_links_va,
        });
    }

    // Mandatory self-check: locate the current process and validate its `DirectoryTableBase`.
    let nt_range = nt_image_range(kernel);
    let self_proc = match walk_process_list(&offsets, nt_range, current_pid, max_steps, &mut read_virt)
    {
        Ok(found) => found,
        Err(ProcessResolveError::ProcessNotFound { visited, .. }) => {
            return Err(ProcessResolveError::SelfCheckProcessNotFound {
                current_pid,
                visited,
            });
        }
        Err(err) => return Err(err),
    };

    if user_cr3 == kernel_cr3 {
        if self_proc.cr3 != user_cr3 {
            return Err(ProcessResolveError::SelfCheckCr3Mismatch {
                current_pid,
                expected_cr3: user_cr3,
                observed_cr3: self_proc.cr3,
            });
        }
    } else {
        // Under KVA Shadow (`user_cr3 != kernel_cr3`), verify that `self_proc.cr3` shares our
        // controller's lower-half usermode page tables (stack sentinel GPA equals `user_cr3`'s
        // translation and is non-zero) AND maps `ntoskrnl.exe` identically to `kernel_cr3`
        // (non-zero).
        let mut sentinel: u64 = 0x5A5A_A5A5_1337_C0DE;
        // SAFETY: Volatile store materializes our live stack page and prevents the compiler from
        // eliding `sentinel` before `translate_va` observes its VA.
        unsafe {
            core::ptr::write_volatile(&raw mut sentinel, 0x5A5A_A5A5_1337_C0DE);
        }
        let sentinel_va = (&raw const sentinel).expose_provenance() as u64;

        let user_sentinel_gpa = translate_va(user_cr3, sentinel_va);
        let observed_sentinel_gpa = translate_va(self_proc.cr3, sentinel_va);
        let _ = core::hint::black_box(&raw const sentinel);

        let nt_base = nt.base;
        let (kernel_nt_gpa, observed_nt_gpa) = if nt_base != 0 {
            (
                translate_va(kernel_cr3, nt_base),
                translate_va(self_proc.cr3, nt_base),
            )
        } else {
            (0, 0)
        };

        let sentinel_ok = user_sentinel_gpa != 0 && observed_sentinel_gpa == user_sentinel_gpa;
        let nt_ok = kernel_nt_gpa != 0 && observed_nt_gpa != 0 && observed_nt_gpa == kernel_nt_gpa;

        if !sentinel_ok || !nt_ok {
            return Err(ProcessResolveError::SelfCheckSplitTranslationMismatch {
                current_pid,
                user_cr3,
                kernel_cr3,
                observed_cr3: self_proc.cr3,
                user_sentinel_gpa,
                observed_sentinel_gpa,
                kernel_nt_gpa,
                observed_nt_gpa,
            });
        }
    }

    Ok((offsets, self_proc))
}

/// Derives `EPROCESS` / `KPROCESS` offsets from cached `ntoskrnl.exe` exports via an
/// injectable `Result<(), MemOpError>` kernel virtual-memory reader and VA translator,
/// preserving the underlying [`MemOpError`] detail inside
/// [`ProcessResolveError::KernelReadFailed`].
pub fn derive_offsets_and_self_with_result<FRead, FTranslate>(
    kernel: &KernelState,
    current_pid: u32,
    max_steps: usize,
    mut read_virt: FRead,
    translate_va: FTranslate,
) -> Result<(EprocessOffsets, ResolvedProcess), ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), MemOpError>,
    FTranslate: FnMut(u64, u64) -> u64,
{
    derive_offsets_and_self_core(
        kernel,
        current_pid,
        max_steps,
        |va, buf| read_virt(va, buf).map_err(Some),
        translate_va,
    )
}

/// Derives `EPROCESS` / `KPROCESS` offsets from cached `ntoskrnl.exe` exports via an
/// injectable kernel virtual-memory reader and VA translator, validates them against
/// `current_pid`, and returns both the derived [`EprocessOffsets`] and the controller's own
/// [`ResolvedProcess`] (so [`KernelState::init`] can pin `kernel_cr3` to
/// `KPROCESS.DirectoryTableBase` under KVA Shadow).
///
/// Self-check policy:
/// - Unified (`normalize_cr3(kernel.user_cr3) == normalize_cr3(kernel.kernel_cr3)`):
///   enforces exact equality `self_proc.cr3 == user_cr3` without calling `translate_va`.
/// - Split (`normalize_cr3(kernel.user_cr3) != normalize_cr3(kernel.kernel_cr3)`):
///   verifies `translate_va(self_proc.cr3, sentinel_va) == translate_va(user_cr3, sentinel_va) != 0`
///   for a live resident stack sentinel VA and
///   `translate_va(self_proc.cr3, nt.base) == translate_va(kernel_cr3, nt.base) != 0`.
pub fn derive_offsets_and_self_with_translate<FRead, FTranslate>(
    kernel: &KernelState,
    current_pid: u32,
    max_steps: usize,
    mut read_virt: FRead,
    translate_va: FTranslate,
) -> Result<(EprocessOffsets, ResolvedProcess), ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> bool,
    FTranslate: FnMut(u64, u64) -> u64,
{
    derive_offsets_and_self_core(
        kernel,
        current_pid,
        max_steps,
        |va, buf| if read_virt(va, buf) { Ok(()) } else { Err(None) },
        translate_va,
    )
}

/// Derives and self-checks [`EprocessOffsets`] using injectable virtual-memory read and VA
/// translation callbacks (supporting both unified and split KVA Shadow CR3 configurations).
pub fn derive_offsets_with_translate<FRead, FTranslate>(
    kernel: &KernelState,
    current_pid: u32,
    max_steps: usize,
    read_virt: FRead,
    translate_va: FTranslate,
) -> Result<EprocessOffsets, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> bool,
    FTranslate: FnMut(u64, u64) -> u64,
{
    derive_offsets_and_self_with_translate(kernel, current_pid, max_steps, read_virt, translate_va)
        .map(|(offsets, _)| offsets)
}

/// Derives `EPROCESS` / `KPROCESS` offsets from cached `ntoskrnl.exe` exports via an
/// injectable kernel virtual-memory reader for unified-CR3 (`user_cr3 == kernel_cr3`) states.
///
/// Fails closed if `user_cr3 != kernel_cr3` (use [`derive_offsets_with_translate`] or
/// [`derive_offsets_and_self_with_translate`] to supply a VA translator under KVA Shadow).
pub fn derive_offsets_with<FRead>(
    kernel: &KernelState,
    current_pid: u32,
    max_steps: usize,
    read_virt: FRead,
) -> Result<EprocessOffsets, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> bool,
{
    derive_offsets_with_translate(kernel, current_pid, max_steps, read_virt, |_, _| 0)
}

/// Resolves `target_pid` using previously derived and self-checked [`EprocessOffsets`] and
/// an injectable `Result<(), MemOpError>` virtual-memory reader, preserving the underlying
/// [`MemOpError`] detail inside [`ProcessResolveError::KernelReadFailed`].
pub fn resolve_process_with_offsets_result<FRead>(
    kernel: &KernelState,
    offsets: &EprocessOffsets,
    target_pid: u32,
    max_steps: usize,
    mut read_virt: FRead,
) -> Result<ResolvedProcess, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), MemOpError>,
{
    let nt_range = nt_image_range(kernel);
    walk_process_list(offsets, nt_range, target_pid, max_steps, &mut |va, buf| {
        read_virt(va, buf).map_err(Some)
    })
}

/// Resolves `target_pid` using previously derived and self-checked [`EprocessOffsets`] and
/// an injectable virtual-memory reader.
pub fn resolve_process_with_offsets<FRead>(
    kernel: &KernelState,
    offsets: &EprocessOffsets,
    target_pid: u32,
    max_steps: usize,
    mut read_virt: FRead,
) -> Result<ResolvedProcess, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> bool,
{
    let nt_range = nt_image_range(kernel);
    walk_process_list(offsets, nt_range, target_pid, max_steps, &mut |va, buf| {
        if read_virt(va, buf) {
            Ok(())
        } else {
            Err(None)
        }
    })
}

/// Derives `EPROCESS` offsets from `kernel`'s cached `ntoskrnl.exe` exports, performs the
/// current-process self-check, and resolves `target_pid`'s page-table root using a
/// `Result<(), MemOpError>` reader so [`ProcessResolveError::KernelReadFailed`] retains
/// underlying [`MemOpError`] diagnostics.
pub fn resolve_process_cr3_with_result<FRead, FTranslate>(
    kernel: &KernelState,
    current_pid: u32,
    target_pid: u32,
    max_steps: usize,
    mut read_virt: FRead,
    translate_va: FTranslate,
) -> Result<ResolvedProcess, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> Result<(), MemOpError>,
    FTranslate: FnMut(u64, u64) -> u64,
{
    if target_pid == 0 {
        return Err(ProcessResolveError::InvalidPid(target_pid));
    }
    let (offsets, _) = derive_offsets_and_self_with_result(
        kernel,
        current_pid,
        max_steps,
        &mut read_virt,
        translate_va,
    )?;
    resolve_process_with_offsets_result(kernel, &offsets, target_pid, max_steps, &mut read_virt)
}

/// Derives `EPROCESS` offsets from `kernel`'s cached `ntoskrnl.exe` exports, performs the
/// current-process self-check (unified or split translation verification), and resolves
/// `target_pid`'s page-table root using `read_virt` bounded by `max_steps`.
pub fn resolve_process_cr3_with_translate<FRead, FTranslate>(
    kernel: &KernelState,
    current_pid: u32,
    target_pid: u32,
    max_steps: usize,
    mut read_virt: FRead,
    translate_va: FTranslate,
) -> Result<ResolvedProcess, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> bool,
    FTranslate: FnMut(u64, u64) -> u64,
{
    if target_pid == 0 {
        return Err(ProcessResolveError::InvalidPid(target_pid));
    }
    let offsets = derive_offsets_with_translate(
        kernel,
        current_pid,
        max_steps,
        &mut read_virt,
        translate_va,
    )?;
    resolve_process_with_offsets(kernel, &offsets, target_pid, max_steps, &mut read_virt)
}

/// Unified-CR3 convenience wrapper around [`resolve_process_cr3_with_translate`] (fails closed
/// under split CR3 where a VA translator is required).
pub fn resolve_process_cr3_with<FRead>(
    kernel: &KernelState,
    current_pid: u32,
    target_pid: u32,
    max_steps: usize,
    read_virt: FRead,
) -> Result<ResolvedProcess, ProcessResolveError>
where
    FRead: FnMut(u64, &mut [u8]) -> bool,
{
    resolve_process_cr3_with_translate(kernel, current_pid, target_pid, max_steps, read_virt, |_, _| 0)
}

/// Derives and self-checks [`EprocessOffsets`] alongside the controller's own
/// [`ResolvedProcess`] against the live kernel via [`KernelState::read_bytes_curr_result`]
/// (reading under `kernel.kernel_cr3`), [`crate::hypercall::translate_va`], and
/// [`crate::nt::process::current_pid`].
///
/// # Safety
/// Caller must uphold all preconditions of [`KernelState::read_bytes_curr_result`] and
/// [`crate::hypercall::translate_va`] (valid live `kernel.user_cr3`, `kernel.kernel_cr3`, and
/// Ring -1 hypercall attachment).
pub unsafe fn derive_offsets_and_self(
    kernel: &KernelState,
) -> Result<(EprocessOffsets, ResolvedProcess), ProcessResolveError> {
    let pid = crate::nt::process::current_pid();
    derive_offsets_and_self_with_result(
        kernel,
        pid,
        DEFAULT_MAX_PROCESS_WALK,
        |va, buf| {
            // SAFETY: Forwarded to caller's `derive_offsets_and_self` contract.
            unsafe { kernel.read_bytes_curr_result(va, buf) }
        },
        |cr3, va| {
            // SAFETY: Forwarded to caller's `derive_offsets_and_self` contract.
            unsafe { crate::hypercall::translate_va(cr3, va) }
        },
    )
}

/// Derives and self-checks [`EprocessOffsets`] against the live kernel via
/// [`derive_offsets_and_self`].
///
/// # Safety
/// Same preconditions as [`derive_offsets_and_self`].
pub unsafe fn derive_offsets(kernel: &KernelState) -> Result<EprocessOffsets, ProcessResolveError> {
    // SAFETY: Forwarded to caller's `derive_offsets` contract.
    unsafe { derive_offsets_and_self(kernel) }.map(|(offsets, _)| offsets)
}

/// Resolves `target_pid`'s page-table root against the live kernel using pre-validated
/// [`EprocessOffsets`] under `kernel.kernel_cr3`.
///
/// # Safety
/// Caller must uphold all preconditions of [`KernelState::read_bytes_curr_result`].
pub unsafe fn resolve_process_cr3_cached(
    kernel: &KernelState,
    offsets: &EprocessOffsets,
    target_pid: u32,
) -> Result<ResolvedProcess, ProcessResolveError> {
    resolve_process_with_offsets_result(
        kernel,
        offsets,
        target_pid,
        DEFAULT_MAX_PROCESS_WALK,
        |va, buf| {
            // SAFETY: Forwarded to caller's `resolve_process_cr3_cached` contract.
            unsafe { kernel.read_bytes_curr_result(va, buf) }
        },
    )
}

/// One-shot live-kernel helper that derives offsets from `ntoskrnl.exe` exports, runs the
/// current-process self-check (unified or split KVA Shadow), and resolves `target_pid`'s
/// page-table root (CR3) under `kernel.kernel_cr3`.
///
/// # Safety
/// Caller must uphold all preconditions of [`KernelState::read_bytes_curr_result`] and
/// [`crate::hypercall::translate_va`].
pub unsafe fn resolve_process_cr3(
    kernel: &KernelState,
    target_pid: u32,
) -> Result<ResolvedProcess, ProcessResolveError> {
    let pid = crate::nt::process::current_pid();
    resolve_process_cr3_with_result(
        kernel,
        pid,
        target_pid,
        DEFAULT_MAX_PROCESS_WALK,
        |va, buf| {
            // SAFETY: Forwarded to caller's `resolve_process_cr3` contract.
            unsafe { kernel.read_bytes_curr_result(va, buf) }
        },
        |cr3, va| {
            // SAFETY: Forwarded to caller's `resolve_process_cr3` contract.
            unsafe { crate::hypercall::translate_va(cr3, va) }
        },
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::sys::kernel::{KernelModule, KernelState};

    use super::{
        CR3_PAGE_TABLE_MASK, DEFAULT_MAX_PROCESS_WALK, EprocessOffsets, ProcessResolveError,
        ResolvedProcess, derive_offsets_and_self_with_translate, derive_offsets_with,
        derive_offsets_with_translate, normalize_cr3, resolve_process_cr3_with,
        resolve_process_cr3_with_translate, resolve_process_with_offsets,
    };

    const NT_BASE: u64 = 0xFFFF_F800_1000_0000;
    const NT_SIZE: u32 = 0x0100_0000;
    const PS_INITIAL_SYSTEM_PROCESS_VA: u64 = NT_BASE + 0x00FC_6AF0;
    const PS_ACTIVE_PROCESS_HEAD_VA: u64 = NT_BASE + 0x00FC_6B00;
    const PS_GET_PROCESS_ID_VA: u64 = NT_BASE + 0x0042_B160;
    const PS_GET_CREATE_TIME_VA: u64 = NT_BASE + 0x0044_8680;
    const KE_STACK_ATTACH_VA: u64 = NT_BASE + 0x002D_7460;
    const KI_STACK_ATTACH_VA: u64 = NT_BASE + 0x002B_ED40;
    const KE_ATTACH_VA: u64 = NT_BASE + 0x0047_8A80;
    const KI_ATTACH_VA: u64 = NT_BASE + 0x002C_07C0;

    /// Sparse synthetic kernel virtual memory keyed by non-overlapping mapped spans.
    #[derive(Default)]
    struct FakeKernelMem {
        regions: Vec<(u64, Vec<u8>)>,
    }

    impl FakeKernelMem {
        fn map(&mut self, va: u64, bytes: Vec<u8>) {
            self.regions.push((va, bytes));
        }

        fn map_u64(&mut self, va: u64, value: u64) {
            self.map(va, value.to_le_bytes().to_vec());
        }

        fn write_u64(&mut self, va: u64, value: u64) {
            for (base, data) in &mut self.regions {
                let end = base.saturating_add(data.len() as u64);
                if va >= *base && va.saturating_add(8) <= end {
                    let off = (va - *base) as usize;
                    data[off..off + 8].copy_from_slice(&value.to_le_bytes());
                    return;
                }
            }
            panic!("write_u64 to unmapped va={va:#x}");
        }

        fn read(&self, va: u64, out: &mut [u8]) -> bool {
            let Some(req_end) = va.checked_add(out.len() as u64) else {
                return false;
            };
            for (base, data) in &self.regions {
                let end = base.saturating_add(data.len() as u64);
                if va >= *base && req_end <= end {
                    let off = (va - *base) as usize;
                    out.copy_from_slice(&data[off..off + out.len()]);
                    return true;
                }
            }
            false
        }
    }

    /// Encodes `mov rax, qword ptr [rcx + disp32]; ret`.
    fn encode_rcx_getter(disp: u32) -> Vec<u8> {
        let d = disp.to_le_bytes();
        vec![0x48, 0x8B, 0x81, d[0], d[1], d[2], d[3], 0xC3]
    }

    /// Encodes a `KeStackAttachProcess` wrapper stub calling `callee_va` with `RCX` preserved.
    fn encode_ke_stack_attach_wrapper(va: u64, callee_va: u64) -> Vec<u8> {
        // sub rsp, 0x28 (4B)
        // mov r8, rdx   (3B)
        // xor edx, edx  (2B)
        // call rel32    (5B) -> next ip = va + 14
        // add rsp, 0x28 (4B)
        // ret           (1B)
        let rel = i32::try_from((callee_va as i128) - ((va + 14) as i128))
            .expect("synthetic callee fits rel32")
            .to_le_bytes();
        vec![
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
            0x4C, 0x8B, 0xC2, // mov r8, rdx
            0x33, 0xD2, // xor edx, edx
            0xE8, rel[0], rel[1], rel[2], rel[3], // call KiStackAttachProcess
            0x48, 0x83, 0xC4, 0x28, // add rsp, 0x28
            0xC3, // ret
        ]
    }

    /// Encodes a realistic `KiStackAttachProcess` body with:
    /// - `mov rsi, rcx` (callee-saved `Process`)
    /// - conditional jump to an inline early-return epilogue (`pop rsi; ret; int3`)
    /// - main path executing `mov rdi, [rsi + dtb_off]`, a non-CR3 helper call, `or rdi, 0`,
    ///   and `mov cr3, rdi`.
    fn encode_ki_stack_attach_body(dtb_off: u32) -> Vec<u8> {
        let d = dtb_off.to_le_bytes();
        // Layout:
        //  0: 56                           push rsi
        //  1: 57                           push rdi
        //  2: 48 8B F1                     mov rsi, rcx
        //  5: 48 85 C9                     test rcx, rcx
        //  8: 75 04                        jne +4 (offset 14, skips inline epilogue)
        // 10: 5F                           pop rdi
        // 11: 5E                           pop rsi
        // 12: C3                           ret
        // 13: CC                           int3
        // 14: 48 8B BE <dtb_off:4>         mov rdi, qword ptr [rsi + dtb_off]
        // 21: 48 83 CF 00                  or rdi, 0
        // 25: 44 0F 22 C0                  mov cr8, r8   (decoy control-reg write)
        // 29: 0F 22 DF                     mov cr3, rdi
        // 32: 5F                           pop rdi
        // 33: 5E                           pop rsi
        // 34: C3                           ret
        vec![
            0x56, 0x57, 0x48, 0x8B, 0xF1, 0x48, 0x85, 0xC9, 0x75, 0x04, 0x5F, 0x5E, 0xC3, 0xCC,
            0x48, 0x8B, 0xBE, d[0], d[1], d[2], d[3], 0x48, 0x83, 0xCF, 0x00, 0x44, 0x0F, 0x22,
            0xC0, 0x0F, 0x22, 0xDF, 0x5F, 0x5E, 0xC3,
        ]
    }

    struct SynthProc {
        eprocess: u64,
        pid: u32,
        raw_dtb: u64,
    }

    fn build_synthetic_fixture(
        pid_off: usize,
        dtb_off: usize,
        procs: &[SynthProc],
        include_list_head_sentinel: bool,
        curr_cr3: u64,
    ) -> (KernelState, FakeKernelMem) {
        let links_off = pid_off + 8;
        let create_time_off = links_off + 0x20;
        let eprocess_size = (create_time_off + 0x40).max(dtb_off + 0x40);

        let mut mem = FakeKernelMem::default();
        mem.map_u64(PS_INITIAL_SYSTEM_PROCESS_VA, procs[0].eprocess);
        mem.map(PS_GET_PROCESS_ID_VA, encode_rcx_getter(pid_off as u32));
        mem.map(
            PS_GET_CREATE_TIME_VA,
            encode_rcx_getter(create_time_off as u32),
        );
        mem.map(
            KE_STACK_ATTACH_VA,
            encode_ke_stack_attach_wrapper(KE_STACK_ATTACH_VA, KI_STACK_ATTACH_VA),
        );
        mem.map(KI_STACK_ATTACH_VA, encode_ki_stack_attach_body(dtb_off as u32));

        // Build ring links: either through `PsActiveProcessHead` (real Windows layout) or
        // directly closing the ring back to `procs[0]`.
        let mut ring_links: Vec<u64> = procs
            .iter()
            .map(|p| p.eprocess + links_off as u64)
            .collect();
        if include_list_head_sentinel {
            ring_links.push(PS_ACTIVE_PROCESS_HEAD_VA);
            mem.map(PS_ACTIVE_PROCESS_HEAD_VA, vec![0u8; 16]);
        }

        for p in procs {
            let mut blob = vec![0u8; eprocess_size];
            blob[pid_off..pid_off + 8].copy_from_slice(&u64::from(p.pid).to_le_bytes());
            blob[dtb_off..dtb_off + 8].copy_from_slice(&p.raw_dtb.to_le_bytes());
            mem.map(p.eprocess, blob);
        }

        let n = ring_links.len();
        for i in 0..n {
            let curr = ring_links[i];
            let next = ring_links[(i + 1) % n];
            let prev = ring_links[(i + n - 1) % n];
            mem.write_u64(curr, next);
            mem.write_u64(curr + 8, prev);
        }

        let mut exports = HashMap::new();
        exports.insert(
            b"PsInitialSystemProcess".to_vec(),
            PS_INITIAL_SYSTEM_PROCESS_VA,
        );
        exports.insert(b"PsGetProcessId".to_vec(), PS_GET_PROCESS_ID_VA);
        exports.insert(
            b"PsGetProcessCreateTimeQuadPart".to_vec(),
            PS_GET_CREATE_TIME_VA,
        );
        exports.insert(b"KeStackAttachProcess".to_vec(), KE_STACK_ATTACH_VA);

        let mut kernel = KernelState::new();
        kernel.user_cr3 = curr_cr3;
        kernel.kernel_cr3 = curr_cr3;
        kernel.modules_list.insert(
            b"ntoskrnl.exe".to_vec(),
            KernelModule {
                base: NT_BASE,
                size: NT_SIZE,
                exports,
            },
        );

        (kernel, mem)
    }

    #[test]
    fn resolves_target_cr3_with_derived_offsets_sentinel_head_and_pcid_masking() {
        let procs = [
            SynthProc {
                eprocess: 0xFFFF_C000_0010_0000,
                pid: 4,
                raw_dtb: 0x0000_0000_001A_D000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0020_0000,
                pid: 1200,
                // Low PCID bits differ from kernel.curr_cr3; physical PML4 root matches.
                raw_dtb: 0x0000_0001_4455_6000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0030_0000,
                pid: 4444,
                raw_dtb: 0x0000_0002_CAFE_B002,
            },
        ];

        // Use Win11 24H2/25H2 offsets (`UniqueProcessId = 0x1D0`, `DirectoryTableBase = 0x28`),
        // with PCID bits set in `curr_cr3` (`0x001`) and a real `PsActiveProcessHead` sentinel.
        let (kernel, mem) =
            build_synthetic_fixture(0x1D0, 0x28, &procs, true, 0x0000_0001_4455_6001);

        let offsets = derive_offsets_with(&kernel, 1200, DEFAULT_MAX_PROCESS_WALK, |va, out| {
            mem.read(va, out)
        })
        .expect("offset derivation and self-check should succeed");
        assert_eq!(
            offsets,
            EprocessOffsets {
                system_eprocess: 0xFFFF_C000_0010_0000,
                unique_process_id: 0x1D0,
                active_process_links: 0x1D8,
                directory_table_base: 0x28,
            }
        );

        let target = resolve_process_cr3_with(
            &kernel,
            1200,
            4444,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
        )
        .expect("should resolve target process CR3");
        assert_eq!(
            target,
            ResolvedProcess {
                pid: 4444,
                eprocess: 0xFFFF_C000_0030_0000,
                cr3: 0x0000_0002_CAFE_B000,
                raw_directory_table_base: 0x0000_0002_CAFE_B002,
            }
        );

        // Missing PID cleanly terminates after skipping PsActiveProcessHead and wrapping to System.
        let missing = resolve_process_with_offsets(
            &kernel,
            &offsets,
            9999,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
        )
        .unwrap_err();
        assert_eq!(
            missing,
            ProcessResolveError::ProcessNotFound {
                pid: 9999,
                visited: 4, // 3 processes + 1 PsActiveProcessHead sentinel
            }
        );
    }

    #[test]
    fn derives_nonstandard_offsets_and_supports_ke_attach_process_fallback() {
        // Non-standard synthetic offsets (`UniqueProcessId = 0x318`, `DirectoryTableBase = 0x40`)
        // prove nothing is hardcoded.
        let procs = [
            SynthProc {
                eprocess: 0xFFFF_D000_0010_0000,
                pid: 4,
                raw_dtb: 0x0000_0000_001A_E000,
            },
            SynthProc {
                eprocess: 0xFFFF_D000_0020_0000,
                pid: 555,
                raw_dtb: 0x0000_0003_1234_5000,
            },
            SynthProc {
                eprocess: 0xFFFF_D000_0030_0000,
                pid: 777,
                raw_dtb: 0x0000_0004_9876_5000,
            },
        ];

        let (mut kernel, mut mem) =
            build_synthetic_fixture(0x318, 0x40, &procs, false, 0x0000_0003_1234_5000);

        // Remove `KeStackAttachProcess` and provide `KeAttachProcess` passing `Process` in `RDX`
        // to an internal `KiAttachProcess` helper.
        let nt_exports = &mut kernel
            .modules_list
            .get_mut(b"ntoskrnl.exe".as_slice())
            .unwrap()
            .exports;
        nt_exports.remove(b"KeStackAttachProcess".as_slice());
        nt_exports.insert(b"KeAttachProcess".to_vec(), KE_ATTACH_VA);

        // KeAttachProcess: mov rdx, rcx; call KiAttachProcess; ret
        let rel = i32::try_from((KI_ATTACH_VA as i128) - ((KE_ATTACH_VA + 8) as i128))
            .unwrap()
            .to_le_bytes();
        mem.map(
            KE_ATTACH_VA,
            vec![
                0x48, 0x8B, 0xD1, // mov rdx, rcx
                0xE8, rel[0], rel[1], rel[2], rel[3], // call KiAttachProcess
                0xC3, // ret
            ],
        );
        // KiAttachProcess: mov rax, [rdx + 0x40]; mov cr3, rax; ret
        mem.map(
            KI_ATTACH_VA,
            vec![
                0x48, 0x8B, 0x42, 0x40, // mov rax, qword ptr [rdx + 0x40]
                0x0F, 0x22, 0xD8, // mov cr3, rax
                0xC3, // ret
            ],
        );

        let resolved = resolve_process_cr3_with(&kernel, 555, 777, 64, |va, out| mem.read(va, out))
            .expect("fallback KeAttachProcess derivation should resolve");
        assert_eq!(resolved.pid, 777);
        assert_eq!(resolved.cr3, 0x0000_0004_9876_5000);
        assert_eq!(normalize_cr3(0x800F_0004_9876_500F), 0x0000_0004_9876_5000);
        assert_eq!(normalize_cr3(0x000F_0000_0000_0018), 0);
        assert_eq!(CR3_PAGE_TABLE_MASK, 0x0000_FFFF_FFFF_F000);
    }

    #[test]
    fn cycle_in_process_list_hits_loop_bound_cleanly() {
        let procs = [
            SynthProc {
                eprocess: 0xFFFF_C000_0010_0000,
                pid: 4,
                raw_dtb: 0x0000_0000_001A_D000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0020_0000,
                pid: 200,
                raw_dtb: 0x0000_0001_1111_0000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0030_0000,
                pid: 300,
                raw_dtb: 0x0000_0002_2222_0000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0040_0000,
                pid: 400,
                raw_dtb: 0x0000_0003_3333_0000,
            },
        ];

        let pid_off = 0x440usize;
        let links_off = pid_off + 8;
        let (kernel, mut mem) =
            build_synthetic_fixture(pid_off, 0x28, &procs, false, 0x0000_0001_1111_0000);

        // Corrupt the tail into a lasso cycle that never returns to System:
        // System(4) -> Current(200) -> P300 -> P400 -> P300 -> P400 ...
        let p300_links = procs[2].eprocess + links_off as u64;
        let p400_links = procs[3].eprocess + links_off as u64;
        mem.write_u64(p400_links, p300_links);

        // Self-check for PID 200 succeeds (before the cycle), then searching for absent PID 999
        // traverses the lasso cycle and aborts deterministically at `max_steps = 16`.
        let err = resolve_process_cr3_with(&kernel, 200, 999, 16, |va, out| mem.read(va, out))
            .unwrap_err();
        assert_eq!(err, ProcessResolveError::ProcessListBoundExceeded { max_steps: 16 });

        // A cycle encountered before finding `current_pid` also fails self-check via the bound.
        let self_cycle_err =
            derive_offsets_with(&kernel, 999, 12, |va, out| mem.read(va, out)).unwrap_err();
        assert_eq!(
            self_cycle_err,
            ProcessResolveError::ProcessListBoundExceeded { max_steps: 12 }
        );
    }

    #[test]
    fn self_check_mismatch_missing_current_and_error_paths() {
        let procs = [
            SynthProc {
                eprocess: 0xFFFF_C000_0010_0000,
                pid: 4,
                raw_dtb: 0x0000_0000_001A_D000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0020_0000,
                pid: 800,
                raw_dtb: 0x0000_0005_0000_0000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0030_0000,
                pid: 900,
                raw_dtb: 0, // Invalid zero DirectoryTableBase
            },
        ];

        // 1. Self-check rejects CR3 mismatch against KernelState::curr_cr3.
        let (kernel_bad_cr3, mem) =
            build_synthetic_fixture(0x1D0, 0x28, &procs, true, 0x0000_0009_9999_9000);
        assert_eq!(
            derive_offsets_with(&kernel_bad_cr3, 800, 32, |va, out| mem.read(va, out)).unwrap_err(),
            ProcessResolveError::SelfCheckCr3Mismatch {
                current_pid: 800,
                expected_cr3: 0x0000_0009_9999_9000,
                observed_cr3: 0x0000_0005_0000_0000,
            }
        );

        // 2. Self-check rejects missing current process.
        let (kernel_ok, mem_ok) =
            build_synthetic_fixture(0x1D0, 0x28, &procs, true, 0x0000_0005_0000_0000);
        assert_eq!(
            derive_offsets_with(&kernel_ok, 12345, 32, |va, out| mem_ok.read(va, out)).unwrap_err(),
            ProcessResolveError::SelfCheckProcessNotFound {
                current_pid: 12345,
                visited: 4,
            }
        );

        // 3. Target process with zero DirectoryTableBase is rejected.
        assert_eq!(
            resolve_process_cr3_with(&kernel_ok, 800, 900, 32, |va, out| mem_ok.read(va, out))
                .unwrap_err(),
            ProcessResolveError::InvalidDirectoryTableBase {
                pid: 900,
                eprocess: 0xFFFF_C000_0030_0000,
                raw_cr3: 0,
            }
        );

        // 4. Invalid target PID 0, zero curr_cr3, and missing ntoskrnl.exe fail closed.
        assert_eq!(
            resolve_process_cr3_with(&kernel_ok, 800, 0, 32, |va, out| mem_ok.read(va, out))
                .unwrap_err(),
            ProcessResolveError::InvalidPid(0)
        );
        let mut empty_kernel = KernelState::new();
        assert_eq!(
            derive_offsets_with(&empty_kernel, 800, 32, |va, out| mem_ok.read(va, out))
                .unwrap_err(),
            ProcessResolveError::InvalidCurrentCr3
        );
        empty_kernel.user_cr3 = 0x1000;
        assert_eq!(
            derive_offsets_with(&empty_kernel, 800, 32, |va, out| mem_ok.read(va, out))
                .unwrap_err(),
            ProcessResolveError::InvalidCurrentCr3
        );
        empty_kernel.kernel_cr3 = 0x1000;
        assert_eq!(
            derive_offsets_with(&empty_kernel, 800, 32, |va, out| mem_ok.read(va, out))
                .unwrap_err(),
            ProcessResolveError::MissingNtoskrnl
        );

        // 5. Missing export and malformed stub fail closed with typed errors.
        let mut no_attach = kernel_ok.clone();
        no_attach
            .modules_list
            .get_mut(b"ntoskrnl.exe".as_slice())
            .unwrap()
            .exports
            .remove(b"KeStackAttachProcess".as_slice());
        assert_eq!(
            derive_offsets_with(&no_attach, 800, 32, |va, out| mem_ok.read(va, out)).unwrap_err(),
            ProcessResolveError::MissingExport("KeStackAttachProcess")
        );

        // 6. Null Flink in process list fails closed with InvalidProcessListLink.
        let (kernel_null_link, mut mem_null_link) =
            build_synthetic_fixture(0x1D0, 0x28, &procs, false, 0x0000_0005_0000_0000);
        let p2_links = procs[2].eprocess + 0x1D8;
        mem_null_link.write_u64(p2_links, 0);
        assert_eq!(
            resolve_process_cr3_with(&kernel_null_link, 800, 9999, 32, |va, out| {
                mem_null_link.read(va, out)
            })
            .unwrap_err(),
            ProcessResolveError::InvalidProcessListLink {
                eprocess: procs[2].eprocess,
                link_va: p2_links,
            }
        );
    }

    #[test]
    fn split_cr3_self_check_validates_sentinel_and_nt_base_and_returns_self_proc() {
        const USER_CR3: u64 = 0x0000_0001_1111_0001; // CPL-3 UserDirectoryTableBase (with PCID)
        const NORM_USER: u64 = 0x0000_0001_1111_0000;
        const BOOTSTRAP_KCR3: u64 = 0x0000_0000_001A_D000; // Bootstrap kernel CR3 (e.g., System)
        const SELF_DTB: u64 = 0x0000_0001_4455_6000; // Controller KPROCESS.DirectoryTableBase
        const TARGET_DTB: u64 = 0x0000_0002_CAFE_B000;
        const SENTINEL_GPA: u64 = 0x0000_0000_8888_1238;
        const NT_GPA: u64 = 0x0000_0000_0200_0000;

        let procs = [
            SynthProc {
                eprocess: 0xFFFF_C000_0010_0000,
                pid: 4,
                raw_dtb: BOOTSTRAP_KCR3,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0020_0000,
                pid: 1200,
                raw_dtb: SELF_DTB | 0x0002,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0030_0000,
                pid: 4444,
                raw_dtb: TARGET_DTB,
            },
        ];

        let (mut kernel, mem) = build_synthetic_fixture(0x1D0, 0x28, &procs, true, USER_CR3);
        kernel.user_cr3 = USER_CR3;
        kernel.kernel_cr3 = BOOTSTRAP_KCR3;

        // 1. Happy path under split CR3: sentinel translates identically under `user_cr3` and
        //    `self_proc.cr3`, and `nt_base` translates identically under `kernel_cr3` and
        //    `self_proc.cr3`. Returns both `EprocessOffsets` and `self_proc` for pinning.
        let mut seen_translations = Vec::<(u64, u64)>::new();
        let (offsets, self_proc) = derive_offsets_and_self_with_translate(
            &kernel,
            1200,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
            |cr3, va| {
                seen_translations.push((cr3, va));
                if va == NT_BASE {
                    match cr3 {
                        BOOTSTRAP_KCR3 | SELF_DTB => NT_GPA,
                        _ => 0,
                    }
                } else {
                    match cr3 {
                        NORM_USER | SELF_DTB => SENTINEL_GPA,
                        _ => 0,
                    }
                }
            },
        )
        .expect("split self-check should pass when sentinel and nt_base translations match");
        assert_eq!(offsets.unique_process_id, 0x1D0);
        assert_eq!(offsets.directory_table_base, 0x28);
        assert_eq!(
            self_proc,
            ResolvedProcess {
                pid: 1200,
                eprocess: 0xFFFF_C000_0020_0000,
                cr3: SELF_DTB,
                raw_directory_table_base: SELF_DTB | 0x0002,
            }
        );
        assert_eq!(seen_translations.len(), 4);
        assert_eq!(seen_translations[0].0, NORM_USER);
        assert_eq!(seen_translations[1].0, SELF_DTB);
        assert_eq!(seen_translations[0].1, seen_translations[1].1);
        assert_ne!(seen_translations[0].1, 0);
        assert_ne!(seen_translations[0].1, NT_BASE);
        assert_eq!(seen_translations[2], (BOOTSTRAP_KCR3, NT_BASE));
        assert_eq!(seen_translations[3], (SELF_DTB, NT_BASE));

        // Target process resolution under split CR3 succeeds with pinned `kernel_cr3 = SELF_DTB`.
        kernel.kernel_cr3 = self_proc.cr3;
        let resolved_target = resolve_process_cr3_with_translate(
            &kernel,
            1200,
            4444,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
            |cr3, va| {
                if va == NT_BASE {
                    if cr3 == SELF_DTB { NT_GPA } else { 0 }
                } else if cr3 == NORM_USER || cr3 == SELF_DTB {
                    SENTINEL_GPA
                } else {
                    0
                }
            },
        )
        .expect("target CR3 resolution should succeed under pinned split kernel_cr3");
        assert_eq!(resolved_target.pid, 4444);
        assert_eq!(resolved_target.cr3, TARGET_DTB);

        // Reset to bootstrap split state for negative self-check tests.
        kernel.kernel_cr3 = BOOTSTRAP_KCR3;

        // 2. Sentinel mismatch (different physical page under self_proc.cr3) fails closed.
        let err_sentinel_mismatch = derive_offsets_with_translate(
            &kernel,
            1200,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
            |cr3, va| {
                if va == NT_BASE {
                    if cr3 == BOOTSTRAP_KCR3 || cr3 == SELF_DTB {
                        NT_GPA
                    } else {
                        0
                    }
                } else if cr3 == NORM_USER {
                    SENTINEL_GPA
                } else if cr3 == SELF_DTB {
                    SENTINEL_GPA + 0x1000
                } else {
                    0
                }
            },
        )
        .unwrap_err();
        assert_eq!(
            err_sentinel_mismatch,
            ProcessResolveError::SelfCheckSplitTranslationMismatch {
                current_pid: 1200,
                user_cr3: NORM_USER,
                kernel_cr3: BOOTSTRAP_KCR3,
                observed_cr3: SELF_DTB,
                user_sentinel_gpa: SENTINEL_GPA,
                observed_sentinel_gpa: SENTINEL_GPA + 0x1000,
                kernel_nt_gpa: NT_GPA,
                observed_nt_gpa: NT_GPA,
            }
        );
        assert!(err_sentinel_mismatch.to_string().contains("split self-check failed"));

        // 3. Sentinel unmapped (0 == 0) must still fail closed.
        let err_sentinel_zero = derive_offsets_with_translate(
            &kernel,
            1200,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
            |cr3, va| {
                if va == NT_BASE && (cr3 == BOOTSTRAP_KCR3 || cr3 == SELF_DTB) {
                    NT_GPA
                } else {
                    0
                }
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_sentinel_zero,
            ProcessResolveError::SelfCheckSplitTranslationMismatch {
                user_sentinel_gpa: 0,
                observed_sentinel_gpa: 0,
                ..
            }
        ));

        // 4. `nt_base` unmapped under `self_proc.cr3` (e.g., accidentally read
        //    `UserDirectoryTableBase`) fails closed.
        let err_nt_unmapped = derive_offsets_with_translate(
            &kernel,
            1200,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
            |cr3, va| {
                if va == NT_BASE {
                    if cr3 == BOOTSTRAP_KCR3 { NT_GPA } else { 0 }
                } else if cr3 == NORM_USER || cr3 == SELF_DTB {
                    SENTINEL_GPA
                } else {
                    0
                }
            },
        )
        .unwrap_err();
        assert_eq!(
            err_nt_unmapped,
            ProcessResolveError::SelfCheckSplitTranslationMismatch {
                current_pid: 1200,
                user_cr3: NORM_USER,
                kernel_cr3: BOOTSTRAP_KCR3,
                observed_cr3: SELF_DTB,
                user_sentinel_gpa: SENTINEL_GPA,
                observed_sentinel_gpa: SENTINEL_GPA,
                kernel_nt_gpa: NT_GPA,
                observed_nt_gpa: 0,
            }
        );

        // 5. `nt_base` translates to a different GPA under `self_proc.cr3` than `kernel_cr3`
        //    fails closed.
        let err_nt_mismatch = derive_offsets_with_translate(
            &kernel,
            1200,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| mem.read(va, out),
            |cr3, va| {
                if va == NT_BASE {
                    if cr3 == BOOTSTRAP_KCR3 {
                        NT_GPA
                    } else if cr3 == SELF_DTB {
                        NT_GPA + 0x2000
                    } else {
                        0
                    }
                } else if cr3 == NORM_USER || cr3 == SELF_DTB {
                    SENTINEL_GPA
                } else {
                    0
                }
            },
        )
        .unwrap_err();
        assert!(matches!(
            err_nt_mismatch,
            ProcessResolveError::SelfCheckSplitTranslationMismatch {
                kernel_nt_gpa: NT_GPA,
                observed_nt_gpa,
                ..
            } if observed_nt_gpa == NT_GPA + 0x2000
        ));

        // 6. Calling unified `derive_offsets_with` on a split KernelState fails closed.
        assert!(matches!(
            derive_offsets_with(&kernel, 1200, DEFAULT_MAX_PROCESS_WALK, |va, out| {
                mem.read(va, out)
            }),
            Err(ProcessResolveError::SelfCheckSplitTranslationMismatch { .. })
        ));
    }

    #[test]
    fn kernel_read_failed_surfaces_mem_op_error_detail_and_formatting() {
        use std::error::Error as _;

        use shared::hypercall::{HcMemStatus, MemOpResponse};

        use crate::hypercall::{MemOpError, MemOpErrorKind};
        use super::{
            derive_offsets_and_self_with_result, resolve_process_cr3_with_result,
            resolve_process_with_offsets_result,
        };

        let procs = [
            SynthProc {
                eprocess: 0xFFFF_C000_0010_0000,
                pid: 4,
                raw_dtb: 0x0000_0000_001A_D000,
            },
            SynthProc {
                eprocess: 0xFFFF_C000_0020_0000,
                pid: 1200,
                raw_dtb: 0x0000_0001_4455_6000,
            },
        ];
        let (kernel, mem) =
            build_synthetic_fixture(0x1D0, 0x28, &procs, true, 0x0000_0001_4455_6000);

        let sample_errors = [
            (
                MemOpError {
                    kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                    status: Some(HcMemStatus::TargetTranslationFailed),
                    raw_response: MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0),
                    bytes_transferred: 0,
                },
                "TargetTranslationFailed",
            ),
            (
                MemOpError {
                    kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed),
                    status: Some(HcMemStatus::BufferTranslationFailed),
                    raw_response: MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 4),
                    bytes_transferred: 4,
                },
                "BufferTranslationFailed",
            ),
            (
                MemOpError {
                    kind: MemOpErrorKind::AttachmentNotPresent,
                    status: None,
                    raw_response: MemOpResponse::from_raw(0x16),
                    bytes_transferred: 0,
                },
                "attachment not present",
            ),
            (
                MemOpError {
                    kind: MemOpErrorKind::LocalLockFailed,
                    status: None,
                    raw_response: MemOpResponse(0),
                    bytes_transferred: 0,
                },
                "local staging lock failed",
            ),
        ];

        // 1. PsInitialSystemProcess read failure propagates exact MemOpError detail & Display.
        for (expected_detail, expected_substr) in sample_errors {
            let err = derive_offsets_and_self_with_result(
                &kernel,
                1200,
                DEFAULT_MAX_PROCESS_WALK,
                |va, out| {
                    if va == PS_INITIAL_SYSTEM_PROCESS_VA {
                        Err(expected_detail)
                    } else if mem.read(va, out) {
                        Ok(())
                    } else {
                        Err(expected_detail)
                    }
                },
                |_, _| 0,
            )
            .expect_err("PsInitialSystemProcess read failure must surface detail");

            assert_eq!(
                err,
                ProcessResolveError::KernelReadFailed {
                    va: PS_INITIAL_SYSTEM_PROCESS_VA,
                    len: 8,
                    detail: Some(expected_detail),
                }
            );
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("va=0x{PS_INITIAL_SYSTEM_PROCESS_VA:016x} len=8")),
                "Display must include va and len: {msg}"
            );
            assert!(
                msg.contains(expected_substr),
                "Display must include underlying failure kind '{expected_substr}': {msg}"
            );
            assert!(
                msg.contains(&format!("bytes_transferred={}", expected_detail.bytes_transferred)),
                "Display must include bytes_transferred: {msg}"
            );
            assert!(
                err.source().is_some(),
                "Error::source must return underlying MemOpError when detail is Some"
            );
        }

        // 2. Code window read failure on PsGetProcessId surfaces MemOpError detail.
        let code_err_detail = MemOpError {
            kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidAddress),
            status: Some(HcMemStatus::InvalidAddress),
            raw_response: MemOpResponse::new(HcMemStatus::InvalidAddress, 0),
            bytes_transferred: 0,
        };
        let code_err = resolve_process_cr3_with_result(
            &kernel,
            1200,
            1200,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| {
                if va == PS_GET_PROCESS_ID_VA {
                    Err(code_err_detail)
                } else if mem.read(va, out) {
                    Ok(())
                } else {
                    Err(code_err_detail)
                }
            },
            |_, _| 0,
        )
        .expect_err("PsGetProcessId code read failure must surface detail");
        assert_eq!(
            code_err,
            ProcessResolveError::KernelReadFailed {
                va: PS_GET_PROCESS_ID_VA,
                len: 64,
                detail: Some(code_err_detail),
            }
        );
        assert!(code_err.to_string().contains("InvalidAddress"));

        // 3. Process-list walk failure via resolve_process_with_offsets_result preserves detail.
        let offsets = derive_offsets_with(&kernel, 1200, DEFAULT_MAX_PROCESS_WALK, |va, out| {
            mem.read(va, out)
        })
        .expect("baseline offsets");
        let walk_detail = MemOpError {
            kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
            status: Some(HcMemStatus::TargetTranslationFailed),
            raw_response: MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 2),
            bytes_transferred: 2,
        };
        let target_pid_va = procs[1].eprocess + 0x1D0;
        let walk_err = resolve_process_with_offsets_result(
            &kernel,
            &offsets,
            1200,
            DEFAULT_MAX_PROCESS_WALK,
            |va, out| {
                if va == target_pid_va {
                    Err(walk_detail)
                } else if mem.read(va, out) {
                    Ok(())
                } else {
                    Err(walk_detail)
                }
            },
        )
        .expect_err("walk read failure must surface detail");
        assert_eq!(
            walk_err,
            ProcessResolveError::KernelReadFailed {
                va: target_pid_va,
                len: 8,
                detail: Some(walk_detail),
            }
        );
        assert!(walk_err.to_string().contains("TargetTranslationFailed"));
        assert!(walk_err.to_string().contains("bytes_transferred=2"));

        // 4. Existing bool-returning wrapper preserves detail=None and clean Display/source.
        let bool_err = derive_offsets_with(&kernel, 1200, DEFAULT_MAX_PROCESS_WALK, |va, out| {
            va != PS_INITIAL_SYSTEM_PROCESS_VA && mem.read(va, out)
        })
        .expect_err("bool wrapper failure must return KernelReadFailed");
        assert_eq!(
            bool_err,
            ProcessResolveError::KernelReadFailed {
                va: PS_INITIAL_SYSTEM_PROCESS_VA,
                len: 8,
                detail: None,
            }
        );
        assert_eq!(
            bool_err.to_string(),
            format!("kernel read failed at va=0x{PS_INITIAL_SYSTEM_PROCESS_VA:016x} len=8")
        );
        assert!(bool_err.source().is_none());
    }

    #[test]
    fn live_resolve_process_cr3_surfaces_hypercall_mem_op_error_and_recovers_transient() {
        use core::cell::Cell;

        use shared::hypercall::{HcMemStatus, MemOpRequest, MemOpResponse};
        use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::MODULEENTRY32W;
        use windows_sys::core::BOOL;

        use crate::hypercall::test_transport::with_mock_transport;
        use crate::hypercall::{MemOpError, MemOpErrorKind, with_test_key};
        use crate::nt::alloc::test_backend::{SyntheticModel, with_synthetic_backend};
        use crate::nt::process::{ProcessBackend, test_backend::with_mock as with_process_mock};
        use super::{derive_offsets_and_self, resolve_process_cr3};

        struct MockCurrentPid(u32);
        impl ProcessBackend for MockCurrentPid {
            fn open_process(&self, _: u32, _: bool, _: u32) -> HANDLE {
                unreachable!("unexpected open_process")
            }
            unsafe fn close_handle(&self, _: HANDLE) -> BOOL {
                unreachable!("unexpected close_handle")
            }
            unsafe fn get_exit_code_process(&self, _: HANDLE, _: &mut u32) -> BOOL {
                unreachable!("unexpected get_exit_code_process")
            }
            unsafe fn wait_for_single_object(&self, _: HANDLE, _: u32) -> u32 {
                unreachable!("unexpected wait_for_single_object")
            }
            unsafe fn get_process_times(
                &self,
                _: HANDLE,
                _: &mut FILETIME,
                _: &mut FILETIME,
                _: &mut FILETIME,
                _: &mut FILETIME,
            ) -> BOOL {
                unreachable!("unexpected get_process_times")
            }
            unsafe fn is_wow64_process(&self, _: HANDLE, _: &mut BOOL) -> BOOL {
                unreachable!("unexpected is_wow64_process")
            }
            fn get_current_process_id(&self) -> u32 {
                self.0
            }
            fn create_toolhelp32_snapshot(&self, _: u32, _: u32) -> HANDLE {
                unreachable!("unexpected create_toolhelp32_snapshot")
            }
            unsafe fn module32_first_w(&self, _: HANDLE, _: &mut MODULEENTRY32W) -> BOOL {
                unreachable!("unexpected module32_first_w")
            }
            unsafe fn module32_next_w(&self, _: HANDLE, _: &mut MODULEENTRY32W) -> BOOL {
                unreachable!("unexpected module32_next_w")
            }
            fn get_last_error(&self) -> u32 {
                0
            }
        }

        const TEST_KEY: u64 = 0x0000_B4E1_92D3_47A5;
        let my_pid = 1200u32;
        let target_pid = 4444u32;

        with_process_mock(MockCurrentPid(my_pid), || {
            let procs = [
                SynthProc {
                    eprocess: 0xFFFF_C000_0010_0000,
                    pid: 4,
                    raw_dtb: 0x0000_0000_001A_D000,
                },
                SynthProc {
                    eprocess: 0xFFFF_C000_0020_0000,
                    pid: my_pid,
                    raw_dtb: 0x0000_0001_4455_6000,
                },
                SynthProc {
                    eprocess: 0xFFFF_C000_0030_0000,
                    pid: target_pid,
                    raw_dtb: 0x0000_0002_CAFE_B000,
                },
            ];
            let (kernel, mem) =
                build_synthetic_fixture(0x1D0, 0x28, &procs, true, 0x0000_0001_4455_6000);

            // 1. Live `resolve_process_cr3` surfaces TargetTranslationFailed detail at PsInitialSystemProcess.
            let model_ttf = SyntheticModel::new();
            let ttf_resp = MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0);
            let err_ttf = with_synthetic_backend(301, None, &model_ttf, || {
                with_test_key(Some(TEST_KEY), || {
                    with_mock_transport(
                        |_params| ttf_resp.raw(),
                        || unsafe { resolve_process_cr3(&kernel, target_pid) },
                    )
                })
            })
            .expect_err("live TargetTranslationFailed must fail with detail");
            assert_eq!(
                err_ttf,
                ProcessResolveError::KernelReadFailed {
                    va: PS_INITIAL_SYSTEM_PROCESS_VA,
                    len: 8,
                    detail: Some(MemOpError {
                        kind: MemOpErrorKind::HypervisorStatus(
                            HcMemStatus::TargetTranslationFailed
                        ),
                        status: Some(HcMemStatus::TargetTranslationFailed),
                        raw_response: ttf_resp,
                        bytes_transferred: 0,
                    }),
                }
            );
            assert!(err_ttf.to_string().contains("TargetTranslationFailed"));
            assert_eq!(model_ttf.live_count(), 0);

            // 2. Live `derive_offsets_and_self` surfaces LocalLockFailed detail after bounded retries.
            let model_lock = SyntheticModel::new();
            model_lock.set_default_lock_result(0);
            let err_lock = with_synthetic_backend(302, None, &model_lock, || {
                with_test_key(Some(TEST_KEY), || {
                    with_mock_transport(
                        |_params| panic!("LocalLockFailed must not dispatch hypercall"),
                        || unsafe { derive_offsets_and_self(&kernel) },
                    )
                })
            })
            .expect_err("live LocalLockFailed must fail with detail");
            assert_eq!(
                err_lock,
                ProcessResolveError::KernelReadFailed {
                    va: PS_INITIAL_SYSTEM_PROCESS_VA,
                    len: 8,
                    detail: Some(MemOpError {
                        kind: MemOpErrorKind::LocalLockFailed,
                        status: None,
                        raw_response: MemOpResponse(0),
                        bytes_transferred: 0,
                    }),
                }
            );
            assert!(err_lock.to_string().contains("local staging lock failed"));
            assert_eq!(model_lock.live_count(), 0);

            // 3. Live `resolve_process_cr3` recovers transparently from a one-off transient
            //    BufferTranslationFailed at PsInitialSystemProcess and reuses ONE persistent
            //    staging buffer across the entire offset derivation + process list walk.
            let model_ok = SyntheticModel::new();
            let injected_transient = Cell::new(false);
            let resolved = with_synthetic_backend(303, None, &model_ok, || {
                with_test_key(Some(TEST_KEY), || {
                    with_mock_transport(
                        |params| {
                            let req = MemOpRequest::from_args(unsafe { (*params).args });
                            if req.target_addr == PS_INITIAL_SYSTEM_PROCESS_VA
                                && !injected_transient.replace(true)
                            {
                                return MemOpResponse::new(
                                    HcMemStatus::BufferTranslationFailed,
                                    0,
                                )
                                .raw();
                            }
                            let len = usize::try_from(req.len).unwrap();
                            let mut tmp = vec![0u8; len];
                            if !mem.read(req.target_addr, &mut tmp) {
                                return MemOpResponse::new(
                                    HcMemStatus::TargetTranslationFailed,
                                    0,
                                )
                                .raw();
                            }
                            let dst: *mut u8 =
                                core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                            unsafe {
                                core::ptr::copy_nonoverlapping(tmp.as_ptr(), dst, len);
                            }
                            MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                        },
                        || {
                            let res = unsafe { resolve_process_cr3(&kernel, target_pid) };
                            // Entire resolution (PsInitialSystemProcess + retries + stubs + walk)
                            // allocated and locked the persistent staging buffer only ONCE.
                            assert_eq!(model_ok.events().len(), 2);
                            res
                        },
                    )
                })
            })
            .expect("live resolve_process_cr3 must recover from transient BufferTranslationFailed");
            assert!(injected_transient.get());
            assert_eq!(resolved.pid, target_pid);
            assert_eq!(resolved.cr3, 0x0000_0002_CAFE_B000);
            assert_eq!(model_ok.live_count(), 0);
            assert_eq!(model_ok.events().len(), 3);
        });
    }
}
