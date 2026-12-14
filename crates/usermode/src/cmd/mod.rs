//! Usermode CLI/REPL command processor and framed bridge controller.
//!
//! Reference source: `reference-hyper-reV/usermode/src/cmd/cmd.{hpp,cpp}`
//! (signed specification in `docs/PORTING.md` §3.7, §5 #13, #14, #46, #50, #53, #55, and #68).

pub mod alias;
pub mod bridge_output;
pub mod bridge_protocol;
pub mod display;

use std::any::Any;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;

use shared::log::{LogEntry, RING_CAPACITY};

use crate::arch::PAGE_SIZE;
use crate::hook::HookManager;
use crate::hook::arena::HookArena;
use crate::sys::kernel::KernelState;

#[repr(C, align(8))]
struct AlignedU64(u64);

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<AlignedU64>() == 8);
    assert!(core::mem::align_of::<AlignedU64>() == 8);
    assert!(RING_CAPACITY <= u16::MAX as usize);
};

/// Injectable execution and I/O backend for [`process_with`], [`run_with`],
/// and [`run_bridge_with`].
pub trait CommandBackend {
    fn curr_cr3(&mut self) -> u64;
    fn translate_va(&mut self, cr3: u64, va: u64) -> u64;
    fn phys_copy(&mut self, src_phys: u64, dest_phys: u64, size: u64) -> bool;
    fn virt_copy(
        &mut self,
        src_cr3: u64,
        src_va: u64,
        dest_cr3: u64,
        dest_va: u64,
        size: u64,
    ) -> bool;
    fn hide_page(&mut self, target_gpa: u64) -> bool;
    fn rem_heap_size(&mut self) -> usize;
    fn flush_logs(&mut self, out: &mut [LogEntry]) -> usize;
    fn parse_modules(&mut self);
    fn kernel_state(&self) -> &KernelState;
    fn ensure_hooks_init(&mut self) -> bool;
    fn hook_install(&mut self, target_va: usize, pre: &[u8], post: &[u8], monitor: bool) -> bool;
    fn hook_remove(&mut self, target_va: usize) -> bool;
    fn dump_to_disk(&mut self, path: &Path, mod_va: u64) -> bool;
    fn script_compile(&mut self, src: &str, aliases: &alias::AliasMap) -> Vec<u8>;
    fn script_compile_file(&mut self, path: &Path, aliases: &alias::AliasMap) -> Vec<u8>;
    fn write_stdout(&mut self, bytes: &[u8]);
    fn flush_stdout(&mut self);
    fn flush_all_streams(&mut self);
}

struct NativeBackend<'a> {
    hooks: &'a mut HookManager,
    arena: &'a mut HookArena,
    kernel: &'a mut KernelState,
}

impl<'a> NativeBackend<'a> {
    /// # Safety
    /// Caller must ensure the compatible `hyperv-attachment` hypervisor is active
    /// and that `hooks`, `arena`, and `kernel` satisfy all hypercall, memory-residency,
    /// aliasing, and lifetime contracts for commands dispatched through this backend.
    unsafe fn new(
        hooks: &'a mut HookManager,
        arena: &'a mut HookArena,
        kernel: &'a mut KernelState,
    ) -> Self {
        Self {
            hooks,
            arena,
            kernel,
        }
    }
}

impl CommandBackend for NativeBackend<'_> {
    fn curr_cr3(&mut self) -> u64 {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::curr_cr3() }
    }

    fn translate_va(&mut self, cr3: u64, va: u64) -> u64 {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::translate_va(cr3, va) }
    }

    fn phys_copy(&mut self, src_phys: u64, dest_phys: u64, size: u64) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract; local `<= 8`-byte
        // stack buffers are initialized, 8-byte aligned, and have exposed provenance.
        unsafe { crate::hypercall::phys_copy(src_phys, dest_phys, size) }
    }

    fn virt_copy(
        &mut self,
        src_cr3: u64,
        src_va: u64,
        dest_cr3: u64,
        dest_va: u64,
        size: u64,
    ) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract; local `<= 8`-byte
        // stack buffers are initialized, 8-byte aligned, and have exposed provenance.
        unsafe { crate::hypercall::virt_copy(src_cr3, src_va, dest_cr3, dest_va, size) }
    }

    fn hide_page(&mut self, target_gpa: u64) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::hide_page(target_gpa) }
    }

    fn rem_heap_size(&mut self) -> usize {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { crate::hypercall::rem_heap_size() }
    }

    fn flush_logs(&mut self, out: &mut [LogEntry]) -> usize {
        let count = u16::try_from(out.len()).unwrap_or(u16::MAX);
        let ptr = out.as_mut_ptr();
        // SAFETY: `out` is a live, 8-byte-aligned, zero-initialized slice of `LogEntry`
        // with `usize::from(count) <= out.len()`, and the caller upholds the hypervisor contract.
        unsafe { crate::hypercall::flush_logs(ptr, count) }
    }

    fn parse_modules(&mut self) {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { self.kernel.parse_modules() }
    }

    fn kernel_state(&self) -> &KernelState {
        self.kernel
    }

    fn ensure_hooks_init(&mut self) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe { self.arena.ensure_init(self.kernel) }
    }

    fn hook_install(&mut self, target_va: usize, pre: &[u8], post: &[u8], monitor: bool) -> bool {
        // SAFETY: Forwarded from `NativeBackend::new` caller contract.
        unsafe {
            self.hooks
                .install(self.arena, self.kernel, target_va, pre, post, monitor)
        }
    }

    fn hook_remove(&mut self, target_va: usize) -> bool {
        self.hooks.remove(self.arena, target_va)
    }

    fn dump_to_disk(&mut self, path: &Path, mod_va: u64) -> bool {
        let kernel: &KernelState = self.kernel;
        crate::sys::dump::to_disk(path, mod_va, |va, out| {
            // SAFETY: Forwarded from `NativeBackend::new` caller contract; `dump::run`
            // passes initialized, live, non-overlapping slices.
            unsafe { kernel.read_bytes_curr(va, out) }
        })
    }

    fn script_compile(&mut self, src: &str, aliases: &alias::AliasMap) -> Vec<u8> {
        crate::script::compile(src, aliases)
    }

    fn script_compile_file(&mut self, path: &Path, aliases: &alias::AliasMap) -> Vec<u8> {
        crate::script::compile_file(path, aliases)
    }

    fn write_stdout(&mut self, bytes: &[u8]) {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(bytes);
    }

    fn flush_stdout(&mut self) {
        let _ = io::stdout().flush();
    }

    fn flush_all_streams(&mut self) {
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
    }
}

/// Compiles an [`alias::AliasMap`] from `kernel.curr_cr3` and `kernel.modules_list`.
pub fn compile_aliases(kernel: &KernelState) -> alias::AliasMap {
    alias::compile(
        kernel.curr_cr3,
        kernel.modules_list.iter().map(|(name, info)| {
            (
                name.as_slice(),
                info.base,
                info.exports
                    .iter()
                    .map(|(exp_name, &addr)| (exp_name.as_slice(), addr)),
            )
        }),
    )
}

fn emit_log_line<B: CommandBackend + ?Sized>(backend: &mut B, args: fmt::Arguments<'_>) {
    let mut formatted = String::new();
    if fmt::write(&mut formatted, args).is_err() {
        return;
    }
    if let Some(nul_pos) = formatted.find('\0') {
        formatted.truncate(nul_pos);
    }
    formatted.push('\n');
    backend.write_stdout(formatted.as_bytes());
}

fn is_ascii_cli_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C')
}

/// CLI11-compatible quote- and backslash-aware command tokenizer.
///
/// Preserves ordinary Windows backslashes (such as `C:\dumps\out` and `"C:\my dir\out"`)
/// while handling single/double quotes and escaping quote/whitespace/backslash delimiters.
fn tokenize(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' {
                    match chars.peek().copied() {
                        Some(next) if next == q || next == '\\' => {
                            let _ = chars.next();
                            current.push(next);
                        }
                        _ => current.push('\\'),
                    }
                } else {
                    current.push(ch);
                }
            }
            None => {
                if is_ascii_cli_space(ch) {
                    if in_token {
                        tokens.push(core::mem::take(&mut current));
                        in_token = false;
                    }
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch == '\\' {
                    in_token = true;
                    match chars.peek().copied() {
                        Some(next)
                            if next == ' ' || next == '\t' || next == '"' || next == '\'' =>
                        {
                            let _ = chars.next();
                            current.push(next);
                        }
                        _ => current.push('\\'),
                    }
                } else {
                    in_token = true;
                    current.push(ch);
                }
            }
        }
    }

    if let Some(q) = quote {
        return Err(format!("unterminated quote ({q})"));
    }
    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
}

/// Parses an unsigned 64-bit integer accepting `0x`/`0X`, `0b`/`0B`, `0o`/`0O`, and decimal.
fn parse_u64_radix(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }

    let (radix, digits) = if let Some(d) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, d)
    } else if let Some(d) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (2, d)
    } else if let Some(d) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (8, d)
    } else {
        (10, s)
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
        return None;
    }

    u64::from_str_radix(digits, radix).ok()
}

/// Parses an unsigned 8-bit integer accepting `0x`/`0X`, `0b`/`0B`, `0o`/`0O`, and decimal.
fn parse_u8_radix(s: &str) -> Option<u8> {
    let val = parse_u64_radix(s)?;
    u8::try_from(val).ok()
}

/// Resolves a `TREQ` token case-insensitively against `aliases` (preferring an exact match,
/// then breaking ASCII-case collisions deterministically by lexicographically smallest key),
/// falling back to [`parse_u64_radix`].
fn parse_treq_u64(token: &str, aliases: &alias::AliasMap) -> Option<u64> {
    let target = token.as_bytes();
    if let Some(&val) = aliases.get(target) {
        return Some(val);
    }
    if let Some((_, &val)) = aliases
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(target))
        .min_by(|(ka, _), (kb, _)| ka.as_slice().cmp(kb.as_slice()))
    {
        return Some(val);
    }
    parse_u64_radix(token)
}

fn parse_size_0_to_8(sub: &str, token: &str) -> Result<u64, String> {
    let size = parse_u64_radix(token).ok_or_else(|| format!("{sub}: invalid size: '{token}'"))?;
    if size > 8 {
        return Err(format!("{sub}: size must be in 0..=8, got {size}"));
    }
    Ok(size)
}

fn is_help_flag(token: &str) -> bool {
    token.eq_ignore_ascii_case("-h") || token.eq_ignore_ascii_case("--help")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubcommandKind {
    Rgpm,
    Wgpm,
    Cgpm,
    Gvat,
    Rgvm,
    Wgvm,
    Cgvm,
    Akh,
    Rkh,
    Gva,
    Hgpp,
    Fl,
    Hfpc,
    Lkm,
    Kme,
    Dkm,
}

impl SubcommandKind {
    const ALL: [Self; 16] = [
        Self::Rgpm,
        Self::Wgpm,
        Self::Cgpm,
        Self::Gvat,
        Self::Rgvm,
        Self::Wgvm,
        Self::Cgvm,
        Self::Akh,
        Self::Rkh,
        Self::Gva,
        Self::Hgpp,
        Self::Fl,
        Self::Hfpc,
        Self::Lkm,
        Self::Kme,
        Self::Dkm,
    ];

    fn from_str_ignore_case(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("rgpm") {
            Some(Self::Rgpm)
        } else if s.eq_ignore_ascii_case("wgpm") {
            Some(Self::Wgpm)
        } else if s.eq_ignore_ascii_case("cgpm") {
            Some(Self::Cgpm)
        } else if s.eq_ignore_ascii_case("gvat") {
            Some(Self::Gvat)
        } else if s.eq_ignore_ascii_case("rgvm") {
            Some(Self::Rgvm)
        } else if s.eq_ignore_ascii_case("wgvm") {
            Some(Self::Wgvm)
        } else if s.eq_ignore_ascii_case("cgvm") {
            Some(Self::Cgvm)
        } else if s.eq_ignore_ascii_case("akh") {
            Some(Self::Akh)
        } else if s.eq_ignore_ascii_case("rkh") {
            Some(Self::Rkh)
        } else if s.eq_ignore_ascii_case("gva") {
            Some(Self::Gva)
        } else if s.eq_ignore_ascii_case("hgpp") {
            Some(Self::Hgpp)
        } else if s.eq_ignore_ascii_case("fl") {
            Some(Self::Fl)
        } else if s.eq_ignore_ascii_case("hfpc") {
            Some(Self::Hfpc)
        } else if s.eq_ignore_ascii_case("lkm") {
            Some(Self::Lkm)
        } else if s.eq_ignore_ascii_case("kme") {
            Some(Self::Kme)
        } else if s.eq_ignore_ascii_case("dkm") {
            Some(Self::Dkm)
        } else {
            None
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Rgpm => "rgpm",
            Self::Wgpm => "wgpm",
            Self::Cgpm => "cgpm",
            Self::Gvat => "gvat",
            Self::Rgvm => "rgvm",
            Self::Wgvm => "wgvm",
            Self::Cgvm => "cgvm",
            Self::Akh => "akh",
            Self::Rkh => "rkh",
            Self::Gva => "gva",
            Self::Hgpp => "hgpp",
            Self::Fl => "fl",
            Self::Hfpc => "hfpc",
            Self::Lkm => "lkm",
            Self::Kme => "kme",
            Self::Dkm => "dkm",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::Rgpm => "reads memory from a given guest physical address",
            Self::Wgpm => "writes memory to a given guest physical address",
            Self::Cgpm => {
                "copies memory from a given source to a destination (guest physical addresses)"
            }
            Self::Gvat => {
                "translates a guest virtual address to its corresponding guest physical address, with the given guest cr3 value"
            }
            Self::Rgvm => {
                "reads memory from a given guest virtual address (when given the corresponding guest cr3 value)"
            }
            Self::Wgvm => {
                "writes memory from a given guest virtual address (when given the corresponding guest cr3 value)"
            }
            Self::Cgvm => {
                "copies memory from a given source to a destination (guest virtual addresses) (when given the corresponding guest cr3 values)"
            }
            Self::Akh => {
                "add a hook on specified kernel code (given the guest virtual address) (asmbytes in form: 0xE8 0x12 0x23 0x34 0x45)"
            }
            Self::Rkh => {
                "remove a previously placed hook on specified kernel code (given the guest virtual address)"
            }
            Self::Gva => "get the numerical value of an alias",
            Self::Hgpp => "hide a physical page's real contents from the guest",
            Self::Fl => "flush trap frame logs from hooks",
            Self::Hfpc => "get hyper-v attachment's heap free page count",
            Self::Lkm => "print list of loaded kernel modules",
            Self::Kme => "list the exports of a loaded kernel module (when given the name)",
            Self::Dkm => "dump kernel module to a file on disk",
        }
    }

    const fn usage(self) -> &'static str {
        match self {
            Self::Rgpm => "rgpm <physical_address> <size>",
            Self::Wgpm => "wgpm <physical_address> <value> <size>",
            Self::Cgpm => "cgpm <destination_physical_address> <source_physical_address> <size>",
            Self::Gvat => "gvat <virtual_address> <cr3>",
            Self::Rgvm => "rgvm <virtual_address> <cr3> <size>",
            Self::Wgvm => "wgvm <virtual_address> <cr3> <value> <size>",
            Self::Cgvm => {
                "cgvm <destination_virtual_address> <destination_cr3> <source_virtual_address> <source_cr3> <size>"
            }
            Self::Akh => {
                "akh <virtual_address> [--script_text ...] [--script_file ...] [--asmbytes ...] [--post_original_asmbytes ...] [--monitor]"
            }
            Self::Rkh => "rkh <virtual_address>",
            Self::Gva => "gva <alias_name>",
            Self::Hgpp => "hgpp <physical_address>",
            Self::Fl => "fl",
            Self::Hfpc => "hfpc",
            Self::Lkm => "lkm",
            Self::Kme => "kme <module_name>",
            Self::Dkm => "dkm <module_name> <output_directory>",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedCommand {
    Help(Option<SubcommandKind>),
    Rgpm {
        pa: u64,
        size: u64,
    },
    Wgpm {
        pa: u64,
        value: u64,
        size: u64,
    },
    Cgpm {
        dst: u64,
        src: u64,
        size: u64,
    },
    Gvat {
        va: u64,
        cr3: u64,
    },
    Rgvm {
        va: u64,
        cr3: u64,
        size: u64,
    },
    Wgvm {
        va: u64,
        cr3: u64,
        value: u64,
        size: u64,
    },
    Cgvm {
        dst_va: u64,
        dst_cr3: u64,
        src_va: u64,
        src_cr3: u64,
        size: u64,
    },
    Akh {
        va: u64,
        script_text: String,
        script_file: String,
        pre: Vec<u8>,
        post: Vec<u8>,
        monitor: bool,
    },
    Rkh {
        va: u64,
    },
    Gva {
        value: u64,
    },
    Hgpp {
        pa: u64,
    },
    Fl,
    Hfpc,
    Lkm,
    Kme {
        module_name: String,
    },
    Dkm {
        module_name: String,
        output_directory: String,
    },
}

fn extract_positionals<'a>(sub: &str, args: &'a [String]) -> Result<Option<Vec<&'a str>>, String> {
    let mut positionals = Vec::new();
    let mut after_double_dash = false;

    for raw in args {
        let tok = raw.as_str();
        if !after_double_dash {
            if tok == "--" {
                after_double_dash = true;
                continue;
            }
            if is_help_flag(tok) {
                return Ok(None);
            }
            if tok.starts_with("--")
                || (tok.starts_with('-')
                    && tok.len() > 1
                    && !tok.as_bytes()[1].is_ascii_digit())
            {
                return Err(format!("{sub}: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
    }

    Ok(Some(positionals))
}

fn require_exact_positionals<'a>(
    sub: &str,
    args: &'a [String],
    expected: usize,
) -> Result<Option<Vec<&'a str>>, String> {
    let Some(pos) = extract_positionals(sub, args)? else {
        return Ok(None);
    };
    if pos.len() < expected {
        return Err(format!(
            "{sub}: missing required argument(s) (expected {expected}, got {})",
            pos.len()
        ));
    }
    if pos.len() > expected {
        return Err(format!(
            "{sub}: unexpected extra argument: '{}'",
            pos[expected]
        ));
    }
    Ok(Some(pos))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AkhVarOpt {
    ScriptText,
    ScriptFile,
    AsmBytes,
    PostOriginalAsmBytes,
}

fn parse_akh(args: &[String], aliases: &alias::AliasMap) -> Result<ParsedCommand, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut script_text_tokens: Vec<&str> = Vec::new();
    let mut script_file_tokens: Vec<&str> = Vec::new();
    let mut pre: Vec<u8> = Vec::new();
    let mut post: Vec<u8> = Vec::new();
    let mut monitor = false;
    let mut after_double_dash = false;

    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if !after_double_dash {
            if tok == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if is_help_flag(tok) {
                return Ok(ParsedCommand::Help(Some(SubcommandKind::Akh)));
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt_name, inline_val) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };

                if opt_name.eq_ignore_ascii_case("monitor") {
                    if let Some(val) = inline_val {
                        if val.eq_ignore_ascii_case("true")
                            || val == "1"
                            || val.eq_ignore_ascii_case("yes")
                            || val.eq_ignore_ascii_case("on")
                        {
                            monitor = true;
                        } else if val.eq_ignore_ascii_case("false")
                            || val == "0"
                            || val.eq_ignore_ascii_case("no")
                            || val.eq_ignore_ascii_case("off")
                        {
                            monitor = false;
                        } else {
                            return Err(format!("akh: invalid value for --monitor: '{val}'"));
                        }
                    } else {
                        monitor = true;
                    }
                    i += 1;
                    continue;
                }

                let kind = if opt_name.eq_ignore_ascii_case("script_text") {
                    AkhVarOpt::ScriptText
                } else if opt_name.eq_ignore_ascii_case("script_file") {
                    AkhVarOpt::ScriptFile
                } else if opt_name.eq_ignore_ascii_case("asmbytes") {
                    AkhVarOpt::AsmBytes
                } else if opt_name.eq_ignore_ascii_case("post_original_asmbytes") {
                    AkhVarOpt::PostOriginalAsmBytes
                } else {
                    return Err(format!("akh: unknown option: '{tok}'"));
                };

                let mut values: Vec<&str> = Vec::new();
                if let Some(val) = inline_val {
                    values.push(val);
                    i += 1;
                } else {
                    i += 1;
                    while i < args.len() {
                        let next = args[i].as_str();
                        if next.starts_with("--") || is_help_flag(next) {
                            break;
                        }
                        values.push(next);
                        i += 1;
                    }
                    if values.is_empty() {
                        return Err(format!(
                            "akh: option --{opt_name} requires at least one value"
                        ));
                    }
                }

                match kind {
                    AkhVarOpt::ScriptText => script_text_tokens.extend(values),
                    AkhVarOpt::ScriptFile => script_file_tokens.extend(values),
                    AkhVarOpt::AsmBytes => {
                        for v in values {
                            let byte = parse_u8_radix(v).ok_or_else(|| {
                                format!("akh: invalid byte in --asmbytes: '{v}'")
                            })?;
                            pre.push(byte);
                        }
                    }
                    AkhVarOpt::PostOriginalAsmBytes => {
                        for v in values {
                            let byte = parse_u8_radix(v).ok_or_else(|| {
                                format!("akh: invalid byte in --post_original_asmbytes: '{v}'")
                            })?;
                            post.push(byte);
                        }
                    }
                }
                continue;
            }
            if tok.starts_with('-') && tok.len() > 1 && !tok.as_bytes()[1].is_ascii_digit() {
                return Err(format!("akh: unknown option: '{tok}'"));
            }
        }

        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err("akh: missing required argument: virtual_address".to_string());
    }
    if positionals.len() > 1 {
        return Err(format!(
            "akh: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }

    let va = parse_treq_u64(positionals[0], aliases)
        .ok_or_else(|| format!("akh: invalid virtual_address: '{}'", positionals[0]))?;

    Ok(ParsedCommand::Akh {
        va,
        script_text: script_text_tokens.join(" "),
        script_file: script_file_tokens.join(" "),
        pre,
        post,
        monitor,
    })
}

fn parse_command(command: &str, aliases: &alias::AliasMap) -> Result<ParsedCommand, String> {
    let tokens = tokenize(command)?;
    let Some(first) = tokens.first() else {
        return Err("A subcommand is required".to_string());
    };

    if is_help_flag(first) {
        return Ok(ParsedCommand::Help(None));
    }

    let Some(kind) = SubcommandKind::from_str_ignore_case(first) else {
        return Err(format!("unknown subcommand: '{first}'"));
    };

    let args = &tokens[1..];
    match kind {
        SubcommandKind::Rgpm => {
            let Some(pos) = require_exact_positionals("rgpm", args, 2)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let pa = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("rgpm: invalid physical_address: '{}'", pos[0]))?;
            let size = parse_size_0_to_8("rgpm", pos[1])?;
            Ok(ParsedCommand::Rgpm { pa, size })
        }
        SubcommandKind::Wgpm => {
            let Some(pos) = require_exact_positionals("wgpm", args, 3)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let pa = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("wgpm: invalid physical_address: '{}'", pos[0]))?;
            let value = parse_u64_radix(pos[1])
                .ok_or_else(|| format!("wgpm: invalid value: '{}'", pos[1]))?;
            let size = parse_size_0_to_8("wgpm", pos[2])?;
            Ok(ParsedCommand::Wgpm { pa, value, size })
        }
        SubcommandKind::Cgpm => {
            let Some(pos) = require_exact_positionals("cgpm", args, 3)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let dst = parse_treq_u64(pos[0], aliases).ok_or_else(|| {
                format!("cgpm: invalid destination_physical_address: '{}'", pos[0])
            })?;
            let src = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("cgpm: invalid source_physical_address: '{}'", pos[1]))?;
            let size = parse_u64_radix(pos[2])
                .ok_or_else(|| format!("cgpm: invalid size: '{}'", pos[2]))?;
            Ok(ParsedCommand::Cgpm { dst, src, size })
        }
        SubcommandKind::Gvat => {
            let Some(pos) = require_exact_positionals("gvat", args, 2)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("gvat: invalid virtual_address: '{}'", pos[0]))?;
            let cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("gvat: invalid cr3: '{}'", pos[1]))?;
            Ok(ParsedCommand::Gvat { va, cr3 })
        }
        SubcommandKind::Rgvm => {
            let Some(pos) = require_exact_positionals("rgvm", args, 3)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("rgvm: invalid virtual_address: '{}'", pos[0]))?;
            let cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("rgvm: invalid cr3: '{}'", pos[1]))?;
            let size = parse_size_0_to_8("rgvm", pos[2])?;
            Ok(ParsedCommand::Rgvm { va, cr3, size })
        }
        SubcommandKind::Wgvm => {
            let Some(pos) = require_exact_positionals("wgvm", args, 4)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("wgvm: invalid virtual_address: '{}'", pos[0]))?;
            let cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("wgvm: invalid cr3: '{}'", pos[1]))?;
            let value = parse_u64_radix(pos[2])
                .ok_or_else(|| format!("wgvm: invalid value: '{}'", pos[2]))?;
            let size = parse_size_0_to_8("wgvm", pos[3])?;
            Ok(ParsedCommand::Wgvm {
                va,
                cr3,
                value,
                size,
            })
        }
        SubcommandKind::Cgvm => {
            let Some(pos) = require_exact_positionals("cgvm", args, 5)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let dst_va = parse_treq_u64(pos[0], aliases).ok_or_else(|| {
                format!("cgvm: invalid destination_virtual_address: '{}'", pos[0])
            })?;
            let dst_cr3 = parse_treq_u64(pos[1], aliases)
                .ok_or_else(|| format!("cgvm: invalid destination_cr3: '{}'", pos[1]))?;
            let src_va = parse_treq_u64(pos[2], aliases)
                .ok_or_else(|| format!("cgvm: invalid source_virtual_address: '{}'", pos[2]))?;
            let src_cr3 = parse_treq_u64(pos[3], aliases)
                .ok_or_else(|| format!("cgvm: invalid source_cr3: '{}'", pos[3]))?;
            let size = parse_u64_radix(pos[4])
                .ok_or_else(|| format!("cgvm: invalid size: '{}'", pos[4]))?;
            Ok(ParsedCommand::Cgvm {
                dst_va,
                dst_cr3,
                src_va,
                src_cr3,
                size,
            })
        }
        SubcommandKind::Akh => parse_akh(args, aliases),
        SubcommandKind::Rkh => {
            let Some(pos) = require_exact_positionals("rkh", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let va = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("rkh: invalid virtual_address: '{}'", pos[0]))?;
            Ok(ParsedCommand::Rkh { va })
        }
        SubcommandKind::Gva => {
            let Some(pos) = require_exact_positionals("gva", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let value = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("gva: invalid alias_name: '{}'", pos[0]))?;
            Ok(ParsedCommand::Gva { value })
        }
        SubcommandKind::Hgpp => {
            let Some(pos) = require_exact_positionals("hgpp", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            let pa = parse_treq_u64(pos[0], aliases)
                .ok_or_else(|| format!("hgpp: invalid physical_address: '{}'", pos[0]))?;
            Ok(ParsedCommand::Hgpp { pa })
        }
        SubcommandKind::Fl => {
            if require_exact_positionals("fl", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Fl)
        }
        SubcommandKind::Hfpc => {
            if require_exact_positionals("hfpc", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Hfpc)
        }
        SubcommandKind::Lkm => {
            if require_exact_positionals("lkm", args, 0)?.is_none() {
                return Ok(ParsedCommand::Help(Some(kind)));
            }
            Ok(ParsedCommand::Lkm)
        }
        SubcommandKind::Kme => {
            let Some(pos) = require_exact_positionals("kme", args, 1)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            Ok(ParsedCommand::Kme {
                module_name: pos[0].to_string(),
            })
        }
        SubcommandKind::Dkm => {
            let Some(pos) = require_exact_positionals("dkm", args, 2)? else {
                return Ok(ParsedCommand::Help(Some(kind)));
            };
            Ok(ParsedCommand::Dkm {
                module_name: pos[0].to_string(),
                output_directory: pos[1].to_string(),
            })
        }
    }
}

fn emit_help<B: CommandBackend + ?Sized>(backend: &mut B, sub: Option<SubcommandKind>) {
    match sub {
        None => {
            emit_log_line(backend, format_args!("Subcommands:"));
            for kind in SubcommandKind::ALL {
                emit_log_line(
                    backend,
                    format_args!("  {:6} {}", kind.name(), kind.description()),
                );
            }
        }
        Some(kind) => {
            emit_log_line(backend, format_args!("{}", kind.description()));
            emit_log_line(backend, format_args!("Usage: {}", kind.usage()));
        }
    }
}

fn read_gpm<B: CommandBackend + ?Sized>(backend: &mut B, src_pa: u64, size: u64) -> Option<u64> {
    let mut value = AlignedU64(0);
    let dest_ptr = &raw mut value.0;
    let dest_va = dest_ptr.expose_provenance() as u64;
    let cr3 = backend.curr_cr3();
    let dest_pa = backend.translate_va(cr3, dest_va);
    if dest_pa == 0 || !backend.phys_copy(src_pa, dest_pa, size) {
        return None;
    }
    // SAFETY: `dest_ptr` points to the live, 8-byte-aligned, zero-initialized stack slot
    // `value.0` whose writable provenance was exposed before `phys_copy`. Volatile reload
    // observes any bytes written through the hypercall / exposed address.
    Some(unsafe { core::ptr::read_volatile(dest_ptr) })
}

fn write_gpm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    value: u64,
    dest_pa: u64,
    size: u64,
) -> bool {
    let slot = AlignedU64(value);
    let src_ptr = &raw const slot.0;
    let src_va = src_ptr.expose_provenance() as u64;
    let cr3 = backend.curr_cr3();
    let src_pa = backend.translate_va(cr3, src_va);
    let ok = src_pa != 0 && backend.phys_copy(src_pa, dest_pa, size);
    let _ = core::hint::black_box(src_ptr);
    ok
}

fn read_gvm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    src_va: u64,
    src_cr3: u64,
    size: u64,
) -> Option<u64> {
    let mut value = AlignedU64(0);
    let dest_ptr = &raw mut value.0;
    let dest_va = dest_ptr.expose_provenance() as u64;
    let dest_cr3 = backend.curr_cr3();
    if !backend.virt_copy(src_cr3, src_va, dest_cr3, dest_va, size) {
        return None;
    }
    // SAFETY: `dest_ptr` points to the live, 8-byte-aligned, zero-initialized stack slot
    // `value.0` whose writable provenance was exposed before `virt_copy`. Volatile reload
    // observes any bytes written through the hypercall / exposed address.
    Some(unsafe { core::ptr::read_volatile(dest_ptr) })
}

fn write_gvm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    value: u64,
    dest_va: u64,
    dest_cr3: u64,
    size: u64,
) -> bool {
    let slot = AlignedU64(value);
    let src_ptr = &raw const slot.0;
    let src_va = src_ptr.expose_provenance() as u64;
    let src_cr3 = backend.curr_cr3();
    let ok = backend.virt_copy(src_cr3, src_va, dest_cr3, dest_va, size);
    let _ = core::hint::black_box(src_ptr);
    ok
}

fn process_fl<B: CommandBackend + ?Sized>(backend: &mut B) {
    let mut buf = vec![LogEntry::default(); RING_CAPACITY];
    let n = backend.flush_logs(&mut buf).min(buf.len());
    if n == 0 {
        emit_log_line(backend, format_args!("no logs"));
        return;
    }

    emit_log_line(backend, format_args!("flushed {n} log(s)"));
    for (i, entry) in buf.iter().take(n).enumerate() {
        let mut e = *entry;
        // Stub pushed the caller's rcx before clobbering it; recover the real value.
        e.regs.rcx = e.stack_data[0];

        let r = &e.regs;
        emit_log_line(
            backend,
            format_args!("[{i}] rip=0x{:016X} cr3=0x{:016X}", e.rip, e.cr3),
        );
        emit_log_line(
            backend,
            format_args!(
                "  rax=0x{:016X}  rbx=0x{:016X}  rcx=0x{:016X}  rdx=0x{:016X}",
                r.rax, r.rbx, r.rcx, r.rdx
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  rsi=0x{:016X}  rdi=0x{:016X}  rbp=0x{:016X}  rsp=0x{:016X}",
                r.rsi, r.rdi, r.rbp, r.rsp
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  r8 =0x{:016X}  r9 =0x{:016X}  r10=0x{:016X}  r11=0x{:016X}",
                r.r8, r.r9, r.r10, r.r11
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  r12=0x{:016X}  r13=0x{:016X}  r14=0x{:016X}  r15=0x{:016X}",
                r.r12, r.r13, r.r14, r.r15
            ),
        );
        emit_log_line(
            backend,
            format_args!(
                "  stack: 0x{:016X} 0x{:016X} 0x{:016X} 0x{:016X}",
                e.stack_data[1], e.stack_data[2], e.stack_data[3], e.stack_data[4]
            ),
        );
    }
}

fn process_lkm<B: CommandBackend + ?Sized>(backend: &mut B) {
    let bytes = display::format_modules(backend.kernel_state());
    if !bytes.is_empty() {
        backend.write_stdout(&bytes);
    }
}

fn process_kme<B: CommandBackend + ?Sized>(backend: &mut B, module_name: &str) {
    let bytes = display::format_exports(backend.kernel_state(), module_name.as_bytes());
    if !bytes.is_empty() {
        backend.write_stdout(&bytes);
    }
}

fn process_dkm<B: CommandBackend + ?Sized>(
    backend: &mut B,
    module_name: &str,
    output_directory: &str,
) {
    let Some(base) = backend
        .kernel_state()
        .modules_list
        .get(module_name.as_bytes())
        .map(|info| info.base)
    else {
        emit_log_line(backend, format_args!("module not found"));
        return;
    };

    let path = format!("{output_directory}\\dump_{module_name}");
    if backend.dump_to_disk(Path::new(&path), base) {
        emit_log_line(backend, format_args!("dumped to '{path}'"));
    } else {
        emit_log_line(backend, format_args!("failed to dump to '{path}'"));
    }
}

/// Dispatches a single debugger command line through an injectable [`CommandBackend`].
///
/// Mirrors `cmd.cpp::process`: empty strings return `0` without refreshing kernel modules;
/// legacy handlers report operation results through stdout and return `0` once dispatch
/// completes, returning nonzero on parse errors or failed `akh` hook-subsystem initialization.
pub fn process_with<B: CommandBackend + ?Sized>(backend: &mut B, command: &str) -> i32 {
    if command.is_empty() {
        return 0;
    }

    backend.parse_modules();
    let aliases = compile_aliases(backend.kernel_state());

    let parsed = match parse_command(command, &aliases) {
        Ok(cmd) => cmd,
        Err(msg) => {
            emit_log_line(backend, format_args!("{msg}"));
            return 1;
        }
    };

    match parsed {
        ParsedCommand::Help(sub) => {
            emit_help(backend, sub);
            0
        }
        ParsedCommand::Rgpm { pa, size } => {
            if let Some(value) = read_gpm(backend, pa, size) {
                emit_log_line(backend, format_args!("value: 0x{value:x}"));
            } else {
                emit_log_line(backend, format_args!("failed to read"));
            }
            0
        }
        ParsedCommand::Wgpm { pa, value, size } => {
            if write_gpm(backend, value, pa, size) {
                emit_log_line(backend, format_args!("success in write"));
            } else {
                emit_log_line(backend, format_args!("failed to write"));
            }
            0
        }
        ParsedCommand::Cgpm { dst, src, size } => {
            if backend.phys_copy(src, dst, size) {
                emit_log_line(backend, format_args!("success in copy"));
            } else {
                emit_log_line(backend, format_args!("failed to copy"));
            }
            0
        }
        ParsedCommand::Gvat { va, cr3 } => {
            let pa = backend.translate_va(cr3, va);
            emit_log_line(backend, format_args!("physical address: 0x{pa:x}"));
            0
        }
        ParsedCommand::Rgvm { va, cr3, size } => {
            if let Some(value) = read_gvm(backend, va, cr3, size) {
                emit_log_line(backend, format_args!("value: 0x{value:x}"));
            } else {
                emit_log_line(backend, format_args!("failed to read"));
            }
            0
        }
        ParsedCommand::Wgvm {
            va,
            cr3,
            value,
            size,
        } => {
            if write_gvm(backend, value, va, cr3, size) {
                emit_log_line(backend, format_args!("success in write at given address"));
            } else {
                emit_log_line(backend, format_args!("failed to write at given address"));
            }
            0
        }
        ParsedCommand::Cgvm {
            dst_va,
            dst_cr3,
            src_va,
            src_cr3,
            size,
        } => {
            if backend.virt_copy(src_cr3, src_va, dst_cr3, dst_va, size) {
                emit_log_line(backend, format_args!("success in copy"));
            } else {
                emit_log_line(backend, format_args!("failed to copy"));
            }
            0
        }
        ParsedCommand::Akh {
            va,
            script_text,
            script_file,
            mut pre,
            post,
            monitor,
        } => {
            if !backend.ensure_hooks_init() {
                emit_log_line(
                    backend,
                    format_args!("akh: hook subsystem initialization failed"),
                );
                return 1;
            }

            let script_bytes = if !script_text.is_empty() {
                backend.script_compile(&script_text, &aliases)
            } else if !script_file.is_empty() {
                backend.script_compile_file(Path::new(&script_file), &aliases)
            } else {
                Vec::new()
            };
            pre.extend_from_slice(&script_bytes);

            if backend.hook_install(va as usize, &pre, &post, monitor) {
                emit_log_line(backend, format_args!("success in hook"));
            } else {
                emit_log_line(backend, format_args!("failed to hook"));
            }
            0
        }
        ParsedCommand::Rkh { va } => {
            if backend.hook_remove(va as usize) {
                emit_log_line(backend, format_args!("success in hook removal"));
            } else {
                emit_log_line(backend, format_args!("failed to remove hook"));
            }
            0
        }
        ParsedCommand::Gva { value } => {
            emit_log_line(backend, format_args!("alias value: 0x{value:X}"));
            0
        }
        ParsedCommand::Hgpp { pa } => {
            if backend.hide_page(pa) {
                emit_log_line(backend, format_args!("success in hiding page"));
            } else {
                emit_log_line(backend, format_args!("failed to hide page"));
            }
            0
        }
        ParsedCommand::Fl => {
            process_fl(backend);
            0
        }
        ParsedCommand::Hfpc => {
            let pages = backend.rem_heap_size() / (PAGE_SIZE as usize);
            emit_log_line(backend, format_args!("heap free page count: {pages}"));
            0
        }
        ParsedCommand::Lkm => {
            process_lkm(backend);
            0
        }
        ParsedCommand::Kme { module_name } => {
            process_kme(backend, &module_name);
            0
        }
        ParsedCommand::Dkm {
            module_name,
            output_directory,
        } => {
            process_dkm(backend, &module_name, &output_directory);
            0
        }
    }
}

/// Runs the interactive REPL loop over caller-supplied `input` and `backend`.
///
/// Prints `"> "` and flushes stdout before each line read, strips only the trailing line
/// ending (`\n` / `\r\n`), and terminates on EOF/read error or an exact untrimmed `"exit"`.
pub fn run_with<R: BufRead + ?Sized, B: CommandBackend + ?Sized>(
    input: &mut R,
    backend: &mut B,
) {
    let mut line = String::new();
    loop {
        backend.write_stdout(b"> ");
        backend.flush_stdout();

        line.clear();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }

        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }

        if line == "exit" {
            break;
        }

        let _ = process_with(backend, &line);
    }
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> Option<&str> {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        Some(*s)
    } else if let Some(s) = payload.downcast_ref::<String>() {
        Some(s.as_str())
    } else {
        None
    }
}

fn run_bridge_loop<R: Read + ?Sized, B: CommandBackend + ?Sized>(
    input: &mut R,
    backend: &mut B,
) -> i32 {
    let mut line = bridge_protocol::Line::default();
    loop {
        match bridge_protocol::read_line(input, &mut line) {
            bridge_protocol::ReadStatus::Eof => return 0,
            bridge_protocol::ReadStatus::Error => {
                emit_log_line(backend, format_args!("bridge: stdin read failed"));
                backend.flush_all_streams();
                return 74;
            }
            bridge_protocol::ReadStatus::Line => {}
        }

        let request = bridge_protocol::parse_request(&line);
        if request.id.is_empty() {
            // Invalid IDs have no safe correlation token; report without request framing.
            if let Some(err_frame) = bridge_output::format_error(&request) {
                backend.write_stdout(&err_frame);
            }
            backend.flush_all_streams();
            continue;
        }

        backend.write_stdout(&bridge_output::format_begin(&request.id));
        backend.flush_stdout();

        let mut status = 0i32;
        let mut exit = false;

        if request.error.is_some() {
            if let Some(err_frame) = bridge_output::format_error(&request) {
                backend.write_stdout(&err_frame);
            }
            status = bridge_protocol::INVALID_REQUEST_STATUS;
        } else if request.command == b"exit" {
            exit = true;
        } else if let Ok(command_str) = std::str::from_utf8(&request.command) {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                process_with(&mut *backend, command_str)
            })) {
                Ok(code) => status = code,
                Err(payload) => {
                    if let Some(msg) = panic_payload_message(payload.as_ref()) {
                        emit_log_line(backend, format_args!("bridge: command failed: {msg}"));
                    } else {
                        emit_log_line(
                            backend,
                            format_args!("bridge: command failed with an unexpected exception"),
                        );
                    }
                    status = 1;
                }
            }
        } else {
            emit_log_line(
                backend,
                format_args!("bridge: command failed with an unexpected exception"),
            );
            status = 1;
        }

        backend.flush_all_streams();
        backend.write_stdout(&bridge_output::format_end(&request.id, status));
        backend.flush_stdout();

        if exit {
            return 0;
        }
    }
}

/// Runs the framed bridge protocol loop over caller-supplied `input` and `backend`.
pub fn run_bridge_with<R: Read + ?Sized, B: CommandBackend + ?Sized>(
    input: &mut R,
    backend: &mut B,
) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_bridge_loop(&mut *input, &mut *backend)
    })) {
        Ok(code) => code,
        Err(payload) => {
            if let Some(msg) = panic_payload_message(payload.as_ref()) {
                emit_log_line(backend, format_args!("bridge: transport failed: {msg}"));
            } else {
                emit_log_line(
                    backend,
                    format_args!("bridge: transport failed with an unexpected exception"),
                );
            }
            backend.flush_all_streams();
            1
        }
    }
}

/// Parses and dispatches a single debugger command line against live native state.
///
/// # Safety
/// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
/// `hooks`, `arena`, and `kernel` satisfy all hypercall, kernel-memory, aliasing, and
/// lifetime contracts for `command`.
pub unsafe fn process(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    kernel: &mut KernelState,
    command: &str,
) -> i32 {
    // SAFETY: Forwarded from caller contract.
    let mut backend = unsafe { NativeBackend::new(hooks, arena, kernel) };
    process_with(&mut backend, command)
}

/// Runs the interactive debugger REPL on `stdin`/`stdout` until EOF or exact untrimmed `"exit"`.
///
/// # Safety
/// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
/// `hooks`, `arena`, and `kernel` satisfy all hypercall, kernel-memory, aliasing, and
/// lifetime contracts for any command entered interactively.
pub unsafe fn run(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    kernel: &mut KernelState,
) {
    // SAFETY: Forwarded from caller contract.
    let mut backend = unsafe { NativeBackend::new(hooks, arena, kernel) };
    let stdin = io::stdin();
    let mut input = stdin.lock();
    run_with(&mut input, &mut backend);
}

/// Runs the framed bridge protocol loop on `stdin`/`stdout`.
///
/// # Safety
/// Caller must ensure the compatible `hyperv-attachment` hypervisor is active and that
/// `hooks`, `arena`, and `kernel` satisfy all hypercall, kernel-memory, aliasing, and
/// lifetime contracts for any framed command received on `stdin`.
pub unsafe fn run_bridge(
    hooks: &mut HookManager,
    arena: &mut HookArena,
    kernel: &mut KernelState,
) -> i32 {
    // SAFETY: Forwarded from caller contract.
    let mut backend = unsafe { NativeBackend::new(hooks, arena, kernel) };
    let stdin = io::stdin();
    let mut input = stdin.lock();
    run_bridge_with(&mut input, &mut backend)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{self, Cursor, ErrorKind, Read};
    use std::path::{Path, PathBuf};

    use shared::guest_regs::GuestRegs;
    use shared::log::{LogEntry, RING_CAPACITY};

    use crate::sys::kernel::{KernelModule, KernelState};

    use super::{
        CommandBackend, parse_u8_radix, parse_u64_radix, process_with, run_bridge_with, run_with,
        tokenize,
    };

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        ParseModules,
        CurrCr3,
        TranslateVa {
            cr3: u64,
            va: u64,
        },
        PhysCopy {
            src: u64,
            dst: u64,
            size: u64,
        },
        VirtCopy {
            src_cr3: u64,
            src_va: u64,
            dst_cr3: u64,
            dst_va: u64,
            size: u64,
        },
        HidePage {
            pa: u64,
        },
        RemHeapSize,
        FlushLogs {
            len: usize,
        },
        EnsureHooksInit,
        ScriptCompile {
            src: String,
        },
        ScriptCompileFile {
            path: PathBuf,
        },
        HookInstall {
            target_va: usize,
            pre: Vec<u8>,
            post: Vec<u8>,
            monitor: bool,
        },
        HookRemove {
            target_va: usize,
        },
        DumpToDisk {
            path: PathBuf,
            mod_va: u64,
        },
        FlushStdout,
        FlushAll,
    }

    struct MockBackend {
        kernel: KernelState,
        curr_cr3_val: u64,
        translate_va_result: Option<u64>,
        last_local_translation: Option<(u64, u64)>,
        local_mem_io: bool,
        phys_read_payload: Vec<u8>,
        virt_read_payload: Vec<u8>,
        captured_write_bytes: Vec<u8>,
        phys_copy_ok: bool,
        virt_copy_ok: bool,
        hide_page_ok: bool,
        rem_heap_bytes: usize,
        queued_logs: Vec<LogEntry>,
        ensure_hooks_ok: bool,
        hook_install_ok: bool,
        hook_remove_ok: bool,
        dump_ok: bool,
        use_real_script_compile: bool,
        mock_script_bytes: Vec<u8>,
        mock_script_file_bytes: Vec<u8>,
        panic_on_hide_page: Option<&'static str>,
        stdout: Vec<u8>,
        events: Vec<Event>,
    }

    impl MockBackend {
        fn new() -> Self {
            let mut modules_list = HashMap::new();
            modules_list.insert(
                b"ntoskrnl.exe".to_vec(),
                KernelModule {
                    base: 0xFFFF_F800_0100_0000,
                    size: 0x00A0_0000,
                    exports: HashMap::from([
                        (b"NtClose".to_vec(), 0xFFFF_F800_0100_1110),
                        (b"PsGetCurrentProcess".to_vec(), 0xFFFF_F800_0100_2220),
                    ]),
                },
            );
            modules_list.insert(
                b"hal.dll".to_vec(),
                KernelModule {
                    base: 0xFFFF_F800_0200_0000,
                    size: 0x0008_0000,
                    exports: HashMap::new(),
                },
            );

            Self {
                kernel: KernelState {
                    curr_cr3: 0x0000_0001_2345_6000,
                    modules_list,
                },
                curr_cr3_val: 0x0000_0001_2345_6000,
                translate_va_result: None,
                last_local_translation: None,
                local_mem_io: false,
                phys_read_payload: Vec::new(),
                virt_read_payload: Vec::new(),
                captured_write_bytes: Vec::new(),
                phys_copy_ok: true,
                virt_copy_ok: true,
                hide_page_ok: true,
                rem_heap_bytes: 42 * 4096,
                queued_logs: Vec::new(),
                ensure_hooks_ok: true,
                hook_install_ok: true,
                hook_remove_ok: true,
                dump_ok: true,
                use_real_script_compile: false,
                mock_script_bytes: Vec::new(),
                mock_script_file_bytes: Vec::new(),
                panic_on_hide_page: None,
                stdout: Vec::new(),
                events: Vec::new(),
            }
        }

        fn clear_trace(&mut self) {
            self.stdout.clear();
            self.events.clear();
            self.captured_write_bytes.clear();
            self.last_local_translation = None;
        }

        fn stdout_str(&self) -> &str {
            std::str::from_utf8(&self.stdout).expect("test stdout must be valid UTF-8")
        }
    }

    impl CommandBackend for MockBackend {
        fn curr_cr3(&mut self) -> u64 {
            self.events.push(Event::CurrCr3);
            self.curr_cr3_val
        }

        fn translate_va(&mut self, cr3: u64, va: u64) -> u64 {
            self.events.push(Event::TranslateVa { cr3, va });
            if let Some(fixed) = self.translate_va_result {
                return fixed;
            }
            if self.local_mem_io {
                assert_eq!(va % 8, 0, "local GPM stack buffer must be 8-byte aligned");
                let synthetic_gpa = 0x0000_0005_0000_0000 | (va & 0x0FFF);
                self.last_local_translation = Some((synthetic_gpa, va));
                return synthetic_gpa;
            }
            0x0000_0000_DEAD_BEE0
        }

        fn phys_copy(&mut self, src_phys: u64, dest_phys: u64, size: u64) -> bool {
            self.events.push(Event::PhysCopy {
                src: src_phys,
                dst: dest_phys,
                size,
            });
            if !self.phys_copy_ok {
                return false;
            }
            if self.local_mem_io && size > 0 {
                let len = usize::try_from(size).expect("local GPM size fits usize");
                assert!(len <= 8, "local GPM transfer must be <= 8 bytes");
                if let Some((gpa, local_va)) = self.last_local_translation {
                    if dest_phys == gpa {
                        assert_eq!(local_va % 8, 0);
                        let dst = core::ptr::with_exposed_provenance_mut::<u8>(local_va as usize);
                        // SAFETY: `read_gpm` exposes a live, 8-byte-aligned, zero-initialized
                        // 8-byte stack slot and `len <= 8`.
                        unsafe {
                            let initial = core::slice::from_raw_parts(dst.cast_const(), 8);
                            assert!(
                                initial.iter().all(|&b| b == 0),
                                "read_gpm stack buffer must be zero-initialized before phys_copy"
                            );
                            let out = core::slice::from_raw_parts_mut(dst, len);
                            out.copy_from_slice(&self.phys_read_payload[..len]);
                        }
                    } else if src_phys == gpa {
                        assert_eq!(local_va % 8, 0);
                        let src = core::ptr::with_exposed_provenance::<u8>(local_va as usize);
                        // SAFETY: `write_gpm` exposes a live, 8-byte-aligned, initialized
                        // 8-byte stack slot and `len <= 8`.
                        let bytes = unsafe { core::slice::from_raw_parts(src, len) };
                        self.captured_write_bytes = bytes.to_vec();
                    }
                }
            }
            true
        }

        fn virt_copy(
            &mut self,
            src_cr3: u64,
            src_va: u64,
            dest_cr3: u64,
            dest_va: u64,
            size: u64,
        ) -> bool {
            self.events.push(Event::VirtCopy {
                src_cr3,
                src_va,
                dst_cr3: dest_cr3,
                dst_va: dest_va,
                size,
            });
            if !self.virt_copy_ok {
                return false;
            }
            if self.local_mem_io && size > 0 {
                let len = usize::try_from(size).expect("local GVM size fits usize");
                assert!(len <= 8, "local GVM transfer must be <= 8 bytes");
                if dest_cr3 == self.curr_cr3_val && src_cr3 != self.curr_cr3_val {
                    assert_eq!(dest_va % 8, 0, "rgvm stack buffer must be 8-byte aligned");
                    let dst = core::ptr::with_exposed_provenance_mut::<u8>(dest_va as usize);
                    // SAFETY: `read_gvm` exposes a live, 8-byte-aligned, zero-initialized
                    // 8-byte stack slot and `len <= 8`.
                    unsafe {
                        let initial = core::slice::from_raw_parts(dst.cast_const(), 8);
                        assert!(
                            initial.iter().all(|&b| b == 0),
                            "read_gvm stack buffer must be zero-initialized before virt_copy"
                        );
                        let out = core::slice::from_raw_parts_mut(dst, len);
                        out.copy_from_slice(&self.virt_read_payload[..len]);
                    }
                } else if src_cr3 == self.curr_cr3_val && dest_cr3 != self.curr_cr3_val {
                    assert_eq!(src_va % 8, 0, "wgvm stack buffer must be 8-byte aligned");
                    let src = core::ptr::with_exposed_provenance::<u8>(src_va as usize);
                    // SAFETY: `write_gvm` exposes a live, 8-byte-aligned, initialized
                    // 8-byte stack slot and `len <= 8`.
                    let bytes = unsafe { core::slice::from_raw_parts(src, len) };
                    self.captured_write_bytes = bytes.to_vec();
                }
            }
            true
        }

        fn hide_page(&mut self, target_gpa: u64) -> bool {
            self.events.push(Event::HidePage { pa: target_gpa });
            if let Some(msg) = self.panic_on_hide_page.take() {
                panic!("{msg}");
            }
            self.hide_page_ok
        }

        fn rem_heap_size(&mut self) -> usize {
            self.events.push(Event::RemHeapSize);
            self.rem_heap_bytes
        }

        fn flush_logs(&mut self, out: &mut [LogEntry]) -> usize {
            let len = out.len();
            self.events.push(Event::FlushLogs { len });
            assert_eq!(len, RING_CAPACITY);
            assert_eq!(out.as_ptr().addr() % 8, 0);
            for entry in out.iter() {
                assert_eq!(*entry, LogEntry::default());
            }
            let count = self.queued_logs.len().min(len);
            out[..count].copy_from_slice(&self.queued_logs[..count]);
            count
        }

        fn parse_modules(&mut self) {
            self.events.push(Event::ParseModules);
        }

        fn kernel_state(&self) -> &KernelState {
            &self.kernel
        }

        fn ensure_hooks_init(&mut self) -> bool {
            self.events.push(Event::EnsureHooksInit);
            self.ensure_hooks_ok
        }

        fn hook_install(
            &mut self,
            target_va: usize,
            pre: &[u8],
            post: &[u8],
            monitor: bool,
        ) -> bool {
            self.events.push(Event::HookInstall {
                target_va,
                pre: pre.to_vec(),
                post: post.to_vec(),
                monitor,
            });
            self.hook_install_ok
        }

        fn hook_remove(&mut self, target_va: usize) -> bool {
            self.events.push(Event::HookRemove { target_va });
            self.hook_remove_ok
        }

        fn dump_to_disk(&mut self, path: &Path, mod_va: u64) -> bool {
            self.events.push(Event::DumpToDisk {
                path: path.to_path_buf(),
                mod_va,
            });
            self.dump_ok
        }

        fn script_compile(&mut self, src: &str, aliases: &super::alias::AliasMap) -> Vec<u8> {
            self.events.push(Event::ScriptCompile {
                src: src.to_string(),
            });
            if self.use_real_script_compile {
                crate::script::compile(src, aliases)
            } else {
                self.mock_script_bytes.clone()
            }
        }

        fn script_compile_file(&mut self, path: &Path, _aliases: &super::alias::AliasMap) -> Vec<u8> {
            self.events.push(Event::ScriptCompileFile {
                path: path.to_path_buf(),
            });
            self.mock_script_file_bytes.clone()
        }

        fn write_stdout(&mut self, bytes: &[u8]) {
            self.stdout.extend_from_slice(bytes);
        }

        fn flush_stdout(&mut self) {
            self.events.push(Event::FlushStdout);
        }

        fn flush_all_streams(&mut self) {
            self.events.push(Event::FlushAll);
        }
    }

    enum ReaderAction {
        Bytes(Vec<u8>),
        Err(ErrorKind),
        Panic(&'static str),
    }

    struct ScriptedReader {
        actions: std::collections::VecDeque<ReaderAction>,
        offset: usize,
    }

    impl ScriptedReader {
        fn new(actions: impl IntoIterator<Item = ReaderAction>) -> Self {
            Self {
                actions: actions.into_iter().collect(),
                offset: 0,
            }
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                match self.actions.front() {
                    None => return Ok(0),
                    Some(ReaderAction::Bytes(data)) => {
                        if self.offset >= data.len() {
                            self.actions.pop_front();
                            self.offset = 0;
                            continue;
                        }
                        let take = buf.len().min(data.len() - self.offset);
                        buf[..take].copy_from_slice(&data[self.offset..self.offset + take]);
                        self.offset += take;
                        return Ok(take);
                    }
                    Some(ReaderAction::Err(kind)) => {
                        let k = *kind;
                        self.actions.pop_front();
                        return Err(io::Error::new(k, "scripted read error"));
                    }
                    Some(ReaderAction::Panic(msg)) => {
                        let m = *msg;
                        self.actions.pop_front();
                        panic!("{m}");
                    }
                }
            }
        }
    }

    #[test]
    fn tokenizer_quotes_escapes_windows_paths_and_errors() {
        assert_eq!(tokenize(""), Ok(vec![]));
        assert_eq!(tokenize("   \t\r\n  "), Ok(vec![]));
        assert_eq!(
            tokenize("rgpm   0x1000\t8"),
            Ok(vec!["rgpm".to_string(), "0x1000".to_string(), "8".to_string()])
        );
        assert_eq!(
            tokenize(r#"dkm ntoskrnl.exe C:\Users\Admin\dumps"#),
            Ok(vec![
                "dkm".to_string(),
                "ntoskrnl.exe".to_string(),
                r"C:\Users\Admin\dumps".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"dkm ntoskrnl.exe "C:\my dumps\out""#),
            Ok(vec![
                "dkm".to_string(),
                "ntoskrnl.exe".to_string(),
                r"C:\my dumps\out".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"akh 0x1000 --script_text="mov rax, 1" --script_file 'C:\s\a.asm'"#),
            Ok(vec![
                "akh".to_string(),
                "0x1000".to_string(),
                "--script_text=mov rax, 1".to_string(),
                "--script_file".to_string(),
                r"C:\s\a.asm".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"kme "" '' "a\"b" 'c\'d' "tail\\" unq\ spc"#),
            Ok(vec![
                "kme".to_string(),
                String::new(),
                String::new(),
                r#"a"b"#.to_string(),
                "c'd".to_string(),
                r"tail\".to_string(),
                "unq spc".to_string(),
            ])
        );
        assert_eq!(
            tokenize(r#"dkm ntoskrnl.exe \\server\share"#),
            Ok(vec![
                "dkm".to_string(),
                "ntoskrnl.exe".to_string(),
                r"\\server\share".to_string(),
            ])
        );
        assert!(tokenize(r#"kme "unterminated"#).is_err());
        assert!(tokenize("kme 'unterminated").is_err());
        assert!(tokenize(r#"kme "trailing\"#).is_err());
    }

    #[test]
    fn radix_parsers_u64_and_u8_boundaries() {
        assert_eq!(parse_u64_radix("0"), Some(0));
        assert_eq!(parse_u64_radix("42"), Some(42));
        assert_eq!(parse_u64_radix("0x10"), Some(16));
        assert_eq!(parse_u64_radix("0X10"), Some(16));
        assert_eq!(parse_u64_radix("0b1010"), Some(10));
        assert_eq!(parse_u64_radix("0B1010"), Some(10));
        assert_eq!(parse_u64_radix("0o77"), Some(63));
        assert_eq!(parse_u64_radix("0O77"), Some(63));
        assert_eq!(parse_u64_radix("0xFFFFFFFFFFFFFFFF"), Some(u64::MAX));
        assert_eq!(parse_u64_radix("18446744073709551615"), Some(u64::MAX));

        for bad in [
            "",
            "0x",
            "0X",
            "0b",
            "0o",
            "0b102",
            "0o78",
            "0x1G",
            "-1",
            "+1",
            "0x+1",
            "0x1_0",
            "0x10000000000000000",
            "18446744073709551616",
            "current_cr3",
        ] {
            assert_eq!(parse_u64_radix(bad), None, "bad u64={bad:?}");
        }

        assert_eq!(parse_u8_radix("0"), Some(0));
        assert_eq!(parse_u8_radix("0xE8"), Some(0xE8));
        assert_eq!(parse_u8_radix("0XFF"), Some(0xFF));
        assert_eq!(parse_u8_radix("0b10010000"), Some(0x90));
        assert_eq!(parse_u8_radix("0o303"), Some(0xC3));
        assert_eq!(parse_u8_radix("255"), Some(255));
        assert_eq!(parse_u8_radix("256"), None);
        assert_eq!(parse_u8_radix("0x100"), None);
        assert_eq!(parse_u8_radix("-1"), None);
    }

    #[test]
    fn empty_whitespace_unknown_and_help_dispatch() {
        let mut backend = MockBackend::new();

        // Empty command returns 0 without calling parse_modules or emitting output.
        assert_eq!(process_with(&mut backend, ""), 0);
        assert!(backend.events.is_empty());
        assert!(backend.stdout.is_empty());

        // Whitespace-only command refreshes modules and fails with missing subcommand.
        assert_eq!(process_with(&mut backend, "   \t "), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        assert!(!backend.stdout.is_empty());

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "does_not_exist"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        assert!(backend.stdout_str().contains("unknown subcommand"));

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "--help"), 0);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        for sub in [
            "rgpm", "wgpm", "cgpm", "gvat", "rgvm", "wgvm", "cgvm", "akh", "rkh", "gva", "hgpp",
            "fl", "hfpc", "lkm", "kme", "dkm",
        ] {
            assert!(
                backend.stdout_str().contains(sub),
                "top-level help missing {sub}"
            );
        }

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "AKH -h"), 0);
        assert_eq!(backend.events, vec![Event::ParseModules]);
        assert!(backend.stdout_str().contains("Usage: akh"));
    }

    #[test]
    fn subcommands_case_insensitive_and_treq_vs_non_treq() {
        let mut backend = MockBackend::new();

        // Case-insensitive subcommand and TREQ alias lookup (uppercase hex output on gva).
        assert_eq!(process_with(&mut backend, "GvA CURRENT_CR3"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0x123456000\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva NTOSKRNL.EXE!ntclose"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80001001110\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "GVA NtOsKrNl.ExE"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80001000000\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva 0x1234abcd"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0x1234ABCD\n");

        // Non-TREQ positional arguments MUST NOT resolve aliases.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "wgpm current_cr3 current_cr3 8"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);

        backend.clear_trace();
        assert_eq!(
            process_with(&mut backend, "wgvm ntoskrnl.exe current_cr3 current_cr3 8"),
            1
        );
        assert_eq!(backend.events, vec![Event::ParseModules]);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "rgpm 0x1000 current_cr3"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "cgpm 0x1000 0x2000 current_cr3"), 1);
        assert_eq!(backend.events, vec![Event::ParseModules]);
    }

    #[test]
    fn rgpm_wgpm_rgvm_wgvm_alignment_zero_init_size_bounds_and_goldens() {
        let mut backend = MockBackend::new();
        backend.local_mem_io = true;

        // Size out of 0..=8 rejected for all four commands without issuing hypercalls.
        for cmd in [
            "rgpm 0x1000 9",
            "wgpm 0x1000 0x42 9",
            "rgvm 0x1000 current_cr3 9",
            "wgvm 0x1000 current_cr3 0x42 9",
            "rgpm 0x1000 0x10",
            "rgvm 0x1000 current_cr3 -1",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, cmd), 1, "cmd={cmd}");
            assert_eq!(backend.events, vec![Event::ParseModules], "cmd={cmd}");
        }

        // rgpm size 0 succeeds and outputs 0x0 (lowercase hex).
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "RGPM 0x1000 0"), 0);
        assert_eq!(backend.stdout_str(), "value: 0x0\n");

        // rgpm size 4 writes low 4 bytes into zeroed aligned stack slot -> upper bytes stay 0.
        backend.clear_trace();
        backend.phys_read_payload = vec![0x78, 0x56, 0x34, 0x12, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(process_with(&mut backend, "rgpm 0x2000 0b100"), 0);
        assert_eq!(backend.stdout_str(), "value: 0x12345678\n");

        // rgpm size 8 reads full 64-bit value.
        backend.clear_trace();
        backend.phys_read_payload = 0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes().to_vec();
        assert_eq!(process_with(&mut backend, "rgpm 0x3000 0x8"), 0);
        assert_eq!(backend.stdout_str(), "value: 0xdeadbeefcafebabe\n");

        // rgpm when translate_va returns 0 must NOT invoke phys_copy.
        backend.clear_trace();
        backend.translate_va_result = Some(0);
        assert_eq!(process_with(&mut backend, "rgpm 0x3000 8"), 0);
        assert_eq!(backend.stdout_str(), "failed to read\n");
        assert!(
            !backend
                .events
                .iter()
                .any(|e| matches!(e, Event::PhysCopy { .. }))
        );
        backend.translate_va_result = None;

        // rgpm when phys_copy returns false logs "failed to read".
        backend.clear_trace();
        backend.phys_copy_ok = false;
        assert_eq!(process_with(&mut backend, "rgpm 0x3000 8"), 0);
        assert_eq!(backend.stdout_str(), "failed to read\n");
        backend.phys_copy_ok = true;

        // wgpm writes exact little-endian bytes from aligned stack slot.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "WgPm 0x4000 0x11223344 4"), 0);
        assert_eq!(backend.stdout_str(), "success in write\n");
        assert_eq!(backend.captured_write_bytes, vec![0x44, 0x33, 0x22, 0x11]);

        backend.clear_trace();
        backend.translate_va_result = Some(0);
        assert_eq!(process_with(&mut backend, "wgpm 0x4000 0x1 1"), 0);
        assert_eq!(backend.stdout_str(), "failed to write\n");
        assert!(
            !backend
                .events
                .iter()
                .any(|e| matches!(e, Event::PhysCopy { .. }))
        );
        backend.translate_va_result = None;

        backend.clear_trace();
        backend.phys_copy_ok = false;
        assert_eq!(process_with(&mut backend, "wgpm 0x4000 0x1 1"), 0);
        assert_eq!(backend.stdout_str(), "failed to write\n");
        backend.phys_copy_ok = true;

        // rgvm reads via virt_copy(src_cr3, src_va, curr_cr3, dest_va, size).
        backend.clear_trace();
        backend.virt_read_payload = vec![0xEF, 0xBE, 0xAD, 0xDE];
        assert_eq!(
            process_with(&mut backend, "RgVm ntoskrnl.exe!NtClose 0x5555000 0o4"),
            0
        );
        assert_eq!(backend.stdout_str(), "value: 0xdeadbeef\n");
        assert!(backend.events.iter().any(|e| matches!(
            e,
            Event::VirtCopy {
                src_cr3: 0x555_5000,
                src_va: 0xFFFF_F800_0100_1110,
                dst_cr3: 0x0000_0001_2345_6000,
                size: 4,
                ..
            }
        )));

        backend.clear_trace();
        backend.virt_copy_ok = false;
        assert_eq!(process_with(&mut backend, "rgvm 0x1000 0x5555000 8"), 0);
        assert_eq!(backend.stdout_str(), "failed to read\n");
        backend.virt_copy_ok = true;

        // wgvm writes exact bytes and uses distinct "at given address" messages.
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                "wGvM ntoskrnl.exe 0x6666000 0x0102030405060708 8"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in write at given address\n");
        assert_eq!(
            backend.captured_write_bytes,
            vec![0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert!(backend.events.iter().any(|e| matches!(
            e,
            Event::VirtCopy {
                src_cr3: 0x0000_0001_2345_6000,
                dst_cr3: 0x666_6000,
                dst_va: 0xFFFF_F800_0100_0000,
                size: 8,
                ..
            }
        )));

        backend.clear_trace();
        backend.virt_copy_ok = false;
        assert_eq!(process_with(&mut backend, "wgvm 0x1000 0x6666000 0x99 1"), 0);
        assert_eq!(backend.stdout_str(), "failed to write at given address\n");
    }

    #[test]
    fn cgpm_cgvm_argument_order_swap_and_gvat_hgpp_hfpc() {
        let mut backend = MockBackend::new();

        // cgpm CLI order is (dst, src, size) -> hypercall order is phys_copy(src, dst, size).
        assert_eq!(process_with(&mut backend, "cGpM 0xAAA000 0xBBB000 0x2000"), 0);
        assert_eq!(backend.stdout_str(), "success in copy\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::PhysCopy {
                    src: 0xBBB000,
                    dst: 0xAAA000,
                    size: 0x2000,
                },
            ]
        );

        backend.clear_trace();
        backend.phys_copy_ok = false;
        assert_eq!(process_with(&mut backend, "cgpm 0x1000 0x2000 16"), 0);
        assert_eq!(backend.stdout_str(), "failed to copy\n");
        backend.phys_copy_ok = true;

        // cgvm CLI order is (dst_va, dst_cr3, src_va, src_cr3, size)
        // -> hypercall order is virt_copy(src_cr3, src_va, dst_cr3, dst_va, size).
        backend.clear_trace();
        assert_eq!(
            process_with(
                &mut backend,
                "CGVM hal.dll 0xD000 ntoskrnl.exe!NtClose CURRENT_CR3 0x400"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in copy\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::VirtCopy {
                    src_cr3: 0x0000_0001_2345_6000,
                    src_va: 0xFFFF_F800_0100_1110,
                    dst_cr3: 0xD000,
                    dst_va: 0xFFFF_F800_0200_0000,
                    size: 0x400,
                },
            ]
        );

        backend.clear_trace();
        backend.virt_copy_ok = false;
        assert_eq!(process_with(&mut backend, "cgvm 1 2 3 4 5"), 0);
        assert_eq!(backend.stdout_str(), "failed to copy\n");
        backend.virt_copy_ok = true;

        // gvat calls translate_va(cr3, va) and prints lowercase hex.
        backend.clear_trace();
        backend.translate_va_result = Some(0x0000_0001_ABCD_E000);
        assert_eq!(
            process_with(&mut backend, "GVAT ntoskrnl.exe!NtClose current_cr3"),
            0
        );
        assert_eq!(backend.stdout_str(), "physical address: 0x1abcde000\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::TranslateVa {
                    cr3: 0x0000_0001_2345_6000,
                    va: 0xFFFF_F800_0100_1110,
                },
            ]
        );

        // hgpp
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "HgPp 0x77000"), 0);
        assert_eq!(backend.stdout_str(), "success in hiding page\n");
        assert_eq!(
            backend.events,
            vec![Event::ParseModules, Event::HidePage { pa: 0x77000 }]
        );

        backend.clear_trace();
        backend.hide_page_ok = false;
        assert_eq!(process_with(&mut backend, "hgpp 0x77000"), 0);
        assert_eq!(backend.stdout_str(), "failed to hide page\n");
        backend.hide_page_ok = true;

        // hfpc divides rem_heap_size by PAGE_SIZE (4096).
        backend.clear_trace();
        backend.rem_heap_bytes = 123 * 4096 + 512;
        assert_eq!(process_with(&mut backend, "HfPc"), 0);
        assert_eq!(backend.stdout_str(), "heap free page count: 123\n");
        assert_eq!(backend.events, vec![Event::ParseModules, Event::RemHeapSize]);
    }

    #[test]
    fn akh_lazy_init_options_script_precedence_and_rkh() {
        let mut backend = MockBackend::new();

        // Lazy hook init failure logs exact message, returns 1, and skips hook_install.
        backend.ensure_hooks_ok = false;
        assert_eq!(process_with(&mut backend, "akh ntoskrnl.exe!NtClose --monitor"), 1);
        assert_eq!(
            backend.stdout_str(),
            "akh: hook subsystem initialization failed\n"
        );
        assert_eq!(
            backend.events,
            vec![Event::ParseModules, Event::EnsureHooksInit]
        );

        // Parse errors on akh return 1 without triggering ensure_hooks_init.
        for bad in [
            "akh",
            "akh 0x1000 --asmbytes 0x100",
            "akh 0x1000 --asmbytes",
            "akh 0x1000 --asmbytes --monitor",
            "akh 0x1000 --bogus",
            "akh 0x1000 --monitor=maybe",
            "akh 0x1000 0x2000",
        ] {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, bad), 1, "bad={bad}");
            assert_eq!(backend.events, vec![Event::ParseModules], "bad={bad}");
        }

        // Full akh with case-insensitive flags, mixed-radix byte lists, repeated --asmbytes,
        // real script::compile with case-sensitive limp, and --monitor.
        backend.clear_trace();
        backend.ensure_hooks_ok = true;
        backend.use_real_script_compile = true;
        assert_eq!(
            process_with(
                &mut backend,
                "AKH NTOSKRNL.EXE!ntclose --ASMBYTES 0xE8 0b10010000 --asmbytes 0o303 --POST_ORIGINAL_ASMBYTES 204 0X90 --SCRIPT_TEXT \"limp rax, ntoskrnl.exe!NtClose\nnop\" --MONITOR"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in hook\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::EnsureHooksInit,
                Event::ScriptCompile {
                    src: "limp rax, ntoskrnl.exe!NtClose\nnop".to_string(),
                },
                Event::HookInstall {
                    target_va: 0xFFFF_F800_0100_1110,
                    pre: vec![
                        0xE8, 0x90, 0xC3, // --asmbytes
                        0x48, 0xB8, 0x10, 0x11, 0x00, 0x01, 0x00, 0xF8, 0xFF, 0xFF, // mov rax, NtClose
                        0x90, // nop
                    ],
                    post: vec![0xCC, 0x90],
                    monitor: true,
                },
            ]
        );

        // --script_text takes precedence over --script_file; unquoted multi-token joins with space.
        backend.clear_trace();
        backend.use_real_script_compile = false;
        backend.mock_script_bytes = vec![0x90];
        backend.mock_script_file_bytes = vec![0xCC];
        assert_eq!(
            process_with(
                &mut backend,
                r"akh --monitor=false 0x1234 --script_text mov rax, 1 --script_file C:\hook.asm"
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "success in hook\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::EnsureHooksInit,
                Event::ScriptCompile {
                    src: "mov rax, 1".to_string(),
                },
                Event::HookInstall {
                    target_va: 0x1234,
                    pre: vec![0x90],
                    post: vec![],
                    monitor: false,
                },
            ]
        );

        // --script_file runs when --script_text is absent, and failed hook_install logs error.
        backend.clear_trace();
        backend.hook_install_ok = false;
        assert_eq!(
            process_with(
                &mut backend,
                r#"akh --script_file="C:\my hooks\test.asm" -- 0x5678"#
            ),
            0
        );
        assert_eq!(backend.stdout_str(), "failed to hook\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::EnsureHooksInit,
                Event::ScriptCompileFile {
                    path: PathBuf::from(r"C:\my hooks\test.asm"),
                },
                Event::HookInstall {
                    target_va: 0x5678,
                    pre: vec![0xCC],
                    post: vec![],
                    monitor: false,
                },
            ]
        );

        // rkh resolves TREQ case-insensitively and reports success / failure.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "RkH NTOSKRNL.EXE!NtClose"), 0);
        assert_eq!(backend.stdout_str(), "success in hook removal\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::HookRemove {
                    target_va: 0xFFFF_F800_0100_1110,
                },
            ]
        );

        backend.clear_trace();
        backend.hook_remove_ok = false;
        assert_eq!(process_with(&mut backend, "rkh 0x1000"), 0);
        assert_eq!(backend.stdout_str(), "failed to remove hook\n");
    }

    #[test]
    fn fl_zeroed_ring_buffer_empty_and_rcx_recovery_golden() {
        let mut backend = MockBackend::new();

        // Empty log ring prints "no logs".
        assert_eq!(process_with(&mut backend, "FL"), 0);
        assert_eq!(backend.stdout_str(), "no logs\n");
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::FlushLogs { len: RING_CAPACITY },
            ]
        );

        // Populated log entries recover rcx from stack_data[0] and print stack_data[1..=4].
        backend.clear_trace();
        let e0 = LogEntry {
            regs: GuestRegs {
                rax: 0x0000_0000_0000_0001,
                rcx: 0xDEAD_DEAD_DEAD_DEAD, // clobbered by monitor stub; must be replaced by stack_data[0]
                rdx: 0x0000_0000_0000_0003,
                rbx: 0x0000_0000_0000_0002,
                rsp: 0xFFFF_F800_0000_0007,
                rbp: 0xFFFF_F800_0000_0006,
                rsi: 0x0000_0000_0000_0004,
                rdi: 0x0000_0000_0000_0005,
                r8: 0x0000_0000_0000_0008,
                r9: 0x0000_0000_0000_0009,
                r10: 0x0000_0000_0000_000A,
                r11: 0x0000_0000_0000_000B,
                r12: 0x0000_0000_0000_000C,
                r13: 0x0000_0000_0000_000D,
                r14: 0x0000_0000_0000_000E,
                r15: 0x0000_0000_0000_000F,
            },
            rip: 0xFFFF_F800_0100_1110,
            cr3: 0x0000_0001_2345_6000,
            stack_data: [
                0x1111_2222_3333_4444, // real rcx
                0xAAAA_0000_0000_0001,
                0xBBBB_0000_0000_0002,
                0xCCCC_0000_0000_0003,
                0xDDDD_0000_0000_0004,
            ],
        };
        let e1 = LogEntry {
            regs: GuestRegs {
                rcx: 0x9999_9999_9999_9999,
                ..GuestRegs::default()
            },
            rip: 0x1234,
            cr3: 0x5678,
            stack_data: [0x42, 0x1, 0x2, 0x3, 0x4],
        };
        backend.queued_logs = vec![e0, e1];

        assert_eq!(process_with(&mut backend, "fl"), 0);

        let expected = concat!(
            "flushed 2 log(s)\n",
            "[0] rip=0xFFFFF80001001110 cr3=0x0000000123456000\n",
            "  rax=0x0000000000000001  rbx=0x0000000000000002  rcx=0x1111222233334444  rdx=0x0000000000000003\n",
            "  rsi=0x0000000000000004  rdi=0x0000000000000005  rbp=0xFFFFF80000000006  rsp=0xFFFFF80000000007\n",
            "  r8 =0x0000000000000008  r9 =0x0000000000000009  r10=0x000000000000000A  r11=0x000000000000000B\n",
            "  r12=0x000000000000000C  r13=0x000000000000000D  r14=0x000000000000000E  r15=0x000000000000000F\n",
            "  stack: 0xAAAA000000000001 0xBBBB000000000002 0xCCCC000000000003 0xDDDD000000000004\n",
            "[1] rip=0x0000000000001234 cr3=0x0000000000005678\n",
            "  rax=0x0000000000000000  rbx=0x0000000000000000  rcx=0x0000000000000042  rdx=0x0000000000000000\n",
            "  rsi=0x0000000000000000  rdi=0x0000000000000000  rbp=0x0000000000000000  rsp=0x0000000000000000\n",
            "  r8 =0x0000000000000000  r9 =0x0000000000000000  r10=0x0000000000000000  r11=0x0000000000000000\n",
            "  r12=0x0000000000000000  r13=0x0000000000000000  r14=0x0000000000000000  r15=0x0000000000000000\n",
            "  stack: 0x0000000000000001 0x0000000000000002 0x0000000000000003 0x0000000000000004\n",
        );
        assert_eq!(backend.stdout_str(), expected);
    }

    #[test]
    fn lkm_kme_dkm_case_sensitivity_and_exact_output() {
        let mut backend = MockBackend::new();

        // lkm matches display::format_modules byte-for-byte.
        let expected_lkm = super::display::format_modules(&backend.kernel);
        assert_eq!(process_with(&mut backend, "LkM"), 0);
        assert_eq!(backend.stdout, expected_lkm);

        // kme exact case matches display::format_exports; wrong case prints "module not found".
        backend.clear_trace();
        let expected_kme = super::display::format_exports(&backend.kernel, b"ntoskrnl.exe");
        assert_eq!(process_with(&mut backend, "KmE ntoskrnl.exe"), 0);
        assert_eq!(backend.stdout, expected_kme);

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "kme NTOSKRNL.EXE"), 0);
        assert_eq!(backend.stdout_str(), "module not found\n");

        // Present module with empty exports emits nothing.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "kme hal.dll"), 0);
        assert!(backend.stdout.is_empty());

        // dkm exact case constructs "<out_dir>\\dump_<name>" and invokes dump_to_disk.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"DkM ntoskrnl.exe C:\dumps"), 0);
        assert_eq!(
            backend.stdout_str(),
            "dumped to 'C:\\dumps\\dump_ntoskrnl.exe'\n"
        );
        assert_eq!(
            backend.events,
            vec![
                Event::ParseModules,
                Event::DumpToDisk {
                    path: PathBuf::from(r"C:\dumps\dump_ntoskrnl.exe"),
                    mod_va: 0xFFFF_F800_0100_0000,
                },
            ]
        );

        // dkm write failure reports failed path.
        backend.clear_trace();
        backend.dump_ok = false;
        assert_eq!(process_with(&mut backend, r#"dkm hal.dll "C:\my dumps""#), 0);
        assert_eq!(
            backend.stdout_str(),
            "failed to dump to 'C:\\my dumps\\dump_hal.dll'\n"
        );
        backend.dump_ok = true;

        // dkm case-sensitive miss does NOT call dump_to_disk.
        backend.clear_trace();
        assert_eq!(process_with(&mut backend, r"dkm NTOSKRNL.EXE C:\dumps"), 0);
        assert_eq!(backend.stdout_str(), "module not found\n");
        assert_eq!(backend.events, vec![Event::ParseModules]);
    }

    #[test]
    fn repl_prompt_flush_untrimmed_exit_and_eof() {
        let mut backend = MockBackend::new();

        // Exact untrimmed "exit" terminates immediately without calling parse_modules.
        let mut exact_exit = Cursor::new(b"exit\nhfpc\n".as_slice());
        run_with(&mut exact_exit, &mut backend);
        assert_eq!(backend.stdout_str(), "> ");
        assert_eq!(backend.events, vec![Event::FlushStdout]);

        // CRLF "exit\r\n" also terminates immediately.
        backend.clear_trace();
        let mut crlf_exit = Cursor::new(b"exit\r\n".as_slice());
        run_with(&mut crlf_exit, &mut backend);
        assert_eq!(backend.stdout_str(), "> ");
        assert_eq!(backend.events, vec![Event::FlushStdout]);

        // Case-mismatched and padded variants MUST NOT terminate the REPL.
        backend.clear_trace();
        let mut non_exits = Cursor::new(b"EXIT\n exit \nexit \n\nhfpc\nexit\n".as_slice());
        run_with(&mut non_exits, &mut backend);
        assert_eq!(
            backend.stdout_str(),
            concat!(
                "> unknown subcommand: 'EXIT'\n",
                "> unknown subcommand: 'exit'\n",
                "> unknown subcommand: 'exit'\n",
                "> > heap free page count: 42\n",
                "> ",
            )
        );
        let flush_count = backend
            .events
            .iter()
            .filter(|e| matches!(e, Event::FlushStdout))
            .count();
        assert_eq!(flush_count, 6);

        // Clean EOF terminates after printing prompt and flushing.
        backend.clear_trace();
        let mut eof = Cursor::new(b"".as_slice());
        run_with(&mut eof, &mut backend);
        assert_eq!(backend.stdout_str(), "> ");
        assert_eq!(backend.events, vec![Event::FlushStdout]);
    }

    #[test]
    fn bridge_framing_errors_exit_eof_read_error_and_panic_recovery() {
        let mut backend = MockBackend::new();

        // 1. Mixed stream: unframed missing-TAB, unframed bad-ID, valid hfpc, framed empty-command
        //    (status 64), failed akh init (status 1), framed exit (stops before trailing command).
        backend.ensure_hooks_ok = false;
        let stream = concat!(
            "no_tab\n",
            "bad id\thfpc\n",
            "req_1\thfpc\n",
            "req_2\t\n",
            "req_3\takh 0x1000\n",
            "req_bye\texit\n",
            "req_never\thfpc\n",
        );
        let mut reader = Cursor::new(stream.as_bytes());
        let rc = run_bridge_with(&mut reader, &mut backend);
        assert_eq!(rc, 0);
        assert_eq!(
            backend.stdout_str(),
            concat!(
                "@hyperrev:error:expected <id> TAB <commandline> size=6 max_command=16384\n",
                "@hyperrev:error:id must match [A-Za-z0-9_-]{1,64} size=11 command_size=4 max_command=16384\n",
                "@hyperrev:begin:req_1\n",
                "heap free page count: 42\n",
                "@hyperrev:end:req_1:0\n",
                "@hyperrev:begin:req_2\n",
                "@hyperrev:error:command is empty size=6 command_size=0 max_command=16384\n",
                "@hyperrev:end:req_2:64\n",
                "@hyperrev:begin:req_3\n",
                "akh: hook subsystem initialization failed\n",
                "@hyperrev:end:req_3:1\n",
                "@hyperrev:begin:req_bye\n",
                "@hyperrev:end:req_bye:0\n",
            )
        );
        // Trailing request after `exit` was never consumed.
        let mut trailing = String::new();
        reader.read_to_string(&mut trailing).unwrap();
        assert_eq!(trailing, "req_never\thfpc\n");

        // 2. Clean EOF returns 0 with no output.
        backend.clear_trace();
        let mut empty = Cursor::new(&b""[..]);
        assert_eq!(run_bridge_with(&mut empty, &mut backend), 0);
        assert!(backend.stdout.is_empty());

        // 3. Stdin read error (including after partial bytes) returns exact exit code 74 and flushes.
        backend.clear_trace();
        let mut err_reader = ScriptedReader::new([
            ReaderAction::Bytes(b"partial_id\thf".to_vec()),
            ReaderAction::Err(ErrorKind::BrokenPipe),
        ]);
        assert_eq!(run_bridge_with(&mut err_reader, &mut backend), 74);
        assert_eq!(backend.stdout_str(), "bridge: stdin read failed\n");
        assert_eq!(backend.events, vec![Event::FlushAll]);

        // 4. Panic during command execution is caught, emits end status 1, and continues.
        backend.clear_trace();
        backend.panic_on_hide_page = Some("injected command failure");
        let mut panic_cmd_reader = Cursor::new(b"p1\thgpp 0x1000\np2\thfpc\n".as_slice());
        assert_eq!(run_bridge_with(&mut panic_cmd_reader, &mut backend), 0);
        assert_eq!(
            backend.stdout_str(),
            concat!(
                "@hyperrev:begin:p1\n",
                "bridge: command failed: injected command failure\n",
                "@hyperrev:end:p1:1\n",
                "@hyperrev:begin:p2\n",
                "heap free page count: 42\n",
                "@hyperrev:end:p2:0\n",
            )
        );

        // 5. Panic inside transport reader is caught, logs transport failed, flushes, returns 1.
        backend.clear_trace();
        let mut panic_transport =
            ScriptedReader::new([ReaderAction::Panic("injected transport boom")]);
        assert_eq!(run_bridge_with(&mut panic_transport, &mut backend), 1);
        assert_eq!(
            backend.stdout_str(),
            "bridge: transport failed: injected transport boom\n"
        );
        assert_eq!(backend.events, vec![Event::FlushAll]);
    }

    #[test]
    fn parse_treq_u64_resolves_case_colliding_aliases_deterministically() {
        // ASCII byte ordering: b"Foo" (0x46..) < b"fOo" (0x66, 0x4F..) < b"foo" (0x66, 0x6F..).
        let orders: [[(&[u8], u64); 3]; 6] = [
            [(b"Foo", 0x1000), (b"fOo", 0x3000), (b"foo", 0x2000)],
            [(b"Foo", 0x1000), (b"foo", 0x2000), (b"fOo", 0x3000)],
            [(b"fOo", 0x3000), (b"Foo", 0x1000), (b"foo", 0x2000)],
            [(b"fOo", 0x3000), (b"foo", 0x2000), (b"Foo", 0x1000)],
            [(b"foo", 0x2000), (b"Foo", 0x1000), (b"fOo", 0x3000)],
            [(b"foo", 0x2000), (b"fOo", 0x3000), (b"Foo", 0x1000)],
        ];

        // Construct many independent HashMaps (distinct RandomState seeds and bucket layouts)
        // across all 6 insertion permutations to prove resolution never depends on hash order.
        for round in 0..16usize {
            for entries in &orders {
                let mut aliases = super::alias::AliasMap::new();
                for pad in 0..round {
                    aliases.insert(format!("pad_{pad}").into_bytes(), 0x9000 + pad as u64);
                }
                for &(k, v) in entries {
                    aliases.insert(k.to_vec(), v);
                }

                // Exact matches always win.
                assert_eq!(super::parse_treq_u64("Foo", &aliases), Some(0x1000));
                assert_eq!(super::parse_treq_u64("foo", &aliases), Some(0x2000));
                assert_eq!(super::parse_treq_u64("fOo", &aliases), Some(0x3000));

                // Case-mismatched queries deterministically pick lexicographically smallest key
                // (`b"Foo"` -> `0x1000`), regardless of HashMap seed or insertion order.
                assert_eq!(super::parse_treq_u64("FOO", &aliases), Some(0x1000));
                assert_eq!(super::parse_treq_u64("FoO", &aliases), Some(0x1000));
                assert_eq!(super::parse_treq_u64("foO", &aliases), Some(0x1000));
            }
        }

        // End-to-end command dispatch via `gva` on ASCII-case-colliding exports.
        let mut backend = MockBackend::new();
        let ntos = backend
            .kernel
            .modules_list
            .get_mut(b"ntoskrnl.exe".as_slice())
            .expect("mock ntoskrnl");
        ntos.exports.insert(b"Sym".to_vec(), 0xFFFF_F800_0000_1111);
        ntos.exports.insert(b"sym".to_vec(), 0xFFFF_F800_0000_2222);
        ntos.exports.insert(b"sYm".to_vec(), 0xFFFF_F800_0000_3333);

        // Exact match wins for each exact spelling.
        assert_eq!(process_with(&mut backend, "gva ntoskrnl.exe!sym"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80000002222\n");

        backend.clear_trace();
        assert_eq!(process_with(&mut backend, "gva ntoskrnl.exe!sYm"), 0);
        assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80000003333\n");

        // Case-mismatched query deterministically resolves to `ntoskrnl.exe!Sym` (smallest key).
        for _ in 0..8 {
            backend.clear_trace();
            assert_eq!(process_with(&mut backend, "gva NTOSKRNL.EXE!SYM"), 0);
            assert_eq!(backend.stdout_str(), "alias value: 0xFFFFF80000001111\n");
        }
    }
}
