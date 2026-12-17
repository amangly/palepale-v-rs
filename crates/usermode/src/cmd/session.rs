//! Pure argument parsers and output formatters for target-process session CLI commands.

use windows_sys::Win32::System::Memory::{
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
};

use crate::nt::thread::INFINITE;
use crate::sys::session::{
    DEFAULT_INVOKE_TIMEOUT_MS, InvokeMode, MapImageOptions, UnmapImageOptions, UnmapTarget,
};

use super::alias::AliasMap;
use super::{is_help_flag, parse_treq_u64, parse_u64_radix};

/// Upper bound on CLI memory read/write transfer sizes (64 MiB) to guard against accidental OOM.
pub const MAX_CLI_MEM_OP_SIZE: usize = 64 * 1024 * 1024;

/// Target specifier for `sopen` (numeric PID or executable name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOpenTarget {
    Pid(u32),
    Name(String),
}

/// Payload source for `swrite`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionWriteSource {
    Hex(Vec<u8>),
    File(String),
}

/// Listing category for `slist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionListKind {
    All,
    Sessions,
    Allocs,
    Modules,
    Loaded,
    Mapped,
}

/// Target specifier for `sunmap` (exact remote base address or case-insensitive basename/path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionUnmapTarget {
    Base(u64),
    Name(String),
}

impl SessionUnmapTarget {
    /// Borrows this owned CLI selector as a [`UnmapTarget`] for [`crate::sys::session::TargetSession::unmap_image`].
    #[inline]
    pub fn as_unmap_target(&self) -> UnmapTarget<'_> {
        match self {
            Self::Base(base) => UnmapTarget::Base(*base),
            Self::Name(name) => UnmapTarget::Name(name.as_str()),
        }
    }
}

/// Parses a Win32 page-protection specification (symbolic shorthand, `PAGE_*` name, or numeric
/// radix literal).
pub fn parse_page_protect(token: &str) -> Result<u32, String> {
    if token.eq_ignore_ascii_case("noaccess")
        || token.eq_ignore_ascii_case("none")
        || token == "---"
        || token.eq_ignore_ascii_case("page_noaccess")
    {
        return Ok(PAGE_NOACCESS);
    }
    if token.eq_ignore_ascii_case("r")
        || token.eq_ignore_ascii_case("ro")
        || token.eq_ignore_ascii_case("r--")
        || token.eq_ignore_ascii_case("readonly")
        || token.eq_ignore_ascii_case("page_readonly")
    {
        return Ok(PAGE_READONLY);
    }
    if token.eq_ignore_ascii_case("rw")
        || token.eq_ignore_ascii_case("rw-")
        || token.eq_ignore_ascii_case("readwrite")
        || token.eq_ignore_ascii_case("page_readwrite")
    {
        return Ok(PAGE_READWRITE);
    }
    if token.eq_ignore_ascii_case("wc")
        || token.eq_ignore_ascii_case("writecopy")
        || token.eq_ignore_ascii_case("page_writecopy")
    {
        return Ok(PAGE_WRITECOPY);
    }
    if token.eq_ignore_ascii_case("x")
        || token.eq_ignore_ascii_case("--x")
        || token.eq_ignore_ascii_case("execute")
        || token.eq_ignore_ascii_case("page_execute")
    {
        return Ok(PAGE_EXECUTE);
    }
    if token.eq_ignore_ascii_case("rx")
        || token.eq_ignore_ascii_case("r-x")
        || token.eq_ignore_ascii_case("execute_read")
        || token.eq_ignore_ascii_case("page_execute_read")
    {
        return Ok(PAGE_EXECUTE_READ);
    }
    if token.eq_ignore_ascii_case("rwx")
        || token.eq_ignore_ascii_case("execute_readwrite")
        || token.eq_ignore_ascii_case("page_execute_readwrite")
    {
        return Ok(PAGE_EXECUTE_READWRITE);
    }
    if token.eq_ignore_ascii_case("ewc")
        || token.eq_ignore_ascii_case("execute_writecopy")
        || token.eq_ignore_ascii_case("page_execute_writecopy")
    {
        return Ok(PAGE_EXECUTE_WRITECOPY);
    }

    if let Some(val) = parse_u64_radix(token)
        && let Ok(flags) = u32::try_from(val)
        && flags != 0
    {
        return Ok(flags);
    }

    Err(format!(
        "invalid page protection: '{token}' (expected noaccess|r|ro|rw|wc|x|rx|rwx|ewc or nonzero Win32 PAGE_* value)"
    ))
}

/// Formats Win32 page protection flags with a symbolic label when recognized.
pub fn format_page_protect(protect: u32) -> String {
    match protect {
        PAGE_NOACCESS => format!("noaccess (0x{protect:02x})"),
        PAGE_READONLY => format!("ro (0x{protect:02x})"),
        PAGE_READWRITE => format!("rw (0x{protect:02x})"),
        PAGE_WRITECOPY => format!("wc (0x{protect:02x})"),
        PAGE_EXECUTE => format!("x (0x{protect:02x})"),
        PAGE_EXECUTE_READ => format!("rx (0x{protect:02x})"),
        PAGE_EXECUTE_READWRITE => format!("rwx (0x{protect:02x})"),
        PAGE_EXECUTE_WRITECOPY => format!("ewc (0x{protect:02x})"),
        other => format!("0x{other:02x}"),
    }
}

/// Decodes one or more hex tokens into raw bytes.
///
/// Accepts continuous hex (`4883ec20c3` or `0x4883ec20c3`), whitespace-separated bytes
/// (`48 83 ec 20 c3` or `0x48 0x83 0xEC`), and single-nibble `0x`-prefixed byte literals (`0x5`).
pub fn parse_hex_bytes(tokens: &[&str]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for &tok in tokens {
        for piece in tok.split_ascii_whitespace() {
            let (has_prefix, digits) = if let Some(d) =
                piece.strip_prefix("0x").or_else(|| piece.strip_prefix("0X"))
            {
                (true, d)
            } else {
                (false, piece)
            };

            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid hex byte token: '{piece}'"));
            }

            if digits.len() == 1 && has_prefix {
                let byte = u8::from_str_radix(digits, 16)
                    .map_err(|_| format!("invalid hex byte token: '{piece}'"))?;
                if out.len() >= MAX_CLI_MEM_OP_SIZE {
                    return Err(format!(
                        "hex payload exceeds maximum size of {MAX_CLI_MEM_OP_SIZE} bytes"
                    ));
                }
                out.push(byte);
                continue;
            }

            if !digits.len().is_multiple_of(2) {
                return Err(format!(
                    "odd number of hex digits in '{piece}' (expected whole bytes)"
                ));
            }

            let byte_count = digits.len() / 2;
            if out.len().saturating_add(byte_count) > MAX_CLI_MEM_OP_SIZE {
                return Err(format!(
                    "hex payload exceeds maximum size of {MAX_CLI_MEM_OP_SIZE} bytes"
                ));
            }

            let (pairs, _) = digits.as_bytes().as_chunks::<2>();
            for pair in pairs {
                let pair_str = core::str::from_utf8(pair)
                    .map_err(|_| format!("invalid hex byte token: '{piece}'"))?;
                let byte = u8::from_str_radix(pair_str, 16)
                    .map_err(|_| format!("invalid hex byte token: '{piece}'"))?;
                out.push(byte);
            }
        }
    }

    if out.is_empty() {
        return Err("hex payload is empty".to_string());
    }
    Ok(out)
}

/// Formats `data` as 16-byte canonical hex rows prefixed with each row's virtual address.
pub fn format_hex_dump(base_addr: u64, data: &[u8]) -> Vec<String> {
    let mut lines = Vec::with_capacity(data.len().div_ceil(16));
    for (idx, chunk) in data.chunks(16).enumerate() {
        let row_addr = base_addr.wrapping_add((idx * 16) as u64);
        let mut line = String::with_capacity(20 + chunk.len() * 3);
        let _ = core::fmt::Write::write_fmt(&mut line, format_args!("0x{row_addr:016x}:"));
        for &b in chunk {
            let _ = core::fmt::Write::write_fmt(&mut line, format_args!(" {b:02x}"));
        }
        lines.push(line);
    }
    lines
}

/// Formats `data` as a single contiguous lowercase hexadecimal string.
pub fn format_hex_compact(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len().saturating_mul(2));
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xF) as usize] as char);
    }
    out
}

pub fn parse_list_kind(token: &str) -> Option<SessionListKind> {
    if token.eq_ignore_ascii_case("all") {
        Some(SessionListKind::All)
    } else if token.eq_ignore_ascii_case("session") || token.eq_ignore_ascii_case("sessions") {
        Some(SessionListKind::Sessions)
    } else if token.eq_ignore_ascii_case("alloc")
        || token.eq_ignore_ascii_case("allocs")
        || token.eq_ignore_ascii_case("allocation")
        || token.eq_ignore_ascii_case("allocations")
        || token.eq_ignore_ascii_case("region")
        || token.eq_ignore_ascii_case("regions")
    {
        Some(SessionListKind::Allocs)
    } else if token.eq_ignore_ascii_case("mod")
        || token.eq_ignore_ascii_case("mods")
        || token.eq_ignore_ascii_case("module")
        || token.eq_ignore_ascii_case("modules")
    {
        Some(SessionListKind::Modules)
    } else if token.eq_ignore_ascii_case("loaded") || token.eq_ignore_ascii_case("dlls") {
        Some(SessionListKind::Loaded)
    } else if token.eq_ignore_ascii_case("mapped")
        || token.eq_ignore_ascii_case("maps")
        || token.eq_ignore_ascii_case("map")
        || token.eq_ignore_ascii_case("images")
    {
        Some(SessionListKind::Mapped)
    } else {
        None
    }
}

fn take_opt_value<'a>(
    sub: &str,
    opt_label: &str,
    inline: Option<&'a str>,
    args: &'a [String],
    idx: &mut usize,
) -> Result<&'a str, String> {
    if let Some(v) = inline {
        *idx += 1;
        Ok(v)
    } else if *idx + 1 < args.len() {
        let v = args[*idx + 1].as_str();
        *idx += 2;
        Ok(v)
    } else {
        Err(format!("{sub}: option {opt_label} requires a value"))
    }
}

fn is_option_like(tok: &str) -> bool {
    tok.starts_with("--")
        || (tok.starts_with('-') && tok.len() > 1 && !tok.as_bytes()[1].is_ascii_digit())
}

/// Parses `sopen <pid|process_name>` or `sopen --name <process_name>`.
/// Returns `Ok(None)` when `-h`/`--help` is encountered.
pub(super) fn parse_sopen(args: &[String]) -> Result<Option<SessionOpenTarget>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut explicit_name: Option<String> = None;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("name") {
                    if explicit_name.is_some() {
                        return Err("sopen: duplicate --name option".to_string());
                    }
                    let val = take_opt_value("sopen", "--name", inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("sopen: --name value cannot be empty".to_string());
                    }
                    explicit_name = Some(val.to_string());
                    continue;
                }
                return Err(format!("sopen: unknown option: '{tok}'"));
            }
            if is_option_like(tok) {
                return Err(format!("sopen: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if let Some(name) = explicit_name {
        if let Some(extra) = positionals.first() {
            return Err(format!("sopen: unexpected extra argument: '{extra}'"));
        }
        return Ok(Some(SessionOpenTarget::Name(name)));
    }

    if positionals.is_empty() {
        return Err("sopen: missing required argument: <pid|process_name>".to_string());
    }
    if positionals.len() > 1 {
        return Err(format!(
            "sopen: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }

    let raw = positionals[0];
    if raw.is_empty() {
        return Err("sopen: target pid or process name cannot be empty".to_string());
    }
    if raw.starts_with('-') {
        return Err(format!("sopen: invalid pid: '{raw}'"));
    }

    if let Some(val) = parse_u64_radix(raw) {
        let pid = u32::try_from(val)
            .map_err(|_| format!("sopen: pid out of u32 range: '{raw}'"))?;
        Ok(Some(SessionOpenTarget::Pid(pid)))
    } else {
        Ok(Some(SessionOpenTarget::Name(raw.to_string())))
    }
}

/// Parses `smod [module_name] [--refresh|-r]`.
/// Returns `Ok(None)` when `-h`/`--help` is encountered.
pub(super) fn parse_smod(args: &[String]) -> Result<Option<(Option<String>, bool)>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut refresh = false;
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
            if tok.eq_ignore_ascii_case("--refresh") || tok.eq_ignore_ascii_case("-r") {
                refresh = true;
                continue;
            }
            if is_option_like(tok) {
                return Err(format!("smod: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
    }

    if positionals.len() > 1 {
        return Err(format!(
            "smod: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }

    if let Some(&name) = positionals.first() {
        if name.is_empty() {
            return Err("smod: module_name cannot be empty".to_string());
        }
        Ok(Some((Some(name.to_string()), refresh)))
    } else {
        Ok(Some((None, refresh)))
    }
}

/// Parses `sexp <module> <symbol>` or `sexp <module>!<symbol>`.
/// Returns `Ok(None)` when `-h`/`--help` is encountered.
pub(super) fn parse_sexp(args: &[String]) -> Result<Option<(String, String)>, String> {
    let mut positionals: Vec<&str> = Vec::new();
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
            if is_option_like(tok) {
                return Err(format!("sexp: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
    }

    match positionals.as_slice() {
        [] => Err("sexp: missing required arguments: <module> <symbol>".to_string()),
        [combined] => {
            let Some((module, symbol)) = combined.split_once('!') else {
                return Err("sexp: missing required argument: <symbol> (or use <module>!<symbol>)".to_string());
            };
            if module.is_empty() || symbol.is_empty() {
                return Err(format!("sexp: invalid module!symbol specifier: '{combined}'"));
            }
            Ok(Some((module.to_string(), symbol.to_string())))
        }
        [module, symbol] => {
            if module.is_empty() || symbol.is_empty() {
                return Err("sexp: module and symbol names cannot be empty".to_string());
            }
            Ok(Some(((*module).to_string(), (*symbol).to_string())))
        }
        [_, _, extra, ..] => Err(format!("sexp: unexpected extra argument: '{extra}'")),
    }
}

/// Parsed `sread` arguments.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedSread {
    pub addr: u64,
    pub size: usize,
    pub out_path: Option<String>,
    pub compact: bool,
}

/// Parses `sread <address> <size> [--out <path> | --file <path> | -o <path>] [--compact]`.
pub(super) fn parse_sread(
    args: &[String],
    aliases: &AliasMap,
) -> Result<Option<ParsedSread>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut out_path: Option<String> = None;
    let mut compact = false;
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
                return Ok(None);
            }
            if tok.eq_ignore_ascii_case("--compact") || tok.eq_ignore_ascii_case("--hex") {
                compact = true;
                i += 1;
                continue;
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("out") || opt.eq_ignore_ascii_case("file") {
                    if out_path.is_some() {
                        return Err("sread: duplicate output file option".to_string());
                    }
                    let val = take_opt_value("sread", &format!("--{opt}"), inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("sread: output file path cannot be empty".to_string());
                    }
                    out_path = Some(val.to_string());
                    continue;
                }
                return Err(format!("sread: unknown option: '{tok}'"));
            }
            if tok.eq_ignore_ascii_case("-o") || tok.starts_with("-o=") || tok.starts_with("-O=") {
                if out_path.is_some() {
                    return Err("sread: duplicate output file option".to_string());
                }
                let inline = tok.split_once('=').map(|(_, v)| v);
                let val = take_opt_value("sread", "-o", inline, args, &mut i)?;
                if val.is_empty() {
                    return Err("sread: output file path cannot be empty".to_string());
                }
                out_path = Some(val.to_string());
                continue;
            }
            if is_option_like(tok) {
                return Err(format!("sread: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if compact && out_path.is_some() {
        return Err("sread: --compact/--hex cannot be combined with --out/--file".to_string());
    }
    if positionals.len() < 2 {
        return Err(format!(
            "sread: missing required argument(s) (expected 2, got {})",
            positionals.len()
        ));
    }
    if positionals.len() > 2 {
        return Err(format!(
            "sread: unexpected extra argument: '{}'",
            positionals[2]
        ));
    }

    let addr = parse_treq_u64(positionals[0], aliases)
        .ok_or_else(|| format!("sread: invalid address: '{}'", positionals[0]))?;
    let raw_size = parse_u64_radix(positionals[1])
        .ok_or_else(|| format!("sread: invalid size: '{}'", positionals[1]))?;
    if raw_size == 0 {
        return Err("sread: size must be greater than 0".to_string());
    }
    let size = usize::try_from(raw_size)
        .ok()
        .filter(|&n| n <= MAX_CLI_MEM_OP_SIZE)
        .ok_or_else(|| {
            format!("sread: size {raw_size} exceeds maximum of {MAX_CLI_MEM_OP_SIZE} bytes")
        })?;

    Ok(Some(ParsedSread {
        addr,
        size,
        out_path,
        compact,
    }))
}

/// Parses `swrite <address> (--hex <bytes...> | --file <path> | -f <path> | <hex_bytes...>)`.
pub(super) fn parse_swrite(
    args: &[String],
    aliases: &AliasMap,
) -> Result<Option<(u64, SessionWriteSource)>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut hex_opt_tokens: Vec<&str> = Vec::new();
    let mut file_path: Option<String> = None;
    let mut saw_hex_opt = false;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("file") || opt.eq_ignore_ascii_case("in") {
                    if file_path.is_some() {
                        return Err("swrite: duplicate --file option".to_string());
                    }
                    let val = take_opt_value("swrite", &format!("--{opt}"), inline, args, &mut i)?;
                    if val.is_empty() {
                        return Err("swrite: input file path cannot be empty".to_string());
                    }
                    file_path = Some(val.to_string());
                    continue;
                }
                if opt.eq_ignore_ascii_case("hex") {
                    saw_hex_opt = true;
                    if let Some(val) = inline {
                        hex_opt_tokens.push(val);
                        i += 1;
                    } else {
                        i += 1;
                        let start = hex_opt_tokens.len();
                        while i < args.len() {
                            let next = args[i].as_str();
                            if next == "--" || is_help_flag(next) || is_option_like(next) {
                                break;
                            }
                            hex_opt_tokens.push(next);
                            i += 1;
                        }
                        if hex_opt_tokens.len() == start {
                            return Err("swrite: option --hex requires at least one value".to_string());
                        }
                    }
                    continue;
                }
                return Err(format!("swrite: unknown option: '{tok}'"));
            }
            if tok.eq_ignore_ascii_case("-f") || tok.starts_with("-f=") || tok.starts_with("-F=") {
                if file_path.is_some() {
                    return Err("swrite: duplicate --file option".to_string());
                }
                let inline = tok.split_once('=').map(|(_, v)| v);
                let val = take_opt_value("swrite", "-f", inline, args, &mut i)?;
                if val.is_empty() {
                    return Err("swrite: input file path cannot be empty".to_string());
                }
                file_path = Some(val.to_string());
                continue;
            }
            if tok.eq_ignore_ascii_case("-x") || tok.starts_with("-x=") || tok.starts_with("-X=") {
                saw_hex_opt = true;
                if let Some((_, val)) = tok.split_once('=') {
                    hex_opt_tokens.push(val);
                    i += 1;
                } else {
                    i += 1;
                    let start = hex_opt_tokens.len();
                    while i < args.len() {
                        let next = args[i].as_str();
                        if next == "--" || is_help_flag(next) || is_option_like(next) {
                            break;
                        }
                        hex_opt_tokens.push(next);
                        i += 1;
                    }
                    if hex_opt_tokens.len() == start {
                        return Err("swrite: option -x requires at least one value".to_string());
                    }
                }
                continue;
            }
            if is_option_like(tok) {
                return Err(format!("swrite: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err("swrite: missing required argument: <address>".to_string());
    }

    let addr = parse_treq_u64(positionals[0], aliases)
        .ok_or_else(|| format!("swrite: invalid address: '{}'", positionals[0]))?;
    let extra_pos = &positionals[1..];

    if let Some(path) = file_path {
        if saw_hex_opt || !extra_pos.is_empty() {
            return Err("swrite: specify either --file or hex bytes, not both".to_string());
        }
        return Ok(Some((addr, SessionWriteSource::File(path))));
    }

    let mut all_hex = Vec::with_capacity(hex_opt_tokens.len() + extra_pos.len());
    all_hex.extend_from_slice(&hex_opt_tokens);
    all_hex.extend_from_slice(extra_pos);
    if all_hex.is_empty() {
        return Err(
            "swrite: missing payload (provide hex bytes, --hex <bytes>, or --file <path>)"
                .to_string(),
        );
    }

    let bytes = parse_hex_bytes(&all_hex).map_err(|e| format!("swrite: {e}"))?;
    Ok(Some((addr, SessionWriteSource::Hex(bytes))))
}

/// Parses `salloc <size> [protect] [--base <preferred_va>] [--protect <protect>]`.
pub(super) fn parse_salloc(
    args: &[String],
    aliases: &AliasMap,
) -> Result<Option<(u64, usize, u32)>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut preferred_base: Option<u64> = None;
    let mut opt_protect: Option<u32> = None;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("base") {
                    if preferred_base.is_some() {
                        return Err("salloc: duplicate --base option".to_string());
                    }
                    let val = take_opt_value("salloc", "--base", inline, args, &mut i)?;
                    let va = parse_treq_u64(val, aliases)
                        .ok_or_else(|| format!("salloc: invalid --base address: '{val}'"))?;
                    preferred_base = Some(va);
                    continue;
                }
                if opt.eq_ignore_ascii_case("protect") || opt.eq_ignore_ascii_case("prot") {
                    if opt_protect.is_some() {
                        return Err("salloc: duplicate --protect option".to_string());
                    }
                    let val =
                        take_opt_value("salloc", &format!("--{opt}"), inline, args, &mut i)?;
                    let prot = parse_page_protect(val).map_err(|e| format!("salloc: {e}"))?;
                    opt_protect = Some(prot);
                    continue;
                }
                return Err(format!("salloc: unknown option: '{tok}'"));
            }
            if tok.eq_ignore_ascii_case("-p") || tok.starts_with("-p=") || tok.starts_with("-P=") {
                if opt_protect.is_some() {
                    return Err("salloc: duplicate --protect option".to_string());
                }
                let inline = tok.split_once('=').map(|(_, v)| v);
                let val = take_opt_value("salloc", "-p", inline, args, &mut i)?;
                let prot = parse_page_protect(val).map_err(|e| format!("salloc: {e}"))?;
                opt_protect = Some(prot);
                continue;
            }
            if is_option_like(tok) {
                return Err(format!("salloc: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err("salloc: missing required argument: <size>".to_string());
    }
    if positionals.len() > 2 {
        return Err(format!(
            "salloc: unexpected extra argument: '{}'",
            positionals[2]
        ));
    }

    let raw_size = parse_u64_radix(positionals[0])
        .ok_or_else(|| format!("salloc: invalid size: '{}'", positionals[0]))?;
    if raw_size == 0 {
        return Err("salloc: size must be greater than 0".to_string());
    }
    let size = usize::try_from(raw_size)
        .ok()
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or_else(|| format!("salloc: size out of range: '{raw_size}'"))?;

    let protect = match (positionals.get(1).copied(), opt_protect) {
        (Some(_), Some(_)) => {
            return Err("salloc: specify protection positionally or via --protect, not both".to_string());
        }
        (Some(p), None) => parse_page_protect(p).map_err(|e| format!("salloc: {e}"))?,
        (None, Some(p)) => p,
        (None, None) => PAGE_READWRITE,
    };

    Ok(Some((preferred_base.unwrap_or(0), size, protect)))
}

/// Parsed `sprot` arguments.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedSprot {
    pub base: u64,
    pub offset: usize,
    pub len: Option<usize>,
    pub protect: u32,
}

/// Parses `sprot <base> <protect>` or `sprot <base> <offset> <size> <protect>` or
/// `sprot <base> <protect> [--offset <off>] [--size <len>]`.
pub(super) fn parse_sprot(
    args: &[String],
    aliases: &AliasMap,
) -> Result<Option<ParsedSprot>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut opt_offset: Option<usize> = None;
    let mut opt_size: Option<usize> = None;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("offset") {
                    if opt_offset.is_some() {
                        return Err("sprot: duplicate --offset option".to_string());
                    }
                    let val = take_opt_value("sprot", "--offset", inline, args, &mut i)?;
                    let parsed = parse_u64_radix(val)
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or_else(|| format!("sprot: invalid --offset: '{val}'"))?;
                    opt_offset = Some(parsed);
                    continue;
                }
                if opt.eq_ignore_ascii_case("size") || opt.eq_ignore_ascii_case("len") {
                    if opt_size.is_some() {
                        return Err("sprot: duplicate --size option".to_string());
                    }
                    let val =
                        take_opt_value("sprot", &format!("--{opt}"), inline, args, &mut i)?;
                    let parsed = parse_u64_radix(val)
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or_else(|| format!("sprot: invalid --size: '{val}'"))?;
                    if parsed == 0 {
                        return Err("sprot: --size must be greater than 0".to_string());
                    }
                    opt_size = Some(parsed);
                    continue;
                }
                return Err(format!("sprot: unknown option: '{tok}'"));
            }
            if is_option_like(tok) {
                return Err(format!("sprot: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    match positionals.as_slice() {
        [base_tok, prot_tok] => {
            let base = parse_treq_u64(base_tok, aliases)
                .ok_or_else(|| format!("sprot: invalid base address: '{base_tok}'"))?;
            let protect = parse_page_protect(prot_tok).map_err(|e| format!("sprot: {e}"))?;
            Ok(Some(ParsedSprot {
                base,
                offset: opt_offset.unwrap_or(0),
                len: opt_size,
                protect,
            }))
        }
        [base_tok, off_tok, size_tok, prot_tok] => {
            if opt_offset.is_some() || opt_size.is_some() {
                return Err(
                    "sprot: cannot combine positional offset/size with --offset/--size".to_string(),
                );
            }
            let base = parse_treq_u64(base_tok, aliases)
                .ok_or_else(|| format!("sprot: invalid base address: '{base_tok}'"))?;
            let offset = parse_u64_radix(off_tok)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| format!("sprot: invalid offset: '{off_tok}'"))?;
            let len = parse_u64_radix(size_tok)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| format!("sprot: invalid size: '{size_tok}'"))?;
            if len == 0 {
                return Err("sprot: size must be greater than 0".to_string());
            }
            let protect = parse_page_protect(prot_tok).map_err(|e| format!("sprot: {e}"))?;
            Ok(Some(ParsedSprot {
                base,
                offset,
                len: Some(len),
                protect,
            }))
        }
        [] | [_] => Err(
            "sprot: missing required argument(s) (expected <base> <protect> or <base> <offset> <size> <protect>)"
                .to_string(),
        ),
        [_, _, _] => Err(
            "sprot: expected 2 (<base> <protect>) or 4 (<base> <offset> <size> <protect>) positional arguments"
                .to_string(),
        ),
        [_, _, _, _, extra, ..] => Err(format!("sprot: unexpected extra argument: '{extra}'")),
    }
}

/// Parses `sload` / `sunload` `<target> [--timeout <ms>] [--hijack <tid>]`.
pub(super) fn parse_module_invoke(
    sub: &str,
    target_label: &str,
    args: &[String],
) -> Result<Option<(String, InvokeMode, u32)>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut timeout_ms: Option<u32> = None;
    let mut hijack_tid: Option<u32> = None;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("timeout") {
                    if timeout_ms.is_some() {
                        return Err(format!("{sub}: duplicate --timeout option"));
                    }
                    let val = take_opt_value(sub, "--timeout", inline, args, &mut i)?;
                    let ms = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| format!("{sub}: invalid --timeout: '{val}'"))?;
                    if ms == INFINITE {
                        return Err(format!(
                            "{sub}: unbounded timeout (0x{INFINITE:x}) is not allowed"
                        ));
                    }
                    timeout_ms = Some(ms);
                    continue;
                }
                if opt.eq_ignore_ascii_case("hijack") {
                    if hijack_tid.is_some() {
                        return Err(format!("{sub}: duplicate --hijack option"));
                    }
                    let val = take_opt_value(sub, "--hijack", inline, args, &mut i)?;
                    let tid = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&t| t != 0)
                        .ok_or_else(|| format!("{sub}: invalid --hijack thread id: '{val}'"))?;
                    hijack_tid = Some(tid);
                    continue;
                }
                return Err(format!("{sub}: unknown option: '{tok}'"));
            }
            if is_option_like(tok) {
                return Err(format!("{sub}: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err(format!("{sub}: missing required argument: <{target_label}>"));
    }
    if positionals.len() > 1 {
        return Err(format!(
            "{sub}: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }
    if positionals[0].is_empty() {
        return Err(format!("{sub}: {target_label} cannot be empty"));
    }

    let mode = match hijack_tid {
        Some(tid) => InvokeMode::ThreadHijack { tid },
        None => InvokeMode::RemoteThread,
    };

    Ok(Some((
        positionals[0].to_string(),
        mode,
        timeout_ms.unwrap_or(DEFAULT_INVOKE_TIMEOUT_MS),
    )))
}

/// Parsed `smap` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedSmap {
    pub path: String,
    pub opts: MapImageOptions,
}

/// Parses `smap <dll_path> [--base <va>] [--strict-base] [--no-entry] [--timeout <ms>] [--hijack <tid>]`.
/// Returns `Ok(None)` when `-h`/`--help` is encountered before `--`.
pub(super) fn parse_smap(
    args: &[String],
    aliases: &AliasMap,
) -> Result<Option<ParsedSmap>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut preferred_base: Option<u64> = None;
    let mut strict_base = false;
    let mut run_entry = true;
    let mut timeout_ms: Option<u32> = None;
    let mut hijack_tid: Option<u32> = None;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("base") {
                    if preferred_base.is_some() {
                        return Err("smap: duplicate --base option".to_string());
                    }
                    let val = take_opt_value("smap", "--base", inline, args, &mut i)?;
                    let va = parse_treq_u64(val, aliases)
                        .ok_or_else(|| format!("smap: invalid --base address: '{val}'"))?;
                    preferred_base = Some(va);
                    continue;
                }
                if opt.eq_ignore_ascii_case("strict-base") {
                    if inline.is_some() {
                        return Err("smap: --strict-base does not accept a value".to_string());
                    }
                    strict_base = true;
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("no-entry") {
                    if inline.is_some() {
                        return Err("smap: --no-entry does not accept a value".to_string());
                    }
                    run_entry = false;
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("timeout") {
                    if timeout_ms.is_some() {
                        return Err("smap: duplicate --timeout option".to_string());
                    }
                    let val = take_opt_value("smap", "--timeout", inline, args, &mut i)?;
                    let ms = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| format!("smap: invalid --timeout: '{val}'"))?;
                    if ms == INFINITE {
                        return Err(format!(
                            "smap: unbounded timeout (0x{INFINITE:x}) is not allowed"
                        ));
                    }
                    timeout_ms = Some(ms);
                    continue;
                }
                if opt.eq_ignore_ascii_case("hijack") {
                    if hijack_tid.is_some() {
                        return Err("smap: duplicate --hijack option".to_string());
                    }
                    let val = take_opt_value("smap", "--hijack", inline, args, &mut i)?;
                    let tid = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&t| t != 0)
                        .ok_or_else(|| format!("smap: invalid --hijack thread id: '{val}'"))?;
                    hijack_tid = Some(tid);
                    continue;
                }
                return Err(format!("smap: unknown option: '{tok}'"));
            }
            if is_option_like(tok) {
                return Err(format!("smap: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err("smap: missing required argument: <dll_path>".to_string());
    }
    if positionals.len() > 1 {
        return Err(format!(
            "smap: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }
    if positionals[0].is_empty() {
        return Err("smap: dll_path cannot be empty".to_string());
    }
    if strict_base && preferred_base == Some(0) {
        return Err("smap: --strict-base cannot be combined with --base 0".to_string());
    }

    let invoke_mode = match hijack_tid {
        Some(tid) => InvokeMode::ThreadHijack { tid },
        None => InvokeMode::RemoteThread,
    };

    Ok(Some(ParsedSmap {
        path: positionals[0].to_string(),
        opts: MapImageOptions {
            preferred_base,
            strict_base,
            run_entry,
            invoke_mode,
            timeout_ms: timeout_ms.unwrap_or(DEFAULT_INVOKE_TIMEOUT_MS),
            ..MapImageOptions::default()
        },
    }))
}

/// Parsed `sunmap` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedSunmap {
    pub target: SessionUnmapTarget,
    pub opts: UnmapImageOptions,
}

/// Parses `sunmap <name_or_path_or_base> [--no-detach] [--timeout <ms>] [--hijack <tid>]`.
/// Returns `Ok(None)` when `-h`/`--help` is encountered before `--`.
pub(super) fn parse_sunmap(args: &[String]) -> Result<Option<ParsedSunmap>, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut run_detach = true;
    let mut timeout_ms: Option<u32> = None;
    let mut hijack_tid: Option<u32> = None;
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
                return Ok(None);
            }
            if let Some(rest) = tok.strip_prefix("--") {
                let (opt, inline) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (rest, None),
                };
                if opt.eq_ignore_ascii_case("no-detach") {
                    if inline.is_some() {
                        return Err("sunmap: --no-detach does not accept a value".to_string());
                    }
                    run_detach = false;
                    i += 1;
                    continue;
                }
                if opt.eq_ignore_ascii_case("timeout") {
                    if timeout_ms.is_some() {
                        return Err("sunmap: duplicate --timeout option".to_string());
                    }
                    let val = take_opt_value("sunmap", "--timeout", inline, args, &mut i)?;
                    let ms = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| format!("sunmap: invalid --timeout: '{val}'"))?;
                    if ms == INFINITE {
                        return Err(format!(
                            "sunmap: unbounded timeout (0x{INFINITE:x}) is not allowed"
                        ));
                    }
                    timeout_ms = Some(ms);
                    continue;
                }
                if opt.eq_ignore_ascii_case("hijack") {
                    if hijack_tid.is_some() {
                        return Err("sunmap: duplicate --hijack option".to_string());
                    }
                    let val = take_opt_value("sunmap", "--hijack", inline, args, &mut i)?;
                    let tid = parse_u64_radix(val)
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&t| t != 0)
                        .ok_or_else(|| format!("sunmap: invalid --hijack thread id: '{val}'"))?;
                    hijack_tid = Some(tid);
                    continue;
                }
                return Err(format!("sunmap: unknown option: '{tok}'"));
            }
            if is_option_like(tok) {
                return Err(format!("sunmap: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
        i += 1;
    }

    if positionals.is_empty() {
        return Err("sunmap: missing required argument: <name_or_path_or_base>".to_string());
    }
    if positionals.len() > 1 {
        return Err(format!(
            "sunmap: unexpected extra argument: '{}'",
            positionals[1]
        ));
    }

    let raw = positionals[0];
    if raw.is_empty() {
        return Err("sunmap: target cannot be empty".to_string());
    }

    let target = if let Some(base) = parse_u64_radix(raw) {
        SessionUnmapTarget::Base(base)
    } else {
        SessionUnmapTarget::Name(raw.to_string())
    };
    let invoke_mode = match hijack_tid {
        Some(tid) => InvokeMode::ThreadHijack { tid },
        None => InvokeMode::RemoteThread,
    };

    Ok(Some(ParsedSunmap {
        target,
        opts: UnmapImageOptions {
            run_detach,
            invoke_mode,
            timeout_ms: timeout_ms.unwrap_or(DEFAULT_INVOKE_TIMEOUT_MS),
        },
    }))
}

/// Parses `slist [sessions|allocs|regions|modules|loaded|mapped|all]`.
pub(super) fn parse_slist(args: &[String]) -> Result<Option<SessionListKind>, String> {
    let mut positionals: Vec<&str> = Vec::new();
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
            if is_option_like(tok) {
                return Err(format!("slist: unknown option: '{tok}'"));
            }
        }
        positionals.push(tok);
    }

    match positionals.as_slice() {
        [] => Ok(Some(SessionListKind::All)),
        [kind_tok] => parse_list_kind(kind_tok).map(Some).ok_or_else(|| {
            format!(
                "slist: unknown list target '{kind_tok}' (expected sessions|allocs|regions|modules|loaded|mapped|all)"
            )
        }),
        [_, extra, ..] => Err(format!("slist: unexpected extra argument: '{extra}'")),
    }
}
