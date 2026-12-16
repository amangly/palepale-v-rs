//! Read-only attachment diagnostics (`--diagnose` / `sys::diagnose`).
//!
//! Reference source: `reference-hyper-reV/usermode/src/sys/diagnose.hpp` (lines 12-63)
//! and `docs/PORTING.md` §5 #66.
//!
//! Deliberately skips hook subsystem initialization (`hook::init`) and formats every
//! diagnostic line through [`super::diagnose_output`].

use core::cell::Cell;
use core::mem::{align_of, size_of};
use std::io::{self, Write};

use shared::hypercall::normalize_cr3;

use crate::nt::kernel_module::KernelModules;

use super::diagnose_output;
use super::kernel::KernelState;

const EXPECTED_PROBE: u64 = 0x1337;
const NTOSKRNL_NAME: &[u8] = b"ntoskrnl.exe";
const MAX_DIAGNOSE_MODULES: usize = 3;
const SELF_COPY_FILL: u8 = 0xA5;

#[repr(align(4096))]
struct PageBuf([u8; 4096]);

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<PageBuf>() == 4096);
    assert!(align_of::<PageBuf>() == 4096);
    assert!(crate::arch::PAGE_SIZE == 4096);
};

struct StdoutWriter;

impl Write for StdoutWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::stdout().lock().write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        io::stdout().lock().write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stdout().lock().flush()
    }
}

/// Runs the read-only attachment diagnostic sequence against split-CR3-aware injected callbacks
/// and writes formatted diagnostic lines to `out`.
///
/// - Reports `user CR3` (CPL-3 `curr_cr3`), `KvaShadowEnabled` (`NtQuerySystemInformation(196)`),
///   and `kernel CR3` (`HcType::KernelCr3`).
/// - Keeps self-translation and self virtual-copy strictly on `user_cr3`.
/// - Routes kernel-module translation and header reads strictly to `kernel_cr3`.
///
/// Exit codes match `reference-hyper-reV/usermode/src/sys/diagnose.hpp:12-63`:
/// - `2`: presence probe != `0x1337`
/// - `3`: `user_cr3` normalizes to `0`
/// - `4`: self virtual-copy mismatch, unavailable `kernel_cr3`, missing valid `ntoskrnl.exe`
///   `MZ` header within the first 3 queried modules, `kernel.init_with_split(...)` failure, or
///   empty `ntoskrnl.exe` export table
/// - `0`: all diagnostic checks succeeded
#[allow(clippy::too_many_arguments)]
pub fn run_with_split<
    W,
    FTest,
    FKva,
    FUserCr3,
    FKernelCr3,
    FTranslate,
    FCopy,
    FSnap,
    FRead,
    FResolveSelf,
>(
    kernel: &mut KernelState,
    out: &mut W,
    probe_test: FTest,
    query_kva_shadow: FKva,
    mut get_user_cr3: FUserCr3,
    mut acquire_kernel_cr3: FKernelCr3,
    mut translate_va: FTranslate,
    mut self_virt_copy: FCopy,
    mut snapshot_modules: FSnap,
    mut read_virt: FRead,
    mut resolve_self_cr3: FResolveSelf,
) -> i32
where
    W: Write + ?Sized,
    FTest: FnOnce() -> u64,
    FKva: FnOnce() -> Option<bool>,
    FUserCr3: FnMut() -> u64,
    FKernelCr3: FnMut(u64, bool) -> Option<u64>,
    FTranslate: FnMut(u64, u64) -> u64,
    FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    FSnap: FnMut() -> KernelModules,
    FRead: FnMut(u64, u64, &mut [u8]) -> bool,
    FResolveSelf: FnMut(&KernelState) -> Option<u64>,
{
    let probe = probe_test();
    let _ = out.write_all(&diagnose_output::format_presence_probe(probe));
    if probe != EXPECTED_PROBE {
        return 2;
    }

    kernel.user_cr3 = get_user_cr3();
    kernel.kernel_cr3 = 0;
    let _ = out.write_all(&diagnose_output::format_user_cr3(kernel.user_cr3));
    let norm_user = normalize_cr3(kernel.user_cr3);
    if norm_user == 0 {
        return 3;
    }
    let user_cr3 = kernel.user_cr3;

    let kva_enabled = query_kva_shadow();
    let _ = out.write_all(&diagnose_output::format_kva_shadow(kva_enabled));

    // Self-copy check stays strictly on `user_cr3` (usermode stack buffers).
    let source = PageBuf([SELF_COPY_FILL; 4096]);
    let mut destination = PageBuf([0u8; 4096]);
    let source_va = source.0.as_ptr().expose_provenance() as u64;
    let destination_va = destination.0.as_mut_ptr().expose_provenance() as u64;
    let source_gpa = translate_va(user_cr3, source_va);
    let _ = out.write_all(&diagnose_output::format_self_source(source_va, source_gpa));
    let destination_gpa = translate_va(user_cr3, destination_va);
    let _ = out.write_all(&diagnose_output::format_self_destination(
        destination_va,
        destination_gpa,
    ));

    let copied = self_virt_copy(
        user_cr3,
        source_va,
        user_cr3,
        destination_va,
        size_of::<PageBuf>() as u64,
    );
    let bytes_equal = source.0 == destination.0;
    let matched = copied && bytes_equal;
    let _ = out.write_all(&diagnose_output::format_self_copy(copied, bytes_equal));

    let modules = snapshot_modules();
    let usable = !modules.is_empty();
    let _ = out.write_all(&diagnose_output::format_module_query(
        usable,
        modules.count(),
    ));

    let nt_base = modules
        .iter()
        .find(|m| m.is_valid() && m.name_bytes == NTOSKRNL_NAME)
        .map(|m| m.base as u64);
    let kernel_cr3 = nt_base
        .and_then(|base| acquire_kernel_cr3(base, false))
        .map(normalize_cr3)
        .filter(|&c| c != 0)
        .map(|c| if c == norm_user { user_cr3 } else { c })
        .unwrap_or(0);
    kernel.kernel_cr3 = kernel_cr3;
    let _ = out.write_all(&diagnose_output::format_kernel_cr3(kernel_cr3));

    // Kernel-module checks stay strictly on `kernel_cr3`.
    let mut kernel_header_ok = false;
    for module in modules.iter().take(MAX_DIAGNOSE_MODULES) {
        destination.0.fill(0);
        let base = module.base as u64;
        let gpa = if kernel_cr3 != 0 {
            translate_va(kernel_cr3, base)
        } else {
            0
        };
        let read = if kernel_cr3 != 0 {
            read_virt(kernel_cr3, base, &mut destination.0)
        } else {
            false
        };
        let header = [destination.0[0], destination.0[1]];
        let mz = header[0] == b'M' && header[1] == b'Z';
        let _ = out.write_all(&diagnose_output::format_module(
            module.name_bytes,
            base,
            module.size,
            gpa,
            read,
            header,
        ));
        if module.name_bytes == NTOSKRNL_NAME {
            kernel_header_ok = read && mz;
        }
    }

    if !matched || !kernel_header_ok {
        return 4;
    }

    if !kernel.init_with_split(
        &mut get_user_cr3,
        &mut acquire_kernel_cr3,
        &mut snapshot_modules,
        &mut read_virt,
        &mut resolve_self_cr3,
    ) {
        return 4;
    }

    let Some(nt) = kernel.nt() else {
        return 4;
    };
    let _ = out.write_all(&diagnose_output::format_module_cache(
        kernel.modules_list.len(),
        nt.exports.len(),
    ));
    if nt.exports.is_empty() { 4 } else { 0 }
}

/// Runs the read-only attachment diagnostic sequence against unified-CR3 (non-KVA) injected
/// callbacks and writes formatted diagnostic lines to `out`.
#[allow(clippy::too_many_arguments)]
pub fn run_with<W, FTest, FCr3, FTranslate, FCopy, FSnap, FRead>(
    kernel: &mut KernelState,
    out: &mut W,
    probe_test: FTest,
    mut get_cr3: FCr3,
    translate_va: FTranslate,
    self_virt_copy: FCopy,
    snapshot_modules: FSnap,
    mut read_virt: FRead,
) -> i32
where
    W: Write + ?Sized,
    FTest: FnOnce() -> u64,
    FCr3: FnMut() -> u64,
    FTranslate: FnMut(u64, u64) -> u64,
    FCopy: FnMut(u64, u64, u64, u64, u64) -> bool,
    FSnap: FnMut() -> KernelModules,
    FRead: FnMut(u64, &mut [u8]) -> bool,
{
    let last_cr3 = Cell::new(0u64);
    run_with_split(
        kernel,
        out,
        probe_test,
        || Some(false),
        || {
            let c = get_cr3();
            last_cr3.set(c);
            c
        },
        |_nt_base, refresh| (!refresh).then(|| last_cr3.get()),
        translate_va,
        self_virt_copy,
        snapshot_modules,
        |_cr3, va, buf| read_virt(va, buf),
        |_| None,
    )
}

/// Runs read-only attachment diagnostics, writing formatted lines to `stdout` and
/// returning the process exit code (`0`, `2`, `3`, or `4`).
///
/// Deliberately skips hook subsystem initialization.
///
/// # Safety
/// Caller must uphold all preconditions of `hypercall::test`, `hypercall::curr_cr3`,
/// `hypercall::acquire_kernel_cr3`, `hypercall::translate_va`, `hypercall::mem_read`,
/// `hypercall::mem_copy_virt`, and [`KernelState::init`], and ensure that either the
/// compatible `hyperv-attachment` handler is active in Ring -1 or no attachment is loaded
/// for the initial `hypercall::test` probe.
pub unsafe fn run(kernel: &mut KernelState) -> i32 {
    let active_user_cr3 = Cell::new(kernel.user_cr3);
    let mut stdout = StdoutWriter;
    run_with_split(
        kernel,
        &mut stdout,
        || {
            // SAFETY: Forwarded to caller's `diagnose::run` contract.
            unsafe { crate::hypercall::test() }
        },
        crate::nt::query::query_kva_shadow_enabled,
        || {
            // SAFETY: Forwarded to caller's `diagnose::run` contract.
            let cr3 = unsafe { crate::hypercall::curr_cr3() };
            active_user_cr3.set(cr3);
            cr3
        },
        |probe_va, refresh| {
            // SAFETY: Forwarded to caller's `diagnose::run` contract.
            if refresh {
                unsafe { crate::hypercall::acquire_kernel_cr3_refresh(probe_va) }
            } else {
                unsafe { crate::hypercall::acquire_kernel_cr3(probe_va) }
            }
        },
        |cr3, va| {
            // SAFETY: Forwarded to caller's `diagnose::run` contract.
            unsafe { crate::hypercall::translate_va(cr3, va) }
        },
        |src_cr3, src_va, dst_cr3, dst_va, size| {
            // SAFETY: Forwarded to caller's `diagnose::run` contract; both local
            // buffers are 4096-byte aligned, initialized, and copied via guarded
            // `HcType::MemRead` + `HcType::MemWrite`.
            unsafe { crate::hypercall::mem_copy_virt(src_cr3, src_va, dst_cr3, dst_va, size) }
        },
        KernelModules::snapshot,
        |target_cr3, va, buf| {
            let user_cr3 = active_user_cr3.get();
            // SAFETY: Forwarded to caller's `diagnose::run` contract; `user_cr3` is the
            // controller's CPL-3 CR3 and `target_cr3` is the validated kernel CR3.
            unsafe { crate::hypercall::mem_read(user_cr3, target_cr3, va, buf).is_ok() }
        },
        |k| {
            // SAFETY: `k` has valid `user_cr3`, bootstrap `kernel_cr3`, and cached `nt()`.
            unsafe { crate::sys::process::derive_offsets_and_self(k) }
                .ok()
                .map(|(_, self_proc)| self_proc.cr3)
        },
    )
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use core::ffi::c_void;
    use core::mem::size_of;

    use crate::nt::kernel_module::{KernelModules, RawKernelModule};
    use crate::sys::kernel::KernelState;

    use super::{EXPECTED_PROBE, SELF_COPY_FILL, run_with, run_with_split};

    const DOS_MAGIC: u16 = 0x5A4D;
    const NT_SIGNATURE: u32 = 0x0000_4550;
    const MACHINE_X64: u16 = 0x8664;
    const OPT_HDR_SIZE: u16 = 0x00F0;
    const OPT_HDR64_MAGIC: u16 = 0x020B;
    const LFANEW: usize = 0x80;
    const IMAGE_SIZE: usize = 0x2000;
    const RDATA_RVA: u32 = 0x1000;
    const RDATA_SIZE: u32 = 0x1000;
    const EXPORT_DIR_RVA: u32 = 0x1000;
    const EXPORT_DIR_SIZE: u32 = 0x0100;
    const FORWARDER_RVA: u32 = 0x1040;
    const TABLES_RVA: usize = 0x1100;

    #[derive(Clone, Copy)]
    enum MappedExport {
        Ordinary(u32),
        Forwarded,
    }

    fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], off: usize, val: i32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn build_mapped_pe_image(exports: &[(&[u8], MappedExport)]) -> Vec<u8> {
        let mut buf = vec![0u8; IMAGE_SIZE];
        write_u16_le(&mut buf, 0x00, DOS_MAGIC);
        write_i32_le(&mut buf, 0x3C, LFANEW as i32);

        write_u32_le(&mut buf, LFANEW, NT_SIGNATURE);
        write_u16_le(&mut buf, LFANEW + 0x04, MACHINE_X64);
        write_u16_le(&mut buf, LFANEW + 0x06, 1);
        write_u16_le(&mut buf, LFANEW + 0x14, OPT_HDR_SIZE);
        write_u16_le(&mut buf, LFANEW + 0x18, OPT_HDR64_MAGIC);
        write_u32_le(&mut buf, LFANEW + 0x50, IMAGE_SIZE as u32);
        write_u32_le(&mut buf, LFANEW + 0x54, 0x0400);
        write_u32_le(&mut buf, LFANEW + 0x84, 16);

        let sec_off = LFANEW + 0x18 + usize::from(OPT_HDR_SIZE);
        buf[sec_off..sec_off + 8].copy_from_slice(b".rdata\0\0");
        write_u32_le(&mut buf, sec_off + 0x08, RDATA_SIZE);
        write_u32_le(&mut buf, sec_off + 0x0C, RDATA_RVA);
        write_u32_le(&mut buf, sec_off + 0x10, RDATA_SIZE);
        write_u32_le(&mut buf, sec_off + 0x14, RDATA_RVA);
        write_u32_le(&mut buf, sec_off + 0x24, 0x4000_0040);

        if !exports.is_empty() {
            write_u32_le(&mut buf, LFANEW + 0x88, EXPORT_DIR_RVA);
            write_u32_le(&mut buf, LFANEW + 0x8C, EXPORT_DIR_SIZE);

            let fwd = b"NTDLL.Fwd\0";
            let fwd_off = FORWARDER_RVA as usize;
            buf[fwd_off..fwd_off + fwd.len()].copy_from_slice(fwd);

            let count = exports.len();
            let funcs_rva = TABLES_RVA;
            let names_rva = funcs_rva + count * 4;
            let ords_rva = names_rva + count * 4;
            let mut str_cursor = ords_rva + count * 2;

            let dir_off = EXPORT_DIR_RVA as usize;
            write_u32_le(&mut buf, dir_off + 0x10, 1);
            write_u32_le(&mut buf, dir_off + 0x14, count as u32);
            write_u32_le(&mut buf, dir_off + 0x18, count as u32);
            write_u32_le(&mut buf, dir_off + 0x1C, funcs_rva as u32);
            write_u32_le(&mut buf, dir_off + 0x20, names_rva as u32);
            write_u32_le(&mut buf, dir_off + 0x24, ords_rva as u32);

            for (idx, &(name, spec)) in exports.iter().enumerate() {
                assert!(!name.contains(&0));
                let func_rva = match spec {
                    MappedExport::Ordinary(rva) => {
                        assert!(rva < EXPORT_DIR_RVA || rva >= EXPORT_DIR_RVA + EXPORT_DIR_SIZE);
                        rva
                    }
                    MappedExport::Forwarded => FORWARDER_RVA,
                };
                write_u32_le(&mut buf, funcs_rva + idx * 4, func_rva);
                assert!(str_cursor + name.len() + 1 <= IMAGE_SIZE);
                buf[str_cursor..str_cursor + name.len()].copy_from_slice(name);
                buf[str_cursor + name.len()] = 0;
                write_u32_le(&mut buf, names_rva + idx * 4, str_cursor as u32);
                write_u16_le(&mut buf, ords_rva + idx * 2, idx as u16);
                str_cursor += name.len() + 1;
            }
        }

        buf
    }

    fn build_kernel_modules(entries: &[(&[u8], u64, u32)]) -> KernelModules {
        let rec_size = size_of::<RawKernelModule>();
        let total_bytes = 8 + entries.len() * rec_size;
        assert_eq!(total_bytes % 8, 0);
        let mut words = vec![0u64; total_bytes / 8];
        let base_ptr = words.as_mut_ptr().cast::<u8>();
        // SAFETY: `words` owns `total_bytes` 8-byte-aligned initialized bytes.
        unsafe {
            let count_bytes = (entries.len() as u32).to_le_bytes();
            core::ptr::copy_nonoverlapping(count_bytes.as_ptr(), base_ptr, 4);
            let mod_dst = base_ptr.add(8).cast::<RawKernelModule>();
            for (idx, &(name, base, size)) in entries.iter().enumerate() {
                assert!(name.len() < 256);
                let mut raw = RawKernelModule {
                    section: core::ptr::null_mut(),
                    mapped_base: core::ptr::null_mut(),
                    image_base: core::ptr::without_provenance_mut::<c_void>(base as usize),
                    image_size: size,
                    flags: 0,
                    load_order_index: idx as u16,
                    init_order_index: idx as u16,
                    load_count: 1,
                    offset_to_file_name: 0,
                    full_path: [0u8; 256],
                };
                raw.full_path[..name.len()].copy_from_slice(name);
                mod_dst.add(idx).write(raw);
            }
        }
        KernelModules::from_raw_buffer(words)
    }

    fn read_from_images(images: &[(u64, &[u8])], va: u64, out: &mut [u8]) -> bool {
        for &(base, bytes) in images {
            let Some(off_u64) = va.checked_sub(base) else {
                continue;
            };
            let Ok(off) = usize::try_from(off_u64) else {
                continue;
            };
            let Some(end) = off.checked_add(out.len()) else {
                continue;
            };
            if end <= bytes.len() {
                out.copy_from_slice(&bytes[off..end]);
                return true;
            }
        }
        false
    }

    fn perform_verified_self_copy(
        expected_cr3: u64,
        src_cr3: u64,
        src_va: u64,
        dst_cr3: u64,
        dst_va: u64,
        size: u64,
    ) {
        assert_eq!(src_cr3, expected_cr3);
        assert_eq!(dst_cr3, expected_cr3);
        assert_eq!(src_va % 4096, 0, "source PageBuf must be 4096-byte aligned");
        assert_eq!(
            dst_va % 4096,
            0,
            "destination PageBuf must be 4096-byte aligned"
        );
        assert_eq!(size, 4096);

        let src_ptr = core::ptr::with_exposed_provenance::<u8>(src_va as usize);
        let dst_ptr = core::ptr::with_exposed_provenance_mut::<u8>(dst_va as usize);
        // SAFETY: `run_with` initialized 4096-byte aligned `source` (`0xA5`) and
        // `destination` (`0x00`) and exposed both provenances with no conflicting borrows.
        unsafe {
            let src_slice = core::slice::from_raw_parts(src_ptr, size as usize);
            assert!(src_slice.iter().all(|&b| b == SELF_COPY_FILL));
            let dst_pre = core::slice::from_raw_parts(dst_ptr.cast_const(), size as usize);
            assert!(dst_pre.iter().all(|&b| b == 0x00));
            core::ptr::copy_nonoverlapping(src_ptr, dst_ptr, size as usize);
        }
    }

    #[test]
    fn exit_code_2_when_presence_probe_mismatch() {
        let mut kernel = KernelState::new();
        kernel.user_cr3 = 0x0000_0000_0077_0000;
        kernel.kernel_cr3 = 0x0000_0000_0077_0000;
        let mut out = Vec::new();

        let code = run_with(
            &mut kernel,
            &mut out,
            || 0xDEAD,
            || panic!("get_cr3 must not run on probe mismatch"),
            |_, _| panic!("translate_va must not run on probe mismatch"),
            |_, _, _, _, _| panic!("self_virt_copy must not run on probe mismatch"),
            || panic!("snapshot_modules must not run on probe mismatch"),
            |_, _| panic!("read_virt must not run on probe mismatch"),
        );

        assert_eq!(code, 2);
        assert_eq!(kernel.user_cr3, 0x0000_0000_0077_0000);
        assert_eq!(kernel.kernel_cr3, 0x0000_0000_0077_0000);
        assert_eq!(out, b"presence probe: 0xdead (expected 0x1337)\n");

        out.clear();
        let code_zero = run_with(
            &mut kernel,
            &mut out,
            || 0,
            || panic!("get_cr3 must not run on zero probe"),
            |_, _| panic!("translate_va must not run on zero probe"),
            |_, _, _, _, _| panic!("self_virt_copy must not run on zero probe"),
            || panic!("snapshot_modules must not run on zero probe"),
            |_, _| panic!("read_virt must not run on zero probe"),
        );
        assert_eq!(code_zero, 2);
        assert_eq!(out, b"presence probe: 0x0 (expected 0x1337)\n");
    }

    #[test]
    fn exit_code_3_when_curr_cr3_is_zero() {
        let mut kernel = KernelState::new();
        kernel.user_cr3 = 0x0000_0000_0099_0000;
        kernel.kernel_cr3 = 0x0000_0000_0099_0000;
        let mut out = Vec::new();

        let code = run_with(
            &mut kernel,
            &mut out,
            || EXPECTED_PROBE,
            || 0,
            |_, _| panic!("translate_va must not run when user_cr3 == 0"),
            |_, _, _, _, _| panic!("self_virt_copy must not run when user_cr3 == 0"),
            || panic!("snapshot_modules must not run when user_cr3 == 0"),
            |_, _| panic!("read_virt must not run when user_cr3 == 0"),
        );

        assert_eq!(code, 3);
        assert_eq!(kernel.user_cr3, 0);
        assert_eq!(kernel.kernel_cr3, 0);
        assert_eq!(
            out,
            b"presence probe: 0x1337 (expected 0x1337)\nuser CR3: 0x0\n"
        );
    }

    #[test]
    fn exit_code_4_on_self_copy_failure_or_byte_mismatch_still_prints_modules() {
        let cr3 = 0x0000_0000_001A_D000u64;
        let nt_base = 0xFFFF_F800_0100_0000u64;
        let nt_img =
            build_mapped_pe_image(&[(b"NtClose", MappedExport::Ordinary(0x1800))]);

        // Subcase A: self_virt_copy copies all 0xA5 bytes but returns false ->
        // bytes_match is false, module query still runs, then returns 4 before kernel.init.
        let mut kernel_a = KernelState::new();
        let mut out_a = Vec::new();
        let snap_calls_a = Cell::new(0usize);
        let src_va_a = Cell::new(0u64);
        let dst_va_a = Cell::new(0u64);

        let code_a = run_with(
            &mut kernel_a,
            &mut out_a,
            || EXPECTED_PROBE,
            || cr3,
            |c, va| {
                assert_eq!(c, cr3);
                if va == nt_base {
                    0x0000_0001_0020_0000
                } else if src_va_a.get() == 0 {
                    src_va_a.set(va);
                    0x0000_0000_1111_0000
                } else {
                    dst_va_a.set(va);
                    0x0000_0000_2222_0000
                }
            },
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                false
            },
            || {
                snap_calls_a.set(snap_calls_a.get() + 1);
                build_kernel_modules(&[(b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32)])
            },
            |va, buf| read_from_images(&[(nt_base, nt_img.as_slice())], va, buf),
        );

        assert_eq!(code_a, 4);
        assert_eq!(snap_calls_a.get(), 1, "kernel.init must not run when !matched");
        assert!(kernel_a.modules_list.is_empty());
        let expected_a = format!(
            "presence probe: 0x1337 (expected 0x1337)\n\
             user CR3: 0x{cr3:x}\n\
             KvaShadowEnabled: false\n\
             self source: VA=0x{:x} GPA=0x11110000\n\
             self destination: VA=0x{:x} GPA=0x22220000\n\
             self virtual-copy: returned=false bytes_match=false\n\
             native kernel-module query: usable=true count=1\n\
             kernel CR3: 0x{cr3:x}\n\
             module 'ntoskrnl.exe': VA=0x{nt_base:x} size=0x2000 GPA=0x100200000 header_read=true bytes=4d 5a MZ=true\n",
            src_va_a.get(),
            dst_va_a.get()
        );
        assert_eq!(out_a, expected_a.as_bytes());

        // Subcase B: self_virt_copy returns true, copies 4095 matching bytes and corrupts the last byte.
        let mut kernel_b = KernelState::new();
        let mut out_b = Vec::new();
        let snap_calls_b = Cell::new(0usize);
        let src_va_b = Cell::new(0u64);
        let dst_va_b = Cell::new(0u64);

        let code_b = run_with(
            &mut kernel_b,
            &mut out_b,
            || EXPECTED_PROBE,
            || cr3,
            |c, va| {
                assert_eq!(c, cr3);
                if va == nt_base {
                    0x0000_0001_0020_0000
                } else if src_va_b.get() == 0 {
                    src_va_b.set(va);
                    0x0000_0000_3333_0000
                } else {
                    dst_va_b.set(va);
                    0x0000_0000_4444_0000
                }
            },
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                let dst_ptr = core::ptr::with_exposed_provenance_mut::<u8>(dv as usize);
                // SAFETY: `destination` owns 4096 writable bytes; corrupt byte 4095 to verify full-page check.
                unsafe {
                    dst_ptr.add(4095).write(0x5A);
                }
                true
            },
            || {
                snap_calls_b.set(snap_calls_b.get() + 1);
                build_kernel_modules(&[(b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32)])
            },
            |va, buf| read_from_images(&[(nt_base, nt_img.as_slice())], va, buf),
        );

        assert_eq!(code_b, 4);
        assert_eq!(snap_calls_b.get(), 1);
        let expected_b = format!(
            "presence probe: 0x1337 (expected 0x1337)\n\
             user CR3: 0x{cr3:x}\n\
             KvaShadowEnabled: false\n\
             self source: VA=0x{:x} GPA=0x33330000\n\
             self destination: VA=0x{:x} GPA=0x44440000\n\
             self virtual-copy: returned=true bytes_match=false\n\
             native kernel-module query: usable=true count=1\n\
             kernel CR3: 0x{cr3:x}\n\
             module 'ntoskrnl.exe': VA=0x{nt_base:x} size=0x2000 GPA=0x100200000 header_read=true bytes=4d 5a MZ=true\n",
            src_va_b.get(),
            dst_va_b.get()
        );
        assert_eq!(out_b, expected_b.as_bytes());
    }

    #[test]
    fn exit_code_4_when_ntoskrnl_header_invalid_missing_or_after_first_three_modules() {
        let cr3 = 0x0000_0000_001A_D000u64;
        let b0 = 0xFFFF_F800_0100_0000u64;
        let b1 = 0xFFFF_F800_0200_0000u64;
        let b2 = 0xFFFF_F800_0300_0000u64;
        let b3 = 0xFFFF_F800_0400_0000u64;
        let valid_pe = build_mapped_pe_image(&[(b"Sym", MappedExport::Ordinary(0x1800))]);

        // Subcase A: ntoskrnl.exe is at index 3 (4th module) -> only first 3 modules checked -> exit 4.
        let mut kernel_a = KernelState::new();
        let mut out_a = Vec::new();
        let checked_vas = RefCell::new(Vec::<u64>::new());
        let code_a = run_with(
            &mut kernel_a,
            &mut out_a,
            || EXPECTED_PROBE,
            || cr3,
            |_, _| 0x1000,
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || {
                build_kernel_modules(&[
                    (b"m0.sys", b0, 0x2000),
                    (b"m1.sys", b1, 0x2000),
                    (b"m2.sys", b2, 0x2000),
                    (b"ntoskrnl.exe", b3, 0x2000),
                ])
            },
            |va, buf| {
                checked_vas.borrow_mut().push(va);
                read_from_images(
                    &[
                        (b0, valid_pe.as_slice()),
                        (b1, valid_pe.as_slice()),
                        (b2, valid_pe.as_slice()),
                        (b3, valid_pe.as_slice()),
                    ],
                    va,
                    buf,
                )
            },
        );
        assert_eq!(code_a, 4);
        assert_eq!(*checked_vas.borrow(), vec![b0, b1, b2]);
        let text_a = String::from_utf8(out_a).expect("ASCII output");
        assert!(text_a.contains("native kernel-module query: usable=true count=4\n"));
        assert!(text_a.contains("module 'm0.sys':"));
        assert!(text_a.contains("module 'm1.sys':"));
        assert!(text_a.contains("module 'm2.sys':"));
        assert!(!text_a.contains("module 'ntoskrnl.exe':"));

        // Subcase B: ntoskrnl.exe header read returns true with non-MZ bytes ('X', 'M').
        let mut kernel_b = KernelState::new();
        let mut out_b = Vec::new();
        let code_b = run_with(
            &mut kernel_b,
            &mut out_b,
            || EXPECTED_PROBE,
            || cr3,
            |_, _| 0x5000,
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || build_kernel_modules(&[(b"ntoskrnl.exe", b0, 0x2000)]),
            |_, buf| {
                buf[0] = b'X';
                buf[1] = b'M';
                true
            },
        );
        assert_eq!(code_b, 4);
        let text_b = String::from_utf8(out_b).expect("ASCII output");
        assert!(text_b.contains(
            "module 'ntoskrnl.exe': VA=0xfffff80001000000 size=0x2000 GPA=0x5000 header_read=true bytes=58 4d MZ=false\n"
        ));

        // Subcase C: ntoskrnl.exe header read writes 'M','Z' partial prefix but returns false -> exit 4.
        let mut kernel_c = KernelState::new();
        let mut out_c = Vec::new();
        let code_c = run_with(
            &mut kernel_c,
            &mut out_c,
            || EXPECTED_PROBE,
            || cr3,
            |_, _| 0x6000,
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || build_kernel_modules(&[(b"ntoskrnl.exe", b0, 0x2000)]),
            |_, buf| {
                buf[0] = b'M';
                buf[1] = b'Z';
                false
            },
        );
        assert_eq!(code_c, 4);
        let text_c = String::from_utf8(out_c).expect("ASCII output");
        assert!(text_c.contains(
            "module 'ntoskrnl.exe': VA=0xfffff80001000000 size=0x2000 GPA=0x6000 header_read=false bytes=4d 5a MZ=true\n"
        ));

        // Subcase D: unavailable empty snapshot prints usable=false count=0 -> exit 4.
        let mut kernel_d = KernelState::new();
        let mut out_d = Vec::new();
        let code_d = run_with(
            &mut kernel_d,
            &mut out_d,
            || EXPECTED_PROBE,
            || cr3,
            |_, _| 0x7000,
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || KernelModules::from_raw_buffer(Vec::new()),
            |_, _| panic!("read_virt must not run when snapshot is empty"),
        );
        assert_eq!(code_d, 4);
        let text_d = String::from_utf8(out_d).expect("ASCII output");
        assert!(text_d.contains("native kernel-module query: usable=false count=0\n"));

        // Subcase E: destination is zeroed between modules so stale MZ from module 0 cannot
        // leak into module 1 (ntoskrnl.exe) when its read fails without writing.
        let mut kernel_e = KernelState::new();
        let mut out_e = Vec::new();
        let code_e = run_with(
            &mut kernel_e,
            &mut out_e,
            || EXPECTED_PROBE,
            || cr3,
            |_, _| 0x8000,
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || {
                build_kernel_modules(&[
                    (b"hal.dll", b0, 0x2000),
                    (b"ntoskrnl.exe", b1, 0x2000),
                ])
            },
            |va, buf| {
                assert!(
                    buf.iter().all(|&b| b == 0),
                    "destination must be zero-filled before each module header read"
                );
                if va == b0 {
                    buf[0] = b'M';
                    buf[1] = b'Z';
                    true
                } else {
                    false
                }
            },
        );
        assert_eq!(code_e, 4);
        let text_e = String::from_utf8(out_e).expect("ASCII output");
        assert!(text_e.contains(
            "module 'ntoskrnl.exe': VA=0xfffff80002000000 size=0x2000 GPA=0x8000 header_read=false bytes=00 00 MZ=false\n"
        ));
    }

    #[test]
    fn exit_code_4_when_kernel_init_fails_or_ntoskrnl_exports_empty() {
        let cr3 = 0x0000_0000_001A_D000u64;
        let nt_base = 0xFFFF_F800_0100_0000u64;
        let hal_base = 0xFFFF_F800_0200_0000u64;
        let nt_no_exports = build_mapped_pe_image(&[(b"OnlyFwd", MappedExport::Forwarded)]);
        let hal_img = build_mapped_pe_image(&[(b"HalInit", MappedExport::Ordinary(0x1800))]);

        // Subcase A: 2nd get_cr3 (inside kernel.init_with) returns 0 -> returns 4 with no cache line.
        let mut kernel_a = KernelState::new();
        let mut out_a = Vec::new();
        let cr3_calls = Cell::new(0usize);
        let code_a = run_with(
            &mut kernel_a,
            &mut out_a,
            || EXPECTED_PROBE,
            || {
                let n = cr3_calls.get();
                cr3_calls.set(n + 1);
                if n == 0 { cr3 } else { 0 }
            },
            |_, _| 0x1000,
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || build_kernel_modules(&[(b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32)]),
            |va, buf| read_from_images(&[(nt_base, nt_no_exports.as_slice())], va, buf),
        );
        assert_eq!(code_a, 4);
        assert_eq!(cr3_calls.get(), 2);
        let text_a = String::from_utf8(out_a).expect("ASCII output");
        assert!(!text_a.contains("debugger module cache:"));

        // Subcase B: kernel.init_with succeeds, but ntoskrnl.exe has 0 non-forwarded exports ->
        // prints debugger module cache line with exports=0 and returns 4.
        let mut kernel_b = KernelState::new();
        let mut out_b = Vec::new();
        let code_b = run_with(
            &mut kernel_b,
            &mut out_b,
            || EXPECTED_PROBE,
            || cr3,
            |_, _| 0x2000,
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || {
                build_kernel_modules(&[
                    (b"ntoskrnl.exe", nt_base, IMAGE_SIZE as u32),
                    (b"hal.dll", hal_base, IMAGE_SIZE as u32),
                ])
            },
            |va, buf| {
                read_from_images(
                    &[
                        (nt_base, nt_no_exports.as_slice()),
                        (hal_base, hal_img.as_slice()),
                    ],
                    va,
                    buf,
                )
            },
        );
        assert_eq!(code_b, 4);
        let text_b = String::from_utf8(out_b).expect("ASCII output");
        assert!(text_b.ends_with("debugger module cache: 2 modules; ntoskrnl.exe exports=0\n"));
    }

    #[test]
    fn exit_code_0_full_happy_path_exact_formatted_output() {
        let cr3 = 0x0000_0001_2345_6000u64;
        let hal_base = 0xFFFF_F800_0100_0000u64;
        let nt_base = 0xFFFF_F800_0200_0000u64;
        let acpi_base = 0xFFFF_F800_0300_0000u64;
        let extra_base = 0xFFFF_F800_0400_0000u64;

        let hal_img = build_mapped_pe_image(&[(b"HalInit", MappedExport::Ordinary(0x1800))]);
        let nt_img = build_mapped_pe_image(&[
            (b"NtClose", MappedExport::Ordinary(0x1810)),
            (b"RtlFwd", MappedExport::Forwarded),
            (b"PsLookupProcessByProcessId", MappedExport::Ordinary(0x1890)),
        ]);
        let acpi_img = build_mapped_pe_image(&[(b"AcpiInit", MappedExport::Ordinary(0x1820))]);
        let extra_img = build_mapped_pe_image(&[(b"ExtraInit", MappedExport::Ordinary(0x1830))]);

        let mut kernel = KernelState::new();
        let mut out = Vec::new();
        let src_va = Cell::new(0u64);
        let dst_va = Cell::new(0u64);
        let snap_calls = Cell::new(0usize);

        let code = run_with(
            &mut kernel,
            &mut out,
            || EXPECTED_PROBE,
            || cr3,
            |c, va| {
                assert_eq!(c, cr3);
                if va == hal_base {
                    0x0000_0001_0010_0000
                } else if va == nt_base {
                    0x0000_0001_0020_0000
                } else if va == acpi_base {
                    0x0000_0001_0030_0000
                } else if src_va.get() == 0 {
                    src_va.set(va);
                    0x0000_0000_AAAA_0000
                } else {
                    dst_va.set(va);
                    0x0000_0000_BBBB_0000
                }
            },
            |sc, sv, dc, dv, sz| {
                assert_eq!(sv, src_va.get());
                assert_eq!(dv, dst_va.get());
                perform_verified_self_copy(cr3, sc, sv, dc, dv, sz);
                true
            },
            || {
                snap_calls.set(snap_calls.get() + 1);
                build_kernel_modules(&[
                    (b"hal.dll", hal_base, 0x2000),
                    (b"ntoskrnl.exe", nt_base, 0x2000),
                    (b"acpi.sys", acpi_base, 0x2000),
                    (b"extra4.sys", extra_base, 0x2000),
                ])
            },
            |va, buf| {
                read_from_images(
                    &[
                        (hal_base, hal_img.as_slice()),
                        (nt_base, nt_img.as_slice()),
                        (acpi_base, acpi_img.as_slice()),
                        (extra_base, extra_img.as_slice()),
                    ],
                    va,
                    buf,
                )
            },
        );

        assert_eq!(code, 0);
        assert_eq!(snap_calls.get(), 2);
        assert_eq!(kernel.user_cr3, cr3);
        assert_eq!(kernel.kernel_cr3, cr3);
        assert_eq!(kernel.modules_list.len(), 4);
        assert_eq!(kernel.nt().expect("ntoskrnl.exe cached").exports.len(), 2);

        let expected = format!(
            "presence probe: 0x1337 (expected 0x1337)\n\
             user CR3: 0x{cr3:x}\n\
             KvaShadowEnabled: false\n\
             self source: VA=0x{:x} GPA=0xaaaa0000\n\
             self destination: VA=0x{:x} GPA=0xbbbb0000\n\
             self virtual-copy: returned=true bytes_match=true\n\
             native kernel-module query: usable=true count=4\n\
             kernel CR3: 0x{cr3:x}\n\
             module 'hal.dll': VA=0x{hal_base:x} size=0x2000 GPA=0x100100000 header_read=true bytes=4d 5a MZ=true\n\
             module 'ntoskrnl.exe': VA=0x{nt_base:x} size=0x2000 GPA=0x100200000 header_read=true bytes=4d 5a MZ=true\n\
             module 'acpi.sys': VA=0x{acpi_base:x} size=0x2000 GPA=0x100300000 header_read=true bytes=4d 5a MZ=true\n\
             debugger module cache: 4 modules; ntoskrnl.exe exports=2\n",
            src_va.get(),
            dst_va.get()
        );
        assert_eq!(out, expected.as_bytes());

        // Bounded native-only non-invoked function-pointer retention for public `diagnose::run`.
        #[cfg(not(miri))]
        {
            let f_run: unsafe fn(&mut KernelState) -> i32 = super::run;
            let p_run = f_run as *const ();
            assert!(!core::hint::black_box(p_run).is_null());
        }
    }

    #[test]
    fn split_cr3_diagnose_routes_self_copy_to_user_cr3_and_modules_to_kernel_cr3() {
        const USER_CR3: u64 = 0x0000_0001_1111_0001;
        const BOOTSTRAP_KCR3: u64 = 0x0000_0000_001A_D000;
        const PINNED_SELF_CR3: u64 = 0x0000_0001_4455_6000;

        let hal_base = 0xFFFF_F800_0100_0000u64;
        let nt_base = 0xFFFF_F800_0200_0000u64;
        let hal_img = build_mapped_pe_image(&[(b"HalInit", MappedExport::Ordinary(0x1800))]);
        let nt_img = build_mapped_pe_image(&[(b"NtClose", MappedExport::Ordinary(0x1810))]);

        let mut kernel = KernelState::new();
        let mut out = Vec::new();
        let src_va = Cell::new(0u64);
        let dst_va = Cell::new(0u64);
        let translated = RefCell::new(Vec::<(u64, u64)>::new());
        let read_cr3s = RefCell::new(Vec::<(u64, u64)>::new());

        let code = run_with_split(
            &mut kernel,
            &mut out,
            || EXPECTED_PROBE,
            || Some(true),
            || USER_CR3,
            |probe_va, refresh| {
                assert_eq!(probe_va, nt_base);
                assert!(!refresh);
                Some(BOOTSTRAP_KCR3)
            },
            |cr3, va| {
                translated.borrow_mut().push((cr3, va));
                if va == hal_base {
                    assert_eq!(cr3, BOOTSTRAP_KCR3, "kernel module translate must use kernel_cr3");
                    0x0000_0001_0010_0000
                } else if va == nt_base {
                    assert_eq!(cr3, BOOTSTRAP_KCR3, "ntoskrnl translate must use kernel_cr3");
                    0x0000_0001_0020_0000
                } else {
                    assert_eq!(cr3, USER_CR3, "self buffer translate must use user_cr3");
                    if src_va.get() == 0 {
                        src_va.set(va);
                        0x0000_0000_AAAA_0000
                    } else {
                        dst_va.set(va);
                        0x0000_0000_BBBB_0000
                    }
                }
            },
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(USER_CR3, sc, sv, dc, dv, sz);
                true
            },
            || {
                build_kernel_modules(&[
                    (b"hal.dll", hal_base, 0x2000),
                    (b"ntoskrnl.exe", nt_base, 0x2000),
                ])
            },
            |cr3, va, buf| {
                read_cr3s.borrow_mut().push((cr3, va));
                assert_ne!(cr3, USER_CR3, "kernel module read must never use user_cr3 under split");
                read_from_images(
                    &[
                        (hal_base, hal_img.as_slice()),
                        (nt_base, nt_img.as_slice()),
                    ],
                    va,
                    buf,
                )
            },
            |k| {
                assert_eq!(k.user_cr3, USER_CR3);
                assert_eq!(k.kernel_cr3, BOOTSTRAP_KCR3);
                Some(PINNED_SELF_CR3)
            },
        );

        assert_eq!(code, 0);
        assert_eq!(kernel.user_cr3, USER_CR3);
        assert_eq!(kernel.kernel_cr3, PINNED_SELF_CR3);
        assert!(kernel.is_kva_split());
        assert_eq!(kernel.modules_list.len(), 2);

        // Verify diagnose module header checks ran under BOOTSTRAP_KCR3 and post-pin init read
        // hal.dll under PINNED_SELF_CR3.
        let reads = read_cr3s.borrow();
        assert!(reads.iter().any(|&(c, va)| c == BOOTSTRAP_KCR3 && va == hal_base));
        assert!(reads.iter().any(|&(c, va)| c == BOOTSTRAP_KCR3 && va == nt_base));
        assert!(reads.iter().any(|&(c, va)| c == PINNED_SELF_CR3 && va == hal_base));

        let expected = format!(
            "presence probe: 0x1337 (expected 0x1337)\n\
             user CR3: 0x{USER_CR3:x}\n\
             KvaShadowEnabled: true\n\
             self source: VA=0x{:x} GPA=0xaaaa0000\n\
             self destination: VA=0x{:x} GPA=0xbbbb0000\n\
             self virtual-copy: returned=true bytes_match=true\n\
             native kernel-module query: usable=true count=2\n\
             kernel CR3: 0x{BOOTSTRAP_KCR3:x}\n\
             module 'hal.dll': VA=0x{hal_base:x} size=0x2000 GPA=0x100100000 header_read=true bytes=4d 5a MZ=true\n\
             module 'ntoskrnl.exe': VA=0x{nt_base:x} size=0x2000 GPA=0x100200000 header_read=true bytes=4d 5a MZ=true\n\
             debugger module cache: 2 modules; ntoskrnl.exe exports=1\n",
            src_va.get(),
            dst_va.get()
        );
        assert_eq!(out, expected.as_bytes());

        // When acquire_kernel_cr3 returns None under KVA Shadow (and KvaShadowEnabled is unknown),
        // diagnose prints `kernel CR3: 0x0`, skips kernel reads, and exits 4.
        let mut fail_kernel = KernelState::new();
        let mut fail_out = Vec::new();
        let fail_code = run_with_split(
            &mut fail_kernel,
            &mut fail_out,
            || EXPECTED_PROBE,
            || None,
            || USER_CR3,
            |_, _| None,
            |cr3, _va| {
                assert_eq!(cr3, USER_CR3);
                0x0000_0000_CCCC_0000
            },
            |sc, sv, dc, dv, sz| {
                perform_verified_self_copy(USER_CR3, sc, sv, dc, dv, sz);
                true
            },
            || build_kernel_modules(&[(b"ntoskrnl.exe", nt_base, 0x2000)]),
            |_, _, _| panic!("read_virt must not run when kernel_cr3 == 0"),
            |_| panic!("resolve_self_cr3 must not run when diagnose fails before init"),
        );
        assert_eq!(fail_code, 4);
        assert_eq!(fail_kernel.user_cr3, USER_CR3);
        assert_eq!(fail_kernel.kernel_cr3, 0);
        let fail_text = String::from_utf8(fail_out).expect("ASCII");
        assert!(fail_text.contains("KvaShadowEnabled: unknown\n"));
        assert!(fail_text.contains("kernel CR3: 0x0\n"));
        assert!(fail_text.contains("header_read=false bytes=00 00 MZ=false\n"));
    }
}
