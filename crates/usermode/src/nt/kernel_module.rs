//! Loaded kernel module snapshot via `NtQuerySystemInformation(SystemModuleInformation)`.
//!
//! Reference source: `reference-hyper-reV/usermode/src/nt/kernel_module.{hpp,cpp}`.
//! Bounded byte-oriented view and ABI contract: `docs/PORTING.md` §5 #45 and
//! `docs/PORT_INTERFACE_A4_KERNEL.md`.

use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};
use core::slice;

use super::priv_guard::PrivilegeGuard;
use super::query::{QueryBuffer, SYSTEM_MODULE_INFORMATION_CLASS, query_system_information};

/// Windows `RTL_PROCESS_MODULE_INFORMATION` (x64 ABI, 296 bytes, align 8).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawKernelModule {
    pub section: *mut c_void,
    pub mapped_base: *mut c_void,
    pub image_base: *mut c_void,
    pub image_size: u32,
    pub flags: u32,
    pub load_order_index: u16,
    pub init_order_index: u16,
    pub load_count: u16,
    pub offset_to_file_name: u16,
    pub full_path: [u8; 256],
}

/// Windows `RTL_PROCESS_MODULES` header (x64 ABI: `count: u32`, 4-byte natural padding, `modules`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawModulesHeader {
    pub count: u32,
    pub modules: [RawKernelModule; 1],
}

const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(size_of::<usize>() == 8);
const _: () = assert!(size_of::<*mut c_void>() == 8);
const _: () = assert!(align_of::<*mut c_void>() == 8);
const _: () = assert!(size_of::<RawKernelModule>() == 296);
const _: () = assert!(align_of::<RawKernelModule>() == 8);
const _: () = assert!(offset_of!(RawKernelModule, section) == 0x00);
const _: () = assert!(offset_of!(RawKernelModule, mapped_base) == 0x08);
const _: () = assert!(offset_of!(RawKernelModule, image_base) == 0x10);
const _: () = assert!(offset_of!(RawKernelModule, image_size) == 0x18);
const _: () = assert!(offset_of!(RawKernelModule, flags) == 0x1C);
const _: () = assert!(offset_of!(RawKernelModule, load_order_index) == 0x20);
const _: () = assert!(offset_of!(RawKernelModule, init_order_index) == 0x22);
const _: () = assert!(offset_of!(RawKernelModule, load_count) == 0x24);
const _: () = assert!(offset_of!(RawKernelModule, offset_to_file_name) == 0x26);
const _: () = assert!(offset_of!(RawKernelModule, full_path) == 0x28);

const _: () = assert!(size_of::<RawModulesHeader>() == 304);
const _: () = assert!(align_of::<RawModulesHeader>() == 8);
const _: () = assert!(offset_of!(RawModulesHeader, count) == 0);
const _: () = assert!(offset_of!(RawModulesHeader, modules) == 8);

fn c_str_prefix(bytes: &[u8]) -> &[u8] {
    let nul_pos = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..nul_pos]
}

impl RawKernelModule {
    pub fn to_info(&self) -> KernelModuleInfo<'_> {
        let path_bytes = c_str_prefix(&self.full_path);
        let name_off = usize::from(self.offset_to_file_name);
        let name_bytes = if name_off < self.full_path.len() {
            c_str_prefix(&self.full_path[name_off..])
        } else {
            &[]
        };
        let path = core::str::from_utf8(path_bytes).unwrap_or("");
        let name = core::str::from_utf8(name_bytes).unwrap_or("");

        KernelModuleInfo {
            base: self.image_base.addr(),
            size: self.image_size,
            name,
            path,
            name_bytes,
            path_bytes,
        }
    }
}

/// Borrowed view of a loaded kernel module entry.
///
/// `name_bytes` and `path_bytes` are the authoritative exact byte views extracted
/// from the snapshot record. `name` and `path` remain compatibility presentation views
/// that independently borrow valid UTF-8 or fall back to `""` without allocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelModuleInfo<'a> {
    pub base: usize,
    pub size: u32,
    pub name: &'a str,
    pub path: &'a str,
    pub name_bytes: &'a [u8],
    pub path_bytes: &'a [u8],
}

impl KernelModuleInfo<'_> {
    pub fn is_valid(&self) -> bool {
        self.base != 0
    }
}

/// Owned snapshot of loaded kernel modules backed by an 8-byte aligned [`QueryBuffer`].
pub struct KernelModules {
    buf: QueryBuffer,
}

impl KernelModules {
    /// Acquires `SeDebugPrivilege` for the duration of the query and snapshots loaded kernel modules.
    ///
    /// Inherits [`PrivilegeGuard`]'s process-token scope, LIFO nesting, and concurrency limits.
    pub fn snapshot() -> Self {
        let dbg = PrivilegeGuard::debug();
        if !dbg.is_acquired() {
            return Self::from_query_buffer(QueryBuffer::empty());
        }
        Self::from_query_buffer(query_system_information(SYSTEM_MODULE_INFORMATION_CLASS))
    }

    /// Wraps an already-validated [`QueryBuffer`] (used by [`Self::snapshot`]).
    pub(crate) fn from_query_buffer(buf: QueryBuffer) -> Self {
        Self { buf }
    }

    /// Wraps a pre-populated 8-byte aligned `RTL_PROCESS_MODULES` buffer with an explicit
    /// logical byte length, validating `byte_len` against the initialized backing words.
    pub(crate) fn from_raw_buffer_with_len(buf: Vec<u64>, byte_len: usize) -> Option<Self> {
        QueryBuffer::from_aligned_words(buf, byte_len).map(Self::from_query_buffer)
    }

    /// Wraps a pre-populated 8-byte aligned `RTL_PROCESS_MODULES` buffer whose full
    /// initialized word extent is logical payload (compatibility constructor).
    pub fn from_raw_buffer(buf: Vec<u64>) -> Self {
        let Some(byte_len) = buf.len().checked_mul(size_of::<u64>()) else {
            return Self::from_query_buffer(QueryBuffer::empty());
        };
        Self::from_raw_buffer_with_len(buf, byte_len)
            .unwrap_or_else(|| Self::from_query_buffer(QueryBuffer::empty()))
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn raw_modules(&self) -> &[RawKernelModule] {
        let bytes = self.buf.as_bytes();
        let modules_off = offset_of!(RawModulesHeader, modules);
        if bytes.len() < modules_off {
            return &[];
        }
        let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let max_count = (bytes.len() - modules_off) / size_of::<RawKernelModule>();
        let clamped = count.min(max_count);
        if clamped == 0 {
            return &[];
        }
        // SAFETY: `self.buf` owns initialized 8-byte aligned `Vec<u64>` backing, `bytes`
        // spans `[0..self.buf.len())`, `modules_off == 8` preserves 8-byte alignment for
        // `RawKernelModule` (align 8), and `modules_off + clamped * 296 <= bytes.len()`.
        unsafe {
            let base = bytes.as_ptr().add(modules_off).cast::<RawKernelModule>();
            assert!(
                base.is_aligned(),
                "QueryBuffer non-empty backing must be 8-byte aligned"
            );
            slice::from_raw_parts(base, clamped)
        }
    }

    pub fn count(&self) -> usize {
        self.raw_modules().len()
    }

    pub fn get(&self, index: usize) -> Option<KernelModuleInfo<'_>> {
        self.raw_modules().get(index).map(RawKernelModule::to_info)
    }

    /// Case-sensitive exact-byte lookup by module file name.
    pub fn find_bytes(&self, name: &[u8]) -> Option<KernelModuleInfo<'_>> {
        self.iter().find(|m| m.name_bytes == name)
    }

    /// Case-sensitive lookup by module file name (matching `kernel_module.cpp`).
    ///
    /// Delegates to [`Self::find_bytes`] using `name.as_bytes()`, so invalid non-empty
    /// module names never match `""` merely because their UTF-8 compatibility view is empty.
    pub fn find(&self, name: &str) -> Option<KernelModuleInfo<'_>> {
        self.find_bytes(name.as_bytes())
    }

    pub fn iter(&self) -> KernelModulesIter<'_> {
        KernelModulesIter {
            inner: self.raw_modules().iter(),
        }
    }
}

pub struct KernelModulesIter<'a> {
    inner: slice::Iter<'a, RawKernelModule>,
}

impl<'a> Iterator for KernelModulesIter<'a> {
    type Item = KernelModuleInfo<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(RawKernelModule::to_info)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl ExactSizeIterator for KernelModulesIter<'_> {}

impl<'a> IntoIterator for &'a KernelModules {
    type Item = KernelModuleInfo<'a>;
    type IntoIter = KernelModulesIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_kernel_module_abi_layout() {
        assert_eq!(size_of::<RawKernelModule>(), 296);
        assert_eq!(align_of::<RawKernelModule>(), 8);
        assert_eq!(offset_of!(RawModulesHeader, count), 0);
        assert_eq!(offset_of!(RawModulesHeader, modules), 8);
    }

    #[test]
    fn parse_synthetic_modules_snapshot() {
        let total_bytes = 8 + 2 * size_of::<RawKernelModule>();
        let mut buf = vec![0u64; total_bytes / size_of::<u64>()];
        // SAFETY: `total_bytes` (`8 + 2 * 296 == 600`) is an exact multiple of 8, so `buf`
        // uniquely owns `75 * 8 == 600` initialized writable bytes; this borrow ends before
        // `buf` is accessed again below.
        let bytes: &mut [u8] =
            unsafe { slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), total_bytes) };

        // count = 2 at offset 0 (bytes 4..8 are natural x64 alignment padding)
        bytes[0..4].copy_from_slice(&2u32.to_le_bytes());

        let mut mod0 = RawKernelModule {
            section: core::ptr::null_mut(),
            mapped_base: core::ptr::null_mut(),
            image_base: 0xFFFF_F800_0100_0000usize as *mut c_void,
            image_size: 0x00A0_0000,
            flags: 0,
            load_order_index: 0,
            init_order_index: 0,
            load_count: 1,
            offset_to_file_name: 21,
            full_path: [0u8; 256],
        };
        let p0 = b"\\SystemRoot\\system32\\ntoskrnl.exe\0";
        mod0.full_path[..p0.len()].copy_from_slice(p0);

        let mut mod1 = RawKernelModule {
            section: core::ptr::null_mut(),
            mapped_base: core::ptr::null_mut(),
            image_base: 0xFFFF_F800_0200_0000usize as *mut c_void,
            image_size: 0x0005_0000,
            flags: 0,
            load_order_index: 1,
            init_order_index: 1,
            load_count: 1,
            offset_to_file_name: 29,
            full_path: [0u8; 256],
        };
        let p1 = b"\\SystemRoot\\system32\\drivers\\acpi.sys\0";
        mod1.full_path[..p1.len()].copy_from_slice(p1);

        // SAFETY: `bytes` points into 8-byte aligned `buf`; offsets 8 and 8 + 296 are 8-byte aligned.
        unsafe {
            let dst = buf
                .as_mut_ptr()
                .cast::<u8>()
                .add(8)
                .cast::<RawKernelModule>();
            dst.write(mod0);
            dst.add(1).write(mod1);
        }

        let mods = KernelModules::from_raw_buffer(buf);
        assert_eq!(mods.count(), 2);

        let ntos = mods
            .find("ntoskrnl.exe")
            .expect("ntoskrnl.exe should be found");
        assert_eq!(ntos.base, 0xFFFF_F800_0100_0000);
        assert_eq!(ntos.size, 0x00A0_0000);
        assert_eq!(ntos.name, "ntoskrnl.exe");
        assert_eq!(ntos.path, "\\SystemRoot\\system32\\ntoskrnl.exe");

        // Case-sensitive lookup
        assert!(mods.find("NTOSKRNL.EXE").is_none());

        let acpi = mods.get(1).expect("second module should exist");
        assert_eq!(acpi.name, "acpi.sys");
        assert_eq!(acpi.base, 0xFFFF_F800_0200_0000);
    }

    fn build_viable_single_module_words() -> Vec<u64> {
        let total_bytes = offset_of!(RawModulesHeader, modules) + size_of::<RawKernelModule>();
        assert_eq!(total_bytes, 304);
        let mut buf = vec![0u64; total_bytes / size_of::<u64>()];
        // SAFETY: `buf` owns `38 * 8 == 304` initialized writable bytes.
        let bytes: &mut [u8] =
            unsafe { slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), total_bytes) };
        bytes[0..4].copy_from_slice(&1u32.to_le_bytes());

        let mut mod0 = RawKernelModule {
            section: core::ptr::null_mut(),
            mapped_base: core::ptr::null_mut(),
            image_base: 0xFFFF_F800_0100_0000usize as *mut c_void,
            image_size: 0x00A0_0000,
            flags: 0,
            load_order_index: 0,
            init_order_index: 0,
            load_count: 1,
            offset_to_file_name: 21,
            full_path: [0u8; 256],
        };
        let p0 = b"\\SystemRoot\\system32\\ntoskrnl.exe\0";
        mod0.full_path[..p0.len()].copy_from_slice(p0);
        // Populate the final byte (offset 303) so the full 304-byte backing is distinct and valid.
        mod0.full_path[255] = 0x5A;

        // SAFETY: `buf` is 8-byte aligned with 304 bytes; offset 8 is 8-byte aligned for `RawKernelModule`.
        unsafe {
            let dst = buf
                .as_mut_ptr()
                .cast::<u8>()
                .add(8)
                .cast::<RawKernelModule>();
            dst.write(mod0);
        }
        buf
    }

    #[test]
    fn logical_byte_len_303_truncates_viable_304_byte_record_with_positive_control() {
        let words = build_viable_single_module_words();
        assert_eq!(words.len() * size_of::<u64>(), 304);

        // 303 logical bytes inside 304-byte initialized aligned backing: zero complete entries.
        let truncated = KernelModules::from_raw_buffer_with_len(words.clone(), 303)
            .expect("303 logical bytes fits within 304-byte initialized backing");
        assert!(!truncated.is_empty());
        assert_eq!(truncated.count(), 0);
        assert!(truncated.get(0).is_none());
        assert!(truncated.find("ntoskrnl.exe").is_none());
        assert_eq!(truncated.iter().count(), 0);

        // 304-byte positive control using the identical populated backing exposes the record.
        let full = KernelModules::from_raw_buffer_with_len(words.clone(), 304)
            .expect("304 logical bytes fits within 304-byte initialized backing");
        assert!(!full.is_empty());
        assert_eq!(full.count(), 1);
        let ntos = full
            .get(0)
            .expect("304-byte positive control must expose one module");
        assert!(ntos.is_valid());
        assert_eq!(ntos.base, 0xFFFF_F800_0100_0000);
        assert_eq!(ntos.size, 0x00A0_0000);
        assert_eq!(ntos.name, "ntoskrnl.exe");
        assert_eq!(ntos.path, "\\SystemRoot\\system32\\ntoskrnl.exe");
        assert_eq!(full.find("ntoskrnl.exe"), Some(ntos));
        assert!(full.find("NTOSKRNL.EXE").is_none());

        // Logical length beyond initialized backing is rejected before ownership publication.
        assert!(KernelModules::from_raw_buffer_with_len(words, 305).is_none());

        // Truncated 7-byte header inside 8-byte backing exposes zero entries.
        let hdr_only = vec![1u64];
        let short_hdr = KernelModules::from_raw_buffer_with_len(hdr_only, 7)
            .expect("7 logical bytes fits within 8-byte backing");
        assert!(!short_hdr.is_empty());
        assert_eq!(short_hdr.count(), 0);
    }

    #[test]
    fn query_to_kernel_modules_pipeline_respects_logical_303_vs_304_length() {
        use core::cell::{Cell, RefCell};

        use super::super::query::{QueryOsMock, with_err_sink, with_mock_os};

        struct SingleModuleQueryMock<'a> {
            backing: &'a [u8],
            reported_fill_len: u32,
            calls: Cell<usize>,
        }

        impl QueryOsMock for SingleModuleQueryMock<'_> {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                info_out: *mut c_void,
                info_size: u32,
                returned_size: *mut u32,
            ) -> i32 {
                assert_eq!(info_class, SYSTEM_MODULE_INFORMATION_CLASS);
                let call = self.calls.get();
                self.calls.set(call + 1);
                if call == 0 {
                    assert!(info_out.is_null());
                    assert_eq!(info_size, 0);
                    // SAFETY: `returned_size` is valid and aligned.
                    unsafe {
                        returned_size.write(self.backing.len() as u32);
                    }
                    0xC000_0004_u32 as i32
                } else if call == 1 {
                    assert!(!info_out.is_null());
                    assert_eq!(info_size as usize, self.backing.len());
                    // SAFETY: `info_out` is 8-byte aligned with `self.backing.len()` writable bytes.
                    unsafe {
                        let out =
                            slice::from_raw_parts_mut(info_out.cast::<u8>(), info_size as usize);
                        out.copy_from_slice(self.backing);
                        returned_size.write(self.reported_fill_len);
                    }
                    0
                } else {
                    panic!("unexpected extra NtQuerySystemInformation call");
                }
            }
        }

        let words = build_viable_single_module_words();
        // SAFETY: `words` owns `38 * 8 == 304` initialized bytes for this borrow.
        let backing_bytes = unsafe {
            slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * size_of::<u64>())
        };

        // Query returns 303 logical bytes over 304 populated backing bytes -> zero complete entries.
        {
            let logs = RefCell::new(Vec::new());
            let mock = SingleModuleQueryMock {
                backing: backing_bytes,
                reported_fill_len: 303,
                calls: Cell::new(0),
            };
            let qb = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || {
                    with_mock_os(mock, || {
                        query_system_information(SYSTEM_MODULE_INFORMATION_CLASS)
                    })
                },
            );
            assert_eq!(qb.len(), 303);
            let mods = KernelModules::from_query_buffer(qb);
            assert!(!mods.is_empty());
            assert_eq!(mods.count(), 0);
            assert!(mods.get(0).is_none());
            assert!(mods.find("ntoskrnl.exe").is_none());
            assert!(logs.borrow().is_empty());
        }

        // Positive controls: required=304 and required=0 (retaining requested=304) expose 1 entry.
        for reported_fill_len in [304u32, 0u32] {
            let logs = RefCell::new(Vec::new());
            let mock = SingleModuleQueryMock {
                backing: backing_bytes,
                reported_fill_len,
                calls: Cell::new(0),
            };
            let qb = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || {
                    with_mock_os(mock, || {
                        query_system_information(SYSTEM_MODULE_INFORMATION_CLASS)
                    })
                },
            );
            assert_eq!(qb.len(), 304);
            let mods = KernelModules::from_query_buffer(qb);
            assert_eq!(mods.count(), 1);
            let ntos = mods
                .find("ntoskrnl.exe")
                .expect("304-byte query result must expose ntoskrnl.exe");
            assert_eq!(ntos.base, 0xFFFF_F800_0100_0000);
            assert_eq!(ntos.size, 0x00A0_0000);
            assert!(logs.borrow().is_empty());
        }
    }

    fn make_raw_module(
        base: usize,
        size: u32,
        offset_to_file_name: u16,
        full_path: [u8; 256],
    ) -> RawKernelModule {
        RawKernelModule {
            section: core::ptr::null_mut(),
            mapped_base: core::ptr::null_mut(),
            image_base: base as *mut c_void,
            image_size: size,
            flags: 0,
            load_order_index: 0,
            init_order_index: 0,
            load_count: 1,
            offset_to_file_name,
            full_path,
        }
    }

    fn path_array_with_fill(prefix: &[u8], fill: u8) -> [u8; 256] {
        let mut full_path = [fill; 256];
        full_path[..prefix.len()].copy_from_slice(prefix);
        full_path
    }

    fn build_modules_backing(
        declared_count: u32,
        pad_bytes: [u8; 4],
        modules: &[RawKernelModule],
        trailing_bytes: &[u8],
    ) -> Vec<u64> {
        let body_len = 8 + modules.len() * size_of::<RawKernelModule>() + trailing_bytes.len();
        let word_count = body_len.div_ceil(size_of::<u64>());
        let mut words = vec![0xA5A5_A5A5_A5A5_A5A5u64; word_count];
        let backing_bytes = word_count * size_of::<u64>();
        {
            // SAFETY: `words` owns `backing_bytes` initialized writable bytes; this borrow
            // ends before structured `RawKernelModule` writes below.
            let raw = unsafe {
                slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), backing_bytes)
            };
            raw[0..4].copy_from_slice(&declared_count.to_le_bytes());
            raw[4..8].copy_from_slice(&pad_bytes);
            let tail_off = 8 + modules.len() * size_of::<RawKernelModule>();
            raw[tail_off..tail_off + trailing_bytes.len()].copy_from_slice(trailing_bytes);
        }
        if !modules.is_empty() {
            // SAFETY: `words` is 8-byte aligned with at least `8 + modules.len() * 296`
            // writable bytes, and `8` preserves 8-byte alignment for `RawKernelModule`.
            unsafe {
                let dst = words
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(8)
                    .cast::<RawKernelModule>();
                for (i, &module) in modules.iter().enumerate() {
                    dst.add(i).write(module);
                }
            }
        }
        words
    }

    #[test]
    fn raw_abi_layout_complete_x64_literals() {
        assert!(cfg!(target_endian = "little"));
        assert_eq!(size_of::<usize>(), 8);
        assert_eq!(size_of::<*mut c_void>(), 8);
        assert_eq!(align_of::<*mut c_void>(), 8);

        assert_eq!(size_of::<RawKernelModule>(), 296);
        assert_eq!(align_of::<RawKernelModule>(), 8);
        assert_eq!(offset_of!(RawKernelModule, section), 0x00);
        assert_eq!(offset_of!(RawKernelModule, mapped_base), 0x08);
        assert_eq!(offset_of!(RawKernelModule, image_base), 0x10);
        assert_eq!(offset_of!(RawKernelModule, image_size), 0x18);
        assert_eq!(offset_of!(RawKernelModule, flags), 0x1C);
        assert_eq!(offset_of!(RawKernelModule, load_order_index), 0x20);
        assert_eq!(offset_of!(RawKernelModule, init_order_index), 0x22);
        assert_eq!(offset_of!(RawKernelModule, load_count), 0x24);
        assert_eq!(offset_of!(RawKernelModule, offset_to_file_name), 0x26);
        assert_eq!(offset_of!(RawKernelModule, full_path), 0x28);

        assert_eq!(size_of::<RawModulesHeader>(), 304);
        assert_eq!(align_of::<RawModulesHeader>(), 8);
        assert_eq!(offset_of!(RawModulesHeader, count), 0);
        assert_eq!(offset_of!(RawModulesHeader, modules), 8);
    }

    #[test]
    fn logical_extents_declared_counts_and_poisoned_padding_bounds() {
        let mod0 = make_raw_module(
            0x0000_0000_0010_0000,
            0x0002_0000,
            21,
            path_array_with_fill(b"\\SystemRoot\\system32\\first.sys\0", 0x5A),
        );
        let mod1 = make_raw_module(
            0x0000_0000_0020_0000,
            0x0004_0000,
            21,
            path_array_with_fill(b"\\SystemRoot\\system32\\second.sys\0", 0x5B),
        );
        let two_records_601 =
            build_modules_backing(2, [0xDE, 0xAD, 0xBE, 0xEF], &[mod0, mod1], &[0xCC]);
        assert_eq!(two_records_601.len() * size_of::<u64>(), 608);

        // Length 0 is empty; short lengths 1, 4, 7, 8, and 303 are non-empty with zero records.
        for (logical_len, expected_empty) in [
            (0usize, true),
            (1, false),
            (4, false),
            (7, false),
            (8, false),
            (303, false),
        ] {
            let snap =
                KernelModules::from_raw_buffer_with_len(two_records_601.clone(), logical_len)
                    .expect("logical length fits within 608-byte initialized backing");
            assert_eq!(snap.is_empty(), expected_empty);
            assert_eq!(snap.count(), 0);
            assert!(snap.get(0).is_none());
            assert!(snap.find("first.sys").is_none());
            assert_eq!(snap.iter().count(), 0);
        }

        // 304 exposes exactly the first complete record; 599 still exposes only 1 record over
        // the identical viable 2-record backing.
        for logical_len in [304usize, 599] {
            let snap =
                KernelModules::from_raw_buffer_with_len(two_records_601.clone(), logical_len)
                    .expect("logical length fits within 608-byte initialized backing");
            assert!(!snap.is_empty());
            assert_eq!(snap.count(), 1);
            let m0 = snap.get(0).expect("first record must be visible");
            assert_eq!(m0.base, 0x0010_0000);
            assert_eq!(m0.size, 0x0002_0000);
            assert_eq!(m0.name, "first.sys");
            assert_eq!(m0.name_bytes, b"first.sys");
            assert_eq!(m0.path, "\\SystemRoot\\system32\\first.sys");
            assert_eq!(m0.path_bytes, b"\\SystemRoot\\system32\\first.sys");
            assert!(snap.get(1).is_none());
            assert!(snap.find("second.sys").is_none());
        }

        // 600 and 601 (ignoring 1 trailing partial byte) expose both records on the identical backing.
        for logical_len in [600usize, 601] {
            let snap =
                KernelModules::from_raw_buffer_with_len(two_records_601.clone(), logical_len)
                    .expect("logical length fits within 608-byte initialized backing");
            assert!(!snap.is_empty());
            assert_eq!(snap.count(), 2);
            let m0 = snap.get(0).expect("first record must be visible");
            let m1 = snap.get(1).expect("second record must be visible");
            assert_eq!(m0.base, 0x0010_0000);
            assert_eq!(m0.name_bytes, b"first.sys");
            assert_eq!(m1.base, 0x0020_0000);
            assert_eq!(m1.size, 0x0004_0000);
            assert_eq!(m1.name, "second.sys");
            assert_eq!(m1.name_bytes, b"second.sys");
            assert_eq!(m1.path, "\\SystemRoot\\system32\\second.sys");
            assert_eq!(m1.path_bytes, b"\\SystemRoot\\system32\\second.sys");
            assert!(snap.get(2).is_none());
        }

        // Exceeding initialized backing (609 > 608) is rejected.
        assert!(KernelModules::from_raw_buffer_with_len(two_records_601, 609).is_none());

        // Extra Vec capacity must never be admitted as logical or initialized backing.
        let exact_600 = build_modules_backing(2, [0xDE, 0xAD, 0xBE, 0xEF], &[mod0, mod1], &[]);
        assert_eq!(exact_600.len() * size_of::<u64>(), 600);
        let mut over_cap = Vec::with_capacity(128);
        over_cap.extend_from_slice(&exact_600);
        assert!(over_cap.capacity() * size_of::<u64>() >= 1024);
        assert!(KernelModules::from_raw_buffer_with_len(over_cap.clone(), 601).is_none());
        let cap_truncated = KernelModules::from_raw_buffer_with_len(over_cap, 599)
            .expect("599 fits within 600 initialized bytes");
        assert_eq!(cap_truncated.count(), 1);
        assert!(cap_truncated.get(1).is_none());

        // Full-word compatibility constructor and empty constructors.
        let compat = KernelModules::from_raw_buffer(exact_600);
        assert!(!compat.is_empty());
        assert_eq!(compat.count(), 2);
        assert_eq!(compat.find("second.sys").expect("second").base, 0x0020_0000);

        let empty_raw = KernelModules::from_raw_buffer(Vec::new());
        assert!(empty_raw.is_empty());
        assert_eq!(empty_raw.count(), 0);

        let empty_qb = KernelModules::from_query_buffer(QueryBuffer::empty());
        assert!(empty_qb.is_empty());
        assert_eq!(empty_qb.count(), 0);

        // Declared counts 0, 1, 2, and u32::MAX over viable 2-record backing.
        let declared_zero = build_modules_backing(0, [0xFF, 0xEE, 0xDD, 0xCC], &[mod0, mod1], &[]);
        let snap_zero = KernelModules::from_raw_buffer_with_len(declared_zero, 600)
            .expect("600 fits within 600-byte backing");
        assert!(!snap_zero.is_empty());
        assert_eq!(snap_zero.count(), 0);
        assert!(snap_zero.get(0).is_none());
        assert!(snap_zero.find("first.sys").is_none());

        let declared_one = build_modules_backing(1, [0x11, 0x22, 0x33, 0x44], &[mod0, mod1], &[]);
        let snap_one = KernelModules::from_raw_buffer_with_len(declared_one, 600)
            .expect("600 fits within 600-byte backing");
        assert!(!snap_one.is_empty());
        assert_eq!(snap_one.count(), 1);
        assert_eq!(snap_one.get(0).expect("first").name_bytes, b"first.sys");
        assert!(snap_one.get(1).is_none());
        assert!(snap_one.find("second.sys").is_none());

        let declared_max =
            build_modules_backing(u32::MAX, [0xAA, 0xBB, 0xCC, 0xDD], &[mod0, mod1], &[]);
        for (logical_len, expected_count) in [
            (7usize, 0usize),
            (8, 0),
            (303, 0),
            (304, 1),
            (599, 1),
            (600, 2),
        ] {
            let snap = KernelModules::from_raw_buffer_with_len(declared_max.clone(), logical_len)
                .expect("logical length fits within 600-byte backing");
            assert!(!snap.is_empty());
            assert_eq!(snap.count(), expected_count);
            assert!(snap.get(expected_count).is_none());
        }

        // Actual 8-byte header-only initialized allocation (one `u64` word) with maximal
        // declared count and poisoned padding: full-word `from_raw_buffer` and explicit
        // logical lengths 0, 1, 4, 7, and 8 remain bounded with zero records, while 9 is rejected.
        let header_only_8 = build_modules_backing(u32::MAX, [0xDE, 0xAD, 0xBE, 0xEF], &[], &[]);
        assert_eq!(header_only_8.len(), 1);
        assert_eq!(header_only_8.len() * size_of::<u64>(), 8);

        let full_hdr_only = KernelModules::from_raw_buffer(header_only_8.clone());
        assert!(!full_hdr_only.is_empty());
        assert_eq!(full_hdr_only.count(), 0);
        assert!(full_hdr_only.get(0).is_none());
        assert!(full_hdr_only.find("first.sys").is_none());
        assert!(full_hdr_only.find_bytes(b"first.sys").is_none());
        let mut full_hdr_it = full_hdr_only.iter();
        assert_eq!(full_hdr_it.len(), 0);
        assert_eq!(full_hdr_it.size_hint(), (0, Some(0)));
        for _ in 0..3 {
            assert!(full_hdr_it.next().is_none());
            assert_eq!(full_hdr_it.len(), 0);
            assert_eq!(full_hdr_it.size_hint(), (0, Some(0)));
        }
        assert_eq!(full_hdr_only.iter().count(), 0);

        for (logical_len, expected_empty) in [
            (0usize, true),
            (1, false),
            (4, false),
            (7, false),
            (8, false),
        ] {
            let snap = KernelModules::from_raw_buffer_with_len(header_only_8.clone(), logical_len)
                .expect("logical length fits within 8-byte header-only initialized backing");
            assert_eq!(snap.is_empty(), expected_empty);
            assert_eq!(snap.count(), 0);
            assert!(snap.get(0).is_none());
            assert!(snap.find("first.sys").is_none());
            assert!(snap.find_bytes(b"first.sys").is_none());
            let mut it = snap.iter();
            assert_eq!(it.len(), 0);
            assert_eq!(it.size_hint(), (0, Some(0)));
            for _ in 0..3 {
                assert!(it.next().is_none());
                assert_eq!(it.len(), 0);
                assert_eq!(it.size_hint(), (0, Some(0)));
            }
            assert_eq!(snap.iter().count(), 0);
        }
        assert!(KernelModules::from_raw_buffer_with_len(header_only_8, 9).is_none());
    }

    #[test]
    fn path_and_name_views_independent_bounds_and_utf8_fallback() {
        // 1. Standard ASCII path and name.
        let ascii = make_raw_module(
            0x1000,
            0x2000,
            21,
            path_array_with_fill(b"\\SystemRoot\\system32\\ntoskrnl.exe\0", 0x77),
        );
        let info = ascii.to_info();
        assert_eq!(info.base, 0x1000);
        assert_eq!(info.size, 0x2000);
        assert!(info.is_valid());
        assert_eq!(info.path_bytes, b"\\SystemRoot\\system32\\ntoskrnl.exe");
        assert_eq!(info.path, "\\SystemRoot\\system32\\ntoskrnl.exe");
        assert_eq!(info.name_bytes, b"ntoskrnl.exe");
        assert_eq!(info.name, "ntoskrnl.exe");

        // 2. Name offset 0.
        let off_zero = make_raw_module(0x1010, 0x10, 0, path_array_with_fill(b"hal.dll\0", 0x33));
        let info = off_zero.to_info();
        assert_eq!(info.path_bytes, b"hal.dll");
        assert_eq!(info.path, "hal.dll");
        assert_eq!(info.name_bytes, b"hal.dll");
        assert_eq!(info.name, "hal.dll");

        // 3. Name offset directly at the path's first NUL.
        let at_nul = make_raw_module(
            0x1020,
            0x20,
            12,
            path_array_with_fill(b"\\dir\\mod.sys\0trailing\0", 0),
        );
        let info = at_nul.to_info();
        assert_eq!(info.path_bytes, b"\\dir\\mod.sys");
        assert_eq!(info.path, "\\dir\\mod.sys");
        assert_eq!(info.name_bytes, b"");
        assert_eq!(info.name, "");

        // 4. Name offset AFTER an earlier path NUL with a valid separately terminated second string.
        let after_nul = make_raw_module(
            0x1030,
            0x30,
            11,
            path_array_with_fill(b"\\dir\\early\0second.sys\0ignored", 0x22),
        );
        let info = after_nul.to_info();
        assert_eq!(info.path_bytes, b"\\dir\\early");
        assert_eq!(info.path, "\\dir\\early");
        assert_eq!(info.name_bytes, b"second.sys");
        assert_eq!(info.name, "second.sys");

        // 5. Name offset 255: both non-NUL final byte and terminal NUL at index 255.
        let mut off_255_non_nul_buf = [b'a'; 256];
        off_255_non_nul_buf[4] = 0;
        off_255_non_nul_buf[255] = b'Z';
        let off_255_non_nul = make_raw_module(0x1040, 0x40, 255, off_255_non_nul_buf);
        let info = off_255_non_nul.to_info();
        assert_eq!(info.path_bytes, b"aaaa");
        assert_eq!(info.path, "aaaa");
        assert_eq!(info.name_bytes, b"Z");
        assert_eq!(info.name, "Z");

        let mut terminal_nul_buf = [b'p'; 256];
        terminal_nul_buf[252..255].copy_from_slice(b"end");
        terminal_nul_buf[255] = 0;
        let off_255_nul = make_raw_module(0x1048, 0x48, 255, terminal_nul_buf);
        let info = off_255_nul.to_info();
        assert_eq!(info.path_bytes.len(), 255);
        assert_eq!(info.path_bytes, &terminal_nul_buf[..255]);
        assert_eq!(info.path.len(), 255);
        assert_eq!(info.name_bytes, b"");
        assert_eq!(info.name, "");

        let terminal_nul_name = make_raw_module(0x104C, 0x4C, 252, terminal_nul_buf);
        let info = terminal_nul_name.to_info();
        assert_eq!(info.path_bytes.len(), 255);
        assert_eq!(info.name_bytes, b"end");
        assert_eq!(info.name, "end");

        // 6. Out-of-range offsets 256 and 65535 yield empty name without altering base/size/validity.
        for (base, size, off) in [(0x1050usize, 0x50u32, 256u16), (0x1060, 0x60, u16::MAX)] {
            let oob = make_raw_module(
                base,
                size,
                off,
                path_array_with_fill(b"\\valid\\path.sys\0", 0x44),
            );
            let info = oob.to_info();
            assert_eq!(info.base, base);
            assert_eq!(info.size, size);
            assert!(info.is_valid());
            assert_eq!(info.path_bytes, b"\\valid\\path.sys");
            assert_eq!(info.path, "\\valid\\path.sys");
            assert_eq!(info.name_bytes, b"");
            assert_eq!(info.name, "");
        }

        // 7. No-terminator 256-byte case at both offset 252 and offset 0.
        let mut no_nul_buf = [b'x'; 256];
        no_nul_buf[252..256].copy_from_slice(b"tail");
        let no_nul_tail = make_raw_module(0x1070, 0x70, 252, no_nul_buf);
        let info = no_nul_tail.to_info();
        assert_eq!(info.path_bytes.len(), 256);
        assert_eq!(info.path_bytes, &no_nul_buf[..]);
        assert_eq!(info.path.len(), 256);
        assert_eq!(info.name_bytes, b"tail");
        assert_eq!(info.name, "tail");

        let no_nul_all = make_raw_module(0x1078, 0x78, 0, no_nul_buf);
        let info = no_nul_all.to_info();
        assert_eq!(info.path_bytes, &no_nul_buf[..]);
        assert_eq!(info.name_bytes, &no_nul_buf[..]);
        assert_eq!(info.name.len(), 256);

        // 8. Invalid UTF-8 path prefix with valid ASCII name.
        let invalid_path_valid_name = make_raw_module(
            0x1080,
            0x80,
            4,
            path_array_with_fill(
                &[
                    b'\\', 0xFF, 0xFE, b'\\', b'o', b'k', b'.', b's', b'y', b's', 0,
                ],
                0,
            ),
        );
        let info = invalid_path_valid_name.to_info();
        assert_eq!(info.base, 0x1080);
        assert_eq!(info.size, 0x80);
        assert!(info.is_valid());
        assert_eq!(
            info.path_bytes,
            &[b'\\', 0xFF, 0xFE, b'\\', b'o', b'k', b'.', b's', b'y', b's']
        );
        assert_eq!(info.path, "");
        assert_eq!(info.name_bytes, b"ok.sys");
        assert_eq!(info.name, "ok.sys");

        // 9. Valid UTF-8 path with independent invalid UTF-8 name after path NUL.
        let valid_path_invalid_name = make_raw_module(
            0x1090,
            0x90,
            4,
            path_array_with_fill(&[b'\\', b'o', b'k', 0, 0xFF, 0x80, b'x', 0], 0),
        );
        let info = valid_path_invalid_name.to_info();
        assert_eq!(info.base, 0x1090);
        assert_eq!(info.size, 0x90);
        assert!(info.is_valid());
        assert_eq!(info.path_bytes, b"\\ok");
        assert_eq!(info.path, "\\ok");
        assert_eq!(info.name_bytes, &[0xFF, 0x80, b'x']);
        assert_eq!(info.name, "");

        // 10. Split-codepoint name offset: valid UTF-8 path, name starts mid-codepoint at 0xA9.
        let utf8_path = "\\dir\\caf\u{00E9}.sys\0";
        assert_eq!(utf8_path.as_bytes()[8], 0xC3);
        assert_eq!(utf8_path.as_bytes()[9], 0xA9);
        let split_cp = make_raw_module(
            0x10A0,
            0xA0,
            9,
            path_array_with_fill(utf8_path.as_bytes(), 0),
        );
        let info = split_cp.to_info();
        assert_eq!(info.base, 0x10A0);
        assert_eq!(info.size, 0xA0);
        assert!(info.is_valid());
        assert_eq!(info.path_bytes, "\\dir\\caf\u{00E9}.sys".as_bytes());
        assert_eq!(info.path, "\\dir\\caf\u{00E9}.sys");
        assert_eq!(info.name_bytes, &[0xA9, b'.', b's', b'y', b's']);
        assert_eq!(info.name, "");
    }

    #[test]
    fn lookup_semantics_duplicates_invalid_utf8_and_validity_rules() {
        // Default value is zeroed and all four slices are empty.
        let def = KernelModuleInfo::default();
        assert_eq!(def.base, 0);
        assert_eq!(def.size, 0);
        assert_eq!(def.name, "");
        assert_eq!(def.path, "");
        assert_eq!(def.name_bytes, b"");
        assert_eq!(def.path_bytes, b"");
        assert!(!def.is_valid());

        // Authorized public struct literal construction with explicit byte fields or Default tail.
        let literal_full = KernelModuleInfo {
            base: 0x2000,
            size: 0,
            name: "a.sys",
            path: "\\a.sys",
            name_bytes: b"a.sys",
            path_bytes: b"\\a.sys",
        };
        assert!(literal_full.is_valid());
        let literal_tail = KernelModuleInfo {
            base: 0x3000,
            ..Default::default()
        };
        assert!(literal_tail.is_valid());
        assert_eq!(literal_tail.size, 0);
        assert_eq!(literal_tail.name_bytes, b"");
        assert_eq!(literal_tail.path_bytes, b"");

        let mod_invalid_name = make_raw_module(
            0x3000,
            0x300,
            5,
            path_array_with_fill(&[b'\\', b'd', b'i', b'r', b'\\', 0xFF, 0xFE, 0], 0),
        );
        let mod_dup_first = make_raw_module(
            0x4000,
            0x100,
            5,
            path_array_with_fill(b"\\dir\\dup.sys\0", 0),
        );
        let mod_dup_second = make_raw_module(
            0x5000,
            0x200,
            5,
            path_array_with_fill(b"\\dir\\dup.sys\0", 0),
        );
        let mod_empty_name = make_raw_module(
            0x6000,
            0x600,
            8,
            path_array_with_fill(b"\\dir\\nul\0after\0", 0),
        );
        let mod_oob_empty = make_raw_module(
            0x7000,
            0x700,
            256,
            path_array_with_fill(b"\\dir\\oob.sys\0", 0),
        );
        let mod_base_zero = make_raw_module(
            0,
            0x800,
            5,
            path_array_with_fill(b"\\dir\\zero_base.sys\0", 0),
        );
        let mod_size_zero = make_raw_module(
            0x9000,
            0,
            5,
            path_array_with_fill(b"\\dir\\zero_size.sys\0", 0),
        );
        let mod_nul_tail = make_raw_module(
            0xA000,
            0xA00,
            5,
            path_array_with_fill(b"\\dir\\nul.sys\0after\0", 0),
        );

        let backing = build_modules_backing(
            8,
            [0x12, 0x34, 0x56, 0x78],
            &[
                mod_invalid_name,
                mod_dup_first,
                mod_dup_second,
                mod_empty_name,
                mod_oob_empty,
                mod_base_zero,
                mod_size_zero,
                mod_nul_tail,
            ],
            &[],
        );
        let mods = KernelModules::from_raw_buffer(backing);
        assert_eq!(mods.count(), 8);

        // Duplicate names return first match in source order.
        let dup_str = mods.find("dup.sys").expect("dup.sys should match");
        let dup_bytes = mods
            .find_bytes(b"dup.sys")
            .expect("dup.sys bytes should match");
        assert_eq!(dup_str, dup_bytes);
        assert_eq!(dup_str.base, 0x4000);
        assert_eq!(dup_str.size, 0x100);

        // Case mismatch and miss.
        assert!(mods.find("DUP.SYS").is_none());
        assert!(mods.find_bytes(b"Dup.sys").is_none());
        assert!(mods.find("missing.sys").is_none());
        assert!(mods.find_bytes(b"missing.sys").is_none());

        // Invalid non-empty UTF-8 record has `name == ""` but MUST NOT match `find("")`;
        // `find("")` skips index 0 and returns the first genuine empty name at index 3.
        let invalid_rec = mods.get(0).expect("invalid UTF-8 record exists");
        assert_eq!(invalid_rec.name, "");
        assert_eq!(invalid_rec.name_bytes, &[0xFF, 0xFE]);
        assert!(invalid_rec.is_valid());

        let empty_str = mods.find("").expect("genuine empty name should match");
        let empty_bytes = mods
            .find_bytes(b"")
            .expect("genuine empty bytes should match");
        assert_eq!(empty_str, empty_bytes);
        assert_eq!(empty_str.base, 0x6000);

        // `find_bytes` hits invalid UTF-8 directly by exact bytes.
        let invalid_hit = mods
            .find_bytes(&[0xFF, 0xFE])
            .expect("find_bytes must match exact invalid UTF-8 bytes");
        assert_eq!(invalid_hit, invalid_rec);

        // Isolated invalid-nonempty-name snapshot rejects `find("")` and `find_bytes(b"")`.
        let only_invalid = KernelModules::from_raw_buffer(build_modules_backing(
            1,
            [0; 4],
            &[mod_invalid_name],
            &[],
        ));
        assert!(only_invalid.find("").is_none());
        assert!(only_invalid.find_bytes(b"").is_none());
        assert_eq!(
            only_invalid
                .find_bytes(&[0xFF, 0xFE])
                .expect("invalid hit")
                .base,
            0x3000
        );

        // Isolated out-of-range offset (256) snapshot matches empty search.
        let only_oob =
            KernelModules::from_raw_buffer(build_modules_backing(1, [0; 4], &[mod_oob_empty], &[]));
        assert_eq!(only_oob.find("").expect("oob empty fallback").base, 0x7000);
        assert_eq!(
            only_oob.find_bytes(b"").expect("oob empty bytes").base,
            0x7000
        );

        // Embedded NULs in search arguments are never stripped.
        assert_eq!(mods.find("nul.sys").expect("positive control").base, 0xA000);
        assert_eq!(
            mods.find_bytes(b"nul.sys").expect("positive control").base,
            0xA000
        );
        assert!(mods.find("nul.sys\0").is_none());
        assert!(mods.find("nul.sys\0after").is_none());
        assert!(mods.find_bytes(b"nul.sys\0").is_none());
        assert!(mods.find_bytes(b"nul.sys\0after").is_none());
        assert!(mods.find("\0").is_none());
        assert!(mods.find_bytes(b"\0").is_none());

        // Base-zero record remains enumerable and lookup-visible, but `!is_valid()`.
        let zbase = mods.get(5).expect("base-zero record must not be filtered");
        assert_eq!(zbase.base, 0);
        assert_eq!(zbase.size, 0x800);
        assert!(!zbase.is_valid());
        assert_eq!(mods.find("zero_base.sys"), Some(zbase));
        assert_eq!(mods.find_bytes(b"zero_base.sys"), Some(zbase));

        // Size-zero record with nonzero base remains valid.
        let zsize = mods.get(6).expect("size-zero record exists");
        assert_eq!(zsize.base, 0x9000);
        assert_eq!(zsize.size, 0);
        assert!(zsize.is_valid());
        assert_eq!(mods.find("zero_size.sys"), Some(zsize));
    }

    #[test]
    fn iteration_exact_size_exhaustion_bounds_and_borrowed_backing() {
        let m0 = make_raw_module(
            0x1000,
            0x111,
            5,
            path_array_with_fill(b"\\dir\\alpha.sys\0", 0),
        );
        let m1 = make_raw_module(
            0,
            0x222,
            5,
            path_array_with_fill(&[b'\\', b'd', b'i', b'r', b'\\', 0xFE, 0xFF, 0], 0),
        );
        let m2 = make_raw_module(
            0x3000,
            0x333,
            5,
            path_array_with_fill(b"\\dir\\gamma.sys\0", 0),
        );
        let backing = build_modules_backing(3, [0x99; 4], &[m0, m1, m2], &[]);
        let mods = KernelModules::from_raw_buffer(backing);
        assert_eq!(mods.count(), 3);

        // Exact order, ExactSizeIterator::len, and size_hint before and after every step.
        let mut iter = mods.iter();
        assert_eq!(iter.len(), 3);
        assert_eq!(iter.size_hint(), (3, Some(3)));

        let step0 = iter.next().expect("record 0");
        assert_eq!(step0, mods.get(0).expect("get(0)"));
        assert_eq!(step0.name_bytes, b"alpha.sys");
        assert_eq!(iter.len(), 2);
        assert_eq!(iter.size_hint(), (2, Some(2)));

        let step1 = iter.next().expect("record 1");
        assert_eq!(step1, mods.get(1).expect("get(1)"));
        assert_eq!(step1.base, 0);
        assert!(!step1.is_valid());
        assert_eq!(step1.name_bytes, &[0xFE, 0xFF]);
        assert_eq!(iter.len(), 1);
        assert_eq!(iter.size_hint(), (1, Some(1)));

        let step2 = iter.next().expect("record 2");
        assert_eq!(step2, mods.get(2).expect("get(2)"));
        assert_eq!(step2.name_bytes, b"gamma.sys");
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.size_hint(), (0, Some(0)));

        // Repeated exhaustion stays None without fixture-added `.fuse()`.
        for _ in 0..3 {
            assert!(iter.next().is_none());
            assert_eq!(iter.len(), 0);
            assert_eq!(iter.size_hint(), (0, Some(0)));
        }

        // IntoIterator for &KernelModules preserves exact order.
        let mut via_into = Vec::new();
        for item in &mods {
            via_into.push(item);
        }
        assert_eq!(via_into, vec![step0, step1, step2]);

        // Out-of-bounds lookups return None, including usize::MAX.
        assert!(mods.get(mods.count()).is_none());
        assert!(mods.get(mods.count() + 1).is_none());
        assert!(mods.get(usize::MAX).is_none());

        // Borrowed views point directly into the live owning QueryBuffer backing at exact offsets.
        let buf_range = mods.buf.as_bytes().as_ptr_range();
        let buf_start = buf_range.start.addr();
        let buf_end = buf_range.end.addr();
        let rec0 = mods.get(0).expect("rec0");
        let rec0_found = mods.find("alpha.sys").expect("rec0 found");
        let expected_path_addr = buf_start + 8 + offset_of!(RawKernelModule, full_path);
        let expected_name_addr = expected_path_addr + 5;
        assert!(rec0.path_bytes.as_ptr().addr() >= buf_start);
        assert!(rec0.path_bytes.as_ptr().addr() < buf_end);
        assert_eq!(rec0.path_bytes.as_ptr().addr(), expected_path_addr);
        assert_eq!(rec0.path.as_ptr().addr(), expected_path_addr);
        assert_eq!(rec0.name_bytes.as_ptr().addr(), expected_name_addr);
        assert_eq!(rec0.name.as_ptr().addr(), expected_name_addr);
        assert_eq!(rec0_found.path_bytes.as_ptr().addr(), expected_path_addr);
        assert_eq!(rec0_found.name_bytes.as_ptr().addr(), expected_name_addr);

        let rec2 = mods.get(2).expect("rec2");
        let expected_rec2_path = buf_start
            + 8
            + 2 * size_of::<RawKernelModule>()
            + offset_of!(RawKernelModule, full_path);
        assert_eq!(rec2.path_bytes.as_ptr().addr(), expected_rec2_path);
        assert_eq!(rec2.name_bytes.as_ptr().addr(), expected_rec2_path + 5);

        // Zero, short (7B, 303B), and declared-zero snapshots iterate cleanly and stay fused.
        let raw_one = build_modules_backing(1, [0; 4], &[m0], &[]);
        let raw_decl_zero = build_modules_backing(0, [0; 4], &[m0], &[]);
        let empty_cases = [
            KernelModules::from_query_buffer(QueryBuffer::empty()),
            KernelModules::from_raw_buffer_with_len(raw_one.clone(), 7).expect("7B"),
            KernelModules::from_raw_buffer_with_len(raw_one, 303).expect("303B"),
            KernelModules::from_raw_buffer_with_len(raw_decl_zero, 304).expect("declared-zero"),
        ];
        for snap in &empty_cases {
            assert_eq!(snap.count(), 0);
            assert!(snap.get(0).is_none());
            assert!(snap.get(usize::MAX).is_none());
            let mut it = snap.into_iter();
            assert_eq!(it.len(), 0);
            assert_eq!(it.size_hint(), (0, Some(0)));
            for _ in 0..3 {
                assert!(it.next().is_none());
                assert_eq!(it.len(), 0);
                assert_eq!(it.size_hint(), (0, Some(0)));
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum SnapshotEvent {
        PrivAdjust {
            privilege: u32,
            enable: u8,
            current_thread: u8,
            initial_prev: u8,
        },
        PrivErr(String),
        QueryProbe {
            info_class: u32,
            info_size: u32,
        },
        QueryFill {
            info_class: u32,
            info_size: u32,
        },
        QueryErr(String),
        CallerResumed,
    }

    fn panic_payload_str(payload: &(dyn std::any::Any + Send)) -> Option<&str> {
        if let Some(s) = payload.downcast_ref::<&'static str>() {
            Some(*s)
        } else if let Some(s) = payload.downcast_ref::<String>() {
            Some(s.as_str())
        } else {
            None
        }
    }

    fn assert_controlled_snapshot_usable() {
        use core::cell::{Cell, RefCell};

        use super::super::priv_guard::{
            SE_DEBUG_PRIVILEGE, with_err_sink as with_priv_err_sink, with_mock_adjust,
        };
        use super::super::query::{
            QueryOsMock, with_err_sink as with_query_err_sink, with_mock_os,
        };

        struct ControlledQueryMock<'a> {
            backing: &'a [u8],
            events: &'a RefCell<Vec<SnapshotEvent>>,
            calls: Cell<usize>,
        }

        impl QueryOsMock for ControlledQueryMock<'_> {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                info_out: *mut c_void,
                info_size: u32,
                returned_size: *mut u32,
            ) -> i32 {
                assert_eq!(info_class, SYSTEM_MODULE_INFORMATION_CLASS);
                let call = self.calls.get();
                self.calls.set(call + 1);
                if call == 0 {
                    assert!(info_out.is_null());
                    assert_eq!(info_size, 0);
                    self.events.borrow_mut().push(SnapshotEvent::QueryProbe {
                        info_class,
                        info_size,
                    });
                    // SAFETY: `returned_size` is valid and aligned.
                    unsafe {
                        returned_size.write(self.backing.len() as u32);
                    }
                    0xC000_0004_u32 as i32
                } else if call == 1 {
                    assert!(!info_out.is_null());
                    assert_eq!(info_size as usize, self.backing.len());
                    self.events.borrow_mut().push(SnapshotEvent::QueryFill {
                        info_class,
                        info_size,
                    });
                    // SAFETY: `info_out` has `info_size` writable bytes and `returned_size` is valid.
                    unsafe {
                        let out =
                            slice::from_raw_parts_mut(info_out.cast::<u8>(), info_size as usize);
                        out.copy_from_slice(self.backing);
                        returned_size.write(self.backing.len() as u32);
                    }
                    0
                } else {
                    panic!("unexpected extra NtQuerySystemInformation call in controlled check");
                }
            }
        }

        let words = build_viable_single_module_words();
        // SAFETY: `words` owns `38 * 8 == 304` initialized bytes for this borrow.
        let backing = unsafe {
            slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * size_of::<u64>())
        };
        let events = RefCell::new(Vec::new());
        let priv_calls = Cell::new(0usize);

        let mods = with_priv_err_sink(
            |m| events.borrow_mut().push(SnapshotEvent::PrivErr(m)),
            || {
                with_query_err_sink(
                    |m| events.borrow_mut().push(SnapshotEvent::QueryErr(m)),
                    || {
                        with_mock_adjust(
                            |privilege, enable, current_thread, prev| {
                                let initial_prev = *prev;
                                let call = priv_calls.get();
                                priv_calls.set(call + 1);
                                events.borrow_mut().push(SnapshotEvent::PrivAdjust {
                                    privilege,
                                    enable,
                                    current_thread,
                                    initial_prev,
                                });
                                if call == 0 {
                                    *prev = 0;
                                    0
                                } else if call == 1 {
                                    *prev = 1;
                                    0
                                } else {
                                    0
                                }
                            },
                            || {
                                let mock = ControlledQueryMock {
                                    backing,
                                    events: &events,
                                    calls: Cell::new(0),
                                };
                                with_mock_os(mock, KernelModules::snapshot)
                            },
                        )
                    },
                )
            },
        );
        events.borrow_mut().push(SnapshotEvent::CallerResumed);

        assert_eq!(priv_calls.get(), 2);
        assert_eq!(
            *events.borrow(),
            vec![
                SnapshotEvent::PrivAdjust {
                    privilege: SE_DEBUG_PRIVILEGE,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                SnapshotEvent::QueryProbe {
                    info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                    info_size: 0,
                },
                SnapshotEvent::QueryFill {
                    info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                    info_size: 304,
                },
                SnapshotEvent::PrivAdjust {
                    privilege: SE_DEBUG_PRIVILEGE,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
                SnapshotEvent::CallerResumed,
            ]
        );
        assert_eq!(mods.count(), 1);
        assert_eq!(
            mods.find("ntoskrnl.exe").expect("ntoskrnl.exe").base,
            0xFFFF_F800_0100_0000
        );
    }

    #[test]
    fn snapshot_failed_privilege_skips_query_and_logs_exact_diagnostic() {
        use core::cell::{Cell, RefCell};

        use super::super::priv_guard::{
            SE_DEBUG_PRIVILEGE, with_err_sink as with_priv_err_sink, with_mock_adjust,
        };
        use super::super::query::{
            QueryOsMock, with_err_sink as with_query_err_sink, with_mock_os,
        };

        struct TrapQueryMock<'a> {
            events: &'a RefCell<Vec<SnapshotEvent>>,
            calls: &'a Cell<usize>,
        }

        impl QueryOsMock for TrapQueryMock<'_> {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                _info_out: *mut c_void,
                info_size: u32,
                _returned_size: *mut u32,
            ) -> i32 {
                self.calls.set(self.calls.get() + 1);
                self.events.borrow_mut().push(SnapshotEvent::QueryProbe {
                    info_class,
                    info_size,
                });
                0xC000_0001_u32 as i32
            }
        }

        let events = RefCell::new(Vec::new());
        let priv_calls = Cell::new(0usize);
        let query_calls = Cell::new(0usize);

        let mods = with_priv_err_sink(
            |m| events.borrow_mut().push(SnapshotEvent::PrivErr(m)),
            || {
                with_query_err_sink(
                    |m| events.borrow_mut().push(SnapshotEvent::QueryErr(m)),
                    || {
                        with_mock_adjust(
                            |privilege, enable, current_thread, prev| {
                                let initial_prev = *prev;
                                let call = priv_calls.get();
                                priv_calls.set(call + 1);
                                events.borrow_mut().push(SnapshotEvent::PrivAdjust {
                                    privilege,
                                    enable,
                                    current_thread,
                                    initial_prev,
                                });
                                if call == 0 {
                                    // Populate `*prev` even on failure to verify guard stays unacquired.
                                    *prev = 1;
                                    0xC000_0061_u32 as i32
                                } else {
                                    0
                                }
                            },
                            || {
                                with_mock_os(
                                    TrapQueryMock {
                                        events: &events,
                                        calls: &query_calls,
                                    },
                                    KernelModules::snapshot,
                                )
                            },
                        )
                    },
                )
            },
        );
        events.borrow_mut().push(SnapshotEvent::CallerResumed);

        assert!(mods.is_empty());
        assert_eq!(mods.count(), 0);
        assert!(mods.get(0).is_none());
        assert_eq!(
            priv_calls.get(),
            1,
            "failed acquire must not trigger restore"
        );
        assert_eq!(
            query_calls.get(),
            0,
            "NtQuerySystemInformation must not be called when privilege acquisition fails"
        );
        assert_eq!(
            *events.borrow(),
            vec![
                SnapshotEvent::PrivAdjust {
                    privilege: SE_DEBUG_PRIVILEGE,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                SnapshotEvent::PrivErr(
                    "RtlAdjustPrivilege(20) failed: NTSTATUS=0xc0000061".to_string()
                ),
                SnapshotEvent::CallerResumed,
            ]
        );
    }

    #[test]
    fn snapshot_success_ordering_prev_states_signed_status_and_restore_failure_ignored() {
        use core::cell::{Cell, RefCell};

        use super::super::priv_guard::{
            SE_DEBUG_PRIVILEGE, with_err_sink as with_priv_err_sink, with_mock_adjust,
        };
        use super::super::query::{
            QueryOsMock, with_err_sink as with_query_err_sink, with_mock_os,
        };

        struct RecordingQueryMock<'a> {
            backing: &'a [u8],
            events: &'a RefCell<Vec<SnapshotEvent>>,
            calls: Cell<usize>,
        }

        impl QueryOsMock for RecordingQueryMock<'_> {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                info_out: *mut c_void,
                info_size: u32,
                returned_size: *mut u32,
            ) -> i32 {
                assert_eq!(info_class, SYSTEM_MODULE_INFORMATION_CLASS);
                let call = self.calls.get();
                self.calls.set(call + 1);
                if call == 0 {
                    assert!(info_out.is_null());
                    assert_eq!(info_size, 0);
                    self.events.borrow_mut().push(SnapshotEvent::QueryProbe {
                        info_class,
                        info_size,
                    });
                    // SAFETY: `returned_size` is valid and aligned.
                    unsafe {
                        returned_size.write(self.backing.len() as u32);
                    }
                    0xC000_0004_u32 as i32
                } else if call == 1 {
                    assert!(!info_out.is_null());
                    assert_eq!(info_size as usize, self.backing.len());
                    self.events.borrow_mut().push(SnapshotEvent::QueryFill {
                        info_class,
                        info_size,
                    });
                    // SAFETY: `info_out` has `info_size` writable bytes and `returned_size` is valid.
                    unsafe {
                        let out =
                            slice::from_raw_parts_mut(info_out.cast::<u8>(), info_size as usize);
                        out.copy_from_slice(self.backing);
                        returned_size.write(self.backing.len() as u32);
                    }
                    0
                } else {
                    panic!("unexpected extra NtQuerySystemInformation call");
                }
            }
        }

        let mod0 = make_raw_module(
            0x0000_0000_1111_0000,
            0x000A_0000,
            21,
            path_array_with_fill(b"\\SystemRoot\\system32\\ntoskrnl.exe\0", 0),
        );
        let mod1 = make_raw_module(
            0x0000_0000_2222_0000,
            0x0005_0000,
            29,
            path_array_with_fill(b"\\SystemRoot\\system32\\drivers\\acpi.sys\0", 0),
        );
        let words = build_modules_backing(2, [0xAA, 0xBB, 0xCC, 0xDD], &[mod0, mod1], &[]);
        // SAFETY: `words` owns `75 * 8 == 600` initialized bytes for this borrow.
        let backing = unsafe {
            slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * size_of::<u64>())
        };
        assert_eq!(backing.len(), 600);

        let cases = [
            (0u8, 0i32, 0i32),
            (1u8, 0i32, 0i32),
            (0xA5u8, 0x0000_0103i32, 0xC000_0001_u32 as i32),
            (0xA5u8, i32::MAX, 0xC000_0061_u32 as i32),
        ];

        for (prev_state, acquire_status, restore_status) in cases {
            let events = RefCell::new(Vec::new());
            let priv_calls = Cell::new(0usize);

            let mods = with_priv_err_sink(
                |m| events.borrow_mut().push(SnapshotEvent::PrivErr(m)),
                || {
                    with_query_err_sink(
                        |m| events.borrow_mut().push(SnapshotEvent::QueryErr(m)),
                        || {
                            with_mock_adjust(
                                |privilege, enable, current_thread, prev| {
                                    let initial_prev = *prev;
                                    let call = priv_calls.get();
                                    priv_calls.set(call + 1);
                                    events.borrow_mut().push(SnapshotEvent::PrivAdjust {
                                        privilege,
                                        enable,
                                        current_thread,
                                        initial_prev,
                                    });
                                    if call == 0 {
                                        *prev = prev_state;
                                        acquire_status
                                    } else if call == 1 {
                                        *prev = 0x5A;
                                        restore_status
                                    } else {
                                        0
                                    }
                                },
                                || {
                                    let mock = RecordingQueryMock {
                                        backing,
                                        events: &events,
                                        calls: Cell::new(0),
                                    };
                                    with_mock_os(mock, KernelModules::snapshot)
                                },
                            )
                        },
                    )
                },
            );
            events.borrow_mut().push(SnapshotEvent::CallerResumed);

            assert_eq!(priv_calls.get(), 2);
            assert_eq!(
                *events.borrow(),
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::QueryProbe {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 0,
                    },
                    SnapshotEvent::QueryFill {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 600,
                    },
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: prev_state,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::CallerResumed,
                ]
            );

            // Populated snapshot data survives privilege restoration.
            assert!(!mods.is_empty());
            assert_eq!(mods.count(), 2);
            let ntos = mods.find("ntoskrnl.exe").expect("ntoskrnl.exe");
            assert_eq!(ntos.base, 0x1111_0000);
            assert_eq!(ntos.size, 0x000A_0000);
            assert_eq!(ntos.name_bytes, b"ntoskrnl.exe");
            assert_eq!(ntos.path_bytes, b"\\SystemRoot\\system32\\ntoskrnl.exe");
            let acpi = mods.get(1).expect("acpi.sys");
            assert_eq!(acpi.base, 0x2222_0000);
            assert_eq!(acpi.size, 0x0005_0000);
            assert_eq!(acpi.name_bytes, b"acpi.sys");
        }
    }

    #[test]
    fn snapshot_empty_or_failed_query_still_restores_previous_state() {
        use core::cell::{Cell, RefCell};

        use super::super::priv_guard::{
            SE_DEBUG_PRIVILEGE, with_err_sink as with_priv_err_sink, with_mock_adjust,
        };
        use super::super::query::{
            QueryOsMock, with_err_sink as with_query_err_sink, with_mock_os,
        };

        #[derive(Clone, Copy)]
        enum FailKind {
            EmptyProbe,
            FillUnsuccessful,
            FillOverreportedLength,
        }

        struct FailingQueryMock<'a> {
            kind: FailKind,
            events: &'a RefCell<Vec<SnapshotEvent>>,
            calls: Cell<usize>,
        }

        impl QueryOsMock for FailingQueryMock<'_> {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                info_out: *mut c_void,
                info_size: u32,
                returned_size: *mut u32,
            ) -> i32 {
                assert_eq!(info_class, SYSTEM_MODULE_INFORMATION_CLASS);
                let call = self.calls.get();
                self.calls.set(call + 1);
                if call == 0 {
                    assert!(info_out.is_null());
                    assert_eq!(info_size, 0);
                    self.events.borrow_mut().push(SnapshotEvent::QueryProbe {
                        info_class,
                        info_size,
                    });
                    match self.kind {
                        FailKind::EmptyProbe => {
                            // SAFETY: `returned_size` is valid and aligned.
                            unsafe {
                                returned_size.write(0);
                            }
                            0
                        }
                        FailKind::FillUnsuccessful | FailKind::FillOverreportedLength => {
                            // SAFETY: `returned_size` is valid and aligned.
                            unsafe {
                                returned_size.write(304);
                            }
                            0xC000_0004_u32 as i32
                        }
                    }
                } else if call == 1 {
                    assert!(!info_out.is_null());
                    assert_eq!(info_size, 304);
                    self.events.borrow_mut().push(SnapshotEvent::QueryFill {
                        info_class,
                        info_size,
                    });
                    match self.kind {
                        FailKind::EmptyProbe => {
                            panic!("empty probe must not proceed to fill")
                        }
                        FailKind::FillUnsuccessful => {
                            // SAFETY: `returned_size` is valid and aligned.
                            unsafe {
                                returned_size.write(0);
                            }
                            0xC000_0001_u32 as i32
                        }
                        FailKind::FillOverreportedLength => {
                            // SAFETY: `returned_size` is valid and aligned.
                            unsafe {
                                returned_size.write(305);
                            }
                            0
                        }
                    }
                } else {
                    panic!("unexpected extra NtQuerySystemInformation call");
                }
            }
        }

        let cases = [
            (
                FailKind::EmptyProbe,
                0xA5u8,
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::QueryProbe {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 0,
                    },
                    SnapshotEvent::QueryErr(
                        "NtQuerySystemInformation(11) failed: NTSTATUS=0x00000000 required_bytes=0"
                            .to_string(),
                    ),
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 0xA5,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::CallerResumed,
                ],
            ),
            (
                FailKind::FillUnsuccessful,
                1u8,
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::QueryProbe {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 0,
                    },
                    SnapshotEvent::QueryFill {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 304,
                    },
                    SnapshotEvent::QueryErr(
                        "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000001 required_bytes=0"
                            .to_string(),
                    ),
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::CallerResumed,
                ],
            ),
            (
                FailKind::FillOverreportedLength,
                0u8,
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::QueryProbe {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 0,
                    },
                    SnapshotEvent::QueryFill {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 304,
                    },
                    SnapshotEvent::QueryErr(
                        "NtQuerySystemInformation(11) returned an invalid output length"
                            .to_string(),
                    ),
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 0,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::CallerResumed,
                ],
            ),
        ];

        for (kind, prev_state, expected_events) in cases {
            let events = RefCell::new(Vec::new());
            let priv_calls = Cell::new(0usize);

            let mods = with_priv_err_sink(
                |m| events.borrow_mut().push(SnapshotEvent::PrivErr(m)),
                || {
                    with_query_err_sink(
                        |m| events.borrow_mut().push(SnapshotEvent::QueryErr(m)),
                        || {
                            with_mock_adjust(
                                |privilege, enable, current_thread, prev| {
                                    let initial_prev = *prev;
                                    let call = priv_calls.get();
                                    priv_calls.set(call + 1);
                                    events.borrow_mut().push(SnapshotEvent::PrivAdjust {
                                        privilege,
                                        enable,
                                        current_thread,
                                        initial_prev,
                                    });
                                    if call == 0 {
                                        *prev = prev_state;
                                        0
                                    } else {
                                        0
                                    }
                                },
                                || {
                                    let mock = FailingQueryMock {
                                        kind,
                                        events: &events,
                                        calls: Cell::new(0),
                                    };
                                    with_mock_os(mock, KernelModules::snapshot)
                                },
                            )
                        },
                    )
                },
            );
            events.borrow_mut().push(SnapshotEvent::CallerResumed);

            assert!(mods.is_empty());
            assert_eq!(mods.count(), 0);
            assert_eq!(priv_calls.get(), 2);
            assert_eq!(*events.borrow(), expected_events);
        }
    }

    #[test]
    fn snapshot_query_probe_fill_and_sink_panics_unwind_and_restore_once() {
        use core::cell::{Cell, RefCell};
        use std::panic::{AssertUnwindSafe, catch_unwind};

        use super::super::priv_guard::{
            SE_DEBUG_PRIVILEGE, with_err_sink as with_priv_err_sink, with_mock_adjust,
        };
        use super::super::query::{
            QueryOsMock, with_err_sink as with_query_err_sink, with_mock_os,
        };

        #[derive(Clone, Copy)]
        enum PanicStage {
            Probe,
            Fill,
            QueryErrSink,
        }

        struct PanickingQueryMock<'a> {
            stage: PanicStage,
            events: &'a RefCell<Vec<SnapshotEvent>>,
            calls: &'a Cell<usize>,
            out_nulls: &'a RefCell<Vec<bool>>,
            panic_armed: &'a Cell<bool>,
        }

        impl QueryOsMock for PanickingQueryMock<'_> {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                info_out: *mut c_void,
                info_size: u32,
                returned_size: *mut u32,
            ) -> i32 {
                let call = self.calls.get();
                self.calls.set(call + 1);
                self.out_nulls.borrow_mut().push(info_out.is_null());
                if call == 0 {
                    self.events.borrow_mut().push(SnapshotEvent::QueryProbe {
                        info_class,
                        info_size,
                    });
                    match self.stage {
                        PanicStage::Probe => {
                            if !std::thread::panicking() && self.panic_armed.replace(false) {
                                panic!("injected-query-probe-panic");
                            }
                            0xC000_0001_u32 as i32
                        }
                        PanicStage::Fill => {
                            if !returned_size.is_null() {
                                // SAFETY: `returned_size` is valid and aligned.
                                unsafe {
                                    returned_size.write(304);
                                }
                            }
                            0xC000_0004_u32 as i32
                        }
                        PanicStage::QueryErrSink => {
                            if !returned_size.is_null() {
                                // SAFETY: `returned_size` is valid and aligned.
                                unsafe {
                                    returned_size.write(0);
                                }
                            }
                            0xC000_0001_u32 as i32
                        }
                    }
                } else {
                    self.events.borrow_mut().push(SnapshotEvent::QueryFill {
                        info_class,
                        info_size,
                    });
                    if call == 1
                        && matches!(self.stage, PanicStage::Fill)
                        && !std::thread::panicking()
                        && self.panic_armed.replace(false)
                    {
                        panic!("injected-query-fill-panic");
                    }
                    0xC000_0001_u32 as i32
                }
            }
        }

        let cases = [
            (
                PanicStage::Probe,
                0xA5u8,
                "injected-query-probe-panic",
                1usize,
                vec![true],
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::QueryProbe {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 0,
                    },
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 0xA5,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                ],
            ),
            (
                PanicStage::Fill,
                1u8,
                "injected-query-fill-panic",
                2usize,
                vec![true, false],
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::QueryProbe {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 0,
                    },
                    SnapshotEvent::QueryFill {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 304,
                    },
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                ],
            ),
            (
                PanicStage::QueryErrSink,
                0u8,
                "injected-query-err-sink-panic",
                1usize,
                vec![true],
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::QueryProbe {
                        info_class: SYSTEM_MODULE_INFORMATION_CLASS,
                        info_size: 0,
                    },
                    SnapshotEvent::QueryErr(
                        "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000001 required_bytes=0"
                            .to_string(),
                    ),
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 0,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                ],
            ),
        ];

        for (
            stage,
            prev_state,
            expected_payload,
            expected_query_calls,
            expected_query_out_nulls,
            expected_events,
        ) in cases
        {
            let events = RefCell::new(Vec::new());
            let priv_calls = Cell::new(0usize);
            let query_calls = Cell::new(0usize);
            let query_out_nulls = RefCell::new(Vec::new());
            let query_panic_armed =
                Cell::new(matches!(stage, PanicStage::Probe | PanicStage::Fill));
            let query_sink_panic_armed = Cell::new(matches!(stage, PanicStage::QueryErrSink));

            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = with_priv_err_sink(
                    |m| events.borrow_mut().push(SnapshotEvent::PrivErr(m)),
                    || {
                        with_query_err_sink(
                            |m| {
                                events.borrow_mut().push(SnapshotEvent::QueryErr(m));
                                if !std::thread::panicking()
                                    && query_sink_panic_armed.replace(false)
                                {
                                    panic!("injected-query-err-sink-panic");
                                }
                            },
                            || {
                                with_mock_adjust(
                                    |privilege, enable, current_thread, prev| {
                                        let initial_prev = *prev;
                                        let call = priv_calls.get();
                                        priv_calls.set(call + 1);
                                        events.borrow_mut().push(SnapshotEvent::PrivAdjust {
                                            privilege,
                                            enable,
                                            current_thread,
                                            initial_prev,
                                        });
                                        if call == 0 {
                                            *prev = prev_state;
                                            0
                                        } else {
                                            0
                                        }
                                    },
                                    || {
                                        let mock = PanickingQueryMock {
                                            stage,
                                            events: &events,
                                            calls: &query_calls,
                                            out_nulls: &query_out_nulls,
                                            panic_armed: &query_panic_armed,
                                        };
                                        with_mock_os(mock, KernelModules::snapshot)
                                    },
                                )
                            },
                        )
                    },
                );
            }));

            let payload = res.expect_err("injected query panic must unwind to caller");
            assert_eq!(panic_payload_str(payload.as_ref()), Some(expected_payload));
            assert!(
                !query_panic_armed.get(),
                "one-shot query panic must have fired when armed"
            );
            assert!(
                !query_sink_panic_armed.get(),
                "one-shot query error sink panic must have fired when armed"
            );
            assert_eq!(priv_calls.get(), 2);
            assert_eq!(query_calls.get(), expected_query_calls);
            assert_eq!(*query_out_nulls.borrow(), expected_query_out_nulls);
            assert_eq!(*events.borrow(), expected_events);

            // Subsequent controlled snapshot proves both transports remain cleanly usable.
            assert_controlled_snapshot_usable();
        }
    }

    #[test]
    fn snapshot_priv_acquire_handler_and_sink_panics_skip_restore_and_query() {
        use core::cell::{Cell, RefCell};
        use std::panic::{AssertUnwindSafe, catch_unwind};

        use super::super::priv_guard::{
            SE_DEBUG_PRIVILEGE, with_err_sink as with_priv_err_sink, with_mock_adjust,
        };
        use super::super::query::{
            QueryOsMock, with_err_sink as with_query_err_sink, with_mock_os,
        };

        struct TrapQueryMock<'a> {
            events: &'a RefCell<Vec<SnapshotEvent>>,
            calls: &'a Cell<usize>,
        }

        impl QueryOsMock for TrapQueryMock<'_> {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                _info_out: *mut c_void,
                info_size: u32,
                _returned_size: *mut u32,
            ) -> i32 {
                self.calls.set(self.calls.get() + 1);
                self.events.borrow_mut().push(SnapshotEvent::QueryProbe {
                    info_class,
                    info_size,
                });
                0xC000_0001_u32 as i32
            }
        }

        // Case 1: Panic inside privilege-acquire mock handler produces no restore and no query.
        {
            let events = RefCell::new(Vec::new());
            let priv_calls = Cell::new(0usize);
            let query_calls = Cell::new(0usize);
            let acquire_panic_armed = Cell::new(true);

            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = with_priv_err_sink(
                    |m| events.borrow_mut().push(SnapshotEvent::PrivErr(m)),
                    || {
                        with_query_err_sink(
                            |m| events.borrow_mut().push(SnapshotEvent::QueryErr(m)),
                            || {
                                with_mock_adjust(
                                    |privilege, enable, current_thread, prev| {
                                        let initial_prev = *prev;
                                        let call = priv_calls.get();
                                        priv_calls.set(call + 1);
                                        events.borrow_mut().push(SnapshotEvent::PrivAdjust {
                                            privilege,
                                            enable,
                                            current_thread,
                                            initial_prev,
                                        });
                                        if call == 0 {
                                            *prev = 0xA5;
                                            if !std::thread::panicking()
                                                && acquire_panic_armed.replace(false)
                                            {
                                                panic!("injected-priv-acquire-handler-panic");
                                            }
                                        }
                                        0
                                    },
                                    || {
                                        with_mock_os(
                                            TrapQueryMock {
                                                events: &events,
                                                calls: &query_calls,
                                            },
                                            KernelModules::snapshot,
                                        )
                                    },
                                )
                            },
                        )
                    },
                );
            }));

            let payload = res.expect_err("acquire handler panic must unwind");
            assert_eq!(
                panic_payload_str(payload.as_ref()),
                Some("injected-priv-acquire-handler-panic")
            );
            assert!(
                !acquire_panic_armed.get(),
                "one-shot acquire handler panic must have fired"
            );
            assert_eq!(
                priv_calls.get(),
                1,
                "unconstructed guard must never invoke restore"
            );
            assert_eq!(
                query_calls.get(),
                0,
                "NtQuerySystemInformation must not run when privilege acquisition panics"
            );
            assert_eq!(
                *events.borrow(),
                vec![SnapshotEvent::PrivAdjust {
                    privilege: SE_DEBUG_PRIVILEGE,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }]
            );
            assert_controlled_snapshot_usable();
        }

        // Case 2: Panic inside privilege-acquire error sink produces no restore and no query.
        {
            let events = RefCell::new(Vec::new());
            let priv_calls = Cell::new(0usize);
            let query_calls = Cell::new(0usize);
            let sink_panic_armed = Cell::new(true);

            let res = catch_unwind(AssertUnwindSafe(|| {
                let _ = with_priv_err_sink(
                    |m| {
                        events.borrow_mut().push(SnapshotEvent::PrivErr(m));
                        if !std::thread::panicking() && sink_panic_armed.replace(false) {
                            panic!("injected-priv-err-sink-panic");
                        }
                    },
                    || {
                        with_query_err_sink(
                            |m| events.borrow_mut().push(SnapshotEvent::QueryErr(m)),
                            || {
                                with_mock_adjust(
                                    |privilege, enable, current_thread, prev| {
                                        let initial_prev = *prev;
                                        let call = priv_calls.get();
                                        priv_calls.set(call + 1);
                                        events.borrow_mut().push(SnapshotEvent::PrivAdjust {
                                            privilege,
                                            enable,
                                            current_thread,
                                            initial_prev,
                                        });
                                        if call == 0 {
                                            *prev = 1;
                                            0xC000_0061_u32 as i32
                                        } else {
                                            0
                                        }
                                    },
                                    || {
                                        with_mock_os(
                                            TrapQueryMock {
                                                events: &events,
                                                calls: &query_calls,
                                            },
                                            KernelModules::snapshot,
                                        )
                                    },
                                )
                            },
                        )
                    },
                );
            }));

            let payload = res.expect_err("priv error sink panic must unwind");
            assert_eq!(
                panic_payload_str(payload.as_ref()),
                Some("injected-priv-err-sink-panic")
            );
            assert!(
                !sink_panic_armed.get(),
                "one-shot priv error sink panic must have fired"
            );
            assert_eq!(
                priv_calls.get(),
                1,
                "failed acquire must never invoke restore"
            );
            assert_eq!(
                query_calls.get(),
                0,
                "NtQuerySystemInformation must not run when privilege acquisition panics"
            );
            assert_eq!(
                *events.borrow(),
                vec![
                    SnapshotEvent::PrivAdjust {
                        privilege: SE_DEBUG_PRIVILEGE,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    SnapshotEvent::PrivErr(
                        "RtlAdjustPrivilege(20) failed: NTSTATUS=0xc0000061".to_string()
                    ),
                ]
            );
            assert_controlled_snapshot_usable();
        }
    }
}
