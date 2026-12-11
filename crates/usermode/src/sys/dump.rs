//! Mapped PE32+ image dumping from guest virtual memory.
//!
//! Reference source: `reference-hyper-reV/usermode/src/sys/dump.{hpp,cpp}`
//! (signed interface in `docs/PORT_INTERFACE_A4_DUMP.md` and `docs/PORTING.md` §5 #47).

use std::path::Path;

const HEADER_PROBE_SIZE: usize = crate::arch::PAGE_SIZE as usize;

const _: () = {
    assert!(crate::arch::PAGE_SIZE == 4096);
    assert!(HEADER_PROBE_SIZE == 4096);
};

/// Returns `true` if a nonempty source span `[start, start + len - 1]` does not wrap `u64`.
#[inline]
fn source_span_valid(start: u64, len: u64) -> bool {
    let Some(last_offset) = len.checked_sub(1) else {
        return true;
    };
    start.checked_add(last_offset).is_some()
}

/// Fallibly reserves and zero-initializes a byte buffer of exact length `len`.
fn try_alloc_zeroed(len: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).ok()?;
    buf.resize(len, 0);
    Some(buf)
}

/// Owned mapped-layout PE32+ image dump with validated headers and complete declared section table.
///
/// Backing storage is private so callers cannot break the validated PE32+ invariant through an
/// arbitrary mutable slice; consuming the owner via [`ImgDump::into_bytes`] ends that invariant.
#[derive(Debug)]
pub struct ImgDump {
    data: Vec<u8>,
}

impl ImgDump {
    /// Returns a read-only view of the dumped image bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the dump and returns the underlying owned byte buffer.
    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    /// Returns a validated read-only PE32+ image view over the dumped bytes.
    #[inline]
    pub fn image(&self) -> pe::ImageRef<'_> {
        pe::ImageRef::from_bytes(&self.data)
            .expect("ImgDump validated PE32+ headers at construction")
    }

    /// Patches every declared section header so `pointer_to_raw_data = virtual_address` and
    /// `size_of_raw_data = virtual_size`, matching the mapped-layout dump for disk-view PE tools.
    ///
    /// Updates all declared sections (including skipped zero-VA/zero-size sections) without
    /// modifying any other byte. Calling this method repeatedly is idempotent.
    pub fn fix_sections(&mut self) {
        let mut image = pe::ImageMut::from_bytes(&mut self.data)
            .expect("ImgDump validated PE32+ headers at construction");
        for mut section in image.sections_mut() {
            let header = section.header();
            section.set_pointer_to_raw_data(header.virtual_address);
            section.set_size_of_raw_data(header.virtual_size);
        }
    }
}

/// Dumps a mapped PE32+ image rooted at `mod_va` using caller-supplied virtual memory reader
/// `read_virt`.
///
/// Probes exactly 4096 initialized bytes at `mod_va`, validates the PE32+ headers and complete
/// declared section table within that probe, prevalidates every active section's destination and
/// source bounds before allocating image storage or issuing any section read, copies the full
/// 4096-byte probe, and reads each active section (`virtual_address != 0 && virtual_size != 0`)
/// in declared section-table order while ignoring individual section-read `false` results.
///
/// Initialized Rust buffers do not by themselves establish physical page residency, pinning,
/// hardware page-touch codegen, pointer provenance, or race freedom; callers bridging to
/// [`crate::hypercall::virt_copy`] must satisfy its `unsafe` contract independently. Reader
/// panics propagate via normal Rust unwinding.
pub fn run<F>(mod_va: u64, mut read_virt: F) -> Option<ImgDump>
where
    F: FnMut(u64, &mut [u8]) -> bool,
{
    if !source_span_valid(mod_va, crate::arch::PAGE_SIZE) {
        return None;
    }

    let mut headers = try_alloc_zeroed(HEADER_PROBE_SIZE)?;
    if !read_virt(mod_va, &mut headers) {
        return None;
    }

    let probe = pe::ImageRef::from_bytes(&headers)?;
    let nt = probe.nt_headers();

    let image_size = usize::try_from(nt.optional_hdr.size_of_image).ok()?;
    if image_size < HEADER_PROBE_SIZE {
        return None;
    }

    let opt_size = usize::from(nt.file_hdr.size_of_optional_header);
    let num_sections = usize::from(nt.file_hdr.number_of_sections);
    let section_table_start = probe
        .lfanew()
        .checked_add(pe::NtHeaders::OPTIONAL_HEADER_OFFSET)?
        .checked_add(opt_size)?;
    let section_table_bytes = num_sections.checked_mul(pe::SectionHeader::SIZE)?;
    let section_table_end = section_table_start.checked_add(section_table_bytes)?;
    if section_table_end > HEADER_PROBE_SIZE {
        return None;
    }

    debug_assert_eq!(probe.sections().len(), num_sections);

    for section in probe.sections() {
        if section.virtual_size == 0 || section.virtual_address == 0 {
            continue;
        }

        let dest_start = usize::try_from(section.virtual_address).ok()?;
        let dest_len = usize::try_from(section.virtual_size).ok()?;
        if dest_start < section_table_end {
            return None;
        }
        let dest_end = dest_start.checked_add(dest_len)?;
        if dest_end > image_size {
            return None;
        }

        let src_start = mod_va.checked_add(u64::from(section.virtual_address))?;
        if !source_span_valid(src_start, u64::from(section.virtual_size)) {
            return None;
        }
    }

    let mut data = try_alloc_zeroed(image_size)?;
    data[..HEADER_PROBE_SIZE].copy_from_slice(&headers);

    for section in probe.sections() {
        if section.virtual_size == 0 || section.virtual_address == 0 {
            continue;
        }

        let dest_start = usize::try_from(section.virtual_address).ok()?;
        let dest_len = usize::try_from(section.virtual_size).ok()?;
        let dest_end = dest_start.checked_add(dest_len)?;
        let src_va = mod_va.checked_add(u64::from(section.virtual_address))?;

        let _ = read_virt(src_va, &mut data[dest_start..dest_end]);
    }

    Some(ImgDump { data })
}

/// Dumps a mapped PE32+ image at `mod_va`, patches its section raw-layout fields, and writes the
/// resulting bytes to `path` using [`crate::util::file::write_bytes`].
///
/// Returns `false` without touching `path` if [`run`] fails.
pub fn to_disk<P, F>(path: P, mod_va: u64, read_virt: F) -> bool
where
    P: AsRef<Path>,
    F: FnMut(u64, &mut [u8]) -> bool,
{
    let Some(mut image) = run(mod_va, read_virt) else {
        return false;
    };

    image.fix_sections();
    crate::util::file::write_bytes(path, image.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::io::{self, ErrorKind};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{HEADER_PROBE_SIZE, ImgDump, run, to_disk};

    #[repr(align(16))]
    struct AlignedPage([u8; HEADER_PROBE_SIZE]);

    #[derive(Clone, Copy)]
    struct SectionSpec {
        short_name: [u8; 8],
        virtual_size: u32,
        virtual_address: u32,
        size_of_raw_data: u32,
        pointer_to_raw_data: u32,
        pointer_to_relocations: u32,
        pointer_to_linenumbers: u32,
        number_of_relocations: u16,
        number_of_linenumbers: u16,
        characteristics: u32,
    }

    impl SectionSpec {
        const fn simple(short_name: [u8; 8], virtual_address: u32, virtual_size: u32) -> Self {
            Self {
                short_name,
                virtual_size,
                virtual_address,
                size_of_raw_data: 0x0200,
                pointer_to_raw_data: 0x0400,
                pointer_to_relocations: 0,
                pointer_to_linenumbers: 0,
                number_of_relocations: 0,
                number_of_linenumbers: 0,
                characteristics: 0x6000_0020,
            }
        }
    }

    fn write_u16_le(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_i32_le(buf: &mut [u8], offset: usize, value: i32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64_le(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn encode_section_bytes(spec: &SectionSpec) -> [u8; 40] {
        let mut raw = [0u8; 40];
        raw[0x00..0x08].copy_from_slice(&spec.short_name);
        write_u32_le(&mut raw, 0x08, spec.virtual_size);
        write_u32_le(&mut raw, 0x0C, spec.virtual_address);
        write_u32_le(&mut raw, 0x10, spec.size_of_raw_data);
        write_u32_le(&mut raw, 0x14, spec.pointer_to_raw_data);
        write_u32_le(&mut raw, 0x18, spec.pointer_to_relocations);
        write_u32_le(&mut raw, 0x1C, spec.pointer_to_linenumbers);
        write_u16_le(&mut raw, 0x20, spec.number_of_relocations);
        write_u16_le(&mut raw, 0x22, spec.number_of_linenumbers);
        write_u32_le(&mut raw, 0x24, spec.characteristics);
        raw
    }

    fn build_probe(
        lfanew: usize,
        opt_size: u16,
        num_dirs: u32,
        image_size: u32,
        size_of_headers: u32,
        sections: &[SectionSpec],
        pad_byte: u8,
    ) -> [u8; HEADER_PROBE_SIZE] {
        let mut probe = [0u8; HEADER_PROBE_SIZE];
        write_u16_le(&mut probe, 0x00, 0x5A4D);
        write_i32_le(
            &mut probe,
            0x3C,
            i32::try_from(lfanew).expect("test lfanew fits i32"),
        );

        write_u32_le(&mut probe, lfanew, 0x0000_4550);
        write_u16_le(&mut probe, lfanew + 0x04, 0x8664);
        write_u16_le(
            &mut probe,
            lfanew + 0x06,
            u16::try_from(sections.len()).expect("test section count fits u16"),
        );
        write_u32_le(&mut probe, lfanew + 0x08, 0x5EED_CAFE);
        write_u16_le(&mut probe, lfanew + 0x14, opt_size);
        write_u16_le(&mut probe, lfanew + 0x16, 0x0022);

        let opt = lfanew + 0x18;
        write_u16_le(&mut probe, opt, 0x020B);
        write_u32_le(&mut probe, opt + 0x10, 0x0000_1000);
        write_u64_le(&mut probe, opt + 0x18, 0x0000_0001_4000_0000);
        write_u32_le(&mut probe, opt + 0x20, 0x0000_1000);
        write_u32_le(&mut probe, opt + 0x24, 0x0000_0200);
        write_u32_le(&mut probe, opt + 0x38, image_size);
        write_u32_le(&mut probe, opt + 0x3C, size_of_headers);
        write_u32_le(&mut probe, opt + 0x6C, num_dirs);

        let table_start = opt + usize::from(opt_size);
        for (idx, spec) in sections.iter().enumerate() {
            let slot = table_start + idx * 40;
            probe[slot..slot + 40].copy_from_slice(&encode_section_bytes(spec));
        }

        let table_end = table_start + sections.len() * 40;
        probe[table_end..HEADER_PROBE_SIZE].fill(pad_byte);
        probe
    }

    fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let idx = u8::try_from(i & 0xFF).expect("masked byte fits u8");
            out.push(seed.wrapping_add(idx.wrapping_mul(13)));
        }
        out
    }

    fn assert_safe_single_component(name: &str) {
        assert!(
            !name.is_empty()
                && name != "."
                && name != ".."
                && !name.contains(['/', '\\', ':', '\0']),
            "temp test component must be a single safe name: {name:?}"
        );
    }

    struct TempTestDir {
        root: PathBuf,
        files: Vec<PathBuf>,
        dirs: Vec<PathBuf>,
        cleaned: bool,
    }

    impl TempTestDir {
        fn create(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            assert_safe_single_component(tag);

            let base = std::env::temp_dir();
            let pid = std::process::id();
            for _ in 0..1024 {
                let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
                let candidate = base.join(format!("hyperv_rs_dump_{tag}_{pid}_{seq}"));
                match fs::create_dir(&candidate) {
                    Ok(()) => {
                        return Self {
                            root: candidate,
                            files: Vec::new(),
                            dirs: Vec::new(),
                            cleaned: false,
                        };
                    }
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("failed to create temp test dir {candidate:?}: {err}"),
                }
            }
            panic!("exhausted temp test dir attempts for tag {tag}");
        }

        fn root(&self) -> &Path {
            &self.root
        }

        fn track_file(&mut self, name: &str) -> PathBuf {
            assert_safe_single_component(name);
            let path = self.root.join(name);
            self.files.push(path.clone());
            path
        }

        fn create_subdir(&mut self, name: &str) -> PathBuf {
            assert_safe_single_component(name);
            let path = self.root.join(name);
            fs::create_dir(&path)
                .unwrap_or_else(|err| panic!("failed to create temp subdir {path:?}: {err}"));
            self.dirs.push(path.clone());
            path
        }

        fn remove_all(&mut self) -> io::Result<()> {
            if self.cleaned {
                return Ok(());
            }

            let mut first_err: Option<io::Error> = None;

            for file in self.files.iter().rev() {
                match fs::symlink_metadata(file) {
                    Ok(_) => {
                        if let Err(err) = fs::remove_file(file) {
                            if err.kind() != ErrorKind::NotFound && first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }

            for dir in self.dirs.iter().rev() {
                match fs::symlink_metadata(dir) {
                    Ok(_) => {
                        if let Err(err) = fs::remove_dir(dir) {
                            if err.kind() != ErrorKind::NotFound && first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }

            match fs::symlink_metadata(&self.root) {
                Ok(_) => {
                    if let Err(err) = fs::remove_dir(&self.root) {
                        if err.kind() != ErrorKind::NotFound && first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }

            if first_err.is_none() {
                self.cleaned = true;
            }
            match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }

        fn cleanup_and_verify(mut self) {
            let root = self.root.clone();
            let files = self.files.clone();
            let dirs = self.dirs.clone();
            self.remove_all()
                .unwrap_or_else(|err| panic!("failed to clean temp test dir {root:?}: {err}"));

            for file in files {
                let err = fs::symlink_metadata(&file)
                    .expect_err("tracked temp file must be absent after cleanup");
                assert_eq!(err.kind(), ErrorKind::NotFound, "file={file:?}");
            }
            for dir in dirs {
                let err = fs::symlink_metadata(&dir)
                    .expect_err("tracked temp subdir must be absent after cleanup");
                assert_eq!(err.kind(), ErrorKind::NotFound, "dir={dir:?}");
            }
            let err = fs::symlink_metadata(&root)
                .expect_err("temp test root dir must be absent after cleanup");
            assert_eq!(err.kind(), ErrorKind::NotFound, "root={root:?}");
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            if !self.cleaned {
                let _ = self.remove_all();
            }
        }
    }

    #[test]
    fn run_valid_mapped_pe_preserves_read_order_zero_init_skips_and_unaligned_lfanew() {
        // Part A: nonzero base, non-page image/section sizes, skipped zero-field sections,
        // exact destination-tail equality, untouched zero gap, and full 4096 probe copy beyond
        // size_of_headers.
        let base: u64 = 0xFFFF_F800_1234_0000;
        let image_size: u32 = 0x2543;
        let sections = [
            SectionSpec::simple(*b".text\0\0\0", 0x1000, 0x0123),
            SectionSpec::simple(*b".zva\0\0\0\0", 0x0000, 0x9999),
            SectionSpec::simple(*b".zsz\0\0\0\0", 0x0010, 0x0000),
            SectionSpec::simple(*b".both0\0\0", 0x0000, 0x0000),
            SectionSpec::simple(*b".tail\0\0\0", 0x2000, 0x0543),
        ];
        let mut probe = build_probe(0x80, 0xF0, 16, image_size, 0x0400, &sections, 0xC3);
        probe[0x0400..HEADER_PROBE_SIZE].fill(0x5A);

        let text_payload = pattern_bytes(0x0123, 0x11);
        let tail_payload = pattern_bytes(0x0543, 0x77);
        let mut calls = Vec::new();

        let dump = run(base, |va, out| {
            calls.push((va, out.len()));
            assert!(
                out.iter().all(|&b| b == 0),
                "expected zero-initialized destination for va={va:#x}"
            );
            if va == base {
                assert_eq!(out.len(), HEADER_PROBE_SIZE);
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x1000 {
                assert_eq!(out.len(), text_payload.len());
                out.copy_from_slice(&text_payload);
                true
            } else if va == base + 0x2000 {
                assert_eq!(out.len(), tail_payload.len());
                out.copy_from_slice(&tail_payload);
                true
            } else {
                panic!("unexpected read va={va:#x} len={}", out.len());
            }
        })
        .expect("valid mapped PE must dump");

        assert_eq!(
            calls,
            vec![
                (base, 4096),
                (base + 0x1000, 0x0123),
                (base + 0x2000, 0x0543)
            ]
        );

        let mut expected = vec![0u8; image_size as usize];
        expected[..HEADER_PROBE_SIZE].copy_from_slice(&probe);
        expected[0x1000..0x1123].copy_from_slice(&text_payload);
        expected[0x2000..0x2543].copy_from_slice(&tail_payload);

        assert_eq!(dump.as_bytes(), expected.as_slice());
        assert!(dump.as_bytes()[0x0400..0x1000].iter().all(|&b| b == 0x5A));
        assert!(dump.as_bytes()[0x1123..0x2000].iter().all(|&b| b == 0x00));

        let moved: ImgDump = dump;
        let view = moved.image();
        assert_eq!(view.lfanew(), 0x80);
        assert_eq!(view.size_of_image(), image_size);
        assert_eq!(view.sections().len(), 5);
        assert_eq!(view.as_bytes(), expected.as_slice());
        assert_eq!(moved.into_bytes(), expected);

        // Part B: zero base, compact 0x70 optional header, deliberate 4-byte-unaligned lfanew = 0x44
        // verified on explicitly 16-byte-aligned backing, and section inside copied probe padding.
        let low_sections = [SectionSpec::simple(*b".low\0\0\0\0", 0x0200, 0x0040)];
        let aligned_probe = AlignedPage(build_probe(
            0x44,
            0x70,
            0,
            0x1300,
            0x0100,
            &low_sections,
            0xA5,
        ));
        assert_eq!(aligned_probe.0.as_ptr().addr() % 16, 0);
        assert_eq!((aligned_probe.0.as_ptr().addr() + 0x44) % 8, 4);
        let direct_view = pe::ImageRef::from_bytes(&aligned_probe.0)
            .expect("explicitly aligned unaligned-lfanew probe must parse");
        assert_eq!(direct_view.lfanew(), 0x44);
        assert_eq!(direct_view.size_of_image(), 0x1300);

        let low_payload = pattern_bytes(0x0040, 0x39);
        let mut low_calls = Vec::new();
        let low_dump = run(0, |va, out| {
            low_calls.push((va, out.len()));
            if va == 0 {
                assert_eq!(out.len(), HEADER_PROBE_SIZE);
                assert!(out.iter().all(|&b| b == 0));
                out.copy_from_slice(&aligned_probe.0);
                true
            } else if va == 0x0200 {
                assert_eq!(out.len(), 0x0040);
                // Inside [section_table_end, 4096), destination retains copied probe padding.
                assert!(out.iter().all(|&b| b == 0xA5));
                out.copy_from_slice(&low_payload);
                true
            } else {
                panic!("unexpected zero-base read va={va:#x} len={}", out.len());
            }
        })
        .expect("zero-base compact unaligned-lfanew PE must dump");

        assert_eq!(low_calls, vec![(0, 4096), (0x0200, 0x0040)]);

        let mut expected_low = vec![0u8; 0x1300];
        expected_low[..HEADER_PROBE_SIZE].copy_from_slice(&aligned_probe.0);
        expected_low[0x0200..0x0240].copy_from_slice(&low_payload);

        let low_moved = low_dump;
        assert_eq!(low_moved.image().lfanew(), 0x44);
        assert_eq!(low_moved.image().sections().len(), 1);
        assert!(
            low_moved.as_bytes()[0x00F4..0x0200]
                .iter()
                .all(|&b| b == 0xA5)
        );
        assert!(
            low_moved.as_bytes()[0x0240..0x1000]
                .iter()
                .all(|&b| b == 0xA5)
        );
        assert!(
            low_moved.as_bytes()[0x1000..0x1300]
                .iter()
                .all(|&b| b == 0x00)
        );
        assert_eq!(low_moved.as_bytes(), expected_low.as_slice());
        assert_eq!(low_moved.into_bytes(), expected_low);
    }

    #[test]
    fn run_header_read_failure_after_writing_viable_pe_bytes_returns_none() {
        let base: u64 = 0x0000_7FF6_1000_0000;
        let sections = [SectionSpec::simple(*b".text\0\0\0", 0x1000, 0x0080)];
        let probe = build_probe(0x80, 0xF0, 16, 0x2000, 0x0400, &sections, 0x2E);
        let payload = pattern_bytes(0x0080, 0x51);

        // Positive control with exact same viable header bytes returning true.
        let mut ok_calls = Vec::new();
        let ok_dump = run(base, |va, out| {
            ok_calls.push((va, out.len()));
            if va == base {
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x1000 {
                out.copy_from_slice(&payload);
                true
            } else {
                panic!("unexpected call va={va:#x}");
            }
        })
        .expect("viable header bytes with true result must succeed");

        assert_eq!(ok_calls, vec![(base, 4096), (base + 0x1000, 0x0080)]);
        let mut expected = vec![0u8; 0x2000];
        expected[..HEADER_PROBE_SIZE].copy_from_slice(&probe);
        expected[0x1000..0x1080].copy_from_slice(&payload);
        assert_eq!(ok_dump.as_bytes(), expected.as_slice());

        // Negative case: exact same viable header bytes written, but header read returns false.
        let mut fail_calls = Vec::new();
        let fail_dump = run(base, |va, out| {
            fail_calls.push((va, out.len()));
            out.copy_from_slice(&probe);
            false
        });

        assert!(fail_dump.is_none());
        assert_eq!(fail_calls, vec![(base, 4096)]);
    }

    #[test]
    fn run_section_read_failures_preserve_partial_prefixes_zeros_and_continue() {
        let base: u64 = 0xFFFF_F801_0000_0000;
        let sections = [
            SectionSpec::simple(*b".inprb\0\0", 0x0800, 0x0010),
            SectionSpec::simple(*b".part\0\0\0", 0x1000, 0x0020),
            SectionSpec::simple(*b".empty\0\0", 0x1800, 0x0018),
            SectionSpec::simple(*b".ok\0\0\0\0\0", 0x2000, 0x0010),
        ];
        let probe = build_probe(0x80, 0xF0, 16, 0x3000, 0x0400, &sections, 0x33);

        let inprobe_prefix: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let part_prefix: [u8; 5] = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let ok_payload: [u8; 16] = [
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D,
            0x9E, 0x9F,
        ];

        let mut trace = Vec::new();
        let dump = run(base, |va, out| {
            trace.push((va, out.len()));
            if va == base {
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x0800 {
                assert!(out.iter().all(|&b| b == 0x33));
                out[..inprobe_prefix.len()].copy_from_slice(&inprobe_prefix);
                false
            } else if va == base + 0x1000 {
                assert!(out.iter().all(|&b| b == 0x00));
                out[..part_prefix.len()].copy_from_slice(&part_prefix);
                false
            } else if va == base + 0x1800 {
                assert!(out.iter().all(|&b| b == 0x00));
                false
            } else if va == base + 0x2000 {
                assert!(out.iter().all(|&b| b == 0x00));
                out.copy_from_slice(&ok_payload);
                true
            } else {
                panic!("unexpected read va={va:#x} len={}", out.len());
            }
        })
        .expect("section read failures must be ignored and dump must continue");

        assert_eq!(
            trace,
            vec![
                (base, 4096),
                (base + 0x0800, 0x0010),
                (base + 0x1000, 0x0020),
                (base + 0x1800, 0x0018),
                (base + 0x2000, 0x0010),
            ]
        );

        let mut expected = vec![0u8; 0x3000];
        expected[..HEADER_PROBE_SIZE].copy_from_slice(&probe);
        expected[0x0800..0x0806].copy_from_slice(&inprobe_prefix);
        // [0x0806..0x0810] remains copied probe padding 0x33.
        expected[0x1000..0x1005].copy_from_slice(&part_prefix);
        // [0x1005..0x1020] and [0x1800..0x1818] remain zero-initialized.
        expected[0x2000..0x2010].copy_from_slice(&ok_payload);

        assert_eq!(dump.as_bytes(), expected.as_slice());
    }

    #[test]
    fn run_rejects_malformed_headers_one_guard_at_a_time() {
        let base: u64 = 0x0000_0001_8000_0000;
        let run_probe_only =
            |probe: &[u8; HEADER_PROBE_SIZE]| -> (Option<Vec<u8>>, Vec<(u64, usize)>) {
                let mut calls = Vec::new();
                let got = run(base, |va, out| {
                    calls.push((va, out.len()));
                    if va == base {
                        out.copy_from_slice(probe);
                        true
                    } else {
                        out.fill(0xEE);
                        true
                    }
                })
                .map(|d| d.into_bytes());
                (got, calls)
            };

        // 1. Standard positive control (lfanew = 0x80, opt_size = 0xF0, num_dirs = 16).
        let sec = [SectionSpec::simple(*b".text\0\0\0", 0x1000, 0x0010)];
        let std_ok = build_probe(0x80, 0xF0, 16, 0x2000, 0x0400, &sec, 0x19);
        let (got, calls) = run_probe_only(&std_ok);
        assert!(got.is_some());
        assert_eq!(calls, vec![(base, 4096), (base + 0x1000, 0x0010)]);

        // Bad DOS magic.
        let mut bad_dos = std_ok;
        write_u16_le(&mut bad_dos, 0x00, 0x5A4C);
        let (got, calls) = run_probe_only(&bad_dos);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // Bad NT signature.
        let mut bad_nt_sig = std_ok;
        write_u32_le(&mut bad_nt_sig, 0x80, 0x0000_4551);
        let (got, calls) = run_probe_only(&bad_nt_sig);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // Bad OptionalHeader64 magic (PE32 0x010B instead of PE32+ 0x020B).
        let mut bad_opt_magic = std_ok;
        write_u16_le(&mut bad_opt_magic, 0x80 + 0x18, 0x010B);
        let (got, calls) = run_probe_only(&bad_opt_magic);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // Negative lfanew (-4 and i32::MIN).
        for neg_lfanew in [-4_i32, i32::MIN] {
            let mut bad_neg = std_ok;
            write_i32_le(&mut bad_neg, 0x3C, neg_lfanew);
            let (got, calls) = run_probe_only(&bad_neg);
            assert!(got.is_none(), "neg_lfanew={neg_lfanew}");
            assert_eq!(calls, vec![(base, 4096)]);
        }

        // 2. DOS/NT overlap: non-overlapping positive at lfanew = 0x40 vs genuinely viable NT
        // header placed inside DOS header at lfanew = 0x20 (where DosHeader::lfanew at 0x3C
        // coincides cleanly with OptionalHeader64::size_of_code at 0x20 + 0x18 + 0x04).
        let non_overlap_ok = build_probe(0x40, 0x70, 0, 0x1000, 0x0100, &[], 0x22);
        let (got, calls) = run_probe_only(&non_overlap_ok);
        assert!(got.is_some());
        assert_eq!(calls, vec![(base, 4096)]);

        let mut overlap = [0u8; HEADER_PROBE_SIZE];
        write_u16_le(&mut overlap, 0x00, 0x5A4D);
        write_u32_le(&mut overlap, 0x20, 0x0000_4550);
        write_u16_le(&mut overlap, 0x24, 0x8664);
        write_u16_le(&mut overlap, 0x26, 0);
        write_u16_le(&mut overlap, 0x34, 0x70);
        write_u16_le(&mut overlap, 0x38, 0x020B);
        // 0x3C is both DosHeader::lfanew (= 0x20) and OptionalHeader64::size_of_code.
        write_i32_le(&mut overlap, 0x3C, 0x20);
        write_u32_le(&mut overlap, 0x38 + 0x38, 0x1000);
        write_u32_le(&mut overlap, 0x38 + 0x6C, 0);
        let (got, calls) = run_probe_only(&overlap);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // 3. Minimum optional header size (0x70 positive vs 0x6F negative).
        let min_opt_ok = build_probe(0x80, 0x70, 0, 0x1000, 0x0100, &[], 0x23);
        let (got, calls) = run_probe_only(&min_opt_ok);
        assert!(got.is_some());
        assert_eq!(calls, vec![(base, 4096)]);

        let mut opt_too_small = min_opt_ok;
        write_u16_le(&mut opt_too_small, 0x80 + 0x14, 0x6F);
        let (got, calls) = run_probe_only(&opt_too_small);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // 4. Declared directory extent vs optional header size (0x78 fits 1 dir, rejects 2 & MAX).
        let one_dir_ok = build_probe(0x80, 0x78, 1, 0x1000, 0x0100, &[], 0x24);
        let (got, calls) = run_probe_only(&one_dir_ok);
        assert!(got.is_some());
        assert_eq!(calls, vec![(base, 4096)]);

        let mut two_dirs_bad = one_dir_ok;
        write_u32_le(&mut two_dirs_bad, 0x80 + 0x18 + 0x6C, 2);
        let (got, calls) = run_probe_only(&two_dirs_bad);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // Combined coverage: u32::MAX triggers either checked multiplication overflow (32-bit)
        // or declared-directory extent exceeding optional header size (64-bit).
        let mut max_dirs_bad = one_dir_ok;
        write_u32_le(&mut max_dirs_bad, 0x80 + 0x18 + 0x6C, u32::MAX);
        let (got, calls) = run_probe_only(&max_dirs_bad);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // 5. Fixed 4096-byte probe bounds:
        // 5a. Compact fixed NT prefix ending at exact 4096 vs +1 past 4096 (combined coverage of
        // fixed-prefix end and optional-header end because opt_size >= 0x70 implies opt_end >= prefix_end).
        let exact_fixed_end = build_probe(4096 - 0x88, 0x70, 0, 0x1000, 0x1000, &[], 0x00);
        let (got, calls) = run_probe_only(&exact_fixed_end);
        assert!(got.is_some());
        assert_eq!(calls, vec![(base, 4096)]);

        let mut past_fixed_end = [0u8; HEADER_PROBE_SIZE];
        write_u16_le(&mut past_fixed_end, 0x00, 0x5A4D);
        write_i32_le(&mut past_fixed_end, 0x3C, 4096_i32 - 0x88 + 1);
        past_fixed_end[4096 - 0x88 + 1..4096].copy_from_slice(&exact_fixed_end[4096 - 0x88..4095]);
        let (got, calls) = run_probe_only(&past_fixed_end);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // 5b. Full optional header ending at exact 4096 vs opt_size = 0xF1 (fixed prefix fits
        // inside 4096, isolating opt_end > 4096 independently of prefix_end).
        let exact_opt_end = build_probe(4096 - 0x108, 0xF0, 16, 0x1000, 0x1000, &[], 0x00);
        let (got, calls) = run_probe_only(&exact_opt_end);
        assert!(got.is_some());
        assert_eq!(calls, vec![(base, 4096)]);

        let mut past_opt_end = exact_opt_end;
        write_u16_le(&mut past_opt_end, (4096 - 0x108) + 0x14, 0xF1);
        let (got, calls) = run_probe_only(&past_opt_end);
        assert!(got.is_none());
        assert_eq!(calls, vec![(base, 4096)]);

        // 5c. lfanew at or beyond probe end.
        for oob_lfanew in [4096_i32, i32::MAX] {
            let mut oob = std_ok;
            write_i32_le(&mut oob, 0x3C, oob_lfanew);
            let (got, calls) = run_probe_only(&oob);
            assert!(got.is_none(), "oob_lfanew={oob_lfanew}");
            assert_eq!(calls, vec![(base, 4096)]);
        }
    }

    #[test]
    fn run_enforces_minimum_image_size_and_section_table_page_bound() {
        let base: u64 = 0xFFFF_F802_0000_0000;

        // 1. Minimum image size: 4096 accepted vs 4095 and 0 rejected.
        let min_img_ok = build_probe(0x80, 0xF0, 16, 4096, 0x0400, &[], 0x41);
        let mut calls = Vec::new();
        let dumped = run(base, |va, out| {
            calls.push((va, out.len()));
            out.copy_from_slice(&min_img_ok);
            true
        })
        .expect("image_size == 4096 with zero sections must succeed");
        assert_eq!(calls, vec![(base, 4096)]);
        assert_eq!(dumped.as_bytes(), min_img_ok.as_slice());
        assert_eq!(dumped.image().sections().len(), 0);

        for small_size in [4095_u32, 0_u32] {
            let mut small = min_img_ok;
            write_u32_le(&mut small, 0x80 + 0x18 + 0x38, small_size);
            let mut small_calls = Vec::new();
            let got = run(base, |va, out| {
                small_calls.push((va, out.len()));
                out.copy_from_slice(&small);
                true
            });
            assert!(got.is_none(), "small_size={small_size}");
            assert_eq!(small_calls, vec![(base, 4096)]);
        }

        // 2. Zero sections when section_table_start == 4096 (table end == 4096) vs 1 section
        // starting at 4096 (table end == 4136 > 4096).
        let zero_at_end = build_probe(4096 - 0x108, 0xF0, 16, 0x2000, 0x1000, &[], 0x00);
        let mut zero_calls = Vec::new();
        let zero_dump = run(base, |va, out| {
            zero_calls.push((va, out.len()));
            out.copy_from_slice(&zero_at_end);
            true
        })
        .expect("zero sections ending at 4096 must succeed");
        assert_eq!(zero_calls, vec![(base, 4096)]);
        assert_eq!(zero_dump.as_bytes().len(), 0x2000);
        assert_eq!(zero_dump.image().sections().len(), 0);

        let mut one_past_end = zero_at_end;
        write_u16_le(&mut one_past_end, (4096 - 0x108) + 0x06, 1);
        assert!(
            pe::ImageRef::from_bytes(&one_past_end).is_some(),
            "ImageRef must accept header so section-table bound is isolated"
        );
        let mut one_calls = Vec::new();
        let got = run(base, |va, out| {
            one_calls.push((va, out.len()));
            out.copy_from_slice(&one_past_end);
            true
        });
        assert!(got.is_none());
        assert_eq!(one_calls, vec![(base, 4096)]);

        // 3. Section table ending at EXACT 4096 (2 viable active sections) vs shifted +1 byte so
        // the second declared section straddles byte 4096 (end = 4097) with viable header/records.
        let s0 = SectionSpec::simple(*b".s0\0\0\0\0\0", 0x1000, 0x0020);
        let s1 = SectionSpec::simple(*b".s1\0\0\0\0\0", 0x2000, 0x0020);
        let exact_lfanew = 4096 - 0x88 - 2 * 40; // 3880 -> table [4016..4096]
        let exact_table = build_probe(exact_lfanew, 0x70, 0, 0x3000, 0x1000, &[s0, s1], 0x00);
        let p0 = pattern_bytes(0x20, 0x14);
        let p1 = pattern_bytes(0x20, 0x62);
        let mut exact_calls = Vec::new();
        let exact_dump = run(base, |va, out| {
            exact_calls.push((va, out.len()));
            if va == base {
                out.copy_from_slice(&exact_table);
                true
            } else if va == base + 0x1000 {
                out.copy_from_slice(&p0);
                true
            } else if va == base + 0x2000 {
                out.copy_from_slice(&p1);
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        })
        .expect("section table ending at exact 4096 must succeed");
        assert_eq!(
            exact_calls,
            vec![(base, 4096), (base + 0x1000, 0x20), (base + 0x2000, 0x20)]
        );
        assert_eq!(exact_dump.image().sections().len(), 2);
        let mut expected = vec![0u8; 0x3000];
        expected[..HEADER_PROBE_SIZE].copy_from_slice(&exact_table);
        expected[0x1000..0x1020].copy_from_slice(&p0);
        expected[0x2000..0x2020].copy_from_slice(&p1);
        assert_eq!(exact_dump.as_bytes(), expected.as_slice());

        // Straddling fixture: lfanew = exact_lfanew + 1 (3881), opt_end = 4017 <= 4096,
        // section 0 at [4017..4057], section 1 straddling [4057..4097] (39 bytes inside probe).
        let straddle_lfanew = exact_lfanew + 1;
        let mut straddling = build_probe(straddle_lfanew, 0x70, 0, 0x3000, 0x1000, &[s0], 0x00);
        write_u16_le(&mut straddling, straddle_lfanew + 0x06, 2);
        let s1_raw = encode_section_bytes(&s1);
        straddling[4057..4096].copy_from_slice(&s1_raw[..39]);

        let parsed = pe::ImageRef::from_bytes(&straddling)
            .expect("straddling fixture must have valid headers so table bound is not masked");
        assert_eq!(parsed.nt_headers().num_sections(), 2);
        assert_eq!(parsed.sections().len(), 1);

        let mut straddle_calls = Vec::new();
        let straddle_got = run(base, |va, out| {
            straddle_calls.push((va, out.len()));
            out.copy_from_slice(&straddling);
            true
        });
        assert!(straddle_got.is_none());
        assert_eq!(straddle_calls, vec![(base, 4096)]);
    }

    #[test]
    fn run_rejects_section_destination_overflow_and_header_overlap() {
        let base: u64 = 0x0000_1000_0000_0000;
        let lfanew: usize = 0x80;
        let opt_size: u16 = 0x70;
        let image_size: u32 = 0x2000;
        // 2 sections -> section_table_start = 0x80 + 0x18 + 0x70 = 0x108,
        // section_table_end = 0x108 + 0x50 = 0x158 (< 4096).
        let table_end: u32 = 0x0158;

        // Positive control: section 0 starts at exact protected table_end (below 4096),
        // section 1 ends at exact image_size tail.
        let ok_sections = [
            SectionSpec::simple(*b".atend\0\0", table_end, 0x0010),
            SectionSpec::simple(*b".tail\0\0\0", 0x1F00, 0x0100),
        ];
        let ok_probe = build_probe(lfanew, opt_size, 0, image_size, 0x0158, &ok_sections, 0x6B);
        let p_atend = pattern_bytes(0x0010, 0x21);
        let p_tail = pattern_bytes(0x0100, 0x83);

        let mut ok_calls = Vec::new();
        let ok_dump = run(base, |va, out| {
            ok_calls.push((va, out.len()));
            if va == base {
                out.copy_from_slice(&ok_probe);
                true
            } else if va == base + u64::from(table_end) {
                assert!(out.iter().all(|&b| b == 0x6B));
                out.copy_from_slice(&p_atend);
                true
            } else if va == base + 0x1F00 {
                assert!(out.iter().all(|&b| b == 0x00));
                out.copy_from_slice(&p_tail);
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        })
        .expect("exact table_end below 4096 and exact image tail must succeed");

        assert_eq!(
            ok_calls,
            vec![
                (base, 4096),
                (base + u64::from(table_end), 0x0010),
                (base + 0x1F00, 0x0100),
            ]
        );
        let mut expected = vec![0u8; image_size as usize];
        expected[..HEADER_PROBE_SIZE].copy_from_slice(&ok_probe);
        expected[0x0158..0x0168].copy_from_slice(&p_atend);
        expected[0x1F00..0x2000].copy_from_slice(&p_tail);
        assert_eq!(ok_dump.as_bytes(), expected.as_slice());

        // Each negative puts a completely valid section 0 FIRST and the invalid section SECOND,
        // proving prevalidation rejects before issuing section 0's read too.
        let valid_first = SectionSpec::simple(*b".good0\0\0", 0x1000, 0x0020);
        let negatives: [(&str, SectionSpec); 5] = [
            (
                "one-byte overlap into protected section table",
                SectionSpec::simple(*b".ovhdr\0\0", table_end - 1, 0x0010),
            ),
            (
                "one byte past image tail",
                SectionSpec::simple(*b".past1\0\0", 0x1F00, 0x0101),
            ),
            (
                "nonempty section starting at image tail",
                SectionSpec::simple(*b".attail\0", image_size, 0x0001),
            ),
            (
                "wide VA+size wrapping u32 back inside image_size",
                SectionSpec::simple(*b".wrap32\0", 0xFFFF_F800, 0x0000_1000),
            ),
            (
                "max u32 VA and size with non-wrapping u64 source",
                SectionSpec::simple(*b".max32\0\0", u32::MAX, u32::MAX),
            ),
        ];

        for (label, bad_second) in negatives {
            let probe = build_probe(
                lfanew,
                opt_size,
                0,
                image_size,
                0x0158,
                &[valid_first, bad_second],
                0x6B,
            );
            let mut calls = Vec::new();
            let got = run(base, |va, out| {
                calls.push((va, out.len()));
                out.copy_from_slice(&probe);
                true
            });
            assert!(got.is_none(), "expected rejection for case: {label}");
            assert_eq!(
                calls,
                vec![(base, 4096)],
                "invalid later section must prevent earlier section reads ({label})"
            );
        }
    }

    #[test]
    fn run_rejects_source_va_overflow_at_header_and_section_bounds() {
        // 1. Header probe exact top last byte (u64::MAX) accepted vs +1 wrap rejected before callback.
        let hdr_only = build_probe(0x80, 0xF0, 16, 0x1000, 0x0400, &[], 0x5C);
        let top_hdr_base = u64::MAX - 4095;

        let mut top_calls = Vec::new();
        let top_dump = run(top_hdr_base, |va, out| {
            top_calls.push((va, out.len()));
            out.copy_from_slice(&hdr_only);
            true
        })
        .expect("header probe ending at exact u64::MAX must succeed");
        assert_eq!(top_calls, vec![(top_hdr_base, 4096)]);
        assert_eq!(top_dump.as_bytes(), hdr_only.as_slice());

        for bad_hdr_base in [u64::MAX - 4094, u64::MAX] {
            let mut bad_calls = Vec::new();
            let got = run(bad_hdr_base, |va, out| {
                bad_calls.push((va, out.len()));
                out.copy_from_slice(&hdr_only);
                true
            });
            assert!(got.is_none(), "bad_hdr_base={bad_hdr_base:#x}");
            assert!(
                bad_calls.is_empty(),
                "wrapping header probe must be rejected before calling reader"
            );
        }

        // 2. Section source-last exact u64::MAX vs +1 wrap (while source-start does not wrap and
        // destination bounds are viable).
        let sec_last_sections = [
            SectionSpec::simple(*b".s0\0\0\0\0\0", 0x1000, 0x0020),
            SectionSpec::simple(*b".s1\0\0\0\0\0", 0x2000, 0x0100),
        ];
        let sec_last_probe = build_probe(0x80, 0xF0, 16, 0x3000, 0x0400, &sec_last_sections, 0x12);
        let p0 = pattern_bytes(0x0020, 0x30);
        let p1 = pattern_bytes(0x0100, 0x70);

        let exact_last_base = u64::MAX - 0x20FF;
        let mut ok_last_calls = Vec::new();
        let ok_last_dump = run(exact_last_base, |va, out| {
            ok_last_calls.push((va, out.len()));
            if va == exact_last_base {
                out.copy_from_slice(&sec_last_probe);
                true
            } else if va == exact_last_base + 0x1000 {
                out.copy_from_slice(&p0);
                true
            } else if va == exact_last_base + 0x2000 {
                out.copy_from_slice(&p1);
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        })
        .expect("section ending at exact u64::MAX must succeed");

        assert_eq!(
            ok_last_calls,
            vec![
                (exact_last_base, 4096),
                (exact_last_base + 0x1000, 0x0020),
                (exact_last_base + 0x2000, 0x0100),
            ]
        );
        let mut expected_last = vec![0u8; 0x3000];
        expected_last[..HEADER_PROBE_SIZE].copy_from_slice(&sec_last_probe);
        expected_last[0x1000..0x1020].copy_from_slice(&p0);
        expected_last[0x2000..0x2100].copy_from_slice(&p1);
        assert_eq!(ok_last_dump.as_bytes(), expected_last.as_slice());

        // One-byte source-last wrap in section 1: header call happens, zero section calls.
        let wrap_last_base = u64::MAX - 0x20FE;
        assert!(wrap_last_base.checked_add(0x2000).is_some());
        let mut wrap_last_calls = Vec::new();
        let got = run(wrap_last_base, |va, out| {
            wrap_last_calls.push((va, out.len()));
            out.copy_from_slice(&sec_last_probe);
            true
        });
        assert!(got.is_none());
        assert_eq!(wrap_last_calls, vec![(wrap_last_base, 4096)]);

        // 3. Independent section source-start overflow (mod_va + va wraps u64) vs exact u64::MAX
        // single-byte positive control.
        let sec_start_sections = [
            SectionSpec::simple(*b".s0\0\0\0\0\0", 0x1000, 0x0020),
            SectionSpec::simple(*b".s1\0\0\0\0\0", 0x2000, 0x0001),
        ];
        let sec_start_probe =
            build_probe(0x80, 0xF0, 16, 0x3000, 0x0400, &sec_start_sections, 0x14);
        let exact_start_base = u64::MAX - 0x2000;
        let mut ok_start_calls = Vec::new();
        let ok_start_dump = run(exact_start_base, |va, out| {
            ok_start_calls.push((va, out.len()));
            if va == exact_start_base {
                out.copy_from_slice(&sec_start_probe);
                true
            } else if va == exact_start_base + 0x1000 {
                out.copy_from_slice(&p0);
                true
            } else if va == u64::MAX {
                assert_eq!(out.len(), 1);
                out[0] = 0xAB;
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        })
        .expect("1-byte section starting at u64::MAX must succeed");

        assert_eq!(
            ok_start_calls,
            vec![
                (exact_start_base, 4096),
                (exact_start_base + 0x1000, 0x0020),
                (u64::MAX, 1),
            ]
        );
        let mut expected_start = vec![0u8; 0x3000];
        expected_start[..HEADER_PROBE_SIZE].copy_from_slice(&sec_start_probe);
        expected_start[0x1000..0x1020].copy_from_slice(&p0);
        expected_start[0x2000] = 0xAB;
        assert_eq!(ok_start_dump.as_bytes(), expected_start.as_slice());

        // One-byte source-start wrap: header probe still valid, zero section calls issued.
        let wrap_start_base = u64::MAX - 0x1FFF;
        assert!(wrap_start_base.checked_add(4095).is_some());
        assert!(wrap_start_base.checked_add(0x2000).is_none());
        let mut wrap_start_calls = Vec::new();
        let got = run(wrap_start_base, |va, out| {
            wrap_start_calls.push((va, out.len()));
            out.copy_from_slice(&sec_start_probe);
            true
        });
        assert!(got.is_none());
        assert_eq!(wrap_start_calls, vec![(wrap_start_base, 4096)]);
    }

    #[test]
    fn run_overlapping_sections_and_sequential_noalias_and_unwind() {
        let base: u64 = 0xFFFF_F803_0000_0000;
        let sections = [
            SectionSpec::simple(*b".ov0\0\0\0\0", 0x1000, 0x0010),
            SectionSpec::simple(*b".ov1\0\0\0\0", 0x1008, 0x0010),
            SectionSpec::simple(*b".ov2\0\0\0\0", 0x1004, 0x0010),
        ];
        let probe = build_probe(0x80, 0xF0, 16, 0x2000, 0x0400, &sections, 0x44);

        let ov0_bytes: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
            0x1E, 0x1F,
        ];
        let ov1_bytes: [u8; 16] = [
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D,
            0x2E, 0x2F,
        ];
        let ov2_prefix: [u8; 6] = [0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5];

        // Part A: overlapping sections in table order; failed later read preserves earlier bytes
        // outside its written prefix.
        let observed = RefCell::new(Vec::<(u64, usize, Vec<u8>)>::new());
        let dump = run(base, |va, out| {
            let initial_snapshot = if va == base { Vec::new() } else { out.to_vec() };
            {
                observed
                    .borrow_mut()
                    .push((va, out.len(), initial_snapshot));
            }
            if va == base {
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x1000 {
                out.copy_from_slice(&ov0_bytes);
                true
            } else if va == base + 0x1008 {
                out.copy_from_slice(&ov1_bytes);
                true
            } else if va == base + 0x1004 {
                out[..ov2_prefix.len()].copy_from_slice(&ov2_prefix);
                false
            } else {
                panic!("unexpected read va={va:#x}");
            }
        })
        .expect("overlapping sections must succeed sequentially");

        let trace = observed.into_inner();
        assert_eq!(
            trace,
            vec![
                (base, 4096, Vec::new()),
                (base + 0x1000, 0x10, vec![0u8; 16]),
                (
                    base + 0x1008,
                    0x10,
                    vec![
                        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00,
                    ],
                ),
                (
                    base + 0x1004,
                    0x10,
                    vec![
                        0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
                        0x28, 0x29, 0x2A, 0x2B,
                    ],
                ),
            ]
        );

        let mut expected = vec![0u8; 0x2000];
        expected[..HEADER_PROBE_SIZE].copy_from_slice(&probe);
        expected[0x1000..0x1018].copy_from_slice(&[
            0x10, 0x11, 0x12, 0x13, // retained from .ov0
            0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, // partial prefix from failed .ov2
            0x22, 0x23, 0x24, 0x25, 0x26, 0x27, // retained from .ov1
            0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, // retained from .ov1
        ]);
        assert_eq!(dump.as_bytes(), expected.as_slice());

        // Part B: reader panic unwinds with exact payload and stage trace; reader closures capture
        // the whole guard while an outer guard declared afterwards drops strictly later. Drop
        // observers only record state without assertions or panics.
        struct DropRecorder<'a> {
            stages: &'a RefCell<Vec<&'static str>>,
            label: &'static str,
        }

        impl DropRecorder<'_> {
            fn record(&self, stage: &'static str) {
                self.stages.borrow_mut().push(stage);
            }
        }

        impl Drop for DropRecorder<'_> {
            fn drop(&mut self) {
                if let Ok(mut log) = self.stages.try_borrow_mut() {
                    log.push(self.label);
                }
            }
        }

        let sec_stages = RefCell::new(Vec::<&'static str>::new());
        let sec_panic = catch_unwind(AssertUnwindSafe(|| {
            let guard = DropRecorder {
                stages: &sec_stages,
                label: "reader_dropped",
            };
            let _outer_guard = DropRecorder {
                stages: &sec_stages,
                label: "outer_dropped",
            };
            let _ = run(base, move |va, out| {
                if va == base {
                    guard.record("header");
                    out.copy_from_slice(&probe);
                    true
                } else if va == base + 0x1000 {
                    guard.record("sec0");
                    out.copy_from_slice(&ov0_bytes);
                    true
                } else if va == base + 0x1008 {
                    guard.record("sec1");
                    panic!("injected-dump-reader-panic-sec1");
                } else {
                    guard.record("unexpected");
                    true
                }
            });
        }));

        let payload = sec_panic.expect_err("reader panic during section read must unwind");
        assert_eq!(
            payload.downcast_ref::<&'static str>(),
            Some(&"injected-dump-reader-panic-sec1")
        );
        assert_eq!(
            *sec_stages.borrow(),
            vec!["header", "sec0", "sec1", "reader_dropped", "outer_dropped"]
        );

        let hdr_stages = RefCell::new(Vec::<&'static str>::new());
        let hdr_panic = catch_unwind(AssertUnwindSafe(|| {
            let guard = DropRecorder {
                stages: &hdr_stages,
                label: "hdr_reader_dropped",
            };
            let _outer_guard = DropRecorder {
                stages: &hdr_stages,
                label: "hdr_outer_dropped",
            };
            let _ = run(base, move |_va, _out| {
                guard.record("header_panic");
                panic!("injected-dump-reader-panic-header");
            });
        }));

        let hdr_payload = hdr_panic.expect_err("reader panic during header probe must unwind");
        assert_eq!(
            hdr_payload.downcast_ref::<&'static str>(),
            Some(&"injected-dump-reader-panic-header")
        );
        assert_eq!(
            *hdr_stages.borrow(),
            vec!["header_panic", "hdr_reader_dropped", "hdr_outer_dropped"]
        );
    }

    #[test]
    fn fix_sections_patches_every_section_preserves_other_bytes_and_is_idempotent() {
        let base: u64 = 0xFFFF_F804_0000_0000;
        let lfanew: usize = 0x44;
        let opt_size: u16 = 0x78;
        let image_size: u32 = 0x2400;
        let table_start = lfanew + 0x18 + usize::from(opt_size);

        let sections = [
            SectionSpec {
                short_name: *b".text\0\0\0",
                virtual_size: 0x0234,
                virtual_address: 0x1000,
                size_of_raw_data: 0x0400,
                pointer_to_raw_data: 0x0200,
                pointer_to_relocations: 0x1111_2222,
                pointer_to_linenumbers: 0x3333_4444,
                number_of_relocations: 0x5555,
                number_of_linenumbers: 0x6666,
                characteristics: 0x6000_0020,
            },
            SectionSpec {
                short_name: *b".zva\0\0\0\0",
                virtual_size: 0x0555,
                virtual_address: 0x0000,
                size_of_raw_data: 0x0600,
                pointer_to_raw_data: 0x0700,
                pointer_to_relocations: 0x0102_0304,
                pointer_to_linenumbers: 0x0506_0708,
                number_of_relocations: 0x090A,
                number_of_linenumbers: 0x0B0C,
                characteristics: 0x4000_0040,
            },
            SectionSpec {
                short_name: *b".zsz\0\0\0\0",
                virtual_size: 0x0000,
                virtual_address: 0x1800,
                size_of_raw_data: 0x0800,
                pointer_to_raw_data: 0x0900,
                pointer_to_relocations: 0xAAAA_BBBB,
                pointer_to_linenumbers: 0xCCCC_DDDD,
                number_of_relocations: 0x1234,
                number_of_linenumbers: 0x5678,
                characteristics: 0xC000_0040,
            },
            SectionSpec {
                short_name: *b".both0\0\0",
                virtual_size: 0x0000,
                virtual_address: 0x0000,
                size_of_raw_data: 0x0A00,
                pointer_to_raw_data: 0x0B00,
                pointer_to_relocations: 0xDEAD_BEEF,
                pointer_to_linenumbers: 0xCAFE_BABE,
                number_of_relocations: 0x0042,
                number_of_linenumbers: 0x0084,
                characteristics: 0x0200_0000,
            },
            SectionSpec {
                short_name: *b".rdata\0\0",
                virtual_size: 0x0400,
                virtual_address: 0x2000,
                size_of_raw_data: 0x0100,
                pointer_to_raw_data: 0x0300,
                pointer_to_relocations: 0x0F1E_2D3C,
                pointer_to_linenumbers: 0x4B5A_6978,
                number_of_relocations: 0xABCD,
                number_of_linenumbers: 0xEF01,
                characteristics: 0x4000_0040,
            },
        ];

        let probe = build_probe(lfanew, opt_size, 1, image_size, 0x0400, &sections, 0x77);
        let text_payload = pattern_bytes(0x0234, 0x09);
        let rdata_payload = pattern_bytes(0x0400, 0x45);

        let mut dump = run(base, |va, out| {
            if va == base {
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x1000 {
                out.copy_from_slice(&text_payload);
                true
            } else if va == base + 0x2000 {
                out.copy_from_slice(&rdata_payload);
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        })
        .expect("dump must succeed before fix_sections");

        let mut expected_before = vec![0u8; image_size as usize];
        expected_before[..HEADER_PROBE_SIZE].copy_from_slice(&probe);
        expected_before[0x1000..0x1234].copy_from_slice(&text_payload);
        expected_before[0x2000..0x2400].copy_from_slice(&rdata_payload);
        assert_eq!(dump.as_bytes(), expected_before.as_slice());

        // Independently encode the exact expected raw-field patches at literal section offsets.
        let mut expected_after = expected_before.clone();
        for (idx, spec) in sections.iter().enumerate() {
            let slot = table_start + idx * 40;
            write_u32_le(&mut expected_after, slot + 0x10, spec.virtual_size);
            write_u32_le(&mut expected_after, slot + 0x14, spec.virtual_address);
        }
        assert_ne!(expected_before, expected_after);

        dump.fix_sections();
        assert_eq!(dump.as_bytes(), expected_after.as_slice());

        let fixed_headers: Vec<_> = dump.image().sections().collect();
        assert_eq!(fixed_headers.len(), sections.len());
        for (got_hdr, spec) in fixed_headers.iter().zip(sections.iter()) {
            assert_eq!(got_hdr.short_name, spec.short_name);
            assert_eq!(got_hdr.virtual_size, spec.virtual_size);
            assert_eq!(got_hdr.virtual_address, spec.virtual_address);
            assert_eq!(got_hdr.size_of_raw_data, spec.virtual_size);
            assert_eq!(got_hdr.pointer_to_raw_data, spec.virtual_address);
            assert_eq!(got_hdr.pointer_to_relocations, spec.pointer_to_relocations);
            assert_eq!(got_hdr.pointer_to_linenumbers, spec.pointer_to_linenumbers);
            assert_eq!(got_hdr.number_of_relocations, spec.number_of_relocations);
            assert_eq!(got_hdr.number_of_linenumbers, spec.number_of_linenumbers);
            assert_eq!(got_hdr.characteristics.flags(), spec.characteristics);
        }

        // Second fix_sections call must be strictly idempotent.
        dump.fix_sections();
        assert_eq!(dump.as_bytes(), expected_after.as_slice());
    }

    #[test]
    fn to_disk_writes_fixed_pe_and_leaves_disk_untouched_on_dump_failure() {
        let base: u64 = 0xFFFF_F805_0000_0000;
        let lfanew: usize = 0x80;
        let opt_size: u16 = 0xF0;
        let image_size: u32 = 0x2000;
        let table_start = lfanew + 0x18 + usize::from(opt_size);

        let sections = [
            SectionSpec {
                short_name: *b".text\0\0\0",
                virtual_size: 0x0040,
                virtual_address: 0x1000,
                size_of_raw_data: 0x0200,
                pointer_to_raw_data: 0x0400,
                pointer_to_relocations: 0x0011_2233,
                pointer_to_linenumbers: 0x0044_5566,
                number_of_relocations: 7,
                number_of_linenumbers: 9,
                characteristics: 0x6000_0020,
            },
            SectionSpec {
                short_name: *b".zva\0\0\0\0",
                virtual_size: 0x0010,
                virtual_address: 0x0000,
                size_of_raw_data: 0x0800,
                pointer_to_raw_data: 0x0C00,
                pointer_to_relocations: 0,
                pointer_to_linenumbers: 0,
                number_of_relocations: 0,
                number_of_linenumbers: 0,
                characteristics: 0x4000_0040,
            },
        ];
        let probe = build_probe(lfanew, opt_size, 16, image_size, 0x0400, &sections, 0x2A);
        let text_payload = pattern_bytes(0x0040, 0x91);

        // Independent golden file bytes (never derived via run() + fix_sections()).
        let mut expected_golden = vec![0u8; image_size as usize];
        expected_golden[..HEADER_PROBE_SIZE].copy_from_slice(&probe);
        expected_golden[0x1000..0x1040].copy_from_slice(&text_payload);
        for (idx, spec) in sections.iter().enumerate() {
            let slot = table_start + idx * 40;
            write_u32_le(&mut expected_golden, slot + 0x10, spec.virtual_size);
            write_u32_le(&mut expected_golden, slot + 0x14, spec.virtual_address);
        }

        let mut temp = TempTestDir::create("to_disk");

        // 1. Successful write to real Unicode / Windows-wide filename, plus truncate check.
        let unicode_path = temp.track_file("镜像_dump_Ω_test.bin");
        let mut ok_calls = Vec::new();
        let wrote = to_disk(&unicode_path, base, |va, out| {
            ok_calls.push((va, out.len()));
            if va == base {
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x1000 {
                out.copy_from_slice(&text_payload);
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        });
        assert!(wrote);
        assert_eq!(ok_calls, vec![(base, 4096), (base + 0x1000, 0x0040)]);
        let disk_bytes =
            fs::read(&unicode_path).expect("written Unicode dump file must be readable");
        assert_eq!(disk_bytes, expected_golden);

        // Overwrite a larger pre-existing file to verify create/truncate semantics.
        fs::write(&unicode_path, vec![0xEE; 0x3000]).expect("seed longer file before truncate");
        let rewrote = to_disk(unicode_path.as_path(), base, |va, out| {
            if va == base {
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x1000 {
                out.copy_from_slice(&text_payload);
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        });
        assert!(rewrote);
        let truncated_bytes =
            fs::read(&unicode_path).expect("truncated Unicode dump file must be readable");
        assert_eq!(truncated_bytes, expected_golden);

        // 2. Absent path remains strictly NotFound when dump fails on viable-header false.
        let absent_path = temp.track_file("absent_未创建_Ω.bin");
        let pre_absent_err =
            fs::symlink_metadata(&absent_path).expect_err("absent path must not exist initially");
        assert_eq!(pre_absent_err.kind(), ErrorKind::NotFound);

        let mut fail_absent_calls = Vec::new();
        let absent_ok = to_disk(&absent_path, base, |va, out| {
            fail_absent_calls.push((va, out.len()));
            out.copy_from_slice(&probe);
            false
        });
        assert!(!absent_ok);
        assert_eq!(fail_absent_calls, vec![(base, 4096)]);
        let post_absent_err =
            fs::symlink_metadata(&absent_path).expect_err("failed to_disk must not create file");
        assert_eq!(post_absent_err.kind(), ErrorKind::NotFound);

        // 3. Existing sentinel file remains byte-identical when dump fails on viable-header false.
        let sentinel_path = temp.track_file("sentinel_保留_α.bin");
        let sentinel_bytes = b"ORIGINAL-SENTINEL-\x00\x0A\x0D\x1A\xFF";
        fs::write(&sentinel_path, sentinel_bytes).expect("seed sentinel file");

        let mut fail_sentinel_calls = Vec::new();
        let sentinel_ok = to_disk(&sentinel_path, base, |va, out| {
            fail_sentinel_calls.push((va, out.len()));
            out.copy_from_slice(&probe);
            false
        });
        assert!(!sentinel_ok);
        assert_eq!(fail_sentinel_calls, vec![(base, 4096)]);
        let sentinel_after = fs::read(&sentinel_path).expect("sentinel file must remain readable");
        assert_eq!(sentinel_after.as_slice(), sentinel_bytes);

        // 4. Existing-directory target fails at the disk write step after completing dump.
        let existing_dir = temp.create_subdir("existing_dir_目录");
        let mut dir_calls = Vec::new();
        let dir_ok = to_disk(&existing_dir, base, |va, out| {
            dir_calls.push((va, out.len()));
            if va == base {
                out.copy_from_slice(&probe);
                true
            } else if va == base + 0x1000 {
                out.copy_from_slice(&text_payload);
                true
            } else {
                panic!("unexpected read va={va:#x}");
            }
        });
        assert!(!dir_ok);
        assert_eq!(dir_calls, vec![(base, 4096), (base + 0x1000, 0x0040)]);
        assert!(
            fs::symlink_metadata(&existing_dir)
                .expect("existing directory must remain present")
                .is_dir()
        );

        // 5. Real on-disk Unicode path cleaned up automatically on unwind.
        let unwind_root = RefCell::new(PathBuf::new());
        let unwind_file = RefCell::new(PathBuf::new());
        let unwind_res = catch_unwind(AssertUnwindSafe(|| {
            let mut unwind_temp = TempTestDir::create("to_disk_unwind");
            let file_path = unwind_temp.track_file("回滚_unicode_β.bin");
            *unwind_root.borrow_mut() = unwind_temp.root().to_path_buf();
            *unwind_file.borrow_mut() = file_path.clone();

            let ok = to_disk(&file_path, base, |va, out| {
                if va == base {
                    out.copy_from_slice(&probe);
                    true
                } else if va == base + 0x1000 {
                    out.copy_from_slice(&text_payload);
                    true
                } else {
                    panic!("unexpected read va={va:#x}");
                }
            });
            assert!(ok);
            assert_eq!(
                fs::read(&file_path).expect("unwind Unicode dump must exist before panic"),
                expected_golden
            );
            panic!("injected-to-disk-unwind-cleanup");
        }));

        let unwind_payload = unwind_res.expect_err("unwind subcase must panic");
        assert_eq!(
            unwind_payload.downcast_ref::<&'static str>(),
            Some(&"injected-to-disk-unwind-cleanup")
        );
        let unwind_file_path = unwind_file.into_inner();
        let unwind_root_path = unwind_root.into_inner();
        let unwind_file_err = fs::symlink_metadata(&unwind_file_path)
            .expect_err("unwind Unicode file must be cleaned on drop");
        assert_eq!(unwind_file_err.kind(), ErrorKind::NotFound);
        let unwind_root_err = fs::symlink_metadata(&unwind_root_path)
            .expect_err("unwind temp root dir must be cleaned on drop");
        assert_eq!(unwind_root_err.kind(), ErrorKind::NotFound);

        // Explicitly clean and assert NotFound for all primary temp paths.
        temp.cleanup_and_verify();
    }
}
