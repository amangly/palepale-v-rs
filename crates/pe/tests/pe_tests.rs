use core::mem::{offset_of, size_of};

use pe::{
    DataDirectories, DataDirectory, DosHeader, ExportDirectory, ExportOrdinalInfo, FileHeader,
    ImageMut, ImageRef, ImportDescriptor, ImportDescriptorInfo, ImportError, ImportLookup,
    ImportThunkInfo, MAX_IMPORT_DESCRIPTORS, MAX_IMPORTS_PER_MODULE, NtHeaders, ORDINAL_FLAG64,
    OptionalHeader64, RelocBlock, RelocEntry, RelocError, RelocInfo, RelocType, ScanOptions,
    SectionCharacteristics, SectionHeader, SigPattern, TlsDirectory64, count_tokens, parse_sig,
    parse_sig_into, scan_range, sig,
};

/// Builder for a synthetic mapped PE32+ image with configurable `lfanew` alignment, sections,
/// exports, imports, TLS, and base relocations.
struct SyntheticPeBuilder {
    buf: Vec<u8>,
    lfanew: usize,
    machine: u16,
    image_base: u64,
    entry_point_rva: u32,
    sections: Vec<SectionHeader>,
    export_dir: DataDirectory,
    import_dir: DataDirectory,
    reloc_dir: DataDirectory,
    tls_dir: DataDirectory,
}

impl SyntheticPeBuilder {
    fn new(image_size: usize, lfanew: usize) -> Self {
        Self {
            buf: vec![0u8; image_size],
            lfanew,
            machine: FileHeader::MACHINE_X64,
            image_base: 0x0000_0001_4000_0000,
            entry_point_rva: 0x1000,
            sections: Vec::new(),
            export_dir: DataDirectory::default(),
            import_dir: DataDirectory::default(),
            reloc_dir: DataDirectory::default(),
            tls_dir: DataDirectory::default(),
        }
    }

    fn machine(mut self, machine: u16) -> Self {
        self.machine = machine;
        self
    }

    fn write_bytes(&mut self, rva: usize, data: &[u8]) {
        self.buf[rva..rva + data.len()].copy_from_slice(data);
    }

    fn write_u16(&mut self, rva: usize, val: u16) {
        self.write_bytes(rva, &val.to_le_bytes());
    }

    fn write_u32(&mut self, rva: usize, val: u32) {
        self.write_bytes(rva, &val.to_le_bytes());
    }

    fn write_u64(&mut self, rva: usize, val: u64) {
        self.write_bytes(rva, &val.to_le_bytes());
    }

    fn write_struct<T: Copy>(&mut self, offset: usize, val: &T) {
        let len = size_of::<T>();
        let dst = &mut self.buf[offset..offset + len];
        // SAFETY: `dst` has exact length `size_of::<T>()` and `write_unaligned` needs align 1.
        unsafe {
            core::ptr::write_unaligned(dst.as_mut_ptr().cast::<T>(), *val);
        }
    }

    fn add_section(
        &mut self,
        name: &[u8],
        rva: u32,
        virtual_size: u32,
        characteristics: u32,
        data: &[u8],
    ) {
        let mut short_name = [0u8; 8];
        let n = name.len().min(8);
        short_name[..n].copy_from_slice(&name[..n]);

        self.sections.push(SectionHeader {
            short_name,
            virtual_size,
            virtual_address: rva,
            size_of_raw_data: virtual_size,
            pointer_to_raw_data: rva,
            pointer_to_relocations: 0,
            pointer_to_linenumbers: 0,
            number_of_relocations: 0,
            number_of_linenumbers: 0,
            characteristics: SectionCharacteristics(characteristics),
        });

        if !data.is_empty() {
            self.write_bytes(rva as usize, data);
        }
    }

    fn build(mut self) -> Vec<u8> {
        let dos = DosHeader {
            magic: DosHeader::DOS_MAGIC,
            cblp: 0,
            cp: 0,
            crlc: 0,
            cparhdr: 0,
            minalloc: 0,
            maxalloc: 0,
            ss: 0,
            sp: 0,
            csum: 0,
            ip: 0,
            cs: 0,
            lfarlc: 0,
            ovno: 0,
            res: [0; 4],
            oemid: 0,
            oeminfo: 0,
            res2: [0; 10],
            lfanew: self.lfanew as i32,
        };
        self.write_struct(0, &dos);

        let data_dirs = DataDirectories {
            exports: self.export_dir,
            imports: self.import_dir,
            basereloc: self.reloc_dir,
            tls: self.tls_dir,
            ..DataDirectories::default()
        };

        let nt = NtHeaders {
            signature: NtHeaders::NT_SIGNATURE,
            file_hdr: FileHeader {
                machine: self.machine,
                number_of_sections: self.sections.len() as u16,
                time_date_stamp: 0,
                pointer_to_symbol_table: 0,
                number_of_symbols: 0,
                size_of_optional_header: size_of::<OptionalHeader64>() as u16,
                characteristics: 0x0022,
            },
            optional_hdr: OptionalHeader64 {
                magic: OptionalHeader64::HDR64_MAGIC,
                major_linker_version: 14,
                minor_linker_version: 0,
                size_of_code: 0x1000,
                size_of_initialized_data: 0x1000,
                size_of_uninitialized_data: 0,
                address_of_entry_point: self.entry_point_rva,
                base_of_code: 0x1000,
                image_base: self.image_base,
                section_alignment: 0x1000,
                file_alignment: 0x200,
                major_operating_system_version: 10,
                minor_operating_system_version: 0,
                major_image_version: 0,
                minor_image_version: 0,
                major_subsystem_version: 10,
                minor_subsystem_version: 0,
                win32_version_value: 0,
                size_of_image: self.buf.len() as u32,
                size_of_headers: 0x400,
                check_sum: 0,
                subsystem: 3,
                dll_characteristics: 0x0160,
                size_of_stack_reserve: 0x10_0000,
                size_of_stack_commit: 0x1000,
                size_of_heap_reserve: 0x10_0000,
                size_of_heap_commit: 0x1000,
                loader_flags: 0,
                number_of_rva_and_sizes: DataDirectory::COUNT as u32,
                data_dirs,
            },
        };
        self.write_struct(self.lfanew, &nt);

        let sec_base = self.lfanew + size_of::<NtHeaders>();
        for (i, sec) in self.sections.clone().iter().enumerate() {
            self.write_struct(sec_base + i * SectionHeader::SIZE, sec);
        }

        self.buf
    }
}

#[test]
fn header_sizes_and_offsets_match_pe32_plus_abi() {
    assert_eq!(size_of::<DosHeader>(), 0x40);
    assert_eq!(offset_of!(DosHeader, magic), 0x00);
    assert_eq!(offset_of!(DosHeader, lfanew), 0x3C);

    assert_eq!(size_of::<FileHeader>(), 0x14);
    assert_eq!(offset_of!(FileHeader, size_of_optional_header), 0x10);

    assert_eq!(size_of::<DataDirectory>(), 0x08);
    assert_eq!(size_of::<DataDirectories>(), 0x80);
    assert_eq!(offset_of!(DataDirectories, exports), 0x00);
    assert_eq!(offset_of!(DataDirectories, basereloc), 0x28);
    assert_eq!(offset_of!(DataDirectories, tls), 0x48);

    assert_eq!(size_of::<OptionalHeader64>(), 0xF0);
    assert_eq!(offset_of!(OptionalHeader64, image_base), 0x18);
    assert_eq!(offset_of!(OptionalHeader64, size_of_image), 0x38);
    assert_eq!(offset_of!(OptionalHeader64, data_dirs), 0x70);

    assert_eq!(size_of::<NtHeaders>(), 0x108);
    assert_eq!(offset_of!(NtHeaders, file_hdr), 0x04);
    assert_eq!(offset_of!(NtHeaders, optional_hdr), 0x18);

    assert_eq!(size_of::<SectionCharacteristics>(), 0x04);
    assert_eq!(size_of::<SectionHeader>(), 0x28);
    assert_eq!(offset_of!(SectionHeader, characteristics), 0x24);

    assert_eq!(size_of::<ExportDirectory>(), 0x28);
    assert_eq!(offset_of!(ExportDirectory, address_of_name_ordinals), 0x24);

    assert_eq!(size_of::<RelocBlock>(), 0x08);
    assert_eq!(size_of::<RelocEntry>(), 0x02);
}

#[test]
fn header_validation_rejects_corrupt_and_truncated_images() {
    let valid = SyntheticPeBuilder::new(0x2000, 0x80).build();
    let img = ImageRef::from_bytes(&valid).expect("valid synthetic PE should parse");
    assert!(img.dos_header().ok());
    assert!(img.nt_headers().ok());
    assert!(img.is_x64());
    assert!(!img.is_arm64());
    assert_eq!(img.size_of_image(), 0x2000);
    assert_eq!(img.image_base(), 0x0000_0001_4000_0000);
    assert_eq!(img.entry_point_rva(), 0x1000);

    // ARM64 machine check
    let arm64 = SyntheticPeBuilder::new(0x2000, 0x80)
        .machine(FileHeader::MACHINE_ARM64)
        .build();
    let arm_img = ImageRef::from_bytes(&arm64).expect("ARM64 PE32+ should parse");
    assert!(arm_img.is_arm64());
    assert!(!arm_img.is_x64());

    // Truncated before DOS header ends
    assert!(ImageRef::from_bytes(&valid[..0x3F]).is_none());

    // Truncated inside NT headers
    assert!(ImageRef::from_bytes(&valid[..0x80 + 0x107]).is_none());

    // Corrupt DOS magic
    let mut bad_dos = valid.clone();
    bad_dos[0] = b'X';
    assert!(ImageRef::from_bytes(&bad_dos).is_none());

    // Corrupt NT signature
    let mut bad_nt = valid.clone();
    bad_nt[0x80] = b'X';
    assert!(ImageRef::from_bytes(&bad_nt).is_none());

    // PE32 (0x10B) optional header magic rejected (PE32+ only)
    let mut pe32 = valid.clone();
    pe32[0x80 + 0x18..0x80 + 0x1A].copy_from_slice(&0x010Bu16.to_le_bytes());
    assert!(ImageRef::from_bytes(&pe32).is_none());

    // Negative lfanew (-1 and i32::MIN)
    let mut neg_lfanew = valid.clone();
    neg_lfanew[0x3C..0x40].copy_from_slice(&(-1i32).to_le_bytes());
    assert!(ImageRef::from_bytes(&neg_lfanew).is_none());

    neg_lfanew[0x3C..0x40].copy_from_slice(&i32::MIN.to_le_bytes());
    assert!(ImageRef::from_bytes(&neg_lfanew).is_none());

    // Out-of-bounds positive lfanew
    let mut oob_lfanew = valid.clone();
    oob_lfanew[0x3C..0x40].copy_from_slice(&(0x1FF0i32).to_le_bytes());
    assert!(ImageRef::from_bytes(&oob_lfanew).is_none());
}

#[test]
fn unaligned_one_byte_offset_buffer_and_lfanew_mod_8_eq_4() {
    // lfanew = 0x44 (0x44 % 8 == 4), matching real MSVC PE32+ images.
    let mut b = SyntheticPeBuilder::new(0x4000, 0x44);

    // Code section at 0x1000
    b.add_section(
        b".text",
        0x1000,
        0x400,
        SectionCharacteristics::CNT_CODE
            | SectionCharacteristics::MEM_NOT_PAGED
            | SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ,
        &[0x90, 0x48, 0x89, 0x5C, 0x24, 0x08, 0xC3, 0x90, 0xCC],
    );

    // Export directory at 0x2000
    let exp_rva = 0x2000u32;
    let exp_size = 0x100u32;
    b.export_dir = DataDirectory {
        virtual_address: exp_rva,
        size: exp_size,
    };
    let funcs_rva = exp_rva + 0x40;
    let names_rva = exp_rva + 0x50;
    let ords_rva = exp_rva + 0x60;
    let name_str_rva = exp_rva + 0x70;
    b.write_struct(
        exp_rva as usize,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 1,
            number_of_functions: 1,
            number_of_names: 1,
            address_of_functions: funcs_rva,
            address_of_names: names_rva,
            address_of_name_ordinals: ords_rva,
        },
    );
    b.write_u32(funcs_rva as usize, 0x1001);
    b.write_u32(names_rva as usize, name_str_rva);
    b.write_u16(ords_rva as usize, 0);
    b.write_bytes(name_str_rva as usize, b"UnalignedFn\0");

    // Reloc directory at 0x3000 (starts at 0x3004 -> also 4-byte aligned!)
    let reloc_rva = 0x3004u32;
    b.reloc_dir = DataDirectory {
        virtual_address: reloc_rva,
        size: 12,
    };
    b.write_struct(
        reloc_rva as usize,
        &RelocBlock {
            virtual_address: 0x1000,
            size_of_block: 12,
        },
    );
    b.write_u16(
        reloc_rva as usize + 8,
        RelocEntry::new(RelocType::Dir64, 0x10).raw(),
    );
    b.write_u16(
        reloc_rva as usize + 10,
        RelocEntry::new(RelocType::Absolute, 0).raw(),
    );

    let pe_bytes = b.build();

    // Place the PE inside an explicitly 8-byte-aligned backing buffer at offset +1 (odd alignment)
    // so neither DosHeader, NtHeaders, SectionHeader, ExportDirectory, nor RelocBlock is aligned.
    #[repr(align(8))]
    struct AlignedBacking([u8; 0x4010]);

    let mut backing = AlignedBacking([0xAAu8; 0x4010]);
    assert_eq!((backing.0.as_ptr() as usize) % 8, 0);
    let unaligned_slice = &mut backing.0[1..1 + pe_bytes.len()];
    unaligned_slice.copy_from_slice(&pe_bytes);
    assert_eq!((unaligned_slice.as_ptr() as usize) % 2, 1);

    // Read-only parse + verify all views on the 1-byte-offset buffer
    {
        let img = ImageRef::from_bytes(unaligned_slice).expect("unaligned PE should parse");
        assert_eq!(img.dos_header().lfanew, 0x44);
        assert_eq!(img.dos_header().lfanew % 8, 4);
        assert_eq!(img.nt_headers().signature, NtHeaders::NT_SIGNATURE);
        assert_eq!(img.sections().len(), 1);
        assert_eq!(img.sections().next().unwrap().name_str(), Some(".text"));

        let exp = img.find_export("UnalignedFn").expect("export found");
        assert_eq!(exp.rva, 0x1001);
        assert!(!exp.forwarded);

        let relocs: Vec<_> = img
            .relocs()
            .collect::<Result<Vec<_>, _>>()
            .expect("valid relocs");
        assert_eq!(
            relocs,
            vec![RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x1010,
            }]
        );

        let found = img.sig_scan(&sig!("C3 ? CC"));
        assert_eq!(found, Some(0x1006));
    }

    // Mutable parse + mutate NT headers and section headers on the 1-byte-offset buffer
    {
        let mut img = ImageMut::from_bytes(unaligned_slice).expect("unaligned ImageMut");
        let mut nt = img.nt_headers();
        nt.optional_hdr.image_base = 0x0000_7FF6_1234_0000;
        nt.optional_hdr.address_of_entry_point = 0x1004;
        assert!(img.write_nt_headers(nt));
        assert_eq!(img.lfanew(), 0x44);
        assert_eq!(img.dos_header().lfanew, 0x44);
        assert_eq!(img.image_base(), 0x0000_7FF6_1234_0000);
        assert_eq!(img.entry_point_rva(), 0x1004);

        // Invalid NT replacements on odd-aligned base must return false and leave all bytes unchanged.
        // Each invalid candidate also perturbs valid FileHeader and OptionalHeader64 fields so any
        // partial pre-validation write in either header is caught.
        let before = img.as_bytes().to_vec();
        let mut bad_sig = img.nt_headers();
        bad_sig.signature = 0xBAD0_0000;
        bad_sig.file_hdr.time_date_stamp ^= 1;
        bad_sig.optional_hdr.image_base ^= 0x1000;
        assert!(!img.write_nt_headers(bad_sig));
        assert_eq!(img.as_bytes(), before.as_slice());

        let mut bad_magic = img.nt_headers();
        bad_magic.optional_hdr.magic = 0x010B;
        bad_magic.file_hdr.time_date_stamp ^= 1;
        bad_magic.optional_hdr.image_base ^= 0x1000;
        assert!(!img.write_nt_headers(bad_magic));
        assert_eq!(img.as_bytes(), before.as_slice());

        let mut bad_opt_size = img.nt_headers();
        bad_opt_size.file_hdr.size_of_optional_header = 0x6F;
        bad_opt_size.file_hdr.time_date_stamp ^= 1;
        bad_opt_size.optional_hdr.image_base ^= 0x1000;
        assert!(!img.write_nt_headers(bad_opt_size));
        assert_eq!(img.as_bytes(), before.as_slice());

        let mut bad_opt_size_zero_dirs = img.nt_headers();
        bad_opt_size_zero_dirs.file_hdr.size_of_optional_header = 0x6F;
        bad_opt_size_zero_dirs.optional_hdr.number_of_rva_and_sizes = 0;
        bad_opt_size_zero_dirs.file_hdr.time_date_stamp ^= 1;
        bad_opt_size_zero_dirs.optional_hdr.image_base ^= 0x1000;
        assert!(!img.write_nt_headers(bad_opt_size_zero_dirs));
        assert_eq!(img.as_bytes(), before.as_slice());

        // Near-boundary positive control on a separate odd-aligned clone of `before`:
        // size_of_optional_header == 0x70 with number_of_rva_and_sizes == 0 must succeed.
        {
            let mut ctrl_backing = AlignedBacking([0xAAu8; 0x4010]);
            let ctrl_slice = &mut ctrl_backing.0[1..1 + before.len()];
            ctrl_slice.copy_from_slice(&before);
            assert_eq!((ctrl_slice.as_ptr() as usize) % 2, 1);
            let mut ctrl_img =
                ImageMut::from_bytes(ctrl_slice).expect("odd-aligned boundary control ImageMut");
            let mut boundary_ok = ctrl_img.nt_headers();
            let expected_stamp = boundary_ok.file_hdr.time_date_stamp ^ 1;
            let expected_base = boundary_ok.optional_hdr.image_base ^ 0x1000;
            boundary_ok.file_hdr.size_of_optional_header = 0x70;
            boundary_ok.optional_hdr.number_of_rva_and_sizes = 0;
            boundary_ok.file_hdr.time_date_stamp = expected_stamp;
            boundary_ok.optional_hdr.image_base = expected_base;
            assert!(ctrl_img.write_nt_headers(boundary_ok));
            assert_eq!(ctrl_img.lfanew(), 0x44);
            assert_eq!(ctrl_img.dos_header().lfanew, 0x44);
            let readback = ctrl_img.nt_headers();
            assert_eq!(readback.file_hdr.size_of_optional_header, 0x70);
            assert_eq!(readback.optional_hdr.number_of_rva_and_sizes, 0);
            assert_eq!(readback.file_hdr.time_date_stamp, expected_stamp);
            assert_eq!(readback.optional_hdr.image_base, expected_base);
        }

        for mut sec in img.sections_mut() {
            let hdr = sec.header();
            assert_eq!(hdr.pointer_to_raw_data, 0x1000);
            sec.set_pointer_to_raw_data(0x2200);
            sec.set_size_of_raw_data(0x0800);
        }
        let updated = img.sections().next().unwrap();
        assert_eq!(updated.pointer_to_raw_data, 0x2200);
        assert_eq!(updated.size_of_raw_data, 0x0800);
    }

    // Also test when buffer base is 8-byte aligned so NtHeaders sits at exact (addr % 8 == 4)
    #[repr(align(8))]
    struct AlignedBuf([u8; 0x4000]);

    let mut aligned = AlignedBuf([0u8; 0x4000]);
    let aligned_bytes = &mut aligned.0[..pe_bytes.len()];
    aligned_bytes.copy_from_slice(&pe_bytes);
    assert_eq!((aligned_bytes.as_ptr() as usize) % 8, 0);
    assert_eq!(((aligned_bytes.as_ptr() as usize) + 0x44) % 8, 4);

    {
        let img8 = ImageRef::from_bytes(aligned_bytes).expect("lfanew % 8 == 4 should parse");
        assert_eq!(
            img8.nt_headers().optional_hdr.image_base,
            0x0000_0001_4000_0000
        );
    }

    // Exercise mutable NT header and section header updates on the aligned-base + lfanew=0x44 layout
    {
        let mut img8_mut =
            ImageMut::from_bytes(aligned_bytes).expect("lfanew % 8 == 4 ImageMut should parse");
        let mut nt = img8_mut.nt_headers();
        nt.optional_hdr.image_base = 0x0000_7FF7_5678_0000;
        nt.optional_hdr.address_of_entry_point = 0x1008;
        assert!(img8_mut.write_nt_headers(nt));
        assert_eq!(img8_mut.lfanew(), 0x44);
        assert_eq!(img8_mut.dos_header().lfanew, 0x44);
        assert_eq!(img8_mut.image_base(), 0x0000_7FF7_5678_0000);
        assert_eq!(img8_mut.entry_point_rva(), 0x1008);
        let readback = img8_mut.nt_headers();
        assert_eq!(readback.optional_hdr.image_base, 0x0000_7FF7_5678_0000);
        assert_eq!(readback.optional_hdr.address_of_entry_point, 0x1008);

        // Invalid NT replacement must return false and leave every image byte unchanged.
        // Each invalid candidate also perturbs valid FileHeader and OptionalHeader64 fields so any
        // partial pre-validation write in either header is caught.
        let before = img8_mut.as_bytes().to_vec();
        let mut bad_sig = img8_mut.nt_headers();
        bad_sig.signature = 0xBAD0_0000;
        bad_sig.file_hdr.time_date_stamp ^= 1;
        bad_sig.optional_hdr.image_base ^= 0x1000;
        assert!(!img8_mut.write_nt_headers(bad_sig));
        assert_eq!(img8_mut.as_bytes(), before.as_slice());

        let mut bad_magic = img8_mut.nt_headers();
        bad_magic.optional_hdr.magic = 0x010B;
        bad_magic.file_hdr.time_date_stamp ^= 1;
        bad_magic.optional_hdr.image_base ^= 0x1000;
        assert!(!img8_mut.write_nt_headers(bad_magic));
        assert_eq!(img8_mut.as_bytes(), before.as_slice());

        let mut bad_opt_size = img8_mut.nt_headers();
        bad_opt_size.file_hdr.size_of_optional_header = 0x6F;
        bad_opt_size.file_hdr.time_date_stamp ^= 1;
        bad_opt_size.optional_hdr.image_base ^= 0x1000;
        assert!(!img8_mut.write_nt_headers(bad_opt_size));
        assert_eq!(img8_mut.as_bytes(), before.as_slice());

        let mut bad_opt_size_zero_dirs = img8_mut.nt_headers();
        bad_opt_size_zero_dirs.file_hdr.size_of_optional_header = 0x6F;
        bad_opt_size_zero_dirs.optional_hdr.number_of_rva_and_sizes = 0;
        bad_opt_size_zero_dirs.file_hdr.time_date_stamp ^= 1;
        bad_opt_size_zero_dirs.optional_hdr.image_base ^= 0x1000;
        assert!(!img8_mut.write_nt_headers(bad_opt_size_zero_dirs));
        assert_eq!(img8_mut.as_bytes(), before.as_slice());

        // Near-boundary positive control on a separate aligned-base + lfanew=0x44 clone of `before`:
        // size_of_optional_header == 0x70 with number_of_rva_and_sizes == 0 must succeed.
        {
            let mut ctrl_aligned = AlignedBuf([0u8; 0x4000]);
            let ctrl_bytes = &mut ctrl_aligned.0[..before.len()];
            ctrl_bytes.copy_from_slice(&before);
            assert_eq!((ctrl_bytes.as_ptr() as usize) % 8, 0);
            assert_eq!(((ctrl_bytes.as_ptr() as usize) + 0x44) % 8, 4);
            let mut ctrl_img =
                ImageMut::from_bytes(ctrl_bytes).expect("aligned-base boundary control ImageMut");
            let mut boundary_ok = ctrl_img.nt_headers();
            let expected_stamp = boundary_ok.file_hdr.time_date_stamp ^ 1;
            let expected_base = boundary_ok.optional_hdr.image_base ^ 0x1000;
            boundary_ok.file_hdr.size_of_optional_header = 0x70;
            boundary_ok.optional_hdr.number_of_rva_and_sizes = 0;
            boundary_ok.file_hdr.time_date_stamp = expected_stamp;
            boundary_ok.optional_hdr.image_base = expected_base;
            assert!(ctrl_img.write_nt_headers(boundary_ok));
            assert_eq!(ctrl_img.lfanew(), 0x44);
            assert_eq!(ctrl_img.dos_header().lfanew, 0x44);
            let readback = ctrl_img.nt_headers();
            assert_eq!(readback.file_hdr.size_of_optional_header, 0x70);
            assert_eq!(readback.optional_hdr.number_of_rva_and_sizes, 0);
            assert_eq!(readback.file_hdr.time_date_stamp, expected_stamp);
            assert_eq!(readback.optional_hdr.image_base, expected_base);
        }

        // Mutate section headers through sections_mut on the (addr % 8 == 4) NT layout
        for mut sec in img8_mut.sections_mut() {
            assert_eq!(sec.header().pointer_to_raw_data, 0x1000);
            sec.set_pointer_to_raw_data(0x2400);
            sec.set_size_of_raw_data(0x0900);
        }
        let updated = img8_mut.sections().next().unwrap();
        assert_eq!(updated.pointer_to_raw_data, 0x2400);
        assert_eq!(updated.size_of_raw_data, 0x0900);
    }
}

#[test]
fn sections_names_characteristics_and_mutation() {
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
    b.add_section(
        b".text\0\0\0",
        0x1000,
        0x200,
        SectionCharacteristics::CNT_CODE
            | SectionCharacteristics::MEM_NOT_PAGED
            | SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ,
        &[],
    );
    // Full 8-byte non-NUL section name
    b.add_section(
        b"FULL8CHR",
        0x2000,
        0x100,
        SectionCharacteristics::CNT_INIT_DATA
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_WRITE,
        &[],
    );
    // Embedded NUL before non-NUL trailing garbage
    b.add_section(
        b"Pad\0XXXX",
        0x3000,
        0x100,
        SectionCharacteristics::CNT_UNINIT_DATA | SectionCharacteristics::MEM_DISCARDABLE,
        &[],
    );

    let mut raw = b.build();
    let mut img = ImageMut::from_bytes(&mut raw).expect("valid PE");
    let secs: Vec<SectionHeader> = img.sections().collect();
    assert_eq!(secs.len(), 3);

    assert_eq!(secs[0].name(), b".text");
    assert_eq!(secs[0].name_str(), Some(".text"));
    assert!(secs[0].characteristics.cnt_code());
    assert!(secs[0].characteristics.mem_not_paged());
    assert!(secs[0].characteristics.mem_execute());
    assert!(secs[0].characteristics.mem_read());
    assert!(!secs[0].characteristics.mem_write());

    assert_eq!(secs[1].name(), b"FULL8CHR");
    assert_eq!(secs[1].name_str(), Some("FULL8CHR"));
    assert!(!secs[1].characteristics.cnt_code());
    assert!(secs[1].characteristics.cnt_init_data());
    assert!(secs[1].characteristics.mem_read());
    assert!(secs[1].characteristics.mem_write());

    assert_eq!(secs[2].name(), b"Pad");
    assert_eq!(secs[2].name_str(), Some("Pad"));
    assert!(secs[2].characteristics.cnt_uninit_data());
    assert!(secs[2].characteristics.mem_discardable());

    // Exact bitfield setter round-trip
    let mut ch = SectionCharacteristics(0);
    ch.set_cnt_code(true);
    ch.set_mem_not_paged(true);
    ch.set_mem_execute(true);
    ch.set_mem_read(true);
    ch.set_mem_write(true);
    ch.set_alignment(0xA);
    assert_eq!(
        ch.flags(),
        0x0000_0020 | 0x0800_0000 | 0x2000_0000 | 0x4000_0000 | 0x8000_0000 | (0xA << 20)
    );
    assert_eq!(ch.alignment(), 0xA);

    // Mutate via SectionMut
    {
        let mut iter = img.sections_mut();
        assert_eq!(iter.len(), 3);
        let mut first = iter.next().unwrap();
        first.set_pointer_to_raw_data(0x400);
        first.set_size_of_raw_data(0x600);
        first.set_virtual_size(0x555);
        first.set_characteristics(ch);

        let mut last = iter.next_back().unwrap();
        last.set_short_name(*b"RENAMED\0");
    }

    let updated: Vec<SectionHeader> = img.sections().collect();
    assert_eq!(updated[0].pointer_to_raw_data, 0x400);
    assert_eq!(updated[0].size_of_raw_data, 0x600);
    assert_eq!(updated[0].virtual_size, 0x555);
    assert_eq!(updated[0].characteristics, ch);
    assert_eq!(updated[2].name_str(), Some("RENAMED"));
}

#[test]
fn exports_named_forwarded_and_ordinal_only_skip() {
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);

    let exp_rva = 0x2000u32;
    let exp_size = 0x200u32;
    b.export_dir = DataDirectory {
        virtual_address: exp_rva,
        size: exp_size,
    };

    // 4 functions in AddressOfFunctions:
    //   idx 0 (ord 10): named "MessageBoxA" -> 0x1100 (normal)
    //   idx 1 (ord 11): ordinal-only -> 0x1200 (MUST be skipped by exports())
    //   idx 2 (ord 12): named "ForwardedFn" -> 0x2180 (inside [0x2000, 0x2200) -> forwarded = true)
    //   idx 3 (ord 13): named "BoundaryNotFwd" -> 0x2200 (exact dir_end -> forwarded = false!)
    let funcs_rva = exp_rva + 0x40;
    let names_rva = exp_rva + 0x60;
    let ords_rva = exp_rva + 0x80;
    let name0_rva = exp_rva + 0xA0;
    let name1_rva = exp_rva + 0xC0;
    let name2_rva = exp_rva + 0xE0;
    let fwd_str_rva = exp_rva + 0x180;

    b.write_struct(
        exp_rva as usize,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 10,
            number_of_functions: 4,
            number_of_names: 3,
            address_of_functions: funcs_rva,
            address_of_names: names_rva,
            address_of_name_ordinals: ords_rva,
        },
    );

    b.write_u32(funcs_rva as usize, 0x1100);
    b.write_u32(funcs_rva as usize + 4, 0x1200); // ordinal-only
    b.write_u32(funcs_rva as usize + 8, fwd_str_rva); // forwarded
    b.write_u32(funcs_rva as usize + 12, exp_rva + exp_size); // exact end boundary -> not forwarded

    b.write_u32(names_rva as usize, name0_rva);
    b.write_u32(names_rva as usize + 4, name1_rva);
    b.write_u32(names_rva as usize + 8, name2_rva);

    b.write_u16(ords_rva as usize, 0);
    b.write_u16(ords_rva as usize + 2, 2);
    b.write_u16(ords_rva as usize + 4, 3);

    b.write_bytes(name0_rva as usize, b"MessageBoxA\0");
    b.write_bytes(name1_rva as usize, b"ForwardedFn\0");
    b.write_bytes(name2_rva as usize, b"BoundaryNotFwd\0");
    b.write_bytes(fwd_str_rva as usize, b"NTDLL.RtlAllocateHeap\0");

    let raw = b.build();
    let img = ImageRef::from_bytes(&raw).expect("valid PE");

    let exports: Vec<_> = img.exports().collect();
    assert_eq!(exports.len(), 3);

    assert_eq!(exports[0].name, "MessageBoxA");
    assert_eq!(exports[0].ordinal, 10);
    assert_eq!(exports[0].rva, 0x1100);
    assert!(!exports[0].is_ordinal);
    assert!(!exports[0].forwarded);

    assert_eq!(exports[1].name, "ForwardedFn");
    assert_eq!(exports[1].ordinal, 12);
    assert_eq!(exports[1].rva, fwd_str_rva);
    assert!(!exports[1].is_ordinal);
    assert!(exports[1].forwarded);

    assert_eq!(exports[2].name, "BoundaryNotFwd");
    assert_eq!(exports[2].ordinal, 13);
    assert_eq!(exports[2].rva, exp_rva + exp_size);
    assert!(!exports[2].forwarded);

    assert_eq!(img.find_export("MessageBoxA").unwrap().rva, 0x1100);
    assert_eq!(img.find_export_rva("MessageBoxA"), Some(0x1100));
    assert!(img.find_export("MissingExport").is_none());
}

#[test]
fn relocs_multiple_blocks_skips_absolute_and_stops_on_malformed() {
    // RelocEntry bitfield checks
    let e = RelocEntry::new(RelocType::Dir64, 0xABC);
    assert_eq!(e.offset(), 0xABC);
    assert_eq!(e.reloc_type(), Some(RelocType::Dir64));
    assert_eq!(e.raw(), (10u16 << 12) | 0xABC);
    assert_eq!(RelocType::try_from(0u16), Ok(RelocType::Absolute));
    assert_eq!(RelocType::try_from(10u16), Ok(RelocType::Dir64));
    assert_eq!(RelocType::try_from(11u16), Err(11u16));

    // Block 1 (at 0x3000): page 0x1000, size 16 -> 4 entries (Dir64, Absolute, HighLow, Absolute)
    // Block 2 (at 0x3010): page 0x2000, size 12 -> 2 entries (Dir64, Dir64)
    // Block 3 (at 0x301C): malformed size_of_block = 4 (< 8) -> MUST stop cleanly
    // Block 4 (at 0x3024): unreachable valid block after malformed block
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
    let reloc_rva = 0x3000u32;
    b.reloc_dir = DataDirectory {
        virtual_address: reloc_rva,
        size: 0x30,
    };

    // Block 1
    b.write_struct(
        0x3000,
        &RelocBlock {
            virtual_address: 0x1000,
            size_of_block: 16,
        },
    );
    b.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x008).raw());
    b.write_u16(0x300A, RelocEntry::new(RelocType::Absolute, 0x000).raw());
    b.write_u16(0x300C, RelocEntry::new(RelocType::HighLow, 0x020).raw());
    b.write_u16(0x300E, RelocEntry::new(RelocType::Absolute, 0x123).raw());

    // Block 2
    b.write_struct(
        0x3010,
        &RelocBlock {
            virtual_address: 0x2000,
            size_of_block: 12,
        },
    );
    b.write_u16(0x3018, RelocEntry::new(RelocType::Dir64, 0x100).raw());
    b.write_u16(0x301A, RelocEntry::new(RelocType::Dir64, 0xFFF).raw());

    // Block 3: malformed size < 8
    b.write_struct(
        0x301C,
        &RelocBlock {
            virtual_address: 0x3000,
            size_of_block: 4,
        },
    );

    // Block 4: valid block placed at 0x3024..0x3030 within directory size 0x30;
    // MUST remain unreachable because iteration stops cleanly at malformed Block 3.
    b.write_struct(
        0x3024,
        &RelocBlock {
            virtual_address: 0x4000,
            size_of_block: 12,
        },
    );
    b.write_u16(0x302C, RelocEntry::new(RelocType::Dir64, 0x200).raw());
    b.write_u16(0x302E, RelocEntry::new(RelocType::Absolute, 0).raw());

    let raw = b.build();
    let img = ImageRef::from_bytes(&raw).expect("valid PE");
    let mut it = img.relocs();
    let relocs: Vec<RelocInfo> = it
        .by_ref()
        .take(5)
        .collect::<Result<Vec<_>, _>>()
        .expect("valid relocs before malformed block");
    assert_eq!(
        relocs,
        vec![
            RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x1008,
            },
            RelocInfo {
                reloc_type: RelocType::HighLow,
                rva: 0x1020,
            },
            RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x2100,
            },
            RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x2FFF,
            },
        ]
    );
    assert!(
        it.next().is_none(),
        "malformed block must remain exhausted after stop"
    );
    assert!(
        it.next().is_none(),
        "malformed block must remain fused on subsequent calls"
    );

    // Positive control for Block 4 sentinel: patching Block 3 size_of_block to 8 (empty valid
    // header) must yield the original 4 entries plus Block 4's Dir64 at 0x4200.
    {
        let mut raw_ctrl = raw.clone();
        raw_ctrl[0x3020..0x3024].copy_from_slice(&8u32.to_le_bytes());
        let img_ctrl = ImageRef::from_bytes(&raw_ctrl).expect("valid PE");
        let mut it_ctrl = img_ctrl.relocs();
        let relocs_ctrl: Vec<RelocInfo> = it_ctrl
            .by_ref()
            .take(6)
            .collect::<Result<Vec<_>, _>>()
            .expect("valid relocs with Block 4 reachable");
        assert_eq!(
            relocs_ctrl,
            vec![
                RelocInfo {
                    reloc_type: RelocType::Dir64,
                    rva: 0x1008,
                },
                RelocInfo {
                    reloc_type: RelocType::HighLow,
                    rva: 0x1020,
                },
                RelocInfo {
                    reloc_type: RelocType::Dir64,
                    rva: 0x2100,
                },
                RelocInfo {
                    reloc_type: RelocType::Dir64,
                    rva: 0x2FFF,
                },
                RelocInfo {
                    reloc_type: RelocType::Dir64,
                    rva: 0x4200,
                },
            ]
        );
        assert!(it_ctrl.next().is_none());
        assert!(it_ctrl.next().is_none());
    }

    // Zero-size trailing block (`size_of_block == 0`) followed by a valid block: MUST stop cleanly
    // without yielding the trailing block or resuming on subsequent `next()` calls.
    let mut b_zero = SyntheticPeBuilder::new(0x4000, 0x80);
    b_zero.reloc_dir = DataDirectory {
        virtual_address: 0x3000,
        size: 0x20,
    };
    b_zero.write_struct(
        0x3000,
        &RelocBlock {
            virtual_address: 0x1000,
            size_of_block: 12,
        },
    );
    b_zero.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x040).raw());
    b_zero.write_u16(0x300A, RelocEntry::new(RelocType::Absolute, 0).raw());
    b_zero.write_struct(
        0x300C,
        &RelocBlock {
            virtual_address: 0x2000,
            size_of_block: 0,
        },
    );
    b_zero.write_struct(
        0x3014,
        &RelocBlock {
            virtual_address: 0x5000,
            size_of_block: 12,
        },
    );
    b_zero.write_u16(0x301C, RelocEntry::new(RelocType::Dir64, 0x080).raw());
    b_zero.write_u16(0x301E, RelocEntry::new(RelocType::Absolute, 0).raw());
    let raw_zero = b_zero.build();
    let img_zero = ImageRef::from_bytes(&raw_zero).expect("valid PE");
    let mut it_zero = img_zero.relocs();
    let relocs_zero = it_zero
        .by_ref()
        .take(2)
        .collect::<Result<Vec<_>, _>>()
        .expect("valid reloc before zero-size block");
    assert_eq!(
        relocs_zero,
        vec![RelocInfo {
            reloc_type: RelocType::Dir64,
            rva: 0x1040,
        }]
    );
    assert!(
        it_zero.next().is_none(),
        "zero-size block must remain exhausted after stop"
    );
    assert!(
        it_zero.next().is_none(),
        "zero-size block must remain fused on subsequent calls"
    );

    // Positive control for trailing sentinel after zero-size block: patching size_of_block at
    // 0x3010 to 8 makes the trailing block reachable and yields both Dir64 relocations.
    {
        let mut raw_zero_ctrl = raw_zero.clone();
        raw_zero_ctrl[0x3010..0x3014].copy_from_slice(&8u32.to_le_bytes());
        let img_zero_ctrl = ImageRef::from_bytes(&raw_zero_ctrl).expect("valid PE");
        let mut it_zero_ctrl = img_zero_ctrl.relocs();
        let relocs_zero_ctrl: Vec<RelocInfo> = it_zero_ctrl
            .by_ref()
            .take(3)
            .collect::<Result<Vec<_>, _>>()
            .expect("valid relocs with trailing block reachable");
        assert_eq!(
            relocs_zero_ctrl,
            vec![
                RelocInfo {
                    reloc_type: RelocType::Dir64,
                    rva: 0x1040,
                },
                RelocInfo {
                    reloc_type: RelocType::Dir64,
                    rva: 0x5080,
                },
            ]
        );
        assert!(it_zero_ctrl.next().is_none());
        assert!(it_zero_ctrl.next().is_none());
    }

    // Also test a block whose size_of_block exceeds the directory size (out of bounds).
    // Seed a valid Dir64 entry inside the in-bounds directory span (0x3008) so a clamp-instead-of-
    // reject regression would yield it instead of returning an empty iterator.
    let mut b2 = SyntheticPeBuilder::new(0x4000, 0x80);
    b2.reloc_dir = DataDirectory {
        virtual_address: 0x3000,
        size: 16,
    };
    b2.write_struct(
        0x3000,
        &RelocBlock {
            virtual_address: 0x1000,
            size_of_block: 0x100, // exceeds dir.size (16)
        },
    );
    b2.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x010).raw());
    let raw2 = b2.build();
    let img2 = ImageRef::from_bytes(&raw2).expect("valid PE");
    let mut it2 = img2.relocs();
    let relocs2: Vec<_> = it2.by_ref().take(1).collect();
    assert!(relocs2.is_empty());
    assert!(
        it2.next().is_none(),
        "overlong block must remain exhausted after stop"
    );
    assert!(
        it2.next().is_none(),
        "overlong block must remain fused on subsequent calls"
    );

    // Positive control for overlong-block sentinel: patching size_of_block at 0x3004 to 16 (matching
    // dir.size) must yield the sole seeded Dir64 entry at RVA 0x1010.
    {
        let mut raw2_ctrl = raw2.clone();
        raw2_ctrl[0x3004..0x3008].copy_from_slice(&16u32.to_le_bytes());
        let img2_ctrl = ImageRef::from_bytes(&raw2_ctrl).expect("valid PE");
        let mut it2_ctrl = img2_ctrl.relocs();
        let relocs2_ctrl: Vec<RelocInfo> = it2_ctrl
            .by_ref()
            .take(2)
            .collect::<Result<Vec<_>, _>>()
            .expect("valid reloc with in-bounds block size");
        assert_eq!(
            relocs2_ctrl,
            vec![RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x1010,
            }]
        );
        assert!(it2_ctrl.next().is_none());
        assert!(it2_ctrl.next().is_none());
    }
}

#[test]
fn ida_sig_const_parser_and_scan_range_edge_cases() {
    // Compile-time macro usable in const items
    const PAT_SINGLE_WILDCARD: SigPattern<3> = sig!("C3 ? CC");
    const PAT_DOUBLE_WILDCARD: SigPattern<6> = sig!("E8 ?? ?? ?? ?? E9");
    const PAT_TIGHT_HEX: SigPattern<2> = sig!("E8FF");
    const PAT_MIXED_CASE: SigPattern<4> = sig!("  48 8b ?? aF ");

    assert_eq!(
        PAT_SINGLE_WILDCARD.as_slice(),
        &[Some(0xC3), None, Some(0xCC)]
    );
    assert_eq!(
        PAT_DOUBLE_WILDCARD.as_slice(),
        &[Some(0xE8), None, None, None, None, Some(0xE9)]
    );
    assert_eq!(PAT_TIGHT_HEX.as_slice(), &[Some(0xE8), Some(0xFF)]);
    assert_eq!(
        PAT_MIXED_CASE.as_slice(),
        &[Some(0x48), Some(0x8B), None, Some(0xAF)]
    );

    // Direct count_tokens + parse_sig parity
    assert_eq!(count_tokens("???"), 2);
    assert_eq!(parse_sig::<2>("???").as_slice(), &[None, None]);

    // Runtime stack-buffer parser
    let mut buf = [None; 8];
    let n = parse_sig_into("48 89 ? ?? e8ff", &mut buf).expect("valid runtime sig");
    assert_eq!(
        &buf[..n],
        &[Some(0x48), Some(0x89), None, None, Some(0xE8), Some(0xFF)]
    );
    assert!(parse_sig_into("", &mut buf).is_none());
    assert!(parse_sig_into("   ", &mut buf).is_none());
    assert!(parse_sig_into("GG", &mut buf).is_none());
    assert!(parse_sig_into("48 8", &mut buf).is_none());
    assert!(parse_sig_into("48 8G", &mut buf).is_none());
    assert!(parse_sig_into("48 89 5C", &mut buf[..2]).is_none());

    // scan_range: haystack shorter than pattern -> None (no underflow!)
    assert_eq!(scan_range(&[], &PAT_SINGLE_WILDCARD), None);
    assert_eq!(scan_range(&[0xC3, 0x90], &PAT_SINGLE_WILDCARD), None);
    assert_eq!(scan_range(&[0xC3, 0x90, 0xCC], &[]), None);

    // scan_range: exact-length match at offset 0 (final valid offset = 0)
    assert_eq!(
        scan_range(&[0xC3, 0x42, 0xCC], &PAT_SINGLE_WILDCARD),
        Some(0)
    );

    // scan_range: match at final valid offset `haystack.len() - pattern.len()`
    // (fixes C++ `< end - size` off-by-one bug)
    let haystack = [0x00, 0x11, 0x22, 0xC3, 0x77, 0xCC];
    assert_eq!(
        scan_range(&haystack, &PAT_SINGLE_WILDCARD),
        Some(haystack.len() - PAT_SINGLE_WILDCARD.len())
    );
}

#[test]
#[should_panic(expected = "empty")]
fn const_count_tokens_panics_on_empty() {
    let _ = count_tokens("   ");
}

#[test]
#[should_panic(expected = "malformed")]
fn const_count_tokens_panics_on_bad_hex() {
    let _ = count_tokens("48 ZZ");
}

#[test]
#[should_panic(expected = "trailing")]
fn const_count_tokens_panics_on_trailing_nibble() {
    let _ = count_tokens("48 8");
}

#[test]
fn image_sig_scan_section_filtering_skip_data_and_skip_pageable() {
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);

    // Section 1: .data (no CNT_CODE, non-paged)
    b.add_section(
        b".data",
        0x1000,
        0x100,
        SectionCharacteristics::CNT_INIT_DATA
            | SectionCharacteristics::MEM_NOT_PAGED
            | SectionCharacteristics::MEM_READ
            | SectionCharacteristics::MEM_WRITE,
        &[0x11, 0xDE, 0xAD, 0xBE, 0xEF],
    );

    // Section 2: PAGE (CNT_CODE, pageable: MEM_NOT_PAGED == false)
    b.add_section(
        b"PAGE",
        0x2000,
        0x100,
        SectionCharacteristics::CNT_CODE
            | SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ,
        &[0x90, 0x90, 0xDE, 0xAD, 0xBE, 0xEF],
    );

    // Section 3: .text (CNT_CODE, non-paged: MEM_NOT_PAGED == true)
    b.add_section(
        b".text",
        0x3000,
        0x100,
        SectionCharacteristics::CNT_CODE
            | SectionCharacteristics::MEM_NOT_PAGED
            | SectionCharacteristics::MEM_EXECUTE
            | SectionCharacteristics::MEM_READ,
        &[0xCC, 0xCC, 0xCC, 0xDE, 0xAD, 0xBE, 0xEF],
    );

    let raw = b.build();
    let img = ImageRef::from_bytes(&raw).expect("valid PE");
    let pat = sig!("DE AD ? EF");

    // Default (skip_data = true, skip_pageable = false): skips .data, hits PAGE at 0x2002
    assert_eq!(img.sig_scan(&pat), Some(0x2002));

    // skip_data = false, skip_pageable = false: hits .data at 0x1001
    assert_eq!(
        img.sig_scan_with(
            &pat,
            ScanOptions {
                skip_pageable: false,
                skip_data: false,
            }
        ),
        Some(0x1001)
    );

    // skip_data = true, skip_pageable = true: skips .data AND PAGE, hits .text at 0x3003
    assert_eq!(
        img.sig_scan_with(
            &pat,
            ScanOptions {
                skip_pageable: true,
                skip_data: true,
            }
        ),
        Some(0x3003)
    );

    // Runtime-parsed signature matches compile-time sig! result
    let mut rt_buf = [None; 16];
    let rt_len = parse_sig_into("de ad ?? ef", &mut rt_buf).unwrap();
    assert_eq!(img.sig_scan(&rt_buf[..rt_len]), img.sig_scan(&pat));
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_feature_runtime_sig_parser() {
    let parsed = pe::parse_sig_alloc("48 89 ? ?? E8FF").expect("valid alloc sig");
    assert_eq!(
        parsed,
        vec![Some(0x48), Some(0x89), None, None, Some(0xE8), Some(0xFF)]
    );
    assert!(pe::parse_sig_alloc("").is_none());
    assert!(pe::parse_sig_alloc("48 ZZ").is_none());
    assert!(pe::parse_sig_alloc("48 8").is_none());
}

/// Builds a synthetic PE32+ image with a configurable `size_of_optional_header` and
/// `number_of_rva_and_sizes`, placing section headers immediately after the declared optional
/// header (`lfanew + 0x18 + opt_size`).
fn build_compact_pe(
    image_size: usize,
    lfanew: usize,
    opt_size: u16,
    num_dirs: u32,
    dirs: &[DataDirectory],
    sections: &[SectionHeader],
) -> Vec<u8> {
    let mut buf = vec![0u8; image_size];

    let dos = DosHeader {
        magic: DosHeader::DOS_MAGIC,
        cblp: 0,
        cp: 0,
        crlc: 0,
        cparhdr: 0,
        minalloc: 0,
        maxalloc: 0,
        ss: 0,
        sp: 0,
        csum: 0,
        ip: 0,
        cs: 0,
        lfarlc: 0,
        ovno: 0,
        res: [0; 4],
        oemid: 0,
        oeminfo: 0,
        res2: [0; 10],
        lfanew: lfanew as i32,
    };
    // SAFETY: `buf` is at least `size_of::<DosHeader>()` bytes and `write_unaligned` requires align 1.
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr().cast::<DosHeader>(), dos);
    }

    let mut nt = NtHeaders {
        signature: NtHeaders::NT_SIGNATURE,
        file_hdr: FileHeader {
            machine: FileHeader::MACHINE_X64,
            number_of_sections: sections.len() as u16,
            time_date_stamp: 0,
            pointer_to_symbol_table: 0,
            number_of_symbols: 0,
            size_of_optional_header: opt_size,
            characteristics: 0x0022,
        },
        optional_hdr: OptionalHeader64 {
            magic: OptionalHeader64::HDR64_MAGIC,
            major_linker_version: 14,
            minor_linker_version: 0,
            size_of_code: 0x1000,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            address_of_entry_point: 0x1000,
            base_of_code: 0x1000,
            image_base: 0x0000_0001_4000_0000,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            major_operating_system_version: 10,
            minor_operating_system_version: 0,
            major_image_version: 0,
            minor_image_version: 0,
            major_subsystem_version: 10,
            minor_subsystem_version: 0,
            win32_version_value: 0,
            size_of_image: image_size as u32,
            size_of_headers: 0x400,
            check_sum: 0,
            subsystem: 3,
            dll_characteristics: 0x0160,
            size_of_stack_reserve: 0x10_0000,
            size_of_stack_commit: 0x1000,
            size_of_heap_reserve: 0x10_0000,
            size_of_heap_commit: 0x1000,
            loader_flags: 0,
            number_of_rva_and_sizes: num_dirs,
            data_dirs: DataDirectories::default(),
        },
    };
    if let Some(&d) = dirs.first() {
        nt.optional_hdr.data_dirs.exports = d;
    }
    if let Some(&d) = dirs.get(5) {
        nt.optional_hdr.data_dirs.basereloc = d;
    }

    let mut nt_bytes = [0u8; size_of::<NtHeaders>()];
    // SAFETY: `nt_bytes` has exact length `size_of::<NtHeaders>()` and `write_unaligned` requires align 1.
    unsafe {
        core::ptr::write_unaligned(nt_bytes.as_mut_ptr().cast::<NtHeaders>(), nt);
    }
    let header_copy_len =
        (NtHeaders::OPTIONAL_HEADER_OFFSET + usize::from(opt_size)).min(size_of::<NtHeaders>());
    buf[lfanew..lfanew + header_copy_len].copy_from_slice(&nt_bytes[..header_copy_len]);

    // Write any directory slots provided (bounded by opt_size)
    let dirs_base = lfanew + NtHeaders::FIXED_SIZE;
    for (i, dir) in dirs.iter().enumerate() {
        let end = (i + 1) * size_of::<DataDirectory>();
        if end <= usize::from(opt_size).saturating_sub(OptionalHeader64::FIXED_SIZE) {
            let off = dirs_base + i * size_of::<DataDirectory>();
            // SAFETY: `off..off + size_of::<DataDirectory>()` lies within `buf` and `write_unaligned` requires align 1.
            unsafe {
                core::ptr::write_unaligned(buf[off..].as_mut_ptr().cast::<DataDirectory>(), *dir);
            }
        }
    }

    let sec_base = lfanew + NtHeaders::OPTIONAL_HEADER_OFFSET + usize::from(opt_size);
    for (i, sec) in sections.iter().enumerate() {
        let off = sec_base + i * SectionHeader::SIZE;
        // SAFETY: `off..off + SectionHeader::SIZE` lies within `buf` and `write_unaligned` requires align 1.
        unsafe {
            core::ptr::write_unaligned(buf[off..].as_mut_ptr().cast::<SectionHeader>(), *sec);
        }
    }

    buf
}

#[test]
fn header_validation_lfanew_bounds_compact_optional_headers_and_data_directories() {
    // lfanew == 0x40 (immediately after DOS header) is valid.
    let min_lfanew = SyntheticPeBuilder::new(0x1000, 0x40).build();
    assert!(ImageRef::from_bytes(&min_lfanew).is_some());

    // lfanew inside DOS header (< 0x40) MUST be rejected.
    for bad_lfanew in [0i32, 0x10, 0x20, 0x3F] {
        let mut buf = SyntheticPeBuilder::new(0x1000, 0x80).build();
        buf[0x3C..0x40].copy_from_slice(&bad_lfanew.to_le_bytes());
        assert!(
            ImageRef::from_bytes(&buf).is_none(),
            "lfanew={bad_lfanew:#x} inside DOS header must fail"
        );
    }

    // Genuine DOS/NT overlap witness: construct an otherwise completely valid compact PE32+
    // NtHeaders (opt_size = 0x70, num_dirs = 0) at lfanew = 0x20, then restore DOS MZ at 0x00
    // and e_lfanew = 0x20 at 0x3C..0x40 (which overlaps optional_hdr.size_of_code — a valid
    // arbitrary u32 field). Both ImageRef and ImageMut MUST reject solely due to lfanew < 0x40.
    {
        let mut overlap = build_compact_pe(0x1000, 0x20, 0x70, 0, &[], &[]);
        overlap[0x00..0x02].copy_from_slice(&DosHeader::DOS_MAGIC.to_le_bytes());
        overlap[0x3C..0x40].copy_from_slice(&0x20i32.to_le_bytes());

        // Positive control: copying the exact same NT header bytes to lfanew = 0x80 parses cleanly,
        // proving every NT header field (including overlapped size_of_code == 0x20) is valid.
        let mut control = vec![0u8; 0x1000];
        control[0x00..0x02].copy_from_slice(&DosHeader::DOS_MAGIC.to_le_bytes());
        control[0x3C..0x40].copy_from_slice(&0x80i32.to_le_bytes());
        let nt_bytes = &overlap[0x20..0x20 + NtHeaders::FIXED_SIZE];
        control[0x80..0x80 + NtHeaders::FIXED_SIZE].copy_from_slice(nt_bytes);
        let control_img =
            ImageRef::from_bytes(&control).expect("identical NT bytes at lfanew=0x80 must parse");
        assert!(control_img.nt_headers().ok());
        assert_eq!(control_img.nt_headers().optional_hdr.size_of_code, 0x20);
        assert_eq!(
            control_img.nt_headers().file_hdr.size_of_optional_header,
            0x70
        );
        assert_eq!(
            control_img
                .nt_headers()
                .optional_hdr
                .number_of_rva_and_sizes,
            0
        );

        assert!(
            ImageRef::from_bytes(&overlap).is_none(),
            "valid compact NT overlapping DOS header at lfanew=0x20 must fail ImageRef"
        );
        assert!(
            ImageMut::from_bytes(&mut overlap).is_none(),
            "valid compact NT overlapping DOS header at lfanew=0x20 must fail ImageMut"
        );
    }

    // size_of_optional_header < 0x70 (0 and 0x6F) MUST be rejected.
    for bad_opt_size in [0u16, 0x10, 0x6F] {
        let mut buf = SyntheticPeBuilder::new(0x1000, 0x80).build();
        buf[0x80 + 0x14..0x80 + 0x16].copy_from_slice(&bad_opt_size.to_le_bytes());
        assert!(
            ImageRef::from_bytes(&buf).is_none(),
            "size_of_optional_header={bad_opt_size:#x} must fail"
        );
    }

    // Advertised directories exceeding declared size_of_optional_header MUST be rejected.
    {
        let mut buf = SyntheticPeBuilder::new(0x1000, 0x80).build();
        // opt_size = 0x70 (0 dirs fit), but number_of_rva_and_sizes = 1
        buf[0x80 + 0x14..0x80 + 0x16].copy_from_slice(&0x70u16.to_le_bytes());
        buf[0x80 + 0x18 + 0x6C..0x80 + 0x18 + 0x70].copy_from_slice(&1u32.to_le_bytes());
        assert!(ImageRef::from_bytes(&buf).is_none());

        // Huge number_of_rva_and_sizes overflow check
        buf[0x80 + 0x14..0x80 + 0x16].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[0x80 + 0x18 + 0x6C..0x80 + 0x18 + 0x70].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(ImageRef::from_bytes(&buf).is_none());
    }

    // Compact PE32+ optional header with 0 directories (opt_size = 0x70) followed immediately by
    // a section header: section bytes MUST NOT leak into data_dirs and sections() must read cleanly.
    let sec_text = SectionHeader {
        short_name: *b".text\0\0\0",
        virtual_size: 0x200,
        virtual_address: 0x1000,
        size_of_raw_data: 0x200,
        pointer_to_raw_data: 0x400,
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: SectionCharacteristics(
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
        ),
    };
    let compact0 = build_compact_pe(0x2000, 0x80, 0x70, 0, &[], &[sec_text]);
    // Also test minimal buffer ending right after the 0-dir compact header (smaller than 0x80 + 0x108)
    let compact0_tight = &compact0[..0x80 + NtHeaders::FIXED_SIZE];
    let img_tight =
        ImageRef::from_bytes(compact0_tight).expect("tight 0-dir compact PE32+ should parse");
    assert_eq!(
        img_tight.nt_headers().optional_hdr.data_dirs,
        DataDirectories::default()
    );
    assert_eq!(img_tight.data_directory(0), None);
    assert_eq!(img_tight.data_directory(5), None);
    assert_eq!(img_tight.exports().count(), 0);
    assert_eq!(img_tight.relocs().count(), 0);

    let img0 = ImageRef::from_bytes(&compact0).expect("0-dir compact PE32+ with section");
    assert_eq!(
        img0.nt_headers().optional_hdr.data_dirs,
        DataDirectories::default()
    );
    assert_eq!(img0.data_directory(0), None);
    assert_eq!(img0.data_directory(5), None);
    assert_eq!(img0.exports().count(), 0);
    assert_eq!(img0.relocs().count(), 0);
    let secs0: Vec<_> = img0.sections().collect();
    assert_eq!(secs0, vec![sec_text]);

    // Compact PE32+ optional header with 1 directory (opt_size = 0x78, exports only) followed
    // immediately by a section header (whose bytes occupy where basereloc slot 5 would be):
    let exp_dir = DataDirectory {
        virtual_address: 0x1800,
        size: 0x80,
    };
    let compact1 = build_compact_pe(0x2000, 0x80, 0x78, 1, &[exp_dir], &[sec_text]);
    let img1 = ImageRef::from_bytes(&compact1).expect("1-dir compact PE32+ should parse");
    assert_eq!(img1.data_directory(0), Some(exp_dir));
    assert_eq!(img1.data_directory(1), None);
    assert_eq!(img1.data_directory(5), None);
    assert_eq!(img1.nt_headers().optional_hdr.data_dirs.exports, exp_dir);
    assert_eq!(
        img1.nt_headers().optional_hdr.data_dirs.basereloc,
        DataDirectory::default()
    );
    assert_eq!(img1.relocs().count(), 0);
    assert_eq!(img1.sections().collect::<Vec<_>>(), vec![sec_text]);

    // Standard opt_size = 0xF0 but number_of_rva_and_sizes = 2 with non-zero bytes in slot 5:
    // undeclared slot 5 MUST NOT be visible via data_directory(5), nt_headers(), or relocs().
    let mut padded = SyntheticPeBuilder::new(0x4000, 0x80);
    padded.reloc_dir = DataDirectory {
        virtual_address: 0x3000,
        size: 12,
    };
    padded.write_struct(
        0x3000,
        &RelocBlock {
            virtual_address: 0x1000,
            size_of_block: 12,
        },
    );
    padded.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x10).raw());
    let mut padded_bytes = padded.build();
    // Shrink number_of_rva_and_sizes to 2 while leaving slot 5 bytes non-zero on disk
    padded_bytes[0x80 + 0x18 + 0x6C..0x80 + 0x18 + 0x70].copy_from_slice(&2u32.to_le_bytes());
    let img_padded = ImageRef::from_bytes(&padded_bytes).expect("2-dir padded PE32+ should parse");
    assert!(img_padded.data_directory(0).is_some());
    assert!(img_padded.data_directory(1).is_some());
    assert_eq!(img_padded.data_directory(2), None);
    assert_eq!(img_padded.data_directory(5), None);
    assert_eq!(
        img_padded.nt_headers().optional_hdr.data_dirs.basereloc,
        DataDirectory::default()
    );
    assert_eq!(img_padded.relocs().count(), 0);
}

#[test]
fn image_mut_write_nt_headers_transactional_and_compact_safe() {
    let sec_text = SectionHeader {
        short_name: *b".text\0\0\0",
        virtual_size: 0x300,
        virtual_address: 0x1000,
        size_of_raw_data: 0x300,
        pointer_to_raw_data: 0x400,
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: SectionCharacteristics(
            SectionCharacteristics::CNT_CODE | SectionCharacteristics::MEM_READ,
        ),
    };
    let exp_dir = DataDirectory {
        virtual_address: 0x1800,
        size: 0x60,
    };
    let mut compact = build_compact_pe(0x2000, 0x80, 0x78, 1, &[exp_dir], &[sec_text]);
    let mut img = ImageMut::from_bytes(&mut compact).expect("compact ImageMut");
    let before = img.as_bytes().to_vec();

    // Each invalid candidate also perturbs valid FileHeader and OptionalHeader64 fields so any
    // partial pre-validation write in either header is caught by the full-buffer comparison.

    // 1. Invalid signature -> rejected transactionally
    let mut bad_sig = img.nt_headers();
    bad_sig.signature = 0xDEAD_BEEF;
    bad_sig.file_hdr.time_date_stamp ^= 1;
    bad_sig.optional_hdr.image_base ^= 0x1000;
    assert!(!img.write_nt_headers(bad_sig));
    assert_eq!(img.as_bytes(), before.as_slice());

    // 2. Invalid optional header magic (PE32 0x010B) -> rejected transactionally
    let mut bad_magic = img.nt_headers();
    bad_magic.optional_hdr.magic = 0x010B;
    bad_magic.file_hdr.time_date_stamp ^= 1;
    bad_magic.optional_hdr.image_base ^= 0x1000;
    assert!(!img.write_nt_headers(bad_magic));
    assert_eq!(img.as_bytes(), before.as_slice());

    // 3. Too-small size_of_optional_header (< 0x70) -> rejected transactionally
    let mut small_opt = img.nt_headers();
    small_opt.file_hdr.size_of_optional_header = 0x6F;
    small_opt.file_hdr.time_date_stamp ^= 1;
    small_opt.optional_hdr.image_base ^= 0x1000;
    assert!(!img.write_nt_headers(small_opt));
    assert_eq!(img.as_bytes(), before.as_slice());

    // 3b. Too-small size_of_optional_header (< 0x70) with number_of_rva_and_sizes == 0 so a
    // directory-span check cannot mask a missing minimum-size guard.
    let mut small_opt_zero_dirs = img.nt_headers();
    small_opt_zero_dirs.file_hdr.size_of_optional_header = 0x6F;
    small_opt_zero_dirs.optional_hdr.number_of_rva_and_sizes = 0;
    small_opt_zero_dirs.file_hdr.time_date_stamp ^= 1;
    small_opt_zero_dirs.optional_hdr.image_base ^= 0x1000;
    assert!(!img.write_nt_headers(small_opt_zero_dirs));
    assert_eq!(img.as_bytes(), before.as_slice());

    // Near-boundary positive control on a separate clone of `before`:
    // size_of_optional_header == 0x70 with number_of_rva_and_sizes == 0 must succeed.
    {
        let mut ctrl_bytes = before.clone();
        let mut ctrl_img =
            ImageMut::from_bytes(&mut ctrl_bytes).expect("compact boundary control ImageMut");
        let mut boundary_ok = ctrl_img.nt_headers();
        let expected_stamp = boundary_ok.file_hdr.time_date_stamp ^ 1;
        let expected_base = boundary_ok.optional_hdr.image_base ^ 0x1000;
        boundary_ok.file_hdr.size_of_optional_header = 0x70;
        boundary_ok.optional_hdr.number_of_rva_and_sizes = 0;
        boundary_ok.file_hdr.time_date_stamp = expected_stamp;
        boundary_ok.optional_hdr.image_base = expected_base;
        assert!(ctrl_img.write_nt_headers(boundary_ok));
        assert_eq!(ctrl_img.lfanew(), 0x80);
        assert_eq!(ctrl_img.dos_header().lfanew, 0x80);
        let readback = ctrl_img.nt_headers();
        assert_eq!(readback.file_hdr.size_of_optional_header, 0x70);
        assert_eq!(readback.optional_hdr.number_of_rva_and_sizes, 0);
        assert_eq!(readback.file_hdr.time_date_stamp, expected_stamp);
        assert_eq!(readback.optional_hdr.image_base, expected_base);
    }

    // 4. Advertised directories exceed declared size_of_optional_header -> rejected transactionally
    let mut too_many_dirs = img.nt_headers();
    too_many_dirs.optional_hdr.number_of_rva_and_sizes = 2;
    too_many_dirs.file_hdr.time_date_stamp ^= 1;
    too_many_dirs.optional_hdr.image_base ^= 0x1000;
    assert!(!img.write_nt_headers(too_many_dirs));
    assert_eq!(img.as_bytes(), before.as_slice());

    // 5. Attempting to expand compact optional header (0x78 -> 0xF0) over adjacent sections -> rejected
    let mut expanded = img.nt_headers();
    expanded.file_hdr.size_of_optional_header = 0xF0;
    expanded.optional_hdr.number_of_rva_and_sizes = 16;
    expanded.file_hdr.time_date_stamp ^= 1;
    expanded.optional_hdr.image_base ^= 0x1000;
    assert!(!img.write_nt_headers(expanded));
    assert_eq!(img.as_bytes(), before.as_slice());

    // 6. Valid update on compact header preserves DOS header, cached lfanew, AND adjacent sections!
    let mut valid_update = img.nt_headers();
    valid_update.optional_hdr.image_base = 0x0000_0002_0000_0000;
    valid_update.optional_hdr.address_of_entry_point = 0x1122;
    let new_exp = DataDirectory {
        virtual_address: 0x1900,
        size: 0x90,
    };
    valid_update.optional_hdr.data_dirs.exports = new_exp;
    // Populate an out-of-range directory slot in the in-memory struct to verify it is NOT written
    // over the compact section header table.
    valid_update.optional_hdr.data_dirs.basereloc = DataDirectory {
        virtual_address: 0xDEAD_BEEF,
        size: 0xCAFE_BABE,
    };
    assert!(img.write_nt_headers(valid_update));
    assert_eq!(img.lfanew(), 0x80);
    assert_eq!(img.dos_header().lfanew, 0x80);
    assert_eq!(img.image_base(), 0x0000_0002_0000_0000);
    assert_eq!(img.entry_point_rva(), 0x1122);
    assert_eq!(img.data_directory(0), Some(new_exp));
    assert_eq!(img.data_directory(5), None);
    assert_eq!(img.sections().collect::<Vec<_>>(), vec![sec_text]);

    // Consuming escape still returns the underlying mutable slice.
    let raw_mut = img.into_bytes_mut();
    assert_eq!(raw_mut.len(), 0x2000);
}

#[test]
fn exports_malformed_directories_unterminated_name_fusion_and_long_name() {
    // Helper that always seeds a real, parseable export payload:
    //   funcs[0] = 0x1100 at 0x2040
    //   names[0] = 0x2080 at 0x2050
    //   ords[0]  = 0      at 0x2060
    //   "ValidExport\0"   at 0x2080
    // so every malformed-directory check fails immediately if its upfront guard is removed.
    let make_export_image_with =
        |image_size: usize,
         dir: DataDirectory,
         exp: ExportDirectory,
         extra: &dyn Fn(&mut SyntheticPeBuilder)| {
            let mut b = SyntheticPeBuilder::new(image_size, 0x80);
            b.export_dir = dir;
            if (dir.virtual_address as usize) + size_of::<ExportDirectory>() <= image_size {
                b.write_struct(dir.virtual_address as usize, &exp);
            }
            b.write_u32(0x2040, 0x1100);
            b.write_u32(0x2050, 0x2080);
            b.write_u16(0x2060, 0);
            b.write_bytes(0x2080, b"ValidExport\0");
            extra(&mut b);
            b.build()
        };
    let make_export_image = |dir: DataDirectory, exp: ExportDirectory| {
        make_export_image_with(0x4000, dir, exp, &|_| {})
    };

    let valid_exp = ExportDirectory {
        characteristics: 0,
        time_date_stamp: 0,
        major_version: 0,
        minor_version: 0,
        name: 0,
        base: 1,
        number_of_functions: 1,
        number_of_names: 1,
        address_of_functions: 0x2040,
        address_of_names: 0x2050,
        address_of_name_ordinals: 0x2060,
    };

    // Positive control: the base fixture actually yields "ValidExport" -> 0x1100.
    {
        let ctrl_bytes = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            valid_exp,
        );
        let ctrl_img = ImageRef::from_bytes(&ctrl_bytes).unwrap();
        let ctrl_exports: Vec<_> = ctrl_img.exports().collect();
        assert_eq!(ctrl_exports.len(), 1);
        assert_eq!(ctrl_exports[0].name, "ValidExport");
        assert_eq!(ctrl_exports[0].rva, 0x1100);
        assert_eq!(ctrl_exports[0].ordinal, 1);
        assert!(!ctrl_exports[0].forwarded);
        assert!(!ctrl_exports[0].is_ordinal);
    }

    // 1. Directory size < 40 (ExportDirectory::SIZE) -> empty (payload is otherwise valid)
    let small_dir = make_export_image(
        DataDirectory {
            virtual_address: 0x2000,
            size: 39,
        },
        valid_exp,
    );
    assert_eq!(
        ImageRef::from_bytes(&small_dir).unwrap().exports().count(),
        0
    );

    // 2. Declared directory range extends past image end (0x3FC0 + 0x80 > 0x4000) -> empty,
    // while ExportDirectory at 0x3FC0..0x3FE8 and tables at 0x2040..0x2090 remain parseable.
    let oob_dir = make_export_image(
        DataDirectory {
            virtual_address: 0x3FC0,
            size: 0x80,
        },
        valid_exp,
    );
    assert_eq!(ImageRef::from_bytes(&oob_dir).unwrap().exports().count(), 0);

    // 3. Nonempty named export tables with zero RVA for any table -> empty.
    // Each case is seeded so removing its specific zero-RVA guard would yield a real export:
    //   - address_of_functions == 0: funcs[0] would read DOS header u32 (0x0000_5A4D) with ValidExport
    let zero_funcs = make_export_image(
        DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        },
        ExportDirectory {
            address_of_functions: 0,
            ..valid_exp
        },
    );
    assert_eq!(
        ImageRef::from_bytes(&zero_funcs).unwrap().exports().count(),
        0
    );

    //   - address_of_names == 0: names[0] would read DOS first u32 (0x0000_5A4D); in a 0x6000-byte
    //     image with a valid C string at 0x5A4D, removing the guard would yield "DosNameWitness"
    let zero_names = make_export_image_with(
        0x6000,
        DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        },
        ExportDirectory {
            address_of_names: 0,
            ..valid_exp
        },
        &|b| {
            b.write_bytes(0x5A4D, b"DosNameWitness\0");
        },
    );
    assert_eq!(
        u32::from_le_bytes(zero_names[0..4].try_into().unwrap()),
        0x0000_5A4D
    );
    assert_eq!(
        ImageRef::from_bytes(&zero_names).unwrap().exports().count(),
        0
    );

    //   - address_of_name_ordinals == 0: ords[0] reads DOS magic (0x5A4D >= 1, skipped), then
    //     ords[1] reads DOS cblp == 0 (< 1), so with 2 valid names removing the guard would yield
    //     the second export
    let zero_ords = make_export_image_with(
        0x4000,
        DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        },
        ExportDirectory {
            number_of_names: 2,
            address_of_name_ordinals: 0,
            ..valid_exp
        },
        &|b| {
            b.write_u32(0x2054, 0x2090);
            b.write_bytes(0x2090, b"SecondValidExport\0");
        },
    );
    assert_eq!(u16::from_le_bytes(zero_ords[2..4].try_into().unwrap()), 0);
    assert_eq!(
        ImageRef::from_bytes(&zero_ords).unwrap().exports().count(),
        0
    );

    //   - number_of_functions == 0 -> empty
    let zero_num_funcs = make_export_image(
        DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        },
        ExportDirectory {
            number_of_functions: 0,
            ..valid_exp
        },
    );
    assert_eq!(
        ImageRef::from_bytes(&zero_num_funcs)
            .unwrap()
            .exports()
            .count(),
        0
    );

    // 4. Table spans extending past image end (or overflowing count * elem_size) -> empty.
    // Seed element 0 validly in every case so removing the upfront full-span check would yield it.
    let oob_funcs = make_export_image_with(
        0x4000,
        DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        },
        ExportDirectory {
            address_of_functions: 0x3FFC,
            number_of_functions: 2,
            ..valid_exp
        },
        &|b| {
            b.write_u32(0x3FFC, 0x1100);
        },
    );
    assert_eq!(
        ImageRef::from_bytes(&oob_funcs).unwrap().exports().count(),
        0
    );

    let oob_names = make_export_image_with(
        0x4000,
        DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        },
        ExportDirectory {
            address_of_names: 0x3FFC,
            number_of_names: 2,
            ..valid_exp
        },
        &|b| {
            b.write_u32(0x3FFC, 0x2080);
            b.write_u16(0x2062, 0);
        },
    );
    assert_eq!(
        ImageRef::from_bytes(&oob_names).unwrap().exports().count(),
        0
    );

    let oob_ords = make_export_image_with(
        0x4000,
        DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        },
        ExportDirectory {
            address_of_name_ordinals: 0x3FFE,
            number_of_names: 2,
            ..valid_exp
        },
        &|b| {
            b.write_u16(0x3FFE, 0);
            b.write_u32(0x2054, 0x2090);
            b.write_bytes(0x2090, b"SecondValidExport\0");
        },
    );
    assert_eq!(
        ImageRef::from_bytes(&oob_ords).unwrap().exports().count(),
        0
    );

    // Oversized counts: use bounded next() calls so even a mutant missing the upfront span check
    // fails immediately on element 0 instead of iterating a giant count.
    // Include both 0x4000_0001 (wraps 4-byte names length) and 0x8000_0001 (wraps both 4-byte
    // names length to 4 and 2-byte ordinals length to 2 under narrow 32-bit arithmetic).
    for giant_exp in [
        ExportDirectory {
            number_of_names: 0x4000_0001,
            ..valid_exp
        },
        ExportDirectory {
            number_of_names: 0x8000_0001,
            ..valid_exp
        },
        ExportDirectory {
            number_of_functions: 0x4000_0001,
            ..valid_exp
        },
    ] {
        let img_bytes = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            giant_exp,
        );
        let img = ImageRef::from_bytes(&img_bytes).unwrap();
        let mut it = img.exports();
        assert!(it.next().is_none());
        assert!(it.next().is_none());
    }

    // 5. Malformed export names (unterminated, zero RVA, OOB RVA, invalid UTF-8) terminate and
    // fuse iterator immediately (never rescanning tail or resuming at the later valid sentinel).
    let build_three_export_image = |bad_name_rva: u32, extra: &dyn Fn(&mut SyntheticPeBuilder)| {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.export_dir = DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        };
        let funcs_rva = 0x2040usize;
        let names_rva = 0x2060usize;
        let ords_rva = 0x2080usize;
        b.write_struct(
            0x2000,
            &ExportDirectory {
                characteristics: 0,
                time_date_stamp: 0,
                major_version: 0,
                minor_version: 0,
                name: 0,
                base: 1,
                number_of_functions: 3,
                number_of_names: 3,
                address_of_functions: funcs_rva as u32,
                address_of_names: names_rva as u32,
                address_of_name_ordinals: ords_rva as u32,
            },
        );
        b.write_u32(funcs_rva, 0x1010);
        b.write_u32(funcs_rva + 4, 0x1020);
        b.write_u32(funcs_rva + 8, 0x1030);
        b.write_u16(ords_rva, 0);
        b.write_u16(ords_rva + 2, 1);
        b.write_u16(ords_rva + 4, 2);

        b.write_bytes(0x20A0, b"FirstValid\0");
        b.write_bytes(0x20C0, b"AfterBadShouldNotYield\0");

        b.write_u32(names_rva, 0x20A0);
        b.write_u32(names_rva + 4, bad_name_rva);
        b.write_u32(names_rva + 8, 0x20C0);
        extra(&mut b);
        b.build()
    };

    // Positive control for build_three_export_image: with a valid middle name at 0x20E0, all
    // three exports yield in order with their expected RVAs and then terminate cleanly.
    {
        let ctrl_raw = build_three_export_image(0x20E0, &|b| {
            b.write_bytes(0x20E0, b"MiddleValid\0");
        });
        let ctrl_img = ImageRef::from_bytes(&ctrl_raw).unwrap();
        let mut ctrl_it = ctrl_img.exports();
        let ctrl_exports: Vec<_> = ctrl_it.by_ref().take(4).collect();
        let names: Vec<_> = ctrl_exports.iter().map(|e| e.name).collect();
        let rvas: Vec<_> = ctrl_exports.iter().map(|e| e.rva).collect();
        assert_eq!(
            names,
            vec!["FirstValid", "MiddleValid", "AfterBadShouldNotYield"]
        );
        assert_eq!(rvas, vec![0x1010, 0x1020, 0x1030]);
        assert!(ctrl_it.next().is_none());
        assert!(ctrl_it.next().is_none());
    }

    let unterminated_rva = 0x3800usize;
    let invalid_utf8_rva = 0x20E0usize;
    for (label, raw) in [
        (
            "unterminated",
            build_three_export_image(unterminated_rva as u32, &|b| {
                b.write_bytes(unterminated_rva, &vec![b'A'; 0x4000 - unterminated_rva]);
            }),
        ),
        ("zero_rva", build_three_export_image(0, &|_| {})),
        ("oob_rva", build_three_export_image(0x4000, &|_| {})),
        (
            "invalid_utf8",
            build_three_export_image(invalid_utf8_rva as u32, &|b| {
                b.write_bytes(invalid_utf8_rva, &[0xFF, 0xFE, 0x00]);
            }),
        ),
    ] {
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.exports();
        let first = it
            .next()
            .unwrap_or_else(|| panic!("{label}: expected first valid export"));
        assert_eq!(first.name, "FirstValid");
        assert_eq!(first.rva, 0x1010);
        // Entry 1 has malformed name -> terminates and fuses immediately without yielding entry 2
        assert!(
            it.next().is_none(),
            "{label}: malformed entry 1 must terminate"
        );
        assert!(
            it.next().is_none(),
            "{label}: iterator must remain fused and not yield entry 2"
        );
    }

    // 6. Long valid NUL-terminated export name (512 bytes) is accepted without arbitrary length cap
    let mut b_long = SyntheticPeBuilder::new(0x4000, 0x80);
    b_long.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 0x400,
    };
    b_long.write_struct(
        0x2000,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 1,
            number_of_functions: 1,
            number_of_names: 1,
            address_of_functions: 0x2040,
            address_of_names: 0x2050,
            address_of_name_ordinals: 0x2060,
        },
    );
    let long_name = "L".repeat(512);
    let mut long_cstr = long_name.as_bytes().to_vec();
    long_cstr.push(0);
    b_long.write_u32(0x2040, 0x1234);
    b_long.write_u32(0x2050, 0x2100);
    b_long.write_u16(0x2060, 0);
    b_long.write_bytes(0x2100, &long_cstr);
    let raw_long = b_long.build();
    let img_long = ImageRef::from_bytes(&raw_long).unwrap();
    let found = img_long
        .find_export(&long_name)
        .expect("512-byte valid export name should resolve");
    assert_eq!(found.name.len(), 512);
    assert_eq!(found.rva, 0x1234);
}

#[test]
fn relocs_unknown_nibbles_rva_overflow_and_continuation() {
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
    // Block 1 (at 0x3000, size 24 -> 8 entries):
    //   Dir64 @ +0x010 (valid)
    //   Unknown nibbles 11, 12, 13, 14, 15 (each MUST yield Err(UnknownType))
    //   Absolute @ +0x000 (skipped padding)
    //   Dir64 @ +0x020 (valid entry after errors in same block)
    // Block 2 (at 0x3018, page 0xFFFF_FF00, size 16 -> 4 entries):
    //   Dir64 @ +0x0FF -> 0xFFFF_FFFF (exact u32::MAX, valid!)
    //   Dir64 @ +0x100 -> overflow! MUST yield Err(RvaOverflow)
    //   Absolute @ +0x200 -> skipped padding even though page + offset would overflow
    //   HighLow @ +0x010 -> 0xFFFF_FF10 (valid entry after overflow in same block)
    // Block 3 (at 0x3028, page 0x5000, size 12 -> 2 entries):
    //   Dir64 @ +0x080 -> 0x5080 (valid entry in subsequent block after errors)
    //   Absolute @ +0x000
    b.reloc_dir = DataDirectory {
        virtual_address: 0x3000,
        size: 24 + 16 + 12,
    };

    // Block 1
    b.write_struct(
        0x3000,
        &RelocBlock {
            virtual_address: 0x1000,
            size_of_block: 24,
        },
    );
    b.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x010).raw());
    b.write_u16(0x300A, (11u16 << 12) | 0x011);
    b.write_u16(0x300C, (12u16 << 12) | 0x012);
    b.write_u16(0x300E, (13u16 << 12) | 0x013);
    b.write_u16(0x3010, (14u16 << 12) | 0x014);
    b.write_u16(0x3012, (15u16 << 12) | 0x015);
    b.write_u16(0x3014, RelocEntry::new(RelocType::Absolute, 0x000).raw());
    b.write_u16(0x3016, RelocEntry::new(RelocType::Dir64, 0x020).raw());

    // Block 2
    b.write_struct(
        0x3018,
        &RelocBlock {
            virtual_address: 0xFFFF_FF00,
            size_of_block: 16,
        },
    );
    b.write_u16(0x3020, RelocEntry::new(RelocType::Dir64, 0x0FF).raw());
    b.write_u16(0x3022, RelocEntry::new(RelocType::Dir64, 0x100).raw());
    b.write_u16(0x3024, RelocEntry::new(RelocType::Absolute, 0x200).raw());
    b.write_u16(0x3026, RelocEntry::new(RelocType::HighLow, 0x010).raw());

    // Block 3
    b.write_struct(
        0x3028,
        &RelocBlock {
            virtual_address: 0x5000,
            size_of_block: 12,
        },
    );
    b.write_u16(0x3030, RelocEntry::new(RelocType::Dir64, 0x080).raw());
    b.write_u16(0x3032, RelocEntry::new(RelocType::Absolute, 0x000).raw());

    let raw = b.build();
    let img = ImageRef::from_bytes(&raw).unwrap();

    // Strict verifier collecting into Result fails on first unsupported entry (never sees it as padding)
    let strict = img.relocs().collect::<Result<Vec<_>, _>>();
    assert_eq!(
        strict,
        Err(RelocError::UnknownType {
            raw_type: 11,
            page_rva: 0x1000,
            offset: 0x011,
        })
    );

    // Full stream verifies every unknown nibble 11..=15, overflow error, and continuation to valid entries
    let items: Vec<Result<RelocInfo, RelocError>> = img.relocs().collect();
    assert_eq!(
        items,
        vec![
            Ok(RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x1010,
            }),
            Err(RelocError::UnknownType {
                raw_type: 11,
                page_rva: 0x1000,
                offset: 0x011,
            }),
            Err(RelocError::UnknownType {
                raw_type: 12,
                page_rva: 0x1000,
                offset: 0x012,
            }),
            Err(RelocError::UnknownType {
                raw_type: 13,
                page_rva: 0x1000,
                offset: 0x013,
            }),
            Err(RelocError::UnknownType {
                raw_type: 14,
                page_rva: 0x1000,
                offset: 0x014,
            }),
            Err(RelocError::UnknownType {
                raw_type: 15,
                page_rva: 0x1000,
                offset: 0x015,
            }),
            Ok(RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x1020,
            }),
            Ok(RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0xFFFF_FFFF,
            }),
            Err(RelocError::RvaOverflow {
                page_rva: 0xFFFF_FF00,
                offset: 0x100,
            }),
            Ok(RelocInfo {
                reloc_type: RelocType::HighLow,
                rva: 0xFFFF_FF10,
            }),
            Ok(RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0x5080,
            }),
        ]
    );
}

#[test]
fn sig_scan_uses_mapped_virtual_address_not_raw_pointer() {
    // Section 1: virtual_address (0x2000) != pointer_to_raw_data (0x0400),
    //            virtual_size (0x100) < size_of_raw_data (0x200).
    // Section 2: virtual_address (0x3000) != pointer_to_raw_data (0x0800),
    //            virtual_size (0x200) > size_of_raw_data (0x80).
    let sec1 = SectionHeader {
        short_name: *b".text\0\0\0",
        virtual_size: 0x100,
        virtual_address: 0x2000,
        size_of_raw_data: 0x200,
        pointer_to_raw_data: 0x0400,
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: SectionCharacteristics(
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_NOT_PAGED
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
        ),
    };
    let sec2 = SectionHeader {
        short_name: *b".text2\0\0",
        virtual_size: 0x200,
        virtual_address: 0x3000,
        size_of_raw_data: 0x80,
        pointer_to_raw_data: 0x0800,
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: SectionCharacteristics(
            SectionCharacteristics::CNT_CODE
                | SectionCharacteristics::MEM_NOT_PAGED
                | SectionCharacteristics::MEM_EXECUTE
                | SectionCharacteristics::MEM_READ,
        ),
    };

    let mut raw = build_compact_pe(0x4000, 0x80, 0xF0, 16, &[], &[sec1, sec2]);

    // Decoy at raw offset 0x0408 vs real mapped bytes at RVA 0x2010
    raw[0x0408..0x040C].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24]);
    raw[0x2010..0x2014].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24]);

    // Raw-only pattern at 0x0420 (not present in mapped VA ranges)
    raw[0x0420..0x0424].copy_from_slice(&[0xFA, 0xFB, 0xFC, 0xFD]);

    // Pattern at 0x2110 (within virtual_address + size_of_raw_data = 0x2200, but past virtual_size = 0x100)
    raw[0x2110..0x2114].copy_from_slice(&[0xA1, 0xA2, 0xA3, 0xA4]);

    // Pattern at 0x3120 (past size_of_raw_data = 0x80, within virtual_size = 0x200 of sec2)
    raw[0x3120..0x3124].copy_from_slice(&[0xB1, 0xB2, 0xB3, 0xB4]);

    let img = ImageRef::from_bytes(&raw).expect("valid mapped PE");
    assert_eq!(img.sig_scan(&sig!("48 89 5C 24")), Some(0x2010));
    assert_eq!(img.sig_scan(&sig!("FA FB FC FD")), None);
    assert_eq!(img.sig_scan(&sig!("A1 A2 A3 A4")), None);
    assert_eq!(img.sig_scan(&sig!("B1 B2 B3 B4")), Some(0x3120));
}

fn assert_export_bytes_info_traits<T>(_info: &T)
where
    T: core::fmt::Debug + Clone + Copy + PartialEq + Eq + Send + Sync,
{
}

fn assert_export_bytes_iter_traits<'a, T>(_iter: &T)
where
    T: core::fmt::Debug
        + Clone
        + Iterator<Item = pe::ExportBytesInfo<'a>>
        + core::iter::FusedIterator
        + Send
        + Sync,
{
}

fn drain_bounded_and_assert_fused<I: Iterator>(iter: &mut I, max_items: usize) -> Vec<I::Item> {
    let mut out = Vec::new();
    for _ in 0..max_items {
        match iter.next() {
            Some(item) => out.push(item),
            None => break,
        }
    }
    assert!(
        iter.next().is_none(),
        "underlying iterator must be exhausted after bounded drain"
    );
    assert!(
        iter.next().is_none(),
        "underlying iterator must remain fused on repeated next()"
    );
    out
}

#[test]
#[allow(invalid_from_utf8)]
fn exports_bytes_preserves_invalid_utf8_and_continues_while_exports_fuses() {
    let build_fixture = |middle_name: &[u8]| {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.export_dir = DataDirectory {
            virtual_address: 0x2000,
            size: 0x200,
        };
        let funcs_rva = 0x2040usize;
        let names_rva = 0x2060usize;
        let ords_rva = 0x2080usize;
        b.write_struct(
            0x2000,
            &ExportDirectory {
                characteristics: 0,
                time_date_stamp: 0,
                major_version: 0,
                minor_version: 0,
                name: 0,
                base: 7,
                number_of_functions: 3,
                number_of_names: 3,
                address_of_functions: funcs_rva as u32,
                address_of_names: names_rva as u32,
                address_of_name_ordinals: ords_rva as u32,
            },
        );
        b.write_u32(funcs_rva, 0x1010);
        b.write_u32(funcs_rva + 4, 0x1020);
        b.write_u32(funcs_rva + 8, 0x1030);
        b.write_u16(ords_rva, 0);
        b.write_u16(ords_rva + 2, 1);
        b.write_u16(ords_rva + 4, 2);

        b.write_bytes(0x20A0, b"FirstValid\0");
        let mut middle_cstr = middle_name.to_vec();
        middle_cstr.push(0);
        b.write_bytes(0x20C0, &middle_cstr);
        b.write_bytes(0x20E0, b"AfterInvalidSentinel\0");

        b.write_u32(names_rva, 0x20A0);
        b.write_u32(names_rva + 4, 0x20C0);
        b.write_u32(names_rva + 8, 0x20E0);
        b.build()
    };

    const INVALID_MIDDLE: &[u8] = &[0x42, 0xFF, 0xFE, 0x80, 0x43];
    assert!(core::str::from_utf8(INVALID_MIDDLE).is_err());

    let expected_raw = vec![
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 7,
            name: b"FirstValid",
            rva: 0x1010,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 8,
            name: INVALID_MIDDLE,
            rva: 0x1020,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 9,
            name: b"AfterInvalidSentinel",
            rva: 0x1030,
        },
    ];
    let expected_first_text = pe::ExportInfo {
        is_ordinal: false,
        forwarded: false,
        ordinal: 7,
        name: "FirstValid",
        rva: 0x1010,
    };

    let mut invalid_raw = build_fixture(INVALID_MIDDLE);
    {
        let img = ImageRef::from_bytes(&invalid_raw).expect("valid PE with invalid UTF-8 export");

        let mut raw_it = img.exports_bytes();
        let got_raw = drain_bounded_and_assert_fused(&mut raw_it, 4);
        assert_eq!(got_raw, expected_raw);

        assert_eq!(img.find_export_bytes(b"FirstValid"), Some(expected_raw[0]));
        assert_eq!(img.find_export_bytes_rva(b"FirstValid"), Some(0x1010));
        assert_eq!(img.find_export_bytes(INVALID_MIDDLE), Some(expected_raw[1]));
        assert_eq!(img.find_export_bytes_rva(INVALID_MIDDLE), Some(0x1020));
        assert_eq!(
            img.find_export_bytes(b"AfterInvalidSentinel"),
            Some(expected_raw[2])
        );
        assert_eq!(
            img.find_export_bytes_rva(b"AfterInvalidSentinel"),
            Some(0x1030)
        );
        // No lossy UTF-8 replacement decoding.
        assert_eq!(
            img.find_export_bytes(b"B\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBDC"),
            None
        );

        // Legacy UTF-8 iteration must still terminate and fuse at the invalid UTF-8 entry.
        let mut text_it = img.exports();
        assert_eq!(text_it.next(), Some(expected_first_text));
        assert!(text_it.next().is_none());
        assert!(text_it.next().is_none());
        assert!(text_it.next().is_none());

        assert_eq!(img.find_export("FirstValid"), Some(expected_first_text));
        assert_eq!(img.find_export_rva("FirstValid"), Some(0x1010));
        assert_eq!(img.find_export("AfterInvalidSentinel"), None);
        assert_eq!(img.find_export_rva("AfterInvalidSentinel"), None);
    }

    {
        let img_mut =
            ImageMut::from_bytes(&mut invalid_raw).expect("valid ImageMut with invalid UTF-8");

        let mut raw_it = img_mut.exports_bytes();
        let got_raw = drain_bounded_and_assert_fused(&mut raw_it, 4);
        assert_eq!(got_raw, expected_raw);

        assert_eq!(
            img_mut.find_export_bytes(INVALID_MIDDLE),
            Some(expected_raw[1])
        );
        assert_eq!(img_mut.find_export_bytes_rva(INVALID_MIDDLE), Some(0x1020));
        assert_eq!(
            img_mut.find_export_bytes(b"AfterInvalidSentinel"),
            Some(expected_raw[2])
        );
        assert_eq!(
            img_mut.find_export_bytes_rva(b"AfterInvalidSentinel"),
            Some(0x1030)
        );

        let mut text_it = img_mut.exports();
        assert_eq!(text_it.next(), Some(expected_first_text));
        assert!(text_it.next().is_none());
        assert!(text_it.next().is_none());
        assert_eq!(img_mut.find_export("AfterInvalidSentinel"), None);
        assert_eq!(img_mut.find_export_rva("AfterInvalidSentinel"), None);
    }

    // Positive control: identical layout with a valid UTF-8 middle name yields all three entries
    // through both raw byte and legacy text APIs.
    let ctrl_raw = build_fixture(b"MiddleValid");
    let ctrl_img = ImageRef::from_bytes(&ctrl_raw).expect("valid PE control");

    let expected_ctrl_raw = vec![
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 7,
            name: b"FirstValid",
            rva: 0x1010,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 8,
            name: b"MiddleValid",
            rva: 0x1020,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 9,
            name: b"AfterInvalidSentinel",
            rva: 0x1030,
        },
    ];
    let expected_ctrl_text = vec![
        pe::ExportInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 7,
            name: "FirstValid",
            rva: 0x1010,
        },
        pe::ExportInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 8,
            name: "MiddleValid",
            rva: 0x1020,
        },
        pe::ExportInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 9,
            name: "AfterInvalidSentinel",
            rva: 0x1030,
        },
    ];

    let mut ctrl_raw_it = ctrl_img.exports_bytes();
    assert_eq!(
        drain_bounded_and_assert_fused(&mut ctrl_raw_it, 4),
        expected_ctrl_raw
    );
    assert_eq!(
        ctrl_img.find_export_bytes(b"MiddleValid"),
        Some(expected_ctrl_raw[1])
    );
    assert_eq!(
        ctrl_img.find_export_bytes(b"AfterInvalidSentinel"),
        Some(expected_ctrl_raw[2])
    );

    let mut ctrl_text_it = ctrl_img.exports();
    assert_eq!(
        drain_bounded_and_assert_fused(&mut ctrl_text_it, 4),
        expected_ctrl_text
    );
    assert_eq!(
        ctrl_img.find_export("MiddleValid"),
        Some(expected_ctrl_text[1])
    );
    assert_eq!(
        ctrl_img.find_export("AfterInvalidSentinel"),
        Some(expected_ctrl_text[2])
    );
    assert_eq!(
        ctrl_img.find_export_rva("AfterInvalidSentinel"),
        Some(0x1030)
    );
}

#[test]
fn exports_bytes_named_forwarded_empty_and_long_names() {
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);

    let exp_rva = 0x2000u32;
    let exp_size = 0x400u32;
    b.export_dir = DataDirectory {
        virtual_address: exp_rva,
        size: exp_size,
    };

    let funcs_rva = 0x2040usize;
    let names_rva = 0x2080usize;
    let ords_rva = 0x20C0usize;

    let mut long_name = vec![b'L'; 600];
    long_name[0] = 0xFE;
    long_name[299] = 0x80;
    long_name[599] = 0xFF;
    let mut long_name_cstr = long_name.clone();
    long_name_cstr.push(0);

    const NON_UTF8_NAME: &[u8] = &[0x80, 0xFF, b'X', 0xFE];

    b.write_struct(
        exp_rva as usize,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 10,
            number_of_functions: 10,
            number_of_names: 9,
            address_of_functions: funcs_rva as u32,
            address_of_names: names_rva as u32,
            address_of_name_ordinals: ords_rva as u32,
        },
    );

    // 10 function slots; slot 1 (ordinal 11, RVA 0x1200) is ordinal-only and must be omitted.
    let func_rvas = [
        0x1100u32, // idx 0: NormalFn
        0x1200,    // idx 1: ordinal-only (omitted)
        0x1FFF,    // idx 2: forwarder begin - 1 (not forwarded)
        0x2000,    // idx 3: forwarder begin (forwarded)
        0x23FF,    // idx 4: forwarder end - 1 (forwarded)
        0x2400,    // idx 5: forwarder end (not forwarded)
        0x0000,    // idx 6: valid zero RVA (not forwarded)
        0x1300,    // idx 7: empty name
        0x1400,    // idx 8: non-UTF-8 name
        0x1500,    // idx 9: 600-byte non-UTF-8 long name
    ];
    for (i, &rva) in func_rvas.iter().enumerate() {
        b.write_u32(funcs_rva + i * 4, rva);
    }

    let name_rvas = [
        0x2100usize,
        0x2120,
        0x2140,
        0x2160,
        0x2180,
        0x21A0,
        0x21C0,
        0x21E0,
        0x2800,
    ];
    let ord_indices = [0u16, 2, 3, 4, 5, 6, 7, 8, 9];
    for (i, (&nrva, &oidx)) in name_rvas.iter().zip(ord_indices.iter()).enumerate() {
        b.write_u32(names_rva + i * 4, nrva as u32);
        b.write_u16(ords_rva + i * 2, oidx);
    }

    b.write_bytes(0x2100, b"NormalFn\0");
    b.write_bytes(0x2120, b"FwdBeginMinus1\0");
    b.write_bytes(0x2140, b"FwdBegin\0");
    b.write_bytes(0x2160, b"FwdEndMinus1\0");
    b.write_bytes(0x2180, b"FwdEnd\0");
    b.write_bytes(0x21A0, b"ZeroRvaFn\0");
    b.write_bytes(0x21C0, b"\0");
    b.write_bytes(0x21E0, &[0x80, 0xFF, b'X', 0xFE, 0x00]);
    b.write_bytes(0x2800, &long_name_cstr);

    let raw = b.build();

    let expected = vec![
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 10,
            name: b"NormalFn",
            rva: 0x1100,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 12,
            name: b"FwdBeginMinus1",
            rva: 0x1FFF,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: true,
            ordinal: 13,
            name: b"FwdBegin",
            rva: 0x2000,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: true,
            ordinal: 14,
            name: b"FwdEndMinus1",
            rva: 0x23FF,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 15,
            name: b"FwdEnd",
            rva: 0x2400,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 16,
            name: b"ZeroRvaFn",
            rva: 0x0000,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 17,
            name: b"",
            rva: 0x1300,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 18,
            name: NON_UTF8_NAME,
            rva: 0x1400,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 19,
            name: long_name.as_slice(),
            rva: 0x1500,
        },
    ];

    // ImageRef returns backing-lifetime views that outlive the temporary ImageRef handle.
    let borrowed_past_ref: pe::ExportBytesInfo<'_> = {
        let tmp = ImageRef::from_bytes(&raw).expect("valid PE");
        tmp.find_export_bytes(b"NormalFn")
            .expect("NormalFn should resolve")
    };
    assert_eq!(borrowed_past_ref, expected[0]);

    let mut iter_past_ref: pe::ExportBytesIter<'_> = {
        let tmp = ImageRef::from_bytes(&raw).expect("valid PE");
        tmp.exports_bytes()
    };
    assert_eq!(iter_past_ref.next(), Some(expected[0]));

    // Exercise ImageRef: traits, full output, borrowed pointers, lookups, and clone position.
    let img = ImageRef::from_bytes(&raw).expect("valid PE");
    let mut it = img.exports_bytes();
    assert_export_bytes_iter_traits(&it);
    let exports = drain_bounded_and_assert_fused(&mut it, 10);
    assert_eq!(exports, expected);

    assert_export_bytes_info_traits(&exports[0]);
    let copied = exports[0];
    let second_copy = copied;
    assert_eq!(copied, second_copy);
    assert_ne!(copied, exports[1]);
    assert!(!format!("{copied:?}").is_empty());

    // Ordinal-only entry (ordinal 11, RVA 0x1200) must not appear.
    assert!(exports.iter().all(|e| e.ordinal != 11 && e.rva != 0x1200));

    // Exact borrowed slices point directly into the image backing buffer.
    for (entry, &expected_rva) in exports.iter().zip(name_rvas.iter()) {
        assert!(core::ptr::eq(
            entry.name.as_ptr(),
            img.as_bytes()[expected_rva..].as_ptr()
        ));
    }

    // Clone preserves exact cursor position without affecting the original iterator.
    let mut pos_it = img.exports_bytes();
    assert_eq!(pos_it.next(), Some(expected[0]));
    assert_eq!(pos_it.next(), Some(expected[1]));
    let mut cloned_it = pos_it.clone();
    assert!(!format!("{cloned_it:?}").is_empty());
    assert_eq!(pos_it.next(), Some(expected[2]));
    let cloned_rest = drain_bounded_and_assert_fused(&mut cloned_it, 8);
    assert_eq!(cloned_rest.as_slice(), &expected[2..]);
    let orig_rest = drain_bounded_and_assert_fused(&mut pos_it, 7);
    assert_eq!(orig_rest.as_slice(), &expected[3..]);

    // All positive and negative lookups on ImageRef.
    for exp in &expected {
        assert_eq!(img.find_export_bytes(exp.name), Some(*exp));
        assert_eq!(img.find_export_bytes_rva(exp.name), Some(exp.rva));
    }
    assert_eq!(img.find_export_bytes_rva(b"ZeroRvaFn"), Some(0));
    assert_eq!(img.find_export_bytes_rva(b""), Some(0x1300));
    assert_eq!(img.find_export_bytes_rva(NON_UTF8_NAME), Some(0x1400));
    assert_eq!(img.find_export_bytes_rva(&long_name), Some(0x1500));

    let missing_keys: &[&[u8]] = &[
        b"MissingExport",
        b"normalfn",
        b"NORMALFN",
        &[0x80, 0xFF, b'x', 0xFE],
        b"NormalFn\0",
        b"NormalFn\0Extra",
        b"\0",
        b"\0NormalFn",
    ];
    for &key in missing_keys {
        assert_eq!(img.find_export_bytes(key), None);
        assert_eq!(img.find_export_bytes_rva(key), None);
    }

    // Exercise ImageMut receiver-reborrow methods and confirm exact parity.
    let mut raw_mut = raw.clone();
    let img_mut = ImageMut::from_bytes(&mut raw_mut).expect("valid ImageMut");
    {
        let mut mut_it = img_mut.exports_bytes();
        assert_export_bytes_iter_traits(&mut_it);
        let mut_exports = drain_bounded_and_assert_fused(&mut mut_it, 10);
        assert_eq!(mut_exports, expected);
        for (entry, &expected_rva) in mut_exports.iter().zip(name_rvas.iter()) {
            assert!(core::ptr::eq(
                entry.name.as_ptr(),
                img_mut.as_bytes()[expected_rva..].as_ptr()
            ));
        }

        for exp in &expected {
            assert_eq!(img_mut.find_export_bytes(exp.name), Some(*exp));
            assert_eq!(img_mut.find_export_bytes_rva(exp.name), Some(exp.rva));
        }
        assert_eq!(img_mut.find_export_bytes_rva(b"ZeroRvaFn"), Some(0));
        assert_eq!(img_mut.find_export_bytes_rva(b""), Some(0x1300));
        for &key in missing_keys {
            assert_eq!(img_mut.find_export_bytes(key), None);
            assert_eq!(img_mut.find_export_bytes_rva(key), None);
        }
    }
    let released = img_mut.into_bytes_mut();
    assert_eq!(released.len(), 0x4000);
}

#[test]
fn exports_bytes_rejects_malformed_directories_and_fuses_on_bad_name_rva() {
    let make_export_image_with =
        |image_size: usize,
         dir: DataDirectory,
         exp: ExportDirectory,
         extra: &dyn Fn(&mut SyntheticPeBuilder)| {
            let mut b = SyntheticPeBuilder::new(image_size, 0x80);
            b.export_dir = dir;
            if (dir.virtual_address as usize) + size_of::<ExportDirectory>() <= image_size {
                b.write_struct(dir.virtual_address as usize, &exp);
            }
            b.write_u32(0x2040, 0x1100);
            b.write_u32(0x2050, 0x2080);
            b.write_u16(0x2060, 0);
            b.write_bytes(0x2080, b"ValidRawExport\0");
            extra(&mut b);
            b.build()
        };
    let make_export_image = |dir: DataDirectory, exp: ExportDirectory| {
        make_export_image_with(0x4000, dir, exp, &|_| {})
    };

    let valid_exp = ExportDirectory {
        characteristics: 0,
        time_date_stamp: 0,
        major_version: 0,
        minor_version: 0,
        name: 0,
        base: 1,
        number_of_functions: 1,
        number_of_names: 1,
        address_of_functions: 0x2040,
        address_of_names: 0x2050,
        address_of_name_ordinals: 0x2060,
    };
    let expected_valid = pe::ExportBytesInfo {
        is_ordinal: false,
        forwarded: false,
        ordinal: 1,
        name: b"ValidRawExport",
        rva: 0x1100,
    };

    let assert_empty_raw = |raw: &[u8], probe_name: &[u8]| {
        let img = ImageRef::from_bytes(raw).expect("valid PE headers");
        let mut it = img.exports_bytes();
        assert!(drain_bounded_and_assert_fused(&mut it, 2).is_empty());
        assert_eq!(img.find_export_bytes(probe_name), None);
        assert_eq!(img.find_export_bytes_rva(probe_name), None);

        let mut owned = raw.to_vec();
        let img_mut = ImageMut::from_bytes(&mut owned).expect("valid ImageMut headers");
        let mut mut_it = img_mut.exports_bytes();
        assert!(drain_bounded_and_assert_fused(&mut mut_it, 2).is_empty());
        assert_eq!(img_mut.find_export_bytes(probe_name), None);
        assert_eq!(img_mut.find_export_bytes_rva(probe_name), None);
    };

    // Base positive control.
    {
        let ctrl_bytes = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            valid_exp,
        );
        let ctrl_img = ImageRef::from_bytes(&ctrl_bytes).expect("valid PE");
        let mut it = ctrl_img.exports_bytes();
        assert_eq!(
            drain_bounded_and_assert_fused(&mut it, 2),
            vec![expected_valid]
        );
        assert_eq!(
            ctrl_img.find_export_bytes(b"ValidRawExport"),
            Some(expected_valid)
        );
        assert_eq!(
            ctrl_img.find_export_bytes_rva(b"ValidRawExport"),
            Some(0x1100)
        );
    }

    // 1. Absent / unused export directories with valid payload seeded at both 0x2000 and offset 0
    // (preserving MZ at 0..2 and lfanew at 0x3C..0x40 so removing virtual_address != 0 would yield
    // ValidRawExport from offset 0).
    // Note: for `size == 0`, both `dir.used()` and `dir_size < size_of::<ExportDirectory>()` (40)
    // reject the directory (combined-check coverage).
    for absent_dir in [
        DataDirectory {
            virtual_address: 0,
            size: 0,
        },
        DataDirectory {
            virtual_address: 0x2000,
            size: 0,
        },
        DataDirectory {
            virtual_address: 0,
            size: 0x100,
        },
    ] {
        let mut bytes = make_export_image_with(0x4000, absent_dir, valid_exp, &|b| {
            b.write_struct(0x2000, &valid_exp);
        });
        if absent_dir.virtual_address == 0 {
            // SAFETY: `size_of::<ExportDirectory>() == 0x28 <= bytes.len()` and write_unaligned needs align 1.
            unsafe {
                core::ptr::write_unaligned(bytes.as_mut_ptr().cast::<ExportDirectory>(), valid_exp);
            }
            bytes[0..2].copy_from_slice(&pe::DosHeader::DOS_MAGIC.to_le_bytes());
        }
        assert_empty_raw(&bytes, b"ValidRawExport");
    }

    // 2. Undeclared export directory (compact 0-dir header and padded header with num_dirs == 0)
    // vs separate positive control with num_dirs == 1.
    // Note: validated `size_of_optional_header == 0x70` implies `number_of_rva_and_sizes == 0`, so
    // `compact_undeclared` exercises both undeclared-directory bounds together (combined-check
    // coverage), while `padded_undeclared` isolates `number_of_rva_and_sizes == 0` with `0xF0`.
    {
        let exp_dir = DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        };
        let seed_export_payload = |buf: &mut [u8]| {
            // SAFETY: `0x2000 + size_of::<ExportDirectory>() <= buf.len()` and write_unaligned needs align 1.
            unsafe {
                core::ptr::write_unaligned(
                    buf[0x2000..].as_mut_ptr().cast::<ExportDirectory>(),
                    valid_exp,
                );
            }
            buf[0x2040..0x2044].copy_from_slice(&0x1100u32.to_le_bytes());
            buf[0x2050..0x2054].copy_from_slice(&0x2080u32.to_le_bytes());
            buf[0x2060..0x2062].copy_from_slice(&0u16.to_le_bytes());
            buf[0x2080..0x2080 + 15].copy_from_slice(b"ValidRawExport\0");
        };

        // Compact 0x70 / count 0 header with viable DataDirectory { VA 0x2000, size 0x100 } LE
        // bytes placed immediately after the declared header at 0x108..0x110.
        let mut compact_undeclared = build_compact_pe(0x4000, 0x80, 0x70, 0, &[], &[]);
        compact_undeclared[0x108..0x10C].copy_from_slice(&exp_dir.virtual_address.to_le_bytes());
        compact_undeclared[0x10C..0x110].copy_from_slice(&exp_dir.size.to_le_bytes());
        seed_export_payload(&mut compact_undeclared);
        assert_empty_raw(&compact_undeclared, b"ValidRawExport");

        // Positive control derived from the same poisoned fixture by repairing only its
        // optional-header size (0x70 -> 0x78) and directory count (0 -> 1).
        let mut compact_repaired_ctrl = compact_undeclared.clone();
        compact_repaired_ctrl[0x80 + 0x14..0x80 + 0x16].copy_from_slice(&0x78u16.to_le_bytes());
        compact_repaired_ctrl[0x80 + 0x18 + 0x6C..0x80 + 0x18 + 0x70]
            .copy_from_slice(&1u32.to_le_bytes());
        {
            let repaired_ref =
                ImageRef::from_bytes(&compact_repaired_ctrl).expect("repaired 1-dir compact PE");
            let mut repaired_it = repaired_ref.exports_bytes();
            assert_eq!(
                drain_bounded_and_assert_fused(&mut repaired_it, 2),
                vec![expected_valid]
            );
            assert_eq!(
                repaired_ref.find_export_bytes(b"ValidRawExport"),
                Some(expected_valid)
            );
            assert_eq!(
                repaired_ref.find_export_bytes_rva(b"ValidRawExport"),
                Some(0x1100)
            );
        }
        {
            let repaired_mut = ImageMut::from_bytes(&mut compact_repaired_ctrl)
                .expect("repaired 1-dir compact ImageMut");
            let mut repaired_it = repaired_mut.exports_bytes();
            assert_eq!(
                drain_bounded_and_assert_fused(&mut repaired_it, 2),
                vec![expected_valid]
            );
            assert_eq!(
                repaired_mut.find_export_bytes(b"ValidRawExport"),
                Some(expected_valid)
            );
            assert_eq!(
                repaired_mut.find_export_bytes_rva(b"ValidRawExport"),
                Some(0x1100)
            );
        }

        let mut compact_declared_ctrl = build_compact_pe(0x4000, 0x80, 0x78, 1, &[exp_dir], &[]);
        seed_export_payload(&mut compact_declared_ctrl);
        let ctrl_img = ImageRef::from_bytes(&compact_declared_ctrl).expect("1-dir compact PE");
        assert_eq!(
            ctrl_img.find_export_bytes(b"ValidRawExport"),
            Some(expected_valid)
        );

        // Full opt_size = 0xF0 with non-zero export slot bytes on disk, but num_dirs = 0.
        let mut padded_undeclared = make_export_image(exp_dir, valid_exp);
        padded_undeclared[0x80 + 0x18 + 0x6C..0x80 + 0x18 + 0x70]
            .copy_from_slice(&0u32.to_le_bytes());
        assert_empty_raw(&padded_undeclared, b"ValidRawExport");
    }

    // 3. Undersized directory (39 bytes) vs exact-minimum positive control (40 bytes).
    {
        let undersized = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 39,
            },
            valid_exp,
        );
        assert_empty_raw(&undersized, b"ValidRawExport");

        let exact_min_ctrl = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 40,
            },
            valid_exp,
        );
        let ctrl_img = ImageRef::from_bytes(&exact_min_ctrl).expect("40-byte dir control");
        let mut ctrl_it = ctrl_img.exports_bytes();
        assert_eq!(
            drain_bounded_and_assert_fused(&mut ctrl_it, 2),
            vec![expected_valid]
        );
    }

    // 4. Truncated / OOB directory (0x3FC0 + 0x80 > 0x4000) and wrapping 32-bit end
    // (0x2000 + 0xFFFF_F000 wraps to 0x1000 in u32 but exceeds 0x4000 when widened) vs exact-end
    // positive control (0x3FC0 + 0x40 == 0x4000), while ExportDirectory and tables remain valid.
    {
        let oob_dir = make_export_image(
            DataDirectory {
                virtual_address: 0x3FC0,
                size: 0x80,
            },
            valid_exp,
        );
        assert_empty_raw(&oob_dir, b"ValidRawExport");

        let wrapping_oob_dir = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0xFFFF_F000,
            },
            valid_exp,
        );
        assert_empty_raw(&wrapping_oob_dir, b"ValidRawExport");

        let exact_end_ctrl = make_export_image(
            DataDirectory {
                virtual_address: 0x3FC0,
                size: 0x40,
            },
            valid_exp,
        );
        let ctrl_img = ImageRef::from_bytes(&exact_end_ctrl).expect("exact-end dir control");
        let mut ctrl_it = ctrl_img.exports_bytes();
        assert_eq!(
            drain_bounded_and_assert_fused(&mut ctrl_it, 2),
            vec![expected_valid]
        );
    }

    // 5. Zero-count declarations stay empty.
    // Note: for `number_of_names == 0`, both the upfront count check and the empty
    // `self.index < self.num_names` loop imply empty output (combined-check coverage).
    // Note: for `number_of_functions == 0`, both the upfront count check and per-entry
    // `func_index >= num_functions` check imply empty output (combined-check coverage).
    {
        let zero_num_names = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            ExportDirectory {
                number_of_names: 0,
                ..valid_exp
            },
        );
        assert_empty_raw(&zero_num_names, b"ValidRawExport");

        let zero_num_funcs = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            ExportDirectory {
                number_of_functions: 0,
                ..valid_exp
            },
        );
        assert_empty_raw(&zero_num_funcs, b"ValidRawExport");
    }

    // 6. Nonempty-table null RVAs, each seeded so removing its specific guard would yield a witness.
    {
        let zero_funcs = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            ExportDirectory {
                address_of_functions: 0,
                ..valid_exp
            },
        );
        assert_eq!(
            u32::from_le_bytes(zero_funcs[0..4].try_into().unwrap()),
            0x0000_5A4D
        );
        assert_empty_raw(&zero_funcs, b"ValidRawExport");

        let zero_names = make_export_image_with(
            0x6000,
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            ExportDirectory {
                address_of_names: 0,
                ..valid_exp
            },
            &|b| {
                b.write_bytes(0x5A4D, b"DosRawWitness\0");
            },
        );
        assert_eq!(
            u32::from_le_bytes(zero_names[0..4].try_into().unwrap()),
            0x0000_5A4D
        );
        assert_empty_raw(&zero_names, b"DosRawWitness");

        let zero_ords = make_export_image_with(
            0x4000,
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            ExportDirectory {
                number_of_names: 2,
                address_of_name_ordinals: 0,
                ..valid_exp
            },
            &|b| {
                b.write_u32(0x2054, 0x20A0);
                b.write_bytes(0x20A0, b"SecondRawExport\0");
            },
        );
        assert_eq!(u16::from_le_bytes(zero_ords[2..4].try_into().unwrap()), 0);
        assert_empty_raw(&zero_ords, b"SecondRawExport");
    }

    // 7. OOB table spans retaining a viable first element (distinguishing full-span rejection from
    // clamping), each paired with an in-bounds count=1 positive control at the same table RVA.
    {
        let oob_funcs_dir = DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        };
        let oob_funcs = make_export_image_with(
            0x4000,
            oob_funcs_dir,
            ExportDirectory {
                address_of_functions: 0x3FFC,
                number_of_functions: 2,
                ..valid_exp
            },
            &|b| {
                b.write_u32(0x3FFC, 0x1100);
            },
        );
        assert_empty_raw(&oob_funcs, b"ValidRawExport");

        let ctrl_funcs = make_export_image_with(
            0x4000,
            oob_funcs_dir,
            ExportDirectory {
                address_of_functions: 0x3FFC,
                number_of_functions: 1,
                ..valid_exp
            },
            &|b| {
                b.write_u32(0x3FFC, 0x1100);
            },
        );
        assert_eq!(
            ImageRef::from_bytes(&ctrl_funcs)
                .unwrap()
                .find_export_bytes(b"ValidRawExport"),
            Some(expected_valid)
        );

        let oob_names = make_export_image_with(
            0x4000,
            oob_funcs_dir,
            ExportDirectory {
                address_of_names: 0x3FFC,
                number_of_names: 2,
                ..valid_exp
            },
            &|b| {
                b.write_u32(0x3FFC, 0x2080);
                b.write_u16(0x2062, 0);
            },
        );
        assert_empty_raw(&oob_names, b"ValidRawExport");

        let ctrl_names = make_export_image_with(
            0x4000,
            oob_funcs_dir,
            ExportDirectory {
                address_of_names: 0x3FFC,
                number_of_names: 1,
                ..valid_exp
            },
            &|b| {
                b.write_u32(0x3FFC, 0x2080);
            },
        );
        assert_eq!(
            ImageRef::from_bytes(&ctrl_names)
                .unwrap()
                .find_export_bytes(b"ValidRawExport"),
            Some(expected_valid)
        );

        let oob_ords = make_export_image_with(
            0x4000,
            oob_funcs_dir,
            ExportDirectory {
                address_of_name_ordinals: 0x3FFE,
                number_of_names: 2,
                ..valid_exp
            },
            &|b| {
                b.write_u16(0x3FFE, 0);
                b.write_u32(0x2054, 0x20A0);
                b.write_bytes(0x20A0, b"SecondRawExport\0");
            },
        );
        assert_empty_raw(&oob_ords, b"ValidRawExport");

        let ctrl_ords = make_export_image_with(
            0x4000,
            oob_funcs_dir,
            ExportDirectory {
                address_of_name_ordinals: 0x3FFE,
                number_of_names: 1,
                ..valid_exp
            },
            &|b| {
                b.write_u16(0x3FFE, 0);
            },
        );
        assert_eq!(
            ImageRef::from_bytes(&ctrl_ords)
                .unwrap()
                .find_export_bytes(b"ValidRawExport"),
            Some(expected_valid)
        );
    }

    // 8. Large / oversized counts retaining viable element 0, checked with bounded drains.
    for giant_exp in [
        ExportDirectory {
            number_of_names: 0x4000_0001,
            ..valid_exp
        },
        ExportDirectory {
            number_of_names: 0x8000_0001,
            ..valid_exp
        },
        ExportDirectory {
            number_of_functions: 0x4000_0001,
            ..valid_exp
        },
        ExportDirectory {
            number_of_names: u32::MAX,
            ..valid_exp
        },
        ExportDirectory {
            number_of_functions: u32::MAX,
            ..valid_exp
        },
    ] {
        let img_bytes = make_export_image(
            DataDirectory {
                virtual_address: 0x2000,
                size: 0x100,
            },
            giant_exp,
        );
        assert_empty_raw(&img_bytes, b"ValidRawExport");
    }

    // 9. Valid-index malformed names (zero RVA, OOB RVA, u32::MAX RVA, unterminated) terminate
    // and fuse immediately before a later valid sentinel.
    let build_three_raw = |bad_name_rva: u32, extra: &dyn Fn(&mut SyntheticPeBuilder)| {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.export_dir = DataDirectory {
            virtual_address: 0x2000,
            size: 0x100,
        };
        let funcs_rva = 0x2040usize;
        let names_rva = 0x2060usize;
        let ords_rva = 0x2080usize;
        b.write_struct(
            0x2000,
            &ExportDirectory {
                characteristics: 0,
                time_date_stamp: 0,
                major_version: 0,
                minor_version: 0,
                name: 0,
                base: 1,
                number_of_functions: 3,
                number_of_names: 3,
                address_of_functions: funcs_rva as u32,
                address_of_names: names_rva as u32,
                address_of_name_ordinals: ords_rva as u32,
            },
        );
        b.write_u32(funcs_rva, 0x1010);
        b.write_u32(funcs_rva + 4, 0x1020);
        b.write_u32(funcs_rva + 8, 0x1030);
        b.write_u16(ords_rva, 0);
        b.write_u16(ords_rva + 2, 1);
        b.write_u16(ords_rva + 4, 2);

        b.write_bytes(0x20A0, b"FirstRaw\0");
        b.write_bytes(0x20C0, b"LaterValidSentinel\0");

        b.write_u32(names_rva, 0x20A0);
        b.write_u32(names_rva + 4, bad_name_rva);
        b.write_u32(names_rva + 8, 0x20C0);
        extra(&mut b);
        b.build()
    };

    let expected_first = pe::ExportBytesInfo {
        is_ordinal: false,
        forwarded: false,
        ordinal: 1,
        name: b"FirstRaw",
        rva: 0x1010,
    };

    // Positive control: a valid middle name exposes LaterValidSentinel at entry 2.
    {
        let ctrl_raw = build_three_raw(0x20E0, &|b| {
            b.write_bytes(0x20E0, &[0xFE, b'M', 0x00]);
        });
        let ctrl_img = ImageRef::from_bytes(&ctrl_raw).expect("valid three-export control");
        let mut ctrl_it = ctrl_img.exports_bytes();
        let ctrl_items = drain_bounded_and_assert_fused(&mut ctrl_it, 4);
        assert_eq!(
            ctrl_items,
            vec![
                expected_first,
                pe::ExportBytesInfo {
                    is_ordinal: false,
                    forwarded: false,
                    ordinal: 2,
                    name: &[0xFE, b'M'],
                    rva: 0x1020,
                },
                pe::ExportBytesInfo {
                    is_ordinal: false,
                    forwarded: false,
                    ordinal: 3,
                    name: b"LaterValidSentinel",
                    rva: 0x1030,
                },
            ]
        );
        assert_eq!(
            ctrl_img.find_export_bytes_rva(b"LaterValidSentinel"),
            Some(0x1030)
        );
    }

    let unterminated_rva = 0x3800usize;
    for mut raw in [
        build_three_raw(0, &|_| {}),
        build_three_raw(0x4000, &|_| {}),
        build_three_raw(u32::MAX, &|_| {}),
        build_three_raw(unterminated_rva as u32, &|b| {
            b.write_bytes(unterminated_rva, &vec![b'A'; 0x4000 - unterminated_rva]);
        }),
    ] {
        {
            let img = ImageRef::from_bytes(&raw).expect("valid PE headers");
            let mut it = img.exports_bytes();
            assert_eq!(
                drain_bounded_and_assert_fused(&mut it, 4),
                vec![expected_first]
            );
            assert_eq!(img.find_export_bytes(b"FirstRaw"), Some(expected_first));
            assert_eq!(img.find_export_bytes(b"LaterValidSentinel"), None);
            assert_eq!(img.find_export_bytes_rva(b"LaterValidSentinel"), None);
        }
        {
            let img_mut = ImageMut::from_bytes(&mut raw).expect("valid ImageMut headers");
            let mut it = img_mut.exports_bytes();
            assert_eq!(
                drain_bounded_and_assert_fused(&mut it, 4),
                vec![expected_first]
            );
            assert_eq!(img_mut.find_export_bytes(b"LaterValidSentinel"), None);
            assert_eq!(img_mut.find_export_bytes_rva(b"LaterValidSentinel"), None);
        }
    }
}

#[test]
fn exports_bytes_skips_oob_function_index_and_handles_unaligned_buffer() {
    // lfanew = 0x44 (0x44 % 8 == 4), with independently unaligned directory and table RVAs.
    let mut b = SyntheticPeBuilder::new(0x4000, 0x44);

    let exp_rva = 0x2001usize;
    let exp_size = 0x200u32;
    let funcs_rva = 0x2041usize;
    let names_rva = 0x2063usize;
    let ords_rva = 0x2081usize;
    let name0_rva = 0x20A1usize;
    let name4_rva = 0x20C3usize;
    let unterminated_rva = 0x3900usize;

    b.export_dir = DataDirectory {
        virtual_address: exp_rva as u32,
        size: exp_size,
    };

    b.write_struct(
        exp_rva,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 5,
            number_of_functions: 2,
            number_of_names: 5,
            address_of_functions: funcs_rva as u32,
            address_of_names: names_rva as u32,
            address_of_name_ordinals: ords_rva as u32,
        },
    );

    b.write_u32(funcs_rva, 0x1100);
    b.write_u32(funcs_rva + 4, 0x1200);

    // Entries 1, 2, 3 have out-of-bounds function indices paired with malformed name RVAs
    // (zero, OOB, unterminated) so skip-before-name-validation is distinguished from name fusion.
    b.write_u16(ords_rva, 0);
    b.write_u16(ords_rva + 2, 2);
    b.write_u16(ords_rva + 4, 3);
    b.write_u16(ords_rva + 6, u16::MAX);
    b.write_u16(ords_rva + 8, 1);

    b.write_u32(names_rva, name0_rva as u32);
    b.write_u32(names_rva + 4, 0);
    b.write_u32(names_rva + 8, 0x4000);
    b.write_u32(names_rva + 12, unterminated_rva as u32);
    b.write_u32(names_rva + 16, name4_rva as u32);

    const AFTER_NAME: &[u8] = &[0xFF, b'A', b'f', b't', b'e', b'r', 0x80];
    b.write_bytes(name0_rva, b"BeforeSkip\0");
    b.write_bytes(name4_rva, &[0xFF, b'A', b'f', b't', b'e', b'r', 0x80, 0x00]);
    b.write_bytes(unterminated_rva, &vec![b'U'; 0x4000 - unterminated_rva]);

    let pe_bytes = b.build();

    let expected = vec![
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 5,
            name: b"BeforeSkip",
            rva: 0x1100,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 6,
            name: AFTER_NAME,
            rva: 0x1200,
        },
    ];

    let assert_full_outputs = |slice: &mut [u8]| {
        {
            let img = ImageRef::from_bytes(slice).expect("unaligned ImageRef should parse");
            assert_eq!(img.lfanew(), 0x44);
            assert_eq!(img.dos_header().lfanew % 8, 4);

            let mut it = img.exports_bytes();
            assert_eq!(drain_bounded_and_assert_fused(&mut it, 6), expected);
            assert_eq!(img.find_export_bytes(b"BeforeSkip"), Some(expected[0]));
            assert_eq!(img.find_export_bytes_rva(b"BeforeSkip"), Some(0x1100));
            assert_eq!(img.find_export_bytes(AFTER_NAME), Some(expected[1]));
            assert_eq!(img.find_export_bytes_rva(AFTER_NAME), Some(0x1200));
            assert_eq!(img.find_export_bytes(b"Missing"), None);
            assert_eq!(img.find_export_bytes_rva(b"Missing"), None);
        }
        {
            let img_mut = ImageMut::from_bytes(slice).expect("unaligned ImageMut should parse");
            assert_eq!(img_mut.lfanew(), 0x44);
            assert_eq!(img_mut.dos_header().lfanew % 8, 4);

            let mut it = img_mut.exports_bytes();
            assert_eq!(drain_bounded_and_assert_fused(&mut it, 6), expected);
            assert_eq!(img_mut.find_export_bytes(b"BeforeSkip"), Some(expected[0]));
            assert_eq!(img_mut.find_export_bytes_rva(b"BeforeSkip"), Some(0x1100));
            assert_eq!(img_mut.find_export_bytes(AFTER_NAME), Some(expected[1]));
            assert_eq!(img_mut.find_export_bytes_rva(AFTER_NAME), Some(0x1200));
            assert_eq!(img_mut.find_export_bytes(b"Missing"), None);
            assert_eq!(img_mut.find_export_bytes_rva(b"Missing"), None);
        }
    };

    // Layout A: explicitly 8-byte-aligned backing at offset +1 (odd slice base address).
    #[repr(align(8))]
    struct AlignedBacking([u8; 0x4010]);

    let mut backing = AlignedBacking([0xAAu8; 0x4010]);
    assert_eq!((backing.0.as_ptr() as usize) % 8, 0);
    let offset_one = &mut backing.0[1..1 + pe_bytes.len()];
    offset_one.copy_from_slice(&pe_bytes);
    assert_eq!((offset_one.as_ptr() as usize) % 2, 1);
    assert_full_outputs(offset_one);

    // Layout B: explicitly 8-byte-aligned backing at offset 0 with lfanew % 8 == 4 and
    // independently unaligned ExportDirectory and export tables.
    #[repr(align(8))]
    struct AlignedBuf([u8; 0x4000]);

    let mut aligned = AlignedBuf([0u8; 0x4000]);
    let aligned_slice = &mut aligned.0[..pe_bytes.len()];
    aligned_slice.copy_from_slice(&pe_bytes);
    let base_addr = aligned_slice.as_ptr() as usize;
    assert_eq!(base_addr % 8, 0);
    assert_eq!((base_addr + 0x44) % 8, 4);
    assert_eq!((base_addr + exp_rva) % 4, 1);
    assert_eq!((base_addr + funcs_rva) % 4, 1);
    assert_eq!((base_addr + names_rva) % 4, 3);
    assert_eq!((base_addr + ords_rva) % 2, 1);
    assert_full_outputs(aligned_slice);

    // Positive control for skip-before-name-validation: changing entry 1's ordinal index from
    // OOB (2) to valid (0) while keeping its zero name RVA must terminate and fuse before entry 4.
    let mut ctrl_bytes = pe_bytes.clone();
    ctrl_bytes[ords_rva + 2..ords_rva + 4].copy_from_slice(&0u16.to_le_bytes());
    let ctrl_img = ImageRef::from_bytes(&ctrl_bytes).expect("valid control PE");
    let mut ctrl_it = ctrl_img.exports_bytes();
    assert_eq!(
        drain_bounded_and_assert_fused(&mut ctrl_it, 6),
        vec![expected[0]]
    );
    assert_eq!(ctrl_img.find_export_bytes(AFTER_NAME), None);
    assert_eq!(ctrl_img.find_export_bytes_rva(AFTER_NAME), None);
}

#[test]
fn exports_bytes_wrapping_ordinal_and_duplicate_names_preserve_table_order() {
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
    b.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 0x200,
    };

    let funcs_rva = 0x2040usize;
    let names_rva = 0x2060usize;
    let ords_rva = 0x2080usize;

    b.write_struct(
        0x2000,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 0xFFFF_FFFE,
            number_of_functions: 6,
            number_of_names: 6,
            address_of_functions: funcs_rva as u32,
            address_of_names: names_rva as u32,
            address_of_name_ordinals: ords_rva as u32,
        },
    );

    b.write_u32(funcs_rva, 0x1010); // idx 0 -> ordinal 0xFFFF_FFFE
    b.write_u32(funcs_rva + 4, 0x1020); // idx 1 -> ordinal 0xFFFF_FFFF
    b.write_u32(funcs_rva + 8, 0x1030); // idx 2 -> ordinal 0x0000_0000 (wraps)
    b.write_u32(funcs_rva + 12, 0x1040); // idx 3 -> ordinal 0x0000_0001 (wraps)
    b.write_u32(funcs_rva + 16, 0x2180); // idx 4 -> ordinal 0x0000_0002 (forwarded)
    b.write_u32(funcs_rva + 20, 0x1060); // idx 5 -> ordinal 0x0000_0003 (wraps)

    // Deliberately unsorted table order with both ASCII and non-UTF-8 duplicates stored at
    // distinct name RVAs.
    const DUP_NON_UTF8: &[u8] = &[0xFE, 0x80, b'D'];
    b.write_bytes(0x20A0, b"Zeta\0");
    b.write_bytes(0x20C0, b"DupAscii\0");
    b.write_bytes(0x20E0, &[0xFE, 0x80, b'D', 0x00]);
    b.write_bytes(0x2100, b"Alpha\0");
    b.write_bytes(0x2120, b"DupAscii\0");
    b.write_bytes(0x2140, &[0xFE, 0x80, b'D', 0x00]);
    b.write_bytes(0x2180, b"NTDLL.FwdDup\0");

    let name_rvas = [0x20A0u32, 0x20C0, 0x20E0, 0x2100, 0x2120, 0x2140];
    let ord_indices = [3u16, 2, 1, 0, 4, 5];
    for (i, (&nrva, &oidx)) in name_rvas.iter().zip(ord_indices.iter()).enumerate() {
        b.write_u32(names_rva + i * 4, nrva);
        b.write_u16(ords_rva + i * 2, oidx);
    }

    let mut raw = b.build();

    // Independent literal expected values (no production arithmetic as oracle).
    let expected = vec![
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 0x0000_0001,
            name: b"Zeta",
            rva: 0x1040,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 0x0000_0000,
            name: b"DupAscii",
            rva: 0x1030,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 0xFFFF_FFFF,
            name: DUP_NON_UTF8,
            rva: 0x1020,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 0xFFFF_FFFE,
            name: b"Alpha",
            rva: 0x1010,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: true,
            ordinal: 0x0000_0002,
            name: b"DupAscii",
            rva: 0x2180,
        },
        pe::ExportBytesInfo {
            is_ordinal: false,
            forwarded: false,
            ordinal: 0x0000_0003,
            name: DUP_NON_UTF8,
            rva: 0x1060,
        },
    ];

    {
        let img = ImageRef::from_bytes(&raw).expect("valid PE");
        let mut it = img.exports_bytes();
        let got = drain_bounded_and_assert_fused(&mut it, 7);
        assert_eq!(got, expected);

        assert_eq!(img.find_export_bytes(b"DupAscii"), Some(expected[1]));
        assert_eq!(img.find_export_bytes_rva(b"DupAscii"), Some(0x1030));
        assert_eq!(img.find_export_bytes(DUP_NON_UTF8), Some(expected[2]));
        assert_eq!(img.find_export_bytes_rva(DUP_NON_UTF8), Some(0x1020));
        assert_eq!(img.find_export_bytes(b"Zeta"), Some(expected[0]));
        assert_eq!(img.find_export_bytes(b"Alpha"), Some(expected[3]));
    }

    {
        let img_mut = ImageMut::from_bytes(&mut raw).expect("valid ImageMut");
        let mut it = img_mut.exports_bytes();
        let got = drain_bounded_and_assert_fused(&mut it, 7);
        assert_eq!(got, expected);

        assert_eq!(img_mut.find_export_bytes(b"DupAscii"), Some(expected[1]));
        assert_eq!(img_mut.find_export_bytes_rva(b"DupAscii"), Some(0x1030));
        assert_eq!(img_mut.find_export_bytes(DUP_NON_UTF8), Some(expected[2]));
        assert_eq!(img_mut.find_export_bytes_rva(DUP_NON_UTF8), Some(0x1020));
        assert_eq!(img_mut.find_export_bytes(b"Zeta"), Some(expected[0]));
        assert_eq!(img_mut.find_export_bytes(b"Alpha"), Some(expected[3]));
    }

    // Separate u32::MAX base wrap check: 0xFFFF_FFFF + 1 == 0x0000_0000, + 0 == 0xFFFF_FFFF.
    let mut b_max = SyntheticPeBuilder::new(0x4000, 0x80);
    b_max.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 0x100,
    };
    b_max.write_struct(
        0x2000,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 0xFFFF_FFFF,
            number_of_functions: 2,
            number_of_names: 2,
            address_of_functions: 0x2040,
            address_of_names: 0x2050,
            address_of_name_ordinals: 0x2060,
        },
    );
    b_max.write_u32(0x2040, 0x1400);
    b_max.write_u32(0x2044, 0x1500);
    b_max.write_u32(0x2050, 0x2080);
    b_max.write_u32(0x2054, 0x20A0);
    b_max.write_u16(0x2060, 1);
    b_max.write_u16(0x2062, 0);
    b_max.write_bytes(0x2080, b"WrapZero\0");
    b_max.write_bytes(0x20A0, b"MaxOrd\0");

    let raw_max = b_max.build();
    let img_max = ImageRef::from_bytes(&raw_max).expect("valid max-base PE");
    let mut it_max = img_max.exports_bytes();
    assert_eq!(
        drain_bounded_and_assert_fused(&mut it_max, 3),
        vec![
            pe::ExportBytesInfo {
                is_ordinal: false,
                forwarded: false,
                ordinal: 0x0000_0000,
                name: b"WrapZero",
                rva: 0x1500,
            },
            pe::ExportBytesInfo {
                is_ordinal: false,
                forwarded: false,
                ordinal: 0xFFFF_FFFF,
                name: b"MaxOrd",
                rva: 0x1400,
            },
        ]
    );
}

#[test]
fn file_header_and_data_directory_constants_match_pe32_plus_spec() {
    assert_eq!(FileHeader::MACHINE_X64, 0x8664);
    assert_eq!(FileHeader::MACHINE_ARM64, 0xAA64);
    assert_eq!(FileHeader::CHAR_RELOCS_STRIPPED, 0x0001);
    assert_eq!(FileHeader::CHAR_EXECUTABLE_IMAGE, 0x0002);
    assert_eq!(FileHeader::CHAR_DLL, 0x2000);

    assert_eq!(DataDirectory::COUNT, 16);
    assert_eq!(DataDirectory::EXPORT_INDEX, 0);
    assert_eq!(DataDirectory::IMPORT_INDEX, 1);
    assert_eq!(DataDirectory::RESOURCE_INDEX, 2);
    assert_eq!(DataDirectory::EXCEPTION_INDEX, 3);
    assert_eq!(DataDirectory::SECURITY_INDEX, 4);
    assert_eq!(DataDirectory::BASERELOC_INDEX, 5);
    assert_eq!(DataDirectory::DEBUG_INDEX, 6);
    assert_eq!(DataDirectory::ARCHITECTURE_INDEX, 7);
    assert_eq!(DataDirectory::GLOBALPTR_INDEX, 8);
    assert_eq!(DataDirectory::TLS_INDEX, 9);
    assert_eq!(DataDirectory::LOAD_CONFIG_INDEX, 10);
    assert_eq!(DataDirectory::BOUND_IMPORT_INDEX, 11);
    assert_eq!(DataDirectory::IAT_INDEX, 12);
    assert_eq!(DataDirectory::DELAY_IMPORT_INDEX, 13);
    assert_eq!(DataDirectory::COM_DESCRIPTOR_INDEX, 14);

    let dirs = DataDirectories {
        exports: DataDirectory { virtual_address: 0x100, size: 1 },
        imports: DataDirectory { virtual_address: 0x200, size: 2 },
        resource: DataDirectory { virtual_address: 0x300, size: 3 },
        exception: DataDirectory { virtual_address: 0x400, size: 4 },
        security: DataDirectory { virtual_address: 0x500, size: 5 },
        basereloc: DataDirectory { virtual_address: 0x600, size: 6 },
        debug: DataDirectory { virtual_address: 0x700, size: 7 },
        architecture: DataDirectory { virtual_address: 0x800, size: 8 },
        globalptr: DataDirectory { virtual_address: 0x900, size: 9 },
        tls: DataDirectory { virtual_address: 0xA00, size: 10 },
        load_config: DataDirectory { virtual_address: 0xB00, size: 11 },
        bound_import: DataDirectory { virtual_address: 0xC00, size: 12 },
        iat: DataDirectory { virtual_address: 0xD00, size: 13 },
        delay_import: DataDirectory { virtual_address: 0xE00, size: 14 },
        com_descriptor: DataDirectory { virtual_address: 0xF00, size: 15 },
        reserved: DataDirectory::default(),
    };

    assert_eq!(dirs.get(DataDirectory::EXPORT_INDEX), Some(dirs.exports));
    assert_eq!(dirs.get(DataDirectory::IMPORT_INDEX), Some(dirs.imports));
    assert_eq!(dirs.get(DataDirectory::RESOURCE_INDEX), Some(dirs.resource));
    assert_eq!(dirs.get(DataDirectory::EXCEPTION_INDEX), Some(dirs.exception));
    assert_eq!(dirs.get(DataDirectory::SECURITY_INDEX), Some(dirs.security));
    assert_eq!(dirs.get(DataDirectory::BASERELOC_INDEX), Some(dirs.basereloc));
    assert_eq!(dirs.get(DataDirectory::DEBUG_INDEX), Some(dirs.debug));
    assert_eq!(dirs.get(DataDirectory::ARCHITECTURE_INDEX), Some(dirs.architecture));
    assert_eq!(dirs.get(DataDirectory::GLOBALPTR_INDEX), Some(dirs.globalptr));
    assert_eq!(dirs.get(DataDirectory::TLS_INDEX), Some(dirs.tls));
    assert_eq!(dirs.get(DataDirectory::LOAD_CONFIG_INDEX), Some(dirs.load_config));
    assert_eq!(dirs.get(DataDirectory::BOUND_IMPORT_INDEX), Some(dirs.bound_import));
    assert_eq!(dirs.get(DataDirectory::IAT_INDEX), Some(dirs.iat));
    assert_eq!(dirs.get(DataDirectory::DELAY_IMPORT_INDEX), Some(dirs.delay_import));
    assert_eq!(dirs.get(DataDirectory::COM_DESCRIPTOR_INDEX), Some(dirs.com_descriptor));
}

#[test]
fn export_find_by_ordinal_named_ordinal_only_forwarded_sparse_and_bounds() {
    // Part 1: Mixed table with named, ordinal-only, sparse zero slot, forwarded, and end-boundary.
    let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
    let exp_rva = 0x2000u32;
    let exp_size = 0x200u32;
    b.export_dir = DataDirectory {
        virtual_address: exp_rva,
        size: exp_size,
    };

    let funcs_rva = exp_rva + 0x40;
    let names_rva = exp_rva + 0x60;
    let ords_rva = exp_rva + 0x80;
    let name0_rva = exp_rva + 0xA0;
    let fwd_str_rva = exp_rva + 0x180;

    b.write_struct(
        exp_rva as usize,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 10,
            number_of_functions: 5,
            number_of_names: 1,
            address_of_functions: funcs_rva,
            address_of_names: names_rva,
            address_of_name_ordinals: ords_rva,
        },
    );

    b.write_u32(funcs_rva as usize, 0x1100); // ord 10: named
    b.write_u32(funcs_rva as usize + 4, 0x1200); // ord 11: ordinal-only
    b.write_u32(funcs_rva as usize + 8, 0); // ord 12: sparse unused hole
    b.write_u32(funcs_rva as usize + 12, fwd_str_rva); // ord 13: forwarded
    b.write_u32(funcs_rva as usize + 16, exp_rva + exp_size); // ord 14: exact dir_end (not forwarded)

    b.write_u32(names_rva as usize, name0_rva);
    b.write_u16(ords_rva as usize, 0);
    b.write_bytes(name0_rva as usize, b"NamedFn\0");
    b.write_bytes(fwd_str_rva as usize, b"NTDLL.RtlMoveMemory\0");

    let mut raw = b.build();
    let img = ImageRef::from_bytes(&raw).expect("valid PE");

    assert_eq!(
        img.find_export_by_ordinal(10),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: 10,
            rva: 0x1100,
        })
    );
    assert_eq!(
        img.find_export_by_ordinal(11),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: 11,
            rva: 0x1200,
        })
    );
    assert_eq!(img.find_export_by_ordinal(12), None); // sparse empty slot
    assert_eq!(
        img.find_export_by_ordinal(13),
        Some(ExportOrdinalInfo {
            forwarded: true,
            ordinal: 13,
            rva: fwd_str_rva,
        })
    );
    assert_eq!(
        img.find_export_by_ordinal(14),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: 14,
            rva: exp_rva + exp_size,
        })
    );
    assert_eq!(img.find_export_by_ordinal(0), None);
    assert_eq!(img.find_export_by_ordinal(9), None);
    assert_eq!(img.find_export_by_ordinal(15), None);
    assert_eq!(img.find_export_by_ordinal(u16::MAX), None);

    // ImageMut mirror must return identical results.
    let img_mut = ImageMut::from_bytes(&mut raw).expect("valid ImageMut");
    assert_eq!(
        img_mut.find_export_by_ordinal(11),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: 11,
            rva: 0x1200,
        })
    );
    assert_eq!(
        img_mut.find_export_by_ordinal(13),
        Some(ExportOrdinalInfo {
            forwarded: true,
            ordinal: 13,
            rva: fwd_str_rva,
        })
    );

    // Part 2: Pure ordinal-only export table (number_of_names == 0, zero name/ordinal-name RVAs).
    let mut b_ord = SyntheticPeBuilder::new(0x4000, 0x44);
    b_ord.export_dir = DataDirectory {
        virtual_address: 0x2001,
        size: 0x100,
    };
    b_ord.write_struct(
        0x2001,
        &ExportDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            name: 0,
            base: 1,
            number_of_functions: 3,
            number_of_names: 0,
            address_of_functions: 0x2041,
            address_of_names: 0,
            address_of_name_ordinals: 0,
        },
    );
    b_ord.write_u32(0x2041, 0x1050); // ord 1
    b_ord.write_u32(0x2045, 0x2001); // ord 2: exact dir_begin -> forwarded
    b_ord.write_u32(0x2049, 0x2000); // ord 3: dir_begin - 1 -> not forwarded

    let ord_bytes = b_ord.build();
    // Place inside 1-byte-unaligned slice to verify unaligned safety.
    let mut backing = vec![0xCCu8; ord_bytes.len() + 2];
    let unaligned = &mut backing[1..1 + ord_bytes.len()];
    unaligned.copy_from_slice(&ord_bytes);

    let ord_img = ImageRef::from_bytes(unaligned).expect("unaligned ordinal-only PE");
    assert_eq!(ord_img.exports().count(), 0);
    assert_eq!(ord_img.exports_bytes().count(), 0);
    assert_eq!(
        ord_img.find_export_by_ordinal(1),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: 1,
            rva: 0x1050,
        })
    );
    assert_eq!(
        ord_img.find_export_by_ordinal(2),
        Some(ExportOrdinalInfo {
            forwarded: true,
            ordinal: 2,
            rva: 0x2001,
        })
    );
    assert_eq!(
        ord_img.find_export_by_ordinal(3),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: 3,
            rva: 0x2000,
        })
    );
    assert_eq!(ord_img.find_export_by_ordinal(0), None);
    assert_eq!(ord_img.find_export_by_ordinal(4), None);

    // Part 3: Edge bases (base == 0, base == u16::MAX, base > u16::MAX) and malformed directories.
    let mut b_zero_base = SyntheticPeBuilder::new(0x3000, 0x80);
    b_zero_base.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 0x80,
    };
    b_zero_base.write_struct(
        0x2000,
        &ExportDirectory {
            base: 0,
            number_of_functions: 1,
            address_of_functions: 0x2040,
            ..ExportDirectory::default()
        },
    );
    b_zero_base.write_u32(0x2040, 0x1234);
    let raw_zb = b_zero_base.build();
    let img_zb = ImageRef::from_bytes(&raw_zb).unwrap();
    assert_eq!(
        img_zb.find_export_by_ordinal(0),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: 0,
            rva: 0x1234,
        })
    );
    assert_eq!(img_zb.find_export_by_ordinal(1), None);

    let mut b_max_u16 = SyntheticPeBuilder::new(0x3000, 0x80);
    b_max_u16.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 0x80,
    };
    b_max_u16.write_struct(
        0x2000,
        &ExportDirectory {
            base: u32::from(u16::MAX),
            number_of_functions: 1,
            address_of_functions: 0x2040,
            ..ExportDirectory::default()
        },
    );
    b_max_u16.write_u32(0x2040, 0x1555);
    let raw_max16 = b_max_u16.build();
    let img_max16 = ImageRef::from_bytes(&raw_max16).unwrap();
    assert_eq!(
        img_max16.find_export_by_ordinal(u16::MAX),
        Some(ExportOrdinalInfo {
            forwarded: false,
            ordinal: u16::MAX,
            rva: 0x1555,
        })
    );
    assert_eq!(img_max16.find_export_by_ordinal(u16::MAX - 1), None);

    // base > u16::MAX -> no u16 ordinal can match
    let mut b_over = SyntheticPeBuilder::new(0x3000, 0x80);
    b_over.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 0x80,
    };
    b_over.write_struct(
        0x2000,
        &ExportDirectory {
            base: 0x0001_0000,
            number_of_functions: 2,
            address_of_functions: 0x2040,
            ..ExportDirectory::default()
        },
    );
    b_over.write_u32(0x2040, 0x1600);
    let raw_over = b_over.build();
    let img_over = ImageRef::from_bytes(&raw_over).unwrap();
    assert_eq!(img_over.find_export_by_ordinal(u16::MAX), None);

    // Absent export directory, truncated (< 40 bytes), OOB directory, and OOB EAT span -> None.
    let no_exp = SyntheticPeBuilder::new(0x2000, 0x80).build();
    assert_eq!(ImageRef::from_bytes(&no_exp).unwrap().find_export_by_ordinal(1), None);

    let mut trunc_dir = SyntheticPeBuilder::new(0x3000, 0x80);
    trunc_dir.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 39,
    };
    assert_eq!(
        ImageRef::from_bytes(&trunc_dir.build())
            .unwrap()
            .find_export_by_ordinal(1),
        None
    );

    let mut oob_eat = SyntheticPeBuilder::new(0x3000, 0x80);
    oob_eat.export_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 0x80,
    };
    oob_eat.write_struct(
        0x2000,
        &ExportDirectory {
            base: 1,
            number_of_functions: 0x1000,
            address_of_functions: 0x2FF0,
            ..ExportDirectory::default()
        },
    );
    assert_eq!(
        ImageRef::from_bytes(&oob_eat.build())
            .unwrap()
            .find_export_by_ordinal(1),
        None
    );
}

#[test]
fn imports_normal_ilt_iat_and_original_first_thunk_zero_fallback() {
    // ABI layout checks for ImportDescriptor (20 bytes).
    assert_eq!(size_of::<ImportDescriptor>(), 20);
    assert_eq!(ImportDescriptor::SIZE, 20);
    assert_eq!(offset_of!(ImportDescriptor, original_first_thunk), 0x00);
    assert_eq!(offset_of!(ImportDescriptor, time_date_stamp), 0x04);
    assert_eq!(offset_of!(ImportDescriptor, forwarder_chain), 0x08);
    assert_eq!(offset_of!(ImportDescriptor, name), 0x0C);
    assert_eq!(offset_of!(ImportDescriptor, first_thunk), 0x10);

    let mut b = SyntheticPeBuilder::new(0x4000, 0x44);
    let imp_rva = 0x2000u32;
    // 2 descriptors + 1 null terminator = 3 * 20 = 60 bytes.
    b.import_dir = DataDirectory {
        virtual_address: imp_rva,
        size: 3 * ImportDescriptor::SIZE as u32,
    };

    // Module 0: KERNEL32.dll — separate ILT (0x2100) and IAT (0x2200).
    let dll0_name_rva = 0x2080u32;
    let ilt0_rva = 0x2100u32;
    let iat0_rva = 0x2200u32;
    let ibn0_rva = 0x2300u32;
    let ibn1_rva = 0x2320u32;

    let desc0 = ImportDescriptor {
        original_first_thunk: ilt0_rva,
        time_date_stamp: 0,
        forwarder_chain: 0,
        name: dll0_name_rva,
        first_thunk: iat0_rva,
    };
    b.write_struct(imp_rva as usize, &desc0);
    b.write_bytes(dll0_name_rva as usize, b"KERNEL32.dll\0");

    // ILT0: [Name("VirtualAlloc", hint=0x123), Ordinal(42), Name("ExitProcess", hint=0), 0]
    b.write_u64(ilt0_rva as usize, u64::from(ibn0_rva));
    b.write_u64(ilt0_rva as usize + 8, ORDINAL_FLAG64 | 42);
    b.write_u64(ilt0_rva as usize + 16, u64::from(ibn1_rva));
    b.write_u64(ilt0_rva as usize + 24, 0);

    // Distinct placeholder values in IAT0 to verify ILT is authoritative when OriginalFirstThunk != 0.
    b.write_u64(iat0_rva as usize, 0xDEAD_BEEF_0000_0001);
    b.write_u64(iat0_rva as usize + 8, 0xDEAD_BEEF_0000_0002);
    b.write_u64(iat0_rva as usize + 16, 0xDEAD_BEEF_0000_0003);
    b.write_u64(iat0_rva as usize + 24, 0);

    b.write_u16(ibn0_rva as usize, 0x0123);
    b.write_bytes(ibn0_rva as usize + 2, b"VirtualAlloc\0");
    b.write_u16(ibn1_rva as usize, 0x0000);
    b.write_bytes(ibn1_rva as usize + 2, b"ExitProcess\0");

    // Module 1: WS2_32.dll — OriginalFirstThunk == 0 fallback to FirstThunk (0x2400).
    let dll1_name_rva = 0x20A0u32;
    let iat1_rva = 0x2400u32;
    let ibn2_rva = 0x2500u32;

    let desc1 = ImportDescriptor {
        original_first_thunk: 0,
        time_date_stamp: 0,
        forwarder_chain: 0,
        name: dll1_name_rva,
        first_thunk: iat1_rva,
    };
    b.write_struct(imp_rva as usize + ImportDescriptor::SIZE, &desc1);
    b.write_bytes(dll1_name_rva as usize, b"WS2_32.dll\0");

    // IAT1 acts as lookup table: [Ordinal(115), Name("WSAStartup", hint=7), 0]
    b.write_u64(iat1_rva as usize, ORDINAL_FLAG64 | 115);
    b.write_u64(iat1_rva as usize + 8, u64::from(ibn2_rva));
    b.write_u64(iat1_rva as usize + 16, 0);

    b.write_u16(ibn2_rva as usize, 7);
    b.write_bytes(ibn2_rva as usize + 2, b"WSAStartup\0");

    // Null terminator descriptor at imp_rva + 40 is already zero-filled.
    let pe_bytes = b.build();

    // Test both on aligned slice and on 1-byte-unaligned slice, plus ImageMut.
    let mut unaligned_backing = vec![0x55u8; pe_bytes.len() + 2];
    let unaligned = &mut unaligned_backing[1..1 + pe_bytes.len()];
    unaligned.copy_from_slice(&pe_bytes);

    let assert_imports = |img: ImageRef<'_>| {
        let mut desc_iter = img.imports();
        let descs: Vec<ImportDescriptorInfo<'_>> = desc_iter
            .by_ref()
            .collect::<Result<Vec<_>, _>>()
            .expect("valid import descriptors");
        assert!(desc_iter.next().is_none(), "descriptor iterator must fuse");

        assert_eq!(descs.len(), 2);
        assert_eq!(descs[0].name, "KERNEL32.dll");
        assert_eq!(descs[0].descriptor, desc0);
        assert_eq!(descs[0].lookup_table_rva(), ilt0_rva);
        assert_eq!(descs[0].iat_rva(), iat0_rva);

        assert_eq!(descs[1].name, "WS2_32.dll");
        assert_eq!(descs[1].descriptor, desc1);
        assert_eq!(descs[1].lookup_table_rva(), iat1_rva);
        assert_eq!(descs[1].iat_rva(), iat1_rva);

        let mut thunks0_iter = img.import_thunks(&descs[0].descriptor);
        let thunks0: Vec<ImportThunkInfo<'_>> = thunks0_iter
            .by_ref()
            .collect::<Result<Vec<_>, _>>()
            .expect("valid ILT+IAT thunks");
        assert!(thunks0_iter.next().is_none(), "thunk iterator must fuse");
        assert_eq!(
            thunks0,
            vec![
                ImportThunkInfo {
                    index: 0,
                    iat_rva: iat0_rva,
                    lookup: ImportLookup::Name {
                        hint: 0x0123,
                        name: "VirtualAlloc",
                    },
                },
                ImportThunkInfo {
                    index: 1,
                    iat_rva: iat0_rva + 8,
                    lookup: ImportLookup::Ordinal(42),
                },
                ImportThunkInfo {
                    index: 2,
                    iat_rva: iat0_rva + 16,
                    lookup: ImportLookup::Name {
                        hint: 0x0000,
                        name: "ExitProcess",
                    },
                },
            ]
        );

        let mut thunks1_iter = img.import_thunks(&descs[1].descriptor);
        let thunks1: Vec<ImportThunkInfo<'_>> = thunks1_iter
            .by_ref()
            .collect::<Result<Vec<_>, _>>()
            .expect("valid OriginalFirstThunk=0 fallback thunks");
        assert!(thunks1_iter.next().is_none(), "thunk iterator must fuse");
        assert_eq!(
            thunks1,
            vec![
                ImportThunkInfo {
                    index: 0,
                    iat_rva: iat1_rva,
                    lookup: ImportLookup::Ordinal(115),
                },
                ImportThunkInfo {
                    index: 1,
                    iat_rva: iat1_rva + 8,
                    lookup: ImportLookup::Name {
                        hint: 7,
                        name: "WSAStartup",
                    },
                },
            ]
        );
    };

    assert_imports(ImageRef::from_bytes(&pe_bytes).unwrap());
    assert_imports(ImageRef::from_bytes(unaligned).unwrap());

    let img_mut = ImageMut::from_bytes(unaligned).unwrap();
    let descs_mut: Vec<_> = img_mut
        .imports()
        .collect::<Result<Vec<_>, _>>()
        .expect("ImageMut imports");
    assert_eq!(descs_mut.len(), 2);
    let thunks_mut: Vec<_> = img_mut
        .import_thunks(&descs_mut[1].descriptor)
        .collect::<Result<Vec<_>, _>>()
        .expect("ImageMut import_thunks");
    assert_eq!(thunks_mut.len(), 2);

    // Absent import directory -> empty cleanly.
    let no_imp = SyntheticPeBuilder::new(0x2000, 0x80).build();
    let img_no = ImageRef::from_bytes(&no_imp).unwrap();
    assert_eq!(img_no.imports().count(), 0);

    // Null-only import directory (single 20-byte zero terminator) -> empty cleanly.
    let mut empty_imp = SyntheticPeBuilder::new(0x3000, 0x80);
    empty_imp.import_dir = DataDirectory {
        virtual_address: 0x2000,
        size: ImportDescriptor::SIZE as u32,
    };
    let raw_empty = empty_imp.build();
    assert_eq!(ImageRef::from_bytes(&raw_empty).unwrap().imports().count(), 0);
}

#[test]
fn imports_errors_truncated_descriptors_strings_invalid_name_thunk_and_caps() {
    // 1. Half-populated import directories (va != 0, size == 0) and (va == 0, size != 0).
    for dir in [
        DataDirectory { virtual_address: 0x2000, size: 0 },
        DataDirectory { virtual_address: 0, size: 40 },
    ] {
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = dir;
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.imports();
        let err = it.next().unwrap().unwrap_err();
        assert!(matches!(err, ImportError::TruncatedDescriptor { .. }));
        assert!(!format!("{err}").is_empty());
        assert!(it.next().is_none());
    }

    // 2. Directory smaller than 20 bytes & directory extending past image bounds.
    for dir in [
        DataDirectory { virtual_address: 0x2000, size: 19 },
        DataDirectory { virtual_address: 0x2FF0, size: 40 },
    ] {
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = dir;
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.imports();
        assert!(matches!(
            it.next(),
            Some(Err(ImportError::TruncatedDescriptor { .. }))
        ));
        assert!(it.next().is_none());
    }

    // 3. Unterminated descriptor table (valid descriptor followed by 0 or 10 trailing bytes, no null).
    for dir_size in [20u32, 30u32] {
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = DataDirectory {
            virtual_address: 0x2000,
            size: dir_size,
        };
        b.write_struct(
            0x2000,
            &ImportDescriptor {
                original_first_thunk: 0,
                time_date_stamp: 0,
                forwarder_chain: 0,
                name: 0x2100,
                first_thunk: 0x2200,
            },
        );
        b.write_bytes(0x2100, b"A.dll\0");
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.imports();
        assert_eq!(it.next().unwrap().unwrap().name, "A.dll");
        assert_eq!(
            it.next(),
            Some(Err(ImportError::TruncatedDescriptor { offset: 0x2014 }))
        );
        assert!(it.next().is_none());
    }

    // 4. Non-null descriptor with name == 0 or first_thunk == 0 -> InvalidDescriptor.
    for bad_desc in [
        ImportDescriptor {
            name: 0,
            first_thunk: 0x2200,
            ..ImportDescriptor::default()
        },
        ImportDescriptor {
            name: 0x2100,
            first_thunk: 0,
            ..ImportDescriptor::default()
        },
    ] {
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = DataDirectory {
            virtual_address: 0x2000,
            size: 40,
        };
        b.write_struct(0x2000, &bad_desc);
        b.write_bytes(0x2100, b"A.dll\0");
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.imports();
        let err = it.next().unwrap().unwrap_err();
        assert_eq!(err, ImportError::InvalidDescriptor { offset: 0x2000 });
        assert!(!format!("{err}").is_empty());
        assert!(it.next().is_none());
    }

    // 5. DLL name string errors: OOB, unterminated before EOF, empty "", non-ASCII.
    {
        // OOB name RVA
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = DataDirectory { virtual_address: 0x2000, size: 40 };
        b.write_struct(
            0x2000,
            &ImportDescriptor { name: 0x3000, first_thunk: 0x2200, ..ImportDescriptor::default() },
        );
        let raw = b.build();
        let mut it = ImageRef::from_bytes(&raw).unwrap().imports();
        assert_eq!(it.next(), Some(Err(ImportError::TruncatedString { rva: 0x3000 })));
        assert!(it.next().is_none());

        // Unterminated DLL name at end of image
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = DataDirectory { virtual_address: 0x2000, size: 40 };
        b.write_struct(
            0x2000,
            &ImportDescriptor { name: 0x2FFC, first_thunk: 0x2200, ..ImportDescriptor::default() },
        );
        b.write_bytes(0x2FFC, b"ABCD");
        let raw = b.build();
        let mut it = ImageRef::from_bytes(&raw).unwrap().imports();
        assert_eq!(it.next(), Some(Err(ImportError::TruncatedString { rva: 0x2FFC })));
        assert!(it.next().is_none());

        // Empty DLL name
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = DataDirectory { virtual_address: 0x2000, size: 40 };
        b.write_struct(
            0x2000,
            &ImportDescriptor { name: 0x2100, first_thunk: 0x2200, ..ImportDescriptor::default() },
        );
        b.write_bytes(0x2100, b"\0");
        let raw = b.build();
        let mut it = ImageRef::from_bytes(&raw).unwrap().imports();
        assert_eq!(it.next(), Some(Err(ImportError::InvalidString { rva: 0x2100 })));
        assert!(it.next().is_none());

        // Non-ASCII DLL name
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.import_dir = DataDirectory { virtual_address: 0x2000, size: 40 };
        b.write_struct(
            0x2000,
            &ImportDescriptor { name: 0x2100, first_thunk: 0x2200, ..ImportDescriptor::default() },
        );
        b.write_bytes(0x2100, b"BAD\x80.dll\0");
        let raw = b.build();
        let mut it = ImageRef::from_bytes(&raw).unwrap().imports();
        let err = it.next().unwrap().unwrap_err();
        assert_eq!(err, ImportError::InvalidString { rva: 0x2100 });
        assert!(!format!("{err}").is_empty());
        assert!(it.next().is_none());
    }

    // 6. Thunk table errors: zero first_thunk, truncated ILT, truncated IAT.
    {
        let raw = SyntheticPeBuilder::new(0x3000, 0x80).build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.import_thunks(&ImportDescriptor::default());
        assert_eq!(it.next(), Some(Err(ImportError::TruncatedThunkTable { rva: 0 })));
        assert!(it.next().is_none());

        // Truncated ILT (non-zero thunk at 0x2FF8, no room for terminator at 0x3000)
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.write_u64(0x2FF8, ORDINAL_FLAG64 | 1);
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let desc = ImportDescriptor {
            original_first_thunk: 0x2FF8,
            first_thunk: 0x2200,
            name: 0x2100,
            ..ImportDescriptor::default()
        };
        let mut it = img.import_thunks(&desc);
        assert_eq!(it.next().unwrap().unwrap().lookup, ImportLookup::Ordinal(1));
        assert_eq!(it.next(), Some(Err(ImportError::TruncatedThunkTable { rva: 0x3000 })));
        assert!(it.next().is_none());

        // Truncated IAT (ILT has 2 thunks, IAT starts at 0x2FF8 with room for only 1)
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.write_u64(0x2200, ORDINAL_FLAG64 | 1);
        b.write_u64(0x2208, ORDINAL_FLAG64 | 2);
        b.write_u64(0x2210, 0);
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let desc = ImportDescriptor {
            original_first_thunk: 0x2200,
            first_thunk: 0x2FF8,
            name: 0x2100,
            ..ImportDescriptor::default()
        };
        let mut it = img.import_thunks(&desc);
        assert_eq!(it.next().unwrap().unwrap().iat_rva, 0x2FF8);
        assert_eq!(it.next(), Some(Err(ImportError::TruncatedThunkTable { rva: 0x3000 })));
        assert!(it.next().is_none());
    }

    // 7. Invalid name thunks: bit 31 set, upper 32 bits set (pre-bound VA), hint OOB/1-byte-left,
    //    truncated function name, empty function name, non-ASCII function name.
    {
        for bad_thunk in [
            0x0000_0000_8000_2500u64, // bit 31 set
            0x0000_7FF8_0000_2500u64, // upper bits set (bound VA)
            0x0000_0000_0000_2FFFu64, // only 1 byte left before EOF for 2-byte hint
            0x0000_0000_0000_3000u64, // completely OOB
        ] {
            let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
            b.write_u64(0x2200, bad_thunk);
            b.write_u64(0x2208, 0);
            let raw = b.build();
            let img = ImageRef::from_bytes(&raw).unwrap();
            let desc = ImportDescriptor {
                original_first_thunk: 0x2200,
                first_thunk: 0x2300,
                name: 0x2100,
                ..ImportDescriptor::default()
            };
            let mut it = img.import_thunks(&desc);
            let err = it.next().unwrap().unwrap_err();
            assert_eq!(
                err,
                ImportError::InvalidNameThunk {
                    thunk: bad_thunk,
                    iat_rva: 0x2300,
                }
            );
            assert!(!format!("{err}").is_empty());
            assert!(it.next().is_none());
        }

        // Hint fits at 0x2FFC..0x2FFE, name bytes "AB" lack NUL before EOF -> TruncatedString
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.write_u64(0x2200, 0x2FFC);
        b.write_u16(0x2FFC, 5);
        b.write_bytes(0x2FFE, b"AB");
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let desc = ImportDescriptor {
            original_first_thunk: 0x2200,
            first_thunk: 0x2300,
            name: 0x2100,
            ..ImportDescriptor::default()
        };
        let mut it = img.import_thunks(&desc);
        assert_eq!(it.next(), Some(Err(ImportError::TruncatedString { rva: 0x2FFE })));
        assert!(it.next().is_none());

        // Empty import function name -> InvalidString
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.write_u64(0x2200, 0x2500);
        b.write_u16(0x2500, 1);
        b.write_bytes(0x2502, b"\0");
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.import_thunks(&desc);
        assert_eq!(it.next(), Some(Err(ImportError::InvalidString { rva: 0x2502 })));
        assert!(it.next().is_none());

        // Non-ASCII import function name -> InvalidString
        let mut b = SyntheticPeBuilder::new(0x3000, 0x80);
        b.write_u64(0x2200, 0x2500);
        b.write_u16(0x2500, 1);
        b.write_bytes(0x2502, b"Bad\xFFName\0");
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.import_thunks(&desc);
        assert_eq!(it.next(), Some(Err(ImportError::InvalidString { rva: 0x2502 })));
        assert!(it.next().is_none());
    }

    // 8. Cap enforcement: MAX_IMPORT_DESCRIPTORS (512 exact succeeds; 513 fails with DescriptorLimitExceeded).
    {
        let dir_rva = 0x1000usize;
        let name_rva = 0x0800u32;
        let iat_rva = 0x0900u32;
        let max_bytes = (MAX_IMPORT_DESCRIPTORS + 2) * ImportDescriptor::SIZE;
        let img_size = (dir_rva + max_bytes + 0x1000) & !0xFFF;

        // Exact cap: 512 descriptors + 1 null terminator -> succeeds.
        let mut b = SyntheticPeBuilder::new(img_size, 0x80);
        b.import_dir = DataDirectory {
            virtual_address: dir_rva as u32,
            size: ((MAX_IMPORT_DESCRIPTORS + 1) * ImportDescriptor::SIZE) as u32,
        };
        b.write_bytes(name_rva as usize, b"M.dll\0");
        for i in 0..MAX_IMPORT_DESCRIPTORS {
            b.write_struct(
                dir_rva + i * ImportDescriptor::SIZE,
                &ImportDescriptor {
                    original_first_thunk: 0,
                    time_date_stamp: 0,
                    forwarder_chain: 0,
                    name: name_rva,
                    first_thunk: iat_rva,
                },
            );
        }
        let raw_exact = b.build();
        let img_exact = ImageRef::from_bytes(&raw_exact).unwrap();
        let ok_descs: Vec<_> = img_exact
            .imports()
            .collect::<Result<Vec<_>, _>>()
            .expect("exact MAX_IMPORT_DESCRIPTORS must succeed");
        assert_eq!(ok_descs.len(), MAX_IMPORT_DESCRIPTORS);

        // Cap + 1: 513 descriptors + 1 null terminator -> 512 Ok then DescriptorLimitExceeded.
        let mut b_over = SyntheticPeBuilder::new(img_size, 0x80);
        b_over.import_dir = DataDirectory {
            virtual_address: dir_rva as u32,
            size: ((MAX_IMPORT_DESCRIPTORS + 2) * ImportDescriptor::SIZE) as u32,
        };
        b_over.write_bytes(name_rva as usize, b"M.dll\0");
        for i in 0..=MAX_IMPORT_DESCRIPTORS {
            b_over.write_struct(
                dir_rva + i * ImportDescriptor::SIZE,
                &ImportDescriptor {
                    original_first_thunk: 0,
                    time_date_stamp: 0,
                    forwarder_chain: 0,
                    name: name_rva,
                    first_thunk: iat_rva,
                },
            );
        }
        let raw_over = b_over.build();
        let img_over = ImageRef::from_bytes(&raw_over).unwrap();
        let mut it = img_over.imports();
        for _ in 0..MAX_IMPORT_DESCRIPTORS {
            assert!(it.next().unwrap().is_ok());
        }
        let err = it.next().unwrap().unwrap_err();
        assert_eq!(err, ImportError::DescriptorLimitExceeded);
        assert!(!format!("{err}").is_empty());
        assert!(it.next().is_none());
    }

    // 9. Cap enforcement: MAX_IMPORTS_PER_MODULE (16384 exact succeeds; 16385 fails with ImportLimitExceeded).
    {
        let iat_rva = 0x1000usize;
        let thunk_bytes = (MAX_IMPORTS_PER_MODULE + 2) * 8;
        let img_size = (iat_rva + thunk_bytes + 0x1000) & !0xFFF;

        // Exact cap: 16384 ordinal thunks + 0 terminator -> succeeds.
        let mut b = SyntheticPeBuilder::new(img_size, 0x80);
        for i in 0..MAX_IMPORTS_PER_MODULE {
            b.write_u64(iat_rva + i * 8, ORDINAL_FLAG64 | ((i as u64) & 0xFFFF));
        }
        b.write_u64(iat_rva + MAX_IMPORTS_PER_MODULE * 8, 0);
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let desc = ImportDescriptor {
            original_first_thunk: 0,
            first_thunk: iat_rva as u32,
            name: 0x0800,
            ..ImportDescriptor::default()
        };
        let thunks: Vec<_> = img
            .import_thunks(&desc)
            .collect::<Result<Vec<_>, _>>()
            .expect("exact MAX_IMPORTS_PER_MODULE must succeed");
        assert_eq!(thunks.len(), MAX_IMPORTS_PER_MODULE);

        // Cap + 1: 16385th non-zero thunk triggers ImportLimitExceeded and fuses.
        let mut b_over = SyntheticPeBuilder::new(img_size, 0x80);
        for i in 0..=MAX_IMPORTS_PER_MODULE {
            b_over.write_u64(iat_rva + i * 8, ORDINAL_FLAG64 | 1);
        }
        b_over.write_u64(iat_rva + (MAX_IMPORTS_PER_MODULE + 1) * 8, 0);
        let raw_over = b_over.build();
        let img_over = ImageRef::from_bytes(&raw_over).unwrap();
        let mut it = img_over.import_thunks(&desc);
        for _ in 0..MAX_IMPORTS_PER_MODULE {
            assert!(it.next().unwrap().is_ok());
        }
        let err = it.next().unwrap().unwrap_err();
        assert_eq!(err, ImportError::ImportLimitExceeded);
        assert!(!format!("{err}").is_empty());
        assert!(it.next().is_none());
    }
}

#[test]
fn tls_directory64_layout_reading_and_bounds() {
    // ABI layout assertions for IMAGE_TLS_DIRECTORY64 (40 bytes).
    assert_eq!(size_of::<TlsDirectory64>(), 40);
    assert_eq!(TlsDirectory64::SIZE, 40);
    assert_eq!(offset_of!(TlsDirectory64, start_address_of_raw_data), 0x00);
    assert_eq!(offset_of!(TlsDirectory64, end_address_of_raw_data), 0x08);
    assert_eq!(offset_of!(TlsDirectory64, address_of_index), 0x10);
    assert_eq!(offset_of!(TlsDirectory64, address_of_callbacks), 0x18);
    assert_eq!(offset_of!(TlsDirectory64, size_of_zero_fill), 0x20);
    assert_eq!(offset_of!(TlsDirectory64, characteristics), 0x24);

    let expected = TlsDirectory64 {
        start_address_of_raw_data: 0x0000_0001_4000_3000,
        end_address_of_raw_data: 0x0000_0001_4000_3040,
        address_of_index: 0x0000_0001_4000_3100,
        address_of_callbacks: 0x0000_0001_4000_3120,
        size_of_zero_fill: 0x18,
        characteristics: 0x0050_0000, // alignment field == 5 (16-byte align)
    };
    assert_eq!(expected.raw_data_len(), Some(0x40));
    assert_eq!(expected.alignment(), 5);

    let inverted = TlsDirectory64 {
        start_address_of_raw_data: 0x2000,
        end_address_of_raw_data: 0x1FFF,
        ..TlsDirectory64::default()
    };
    assert_eq!(inverted.raw_data_len(), None);

    let mut b = SyntheticPeBuilder::new(0x4000, 0x44);
    b.tls_dir = DataDirectory {
        virtual_address: 0x2003, // intentionally unaligned RVA
        size: TlsDirectory64::SIZE as u32,
    };
    b.write_struct(0x2003, &expected);
    let pe_bytes = b.build();

    // Verify reading on a 1-byte-unaligned backing buffer and through ImageMut.
    let mut backing = vec![0xAAu8; pe_bytes.len() + 2];
    let unaligned = &mut backing[1..1 + pe_bytes.len()];
    unaligned.copy_from_slice(&pe_bytes);

    let img = ImageRef::from_bytes(unaligned).unwrap();
    assert_eq!(img.tls_directory(), Some(expected));

    let img_mut = ImageMut::from_bytes(unaligned).unwrap();
    assert_eq!(img_mut.tls_directory(), Some(expected));

    // Absent TLS directory -> None.
    let absent = SyntheticPeBuilder::new(0x2000, 0x80).build();
    assert_eq!(ImageRef::from_bytes(&absent).unwrap().tls_directory(), None);

    // Truncated TLS directory (39 bytes < 40) -> None.
    let mut trunc = SyntheticPeBuilder::new(0x3000, 0x80);
    trunc.tls_dir = DataDirectory {
        virtual_address: 0x2000,
        size: 39,
    };
    assert_eq!(
        ImageRef::from_bytes(&trunc.build()).unwrap().tls_directory(),
        None
    );

    // OOB TLS directory -> None.
    let mut oob = SyntheticPeBuilder::new(0x3000, 0x80);
    oob.tls_dir = DataDirectory {
        virtual_address: 0x2FE0,
        size: 40,
    };
    assert_eq!(
        ImageRef::from_bytes(&oob.build()).unwrap().tls_directory(),
        None
    );
}

#[test]
fn relocs_strict_valid_dir64_absolute_and_all_failure_cases() {
    // 1. Valid multi-block stream: DIR64 + ABSOLUTE padding, header-only 8-byte block, and 10-byte even block.
    {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x44);
        b.reloc_dir = DataDirectory {
            virtual_address: 0x3001, // intentionally unaligned
            size: 16 + 8 + 10,
        };
        // Block 1 (offset 0, size 16): Dir64, Absolute, Dir64, Absolute
        b.write_struct(
            0x3001,
            &RelocBlock {
                virtual_address: 0x1000,
                size_of_block: 16,
            },
        );
        b.write_u16(0x3009, RelocEntry::new(RelocType::Dir64, 0x010).raw());
        b.write_u16(0x300B, RelocEntry::new(RelocType::Absolute, 0x000).raw());
        b.write_u16(0x300D, RelocEntry::new(RelocType::Dir64, 0x028).raw());
        b.write_u16(0x300F, RelocEntry::new(RelocType::Absolute, 0x123).raw());

        // Block 2 (offset 16, size 8): valid empty header-only block
        b.write_struct(
            0x3011,
            &RelocBlock {
                virtual_address: 0x2000,
                size_of_block: 8,
            },
        );

        // Block 3 (offset 24, size 10): single Dir64 entry (even size >= 8)
        b.write_struct(
            0x3019,
            &RelocBlock {
                virtual_address: 0x3000,
                size_of_block: 10,
            },
        );
        b.write_u16(0x3021, RelocEntry::new(RelocType::Dir64, 0xFFF).raw());

        let raw = b.build();
        let mut backing = vec![0x77u8; raw.len() + 2];
        let unaligned = &mut backing[1..1 + raw.len()];
        unaligned.copy_from_slice(&raw);

        let img = ImageRef::from_bytes(unaligned).unwrap();
        let mut it = img.relocs_strict();
        let got: Vec<RelocInfo> = it
            .by_ref()
            .collect::<Result<Vec<_>, _>>()
            .expect("valid strict relocs");
        assert!(it.next().is_none(), "strict reloc iterator must fuse");
        assert_eq!(
            got,
            vec![
                RelocInfo { reloc_type: RelocType::Dir64, rva: 0x1010 },
                RelocInfo { reloc_type: RelocType::Dir64, rva: 0x1028 },
                RelocInfo { reloc_type: RelocType::Dir64, rva: 0x3FFF },
            ]
        );

        let img_mut = ImageMut::from_bytes(unaligned).unwrap();
        let got_mut: Vec<RelocInfo> = img_mut
            .relocs_strict()
            .collect::<Result<Vec<_>, _>>()
            .expect("ImageMut strict relocs");
        assert_eq!(got_mut, got);

        // Absent relocation directory -> empty cleanly.
        let no_reloc = SyntheticPeBuilder::new(0x2000, 0x80).build();
        assert_eq!(
            ImageRef::from_bytes(&no_reloc).unwrap().relocs_strict().count(),
            0
        );
    }

    // 2. block_size < 8 (0, 4, 7): strict iterator yields Err(MalformedBlock) instead of silently fusing,
    //    while existing lenient RelocIter still silently stops.
    for bad_size in [0u32, 4u32, 7u32] {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.reloc_dir = DataDirectory {
            virtual_address: 0x3000,
            size: 20,
        };
        // Valid block 1 (size 12)
        b.write_struct(
            0x3000,
            &RelocBlock {
                virtual_address: 0x1000,
                size_of_block: 12,
            },
        );
        b.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x008).raw());
        b.write_u16(0x300A, RelocEntry::new(RelocType::Absolute, 0).raw());
        // Malformed block 2 (offset 12, remaining 8)
        b.write_struct(
            0x300C,
            &RelocBlock {
                virtual_address: 0x2000,
                size_of_block: bad_size,
            },
        );

        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();

        // Lenient RelocIter keeps existing behavior (silently stops after block 1).
        let lenient: Vec<_> = img.relocs().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(
            lenient,
            vec![RelocInfo { reloc_type: RelocType::Dir64, rva: 0x1008 }]
        );

        // Strict RelocStrictIter explicitly rejects block 2 and fuses.
        let mut it = img.relocs_strict();
        assert_eq!(
            it.next(),
            Some(Ok(RelocInfo { reloc_type: RelocType::Dir64, rva: 0x1008 }))
        );
        let err = it.next().unwrap().unwrap_err();
        assert_eq!(
            err,
            RelocError::MalformedBlock {
                dir_offset: 12,
                block_size: bad_size,
                remaining: 8,
            }
        );
        assert!(!format!("{err}").is_empty());
        assert!(it.next().is_none());
    }

    // 3. Odd block_size (9, 11): rejected as MalformedBlock.
    for odd_size in [9u32, 11u32] {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.reloc_dir = DataDirectory {
            virtual_address: 0x3000,
            size: 16,
        };
        b.write_struct(
            0x3000,
            &RelocBlock {
                virtual_address: 0x1000,
                size_of_block: odd_size,
            },
        );
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.relocs_strict();
        assert_eq!(
            it.next(),
            Some(Err(RelocError::MalformedBlock {
                dir_offset: 0,
                block_size: odd_size,
                remaining: 16,
            }))
        );
        assert!(it.next().is_none());
    }

    // 4. Block overrun past dir.size (block_size > remaining, including u32::MAX).
    for overrun_size in [16u32, 0x100u32, u32::MAX] {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.reloc_dir = DataDirectory {
            virtual_address: 0x3000,
            size: 12,
        };
        b.write_struct(
            0x3000,
            &RelocBlock {
                virtual_address: 0x1000,
                size_of_block: overrun_size,
            },
        );
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.relocs_strict();
        assert_eq!(
            it.next(),
            Some(Err(RelocError::MalformedBlock {
                dir_offset: 0,
                block_size: overrun_size,
                remaining: 12,
            }))
        );
        assert!(it.next().is_none());
    }

    // 5. Trailing truncated bytes (< 8) after a valid block inside dir.size.
    {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.reloc_dir = DataDirectory {
            virtual_address: 0x3000,
            size: 12 + 4,
        };
        b.write_struct(
            0x3000,
            &RelocBlock {
                virtual_address: 0x1000,
                size_of_block: 12,
            },
        );
        b.write_u16(0x3008, RelocEntry::new(RelocType::Absolute, 0).raw());
        b.write_u16(0x300A, RelocEntry::new(RelocType::Absolute, 0).raw());
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.relocs_strict();
        assert_eq!(
            it.next(),
            Some(Err(RelocError::MalformedBlock {
                dir_offset: 12,
                block_size: 0,
                remaining: 4,
            }))
        );
        assert!(it.next().is_none());
    }

    // 6. Directory extending past image bounds & half-populated directories.
    for dir in [
        DataDirectory { virtual_address: 0x3FF0, size: 32 },
        DataDirectory { virtual_address: 0x3000, size: 0 },
        DataDirectory { virtual_address: 0, size: 16 },
    ] {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.reloc_dir = dir;
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.relocs_strict();
        assert!(matches!(
            it.next(),
            Some(Err(RelocError::MalformedBlock { dir_offset: 0, .. }))
        ));
        assert!(it.next().is_none());
    }

    // 7. Unknown relocation type nibble (11..=15): yields UnknownType and fuses immediately.
    for raw_type in 11u16..=15u16 {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.reloc_dir = DataDirectory {
            virtual_address: 0x3000,
            size: 14,
        };
        b.write_struct(
            0x3000,
            &RelocBlock {
                virtual_address: 0x1000,
                size_of_block: 14,
            },
        );
        b.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x004).raw());
        b.write_u16(0x300A, (raw_type << 12) | 0x055);
        b.write_u16(0x300C, RelocEntry::new(RelocType::Dir64, 0x080).raw());
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.relocs_strict();
        assert_eq!(
            it.next(),
            Some(Ok(RelocInfo { reloc_type: RelocType::Dir64, rva: 0x1004 }))
        );
        assert_eq!(
            it.next(),
            Some(Err(RelocError::UnknownType {
                raw_type,
                page_rva: 0x1000,
                offset: 0x055,
            }))
        );
        assert!(it.next().is_none(), "strict reloc iterator must fuse after UnknownType");
    }

    // 8. RVA overflow: u32::MAX exact succeeds, Absolute padding skipped, overflow yields RvaOverflow and fuses.
    {
        let mut b = SyntheticPeBuilder::new(0x4000, 0x80);
        b.reloc_dir = DataDirectory {
            virtual_address: 0x3000,
            size: 16,
        };
        b.write_struct(
            0x3000,
            &RelocBlock {
                virtual_address: 0xFFFF_FF00,
                size_of_block: 16,
            },
        );
        b.write_u16(0x3008, RelocEntry::new(RelocType::Dir64, 0x0FF).raw()); // exact u32::MAX
        b.write_u16(0x300A, RelocEntry::new(RelocType::Absolute, 0x200).raw()); // skipped padding
        b.write_u16(0x300C, RelocEntry::new(RelocType::Dir64, 0x100).raw()); // overflow!
        b.write_u16(0x300E, RelocEntry::new(RelocType::Dir64, 0x010).raw()); // unreachable after fuse
        let raw = b.build();
        let img = ImageRef::from_bytes(&raw).unwrap();
        let mut it = img.relocs_strict();
        assert_eq!(
            it.next(),
            Some(Ok(RelocInfo {
                reloc_type: RelocType::Dir64,
                rva: 0xFFFF_FFFF,
            }))
        );
        assert_eq!(
            it.next(),
            Some(Err(RelocError::RvaOverflow {
                page_rva: 0xFFFF_FF00,
                offset: 0x100,
            }))
        );
        assert!(it.next().is_none(), "strict reloc iterator must fuse after RvaOverflow");
    }
}
