use core::iter::FusedIterator;
use core::mem::{offset_of, size_of};

use crate::headers::{Pod, read_pod, write_pod};

/// PE section characteristics bitfield (`IMAGE_SCN_*`), LSB-first layout matching MSVC C++.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SectionCharacteristics(pub u32);

impl SectionCharacteristics {
    pub const CNT_CODE: u32 = 1 << 5;
    pub const CNT_INIT_DATA: u32 = 1 << 6;
    pub const CNT_UNINIT_DATA: u32 = 1 << 7;
    pub const LNK_INFO: u32 = 1 << 9;
    pub const LNK_REMOVE: u32 = 1 << 11;
    pub const LNK_COMDAT: u32 = 1 << 12;
    pub const NO_DEFER_SPEC_EXC: u32 = 1 << 14;
    pub const MEM_FAR: u32 = 1 << 15;
    pub const MEM_PURGEABLE: u32 = 1 << 17;
    pub const MEM_LOCKED: u32 = 1 << 18;
    pub const MEM_PRELOAD: u32 = 1 << 19;
    pub const ALIGNMENT_SHIFT: u32 = 20;
    pub const ALIGNMENT_MASK: u32 = 0x0F << Self::ALIGNMENT_SHIFT;
    pub const LNK_NRELOC_OVFL: u32 = 1 << 24;
    pub const MEM_DISCARDABLE: u32 = 1 << 25;
    pub const MEM_NOT_CACHED: u32 = 1 << 26;
    pub const MEM_NOT_PAGED: u32 = 1 << 27;
    pub const MEM_SHARED: u32 = 1 << 28;
    pub const MEM_EXECUTE: u32 = 1 << 29;
    pub const MEM_READ: u32 = 1 << 30;
    pub const MEM_WRITE: u32 = 1 << 31;

    #[inline]
    pub const fn flags(self) -> u32 {
        self.0
    }

    #[inline]
    const fn get_bit(self, mask: u32) -> bool {
        (self.0 & mask) != 0
    }

    #[inline]
    fn set_bit(&mut self, mask: u32, value: bool) {
        if value {
            self.0 |= mask;
        } else {
            self.0 &= !mask;
        }
    }

    #[inline]
    pub const fn cnt_code(self) -> bool {
        self.get_bit(Self::CNT_CODE)
    }
    #[inline]
    pub fn set_cnt_code(&mut self, value: bool) {
        self.set_bit(Self::CNT_CODE, value);
    }

    #[inline]
    pub const fn cnt_init_data(self) -> bool {
        self.get_bit(Self::CNT_INIT_DATA)
    }
    #[inline]
    pub fn set_cnt_init_data(&mut self, value: bool) {
        self.set_bit(Self::CNT_INIT_DATA, value);
    }

    #[inline]
    pub const fn cnt_uninit_data(self) -> bool {
        self.get_bit(Self::CNT_UNINIT_DATA)
    }
    #[inline]
    pub fn set_cnt_uninit_data(&mut self, value: bool) {
        self.set_bit(Self::CNT_UNINIT_DATA, value);
    }

    #[inline]
    pub const fn lnk_info(self) -> bool {
        self.get_bit(Self::LNK_INFO)
    }
    #[inline]
    pub fn set_lnk_info(&mut self, value: bool) {
        self.set_bit(Self::LNK_INFO, value);
    }

    #[inline]
    pub const fn lnk_remove(self) -> bool {
        self.get_bit(Self::LNK_REMOVE)
    }
    #[inline]
    pub fn set_lnk_remove(&mut self, value: bool) {
        self.set_bit(Self::LNK_REMOVE, value);
    }

    #[inline]
    pub const fn lnk_comdat(self) -> bool {
        self.get_bit(Self::LNK_COMDAT)
    }
    #[inline]
    pub fn set_lnk_comdat(&mut self, value: bool) {
        self.set_bit(Self::LNK_COMDAT, value);
    }

    #[inline]
    pub const fn no_defer_spec_exc(self) -> bool {
        self.get_bit(Self::NO_DEFER_SPEC_EXC)
    }
    #[inline]
    pub fn set_no_defer_spec_exc(&mut self, value: bool) {
        self.set_bit(Self::NO_DEFER_SPEC_EXC, value);
    }

    #[inline]
    pub const fn mem_far(self) -> bool {
        self.get_bit(Self::MEM_FAR)
    }
    #[inline]
    pub fn set_mem_far(&mut self, value: bool) {
        self.set_bit(Self::MEM_FAR, value);
    }

    #[inline]
    pub const fn mem_purgeable(self) -> bool {
        self.get_bit(Self::MEM_PURGEABLE)
    }
    #[inline]
    pub fn set_mem_purgeable(&mut self, value: bool) {
        self.set_bit(Self::MEM_PURGEABLE, value);
    }

    #[inline]
    pub const fn mem_locked(self) -> bool {
        self.get_bit(Self::MEM_LOCKED)
    }
    #[inline]
    pub fn set_mem_locked(&mut self, value: bool) {
        self.set_bit(Self::MEM_LOCKED, value);
    }

    #[inline]
    pub const fn mem_preload(self) -> bool {
        self.get_bit(Self::MEM_PRELOAD)
    }
    #[inline]
    pub fn set_mem_preload(&mut self, value: bool) {
        self.set_bit(Self::MEM_PRELOAD, value);
    }

    #[inline]
    pub const fn alignment(self) -> u8 {
        ((self.0 & Self::ALIGNMENT_MASK) >> Self::ALIGNMENT_SHIFT) as u8
    }
    #[inline]
    pub fn set_alignment(&mut self, value: u8) {
        self.0 =
            (self.0 & !Self::ALIGNMENT_MASK) | ((u32::from(value) & 0x0F) << Self::ALIGNMENT_SHIFT);
    }

    #[inline]
    pub const fn lnk_nreloc_ovfl(self) -> bool {
        self.get_bit(Self::LNK_NRELOC_OVFL)
    }
    #[inline]
    pub fn set_lnk_nreloc_ovfl(&mut self, value: bool) {
        self.set_bit(Self::LNK_NRELOC_OVFL, value);
    }

    #[inline]
    pub const fn mem_discardable(self) -> bool {
        self.get_bit(Self::MEM_DISCARDABLE)
    }
    #[inline]
    pub fn set_mem_discardable(&mut self, value: bool) {
        self.set_bit(Self::MEM_DISCARDABLE, value);
    }

    #[inline]
    pub const fn mem_not_cached(self) -> bool {
        self.get_bit(Self::MEM_NOT_CACHED)
    }
    #[inline]
    pub fn set_mem_not_cached(&mut self, value: bool) {
        self.set_bit(Self::MEM_NOT_CACHED, value);
    }

    #[inline]
    pub const fn mem_not_paged(self) -> bool {
        self.get_bit(Self::MEM_NOT_PAGED)
    }
    #[inline]
    pub fn set_mem_not_paged(&mut self, value: bool) {
        self.set_bit(Self::MEM_NOT_PAGED, value);
    }

    #[inline]
    pub const fn mem_shared(self) -> bool {
        self.get_bit(Self::MEM_SHARED)
    }
    #[inline]
    pub fn set_mem_shared(&mut self, value: bool) {
        self.set_bit(Self::MEM_SHARED, value);
    }

    #[inline]
    pub const fn mem_execute(self) -> bool {
        self.get_bit(Self::MEM_EXECUTE)
    }
    #[inline]
    pub fn set_mem_execute(&mut self, value: bool) {
        self.set_bit(Self::MEM_EXECUTE, value);
    }

    #[inline]
    pub const fn mem_read(self) -> bool {
        self.get_bit(Self::MEM_READ)
    }
    #[inline]
    pub fn set_mem_read(&mut self, value: bool) {
        self.set_bit(Self::MEM_READ, value);
    }

    #[inline]
    pub const fn mem_write(self) -> bool {
        self.get_bit(Self::MEM_WRITE)
    }
    #[inline]
    pub fn set_mem_write(&mut self, value: bool) {
        self.set_bit(Self::MEM_WRITE, value);
    }
}

/// PE section header (`IMAGE_SECTION_HEADER`, 40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SectionHeader {
    pub short_name: [u8; Self::SHORT_NAME_LENGTH],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: SectionCharacteristics,
}

impl SectionHeader {
    /// Length of the inline `short_name` field in bytes.
    pub const SHORT_NAME_LENGTH: usize = 8;
    /// Exact serialized size of a `SectionHeader` in bytes (`0x28`).
    pub const SIZE: usize = size_of::<Self>();

    /// Returns the section name bytes, trimmed at the first embedded NUL byte (if any).
    #[inline]
    pub fn name(&self) -> &[u8] {
        let len = self
            .short_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(Self::SHORT_NAME_LENGTH);
        &self.short_name[..len]
    }

    /// Returns the section name as UTF-8, trimmed at the first embedded NUL byte (if any).
    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        core::str::from_utf8(self.name()).ok()
    }
}

// SAFETY: `SectionHeader` is `#[repr(C)]`, has zero implicit padding (`0x28` bytes), and every
// byte pattern is valid.
unsafe impl Pod for SectionHeader {}

/// Unaligned-safe iterator yielding PE [`SectionHeader`] values by copy.
#[derive(Debug, Clone)]
pub struct SectionIter<'a> {
    rest: &'a [u8],
}

impl<'a> SectionIter<'a> {
    #[inline]
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        let valid_len = bytes.len() - (bytes.len() % SectionHeader::SIZE);
        Self {
            rest: &bytes[..valid_len],
        }
    }
}

impl Iterator for SectionIter<'_> {
    type Item = SectionHeader;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.len() < SectionHeader::SIZE {
            return None;
        }
        let (head, tail) = self.rest.split_at(SectionHeader::SIZE);
        self.rest = tail;
        read_pod::<SectionHeader>(head, 0)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.rest.len() / SectionHeader::SIZE;
        (rem, Some(rem))
    }
}

impl DoubleEndedIterator for SectionIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.rest.len() < SectionHeader::SIZE {
            return None;
        }
        let split = self.rest.len() - SectionHeader::SIZE;
        let (head, tail) = self.rest.split_at(split);
        self.rest = head;
        read_pod::<SectionHeader>(tail, 0)
    }
}

impl ExactSizeIterator for SectionIter<'_> {}
impl FusedIterator for SectionIter<'_> {}

/// Unaligned-safe mutable view over a single 40-byte PE section header slot.
#[derive(Debug)]
pub struct SectionMut<'a>(pub &'a mut [u8; SectionHeader::SIZE]);

impl<'a> SectionMut<'a> {
    /// Decodes the current section header by value using an unaligned read.
    #[inline]
    pub fn header(&self) -> SectionHeader {
        read_pod::<SectionHeader>(self.0, 0).expect("40-byte slice always fits SectionHeader")
    }

    /// Overwrites the entire section header using an unaligned write.
    #[inline]
    pub fn write_header(&mut self, header: SectionHeader) {
        let ok = write_pod(self.0, 0, header);
        debug_assert!(ok);
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; SectionHeader::SIZE] {
        self.0
    }

    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8; SectionHeader::SIZE] {
        self.0
    }

    #[inline]
    pub fn set_short_name(&mut self, short_name: [u8; SectionHeader::SHORT_NAME_LENGTH]) {
        self.0[0x00..0x08].copy_from_slice(&short_name);
    }

    #[inline]
    pub fn set_virtual_size(&mut self, virtual_size: u32) {
        self.0[0x08..0x0C].copy_from_slice(&virtual_size.to_le_bytes());
    }

    #[inline]
    pub fn set_virtual_address(&mut self, virtual_address: u32) {
        self.0[0x0C..0x10].copy_from_slice(&virtual_address.to_le_bytes());
    }

    #[inline]
    pub fn set_size_of_raw_data(&mut self, size_of_raw_data: u32) {
        self.0[0x10..0x14].copy_from_slice(&size_of_raw_data.to_le_bytes());
    }

    #[inline]
    pub fn set_pointer_to_raw_data(&mut self, pointer_to_raw_data: u32) {
        self.0[0x14..0x18].copy_from_slice(&pointer_to_raw_data.to_le_bytes());
    }

    #[inline]
    pub fn set_pointer_to_relocations(&mut self, pointer_to_relocations: u32) {
        self.0[0x18..0x1C].copy_from_slice(&pointer_to_relocations.to_le_bytes());
    }

    #[inline]
    pub fn set_pointer_to_linenumbers(&mut self, pointer_to_linenumbers: u32) {
        self.0[0x1C..0x20].copy_from_slice(&pointer_to_linenumbers.to_le_bytes());
    }

    #[inline]
    pub fn set_number_of_relocations(&mut self, number_of_relocations: u16) {
        self.0[0x20..0x22].copy_from_slice(&number_of_relocations.to_le_bytes());
    }

    #[inline]
    pub fn set_number_of_linenumbers(&mut self, number_of_linenumbers: u16) {
        self.0[0x22..0x24].copy_from_slice(&number_of_linenumbers.to_le_bytes());
    }

    #[inline]
    pub fn set_characteristics(&mut self, characteristics: SectionCharacteristics) {
        self.0[0x24..0x28].copy_from_slice(&characteristics.0.to_le_bytes());
    }
}

/// Unaligned-safe mutable iterator yielding [`SectionMut`] handles.
#[derive(Debug)]
pub struct SectionMutIter<'a> {
    rest: &'a mut [u8],
}

impl<'a> SectionMutIter<'a> {
    #[inline]
    pub(crate) fn new(bytes: &'a mut [u8]) -> Self {
        let valid_len = bytes.len() - (bytes.len() % SectionHeader::SIZE);
        Self {
            rest: &mut bytes[..valid_len],
        }
    }
}

impl<'a> Iterator for SectionMutIter<'a> {
    type Item = SectionMut<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.len() < SectionHeader::SIZE {
            return None;
        }
        let rest = core::mem::take(&mut self.rest);
        let (head, tail) = rest.split_at_mut(SectionHeader::SIZE);
        self.rest = tail;
        let arr: &'a mut [u8; SectionHeader::SIZE] = head.try_into().ok()?;
        Some(SectionMut(arr))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.rest.len() / SectionHeader::SIZE;
        (rem, Some(rem))
    }
}

impl<'a> DoubleEndedIterator for SectionMutIter<'a> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.rest.len() < SectionHeader::SIZE {
            return None;
        }
        let split = self.rest.len() - SectionHeader::SIZE;
        let rest = core::mem::take(&mut self.rest);
        let (head, tail) = rest.split_at_mut(split);
        self.rest = head;
        let arr: &'a mut [u8; SectionHeader::SIZE] = tail.try_into().ok()?;
        Some(SectionMut(arr))
    }
}

impl ExactSizeIterator for SectionMutIter<'_> {}
impl FusedIterator for SectionMutIter<'_> {}

const _: () = {
    assert!(size_of::<SectionCharacteristics>() == 0x04);
    assert!(size_of::<SectionHeader>() == 0x28);
    assert!(offset_of!(SectionHeader, short_name) == 0x00);
    assert!(offset_of!(SectionHeader, virtual_size) == 0x08);
    assert!(offset_of!(SectionHeader, virtual_address) == 0x0C);
    assert!(offset_of!(SectionHeader, size_of_raw_data) == 0x10);
    assert!(offset_of!(SectionHeader, pointer_to_raw_data) == 0x14);
    assert!(offset_of!(SectionHeader, pointer_to_relocations) == 0x18);
    assert!(offset_of!(SectionHeader, pointer_to_linenumbers) == 0x1C);
    assert!(offset_of!(SectionHeader, number_of_relocations) == 0x20);
    assert!(offset_of!(SectionHeader, number_of_linenumbers) == 0x22);
    assert!(offset_of!(SectionHeader, characteristics) == 0x24);
};
