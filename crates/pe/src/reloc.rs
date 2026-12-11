use core::fmt;
use core::iter::FusedIterator;
use core::mem::{offset_of, size_of};

use crate::headers::{DataDirectory, Pod, read_pod};

/// PE base relocation type (`IMAGE_REL_BASED_*`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocType {
    Absolute = 0,
    High = 1,
    Low = 2,
    HighLow = 3,
    HighAdj = 4,
    MachineSpecific5 = 5,
    Reserved = 6,
    MachineSpecific7 = 7,
    MachineSpecific8 = 8,
    MachineSpecific9 = 9,
    Dir64 = 10,
}

impl RelocType {
    /// Converts a raw 4-bit relocation type nibble into a [`RelocType`].
    #[inline]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Absolute),
            1 => Some(Self::High),
            2 => Some(Self::Low),
            3 => Some(Self::HighLow),
            4 => Some(Self::HighAdj),
            5 => Some(Self::MachineSpecific5),
            6 => Some(Self::Reserved),
            7 => Some(Self::MachineSpecific7),
            8 => Some(Self::MachineSpecific8),
            9 => Some(Self::MachineSpecific9),
            10 => Some(Self::Dir64),
            _ => None,
        }
    }
}

impl TryFrom<u16> for RelocType {
    type Error = u16;

    #[inline]
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::from_u16(value).ok_or(value)
    }
}

/// 16-bit packed base relocation entry (`offset: [11:0]`, `type: [15:12]`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelocEntry(pub u16);

impl RelocEntry {
    /// Packs a [`RelocType`] and 12-bit page offset into a `RelocEntry`.
    #[inline]
    pub const fn new(reloc_type: RelocType, offset: u16) -> Self {
        Self((((reloc_type as u16) & 0x0F) << 12) | (offset & 0x0FFF))
    }

    /// Returns the raw 16-bit entry value.
    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Returns the 12-bit offset within the relocation block's page (`bits [11:0]`).
    #[inline]
    pub const fn offset(self) -> u16 {
        self.0 & 0x0FFF
    }

    /// Returns the raw 4-bit relocation type field (`bits [15:12]`).
    #[inline]
    pub const fn raw_type(self) -> u16 {
        self.0 >> 12
    }

    /// Decodes the 4-bit relocation type field into a [`RelocType`].
    #[inline]
    pub const fn reloc_type(self) -> Option<RelocType> {
        RelocType::from_u16(self.0 >> 12)
    }
}

// SAFETY: `RelocEntry` is `#[repr(transparent)]` over `u16`.
unsafe impl Pod for RelocEntry {}

/// Base relocation block header (`IMAGE_BASE_RELOCATION`, 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelocBlock {
    pub virtual_address: u32,
    pub size_of_block: u32,
}

impl RelocBlock {
    /// Exact serialized size of a `RelocBlock` header in bytes (`0x08`).
    pub const SIZE: usize = size_of::<Self>();
}

// SAFETY: `RelocBlock` is `#[repr(C)]`, has zero implicit padding (`0x08` bytes), and every byte
// pattern is valid.
unsafe impl Pod for RelocBlock {}

/// Decoded base relocation target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocInfo {
    pub reloc_type: RelocType,
    pub rva: u32,
}

/// Error yielded by [`RelocIter`] for a malformed base relocation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocError {
    /// Entry carries an unknown 4-bit relocation type nibble (`11..=15`).
    UnknownType {
        /// Raw 4-bit type nibble (`11..=15`).
        raw_type: u16,
        /// Block page RVA (`RelocBlock::virtual_address`).
        page_rva: u32,
        /// 12-bit offset within the page.
        offset: u16,
    },
    /// Computing `page_rva + offset` overflowed `u32`.
    RvaOverflow {
        /// Block page RVA (`RelocBlock::virtual_address`).
        page_rva: u32,
        /// 12-bit offset within the page.
        offset: u16,
    },
}

impl fmt::Display for RelocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownType {
                raw_type,
                page_rva,
                offset,
            } => write!(
                f,
                "unknown base relocation type {raw_type} at page RVA 0x{page_rva:08X} + 0x{offset:03X}"
            ),
            Self::RvaOverflow { page_rva, offset } => write!(
                f,
                "base relocation RVA overflow at page RVA 0x{page_rva:08X} + 0x{offset:03X}"
            ),
        }
    }
}

impl core::error::Error for RelocError {}

/// Bounds-checked, unaligned-safe iterator over PE base relocations.
///
/// Walks variable-length [`RelocBlock`] headers and skips [`RelocType::Absolute`] padding entries.
///
/// # Error and termination policy
/// - Entry-level errors ([`RelocError::UnknownType`] for unknown 4-bit nibbles `11..=15`, or
///   [`RelocError::RvaOverflow`] when `page_rva + offset` overflows `u32`) are yielded explicitly
///   as `Some(Err(..))` instead of being silently skipped or wrapped. Because each relocation
///   entry is fixed-width (2 bytes), the iterator advances past the erroneous entry and continues
///   yielding subsequent entries in the current and following blocks.
/// - Block-level structural errors (`size_of_block < 8` or `size_of_block` extending past the
///   relocation directory / image bounds) terminate iteration cleanly and fuse the iterator.
#[derive(Debug, Clone)]
pub struct RelocIter<'a> {
    dir_bytes: &'a [u8],
    cur_page_rva: u32,
    cur_entries: &'a [u8],
}

impl<'a> RelocIter<'a> {
    #[inline]
    pub(crate) fn empty() -> Self {
        Self {
            dir_bytes: &[],
            cur_page_rva: 0,
            cur_entries: &[],
        }
    }

    pub(crate) fn new(image: &'a [u8], dir: DataDirectory) -> Self {
        if !dir.used() {
            return Self::empty();
        }
        let start = dir.virtual_address as usize;
        let Some(tail) = image.get(start..) else {
            return Self::empty();
        };
        let len = (dir.size as usize).min(tail.len());
        Self {
            dir_bytes: &tail[..len],
            cur_page_rva: 0,
            cur_entries: &[],
        }
    }
}

impl Iterator for RelocIter<'_> {
    type Item = Result<RelocInfo, RelocError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.cur_entries.len() >= size_of::<RelocEntry>() {
                let raw = u16::from_le_bytes([self.cur_entries[0], self.cur_entries[1]]);
                self.cur_entries = &self.cur_entries[2..];

                let entry = RelocEntry(raw);
                let offset = entry.offset();
                match entry.reloc_type() {
                    Some(RelocType::Absolute) => continue,
                    Some(reloc_type) => {
                        let Some(rva) = self.cur_page_rva.checked_add(u32::from(offset)) else {
                            return Some(Err(RelocError::RvaOverflow {
                                page_rva: self.cur_page_rva,
                                offset,
                            }));
                        };
                        return Some(Ok(RelocInfo { reloc_type, rva }));
                    }
                    None => {
                        return Some(Err(RelocError::UnknownType {
                            raw_type: entry.raw_type(),
                            page_rva: self.cur_page_rva,
                            offset,
                        }));
                    }
                }
            }

            if self.dir_bytes.len() < RelocBlock::SIZE {
                self.dir_bytes = &[];
                return None;
            }

            let Some(block) = read_pod::<RelocBlock>(self.dir_bytes, 0) else {
                self.dir_bytes = &[];
                return None;
            };

            let block_size = block.size_of_block as usize;
            if block_size < RelocBlock::SIZE || block_size > self.dir_bytes.len() {
                self.dir_bytes = &[];
                return None;
            }

            let (block_slice, rest) = self.dir_bytes.split_at(block_size);
            self.dir_bytes = rest;
            self.cur_page_rva = block.virtual_address;
            self.cur_entries = &block_slice[RelocBlock::SIZE..];
        }
    }
}

impl FusedIterator for RelocIter<'_> {}

const _: () = {
    assert!(size_of::<RelocEntry>() == 0x02);
    assert!(size_of::<RelocBlock>() == 0x08);
    assert!(offset_of!(RelocBlock, virtual_address) == 0x00);
    assert!(offset_of!(RelocBlock, size_of_block) == 0x04);
};
