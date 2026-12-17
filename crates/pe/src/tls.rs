use core::mem::{offset_of, size_of};

use crate::headers::{DataDirectory, Pod, read_pod};

/// PE32+ Thread Local Storage directory (`IMAGE_TLS_DIRECTORY64`, 40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TlsDirectory64 {
    /// Absolute VA of the start of the TLS raw data template.
    pub start_address_of_raw_data: u64,
    /// Absolute VA of the end (exclusive) of the TLS raw data template.
    pub end_address_of_raw_data: u64,
    /// Absolute VA of the 32-bit TLS index variable.
    pub address_of_index: u64,
    /// Absolute VA of the null-terminated array of `PIMAGE_TLS_CALLBACK` pointers.
    pub address_of_callbacks: u64,
    /// Size in bytes of zero-initialized trailing TLS data after the raw data template.
    pub size_of_zero_fill: u32,
    /// Characteristics bitfield (bits `[23:20]` encode alignment as `IMAGE_SCN_ALIGN_*`).
    pub characteristics: u32,
}

impl TlsDirectory64 {
    /// Exact serialized size of a `TlsDirectory64` in bytes (`0x28` = 40 bytes).
    pub const SIZE: usize = size_of::<Self>();

    /// Returns the length of the raw TLS data template (`end - start`), or `None` if
    /// `end_address_of_raw_data < start_address_of_raw_data`.
    #[inline]
    pub const fn raw_data_len(&self) -> Option<u64> {
        self.end_address_of_raw_data
            .checked_sub(self.start_address_of_raw_data)
    }

    /// Returns the encoded 4-bit alignment field from `characteristics` (`bits [23:20]`).
    #[inline]
    pub const fn alignment(&self) -> u8 {
        ((self.characteristics >> 20) & 0x0F) as u8
    }
}

// SAFETY: `TlsDirectory64` is `#[repr(C)]`, consists exclusively of four `u64` fields followed by
// two `u32` fields with zero implicit padding (`0x28` bytes), and every byte pattern is valid.
unsafe impl Pod for TlsDirectory64 {}

/// Reads a bounds-checked [`TlsDirectory64`] from `image` using `dir`.
///
/// Returns `None` if `dir` is unused, smaller than [`TlsDirectory64::SIZE`] (40 bytes), or extends
/// past `image.len()`.
pub(crate) fn read_tls_directory64(image: &[u8], dir: DataDirectory) -> Option<TlsDirectory64> {
    if !dir.used() {
        return None;
    }

    let dir_start = usize::try_from(dir.virtual_address).ok()?;
    let dir_size = usize::try_from(dir.size).ok()?;
    if dir_size < TlsDirectory64::SIZE {
        return None;
    }
    let dir_end = dir_start.checked_add(dir_size)?;
    if dir_end > image.len() {
        return None;
    }

    read_pod::<TlsDirectory64>(image, dir_start)
}

const _: () = {
    assert!(size_of::<TlsDirectory64>() == 0x28);
    assert!(TlsDirectory64::SIZE == 0x28);
    assert!(offset_of!(TlsDirectory64, start_address_of_raw_data) == 0x00);
    assert!(offset_of!(TlsDirectory64, end_address_of_raw_data) == 0x08);
    assert!(offset_of!(TlsDirectory64, address_of_index) == 0x10);
    assert!(offset_of!(TlsDirectory64, address_of_callbacks) == 0x18);
    assert!(offset_of!(TlsDirectory64, size_of_zero_fill) == 0x20);
    assert!(offset_of!(TlsDirectory64, characteristics) == 0x24);
};
