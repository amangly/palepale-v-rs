//! Native UEFI `EFI_STATUS` wrapper and named status constants.
//!
//! Reference source: `reference-hyper-reV/uefi-boot/src/efi/status.hpp` and EDK2
//! `MdePkg/Include/Uefi/UefiBaseType.h` / `MdePkg/Include/Base.h`.

use core::mem::{align_of, offset_of, size_of};

/// High bit marking an error status in UEFI (`MAX_BIT` / `ENCODE_ERROR`).
const ERROR_BIT: usize = 1usize << (usize::BITS - 1);

/// Transparent wrapper over a native UEFI `EFI_STATUS` (`UINTN` / `usize`).
///
/// Mechanical port of `efi::status` (`uefi-boot/src/efi/status.hpp`).
///
/// In UEFI, status codes are split by the most-significant bit:
/// - High bit clear (`(value as isize) >= 0`): `SUCCESS` (`0`) or a non-error
///   warning code (`1..=isize::MAX as usize`).
/// - High bit set (`(value as isize) < 0`): an error code (`EFI_ERROR(value)`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfiStatus(pub usize);

impl EfiStatus {
    /// `EFI_SUCCESS` (`RETURN_SUCCESS = 0`).
    pub const SUCCESS: Self = Self(0);

    /// `EFI_BUFFER_TOO_SMALL` (`ENCODE_ERROR(5)`).
    pub const BUFFER_TOO_SMALL: Self = Self(ERROR_BIT | 5);

    /// `EFI_NOT_FOUND` (`ENCODE_ERROR(14)`).
    pub const NOT_FOUND: Self = Self(ERROR_BIT | 14);

    /// `EFI_OUT_OF_RESOURCES` (`ENCODE_ERROR(9)`).
    pub const OUT_OF_RESOURCES: Self = Self(ERROR_BIT | 9);

    /// `EFI_NO_MEDIA` (`ENCODE_ERROR(12)`).
    pub const NO_MEDIA: Self = Self(ERROR_BIT | 12);

    /// `EFI_ABORTED` (`ENCODE_ERROR(21)`).
    pub const ABORTED: Self = Self(ERROR_BIT | 21);

    /// Constructs an `EfiStatus` from a raw native `EFI_STATUS` (`usize`) value.
    #[must_use]
    #[inline]
    pub const fn from_raw(value: usize) -> Self {
        Self(value)
    }

    /// Returns the raw native `EFI_STATUS` (`usize`) value (`efi::status::value()`).
    #[must_use]
    #[inline]
    pub const fn value(self) -> usize {
        self.0
    }

    /// Returns `true` when the status is not an error (`!EFI_ERROR(value)`),
    /// preserving the exact semantics of `efi::status::operator bool()`.
    ///
    /// Both `SUCCESS` (`0`) and non-error UEFI warning codes (high bit clear)
    /// return `true`; only values with the native error bit set return `false`.
    #[must_use]
    #[inline]
    pub const fn is_ok(self) -> bool {
        !self.is_error()
    }

    /// Returns `true` when the native UEFI error bit is set (`EFI_ERROR(value)` /
    /// `((INTN)value) < 0`).
    #[must_use]
    #[inline]
    pub const fn is_error(self) -> bool {
        (self.0 as isize) < 0
    }
}

impl Default for EfiStatus {
    #[inline]
    fn default() -> Self {
        Self::SUCCESS
    }
}

impl From<usize> for EfiStatus {
    #[inline]
    fn from(value: usize) -> Self {
        Self::from_raw(value)
    }
}

impl From<EfiStatus> for usize {
    #[inline]
    fn from(status: EfiStatus) -> Self {
        status.value()
    }
}

/// `EFI_SUCCESS` (`RETURN_SUCCESS = 0`).
pub const SUCCESS: EfiStatus = EfiStatus::SUCCESS;

/// `EFI_BUFFER_TOO_SMALL` (`ENCODE_ERROR(5)`).
pub const BUFFER_TOO_SMALL: EfiStatus = EfiStatus::BUFFER_TOO_SMALL;

/// `EFI_NOT_FOUND` (`ENCODE_ERROR(14)`).
pub const NOT_FOUND: EfiStatus = EfiStatus::NOT_FOUND;

/// `EFI_OUT_OF_RESOURCES` (`ENCODE_ERROR(9)`).
pub const OUT_OF_RESOURCES: EfiStatus = EfiStatus::OUT_OF_RESOURCES;

/// `EFI_NO_MEDIA` (`ENCODE_ERROR(12)`).
pub const NO_MEDIA: EfiStatus = EfiStatus::NO_MEDIA;

/// `EFI_ABORTED` (`ENCODE_ERROR(21)`).
pub const ABORTED: EfiStatus = EfiStatus::ABORTED;

const _: () = assert!(size_of::<EfiStatus>() == size_of::<usize>());
const _: () = assert!(align_of::<EfiStatus>() == align_of::<usize>());
const _: () = assert!(offset_of!(EfiStatus, 0) == 0);

const _: () = assert!(SUCCESS.value() == 0);
const _: () = assert!(SUCCESS.value() == EfiStatus::SUCCESS.value());
const _: () = assert!(BUFFER_TOO_SMALL.value() == EfiStatus::BUFFER_TOO_SMALL.value());
const _: () = assert!(NOT_FOUND.value() == EfiStatus::NOT_FOUND.value());
const _: () = assert!(OUT_OF_RESOURCES.value() == EfiStatus::OUT_OF_RESOURCES.value());
const _: () = assert!(NO_MEDIA.value() == EfiStatus::NO_MEDIA.value());
const _: () = assert!(ABORTED.value() == EfiStatus::ABORTED.value());

const _: () = assert!(SUCCESS.is_ok() && !SUCCESS.is_error());
const _: () = assert!(EfiStatus::from_raw(1).is_ok() && !EfiStatus::from_raw(1).is_error());
const _: () = assert!(
    EfiStatus::from_raw(isize::MAX as usize).is_ok()
        && !EfiStatus::from_raw(isize::MAX as usize).is_error()
);
const _: () = assert!(
    !EfiStatus::from_raw(isize::MIN as usize).is_ok()
        && EfiStatus::from_raw(isize::MIN as usize).is_error()
);
const _: () = assert!(!BUFFER_TOO_SMALL.is_ok() && BUFFER_TOO_SMALL.is_error());
const _: () = assert!(!NOT_FOUND.is_ok() && NOT_FOUND.is_error());
const _: () = assert!(!OUT_OF_RESOURCES.is_ok() && OUT_OF_RESOURCES.is_error());
const _: () = assert!(!NO_MEDIA.is_ok() && NO_MEDIA.is_error());
const _: () = assert!(!ABORTED.is_ok() && ABORTED.is_error());
const _: () =
    assert!(!EfiStatus::from_raw(usize::MAX).is_ok() && EfiStatus::from_raw(usize::MAX).is_error());
const _: () = assert!(EfiStatus::from_raw(0x1234).value() == 0x1234);

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<EfiStatus>() == 8);
    assert!(align_of::<EfiStatus>() == 8);
    assert!(SUCCESS.value() == 0x0000_0000_0000_0000);
    assert!(BUFFER_TOO_SMALL.value() == 0x8000_0000_0000_0005);
    assert!(OUT_OF_RESOURCES.value() == 0x8000_0000_0000_0009);
    assert!(NO_MEDIA.value() == 0x8000_0000_0000_000C);
    assert!(NOT_FOUND.value() == 0x8000_0000_0000_000E);
    assert!(ABORTED.value() == 0x8000_0000_0000_0015);
    assert!(EfiStatus::from_raw(0x0000_0000_8000_0000).is_ok());
    assert!(!EfiStatus::from_raw(0x8000_0000_0000_0000).is_ok());
    assert!(EfiStatus::from_raw(0x8000_0000_1234_5678).value() == 0x8000_0000_1234_5678);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_native_efi_status() {
        assert_eq!(size_of::<EfiStatus>(), size_of::<usize>());
        assert_eq!(align_of::<EfiStatus>(), align_of::<usize>());
        assert_eq!(offset_of!(EfiStatus, 0), 0);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<EfiStatus>(), 8);
            assert_eq!(align_of::<EfiStatus>(), 8);
        }
    }

    #[test]
    fn named_constants_match_independent_literal_goldens() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(SUCCESS.value(), 0x0000_0000_0000_0000);
            assert_eq!(BUFFER_TOO_SMALL.value(), 0x8000_0000_0000_0005);
            assert_eq!(OUT_OF_RESOURCES.value(), 0x8000_0000_0000_0009);
            assert_eq!(NO_MEDIA.value(), 0x8000_0000_0000_000C);
            assert_eq!(NOT_FOUND.value(), 0x8000_0000_0000_000E);
            assert_eq!(ABORTED.value(), 0x8000_0000_0000_0015);
        }

        assert_eq!(SUCCESS, EfiStatus::SUCCESS);
        assert_eq!(BUFFER_TOO_SMALL, EfiStatus::BUFFER_TOO_SMALL);
        assert_eq!(NOT_FOUND, EfiStatus::NOT_FOUND);
        assert_eq!(OUT_OF_RESOURCES, EfiStatus::OUT_OF_RESOURCES);
        assert_eq!(NO_MEDIA, EfiStatus::NO_MEDIA);
        assert_eq!(ABORTED, EfiStatus::ABORTED);

        let all = [
            SUCCESS,
            BUFFER_TOO_SMALL,
            NOT_FOUND,
            OUT_OF_RESOURCES,
            NO_MEDIA,
            ABORTED,
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j]);
                assert_ne!(all[i].value(), all[j].value());
            }
        }

        assert!(SUCCESS.is_ok());
        assert!(!SUCCESS.is_error());

        for err in [
            BUFFER_TOO_SMALL,
            NOT_FOUND,
            OUT_OF_RESOURCES,
            NO_MEDIA,
            ABORTED,
        ] {
            assert!(!err.is_ok());
            assert!(err.is_error());
        }
    }

    #[test]
    fn zero_and_non_error_warnings_are_truthy() {
        let zero = EfiStatus::from_raw(0);
        assert_eq!(zero, SUCCESS);
        assert_eq!(zero.value(), 0);
        assert!(zero.is_ok());
        assert!(!zero.is_error());

        // EDK2 warning codes 1..=6 (WARN_UNKNOWN_GLYPH .. WARN_FILE_SYSTEM) and
        // non-error payloads whose low bits match named error numbers.
        for raw in [1usize, 2, 3, 4, 5, 6, 9, 12, 14, 21, isize::MAX as usize] {
            let status = EfiStatus::from_raw(raw);
            assert_eq!(status.value(), raw);
            assert_ne!(status, SUCCESS);
            assert!(status.is_ok());
            assert!(!status.is_error());
        }

        assert_ne!(EfiStatus::from_raw(5), BUFFER_TOO_SMALL);
        assert_ne!(EfiStatus::from_raw(9), OUT_OF_RESOURCES);
        assert_ne!(EfiStatus::from_raw(12), NO_MEDIA);
        assert_ne!(EfiStatus::from_raw(14), NOT_FOUND);
        assert_ne!(EfiStatus::from_raw(21), ABORTED);

        #[cfg(target_pointer_width = "64")]
        for raw in [
            0x0000_0000_8000_0000usize,
            0x4000_0000_0000_0000usize,
            0x7FFF_FFFF_FFFF_FFFFusize,
        ] {
            let status = EfiStatus::from_raw(raw);
            assert_eq!(status.value(), raw);
            assert!(status.is_ok());
            assert!(!status.is_error());
        }
    }

    #[test]
    fn high_bit_unknown_errors_and_mixed_payloads() {
        let bare_high_bit = EfiStatus::from_raw(isize::MIN as usize);
        assert!(!bare_high_bit.is_ok());
        assert!(bare_high_bit.is_error());
        assert_ne!(bare_high_bit, SUCCESS);

        let all_ones = EfiStatus::from_raw(usize::MAX);
        assert!(!all_ones.is_ok());
        assert!(all_ones.is_error());
        assert_ne!(all_ones, SUCCESS);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(bare_high_bit.value(), 0x8000_0000_0000_0000);
            assert_eq!(all_ones.value(), 0xFFFF_FFFF_FFFF_FFFF);

            for raw in [
                0x8000_0000_0000_0001usize,
                0x8000_0000_0000_0002usize,
                0x8000_0000_0000_0064usize,
                0x8000_0000_0000_FFFFusize,
                0xC000_0000_0000_0000usize,
                0xA55A_0000_1234_5678usize,
                0xFFFF_FFFF_8000_0005usize,
            ] {
                let status = EfiStatus::from_raw(raw);
                assert_eq!(status.value(), raw);
                assert!(!status.is_ok());
                assert!(status.is_error());
            }

            for (non_err_raw, err_raw) in [
                (0x0000_0000_0000_0000usize, 0x8000_0000_0000_0000usize),
                (0x4000_0000_0000_0000usize, 0xC000_0000_0000_0000usize),
                (0x255A_0000_1234_5678usize, 0xA55A_0000_1234_5678usize),
                (0x7FFF_FFFF_8000_0005usize, 0xFFFF_FFFF_8000_0005usize),
            ] {
                let non_err = EfiStatus::from_raw(non_err_raw);
                let err = EfiStatus::from_raw(err_raw);
                assert_eq!(err.value() ^ non_err.value(), 0x8000_0000_0000_0000);
                assert!(non_err.is_ok());
                assert!(!non_err.is_error());
                assert!(!err.is_ok());
                assert!(err.is_error());
                assert_ne!(non_err, err);
            }
        }
    }

    #[test]
    fn default_equality_copy_and_raw_roundtrip() {
        let def = EfiStatus::default();
        assert_eq!(def, SUCCESS);
        assert_eq!(def.value(), 0);
        assert!(def.is_ok());
        assert!(!def.is_error());

        let original = ABORTED;
        let copied = original;
        assert_eq!(original, copied);
        assert_eq!(original.value(), copied.value());

        assert_eq!(EfiStatus::from_raw(0), SUCCESS);
        assert_eq!(EfiStatus::from_raw(1), EfiStatus::from_raw(1));
        assert_ne!(EfiStatus::from_raw(1), EfiStatus::from_raw(2));
        assert_ne!(BUFFER_TOO_SMALL, NOT_FOUND);
        assert_ne!(EfiStatus::from_raw(isize::MIN as usize), SUCCESS);

        let raws = [
            0usize,
            1,
            6,
            0x1234,
            isize::MAX as usize,
            isize::MIN as usize,
            BUFFER_TOO_SMALL.value(),
            NOT_FOUND.value(),
            OUT_OF_RESOURCES.value(),
            NO_MEDIA.value(),
            ABORTED.value(),
            usize::MAX,
        ];
        for raw in raws {
            let via_from_raw = EfiStatus::from_raw(raw);
            let via_from = EfiStatus::from(raw);
            let via_tuple = EfiStatus(raw);

            assert_eq!(via_from_raw, via_from);
            assert_eq!(via_from_raw, via_tuple);
            assert_eq!(via_from_raw.value(), raw);
            assert_eq!(usize::from(via_from_raw), raw);
            assert_eq!(via_from_raw.0, raw);
        }

        #[cfg(target_pointer_width = "64")]
        for raw in [
            0x0000_0000_8000_0000usize,
            0x255A_0000_1234_5678usize,
            0xA55A_0000_1234_5678usize,
        ] {
            let status = EfiStatus::from_raw(raw);
            assert_eq!(EfiStatus::from(raw), status);
            assert_eq!(status.value(), raw);
            assert_eq!(usize::from(status), raw);
        }
    }

    #[test]
    fn const_api_witnesses() {
        const FROM_ZERO: EfiStatus = EfiStatus::from_raw(0);
        const FROM_WARN: EfiStatus = EfiStatus::from_raw(4);
        const FROM_ERR: EfiStatus = EfiStatus::from_raw(isize::MIN as usize);
        const ZERO_OK: bool = FROM_ZERO.is_ok();
        const ZERO_ERR: bool = FROM_ZERO.is_error();
        const WARN_OK: bool = FROM_WARN.is_ok();
        const WARN_ERR: bool = FROM_WARN.is_error();
        const ERR_OK: bool = FROM_ERR.is_ok();
        const ERR_ERR: bool = FROM_ERR.is_error();
        const ABORTED_RAW: usize = ABORTED.value();
        const ABORTED_OK: bool = ABORTED.is_ok();
        const ABORTED_ERR: bool = ABORTED.is_error();

        assert_eq!(FROM_ZERO, SUCCESS);
        assert_eq!(FROM_WARN.value(), 4);
        assert_eq!(FROM_ERR.value(), isize::MIN as usize);
        assert!(ZERO_OK);
        assert!(!ZERO_ERR);
        assert!(WARN_OK);
        assert!(!WARN_ERR);
        assert!(!ERR_OK);
        assert!(ERR_ERR);
        assert!(!ABORTED_OK);
        assert!(ABORTED_ERR);
        assert!((ABORTED_RAW as isize) < 0);

        #[cfg(target_pointer_width = "64")]
        assert_eq!(ABORTED_RAW, 0x8000_0000_0000_0015);
    }
}
