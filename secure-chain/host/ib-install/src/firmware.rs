//! Read-only validation of the firmware `Setup` variable and privilege setup.
//!
//! `ib-install` does not write `Setup` from OS runtime: the actual TCG 2.0 to
//! TCG 1.2 flip is performed by `ib-loader` in UEFI Boot Services at boot.
//! Before staging anything on the ESP, this module enables
//! `SeSystemEnvironmentPrivilege`, reads `Setup` read-only, and verifies that
//! the configured byte offset lies within `Setup` and currently holds either
//! TCG 1.2 (`1`) or TCG 2.0 (`2`).

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ENVVAR_NOT_FOUND, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    GetLastError, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::GetFirmwareEnvironmentVariableExW;

use crate::error::{Error, Result};

/// The firmware variable that holds the platform configuration.
const SETUP: &str = "Setup";

/// The AMI Aptio `Setup` variable's GUID, in the string form the firmware
/// interface takes.
const AMI_SETUP: &str = "{EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9}";

/// The byte value for TCG 1.2 in the AMI `Setup` TPM UEFI Spec Version field.
pub const TCG_1_2: u8 = 1;

/// The byte value for TCG 2.0 in the AMI `Setup` TPM UEFI Spec Version field.
pub const TCG_2_0: u8 = 2;

/// The buffer the `Setup` read starts with, doubled until it fits.
const FIRST_CAPACITY: usize = 4 * 1024;

/// The buffer the `Setup` read gives up at. The variable is far smaller on
/// every firmware this is meant for; anything that claims to be larger is
/// not `Setup`.
const LAST_CAPACITY: usize = 1024 * 1024;

/// Verified read-only snapshot of the `Setup` variable at a chosen byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupOffsetCheck {
    /// Total byte length of the firmware's `Setup` variable.
    pub setup_len: usize,
    /// Verified byte offset within `Setup`.
    pub offset: usize,
    /// Current byte value at `Setup[offset]` ([`TCG_1_2`] or [`TCG_2_0`]).
    pub value: u8,
}

impl SetupOffsetCheck {
    /// Human-readable TCG UEFI specification label for [`Self::value`].
    #[must_use]
    pub const fn spec_name(self) -> &'static str {
        match self.value {
            TCG_1_2 => "TCG 1.2",
            TCG_2_0 => "TCG 2.0",
            _ => "unknown",
        }
    }
}

/// Validates `offset` against the firmware's `Setup` variable strictly
/// read-only, without performing any OS-runtime NVRAM write-back.
///
/// Enables `SeSystemEnvironmentPrivilege`, reads `Setup` in full, and checks
/// that:
/// 1. `Setup` exists on this firmware;
/// 2. `offset < data.len()`;
/// 3. `data[offset]` is strictly [`TCG_1_2`] (`1`) or [`TCG_2_0`] (`2`).
///
/// # Errors
///
/// Fails if elevation/privilege setup fails, `Setup` is missing or unreadable,
/// `offset` is out of range, or `Setup[offset]` is neither `1` nor `2`.
pub fn validate_setup_offset(offset: usize) -> Result<SetupOffsetCheck> {
    privilege()?;
    validate_setup_offset_with(offset, || read_setup().map(|(data, _attributes)| data))
}

/// Performs a read-only read of the `Setup` variable after enabling
/// `SeSystemEnvironmentPrivilege`, for displaying its length and byte value
/// before staging.
///
/// # Errors
///
/// Fails if `SeSystemEnvironmentPrivilege` cannot be enabled or `Setup` cannot
/// be read.
pub fn read_setup_readonly() -> Result<Vec<u8>> {
    privilege()?;
    let (data, _attributes) = read_setup()?;
    Ok(data)
}

/// Validates `offset` using an injectable `Setup` reader (used by unit tests
/// without touching hardware NVRAM).
///
/// # Errors
///
/// Propagates reader errors and fails if `offset` is out of range or
/// `data[offset]` is neither [`TCG_1_2`] nor [`TCG_2_0`].
fn validate_setup_offset_with<F>(offset: usize, read_fn: F) -> Result<SetupOffsetCheck>
where
    F: FnOnce() -> Result<Vec<u8>>,
{
    let data = read_fn()?;
    validate_setup_bytes(&data, offset)
}

/// Validates `offset` against raw `Setup` bytes.
///
/// # Errors
///
/// Fails with [`Error::SetupOffsetOutOfRange`] when `offset >= data.len()`, or
/// [`Error::UnexpectedTcgSpec`] when `data[offset]` is neither [`TCG_1_2`] nor
/// [`TCG_2_0`].
pub fn validate_setup_bytes(data: &[u8], offset: usize) -> Result<SetupOffsetCheck> {
    let Some(&value) = data.get(offset) else {
        return Err(Error::SetupOffsetOutOfRange {
            offset,
            len: data.len(),
        });
    };

    if value != TCG_1_2 && value != TCG_2_0 {
        return Err(Error::UnexpectedTcgSpec { offset, value });
    }

    Ok(SetupOffsetCheck {
        setup_len: data.len(),
        offset,
        value,
    })
}

/// Reads the `Setup` variable whole, along with its firmware attributes.
///
/// The read grows its buffer until the firmware says it fits.
///
/// # Errors
///
/// Fails if the variable does not exist, or does not fit the largest buffer
/// this is willing to allocate.
fn read_setup() -> Result<(Vec<u8>, u32)> {
    let mut capacity = FIRST_CAPACITY;
    loop {
        let mut buffer = vec![0_u8; capacity];
        let mut attributes = 0_u32;

        // SAFETY: `buffer` is writable for as many bytes as the call is
        // told, `attributes` is a live slot the call fills, and both string
        // arguments are null-terminated strings the call only reads.
        let read = unsafe {
            GetFirmwareEnvironmentVariableExW(
                crate::wide(SETUP).as_ptr(),
                crate::wide(AMI_SETUP).as_ptr(),
                buffer.as_mut_ptr().cast(),
                u32::try_from(capacity).unwrap_or(u32::MAX),
                &raw mut attributes,
            )
        };

        if read != 0 {
            buffer.truncate(usize::try_from(read).unwrap_or(0));
            return Ok((buffer, attributes));
        }

        // SAFETY: the call only reads the calling thread's last error.
        match unsafe { GetLastError() } {
            ERROR_INSUFFICIENT_BUFFER if capacity < LAST_CAPACITY => capacity *= 2,
            ERROR_FILE_NOT_FOUND | ERROR_ENVVAR_NOT_FOUND => return Err(Error::NoSetupVariable),
            code => return Err(Error::SetupUnreadable { code }),
        }
    }
}

/// Enables the privilege writing firmware variables needs, which only an
/// administrator console can hold.
///
/// # Errors
///
/// Fails with [`Error::NotElevated`] when the console does not hold, or
/// cannot be given, the privilege.
pub(crate) fn privilege() -> Result<()> {
    let mut token = std::ptr::null_mut();
    // SAFETY: `token` is a live, uninitialized handle slot the call fills,
    // and the process handle is the one the operating system guarantees.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut token,
        )
    } == 0
    {
        return Err(Error::NotElevated);
    }

    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: the privilege name is a null-terminated string the call only
    // reads, and `luid` is a live slot the call fills.
    if unsafe {
        LookupPrivilegeValueW(
            std::ptr::null(),
            crate::wide("SeSystemEnvironmentPrivilege").as_ptr(),
            &raw mut luid,
        )
    } == 0
    {
        // SAFETY: the handle came from `OpenProcessToken` and is closed
        // exactly once.
        unsafe { close(token) };
        return Err(Error::NotElevated);
    }

    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    // SAFETY: `privileges` describes its own length, and the token handle
    // came from the `OpenProcessToken` call above.
    let granted = unsafe {
        AdjustTokenPrivileges(
            token,
            0,
            &raw const privileges,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    // SAFETY: the call only reads the calling thread's last error.
    let assigned = unsafe { GetLastError() };
    // SAFETY: the handle came from `OpenProcessToken` and is closed exactly
    // once.
    unsafe { close(token) };

    // The call reports success even when the privilege could not be
    // assigned; the error left behind says which happened.
    if granted == 0 || assigned != 0 {
        return Err(Error::NotElevated);
    }

    Ok(())
}

/// Closes a token handle.
///
/// # Safety
///
/// The handle must come from `OpenProcessToken` and must not be closed
/// twice.
unsafe fn close(token: *mut core::ffi::c_void) {
    // SAFETY: as in the `# Safety` section above.
    unsafe { CloseHandle(token) };
}

#[cfg(test)]
mod tests {
    use super::{SetupOffsetCheck, TCG_1_2, TCG_2_0, validate_setup_offset_with};
    use crate::error::Error;

    #[test]
    fn validate_setup_offset_accepts_tcg_1_2_and_tcg_2_0() {
        let mut data = vec![0_u8; 0x40];
        data[0x1b] = TCG_1_2;
        let check1 = validate_setup_offset_with(0x1b, || Ok(data.clone()))
            .expect("TCG 1.2 (1) must be accepted");
        assert_eq!(
            check1,
            SetupOffsetCheck {
                setup_len: 0x40,
                offset: 0x1b,
                value: TCG_1_2,
            }
        );
        assert_eq!(check1.spec_name(), "TCG 1.2");

        data[0x1b] = TCG_2_0;
        let check2 =
            validate_setup_offset_with(0x1b, || Ok(data)).expect("TCG 2.0 (2) must be accepted");
        assert_eq!(
            check2,
            SetupOffsetCheck {
                setup_len: 0x40,
                offset: 0x1b,
                value: TCG_2_0,
            }
        );
        assert_eq!(check2.spec_name(), "TCG 2.0");
    }

    #[test]
    fn validate_setup_offset_rejects_out_of_range() {
        let data = vec![TCG_2_0; 0x1b];
        let err = validate_setup_offset_with(0x1b, || Ok(data.clone()))
            .expect_err("offset == len must be rejected");
        assert!(matches!(
            err,
            Error::SetupOffsetOutOfRange {
                offset: 0x1b,
                len: 0x1b
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("0x1b"), "error must name offset: {msg}");
        assert!(msg.contains("27"), "error must name length: {msg}");

        let err_far = validate_setup_offset_with(0x200, || Ok(data))
            .expect_err("offset > len must be rejected");
        assert!(matches!(
            err_far,
            Error::SetupOffsetOutOfRange {
                offset: 0x200,
                len: 0x1b
            }
        ));
    }

    #[test]
    fn validate_setup_offset_rejects_non_tcg_byte_with_offset_and_value() {
        for bad in [0_u8, 3_u8, 0xff_u8] {
            let mut data = vec![0_u8; 0x30];
            data[0x1b] = bad;
            let err = validate_setup_offset_with(0x1b, || Ok(data))
                .expect_err("byte other than 1 or 2 must be rejected");
            assert!(matches!(
                err,
                Error::UnexpectedTcgSpec {
                    offset: 0x1b,
                    value
                } if value == bad
            ));
            let msg = err.to_string();
            assert!(msg.contains("0x1b"), "error must name offset: {msg}");
            assert!(
                msg.contains(&format!("{bad:#04x}")),
                "error must name actual byte: {msg}"
            );
        }
    }

    #[test]
    fn validate_setup_offset_rejects_missing_setup_variable() {
        let err = validate_setup_offset_with(0x1b, || Err(Error::NoSetupVariable))
            .expect_err("missing Setup must be rejected");
        assert!(matches!(err, Error::NoSetupVariable));
    }
}
