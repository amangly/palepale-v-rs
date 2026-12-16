//! `ntdll!NtQuerySystemInformation` probe-and-fill wrapper with bounded size-race
//! retries and `SystemModuleInformation` token-integrity diagnostics.
//!
//! Reference source:
//! - `reference-hyper-reV/usermode/src/nt/query.hpp`
//! - `reference-hyper-reV/usermode/src/nt/query.cpp`
//! - `docs/PORTING.md` §5 #43
//! - `docs/PORT_INTERFACE_A4_NT_QUERY.md`
//!
//! # Exact-Byte Ownership (`PORTING.md` §5 #43)
//!
//! [`QueryBuffer`] owns fully initialized, 8-byte aligned `Vec<u64>` storage while
//! tracking the validated logical byte length (`byte_len`) independently of rounded
//! word backing or allocation capacity. Callers observe only `[0..byte_len)`.
//!
//! # Malformed OS Result Boundaries
//!
//! Beyond the primary C++ flow, the token-integrity diagnostic path explicitly rejects
//! malformed OS results without inventing a synthetic success or risking out-of-bounds
//! reads:
//! - A nonzero `OpenProcessToken` return that leaves `*token` null acquires no handle.
//! - A nonzero second `GetTokenInformation` return whose requested or returned byte
//!   length is smaller than `size_of::<TOKEN_MANDATORY_LABEL>()` (or whose returned
//!   length exceeds the requested buffer) aborts RID inspection while still closing the
//!   acquired token handle.
//! - Null `TOKEN_MANDATORY_LABEL.Label.Sid`, `GetSidSubAuthorityCount`, or
//!   `GetSidSubAuthority` pointers abort RID inspection while still closing the
//!   acquired token handle.

use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, PSID, SID_AND_ATTRIBUTES,
    TOKEN_ACCESS_MASK, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TokenIntegrityLevel,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::BOOL;

/// `SystemModuleInformation` (`11`) information class for `NtQuerySystemInformation`.
pub const SYSTEM_MODULE_INFORMATION_CLASS: u32 = 11;

/// `SystemKernelVaShadowInformation` (`196`) information class for `NtQuerySystemInformation`.
pub const SYSTEM_KERNEL_VA_SHADOW_INFORMATION_CLASS: u32 = 196;

const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const MAXIMUM_QUERY_BYTES: u32 = 64 * 1024 * 1024;
const MAX_FILL_ATTEMPTS: usize = 6;
/// Windows `SECURITY_MANDATORY_MEDIUM_RID` (`0x2000` / `8192`).
const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;

// Compile-time x64 ABI, endianness, constant, and struct-layout assertions.
const _: () = assert!(size_of::<usize>() == 8);
const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(size_of::<HANDLE>() == 8);
const _: () = assert!(align_of::<HANDLE>() == 8);
const _: () = assert!(size_of::<PSID>() == 8);
const _: () = assert!(align_of::<PSID>() == 8);
const _: () = assert!(size_of::<BOOL>() == 4);
const _: () = assert!(size_of::<TOKEN_ACCESS_MASK>() == 4);
const _: () = assert!(size_of::<TOKEN_INFORMATION_CLASS>() == 4);
const _: () = assert!(size_of::<SID_AND_ATTRIBUTES>() == 16);
const _: () = assert!(align_of::<SID_AND_ATTRIBUTES>() == 8);
const _: () = assert!(offset_of!(SID_AND_ATTRIBUTES, Sid) == 0);
const _: () = assert!(offset_of!(SID_AND_ATTRIBUTES, Attributes) == 8);
const _: () = assert!(size_of::<TOKEN_MANDATORY_LABEL>() == 16);
const _: () = assert!(align_of::<TOKEN_MANDATORY_LABEL>() == 8);
const _: () = assert!(offset_of!(TOKEN_MANDATORY_LABEL, Label) == 0);
const _: () = assert!(SYSTEM_MODULE_INFORMATION_CLASS == 11);
const _: () = assert!(SYSTEM_KERNEL_VA_SHADOW_INFORMATION_CLASS == 196);
const _: () = assert!(MAXIMUM_QUERY_BYTES == 0x0400_0000);
const _: () = assert!((MAXIMUM_QUERY_BYTES as usize) <= (isize::MAX as usize));
const _: () = assert!(TOKEN_QUERY == 8);
const _: () = assert!(TokenIntegrityLevel == 25);
const _: () = assert!(SECURITY_MANDATORY_MEDIUM_RID == 0x2000);

#[link(name = "ntdll")]
unsafe extern "system" {
    #[cfg_attr(all(test, miri), allow(dead_code))]
    fn NtQuerySystemInformation(
        info_class: u32,
        info_out: *mut c_void,
        info_size: u32,
        returned_size: *mut u32,
    ) -> i32;
}

/// Owned, 8-byte aligned initialized query storage with an exact logical byte length.
///
/// The backing `Vec<u64>` guarantees 8-byte alignment for x64 NT structures such as
/// `RTL_PROCESS_MODULES`, while `byte_len` bounds every exposed slice and emptiness
/// check strictly to the logical byte length returned by `NtQuerySystemInformation`.
#[derive(Debug, Default)]
pub struct QueryBuffer {
    words: Vec<u64>,
    byte_len: usize,
}

impl QueryBuffer {
    /// Returns an empty `QueryBuffer` with zero logical bytes.
    pub const fn empty() -> Self {
        Self {
            words: Vec::new(),
            byte_len: 0,
        }
    }

    /// Constructs a `QueryBuffer` from initialized 8-byte aligned words after validating
    /// that `byte_len` does not exceed the initialized backing extent or `isize::MAX`.
    pub(crate) fn from_aligned_words(words: Vec<u64>, byte_len: usize) -> Option<Self> {
        let backing_bytes = words.len().checked_mul(size_of::<u64>())?;
        if byte_len > backing_bytes || byte_len > isize::MAX as usize {
            return None;
        }
        Some(Self { words, byte_len })
    }

    /// Returns the exact logical byte length of the query result (excluding any trailing
    /// alignment padding in the backing words).
    pub fn len(&self) -> usize {
        self.byte_len
    }

    /// Returns `true` if the logical byte length is zero.
    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    /// Returns the logical bytes of the query result. For non-empty buffers, the returned
    /// slice's base pointer is 8-byte aligned.
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            return &[];
        }
        let Some(backing_bytes) = self.words.len().checked_mul(size_of::<u64>()) else {
            return &[];
        };
        assert!(
            self.byte_len <= backing_bytes && self.byte_len <= isize::MAX as usize,
            "QueryBuffer logical byte_len exceeds initialized aligned backing"
        );
        // SAFETY: `self.words` is an owned, initialized, 8-byte aligned `Vec<u64>`
        // containing at least `self.byte_len` initialized bytes (`<= isize::MAX`), and
        // the returned slice lifetime is tied to `&self`.
        unsafe { core::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.byte_len) }
    }
}

/// Computes the next bounded retry buffer size in wide `u64` arithmetic:
/// `max(required, 2 * current_size)`, rejecting values above `MAXIMUM_QUERY_BYTES`.
const fn compute_next_retry_size(current_size: u32, required: u32) -> Option<u32> {
    let doubled = (current_size as u64) * 2;
    let req = required as u64;
    let next_size = if req > doubled { req } else { doubled };
    if next_size > MAXIMUM_QUERY_BYTES as u64 {
        None
    } else {
        Some(next_size as u32)
    }
}

/// Calls the raw `ntdll!NtQuerySystemInformation` FFI entry directly.
///
/// # Safety
/// `returned_size` must point to a valid, aligned, writable `u32`, and when `info_size > 0`,
/// `info_out` must point to at least `info_size` writable bytes for the duration of the call.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_query_system_information(
    info_class: u32,
    info_out: *mut c_void,
    info_size: u32,
    returned_size: *mut u32,
) -> i32 {
    // SAFETY: Caller upholds all buffer and out-parameter validity preconditions.
    unsafe { NtQuerySystemInformation(info_class, info_out, info_size, returned_size) }
}

/// Calls `kernel32!GetCurrentProcess` directly.
///
/// # Safety
/// Invokes the native Win32 FFI entry directly.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_get_current_process() -> HANDLE {
    // SAFETY: `GetCurrentProcess` takes no pointers and returns the current process pseudo-handle.
    unsafe { GetCurrentProcess() }
}

/// Calls `advapi32!OpenProcessToken` directly.
///
/// # Safety
/// `token_out` must point to a valid, aligned, writable `HANDLE` for the duration of the call.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_open_process_token(
    process: HANDLE,
    desired_access: TOKEN_ACCESS_MASK,
    token_out: *mut HANDLE,
) -> BOOL {
    // SAFETY: Caller guarantees `token_out` is a valid writable `*mut HANDLE`.
    unsafe { OpenProcessToken(process, desired_access, token_out) }
}

/// Calls `advapi32!GetTokenInformation` directly.
///
/// # Safety
/// `return_length` must point to a valid, aligned, writable `u32`, and when `info_size > 0`,
/// `info_out` must point to at least `info_size` writable bytes for the duration of the call.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_get_token_information(
    token: HANDLE,
    info_class: TOKEN_INFORMATION_CLASS,
    info_out: *mut c_void,
    info_size: u32,
    return_length: *mut u32,
) -> BOOL {
    // SAFETY: Caller upholds all handle, output buffer, and out-length validity preconditions.
    unsafe { GetTokenInformation(token, info_class, info_out, info_size, return_length) }
}

/// Calls `advapi32!GetSidSubAuthorityCount` directly.
///
/// # Safety
/// `sid` must point to a live, valid Windows `SID`.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_get_sid_sub_authority_count(sid: PSID) -> *mut u8 {
    // SAFETY: Caller guarantees `sid` points to a live, valid Windows `SID`.
    unsafe { GetSidSubAuthorityCount(sid) }
}

/// Calls `advapi32!GetSidSubAuthority` directly.
///
/// # Safety
/// `sid` must point to a live, valid Windows `SID` and `sub_authority` must be in range.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_get_sid_sub_authority(sid: PSID, sub_authority: u32) -> *mut u32 {
    // SAFETY: Caller guarantees `sid` is valid and `sub_authority` is within its sub-authority count.
    unsafe { GetSidSubAuthority(sid, sub_authority) }
}

/// Calls `kernel32!CloseHandle` directly.
///
/// # Safety
/// `handle` must be a valid closeable OS handle (never a pseudo-handle) owned by the caller.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_close_handle(handle: HANDLE) -> BOOL {
    // SAFETY: Caller transfers ownership of a valid closeable handle.
    unsafe { CloseHandle(handle) }
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_query_system_information(
    info_class: u32,
    info_out: *mut c_void,
    info_size: u32,
    returned_size: *mut u32,
) -> i32 {
    // SAFETY: Caller upholds all buffer and out-parameter validity preconditions.
    unsafe { native_query_system_information(info_class, info_out, info_size, returned_size) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_query_system_information(
    info_class: u32,
    info_out: *mut c_void,
    info_size: u32,
    returned_size: *mut u32,
) -> i32 {
    // SAFETY: Caller upholds all buffer and out-parameter validity preconditions.
    unsafe {
        test_seam::dispatch_query_system_information(info_class, info_out, info_size, returned_size)
    }
}

#[cfg(not(test))]
#[inline]
fn dispatch_get_current_process() -> HANDLE {
    // SAFETY: `GetCurrentProcess` has no pointer preconditions and returns a pseudo-handle.
    unsafe { native_get_current_process() }
}

#[cfg(test)]
#[inline]
fn dispatch_get_current_process() -> HANDLE {
    test_seam::dispatch_get_current_process()
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_open_process_token(
    process: HANDLE,
    desired_access: TOKEN_ACCESS_MASK,
    token_out: *mut HANDLE,
) -> BOOL {
    // SAFETY: Caller guarantees `token_out` is a valid, aligned, writable `*mut HANDLE`.
    unsafe { native_open_process_token(process, desired_access, token_out) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_open_process_token(
    process: HANDLE,
    desired_access: TOKEN_ACCESS_MASK,
    token_out: *mut HANDLE,
) -> BOOL {
    // SAFETY: Caller guarantees `token_out` is a valid, aligned, writable `*mut HANDLE`.
    unsafe { test_seam::dispatch_open_process_token(process, desired_access, token_out) }
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_get_token_information(
    token: HANDLE,
    info_class: TOKEN_INFORMATION_CLASS,
    info_out: *mut c_void,
    info_size: u32,
    return_length: *mut u32,
) -> BOOL {
    // SAFETY: Caller upholds all handle, output buffer, and out-length validity preconditions.
    unsafe { native_get_token_information(token, info_class, info_out, info_size, return_length) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_get_token_information(
    token: HANDLE,
    info_class: TOKEN_INFORMATION_CLASS,
    info_out: *mut c_void,
    info_size: u32,
    return_length: *mut u32,
) -> BOOL {
    // SAFETY: Caller upholds all handle, output buffer, and out-length validity preconditions.
    unsafe {
        test_seam::dispatch_get_token_information(
            token,
            info_class,
            info_out,
            info_size,
            return_length,
        )
    }
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_get_sid_sub_authority_count(sid: PSID) -> *mut u8 {
    // SAFETY: Caller guarantees `sid` points into a live `GetTokenInformation` buffer.
    unsafe { native_get_sid_sub_authority_count(sid) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_get_sid_sub_authority_count(sid: PSID) -> *mut u8 {
    // SAFETY: Caller guarantees `sid` points into a live `GetTokenInformation` buffer.
    unsafe { test_seam::dispatch_get_sid_sub_authority_count(sid) }
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_get_sid_sub_authority(sid: PSID, sub_authority: u32) -> *mut u32 {
    // SAFETY: Caller guarantees `sid` is live and `sub_authority < count`.
    unsafe { native_get_sid_sub_authority(sid, sub_authority) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_get_sid_sub_authority(sid: PSID, sub_authority: u32) -> *mut u32 {
    // SAFETY: Caller guarantees `sid` is live and `sub_authority < count`.
    unsafe { test_seam::dispatch_get_sid_sub_authority(sid, sub_authority) }
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_close_handle(handle: HANDLE) -> BOOL {
    // SAFETY: Caller transfers ownership of an acquired, closeable token handle.
    unsafe { native_close_handle(handle) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_close_handle(handle: HANDLE) -> BOOL {
    // SAFETY: Caller transfers ownership of an acquired, closeable token handle.
    unsafe { test_seam::dispatch_close_handle(handle) }
}

#[cfg(not(test))]
#[inline]
fn emit_error_log(args: core::fmt::Arguments<'_>) {
    crate::util::log_err!("{}", args);
}

#[cfg(test)]
#[inline]
fn emit_error_log(args: core::fmt::Arguments<'_>) {
    if !test_seam::try_capture_err(args) {
        crate::util::log_err!("{}", args);
    }
}

/// Scoped RAII owner for a real process token handle acquired via `OpenProcessToken`.
///
/// Closes the acquired handle exactly once on every normal return or Rust unwind, and
/// never owns or closes the `GetCurrentProcess()` pseudo-handle or an unacquired token.
struct OwnedTokenHandle(HANDLE);

impl OwnedTokenHandle {
    fn open_current_process_query() -> Option<Self> {
        let process = dispatch_get_current_process();
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `&raw mut token` points to a live, initialized, aligned, writable stack
        // `HANDLE` exclusively owned for the duration of `OpenProcessToken`.
        let ok = unsafe { dispatch_open_process_token(process, TOKEN_QUERY, &raw mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        Some(Self(token))
    }

    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedTokenHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an acquired non-null token handle returned by
        // `OpenProcessToken` (never the process pseudo-handle) and is closed once here.
        unsafe {
            let _ = dispatch_close_handle(self.0);
        }
    }
}

fn report_query_failure(info_class: u32, status: i32, size: u32) {
    emit_error_log(format_args!(
        "NtQuerySystemInformation({}) failed: NTSTATUS=0x{:08x} required_bytes={}",
        info_class, status as u32, size
    ));

    if info_class != SYSTEM_MODULE_INFORMATION_CLASS || (status as u32) != STATUS_ACCESS_DENIED {
        return;
    }

    let Some(token) = OwnedTokenHandle::open_current_process_query() else {
        return;
    };

    let mut returned: u32 = 0;
    // SAFETY: Size probe with null output pointer, zero length, and a live aligned writable `u32`.
    unsafe {
        let _ = dispatch_get_token_information(
            token.as_raw(),
            TokenIntegrityLevel,
            core::ptr::null_mut(),
            0,
            &raw mut returned,
        );
    }

    if returned > 0 {
        let requested = returned;
        let Some(word_count) = (requested as usize)
            .checked_add(size_of::<u64>() - 1)
            .map(|n| n / size_of::<u64>())
        else {
            return;
        };
        let mut label_words = vec![0u64; word_count];
        let buf_ptr = label_words.as_mut_ptr().cast::<c_void>();
        let mut filled_len = requested;

        // SAFETY: `buf_ptr` points to 8-byte aligned zero-initialized storage of at least
        // `requested` writable bytes (`word_count * 8 >= requested`), and `&raw mut filled_len`
        // is a live aligned writable `u32`.
        let ok = unsafe {
            dispatch_get_token_information(
                token.as_raw(),
                TokenIntegrityLevel,
                buf_ptr,
                requested,
                &raw mut filled_len,
            )
        };

        if ok != 0
            && (requested as usize) >= size_of::<TOKEN_MANDATORY_LABEL>()
            && (filled_len as usize) >= size_of::<TOKEN_MANDATORY_LABEL>()
            && filled_len <= requested
        {
            // SAFETY: `buf_ptr` points into `label_words` (8-byte aligned and containing
            // at least `size_of::<TOKEN_MANDATORY_LABEL>()` initialized bytes). Reading
            // through `buf_ptr` preserves the provenance shared with any embedded
            // `label.Label.Sid` pointer written by `GetTokenInformation`, and
            // `label_words` remains live through all subsequent SID accesses.
            let label = unsafe { buf_ptr.cast::<TOKEN_MANDATORY_LABEL>().read_unaligned() };
            let sid = label.Label.Sid;
            if !sid.is_null() {
                // SAFETY: `sid` is non-null and backed by live `label_words` populated by
                // `GetTokenInformation(TokenIntegrityLevel)`.
                let count_ptr = unsafe { dispatch_get_sid_sub_authority_count(sid) };
                if !count_ptr.is_null() {
                    // SAFETY: `GetSidSubAuthorityCount` returned a valid non-null `*mut u8`
                    // into the live SID buffer.
                    let count = unsafe { count_ptr.read() };
                    if count > 0 {
                        // SAFETY: `count > 0`, so `count - 1` selects the last sub-authority
                        // (integrity RID) within the live SID.
                        let rid_ptr =
                            unsafe { dispatch_get_sid_sub_authority(sid, u32::from(count - 1)) };
                        if !rid_ptr.is_null() {
                            // SAFETY: `GetSidSubAuthority` returned a valid non-null `*mut u32`
                            // pointing to the integrity RID inside the live SID buffer.
                            let rid = unsafe { rid_ptr.read_unaligned() };
                            emit_error_log(format_args!(
                                "kernel-module query: process integrity RID=0x{:x}",
                                rid
                            ));
                            if rid < SECURITY_MANDATORY_MEDIUM_RID {
                                emit_error_log(format_args!(
                                    "Low Integrity blocks kernel-module enumeration even with administrator privileges. Launch the deployed debugger from %LOCALAPPDATA%\\hyper-v\\bin."
                                ));
                            }
                        }
                    }
                }
            }
        }
        // Explicitly keep `label_words` alive through all SID accesses and drop it before
        // `token` closes (matching C++ block-scoped `buffer` destruction before `CloseHandle`).
        drop(label_words);
    }
}

/// Calls `NtQuerySystemInformation` with an initial size probe and up to six bounded
/// retry allocations capped at 64 MiB.
///
/// Returns an empty [`QueryBuffer`] (after emitting the corresponding stdout diagnostic)
/// on probe failure, invalid output length, non-retryable error, cap overflow, or
/// six-attempt exhaustion.
pub fn query_system_information(info_class: u32) -> QueryBuffer {
    let mut size: u32 = 0;

    // SAFETY: Probing required buffer size with null output pointer, zero length, and a
    // live aligned writable `u32`.
    let probe_status = unsafe {
        dispatch_query_system_information(info_class, core::ptr::null_mut(), 0, &raw mut size)
    };

    if size == 0 || size > MAXIMUM_QUERY_BYTES {
        report_query_failure(info_class, probe_status, size);
        return QueryBuffer::empty();
    }

    // A driver may load between the size probe and fill; retry with bounded growth.
    for _attempt in 0..MAX_FILL_ATTEMPTS {
        let word_count = (size as usize).div_ceil(size_of::<u64>());
        let mut words = vec![0u64; word_count];
        let mut required: u32 = 0;

        // SAFETY: `words` is 8-byte aligned and has `word_count * 8 >= size` freshly
        // zero-initialized writable bytes, and `&raw mut required` is a live writable `u32`.
        let status = unsafe {
            dispatch_query_system_information(
                info_class,
                words.as_mut_ptr().cast::<c_void>(),
                size,
                &raw mut required,
            )
        };

        if status >= 0 {
            if required > size {
                emit_error_log(format_args!(
                    "NtQuerySystemInformation({}) returned an invalid output length",
                    info_class
                ));
                return QueryBuffer::empty();
            }
            let logical_len = if required > 0 {
                required as usize
            } else {
                size as usize
            };
            return QueryBuffer::from_aligned_words(words, logical_len)
                .unwrap_or_else(QueryBuffer::empty);
        }

        let code = status as u32;
        if code != STATUS_INFO_LENGTH_MISMATCH && code != STATUS_BUFFER_TOO_SMALL {
            report_query_failure(info_class, status, required);
            return QueryBuffer::empty();
        }

        let Some(next_size) = compute_next_retry_size(size, required) else {
            report_query_failure(info_class, status, required);
            return QueryBuffer::empty();
        };
        size = next_size;
    }

    emit_error_log(format_args!(
        "NtQuerySystemInformation({}) kept changing size across six attempts",
        info_class
    ));
    QueryBuffer::empty()
}

/// Decoded `SYSTEM_KERNEL_VA_SHADOW_INFORMATION` (`NtQuerySystemInformation(196)`) bitfield.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelVaShadowInfo {
    /// Raw 32-bit `KvaShadowFlags` word returned by Windows.
    pub raw_flags: u32,
}

impl KernelVaShadowInfo {
    /// Bit 0: `KvaShadowEnabled` (KPTI split user/kernel page tables active).
    pub const KVA_SHADOW_ENABLED_BIT: u32 = 1 << 0;
    /// Bit 1: `KvaShadowUserGlobal`.
    pub const KVA_SHADOW_USER_GLOBAL_BIT: u32 = 1 << 1;
    /// Bit 2: `KvaShadowPcid`.
    pub const KVA_SHADOW_PCID_BIT: u32 = 1 << 2;
    /// Bit 3: `KvaShadowInvpcid`.
    pub const KVA_SHADOW_INVPCID_BIT: u32 = 1 << 3;
    /// Bit 4: `KvaShadowRequired`.
    pub const KVA_SHADOW_REQUIRED_BIT: u32 = 1 << 4;
    /// Bit 5: `KvaShadowRequiredAvailable`.
    pub const KVA_SHADOW_REQUIRED_AVAILABLE_BIT: u32 = 1 << 5;

    /// Wraps a raw 32-bit `KvaShadowFlags` value.
    #[inline]
    pub const fn from_raw(raw_flags: u32) -> Self {
        Self { raw_flags }
    }

    /// Decodes a little-endian `SYSTEM_KERNEL_VA_SHADOW_INFORMATION` buffer (`>= 4` bytes).
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < size_of::<u32>() {
            return None;
        }
        let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        Some(Self::from_raw(raw))
    }

    /// Returns `true` iff `KvaShadowEnabled` (bit 0) is set.
    #[inline]
    pub const fn kva_shadow_enabled(self) -> bool {
        (self.raw_flags & Self::KVA_SHADOW_ENABLED_BIT) != 0
    }

    /// Returns `true` iff `KvaShadowUserGlobal` (bit 1) is set.
    #[inline]
    pub const fn kva_shadow_user_global(self) -> bool {
        (self.raw_flags & Self::KVA_SHADOW_USER_GLOBAL_BIT) != 0
    }

    /// Returns `true` iff `KvaShadowPcid` (bit 2) is set.
    #[inline]
    pub const fn kva_shadow_pcid(self) -> bool {
        (self.raw_flags & Self::KVA_SHADOW_PCID_BIT) != 0
    }

    /// Returns `true` iff `KvaShadowInvpcid` (bit 3) is set.
    #[inline]
    pub const fn kva_shadow_invpcid(self) -> bool {
        (self.raw_flags & Self::KVA_SHADOW_INVPCID_BIT) != 0
    }
}

/// Queries `NtQuerySystemInformation(SystemKernelVaShadowInformation = 196)` for the OS's
/// KVA Shadow (KPTI) mitigation flags.
///
/// Returns `None` on non-success `NTSTATUS` (e.g., older Windows builds that do not implement
/// class `196`) or malformed returned length (`1..=3` bytes) without emitting error logs.
pub fn query_kva_shadow_info() -> Option<KernelVaShadowInfo> {
    let mut aligned_word: u64 = 0;
    let mut returned: u32 = 0;
    // SAFETY: `aligned_word` is 8-byte aligned with at least 4 writable bytes (`info_size = 4`),
    // and `&raw mut returned` is a live aligned writable `u32`.
    let status = unsafe {
        dispatch_query_system_information(
            SYSTEM_KERNEL_VA_SHADOW_INFORMATION_CLASS,
            (&raw mut aligned_word).cast::<c_void>(),
            size_of::<u32>() as u32,
            &raw mut returned,
        )
    };
    if status < 0 {
        return None;
    }
    if returned != 0 && (returned as usize) < size_of::<u32>() {
        return None;
    }
    let bytes = aligned_word.to_le_bytes();
    KernelVaShadowInfo::decode(&bytes[..size_of::<u32>()])
}

/// Convenience helper returning `Some(KvaShadowEnabled)` from `NtQuerySystemInformation(196)`,
/// or `None` if the query is unavailable.
pub fn query_kva_shadow_enabled() -> Option<bool> {
    query_kva_shadow_info().map(KernelVaShadowInfo::kva_shadow_enabled)
}

#[cfg(test)]
pub(super) use test_seam::{QueryOsMock, with_err_sink, with_mock_os};

#[cfg(test)]
mod test_seam {
    //! Bounded thread-local test seam for `query.rs` and sibling `nt` consumer tests.
    //!
    //! # Honest Boundaries (Mock vs Native OS / Stdout Capture)
    //! - Semantic tests run purely against scoped thread-local mocks and never invoke
    //!   `ntdll.dll`, `kernel32.dll`, or `advapi32.dll`. Calling any OS dispatch entry
    //!   without an active mock handler fails closed by panicking.
    //! - The diagnostic sink (`with_err_sink`) verifies exact formatted message text,
    //!   ordering, and argument formatting without polluting the test runner's stdout.
    //!   It is NOT a real stdout/stderr subprocess capture witness; actual fallback
    //!   stdout / empty-stderr verification belongs to a separately admitted native
    //!   capture gate.

    use core::cell::Cell;
    use core::ffi::c_void;
    use core::fmt;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{PSID, TOKEN_ACCESS_MASK, TOKEN_INFORMATION_CLASS};
    use windows_sys::core::BOOL;

    pub(crate) trait QueryOsMock {
        /// # Safety
        /// `returned_size` is non-null and aligned; when `info_size > 0`, `info_out`
        /// points to at least `info_size` 8-byte aligned writable bytes.
        unsafe fn nt_query_system_information(
            &self,
            info_class: u32,
            info_out: *mut c_void,
            info_size: u32,
            returned_size: *mut u32,
        ) -> i32;

        fn get_current_process(&self) -> HANDLE {
            panic!("unexpected GetCurrentProcess call in test");
        }

        /// # Safety
        /// `token_out` is a non-null, aligned, writable `*mut HANDLE`.
        unsafe fn open_process_token(
            &self,
            _process: HANDLE,
            _desired_access: TOKEN_ACCESS_MASK,
            _token_out: *mut HANDLE,
        ) -> BOOL {
            panic!("unexpected OpenProcessToken call in test");
        }

        /// # Safety
        /// `return_length` is non-null and aligned; when `info_size > 0`, `info_out`
        /// points to at least `info_size` 8-byte aligned writable bytes.
        unsafe fn get_token_information(
            &self,
            _token: HANDLE,
            _info_class: TOKEN_INFORMATION_CLASS,
            _info_out: *mut c_void,
            _info_size: u32,
            _return_length: *mut u32,
        ) -> BOOL {
            panic!("unexpected GetTokenInformation call in test");
        }

        /// # Safety
        /// `sid` points into a live `GetTokenInformation` output buffer.
        unsafe fn get_sid_sub_authority_count(&self, _sid: PSID) -> *mut u8 {
            panic!("unexpected GetSidSubAuthorityCount call in test");
        }

        /// # Safety
        /// `sid` points into a live `GetTokenInformation` output buffer.
        unsafe fn get_sid_sub_authority(&self, _sid: PSID, _sub_authority: u32) -> *mut u32 {
            panic!("unexpected GetSidSubAuthority call in test");
        }

        /// # Safety
        /// `handle` is an acquired token handle closed once by `OwnedTokenHandle::drop`.
        unsafe fn close_handle(&self, _handle: HANDLE) -> BOOL {
            panic!("unexpected CloseHandle call in test");
        }
    }

    #[derive(Clone, Copy)]
    struct MockVTable {
        nt_query_system_information: unsafe fn(*const (), u32, *mut c_void, u32, *mut u32) -> i32,
        get_current_process: unsafe fn(*const ()) -> HANDLE,
        open_process_token: unsafe fn(*const (), HANDLE, TOKEN_ACCESS_MASK, *mut HANDLE) -> BOOL,
        get_token_information: unsafe fn(
            *const (),
            HANDLE,
            TOKEN_INFORMATION_CLASS,
            *mut c_void,
            u32,
            *mut u32,
        ) -> BOOL,
        get_sid_sub_authority_count: unsafe fn(*const (), PSID) -> *mut u8,
        get_sid_sub_authority: unsafe fn(*const (), PSID, u32) -> *mut u32,
        close_handle: unsafe fn(*const (), HANDLE) -> BOOL,
    }

    type RawErrSinkFn = unsafe fn(*const (), String);

    std::thread_local! {
        static ACTIVE_MOCK: Cell<Option<(MockVTable, *const ())>> = const { Cell::new(None) };
        static ACTIVE_ERR_SINK: Cell<Option<(RawErrSinkFn, *const ())>> = const { Cell::new(None) };
    }

    pub(super) unsafe fn dispatch_query_system_information(
        info_class: u32,
        info_out: *mut c_void,
        info_size: u32,
        returned_size: *mut u32,
    ) -> i32 {
        assert!(
            !returned_size.is_null() && returned_size.is_aligned(),
            "NtQuerySystemInformation test dispatch received invalid returned_size pointer"
        );
        if info_size > 0 {
            assert!(
                !info_out.is_null() && info_out.cast::<u64>().is_aligned(),
                "NtQuerySystemInformation test dispatch received null or unaligned fill buffer"
            );
        }
        let Some((vtable, ctx)) = ACTIVE_MOCK.with(Cell::get) else {
            panic!("NtQuerySystemInformation invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_os` keeps `ctx` pointing to a live unmoved `M` until its
        // reset guard drops, and pointer preconditions were verified above.
        unsafe {
            (vtable.nt_query_system_information)(
                ctx,
                info_class,
                info_out,
                info_size,
                returned_size,
            )
        }
    }

    pub(super) fn dispatch_get_current_process() -> HANDLE {
        let Some((vtable, ctx)) = ACTIVE_MOCK.with(Cell::get) else {
            panic!("GetCurrentProcess invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_os` keeps `ctx` pointing to a live unmoved `M`.
        unsafe { (vtable.get_current_process)(ctx) }
    }

    pub(super) unsafe fn dispatch_open_process_token(
        process: HANDLE,
        desired_access: TOKEN_ACCESS_MASK,
        token_out: *mut HANDLE,
    ) -> BOOL {
        assert!(
            !token_out.is_null() && token_out.is_aligned(),
            "OpenProcessToken test dispatch received invalid token_out pointer"
        );
        let Some((vtable, ctx)) = ACTIVE_MOCK.with(Cell::get) else {
            panic!("OpenProcessToken invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_os` keeps `ctx` pointing to a live unmoved `M`.
        unsafe { (vtable.open_process_token)(ctx, process, desired_access, token_out) }
    }

    pub(super) unsafe fn dispatch_get_token_information(
        token: HANDLE,
        info_class: TOKEN_INFORMATION_CLASS,
        info_out: *mut c_void,
        info_size: u32,
        return_length: *mut u32,
    ) -> BOOL {
        assert!(
            !return_length.is_null() && return_length.is_aligned(),
            "GetTokenInformation test dispatch received invalid return_length pointer"
        );
        if info_size > 0 {
            assert!(
                !info_out.is_null() && info_out.cast::<u64>().is_aligned(),
                "GetTokenInformation test dispatch received null or unaligned output buffer"
            );
        }
        let Some((vtable, ctx)) = ACTIVE_MOCK.with(Cell::get) else {
            panic!("GetTokenInformation invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_os` keeps `ctx` pointing to a live unmoved `M`.
        unsafe {
            (vtable.get_token_information)(
                ctx,
                token,
                info_class,
                info_out,
                info_size,
                return_length,
            )
        }
    }

    pub(super) unsafe fn dispatch_get_sid_sub_authority_count(sid: PSID) -> *mut u8 {
        let Some((vtable, ctx)) = ACTIVE_MOCK.with(Cell::get) else {
            panic!("GetSidSubAuthorityCount invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_os` keeps `ctx` pointing to a live unmoved `M`.
        unsafe { (vtable.get_sid_sub_authority_count)(ctx, sid) }
    }

    pub(super) unsafe fn dispatch_get_sid_sub_authority(sid: PSID, sub_authority: u32) -> *mut u32 {
        let Some((vtable, ctx)) = ACTIVE_MOCK.with(Cell::get) else {
            panic!("GetSidSubAuthority invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_os` keeps `ctx` pointing to a live unmoved `M`.
        unsafe { (vtable.get_sid_sub_authority)(ctx, sid, sub_authority) }
    }

    pub(super) unsafe fn dispatch_close_handle(handle: HANDLE) -> BOOL {
        let Some((vtable, ctx)) = ACTIVE_MOCK.with(Cell::get) else {
            panic!("CloseHandle invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_os` keeps `ctx` pointing to a live unmoved `M`.
        unsafe { (vtable.close_handle)(ctx, handle) }
    }

    pub(super) fn try_capture_err(args: fmt::Arguments<'_>) -> bool {
        let Some((call, ctx)) = ACTIVE_ERR_SINK.with(Cell::get) else {
            return false;
        };
        let mut rendered = String::new();
        if fmt::write(&mut rendered, args).is_err() {
            return true;
        }
        // SAFETY: `with_err_sink` keeps `ctx` pointing to a live unmoved `F`.
        unsafe { call(ctx, rendered) };
        true
    }

    /// Returns the opaque context address of the currently installed query OS mock handler,
    /// or `None` if no mock is active. Pure slot observation; never dereferences the context.
    pub(super) fn active_mock_os_ctx_addr() -> Option<usize> {
        ACTIVE_MOCK.with(|slot| slot.get().map(|(_, ctx)| ctx.addr()))
    }

    /// Returns the opaque context address of the currently installed failure-diagnostic sink,
    /// or `None` if no sink is active. Pure slot observation; never dereferences the context.
    pub(super) fn active_err_sink_ctx_addr() -> Option<usize> {
        ACTIVE_ERR_SINK.with(|slot| slot.get().map(|(_, ctx)| ctx.addr()))
    }

    /// Returns `true` if a thread-local query OS mock handler is currently installed.
    pub(super) fn has_active_mock_os() -> bool {
        active_mock_os_ctx_addr().is_some()
    }

    /// Returns `true` if a thread-local failure-diagnostic sink is currently installed.
    pub(super) fn has_active_err_sink() -> bool {
        active_err_sink_ctx_addr().is_some()
    }

    struct MockResetGuard(Option<(MockVTable, *const ())>);

    impl Drop for MockResetGuard {
        fn drop(&mut self) {
            ACTIVE_MOCK.with(|slot| slot.set(self.0));
        }
    }

    struct ErrSinkResetGuard(Option<(RawErrSinkFn, *const ())>);

    impl Drop for ErrSinkResetGuard {
        fn drop(&mut self) {
            ACTIVE_ERR_SINK.with(|slot| slot.set(self.0));
        }
    }

    pub(crate) fn with_mock_os<M: QueryOsMock, R>(mock: M, body: impl FnOnce() -> R) -> R {
        unsafe fn call_nt_query<M: QueryOsMock>(
            ctx: *const (),
            info_class: u32,
            info_out: *mut c_void,
            info_size: u32,
            returned_size: *mut u32,
        ) -> i32 {
            // SAFETY: `ctx` points to live unmoved `mock` until `_guard` drops.
            let m = unsafe { &*ctx.cast::<M>() };
            // SAFETY: Forwarded pointer preconditions checked by `dispatch_query_system_information`.
            unsafe { m.nt_query_system_information(info_class, info_out, info_size, returned_size) }
        }

        unsafe fn call_get_current_process<M: QueryOsMock>(ctx: *const ()) -> HANDLE {
            // SAFETY: `ctx` points to live unmoved `mock` until `_guard` drops.
            let m = unsafe { &*ctx.cast::<M>() };
            m.get_current_process()
        }

        unsafe fn call_open_process_token<M: QueryOsMock>(
            ctx: *const (),
            process: HANDLE,
            desired_access: TOKEN_ACCESS_MASK,
            token_out: *mut HANDLE,
        ) -> BOOL {
            // SAFETY: `ctx` points to live unmoved `mock` until `_guard` drops.
            let m = unsafe { &*ctx.cast::<M>() };
            // SAFETY: Forwarded pointer preconditions checked by `dispatch_open_process_token`.
            unsafe { m.open_process_token(process, desired_access, token_out) }
        }

        unsafe fn call_get_token_information<M: QueryOsMock>(
            ctx: *const (),
            token: HANDLE,
            info_class: TOKEN_INFORMATION_CLASS,
            info_out: *mut c_void,
            info_size: u32,
            return_length: *mut u32,
        ) -> BOOL {
            // SAFETY: `ctx` points to live unmoved `mock` until `_guard` drops.
            let m = unsafe { &*ctx.cast::<M>() };
            // SAFETY: Forwarded pointer preconditions checked by `dispatch_get_token_information`.
            unsafe {
                m.get_token_information(token, info_class, info_out, info_size, return_length)
            }
        }

        unsafe fn call_get_sid_count<M: QueryOsMock>(ctx: *const (), sid: PSID) -> *mut u8 {
            // SAFETY: `ctx` points to live unmoved `mock` until `_guard` drops.
            let m = unsafe { &*ctx.cast::<M>() };
            // SAFETY: Forwarded from `report_query_failure` with live `label_words`.
            unsafe { m.get_sid_sub_authority_count(sid) }
        }

        unsafe fn call_get_sid_sub<M: QueryOsMock>(
            ctx: *const (),
            sid: PSID,
            sub_authority: u32,
        ) -> *mut u32 {
            // SAFETY: `ctx` points to live unmoved `mock` until `_guard` drops.
            let m = unsafe { &*ctx.cast::<M>() };
            // SAFETY: Forwarded from `report_query_failure` with live `label_words`.
            unsafe { m.get_sid_sub_authority(sid, sub_authority) }
        }

        unsafe fn call_close_handle<M: QueryOsMock>(ctx: *const (), handle: HANDLE) -> BOOL {
            // SAFETY: `ctx` points to live unmoved `mock` until `_guard` drops.
            let m = unsafe { &*ctx.cast::<M>() };
            // SAFETY: Forwarded from `OwnedTokenHandle::drop`.
            unsafe { m.close_handle(handle) }
        }

        let vtable = MockVTable {
            nt_query_system_information: call_nt_query::<M>,
            get_current_process: call_get_current_process::<M>,
            open_process_token: call_open_process_token::<M>,
            get_token_information: call_get_token_information::<M>,
            get_sid_sub_authority_count: call_get_sid_count::<M>,
            get_sid_sub_authority: call_get_sid_sub::<M>,
            close_handle: call_close_handle::<M>,
        };
        let mock = mock;
        let ctx = (&raw const mock).cast::<()>();
        let prev = ACTIVE_MOCK.with(|slot| slot.replace(Some((vtable, ctx))));
        let _guard = MockResetGuard(prev);
        body()
    }

    pub(crate) fn with_err_sink<F, R>(sink: F, body: impl FnOnce() -> R) -> R
    where
        F: Fn(String),
    {
        unsafe fn trampoline<F: Fn(String)>(ctx: *const (), msg: String) {
            // SAFETY: `ctx` points to live unmoved `sink` until `_guard` drops.
            let f = unsafe { &*ctx.cast::<F>() };
            f(msg);
        }

        let sink = sink;
        let ctx = (&raw const sink).cast::<()>();
        let prev = ACTIVE_ERR_SINK.with(|slot| slot.replace(Some((trampoline::<F>, ctx))));
        let _guard = ErrSinkResetGuard(prev);
        body()
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use core::ffi::c_void;
    use core::mem::{align_of, offset_of, size_of};
    use std::any::Any;
    use std::collections::VecDeque;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        PSID, SID_AND_ATTRIBUTES, TOKEN_ACCESS_MASK, TOKEN_INFORMATION_CLASS,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
    };
    use windows_sys::core::BOOL;

    use super::test_seam::{
        QueryOsMock, active_err_sink_ctx_addr, active_mock_os_ctx_addr, has_active_err_sink,
        has_active_mock_os, with_err_sink, with_mock_os,
    };
    use super::{
        KernelVaShadowInfo, MAXIMUM_QUERY_BYTES, QueryBuffer, SECURITY_MANDATORY_MEDIUM_RID,
        STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
        SYSTEM_KERNEL_VA_SHADOW_INFORMATION_CLASS, SYSTEM_MODULE_INFORMATION_CLASS,
        compute_next_retry_size, query_kva_shadow_enabled, query_kva_shadow_info,
        query_system_information,
    };

    const LOW_INTEGRITY_ADVICE: &str = "Low Integrity blocks kernel-module enumeration even with administrator privileges. Launch the deployed debugger from %LOCALAPPDATA%\\hyper-v\\bin.";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct QueryCallRecord {
        info_class: u32,
        out_is_null: bool,
        info_size: u32,
        initial_returned: u32,
    }

    struct QueryStep {
        status: i32,
        returned_size: u32,
        fill_bytes: Vec<u8>,
        verify_zeroed: bool,
        scribble_byte: Option<u8>,
    }

    impl QueryStep {
        fn probe(status: i32, returned_size: u32) -> Self {
            Self {
                status,
                returned_size,
                fill_bytes: Vec::new(),
                verify_zeroed: false,
                scribble_byte: None,
            }
        }

        fn fill(status: i32, returned_size: u32, fill_bytes: Vec<u8>) -> Self {
            Self {
                status,
                returned_size,
                fill_bytes,
                verify_zeroed: true,
                scribble_byte: None,
            }
        }

        fn fill_spot_zeroed(status: i32, returned_size: u32, fill_bytes: Vec<u8>) -> Self {
            Self {
                status,
                returned_size,
                fill_bytes,
                verify_zeroed: false,
                scribble_byte: None,
            }
        }
    }

    struct ScriptedQueryMock<'a> {
        steps: RefCell<VecDeque<QueryStep>>,
        calls: &'a RefCell<Vec<QueryCallRecord>>,
    }

    impl<'a> ScriptedQueryMock<'a> {
        fn new(
            steps: impl IntoIterator<Item = QueryStep>,
            calls: &'a RefCell<Vec<QueryCallRecord>>,
        ) -> Self {
            Self {
                steps: RefCell::new(steps.into_iter().collect()),
                calls,
            }
        }
    }

    impl QueryOsMock for ScriptedQueryMock<'_> {
        unsafe fn nt_query_system_information(
            &self,
            info_class: u32,
            info_out: *mut c_void,
            info_size: u32,
            returned_size: *mut u32,
        ) -> i32 {
            // SAFETY: `returned_size` was validated non-null and aligned by `test_seam`.
            let initial_returned = unsafe { returned_size.read() };
            self.calls.borrow_mut().push(QueryCallRecord {
                info_class,
                out_is_null: info_out.is_null(),
                info_size,
                initial_returned,
            });

            let step = self
                .steps
                .borrow_mut()
                .pop_front()
                .expect("unexpected extra NtQuerySystemInformation call");

            if info_size > 0 {
                // SAFETY: `info_out` is 8-byte aligned and owns at least `info_size` initialized bytes.
                let out_slice = unsafe {
                    core::slice::from_raw_parts_mut(info_out.cast::<u8>(), info_size as usize)
                };
                if step.verify_zeroed {
                    assert!(
                        out_slice.iter().all(|&b| b == 0),
                        "fill buffer must be freshly zero-initialized on every attempt"
                    );
                } else {
                    // Spot-check start and end bytes for large-cap allocations without scanning 64 MiB.
                    assert_eq!(out_slice[0], 0);
                    assert_eq!(out_slice[out_slice.len() - 1], 0);
                }
                if let Some(fill_byte) = step.scribble_byte {
                    out_slice.fill(fill_byte);
                }
                if !step.fill_bytes.is_empty() {
                    assert!(step.fill_bytes.len() <= out_slice.len());
                    out_slice[..step.fill_bytes.len()].copy_from_slice(&step.fill_bytes);
                }
            } else {
                assert!(info_out.is_null());
            }

            // SAFETY: `returned_size` is valid and exclusively writable for this call.
            unsafe {
                returned_size.write(step.returned_size);
            }
            step.status
        }
    }

    #[repr(C)]
    struct SyntheticSid {
        revision: u8,
        sub_authority_count: u8,
        identifier_authority: [u8; 6],
        sub_authorities: [u32; 4],
    }

    const _: () = assert!(size_of::<SyntheticSid>() == 24);
    const _: () = assert!(align_of::<SyntheticSid>() == 4);
    const _: () = assert!(
        offset_of!(TOKEN_MANDATORY_LABEL, Label) + offset_of!(SID_AND_ATTRIBUTES, Sid) == 0
    );

    /// Heap-backed `SyntheticSid` with stable raw provenance through the full lifetime
    /// of `TokenDiagnosticMock`, used when an advertised `GetTokenInformation` buffer is
    /// smaller than `size_of::<TOKEN_MANDATORY_LABEL>() + size_of::<SyntheticSid>()` (`40`).
    struct OwnedExternalSid(*mut SyntheticSid);

    impl OwnedExternalSid {
        fn new(sub_authorities: &[u32]) -> Self {
            assert!(sub_authorities.len() <= 4);
            let mut subs = [0u32; 4];
            subs[..sub_authorities.len()].copy_from_slice(sub_authorities);
            let sid = SyntheticSid {
                revision: 1,
                sub_authority_count: sub_authorities.len() as u8,
                identifier_authority: [0, 0, 0, 0, 0, 16],
                sub_authorities: subs,
            };
            Self(Box::into_raw(Box::new(sid)))
        }

        fn as_psid(&self) -> PSID {
            self.0.cast::<c_void>()
        }
    }

    impl Drop for OwnedExternalSid {
        fn drop(&mut self) {
            // SAFETY: `self.0` was created by `Box::into_raw(Box::new(...))` in `Self::new`,
            // is uniquely owned by `self`, and `MockResetGuard` drops before `TokenDiagnosticMock`
            // so no active callback or `label_words` read can dereference it afterward.
            unsafe {
                drop(Box::from_raw(self.0));
            }
        }
    }

    #[derive(Clone, Copy)]
    enum TokenBehavior {
        OpenFails {
            scribble_bogus_handle: bool,
        },
        OpenReturnsNullHandle,
        ProbeReturnsZero,
        FillFails,
        FillReturnsShortBuffer {
            reported_size: u32,
            filled_len: u32,
        },
        FillReturnsOverlongFilledLen {
            reported_size: u32,
            filled_len: u32,
        },
        FillWritesNullSid,
        SidCountReturnsNull,
        SidSubAuthorityReturnsNull,
        ValidSid {
            sub_authorities: &'static [u32],
        },
        ValidSidSized {
            reported_size: u32,
            filled_len: u32,
            sub_authorities: &'static [u32],
        },
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PanicStage {
        None,
        FirstGetTokenInfo,
        SecondGetTokenInfo,
        GetSidSubAuthorityCount,
        GetSidSubAuthority,
    }

    struct TokenDiagnosticMock<'a> {
        query_steps: RefCell<VecDeque<QueryStep>>,
        events: &'a RefCell<Vec<&'static str>>,
        closed_handles: &'a RefCell<Vec<usize>>,
        pseudo_process_handle: HANDLE,
        acquired_token_handle: HANDLE,
        behavior: TokenBehavior,
        panic_stage: PanicStage,
        get_token_calls: RefCell<usize>,
        external_sid: OwnedExternalSid,
    }

    impl<'a> TokenDiagnosticMock<'a> {
        fn new(
            query_steps: impl IntoIterator<Item = QueryStep>,
            events: &'a RefCell<Vec<&'static str>>,
            closed_handles: &'a RefCell<Vec<usize>>,
            behavior: TokenBehavior,
            panic_stage: PanicStage,
        ) -> Self {
            let external_subs: &[u32] = match behavior {
                TokenBehavior::ValidSid { sub_authorities }
                | TokenBehavior::ValidSidSized {
                    sub_authorities, ..
                } => sub_authorities,
                _ => &[0x1000],
            };
            Self {
                query_steps: RefCell::new(query_steps.into_iter().collect()),
                events,
                closed_handles,
                // Standard Windows current-process pseudo-handle (-1).
                pseudo_process_handle: core::ptr::without_provenance_mut(usize::MAX),
                acquired_token_handle: core::ptr::without_provenance_mut(0x1234),
                behavior,
                panic_stage,
                get_token_calls: RefCell::new(0),
                external_sid: OwnedExternalSid::new(external_subs),
            }
        }

        /// Populates a viable `TOKEN_MANDATORY_LABEL` / `PSID` strictly within the
        /// caller's advertised writable extent `info_size` (never writing past `info_size`).
        ///
        /// # Safety
        /// `info_out` must be 8-byte aligned and point to at least `info_size` writable bytes.
        unsafe fn write_viable_label(
            &self,
            info_out: *mut c_void,
            info_size: u32,
            sub_authorities: &[u32],
        ) {
            let valid_label_size =
                (size_of::<TOKEN_MANDATORY_LABEL>() + size_of::<SyntheticSid>()) as u32;
            if info_size >= valid_label_size {
                assert!(sub_authorities.len() <= 4);
                let mut subs = [0u32; 4];
                subs[..sub_authorities.len()].copy_from_slice(sub_authorities);

                let sid_val = SyntheticSid {
                    revision: 1,
                    sub_authority_count: sub_authorities.len() as u8,
                    identifier_authority: [0, 0, 0, 0, 0, 16],
                    sub_authorities: subs,
                };
                // Embed `SyntheticSid` immediately after `TOKEN_MANDATORY_LABEL` inside
                // the caller's live buffer, preserving exact Windows layout and provenance.
                // SAFETY: `info_out` is 8-byte aligned and holds at least `16 + 24 = 40` writable bytes.
                unsafe {
                    let sid_ptr = info_out
                        .cast::<u8>()
                        .add(size_of::<TOKEN_MANDATORY_LABEL>());
                    sid_ptr.cast::<SyntheticSid>().write(sid_val);
                    let label = TOKEN_MANDATORY_LABEL {
                        Label: SID_AND_ATTRIBUTES {
                            Sid: sid_ptr.cast::<c_void>(),
                            Attributes: 0x20,
                        },
                    };
                    info_out.cast::<TOKEN_MANDATORY_LABEL>().write(label);
                }
            } else if info_size >= size_of::<TOKEN_MANDATORY_LABEL>() as u32 {
                let label = TOKEN_MANDATORY_LABEL {
                    Label: SID_AND_ATTRIBUTES {
                        Sid: self.external_sid.as_psid(),
                        Attributes: 0x20,
                    },
                };
                // SAFETY: `info_out` is 8-byte aligned and holds at least 16 writable bytes;
                // `self.external_sid` stays live and unmoved until `TokenDiagnosticMock` drops.
                unsafe {
                    info_out.cast::<TOKEN_MANDATORY_LABEL>().write(label);
                }
            } else if info_size >= size_of::<PSID>() as u32 {
                // Small advertised request (`8 <= info_size < 16`): write only the 8-byte
                // `Sid` pointer at offset 0 (never writing beyond `info_size`).
                // SAFETY: `info_out` is 8-byte aligned with at least `size_of::<PSID>()` (`8`)
                // writable bytes, and `Label.Sid` is at offset 0 of `TOKEN_MANDATORY_LABEL`.
                unsafe {
                    info_out.cast::<PSID>().write(self.external_sid.as_psid());
                }
            }
        }
    }

    impl QueryOsMock for TokenDiagnosticMock<'_> {
        unsafe fn nt_query_system_information(
            &self,
            _info_class: u32,
            info_out: *mut c_void,
            info_size: u32,
            returned_size: *mut u32,
        ) -> i32 {
            self.events.borrow_mut().push("nt_query");
            let step = self
                .query_steps
                .borrow_mut()
                .pop_front()
                .expect("unexpected extra NtQuerySystemInformation call");
            if info_size > 0 {
                assert!(!info_out.is_null());
            }
            // SAFETY: `returned_size` is valid and aligned.
            unsafe {
                returned_size.write(step.returned_size);
            }
            step.status
        }

        fn get_current_process(&self) -> HANDLE {
            self.events.borrow_mut().push("get_current_process");
            self.pseudo_process_handle
        }

        unsafe fn open_process_token(
            &self,
            process: HANDLE,
            desired_access: TOKEN_ACCESS_MASK,
            token_out: *mut HANDLE,
        ) -> BOOL {
            self.events.borrow_mut().push("open_process_token");
            assert_eq!(process, self.pseudo_process_handle);
            assert_eq!(desired_access, TOKEN_QUERY);
            // SAFETY: `token_out` is initialized to null before `OpenProcessToken`.
            let initial = unsafe { token_out.read() };
            assert!(initial.is_null());

            match self.behavior {
                TokenBehavior::OpenFails {
                    scribble_bogus_handle,
                } => {
                    if scribble_bogus_handle {
                        // SAFETY: `token_out` is writable for this call.
                        unsafe {
                            token_out.write(self.acquired_token_handle);
                        }
                    }
                    0
                }
                TokenBehavior::OpenReturnsNullHandle => 1,
                _ => {
                    // SAFETY: `token_out` is writable for this call.
                    unsafe {
                        token_out.write(self.acquired_token_handle);
                    }
                    1
                }
            }
        }

        unsafe fn get_token_information(
            &self,
            token: HANDLE,
            info_class: TOKEN_INFORMATION_CLASS,
            info_out: *mut c_void,
            info_size: u32,
            return_length: *mut u32,
        ) -> BOOL {
            assert_eq!(token, self.acquired_token_handle);
            assert_eq!(info_class, TokenIntegrityLevel);

            let call_idx = {
                let mut count = self.get_token_calls.borrow_mut();
                let current = *count;
                *count += 1;
                current
            };

            let valid_label_size =
                (size_of::<TOKEN_MANDATORY_LABEL>() + size_of::<SyntheticSid>()) as u32;

            if call_idx == 0 {
                self.events.borrow_mut().push("get_token_info_probe");
                assert!(info_out.is_null());
                assert_eq!(info_size, 0);
                // SAFETY: `return_length` is initialized to 0 before probe.
                assert_eq!(unsafe { return_length.read() }, 0);

                if self.panic_stage == PanicStage::FirstGetTokenInfo {
                    panic!("injected panic in first GetTokenInformation");
                }

                let reported = match self.behavior {
                    TokenBehavior::ProbeReturnsZero => 0,
                    TokenBehavior::FillReturnsShortBuffer { reported_size, .. }
                    | TokenBehavior::FillReturnsOverlongFilledLen { reported_size, .. }
                    | TokenBehavior::ValidSidSized { reported_size, .. } => reported_size,
                    _ => valid_label_size,
                };
                // SAFETY: `return_length` is valid and writable.
                unsafe {
                    return_length.write(reported);
                }
                0
            } else if call_idx == 1 {
                self.events.borrow_mut().push("get_token_info_fill");
                assert!(!info_out.is_null());
                assert!(info_size > 0);
                // SAFETY: `return_length` is initialized to `requested` (matching C++).
                assert_eq!(unsafe { return_length.read() }, info_size);

                if self.panic_stage == PanicStage::SecondGetTokenInfo {
                    panic!("injected panic in second GetTokenInformation");
                }

                match self.behavior {
                    TokenBehavior::FillFails => {
                        // Populate a complete viable label + SID and valid returned length
                        // before returning `0` so the `ok != 0` guard is genuinely exercised.
                        // SAFETY: `info_out` has `info_size == valid_label_size` writable bytes.
                        unsafe {
                            self.write_viable_label(info_out, info_size, &[0x1000]);
                            return_length.write(valid_label_size);
                        }
                        0
                    }
                    TokenBehavior::FillReturnsShortBuffer { filled_len, .. } => {
                        // Populate viable label/SID within advertised `info_size` before
                        // returning a short length so the length guard is not masked by a null SID.
                        // SAFETY: `write_viable_label` never writes beyond `info_size`.
                        unsafe {
                            self.write_viable_label(info_out, info_size, &[0x1000]);
                            return_length.write(filled_len);
                        }
                        1
                    }
                    TokenBehavior::FillReturnsOverlongFilledLen { filled_len, .. } => {
                        // Populate viable label/SID within advertised `info_size` before
                        // returning `filled_len > requested` so only the upper-bound guard rejects it.
                        // SAFETY: `write_viable_label` never writes beyond `info_size`.
                        unsafe {
                            self.write_viable_label(info_out, info_size, &[0x1000]);
                            return_length.write(filled_len);
                        }
                        1
                    }
                    TokenBehavior::FillWritesNullSid => {
                        let label = TOKEN_MANDATORY_LABEL {
                            Label: SID_AND_ATTRIBUTES {
                                Sid: core::ptr::null_mut(),
                                Attributes: 0x20,
                            },
                        };
                        // SAFETY: `info_out` is 8-byte aligned with `valid_label_size >= 16` bytes.
                        unsafe {
                            info_out.cast::<TOKEN_MANDATORY_LABEL>().write(label);
                            return_length.write(valid_label_size);
                        }
                        1
                    }
                    TokenBehavior::ValidSidSized {
                        filled_len,
                        sub_authorities,
                        ..
                    } => {
                        // SAFETY: `write_viable_label` never writes beyond `info_size`.
                        unsafe {
                            self.write_viable_label(info_out, info_size, sub_authorities);
                            return_length.write(filled_len);
                        }
                        1
                    }
                    TokenBehavior::SidCountReturnsNull
                    | TokenBehavior::SidSubAuthorityReturnsNull
                    | TokenBehavior::ValidSid { .. } => {
                        let sub_authorities = match self.behavior {
                            TokenBehavior::ValidSid { sub_authorities } => sub_authorities,
                            _ => &[0x1000],
                        };
                        // SAFETY: `info_out` is 8-byte aligned with `valid_label_size` writable bytes.
                        unsafe {
                            self.write_viable_label(info_out, info_size, sub_authorities);
                            return_length.write(valid_label_size);
                        }
                        1
                    }
                    TokenBehavior::OpenFails { .. }
                    | TokenBehavior::OpenReturnsNullHandle
                    | TokenBehavior::ProbeReturnsZero => {
                        panic!("second GetTokenInformation should not have been called");
                    }
                }
            } else {
                panic!("unexpected third GetTokenInformation call");
            }
        }

        unsafe fn get_sid_sub_authority_count(&self, sid: PSID) -> *mut u8 {
            self.events.borrow_mut().push("get_sid_count");
            if self.panic_stage == PanicStage::GetSidSubAuthorityCount {
                panic!("injected panic in GetSidSubAuthorityCount");
            }
            if matches!(self.behavior, TokenBehavior::SidCountReturnsNull) {
                return core::ptr::null_mut();
            }
            let sid_ptr = sid.cast::<SyntheticSid>();
            // Read header fields via raw pointers without creating references over the buffer.
            // SAFETY: `sid_ptr` points to the live `SyntheticSid` (either embedded inside
            // `label_words` or backed by `self.external_sid` which stays live until drop).
            unsafe {
                let rev = (&raw const (*sid_ptr).revision).read();
                let auth = (&raw const (*sid_ptr).identifier_authority).read();
                assert_eq!(rev, 1);
                assert_eq!(auth, [0, 0, 0, 0, 0, 16]);
                &raw mut (*sid_ptr).sub_authority_count
            }
        }

        unsafe fn get_sid_sub_authority(&self, sid: PSID, sub_authority: u32) -> *mut u32 {
            self.events.borrow_mut().push("get_sid_sub");
            if self.panic_stage == PanicStage::GetSidSubAuthority {
                panic!("injected panic in GetSidSubAuthority");
            }
            if matches!(self.behavior, TokenBehavior::SidSubAuthorityReturnsNull) {
                return core::ptr::null_mut();
            }
            let sid_ptr = sid.cast::<SyntheticSid>();
            // SAFETY: `sid_ptr` points to the live `SyntheticSid` (either embedded inside
            // `label_words` or backed by `self.external_sid` which stays live until drop).
            unsafe {
                let count = (&raw const (*sid_ptr).sub_authority_count).read();
                assert!(sub_authority < u32::from(count));
                (&raw mut (*sid_ptr).sub_authorities)
                    .cast::<u32>()
                    .add(sub_authority as usize)
            }
        }

        unsafe fn close_handle(&self, handle: HANDLE) -> BOOL {
            self.events.borrow_mut().push("close_handle");
            assert_ne!(
                handle, self.pseudo_process_handle,
                "process pseudo-handle must never be closed"
            );
            assert_eq!(handle, self.acquired_token_handle);
            self.closed_handles.borrow_mut().push(handle.addr());
            1
        }
    }

    fn panic_payload_str(payload: &(dyn Any + Send)) -> Option<&str> {
        if let Some(s) = payload.downcast_ref::<&'static str>() {
            Some(*s)
        } else if let Some(s) = payload.downcast_ref::<String>() {
            Some(s.as_str())
        } else {
            None
        }
    }

    #[test]
    fn abi_constants_query_buffer_invariants_and_native_transport_retention() {
        assert_eq!(SYSTEM_MODULE_INFORMATION_CLASS, 11);
        assert_eq!(MAXIMUM_QUERY_BYTES, 0x0400_0000);
        assert_eq!(SECURITY_MANDATORY_MEDIUM_RID, 0x2000);
        assert_eq!(TOKEN_QUERY, 8);
        assert_eq!(TokenIntegrityLevel, 25);
        assert_eq!(size_of::<SID_AND_ATTRIBUTES>(), 16);
        assert_eq!(align_of::<SID_AND_ATTRIBUTES>(), 8);
        assert_eq!(offset_of!(SID_AND_ATTRIBUTES, Sid), 0);
        assert_eq!(offset_of!(SID_AND_ATTRIBUTES, Attributes), 8);
        assert_eq!(size_of::<TOKEN_MANDATORY_LABEL>(), 16);
        assert_eq!(align_of::<TOKEN_MANDATORY_LABEL>(), 8);
        assert_eq!(offset_of!(TOKEN_MANDATORY_LABEL, Label), 0);

        let empty = QueryBuffer::empty();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert!(empty.as_bytes().is_empty());

        let zero_in_backing = QueryBuffer::from_aligned_words(vec![0xDEAD_BEEF_u64], 0)
            .expect("zero logical length within 8-byte backing must succeed");
        assert_eq!(zero_in_backing.len(), 0);
        assert!(zero_in_backing.is_empty());
        assert!(zero_in_backing.as_bytes().is_empty());

        let words = vec![0x0807_0605_0403_0201_u64, 0x100F_0E0D_0C0B_0A09_u64];
        for len in [1usize, 7, 8, 9, 16] {
            let qb = QueryBuffer::from_aligned_words(words.clone(), len)
                .expect("logical length within 16-byte backing must succeed");
            assert_eq!(qb.len(), len);
            assert!(!qb.is_empty());
            assert_eq!(qb.as_bytes().len(), len);
            assert!(qb.as_bytes().as_ptr().cast::<u64>().is_aligned());
            for (idx, &b) in qb.as_bytes().iter().enumerate() {
                assert_eq!(b, (idx as u8) + 1);
            }
        }
        assert!(QueryBuffer::from_aligned_words(words, 17).is_none());
        assert!(QueryBuffer::from_aligned_words(vec![0u64; 38], 303).is_some());
        assert!(QueryBuffer::from_aligned_words(vec![0u64; 38], 304).is_some());
        assert!(QueryBuffer::from_aligned_words(vec![0u64; 38], 305).is_none());

        // Retain the typed native transport entries and wrappers for native codegen
        // without ever invoking `ntdll`, `kernel32`, or `advapi32`. Convert signature-
        // pinned function pointers to opaque `*const ()` before `black_box` and null
        // checking (no lint suppression). Semantic checks above remain active under Miri.
        #[cfg(not(miri))]
        {
            let raw_nt_query: unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32 =
                super::NtQuerySystemInformation;
            let raw_get_current_process: unsafe extern "system" fn() -> HANDLE =
                super::GetCurrentProcess;
            let raw_open_process_token: unsafe extern "system" fn(
                HANDLE,
                TOKEN_ACCESS_MASK,
                *mut HANDLE,
            ) -> BOOL = super::OpenProcessToken;
            let raw_get_token_info: unsafe extern "system" fn(
                HANDLE,
                TOKEN_INFORMATION_CLASS,
                *mut c_void,
                u32,
                *mut u32,
            ) -> BOOL = super::GetTokenInformation;
            let raw_get_sid_count: unsafe extern "system" fn(PSID) -> *mut u8 =
                super::GetSidSubAuthorityCount;
            let raw_get_sid_sub: unsafe extern "system" fn(PSID, u32) -> *mut u32 =
                super::GetSidSubAuthority;
            let raw_close_handle: unsafe extern "system" fn(HANDLE) -> BOOL = super::CloseHandle;

            let native_query: unsafe fn(u32, *mut c_void, u32, *mut u32) -> i32 =
                super::native_query_system_information;
            let native_proc: unsafe fn() -> HANDLE = super::native_get_current_process;
            let native_open: unsafe fn(HANDLE, TOKEN_ACCESS_MASK, *mut HANDLE) -> BOOL =
                super::native_open_process_token;
            let native_tok_info: unsafe fn(
                HANDLE,
                TOKEN_INFORMATION_CLASS,
                *mut c_void,
                u32,
                *mut u32,
            ) -> BOOL = super::native_get_token_information;
            let native_sid_count: unsafe fn(PSID) -> *mut u8 =
                super::native_get_sid_sub_authority_count;
            let native_sid_sub: unsafe fn(PSID, u32) -> *mut u32 =
                super::native_get_sid_sub_authority;
            let native_close: unsafe fn(HANDLE) -> BOOL = super::native_close_handle;

            let retained: [*const (); 14] = [
                raw_nt_query as *const (),
                raw_get_current_process as *const (),
                raw_open_process_token as *const (),
                raw_get_token_info as *const (),
                raw_get_sid_count as *const (),
                raw_get_sid_sub as *const (),
                raw_close_handle as *const (),
                native_query as *const (),
                native_proc as *const (),
                native_open as *const (),
                native_tok_info as *const (),
                native_sid_count as *const (),
                native_sid_sub as *const (),
                native_close as *const (),
            ];
            for ptr in retained {
                let opaque = core::hint::black_box(ptr);
                assert!(!opaque.is_null());
            }
        }
    }

    #[test]
    fn fail_closed_without_active_mock_handler() {
        let res = catch_unwind(|| query_system_information(SYSTEM_MODULE_INFORMATION_CLASS));
        let err = res.expect_err("query without mock handler must fail closed");
        assert_eq!(
            panic_payload_str(err.as_ref()),
            Some("NtQuerySystemInformation invoked in test without an active mock handler")
        );
    }

    #[test]
    fn probe_size_bounds_and_status_independence() {
        // Invalid probe sizes (zero and over 64 MiB cap) report exact probe status/size and do not fill.
        let invalid_probes: [(u32, i32, u32, &str); 4] = [
            (
                0,
                0,
                0,
                "NtQuerySystemInformation(0) failed: NTSTATUS=0x00000000 required_bytes=0",
            ),
            (
                11,
                STATUS_INFO_LENGTH_MISMATCH as i32,
                0,
                "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000004 required_bytes=0",
            ),
            (
                11,
                STATUS_INFO_LENGTH_MISMATCH as i32,
                MAXIMUM_QUERY_BYTES + 1,
                "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000004 required_bytes=67108865",
            ),
            (
                42,
                0xDEAD_BEEF_u32 as i32,
                u32::MAX,
                "NtQuerySystemInformation(42) failed: NTSTATUS=0xdeadbeef required_bytes=4294967295",
            ),
        ];

        for (info_class, probe_status, probe_size, expected_log) in invalid_probes {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new([QueryStep::probe(probe_status, probe_size)], &calls);
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(info_class)),
            );
            assert!(out.is_empty());
            assert_eq!(
                *calls.borrow(),
                vec![QueryCallRecord {
                    info_class,
                    out_is_null: true,
                    info_size: 0,
                    initial_returned: 0,
                }]
            );
            assert_eq!(*logs.borrow(), vec![expected_log.to_owned()]);
        }

        // Valid nonzero probe size <= 64 MiB proceeds regardless of probe status (success or failure).
        let probe_statuses: [i32; 6] = [
            0,
            0x4000_0000,
            STATUS_INFO_LENGTH_MISMATCH as i32,
            STATUS_BUFFER_TOO_SMALL as i32,
            STATUS_ACCESS_DENIED as i32,
            0xC000_0001_u32 as i32,
        ];
        let payload: Vec<u8> = (1u8..=24u8).collect();
        for probe_status in probe_statuses {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(probe_status, 24),
                    QueryStep::fill(0, 24, payload.clone()),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert_eq!(out.as_bytes(), payload.as_slice());
            assert_eq!(
                *calls.borrow(),
                vec![
                    QueryCallRecord {
                        info_class: 11,
                        out_is_null: true,
                        info_size: 0,
                        initial_returned: 0,
                    },
                    QueryCallRecord {
                        info_class: 11,
                        out_is_null: false,
                        info_size: 24,
                        initial_returned: 0,
                    },
                ]
            );
            assert!(logs.borrow().is_empty());
        }

        // Probe cap-equality positive control: exact 64 MiB proceeds to fill.
        let calls = RefCell::new(Vec::new());
        let logs = RefCell::new(Vec::new());
        let cap_payload = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mock = ScriptedQueryMock::new(
            [
                QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, MAXIMUM_QUERY_BYTES),
                QueryStep::fill_spot_zeroed(0, 8, cap_payload.clone()),
            ],
            &calls,
        );
        let out = with_err_sink(
            |m| logs.borrow_mut().push(m),
            || with_mock_os(mock, || query_system_information(11)),
        );
        assert_eq!(out.len(), 8);
        assert_eq!(out.as_bytes(), cap_payload.as_slice());
        assert_eq!(calls.borrow().len(), 2);
        assert_eq!(calls.borrow()[1].info_size, MAXIMUM_QUERY_BYTES);
        assert!(logs.borrow().is_empty());
    }

    #[test]
    fn fill_status_classification_fresh_buffers_and_exact_logical_lengths() {
        // Signed fill success includes zero and positive informational statuses.
        for success_status in [0i32, 1, 0x4000_0000, i32::MAX] {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let payload = vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 5),
                    QueryStep::fill(success_status, 5, payload.clone()),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(7)),
            );
            assert_eq!(out.as_bytes(), payload.as_slice());
            assert!(logs.borrow().is_empty());
        }

        // Negative non-retry fill statuses fail immediately without retrying.
        let non_retry_failures: [(i32, u32, &str); 3] = [
            (
                0x8000_0000_u32 as i32,
                12,
                "NtQuerySystemInformation(7) failed: NTSTATUS=0x80000000 required_bytes=12",
            ),
            (
                0xC000_0001_u32 as i32,
                0,
                "NtQuerySystemInformation(7) failed: NTSTATUS=0xc0000001 required_bytes=0",
            ),
            (
                -1,
                99,
                "NtQuerySystemInformation(7) failed: NTSTATUS=0xffffffff required_bytes=99",
            ),
        ];
        for (status, required, expected_log) in non_retry_failures {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                    QueryStep::fill(status, required, Vec::new()),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(7)),
            );
            assert!(out.is_empty());
            assert_eq!(calls.borrow().len(), 2);
            assert_eq!(*logs.borrow(), vec![expected_log.to_owned()]);
        }

        // Exact success lengths using non-word-aligned requested=11 (16-byte rounded backing):
        // required=0 keeps requested (11); required in {1, 7, 8, 9, 11} exposes exact bytes;
        // required=12 (requested+1, still inside 16-byte backing) MUST be rejected.
        let full_11: Vec<u8> = (0x10u8..0x1Bu8).collect();
        for (required, expected_len) in [(0u32, 11usize), (1, 1), (7, 7), (8, 8), (9, 9), (11, 11)]
        {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 11),
                    QueryStep::fill(0, required, full_11.clone()),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert_eq!(out.len(), expected_len);
            assert!(!out.is_empty());
            assert_eq!(out.as_bytes(), &full_11[..expected_len]);
            assert!(logs.borrow().is_empty());
        }

        for (requested, over_required) in [(11u32, 12u32), (1, 2), (9, 10)] {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, requested),
                    QueryStep::fill(0, over_required, vec![0x55; requested as usize]),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(out.len(), 0);
            assert!(out.as_bytes().is_empty());
            assert_eq!(
                *logs.borrow(),
                vec!["NtQuerySystemInformation(11) returned an invalid output length".to_owned()]
            );
        }

        // Non-11 class controls for invalid-output-length diagnostics (guards against hardcoded 11).
        for (info_class, requested, over_required, expected_log) in [
            (
                7u32,
                11u32,
                12u32,
                "NtQuerySystemInformation(7) returned an invalid output length",
            ),
            (
                42u32,
                9u32,
                10u32,
                "NtQuerySystemInformation(42) returned an invalid output length",
            ),
        ] {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, requested),
                    QueryStep::fill(0, over_required, vec![0x55; requested as usize]),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(info_class)),
            );
            assert!(out.is_empty());
            assert_eq!(out.len(), 0);
            assert!(out.as_bytes().is_empty());
            assert_eq!(calls.borrow().len(), 2);
            assert!(calls.borrow().iter().all(|c| c.info_class == info_class));
            assert_eq!(*logs.borrow(), vec![expected_log.to_owned()]);
        }

        // Fresh zero-initialized buffer and `required = 0` on every retry attempt.
        let calls = RefCell::new(Vec::new());
        let logs = RefCell::new(Vec::new());
        let mut attempt0 = QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 40, Vec::new());
        attempt0.scribble_byte = Some(0xA5);
        let mock = ScriptedQueryMock::new(
            [
                QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                attempt0,
                QueryStep::fill(0, 5, vec![1, 2, 3, 4, 5]),
            ],
            &calls,
        );
        let out = with_err_sink(
            |m| logs.borrow_mut().push(m),
            || with_mock_os(mock, || query_system_information(11)),
        );
        assert_eq!(out.as_bytes(), &[1, 2, 3, 4, 5]);
        assert_eq!(calls.borrow().len(), 3);
        assert_eq!(calls.borrow()[1].initial_returned, 0);
        assert_eq!(calls.borrow()[2].initial_returned, 0);
        assert_eq!(calls.borrow()[2].info_size, 40);
        assert!(logs.borrow().is_empty());
    }

    #[test]
    fn retry_growth_both_statuses_dominance_and_wide_cap_arithmetic() {
        // Direct wide-u64 cap and wrap checks (no 64 MiB allocation required).
        assert_eq!(
            compute_next_retry_size(16, MAXIMUM_QUERY_BYTES),
            Some(MAXIMUM_QUERY_BYTES)
        );
        assert_eq!(compute_next_retry_size(16, MAXIMUM_QUERY_BYTES + 1), None);
        assert_eq!(
            compute_next_retry_size(MAXIMUM_QUERY_BYTES / 2, 0),
            Some(MAXIMUM_QUERY_BYTES)
        );
        assert_eq!(
            compute_next_retry_size((MAXIMUM_QUERY_BYTES / 2) + 1, 0),
            None
        );
        // Would wrap to 2 in 32-bit multiplication; u64 widening rejects it.
        assert_eq!(compute_next_retry_size(0x8000_0001, 0), None);
        assert_eq!(compute_next_retry_size(u32::MAX, 0), None);

        // Independent required-size-dominant and doubling-dominant cases for BOTH retry statuses.
        let cases: [(u32, u32, u32, u32); 6] = [
            (STATUS_INFO_LENGTH_MISMATCH, 16, 80, 80),
            (STATUS_INFO_LENGTH_MISMATCH, 32, 40, 64),
            (STATUS_INFO_LENGTH_MISMATCH, 32, 0, 64),
            (STATUS_BUFFER_TOO_SMALL, 16, 100, 100),
            (STATUS_BUFFER_TOO_SMALL, 32, 48, 64),
            (STATUS_BUFFER_TOO_SMALL, 32, 0, 64),
        ];

        for (retry_code, initial_size, reported_req, expected_next) in cases {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, initial_size),
                    QueryStep::fill(retry_code as i32, reported_req, Vec::new()),
                    QueryStep::fill(0, 4, vec![0xDE, 0xAD, 0xBE, 0xEF]),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert_eq!(out.as_bytes(), &[0xDE, 0xAD, 0xBE, 0xEF]);
            assert_eq!(calls.borrow().len(), 3);
            assert_eq!(calls.borrow()[1].info_size, initial_size);
            assert_eq!(calls.borrow()[2].info_size, expected_next);
            assert!(logs.borrow().is_empty());
        }

        // Small request with oversized reported requirement rejects cap without allocating 64 MiB.
        for (retry_code, expected_hex) in [
            (STATUS_INFO_LENGTH_MISMATCH, "0xc0000004"),
            (STATUS_BUFFER_TOO_SMALL, "0xc0000023"),
        ] {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                    QueryStep::fill(retry_code as i32, MAXIMUM_QUERY_BYTES + 1, Vec::new()),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(calls.borrow().len(), 2);
            assert_eq!(
                *logs.borrow(),
                vec![format!(
                    "NtQuerySystemInformation(11) failed: NTSTATUS={expected_hex} required_bytes=67108865"
                )]
            );
        }
    }

    #[test]
    fn six_attempt_exhaustion_and_sixth_attempt_cap_ordering() {
        // Succeeding on the 6th fill call (7th total NtQuerySystemInformation call) succeeds.
        {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()), // 16 -> 32
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),     // 32 -> 64
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()), // 64 -> 128
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()), // 128 -> 256
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()), // 256 -> 512
                    QueryStep::fill(0, 3, vec![7, 8, 9]),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert_eq!(out.as_bytes(), &[7, 8, 9]);
            assert_eq!(calls.borrow().len(), 7);
            assert_eq!(calls.borrow()[6].info_size, 512);
            assert!(logs.borrow().is_empty());
        }

        // Failing all 6 fill calls with exact cap equality on the 6th attempt exits the loop
        // with NO 7th fill and emits the exact six-attempt exhaustion diagnostic.
        {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    // Exact cap equality on 6th fill: does not fail cap check, exits to exhaustion.
                    QueryStep::fill(
                        STATUS_BUFFER_TOO_SMALL as i32,
                        MAXIMUM_QUERY_BYTES,
                        Vec::new(),
                    ),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(calls.borrow().len(), 7);
            assert_eq!(
                *logs.borrow(),
                vec![
                    "NtQuerySystemInformation(11) kept changing size across six attempts"
                        .to_owned()
                ]
            );
        }

        // Primary ordering on the 6th failed fill: one byte over cap reports ordinary failure,
        // NOT the six-attempt exhaustion diagnostic, and never makes a 7th fill call.
        {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(
                        STATUS_BUFFER_TOO_SMALL as i32,
                        MAXIMUM_QUERY_BYTES + 1,
                        Vec::new(),
                    ),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(calls.borrow().len(), 7);
            assert_eq!(
                *logs.borrow(),
                vec![
                    "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000023 required_bytes=67108865"
                        .to_owned()
                ]
            );
        }

        // Non-11 class controls for six-attempt exhaustion (guards against hardcoded 11).
        for (info_class, expected_log) in [
            (
                7u32,
                "NtQuerySystemInformation(7) kept changing size across six attempts",
            ),
            (
                42u32,
                "NtQuerySystemInformation(42) kept changing size across six attempts",
            ),
        ] {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(
                        STATUS_BUFFER_TOO_SMALL as i32,
                        MAXIMUM_QUERY_BYTES,
                        Vec::new(),
                    ),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(info_class)),
            );
            assert!(out.is_empty());
            assert_eq!(calls.borrow().len(), 7);
            assert!(calls.borrow().iter().all(|c| c.info_class == info_class));
            assert_eq!(*logs.borrow(), vec![expected_log.to_owned()]);
        }

        // Non-11 class control for 6th-attempt cap-overflow ordering.
        {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 16),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_BUFFER_TOO_SMALL as i32, 0, Vec::new()),
                    QueryStep::fill(STATUS_INFO_LENGTH_MISMATCH as i32, 0, Vec::new()),
                    QueryStep::fill(
                        STATUS_BUFFER_TOO_SMALL as i32,
                        MAXIMUM_QUERY_BYTES + 1,
                        Vec::new(),
                    ),
                ],
                &calls,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(42)),
            );
            assert!(out.is_empty());
            assert_eq!(calls.borrow().len(), 7);
            assert!(calls.borrow().iter().all(|c| c.info_class == 42));
            assert_eq!(
                *logs.borrow(),
                vec![
                    "NtQuerySystemInformation(42) failed: NTSTATUS=0xc0000023 required_bytes=67108865"
                        .to_owned()
                ]
            );
        }
    }

    #[test]
    fn diagnostic_class_and_status_gating() {
        // Non-class-11 with ACCESS_DENIED and class-11 with non-ACCESS_DENIED MUST NOT invoke
        // token APIs (ScriptedQueryMock leaves token methods panicking by default).
        let gated_out: [(u32, i32, &str); 6] = [
            (
                0,
                STATUS_ACCESS_DENIED as i32,
                "NtQuerySystemInformation(0) failed: NTSTATUS=0xc0000022 required_bytes=0",
            ),
            (
                10,
                STATUS_ACCESS_DENIED as i32,
                "NtQuerySystemInformation(10) failed: NTSTATUS=0xc0000022 required_bytes=0",
            ),
            (
                12,
                STATUS_ACCESS_DENIED as i32,
                "NtQuerySystemInformation(12) failed: NTSTATUS=0xc0000022 required_bytes=0",
            ),
            (
                11,
                0xC000_0001_u32 as i32,
                "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000001 required_bytes=0",
            ),
            (
                11,
                0xC000_0005_u32 as i32,
                "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000005 required_bytes=0",
            ),
            (
                11,
                0x8000_0000_u32 as i32,
                "NtQuerySystemInformation(11) failed: NTSTATUS=0x80000000 required_bytes=0",
            ),
        ];

        for (info_class, status, expected_log) in gated_out {
            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = ScriptedQueryMock::new([QueryStep::probe(status, 0)], &calls);
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(info_class)),
            );
            assert!(out.is_empty());
            assert_eq!(*logs.borrow(), vec![expected_log.to_owned()]);
        }

        // Class 11 + ACCESS_DENIED on BOTH probe failure AND fill failure triggers token lookup.
        for on_fill in [false, true] {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let steps = if on_fill {
                vec![
                    QueryStep::probe(STATUS_INFO_LENGTH_MISMATCH as i32, 32),
                    QueryStep::fill(STATUS_ACCESS_DENIED as i32, 16, Vec::new()),
                ]
            } else {
                vec![QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)]
            };
            let mock = TokenDiagnosticMock::new(
                steps,
                &events,
                &closed,
                TokenBehavior::ValidSid {
                    sub_authorities: &[0x2000],
                },
                PanicStage::None,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(*closed.borrow(), vec![0x1234]);
            let expected_req = if on_fill { 16 } else { 0 };
            assert_eq!(
                *logs.borrow(),
                vec![
                    format!(
                        "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000022 required_bytes={expected_req}"
                    ),
                    "kernel-module query: process integrity RID=0x2000".to_owned(),
                ]
            );
        }
    }

    #[test]
    fn token_integrity_rid_boundaries_multi_subauthority_and_exact_messages() {
        let cases: [(&'static [u32], &'static str, bool); 6] = [
            (&[0x0], "0x0", true),
            (&[0x1000], "0x1000", true),
            // Last subauthority is selected; earlier subauthorities do not override it.
            (&[0x4000, 0x1fff], "0x1fff", true),
            // Exact medium boundary (0x2000) is NOT strictly less than 0x2000.
            (&[0x1000, 0x2000], "0x2000", false),
            (&[0x0, 0x1000, 0x3000], "0x3000", false),
            // Lowercase hex formatting check.
            (&[0xABCD], "0xabcd", false),
        ];

        for (subs, expected_rid_hex, expect_low_advice) in cases {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                TokenBehavior::ValidSid {
                    sub_authorities: subs,
                },
                PanicStage::None,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(*closed.borrow(), vec![0x1234]);
            assert_eq!(
                *events.borrow(),
                vec![
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "get_sid_sub",
                    "close_handle",
                ]
            );

            let mut expected_logs = vec![
                "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000022 required_bytes=0"
                    .to_owned(),
                format!("kernel-module query: process integrity RID={expected_rid_hex}"),
            ];
            if expect_low_advice {
                expected_logs.push(LOW_INTEGRITY_ADVICE.to_owned());
            }
            assert_eq!(*logs.borrow(), expected_logs);
        }
    }

    #[test]
    fn token_cleanup_on_early_returns_zero_sid_count_and_malformed_os_results() {
        let base_log =
            "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000022 required_bytes=0".to_owned();

        // Unacquired token (OpenProcessToken failure, even with scribbled handle, or null handle):
        // never calls GetTokenInformation or CloseHandle.
        for behavior in [
            TokenBehavior::OpenFails {
                scribble_bogus_handle: false,
            },
            TokenBehavior::OpenFails {
                scribble_bogus_handle: true,
            },
            TokenBehavior::OpenReturnsNullHandle,
        ] {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                behavior,
                PanicStage::None,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert!(closed.borrow().is_empty());
            assert_eq!(
                *events.borrow(),
                vec!["nt_query", "get_current_process", "open_process_token"]
            );
            assert_eq!(*logs.borrow(), vec![base_log.clone()]);
        }

        // Acquired token closed exactly once across every early-return / malformed boundary.
        // Guard coverage notes (each failing/short/overlong fill populates a viable SID within
        // the caller's advertised `info_size` so a zeroed null `Sid` cannot mask length/ok checks):
        // - `FillFails` isolates `ok != 0`.
        // - `FillReturnsShortBuffer { reported_size: 40, filled_len: 8 | 15 }` isolates
        //   `filled_len >= 16`.
        // - `FillReturnsOverlongFilledLen` for `40/41` and non-word-aligned `41/42` (rounded 48B
        //   backing) and `17/18` (rounded 24B backing) isolates `filled_len <= requested`.
        // - `FillReturnsShortBuffer` for `12/12`, `15/15`, and `8/8` exercises combined lower-bound
        //   rejection (`requested >= 16` is logically implied by `filled_len >= 16 && filled_len <= requested`,
        //   so no single case can fail on deleting only the redundant `requested >= 16` conjunct).
        let acquired_cases: [(TokenBehavior, &[&str]); 13] = [
            (
                TokenBehavior::ProbeReturnsZero,
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillFails,
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsShortBuffer {
                    reported_size: 12,
                    filled_len: 12,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsShortBuffer {
                    reported_size: 15,
                    filled_len: 15,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsShortBuffer {
                    reported_size: 8,
                    filled_len: 8,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsShortBuffer {
                    reported_size: 40,
                    filled_len: 8,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsShortBuffer {
                    reported_size: 40,
                    filled_len: 15,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsOverlongFilledLen {
                    reported_size: 40,
                    filled_len: 41,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsOverlongFilledLen {
                    reported_size: 41,
                    filled_len: 42,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillReturnsOverlongFilledLen {
                    reported_size: 17,
                    filled_len: 18,
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::FillWritesNullSid,
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::SidCountReturnsNull,
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "close_handle",
                ],
            ),
            (
                TokenBehavior::ValidSid {
                    sub_authorities: &[],
                },
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "close_handle",
                ],
            ),
        ];

        for (behavior, expected_events) in acquired_cases {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                behavior,
                PanicStage::None,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(*closed.borrow(), vec![0x1234]);
            assert_eq!(*events.borrow(), expected_events);
            assert_eq!(*logs.borrow(), vec![base_log.clone()]);
        }

        // Matching viable positive controls using the exact same embedded/external SID fixture
        // shapes at valid boundaries (`40/40`, `40/16`, non-word-aligned `41/41` and `17/17`,
        // and exact `size_of::<TOKEN_MANDATORY_LABEL>()` `16/16`): each MUST proceed through
        // SID inspection and emit both the Low Integrity RID and advice lines.
        for (reported_size, filled_len) in [(40u32, 40u32), (40, 16), (41, 41), (17, 17), (16, 16)]
        {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                TokenBehavior::ValidSidSized {
                    reported_size,
                    filled_len,
                    sub_authorities: &[0x1000],
                },
                PanicStage::None,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(*closed.borrow(), vec![0x1234]);
            assert_eq!(
                *events.borrow(),
                vec![
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "get_sid_sub",
                    "close_handle",
                ]
            );
            assert_eq!(
                *logs.borrow(),
                vec![
                    base_log.clone(),
                    "kernel-module query: process integrity RID=0x1000".to_owned(),
                    LOW_INTEGRITY_ADVICE.to_owned(),
                ]
            );
        }

        // Null `GetSidSubAuthority` also closes token once and emits no RID log.
        {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                TokenBehavior::SidSubAuthorityReturnsNull,
                PanicStage::None,
            );
            let out = with_err_sink(
                |m| logs.borrow_mut().push(m),
                || with_mock_os(mock, || query_system_information(11)),
            );
            assert!(out.is_empty());
            assert_eq!(*closed.borrow(), vec![0x1234]);
            assert_eq!(
                *events.borrow(),
                vec![
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "get_sid_sub",
                    "close_handle",
                ]
            );
            assert_eq!(*logs.borrow(), vec![base_log]);
        }
    }

    #[test]
    fn token_cleanup_on_panic_unwind_at_every_post_acquire_stage() {
        let base_log =
            "NtQuerySystemInformation(11) failed: NTSTATUS=0xc0000022 required_bytes=0".to_owned();

        let stage_cases: [(PanicStage, &str, &[&str]); 4] = [
            (
                PanicStage::FirstGetTokenInfo,
                "injected panic in first GetTokenInformation",
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "close_handle",
                ],
            ),
            (
                PanicStage::SecondGetTokenInfo,
                "injected panic in second GetTokenInformation",
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "close_handle",
                ],
            ),
            (
                PanicStage::GetSidSubAuthorityCount,
                "injected panic in GetSidSubAuthorityCount",
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "close_handle",
                ],
            ),
            (
                PanicStage::GetSidSubAuthority,
                "injected panic in GetSidSubAuthority",
                &[
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "get_sid_sub",
                    "close_handle",
                ],
            ),
        ];

        for (stage, expected_panic, expected_events) in stage_cases {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                TokenBehavior::ValidSid {
                    sub_authorities: &[0x1000],
                },
                stage,
            );
            let result = catch_unwind(AssertUnwindSafe(|| {
                with_err_sink(
                    |m| logs.borrow_mut().push(m),
                    || with_mock_os(mock, || query_system_information(11)),
                )
            }));
            assert!(result.is_err(), "injected panic should unwind");
            let err = result.unwrap_err();
            assert_eq!(
                panic_payload_str(err.as_ref()),
                Some(expected_panic),
                "unwind must preserve exact injected panic payload without cleanup masking"
            );
            assert_eq!(
                *closed.borrow(),
                vec![0x1234],
                "acquired token handle must be closed exactly once on unwind"
            );
            assert_eq!(*events.borrow(), expected_events);
            assert_eq!(*logs.borrow(), vec![base_log.clone()]);
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
        }

        // Panic originating from the diagnostic sink while emitting the integrity RID line.
        {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                TokenBehavior::ValidSid {
                    sub_authorities: &[0x1000],
                },
                PanicStage::None,
            );
            let result = catch_unwind(AssertUnwindSafe(|| {
                with_err_sink(
                    |msg| {
                        let is_rid = msg.starts_with("kernel-module query:");
                        logs.borrow_mut().push(msg);
                        if is_rid {
                            panic!("injected sink panic during RID logging");
                        }
                    },
                    || with_mock_os(mock, || query_system_information(11)),
                )
            }));
            assert!(result.is_err(), "sink panic should unwind");
            let err = result.unwrap_err();
            assert_eq!(
                panic_payload_str(err.as_ref()),
                Some("injected sink panic during RID logging")
            );
            assert_eq!(*closed.borrow(), vec![0x1234]);
            assert_eq!(
                *events.borrow(),
                vec![
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "get_sid_sub",
                    "close_handle",
                ]
            );
            assert_eq!(
                *logs.borrow(),
                vec![
                    base_log.clone(),
                    "kernel-module query: process integrity RID=0x1000".to_owned(),
                ]
            );
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
        }

        // Panic originating from the diagnostic sink while emitting the Low Integrity hint line.
        {
            let events = RefCell::new(Vec::new());
            let closed = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock = TokenDiagnosticMock::new(
                [QueryStep::probe(STATUS_ACCESS_DENIED as i32, 0)],
                &events,
                &closed,
                TokenBehavior::ValidSid {
                    sub_authorities: &[0x1000],
                },
                PanicStage::None,
            );
            let result = catch_unwind(AssertUnwindSafe(|| {
                with_err_sink(
                    |msg| {
                        let is_hint = msg == LOW_INTEGRITY_ADVICE;
                        logs.borrow_mut().push(msg);
                        if is_hint {
                            panic!("injected sink panic during low-integrity hint logging");
                        }
                    },
                    || with_mock_os(mock, || query_system_information(11)),
                )
            }));
            assert!(result.is_err(), "hint-line sink panic should unwind");
            let err = result.unwrap_err();
            assert_eq!(
                panic_payload_str(err.as_ref()),
                Some("injected sink panic during low-integrity hint logging")
            );
            assert_eq!(*closed.borrow(), vec![0x1234]);
            assert_eq!(
                *events.borrow(),
                vec![
                    "nt_query",
                    "get_current_process",
                    "open_process_token",
                    "get_token_info_probe",
                    "get_token_info_fill",
                    "get_sid_count",
                    "get_sid_sub",
                    "close_handle",
                ]
            );
            assert_eq!(
                *logs.borrow(),
                vec![
                    base_log,
                    "kernel-module query: process integrity RID=0x1000".to_owned(),
                    LOW_INTEGRITY_ADVICE.to_owned(),
                ]
            );
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
        }
    }

    /// Snapshot recorded inside a mock or error-sink context's `Drop` implementation.
    ///
    /// Recording inside `Drop` performs no assertions, panics, allocations, or dispatch
    /// through potentially stale TLS contexts; callers assert the recorded observations
    /// after the scope returns or `catch_unwind` completes so a regression cannot abort the
    /// process via double panic during unwind.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct DropObservation {
        drop_count: usize,
        mock_ctx_on_drop: Option<usize>,
        sink_ctx_on_drop: Option<usize>,
    }

    struct DropObserverGuard<'a> {
        observation: &'a Cell<DropObservation>,
    }

    impl<'a> DropObserverGuard<'a> {
        fn new(observation: &'a Cell<DropObservation>) -> Self {
            Self { observation }
        }

        fn drop_count(&self) -> usize {
            self.observation.get().drop_count
        }
    }

    impl Drop for DropObserverGuard<'_> {
        fn drop(&mut self) {
            let prev = self.observation.get();
            self.observation.set(DropObservation {
                drop_count: prev.drop_count.saturating_add(1),
                mock_ctx_on_drop: active_mock_os_ctx_addr(),
                sink_ctx_on_drop: active_err_sink_ctx_addr(),
            });
        }
    }

    /// Constructs a `with_err_sink` closure that owns a `DropObserverGuard` by value until
    /// `with_err_sink` drops the closure itself (impossible to merely borrow or drop early
    /// during `Fn` invocation).
    fn make_observed_sink<'a, F: Fn(String) + 'a>(
        observation: &'a Cell<DropObservation>,
        callback: F,
    ) -> impl Fn(String) + 'a {
        let guard = DropObserverGuard::new(observation);
        move |msg: String| {
            assert_eq!(
                guard.drop_count(),
                0,
                "error sink must never be invoked after Drop"
            );
            callback(msg);
        }
    }

    struct TaggedQueryMock<'a> {
        expected_class: u32,
        fail_class: u32,
        fail_status: i32,
        fail_required: u32,
        payload: &'static [u8],
        panic_on_class: Option<(u32, &'static str)>,
        calls: &'a RefCell<Vec<QueryCallRecord>>,
        drop_obs: &'a Cell<DropObservation>,
        _drop_guard: DropObserverGuard<'a>,
    }

    impl QueryOsMock for TaggedQueryMock<'_> {
        unsafe fn nt_query_system_information(
            &self,
            info_class: u32,
            info_out: *mut c_void,
            info_size: u32,
            returned_size: *mut u32,
        ) -> i32 {
            assert_eq!(
                self.drop_obs.get().drop_count,
                0,
                "mock handler must never be invoked after Drop"
            );
            // SAFETY: `returned_size` was validated non-null and aligned by `test_seam`.
            let initial_returned = unsafe { returned_size.read() };
            self.calls.borrow_mut().push(QueryCallRecord {
                info_class,
                out_is_null: info_out.is_null(),
                info_size,
                initial_returned,
            });
            if let Some((panic_class, msg)) = self.panic_on_class {
                if info_class == panic_class {
                    panic!("{msg}");
                }
            }
            if info_class == self.fail_class {
                assert!(info_out.is_null());
                assert_eq!(info_size, 0);
                // SAFETY: `returned_size` is valid and writable.
                unsafe {
                    returned_size.write(self.fail_required);
                }
                return self.fail_status;
            }
            assert_eq!(info_class, self.expected_class);
            if info_out.is_null() {
                assert_eq!(info_size, 0);
                // SAFETY: `returned_size` is valid and writable.
                unsafe {
                    returned_size.write(self.payload.len() as u32);
                }
                STATUS_INFO_LENGTH_MISMATCH as i32
            } else {
                assert_eq!(info_size as usize, self.payload.len());
                // SAFETY: `info_out` owns at least `info_size` zero-initialized writable bytes.
                unsafe {
                    let out =
                        core::slice::from_raw_parts_mut(info_out.cast::<u8>(), self.payload.len());
                    assert!(out.iter().all(|&b| b == 0));
                    out.copy_from_slice(self.payload);
                    returned_size.write(self.payload.len() as u32);
                }
                0
            }
        }
    }

    struct RendezvousState {
        arrived: usize,
        phase: usize,
        aborted: bool,
    }

    struct AbortableRendezvous {
        parties: usize,
        state: Mutex<RendezvousState>,
        cv: Condvar,
    }

    impl AbortableRendezvous {
        fn new(parties: usize) -> Self {
            Self {
                parties,
                state: Mutex::new(RendezvousState {
                    arrived: 0,
                    phase: 0,
                    aborted: false,
                }),
                cv: Condvar::new(),
            }
        }

        fn abort(&self) {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.aborted = true;
            self.cv.notify_all();
        }

        fn wait(&self, timeout: Duration) -> Result<(), &'static str> {
            let Some(deadline) = Instant::now().checked_add(timeout) else {
                self.abort();
                return Err("rendezvous deadline overflow");
            };
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if guard.aborted {
                return Err("rendezvous aborted by peer");
            }
            let my_phase = guard.phase;
            guard.arrived += 1;
            if guard.arrived == self.parties {
                guard.arrived = 0;
                guard.phase += 1;
                self.cv.notify_all();
                return Ok(());
            }
            while !guard.aborted && guard.phase == my_phase {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    guard.aborted = true;
                    self.cv.notify_all();
                    return Err("rendezvous timed out");
                };
                if remaining.is_zero() {
                    guard.aborted = true;
                    self.cv.notify_all();
                    return Err("rendezvous timed out");
                }
                let (next, wait_res) = self
                    .cv
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|poison| poison.into_inner());
                guard = next;
                if wait_res.timed_out() && !guard.aborted && guard.phase == my_phase {
                    guard.aborted = true;
                    self.cv.notify_all();
                    return Err("rendezvous timed out");
                }
            }
            if guard.phase > my_phase {
                Ok(())
            } else {
                Err("rendezvous aborted by peer")
            }
        }
    }

    struct RendezvousAbortGuard<'a>(&'a AbortableRendezvous);

    impl Drop for RendezvousAbortGuard<'_> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    #[test]
    fn query_seam_nested_return_and_handler_or_sink_panic_restore_live_outer() {
        assert!(!has_active_mock_os());
        assert!(!has_active_err_sink());

        let outer_calls = RefCell::new(Vec::new());
        let outer_logs = RefCell::new(Vec::new());
        let outer_mock_obs = Cell::new(DropObservation::default());
        let outer_sink_obs = Cell::new(DropObservation::default());
        let outer_mock_ctx = Cell::new(None);
        let outer_sink_ctx = Cell::new(None);

        let outer_mock = TaggedQueryMock {
            expected_class: 70,
            fail_class: 71,
            fail_status: 0xC000_0001_u32 as i32,
            fail_required: 0,
            payload: &[0x70, 0x71],
            panic_on_class: None,
            calls: &outer_calls,
            drop_obs: &outer_mock_obs,
            _drop_guard: DropObserverGuard::new(&outer_mock_obs),
        };

        with_err_sink(
            make_observed_sink(&outer_sink_obs, |msg| {
                outer_logs.borrow_mut().push(msg);
            }),
            || {
                outer_sink_ctx.set(active_err_sink_ctx_addr());
                assert!(outer_sink_ctx.get().is_some());

                with_mock_os(outer_mock, || {
                    outer_mock_ctx.set(active_mock_os_ctx_addr());
                    assert!(outer_mock_ctx.get().is_some());
                    assert!(has_active_mock_os());
                    assert!(has_active_err_sink());

                    // Baseline outer mock + sink activity before nesting.
                    assert_eq!(query_system_information(70).as_bytes(), &[0x70, 0x71]);
                    assert!(query_system_information(71).is_empty());
                    assert_eq!(
                        *outer_logs.borrow(),
                        vec![
                            "NtQuerySystemInformation(71) failed: NTSTATUS=0xc0000001 required_bytes=0"
                                .to_owned()
                        ]
                    );

                    // 1. Nested normal return of both `with_mock_os` and `with_err_sink`
                    // restores exact live outer contexts before dropping inner contexts.
                    {
                        let inner_calls = RefCell::new(Vec::new());
                        let inner_logs = RefCell::new(Vec::new());
                        let inner_mock_obs = Cell::new(DropObservation::default());
                        let inner_sink_obs = Cell::new(DropObservation::default());
                        let inner_mock_ctx = Cell::new(None);
                        let inner_sink_ctx = Cell::new(None);

                        let inner_mock = TaggedQueryMock {
                            expected_class: 80,
                            fail_class: 81,
                            fail_status: 0xC000_0005_u32 as i32,
                            fail_required: 0,
                            payload: &[0x80, 0x81, 0x82],
                            panic_on_class: None,
                            calls: &inner_calls,
                            drop_obs: &inner_mock_obs,
                            _drop_guard: DropObserverGuard::new(&inner_mock_obs),
                        };

                        let nested_ret = with_err_sink(
                            make_observed_sink(&inner_sink_obs, |msg| {
                                inner_logs.borrow_mut().push(msg);
                            }),
                            || {
                                inner_sink_ctx.set(active_err_sink_ctx_addr());
                                with_mock_os(inner_mock, || {
                                    inner_mock_ctx.set(active_mock_os_ctx_addr());
                                    let ok = query_system_information(80);
                                    assert_eq!(ok.as_bytes(), &[0x80, 0x81, 0x82]);
                                    assert!(query_system_information(81).is_empty());
                                    99u32
                                })
                            },
                        );
                        assert_eq!(nested_ret, 99);
                        assert!(inner_mock_ctx.get().is_some());
                        assert_ne!(inner_mock_ctx.get(), outer_mock_ctx.get());
                        assert!(inner_sink_ctx.get().is_some());
                        assert_ne!(inner_sink_ctx.get(), outer_sink_ctx.get());
                        // Inner mock drops while inner sink is still active, after ACTIVE_MOCK
                        // has already been restored to the exact outer mock context.
                        assert_eq!(
                            inner_mock_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: inner_sink_ctx.get(),
                            }
                        );
                        // Inner sink drops after ACTIVE_ERR_SINK has already been restored to
                        // the exact outer sink context (and ACTIVE_MOCK is already outer).
                        assert_eq!(
                            inner_sink_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: outer_sink_ctx.get(),
                            }
                        );
                        assert_eq!(inner_calls.borrow().len(), 3);
                        assert_eq!(
                            *inner_logs.borrow(),
                            vec![
                                "NtQuerySystemInformation(81) failed: NTSTATUS=0xc0000005 required_bytes=0"
                                    .to_owned()
                            ]
                        );
                    }

                    // Outer continuation after nested normal return uses live outer mock + sink.
                    assert_eq!(active_mock_os_ctx_addr(), outer_mock_ctx.get());
                    assert_eq!(active_err_sink_ctx_addr(), outer_sink_ctx.get());
                    assert_eq!(outer_logs.borrow().len(), 1);
                    assert_eq!(query_system_information(70).as_bytes(), &[0x70, 0x71]);
                    assert!(query_system_information(71).is_empty());
                    assert_eq!(outer_logs.borrow().len(), 2);

                    // 2. Inner handler-originated panic restores live outer mock before inner
                    // mock drops (outer sink remains intact).
                    {
                        let inner_calls = RefCell::new(Vec::new());
                        let inner_mock_obs = Cell::new(DropObservation::default());
                        let inner_mock_ctx = Cell::new(None);
                        let inner_mock = TaggedQueryMock {
                            expected_class: 80,
                            fail_class: 81,
                            fail_status: 0xC000_0005_u32 as i32,
                            fail_required: 0,
                            payload: &[0xFF],
                            panic_on_class: Some((82, "inner query mock handler panic")),
                            calls: &inner_calls,
                            drop_obs: &inner_mock_obs,
                            _drop_guard: DropObserverGuard::new(&inner_mock_obs),
                        };
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            with_mock_os(inner_mock, || {
                                inner_mock_ctx.set(active_mock_os_ctx_addr());
                                query_system_information(82)
                            })
                        }));
                        let err = res.expect_err("inner handler panic must unwind");
                        assert_eq!(
                            panic_payload_str(err.as_ref()),
                            Some("inner query mock handler panic")
                        );
                        assert!(inner_mock_ctx.get().is_some());
                        assert_ne!(inner_mock_ctx.get(), outer_mock_ctx.get());
                        assert_eq!(
                            inner_mock_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: outer_sink_ctx.get(),
                            }
                        );
                        assert_eq!(inner_calls.borrow().len(), 1);
                        assert_eq!(inner_calls.borrow()[0].info_class, 82);
                    }

                    assert_eq!(active_mock_os_ctx_addr(), outer_mock_ctx.get());
                    assert_eq!(active_err_sink_ctx_addr(), outer_sink_ctx.get());
                    assert_eq!(query_system_information(70).as_bytes(), &[0x70, 0x71]);

                    // 3. Inner mock body panic restores live outer mock before inner mock drops.
                    {
                        let inner_calls = RefCell::new(Vec::new());
                        let inner_mock_obs = Cell::new(DropObservation::default());
                        let inner_mock_ctx = Cell::new(None);
                        let inner_mock = TaggedQueryMock {
                            expected_class: 80,
                            fail_class: 81,
                            fail_status: 0xC000_0005_u32 as i32,
                            fail_required: 0,
                            payload: &[0xEE],
                            panic_on_class: None,
                            calls: &inner_calls,
                            drop_obs: &inner_mock_obs,
                            _drop_guard: DropObserverGuard::new(&inner_mock_obs),
                        };
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            with_mock_os(inner_mock, || -> QueryBuffer {
                                inner_mock_ctx.set(active_mock_os_ctx_addr());
                                panic!("inner query mock body panic");
                            })
                        }));
                        let err = res.expect_err("inner body panic must unwind");
                        assert_eq!(
                            panic_payload_str(err.as_ref()),
                            Some("inner query mock body panic")
                        );
                        assert!(inner_mock_ctx.get().is_some());
                        assert_ne!(inner_mock_ctx.get(), outer_mock_ctx.get());
                        assert_eq!(
                            inner_mock_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: outer_sink_ctx.get(),
                            }
                        );
                        assert!(inner_calls.borrow().is_empty());
                    }

                    assert_eq!(active_mock_os_ctx_addr(), outer_mock_ctx.get());
                    assert_eq!(query_system_information(70).as_bytes(), &[0x70, 0x71]);

                    // 4. Inner sink-originated panic restores live outer sink before inner sink
                    // drops (outer mock remains intact).
                    {
                        let inner_logs = RefCell::new(Vec::new());
                        let inner_sink_obs = Cell::new(DropObservation::default());
                        let inner_sink_ctx = Cell::new(None);
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            with_err_sink(
                                make_observed_sink(&inner_sink_obs, |msg| {
                                    inner_logs.borrow_mut().push(msg);
                                    panic!("inner query err sink panic");
                                }),
                                || {
                                    inner_sink_ctx.set(active_err_sink_ctx_addr());
                                    query_system_information(71)
                                },
                            )
                        }));
                        let err = res.expect_err("inner sink panic must unwind");
                        assert_eq!(
                            panic_payload_str(err.as_ref()),
                            Some("inner query err sink panic")
                        );
                        assert!(inner_sink_ctx.get().is_some());
                        assert_ne!(inner_sink_ctx.get(), outer_sink_ctx.get());
                        assert_eq!(
                            inner_sink_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: outer_sink_ctx.get(),
                            }
                        );
                        assert_eq!(
                            *inner_logs.borrow(),
                            vec![
                                "NtQuerySystemInformation(71) failed: NTSTATUS=0xc0000001 required_bytes=0"
                                    .to_owned()
                            ]
                        );
                    }

                    // Outer sink continuation after inner sink panic receives subsequent failures.
                    assert_eq!(active_mock_os_ctx_addr(), outer_mock_ctx.get());
                    assert_eq!(active_err_sink_ctx_addr(), outer_sink_ctx.get());
                    assert!(query_system_information(71).is_empty());
                    assert_eq!(outer_logs.borrow().len(), 3);

                    // 5. Inner sink body panic restores live outer sink before inner sink drops.
                    {
                        let inner_sink_obs = Cell::new(DropObservation::default());
                        let inner_sink_ctx = Cell::new(None);
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            with_err_sink(make_observed_sink(&inner_sink_obs, |_msg| {}), || {
                                inner_sink_ctx.set(active_err_sink_ctx_addr());
                                panic!("inner query err sink body panic");
                            })
                        }));
                        let err = res.expect_err("inner sink body panic must unwind");
                        assert_eq!(
                            panic_payload_str(err.as_ref()),
                            Some("inner query err sink body panic")
                        );
                        assert!(inner_sink_ctx.get().is_some());
                        assert_ne!(inner_sink_ctx.get(), outer_sink_ctx.get());
                        assert_eq!(
                            inner_sink_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: outer_sink_ctx.get(),
                            }
                        );
                    }

                    assert_eq!(active_err_sink_ctx_addr(), outer_sink_ctx.get());
                    assert!(query_system_information(71).is_empty());
                    assert_eq!(outer_logs.borrow().len(), 4);
                });
            },
        );

        // Verify reset-before-drop observations recorded inside the outer mock and outer sink
        // destructors (post-scope empty-slot checks alone do not prove teardown ordering).
        assert_eq!(
            outer_mock_obs.get(),
            DropObservation {
                drop_count: 1,
                mock_ctx_on_drop: None,
                sink_ctx_on_drop: outer_sink_ctx.get(),
            }
        );
        assert_eq!(
            outer_sink_obs.get(),
            DropObservation {
                drop_count: 1,
                mock_ctx_on_drop: None,
                sink_ctx_on_drop: None,
            }
        );
        assert!(!has_active_mock_os());
        assert!(!has_active_err_sink());
        assert_eq!(outer_calls.borrow().len(), 13);
        assert_eq!(outer_logs.borrow().len(), 4);

        // Verify mock dispatch fails closed after outermost teardown without dereferencing
        // the dropped outer mock context; absent error sink is verified via slot observer
        // rather than invoking unobserved stdout fallback.
        let fail_closed = catch_unwind(|| query_system_information(70));
        let err = fail_closed.expect_err("mock dispatch must fail closed after outermost return");
        assert_eq!(
            panic_payload_str(err.as_ref()),
            Some("NtQuerySystemInformation invoked in test without an active mock handler")
        );
    }

    #[test]
    fn query_seam_outermost_body_handler_and_sink_panics_reset_tls_to_none() {
        assert!(!has_active_mock_os());
        assert!(!has_active_err_sink());

        // 1. Outermost `with_mock_os` body panic resets TLS to `None` before dropping mock.
        {
            let calls = RefCell::new(Vec::new());
            let mock_obs = Cell::new(DropObservation::default());
            let seen_mock_ctx = Cell::new(None);
            let mock = TaggedQueryMock {
                expected_class: 90,
                fail_class: 91,
                fail_status: 0xC000_0001_u32 as i32,
                fail_required: 0,
                payload: &[1],
                panic_on_class: None,
                calls: &calls,
                drop_obs: &mock_obs,
                _drop_guard: DropObserverGuard::new(&mock_obs),
            };
            let res = catch_unwind(AssertUnwindSafe(|| {
                with_mock_os(mock, || -> QueryBuffer {
                    seen_mock_ctx.set(active_mock_os_ctx_addr());
                    panic!("outermost mock body panic");
                })
            }));
            let err = res.expect_err("outermost mock body panic must unwind");
            assert_eq!(
                panic_payload_str(err.as_ref()),
                Some("outermost mock body panic")
            );
            assert!(seen_mock_ctx.get().is_some());
            assert_eq!(
                mock_obs.get(),
                DropObservation {
                    drop_count: 1,
                    mock_ctx_on_drop: None,
                    sink_ctx_on_drop: None,
                }
            );
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
            let after = catch_unwind(|| query_system_information(90));
            assert_eq!(
                panic_payload_str(after.expect_err("must fail closed").as_ref()),
                Some("NtQuerySystemInformation invoked in test without an active mock handler")
            );
        }

        // 2. Outermost `with_mock_os` handler-originated panic resets TLS to `None` before drop.
        {
            let calls = RefCell::new(Vec::new());
            let mock_obs = Cell::new(DropObservation::default());
            let seen_mock_ctx = Cell::new(None);
            let mock = TaggedQueryMock {
                expected_class: 90,
                fail_class: 91,
                fail_status: 0xC000_0001_u32 as i32,
                fail_required: 0,
                payload: &[1],
                panic_on_class: Some((91, "outermost mock handler panic")),
                calls: &calls,
                drop_obs: &mock_obs,
                _drop_guard: DropObserverGuard::new(&mock_obs),
            };
            let res = catch_unwind(AssertUnwindSafe(|| {
                with_mock_os(mock, || {
                    seen_mock_ctx.set(active_mock_os_ctx_addr());
                    query_system_information(91)
                })
            }));
            let err = res.expect_err("outermost mock handler panic must unwind");
            assert_eq!(
                panic_payload_str(err.as_ref()),
                Some("outermost mock handler panic")
            );
            assert!(seen_mock_ctx.get().is_some());
            assert_eq!(calls.borrow().len(), 1);
            assert_eq!(calls.borrow()[0].info_class, 91);
            assert_eq!(
                mock_obs.get(),
                DropObservation {
                    drop_count: 1,
                    mock_ctx_on_drop: None,
                    sink_ctx_on_drop: None,
                }
            );
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
            let after = catch_unwind(|| query_system_information(91));
            assert_eq!(
                panic_payload_str(after.expect_err("must fail closed").as_ref()),
                Some("NtQuerySystemInformation invoked in test without an active mock handler")
            );
        }

        // 3. Outermost `with_err_sink` body panic resets TLS to `None` before dropping sink.
        {
            let sink_obs = Cell::new(DropObservation::default());
            let seen_sink_ctx = Cell::new(None);
            let res = catch_unwind(AssertUnwindSafe(|| {
                with_err_sink(make_observed_sink(&sink_obs, |_msg| {}), || {
                    seen_sink_ctx.set(active_err_sink_ctx_addr());
                    panic!("outermost err sink body panic");
                })
            }));
            let err = res.expect_err("outermost sink body panic must unwind");
            assert_eq!(
                panic_payload_str(err.as_ref()),
                Some("outermost err sink body panic")
            );
            assert!(seen_sink_ctx.get().is_some());
            assert_eq!(
                sink_obs.get(),
                DropObservation {
                    drop_count: 1,
                    mock_ctx_on_drop: None,
                    sink_ctx_on_drop: None,
                }
            );
            assert!(!has_active_err_sink());
            assert!(!has_active_mock_os());
        }

        // 4. Outermost `with_err_sink` sink-originated panic in BOTH nesting orders restores
        // each TLS slot to `None` strictly before that callback context drops.
        for sink_outer in [true, false] {
            let calls = RefCell::new(Vec::new());
            let captured = RefCell::new(Vec::new());
            let mock_obs = Cell::new(DropObservation::default());
            let sink_obs = Cell::new(DropObservation::default());
            let seen_mock_ctx = Cell::new(None);
            let seen_sink_ctx = Cell::new(None);
            let fail_class = if sink_outer { 92 } else { 93 };
            let panic_msg = if sink_outer {
                "outermost err sink callback panic (sink outer)"
            } else {
                "outermost err sink callback panic (mock outer)"
            };
            let mock = TaggedQueryMock {
                expected_class: 90,
                fail_class,
                fail_status: 0xC000_0005_u32 as i32,
                fail_required: 0,
                payload: &[1],
                panic_on_class: None,
                calls: &calls,
                drop_obs: &mock_obs,
                _drop_guard: DropObserverGuard::new(&mock_obs),
            };
            let sink = make_observed_sink(&sink_obs, |msg| {
                captured.borrow_mut().push(msg);
                panic!("{panic_msg}");
            });

            let res = catch_unwind(AssertUnwindSafe(|| {
                if sink_outer {
                    with_err_sink(sink, || {
                        seen_sink_ctx.set(active_err_sink_ctx_addr());
                        with_mock_os(mock, || {
                            seen_mock_ctx.set(active_mock_os_ctx_addr());
                            query_system_information(fail_class)
                        })
                    })
                } else {
                    with_mock_os(mock, || {
                        seen_mock_ctx.set(active_mock_os_ctx_addr());
                        with_err_sink(sink, || {
                            seen_sink_ctx.set(active_err_sink_ctx_addr());
                            query_system_information(fail_class)
                        })
                    })
                }
            }));
            let err = res.expect_err("outermost sink callback panic must unwind");
            assert_eq!(panic_payload_str(err.as_ref()), Some(panic_msg));
            assert!(seen_mock_ctx.get().is_some());
            assert!(seen_sink_ctx.get().is_some());
            if sink_outer {
                assert_eq!(
                    mock_obs.get(),
                    DropObservation {
                        drop_count: 1,
                        mock_ctx_on_drop: None,
                        sink_ctx_on_drop: seen_sink_ctx.get(),
                    }
                );
                assert_eq!(
                    sink_obs.get(),
                    DropObservation {
                        drop_count: 1,
                        mock_ctx_on_drop: None,
                        sink_ctx_on_drop: None,
                    }
                );
            } else {
                assert_eq!(
                    sink_obs.get(),
                    DropObservation {
                        drop_count: 1,
                        mock_ctx_on_drop: seen_mock_ctx.get(),
                        sink_ctx_on_drop: None,
                    }
                );
                assert_eq!(
                    mock_obs.get(),
                    DropObservation {
                        drop_count: 1,
                        mock_ctx_on_drop: None,
                        sink_ctx_on_drop: None,
                    }
                );
            }
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
            assert_eq!(
                *captured.borrow(),
                vec![format!(
                    "NtQuerySystemInformation({fail_class}) failed: NTSTATUS=0xc0000005 required_bytes=0"
                )]
            );
            let after = catch_unwind(|| query_system_information(fail_class));
            assert_eq!(
                panic_payload_str(after.expect_err("must fail closed").as_ref()),
                Some("NtQuerySystemInformation invoked in test without an active mock handler")
            );
        }
    }

    #[test]
    fn query_seam_bounded_reentry_from_active_mock_and_active_err_sink() {
        assert!(!has_active_mock_os());
        assert!(!has_active_err_sink());

        // Part A: Bounded reentry from an active `QueryOsMock` (direct same-mock reentry,
        // nested normal `with_mock_os` override, nested panicking `with_mock_os` override,
        // and post-nested direct reentry while releasing all `RefCell` borrows before reentry).
        {
            struct ReenteringQueryMock<'a> {
                depth: Cell<usize>,
                outer_mock_ctx: &'a Cell<Option<usize>>,
                events: &'a RefCell<Vec<&'static str>>,
                direct_reentry_bytes: &'a RefCell<Option<Vec<u8>>>,
                nested_override_bytes: &'a RefCell<Option<Vec<u8>>>,
                post_nested_reentry_bytes: &'a RefCell<Option<Vec<u8>>>,
                _drop_guard: DropObserverGuard<'a>,
            }

            impl QueryOsMock for ReenteringQueryMock<'_> {
                unsafe fn nt_query_system_information(
                    &self,
                    info_class: u32,
                    info_out: *mut c_void,
                    info_size: u32,
                    returned_size: *mut u32,
                ) -> i32 {
                    match info_class {
                        20 if info_out.is_null() => {
                            assert_eq!(info_size, 0);
                            self.events.borrow_mut().push("outer_probe_enter");
                            if self.depth.get() == 0 {
                                self.depth.set(1);

                                // Direct bounded reentry into the exact same active mock.
                                let direct = query_system_information(21);
                                *self.direct_reentry_bytes.borrow_mut() =
                                    Some(direct.as_bytes().to_vec());

                                // Nested normal override reentry from inside the active mock callback.
                                let inner_calls = RefCell::new(Vec::new());
                                let inner_obs = Cell::new(DropObservation::default());
                                let inner_ctx = Cell::new(None);
                                let inner_mock = TaggedQueryMock {
                                    expected_class: 22,
                                    fail_class: 29,
                                    fail_status: 0xC000_0001_u32 as i32,
                                    fail_required: 0,
                                    payload: &[0xC1, 0xC2, 0xC3],
                                    panic_on_class: None,
                                    calls: &inner_calls,
                                    drop_obs: &inner_obs,
                                    _drop_guard: DropObserverGuard::new(&inner_obs),
                                };
                                let nested = with_mock_os(inner_mock, || {
                                    inner_ctx.set(active_mock_os_ctx_addr());
                                    query_system_information(22)
                                });
                                assert!(inner_ctx.get().is_some());
                                assert_ne!(inner_ctx.get(), self.outer_mock_ctx.get());
                                assert_eq!(
                                    inner_obs.get(),
                                    DropObservation {
                                        drop_count: 1,
                                        mock_ctx_on_drop: self.outer_mock_ctx.get(),
                                        sink_ctx_on_drop: None,
                                    }
                                );
                                assert_eq!(inner_calls.borrow().len(), 2);
                                *self.nested_override_bytes.borrow_mut() =
                                    Some(nested.as_bytes().to_vec());

                                // Nested handler-panic override reentry restores outer mock on unwind.
                                let inner_panic_calls = RefCell::new(Vec::new());
                                let inner_panic_obs = Cell::new(DropObservation::default());
                                let inner_panic_ctx = Cell::new(None);
                                let inner_panic_mock = TaggedQueryMock {
                                    expected_class: 22,
                                    fail_class: 29,
                                    fail_status: 0xC000_0001_u32 as i32,
                                    fail_required: 0,
                                    payload: &[0xFF],
                                    panic_on_class: Some((23, "nested mock reentry panic")),
                                    calls: &inner_panic_calls,
                                    drop_obs: &inner_panic_obs,
                                    _drop_guard: DropObserverGuard::new(&inner_panic_obs),
                                };
                                let nested_panic = catch_unwind(AssertUnwindSafe(|| {
                                    with_mock_os(inner_panic_mock, || {
                                        inner_panic_ctx.set(active_mock_os_ctx_addr());
                                        query_system_information(23)
                                    })
                                }));
                                let err = nested_panic
                                    .expect_err("nested mock reentry panic must unwind");
                                assert_eq!(
                                    panic_payload_str(err.as_ref()),
                                    Some("nested mock reentry panic")
                                );
                                assert!(inner_panic_ctx.get().is_some());
                                assert_ne!(inner_panic_ctx.get(), self.outer_mock_ctx.get());
                                assert_eq!(
                                    inner_panic_obs.get(),
                                    DropObservation {
                                        drop_count: 1,
                                        mock_ctx_on_drop: self.outer_mock_ctx.get(),
                                        sink_ctx_on_drop: None,
                                    }
                                );
                                assert_eq!(inner_panic_calls.borrow().len(), 1);
                                assert_eq!(inner_panic_calls.borrow()[0].info_class, 23);

                                // Outer mock is active again while still inside the outer callback.
                                assert_eq!(active_mock_os_ctx_addr(), self.outer_mock_ctx.get());
                                let post_nested = query_system_information(24);
                                *self.post_nested_reentry_bytes.borrow_mut() =
                                    Some(post_nested.as_bytes().to_vec());

                                self.depth.set(0);
                            }
                            self.events.borrow_mut().push("outer_probe_exit");
                            // SAFETY: `returned_size` is valid and writable.
                            unsafe {
                                returned_size.write(2);
                            }
                            STATUS_INFO_LENGTH_MISMATCH as i32
                        }
                        20 => {
                            assert_eq!(info_size, 2);
                            self.events.borrow_mut().push("outer_fill");
                            // SAFETY: `info_out` owns at least 2 writable bytes.
                            unsafe {
                                core::slice::from_raw_parts_mut(info_out.cast::<u8>(), 2)
                                    .copy_from_slice(&[0xA1, 0xA2]);
                                returned_size.write(2);
                            }
                            0
                        }
                        21 if info_out.is_null() => {
                            assert_eq!(self.depth.get(), 1);
                            assert_eq!(info_size, 0);
                            self.events.borrow_mut().push("direct_reentry_probe");
                            // SAFETY: `returned_size` is valid and writable.
                            unsafe {
                                returned_size.write(2);
                            }
                            STATUS_INFO_LENGTH_MISMATCH as i32
                        }
                        21 => {
                            assert_eq!(self.depth.get(), 1);
                            assert_eq!(info_size, 2);
                            self.events.borrow_mut().push("direct_reentry_fill");
                            // SAFETY: `info_out` owns at least 2 writable bytes.
                            unsafe {
                                core::slice::from_raw_parts_mut(info_out.cast::<u8>(), 2)
                                    .copy_from_slice(&[0xB1, 0xB2]);
                                returned_size.write(2);
                            }
                            0
                        }
                        24 if info_out.is_null() => {
                            assert_eq!(self.depth.get(), 1);
                            assert_eq!(info_size, 0);
                            self.events.borrow_mut().push("post_nested_reentry_probe");
                            // SAFETY: `returned_size` is valid and writable.
                            unsafe {
                                returned_size.write(2);
                            }
                            STATUS_INFO_LENGTH_MISMATCH as i32
                        }
                        24 => {
                            assert_eq!(self.depth.get(), 1);
                            assert_eq!(info_size, 2);
                            self.events.borrow_mut().push("post_nested_reentry_fill");
                            // SAFETY: `info_out` owns at least 2 writable bytes.
                            unsafe {
                                core::slice::from_raw_parts_mut(info_out.cast::<u8>(), 2)
                                    .copy_from_slice(&[0xD1, 0xD2]);
                                returned_size.write(2);
                            }
                            0
                        }
                        other => panic!("unexpected info_class {other} in ReenteringQueryMock"),
                    }
                }
            }

            let events = RefCell::new(Vec::new());
            let direct_reentry_bytes = RefCell::new(None);
            let nested_override_bytes = RefCell::new(None);
            let post_nested_reentry_bytes = RefCell::new(None);
            let outer_mock_obs = Cell::new(DropObservation::default());
            let outer_mock_ctx = Cell::new(None);
            let mock = ReenteringQueryMock {
                depth: Cell::new(0),
                outer_mock_ctx: &outer_mock_ctx,
                events: &events,
                direct_reentry_bytes: &direct_reentry_bytes,
                nested_override_bytes: &nested_override_bytes,
                post_nested_reentry_bytes: &post_nested_reentry_bytes,
                _drop_guard: DropObserverGuard::new(&outer_mock_obs),
            };

            let outer = with_mock_os(mock, || {
                outer_mock_ctx.set(active_mock_os_ctx_addr());
                query_system_information(20)
            });
            assert!(outer_mock_ctx.get().is_some());
            assert_eq!(
                outer_mock_obs.get(),
                DropObservation {
                    drop_count: 1,
                    mock_ctx_on_drop: None,
                    sink_ctx_on_drop: None,
                }
            );
            assert_eq!(outer.as_bytes(), &[0xA1, 0xA2]);
            assert_eq!(*direct_reentry_bytes.borrow(), Some(vec![0xB1, 0xB2]));
            assert_eq!(
                *nested_override_bytes.borrow(),
                Some(vec![0xC1, 0xC2, 0xC3])
            );
            assert_eq!(*post_nested_reentry_bytes.borrow(), Some(vec![0xD1, 0xD2]));
            assert_eq!(
                *events.borrow(),
                vec![
                    "outer_probe_enter",
                    "direct_reentry_probe",
                    "direct_reentry_fill",
                    "post_nested_reentry_probe",
                    "post_nested_reentry_fill",
                    "outer_probe_exit",
                    "outer_fill",
                ]
            );
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
            let after = catch_unwind(|| query_system_information(20));
            assert_eq!(
                panic_payload_str(after.expect_err("must fail closed").as_ref()),
                Some("NtQuerySystemInformation invoked in test without an active mock handler")
            );
        }

        // Part B: Bounded reentry from an active `with_err_sink` callback (direct same-sink
        // reentry, nested normal `with_err_sink` override, nested panicking `with_err_sink`
        // override, and post-nested direct reentry while releasing `RefCell` borrows first).
        {
            let calls = RefCell::new(Vec::new());
            let outer_logs = RefCell::new(Vec::new());
            let inner_override_logs = RefCell::new(Vec::new());
            let inner_panic_logs = RefCell::new(Vec::new());
            let reentered = Cell::new(false);
            let outer_sink_obs = Cell::new(DropObservation::default());
            let outer_sink_ctx = Cell::new(None);
            let outer_mock_ctx = Cell::new(None);

            let mock = ScriptedQueryMock::new(
                [
                    QueryStep::probe(0xC000_0001_u32 as i32, 0),
                    QueryStep::probe(0xC000_0005_u32 as i32, 0),
                    QueryStep::probe(0xC000_000D_u32 as i32, 0),
                    QueryStep::probe(0xC000_0017_u32 as i32, 0),
                    QueryStep::probe(0xC000_0024_u32 as i32, 0),
                ],
                &calls,
            );

            let out = with_err_sink(
                make_observed_sink(&outer_sink_obs, |msg| {
                    // Drop the mutable borrow before triggering reentrant failure logging.
                    outer_logs.borrow_mut().push(msg);
                    if !reentered.replace(true) {
                        // Direct bounded reentry into the exact same active error sink.
                        let direct = query_system_information(31);
                        assert!(direct.is_empty());

                        // Nested normal override reentry from inside the active error sink.
                        let inner_sink_obs = Cell::new(DropObservation::default());
                        let inner_sink_ctx = Cell::new(None);
                        with_err_sink(
                            make_observed_sink(&inner_sink_obs, |inner_msg| {
                                inner_override_logs.borrow_mut().push(inner_msg);
                            }),
                            || {
                                inner_sink_ctx.set(active_err_sink_ctx_addr());
                                let overridden = query_system_information(32);
                                assert!(overridden.is_empty());
                            },
                        );
                        assert!(inner_sink_ctx.get().is_some());
                        assert_ne!(inner_sink_ctx.get(), outer_sink_ctx.get());
                        assert_eq!(
                            inner_sink_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: outer_sink_ctx.get(),
                            }
                        );

                        // Nested sink-panic override reentry restores outer sink on unwind.
                        let inner_panic_obs = Cell::new(DropObservation::default());
                        let inner_panic_ctx = Cell::new(None);
                        let nested_err = catch_unwind(AssertUnwindSafe(|| {
                            with_err_sink(
                                make_observed_sink(&inner_panic_obs, |inner_msg| {
                                    inner_panic_logs.borrow_mut().push(inner_msg);
                                    panic!("nested err sink reentry panic");
                                }),
                                || {
                                    inner_panic_ctx.set(active_err_sink_ctx_addr());
                                    let _ = query_system_information(33);
                                },
                            );
                        }))
                        .expect_err("nested err sink reentry panic must unwind");
                        assert_eq!(
                            panic_payload_str(nested_err.as_ref()),
                            Some("nested err sink reentry panic")
                        );
                        assert!(inner_panic_ctx.get().is_some());
                        assert_ne!(inner_panic_ctx.get(), outer_sink_ctx.get());
                        assert_eq!(
                            inner_panic_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: outer_mock_ctx.get(),
                                sink_ctx_on_drop: outer_sink_ctx.get(),
                            }
                        );

                        // Outer sink is active again while still inside the outer sink callback.
                        assert_eq!(active_err_sink_ctx_addr(), outer_sink_ctx.get());
                        let post_nested = query_system_information(34);
                        assert!(post_nested.is_empty());
                    }
                }),
                || {
                    outer_sink_ctx.set(active_err_sink_ctx_addr());
                    with_mock_os(mock, || {
                        outer_mock_ctx.set(active_mock_os_ctx_addr());
                        query_system_information(30)
                    })
                },
            );

            assert!(outer_sink_ctx.get().is_some());
            assert!(outer_mock_ctx.get().is_some());
            assert_eq!(
                outer_sink_obs.get(),
                DropObservation {
                    drop_count: 1,
                    mock_ctx_on_drop: None,
                    sink_ctx_on_drop: None,
                }
            );
            assert!(out.is_empty());
            assert_eq!(calls.borrow().len(), 5);
            assert_eq!(calls.borrow()[0].info_class, 30);
            assert_eq!(calls.borrow()[1].info_class, 31);
            assert_eq!(calls.borrow()[2].info_class, 32);
            assert_eq!(calls.borrow()[3].info_class, 33);
            assert_eq!(calls.borrow()[4].info_class, 34);
            assert_eq!(
                *outer_logs.borrow(),
                vec![
                    "NtQuerySystemInformation(30) failed: NTSTATUS=0xc0000001 required_bytes=0"
                        .to_owned(),
                    "NtQuerySystemInformation(31) failed: NTSTATUS=0xc0000005 required_bytes=0"
                        .to_owned(),
                    "NtQuerySystemInformation(34) failed: NTSTATUS=0xc0000024 required_bytes=0"
                        .to_owned(),
                ]
            );
            assert_eq!(
                *inner_override_logs.borrow(),
                vec![
                    "NtQuerySystemInformation(32) failed: NTSTATUS=0xc000000d required_bytes=0"
                        .to_owned()
                ]
            );
            assert_eq!(
                *inner_panic_logs.borrow(),
                vec![
                    "NtQuerySystemInformation(33) failed: NTSTATUS=0xc0000017 required_bytes=0"
                        .to_owned()
                ]
            );
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
            let after = catch_unwind(|| query_system_information(30));
            assert_eq!(
                panic_payload_str(after.expect_err("must fail closed").as_ref()),
                Some("NtQuerySystemInformation invoked in test without an active mock handler")
            );
        }
    }

    #[test]
    fn query_seam_concurrent_distinct_mocks_and_sinks_with_abortable_rendezvous() {
        const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(30);

        assert!(!has_active_mock_os());
        assert!(!has_active_err_sink());

        fn run_isolated_lane(
            rv: &AbortableRendezvous,
            ok_class: u32,
            fail_class: u32,
            fail_status: i32,
            fail_required: u32,
            payload: &'static [u8],
        ) {
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());

            let calls = RefCell::new(Vec::new());
            let logs = RefCell::new(Vec::new());
            let mock_obs = Cell::new(DropObservation::default());
            let sink_obs = Cell::new(DropObservation::default());
            let seen_mock_ctx = Cell::new(None);
            let seen_sink_ctx = Cell::new(None);

            let mock = TaggedQueryMock {
                expected_class: ok_class,
                fail_class,
                fail_status,
                fail_required,
                payload,
                panic_on_class: None,
                calls: &calls,
                drop_obs: &mock_obs,
                _drop_guard: DropObserverGuard::new(&mock_obs),
            };

            with_err_sink(
                make_observed_sink(&sink_obs, |msg| {
                    logs.borrow_mut().push(msg);
                }),
                || {
                    seen_sink_ctx.set(active_err_sink_ctx_addr());
                    with_mock_os(mock, || {
                        seen_mock_ctx.set(active_mock_os_ctx_addr());
                        assert!(has_active_mock_os());
                        assert!(has_active_err_sink());

                        // Phase 1: all configured threads hold simultaneously live distinct
                        // mocks + sinks alongside the empty-TLS peer.
                        rv.wait(RENDEZVOUS_TIMEOUT)
                            .expect("phase 1 rendezvous must complete");

                        let ok_buf = query_system_information(ok_class);
                        assert_eq!(ok_buf.as_bytes(), payload);
                        let fail_buf = query_system_information(fail_class);
                        assert!(fail_buf.is_empty());

                        // Phase 2: hold mocks + sinks live until every thread finishes its calls.
                        rv.wait(RENDEZVOUS_TIMEOUT)
                            .expect("phase 2 rendezvous must complete before teardown");
                    });
                },
            );

            assert!(seen_mock_ctx.get().is_some());
            assert!(seen_sink_ctx.get().is_some());
            assert_eq!(
                mock_obs.get(),
                DropObservation {
                    drop_count: 1,
                    mock_ctx_on_drop: None,
                    sink_ctx_on_drop: seen_sink_ctx.get(),
                }
            );
            assert_eq!(
                sink_obs.get(),
                DropObservation {
                    drop_count: 1,
                    mock_ctx_on_drop: None,
                    sink_ctx_on_drop: None,
                }
            );
            assert!(!has_active_mock_os());
            assert!(!has_active_err_sink());
            assert_eq!(
                *calls.borrow(),
                vec![
                    QueryCallRecord {
                        info_class: ok_class,
                        out_is_null: true,
                        info_size: 0,
                        initial_returned: 0,
                    },
                    QueryCallRecord {
                        info_class: ok_class,
                        out_is_null: false,
                        info_size: payload.len() as u32,
                        initial_returned: 0,
                    },
                    QueryCallRecord {
                        info_class: fail_class,
                        out_is_null: true,
                        info_size: 0,
                        initial_returned: 0,
                    },
                ]
            );
            assert_eq!(
                *logs.borrow(),
                vec![format!(
                    "NtQuerySystemInformation({fail_class}) failed: NTSTATUS=0x{:08x} required_bytes={fail_required}",
                    fail_status as u32
                )]
            );

            let fail_closed = catch_unwind(|| query_system_information(ok_class));
            assert_eq!(
                panic_payload_str(fail_closed.expect_err("must fail closed").as_ref()),
                Some("NtQuerySystemInformation invoked in test without an active mock handler")
            );
        }

        // Part A: Four concurrent threads (main + 2 configured scoped workers + 1 empty-TLS
        // scoped worker) overlap simultaneously with distinct mocks, error sinks, payloads,
        // diagnostic messages, and an unconfigured peer that sees neither mock nor sink.
        {
            let rendezvous = AbortableRendezvous::new(4);
            let rv = &rendezvous;
            std::thread::scope(|s| {
                // Armed before spawns and retained through all assertions and explicit joins.
                let _main_abort = RendezvousAbortGuard(rv);
                let h1 = std::thread::Builder::new()
                    .name("query-seam-lane-1".to_owned())
                    .spawn_scoped(s, move || {
                        let _abort = RendezvousAbortGuard(rv);
                        run_isolated_lane(
                            rv,
                            102,
                            202,
                            0xC000_0005_u32 as i32,
                            MAXIMUM_QUERY_BYTES + 1,
                            &[0x21, 0x22, 0x23],
                        );
                    })
                    .expect("spawn lane 1 worker");
                let h2 = std::thread::Builder::new()
                    .name("query-seam-lane-2".to_owned())
                    .spawn_scoped(s, move || {
                        let _abort = RendezvousAbortGuard(rv);
                        run_isolated_lane(
                            rv,
                            103,
                            203,
                            0xC000_000D_u32 as i32,
                            MAXIMUM_QUERY_BYTES + 2,
                            &[0x31, 0x32, 0x33, 0x34],
                        );
                    })
                    .expect("spawn lane 2 worker");
                let h3 = std::thread::Builder::new()
                    .name("query-seam-empty-lane".to_owned())
                    .spawn_scoped(s, move || {
                        let _abort = RendezvousAbortGuard(rv);
                        assert!(!has_active_mock_os());
                        assert!(!has_active_err_sink());

                        rv.wait(RENDEZVOUS_TIMEOUT)
                            .expect("empty lane phase 1 rendezvous must complete");

                        // While all three configured lanes hold active mocks and sinks, this
                        // unconfigured peer observes empty TLS slots and fails closed.
                        assert!(!has_active_mock_os());
                        assert!(!has_active_err_sink());
                        let fail_closed = catch_unwind(|| query_system_information(104));
                        assert_eq!(
                            panic_payload_str(
                                fail_closed.expect_err("empty peer must fail closed").as_ref()
                            ),
                            Some(
                                "NtQuerySystemInformation invoked in test without an active mock handler"
                            )
                        );

                        rv.wait(RENDEZVOUS_TIMEOUT)
                            .expect("empty lane phase 2 rendezvous must complete");
                        assert!(!has_active_mock_os());
                        assert!(!has_active_err_sink());
                    })
                    .expect("spawn empty lane worker");

                run_isolated_lane(rv, 101, 201, 0xC000_0001_u32 as i32, 0, &[0x11, 0x12]);

                let r1 = h1.join();
                let r2 = h2.join();
                let r3 = h3.join();
                r1.expect("lane 1 worker must succeed");
                r2.expect("lane 2 worker must succeed");
                r3.expect("empty lane worker must succeed");
            });
        }

        // Part B: Panic-abort unwind witness. Worker 1 panics inside its mock handler after
        // Phase 1; its inner abort guard unblocks Worker 2 and main at Phase 2, Worker 1
        // verifies its own reset-before-drop observations before resuming its panic unwind,
        // and surviving peers keep using their own live distinct mocks + sinks cleanly.
        {
            let abort_rv = AbortableRendezvous::new(3);
            let rv = &abort_rv;
            std::thread::scope(|s| {
                let _main_abort = RendezvousAbortGuard(rv);
                let h1 = std::thread::Builder::new()
                    .name("query-seam-panic-worker".to_owned())
                    .spawn_scoped(s, move || {
                        let _outer_abort = RendezvousAbortGuard(rv);
                        let calls = RefCell::new(Vec::new());
                        let mock_obs = Cell::new(DropObservation::default());
                        let sink_obs = Cell::new(DropObservation::default());
                        let seen_mock_ctx = Cell::new(None);
                        let seen_sink_ctx = Cell::new(None);
                        let mock = TaggedQueryMock {
                            expected_class: 300,
                            fail_class: 399,
                            fail_status: 0xC000_0001_u32 as i32,
                            fail_required: 0,
                            payload: &[0x99],
                            panic_on_class: Some((301, "concurrent worker 1 mock panic")),
                            calls: &calls,
                            drop_obs: &mock_obs,
                            _drop_guard: DropObserverGuard::new(&mock_obs),
                        };
                        let sink = make_observed_sink(&sink_obs, |_msg| {});
                        let panic_res = catch_unwind(AssertUnwindSafe(|| {
                            let _inner_abort = RendezvousAbortGuard(rv);
                            with_err_sink(sink, || {
                                seen_sink_ctx.set(active_err_sink_ctx_addr());
                                with_mock_os(mock, || {
                                    seen_mock_ctx.set(active_mock_os_ctx_addr());
                                    rv.wait(RENDEZVOUS_TIMEOUT)
                                        .expect("phase 1 must complete");
                                    let _ = query_system_information(301);
                                });
                            });
                        }));
                        let err = panic_res.expect_err("worker 1 mock panic must unwind");
                        assert_eq!(
                            panic_payload_str(err.as_ref()),
                            Some("concurrent worker 1 mock panic")
                        );
                        assert!(seen_mock_ctx.get().is_some());
                        assert!(seen_sink_ctx.get().is_some());
                        assert_eq!(
                            mock_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: None,
                                sink_ctx_on_drop: seen_sink_ctx.get(),
                            }
                        );
                        assert_eq!(
                            sink_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: None,
                                sink_ctx_on_drop: None,
                            }
                        );
                        assert!(!has_active_mock_os());
                        assert!(!has_active_err_sink());
                        assert_eq!(calls.borrow().len(), 1);
                        assert_eq!(calls.borrow()[0].info_class, 301);
                        let fail_closed = catch_unwind(|| query_system_information(301));
                        assert_eq!(
                            panic_payload_str(
                                fail_closed.expect_err("worker 1 must fail closed").as_ref()
                            ),
                            Some(
                                "NtQuerySystemInformation invoked in test without an active mock handler"
                            )
                        );
                        resume_unwind(err);
                    })
                    .expect("spawn panicking worker");

                let h2 = std::thread::Builder::new()
                    .name("query-seam-survivor-worker".to_owned())
                    .spawn_scoped(s, move || {
                        let _abort = RendezvousAbortGuard(rv);
                        let calls = RefCell::new(Vec::new());
                        let logs = RefCell::new(Vec::new());
                        let mock_obs = Cell::new(DropObservation::default());
                        let sink_obs = Cell::new(DropObservation::default());
                        let seen_mock_ctx = Cell::new(None);
                        let seen_sink_ctx = Cell::new(None);
                        let mock = TaggedQueryMock {
                            expected_class: 302,
                            fail_class: 402,
                            fail_status: 0xC000_0005_u32 as i32,
                            fail_required: 0,
                            payload: &[0x55, 0x66],
                            panic_on_class: None,
                            calls: &calls,
                            drop_obs: &mock_obs,
                            _drop_guard: DropObserverGuard::new(&mock_obs),
                        };
                        with_err_sink(
                            make_observed_sink(&sink_obs, |msg| {
                                logs.borrow_mut().push(msg);
                            }),
                            || {
                                seen_sink_ctx.set(active_err_sink_ctx_addr());
                                with_mock_os(mock, || {
                                    seen_mock_ctx.set(active_mock_os_ctx_addr());
                                    rv.wait(RENDEZVOUS_TIMEOUT)
                                        .expect("phase 1 must complete");
                                    assert_eq!(
                                        query_system_information(302).as_bytes(),
                                        &[0x55, 0x66]
                                    );
                                    assert_eq!(
                                        rv.wait(RENDEZVOUS_TIMEOUT),
                                        Err("rendezvous aborted by peer"),
                                        "phase 2 must abort cleanly when peer panics"
                                    );
                                    // Surviving peer's mock and sink remain live and intact.
                                    assert_eq!(
                                        query_system_information(302).as_bytes(),
                                        &[0x55, 0x66]
                                    );
                                    assert!(query_system_information(402).is_empty());
                                });
                            },
                        );
                        assert!(seen_mock_ctx.get().is_some());
                        assert!(seen_sink_ctx.get().is_some());
                        assert_eq!(
                            mock_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: None,
                                sink_ctx_on_drop: seen_sink_ctx.get(),
                            }
                        );
                        assert_eq!(
                            sink_obs.get(),
                            DropObservation {
                                drop_count: 1,
                                mock_ctx_on_drop: None,
                                sink_ctx_on_drop: None,
                            }
                        );
                        assert!(!has_active_mock_os());
                        assert!(!has_active_err_sink());
                        assert_eq!(calls.borrow().len(), 5);
                        assert_eq!(
                            *logs.borrow(),
                            vec![
                                "NtQuerySystemInformation(402) failed: NTSTATUS=0xc0000005 required_bytes=0"
                                    .to_owned()
                            ]
                        );
                    })
                    .expect("spawn survivor worker");

                // Main thread also holds a live distinct mock + sink through the abort.
                let main_calls = RefCell::new(Vec::new());
                let main_logs = RefCell::new(Vec::new());
                let main_mock_obs = Cell::new(DropObservation::default());
                let main_sink_obs = Cell::new(DropObservation::default());
                let main_mock_ctx = Cell::new(None);
                let main_sink_ctx = Cell::new(None);
                let main_mock = TaggedQueryMock {
                    expected_class: 300,
                    fail_class: 400,
                    fail_status: 0xC000_0001_u32 as i32,
                    fail_required: 0,
                    payload: &[0x44],
                    panic_on_class: None,
                    calls: &main_calls,
                    drop_obs: &main_mock_obs,
                    _drop_guard: DropObserverGuard::new(&main_mock_obs),
                };
                with_err_sink(
                    make_observed_sink(&main_sink_obs, |msg| {
                        main_logs.borrow_mut().push(msg);
                    }),
                    || {
                        main_sink_ctx.set(active_err_sink_ctx_addr());
                        with_mock_os(main_mock, || {
                            main_mock_ctx.set(active_mock_os_ctx_addr());
                            rv.wait(RENDEZVOUS_TIMEOUT).expect("phase 1 must complete");
                            assert_eq!(
                                rv.wait(RENDEZVOUS_TIMEOUT),
                                Err("rendezvous aborted by peer"),
                                "phase 2 must abort cleanly when peer panics"
                            );
                            assert_eq!(query_system_information(300).as_bytes(), &[0x44]);
                            assert!(query_system_information(400).is_empty());
                        });
                    },
                );
                assert!(main_mock_ctx.get().is_some());
                assert!(main_sink_ctx.get().is_some());
                assert_eq!(
                    main_mock_obs.get(),
                    DropObservation {
                        drop_count: 1,
                        mock_ctx_on_drop: None,
                        sink_ctx_on_drop: main_sink_ctx.get(),
                    }
                );
                assert_eq!(
                    main_sink_obs.get(),
                    DropObservation {
                        drop_count: 1,
                        mock_ctx_on_drop: None,
                        sink_ctx_on_drop: None,
                    }
                );
                assert!(!has_active_mock_os());
                assert!(!has_active_err_sink());
                assert_eq!(main_calls.borrow().len(), 3);
                assert_eq!(
                    *main_logs.borrow(),
                    vec![
                        "NtQuerySystemInformation(400) failed: NTSTATUS=0xc0000001 required_bytes=0"
                            .to_owned()
                    ]
                );

                let r1 = h1.join();
                let r2 = h2.join();
                let w1_err = r1.expect_err("panicking worker must report its injected panic");
                assert_eq!(
                    panic_payload_str(w1_err.as_ref()),
                    Some("concurrent worker 1 mock panic")
                );
                r2.expect("survivor worker must complete cleanly");
            });
        }

        assert!(!has_active_mock_os());
        assert!(!has_active_err_sink());
    }

    #[test]
    fn kva_shadow_info_decoder_and_query_class_196() {
        assert_eq!(KernelVaShadowInfo::decode(&[]), None);
        assert_eq!(KernelVaShadowInfo::decode(&[0x01, 0x00, 0x00]), None);

        let disabled = KernelVaShadowInfo::decode(&0u32.to_le_bytes()).unwrap();
        assert!(!disabled.kva_shadow_enabled());
        assert!(!disabled.kva_shadow_user_global());
        assert!(!disabled.kva_shadow_pcid());
        assert!(!disabled.kva_shadow_invpcid());

        let enabled_pcid = KernelVaShadowInfo::decode(&(0x0Du32).to_le_bytes()).unwrap();
        assert!(enabled_pcid.kva_shadow_enabled());
        assert!(!enabled_pcid.kva_shadow_user_global());
        assert!(enabled_pcid.kva_shadow_pcid());
        assert!(enabled_pcid.kva_shadow_invpcid());

        let only_other_bits = KernelVaShadowInfo::decode(&0xFFFF_FFFEu32.to_le_bytes()).unwrap();
        assert!(!only_other_bits.kva_shadow_enabled());

        struct KvaMock {
            status: i32,
            flags: u32,
            returned: u32,
        }
        impl QueryOsMock for KvaMock {
            unsafe fn nt_query_system_information(
                &self,
                info_class: u32,
                info_out: *mut c_void,
                info_size: u32,
                returned_size: *mut u32,
            ) -> i32 {
                assert_eq!(info_class, SYSTEM_KERNEL_VA_SHADOW_INFORMATION_CLASS);
                assert_eq!(info_size, 4);
                // SAFETY: Caller passes aligned writable 4-byte output and `returned_size`.
                unsafe {
                    if self.status >= 0 {
                        let bytes = self.flags.to_le_bytes();
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), info_out.cast::<u8>(), 4);
                    }
                    returned_size.write(self.returned);
                }
                self.status
            }
        }

        // Enabled with returned == 4.
        with_mock_os(
            KvaMock {
                status: 0,
                flags: 0x0000_000D,
                returned: 4,
            },
            || {
                let info = query_kva_shadow_info().expect("valid KVA info");
                assert_eq!(info.raw_flags, 0x0000_000D);
                assert!(info.kva_shadow_enabled());
                assert_eq!(query_kva_shadow_enabled(), Some(true));
            },
        );

        // Disabled with returned == 0 (fixed-size success omitting ReturnLength).
        with_mock_os(
            KvaMock {
                status: 0,
                flags: 0x0000_0020,
                returned: 0,
            },
            || {
                assert_eq!(query_kva_shadow_enabled(), Some(false));
            },
        );

        // Short returned length (1..=3) rejected as malformed.
        with_mock_os(
            KvaMock {
                status: 0,
                flags: 1,
                returned: 2,
            },
            || {
                assert_eq!(query_kva_shadow_info(), None);
            },
        );

        // Error NTSTATUS returns None without logging.
        let errs = RefCell::new(Vec::<String>::new());
        with_err_sink(
            |msg| errs.borrow_mut().push(msg),
            || {
                with_mock_os(
                    KvaMock {
                        status: 0xC000_0003u32 as i32, // STATUS_INVALID_INFO_CLASS
                        flags: 1,
                        returned: 0,
                    },
                    || {
                        assert_eq!(query_kva_shadow_enabled(), None);
                    },
                );
            },
        );
        assert!(errs.borrow().is_empty());
    }
}
