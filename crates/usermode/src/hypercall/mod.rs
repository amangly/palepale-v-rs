//! Usermode hypercall client wrappers and `cpuid` dispatch stub.
//!
//! Reference source:
//! - `reference-hyper-reV/usermode/src/hypercall/hypercall.hpp`
//! - `reference-hyper-reV/usermode/src/hypercall/hypercall.cpp`
//! - `reference-hyper-reV/usermode/src/hypercall/hc_stub.asm`

#[cfg(not(target_arch = "x86_64"))]
compile_error!("usermode::hypercall requires x86_64");

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::fmt;
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};

use shared::hypercall::{
    BIND_SESSION_ACK, BOOT_KEY_VAR_NAME, BOOT_KEY_VAR_NAME_UTF16, BOOT_KEY_VAR_SIZE,
    BOOT_KEY_VENDOR_GUID_STR, DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG, DUAL_MAP_FLAG_BACKING_VA,
    DUAL_MAP_FLAG_MASK, DUAL_MAP_FLAG_SHADOW_RX, DUAL_MAP_RESP_ACK_BIT, DUAL_MAP_RESP_EPOCH_SHIFT,
    DUAL_MAP_RESP_QUIESCED_BIT, DUAL_MAP_RESP_STATUS_MASK, DualMapRequest, DualMapResponse,
    DualMapStatus, HOOK_SHADOW_FLAG_MASK, HOOK_SHADOW_PAGE_SIZE, HcInfo, HcMemStatus, HcParams,
    HcType, HookShadowRequest, HookSwapPairRequest, KERNEL_CR3_FLAG_MASK, KERNEL_CR3_FLAG_REFRESH,
    MAX_MEM_OP_LEN, MEM_OP_FLAG_PHYSICAL, MEM_OP_RESP_STATUS_MASK, MemOpRequest, MemOpResponse,
    UNBIND_SESSION_ACK, is_valid_key_value, normalize_cr3,
};
use shared::log::LogEntry;

use crate::arch::PAGE_SIZE;
use crate::nt::alloc::VirtualAllocBuf;
#[cfg(all(windows, not(miri)))]
use crate::nt::priv_guard::PrivilegeGuard;
#[cfg(all(windows, not(miri)))]
use windows_sys::Win32::Foundation::GetLastError;
#[cfg(all(windows, not(miri)))]
use windows_sys::Win32::System::Threading::{Sleep, SwitchToThread};
#[cfg(all(windows, not(miri)))]
use windows_sys::Win32::System::WindowsProgramming::GetFirmwareEnvironmentVariableExW;

/// Bounded retry budget for [`acquire_kernel_cr3`] / [`acquire_kernel_cr3_refresh`].
pub const KERNEL_CR3_ACQUIRE_ATTEMPTS: usize = 20;

/// Strictly bounded per-chunk attempt budget for [`mem_read`] / [`mem_write`] recovery on
/// genuinely transient caller-buffer failures (`LocalLockFailed`,
/// `HcMemStatus::BufferTranslationFailed`, or `HcMemStatus::InvalidAddress` on a freshly
/// allocated staging buffer).
pub const MEM_OP_MAX_ATTEMPTS: usize = 3;

const MAX_MEM_OP_CHUNK: usize = MAX_MEM_OP_LEN as usize;
const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;

// Win32 error codes mapped cleanly in both Windows native and host/Miri unit tests.
const WIN32_ERROR_FILE_NOT_FOUND: u32 = 2;
const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
const WIN32_ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const WIN32_ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;

/// Process-global per-boot 48-bit hypercall authentication key initialized once at startup
/// from the volatile UEFI runtime variable (`PalePaleHcKey`) via [`init_boot_key_from_uefi`]
/// (or injected in tests via [`init_key`] / [`with_test_key`]).
///
/// `0` means uninitialized (fail-closed: [`send`] dispatches nothing and returns `0`).
static RUNTIME_KEY: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
std::thread_local! {
    /// Per-thread test override for [`active_key`]:
    /// - `None`: fall through to [`RUNTIME_KEY`].
    /// - `Some(Some(k))`: force key `k` (if valid).
    /// - `Some(None)`: force uninitialized (`None`) regardless of [`RUNTIME_KEY`].
    static TEST_KEY_OVERRIDE: core::cell::Cell<Option<Option<u64>>> = const { core::cell::Cell::new(None) };
}

/// Errors returned while loading or initializing the per-boot hypercall key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootKeyError {
    /// Failed to enable `SeSystemEnvironmentPrivilege` (`LUID 22`).
    PrivilegeDenied { status: i32 },
    /// The volatile UEFI runtime variable `PalePaleHcKey` was not found (e.g., `uefi-boot`
    /// did not run this boot, `efi::boot_key::init` failed, or firmware dropped volatile RT
    /// variables across `ExitBootServices`).
    VariableNotFound { win32_error: u32 },
    /// Firmware or OS rejected reading `PalePaleHcKey` due to missing elevation/privilege.
    AccessDenied { win32_error: u32 },
    /// `GetFirmwareEnvironmentVariableExW` failed with another Win32 error code.
    ReadFailed { win32_error: u32 },
    /// Variable payload length did not match the expected 8-byte `u64`.
    InvalidLength { actual: usize },
    /// Variable or supplied key value was `0` (uninitialized) or exceeded 48 bits.
    InvalidKeyValue(u64),
    /// [`init_key`] was called with a different key after a runtime key was already installed.
    AlreadyInitialized,
}

impl fmt::Display for BootKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::PrivilegeDenied { status } => write!(
                f,
                "failed to enable SeSystemEnvironmentPrivilege (NTSTATUS=0x{:08x}); run elevated as Administrator",
                status as u32
            ),
            Self::VariableNotFound { win32_error } => write!(
                f,
                "UEFI runtime variable '{}' ({}) not found (Win32 error {}); verify uefi-boot ran this boot and firmware preserved volatile RT variables",
                BOOT_KEY_VAR_NAME, BOOT_KEY_VENDOR_GUID_STR, win32_error
            ),
            Self::AccessDenied { win32_error } => write!(
                f,
                "access denied reading UEFI runtime variable '{}' (Win32 error {}); run elevated as Administrator",
                BOOT_KEY_VAR_NAME, win32_error
            ),
            Self::ReadFailed { win32_error } => write!(
                f,
                "failed to read UEFI runtime variable '{}' ({}) (Win32 error {})",
                BOOT_KEY_VAR_NAME, BOOT_KEY_VENDOR_GUID_STR, win32_error
            ),
            Self::InvalidLength { actual } => write!(
                f,
                "UEFI runtime variable '{}' had unexpected length {} bytes (expected {})",
                BOOT_KEY_VAR_NAME, actual, BOOT_KEY_VAR_SIZE
            ),
            Self::InvalidKeyValue(val) => write!(
                f,
                "invalid per-boot hypercall key value 0x{val:016x} (expected non-zero 48-bit key)"
            ),
            Self::AlreadyInitialized => {
                write!(f, "runtime hypercall key is already initialized to a different value")
            }
        }
    }
}

impl std::error::Error for BootKeyError {}

/// Initializes the process-global per-boot 48-bit hypercall key once at startup.
///
/// Rejects `0` and values with non-zero upper 16 bits. Calling again with the exact same
/// key is idempotent (`Ok(())`); attempting to change an already-initialized key returns
/// [`BootKeyError::AlreadyInitialized`].
pub fn init_key(key: u64) -> Result<(), BootKeyError> {
    if !is_valid_key_value(key) {
        return Err(BootKeyError::InvalidKeyValue(key));
    }
    match RUNTIME_KEY.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(()),
        Err(existing) if existing == key => Ok(()),
        Err(_) => Err(BootKeyError::AlreadyInitialized),
    }
}

/// Returns the active 48-bit per-boot hypercall key, or `None` if uninitialized.
#[must_use]
#[inline]
pub fn active_key() -> Option<u64> {
    #[cfg(test)]
    if let Some(override_opt) = TEST_KEY_OVERRIDE.with(core::cell::Cell::get) {
        return override_opt.filter(|&k| is_valid_key_value(k));
    }

    let k = RUNTIME_KEY.load(Ordering::Acquire);
    if is_valid_key_value(k) { Some(k) } else { None }
}

/// Runs `body` with a thread-local test key override (`Some(key)` or `None` for uninitialized),
/// restoring the previous override on normal return or panic unwind.
#[cfg(test)]
pub(crate) fn with_test_key<R>(key: Option<u64>, body: impl FnOnce() -> R) -> R {
    struct KeyOverrideGuard(Option<Option<u64>>);
    impl Drop for KeyOverrideGuard {
        fn drop(&mut self) {
            TEST_KEY_OVERRIDE.with(|slot| slot.set(self.0));
        }
    }
    let prev = TEST_KEY_OVERRIDE.with(|slot| slot.replace(Some(key)));
    let _guard = KeyOverrideGuard(prev);
    body()
}

/// Injectable core for read-only UEFI boot-key retrieval.
///
/// Per UEFI Spec §8.2 (`SetVariable`), volatile (`BS | RT`, non-`NV`) runtime variables are
/// read-only after `ExitBootServices` and cannot be modified or deleted at OS runtime. They
/// remain restricted to elevated Administrator processes holding `SeSystemEnvironmentPrivilege`
/// and vanish automatically on reboot.
///
/// Sequence:
/// 1. Acquires `SeSystemEnvironmentPrivilege` via `acquire_priv` (held across the read).
/// 2. Reads [`BOOT_KEY_VAR_NAME`] under [`BOOT_KEY_VENDOR_GUID_STR`] via `read_var`.
/// 3. Validates exact 8-byte payload length and non-zero 48-bit key format.
/// 4. Returns `Ok(key)` without attempting any runtime UEFI variable write/delete.
pub fn load_boot_key_with<G, FPriv, FRead>(
    acquire_priv: FPriv,
    read_var: FRead,
) -> Result<u64, BootKeyError>
where
    FPriv: FnOnce() -> Result<G, i32>,
    FRead: FnOnce(&str, &str) -> Result<Vec<u8>, u32>,
{
    let _priv_guard = acquire_priv().map_err(|status| BootKeyError::PrivilegeDenied { status })?;

    let bytes = read_var(BOOT_KEY_VAR_NAME, BOOT_KEY_VENDOR_GUID_STR).map_err(|code| match code {
        WIN32_ERROR_FILE_NOT_FOUND | WIN32_ERROR_ENVVAR_NOT_FOUND => {
            BootKeyError::VariableNotFound { win32_error: code }
        }
        WIN32_ERROR_ACCESS_DENIED | WIN32_ERROR_PRIVILEGE_NOT_HELD => {
            BootKeyError::AccessDenied { win32_error: code }
        }
        _ => BootKeyError::ReadFailed { win32_error: code },
    })?;

    if bytes.len() != BOOT_KEY_VAR_SIZE {
        return Err(BootKeyError::InvalidLength {
            actual: bytes.len(),
        });
    }

    let raw_arr: [u8; BOOT_KEY_VAR_SIZE] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| BootKeyError::InvalidLength {
            actual: bytes.len(),
        })?;
    let key = u64::from_le_bytes(raw_arr);
    if !is_valid_key_value(key) {
        return Err(BootKeyError::InvalidKeyValue(key));
    }

    Ok(key)
}

#[cfg(all(windows, not(miri)))]
fn encode_wide_nul(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Reads the per-boot 48-bit hypercall key from the volatile (`BS | RT`, non-`NV`) UEFI runtime
/// variable `PalePaleHcKey` using `GetFirmwareEnvironmentVariableExW` (requiring Administrator
/// elevation and `SeSystemEnvironmentPrivilege`).
///
/// Per UEFI Spec §8.2, volatile `BS | RT` variables are read-only after `ExitBootServices`, so
/// this function intentionally never calls `SetFirmwareEnvironmentVariableExW` at OS runtime.
/// Never falls back to any static key on failure.
#[cfg(all(windows, not(miri)))]
pub fn load_boot_key_from_uefi() -> Result<u64, BootKeyError> {
    let guid_wide = encode_wide_nul(BOOT_KEY_VENDOR_GUID_STR);
    load_boot_key_with(PrivilegeGuard::try_system_environment, |_name, _guid| {
        // Read into a 16-byte buffer so any unexpectedly oversized variable is detected
        // as `InvalidLength` rather than `ERROR_INSUFFICIENT_BUFFER`.
        let mut buf = [0u8; 16];
        let mut attrs: u32 = 0;
        // SAFETY: `BOOT_KEY_VAR_NAME_UTF16` and `guid_wide` are NUL-terminated UTF-16LE
        // strings; `buf` is writable for `buf.len()` bytes and `attrs` is a live `u32`.
        let read = unsafe {
            GetFirmwareEnvironmentVariableExW(
                BOOT_KEY_VAR_NAME_UTF16.as_ptr(),
                guid_wide.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &raw mut attrs,
            )
        };
        if read == 0 {
            // SAFETY: Reads the calling thread's Win32 last-error code.
            return Err(unsafe { GetLastError() });
        }
        let n = usize::try_from(read).unwrap_or(0).min(buf.len());
        Ok(buf[..n].to_vec())
    })
}

#[cfg(not(all(windows, not(miri))))]
pub fn load_boot_key_from_uefi() -> Result<u64, BootKeyError> {
    Err(BootKeyError::ReadFailed { win32_error: 1 })
}

/// Loads the per-boot hypercall key from the volatile (`BS | RT`) UEFI runtime variable and
/// initializes the process-global runtime key for all subsequent hypercalls.
pub fn init_boot_key_from_uefi() -> Result<u64, BootKeyError> {
    let key = load_boot_key_from_uefi()?;
    init_key(key)?;
    Ok(key)
}

// Compile-time ABI pins for the `HcParams` layout consumed by `send_hypercall`
// (`[rcx + 0..=40]`) and the 64-bit return / `LogEntry` / `MemOp*` alignment invariants.
const _: () = assert!(size_of::<usize>() == 8);
const _: () = assert!(size_of::<HcInfo>() == 8);
const _: () = assert!(align_of::<HcInfo>() == 8);
const _: () = assert!(size_of::<HcParams>() == 48);
const _: () = assert!(align_of::<HcParams>() == 8);
const _: () = assert!(offset_of!(HcParams, info) == 0);
const _: () = assert!(offset_of!(HcParams, args) == 8);
const _: () = assert!(size_of::<[u64; 5]>() == 40);
const _: () = assert!(size_of::<LogEntry>() == 184);
const _: () = assert!(align_of::<LogEntry>() == 8);
const _: () = assert!(HcType::MemRead as u64 == 11);
const _: () = assert!(HcType::MemWrite as u64 == 12);
const _: () = assert!(HcType::HookSwap as u64 == 13);
const _: () = assert!(HcType::HookSwapPair as u64 == 14);
const _: () = assert!(HcType::BindSession as u64 == 15);
const _: () = assert!(HcType::UnbindSession as u64 == 16);
const _: () = assert!(HcType::KernelCr3 as u64 == 17);
const _: () = assert!(HcType::DualMapSet as u64 == 18);
const _: () = assert!(HcType::DualMapRemove as u64 == 19);
const _: () = assert!(DUAL_MAP_FLAG_BACKING_VA == 1);
const _: () = assert!(DUAL_MAP_FLAG_ALLOW_A_EQ_ORIG == 2);
const _: () = assert!(DUAL_MAP_FLAG_SHADOW_RX == 4);
const _: () = assert!(DUAL_MAP_FLAG_MASK == 7);
const _: () = assert!(DUAL_MAP_RESP_STATUS_MASK == 0xFFFF);
const _: () = assert!(DUAL_MAP_RESP_QUIESCED_BIT == (1u64 << 16));
const _: () = assert!(DUAL_MAP_RESP_ACK_BIT == (1u64 << 31));
const _: () = assert!(DUAL_MAP_RESP_EPOCH_SHIFT == 32);
const _: () = assert!(size_of::<DualMapRequest>() == 40);
const _: () = assert!(align_of::<DualMapRequest>() == 8);
const _: () = assert!(size_of::<DualMapStatus>() == 2);
const _: () = assert!(align_of::<DualMapStatus>() == 2);
const _: () = assert!(size_of::<DualMapResponse>() == 8);
const _: () = assert!(align_of::<DualMapResponse>() == 8);
const _: () = assert!(KERNEL_CR3_FLAG_REFRESH == 1);
const _: () = assert!(KERNEL_CR3_FLAG_MASK == KERNEL_CR3_FLAG_REFRESH);
const _: () = assert!(KERNEL_CR3_ACQUIRE_ATTEMPTS == 20);
const _: () = assert!(MEM_OP_MAX_ATTEMPTS == 3);
const _: () = assert!(BIND_SESSION_ACK == 0x4856_4249_4E44_0001);
const _: () = assert!(UNBIND_SESSION_ACK == 0x4856_554E_4244_0001);
const _: () = assert!(MAX_MEM_OP_LEN == 64 * 1024);
const _: () = assert!(MAX_MEM_OP_CHUNK == 64 * 1024);
const _: () = assert!(PAGE_SIZE_USIZE == 4096);
const _: () = assert!(MAX_MEM_OP_CHUNK.is_multiple_of(PAGE_SIZE_USIZE));
const _: () = assert!(size_of::<MemOpRequest>() == 40);
const _: () = assert!(align_of::<MemOpRequest>() == 8);
const _: () = assert!(size_of::<MemOpResponse>() == 8);
const _: () = assert!(align_of::<MemOpResponse>() == 8);
const _: () = assert!(HOOK_SHADOW_PAGE_SIZE == PAGE_SIZE);
const _: () = assert!(HOOK_SHADOW_FLAG_MASK == 0);
const _: () = assert!(size_of::<HookShadowRequest>() == 40);
const _: () = assert!(align_of::<HookShadowRequest>() == 8);
const _: () = assert!(offset_of!(HookShadowRequest, target_gpa) == 0);
const _: () = assert!(offset_of!(HookShadowRequest, staging_va) == 8);
const _: () = assert!(offset_of!(HookShadowRequest, staging_len) == 16);
const _: () = assert!(offset_of!(HookShadowRequest, flags) == 24);
const _: () = assert!(offset_of!(HookShadowRequest, reserved) == 32);
const _: () = assert!(size_of::<HookSwapPairRequest>() == 40);
const _: () = assert!(align_of::<HookSwapPairRequest>() == 8);
const _: () = assert!(offset_of!(HookSwapPairRequest, target0_gpa) == 0);
const _: () = assert!(offset_of!(HookSwapPairRequest, staging0_va) == 8);
const _: () = assert!(offset_of!(HookSwapPairRequest, target1_gpa) == 16);
const _: () = assert!(offset_of!(HookSwapPairRequest, staging1_va) == 24);
const _: () = assert!(offset_of!(HookSwapPairRequest, staging_len) == 32);

/// Builds the 48-byte `HcParams` payload for an explicit 48-bit `key`.
#[inline]
const fn build_params_with_key(hc_type: HcType, key: u64, args: [u64; 5]) -> HcParams {
    HcParams {
        info: HcInfo::new(hc_type, key),
        args,
    }
}

/// Builds the 48-byte `HcParams` payload using the initialized per-boot runtime key,
/// returning `None` fail-closed if no runtime key has been initialized.
#[inline]
fn build_params(hc_type: HcType, args: [u64; 5]) -> Option<HcParams> {
    let key = active_key()?;
    Some(build_params_with_key(hc_type, key, args))
}

/// Low-level `cpuid` hypercall stub matching `hc_stub.asm::send_hypercall`.
///
/// Loads `args[0..5]` from `[rcx + 8..=40]` into `rdx`, `r8`, `r9`, `r10`, `r11`,
/// loads `info` from `[rcx]` into `rcx`, zeroes `eax` for deterministic CPUID leaf 0
/// when the hypervisor attachment is absent, preserves `rbx` (sometimes reserved by
/// LLVM and nonvolatile on Win64) across `cpuid` via a compiler-allocated `out(reg)`
/// scratch register while leaving `rsp` unchanged inside the `asm!` body, and returns
/// the full 64-bit `rax`.
///
/// Actual emitted machine code and Win64 unwind metadata verification remain pending
/// later native codegen gates.
///
/// # Safety
/// - `params` must point to a valid, initialized, 8-byte-aligned `HcParams` for the
///   entire duration of the call.
/// - Either the compatible `hyperv-attachment` hypercall handler matching
///   `shared::hypercall` is active in Ring -1 and all operation-specific memory,
///   mapping, residency, and aliasing preconditions are satisfied, or no attachment
///   is active (for leaf-0 probe semantics).
#[cfg(target_arch = "x86_64")]
#[cfg_attr(all(test, miri), allow(dead_code))]
unsafe fn send_hypercall(params: *const HcParams) -> u64 {
    let ret: u64;
    // SAFETY: Caller guarantees `params` is a valid, aligned, initialized `HcParams`
    // pointer and upholds all hypervisor ABI, memory, residency, and aliasing contracts.
    // `cpuid` clobbers `rbx`, which LLVM sometimes reserves internally (preventing an
    // explicit `rbx` operand). Using `saved_rbx = out(reg) _` (early-clobber, never
    // `lateout`) keeps the scratch disjoint from `params` (`rcx`) and all fixed
    // hypercall inputs/outputs (`rax`, `rcx`, `rdx`, `r8`..=`r11`): when LLVM selects
    // a register other than `rbx`, the `mov` pair saves and restores `rbx` across
    // `cpuid`; when LLVM selects `rbx` itself, `out(reg)` already marks it clobbered
    // so the compiler handles any required preservation. `rsp` remains unchanged inside
    // the `asm!` body (actual emitted instructions and Win64 unwind metadata
    // verification remain pending later native codegen gates). `xor eax, eax` modifies
    // RFLAGS (`preserves_flags` is omitted). The hypervisor may read or write guest
    // memory during `cpuid` (`nomem`, `readonly`, and `pure` are omitted). `nostack`
    // governs stack usage below `rsp` / in a red-zone rather than reads through
    // `params`, and is conservatively omitted.
    unsafe {
        asm!(
            "mov {saved_rbx:r}, rbx",
            "mov rdx, qword ptr [rcx + 8]",
            "mov r8,  qword ptr [rcx + 16]",
            "mov r9,  qword ptr [rcx + 24]",
            "mov r10, qword ptr [rcx + 32]",
            "mov r11, qword ptr [rcx + 40]",
            "mov rcx, qword ptr [rcx]",
            "xor eax, eax",
            "cpuid",
            "mov rbx, {saved_rbx:r}",
            saved_rbx = out(reg) _,
            inout("rcx") params => _,
            out("rax") ret,
            out("rdx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
        );
    }
    ret
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_hypercall(params: *const HcParams) -> u64 {
    // SAFETY: Caller upholds all preconditions of `send_hypercall`.
    unsafe { send_hypercall(params) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_hypercall(params: *const HcParams) -> u64 {
    // SAFETY: `params` is a valid, aligned, initialized `HcParams` for this call.
    unsafe { test_transport::dispatch(params) }
}

/// Builds `HcParams` on the stack using the initialized runtime key and dispatches it via the
/// active transport. Returns `0` fail-closed without issuing `cpuid` if no key is initialized.
///
/// # Safety
/// Caller must uphold all hardware, hypervisor ABI, memory, residency, lifetime,
/// and aliasing preconditions required by `hc_type` and `args`.
#[inline]
unsafe fn send(hc_type: HcType, args: [u64; 5]) -> u64 {
    let Some(params) = build_params(hc_type, args) else {
        return 0;
    };
    // SAFETY: `params` is a live, initialized, 8-byte-aligned stack `HcParams`
    // for the full duration of `dispatch_hypercall`, and the caller upholds all
    // hypercall-specific preconditions.
    unsafe { dispatch_hypercall(&raw const params) }
}

/// Sends `HcType::BindSession` (`15`) to bind (or re-bind) the calling process's current
/// normalized guest `CR3` in Ring -1 using the per-boot key.
///
/// Returns `true` iff Ring -1 acknowledged with [`BIND_SESSION_ACK`].
///
/// # Safety
/// Either the compatible `hyperv-attachment` handler is active in Ring -1, or no attachment
/// is loaded (in which case hardware executes ordinary `cpuid` leaf 0 whose zero-extended
/// 32-bit `rax` never equals `BIND_SESSION_ACK`).
pub unsafe fn bind_session() -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::BindSession, [0; 5]) == BIND_SESSION_ACK }
}

/// Sends `HcType::BindSession` (`15`) with an explicit `expected_cr3` assertion in `args[0]`.
///
/// # Safety
/// Same preconditions as [`bind_session`].
pub unsafe fn bind_session_with_cr3(expected_cr3: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::BindSession, [expected_cr3, 0, 0, 0, 0]) == BIND_SESSION_ACK }
}

/// Sends `HcType::UnbindSession` (`16`) to atomically clear Ring -1's `BOUND_CR3` back to `0`
/// when the calling process currently owns the bound session.
///
/// Returns `true` iff Ring -1 acknowledged with [`UNBIND_SESSION_ACK`].
///
/// # Safety
/// Same preconditions as [`bind_session`].
pub unsafe fn unbind_session() -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::UnbindSession, [0; 5]) == UNBIND_SESSION_ACK }
}

/// Sends `HcType::Test` (`0`) and returns the raw 64-bit hypervisor response.
///
/// # Safety
/// Either the compatible `hyperv-attachment` handler is active in Ring -1 and ready
/// to service `HcType::Test`, or no attachment is loaded (in which case hardware
/// executes ordinary `cpuid` leaf 0 while preserving `rbx`).
pub unsafe fn test() -> u64 {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::Test, [0; 5]) }
}

/// Sends `HcType::CurrCr3` (`1`) and returns the current guest CR3 snapshot.
///
/// Because usermode hypercalls execute at CPL 3, this returns the hardware CPL-3 `CR3`
/// (`KPROCESS.UserDirectoryTableBase` under Windows KVA Shadow / KPTI, or the unified
/// `KPROCESS.DirectoryTableBase` when KVA Shadow is inactive). Use [`kernel_cr3`] or
/// [`acquire_kernel_cr3`] to obtain a kernel-capable `CR3` for upper-half kernel VAs.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1. The returned CR3 is
/// a point-in-time value for the executing logical processor; callers using it for
/// subsequent virtual-memory hypercalls must account for address-space lifetime
/// and thread scheduling.
pub unsafe fn curr_cr3() -> u64 {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::CurrCr3, [0; 5]) }
}

/// Sends `HcType::KernelCr3` (`17`) with `(probe_va, flags)` to query or arm capture of a
/// validated normalized kernel `CR3` capable of translating `probe_va` (e.g., `ntoskrnl.exe`
/// base).
///
/// - On non-KVA-Shadow systems with `refresh == false`, Ring -1 validates that the caller's own
///   `CR3` translates `probe_va` and returns the normalized caller `CR3` immediately without
///   arming CPL-0 capture.
/// - On KVA-Shadow (KPTI) systems, Ring -1 returns a validated cached CPL-0 kernel `CR3` if
///   available (and `!refresh`), or clears any stale capture, arms on-demand CPL-0 observation
///   for `probe_va`, and returns `0`.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1 and bound to the calling session.
pub unsafe fn kernel_cr3(probe_va: u64, refresh: bool) -> u64 {
    let flags = if refresh { KERNEL_CR3_FLAG_REFRESH } else { 0 };
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::KernelCr3, [probe_va, flags, 0, 0, 0]) }
}

/// Injectable bounded retry loop for acquiring a validated kernel `CR3` translating `probe_va`.
///
/// - Sends `refresh = refresh_first` on attempt `0` and `refresh = false` on subsequent attempts.
/// - Returns immediately on the first non-zero normalized `CR3` (zero yields/sleeps on the
///   non-KVA fast path or cached hit).
/// - Between failed attempts (`attempt + 1 < max_attempts`), executes `yield_cpu` (`SwitchToThread`)
///   on the first retry (`attempt == 0`) to enter CPL 0 without sleeping, then `sleep_1ms`
///   (`Sleep(1)`) on subsequent retries to force kernel scheduling / idle VMEXITs.
/// - Returns `None` if `probe_va == 0`, `max_attempts == 0`, or all attempts return `0`.
pub fn acquire_kernel_cr3_with<FQuery, FYield, FSleep>(
    probe_va: u64,
    refresh_first: bool,
    max_attempts: usize,
    mut query: FQuery,
    mut yield_cpu: FYield,
    mut sleep_1ms: FSleep,
) -> Option<u64>
where
    FQuery: FnMut(u64, bool) -> u64,
    FYield: FnMut(),
    FSleep: FnMut(),
{
    if probe_va == 0 || max_attempts == 0 {
        return None;
    }

    for attempt in 0..max_attempts {
        let refresh = refresh_first && attempt == 0;
        let cr3 = normalize_cr3(query(probe_va, refresh));
        if cr3 != 0 {
            return Some(cr3);
        }
        if attempt + 1 < max_attempts {
            if attempt == 0 {
                yield_cpu();
            } else {
                sleep_1ms();
            }
        }
    }

    None
}

#[cfg(all(windows, not(miri)))]
#[inline]
fn os_yield_cpu() {
    // SAFETY: Win32 `SwitchToThread` takes no arguments and enters CPL 0 (`NtYieldExecution`).
    let _ = unsafe { SwitchToThread() };
}

#[cfg(not(all(windows, not(miri))))]
#[inline]
fn os_yield_cpu() {
    std::thread::yield_now();
}

#[cfg(all(windows, not(miri)))]
#[inline]
fn os_sleep_1ms() {
    // SAFETY: Win32 `Sleep(1)` enters CPL 0 (`NtDelayExecution`) for 1 ms.
    unsafe { Sleep(1) };
}

#[cfg(not(all(windows, not(miri))))]
#[inline]
fn os_sleep_1ms() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}

/// Acquires a validated normalized kernel `CR3` translating `probe_va` via `HcType::KernelCr3`
/// with bounded retry (`SwitchToThread` then `Sleep(1)`, up to [`KERNEL_CR3_ACQUIRE_ATTEMPTS`]).
///
/// On non-KVA systems this succeeds on attempt 0 with zero yields or sleeps.
///
/// # Safety
/// Same preconditions as [`kernel_cr3`].
pub unsafe fn acquire_kernel_cr3(probe_va: u64) -> Option<u64> {
    acquire_kernel_cr3_with(
        probe_va,
        false,
        KERNEL_CR3_ACQUIRE_ATTEMPTS,
        |va, refresh| {
            // SAFETY: Forwarded to caller contract.
            unsafe { kernel_cr3(va, refresh) }
        },
        os_yield_cpu,
        os_sleep_1ms,
    )
}

/// Forces a fresh CPL-0 kernel `CR3` capture (`KERNEL_CR3_FLAG_REFRESH` on attempt 0) and polls
/// with bounded retry (`SwitchToThread` then `Sleep(1)`, up to [`KERNEL_CR3_ACQUIRE_ATTEMPTS`]).
///
/// # Safety
/// Same preconditions as [`kernel_cr3`].
pub unsafe fn acquire_kernel_cr3_refresh(probe_va: u64) -> Option<u64> {
    acquire_kernel_cr3_with(
        probe_va,
        true,
        KERNEL_CR3_ACQUIRE_ATTEMPTS,
        |va, refresh| {
            // SAFETY: Forwarded to caller contract.
            unsafe { kernel_cr3(va, refresh) }
        },
        os_yield_cpu,
        os_sleep_1ms,
    )
}

/// Sends `HcType::TranslateVa` (`4`) to translate `va` under `cr3` to a guest physical
/// address (or `0` on failure).
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `cr3` must be a valid, live guest CR3 page-table root for the duration of the call.
/// - The returned GPA is a point-in-time translation; callers relying on it afterward
///   must ensure the page remains pinned/resident (e.g. via `VirtualLock`).
pub unsafe fn translate_va(cr3: u64, va: u64) -> u64 {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::TranslateVa, [cr3, va, 0, 0, 0]) }
}

/// Sends `HcType::HookAdd` (`5`) to install a SLAT shadow hook on `target_gpa` backed by a
/// freshly allocated 4 KiB Ring -1 hidden-heap page populated from the caller's transient
/// staging buffer `(staging_va, staging_len)`.
///
/// Ring -1 validates `[staging_va, staging_va + staging_len)` (`staging_len == 4096`) under the
/// caller's current `CR3` and `HYPERV` SLAT with `PhysMemGuard`, copies the 4 KiB staging image
/// into a Ring -1 hidden-heap shadow page, publishes `HYPERV` (`RW`) and `SHADOW` (`RWX`, hidden
/// heap HPA), and broadcasts a SLAT shootdown. The caller may free the transient staging buffer
/// immediately once `hook_add` returns.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `target_gpa` must be a valid guest physical address of a resident code page.
/// - `staging_va` must refer to a valid, resident, pre-faulted, working-set-locked (`VirtualLock`)
///   initialized `staging_len`-byte buffer with exposed readable provenance for the duration of
///   the hypercall (`PORTING.md` §5 #13), containing valid code/data compatible with guest
///   execution.
pub unsafe fn hook_add(target_gpa: u64, staging_va: u64, staging_len: u64) -> bool {
    let req = HookShadowRequest {
        target_gpa,
        staging_va,
        staging_len,
        flags: 0,
        reserved: 0,
    };
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HookAdd, req.to_args()) != 0 }
}

/// Sends `HcType::HookRemove` (`6`) to remove an active SLAT shadow hook on `target_gpa` and
/// schedule deferred epoch-acknowledged reclamation of its Ring -1-owned shadow page.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `target_gpa` must be a valid GPA and callers must ensure no concurrent execution relies on
///   the hook after removal.
pub unsafe fn hook_remove(target_gpa: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HookRemove, [target_gpa, 0, 0, 0, 0]) != 0 }
}

/// Sends `HcType::HookSwap` (`13`) to allocate a fresh Ring -1 hidden-heap shadow page populated
/// from the caller's transient staging buffer `(staging_va, staging_len)`, atomically replace
/// ONLY the published `SHADOW` leaf PFN of an already-hooked `target_gpa`, broadcast a bounded
/// epoch-acked SLAT shootdown, and defer reclamation of the superseded Ring -1-owned shadow page
/// until every vCPU acknowledges the shootdown epoch.
///
/// The caller may free the transient staging buffer immediately once `hook_swap` returns.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `target_gpa` must identify an already-active SLAT shadow hook installed via `hook_add`.
/// - `staging_va` must refer to a valid, resident, pre-faulted, working-set-locked (`VirtualLock`)
///   initialized `staging_len`-byte buffer (`4096`) with exposed readable provenance for the
///   duration of the hypercall (`PORTING.md` §5 #13), containing valid code/data compatible with
///   guest execution.
pub unsafe fn hook_swap(target_gpa: u64, staging_va: u64, staging_len: u64) -> bool {
    let req = HookShadowRequest {
        target_gpa,
        staging_va,
        staging_len,
        flags: 0,
        reserved: 0,
    };
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HookSwap, req.to_args()) != 0 }
}

/// Sends `HcType::HookSwapPair` (`14`) to stage two fresh Ring -1 hidden-heap shadow pages from
/// the caller's transient staging buffers (`staging0_va`, `staging1_va`, each `staging_len`
/// bytes) and atomically replace the published `SHADOW` leaf PFNs of two distinct already-hooked
/// pages (`target0_gpa`, `target1_gpa`) in a single Ring -1 lock acquisition and single bounded
/// epoch-acked SLAT shootdown.
///
/// Both transient staging buffers may be freed immediately once `hook_swap_pair` returns.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// Same preconditions as [`hook_swap`] applied to both `(target0_gpa, staging0_va)` and
/// `(target1_gpa, staging1_va)`, with `target0_gpa` and `target1_gpa` on distinct 4 KiB pages.
pub unsafe fn hook_swap_pair(
    target0_gpa: u64,
    staging0_va: u64,
    target1_gpa: u64,
    staging1_va: u64,
    staging_len: u64,
) -> bool {
    let req = HookSwapPairRequest {
        target0_gpa,
        staging0_va,
        target1_gpa,
        staging1_va,
        staging_len,
    };
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HookSwapPair, req.to_args()) != 0 }
}

/// Sends `HcType::DualMapSet` (`18`) to install a dual-backing SLAT mapping on `req.target_gpa`
/// (`HYPERV` -> `backing_a` RW/NX, `SHADOW` -> `backing_b` RWX or RX) and returns the decoded
/// [`DualMapResponse`].
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1 and bound to the calling session.
/// - `req.target_gpa`, `req.backing_a`, and `req.backing_b` must refer to valid, resident,
///   pinned 4 KiB pages compatible with dual-backing execution and guest memory invariants.
pub unsafe fn dual_map_set(req: DualMapRequest) -> DualMapResponse {
    // SAFETY: Forwarded to caller contract.
    DualMapResponse::from_raw(unsafe { send(HcType::DualMapSet, req.to_args()) })
}

/// Sends `HcType::DualMapRemove` (`19`) to remove an active dual-backing SLAT mapping on
/// `target_gpa`, restoring both `HYPERV` and `SHADOW` leaves to `original_hpa` and original
/// permissions, and returns the decoded [`DualMapResponse`].
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1 and bound to the calling session.
/// - Callers must ensure no concurrent guest execution depends on the dual-mapped views during
///   or after removal.
pub unsafe fn dual_map_remove(target_gpa: u64) -> DualMapResponse {
    // SAFETY: Forwarded to caller contract.
    DualMapResponse::from_raw(unsafe { send(HcType::DualMapRemove, [target_gpa, 0, 0, 0, 0]) })
}

/// Sends `HcType::HidePage` (`7`) to hide `target_gpa` in SLAT behind the zero page.
///
/// Returns `true` if the 64-bit hypervisor return value is nonzero.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - `target_gpa` must be a valid GPA whose remapping to the zero page will not break
///   OS, DMA, or Rust memory-safety invariants.
pub unsafe fn hide_page(target_gpa: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { send(HcType::HidePage, [target_gpa, 0, 0, 0, 0]) != 0 }
}

/// Sends `HcType::RemHeapSize` (`8`) and returns the remaining attachment heap size
/// in bytes.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1.
pub unsafe fn rem_heap_size() -> usize {
    // SAFETY: Forwarded to caller contract; `usize` is pinned to 8 bytes above.
    unsafe { send(HcType::RemHeapSize, [0; 5]) as usize }
}

// Note: `HcType::AddLog` (`9`) is intentionally not exported as a usermode hypercall wrapper.
// Ring -1 enforces `arch::guest_cpl() == 0` on `HcType::AddLog`, so CPL-3 usermode calls are
// always rejected silently; `HcType::AddLog` is emitted only by CPL-0 kernel monitor stubs via
// `crate::hook::encode`.

/// Sends `HcType::FlushLogs` (`10`) to copy `n = min(count, ring.len())` queued log
/// entries into `out` and returns the number of copied entries (or `0`).
///
/// Matches `hypercall.cpp::flush_logs` and hardened backend `logs::flush`:
/// - Passes `out`'s address in `args[0]` and exact `count` in `args[1]` without
///   client-side clamping or extra validation.
/// - If `n == 0` (`count == 0` or the ring is empty), the backend returns `0` with
///   no effect: no SLAT, guest-table, or guest-memory accesses and no ring clear.
/// - Ring -1 validates the entire destination range (`is_valid_va_range`, `< 512 GiB`
///   bounded walks, and `PhysMemGuard` rejecting `heap_range`, `boot_img`, and
///   MMIO/outside-RAM) strictly before writing any bytes: if any page is invalid or
///   unmapped, the backend returns `0` with zero bytes written (no partial leak) and
///   retains the entire ring intact.
/// - If a positive copy (`n > 0`) succeeds, the backend clears the **entire** ring
///   even when `count < ring.len()` limited the copied count (unreturned entries are
///   discarded rather than paginated) and returns `n`.
///
/// # Safety
/// - Compatible `hyperv-attachment` must be active in Ring -1.
/// - When `count == 0` (so `n == 0` regardless of ring length), the backend performs
///   no guest table walk or memory access; `out` may be arbitrary (including null).
/// - When `count > 0`, `out` must be non-null, aligned to `align_of::<LogEntry>()` (8),
///   carry valid writable provenance for at least `usize::from(count)` contiguous
///   `LogEntry` elements (`usize::from(count) * size_of::<LogEntry>()` bytes without
///   address wrap), and point to a live, already-initialized (e.g. zero-initialized)
///   resident allocation for the full call (never `MaybeUninit`, as the hypervisor
///   cannot service guest page faults, `PORTING.md` §5 #13).
/// - Destination writes must not overlap or corrupt hypervisor/attachment state
///   (including the log ring/lock, code, heap, active host stack, or allocator state)
///   or live page tables required during the transfer.
/// - No live Rust references (`&` or `&mut`) may alias the `count`-entry span, and no
///   concurrent reads or writes may race with the hypervisor writeback during the call.
pub unsafe fn flush_logs(out: *mut LogEntry, count: u16) -> usize {
    let out_addr = out.expose_provenance() as u64;
    // SAFETY: Forwarded to caller contract; `usize` is pinned to 8 bytes above.
    unsafe { send(HcType::FlushLogs, [out_addr, u64::from(count), 0, 0, 0]) as usize }
}

/// Touches every 4 KiB page spanned by `out` via volatile read-modify-write so normal usermode
/// buffers (including full 800-entry `RING_CAPACITY` = `147,200`-byte allocations) have resident
/// hardware PTEs before Ring -1 walks guest page tables for [`HcType::FlushLogs`], then invokes
/// [`flush_logs`].
///
/// # Safety
/// Same hypervisor preconditions as [`flush_logs`] (`out` is a live, uniquely borrowed,
/// initialized normal usermode slice).
pub unsafe fn flush_logs_slice(out: &mut [LogEntry]) -> usize {
    let count = u16::try_from(out.len()).unwrap_or(u16::MAX);
    let active_len = usize::from(count);
    let byte_len = active_len.saturating_mul(size_of::<LogEntry>());
    if byte_len > 0 {
        let base = out.as_mut_ptr().cast::<u8>();
        let mut off = 0usize;
        while off < byte_len {
            // SAFETY: `off < byte_len` lies within the uniquely borrowed, initialized,
            // padding-free `out` slice; volatile RMW faults the page in without mutating data.
            unsafe {
                let p = base.add(off);
                let b = core::ptr::read_volatile(p);
                core::ptr::write_volatile(p, b);
            }
            off = off.saturating_add(PAGE_SIZE_USIZE);
        }
        // Touch the trailing byte as well for unaligned slices whose tail enters an extra page.
        let last = byte_len - 1;
        // SAFETY: `last < byte_len` lies within `out`.
        unsafe {
            let p = base.add(last);
            let b = core::ptr::read_volatile(p);
            core::ptr::write_volatile(p, b);
        }
    }
    let ptr = out.as_mut_ptr();
    // SAFETY: `ptr` covers `active_len` contiguous, aligned, initialized, pre-touched `LogEntry`
    // slots with no live references aliasing `out` across the hypercall.
    unsafe { flush_logs(ptr, count) }
}

/// High-level failure classification for [`MemOpError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemOpErrorKind {
    /// The hypercall returned without bit 31 (`MEM_OP_RESP_ACK_BIT`) set
    /// (for example, raw hardware `cpuid` leaf 0), indicating the attachment is not present.
    AttachmentNotPresent,
    /// The hypervisor acknowledged the call and returned a known non-`Ok` [`HcMemStatus`].
    HypervisorStatus(HcMemStatus),
    /// The hypervisor acknowledged the call with an unknown 16-bit status discriminant.
    UnknownStatus(u16),
    /// The hypervisor acknowledged [`HcMemStatus::Ok`] with a byte count that did not match
    /// the requested chunk length.
    UnexpectedByteCount { expected: u32, actual: u32 },
    /// Target address arithmetic overflowed `u64`.
    AddressOverflow,
    /// Local page-aligned staging buffer allocation (`VirtualAlloc`) failed.
    LocalAllocFailed,
    /// Local staging buffer working-set lock (`VirtualLock`) failed.
    LocalLockFailed,
}

/// Error returned by chunked [`mem_read`] and [`mem_write`] transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemOpError {
    /// Failure classification, distinguishing unacknowledged "attachment not present"
    /// responses from hypervisor status errors and local buffer preparation failures.
    pub kind: MemOpErrorKind,
    /// Decoded hypervisor status when acknowledged with a known [`HcMemStatus`], or `None`
    /// when unacknowledged ("attachment not present"), unknown-status, or failed locally.
    pub status: Option<HcMemStatus>,
    /// Raw 64-bit hypercall response (`MemOpResponse(0)` when failing locally before dispatch).
    pub raw_response: MemOpResponse,
    /// Cumulative number of bytes transferred prior to stopping on error.
    pub bytes_transferred: usize,
}

impl MemOpError {
    /// Returns `true` if the response lacked the hypervisor ACK bit ("attachment not present").
    #[inline]
    pub const fn is_attachment_not_present(&self) -> bool {
        matches!(self.kind, MemOpErrorKind::AttachmentNotPresent)
    }

    const fn attachment_not_present(raw_response: MemOpResponse, bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::AttachmentNotPresent,
            status: None,
            raw_response,
            bytes_transferred,
        }
    }

    const fn hypervisor_status(
        status: HcMemStatus,
        raw_response: MemOpResponse,
        bytes_transferred: usize,
    ) -> Self {
        Self {
            kind: MemOpErrorKind::HypervisorStatus(status),
            status: Some(status),
            raw_response,
            bytes_transferred,
        }
    }

    const fn unknown_status(
        raw_status: u16,
        raw_response: MemOpResponse,
        bytes_transferred: usize,
    ) -> Self {
        Self {
            kind: MemOpErrorKind::UnknownStatus(raw_status),
            status: None,
            raw_response,
            bytes_transferred,
        }
    }

    const fn unexpected_byte_count(
        expected: u32,
        actual: u32,
        raw_response: MemOpResponse,
        bytes_transferred: usize,
    ) -> Self {
        Self {
            kind: MemOpErrorKind::UnexpectedByteCount { expected, actual },
            status: Some(HcMemStatus::Ok),
            raw_response,
            bytes_transferred,
        }
    }

    const fn address_overflow(bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::AddressOverflow,
            status: None,
            raw_response: MemOpResponse(0),
            bytes_transferred,
        }
    }

    const fn local_alloc_failed(bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::LocalAllocFailed,
            status: None,
            raw_response: MemOpResponse(0),
            bytes_transferred,
        }
    }

    const fn local_lock_failed(bytes_transferred: usize) -> Self {
        Self {
            kind: MemOpErrorKind::LocalLockFailed,
            status: None,
            raw_response: MemOpResponse(0),
            bytes_transferred,
        }
    }
}

impl fmt::Display for MemOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            MemOpErrorKind::AttachmentNotPresent => write!(
                f,
                "attachment not present (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::HypervisorStatus(status) => write!(
                f,
                "memory hypercall failed: {status:?} (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::UnknownStatus(code) => write!(
                f,
                "memory hypercall returned unknown status {code:#06x} (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::UnexpectedByteCount { expected, actual } => write!(
                f,
                "memory hypercall byte count mismatch: expected {expected}, got {actual} (raw={:#018x}, bytes_transferred={})",
                self.raw_response.raw(),
                self.bytes_transferred
            ),
            MemOpErrorKind::AddressOverflow => write!(
                f,
                "memory hypercall target address overflow (bytes_transferred={})",
                self.bytes_transferred
            ),
            MemOpErrorKind::LocalAllocFailed => write!(
                f,
                "memory hypercall local staging allocation failed (bytes_transferred={})",
                self.bytes_transferred
            ),
            MemOpErrorKind::LocalLockFailed => write!(
                f,
                "memory hypercall local staging lock failed (bytes_transferred={})",
                self.bytes_transferred
            ),
        }
    }
}

impl std::error::Error for MemOpError {}

/// Sends `HcType::MemRead` (`11`) with the exact [`MemOpRequest`] arguments (`args[0..5]`)
/// and returns the packed 64-bit [`MemOpResponse`].
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1 and ready to
///   service `HcType::MemRead`, or no attachment is loaded (yielding an unacknowledged
///   hardware `cpuid` leaf-0 value).
/// - When the attachment is active and `req.len > 0`, `req.buf_va` must refer to a valid,
///   resident, pre-touched, writable local buffer of at least `req.len` bytes with exposed
///   writable provenance and no conflicting live Rust references or concurrent accesses.
/// - `req.target_cr3` (when `MEM_OP_FLAG_PHYSICAL` is clear) and `req.target_addr` must be
///   valid for Ring -1 reading without triggering unintended MMIO side effects.
pub unsafe fn mem_read_raw(req: MemOpRequest) -> MemOpResponse {
    // SAFETY: Forwarded to caller contract.
    MemOpResponse::from_raw(unsafe { send(HcType::MemRead, req.to_args()) })
}

/// Sends `HcType::MemWrite` (`12`) with the exact [`MemOpRequest`] arguments (`args[0..5]`)
/// and returns the packed 64-bit [`MemOpResponse`].
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1 and ready to
///   service `HcType::MemWrite`, or no attachment is loaded (yielding an unacknowledged
///   hardware `cpuid` leaf-0 value).
/// - When the attachment is active and `req.len > 0`, `req.buf_va` must refer to a valid,
///   resident, pre-touched, initialized local buffer of at least `req.len` bytes with exposed
///   readable provenance and no conflicting `&mut` borrows or concurrent writes.
/// - Writing `req.len` bytes to `(req.target_cr3, req.target_addr)` must not corrupt
///   hypervisor/attachment state, OS/process invariants, MMIO, live page tables, or local
///   Rust aliasing/safety invariants.
pub unsafe fn mem_write_raw(req: MemOpRequest) -> MemOpResponse {
    // SAFETY: Forwarded to caller contract.
    MemOpResponse::from_raw(unsafe { send(HcType::MemWrite, req.to_args()) })
}

#[inline]
fn check_target_span(target_addr: u64, len: usize) -> bool {
    let Some(last_offset) = (len as u64).checked_sub(1) else {
        return true;
    };
    target_addr.checked_add(last_offset).is_some()
}

/// Faults every 4 KiB page of `buf` into hardware PTEs via volatile zero writes so
/// demand-zero pages are resident before `VirtualLock` and before any Ring -1 hypercall.
fn touch_pages_zero(buf: &mut [u8]) {
    let base_ptr = buf.as_mut_ptr();
    for page_off in (0..buf.len()).step_by(PAGE_SIZE_USIZE) {
        // SAFETY: `page_off < buf.len()` lies within the uniquely borrowed writable slice;
        // volatile zero store forces demand-zero page residency without compiler elision.
        unsafe {
            core::ptr::write_volatile(base_ptr.add(page_off), 0u8);
        }
    }
}

/// Touches every 4 KiB page of `buf` via volatile read-modify-write preserving existing
/// payload bytes immediately before a Ring -1 hypercall.
fn touch_pages_preserve(buf: &mut [u8]) {
    let base_ptr = buf.as_mut_ptr();
    for page_off in (0..buf.len()).step_by(PAGE_SIZE_USIZE) {
        // SAFETY: `page_off < buf.len()` lies within the uniquely borrowed writable slice;
        // volatile read/write touches each page without altering payload bytes or elision.
        unsafe {
            let ptr = base_ptr.add(page_off);
            let byte = core::ptr::read_volatile(ptr);
            core::ptr::write_volatile(ptr, byte);
        }
    }
}

/// Per-thread persistent page-aligned, working-set-locked 64 KiB staging buffer reused across
/// [`mem_read`], [`mem_write`], [`mem_read_phys`], [`mem_write_phys`], and [`mem_copy_chunked`].
struct PersistentStaging {
    buf: VirtualAllocBuf,
    /// Number of leading page-rounded bytes of `buf` that have already completed at least one
    /// successful Ring -1 memory hypercall. Pages at or beyond `verified_len` are treated as
    /// freshly allocated for `HcMemStatus::InvalidAddress` retry eligibility.
    verified_len: usize,
}

impl PersistentStaging {
    #[inline]
    const fn is_fresh_at(&self, offset: usize) -> bool {
        offset >= self.verified_len
    }

    #[inline]
    fn mark_verified(&mut self, touch_len: usize) {
        if touch_len > self.verified_len {
            self.verified_len = touch_len;
        }
    }
}

std::thread_local! {
    /// Per-thread persistent `MAX_MEM_OP_CHUNK` (64 KiB) staging allocation kept locked for reuse
    /// across memory hypercalls on the same thread.
    static THREAD_STAGING_BUF: core::cell::RefCell<Option<PersistentStaging>> =
        const { core::cell::RefCell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    static TEST_MEM_RETRY_YIELDS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Opaque saved thread-local staging slot used by `nt::alloc::test_backend` to isolate
/// per-scope synthetic/custom allocator lifetimes across nested and sequential test scopes.
#[cfg(test)]
pub(crate) struct SavedThreadStaging(Option<PersistentStaging>);

#[cfg(test)]
impl SavedThreadStaging {
    pub(crate) const fn empty() -> Self {
        Self(None)
    }
}

#[cfg(test)]
pub(crate) fn swap_thread_staging_for_test(next: SavedThreadStaging) -> SavedThreadStaging {
    SavedThreadStaging(
        THREAD_STAGING_BUF
            .try_with(|slot| slot.replace(next.0))
            .unwrap_or(None),
    )
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn reset_thread_staging_for_test() {
    drop(swap_thread_staging_for_test(SavedThreadStaging::empty()));
}

#[inline]
fn yield_for_mem_retry() {
    #[cfg(test)]
    TEST_MEM_RETRY_YIELDS.with(|c| c.set(c.get().saturating_add(1)));
    os_yield_cpu();
}

/// Takes exclusive ownership of the calling thread's persistent staging buffer for the duration
/// of a transfer without holding any `RefCell` borrow across OS calls or `cpuid`, restoring it
/// on both normal return and unwind.
struct StagingSlotGuard {
    slot: Option<PersistentStaging>,
}

impl StagingSlotGuard {
    fn take() -> Self {
        let slot = THREAD_STAGING_BUF
            .try_with(|cell| {
                cell.try_borrow_mut()
                    .ok()
                    .and_then(|mut guard| guard.take())
            })
            .unwrap_or(None);
        Self { slot }
    }

    /// Unlocks and quarantines the current staging buffer (if any) so the OS cannot immediately
    /// recycle its virtual/physical pages on the next allocation without consuming extra
    /// `VirtualLock` working-set quota, leaving `self.slot` empty.
    fn quarantine_current(&mut self, quarantine: &mut Vec<VirtualAllocBuf>) {
        if let Some(stale) = self.slot.take() {
            let _ = stale.buf.unlock();
            quarantine.push(stale.buf);
        }
    }

    fn discard_current(&mut self) {
        self.slot = None;
    }
}

impl Drop for StagingSlotGuard {
    fn drop(&mut self) {
        if let Some(staging) = self.slot.take() {
            let _ = THREAD_STAGING_BUF.try_with(|cell| {
                if let Ok(mut guard) = cell.try_borrow_mut()
                    && guard.is_none()
                {
                    *guard = Some(staging);
                }
            });
        }
    }
}

/// Allocates a page-aligned [`MAX_MEM_OP_CHUNK`] (64 KiB) [`VirtualAllocBuf`], pre-touches
/// every 4 KiB page to commit hardware PTEs, and locks the region into the process working set
/// via `VirtualLock`.
fn allocate_persistent_staging(transferred: usize) -> Result<PersistentStaging, MemOpError> {
    let mut buf = VirtualAllocBuf::new(MAX_MEM_OP_CHUNK)
        .ok_or_else(|| MemOpError::local_alloc_failed(transferred))?;

    {
        let Some(dst) = buf.try_as_mut_slice() else {
            return Err(MemOpError::local_alloc_failed(transferred));
        };
        touch_pages_zero(dst);
    }

    if !buf.lock() {
        return Err(MemOpError::local_lock_failed(transferred));
    }

    debug_assert_eq!(buf.as_ptr().addr() % PAGE_SIZE_USIZE, 0);
    Ok(PersistentStaging {
        buf,
        verified_len: 0,
    })
}

/// Validates a chunk's [`MemOpResponse`].
///
/// Returns `Ok(())` when the hypervisor acknowledged `HcMemStatus::Ok` with exactly
/// `chunk_len` bytes transferred, or `Err((partial_chunk_bytes, err))` where
/// `partial_chunk_bytes <= chunk_len` is the valid prefix transferred in this chunk and
/// `err.bytes_transferred == transferred + partial_chunk_bytes`.
fn evaluate_chunk_response(
    resp: MemOpResponse,
    chunk_len: usize,
    transferred: usize,
) -> Result<(), (usize, MemOpError)> {
    if !resp.is_acknowledged() {
        return Err((0, MemOpError::attachment_not_present(resp, transferred)));
    }

    match resp.status() {
        Some(HcMemStatus::Ok) => {
            let actual = resp.bytes_transferred();
            let actual_usize = actual as usize;
            if actual_usize == chunk_len {
                Ok(())
            } else if actual_usize < chunk_len {
                Err((
                    actual_usize,
                    MemOpError::unexpected_byte_count(
                        chunk_len as u32,
                        actual,
                        resp,
                        transferred + actual_usize,
                    ),
                ))
            } else {
                Err((
                    0,
                    MemOpError::unexpected_byte_count(chunk_len as u32, actual, resp, transferred),
                ))
            }
        }
        Some(err_status) => {
            let partial = (resp.bytes_transferred() as usize).min(chunk_len);
            Err((
                partial,
                MemOpError::hypervisor_status(err_status, resp, transferred + partial),
            ))
        }
        None => {
            let raw_status = (resp.raw() & MEM_OP_RESP_STATUS_MASK) as u16;
            Err((0, MemOpError::unknown_status(raw_status, resp, transferred)))
        }
    }
}

/// Executes a single `<= MAX_MEM_OP_CHUNK` guarded `HcType::MemRead` chunk using the calling
/// thread's persistent locked staging buffer with strictly bounded retries (up to
/// [`MEM_OP_MAX_ATTEMPTS`]) for genuinely transient caller-buffer failures.
///
/// Retry policy:
/// - [`MemOpErrorKind::LocalLockFailed`]: yields briefly and retries with a fresh staging buffer.
/// - [`HcMemStatus::BufferTranslationFailed`]: re-touches the staging pages and retries with the
///   same staging buffer.
/// - [`HcMemStatus::InvalidAddress`] on an unverified (freshly allocated) staging page: unlocks
///   and quarantines the rejected staging buffer, allocates a distinct replacement buffer, and
///   retries.
/// - All other failures (including [`MemOpErrorKind::AttachmentNotPresent`],
///   [`HcMemStatus::TargetTranslationFailed`], and [`HcMemStatus::InvalidAddress`] on an
///   already-verified staging page) are surfaced immediately without retry.
///
/// # Safety
/// Caller upholds all target-address, CR3, and flag preconditions of [`mem_read_raw`].
unsafe fn execute_read_chunk(
    slot: &mut StagingSlotGuard,
    target_cr3: u64,
    chunk_addr: u64,
    flags: u64,
    out_chunk: &mut [u8],
    transferred: usize,
) -> Result<(), MemOpError> {
    let chunk_len = out_chunk.len();
    debug_assert!((1..=MAX_MEM_OP_CHUNK).contains(&chunk_len));
    let touch_len = chunk_len.next_multiple_of(PAGE_SIZE_USIZE);
    let mut quarantine: Vec<VirtualAllocBuf> = Vec::new();

    for attempt in 0..MEM_OP_MAX_ATTEMPTS {
        let has_next_attempt = attempt + 1 < MEM_OP_MAX_ATTEMPTS;

        if slot.slot.is_none() {
            match allocate_persistent_staging(transferred) {
                Ok(fresh) => {
                    slot.slot = Some(fresh);
                }
                Err(err) => {
                    if err.kind == MemOpErrorKind::LocalLockFailed && has_next_attempt {
                        yield_for_mem_retry();
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        let staging = slot
            .slot
            .as_mut()
            .expect("persistent staging buffer must be initialized");
        {
            let Some(dst) = staging.buf.try_as_mut_slice() else {
                slot.discard_current();
                return Err(MemOpError::local_alloc_failed(transferred));
            };
            touch_pages_zero(&mut dst[..touch_len]);
        }

        let buf_va = staging.buf.as_mut_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags,
        };

        // SAFETY: Forwarded to caller contract; `staging.buf` is a page-aligned, pre-touched,
        // working-set-locked `VirtualAllocBuf` covering `MAX_MEM_OP_CHUNK >= chunk_len` bytes
        // with exposed writable provenance and no live Rust references across the call.
        let resp = unsafe { mem_read_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                staging.mark_verified(touch_len);
                let Some(src) = staging.buf.try_as_slice() else {
                    slot.discard_current();
                    return Err(MemOpError::local_alloc_failed(transferred));
                };
                out_chunk.copy_from_slice(&src[..chunk_len]);
                return Ok(());
            }
            Err((partial, err)) => match err.kind {
                MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed) => {
                    if has_next_attempt {
                        continue;
                    }
                    if partial > 0
                        && let Some(src) = staging.buf.try_as_slice()
                    {
                        out_chunk[..partial].copy_from_slice(&src[..partial]);
                    }
                    slot.discard_current();
                    return Err(err);
                }
                MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidAddress)
                    if staging.is_fresh_at(partial) =>
                {
                    if has_next_attempt {
                        slot.quarantine_current(&mut quarantine);
                        continue;
                    }
                    if partial > 0
                        && let Some(src) = staging.buf.try_as_slice()
                    {
                        out_chunk[..partial].copy_from_slice(&src[..partial]);
                    }
                    slot.discard_current();
                    return Err(err);
                }
                _ => {
                    if partial > 0
                        && let Some(src) = staging.buf.try_as_slice()
                    {
                        out_chunk[..partial].copy_from_slice(&src[..partial]);
                    }
                    return Err(err);
                }
            },
        }
    }

    unreachable!("MEM_OP_MAX_ATTEMPTS >= 1 always exits inside the loop")
}

/// Executes a single `<= MAX_MEM_OP_CHUNK` guarded `HcType::MemWrite` chunk using the calling
/// thread's persistent locked staging buffer with strictly bounded retries (up to
/// [`MEM_OP_MAX_ATTEMPTS`]) for genuinely transient caller-buffer failures.
///
/// # Safety
/// Caller upholds all target-address, CR3, and flag preconditions of [`mem_write_raw`].
unsafe fn execute_write_chunk(
    slot: &mut StagingSlotGuard,
    target_cr3: u64,
    chunk_addr: u64,
    flags: u64,
    in_chunk: &[u8],
    transferred: usize,
) -> Result<(), MemOpError> {
    let chunk_len = in_chunk.len();
    debug_assert!((1..=MAX_MEM_OP_CHUNK).contains(&chunk_len));
    let touch_len = chunk_len.next_multiple_of(PAGE_SIZE_USIZE);
    let mut quarantine: Vec<VirtualAllocBuf> = Vec::new();
    let mut payload_loaded = false;

    for attempt in 0..MEM_OP_MAX_ATTEMPTS {
        let has_next_attempt = attempt + 1 < MEM_OP_MAX_ATTEMPTS;

        if slot.slot.is_none() {
            match allocate_persistent_staging(transferred) {
                Ok(fresh) => {
                    slot.slot = Some(fresh);
                    payload_loaded = false;
                }
                Err(err) => {
                    if err.kind == MemOpErrorKind::LocalLockFailed && has_next_attempt {
                        yield_for_mem_retry();
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        let staging = slot
            .slot
            .as_mut()
            .expect("persistent staging buffer must be initialized");
        {
            let Some(dst) = staging.buf.try_as_mut_slice() else {
                slot.discard_current();
                return Err(MemOpError::local_alloc_failed(transferred));
            };
            if !payload_loaded {
                dst[..chunk_len].copy_from_slice(in_chunk);
                payload_loaded = true;
            }
            touch_pages_preserve(&mut dst[..touch_len]);
        }

        let buf_va = staging.buf.as_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags,
        };

        // SAFETY: Forwarded to caller contract; `staging.buf` is a page-aligned, pre-touched,
        // working-set-locked `VirtualAllocBuf` initialized with `in_chunk` in `0..chunk_len`,
        // with exposed readable provenance and no live Rust references across the call.
        let resp = unsafe { mem_write_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                staging.mark_verified(touch_len);
                return Ok(());
            }
            Err((partial, err)) => match err.kind {
                MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed) => {
                    if has_next_attempt {
                        continue;
                    }
                    slot.discard_current();
                    return Err(err);
                }
                MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidAddress)
                    if staging.is_fresh_at(partial) =>
                {
                    if has_next_attempt {
                        slot.quarantine_current(&mut quarantine);
                        payload_loaded = false;
                        continue;
                    }
                    slot.discard_current();
                    return Err(err);
                }
                _ => {
                    return Err(err);
                }
            },
        }
    }

    unreachable!("MEM_OP_MAX_ATTEMPTS >= 1 always exits inside the loop")
}

/// Reads `out.len()` bytes from virtual address `(target_cr3, target_addr)` in chunks of
/// at most [`MAX_MEM_OP_LEN`] (64 KiB) via `HcType::MemRead` (`11`).
///
/// Reuses a per-thread persistent page-aligned, working-set-locked 64 KiB [`VirtualAllocBuf`]
/// across chunks and repeated calls, pre-touching every spanned 4 KiB page before each
/// [`mem_read_raw`] dispatch, applying strictly bounded retries ([`MEM_OP_MAX_ATTEMPTS`]) for
/// transient caller-buffer failures (`LocalLockFailed`, `BufferTranslationFailed`, or
/// `InvalidAddress` on a freshly allocated staging page), validating the ACK bit and
/// [`HcMemStatus`], and copying the transferred bytes into `out`. Stops on the first
/// unrecovered error and reports the cumulative number of bytes transferred in
/// [`MemOpError::bytes_transferred`].
///
/// Note: [`MemOpRequest`] carries 5 register arguments (`target_cr3`, `target_addr`,
/// `buf_va`, `len`, `flags`), and Ring -1 resolves `buf_va` under the calling vCPU's active
/// guest CR3; `writer_cr3` is accepted by the wrapper signature but is not transmitted on
/// the wire.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (in which case hardware executes `cpuid` leaf 0 and this wrapper
///   returns [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `out` is non-empty and the attachment is active, `target_cr3` must be a valid,
///   live guest CR3 root and reading `[target_addr, target_addr + out.len())` must not
///   cause unintended MMIO or hardware side effects.
pub unsafe fn mem_read(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    out: &mut [u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    // SAFETY: Forwarded to caller contract.
    unsafe { mem_read_flagged(target_cr3, target_addr, 0, out) }
}

/// Writes `data` to virtual address `(target_cr3, target_addr)` in chunks of at most
/// [`MAX_MEM_OP_LEN`] (64 KiB) via `HcType::MemWrite` (`12`).
///
/// Reuses a per-thread persistent page-aligned, working-set-locked 64 KiB [`VirtualAllocBuf`]
/// across chunks and repeated calls, copies each chunk payload into the locked buffer,
/// re-touches every spanned 4 KiB page without altering payload bytes, applies strictly
/// bounded retries ([`MEM_OP_MAX_ATTEMPTS`]) for transient caller-buffer failures
/// (`LocalLockFailed`, `BufferTranslationFailed`, or `InvalidAddress` on a freshly allocated
/// staging page), issues [`mem_write_raw`], and validates the ACK bit and [`HcMemStatus`].
/// Stops on the first unrecovered error and reports the cumulative number of bytes
/// transferred in [`MemOpError::bytes_transferred`].
///
/// Note: [`MemOpRequest`] carries 5 register arguments (`target_cr3`, `target_addr`,
/// `buf_va`, `len`, `flags`), and Ring -1 resolves `buf_va` under the calling vCPU's active
/// guest CR3; `writer_cr3` is accepted by the wrapper signature but is not transmitted on
/// the wire.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (in which case hardware executes `cpuid` leaf 0 and this wrapper
///   returns [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `data` is non-empty and the attachment is active, `target_cr3` must be a valid,
///   live guest CR3 root and writing `[target_addr, target_addr + data.len())` must not
///   corrupt hypervisor/attachment state, OS/process invariants, MMIO, live page tables, or
///   local Rust aliasing/memory-safety invariants.
pub unsafe fn mem_write(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    data: &[u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    // SAFETY: Forwarded to caller contract.
    unsafe { mem_write_flagged(target_cr3, target_addr, 0, data) }
}

/// Reads `staging_out.len()` bytes from virtual address `(target_cr3, target_addr)` in
/// chunks of at most [`MAX_MEM_OP_LEN`] (64 KiB) directly into a caller-provided,
/// resident, working-set-locked staging buffer via `HcType::MemRead` (`11`).
///
/// Unlike [`mem_read`], this helper performs **no** `VirtualAlloc`, `VirtualLock`, or
/// secondary copy: Ring -1 writes directly into `staging_out`. Validates the target span,
/// bit-31 hypervisor ACK, [`HcMemStatus`], and exact chunk byte count, stopping on the
/// first error with cumulative [`MemOpError::bytes_transferred`].
///
/// Note: `writer_cr3` is accepted for signature parity with [`mem_read`] and is not
/// transmitted on the wire; Ring -1 resolves `staging_out` under the calling vCPU's active
/// guest CR3.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (yielding [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `staging_out` is non-empty and the attachment is active, `staging_out` must
///   point to a live, resident, pre-touched, working-set-locked writable buffer (typically
///   a page-aligned [`VirtualAllocBuf`]) covering all bytes of `staging_out` with no
///   concurrent accesses during the call.
/// - `target_cr3` must be a valid, live guest CR3 root and reading
///   `[target_addr, target_addr + staging_out.len())` must not cause unintended MMIO or
///   hardware side effects.
pub unsafe fn mem_read_locked(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    staging_out: &mut [u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    if staging_out.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, staging_out.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut transferred = 0usize;
    for out_chunk in staging_out.chunks_mut(MAX_MEM_OP_CHUNK) {
        let chunk_len = out_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        let buf_va = out_chunk.as_mut_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags: 0,
        };

        // SAFETY: Caller guarantees `staging_out` is a live, resident, pre-touched,
        // working-set-locked writable buffer with valid provenance and no concurrent
        // accesses; `out_chunk` is not accessed again before `mem_read_raw` returns.
        let resp = unsafe { mem_read_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                transferred += chunk_len;
            }
            Err((_, err)) => {
                return Err(err);
            }
        }
    }

    Ok(())
}

/// Writes `staging_data` from a caller-provided, resident, working-set-locked staging
/// buffer to virtual address `(target_cr3, target_addr)` in chunks of at most
/// [`MAX_MEM_OP_LEN`] (64 KiB) via `HcType::MemWrite` (`12`).
///
/// Unlike [`mem_write`], this helper performs **no** `VirtualAlloc`, `VirtualLock`, or
/// secondary copy: Ring -1 reads directly from `staging_data`. Validates the target span,
/// bit-31 hypervisor ACK, [`HcMemStatus`], and exact chunk byte count, stopping on the
/// first error with cumulative [`MemOpError::bytes_transferred`].
///
/// Note: `writer_cr3` is accepted for signature parity with [`mem_write`] and is not
/// transmitted on the wire; Ring -1 resolves `staging_data` under the calling vCPU's active
/// guest CR3.
///
/// # Safety
/// - Either the compatible `hyperv-attachment` handler is active in Ring -1, or no
///   attachment is loaded (yielding [`MemOpErrorKind::AttachmentNotPresent`]).
/// - When `staging_data` is non-empty and the attachment is active, `staging_data` must
///   point to a live, resident, pre-touched, working-set-locked initialized buffer
///   (typically a page-aligned [`VirtualAllocBuf`]) covering all bytes of `staging_data`
///   with no concurrent writes during the call.
/// - `target_cr3` must be a valid, live guest CR3 root and writing
///   `[target_addr, target_addr + staging_data.len())` must not corrupt hypervisor or OS
///   state, MMIO, live page tables, or local Rust aliasing/memory-safety invariants.
pub unsafe fn mem_write_locked(
    writer_cr3: u64,
    target_cr3: u64,
    target_addr: u64,
    staging_data: &[u8],
) -> Result<(), MemOpError> {
    let _ = writer_cr3;
    if staging_data.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, staging_data.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut transferred = 0usize;
    for in_chunk in staging_data.chunks(MAX_MEM_OP_CHUNK) {
        let chunk_len = in_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        let buf_va = in_chunk.as_ptr().expose_provenance() as u64;
        let req = MemOpRequest {
            target_cr3,
            target_addr: chunk_addr,
            buf_va,
            len: chunk_len as u64,
            flags: 0,
        };

        // SAFETY: Caller guarantees `staging_data` is a live, resident, pre-touched,
        // working-set-locked initialized buffer with valid readable provenance and no
        // concurrent writes across the call.
        let resp = unsafe { mem_write_raw(req) };

        match evaluate_chunk_response(resp, chunk_len, transferred) {
            Ok(()) => {
                transferred += chunk_len;
            }
            Err((_, err)) => {
                return Err(err);
            }
        }
    }

    Ok(())
}

/// Shared chunked `HcType::MemRead` (`11`) driver parameterized by `flags` (`0` for virtual
/// address mode, [`MEM_OP_FLAG_PHYSICAL`] for GPA mode).
unsafe fn mem_read_flagged(
    target_cr3: u64,
    target_addr: u64,
    flags: u64,
    out: &mut [u8],
) -> Result<(), MemOpError> {
    if out.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, out.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut slot = StagingSlotGuard::take();
    let mut transferred = 0usize;
    for out_chunk in out.chunks_mut(MAX_MEM_OP_CHUNK) {
        let chunk_len = out_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        // SAFETY: Forwarded to caller contract.
        unsafe {
            execute_read_chunk(
                &mut slot,
                target_cr3,
                chunk_addr,
                flags,
                out_chunk,
                transferred,
            )?;
        }
        transferred += chunk_len;
    }

    Ok(())
}

/// Shared chunked `HcType::MemWrite` (`12`) driver parameterized by `flags` (`0` for virtual
/// address mode, [`MEM_OP_FLAG_PHYSICAL`] for GPA mode).
unsafe fn mem_write_flagged(
    target_cr3: u64,
    target_addr: u64,
    flags: u64,
    data: &[u8],
) -> Result<(), MemOpError> {
    if data.is_empty() {
        return Ok(());
    }
    if !check_target_span(target_addr, data.len()) {
        return Err(MemOpError::address_overflow(0));
    }

    let mut slot = StagingSlotGuard::take();
    let mut transferred = 0usize;
    for in_chunk in data.chunks(MAX_MEM_OP_CHUNK) {
        let chunk_len = in_chunk.len();
        let chunk_addr = target_addr
            .checked_add(transferred as u64)
            .ok_or_else(|| MemOpError::address_overflow(transferred))?;

        // SAFETY: Forwarded to caller contract.
        unsafe {
            execute_write_chunk(
                &mut slot,
                target_cr3,
                chunk_addr,
                flags,
                in_chunk,
                transferred,
            )?;
        }
        transferred += chunk_len;
    }

    Ok(())
}

/// Reads `out.len()` bytes from guest physical address `target_gpa` in chunks of at most
/// [`MAX_MEM_OP_LEN`] (64 KiB) via guarded `HcType::MemRead` (`11`) with
/// [`MEM_OP_FLAG_PHYSICAL`] (enforcing Ring -1 `PhysMemGuard` and `< 512 GiB` bounds).
///
/// # Safety
/// Same hypervisor and side-effect preconditions as [`mem_read`], applied to guest physical
/// memory `[target_gpa, target_gpa + out.len())`.
pub unsafe fn mem_read_phys(target_gpa: u64, out: &mut [u8]) -> Result<(), MemOpError> {
    // SAFETY: Forwarded to caller contract.
    unsafe { mem_read_flagged(0, target_gpa, MEM_OP_FLAG_PHYSICAL, out) }
}

/// Writes `data` to guest physical address `target_gpa` in chunks of at most
/// [`MAX_MEM_OP_LEN`] (64 KiB) via guarded `HcType::MemWrite` (`12`) with
/// [`MEM_OP_FLAG_PHYSICAL`] (enforcing Ring -1 `PhysMemGuard` and `< 512 GiB` bounds).
///
/// # Safety
/// Same hypervisor and memory-safety preconditions as [`mem_write`], applied to guest physical
/// memory `[target_gpa, target_gpa + data.len())`.
pub unsafe fn mem_write_phys(target_gpa: u64, data: &[u8]) -> Result<(), MemOpError> {
    // SAFETY: Forwarded to caller contract.
    unsafe { mem_write_flagged(0, target_gpa, MEM_OP_FLAG_PHYSICAL, data) }
}

/// Guarded replacement for legacy `HcType::PhysMemOp` / `phys_copy`: copies `size` bytes from
/// `src_phys` to `dest_phys` in `<= 64 KiB` locked-staging chunks via `HcType::MemRead` +
/// `HcType::MemWrite` (`MEM_OP_FLAG_PHYSICAL`), so every byte passes through Ring -1
/// `PhysMemGuard` and `< 512 GiB` checks.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1 and reading `src_phys` / writing
/// `dest_phys` for `size` bytes must satisfy all guest physical memory and aliasing invariants.
pub unsafe fn mem_copy_phys(src_phys: u64, dest_phys: u64, size: u64) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { mem_copy_chunked(0, src_phys, 0, dest_phys, size, MEM_OP_FLAG_PHYSICAL) }
}

/// Guarded replacement for legacy `HcType::VirtMemOp` / `virt_copy`: copies `size` bytes from
/// `(src_cr3, src_va)` to `(dest_cr3, dest_va)` in `<= 64 KiB` locked-staging chunks via
/// `HcType::MemRead` + `HcType::MemWrite`, so every byte passes through Ring -1 `PhysMemGuard`
/// and `< 512 GiB` checks.
///
/// # Safety
/// Compatible `hyperv-attachment` must be active in Ring -1 and reading `(src_cr3, src_va)` /
/// writing `(dest_cr3, dest_va)` for `size` bytes must satisfy all guest virtual memory and
/// aliasing invariants.
pub unsafe fn mem_copy_virt(
    src_cr3: u64,
    src_va: u64,
    dest_cr3: u64,
    dest_va: u64,
    size: u64,
) -> bool {
    // SAFETY: Forwarded to caller contract.
    unsafe { mem_copy_chunked(src_cr3, src_va, dest_cr3, dest_va, size, 0) }
}

/// Shared chunked copy core backed strictly by guarded `HcType::MemRead` + `HcType::MemWrite`,
/// reusing the calling thread's persistent locked staging buffer with bounded transient retries.
unsafe fn mem_copy_chunked(
    src_cr3: u64,
    src_addr: u64,
    dest_cr3: u64,
    dest_addr: u64,
    size: u64,
    flags: u64,
) -> bool {
    if size == 0 {
        return true;
    }
    let last_off = size - 1;
    if src_addr.checked_add(last_off).is_none() || dest_addr.checked_add(last_off).is_none() {
        return false;
    }

    let mut slot = StagingSlotGuard::take();
    let mut copied: u64 = 0;
    while copied < size {
        let remaining = size - copied;
        let chunk_len = usize::try_from(remaining.min(MAX_MEM_OP_LEN)).unwrap_or(MAX_MEM_OP_CHUNK);
        let touch_len = chunk_len.next_multiple_of(PAGE_SIZE_USIZE);
        let Some(curr_src) = src_addr.checked_add(copied) else {
            return false;
        };
        let Some(curr_dest) = dest_addr.checked_add(copied) else {
            return false;
        };

        let mut quarantine: Vec<VirtualAllocBuf> = Vec::new();
        let mut read_ok = false;
        for attempt in 0..MEM_OP_MAX_ATTEMPTS {
            let has_next_attempt = attempt + 1 < MEM_OP_MAX_ATTEMPTS;
            if slot.slot.is_none() {
                match allocate_persistent_staging(0) {
                    Ok(fresh) => {
                        slot.slot = Some(fresh);
                    }
                    Err(err) => {
                        if err.kind == MemOpErrorKind::LocalLockFailed && has_next_attempt {
                            yield_for_mem_retry();
                            continue;
                        }
                        return false;
                    }
                }
            }

            let staging = slot
                .slot
                .as_mut()
                .expect("persistent staging buffer must be initialized");
            {
                let Some(dst) = staging.buf.try_as_mut_slice() else {
                    slot.discard_current();
                    return false;
                };
                touch_pages_zero(&mut dst[..touch_len]);
            }

            let buf_va = staging.buf.as_mut_ptr().expose_provenance() as u64;
            let read_req = MemOpRequest {
                target_cr3: src_cr3,
                target_addr: curr_src,
                buf_va,
                len: chunk_len as u64,
                flags,
            };
            // SAFETY: `staging.buf` is page-aligned, pre-touched, and `VirtualLock`ed with
            // exposed writable provenance for at least `chunk_len` bytes.
            let read_resp = unsafe { mem_read_raw(read_req) };
            match evaluate_chunk_response(read_resp, chunk_len, 0) {
                Ok(()) => {
                    staging.mark_verified(touch_len);
                    read_ok = true;
                    break;
                }
                Err((partial, err)) => match err.kind {
                    MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed) => {
                        if has_next_attempt {
                            continue;
                        }
                        slot.discard_current();
                        return false;
                    }
                    MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidAddress)
                        if staging.is_fresh_at(partial) =>
                    {
                        if has_next_attempt {
                            slot.quarantine_current(&mut quarantine);
                            continue;
                        }
                        slot.discard_current();
                        return false;
                    }
                    _ => return false,
                },
            }
        }
        drop(quarantine);
        if !read_ok {
            return false;
        }

        let mut write_ok = false;
        for attempt in 0..MEM_OP_MAX_ATTEMPTS {
            let has_next_attempt = attempt + 1 < MEM_OP_MAX_ATTEMPTS;
            let staging = slot
                .slot
                .as_mut()
                .expect("persistent staging buffer must be initialized");
            {
                let Some(dst) = staging.buf.try_as_mut_slice() else {
                    slot.discard_current();
                    return false;
                };
                touch_pages_preserve(&mut dst[..touch_len]);
            }

            let buf_va = staging.buf.as_ptr().expose_provenance() as u64;
            let write_req = MemOpRequest {
                target_cr3: dest_cr3,
                target_addr: curr_dest,
                buf_va,
                len: chunk_len as u64,
                flags,
            };
            // SAFETY: `staging.buf` remains page-aligned, `VirtualLock`ed, and initialized with
            // the `chunk_len` bytes written by `mem_read_raw`.
            let write_resp = unsafe { mem_write_raw(write_req) };
            match evaluate_chunk_response(write_resp, chunk_len, 0) {
                Ok(()) => {
                    write_ok = true;
                    break;
                }
                Err((_, err)) => match err.kind {
                    MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed) => {
                        if has_next_attempt {
                            continue;
                        }
                        slot.discard_current();
                        return false;
                    }
                    _ => return false,
                },
            }
        }
        if !write_ok {
            return false;
        }

        copied += chunk_len as u64;
    }

    true
}

#[cfg(test)]
pub(crate) mod test_transport {
    use core::cell::Cell;

    use shared::hypercall::HcParams;

    type RawTransportFn = unsafe fn(*const (), *const HcParams) -> u64;

    std::thread_local! {
        static ACTIVE: Cell<Option<(RawTransportFn, *const ())>> = const { Cell::new(None) };
    }

    /// Dispatches a test hypercall to the active thread-local mock transport.
    ///
    /// # Safety
    /// `params` must point to a live, aligned, initialized `HcParams` for the
    /// duration of this call only; mock callbacks must not retain or dereference
    /// `params` after returning.
    pub(super) unsafe fn dispatch(params: *const HcParams) -> u64 {
        let Some((call, ctx)) = ACTIVE.with(Cell::get) else {
            panic!("hypercall invoked in test without an active mock transport");
        };
        // SAFETY: `with_mock_transport` keeps `ctx` pointing to a live, unmoved `F`
        // for the full dynamic extent of `ResetGuard`, and `params` is valid for
        // reading only during this callback invocation.
        unsafe { call(ctx, params) }
    }

    struct ResetGuard(Option<(RawTransportFn, *const ())>);

    impl Drop for ResetGuard {
        fn drop(&mut self) {
            ACTIVE.with(|slot| slot.set(self.0));
        }
    }

    /// Runs `body` with a thread-local pure-Rust mock hypercall transport installed.
    /// Restores any previous transport on both normal return and unwind.
    ///
    /// The `*const HcParams` pointer passed to `handler` points to `send`'s stack
    /// payload and is valid for reading only for the duration of that callback
    /// invocation; handlers must never retain or dereference it after returning.
    pub(crate) fn with_mock_transport<F, R>(handler: F, body: impl FnOnce() -> R) -> R
    where
        F: Fn(*const HcParams) -> u64,
    {
        unsafe fn trampoline<F: Fn(*const HcParams) -> u64>(
            ctx: *const (),
            params: *const HcParams,
        ) -> u64 {
            // SAFETY: `ctx` was created from `&raw const handler` in `with_mock_transport`
            // and remains live and unmoved until `_guard` drops before `handler`.
            let f = unsafe { &*ctx.cast::<F>() };
            f(params)
        }

        let handler = handler;
        let ctx = (&raw const handler).cast::<()>();
        let prev = ACTIVE.with(|slot| slot.replace(Some((trampoline::<F>, ctx))));
        let _guard = ResetGuard(prev);
        body()
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use core::ffi::c_void;
    use core::mem::{align_of, align_of_val, offset_of, size_of};
    use core::ptr::NonNull;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::any::Any;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use shared::hypercall::{
        BIND_SESSION_ACK, BOOT_KEY_VAR_NAME, BOOT_KEY_VENDOR_GUID_STR, HOOK_SHADOW_PAGE_SIZE,
        HcInfo, HcMemStatus, HcParams, HcType, KERNEL_CR3_FLAG_REFRESH, MAX_MEM_OP_LEN,
        MEM_OP_FLAG_PHYSICAL, MEM_OP_RESP_ACK_BIT, MEM_OP_RESP_BYTES_SHIFT, MemOpRequest,
        MemOpResponse, UNBIND_SESSION_ACK,
    };
    use shared::log::LogEntry;
    use windows_sys::core::BOOL;

    use crate::nt::alloc::test_backend::{
        AllocBackend, ModelEvent, SyntheticModel, with_custom_backend,
        with_default_alloc_transport, with_synthetic_backend,
    };

    use super::{
        BootKeyError, KERNEL_CR3_ACQUIRE_ATTEMPTS, MAX_MEM_OP_CHUNK, MEM_OP_MAX_ATTEMPTS,
        MemOpError, MemOpErrorKind, PAGE_SIZE_USIZE, TEST_MEM_RETRY_YIELDS,
        WIN32_ERROR_ACCESS_DENIED, WIN32_ERROR_ENVVAR_NOT_FOUND, WIN32_ERROR_FILE_NOT_FOUND,
        WIN32_ERROR_PRIVILEGE_NOT_HELD, acquire_kernel_cr3_with, active_key, bind_session,
        bind_session_with_cr3, build_params, build_params_with_key, curr_cr3, flush_logs,
        flush_logs_slice, hide_page, hook_add, hook_remove, hook_swap, hook_swap_pair, kernel_cr3,
        load_boot_key_with, mem_copy_phys, mem_copy_virt, mem_read, mem_read_locked, mem_read_phys,
        mem_read_raw, mem_write, mem_write_locked, mem_write_phys, mem_write_raw, rem_heap_size,
        reset_thread_staging_for_test, test as hc_test, translate_va, unbind_session,
        with_test_key,
    };

    // Per-test injected 48-bit key (distinct from retired static constant).
    const TEST_BOOT_KEY: u64 = 0x0000_B4E1_92D3_47A5;
    // Independent literal key-shifted base: `TEST_BOOT_KEY << 16`.
    const LITERAL_INFO_BASE: u64 = 0xB4E1_92D3_47A5_0000;
    const EXPECTED_NO_MOCK_PANIC: &str =
        "hypercall invoked in test without an active mock transport";

    /// Installs both the thread-local test key (`TEST_BOOT_KEY`) and the mock transport so
    /// unit tests exercise runtime key plumbing without accessing host UEFI firmware.
    fn with_mock_transport<F, R>(handler: F, body: impl FnOnce() -> R) -> R
    where
        F: Fn(*const HcParams) -> u64,
    {
        with_test_key(Some(TEST_BOOT_KEY), || {
            super::test_transport::with_mock_transport(handler, body)
        })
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

    struct ZeroedLogBacking {
        ptr: *mut LogEntry,
        layout: Layout,
    }

    impl ZeroedLogBacking {
        fn new(count: usize) -> Self {
            assert!(count > 0);
            let layout =
                Layout::array::<LogEntry>(count).expect("valid contiguous LogEntry layout");
            // SAFETY: `count > 0` and `size_of::<LogEntry>() == 184`, so `layout.size() > 0`.
            let raw = unsafe { alloc_zeroed(layout) };
            assert!(!raw.is_null(), "failed to allocate zeroed LogEntry backing");
            Self {
                ptr: raw.cast::<LogEntry>(),
                layout,
            }
        }

        fn as_mut_ptr(&self) -> *mut LogEntry {
            self.ptr
        }
    }

    impl Drop for ZeroedLogBacking {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was allocated via `alloc_zeroed` with `self.layout`.
            unsafe { dealloc(self.ptr.cast::<u8>(), self.layout) };
        }
    }

    struct BoundedRendezvous {
        state: Mutex<(usize, bool)>,
        cvar: Condvar,
        parties: usize,
    }

    struct RendezvousAbortGuard<'a> {
        rendezvous: &'a BoundedRendezvous,
        armed: bool,
    }

    impl<'a> RendezvousAbortGuard<'a> {
        fn new(rendezvous: &'a BoundedRendezvous) -> Self {
            Self {
                rendezvous,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for RendezvousAbortGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.rendezvous.abort();
            }
        }
    }

    impl BoundedRendezvous {
        fn new(parties: usize) -> Self {
            Self {
                state: Mutex::new((0, false)),
                cvar: Condvar::new(),
                parties,
            }
        }

        fn abort(&self) {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.1 = true;
            self.cvar.notify_all();
        }

        fn arrive_and_wait(&self, timeout: Duration) -> Result<(), &'static str> {
            let Some(deadline) = Instant::now().checked_add(timeout) else {
                self.abort();
                return Err("rendezvous deadline overflow");
            };
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.1 {
                return Err("rendezvous aborted by peer");
            }
            guard.0 += 1;
            if guard.0 >= self.parties {
                self.cvar.notify_all();
                return Ok(());
            }
            while guard.0 < self.parties && !guard.1 {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    guard.1 = true;
                    self.cvar.notify_all();
                    return Err("rendezvous timed out");
                };
                if remaining.is_zero() {
                    guard.1 = true;
                    self.cvar.notify_all();
                    return Err("rendezvous timed out");
                }
                let (next, wait_res) = self
                    .cvar
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(PoisonError::into_inner);
                guard = next;
                if wait_res.timed_out() && guard.0 < self.parties && !guard.1 {
                    guard.1 = true;
                    self.cvar.notify_all();
                    return Err("rendezvous timed out");
                }
            }
            if guard.1 {
                Err("rendezvous aborted by peer")
            } else {
                Ok(())
            }
        }
    }

    fn capture_single<R>(ret_val: u64, call: impl FnOnce() -> R) -> (HcParams, R) {
        let captured = RefCell::new(None::<HcParams>);
        let result = with_mock_transport(
            |params| {
                assert!(
                    !params.is_null(),
                    "transport received null HcParams pointer"
                );
                assert!(
                    params.is_aligned(),
                    "transport received misaligned HcParams pointer"
                );
                // SAFETY: `send` passes a valid, aligned, initialized `HcParams`.
                let snapshot = unsafe { *params };
                let prev = captured.borrow_mut().replace(snapshot);
                assert!(prev.is_none(), "expected exactly one hypercall dispatch");
                ret_val
            },
            call,
        );
        let recorded = captured
            .into_inner()
            .expect("expected hypercall wrapper to dispatch through transport");
        (recorded, result)
    }

    #[test]
    fn params_abi_layout_and_field_offsets_match_stub() {
        assert_eq!(size_of::<usize>(), 8);
        assert_eq!(size_of::<HcInfo>(), 8);
        assert_eq!(align_of::<HcInfo>(), 8);
        assert_eq!(size_of::<HcParams>(), 48);
        assert_eq!(align_of::<HcParams>(), 8);
        assert_eq!(offset_of!(HcParams, info), 0);
        assert_eq!(offset_of!(HcParams, args), 8);
        assert_eq!(size_of::<LogEntry>(), 184);
        assert_eq!(align_of::<LogEntry>(), 8);

        let p = HcParams {
            info: HcInfo::from_raw(0xB4E1_92D3_47A5_0003),
            args: [
                0x8100_0000_0000_0011,
                0x8200_0000_0000_0022,
                0x8300_0000_0000_0033,
                0x8400_0000_0000_0044,
                0x8500_0000_0000_0055,
            ],
        };

        let base = (&raw const p).cast::<u8>();
        // SAFETY: All fields lie within the single stack allocation `p`.
        unsafe {
            assert_eq!((&raw const p.info).cast::<u8>().offset_from(base), 0);
            assert_eq!((&raw const p.args[0]).cast::<u8>().offset_from(base), 8);
            assert_eq!((&raw const p.args[1]).cast::<u8>().offset_from(base), 16);
            assert_eq!((&raw const p.args[2]).cast::<u8>().offset_from(base), 24);
            assert_eq!((&raw const p.args[3]).cast::<u8>().offset_from(base), 32);
            assert_eq!((&raw const p.args[4]).cast::<u8>().offset_from(base), 40);
        }

        // Verify exact little-endian 48-byte wire representation matching `[rcx + 0..=40]`.
        // SAFETY: `HcParams` is 48 initialized bytes with no padding, and `[u8; 48]` has align 1.
        let raw_bytes: [u8; 48] = unsafe { core::ptr::read(base.cast::<[u8; 48]>()) };
        assert_eq!(
            u64::from_le_bytes(raw_bytes[0..8].try_into().unwrap()),
            0xB4E1_92D3_47A5_0003
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[8..16].try_into().unwrap()),
            0x8100_0000_0000_0011
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[16..24].try_into().unwrap()),
            0x8200_0000_0000_0022
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[24..32].try_into().unwrap()),
            0x8300_0000_0000_0033
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[32..40].try_into().unwrap()),
            0x8400_0000_0000_0044
        );
        assert_eq!(
            u64::from_le_bytes(raw_bytes[40..48].try_into().unwrap()),
            0x8500_0000_0000_0055
        );

        // Retain the actual native `send_hypercall` body for future native `--lib --no-run`
        // codegen without ever executing `cpuid`. Only this retention hook is native-only;
        // this test and all its ABI assertions remain active under Miri. Emitted machine
        // code and Win64 unwind metadata remain subject to later native codegen gates.
        #[cfg(not(miri))]
        {
            let transport: unsafe fn(*const HcParams) -> u64 = super::send_hypercall;
            let _ = core::hint::black_box(transport);
        }
    }

    #[test]
    fn build_params_packs_independent_literal_info_and_all_five_slots() {
        let cases: [(HcType, u64); 17] = [
            (HcType::Test, 0xB4E1_92D3_47A5_0000),
            (HcType::CurrCr3, 0xB4E1_92D3_47A5_0001),
            (HcType::PhysMemOp, 0xB4E1_92D3_47A5_0002),
            (HcType::VirtMemOp, 0xB4E1_92D3_47A5_0003),
            (HcType::TranslateVa, 0xB4E1_92D3_47A5_0004),
            (HcType::HookAdd, 0xB4E1_92D3_47A5_0005),
            (HcType::HookRemove, 0xB4E1_92D3_47A5_0006),
            (HcType::HidePage, 0xB4E1_92D3_47A5_0007),
            (HcType::RemHeapSize, 0xB4E1_92D3_47A5_0008),
            (HcType::AddLog, 0xB4E1_92D3_47A5_0009),
            (HcType::FlushLogs, 0xB4E1_92D3_47A5_000A),
            (HcType::MemRead, 0xB4E1_92D3_47A5_000B),
            (HcType::MemWrite, 0xB4E1_92D3_47A5_000C),
            (HcType::HookSwap, 0xB4E1_92D3_47A5_000D),
            (HcType::HookSwapPair, 0xB4E1_92D3_47A5_000E),
            (HcType::BindSession, 0xB4E1_92D3_47A5_000F),
            (HcType::UnbindSession, 0xB4E1_92D3_47A5_0010),
        ];

        with_test_key(Some(TEST_BOOT_KEY), || {
            for (idx, (hc_type, expected_raw)) in cases.into_iter().enumerate() {
                assert_eq!(expected_raw, LITERAL_INFO_BASE | (idx as u64));
                let args = [
                    0x8000_0000_0000_0001_u64 ^ ((idx as u64) << 40),
                    0x9000_0000_0000_0002_u64 ^ ((idx as u64) << 32),
                    0xA000_0000_0000_0003_u64 ^ ((idx as u64) << 24),
                    0xB000_0000_0000_0004_u64 ^ ((idx as u64) << 16),
                    0xC000_0000_0000_0005_u64 ^ ((idx as u64) << 8),
                ];
                let built = build_params(hc_type, args).expect("active test key must build params");
                assert_eq!(built, build_params_with_key(hc_type, TEST_BOOT_KEY, args));
                assert_eq!(built.info.raw(), expected_raw);
                assert_eq!(built.info.hc_type(), Some(hc_type));
                assert_eq!(built.info.key(), TEST_BOOT_KEY);
                assert_eq!(built.args, args);
            }
        });

        // Without an active key, `build_params` fails closed (`None`).
        with_test_key(None, || {
            assert!(build_params(HcType::Test, [0; 5]).is_none());
            assert!(build_params(HcType::BindSession, [0; 5]).is_none());
            assert!(build_params(HcType::UnbindSession, [0; 5]).is_none());
        });
    }

    #[test]
    fn zero_arg_wrappers_dispatch_exact_info_zero_slots_and_64bit_returns() {
        let return_witnesses: [u64; 5] =
            [0, 1, 0x0000_0001_0000_0000, 0x8000_DEAD_BEEF_CAFE, u64::MAX];

        for expected in return_witnesses {
            let (p_test, r_test) = capture_single(expected, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hc_test() }
            });
            assert_eq!(p_test.info.raw(), 0xB4E1_92D3_47A5_0000);
            assert_eq!(p_test.args, [0, 0, 0, 0, 0]);
            assert_eq!(r_test, expected);

            let (p_cr3, r_cr3) = capture_single(expected, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { curr_cr3() }
            });
            assert_eq!(p_cr3.info.raw(), 0xB4E1_92D3_47A5_0001);
            assert_eq!(p_cr3.args, [0, 0, 0, 0, 0]);
            assert_eq!(r_cr3, expected);

            let (p_heap, r_heap) = capture_single(expected, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { rem_heap_size() }
            });
            assert_eq!(p_heap.info.raw(), 0xB4E1_92D3_47A5_0008);
            assert_eq!(p_heap.args, [0, 0, 0, 0, 0]);
            assert_eq!(r_heap, expected as usize);
        }
    }

    #[test]
    fn bind_session_wrappers_require_exact_ack_and_pack_expected_cr3() {
        let (p_bind, ok_bind) = capture_single(BIND_SESSION_ACK, || {
            // SAFETY: Pure mock transport active; no real `cpuid` issued.
            unsafe { bind_session() }
        });
        assert_eq!(p_bind.info.raw(), LITERAL_INFO_BASE | 15);
        assert_eq!(p_bind.args, [0, 0, 0, 0, 0]);
        assert!(ok_bind);

        let cr3 = 0x0000_0001_2345_6018u64;
        let (p_cr3, ok_cr3) = capture_single(BIND_SESSION_ACK, || {
            // SAFETY: Pure mock transport active; no real `cpuid` issued.
            unsafe { bind_session_with_cr3(cr3) }
        });
        assert_eq!(p_cr3.info.raw(), LITERAL_INFO_BASE | 15);
        assert_eq!(p_cr3.args, [cr3, 0, 0, 0, 0]);
        assert!(ok_cr3);

        // Raw CPUID leaf 0 values or mismatched non-zero values must NOT pass as ACK.
        for bad_ret in [
            0u64,
            1,
            0x16,
            0x20,
            BIND_SESSION_ACK ^ 1,
            UNBIND_SESSION_ACK,
            u64::MAX,
        ] {
            let (_, ok) = capture_single(bad_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { bind_session() }
            });
            assert!(!ok, "non-ACK return {bad_ret:#x} must fail bind_session");
        }

        let (p_unbind, ok_unbind) = capture_single(UNBIND_SESSION_ACK, || {
            // SAFETY: Pure mock transport active; no real `cpuid` issued.
            unsafe { unbind_session() }
        });
        assert_eq!(p_unbind.info.raw(), LITERAL_INFO_BASE | 16);
        assert_eq!(p_unbind.args, [0, 0, 0, 0, 0]);
        assert!(ok_unbind);

        for bad_ret in [
            0u64,
            1,
            0x16,
            0x20,
            BIND_SESSION_ACK,
            UNBIND_SESSION_ACK ^ 1,
            u64::MAX,
        ] {
            let (_, ok) = capture_single(bad_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { unbind_session() }
            });
            assert!(!ok, "non-ACK return {bad_ret:#x} must fail unbind_session");
        }
    }

    #[test]
    fn translate_va_hook_and_hide_wrappers_map_exact_slots_and_zero_unused_tail() {
        let translate_cases: [(u64, u64, u64); 4] = [
            (
                0x8000_0000_001A_B000,
                0xFFFF_F800_1234_5678,
                0x8000_DEAD_BEEF_F000,
            ),
            (0, 0xFFFF_8000_0000_0001, 0),
            (0x0000_0000_001A_C000, 0, 0x0000_0000_0000_1000),
            (u64::MAX, 0x8000_0000_0000_0000, u64::MAX),
        ];

        for (cr3, va, ret) in translate_cases {
            let (params, gpa) = capture_single(ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { translate_va(cr3, va) }
            });
            assert_eq!(params.info.raw(), 0xB4E1_92D3_47A5_0004);
            assert_eq!(params.args, [cr3, va, 0, 0, 0]);
            assert_eq!(gpa, ret);
        }

        let hook_add_cases: [(u64, u64, u64); 3] = [
            (0x0000_0000_0040_0000, 0x0000_7FF6_0050_0000, HOOK_SHADOW_PAGE_SIZE),
            (0, 0x0000_7FF6_0060_0000, HOOK_SHADOW_PAGE_SIZE),
            (0x0000_0000_0070_0000, 0, 0),
        ];

        for (target_gpa, staging_va, staging_len) in hook_add_cases {
            let (params, ok) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_add(target_gpa, staging_va, staging_len) }
            });
            assert_eq!(params.info.raw(), 0xB4E1_92D3_47A5_0005);
            assert_eq!(params.args, [target_gpa, staging_va, staging_len, 0, 0]);
            assert!(ok);
        }

        for target_gpa in [0_u64, 0x0000_0000_0012_3000, 0x8000_FFFF_FFFF_F000] {
            let (p_rem, ok_rem) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_remove(target_gpa) }
            });
            assert_eq!(p_rem.info.raw(), 0xB4E1_92D3_47A5_0006);
            assert_eq!(p_rem.args, [target_gpa, 0, 0, 0, 0]);
            assert!(ok_rem);

            let (p_hide, ok_hide) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hide_page(target_gpa) }
            });
            assert_eq!(p_hide.info.raw(), 0xB4E1_92D3_47A5_0007);
            assert_eq!(p_hide.args, [target_gpa, 0, 0, 0, 0]);
            assert!(ok_hide);
        }

        for (target_gpa, staging_va, staging_len) in hook_add_cases {
            let (p_swap, ok_swap) = capture_single(1, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_swap(target_gpa, staging_va, staging_len) }
            });
            assert_eq!(p_swap.info.raw(), 0xB4E1_92D3_47A5_000D);
            assert_eq!(p_swap.args, [target_gpa, staging_va, staging_len, 0, 0]);
            assert!(ok_swap);
        }

        let (p_pair, ok_pair) = capture_single(1, || {
            // SAFETY: Pure mock transport active; no real `cpuid` issued.
            unsafe {
                hook_swap_pair(
                    0x0000_0000_0040_1000,
                    0x0000_7FF6_0050_1000,
                    0x0000_0000_0040_2000,
                    0x0000_7FF6_0050_2000,
                    HOOK_SHADOW_PAGE_SIZE,
                )
            }
        });
        assert_eq!(p_pair.info.raw(), 0xB4E1_92D3_47A5_000E);
        assert_eq!(
            p_pair.args,
            [
                0x0000_0000_0040_1000,
                0x0000_7FF6_0050_1000,
                0x0000_0000_0040_2000,
                0x0000_7FF6_0050_2000,
                HOOK_SHADOW_PAGE_SIZE,
            ]
        );
        assert!(ok_pair);
    }

    #[test]
    fn bool_wrappers_convert_any_nonzero_64bit_return_to_true() {
        let return_cases: [(u64, bool); 6] = [
            (0x0000_0000_0000_0000, false),
            (0x0000_0000_0000_0001, true),
            (0x0000_0000_0000_0002, true),
            (0x0000_0001_0000_0000, true),
            (0x8000_0000_0000_0000, true),
            (0xFFFF_FFFF_FFFF_FFFF, true),
        ];

        for (raw_ret, expected) in return_cases {
            let (_, r_add) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_add(0x5000, 0x0000_7FF6_0000_6000, HOOK_SHADOW_PAGE_SIZE) }
            });
            assert_eq!(r_add, expected, "hook_add raw_ret={raw_ret:#x}");

            let (_, r_rem) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_remove(0x5000) }
            });
            assert_eq!(r_rem, expected, "hook_remove raw_ret={raw_ret:#x}");

            let (_, r_swap) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hook_swap(0x5000, 0x0000_7FF6_0000_6000, HOOK_SHADOW_PAGE_SIZE) }
            });
            assert_eq!(r_swap, expected, "hook_swap raw_ret={raw_ret:#x}");

            let (_, r_swap_pair) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe {
                    hook_swap_pair(
                        0x5000,
                        0x0000_7FF6_0000_6000,
                        0x7000,
                        0x0000_7FF6_0000_8000,
                        HOOK_SHADOW_PAGE_SIZE,
                    )
                }
            });
            assert_eq!(r_swap_pair, expected, "hook_swap_pair raw_ret={raw_ret:#x}");

            let (_, r_hide) = capture_single(raw_ret, || {
                // SAFETY: Pure mock transport active; no real `cpuid` issued.
                unsafe { hide_page(0x7000) }
            });
            assert_eq!(r_hide, expected, "hide_page raw_ret={raw_ret:#x}");
        }
    }

    #[test]
    fn flush_logs_preserves_pointer_identity_u16_counts_and_initialized_output_sentinels() {
        // Explicitly zero-initialized, 8-byte-aligned resident output buffer per PORTING §5 #13.
        let mut zeroed_buf = [LogEntry::default(); 4];
        assert!(align_of_val(&zeroed_buf) >= 8);
        for entry in &zeroed_buf {
            // SAFETY: `LogEntry` is 184 initialized bytes with no padding (`16 + 2 + 5 = 23` u64s).
            let entry_bytes: [u8; 184] =
                unsafe { core::ptr::read((&raw const *entry).cast::<[u8; 184]>()) };
            assert!(
                entry_bytes.iter().all(|&b| b == 0),
                "LogEntry::default() must be completely zero-initialized"
            );
        }

        let base_ptr: *mut LogEntry = zeroed_buf.as_mut_ptr();
        let base_addr = base_ptr.addr() as u64;
        // SAFETY: `zeroed_buf` has 4 elements; offset 1 is strictly in-bounds.
        let second_ptr: *mut LogEntry = unsafe { base_ptr.add(1) };
        let second_addr = second_ptr.addr() as u64;
        assert_eq!(second_addr - base_addr, 184);

        // Small-buffer count checks within the 4-entry stack array.
        for (count, mock_ret) in [(0_u16, 0_u64), (1_u16, 1_u64)] {
            let (params, flushed) = capture_single(mock_ret, || {
                // SAFETY: Pure mock transport active; `base_ptr` points to 4 aligned,
                // zero-initialized `LogEntry` elements (`count <= 4`).
                unsafe { flush_logs(base_ptr, count) }
            });
            assert_eq!(params.info.raw(), 0xB4E1_92D3_47A5_000A);
            assert_eq!(params.args, [base_addr, u64::from(count), 0, 0, 0]);
            assert_eq!(flushed, mock_ret as usize);
        }

        // Distinct offset pointer identity check (3 elements starting at index 1 fit in 4).
        let (params_off, flushed_off) = capture_single(2, || {
            // SAFETY: Pure mock transport active; `second_ptr` points to 3 contiguous
            // aligned, zero-initialized `LogEntry` elements.
            unsafe { flush_logs(second_ptr, 3) }
        });
        assert_eq!(params_off.info.raw(), 0xB4E1_92D3_47A5_000A);
        assert_eq!(params_off.args, [second_addr, 3, 0, 0, 0]);
        assert_eq!(flushed_off, 2);

        // Full u16 count-forwarding cases backed by an adequate zero-initialized heap
        // allocation (`u16::MAX` contiguous `LogEntry` elements) so every call satisfies
        // `flush_logs`'s memory contract without client-side clamping.
        let count_backing = ZeroedLogBacking::new(usize::from(u16::MAX));
        let backing_ptr: *mut LogEntry = count_backing.as_mut_ptr();
        let backing_addr = backing_ptr.addr() as u64;
        assert!(backing_ptr.is_aligned());
        assert_ne!(backing_addr, base_addr);
        // SAFETY: `count_backing` owns `u16::MAX` contiguous zero-initialized entries.
        unsafe {
            assert_eq!(core::ptr::read(backing_ptr), LogEntry::default());
            assert_eq!(
                core::ptr::read(backing_ptr.add(usize::from(u16::MAX) - 1)),
                LogEntry::default()
            );
        }

        let count_cases: [(u16, u64); 6] = [
            (0, 0),
            (1, 1),
            (800, 800),
            (0x7FFF, 0x0000_0000_0000_7FFF),
            (0x8000, 0x8000_0000_0000_0005),
            (u16::MAX, u64::MAX),
        ];

        for (count, mock_ret) in count_cases {
            // Address-only check: mock transport compares `args[0]` as an integer and
            // never casts or dereferences `args[0]` back to a pointer.
            let (params, flushed) = capture_single(mock_ret, || {
                // SAFETY: Pure mock transport active; `backing_ptr` points to `u16::MAX`
                // contiguous aligned, zero-initialized `LogEntry` elements (`count <= u16::MAX`).
                unsafe { flush_logs(backing_ptr, count) }
            });
            assert_eq!(params.info.raw(), 0xB4E1_92D3_47A5_000A);
            assert_eq!(params.args, [backing_addr, u64::from(count), 0, 0, 0]);
            assert_eq!(flushed, mock_ret as usize);
        }

        // Live initialized output buffer with distinct sentinel payloads to ensure
        // no wrong aliasing or unintended mutation occurs across mock dispatch.
        let mut sentinel_buf = [LogEntry::default(); 2];
        sentinel_buf[0].regs.rax = 0x1111_2222_3333_4444;
        sentinel_buf[0].rip = 0xFFFF_F801_AAAA_BBBB;
        sentinel_buf[0].cr3 = 0x0000_0000_001A_D000;
        sentinel_buf[0].stack_data = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        sentinel_buf[1].regs.r15 = 0x5555_6666_7777_8888;
        sentinel_buf[1].rip = 0xFFFF_F802_CCCC_DDDD;
        sentinel_buf[1].cr3 = 0x0000_0000_002B_E000;
        sentinel_buf[1].stack_data = [0xB1, 0xB2, 0xB3, 0xB4, 0xB5];

        let sentinel_ptr: *mut LogEntry = sentinel_buf.as_mut_ptr();
        let sentinel_addr = sentinel_ptr.addr() as u64;
        assert_ne!(sentinel_addr, base_addr);
        assert_ne!(sentinel_addr, backing_addr);

        let (params_sent, flushed_sent) = capture_single(2, || {
            // SAFETY: Pure mock transport active; temporary raw pointer preserves provenance
            // without creating a conflicting `&mut` alias during mock inspection.
            unsafe { flush_logs(sentinel_ptr, 2) }
        });
        assert_eq!(params_sent.info.raw(), 0xB4E1_92D3_47A5_000A);
        assert_eq!(params_sent.args, [sentinel_addr, 2, 0, 0, 0]);
        assert_eq!(flushed_sent, 2);

        // Verify sentinel contents remain intact after the pure mock call.
        assert_eq!(sentinel_buf[0].regs.rax, 0x1111_2222_3333_4444);
        assert_eq!(sentinel_buf[0].rip, 0xFFFF_F801_AAAA_BBBB);
        assert_eq!(sentinel_buf[0].cr3, 0x0000_0000_001A_D000);
        assert_eq!(sentinel_buf[0].stack_data, [0xA1, 0xA2, 0xA3, 0xA4, 0xA5]);
        assert_eq!(sentinel_buf[1].regs.r15, 0x5555_6666_7777_8888);
        assert_eq!(sentinel_buf[1].rip, 0xFFFF_F802_CCCC_DDDD);
        assert_eq!(sentinel_buf[1].cr3, 0x0000_0000_002B_E000);
        assert_eq!(sentinel_buf[1].stack_data, [0xB1, 0xB2, 0xB3, 0xB4, 0xB5]);

        // Fresh small initialized writeback fixture: `writeback_buf` has never had its
        // provenance exposed before calling public `flush_logs` (`expected_target_addr`
        // uses `.addr()` only). Inside the mock callback, the write pointer is recovered
        // strictly from `params.args[0]` via `with_exposed_provenance_mut`, with no live
        // Rust references aliasing `writeback_buf` across the write. Any Miri exposed-
        // provenance (`inttoptr`) warning here is expected limited coverage, not suppressed
        // and not hardware verification.
        let mut writeback_buf = [LogEntry::default(); 4];
        writeback_buf[0].regs.rax = 0xDEAD_0000_0000_0001;
        writeback_buf[0].rip = 0xFFFF_F800_0000_0010;
        writeback_buf[0].cr3 = 0x0000_0000_0010_0000;
        writeback_buf[0].stack_data = [0x11, 0x12, 0x13, 0x14, 0x15];
        writeback_buf[1].regs.rbx = 0xCAFE_0000_0000_0001;
        writeback_buf[2].regs.rcx = 0xCAFE_0000_0000_0002;
        writeback_buf[3].regs.r15 = 0xDEAD_0000_0000_0004;
        writeback_buf[3].rip = 0xFFFF_F800_0000_0040;
        writeback_buf[3].cr3 = 0x0000_0000_0040_0000;
        writeback_buf[3].stack_data = [0x41, 0x42, 0x43, 0x44, 0x45];

        let guard_before = writeback_buf[0];
        let guard_after = writeback_buf[3];

        let mut written_0 = LogEntry::default();
        written_0.regs.rax = 0x0123_4567_89AB_CDEF;
        written_0.regs.rdx = 0x1020_3040_5060_7080;
        written_0.rip = 0xFFFF_F803_1111_2222;
        written_0.cr3 = 0x0000_0000_003C_F000;
        written_0.stack_data = [0xC1, 0xC2, 0xC3, 0xC4, 0xC5];

        let mut written_1 = LogEntry::default();
        written_1.regs.r8 = 0xFEDC_BA98_7654_3210;
        written_1.regs.r14 = 0x90A0_B0C0_D0E0_F000;
        written_1.rip = 0xFFFF_F804_3333_4444;
        written_1.cr3 = 0x0000_0000_004D_E000;
        written_1.stack_data = [0xD1, 0xD2, 0xD3, 0xD4, 0xD5];

        assert_ne!(written_0, written_1);
        assert_ne!(written_0, writeback_buf[1]);
        assert_ne!(written_1, writeback_buf[2]);
        assert_ne!(written_0, guard_before);
        assert_ne!(written_1, guard_after);

        let wb_base: *mut LogEntry = (&raw mut writeback_buf).cast::<LogEntry>();
        // SAFETY: `writeback_buf` has 4 elements; index 1 leaves 2 target slots plus a trailing guard.
        let target_ptr: *mut LogEntry = unsafe { wb_base.add(1) };
        let expected_target_addr = target_ptr.addr() as u64;

        let flushed_wb = with_mock_transport(
            |params| {
                // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                let p = unsafe { *params };
                assert_eq!(p.info.raw(), 0xB4E1_92D3_47A5_000A);
                assert_eq!(p.args, [expected_target_addr, 2, 0, 0, 0]);

                let out_ptr: *mut LogEntry =
                    core::ptr::with_exposed_provenance_mut(p.args[0] as usize);
                assert!(out_ptr.is_aligned());
                // SAFETY: Public `flush_logs` exposed writable provenance for 2 contiguous
                // `LogEntry` slots at `target_ptr`, and no live Rust references alias
                // `writeback_buf` across this write.
                unsafe {
                    out_ptr.write(written_0);
                    out_ptr.add(1).write(written_1);
                }
                2
            },
            || {
                // SAFETY: Mock transport active; `target_ptr` points to 2 contiguous aligned,
                // initialized, writable `LogEntry` elements with no live Rust references.
                unsafe { flush_logs(target_ptr, 2) }
            },
        );

        assert_eq!(flushed_wb, 2);
        assert_eq!(writeback_buf[0], guard_before);
        assert_eq!(writeback_buf[1], written_0);
        assert_eq!(writeback_buf[2], written_1);
        assert_eq!(writeback_buf[3], guard_after);

        // Zero-count null-pointer passthrough confirms no silent client-side validation
        // alters C++ argument forwarding semantics.
        let (params_null, flushed_null) = capture_single(0, || {
            // SAFETY: Pure mock transport active; `count == 0` requires no output buffer.
            unsafe { flush_logs(core::ptr::null_mut(), 0) }
        });
        assert_eq!(params_null.info.raw(), 0xB4E1_92D3_47A5_000A);
        assert_eq!(params_null.args, [0, 0, 0, 0, 0]);
        assert_eq!(flushed_null, 0);

        // `flush_logs_slice` pre-touches every 4 KiB page of a normal 800-entry user buffer
        // (`147,200` bytes) without mutating contents and forwards exact pointer/count.
        let mut large_user_buf = vec![LogEntry::default(); shared::log::RING_CAPACITY];
        large_user_buf[0].rip = 0x1111_2222_3333_4444;
        large_user_buf[shared::log::RING_CAPACITY - 1].rip = 0x5555_6666_7777_8888;
        let expected_large_addr = large_user_buf.as_mut_ptr().addr() as u64;
        let (params_large, flushed_large) = capture_single(800, || {
            // SAFETY: Pure mock transport active; `large_user_buf` is a live user heap slice.
            unsafe { flush_logs_slice(&mut large_user_buf) }
        });
        assert_eq!(params_large.info.raw(), 0xB4E1_92D3_47A5_000A);
        assert_eq!(params_large.args, [expected_large_addr, 800, 0, 0, 0]);
        assert_eq!(flushed_large, 800);
        assert_eq!(large_user_buf[0].rip, 0x1111_2222_3333_4444);
        assert_eq!(
            large_user_buf[shared::log::RING_CAPACITY - 1].rip,
            0x5555_6666_7777_8888
        );

        let mut empty_buf: [LogEntry; 0] = [];
        let (params_empty, flushed_empty) = capture_single(0, || {
            // SAFETY: Pure mock transport active; zero-length slice forwards count 0.
            unsafe { flush_logs_slice(&mut empty_buf) }
        });
        assert_eq!(params_empty.info.raw(), 0xB4E1_92D3_47A5_000A);
        assert_eq!(params_empty.args[1], 0);
        assert_eq!(flushed_empty, 0);
    }

    #[test]
    fn mock_transport_fail_closed_nested_and_unwind_restoration() {
        with_test_key(Some(TEST_BOOT_KEY), || {
            // Without an installed mock transport, test dispatch fails closed rather than
            // executing `cpuid` or returning a dummy success.
            let unguarded = catch_unwind(|| {
                // SAFETY: In `#[cfg(test)]`, `dispatch_hypercall` panics when no mock is active.
                unsafe { hc_test() }
            });
            let unguarded_err = unguarded.expect_err("unguarded dispatch must panic");
            assert_eq!(
                panic_payload_str(unguarded_err.as_ref()),
                Some(EXPECTED_NO_MOCK_PANIC)
            );

        let events = RefCell::new(Vec::<(&'static str, u64)>::new());

        with_mock_transport(
            |params| {
                // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                let raw = unsafe { (*params).info.raw() };
                events.borrow_mut().push(("outer", raw));
                0x1111_0000_0000_0001
            },
            || {
                // SAFETY: Outer mock transport is active.
                assert_eq!(unsafe { hc_test() }, 0x1111_0000_0000_0001);

                // Nested normal return restores outer transport.
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                        let raw = unsafe { (*params).info.raw() };
                        events.borrow_mut().push(("inner-ok", raw));
                        0x2222_0000_0000_0002
                    },
                    || {
                        // SAFETY: Inner mock transport is active.
                        assert_eq!(unsafe { curr_cr3() }, 0x2222_0000_0000_0002);
                    },
                );

                // SAFETY: Outer mock transport is restored after normal return.
                assert_eq!(unsafe { rem_heap_size() }, 0x1111_0000_0000_0001_usize);

                // Nested body panic unwind also restores outer transport.
                let inner_panic = catch_unwind(AssertUnwindSafe(|| {
                    with_mock_transport(
                        |params| {
                            // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                            let raw = unsafe { (*params).info.raw() };
                            events.borrow_mut().push(("inner-panic", raw));
                            0x3333_0000_0000_0003
                        },
                        || {
                            // SAFETY: Inner mock transport is active.
                            assert!(unsafe { hook_remove(0x1000) });
                            panic!("simulated inner test failure");
                        },
                    );
                }));
                let inner_err = inner_panic.expect_err("inner body panic must unwind");
                assert_eq!(
                    panic_payload_str(inner_err.as_ref()),
                    Some("simulated inner test failure")
                );

                // SAFETY: Outer mock transport is restored after inner body unwind.
                assert_eq!(
                    unsafe { translate_va(0x1000, 0x2000) },
                    0x1111_0000_0000_0001
                );

                // Panic originating inside a nested handler also restores outer transport.
                let inner_handler_panic = catch_unwind(AssertUnwindSafe(|| {
                    with_mock_transport(
                        |params| {
                            // SAFETY: `send` passes a valid, initialized `HcParams` for this callback only.
                            let raw = unsafe { (*params).info.raw() };
                            events.borrow_mut().push(("inner-handler-panic", raw));
                            panic!("simulated nested handler panic");
                        },
                        || {
                            // SAFETY: Inner mock transport is active and panics inside callback.
                            let _ = unsafe { hide_page(0x9000) };
                        },
                    );
                }));
                let inner_handler_err =
                    inner_handler_panic.expect_err("nested handler panic must unwind");
                assert_eq!(
                    panic_payload_str(inner_handler_err.as_ref()),
                    Some("simulated nested handler panic")
                );

                // SAFETY: Outer mock transport is restored after nested handler unwind.
                assert_eq!(unsafe { hc_test() }, 0x1111_0000_0000_0001);
            },
        );

        assert_eq!(
            *events.borrow(),
            vec![
                ("outer", 0xB4E1_92D3_47A5_0000),
                ("inner-ok", 0xB4E1_92D3_47A5_0001),
                ("outer", 0xB4E1_92D3_47A5_0008),
                ("inner-panic", 0xB4E1_92D3_47A5_0006),
                ("outer", 0xB4E1_92D3_47A5_0004),
                ("inner-handler-panic", 0xB4E1_92D3_47A5_0007),
                ("outer", 0xB4E1_92D3_47A5_0000),
            ]
        );

        // After outer scope exits, transport is cleared back to fail-closed `None`.
        let post_unguarded = catch_unwind(|| {
            // SAFETY: In `#[cfg(test)]`, `dispatch_hypercall` panics when no mock is active.
            unsafe { hc_test() }
        });
        let post_err = post_unguarded.expect_err("post-outer dispatch must panic");
        assert_eq!(
            panic_payload_str(post_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Bounded reentry into the same handler and nesting a new transport from inside
        // the handler, with short `RefCell` borrows released before every nested call.
        let reentry_depth = Cell::new(0_usize);
        let reentry_events = RefCell::new(Vec::<(&'static str, u64)>::new());

        let reentry_ret = with_mock_transport(
            |params| {
                // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                let raw = unsafe { (*params).info.raw() };
                let step = reentry_depth.get();
                reentry_depth.set(step + 1);
                match step {
                    0 => {
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-outer-enter", raw));
                        // SAFETY: Reentrant dispatch to the same active mock handler.
                        let same_ret = unsafe { curr_cr3() };
                        assert_eq!(same_ret, 0x4444_0000_0000_0001);

                        let nested_ret = with_mock_transport(
                            |inner_params| {
                                // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                                let inner_raw = unsafe { (*inner_params).info.raw() };
                                reentry_events
                                    .borrow_mut()
                                    .push(("nested-from-handler", inner_raw));
                                0x5555_0000_0000_0002
                            },
                            || {
                                // SAFETY: Nested mock transport installed inside handler is active.
                                unsafe { rem_heap_size() }
                            },
                        );
                        assert_eq!(nested_ret, 0x5555_0000_0000_0002_usize);

                        // SAFETY: Same outer handler was restored after nested scope exited.
                        assert!(unsafe { hook_remove(0x1000) });
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-outer-exit", raw));
                        same_ret ^ 0x0000_FFFF_0000_0000
                    }
                    1 => {
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-same-handler", raw));
                        0x4444_0000_0000_0001
                    }
                    2 => {
                        reentry_events
                            .borrow_mut()
                            .push(("reentry-after-nested", raw));
                        1
                    }
                    _ => panic!("unexpected reentry depth {step}"),
                }
            },
            || {
                // SAFETY: Reentrant mock transport is active.
                unsafe { hc_test() }
            },
        );
        assert_eq!(reentry_ret, 0x4444_FFFF_0000_0001);
        assert_eq!(reentry_depth.get(), 3);
        assert_eq!(
            *reentry_events.borrow(),
            vec![
                ("reentry-outer-enter", 0xB4E1_92D3_47A5_0000),
                ("reentry-same-handler", 0xB4E1_92D3_47A5_0001),
                ("nested-from-handler", 0xB4E1_92D3_47A5_0008),
                ("reentry-after-nested", 0xB4E1_92D3_47A5_0006),
                ("reentry-outer-exit", 0xB4E1_92D3_47A5_0000),
            ]
        );
        let post_reentry_err = catch_unwind(|| {
            // SAFETY: No mock transport active after reentry scope exits.
            unsafe { hc_test() }
        })
        .expect_err("post-reentry dispatch must panic");
        assert_eq!(
            panic_payload_str(post_reentry_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Outermost body unwind restores `None`.
        let outer_body_panic = catch_unwind(|| {
            with_mock_transport(
                |_params| 0x7777_0000_0000_0007,
                || {
                    // SAFETY: Outermost mock transport is active.
                    assert_eq!(unsafe { hc_test() }, 0x7777_0000_0000_0007);
                    panic!("simulated outermost body panic");
                },
            );
        });
        let outer_body_err = outer_body_panic.expect_err("outermost body panic must unwind");
        assert_eq!(
            panic_payload_str(outer_body_err.as_ref()),
            Some("simulated outermost body panic")
        );
        let after_outer_body_err = catch_unwind(|| {
            // SAFETY: Outermost body unwind restored `None`.
            unsafe { hc_test() }
        })
        .expect_err("dispatch after outermost body unwind must panic");
        assert_eq!(
            panic_payload_str(after_outer_body_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Outermost handler unwind restores `None`.
        let outer_handler_panic = catch_unwind(|| {
            with_mock_transport(
                |_params| panic!("simulated outermost handler panic"),
                || {
                    // SAFETY: Outermost mock transport is active and panics inside callback.
                    let _ = unsafe { hc_test() };
                },
            );
        });
        let outer_handler_err =
            outer_handler_panic.expect_err("outermost handler panic must unwind");
        assert_eq!(
            panic_payload_str(outer_handler_err.as_ref()),
            Some("simulated outermost handler panic")
        );
        let after_outer_handler_err = catch_unwind(|| {
            // SAFETY: Outermost handler unwind restored `None`.
            unsafe { hc_test() }
        })
        .expect_err("dispatch after outermost handler unwind must panic");
        assert_eq!(
            panic_payload_str(after_outer_handler_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // Concurrent per-thread TLS isolation: two threads hold distinct active mock
        // transports simultaneously while a third unconfigured thread fails closed.
        // Abort guards ensure any early panic wakes all peers without stranding waits.
        const CONCURRENT_TIMEOUT: Duration = Duration::from_secs(5);
        let installed_gate = BoundedRendezvous::new(3);
        let done_gate = BoundedRendezvous::new(3);

        let (res_a, res_b, res_c) = std::thread::scope(|s| {
            let mut spawn_installed_guard = RendezvousAbortGuard::new(&installed_gate);
            let mut spawn_done_guard = RendezvousAbortGuard::new(&done_gate);

            let ha = s.spawn(|| {
                with_test_key(Some(TEST_BOOT_KEY), || {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                let seen = RefCell::new(Vec::<u64>::new());
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                        let raw = unsafe { (*params).info.raw() };
                        seen.borrow_mut().push(raw);
                        0xAAAA_0000_0000_0001
                    },
                    || {
                        installed_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread A installed_gate");
                        g_installed.disarm();

                        // SAFETY: Thread A's mock transport is active.
                        assert_eq!(unsafe { hc_test() }, 0xAAAA_0000_0000_0001);
                        // SAFETY: Thread A's mock transport is active.
                        assert_eq!(unsafe { curr_cr3() }, 0xAAAA_0000_0000_0001);

                        done_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread A done_gate");
                        g_done.disarm();
                    },
                );
                let after_err = catch_unwind(|| {
                    // SAFETY: Thread A's transport exited; dispatch fails closed.
                    unsafe { hc_test() }
                })
                .expect_err("thread A post-exit dispatch must panic");
                assert_eq!(
                    panic_payload_str(after_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                seen.into_inner()
                })
            });

            let hb = s.spawn(|| {
                with_test_key(Some(TEST_BOOT_KEY), || {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                let seen = RefCell::new(Vec::<u64>::new());
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a valid, aligned, initialized `HcParams` for this callback only.
                        let raw = unsafe { (*params).info.raw() };
                        seen.borrow_mut().push(raw);
                        0xBBBB_0000_0000_0002
                    },
                    || {
                        installed_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread B installed_gate");
                        g_installed.disarm();

                        // SAFETY: Thread B's mock transport is active.
                        assert_eq!(unsafe { rem_heap_size() }, 0xBBBB_0000_0000_0002_usize);
                        // SAFETY: Thread B's mock transport is active.
                        assert_eq!(
                            unsafe { translate_va(0x1111, 0x2222) },
                            0xBBBB_0000_0000_0002
                        );

                        done_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread B done_gate");
                        g_done.disarm();
                    },
                );
                let after_err = catch_unwind(|| {
                    // SAFETY: Thread B's transport exited; dispatch fails closed.
                    unsafe { hc_test() }
                })
                .expect_err("thread B post-exit dispatch must panic");
                assert_eq!(
                    panic_payload_str(after_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                seen.into_inner()
                })
            });

            let hc = s.spawn(|| {
                with_test_key(Some(TEST_BOOT_KEY), || {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);

                installed_gate
                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                    .expect("thread C installed_gate");
                g_installed.disarm();

                let unconfigured_err = catch_unwind(|| {
                    // SAFETY: No mock transport installed on thread C; dispatch fails closed.
                    unsafe { hc_test() }
                })
                .expect_err("unconfigured thread C must fail closed");
                assert_eq!(
                    panic_payload_str(unconfigured_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );

                done_gate
                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                    .expect("thread C done_gate");
                g_done.disarm();
                })
            });

            spawn_installed_guard.disarm();
            spawn_done_guard.disarm();

            (ha.join(), hb.join(), hc.join())
        });

        let seen_a = res_a.expect("thread A panicked");
        let seen_b = res_b.expect("thread B panicked");
        res_c.expect("thread C panicked");
        assert_eq!(seen_a, vec![0xB4E1_92D3_47A5_0000, 0xB4E1_92D3_47A5_0001]);
        assert_eq!(seen_b, vec![0xB4E1_92D3_47A5_0008, 0xB4E1_92D3_47A5_0004]);

        let final_unguarded_err = catch_unwind(|| {
            // SAFETY: Main thread still has no active mock transport.
            unsafe { hc_test() }
        })
        .expect_err("main thread dispatch must remain fail-closed");
        assert_eq!(
            panic_payload_str(final_unguarded_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
        });
    }

    fn pattern_byte(index: usize, seed: u8) -> u8 {
        seed.wrapping_add(((index.wrapping_mul(31)) ^ (index >> 8)) as u8)
    }

    #[test]
    fn mem_raw_wrappers_pack_exact_info_key_and_request_slots() {
        let reqs = [
            MemOpRequest::default(),
            MemOpRequest {
                target_cr3: 0x0000_0001_2345_0000,
                target_addr: 0xFFFF_F800_1234_5678,
                buf_va: 0x0000_7FF6_ABCD_E000,
                len: MAX_MEM_OP_LEN,
                flags: 0,
            },
            MemOpRequest {
                target_cr3: 0x8000_0000_0000_1000,
                target_addr: 0x0000_0000_FEDC_BA98,
                buf_va: 0x0000_0002_3456_7000,
                len: 0x1234,
                flags: MEM_OP_FLAG_PHYSICAL,
            },
        ];

        let responses = [
            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32),
            MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0x1000),
            MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0),
            MemOpResponse::from_raw(0x0000_0000_0000_0016),
            MemOpResponse::from_raw(0x0000_0000_0000_0000),
        ];

        for req in reqs {
            for expected_resp in responses {
                let (p_read, r_read) = capture_single(expected_resp.raw(), || {
                    // SAFETY: Pure mock transport active; no real `cpuid` issued.
                    unsafe { mem_read_raw(req) }
                });
                assert_eq!(p_read.info.raw(), 0xB4E1_92D3_47A5_000B);
                assert_eq!(p_read.info.raw(), LITERAL_INFO_BASE | 11);
                assert_eq!(p_read.info.hc_type(), Some(HcType::MemRead));
                assert_eq!(p_read.info.key(), 0xB4E1_92D3_47A5);
                assert_eq!(p_read.args, req.to_args());
                assert_eq!(MemOpRequest::from_args(p_read.args), req);
                assert_eq!(r_read, expected_resp);

                let (p_write, r_write) = capture_single(expected_resp.raw(), || {
                    // SAFETY: Pure mock transport active; no real `cpuid` issued.
                    unsafe { mem_write_raw(req) }
                });
                assert_eq!(p_write.info.raw(), 0xB4E1_92D3_47A5_000C);
                assert_eq!(p_write.info.raw(), LITERAL_INFO_BASE | 12);
                assert_eq!(p_write.info.hc_type(), Some(HcType::MemWrite));
                assert_eq!(p_write.info.key(), 0xB4E1_92D3_47A5);
                assert_eq!(p_write.args, req.to_args());
                assert_eq!(MemOpRequest::from_args(p_write.args), req);
                assert_eq!(r_write, expected_resp);
            }
        }
    }

    #[test]
    fn mem_read_and_write_chunk_splitting_at_64kib_boundaries() {
        let writer_cr3 = 0x0000_0001_1111_0000_u64;
        let target_cr3 = 0x0000_0002_2222_0000_u64;
        let base_addr = 0xFFFF_F801_0000_0123_u64;

        let cases: [(usize, &[usize]); 6] = [
            (0, &[]),
            (1, &[1]),
            (MAX_MEM_OP_CHUNK - 1, &[MAX_MEM_OP_CHUNK - 1]),
            (MAX_MEM_OP_CHUNK, &[MAX_MEM_OP_CHUNK]),
            (MAX_MEM_OP_CHUNK + 1, &[MAX_MEM_OP_CHUNK, 1]),
            (
                2 * MAX_MEM_OP_CHUNK + 17,
                &[MAX_MEM_OP_CHUNK, MAX_MEM_OP_CHUNK, 17],
            ),
        ];

        for (total_len, expected_chunks) in cases {
            let expected_data: Vec<u8> =
                (0..total_len).map(|idx| pattern_byte(idx, 0x3A)).collect();

            // 1. mem_read across each boundary size.
            let read_model = SyntheticModel::new();
            let read_calls = RefCell::new(Vec::<(u64, MemOpRequest)>::new());
            let mut read_out = vec![0xEEu8; total_len];

            let read_res = with_synthetic_backend(10, None, &read_model, || {
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                        let p = unsafe { *params };
                        let req = MemOpRequest::from_args(p.args);
                        assert_eq!(p.info.raw(), 0xB4E1_92D3_47A5_000B);
                        assert_eq!(req.target_cr3, target_cr3);
                        assert_eq!(req.flags, 0);
                        assert_ne!(req.buf_va, 0);
                        assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);

                        let offset = usize::try_from(req.target_addr - base_addr).unwrap();
                        let len = usize::try_from(req.len).unwrap();
                        let dst: *mut u8 =
                            core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                        // SAFETY: `mem_read` allocated, pre-touched, locked, and exposed
                        // writable provenance for `len` bytes with no live Rust references.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                expected_data[offset..offset + len].as_ptr(),
                                dst,
                                len,
                            );
                        }
                        read_calls.borrow_mut().push((p.info.raw(), req));
                        MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_read(writer_cr3, target_cr3, base_addr, &mut read_out) }
                    },
                )
            });

            assert_eq!(read_res, Ok(()), "mem_read total_len={total_len}");
            assert_eq!(
                read_out, expected_data,
                "mem_read data total_len={total_len}"
            );
            assert_eq!(read_model.live_count(), 0);

            let recorded_reads = read_calls.into_inner();
            assert_eq!(recorded_reads.len(), expected_chunks.len());
            let mut cursor = 0usize;
            for ((info_raw, req), &expected_len) in
                recorded_reads.iter().zip(expected_chunks.iter())
            {
                assert_eq!(*info_raw, 0xB4E1_92D3_47A5_000B);
                assert_eq!(req.target_cr3, target_cr3);
                assert_eq!(req.target_addr, base_addr + cursor as u64);
                assert_eq!(req.len, expected_len as u64);
                assert_eq!(req.flags, 0);
                cursor += expected_len;
            }

            // Non-empty reads allocate & lock the persistent MAX_MEM_OP_CHUNK staging buffer
            // exactly once across all chunks and release it on test-scope teardown.
            let events = read_model.events();
            if expected_chunks.is_empty() {
                assert!(events.is_empty());
            } else {
                let first_buf_va = recorded_reads[0].1.buf_va;
                assert!(
                    recorded_reads.iter().all(|(_, req)| req.buf_va == first_buf_va),
                    "multi-chunk mem_read must reuse one persistent staging buffer across chunks"
                );
                assert_eq!(events.len(), 3);
                match &events[0] {
                    ModelEvent::Alloc { size, .. } => assert_eq!(*size, MAX_MEM_OP_CHUNK),
                    other => panic!("expected Alloc event, got {other:?}"),
                }
                match &events[1] {
                    ModelEvent::Lock { size, result, .. } => {
                        assert_eq!(*size, MAX_MEM_OP_CHUNK);
                        assert_ne!(*result, 0);
                    }
                    other => panic!("expected Lock event, got {other:?}"),
                }
                match &events[2] {
                    ModelEvent::Free { result, .. } => assert_ne!(*result, 0),
                    other => panic!("expected Free event, got {other:?}"),
                }
            }

            // 2. mem_write across each boundary size.
            let write_model = SyntheticModel::new();
            let write_calls = RefCell::new(Vec::<(u64, MemOpRequest)>::new());
            let written_sink = RefCell::new(vec![0u8; total_len]);

            let write_res = with_synthetic_backend(11, None, &write_model, || {
                with_mock_transport(
                    |params| {
                        // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                        let p = unsafe { *params };
                        let req = MemOpRequest::from_args(p.args);
                        assert_eq!(p.info.raw(), 0xB4E1_92D3_47A5_000C);
                        assert_eq!(req.target_cr3, target_cr3);
                        assert_eq!(req.flags, 0);
                        assert_ne!(req.buf_va, 0);
                        assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);

                        let offset = usize::try_from(req.target_addr - base_addr).unwrap();
                        let len = usize::try_from(req.len).unwrap();
                        let src: *const u8 =
                            core::ptr::with_exposed_provenance(req.buf_va as usize);
                        // SAFETY: `mem_write` initialized `len` bytes and exposed readable
                        // provenance with no conflicting `&mut` borrow across the call.
                        unsafe {
                            let bytes = core::slice::from_raw_parts(src, len);
                            written_sink.borrow_mut()[offset..offset + len].copy_from_slice(bytes);
                        }
                        write_calls.borrow_mut().push((p.info.raw(), req));
                        MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_write(writer_cr3, target_cr3, base_addr, &expected_data) }
                    },
                )
            });

            assert_eq!(write_res, Ok(()), "mem_write total_len={total_len}");
            assert_eq!(
                written_sink.into_inner(),
                expected_data,
                "mem_write data total_len={total_len}"
            );
            assert_eq!(write_model.live_count(), 0);

            let recorded_writes = write_calls.into_inner();
            assert_eq!(recorded_writes.len(), expected_chunks.len());
            let mut write_cursor = 0usize;
            for ((info_raw, req), &expected_len) in
                recorded_writes.iter().zip(expected_chunks.iter())
            {
                assert_eq!(*info_raw, 0xB4E1_92D3_47A5_000C);
                assert_eq!(req.target_cr3, target_cr3);
                assert_eq!(req.target_addr, base_addr + write_cursor as u64);
                assert_eq!(req.len, expected_len as u64);
                assert_eq!(req.flags, 0);
                write_cursor += expected_len;
            }
            if expected_chunks.is_empty() {
                assert!(write_model.events().is_empty());
            } else {
                let first_buf_va = recorded_writes[0].1.buf_va;
                assert!(
                    recorded_writes
                        .iter()
                        .all(|(_, req)| req.buf_va == first_buf_va),
                    "multi-chunk mem_write must reuse one persistent staging buffer across chunks"
                );
                assert_eq!(write_model.events().len(), 3);
            }
        }
    }

    #[test]
    fn mem_read_and_write_pretouch_every_page_before_lock_and_hypercall() {
        struct SentinelEntry {
            ptr: NonNull<u8>,
            layout: Layout,
            size: usize,
        }

        struct PreTouchCheckBackend {
            live: RefCell<Vec<SentinelEntry>>,
            locked_pages: Cell<usize>,
        }

        impl PreTouchCheckBackend {
            fn new() -> Self {
                Self {
                    live: RefCell::new(Vec::new()),
                    locked_pages: Cell::new(0),
                }
            }
        }

        // SAFETY: Every allocation returned by `virtual_alloc` is a page-aligned, initialized
        // backing covering `size` bytes that remains live until `virtual_free`.
        unsafe impl AllocBackend for PreTouchCheckBackend {
            unsafe fn virtual_alloc(
                &self,
                _address: *const c_void,
                size: usize,
                _alloc_type: u32,
                _protect: u32,
            ) -> *mut c_void {
                let backing_len = size.next_multiple_of(PAGE_SIZE_USIZE);
                let layout = Layout::from_size_align(backing_len, PAGE_SIZE_USIZE)
                    .expect("valid page-aligned layout");
                // SAFETY: `backing_len >= 4096 > 0`.
                let raw = unsafe { alloc_zeroed(layout) };
                let ptr = NonNull::new(raw).expect("host alloc failed");
                // Seed every byte with non-zero sentinel `0xCC` so `virtual_lock` can verify
                // that `prepare_chunk_buffer` explicitly wrote `0x00` to every 4 KiB page.
                // SAFETY: Newly allocated exclusive buffer of `backing_len` bytes.
                unsafe {
                    core::ptr::write_bytes(ptr.as_ptr(), 0xCC, backing_len);
                }
                self.live
                    .borrow_mut()
                    .push(SentinelEntry { ptr, layout, size });
                ptr.as_ptr().cast::<c_void>()
            }

            unsafe fn virtual_lock(&self, address: *const c_void, size: usize) -> BOOL {
                let live = self.live.borrow();
                let entry = live
                    .iter()
                    .find(|e| core::ptr::eq(e.ptr.as_ptr().cast_const(), address.cast::<u8>()))
                    .expect("virtual_lock must target a live allocation");
                assert_eq!(entry.size, size);
                assert_eq!(size % PAGE_SIZE_USIZE, 0);

                let mut pages = 0usize;
                for page_off in (0..size).step_by(PAGE_SIZE_USIZE) {
                    // SAFETY: `page_off + 1 < size <= backing_len`; no live Rust slice borrows
                    // exist during `VirtualAllocBuf::lock`.
                    let (first_byte, second_byte) = unsafe {
                        (
                            *entry.ptr.as_ptr().add(page_off),
                            *entry.ptr.as_ptr().add(page_off + 1),
                        )
                    };
                    assert_eq!(
                        first_byte, 0x00,
                        "page at offset {page_off:#x} was not pre-touched before VirtualLock"
                    );
                    assert_eq!(
                        second_byte,
                        0xCC,
                        "sentinel byte at offset {:#x} unexpectedly altered",
                        page_off + 1
                    );
                    pages += 1;
                }
                self.locked_pages.set(self.locked_pages.get() + pages);
                1
            }

            unsafe fn virtual_free(
                &self,
                address: *mut c_void,
                _size: usize,
                _free_type: u32,
            ) -> BOOL {
                let mut live = self.live.borrow_mut();
                let idx = live
                    .iter()
                    .position(|e| {
                        core::ptr::eq(
                            e.ptr.as_ptr().cast_const(),
                            address.cast::<u8>().cast_const(),
                        )
                    })
                    .expect("virtual_free must target a live allocation");
                let entry = live.remove(idx);
                // SAFETY: Allocated with `alloc_zeroed(entry.layout)`.
                unsafe { dealloc(entry.ptr.as_ptr(), entry.layout) };
                1
            }
        }

        let len = MAX_MEM_OP_CHUNK + 1;
        let payload: Vec<u8> = (0..len).map(|idx| pattern_byte(idx, 0x71) | 1).collect();

        // Check mem_read pre-touch across all 16 pages of the persistent 64 KiB staging buffer
        // (locked once) plus per-chunk page re-touching before chunk 1's hypercall.
        let read_backend = Rc::new(PreTouchCheckBackend::new());
        let mut read_out = vec![0u8; len];
        let run_read = || {
            with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let chunk_len = usize::try_from(req.len).unwrap();
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    // Verify every page offset is still zero-touched right at hypercall entry.
                    for page_off in
                        (0..chunk_len.next_multiple_of(PAGE_SIZE_USIZE)).step_by(PAGE_SIZE_USIZE)
                    {
                        // SAFETY: `dst` covers `chunk_len.next_multiple_of(4096)` bytes.
                        assert_eq!(unsafe { *dst.add(page_off) }, 0x00);
                    }
                    let offset = usize::try_from(req.target_addr - 0x4000).unwrap();
                    // SAFETY: `dst` has exposed writable provenance for `chunk_len` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            payload[offset..offset + chunk_len].as_ptr(),
                            dst,
                            chunk_len,
                        );
                    }
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall and custom alloc transports are active.
                    unsafe { mem_read(0x1000, 0x2000, 0x4000, &mut read_out) }
                },
            )
        };
        // SAFETY: `PreTouchCheckBackend` upholds `AllocBackend` validity and lifetime invariants.
        let read_res =
            unsafe { with_custom_backend(20, None, Rc::clone(&read_backend) as _, run_read) };
        assert_eq!(read_res, Ok(()));
        assert_eq!(read_out, payload);
        assert_eq!(read_backend.locked_pages.get(), MAX_MEM_OP_CHUNK / PAGE_SIZE_USIZE);
        assert_eq!(read_backend.live.borrow().len(), 0);

        // Check mem_write pre-touch before VirtualLock AND exact payload preservation at page starts.
        let write_backend = Rc::new(PreTouchCheckBackend::new());
        let captured = RefCell::new(vec![0u8; len]);
        let run_write = || {
            with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let chunk_len = usize::try_from(req.len).unwrap();
                    let offset = usize::try_from(req.target_addr - 0x8000).unwrap();
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    // SAFETY: `mem_write` initialized `chunk_len` bytes and exposed readable provenance.
                    let slice = unsafe { core::slice::from_raw_parts(src, chunk_len) };
                    captured.borrow_mut()[offset..offset + chunk_len].copy_from_slice(slice);
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall and custom alloc transports are active.
                    unsafe { mem_write(0x1000, 0x2000, 0x8000, &payload) }
                },
            )
        };
        // SAFETY: `PreTouchCheckBackend` upholds `AllocBackend` validity and lifetime invariants.
        let write_res =
            unsafe { with_custom_backend(21, None, Rc::clone(&write_backend) as _, run_write) };
        assert_eq!(write_res, Ok(()));
        assert_eq!(captured.into_inner(), payload);
        assert_eq!(write_backend.locked_pages.get(), MAX_MEM_OP_CHUNK / PAGE_SIZE_USIZE);
        assert_eq!(write_backend.live.borrow().len(), 0);
    }

    #[test]
    fn mem_read_and_write_mid_chunk_failure_reports_cumulative_bytes_and_stops() {
        let total_len = 2 * MAX_MEM_OP_CHUNK + 512;
        let base_addr = 0xFFFF_F802_1000_0000_u64;
        let target_cr3 = 0x0000_0000_003A_B000_u64;
        let partial_in_chunk_1 = 0x1234_usize;

        let source_data: Vec<u8> = (0..total_len).map(|idx| pattern_byte(idx, 0x55)).collect();

        // A. mem_read: chunk 0 succeeds (64 KiB), chunk 1 fails mid-way with 0x1234 bytes
        // transferred -> stops before chunk 2, reports cumulative 65536 + 0x1234, copies prefix.
        let read_model = SyntheticModel::new();
        let read_call_count = Cell::new(0usize);
        let mut read_out = vec![0xA5u8; total_len];
        let expected_err_resp = MemOpResponse::new(
            HcMemStatus::TargetTranslationFailed,
            partial_in_chunk_1 as u32,
        );

        let read_err = with_synthetic_backend(30, None, &read_model, || {
            with_mock_transport(
                |params| {
                    let call_idx = read_call_count.get();
                    read_call_count.set(call_idx + 1);
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    match call_idx {
                        0 => {
                            assert_eq!(req.target_addr, base_addr);
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            // SAFETY: `dst` has exposed writable provenance for chunk 0.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    source_data[..MAX_MEM_OP_CHUNK].as_ptr(),
                                    dst,
                                    MAX_MEM_OP_CHUNK,
                                );
                            }
                            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                        }
                        1 => {
                            assert_eq!(req.target_addr, base_addr + MAX_MEM_OP_LEN);
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            // SAFETY: `dst` has exposed writable provenance for partial prefix.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    source_data
                                        [MAX_MEM_OP_CHUNK..MAX_MEM_OP_CHUNK + partial_in_chunk_1]
                                        .as_ptr(),
                                    dst,
                                    partial_in_chunk_1,
                                );
                            }
                            expected_err_resp.raw()
                        }
                        other => panic!("unexpected chunk dispatch #{other} after failure"),
                    }
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x9000, target_cr3, base_addr, &mut read_out) }
                },
            )
        })
        .expect_err("mid-chunk failure must return Err");

        let expected_cumulative = MAX_MEM_OP_CHUNK + partial_in_chunk_1;
        assert_eq!(read_call_count.get(), 2);
        assert_eq!(read_model.live_count(), 0);
        assert_eq!(
            read_err,
            MemOpError {
                kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
                status: Some(HcMemStatus::TargetTranslationFailed),
                raw_response: expected_err_resp,
                bytes_transferred: expected_cumulative,
            }
        );
        assert!(!read_err.is_attachment_not_present());
        assert_eq!(
            &read_out[..expected_cumulative],
            &source_data[..expected_cumulative]
        );
        assert!(
            read_out[expected_cumulative..].iter().all(|&b| b == 0xA5),
            "tail bytes beyond partial failure must remain untouched"
        );

        // B. mem_write: chunk 0 succeeds (64 KiB), chunk 1 fails repeatedly with
        // BufferTranslationFailed and 0x2000 partial bytes -> retries up to MEM_OP_MAX_ATTEMPTS
        // on chunk 1, then stops before chunk 2 and reports 65536 + 0x2000.
        let write_model = SyntheticModel::new();
        let write_call_count = Cell::new(0usize);
        let write_err_resp = MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0x2000);

        let write_err = with_synthetic_backend(31, None, &write_model, || {
            with_mock_transport(
                |params| {
                    let call_idx = write_call_count.get();
                    write_call_count.set(call_idx + 1);
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    match call_idx {
                        0 => {
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                        }
                        1..=MEM_OP_MAX_ATTEMPTS => {
                            assert_eq!(req.target_addr, base_addr + MAX_MEM_OP_LEN);
                            assert_eq!(req.len, MAX_MEM_OP_LEN);
                            write_err_resp.raw()
                        }
                        other => panic!("unexpected chunk dispatch #{other} after failure"),
                    }
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x9000, target_cr3, base_addr, &source_data) }
                },
            )
        })
        .expect_err("mid-chunk write failure must return Err");

        assert_eq!(write_call_count.get(), 1 + MEM_OP_MAX_ATTEMPTS);
        assert_eq!(write_model.live_count(), 0);
        assert_eq!(
            write_err,
            MemOpError {
                kind: MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed),
                status: Some(HcMemStatus::BufferTranslationFailed),
                raw_response: write_err_resp,
                bytes_transferred: MAX_MEM_OP_CHUNK + 0x2000,
            }
        );

        // C. Short Ok transfer on chunk 1, over-reported error count clamping, and unknown status.
        let short_model = SyntheticModel::new();
        let short_step = Cell::new(0usize);
        let mut short_buf = vec![0xBBu8; MAX_MEM_OP_CHUNK + 8192];
        let short_resp = MemOpResponse::new(HcMemStatus::Ok, 4096);
        let short_err = with_synthetic_backend(32, None, &short_model, || {
            with_mock_transport(
                |_params| {
                    let step = short_step.get();
                    short_step.set(step + 1);
                    if step == 0 {
                        MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                    } else {
                        short_resp.raw()
                    }
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x9000, target_cr3, base_addr, &mut short_buf) }
                },
            )
        })
        .expect_err("short Ok transfer must fail");
        assert_eq!(short_model.live_count(), 0);
        assert_eq!(
            short_err,
            MemOpError {
                kind: MemOpErrorKind::UnexpectedByteCount {
                    expected: 8192,
                    actual: 4096,
                },
                status: Some(HcMemStatus::Ok),
                raw_response: short_resp,
                bytes_transferred: MAX_MEM_OP_CHUNK + 4096,
            }
        );

        // Over-reported partial count on error status clamps to chunk_len without panic.
        let clamp_model = SyntheticModel::new();
        let mut tiny_buf = [0xCCu8; 32];
        let over_err_resp = MemOpResponse::new(HcMemStatus::TargetTranslationFailed, u32::MAX);
        let clamp_err = with_synthetic_backend(33, None, &clamp_model, || {
            with_mock_transport(
                |_params| over_err_resp.raw(),
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x9000, target_cr3, base_addr, &mut tiny_buf) }
                },
            )
        })
        .expect_err("error status with over-reported bytes must return Err");
        assert_eq!(clamp_model.live_count(), 0);
        assert_eq!(clamp_err.bytes_transferred, 32);
        assert_eq!(clamp_err.raw_response, over_err_resp);

        // Over-reported Ok byte count does not panic and does not advance bytes_transferred.
        let over_ok_model = SyntheticModel::new();
        let over_ok_resp = MemOpResponse::new(HcMemStatus::Ok, 128);
        let over_ok_err = with_synthetic_backend(34, None, &over_ok_model, || {
            with_mock_transport(
                |_params| over_ok_resp.raw(),
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x9000, target_cr3, base_addr, &[1u8; 32]) }
                },
            )
        })
        .expect_err("Ok with over-reported bytes must fail");
        assert_eq!(over_ok_model.live_count(), 0);
        assert_eq!(
            over_ok_err,
            MemOpError {
                kind: MemOpErrorKind::UnexpectedByteCount {
                    expected: 32,
                    actual: 128,
                },
                status: Some(HcMemStatus::Ok),
                raw_response: over_ok_resp,
                bytes_transferred: 0,
            }
        );

        // Acknowledged response with unknown status discriminant is not "attachment not present".
        let unknown_model = SyntheticModel::new();
        let unknown_resp = MemOpResponse::from_raw(MEM_OP_RESP_ACK_BIT | 0x0042);
        let unknown_err = with_synthetic_backend(35, None, &unknown_model, || {
            with_mock_transport(
                |_params| unknown_resp.raw(),
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x9000, target_cr3, base_addr, &[0x99u8; 16]) }
                },
            )
        })
        .expect_err("unknown status discriminant must fail");
        assert_eq!(unknown_model.live_count(), 0);
        assert!(!unknown_err.is_attachment_not_present());
        assert_eq!(
            unknown_err,
            MemOpError {
                kind: MemOpErrorKind::UnknownStatus(0x0042),
                status: None,
                raw_response: unknown_resp,
                bytes_transferred: 0,
            }
        );
    }

    #[test]
    fn mem_read_and_write_unacknowledged_leaf0_treated_as_attachment_not_present() {
        // Raw hardware `cpuid` leaf-0 values (bit 31 clear), plus an unacknowledged value with
        // non-zero upper 32 bits that must NEVER be counted as transferred bytes.
        let unacked_values: [u64; 6] = [
            0x0000_0000_0000_0000,
            0x0000_0000_0000_0001,
            0x0000_0000_0000_000D,
            0x0000_0000_0000_0016,
            0x0000_0000_0000_0020,
            (4096_u64 << MEM_OP_RESP_BYTES_SHIFT) | (HcMemStatus::Ok as u64),
        ];

        for raw_leaf0 in unacked_values {
            let expected_resp = MemOpResponse::from_raw(raw_leaf0);
            assert!(!expected_resp.is_acknowledged());
            assert_eq!(expected_resp.status(), None);

            // Chunk-0 unacknowledged on mem_read (multi-chunk request stops at chunk 0).
            let read_model = SyntheticModel::new();
            let read_calls = Cell::new(0usize);
            let mut out = vec![0x5Au8; MAX_MEM_OP_CHUNK + 64];
            let read_err = with_synthetic_backend(40, None, &read_model, || {
                with_mock_transport(
                    |_params| {
                        read_calls.set(read_calls.get() + 1);
                        raw_leaf0
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut out) }
                    },
                )
            })
            .expect_err("unacknowledged leaf-0 response must fail mem_read");

            assert_eq!(read_calls.get(), 1);
            assert_eq!(read_model.live_count(), 0);
            assert!(read_err.is_attachment_not_present());
            assert_eq!(
                read_err,
                MemOpError {
                    kind: MemOpErrorKind::AttachmentNotPresent,
                    status: None,
                    raw_response: expected_resp,
                    bytes_transferred: 0,
                }
            );
            assert!(
                read_err.to_string().contains("attachment not present"),
                "Display should describe attachment not present: {read_err}"
            );
            assert!(out.iter().all(|&b| b == 0x5A));

            // Chunk-1 unacknowledged on mem_write after chunk 0 succeeded:
            // cumulative bytes_transferred must remain 65536 (never adding unacked high bits).
            let write_model = SyntheticModel::new();
            let write_calls = Cell::new(0usize);
            let input = vec![0x3Cu8; MAX_MEM_OP_CHUNK + 64];
            let write_err = with_synthetic_backend(41, None, &write_model, || {
                with_mock_transport(
                    |_params| {
                        let idx = write_calls.get();
                        write_calls.set(idx + 1);
                        if idx == 0 {
                            MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                        } else {
                            raw_leaf0
                        }
                    },
                    || {
                        // SAFETY: Mock hypercall and synthetic alloc transports are active.
                        unsafe { mem_write(0x1000, 0x2000, 0x3000, &input) }
                    },
                )
            })
            .expect_err("unacknowledged leaf-0 response on chunk 1 must fail mem_write");

            assert_eq!(write_calls.get(), 2);
            assert_eq!(write_model.live_count(), 0);
            assert!(write_err.is_attachment_not_present());
            assert_eq!(
                write_err,
                MemOpError {
                    kind: MemOpErrorKind::AttachmentNotPresent,
                    status: None,
                    raw_response: expected_resp,
                    bytes_transferred: MAX_MEM_OP_CHUNK,
                }
            );
            assert!(write_err.to_string().contains("attachment not present"));
        }
    }

    #[test]
    fn mem_read_and_write_local_alloc_lock_overflow_and_native_transport() {
        // 1. Local VirtualAlloc failure before hypercall dispatch.
        let alloc_fail_model = SyntheticModel::new();
        alloc_fail_model.set_force_alloc_null(true);
        let calls = Cell::new(0usize);
        let mut buf = [0u8; 64];
        let alloc_err = with_synthetic_backend(50, None, &alloc_fail_model, || {
            with_mock_transport(
                |_params| {
                    calls.set(calls.get() + 1);
                    MemOpResponse::new(HcMemStatus::Ok, 64).raw()
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut buf) }
                },
            )
        })
        .expect_err("alloc failure must return Err");
        assert_eq!(calls.get(), 0);
        assert_eq!(alloc_fail_model.live_count(), 0);
        assert!(!alloc_err.is_attachment_not_present());
        assert_eq!(alloc_err.kind, MemOpErrorKind::LocalAllocFailed);
        assert_eq!(alloc_err.status, None);
        assert_eq!(alloc_err.raw_response, MemOpResponse(0));
        assert_eq!(alloc_err.bytes_transferred, 0);

        // 2. Persistent Local VirtualLock failure retries up to MEM_OP_MAX_ATTEMPTS then stops
        //    before dispatching any hypercall.
        let lock_fail_model = SyntheticModel::new();
        lock_fail_model.set_default_lock_result(0);
        let lock_calls = Cell::new(0usize);
        let data = vec![0x77u8; MAX_MEM_OP_CHUNK + 1];
        let lock_err = with_synthetic_backend(51, None, &lock_fail_model, || {
            with_mock_transport(
                |_params| {
                    lock_calls.set(lock_calls.get() + 1);
                    MemOpResponse::new(HcMemStatus::Ok, MAX_MEM_OP_LEN as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_write(0x1000, 0x2000, 0x3000, &data) }
                },
            )
        })
        .expect_err("persistent lock failure must return Err");
        assert_eq!(lock_calls.get(), 0);
        assert_eq!(lock_fail_model.live_count(), 0);
        assert_eq!(lock_fail_model.events().len(), MEM_OP_MAX_ATTEMPTS * 3);
        assert!(!lock_err.is_attachment_not_present());
        assert_eq!(lock_err.kind, MemOpErrorKind::LocalLockFailed);
        assert_eq!(lock_err.bytes_transferred, 0);

        // 3. Target address wraparound rejected before any allocation or hypercall.
        let ovf_model = SyntheticModel::new();
        let ovf_calls = Cell::new(0usize);
        let ovf_err = with_synthetic_backend(52, None, &ovf_model, || {
            with_mock_transport(
                |_params| {
                    ovf_calls.set(ovf_calls.get() + 1);
                    0
                },
                || {
                    // SAFETY: Mock hypercall and synthetic alloc transports are active.
                    unsafe { mem_read(0x1000, 0x2000, u64::MAX - 3, &mut [0u8; 8]) }
                },
            )
        })
        .expect_err("wrapping target span must fail with AddressOverflow");
        assert_eq!(ovf_calls.get(), 0);
        assert!(ovf_model.events().is_empty());
        assert_eq!(ovf_err.kind, MemOpErrorKind::AddressOverflow);
        assert_eq!(ovf_err.bytes_transferred, 0);

        // 4. Native Windows VirtualAlloc/VirtualLock/VirtualFree (or synthetic under Miri)
        // end-to-end round-trip across the 64 KiB + 1 chunk boundary.
        let len = MAX_MEM_OP_CHUNK + 1;
        let expected: Vec<u8> = (0..len).map(|i| pattern_byte(i, 0xA9)).collect();
        let mut read_out = vec![0u8; len];
        let written = RefCell::new(vec![0u8; len]);

        let (r_res, w_res) = with_default_alloc_transport(|| {
            let r = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);
                    let off = usize::try_from(req.target_addr - 0x10_0000).unwrap();
                    let n = usize::try_from(req.len).unwrap();
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    // SAFETY: `mem_read` exposed writable provenance for `n` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(expected[off..off + n].as_ptr(), dst, n);
                    }
                    MemOpResponse::new(HcMemStatus::Ok, n as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall transport and default alloc transport are active.
                    unsafe { mem_read(0x1000, 0x2000, 0x10_0000, &mut read_out) }
                },
            );
            let w = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);
                    let off = usize::try_from(req.target_addr - 0x20_0000).unwrap();
                    let n = usize::try_from(req.len).unwrap();
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    // SAFETY: `mem_write` exposed readable provenance for `n` bytes.
                    let slice = unsafe { core::slice::from_raw_parts(src, n) };
                    written.borrow_mut()[off..off + n].copy_from_slice(slice);
                    MemOpResponse::new(HcMemStatus::Ok, n as u32).raw()
                },
                || {
                    // SAFETY: Mock hypercall transport and default alloc transport are active.
                    unsafe { mem_write(0x1000, 0x2000, 0x20_0000, &expected) }
                },
            );
            (r, w)
        });
        assert_eq!(r_res, Ok(()));
        assert_eq!(w_res, Ok(()));
        assert_eq!(read_out, expected);
        assert_eq!(written.into_inner(), expected);
    }

    #[test]
    fn mem_read_locked_and_write_locked_use_caller_buffer_with_zero_extra_allocs() {
        let model = SyntheticModel::new();
        let target_cr3 = 0x0000_0000_005A_B000_u64;
        let base_addr = 0xFFFF_F803_0000_0000_u64;

        with_synthetic_backend(60, None, &model, || {
            // 1. Empty slice and address overflow perform zero hypercalls and zero allocations.
            let calls = Cell::new(0usize);
            with_mock_transport(
                |_params| {
                    calls.set(calls.get() + 1);
                    0
                },
                || {
                    // SAFETY: Empty slices perform zero hypercalls or memory accesses.
                    assert_eq!(unsafe { mem_read_locked(0x1000, target_cr3, base_addr, &mut []) }, Ok(()));
                    // SAFETY: Empty slices perform zero hypercalls or memory accesses.
                    assert_eq!(unsafe { mem_write_locked(0x1000, target_cr3, base_addr, &[]) }, Ok(()));
                    let mut small = [0u8; 8];
                    // SAFETY: Overflow check rejects before hypercall dispatch.
                    let ovf_r = unsafe { mem_read_locked(0x1000, target_cr3, u64::MAX - 3, &mut small) }
                        .unwrap_err();
                    assert_eq!(ovf_r.kind, MemOpErrorKind::AddressOverflow);
                    assert_eq!(ovf_r.bytes_transferred, 0);
                    // SAFETY: Overflow check rejects before hypercall dispatch.
                    let ovf_w = unsafe { mem_write_locked(0x1000, target_cr3, u64::MAX - 3, &small) }
                        .unwrap_err();
                    assert_eq!(ovf_w.kind, MemOpErrorKind::AddressOverflow);
                    assert_eq!(ovf_w.bytes_transferred, 0);
                },
            );
            assert_eq!(calls.get(), 0);
            assert!(model.events().is_empty());

            // 2. Single-chunk caller-provided locked buffer (64 KiB): ZERO additional allocs/locks.
            let chunk_len = MAX_MEM_OP_CHUNK;
            let expected: Vec<u8> = (0..chunk_len).map(|i| pattern_byte(i, 0x3D)).collect();
            let mut caller_buf = crate::nt::alloc::VirtualAllocBuf::new(chunk_len).expect("alloc");
            assert!(caller_buf.lock());
            let caller_base = caller_buf.as_ptr().addr() as u64;
            let events_after_caller_setup = model.events().len();
            assert_eq!(events_after_caller_setup, 2); // 1 Alloc + 1 Lock

            // Read directly into caller_buf via mem_read_locked.
            let read_buf_vas = RefCell::new(Vec::new());
            let read_res = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let p = unsafe { *params };
                    assert_eq!(p.info.raw(), 0xB4E1_92D3_47A5_000B);
                    let req = MemOpRequest::from_args(p.args);
                    assert_eq!(req.target_cr3, target_cr3);
                    assert_eq!(req.target_addr, base_addr);
                    assert_eq!(req.len, chunk_len as u64);
                    assert_eq!(req.flags, 0);
                    read_buf_vas.borrow_mut().push(req.buf_va);
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    // SAFETY: `mem_read_locked` exposed writable provenance for `chunk_len` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(expected.as_ptr(), dst, chunk_len);
                    }
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    let slice = caller_buf.try_as_mut_slice().expect("rw slice");
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_read_locked(0x1000, target_cr3, base_addr, slice) }
                },
            );
            assert_eq!(read_res, Ok(()));
            assert_eq!(read_buf_vas.into_inner(), vec![caller_base]);
            assert_eq!(caller_buf.as_slice(), expected.as_slice());
            assert_eq!(
                model.events().len(),
                events_after_caller_setup,
                "mem_read_locked must perform zero local allocations or locks"
            );

            // Write directly from caller_buf via mem_write_locked.
            let written = RefCell::new(vec![0u8; chunk_len]);
            let write_buf_vas = RefCell::new(Vec::new());
            let write_res = with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let p = unsafe { *params };
                    assert_eq!(p.info.raw(), 0xB4E1_92D3_47A5_000C);
                    let req = MemOpRequest::from_args(p.args);
                    assert_eq!(req.target_cr3, target_cr3);
                    assert_eq!(req.target_addr, base_addr + 0x10_0000);
                    assert_eq!(req.len, chunk_len as u64);
                    assert_eq!(req.flags, 0);
                    write_buf_vas.borrow_mut().push(req.buf_va);
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    // SAFETY: `mem_write_locked` exposed readable provenance for `chunk_len` bytes.
                    let bytes = unsafe { core::slice::from_raw_parts(src, chunk_len) };
                    written.borrow_mut().copy_from_slice(bytes);
                    MemOpResponse::new(HcMemStatus::Ok, chunk_len as u32).raw()
                },
                || {
                    let slice = caller_buf.as_slice();
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_write_locked(0x1000, target_cr3, base_addr + 0x10_0000, slice) }
                },
            );
            assert_eq!(write_res, Ok(()));
            assert_eq!(write_buf_vas.into_inner(), vec![caller_base]);
            assert_eq!(written.into_inner(), expected);
            assert_eq!(
                model.events().len(),
                events_after_caller_setup,
                "mem_write_locked must perform zero local allocations or locks"
            );

            // 3. Unacknowledged leaf-0 response and partial error still classify identically
            //    with zero extra allocations.
            let unacked = with_mock_transport(
                |_params| 0x0000_0000_0000_0020_u64,
                || {
                    let slice = caller_buf.try_as_mut_slice().expect("rw slice");
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_read_locked(0x1000, target_cr3, base_addr, &mut slice[..4096]) }
                },
            )
            .unwrap_err();
            assert!(unacked.is_attachment_not_present());
            assert_eq!(unacked.bytes_transferred, 0);

            let partial_err = with_mock_transport(
                |_params| MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 1024).raw(),
                || {
                    let slice = caller_buf.as_slice();
                    // SAFETY: Mock transport active; `slice` is locked and resident.
                    unsafe { mem_write_locked(0x1000, target_cr3, base_addr, &slice[..4096]) }
                },
            )
            .unwrap_err();
            assert_eq!(
                partial_err.kind,
                MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed)
            );
            assert_eq!(partial_err.bytes_transferred, 1024);
            assert_eq!(model.events().len(), events_after_caller_setup);

            drop(caller_buf);
        });
        assert_eq!(model.live_count(), 0);
        // Exactly 1 Alloc + 1 Lock + 1 Free total across all calls.
        assert_eq!(model.events().len(), 3);
    }

    #[test]
    fn uninitialized_key_fails_closed_without_invoking_transport() {
        with_test_key(None, || {
            assert_eq!(active_key(), None);
            assert!(build_params(HcType::Test, [0; 5]).is_none());

            let transport_calls = Cell::new(0usize);
            super::test_transport::with_mock_transport(
                |_params| {
                    transport_calls.set(transport_calls.get() + 1);
                    0x1337
                },
                || {
                    // SAFETY: Mock transport active; uninitialized key must return 0 / false
                    // before ever invoking the transport.
                    unsafe {
                        assert_eq!(hc_test(), 0);
                        assert!(!bind_session());
                        assert!(!unbind_session());
                        assert_eq!(curr_cr3(), 0);
                        assert_eq!(translate_va(0x1000, 0x2000), 0);
                        assert!(!hook_add(0x1000, 0x2000, HOOK_SHADOW_PAGE_SIZE));
                        assert!(!hook_remove(0x1000));
                        assert!(!hide_page(0x1000));
                        assert_eq!(rem_heap_size(), 0);
                        assert_eq!(flush_logs(core::ptr::null_mut(), 0), 0);
                        let resp = mem_read_raw(MemOpRequest::default());
                        assert!(!resp.is_acknowledged());
                    }
                },
            );
            assert_eq!(
                transport_calls.get(),
                0,
                "uninitialized runtime key must never dispatch any hypercall"
            );
        });
    }

    #[test]
    fn dynamic_test_key_propagates_to_wire_and_restores_on_unwind() {
        const KEY_1: u64 = 0x0000_1122_3344_5566;
        const KEY_2: u64 = 0x0000_FEDC_BA98_7654;

        with_test_key(Some(KEY_1), || {
            assert_eq!(active_key(), Some(KEY_1));
            let seen = Cell::new(0u64);
            super::test_transport::with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned `HcParams`.
                    seen.set(unsafe { (*params).info.key() });
                    0x1337
                },
                || {
                    assert_eq!(unsafe { hc_test() }, 0x1337);
                },
            );
            assert_eq!(seen.get(), KEY_1);

            // Nested key override + panic unwind must restore outer KEY_1 cleanly.
            let res = catch_unwind(AssertUnwindSafe(|| {
                with_test_key(Some(KEY_2), || {
                    assert_eq!(active_key(), Some(KEY_2));
                    super::test_transport::with_mock_transport(
                        |params| {
                            // SAFETY: `send` passes a live, aligned `HcParams`.
                            seen.set(unsafe { (*params).info.key() });
                            BIND_SESSION_ACK
                        },
                        || {
                            assert!(unsafe { bind_session() });
                        },
                    );
                    assert_eq!(seen.get(), KEY_2);
                    panic!("nested unwind");
                });
            }));
            assert!(res.is_err());
            assert_eq!(active_key(), Some(KEY_1));
        });
    }

    #[test]
    fn load_boot_key_with_reads_readonly_validates_and_maps_errors() {
        const BOOT_KEY: u64 = 0x0000_CAFE_BABE_1337;

        // 1. Happy path: acquires privilege, reads exact 8-byte 48-bit key without attempting
        //    any UEFI runtime write/delete, and drops privilege guard cleanly.
        {
            let events = RefCell::new(Vec::<&'static str>::new());
            struct Guard<'a>(&'a RefCell<Vec<&'static str>>);
            impl Drop for Guard<'_> {
                fn drop(&mut self) {
                    self.0.borrow_mut().push("priv_drop");
                }
            }

            let key = load_boot_key_with(
                || {
                    events.borrow_mut().push("priv_acquire");
                    Ok(Guard(&events))
                },
                |name, guid| {
                    assert_eq!(name, BOOT_KEY_VAR_NAME);
                    assert_eq!(guid, BOOT_KEY_VENDOR_GUID_STR);
                    events.borrow_mut().push("read");
                    Ok(BOOT_KEY.to_le_bytes().to_vec())
                },
            )
            .expect("happy path must succeed");

            assert_eq!(key, BOOT_KEY);
            assert_eq!(*events.borrow(), vec!["priv_acquire", "read", "priv_drop"]);
        }

        // 2. Repeated reads across sequential controller invocations (e.g. `--check` then
        //    `--bridge`) succeed cleanly because volatile BS|RT variables are read-only at OS
        //    runtime and never deleted/overwritten.
        {
            let key_1 = load_boot_key_with(|| Ok(()), |_, _| Ok(BOOT_KEY.to_le_bytes().to_vec()))
                .expect("first read must succeed");
            let key_2 = load_boot_key_with(|| Ok(()), |_, _| Ok(BOOT_KEY.to_le_bytes().to_vec()))
                .expect("second read must succeed");
            assert_eq!(key_1, BOOT_KEY);
            assert_eq!(key_2, BOOT_KEY);
        }

        // 3. Privilege failure stops before touching UEFI variables.
        {
            let err = load_boot_key_with(
                || Err::<(), i32>(0xC000_0061_u32 as i32),
                |_, _| panic!("must not read variable if privilege acquisition fails"),
            )
            .unwrap_err();
            assert_eq!(
                err,
                BootKeyError::PrivilegeDenied {
                    status: 0xC000_0061_u32 as i32
                }
            );
            assert!(err.to_string().contains("SeSystemEnvironmentPrivilege"));
        }

        // 4. Missing variable, access denied, other read error, bad length, zero or >48-bit key.
        for (code, expected) in [
            (
                WIN32_ERROR_FILE_NOT_FOUND,
                BootKeyError::VariableNotFound {
                    win32_error: WIN32_ERROR_FILE_NOT_FOUND,
                },
            ),
            (
                WIN32_ERROR_ENVVAR_NOT_FOUND,
                BootKeyError::VariableNotFound {
                    win32_error: WIN32_ERROR_ENVVAR_NOT_FOUND,
                },
            ),
            (
                WIN32_ERROR_ACCESS_DENIED,
                BootKeyError::AccessDenied {
                    win32_error: WIN32_ERROR_ACCESS_DENIED,
                },
            ),
            (
                WIN32_ERROR_PRIVILEGE_NOT_HELD,
                BootKeyError::AccessDenied {
                    win32_error: WIN32_ERROR_PRIVILEGE_NOT_HELD,
                },
            ),
            (87, BootKeyError::ReadFailed { win32_error: 87 }),
        ] {
            let err = load_boot_key_with(|| Ok(()), |_, _| Err(code)).unwrap_err();
            assert_eq!(err, expected);
            assert!(!err.to_string().is_empty());
        }

        for bad_len in [0usize, 4, 7, 9, 16] {
            assert_eq!(
                load_boot_key_with(|| Ok(()), |_, _| Ok(vec![0xAA; bad_len])).unwrap_err(),
                BootKeyError::InvalidLength { actual: bad_len }
            );
        }

        for bad_val in [0u64, 1u64 << 48, u64::MAX] {
            assert_eq!(
                load_boot_key_with(|| Ok(()), |_, _| Ok(bad_val.to_le_bytes().to_vec()))
                    .unwrap_err(),
                BootKeyError::InvalidKeyValue(bad_val)
            );
        }
    }

    #[test]
    fn guarded_mem_read_phys_write_phys_and_chunked_copy_use_only_mem_op_hypercalls() {
        let model = SyntheticModel::new();
        let src_gpa = 0x0000_0000_1000_0000u64;
        let dst_gpa = 0x0000_0000_2000_0000u64;
        let total = MAX_MEM_OP_CHUNK + 123;
        let src_bytes: Vec<u8> = (0..total).map(|i| pattern_byte(i, 0x71)).collect();
        let dst_bytes = RefCell::new(vec![0u8; total]);
        let seen_types = RefCell::new(Vec::<(HcType, u64)>::new());

        with_synthetic_backend(8, None, &model, || {
            with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned `HcParams`.
                    let p = unsafe { *params };
                    let hc = p.info.hc_type().expect("valid HcType");
                    assert_eq!(p.info.key(), TEST_BOOT_KEY);
                    assert!(
                        matches!(hc, HcType::MemRead | HcType::MemWrite),
                        "guarded copy must NEVER emit legacy PhysMemOp/VirtMemOp; got {hc:?}"
                    );
                    let req = MemOpRequest::from_args(p.args);
                    seen_types.borrow_mut().push((hc, req.flags));
                    let len = usize::try_from(req.len).unwrap();
                    match hc {
                        HcType::MemRead => {
                            let off = usize::try_from(req.target_addr - src_gpa).unwrap();
                            let dst: *mut u8 =
                                core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                            // SAFETY: Locked staging buffer covers `len` bytes.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    src_bytes[off..off + len].as_ptr(),
                                    dst,
                                    len,
                                );
                            }
                            MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                        }
                        HcType::MemWrite => {
                            let off = usize::try_from(req.target_addr - dst_gpa).unwrap();
                            let src: *const u8 =
                                core::ptr::with_exposed_provenance(req.buf_va as usize);
                            // SAFETY: Locked staging buffer covers `len` bytes.
                            let slice = unsafe { core::slice::from_raw_parts(src, len) };
                            dst_bytes.borrow_mut()[off..off + len].copy_from_slice(slice);
                            MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                        }
                        _ => unreachable!(),
                    }
                },
                || {
                    // 1. mem_read_phys + mem_write_phys
                    let mut tmp = vec![0u8; 64];
                    unsafe {
                        mem_read_phys(src_gpa, &mut tmp).expect("mem_read_phys");
                        assert_eq!(tmp, src_bytes[..64]);
                        mem_write_phys(dst_gpa, &tmp).expect("mem_write_phys");
                    }
                    assert_eq!(&dst_bytes.borrow()[..64], &src_bytes[..64]);

                    // 2. mem_copy_phys across >64 KiB boundary
                    dst_bytes.borrow_mut().fill(0);
                    assert!(unsafe { mem_copy_phys(src_gpa, dst_gpa, total as u64) });
                    assert_eq!(*dst_bytes.borrow(), src_bytes);

                    // 3. mem_copy_virt across >64 KiB boundary (uses flags == 0)
                    dst_bytes.borrow_mut().fill(0);
                    assert!(unsafe {
                        mem_copy_virt(0x1111_0000, src_gpa, 0x2222_0000, dst_gpa, total as u64)
                    });
                    assert_eq!(*dst_bytes.borrow(), src_bytes);

                    // 4. Zero-size copy succeeds without any hypercall; overflowing range fails closed.
                    assert!(unsafe { mem_copy_phys(u64::MAX, u64::MAX, 0) });
                    assert!(!unsafe { mem_copy_phys(u64::MAX, dst_gpa, 2) });
                    assert!(!unsafe { mem_copy_virt(0x1000, src_gpa, 0x2000, u64::MAX, 2) });
                },
            );
        });

        assert_eq!(model.live_count(), 0);
        let ops = seen_types.into_inner();
        // 2 (phys read/write) + 4 (2 chunks * read/write phys) + 4 (2 chunks * read/write virt) = 10
        assert_eq!(ops.len(), 10);
        assert!(ops[..6].iter().all(|&(_, f)| f == MEM_OP_FLAG_PHYSICAL));
        assert!(ops[6..].iter().all(|&(_, f)| f == 0));
    }

    #[test]
    fn kernel_cr3_wire_encoding_and_acquire_retry_timeout() {
        const PROBE_VA: u64 = 0xFFFF_F800_1000_0000;
        const KERNEL_CR3: u64 = 0x0000_0001_CAFE_0000;

        // 1. Wire encoding of `kernel_cr3(probe_va, false / true)`.
        let seen = RefCell::new(Vec::<(HcType, [u64; 5])>::new());
        with_mock_transport(
            |params| {
                // SAFETY: `send` passes a valid aligned `HcParams`.
                let p = unsafe { *params };
                assert_eq!(p.info.key(), TEST_BOOT_KEY);
                seen.borrow_mut().push((p.info.hc_type().unwrap(), p.args));
                if p.args[1] == KERNEL_CR3_FLAG_REFRESH {
                    0
                } else {
                    KERNEL_CR3
                }
            },
            || {
                assert_eq!(unsafe { kernel_cr3(PROBE_VA, false) }, KERNEL_CR3);
                assert_eq!(unsafe { kernel_cr3(PROBE_VA, true) }, 0);
            },
        );
        assert_eq!(
            *seen.borrow(),
            vec![
                (HcType::KernelCr3, [PROBE_VA, 0, 0, 0, 0]),
                (
                    HcType::KernelCr3,
                    [PROBE_VA, KERNEL_CR3_FLAG_REFRESH, 0, 0, 0]
                ),
            ]
        );

        // 2. Immediate success on attempt 0 (non-KVA fast path): zero yields, zero sleeps.
        let events = RefCell::new(Vec::<&'static str>::new());
        let got = acquire_kernel_cr3_with(
            PROBE_VA,
            false,
            KERNEL_CR3_ACQUIRE_ATTEMPTS,
            |va, refresh| {
                assert_eq!(va, PROBE_VA);
                assert!(!refresh);
                events.borrow_mut().push("query");
                KERNEL_CR3 | 0x18 // normalized
            },
            || panic!("yield must not run on fast path"),
            || panic!("sleep must not run on fast path"),
        );
        assert_eq!(got, Some(KERNEL_CR3));
        assert_eq!(*events.borrow(), vec!["query"]);

        // 3. Delayed capture with refresh_first=true: attempt 0 sends refresh=true -> 0,
        //    yields once, attempt 1 sends refresh=false -> 0, sleeps once, attempt 2 succeeds.
        events.borrow_mut().clear();
        let refresh_flags = RefCell::new(Vec::<bool>::new());
        let attempt_ctr = Cell::new(0usize);
        let got_retry = acquire_kernel_cr3_with(
            PROBE_VA,
            true,
            KERNEL_CR3_ACQUIRE_ATTEMPTS,
            |va, refresh| {
                assert_eq!(va, PROBE_VA);
                events.borrow_mut().push("query");
                refresh_flags.borrow_mut().push(refresh);
                let n = attempt_ctr.get();
                attempt_ctr.set(n + 1);
                if n == 2 { KERNEL_CR3 } else { 0 }
            },
            || events.borrow_mut().push("yield"),
            || events.borrow_mut().push("sleep"),
        );
        assert_eq!(got_retry, Some(KERNEL_CR3));
        assert_eq!(*refresh_flags.borrow(), vec![true, false, false]);
        assert_eq!(
            *events.borrow(),
            vec!["query", "yield", "query", "sleep", "query"]
        );

        // 4. Exhaustion/timeout: 20 attempts, 1 yield, 18 sleeps (no trailing sleep after last),
        //    returns None (also ignores raw CPUID leaf-0 style values < 0x1000).
        let queries = Cell::new(0usize);
        let yields = Cell::new(0usize);
        let sleeps = Cell::new(0usize);
        let timed_out = acquire_kernel_cr3_with(
            PROBE_VA,
            false,
            KERNEL_CR3_ACQUIRE_ATTEMPTS,
            |_, _| {
                queries.set(queries.get() + 1);
                0x20 // raw CPUID leaf 0 value normalizes to 0
            },
            || yields.set(yields.get() + 1),
            || sleeps.set(sleeps.get() + 1),
        );
        assert_eq!(timed_out, None);
        assert_eq!(queries.get(), KERNEL_CR3_ACQUIRE_ATTEMPTS);
        assert_eq!(yields.get(), 1);
        assert_eq!(sleeps.get(), KERNEL_CR3_ACQUIRE_ATTEMPTS - 2);

        // 5. Invalid probe_va == 0 or max_attempts == 0 fails closed with zero calls.
        assert_eq!(
            acquire_kernel_cr3_with(
                0,
                false,
                KERNEL_CR3_ACQUIRE_ATTEMPTS,
                |_, _| panic!("query must not run for probe_va == 0"),
                || panic!("yield must not run"),
                || panic!("sleep must not run"),
            ),
            None
        );
        assert_eq!(
            acquire_kernel_cr3_with(
                PROBE_VA,
                false,
                0,
                |_, _| panic!("query must not run for max_attempts == 0"),
                || panic!("yield must not run"),
                || panic!("sleep must not run"),
            ),
            None
        );
    }

    #[test]
    fn persistent_staging_buffer_reused_across_repeated_reads_and_writes_without_extra_alloc_or_lock() {
        let model = SyntheticModel::new();
        let observed_buf_vas = RefCell::new(Vec::<u64>::new());
        let observed_first_bytes_on_read = RefCell::new(Vec::<u8>::new());

        with_synthetic_backend(70, None, &model, || {
            with_mock_transport(
                |params| {
                    // SAFETY: `send` passes a live, aligned, initialized `HcParams`.
                    let p = unsafe { *params };
                    let hc = p.info.hc_type().expect("valid HcType");
                    let req = MemOpRequest::from_args(p.args);
                    assert_eq!(req.buf_va % (PAGE_SIZE_USIZE as u64), 0);
                    observed_buf_vas.borrow_mut().push(req.buf_va);
                    let len = usize::try_from(req.len).unwrap();
                    match hc {
                        HcType::MemRead => {
                            let dst: *mut u8 =
                                core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                            // SAFETY: `mem_read` pre-touched page 0 and exposed writable provenance.
                            unsafe {
                                observed_first_bytes_on_read.borrow_mut().push(*dst);
                                core::ptr::write_bytes(dst, 0xA5, len);
                            }
                            MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                        }
                        HcType::MemWrite => {
                            MemOpResponse::new(HcMemStatus::Ok, len as u32).raw()
                        }
                        other => panic!("unexpected hc type {other:?}"),
                    }
                },
                || {
                    // 1. First small read allocates & locks ONE 64 KiB persistent buffer.
                    let mut small = [0u8; 8];
                    unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut small) }
                        .expect("first read must succeed");
                    assert_eq!(small, [0xA5; 8]);
                    assert_eq!(model.live_count(), 1);
                    let events_after_first = model.events();
                    assert_eq!(events_after_first.len(), 2);
                    assert!(matches!(
                        events_after_first[0],
                        ModelEvent::Alloc {
                            size: MAX_MEM_OP_CHUNK,
                            ..
                        }
                    ));
                    assert!(matches!(
                        events_after_first[1],
                        ModelEvent::Lock {
                            size: MAX_MEM_OP_CHUNK,
                            result,
                            ..
                        } if result != 0
                    ));

                    // 2. Repeated reads & writes of varying sizes (including > 64 KiB) MUST
                    //    reuse the exact same buffer with ZERO additional alloc/lock/free events.
                    for size in [8usize, 64, 4096, 8192, MAX_MEM_OP_CHUNK + 32] {
                        let mut rbuf = vec![0u8; size];
                        unsafe { mem_read(0x1000, 0x2000, 0x4000, &mut rbuf) }
                            .expect("repeated read must succeed");
                        assert!(rbuf.iter().all(|&b| b == 0xA5));

                        let wbuf = vec![0x5Au8; size];
                        unsafe { mem_write(0x1000, 0x2000, 0x5000, &wbuf) }
                            .expect("repeated write must succeed");
                    }

                    assert_eq!(model.live_count(), 1);
                    assert_eq!(
                        model.events().len(),
                        2,
                        "repeated mem_read/mem_write must trigger ZERO per-call alloc/lock/free events"
                    );
                },
            );
        });

        // Scope teardown releases the persistent staging buffer cleanly.
        assert_eq!(model.live_count(), 0);
        assert_eq!(model.events().len(), 3);
        assert!(matches!(model.events()[2], ModelEvent::Free { result, .. } if result != 0));

        let vas = observed_buf_vas.into_inner();
        assert!(vas.len() > 10);
        assert!(
            vas.iter().all(|&va| va == vas[0]),
            "every repeated read/write chunk must reuse the exact same staging buf_va"
        );
        // Even though each read wrote 0xA5 into staging[0], every subsequent read re-touched
        // page 0 back to 0x00 before invoking the hypercall.
        assert!(
            observed_first_bytes_on_read
                .into_inner()
                .iter()
                .all(|&b| b == 0x00),
            "reused staging buffer must still be page-touched before every mem_read"
        );

        // Verify per-thread isolation: a worker thread allocates and reuses its own distinct
        // persistent staging buffer independently of the main thread.
        let main_va = vas[0];
        let worker_vas = std::thread::spawn(|| {
            let worker_model = SyntheticModel::new();
            let seen = RefCell::new(Vec::<u64>::new());
            with_synthetic_backend(71, None, &worker_model, || {
                with_mock_transport(
                    |params| {
                        let req = MemOpRequest::from_args(unsafe { (*params).args });
                        seen.borrow_mut().push(req.buf_va);
                        MemOpResponse::new(HcMemStatus::Ok, req.len as u32).raw()
                    },
                    || {
                        let mut b = [0u8; 8];
                        unsafe {
                            mem_read(0x1000, 0x2000, 0x3000, &mut b).unwrap();
                            mem_read(0x1000, 0x2000, 0x3000, &mut b).unwrap();
                        }
                        assert_eq!(worker_model.events().len(), 2);
                    },
                );
            });
            assert_eq!(worker_model.live_count(), 0);
            seen.into_inner()
        })
        .join()
        .expect("worker thread must not panic");
        assert_eq!(worker_vas.len(), 2);
        assert_eq!(worker_vas[0], worker_vas[1]);
        assert_ne!(worker_vas[0], 0);
        let _ = main_va;
    }

    #[test]
    fn mem_read_and_write_retry_buffer_translation_failed_retouches_and_bounds_attempts() {
        // 1. mem_read: fails attempt 0 with BufferTranslationFailed (mock stamps 0xDE at page 0),
        //    re-touches staging page 0 back to 0x00 and succeeds on attempt 1 with SAME buf_va
        //    and ZERO extra alloc/lock events.
        let read_model = SyntheticModel::new();
        let read_attempts = Cell::new(0usize);
        let read_vas = RefCell::new(Vec::<u64>::new());
        let expected = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut out = [0u8; 8];

        let read_res = with_synthetic_backend(80, None, &read_model, || {
            with_mock_transport(
                |params| {
                    let attempt = read_attempts.get();
                    read_attempts.set(attempt + 1);
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    read_vas.borrow_mut().push(req.buf_va);
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    // SAFETY: `mem_read` pre-touched page 0 and exposed writable provenance.
                    unsafe {
                        assert_eq!(
                            *dst, 0x00,
                            "attempt {attempt} must observe zero-touched page 0 before hypercall"
                        );
                        if attempt == 0 {
                            *dst = 0xDE;
                            return MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0)
                                .raw();
                        }
                        core::ptr::copy_nonoverlapping(expected.as_ptr(), dst, expected.len());
                    }
                    MemOpResponse::new(HcMemStatus::Ok, expected.len() as u32).raw()
                },
                || unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut out) },
            )
        });
        assert_eq!(read_res, Ok(()));
        assert_eq!(out, expected);
        assert_eq!(read_attempts.get(), 2);
        let read_vas = read_vas.into_inner();
        assert_eq!(read_vas[0], read_vas[1]);
        assert_eq!(read_model.events().len(), 3); // 1 Alloc + 1 Lock + 1 Free (no realloc)
        assert_eq!(read_model.live_count(), 0);

        // 2. mem_write: fails attempts 0 & 1 with BufferTranslationFailed, succeeds on attempt 2
        //    (3rd attempt) with exact payload intact, SAME buf_va, and ZERO extra alloc/lock.
        let write_model = SyntheticModel::new();
        let write_attempts = Cell::new(0usize);
        let write_vas = RefCell::new(Vec::<u64>::new());
        let captured = RefCell::new(Vec::<u8>::new());

        let write_res = with_synthetic_backend(81, None, &write_model, || {
            with_mock_transport(
                |params| {
                    let attempt = write_attempts.get();
                    write_attempts.set(attempt + 1);
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    write_vas.borrow_mut().push(req.buf_va);
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    let bytes = unsafe { core::slice::from_raw_parts(src, req.len as usize) };
                    assert_eq!(bytes, expected.as_slice());
                    if attempt < MEM_OP_MAX_ATTEMPTS - 1 {
                        return MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0).raw();
                    }
                    captured.borrow_mut().extend_from_slice(bytes);
                    MemOpResponse::new(HcMemStatus::Ok, expected.len() as u32).raw()
                },
                || unsafe { mem_write(0x1000, 0x2000, 0x4000, &expected) },
            )
        });
        assert_eq!(write_res, Ok(()));
        assert_eq!(captured.into_inner(), expected);
        assert_eq!(write_attempts.get(), MEM_OP_MAX_ATTEMPTS);
        let write_vas = write_vas.into_inner();
        assert!(write_vas.iter().all(|&va| va == write_vas[0]));
        assert_eq!(write_model.events().len(), 3);
        assert_eq!(write_model.live_count(), 0);

        // 3. Exhaustion: persistent BufferTranslationFailed stops strictly at MEM_OP_MAX_ATTEMPTS
        //    and surfaces MemOpErrorKind::HypervisorStatus(BufferTranslationFailed).
        let exhaust_model = SyntheticModel::new();
        let exhaust_attempts = Cell::new(0usize);
        let mut exhaust_out = [0xAAu8; 8];
        let exhaust_err = with_synthetic_backend(82, None, &exhaust_model, || {
            with_mock_transport(
                |_params| {
                    exhaust_attempts.set(exhaust_attempts.get() + 1);
                    MemOpResponse::new(HcMemStatus::BufferTranslationFailed, 0).raw()
                },
                || unsafe { mem_read(0x1000, 0x2000, 0x5000, &mut exhaust_out) },
            )
        })
        .expect_err("persistent BufferTranslationFailed must fail after bounded retries");
        assert_eq!(exhaust_attempts.get(), MEM_OP_MAX_ATTEMPTS);
        assert_eq!(
            exhaust_err.kind,
            MemOpErrorKind::HypervisorStatus(HcMemStatus::BufferTranslationFailed)
        );
        assert_eq!(exhaust_err.status, Some(HcMemStatus::BufferTranslationFailed));
        assert_eq!(exhaust_err.bytes_transferred, 0);
        assert_eq!(exhaust_model.live_count(), 0);
    }

    #[test]
    fn mem_read_and_write_retry_invalid_address_only_on_fresh_staging_with_different_buffer() {
        // 1. Fresh staging buffer gets InvalidAddress on attempt 0 -> quarantines bad buffer,
        //    allocates a DIFFERENT staging buffer on attempt 1, succeeds, frees bad buffer,
        //    and reuses the new verified buffer on subsequent calls.
        let model = SyntheticModel::new();
        let seen_vas = RefCell::new(Vec::<u64>::new());
        let expected = [0x90u8, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97];
        let mut out = [0u8; 8];

        with_synthetic_backend(90, None, &model, || {
            with_mock_transport(
                |params| {
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let mut vas = seen_vas.borrow_mut();
                    let call_idx = vas.len();
                    vas.push(req.buf_va);
                    drop(vas);
                    if call_idx == 0 {
                        return MemOpResponse::new(HcMemStatus::InvalidAddress, 0).raw();
                    }
                    let dst: *mut u8 = core::ptr::with_exposed_provenance_mut(req.buf_va as usize);
                    unsafe {
                        core::ptr::copy_nonoverlapping(expected.as_ptr(), dst, expected.len());
                    }
                    MemOpResponse::new(HcMemStatus::Ok, expected.len() as u32).raw()
                },
                || {
                    unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut out) }
                        .expect("fresh-staging InvalidAddress should recover with new buffer");
                    assert_eq!(out, expected);
                    // Quarantined buffer 0 was freed on return; only verified buffer 1 stays live.
                    assert_eq!(model.live_count(), 1);

                    // Next read reuses verified buffer 1 with zero extra alloc/lock events.
                    let events_before_second = model.events().len();
                    out.fill(0);
                    unsafe { mem_read(0x1000, 0x2000, 0x3008, &mut out) }
                        .expect("subsequent read must reuse verified buffer");
                    assert_eq!(out, expected);
                    assert_eq!(model.events().len(), events_before_second);
                },
            );

            // 2. Once staging buffer is ALREADY verified, InvalidAddress (e.g., guarded target
            //    HPA) must NOT retry and must NOT allocate a replacement buffer.
            let verified_events_before = model.events().len();
            let verified_attempts = Cell::new(0usize);
            let verified_err = with_mock_transport(
                |params| {
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    verified_attempts.set(verified_attempts.get() + 1);
                    assert_eq!(req.buf_va, seen_vas.borrow()[1]);
                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0).raw()
                },
                || unsafe { mem_read(0x1000, 0x2000, 0xDEAD_0000, &mut out) },
            )
            .expect_err("InvalidAddress on already-verified staging buffer must surface immediately");
            assert_eq!(verified_attempts.get(), 1);
            assert_eq!(
                verified_err.kind,
                MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidAddress)
            );
            assert_eq!(model.events().len(), verified_events_before);
            assert_eq!(model.live_count(), 1);

            // 3. Same for mem_write: explicitly reset staging to fresh, reject attempts 0 & 1
            //    with InvalidAddress, succeed on attempt 2 with 3 pairwise distinct buf_vas.
            reset_thread_staging_for_test();
            assert_eq!(model.live_count(), 0);
            let write_vas = RefCell::new(Vec::<u64>::new());
            with_mock_transport(
                |params| {
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    let mut vas = write_vas.borrow_mut();
                    let idx = vas.len();
                    vas.push(req.buf_va);
                    drop(vas);
                    let src: *const u8 = core::ptr::with_exposed_provenance(req.buf_va as usize);
                    let bytes = unsafe { core::slice::from_raw_parts(src, req.len as usize) };
                    assert_eq!(bytes, expected.as_slice());
                    if idx < MEM_OP_MAX_ATTEMPTS - 1 {
                        return MemOpResponse::new(HcMemStatus::InvalidAddress, 0).raw();
                    }
                    MemOpResponse::new(HcMemStatus::Ok, expected.len() as u32).raw()
                },
                || {
                    unsafe { mem_write(0x1000, 0x2000, 0x4000, &expected) }
                        .expect("fresh-staging mem_write InvalidAddress should recover on 3rd buf");
                },
            );
            let wvas = write_vas.into_inner();
            assert_eq!(wvas.len(), MEM_OP_MAX_ATTEMPTS);
            assert_ne!(wvas[0], wvas[1]);
            assert_ne!(wvas[1], wvas[2]);
            assert_ne!(wvas[0], wvas[2]);
            assert_eq!(model.live_count(), 1);

            // 4. Exhaustion on fresh staging buffer: stops strictly at MEM_OP_MAX_ATTEMPTS with
            //    distinct buffers, frees all rejected buffers, and surfaces InvalidAddress.
            reset_thread_staging_for_test();
            let exhaust_vas = RefCell::new(Vec::<u64>::new());
            let exhaust_err = with_mock_transport(
                |params| {
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    exhaust_vas.borrow_mut().push(req.buf_va);
                    MemOpResponse::new(HcMemStatus::InvalidAddress, 0).raw()
                },
                || unsafe { mem_read(0x1000, 0x2000, 0x5000, &mut out) },
            )
            .expect_err("persistent fresh-staging InvalidAddress must fail after bound");
            let evas = exhaust_vas.into_inner();
            assert_eq!(evas.len(), MEM_OP_MAX_ATTEMPTS);
            assert_ne!(evas[0], evas[1]);
            assert_ne!(evas[1], evas[2]);
            assert_ne!(evas[0], evas[2]);
            assert_eq!(
                exhaust_err.kind,
                MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidAddress)
            );
            assert_eq!(model.live_count(), 0);
        });

        let vas = seen_vas.into_inner();
        assert_eq!(vas.len(), 3);
        assert_ne!(vas[0], vas[1], "retry must use a distinct staging buffer");
        assert_eq!(vas[1], vas[2], "post-recovery read must reuse verified buffer");
        assert_eq!(model.live_count(), 0);
    }

    #[test]
    fn mem_read_and_write_retry_local_lock_failed_yields_and_retries_fresh_buffer() {
        // 1. Transient LocalLockFailed (fail once, succeed on attempt 1) on mem_read.
        let read_model = SyntheticModel::new();
        read_model.push_lock_result(0);
        read_model.push_lock_result(1);
        let yields_before = TEST_MEM_RETRY_YIELDS.with(Cell::get);
        let mut out = [0u8; 16];

        let read_res = with_synthetic_backend(100, None, &read_model, || {
            with_mock_transport(
                |params| {
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    MemOpResponse::new(HcMemStatus::Ok, req.len as u32).raw()
                },
                || unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut out) },
            )
        });
        assert_eq!(read_res, Ok(()));
        assert_eq!(TEST_MEM_RETRY_YIELDS.with(Cell::get) - yields_before, 1);
        assert_eq!(read_model.live_count(), 0);
        // Attempt 0: Alloc -> Lock(0) -> Free; Attempt 1: Alloc -> Lock(1) -> scope Free.
        assert_eq!(read_model.events().len(), 6);

        // 2. Transient LocalLockFailed failing twice (0, 0, 1) on mem_write succeeds on 3rd attempt.
        let write_model = SyntheticModel::new();
        write_model.push_lock_result(0);
        write_model.push_lock_result(0);
        write_model.push_lock_result(1);
        let yields_before_w = TEST_MEM_RETRY_YIELDS.with(Cell::get);

        let write_res = with_synthetic_backend(101, None, &write_model, || {
            with_mock_transport(
                |params| {
                    let req = MemOpRequest::from_args(unsafe { (*params).args });
                    MemOpResponse::new(HcMemStatus::Ok, req.len as u32).raw()
                },
                || unsafe { mem_write(0x1000, 0x2000, 0x4000, &[0x42u8; 16]) },
            )
        });
        assert_eq!(write_res, Ok(()));
        assert_eq!(
            TEST_MEM_RETRY_YIELDS.with(Cell::get) - yields_before_w,
            MEM_OP_MAX_ATTEMPTS - 1
        );
        assert_eq!(write_model.live_count(), 0);
        assert_eq!(write_model.events().len(), MEM_OP_MAX_ATTEMPTS * 3);

        // 3. Exhausted LocalLockFailed: strictly bounded to MEM_OP_MAX_ATTEMPTS with
        //    MEM_OP_MAX_ATTEMPTS - 1 yields, zero hypercalls, and zero leaked buffers.
        let fail_model = SyntheticModel::new();
        fail_model.set_default_lock_result(0);
        let yields_before_fail = TEST_MEM_RETRY_YIELDS.with(Cell::get);
        let hypercall_count = Cell::new(0usize);

        let err = with_synthetic_backend(102, None, &fail_model, || {
            with_mock_transport(
                |_params| {
                    hypercall_count.set(hypercall_count.get() + 1);
                    0
                },
                || unsafe { mem_read(0x1000, 0x2000, 0x5000, &mut out) },
            )
        })
        .expect_err("persistent LocalLockFailed must fail after bounded retries");
        assert_eq!(err.kind, MemOpErrorKind::LocalLockFailed);
        assert_eq!(err.status, None);
        assert_eq!(err.bytes_transferred, 0);
        assert_eq!(hypercall_count.get(), 0);
        assert_eq!(
            TEST_MEM_RETRY_YIELDS.with(Cell::get) - yields_before_fail,
            MEM_OP_MAX_ATTEMPTS - 1
        );
        assert_eq!(fail_model.live_count(), 0);
        assert_eq!(fail_model.events().len(), MEM_OP_MAX_ATTEMPTS * 3);
    }

    #[test]
    fn mem_read_and_write_do_not_retry_non_transient_failures() {
        let non_retryable_responses: [(u64, MemOpErrorKind); 6] = [
            (0x0000_0000_0000_0016, MemOpErrorKind::AttachmentNotPresent),
            (
                MemOpResponse::new(HcMemStatus::TargetTranslationFailed, 0).raw(),
                MemOpErrorKind::HypervisorStatus(HcMemStatus::TargetTranslationFailed),
            ),
            (
                MemOpResponse::new(HcMemStatus::InvalidLength, 0).raw(),
                MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidLength),
            ),
            (
                MemOpResponse::new(HcMemStatus::InvalidFlags, 0).raw(),
                MemOpErrorKind::HypervisorStatus(HcMemStatus::InvalidFlags),
            ),
            (
                MemOpResponse::from_raw(MEM_OP_RESP_ACK_BIT | 0x0077).raw(),
                MemOpErrorKind::UnknownStatus(0x0077),
            ),
            (
                MemOpResponse::new(HcMemStatus::Ok, 4).raw(),
                MemOpErrorKind::UnexpectedByteCount {
                    expected: 16,
                    actual: 4,
                },
            ),
        ];

        for (idx, (raw_resp, expected_kind)) in non_retryable_responses.into_iter().enumerate() {
            // mem_read must invoke transport exactly once (zero retries).
            let r_model = SyntheticModel::new();
            let r_calls = Cell::new(0usize);
            let mut r_buf = [0u8; 16];
            let r_err = with_synthetic_backend(110 + idx as u64, None, &r_model, || {
                with_mock_transport(
                    |_params| {
                        r_calls.set(r_calls.get() + 1);
                        raw_resp
                    },
                    || unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut r_buf) },
                )
            })
            .expect_err("non-retryable mem_read response must return Err");
            assert_eq!(
                r_calls.get(),
                1,
                "mem_read must NOT retry {expected_kind:?}"
            );
            assert_eq!(r_err.kind, expected_kind);
            assert_eq!(r_model.live_count(), 0);

            // mem_write must invoke transport exactly once (zero retries).
            let w_model = SyntheticModel::new();
            let w_calls = Cell::new(0usize);
            let w_err = with_synthetic_backend(120 + idx as u64, None, &w_model, || {
                with_mock_transport(
                    |_params| {
                        w_calls.set(w_calls.get() + 1);
                        raw_resp
                    },
                    || unsafe { mem_write(0x1000, 0x2000, 0x3000, &[0x7Au8; 16]) },
                )
            })
            .expect_err("non-retryable mem_write response must return Err");
            assert_eq!(
                w_calls.get(),
                1,
                "mem_write must NOT retry {expected_kind:?}"
            );
            assert_eq!(w_err.kind, expected_kind);
            assert_eq!(w_model.live_count(), 0);
        }

        // LocalAllocFailed also does not retry (single Alloc attempt, zero hypercalls).
        let alloc_model = SyntheticModel::new();
        alloc_model.set_force_alloc_null(true);
        let alloc_err = with_synthetic_backend(130, None, &alloc_model, || {
            with_mock_transport(
                |_params| panic!("LocalAllocFailed must not dispatch hypercalls"),
                || unsafe { mem_read(0x1000, 0x2000, 0x3000, &mut [0u8; 8]) },
            )
        })
        .expect_err("LocalAllocFailed must fail");
        assert_eq!(alloc_err.kind, MemOpErrorKind::LocalAllocFailed);
        assert_eq!(alloc_model.events().len(), 1);
        assert_eq!(alloc_model.live_count(), 0);
    }

    #[test]
    fn dual_map_set_and_remove_wrappers_pack_args_and_decode_response() {
        use super::{dual_map_remove, dual_map_set};
        use shared::hypercall::{
            DUAL_MAP_FLAG_BACKING_VA, DUAL_MAP_FLAG_SHADOW_RX, DualMapRequest, DualMapResponse,
        };

        const TEST_KEY: u64 = 0xA1B2_C3D4_E5F6;
        let req = DualMapRequest {
            target_gpa: 0x0000_0001_0000_0000,
            backing_a: 0x0000_0002_0000_0000,
            backing_b: 0x0000_0003_0000_0000,
            flags: DUAL_MAP_FLAG_BACKING_VA | DUAL_MAP_FLAG_SHADOW_RX,
            reserved: 0,
        };

        // Uninitialized key fails closed with unacknowledged 0 without invoking transport.
        with_test_key(None, || {
            super::test_transport::with_mock_transport(
                |_| panic!("must not dispatch without runtime key"),
                || {
                    let r_set = unsafe { dual_map_set(req) };
                    assert!(!r_set.is_acknowledged());
                    assert_eq!(r_set.status(), None);
                    let r_rm = unsafe { dual_map_remove(req.target_gpa) };
                    assert!(!r_rm.is_acknowledged());
                    assert_eq!(r_rm.status(), None);
                },
            );
        });

        let seen = RefCell::new(Vec::<(HcType, [u64; 5])>::new());
        with_test_key(Some(TEST_KEY), || {
            super::test_transport::with_mock_transport(
                |params| {
                    // SAFETY: `with_mock_transport` passes a live, aligned stack `HcParams`.
                    let p = unsafe { *params };
                    assert!(p.info.matches_key(TEST_KEY));
                    let hc = p.info.hc_type().expect("valid HcType");
                    seen.borrow_mut().push((hc, p.args));
                    match hc {
                        HcType::DualMapSet => DualMapResponse::ok(true, 41).raw(),
                        HcType::DualMapRemove => DualMapResponse::ok(false, 42).raw(),
                        other => panic!("unexpected HcType {other:?}"),
                    }
                },
                || {
                    let set_resp = unsafe { dual_map_set(req) };
                    assert_eq!(set_resp, DualMapResponse::ok(true, 41));
                    assert!(set_resp.is_ok());
                    assert!(set_resp.is_quiesced());
                    assert_eq!(set_resp.epoch(), 41);

                    let rm_resp = unsafe { dual_map_remove(req.target_gpa) };
                    assert_eq!(rm_resp, DualMapResponse::ok(false, 42));
                    assert!(rm_resp.is_ok());
                    assert!(!rm_resp.is_quiesced());
                    assert_eq!(rm_resp.epoch(), 42);
                },
            );
        });

        assert_eq!(
            seen.borrow().as_slice(),
            &[
                (HcType::DualMapSet, req.to_args()),
                (HcType::DualMapRemove, [req.target_gpa, 0, 0, 0, 0]),
            ]
        );
    }
}
