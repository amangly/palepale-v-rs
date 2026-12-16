//! Per-boot 48-bit hypercall authentication key generation and volatile UEFI
//! runtime-variable publication (`PalePaleHcKey`).
//!
//! Generates a fresh 48-bit non-zero random key once per boot during UEFI Boot
//! Services using `RDRAND` (gated on `CPUID.01H:ECX[30]`) with an `RDTSC`-mixed
//! SplitMix64 fallback, publishes it to the volatile (`BS | RT`, no `NV`) UEFI
//! runtime variable [`shared::hypercall::BOOT_KEY_VAR_NAME`] under
//! [`BOOT_KEY_VENDOR_GUID`] for read-only retrieval by the elevated usermode
//! controller (per UEFI Spec §8.2, volatile `BS | RT` variables are read-only
//! after `ExitBootServices`, gated on `SeSystemEnvironmentPrivilege`, and vanish
//! on reboot), and caches it in memory for post-`ExitBootServices` handoff via
//! [`shared::boot_info::BootInfo::hypercall_key`].

use core::ffi::c_void;
use core::ptr;

use shared::hypercall::{
    BOOT_KEY_VAR_ATTRS, BOOT_KEY_VAR_NAME_UTF16, BOOT_KEY_VAR_SIZE, BOOT_KEY_VENDOR_GUID_PARTS,
    HYPERCALL_KEY_MASK, is_valid_key_value,
};

use crate::efi::status::EfiStatus;
use crate::efi::{SyncCell, raw};

/// Vendor GUID for the volatile `PalePaleHcKey` UEFI runtime variable:
/// `{9B6C4A1E-73D2-4F85-A419-5E2B8C61D307}`.
pub const BOOT_KEY_VENDOR_GUID: raw::Guid = raw::Guid::new(
    BOOT_KEY_VENDOR_GUID_PARTS.0,
    BOOT_KEY_VENDOR_GUID_PARTS.1,
    BOOT_KEY_VENDOR_GUID_PARTS.2,
    BOOT_KEY_VENDOR_GUID_PARTS.3,
);

/// Maximum `RDRAND` retry count before falling back to `RDTSC`-mixed generation
/// (Intel SDM recommends retrying up to 10 times on transient underflow).
const RDRAND_MAX_ATTEMPTS: usize = 16;

/// Number of `RDTSC` mixing rounds executed in the fallback generator.
const FALLBACK_MIX_ROUNDS: u64 = 8;

/// Stored per-boot 48-bit hypercall key populated during Boot Services and read
/// post-`ExitBootServices` when filling `BootInfo::hypercall_key`.
static GENERATED_KEY: SyncCell<u64> = SyncCell::new(0);

const _: () = {
    assert!(
        BOOT_KEY_VAR_ATTRS
            == (raw::EFI_VARIABLE_BOOTSERVICE_ACCESS | raw::EFI_VARIABLE_RUNTIME_ACCESS)
    );
    assert!((BOOT_KEY_VAR_ATTRS & raw::EFI_VARIABLE_NON_VOLATILE) == 0);
    assert!(BOOT_KEY_VAR_SIZE == 8);
    assert!(BOOT_KEY_VAR_NAME_UTF16.len() == 14);
    assert!(BOOT_KEY_VAR_NAME_UTF16[13] == 0);
};

/// Standard SplitMix64 avalanche mixer used by the `RDTSC` fallback generator.
#[must_use]
#[inline]
const fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Injectable core of per-boot 48-bit key generation.
///
/// 1. If `has_rdrand()` returns `true`, invokes `try_rdrand()` up to
///    [`RDRAND_MAX_ATTEMPTS`] times and returns the first value whose low 48 bits
///    are non-zero (`is_valid_key_value`).
/// 2. Otherwise (or if `RDRAND` fails / yields zero on every attempt), mixes
///    multiple `read_tsc()` samples with `extra_salt` through SplitMix64 rounds
///    until a valid non-zero 48-bit key is produced.
#[must_use]
pub(crate) fn generate_key_with<FHas, FRdrand, FTsc>(
    has_rdrand: FHas,
    mut try_rdrand: FRdrand,
    mut read_tsc: FTsc,
    extra_salt: u64,
) -> u64
where
    FHas: FnOnce() -> bool,
    FRdrand: FnMut() -> Option<u64>,
    FTsc: FnMut() -> u64,
{
    if has_rdrand() {
        for _ in 0..RDRAND_MAX_ATTEMPTS {
            if let Some(raw_val) = try_rdrand() {
                let candidate = raw_val & HYPERCALL_KEY_MASK;
                if is_valid_key_value(candidate) {
                    return candidate;
                }
            }
        }
    }

    let tsc0 = read_tsc();
    let tsc1 = read_tsc();
    let mut state = splitmix64(tsc0 ^ tsc1.rotate_left(27) ^ extra_salt.rotate_right(13));
    for round in 0..FALLBACK_MIX_ROUNDS {
        let sample = read_tsc();
        let rot = ((round as u32) * 11) & 63;
        state = splitmix64(
            state
                ^ sample.rotate_left(rot)
                ^ round.wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let candidate = state & HYPERCALL_KEY_MASK;
        if is_valid_key_value(candidate) {
            return candidate;
        }
    }

    let final_candidate = splitmix64(state ^ 0xA5A5_5A5A_F00D_CAFE) & HYPERCALL_KEY_MASK;
    if is_valid_key_value(final_candidate) {
        final_candidate
    } else {
        1
    }
}

/// Checks `CPUID.01H:ECX[30]` (`RDRAND` feature flag) on `x86_64`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
fn cpu_supports_rdrand() -> bool {
    // SAFETY: `CPUID` leaf 1 is architecturally supported on all x86-64 CPUs;
    // `core::arch::x86_64::__cpuid` preserves `rbx` across `cpuid`.
    let res = core::arch::x86_64::__cpuid(1);
    (res.ecx & (1u32 << 30)) != 0
}

/// Executes a single 64-bit `RDRAND` instruction and returns `Some(val)` iff `CF == 1`.
///
/// # Safety
/// Caller must have verified `CPUID.01H:ECX[30] == 1` (`cpu_supports_rdrand() == true`).
#[cfg(target_arch = "x86_64")]
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn try_rdrand_hw() -> Option<u64> {
    let val: u64;
    let ok: u8;
    // SAFETY: Caller verified `CPUID.01H:ECX[30] == 1` so `rdrand` is supported.
    unsafe {
        core::arch::asm!(
            "rdrand {val}",
            "setc {ok}",
            val = out(reg) val,
            ok = out(reg_byte) ok,
            options(nomem, nostack),
        );
    }
    if ok != 0 { Some(val) } else { None }
}

/// Reads the 64-bit CPU time-stamp counter via `RDTSC`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
fn read_tsc_hw() -> u64 {
    // SAFETY: `RDTSC` is architecturally available in CPL 0 UEFI Boot Services
    // on all x86-64 processors.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Generates a fresh 48-bit non-zero per-boot hypercall key using hardware
/// `RDRAND` with an `RDTSC` + boot-address-salted SplitMix64 fallback.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(all(test, miri), allow(dead_code))]
#[must_use]
pub fn generate_key() -> u64 {
    let extra_salt = (crate::efi::image_handle().addr() as u64)
        ^ (crate::efi::system_table().addr() as u64).rotate_left(17)
        ^ crate::efi::boot::curr_phys_base().rotate_left(7)
        ^ crate::mem::heap::base().rotate_left(29);

    generate_key_with(
        cpu_supports_rdrand,
        || {
            // SAFETY: `generate_key_with` only invokes this closure when
            // `cpu_supports_rdrand()` returned `true`.
            unsafe { try_rdrand_hw() }
        },
        read_tsc_hw,
        extra_salt,
    )
}

/// Injectable core of volatile UEFI variable publication for the per-boot key.
///
/// Rejects invalid/zero keys fail-closed (`EFI_INVALID_PARAMETER`) without
/// calling `set_variable`, and passes `BOOT_KEY_VAR_ATTRS` (`BS | RT`, strictly
/// without `NV`) with the 8-byte little-endian `u64` payload.
pub(crate) fn publish_boot_key_with<FSet>(key: u64, set_variable: FSet) -> EfiStatus
where
    FSet: FnOnce(&[u16], &raw::Guid, u32, &[u8]) -> EfiStatus,
{
    if !is_valid_key_value(key) {
        return raw::EFI_INVALID_PARAMETER;
    }

    let payload = key.to_le_bytes();
    set_variable(
        &BOOT_KEY_VAR_NAME_UTF16,
        &BOOT_KEY_VENDOR_GUID,
        BOOT_KEY_VAR_ATTRS,
        &payload,
    )
}

/// Injectable core of [`init`] that generates a key, publishes the volatile
/// `BS | RT` UEFI variable, and caches the key only on `EfiStatus::SUCCESS`.
pub(crate) fn init_with<FGen, FSet>(gen_key: FGen, set_variable: FSet) -> EfiStatus
where
    FGen: FnOnce() -> u64,
    FSet: FnOnce(&[u16], &raw::Guid, u32, &[u8]) -> EfiStatus,
{
    let key = gen_key();
    let status = publish_boot_key_with(key, set_variable);
    let stored = if status.is_ok() { key } else { 0 };
    let slot = GENERATED_KEY.get();
    // SAFETY: Single-core BSP execution during UEFI Boot Services (or host
    // tests serialized by `EfiTestGuard`).
    unsafe {
        ptr::write(slot, stored);
    }
    status
}

/// Generates the per-boot 48-bit hypercall key, publishes it via
/// `gRT->SetVariable` as a volatile (`BS | RT`, no `NV`) UEFI runtime variable,
/// and caches it for [`key`].
///
/// Must execute during UEFI Boot Services after [`crate::efi::init_tables`] and
/// strictly before `ExitBootServices`.
///
/// # Safety
/// - Must run on the single-core BSP during UEFI Boot Services after
///   [`crate::efi::init_tables`] registered a live `EFI_RUNTIME_SERVICES` table.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(all(test, miri), allow(dead_code))]
pub unsafe fn init() -> EfiStatus {
    let rt = crate::efi::runtime_services();
    if rt.is_null() {
        // SAFETY: Single-core BSP execution during UEFI Boot Services; clear cached key fail-closed.
        unsafe {
            ptr::write(GENERATED_KEY.get(), 0);
        }
        return raw::EFI_UNSUPPORTED;
    }

    // SAFETY: Caller guarantees `rt` points to a live `EFI_RUNTIME_SERVICES`.
    let Some(set_variable_fn) = (unsafe { ptr::addr_of!((*rt).set_variable).read() }) else {
        // SAFETY: Single-core BSP execution during UEFI Boot Services; clear cached key fail-closed.
        unsafe {
            ptr::write(GENERATED_KEY.get(), 0);
        }
        return raw::EFI_UNSUPPORTED;
    };

    init_with(generate_key, |name, guid, attrs, data| {
        let mut name_buf = BOOT_KEY_VAR_NAME_UTF16;
        debug_assert_eq!(name, &name_buf);
        let mut guid_buf = *guid;
        let mut data_buf = [0u8; BOOT_KEY_VAR_SIZE];
        data_buf.copy_from_slice(data);

        // SAFETY: `name_buf` is NUL-terminated UTF-16LE, `guid_buf` is a live
        // `EFI_GUID`, and `data_buf` is an 8-byte initialized buffer valid for
        // the full duration of `gRT->SetVariable`.
        unsafe {
            set_variable_fn(
                name_buf.as_mut_ptr(),
                &raw mut guid_buf,
                attrs,
                data_buf.len(),
                data_buf.as_mut_ptr().cast::<c_void>(),
            )
        }
    })
}

/// Returns the cached per-boot 48-bit hypercall key (`0` if [`init`] has not
/// succeeded).
#[must_use]
#[inline]
pub fn key() -> u64 {
    let slot = GENERATED_KEY.get();
    // SAFETY: Single-core BSP execution (or host tests serialized by `EfiTestGuard`).
    unsafe { ptr::read(slot) }
}

/// Resets cached boot key state to `0` for host/Miri unit tests.
///
/// # Safety
/// Caller must hold `crate::efi::test_sync::EfiTestGuard`.
#[cfg(test)]
pub(crate) unsafe fn reset_for_test() {
    let slot = GENERATED_KEY.get();
    // SAFETY: Serialized exclusively by `EfiTestGuard`.
    unsafe {
        ptr::write(slot, 0);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::Cell;

    use crate::efi::test_sync::EfiTestGuard;

    use super::*;

    #[test]
    fn rdrand_success_masks_to_48_bits_and_skips_tsc() {
        let tsc_calls = Cell::new(0usize);
        let key = generate_key_with(
            || true,
            || Some(0xDEAD_BEEF_1234_5678),
            || {
                tsc_calls.set(tsc_calls.get() + 1);
                0x1111_2222_3333_4444
            },
            0xCAFE_BABE,
        );
        assert_eq!(key, 0x0000_BEEF_1234_5678);
        assert!(is_valid_key_value(key));
        assert_eq!(tsc_calls.get(), 0, "valid RDRAND must not fall back to RDTSC");
    }

    #[test]
    fn rdrand_retries_on_none_and_masked_zero_before_accepting() {
        let attempt = Cell::new(0usize);
        let tsc_calls = Cell::new(0usize);
        let key = generate_key_with(
            || true,
            || {
                let n = attempt.get();
                attempt.set(n + 1);
                match n {
                    0 => None,
                    1 => Some(0),
                    2 => Some(0xFFFF_0000_0000_0000), // masks to 0 in low 48 bits
                    _ => Some(0xABCD_0000_0000_0042),
                }
            },
            || {
                tsc_calls.set(tsc_calls.get() + 1);
                0
            },
            0,
        );
        assert_eq!(key, 0x0000_0000_0000_0042);
        assert_eq!(attempt.get(), 4);
        assert_eq!(tsc_calls.get(), 0);
    }

    #[test]
    fn fallback_runs_when_rdrand_unsupported() {
        let rdrand_calls = Cell::new(0usize);
        let tsc_counter = Cell::new(0x0001_0000_1234_5678u64);
        let key = generate_key_with(
            || false,
            || {
                rdrand_calls.set(rdrand_calls.get() + 1);
                Some(0x1234_5678_9ABC)
            },
            || {
                let v = tsc_counter.get();
                tsc_counter.set(v.wrapping_add(0x1337));
                v
            },
            0x0000_0000_4000_0000,
        );
        assert_eq!(
            rdrand_calls.get(),
            0,
            "must never invoke RDRAND when CPUID reports unsupported"
        );
        assert!(is_valid_key_value(key));
    }

    #[test]
    fn fallback_runs_when_rdrand_always_fails_or_zeroes() {
        let rdrand_calls = Cell::new(0usize);
        let tsc_calls = Cell::new(0usize);
        let key_none = generate_key_with(
            || true,
            || {
                rdrand_calls.set(rdrand_calls.get() + 1);
                None
            },
            || {
                let n = tsc_calls.get() as u64;
                tsc_calls.set(tsc_calls.get() + 1);
                0x5555_0000_0000_0000u64.wrapping_add(n.wrapping_mul(17))
            },
            0x0102_0304_0506_0708,
        );
        assert_eq!(rdrand_calls.get(), RDRAND_MAX_ATTEMPTS);
        assert!(tsc_calls.get() >= 3);
        assert!(is_valid_key_value(key_none));

        // Even completely constant zero TSC and zero salt must still yield a valid non-zero 48-bit key.
        let key_zero_inputs = generate_key_with(|| false, || None, || 0, 0);
        assert!(is_valid_key_value(key_zero_inputs));
        assert_ne!(key_zero_inputs, key_none);
    }

    #[test]
    fn publish_uses_volatile_bs_rt_attributes_and_exact_payload() {
        const SAMPLE_KEY: u64 = 0x0000_C0DE_CAFE_BEEF;
        let called = Cell::new(false);

        let stat = publish_boot_key_with(SAMPLE_KEY, |name, guid, attrs, data| {
            called.set(true);
            assert_eq!(name, &BOOT_KEY_VAR_NAME_UTF16);
            assert_eq!(*guid, BOOT_KEY_VENDOR_GUID);
            assert_eq!(
                attrs,
                raw::EFI_VARIABLE_BOOTSERVICE_ACCESS | raw::EFI_VARIABLE_RUNTIME_ACCESS
            );
            assert_eq!(
                attrs & raw::EFI_VARIABLE_NON_VOLATILE,
                0,
                "boot key variable MUST be volatile (no NV attribute)"
            );
            assert_eq!(data.len(), BOOT_KEY_VAR_SIZE);
            assert_eq!(data, &SAMPLE_KEY.to_le_bytes());
            EfiStatus::SUCCESS
        });
        assert!(called.get());
        assert_eq!(stat, EfiStatus::SUCCESS);

        // Invalid keys (0 and >48-bit) must fail closed without touching firmware SetVariable.
        for bad in [0u64, 1u64 << 48, u64::MAX] {
            let stat = publish_boot_key_with(bad, |_, _, _, _| {
                panic!("SetVariable must not be invoked for invalid key {bad:#x}");
            });
            assert_eq!(stat, raw::EFI_INVALID_PARAMETER);
        }
    }

    #[test]
    fn init_with_caches_key_only_on_success_and_clears_on_error() {
        let _guard = EfiTestGuard::acquire();
        assert_eq!(key(), 0);

        const KEY_A: u64 = 0x0000_9876_5432_10FE;
        let stat = init_with(|| KEY_A, |_, _, _, _| EfiStatus::SUCCESS);
        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(key(), KEY_A);

        // Subsequent failure must clear cached key to 0 (fail-closed).
        let stat = init_with(|| 0x0000_1111_2222_3333, |_, _, _, _| raw::EFI_DEVICE_ERROR);
        assert_eq!(stat, raw::EFI_DEVICE_ERROR);
        assert_eq!(key(), 0);
    }
}
