#![no_std]

//! Pure-Rust UEFI boot driver library for `palepale-v` (`x86_64-unknown-uefi`).
//!
//! Reference source: `reference-hyper-reV/uefi-boot/src/`.

extern crate alloc;

pub mod arch;
pub mod bootmgfw;
pub mod deps;
pub mod efi;
pub mod hook;
pub mod hva;
pub mod hvloader;
pub mod hyperv;
pub mod mem;
pub mod sig;
pub mod util;
pub mod winload;

use core::fmt;

use crate::efi::status::EfiStatus;

#[cfg(all(feature = "standalone-boot", not(feature = "bs-startimage-hook")))]
const ACTIVE_STANDALONE: bool = true;

#[cfg(all(not(feature = "standalone-boot"), not(feature = "bs-startimage-hook")))]
const ACTIVE_STANDALONE: bool = false;

// `standalone-boot` starts `bootmgfw.efi` itself; `ib-payload` returns to an outer
// loader that performs the single `bootmgfw.efi` start. Enabling both would start
// the Windows Boot Manager twice.
#[cfg(all(feature = "standalone-boot", feature = "ib-payload"))]
compile_error!(
    "features `standalone-boot` and `ib-payload` are mutually exclusive: \
     `standalone-boot` starts bootmgfw.efi directly, while `ib-payload` arms a \
     one-shot StartImage detour and returns to the outer loader"
);

/// High error bit (`MAX_BIT`) separating UEFI error codes from success/warning
/// codes (`MdePkg/Include/Base.h`).
const EFI_ERROR_BIT: usize = 1usize << (usize::BITS - 1);

/// EDK2 `%r` status names for `RETURN_SUCCESS` (`0`) and warning codes `1..=5`
/// (`MdePkg/Library/BasePrintLib/PrintLibInternal.c:36-42`).
const EFI_WARNING_NAMES: [&str; 6] = [
    "Success",
    "Warning Unknown Glyph",
    "Warning Delete Failure",
    "Warning Write Failure",
    "Warning Buffer Too Small",
    "Warning Stale Data",
];

/// EDK2 `%r` status names for error codes `1..=33` with `MAX_BIT` set
/// (`MdePkg/Library/BasePrintLib/PrintLibInternal.c:43-76`).
const EFI_ERROR_NAMES: [&str; 33] = [
    "Load Error",
    "Invalid Parameter",
    "Unsupported",
    "Bad Buffer Size",
    "Buffer Too Small",
    "Not Ready",
    "Device Error",
    "Write Protected",
    "Out of Resources",
    "Volume Corrupt",
    "Volume Full",
    "No Media",
    "Media changed",
    "Not Found",
    "Access Denied",
    "No Response",
    "No mapping",
    "Time out",
    "Not started",
    "Already started",
    "Aborted",
    "ICMP Error",
    "TFTP Error",
    "Protocol Error",
    "Incompatible Version",
    "Security Violation",
    "CRC Error",
    "End of Media",
    "Reserved (29)",
    "Reserved (30)",
    "End of File",
    "Invalid Language",
    "Compromised Data",
];

/// Maps an [`EfiStatus`] to its EDK2 `BasePrintLib` `%r` string name, or `None`
/// for unrecognized status codes (which EDK2 formats via `"%08X"`).
#[must_use]
const fn efi_status_name(status: EfiStatus) -> Option<&'static str> {
    if status.is_error() {
        let code = status.value() & !EFI_ERROR_BIT;
        if code >= 1 && code <= EFI_ERROR_NAMES.len() {
            Some(EFI_ERROR_NAMES[code - 1])
        } else {
            None
        }
    } else {
        let code = status.value();
        if code < EFI_WARNING_NAMES.len() {
            Some(EFI_WARNING_NAMES[code])
        } else {
            None
        }
    }
}

/// Zero-allocation formatter reproducing EDK2 `Print`'s `%r` status specifier
/// (`MdePkg/Library/BasePrintLib/PrintLibInternal.c:998-1015`).
struct StatusReason(EfiStatus);

impl fmt::Display for StatusReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = efi_status_name(self.0) {
            f.write_str(name)
        } else {
            write!(f, "{:08X}", self.0.value() as u32)
        }
    }
}

/// Injectable startup orchestration core reproducing `UefiMain`
/// (`reference-hyper-reV/uefi-boot/src/main.cpp:29-76`, `docs/PORTING.md` §5 #75).
///
/// Stage sequence:
/// 1. When `standalone` is `true`, emits `"hyper-v: standalone firmware launch"`.
/// 2. Emits `"hyper-v: locating boot volume"` and calls `find_boot_info`; if
///    `!stat.is_ok()`, logs `"hyper-v: boot volume failed: <reason> (0x<hex>)"`
///    and returns `stat`.
/// 3. Emits `"hyper-v: initializing memory"` and calls `init_mem`; if
///    `!stat.is_ok()`, logs
///    `"hyper-v: memory initialization failed: <reason> (0x<hex>)"` and returns
///    `stat`.
/// 4. Emits `"hyper-v: reading attachment"` and calls `load_hva`; if
///    `!stat.is_ok()`, logs
///    `"hyper-v: attachment load failed: <reason> (0x<hex>)"` and returns
///    `stat`.
/// 5. Emits `"hyper-v: starting Windows boot manager"` and dispatches to
///    `start_hooked` when `standalone` is `true` or `restore_and_start_hooked`
///    when `standalone` is `false`.
/// 6. Logs `"hyper-v: Windows boot manager returned: <reason> (0x<hex>)"` and
///    returns `stat`.
pub fn run_uefi_main_with<FLog, FFindBoot, FInitMem, FLoadHva, FStartStandalone, FStartRestore>(
    standalone: bool,
    mut log: FLog,
    find_boot_info: FFindBoot,
    init_mem: FInitMem,
    load_hva: FLoadHva,
    start_hooked: FStartStandalone,
    restore_and_start_hooked: FStartRestore,
) -> EfiStatus
where
    FLog: FnMut(fmt::Arguments<'_>),
    FFindBoot: FnOnce() -> EfiStatus,
    FInitMem: FnOnce() -> EfiStatus,
    FLoadHva: FnOnce() -> EfiStatus,
    FStartStandalone: FnOnce() -> EfiStatus,
    FStartRestore: FnOnce() -> EfiStatus,
{
    if standalone {
        log(core::format_args!("hyper-v: standalone firmware launch"));
    }

    log(core::format_args!("hyper-v: locating boot volume"));
    let stat = find_boot_info();
    if !stat.is_ok() {
        log(core::format_args!(
            "hyper-v: boot volume failed: {} (0x{:X})",
            StatusReason(stat),
            stat.value()
        ));
        return stat;
    }

    log(core::format_args!("hyper-v: initializing memory"));
    let stat = init_mem();
    if !stat.is_ok() {
        log(core::format_args!(
            "hyper-v: memory initialization failed: {} (0x{:X})",
            StatusReason(stat),
            stat.value()
        ));
        return stat;
    }

    log(core::format_args!("hyper-v: reading attachment"));
    let stat = load_hva();
    if !stat.is_ok() {
        log(core::format_args!(
            "hyper-v: attachment load failed: {} (0x{:X})",
            StatusReason(stat),
            stat.value()
        ));
        return stat;
    }

    log(core::format_args!("hyper-v: starting Windows boot manager"));
    let stat = if standalone {
        start_hooked()
    } else {
        restore_and_start_hooked()
    };

    log(core::format_args!(
        "hyper-v: Windows boot manager returned: {} (0x{:X})",
        StatusReason(stat),
        stat.value()
    ));
    stat
}

/// Executes the live UEFI Boot Services startup sequence (`UefiMain` in
/// `reference-hyper-reV/uefi-boot/src/main.cpp:29-76`, `docs/PORTING.md` §5 #75).
///
/// Dispatches through [`run_uefi_main_with`] using [`uefi_log!`],
/// [`efi::boot::find_boot_info`],
/// [`mem::init_with`]`(`[`efi::boot::alloc_runtime_pages`]`)`,
/// [`hva::load_from_disk`], and one of:
/// - [`bootmgfw::start_hooked`] when the `standalone-boot` Cargo feature is active,
/// - [`bootmgfw::arm_ib_chainload_hook`] when the `ib-payload` Cargo feature is active, or
/// - [`bootmgfw::restore_and_start_hooked`] in the default configuration.
///
/// # Safety
/// - Must execute once on the single-core BSP during UEFI Boot Services
///   (strictly before `ExitBootServices`) after [`efi::init_tables`] has
///   registered valid firmware table pointers.
/// - Must uphold all preconditions of [`mem::init_with`],
///   [`hva::load_from_disk`], [`bootmgfw::start_hooked`], and
///   [`bootmgfw::restore_and_start_hooked`] (identity-mapped
///   `EfiRuntimeServicesData` heap pages below `2^48` and CPL 0 `CR0.WP`
///   preconditions for protected code/data writes).
#[cfg(feature = "bs-startimage-hook")]
pub unsafe fn run_uefi_main() -> EfiStatus {
    // SAFETY: Caller upholds `run_uefi_main` single-core BSP,
    // pre-`ExitBootServices` preconditions after `efi::init_tables`.
    //
    // The detour only arms the boot-manager hook. Everything the later
    // hypervisor stage depends on (boot volume, identity page tables,
    // attachment) must still be set up here, exactly as in the standalone
    // branch, because nothing runs after `install_bs_startimage_hook` returns.
    #[cfg(feature = "debug-markers")]
    crate::efi::record_stage(0x10);
    crate::uefi_log!("ib-payload: hook mode entry");
    let stat = unsafe { efi::boot::find_boot_info() };
    crate::uefi_log!("ib-payload: find_boot_info -> 0x{:x}", stat.value());
    if !stat.is_ok() {
        return stat;
    }

    // SAFETY: `find_boot_info` succeeded; caller upholds the single-core BSP,
    // pre-`ExitBootServices`, identity-map and CPL 0 `CR0.WP` preconditions
    // required by `mem::init_with` and `mem::ram_map::init`.
    let stat = unsafe { mem::init_with(efi::boot::alloc_runtime_pages) };
    crate::uefi_log!("ib-payload: init_mem -> 0x{:x}", stat.value());
    if !stat.is_ok() {
        return stat;
    }

    // SAFETY: `mem::init_with` succeeded and UEFI Boot Services are active.
    let stat = unsafe { mem::ram_map::init() };
    crate::uefi_log!("ib-payload: init_ram_map -> 0x{:x}", stat.value());
    if !stat.is_ok() {
        return stat;
    }

    #[cfg(not(any(feature = "stage1-only", feature = "no-hva")))]
    {
        // SAFETY: `find_boot_info` and `mem::init_with` succeeded; caller
        // upholds the `hva::load_from_disk` preconditions.
        let stat = unsafe { hva::load_from_disk() };
        crate::uefi_log!("ib-payload: load_hva -> 0x{:x}", stat.value());
        if !stat.is_ok() {
            return stat;
        }
        #[cfg(feature = "debug-markers")]
        crate::efi::record_stage(0x11);
    }

    crate::uefi_log!("ib-payload: installing StartImage detour");
    // SAFETY: Boot Services are live and single-threaded.
    unsafe { bootmgfw::install_bs_startimage_hook() }
}

#[cfg(not(feature = "bs-startimage-hook"))]
pub unsafe fn run_uefi_main() -> EfiStatus {
    run_uefi_main_with(
        ACTIVE_STANDALONE,
        |args| crate::uefi_log!("{}", args),
        efi::boot::find_boot_info,
        || {
            // SAFETY: Caller upholds `run_uefi_main` single-core BSP,
            // pre-`ExitBootServices`, identity-map, and CPL 0 `CR0.WP`
            // preconditions required by `mem::init_with` and `mem::ram_map::init`.
            let stat = unsafe { mem::init_with(efi::boot::alloc_runtime_pages) };
            if !stat.is_ok() {
                return stat;
            }
            // SAFETY: `mem::init_with` succeeded and UEFI Boot Services are active.
            unsafe { mem::ram_map::init() }
        },
        || {
            #[cfg(feature = "stage1-only")]
            {
                EfiStatus::SUCCESS
            }
            #[cfg(not(feature = "stage1-only"))]
            // SAFETY: `efi::boot::find_boot_info` and `mem::init_with` have
            // succeeded; caller upholds `hva::load_from_disk` preconditions.
            unsafe { hva::load_from_disk() }
        },
        || {
            #[cfg(feature = "ib-payload")]
            // SAFETY: Running as an outer loader's payload — arm the one-shot
            // bootmgfw `StartImage` detour (the outer loader performs the single
            // bootmgfw start); caller upholds `arm_ib_chainload_hook` preconditions.
            let stat = unsafe { bootmgfw::arm_ib_chainload_hook() };
            #[cfg(not(feature = "ib-payload"))]
            // SAFETY: Boot volume, runtime heap, identity page tables, and HVA
            // payload are initialized; caller upholds `bootmgfw::start_hooked`
            // preconditions.
            let stat = unsafe { bootmgfw::start_hooked() };
            stat
        },
        || {
            #[cfg(feature = "ib-payload")]
            // SAFETY: Running as an outer loader's payload — arm the one-shot
            // bootmgfw `StartImage` detour; caller upholds `arm_ib_chainload_hook`
            // preconditions.
            let stat = unsafe { bootmgfw::arm_ib_chainload_hook() };
            #[cfg(not(feature = "ib-payload"))]
            // SAFETY: Boot volume, runtime heap, identity page tables, and HVA
            // payload are initialized; caller upholds
            // `bootmgfw::restore_and_start_hooked` preconditions.
            let stat = unsafe { bootmgfw::restore_and_start_hooked() };
            stat
        },
    )
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use core::hint::black_box;

    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| String::from(*s)).collect()
    }

    #[test]
    fn standard_boot_runs_all_stages_in_order_and_dispatches_restore_and_start() {
        let events = RefCell::new(Vec::<String>::new());

        let stat = run_uefi_main_with(
            false,
            |args| events.borrow_mut().push(format!("log:{}", args)),
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:init_mem"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:load_hva"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:start_hooked"));
                EfiStatus::ABORTED
            },
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                EfiStatus::SUCCESS
            },
        );

        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(
            *events.borrow(),
            strings(&[
                "log:hyper-v: locating boot volume",
                "stage:find_boot_info",
                "log:hyper-v: initializing memory",
                "stage:init_mem",
                "log:hyper-v: reading attachment",
                "stage:load_hva",
                "log:hyper-v: starting Windows boot manager",
                "stage:restore_and_start_hooked",
                "log:hyper-v: Windows boot manager returned: Success (0x0)",
            ])
        );
    }

    #[test]
    fn standalone_boot_emits_banner_and_dispatches_start_hooked() {
        let events = RefCell::new(Vec::<String>::new());

        let stat = run_uefi_main_with(
            true,
            |args| events.borrow_mut().push(format!("log:{}", args)),
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:init_mem"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:load_hva"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:start_hooked"));
                EfiStatus::SUCCESS
            },
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                EfiStatus::ABORTED
            },
        );

        assert_eq!(stat, EfiStatus::SUCCESS);
        assert_eq!(
            *events.borrow(),
            strings(&[
                "log:hyper-v: standalone firmware launch",
                "log:hyper-v: locating boot volume",
                "stage:find_boot_info",
                "log:hyper-v: initializing memory",
                "stage:init_mem",
                "log:hyper-v: reading attachment",
                "stage:load_hva",
                "log:hyper-v: starting Windows boot manager",
                "stage:start_hooked",
                "log:hyper-v: Windows boot manager returned: Success (0x0)",
            ])
        );
    }

    #[test]
    fn boot_volume_error_short_circuits_before_memory_hva_and_bootmgfw() {
        let err = EfiStatus::NOT_FOUND;
        let expected_err_line = format!(
            "log:hyper-v: boot volume failed: Not Found (0x{:X})",
            err.value()
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            expected_err_line,
            "log:hyper-v: boot volume failed: Not Found (0x800000000000000E)"
        );

        // Standard mode short-circuit.
        let std_events = RefCell::new(Vec::<String>::new());
        let std_stat = run_uefi_main_with(
            false,
            |args| std_events.borrow_mut().push(format!("log:{}", args)),
            || {
                std_events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                err
            },
            || {
                std_events.borrow_mut().push(String::from("stage:init_mem"));
                EfiStatus::SUCCESS
            },
            || {
                std_events.borrow_mut().push(String::from("stage:load_hva"));
                EfiStatus::SUCCESS
            },
            || {
                std_events
                    .borrow_mut()
                    .push(String::from("stage:start_hooked"));
                EfiStatus::SUCCESS
            },
            || {
                std_events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(std_stat, err);
        assert_eq!(
            *std_events.borrow(),
            vec![
                String::from("log:hyper-v: locating boot volume"),
                String::from("stage:find_boot_info"),
                expected_err_line.clone(),
            ]
        );

        // Standalone mode emits banner first, then short-circuits identically.
        let standalone_events = RefCell::new(Vec::<String>::new());
        let standalone_stat = run_uefi_main_with(
            true,
            |args| standalone_events.borrow_mut().push(format!("log:{}", args)),
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                err
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:init_mem"));
                EfiStatus::SUCCESS
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:load_hva"));
                EfiStatus::SUCCESS
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:start_hooked"));
                EfiStatus::SUCCESS
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(standalone_stat, err);
        assert_eq!(
            *standalone_events.borrow(),
            vec![
                String::from("log:hyper-v: standalone firmware launch"),
                String::from("log:hyper-v: locating boot volume"),
                String::from("stage:find_boot_info"),
                expected_err_line,
            ]
        );
    }

    #[test]
    fn memory_init_error_short_circuits_before_hva_and_bootmgfw() {
        let err = EfiStatus::OUT_OF_RESOURCES;
        let expected_err_line = format!(
            "log:hyper-v: memory initialization failed: Out of Resources (0x{:X})",
            err.value()
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            expected_err_line,
            "log:hyper-v: memory initialization failed: Out of Resources (0x8000000000000009)"
        );

        let events = RefCell::new(Vec::<String>::new());
        let stat = run_uefi_main_with(
            false,
            |args| events.borrow_mut().push(format!("log:{}", args)),
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:init_mem"));
                err
            },
            || {
                events.borrow_mut().push(String::from("stage:load_hva"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:start_hooked"));
                EfiStatus::SUCCESS
            },
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                EfiStatus::SUCCESS
            },
        );

        assert_eq!(stat, err);
        assert_eq!(
            *events.borrow(),
            vec![
                String::from("log:hyper-v: locating boot volume"),
                String::from("stage:find_boot_info"),
                String::from("log:hyper-v: initializing memory"),
                String::from("stage:init_mem"),
                expected_err_line,
            ]
        );
    }

    #[test]
    fn attachment_load_error_short_circuits_before_bootmgfw() {
        let err = EfiStatus::ABORTED;
        let expected_err_line = format!(
            "log:hyper-v: attachment load failed: Aborted (0x{:X})",
            err.value()
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            expected_err_line,
            "log:hyper-v: attachment load failed: Aborted (0x8000000000000015)"
        );

        let events = RefCell::new(Vec::<String>::new());
        let stat = run_uefi_main_with(
            true,
            |args| events.borrow_mut().push(format!("log:{}", args)),
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:init_mem"));
                EfiStatus::SUCCESS
            },
            || {
                events.borrow_mut().push(String::from("stage:load_hva"));
                err
            },
            || {
                events.borrow_mut().push(String::from("stage:start_hooked"));
                EfiStatus::SUCCESS
            },
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                EfiStatus::SUCCESS
            },
        );

        assert_eq!(stat, err);
        assert_eq!(
            *events.borrow(),
            vec![
                String::from("log:hyper-v: standalone firmware launch"),
                String::from("log:hyper-v: locating boot volume"),
                String::from("stage:find_boot_info"),
                String::from("log:hyper-v: initializing memory"),
                String::from("stage:init_mem"),
                String::from("log:hyper-v: reading attachment"),
                String::from("stage:load_hva"),
                expected_err_line,
            ]
        );
    }

    #[test]
    fn boot_manager_error_logs_returned_status_and_propagates_it() {
        // Standard path returning `NO_MEDIA`.
        let std_err = EfiStatus::NO_MEDIA;
        let expected_std_line = format!(
            "log:hyper-v: Windows boot manager returned: No Media (0x{:X})",
            std_err.value()
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            expected_std_line,
            "log:hyper-v: Windows boot manager returned: No Media (0x800000000000000C)"
        );

        let std_events = RefCell::new(Vec::<String>::new());
        let std_stat = run_uefi_main_with(
            false,
            |args| std_events.borrow_mut().push(format!("log:{}", args)),
            || {
                std_events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                EfiStatus::SUCCESS
            },
            || {
                std_events.borrow_mut().push(String::from("stage:init_mem"));
                EfiStatus::SUCCESS
            },
            || {
                std_events.borrow_mut().push(String::from("stage:load_hva"));
                EfiStatus::SUCCESS
            },
            || {
                std_events
                    .borrow_mut()
                    .push(String::from("stage:start_hooked"));
                EfiStatus::SUCCESS
            },
            || {
                std_events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                std_err
            },
        );
        assert_eq!(std_stat, std_err);
        assert_eq!(
            *std_events.borrow(),
            vec![
                String::from("log:hyper-v: locating boot volume"),
                String::from("stage:find_boot_info"),
                String::from("log:hyper-v: initializing memory"),
                String::from("stage:init_mem"),
                String::from("log:hyper-v: reading attachment"),
                String::from("stage:load_hva"),
                String::from("log:hyper-v: starting Windows boot manager"),
                String::from("stage:restore_and_start_hooked"),
                expected_std_line,
            ]
        );

        // Standalone path returning `BUFFER_TOO_SMALL`.
        let standalone_err = EfiStatus::BUFFER_TOO_SMALL;
        let expected_standalone_line = format!(
            "log:hyper-v: Windows boot manager returned: Buffer Too Small (0x{:X})",
            standalone_err.value()
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            expected_standalone_line,
            "log:hyper-v: Windows boot manager returned: Buffer Too Small (0x8000000000000005)"
        );

        let standalone_events = RefCell::new(Vec::<String>::new());
        let standalone_stat = run_uefi_main_with(
            true,
            |args| standalone_events.borrow_mut().push(format!("log:{}", args)),
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                EfiStatus::SUCCESS
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:init_mem"));
                EfiStatus::SUCCESS
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:load_hva"));
                EfiStatus::SUCCESS
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:start_hooked"));
                standalone_err
            },
            || {
                standalone_events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                EfiStatus::SUCCESS
            },
        );
        assert_eq!(standalone_stat, standalone_err);
        assert_eq!(
            *standalone_events.borrow(),
            vec![
                String::from("log:hyper-v: standalone firmware launch"),
                String::from("log:hyper-v: locating boot volume"),
                String::from("stage:find_boot_info"),
                String::from("log:hyper-v: initializing memory"),
                String::from("stage:init_mem"),
                String::from("log:hyper-v: reading attachment"),
                String::from("stage:load_hva"),
                String::from("log:hyper-v: starting Windows boot manager"),
                String::from("stage:start_hooked"),
                expected_standalone_line,
            ]
        );
    }

    #[test]
    fn non_error_warnings_proceed_and_status_reason_covers_boundaries_and_retention() {
        // Non-error UEFI warnings (high bit clear) satisfy `stat.is_ok()`,
        // matching C++ `efi::status::operator bool()`, so stages 1-3 proceed.
        let warn_glyph = EfiStatus::from_raw(1);
        let warn_stale = EfiStatus::from_raw(5);
        let warn_unknown = EfiStatus::from_raw(42);
        let events = RefCell::new(Vec::<String>::new());

        let stat = run_uefi_main_with(
            false,
            |args| events.borrow_mut().push(format!("log:{}", args)),
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:find_boot_info"));
                warn_glyph
            },
            || {
                events.borrow_mut().push(String::from("stage:init_mem"));
                warn_stale
            },
            || {
                events.borrow_mut().push(String::from("stage:load_hva"));
                warn_unknown
            },
            || {
                events.borrow_mut().push(String::from("stage:start_hooked"));
                EfiStatus::ABORTED
            },
            || {
                events
                    .borrow_mut()
                    .push(String::from("stage:restore_and_start_hooked"));
                warn_glyph
            },
        );
        assert_eq!(stat, warn_glyph);
        assert_eq!(
            *events.borrow(),
            strings(&[
                "log:hyper-v: locating boot volume",
                "stage:find_boot_info",
                "log:hyper-v: initializing memory",
                "stage:init_mem",
                "log:hyper-v: reading attachment",
                "stage:load_hva",
                "log:hyper-v: starting Windows boot manager",
                "stage:restore_and_start_hooked",
                "log:hyper-v: Windows boot manager returned: Warning Unknown Glyph (0x1)",
            ])
        );

        // Unrecognized error code falls back to EDK2 `%08X` while preserving full hex.
        let unknown_err = EfiStatus::from_raw(EFI_ERROR_BIT | 0xFF);
        let err_events = RefCell::new(Vec::<String>::new());
        let err_stat = run_uefi_main_with(
            false,
            |args| err_events.borrow_mut().push(format!("log:{}", args)),
            || unknown_err,
            || EfiStatus::SUCCESS,
            || EfiStatus::SUCCESS,
            || EfiStatus::SUCCESS,
            || EfiStatus::SUCCESS,
        );
        assert_eq!(err_stat, unknown_err);
        let expected_unknown_line = format!(
            "log:hyper-v: boot volume failed: 000000FF (0x{:X})",
            unknown_err.value()
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            expected_unknown_line,
            "log:hyper-v: boot volume failed: 000000FF (0x80000000000000FF)"
        );
        assert_eq!(
            *err_events.borrow(),
            vec![
                String::from("log:hyper-v: locating boot volume"),
                expected_unknown_line,
            ]
        );

        // Pin boundary entries of the EDK2 `%r` status table.
        assert_eq!(format!("{}", StatusReason(EfiStatus::SUCCESS)), "Success");
        assert_eq!(
            format!("{}", StatusReason(EfiStatus::from_raw(5))),
            "Warning Stale Data"
        );
        assert_eq!(
            format!("{}", StatusReason(EfiStatus::from_raw(6))),
            "00000006"
        );
        assert_eq!(
            format!("{}", StatusReason(EfiStatus::from_raw(EFI_ERROR_BIT))),
            "00000000"
        );
        assert_eq!(
            format!("{}", StatusReason(EfiStatus::from_raw(EFI_ERROR_BIT | 1))),
            "Load Error"
        );
        assert_eq!(
            format!("{}", StatusReason(EfiStatus::from_raw(EFI_ERROR_BIT | 33))),
            "Compromised Data"
        );
        assert_eq!(
            format!("{}", StatusReason(EfiStatus::from_raw(EFI_ERROR_BIT | 34))),
            "00000022"
        );

        // Feature flag constant matches Cargo feature configuration.
        assert_eq!(ACTIVE_STANDALONE, cfg!(feature = "standalone-boot"));

        // Retain the public `run_uefi_main` symbol without invoking firmware.
        let public_run_uefi_main: unsafe fn() -> EfiStatus = run_uefi_main;
        let retained: *const () = black_box(public_run_uefi_main as *const ());
        assert!(!retained.is_null());
    }

    #[test]
    fn feature_mode_pins_active_hva_path_and_standalone_flag() {
        #[cfg(feature = "ib-payload")]
        {
            assert!(!ACTIVE_STANDALONE);
            assert_eq!(crate::hva::HVA_PATH, crate::hva::HVA_PATH_IB_PAYLOAD);
        }
        #[cfg(feature = "standalone-boot")]
        {
            assert!(ACTIVE_STANDALONE);
            assert_eq!(crate::hva::HVA_PATH, crate::hva::HVA_PATH_STANDALONE);
        }
        #[cfg(not(any(feature = "standalone-boot", feature = "ib-payload")))]
        {
            assert!(!ACTIVE_STANDALONE);
            assert_eq!(crate::hva::HVA_PATH, crate::hva::HVA_PATH_STANDARD);
        }
    }
}
