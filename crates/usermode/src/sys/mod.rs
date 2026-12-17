//! System subsystem: kernel metadata cache, guest virtual-memory transport,
//! PE image dumping, offline PE32+ DLL preparation, read-only attachment diagnostics,
//! and system initialization.
//!
//! Reference source: `reference-hyper-reV/usermode/src/sys/`.

pub mod diagnose;
pub mod diagnose_output;
pub mod dump;
pub mod kernel;
pub mod lifecycle;
pub mod pe_map;
pub mod process;
pub mod session;

const HOOK_DISABLED_ERR: &str = "sys::init: hook subsystem disabled";

fn init_with_logger<FKernel, FHooks, FLog>(
    kernel: &mut kernel::KernelState,
    init_kernel: FKernel,
    init_hooks: FHooks,
    log_err: FLog,
) -> bool
where
    FKernel: FnOnce(&mut kernel::KernelState) -> bool,
    FHooks: FnOnce(&kernel::KernelState) -> bool,
    FLog: FnOnce(&str),
{
    if !init_kernel(kernel) {
        return false;
    }

    if !init_hooks(kernel) {
        log_err(HOOK_DISABLED_ERR);
    }

    true
}

/// Initializes kernel state via `init_kernel` and then attempts hook subsystem
/// initialization via `init_hooks`.
///
/// Returns `false` if `init_kernel` fails (without calling `init_hooks`).
/// If `init_hooks` returns `false`, logs `"sys::init: hook subsystem disabled"` and
/// still returns `true` (matching `reference-hyper-reV/usermode/src/sys/sys.hpp`).
pub fn init_with<FKernel, FHooks>(
    kernel: &mut kernel::KernelState,
    init_kernel: FKernel,
    init_hooks: FHooks,
) -> bool
where
    FKernel: FnOnce(&mut kernel::KernelState) -> bool,
    FHooks: FnOnce(&kernel::KernelState) -> bool,
{
    init_with_logger(kernel, init_kernel, init_hooks, |msg| {
        crate::log_err!("{msg}");
    })
}

/// Initializes the kernel subsystem via [`kernel::KernelState::init`] and then
/// attempts hook subsystem initialization via `init_hooks`.
///
/// Returns `false` if kernel initialization fails (without calling `init_hooks`).
/// If `init_hooks` returns `false`, logs `"sys::init: hook subsystem disabled"` and
/// still returns `true` (matching `reference-hyper-reV/usermode/src/sys/sys.hpp`).
///
/// # Safety
/// Caller must uphold all preconditions of [`kernel::KernelState::init`].
pub unsafe fn init(
    kernel: &mut kernel::KernelState,
    init_hooks: impl FnOnce(&kernel::KernelState) -> bool,
) -> bool {
    init_with(
        kernel,
        |k| {
            // SAFETY: Forwarded to caller's `sys::init` contract.
            unsafe { k.init() }
        },
        init_hooks,
    )
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use std::collections::HashMap;

    use super::kernel::{KernelModule, KernelState};
    use super::{HOOK_DISABLED_ERR, init_with, init_with_logger};

    #[test]
    fn init_with_returns_false_without_calling_hooks_when_kernel_init_fails() {
        let mut kernel = KernelState::new();
        let events = RefCell::new(Vec::<&'static str>::new());

        let ok = init_with_logger(
            &mut kernel,
            |k| {
                events.borrow_mut().push("kernel_init");
                k.user_cr3 = 0;
                k.kernel_cr3 = 0;
                false
            },
            |_| {
                events.borrow_mut().push("hook_init");
                panic!("init_hooks must not be called when kernel init fails");
            },
            |_| {
                events.borrow_mut().push("log_err");
                panic!("hook disabled error must not be logged when kernel init fails");
            },
        );

        assert!(!ok);
        assert_eq!(*events.borrow(), vec!["kernel_init"]);

        let mut kernel_pub = KernelState::new();
        assert!(!init_with(
            &mut kernel_pub,
            |_| false,
            |_| panic!("init_hooks must not be called when kernel init fails"),
        ));
    }

    #[test]
    fn init_with_logs_disabled_and_returns_true_when_hook_init_fails() {
        let mut kernel = KernelState::new();
        let events = RefCell::new(Vec::<&'static str>::new());
        let logged = RefCell::new(Vec::<String>::new());

        let ok = init_with_logger(
            &mut kernel,
            |k| {
                events.borrow_mut().push("kernel_init");
                k.user_cr3 = 0x0000_0000_001A_D000;
                k.kernel_cr3 = 0x0000_0000_001A_D000;
                k.modules_list.insert(
                    b"ntoskrnl.exe".to_vec(),
                    KernelModule {
                        base: 0xFFFF_F800_0100_0000,
                        size: 0x2000,
                        exports: HashMap::new(),
                    },
                );
                true
            },
            |k| {
                events.borrow_mut().push("hook_init");
                assert_eq!(k.user_cr3, 0x0000_0000_001A_D000);
                assert_eq!(k.kernel_cr3, 0x0000_0000_001A_D000);
                assert!(k.nt().is_some());
                false
            },
            |msg| {
                events.borrow_mut().push("log_err");
                logged.borrow_mut().push(msg.to_owned());
            },
        );

        assert!(ok);
        assert_eq!(*events.borrow(), vec!["kernel_init", "hook_init", "log_err"]);
        assert_eq!(*logged.borrow(), vec![HOOK_DISABLED_ERR.to_owned()]);

        let mut kernel_pub = KernelState::new();
        assert!(init_with(
            &mut kernel_pub,
            |k| {
                k.user_cr3 = 0x0000_0000_002B_E000;
                k.kernel_cr3 = 0x0000_0000_002B_E000;
                true
            },
            |k| {
                assert_eq!(k.user_cr3, 0x0000_0000_002B_E000);
                assert_eq!(k.kernel_cr3, 0x0000_0000_002B_E000);
                false
            },
        ));
    }

    #[test]
    fn init_with_returns_true_without_error_when_kernel_and_hooks_succeed() {
        let mut kernel = KernelState::new();
        let events = RefCell::new(Vec::<&'static str>::new());

        let ok = init_with_logger(
            &mut kernel,
            |k| {
                events.borrow_mut().push("kernel_init");
                k.user_cr3 = 0x0000_0000_003C_F000;
                k.kernel_cr3 = 0x0000_0000_003C_F000;
                true
            },
            |k| {
                events.borrow_mut().push("hook_init");
                assert_eq!(k.user_cr3, 0x0000_0000_003C_F000);
                assert_eq!(k.kernel_cr3, 0x0000_0000_003C_F000);
                true
            },
            |_| {
                panic!("log_err must not be called when hooks initialize successfully");
            },
        );

        assert!(ok);
        assert_eq!(*events.borrow(), vec!["kernel_init", "hook_init"]);

        let mut kernel_pub = KernelState::new();
        assert!(init_with(&mut kernel_pub, |_| true, |_| true));

        // Bounded native-only non-invoked function-pointer retention for public `sys::init`.
        #[cfg(not(miri))]
        {
            let f_init: unsafe fn(&mut KernelState, fn(&KernelState) -> bool) -> bool = super::init;
            let p_init = f_init as *const ();
            assert!(!core::hint::black_box(p_init).is_null());
        }
    }
}
