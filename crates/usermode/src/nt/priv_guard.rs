//! RAII process token privilege guard via `ntdll!RtlAdjustPrivilege`.
//!
//! Reference source:
//! - `reference-hyper-reV/usermode/src/nt/priv.hpp`
//! - `reference-hyper-reV/usermode/src/nt/priv.cpp`
//! - `reference-hyper-reV/usermode/src/util/log.hpp`
//!
//! # Process-Scoped Token Limits
//!
//! `RtlAdjustPrivilege` is invoked with `current_thread = 0` (`FALSE`), mutating the
//! **process** access token shared by all threads rather than a thread-local
//! impersonation token:
//! - `PrivilegeGuard` does not provide thread-local privilege isolation or synchronize
//!   concurrent threads acquiring or dropping overlapping guards.
//! - Nested guards for the same privilege restore the initial state only when dropped
//!   in LIFO order; non-LIFO drops or external token mutations between acquisition and
//!   `Drop` can leave the process token in an unexpected state.
//! - `Drop` ignores any error `NTSTATUS` returned while restoring the previous state
//!   and emits no diagnostic, matching `priv.cpp`.
//! - `PrivilegeGuard` is non-`Copy` and non-`Clone`. Unlike C++ `nt::privilege` (which
//!   deletes copy operations and relies on C++17 prvalue materialization in `debug()`),
//!   `PrivilegeGuard` uses normal Rust move-only RAII so ownership transfer runs `Drop`
//!   once at the final owner's destruction (including during panic unwind).

/// Windows `SE_DEBUG_PRIVILEGE` LUID (`20`).
pub const SE_DEBUG_PRIVILEGE: u32 = 20;

/// Windows `SE_SYSTEM_ENVIRONMENT_PRIVILEGE` LUID (`22`), required for reading and
/// deleting UEFI runtime variables via `GetFirmwareEnvironmentVariableExW` /
/// `SetFirmwareEnvironmentVariableExW`.
pub const SE_SYSTEM_ENVIRONMENT_PRIVILEGE: u32 = 22;

const _: () = assert!(SE_DEBUG_PRIVILEGE == 20);
const _: () = assert!(SE_SYSTEM_ENVIRONMENT_PRIVILEGE == 22);

const BOOLEAN_FALSE: u8 = 0;
const BOOLEAN_TRUE: u8 = 1;

#[link(name = "ntdll")]
unsafe extern "system" {
    #[cfg_attr(all(test, miri), allow(dead_code))]
    fn RtlAdjustPrivilege(
        privilege: u32,
        enable: u8,
        current_thread: u8,
        previous_enabled: *mut u8,
    ) -> i32;
}

/// Calls the raw `ntdll!RtlAdjustPrivilege` FFI entry directly.
///
/// # Safety
/// `previous_enabled` must point to a valid, writable `u8` for the full duration of
/// the `ntdll!RtlAdjustPrivilege` call.
#[cfg_attr(all(test, miri), allow(dead_code))]
#[inline]
unsafe fn native_rtl_adjust_privilege(
    privilege: u32,
    enable: u8,
    current_thread: u8,
    previous_enabled: *mut u8,
) -> i32 {
    // SAFETY: Caller guarantees `previous_enabled` is a valid writable `*mut u8`
    // for the full duration of the `ntdll!RtlAdjustPrivilege` call.
    unsafe { RtlAdjustPrivilege(privilege, enable, current_thread, previous_enabled) }
}

#[cfg(not(test))]
#[inline]
unsafe fn dispatch_adjust_privilege(
    privilege: u32,
    enable: u8,
    current_thread: u8,
    previous_enabled: *mut u8,
) -> i32 {
    // SAFETY: Caller guarantees `previous_enabled` is a valid writable `*mut u8`
    // for the full duration of the call.
    unsafe { native_rtl_adjust_privilege(privilege, enable, current_thread, previous_enabled) }
}

#[cfg(test)]
#[inline]
unsafe fn dispatch_adjust_privilege(
    privilege: u32,
    enable: u8,
    current_thread: u8,
    previous_enabled: *mut u8,
) -> i32 {
    // SAFETY: `previous_enabled` points to a live, initialized, writable `u8`
    // exclusively owned by the caller for the duration of this call only.
    unsafe { test_seam::dispatch_adjust(privilege, enable, current_thread, previous_enabled) }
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

#[inline]
fn report_acquire_failure(priv_id: u32, status: i32) {
    emit_error_log(format_args!(
        "RtlAdjustPrivilege({}) failed: NTSTATUS=0x{:08x}",
        priv_id, status as u32
    ));
}

/// Enables a Windows process token privilege on construction and restores its previous
/// state on `Drop`.
#[derive(Debug)]
pub struct PrivilegeGuard {
    priv_id: u32,
    prev_state: u8,
    acquired: bool,
}

impl PrivilegeGuard {
    /// Attempts to enable `priv_id` in the current process token (`current_thread = 0`).
    ///
    /// On success (`NTSTATUS >= 0`), saves the raw `BOOLEAN` previous state for
    /// restoration on `Drop` and sets `is_acquired()` to `true`. On failure
    /// (`NTSTATUS < 0`), emits the failure diagnostic to stdout via `log_err!` and
    /// returns an unacquired guard whose `Drop` performs no restore call.
    pub fn acquire(priv_id: u32) -> Self {
        let mut prev: u8 = BOOLEAN_FALSE;
        // SAFETY: `&raw mut prev` points to a live, initialized, writable stack `u8`
        // for the full duration of the `RtlAdjustPrivilege` call.
        let status = unsafe {
            dispatch_adjust_privilege(priv_id, BOOLEAN_TRUE, BOOLEAN_FALSE, &raw mut prev)
        };
        if status >= 0 {
            Self {
                priv_id,
                prev_state: prev,
                acquired: true,
            }
        } else {
            report_acquire_failure(priv_id, status);
            Self {
                priv_id,
                prev_state: BOOLEAN_FALSE,
                acquired: false,
            }
        }
    }

    /// Attempts to enable `priv_id` in the current process token (`current_thread = 0`),
    /// returning `Ok(guard)` on `NTSTATUS >= 0` or `Err(status)` on failure without
    /// emitting a `log_err!` line (letting callers produce context-specific errors).
    pub fn try_acquire(priv_id: u32) -> Result<Self, i32> {
        let mut prev: u8 = BOOLEAN_FALSE;
        // SAFETY: `&raw mut prev` points to a live, initialized, writable stack `u8`
        // for the full duration of the `RtlAdjustPrivilege` call.
        let status = unsafe {
            dispatch_adjust_privilege(priv_id, BOOLEAN_TRUE, BOOLEAN_FALSE, &raw mut prev)
        };
        if status >= 0 {
            Ok(Self {
                priv_id,
                prev_state: prev,
                acquired: true,
            })
        } else {
            Err(status)
        }
    }

    /// Attempts to enable `SE_DEBUG_PRIVILEGE` (`20`) in the current process token.
    pub fn debug() -> Self {
        Self::acquire(SE_DEBUG_PRIVILEGE)
    }

    /// Attempts to enable `SE_SYSTEM_ENVIRONMENT_PRIVILEGE` (`22`) in the current
    /// process token, returning the failure `NTSTATUS` if elevation/privilege is missing.
    pub fn try_system_environment() -> Result<Self, i32> {
        Self::try_acquire(SE_SYSTEM_ENVIRONMENT_PRIVILEGE)
    }

    /// Attempts to enable `SE_SYSTEM_ENVIRONMENT_PRIVILEGE` (`22`) in the current
    /// process token, logging on failure.
    pub fn system_environment() -> Self {
        Self::acquire(SE_SYSTEM_ENVIRONMENT_PRIVILEGE)
    }

    /// Returns `true` if privilege acquisition succeeded (`NTSTATUS >= 0`).
    pub fn is_acquired(&self) -> bool {
        self.acquired
    }
}

impl Drop for PrivilegeGuard {
    fn drop(&mut self) {
        if !self.acquired {
            return;
        }
        self.acquired = false;
        let mut discard: u8 = BOOLEAN_FALSE;
        // SAFETY: `&raw mut discard` points to a live, initialized, writable stack `u8`
        // for the full duration of the restore call; the returned `NTSTATUS` is ignored.
        unsafe {
            let _ = dispatch_adjust_privilege(
                self.priv_id,
                self.prev_state,
                BOOLEAN_FALSE,
                &raw mut discard,
            );
        }
    }
}

#[cfg(test)]
pub(super) use test_seam::{with_err_sink, with_mock_adjust};

#[cfg(test)]
mod test_seam {
    //! Bounded thread-local test seam for `PrivilegeGuard`.
    //!
    //! # Honest Boundaries (Mock vs OS)
    //! - Thread-local storage isolates concurrent host unit tests only; real Windows
    //!   `RtlAdjustPrivilege(..., current_thread = 0, ...)` mutates the shared process
    //!   access token, NOT thread-local state.
    //! - This seam verifies Rust argument marshaling, stack output-byte initialization,
    //!   signed `NTSTATUS` classification, raw `BOOLEAN` forwarding, pre-sink failure
    //!   diagnostic formatting (plus thread-local mock-sink interception/routing), and
    //!   RAII `Drop`/move/nesting/unwind semantics.
    //! - It does NOT capture or verify real `crate::util::log_err!` stdout/stderr stream
    //!   output (which requires a separate native-process capture witness), nor does it
    //!   invoke `ntdll.dll` or validate OS loader import resolution, kernel privilege
    //!   enforcement, or real process token elevation (Tier-4/Tier-5 gates).

    use core::cell::Cell;
    use core::fmt;

    type RawAdjustFn = unsafe fn(*const (), u32, u8, u8, *mut u8) -> i32;
    type RawErrSinkFn = unsafe fn(*const (), String);

    std::thread_local! {
        static ACTIVE_ADJUST: Cell<Option<(RawAdjustFn, *const ())>> = const { Cell::new(None) };
        static ACTIVE_ERR_SINK: Cell<Option<(RawErrSinkFn, *const ())>> = const { Cell::new(None) };
    }

    /// Dispatches a test `RtlAdjustPrivilege` call to the active thread-local mock handler.
    ///
    /// Fails closed by panicking when no mock handler is installed so host tests never
    /// alter the real OS process token or silently return a dummy status.
    ///
    /// # Safety
    /// `previous_enabled` must point to a live, initialized, writable `u8` exclusively
    /// owned by the caller for the duration of this call only.
    pub(super) unsafe fn dispatch_adjust(
        privilege: u32,
        enable: u8,
        current_thread: u8,
        previous_enabled: *mut u8,
    ) -> i32 {
        assert!(
            !previous_enabled.is_null(),
            "RtlAdjustPrivilege test dispatch received null previous_enabled pointer"
        );
        assert!(
            previous_enabled.is_aligned(),
            "RtlAdjustPrivilege test dispatch received misaligned previous_enabled pointer"
        );
        let Some((call, ctx)) = ACTIVE_ADJUST.with(Cell::get) else {
            panic!("RtlAdjustPrivilege invoked in test without an active mock handler");
        };
        // SAFETY: `with_mock_adjust` keeps `ctx` pointing to a live, unmoved `F` for
        // the full dynamic extent of `AdjustResetGuard`, and `previous_enabled` is valid
        // for exclusive read/write access during this call only.
        unsafe { call(ctx, privilege, enable, current_thread, previous_enabled) }
    }

    /// Forwards a failure diagnostic to the active thread-local test sink, if installed.
    /// Returns `true` if captured, or `false` to fall through to `crate::util::log_err!`.
    pub(super) fn try_capture_err(args: fmt::Arguments<'_>) -> bool {
        let Some((call, ctx)) = ACTIVE_ERR_SINK.with(Cell::get) else {
            return false;
        };
        let mut rendered = String::new();
        if fmt::write(&mut rendered, args).is_err() {
            return true;
        }
        // SAFETY: `with_err_sink` keeps `ctx` pointing to a live, unmoved `F` for the
        // full dynamic extent of `ErrSinkResetGuard`.
        unsafe { call(ctx, rendered) };
        true
    }

    /// Returns `true` if a thread-local failure-diagnostic sink is currently installed.
    pub(super) fn has_active_err_sink() -> bool {
        ACTIVE_ERR_SINK.with(|slot| slot.get().is_some())
    }

    /// Returns `true` if a thread-local mock `RtlAdjustPrivilege` handler is currently installed.
    pub(super) fn has_active_adjust() -> bool {
        ACTIVE_ADJUST.with(|slot| slot.get().is_some())
    }

    /// Returns the opaque context address of the currently installed thread-local mock
    /// `RtlAdjustPrivilege` handler, if any, without invoking it.
    pub(super) fn active_adjust_ctx() -> Option<usize> {
        ACTIVE_ADJUST.with(|slot| slot.get().map(|(_call, ctx)| ctx.addr()))
    }

    /// Returns the opaque context address of the currently installed thread-local
    /// failure-diagnostic sink, if any, without invoking it.
    pub(super) fn active_err_sink_ctx() -> Option<usize> {
        ACTIVE_ERR_SINK.with(|slot| slot.get().map(|(_call, ctx)| ctx.addr()))
    }

    struct AdjustResetGuard(Option<(RawAdjustFn, *const ())>);

    impl Drop for AdjustResetGuard {
        fn drop(&mut self) {
            ACTIVE_ADJUST.with(|slot| slot.set(self.0));
        }
    }

    struct ErrSinkResetGuard(Option<(RawErrSinkFn, *const ())>);

    impl Drop for ErrSinkResetGuard {
        fn drop(&mut self) {
            ACTIVE_ERR_SINK.with(|slot| slot.set(self.0));
        }
    }

    /// Runs `body` with a safe thread-local mock `RtlAdjustPrivilege` handler installed.
    /// Restores any previous handler on both normal return and unwind before `handler` drops.
    pub(crate) fn with_mock_adjust<F, R>(handler: F, body: impl FnOnce() -> R) -> R
    where
        F: Fn(u32, u8, u8, &mut u8) -> i32,
    {
        unsafe fn trampoline<F: Fn(u32, u8, u8, &mut u8) -> i32>(
            ctx: *const (),
            privilege: u32,
            enable: u8,
            current_thread: u8,
            previous_enabled: *mut u8,
        ) -> i32 {
            // SAFETY: `ctx` was created from `&raw const handler` in `with_mock_adjust`
            // and remains live and unmoved until `_guard` drops before `handler`.
            let f = unsafe { &*ctx.cast::<F>() };
            // SAFETY: `dispatch_adjust` verified `previous_enabled` is non-null and
            // aligned, and caller guarantees exclusive initialized writable access for
            // the duration of this call only.
            let prev = unsafe { &mut *previous_enabled };
            f(privilege, enable, current_thread, prev)
        }

        let handler = handler;
        let ctx = (&raw const handler).cast::<()>();
        let prev = ACTIVE_ADJUST.with(|slot| slot.replace(Some((trampoline::<F>, ctx))));
        let _guard = AdjustResetGuard(prev);
        body()
    }

    /// Runs `body` with a safe thread-local failure-diagnostic sink installed.
    /// Restores any previous sink on both normal return and unwind before `sink` drops.
    pub(crate) fn with_err_sink<F, R>(sink: F, body: impl FnOnce() -> R) -> R
    where
        F: Fn(String),
    {
        unsafe fn trampoline<F: Fn(String)>(ctx: *const (), msg: String) {
            // SAFETY: `ctx` was created from `&raw const sink` in `with_err_sink`
            // and remains live and unmoved until `_guard` drops before `sink`.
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
    use std::any::Any;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use super::test_seam::{
        active_adjust_ctx, active_err_sink_ctx, has_active_adjust, has_active_err_sink,
        with_err_sink, with_mock_adjust,
    };
    use super::{PrivilegeGuard, SE_DEBUG_PRIVILEGE, report_acquire_failure};

    const EXPECTED_NO_MOCK_PANIC: &str =
        "RtlAdjustPrivilege invoked in test without an active mock handler";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct AdjustCall {
        privilege: u32,
        enable: u8,
        current_thread: u8,
        initial_prev: u8,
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

    #[test]
    fn se_debug_privilege_constant_and_native_ffi_transport_retention() {
        assert_eq!(SE_DEBUG_PRIVILEGE, 20_u32);

        let calls = RefCell::new(Vec::<AdjustCall>::new());
        let logs = RefCell::new(Vec::<String>::new());

        with_err_sink(
            |msg| logs.borrow_mut().push(msg),
            || {
                with_mock_adjust(
                    |privilege, enable, current_thread, prev| {
                        let initial_prev = *prev;
                        calls.borrow_mut().push(AdjustCall {
                            privilege,
                            enable,
                            current_thread,
                            initial_prev,
                        });
                        *prev = 0;
                        0
                    },
                    || {
                        let guard = PrivilegeGuard::debug();
                        assert!(guard.is_acquired());
                        assert_eq!(calls.borrow().len(), 1);
                        drop(guard);
                        assert_eq!(calls.borrow().len(), 2);
                    },
                );
            },
        );

        assert_eq!(
            *calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
        assert!(logs.borrow().is_empty());

        // Retain the actual raw `ntdll!RtlAdjustPrivilege` FFI entry and native wrapper for
        // future native `--lib --no-run` codegen without ever invoking `ntdll` in host tests.
        // Only this retention hook is native-only; all semantic assertions above remain active
        // under Miri. Emitted import bindings and OS token behavior remain Tier-4/Tier-5 gates.
        #[cfg(not(miri))]
        {
            let raw_ffi: unsafe extern "system" fn(u32, u8, u8, *mut u8) -> i32 =
                super::RtlAdjustPrivilege;
            let native_wrapper: unsafe fn(u32, u8, u8, *mut u8) -> i32 =
                super::native_rtl_adjust_privilege;
            let _ = core::hint::black_box((raw_ffi, native_wrapper));
        }
    }

    #[test]
    fn acquire_and_debug_dispatch_exact_args_initial_bytes_and_signed_status_classification() {
        // Zero and positive signed NTSTATUS values (`>= 0`) succeed and restore on Drop.
        let success_cases: [(u32, i32, u8, bool); 6] = [
            (20, 0, 0, true),
            (20, 1, 1, false),
            (0, 0x0000_0106, 0, false),
            (7, 0x4000_0000, 1, false),
            (u32::MAX, i32::MAX, 0, false),
            (19, 0x7FFF_FFFF, 1, false),
        ];

        for (priv_id, status, reported_prev, via_debug) in success_cases {
            let calls = RefCell::new(Vec::<AdjustCall>::new());
            let logs = RefCell::new(Vec::<String>::new());

            with_err_sink(
                |msg| logs.borrow_mut().push(msg),
                || {
                    with_mock_adjust(
                        |privilege, enable, current_thread, prev| {
                            let initial_prev = *prev;
                            let call_index = calls.borrow().len();
                            calls.borrow_mut().push(AdjustCall {
                                privilege,
                                enable,
                                current_thread,
                                initial_prev,
                            });
                            if call_index == 0 {
                                *prev = reported_prev;
                                status
                            } else {
                                // Scribble into `discard` to verify exclusive writability.
                                *prev = 0xA5;
                                0
                            }
                        },
                        || {
                            let guard = if via_debug {
                                PrivilegeGuard::debug()
                            } else {
                                PrivilegeGuard::acquire(priv_id)
                            };
                            assert!(guard.is_acquired());
                            assert_eq!(calls.borrow().len(), 1);
                            drop(guard);
                            assert_eq!(calls.borrow().len(), 2);
                        },
                    );
                },
            );

            assert_eq!(
                *calls.borrow(),
                vec![
                    AdjustCall {
                        privilege: priv_id,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    AdjustCall {
                        privilege: priv_id,
                        enable: reported_prev,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                ]
            );
            assert!(
                logs.borrow().is_empty(),
                "successful acquire must emit no diagnostic for status={status:#x}"
            );
        }

        // High-bit negative signed NTSTATUS values (`< 0`) fail, log exact lowerhex 8-digit
        // zero-padded diagnostic with no invented prefix, ignore any scribbled `prev`, and
        // perform zero restore calls on Drop.
        let failure_cases: [(u32, i32, u8, bool, &str); 7] = [
            (
                20,
                0x8000_0000_u32 as i32,
                1,
                true,
                "RtlAdjustPrivilege(20) failed: NTSTATUS=0x80000000",
            ),
            (
                20,
                0x8000_0001_u32 as i32,
                0xFF,
                false,
                "RtlAdjustPrivilege(20) failed: NTSTATUS=0x80000001",
            ),
            (
                7,
                0xC000_0022_u32 as i32,
                1,
                false,
                "RtlAdjustPrivilege(7) failed: NTSTATUS=0xc0000022",
            ),
            (
                20,
                0xC000_0061_u32 as i32,
                1,
                true,
                "RtlAdjustPrivilege(20) failed: NTSTATUS=0xc0000061",
            ),
            (
                17,
                0xC000_00AB_u32 as i32,
                0x02,
                false,
                "RtlAdjustPrivilege(17) failed: NTSTATUS=0xc00000ab",
            ),
            (
                0,
                0xDEAD_BEEF_u32 as i32,
                0xFE,
                false,
                "RtlAdjustPrivilege(0) failed: NTSTATUS=0xdeadbeef",
            ),
            (
                u32::MAX,
                -1_i32,
                1,
                false,
                "RtlAdjustPrivilege(4294967295) failed: NTSTATUS=0xffffffff",
            ),
        ];

        for (priv_id, status, scribble_prev, via_debug, expected_msg) in failure_cases {
            let calls = RefCell::new(Vec::<AdjustCall>::new());
            let logs = RefCell::new(Vec::<String>::new());

            with_err_sink(
                |msg| logs.borrow_mut().push(msg),
                || {
                    with_mock_adjust(
                        |privilege, enable, current_thread, prev| {
                            let initial_prev = *prev;
                            calls.borrow_mut().push(AdjustCall {
                                privilege,
                                enable,
                                current_thread,
                                initial_prev,
                            });
                            *prev = scribble_prev;
                            status
                        },
                        || {
                            let guard = if via_debug {
                                PrivilegeGuard::debug()
                            } else {
                                PrivilegeGuard::acquire(priv_id)
                            };
                            assert!(!guard.is_acquired());
                            drop(guard);
                        },
                    );
                },
            );

            assert_eq!(
                *calls.borrow(),
                vec![AdjustCall {
                    privilege: priv_id,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }],
                "failed acquire must never invoke restore on Drop"
            );
            assert_eq!(*logs.borrow(), vec![expected_msg.to_owned()]);
        }
    }

    #[test]
    fn acquire_forwards_raw_prev_state_including_unchanged_zero_and_noncanonical_boolean_bytes() {
        // `None` leaves initialized `prev` (`0`) untouched; `Some(b)` writes `b` verbatim,
        // including noncanonical BOOLEAN bytes that must be forwarded unchanged to restore.
        let prev_cases: [(Option<u8>, u8); 8] = [
            (None, 0x00),
            (Some(0x00), 0x00),
            (Some(0x01), 0x01),
            (Some(0x02), 0x02),
            (Some(0x7F), 0x7F),
            (Some(0x80), 0x80),
            (Some(0xFE), 0xFE),
            (Some(0xFF), 0xFF),
        ];

        for (write_opt, expected_restore_enable) in prev_cases {
            let calls = RefCell::new(Vec::<AdjustCall>::new());
            let logs = RefCell::new(Vec::<String>::new());

            with_err_sink(
                |msg| logs.borrow_mut().push(msg),
                || {
                    with_mock_adjust(
                        |privilege, enable, current_thread, prev| {
                            let initial_prev = *prev;
                            let idx = calls.borrow().len();
                            calls.borrow_mut().push(AdjustCall {
                                privilege,
                                enable,
                                current_thread,
                                initial_prev,
                            });
                            if idx == 0 {
                                if let Some(b) = write_opt {
                                    *prev = b;
                                }
                            } else {
                                *prev = 0x5A;
                            }
                            0
                        },
                        || {
                            let guard = PrivilegeGuard::acquire(20);
                            assert!(guard.is_acquired());
                            drop(guard);
                        },
                    );
                },
            );

            assert_eq!(
                *calls.borrow(),
                vec![
                    AdjustCall {
                        privilege: 20,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    AdjustCall {
                        privilege: 20,
                        enable: expected_restore_enable,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                ]
            );
            assert!(logs.borrow().is_empty());
        }
    }

    #[test]
    fn drop_ignores_restore_failure_status_and_emits_no_diagnostic() {
        let restore_statuses: [i32; 5] = [
            0xC000_0061_u32 as i32,
            i32::MIN,
            -1_i32,
            0x0000_0106,
            i32::MAX,
        ];

        for restore_status in restore_statuses {
            let calls = RefCell::new(Vec::<AdjustCall>::new());
            let logs = RefCell::new(Vec::<String>::new());

            with_err_sink(
                |msg| logs.borrow_mut().push(msg),
                || {
                    with_mock_adjust(
                        |privilege, enable, current_thread, prev| {
                            let initial_prev = *prev;
                            let idx = calls.borrow().len();
                            calls.borrow_mut().push(AdjustCall {
                                privilege,
                                enable,
                                current_thread,
                                initial_prev,
                            });
                            if idx == 0 {
                                *prev = 0;
                                0
                            } else {
                                *prev = 0xEE;
                                restore_status
                            }
                        },
                        || {
                            let guard = PrivilegeGuard::debug();
                            assert!(guard.is_acquired());
                            drop(guard);
                        },
                    );
                },
            );

            assert_eq!(
                *calls.borrow(),
                vec![
                    AdjustCall {
                        privilege: 20,
                        enable: 1,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                    AdjustCall {
                        privilege: 20,
                        enable: 0,
                        current_thread: 0,
                        initial_prev: 0,
                    },
                ]
            );
            assert!(
                logs.borrow().is_empty(),
                "Drop restore must ignore status={restore_status:#x} and emit no log_err"
            );
        }
    }

    #[test]
    fn failure_diagnostic_zero_padding_lowercase_and_real_log_err_fallback() {
        // Directly pin 8-digit zero-padding and lowercase hex on small values that would
        // not expose a missing `:08` width under bit-31-set negative NTSTATUS values alone.
        let logs = RefCell::new(Vec::<String>::new());
        with_err_sink(
            |msg| logs.borrow_mut().push(msg),
            || {
                report_acquire_failure(0, 0);
                report_acquire_failure(20, 0x0000_0005);
                report_acquire_failure(20, 0x0000_00AB);
                report_acquire_failure(u32::MAX, 0xC000_0061_u32 as i32);
            },
        );
        assert_eq!(
            *logs.borrow(),
            vec![
                "RtlAdjustPrivilege(0) failed: NTSTATUS=0x00000000".to_owned(),
                "RtlAdjustPrivilege(20) failed: NTSTATUS=0x00000005".to_owned(),
                "RtlAdjustPrivilege(20) failed: NTSTATUS=0x000000ab".to_owned(),
                "RtlAdjustPrivilege(4294967295) failed: NTSTATUS=0xc0000061".to_owned(),
            ]
        );

        // Exercise the real `crate::util::log_err!` fallback path with no err sink
        // installed while still intercepting `RtlAdjustPrivilege` through the mock seam.
        // This verifies unacquired guard handling and adjust-call sequencing without
        // panicking; capturing real stdout/empty-stderr stream bytes remains a separate
        // native-process witness.
        assert!(
            !has_active_err_sink(),
            "fallback check requires no active err sink before invoking PrivilegeGuard::debug"
        );
        let calls = RefCell::new(Vec::<AdjustCall>::new());
        with_mock_adjust(
            |privilege, enable, current_thread, prev| {
                let initial_prev = *prev;
                calls.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                0xC000_0061_u32 as i32
            },
            || {
                assert!(
                    !has_active_err_sink(),
                    "err sink must remain empty when exercising the real log_err! fallback"
                );
                let guard = PrivilegeGuard::debug();
                assert!(!guard.is_acquired());
                drop(guard);
            },
        );
        assert!(
            !has_active_err_sink(),
            "err sink must remain empty after exercising the real log_err! fallback"
        );
        assert_eq!(
            *calls.borrow(),
            vec![AdjustCall {
                privilege: 20,
                enable: 1,
                current_thread: 0,
                initial_prev: 0,
            }]
        );
    }

    #[test]
    fn move_semantics_single_drop_nested_lifo_and_non_lifo_shared_token_limits() {
        fn pass_through(guard: PrivilegeGuard) -> PrivilegeGuard {
            guard
        }

        // 1. Move-only RAII: moving an acquired or unacquired guard never triggers Drop;
        //    Drop runs once at final owner destruction.
        let move_calls = RefCell::new(Vec::<AdjustCall>::new());
        let move_logs = RefCell::new(Vec::<String>::new());

        with_err_sink(
            |msg| move_logs.borrow_mut().push(msg),
            || {
                with_mock_adjust(
                    |privilege, enable, current_thread, prev| {
                        let initial_prev = *prev;
                        move_calls.borrow_mut().push(AdjustCall {
                            privilege,
                            enable,
                            current_thread,
                            initial_prev,
                        });
                        if privilege == 20 {
                            *prev = 0;
                            0
                        } else {
                            0xC000_0061_u32 as i32
                        }
                    },
                    || {
                        let g1 = PrivilegeGuard::acquire(20);
                        assert!(g1.is_acquired());
                        let g2 = g1;
                        assert!(g2.is_acquired());
                        assert_eq!(move_calls.borrow().len(), 1);
                        let g3 = pass_through(g2);
                        assert!(g3.is_acquired());
                        assert_eq!(move_calls.borrow().len(), 1);
                        drop(g3);
                        assert_eq!(move_calls.borrow().len(), 2);

                        let f1 = PrivilegeGuard::acquire(99);
                        assert!(!f1.is_acquired());
                        let f2 = pass_through(f1);
                        assert!(!f2.is_acquired());
                        drop(f2);
                        assert_eq!(move_calls.borrow().len(), 3);
                    },
                );
            },
        );
        assert_eq!(
            *move_calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 99,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
        assert_eq!(
            *move_logs.borrow(),
            vec!["RtlAdjustPrivilege(99) failed: NTSTATUS=0xc0000061".to_owned()]
        );

        // 2. Nested LIFO on a shared simulated process token restores the initial state.
        let token_state = Cell::new(0_u8);
        let lifo_calls = RefCell::new(Vec::<AdjustCall>::new());
        with_mock_adjust(
            |privilege, enable, current_thread, prev| {
                let initial_prev = *prev;
                lifo_calls.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                let old = token_state.replace(enable);
                *prev = old;
                0
            },
            || {
                let outer = PrivilegeGuard::debug();
                assert!(outer.is_acquired());
                assert_eq!(token_state.get(), 1);

                let inner = PrivilegeGuard::debug();
                assert!(inner.is_acquired());
                assert_eq!(token_state.get(), 1);

                drop(inner);
                assert_eq!(token_state.get(), 1);

                drop(outer);
                assert_eq!(token_state.get(), 0);
            },
        );
        assert_eq!(
            *lifo_calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );

        // 3. Documented non-LIFO and external-mutation limits on the shared process token:
        //    each guard restores the `prev_state` it observed at acquire time with no
        //    synthetic reference counting or thread-local token state.
        token_state.set(0);
        with_mock_adjust(
            |_privilege, enable, _current_thread, prev| {
                *prev = token_state.replace(enable);
                0
            },
            || {
                let outer = PrivilegeGuard::debug();
                let inner = PrivilegeGuard::debug();
                assert_eq!(token_state.get(), 1);

                // Non-LIFO drop: dropping outer first disables the privilege while inner is live.
                drop(outer);
                assert_eq!(token_state.get(), 0);
                // Dropping inner second restores its observed `prev = 1`, leaving it enabled.
                drop(inner);
                assert_eq!(token_state.get(), 1);

                // External mutation while holding a guard is overwritten by the saved `prev_state`.
                token_state.set(1);
                let g = PrivilegeGuard::debug();
                assert_eq!(token_state.get(), 1);
                // External code clears the shared process token privilege.
                token_state.set(0);
                drop(g);
                assert_eq!(token_state.get(), 1);
            },
        );

        // 4. Overlapping distinct privilege IDs each restore their own ID and saved state.
        let distinct_calls = RefCell::new(Vec::<AdjustCall>::new());
        with_mock_adjust(
            |privilege, enable, current_thread, prev| {
                let initial_prev = *prev;
                let idx = distinct_calls.borrow().len();
                distinct_calls.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                if idx == 0 {
                    *prev = 0;
                } else if idx == 1 {
                    *prev = 1;
                }
                0
            },
            || {
                let g_debug = PrivilegeGuard::acquire(20);
                let g_shutdown = PrivilegeGuard::acquire(19);
                assert!(g_debug.is_acquired());
                assert!(g_shutdown.is_acquired());
                drop(g_shutdown);
                drop(g_debug);
            },
        );
        assert_eq!(
            *distinct_calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 19,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 19,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
    }

    #[test]
    fn panic_unwind_restores_acquired_guards_in_lifo_order_and_skips_failed_guards() {
        #[derive(Debug, PartialEq, Eq)]
        enum Event {
            Adjust {
                privilege: u32,
                enable: u8,
                current_thread: u8,
                initial_prev: u8,
            },
            ErrLog(String),
        }

        // Shared local `RefCell` across coexisting adjust callback, err-sink callback,
        // and test body; each borrow ends strictly within its single push statement.
        let events = RefCell::new(Vec::<Event>::new());

        let unwind_res = catch_unwind(AssertUnwindSafe(|| {
            with_err_sink(
                |msg| events.borrow_mut().push(Event::ErrLog(msg)),
                || {
                    with_mock_adjust(
                        |privilege, enable, current_thread, prev| {
                            let initial_prev = *prev;
                            events.borrow_mut().push(Event::Adjust {
                                privilege,
                                enable,
                                current_thread,
                                initial_prev,
                            });
                            match (privilege, enable) {
                                (20, 1) => {
                                    *prev = 0;
                                    0
                                }
                                (17, 1) => {
                                    *prev = 1;
                                    0xC000_0061_u32 as i32
                                }
                                (19, 1) => {
                                    *prev = 1;
                                    0
                                }
                                _ => 0,
                            }
                        },
                        || {
                            let g_first = PrivilegeGuard::acquire(20);
                            let g_failed = PrivilegeGuard::acquire(17);
                            let g_second = PrivilegeGuard::acquire(19);
                            assert!(g_first.is_acquired());
                            assert!(!g_failed.is_acquired());
                            assert!(g_second.is_acquired());
                            panic!("simulated panic while holding privilege guards");
                        },
                    );
                },
            );
        }));

        let err = unwind_res.expect_err("body panic must unwind");
        assert_eq!(
            panic_payload_str(err.as_ref()),
            Some("simulated panic while holding privilege guards")
        );

        assert_eq!(
            *events.borrow(),
            vec![
                Event::Adjust {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                Event::Adjust {
                    privilege: 17,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                Event::ErrLog("RtlAdjustPrivilege(17) failed: NTSTATUS=0xc0000061".to_owned()),
                Event::Adjust {
                    privilege: 19,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                Event::Adjust {
                    privilege: 19,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                Event::Adjust {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
    }

    #[test]
    fn mock_seam_fail_closed_nesting_unwind_escape_and_thread_isolation() {
        // 1. Fail closed when no mock adjust handler is installed.
        let unguarded_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("unguarded PrivilegeGuard::debug must fail closed");
        assert_eq!(
            panic_payload_str(unguarded_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 2. Nested `with_mock_adjust` and `with_err_sink`: normal return, inner body panic,
        //    inner adjust-handler panic (on acquire and on normal Drop), inner err-sink panic,
        //    and returning an acquired guard from an inner scope to an outer scope.
        let events = RefCell::new(Vec::<(&'static str, u32, u8)>::new());
        let outer_logs = RefCell::new(Vec::<String>::new());

        with_err_sink(
            |msg| outer_logs.borrow_mut().push(msg),
            || {
                with_mock_adjust(
                    |privilege, enable, _cur, prev| {
                        events.borrow_mut().push(("outer", privilege, enable));
                        if enable == 1 && privilege == 20 {
                            *prev = 0;
                            0
                        } else if enable == 1 && privilege == 77 {
                            0xC000_0022_u32 as i32
                        } else {
                            0
                        }
                    },
                    || {
                        {
                            let g = PrivilegeGuard::debug();
                            assert!(g.is_acquired());
                        }

                        // Nested normal return restores outer adjust and err sink.
                        let inner_logs = RefCell::new(Vec::<String>::new());
                        with_err_sink(
                            |msg| inner_logs.borrow_mut().push(msg),
                            || {
                                with_mock_adjust(
                                    |privilege, enable, _cur, _prev| {
                                        events.borrow_mut().push(("inner-ok", privilege, enable));
                                        0xC000_0061_u32 as i32
                                    },
                                    || {
                                        let g = PrivilegeGuard::acquire(33);
                                        assert!(!g.is_acquired());
                                    },
                                );
                            },
                        );
                        assert_eq!(
                            *inner_logs.borrow(),
                            vec!["RtlAdjustPrivilege(33) failed: NTSTATUS=0xc0000061".to_owned()]
                        );

                        // Outer sink and adjust handler are active again.
                        let g_fail = PrivilegeGuard::acquire(77);
                        assert!(!g_fail.is_acquired());

                        // Returning an acquired guard from an inner mock scope drops it under
                        // the restored outer mock after `with_mock_adjust` returns (handler
                        // reset-before-context-drop ordering is verified separately via
                        // `AdjustDropObserver`).
                        let moved_out = with_mock_adjust(
                            |privilege, enable, _cur, prev| {
                                events
                                    .borrow_mut()
                                    .push(("inner-return", privilege, enable));
                                *prev = 0xFE;
                                0
                            },
                            || PrivilegeGuard::acquire(44),
                        );
                        assert!(moved_out.is_acquired());
                        drop(moved_out);

                        // Inner body panic restores outer adjust handler.
                        let inner_body_err = catch_unwind(AssertUnwindSafe(|| {
                            with_mock_adjust(
                                |privilege, enable, _cur, prev| {
                                    events.borrow_mut().push(("inner-body", privilege, enable));
                                    *prev = 0;
                                    0
                                },
                                || {
                                    let _g = PrivilegeGuard::acquire(55);
                                    panic!("simulated inner body panic");
                                },
                            );
                        }))
                        .expect_err("inner body panic must unwind");
                        assert_eq!(
                            panic_payload_str(inner_body_err.as_ref()),
                            Some("simulated inner body panic")
                        );

                        // Inner adjust-handler panic on acquire restores outer handler.
                        let inner_acquire_panic = catch_unwind(AssertUnwindSafe(|| {
                            with_mock_adjust(
                                |privilege, enable, _cur, _prev| {
                                    events.borrow_mut().push((
                                        "inner-acq-panic",
                                        privilege,
                                        enable,
                                    ));
                                    panic!("simulated inner acquire handler panic");
                                },
                                || {
                                    let _ = PrivilegeGuard::acquire(56);
                                },
                            );
                        }))
                        .expect_err("inner acquire handler panic must unwind");
                        assert_eq!(
                            panic_payload_str(inner_acquire_panic.as_ref()),
                            Some("simulated inner acquire handler panic")
                        );

                        // Inner adjust-handler panic on normal Drop restores outer handler.
                        let drop_panic_step = Cell::new(0_u8);
                        let inner_drop_panic = catch_unwind(AssertUnwindSafe(|| {
                            with_mock_adjust(
                                |privilege, enable, _cur, prev| {
                                    events.borrow_mut().push((
                                        "inner-drop-panic",
                                        privilege,
                                        enable,
                                    ));
                                    let s = drop_panic_step.get();
                                    drop_panic_step.set(s + 1);
                                    if s == 0 {
                                        *prev = 0;
                                        0
                                    } else {
                                        panic!("simulated inner drop handler panic");
                                    }
                                },
                                || {
                                    let g = PrivilegeGuard::acquire(57);
                                    assert!(g.is_acquired());
                                    drop(g);
                                },
                            );
                        }))
                        .expect_err("inner drop handler panic must unwind");
                        assert_eq!(
                            panic_payload_str(inner_drop_panic.as_ref()),
                            Some("simulated inner drop handler panic")
                        );

                        // Inner err-sink panic restores outer err sink and outer adjust handler.
                        let inner_sink_panic = catch_unwind(AssertUnwindSafe(|| {
                            with_err_sink(
                                |_msg| panic!("simulated inner err sink panic"),
                                || {
                                    let _ = PrivilegeGuard::acquire(77);
                                },
                            );
                        }))
                        .expect_err("inner err sink panic must unwind");
                        assert_eq!(
                            panic_payload_str(inner_sink_panic.as_ref()),
                            Some("simulated inner err sink panic")
                        );

                        // Outer handlers remain intact after every nested unwind.
                        let g_final = PrivilegeGuard::acquire(77);
                        assert!(!g_final.is_acquired());
                    },
                );
            },
        );

        assert_eq!(
            *events.borrow(),
            vec![
                ("outer", 20, 1),
                ("outer", 20, 0),
                ("inner-ok", 33, 1),
                ("outer", 77, 1),
                ("inner-return", 44, 1),
                ("outer", 44, 0xFE),
                ("inner-body", 55, 1),
                ("inner-body", 55, 0),
                ("inner-acq-panic", 56, 1),
                ("inner-drop-panic", 57, 1),
                ("inner-drop-panic", 57, 0),
                ("outer", 77, 1),
                ("outer", 77, 1),
            ]
        );
        assert_eq!(
            *outer_logs.borrow(),
            vec![
                "RtlAdjustPrivilege(77) failed: NTSTATUS=0xc0000022".to_owned(),
                "RtlAdjustPrivilege(77) failed: NTSTATUS=0xc0000022".to_owned(),
            ]
        );

        // 3. Outermost unwinds restore fail-closed `None`.
        let outer_body_err = catch_unwind(|| {
            with_mock_adjust(
                |_p, _e, _c, prev| {
                    *prev = 0;
                    0
                },
                || {
                    let g = PrivilegeGuard::debug();
                    assert!(g.is_acquired());
                    panic!("simulated outermost body panic");
                },
            );
        })
        .expect_err("outermost body panic must unwind");
        assert_eq!(
            panic_payload_str(outer_body_err.as_ref()),
            Some("simulated outermost body panic")
        );
        let post_outer_body = catch_unwind(PrivilegeGuard::debug)
            .expect_err("dispatch after outermost body unwind must fail closed");
        assert_eq!(
            panic_payload_str(post_outer_body.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        let outer_handler_err = catch_unwind(|| {
            with_mock_adjust(
                |_p, _e, _c, _prev| panic!("simulated outermost handler panic"),
                || {
                    let _ = PrivilegeGuard::debug();
                },
            );
        })
        .expect_err("outermost handler panic must unwind");
        assert_eq!(
            panic_payload_str(outer_handler_err.as_ref()),
            Some("simulated outermost handler panic")
        );
        let post_outer_handler = catch_unwind(PrivilegeGuard::debug)
            .expect_err("dispatch after outermost handler unwind must fail closed");
        assert_eq!(
            panic_payload_str(post_outer_handler.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 4. Mock lifetime on escaped guards:
        //    - Acquired guard escaping outermost mock fails closed on Drop (no UAF, no NTDLL).
        //    - Unacquired guard escaping outermost mock drops silently with no dispatch.
        let escaped_acquired = with_mock_adjust(
            |_p, _e, _c, prev| {
                *prev = 0;
                0
            },
            PrivilegeGuard::debug,
        );
        assert!(escaped_acquired.is_acquired());
        let escaped_drop_err = catch_unwind(AssertUnwindSafe(move || drop(escaped_acquired)))
            .expect_err("dropping an acquired guard outside any mock must fail closed");
        assert_eq!(
            panic_payload_str(escaped_drop_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        let escaped_unacquired = with_err_sink(
            |_msg| {},
            || {
                with_mock_adjust(
                    |_p, _e, _c, _prev| 0xC000_0061_u32 as i32,
                    PrivilegeGuard::debug,
                )
            },
        );
        assert!(!escaped_unacquired.is_acquired());
        drop(escaped_unacquired);

        // 5. Concurrent thread-local isolation of the test mock seam (for parallel test
        //    execution only; real Windows `RtlAdjustPrivilege(..., 0, ...)` is process-scoped).
        const CONCURRENT_TIMEOUT: Duration = Duration::from_secs(5);
        let installed_gate = BoundedRendezvous::new(3);
        let done_gate = BoundedRendezvous::new(3);

        let (res_a, res_b, res_c) = std::thread::scope(|s| {
            let mut spawn_installed_guard = RendezvousAbortGuard::new(&installed_gate);
            let mut spawn_done_guard = RendezvousAbortGuard::new(&done_gate);

            let ha = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                let seen = RefCell::new(Vec::<(u32, u8)>::new());

                with_mock_adjust(
                    |privilege, enable, _cur, prev| {
                        seen.borrow_mut().push((privilege, enable));
                        *prev = 0;
                        0
                    },
                    || {
                        installed_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread A installed_gate");
                        g_installed.disarm();

                        assert!(
                            !has_active_err_sink(),
                            "thread A must observe no active err sink while peers overlap"
                        );
                        let g = PrivilegeGuard::debug();
                        assert!(g.is_acquired());
                        drop(g);

                        done_gate
                            .arrive_and_wait(CONCURRENT_TIMEOUT)
                            .expect("thread A done_gate");
                        g_done.disarm();
                    },
                );

                assert!(
                    !has_active_adjust(),
                    "thread A post-exit adjust handler must be None"
                );
                assert!(
                    !has_active_err_sink(),
                    "thread A post-exit err sink must be None"
                );
                let post_err = catch_unwind(PrivilegeGuard::debug)
                    .expect_err("thread A post-exit dispatch must fail closed");
                assert_eq!(
                    panic_payload_str(post_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                seen.into_inner()
            });

            let hb = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                let seen = RefCell::new(Vec::<(u32, u8)>::new());
                let logs = RefCell::new(Vec::<String>::new());

                with_err_sink(
                    |msg| logs.borrow_mut().push(msg),
                    || {
                        with_mock_adjust(
                            |privilege, enable, _cur, _prev| {
                                seen.borrow_mut().push((privilege, enable));
                                0xC000_0022_u32 as i32
                            },
                            || {
                                assert!(has_active_err_sink());
                                assert!(has_active_adjust());
                                installed_gate
                                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                                    .expect("thread B installed_gate");
                                g_installed.disarm();

                                let g = PrivilegeGuard::acquire(7);
                                assert!(!g.is_acquired());
                                drop(g);

                                done_gate
                                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                                    .expect("thread B done_gate");
                                g_done.disarm();
                            },
                        );
                    },
                );

                assert!(
                    !has_active_err_sink(),
                    "thread B post-exit err sink must be None"
                );
                assert!(
                    !has_active_adjust(),
                    "thread B post-exit adjust handler must be None"
                );
                let post_err = catch_unwind(PrivilegeGuard::debug)
                    .expect_err("thread B post-exit dispatch must fail closed");
                assert_eq!(
                    panic_payload_str(post_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                (seen.into_inner(), logs.into_inner())
            });

            let hc = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);

                installed_gate
                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                    .expect("thread C installed_gate");
                g_installed.disarm();

                assert!(
                    !has_active_err_sink(),
                    "unconfigured thread C must observe no active err sink while peers overlap"
                );
                assert!(
                    !has_active_adjust(),
                    "unconfigured thread C must observe no active adjust handler while peers overlap"
                );
                let unconfigured_err = catch_unwind(PrivilegeGuard::debug)
                    .expect_err("unconfigured thread C must fail closed");
                assert_eq!(
                    panic_payload_str(unconfigured_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );

                done_gate
                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                    .expect("thread C done_gate");
                g_done.disarm();
            });

            let joined = (ha.join(), hb.join(), hc.join());
            spawn_installed_guard.disarm();
            spawn_done_guard.disarm();
            joined
        });

        let seen_a = res_a.expect("thread A panicked");
        let (seen_b, logs_b) = res_b.expect("thread B panicked");
        res_c.expect("thread C panicked");

        assert_eq!(seen_a, vec![(20, 1), (20, 0)]);
        assert_eq!(seen_b, vec![(7, 1)]);
        assert_eq!(
            logs_b,
            vec!["RtlAdjustPrivilege(7) failed: NTSTATUS=0xc0000022".to_owned()]
        );

        assert!(
            !has_active_err_sink(),
            "main thread err sink must remain None"
        );
        assert!(
            !has_active_adjust(),
            "main thread adjust handler must remain None"
        );
        let main_post_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("main thread dispatch must remain fail-closed");
        assert_eq!(
            panic_payload_str(main_post_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
    }

    #[test]
    fn concurrent_distinct_err_sinks_are_thread_isolated() {
        // Bounded two-thread phase proving two distinct, simultaneously live `with_err_sink`
        // callbacks receive only their own thread's failure diagnostics for distinct
        // privilege IDs and NTSTATUS codes while both seams are active concurrently.
        // Note: this isolates the test seam only; real `RtlAdjustPrivilege(..., 0, ...)`
        // mutates the shared process token.
        assert!(
            !has_active_err_sink(),
            "main thread must start with no active err sink"
        );
        let main_pre_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("main thread must start with fail-closed adjust dispatch");
        assert_eq!(
            panic_payload_str(main_pre_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        const CONCURRENT_TIMEOUT: Duration = Duration::from_secs(5);
        let installed_gate = BoundedRendezvous::new(2);
        let done_gate = BoundedRendezvous::new(2);

        let (res_1, res_2) = std::thread::scope(|s| {
            let mut spawn_installed_guard = RendezvousAbortGuard::new(&installed_gate);
            let mut spawn_done_guard = RendezvousAbortGuard::new(&done_gate);

            let h1 = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                assert!(
                    !has_active_err_sink(),
                    "thread 1 must start with no active err sink"
                );

                let calls = RefCell::new(Vec::<AdjustCall>::new());
                let logs = RefCell::new(Vec::<(&'static str, String)>::new());

                with_err_sink(
                    |msg| logs.borrow_mut().push(("sink-1", msg)),
                    || {
                        with_mock_adjust(
                            |privilege, enable, current_thread, prev| {
                                let initial_prev = *prev;
                                calls.borrow_mut().push(AdjustCall {
                                    privilege,
                                    enable,
                                    current_thread,
                                    initial_prev,
                                });
                                *prev = 0xAA;
                                0xC000_0061_u32 as i32
                            },
                            || {
                                assert!(has_active_err_sink());
                                installed_gate
                                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                                    .expect("thread 1 installed_gate");
                                g_installed.disarm();

                                let guard = PrivilegeGuard::acquire(20);
                                assert!(!guard.is_acquired());
                                drop(guard);

                                done_gate
                                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                                    .expect("thread 1 done_gate");
                                g_done.disarm();
                            },
                        );
                    },
                );

                assert!(
                    !has_active_err_sink(),
                    "thread 1 post-exit err sink must be None"
                );
                let post_err = catch_unwind(PrivilegeGuard::debug)
                    .expect_err("thread 1 post-exit dispatch must fail closed");
                assert_eq!(
                    panic_payload_str(post_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                (calls.into_inner(), logs.into_inner())
            });

            let h2 = s.spawn(|| {
                let mut g_installed = RendezvousAbortGuard::new(&installed_gate);
                let mut g_done = RendezvousAbortGuard::new(&done_gate);
                assert!(
                    !has_active_err_sink(),
                    "thread 2 must start with no active err sink"
                );

                let calls = RefCell::new(Vec::<AdjustCall>::new());
                let logs = RefCell::new(Vec::<(&'static str, String)>::new());

                with_err_sink(
                    |msg| logs.borrow_mut().push(("sink-2", msg)),
                    || {
                        with_mock_adjust(
                            |privilege, enable, current_thread, prev| {
                                let initial_prev = *prev;
                                calls.borrow_mut().push(AdjustCall {
                                    privilege,
                                    enable,
                                    current_thread,
                                    initial_prev,
                                });
                                *prev = 0x55;
                                0xC000_0022_u32 as i32
                            },
                            || {
                                assert!(has_active_err_sink());
                                installed_gate
                                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                                    .expect("thread 2 installed_gate");
                                g_installed.disarm();

                                let guard = PrivilegeGuard::acquire(19);
                                assert!(!guard.is_acquired());
                                drop(guard);

                                done_gate
                                    .arrive_and_wait(CONCURRENT_TIMEOUT)
                                    .expect("thread 2 done_gate");
                                g_done.disarm();
                            },
                        );
                    },
                );

                assert!(
                    !has_active_err_sink(),
                    "thread 2 post-exit err sink must be None"
                );
                let post_err = catch_unwind(PrivilegeGuard::debug)
                    .expect_err("thread 2 post-exit dispatch must fail closed");
                assert_eq!(
                    panic_payload_str(post_err.as_ref()),
                    Some(EXPECTED_NO_MOCK_PANIC)
                );
                (calls.into_inner(), logs.into_inner())
            });

            let joined = (h1.join(), h2.join());
            spawn_installed_guard.disarm();
            spawn_done_guard.disarm();
            joined
        });

        let (calls_1, logs_1) = res_1.expect("thread 1 panicked");
        let (calls_2, logs_2) = res_2.expect("thread 2 panicked");

        assert_eq!(
            calls_1,
            vec![AdjustCall {
                privilege: 20,
                enable: 1,
                current_thread: 0,
                initial_prev: 0,
            }]
        );
        assert_eq!(
            logs_1,
            vec![(
                "sink-1",
                "RtlAdjustPrivilege(20) failed: NTSTATUS=0xc0000061".to_owned(),
            )]
        );

        assert_eq!(
            calls_2,
            vec![AdjustCall {
                privilege: 19,
                enable: 1,
                current_thread: 0,
                initial_prev: 0,
            }]
        );
        assert_eq!(
            logs_2,
            vec![(
                "sink-2",
                "RtlAdjustPrivilege(19) failed: NTSTATUS=0xc0000022".to_owned(),
            )]
        );

        assert!(
            !has_active_err_sink(),
            "main thread err sink must remain None"
        );
        let main_post_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("main thread dispatch must remain fail-closed");
        assert_eq!(
            panic_payload_str(main_post_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
    }

    #[test]
    fn outermost_err_sink_unwinds_restore_empty_slot_on_body_and_sink_panic() {
        struct SinkDropObserver<'a> {
            dropped: &'a Cell<bool>,
            saw_sink_active_on_drop: &'a Cell<bool>,
        }

        impl Drop for SinkDropObserver<'_> {
            fn drop(&mut self) {
                self.saw_sink_active_on_drop.set(has_active_err_sink());
                self.dropped.set(true);
            }
        }

        assert!(
            !has_active_err_sink(),
            "test must start with no active err sink"
        );

        // 1. Positive control: outermost `with_err_sink` is observed active inside its body,
        //    clears `ACTIVE_ERR_SINK` to `None` before dropping its sink closure, and leaves
        //    the slot empty on normal return.
        let ok_logs = RefCell::new(Vec::<String>::new());
        let ok_dropped = Cell::new(false);
        let ok_saw_active_on_drop = Cell::new(true);
        {
            let logs_ref = &ok_logs;
            let observer = SinkDropObserver {
                dropped: &ok_dropped,
                saw_sink_active_on_drop: &ok_saw_active_on_drop,
            };
            with_err_sink(
                move |msg| {
                    let _ = &observer;
                    logs_ref.borrow_mut().push(msg);
                },
                || {
                    assert!(has_active_err_sink());
                    with_mock_adjust(
                        |_p, _e, _c, _prev| 0xC000_0022_u32 as i32,
                        || {
                            let g = PrivilegeGuard::acquire(7);
                            assert!(!g.is_acquired());
                            drop(g);
                        },
                    );
                    assert!(has_active_err_sink());
                },
            );
        }
        assert!(ok_dropped.get());
        assert!(
            !ok_saw_active_on_drop.get(),
            "ErrSinkResetGuard must clear ACTIVE_ERR_SINK to None before sink drops"
        );
        assert!(
            !has_active_err_sink(),
            "outermost with_err_sink normal return must restore ACTIVE_ERR_SINK to None"
        );
        assert_eq!(
            *ok_logs.borrow(),
            vec!["RtlAdjustPrivilege(7) failed: NTSTATUS=0xc0000022".to_owned()]
        );

        // 2. Outermost `with_err_sink` body panic must unwind with exact payload and restore
        //    `ACTIVE_ERR_SINK` to `None` before the sink closure drops.
        let body_panic_logs = RefCell::new(Vec::<String>::new());
        let body_panic_dropped = Cell::new(false);
        let body_panic_saw_active_on_drop = Cell::new(true);
        let body_err = catch_unwind(AssertUnwindSafe(|| {
            let logs_ref = &body_panic_logs;
            let observer = SinkDropObserver {
                dropped: &body_panic_dropped,
                saw_sink_active_on_drop: &body_panic_saw_active_on_drop,
            };
            with_err_sink(
                move |msg| {
                    let _ = &observer;
                    logs_ref.borrow_mut().push(msg);
                },
                || {
                    assert!(has_active_err_sink());
                    with_mock_adjust(
                        |_p, _e, _c, _prev| 0xC000_0022_u32 as i32,
                        || {
                            let g = PrivilegeGuard::acquire(11);
                            assert!(!g.is_acquired());
                            drop(g);
                            assert!(has_active_err_sink());
                            panic!("simulated outermost err sink body panic");
                        },
                    );
                },
            );
        }))
        .expect_err("outermost err sink body panic must unwind");
        assert_eq!(
            panic_payload_str(body_err.as_ref()),
            Some("simulated outermost err sink body panic")
        );
        assert!(body_panic_dropped.get());
        assert!(
            !body_panic_saw_active_on_drop.get(),
            "ErrSinkResetGuard must clear ACTIVE_ERR_SINK to None before sink drops on body unwind"
        );
        assert!(
            !has_active_err_sink(),
            "outermost err sink body panic must restore ACTIVE_ERR_SINK to None"
        );
        assert_eq!(
            *body_panic_logs.borrow(),
            vec!["RtlAdjustPrivilege(11) failed: NTSTATUS=0xc0000022".to_owned()]
        );
        let post_body_adjust_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must be fail-closed after outermost err sink body panic");
        assert_eq!(
            panic_payload_str(post_body_adjust_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 3. Outermost `with_err_sink` sink-callback panic must unwind with exact payload and
        //    restore `ACTIVE_ERR_SINK` to `None` before the sink closure drops.
        let sink_panic_logs = RefCell::new(Vec::<String>::new());
        let sink_panic_dropped = Cell::new(false);
        let sink_panic_saw_active_on_drop = Cell::new(true);
        let sink_err = catch_unwind(AssertUnwindSafe(|| {
            let logs_ref = &sink_panic_logs;
            let observer = SinkDropObserver {
                dropped: &sink_panic_dropped,
                saw_sink_active_on_drop: &sink_panic_saw_active_on_drop,
            };
            with_err_sink(
                move |msg| {
                    let _ = &observer;
                    assert!(has_active_err_sink());
                    logs_ref.borrow_mut().push(msg);
                    panic!("simulated outermost err sink callback panic");
                },
                || {
                    assert!(has_active_err_sink());
                    with_mock_adjust(
                        |_p, _e, _c, _prev| 0xC000_0061_u32 as i32,
                        || {
                            let _ = PrivilegeGuard::acquire(20);
                            unreachable!("err sink callback panic must unwind");
                        },
                    );
                },
            );
        }))
        .expect_err("outermost err sink callback panic must unwind");
        assert_eq!(
            panic_payload_str(sink_err.as_ref()),
            Some("simulated outermost err sink callback panic")
        );
        assert!(sink_panic_dropped.get());
        assert!(
            !sink_panic_saw_active_on_drop.get(),
            "ErrSinkResetGuard must clear ACTIVE_ERR_SINK to None before sink drops on sink panic"
        );
        assert!(
            !has_active_err_sink(),
            "outermost err sink callback panic must restore ACTIVE_ERR_SINK to None"
        );
        assert_eq!(
            *sink_panic_logs.borrow(),
            vec!["RtlAdjustPrivilege(20) failed: NTSTATUS=0xc0000061".to_owned()]
        );
        let post_sink_adjust_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must be fail-closed after outermost err sink callback panic");
        assert_eq!(
            panic_payload_str(post_sink_adjust_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 4. Subsequent fresh `with_err_sink` works cleanly without touching either dropped sink.
        let fresh_logs = RefCell::new(Vec::<String>::new());
        with_err_sink(
            |msg| fresh_logs.borrow_mut().push(msg),
            || {
                assert!(has_active_err_sink());
                with_mock_adjust(
                    |_p, _e, _c, _prev| 0xC000_00AB_u32 as i32,
                    || {
                        let g = PrivilegeGuard::acquire(17);
                        assert!(!g.is_acquired());
                        drop(g);
                    },
                );
            },
        );
        assert!(!has_active_err_sink());
        assert_eq!(
            *fresh_logs.borrow(),
            vec!["RtlAdjustPrivilege(17) failed: NTSTATUS=0xc00000ab".to_owned()]
        );
        assert_eq!(body_panic_logs.borrow().len(), 1);
        assert_eq!(sink_panic_logs.borrow().len(), 1);
    }

    #[test]
    fn mock_seam_supports_bounded_reentry_from_adjust_and_err_sink_callbacks() {
        #[derive(Debug, PartialEq, Eq)]
        enum ReentryEvent {
            Adjust(&'static str, u32, u8),
            ErrSink(&'static str, String),
            Marker(&'static str),
        }

        // 1. Bounded reentry from an active `with_mock_adjust` callback:
        //    direct reentry into the same handler, nested `with_mock_adjust` (normal return
        //    and caught panic unwind), restored outer handler verification, and outer continuation.
        let adjust_events = RefCell::new(Vec::<ReentryEvent>::new());
        let adjust_reentered = Cell::new(false);

        with_mock_adjust(
            |privilege, enable, _cur, prev| {
                adjust_events
                    .borrow_mut()
                    .push(ReentryEvent::Adjust("outer", privilege, enable));
                if privilege == 30 && enable == 1 && !adjust_reentered.replace(true) {
                    // Direct bounded reentry into the same active outer adjust callback.
                    let direct = PrivilegeGuard::acquire(31);
                    assert!(direct.is_acquired());
                    drop(direct);

                    // Nested adjust handler with normal return restores the outer handler.
                    with_mock_adjust(
                        |p, e, _c, nested_prev| {
                            adjust_events.borrow_mut().push(ReentryEvent::Adjust(
                                "nested-ok",
                                p,
                                e,
                            ));
                            if e == 1 {
                                *nested_prev = 0x22;
                            }
                            0
                        },
                        || {
                            let nested = PrivilegeGuard::acquire(32);
                            assert!(nested.is_acquired());
                            drop(nested);
                        },
                    );

                    // Nested adjust handler panic restores the outer handler on unwind.
                    let nested_err = catch_unwind(AssertUnwindSafe(|| {
                        with_mock_adjust(
                            |p, e, _c, _nested_prev| {
                                adjust_events.borrow_mut().push(ReentryEvent::Adjust(
                                    "nested-panic",
                                    p,
                                    e,
                                ));
                                panic!("simulated nested adjust reentry panic");
                            },
                            || {
                                let _ = PrivilegeGuard::acquire(33);
                                unreachable!("nested adjust callback panic must unwind");
                            },
                        );
                    }))
                    .expect_err("nested adjust reentry panic must unwind");
                    assert_eq!(
                        panic_payload_str(nested_err.as_ref()),
                        Some("simulated nested adjust reentry panic")
                    );

                    // Outer handler is restored while still inside the original outer callback.
                    let post_nested = PrivilegeGuard::acquire(34);
                    assert!(post_nested.is_acquired());
                    drop(post_nested);

                    adjust_events
                        .borrow_mut()
                        .push(ReentryEvent::Marker("outer-adjust-resume"));
                    *prev = 0;
                    0
                } else {
                    if enable == 1 {
                        match privilege {
                            31 => *prev = 0x11,
                            34 => *prev = 0x44,
                            35 => *prev = 0x55,
                            _ => {}
                        }
                    }
                    0
                }
            },
            || {
                let outer = PrivilegeGuard::acquire(30);
                assert!(outer.is_acquired());

                // Outer continuation after returning from the reentrant callback.
                let cont = PrivilegeGuard::acquire(35);
                assert!(cont.is_acquired());
                drop(cont);
                drop(outer);
            },
        );

        let post_adjust_reentry_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after adjust reentry test");
        assert_eq!(
            panic_payload_str(post_adjust_reentry_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
        assert_eq!(
            *adjust_events.borrow(),
            vec![
                ReentryEvent::Adjust("outer", 30, 1),
                ReentryEvent::Adjust("outer", 31, 1),
                ReentryEvent::Adjust("outer", 31, 0x11),
                ReentryEvent::Adjust("nested-ok", 32, 1),
                ReentryEvent::Adjust("nested-ok", 32, 0x22),
                ReentryEvent::Adjust("nested-panic", 33, 1),
                ReentryEvent::Adjust("outer", 34, 1),
                ReentryEvent::Adjust("outer", 34, 0x44),
                ReentryEvent::Marker("outer-adjust-resume"),
                ReentryEvent::Adjust("outer", 35, 1),
                ReentryEvent::Adjust("outer", 35, 0x55),
                ReentryEvent::Adjust("outer", 30, 0),
            ]
        );

        // 2. Bounded reentry from an active `with_err_sink` callback:
        //    direct reentry into the same sink, nested `with_err_sink` (normal return and
        //    caught panic unwind), restored outer sink verification, adjust invocation from
        //    the sink, and outer continuation.
        let sink_events = RefCell::new(Vec::<ReentryEvent>::new());
        let sink_reentered = Cell::new(false);

        with_err_sink(
            |msg| {
                sink_events
                    .borrow_mut()
                    .push(ReentryEvent::ErrSink("outer", msg));
                if !sink_reentered.replace(true) {
                    // Direct bounded reentry into the same active outer err sink.
                    let direct_fail = PrivilegeGuard::acquire(41);
                    assert!(!direct_fail.is_acquired());
                    drop(direct_fail);

                    // Nested err sink with normal return restores the outer err sink.
                    with_err_sink(
                        |nested_msg| {
                            sink_events
                                .borrow_mut()
                                .push(ReentryEvent::ErrSink("nested-ok", nested_msg));
                        },
                        || {
                            let nested_fail = PrivilegeGuard::acquire(42);
                            assert!(!nested_fail.is_acquired());
                            drop(nested_fail);
                        },
                    );

                    // Nested err sink callback panic restores the outer err sink on unwind.
                    let nested_sink_err = catch_unwind(AssertUnwindSafe(|| {
                        with_err_sink(
                            |nested_msg| {
                                sink_events
                                    .borrow_mut()
                                    .push(ReentryEvent::ErrSink("nested-panic", nested_msg));
                                panic!("simulated nested err sink reentry panic");
                            },
                            || {
                                let _ = PrivilegeGuard::acquire(43);
                                unreachable!("nested err sink callback panic must unwind");
                            },
                        );
                    }))
                    .expect_err("nested err sink reentry panic must unwind");
                    assert_eq!(
                        panic_payload_str(nested_sink_err.as_ref()),
                        Some("simulated nested err sink reentry panic")
                    );

                    // Outer err sink is restored while still inside the original outer sink.
                    let post_nested_fail = PrivilegeGuard::acquire(44);
                    assert!(!post_nested_fail.is_acquired());
                    drop(post_nested_fail);

                    // Active adjust handler also works for a succeeding guard inside err sink.
                    let ok_inside_sink = PrivilegeGuard::acquire(45);
                    assert!(ok_inside_sink.is_acquired());
                    drop(ok_inside_sink);

                    sink_events
                        .borrow_mut()
                        .push(ReentryEvent::Marker("outer-sink-resume"));
                }
            },
            || {
                with_mock_adjust(
                    |privilege, enable, _cur, prev| {
                        sink_events
                            .borrow_mut()
                            .push(ReentryEvent::Adjust("outer", privilege, enable));
                        match (privilege, enable) {
                            (40, 1) => 0xC000_0061_u32 as i32,
                            (41, 1) => 0xC000_0022_u32 as i32,
                            (42, 1) => 0xC000_00AB_u32 as i32,
                            (43, 1) => 0x8000_0001_u32 as i32,
                            (44, 1) => 0xC000_0005_u32 as i32,
                            (45, 1) => {
                                *prev = 0x45;
                                0
                            }
                            (46, 1) => 0xDEAD_BEEF_u32 as i32,
                            _ => 0,
                        }
                    },
                    || {
                        let outer_fail = PrivilegeGuard::acquire(40);
                        assert!(!outer_fail.is_acquired());
                        drop(outer_fail);

                        // Outer continuation after returning from the reentrant err sink.
                        let cont_fail = PrivilegeGuard::acquire(46);
                        assert!(!cont_fail.is_acquired());
                        drop(cont_fail);
                    },
                );
            },
        );

        assert!(
            !has_active_err_sink(),
            "err sink seam must be None after err sink reentry test"
        );
        let post_sink_reentry_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after err sink reentry test");
        assert_eq!(
            panic_payload_str(post_sink_reentry_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
        assert_eq!(
            *sink_events.borrow(),
            vec![
                ReentryEvent::Adjust("outer", 40, 1),
                ReentryEvent::ErrSink(
                    "outer",
                    "RtlAdjustPrivilege(40) failed: NTSTATUS=0xc0000061".to_owned(),
                ),
                ReentryEvent::Adjust("outer", 41, 1),
                ReentryEvent::ErrSink(
                    "outer",
                    "RtlAdjustPrivilege(41) failed: NTSTATUS=0xc0000022".to_owned(),
                ),
                ReentryEvent::Adjust("outer", 42, 1),
                ReentryEvent::ErrSink(
                    "nested-ok",
                    "RtlAdjustPrivilege(42) failed: NTSTATUS=0xc00000ab".to_owned(),
                ),
                ReentryEvent::Adjust("outer", 43, 1),
                ReentryEvent::ErrSink(
                    "nested-panic",
                    "RtlAdjustPrivilege(43) failed: NTSTATUS=0x80000001".to_owned(),
                ),
                ReentryEvent::Adjust("outer", 44, 1),
                ReentryEvent::ErrSink(
                    "outer",
                    "RtlAdjustPrivilege(44) failed: NTSTATUS=0xc0000005".to_owned(),
                ),
                ReentryEvent::Adjust("outer", 45, 1),
                ReentryEvent::Adjust("outer", 45, 0x45),
                ReentryEvent::Marker("outer-sink-resume"),
                ReentryEvent::Adjust("outer", 46, 1),
                ReentryEvent::ErrSink(
                    "outer",
                    "RtlAdjustPrivilege(46) failed: NTSTATUS=0xdeadbeef".to_owned(),
                ),
            ]
        );
    }

    #[test]
    fn held_guards_restore_once_in_lifo_order_on_subsequent_acquire_or_err_sink_panic() {
        #[derive(Debug, PartialEq, Eq)]
        enum UnwindEvent {
            Adjust(AdjustCall),
            ErrLog(String),
        }

        // 1. With two already-acquired guards held, a subsequent acquire's adjust-handler
        //    panic unwinds with the exact original payload and restores each held guard
        //    exactly once in LIFO order (using a one-shot panic so Drop restores do not
        //    double-panic).
        let adjust_panic_events = RefCell::new(Vec::<UnwindEvent>::new());
        let adjust_panic_armed = Cell::new(true);

        let adjust_panic_err = catch_unwind(AssertUnwindSafe(|| {
            with_err_sink(
                |msg| {
                    adjust_panic_events
                        .borrow_mut()
                        .push(UnwindEvent::ErrLog(msg));
                },
                || {
                    with_mock_adjust(
                        |privilege, enable, current_thread, prev| {
                            let initial_prev = *prev;
                            adjust_panic_events.borrow_mut().push(UnwindEvent::Adjust(
                                AdjustCall {
                                    privilege,
                                    enable,
                                    current_thread,
                                    initial_prev,
                                },
                            ));
                            match (privilege, enable) {
                                (20, 1) => {
                                    *prev = 0;
                                    0
                                }
                                (19, 1) => {
                                    *prev = 0xFD;
                                    0
                                }
                                (17, 1) if adjust_panic_armed.replace(false) => {
                                    panic!("simulated subsequent acquire adjust panic");
                                }
                                _ => 0,
                            }
                        },
                        || {
                            let g_first = PrivilegeGuard::acquire(20);
                            let g_second = PrivilegeGuard::acquire(19);
                            assert!(g_first.is_acquired());
                            assert!(g_second.is_acquired());
                            let _ = PrivilegeGuard::acquire(17);
                            unreachable!("subsequent acquire adjust panic must unwind");
                        },
                    );
                },
            );
        }))
        .expect_err("subsequent acquire adjust panic must unwind");

        assert_eq!(
            panic_payload_str(adjust_panic_err.as_ref()),
            Some("simulated subsequent acquire adjust panic")
        );
        assert!(
            !adjust_panic_armed.get(),
            "one-shot adjust panic must have fired"
        );
        assert!(!has_active_err_sink());
        let post_adjust_panic = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after subsequent acquire panic");
        assert_eq!(
            panic_payload_str(post_adjust_panic.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
        assert_eq!(
            *adjust_panic_events.borrow(),
            vec![
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 19,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 17,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 19,
                    enable: 0xFD,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                }),
            ]
        );

        // 2. With two already-acquired guards held, a subsequent failing acquire whose
        //    `err_sink` panics unwinds with the exact original payload and restores each
        //    held guard exactly once in LIFO order (using a one-shot panic).
        let sink_panic_events = RefCell::new(Vec::<UnwindEvent>::new());
        let sink_panic_armed = Cell::new(true);

        let sink_panic_err = catch_unwind(AssertUnwindSafe(|| {
            with_err_sink(
                |msg| {
                    sink_panic_events
                        .borrow_mut()
                        .push(UnwindEvent::ErrLog(msg));
                    if sink_panic_armed.replace(false) {
                        panic!("simulated subsequent acquire err sink panic");
                    }
                },
                || {
                    with_mock_adjust(
                        |privilege, enable, current_thread, prev| {
                            let initial_prev = *prev;
                            sink_panic_events
                                .borrow_mut()
                                .push(UnwindEvent::Adjust(AdjustCall {
                                    privilege,
                                    enable,
                                    current_thread,
                                    initial_prev,
                                }));
                            match (privilege, enable) {
                                (20, 1) => {
                                    *prev = 0;
                                    0
                                }
                                (19, 1) => {
                                    *prev = 0xFE;
                                    0
                                }
                                (7, 1) => {
                                    *prev = 1;
                                    0xC000_0061_u32 as i32
                                }
                                _ => 0,
                            }
                        },
                        || {
                            let g_first = PrivilegeGuard::acquire(20);
                            let g_second = PrivilegeGuard::acquire(19);
                            assert!(g_first.is_acquired());
                            assert!(g_second.is_acquired());
                            let _ = PrivilegeGuard::acquire(7);
                            unreachable!("subsequent acquire err sink panic must unwind");
                        },
                    );
                },
            );
        }))
        .expect_err("subsequent acquire err sink panic must unwind");

        assert_eq!(
            panic_payload_str(sink_panic_err.as_ref()),
            Some("simulated subsequent acquire err sink panic")
        );
        assert!(
            !sink_panic_armed.get(),
            "one-shot err sink panic must have fired"
        );
        assert!(!has_active_err_sink());
        let post_sink_panic = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after subsequent acquire err sink panic");
        assert_eq!(
            panic_payload_str(post_sink_panic.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
        assert_eq!(
            *sink_panic_events.borrow(),
            vec![
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 19,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 7,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::ErrLog("RtlAdjustPrivilege(7) failed: NTSTATUS=0xc0000061".to_owned()),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 19,
                    enable: 0xFE,
                    current_thread: 0,
                    initial_prev: 0,
                }),
                UnwindEvent::Adjust(AdjustCall {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                }),
            ]
        );
    }

    #[test]
    fn adjust_seam_restores_tls_before_handler_drop_on_outermost_and_nested_exits() {
        // Records TLS state only during handler closure destruction; never asserts,
        // panics, or dispatches through a potentially stale TLS context inside `Drop`.
        struct AdjustDropObserver<'a> {
            dropped: &'a Cell<bool>,
            saw_adjust_active_on_drop: &'a Cell<bool>,
            saw_adjust_ctx_on_drop: &'a Cell<Option<usize>>,
        }

        impl Drop for AdjustDropObserver<'_> {
            fn drop(&mut self) {
                self.saw_adjust_active_on_drop.set(has_active_adjust());
                self.saw_adjust_ctx_on_drop.set(active_adjust_ctx());
                self.dropped.set(true);
            }
        }

        assert!(
            !has_active_adjust(),
            "test must start with no active adjust handler"
        );
        assert_eq!(active_adjust_ctx(), None);

        // 1. Outermost normal return: `AdjustResetGuard` clears `ACTIVE_ADJUST` to `None`
        //    before the owned handler closure drops.
        let ok_calls = RefCell::new(Vec::<AdjustCall>::new());
        let ok_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
        let ok_dropped = Cell::new(false);
        let ok_saw_active_on_drop = Cell::new(true);
        let ok_saw_ctx_on_drop = Cell::new(Some(usize::MAX));
        let ok_body_ctx = Cell::new(None);
        let ok_handler = {
            let calls_ref = &ok_calls;
            let cb_tls_ref = &ok_cb_tls;
            let observer = AdjustDropObserver {
                dropped: &ok_dropped,
                saw_adjust_active_on_drop: &ok_saw_active_on_drop,
                saw_adjust_ctx_on_drop: &ok_saw_ctx_on_drop,
            };
            move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                let _ = &observer;
                cb_tls_ref
                    .borrow_mut()
                    .push((has_active_adjust(), active_adjust_ctx()));
                let initial_prev = *prev;
                calls_ref.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                *prev = 0;
                0
            }
        };
        assert!(
            !ok_dropped.get(),
            "observer must be moved into ok_handler, not dropped early"
        );
        with_mock_adjust(ok_handler, || {
            assert!(!ok_dropped.get());
            assert!(has_active_adjust());
            ok_body_ctx.set(active_adjust_ctx());
            let g = PrivilegeGuard::acquire(20);
            assert!(g.is_acquired());
            drop(g);
            assert!(has_active_adjust());
        });
        assert!(ok_dropped.get());
        assert!(ok_body_ctx.get().is_some());
        assert_eq!(
            *ok_cb_tls.borrow(),
            vec![(true, ok_body_ctx.get()), (true, ok_body_ctx.get())]
        );
        assert!(
            !ok_saw_active_on_drop.get(),
            "AdjustResetGuard must clear ACTIVE_ADJUST to None before handler drops on normal return"
        );
        assert_eq!(ok_saw_ctx_on_drop.get(), None);
        assert!(!has_active_adjust());
        assert_eq!(active_adjust_ctx(), None);
        assert_eq!(
            *ok_calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 20,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 20,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
        let post_ok_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after outermost normal return");
        assert_eq!(
            panic_payload_str(post_ok_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 2. Outermost body panic: held guard unwinds under live handler, then
        //    `AdjustResetGuard` clears `ACTIVE_ADJUST` to `None` before handler drops.
        let body_calls = RefCell::new(Vec::<AdjustCall>::new());
        let body_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
        let body_dropped = Cell::new(false);
        let body_saw_active_on_drop = Cell::new(true);
        let body_saw_ctx_on_drop = Cell::new(Some(usize::MAX));
        let body_ctx = Cell::new(None);
        let body_handler = {
            let calls_ref = &body_calls;
            let cb_tls_ref = &body_cb_tls;
            let observer = AdjustDropObserver {
                dropped: &body_dropped,
                saw_adjust_active_on_drop: &body_saw_active_on_drop,
                saw_adjust_ctx_on_drop: &body_saw_ctx_on_drop,
            };
            move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                let _ = &observer;
                cb_tls_ref
                    .borrow_mut()
                    .push((has_active_adjust(), active_adjust_ctx()));
                let initial_prev = *prev;
                calls_ref.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                *prev = 0x33;
                0
            }
        };
        assert!(!body_dropped.get());
        let body_err = catch_unwind(AssertUnwindSafe(|| {
            with_mock_adjust(body_handler, || {
                assert!(!body_dropped.get());
                assert!(has_active_adjust());
                body_ctx.set(active_adjust_ctx());
                let g = PrivilegeGuard::acquire(21);
                assert!(g.is_acquired());
                panic!("simulated outermost adjust drop observer body panic");
            });
        }))
        .expect_err("outermost adjust body panic must unwind");
        assert_eq!(
            panic_payload_str(body_err.as_ref()),
            Some("simulated outermost adjust drop observer body panic")
        );
        assert!(body_dropped.get());
        assert!(body_ctx.get().is_some());
        assert_eq!(
            *body_cb_tls.borrow(),
            vec![(true, body_ctx.get()), (true, body_ctx.get())]
        );
        assert!(
            !body_saw_active_on_drop.get(),
            "AdjustResetGuard must clear ACTIVE_ADJUST to None before handler drops on body panic"
        );
        assert_eq!(body_saw_ctx_on_drop.get(), None);
        assert!(!has_active_adjust());
        assert_eq!(active_adjust_ctx(), None);
        assert_eq!(
            *body_calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 21,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 21,
                    enable: 0x33,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
        let post_body_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after outermost body panic");
        assert_eq!(
            panic_payload_str(post_body_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 3. Outermost handler-originated panic on acquire.
        let acq_calls = RefCell::new(Vec::<AdjustCall>::new());
        let acq_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
        let acq_dropped = Cell::new(false);
        let acq_saw_active_on_drop = Cell::new(true);
        let acq_saw_ctx_on_drop = Cell::new(Some(usize::MAX));
        let acq_ctx = Cell::new(None);
        let acq_handler = {
            let calls_ref = &acq_calls;
            let cb_tls_ref = &acq_cb_tls;
            let observer = AdjustDropObserver {
                dropped: &acq_dropped,
                saw_adjust_active_on_drop: &acq_saw_active_on_drop,
                saw_adjust_ctx_on_drop: &acq_saw_ctx_on_drop,
            };
            move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                let _ = &observer;
                cb_tls_ref
                    .borrow_mut()
                    .push((has_active_adjust(), active_adjust_ctx()));
                let initial_prev = *prev;
                calls_ref.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                panic!("simulated outermost adjust acquire handler panic");
            }
        };
        assert!(!acq_dropped.get());
        let acq_err = catch_unwind(AssertUnwindSafe(|| {
            with_mock_adjust(acq_handler, || {
                assert!(!acq_dropped.get());
                assert!(has_active_adjust());
                acq_ctx.set(active_adjust_ctx());
                let _ = PrivilegeGuard::acquire(22);
                unreachable!("outermost acquire handler panic must unwind");
            });
        }))
        .expect_err("outermost acquire handler panic must unwind");
        assert_eq!(
            panic_payload_str(acq_err.as_ref()),
            Some("simulated outermost adjust acquire handler panic")
        );
        assert!(acq_dropped.get());
        assert!(acq_ctx.get().is_some());
        assert_eq!(*acq_cb_tls.borrow(), vec![(true, acq_ctx.get())]);
        assert!(
            !acq_saw_active_on_drop.get(),
            "AdjustResetGuard must clear ACTIVE_ADJUST to None before handler drops on acquire panic"
        );
        assert_eq!(acq_saw_ctx_on_drop.get(), None);
        assert!(!has_active_adjust());
        assert_eq!(active_adjust_ctx(), None);
        assert_eq!(
            *acq_calls.borrow(),
            vec![AdjustCall {
                privilege: 22,
                enable: 1,
                current_thread: 0,
                initial_prev: 0,
            }]
        );
        let post_acq_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after outermost acquire handler panic");
        assert_eq!(
            panic_payload_str(post_acq_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 4. Outermost handler-originated panic on normal Drop restore.
        let drop_calls = RefCell::new(Vec::<AdjustCall>::new());
        let drop_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
        let drop_step = Cell::new(0_u8);
        let drop_dropped = Cell::new(false);
        let drop_saw_active_on_drop = Cell::new(true);
        let drop_saw_ctx_on_drop = Cell::new(Some(usize::MAX));
        let drop_ctx = Cell::new(None);
        let drop_handler = {
            let calls_ref = &drop_calls;
            let cb_tls_ref = &drop_cb_tls;
            let step_ref = &drop_step;
            let observer = AdjustDropObserver {
                dropped: &drop_dropped,
                saw_adjust_active_on_drop: &drop_saw_active_on_drop,
                saw_adjust_ctx_on_drop: &drop_saw_ctx_on_drop,
            };
            move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                let _ = &observer;
                cb_tls_ref
                    .borrow_mut()
                    .push((has_active_adjust(), active_adjust_ctx()));
                let initial_prev = *prev;
                calls_ref.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                let current_step = step_ref.get();
                step_ref.set(current_step + 1);
                if current_step == 0 {
                    *prev = 0x44;
                    0
                } else {
                    panic!("simulated outermost adjust drop handler panic");
                }
            }
        };
        assert!(!drop_dropped.get());
        let drop_err = catch_unwind(AssertUnwindSafe(|| {
            with_mock_adjust(drop_handler, || {
                assert!(!drop_dropped.get());
                assert!(has_active_adjust());
                drop_ctx.set(active_adjust_ctx());
                let g = PrivilegeGuard::acquire(23);
                assert!(g.is_acquired());
                drop(g);
                unreachable!("outermost drop handler panic must unwind");
            });
        }))
        .expect_err("outermost drop handler panic must unwind");
        assert_eq!(
            panic_payload_str(drop_err.as_ref()),
            Some("simulated outermost adjust drop handler panic")
        );
        assert!(drop_dropped.get());
        assert!(drop_ctx.get().is_some());
        assert_eq!(
            *drop_cb_tls.borrow(),
            vec![(true, drop_ctx.get()), (true, drop_ctx.get())]
        );
        assert!(
            !drop_saw_active_on_drop.get(),
            "AdjustResetGuard must clear ACTIVE_ADJUST to None before handler drops on drop panic"
        );
        assert_eq!(drop_saw_ctx_on_drop.get(), None);
        assert!(!has_active_adjust());
        assert_eq!(active_adjust_ctx(), None);
        assert_eq!(
            *drop_calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 23,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 23,
                    enable: 0x44,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
        let post_drop_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after outermost drop handler panic");
        assert_eq!(
            panic_payload_str(post_drop_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );

        // 5. Nested `with_mock_adjust` exits inside a live outer handler:
        //    normal return, body panic, acquire-handler panic, and drop-handler panic must
        //    each restore the live outer handler context BEFORE the inner handler drops.
        let outer_calls = RefCell::new(Vec::<AdjustCall>::new());
        let outer_dropped = Cell::new(false);
        let outer_saw_active_on_drop = Cell::new(true);
        let outer_saw_ctx_on_drop = Cell::new(Some(usize::MAX));
        let outer_handler = {
            let calls_ref = &outer_calls;
            let observer = AdjustDropObserver {
                dropped: &outer_dropped,
                saw_adjust_active_on_drop: &outer_saw_active_on_drop,
                saw_adjust_ctx_on_drop: &outer_saw_ctx_on_drop,
            };
            move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                let _ = &observer;
                let initial_prev = *prev;
                calls_ref.borrow_mut().push(AdjustCall {
                    privilege,
                    enable,
                    current_thread,
                    initial_prev,
                });
                *prev = 0;
                0
            }
        };
        assert!(!outer_dropped.get());

        with_mock_adjust(outer_handler, || {
            assert!(!outer_dropped.get());
            assert!(has_active_adjust());
            let outer_ctx = active_adjust_ctx();
            assert!(outer_ctx.is_some());

            let pre_outer = PrivilegeGuard::acquire(30);
            assert!(pre_outer.is_acquired());
            drop(pre_outer);
            assert_eq!(outer_calls.borrow().len(), 2);

            // 5a. Nested normal return.
            let inner_ok_calls = RefCell::new(Vec::<AdjustCall>::new());
            let inner_ok_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
            let inner_ok_dropped = Cell::new(false);
            let inner_ok_saw_active = Cell::new(false);
            let inner_ok_saw_ctx = Cell::new(None);
            let inner_ok_ctx = Cell::new(None);
            let inner_ok_handler = {
                let calls_ref = &inner_ok_calls;
                let cb_tls_ref = &inner_ok_cb_tls;
                let observer = AdjustDropObserver {
                    dropped: &inner_ok_dropped,
                    saw_adjust_active_on_drop: &inner_ok_saw_active,
                    saw_adjust_ctx_on_drop: &inner_ok_saw_ctx,
                };
                move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                    let _ = &observer;
                    cb_tls_ref
                        .borrow_mut()
                        .push((has_active_adjust(), active_adjust_ctx()));
                    let initial_prev = *prev;
                    calls_ref.borrow_mut().push(AdjustCall {
                        privilege,
                        enable,
                        current_thread,
                        initial_prev,
                    });
                    *prev = 0x11;
                    0
                }
            };
            assert!(!inner_ok_dropped.get());
            with_mock_adjust(inner_ok_handler, || {
                assert!(!inner_ok_dropped.get());
                assert!(has_active_adjust());
                inner_ok_ctx.set(active_adjust_ctx());
                let g = PrivilegeGuard::acquire(31);
                assert!(g.is_acquired());
                drop(g);
            });
            assert!(inner_ok_dropped.get());
            assert!(inner_ok_ctx.get().is_some());
            assert_ne!(inner_ok_ctx.get(), outer_ctx);
            assert_eq!(
                *inner_ok_cb_tls.borrow(),
                vec![(true, inner_ok_ctx.get()), (true, inner_ok_ctx.get())]
            );
            assert!(inner_ok_saw_active.get());
            assert_eq!(
                inner_ok_saw_ctx.get(),
                outer_ctx,
                "nested normal return must restore outer adjust context before inner handler drops"
            );
            assert!(has_active_adjust());
            assert_eq!(active_adjust_ctx(), outer_ctx);
            let after_ok = PrivilegeGuard::acquire(32);
            assert!(after_ok.is_acquired());
            drop(after_ok);
            assert_eq!(outer_calls.borrow().len(), 4);
            assert_eq!(inner_ok_calls.borrow().len(), 2);

            // 5b. Nested body panic.
            let inner_body_calls = RefCell::new(Vec::<AdjustCall>::new());
            let inner_body_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
            let inner_body_dropped = Cell::new(false);
            let inner_body_saw_active = Cell::new(false);
            let inner_body_saw_ctx = Cell::new(None);
            let inner_body_ctx = Cell::new(None);
            let inner_body_handler = {
                let calls_ref = &inner_body_calls;
                let cb_tls_ref = &inner_body_cb_tls;
                let observer = AdjustDropObserver {
                    dropped: &inner_body_dropped,
                    saw_adjust_active_on_drop: &inner_body_saw_active,
                    saw_adjust_ctx_on_drop: &inner_body_saw_ctx,
                };
                move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                    let _ = &observer;
                    cb_tls_ref
                        .borrow_mut()
                        .push((has_active_adjust(), active_adjust_ctx()));
                    let initial_prev = *prev;
                    calls_ref.borrow_mut().push(AdjustCall {
                        privilege,
                        enable,
                        current_thread,
                        initial_prev,
                    });
                    *prev = 0x22;
                    0
                }
            };
            assert!(!inner_body_dropped.get());
            let nested_body_err = catch_unwind(AssertUnwindSafe(|| {
                with_mock_adjust(inner_body_handler, || {
                    assert!(!inner_body_dropped.get());
                    assert!(has_active_adjust());
                    inner_body_ctx.set(active_adjust_ctx());
                    let g = PrivilegeGuard::acquire(33);
                    assert!(g.is_acquired());
                    panic!("simulated nested adjust drop observer body panic");
                });
            }))
            .expect_err("nested adjust body panic must unwind");
            assert_eq!(
                panic_payload_str(nested_body_err.as_ref()),
                Some("simulated nested adjust drop observer body panic")
            );
            assert!(inner_body_dropped.get());
            assert!(inner_body_ctx.get().is_some());
            assert_ne!(inner_body_ctx.get(), outer_ctx);
            assert_eq!(
                *inner_body_cb_tls.borrow(),
                vec![(true, inner_body_ctx.get()), (true, inner_body_ctx.get())]
            );
            assert!(inner_body_saw_active.get());
            assert_eq!(
                inner_body_saw_ctx.get(),
                outer_ctx,
                "nested body panic must restore outer adjust context before inner handler drops"
            );
            assert!(has_active_adjust());
            assert_eq!(active_adjust_ctx(), outer_ctx);
            let after_body = PrivilegeGuard::acquire(34);
            assert!(after_body.is_acquired());
            drop(after_body);
            assert_eq!(outer_calls.borrow().len(), 6);
            assert_eq!(inner_body_calls.borrow().len(), 2);

            // 5c. Nested acquire-handler panic.
            let inner_acq_calls = RefCell::new(Vec::<AdjustCall>::new());
            let inner_acq_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
            let inner_acq_dropped = Cell::new(false);
            let inner_acq_saw_active = Cell::new(false);
            let inner_acq_saw_ctx = Cell::new(None);
            let inner_acq_ctx = Cell::new(None);
            let inner_acq_handler = {
                let calls_ref = &inner_acq_calls;
                let cb_tls_ref = &inner_acq_cb_tls;
                let observer = AdjustDropObserver {
                    dropped: &inner_acq_dropped,
                    saw_adjust_active_on_drop: &inner_acq_saw_active,
                    saw_adjust_ctx_on_drop: &inner_acq_saw_ctx,
                };
                move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                    let _ = &observer;
                    cb_tls_ref
                        .borrow_mut()
                        .push((has_active_adjust(), active_adjust_ctx()));
                    let initial_prev = *prev;
                    calls_ref.borrow_mut().push(AdjustCall {
                        privilege,
                        enable,
                        current_thread,
                        initial_prev,
                    });
                    panic!("simulated nested adjust acquire handler panic");
                }
            };
            assert!(!inner_acq_dropped.get());
            let nested_acq_err = catch_unwind(AssertUnwindSafe(|| {
                with_mock_adjust(inner_acq_handler, || {
                    assert!(!inner_acq_dropped.get());
                    assert!(has_active_adjust());
                    inner_acq_ctx.set(active_adjust_ctx());
                    let _ = PrivilegeGuard::acquire(35);
                    unreachable!("nested acquire handler panic must unwind");
                });
            }))
            .expect_err("nested acquire handler panic must unwind");
            assert_eq!(
                panic_payload_str(nested_acq_err.as_ref()),
                Some("simulated nested adjust acquire handler panic")
            );
            assert!(inner_acq_dropped.get());
            assert!(inner_acq_ctx.get().is_some());
            assert_ne!(inner_acq_ctx.get(), outer_ctx);
            assert_eq!(
                *inner_acq_cb_tls.borrow(),
                vec![(true, inner_acq_ctx.get())]
            );
            assert!(inner_acq_saw_active.get());
            assert_eq!(
                inner_acq_saw_ctx.get(),
                outer_ctx,
                "nested acquire handler panic must restore outer adjust context before inner handler drops"
            );
            assert!(has_active_adjust());
            assert_eq!(active_adjust_ctx(), outer_ctx);
            let after_acq = PrivilegeGuard::acquire(36);
            assert!(after_acq.is_acquired());
            drop(after_acq);
            assert_eq!(outer_calls.borrow().len(), 8);
            assert_eq!(inner_acq_calls.borrow().len(), 1);

            // 5d. Nested drop-handler panic.
            let inner_drop_calls = RefCell::new(Vec::<AdjustCall>::new());
            let inner_drop_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
            let inner_drop_step = Cell::new(0_u8);
            let inner_drop_dropped = Cell::new(false);
            let inner_drop_saw_active = Cell::new(false);
            let inner_drop_saw_ctx = Cell::new(None);
            let inner_drop_ctx = Cell::new(None);
            let inner_drop_handler = {
                let calls_ref = &inner_drop_calls;
                let cb_tls_ref = &inner_drop_cb_tls;
                let step_ref = &inner_drop_step;
                let observer = AdjustDropObserver {
                    dropped: &inner_drop_dropped,
                    saw_adjust_active_on_drop: &inner_drop_saw_active,
                    saw_adjust_ctx_on_drop: &inner_drop_saw_ctx,
                };
                move |privilege: u32, enable: u8, current_thread: u8, prev: &mut u8| -> i32 {
                    let _ = &observer;
                    cb_tls_ref
                        .borrow_mut()
                        .push((has_active_adjust(), active_adjust_ctx()));
                    let initial_prev = *prev;
                    calls_ref.borrow_mut().push(AdjustCall {
                        privilege,
                        enable,
                        current_thread,
                        initial_prev,
                    });
                    let current_step = step_ref.get();
                    step_ref.set(current_step + 1);
                    if current_step == 0 {
                        *prev = 0x55;
                        0
                    } else {
                        panic!("simulated nested adjust drop handler panic");
                    }
                }
            };
            assert!(!inner_drop_dropped.get());
            let nested_drop_err = catch_unwind(AssertUnwindSafe(|| {
                with_mock_adjust(inner_drop_handler, || {
                    assert!(!inner_drop_dropped.get());
                    assert!(has_active_adjust());
                    inner_drop_ctx.set(active_adjust_ctx());
                    let g = PrivilegeGuard::acquire(37);
                    assert!(g.is_acquired());
                    drop(g);
                    unreachable!("nested drop handler panic must unwind");
                });
            }))
            .expect_err("nested drop handler panic must unwind");
            assert_eq!(
                panic_payload_str(nested_drop_err.as_ref()),
                Some("simulated nested adjust drop handler panic")
            );
            assert!(inner_drop_dropped.get());
            assert!(inner_drop_ctx.get().is_some());
            assert_ne!(inner_drop_ctx.get(), outer_ctx);
            assert_eq!(
                *inner_drop_cb_tls.borrow(),
                vec![(true, inner_drop_ctx.get()), (true, inner_drop_ctx.get())]
            );
            assert!(inner_drop_saw_active.get());
            assert_eq!(
                inner_drop_saw_ctx.get(),
                outer_ctx,
                "nested drop handler panic must restore outer adjust context before inner handler drops"
            );
            assert!(has_active_adjust());
            assert_eq!(active_adjust_ctx(), outer_ctx);
            let after_drop = PrivilegeGuard::acquire(38);
            assert!(after_drop.is_acquired());
            drop(after_drop);
            assert_eq!(outer_calls.borrow().len(), 10);
            assert_eq!(inner_drop_calls.borrow().len(), 2);
        });

        assert!(outer_dropped.get());
        assert!(
            !outer_saw_active_on_drop.get(),
            "outer AdjustResetGuard must clear ACTIVE_ADJUST to None before outer handler drops"
        );
        assert_eq!(outer_saw_ctx_on_drop.get(), None);
        assert!(!has_active_adjust());
        assert_eq!(active_adjust_ctx(), None);
        assert_eq!(
            *outer_calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 30,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 30,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 32,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 32,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 34,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 34,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 36,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 36,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 38,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 38,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
        let post_nested_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after nested adjust drop observer test");
        assert_eq!(
            panic_payload_str(post_nested_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
    }

    #[test]
    fn nested_err_sink_body_panic_and_exits_restore_live_outer_sink_before_inner_drop() {
        // Records TLS state only during sink closure destruction; never asserts,
        // panics, or dispatches through a potentially stale TLS context inside `Drop`.
        struct NestedSinkDropObserver<'a> {
            dropped: &'a Cell<bool>,
            saw_sink_active_on_drop: &'a Cell<bool>,
            saw_sink_ctx_on_drop: &'a Cell<Option<usize>>,
        }

        impl Drop for NestedSinkDropObserver<'_> {
            fn drop(&mut self) {
                self.saw_sink_active_on_drop.set(has_active_err_sink());
                self.saw_sink_ctx_on_drop.set(active_err_sink_ctx());
                self.dropped.set(true);
            }
        }

        assert!(
            !has_active_err_sink(),
            "test must start with no active err sink"
        );
        assert_eq!(active_err_sink_ctx(), None);
        assert!(
            !has_active_adjust(),
            "test must start with no active adjust handler"
        );
        assert_eq!(active_adjust_ctx(), None);

        let outer_logs = RefCell::new(Vec::<String>::new());
        let outer_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
        let outer_dropped = Cell::new(false);
        let outer_saw_active_on_drop = Cell::new(true);
        let outer_saw_ctx_on_drop = Cell::new(Some(usize::MAX));
        let outer_sink_ctx = Cell::new(None);
        let outer_sink = {
            let logs_ref = &outer_logs;
            let cb_tls_ref = &outer_cb_tls;
            let observer = NestedSinkDropObserver {
                dropped: &outer_dropped,
                saw_sink_active_on_drop: &outer_saw_active_on_drop,
                saw_sink_ctx_on_drop: &outer_saw_ctx_on_drop,
            };
            move |msg: String| {
                let _ = &observer;
                cb_tls_ref
                    .borrow_mut()
                    .push((has_active_err_sink(), active_err_sink_ctx()));
                logs_ref.borrow_mut().push(msg);
            }
        };
        assert!(
            !outer_dropped.get(),
            "observer must be moved into outer_sink, not dropped early"
        );

        with_err_sink(outer_sink, || {
            with_mock_adjust(
                |privilege, enable, _cur, _prev| match (privilege, enable) {
                    (10, 1) => 0xC000_0022_u32 as i32,
                    (11, 1) => 0xC000_0061_u32 as i32,
                    (12, 1) => 0xC000_00AB_u32 as i32,
                    (13, 1) => 0x8000_0001_u32 as i32,
                    (14, 1) => 0xC000_0005_u32 as i32,
                    (15, 1) => 0xDEAD_BEEF_u32 as i32,
                    (16, 1) => -1_i32,
                    _ => 0,
                },
                || {
                    assert!(!outer_dropped.get());
                    assert!(has_active_err_sink());
                    let expected_outer_ctx = active_err_sink_ctx();
                    assert!(expected_outer_ctx.is_some());
                    outer_sink_ctx.set(expected_outer_ctx);

                    let pre_outer = PrivilegeGuard::acquire(10);
                    assert!(!pre_outer.is_acquired());
                    drop(pre_outer);
                    assert_eq!(outer_logs.borrow().len(), 1);

                    // 1. Nested `with_err_sink` BODY panic must unwind with exact payload,
                    //    restore the live outer sink before the inner sink closure drops,
                    //    and route subsequent failure diagnostics to the actual outer callback.
                    let inner_body_logs = RefCell::new(Vec::<String>::new());
                    let inner_body_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
                    let inner_body_dropped = Cell::new(false);
                    let inner_body_saw_active = Cell::new(false);
                    let inner_body_saw_ctx = Cell::new(None);
                    let inner_body_ctx = Cell::new(None);
                    let inner_body_sink = {
                        let logs_ref = &inner_body_logs;
                        let cb_tls_ref = &inner_body_cb_tls;
                        let observer = NestedSinkDropObserver {
                            dropped: &inner_body_dropped,
                            saw_sink_active_on_drop: &inner_body_saw_active,
                            saw_sink_ctx_on_drop: &inner_body_saw_ctx,
                        };
                        move |msg: String| {
                            let _ = &observer;
                            cb_tls_ref
                                .borrow_mut()
                                .push((has_active_err_sink(), active_err_sink_ctx()));
                            logs_ref.borrow_mut().push(msg);
                        }
                    };
                    assert!(!inner_body_dropped.get());
                    let body_panic_err = catch_unwind(AssertUnwindSafe(|| {
                        with_err_sink(inner_body_sink, || {
                            assert!(!inner_body_dropped.get());
                            assert!(has_active_err_sink());
                            inner_body_ctx.set(active_err_sink_ctx());
                            let g = PrivilegeGuard::acquire(11);
                            assert!(!g.is_acquired());
                            drop(g);
                            panic!("simulated nested err sink body panic");
                        });
                    }))
                    .expect_err("nested err sink body panic must unwind");
                    assert_eq!(
                        panic_payload_str(body_panic_err.as_ref()),
                        Some("simulated nested err sink body panic")
                    );
                    assert!(inner_body_dropped.get());
                    assert!(inner_body_ctx.get().is_some());
                    assert_ne!(inner_body_ctx.get(), expected_outer_ctx);
                    assert_eq!(
                        *inner_body_cb_tls.borrow(),
                        vec![(true, inner_body_ctx.get())]
                    );
                    assert!(inner_body_saw_active.get());
                    assert_eq!(
                        inner_body_saw_ctx.get(),
                        expected_outer_ctx,
                        "nested err sink body panic must restore outer sink before inner sink drops"
                    );
                    assert!(has_active_err_sink());
                    assert_eq!(active_err_sink_ctx(), expected_outer_ctx);
                    assert_eq!(
                        *inner_body_logs.borrow(),
                        vec!["RtlAdjustPrivilege(11) failed: NTSTATUS=0xc0000061".to_owned()]
                    );

                    // Actual outer callback handles subsequent failure after caught body panic.
                    let after_body = PrivilegeGuard::acquire(12);
                    assert!(!after_body.is_acquired());
                    drop(after_body);
                    assert_eq!(outer_logs.borrow().len(), 2);
                    assert_eq!(inner_body_logs.borrow().len(), 1);

                    // 2. Nested `with_err_sink` normal return restores live outer sink
                    //    before the inner sink closure drops.
                    let inner_ok_logs = RefCell::new(Vec::<String>::new());
                    let inner_ok_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
                    let inner_ok_dropped = Cell::new(false);
                    let inner_ok_saw_active = Cell::new(false);
                    let inner_ok_saw_ctx = Cell::new(None);
                    let inner_ok_ctx = Cell::new(None);
                    let inner_ok_sink = {
                        let logs_ref = &inner_ok_logs;
                        let cb_tls_ref = &inner_ok_cb_tls;
                        let observer = NestedSinkDropObserver {
                            dropped: &inner_ok_dropped,
                            saw_sink_active_on_drop: &inner_ok_saw_active,
                            saw_sink_ctx_on_drop: &inner_ok_saw_ctx,
                        };
                        move |msg: String| {
                            let _ = &observer;
                            cb_tls_ref
                                .borrow_mut()
                                .push((has_active_err_sink(), active_err_sink_ctx()));
                            logs_ref.borrow_mut().push(msg);
                        }
                    };
                    assert!(!inner_ok_dropped.get());
                    with_err_sink(inner_ok_sink, || {
                        assert!(!inner_ok_dropped.get());
                        assert!(has_active_err_sink());
                        inner_ok_ctx.set(active_err_sink_ctx());
                        let g = PrivilegeGuard::acquire(13);
                        assert!(!g.is_acquired());
                        drop(g);
                    });
                    assert!(inner_ok_dropped.get());
                    assert!(inner_ok_ctx.get().is_some());
                    assert_ne!(inner_ok_ctx.get(), expected_outer_ctx);
                    assert_eq!(*inner_ok_cb_tls.borrow(), vec![(true, inner_ok_ctx.get())]);
                    assert!(inner_ok_saw_active.get());
                    assert_eq!(
                        inner_ok_saw_ctx.get(),
                        expected_outer_ctx,
                        "nested err sink normal return must restore outer sink before inner sink drops"
                    );
                    assert!(has_active_err_sink());
                    assert_eq!(active_err_sink_ctx(), expected_outer_ctx);
                    assert_eq!(
                        *inner_ok_logs.borrow(),
                        vec!["RtlAdjustPrivilege(13) failed: NTSTATUS=0x80000001".to_owned()]
                    );

                    let after_ok = PrivilegeGuard::acquire(14);
                    assert!(!after_ok.is_acquired());
                    drop(after_ok);
                    assert_eq!(outer_logs.borrow().len(), 3);
                    assert_eq!(inner_ok_logs.borrow().len(), 1);

                    // 3. Nested `with_err_sink` sink-callback panic restores live outer sink
                    //    before the inner sink closure drops.
                    let inner_cb_logs = RefCell::new(Vec::<String>::new());
                    let inner_cb_tls = RefCell::new(Vec::<(bool, Option<usize>)>::new());
                    let inner_cb_dropped = Cell::new(false);
                    let inner_cb_saw_active = Cell::new(false);
                    let inner_cb_saw_ctx = Cell::new(None);
                    let inner_cb_ctx = Cell::new(None);
                    let inner_cb_sink = {
                        let logs_ref = &inner_cb_logs;
                        let cb_tls_ref = &inner_cb_tls;
                        let observer = NestedSinkDropObserver {
                            dropped: &inner_cb_dropped,
                            saw_sink_active_on_drop: &inner_cb_saw_active,
                            saw_sink_ctx_on_drop: &inner_cb_saw_ctx,
                        };
                        move |msg: String| {
                            let _ = &observer;
                            cb_tls_ref
                                .borrow_mut()
                                .push((has_active_err_sink(), active_err_sink_ctx()));
                            logs_ref.borrow_mut().push(msg);
                            panic!("simulated nested err sink callback panic with drop observer");
                        }
                    };
                    assert!(!inner_cb_dropped.get());
                    let cb_panic_err = catch_unwind(AssertUnwindSafe(|| {
                        with_err_sink(inner_cb_sink, || {
                            assert!(!inner_cb_dropped.get());
                            assert!(has_active_err_sink());
                            inner_cb_ctx.set(active_err_sink_ctx());
                            let _ = PrivilegeGuard::acquire(15);
                            unreachable!("nested err sink callback panic must unwind");
                        });
                    }))
                    .expect_err("nested err sink callback panic must unwind");
                    assert_eq!(
                        panic_payload_str(cb_panic_err.as_ref()),
                        Some("simulated nested err sink callback panic with drop observer")
                    );
                    assert!(inner_cb_dropped.get());
                    assert!(inner_cb_ctx.get().is_some());
                    assert_ne!(inner_cb_ctx.get(), expected_outer_ctx);
                    assert_eq!(*inner_cb_tls.borrow(), vec![(true, inner_cb_ctx.get())]);
                    assert!(inner_cb_saw_active.get());
                    assert_eq!(
                        inner_cb_saw_ctx.get(),
                        expected_outer_ctx,
                        "nested err sink callback panic must restore outer sink before inner sink drops"
                    );
                    assert!(has_active_err_sink());
                    assert_eq!(active_err_sink_ctx(), expected_outer_ctx);
                    assert_eq!(
                        *inner_cb_logs.borrow(),
                        vec!["RtlAdjustPrivilege(15) failed: NTSTATUS=0xdeadbeef".to_owned()]
                    );

                    let after_cb = PrivilegeGuard::acquire(16);
                    assert!(!after_cb.is_acquired());
                    drop(after_cb);
                    assert_eq!(outer_logs.borrow().len(), 4);
                    assert_eq!(inner_cb_logs.borrow().len(), 1);
                },
            );
        });

        assert!(outer_dropped.get());
        assert!(
            !outer_saw_active_on_drop.get(),
            "outer ErrSinkResetGuard must clear ACTIVE_ERR_SINK to None before outer sink drops"
        );
        assert_eq!(outer_saw_ctx_on_drop.get(), None);
        assert!(!has_active_err_sink());
        assert_eq!(active_err_sink_ctx(), None);
        assert!(!has_active_adjust());
        assert_eq!(active_adjust_ctx(), None);
        assert_eq!(
            *outer_cb_tls.borrow(),
            vec![
                (true, outer_sink_ctx.get()),
                (true, outer_sink_ctx.get()),
                (true, outer_sink_ctx.get()),
                (true, outer_sink_ctx.get()),
            ]
        );
        assert_eq!(
            *outer_logs.borrow(),
            vec![
                "RtlAdjustPrivilege(10) failed: NTSTATUS=0xc0000022".to_owned(),
                "RtlAdjustPrivilege(12) failed: NTSTATUS=0xc00000ab".to_owned(),
                "RtlAdjustPrivilege(14) failed: NTSTATUS=0xc0000005".to_owned(),
                "RtlAdjustPrivilege(16) failed: NTSTATUS=0xffffffff".to_owned(),
            ]
        );
        let post_err = catch_unwind(PrivilegeGuard::debug)
            .expect_err("adjust seam must fail closed after nested err sink test");
        assert_eq!(
            panic_payload_str(post_err.as_ref()),
            Some(EXPECTED_NO_MOCK_PANIC)
        );
    }

    #[test]
    fn se_system_environment_privilege_try_and_logging_wrappers() {
        assert_eq!(super::SE_SYSTEM_ENVIRONMENT_PRIVILEGE, 22_u32);

        // 1. `try_system_environment()` success acquires LUID 22 and restores previous state on Drop.
        let calls = RefCell::new(Vec::<AdjustCall>::new());
        let logs = RefCell::new(Vec::<String>::new());
        with_err_sink(
            |msg| logs.borrow_mut().push(msg),
            || {
                with_mock_adjust(
                    |privilege, enable, current_thread, prev| {
                        let initial_prev = *prev;
                        let idx = calls.borrow().len();
                        calls.borrow_mut().push(AdjustCall {
                            privilege,
                            enable,
                            current_thread,
                            initial_prev,
                        });
                        if idx == 0 {
                            *prev = 0;
                        }
                        0
                    },
                    || {
                        let guard = PrivilegeGuard::try_system_environment()
                            .expect("NTSTATUS 0 must succeed");
                        assert!(guard.is_acquired());
                        drop(guard);
                    },
                );
            },
        );
        assert_eq!(
            *calls.borrow(),
            vec![
                AdjustCall {
                    privilege: 22,
                    enable: 1,
                    current_thread: 0,
                    initial_prev: 0,
                },
                AdjustCall {
                    privilege: 22,
                    enable: 0,
                    current_thread: 0,
                    initial_prev: 0,
                },
            ]
        );
        assert!(logs.borrow().is_empty());

        // 2. `try_system_environment()` failure returns `Err(status)` silently with no restore call.
        calls.borrow_mut().clear();
        with_err_sink(
            |msg| logs.borrow_mut().push(msg),
            || {
                with_mock_adjust(
                    |privilege, enable, current_thread, prev| {
                        let initial_prev = *prev;
                        calls.borrow_mut().push(AdjustCall {
                            privilege,
                            enable,
                            current_thread,
                            initial_prev,
                        });
                        0xC000_0061_u32 as i32
                    },
                    || {
                        let err = PrivilegeGuard::try_system_environment()
                            .expect_err("STATUS_PRIVILEGE_NOT_HELD must return Err");
                        assert_eq!(err, 0xC000_0061_u32 as i32);
                    },
                );
            },
        );
        assert_eq!(
            *calls.borrow(),
            vec![AdjustCall {
                privilege: 22,
                enable: 1,
                current_thread: 0,
                initial_prev: 0,
            }]
        );
        assert!(logs.borrow().is_empty());

        // 3. `system_environment()` logs on failure and restores on success.
        calls.borrow_mut().clear();
        with_err_sink(
            |msg| logs.borrow_mut().push(msg),
            || {
                with_mock_adjust(
                    |privilege, enable, current_thread, prev| {
                        let initial_prev = *prev;
                        calls.borrow_mut().push(AdjustCall {
                            privilege,
                            enable,
                            current_thread,
                            initial_prev,
                        });
                        0xC000_0061_u32 as i32
                    },
                    || {
                        let guard = PrivilegeGuard::system_environment();
                        assert!(!guard.is_acquired());
                    },
                );
            },
        );
        assert_eq!(
            *logs.borrow(),
            vec!["RtlAdjustPrivilege(22) failed: NTSTATUS=0xc0000061".to_owned()]
        );
    }
}
