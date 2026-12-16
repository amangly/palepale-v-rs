//! Unified single-executable entry point for `loader-gui.exe` (`palepale-v`):
//! - When invoked with CLI arguments: runs the shared `loader-core` CLI
//!   subcommands (using the embedded verified companion bundle) and exits.
//! - When invoked with no arguments: launches the resizable compact GPUI
//!   onboarding flow (480×560, min 380×420) with embedded branding and fonts.

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app;
mod bridge;
mod embedded;
mod session;

pub(crate) use loader_gui::assets;
pub(crate) use loader_gui::catalogue;
pub(crate) use loader_gui::startup_report;
pub(crate) use loader_gui::theme;

use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;

use gpui::{
    App, Application, Bounds, KeyBinding, TitlebarOptions, WindowBounds, WindowOptions,
    prelude::*, px, size,
};

use crate::app::{CancelPending, FocusNext, FocusPrev, LoaderApp, QuitApp, RefreshHost};

const WINDOW_WIDTH: f32 = 480.0;
const WINDOW_HEIGHT: f32 = 560.0;
const WINDOW_MIN_WIDTH: f32 = 380.0;
const WINDOW_MIN_HEIGHT: f32 = 420.0;
const WINDOW_TITLE: &str = "palepale-v";

fn main() -> ExitCode {
    attach_parent_console_if_present();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let (clean_args, elevation_status, _cli_capture) =
        match loader_core::bootstrap_self_elevation(&raw_args) {
            loader_core::BootstrapOutcome::ExitParent(code) => return code,
            loader_core::BootstrapOutcome::Continue {
                clean_args,
                status,
                cli_capture,
            } => (clean_args, status, cli_capture),
        };

    if !clean_args.is_empty() {
        let ctx = cli_context();
        return loader_core::run_cli_exit_code(&clean_args, &ctx);
    }

    run_gui(elevation_status)
}

fn cli_context() -> loader_core::CliContext<'static> {
    loader_core::CliContext {
        program_name: "palepale-v",
        embedded: Some(&embedded::EMBEDDED_ARTIFACTS),
    }
}

fn run_gui(elevation_status: loader_core::ElevationStatus) -> ExitCode {
    let failure = Rc::new(Cell::new(false));
    let failed = Rc::clone(&failure);
    let error_text: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let startup_error = Rc::clone(&error_text);

    let loop_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        Application::new()
            .with_assets(assets::Assets)
            .run(move |cx: &mut App| {
                if let Err(error) = assets::register_fonts(cx) {
                    failed.set(true);
                    startup_error.replace(Some(format!(
                        "The native text resources could not be loaded.\n\n{error}"
                    )));
                    cx.quit();
                    return;
                }

                cx.bind_keys([
                    KeyBinding::new("tab", FocusNext, None),
                    KeyBinding::new("shift-tab", FocusPrev, None),
                    KeyBinding::new("f5", RefreshHost, None),
                    KeyBinding::new("escape", CancelPending, None),
                    KeyBinding::new("ctrl-q", QuitApp, None),
                ]);

                cx.on_action(|_: &QuitApp, cx| cx.quit());
                cx.on_window_closed(|cx| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();

                let bounds = Bounds::centered(None, size(px(WINDOW_WIDTH), px(WINDOW_HEIGHT)), cx);
                let options = WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(WINDOW_MIN_WIDTH), px(WINDOW_MIN_HEIGHT))),
                    is_resizable: true,
                    titlebar: Some(TitlebarOptions {
                        title: Some(WINDOW_TITLE.into()),
                        appears_transparent: true,
                        traffic_light_position: None,
                    }),
                    focus: true,
                    show: true,
                    ..Default::default()
                };

                let init_elevation = elevation_status.clone();
                match cx.open_window(options, move |window, cx| {
                    let elev = init_elevation.clone();
                    let view = cx.new(|cx| LoaderApp::new(window, cx, elev));
                    let weak = view.downgrade();
                    window.on_window_should_close(cx, move |window, cx| {
                        weak.update(cx, |view, cx| view.allow_close(window, cx))
                            .unwrap_or(true)
                    });
                    view
                }) {
                    Ok(_) => cx.activate(true),
                    Err(error) => {
                        failed.set(true);
                        startup_error.replace(Some(format!(
                            "The native desktop could not open its window.\n\n{error}"
                        )));
                        cx.quit();
                    }
                }
            });
    }));

    if loop_result.is_err() {
        failure.set(true);
        error_text.replace(Some(
            "The native graphics runtime stopped unexpectedly. Check the Windows graphics driver and inspect the startup log."
                .into(),
        ));
    }

    if let Some(error) = error_text.borrow().as_ref() {
        let message = startup_report::report(error, true);
        eprintln!("{message}");
        show_startup_error_dialog(&message);
    }

    if failure.get() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(windows)]
fn show_startup_error_dialog(message: &str) {
    use windows::{
        Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW},
        core::{HSTRING, w},
    };

    let text = HSTRING::from(message);
    unsafe {
        MessageBoxW(
            None,
            &text,
    w!("palepale-v startup error"),
            MB_ICONERROR | MB_OK,
        );
    }
}

#[cfg(not(windows))]
fn show_startup_error_dialog(_message: &str) {}

/// Attaches to an existing parent console on Windows (e.g., when launched from
/// PowerShell, cmd.exe, or Windows Terminal) without ever creating a new
/// console window when launched from Explorer or another GUI parent.
///
/// Any stdout/stderr handle already redirected to a file or pipe is preserved
/// so shell redirection (`>`, `2>`, `|`, `Command::output()`) stays intact.
#[cfg(windows)]
fn attach_parent_console_if_present() {
    use core::ffi::c_void;
    use core::ptr;

    type Handle = *mut c_void;
    type Bool = i32;

    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const FILE_TYPE_UNKNOWN: u32 = 0;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> Bool;
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn SetStdHandle(n_std_handle: u32, h_handle: Handle) -> Bool;
        fn GetFileType(h_file: Handle) -> u32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
    }

    fn has_usable_std_handle(handle: Handle) -> bool {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        // SAFETY: Read-only Win32 query on a non-null handle returned by GetStdHandle.
        unsafe { GetFileType(handle) != FILE_TYPE_UNKNOWN }
    }

    fn open_conout() -> Handle {
        // UTF-16 NUL-terminated "CONOUT$"
        const CONOUT_W: [u16; 8] = [
            b'C' as u16,
            b'O' as u16,
            b'N' as u16,
            b'O' as u16,
            b'U' as u16,
            b'T' as u16,
            b'$' as u16,
            0,
        ];
        // SAFETY: Static NUL-terminated UTF-16 device name with valid flags.
        unsafe {
            CreateFileW(
                CONOUT_W.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        }
    }

    // SAFETY: Standard handle queries and optional attachment to an already-existing
    // parent console; never allocates a new console window.
    unsafe {
        let prev_out = GetStdHandle(STD_OUTPUT_HANDLE);
        let prev_err = GetStdHandle(STD_ERROR_HANDLE);
        let out_redirected = has_usable_std_handle(prev_out);
        let err_redirected = has_usable_std_handle(prev_err);

        if out_redirected && err_redirected {
            return;
        }

        if AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            if out_redirected {
                let _ = SetStdHandle(STD_OUTPUT_HANDLE, prev_out);
            } else if !has_usable_std_handle(GetStdHandle(STD_OUTPUT_HANDLE)) {
                let h = open_conout();
                if has_usable_std_handle(h) {
                    let _ = SetStdHandle(STD_OUTPUT_HANDLE, h);
                }
            }

            if err_redirected {
                let _ = SetStdHandle(STD_ERROR_HANDLE, prev_err);
            } else if !has_usable_std_handle(GetStdHandle(STD_ERROR_HANDLE)) {
                let h = open_conout();
                if has_usable_std_handle(h) {
                    let _ = SetStdHandle(STD_ERROR_HANDLE, h);
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn attach_parent_console_if_present() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_usage_displays_palepale_v_program_name() {
        let ctx = cli_context();
        assert_eq!(ctx.program_name, "palepale-v");
        let usage = loader_core::format_usage(&ctx);
        assert!(usage.starts_with("palepale-v clean-BCD loader CLI\n"));
        assert!(usage.contains("palepale-v <SUBCOMMAND> [OPTIONS]"));
        assert!(usage.contains("--port-root <PATH>          Explicit path to the palepale-v workspace root"));
        assert!(!usage.contains("hyper-v-rs clean-BCD"));
        assert!(!usage.contains("hyper-v-rs-loader"));
        assert!(!usage.to_ascii_lowercase().contains("hyper-v-rs"));
        assert!(!usage.to_ascii_lowercase().contains("hyperv-rs"));
    }
}
