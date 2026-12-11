//! Unified single-executable entry point for `hyper-v-rs-loader.exe`:
//! - When invoked with CLI arguments: runs the shared `loader-core` CLI
//!   subcommands (using the embedded verified companion bundle) and exits.
//! - When invoked with no arguments: launches the minimal glassmorphism GPUI
//!   control panel and embedded usermode REPL.

mod app;
mod bridge;
mod embedded;

pub(crate) use loader_gui::theme;
pub(crate) use loader_gui::ui;

use std::process::ExitCode;

use gpui::{
    App, Application, Bounds, KeyBinding, TitlebarOptions, WindowBounds, WindowOptions,
    prelude::*, px, size,
};

use crate::app::{DismissModal, LoaderApp, QuitApp};

fn main() -> ExitCode {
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
        let ctx = loader_core::CliContext {
            program_name: "hyper-v-rs-loader",
            embedded: Some(&embedded::EMBEDDED_ARTIFACTS),
        };
        return loader_core::run_cli_exit_code(&clean_args, &ctx);
    }

    Application::new().run(move |cx: &mut App| {
        cx.bind_keys([
            KeyBinding::new("escape", DismissModal, None),
            KeyBinding::new("ctrl-q", QuitApp, None),
        ]);

        cx.on_action(|_: &QuitApp, cx| cx.quit());
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let bounds = Bounds::centered(None, size(px(900.0), px(640.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(760.0), px(540.0))),
            is_resizable: true,
            titlebar: Some(TitlebarOptions {
                title: Some("hyper-v-rs".into()),
                appears_transparent: false,
                traffic_light_position: None,
            }),
            focus: true,
            show: true,
            ..Default::default()
        };

        let init_elevation = elevation_status.clone();
        cx.open_window(options, move |window, cx| {
            let elev = init_elevation.clone();
            cx.new(|cx| LoaderApp::new(window, cx, elev))
        })
        .expect("failed to open loader-gui window");

        cx.activate(true);
    });

    ExitCode::SUCCESS
}
