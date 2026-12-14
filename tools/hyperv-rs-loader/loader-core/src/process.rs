//! Shared child-process creation helpers ensuring Windows child processes never
//! create or flash a console window (`CREATE_NO_WINDOW`).

use std::ffi::OsStr;
use std::process::Command;

/// Win32 `CreateProcessW` creation flag (`0x0800_0000`) that suppresses
/// creation of a console window for console-subsystem child processes while
/// preserving redirected/piped stdio handles.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Minimal abstraction over setting Windows process creation flags so the
/// shared no-window helper can be unit-tested directly.
pub trait CreationFlagsExt {
    fn set_creation_flags(&mut self, flags: u32) -> &mut Self;
}

#[cfg(windows)]
impl CreationFlagsExt for Command {
    fn set_creation_flags(&mut self, flags: u32) -> &mut Self {
        std::os::windows::process::CommandExt::creation_flags(self, flags)
    }
}

/// Applies [`CREATE_NO_WINDOW`] (`0x0800_0000`) to a command builder.
pub fn apply_no_window_flags<C: CreationFlagsExt>(cmd: &mut C) -> &mut C {
    cmd.set_creation_flags(CREATE_NO_WINDOW)
}

/// Creates a [`Command`] pre-configured with [`CREATE_NO_WINDOW`] on Windows so
/// spawned child processes never flash a console window.
pub fn command_no_window<S: AsRef<OsStr>>(program: S) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        apply_no_window_flags(&mut cmd);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockCommand {
        creation_flags: Option<u32>,
    }

    impl CreationFlagsExt for MockCommand {
        fn set_creation_flags(&mut self, flags: u32) -> &mut Self {
            self.creation_flags = Some(flags);
            self
        }
    }

    #[test]
    fn apply_no_window_flags_sets_create_no_window() {
        let mut mock = MockCommand::default();
        apply_no_window_flags(&mut mock);
        assert_eq!(mock.creation_flags, Some(CREATE_NO_WINDOW));
        assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);
    }

    #[cfg(windows)]
    #[test]
    fn command_no_window_preserves_stdout_capture() {
        let out = command_no_window("cmd")
            .args(["/C", "echo hvrs-no-window-ok"])
            .output()
            .expect("spawn cmd with CREATE_NO_WINDOW");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("hvrs-no-window-ok"), "unexpected stdout: {stdout:?}");
    }
}
