//! Best-effort startup failure recording outside the native event loop.

use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

fn append_error(path: &Path, error: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // One physical record per failure; platform text cannot forge another log entry.
    let detail = error.replace(['\r', '\n'], " ");
    writeln!(file, "[{now}] desktop startup failed: GPUI: {detail}")
}

pub fn candidate_log_paths() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(roaming) = std::env::var_os("APPDATA") {
        candidates.push(PathBuf::from(roaming).join("palepale-v").join("startup.log"));
    }
    if let Ok(executable) = std::env::current_exe()
        && let Some(parent) = executable.parent()
    {
        candidates.push(parent.join("palepale-v-startup.log"));
    }
    candidates
}

pub fn default_log_path_hint() -> String {
    candidate_log_paths()
        .into_iter()
        .next()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| r"%APPDATA%\palepale-v\startup.log".to_string())
}

pub fn report(error: &str, persist: bool) -> String {
    let candidates = if persist {
        candidate_log_paths()
    } else {
        Vec::new()
    };
    let log = candidates
        .into_iter()
        .find(|path| append_error(path, error).is_ok());
    let note = if let Some(path) = log {
        format!("\n\nDiagnostic log: {}", path.display())
    } else if persist {
        "\n\nThe diagnostic log could not be written. Copy this message for local diagnostics."
            .into()
    } else {
        String::new()
    };
        format!("palepale-v could not open its native window.\n\n{error}{note}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_log_appends_complete_single_line_records() {
        let dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(|root| PathBuf::from(root).join("tmp").join("gpui-tests"))
            .unwrap_or_else(|| std::env::temp_dir().join("hvrs-gpui-tests"));
        std::fs::create_dir_all(&dir).expect("create test scratch directory");
        let path = dir.join(format!("hvrs-gpui-startup-{}.log", std::process::id()));
        let prefix = std::fs::read(&path).unwrap_or_default();
        append_error(&path, "synthetic graphics failure\nsecond line").unwrap();
        append_error(&path, "second synthetic failure").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(&prefix));
        let new = std::str::from_utf8(&bytes[prefix.len()..]).unwrap();
        assert_eq!(new.lines().count(), 2);
        assert!(
            new.lines()
                .all(|line| line.contains(" desktop startup failed: GPUI: "))
        );
        assert!(new.contains("synthetic graphics failure second line"));
        assert!(new.ends_with('\n'));
        assert_eq!(path.parent(), Some(dir.as_path()));
        if prefix.is_empty() {
            std::fs::remove_file(&path).unwrap();
        } else {
            std::fs::write(&path, prefix).unwrap();
        }
    }

    #[test]
    fn fixture_reporting_stays_in_memory() {
        let message = report("synthetic fixture failure", false);
        assert!(message.contains("palepale-v"));
        assert!(message.contains("synthetic fixture failure"));
        assert!(!message.contains("Diagnostic log:"));
    }

    #[test]
    fn candidate_log_paths_use_palepale_v() {
        let paths = candidate_log_paths();
        assert!(!paths.is_empty());
        assert!(paths.iter().any(|p| {
            p.file_name().and_then(|s| s.to_str()) == Some("palepale-v-startup.log")
                || (p.file_name().and_then(|s| s.to_str()) == Some("startup.log")
                    && p.parent()
                        .and_then(|d| d.file_name())
                        .and_then(|s| s.to_str())
                        == Some("palepale-v"))
        }));
        for path in &paths {
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            assert!(
                !fname.to_ascii_lowercase().contains("hyper-v-rs"),
                "startup log filename must not retain old product name: {fname}"
            );
        }
        assert!(default_log_path_hint().to_ascii_lowercase().contains("palepale-v"));
    }
}
