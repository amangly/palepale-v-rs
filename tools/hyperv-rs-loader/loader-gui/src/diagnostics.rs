//! Read-only, privacy-preserving projection of one selected desktop startup log.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const MAX_TAIL_BYTES: u64 = 64 * 1024;
const RECORD_PREFIX: &[u8] = b" desktop startup failed: ";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartupSummary {
    pub latest: Option<StartupIssue>,
    pub records: usize,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupIssue {
    Hresult800700Aa,
    Hresult8000Ffff,
    Hresult80070005,
    RuntimeNotFound,
    Unclassified,
}

impl StartupIssue {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hresult800700Aa => "Reported HRESULT 0x800700AA",
            Self::Hresult8000Ffff => "Reported HRESULT 0x8000FFFF",
            Self::Hresult80070005 => "Reported HRESULT 0x80070005",
            Self::RuntimeNotFound => "WebView runtime not found (reported)",
            Self::Unclassified => "Unclassified desktop startup failure",
        }
    }
}

/// Read complete records in file order, using the length observed on opening
/// the file. `truncated` indicates that earlier bytes fell outside the tail cap.
/// The caller selects an ordinary local file. This reader does not verify drive
/// mappings or take a snapshot of an active log.
pub fn read_startup_summary(path: &Path) -> io::Result<StartupSummary> {
    #[cfg(windows)]
    require_disk_path(path)?;

    require_regular_file(&fs::symlink_metadata(path).map_err(error_kind_only)?)?;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        // If the final entry changed to a link after the check, open the link itself.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(path).map_err(error_kind_only)?;
    let metadata = file.metadata().map_err(error_kind_only)?;
    require_regular_file(&metadata)?;

    let size = metadata.len();
    let start = size.saturating_sub(MAX_TAIL_BYTES);
    let truncated = start != 0;
    let first_line_clipped = if truncated {
        // This single byte is used only to distinguish a clipped fragment from
        // a whole line starting exactly at the boundary, never as record data.
        let mut preceding = [0];
        file.seek(SeekFrom::Start(start - 1))
            .map_err(error_kind_only)?;
        file.read_exact(&mut preceding).map_err(error_kind_only)?;
        preceding[0] != b'\n'
    } else {
        false
    };

    let mut tail = vec![0; (size - start) as usize];
    file.read_exact(&mut tail).map_err(error_kind_only)?;

    let mut summary = StartupSummary {
        latest: None,
        records: 0,
        truncated,
    };
    for line in tail
        .split_inclusive(|&byte| byte == b'\n')
        .skip(first_line_clipped as usize)
    {
        // An unterminated final line could still be getting written.
        let Some(line) = line.strip_suffix(b"\n") else {
            break;
        };
        if let Some(issue) = parse_startup_record(line.strip_suffix(b"\r").unwrap_or(line)) {
            summary.latest = Some(issue);
            summary.records += 1;
        }
    }
    Ok(summary)
}

#[cfg(windows)]
fn require_disk_path(path: &Path) -> io::Result<()> {
    use std::path::{Component, Prefix};

    let disk_path = match path.components().next() {
        Some(Component::Prefix(prefix)) => {
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        // Reject incomplete namespace paths as well, before Windows normalizes them.
        _ => !matches!(
            path.as_os_str().as_encoded_bytes(),
            [b'\\' | b'/', b'\\' | b'/', ..]
        ),
    };
    if disk_path {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a local file path",
        ))
    }
}

fn require_regular_file(metadata: &fs::Metadata) -> io::Result<()> {
    let regular = metadata.is_file();
    #[cfg(windows)]
    let regular = {
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_ATTRIBUTE_DEVICE: u32 = 0x0040;
        regular
            && metadata.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)
                == 0
    };
    if regular {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ))
    }
}

fn error_kind_only(error: io::Error) -> io::Error {
    // Keep the I/O error category without any contextual text from the filesystem.
    error.kind().into()
}

fn parse_startup_record(line: &[u8]) -> Option<StartupIssue> {
    let mut parts = line.strip_prefix(b"[")?.splitn(2, |&byte| byte == b']');
    let timestamp = parts.next()?;
    if timestamp.is_empty() || !timestamp.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let message = parts.next()?.strip_prefix(RECORD_PREFIX)?;
    Some(classify(message))
}

fn classify(message: &[u8]) -> StartupIssue {
    const INDICATORS: &[(&[u8], StartupIssue)] = &[
        (b"0x800700AA", StartupIssue::Hresult800700Aa),
        (b"0x8000FFFF", StartupIssue::Hresult8000Ffff),
        (b"0x80070005", StartupIssue::Hresult80070005),
        (
            b"Could not find the webview runtime",
            StartupIssue::RuntimeNotFound,
        ),
    ];
    let mut matches = INDICATORS
        .iter()
        .filter_map(|&(indicator, issue)| contains_indicator(message, indicator).then_some(issue));
    match (matches.next(), matches.next()) {
        (Some(issue), None) => issue,
        // Missing or conflicting indicators do not establish a classification.
        _ => StartupIssue::Unclassified,
    }
}

fn contains_indicator(message: &[u8], indicator: &[u8]) -> bool {
    fn is_word(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    message
        .windows(indicator.len())
        .enumerate()
        .any(|(start, window)| {
            window == indicator
                && (start == 0 || !is_word(message[start - 1]))
                && !message
                    .get(start + indicator.len())
                    .copied()
                    .is_some_and(is_word)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scratch_dir() -> PathBuf {
        let dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(|root| PathBuf::from(root).join("tmp").join("gpui-tests"))
            .unwrap_or_else(|| std::env::temp_dir().join("hvrs-gpui-tests"));
        fs::create_dir_all(&dir).expect("create test scratch directory");
        dir
    }

    struct TestLog(PathBuf);

    impl TestLog {
        fn new(contents: &[u8]) -> Self {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            loop {
                let path = scratch_dir().join(format!(
                    "hvrs-startup-summary-test-{}-{}.log",
                    std::process::id(),
                    NEXT_ID.fetch_add(1, Ordering::Relaxed),
                ));
                let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!(
                        "create synthetic startup log {:?}: {:?}",
                        path,
                        error.kind()
                    ),
                };
                let log = Self(path);
                let result = file.write_all(contents);
                drop(file);
                result.expect("write synthetic startup log");
                return log;
            }
        }
    }

    impl Drop for TestLog {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn summarize(contents: &[u8]) -> StartupSummary {
        read_startup_summary(&TestLog::new(contents).0).expect("read synthetic startup log")
    }

    #[test]
    fn empty_and_unrelated_files_have_no_records() {
        let empty = StartupSummary {
            latest: None,
            records: 0,
            truncated: false,
        };
        assert_eq!(summarize(b""), empty);
        assert_eq!(
            summarize(
                b"HRESULT(0x800700AA)\n\
                        [1] desktop startup succeeded: 0x80070005\n\
                        [2] Desktop startup failed: 0x80070005\n\
                        [3] desktop startup failed:0x80070005\n\
                        [+4] desktop startup failed: 0x80070005\n\
                        [] desktop startup failed: 0x80070005\n\
                        x[5] desktop startup failed: Could not find the webview runtime\n"
            ),
            empty,
        );
    }

    #[test]
    fn recognizes_known_indicators_and_uses_file_order_for_latest() {
        let cases: &[(&[u8], StartupIssue, &str)] = &[
            (
                b"[1795955797] desktop startup failed: Create desktop window 'main': runtime error: failed to create webview: WebView2 error: WindowsError(Error { code: HRESULT(0x800700AA), message: \"The requested resource is in use.\" })\n",
                StartupIssue::Hresult800700Aa,
                "Reported HRESULT 0x800700AA",
            ),
            (
                b"[3] desktop startup failed: HRESULT(0x8000FFFF)\n",
                StartupIssue::Hresult8000Ffff,
                "Reported HRESULT 0x8000FFFF",
            ),
            (
                b"[2] desktop startup failed: 0x80070005\n",
                StartupIssue::Hresult80070005,
                "Reported HRESULT 0x80070005",
            ),
            (
                b"[1] desktop startup failed: Could not find the webview runtime\r\n",
                StartupIssue::RuntimeNotFound,
                "WebView runtime not found (reported)",
            ),
            (
                b"[4] desktop startup failed: SomeOtherCode_0x800700AA 0x8000FFFF1 Could not find the webview runtimes\n",
                StartupIssue::Unclassified,
                "Unclassified desktop startup failure",
            ),
        ];
        let mut log = Vec::new();
        for (index, &(line, issue, label)) in cases.iter().enumerate() {
            log.extend_from_slice(line);
            let summary = summarize(&log);
            assert_eq!(
                summary,
                StartupSummary {
                    latest: Some(issue),
                    records: index + 1,
                    truncated: false
                }
            );
            assert_eq!(summary.latest.map(StartupIssue::label), Some(label));
        }
    }

    #[test]
    fn does_not_choose_between_conflicting_indicators() {
        let summary =
            summarize(b"[1] desktop startup failed: HRESULT(0x800700AA) or HRESULT(0x80070005)\n");
        assert_eq!(summary.latest, Some(StartupIssue::Unclassified));
    }

    #[test]
    fn exposes_only_fixed_labels_and_summary_fields_even_with_invalid_utf8() {
        let log = TestLog::new(b"[1234567890] desktop startup failed: HRESULT(0x80070005): private-message C:\\Users\\synthetic-user\\secret.log \xff\n");
        let summary = read_startup_summary(&log.0).unwrap();
        assert_eq!(
            summary.latest.map(StartupIssue::label),
            Some("Reported HRESULT 0x80070005")
        );
        let projection = format!("{summary:?}");
        for private_value in [
            "1234567890",
            "private-message",
            "synthetic-user",
            "secret.log",
            "hvrs-startup-summary-test",
        ] {
            assert!(!projection.contains(private_value));
        }
    }

    #[test]
    fn tail_keeps_aligned_lines_and_ignores_fragments_with_record_like_prefixes() {
        let old = b"[1] desktop startup failed: HRESULT(0x8000FFFF)\n";
        let kept = b"[2] desktop startup failed: Could not find the webview runtime\n";
        let mut tail = b"[3] desktop startup failed: HRESULT(0x80070005)\r\n".to_vec();
        tail.resize(64 * 1024 - kept.len() - 1, b'x');
        tail.push(b'\n');
        tail.extend_from_slice(kept);
        assert_eq!(
            summarize(&tail),
            StartupSummary {
                latest: Some(StartupIssue::RuntimeNotFound),
                records: 2,
                truncated: false
            }
        );
        assert_eq!(
            summarize(&[&old[..], &tail].concat()),
            StartupSummary {
                latest: Some(StartupIssue::RuntimeNotFound),
                records: 2,
                truncated: true
            }
        );
        assert_eq!(
            summarize(&[&old[..], b"x", &tail].concat()),
            StartupSummary {
                latest: Some(StartupIssue::RuntimeNotFound),
                records: 1,
                truncated: true
            }
        );
    }

    #[test]
    fn drops_unterminated_and_oversized_lines() {
        let summary = summarize(
            b"[1] desktop startup failed: 0x80070005\r\n[2] desktop startup failed: 0x800700AA\r",
        );
        assert_eq!(
            summary,
            StartupSummary {
                latest: Some(StartupIssue::Hresult80070005),
                records: 1,
                truncated: false
            }
        );

        let mut long = b"[1] desktop startup failed: 0x800700AA".to_vec();
        long.resize(64 * 1024 + 1, b'x');
        long.push(b'\n');
        assert_eq!(
            summarize(&long),
            StartupSummary {
                latest: None,
                records: 0,
                truncated: true
            }
        );
    }

    #[test]
    fn rejects_directories() {
        let error = read_startup_summary(&std::env::temp_dir()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "expected a regular file");
    }

    #[cfg(windows)]
    #[test]
    fn rejects_unc_and_device_prefixes_in_path_preflight() {
        for path in [
            r"\\example.invalid\share\fixture.log",
            r"\\example.invalid",
            r"\\?\UNC\example.invalid\share\fixture.log",
            r"\\.\pipe\fixture",
        ] {
            assert_eq!(
                require_disk_path(Path::new(path)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(require_disk_path(Path::new(r"C:\fixture.log")).is_ok());
    }
}
