use std::any::Any;
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use usermode::util::file::{read_bytes, read_text, write_bytes};

const CHILD_HELPER_TEST_NAME: &str = "log_macros_subprocess_child_helper";
const CHILD_CASE_ENV: &str = "HYPER_V_RS_UTIL_LOG_CHILD_CASE";
const CHILD_TOKEN_ENV: &str = "HYPER_V_RS_UTIL_LOG_CHILD_TOKEN";
const CHILD_TIMEOUT: Duration = Duration::from_secs(10);
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_READY_BYTES: usize = 8 * 1024;
const MAX_NESTED_COMPONENTS: usize = 8;

static NEXT_FIXTURE_ID: AtomicU64 = AtomicU64::new(0);
static NEXT_CHILD_TOKEN_ID: AtomicU64 = AtomicU64::new(0);

fn is_single_normal_component(name: &OsStr) -> bool {
    let mut comps = Path::new(name).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(comp)), None) if comp == name
    )
}

fn is_non_symlink_dir(meta: &fs::Metadata) -> bool {
    let ft = meta.file_type();
    ft.is_dir() && !ft.is_symlink()
}

fn is_non_symlink_file(meta: &fs::Metadata) -> bool {
    let ft = meta.file_type();
    ft.is_file() && !ft.is_symlink()
}

fn restore_non_symlink_dir_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !is_non_symlink_dir(&meta) {
        return;
    }
    let mut perms = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = perms.mode();
        if mode & 0o700 != 0o700 || perms.readonly() {
            perms.set_mode(mode | 0o700);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn assert_path_absent(path: &Path, label: &str) {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => panic!(
            "{label} ({}) absence check failed with non-NotFound error ({:?}): {err}",
            path.display(),
            err.kind()
        ),
        Ok(meta) => panic!(
            "{label} ({}) unexpectedly exists (file_type={:?})",
            path.display(),
            meta.file_type()
        ),
    }
}

fn is_safe_owned_target(root: &Path, target: &Path) -> bool {
    if !root.is_absolute() || !target.is_absolute() || target == root {
        return false;
    }
    let Ok(rel) = target.strip_prefix(root) else {
        return false;
    };
    let mut reconstructed = root.to_path_buf();
    let mut depth = 0usize;
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return false;
        };
        if !is_single_normal_component(part) {
            return false;
        }
        depth += 1;
        if depth > MAX_NESTED_COMPONENTS {
            return false;
        }
        reconstructed.push(part);
    }
    depth >= 1 && reconstructed.as_os_str() == target.as_os_str()
}

struct TempDirFixture {
    temp_base: PathBuf,
    dir: PathBuf,
    owned_files: Vec<PathBuf>,
    owned_subdirs: Vec<PathBuf>,
}

impl TempDirFixture {
    fn new(tag: &str) -> Self {
        assert!(
            !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "fixture tag must be non-empty ASCII identifier"
        );

        let base = std::env::temp_dir();
        assert!(base.is_absolute(), "temp_dir must be absolute");
        assert!(base.is_dir(), "temp_dir must exist and be a directory");

        let pid = std::process::id();
        let seq = NEXT_FIXTURE_ID.fetch_add(1, Ordering::Relaxed);

        for attempt in 0u32..128 {
            let name = format!("hyper_v_rs_util_file_t174_{pid}_{seq}_{attempt}_{tag}");
            let candidate = base.join(&name);
            assert!(candidate.is_absolute());
            assert!(candidate.starts_with(&base));
            assert_ne!(candidate, base);
            assert_eq!(candidate.parent(), Some(base.as_path()));
            assert!(is_safe_owned_target(&base, &candidate));

            match fs::create_dir(&candidate) {
                Ok(()) => {
                    let fixture = Self {
                        temp_base: base,
                        dir: candidate,
                        owned_files: Vec::new(),
                        owned_subdirs: Vec::new(),
                    };
                    let meta =
                        fs::symlink_metadata(&fixture.dir).expect("stat newly created fixture dir");
                    assert!(
                        is_non_symlink_dir(&meta),
                        "newly created fixture root must be a real directory"
                    );
                    assert!(
                        fs::read_dir(&fixture.dir)
                            .expect("read newly created fixture dir")
                            .next()
                            .is_none(),
                        "newly created fixture dir must be empty"
                    );
                    return fixture;
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    panic!(
                        "failed to create fixture dir {}: {err}",
                        candidate.display()
                    );
                }
            }
        }

        panic!("exhausted unique tempdir attempts for tag `{tag}`");
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn assert_single_normal_component(name: &OsStr) {
        assert!(
            is_single_normal_component(name),
            "child name must be a single normal path component without separators or dot normalization"
        );
    }

    fn validate_owned_target(&self, path: &Path) {
        assert!(
            is_safe_owned_target(&self.dir, path),
            "target path {} is not a valid bounded owned target under {}",
            path.display(),
            self.dir.display()
        );
    }

    fn track_owned_subdir(&mut self, path: PathBuf) {
        self.validate_owned_target(&path);
        if !self.owned_subdirs.contains(&path) {
            self.owned_subdirs.push(path);
        }
    }

    fn track_owned_file(&mut self, path: PathBuf) {
        self.validate_owned_target(&path);
        if !self.owned_files.contains(&path) {
            self.owned_files.push(path);
        }
    }

    fn file_path(&mut self, name: impl AsRef<OsStr>) -> PathBuf {
        let name = name.as_ref();
        Self::assert_single_normal_component(name);
        let path = self.dir.join(name);
        assert_eq!(path.parent(), Some(self.dir.as_path()));
        self.track_owned_file(path.clone());
        path
    }

    fn subdir_path(&mut self, name: impl AsRef<OsStr>) -> PathBuf {
        let name = name.as_ref();
        Self::assert_single_normal_component(name);
        let path = self.dir.join(name);
        assert_eq!(path.parent(), Some(self.dir.as_path()));
        self.validate_owned_target(&path);
        fs::create_dir(&path).expect("create owned fixture subdirectory");
        self.track_owned_subdir(path.clone());
        let meta = fs::symlink_metadata(&path).expect("stat newly created fixture subdirectory");
        assert!(
            is_non_symlink_dir(&meta),
            "newly created fixture subdirectory must be a real directory"
        );
        path
    }

    fn nested_file_path<I, S>(&mut self, components: I) -> PathBuf
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let parts: Vec<OsString> = components
            .into_iter()
            .map(|c| {
                let s = c.as_ref();
                Self::assert_single_normal_component(s);
                s.to_os_string()
            })
            .collect();
        assert!(
            (1..=MAX_NESTED_COMPONENTS).contains(&parts.len()),
            "nested relative path depth must be in 1..={MAX_NESTED_COMPONENTS}, got {}",
            parts.len()
        );

        let mut cur = self.dir.clone();
        let last_idx = parts.len() - 1;
        for (idx, part) in parts.iter().enumerate() {
            cur.push(part);
            if idx < last_idx {
                self.track_owned_subdir(cur.clone());
            } else {
                self.track_owned_file(cur.clone());
            }
        }
        cur
    }

    fn create_nested_subdir<I, S>(&mut self, components: I) -> PathBuf
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let parts: Vec<OsString> = components
            .into_iter()
            .map(|c| {
                let s = c.as_ref();
                Self::assert_single_normal_component(s);
                s.to_os_string()
            })
            .collect();
        assert!(
            (1..=MAX_NESTED_COMPONENTS).contains(&parts.len()),
            "nested relative subdir depth must be in 1..={MAX_NESTED_COMPONENTS}, got {}",
            parts.len()
        );

        let mut cur = self.dir.clone();
        for part in &parts {
            cur.push(part);
            self.validate_owned_target(&cur);
            match fs::create_dir(&cur) {
                Ok(()) => {
                    self.track_owned_subdir(cur.clone());
                    let meta = fs::symlink_metadata(&cur)
                        .expect("stat newly created owned nested subdirectory");
                    assert!(
                        is_non_symlink_dir(&meta),
                        "newly created nested subdirectory must be a real directory"
                    );
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur).unwrap_or_else(|meta_err| {
                        panic!(
                            "failed to stat existing nested path {}: {meta_err}",
                            cur.display()
                        )
                    });
                    assert!(
                        is_non_symlink_dir(&meta),
                        "existing nested path {} is not a real directory",
                        cur.display()
                    );
                    self.track_owned_subdir(cur.clone());
                }
                Err(err) => panic!(
                    "failed to create owned nested fixture subdirectory {}: {err}",
                    cur.display()
                ),
            }
        }
        cur
    }
}

impl Drop for TempDirFixture {
    fn drop(&mut self) {
        // Bounded lexical and non-following metadata checks scope cleanup to known
        // owned paths; they do not protect against a hostile concurrent filesystem
        // namespace traversal.
        if !self.temp_base.is_absolute()
            || !self.dir.is_absolute()
            || !self.dir.starts_with(&self.temp_base)
            || self.dir == self.temp_base
            || self.dir.parent() != Some(self.temp_base.as_path())
            || !is_safe_owned_target(&self.temp_base, &self.dir)
        {
            return;
        }

        // First restore verified owned root and ancestor directories shallow-to-deep
        // so readonly parent dirs (e.g. POSIX 0555 parents, which forbid child unlink
        // until restored; not an observed Windows failure) permit descendant removal.
        restore_non_symlink_dir_writable(&self.dir);
        let mut subdirs_shallow_to_deep: Vec<&PathBuf> = self
            .owned_subdirs
            .iter()
            .filter(|subdir| is_safe_owned_target(&self.dir, subdir))
            .collect();
        subdirs_shallow_to_deep.sort_by_key(|p| p.components().count());
        for subdir in &subdirs_shallow_to_deep {
            restore_non_symlink_dir_writable(subdir);
        }

        for file in self.owned_files.iter().rev() {
            if is_safe_owned_target(&self.dir, file) {
                if let Ok(meta) = fs::symlink_metadata(file) {
                    if is_non_symlink_file(&meta) {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(file, perms);
                        }
                        let _ = fs::remove_file(file);
                    }
                }
            }
        }

        for subdir in subdirs_shallow_to_deep.into_iter().rev() {
            if let Ok(meta) = fs::symlink_metadata(subdir) {
                if is_non_symlink_dir(&meta) {
                    let _ = fs::remove_dir(subdir);
                }
            }
        }

        if let Ok(meta) = fs::symlink_metadata(&self.dir) {
            if is_non_symlink_dir(&meta) {
                let _ = fs::remove_dir(&self.dir);
            }
        }
    }
}

#[test]
fn write_and_read_bytes_binary_zero_newline_nul_ctrl_z_and_invalid_utf8() {
    let mut fixture = TempDirFixture::new("binary_roundtrip");

    let empty_path = fixture.file_path("empty.bin");
    assert!(write_bytes(&empty_path, &[]));
    assert_eq!(fs::metadata(&empty_path).unwrap().len(), 0);
    assert_eq!(fs::read(&empty_path).unwrap(), Vec::<u8>::new());
    assert_eq!(read_bytes(&empty_path), Vec::<u8>::new());
    assert_eq!(read_text(&empty_path), Some(String::new()));

    let all_bytes_path = fixture.file_path("all256.bin");
    let all_bytes: Vec<u8> = (0u8..=255u8).collect();
    assert!(write_bytes(&all_bytes_path, &all_bytes));
    assert_eq!(fs::metadata(&all_bytes_path).unwrap().len(), 256);
    assert_eq!(fs::read(&all_bytes_path).unwrap(), all_bytes);
    assert_eq!(read_bytes(&all_bytes_path), all_bytes);
    assert_eq!(read_text(&all_bytes_path), None);

    let sentinels_path = fixture.file_path("sentinels.bin");
    let sentinels: [u8; 12] = [
        0x00, 0x0A, 0x0D, 0x0D, 0x0A, 0x1A, 0x41, 0x00, 0x80, 0xC0, 0xFE, 0xFF,
    ];
    assert!(write_bytes(&sentinels_path, &sentinels));
    assert_eq!(fs::read(&sentinels_path).unwrap(), sentinels);
    assert_eq!(
        read_bytes(&sentinels_path),
        vec![
            0x00, 0x0A, 0x0D, 0x0D, 0x0A, 0x1A, 0x41, 0x00, 0x80, 0xC0, 0xFE, 0xFF
        ]
    );
    assert_eq!(read_text(&sentinels_path), None);

    // Independent OS-seeded binary file read through production helpers.
    let seeded_bin_path = fixture.file_path("os_seeded.bin");
    let mut seeded_payload = sentinels.to_vec();
    seeded_payload.extend_from_slice(&all_bytes);
    fs::write(&seeded_bin_path, &seeded_payload).expect("seed binary file via std::fs::write");
    assert_eq!(read_bytes(&seeded_bin_path), seeded_payload);
    assert_eq!(read_text(&seeded_bin_path), None);
}

#[test]
fn write_bytes_truncates_existing_file_to_shorter_and_empty_payloads() {
    let mut fixture = TempDirFixture::new("write_truncate");
    let path = fixture.file_path("target.bin");

    let initial = vec![0xAAu8; 64];
    assert!(write_bytes(&path, &initial));
    assert_eq!(fs::read(&path).unwrap(), initial);
    assert_eq!(read_bytes(&path), initial);

    let shorter: [u8; 5] = [0x01, 0x02, 0x00, 0x0A, 0xFF];
    assert!(write_bytes(&path, &shorter));
    assert_eq!(fs::metadata(&path).unwrap().len(), 5);
    assert_eq!(fs::read(&path).unwrap(), shorter);
    assert_eq!(read_bytes(&path), vec![0x01, 0x02, 0x00, 0x0A, 0xFF]);

    assert!(write_bytes(&path, &[]));
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    assert_eq!(fs::read(&path).unwrap(), Vec::<u8>::new());
    assert_eq!(read_bytes(&path), Vec::<u8>::new());

    // Independent OS-seeded larger file truncated by write_bytes and verified via std::fs::read.
    let seeded_path = fixture.file_path("seeded_truncate.bin");
    fs::write(&seeded_path, vec![0xCCu8; 48]).expect("seed file for truncation");
    assert!(write_bytes(&seeded_path, &[0x12, 0x34]));
    assert_eq!(fs::read(&seeded_path).unwrap(), vec![0x12, 0x34]);
}

#[test]
fn read_text_roundtrip_utf8_newlines_nul_and_invalid_utf8_rejection() {
    let mut fixture = TempDirFixture::new("read_text");

    let valid_path = fixture.file_path("valid.txt");
    let text = "line1\nline2\r\nmid\0end café 日本語";
    assert!(write_bytes(&valid_path, text.as_bytes()));
    assert_eq!(fs::read(&valid_path).unwrap(), text.as_bytes());
    assert_eq!(read_text(&valid_path), Some(text.to_string()));
    assert_eq!(read_bytes(&valid_path), text.as_bytes().to_vec());

    // Independent OS-seeded valid UTF-8 text read through production helpers.
    let seeded_text_path = fixture.file_path("os_seeded_valid.txt");
    let seeded_text = "seeded\nline2\r\nwith\0nul café 日本語";
    fs::write(&seeded_text_path, seeded_text.as_bytes())
        .expect("seed UTF-8 text via std::fs::write");
    assert_eq!(read_text(&seeded_text_path), Some(seeded_text.to_string()));
    assert_eq!(
        read_bytes(&seeded_text_path),
        seeded_text.as_bytes().to_vec()
    );

    let invalid_mid_path = fixture.file_path("invalid_mid.bin");
    let invalid_mid: [u8; 3] = [0x61, 0xFF, 0x62];
    assert!(write_bytes(&invalid_mid_path, &invalid_mid));
    assert_eq!(fs::read(&invalid_mid_path).unwrap(), invalid_mid);
    assert_eq!(read_bytes(&invalid_mid_path), vec![0x61, 0xFF, 0x62]);
    assert_eq!(read_text(&invalid_mid_path), None);

    let overlong_path = fixture.file_path("overlong.bin");
    let overlong: [u8; 2] = [0xC0, 0xAF];
    assert!(write_bytes(&overlong_path, &overlong));
    assert_eq!(fs::read(&overlong_path).unwrap(), overlong);
    assert_eq!(read_bytes(&overlong_path), vec![0xC0, 0xAF]);
    assert_eq!(read_text(&overlong_path), None);

    for (name, raw) in [
        ("truncated_2byte.bin", &[0xC3u8][..]),
        ("truncated_3byte.bin", &[0xE6u8, 0x97u8][..]),
        ("surrogate_utf8.bin", &[0xEDu8, 0xA0u8, 0x80u8][..]),
    ] {
        let path = fixture.file_path(name);
        fs::write(&path, raw).expect("seed invalid UTF-8 bytes via std::fs::write");
        assert_eq!(read_bytes(&path), raw.to_vec());
        assert_eq!(read_text(&path), None);
    }
}

#[test]
fn os_native_paths_unicode_and_windows_wide_unpaired_surrogate() {
    let mut fixture = TempDirFixture::new("os_native_paths");

    let unicode_path = fixture.file_path("данные_日本語_café.bin");
    let unicode_payload = "привет\r\n世界\0";
    assert!(write_bytes(&unicode_path, unicode_payload.as_bytes()));
    assert_eq!(fs::read(&unicode_path).unwrap(), unicode_payload.as_bytes());
    assert_eq!(
        read_bytes(&unicode_path),
        unicode_payload.as_bytes().to_vec()
    );
    assert_eq!(read_text(&unicode_path), Some(unicode_payload.to_string()));

    let seeded_unicode_path = fixture.file_path("seeded_данные_日本語.txt");
    let seeded_unicode_text = "os-seeded\r\nпривет\n";
    fs::write(&seeded_unicode_path, seeded_unicode_text.as_bytes())
        .expect("seed unicode-named file via std::fs::write");
    assert_eq!(
        read_bytes(&seeded_unicode_path),
        seeded_unicode_text.as_bytes().to_vec()
    );
    assert_eq!(
        read_text(&seeded_unicode_path),
        Some(seeded_unicode_text.to_string())
    );

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;

        let wide_name_units: [u16; 10] = [
            b'w' as u16,
            b'i' as u16,
            b'd' as u16,
            b'e' as u16,
            b'_' as u16,
            0xD800,
            b'.' as u16,
            b'b' as u16,
            b'i' as u16,
            b'n' as u16,
        ];
        let wide_path = fixture.file_path(OsString::from_wide(&wide_name_units));
        assert!(
            wide_path.to_str().is_none(),
            "unpaired UTF-16 surrogate path must not be valid UTF-8"
        );

        let lossy_replacement_path = fixture.file_path("wide_\u{FFFD}.bin");
        assert_path_absent(
            &lossy_replacement_path,
            "lossy replacement path before wide write",
        );

        let payload: [u8; 8] = [0x00, 0x0A, 0x0D, 0x1A, 0x7F, 0x80, 0xFE, 0xFF];
        assert!(write_bytes(&wide_path, &payload));
        assert_eq!(fs::read(&wide_path).unwrap(), payload);
        assert_eq!(read_bytes(&wide_path), payload.to_vec());
        assert_eq!(read_text(&wide_path), None);
        assert_path_absent(
            &lossy_replacement_path,
            "OS-native path must not collapse to U+FFFD replacement path",
        );
        assert!(read_bytes(&lossy_replacement_path).is_empty());

        let wide_text_units: [u16; 10] = [
            b'w' as u16,
            b't' as u16,
            b'x' as u16,
            b't' as u16,
            b'_' as u16,
            0xD800,
            b'.' as u16,
            b't' as u16,
            b'x' as u16,
            b't' as u16,
        ];
        let wide_text_path = fixture.file_path(OsString::from_wide(&wide_text_units));
        assert!(wide_text_path.to_str().is_none());
        assert!(write_bytes(&wide_text_path, b"wide utf8 ok\r\n"));
        assert_eq!(fs::read(&wide_text_path).unwrap(), b"wide utf8 ok\r\n");
        assert_eq!(
            read_text(&wide_text_path),
            Some(String::from("wide utf8 ok\r\n"))
        );

        let seeded_wide_units: [u16; 10] = [
            b's' as u16,
            b'e' as u16,
            b'e' as u16,
            b'd' as u16,
            b'_' as u16,
            0xD801,
            b'.' as u16,
            b'b' as u16,
            b'i' as u16,
            b'n' as u16,
        ];
        let seeded_wide_path = fixture.file_path(OsString::from_wide(&seeded_wide_units));
        assert!(seeded_wide_path.to_str().is_none());
        let seeded_wide_bytes: [u8; 6] = [0x00, 0x1A, 0x0D, 0x0A, 0x80, 0xFF];
        fs::write(&seeded_wide_path, &seeded_wide_bytes)
            .expect("seed native wide path via std::fs::write");
        assert_eq!(read_bytes(&seeded_wide_path), seeded_wide_bytes.to_vec());
        assert_eq!(read_text(&seeded_wide_path), None);

        let missing_wide_units: [u16; 9] = [
            b'm' as u16,
            b'i' as u16,
            b's' as u16,
            b's' as u16,
            0xDC00,
            b'.' as u16,
            b'b' as u16,
            b'i' as u16,
            b'n' as u16,
        ];
        let missing_wide = fixture.file_path(OsString::from_wide(&missing_wide_units));
        assert!(missing_wide.to_str().is_none());
        assert_path_absent(&missing_wide, "missing native wide path before read");
        assert!(read_bytes(&missing_wide).is_empty());
        assert_eq!(read_text(&missing_wide), None);
        assert_path_absent(
            &missing_wide,
            "reading missing native wide path must not create it",
        );
    }
}

#[test]
fn failure_paths_missing_parent_directory_empty_embedded_nul_and_readonly() {
    let mut fixture = TempDirFixture::new("failure_paths");

    // Positive control in the same fixture directory.
    let control = fixture.file_path("control.bin");
    assert!(write_bytes(&control, b"ok"));
    assert_eq!(fs::read(&control).unwrap(), b"ok");
    assert_eq!(read_bytes(&control), b"ok".to_vec());

    // Non-existent file (tracked without creation to catch buggy creation on read).
    let missing = fixture.file_path("does_not_exist.bin");
    assert_path_absent(&missing, "missing file before read");
    assert!(read_bytes(&missing).is_empty());
    assert_eq!(read_text(&missing), None);
    assert_path_absent(&missing, "reading missing file must not create it");

    // Existing directory path (both fixture root and owned subdir).
    assert!(!write_bytes(fixture.dir(), b"data"));
    assert!(read_bytes(fixture.dir()).is_empty());
    assert_eq!(read_text(fixture.dir()), None);

    let subdir = fixture.subdir_path("existing_dir");
    assert!(!write_bytes(&subdir, b"data"));
    assert!(read_bytes(&subdir).is_empty());
    assert_eq!(read_text(&subdir), None);

    // Missing parent directory (track exact owned nested parent + leaf without creating either).
    let missing_parent = fixture.nested_file_path(["missing_parent", "leaf.bin"]);
    let missing_parent_dir = missing_parent
        .parent()
        .expect("nested path must have parent")
        .to_path_buf();
    assert_eq!(missing_parent_dir, fixture.dir().join("missing_parent"));
    assert_path_absent(
        &missing_parent_dir,
        "missing parent dir before nested write/read",
    );
    assert_path_absent(&missing_parent, "missing nested leaf before write/read");
    assert!(!write_bytes(&missing_parent, b"data"));
    assert!(read_bytes(&missing_parent).is_empty());
    assert_eq!(read_text(&missing_parent), None);
    assert_path_absent(
        &missing_parent,
        "rejected nested write/read must not create leaf file",
    );
    assert_path_absent(
        &missing_parent_dir,
        "rejected nested write/read must not auto-create missing parent directory",
    );

    // Empty path.
    assert!(!write_bytes("", b"data"));
    assert!(read_bytes("").is_empty());
    assert_eq!(read_text(""), None);

    // Embedded NUL in path must fail with InvalidInput without truncating the path to `"bad"`.
    let bad_prefix = fixture.file_path("bad");
    let embedded_nul = fixture.dir().join("bad\0name.bin");
    assert_path_absent(&bad_prefix, "NUL-prefix path before embedded-NUL calls");
    assert_eq!(
        fs::symlink_metadata(&embedded_nul)
            .expect_err("embedded-NUL path must fail symlink_metadata")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert!(!write_bytes(&embedded_nul, b"data"));
    assert!(read_bytes(&embedded_nul).is_empty());
    assert_eq!(read_text(&embedded_nul), None);
    assert_path_absent(
        &bad_prefix,
        "embedded-NUL write/read must not create truncated prefix",
    );

    // Now seed an actual valid UTF-8 file at `bad_prefix` so embedded-NUL read/text
    // rejection is proven against an existing viable prefix, and verify writes do not
    // modify `bad_prefix`.
    let prefix_payload = b"valid-prefix-utf8\n";
    fs::write(&bad_prefix, prefix_payload).expect("seed tracked NUL-prefix file");
    assert_eq!(fs::read(&bad_prefix).unwrap(), prefix_payload);
    assert_eq!(read_bytes(&bad_prefix), prefix_payload.to_vec());
    assert_eq!(
        read_text(&bad_prefix),
        Some(String::from("valid-prefix-utf8\n"))
    );

    assert!(!write_bytes(&embedded_nul, b"overwrite"));
    assert!(read_bytes(&embedded_nul).is_empty());
    assert_eq!(read_text(&embedded_nul), None);
    assert_eq!(fs::read(&bad_prefix).unwrap(), prefix_payload);
    assert_eq!(read_bytes(&bad_prefix), prefix_payload.to_vec());
    assert_eq!(
        read_text(&bad_prefix),
        Some(String::from("valid-prefix-utf8\n"))
    );

    // Read-only file rejects overwrite while preserving existing bytes and remaining readable.
    let readonly_path = fixture.file_path("readonly.bin");
    assert!(write_bytes(&readonly_path, &[0x11, 0x22, 0x33]));
    assert_eq!(fs::read(&readonly_path).unwrap(), [0x11, 0x22, 0x33]);
    let mut perms = fs::metadata(&readonly_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&readonly_path, perms).unwrap();

    assert!(!write_bytes(&readonly_path, &[0x99, 0x88]));
    assert!(!write_bytes(&readonly_path, &[]));
    assert_eq!(fs::read(&readonly_path).unwrap(), [0x11, 0x22, 0x33]);
    assert_eq!(read_bytes(&readonly_path), vec![0x11, 0x22, 0x33]);
}

#[test]
fn fixture_cleans_up_owned_files_and_dir_on_unwind() {
    let mut paths: Option<(PathBuf, PathBuf, PathBuf, PathBuf)> = None;
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut fixture = TempDirFixture::new("unwind_cleanup");
        let normal = fixture.file_path("normal.bin");
        let readonly = fixture.file_path("readonly.bin");
        let subdir = fixture.subdir_path("owned_subdir");
        assert!(write_bytes(&normal, b"normal"));
        assert!(write_bytes(&readonly, b"ro"));

        let mut perms = fs::metadata(&readonly).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&readonly, perms).unwrap();

        assert!(normal.exists());
        assert!(readonly.exists());
        assert!(subdir.exists());
        assert!(fixture.dir().exists());

        paths = Some((fixture.dir().to_path_buf(), normal, readonly, subdir));
        panic!("intentional unwind to verify TempDirFixture::drop");
    }));

    assert!(unwind.is_err());
    let (dir, normal, readonly, subdir) = paths.expect("paths recorded before panic");
    assert!(!normal.exists(), "normal file must be removed on unwind");
    assert!(
        !readonly.exists(),
        "readonly file must be removed on unwind"
    );
    assert!(
        !subdir.exists(),
        "owned subdirectory must be removed on unwind"
    );
    assert!(!dir.exists(), "tempdir must be removed on unwind");
    assert_path_absent(&normal, "normal file");
    assert_path_absent(&readonly, "readonly file");
    assert_path_absent(&subdir, "owned subdirectory");
    assert_path_absent(&dir, "tempdir root");
}

#[test]
fn external_crate_log_macros_all_public_paths_resolve() {
    let n: u64 = 0x1234;
    let s = "hello";

    // Re-exported via `usermode::util::{log_info, log_warn, log_err}`
    let (): () = usermode::util::log_info!();
    let (): () = usermode::util::log_info!("plain");
    let (): () = usermode::util::log_info!("hex=0x{:X}", n,);
    let (): () = usermode::util::log_warn!("inline={s} {n:#x}");
    let (): () = usermode::util::log_err!("nul\0truncated");

    // Re-exported via `usermode::util::log::{log_info, log_warn, log_err}`
    let (): () = usermode::util::log::log_info!();
    let (): () = usermode::util::log::log_warn!("warn {}", 1);
    let (): () = usermode::util::log::log_err!("err\0hidden");

    // Exported at crate root via `#[macro_export]`
    let (): () = usermode::log_info!();
    let (): () = usermode::log_warn!("root warn");
    let (): () = usermode::log_err!("root err {}", 2);

    // Imported unqualified from `usermode::util`
    {
        use usermode::util::{log_err, log_info, log_warn};
        let (): () = log_info!("imported info");
        let (): () = log_warn!("imported warn");
        let (): () = log_err!("imported err");
    }
}

fn next_child_token(case: &str) -> String {
    let pid = std::process::id();
    let seq = NEXT_CHILD_TOKEN_ID.fetch_add(1, Ordering::Relaxed);
    format!("{pid}_{seq}_{case}")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_unique_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = find_subslice(haystack, needle)?;
    let rest_start = first + 1;
    if rest_start < haystack.len() && find_subslice(&haystack[rest_start..], needle).is_some() {
        return None;
    }
    Some(first)
}

#[derive(Debug)]
struct BoundedCapture {
    bytes: Vec<u8>,
    truncated: bool,
    read_error: Option<io::Error>,
}

impl BoundedCapture {
    fn is_clean_eof(&self) -> bool {
        !self.truncated && self.read_error.is_none()
    }

    fn describe(&self) -> String {
        match &self.read_error {
            Some(err) => format!(
                "bytes={:?} (len={}, truncated={}, read_error={:?}: {})",
                String::from_utf8_lossy(&self.bytes),
                self.bytes.len(),
                self.truncated,
                err.kind(),
                err,
            ),
            None => format!(
                "bytes={:?} (len={}, truncated={}, read_error=None)",
                String::from_utf8_lossy(&self.bytes),
                self.bytes.len(),
                self.truncated,
            ),
        }
    }
}

fn read_bounded(mut reader: impl Read, limit: usize) -> BoundedCapture {
    let mut bytes = Vec::new();
    let mut truncated = false;
    let mut read_error = None;
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(bytes.len());
                let take = n.min(remaining);
                bytes.extend_from_slice(&buf[..take]);
                if take < n {
                    truncated = true;
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                read_error = Some(err);
                break;
            }
        }
    }
    BoundedCapture {
        bytes,
        truncated,
        read_error,
    }
}

#[derive(Debug)]
enum ThreadJoinOutcome<T> {
    Completed(T),
    Panicked(String),
    NotStarted,
}

fn format_panic_payload(payload: Box<dyn Any + Send + 'static>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        String::from("<non-string panic payload>")
    }
}

fn describe_capture_outcome(outcome: &ThreadJoinOutcome<BoundedCapture>) -> String {
    match outcome {
        ThreadJoinOutcome::Completed(cap) => cap.describe(),
        ThreadJoinOutcome::Panicked(msg) => format!("reader thread panicked: {msg}"),
        ThreadJoinOutcome::NotStarted => String::from("reader thread not started"),
    }
}

fn describe_unit_thread_outcome(outcome: &ThreadJoinOutcome<()>) -> String {
    match outcome {
        ThreadJoinOutcome::Completed(()) => String::from("completed"),
        ThreadJoinOutcome::Panicked(msg) => format!("reader thread panicked: {msg}"),
        ThreadJoinOutcome::NotStarted => String::from("reader thread not started"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WaitOutcome {
    Exited { code: Option<i32>, display: String },
    Failed(String),
}

impl WaitOutcome {
    fn exited(code: Option<i32>, display: impl Into<String>) -> Self {
        Self::Exited {
            code,
            display: display.into(),
        }
    }

    fn exited_ok() -> Self {
        Self::exited(Some(0), "exit code: 0")
    }

    fn from_wait_result(res: Result<ExitStatus, String>) -> Self {
        match res {
            Ok(status) => Self::Exited {
                code: status.code(),
                display: status.to_string(),
            },
            Err(msg) => Self::Failed(msg),
        }
    }
}

fn classify_wait_outcome(wait: &WaitOutcome, problems: &mut Vec<String>) {
    match wait {
        WaitOutcome::Exited { code: Some(0), .. } => {}
        WaitOutcome::Exited { code, display } => {
            problems.push(format!(
                "child exited abnormally (code={code:?}, status={display})"
            ));
        }
        WaitOutcome::Failed(msg) => {
            problems.push(format!("child wait failed: {msg}"));
        }
    }
}

fn classify_capture_errors(
    stream_name: &str,
    outcome: &ThreadJoinOutcome<BoundedCapture>,
    max_bytes: usize,
    require_empty: bool,
    problems: &mut Vec<String>,
) {
    match outcome {
        ThreadJoinOutcome::Completed(cap) => {
            if let Some(err) = &cap.read_error {
                problems.push(format!(
                    "{stream_name} read error ({:?}): {err}",
                    err.kind()
                ));
            }
            if cap.truncated {
                problems.push(format!("{stream_name} exceeded {max_bytes}B capture limit"));
            }
            if require_empty && !cap.bytes.is_empty() {
                problems.push(format!("{stream_name} must be empty"));
            }
        }
        ThreadJoinOutcome::Panicked(msg) => {
            problems.push(format!("{stream_name} reader panicked: {msg}"));
        }
        ThreadJoinOutcome::NotStarted => {
            problems.push(format!("{stream_name} reader not started"));
        }
    }
}

fn finalize_captured_case(
    case: &str,
    wait: WaitOutcome,
    stdout: ThreadJoinOutcome<BoundedCapture>,
    stderr: ThreadJoinOutcome<BoundedCapture>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut problems = Vec::new();
    classify_wait_outcome(&wait, &mut problems);
    classify_capture_errors("stdout", &stdout, max_bytes, false, &mut problems);
    classify_capture_errors("stderr", &stderr, max_bytes, true, &mut problems);

    if !problems.is_empty() {
        return Err(format!(
            "log subprocess `{case}` failed [{}]\n  stdout: {}\n  stderr: {}",
            problems.join("; "),
            describe_capture_outcome(&stdout),
            describe_capture_outcome(&stderr),
        ));
    }

    match stdout {
        ThreadJoinOutcome::Completed(cap) => {
            debug_assert!(cap.is_clean_eof());
            Ok(cap.bytes)
        }
        _ => unreachable!("non-completed stdout must have recorded a problem"),
    }
}

fn extract_captured_payload(
    stdout_bytes: &[u8],
    begin_marker: &[u8],
    end_marker: &[u8],
    helper_name: &[u8],
) -> Result<Vec<u8>, String> {
    let begin_pos = find_unique_subslice(stdout_bytes, begin_marker).ok_or_else(|| {
        format!(
            "expected unique begin sentinel in stdout: {:?}",
            String::from_utf8_lossy(stdout_bytes)
        )
    })?;
    let end_pos = find_unique_subslice(stdout_bytes, end_marker).ok_or_else(|| {
        format!(
            "expected unique end sentinel in stdout: {:?}",
            String::from_utf8_lossy(stdout_bytes)
        )
    })?;
    let payload_start = begin_pos + begin_marker.len();
    if payload_start > end_pos {
        return Err(format!(
            "end sentinel appeared before begin sentinel in stdout: {:?}",
            String::from_utf8_lossy(stdout_bytes)
        ));
    }

    let before = &stdout_bytes[..begin_pos];
    let after = &stdout_bytes[end_pos + end_marker.len()..];
    if find_subslice(before, b"running 1 test").is_none() {
        return Err(format!(
            "expected libtest running banner before begin sentinel, got: {:?}",
            String::from_utf8_lossy(before)
        ));
    }
    if find_subslice(before, helper_name).is_none() && find_subslice(after, helper_name).is_none() {
        return Err(format!(
            "expected libtest output outside payload to identify `{}`",
            String::from_utf8_lossy(helper_name)
        ));
    }
    if find_subslice(after, b"test result: ok. 1 passed; 0 failed; 0 ignored;").is_none() {
        return Err(format!(
            "expected libtest passing trailer after end sentinel, got: {:?}",
            String::from_utf8_lossy(after)
        ));
    }

    Ok(stdout_bytes[payload_start..end_pos].to_vec())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReadyReadError {
    ClosedBeforeMarker {
        seen: Vec<u8>,
    },
    CapReachedWithoutMarker {
        limit: usize,
        seen: Vec<u8>,
    },
    IoError {
        kind: ErrorKind,
        message: String,
        seen: Vec<u8>,
    },
}

impl ReadyReadError {
    fn describe(&self) -> String {
        match self {
            Self::ClosedBeforeMarker { seen } => format!(
                "stdout closed before ready marker; saw: {:?} (len={})",
                String::from_utf8_lossy(seen),
                seen.len(),
            ),
            Self::CapReachedWithoutMarker { limit, seen } => format!(
                "reached ready buffer limit ({limit}B) without ready marker; saw_len={}",
                seen.len(),
            ),
            Self::IoError {
                kind,
                message,
                seen,
            } => format!(
                "stdout read error before ready ({kind:?}: {message}); saw: {:?} (len={})",
                String::from_utf8_lossy(seen),
                seen.len(),
            ),
        }
    }
}

fn read_until_ready_marker(
    mut reader: impl Read,
    ready_marker: &[u8],
    limit: usize,
) -> Result<Vec<u8>, ReadyReadError> {
    assert!(!ready_marker.is_empty(), "ready marker must be non-empty");
    let mut seen = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        if seen.len() >= limit {
            return Err(ReadyReadError::CapReachedWithoutMarker { limit, seen });
        }
        let remaining = limit - seen.len();
        let read_cap = buf.len().min(remaining);
        match reader.read(&mut buf[..read_cap]) {
            Ok(0) => {
                return Err(ReadyReadError::ClosedBeforeMarker { seen });
            }
            Ok(n) => {
                seen.extend_from_slice(&buf[..n]);
                if find_subslice(&seen, ready_marker).is_some() {
                    return Ok(seen);
                }
                if seen.len() >= limit {
                    return Err(ReadyReadError::CapReachedWithoutMarker { limit, seen });
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ReadyReadError::IoError {
                    kind: err.kind(),
                    message: err.to_string(),
                    seen,
                });
            }
        }
    }
}

fn validate_ready_handshake(ready_bytes: &[u8], ready_marker: &[u8]) -> Result<(), String> {
    let ready_pos = find_unique_subslice(ready_bytes, ready_marker).ok_or_else(|| {
        format!(
            "expected unique ready marker in ready handshake output, got: {:?}",
            String::from_utf8_lossy(ready_bytes)
        )
    })?;
    let before = &ready_bytes[..ready_pos];
    if find_subslice(before, b"running 1 test").is_none() {
        return Err(format!(
            "expected libtest running banner strictly before unique ready marker, got prefix: {:?}",
            String::from_utf8_lossy(before)
        ));
    }
    // In `child_case_broken_pipe`, the single-threaded child flushes `ready_marker`
    // and immediately blocks on `stdin.read_to_end` before writing anything else to
    // stdout; normal payload-capture cases use `read_bounded` + `extract_captured_payload`.
    let after = &ready_bytes[ready_pos + ready_marker.len()..];
    if !after.is_empty() {
        return Err(format!(
            "unexpected trailing stdout bytes after ready marker before stdin GO: {:?}",
            String::from_utf8_lossy(after)
        ));
    }
    Ok(())
}

fn format_ready_marker(pid: u32, token: &str) -> Vec<u8> {
    format!("__HYPER_V_RS_LOG_READY:{pid}:{token}__\n").into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReapOutcome {
    AlreadyReaped,
    AlreadyExited {
        code: Option<i32>,
        display: String,
    },
    KilledAndWaited {
        try_wait_error: Option<String>,
        kill_error: Option<String>,
        code: Option<i32>,
        display: String,
    },
    WaitFailed {
        try_wait_error: Option<String>,
        kill_error: Option<String>,
        wait_error: String,
    },
}

impl ReapOutcome {
    fn describe(&self) -> String {
        match self {
            Self::AlreadyReaped => String::from("reap=already_reaped"),
            Self::AlreadyExited { code, display } => {
                format!("reap=already_exited(code={code:?}, status={display})")
            }
            Self::KilledAndWaited {
                try_wait_error,
                kill_error,
                code,
                display,
            } => {
                let mut parts = vec![format!("code={code:?}"), format!("status={display}")];
                if let Some(err) = try_wait_error {
                    parts.push(format!("try_wait_err={err}"));
                }
                if let Some(err) = kill_error {
                    parts.push(format!("kill_err={err}"));
                }
                format!("reap=killed_and_waited({})", parts.join(", "))
            }
            Self::WaitFailed {
                try_wait_error,
                kill_error,
                wait_error,
            } => {
                let mut parts = vec![format!("wait_err={wait_error}")];
                if let Some(err) = try_wait_error {
                    parts.push(format!("try_wait_err={err}"));
                }
                if let Some(err) = kill_error {
                    parts.push(format!("kill_err={err}"));
                }
                format!("reap=wait_failed({})", parts.join(", "))
            }
        }
    }
}

fn reap_child_with<T>(
    target: &mut T,
    try_wait: impl FnOnce(&mut T) -> io::Result<Option<(Option<i32>, String)>>,
    kill: impl FnOnce(&mut T) -> io::Result<()>,
    wait: impl FnOnce(&mut T) -> io::Result<(Option<i32>, String)>,
) -> ReapOutcome {
    let try_wait_error = match try_wait(target) {
        Ok(Some((code, display))) => return ReapOutcome::AlreadyExited { code, display },
        Ok(None) => None,
        Err(try_err) => Some(format!("{:?}: {try_err}", try_err.kind())),
    };
    let kill_error = kill(target).err().map(|e| format!("{:?}: {e}", e.kind()));
    match wait(target) {
        Ok((code, display)) => ReapOutcome::KilledAndWaited {
            try_wait_error,
            kill_error,
            code,
            display,
        },
        Err(err) => ReapOutcome::WaitFailed {
            try_wait_error,
            kill_error,
            wait_error: format!("{:?}: {err}", err.kind()),
        },
    }
}

fn format_wait_timeout_error(timeout: Duration, reap: &ReapOutcome) -> String {
    format!("child timed out after {timeout:?} ({})", reap.describe())
}

fn format_try_wait_error(err: &io::Error, reap: &ReapOutcome) -> String {
    format!("try_wait failed: {err} ({})", reap.describe())
}

fn format_broken_pipe_early_failure(
    stage_reason: &str,
    reap: &ReapOutcome,
    stdout_outcome: &ThreadJoinOutcome<()>,
    stderr_outcome: &ThreadJoinOutcome<BoundedCapture>,
    max_stderr_bytes: usize,
) -> String {
    let mut problems = vec![stage_reason.to_string()];
    match stdout_outcome {
        ThreadJoinOutcome::Completed(()) => {}
        ThreadJoinOutcome::Panicked(msg) => {
            problems.push(format!("stdout reader panicked: {msg}"));
        }
        ThreadJoinOutcome::NotStarted => {
            problems.push(String::from("stdout reader not started"));
        }
    }
    classify_capture_errors(
        "stderr",
        stderr_outcome,
        max_stderr_bytes,
        false,
        &mut problems,
    );
    format!(
        "broken-pipe child failed before completion [{}]\n  child_reap: {}\n  stdout_thread: {}\n  stderr: {}",
        problems.join("; "),
        reap.describe(),
        describe_unit_thread_outcome(stdout_outcome),
        describe_capture_outcome(stderr_outcome),
    )
}

fn finalize_broken_pipe_exit(
    wait: WaitOutcome,
    stderr: ThreadJoinOutcome<BoundedCapture>,
    max_stderr_bytes: usize,
) -> Result<(), String> {
    let mut problems = Vec::new();
    classify_wait_outcome(&wait, &mut problems);
    classify_capture_errors("stderr", &stderr, max_stderr_bytes, true, &mut problems);

    if !problems.is_empty() {
        return Err(format!(
            "broken-pipe child failed [{}]\n  stderr: {}",
            problems.join("; "),
            describe_capture_outcome(&stderr),
        ));
    }
    Ok(())
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().expect("child handle present").id()
    }

    fn take_stdin(&mut self) -> ChildStdin {
        self.child
            .as_mut()
            .expect("child present")
            .stdin
            .take()
            .expect("piped stdin")
    }

    fn take_stdout(&mut self) -> ChildStdout {
        self.child
            .as_mut()
            .expect("child present")
            .stdout
            .take()
            .expect("piped stdout")
    }

    fn take_stderr(&mut self) -> ChildStderr {
        self.child
            .as_mut()
            .expect("child present")
            .stderr
            .take()
            .expect("piped stderr")
    }

    fn wait_with_timeout(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let child = self.child.as_mut().expect("child handle present");
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    return Ok(status);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let reap = self.kill_and_reap();
                        return Err(format_wait_timeout_error(timeout, &reap));
                    }
                    thread::sleep(CHILD_POLL_INTERVAL);
                }
                Err(err) => {
                    let reap = self.kill_and_reap();
                    return Err(format_try_wait_error(&err, &reap));
                }
            }
        }
    }

    fn kill_and_reap(&mut self) -> ReapOutcome {
        let Some(mut child) = self.child.take() else {
            return ReapOutcome::AlreadyReaped;
        };
        reap_child_with(
            &mut child,
            |c| {
                c.try_wait()
                    .map(|opt| opt.map(|s| (s.code(), s.to_string())))
            },
            Child::kill,
            |c| c.wait().map(|s| (s.code(), s.to_string())),
        )
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.kill_and_reap();
    }
}

struct ReaderJoinGuard<T> {
    handle: Option<JoinHandle<T>>,
}

impl<T> ReaderJoinGuard<T> {
    fn empty() -> Self {
        Self { handle: None }
    }

    fn set(&mut self, handle: JoinHandle<T>) {
        assert!(self.handle.is_none(), "reader handle already attached");
        self.handle = Some(handle);
    }

    fn join_outcome(&mut self) -> ThreadJoinOutcome<T> {
        match self.handle.take() {
            Some(handle) => match handle.join() {
                Ok(val) => ThreadJoinOutcome::Completed(val),
                Err(payload) => ThreadJoinOutcome::Panicked(format_panic_payload(payload)),
            },
            None => ThreadJoinOutcome::NotStarted,
        }
    }
}

impl<T> Drop for ReaderJoinGuard<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct OwnedChildSession<C, O, E> {
    // Field order is critical: Rust drops top-to-bottom, so `child` is dropped
    // first (killing and reaping the child / closing child pipe ends) before
    // joining any attached pipe reader threads.
    child: C,
    stdout: ReaderJoinGuard<O>,
    stderr: ReaderJoinGuard<E>,
}

impl<C, O, E> OwnedChildSession<C, O, E> {
    fn new(child: C) -> Self {
        Self {
            child,
            stdout: ReaderJoinGuard::empty(),
            stderr: ReaderJoinGuard::empty(),
        }
    }

    fn attach_stdout_with<S, F>(&mut self, spawner: S, f: F)
    where
        S: FnOnce(F) -> JoinHandle<O>,
    {
        assert!(
            self.stdout.handle.is_none(),
            "stdout reader already attached"
        );
        let handle = spawner(f);
        self.stdout.set(handle);
    }

    fn attach_stderr_with<S, F>(&mut self, spawner: S, f: F)
    where
        S: FnOnce(F) -> JoinHandle<E>,
    {
        assert!(
            self.stderr.handle.is_none(),
            "stderr reader already attached"
        );
        let handle = spawner(f);
        self.stderr.set(handle);
    }

    fn spawn_stdout<F>(&mut self, f: F)
    where
        F: FnOnce() -> O + Send + 'static,
        O: Send + 'static,
    {
        self.attach_stdout_with(thread::spawn, f);
    }

    fn spawn_stderr<F>(&mut self, f: F)
    where
        F: FnOnce() -> E + Send + 'static,
        E: Send + 'static,
    {
        self.attach_stderr_with(thread::spawn, f);
    }
}

fn run_captured_log_case(case: &str) -> Vec<u8> {
    assert!(
        std::env::var_os(CHILD_CASE_ENV).is_none(),
        "subprocess parent must not run with {CHILD_CASE_ENV} already set"
    );

    let exe = std::env::current_exe().expect("resolve integration test executable");
    let token = next_child_token(case);

    let raw_child = Command::new(exe)
        .arg("--exact")
        .arg(CHILD_HELPER_TEST_NAME)
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(CHILD_CASE_ENV, case)
        .env(CHILD_TOKEN_ENV, &token)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn log capture helper subprocess");

    let mut session = OwnedChildSession::new(ChildGuard::new(raw_child));
    let child_pid = session.child.id();
    let child_stdout = session.child.take_stdout();
    let child_stderr = session.child.take_stderr();

    session.spawn_stdout(move || read_bounded(child_stdout, MAX_CAPTURE_BYTES));
    session.spawn_stderr(move || read_bounded(child_stderr, MAX_CAPTURE_BYTES));

    let wait_outcome =
        WaitOutcome::from_wait_result(session.child.wait_with_timeout(CHILD_TIMEOUT));
    let stdout_outcome = session.stdout.join_outcome();
    let stderr_outcome = session.stderr.join_outcome();

    let stdout_bytes = finalize_captured_case(
        case,
        wait_outcome,
        stdout_outcome,
        stderr_outcome,
        MAX_CAPTURE_BYTES,
    )
    .unwrap_or_else(|msg| panic!("{msg}"));

    let begin_marker = format!("__HYPER_V_RS_LOG_BEGIN:{child_pid}:{token}__\n").into_bytes();
    let end_marker = format!("__HYPER_V_RS_LOG_END:{child_pid}:{token}__\n").into_bytes();

    extract_captured_payload(
        &stdout_bytes,
        &begin_marker,
        &end_marker,
        CHILD_HELPER_TEST_NAME.as_bytes(),
    )
    .unwrap_or_else(|msg| panic!("log subprocess `{case}` sentinel validation failed: {msg}"))
}

fn child_case_all_paths_and_arms() {
    let n: u64 = 0x1234;
    let label = "tag";

    // 1. Crate root (`usermode::log_*`), both arms across all 3 macros.
    let (): () = usermode::log_info!();
    let (): () = usermode::log_info!("root info");
    let (): () = usermode::log_warn!();
    let (): () = usermode::log_warn!("root warn {}", n,);
    let (): () = usermode::log_err!();
    let (): () = usermode::log_err!("root err {label} 0x{:X}", n,);

    // 2. `usermode::util::log_*`, both arms across all 3 macros.
    let (): () = usermode::util::log_info!();
    let (): () = usermode::util::log_info!("util info 0x{:x}", 0xabu64,);
    let (): () = usermode::util::log_warn!();
    let (): () = usermode::util::log_warn!("util warn");
    let (): () = usermode::util::log_err!();
    let (): () = usermode::util::log_err!("util err 0x{:016X}", 0x0123_4567_89ab_cdefu64);

    // 3. `usermode::util::log::log_*`, both arms across all 3 macros.
    let (): () = usermode::util::log::log_info!();
    let (): () = usermode::util::log::log_info!("mod info");
    let (): () = usermode::util::log::log_warn!();
    let (): () = usermode::util::log::log_warn!("mod warn {}", 7,);
    let (): () = usermode::util::log::log_err!();
    let (): () = usermode::util::log::log_err!("mod err {label}");

    // 4. Unqualified `use usermode::util::{log_err, log_info, log_warn}`, both arms.
    {
        use usermode::util::{log_err, log_info, log_warn};
        let (): () = log_info!();
        let (): () = log_info!("use info {}", 1,);
        let (): () = log_warn!();
        let (): () = log_warn!("use warn");
        let (): () = log_err!();
        let (): () = log_err!("use err 0x{:X}", 0xBEEFu64,);
    }
}

fn child_case_payloads_and_fmt_error() {
    struct FailingDisplay;
    impl fmt::Display for FailingDisplay {
        fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    struct PartialFailingDisplay;
    impl fmt::Display for PartialFailingDisplay {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("partial prefix must not print")?;
            Err(fmt::Error)
        }
    }

    let (): () = usermode::log_info!("before\0after");
    let (): () = usermode::log_warn!("head{}tail", '\0');
    let (): () = usermode::log_err!("\0secret");
    let (): () = usermode::util::log_info!("exact\0");
    let (): () = usermode::util::log_warn!("first\0second\0third");
    let (): () = usermode::util::log_err!("café\0tail");
    let (): () = usermode::log_info!("100% %s %n %p");
    let (): () = usermode::log_warn!("a\nb\r\nc");
    let (): () = usermode::log_err!("café 日本語");
    let (): () = usermode::log_info!("{}", FailingDisplay);
    let (): () = usermode::log_warn!("prefix {} suffix", PartialFailingDisplay);
    let (): () = usermode::log_err!("sentinel-after-fmt-err");
}

fn child_case_format_before_stdout_lock() {
    struct OrderingDisplay {
        finished: Arc<AtomicBool>,
    }

    impl fmt::Display for OrderingDisplay {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("formatted-before-lock")?;
            self.finished.store(true, Ordering::Release);
            Ok(())
        }
    }

    struct FailingOrderingDisplay {
        finished: Arc<AtomicBool>,
    }

    impl fmt::Display for FailingOrderingDisplay {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("partial-before-err")?;
            self.finished.store(true, Ordering::Release);
            Err(fmt::Error)
        }
    }

    // Successful Display must run while another thread holds io::stdout().lock().
    let fmt_finished = Arc::new(AtomicBool::new(false));
    let fmt_finished_worker = Arc::clone(&fmt_finished);
    let guard = io::stdout().lock();
    let worker = thread::spawn(move || {
        let (): () = usermode::log_info!(
            "order:{}",
            OrderingDisplay {
                finished: fmt_finished_worker,
            }
        );
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut observed_while_locked = false;
    while Instant::now() < deadline {
        if fmt_finished.load(Ordering::Acquire) {
            observed_while_locked = true;
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    drop(guard);
    worker.join().expect("ordering worker should not panic");
    assert!(
        observed_while_locked,
        "Display::fmt did not execute before __log_stdout acquired stdout lock"
    );

    // Failing Display must return without acquiring io::stdout().lock() and emit no bytes.
    let fail_fmt_finished = Arc::new(AtomicBool::new(false));
    let fail_call_returned = Arc::new(AtomicBool::new(false));
    let fail_fmt_finished_worker = Arc::clone(&fail_fmt_finished);
    let fail_call_returned_worker = Arc::clone(&fail_call_returned);
    let guard = io::stdout().lock();
    let fail_worker = thread::spawn(move || {
        let (): () = usermode::log_err!(
            "never:{}",
            FailingOrderingDisplay {
                finished: fail_fmt_finished_worker,
            }
        );
        fail_call_returned_worker.store(true, Ordering::Release);
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut returned_while_locked = false;
    while Instant::now() < deadline {
        if fail_call_returned.load(Ordering::Acquire) {
            returned_while_locked = true;
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    drop(guard);
    fail_worker
        .join()
        .expect("failing-ordering worker should not panic");
    assert!(
        fail_fmt_finished.load(Ordering::Acquire),
        "FailingOrderingDisplay::fmt should have run"
    );
    assert!(
        returned_while_locked,
        "__log_stdout should not acquire stdout lock when formatting fails"
    );
}

fn child_case_broken_pipe(token: &str) {
    let ready = format_ready_marker(std::process::id(), token);
    io::stdout().write_all(&ready).expect("write ready marker");
    io::stdout().flush().expect("flush ready marker");

    // Wait for parent to close the stdout pipe read end and deliver GO + EOF on stdin.
    let mut ack = Vec::new();
    let mut stdin = io::stdin().take(64);
    stdin.read_to_end(&mut ack).expect("read GO from parent");
    if ack != b"GO\n" {
        let _ = writeln!(io::stderr(), "unexpected stdin ack: {ack:?}");
        std::process::exit(90);
    }

    // Exercise all three real public log macros across both arms and public paths
    // against the closed stdout pipe. None may panic.
    let (): () = usermode::log_info!();
    let (): () = usermode::log_info!("broken pipe root info");
    let (): () = usermode::log_warn!();
    let (): () = usermode::log_warn!("broken pipe root warn {}", 123);
    let (): () = usermode::log_err!();
    let (): () = usermode::log_err!("broken pipe root err\0ignored");
    let (): () = usermode::util::log_info!("broken pipe util info");
    let (): () = usermode::util::log::log_warn!("broken pipe util::log warn");
    let (): () = usermode::util::log::log_err!("broken pipe util::log err");
    let large = "X".repeat(8192);
    let (): () = usermode::log_info!("{large}");

    // Independently verify stdout actually yields BrokenPipe so this test cannot
    // pass vacuously on an open pipe.
    let probe = io::stdout()
        .write_all(b"broken_pipe_probe\n")
        .and_then(|()| io::stdout().flush());
    match probe {
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {}
        other => {
            let _ = writeln!(
                io::stderr(),
                "expected BrokenPipe on closed stdout probe, got {other:?}"
            );
            std::process::exit(91);
        }
    }

    // Exit directly so libtest does not panic writing its trailer to closed stdout.
    std::process::exit(0);
}

#[test]
fn log_macros_subprocess_child_helper() {
    let Some(case_os) = std::env::var_os(CHILD_CASE_ENV) else {
        return;
    };
    let case = case_os
        .to_str()
        .expect("child case env var must be valid UTF-8");
    let token = std::env::var(CHILD_TOKEN_ENV)
        .expect("child token env var must be set when child case is set");

    if case == "broken_pipe" {
        child_case_broken_pipe(&token);
        return;
    }

    let pid = std::process::id();
    let begin = format!("__HYPER_V_RS_LOG_BEGIN:{pid}:{token}__\n");
    let end = format!("__HYPER_V_RS_LOG_END:{pid}:{token}__\n");

    io::stdout()
        .write_all(begin.as_bytes())
        .expect("write begin sentinel");
    io::stdout().flush().expect("flush begin sentinel");

    match case {
        "all_paths_and_arms" => child_case_all_paths_and_arms(),
        "payloads_and_fmt_error" => child_case_payloads_and_fmt_error(),
        "format_before_stdout_lock" => child_case_format_before_stdout_lock(),
        other => panic!("unknown log subprocess case `{other}`"),
    }

    io::stdout()
        .write_all(end.as_bytes())
        .expect("write end sentinel");
    io::stdout().flush().expect("flush end sentinel");
}

#[test]
fn log_macros_subprocess_exact_stdout_and_empty_stderr_all_paths_and_arms() {
    let captured = run_captured_log_case("all_paths_and_arms");
    let expected = concat!(
        "\n",
        "root info\n",
        "\n",
        "root warn 4660\n",
        "\n",
        "root err tag 0x1234\n",
        "\n",
        "util info 0xab\n",
        "\n",
        "util warn\n",
        "\n",
        "util err 0x0123456789ABCDEF\n",
        "\n",
        "mod info\n",
        "\n",
        "mod warn 7\n",
        "\n",
        "mod err tag\n",
        "\n",
        "use info 1\n",
        "\n",
        "use warn\n",
        "\n",
        "use err 0xBEEF\n",
    )
    .as_bytes();
    assert_eq!(captured, expected);
}

#[test]
fn log_macros_subprocess_embedded_nul_special_payloads_and_fmt_error() {
    let captured = run_captured_log_case("payloads_and_fmt_error");
    let expected = concat!(
        "before\n",
        "head\n",
        "\n",
        "exact\n",
        "first\n",
        "café\n",
        "100% %s %n %p\n",
        "a\nb\r\nc\n",
        "café 日本語\n",
        "sentinel-after-fmt-err\n",
    )
    .as_bytes();
    assert_eq!(captured, expected);
}

#[test]
fn log_macros_subprocess_formats_before_acquiring_stdout_lock() {
    let captured = run_captured_log_case("format_before_stdout_lock");
    assert_eq!(captured, b"order:formatted-before-lock\n");
}

#[test]
fn log_macros_subprocess_closed_stdout_broken_pipe_exits_cleanly() {
    assert!(
        std::env::var_os(CHILD_CASE_ENV).is_none(),
        "subprocess parent must not run with {CHILD_CASE_ENV} already set"
    );

    let exe = std::env::current_exe().expect("resolve integration test executable");
    let token = next_child_token("broken_pipe");

    let raw_child = Command::new(exe)
        .arg("--exact")
        .arg(CHILD_HELPER_TEST_NAME)
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(CHILD_CASE_ENV, "broken_pipe")
        .env(CHILD_TOKEN_ENV, &token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broken-pipe helper subprocess");

    let mut session = OwnedChildSession::new(ChildGuard::new(raw_child));
    let child_pid = session.child.id();
    let mut child_stdin = session.child.take_stdin();
    let child_stdout = session.child.take_stdout();
    let child_stderr = session.child.take_stderr();

    let ready_marker = format_ready_marker(child_pid, &token);
    let ready_marker_for_reader = ready_marker.clone();
    let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<Vec<u8>, ReadyReadError>>(1);

    session.spawn_stdout(move || {
        let mut child_stdout = child_stdout;
        let result =
            read_until_ready_marker(&mut child_stdout, &ready_marker_for_reader, MAX_READY_BYTES);
        drop(child_stdout);
        let _ = ready_tx.send(result);
    });
    session.spawn_stderr(move || read_bounded(child_stderr, MAX_CAPTURE_BYTES));

    let ready_outcome = match ready_rx.recv_timeout(CHILD_TIMEOUT) {
        Ok(res) => res,
        Err(err) => {
            drop(child_stdin);
            let reap = session.child.kill_and_reap();
            let stdout_outcome = session.stdout.join_outcome();
            let stderr_outcome = session.stderr.join_outcome();
            let partial = match ready_rx.try_recv() {
                Ok(Ok(bytes)) => format!(
                    "; late ready bytes={:?} (len={})",
                    String::from_utf8_lossy(&bytes),
                    bytes.len()
                ),
                Ok(Err(ready_err)) => format!("; {}", ready_err.describe()),
                Err(_) => String::new(),
            };
            let reason = format!("waiting for ready marker failed: {err}{partial}");
            panic!(
                "{}",
                format_broken_pipe_early_failure(
                    &reason,
                    &reap,
                    &stdout_outcome,
                    &stderr_outcome,
                    MAX_CAPTURE_BYTES,
                )
            );
        }
    };

    let stdout_outcome = session.stdout.join_outcome();
    let handshake_failure = match (&ready_outcome, &stdout_outcome) {
        (Ok(bytes), ThreadJoinOutcome::Completed(())) => {
            validate_ready_handshake(bytes, &ready_marker).err()
        }
        (Err(err), _) => Some(err.describe()),
        (Ok(_), _) => Some(String::from("stdout ready reader did not complete cleanly")),
    };
    if let Some(reason) = handshake_failure {
        drop(child_stdin);
        let reap = session.child.kill_and_reap();
        let stderr_outcome = session.stderr.join_outcome();
        panic!(
            "{}",
            format_broken_pipe_early_failure(
                &reason,
                &reap,
                &stdout_outcome,
                &stderr_outcome,
                MAX_CAPTURE_BYTES,
            )
        );
    }

    let go_res = child_stdin
        .write_all(b"GO\n")
        .and_then(|()| child_stdin.flush());
    drop(child_stdin);
    if let Err(err) = go_res {
        let reap = session.child.kill_and_reap();
        let stderr_outcome = session.stderr.join_outcome();
        let reason = format!("failed sending GO to broken-pipe child: {err}");
        panic!(
            "{}",
            format_broken_pipe_early_failure(
                &reason,
                &reap,
                &stdout_outcome,
                &stderr_outcome,
                MAX_CAPTURE_BYTES,
            )
        );
    }

    let wait_outcome =
        WaitOutcome::from_wait_result(session.child.wait_with_timeout(CHILD_TIMEOUT));
    let stderr_outcome = session.stderr.join_outcome();
    finalize_broken_pipe_exit(wait_outcome, stderr_outcome, MAX_CAPTURE_BYTES)
        .unwrap_or_else(|msg| panic!("{msg}"));
}

enum ScriptedReadStep {
    Bytes(Vec<u8>),
    Err(ErrorKind),
}

struct ScriptedReader {
    steps: VecDeque<ScriptedReadStep>,
    calls: usize,
}

impl ScriptedReader {
    fn new(steps: impl IntoIterator<Item = ScriptedReadStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            calls: 0,
        }
    }

    fn remaining_steps(&self) -> usize {
        self.steps.len()
    }
}

impl Read for ScriptedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        match self.steps.pop_front() {
            Some(ScriptedReadStep::Bytes(mut chunk)) => {
                if chunk.len() <= buf.len() {
                    let n = chunk.len();
                    buf[..n].copy_from_slice(&chunk);
                    Ok(n)
                } else {
                    let n = buf.len();
                    let rem = chunk.split_off(n);
                    buf.copy_from_slice(&chunk);
                    self.steps.push_front(ScriptedReadStep::Bytes(rem));
                    Ok(n)
                }
            }
            Some(ScriptedReadStep::Err(kind)) => {
                Err(io::Error::new(kind, "scripted fixture read error"))
            }
            None => Ok(0),
        }
    }
}

struct ExactCapReader {
    data: Vec<u8>,
    pos: usize,
    chunk_size: usize,
    read_calls: usize,
}

impl ExactCapReader {
    fn new(data: Vec<u8>, chunk_size: usize) -> Self {
        assert!(chunk_size > 0);
        Self {
            data,
            pos: 0,
            chunk_size,
            read_calls: 0,
        }
    }
}

impl Read for ExactCapReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls += 1;
        assert!(
            self.pos < self.data.len(),
            "ready reader attempted to read past exact cap ({}B)",
            self.data.len()
        );
        let avail = self.data.len() - self.pos;
        let n = avail.min(self.chunk_size).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn capture_read_bounded_and_finalization_surface_errors_truncation_and_dual_pipe_diagnostics() {
    // Clean EOF: empty, multi-chunk with Interrupted retry, and exact-limit payload.
    let empty = read_bounded(ScriptedReader::new([]), 16);
    assert!(empty.is_clean_eof());
    assert!(empty.bytes.is_empty());

    let retried = read_bounded(
        ScriptedReader::new([
            ScriptedReadStep::Bytes(b"abc".to_vec()),
            ScriptedReadStep::Err(ErrorKind::Interrupted),
            ScriptedReadStep::Bytes(b"def".to_vec()),
        ]),
        6,
    );
    assert!(retried.is_clean_eof());
    assert_eq!(retried.bytes, b"abcdef");

    // Truncation past limit retains exact prefix and flags truncation.
    let mut trunc_reader = ScriptedReader::new([
        ScriptedReadStep::Bytes(b"1234".to_vec()),
        ScriptedReadStep::Bytes(b"5678".to_vec()),
        ScriptedReadStep::Bytes(b"ignored".to_vec()),
    ]);
    let truncated = read_bounded(&mut trunc_reader, 6);
    assert!(!truncated.is_clean_eof());
    assert!(truncated.truncated);
    assert!(truncated.read_error.is_none());
    assert_eq!(truncated.bytes, b"123456");
    assert_eq!(trunc_reader.calls, 2);
    assert_eq!(trunc_reader.remaining_steps(), 1);

    // Exact limit followed by 1 extra byte in the next chunk flags truncation immediately.
    let mut exact_plus_one_reader = ScriptedReader::new([
        ScriptedReadStep::Bytes(b"123456".to_vec()),
        ScriptedReadStep::Bytes(b"7".to_vec()),
        ScriptedReadStep::Bytes(b"unread".to_vec()),
    ]);
    let exact_plus_one = read_bounded(&mut exact_plus_one_reader, 6);
    assert!(!exact_plus_one.is_clean_eof());
    assert!(exact_plus_one.truncated);
    assert!(exact_plus_one.read_error.is_none());
    assert_eq!(exact_plus_one.bytes, b"123456");
    assert_eq!(exact_plus_one_reader.calls, 2);
    assert_eq!(exact_plus_one_reader.remaining_steps(), 1);

    // Limit 0 controls: clean empty EOF vs 1-byte truncation vs immediate IO error.
    let mut lim0_eof_reader = ScriptedReader::new([]);
    let lim0_eof = read_bounded(&mut lim0_eof_reader, 0);
    assert!(lim0_eof.is_clean_eof());
    assert!(lim0_eof.bytes.is_empty());
    assert_eq!(lim0_eof_reader.calls, 1);

    let mut lim0_data_reader = ScriptedReader::new([
        ScriptedReadStep::Bytes(b"x".to_vec()),
        ScriptedReadStep::Bytes(b"unread".to_vec()),
    ]);
    let lim0_data = read_bounded(&mut lim0_data_reader, 0);
    assert!(!lim0_data.is_clean_eof());
    assert!(lim0_data.truncated);
    assert!(lim0_data.read_error.is_none());
    assert!(lim0_data.bytes.is_empty());
    assert_eq!(lim0_data_reader.calls, 1);
    assert_eq!(lim0_data_reader.remaining_steps(), 1);

    let mut lim0_err_reader = ScriptedReader::new([
        ScriptedReadStep::Err(ErrorKind::BrokenPipe),
        ScriptedReadStep::Bytes(b"unread".to_vec()),
    ]);
    let lim0_err = read_bounded(&mut lim0_err_reader, 0);
    assert!(!lim0_err.is_clean_eof());
    assert!(!lim0_err.truncated);
    assert!(lim0_err.bytes.is_empty());
    assert_eq!(
        lim0_err.read_error.as_ref().map(io::Error::kind),
        Some(ErrorKind::BrokenPipe)
    );
    assert_eq!(lim0_err_reader.calls, 1);
    assert_eq!(lim0_err_reader.remaining_steps(), 1);

    // Immediate read error must NOT look like clean empty EOF.
    let mut imm_err_reader = ScriptedReader::new([
        ScriptedReadStep::Err(ErrorKind::PermissionDenied),
        ScriptedReadStep::Bytes(b"unread".to_vec()),
    ]);
    let imm_err = read_bounded(&mut imm_err_reader, 64);
    assert!(!imm_err.is_clean_eof());
    assert!(!imm_err.truncated);
    assert!(imm_err.bytes.is_empty());
    assert_eq!(
        imm_err.read_error.as_ref().map(io::Error::kind),
        Some(ErrorKind::PermissionDenied)
    );
    assert_eq!(imm_err_reader.calls, 1);
    assert_eq!(imm_err_reader.remaining_steps(), 1);

    // Partial read followed by error retains partial prefix and explicit error.
    let mut partial_err_reader = ScriptedReader::new([
        ScriptedReadStep::Bytes(b"prefix".to_vec()),
        ScriptedReadStep::Err(ErrorKind::Interrupted),
        ScriptedReadStep::Bytes(b"-mid".to_vec()),
        ScriptedReadStep::Err(ErrorKind::Other),
        ScriptedReadStep::Bytes(b"-after".to_vec()),
    ]);
    let partial_err = read_bounded(&mut partial_err_reader, 64);
    assert!(!partial_err.is_clean_eof());
    assert!(!partial_err.truncated);
    assert_eq!(partial_err.bytes, b"prefix-mid");
    assert_eq!(
        partial_err.read_error.as_ref().map(io::Error::kind),
        Some(ErrorKind::Other)
    );
    assert_eq!(partial_err_reader.calls, 4);
    assert_eq!(partial_err_reader.remaining_steps(), 1);

    // Finalization: immediate stderr read error with empty bytes MUST fail (no false empty stderr).
    let stderr_err_fail = finalize_captured_case(
        "stderr_err",
        WaitOutcome::exited_ok(),
        ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: b"good-stdout".to_vec(),
            truncated: false,
            read_error: None,
        }),
        ThreadJoinOutcome::Completed(imm_err),
        64,
    )
    .expect_err("immediate stderr read error must fail finalization");
    assert!(stderr_err_fail.contains("stderr read error"));
    assert!(stderr_err_fail.contains("PermissionDenied"));
    assert!(stderr_err_fail.contains("good-stdout"));

    // Finalization: stdout reader panic MUST NOT discard opposite-pipe stderr error or bytes.
    let dual_diag = finalize_captured_case(
        "stdout_panic_with_stderr_err",
        WaitOutcome::exited_ok(),
        ThreadJoinOutcome::Panicked(String::from("stdout-reader-boom")),
        ThreadJoinOutcome::Completed(partial_err),
        64,
    )
    .expect_err("stdout panic plus stderr read error must report both");
    assert!(dual_diag.contains("stdout reader panicked: stdout-reader-boom"));
    assert!(dual_diag.contains("stderr read error"));
    assert!(dual_diag.contains("prefix-mid"));

    // Finalization: stderr panic + wait failure + stdout truncation retains all diagnostics.
    let multi_fail = finalize_captured_case(
        "multi_fail",
        WaitOutcome::Failed(String::from("timed out")),
        ThreadJoinOutcome::Completed(truncated),
        ThreadJoinOutcome::Panicked(String::from("stderr-reader-boom")),
        6,
    )
    .expect_err("multi-fault case must report all classifications");
    assert!(multi_fail.contains("child wait failed: timed out"));
    assert!(multi_fail.contains("stdout exceeded 6B capture limit"));
    assert!(multi_fail.contains("stderr reader panicked: stderr-reader-boom"));
    assert!(multi_fail.contains("123456"));

    // Finalization: abnormal ExitStatus preserves both code and platform status display.
    for (case, wait, expected_tokens) in [
        (
            "nonzero_exit_display",
            WaitOutcome::exited(Some(42), "exit code: 42"),
            &[
                "child exited abnormally",
                "Some(42)",
                "status=exit code: 42",
            ][..],
        ),
        (
            "signal_exit_display",
            WaitOutcome::exited(None, "signal: 9 (SIGKILL)"),
            &[
                "child exited abnormally",
                "code=None",
                "status=signal: 9 (SIGKILL)",
            ][..],
        ),
    ] {
        let abnormal_err = finalize_captured_case(
            case,
            wait,
            ThreadJoinOutcome::Completed(BoundedCapture {
                bytes: b"good-stdout".to_vec(),
                truncated: false,
                read_error: None,
            }),
            ThreadJoinOutcome::Completed(BoundedCapture {
                bytes: Vec::new(),
                truncated: false,
                read_error: None,
            }),
            64,
        )
        .expect_err("abnormal exit must fail finalization");
        for &token in expected_tokens {
            assert!(
                abnormal_err.contains(token),
                "case `{case}` missing `{token}` in: {abnormal_err}"
            );
        }
    }

    // Finalization: NotStarted reader guard is explicitly classified as failure.
    let mut empty_guard: ReaderJoinGuard<BoundedCapture> = ReaderJoinGuard::empty();
    let not_started_err = finalize_captured_case(
        "not_started",
        WaitOutcome::exited_ok(),
        empty_guard.join_outcome(),
        ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: Vec::new(),
            truncated: false,
            read_error: None,
        }),
        64,
    )
    .expect_err("unstarted stdout reader must fail");
    assert!(not_started_err.contains("stdout reader not started"));

    // Finalization positive control.
    let ok_bytes = finalize_captured_case(
        "ok_case",
        WaitOutcome::exited_ok(),
        ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: b"payload".to_vec(),
            truncated: false,
            read_error: None,
        }),
        ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: Vec::new(),
            truncated: false,
            read_error: None,
        }),
        64,
    )
    .expect("clean EOF on both pipes with exit 0 must succeed");
    assert_eq!(ok_bytes, b"payload");

    // Captured payload sentinel ordering and uniqueness controls.
    let begin = b"__B__\n";
    let end = b"__E__\n";
    let helper = b"helper_fn";
    let valid_stream =
        b"\nrunning 1 test\n__B__\nhello\n__E__\ntest helper_fn ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n";
    assert_eq!(
        extract_captured_payload(valid_stream, begin, end, helper).unwrap(),
        b"hello\n"
    );
    // Duplicate sentinel inside payload must be rejected.
    let dup_begin =
        b"\nrunning 1 test\n__B__\n__B__\n__E__\ntest helper_fn ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n";
    let dup_begin_err = extract_captured_payload(dup_begin, begin, end, helper)
        .expect_err("duplicate begin sentinel must be rejected");
    assert_eq!(
        dup_begin_err,
        "expected unique begin sentinel in stdout: \"\\nrunning 1 test\\n__B__\\n__B__\\n__E__\\ntest helper_fn ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;\\n\""
    );
    // Duplicate end sentinel must be rejected.
    let dup_end =
        b"\nrunning 1 test\n__B__\n__E__\n__E__\ntest helper_fn ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n";
    let dup_end_err = extract_captured_payload(dup_end, begin, end, helper)
        .expect_err("duplicate end sentinel must be rejected");
    assert_eq!(
        dup_end_err,
        "expected unique end sentinel in stdout: \"\\nrunning 1 test\\n__B__\\n__E__\\n__E__\\ntest helper_fn ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;\\n\""
    );
    // Helper name appearing only inside payload (not in libtest wrapper output) must be rejected.
    let helper_only_in_payload =
        b"\nrunning 1 test\n__B__\nhelper_fn\n__E__\ntest other_fn ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n";
    let helper_only_err = extract_captured_payload(helper_only_in_payload, begin, end, helper)
        .expect_err("helper name only inside payload must be rejected");
    assert_eq!(
        helper_only_err,
        "expected libtest output outside payload to identify `helper_fn`"
    );
    // Banner only inside payload must be rejected.
    let banner_in_payload =
        b"__B__\nrunning 1 test\n__E__\ntest helper_fn ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n";
    let banner_in_payload_err = extract_captured_payload(banner_in_payload, begin, end, helper)
        .expect_err("banner only inside payload must be rejected");
    assert_eq!(
        banner_in_payload_err,
        "expected libtest running banner before begin sentinel, got: \"\""
    );
    // Passing trailer only inside payload must be rejected.
    let trailer_in_payload =
        b"\nrunning 1 test\n__B__\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n__E__\ntest helper_fn ... ok\n";
    let trailer_in_payload_err = extract_captured_payload(trailer_in_payload, begin, end, helper)
        .expect_err("passing trailer only inside payload must be rejected");
    assert_eq!(
        trailer_in_payload_err,
        "expected libtest passing trailer after end sentinel, got: \"test helper_fn ... ok\\n\""
    );
    // End before begin must be rejected.
    let reversed =
        b"\nrunning 1 test\n__E__\n__B__\ntest helper_fn ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n";
    let reversed_err = extract_captured_payload(reversed, begin, end, helper)
        .expect_err("end sentinel before begin sentinel must be rejected");
    assert_eq!(
        reversed_err,
        "end sentinel appeared before begin sentinel in stdout: \"\\nrunning 1 test\\n__E__\\n__B__\\ntest helper_fn ... ok\\ntest result: ok. 1 passed; 0 failed; 0 ignored;\\n\""
    );
}

#[test]
fn owned_child_session_kills_child_before_joining_stdout_when_second_spawn_fails() {
    struct MockChildGuard {
        events: Arc<Mutex<Vec<&'static str>>>,
        killed: Arc<AtomicBool>,
        gate_tx: Option<mpsc::Sender<()>>,
    }

    impl MockChildGuard {
        fn kill_and_reap(&mut self) {
            if !self.killed.swap(true, Ordering::AcqRel) {
                self.events.lock().unwrap().push("child_kill_and_reap");
                // Dropping the gate simulates closing the child's pipe write end.
                let _ = self.gate_tx.take();
            }
        }
    }

    impl Drop for MockChildGuard {
        fn drop(&mut self) {
            self.kill_and_reap();
        }
    }

    // Negative control: second spawn panics after stdout reader is already attached.
    // OwnedChildSession must drop/kill child BEFORE joining the stdout reader thread.
    let events = Arc::new(Mutex::new(Vec::new()));
    let killed = Arc::new(AtomicBool::new(false));
    let (gate_tx, gate_rx) = mpsc::channel::<()>();

    let events_reader = Arc::clone(&events);
    let killed_reader = Arc::clone(&killed);
    let events_guard = Arc::clone(&events);
    let killed_guard = Arc::clone(&killed);

    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let mut session: OwnedChildSession<MockChildGuard, (), ()> =
            OwnedChildSession::new(MockChildGuard {
                events: events_guard,
                killed: killed_guard,
                gate_tx: Some(gate_tx),
            });

        session.spawn_stdout(move || {
            let recv_res = gate_rx.recv_timeout(Duration::from_secs(2));
            assert!(
                matches!(recv_res, Err(mpsc::RecvTimeoutError::Disconnected)),
                "child cleanup must close pipe/gate before stdout reader finishes; got {recv_res:?}"
            );
            assert!(
                killed_reader.load(Ordering::Acquire),
                "child must be killed before stdout reader exits"
            );
            events_reader.lock().unwrap().push("stdout_reader_exited");
        });

        let noop: fn() = || ();
        session.attach_stderr_with(
            |_: fn()| -> JoinHandle<()> { panic!("simulated second reader thread spawn failure") },
            noop,
        );
    }));

    assert!(unwind.is_err());
    assert!(killed.load(Ordering::Acquire));
    assert_eq!(
        *events.lock().unwrap(),
        vec!["child_kill_and_reap", "stdout_reader_exited"]
    );

    // Positive control: normal two-thread attachment and clean join.
    let ok_events = Arc::new(Mutex::new(Vec::new()));
    let ok_killed = Arc::new(AtomicBool::new(false));
    let (ok_tx, ok_rx) = mpsc::channel::<()>();
    let mut ok_session: OwnedChildSession<MockChildGuard, u8, u8> =
        OwnedChildSession::new(MockChildGuard {
            events: Arc::clone(&ok_events),
            killed: Arc::clone(&ok_killed),
            gate_tx: Some(ok_tx),
        });
    ok_session.spawn_stdout(move || {
        let _ = ok_rx.recv_timeout(Duration::from_secs(2));
        1
    });
    ok_session.spawn_stderr(|| 2);
    ok_session.child.kill_and_reap();
    assert!(matches!(
        ok_session.stdout.join_outcome(),
        ThreadJoinOutcome::Completed(1)
    ));
    assert!(matches!(
        ok_session.stderr.join_outcome(),
        ThreadJoinOutcome::Completed(2)
    ));
    assert_eq!(*ok_events.lock().unwrap(), vec!["child_kill_and_reap"]);
}

#[test]
fn ready_reader_cap_exact_boundary_banner_ordering_and_dual_join_diagnostics() {
    let marker = b"__READY_TOKEN__\n";

    // Exact MAX_READY_BYTES cap WITHOUT marker must fail immediately without calling read() again.
    let mut exact_cap_no_marker = ExactCapReader::new(vec![b'A'; MAX_READY_BYTES], 256);
    let cap_err = read_until_ready_marker(&mut exact_cap_no_marker, marker, MAX_READY_BYTES)
        .expect_err("exact cap without ready marker must fail immediately");
    assert_eq!(
        cap_err,
        ReadyReadError::CapReachedWithoutMarker {
            limit: MAX_READY_BYTES,
            seen: vec![b'A'; MAX_READY_BYTES],
        }
    );
    assert_eq!(exact_cap_no_marker.read_calls, MAX_READY_BYTES / 256);
    assert_eq!(
        cap_err.describe(),
        format!(
            "reached ready buffer limit ({MAX_READY_BYTES}B) without ready marker; saw_len={MAX_READY_BYTES}"
        )
    );

    // Valid marker ending at EXACT MAX_READY_BYTES cap must succeed without reading past cap.
    let banner = b"\nrunning 1 test\n";
    let pad_len = MAX_READY_BYTES - banner.len() - marker.len();
    let mut exact_cap_valid = Vec::with_capacity(MAX_READY_BYTES);
    exact_cap_valid.extend_from_slice(banner);
    exact_cap_valid.resize(banner.len() + pad_len, b'X');
    exact_cap_valid.extend_from_slice(marker);
    assert_eq!(exact_cap_valid.len(), MAX_READY_BYTES);

    let mut exact_valid_reader = ExactCapReader::new(exact_cap_valid.clone(), 256);
    let exact_valid_seen =
        read_until_ready_marker(&mut exact_valid_reader, marker, MAX_READY_BYTES)
            .expect("marker ending at exact cap must succeed");
    assert_eq!(exact_valid_seen, exact_cap_valid);
    assert_eq!(exact_valid_reader.read_calls, MAX_READY_BYTES / 256);
    validate_ready_handshake(&exact_valid_seen, marker)
        .expect("banner before unique exact-cap marker must pass");

    // Odd chunk size straddling marker boundary ending at exact cap also succeeds.
    let mut straddle_reader = ExactCapReader::new(exact_cap_valid.clone(), 17);
    let straddle_seen = read_until_ready_marker(&mut straddle_reader, marker, MAX_READY_BYTES)
        .expect("chunk-straddling marker ending at exact cap must succeed");
    assert_eq!(straddle_seen, exact_cap_valid);
    validate_ready_handshake(&straddle_seen, marker).unwrap();

    // Marker extending 1 byte past exact cap fails immediately at cap without reading byte 8193.
    let mut over_by_one = vec![b'P'; MAX_READY_BYTES - marker.len() + 1];
    over_by_one.extend_from_slice(&marker[..marker.len() - 1]);
    assert_eq!(over_by_one.len(), MAX_READY_BYTES);
    let mut over_reader = ExactCapReader::new(over_by_one.clone(), 256);
    let over_err = read_until_ready_marker(&mut over_reader, marker, MAX_READY_BYTES)
        .expect_err("marker extending past cap must fail at cap");
    assert_eq!(
        over_err,
        ReadyReadError::CapReachedWithoutMarker {
            limit: MAX_READY_BYTES,
            seen: over_by_one,
        }
    );

    // Interrupted retry, EOF before marker, and explicit IO error before marker.
    let interrupted_ok = read_until_ready_marker(
        ScriptedReader::new([
            ScriptedReadStep::Bytes(b"running 1 test\n".to_vec()),
            ScriptedReadStep::Err(ErrorKind::Interrupted),
            ScriptedReadStep::Bytes(marker[..5].to_vec()),
            ScriptedReadStep::Bytes(marker[5..].to_vec()),
        ]),
        marker,
        MAX_READY_BYTES,
    )
    .expect("Interrupted must be retried");
    validate_ready_handshake(&interrupted_ok, marker).unwrap();

    let closed_err = read_until_ready_marker(
        ScriptedReader::new([ScriptedReadStep::Bytes(b"running 1 test\n".to_vec())]),
        marker,
        MAX_READY_BYTES,
    )
    .expect_err("EOF before marker must fail");
    assert_eq!(
        closed_err,
        ReadyReadError::ClosedBeforeMarker {
            seen: b"running 1 test\n".to_vec(),
        }
    );
    assert_eq!(
        closed_err.describe(),
        "stdout closed before ready marker; saw: \"running 1 test\\n\" (len=15)"
    );

    let io_err = read_until_ready_marker(
        ScriptedReader::new([
            ScriptedReadStep::Bytes(b"head".to_vec()),
            ScriptedReadStep::Err(ErrorKind::Other),
        ]),
        marker,
        MAX_READY_BYTES,
    )
    .expect_err("IO error before marker must fail");
    assert!(matches!(
        io_err,
        ReadyReadError::IoError {
            kind: ErrorKind::Other,
            ref seen,
            ..
        } if seen.as_slice() == b"head"
    ));
    assert_eq!(
        io_err.describe(),
        "stdout read error before ready (Other: scripted fixture read error); saw: \"head\" (len=4)"
    );

    // Banner ordering and duplicate-sentinel rejection (exact guard identity so
    // weakening banner search or uniqueness cannot be masked by another guard).
    assert!(validate_ready_handshake(b"running 1 test\n__READY_TOKEN__\n", marker).is_ok());
    let banner_after_err = validate_ready_handshake(b"__READY_TOKEN__\nrunning 1 test\n", marker)
        .expect_err("banner after ready marker must be rejected");
    assert_eq!(
        banner_after_err,
        "expected libtest running banner strictly before unique ready marker, got prefix: \"\""
    );
    assert!(!banner_after_err.contains("unexpected trailing stdout bytes"));
    let dup_marker_err = validate_ready_handshake(
        b"running 1 test\n__READY_TOKEN__\n__READY_TOKEN__\n",
        marker,
    )
    .expect_err("duplicate ready marker must be rejected");
    assert_eq!(
        dup_marker_err,
        "expected unique ready marker in ready handshake output, got: \"running 1 test\\n__READY_TOKEN__\\n__READY_TOKEN__\\n\""
    );
    assert!(!dup_marker_err.contains("unexpected trailing stdout bytes"));
    let banner_between_dup_err = validate_ready_handshake(
        b"__READY_TOKEN__\nrunning 1 test\n__READY_TOKEN__\n",
        marker,
    )
    .expect_err("banner between duplicate ready markers must be rejected");
    assert_eq!(
        banner_between_dup_err,
        "expected unique ready marker in ready handshake output, got: \"__READY_TOKEN__\\nrunning 1 test\\n__READY_TOKEN__\\n\""
    );
    assert!(!banner_between_dup_err.contains("expected libtest running banner"));
    let missing_banner_err = validate_ready_handshake(b"other output\n__READY_TOKEN__\n", marker)
        .expect_err("missing running banner must be rejected");
    assert_eq!(
        missing_banner_err,
        "expected libtest running banner strictly before unique ready marker, got prefix: \"other output\\n\""
    );

    // Unexpected trailing same-chunk bytes after the broken-pipe ready marker must be
    // preserved by `read_until_ready_marker` and rejected by `validate_ready_handshake`.
    let trailing_chunk = b"running 1 test\n__READY_TOKEN__\npremature_post_ready\n";
    let trailing_seen = read_until_ready_marker(
        ScriptedReader::new([ScriptedReadStep::Bytes(trailing_chunk.to_vec())]),
        marker,
        MAX_READY_BYTES,
    )
    .expect("same-chunk ready marker with trailing bytes returns read chunk");
    assert_eq!(trailing_seen, trailing_chunk);
    let trailing_err = validate_ready_handshake(&trailing_seen, marker)
        .expect_err("trailing bytes after broken-pipe ready marker must be rejected");
    assert!(trailing_err.contains("unexpected trailing stdout bytes"));
    assert!(trailing_err.contains("premature_post_ready"));
    let trailing_newline_err =
        validate_ready_handshake(b"running 1 test\n__READY_TOKEN__\n\n", marker).expect_err(
            "even a single unexpected trailing byte after ready marker must be rejected",
        );
    assert_eq!(
        trailing_newline_err,
        "unexpected trailing stdout bytes after ready marker before stdin GO: \"\\n\""
    );

    // Readiness limit 0 must fail immediately without calling read().
    let mut zero_limit_reader = ScriptedReader::new([ScriptedReadStep::Bytes(
        b"running 1 test\n__READY_TOKEN__\n".to_vec(),
    )]);
    let zero_limit_err = read_until_ready_marker(&mut zero_limit_reader, marker, 0)
        .expect_err("zero ready limit must fail immediately without reading");
    assert_eq!(
        zero_limit_err,
        ReadyReadError::CapReachedWithoutMarker {
            limit: 0,
            seen: Vec::new(),
        }
    );
    assert_eq!(zero_limit_reader.calls, 0);
    assert_eq!(zero_limit_reader.remaining_steps(), 1);
    assert_eq!(
        zero_limit_err.describe(),
        "reached ready buffer limit (0B) without ready marker; saw_len=0"
    );

    // Wrong PID or wrong token in ready marker must be rejected using the real marker builder.
    let expected_ready = format_ready_marker(4242, "tok_ok");
    let valid_ready_stream = [b"running 1 test\n".as_slice(), expected_ready.as_slice()].concat();
    let matched_ready = read_until_ready_marker(
        ScriptedReader::new([ScriptedReadStep::Bytes(valid_ready_stream.clone())]),
        &expected_ready,
        MAX_READY_BYTES,
    )
    .expect("matching PID and token ready marker must succeed");
    assert_eq!(matched_ready, valid_ready_stream);
    validate_ready_handshake(&matched_ready, &expected_ready)
        .expect("matching PID and token handshake must pass");

    let wrong_pid_stream = [
        b"running 1 test\n".as_slice(),
        format_ready_marker(4243, "tok_ok").as_slice(),
    ]
    .concat();
    assert_eq!(
        read_until_ready_marker(
            ScriptedReader::new([ScriptedReadStep::Bytes(wrong_pid_stream.clone())]),
            &expected_ready,
            MAX_READY_BYTES,
        ),
        Err(ReadyReadError::ClosedBeforeMarker {
            seen: wrong_pid_stream.clone(),
        })
    );
    let wrong_pid_err = validate_ready_handshake(&wrong_pid_stream, &expected_ready)
        .expect_err("wrong PID ready marker must be rejected");
    assert_eq!(
        wrong_pid_err,
        "expected unique ready marker in ready handshake output, got: \"running 1 test\\n__HYPER_V_RS_LOG_READY:4243:tok_ok__\\n\""
    );

    let wrong_token_stream = [
        b"running 1 test\n".as_slice(),
        format_ready_marker(4242, "tok_other").as_slice(),
    ]
    .concat();
    assert_eq!(
        read_until_ready_marker(
            ScriptedReader::new([ScriptedReadStep::Bytes(wrong_token_stream.clone())]),
            &expected_ready,
            MAX_READY_BYTES,
        ),
        Err(ReadyReadError::ClosedBeforeMarker {
            seen: wrong_token_stream.clone(),
        })
    );
    let wrong_token_err = validate_ready_handshake(&wrong_token_stream, &expected_ready)
        .expect_err("wrong token ready marker must be rejected");
    assert_eq!(
        wrong_token_err,
        "expected unique ready marker in ready handshake output, got: \"running 1 test\\n__HYPER_V_RS_LOG_READY:4242:tok_other__\\n\""
    );

    // Reap status preservation and diagnostic reporting via shared ChildGuard helper.
    let mut state_already_exited: Vec<&'static str> = Vec::new();
    let already_exited = reap_child_with(
        &mut state_already_exited,
        |log| {
            log.push("try_wait");
            Ok(Some((Some(90), String::from("exit code: 90"))))
        },
        |log| {
            log.push("kill");
            Ok(())
        },
        |log| {
            log.push("wait");
            Ok((Some(0), String::from("exit code: 0")))
        },
    );
    assert_eq!(state_already_exited, vec!["try_wait"]);
    assert_eq!(
        already_exited,
        ReapOutcome::AlreadyExited {
            code: Some(90),
            display: String::from("exit code: 90"),
        }
    );
    assert!(already_exited.describe().contains("already_exited"));
    assert!(already_exited.describe().contains("Some(90)"));

    let mut state_killed: Vec<&'static str> = Vec::new();
    let killed_ok = reap_child_with(
        &mut state_killed,
        |log| {
            log.push("try_wait");
            Ok(None)
        },
        |log| {
            log.push("kill");
            Ok(())
        },
        |log| {
            log.push("wait");
            Ok((Some(1), String::from("exit code: 1")))
        },
    );
    assert_eq!(state_killed, vec!["try_wait", "kill", "wait"]);
    assert_eq!(
        killed_ok,
        ReapOutcome::KilledAndWaited {
            try_wait_error: None,
            kill_error: None,
            code: Some(1),
            display: String::from("exit code: 1"),
        }
    );
    assert!(killed_ok.describe().contains("killed_and_waited"));
    assert!(killed_ok.describe().contains("Some(1)"));
    assert!(!killed_ok.describe().contains("kill_err="));
    assert!(!killed_ok.describe().contains("try_wait_err="));

    let mut state_kill_err_then_wait: Vec<&'static str> = Vec::new();
    let kill_err_waited = reap_child_with(
        &mut state_kill_err_then_wait,
        |log| {
            log.push("try_wait");
            Ok(None)
        },
        |log| {
            log.push("kill");
            Err(io::Error::new(ErrorKind::PermissionDenied, "denied"))
        },
        |log| {
            log.push("wait");
            Ok((None, String::from("signal: 9")))
        },
    );
    assert_eq!(state_kill_err_then_wait, vec!["try_wait", "kill", "wait"]);
    assert!(matches!(
        kill_err_waited,
        ReapOutcome::KilledAndWaited {
            try_wait_error: None,
            kill_error: Some(_),
            code: None,
            ..
        }
    ));
    let kill_err_desc = kill_err_waited.describe();
    assert!(kill_err_desc.contains("kill_err=PermissionDenied: denied"));
    assert!(!kill_err_desc.contains("try_wait_err="));
    assert!(kill_err_desc.contains("signal: 9"));

    // Ok(None) -> kill Ok -> wait Err preserves wait_err without inventing kill_err/try_wait_err.
    let mut state_wait_only_err: Vec<&'static str> = Vec::new();
    let wait_only_err = reap_child_with(
        &mut state_wait_only_err,
        |log| {
            log.push("try_wait");
            Ok(None)
        },
        |log| {
            log.push("kill");
            Ok(())
        },
        |log| {
            log.push("wait");
            Err(io::Error::new(ErrorKind::BrokenPipe, "wait-only boom"))
        },
    );
    assert_eq!(state_wait_only_err, vec!["try_wait", "kill", "wait"]);
    assert_eq!(
        wait_only_err,
        ReapOutcome::WaitFailed {
            try_wait_error: None,
            kill_error: None,
            wait_error: String::from("BrokenPipe: wait-only boom"),
        }
    );
    let wait_only_desc = wait_only_err.describe();
    assert!(wait_only_desc.contains("wait_failed"));
    assert!(wait_only_desc.contains("wait_err=BrokenPipe: wait-only boom"));
    assert!(!wait_only_desc.contains("kill_err="));
    assert!(!wait_only_desc.contains("try_wait_err="));

    // try_wait Err -> kill Ok -> wait Ok preserves try_wait_err distinct from kill_err.
    let mut state_try_wait_err_ok: Vec<&'static str> = Vec::new();
    let try_wait_err_ok = reap_child_with(
        &mut state_try_wait_err_ok,
        |log| {
            log.push("try_wait");
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "try-wait-only boom",
            ))
        },
        |log| {
            log.push("kill");
            Ok(())
        },
        |log| {
            log.push("wait");
            Ok((Some(137), String::from("exit code: 137")))
        },
    );
    assert_eq!(state_try_wait_err_ok, vec!["try_wait", "kill", "wait"]);
    assert_eq!(
        try_wait_err_ok,
        ReapOutcome::KilledAndWaited {
            try_wait_error: Some(String::from("PermissionDenied: try-wait-only boom")),
            kill_error: None,
            code: Some(137),
            display: String::from("exit code: 137"),
        }
    );
    let try_wait_err_ok_desc = try_wait_err_ok.describe();
    assert!(try_wait_err_ok_desc.contains("killed_and_waited"));
    assert!(try_wait_err_ok_desc.contains("Some(137)"));
    assert!(try_wait_err_ok_desc.contains("try_wait_err=PermissionDenied: try-wait-only boom"));
    assert!(!try_wait_err_ok_desc.contains("kill_err="));

    // try_wait Err -> kill Err -> wait Ok preserves both try_wait_err and kill_err alongside exit status.
    let mut state_try_kill_err_wait_ok: Vec<&'static str> = Vec::new();
    let try_kill_err_wait_ok = reap_child_with(
        &mut state_try_kill_err_wait_ok,
        |log| {
            log.push("try_wait");
            Err(io::Error::new(ErrorKind::TimedOut, "try-wait-both boom"))
        },
        |log| {
            log.push("kill");
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "kill-both boom",
            ))
        },
        |log| {
            log.push("wait");
            Ok((Some(9), String::from("exit code: 9")))
        },
    );
    assert_eq!(state_try_kill_err_wait_ok, vec!["try_wait", "kill", "wait"]);
    assert_eq!(
        try_kill_err_wait_ok,
        ReapOutcome::KilledAndWaited {
            try_wait_error: Some(String::from("TimedOut: try-wait-both boom")),
            kill_error: Some(String::from("PermissionDenied: kill-both boom")),
            code: Some(9),
            display: String::from("exit code: 9"),
        }
    );
    assert_eq!(
        try_kill_err_wait_ok.describe(),
        "reap=killed_and_waited(code=Some(9), status=exit code: 9, try_wait_err=TimedOut: try-wait-both boom, kill_err=PermissionDenied: kill-both boom)"
    );

    // try_wait Ok(None) -> kill Err -> wait Err preserves kill_err and wait_err without inventing try_wait_err.
    let mut state_kill_wait_err: Vec<&'static str> = Vec::new();
    let kill_wait_err = reap_child_with(
        &mut state_kill_wait_err,
        |log| {
            log.push("try_wait");
            Ok(None)
        },
        |log| {
            log.push("kill");
            Err(io::Error::new(
                ErrorKind::InvalidInput,
                "kill-and-wait boom",
            ))
        },
        |log| {
            log.push("wait");
            Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "wait-after-kill-err boom",
            ))
        },
    );
    assert_eq!(state_kill_wait_err, vec!["try_wait", "kill", "wait"]);
    assert_eq!(
        kill_wait_err,
        ReapOutcome::WaitFailed {
            try_wait_error: None,
            kill_error: Some(String::from("InvalidInput: kill-and-wait boom")),
            wait_error: String::from("BrokenPipe: wait-after-kill-err boom"),
        }
    );
    let kill_wait_err_desc = kill_wait_err.describe();
    assert_eq!(
        kill_wait_err_desc,
        "reap=wait_failed(wait_err=BrokenPipe: wait-after-kill-err boom, kill_err=InvalidInput: kill-and-wait boom)"
    );
    assert!(!kill_wait_err_desc.contains("try_wait_err="));

    // try_wait Err -> kill Ok -> wait Err preserves try_wait_err and wait_err without inventing kill_err.
    let mut state_try_wait_and_wait_err: Vec<&'static str> = Vec::new();
    let try_wait_and_wait_err = reap_child_with(
        &mut state_try_wait_and_wait_err,
        |log| {
            log.push("try_wait");
            Err(io::Error::new(ErrorKind::Other, "try-and-wait boom"))
        },
        |log| {
            log.push("kill");
            Ok(())
        },
        |log| {
            log.push("wait");
            Err(io::Error::new(
                ErrorKind::Interrupted,
                "wait-after-try-err boom",
            ))
        },
    );
    assert_eq!(
        state_try_wait_and_wait_err,
        vec!["try_wait", "kill", "wait"]
    );
    assert_eq!(
        try_wait_and_wait_err,
        ReapOutcome::WaitFailed {
            try_wait_error: Some(String::from("Other: try-and-wait boom")),
            kill_error: None,
            wait_error: String::from("Interrupted: wait-after-try-err boom"),
        }
    );
    let try_wait_and_wait_err_desc = try_wait_and_wait_err.describe();
    assert_eq!(
        try_wait_and_wait_err_desc,
        "reap=wait_failed(wait_err=Interrupted: wait-after-try-err boom, try_wait_err=Other: try-and-wait boom)"
    );
    assert!(!try_wait_and_wait_err_desc.contains("kill_err="));

    let mut state_wait_failed: Vec<&'static str> = Vec::new();
    let wait_failed = reap_child_with(
        &mut state_wait_failed,
        |log| {
            log.push("try_wait");
            Err(io::Error::new(ErrorKind::Other, "try_wait boom"))
        },
        |log| {
            log.push("kill");
            Err(io::Error::new(ErrorKind::InvalidInput, "kill boom"))
        },
        |log| {
            log.push("wait");
            Err(io::Error::new(ErrorKind::BrokenPipe, "wait boom"))
        },
    );
    assert_eq!(state_wait_failed, vec!["try_wait", "kill", "wait"]);
    assert!(matches!(
        wait_failed,
        ReapOutcome::WaitFailed {
            try_wait_error: Some(_),
            kill_error: Some(_),
            ..
        }
    ));
    let wait_failed_desc = wait_failed.describe();
    assert!(wait_failed_desc.contains("wait_failed"));
    assert!(wait_failed_desc.contains("wait_err=BrokenPipe: wait boom"));
    assert!(wait_failed_desc.contains("try_wait_err=Other: try_wait boom"));
    assert!(wait_failed_desc.contains("kill_err=InvalidInput: kill boom"));
    assert_eq!(ReapOutcome::AlreadyReaped.describe(), "reap=already_reaped");

    // Timeout and try_wait diagnostics report reaped status without relabeling cleanup as success.
    let timeout_diag = format_wait_timeout_error(
        Duration::from_secs(10),
        &ReapOutcome::AlreadyExited {
            code: Some(0),
            display: String::from("exit code: 0"),
        },
    );
    assert!(timeout_diag.contains("child timed out after 10s"));
    assert!(timeout_diag.contains("already_exited"));
    assert!(timeout_diag.contains("Some(0)"));

    let try_wait_io = io::Error::new(ErrorKind::Other, "poll failed");
    let try_wait_diag = format_try_wait_error(&try_wait_io, &wait_failed);
    assert!(try_wait_diag.contains("try_wait failed: poll failed"));
    assert!(try_wait_diag.contains("wait_failed"));
    assert!(try_wait_diag.contains("wait boom"));

    // Early failure report retains reap status once, stdout thread panic, and stderr error/bytes.
    let early_report = format_broken_pipe_early_failure(
        "waiting for ready marker failed: channel closed",
        &already_exited,
        &ThreadJoinOutcome::Panicked(String::from("early-stdout-panic")),
        &ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: b"stderr-detail".to_vec(),
            truncated: false,
            read_error: Some(io::Error::new(ErrorKind::BrokenPipe, "pipe read failed")),
        }),
        MAX_CAPTURE_BYTES,
    );
    assert!(early_report.contains("already_exited"));
    assert!(early_report.contains("Some(90)"));
    assert_eq!(
        early_report
            .matches(already_exited.describe().as_str())
            .count(),
        1
    );
    assert!(early_report.contains("stdout reader panicked: early-stdout-panic"));
    assert!(early_report.contains("stderr read error"));
    assert!(early_report.contains("stderr-detail"));

    let early_wait_fail_report = format_broken_pipe_early_failure(
        "failed sending GO to broken-pipe child: broken pipe",
        &wait_failed,
        &ThreadJoinOutcome::Completed(()),
        &ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: Vec::new(),
            truncated: false,
            read_error: None,
        }),
        MAX_CAPTURE_BYTES,
    );
    assert!(early_wait_fail_report.contains("failed sending GO"));
    assert!(early_wait_fail_report.contains("wait_failed"));
    assert!(early_wait_fail_report.contains("wait boom"));
    assert_eq!(
        early_wait_fail_report
            .matches(wait_failed.describe().as_str())
            .count(),
        1
    );

    // Early failure with NotStarted stdout and nonempty clean stderr reports
    // `stdout reader not started` and retains stderr bytes without classifying
    // `stderr must be empty`.
    let early_not_started_report = format_broken_pipe_early_failure(
        "early stage failure before stdout join",
        &ReapOutcome::AlreadyReaped,
        &ThreadJoinOutcome::NotStarted,
        &ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: b"early-stderr-note\n".to_vec(),
            truncated: false,
            read_error: None,
        }),
        MAX_CAPTURE_BYTES,
    );
    assert_eq!(
        early_not_started_report,
        concat!(
            "broken-pipe child failed before completion [early stage failure before stdout join; stdout reader not started]\n",
            "  child_reap: reap=already_reaped\n",
            "  stdout_thread: reader thread not started\n",
            "  stderr: bytes=\"early-stderr-note\\n\" (len=18, truncated=false, read_error=None)",
        )
    );
    assert!(!early_not_started_report.contains("stderr must be empty"));

    // Broken-pipe exit validation rejects stderr read errors and all exit/stderr failure variants,
    // and accepts clean exit 0 with empty stderr.
    let exit_stderr_err = finalize_broken_pipe_exit(
        WaitOutcome::exited_ok(),
        ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: Vec::new(),
            truncated: false,
            read_error: Some(io::Error::new(ErrorKind::PermissionDenied, "denied")),
        }),
        MAX_CAPTURE_BYTES,
    )
    .expect_err("stderr read error with empty bytes must not pass as empty stderr");
    assert!(exit_stderr_err.contains("stderr read error"));
    assert!(exit_stderr_err.contains("PermissionDenied"));

    let broken_pipe_fail_cases: [(
        &str,
        WaitOutcome,
        ThreadJoinOutcome<BoundedCapture>,
        usize,
        &[&str],
    ); 7] = [
        (
            "nonzero_exit",
            WaitOutcome::exited(Some(91), "exit code: 91"),
            ThreadJoinOutcome::Completed(BoundedCapture {
                bytes: Vec::new(),
                truncated: false,
                read_error: None,
            }),
            MAX_CAPTURE_BYTES,
            &[
                "child exited abnormally",
                "Some(91)",
                "status=exit code: 91",
            ],
        ),
        (
            "signal_exit",
            WaitOutcome::exited(None, "signal: 9 (SIGKILL)"),
            ThreadJoinOutcome::Completed(BoundedCapture {
                bytes: Vec::new(),
                truncated: false,
                read_error: None,
            }),
            MAX_CAPTURE_BYTES,
            &[
                "child exited abnormally",
                "code=None",
                "status=signal: 9 (SIGKILL)",
            ],
        ),
        (
            "wait_failed",
            WaitOutcome::Failed(String::from("child timed out after 10s")),
            ThreadJoinOutcome::Completed(BoundedCapture {
                bytes: Vec::new(),
                truncated: false,
                read_error: None,
            }),
            MAX_CAPTURE_BYTES,
            &["child wait failed: child timed out after 10s"],
        ),
        (
            "nonempty_stderr",
            WaitOutcome::exited_ok(),
            ThreadJoinOutcome::Completed(BoundedCapture {
                bytes: b"unexpected stderr line\n".to_vec(),
                truncated: false,
                read_error: None,
            }),
            MAX_CAPTURE_BYTES,
            &["stderr must be empty", "unexpected stderr line"],
        ),
        (
            "truncated_stderr",
            WaitOutcome::exited_ok(),
            ThreadJoinOutcome::Completed(BoundedCapture {
                bytes: b"123456".to_vec(),
                truncated: true,
                read_error: None,
            }),
            6,
            &["stderr exceeded 6B capture limit", "stderr must be empty"],
        ),
        (
            "stderr_panicked",
            WaitOutcome::exited_ok(),
            ThreadJoinOutcome::Panicked(String::from("bp-stderr-panic")),
            MAX_CAPTURE_BYTES,
            &["stderr reader panicked: bp-stderr-panic"],
        ),
        (
            "stderr_not_started",
            WaitOutcome::exited_ok(),
            ThreadJoinOutcome::NotStarted,
            MAX_CAPTURE_BYTES,
            &["stderr reader not started"],
        ),
    ];
    for (label, wait, stderr, cap_limit, expected_tokens) in broken_pipe_fail_cases {
        let err = match finalize_broken_pipe_exit(wait, stderr, cap_limit) {
            Ok(()) => panic!("broken-pipe exit case `{label}` must fail"),
            Err(msg) => msg,
        };
        for &token in expected_tokens {
            assert!(
                err.contains(token),
                "broken-pipe exit case `{label}` missing `{token}` in: {err}"
            );
        }
    }

    finalize_broken_pipe_exit(
        WaitOutcome::exited_ok(),
        ThreadJoinOutcome::Completed(BoundedCapture {
            bytes: Vec::new(),
            truncated: false,
            read_error: None,
        }),
        MAX_CAPTURE_BYTES,
    )
    .expect("clean exit 0 with clean empty stderr must pass");
}

#[test]
fn fixture_cleans_up_owned_nested_paths_on_unwind_and_rejects_escapes() {
    struct NestedUnwindPaths {
        root: PathBuf,
        mid_dir: PathBuf,
        deep_dir: PathBuf,
        sibling_dir: PathBuf,
        sibling_leaf: PathBuf,
        normal_leaf: PathBuf,
        ro_leaf: PathBuf,
        uncreated_dir: PathBuf,
        uncreated_leaf: PathBuf,
        sim_dir: PathBuf,
        sim_leaf: PathBuf,
        unicode_parent: PathBuf,
        unicode_dir: PathBuf,
        unicode_file: PathBuf,
        ro_parent_dir: PathBuf,
        ro_child_dir: PathBuf,
        ro_parent_leaf: PathBuf,
        #[cfg(windows)]
        wide_parent_dir: PathBuf,
        #[cfg(windows)]
        wide_dir: PathBuf,
        #[cfg(windows)]
        wide_ro_leaf: PathBuf,
    }

    fn append_raw_os_suffix(base: &Path, suffix: impl AsRef<OsStr>) -> PathBuf {
        let mut raw = base.as_os_str().to_os_string();
        raw.push(suffix);
        PathBuf::from(raw)
    }

    fn assert_fixture_panic_and_cleanup(
        tag: &str,
        expected_panic_substr: &str,
        op: impl FnOnce(&mut TempDirFixture),
    ) {
        let mut root: Option<PathBuf> = None;
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut f = TempDirFixture::new(tag);
            root = Some(f.dir().to_path_buf());
            op(&mut f);
        }))
        .expect_err("expected fixture guard panic");
        let msg = format_panic_payload(err);
        assert!(
            msg.contains(expected_panic_substr),
            "tag `{tag}` expected panic containing `{expected_panic_substr}`, got: {msg}"
        );
        let root = root.expect("fixture root must be recorded before panic");
        assert_path_absent(&root, tag);
    }

    let mut recorded: Option<NestedUnwindPaths> = None;
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut fixture = TempDirFixture::new("unwind_nested");
        let deep_dir = fixture.create_nested_subdir(["nested_a", "nested_b"]);
        let mid_dir = deep_dir.parent().unwrap().to_path_buf();
        // Positive reuse of existing owned ancestor (both idempotent chain and sibling branch).
        let reused_same_dir = fixture.create_nested_subdir(["nested_a", "nested_b"]);
        assert_eq!(reused_same_dir, deep_dir);
        let sibling_dir = fixture.create_nested_subdir(["nested_a", "nested_c"]);
        assert_eq!(sibling_dir, mid_dir.join("nested_c"));
        assert!(is_non_symlink_dir(
            &fs::symlink_metadata(&sibling_dir).unwrap()
        ));
        assert_eq!(
            fixture
                .owned_subdirs
                .iter()
                .filter(|p| p.as_path() == mid_dir.as_path())
                .count(),
            1,
            "reused owned ancestor must not be duplicated in owned_subdirs"
        );
        let sibling_leaf = fixture.nested_file_path(["nested_a", "nested_c", "sibling.bin"]);
        assert!(write_bytes(&sibling_leaf, b"sibling-ok"));
        assert_eq!(fs::read(&sibling_leaf).unwrap(), b"sibling-ok");

        let normal_leaf = fixture.nested_file_path(["nested_a", "nested_b", "leaf.bin"]);
        let ro_leaf = fixture.nested_file_path(["nested_a", "nested_b", "ro_leaf.bin"]);

        assert!(write_bytes(&normal_leaf, b"nested-ok"));
        assert!(write_bytes(&ro_leaf, b"nested-ro"));
        let mut perms = fs::metadata(&ro_leaf).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_leaf, perms).unwrap();

        // Tracking an uncreated nested path must not create parent or leaf on disk.
        let uncreated_leaf = fixture.nested_file_path(["uncreated_parent", "uncreated_leaf.bin"]);
        let uncreated_dir = uncreated_leaf.parent().unwrap().to_path_buf();
        assert_path_absent(&uncreated_dir, "uncreated nested parent before unwind");
        assert_path_absent(&uncreated_leaf, "uncreated nested leaf before unwind");

        // Simulate a buggy write auto-creating a tracked-without-creation nested parent + leaf;
        // Drop must still remove both in reverse order on unwind.
        let sim_leaf = fixture.nested_file_path(["sim_auto_parent", "sim_leaf.bin"]);
        let sim_dir = sim_leaf.parent().unwrap().to_path_buf();
        assert_path_absent(&sim_dir, "simulated auto-created parent before creation");
        assert_path_absent(&sim_leaf, "simulated auto-created leaf before creation");
        fs::create_dir(&sim_dir).expect("simulate buggy parent creation");
        fs::write(&sim_leaf, b"leaked").expect("simulate buggy leaf creation");
        assert!(sim_dir.exists());
        assert!(sim_leaf.exists());

        // Real nested Unicode directory + file created on disk and removed on unwind.
        let unicode_dir = fixture.create_nested_subdir(["каталог_日本語", "подпапка_café"]);
        let unicode_parent = unicode_dir.parent().unwrap().to_path_buf();
        let unicode_file =
            fixture.nested_file_path(["каталог_日本語", "подпапка_café", "данные_日本語.bin"]);
        assert!(write_bytes(&unicode_file, b"unicode-nested-ok"));
        assert_eq!(fs::read(&unicode_file).unwrap(), b"unicode-nested-ok");
        assert!(is_non_symlink_dir(
            &fs::symlink_metadata(&unicode_dir).unwrap()
        ));
        assert!(is_non_symlink_file(
            &fs::symlink_metadata(&unicode_file).unwrap()
        ));

        // Real Windows unpaired UTF-16 directory + readonly leaf created on disk and removed on unwind.
        #[cfg(windows)]
        let (wide_parent_dir, wide_dir, wide_ro_leaf) = {
            use std::os::windows::ffi::OsStringExt;
            let wide_dir_name =
                OsString::from_wide(&[b'u' as u16, b'd' as u16, b'_' as u16, 0xD800]);
            let wide_leaf_name = OsString::from_wide(&[
                b'u' as u16,
                b'l' as u16,
                b'_' as u16,
                0xDC00,
                b'.' as u16,
                b'b' as u16,
                b'i' as u16,
                b'n' as u16,
            ]);
            let wide_dir = fixture
                .create_nested_subdir([OsStr::new("wide_parent"), wide_dir_name.as_os_str()]);
            let wide_parent_dir = wide_dir.parent().unwrap().to_path_buf();
            let wide_ro_leaf = fixture.nested_file_path([
                OsStr::new("wide_parent"),
                wide_dir_name.as_os_str(),
                wide_leaf_name.as_os_str(),
            ]);
            assert!(wide_dir.to_str().is_none());
            assert!(wide_ro_leaf.to_str().is_none());
            assert!(write_bytes(&wide_ro_leaf, b"wide-nested-ro"));
            assert_eq!(fs::read(&wide_ro_leaf).unwrap(), b"wide-nested-ro");
            let mut wide_perms = fs::metadata(&wide_ro_leaf).unwrap().permissions();
            wide_perms.set_readonly(true);
            fs::set_permissions(&wide_ro_leaf, wide_perms).unwrap();
            assert!(is_non_symlink_dir(
                &fs::symlink_metadata(&wide_dir).unwrap()
            ));
            assert!(
                fs::symlink_metadata(&wide_ro_leaf)
                    .unwrap()
                    .permissions()
                    .readonly()
            );
            (wide_parent_dir, wide_dir, wide_ro_leaf)
        };

        // Readonly owned ancestor directories containing descendants, plus readonly root.
        // On POSIX, 0555 parent dirs forbid child unlink until restored shallow-to-deep;
        // on Windows, FILE_ATTRIBUTE_READONLY on directories does not block child unlink,
        // and Drop still clears readonly attributes before removal.
        let ro_child_dir = fixture.create_nested_subdir(["ro_parent", "ro_child"]);
        let ro_parent_dir = ro_child_dir.parent().unwrap().to_path_buf();
        let ro_parent_leaf = fixture.nested_file_path(["ro_parent", "ro_child", "ro_inside.bin"]);
        assert!(write_bytes(&ro_parent_leaf, b"inside-ro-parent"));
        assert_eq!(fs::read(&ro_parent_leaf).unwrap(), b"inside-ro-parent");
        let mut leaf_perms = fs::metadata(&ro_parent_leaf).unwrap().permissions();
        leaf_perms.set_readonly(true);
        fs::set_permissions(&ro_parent_leaf, leaf_perms).unwrap();

        assert!(fixture.dir().exists());
        assert!(mid_dir.exists());
        assert!(deep_dir.exists());
        assert!(normal_leaf.exists());
        assert!(ro_leaf.exists());
        assert!(unicode_parent.exists());
        assert!(unicode_dir.exists());
        assert!(unicode_file.exists());
        assert!(ro_parent_dir.exists());
        assert!(ro_child_dir.exists());
        assert!(ro_parent_leaf.exists());

        let mut ro_child_perms = fs::symlink_metadata(&ro_child_dir).unwrap().permissions();
        ro_child_perms.set_readonly(true);
        fs::set_permissions(&ro_child_dir, ro_child_perms).unwrap();
        assert!(
            fs::symlink_metadata(&ro_child_dir)
                .unwrap()
                .permissions()
                .readonly()
        );

        let mut ro_parent_perms = fs::symlink_metadata(&ro_parent_dir).unwrap().permissions();
        ro_parent_perms.set_readonly(true);
        fs::set_permissions(&ro_parent_dir, ro_parent_perms).unwrap();
        assert!(
            fs::symlink_metadata(&ro_parent_dir)
                .unwrap()
                .permissions()
                .readonly()
        );

        let mut root_perms = fs::symlink_metadata(fixture.dir()).unwrap().permissions();
        root_perms.set_readonly(true);
        fs::set_permissions(fixture.dir(), root_perms).unwrap();
        assert!(
            fs::symlink_metadata(fixture.dir())
                .unwrap()
                .permissions()
                .readonly()
        );

        recorded = Some(NestedUnwindPaths {
            root: fixture.dir().to_path_buf(),
            mid_dir,
            deep_dir,
            sibling_dir,
            sibling_leaf,
            normal_leaf,
            ro_leaf,
            uncreated_dir,
            uncreated_leaf,
            sim_dir,
            sim_leaf,
            unicode_parent,
            unicode_dir,
            unicode_file,
            ro_parent_dir,
            ro_child_dir,
            ro_parent_leaf,
            #[cfg(windows)]
            wide_parent_dir,
            #[cfg(windows)]
            wide_dir,
            #[cfg(windows)]
            wide_ro_leaf,
        });
        panic!("intentional unwind to verify nested TempDirFixture::drop");
    }));

    assert!(unwind.is_err());
    let paths = recorded.expect("paths recorded before unwind");
    assert!(
        !paths.normal_leaf.exists(),
        "nested leaf must be removed on unwind"
    );
    assert!(
        !paths.ro_leaf.exists(),
        "nested readonly leaf must be removed on unwind"
    );
    assert!(
        !paths.deep_dir.exists(),
        "inner nested subdir must be removed on unwind"
    );
    assert!(
        !paths.mid_dir.exists(),
        "outer nested subdir must be removed on unwind"
    );
    assert!(
        !paths.sim_leaf.exists(),
        "tracked-only auto-created leaf must be removed on unwind"
    );
    assert!(
        !paths.sim_dir.exists(),
        "tracked-only auto-created parent must be removed on unwind"
    );
    assert!(!paths.uncreated_leaf.exists());
    assert!(!paths.uncreated_dir.exists());
    assert!(!paths.unicode_file.exists());
    assert!(!paths.unicode_dir.exists());
    assert!(!paths.unicode_parent.exists());
    assert!(!paths.ro_parent_leaf.exists());
    assert!(!paths.ro_child_dir.exists());
    assert!(!paths.ro_parent_dir.exists());
    assert!(
        !paths.root.exists(),
        "fixture root must be removed on unwind"
    );

    // Independent non-following NotFound checks (do not interpret permission errors as absence).
    assert_path_absent(&paths.sibling_leaf, "reused-ancestor sibling leaf");
    assert_path_absent(&paths.sibling_dir, "reused-ancestor sibling subdir");
    assert_path_absent(&paths.normal_leaf, "nested normal leaf");
    assert_path_absent(&paths.ro_leaf, "nested readonly leaf");
    assert_path_absent(&paths.deep_dir, "inner nested subdir");
    assert_path_absent(&paths.mid_dir, "outer nested subdir");
    assert_path_absent(&paths.sim_leaf, "tracked-only auto-created leaf");
    assert_path_absent(&paths.sim_dir, "tracked-only auto-created parent");
    assert_path_absent(&paths.uncreated_leaf, "uncreated nested leaf");
    assert_path_absent(&paths.uncreated_dir, "uncreated nested dir");
    assert_path_absent(&paths.unicode_file, "nested unicode file");
    assert_path_absent(&paths.unicode_dir, "nested unicode subdir");
    assert_path_absent(&paths.unicode_parent, "nested unicode parent subdir");
    assert_path_absent(&paths.ro_parent_leaf, "leaf inside readonly parent");
    assert_path_absent(&paths.ro_child_dir, "readonly child subdir");
    assert_path_absent(&paths.ro_parent_dir, "readonly parent subdir");
    #[cfg(windows)]
    {
        assert!(!paths.wide_ro_leaf.exists());
        assert!(!paths.wide_dir.exists());
        assert!(!paths.wide_parent_dir.exists());
        assert_path_absent(&paths.wide_ro_leaf, "windows wide readonly leaf");
        assert_path_absent(&paths.wide_dir, "windows wide subdir");
        assert_path_absent(&paths.wide_parent_dir, "windows wide parent subdir");
    }
    assert_path_absent(&paths.root, "fixture root");

    // Path-escape, component-normalization, and depth-bound rejection controls.
    let mut guard_fixture = TempDirFixture::new("escape_controls");
    let root_path = guard_fixture.dir().to_path_buf();
    let sep = std::path::MAIN_SEPARATOR;
    assert!(!is_safe_owned_target(&root_path, &root_path));
    assert!(!is_safe_owned_target(
        &root_path,
        root_path.parent().unwrap()
    ));
    assert!(!is_safe_owned_target(&root_path, Path::new("relative.bin")));
    assert!(!is_safe_owned_target(
        &root_path,
        &root_path.join("a").join("..").join("b")
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}a/"))
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}a/."))
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}a{sep}"))
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}a{sep}."))
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}.{sep}a"))
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}a{sep}.{sep}b"))
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}a{sep}{sep}b"))
    ));
    assert!(!is_safe_owned_target(
        &root_path,
        &append_raw_os_suffix(&root_path, format!("{sep}{sep}a"))
    ));

    assert!(is_single_normal_component(OsStr::new("данные_日本語.bin")));
    assert!(!is_single_normal_component(OsStr::new("")));
    assert!(!is_single_normal_component(OsStr::new(".")));
    assert!(!is_single_normal_component(OsStr::new("..")));
    assert!(!is_single_normal_component(OsStr::new("a/")));
    assert!(!is_single_normal_component(OsStr::new("a/.")));
    assert!(!is_single_normal_component(OsStr::new("a/./")));
    assert!(!is_single_normal_component(OsStr::new("./a")));
    assert!(!is_single_normal_component(OsStr::new("/a")));
    assert!(!is_single_normal_component(OsStr::new("a/b")));

    let unicode_nested = guard_fixture.nested_file_path(["nested_a", "данные_日本語.bin"]);
    assert!(is_safe_owned_target(&root_path, &unicode_nested));
    assert_eq!(
        unicode_nested.as_os_str(),
        append_raw_os_suffix(&root_path, format!("{sep}nested_a{sep}данные_日本語.bin"))
            .as_os_str()
    );
    assert_path_absent(&unicode_nested, "uncreated nested unicode path");

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        for bad in [
            "a\\",
            "a\\.",
            "a\\b",
            "C:a",
            "C:",
            "\\a",
            ".\\a",
            "\\\\?\\a",
            "\\\\?\\C:\\a",
            "\\\\.\\a",
            "\\\\server\\share",
            "\\??\\C:\\a",
        ] {
            assert!(
                !is_single_normal_component(OsStr::new(bad)),
                "expected Windows component `{bad}` to be rejected"
            );
            assert!(
                !is_safe_owned_target(&root_path, Path::new(bad)),
                "expected Windows target `{bad}` to be rejected"
            );
        }
        // Purely lexical prefix-escape vectors built from `root_path` (no OS/network paths opened).
        for prefix in ["\\\\?\\", "\\\\.\\", "\\??\\"] {
            let mut prefixed_root_child = OsString::from(prefix);
            prefixed_root_child.push(root_path.as_os_str());
            prefixed_root_child.push("\\a");
            assert!(
                !is_safe_owned_target(&root_path, Path::new(&prefixed_root_child)),
                "expected Windows prefixed root target with `{prefix}` to be rejected"
            );
        }
        for bad_raw_suffix in [
            "/a", "\\a/b", "\\a\\", "\\a\\.", "\\\\a", "//a", "/\\a", "\\/a",
        ] {
            assert!(
                !is_safe_owned_target(
                    &root_path,
                    &append_raw_os_suffix(&root_path, bad_raw_suffix)
                ),
                "expected raw suffix `{bad_raw_suffix}` to be rejected"
            );
        }

        let wide = OsString::from_wide(&[b'w' as u16, 0xD800, b'.' as u16, b'b' as u16]);
        assert!(is_single_normal_component(&wide));
        let mut wide_trailing_backslash = wide.clone();
        wide_trailing_backslash.push("\\");
        assert!(!is_single_normal_component(&wide_trailing_backslash));
        let mut wide_trailing_slash = wide.clone();
        wide_trailing_slash.push("/");
        assert!(!is_single_normal_component(&wide_trailing_slash));

        let wide_nested =
            guard_fixture.nested_file_path([OsStr::new("wide_dir"), wide.as_os_str()]);
        assert!(wide_nested.to_str().is_none());
        assert!(is_safe_owned_target(&root_path, &wide_nested));
        let mut expected_wide = root_path.as_os_str().to_os_string();
        expected_wide.push("\\wide_dir\\");
        expected_wide.push(&wide);
        assert_eq!(wide_nested.as_os_str(), expected_wide.as_os_str());
        assert!(!is_safe_owned_target(
            &root_path,
            &append_raw_os_suffix(&wide_nested, "\\")
        ));
        assert!(!is_safe_owned_target(
            &root_path,
            &append_raw_os_suffix(&wide_nested, "\\.")
        ));
        assert_path_absent(&wide_nested, "uncreated nested wide path");
    }

    // Negative controls for `assert_path_absent`: existing file/dir and embedded-NUL non-NotFound.
    let absent_pos_ctrl = guard_fixture.file_path("absent_pos_ctrl.bin");
    assert_path_absent(&absent_pos_ctrl, "absent_pos_ctrl");

    let existing_neg_ctrl = guard_fixture.file_path("existing_neg_ctrl.bin");
    assert!(write_bytes(&existing_neg_ctrl, b"exists"));
    let existing_file_panic = format_panic_payload(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_path_absent(&existing_neg_ctrl, "existing_file_neg_ctrl");
        }))
        .expect_err("assert_path_absent must panic on existing file"),
    );
    assert!(existing_file_panic.contains("existing_file_neg_ctrl"));
    assert!(existing_file_panic.contains("unexpectedly exists"));
    assert!(existing_file_panic.contains("file_type="));

    let existing_dir_panic = format_panic_payload(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_path_absent(&root_path, "existing_dir_neg_ctrl");
        }))
        .expect_err("assert_path_absent must panic on existing directory"),
    );
    assert!(existing_dir_panic.contains("existing_dir_neg_ctrl"));
    assert!(existing_dir_panic.contains("unexpectedly exists"));

    let embedded_nul_probe = root_path.join("probe\0invalid.bin");
    assert_eq!(
        fs::symlink_metadata(&embedded_nul_probe)
            .expect_err("embedded-NUL symlink_metadata must fail")
            .kind(),
        ErrorKind::InvalidInput
    );
    let nul_panic = format_panic_payload(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_path_absent(&embedded_nul_probe, "embedded_nul_neg_ctrl");
        }))
        .expect_err("assert_path_absent must panic on non-NotFound InvalidInput error"),
    );
    assert!(nul_panic.contains("embedded_nul_neg_ctrl"));
    assert!(nul_panic.contains("non-NotFound error"));
    assert!(nul_panic.contains("InvalidInput"));

    drop(guard_fixture);
    assert_path_absent(&existing_neg_ctrl, "existing_neg_ctrl after drop");
    assert_path_absent(&root_path, "escape_controls fixture root after drop");

    // Exact max depth 8 positive control (both create_nested_subdir and nested_file_path)
    // vs depth 9 rejection, verifying full cleanup after drop.
    let (d8_root, d8_dir, f8_file) = {
        let mut f = TempDirFixture::new("depth8_pos");
        let d8_dir = f.create_nested_subdir(["d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8"]);
        assert!(is_safe_owned_target(f.dir(), &d8_dir));
        assert!(!is_safe_owned_target(f.dir(), &d8_dir.join("d9")));
        assert!(is_non_symlink_dir(&fs::symlink_metadata(&d8_dir).unwrap()));

        let f8_parent = f.create_nested_subdir(["f1", "f2", "f3", "f4", "f5", "f6", "f7"]);
        assert!(is_non_symlink_dir(
            &fs::symlink_metadata(&f8_parent).unwrap()
        ));
        let f8_file = f.nested_file_path(["f1", "f2", "f3", "f4", "f5", "f6", "f7", "leaf8.bin"]);
        assert!(is_safe_owned_target(f.dir(), &f8_file));
        assert!(write_bytes(&f8_file, b"depth8-ok"));
        assert_eq!(fs::read(&f8_file).unwrap(), b"depth8-ok");
        (f.dir().to_path_buf(), d8_dir, f8_file)
    };
    assert_path_absent(&f8_file, "depth-8 nested file");
    assert_path_absent(&d8_dir, "depth-8 nested subdir");
    assert_path_absent(&d8_root, "depth-8 positive fixture root");

    // Track fixture root for every escape catch_unwind case and assert NotFound absence after unwind.
    assert_fixture_panic_and_cleanup("escape_dotdot", "single normal path component", |f| {
        let _ = f.nested_file_path(["..", "outside.bin"]);
    });
    assert_fixture_panic_and_cleanup("escape_sep", "single normal path component", |f| {
        let _ = f.nested_file_path(["a/b", "leaf.bin"]);
    });
    assert_fixture_panic_and_cleanup(
        "escape_trailing_slash",
        "single normal path component",
        |f| {
            let _ = f.file_path("a/");
        },
    );
    assert_fixture_panic_and_cleanup("escape_trailing_dot", "single normal path component", |f| {
        let _ = f.file_path("a/.");
    });
    #[cfg(windows)]
    {
        assert_fixture_panic_and_cleanup(
            "escape_win_trailing_bs",
            "single normal path component",
            |f| {
                let _ = f.file_path("a\\");
            },
        );
        assert_fixture_panic_and_cleanup(
            "escape_win_nested_bs",
            "single normal path component",
            |f| {
                let _ = f.file_path("a\\b");
            },
        );
    }
    assert_fixture_panic_and_cleanup("escape_empty", "nested relative path depth", |f| {
        let _ = f.nested_file_path(Vec::<&str>::new());
    });
    assert_fixture_panic_and_cleanup("escape_depth", "nested relative path depth", |f| {
        let _ = f.nested_file_path(["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9"]);
    });

    // Exercise subdir_path and create_nested_subdir rejection vectors + depth bounds.
    for (tag, bad) in [
        ("subdir_dotdot", ".."),
        ("subdir_cur_rel", "./a"),
        ("subdir_rooted", "/a"),
        ("subdir_sep", "a/b"),
    ] {
        assert_fixture_panic_and_cleanup(tag, "single normal path component", |f| {
            let _ = f.subdir_path(bad);
        });
        let nested_tag = format!("nested_{tag}");
        assert_fixture_panic_and_cleanup(&nested_tag, "single normal path component", |f| {
            let _ = f.create_nested_subdir(["safe_prefix", bad]);
        });
    }
    assert_fixture_panic_and_cleanup("escape_subdir_empty", "nested relative subdir depth", |f| {
        let _ = f.create_nested_subdir(Vec::<&str>::new());
    });
    assert_fixture_panic_and_cleanup(
        "escape_subdir_depth9",
        "nested relative subdir depth",
        |f| {
            let _ = f.create_nested_subdir(["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9"]);
        },
    );
    #[cfg(windows)]
    for (tag, bad) in [
        ("win_drive_rel", "C:a"),
        ("win_drive_only", "C:"),
        ("win_rooted_bs", "\\a"),
        ("win_cur_bs", ".\\a"),
        ("win_verbatim", "\\\\?\\a"),
        ("win_verbatim_disk", "\\\\?\\C:\\a"),
        ("win_device_ns", "\\\\.\\a"),
        ("win_unc", "\\\\server\\share"),
        ("win_nt_obj", "\\??\\C:\\a"),
    ] {
        // Purely lexical component guard panics inside `assert_single_normal_component`
        // before any path join or filesystem/network access.
        assert_fixture_panic_and_cleanup(tag, "single normal path component", |f| {
            let _ = f.subdir_path(bad);
        });
        let nested_tag = format!("nested_{tag}");
        assert_fixture_panic_and_cleanup(&nested_tag, "single normal path component", |f| {
            let _ = f.create_nested_subdir(["safe_prefix", bad]);
        });
        let file_tag = format!("file_{tag}");
        assert_fixture_panic_and_cleanup(&file_tag, "single normal path component", |f| {
            let _ = f.file_path(bad);
        });
        let nested_file_tag = format!("nested_file_{tag}");
        assert_fixture_panic_and_cleanup(&nested_file_tag, "single normal path component", |f| {
            let _ = f.nested_file_path(["safe_prefix", bad]);
        });
    }

    // Existing non-directory file at a nested subdir component (depth 1) must be rejected cleanly
    // without tracking it as an owned directory, and Drop still removes the file and root.
    let mut collision_paths: Option<(PathBuf, PathBuf)> = None;
    let collision_unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut f = TempDirFixture::new("nested_file_collision");
        let blocker = f.file_path("not_a_dir");
        assert!(write_bytes(&blocker, b"file-blocker"));
        collision_paths = Some((f.dir().to_path_buf(), blocker));
        let _ = f.create_nested_subdir(["not_a_dir", "child"]);
    }));
    let collision_msg =
        format_panic_payload(collision_unwind.expect_err("depth-1 file collision must panic"));
    assert!(collision_msg.contains("is not a real directory"));
    assert!(
        collision_msg.contains("not_a_dir"),
        "depth-1 collision panic must name the blocker `not_a_dir`, got: {collision_msg}"
    );
    let (collision_root, collision_file) =
        collision_paths.expect("collision paths recorded before panic");
    assert_path_absent(&collision_file, "file blocking nested subdir creation");
    assert_path_absent(
        &collision_root,
        "fixture root after nested subdir collision",
    );

    // Depth-2 regular-file collision after a valid owned parent reuses the parent,
    // rejects the non-directory depth-2 component, and cleans up file, parent, and root.
    let mut d2_paths: Option<(PathBuf, PathBuf, PathBuf)> = None;
    let d2_unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut f = TempDirFixture::new("nested_d2_collision");
        let parent = f.subdir_path("valid_parent");
        let blocker = f.nested_file_path(["valid_parent", "not_a_dir_d2"]);
        assert!(write_bytes(&blocker, b"d2-file-blocker"));
        d2_paths = Some((f.dir().to_path_buf(), parent, blocker));
        let _ = f.create_nested_subdir(["valid_parent", "not_a_dir_d2", "grandchild"]);
    }));
    let d2_msg = format_panic_payload(d2_unwind.expect_err("depth-2 file collision must panic"));
    assert!(d2_msg.contains("is not a real directory"));
    assert!(
        d2_msg.contains("not_a_dir_d2"),
        "depth-2 collision panic must name the depth-2 blocker `not_a_dir_d2`, got: {d2_msg}"
    );
    let (d2_root, d2_parent, d2_file) =
        d2_paths.expect("depth-2 collision paths recorded before panic");
    assert_path_absent(&d2_file, "depth-2 file blocking nested subdir creation");
    assert_path_absent(&d2_parent, "depth-2 valid parent after collision unwind");
    assert_path_absent(&d2_root, "fixture root after depth-2 collision unwind");
}
