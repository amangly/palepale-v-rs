//! Mounting the EFI System Partition and staging the boot on it.
//!
//! The ESP is mounted through `mountvol` on a free drive letter, which needs
//! the administrator console the firmware variables already needed. The
//! Windows boot manager is backed up before anything replaces it, and put
//! back if anything goes wrong after that, so a failed staging leaves a
//! machine that still boots. Copies keep everything about the file they copy:
//! `std::fs::copy` keeps the attributes, and the three timestamps are read
//! off the source and set on the target to be sure.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;

use windows_sys::Win32::Foundation::{FILETIME, GetLastError};
use windows_sys::Win32::Storage::FileSystem::{GetFileTime, GetLogicalDrives, SetFileTime};

use crate::error::{Error, Result};

/// The name this tool is driven through.
const MOUNTVOL: &str = "mountvol";

/// The Windows boot manager, by name: the boot directory is where every path
/// through [`Esp::boot`] already leads.
const BOOT_MANAGER: &str = "bootmgfw.efi";

/// File name in the root of the ESP where the MOK DER certificate is staged
/// when OS-runtime `MokNew`/`MokAuth` writes fail with `ERROR_WRITE_PROTECT`.
/// `ib-loader` wipes `\ib-mok.der` on Boot 2.
pub const MOK_DER_FILE_NAME: &str = "ib-mok.der";

/// The mounted EFI System Partition.
pub struct Esp {
    /// The drive letter the ESP was mounted on.
    letter: char,
}

/// Mounts the ESP on a free drive letter.
///
/// # Errors
///
/// Fails if no drive letter is free, or `mountvol` refuses.
pub fn mount() -> Result<Esp> {
    let Some(letter) = free_letter() else {
        return Err(Error::NoEsp);
    };

    let mounted = Command::new(MOUNTVOL)
        .arg(format!("{letter}:"))
        .arg("/S")
        .status()
        .map_err(|source| Error::Command {
            program: MOUNTVOL,
            code: source.raw_os_error(),
        })?;

    if !mounted.success() {
        return Err(Error::Command {
            program: MOUNTVOL,
            code: mounted.code(),
        });
    }

    Ok(Esp { letter })
}

impl Esp {
    /// The drive letter the ESP is mounted on.
    pub fn letter(&self) -> char {
        self.letter
    }

    /// Stages the one-shot boot: the dump (unless `config.is_lite()`), the
    /// payload, the loader's configuration (and optional `\ib-mok.der` fallback
    /// certificate) in the root, the boot manager backed up, and the shim chain
    /// in its place.
    ///
    /// # Errors
    ///
    /// Fails if any copy fails; after the backup, the boot manager is put
    /// back before the failure is reported.
    pub fn deploy(
        &self,
        payload: &Path,
        signed: &[u8],
        config: ib_config::Config,
        mok_fallback_der: Option<&[u8]>,
    ) -> Result<()> {
        let root = PathBuf::from(format!("{}:\\", self.letter));
        stage_root_files_in(
            &root,
            Path::new(ib_tcglog::FILE_NAME),
            payload,
            config,
            mok_fallback_der,
        )?;

        let backup = self.backup()?;

        if let Err(error) = self.install(signed) {
            // The restore failing is the louder problem: the machine may not
            // boot. What the restore failed with is beside that point.
            return match copy(&backup, &self.boot(BOOT_MANAGER)) {
                Ok(()) => Err(error),
                Err(_) => Err(Error::Restore {
                    source: Box::new(error),
                }),
            };
        }

        Ok(())
    }

    /// Copies the Windows boot manager to the ESP root, keeping everything
    /// about it.
    ///
    /// # Errors
    ///
    /// Fails if the boot manager is not there, or the copy fails.
    fn backup(&self) -> Result<PathBuf> {
        let from = self.boot(BOOT_MANAGER);
        if !from.exists() {
            return Err(Error::NoBootManager);
        }

        let to = self.root("ib-bootmgfw.efi");
        copy(&from, &to)?;
        Ok(to)
    }

    /// Puts the shim chain where the boot manager was.
    ///
    /// # Errors
    ///
    /// Fails if any of the three files cannot be written.
    fn install(&self, signed: &[u8]) -> Result<()> {
        copy(Path::new("shimx64.efi"), &self.boot(BOOT_MANAGER))?;
        copy(Path::new("mmx64.efi"), &self.boot("mmx64.efi"))?;
        write(&self.boot("grubx64.efi"), signed)
    }

    /// A path in the root of the ESP.
    fn root(&self, name: &str) -> PathBuf {
        Path::new(&format!("{}:\\", self.letter)).join(name)
    }

    /// A path under the Windows boot directory of the ESP.
    fn boot(&self, name: &str) -> PathBuf {
        self.root(r"EFI\Microsoft\Boot").join(name)
    }
}

/// Finds a drive letter nothing is mounted on, looking from `D` upward.
fn free_letter() -> Option<char> {
    // SAFETY: the call takes no pointers and returns a bitmask.
    let mounted = unsafe { GetLogicalDrives() };

    ('D'..='Z').find(|letter| (mounted & (1 << (*letter as u32 - 'A' as u32))) == 0)
}

/// Copies a file, keeping its attributes and all three of its timestamps.
///
/// # Errors
///
/// Fails if the copy fails, or the timestamps cannot be read or set.
fn copy(from: &Path, to: &Path) -> Result<()> {
    std::fs::copy(from, to).map_err(|source| Error::Write {
        path: to.to_path_buf(),
        source,
    })?;

    let source = File::open(from).map_err(|source| Error::Read {
        path: from.to_path_buf(),
        source,
    })?;

    let mut creation = zeroed_filetime();
    let mut access = zeroed_filetime();
    let mut modified = zeroed_filetime();

    // SAFETY: the handle is a live file handle the call only reads, and the
    // three timestamps are live slots the call fills.
    if unsafe {
        GetFileTime(
            source.as_raw_handle(),
            &raw mut creation,
            &raw mut access,
            &raw mut modified,
        )
    } == 0
    {
        return Err(Error::Read {
            path: from.to_path_buf(),
            // SAFETY: the call only reads the calling thread's last error.
            source: io::Error::from_raw_os_error(unsafe { GetLastError() }.cast_signed()),
        });
    }

    let target = OpenOptions::new()
        .write(true)
        .open(to)
        .map_err(|source| Error::Write {
            path: to.to_path_buf(),
            source,
        })?;

    // SAFETY: the handle is a live file handle the call only writes through,
    // and the three timestamps have been filled by the read above.
    if unsafe {
        SetFileTime(
            target.as_raw_handle(),
            &raw const creation,
            &raw const access,
            &raw const modified,
        )
    } == 0
    {
        return Err(Error::Write {
            path: to.to_path_buf(),
            // SAFETY: the call only reads the calling thread's last error.
            source: io::Error::from_raw_os_error(unsafe { GetLastError() }.cast_signed()),
        });
    }

    Ok(())
}

/// Writes a file, keeping nothing about what was there.
///
/// # Errors
///
/// Fails if the file cannot be written.
fn write(to: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(to, bytes).map_err(|source| Error::Write {
        path: to.to_path_buf(),
        source,
    })
}

/// Stages the root-directory ESP files (`ib-load.efi`, `ib-config.bin`,
/// optional `ib-mok.der`, and `tcglog.ib` only when `!config.is_lite()`).
///
/// # Errors
///
/// Fails if copying or writing any required root artifact fails.
pub(crate) fn stage_root_files_in(
    root: &Path,
    tcglog_src: &Path,
    payload: &Path,
    config: ib_config::Config,
    mok_fallback_der: Option<&[u8]>,
) -> Result<()> {
    if !config.is_lite() {
        copy(tcglog_src, &root.join(ib_tcglog::FILE_NAME))?;
    }
    copy(payload, &root.join("ib-load.efi"))?;
    write(&root.join(ib_config::FILE_NAME), &config.to_bytes())?;
    stage_mok_fallback_in(root, mok_fallback_der)?;
    Ok(())
}

/// Stages the fallback MOK DER certificate at `<root>\ib-mok.der` when
/// `mok_fallback_der` is `Some`.
///
/// # Errors
///
/// Fails if writing `<root>\ib-mok.der` fails.
fn stage_mok_fallback_in(root: &Path, mok_fallback_der: Option<&[u8]>) -> Result<()> {
    if let Some(der) = mok_fallback_der {
        write(&root.join(MOK_DER_FILE_NAME), der)?;
    }
    Ok(())
}

/// A zeroed `FILETIME`, for the slots a read fills.
fn zeroed_filetime() -> FILETIME {
    FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{MOK_DER_FILE_NAME, stage_mok_fallback_in, stage_root_files_in};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn mok_fallback_stages_exact_ib_mok_der_and_skips_when_none() {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ib_install_esp_test_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        assert_eq!(MOK_DER_FILE_NAME, "ib-mok.der");
        stage_mok_fallback_in(&dir, None).expect("None should be a no-op");
        assert!(!dir.join(MOK_DER_FILE_NAME).exists());

        let der = b"\x30\x82\x01\x00mock-der-cert";
        stage_mok_fallback_in(&dir, Some(der)).expect("Some should write ib-mok.der");
        let written = fs::read(dir.join(MOK_DER_FILE_NAME)).expect("read staged ib-mok.der");
        assert_eq!(written, der);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lite_root_staging_skips_tcglog_and_writes_sentinel_config() {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("ib_install_lite_esp_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let esp_root = base.join("esp");
        fs::create_dir_all(&src).expect("create src dir");
        fs::create_dir_all(&esp_root).expect("create esp dir");

        let payload = src.join("payload.efi");
        fs::write(&payload, b"payload-efi-bytes").expect("write payload");
        let missing_tcglog = src.join(ib_tcglog::FILE_NAME);
        let lite_cfg = ib_config::Config::new(ib_config::LITE_PROFILE_SENTINEL);
        let fallback_der = b"mock-der";

        stage_root_files_in(&esp_root, &missing_tcglog, &payload, lite_cfg, Some(fallback_der))
            .expect("lite staging must succeed without tcglog.ib");

        assert!(!esp_root.join(ib_tcglog::FILE_NAME).exists());
        assert_eq!(
            fs::read(esp_root.join("ib-load.efi")).expect("read ib-load.efi"),
            b"payload-efi-bytes"
        );
        let staged_cfg_bytes =
            fs::read(esp_root.join(ib_config::FILE_NAME)).expect("read ib-config.bin");
        let parsed = ib_config::Config::parse(&staged_cfg_bytes).expect("parse ib-config.bin");
        assert!(parsed.is_lite());
        assert_eq!(
            fs::read(esp_root.join(MOK_DER_FILE_NAME)).expect("read ib-mok.der"),
            fallback_der
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn normal_root_staging_requires_and_copies_tcglog() {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("ib_install_norm_esp_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let esp_root = base.join("esp");
        fs::create_dir_all(&src).expect("create src dir");
        fs::create_dir_all(&esp_root).expect("create esp dir");

        let payload = src.join("payload.efi");
        fs::write(&payload, b"payload-efi-bytes").expect("write payload");
        let tcglog = src.join(ib_tcglog::FILE_NAME);
        let normal_cfg = ib_config::Config::new(0x1b);

        stage_root_files_in(&esp_root, &tcglog, &payload, normal_cfg, None)
            .expect_err("normal staging must fail when tcglog.ib is absent");

        fs::write(&tcglog, b"tcg-log-bytes").expect("write tcglog");
        stage_root_files_in(&esp_root, &tcglog, &payload, normal_cfg, None)
            .expect("normal staging must succeed with tcglog.ib");
        assert_eq!(
            fs::read(esp_root.join(ib_tcglog::FILE_NAME)).expect("read staged tcglog"),
            b"tcg-log-bytes"
        );
        let staged_cfg = ib_config::Config::parse(
            &fs::read(esp_root.join(ib_config::FILE_NAME)).expect("read ib-config.bin"),
        )
        .expect("parse ib-config.bin");
        assert!(!staged_cfg.is_lite());
        assert_eq!(staged_cfg.tcg_spec_offset(), 0x1b);

        let _ = fs::remove_dir_all(&base);
    }
}
