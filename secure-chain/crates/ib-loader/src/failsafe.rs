//! One-shot TCG flip marker and anti-boot-loop fail-safe recovery.
//!
//! Guards the Boot-1 `Setup` TCG 2.0 -> TCG 1.2 transition so `ib-loader` can
//! never loop across cold resets when firmware reverts `Setup` on POST, and
//! can never return control to `shim` while `shim` is still installed as
//! `\EFI\Microsoft\Boot\bootmgfw.efi`.
//!
//! All UEFI boot/runtime and volume operations are abstracted behind
//! [`BootGatePlatform`] so the exact production decision logic and recovery
//! ordering are host-testable without firmware or a VM.

use core::time::Duration;

/// One-shot marker written and flushed to the ESP root before flipping
/// `Setup` from TCG 2.0 to TCG 1.2 and issuing a cold reset.
///
/// The host side agrees on this exact path.
pub const FLIP_MARKER: &str = r"\ib-flip.flg";

/// Non-empty payload written into [`FLIP_MARKER`] so FAT32 allocates and
/// flushes a real file cluster alongside the directory entry.
pub const FLIP_MARKER_BYTES: &[u8] = b"1";

/// Optional staged hypervisor attachment image in the ESP root.
pub const HVA_IMAGE_NAME: &str = r"\ib-hva.dll";

/// Optional staged MOK DER certificate in the ESP root.
pub const MOK_CERT_NAME: &str = r"\ib-mok.der";

/// Persistent boot-trace log in the ESP root.
///
/// Explicitly excluded from [`FAILSAFE_WIPE_PATHS`], Boot-2 staged wipes, and
/// lite staged wipes so diagnostics survive cold resets and fail-safe recovery.
pub const BOOT_LOG: &str = r"\ib-boot.log";

/// The byte the TPM UEFI spec version setting holds for TCG 1.2.
pub const TCG_1_2: u8 = 1;

/// The byte the TPM UEFI spec version setting holds for TCG 2.0.
pub const TCG_2_0: u8 = 2;

/// How long fail-safe recovery stalls after printing diagnostics so the user
/// can read why Windows recovery boot was triggered.
pub const RECOVERY_STALL: Duration = Duration::from_secs(5);

/// Staged ESP files wiped (best-effort, if present) during fail-safe recovery
/// strictly after `\ib-bootmgfw.efi` has been restored to
/// `\EFI\Microsoft\Boot\bootmgfw.efi`.
pub const FAILSAFE_WIPE_PATHS: [&str; 9] = [
    r"\ib-load.efi",
    r"\tcglog.ib",
    r"\ib-bootmgfw.efi",
    r"\EFI\Microsoft\Boot\mmx64.efi",
    r"\EFI\Microsoft\Boot\grubx64.efi",
    r"\ib-config.bin",
    FLIP_MARKER,
    HVA_IMAGE_NAME,
    MOK_CERT_NAME,
];

const _: () = {
    const fn str_eq(a: &str, b: &str) -> bool {
        let a = a.as_bytes();
        let b = b.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    let mut i = 0;
    while i < FAILSAFE_WIPE_PATHS.len() {
        assert!(!str_eq(FAILSAFE_WIPE_PATHS[i], BOOT_LOG));
        i += 1;
    }
    assert!(!str_eq(FLIP_MARKER, BOOT_LOG));
    assert!(!str_eq(HVA_IMAGE_NAME, BOOT_LOG));
    assert!(!str_eq(MOK_CERT_NAME, BOOT_LOG));
};

/// Outcome of wiping an optional file on the boot volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WipeOutcome {
    /// The file was present and has been overwritten, flushed, and deleted.
    Wiped,
    /// The file was not present on the boot volume.
    NotPresent,
}

/// Outcome of the Boot-1 / Boot-2 gate in [`ensure_tcg_1_2_or_recover`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootGateOutcome {
    /// `Setup[offset]` is already TCG 1.2: proceed with the normal Boot-2 flow.
    ContinueBoot2,
    /// `Setup[offset]` was flipped to TCG 1.2 after creating and flushing
    /// [`FLIP_MARKER`], and a cold reset was requested.
    ResetIssued,
    /// The Boot-1 flip failed and fail-safe recovery restored `bootmgfw.efi`,
    /// wiped staged files, cleared MOK/SBAT residue without touching `Setup`,
    /// stalled, and chainloaded `bootmgfw.efi`.
    RecoveredAndBooted,
}

/// Injectable platform seam for the Boot-1 flip guard, fail-safe recovery, and
/// Boot-2 staged-file cleanup.
pub trait BootGatePlatform {
    /// Platform error type propagated by the boot gate.
    type Error;

    /// Owned firmware `Setup` variable payload (alongside any firmware
    /// metadata such as variable attributes) returned by [`Self::read_setup`]
    /// and written back by [`Self::write_setup`].
    type SetupVar: AsRef<[u8]> + AsMut<[u8]>;

    /// Reads the firmware `Setup` variable.
    ///
    /// # Errors
    ///
    /// Fails if `Setup` does not exist or firmware refuses the read.
    fn read_setup(&mut self) -> Result<Self::SetupVar, Self::Error>;

    /// Writes `setup` back to NVRAM.
    ///
    /// # Errors
    ///
    /// Fails if firmware rejects or write-protects `Setup`.
    fn write_setup(&mut self, setup: &Self::SetupVar) -> Result<(), Self::Error>;

    /// Reports whether `path` currently exists as a regular file on the ESP.
    ///
    /// # Errors
    ///
    /// Fails if the lookup encounters a volume error or a non-file entry.
    fn file_exists(&mut self, path: &'static str) -> Result<bool, Self::Error>;

    /// Creates `path` on the ESP, writes `bytes`, and flushes it to storage.
    ///
    /// # Errors
    ///
    /// Fails if creation, write, or flush fails.
    fn create_flushed(&mut self, path: &'static str, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Overwrites with zeros, flushes, and deletes a required staged file.
    ///
    /// # Errors
    ///
    /// Fails if the file is absent or cannot be wiped.
    fn wipe_required(&mut self, path: &'static str) -> Result<(), Self::Error>;

    /// Overwrites with zeros, flushes, and deletes `path` if it exists,
    /// returning [`WipeOutcome::NotPresent`] if absent.
    ///
    /// # Errors
    ///
    /// Fails if the file exists but cannot be wiped or deleted.
    fn wipe_optional(&mut self, path: &'static str) -> Result<WipeOutcome, Self::Error>;

    /// Restores `\ib-bootmgfw.efi` -> `\EFI\Microsoft\Boot\bootmgfw.efi`.
    ///
    /// # Errors
    ///
    /// Fails if the backup is missing or cannot replace the shim.
    fn restore_bootmgfw(&mut self) -> Result<(), Self::Error>;

    /// Best-effort clears MOK/SBAT/SSP NVRAM residue without touching `Setup`.
    fn clear_mok_sbat_residue(&mut self);

    /// Stalls execution for `duration` so console messages remain readable.
    fn stall(&mut self, duration: Duration);

    /// Chainloads the restored Windows boot manager.
    ///
    /// # Errors
    ///
    /// Fails if the restored boot manager cannot be loaded or returns instead
    /// of booting Windows.
    fn start_bootmgfw(&mut self) -> Result<(), Self::Error>;

    /// Issues a cold platform reset.
    ///
    /// On UEFI hardware this never returns.
    fn reset_cold(&mut self);

    /// Constructs the error for a `Setup` variable shorter than `offset + 1`.
    fn err_setup_too_small(&self, len: usize, offset: usize) -> Self::Error;

    /// Constructs the error for an unrecognized `Setup[offset]` byte.
    fn err_unexpected_tcg_spec(&self, value: u8) -> Self::Error;

    /// Constructs the error when [`FLIP_MARKER`] already exists while
    /// `Setup[offset]` is still [`TCG_2_0`].
    fn err_flip_did_not_persist(&self) -> Self::Error;

    /// Logs that `Setup[offset]` is already TCG 1.2 (Boot-2).
    fn log_already_tcg_1_2(&mut self);

    /// Logs that `Setup[offset]` was flipped to TCG 1.2 and a cold reset is
    /// being issued (Boot-1).
    fn log_flipping_and_resetting(&mut self);

    /// Logs step (a) of fail-safe recovery with the exact failure reason.
    fn log_recovery_reason(&mut self, context: &'static str, error: &Self::Error);

    /// Re-prints a one-line summary of the recovery reason immediately before
    /// the step (e) stall so step (d)'s console output cannot scroll it off an
    /// 80x25 screen.
    fn log_recovery_summary(&mut self, context: &'static str, error: &Self::Error);

    /// Logs that restoring `\ib-bootmgfw.efi` itself failed during recovery.
    fn log_restore_failed(&mut self, error: &Self::Error);

    /// Logs a non-fatal wipe error encountered during step (c) of recovery.
    fn log_wipe_failed(&mut self, path: &'static str, error: &Self::Error);
}

/// Checks `Setup[offset]` and, when it is still [`TCG_2_0`], performs a
/// one-shot flip to [`TCG_1_2`] guarded by [`FLIP_MARKER`] followed by a cold
/// reset.
///
/// If [`FLIP_MARKER`] already exists while `Setup[offset]` is [`TCG_2_0`], the
/// previous flip did not persist across reset: `Setup` is NOT written again
/// and no reset is issued.
///
/// # Errors
///
/// Fails if `Setup` cannot be read or written, is too small for `offset`,
/// holds a byte other than [`TCG_1_2`] or [`TCG_2_0`], [`FLIP_MARKER`] is
/// already present, or checking/creating/flushing [`FLIP_MARKER`] fails.
pub fn ensure_tcg_1_2<P: BootGatePlatform>(
    platform: &mut P,
    offset: usize,
) -> Result<BootGateOutcome, P::Error> {
    let mut setup = platform.read_setup()?;
    let len = setup.as_ref().len();

    if len <= offset {
        return Err(platform.err_setup_too_small(len, offset));
    }

    match setup.as_ref()[offset] {
        TCG_1_2 => {
            platform.log_already_tcg_1_2();
            Ok(BootGateOutcome::ContinueBoot2)
        }
        TCG_2_0 => {
            if platform.file_exists(FLIP_MARKER)? {
                return Err(platform.err_flip_did_not_persist());
            }

            platform.create_flushed(FLIP_MARKER, FLIP_MARKER_BYTES)?;
            setup.as_mut()[offset] = TCG_1_2;
            platform.write_setup(&setup)?;

            platform.log_flipping_and_resetting();
            platform.reset_cold();
            Ok(BootGateOutcome::ResetIssued)
        }
        other => Err(platform.err_unexpected_tcg_spec(other)),
    }
}

/// Runs [`ensure_tcg_1_2`] and routes any error into [`recover`] so a Boot-1
/// failure never returns to `shim` while `shim` is still installed as
/// `\EFI\Microsoft\Boot\bootmgfw.efi`.
///
/// # Errors
///
/// Returns an error only if [`recover`] itself fails to restore the Windows
/// boot manager backup or if starting the restored boot manager fails.
pub fn ensure_tcg_1_2_or_recover<P: BootGatePlatform>(
    platform: &mut P,
    offset: usize,
) -> Result<BootGateOutcome, P::Error> {
    match ensure_tcg_1_2(platform, offset) {
        Ok(outcome) => Ok(outcome),
        Err(error) => recover(platform, "Setup flip failed", &error),
    }
}

/// Anti-boot-loop fail-safe recovery.
///
/// Executes in strict order:
/// 1. (a) Print the exact reason to the console.
/// 2. (b) Restore `\ib-bootmgfw.efi` -> `\EFI\Microsoft\Boot\bootmgfw.efi`
///    strictly before wiping any staged ESP files.
/// 3. (c) Best-effort wipe all staged ESP files in [`FAILSAFE_WIPE_PATHS`].
/// 4. (d) Best-effort wipe MOK/SBAT/SSP NVRAM residue without touching
///    `Setup`.
/// 5. (e) Re-print a one-line summary of the recovery reason (so step (d)'s
///    console output cannot scroll it off an 80x25 screen) and stall for
///    [`RECOVERY_STALL`] (~5 seconds) so the reason is readable.
/// 6. (f) Chainload the genuine restored Windows boot manager.
///
/// # Errors
///
/// Only if step (b) fails (for example, `\ib-bootmgfw.efi` backup is missing
/// or unreadable) may recovery abort early and return an error — in that case
/// staged files are left intact and `bootmgfw.efi` (still `shim`) is NOT
/// chainloaded. Also returns an error if step (f) fails to start or returns
/// from the restored boot manager after restoration and cleanup have already
/// completed.
pub fn recover<P: BootGatePlatform>(
    platform: &mut P,
    context: &'static str,
    reason: &P::Error,
) -> Result<BootGateOutcome, P::Error> {
    // (a) Print the exact reason to the console.
    platform.log_recovery_reason(context, reason);

    // (b) Restore \ib-bootmgfw.efi -> \EFI\Microsoft\Boot\bootmgfw.efi FIRST.
    if let Err(restore_error) = platform.restore_bootmgfw() {
        platform.log_restore_failed(&restore_error);
        return Err(restore_error);
    }

    // (c) Best-effort wipe staged ESP files (including optional artifacts).
    for path in FAILSAFE_WIPE_PATHS {
        if let Err(wipe_error) = platform.wipe_optional(path) {
            platform.log_wipe_failed(path, &wipe_error);
        }
    }

    // (d) Best-effort wipe MOK/SBAT NVRAM residue WITHOUT touching Setup.
    platform.clear_mok_sbat_residue();

    // (e) Re-print a 1-line summary after step (d)'s console output, then
    // stall ~5 seconds so the user can read the diagnostic on an 80x25 screen.
    platform.log_recovery_summary(context, reason);
    platform.stall(RECOVERY_STALL);

    // (f) Chainload the genuine restored Windows boot manager.
    platform.start_bootmgfw()?;
    Ok(BootGateOutcome::RecoveredAndBooted)
}

/// Wipes the required Boot-2 staged artifacts and removes [`FLIP_MARKER`] if
/// present.
///
/// # Errors
///
/// Fails if any required staged artifact is absent or cannot be wiped, or if
/// wiping a present [`FLIP_MARKER`] fails with a volume error.
pub fn wipe_boot2_staged<P: BootGatePlatform>(
    platform: &mut P,
    required_paths: &[&'static str],
) -> Result<(), P::Error> {
    for &path in required_paths {
        platform.wipe_required(path)?;
    }

    platform.wipe_optional(FLIP_MARKER)?;
    Ok(())
}

/// Wipes the required lite-profile staged artifacts and optionally removes
/// [`FLIP_MARKER`], [`MOK_CERT_NAME`], and `optional_paths` if present.
///
/// Leaves [`HVA_IMAGE_NAME`] intact for the staged payload to consume and
/// self-wipe, and never touches `Setup`.
///
/// # Errors
///
/// Fails if any required staged artifact is absent or cannot be wiped, or if
/// wiping a present optional artifact fails with a volume error.
pub fn wipe_lite_staged<P: BootGatePlatform>(
    platform: &mut P,
    required_paths: &[&'static str],
    optional_paths: &[&'static str],
) -> Result<(), P::Error> {
    wipe_boot2_staged(platform, required_paths)?;
    platform.wipe_optional(MOK_CERT_NAME)?;
    for &path in optional_paths {
        platform.wipe_optional(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    const BOOTMGFW_PATH: &str = r"\EFI\Microsoft\Boot\bootmgfw.efi";
    const BACKUP_PATH: &str = r"\ib-bootmgfw.efi";
    const GENUINE_BOOTMGFW: &[u8] = b"genuine-windows-bootmgfw";
    const SHIM_BOOTMGFW: &[u8] = b"shim-installed-as-bootmgfw";

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum MockError {
        NoSetupVariable,
        SetupTooSmall { len: usize, offset: usize },
        UnexpectedTcgSpec(u8),
        ProtectedVariables,
        FlipDidNotPersist,
        MissingArtifact(&'static str),
        MarkerExistsIo,
        MarkerCreateIo,
        WipeIo(&'static str),
        StartBootmgfwFailed,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Event {
        ReadSetup,
        WriteSetup(Vec<u8>),
        FileExists(&'static str, bool),
        CreateFlushed(&'static str, Vec<u8>),
        WipeRequired(&'static str),
        WipeOptional(&'static str, WipeOutcome),
        RestoreBootmgfw,
        ClearMokSbatResidue,
        Stall(Duration),
        StartBootmgfw,
        ResetCold,
        LogAlreadyTcg12,
        LogFlippingAndResetting,
        LogRecoveryReason(&'static str, MockError),
        LogRecoverySummary(&'static str, MockError),
        LogRestoreFailed(MockError),
        LogWipeFailed(&'static str, MockError),
    }

    struct MockPlatform {
        setup: Option<Vec<u8>>,
        files: BTreeMap<&'static str, Vec<u8>>,
        mok_sbat_present: bool,
        fail_write_setup: bool,
        fail_marker_exists: bool,
        fail_marker_create: bool,
        fail_wipe_paths: BTreeSet<&'static str>,
        fail_start_bootmgfw: bool,
        events: Vec<Event>,
    }

    impl MockPlatform {
        fn staged_with_setup(setup: Option<Vec<u8>>, include_marker: bool) -> Self {
            let mut files = BTreeMap::new();
            files.insert(BOOTMGFW_PATH, SHIM_BOOTMGFW.to_vec());
            files.insert(BACKUP_PATH, GENUINE_BOOTMGFW.to_vec());
            files.insert(r"\ib-load.efi", b"payload".to_vec());
            files.insert(r"\tcglog.ib", b"dump".to_vec());
            files.insert(r"\EFI\Microsoft\Boot\mmx64.efi", b"mm".to_vec());
            files.insert(r"\EFI\Microsoft\Boot\grubx64.efi", b"ib-loader".to_vec());
            files.insert(r"\ib-config.bin", b"cfg".to_vec());
            files.insert(HVA_IMAGE_NAME, b"hva".to_vec());
            files.insert(MOK_CERT_NAME, b"mok".to_vec());
            if include_marker {
                files.insert(FLIP_MARKER, FLIP_MARKER_BYTES.to_vec());
            }

            Self {
                setup,
                files,
                mok_sbat_present: true,
                fail_write_setup: false,
                fail_marker_exists: false,
                fail_marker_create: false,
                fail_wipe_paths: BTreeSet::new(),
                fail_start_bootmgfw: false,
                events: Vec::new(),
            }
        }
    }

    impl BootGatePlatform for MockPlatform {
        type Error = MockError;
        type SetupVar = Vec<u8>;

        fn read_setup(&mut self) -> Result<Self::SetupVar, Self::Error> {
            self.events.push(Event::ReadSetup);
            self.setup.clone().ok_or(MockError::NoSetupVariable)
        }

        fn write_setup(&mut self, setup: &Self::SetupVar) -> Result<(), Self::Error> {
            if self.fail_write_setup {
                return Err(MockError::ProtectedVariables);
            }
            self.setup = Some(setup.clone());
            self.events.push(Event::WriteSetup(setup.clone()));
            Ok(())
        }

        fn file_exists(&mut self, path: &'static str) -> Result<bool, Self::Error> {
            if self.fail_marker_exists && path == FLIP_MARKER {
                return Err(MockError::MarkerExistsIo);
            }
            let exists = self.files.contains_key(path);
            self.events.push(Event::FileExists(path, exists));
            Ok(exists)
        }

        fn create_flushed(&mut self, path: &'static str, bytes: &[u8]) -> Result<(), Self::Error> {
            if self.fail_marker_create && path == FLIP_MARKER {
                return Err(MockError::MarkerCreateIo);
            }
            self.files.insert(path, bytes.to_vec());
            self.events.push(Event::CreateFlushed(path, bytes.to_vec()));
            Ok(())
        }

        fn wipe_required(&mut self, path: &'static str) -> Result<(), Self::Error> {
            if self.fail_wipe_paths.contains(path) {
                return Err(MockError::WipeIo(path));
            }
            if self.files.remove(path).is_none() {
                return Err(MockError::MissingArtifact(path));
            }
            self.events.push(Event::WipeRequired(path));
            Ok(())
        }

        fn wipe_optional(&mut self, path: &'static str) -> Result<WipeOutcome, Self::Error> {
            if self.fail_wipe_paths.contains(path) {
                return Err(MockError::WipeIo(path));
            }
            let outcome = if self.files.remove(path).is_some() {
                WipeOutcome::Wiped
            } else {
                WipeOutcome::NotPresent
            };
            self.events.push(Event::WipeOptional(path, outcome));
            Ok(outcome)
        }

        fn restore_bootmgfw(&mut self) -> Result<(), Self::Error> {
            let Some(backup) = self.files.get(BACKUP_PATH).cloned() else {
                return Err(MockError::MissingArtifact(BACKUP_PATH));
            };
            self.files.insert(BOOTMGFW_PATH, backup);
            self.events.push(Event::RestoreBootmgfw);
            Ok(())
        }

        fn clear_mok_sbat_residue(&mut self) {
            self.mok_sbat_present = false;
            self.events.push(Event::ClearMokSbatResidue);
        }

        fn stall(&mut self, duration: Duration) {
            self.events.push(Event::Stall(duration));
        }

        fn start_bootmgfw(&mut self) -> Result<(), Self::Error> {
            // Invariant check: start_bootmgfw must NEVER be invoked while shim
            // is still installed as bootmgfw.efi.
            assert_eq!(
                self.files.get(BOOTMGFW_PATH).map(Vec::as_slice),
                Some(GENUINE_BOOTMGFW),
                "start_bootmgfw invoked without genuine bootmgfw.efi in place"
            );
            self.events.push(Event::StartBootmgfw);
            if self.fail_start_bootmgfw {
                return Err(MockError::StartBootmgfwFailed);
            }
            Ok(())
        }

        fn reset_cold(&mut self) {
            self.events.push(Event::ResetCold);
        }

        fn err_setup_too_small(&self, len: usize, offset: usize) -> Self::Error {
            MockError::SetupTooSmall { len, offset }
        }

        fn err_unexpected_tcg_spec(&self, value: u8) -> Self::Error {
            MockError::UnexpectedTcgSpec(value)
        }

        fn err_flip_did_not_persist(&self) -> Self::Error {
            MockError::FlipDidNotPersist
        }

        fn log_already_tcg_1_2(&mut self) {
            self.events.push(Event::LogAlreadyTcg12);
        }

        fn log_flipping_and_resetting(&mut self) {
            self.events.push(Event::LogFlippingAndResetting);
        }

        fn log_recovery_reason(&mut self, context: &'static str, error: &Self::Error) {
            self.events
                .push(Event::LogRecoveryReason(context, error.clone()));
        }

        fn log_recovery_summary(&mut self, context: &'static str, error: &Self::Error) {
            self.events
                .push(Event::LogRecoverySummary(context, error.clone()));
        }

        fn log_restore_failed(&mut self, error: &Self::Error) {
            self.events.push(Event::LogRestoreFailed(error.clone()));
        }

        fn log_wipe_failed(&mut self, path: &'static str, error: &Self::Error) {
            self.events.push(Event::LogWipeFailed(path, error.clone()));
        }
    }

    #[test]
    fn flip_marker_constant_matches_host_contract() {
        assert_eq!(FLIP_MARKER, r"\ib-flip.flg");
        assert_eq!(
            FAILSAFE_WIPE_PATHS,
            [
                r"\ib-load.efi",
                r"\tcglog.ib",
                r"\ib-bootmgfw.efi",
                r"\EFI\Microsoft\Boot\mmx64.efi",
                r"\EFI\Microsoft\Boot\grubx64.efi",
                r"\ib-config.bin",
                r"\ib-flip.flg",
                r"\ib-hva.dll",
                r"\ib-mok.der",
            ]
        );
    }

    #[test]
    fn boot1_marker_present_returns_flip_did_not_persist_without_write_or_reset() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![0xAA, TCG_2_0, 0xBB]), true);

        let err = ensure_tcg_1_2(&mut mock, 1).expect_err("must reject repeated flip");

        assert_eq!(err, MockError::FlipDidNotPersist);
        assert_eq!(mock.setup.as_deref(), Some(&[0xAA, TCG_2_0, 0xBB][..]));
        assert_eq!(
            mock.events,
            vec![Event::ReadSetup, Event::FileExists(FLIP_MARKER, true)]
        );
    }

    #[test]
    fn boot1_marker_absent_creates_flushes_marker_before_setup_write_and_reset() {
        let mut mock =
            MockPlatform::staged_with_setup(Some(vec![0x11, 0x22, TCG_2_0, 0x33]), false);

        let outcome = ensure_tcg_1_2_or_recover(&mut mock, 2).expect("Boot-1 flip should succeed");

        assert_eq!(outcome, BootGateOutcome::ResetIssued);
        assert_eq!(
            mock.setup.as_deref(),
            Some(&[0x11, 0x22, TCG_1_2, 0x33][..])
        );
        assert_eq!(
            mock.files.get(FLIP_MARKER).map(Vec::as_slice),
            Some(FLIP_MARKER_BYTES)
        );
        assert_eq!(
            mock.events,
            vec![
                Event::ReadSetup,
                Event::FileExists(FLIP_MARKER, false),
                Event::CreateFlushed(FLIP_MARKER, FLIP_MARKER_BYTES.to_vec()),
                Event::WriteSetup(vec![0x11, 0x22, TCG_1_2, 0x33]),
                Event::LogFlippingAndResetting,
                Event::ResetCold,
            ]
        );
    }

    #[test]
    fn failsafe_on_flip_did_not_persist_enforces_exact_recovery_order() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![0x55, TCG_2_0, 0x66]), true);

        let outcome = ensure_tcg_1_2_or_recover(&mut mock, 1)
            .expect("fail-safe must recover and chainload bootmgfw");

        assert_eq!(outcome, BootGateOutcome::RecoveredAndBooted);
        // Setup must NEVER be written during fail-safe recovery.
        assert_eq!(mock.setup.as_deref(), Some(&[0x55, TCG_2_0, 0x66][..]));
        assert!(!mock.mok_sbat_present);
        // Only the restored genuine bootmgfw.efi remains on the mock ESP.
        assert_eq!(mock.files.len(), 1);
        assert_eq!(
            mock.files.get(BOOTMGFW_PATH).map(Vec::as_slice),
            Some(GENUINE_BOOTMGFW)
        );

        let expected = vec![
            Event::ReadSetup,
            Event::FileExists(FLIP_MARKER, true),
            // (a) print exact reason
            Event::LogRecoveryReason("Setup flip failed", MockError::FlipDidNotPersist),
            // (b) restore bootmgfw STRICTLY before wiping
            Event::RestoreBootmgfw,
            // (c) wipe all staged ESP files
            Event::WipeOptional(r"\ib-load.efi", WipeOutcome::Wiped),
            Event::WipeOptional(r"\tcglog.ib", WipeOutcome::Wiped),
            Event::WipeOptional(r"\ib-bootmgfw.efi", WipeOutcome::Wiped),
            Event::WipeOptional(r"\EFI\Microsoft\Boot\mmx64.efi", WipeOutcome::Wiped),
            Event::WipeOptional(r"\EFI\Microsoft\Boot\grubx64.efi", WipeOutcome::Wiped),
            Event::WipeOptional(r"\ib-config.bin", WipeOutcome::Wiped),
            Event::WipeOptional(FLIP_MARKER, WipeOutcome::Wiped),
            Event::WipeOptional(HVA_IMAGE_NAME, WipeOutcome::Wiped),
            Event::WipeOptional(MOK_CERT_NAME, WipeOutcome::Wiped),
            // (d) clear MOK/SBAT residue without touching Setup
            Event::ClearMokSbatResidue,
            // (e) re-print summary and stall ~5 seconds
            Event::LogRecoverySummary("Setup flip failed", MockError::FlipDidNotPersist),
            Event::Stall(Duration::from_secs(5)),
            // (f) chainload restored genuine bootmgfw
            Event::StartBootmgfw,
        ];
        assert_eq!(mock.events, expected);
    }

    #[test]
    fn failsafe_recovers_for_every_boot1_error_category() {
        let cases: &[(&str, fn() -> (MockPlatform, usize, MockError))] = &[
            ("ProtectedVariables", || {
                let mut m = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), false);
                m.fail_write_setup = true;
                (m, 0, MockError::ProtectedVariables)
            }),
            ("NoSetupVariable", || {
                let m = MockPlatform::staged_with_setup(None, false);
                (m, 0, MockError::NoSetupVariable)
            }),
            ("SetupTooSmall", || {
                let m = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), false);
                (m, 4, MockError::SetupTooSmall { len: 1, offset: 4 })
            }),
            ("UnexpectedTcgSpec", || {
                let m = MockPlatform::staged_with_setup(Some(vec![0x03]), false);
                (m, 0, MockError::UnexpectedTcgSpec(0x03))
            }),
            ("MarkerExistsIo", || {
                let mut m = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), false);
                m.fail_marker_exists = true;
                (m, 0, MockError::MarkerExistsIo)
            }),
            ("MarkerCreateIo", || {
                let mut m = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), false);
                m.fail_marker_create = true;
                (m, 0, MockError::MarkerCreateIo)
            }),
        ];

        for &(label, build) in cases {
            let (mut mock, offset, expected_err) = build();
            let outcome = ensure_tcg_1_2_or_recover(&mut mock, offset)
                .unwrap_or_else(|e| panic!("{label}: expected recovery, got {e:?}"));

            assert_eq!(outcome, BootGateOutcome::RecoveredAndBooted, "{label}");
            assert!(
                !mock.events.contains(&Event::ResetCold),
                "{label}: must never reset on failure"
            );
            assert!(
                !mock
                    .events
                    .iter()
                    .any(|e| matches!(e, Event::WriteSetup(_))),
                "{label}: must never record a successful Setup write"
            );
            assert!(
                mock.events.contains(&Event::LogRecoveryReason(
                    "Setup flip failed",
                    expected_err.clone()
                )),
                "{label}: must log the exact failure reason"
            );

            let restore_idx = mock
                .events
                .iter()
                .position(|e| matches!(e, Event::RestoreBootmgfw))
                .unwrap_or_else(|| panic!("{label}: missing RestoreBootmgfw"));
            let first_wipe_idx = mock
                .events
                .iter()
                .position(|e| matches!(e, Event::WipeOptional(_, _)))
                .unwrap_or_else(|| panic!("{label}: missing WipeOptional"));
            let residue_idx = mock
                .events
                .iter()
                .position(|e| matches!(e, Event::ClearMokSbatResidue))
                .unwrap_or_else(|| panic!("{label}: missing ClearMokSbatResidue"));
            let summary_idx = mock
                .events
                .iter()
                .position(|e| {
                    *e == Event::LogRecoverySummary("Setup flip failed", expected_err.clone())
                })
                .unwrap_or_else(|| panic!("{label}: missing LogRecoverySummary"));
            let stall_idx = mock
                .events
                .iter()
                .position(|e| matches!(e, Event::Stall(d) if *d == RECOVERY_STALL))
                .unwrap_or_else(|| panic!("{label}: missing 5s Stall"));
            let start_idx = mock
                .events
                .iter()
                .position(|e| matches!(e, Event::StartBootmgfw))
                .unwrap_or_else(|| panic!("{label}: missing StartBootmgfw"));

            assert!(restore_idx < first_wipe_idx, "{label}: restore before wipe");
            assert!(first_wipe_idx < residue_idx, "{label}: wipe before residue");
            assert!(residue_idx < summary_idx, "{label}: residue before summary");
            assert_eq!(
                summary_idx + 1,
                stall_idx,
                "{label}: summary must immediately precede stall"
            );
            assert!(residue_idx < stall_idx, "{label}: residue before stall");
            assert!(stall_idx < start_idx, "{label}: stall before start");
            assert!(
                !mock.files.contains_key(FLIP_MARKER),
                "{label}: FLIP_MARKER must not survive fail-safe cleanup"
            );
            assert_eq!(
                mock.files.get(BOOTMGFW_PATH).map(Vec::as_slice),
                Some(GENUINE_BOOTMGFW),
                "{label}: genuine bootmgfw must be restored"
            );
        }
    }

    #[test]
    fn failsafe_still_boots_windows_when_optional_files_missing_or_a_wipe_fails() {
        let mut mock = MockPlatform::staged_with_setup(None, false);
        mock.files.remove(r"\tcglog.ib");
        mock.files.remove(HVA_IMAGE_NAME);
        mock.files.remove(MOK_CERT_NAME);
        mock.fail_wipe_paths
            .insert(r"\EFI\Microsoft\Boot\mmx64.efi");

        let outcome = ensure_tcg_1_2_or_recover(&mut mock, 0)
            .expect("wipe error must not block Windows recovery boot");

        assert_eq!(outcome, BootGateOutcome::RecoveredAndBooted);
        assert!(mock.events.contains(&Event::LogWipeFailed(
            r"\EFI\Microsoft\Boot\mmx64.efi",
            MockError::WipeIo(r"\EFI\Microsoft\Boot\mmx64.efi")
        )));
        assert!(mock.events.contains(&Event::WipeOptional(
            HVA_IMAGE_NAME,
            WipeOutcome::NotPresent
        )));
        assert!(mock.events.contains(&Event::ClearMokSbatResidue));
        assert!(mock.events.contains(&Event::LogRecoverySummary(
            "Setup flip failed",
            MockError::NoSetupVariable
        )));
        assert!(mock.events.contains(&Event::Stall(RECOVERY_STALL)));
        assert!(mock.events.contains(&Event::StartBootmgfw));
        assert_eq!(
            mock.files.get(BOOTMGFW_PATH).map(Vec::as_slice),
            Some(GENUINE_BOOTMGFW)
        );
    }

    #[test]
    fn failsafe_returns_error_without_wiping_or_starting_shim_when_backup_missing() {
        let mut mock = MockPlatform::staged_with_setup(None, true);
        mock.files.remove(BACKUP_PATH);

        let err = ensure_tcg_1_2_or_recover(&mut mock, 0)
            .expect_err("must return error when backup is absent");

        assert_eq!(err, MockError::MissingArtifact(BACKUP_PATH));
        assert_eq!(
            mock.events,
            vec![
                Event::ReadSetup,
                Event::LogRecoveryReason("Setup flip failed", MockError::NoSetupVariable),
                Event::LogRestoreFailed(MockError::MissingArtifact(BACKUP_PATH)),
            ]
        );
        // Shim was NOT chainloaded, and staged files were NOT wiped.
        assert!(mock.files.contains_key(r"\ib-load.efi"));
        assert!(mock.files.contains_key(FLIP_MARKER));
        assert!(mock.mok_sbat_present);
    }

    #[test]
    fn boot2_proceeds_without_flip_and_deletes_flip_marker_when_present() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![0x99, TCG_1_2]), true);

        let outcome = ensure_tcg_1_2_or_recover(&mut mock, 1)
            .expect("Boot-2 must continue when Setup is already TCG 1.2");
        assert_eq!(outcome, BootGateOutcome::ContinueBoot2);
        assert_eq!(mock.events, vec![Event::ReadSetup, Event::LogAlreadyTcg12]);
        assert!(mock.files.contains_key(FLIP_MARKER));

        let required = [
            r"\ib-load.efi",
            r"\tcglog.ib",
            r"\ib-bootmgfw.efi",
            r"\EFI\Microsoft\Boot\mmx64.efi",
            r"\EFI\Microsoft\Boot\grubx64.efi",
            r"\ib-config.bin",
        ];
        wipe_boot2_staged(&mut mock, &required).expect("Boot-2 staged wipe should succeed");

        assert!(!mock.files.contains_key(FLIP_MARKER));
        for path in required {
            assert!(!mock.files.contains_key(path), "{path} should be wiped");
        }
        assert_eq!(
            mock.events.last(),
            Some(&Event::WipeOptional(FLIP_MARKER, WipeOutcome::Wiped))
        );
    }

    #[test]
    fn boot2_staged_wipe_succeeds_when_flip_marker_is_absent() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![TCG_1_2]), false);
        mock.files.remove(r"\tcglog.ib");

        let required = [
            r"\ib-load.efi",
            r"\ib-bootmgfw.efi",
            r"\EFI\Microsoft\Boot\mmx64.efi",
            r"\EFI\Microsoft\Boot\grubx64.efi",
            r"\ib-config.bin",
        ];
        wipe_boot2_staged(&mut mock, &required)
            .expect("Boot-2 staged wipe must tolerate absent flip marker");

        assert_eq!(
            mock.events.last(),
            Some(&Event::WipeOptional(FLIP_MARKER, WipeOutcome::NotPresent))
        );
    }

    #[test]
    fn boot2_staged_wipe_propagates_io_error_from_flip_marker() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![TCG_1_2]), true);
        mock.fail_wipe_paths.insert(FLIP_MARKER);

        let err = wipe_boot2_staged(&mut mock, &[r"\ib-load.efi"])
            .expect_err("non-absence wipe error on FLIP_MARKER must propagate");

        assert_eq!(err, MockError::WipeIo(FLIP_MARKER));
    }

    #[test]
    fn failsafe_propagates_start_bootmgfw_error_after_completing_restore_and_cleanup() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), true);
        mock.fail_start_bootmgfw = true;

        let err = ensure_tcg_1_2_or_recover(&mut mock, 0)
            .expect_err("start_bootmgfw failure must propagate after recovery");

        assert_eq!(err, MockError::StartBootmgfwFailed);
        assert_eq!(
            mock.files.get(BOOTMGFW_PATH).map(Vec::as_slice),
            Some(GENUINE_BOOTMGFW)
        );
        assert!(!mock.files.contains_key(FLIP_MARKER));
        assert!(!mock.mok_sbat_present);
        assert!(mock.events.contains(&Event::RestoreBootmgfw));
        assert!(mock.events.contains(&Event::ClearMokSbatResidue));
        assert!(mock.events.contains(&Event::LogRecoverySummary(
            "Setup flip failed",
            MockError::FlipDidNotPersist
        )));
        assert!(mock.events.contains(&Event::Stall(RECOVERY_STALL)));
        assert_eq!(mock.events.last(), Some(&Event::StartBootmgfw));
    }

    #[test]
    fn recover_handles_staged_config_failure_context() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), false);

        let outcome = recover(
            &mut mock,
            "staged config failed",
            &MockError::MissingArtifact(r"\ib-config.bin"),
        )
        .expect("config failure recovery should restore and boot Windows");

        assert_eq!(outcome, BootGateOutcome::RecoveredAndBooted);
        assert_eq!(
            mock.events.first(),
            Some(&Event::LogRecoveryReason(
                "staged config failed",
                MockError::MissingArtifact(r"\ib-config.bin")
            ))
        );
        let residue_idx = mock
            .events
            .iter()
            .position(|e| matches!(e, Event::ClearMokSbatResidue))
            .expect("missing ClearMokSbatResidue");
        let summary_idx = mock
            .events
            .iter()
            .position(|e| {
                *e == Event::LogRecoverySummary(
                    "staged config failed",
                    MockError::MissingArtifact(r"\ib-config.bin"),
                )
            })
            .expect("missing LogRecoverySummary");
        let stall_idx = mock
            .events
            .iter()
            .position(|e| *e == Event::Stall(RECOVERY_STALL))
            .expect("missing RECOVERY_STALL");
        assert_eq!(residue_idx + 1, summary_idx);
        assert_eq!(summary_idx + 1, stall_idx);
        assert_eq!(
            mock.files.get(BOOTMGFW_PATH).map(Vec::as_slice),
            Some(GENUINE_BOOTMGFW)
        );
    }

    #[test]
    fn failsafe_reprints_summary_immediately_before_stall_after_residue_wipe() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), false);
        mock.fail_write_setup = true;

        let outcome = ensure_tcg_1_2_or_recover(&mut mock, 0)
            .expect("fail-safe recovery should succeed");
        assert_eq!(outcome, BootGateOutcome::RecoveredAndBooted);

        let tail = &mock.events[mock.events.len() - 4..];
        assert_eq!(
            tail,
            &[
                Event::ClearMokSbatResidue,
                Event::LogRecoverySummary("Setup flip failed", MockError::ProtectedVariables),
                Event::Stall(RECOVERY_STALL),
                Event::StartBootmgfw,
            ]
        );
    }

    #[test]
    fn lite_staged_wipe_wipes_required_and_optional_flip_mok_tcglog_leaving_hva_intact() {
        let mut mock = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), true);

        let required = [
            r"\ib-load.efi",
            r"\ib-bootmgfw.efi",
            r"\EFI\Microsoft\Boot\mmx64.efi",
            r"\EFI\Microsoft\Boot\grubx64.efi",
            r"\ib-config.bin",
        ];
        wipe_lite_staged(&mut mock, &required, &[r"\tcglog.ib"])
            .expect("lite staged wipe should succeed");

        for path in required {
            assert!(!mock.files.contains_key(path), "{path} must be wiped");
        }
        assert!(!mock.files.contains_key(FLIP_MARKER));
        assert!(!mock.files.contains_key(MOK_CERT_NAME));
        assert!(!mock.files.contains_key(r"\tcglog.ib"));
        // HVA image stays for the staged payload to consume and self-wipe.
        assert!(mock.files.contains_key(HVA_IMAGE_NAME));
        // Setup must never be read or written and no reset issued.
        assert!(!mock.events.contains(&Event::ReadSetup));
        assert!(!mock.events.iter().any(|e| matches!(e, Event::WriteSetup(_))));
        assert!(!mock.events.contains(&Event::ResetCold));
        assert_eq!(mock.setup.as_deref(), Some(&[TCG_2_0][..]));
    }

    #[test]
    fn lite_staged_wipe_tolerates_absent_tcglog_flip_marker_and_mok_cert() {
        let mut mock = MockPlatform::staged_with_setup(None, false);
        mock.files.remove(r"\tcglog.ib");
        mock.files.remove(MOK_CERT_NAME);

        let required = [
            r"\ib-load.efi",
            r"\ib-bootmgfw.efi",
            r"\EFI\Microsoft\Boot\mmx64.efi",
            r"\EFI\Microsoft\Boot\grubx64.efi",
            r"\ib-config.bin",
        ];
        wipe_lite_staged(&mut mock, &required, &[r"\tcglog.ib"])
            .expect("lite staged wipe must tolerate absent tcglog/flip/mok files");

        assert!(mock.events.contains(&Event::WipeOptional(
            FLIP_MARKER,
            WipeOutcome::NotPresent
        )));
        assert!(mock.events.contains(&Event::WipeOptional(
            MOK_CERT_NAME,
            WipeOutcome::NotPresent
        )));
        assert!(mock.events.contains(&Event::WipeOptional(
            r"\tcglog.ib",
            WipeOutcome::NotPresent
        )));
        assert!(mock.files.contains_key(HVA_IMAGE_NAME));
    }

    #[test]
    fn lite_staged_wipe_propagates_io_error_from_mok_cert() {
        let mut mock = MockPlatform::staged_with_setup(None, false);
        mock.fail_wipe_paths.insert(MOK_CERT_NAME);

        let err = wipe_lite_staged(&mut mock, &[r"\ib-load.efi"], &[r"\tcglog.ib"])
            .expect_err("non-absence wipe error on MOK_CERT_NAME must propagate");
        assert_eq!(err, MockError::WipeIo(MOK_CERT_NAME));
    }

    #[test]
    fn recover_handles_bootmgfw_restore_failure_without_wiping_or_starting_shim() {
        let mut mock = MockPlatform::staged_with_setup(None, false);
        mock.files.remove(BACKUP_PATH);

        let err = recover(
            &mut mock,
            "bootmgfw restore failed",
            &MockError::MissingArtifact(BACKUP_PATH),
        )
        .expect_err("missing backup during bootmgfw restore recovery must return error");
        assert_eq!(err, MockError::MissingArtifact(BACKUP_PATH));
        assert!(!mock.events.contains(&Event::StartBootmgfw));
        assert!(mock.files.contains_key(r"\ib-load.efi"));
        assert!(mock.files.contains_key(MOK_CERT_NAME));
    }

    #[test]
    fn boot_log_is_excluded_from_failsafe_and_staged_wipe_sets() {
        assert_eq!(BOOT_LOG, r"\ib-boot.log");
        assert!(
            !FAILSAFE_WIPE_PATHS.contains(&BOOT_LOG),
            "FAILSAFE_WIPE_PATHS must never include BOOT_LOG"
        );
        for path in FAILSAFE_WIPE_PATHS {
            assert!(
                !path.eq_ignore_ascii_case(BOOT_LOG)
                    && !path.eq_ignore_ascii_case("ib-boot.log"),
                "FAILSAFE_WIPE_PATHS entry {path} must not target BOOT_LOG"
            );
        }

        let log_bytes = b"[ib] ib-loader start\r\n".to_vec();

        // 1. Fail-safe recovery must preserve \ib-boot.log untouched.
        let mut recovery_mock = MockPlatform::staged_with_setup(Some(vec![TCG_2_0]), false);
        recovery_mock.fail_write_setup = true;
        recovery_mock.files.insert(BOOT_LOG, log_bytes.clone());
        let outcome = ensure_tcg_1_2_or_recover(&mut recovery_mock, 0)
            .expect("fail-safe recovery should succeed with BOOT_LOG present");
        assert_eq!(outcome, BootGateOutcome::RecoveredAndBooted);
        assert_eq!(
            recovery_mock.files.get(BOOT_LOG).map(Vec::as_slice),
            Some(log_bytes.as_slice()),
            "BOOT_LOG must survive fail-safe recovery"
        );
        assert!(
            !recovery_mock.events.iter().any(|e| matches!(
                e,
                Event::WipeRequired(p) | Event::WipeOptional(p, _) if *p == BOOT_LOG
            )),
            "fail-safe recovery must never attempt to wipe BOOT_LOG"
        );

        // 2. Boot-2 staged wipe must preserve \ib-boot.log untouched.
        let mut boot2_mock = MockPlatform::staged_with_setup(Some(vec![TCG_1_2]), true);
        boot2_mock.files.insert(BOOT_LOG, log_bytes.clone());
        let boot2_required = [
            r"\ib-load.efi",
            r"\tcglog.ib",
            r"\ib-bootmgfw.efi",
            r"\EFI\Microsoft\Boot\mmx64.efi",
            r"\EFI\Microsoft\Boot\grubx64.efi",
            r"\ib-config.bin",
        ];
        assert!(!boot2_required.contains(&BOOT_LOG));
        wipe_boot2_staged(&mut boot2_mock, &boot2_required)
            .expect("Boot-2 staged wipe should succeed with BOOT_LOG present");
        assert_eq!(
            boot2_mock.files.get(BOOT_LOG).map(Vec::as_slice),
            Some(log_bytes.as_slice()),
            "BOOT_LOG must survive Boot-2 staged wipe"
        );
        assert!(
            !boot2_mock.events.iter().any(|e| matches!(
                e,
                Event::WipeRequired(p) | Event::WipeOptional(p, _) if *p == BOOT_LOG
            )),
            "Boot-2 staged wipe must never attempt to wipe BOOT_LOG"
        );

        // 3. Lite staged wipe must preserve \ib-boot.log untouched.
        let mut lite_mock = MockPlatform::staged_with_setup(None, true);
        lite_mock.files.insert(BOOT_LOG, log_bytes.clone());
        let lite_required = [
            r"\ib-load.efi",
            r"\ib-bootmgfw.efi",
            r"\EFI\Microsoft\Boot\mmx64.efi",
            r"\EFI\Microsoft\Boot\grubx64.efi",
            r"\ib-config.bin",
        ];
        assert!(!lite_required.contains(&BOOT_LOG));
        wipe_lite_staged(&mut lite_mock, &lite_required, &[r"\tcglog.ib"])
            .expect("lite staged wipe should succeed with BOOT_LOG present");
        assert_eq!(
            lite_mock.files.get(BOOT_LOG).map(Vec::as_slice),
            Some(log_bytes.as_slice()),
            "BOOT_LOG must survive lite staged wipe"
        );
        assert!(
            !lite_mock.events.iter().any(|e| matches!(
                e,
                Event::WipeRequired(p) | Event::WipeOptional(p, _) if *p == BOOT_LOG
            )),
            "lite staged wipe must never attempt to wipe BOOT_LOG"
        );
    }
}
