//! UEFI application entry point for insecure-boot.
//!
//! Runs once, out of the shim the host tool has put in the Windows boot
//! manager's place. It first reads the staged configuration naming the byte
//! offset, inside the firmware's `Setup` variable, of the TPM UEFI spec
//! version setting: if that byte still says TCG 2.0, the firmware has been
//! measuring this very boot into the SHA-256 banks, so the loader flips it
//! to TCG 1.2 and resets with every staged artifact left in place, and the
//! boot starts over. On the boot that gets past that check, it restores the
//! original `bootmgfw.efi`, consumes the payload and the `tcglog.ib` replay
//! dump staged in the boot volume, brings ACPI up through uACPI, replays the
//! dump into PCR0 through PCR7 over the platform's TPM 2.0 Command Response
//! Buffer interface if there is one, and publishes an `EFI_TCG2_PROTOCOL`
//! over the event log that dump describes. It then deletes the variables the
//! MOK enrollment and the shim left behind and puts the spec version back to
//! TCG 2.0, so the machine is genuinely configured again by the time the
//! next boot measures it. The payload is mapped and run by hand — it is
//! unsigned, so `LoadImage` would refuse it — and the restored boot manager
//! is then started from its own path. The image runs before boot services
//! are exited, so the console, the delay services, the file systems and the
//! identity-mapped address space every layer below relies on are all still
//! available.

#![no_main]
#![no_std]

extern crate alloc;

mod bootlog;
mod bootmgfw;
mod error;
mod failsafe;
mod fs;
mod nvram;
mod payload;
mod replay;
mod sbat;
mod tcg2;

use core::time::Duration;

use ib_config::Config;
use ib_tcglog::Dump;
use ib_tpm_crb::Tpm;
use ib_tpm2::capability;
use uefi::prelude::*;
use uefi::println;

use crate::bootlog::ErrorDetail;
use crate::error::{Error, Result};
use crate::failsafe::{
    BOOT_LOG, BootGateOutcome, BootGatePlatform, FAILSAFE_WIPE_PATHS, FLIP_MARKER, HVA_IMAGE_NAME,
    MOK_CERT_NAME, WipeOutcome,
};

/// Where the host tool stages the payload in the boot volume.
const PAYLOAD_NAME: &str = r"\ib-load.efi";

/// Required Boot-2 staged artifacts wiped when `tcglog.ib` is present.
///
/// Explicitly excludes [`BOOT_LOG`] (`\ib-boot.log`).
const BOOT2_WIPE_REQUIRED_WITH_DUMP: [&str; 6] = [
    PAYLOAD_NAME,
    ib_tcglog::FILE_NAME,
    bootmgfw::BACKUP,
    bootmgfw::MOK_MANAGER,
    bootmgfw::RENAMED_LOADER,
    ib_config::FILE_NAME,
];

/// Required Boot-2 (and lite) staged artifacts wiped when `tcglog.ib` is absent
/// or wiped optionally.
///
/// Explicitly excludes [`BOOT_LOG`] (`\ib-boot.log`).
const BOOT2_WIPE_REQUIRED_NO_DUMP: [&str; 5] = [
    PAYLOAD_NAME,
    bootmgfw::BACKUP,
    bootmgfw::MOK_MANAGER,
    bootmgfw::RENAMED_LOADER,
    ib_config::FILE_NAME,
];

/// How long an error is left on the console before the image gives up.
const ERROR_STALL: Duration = Duration::from_secs(5);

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

    const fn root_path_matches(root_path: &str, file_name: &str) -> bool {
        let r = root_path.as_bytes();
        let f = file_name.as_bytes();
        if r.len() != f.len() + 1 || r[0] != b'\\' {
            return false;
        }
        let mut i = 0;
        while i < f.len() {
            if r[i + 1] != f[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    assert!(str_eq(FAILSAFE_WIPE_PATHS[0], PAYLOAD_NAME));
    assert!(root_path_matches(
        FAILSAFE_WIPE_PATHS[1],
        ib_tcglog::FILE_NAME
    ));
    assert!(str_eq(FAILSAFE_WIPE_PATHS[2], bootmgfw::BACKUP));
    assert!(str_eq(FAILSAFE_WIPE_PATHS[3], bootmgfw::MOK_MANAGER));
    assert!(str_eq(FAILSAFE_WIPE_PATHS[4], bootmgfw::RENAMED_LOADER));
    assert!(root_path_matches(
        FAILSAFE_WIPE_PATHS[5],
        ib_config::FILE_NAME
    ));
    assert!(str_eq(FAILSAFE_WIPE_PATHS[6], FLIP_MARKER));
    assert!(str_eq(FAILSAFE_WIPE_PATHS[7], HVA_IMAGE_NAME));
    assert!(str_eq(FAILSAFE_WIPE_PATHS[8], MOK_CERT_NAME));

    let mut i = 0;
    while i < FAILSAFE_WIPE_PATHS.len() {
        assert!(!str_eq(FAILSAFE_WIPE_PATHS[i], BOOT_LOG));
        i += 1;
    }
    let mut i = 0;
    while i < BOOT2_WIPE_REQUIRED_WITH_DUMP.len() {
        assert!(!str_eq(BOOT2_WIPE_REQUIRED_WITH_DUMP[i], BOOT_LOG));
        assert!(!root_path_matches(
            BOOT_LOG,
            BOOT2_WIPE_REQUIRED_WITH_DUMP[i]
        ));
        i += 1;
    }
    let mut i = 0;
    while i < BOOT2_WIPE_REQUIRED_NO_DUMP.len() {
        assert!(!str_eq(BOOT2_WIPE_REQUIRED_NO_DUMP[i], BOOT_LOG));
        assert!(!root_path_matches(BOOT_LOG, BOOT2_WIPE_REQUIRED_NO_DUMP[i]));
        i += 1;
    }
    assert!(!str_eq(FLIP_MARKER, BOOT_LOG));
    assert!(!str_eq(MOK_CERT_NAME, BOOT_LOG));
    assert!(!root_path_matches(BOOT_LOG, ib_tcglog::FILE_NAME));
};

/// UEFI implementation of [`BootGatePlatform`] backed by the loaded image's
/// boot volume and UEFI boot/runtime services.
struct UefiPlatform<'a> {
    volume: &'a mut fs::Volume,
    tcg_spec_offset: Option<usize>,
}

impl<'a> UefiPlatform<'a> {
    const fn new(volume: &'a mut fs::Volume) -> Self {
        Self {
            volume,
            tcg_spec_offset: None,
        }
    }

    const fn with_offset(volume: &'a mut fs::Volume, offset: usize) -> Self {
        Self {
            volume,
            tcg_spec_offset: Some(offset),
        }
    }
}

impl BootGatePlatform for UefiPlatform<'_> {
    type Error = Error;
    type SetupVar = nvram::SetupVar;

    fn read_setup(&mut self) -> Result<Self::SetupVar> {
        match nvram::read_setup() {
            Ok(setup) => {
                if let Some(offset) = self.tcg_spec_offset {
                    let data = setup.as_ref();
                    if let Some(&byte) = data.get(offset) {
                        bootlog::append_fmt(
                            self.volume,
                            format_args!(
                                "flip: Setup[0x{offset:X}] read = 0x{byte:02X} (len={})",
                                data.len()
                            ),
                        );
                    } else {
                        bootlog::append_fmt(
                            self.volume,
                            format_args!(
                                "flip: Setup read len={}, too small for offset=0x{offset:X}",
                                data.len()
                            ),
                        );
                    }
                }
                Ok(setup)
            }
            Err(error) => {
                bootlog::append_fmt(
                    self.volume,
                    format_args!("flip: Setup read FAILED: {}", ErrorDetail(&error)),
                );
                Err(error)
            }
        }
    }

    fn write_setup(&mut self, setup: &Self::SetupVar) -> Result<()> {
        bootlog::append_line(self.volume, "flip: writing TCG_1_2, SetVariable...");
        match nvram::write_setup(setup) {
            Ok(()) => {
                bootlog::append_fmt(
                    self.volume,
                    format_args!("flip: SetVariable status = 0x{:X} (SUCCESS)", Status::SUCCESS.0),
                );
                Ok(())
            }
            Err(Error::ProtectedVariables(status)) => {
                bootlog::append_fmt(
                    self.volume,
                    format_args!("flip: SetVariable status = 0x{:X} ({status:?})", status.0),
                );
                Err(Error::ProtectedVariables(status))
            }
            Err(error) => {
                bootlog::append_fmt(
                    self.volume,
                    format_args!("flip: SetVariable FAILED: {}", ErrorDetail(&error)),
                );
                Err(error)
            }
        }
    }

    fn file_exists(&mut self, path: &'static str) -> Result<bool> {
        self.volume.exists(path)
    }

    fn create_flushed(&mut self, path: &'static str, bytes: &[u8]) -> Result<()> {
        self.volume.create_flushed(path, bytes)
    }

    fn wipe_required(&mut self, path: &'static str) -> Result<()> {
        self.volume.wipe(path)
    }

    fn wipe_optional(&mut self, path: &'static str) -> Result<WipeOutcome> {
        match self.volume.wipe(path) {
            Ok(()) => Ok(WipeOutcome::Wiped),
            Err(Error::MissingArtifact(_)) => Ok(WipeOutcome::NotPresent),
            Err(error) => Err(error),
        }
    }

    fn restore_bootmgfw(&mut self) -> Result<()> {
        bootmgfw::restore(self.volume)?;
        bootlog::append_line(self.volume, "recover: bootmgfw restored");
        Ok(())
    }

    fn clear_mok_sbat_residue(&mut self) {
        nvram::clear_mok_sbat_residue();
    }

    fn stall(&mut self, duration: Duration) {
        boot::stall(duration);
    }

    fn start_bootmgfw(&mut self) -> Result<()> {
        let res = bootmgfw::start();
        bootlog::trace_err(self.volume, "recover: bootmgfw start", res)
    }

    fn reset_cold(&mut self) {
        nvram::reset_cold();
    }

    fn err_setup_too_small(&self, len: usize, offset: usize) -> Error {
        Error::SetupTooSmall { len, offset }
    }

    fn err_unexpected_tcg_spec(&self, value: u8) -> Error {
        Error::UnexpectedTcgSpec(value)
    }

    fn err_flip_did_not_persist(&self) -> Error {
        Error::FlipDidNotPersist
    }

    fn log_already_tcg_1_2(&mut self) {
        println!("insecure-boot: TCG UEFI spec version is already TCG 1.2");
        bootlog::append_line(self.volume, "flip: Setup already TCG_1_2 (Boot-2)");
    }

    fn log_flipping_and_resetting(&mut self) {
        println!("insecure-boot: TCG UEFI spec version was TCG 2.0, now TCG 1.2");
        println!("insecure-boot: resetting, every staged file stays for the next boot");
        bootlog::append_line(self.volume, "flip: TCG_2_0 -> TCG_1_2 ok, issuing cold reset");
    }

    fn log_recovery_reason(&mut self, context: &'static str, error: &Error) {
        println!("insecure-boot: {context} ({error}) - restoring Windows boot manager");
        bootlog::append_fmt(
            self.volume,
            format_args!("recover ({context}): {}", ErrorDetail(error)),
        );
    }

    fn log_recovery_summary(&mut self, context: &'static str, error: &Error) {
        println!("insecure-boot: recovery ({context}: {error}) - booting Windows");
        bootlog::append_fmt(
            self.volume,
            format_args!(
                "recover summary ({context}): {} - booting Windows",
                ErrorDetail(error)
            ),
        );
    }

    fn log_restore_failed(&mut self, error: &Error) {
        println!("insecure-boot: failed to restore Windows boot manager: {error}");
        bootlog::append_fmt(
            self.volume,
            format_args!("recover: bootmgfw restore FAILED: {}", ErrorDetail(error)),
        );
    }

    fn log_wipe_failed(&mut self, path: &'static str, error: &Error) {
        println!("insecure-boot: warning: failed to wipe {path}: {error}");
        bootlog::append_fmt(
            self.volume,
            format_args!("recover: wipe {path} FAILED: {}", ErrorDetail(error)),
        );
    }
}

/// Reads and parses the staged configuration file from the boot volume.
fn read_config(volume: &mut fs::Volume) -> Result<Config> {
    let bytes = volume.read(ib_config::FILE_NAME)?;
    Ok(Config::parse(&bytes)?)
}

/// Reports the state of the platform's ACPI namespace and TPM, restores the
/// Windows boot manager, replays the event log if a dump for it is present,
/// publishes the TCG2 protocol over it, runs the payload, and starts the boot
/// manager.
#[entry]
fn main() -> Status {
    println!("insecure-boot: Hello, World!");

    match run() {
        Ok(()) => Status::SUCCESS,
        Err(error) => {
            println!("insecure-boot: {error}");
            boot::stall(ERROR_STALL);
            Status::DEVICE_ERROR
        }
    }
}

/// Reads the staged configuration and puts the platform at TCG 1.2, letting
/// a boot that has to start over do so, then restores the boot manager,
/// consumes the staged artifacts and the shim chain that reached them, brings
/// ACPI up through uACPI, publishes the TCG2 protocol if the platform has a
/// TPM, clears the variables the enrollment left behind, runs the payload, and
/// starts the boot manager.
///
/// The TCG2 protocol the payload sees is withdrawn only if control comes back:
/// the boot manager starting Windows takes it away with the image instead.
fn run() -> Result<()> {
    let mut volume = fs::open()?;
    bootlog::append_line(&mut volume, "ib-loader start");

    // The configuration names the Setup byte everything below depends on, so
    // it is read before any other artifact and wiped with the last of them:
    // a boot that goes out to flip the spec version and reset comes back and
    // needs it again. If reading or parsing it fails before `bootmgfw::restore`,
    // enter fail-safe recovery so `shim` is never left installed as `bootmgfw`.
    let config = match read_config(&mut volume) {
        Ok(config) => {
            bootlog::append_fmt(
                &mut volume,
                format_args!(
                    "config read ok, lite={}, tcg_spec_offset=0x{:X}",
                    config.is_lite(),
                    config.tcg_spec_offset()
                ),
            );
            config
        }
        Err(error) => {
            bootlog::append_fmt(
                &mut volume,
                format_args!("config read FAILED: {}", ErrorDetail(&error)),
            );
            let mut platform = UefiPlatform::new(&mut volume);
            failsafe::recover(&mut platform, "staged config failed", &error)?;
            return Ok(());
        }
    };

    if config.is_lite() {
        return run_lite(&mut volume);
    }

    {
        let mut platform = UefiPlatform::with_offset(&mut volume, config.tcg_spec_offset());
        match failsafe::ensure_tcg_1_2_or_recover(&mut platform, config.tcg_spec_offset())? {
            BootGateOutcome::ContinueBoot2 => {}
            BootGateOutcome::ResetIssued | BootGateOutcome::RecoveredAndBooted => return Ok(()),
        }
    }

    let restore_res = bootmgfw::restore(&mut volume);
    bootlog::trace_err(&mut volume, "bootmgfw restore", restore_res)?;
    bootlog::append_line(&mut volume, "bootmgfw restored");

    let payload_res = volume.read(PAYLOAD_NAME);
    let payload = bootlog::trace_err(&mut volume, "payload read", payload_res)?;
    let dump_res = volume.read_optional(ib_tcglog::FILE_NAME);
    let dump_bytes = bootlog::trace_err(&mut volume, "dump read", dump_res)?;
    if dump_bytes.is_none() {
        println!(
            "insecure-boot: no {} in the root of the boot volume",
            ib_tcglog::FILE_NAME
        );
    }

    let wipe_res = {
        let mut platform = UefiPlatform::new(&mut volume);
        if dump_bytes.is_some() {
            failsafe::wipe_boot2_staged(&mut platform, &BOOT2_WIPE_REQUIRED_WITH_DUMP)
        } else {
            failsafe::wipe_boot2_staged(&mut platform, &BOOT2_WIPE_REQUIRED_NO_DUMP)
        }
    };
    bootlog::trace_err(&mut volume, "staged wipe", wipe_res)?;
    bootlog::append_line(&mut volume, "staged wiped");

    let dump = bootlog::trace_err(
        &mut volume,
        "dump parse",
        dump_bytes.as_deref().map(Dump::parse).transpose(),
    )?;

    // Bring ACPI up only on Boot-2 and strictly after `bootmgfw::restore` has
    // put the genuine Windows boot manager back in place, so an ACPI error or
    // hang can never strand the shim as `\EFI\Microsoft\Boot\bootmgfw.efi`.
    bootlog::append_line(&mut volume, "uacpi init...");
    bootlog::trace_err(&mut volume, "uacpi init", ib_uacpi::init())?;
    bootlog::append_line(&mut volume, "uacpi init ok");

    bootlog::append_line(&mut volume, "tpm probe...");
    let mut tcg2 = None;
    if let Some(mut tpm) = bootlog::trace_err(&mut volume, "tpm probe", probe())? {
        bootlog::append_fmt(
            &mut volume,
            format_args!("tpm start_method={}", tpm.start_method()),
        );
        if let Some(dump) = &dump {
            bootlog::trace_err(&mut volume, "replay", replay::run(&mut tpm, dump))?;
            bootlog::append_line(&mut volume, "replay ok");
        }

        let instance = bootlog::trace_err(
            &mut volume,
            "tcg2 install",
            tcg2::install(tpm, dump.as_ref()),
        )?;
        bootlog::append_line(&mut volume, "tcg2 install ok");
        #[cfg(feature = "tcg2-self-test")]
        bootlog::trace_err(&mut volume, "tcg2 self-test", tcg2::exercise(&instance))?;
        tcg2 = Some(instance);
    } else {
        bootlog::append_line(&mut volume, "no TPM CRB");
        println!("insecure-boot: no TPM 2.0 command-response-buffer interface");
    }

    // The enrollment and the shim leave variables behind, and the boots
    // after this one want the spec version they found here.
    nvram::clear_residue(config.tcg_spec_offset());

    let outcome = tail(&mut volume, &payload);

    // The protocol's functions live in this image, so it cannot outlive it.
    // An application that returns is unloaded, which would leave the table
    // pointing at freed memory; a loader that hands control on instead leaves
    // it installed. This is the coming-back path.
    if let Some(tcg2) = tcg2 {
        bootlog::trace_err(&mut volume, "tcg2 uninstall", tcg2.uninstall())?;
        println!("insecure-boot: EFI_TCG2_PROTOCOL withdrawn before the image unloads");
    }

    outcome
}

/// Runs the lite compatibility profile: skips AMI `Setup` adjustment/reset,
/// TPM probing, event-log replay, and `EFI_TCG2_PROTOCOL` replacement, then
/// restores `bootmgfw.efi`, wipes the staged set (including optional
/// `\ib-flip.flg`, `\ib-mok.der`, and `tcglog.ib`), clears MOK/SBAT/SSP
/// residue without touching `Setup`, runs `\ib-load.efi`, and starts
/// `bootmgfw.efi`.
fn run_lite(volume: &mut fs::Volume) -> Result<()> {
    bootlog::append_line(volume, "lite start");
    println!("insecure-boot: lite profile - skipping Setup adjustment and measurement replay");

    if let Err(error) = bootmgfw::restore(volume) {
        bootlog::append_fmt(
            volume,
            format_args!("lite bootmgfw restore FAILED: {}", ErrorDetail(&error)),
        );
        let mut platform = UefiPlatform::new(volume);
        failsafe::recover(&mut platform, "bootmgfw restore failed", &error)?;
        return Ok(());
    }
    bootlog::append_line(volume, "lite bootmgfw restored");

    let payload_res = volume.read(PAYLOAD_NAME);
    let payload = bootlog::trace_err(volume, "lite payload read", payload_res)?;

    let wipe_res = {
        let mut platform = UefiPlatform::new(volume);
        failsafe::wipe_lite_staged(
            &mut platform,
            &BOOT2_WIPE_REQUIRED_NO_DUMP,
            &[ib_tcglog::FILE_NAME],
        )
    };
    bootlog::trace_err(volume, "lite staged wipe", wipe_res)?;
    bootlog::append_line(volume, "lite staged wiped");

    nvram::clear_mok_sbat_residue();

    tail(volume, &payload)
}

/// Runs the payload, then starts the restored boot manager.
fn tail(volume: &mut fs::Volume, payload: &[u8]) -> Result<()> {
    bootlog::append_line(volume, r"running payload \ib-load.efi");
    bootlog::trace_err(volume, "payload", payload::run(payload))?;
    bootlog::append_line(volume, "payload returned");
    bootlog::trace_err(volume, "bootmgfw start", bootmgfw::start())
}

/// Probes the TPM, prints what it reports about itself, and hands it over.
fn probe() -> Result<Option<Tpm>> {
    let Some(mut tpm) = Tpm::probe()? else {
        return Ok(None);
    };

    println!(
        "insecure-boot: TPM on {} using start method {}",
        tpm.hardware_id(),
        tpm.start_method()
    );
    println!("  command buffer: {} bytes", tpm.command_size());
    if let Some(interface_id) = tpm.interface_id() {
        println!("  interface id:   {interface_id:#018x}");
    }

    let mut command = [0_u8; capability::COMMAND_CAPACITY];
    let mut reply = [0_u8; capability::REPLY_CAPACITY];

    let len = capability::property(&mut command, capability::Property::MANUFACTURER)
        .ok_or(Error::CommandTooLong("TPM2_GetCapability"))?;
    let len = tpm.transmit(&command[..len], &mut reply)?;

    match capability::manufacturer(reply.get(..len).unwrap_or_default()) {
        Ok(manufacturer) => println!("  manufacturer:   {manufacturer}"),
        Err(error) => println!("  manufacturer:   unavailable, {error}"),
    }

    Ok(Some(tpm))
}
