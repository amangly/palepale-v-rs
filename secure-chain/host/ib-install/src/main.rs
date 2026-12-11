//! Stages a one-shot insecure-boot run on a Windows machine's ESP.
//!
//! The loader is signed with a machine owner key, an enrollment request for
//! that key is written for `MokManager` to ask about on the next boot, and the
//! ESP is staged: the dump and the payload in its root, the Windows boot
//! manager backed up beside them, and a shim chain in the boot manager's
//! place that runs the signed loader as `grubx64.efi`. Nothing runs that the
//! user has not confirmed in `MokManager` first. The key pair is kept in the
//! working directory — `mok.key` and `mok.der` — so later runs sign with the
//! key that has already been enrolled.

mod error;
#[cfg(windows)]
mod esp;
#[cfg(windows)]
mod firmware;
mod mok;
mod sign;

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;

use crate::error::{Error, Result};
use crate::mok::Mok;

/// The loader this run signs and stages.
const LOADER: &str = "ib-loader.efi";

/// The shim this run puts in the boot manager's place.
const SHIM: &str = "shimx64.efi";

/// The `MokManager` the shim runs to ask about the key.
const MOK_MANAGER: &str = "mmx64.efi";

/// The offset within `Setup` where AMI firmware keeps the TPM UEFI spec
/// version, which an empty answer at the prompt takes.
const DEFAULT_TCG_SPEC_OFFSET: u16 = 0x1b;

/// Command line this tool accepts.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Arguments {
    /// Stage the lite compatibility profile (skip Setup offset validation,
    /// Setup adjustment, and `tcglog.ib` requirement/staging).
    #[arg(long)]
    lite: bool,

    /// The EFI application the staged boot runs once.
    payload: PathBuf,
}

fn main() -> ExitCode {
    let arguments = Arguments::parse();

    match run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(&error);
            ExitCode::FAILURE
        }
    }
}

/// Checks the working directory holds everything this run needs, signs the
/// loader, and stages the boot.
fn run(arguments: &Arguments) -> Result<()> {
    preflight(arguments)?;

    let mok = mok::load_or_generate()?;

    let signed = sign::sign(&read(LOADER)?, &mok)?;
    println!(
        "ib-install: signed {LOADER}, {} bytes with its signature",
        signed.len()
    );

    stage(arguments, &mok, &signed)
}

/// Asks where the TPM UEFI spec version sits in `Setup` (unless lite mode is
/// selected via `--lite` or the `0xFFFF`/`lite` sentinel), verifies that offset
/// read-only against `Setup` in normal mode, writes the MOK enrollment request
/// (or falls back to staging `\ib-mok.der` on the ESP if NVRAM writes return
/// `ERROR_WRITE_PROTECT`), and stages the ESP: the part only Windows can do.
///
/// # Errors
///
/// Fails if `Setup` is missing or invalid at the chosen offset (normal mode),
/// MOK enrollment fails with an unexpected error, or any part of ESP staging
/// fails.
#[cfg(windows)]
fn stage(arguments: &Arguments, mok: &Mok, signed: &[u8]) -> Result<()> {
    let request = mok::signature_list(mok.cert());
    let (config, enrollment, esp_letter) = stage_with(
        arguments.lite,
        mok.cert(),
        ask_setup_offset,
        firmware::validate_setup_offset,
        || mok::enroll(mok, &request),
        |config, mok_fallback_der| {
            let esp = esp::mount()?;
            esp.deploy(&arguments.payload, signed, config, mok_fallback_der)?;
            Ok(esp.letter())
        },
    )?;

    println!("ib-install: staged; the ESP stays mounted at {esp_letter}:\\");
    match enrollment {
        mok::EnrollOutcome::StageOnEspFallback { .. } => {
            println!(
                "  staged MOK certificate at {esp_letter}:\\{} (wiped by ib-loader on Boot 2)",
                esp::MOK_DER_FILE_NAME
            );
            println!(
                "  next boot: in MokManager choose \"Enroll key from disk\" -> \\{}",
                esp::MOK_DER_FILE_NAME
            );
        }
        mok::EnrollOutcome::AlreadyEnrolled => {
            println!("  next boot: MOK is already enrolled; shim will launch ib-loader directly");
        }
        mok::EnrollOutcome::EnrolledNvram => {
            println!("  next boot: MokManager asks for the password and whether to enroll the key");
        }
    }
    if config.is_lite() {
        println!(
            "  lite profile: the loader runs once without Setup adjustment or measurement replay, restores Windows, and boots it"
        );
    } else {
        println!(
            "  the boot after: the loader flips TCG UEFI spec version to TCG 1.2 and resets, if it was TCG 2.0"
        );
        println!("  the boot after that: the loader runs once, restores Windows, and boots it");
    }

    Ok(())
}

/// Core staging orchestration with injectable offset prompt, `Setup`
/// validator, MOK enrollment, and ESP deploy steps for host testing.
///
/// # Errors
///
/// Propagates errors from the prompt, `Setup` validation (normal mode only),
/// MOK enrollment, or ESP deployment.
#[cfg(windows)]
fn stage_with<FAsk, FVal, FEnroll, FDeploy, T>(
    lite_flag: bool,
    mok_cert: &[u8],
    ask_offset: FAsk,
    validate_offset: FVal,
    enroll: FEnroll,
    deploy: FDeploy,
) -> Result<(ib_config::Config, mok::EnrollOutcome, T)>
where
    FAsk: FnOnce() -> Result<u16>,
    FVal: FnOnce(usize) -> Result<firmware::SetupOffsetCheck>,
    FEnroll: FnOnce() -> Result<mok::EnrollOutcome>,
    FDeploy: FnOnce(ib_config::Config, Option<&[u8]>) -> Result<T>,
{
    let config = resolve_stage_config_with(lite_flag, ask_offset, validate_offset)?;

    let enrollment = enroll()?;
    let mok_fallback_der = match enrollment {
        mok::EnrollOutcome::StageOnEspFallback { .. } => Some(mok_cert),
        mok::EnrollOutcome::AlreadyEnrolled | mok::EnrollOutcome::EnrolledNvram => None,
    };

    let deployed = deploy(config, mok_fallback_der)?;
    Ok((config, enrollment, deployed))
}

/// Resolves the staged [`ib_config::Config`] for normal or lite mode.
///
/// In lite mode (`lite_flag == true` or offset `0xFFFF` / `"lite"`), skips
/// `validate_offset` completely and returns
/// `Config::new(ib_config::LITE_PROFILE_SENTINEL)`.
///
/// # Errors
///
/// Propagates errors from `ask_offset` or (in normal mode) `validate_offset`.
#[cfg(windows)]
fn resolve_stage_config_with<FAsk, FVal>(
    lite_flag: bool,
    ask_offset: FAsk,
    validate_offset: FVal,
) -> Result<ib_config::Config>
where
    FAsk: FnOnce() -> Result<u16>,
    FVal: FnOnce(usize) -> Result<firmware::SetupOffsetCheck>,
{
    let offset = if lite_flag {
        ib_config::LITE_PROFILE_SENTINEL
    } else {
        ask_offset()?
    };

    if offset == ib_config::LITE_PROFILE_SENTINEL {
        println!(
            "ib-install: lite profile: Setup variable is not touched; measured-boot attestation is not preserved"
        );
        return Ok(ib_config::Config::new(ib_config::LITE_PROFILE_SENTINEL));
    }

    let check = validate_offset(usize::from(offset))?;
    println!(
        "ib-install: verified Setup ({} bytes): Setup[0x{:X}] = {:#04x} ({})",
        check.setup_len,
        check.offset,
        check.value,
        check.spec_name(),
    );
    println!(
        "ib-install: note: OS-runtime Setup write-back is skipped; ib-loader performs the Setup flip at boot"
    );

    Ok(ib_config::Config::new(offset))
}

/// Asks for the byte offset, within `Setup`, of the TPM UEFI spec version
/// setting. Warns that [`DEFAULT_TCG_SPEC_OFFSET`] is the reference/VM value
/// and displays a read-only `Setup` length and byte preview when available.
///
/// # Errors
///
/// Fails if the console input cannot be read.
#[cfg(windows)]
fn ask_setup_offset() -> Result<u16> {
    println!("ib-install: the loader flips the TPM UEFI spec version through the Setup variable");
    println!(
        "  WARNING: default offset 0x{DEFAULT_TCG_SPEC_OFFSET:X} is the reference/VM value and is UNVERIFIED on other boards"
    );
    println!(
        "  confirm your board's offset first (e.g. run `sc-dump-setup` before/after toggling BIOS TPM UEFI Spec Version)"
    );
    if let Ok(data) = firmware::read_setup_readonly() {
        let default_index = usize::from(DEFAULT_TCG_SPEC_OFFSET);
        if let Some(&byte) = data.get(default_index) {
            println!(
                "  read-only Setup preview: {} bytes, Setup[0x{DEFAULT_TCG_SPEC_OFFSET:X}] = {byte:#04x}",
                data.len()
            );
        } else {
            println!(
                "  read-only Setup preview: {} bytes (default offset 0x{DEFAULT_TCG_SPEC_OFFSET:X} is out of range)",
                data.len()
            );
        }
    }
    println!("  byte offset of \"TPM UEFI Spec Version\" within Setup");

    loop {
        print!("  offset [default 0x{DEFAULT_TCG_SPEC_OFFSET:X}]: ");
        io::stdout().flush().map_err(Error::Input)?;

        let mut line = String::new();
        io::stdin().read_line(&mut line).map_err(Error::Input)?;

        let answer = line.trim();
        if answer.is_empty() {
            return Ok(DEFAULT_TCG_SPEC_OFFSET);
        }

        if let Some(offset) = parse_offset(answer) {
            return Ok(offset);
        }
        println!(
            "  not an offset I can read; hexadecimal like 1b or 0x1b, decimal like 27, or \"lite\" / 0xFFFF for lite profile"
        );
    }
}

/// Parses an offset answer: `"lite"` (case-insensitive) maps to
/// [`ib_config::LITE_PROFILE_SENTINEL`], `0x...` parses as hexadecimal,
/// otherwise decimal with a hexadecimal fallback, because `1b` reads as
/// hexadecimal to anyone typing an offset.
#[cfg(windows)]
fn parse_offset(answer: &str) -> Option<u16> {
    if answer.eq_ignore_ascii_case("lite") {
        return Some(ib_config::LITE_PROFILE_SENTINEL);
    }

    if let Some(hex) = answer
        .strip_prefix("0x")
        .or_else(|| answer.strip_prefix("0X"))
    {
        return u16::from_str_radix(hex, 16).ok();
    }

    answer
        .parse::<u16>()
        .ok()
        .or_else(|| u16::from_str_radix(answer, 16).ok())
}

/// The same, where there is no firmware to talk to.
#[cfg(not(windows))]
fn stage(_arguments: &Arguments, _mok: &Mok, _signed: &[u8]) -> Result<()> {
    Err(Error::NotWindows)
}

/// Checks that the working directory holds everything this run needs, and
/// that the payload named on the command line is an EFI application.
///
/// # Errors
///
/// Fails if any of them is missing.
fn preflight(arguments: &Arguments) -> Result<()> {
    preflight_in(Path::new("."), &arguments.payload, arguments.lite)
}

/// Directory-parameterized preflight check so host tests can verify both
/// normal (requires `tcglog.ib`) and lite (does not require `tcglog.ib`)
/// requirements.
///
/// # Errors
///
/// Fails if any required companion file is missing or `payload` is not an
/// existing `.efi` file.
fn preflight_in(dir: &Path, payload: &Path, lite: bool) -> Result<()> {
    let required: &[&str] = if lite {
        &[LOADER, SHIM, MOK_MANAGER]
    } else {
        &[ib_tcglog::FILE_NAME, LOADER, SHIM, MOK_MANAGER]
    };

    for &name in required {
        if !dir.join(name).exists() {
            return Err(Error::Missing {
                path: PathBuf::from(name),
            });
        }
    }

    let extension = payload
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("efi"));

    if !payload.exists() || !extension {
        return Err(Error::NotAnEfi {
            path: payload.to_path_buf(),
        });
    }

    Ok(())
}

/// Reads a whole file, naming it if that fails.
///
/// # Errors
///
/// Fails if the file cannot be read.
fn read(name: &str) -> Result<Vec<u8>> {
    let path = Path::new(name);
    std::fs::read(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })
}

/// Widens ASCII for the interfaces that take wide strings.
#[cfg(windows)]
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Prints an error and everything that caused it.
fn report(error: &Error) {
    eprintln!("ib-install: {error}");

    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        eprintln!("  caused by: {cause}");
        source = cause.source();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use clap::Parser as _;

    use super::{Arguments, LOADER, MOK_MANAGER, SHIM, preflight_in};
    use crate::error::Error;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn cli_parses_lite_flag_and_normal_default() {
        let normal = Arguments::try_parse_from(["ib-install", "payload.efi"])
            .expect("normal args parse");
        assert!(!normal.lite);
        assert_eq!(normal.payload.as_os_str(), "payload.efi");

        let lite = Arguments::try_parse_from(["ib-install", "--lite", "payload.efi"])
            .expect("lite args parse");
        assert!(lite.lite);
        assert_eq!(lite.payload.as_os_str(), "payload.efi");
    }

    #[test]
    fn preflight_skips_tcglog_requirement_in_lite_mode_only() {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ib_install_preflight_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        for name in [LOADER, SHIM, MOK_MANAGER] {
            fs::write(dir.join(name), b"stub").expect("write companion");
        }
        let payload = dir.join("uefi-boot-ib-payload.efi");
        fs::write(&payload, b"payload").expect("write payload");

        // Without tcglog.ib, normal preflight fails and lite preflight succeeds.
        let normal_err = preflight_in(&dir, &payload, false)
            .expect_err("normal preflight must require tcglog.ib");
        assert!(matches!(
            normal_err,
            Error::Missing { ref path } if path.as_os_str() == ib_tcglog::FILE_NAME
        ));
        preflight_in(&dir, &payload, true)
            .expect("lite preflight must succeed without tcglog.ib");

        // With tcglog.ib present, normal preflight succeeds too.
        fs::write(dir.join(ib_tcglog::FILE_NAME), b"log").expect("write tcglog");
        preflight_in(&dir, &payload, false).expect("normal preflight succeeds with tcglog.ib");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn parse_offset_accepts_lite_keyword_and_sentinel() {
        use super::parse_offset;

        assert_eq!(parse_offset("lite"), Some(ib_config::LITE_PROFILE_SENTINEL));
        assert_eq!(parse_offset("LITE"), Some(ib_config::LITE_PROFILE_SENTINEL));
        assert_eq!(
            parse_offset("0xFFFF"),
            Some(ib_config::LITE_PROFILE_SENTINEL)
        );
        assert_eq!(
            parse_offset("0xffff"),
            Some(ib_config::LITE_PROFILE_SENTINEL)
        );
        assert_eq!(
            parse_offset("65535"),
            Some(ib_config::LITE_PROFILE_SENTINEL)
        );
        assert_eq!(parse_offset("0x1b"), Some(0x1b));
        assert_eq!(parse_offset("1b"), Some(0x1b));
        assert_eq!(parse_offset("27"), Some(27));
    }

    #[cfg(windows)]
    #[test]
    fn lite_stage_skips_setup_validation_and_stages_sentinel_with_mok_flow() {
        use super::stage_with;
        use crate::mok::EnrollOutcome;

        let mut ask_called = false;
        let mut validate_called = false;
        let mut enroll_called = false;
        let mut deployed_cfg = None;
        let mut deployed_fallback = None;

        // 1. Lite via --lite CLI flag: neither ask_offset nor validate_setup is called.
        let (cfg, outcome, letter) = stage_with(
            true,
            b"mok-der-cert",
            || {
                ask_called = true;
                Ok(0x1b)
            },
            |_offset| {
                validate_called = true;
                Err(Error::NoSetupVariable)
            },
            || {
                enroll_called = true;
                Ok(EnrollOutcome::StageOnEspFallback { variable: "MokNew" })
            },
            |config, mok_fallback| {
                deployed_cfg = Some(config);
                deployed_fallback = mok_fallback.map(<[u8]>::to_vec);
                Ok('S')
            },
        )
        .expect("lite --lite staging must succeed without Setup variable");

        assert!(!ask_called, "--lite must skip interactive offset prompt");
        assert!(!validate_called, "--lite must skip Setup validation");
        assert!(enroll_called, "--lite must still perform MOK enrollment");
        assert!(cfg.is_lite());
        assert_eq!(deployed_cfg, Some(ib_config::Config::new(ib_config::LITE_PROFILE_SENTINEL)));
        assert_eq!(deployed_fallback.as_deref(), Some(&b"mok-der-cert"[..]));
        assert_eq!(outcome, EnrollOutcome::StageOnEspFallback { variable: "MokNew" });
        assert_eq!(letter, 'S');

        // 2. Lite via stdin sentinel 0xFFFF / "lite": validate_setup is skipped.
        let mut validate_called_sentinel = false;
        let (cfg_sentinel, outcome_sentinel, _) = stage_with(
            false,
            b"mok-der-cert",
            || Ok(ib_config::LITE_PROFILE_SENTINEL),
            |_offset| {
                validate_called_sentinel = true;
                Err(Error::NoSetupVariable)
            },
            || Ok(EnrollOutcome::EnrolledNvram),
            |config, mok_fallback| {
                assert!(config.is_lite());
                assert!(mok_fallback.is_none());
                Ok('T')
            },
        )
        .expect("sentinel 0xFFFF must route to lite without Setup validation");

        assert!(!validate_called_sentinel);
        assert!(cfg_sentinel.is_lite());
        assert_eq!(outcome_sentinel, EnrollOutcome::EnrolledNvram);

        // 3. Normal path still calls validate_setup and propagates Setup offset.
        let mut validated_offset = None;
        let (cfg_normal, _, _) = stage_with(
            false,
            b"mok-der-cert",
            || Ok(0x1b),
            |offset| {
                validated_offset = Some(offset);
                Ok(crate::firmware::SetupOffsetCheck {
                    setup_len: 0x40,
                    offset,
                    value: crate::firmware::TCG_2_0,
                })
            },
            || Ok(EnrollOutcome::AlreadyEnrolled),
            |config, mok_fallback| {
                assert!(!config.is_lite());
                assert_eq!(config.tcg_spec_offset(), 0x1b);
                assert!(mok_fallback.is_none());
                Ok('U')
            },
        )
        .expect("normal path must validate Setup and stage offset");
        assert_eq!(validated_offset, Some(0x1b));
        assert!(!cfg_normal.is_lite());
    }
}
