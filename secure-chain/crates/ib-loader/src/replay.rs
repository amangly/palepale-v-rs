//! Replaying a `tcglog.ib` dump into the platform's PCR0 through PCR7.
//!
//! The dump is read from the root of the boot volume by the caller. Its events
//! are extended in log order across every active PCR bank the TPM reports (and
//! that the dump carries), which is the only order that reproduces the values
//! the platform it was taken from ended up with.
//!
//! A replay lands on those values only when nothing has extended the PCRs yet.
//! Firmware that measures its own boot gets there first on real hardware, so the
//! state each bank's PCRs start in is reported rather than corrected.

use alloc::vec::Vec;

use ib_tcglog::{Algorithm, Bank, Dump, PCR_COUNT};
use ib_tpm_crb::Tpm;
use ib_tpm2::{BANK_COUNT_MAX, Digest, capability, pcr};
use uefi::println;

use crate::error::{Error, Result};

/// Placeholder digest used to initialize the fixed-capacity per-event digest array.
const EMPTY_DIGEST: Digest<'static> = Digest {
    algorithm: Algorithm::from_id(0),
    bytes: &[],
};

/// Replays `dump` into the TPM, extending every event it records in log order
/// across every active PCR bank reported by the TPM that is present in `dump`.
///
/// # Errors
///
/// Fails if the TPM's active PCR banks cannot be queried, if no usable bank is
/// present (or if SHA-256 is active on the TPM but absent from the dump), if
/// the dump cannot be walked, or if the TPM refuses a command.
pub fn run(tpm: &mut Tpm, dump: &Dump<'_>) -> Result<()> {
    let active = allocated(tpm)?;
    if active.is_empty() {
        return Err(Error::Tcg2(ib_tcg2::Error::NoBanks));
    }

    let banks = select_banks(&active, dump)?;

    println!(
        "insecure-boot: replaying {} events from {} across {} active bank(s)",
        dump.event_count(),
        ib_tcglog::FILE_NAME,
        banks.len()
    );
    println!("  startup locality: {}", dump.startup_locality());
    if dump.startup_locality() != 0 {
        println!("  PCR0 was reset to that locality, which extending cannot reproduce");
    }

    for bank in &banks {
        println!(
            "  bank:             {}, {} bytes per digest",
            bank.algorithm(),
            bank.digest_size()
        );
        survey(tpm, bank)?;
    }

    let extended = extend(tpm, dump, &banks)?;
    println!(
        "  extended:         {extended} of {} events across {} bank(s)",
        dump.event_count(),
        banks.len()
    );

    Ok(())
}

/// Queries the TPM for its active (allocated) PCR banks.
fn allocated(tpm: &mut Tpm) -> Result<Vec<Algorithm>> {
    let mut command = [0_u8; capability::COMMAND_CAPACITY];
    let mut reply = [0_u8; capability::REPLY_CAPACITY];
    let mut banks = [Algorithm::from_id(0); BANK_COUNT_MAX];

    let len =
        capability::pcrs(&mut command).ok_or(Error::CommandTooLong("TPM2_GetCapability"))?;
    let len = tpm.transmit(command.get(..len).unwrap_or_default(), &mut reply)?;
    let count = capability::banks(reply.get(..len).unwrap_or_default(), &mut banks)?;

    Ok(banks.get(..count).unwrap_or_default().to_vec())
}

/// Matches the TPM's active banks against the banks recorded in `dump`,
/// preserving the TPM's active bank order and deduplicating entries.
///
/// If SHA-256 is active on the TPM, its absence from `dump` remains a hard
/// error so existing SHA-256 replay semantics are preserved verbatim.
fn select_banks<'a>(active: &[Algorithm], dump: &Dump<'a>) -> Result<Vec<Bank<'a>>> {
    let mut selected: Vec<Bank<'a>> = Vec::new();

    for &algorithm in active {
        if selected.iter().any(|bank| bank.algorithm() == algorithm) {
            continue;
        }

        match dump.bank(algorithm) {
            Ok(bank) => selected.push(bank),
            Err(ib_tcglog::Error::MissingBank(_)) if algorithm != Algorithm::SHA256 => {
                println!(
                    "  bank:             {algorithm} (active in TPM, absent from dump; skipped)"
                );
            }
            Err(error) => return Err(Error::from(error)),
        }
    }

    if selected.is_empty() {
        let missing = active.first().copied().unwrap_or(Algorithm::SHA256);
        return Err(Error::Dump(ib_tcglog::Error::MissingBank(missing)));
    }

    Ok(selected)
}

/// Reports whether anything has extended the PCRs yet in `bank`, since only a
/// TPM whose PCRs are still at their reset values can end up holding the
/// dump's.
fn survey(tpm: &mut Tpm, bank: &Bank<'_>) -> Result<()> {
    let mut used = None;
    for index in 0..PCR_COUNT {
        if value(tpm, index, bank.algorithm())?
            .iter()
            .any(|byte| *byte != 0)
        {
            used = Some(index);
            break;
        }
    }

    match used {
        None => println!(
            "    {} PCR0-7 are all zero, so the replay starts where the platform did",
            bank.algorithm()
        ),
        Some(index) => println!(
            "    {} PCR{index} is already non-zero, so the replay starts above it",
            bank.algorithm()
        ),
    }

    Ok(())
}

/// Extends every event the dump records into the PCR it names across every bank
/// in `banks`, in log order, and reports how many events were extended.
fn extend(tpm: &mut Tpm, dump: &Dump<'_>, banks: &[Bank<'_>]) -> Result<u32> {
    let mut command = [0_u8; pcr::EXTEND_CAPACITY];
    let mut reply = [0_u8; pcr::REPLY_CAPACITY];
    let mut extended = 0;

    for event in dump.events() {
        let event = event?;
        if !event.extends_pcr() {
            continue;
        }

        let mut digests = [EMPTY_DIGEST; BANK_COUNT_MAX];
        let mut count = 0;
        for bank in banks {
            let Some(slot) = digests.get_mut(count) else {
                break;
            };
            *slot = Digest {
                algorithm: bank.algorithm(),
                bytes: event.digest(bank.algorithm())?,
            };
            count += 1;
        }

        let digests = digests.get(..count).unwrap_or_default();
        let len = pcr::extend(&mut command, event.pcr_index(), digests)
            .ok_or(Error::CommandTooLong("TPM2_PCR_Extend"))?;

        let len = tpm.transmit(command.get(..len).unwrap_or_default(), &mut reply)?;
        ib_tpm2::accepted(reply.get(..len).unwrap_or_default())?;

        extended += 1;
    }

    Ok(extended)
}

/// Reads the value PCR `index` currently holds in the `algorithm` bank.
fn value(tpm: &mut Tpm, index: u32, algorithm: Algorithm) -> Result<Vec<u8>> {
    let mut command = [0_u8; pcr::READ_CAPACITY];
    let mut reply = [0_u8; pcr::REPLY_CAPACITY];

    let len =
        pcr::read(&mut command, index, algorithm).ok_or(Error::CommandTooLong("TPM2_PCR_Read"))?;
    let len = tpm.transmit(command.get(..len).unwrap_or_default(), &mut reply)?;

    Ok(pcr::value(reply.get(..len).unwrap_or_default())?.to_vec())
}
