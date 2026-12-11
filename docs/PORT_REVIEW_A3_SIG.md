# A3 signature descriptors — source handoff 194

## Status and retained identity

The explicitly restarted `a3-sig-port194b` (`antigravity/gemini-4-neon`, high) completed the unregistered [signature leaf](<../crates/uefi-boot/src/sig/mod.rs>) against the [primary catalog](<../../hyper-reV/uefi-boot/src/sig/sig.hpp>). The coordinator verified all four raw handoff hashes and unchanged CPU, library/entry and callback roots. Its single ledger row is **ported**, not reviewed or tested. Scoped rustfmt and rustfmt-check each exited 0 according to the worker; no Cargo, native, Miri, probe or scratch compilation was run.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| [Partial before](<../target/a3-sig-port-t194/sig-mod.rs.before>) | 61671 | `5dbba9a2da01915da5a81849b26a9e9f85cae7625a5c270ad0e59cc60d1bbc55` |
| [Delivered source](<../crates/uefi-boot/src/sig/mod.rs>) | 66299 | `4ea63d258916497bc1df90a6dc1ac5cea17f3c96b3770d49c18d2c3605fff00d` |
| [Retained after](<../target/a3-sig-port-t194/sig-mod.rs.after>) | 66299 | `4ea63d258916497bc1df90a6dc1ac5cea17f3c96b3770d49c18d2c3605fff00d` |
| [Before/after diff](<../target/a3-sig-port-t194/before-after.diff>) | 11378 | `7420173a79d4c2561dcca2f096b5b165059392fc2df21b2466a5522b18641380` |

The before snapshot also matches the coordinator's earlier [quota-interrupted copy](<../target/coordinator-quota-checkpoint-20261208-2027/sig-mod.rs.partial>). It is a partial-source baseline, not a historical successful test result.

## Interface and deliberate adaptation

`Rel` retains signed i16 fields and C++ conversion to u32, including negative values becoming large unsigned offsets. `Info<N>` owns a compile-time pattern and optional metadata. `find`, `find_mut` and `find_range` follow the relative displacement only for present metadata with `deref = true`; `addr` and `addr_mut` follow any present metadata. Here `deref` means relative decoding, not an indirect pointer-slot read. All seven literal signatures and their metadata are represented.

[PORTING §5 #42](<PORTING.md>) explicitly approves the five `Info` safe-view `Option<usize>` methods; #41 separately governs relative decoding and omitted incidental CR0 transitions. Match zero stays distinct from miss. The four displacement bytes are validated separately from the resolved numeric target, which may wrap or lie outside the view. No preferred image base is added, and no raw pointer escapes a borrowed slice.

## Source-derived witnesses and next gate

Seven retained test functions cover independent literal/metadata pins, asymmetric signed conversions, find/addr branch differences, all seven patterns in PE/range views with viable data-section controls, zero/miss/wrapping i32 extremes, last-valid matches and malformed displacement spans, and explicitly aligned-plus-offset fixtures for all four displacement alignments. These are authored, unexecuted cases.

Fresh isolated reviewers `a3-sig-review201` and `a3-sig-review202` are now active on the same configured Gemini-high route after correction 199 delivered a stable 79238-byte scan dependency, `85e1df4c7ee704ca154be11ce88ea26937c233e5a2b35815e3419cdda5b48aa5`. They receive complete new source, raw diff, primary references, current rules and bounded dependencies, not this handoff or implementation explanations. The scan dependency observed by 194b was 52095 bytes, `ca80507099eea025ea750519b030b5887d10557913308544d5c0e25658a47634`; it does not replace the reviewers' current dependency pin.

## Reviews 201/202 and correction 211

Review 201 returned **0C/0H/1M/2L**: the complete `Info` API adaptation lacked explicit authority and future-caller proof; serialization wording and built-image data-filter controls needed precision. Review 202 independently returned **0C/0H/1M/2L**: small buffers rejected both the correct negative i16-to-u32 offset and the incorrect zero-extended offset, leaving that conversion unobserved; direct PE offset-zero and mutable miss/empty controls were also incomplete. These are static gaps, not executed failures. Signed #42 supplies narrow API authority while retaining raw `CodeRange` provenance, one-allocation, initialization, stability, borrow-end and independent target-validation obligations. `CURR_CPU_ID_GS_OFF` remains match-site plus a four-byte GS immediate, not a RIP target or blanket CRT-copy exemption.

Correction 211 now has [current source](<../crates/uefi-boot/src/sig/mod.rs>) and [after snapshot](<../target/a3-sig-scan-fix-t211/sig_mod.rs.after>) of **76969 bytes**, SHA-256 `230dd26f6b3e4e1e829ba56cce1dd28a362b2dd50d2d9ef9f7f0f8e7a48ed676`. Its [before snapshot](<../target/a3-sig-scan-fix-t211/sig_mod.rs.before>) matches the 66299-byte baseline above; [diff](<../target/a3-sig-scan-fix-t211/sig_mod.rs.diff>) is 17361 bytes, `7228fcc47fd74da352998428c3fad11d0e58916c0300bbe3c6972314cc83606d`. Coordinator checks match all identities and the unchanged library root.

All seven test names and prior assertions remain. Additions use heap-backed `0x8010` range / `0x8210` PE fixtures with disjoint positive-MAX and erroneous-zero-extended-MIN displacement windows, all five methods and both dereference branches, enabled-data filtering against the actual built PE, intact MZ at code RVA zero and mutable empty/miss checks. Production logic, public signatures and literal constants are unchanged. Scoped final formatter checks exited zero; no compilation or tests ran. Fresh isolated reviewers 215/216 now receive both full leaves and exact before/diffs without handoff/history. The matching corrected scan dependency is 79687 bytes, `74df7e24f816ad9472c6580280385fec6a1560526a9214ffda2bee8579de3dcc`.

## Closure 215/216 and registration handoff

Both fresh isolated reviewers matched all six source/before/diff identities and retained nineteen total test names. **215: 0C/0H/0M/0L. 216: 0C/0H/0M/1L**, with the single low applying only to a missing direct zero-result witness in the scan wrappers, not signature logic. The coordinator accepts both static closures and promotes the signature and scan rows to **reviewed**, not tested. The signature leaf's current identity above is unchanged.

Task 217 delivered real module registration and a scan zero-target witness without execution. Reviewer 222 confirmed the 53-name graph and identified scan native-retention/match-site-zero gaps. After its earlier quota interruption, fresh reviewer 223b returned **0C/2H/1M/1L** for the combined unit, including a medium signature gap: the intact-MZ match-site-zero fixture exercised `rel: None`, not the `Some(Rel)` branch. These are static coverage findings, not executed failures.

## Delivered test correction 228

[Current signature source](<../crates/uefi-boot/src/sig/mod.rs>) and [raw after](<../target/a3-scan-retention-t228/after/sig_mod.rs>) are **87831 bytes**, SHA-256 `bc60643cae4670e56465fbfd70f03dd39dd7f975451b2e97c620ddb1d7f35711`. The [raw before](<../target/a3-scan-retention-t228/before/sig_mod.rs>) preserves the previous 76969-byte identity. The [diff](<../target/a3-scan-retention-t228/diffs/sig_mod.rs.diff>) is **13098 bytes**, `401676ccc5eac4c2410174df037d1885f799ef5882f81e1557bb41b0f9fb72f0`; coordinator hashes match all four.

The existing zero/miss test now exercises intact-MZ match-site zero with `Some(Rel)`, both dereference branches and actual `find`/`addr` const/mut methods, zero/nonzero resolved values, nonzero match-site and perturbed-miss controls on normal and explicitly odd-offset backing. Every prior assertion and all seven names remain; production bytes and signatures are unchanged. Fresh isolated reviewers 232/233 assess both complete leaves and parent wiring. The [scan record](<PORT_REVIEW_A3_SCAN.md>) retains formatting failures/correction and unchanged 53-name source inventory.

Old 34-test callback captures remain immutable and unadmitted. A new capture must use current reviewed inputs and **53 = 34 CPU/EFI/callback + 12 scan + 7 signature**; source inventory, actual listing, compilation/emission, default-Miri and firmware execution remain separate gates.

## Review results 232/233

Both reviewers independently verified the exact paired source/before/diff identities and unchanged production prefixes. **232: 0C/1H/0M/0L**, with its sole finding in scan's native pointer/null retention assertion; **233: 0C/0H/0M/1L**. No production signature defect is reported. The scan-only compiler-lint prediction is accepted for bounded task 239 and fresh closure, as recorded in the [scan review](<PORT_REVIEW_A3_SCAN.md>).

The low notes that the first `.hdr` signature fixture uses ordinary `Vec<u8>` rather than an explicitly aligned baseline, while the deliberately odd-backed block covers every new `Some(Rel)` combination but not all `rel: None` / nonzero-match controls repeated elsewhere. This is a documented optional matrix extension: the current code makes no false even-alignment assertion, the explicit odd layout is valid, and all required new relative branches have viable zero/nonzero/miss controls. No assertion is removed, and no aligned-baseline coverage is claimed for ordinary `Vec<u8>`. Existing tests and the pending execution inventory stay unchanged.
