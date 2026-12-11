# Plan / ledger coverage audit — continuation round 1

## Decision

The complete ledger remains **139 rows: 22 tested, 46 reviewed, 18 ported, 53 pending**. No row is promoted or rewritten by this audit. Both fresh offline-metadata reviews remain incomplete after provider-quota interruptions. The corrected source, tests and clean review packets remain frozen.

This is a coordinator metadata audit, not implementation, registration, source review, compilation or runtime verification. It advances the plan by reconciling its inventory claims against current paths and raw-byte identities.

## Evidence

- [Full audit](<../target/coordinator-plan-coverage-r1-02/report.json>): 587019 bytes, SHA256 `d4fc39aa10a60415e5160f843c59e1ccf8c2cc823726497bbeac399bbb2e72a5`.
- [Compact summary](<../target/coordinator-plan-coverage-r1-02/summary.json>) and [scoped discovery manifest](<../target/coordinator-plan-coverage-r1-02/discovery.json>) retain row-level results and the four explicit discovery roots.
- [Unchanged ledger before-image](<../target/coordinator-plan-coverage-r1-02/before__FILE_MAP.tsv>): SHA256 `24644eb06f3e224664c93bce4c98d0e436fcc4cb60dbb098736cab942a570d49`.
- [First metadata-attempt failure](<../target/coordinator-plan-coverage-r1-01/failure.json>) is retained. This host lacks the invoked `SHA256.HashData` method. The separate second attempt used compatible `SHA256.Create().ComputeHash(byte[])` on the same raw-byte buffer; it did not run project code or overwrite the failed attempt.

Every existing reference/target identity selected by the audit was rechecked after collection. All 32 live/copy inputs of the offline correction freeze also matched. These are bounded before/after observations, not an atomic repository snapshot.

## First-party discovery

| Explicit tree | Observed files | Mapped files | Unmapped files | Physical lines |
|---|---:|---:|---:|---:|
| shared | 6 | 6 | 0 | 103 |
| hyperv-attachment source | 53 | 53 | 0 | 2672 |
| UEFI source | 32 | 32 | 0 | 2010 |
| usermode source | 35 | 33 | 2 | 2700 |
| **Total** | **126** | **124** | **2** | **7485** |

All 124 mapped first-party paths occur in the scoped discovery. The two unmapped paths are:

- [diagnose.hpp](<../../hyper-reV/usermode/src/sys/diagnose.hpp>): 64 physical lines, SHA256 `6fe2ba40057257c560665e8ed6c10eb77c6048b05d891dd07f9cf3c01125354d`.
- [bridge_protocol.hpp](<../../hyper-reV/usermode/src/cmd/bridge_protocol.hpp>): 170 physical lines, SHA256 `e472eaf76ed21242986f905735ca14bf1b405e4c7b8213c0679d1284d32a0497`.

No semantics or target mappings for those two files are inferred here. Their existence does not silently add ledger rows or admit implementation work.

The original plan headline of 124 files / 6918 LOC is historical. Current declared first-party ledger line counts sum to **7010**; the same 124 mapped files now contain **7251 physical lines**. Adding the two unmapped files yields **7485**. Physical lines include blank/comment lines and count a final non-LF-terminated line; these figures are not semantic LOC or a port-completion percentage.

## Nine stale line-count fields

| Ledger row | Reference | Declared | Observed |
|---|---|---:|---:|
| [76](<FILE_MAP.tsv#L76>) | [UEFI main](<../../hyper-reV/uefi-boot/src/main.cpp>) | 53 | 76 |
| [78](<FILE_MAP.tsv#L78>) | [bootmgfw implementation](<../../hyper-reV/uefi-boot/src/bootmgfw/bootmgfw.cpp>) | 138 | 143 |
| [79](<FILE_MAP.tsv#L79>) | [bootmgfw declaration](<../../hyper-reV/uefi-boot/src/bootmgfw/bootmgfw.hpp>) | 7 | 9 |
| [95](<FILE_MAP.tsv#L95>) | [attachment loader reference](<../../hyper-reV/uefi-boot/src/hyperv_attachment/hva.cpp>) | 87 | 100 |
| [108](<FILE_MAP.tsv#L108>) | [usermode main](<../../hyper-reV/usermode/src/main.cpp>) | 15 | 96 |
| [112](<FILE_MAP.tsv#L112>) | [command implementation](<../../hyper-reV/usermode/src/cmd/cmd.cpp>) | 516 | 622 |
| [113](<FILE_MAP.tsv#L113>) | [command declaration](<../../hyper-reV/usermode/src/cmd/cmd.hpp>) | 6 | 8 |
| [117](<FILE_MAP.tsv#L117>) | [hook reference](<../../hyper-reV/usermode/src/hook/hook.cpp>) | 154 | 157 |
| [135](<FILE_MAP.tsv#L135>) | [kernel reference](<../../hyper-reV/usermode/src/sys/kernel.cpp>) | 67 | 73 |

These are metadata discrepancies, not newly established semantic changes. The current ledger remains frozen for the interrupted review obligations; proposed metadata corrections stay separate.

## Target-path and status reconciliation

| Crate | Tested rows | Reviewed rows | Ported rows | Pending rows |
|---|---:|---:|---:|---:|
| shared | 6 | 0 | 0 | 0 |
| ia32 | 1 | 0 | 0 | 0 |
| apic | 4 | 0 | 0 | 0 |
| pe | 6 | 3 | 0 | 0 |
| hyperv-attachment | 0 | 25 | 16 | 13 |
| uefi-boot | 3 | 3 | 0 | 26 |
| usermode | 2 | 15 | 2 | 14 |
| **Total** | **22** | **46** | **18** | **53** |

- Every exact/brace-expanded ledger reference path exists. Vendor coverage is restricted to those declared paths; the vendor trees were not exhaustively inventoried.
- There are **74 distinct existing Rust target files** named by ledger expansion.
- **38 pending rows** name **23 distinct absent target files**. No non-pending row names an absent target file.
- **14 pending rows** already name existing files. Existence alone does not establish completeness, registration or review; the offline kernel subset is one example.
- The remaining pending row is [81](<FILE_MAP.tsv#L81>), an explicit eliminated-dependency/directory adaptation, not a missing Rust file.
- The IA32 brace expansion and its 35-item reference subset remain distinct from whole-file translation. Multiple rows may share one target; row counts are not Rust-file counts.

## Continuation gates

1. Preserve the [offline review record](<PORT_REVIEW_A4_KERNEL_METADATA.md>) and both quota receipts. Neither interruption supplies a verdict, finding count or semantic-read coverage. No automatic retry, model switch or schedule was launched.
2. A new provider attempt requires direct user continuation under the retained retry restriction. It must revalidate inputs and use two isolated reviews; this metadata audit does not substitute for either review.
3. Keep actual compilation, module reachability, test listing, native/Miri execution and artifact checks separate from authored-source counts. This round runs none of them and changes no source, tests, wiring or compiler settings.
4. Resolve the two unmapped-reference decisions and nine stale metadata fields explicitly before claiming an exhaustive current-source ledger. No mapping or semantic parity is invented here.
5. The active goal is `goal-f86f2118-a24b-4771-a852-0d6c70c1d39b`, round 1/256 at this checkpoint. The earlier 16/16 goal is historical. The overall objective remains incomplete and active.

## Discovery limitations

Four initial root-anchored forward-slash glob patterns returned no matches. Existing native-Windows subtree paths were then verified and queried with `**/*`, producing the inventory above. The empty first results were not treated as absence evidence. The returned file lists were transcribed into the discovery manifest and each listed file was checked; this is not a provider-signed listing. No unrelated directory, credential store, service or network target was inspected.
