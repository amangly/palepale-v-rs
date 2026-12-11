# PE byte-export source boundary — implementation 252h

## Signed scope and dispatch

The [signed §5 #48 contract](<PORT_INTERFACE_PE_EXPORT_BYTES.md>) grants an additive, allocation-free exact-byte export iterator and lookups while preserving existing UTF-8 behavior. [Dump252g source review](<PORT_REVIEW_A4_DUMP.md>) closed before this dependency edit was admitted. Kernel consumers, privileged operations, module registration and compilation/runtime are outside this unit.

Gemini-high `pe-export-port252h` is assigned task252 on **antigravity/gemini-4-neon/high**, with writes restricted to [export traversal](<../crates/pe/src/export.rs>), [image forwarders](<../crates/pe/src/image.rs>), [public reexports](<../crates/pe/src/lib.rs>), append-only [PE integration tests](<../crates/pe/tests/pe_tests.rs>) and its assigned evidence directory. The lead makes no source/test edits.

The [dispatch freeze](<../target/coordinator-pe-export-dispatch-252h-01/snapshot.json>) is **24177 B**, SHA256 `a8fa5bbfaab1133cb72b2445b5e9f4ce8617a3404dedb3d05bbdd4382e68ea15`, created2026-12-09T12:06:06+08:00. It retains41 raw source/copy identities: four editable before-images and37 read-only inputs. The full TESTING file is identity-only outside the [4366-byte relevant PE excerpt](<../target/coordinator-pe-export-dispatch-252h-01/TESTING-pe.md>); the dump guard is hash-only for this implementer. Installed primary documentation may support a concrete language/library claim without authorizing a compiler probe.

| Editable baseline | Bytes | SHA256 |
| --- | ---: | --- |
| [Export traversal](<../target/coordinator-pe-export-dispatch-252h-01/input-12__export.rs>) | 7864 | `36086af613840123e15661ee7807aa18370ea75693afec1e521bb294acc311e5` |
| [Image views](<../target/coordinator-pe-export-dispatch-252h-01/input-15__image.rs>) | 15815 | `88d18c8a07e6c39032a05df16255ede368d038bd7da4fc711a0aaac0692c54c1` |
| [Crate root](<../target/coordinator-pe-export-dispatch-252h-01/input-14__lib.rs>) | 899 | `21060eb6049627fc11805aee4e940152d41c4a643d134bd08c17c4d9624f62ee` |
| [Locked test prefix](<../target/coordinator-pe-export-dispatch-252h-01/input-18__pe_tests.rs>) | 83435 | `1828efa44e2d7b3a7b8749df3a45aea63612eaab1a3bb68e3dd96ae5669768ae` |

The original2232-line test prefix and17 authored names stay byte-identical. Five signed appended names would produce21 default/22 alloc source names; this is an intended source inventory, not an observed test listing. Required semantics include byte-exact identity, first duplicate match, receiver-bounded mutable-owner reborrows, invalid-UTF8 continuation only in the new iterator, full table bounds, skip-before-name-validation, fusion, wrapping ordinals and half-open forwarder bounds.

## Gates and status

- Implementation and raw before/after/diff collection: **collected, source-only**; see the collection below.
- Initial isolated reviews: **collected with actionable findings** from `pe-byte-review-a252h` and `pe-byte-review-b252h`, both on `antigravity/gemini-4-neon/high`. Each received complete units/before/diffs; actual read coverage is narrower and explicitly recorded below. A's later method-resolution correction was coordinator-directed, not a new blind verdict. The two-file252i correction and both fresh isolated complete-unit reviews are collected; each new reviewer reports0C/0H/0M/0L. Final source closure is recorded below.
- Current-source native compilation, test listing/execution and Miri: **not admitted or run**. Only selected stable scoped rustfmt and read-only git are admitted, with actual exits/environment/raw UTF-8 streams retained. Scratch copies grant no execution.
- Ledger at dispatch: **139 = 25 tested /43 reviewed /18 ported /53 pending**. At collection only the three [PE mapped rows17/19/21](<FILE_MAP.tsv#L17-L21>) change `tested`→`ported`: **139 = 22 tested /43 reviewed /21 ported /53 pending**. Old execution remains historical, not a pass for changed bytes. Two-review source convergence can permit `reviewed`; current-source execution needs separate admission before `tested`. Other ledger rows are unchanged.

## Independent source collection

The [collection](<../target/coordinator-pe-export-collection-252h-01/result.json>) is **237464 B**, SHA256 `192ae720ee61bc7e2f2e430abfc0a05703eada239c2c72da0277ed4204b8141d`. It rechecks all41 frozen copies/37 read-only source pins before ledger edits, retains the four before/current sources and diffs, reconstructs each current file from its complete unified delta, and retains12 worker command records/24 strictly decoded UTF-8 streams. These are metadata/formatting observations, not compilation or runtime.

| Current source | Bytes / LF lines | SHA256 |
| --- | ---: | --- |
| [Export traversal](<../crates/pe/src/export.rs>) | 9977 /309 | `3d87f01da55cbe003ab1eb933b9d96991740d43ace67810248b2ad6226bc992c` |
| [Image views](<../crates/pe/src/image.rs>) | 17055 /519 | `f9eb746b7c9422fb9872f43dbf346c67ce066d4e2c3f2087d62f75b42256d7f9` |
| [Crate root](<../crates/pe/src/lib.rs>) | 933 /27 | `53c59b32104c09171193980917cb2c925ba00fac8b2058afd714986c06e6796a` |
| [Integration tests](<../crates/pe/tests/pe_tests.rs>) | 131880 /3652 | `755780ed4ed56c0253797ee067c06cb0728a5b13fc9acc92fadac58bdbc41a07` |

The2232-line prefix is byte-identical; the five signed additions make22 source names (21 default/one alloc-gated). No appended ignore/cfg/lint-allow attributes were found. Exact diffs have6/3/1/1 hunks for export/image/root/tests respectively; aggregate tracked git-stat output describes only the tracked root file, not the complete change.

### Preserved command failures and provenance limits

- Direct stable formatter version is `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`; the retained version stream is46 bytes. Individual final checks for export/image/root and the corrected tests return0. The initial test formatter check returns1 with1651 stdout bytes/empty stderr, preserving three formatting hunks; the subsequent check returns0. Git diff exits1 mean observed differences, not a failed build; LF/CRLF advisories remain in the raw streams.
- The [worker clarification](<../target/coordinator-pe-export-collection-252h-01/worker-provenance-addendum.json>) discloses **no retained raw intermediate input snapshot** for the failed formatter check. The reported three manual line-wrap edits occur only after the locked prefix. The failure transcript survives, but reconstructed pre-format text would be inference, not an original checkpoint.
- [Original post-verification](<../target/pe-export-bytes-t252h/post_verify.json>) retains a PowerShell single-item `.Count` error: the sole four-key dictionary was counted as4 alloc-gated tests. [Corrected v2](<../target/pe-export-bytes-t252h/post_verify_v2.json>) wraps the selection in an array and reports1. The22 ordered names stay unchanged. No source or command rerun was used for that metadata correction.
- Parent/effective environment maps are selected subsets; the worker reports unchanged inheritance, not a separately sampled child environment. In particular `MIRIFLAGS`, `PAGER`, `EDITOR` and other unselected variables are **unknown**, not absent. These records admit no build/Miri run. Root rustfmt used `--check` without a verbose traversal log; no per-sibling opened-file inventory is claimed.

## Fresh isolated review packet

The [packet](<../target/coordinator-pe-export-review-252h-01/snapshot.json>) is **29801 B**, SHA256 `2e936bd465c842b60333f21e22d74bc5efbc372050db75d8d148f59a5b78a998`:46 A-eligible inputs,47 B-eligible inputs. It contains full current/before sources and diffs, the signed interface, current normative projections with only historical status/provenance clauses removed, primary C++ headers/tests and direct PE dependencies. Only B gets the relevant TESTING excerpt. Worker summaries/command records and all reviewer/coordinator findings are excluded. Reviews are read-only; current source stays frozen. Their actual semantic-read coverage and findings are preserved separately from hash identity checks below.

## Initial review receipts and adjudication

- [A's original receipt](<../target/coordinator-review-results-pe252h-01/reviewer-A.received-summary.json>):0C/0H/0M/1L, compact undeclared-directory fixture. Its broad clean-compilation prediction was not compiler evidence and was incorrect.
- [A's directed addendum](<../target/coordinator-review-results-pe252h-01/reviewer-A.method-resolution-addendum.json>):1CRITICAL predicted method-resolution failure at the owned-field `self.inner.fuse()` call. It explicitly retracts the initial compilation/legacy-fusion interpretation; the original receipt remains unchanged. The coordinator supplied the concrete question and selected installed primary references, so this is not independent blind confirmation.
- [B's isolated receipt](<../target/coordinator-review-results-pe252h-01/reviewer-B.received-summary.json>):1C/0H/1M/2L. B independently identifies the consuming-method collision, compact fixture gap, missing narrow-wrapping directory-range witness, and incomplete combined-check notes. B received no A/coordinator findings.
- Coordinator accepts four merged items: **HIGH** compilation blocker, **MEDIUM** compact fixture, **LOW** wrapping witness and **LOW** coverage disclosure. Both reviewers' original CRITICAL classifications remain in their receipts; coordinator severity reflects a predicted compile-blocking source defect, not an observed runtime/security incident. The compact fixture was LOW to A and MEDIUM to B; both are preserved.

The selected stable Reference searches inherent/visible-trait methods per ordered receiver candidate, not all inherent methods globally. For the owned field, consuming `Iterator::fuse(self)` precedes the inherent autoref helper; moving this non-Copy field through a mutable borrow predicts E0507. The seven calls where the receiver is already `&mut ExportBytesIter` instead select the inherent helper first. Renaming the private helper and its eight calls avoids the collision; adding Copy/clone or dropping an adapter would not establish cursor exhaustion. No compiler was run.

Both reviewers semantically read production current/before/diffs and the appended tests plus relevant old helpers/export fixtures. Portions of the unchanged non-export test prefix were hash/byte-equality checked, not semantically re-audited; A also read nine non-export C++ headers by identity only. A read test-diff headers/selected lines; B read its first200 lines and compared all1420 additions against the fully read tail. This is not a claim that all46/47 inputs were semantically read. Fresh correction reviews must explicitly cover complete current changed units, with any remaining gaps held open.

## Correction252i dispatch

The [raw pre-correction checkpoint](<../target/coordinator-pe-export-correction-252i-01/before.json>) is36092 B, SHA256 `e7764f55740e3ba9c4f6fef94dfe47ea59b90edc24114ec216aae1e1371e3e8e`:47 immutable review-packet checks,16 before-images (including original receipts) and six installed-primary-document snapshots. These primary snapshots are post-receipt identities, not contemporaneous reviewer read logs.

Current [AGENTS](<../AGENTS.md>) and [PORTING](<PORTING.md>) now require explicit receiver-candidate reasoning; [TESTING](<TESTING.md#L65>) requires viable compact trailing bytes, repaired-declaration control, narrow/wide arithmetic witness and honest combined-check disclosure. Prior normative bytes are retained. The [bounded signed correction](<PORT_CORRECTION_PE_EXPORT_BYTES_252I.md>) admits only private helper/call renaming and strengthening the existing appended malformed-directory test, preserving every previous assertion, all22 names and the original83435-byte prefix.

Gemini-high `pe-byte-fix252i` runs under the [dispatch freeze](<../target/coordinator-pe-export-fix-dispatch-252i-01/snapshot.json>):27131 B, SHA256 `4f888d89f2e8dbc7a0d40716f365bc684948e23aac417bc7cd122b621309a76d`,48 inputs (two editable/46 read-only), plus the4741-byte PE TESTING excerpt. Only [export traversal](<../crates/pe/src/export.rs>) and [the appended test tail](<../crates/pe/tests/pe_tests.rs>) are writable. Source and intermediate formatter inputs must be retained before checks/corrections; no intermediate reconstruction substitutes for a missing capture. Image/root, manifests, consumers and hardware remain unchanged. The lead makes no implementation edits.

Ledger remains **139 =22 tested/43 reviewed/21 ported/53 pending**. No build, test-list, native/Miri, compiler probe or scratch execution is admitted. The correction-dispatch state above is historical; collection is now complete and fresh review is in progress as follows.

## Correction252i collection and fresh reviews

[Fixer receipt](<../target/coordinator-pe-export-collection-252i-01/worker.received-summary.json>) and [independent collection](<../target/coordinator-pe-export-collection-252i-01/result.json>) retain the delivery. The latter is307925 B, SHA256 `134df73bb4e6f7d99c1898270e7752416755ff7d0a618210138b0db654677c25`.

| Current unit | Bytes / LF lines | SHA256 |
| --- | ---: | --- |
| [Export traversal](<../crates/pe/src/export.rs>) | 10031 /309 | `ee31c93f829e869331e1cbafe09b12e3cd72debc047e7806e3a89c973722abdd` |
| [PE integration tests](<../crates/pe/tests/pe_tests.rs>) | 134962 /3714 | `d676544fd715dea70f80bce2007c35fa6c4dd10588307ea85df9991641e250cd` |

The coordinator verifies48 frozen copies and46 unchanged read-only live inputs. Both raw correction deltas reconstruct their delivered files exactly (four/six hunks); the exported source changes only the private helper and its eight call sites. Test bytes outside the existing third appended test are identical, as are the original83435-byte prefix and ordered22 source-test names. The two retained pre-format inputs equal the final bytes. Image forwarders and root reexports remain at their252h identities.

All five command records and ten raw streams were checked against recorded hashes, sizes and strict UTF-8 text. Direct stable rustfmt version/check each exited0; the sole two-file `--check --edition 2024` attempt had empty stdout/stderr. Both read-only no-index diffs exited1 for actual changes, with four retained LF-to-CRLF advisories; tracked-only git status exited0 and is not an untracked-file inventory. No command was rerun by the coordinator. Parent/effective selected environments match in the worker's inherited-process records, not by a separate child probe; unselected variables remain unknown. No compiler/runtime outcome follows from formatting or preserved metadata.

Fresh Gemini-high `pe-byte-review-a252i` and `pe-byte-review-b252i` are running from the [50A/51B-input isolated packet](<../target/coordinator-pe-export-review-252i-01/snapshot.json>),41300 B, SHA256 `ab91bbcfc424f93a0825b68452d76341b9d52ac4b58eb3f193ed5f5faaa70c66`. Each receives all four complete current units and original before-images; export/tests additionally have the full pre-correction sources and both sequential deltas. Image/root retain their original direct deltas. The packet includes current norms, signed contract, direct PE dependencies and primary C++ headers/tests; only B receives the4741-byte PE TESTING excerpt. The earlier exact eight historical status/provenance clauses are stripped from the current PORTING projection, with the new normative requirements retained.

Reviewers receive no implementation rationale, correction plan, command records, coordinator findings or earlier/peer verdicts. They must semantically read all3714 current test lines and complete production units, all initial/correction deltas and before-body changes; byte-identical unchanged regions may share a semantic reading only after explicit mapping. Any remaining unread ranges stay open rather than becoming a complete-read claim. [Reviewer B's received report](<../target/coordinator-review-results-pe252i-01/reviewer-B.received-summary.json>) returns **PASS,0C/0H/0M/0L**, source-only. B reports all51 pins verified, complete semantic reading of all3714 current test lines and all production/normative/direct-dependency/C++ inputs, with unchanged before-regions explicitly mapped by byte identity; no unread ranges are claimed. Installed method-call, lifetime-elision and iterator primary references support its static analysis. The receipt is a coordinator-structured summary, not a verbatim transcript or independent observation of every reviewer action. At that receipt's checkpoint A was still pending and had not received B's findings; no two-review convergence or ledger promotion was claimed until the final closure below.

The [postdispatch audit](<../target/coordinator-pe-export-postdispatch-audit-252i-02/result.json>) rechecks51 packet identities,179 local document-link paths and the unchanged ledger. The [first metadata attempt's parse failure](<../target/coordinator-pe-export-postdispatch-audit-252i-01/launch-failure.json>) is retained separately: missing whitespace after `in` prevented the PowerShell body from executing. Correcting that metadata syntax did not rerun any project verification command.

## Final source closure252i

Both fresh isolated reviewers now report **0CRITICAL/0HIGH/0MEDIUM/0LOW**:

- [A's received report](<../target/coordinator-review-results-pe252i-01/reviewer-A.received-summary.json>):50 eligible packet identities, all four current units/all3714 test lines, complete full diffs and original body changes, normative/direct-dependency/C++ inputs. B-only TESTING was excluded. Unchanged test before-regions are explicitly byte-mapped to the full current semantic read.
- [B's received report](<../target/coordinator-review-results-pe252i-01/reviewer-B.received-summary.json>):51 identities including the PE TESTING excerpt, the same complete current-unit requirement and explicitly mapped unchanged before-regions. Both reviewers report no unread/truncated ranges and no project execution or writes. A did not receive B's result. Reported semantic reading is retained as reviewer evidence, not an independent tool-action trace.

The [closure-before checkpoint](<../target/coordinator-pe-export-closure-252i-01/before.json>) is70830 B, SHA256 `beae5ea2f8ff92278979cc2bcb6bf222a01871e8e17c4d5009cefe50d3c4a3d2`. It rechecks51 packet identities and applicable original sources, verifies each receipt's current hashes/ordered source inventory, saves15 before-images and both receipts, and copies five installed Rust primary documents after receipt. These later copies preserve reference identity but are not contemporaneous reviewer read records.

Coordinator accepts the private helper rename, viable undeclared-directory payload and same-payload repaired control, narrow-wrapping directory witness and combined-check notes. All four corrected items have fresh independent source review; no initial verdict or directed addendum is substituted for it. Only [ledger rows17/19/21](<FILE_MAP.tsv#L17-L21>) move `ported`→`reviewed`, producing **139 =22 tested/46 reviewed/18 ported/53 pending**. Other rows and all source/test bytes stay unchanged at closure.

**Not established:** current-source compilation or warnings, observed21-default/22-alloc test listing/pass counts, native or Miri outcomes, downstream consumer integration, or hardware behavior. The actual scoped formatter pass is retained separately. No new build or execution gate, §5#49 implementation, wiring, model retry/fallback, commit or push follows from this source closure. The overall port remains incomplete.

