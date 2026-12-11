# Wave A2 — first foundation batch

## Status and exact scope

The six foundation slices are implemented and their source reviews have converged: synchronization, bitmap, page/slab allocation, fixed-capacity `SlabVec`, architecture ABI definitions, and CRT leaves. The complete Intel/AMD host and default-Miri suites pass, with the executed evidence below.

**Final verifier re-review is still open.** An independent audit found real false-pass and coverage defects in the original verification scripts. The coordinator hardened them and executed fresh checks. Three dedicated fixer attempts reached the configured Gemini quota (two left partial helper/probe changes); a fresh isolated verifier re-review then failed before returning a verdict. Those attempts are not approvals. The ledger records these foundation files as `ported`, not `tested`, until that sign-off completes. Runtime/backends remain `pending`.

This batch does **not** implement the Intel/AMD execution backends, vCPU state, IDT/NMI, logging, SLAT, hooks, VMEXIT dispatch or the attachment entry point. Minimal module wiring is not an entry-point implementation.

## Source reviews

All delegated implementation/review/fixing used the session's dedicated `functions.antigravity` route configured as `gemini-4-neon`. The final verifier retry explicitly selected `antigravity/gemini-4-neon` through the ordinary subagent tool. Each of the six slices received two isolated initial reviews. Fresh post-fix reviewers received source/reference/specification inputs, not prior reasoning or review reports.

| Slice | Accepted fixes | Source review disposition | Final execution |
|---|---|---|---|
| Synchronization | Contention/publication, panic/retry, reader counts and trait tests; production algorithms retained | Fresh post-review approved, zero findings | 21 native + 21 default-Miri tests; five Miri race controls and two native assertion controls |
| Bitmap | Real debug-stack amplification fixed; asymmetric operators, boundaries, independent oracles | Fresh post-review approved, zero findings | 11 native tests; four compiling runtime controls; all 20 ownership/operator forms retained |
| Page/slab | Unsafe fixture no-escape contract, teardown order, atomic pointer provenance, reserved-prefix defense, exact accounting | Fresh post-review approved, zero findings | 7 page + 4 slab tests in each complete host/Miri run |
| Fixed vector | Overflow witnesses, exact drop IDs, panic/clear/reuse, poison tail, alignment, zero/raw capacity | Fresh post-review approved, zero findings | 13 native/Miri tests; five compiling named assertion controls |
| Architecture ABI | Independent masks, setter idempotence/truncation/reserved bits, const evaluation | Initial findings and two LOW post-review gaps fixed | 8 tests; 26 layout records; four runtime controls + three static assertion detections |
| CRT | Pointer-preserving ABI bridge, cfg separation, poisoned RAX, DF/clobber controls, branch edges, RAII fixture | Fresh post-review approved, zero findings | 7 native tests use production assembly macro; 7 Miri tests use semantic fallbacks |

Source reviews are static observations, not executed test evidence. The unresolved verifier review is separate from the converged production-source reviews.

## Complete suite and preservation evidence

- **71 tests in each of six runs:** Intel debug, AMD debug, Intel release, AMD release, Intel default Miri, AMD default Miri. Exact names and counts match; zero failed, ignored, measured or filtered tests. The retained-log [qualifier result](<../target/a2-integrated-qualified-retry-20261208/results.json>) validates original raw output and source identities without replaying completed runs. It also joins 27 unchanged dependency/configuration files to the pre-foundation snapshot; these were not retroactively added to the old run manifests.
- The original [native results](<../target/a2-native-verified-20261208/results.json>), [Intel Miri results](<../target/a2-miri-intel-20261208/results.json>) and [AMD Miri results](<../target/a2-miri-amd-20261208/results.json>) remain intact.
- **Nine strict lint/format gates pass:** Intel/AMD production Clippy for both `hva-dev` and `hva-release`, Intel/AMD test Clippy, changed-source formatting, unstaged and staged whitespace checks. See the [hardened lint result](<../target/a2-lint-hardened-20261208/results.json>). Release-profile Clippy is not a final DLL link.
- Miri retains the original **integer-to-pointer/provenance warning** from the `BootInfo` compatibility path in [page.rs:70](<../crates/hyperv-attachment/src/mem/alloc/page.rs#L70>). No permissive-provenance flag or warning suppression was used. The warning limits the strength of the result; it is not a strict-provenance proof. See the [Intel diagnostic](<../target/a2-miri-intel-20261208/miri-intel.stderr.log>).
- Independent preservation audit: all 8 available first-review snapshots match their recorded hashes; their 25 original tests remain, with 31 added tests. No original test was removed, renamed, ignored or weakened. Across the integrated 18 Rust files there are 71 tests and no ignore/todo/unimplemented markers. Snapshot coverage is partial: CRT/ABI lacked these initial per-file snapshots.
- All 68 pre-foundation snapshot files remain retained. Before the final documentation edits, 62 current files were byte-identical; the six intended changes were module wiring and five process/specification documents. Shared/ia32/APIC/PE/usermode/UEFI sources remain unchanged from that baseline. Reference HEAD remains `73e865da4e9d67eb773cc2c334ce5c8aca8a4aa0`, with a clean reference worktree.

## Hardened mutation and ABI gates

| Gate | Executed result | Evidence |
|---|---|---|
| Bitmap | 11-test baseline; 4 compiled mutants fail actual assertions | [Result](<../target/a2-bitmap-hardened-20261208/results.json>) |
| Synchronization | 21 native + 21 default-Miri; 5 exact-test data races; 2 exact native assertion failures | [Result](<../target/a2-sync-hardened-final-20261208/results.json>) |
| Fixed vector | 13-test baseline; 5 compiled mutants fail their selected regression | [Result](<../target/a2-vector-verified-20261208/results.json>) |
| ABI | Freshly built/hashed ia32; 8-test baseline; 4 runtime failures; 3 expected const-assert detections | [Result](<../target/a2-abi-hardened-20261208/results.json>) |
| ABI verifier self-controls | All 5 groups pass under `python -O`: output preservation, CRLF/raw hashes, exact test identities/counts, structured compiler diagnostics, owned-tree timeout/fallback evidence | [Result](<../target/a2-abi-selfchecks-final-20261208/selfcheck-results.json>) |

The three static ABI detections are clobbering setters, any-bit `contains`, and reserved-bit smearing. They emit expected assertion-origin `E0080` diagnostics and **never run a test executable**. Toggle-only setters, swapped read/write flags, unmasked offset and the wrong assign operator are the four runtime controls. Mixed/unrelated compiler errors are rejected by the hardened classifier.

The [26-record MSVC/Rust layout comparison](<../target/a2-layout-parity-20261208-retry/>) remains separate evidence. VMCB TLB control is at `0x5C` (the earlier `0x58` documentation was corrected); the VMCB aggregate is `0x600` bytes with alignment 8.

## Code generation

The [hardened object result](<../target/a2-codegen-hardened-final-20261208/results.json>) covers six ordinary AMD64 COFF objects: the production-source retention probe and matched-optimization shared/ia32 objects, each at opt-level 0 and 3.

- **43 mandatory external executable symbols:** 39 probe functions plus `memcpy`, `memmove`, `memset`, and `memcmp`. All 20 bitmap ownership/operator forms are explicit.
- Probe objects contain 366 / 56 discovered function bodies at opt-level 0 / 3. The conservative per-function bound sums all positive stack changes, ignores releases, adds pushes and the incoming return address, and rejects unsupported stack-register writes or backward branches containing stack growth.
- Largest probe bound: **2,112 / 1,088 bytes**. The separate shared/ia32 maxima are 80/80 bytes at opt-level 0 and no emitted shared functions / 96 bytes at opt-level 3. An empty dependency function inventory is reported as null, not as a zero-byte frame.
- No scanned `__chkstk`, `_fltused`, `__rust_probestack`, CRT initializer, init/preinit/fini array, constructor/destructor or TLS section was found.
- Raw dumpbin output is preserved independently. The automated bound analyzes the matched compiler assembly; it is not a complete machine-instruction semantics proof. It does not establish final DLL/LTO/import/export/entry/relocation correctness, all generic instantiations, cumulative/recursive/interrupt stack bounds or hardware behavior.

The older text-only stack scans are superseded. Their historical maxima and success flags are retained as historical observations, not final proof.

## Retained failures and corrections

1. Initial layout linking used `ia32.rlib` instead of `libia32.rlib`; the failed attempt remains retained.
2. New vector tests initially needed explicit generic element types (`E0282`). Only type inference annotations changed; production behavior and assertions stayed intact.
3. Twenty-five allocator/vector fixture callbacks were hoisted outside the unsafe call expression. Bodies are preserved modulo indentation; [hoist evidence](<../target/a2-fixture-call-hoist-20261208/changes.json>) records the transformations.
4. The first dumpbin invocation requested `.obj` while rustc emitted `.o`. The object-path error was fixed in the inspector.
5. An 8,192-aligned promoted `Option<T>::None` caused `LNK1164`. A local expected-value binding preserves the comparison and over-alignment coverage without linker-flag changes. The [failed object](<../target/a2-link-alignment-20261208/failed-object.o>) is retained.
6. Windows text-mode mutation writing produced CRCRLF and compiler errors in all five first vector mutants. Those are **zero runtime kills**. Byte-preserving writes and separate build/direct-executable execution fix the harness; the [failed result](<../target/a2-vector-tested-20261208/results.json>) remains intact.
7. The verifier audit identified exit-only verdicts, empty retention/frame acceptance, incomplete stack/COFF parsing, stale dependency linkage, weak input identity and timeout logging/cleanup gaps. Fresh evidence above uses hardened gates. The [gate review record](<../target/a2-review-events-20261208.json>) keeps final independent sign-off open.
8. Hardened-harness retries exposed a list-shaped baseline manifest, duplicated probe integration, LLVM `symbol = target` aliases, an over-broad cfg(test) boundary check, and synthetic stdout newline translation. These were harness failures, not production failures or killed mutants. Failed directories were kept; subsequent results use distinct directories.

## Current finite corrections (round11; source only)

Two direct workers delivered source-only fixes: [libtest_witness](<../target/a2_mutation_evidence.py>) now checks ordered headers/results/complete elapsed-time footers and per-test failure attribution ([initial result](<../target/a2-witness-grammar-fast/result.json>), [footer correction](<../target/a2-witness-grammar-fast/footer-correction/result.json>)); [summarize_results](<../target/verify_a2_abi.py>) checks unique complete configured case identities, kinds/detection modes, baseline names, verification and command-status/cleanup records ([result](<../target/a2-abi-summary-fast/result.json>)). Both include unexecuted regression controls. The lead inspected the changed source and diffs and verified final raw identities; this is not formal review or runtime credit.

Coordinator sign-off repairs the original headerless positive fixtures and the newly introduced elapsed-time-optional positive oracle. Recorded [bitmap](<../target/a2-bitmap-hardened-20261208/baseline-test.stdout.raw.log#L15>) and [synchronization](<../target/a2-sync-hardened-final-20261208/rw-clear-all-readers-native.stdout.raw.log#L17>) footers establish the fixed profile. The latter oracle now requires rejection, with complete-footer positives retained; original snapshots/results remain intact. No Python, compiler, formatter, tests or Miri ran. Tasks48/49 remain pending for their broader verification obligations: raw-log/command identity binding, lifecycle/admission, Miri inter-stream attribution and execution are not closed by these finite checks. The ABI aggregate consumes producer dictionaries, not authenticated raw logs. Historical evidence and ledger classifications are unchanged.

## Reproduction and remaining handoff

The commands below describe the frozen 71-test foundation batch, using fresh absent output directories and the bundled Python as `python`. They are historical reproduction commands for matching source snapshots: later memory/backend/vCPU ports enlarge the live suite and must not be forced into the old 71-test inventory. Current integration execution is tracked separately as task-54; the retained foundation results above remain unchanged.

```powershell
python target/verify_a2_foundation.py --mode native --output target/a2-native-new
python target/verify_a2_foundation.py --mode miri-intel --output target/a2-miri-intel-new
python target/verify_a2_foundation.py --mode miri-amd --output target/a2-miri-amd-new
python target/verify_a2_bitmap.py --output target/a2-bitmap-new
python target/verify_a2_sync.py --output target/a2-sync-new
python target/verify_a2_vector.py --output target/a2-vector-new
python target/verify_a2_abi.py --output target/a2-abi-new
python -O target/a2-abi-selfcheck.py --output target/a2-abi-selfchecks-new
python target/check_a2_codegen.py --output target/a2-codegen-new
```

Next: obtain the isolated re-review of the frozen verifier changes, resolve any findings, then transition only the foundation ledger rows to `tested`. Keep the bundled `atomic/list` support and runtime/backends pending until their actual consumers are ported. The Once retry-CAS mutation may be masked by a preceding Acquire in the selected schedule; no exhaustive ordering/schedule claim is made. Test arenas require no escaping owners, joined workers and quiescence through unwind. Native CRT instruction/ABI evidence stays distinct from Miri semantic coverage.
