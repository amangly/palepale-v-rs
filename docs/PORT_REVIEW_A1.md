# Wave A1 Review Record

Date: 2026-12-08 (Asia/Shanghai). Coordinator: `lead`.

## Scope and provenance

Continue the existing foundation port, preserving the initial dirty working tree. This pass covers APIC and PE review/fixes and revalidates shared/IA32; it does not complete the remaining Phase 0 hook-encoding trial or later waves.

Reference checkout (read-only): `C:/Users/Administrator/Documents/hyper-reV`.

- Parent revision: `73e865da4e9d67eb773cc2c334ce5c8aca8a4aa0`.
- APIC submodule: `3a6d265435846be8abf081e044c5cb7ae82551cb`.
- PE submodule: `cbb1992669d89e43c2d2e3f386d97dd8bc825184`.
- Unmodified pre-fix crate snapshots: `target/port-review-baseline-20261208/{apic,pe}` (local ignored evidence).
- Configured reviewer model: Gemini 4 Neon, routed through the session-advertised `antigravity/gemini-4-neon` instead of unavailable provider identifier `antigravity_fe745ce7`.

## Review gates

| Unit | Independent initial reviews | Corrective implementation | Isolated fix re-review | Ledger gate |
| --- | --- | --- | --- | --- |
| APIC | `apic-review-a`, `apic-review-b`: changes requested | `apic-fixer`: fixed, targeted tests/Miri pass | `apic-rereview-a`, `apic-rereview-b`: both APPROVED, 0 findings | 4 rows tested |
| PE | `pe-review-a`, `pe-review-b`: changes requested | production fixes plus R2–R4 witnesses complete; all foundation gates pass; 19 selected mutants killed | `pe-final-review-a`, `pe-final-review-b`: both APPROVED, 0 findings on R4; same test SHA-256 verified | 9 rows tested |
| Shared literal formatting | `shared-lint-review-a`, `shared-lint-review-b`: approved | Three equivalent hex spellings regrouped for Clippy | no semantic changes | existing tested status retained |

Initial reviewers were read-only and used fresh isolated contexts. Shared-task tools were absent in their backend; the coordinator recorded their completed reviews on the task board. No review approval is inferred from passing tests.

## Consolidated findings and decisions

| ID | Severity | Finding | Disposition |
| --- | --- | --- | --- |
| A1 | CRITICAL | Safe raw mappings plus safe MMIO access and `Send`/`Sync` permit invalid-pointer accesses | accepted; unsafe public boundaries and documented per-call invariants |
| A2 | CRITICAL | Arbitrary `Field` values permit unaligned/out-of-page access | accepted; private checked selector |
| A3 | HIGH | Safe wrappers expose privileged MSR operations | accepted; all hardware-I/O entry points require unsafe callers |
| A4 | HIGH | Mock backing-array reborrows invalidate the retained raw pointer | reproduced by Miri; aligned `UnsafeCell` fixture and raw access |
| A5 | MEDIUM | Missing masking/truncation/mode/PFN/null-path edge tests | accepted; add coverage |
| A6 | MEDIUM subclaim | `DivideConfig::divide` should reject reserved bit 2 | dismissed with coordinator sign-off and both fresh APIC approvals: reference `apic_def.h:188-191` defines low/high fields separately from reserved bit 2; field-only decoding retained and regression-tested |
| A7 | LOW | Single-write APIC mode transitions inherited from C++ | retain mechanical algorithm; expose legal-transition precondition in unsafe `enable`/`create` contracts; hardware execution unverified |
| P1 | HIGH | Directory count/optional-header length ignored; overlapping headers accepted | accepted; declared-span validation and compact-header reads |
| P2 | HIGH | Undersized export directory and zero table RVAs accepted | accepted; directory/table bounds |
| P3 | HIGH | Mutable raw bytes and unchecked header writes invalidate cached view metadata | accepted; consuming raw escape and transactional header update |
| P4 | MEDIUM | Unknown relocation kinds silently skipped and overflowing RVAs wrap | accepted; explicit iterator errors, checked addition |
| P5 | MEDIUM | Malformed-block test omits its promised valid later block | accepted; populate sentinel and test zero-size termination |
| P6 | MEDIUM | Unaligned test assumes `Vec<u8>` allocation is even-aligned | reproduced by Miri; explicit aligned backing plus offset 1 |
| P7 | LOW | Repeated scans of malformed unterminated export names | accepted; fuse malformed-string iteration |
| P8 | LOW | Native POD header reads lack endian guard | accepted; compile-time little-endian assertion |
| P9 | HIGH | Malformed export regressions have zero-filled tables, so unrelated failures conceal guard removal | fixed; populated viable tables/positive controls; eight separate guard mutants killed |
| P10 | HIGH | DOS/NT overlap regression changes `lfanew` without placing valid NT bytes there | fixed; valid overlapping NT header and relocated positive control; overlap mutant killed |
| P11 | MEDIUM | Aligned-base `lfanew % 8 == 4` fixture lacks mutable-header update/rollback checks | fixed; header/section mutations and byte-exact invalid-update rollback pass Miri |
| P12 | LOW | Overlong relocation-block fixture contains only skipped padding | fixed; non-Absolute prefix sentinel kills clamp-instead-of-reject mutant |
| P13 | MEDIUM | Odd-base mutable-header fixture lacks invalid-replacement rollback assertions | fixed; invalid signature, magic and optional-header size preserve all bytes on each alignment |
| P14 | MEDIUM | Oversized names count wraps the 4-byte table but remains masked by the 2-byte ordinal span | fixed; existing case retained, `0x8000_0001` added, independent narrow-name-length mutant killed |
| P15 | MEDIUM | Malformed relocation drains stop at first `None`, leaving fusion and positive sentinel controls untested | fixed; bounded drains, repeated underlying `next`, three corrected-length controls; all three resume-after-None mutants killed |
| P16 | LOW | Three-export malformed-name fixture lacks its own successful middle-name control | fixed; successful control asserts all three names/RVAs and termination |
| P17 | MEDIUM | Undersized optional-header tests retain a positive directory count, masking omission of the minimum guard combined with saturating span arithmetic | fixed; original cases retained, zero-directory cases and valid `0x70` controls added on both alignment layouts and compact view |
| P18 | LOW | Invalid-header inputs leave unrelated fields unchanged, hiding selected partial pre-validation writes | fixed; valid timestamp and image base change in every invalid request, full rollback and positive readback checked |

Process fixes are recorded in [AGENTS.md](../AGENTS.md), [PORTING.md](PORTING.md) sections 3.3/3.4/5, [TESTING.md](TESTING.md) sections 2.3/2.4, and [LIFETIMES.tsv](LIFETIMES.tsv). [WORKFLOW.md](WORKFLOW.md) and [PLAN.md](PLAN.md) now explicitly condition commits on the user's request; reviewer routing and task-board ownership reflect the actual tool capabilities. Test fixture corrections preserve original alignment/value assertions. Valid-path golden vectors and all locked tests remain required.

## Baseline evidence

Stable: `rustc 1.100.1 (20ddd0171 2026-11-25)` / cargo `1.100.1`.
Nightly: `rustc 1.102.0-nightly (d25cb0721 2026-12-06)` with Miri and rust-src installed after repairing a missing nightly manifest.

- Foundation debug and release tests: 41 passed each.
- PE all-features tests: 12 passed.
- Foundation UEFI cross-check: passed.
- APIC/PE all-targets, all-features Clippy with warnings denied: passed.
- Foundation dependency tree: zero external dependencies.
- Initial format check: formatting differences; fixers must normalize their own crates.
- Miri APIC: failed at mock volatile read after a direct backing-array write invalidated its pointer tag.
- Miri PE all-features: 11 passed, unaligned fixture failed its odd-address assertion.
- Miri IA32: 8 passed; Miri shared: 9 passed.
- Local malformed-header probe reproduced `zero_optional_size_accepted=true`, `undeclared_exports=1`, `undersized_directory_exports=1` before fixes.
- Cargo resolved existing usermode manifest dependencies into the lockfile; no new dependency choice was introduced for the foundation crates.

## Integration verification

Fixer checks passed for APIC (25 unit tests, 22 compile-fail doctests; both Stacked Borrows and Tree Borrows Miri) and PE (16 default / 17 all-feature tests; Miri all-features). Coordinator independently reproduced combined all-feature debug/release and Miri success (59 unit/integration tests and 22 compile-fail doctests) and the UEFI cross-check.

The expanded all-foundation Clippy gate exposed an existing `shared` hex-literal grouping warning. Three literal spellings were changed from `0x8A3B_55C7_927` to the identical value `0x08A3_B55C_7927`; both independent literal-diff reviewers approved, and strict Clippy then passed for all four foundation crates. A fresh full check after this literal-only change also passed.

The all-foundation format check also reports pre-existing IA32 wrapping/import-order differences. IA32 sources are left untouched in this pass; formatting checks pass for every crate changed here (`shared`, `apic`, `pe`). No test or lint suppression was added.

The same malformed-header probe now reports `valid_exports=1`, `zero_optional_size_accepted=false`, `undeclared_exports=0`, and `undersized_directory_exports=0`.

| Final coordinator check | Result |
| --- | --- |
| `cargo test --locked -p shared -p ia32 -p apic -p pe --all-features` | 59 tests + 22 compile-fail doctests passed |
| Same command with `--release` | 59 tests + 22 compile-fail doctests passed |
| `cargo +nightly miri test --locked -p shared -p ia32 -p apic -p pe --all-features` | 59 tests + 22 compile-fail doctests passed |
| `cargo check --locked -p shared -p ia32 -p apic -p pe --target x86_64-unknown-uefi` | passed |
| `cargo clippy --locked -p shared -p ia32 -p apic -p pe --all-targets --all-features -- -D warnings` | passed |
| `cargo fmt -p shared -p apic -p pe -- --check` | passed; unchanged IA32 style is tracked above |
| `git diff --check` | passed |
| `cargo run --locked --manifest-path target/pe-parser-probe/Cargo.toml` | valid image unchanged; all three malformed-header regressions corrected |

APIC: 13 original tests retained plus 12 new tests. PE: 12 original all-feature tests retained plus 5 new tests. Relocation `Result` adaptations preserve the original valid-path golden values.

## Second-round PE regression witness verification

The second isolated test review found that passing tests alone concealed two HIGH-severity coverage gaps. All four findings P9–P12 were accepted. Only the PE integration test file changed in round 2 (347 insertions, 86 deletions); production sources remained byte-identical. Coordinator checks passed: 17 PE tests in debug, release and Miri, formatting, and all-targets/all-features Clippy with warnings denied.

R1 was reconstructed into `target/pe-round2-baseline-20261208/pe` from the untouched original snapshot plus the saved first-round patch after edits had already begun. The reconstructed test matches Git blob `ec3b4be` and SHA-256 `b6063b4c7efac485ddd5800e1e3fde8b50d01d792a609957100b6466902c4e9b`. R2 matches Git blob `a363f0f` and SHA-256 `72839cce3c2af85619e6f7873ec0a77dd6c5913e6af2603a83aef7e629b9e1f8`.

The coordinator's local ignored harness `target/run_pe_mutation_checks.py` creates standalone scratch crates, copies the selected sources/tests, changes exactly one guard per mutant, and runs the corresponding original test. It distinguishes test assertion failures from build errors/timeouts and checks that selected input bytes are unchanged. Both unmodified control suites passed all 17 PE tests.

| Isolated production mutation | R1 tests | R2 tests |
| --- | --- | --- |
| Remove export-directory minimum-size check | survived | killed |
| Remove export-directory full-range check | survived | killed |
| Remove zero functions-table RVA check | survived | killed |
| Remove zero names-table RVA check | survived | killed |
| Remove zero ordinals-table RVA check | survived | killed |
| Remove functions-table full-span check | survived | killed |
| Remove names-table full-span check | survived | killed |
| Remove ordinals-table full-span check | survived | killed |
| Remove DOS/NT overlap check | survived | killed |
| Clamp an overlong relocation block instead of rejecting it | survived | killed |
| Skip an invalid export name instead of fusing iteration | killed | killed |

Before: 1/11 mutants killed, 10 survived, 0 execution/build errors. After: 11/11 killed, 0 survived, 0 execution/build errors. Source bytes were unchanged in both runs. This is bounded sensitivity evidence for these selected guards, not exhaustive parser coverage. Local result manifests and full per-mutant logs are in `target/pe-mutations-before-20261208` and `target/pe-mutations-after-20261208`.

All combined foundation checks in the integration table above were rerun after R2 and passed again: debug/release/Miri (59 tests plus 22 compile-fail doctests each), UEFI cross-check, strict Clippy, changed-crate formatting and patch whitespace.

## Third-round PE evidence closure

Both R2 witness reviewers found no production-code defects and confirmed retention of the locked assertions, but requested further evidence improvements (P13–P16). R2 was frozen before edits at `target/pe-round3-baseline-20261208/pe`; its test SHA-256 matches the R2 identity above. The coordinator loaded the `prune-tests` skill for behavior-dependency analysis; this repository's explicit locked-test rule takes precedence over deletion, so repairs strengthen the witnesses while retaining their cases and expectations.

The extended scratch harness `target/run_pe_mutation_checks_r3.py` retains the previous 11 mutants and adds independent narrow-u32 name/ordinal lengths, narrow-u32 function lengths, and resumed iteration after each of the short, zero-size and overlong relocation failures. On frozen R2, the positive control passed all 17 tests; 12/16 mutants were killed and four survived (name-length narrowing and the three fusion failures), with zero execution/build errors and unchanged source bytes. Evidence is in `target/pe-mutations-r3-before-20261208`.

R3 changes only the integration tests (+177 / -6 lines); production sources and the frozen R2 snapshot are unchanged. The R3 test identity is Git blob `0049ad2`, SHA-256 `4f9cfaaa237c6eb9ea4f5a2be0c4ee75c08bbe0d94a588eca4bcb431b2e0c9dd`.

| Added isolated mutation | Frozen R2 | R3 |
| --- | --- | --- |
| Compute both name and ordinal lengths with u32 wrapping before widening | survived | killed |
| Compute function-table length with u32 wrapping before widening | killed | killed |
| Resume after `None` on a short relocation block | survived | killed |
| Resume after `None` on a zero-size relocation block | survived | killed |
| Resume after `None` on an overlong relocation block | survived | killed |

The post-fix run kills all 16/16 selected mutants (the prior 11 plus these five), with zero survivors or execution/build errors; its unmodified control passes all 17 PE tests. Input bytes remain unchanged. Manifests and per-mutant assertion-failure logs are in `target/pe-mutations-r3-after-20261208`. The arithmetic mutant computes explicitly in u32 before widening on the x64 host; this is not evidence of running a 32-bit target. The iterator probes terminate by design; bounded drains count yielded items rather than proving an arbitrary `next()` implementation terminates internally.

The coordinator reran all foundation gates on final R3: debug/release/Miri (59 unit/integration tests and 22 compile-fail doctests each), UEFI cross-check, strict all-foundation Clippy, changed-crate formatting and `git diff --check` passed. Final isolated reviewer A (`pe-final-review-a`) approved the R2-to-R3 correction diff with zero findings and verified its SHA-256. Reviewer B (`pe-final-review-b`) found P17–P18; both are accepted test-evidence improvements, with production code unchanged. R3 is frozen at `target/pe-round4-baseline-20261208/pe` before R4 corrections.

## Fourth-round transactional-header witnesses

R3's two isolated reviews concluded A approved and B requested P17–P18. Both findings were accepted; the original invalid-size cases remain locked. R4 adds zero-directory undersized requests, minimum-size positive controls, and changes otherwise-valid fields in both file and optional headers to make selected partial pre-validation writes observable.

The extended `target/run_pe_mutation_checks_r4.py` adds three probes to the previous 16: omit the minimum-size check while saturating the dependent span subtraction, copy the timestamp before validation, and copy the image base before validation. A preliminary scratch run (`target/pe-mutations-r4-before-20261208`) correctly classified two probe build failures as errors, not kills: the harness attempted `write_pod` with scalar types outside its sealed `Pod` inventory. The corrected harness uses safe byte-slice copies; the original error logs remain retained and a separate output directory records the corrected run. Production files were never changed by these probes.

The corrected pre-fix run (`target/pe-mutations-r4-before-corrected-20261208`) passes its 17-test control, kills the prior 16 mutants, and leaves all three added probes surviving (16 killed / 3 survived / 0 errors). Frozen R3 input bytes are unchanged. This reproduces both requested evidence gaps without treating compilation failures as test sensitivity. R4 changes only `tests/pe_tests.rs` (+133 / -2 lines, with deleted lines replaced by more precise comments); its Git blob is `151bece`, SHA-256 `1828efa44e2d7b3a7b8749df3a45aea63612eaab1a3bb68e3dd96ae5669768ae`. Original invalid-size cases and expectations remain present.

The corrected post-fix run (`target/pe-mutations-r4-after-20261208`) passes the 17-test control and kills all 19/19 selected mutants, including the three added header probes, with zero survivors/errors and unchanged input bytes. The coordinator reran debug/release/Miri (59 unit/integration tests plus 22 compile-fail doctests each), UEFI compilation, strict Clippy, changed-crate formatting and whitespace checks successfully. Both final reviewers retained their independent source-only contexts for the R4 follow-up. `pe-final-review-a` and `pe-final-review-b` each returned APPROVED with zero findings, confirmed unchanged production sources, retained assertions and the same final SHA-256. Coordinator sign-off: P1–P18 are closed with the documented API deviations and coverage limits; all nine PE ledger rows transition to `tested`.

## Remaining boundaries

- Wave A1 foundation review/fix/test scope is complete. APIC's four and PE's nine ledger rows are tested; existing shared/IA32 tested status is retained. Both final PE reviewers approved the R4 diff, with all foundation gates and 19 selected mutation checks passing. Selected mutations establish bounded regression sensitivity, not exhaustive correctness.
- Host/mocked tests and UEFI compilation do not establish privileged hardware runtime behavior; the single-write APIC transition precondition remains explicit.
- PE block-level malformed relocation termination still returns `None`, not an entry error; `HighAdj` retains the reference uniform two-byte iteration. Export malformed-name parsing deliberately fuses.
- `write_nt_headers` preserves extended optional-header tail bytes beyond the modeled 16 slots. Shrinking the declared optional-header size intentionally changes section-table interpretation; it does not relocate section data. These are mechanical API semantics, not complete PE-loader validation.
- Phase 0 Gate 2 remains incomplete: the hook-encoding trial is still pending. Later waves remain pending.
- Reference checkout and unrelated usermode/IA32 edits were preserved; no commits or pushes were made.
