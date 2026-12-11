# A4 bounded NT query — task 241

## Delivered source and bounded consumer integration

Worker `a4-query-port241` used `antigravity/gemini-4-neon`, high, after explicit user continuation. The coordinator independently checked all current/before/after/diff raw hashes, read the primary query implementation and production ownership/retry/diagnostic boundary, and inspected the consumer/feature delta. Full isolated source reviews 244/245 requested fixture changes. Task 249 is the bounded test-only correction; this is a source handoff, not review or execution closure. The following identities belong to the immutable 241 delivery, not a claim that a subsequently edited live query remains identical.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| [Query source](<../crates/usermode/src/nt/query.rs>) / [raw after](<../target/a4-query-port-t241/after/query.rs>) | 95517 | `fe97889ecd142923a4160f28354d82ab8bebc3a5d724b429ac571779d8cb75bf` |
| [Query before](<../target/a4-query-port-t241/before/query.rs>) | 1375 | `a50cfb1c6c3c3013f9453a118b6e9075dac3b080caa584d90394663330115e03` |
| [Query diff](<../target/a4-query-port-t241/diffs/query.rs.diff>) | 99101 | `3040c0170841878eff29a6816a9b1ced4e51895bcf089d13719274efc75535e1` |
| [Consumer source](<../crates/usermode/src/nt/kernel_module.rs>) / [raw after](<../target/a4-query-port-t241/after/kernel_module.rs>) | 17835 | `1d6630743c2419652158c48a5e06de700328ff41e3383f7743259c36278c7d92` |
| [Consumer before](<../target/a4-query-port-t241/before/kernel_module.rs>) | 8899 | `4ce36da190abb741d6959454b21f90f1c11833e1ce4b304f1d28579884119691` |
| [Consumer diff](<../target/a4-query-port-t241/diffs/kernel_module.rs.diff>) | 14209 | `8e4486f30e09704a98a82803b68909056cca1f95a7eeedb959becab91ad1f800` |
| [Crate manifest](<../crates/usermode/Cargo.toml>) / [raw after](<../target/a4-query-port-t241/after/Cargo.toml>) | 443 | `ab554bbf3087d770b4bafe1f3361118f593cd511a521ddd985c4316daaec4e9e` |
| [Manifest before](<../target/a4-query-port-t241/before/Cargo.toml>) | 399 | `b0aaeccf95ec6542c2d7ccc55e823ae2aed25315bb6de8e02dc44920cffb1a76` |
| [Manifest diff](<../target/a4-query-port-t241/diffs/Cargo.toml.diff>) | 540 | `fe322426311905aab648ac224ca4d271f4bf3844728963362edb985adcaa30bf` |
| [Combined diff](<../target/a4-query-port-t241/diffs/complete.diff>) | 113850 | `efee65026f08d6d49cfe4c71832ddea310a30ff9629e8e39662cfd248604a35f` |

The two query reference rows advance from **pending to ported**. The two kernel-module rows remain **pending**: changing their storage boundary is not a complete consumer parity port. No library/NT root wiring or lockfile change was delivered. Only `Win32_Security` and `Win32_System_Threading` are added to the manifest.

## Parity and signed interface

The [primary query implementation](<../../hyper-reV/usermode/src/nt/query.cpp>) is 101 lines / 3337 bytes, `f6aff8a68d212e10dd317a1f0c090690a529f0033686051ba1040df32386280a`; the [header](<../../hyper-reV/usermode/src/nt/query.hpp>) is 12 lines / 367 bytes, `8f26d00706c7c98f1a35938dcb73568ef09b7233f237356f0359534411f8f1c6`.

[PORTING §5 #43](<PORTING.md>) and the [signed interface](<PORT_INTERFACE_A4_NT_QUERY.md#L24-L70>) authorize initialized aligned `Vec<u64>` backing with a separate validated logical byte length. Requested bytes, rounded initialized backing and returned logical bytes remain distinct. The implementation supplies six fresh zeroed fills, a 64-MiB cap, both retry statuses, wide growth, zero-required success retaining the request, exact nonzero truncation, and request-bound overreport rejection. Diagnostic parity includes class/status gating and the original deployment hint. A scoped token owner closes an acquired real token once on normal return or Rust unwind; the process pseudo-handle remains borrowed. Detailed soundness, ABI and malformed-result behavior are review subjects, not yet accepted review results.

The consumer stores the owner, uses its logical byte slice to bound complete records, and retains the legacy full-initialized-word constructor. Its two pre-existing tests retain their assertions; the delta adds viable 303-logical/304-backed rejection and 304-byte positive controls through both construction and actual query-to-consumer data flow.

## Authored tests and execution boundary

The [worker inventory](<../target/a4-query-port-t241/after_hashes_and_inventory.json>) records ten query tests and four consumer tests (two retained plus two added). These are **unregistered source names**, not an executed inventory. Registered usermode counts remain **25 library + 10 encoder + 16 utility = 51**. Privilege 229's eight tests and 240's four additive tests are likewise outside that registered count.

[Scoped formatter records](<../target/a4-query-port-t241/rustfmt_results.json>) report exit zero with empty stdout/stderr for each of the two owned Rust files. Formatting does not establish compilation, warning cleanliness, import linkage, code emission, native/Miri test passage, real token behavior or stdout/stderr capture. No Cargo, rustc, native/Miri, probe, negative-control or scratch build ran.

## Fresh independent review boundary

`a4-query-review244` and `a4-query-review245` completed on `antigravity/gemini-4-neon`, high, with complete current sources, raw before/diffs, primary C++ files, rules and direct dependencies; B also read the testing specification. They saw no worker explanation, handoff inventory, other review or review history. The manifest inspected was the new 443-byte version, unlike the earlier usermode integration reviews' immutable pre-feature-change manifest. Their raw current/before/diff checks matched every assigned pin. Both report static algorithm/ABI/ownership and bounded consumer parity, not executed results.

Query reviewers used the [immutable 229 privilege after-image](<../target/a4-priv-port-t229/priv_guard.rs.after>) rather than the concurrently edited live leaf. Their dependency coverage was public API/seam visibility, not a complete audit of that dependency's tests. Combining subsequent privilege changes, NT root registration and actual build/test execution needs a later complete freeze; this read-only review snapshot is not a runner post-snapshot or execution admission.

## Requested changes and coordinator disposition

A244 reports **0C/2H/1M/2L**; B245 reports **0C/2H/1M/1L**. Both HIGH findings are accepted: zero-initialized token fill fixtures allow null SID to mask failure/length checks, and the separate query TLS callback pair lacks nested/reentry/outermost-unwind/concurrent-isolation witnesses. B adds missing exact panic identities/stage-event traces. A adds non-11-class invalid-length/exhaustion diagnostics. Fixer 249 must retain every existing name/assertion, populate viable SID data without writing beyond advertised mock buffers, and add a non-word-aligned token overreport inside rounded backing. The `requested >= label-size` conjunct is implied by the other two length checks; combined-removal coverage must not be mislabeled as independent deletion coverage.

The 64-MiB cap-equality allocation is an **unmeasured future Miri admission concern**, not an observed timeout or failed run. It remains enabled and unchanged. A's redundant arithmetic/guard observation is harmless informational asymmetry; no production cleanup is ordered. These bounded dispositions and all fixed HIGH findings require fresh isolated closure. Actual stdout/empty-stderr output, runtime imports, native codegen, Miri and full snapshot privilege integration remain unverified.

`a4-query-fix249` was assigned only the query test/seam correction and its new evidence directory; it later stopped at the configured provider's individual quota without a completed handoff. Its pending task is released for explicit continuation; no automatic retry, alternate route or scheduled restart is selected. The coordinator updated recurring fixture/TLS rules in [AGENTS](<../AGENTS.md>), [PORTING §5 #23](<PORTING.md>) and [TESTING](<TESTING.md>) before dispatch. The [31-input pre-correction checkpoint](<../target/coordinator-review-convergence-248-01/snapshot.json>) is **24770 bytes**, `e946e04c870370abf7c6d5bde5cd8da90b6ecdf34d05f73274c7ecbce3ba915f`; its specification copies precede those rule updates and are historical provenance only. No ledger promotion or execution admission follows.

## Interrupted fixer 249 — preserved, not closed

The configured worker reported individual quota before its completion handoff. The [coordinator checkpoint](<../target/coordinator-quota-checkpoint-249-01/snapshot.json>) is **35197 bytes**, SHA-256 `484835a3126cefbd56197482b20749049217b73b9fdba0837faf4d5f72671fec`, with 35 exact raw copies and checked UTF-8. It preserves the partial source and every existing worker artifact without replacing either.

| Captured artifact | Bytes | SHA-256 |
|---|---:|---|
| [Before](<../target/a4-query-fix-t249/query.rs.before>) | 95517 | `fe97889ecd142923a4160f28354d82ab8bebc3a5d724b429ac571779d8cb75bf` |
| [After](<../target/a4-query-fix-t249/query.rs.after>) — matches live at checkpoint | 170956 | `3834b24cff710cdbee97d2a665cae16603ef47acb8dd2b147cda3d69a23c47be` |
| [Saved diff](<../target/a4-query-fix-t249/query.rs.diff>) | 92211 | `a6a340eae341caf1bcba14ec42af669ee117e7447da0108c19dbe7e7c0af728d` |
| [Source-name inventory](<../target/a4-query-fix-t249/test-inventory.txt>) | 1616 | `91bb6bf09c1ccd156d86aa727f54bf7b2e94be21b0f58d5871555164120909c0` |

The coordinator independently confirms raw equality through line 614 (23298 bytes, `a8e31c01e68f0679041c1d8acfe78e326ddeaa1f3c2cea89990e05b71e96c55c`) and line 617 (23382 bytes, `22e94e5784b1c48cb62b25bbf817bceaef56bf2e8bcd13f4608a04aa355cb636`). Existing ten test **names** remain and four query-specific TLS names are added, giving fourteen unregistered source names. That inventory does not establish full assertion preservation, compilation or passing execution.

Three saved formatter exit records contain zero with empty stdout/stderr logs. The saved diff exit is one because files differ; its [stderr](<../target/a4-query-fix-t249/query.rs.diff.stderr.log>) retains two LF-to-CRLF warnings. No commands were replayed, and these files do not replace the missing completed-worker handoff or bind an unrecorded command line.

The preserved partial [DropCheckGuard](<../target/a4-query-fix-t249/query.rs.after#L2944-L2968>) asserts during destruction, including unwind paths. At that interruption the lead's requested record-only observation still needed incorporation: record TLS state inside Drop without panic/dispatch, then assert after return/catch_unwind. That historical source-integration observation was not an isolated review verdict. The following completed follow-up supersedes the queued state without overwriting the partial evidence.

## Completed follow-up 249b — fresh source review converged

The next explicit human continuation launched `a4-query-fix249b` on `antigravity/gemini-4-neon`, high. It delivered test-only changes with a completed handoff; there was no automatic quota retry or model fallback. The coordinator independently checked these raw identities and both unchanged production prefixes against the partial and 241 baselines:

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| [Before partial](<../target/a4-query-followup-t249b/query.rs.before_partial>) | 170956 | `3834b24cff710cdbee97d2a665cae16603ef47acb8dd2b147cda3d69a23c47be` |
| [After](<../target/a4-query-followup-t249b/query.rs.after>) / [live source](<../crates/usermode/src/nt/query.rs>) | 194195 | `c16c18b9ac10b858b176d8aa5c8cc9c4df0a43901b8e77472368edb7d60f3ef3` |
| [Since-partial diff](<../target/a4-query-followup-t249b/query.rs.since_partial.diff>) | 85356 | `2e05811ae8f7865506bd6022fa3f74a29d18c19eff6c9a9265d0f4468db95e92` |
| [Cumulative diff since 241](<../target/a4-query-followup-t249b/query.rs.cumulative_since_241.diff>) | 115497 | `6641ad8fa17d1e399064c8200353ea49f2aff65048a982cc266cf59e6fcc4681` |

The worker reports record-only context-drop observations with guaranteed owned sink observers, exact restored-context assertions after return/catch, bounded reentry and concurrent empty-peer checks, and the additional 40-request/16-return viable token positive control. All fourteen source names remain, with zero ignore attributes. The unchanged 64-MiB control and fourteen non-invoked native bindings are retained. Full assertion preservation and behavioral discrimination remain fresh-review subjects, not consequences of matching counts.

Saved [formatter version](<../target/a4-query-followup-t249b/rustfmt-version.stdout.log>) identifies `rustfmt 1.11.0-stable (20ddd01716 2026-11-25)`; [format exit](<../target/a4-query-followup-t249b/rustfmt-attempt1.exit.txt>) and [check exit](<../target/a4-query-followup-t249b/rustfmt-check-attempt2.exit.txt>) are zero with empty stdout/stderr. Exact formatter commands were supplied in the completed worker message, not separate command files. In its metadata-only addendum, the worker reports both `git diff --no-index --binary --` commands exited **1**, but these exits were printed only to its tool stdout, not persisted. Stderr lengths were **271/257 UTF-16 characters**; exact text was neither printed nor saved and remains **unrecorded**. The coordinator does not infer their contents or recreate missing logs. The raw before/after/diffs remain reviewable; this is a transcript-completeness limitation, not a warning-free diff or execution result. No command was replayed. Formatting establishes no compilation/native/Miri result.

The [30-input clean review packet](<../target/coordinator-query-review-249b-01/snapshot.json>) is **20953 B**, `1bdc8fd3bbf9c94fe547cfa7f0a927866451a1acd66e2b468c11eb85a85ee2fe`. It retains full current/partial/original source, both diffs, primary C++, current frozen direct dependencies and applicable pre-allocator rules. Fresh independent reviewers `a4-query-review256a` and `a4-query-review256b` receive only this evidence, not worker rationale or prior findings; B also reads the testing specification. A256 and B256 both returned **0C/0H/0M/0L** after reading complete current/baselines/diffs and the relevant primary dependencies; B also read TESTING. Both confirm preserved original assertions, record-only context-drop observations, viable token controls, bounded joined concurrency and fourteen unregistered names. Their guard-removal discrimination statements are static predictions, not executed mutant kills. Both independently match the raw source/diff/prefix pins. The coordinator accepts source closure of the original two HIGH fixture/seam findings and the additive panic/diagnostic corrections. The task board reached its 256-entry limit, so task 256 tracks both independent contexts administratively; review isolation and the two-verdict requirement are unchanged. The source-review gate is converged. After collecting allocator 252 and freezing its isolated-review inputs, the coordinator advanced the two query rows from `ported` to **reviewed**. The original findings are source-closed, not runtime-verified; no row advances to tested. Root registration, actual stdout/empty-stderr capture, native compilation/list/run, Miri including the unchanged 64-MiB case, import/codegen and Windows effects remain separate unexecuted gates.
