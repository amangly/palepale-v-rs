# A4 usermode utility slice — source handoff 174

## Status and scope

Source worker `a4-util-port174` (`antigravity/gemini-4-neon`, high) completed the file/log slice, real library registration and additive fixtures. The coordinator read the production changes and fixture ownership code and independently matched all seven reported current source/locked-test identities. The three corresponding utility reference rows are **`ported`, not reviewed or tested**. Scoped rustfmt exit 0 is the only reported execution; no Cargo, rustc, native tests, Miri, probes or scratch compilation were run. Existing review/execution evidence remains version-bound and unchanged.

| Artifact | Raw bytes | SHA-256 |
|---|---:|---|
| [File helpers](<../crates/usermode/src/util/file.rs>) | 10354 | `eb7e0d71da237817dec591919a9abbd7dd843918a3893a2193f87bf553dd9023` |
| [Logging](<../crates/usermode/src/util/log.rs>) | 7013 | `86b8b1739b991b3e29235f6175e1b94ea4e3f5dd220c1b72c2dd3b484587e289` |
| [Utility parent](<../crates/usermode/src/util/mod.rs>) | 192 | `c9605f31e563b6df6a115012a85c72010bbb982e404b26938f68fa86c1909241` |
| [Library root](<../crates/usermode/src/lib.rs>) | 164 | `e11d83dee4a1fa8b69800da4779e2174fd3cf65009bb032636969f3b7ec28456` |
| [Filesystem integration fixtures](<../crates/usermode/tests/util_file.rs>) | 14768 | `3e61d5bd94f54d17378b5767c36bbc437717bdc1375122d31f1654a0dfd2b9ab` |
| [Unchanged architecture](<../crates/usermode/src/arch.rs>) | 6448 | `bedbfa2dfeae3679207b2877d2f7b1bbaf0a017558773251fccac85811ef435c` |
| [Unchanged encoder tests](<../crates/usermode/tests/hook_encode.rs>) | 12185 | `9757e17c9fd6423e975974015c1311e862b8f4709bb8cc79e42c1c9158b04ea9` |

## Authored surface, still subject to parity review

The actual library root adds `pub mod util;` while retaining architecture and hook modules. File helpers retain the existing `write_bytes`, `read_bytes` and `read_text` public APIs with native `Path` handling. Their private I/O cores are shared with tests. Logging exports the three original macro concepts, routes them to stdout, truncates formatted output at the first embedded NUL and appends a newline. These implementation choices, partial-read/error semantics, visibility and zero-argument formatting behavior remain review subjects rather than approved deviations.

The primary authorities are [file declarations](<../../hyper-reV/usermode/src/util/file.hpp>), [file implementation](<../../hyper-reV/usermode/src/util/file.cpp>) and [logging macros](<../../hyper-reV/usermode/src/util/log.hpp>). No dependencies, manifests, configuration, locked specification documents or other crates changed.

## Authored tests and intended execution boundary

Seventeen new tests are authored and unexecuted: six file-core unit tests, four logging-core/macro unit tests and seven separate filesystem/external-macro integration tests. The six architecture and ten encoder tests remain unchanged. Expected future native inventory is 16 library + 10 encoder + 7 utility integration tests = 33; future default-Miri library inventory is 16. These are source-derived expectations, not observed runtime counts.

Filesystem fixtures own freshly created temporary directories and tracked children, including binary/UTF-8/native-path/failure/truncation and unwind-cleanup cases. Real OS filesystem coverage belongs to the native integration target; no `cfg(not(miri))`, ignored tests or weakened assertions were added. The historical encoder dependency's default-Miri failure and complete alternate-model evidence remain distinct; this slice does not clear that failure or establish embedded Windows manifest semantics.

## Independent review gate

Fresh isolated reviewers 179 (`a4-util-review179`) and 180 (`a4-util-review180`), both `antigravity/gemini-4-neon` high, receive source/diff, primary reference, rules and bounded dependencies; Reviewer B also reads the relevant locked testing section. Neither receives the implementer's handoff or another review. Both initial reviews returned findings with unchanged raw identities and no execution: 179 reported **0C/1H/2M/1L**, and 180 **0C/2H/4M/2L**. No further execution is admitted until findings converge and the next exact runner, complete input closure and test inventories are frozen.

## Review corrections and current handoff 182

Both reviewers identified the noncontractual `all_reader.calls == 3` assertion for two 128-byte chunks. The proposed five-call result was a static prediction, not a recorded test failure. Other accepted findings concern public macro stdout/stderr witnesses, format-before-lock ordering, independent OS byte oracles, viable embedded-NUL read rejection, tracked lossy-path/subdirectory cleanup, truncated UTF-8 and partial-formatter failure. The narrow oracle correction and Rust-only compatibility boundary are now coordinator-signed in [PORTING §5 #40](<PORTING.md#L335-L337>), with recurring process rules in [AGENTS](<../AGENTS.md>).

Task 182 (`a4-util-fix182`, same Gemini-high route) completed its source-only corrections. The coordinator matched all current raw hashes and all preserved before/after snapshots, read the production formatting path and new exact logical-reader assertions, and inventoried the authored names. No Cargo, rustc, native tests or Miri ran. The preceding table describes the reviewed **pre-fix** version; current corrected identities are:

| Artifact | Raw bytes | SHA-256 |
|---|---:|---|
| [File helpers](<../crates/usermode/src/util/file.rs>) | 12709 | `5151cce1b461bc0dac0db7e9b2ea82258f07b9582859672b95f236fc13171d76` |
| [Logging](<../crates/usermode/src/util/log.rs>) | 10979 | `6b626f1c90e8e7980fec6717a1efdccc0b8a522ed24b238b8bcc9c2470084b08` |
| [Integration fixtures](<../crates/usermode/tests/util_file.rs>) | 44588 | `73af357b19f6943f3729c6b63e7aabebe3ecb40b5f8a85d8ccddf265d95c2660` |
| [Raw correction diff](<../target/a4-util-fix-t182/raw_diff.patch>) | 50196 | `35c81f9f735d816614e8105ed7549e89f471fd55958bb8ae0e9b7a9b41fdd20b` |
| [Snapshot manifest](<../target/a4-util-fix-t182/manifest.txt>) | 1683 | `260ba329d8f5c323a17d3f7691d6c81b495463c1fad23d045c149eef74f98632` |

All seventeen prior utility names remain; six additions give 23 utility tests (6 file, 5 log, 12 integration). With six architecture and ten encoder tests, the next source-derived native expectation is **17 library + 10 encoder + 12 integration = 39**; default-Miri library expectation is **17**. These remain unexecuted expectations, including the environment-selected child helper. Fresh isolated closure reviewers 187/188 inspect whole current source and raw diff against primary authorities, not fix explanations or other reviews. The three rows remain `ported`.

## Closure findings 187/188 and bounded follow-up 191

Both fresh whole-unit reviews found **no production defect** and verified unchanged five-file pins, raw before/after preservation, exact diff and retention of all seventeen earlier tests. Reviewer 187 returned three lows; 188 returned one medium and three lows. The common pipe-reader issue is accepted at medium: an unexpected read error is currently indistinguishable from clean EOF, which can falsely establish empty stderr. Other accepted fixture findings concern partially constructed session unwind joining a reader before terminating its child, exact ready-byte-cap handling, preserving stderr after reader panic, validating the libtest banner before the ready marker, and tracking nested missing-path negative controls through regression unwind. These are static failure scenarios, not observed runtime failures.

Task 191 corrected **only** [integration fixtures](<../crates/usermode/tests/util_file.rs>) and retained a fresh raw before/diff evidence set. Production file/log helpers, parent/root, architecture and encoder bytes stayed frozen. Scoped rustfmt/check exit 0 was reported; no Cargo, rustc, native tests, Miri or scratch probe ran. Fresh closure and observed inventories still precede any promotion or test claim.

### Correction 191 handoff and fresh closure 197/198

The coordinator matched current integration source **86006 bytes / 2434 LF**, SHA-256 `b625bd5c4b9cbdac7227f309e2caabc7a4b4ae2434185eb4ea09cbe37c4b1cfd`, against [retained after bytes](<../target/a4-util-fixture-t191/util_file.rs.after>). The [before snapshot](<../target/a4-util-fixture-t191/util_file.rs.before>) remains the exact 44588-byte version `73af357b19f6943f3729c6b63e7aabebe3ecb40b5f8a85d8ccddf265d95c2660`. The [raw diff](<../target/a4-util-fixture-t191/util_file.rs.diff>) is 68583 bytes, SHA-256 `f5c733a80a19b89735705fcf4e85b26ac580f7c507ca56614b9ffb434ff2f3c6`; [hash manifest](<../target/a4-util-fixture-t191/hashes.tsv>) is 1247 bytes, SHA-256 `819b8ee0ad4e59ace74b2335f951eabf4bdad12c7ba8c8541fa56749bd64c22b`. Lead separately matched the unchanged five helper/parent/root identities above. Earlier 182 evidence remains preserved.

The correction introduces explicit partial-byte/read-error capture, nonpanicking dual-reader outcome collection, child-owning session construction before either reader spawn, exact readiness cap/banner checks, and bounded nested-path tracking. Lead read the shared capture, readiness and session-construction paths; complete closure belongs to two new isolated reviewers, not the worker's own verdict.

All twelve prior integration names remain and four tests were added for capture/finalization errors, second-spawn failure teardown order, readiness cap/marker/diagnostics, and nested-path unwind/escape rejection. Current source-derived expected totals are **27 utility tests = 11 unit + 16 integration**; including architecture and encoder, **17 library + 10 encoder + 16 integration = 43 native tests**, with **17 default-Miri library tests**. Counts are not executed observations.

Fresh isolated reviewers 197/198 (`a4-fixture-review197`, `a4-fixture-review198`, `antigravity/gemini-4-neon`, high) receive whole corrected source, exact raw before/diff, primary references and rules, without implementation explanations or prior findings. Both workers subsequently ended with configured-provider quota errors and **no verdict**. The exact corrected fixture hash was rechecked; the user's explicit continuation restarted fresh isolated contexts `a4-fixture-review197b` and `a4-fixture-review198b` on the same route. Utility ledger rows stay `ported`, and no test execution is admitted by the interruption.

## Isolated retry reviews 197b/198b and bounded follow-up

Both fresh reviewers completed static-only audits with unchanged 191 fixture, raw before/diff and production identities. Reviewer 198b returned **0 critical / 0 high / 0 medium / 2 optional low** observations. Reviewer 197b returned **0 critical / 0 high / 2 medium / 2 low**. Both confirm all 16 fixture names, 11 utility unit tests, six architecture tests and ten encoder tests remain. Both find production utility parity sound under #40; neither ran code.

The coordinator accepts the bounded fixture corrections for task 206:

- Restore owned root/ancestor directory write permissions before deleting descendants, then remove directories deepest first. The review's concrete permission failure is POSIX unlink ordering, **not an observed Windows failure**. Actual Unicode and unpaired-UTF16 nested files and readonly directory paths need unwind/post-drop checks, rather than tracking names without creating them.
- Compare the raw native `OsStr` to its single parsed `Normal` component; `Path::components` otherwise normalizes trailing separators and `/.`. Keep the owned-target guard equally strict and preserve native Unicode/surrogate bytes.
- Establish root ownership immediately after successful creation, track created subdirectories before fallible assertions, and avoid following a symlink while accepting an existing nested directory.
- Both reviews note that early broken-pipe cleanup discards child exit status. Preserve that diagnostic. Cheap missing marker/helper negative vectors may be added to existing tests; a new live-timeout campaign is not required for this bounded fix.

The supplied compiler/lifecycle observations remain predictions, not native success. Task 206 modifies only the fixture and a new raw-evidence directory; all sixteen tests and current production/root/encoder inputs remain locked. Fresh isolated closure and actual native/default-Miri gates still follow. The corrected encoder identity was independently rechecked: [encode.rs](<../crates/usermode/src/hook/encode.rs>) is 1713 bytes, `92e0f97ce31c33926d940c6cb2cf18b799cb37a852a2bc3cc50155208bdeaa23`.

## Correction 206 and fresh reviews 209/210

The correction-206 [retained after](<../target/a4-util-path-fix-t206/util_file.rs.after>) is **115339 bytes**, SHA-256 `69d74408fc61d58d368335e0c63ee2e946b5d45ff6a84b8644fb740c7a27ab4f`. The [before](<../target/a4-util-path-fix-t206/util_file.rs.before>) is 86006 bytes, `b625bd5c4b9cbdac7227f309e2caabc7a4b4ae2434185eb4ea09cbe37c4b1cfd`; [diff](<../target/a4-util-path-fix-t206/util_file.rs.diff>) is 49464 bytes, `304749612dace33181565abac726906e0cc1defc6f4c244693c8b1b9298d68d6`. Coordinator and both reviewers matched these raw identities. Immediate ownership, exact native spelling, non-following metadata, ancestor-first permission restoration and preserved reap outcomes are implemented. Scoped final fmt-check exited zero; no tests ran.

**209: 0C/0H/0M/5L. 210: 0C/0H/3M/4L.** Both verify all sixteen names and prior assertions retained, production parity and bounded helper ownership under static inspection. Common gaps are remaining `!exists()` non-creation oracles, unrecorded roots in escape-unwind cases, missing existing-ancestor/depth-two collision controls and diagnostic/cheap boundary vectors. Reviewer 210 additionally classifies unexecuted live OS kill/timeout paths as medium coverage gaps. Both distinguish mock helpers from actual OS fault injection; neither observed an OS failure.

Task 218 owns the compact fixture-only follow-up, preserving the above raw bytes. It adds exact absence/negative controls, all escape-root cleanup checks, reusable-ancestor/deeper-collision vectors, small cap/path/reap edge cases and clearer exit diagnostics. Readonly permission-error behavior is not inferred from the attribute flag; POSIX ordering and Windows metadata remain distinct. A new live-timeout or symlink-privilege campaign is **not** part of this bounded correction. Those remain explicitly unverified OS boundaries, not proof furnished by mocks. No test is weakened. Fresh isolated closure covers the actual delta and these scope dispositions before promotion; the three utility rows remain `ported`.

## Delivered correction 218

[Current fixture](<../crates/usermode/tests/util_file.rs>) and [after snapshot](<../target/a4-util-fix-t218/util_file.rs.after>) are **136312 bytes**, SHA-256 `ea588bcdc6752d86151357a0bfb4e72c00421a507d5fa3e6133e51bc8ca80fd5`. The [before](<../target/a4-util-fix-t218/util_file.rs.before>) preserves 206's 115339-byte identity above; [diff](<../target/a4-util-fix-t218/util_file.rs.diff>) is **52555 bytes**, `16fa9b8af63b8cb4a5511ceb4c06358d7efd80dc0984b314e1460390577c3d12`. Coordinator hashes match all four files, and production utility sources, library root, manifest and encoder remain unchanged. A coordinator hash command first hit a PowerShell parse error before any operation; the corrected read-only command returned these identities.

All sixteen names remain. The bounded delta strengthens exact absence and embedded-NUL error controls, records every escape-unwind fixture root, tests reusable ancestors/deeper collisions/depth limits, covers small read-cap and reap branches, and preserves richer exit diagnostics without duplicating them. The ready-handshake grammar now rejects same-chunk post-marker bytes only for its broken-pipe synchronization protocol; normal payload capture still uses separate readers. Scoped formatter and final check exited zero. No compilation, native subprocess campaign, Miri or mock-control execution occurred.

Fresh independent reviews 224/225 covered the complete fixture and exact delta without the implementer's reasoning. **224: 0C/0H/0M/0L; 225: 0C/0H/1M/3L.** Reviewer 224 explicitly treats supplied hashes as prompt-only and checked installed stable HTML sources; 225 independently hashed inputs but used co-installed nightly `rust-src` for some API internals. Neither executed compiler or tests. Coordinator raw checks separately verify the retained identities above.

The medium identifies masked negative assertions: the new trailing-byte check also rejects duplicate-marker/banner-after-marker fixtures, so `.is_err()` alone no longer distinguishes those intended guards. Task 230 pins diagnostic identity without removing any existing assertion or guard. Accepted lows add bounded diagnostic/reap combinations, failure-message identities and depth-two collision naming, plus purely lexical DeviceNS/UNC/NT prefix vectors. Production utility sources remain untouched and all sixteen names are retained. Fresh closure follows this fixture-only correction.

Live termination/junction fault injection, hostile namespace races and platform-specific permission-error observations remain unclaimed; mocks establish only authored branch expectations until actually run. The three utility rows stay `ported`; no runtime credit follows from static review.

## Delivered bounded correction 230

The [current fixture](<../crates/usermode/tests/util_file.rs>) and [raw after](<../target/a4-util-fix-t230/util_file.rs.after>) are **146568 bytes**, SHA-256 `28b8eb2e5049178f307bdf586a3581087ca8feafd3757bcda17e7668e7b711e0`. The [raw before](<../target/a4-util-fix-t230/util_file.rs.before>) preserves the exact 136312-byte 218 source. The [diff](<../target/a4-util-fix-t230/util_file.rs.diff>) is **21379 bytes**, `5f36808bbccd57e7e8b684c1e657787165ab6453657ab6e1bc52ad2e6303b3fd`; coordinator raw identities match all four. The [inventory comparison](<../target/a4-util-fix-t230/test_inventory_16.txt>) retains the exact sixteen names and order.

The delta pins exact handshake/payload rejection identities so later trailing-byte checks no longer mask uniqueness/banner-order assertions. It adds exact reader descriptions, three missing reap-result combinations, early NotStarted/nonempty-stderr diagnostics, deeper collision naming and purely lexical Windows DeviceNS/UNC/NT vectors. Production helpers and their guards remain unchanged; prior assertions are retained or strengthened. [Formatter exits](<../target/a4-util-fix-t230/exitcodes.txt>) are zero; `git diff --no-index` exit 1 records differences, not a formatting failure. No native/Miri execution or OS fault-injection campaign ran.

Fresh combined reviewers 237/238 receive full current fixture, hypercall registration, raw deltas, primary references and rules, without implementation reasoning. Both first attempts ended on configured-provider individual quota with no verdict. After explicit user continuation, fresh isolated retries `a4-integration-review237b` and `a4-integration-review238b` both returned **0C/0H/0M/0L** on `antigravity/gemini-4-neon`, high. Each checked full source, before/diffs, primary references and direct dependencies; B also checked the testing specification. They used the immutable [399-byte manifest](<../target/coordinator-nt-query-interface-r10-01/usermode_Cargo.toml>) while query task 241 changed only feature declarations in the live manifest.

The coordinator rechecked the current fixture, root, hypercall and both production utility hashes against both verdicts; the identities above remain exact. This closes the source/fixture review and advances the three utility reference rows to **reviewed**, not tested. Both reviews independently derive **25 library + 10 encoder + 16 utility = 51** names. Compilation against the post-241 manifest, actual listings/native/Miri execution, pipe/teardown/Windows filesystem behavior and codegen remain unverified. The [hypercall registration record](<PORT_REVIEW_A4_HYPERCALL.md>) preserves the combined review boundary.
