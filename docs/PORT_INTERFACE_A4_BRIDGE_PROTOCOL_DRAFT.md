# A4 bridge protocol — unsigned independent-leaf handoff

**Status: historical round3 unsigned draft.** D1–D4 are now resolved by the separate [signed round4 contract](<PORT_INTERFACE_A4_BRIDGE_PROTOCOL.md>). The observations and proposed matrix below are retained as the earlier draft, not parallel implementation authority. The round3 unapplied ledger proposal remains immutable; the [round4-to-round7 reconciliation](<PORT_HANDOFF_A4_BRIDGE_PROTOCOL.md>) applies its metadata-only changes separately. This historical draft dispatches no worker.

## 1. Primary evidence and mapping proposals

The complete [170-line C++ protocol header](<../../hyper-reV/usermode/src/cmd/bridge_protocol.hpp>) has no debugger/platform dependency in its includes or function bodies. It consumes supplied byte streams and parses request bytes; it does not execute commands. A prospective destination is `crates/usermode/src/cmd/bridge_protocol.rs`, observed absent. This is a dependency-independent candidate, not a dependency of the pending offline PE-cache review.

The other unmapped [64-line diagnostic header](<../../hyper-reV/usermode/src/sys/diagnose.hpp>) is different: it composes native snapshot acquisition, attachment calls and the full native kernel API. Its prospective destination is `crates/usermode/src/sys/diagnose.rs`, also absent; defer this full composition instead of filling its operations with stubs or treating the offline metadata cache as equivalent.

The [22-input snapshot](<../target/coordinator-unmapped-boundaries-r3-01/snapshot.json>) preserves current headers/callers, norms and status before-images:21559 bytes, SHA256 `2e39eb1ab2104239a8aab71608268c00a95a818d9f4e59f2f6531d41a64dd67e`. Complete semantic reading covers both headers, the main caller and command declaration. Command implementation reading covers1–32 and500–622 only; the main command-processing body was not reviewed.

The [unapplied ledger proposal](<../target/coordinator-unmapped-boundaries-r3-01/ledger-proposal.json>) is7521 bytes, SHA256 `0627e56006b2826247830524716559e137d2a5afffa25b449514632ef23ff9c6`. It specifies nine line-count-only corrections and two new **pending** rows against exact base-ledger SHA256 `24644eb06f3e224664c93bce4c98d0e436fcc4cb60dbb098736cab942a570d49`. Existing counts remain139=22tested/46reviewed/18ported/53pending. Applying both additions later would yield141 rows with55pending; those hypothetical counts are not current progress.

## 2. Caller boundary

- [Command implementation](<../../hyper-reV/usermode/src/cmd/cmd.cpp#L535-L605>) calls `read_line`, then `parse_request`. Read error, EOF, invalid/unframeable ID, valid-ID parser error, the exact command `exit`, and ordinary command processing are distinct paths. A valid correlation ID is retained even when its command is rejected. Framing output, stream flushing, command dispatch and exception-to-exit mapping belong to the later caller, not the proposed leaf.
- [Bridge startup](<../../hyper-reV/usermode/src/main.cpp#L14-L43>) configures binary standard streams and performs native initialization before entering that loop. Neither startup nor native initialization is needed to implement or test the byte-parser leaf.
- [Diagnostic startup](<../../hyper-reV/usermode/src/main.cpp#L45-L46>) calls the separate diagnostic header. The latter's native behavior is not exercised by parser tests.
- The [current Rust root](<../crates/usermode/src/lib.rs>) does not register a command parent. Its absence does not authorize adding root wiring, a replacement CLI or a fake command dispatcher. Registration is a separate scoped assignment.

## 3. Source-observed protocol behavior

### Constants and line carrier

Reference lines13–24 define ID limit64bytes, command limit16384bytes, maximum request length16449bytes and invalid-request status64. The line carrier owns byte text and a full logical count. Its retained prefix is bounded at **16450 bytes**, one extra byte beyond the maximum request length.

### Bounded line reader — reference27–61

1. Clear the reused output text/count before reading. Track whether any byte was received; a consumed LF counts as received even when the line is empty.
2. Consume through the first LF or stream termination. LF is not stored or counted. Keep at most16450 prefix bytes while draining the entire oversized line so the next call begins at the next request.
3. Count all non-LF bytes, saturating at the target `size_t` maximum. The final observed byte is tracked even after prefix retention stops.
4. Stream bad/error state is checked before EOF classification and before CR removal. A failed read with non-EOF failure is an error even after partial bytes; retain the partial output rather than reinterpret it as a successful line.
5. No received byte gives EOF. Received bytes followed by clean EOF give a final line, including one lacking an LF terminator.
6. Remove exactly one trailing CR from the logical count when the counter is not saturated. Truncate retained text only when its length exceeds the adjusted count. This also strips one final CR at clean EOF; it is not limited to CRLF. Internal CR and additional preceding CR bytes remain.
7. Do not infer bounded processing time from bounded retained memory: draining an unending producer is outside this finite reader contract.

### ID and UTF-8 validation — reference63–121

ID validation accepts exactly1–64 ASCII letters, digits, `_` and `-`, preserving case. Empty, non-ASCII, whitespace, punctuation and overlong IDs fail; there is no normalization.

UTF-8 validation accepts ASCII and complete shortest-form Unicode scalar encodings throughU+10FFFF, excluding surrogates. Reject isolated/malformed continuations, truncated sequences, overlong encodings, surrogate values and above-maximum values. Empty text and ASCII NUL are valid UTF-8 at this layer. NUL rejection occurs later in request validation. BOMs and Unicode noncharacters are not independently prohibited by the reference.

### Request parsing — reference123–169

- Preserve full line size. Find only the **first TAB** in retained text. If absent, return the exact missing-separator error with empty ID/command and `has_separator=false`.
- Once a separator exists, set `has_separator=true` and compute command byte count from the full line count, not retained-prefix length. Then validate ID. Invalid ID returns the ID error before command checks.
- Copy a valid ID before command validation. Preserve that ID in later error results; leave command empty on error.
- Command-check precedence is: byte limit, empty command, UTF-8 validity, NUL/embedded CR, then owned command copy. No trimming, case conversion or tokenization occurs. Extra TABs inside the command remain bytes.
- For ordinary reader-produced input, an accepted ID and in-limit command imply that the complete command is present in the retained prefix. This does not by itself prove equivalent behavior for arbitrary manually fabricated line carriers; decisionD2 below must cover that separate boundary.

Exact error strings, in precedence order:

1. `expected <id> TAB <commandline>`
2. `id must match [A-Za-z0-9_-]{1,64}`
3. `command exceeds byte limit`
4. `command is empty`
5. `command is invalid UTF-8`
6. `command contains NUL or embedded CR`

## 4. Decisions required before dispatch

**D1 — Rust surface and stream-error mapping.** Pin concrete types, ownership, visibility and signatures for the two carrier structs, three-state read result and four functions. Reading must begin with bytes rather than UTF-8 strings. Decide supplied-reader trait/error representation, `Interrupted` handling and how nonthrowing C++ stream-state results map to Rust I/O errors. The C++ exception-mask/throw path is outside the returned status enum; do not silently claim that a Rust `Result` covers identical caller behavior. Consult selected installed stdlib authority before choosing exact APIs. No new dependency or generic transport framework is implied.

**D2 — Constructible metadata and unsigned arithmetic.** C++ exposes line text/count publicly. An inconsistent manually supplied count can make `input.size - separator - 1` wrap as unsigned arithmetic. Decide explicitly between preserving that total public behavior with named wrapping semantics and narrowing construction through an invariant-bearing carrier. Neither a debug-overflow panic nor an undocumented clamp/rejection is a mechanical port. The saturating-counter branch also needs a bounded witness strategy; do not allocate/read `usize::MAX` bytes or pretend a tiny oversized-line case reaches saturation. Any private helper/state injection must be narrowly signed before implementation.

**D3 — Validator reuse.** A stdlib UTF-8 validator might implement the same scalar constraints, but it is not a substitute for reviewing exact error precedence and strict byte handling. Decide whether to mechanically retain the reference validator or use a signed equivalent adaptation; this draft establishes neither implementation nor compiler evidence.

**D4 — Lifecycle and execution boundary.** Sign exact source/test write scopes and relevant TESTING/LIFETIMES additions before a worker starts. Keep the first leaf free of CLI/stdin setup, logging, native transports, root registration, source-global state and command dispatch. Decide formatter allowance separately. No current Cargo/compiler/native/Miri/test-list allowance extends to this proposed unit or scratch copies.

These choices are not being added to the frozen normative documents while the prior clean review packets remain outstanding. That is an identity-preservation decision, not a claim that unrelated implementation must await kernel semantic approval; a new independent dispatch can be staged with its own explicit scope and inputs once these choices are settled and a worker is available.

## 5. Finite proposed witness matrix

The following16 groups are **proposed**, not new locked tests or passed results. Preserve every existing test. Final names and concrete assertions must be signed with D1–D4 before implementation.

| # | Proposed witness | Required independent observations |
|---:|---|---|
| 1 | `limits_and_default_output_are_exact` | Literal64/16384/16449/16450/status64; output reset and owned empty defaults, not constants tested only against themselves. |
| 2 | `reader_empty_lf_and_clean_eof_are_distinct` | Empty input→EOF; LF→empty line; subsequent EOF; nonempty unterminated line then EOF. |
| 3 | `reader_strips_one_terminal_cr_only` | LF and CRLF; trailing CR at EOF; CRCRLF retains one CR; internal CR persists; no whitespace trim. |
| 4 | `reader_bounds_prefix_and_drains_oversize` | Exact-cap and cap+1 prefix boundary; full logical count; oversized line followed by valid request; no accidental next-line consumption. |
| 5 | `reader_maximum_request_with_crlf_is_preserved` |64-byte ID+TAB+16384 command: stored/count16449 after CR removal, accepted command intact; LF variant positive control. |
| 6 | `reader_partial_error_is_not_eof_or_line` | Supplied reader error before data and after viable partial data; partial bytes/count retained; error before CR normalization; recovery behavior fixed byD1. |
| 7 | `reader_reuse_clears_prior_result` | Success→empty line→error/EOF on the same carrier; no old text/count leaks. |
| 8 | `counter_saturation_preserves_terminal_rule` | Bounded production-path witness chosen underD2: max−1→max→max and no final-CR decrement at saturation. Separate from real stream-drain coverage. |
| 9 | `id_ascii_alphabet_and_boundaries_are_exact` | All accepted ASCII classes, preserved case, lengths1/64; empty/65; punctuation/TAB/space/NUL/non-ASCII rejection. |
| 10 | `utf8_scalar_boundary_controls` | Empty/ASCII; C2 80, DF BF, E0 A0 80, ED 9F BF, EE 80 80, EF BF BF, F0 90 80 80, F4 8F BF BF accepted; BOM accepted. |
| 11 | `utf8_invalid_sequences_are_rejected` | Isolated continuation, wrong continuation, each truncated width, C0 AF, E0 80 AF, ED A0 80, F4 90 80 80, F5-leading and F8-leading cases with valid neighboring controls. |
| 12 | `separator_and_id_failures_precede_command_checks` | No TAB versus leading TAB versus65-byte ID; viable later command errors must not override the exact earlier error; metadata fields pinned. |
| 13 | `command_byte_limit_and_empty_order_are_exact` | Empty/1/16384/16385-byte commands; full logical count on truncated prefix; valid ID remains available on error. Multibyte count is bytes, not scalar count. |
| 14 | `invalid_utf8_precedes_nul_and_cr_rejection` | Inputs containing invalid UTF-8 plus NUL/CR choose UTF-8 error; repaired UTF-8 with those bytes reaches forbidden-byte error; valid UTF-8 validator alone accepts NUL. |
| 15 | `accepted_requests_preserve_owned_bytes` | First TAB only; extra TABs and surrounding spaces retained; case preserved; exact `exit` remains ordinary leaf data; input mutation/drop after parse does not alter owned results. |
| 16 | `carrier_invariant_or_wrap_contract_is_explicit` | D2-selected malformed-carrier boundary with usable separator/command and mismatched count; assert the signed behavior without accidentally claiming reader-produced coverage. |

Use literal oracles independent of production validators and length helpers. A string-only input API would erase malformed-byte cases. Do not loosen existing assertions, skip Miri cases, rely on formatter success as typechecking, or place independent mutable captures in one argument list. These are source-test design requirements; no test has been authored or run for this draft.

## 6. Separate diagnostic mapping obligation

The diagnostic header's observed sequence includes a presence result, CR3 metadata, a self-copy comparison, a native module snapshot, examination of at most the first three enumerated modules, then native cache initialization/export observation. Early returns distinguish2,3 and4; zero is returned only at the final successful condition. It intentionally avoids hook initialization but is **not** an offline metadata-only operation.

A future native-composition contract must preserve that first-three limit, exact call/return ordering and messages, dependency failure semantics and owned cleanup. It must address the native caller preconditions and the existing owned-state model in [PORTING](<PORTING.md#L159-L172>). A metadata parser test, borrowed-byte snapshot test or fabricated successful transport cannot establish those runtime properties. No diagnostic source work, native invocation or exposure of new transport seams is assigned here.

## 7. Queue and acceptance gates

1. Coordinator resolves D1–D4 and signs only the independent parser leaf, with exact snapshots and test plan. This draft and proposal remain separately versioned; no silent ledger or normative rewrite.
2. Implementer uses the configured Gemini-high route and writes only the explicitly assigned leaf/tests. It preserves prior tests and returns raw before/after/diff evidence plus any separately allowed formatter output.
3. Two fresh isolated reviewers receive primary source/current unit/diffs/norms; only B gets relevant TESTING. Neither gets implementer rationale or peer findings. Review fixes follow the usual fresh re-review gate.
4. Registration and actual test compilation/listing/runtime are separate scopes and evidence. Until reached, added source tests do not alter the51 currently observed target candidates.
5. Both existing offline-kernel reviews remain pending after the explicit retry pair's quota interruptions. This round starts no provider retry or model substitution. The latest goal observation is revision3 active/armed, round3/256; the overall objective is incomplete.
