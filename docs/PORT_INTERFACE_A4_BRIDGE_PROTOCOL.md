# A4 supplied-stream bridge protocol — signed bounded interface

**Coordinator-signed PORTING §5 #50.** Implement the complete transport-only header as an independent byte-parser leaf. This contract admits no command execution, native initialization, stdio setup, CLI wiring or diagnostics. Implementation and tests belong to a subagent, not the coordinator. Provider dispatch remains separate from this signed interface.

## 1. Exact scope and authority

Primary [C++ header](<../../hyper-reV/usermode/src/cmd/bridge_protocol.hpp>) is170 lines, SHA256 `e472eaf76ed21242986f905735ca14bf1b405e4c7b8213c0679d1284d32a0497`. Implement its constants, two carriers, three read statuses and four functions. Its [caller](<../../hyper-reV/usermode/src/cmd/cmd.cpp#L535-L605>) and [startup](<../../hyper-reV/usermode/src/main.cpp#L14-L43>) establish excluded integration obligations, not writable scope.

Writable source: **only new** `crates/usermode/src/cmd/bridge_protocol.rs`, including exactly the16 in-file tests below and their local fixtures. No other source/test/root/manifest/helper-script edit; no new dependency, unsafe code, TLS, global mutable state, subprocess, filesystem/network/device access or native instruction. Supplied in-memory readers are sufficient. Do not add a command parent or register this leaf implicitly.

Installed primary authority, preserved as complete bytes with selected semantic-read ranges:

- [std::io reexports](<../target/coordinator-bridge-decision-r4-01/primary__lib__rustlib__src__rust__library__std__src__io__mod.rs#L311-L316>) establish the public `Read` route in this installed toolchain. The trait implementation now resides in alloc, rather than the older std source location.
- [Read contract](<../target/coordinator-bridge-decision-r4-01/primary__lib__rustlib__src__rust__library__alloc__src__io__read.rs#L87-L169>) states initialized buffer use, successful count bounds, EOF limits, safe-implementer overreport considerations, error behavior and the usual Interrupted retry recommendation.
- [Saturating addition](<../target/coordinator-bridge-decision-r4-01/primary__lib__rustlib__src__rust__library__core__src__num__uint_macros.rs#L2511-L2526>) and [wrapping subtraction](<../target/coordinator-bridge-decision-r4-01/primary__lib__rustlib__src__rust__library__core__src__num__uint_macros.rs#L2704-L2719>) support the named integer operations below.

These are installed-source observations, not compiler or runtime output. Any subsequent language/library allegation needs its own relevant selected-toolchain authority.

## 2. Public surface — D1 resolved

Use these names and public field types; ordinary Rust layout only, not an external ABI:

```text
MAX_ID_LENGTH: usize = 64
MAX_COMMAND_LENGTH: usize = 16384
MAX_REQUEST_LENGTH: usize = 16449
INVALID_REQUEST_STATUS: i32 = 64

Line { pub text: Vec<u8>, pub size: usize }
ReadStatus { Line, Eof, Error }
Request {
    pub id: Vec<u8>,
    pub command: Vec<u8>,
    pub size: usize,
    pub command_size: usize,
    pub has_separator: bool,
    pub error: Option<&'static str>,
}

pub fn read_line<R: std::io::Read + ?Sized>(input: &mut R, output: &mut Line) -> ReadStatus
pub fn valid_id(id: &[u8]) -> bool
pub fn valid_utf8(text: &[u8]) -> bool
pub fn parse_request(input: &Line) -> Request
```

`Line` and `Request` derive `Debug, Clone, Default, PartialEq, Eq`; all default vectors are empty, counts zero, separator false and error None. `ReadStatus` derives `Debug, Clone, Copy, PartialEq, Eq`, with no default added. Vectors own exact bytes independently of readers and source carriers. Error text is a static literal, not an allocated diagnostic or dynamically borrowed string. No convenience text API, normalization or parser-status redesign.

### Reader adaptation

Read one byte per `Read::read` call into initialized `[u8; 1]` storage. No bulk prefetch beyond a delimiter. A caller may supply its own buffered reader later; this leaf creates no I/O owner and does not close, seek, flush or reopen its reader.

- `Ok(1)` supplies that byte. LF ends the line without being counted or retained; its receipt still distinguishes an empty line from EOF.
- `Ok(0)` ends this call as clean EOF: return Eof if no byte was received, otherwise finish the final line. This is not a promise that every possible reader remains permanently at EOF.
- Any `Err`, **including Interrupted and UnexpectedEof**, returns Error immediately, preserving partial output and skipping final CR normalization. No automatic retry. This explicitly maps returned Rust read errors to the reference's nonthrowing stream-error result; it does not claim identical low-level EINTR or C++ exception-mask behavior. The stdlib's general Interrupted recommendation is intentionally not used to add retries absent from the expressed reference error branch.
- A safe custom reader that overreports `Ok(n > 1)` also returns Error without counting/copying its scratch byte. This finite Rust-only defensive outcome is not a C++ stream behavior claim.
- A reader panic propagates; do not catch/replace it. Partial committed bytes remain in the caller's carrier. No equivalence to the outer C++ caller's exception-to-exit handling is claimed.

No sticky stream-error adapter is added. Each call clears its output and reads the supplied reader at its current state. Reader-specific error persistence remains the reader's responsibility; the actual C++ caller exits on the first error.

## 3. Line algorithm and bounded saturation witness — D2 resolved

Public `read_line` first clears text and resets size to zero. Preserve the reference loop: count every non-LF byte with saturation at `usize::MAX`, retain at most16450 bytes, and keep the last actual non-LF byte even after retention stops. Drain oversized lines through their delimiter. On successful termination strip one trailing CR only when the count is not saturated; shrink retained text only if its length is greater than the adjusted count. Do the same at clean EOF. Empty LF, EOF, CRLF, trailing CR at EOF, doubled CR and error-before-normalization remain distinct.

Admit exactly one private factoring boundary: `read_line_body<R: std::io::Read + ?Sized>(input: &mut R, output: &mut Line) -> ReadStatus`. The public function clears the carrier then directly calls this shared body. The body contains the actual loop and terminal normalization; it does not clear supplied state. Only in-file tests may call it with a near-saturated starting count. No separate test algorithm, public seeded-reader API, global override or copied counter/normalizer is admitted.

This bounded private witness directly exercises the production body with a synthetic count; it does **not** demonstrate processing `usize::MAX` actual stream bytes. All ordinary-reader semantics must also be tested through public `read_line`, including its reset behavior.

### Public carrier arithmetic

Keep public carrier construction, including inconsistent caller-supplied size/text, rather than silently imposing a new invariant. After finding the first TAB at index `separator`, compute the reported command size with two explicit wrapping subtractions: `input.size.wrapping_sub(separator).wrapping_sub(1)`. This preserves unsigned arithmetic on the target Windows x64 width and avoids debug/release divergence. Do not saturate, clamp or reject this arithmetic as malformed metadata.

Do not add an independent text-length check. The reference uses the reported count for limit/empty checks and uses the full retained suffix for UTF-8/content validation and copying. Consequently fabricated carriers may report a short command yet contain a longer accepted suffix; preserve that behavior. The reader's16450-byte retention bound applies to reader-produced carriers, not every externally constructed `Line`.

## 4. Validation and parsing — D3 resolved

Mechanically retain the reference UTF-8 byte-walking algorithm. Do not replace it with a stdlib text conversion in this slice. `u8` lead/continuation values and a `u32` assembled scalar avoid signed-character changes; preserve shortest-form minima, continuation counts, surrogate exclusion and maximumU+10FFFF. No unsafe/string conversion is needed.

ID validation accepts exactly1–64 bytes drawn from ASCII letters/digits/underscore/hyphen, without case folding. UTF-8 validation accepts empty input, ASCII NUL, BOM and noncharacters; NUL/content restrictions are imposed only by request parsing.

Parser output rules:

1. Initialize defaults and preserve `input.size`.
2. Search the first TAB in `input.text`. If absent, return `expected <id> TAB <commandline>` with no separator, ID or command.
3. Set the separator flag and wrapping command count before checking ID. Invalid ID returns `id must match [A-Za-z0-9_-]{1,64}` with no copied ID/command.
4. Copy a valid ID before command checks. Keep it in every later error.
5. In exact order: reported count >16384 → `command exceeds byte limit`; count0 → `command is empty`; invalid suffix UTF-8 → `command is invalid UTF-8`; NUL or CR in suffix → `command contains NUL or embedded CR`; otherwise copy the entire suffix into command with error None.

Do not trim, normalize, split on later TABs, interpret `exit` or add a general whitespace/LF ban. Reader framing prevents LF in ordinary delivered lines; a fabricated carrier is a separate public input and the reference parser has no LF prohibition. Never trust nonempty copied ID alone as a successful request: callers must also inspect error.

## 5. Locked finite source tests — D4 resolved

Exactly these16 names are admitted. Preserve all older source/assertions. Tests use local in-memory inputs, exact independent byte/count/error oracles and bounded scripts. No sleeps, threads, global injection, native transports or OS calls. Fixtures must create scalar metadata before borrowing the same value mutably in a multi-argument call.

| Test name | Required cases / exact observations |
|---|---|
| `limits_and_default_output_are_exact` | Literal64/16384/16449/status64, independent retained-prefix cap16450 through reading, all default fields; compare statuses explicitly. |
| `reader_empty_lf_and_clean_eof_are_distinct` | Empty input→Eof; LF→Line with empty text/count0 then Eof; nonempty unterminated bytes→Line then Eof. An object passed as `&mut dyn Read` exercises the `?Sized` API in an ordinary case. |
| `reader_strips_one_terminal_cr_only` | LF/CRLF equivalence, trailing CR at EOF, CRCRLF retaining one CR, embedded CR, leading/trailing spaces. |
| `reader_bounds_prefix_and_drains_oversize` |16449/16450/16451 retained-length boundaries and a longer line; full logical count, last-CR handling beyond retained prefix, following valid line preserved and read separately. No giant fixture. |
| `reader_maximum_request_with_crlf_is_preserved` |64 ID bytes+TAB+16384 command bytes accepted intact for LF and CRLF; adjusted count16449, ID/command lengths and full bytes exact. |
| `reader_partial_error_is_not_eof_or_line` | Error before input and after partial bytes ending in CR; exact partial text/count and no CR removal. Separate Interrupted, UnexpectedEof and ordinary-error cases return Error without retrying; a following scripted byte remains unread. An overreporting reader returns Error without using its scratch byte. A one-shot deliberate reader panic is caught only by the test; assert its exact payload, partial bytes/count and retry from the reader's next scripted state. |
| `reader_reuse_clears_prior_result` | Reuse one nonempty carrier across successful, empty-line, error-before-data and EOF calls; stale text/count erased on every public entry. |
| `counter_saturation_preserves_terminal_rule` | Private shared-body seed `size=usize::MAX-1` with empty text, then bytes `A\r\n`: final saturated countMAX and retained `A\r`. A nonoverflow control seededMAX-3 with the same bytes reachesMAX-1 before, thenMAX-2 after, CR normalization; its short retained prefix remains `A\r` because its length is below the synthetic adjusted count. Also a seedMAX plus non-CR byte staysMAX. Public zero-reset case independent. Label synthetic-count coverage explicitly. |
| `id_ascii_alphabet_and_boundaries_are_exact` | All allowed ASCII classes/case; lengths1/64; empty/65, space/TAB/punctuation/NUL/non-ASCII failures. |
| `utf8_scalar_boundary_controls` | Empty/ASCII including NUL; C2 80, DF BF, E0 A0 80, ED 9F BF, EE 80 80, EF BF BF, F0 90 80 80, F4 8F BF BF and BOM accepted. Mixed adjacent scalar sequence accepted. |
| `utf8_invalid_sequences_are_rejected` | Isolated/wrong continuations, every truncated width, C0 AF, E0 80 AF, ED A0 80, F4 90 80 80, F5 and F8 leads with complete or otherwise viable controls; retain neighboring valid examples. |
| `separator_and_id_failures_precede_command_checks` | Missing TAB, leading TAB,65-byte ID; pair ID failures with later command-limit/encoding/content errors so precedence matters. All output fields exact, not just error text. |
| `command_byte_limit_and_empty_order_are_exact` |0/1/16384/16385 reported-byte cases through ordinary carriers; multibyte UTF-8 count is bytes. Oversized retained prefixes still use full count. Valid ID retained and command empty on errors. A fabricated carrier whose computed command_size is0 (for example size2 with text `A TAB invalid-byte`) still chooses empty before inspecting its suffix. |
| `invalid_utf8_precedes_nul_and_cr_rejection` | Invalid encoding plus NUL/CR chooses UTF-8 error; repaired encoding reaches content error. Valid UTF-8 validator accepts NUL; parser rejects it. NUL and CR each independently tested. |
| `accepted_requests_preserve_owned_bytes` | First TAB only, extra TABs/spaces/case retained, `exit`/`EXIT`/` exit ` copied as ordinary data. Mutate/drop input after parse and retain exact owned ID/command. |
| `carrier_invariant_or_wrap_contract_is_explicit` | Fabricated `text=A TAB X,size=0` yields command_sizeMAX-1 and length error with ID A; `text=A TAB XY,size=3` yields reported1 but copies XY; size2 chooses empty. A suffix LF is accepted in a fabricated carrier. A reported in-limit count with actual suffix16385 bytes remains accepted to pin absence of an added text-length check. |

The nonsaturating private control must actually stay belowMAX **before** the terminal-CR check; choose its seed/byte count accordingly. Assertions use literal expected arithmetic relative toMAX and do not call the same production helper to derive the oracle. Reader scripts record call/order and bytes, without destructor assertions or repeat panic. An error/panic partial-output case must have viable bytes so success/EOF substitution would be visible.

These names are locked specifications, not authored or compiled tests. Until the worker delivers them, the current135-source/51-target-candidate inventory does not increase. A later source-only delivery adds no implicit root registration or runtime credit.

## 6. Execution, evidence and review

No Cargo, rustc, build, clippy, Miri, native execution, test listing, probe or project helper is admitted, including in scratch copies. A future worker may run only the specifically assigned single-file rustfmt check/format and read-only Git commands if its dispatch repeats that allowance; this contract alone starts no command. Preserve raw UTF-8 command outputs, warnings, exits and before/after source bytes. A formatter result is not compilation evidence.

Freeze exact source/reference/norm/dependency inputs before implementation. Preserve two independent fresh reviews with full source/diff coverage, B-only relevant TESTING and no implementer narrative or prior findings. Required fixes get the usual isolated re-review. The ledger stays pending until the appropriate actual source/review gates; a contract signature itself is no port/review credit.

The separate [offline metadata contract](<PORT_INTERFACE_A4_KERNEL_METADATA.md>) is unchanged. Its source and tests remain byte-frozen; new documentation baselines replace stale live-norm expectations only through a recorded packet refresh that keeps every earlier packet/receipt. No provider retry, model switch or quota estimate becomes an automatic dispatch grant.
