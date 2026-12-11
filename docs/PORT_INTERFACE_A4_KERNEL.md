# A4 kernel-module snapshot — signed bounded interface

**Coordinator-signed decision: PORTING §5 #45.** Implementers port source/tests; the coordinator owns this contract, review boundaries and ledger. This grants no build, native, Miri, probe, import/control or scratch execution and no root registration.

## 1. Primary inputs and existing surface

Primary [C++ header](<../../hyper-reV/usermode/src/nt/kernel_module.hpp>) and [implementation](<../../hyper-reV/usermode/src/nt/kernel_module.cpp>) define an owned query snapshot and borrowed byte-oriented `std::string_view` names/paths. [Kernel cache](<../../hyper-reV/usermode/src/sys/kernel.cpp>) copies names into string keys; [diagnostics](<../../hyper-reV/usermode/src/sys/diagnose.hpp>) formats names and compares `ntoskrnl.exe`. Neither downstream caller is assigned here.

The pre-decision [17-input snapshot](<../target/coordinator-kernel-interface-r11-02/snapshot.json>) is 8215 B, SHA-256 `8e0ef189f17f1ebb3e369921b260bc65d23139c84e40434e873327e164f8e4c0`. It retains the [unsigned alternatives](<PORT_INTERFACE_A4_KERNEL_DRAFT.md>), original inputs and current rules before this publication. Original [consumer source](<../crates/usermode/src/nt/kernel_module.rs>) is 17835 B, SHA-256 `1d6630743c2419652158c48a5e06de700328ff41e3383f7743259c36278c7d92`. The current-query owner/seams and privilege implementation are direct dependencies, not permission to rework those units.

Preserve `RawKernelModule`, `RawModulesHeader`, `KernelModuleInfo`, `KernelModules`, `KernelModulesIter`, existing methods/visibility and borrowed iteration. Preserve `KernelModuleInfo`'s `Debug, Clone, Copy, Default, PartialEq, Eq` traits and existing `base`, `size`, `name: &str`, `path: &str` fields. Four existing tests, all assertions/values and source names are locked:

1. `raw_kernel_module_abi_layout`
2. `parse_synthetic_modules_snapshot`
3. `logical_byte_len_303_truncates_viable_304_byte_record_with_positive_control`
4. `query_to_kernel_modules_pipeline_respects_logical_303_vs_304_length`

## 2. Exact byte views with compatibility presentation

Select the bounded additive adaptation: add **two public borrowed fields** to `KernelModuleInfo<'a>`, `name_bytes: &'a [u8]` and `path_bytes: &'a [u8]`, plus `KernelModules::find_bytes(&[u8]) -> Option<KernelModuleInfo<'_>>`. No separate view type, codec framework, owned string, configurable parser, raw constructor or generic dispatch layer is needed.

- `path_bytes` is the prefix of the record's own 256-byte `full_path` before its first NUL, or all 256 bytes if no NUL exists.
- Name parsing starts independently at `offset_to_file_name`. For offsets less than 256, `name_bytes` is the prefix of that suffix before its first NUL, or the whole suffix if no NUL exists. Do **not** clamp to the path's first NUL: a separately terminated name after an earlier NUL is reference-defined and must survive.
- For offsets at least 256, return an empty name byte slice without forming an out-of-range pointer/reference. Unterminated/out-of-range inputs are deliberately defined bounded behavior instead of C++ overread/UB; they do not change `base` or `size` or independently invalidate the record.
- `name` and `path` remain compatibility/presentation fields: independently borrow valid UTF-8 of the corresponding byte slice, otherwise `""`, with no allocation or lossy replacement. Byte fields are authoritative for identity. Invalid UTF-8 must not silently match the empty string in lookup merely because its presentation field is empty.
- `find_bytes` scans in source order and returns the first exact case-sensitive byte match; `find(&str)` delegates to its argument's UTF-8 bytes, not presentation-field equality. Embedded NULs in the search argument are not stripped. A genuine empty parsed name (including the explicitly defined out-of-range-offset fallback) may match an empty search; invalid nonempty bytes may not.
- `Default` is base/size zero and all four slices empty. `is_valid` remains exactly `base != 0`, independent of size, path, name or string validity. `get` may return `Some` with base zero; neither iteration nor lookup silently filters it.
- All four borrowed views refer to record/snapshot storage for the same lifetime; `to_info` remains allocation-free. Public struct literal construction must now supply the two added fields or a `..Default::default()` tail. This finite source-shape addition is explicitly authorized; no claim of binary-layout compatibility is made for this non-ABI view. No existing callers outside this leaf were found in the current Rust usermode sources.
- Future module-cache integration must own exact name bytes before the snapshot dies (for example a byte-vector key), rather than use lossy/empty UTF-8 presentation as identity. Formatting/OS encoding and persistent cache migrations remain future explicit decisions. Do not change their planned types or source in this task.

## 3. ABI, ownership and bounded record extent

Retain x64 little-endian layout assertions for every raw field; add the whole `RawModulesHeader` size **304** and retain its alignment **8**, count offset **0**, module offset **8**, record size **296**, alignment **8** and all existing offsets. Reject unsupported layout at compile time rather than silently parse using another layout. Pointer-valued address fields are observations only; never dereference kernel addresses.

Keep the existing `QueryBuffer` ownership and full-word `from_raw_buffer(Vec<u64>)` compatibility path. Preserve `from_raw_buffer_with_len` and `from_query_buffer` visibility. Logical bytes, never backing length/capacity, bound every read and record. Fewer than eight bytes yield zero complete records; otherwise use `min(declared_count, (logical_len - 8) / 296)`. Ignore leftover partial-record bytes and records beyond declared count. Do not multiply an unchecked declared count into a pointer span, reinterpret a short buffer as a whole 304-byte header, or expose mutable views.

`is_empty` remains logical payload emptiness, not successful parsing or `count == 0`. Thus seven-byte and 303-byte nonempty payloads remain nonempty with zero complete records. `get` returns `None` outside the bounded count, including `usize::MAX`; iteration retains `ExactSizeIterator` and accurate remaining `size_hint`, and repeated `next()` after exhaustion stays `None` without a fixture-added `.fuse()` masking behavior. Preserve first-match ordering and `IntoIterator for &KernelModules`.

## 4. Public snapshot and minimal sibling seam access

Test the real `KernelModules::snapshot`, not a new injectable parallel constructor. It acquires debug privilege (`20`, enable `1`, process `current_thread = 0`), skips **all** query calls when acquisition fails, calls the existing class-11 query when acquired and restores the exact previous raw BOOLEAN once before return or during query/diagnostic panic unwind. Inherited privilege process-token/LIFO/concurrency limits remain visible; TLS fixture isolation is not real process-token isolation. No real token mutation is admitted.

Query already exports its scoped test transports to sibling NT modules. Privilege's same existing functions are currently private to that leaf. Permit **only** this bounded sibling source delta in [privilege source](<../crates/usermode/src/nt/priv_guard.rs>):

- Change the two existing `test_seam::with_mock_adjust` and `test_seam::with_err_sink` visibility annotations to `pub(crate)` so a test-only re-export can widen them to the NT parent.
- Add one `#[cfg(test)] pub(super) use test_seam::{with_err_sink, with_mock_adjust};` at the privilege module root. Keep the seam module private, all function bodies/production bytes and all fourteen privilege tests/assertions unchanged.
- No query/allocator/logging/root/dependency changes, no duplicated TLS framework and no new mock API. Native compiler acceptance and visibility remain future gates; fresh reviewers inspect this complete sibling before/after/diff as well as the consumer.

Use distinct aliases for privilege/query sinks and release recorder borrows before callbacks/reentry. Both failure streams are captured through existing sinks, never unobserved stdout. Normal and panic tests assert exact payload, ordered event trace, query counts and previous-state restoration, with a subsequent controlled operation demonstrating the transports remain usable. Do not panic deliberately in a restore destructor during another unwind.

## 5. Finite required witness matrix

All tests remain active on native/Miri semantic paths; no arbitrary threshold or unexplained cfg exclusion. Keep four existing bodies/assertions and add the following bounded cases, combining related cases within tests when clear:

| Boundary | Required observations and viable controls |
|---|---|
| Layout | All raw offsets/sizes/alignment, little-endian/x64 assumptions, header size 304; independent literal expected values. |
| Extents | Logical lengths 0, 1, 4, 7, 8, 303, 304, 599, 600 and 601 over adequately initialized backing; nonzero poisoned padding; declared counts 0, 1, 2 and `u32::MAX`; identical valid 2-record backing for 599 vs 600. Zero declared count with viable records proves declaration gating. No rounded-capacity admission. |
| Views | ASCII independent paths/names, name offset 0, at path NUL, after earlier path NUL with valid second string, 255, 256 and 65535. No-terminator 256-byte case; terminal NUL; invalid UTF-8 path with valid name; valid path with independent invalid name; split-codepoint name offset; raw bytes match exactly. |
| Lookup/value | Duplicate names return first, case mismatch, miss, empty-name match and invalid-nonempty-name rejection for `find("")`, embedded-NUL search miss, `find_bytes` hit for invalid UTF-8. Base-zero record remains enumerable/lookup-visible but invalid; default all-empty; size-zero with nonzero base remains valid. |
| Iteration/lifetime | Exact order, count/len/size_hint before and after each step, repeated exhaustion, zero/short/declared-zero snapshots, `get(count)`/`get(usize::MAX)`, `IntoIterator`; views remain borrowed from the live owning snapshot without cloning pointer-bearing records into detached references. |
| Actual snapshot | Failed privilege acquisition with exact existing diagnostic and zero query; success previous states 0/1/noncanonical `0xA5`, exact acquire→probe→fill→restore→caller trace and populated data surviving restore; signed-success status control. Empty/failed query still restores. Panics in query probe, fill and query error sink assert exact unwind payload plus one restore and later usable seam. Privilege-acquire handler/sink panic produces no fictitious acquired-guard restore/query. Restore nonzero/failure status is ignored as in the reference. |

Fixtures may write to initialized aligned backing using existing patterns; end mutable borrows before forming shared views. Small synthetic values for observed kernel addresses are never dereferenced. No new concurrency framework is needed merely to re-test existing seam internals; this unit's new responsibility is **composed public-constructor ordering**, which sibling-only tests do not establish.

## 6. Ownership, evidence, reviews and exit criteria

Exclusive worker writes: [consumer](<../crates/usermode/src/nt/kernel_module.rs>), the three narrowly authorized test-only privilege access edits above, and a new assigned evidence directory. No docs/ledger/roots/manifests/reference/other source. Record raw before/after and full binary diffs separately for both source files before editing untracked bytes. Independently rehash non-owned inputs before/after. Retain every command/exit/stdout/stderr, including git differences/advisories and all formatter attempts; do not reconstruct missing transcripts later. Scoped stable rustfmt only on the two assigned leaves is permitted, but formatting must not rewrite unchanged privilege bodies; preserve the source diff and report any drift instead of claiming an unchanged prefix.

Delivery must include complete source-derived test inventory, old-assertion preservation, exact hashes/line-endings and explicit unexecuted gates. Two fresh isolated reviewers receive complete current/before/diffs, primary files, signed rules/direct dependencies; B additionally reads TESTING. Contested or HIGH findings require the specified fresh closure. The two consumer ledger rows stay pending until implementation is collected, then at most ported; source review, root registration, native build/list/run, Miri and real Windows behavior each require their own evidence. Privilege's historical stream-capture HIGH is not closed by this sibling-access delta.
