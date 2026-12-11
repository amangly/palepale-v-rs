# PE byte-export boundary — unsigned next-unit draft

**Historical planning draft, superseded by the [signed §5 #48 contract](<PORT_INTERFACE_PE_EXPORT_BYTES.md>).** The proposals below retain their planning wording; only the signed contract grants the current assignment. The [kernel analysis receipt](<../target/coordinator-kernel-boundary-250-01/received-summary.json>) and [clarification](<../target/coordinator-kernel-boundary-250-01/clarification-addendum.json>) distinguish proposals from results. Its32 reported pins were checked in the [dump collection](<../target/coordinator-dump-collection-252f-01/result.json>). The lead inspected the [current export traversal](<../crates/pe/src/export.rs>), [immutable forwarders](<../crates/pe/src/image.rs#L229-L246>), [mutable reborrow forwarders](<../crates/pe/src/image.rs#L455-L469>), [existing invalid-UTF8 fusion test](<../crates/pe/tests/pe_tests.rs#L1974-L1997>), and primary [byte-name traversal](<C:/Users/Administrator/Documents/hyper-reV/vendor/pe/include/pe/image.hpp#L80-L112>). Text-only iteration currently stops at an invalid UTF-8 name, while future kernel cache identity needs exact bytes and later names.

## Dependency order

1. Close the [dump source correction and isolated review gate](<PORT_REVIEW_A4_DUMP.md>). Its PE/normative input freeze stays in force; disjoint write paths do not imply independent read dependencies.
2. Sign an additive PE byte-name interface, freeze its complete before-images/dependencies, delegate implementation, then run two fresh isolated reviews.
3. Only after that closure, sign/delegate owned KernelState against the settled dump and byte-name APIs.
4. Handle root registration and separately admitted current-source compilation/native/Miri gates afterward. A source or formatter verdict establishes none of these results.

## Proposed additive API, not implemented

Add `ExportBytesInfo<'a>` with the same non-name fields as `ExportInfo<'a>` and `name: &'a [u8]`, plus a bounded fused `ExportBytesIter<'a>`. Preserve all existing UTF-8 APIs, assertions and behavior. Immutable image accessors use the underlying immutable-view lifetime; mutable-owner accessors use the receiver reborrow lifetime:

```rust
// ImageRef<'a>
pub fn exports_bytes(&self) -> ExportBytesIter<'a>;
pub fn find_export_bytes(&self, name: &[u8]) -> Option<ExportBytesInfo<'a>>;
pub fn find_export_bytes_rva(&self, name: &[u8]) -> Option<u32>;
// ImageMut<'a>
pub fn exports_bytes(&self) -> ExportBytesIter<'_>;
pub fn find_export_bytes(&self, name: &[u8]) -> Option<ExportBytesInfo<'_>>;
pub fn find_export_bytes_rva(&self, name: &[u8]) -> Option<u32>;
```

- NUL-terminated invalid UTF-8 is a valid byte name and does not prevent later byte entries. Existing text iteration continues to fuse at its first invalid UTF-8 name, as locked today.
- Preserve bounded directory/table validation, zero/OOB/unterminated name termination, OOB function-index skipping, wrapping ordinal addition, table order, duplicate names and the half-open forwarder range. Do not add decoding, normalization, allocation or a new parse policy.
- A shared bounded byte traversal with a small text adapter is a candidate, not an instruction to redesign unrelated parsing. Existing `ExportDirectory` representation and ABI assertions remain unchanged.
- Candidate write scope: [export definitions](<../crates/pe/src/export.rs>), [image accessors](<../crates/pe/src/image.rs>), [public reexports](<../crates/pe/src/lib.rs>) and append-only additions to [PE tests](<../crates/pe/tests/pe_tests.rs>). No current file is granted for edit by this draft.
- Proposed info fields are exactly `is_ordinal: bool`, `forwarded: bool`, `ordinal: u32`, `name: &'a [u8]`, `rva: u32`, with `Debug, Clone, Copy, PartialEq, Eq`; the new iterator retains `Debug, Clone` and implements `Iterator<Item = ExportBytesInfo<'a>>` and `FusedIterator`. These borrowed Rust views are not native ABI overlays. Preserve named-only iteration (`is_ordinal == false`); a valid exported function RVA of zero is not a missing-name signal.
- Exact byte lookups use first match in table order, case-sensitive and without Unicode conversion or NUL trimming of the caller's key. A nonzero name RVA pointing immediately to NUL is a valid empty name; a name RVA of zero is still malformed. Ordinal-table indices outside `number_of_functions` are skipped before name validation, matching the existing ordering. A malformed name with a valid index fuses immediately and never reaches the later valid sentinel.
- No new dependency, feature gate, global state, unsafe slice overlay or production allocation. Shared bounded traversal, if chosen, is confined to the export module; retain all UTF-8 API signatures, behavior, existing trait guarantees and ABI constants. Image mutation remains excluded while returned byte names are borrowed.

## Proposed finite witnesses (not locked or executed yet)

Retain the full existing2232-line/83435-byte integration-test prefix, including all17 authored test names (16 default plus one existing `alloc`-gated name); append exactly five names. Helpers may be appended and existing builders reused, but no old test/helper/import edits or execution credit follow. Intended inventories are21 default/22 with `alloc`, subject to separately admitted actual listing.

1. `exports_bytes_preserves_invalid_utf8_and_continues_while_exports_fuses`: invalid UTF-8 middle name followed by a valid sentinel; exact complete bytes/fields and continued raw iteration, unchanged text fusion and inability of text lookup to reach the later sentinel. Raw lookup must find both invalid bytes and the later valid name. Include an otherwise identical valid-text middle-name control and repeated `next()` after termination, without `.fuse()`.
2. `exports_bytes_named_forwarded_empty_and_long_names`: independent complete name/ordinal/RVA/forwarder expectations; both image wrappers and all new lookup methods, including empty/non-UTF8/long names, absent/case-mismatched/embedded-NUL query keys and valid RVA zero. Test forwarder begin-1/begin/end-1/end, skip ordinal-only entries, and retain borrowed exact byte names rather than decoded stand-ins. Exercise clone position and trait bounds without adding extra test names.
3. `exports_bytes_rejects_malformed_directories_and_fuses_on_bad_name_rva`: separate viable controls for absent/undeclared/undersized/truncated directory, nonempty-table null RVAs, OOB table spans and large counts, retaining a viable first element to expose clamping. Zero-count declarations stay empty. With a valid function index, zero/OOB/unterminated names stop before a later valid sentinel; bounded drains followed by repeated underlying `next()` after `None`. The new raw API must be exercised directly; earlier text tests do not cover it.
4. `exports_bytes_skips_oob_function_index_and_handles_unaligned_buffer`: a skipped bad function index precedes a valid sentinel, including a malformed name RVA on the skipped record to distinguish skip-before-name-validation. Use explicitly aligned backing with offset1 plus a separate `lfanew % 8 == 4` layout and independently unaligned table offsets; exercise both image wrappers and full outputs. Miri-compatible design is not a Miri result.
5. `exports_bytes_wrapping_ordinal_and_duplicate_names_preserve_table_order`: independent literal unsigned-overflow expectations, multiple distinct entries, non-UTF8 duplicates and exact first-match byte lookup in table order. No sorting/hash iteration or production arithmetic as the oracle.

Only after collected source changes should mapped [PE rows17/19/21](<FILE_MAP.tsv#L17-L21>) lose current `tested` credit for the changed units, retaining historical evidence separately; fresh reviews allow `reviewed`, and separately admitted current-source execution restores `tested`. Do not mark new tests as executed or alter unrelated ledger rows.

## KernelState decisions still open

The analysis records exact cache refresh/duplicate/failure/pruning semantics and byte ownership, but §5 #49 remains unsigned. Decide explicit base-plus-RVA wrapping parity versus checked rejection; account for every reference generic scalar/span wrapper rather than silently dropping unused templates; and select the narrow test transport needed to exercise real virtual wrappers without a parallel implementation. Physical helpers remain the command layer's responsibility. Actual native query/privilege ordering, CR3/residency/provenance/aliasing/partial-copy prerequisites, stdout, sys-init/hooks, byte presentation and root integration remain distinct unfinished boundaries. The reference diagnostic header's missing ledger coverage is an inventory question, not permission to add or mark a row complete.
