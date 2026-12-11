# PE exact-byte export names — signed bounded interface

**Coordinator sign-off: PORTING §5 #48.** Port the exact byte-name semantics of the [primary export descriptor](<C:/Users/Administrator/Documents/hyper-reV/vendor/pe/include/pe/export_directory.hpp>) and [primary image traversal/lookup](<C:/Users/Administrator/Documents/hyper-reV/vendor/pe/include/pe/image.hpp#L80-L136>) additively. Existing UTF-8 APIs and their malformed-text fusion remain unchanged. This contract grants only the four source/test paths below; no KernelState, usermode registration, manifests, dependency/feature changes, hardware transport or execution.

## Exact public surface and ownership

Add `ExportBytesInfo<'a>` in the export module and re-export it from the crate root, with these fields and traits:

```rust
// Borrowed Rust value, not a native ABI overlay.
// Debug, Clone, Copy, PartialEq, Eq
pub struct ExportBytesInfo<'a> {
    pub is_ordinal: bool,
    pub forwarded: bool,
    pub ordinal: u32,
    pub name: &'a [u8],
    pub rva: u32,
}
// ExportBytesIter<'a>: Debug + Clone + Iterator<Item = ExportBytesInfo<'a>> + FusedIterator
// Re-export ExportBytesIter from the crate root.
// ImageRef<'a>
pub fn exports_bytes(&self) -> ExportBytesIter<'a>;
pub fn find_export_bytes(&self, name: &[u8]) -> Option<ExportBytesInfo<'a>>;
pub fn find_export_bytes_rva(&self, name: &[u8]) -> Option<u32>;
// ImageMut<'a>: receiver reborrow, never the full backing lifetime
pub fn exports_bytes(&self) -> ExportBytesIter<'_>;
pub fn find_export_bytes(&self, name: &[u8]) -> Option<ExportBytesInfo<'_>>;
pub fn find_export_bytes_rva(&self, name: &[u8]) -> Option<u32>;
```

The iterator borrows immutable image bytes; no production allocation or copied name ownership. Image mutation stays excluded while names borrow it. Preserve the existing `ExportDirectory` representation, `Pod` implementation and every ABI assertion. Preserve every current UTF-8 API signature, behavior and existing trait guarantee. Shared bounded traversal, if selected, is confined to the export module and this additive boundary; no unrelated parsing redesign.

## Required semantics

- NUL-terminated invalid UTF-8 is a valid exact byte name and raw iteration continues to later entries. The legacy text iterator still fuses immediately at invalid UTF-8; legacy lookup still does not traverse past that point. No lossy decoding, replacement, normalization or filtering.
- Preserve existing absent/undeclared/undersized/OOB directory behavior and complete bounds checks for all nonempty function/name/ordinal tables. Zero-count declarations stay empty. No clamping or unchecked overlays.
- Preserve named-table order, ordinal-only omission and `is_ordinal == false`. A function index outside `number_of_functions` is skipped before name validation, even if its otherwise-unused name RVA is malformed. A malformed name on a valid index (zero/OOB RVA or no NUL before image end) terminates and fuses immediately, before any later valid sentinel.
- A nonzero name RVA pointing directly to NUL yields a valid empty byte name. A valid function RVA of zero is preserved, including `Some(0)` from lookup. Names have no invented length cap beyond their bounded image extent.
- Preserve `u32` wrapping ordinal addition, duplicate names, and half-open forwarded classification with the existing widened directory-end calculation. Do not sort entries or replace their iteration order with a hash map. Exact byte lookup returns the first matching entry; case differences and an embedded NUL in the caller's query remain significant (no caller-key trimming).
- No new dependency/feature/global state, unsafe reference overlay, production allocation, generic framework or additional public constructor is admitted.

## Frozen write scope and finite locked tests

Only [export definitions/traversal](<../crates/pe/src/export.rs>), [image forwarders](<../crates/pe/src/image.rs>), [public reexports](<../crates/pe/src/lib.rs>) and append-only additions to [PE integration tests](<../crates/pe/tests/pe_tests.rs>) may change. Preserve the test file's entire existing **83435-byte /2232-line** prefix (`1828efa44e2d7b3a7b8749df3a45aea63612eaab1a3bb68e3dd96ae5669768ae`), including imports/helpers/assertions and all17 authored names. Append helpers if useful, reuse existing builders, and add exactly these five names:

1. `exports_bytes_preserves_invalid_utf8_and_continues_while_exports_fuses`: invalid UTF-8 middle name followed by a valid sentinel; exact complete bytes/fields and continued raw iteration, unchanged text fusion and text lookup stopping before the later sentinel. Raw lookup finds both invalid bytes and the later valid name. Include an otherwise-identical valid middle-name control; repeated `next()` after termination on the actual iterator, without `.fuse()`.
2. `exports_bytes_named_forwarded_empty_and_long_names`: independent complete name/ordinal/RVA/forwarder expectations; both image wrappers and all new lookup methods, including empty/non-UTF8/long names, absent/case-mismatched/embedded-NUL query keys and valid RVA zero. Test forwarder begin-1/begin/end-1/end, ordinal-only omission, borrowed exact names, clone position and required trait bounds. No extra test names.
3. `exports_bytes_rejects_malformed_directories_and_fuses_on_bad_name_rva`: separate viable controls for absent/undeclared/undersized/truncated directory, nonempty-table null RVAs, OOB table spans and large counts. Retain viable first elements to distinguish rejecting full spans from clamping. Zero-count declarations stay empty. Valid-index zero/OOB/unterminated name cases stop before a later valid sentinel. Use bounded drains followed by repeated underlying `next() == None`. Invoke new raw APIs directly; old text tests do not cover them. Preserve combined-check limitations where guards imply each other rather than claiming impossible independent coverage.
4. `exports_bytes_skips_oob_function_index_and_handles_unaligned_buffer`: skipped invalid function index before a valid sentinel, including a malformed name RVA on the skipped entry to distinguish skip-before-name-validation. Explicitly aligned backing with offset1, a separate `lfanew % 8 == 4` layout and independently unaligned table offsets; both image wrappers and full outputs. Miri-compatible fixtures are not Miri evidence.
5. `exports_bytes_wrapping_ordinal_and_duplicate_names_preserve_table_order`: independent literal unsigned-overflow expectations, distinct entries, non-UTF8 duplicates and exact first-match lookup in table order. No sorting/hash iteration or production arithmetic as oracle.

Existing inventory is16 default names plus one `alloc`-gated name. Proposed current inventory becomes21 default/22 with `alloc`, not an observed test listing. Never weaken/ignore/exclude old tests, suppress warnings or claim execution from formatting/source review. Retain exact before/after bytes, complete per-file deltas and raw command records. Scope stable rustfmt to the four selected files; retain every failed attempt and actual exit/environment/UTF-8 streams. No Cargo/rustc/build/test-list/native/Miri/probe/control/import/project-helper/scratch execution is admitted by this assignment.

## Review and integration gates

Two fresh isolated reviewers inspect the complete changed units and before/diffs, primary C++, current norms and direct dependencies; only B receives the relevant PE TESTING section. They receive no implementer reasoning or earlier verdicts. Current-source compilation/runtime remains a separate admission. The coordinator alone updates [mapped rows17/19/21](<FILE_MAP.tsv#L17-L21>) after collection, retaining old tested evidence historically rather than extending it to changed bytes. Source-only convergence permits `reviewed`, not `tested`. Future owned kernel cache, caller wrapping-arithmetic policy, root wiring, Windows effects and CLI byte presentation stay separate.
