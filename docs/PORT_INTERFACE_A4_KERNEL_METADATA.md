# A4 offline kernel metadata cache — signed bounded interface

**Coordinator-signed PORTING §5 #49, source-only subset.** Implement only owned metadata and refresh over supplied byte slices. This is a genuine partial translation of the cache loop, not a replacement implementation of native initialization, memory transport, image acquisition or system startup. Both kernel reference rows remain `pending` after this subset, even if its source reviews pass.

## 1. Scope and primary authority

Primary [kernel implementation](<../../hyper-reV/usermode/src/sys/kernel.cpp#L24-L73>) supplies cache-refresh order and [kernel header](<../../hyper-reV/usermode/src/sys/kernel.hpp#L11-L28>) supplies plain metadata/defaults/exact kernel-name lookup. [Byte exports](<../crates/pe/src/export.rs>) and [immutable image view](<../crates/pe/src/image.rs>) are the only production workspace dependencies needed by this slice. The surrounding native/hypervisor behavior is explicitly excluded, not mocked or stubbed into apparent completion.

Writable source: **only** new `crates/usermode/src/sys/kernel.rs`. No sibling test seam, root declaration, manifest, loader, hook, native query, hypercall or arbitrary memory read/write changes. The leaf consumes existing memory slices; it performs no process/device/network/filesystem access, privileged instruction or pointer dereference from numeric addresses. Numeric base/RVA/CR3 values are metadata only. No production `unsafe` is needed.

## 2. Exact owned surface

Use the existing planning names, with these complete fields and derives:

```rust
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelModule {
    pub base: u64,
    pub size: u32,
    pub exports: std::collections::HashMap<Vec<u8>, u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelState {
    pub curr_cr3: u64,
    pub modules_list: std::collections::HashMap<Vec<u8>, KernelModule>,
}

impl KernelState {
    pub fn new() -> Self;
    pub fn nt(&self) -> Option<&KernelModule>;
    pub fn refresh_from_images<'n, 'i, I>(&mut self, snapshot: Option<I>)
    where
        I: IntoIterator<Item = (&'n [u8], u64, u32, Option<&'i [u8]>)>;
}
```

Each input tuple means `(exact_name_bytes, base, reported_size, optional_mapped_image_bytes)`. Module-name and image lifetimes are independent. Both disappear after the call; keys and values in the result are owned. `curr_cr3` starts at zero and is never queried or changed by refresh. `nt()` performs only exact `b"ntoskrnl.exe"` lookup. No new callback/transport trait, global registry, public helper type or generic object-bit conversion is authorized.

## 3. Finite semantics

1. `snapshot == None` means unavailable input and preserves the complete state without iteration. `Some(empty_iterator)` means an available empty list and prunes every module; it still preserves `curr_cr3`. This interface does not parse or claim coverage of native-query backing-length validation.
2. Iterate once, in supplied order. Skip `base == 0` before adding to the seen-name set. Nonzero base with zero size is valid metadata. Copy names exactly, including empty/non-UTF8/NUL-containing/case-distinct names; do not normalize, decode or truncate them.
3. Mark valid names seen before checking the old cache or optional image. Equal base **and** size retain the entire prior entry without interpreting the new image. Either differing field requires attempting replacement.
4. For a needed replacement, absent image bytes or `pe::ImageRef::from_bytes` failure preserve any old entry; a previously missing key stays missing. A malformed PE is tested against an otherwise valid repaired image. No separate hand-written PE parser is allowed.
5. For a valid image view, traverse its real `exports_bytes()` iterator. Skip forwarded entries before insertion. Keep the first non-forwarded entry for each exact export byte name; empty names and RVA zero remain values. Store `base.wrapping_add(u64::from(rva))`, preserving the reference's unsigned numeric addition without dereferencing the result. Do not sort the input, use legacy text exports, reject high RVAs or silently overwrite duplicates.
6. Insert the new `KernelModule` after export iteration, even if the export map is empty. The image-view parser/iterator's existing bounded malformed-table behavior is inherited: malformed exports can yield an empty/prefix map; that is not whole-image rejection. No claim that this operation performs or validates the excluded dump acquisition is permitted.
7. Duplicate module names operate sequentially against the currently updated cache. Success→same-metadata skips, success→different-success replaces, success→different-failure retains, failure→success populates. A later base-zero duplicate never undoes an earlier valid seen record.
8. Prune only after normal completion, retaining exactly keys in the seen set. Iterator panic propagates normally; already committed entries remain and final prune has not run. This explicit Rust unwind behavior is not a claim of C++ `noexcept` parity. Allocation-abort behavior is not tested by artificial OOM.

## 4. Locked offline tests

Add exactly these twelve `#[test]` functions in the new leaf. No dependency test changes. Build small initialized PE32+ fixtures with independent literal field locations/byte expectations, real `ImageRef`/`exports_bytes` and no application/device execution. Expected maps and arithmetic results are independently spelled out, not recomputed by a duplicate implementation. Every negative control has a viable positive counterpart.

1. `default_new_and_nt_lookup_are_exact`: new/default state and module defaults, complete empty maps/zero values; exact kernel-name positive and uppercase/mixed-case/trailing-NUL/trailing-space/empty/non-UTF8-suffix negatives; cloned metadata remains independent after mutation.
2. `unavailable_snapshot_preserves_and_available_empty_prunes`: fully seeded state, `None` unchanged, `Some(empty)` clears modules, nonzero `curr_cr3` preserved in both. An instrumented available iterator proves one conversion/one traversal; no sorting or second iteration.
3. `base_zero_is_skipped_before_seen_and_zero_size_is_valid`: cached base-zero-only name is pruned despite viable supplied PE; no entry at zero; valid nonzero/zero-size input creates exact export metadata. Paired identical image with nonzero base makes acceptance viable.
4. `unchanged_pair_skips_replacement_and_either_metadata_change_refreshes`: same base+size retains distinctive old exports even when a different valid image, `None`, or malformed bytes are supplied; base-only and size-only changes each install distinguishable new maps; preserve CR3.
5. `failed_replacements_retain_empty_exports_replace_and_unseen_prunes`: absent/malformed changed images retain complete prior entries; new failures stay absent; valid no-directory and all-forwarded images replace old exports with empty maps; unseen entry pruned; repaired malformed image successfully replaces on a second invocation.
6. `duplicate_modules_follow_sequential_cache_state`: one ordered fixture covers success→equal (use different-image poison), success→different success, success→different failure, failure→success, zero→valid and valid→zero. Compare the complete final map to independent expectations; reverse one conflicting-success order to require its different winner.
7. `module_and_export_byte_keys_are_owned_without_normalization`: invalid UTF8 module/export names followed by a valid named export; empty, NUL-containing module names and case-distinct module/export names. After refresh, safely mutate/drop original name and image vectors and assert all complete cached keys/values remain exact. Do not claim interior NUL survives inside a PE NUL-terminated export name.
8. `forwarded_entries_do_not_reserve_names_and_nonforwarded_first_wins`: real PE duplicates forwarded→ordinary, ordinary→ordinary and ordinary→forwarded, standalone forwarder, empty export and RVA zero; independently literal addresses and complete export map. Exercise more than one module to detect shared-map reuse.
9. `numeric_export_addresses_wrap_without_dereference`: small image bytes with base `0xffff_ffff_ffff_e000`; RVA `0x3000` gives literal `0x1000`, RVA `0x1fff` gives literal `u64::MAX`, RVA zero gives the base; separate ordinary base/RVA controls. These are metadata arithmetic, not mapped/resident address claims.
10. `unaligned_mapped_images_and_invalid_headers_use_real_pe_parser`: explicit safe aligned backing plus one-byte offset and PE `lfanew` congruent4 modulo8; ensure actual alignment condition rather than relying on a Vec<u8> alignment accident. Invalid DOS/PE/optional-header declarations each retain prior metadata, with repaired same-payload acceptance. No unsafe overlays or raw object construction.
11. `malformed_exports_preserve_bounded_iterator_prefix_behavior`: real valid export prefix, malformed name and later viable sentinel. Cache keeps only prefix; repairing the bad name exposes the sentinel. Invalid export-table bounds produce successful image replacement with an empty map, contrasted with invalid PE headers retaining the old map. All loops bounded by small fixtures.
12. `input_iterator_unwind_keeps_committed_entries_and_defers_prune`: custom finite iterator panics once with an exact payload after yielding one successful changed module; verify already-committed new entry, preexisting unseen entry (no prune), absence of unyielded entries and unchanged CR3. Record-only iterator Drop witnesses exact destruction; after catch, an independent successful refresh demonstrates usable state and completes pruning. No assertions/panics in Drop or unbounded threads.

These twelve names are a source inventory only. They do not increment registered usermode51, unregistered NT55, alias7 or dump10 counts. Source review and rustfmt are not compilation/native/Miri results.

## 5. Delivery and review boundary

Before writing, freeze all assigned read-only inputs and preserve absent/new-source observation. Work only in the new leaf and assigned evidence directory. Retain every authored pre-format/final byte snapshot, SHA256, line endings and a complete raw new-file diff; preserve every failed formatting attempt independently. Approved external commands are the explicit installed stable rustfmt `--version`, then `--check --edition 2024` for this single leaf, and read-only git diff/status. Formatting correction, if necessary, stays single-file with its own retained attempt. No Cargo/rustc/native/Miri/test-list/clippy/helper/probe/scratch execution is granted, and no package installation, commit or push.

Two fresh isolated reviewers inspect the complete new file, primary cache C++, current contract/norms and exact PE dependencies; B also reads the relevant TESTING section. Neither sees implementer reasoning, boundary-agent recommendations, prior/peer verdicts or formatting outcomes. Selected-toolchain language claims need primary source/documentation, not recalled restrictions. The boundary agent's uncited categorical Stacked Borrows claim about slice-length access is not a verified obligation for this offline no-pointer slice.

Native initialization, native snapshot acquisition, image dumping, logging/output, typed scalar/span wrappers, arbitrary memory transport, downstream callers and module wiring remain unimplemented by this subset. No stub or dummy success result is added for any excluded operation. Full `kernel.cpp`/`kernel.hpp` ledger rows stay `pending`; a separate review note tracks this completed subset without inflating whole-file coverage.
