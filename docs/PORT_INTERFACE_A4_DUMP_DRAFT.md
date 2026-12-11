# A4 mapped image dump — unsigned planning draft

**Not an implementation grant.** The [read-only analysis receipt](<../target/coordinator-dump-analysis-250-01/received-summary.json>) records Gemini-high `a4-dump-boundary`'s coverage and recommendations. The lead has inspected the [reference dump](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/sys/dump.cpp>), [owner declaration](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/sys/dump.hpp>), [PE bounds/view implementation](<../crates/pe/src/image.rs#L31-L165>), [mutable-view escape](<../crates/pe/src/image.rs#L295-L330>), [section accessors](<../crates/pe/src/section.rs#L279-L381>), [hypercall contract](<../crates/usermode/src/hypercall/mod.rs#L189-L225>) and [file writer](<../crates/usermode/src/util/file.rs#L25-L32>). A signed §5 decision must precede source assignment. Current alias reviews use their own frozen inputs and gain no new obligations from this draft.

## Recommended minimal surface

A new `crates/usermode/src/sys/dump.rs` only; no root, KernelState stub, private hypercall seam exposure, PE changes or file-helper changes. Actual future callers provide a closure over their explicit state/CR3; this is the production API, not a separate mock-only core.

```rust
pub struct ImgDump { data: Vec<u8> }
impl ImgDump {
    pub fn as_bytes(&self) -> &[u8];
    pub fn into_bytes(self) -> Vec<u8>;
    pub fn image(&self) -> pe::ImageRef<'_>;
    pub fn fix_sections(&mut self);
}
pub fn run<F>(mod_va: u64, read_virt: F) -> Option<ImgDump>
where F: FnMut(u64, &mut [u8]) -> bool;
pub fn to_disk<P, F>(path: P, mod_va: u64, read_virt: F) -> bool
where P: AsRef<std::path::Path>, F: FnMut(u64, &mut [u8]) -> bool;
```

These are declarations, not implementation. Private backing has no public arbitrary-mutation/empty-construction escape. Read-only views borrow the owner; consuming bytes relinquishes its invariant. No global CR3, self-reference, transport framework, Clone/Default requirement or unsafe operation is needed. Rust unwind propagates normally; no claim of C++ `noexcept` equivalence is made for caller panics or OOM policy.

## Decisions proposed for signing

- Header probe always requests 4096 initialized bytes; a false result is fatal even after valid bytes were written. No local zero-base ban. Validate through existing bounded PE32+ APIs, including compact optional headers and unaligned NT offsets.
- Require `size_of_image >= 4096` and the **complete declared** section table within that probe. The PE iterator's truncation alone is not proof of complete coverage. Use checked conversions/calculations, including zero sections and exact endpoint equality.
- Before image allocation or any section call, inspect every non-skipped section (`VA != 0 && virtual_size != 0`). Require destination end within declared image size and source start/last-byte address representable. Reject the whole dump rather than silently skip/clamp invalid active sections. The skipped-zero cases stay skipped, including otherwise invalid unused fields.
- Prefer the minimal protected header extent `[0, section_table_end)` rather than an arbitrary 4096-byte section-start restriction. Active destination ranges may start exactly at that end, including low-alignment sections in the rest of the probe page. Protect the validated DOS/NT/section table, not unrelated copied padding. Validate/read section descriptors from the independent original probe, never mutable output. Preserve ordinary payload overlap and original table order.
- For every nonempty reader call validate the **last accessed byte**, `start + len - 1`, allowing a range ending exactly at `u64::MAX`. Reject actual wrap before that call. A valid first header probe may still precede a later rejected section; prevalidation prevents all section calls if any active section is invalid.
- No new arbitrary size cap. Fallible reservation may return `None`; initialized storage is required before readers receive it. Allocation failure/4-GiB behavior remains unexecuted and unmeasured. Source zero initialization does not establish physical residency, actual page-touch instructions, pinning, address provenance or race freedom for the future hardware adapter.
- Copy the whole probe then process active sections. Preserve ignored section-read BOOLs: written prefixes remain, untouched bytes retain prior contents (initial zeros or earlier overlapping writes), and later sections are attempted. Do not claim every overlapping callback sees all-zero bytes.
- `fix_sections` changes **every** section's raw pointer/size fields to its virtual address/size, including skipped sections. All other bytes remain unchanged; second fix is idempotent. Use existing bounded mutable section APIs internally.
- `to_disk`: run, stop before touching path on failure, fix, then existing public binary writer. Preserve that writer's creation/truncation/failure semantics; do not add atomic-write guarantees.

## Finite test plan to lock when signed

1. `run_valid_mapped_pe_preserves_read_order_zero_init_skips_and_unaligned_lfanew`: exact 4096 probe, non-page sizes, skipped zero cases, tail equality, gaps and ordered calls; zero base, compact 0x70 optional header, unaligned NT and moved-owner views as positive controls.
2. `run_header_read_failure_after_writing_viable_pe_bytes_returns_none`: same valid bytes true/false pair, exact one call.
3. `run_section_read_failures_preserve_partial_prefixes_zeros_and_continue`: partial/empty failed section reads followed by success, exact complete result and call trace.
4. `run_rejects_malformed_headers_one_guard_at_a_time`: validated independent positives; DOS/NT/magic/negative or overlapping NT offset, minimum optional length, directory bounds and truncated probe. Where validation constraints imply each other, label combined coverage rather than invent isolated mutants.
5. `run_enforces_minimum_image_size_and_section_table_page_bound`: image4096 vs4095/zero; zero sections; table end exactly4096 vs a straddling declared slot with viable records, no accidental earlier rejection.
6. `run_rejects_section_destination_overflow_and_header_overlap`: exact tail, one-past tail, wide VA+size, start-at-tail, exact protected-table-end positive including below4096 versus one-byte overlap negative. A later invalid section prevents earlier section reads too.
7. `run_rejects_source_va_overflow_at_header_and_section_bounds`: exact top last byte accepted, one-byte wrap rejected before callback, independent source-start and source-last overflow with viable destination bounds; preserve header-call vs section-call counts.
8. `run_overlapping_sections_and_sequential_noalias_and_unwind`: independent expected bytes for overlap order, failed later read retains earlier bytes outside written prefix, panic payload and stage checked after catch; no Miri result inferred.
9. `fix_sections_patches_every_section_preserves_other_bytes_and_is_idempotent`: independent byte-level expected raw-field edits for active and skipped sections; preserve all other bytes and the second-fix result.
10. `to_disk_writes_fixed_pe_and_leaves_disk_untouched_on_dump_failure`: unwind-owned temp paths; independent expected file bytes (not just another call to run/fix), absent path `NotFound`, existing sentinel unchanged on viable-header false, existing directory write failure. Establish cleanup ownership immediately after creation. No filesystem execution is admitted by this draft.

No arbitrary randomized model, allocation-injection framework, giant-memory test or additional TLS seam. On signing, require complete raw absent/before/after/diff identities, formatter-only individual command records, all ten source names, two fresh isolated reviews and separately admitted compilation/runtime. Lead never implements this source.
