# PE byte-export correction 252i — bounded coordinator sign-off

This is a correction under the existing [§5 #48 interface](<PORT_INTERFACE_PE_EXPORT_BYTES.md>), not a new kernel or execution interface. Only a configured Gemini-high subagent implements it. The coordinator preserves evidence, norms and review/ledger records.

## Allowed changes

1. In [export traversal](<../crates/pe/src/export.rs>), rename the private cursor-exhaustion helper and its eight call sites to a distinct name such as `mark_fused`. Preserve its cursor assignment and all traversal/ABI/public types/traits. The owned-field call currently selects consuming `Iterator::fuse(self)` before the inherent autoref candidate; this is a primary-document-grounded predicted E0507, not an executed diagnostic. `Copy`, cloning, suppressing diagnostics or dropping a temporary adapter is not a correction. Existing invalid-UTF8 legacy-fusion tests remain unchanged and exercise the corrected branch.
2. In the appended portion of [PE tests](<../crates/pe/tests/pe_tests.rs>), strengthen `compact_undeclared`: keep optional-header size0x70/count0, but place viable `{virtual_address:0x2000,size:0x100}` little-endian bytes at0x108..0x110, immediately after the declared header. Retain the full valid export payload and all existing negative/positive checks. Add a positive control derived from this poisoned fixture by repairing its declaration, proving the same payload is readable. Keep both image views and their exact lookup/RVA assertions; do not alter the original helper or the locked prefix.
3. Within that same malformed-directory test, add a viable directory with VA0x2000/size0xFFFF_F000 in the existing0x4000 backing. The u32 sum wraps to0x1000; the widened sum exceeds backing. Retain viable descriptor/tables/name and the nonwrapping/exact-end controls. Assert rejection via the existing bounded both-view helper; do not allocate huge backing or execute a mutant.
4. Add concise combined-check notes: size0 also fails minimum descriptor size; names0 also makes the loop empty; validated compact0x70 implies count0. Keep the existing functions0 note and every assertion. These clarify coverage limits, not a claim that a particular guard alone was dynamically tested.

All four items are accepted coordinator findings. Initial A's clean-compilation prediction is preserved historically and superseded by its separately recorded directed addendum; B independently reported the method-resolution issue. The coordinator classifies the compile blocker HIGH, compact fixture MEDIUM, wrapping witness and disclosure LOW; original reviewer severities remain in their receipts. Fixing them requires two new isolated reviews, not reuse of the directed addendum as blind closure.

## Frozen scope

- **Writable source:** only [export traversal](<../crates/pe/src/export.rs>) and the originally appended tail of [PE tests](<../crates/pe/tests/pe_tests.rs>), plus new evidence under `target/pe-export-fix-t252i/`.
- **Immutable:** the entire83435-byte/2232-line original test prefix (SHA256 `1828efa44e2d7b3a7b8749df3a45aea63612eaab1a3bb68e3dd96ae5669768ae`), every existing assertion and all22 test names (21 default/one alloc-gated). No added test names, filters, ignores, lint allowances or feature gates.
- [Image views](<../crates/pe/src/image.rs>) remain17055B SHA256 `f9eb746b7c9422fb9872f43dbf346c67ce066d4e2c3f2087d62f75b42256d7f9`; [public reexports](<../crates/pe/src/lib.rs>) remain933B SHA256 `53c59b32104c09171193980917cb2c925ba00fac8b2058afd714986c06e6796a`.
- No source/test/wiring outside these two paths, no manifest/feature/dependency/doc/ledger edits by the fixer, no hardware transport or consumers. The reference repository is read-only.

## Collection and execution boundary

- Before the first edit, verify the new dispatch snapshot, save raw copies of both editable files and retain their SHA256. Before each formatting invocation or subsequent correction, retain that exact intermediate raw input in a fresh attempt directory. Preserve every failure and partial output; a hash or reconstructed text does not replace raw input bytes.
- Allowed external checks: direct selected stable `rustfmt.exe --check --edition 2024` on the two files only, with version evidence; read-only `git diff --no-index -- <before> <after>` and read-only status if useful. No formatter-apply or recursive crate-root formatting. Manually fix only changed-tail formatting when necessary, after saving the failed input.
- Preserve exact executable/arguments/cwd/timestamps/exit codes, raw stdout/stderr bytes with strict UTF-8 validation, relevant parent/effective environment and how inheritance was established. Select PATH/PATHEXT, RUST*/CARGO*/RUSTUP*/RUSTFMT*, MIRIFLAGS, GIT_*, PAGER/EDITOR, HOME/USERPROFILE, APPDATA/LOCALAPPDATA/XDG_CONFIG_HOME, TEMP/TMP, COMSPEC/SYSTEMROOT case-insensitively; explicitly label selected absence and all unselected variables unknown. Avoid copying unrelated secret values. Every command gets its own record and raw streams.
- **No Cargo, rustc, build, test listing/execution, native, Miri, clippy, mutation, compiler probe, project-helper/import/control or scratch execution.** Raw file/hash/metadata scripts and byte comparisons are allowed, not execution of project code. If command capture stalls or a backend interrupts, preserve and report its state; no silent retry or model fallback.
- Finish with exact two-file before/after/diffs, current byte/line/hash identities, read-only pin checks, raw original-prefix equality and the ordered22-name inventory. Keep actual formatter results separate from predicted type/runtime correctness. Do not commit or push.

## Subsequent review

Two fresh isolated reviewers receive full changed units/before/diffs, unchanged image/root dependencies, primary C++ and current norms; only B receives the relevant TESTING excerpt. They receive no fixer reasoning, handoff, command records or old reviewer verdicts. They must report full semantic-read coverage separately from identity checks. Source closure can permit `reviewed`, not `tested`; execution remains a separate gate.
