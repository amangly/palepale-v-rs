# Wave A4 — usermode architecture leaf

## Source handoff 163 (2026-12-08)

Implementer `a4-arch-port163` used `antigravity/gemini-4-neon`, high. The [architecture helper](<../crates/usermode/src/arch.rs>) retained all 299 production bytes / 11 lines and added six unit tests plus const witnesses. The [library](<../crates/usermode/src/lib.rs>) adds only unconditional `pub mod arch;`, preserving `pub mod hook;`. This is library wiring, not CLI completion.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| [Architecture source](<../crates/usermode/src/arch.rs>) | 6448 | `bedbfa2dfeae3679207b2877d2f7b1bbaf0a017558773251fccac85811ef435c` |
| [Library root](<../crates/usermode/src/lib.rs>) | 150 | `4867946f9a7d9f7de9ba692ad9a8c3d57e3e5abf1c23ae4e0208840ee48d4741` |
| [Before architecture source](<../target/a4-arch-port-t163/before/arch.rs>) | 299 | `ba17d19c41b7a3de808dc4ab59edc102f57e577036428768a5d0d119ae5e0a5e` |
| [Before library](<../target/a4-arch-port-t163/before/lib.rs>) | 136 | `ad204acffea9f39f5c524b94017162e88110827d64f8ecd88e94a0e53ada8804` |
| [Minimal diff](<../target/a4-arch-port-t163/minimal.diff>) | 6951 | `37468d918fc1a7bd6b8d99cfd6c4701ec547f16736248344b13d951568ba524c` |
| [Primary C++ reference](<../../hyper-reV/usermode/src/arch/arch.hpp>) | 284 | `0ff921b23865a54f0acbd3a5ab0b7590ad2214235780cb611279a8bfcb9e8520` |

The coordinator read the complete source and registration, checked raw hashes and independently reconstructed the unchanged production prefix and prior library bytes. `PAGE_SIZE: u64 = 0x1000`, `MAX_INSN_SIZE: usize = 15` and `page_base(usize)` preserve the exact reference mapping. There is no new unsafe code or public abstraction.

Six authored tests:

- `arch::tests::constants_match_reference_literals_and_types`
- `arch::tests::page_base_const_witnesses_match_independent_literals`
- `arch::tests::page_base_low_page_boundaries`
- `arch::tests::page_base_max_high_bits_and_reserved_upper_bits`
- `arch::tests::page_base_bit_walk_all_64_bits`
- `arch::tests::page_base_alignment_idempotence_and_multiple_pages`

Independent literal expectations cover low/page/4-GiB boundaries, high and reserved bits, every single/inverted bit, maximum values and all 4096 offsets across four pages. Compile-time witnesses remain test-scoped. Scoped rustfmt check exited zero; no compilation or execution occurred during implementation.

## Isolated reviews 166/167 — PASS

Both fresh reviewers used the configured Gemini-high route and returned **0 Critical / 0 High / 0 Medium / 0 Low**. They read only source/diff, reference, specifications and bounded wiring; Reviewer B also read TESTING §2.7 and the retained encoder tests. No implementer reasoning/history or prior review records were provided. Both bound all target/reference/diff identities before and after and performed no writes or executions.

Reviewer A checked exact types/constants, total 64-bit mask behavior, const API, real library reachability and unchanged hook registration. Reviewer B independently checked all literal/const/bit-walk/boundary witnesses, overflow-free iteration bounds and preserved all ten [encoder integration tests](<../crates/usermode/tests/hook_encode.rs>) (including both decoder tests). An external import smoke witness was optional, not a defect; no source churn was requested.

The architecture row advances to `reviewed`, not `tested`.

## Focused verification 168 — preparation retry

The preparation worker reported provider quota exhaustion before delivering a runner. The coordinator found no files in the assigned new evidence directory; no execution grant was issued. This is not a build/test failure or a verification result. Keep the configured model and resume preparation when capacity returns; the lead does not take over source or runner implementation.

Planned scope: actual-library native compilation/list/unfiltered serial six-test run; existing ten-test encoder native regression; default-Miri actual-library list/unfiltered serial six-test run, with isolated Cargo output and full frozen-input manifests. Library Miri excludes integration targets explicitly, without removing/gating any tests: the historical encoder dependency's Stacked Borrows failure and alternate-model evidence remain preserved and are not claimed fixed by an architecture-only pass. No CLI, Windows manifest-linking or hardware claim follows from this slice.

The user requested continuation at 2026-12-08 18:57 +08:00. After rechecking source/root/locked-test identities and the still-empty preparation scope, the coordinator dispatched fresh worker `a4-arch-prep168b` on `antigravity/gemini-4-neon`, high. Its initial grant covered only bounded runner preparation and static syntax checks.

### Prepared runner and execution admission

The worker delivered [run_t168.py](<../target/a4-arch-verification-t168/run_t168.py>), 30741 bytes / SHA-256 `eda4857972586e9b52e47f00cb772bfe6062c0bd330fb4330a0d9214f1ab830f`, based on the completed 162 capture approach. The coordinator read all 808 lines, independently matched the runner and all 13 pinned identities, parsed its Python AST without execution, and checked the six library and ten encoder test names against the actual source. Input closure includes the whole usermode/shared/PE trees, Cargo configuration/workspace manifests/lock/toolchain, the four rules/specification documents, and the runner; usermode build script, authored Windows manifest and binary root are explicitly pinned. The unrelated unregistered UEFI leaf is excluded as a non-dependency.

These inputs are frozen for one approved attempt. The grant is to execute this exact runner without edits, preserve its unique attempt directory and every failure, and collect the actual command outcome. Every timeout stops later commands; no source, flags, dependencies or Miri model may be changed to clear failures. Strict UTF-8, exact nonempty inventories, zero unintended ignores/filters, warning accounting and identical raw pre/post inputs gate success. Historical encoder default-Miri failure and final manifest-resource verification remain separate. No result is claimed merely by issuing this grant.

### Completed attempt 168 — PASS

The worker collected its single background execution to exit 0 (reported job `78487473-9d1f-4a45-8d80-4585b4f60b52/task-59`, 26 seconds); there was no retry. The coordinator separately read the raw test logs, reconstructed the exact three list/run inventories, and verified all 34 artifact-manifest digests, 30 strict-UTF-8 logs, all 13 source pins and all 47 raw pre/post/current input identities. All 15 recorded commands exited zero, with no timeouts or warnings.

| Observation | Result |
|---|---|
| Native actual library | 6/6 exact names; zero failed/ignored/measured/filtered |
| Native existing encoder integration | 10/10 exact names, including both iced-x86 decoder tests; zero failed/ignored/measured/filtered |
| Default Miri actual library | Same 6/6 architecture names; `MIRIFLAGS` absent and zero failed/ignored/measured/filtered |
| Input capture | 47 before = 47 after; no added, removed or modified inputs |

The [completed summary](<../target/a4-arch-verification-t168/attempt-001-20261208T110900Z/summary.json>) is 27764 bytes / SHA-256 `0d6508b9d11918764e5a10efca7acabe476348cf40191869cf0b8736b594c841`. [Pre-inputs](<../target/a4-arch-verification-t168/attempt-001-20261208T110900Z/pre_inputs.json>) and [post-inputs](<../target/a4-arch-verification-t168/attempt-001-20261208T110900Z/post_inputs.json>) are each 6507 bytes / `5b60ab2ff62164c31e07cbd1938b4ebf01ac7e12e7222c7c863022b1a7b951ef`; [artifact hashes](<../target/a4-arch-verification-t168/attempt-001-20261208T110900Z/artifact_hashes.json>) is 7058 bytes / `b78fa5127bb70fef461ecdeefacc5012499d7636ceff81e03ca5dda996c534d1`.

The architecture row advances to `tested` for this exact bounded slice. Historical encoder default-Miri failure remains unresolved by this library-only pass. Unwired usermode `nt`/`util` sources were captured but not compiled/tested; embedded Windows manifest semantics, CLI behavior and hardware proof remain outside this result.
