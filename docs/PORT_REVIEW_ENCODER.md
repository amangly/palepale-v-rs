# Phase 0 hook-encoder trial review

## Scope and identity

- Unit: reference `usermode/src/hook/encode.hpp` to `crates/usermode/src/hook/encode.rs`, with minimal usermode library/module wiring and locked byte-encoding tests.
- Reference checkout: `C:\Users\Administrator\Documents\hyper-reV`, HEAD `73e865da4e9d67eb773cc2c334ce5c8aca8a4aa0`.
- Reference encoder SHA-256: `d752184303ce44d035ad705c7d24586f87bec2e06464a01e047c861464f06ad9`.
- Initial working-tree snapshot: `target/encoder-trial-baseline-20261208` contains hashes for all 63 existing tracked/unignored files, Git status, the existing usermode crate and workspace lockfile. All initial source/configuration bytes are preserved except the two-line build-script integration correction documented below; coordinator documentation updates are tracked separately.
- Delegation route: session-advertised `antigravity/gemini-4-neon`.
- Existing `shared::hypercall` and PE signature-scanner trial rows are already `tested`; their foundation verification is recorded in `PORT_REVIEW_A1.md`. This unit supplies the remaining encoder trial, rather than restarting those ports.

## Review gate

| Role | Outcome |
| --- | --- |
| Implementer (`encoder-implementer`) | four new source/test files delivered; C1/C2 addressed in correction round |
| Independent reviewer A (`encoder-review-a`) | APPROVED, 0 findings on frozen R1 |
| Independent reviewer B (`encoder-review-b`) | APPROVED, 0 findings on frozen R1 |
| Coordinator verification | R1 byte parity confirmed; C1/C2 integration findings reproduced |
| Fixer (`encoder-fixer`) | C1/C2 corrections applied; ten tests pass natively in debug/release and under Tree Borrows |
| Correction reviewer A (`encoder-fix-review-a`) | APPROVED, 0 findings; manifest scope, byte parity and test preservation verified |
| Correction reviewer B (`encoder-fix-review-b`) | APPROVED, 0 findings; all ten tests/assertions preserved and enabled |
| Ledger / Phase 0 Gate 2 | encoder row tested; all three trial rows tested; Gate 2 and process-refinement checklist closed |

Reviewers receive only the new source/test files, corresponding C++ inputs and prescribed specifications. Implementer reasoning, coordinator conclusions and the other review are withheld.

## Locked byte contract

- `ABS_JMP_SIZE == 14`: `push imm32(lo); mov dword [rsp + 4], imm32(hi); ret`.
- Mixed address `0x0123_4567_89AB_CDEF`: `68 EF CD AB 89 C7 44 24 04 67 45 23 01 C3`.
- `MONITOR_STUB_SIZE == 14`: `push rcx; mov rcx, imm64; cpuid; pop rcx`.
- Monitor immediate `(ALLOWED_KEY << 16) | 9 == 0x08A3_B55C_7927_0009`; complete bytes `51 48 B9 09 00 27 79 5C B5 A3 08 0F A2 59`.
- Literal golden bytes stay independent of encoding/descriptor helpers. Boundary and bit-position coverage supplement the goldens; absolute-jump construction must work in a const context.

## Verification evidence

The coordinator built the unchanged C++ reference encoder with MSVC 19.44.35229 (x64) and ran a byte-printing probe. Compilation succeeded with the reference's existing C4201 anonymous-struct extension warning. Inputs: 11 boundary/mixed addresses, 64 one-bit addresses, 256 deterministic xorshift inputs, and one monitor record (332 lines). No emitted machine code was executed. C++ output SHA-256 is `a704465827f6196661a36c4df31ddb9ad4529633825c05363fceea8a603f158e`; artifacts are in `target/encoder-trial-reference-20261208`. Rust and C++ produced exactly the same 332 ordered records. Only BOM and newline normalization was applied; both normalized SHA-256 values are `d4314c659455a9a0a32ab74b99c01c94fc56ba71a8c4b9c2d11055a62f209e62` (`target/encoder-diagnostics-20261208/reference-parity.json`).

The compiler transcript was initially UTF-16 because of Windows PowerShell redirection; its raw log is preserved beside `cpp-build.utf8.log`. AGENTS/WORKFLOW now explicitly require UTF-8 capture and separate transcoding rather than re-execution or evidence replacement.

R1 is frozen at `target/encoder-trial-round1-20261208`. Encoder SHA-256: `92e0f97ce31c33926d940c6cb2cf18b799cb37a852a2bc3cc50155208bdeaa23`; test SHA-256: `ee62f89d5939738a7cb3ff738cf6f61643181450dac805f3cafea839d3a1cea7`.

The implementer initially reported ten passing native tests only with a temporary linker flag, and eight Miri tests with two supplemental decoder tests gated out. Those results were not accepted as final default-build/full-suite verification. The coordinator reproduced the manifest merge failure and evaluated all ten tests in an isolated ungated copy under both Miri borrow models. Diagnostic logs and commands are retained under `target/encoder-diagnostics-20261208`.

### Corrected R2 verification

Final command records and input hashes are in [results.json](<../target/encoder-final-20261208/results.json>). All listed commands exited zero, with source bytes unchanged throughout verification.

| Gate | Observed result |
| --- | --- |
| `cargo test --locked -p usermode --all-targets` | 10 encoder tests pass; no ignored/filtered tests |
| Same command with `--release` | 10 encoder tests pass |
| `cargo check-host --locked` | Pass; existing Cargo manifest dependency warnings retained |
| `cargo clippy --locked -p usermode --all-targets -- -D warnings` | Pass; 3 Cargo manifest warnings for planned `clap`, `iced-x86`, `pe` dependencies remain visible |
| `rustfmt --edition 2024 --check` on the five changed Rust files | Pass; unrelated existing sources left untouched |
| `git diff --check` | Pass; Git line-ending notices retained |
| Full `hook_encode` Miri suite with `MIRIFLAGS=-Zmiri-tree-borrows` | 10 pass; 4 upstream integer-to-pointer warnings retained |
| Configured `cargo test-host --locked`, debug and release | Each passes 68 unit/integration tests plus 22 compile-fail doctests |
| Debug/release usermode builds, then static SDK `mt.exe` extraction | Both embedded manifests have exactly one `requireAdministrator` / `uiAccess=false` declaration and `SegmentHeap` |
| Isolated byte-encoding mutants | Unmodified 10-test control passes; 10/10 mutants killed by assertions, 0 survivors, 0 harness errors |

Full-host transcripts: [debug](<../target/encoder-host-20261208/debug.stdout.log>) and [release](<../target/encoder-host-20261208/release.stdout.log>). Mutation [results](<../target/encoder-mutations-20261208/results.json>) cover low/high endianness, high-half shift, stack displacement, return opcode, hypercall type/key, saved/restored register and CPUID opcode. Mutations touched disposable copies only.

The [debug manifest](<../target/encoder-final-20261208/debug.manifest>) and [release manifest](<../target/encoder-final-20261208/release.manifest>) were read from the built binaries without launching them. Executable SHA-256: debug `549b7f79997461f137eff24fd52bc770d1385ee0ecf29b43709482cc923b2430`; release `3599e081f5319c17a4e56795c3400592f314fa7c16940c72d74c3ca8dc7a3261`.

R2 test SHA-256 is `9757e17c9fd6423e975974015c1311e862b8f4709bb8cc79e42c1c9158b04ea9`; build-script SHA-256 is `18ef7b71c7a8e8fc5228d75d08d901ed0649a531eb6e3a4029dc11633c424914`. The production encoder is byte-identical to R1. The [fix diff](<../target/encoder-trial-round2-20261208/fix.diff>) adds the binary-specific linker option and removes only three test-gating attributes plus updates their explanatory comment; every test assertion is preserved.

## Coordinator integration findings

| ID | Severity | Evidence | Corrective requirement |
| --- | --- | --- | --- |
| C1 | MEDIUM | Default native test command fails linking the existing binary: manifest `level` conflict `c1010001` / `LNK1327` | Suppress only the linker-generated UAC fragment; retain authored `requireAdministrator`, `uiAccess=false`, `SegmentHeap`; prove normal commands and extract the embedded manifests |
| C2 | MEDIUM | R1 gates out both decoder tests under Miri; ungated default-model run fails inside `iced-x86`, while Tree Borrows passes all ten with warnings | Remove all test gating, preserve assertions and failing-model evidence, document the full-suite Tree Borrows command and limitations |

These coordinator findings are distinct from the two source-only reviewers' approvals. No encoder byte defect was found. **C1 and C2 are closed:** the preexisting [build script](<../crates/usermode/build.rs>) received only the scoped linker option and its one-line explanation, and the [test suite](<../crates/usermode/tests/hook_encode.rs>) now executes every original assertion without gating. Two fresh correction reviewers independently approved R2 with zero findings. Default native builds and both extracted manifests satisfy C1; the fully enabled Tree Borrows run and preserved default-model failure satisfy the documented C2 verification contract.

MSVC sources: [`/MANIFESTUAC`](https://learn.microsoft.com/en-us/cpp/build/reference/manifestuac-embeds-uac-information-in-manifest?view=msvc-170) describes default `asInvoker` and the `NO` option; [`/MANIFESTINPUT`](https://learn.microsoft.com/en-us/cpp/build/reference/manifestinput-specify-manifest-input?view=msvc-170) describes authored-input merging with `/MANIFEST:EMBED`. Final embedded-resource checks passed for debug and release.

The complete Tree Borrows run passes all ten tests but warns about `iced-x86` integer-to-pointer casts. The [default Stacked Borrows failure](<../target/encoder-diagnostics-20261208/full-stacked-borrows.log>) at `legacy.rs:2785` remains reproduced and retained. Selecting Tree Borrows does not establish Stacked Borrows compatibility, dependency soundness, strict provenance, or live instruction execution. Recorded [toolchains](<../target/encoder-final-20261208/toolchains.log>): stable Rust/Cargo 1.100.1; nightly Rust 1.102.0 and Miri revision `d25cb0721` (2026-12-06).

Coordinator sign-off: the pure encoder trial is reviewed and tested, and Phase 0 Gate 2 is complete. The namespace-only hook module does not mark either future hook-manager ledger row complete.

## Preservation and handoff

[Preservation evidence](<../target/encoder-final-20261208/preservation.json>) confirms 55/63 original files are byte-identical. The other eight are seven coordinator-owned documentation files plus the exact two-line build-script addition; nothing is missing, and the only new files are the four encoder source/test files and this report. The workspace lockfile, authored manifest, existing NT/arch/util code and binary entrypoint are unchanged. The reference Git status is clean. No commit or push was made.

The encoder ledger row is `tested`; the existing shared-hypercall and PE-signature trial rows remain `tested`. Both future hook-manager rows remain `pending`. Next work follows Wave A2 in the [plan](<PLAN.md>), not the still-unimplemented usermode CLI.

## Boundaries

- Pure byte-array generation only: this trial does not execute emitted machine code, install hooks, invoke hypercalls or validate a live hypervisor.
- Existing NT/arch/util modules, binary entrypoint, manifests and lockfile remain outside this implementation slice. Module wiring does not establish completion of future `HookManager`, arena, shadow, relocation or CLI files.
- The C++ reference remains read-only. Subsequent waves and hardware/VM verification remain separate work.
