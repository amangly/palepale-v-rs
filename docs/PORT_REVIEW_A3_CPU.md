# Wave A3 — CPU foundation

## Source handoff 164 (2026-12-08)

Implementer `a3-cpu-port164` used `antigravity/gemini-4-neon`, high. Scope was the real CPU leaf, architecture registration and one library export; no dependency, manifest, binary entry, EFI wrapper or unrelated source changes were granted.

| Source | Bytes / LF | Raw SHA-256 |
|---|---:|---|
| [CPU leaf](<../crates/uefi-boot/src/arch/cpu.rs>) | 60373 / 1612 | `5080609ad395ede3e30825a8cef07c0d2fa15deac23a0193252bd53d4fe98885` |
| [Architecture module](<../crates/uefi-boot/src/arch/mod.rs>) | 458 / 12 | `074eed666fe71c036f17cb5ee9335800a0dfe1535e9ed053d523f619de54424a` |
| [Library root](<../crates/uefi-boot/src/lib.rs>) | 185 / 8 | `8aa5583245bcfeabe384cfd492f8f6d1d96149afc9c0970bd0568cb7e1ce8b75` |

The coordinator independently matched these identities. Removing only `pub mod arch;` reconstructs the prior library identity (171 bytes / `5df17254b206ff30d9bbbb2eb7d8f23a1d224c2b9c1898c0d9f2dee5a4b58a1a`). Both existing EFI source/test bodies retain their [verification-162 identities](<PORT_REVIEW_A3_STATUS.md#objectstatus-verification-162--pass>): six status plus eight object tests remain unchanged.

Primary authorities: [cpu.hpp](<../../hyper-reV/uefi-boot/src/arch/cpu.hpp>) is 1464 bytes / 83 LF / `f8df88f9f7da4a5d0015f8e8f0a544b1c3bb98a61a4dcb54d27aa48cf386343d`; [cstd_crt.cpp](<../../hyper-reV/uefi-boot/src/deps/cstd_crt.cpp#L28-L38>) is 1626 bytes / 86 LF / `c06dac7c2f953df8b89462c2cd86722b575ec1619520fbdb8ba3a6d13c779573`. Only its guarded copy/fill semantics are in this slice; allocation/free and other CRT integration stay pending.

The source contains `PhysAddr`, all six writable `VirtAddr` bitfields, page constants, unsafe CR0/CR3 operations, `disable_wp`, non-Copy/non-Send/non-Sync `WpGuard`, and guarded raw-pointer ascending copy/fill under signed PORTING §5 #1. A private register-access seam lets host fixtures use the same guard/write core without executing privileged instructions. The public contracts address legal register values, same-CPU lifetime/LIFO restoration, raw storage and aliasing, zero-length access and source initialization. Emitted instructions/barriers and real hardware behavior are not established by this source handoff.

Twelve authored CPU tests cover layout/constants, independent field masks/goldens, mixed-bit preservation/idempotence/truncation, const APIs, negative guard traits, WP bit preservation/restoration, nested guards, panic unwind, guarded copy ordering/adjacent bytes, zero-length access, ascending-overlap behavior and guarded fill. They are additive to the existing 14 EFI tests; **26 is an authored inventory, not an executed count**. The implementer reported scoped rustfmt exit zero, with no Cargo/rustc/native/Miri/probe execution.

## Review and execution gates

Fresh isolated reviewers 169/170 inspect only source/reference/rules and bounded dependency context; Reviewer B additionally receives relevant testing requirements. Their initial attempts returned provider quota exhaustion rather than source verdicts. After the user's continuation request, both fresh isolated retries passed with zero findings, as recorded below. The coordinator rechecked the three source/root hashes and accepts review convergence. The CPU reference row is now `reviewed`, not `tested`; focused verification 171 still requires the scheduled source freeze and explicit execution grant. No compiler, UEFI-target, Miri, codegen, final-link, firmware or hardware proof is claimed. Existing 162 evidence remains valid for its earlier exact status/object-only library input; it does not validate this newly expanded library.

At the user's 2026-12-08 18:57 +08:00 continuation request, the coordinator rechecked all three CPU source/root identities and dispatched fresh isolated contexts `a3-cpu-review169b` and `a3-cpu-review170b` on the same Gemini-high route. Both were granted read-only review; a separate worker may create the unregistered callback leaf without touching their bounded inputs. The earlier quota outcomes remain preserved.

### Reviewer B — 170, fresh retry

`a3-cpu-review170b` (`antigravity/gemini-4-neon`, high) returned **PASS**, Critical/High/Medium/Low = **0/0/0/0**. The reviewer reported identical before/after raw identities for the three CPU files above and the unchanged EFI object/status sources (19532/14450 bytes; SHA-256 `25399a67f3462fff589f6dabd7f3c7670acf2f0f1a0fb3bc9cdf6e752916213e` / `0bf721b15f99c3cfcd87a9da64405a429f599255ec44b3392b021e2d16f3ea00`). Coverage included all six writable fields, all twelve added fixtures, fourteen retained EFI tests, guard negative traits and shared production/mock core, WP read/clear/restore ordering, nesting/unwind, ascending overlapping copy, zero-length operations and raw-pointer fixture provenance. Static inspection found no defect; it is not compilation or Miri execution.

Optional non-defect suggestions were uniform full-event checks for secondary overlap/clear-WP cases and compile-only pins for public function signatures. They do not require changing the frozen source. They do not affect the source acceptance gate.

### Reviewer A — 169, fresh retry

`a3-cpu-review169b` (`antigravity/gemini-4-neon`, high) independently returned **PASS**, Critical/High/Medium/Low = **0/0/0/0**, with identical before/after hashes for all three CPU source/root files and the primary C++ CPU header. Coverage included exact field/constant parity and module wiring, real CR0/CR3 assembly and unsafe contracts, legal CET/WP and CR3 mapping prerequisites, same-CPU/LIFO restoration and guard leaks, private shared mock/production core, and guarded ascending copy/fill including zero length. Optional unwind/abort wording and a secondary zero-length event assertion were explicitly non-defects. Neither reviewer executed code or inspected emitted instructions. The two completed reviews and coordinator hash checks promote only the CPU reference row to `reviewed`.

## Focused verification 171 — execution admission

The preparation worker delivered [run_t171.py](<../target/a3-cpu-verification-t171/run_t171.py>), 31245 bytes / SHA-256 `4af27e8c3c67535c8899a74c4564464d8d9d827e09007b9100d8d2695767357d`. The coordinator inspected its complete diff against the already inspected/completed 168 capture, checked the declared 26 names and all 12 raw pins, and parsed the AST without running the harness. It preserves the 13-step native compile/list/serial-run, installed UEFI library check, and default-Miri list/serial-run plan. Zero unintended skips/filters, strict UTF-8, warnings, actual exits/timeouts and identical pre/post inputs remain required. Timeout cleanup uncertainty is explicit.

Inputs are frozen for one approved attempt: whole UEFI tree, its actual shared/ia32/PE dependency trees, workspace manifests/configuration/lock/toolchain, four rule/spec documents and this runner. The [unregistered callback leaf](<../crates/uefi-boot/src/hook/load_pe_img.rs>) is captured as uncompiled input, with its parent module pinned absent; its five tests are not among the 26. Task 173 may register it only after collection. Independent usermode utility implementation touches neither this source closure nor Cargo/specification files. Issuing the execution grant is not a test result; hardware/unused-assembly/final-link limitations remain unchanged.

### Completed attempt 171 — PASS

The worker completed one foreground execution, exit 0, from `2026-12-08T11:19:43Z` to `11:19:50Z`, without retries or input changes. The coordinator read the raw native/Miri/UEFI logs and independently verified the exact native and default-Miri 26-name inventories, every one of 30 artifact digests, 26 strict-UTF-8 logs, all 12 pins and the absent parent module, and all 44 pre/post/current raw inputs. All 13 commands exited zero with zero warnings and no timeout. Both serial host and default-Miri runs passed **26/26**, with zero failed/ignored/measured/filtered tests; the installed `x86_64-unknown-uefi` library check passed.

[Summary](<../target/a3-cpu-verification-t171/attempt-001-20261208T111943Z/summary.json>): 31548 bytes / SHA-256 `018cc28c2f70a4fad4c52627399b7161cac7c42b796cb1beaba7681023a86f05`. [Pre-inputs](<../target/a3-cpu-verification-t171/attempt-001-20261208T111943Z/pre_inputs.json>) and [post-inputs](<../target/a3-cpu-verification-t171/attempt-001-20261208T111943Z/post_inputs.json>): each 6042 bytes / `c73990663ad56388ec7ccdd7aa28d911dc46f282103017cd747c7ff6eb380d2f`. [Artifact manifest](<../target/a3-cpu-verification-t171/attempt-001-20261208T111943Z/artifact_hashes.json>) retains the individual log identities.

The CPU reference row now advances to `tested` for the mock-backed library/native/Miri and UEFI compilation scope above. This does not establish privileged instruction execution, emission of unused inline-assembly bodies, hardware barriers, firmware boot or final binary gates. The callback leaf remains uncompiled in this completed version. Capture is collected and immutable; task 173 may now perform its separately reviewed module registration.
