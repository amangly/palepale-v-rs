# A4 NT query interface — task 241

## State and ownership

**Coordinator-signed interface; source handoff delivered, review and execution closure pending.** The round-10 planning checkpoint queued task 241 without a worker after the prior Gemini quota response. The subsequent explicit “continue use subagents” launched `a4-query-port241` on the confirmed `antigravity/gemini-4-neon`, high route. Its [query/consumer/feature delta](<PORT_REVIEW_A4_QUERY.md>) is delivered and raw-pinned; isolated reviews 244/245 requested test-discrimination/TLS corrections, assigned to test-only fixer 249, whose partial correction is preserved after individual quota interrupted its final handoff. Task 249 is queued for explicit continuation and fresh review, not closed. Source translation proceeded independently of verifier repairs. No fallback, build, test, import or probe is launched by this record.

The worker owns the [query leaf](<../crates/usermode/src/nt/query.rs>), only its storage integration in the [kernel-module consumer](<../crates/usermode/src/nt/kernel_module.rs>), the required feature additions in the [usermode manifest](<../crates/usermode/Cargo.toml>), and a new task-specific evidence directory. It does not own the privilege guard, allocator, logger, root registration, lockfile, ledger or verifier scripts. The lead manages interfaces and records, not implementation.

Read the current skill catalog before dispatch; this is ordinary source translation, not a shipped-binary REA task. Do not prune tests. Discover the configured `gemini-4-neon` route before assigning the worker, with high reasoning and no fallback. Two fresh isolated reviews follow the completed delta; reviewers receive source, raw before/diff, corresponding C++, rules and direct dependencies, never worker reasoning or another review.

## Read-only primary evidence

The [22-input snapshot](<../target/coordinator-nt-query-interface-r10-01/snapshot.json>) is 15926 bytes, SHA-256 `cfc6fbcd2f7a41092c8426c5409d69cee9cd33677cfb3a15f221f68d5c188e07`. Every raw copy matched its source before and immediately after copying. This is planning provenance, not an execution freeze or runner post-snapshot. Specification copies in that directory intentionally precede this decision.

| Input | Bytes | SHA-256 |
|---|---:|---|
| [Primary query implementation](<../../hyper-reV/usermode/src/nt/query.cpp>) | 3337 | `f6aff8a68d212e10dd317a1f0c090690a529f0033686051ba1040df32386280a` |
| [Primary query header](<../../hyper-reV/usermode/src/nt/query.hpp>) | 367 | `8f26d00706c7c98f1a35938dcb73568ef09b7233f237356f0359534411f8f1c6` |
| [Preliminary query](<../crates/usermode/src/nt/query.rs>) | 1375 | `a50cfb1c6c3c3013f9453a118b6e9075dac3b080caa584d90394663330115e03` |
| [Preliminary consumer](<../crates/usermode/src/nt/kernel_module.rs>) | 8899 | `4ce36da190abb741d6959454b21f90f1c11833e1ce4b304f1d28579884119691` |

The primary implementation has 101 lines and its header 12. It contains bounded retries and integrity diagnostics missing from the 48-line preliminary Rust leaf recorded above. At interface selection, the consumer was the sole Rust caller; task 241 adds query/test call sites. The delivered query's two reference rows are now `ported`; both kernel-module rows remain `pending` because storage integration does not establish complete consumer parity.

## Exact-byte owner — PORTING §5 #43

Keep the existing aligned storage but preserve the byte-oriented vector's logical length independently:

```text
query_system_information(info_class: u32) -> QueryBuffer
QueryBuffer { words: Vec<u64>, byte_len: usize }  // private fields
```

- `words` is fully initialized, 8-byte-aligned owned storage. `byte_len` is bounded by its initialized byte extent; checked arithmetic and the slice `isize::MAX` limit precede any byte-slice construction.
- `len`, `is_empty` and `as_bytes` describe only `byte_len`, never rounded words or allocation capacity. Keep mutable fill access private. Do not add `Deref`, blanket `Copy`, raw owned-pointer reconstruction, manual `Send`/`Sync`, or an exposed mutable length.
- A valid native success with `required == 0` keeps the requested byte length. A success with `0 < required <= requested` exposes exactly `required` bytes. `required > requested` emits the reference invalid-length diagnostic and returns empty. Compare against the requested byte count, not rounded storage.
- Kernel-module production construction stores this owner and bases every header/record span on `byte_len`. Retain the existing `from_raw_buffer(Vec<u64>)` API as the explicit full-initialized-words compatibility constructor. A crate-private exact-length constructor validates its length before ownership publication and is used by real query-to-snapshot construction, not only a disconnected fixture.
- Preserve `raw_kernel_module_abi_layout` and `parse_synthetic_modules_snapshot`, every existing assertion and case-sensitive lookup. The consumer's broader string/error semantics are not signed off by this narrow storage change. No full consumer ledger promotion follows from it.

This is a necessary representation correction, not a new query framework or a redesign of the protocol. Physical truncation of unused backing words is optional; logical truncation is mandatory and observable.

## Primary algorithm and diagnostics

1. Probe with a null output, size zero and initialized returned-size output. A valid nonzero size at most `0x0400_0000` proceeds regardless of the probe status. Invalid probe size reports the exact probe status/size and returns empty.
2. Make at most six fill calls. Each uses fresh zero-initialized aligned storage and a separately initialized `required = 0`. Native `status >= 0` is success, including positive informational statuses.
3. Only `0xc0000004` and `0xc0000023` retry. Compute `max(required, 2 * size)` in `u64`, reject values above `0x0400_0000`, then narrow. Retain the primary ordering even on the sixth failed fill; do not add a seventh call.
4. Preserve the primary messages, lowercase hex, eight-digit status padding, numeric arguments, LF and stdout routing through the existing logger. The six-attempt exhaustion and invalid-success-length messages are distinct from ordinary query failure.
5. Only class 11 plus status `0xc0000022` takes the extra integrity-diagnostic path. Preserve `GetCurrentProcess`, `OpenProcessToken(TOKEN_QUERY)`, the two `GetTokenInformation(TokenIntegrityLevel)` calls when the first reports a positive size, last-subauthority RID selection, lowercase RID output and the strict `RID < 0x2000` explanatory message. Preserve the original deployment path text; do not silently rename it.
6. Scope successful token ownership immediately and close that real handle exactly once on every subsequent return and Rust unwind; never close the process pseudo-handle or an unacquired token. The output buffer and SID lifetime stay valid through SID accesses. Use aligned storage or by-value unaligned reads, not references cast over arbitrary byte alignment. Additional rejection of malformed OS results needs an explicit, documented boundary rather than an invented success.

## Bound dependency changes

The pinned `windows-sys 0.101.0` [manifest copy](<../target/coordinator-nt-query-interface-r10-01/windows_sys_Cargo.toml>) and generated bindings establish these static facts:

- [Threading bindings](<../target/coordinator-nt-query-interface-r10-01/windows_threading.rs#L316-L317>): `OpenProcessToken` additionally requires `Win32_Foundation` and `Win32_Security`; `GetCurrentProcess` is in the same Threading module.
- [Security bindings](<../target/coordinator-nt-query-interface-r10-01/windows_security.rs#L117-L120>) supply `GetTokenInformation` and the two SID accessors. Its [label declarations](<../target/coordinator-nt-query-interface-r10-01/windows_security.rs#L1107-L1111>) are `repr(C)` and use `SID_AND_ATTRIBUTES`.
- [Foundation bindings](<../target/coordinator-nt-query-interface-r10-01/windows_foundation.rs#L1>) supply `CloseHandle`. [SystemServices](<../target/coordinator-nt-query-interface-r10-01/windows_system_services.rs#L4067>) declares the medium RID as 8192; a locally pinned `u32` literal `0x2000` may avoid enabling an otherwise unused module.

Add only `Win32_Security` and `Win32_System_Threading` to the existing feature set. Preserve the dependency version, all current features and the lockfile. Continue declaring `NtQuerySystemInformation` with the existing `unsafe extern "system"` signature. Assert x64 label/SID field sizes, alignments and offsets at compile time, including the pointer-size premise. These source observations are not compiler, linker or native API execution results.

## Required witnesses and later admission

- Exact probe/fill call sequence and arguments; zero, over-limit and valid probe sizes; successful and failing probe status with the same viable size; zero/positive/negative fill statuses.
- Both retry statuses with independent required-size-dominant and doubling-dominant cases, bounded exhaustion, cap equality and one-byte-over controls. A small request with a large reported requirement can test rejection without an oversized allocation.
- Fresh initialized output/required values on every fill; exact success lengths 0, 1, 7, 8, 9 and requested-plus-one, using a non-word-aligned requested size where rounding would otherwise mask an invalid output length.
- A kernel record whose logical returned length is 303 bytes but whose initialized backing reaches 304 must expose zero complete entries; a valid 304-byte positive control exposes one. Populate a viable header and complete backing record so the wrong rounded-length implementation would actually expose it.
- Diagnostic class/status gating, exact formatted bytes and ordered arguments; acquired-token cleanup on fill failure, zero SID count, RID below/equal/above medium, normal return and panic. Mocks maintain pointer provenance, initialization and lifetimes rather than asking safe code to accept an invalid native result.
- Mocked semantic behavior never invokes NTDLL/Advapi32. Retain a typed, non-invoked native transport emission path separately. If asserting non-nullness, cast to a raw pointer before opaque `black_box`; do not suppress the function-pointer lint.
- A mock sink observing formatting is not a stdout/stderr witness. Actual fallback output needs a separately admitted bounded native capture with exact stdout and empty-stderr assertions. Do not print raw fixture lines into a strict parent test transcript and call that verification. No native process-launch block belongs in a Miri semantic test.

Keep all existing assertions and names. No source registration, Cargo, rustc, native tests, Miri, control execution or scratch build is granted now. An assigned implementer may use scoped rustfmt and save its actual exit/logs. After delivery, take a fresh complete input/inventory freeze and two independent reviews before any focused execution grant. The current 51 registered usermode names remain unchanged; NT is still unregistered.
