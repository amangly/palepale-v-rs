# A4 NT allocator boundary — unsigned analysis draft

## Status and provenance

Historical alternatives below are retained as analysis provenance. The coordinator has since resolved them in the [signed task-252 contract](<PORT_INTERFACE_A4_ALLOC.md>) and [PORTING §5 #44](<PORTING.md>); use that contract for implementation, not this draft.

Read-only task 250 (`a4-alloc-interface250`, `antigravity/gemini-4-neon`, high) returned interface alternatives and a witness matrix. This document records planning, **not implementation authority**, a new §5 decision, a ledger transition, or execution admission. The lead has not dispatched an allocator implementer. Only subagents will edit source/tests after the boundary is signed. NT root registration remains deferred.

The [preliminary Rust owner](<../crates/usermode/src/nt/alloc.rs>) is 4241 bytes, SHA-256 `6ee6a92b4d4eb14a0f70c56cdb933084594cfa3ecda8bb97269430139100e9b6`; the [C++ owner](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/nt/alloc.hpp>) is 1857 bytes, `38e8a84e78533add3fafc9f11dfaa6dc396bf5a3b5d3b56def8f4c4fd27c4a99`. The coordinator rechecked those identities. The [35-copy checkpoint](<../target/coordinator-quota-checkpoint-249-01/snapshot.json>) preserves current Rust, manifests and specifications; it is not an execution freeze. Several digests in the analyst's prose were mistranscribed, including an incomplete PORTING hash. Use the raw checkpoint identities, not guessed completions of those strings.

The [sole reported C++ consumer](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/hook/shadow.hpp#L48-L114>) uses the default read/write allocation plus empty/move/reset/release/lock/raw-byte operations. The analyst found no external Rust callers and no C++ custom-protection or non-byte generic-get callers. The [crate manifest](<../crates/usermode/Cargo.toml>) already enables the memory API feature. This planning does not establish parity or lifetime safety of the unported shadow consumer.

## Findings that the signed scope must resolve

- The preliminary safe arbitrary-protection constructor plus unconditional safe byte slices does not establish readable/writable slice validity. `PAGE_NOACCESS`, read-only writes and guard access are concrete contract counterexamples. Mere ownership of reserved/committed storage is not sufficient.
- Requested length must stay distinct from Windows page rounding, and safe slice construction needs an `isize::MAX` bound. A synthetic backend must not fabricate a huge live region to test that boundary: return null after witnessing the exact forwarded size.
- Empty/default state, validity observation and Rust move/drop-on-overwrite need explicit C++ parity mapping. Clear owner state before a mocked free can unwind; preserve one free attempt and the reference's ignored failure outcome.
- [VirtualLock](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock) documents physical residency/no pagefile while locked and working-set limits. It does not establish immutable PFN/HPA identity across every system/hypervisor transition. Do not turn its result into a permanent-address guarantee.

Primary API references independently fetched by the coordinator: [VirtualAlloc](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc) (zero initialization and page rounding), [memory protection constants](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants) (access permissions; write-copy flags unsupported by VirtualAlloc), and VirtualLock above. These are specifications, not executed Windows observations. In particular, the analyst's predicted execute-only read exception is **not a measured result** and need not be asserted for every architecture.

## Candidate contract — not yet signed

Preferred analysis candidate: retain the existing safe `new`, `with_protect`, `as_slice` and `as_mut_slice` signatures, track the supplied protection, and add `try_as_slice` / `try_as_mut_slice`. Checked existing accessors panic before constructing a forbidden slice, preserving all existing test assertions; fallible accessors return `None`. Empty owners expose empty slices. Add `Default` and `is_valid`; retain raw pointer access for arbitrary successfully allocated protections. Decide whether a public protection getter is actually needed rather than adding unused surface automatically.

The proposed conservative read allowlist is exact READONLY/READWRITE/EXECUTE_READ/EXECUTE_READWRITE; the write allowlist is exact READWRITE/EXECUTE_READWRITE. Modifier-combined/unknown flags are raw-only under this proposal. This is a deliberately narrow interface policy, not a proof that every excluded modifier is inherently unsound. Mock success for an unsupported flag is a discrimination fixture, not a claim that Windows accepts it.

Pre-call zero/oversize rejection changes GetLastError side effects and must be explicit in the future §5 entry. Raw-pointer users remain responsible for lifetime, aliasing and protection changes: storing a flag does not detect later external VirtualProtect/VirtualFree or concurrent mutation. No manual Send/Sync or new typestate hierarchy is proposed. Typed generic C++ get is replaced by the existing byte-pointer/shared-vs-mutable split; only declared callers are covered.

## Test-backend decision still open

Do not silently replace the existing native `alloc_is_zeroed_and_writable` Windows test with a uniform mock fallback merely to obtain Miri portability. Preserve its name and every assertion, and record any changed transport coverage explicitly. The analyst proposed uniform synthetic fallback or real-native/synthetic-Miri fallback; neither is admitted yet. Prefer explicit scoped mocks for new semantic cases, fail-closed unexpected dispatch, separately retained native transport, and an explicit model for the original test's Miri path.

The final design must bind each allocation to its owning backend through teardown, retain synthetic pointer provenance and initialized backing, prevent escaped owners from calling a stale callback, free released synthetic allocations exactly once through a fixture owner, and restore TLS before callback destruction. Non-invoked native function-pointer retention is only an intended codegen/link witness until an actual admitted build establishes it. It never substitutes for the original native allocation behavior.

## Finite witness and write scope

Retain the existing test and add bounded checks for default/empty no-call paths; zero/oversize/exact-max/null allocation; non-page size 17 and exact argument forwarding; readable/writable/forbidden protection controls; nonzero BOOL values; release/reset/free-failure/unwind single-call semantics; move/swap/overwrite order; and independent constants/signatures. Every TLS callback needs normal/body-panic/callback-panic restoration, record-only context-Drop observations, bounded reentry and abortable concurrent isolation. No panics or stale callback dispatch inside Drop observers. No `ignore`, weakened assertion, or Miri exclusion of semantic cases.

Future implementation scope: [allocator source](<../crates/usermode/src/nt/alloc.rs>) plus a fresh assigned evidence directory only. The coordinator first signs the deliberate adaptation in [PORTING](<PORTING.md>), updates [LIFETIMES](<LIFETIMES.tsv>) and [TESTING](<TESTING.md>), and fixes exact test/backend obligations. No manifest, root, sibling NT, consumer or reference edits are implied. Two fresh isolated reviews follow implementation; native/Miri/codegen/runtime gates remain separately admitted and currently unexecuted.
