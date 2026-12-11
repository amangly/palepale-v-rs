# A4 owned kernel cache — unsigned boundary draft

**Status: historical full-native proposal, not adopted.** The separately signed [§5 #49 offline metadata subset](<PORT_INTERFACE_A4_KERNEL_METADATA.md>) is the only current implementation authority. This draft grants no native transport, sibling seam, source-root or execution changes. The original draft is preserved in the [decision-before snapshot](<../target/coordinator-kernel-metadata-decision-252k-01/before.json>); its following observations remain historical analysis, not an expanded dispatch.

## Current evidence boundary

The [59-input current-source packet](<../target/coordinator-kernel-state-boundary-252j-01/snapshot.json>) is39501 B, SHA256 `7eaf5ea7d90924faf1934caf9bf12e39cde88bec49c5970225862ccec1962a83`. It preserves current norms, manifests/toolchain selection, native-query and hypercall dependencies, exact-byte PE APIs, the completed dump/alias leaves, and primary C++ producers/callers. `a4-kernel-state-boundary252j` on `antigravity/gemini-4-neon/high` is performing read-only interface/witness analysis. No implementer is dispatched yet.

Primary [kernel implementation](<../../hyper-reV/usermode/src/sys/kernel.cpp>) is1430 B/73 LF, SHA256 `39f4c2375fbfb11ed6a5537aa46440a1098436649da99405a68ef9663fa27405`; this matches the older boundary receipt's digest despite the ledger's stale67-line metadata. The [header](<../../hyper-reV/usermode/src/sys/kernel.hpp>) defines the cache and four scalar/span read/write templates. The [system initializer](<../../hyper-reV/usermode/src/sys/sys.hpp>) is a later consumer, not this leaf's implementation scope.

The proposed new path is `crates/usermode/src/sys/kernel.rs`; the packet observes it absent. `crates/usermode/src/sys/mod.rs` and `crates/usermode/src/cmd/mod.rs` are also absent. [Usermode root](<../crates/usermode/src/lib.rs>) currently registers arch/hook/hypercall/util only. Existing [NT module declarations](<../crates/usermode/src/nt/mod.rs>), [dump](<../crates/usermode/src/sys/dump.rs>) and [alias](<../crates/usermode/src/cmd/alias.rs>) do not establish root reachability. No implicit registration or changed registered-test count follows.

## Reference behaviors to preserve

1. Initialization first replaces the state's current CR3 with the new query result. Zero returns false before refresh or the kernel-metadata diagnostic and leaves the existing module cache intact. Nonzero refreshes, then requires the exact `ntoskrnl.exe` key; absence emits `kernel initialization: ntoskrnl.exe metadata or image reads are unavailable` through the existing error logger and returns false.
2. A failed/empty native query byte owner leaves the cache unchanged. A nonempty payload with zero usable records is different: its empty seen set prunes the cache. [KernelModules::is_empty](<../crates/usermode/src/nt/kernel_module.rs#L147-L149>) describes backing logical emptiness, while record count is bounded independently.
3. Skip base-zero module records before marking them seen. Valid nonzero-base empty/non-UTF8 names retain their exact byte identity. Copy borrowed names into owned byte keys before the query snapshot is dropped; no text fallback or lossy conversion becomes identity.
4. Mark a name seen before considering the cache or dumping. Identical base and size skip the dump. A failed dump for changed metadata preserves the old entry; a successful dump replaces it even if it has no usable exports. Duplicate module records are processed sequentially against the then-current cache, not pre-deduplicated.
5. Use the real dump owner and [PE exact-byte iterator](<../crates/pe/src/export.rs>) when building exports. Skip forwarded exports before first-wins insertion, preserving named-table order and duplicate policy. Own export bytes independently of the temporary dumped image. Prune unseen cache keys only after the loop finishes.
6. C++ adds unsigned module base and export RVA; the final signed decision must explicitly retain wrapping arithmetic or justify a bounded deviation. No accidental debug-overflow panic or unexplained checked-add omission is acceptable.
7. Read/write wrappers retain current-vs-explicit CR3, source/destination slot order, zero-length dispatch, partial-copy behavior and failure results. The [existing virtual-copy contract](<../crates/usermode/src/hypercall/mod.rs#L189-L227>) is inherited: live roots and attachment, resident memory, valid exposed pointer provenance, initialized bytes, compatible aliases and no races. Initialized buffers alone do not establish residency.

## Decisions required before implementation

- Fix exact `KernelModule`/`KernelState` field names, byte-map types, ownership, visibility and public method signatures. Existing lifetime planning requires an owned future `AppState::kernel`, not globals.
- Resolve the C++ generic scalar/span templates without unconstrained arbitrary-`T` bit construction, invalid zero initialization or padding exposure. Current observed call sites use byte read spans; scalar/write families still require an explicit coverage/adaptation decision rather than silent omission. A byte-oriented finite replacement or restricted scalar model must name remaining caller conversions and explain alignment/residency limits.
- Specify optional CR3 semantics so explicit zero is distinct from the default current CR3.
- Decide the minimal shared production refresh path and private test interface. Tests claiming composition must use actual dump + PE export logic, not substitute their outputs with a parallel fake algorithm.
- Specify how actual public native wrappers are exercised without CPUID/NTDLL effects. [Hypercall's current mock helper](<../crates/usermode/src/hypercall/mod.rs#L345-L406>) is private to its parent; [query](<../crates/usermode/src/nt/query.rs#L616>) and [privilege](<../crates/usermode/src/nt/priv_guard.rs#L180>) seam reexports are only `pub(super)`. Any visibility-only sibling edit needs exact signed scope and preserved bodies/tests; no generic new TLS/capture framework is implied.
- Separate diagnostic event/text checks from real stdout observations. [The actual logger](<../crates/usermode/src/util/log.rs#L36-L71>) writes stdout. A mock sink is not proof that the production stream was observed, and the existing privilege-output task remains open.
- Lock a finite named test matrix with independent bytes/addresses/order, viable controls, ownership after snapshot/image destruction, empty-vs-failed refresh, duplicate sequencing, partial failure and exact unwind state. No existing dependency assertion may be weakened or renamed.

## Inventory and follow-on limits

[diagnose.hpp](<../../hyper-reV/usermode/src/sys/diagnose.hpp>) is a real64-line caller but lacks a row in the current [mapping ledger](<FILE_MAP.tsv>). [Current main.cpp](<../../hyper-reV/usermode/src/main.cpp>) has96 LF and bridge/check/modules/diagnostic branches; its ledger metadata still says15. These are explicit reference-inventory reconciliation obligations, not permission to invent implementation, silently add a tested row, or broaden this leaf to application startup. The packet preserves current bytes for later reconciliation.

No changes to root registration, manifests, CLI/script/alias callers, hook/arena lifetime ownership, system initialization, physical-copy helpers or hardware operations are admitted here. The current source-only ledger remains **139 =22 tested/46 reviewed/18 ported/53 pending**. The new unit stays pending until a bounded signed dispatch and collected source exist.

The existing persisted goal has reached16/16 automatic rounds; the resume request returned exhaustion. Its cap has not been increased. Work in this checkpoint is driven by the direct human continuation request, not a new automatic-round grant.
