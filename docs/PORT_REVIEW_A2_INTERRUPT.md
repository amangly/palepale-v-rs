# A2 interrupt/NMI/cache slice — coordination record

## Status

Task 75 returned seven frozen files using `antigravity/gemini-4-neon`; the coordinator independently matched their raw hashes. Only the six interrupt reference rows and two cache reference rows become `ported`. The minimal [SLAT module](<../crates/hyperv-attachment/src/slat/mod.rs>) and [hook module](<../crates/hyperv-attachment/src/slat/hook/mod.rs>) declarations do not complete their corresponding full reference modules; those ledger rows remain `pending`.

Both fresh isolated source reviews (85–86), on `antigravity/gemini-4-neon`, returned **changes requested**. Independent corrections 91 received isolated review 92 with **changes requested**; corrections 100/109 passed fresh closure 105 and delta follow-up 110 outside the disclosed live-gate obligation; the four low test gaps are source-closed. The live-gate publication finding remains open under task 99 after design-only analysis 98. Root registration 84 is frozen for compilation, not hardware activation. Integration task 70 ended with an unrelated test-compilation failure and did **not** compile or exercise this then-unwired slice. Source completion and formatting success are not review, compilation, test, codegen or hardware approval.

## Initial task-75 source identities (historical)

| File | Raw bytes | SHA-256 |
|---|---:|---|
| [Interrupt module](<../crates/hyperv-attachment/src/intr/mod.rs>) | 540 | `16cd751614b4bdd42b4c728532fbae2dc0c17fa9929e0d6d74545e456caf50c9` |
| [IDT](<../crates/hyperv-attachment/src/intr/idt.rs>) | 25681 | `453dc74592ea87c7331c813dfa5b8561320c8d1278521c09c9a05e2895144ae7` |
| [NMI](<../crates/hyperv-attachment/src/intr/nmi.rs>) | 16372 | `a8bf4dacf85fe84b6adb158a7705f7cc9488c475f7a837bbd40cc1b6606f3b1e` |
| [NMI assembly](<../crates/hyperv-attachment/src/intr/nmi_entry.rs>) | 9124 | `64cd0445a9f2a78ee8ade8633ddb97f4d99bf085acf02190b40a912e58224524` |
| [SLAT module](<../crates/hyperv-attachment/src/slat/mod.rs>) | 318 | `68ff4fd0f7e3e597fab87e14293601559379db594205b13ee0e76927c2ee0529` |
| [Hook module](<../crates/hyperv-attachment/src/slat/hook/mod.rs>) | 250 | `a5a0486dc256c654f7641ab65391f8fe8f33f4f3bdd32647a9685d40f4d15c9e` |
| [Cache dispatch](<../crates/hyperv-attachment/src/slat/hook/cache.rs>) | 18818 | `31f4f2fc443c9e9ff59b192b3d9c88b497c352c122f49246e43cbb288eb383e2` |

## Initial handoff observations (not approval)

- Reference APIC glue, IDT, NMI and assembly entries are translated; the signed Intel NMI-hook correction in [PORTING §5](<PORTING.md>) is applied.
- IDT access uses raw volatile fields and publishes the original handler before patching. APIC ownership uses a write-once `SyncCell<Option<Controller>>` under the caller's initialization-publication contract.
- Assembly declares a 408-byte frame, saves 15 GPRs and 16 XMM registers, clears DF before Rust, and returns through `iretq` or the original handler. These are source declarations, not decoded instruction/ABI proof.
- Cache dispatch clears the current vCPU flag with `swap(false, AcqRel)`; broadcast orders local flush, remote flag publication, then NMI. Remote completion is asynchronous, not acknowledged. Lead inspected these source paths; dependencies remain separate evidence.
- The worker reports twelve authored tests (IDT 3, NMI 3, assembly-address/constants 2, cache 4), and scoped formatting/check exit 0. None has executed in this slice yet.

## Reviews 85–86 and merged correction queue

Both reviewers independently reproduced all seven frozen identities. A reports 2 high, 3 medium and 1 low; B reports 1 high, 2 medium and 4 low, with overlapping findings. These are static findings, not executed mutants or hardware faults.

| Area | Accepted action / unresolved boundary |
|---|---|
| Public mutable original-handler atomic (A high) | Restrict mutation while retaining the assembly storage ABI and safe read-only accessor. |
| Five-store live present-gate update (A high) | Mixed handler-address windows remain unresolved. Obtain a supported commit/activation design before changing the implementation; see [PORTING §5 #34](<PORTING.md>). A's suggested CX16 route is not accepted merely from descriptor size or presumed alignment. |
| Native ASM witnesses (A medium, B high) | Reuse the exact production body for native register/DF/shadow-space/alignment/chaining probes with known-failing controls and coupled offsets. Hardware interrupt delivery remains separate. |
| Initialization / entry contracts | Carry handler prerequisites into installation; specify frame, SSE, stack, initialized vCPU/backend, valid current ID and original handler. Pin APIC physical-base/mode/CPU-local-MMIO and `Controller: Copy` assumptions. |
| Cache publication fixture / boundaries | Keep abort guards armed through assertions and joins, bound missing-publication waits, and cover single CPU, already-true flags and helper OOB behavior. The coordinator read [foreach_except](<../crates/hyperv-attachment/src/vcpu/mod.rs#L340-L356>): an OOB ID visits all entries, not a panic. Preserve that helper behavior; the hardware wrapper requires an in-range current ID. |
| IDT/APIC regression details | Preserve type/reserved bits and nonzero original-handler sentinels on early returns; exercise teardown unwind and clean re-entry. |

The coordinator confirmed the public atomic, five-store gate path and early abort-disarm path directly. B's broad unwind-safety observation is qualified by A's concrete producer-assertion failure after guard disarm; that gap is accepted, not dismissed. Original owner correction 91 subsequently froze the independent changes; fresh isolated review 92 completed with changes requested. No interrupt/cache row is `reviewed`, and the live-gate finding is not closed.

The cache broadcast is explicitly asynchronous, and `handle_vcpu_with` clears its request before performing the local flush. [PORTING §5 #10](<PORTING.md>) now distinguishes flush-request ordering from remote completion needed before page-table reclamation. This blocks only the later merge/reclamation design, not independent CR3/deep-copy translation.

## Task 91 partial correction freeze

The coordinator matched these raw identities; the three parent module files stayed unchanged. The original 12 tests are reported retained with six additional regressions (18 native / 17 Miri-visible). This inventory is source-reported, not an executed discovery result.

| File | Raw bytes | SHA-256 |
|---|---:|---|
| [IDT](<../crates/hyperv-attachment/src/intr/idt.rs>) | 33575 | `0818fa486f033cbff9c2c5154f55918067485838a4a0531a6f3db234c75bcb1d` |
| [NMI](<../crates/hyperv-attachment/src/intr/nmi.rs>) | 21022 | `8ed490894b960740693df31d9e6c8c5347e857d069cf27c275ceda4bf335010d` |
| [NMI assembly](<../crates/hyperv-attachment/src/intr/nmi_entry.rs>) | 51489 | `9abbd4614eccd5651980cc2a973fe6be94925bdef78cef6774333b2092b57ce7` |
| [Cache dispatch](<../crates/hyperv-attachment/src/slat/hook/cache.rs>) | 26408 | `9144087504d96133012ef4e03e4df315d3f5fff1fc2f53524851e5d6e254bb81` |

The changes restrict original-handler mutation, forward initialization/hardware prerequisites, instantiate a common production assembly body in native probes with six negative controls, keep abort guards armed through joins, bound missing publication waits, and strengthen single-vCPU/idempotence/OOB/type/reserved/unwind fixtures. The coordinator directly read the opaque slot, shared assembly macro and armed-through-join path. Formatting exited zero according to the owner. The five-store live gate update is deliberately still unresolved, not presented as fixed.

## Task 98 activation analysis — no protocol approved

The read-only analysis traced the actual global-first/per-exit reference flow and proposed a private per-LP IDT plus per-VMCS host-IDTR migration. Its design notes distinguish architectural claims (including VM-exit host-IDTR reload) from unverified Hyper-V behavior; no Tier-5 observations were collected. CX16 alone remains insufficient proof of cross-CPU hardware descriptor-fetch coherence. A private-table proposal must still address source extent, subsequent non-NMI gate updates, VMCS replacement/migration, per-LP original targets, and pre-activation NMI delivery windows.

The proposal's early `ACTIVE` publication before both activation operations is not accepted as readiness proof. Page-mapping checks alone establish neither stable initialized source bytes nor equivalence of zero-filled omitted vectors; a claimed CET-compatible thunk is not established without its exact entry frame, instruction/IBT and control-transfer proof. Dropping host-NMI interception would weaken §5 #7 and is not approved as a shortcut. These are bounded future activation obligations, not prerequisites to compiling the frozen host fixtures. Analysis completion does not mean the implementation decision has converged.

## Review 92, integrated failure 93 and source correction 100

Review 92 retained the live-gate high finding and reported bounded pointer-provenance, tail-instruction coupling, width/MMIO-contract and APIC-wording refinements. The coordinator checked the actual [xAPIC constructor](<../crates/apic/src/controller.rs#L149-L160>) and [mapping helper](<../crates/hyperv-attachment/src/mem/map.rs#L58-L63>): mapping is skipped only for a zero **raw MSR**, not merely a zero extracted physical address. The proposed physical-zero-to-null behavior change was therefore not adopted. Isolated closure 105 independently confirmed this exact raw-MSR-versus-address-field dependency behavior; the coordinator accepts that evidence to close the contested behavioral suggestion. A direct physical-zero mapping witness remains a low test gap, separate from the confirmed semantics.

Fully wired task 93 passed both production checks but failed both native test-target compilations with three E0499 borrow errors in cache fixtures. Zero native/Miri tests executed; see the [preserved integration evidence](<PORT_REVIEW_A2_RUNTIME.md>). Correction 100 changes the three local event collectors to `RefCell<Vec<_>>` while retaining strict ordering/flag checks, uses pointer-preserving atomic native-probe targets with ABI assertions, couples chained/standalone tails through structured macro arms, and clarifies width/race/raw-MSR contracts. It also moves ten owned unsafe closures to eliminate nesting warnings without touching other modules. No Cargo/build/test/Miri command ran in this correction.

The coordinator independently matched all four final raw identities and read the affected collectors, macro and contracts. The worker reports scoped rustfmt and its check both exit 0; all 18 source tests and six native negative controls remain. This is a frozen source handoff, not a compiled or reviewed pass.

| File | Raw bytes | SHA-256 |
|---|---:|---|
| [IDT](<../crates/hyperv-attachment/src/intr/idt.rs>) | 33846 | `8edacf6d1a91638a23a85a3b3227be91ea66fb3af6b101bdf133446d555aa528` |
| [NMI](<../crates/hyperv-attachment/src/intr/nmi.rs>) | 23851 | `a78fd06fd7caecb2091990010a6f49467f672e81e4fae18b1445b4959e0ca88d` |
| [NMI assembly](<../crates/hyperv-attachment/src/intr/nmi_entry.rs>) | 52726 | `0652ace7abcbd3e5092fbf11da3299dea874f422fd3668ebe5a24d6fbc88f506` |
| [Cache dispatch](<../crates/hyperv-attachment/src/slat/hook/cache.rs>) | 26790 | `38756461584e7d4d1b427686087d21406addc9d6e4b427fddd91cbec67ed634e` |

## Isolated closure 105

The fresh reviewer on `antigravity/gemini-4-neon` matched all four task-100 hashes before/after and found no new critical/high/medium production defect outside the preserved live-IDT §5 #34 obligation. The source-only verdict is **pass with minor test gaps**, not live-activation approval. It independently checked the opaque original-handler slot, native pointer ABI, shared structured assembly tail, unwind guards, callback borrowing, hardware/MMIO contracts and all 18 test declarations; no compiler, Miri or hardware run occurred.

Four low gaps are accepted for bounded subagent correction 109: assert phase-2 flags and poisoned ICR words inside the real xAPIC send callback; assert idempotence pre-state/local-flush ordering; observe the current-CPU-ID callback's position; and pin zero-physical-address mapping under both default and scoped mapping. Existing sibling tests already catch the broad flush-before-NMI reorder, so this is added local witness precision, not a newly observed production fault. Two local contract clarifications accompany the patch. All existing tests/assertions and the six native negative controls remain locked. The review source scope remains separate from the unresolved activation protocol.

## Low-gap correction 109 frozen

The worker completed the four bounded witness additions and two contract clarifications with no production behavior, API, assembly or activation changes. The coordinator independently matched the following identities and read the pre-send checks and zero-address mapping witness. The original 18 test names/assertions and six native controls remain, according to the handoff; scoped formatting/check exited 0. No Cargo/build/test/Miri run occurred. Read-only follow-up 110 uses the original isolated review context, not the implementer rationale.

| File | Raw bytes | SHA-256 |
|---|---:|---|
| [IDT](<../crates/hyperv-attachment/src/intr/idt.rs>) | 34194 | `998837d63bf4feb4d684bd42b5c2bed024533d82e2adc1c85a8cc7e858828c52` |
| [NMI](<../crates/hyperv-attachment/src/intr/nmi.rs>) | 24913 | `555c1ece810bc57cba68126770a280ac11be9835779503bd6b4cc127c8916195` |
| [Cache dispatch](<../crates/hyperv-attachment/src/slat/hook/cache.rs>) | 30092 | `1cf239eb24afdd134ad54301847470b39fda48518612e673c2e4a8c82210f730` |
| [NMI assembly, unchanged](<../crates/hyperv-attachment/src/intr/nmi_entry.rs>) | 52726 | `0652ace7abcbd3e5092fbf11da3299dea874f422fd3668ebe5a24d6fbc88f506` |

## Task 104 executed snapshot and entry-identity correction

The [fully wired result](<../target/a2-runtime-slat-integration-20261208-123300-t104/results.json>) retained the four identities above throughout. AMD native passed all 167 attachment tests, including the interrupt/cache tests and native shared-body controls. Intel test compilation stopped earlier at unrelated INVEPT operand syntax. AMD default Stacked Borrows Miri selected 103 tests and reported 101 passes/two failures: [IDT standalone and exact-bound descriptor equality](<../target/a2-runtime-slat-integration-20261208-123300-t104/miri-filtered-test-amd.log#L166-L191>). Separately reifying entry function items produced differing numeric addresses at installation and expectation sites; this is an assertion failure, not an observed Stacked Borrows UB diagnostic. The [task-115 addendum](<../target/a2-runtime-slat-integration-20261208-123300-t104/accounting-addendum.md>) resolves all warning-interleaved outcomes without altering the original transcript: IDT two passed/two failed, NMI four passed, entry tests two passed and cache seven passed.

Task 114 owns only [entry address getters and their tests](<../crates/hyperv-attachment/src/intr/nmi_entry.rs>): retain one real target identity across call sites with no dynamic constructor, lock, allocation, fabricated address or mutable jump-target API. All [IDT assertions](<../crates/hyperv-attachment/src/intr/idt.rs>) and native body/six negative controls remain intact. No new Miri exclusion or alternate model is approved. Its source change requires fresh isolated review and execution; neither this fix nor task-104 native success closes the live-gate publication obligation.

**Task-114 frozen handoff:** entry source is now 56675 bytes, SHA-256 `3a546d650163a75dbb09738c6298f638ce43a509ab484b5b74b429a3801ffa40` (1270 LF lines). Private immutable typed function-pointer statics supply the two getters; two width pins and a repeated/distinct-call-site identity test were added. The coordinator matched this identity and the unchanged IDT hash above, and read the storage/getter/test delta. The four entry test declarations include the three previous tests; the native shared-body/six controls remain. Scoped rustfmt check passed according to the worker; no compilation or Miri run occurred. Fresh isolated reviewers 116/117 inspected this bounded unit and the separate Intel operand correction from source/reference/specifications only.

## Reviews 116/117 and bounded follow-up 122

Both reviewers matched unchanged source hashes and ran no code. Reviewer A returned source-only PASS, zero findings. Reviewer B passed the Intel instruction semantics but requested changes to entry-test coverage: HIGH, swapping the two target initializers or substituting unrelated targets survives the new self-comparison; MEDIUM, no opaque cross-module observation; LOW, Intel assembly acceptance specifically requires native `--features intel --no-run`, not AMD-only or `cargo check`.

The coordinator accepts the identity-oracle gap and the bounded cross-module strengthening. A cross-CGU compiler mismatch is not established as a current source bug. Task 122 adds an independent native actual-symbol-address observation and test-only sibling-module opaque observation, retaining all existing tests. It may edit entry source and only test helpers in IDT source; the live activation protocol stays unchanged. The proposed broad byte-decoding oracle is unnecessary for symbol identity, and independent Rust function reification/`fn_addr_eq` is not a guaranteed stable Miri oracle. [Signed §5 #38](<PORTING.md>) bounds the replacement: observe addresses without invoking privileged entries or reading an unproved code extent; retain existing Miri tests and keep native/Miri coverage distinct. Fresh isolated closure is required for the HIGH finding and this adjudication. No current-source runtime success or ledger promotion is claimed.

## Task-122 handoff and fresh closure 127/128

The final [entry source](<../crates/hyperv-attachment/src/intr/nmi_entry.rs>) is 68692 bytes, SHA-256 `ec5b30e31bf06e6321ff86259835a1b867aa4cd0ecd5acff20e739c9634ca6f1`; [IDT source](<../crates/hyperv-attachment/src/intr/idt.rs>) is 35092 bytes, SHA-256 `19510205e4ef58f5fe21bc4c01d2c1f140e12f2d33224e96a0ae991a1acd8572`. The coordinator matched both, read the native oracle/sibling observer, and removed the entire 22-line test-only IDT addition in memory to reconstruct exactly the previous 34194-byte `998837d63bf4feb4d684bd42b5c2bed024533d82e2adc1c85a8cc7e858828c52` identity. IDT production and all four prior tests are byte-preserved.

A native-only `lea`/`sym` oracle observes the actual two assembly symbols independently of retained target statics. A distinct, never-invoked `ud2` dummy supplies unrelated-target controls; swapped and duplicate bindings are also rejected. Opaque local and actual sibling-module observations extend the native/Miri identity test. Five entry tests now exist (three Miri-compatible, two native-only); the production-body/six-control test and every original assertion remain.

Fresh isolated reviewers 127/128, both `antigravity/gemini-4-neon`, high, independently returned **source-only PASS, zero findings**, with all three entry/IDT/Intel hashes unchanged. This closes the entry-oracle HIGH finding and its bounded alternative adjudication. Intel's two reference rows return to `reviewed`, not `tested`. Native Intel `--no-run`, all native tests and default Miri remain pending; source-level static initialization does not prove emitted `.CRT$XCU` absence. Cross-module observations do not prove cross-CGU partitioning. Live IDT activation 99 remains open and is not closed by either source review.

## Explicit remaining gates

- A supported live-gate activation decision/implementation under task 99 and coordinator ledger sign-off. Delta follow-up 110 is closed: the isolated reviewer matched all four 109 identities, confirmed all four low gaps and two cosmetic notes resolved, and retained all 18 tests without weakened assertions. Its provenance assessment is static only, not an executed Miri result.
- Current-source both-feature native compilation and exact native/Miri test inventories; root registration 84 is already present and task 93 production checks passed.
- Instruction/COFF relocation inspection, debug/release stack and helper checks, final DLL/LTO and cumulative-stack limits.
- Hardware IDT/NMI delivery, GS/current-vCPU identity, APIC MSRs/MMIO, Intel INVEPT and AMD VMCB execution. Miri's fail-closed address stand-ins and modeled IDTR provenance do not execute or verify those paths.

No source-review conclusion here establishes that the full attachment is ready to load.
