# Usermode source-test inventory — continuation round 2

## Result

The nineteen discovered Rust files contain **135 literal test attributes**:

- **25** declarations in the statically reachable library files.
- **26** declarations in the two integration-target candidates.
- **84** declarations in leaves disconnected from the current crate roots: NT55, alias7, dump10, offline kernel12.

Thus **135 = 51 current target candidates + 84 disconnected declarations**. These are source observations, not compiler-listed, compiled, executed or passed tests. They agree with the existing [TESTING inventory](<TESTING.md#L132-L143>); that frozen specification is unchanged.

## Evidence and inspected boundaries

The [inventory report](<../target/coordinator-usermode-test-inventory-r2-01/report.json>) is89414 bytes, SHA256 `75173dd971c603b1240208951a82bdfb0172dfe214609a7c63f4950da44ec95f`. It retains byte-identical copies of19 source files, five manifest/build/specification inputs and two selected installed primary-authority documents. The [observation manifest](<../target/coordinator-usermode-test-inventory-r2-01/observations.json>) records tool-discovered marker positions and actual semantic-read ranges. Every marker and its following function declaration was checked at its recorded line. Raw hashes of all source/copy inputs and the32 offline-freeze live/copy pairs matched after collection.

The [library root](<../crates/usermode/src/lib.rs#L5-L8>) declares architecture, hook, hypercall and utility modules. The [hook parent](<../crates/usermode/src/hook/mod.rs#L5>) adds its encoding leaf; the [utility parent](<../crates/usermode/src/util/mod.rs#L5-L6>) adds file/log leaves. Those seven explicit edges produce eight library files including the root. The [NT parent](<../crates/usermode/src/nt/mod.rs#L5-L8>) has four children but is itself disconnected from the root. The [binary root](<../crates/usermode/src/main.rs>) has no module declarations and remains a skeleton.

The [package manifest](<../crates/usermode/Cargo.toml>) names the binary and does not disable automatic library/integration discovery. The [workspace manifest](<../Cargo.toml#L23-L26>) specifies edition2024. Selected installed [Cargo target authority](<../target/coordinator-usermode-test-inventory-r2-01/primary-1.html>) was read at193–206,258–291,443–484; [Rust module authority](<../target/coordinator-usermode-test-inventory-r2-01/primary-2.html>) at654–682. These support ordinary module resolution and target-candidate classification, not actual build success.

The complete [21-line build script](<../crates/usermode/build.rs>) was inspected, not executed. It emits binary manifest-linker/rerun directives; no generated Rust module was observed. The three [local logging macros](<../crates/usermode/src/util/log.rs#L41-L69>) emit logging expressions, not test/module declarations. No path-attribute or include-macro match appeared in the scoped textual search; this is not a compiler-expanded inventory.

## Per-file declarations

| File | Literal tests | Current source classification |
|---|---:|---|
| [Architecture](<../crates/usermode/src/arch.rs>) | 6 | Library-reachable candidate |
| [Hypercall](<../crates/usermode/src/hypercall/mod.rs>) | 8 | Library-reachable candidate |
| [Utility file](<../crates/usermode/src/util/file.rs>) | 6 | Library-reachable candidate |
| [Utility log](<../crates/usermode/src/util/log.rs>) | 5 | Library-reachable candidate |
| [Encoding integration](<../crates/usermode/tests/hook_encode.rs>) | 10 | Integration-target candidate |
| [Utility integration](<../crates/usermode/tests/util_file.rs>) | 16 | Integration-target candidate |
| [NT allocator](<../crates/usermode/src/nt/alloc.rs>) | 13 | Disconnected |
| [NT module snapshot](<../crates/usermode/src/nt/kernel_module.rs>) | 14 | Disconnected |
| [NT privilege](<../crates/usermode/src/nt/priv_guard.rs>) | 14 | Disconnected |
| [NT query](<../crates/usermode/src/nt/query.rs>) | 14 | Disconnected |
| [Alias](<../crates/usermode/src/cmd/alias.rs>) | 7 | Disconnected |
| [Dump](<../crates/usermode/src/sys/dump.rs>) | 10 | Disconnected |
| [Offline kernel metadata](<../crates/usermode/src/sys/kernel.rs>) | 12 | Disconnected |
| Remaining six discovered Rust files | 0 | Roots/parents/encoding leaf |
| **Total** | **135** | **Not executed** |

## Limits and unchanged gates

- The source inventory records function names and line locations; compiler-qualified names and conditional-compilation outcomes remain unobserved. Doctests are not inventoried.
- The scoped search found no literal ignore attribute. This does not prove the absence of conditional or generated exclusions in a future build.
- Complete semantic reading was limited to manifests, build script and small root/parent files. Other test bodies were not comprehensively reviewed; source hashes and marker counts grant no assertion-quality or soundness verdict.
- No compiler, Cargo, formatter, test listing, Miri, native execution, project helper, scratch build, source/wiring edit or specification change occurred.
- The user subsequently requested a reviewer retry. Two new isolated Gemini-high workers were spawned after revalidation; both again stopped at provider quota without verdicts. Their [separate retry receipt](<../target/coordinator-review-results-kernel252m-01/both-quota-receipt.json>) is not source-review credit. No further automatic retry, model fallback or schedule follows.
- The [offline review gate](<PORT_REVIEW_A4_KERNEL_METADATA.md>) remains open, all139 ledger statuses unchanged. This inventory does not grant registration or implementation scope.
