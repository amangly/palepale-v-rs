# A4 alias-map leaf — coordinator-signed interface

This contract is normative under [PORTING §5 #46](<PORTING.md>). It authorizes only a new `crates/usermode/src/cmd/alias.rs` and its assigned evidence directory. It does not authorize root/module wiring, manifests, kernel/script/CLI implementation, existing source/test edits, or compilation/execution. The coordinator owns documentation and ledger; a subagent implements the leaf. Two fresh isolated reviewers follow delivery; B additionally receives the relevant TESTING excerpt. Do not supply implementation reasoning or earlier verdicts to reviewers.

## Primary parity boundary

- [C++ implementation](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/cmd/alias.cpp#L4-L18>) constructs one map, inserts `current_cr3`, then each module base and its `module!export` entries. It does not enumerate modules, dump images, compute addresses, filter forwarders, validate addresses, or normalize names.
- [C++ alias type](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/cmd/alias.hpp#L8-L15>) uses arbitrary-byte `std::string` keys and `uint64_t` values. The header comment describes upstream work rather than additional work performed by this leaf.
- [Kernel producer](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/sys/kernel.cpp#L24-L73>) owns refresh/dump/forwarder filtering/address addition. Its [state declarations](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/sys/kernel.hpp#L11-L19>) remain an unported caller, not something to stub here.
- [CLI](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/cmd/cmd.cpp#L450-L457>) applies its own case-insensitive transformer; [script lookup](<C:/Users/Administrator/Documents/hyper-reV/usermode/src/script/script.cpp#L15-L35>) remains case-sensitive. Neither policy is implemented by alias construction.

## Exact selected surface

Use the smallest borrowed tuple-iterator input, without a new struct, custom trait, state cache, global, transport or intermediate input collection:

```rust
pub type AliasMap = std::collections::HashMap<Vec<u8>, u64>;

pub fn compile<'m, 'e, M, E>(curr_cr3: u64, modules: M) -> AliasMap
where
    M: IntoIterator<Item = (&'m [u8], u64, E)>,
    E: IntoIterator<Item = (&'e [u8], u64)>;
```

This is an interface declaration, not an implementation. Separate input lifetimes are intentional; the result owns its keys and borrows neither iterator. Tuple order is `(module_name, module_base, exports)`. Only the type alias and function are required public items. No overload pretending to accept an absent `KernelState`, no optional global fallback and no new constant API are needed. Future callers adapt owned state with ordinary iterators; no temporary per-module `Vec` is required by this interface. Address values are already `u64`; no pointer conversion or `usize` bridge belongs in this leaf.

The byte-key choice supersedes the earlier `HashMap<String, u64>` planning spelling in [LIFETIMES](<LIFETIMES.tsv#L70>). It preserves invalid UTF-8 and embedded NUL instead of narrowing the reference domain. Future `KernelState` module and export keys likewise own exact bytes; this does not implement or approve all producer behavior. Existing PE UTF-8 export exposure and command/script decoding remain explicit later integration questions. No claim is made that a guessed ASCII fold exactly matches the selected CLI dependency on every input.

## Mechanical behavior

1. Create an empty output and first insert `b"current_cr3" -> curr_cr3`.
2. Consume module inputs once, in the order supplied. For each, insert the exact copied module name and base, then consume all its exports in their supplied order and insert a key formed by exact module bytes, one `b'!'`, and exact export bytes.
3. Every insertion is **first-wins** (`emplace` semantics). An occupied key keeps its previous value, but does not skip the rest of that module's exports. Reserved-name modules, repeated module/export inputs and delimiter-induced collisions follow the same rule.
4. Do not sort or choose a separate winner. Ordered inputs give deterministic first-seen precedence; unordered maps give no fixed cross-entry order in either language. Comparing the same unordered container twice is not an independent precedence oracle.
5. Keep empty, zero, `u64::MAX`, mixed-case, arbitrary UTF-8, non-UTF-8 and NUL-bearing inputs unchanged. Do not strip terminators, escape delimiters, add module bases, parse forwarders or case-fold. The output owns independent key allocations. All code is safe Rust using standard collections; no OS, filesystem, logging, TLS or `unsafe` seam is needed.

## Locked finite witness matrix

Implement these seven in-module test names. All expected maps/values must be independent literal expectations, not output from a second copy of the production transform. Small arrays/slices/Vecs and a non-colliding HashMap caller shape suffice; no test harness framework or scratch binary.

1. `empty_modules_emits_only_current_cr3`: empty modules with zero and a distinct nonzero CR3; exact singleton map in each case.
2. `multiple_modules_and_exports_exact_entries`: one module without exports and another with multiple exports; exact complete map and absent bare/unrelated export keys.
3. `zero_and_u64_max_addresses_preserved_verbatim`: both extremes across CR3, module bases and export addresses, with complete expected values, proving no filtering or arithmetic.
4. `first_wins_duplicates_across_reserved_module_and_export_keys`: reserved-name collision, repeated module bases, repeated exports and a new export from a repeated module. Check distinct conflicting values; reserved key wins while that module's exports still appear.
5. `cross_entry_delimiter_collision_is_order_sensitive`: module/export versus module-name collision and two different module/export concatenations producing the same key, in both explicit input orders with different expected winners. Compare complete expected maps; never rely on random map iteration.
6. `case_sensitivity_non_ascii_embedded_nul_and_empty_names`: case-distinct reserved/module/export names, Unicode names, embedded NULs, empty module/export names and delimiters; invalid UTF-8 module and export bytes remain distinct from empty and replacement-character keys. Assert exact bytes and complete map membership without lossy conversion.
7. `independent_owned_keys_and_hashmap_caller_shape`: construct from mutable owned temporary name buffers, then mutate and drop those buffers before asserting returned keys; also adapt nested HashMaps through iterators with non-colliding inputs and exact expected output. Keep backing scopes honest; no artificial unsafe mutation through active borrows.

These are source requirements, not an executed inventory. Preserve them after first delivery; no ignored tests or `cfg(not(miri))` exclusions. No runtime output or hardware behavior is part of this pure leaf's claim.

## Collection and command limits

- Before writing, record that the target is absent and freeze the assigned primary sources, current specifications, manifests/roots and direct dependencies as raw bytes and SHA-256. Do not fabricate an empty prior file as though it existed.
- Write only the assigned new leaf and evidence directory. Preserve final raw source and a complete new-file diff, with exact names and scope metadata. Keep failed command attempts intact.
- Only scoped stable `rustfmt --edition 2024` apply/check on the new leaf is admitted, plus formatter version and read-only git diff/status metadata. Record each command separately: absolute executable, arguments, cwd, parent/effective relevant environment, real exit, raw UTF-8 stdout/stderr bytes and hashes. No Cargo, rustc, build, test listing, native/Miri, probes, controls, imports or project-helper/scratch execution.
- A formatter exit is not compilation or test evidence. The new leaf stays unregistered; existing registered 51 usermode names and 55 unregistered NT names do not include its seven new source names. Only collected implementation may move the two alias reference rows to `ported`; two fresh isolated reviews are required for `reviewed`, and separately admitted execution for `tested`.
