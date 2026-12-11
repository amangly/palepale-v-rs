# A4 kernel-module consumer — coordinator boundary planning

**Historical planning only, superseded by the [signed §5 #45 interface](<PORT_INTERFACE_A4_KERNEL.md>).** This draft records alternatives and source observations before that decision; it grants no source or execution authority. The allocator handoff was collected separately.

## Preserved inputs

The [16-input planning snapshot](<../target/coordinator-kernel-interface-r11-01/snapshot.json>) is **7847 B**, SHA-256 `8dab3e4a6994cccb57970233d70e0cfeee8e3dca3674d0814bcf735de185aefb`. It preserves complete consumer/query/privilege sources, roots, manifest, normative rules and four primary C++ files. The [current consumer](<../crates/usermode/src/nt/kernel_module.rs>) remains **17835 B**, `1d6630743c2419652158c48a5e06de700328ff41e3383f7743259c36278c7d92`; its two [ledger rows](<FILE_MAP.tsv#L125-L126>) remain pending.

Four source tests are locked, unregistered and unexecuted in this work: `raw_kernel_module_abi_layout`, `parse_synthetic_modules_snapshot`, `logical_byte_len_303_truncates_viable_304_byte_record_with_positive_control`, and `query_to_kernel_modules_pipeline_respects_logical_303_vs_304_length`. All names, assertions and viable 303/304 controls must survive any later assignment. No lead source implementation is included here.

## Source-observed boundaries requiring a signed decision

| Boundary | Primary / current observation | Decision still needed |
|---|---|---|
| Byte identity | [C++ views](<../../hyper-reV/usermode/src/nt/kernel_module.hpp#L8-L18>) use `std::string_view`; [Rust fields](<../crates/usermode/src/nt/kernel_module.rs#L53-L86>) are `&str` and silently map invalid UTF-8 to empty | Preserve reference name/path bytes without silently redefining byte identity as UTF-8. Choose a minimal explicit API adaptation while preserving all existing textual assertions; do not invent a generic text framework. |
| Independent name origin | [C++ conversion](<../../hyper-reV/usermode/src/nt/kernel_module.cpp#L20-L30>) starts the name at the supplied offset independently of the path's first NUL; current Rust clamps that offset to the first NUL | Define bounded name-offset/termination behavior for all 256 bytes, including a valid name after an earlier NUL, offset 255/256/65535 and absent terminators. Do not describe a clamp as exact reference parity. |
| Snapshot extent | [C++ count/end](<../../hyper-reV/usermode/src/nt/kernel_module.cpp#L59-L99>) trusts the count; [Rust parser](<../crates/usermode/src/nt/kernel_module.rs#L129-L159>) caps complete records by logical bytes | Preserve the signed query owner's logical length and existing 303/304 assertions; explicitly authorize malformed/truncated-header/count behavior rather than importing C++ overreads. |
| Empty vs usable records | [C++ truthiness](<../../hyper-reV/usermode/src/nt/kernel_module.hpp#L30-L33>) means nonempty backing; current tests intentionally distinguish nonempty short payload from zero complete records | Keep these meanings distinct. A new validation status must not silently change `is_empty`, `count`, lookup or the existing controls. |
| Privilege lifetime | [C++ construction](<../../hyper-reV/usermode/src/nt/kernel_module.cpp#L49-L57>) acquires debug privilege, skips the query on failure and restores after the query; Rust snapshot has the same intended sequencing | Witness the actual public constructor with the existing leaf seams, exact events and successful/failed/panicking query paths. Avoid a parallel mock-only constructor or a new general transport framework. |
| Downstream use | [Kernel cache](<../../hyper-reV/usermode/src/sys/kernel.cpp#L24-L73>) copies names into `std::string` keys; [diagnostics](<../../hyper-reV/usermode/src/sys/diagnose.hpp#L36-L51>) formats and compares names | Any byte-preserving decision must state these future consumers' ownership/formatting obligations. No system/cache/diagnostic caller port is granted by this draft. |

## Finite review expectations for a later assignment

- Complete x64 ABI sizes, alignment and offsets, including the whole one-entry header; address fields remain observed values, never dereferenced kernel memory.
- Declared counts versus logical extent, bounded iteration and repeated `None`, out-of-range lookup, first duplicate match, case-sensitive identity, base-zero validity and empty owner distinctions.
- Independent path/name parsing and arbitrary byte cases with viable positive controls. Checked bounds must reject without depending on invalid pointers, uninitialized storage or an unrelated UTF-8 failure.
- Existing query/privilege tests and roots remain outside the consumer's write scope; use their stable internal test transports rather than altering siblings to hide failures.
- Freeze raw before/after/diff, preserve formatter commands/logs/exits, obtain two fresh isolated reviews, and keep source/model/native/Miri/real-OS evidence distinct.

Publishing a final interface requires a coordinator §5 decision and aligned lifetime/testing rules. No pending choice above is authorization for an implementer to guess a contract. No build or runtime claim follows from this planning snapshot.
