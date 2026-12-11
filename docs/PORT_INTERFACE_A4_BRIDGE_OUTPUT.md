# A4 bridge response bytes — signed pure formatting slice

**Coordinator-signed PORTING §5 #53.** Implement only the deterministic output bytes from [C++ error formatting](<../../hyper-reV/usermode/src/cmd/cmd.cpp#L526-L531>) and its [begin](<../../hyper-reV/usermode/src/cmd/cmd.cpp#L561>) / [end](<../../hyper-reV/usermode/src/cmd/cmd.cpp#L590>) markers. Returning owned bytes instead of writing printf output is an explicit staged adaptation, not stdio or command-loop parity. The full command-engine ledger rows remain pending.

## Source and API

Only new `crates/usermode/src/cmd/bridge_output.rs` and a fresh assigned evidence directory are writable. The new leaf remains **unregistered**. No parent/root/manifest/existing-test changes; no CLI, command interpretation/execution, native transport, syscall, global, unsafe code, filesystem/network/process access or I/O writer API. The parallel alias worker alone owns the parent.

Use the existing parser's `Request` and `MAX_COMMAND_LENGTH` through `super::bridge_protocol`. No duplicate request type/constants or parser import via a test-only path. Public surface consists of exactly:

```rust
pub fn format_begin(id: &[u8]) -> Vec<u8>;
pub fn format_end(id: &[u8], status: i32) -> Vec<u8>;
pub fn format_error(request: &super::bridge_protocol::Request) -> Option<Vec<u8>>;
```

These are interface declarations, not function bodies. Ordinary Rust ownership, no external ABI. Private small byte-formatting helpers are permitted; no generic formatter/dispatcher framework.

## Exact semantics

1. Begin is the ASCII prefix `@hyperrev:begin:`, the ID's bytes up to but excluding its first NUL (or all bytes), then one LF.
2. End is `@hyperrev:end:`, the same C-string ID prefix, `:`, signed base10 i32 status without plus sign/zero padding, then one LF. Include `i32::MIN` without negating it in i32.
3. Error: when `request.error` is None, return None and no bytes. This is an explicit defined Rust outcome for the C++ helper's otherwise-invalid null `%s` argument, not a reference guarantee. Some empty text is distinct and emits an error frame.
4. For Some text emit `@hyperrev:error:` + its UTF-8 bytes up to first NUL + ` size=` + unsigned base10 `request.size`. Emit ` command_size=` + unsigned base10 `request.command_size` **if and only if** `has_separator` is true, including when command_size is0. Always finish ` max_command=16384\n`, using the actual shared constant.
5. Stored metadata is authoritative. Do not derive sizes from ID/command, validate, normalize, trim, escape, clamp, or sanitize supplied bytes. Non-UTF8 ID bytes, embedded CR/LF and delimiters before NUL remain verbatim. This function does not itself establish that an ID came from validation.
6. Request/id input is borrowed only during the call; every returned frame owns its bytes. No input mutation, retained borrow, stdout/stderr write, stream flush, subprocess, callback or interpretation of command content. Allocation/panic behavior is ordinary Rust, not a promised C++ noexcept equivalence. Stdio text-mode newline conversion and flush ordering are deliberately outside this byte-only slice.

## Locked finite tests

Exactly nine in-file `#[test]` functions, using independent complete literal byte oracles and local initialized data. No OS effects or helpers that duplicate the production formatting algorithm.

| Name | Required coverage |
|---|---|
| `begin_marker_exact_ascii_and_empty` | Complete begin bytes for a normal mixed-case ID, empty ID and64-byte valid ID. Exactly one appended LF; no extra spaces or CR. |
| `id_cstring_prefix_preserves_raw_bytes` | Both begin and end: NUL at start/middle/end; invalid UTF-8, CR/LF, colon and spaces before NUL preserved; bytes after NUL omitted. No UTF-8 replacement or implicit validation. |
| `end_marker_signed_decimal_boundaries` | Complete end frames for0,1,64,-1,i32::MIN,i32::MAX with exact signed decimal spellings and LF. |
| `error_without_separator_omits_command_size` | False separator omits command_size even when nonzero/MAX; size0 and a nonzero value; whole independent frame bytes. |
| `error_with_separator_formats_zero_and_max_sizes` | True separator emits command_size0 and MAX; exact Windows-x64 decimal size/MAX text `18446744073709551615`, no sign or truncation. Keep allocations small. |
| `error_none_and_empty_text_are_distinct` | None -> None for default and non-default metadata; Some("") emits a complete frame, not None. |
| `error_text_cstring_prefix_and_unused_fields` | Error Unicode bytes and embedded NUL prefix behavior; fabricated ID/command bytes do not appear or change sizes, even when inconsistent with stored counts. Assert Request unchanged. |
| `all_parser_error_literals_keep_exact_frames` | Use supplied `Line` values and real `parse_request` to reach all six existing error classes, then compare complete independent literal frames. Inputs are tiny, except numeric metadata can select the byte-limit branch; no dispatch/execution. |
| `frames_own_bytes_and_leave_inputs_unchanged` | Retain outputs after source ID/request mutation and destruction; independent calls own independent vectors; mutate one returned frame without changing another. |

The selected target is Windows x64 (usize64); do not imply a portable32-bit oracle. Preserve the existing151 source declarations and all names. A delivered unregistered leaf adds9 disconnected source tests only. With independently completed alias registration the combined inventory would be160 declarations:74 target candidates and86 disconnected. Neither delivery is compilation.

## Process and evidence

Direct implementation, no new A/B pair. Freeze current norms, primary reference, parser, roots and manifests before editing. Retain explicit absent-file observation, raw final source, complete empty-baseline/new-file diff, immutable input hashes and all nine test names. Parent changes are permitted solely to the concurrently assigned alias worker; record them as an independent expected dependency change, never your edit. The formatter may not depend on that alias change.

No formatter, Cargo/rustc/build/native/Miri/test-list/clippy/probe/helper/scratch execution. Metadata-only copying/hashing/JSON and explicitly dispatched read-only Git status/no-index diff are allowed, with real command/cwd/exit/UTF-8 records. Keep warnings, failures and scope limitations. A formatter helper delivery gives no full-file ledger promotion, runtime evidence or stdio integration credit.

## Delivered and collected — round9

`bridge-output258-r9` delivered the [unregistered source](<../crates/usermode/src/cmd/bridge_output.rs>):19867 bytes/603LF, SHA256 `75c69975d0da22380fdebabb5f9909ff057ed069eef47fb116276de8ae333e7b`, with the exact three public functions and all nine named tests. The [coordinator collection](<../target/coordinator-command-data-collection-r9-01/result.json>) reconstructs its complete603-line new-file diff, verifies17 immutable live inputs/all18 coordinator copies and records the expected independent alias-parent change. No existing source/test was changed by this worker. All nine tests remain disconnected; no compiler, formatter or runtime verification is claimed. Source delivery is a `ported` partial formatting slice, not completion of either full command-engine row.
