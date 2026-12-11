# A4 pure command data — round9 delivery handoff

## Completed bounded work

Two direct implementation workers used explicitly selected `antigravity/gemini-4-neon`, high. The [dispatch](<../target/coordinator-command-data-r9-01/dispatch.json>) records the tool arguments and disjoint ownership; it is not independent model-execution telemetry. No new A/B reviewer pair was started. The lead collected results and documentation, without editing source.

| Delivery | Result | Coverage |
|---|---|---|
| [Alias registration](<../crates/usermode/src/cmd/mod.rs#L7-L8>) | Parent385 bytes, SHA256 `6e1beed0f59cfbe978670c6da19d9540b507f57efd9d86da7f3e295573a6801c` | Only ordinary alias declaration plus accurate module comment; parser declaration preserved. |
| [Response-byte formatter](<../crates/usermode/src/cmd/bridge_output.rs>) | New19867-byte/603-line leaf, SHA256 `75c69975d0da22380fdebabb5f9909ff057ed069eef47fb116276de8ae333e7b` | Three pure functions for begin/end/error bytes; nine tests authored; remains unregistered. |

The [alias leaf](<../crates/usermode/src/cmd/alias.rs>), [parser](<../crates/usermode/src/cmd/bridge_protocol.rs>) and [library root](<../crates/usermode/src/lib.rs>) retain their exact pre-dispatch identities. All seven alias tests and sixteen parser tests remain unchanged. The formatter borrows the existing Request/constant, preserves first-NUL byte prefixes and stored metadata, returns owned output and never interprets or executes command content. None-error behavior and the lack of stdio/flush parity are explicit in [§5 #53's contract](<PORT_INTERFACE_A4_BRIDGE_OUTPUT.md>).

## Independent collection

[Collection result](<../target/coordinator-command-data-collection-r9-01/result.json>):167165 bytes, SHA256 `b511713a174445953b87156b0cf837e24f4ba7446da8f14da4b43a689974d041`.

- Alias:18 immutable live inputs and19 coordinator raw copies unchanged.
- Formatter:17 immutable live inputs and18 coordinator raw copies unchanged; the parent differs only by the independently delivered alias registration and matches its collected identity.
- Both complete diffs reconstruct exact before/after source, including the formatter's empty baseline and603 added lines.
- All41 worker artifacts are preserved with independent hashes:10 alias artifacts and31 formatter artifacts.
- Six retained Git command records are checked against UTF-8 stream sizes/hashes: each worker's status/diff/status exits0/1/0. Diff1 means an expected difference. Git LF-to-CRLF warnings are preserved. Commands were not rerun; this is not independent observation of their parent process environment.
- All prior usermode source identities recorded by the parser-registration collection remain unchanged. All151 previous test names remain, with9 formatter additions.

The coordinator read all8 parent lines, all603 formatter lines and the relevant reference printf call sites. This is integration collection under the direct workflow, not a formal isolated review, a compiler result or an executed test pass.

## Current inventory and ledger

**160 source test declarations =74 target candidates +86 disconnected.** Alias registration moves7 old declarations into the candidate category; the unregistered formatter adds9 disconnected declarations. This is static source inventory only, including conditional candidates. No formatter, Cargo/rustc/build/test-list/native/Miri/clippy/probe/helper/scratch execution occurred.

The [file map](<FILE_MAP.tsv>) stays **141 rows =22 tested +46 reviewed +19 ported +54 pending**. Existing alias historical reviews are retained; parser stays `ported`. The new formatter is a delivered `ported` partial slice, not a separate completed C++ file. Both full command-engine rows stay pending. No native integration or full-project completion is claimed.

## Task and history preservation

Task-257 is complete for parser source/registration only. Its failed first registration attempt and subsequent successful requested worker remain separate historical evidence.

The already-completed report-collection task-256 revision68 was [archived](<../target/coordinator-command-data-r9-01/task-256-before.json>) before dependency-checked retirement to revision69. Its [tombstone](<../target/coordinator-command-data-r9-01/task-256-after.json>) and [capacity record](<../target/coordinator-command-data-r9-01/capacity.json>) preserve the prior fields and evidence. No pending task or source file was deleted and the256 limit was not raised. New task-258 covers these two bounded round9 deliveries; no old task ID was repurposed.

The [documentation baseline](<../target/coordinator-command-data-docs-r9-01/before.json>) was taken after worker collection and before status reconciliation. Historical worker input copies remain unchanged even when current documentation advances.

## Next bounded continuation

The formatter is ready for a separately signed, parent-only registration slice that preserves its exact source and all9 tests. It is not yet declared in the command parent. Keep all other source, manifests, roots and tests frozen; no command runner, CLI, native transport or execution window follows from registration. Continue direct subagent implementation, not A/B scheduling or a choice checkpoint. The larger persisted port objective remains active and incomplete.
