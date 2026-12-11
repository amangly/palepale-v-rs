# A4 byte-parser handoff — documentation reconciliation

## Current state

The [signed §5 #50 contract](<PORT_INTERFACE_A4_BRIDGE_PROTOCOL.md>) resolves D1–D4: public owned byte carriers and supplied-reader results; explicit wrapping public metadata and bounded saturation witnesses; mechanical scalar UTF-8 validation; and16 locked source-test specifications. This is an independent generic parser leaf, with no command execution or CLI/native integration.

**Parser implementation delivered; direct porting replaces new A/B pairs.** The [current source](<../crates/usermode/src/cmd/bridge_protocol.rs>) is50336 bytes/1430LF, SHA256 `320a7b9129963749bc29fe00f74a1d4bf1a2a1f3ecf32ed072d9a3b7e96d83bf`, with all16 locked tests. The [collection](<../target/coordinator-parser-collection-r8-01/result.json>) rechecks19 read-only inputs,27 retained worker artifacts, exact new-file diff reconstruction and seven command outcomes. Only the parser row becomes `ported`:141 =22 tested +46 reviewed +19 ported +54 pending. No compilation/runtime credit follows. The original [handoff](<../target/coordinator-bridge-handoff-r7-01/handoff.md>) and [packet](<../target/coordinator-bridge-handoff-r7-01/packet.json>) retain their historical prepared/not-dispatched state rather than being rewritten.

The round7 task-board creation attempt returned exactly `Error: Team task limit 256 reached`. Its historical [receipt](<../target/coordinator-bridge-reconcile-r7-01/task-board-capacity.json>) remains intact and records no task ID or provider dispatch for that attempt.

**Round8 queue recovery:** installed DSH0.2.2-rc.5 [authority](<../target/coordinator-task-capacity-r8-01/installed-authority.md>) establishes that only non-deleted tasks consume the limit and that deletion retains a readable history tombstone. The completed read-only coordinator task-250 was [archived at revision20](<../target/coordinator-task-capacity-r8-01/task-250-before.json>) before its dependency-checked retirement; [revision21 readback](<../target/coordinator-task-capacity-r8-01/task-250-after.json>) preserves its subject, description, owner and evidence references. No pending obligation or source file was removed, and no historical task was repurposed.

The released slot initially held [task-257 revision1](<../target/coordinator-task-capacity-r8-01/task-257-created.json>), pending/unowned. `parser-port257-r8` subsequently delivered the standalone parser. After the [direct-user workflow change](<PORT_DIRECT_WORKFLOW_R8.md>), the same task advanced to [§5 #51 parser-only library registration](<PORT_INTERFACE_A4_BRIDGE_REGISTRATION.md>) with a20-input freeze. Its single `parser-register257-r8` attempt failed without a closing message. The [post-failure check](<../target/coordinator-parser-registration-r8-01/post-failure.json>) finds every frozen input unchanged and both the new command parent and worker evidence directory absent; cause remains unknown. Task-257 revision7 queued that incomplete stage. A later direct `spawn subagents` request admitted a distinct attempt: [twenty inputs were revalidated](<../target/coordinator-parser-registration-r8-02/dispatch-validation.json>) before starting independent worker `parser-wire257-r8`. Its [dispatch record](<../target/coordinator-parser-registration-r8-02/started.json>) preserves the non-continuable-agent board-assignment failure; the lead therefore retains board ownership while the worker alone edits the delegated source. The independent worker has now delivered both exact source edits. The [collection](<../target/coordinator-parser-registration-collection-r8-01/result.json>) verifies a13-byte library insertion, the sole parser parent declaration, unchanged19 read-only inputs/all20 frozen copies, preserved16 tests and four retained Git command outcomes (0/1/1/0). The parser remains `ported`, with no compiler/runtime credit. No fallback model or automatic quota retry was used. The board's256 limit and historical evidence remain intact.

## Metadata changes completed in round7

The [round4 before-image](<../target/coordinator-bridge-decision-r4-01/before.json>) freezes26 inputs. The [round7 entry record](<../target/coordinator-bridge-reconcile-r7-01/entry.json>) found only four intended changed inputs; the ledger contained just the first of nine corrections. The earlier identical-old/new lifetime edit was an argument error and changed no bytes.

The [applied ledger receipt](<../target/coordinator-bridge-reconcile-r7-01/ledger-application.json>) now verifies exactly:

- Nine reference physical-line counts corrected against unchanged reference hashes.
- Two new mappings appended as **pending**: the170-line protocol and64-line diagnostics header. The latter is only an inventory mapping, not implementation admission.
- Existing139 rows retain every status and target. The total is now **141 =22 tested +46 reviewed +18 ported +55 pending**.
- Three ownership/API rows appended to the [lifetime table](<LIFETIMES.tsv#L82-L84>), preserving its prior80 data rows.

At the round7 checkpoint, no source or existing test was edited. The historical [round2 inventory](<PORT_TEST_INVENTORY_R2.md>) describes135 declarations:51 target candidates plus84 disconnected. The round8 delivery adds16 disconnected parser tests, producing151 declarations =51 target candidates +100 disconnected. The earlier19 source files are hash-identical. The completed parser-only registration subsequently moves those16 into the target-candidate category: current151 =67 target candidates +84 disconnected. This is source-text reachability only.

## Historical round7 metadata review-packet refresh

The parser decision deliberately changed four current frozen documents: [PORTING](<PORTING.md>), [TESTING](<TESTING.md>), [LIFETIMES](<LIFETIMES.tsv>) and [FILE_MAP](<FILE_MAP.tsv>). Earlier live-hash assumptions therefore do not describe the current documentation baseline. Their32 historical copies and61 A/B member occurrences remain intact; the [refresh receipt](<../target/coordinator-bridge-reconcile-r7-01/current-freeze.json>) explicitly records the old/current identities.

New [reviewer A packet](<../target/coordinator-kernel-metadata-review-r7-01/packet-A.json>) has30 inputs and [reviewer B packet](<../target/coordinator-kernel-metadata-review-r7-01/packet-B.json>) has31. Only B receives its relevant TESTING projection. Three changed shared normative inputs plus the changed B-only projection account for seven changed packet occurrences. The source, source diffs, §5 #49 contract and dependencies are unchanged. Coordinator status/dispatch/failure records are not reviewer inputs.

At that checkpoint neither reviewer had launched. Round8 subsequently ran both on the configured Gemini-high route and collected scoped PASS/PASS: A reports complete changed source/deltas and3 hash-only PE siblings (no inferred full member-read count); B reports31 full reads. The [updated review record](<PORT_REVIEW_A4_KERNEL_METADATA.md>) preserves those limitations and exact historical inputs. Task-256's report-collection obligation is complete, while full kernel rows remain pending under the signed subset boundary.

## Remaining gates

1. Parser implementation and source-only registration are collected; task-257's bounded source scope is complete. The first failed attempt and second successful worker delivery remain separate, and the lead made no source edits.
2. Keep all16 parser tests and older source/tests intact. Further work follows direct subagent porting, without new A/B pairs or selection checkpoints.
3. Compilation/runtime validation remains separately unadmitted. Registration, formatting and source inventories are not executed-test evidence; command-engine/CLI/native integration remains pending. Overall port completion is not claimed.
