# A4 byte-parser library registration — signed source-only integration

**Coordinator-signed PORTING §5 #51.** This is the next direct implementation stage of task-257 under the [current user directive](<PORT_DIRECT_WORKFLOW_R8.md>). It supersedes only the earlier independent-leaf restriction on module registration in [§5 #50's contract](<PORT_INTERFACE_A4_BRIDGE_PROTOCOL.md#L9>); all parser semantics and sixteen locked tests remain unchanged.

## Exact writable scope

1. In the existing [library root](<../crates/usermode/src/lib.rs>), add exactly one ordinary `pub mod cmd;` declaration after `pub mod arch;`, preserving every existing byte around that insertion.
2. Create `crates/usermode/src/cmd/mod.rs` containing a short module-level explanation of its supplied-stream-parser-only scope and exactly `pub mod bridge_protocol;`. No other items or declarations.
3. Create only a new worker evidence directory named in its dispatch. No source scripts, manifests, dependencies, tests, entrypoints, attributes or feature/cfg changes.

The existing [parser source](<../crates/usermode/src/cmd/bridge_protocol.rs>) remains exactly50336 bytes / SHA256 `320a7b9129963749bc29fe00f74a1d4bf1a2a1f3ecf32ed072d9a3b7e96d83bf`. Do not modify it or its16 tests. Do not register alias, sys, diagnostics, command execution, transport or native initialization. The existing binary root stays byte-identical. No dummy command runner, placeholder function, runtime call, I/O owner or global is added.

## Evidence and execution

The subagent owns both source edits. Freeze both roots, parser, manifests, reference header and current norms before editing; retain the exact old library bytes and an explicit absent-new-file observation. Preserve complete diffs, final bytes and post-input hashes. Verify the source graph text `lib -> cmd -> bridge_protocol` and the unchanged16 test declarations; label these static reachability candidates only.

No builds, Cargo, rustc, Miri, native test execution, test listing, clippy, probes, helper/scratch execution or formatter is admitted in this stage. In particular, do not run a recursive formatter on the library root. A dispatch may allow only read-only Git status and no-index diff for evidence, retaining exact UTF-8 outputs and exits. Expected diff exit1 is not a test failure or success.

No new A/B pair is scheduled. Source-only registration leaves the parser row at `ported`; it gives no completion credit to the still-pending command-engine row or native integration. Inventory after exact registration is151 source test declarations:67 target candidates (previous51 plus16 parser tests) and84 disconnected. This is a static inventory, not a compiler-discovered or executed count.
