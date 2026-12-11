# A4 pure alias library registration — signed source-only integration

**Coordinator-signed PORTING §5 #52.** Continue direct subagent implementation under the [current directive](<PORT_DIRECT_WORKFLOW_R8.md>). This lifts only #46's source-registration exclusion for the already-delivered in-memory alias map; no native producer or consumer is admitted.

## Exact source edit

Only [the command parent](<../crates/usermode/src/cmd/mod.rs>) is writable. Add an ordinary `pub mod alias;` immediately before the existing `pub mod bridge_protocol;`. Replace the old parser-only module comment with a short accurate description of the two pure data leaves and their excluded runtime integration. No other item, attribute, feature, reexport or module is added. Keep the existing parser declaration exactly.

Keep these source identities byte-for-byte:

- [Alias leaf](<../crates/usermode/src/cmd/alias.rs>):20447 bytes, SHA256 `ab427fbb8cf7369a3234f7e7c39f8c8272c410659543c5ae479ead1d37a01b01`, all seven tests.
- [Parser leaf](<../crates/usermode/src/cmd/bridge_protocol.rs>):50336 bytes, SHA256 `320a7b9129963749bc29fe00f74a1d4bf1a2a1f3ecf32ed072d9a3b7e96d83bf`, all sixteen tests.
- [Library root](<../crates/usermode/src/lib.rs>):196 bytes, SHA256 `5a083aae210db28a832af35277d74bbe25772b64fec94eeb67e0c21d574e27c7`.

The command parent baseline is356 bytes, SHA256 `dfaf53145e3c3f16414abe16c7b349c8e68390375e7c67af7258bf3f83e2885d`. Preserve exact before/after copies and a complete diff in a fresh assigned evidence directory. Docs, manifests, other source and every old test remain read-only. The parallel byte-output formatter has a disjoint new-file scope and must not be declared here.

## Evidence boundary

Check the static graph `lib -> cmd -> alias` and exactly seven unchanged alias test names. Registration alone changes the existing151-declaration inventory from67 candidate/84 disconnected to74 candidate/77 disconnected; any independently added unregistered tests must be counted separately. These are text-derived candidates, not compiler discovery or executed results.

No formatter, Cargo/rustc/build/test-list/native/Miri/clippy/probe/project-helper/scratch execution. Only explicitly dispatched read-only Git status and no-index diff commands may run, with exact command/cwd/exit/UTF-8 stream records. Metadata-only input copies and SHA256 checks are admitted. A parallel source file's creation is an explicitly recorded independent change, never a reason to ignore unexpected changes to frozen inputs.

Lead collects and updates documentation; the worker edits source. No A/B reviewers. Historical alias source reviews remain historical; registration confers no new `reviewed`/`tested` credit and the full command-engine rows stay pending.

## Delivered and collected — round9

`alias-wire258-r9` delivered exactly the parent-only edit:385 bytes/SHA256 `6e1beed0f59cfbe978670c6da19d9540b507f57efd9d86da7f3e295573a6801c`. The [coordinator collection](<../target/coordinator-command-data-collection-r9-01/result.json>) reconstructs the entire before/after diff, checks18 immutable live inputs and19 unchanged frozen copies, and preserves all seven alias/sixteen parser tests. The output worker's independent new file is separately collected and remains unregistered. Combined inventory is160 declarations =74 candidates +86 disconnected, with no compilation/runtime credit. The [handoff](<PORT_HANDOFF_A4_COMMAND_DATA_R9.md>) preserves both deliveries and their evidence.
