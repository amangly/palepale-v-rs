# Wave A3 — UEFI status and object foundations

## Implementation 149 (2026-12-08)

Route: `antigravity/gemini-4-neon`, reasoning `high`; implementer `a3-status-port149`. This dependency-independent pure-value slice ran alongside A2 hide reviews. Only the three new files below were written. The coordinator read the API and actual library/module wiring and matched raw hashes.

| File | Bytes | SHA-256 |
|---|---:|---|
| [library root](<../crates/uefi-boot/src/lib.rs>) | 171 | `5df17254b206ff30d9bbbb2eb7d8f23a1d224c2b9c1898c0d9f2dee5a4b58a1a` |
| [EFI module](<../crates/uefi-boot/src/efi/mod.rs>) | 132 | `8241defa25a6b33a0422996b3c941ad993d15e4741cf745e29277798c48d6563` |
| [status](<../crates/uefi-boot/src/efi/status.rs>) | 14450 | `0bf721b15f99c3cfcd87a9da64405a429f599255ec44b3392b021e2d16f3ea00` |

The reference status wrapper preserves native `EFI_STATUS`/`usize`, raw construction/access, success default, copy/equality and all six named constants. Explicit `is_ok` preserves C++ `!EFI_ERROR` truth, including non-error warnings; `is_error` uses the native signed high-bit test. The implementation cites the reference's vendored EDK2 `UefiBaseType.h`, `Base.h` and X64 `ProcessorBind.h` for status encoding. Source has compile-time layout/offset/constant witnesses and six bounded tests:

- `layout_matches_native_efi_status`
- `named_constants_match_independent_literal_goldens`
- `zero_and_non_error_warnings_are_truthy`
- `high_bit_unknown_errors_and_mixed_payloads`
- `default_equality_copy_and_raw_roundtrip`
- `const_api_witnesses`

Scoped rustfmt and check were reported as exit 0. No compiler, package resolution, native tests, Miri, scratch or firmware execution occurred. The [binary entry](<../crates/uefi-boot/src/main.rs>) (510 bytes, `04d2f63786b25c4282977d7f03e9cf81daeeac96316d099d96c4d0290891806d`), [crate manifest](<../crates/uefi-boot/Cargo.toml>) (262 bytes, `db5204ba37db07ca1a2329e22717e835aee1a492e569c3614a992210127b6fc3`), [workspace manifest](<../Cargo.toml>) (1264 bytes, `f34db5429a87cd690652fad3e966107796f2bdb3872a79125a2a34d20eced599`) and [lockfile](<../Cargo.lock>) (4388 bytes, `e8b500bbc444f3c6e422af97418c2813e71bd7e49c5fa3d4ddf6696742678194`) stayed unchanged.

## Isolated review gates 150/151

Fresh `a3-status-review150` and `a3-status-review151`, both on `antigravity/gemini-4-neon` with high reasoning, independently returned **PASS: 0 Critical / 0 High / 0 Medium / 0 Low**. They received only source/reference/primary constant definitions, rules/specifications and bounded configuration, without implementation rationale, chat history or prior review records. All seven frozen input identities matched before and after each review. Reviewer A verified primary EDK2 type/constant authority, exact reference truth and value semantics, layout witnesses and actual auto-discovered no_std library reachability. Reviewer B independently checked all six tests, literal constant goldens and pairwise inequalities, warning/error/native-width boundaries, mixed/unknown bits, raw/default/copy/conversion roundtrips and const APIs; no ignores, exclusions or locked-test weakening were found. Both were strictly read/hash-only.

At this source-only gate, exactly the status reference row advanced to `reviewed`, not `tested`; the EFI object-wrapper row was still `pending` because its module then contained only registration. No source findings require a fixer.

That source-review handoff established no host/UEFI compilation, test execution, Miri result, `uefi-raw 0.18` protocol integration or boot-entry/firmware behavior. Execution followed separately below.

## Focused verification 152

Executor `a3-status-run152` used `antigravity/gemini-4-neon`, high. The actual library compiled with `cargo test -p uefi-boot --lib --locked --no-run`; full native list/run and default `MIRIFLAGS`-unset Miri list/run each retained exactly the six names above and reported **6 passed, 0 failed, 0 ignored, 0 filtered out**. The installed `x86_64-unknown-uefi` target also passed `cargo check -p uefi-boot --lib --locked --target x86_64-unknown-uefi`. All commands exited zero with no reported compiler/Miri warnings or timeouts. Cargo outputs were isolated under the task evidence directory; no source, manifest, lockfile or configuration was edited.

The seven reviewed identities matched before execution. All 41 scoped raw inputs were identical before/after, including source, direct dependencies, workspace manifests/configuration/specifications and the bounded capture script. [Pre-inputs](<../target/a3-status-verification-20261208-173100-t152/pre_inputs.json>) and [post-inputs](<../target/a3-status-verification-20261208-173100-t152/post_inputs.json>) are each 5615 bytes / `7e79f36570e5ca94eca55b27d29086396c31bc89fa8e4357a3081926eb80ab7d`. [Summary](<../target/a3-status-verification-20261208-173100-t152/summary.json>) is 15914 bytes / `11dc6c3abe9e16551747b49446231238803814bcdc5c3e802c7d30cb1a4cdc39`. The coordinator rehashed these and read the [native results](<../target/a3-status-verification-20261208-173100-t152/logs/09_native_test_run.stdout.log>), [Miri results](<../target/a3-status-verification-20261208-173100-t152/logs/12_miri_default_run.stdout.log>) and [UEFI library check](<../target/a3-status-verification-20261208-173100-t152/logs/10_uefi_lib_check.stderr.log>).

The one status reference row now advances to `tested`. This is pure-library/host-test evidence only: no binary `efi_main`, linked EFI image, protocol ABI interaction, BootServices call, firmware boot, final-link PE/stack inspection or hardware proof. Future module changes require their own scoped review and verification; task 152 remains bound to the exact input versions above.

## Object-wrapper implementation 155 and isolated reviews 159/160

The same configured Gemini-high route completed the non-owning wrapper in the real [EFI module](<../crates/uefi-boot/src/efi/mod.rs>). Its final identity is **19532 bytes / 527 LF / `25399a67f3462fff589f6dabd7f3c7670acf2f0f1a0fb3bc9cdf6e752916213e`**; the 132-byte registration-only version is retained in the [before snapshot](<../target/a3-object-port-t155/mod.rs.before>). [Source diff](<../target/a3-object-port-t155/mod.rs.diff>) is 20573 bytes / `190ef915cde8a5807475caf5b0ee88fbffcabba45ae040c0a5193d00c64bcb87`.

`Handle = *mut c_void`, transparent `ObjWrap<T>` and `HandleObj` preserve nullable raw storage, native access, non-owning shallow Copy/Clone and pointer equality without imposing pointee Copy bounds. Explicit `take`/`take_from` clear the source to model C++ moves; there is no owning Drop, dereference API, or manual Send/Sync. The two-mutable-reference self-alias case is excluded by Rust borrowing; `wrap = wrap.take()` expresses the self-transfer value result. Compile-time pointer layout/offset/null witnesses and eight tests cover literal layout, null/default/raw construction, live aligned pointer identity/provenance, copies, opaque non-Copy pointees, transfer/overwrite/empty edges, non-owning drop and const APIs. The six existing status tests and status registration remain unchanged.

Primary authorities were read independently: [obj.hpp](<../../hyper-reV/uefi-boot/src/efi/obj.hpp>) is 863 bytes / `3cf346c2cd763d1d0d03f19d8e7e2bd9503451699adbc8647642e5b809a5855d`; [UefiBaseType.h](<../../hyper-reV/vendor/visual-uefi/edk2/MdePkg/Include/Uefi/UefiBaseType.h#L37>) is 8818 bytes / `d288808ab53dcc087866fe4635857b6eb12ee828fef4ee0c0abbd955953ccb7a` and declares `EFI_HANDLE` as `VOID *`; [Base.h](<../../hyper-reV/vendor/visual-uefi/edk2/MdePkg/Include/Base.h#L336>) is 41320 bytes / `270ba90eb86c3a9593e88f61ec3c5f6dbf5158a2629a583cd5a867ae9273ce16` and defines `VOID` as `void`. These are raw file identities, not prose-transcribed alternatives.

Fresh isolated reviews **159 and 160 both passed with 0 Critical / 0 High / 0 Medium / 0 Low**. They saw source/diff, primary references, rules and bounded dependencies (Reviewer B additionally the relevant testing requirements), not implementer rationale or previous reviews. Reviewer A checked complete object semantics/type/layout/ownership and wiring; B independently audited every added witness, pointer provenance and locked status-test retention. Optional extra witnesses were not classified as defects. The coordinator read all 527 source lines and independently checked the frozen hashes. Those static verdicts alone did not establish compilation or execution.

## Object/status verification 162 — PASS

Executor `a3-status-run152` ran the reviewed [bounded runner](<../target/a3-object-verification-20261208-175800-t162/run_t162.py>) once (17854 bytes / `d3dba93632809ed07b0fff3f4ba93a23ab3c22b7c4a2f8db2bc1a6fe5149a4f7`), with its own Cargo target directory. All **13 steps exited zero**, with zero compiler/Miri warnings, timeouts or remaining background jobs. Native compilation, exact native list/unfiltered serial run and default `MIRIFLAGS`-unset Miri list/unfiltered serial run each retained all **14 names (six status + eight object)**: **14 passed, 0 failed, 0 ignored, 0 filtered out**. The installed UEFI target passed `cargo check -p uefi-boot --lib --locked --target x86_64-unknown-uefi`.

All seven reviewed source/config identities matched before execution, and all **41 raw inputs were identical before/after**. [Summary](<../target/a3-object-verification-20261208-175800-t162/summary.json>) is 17194 bytes / `b276c4343eaeaa5cc5e059b6923db58c48b2a7f5f169fb9ce88be14a4258c4f7`; [pre-inputs](<../target/a3-object-verification-20261208-175800-t162/pre_inputs.json>) and [post-inputs](<../target/a3-object-verification-20261208-175800-t162/post_inputs.json>) are each 5617 bytes / `ec7b43c73ab2e53d09736f8d7ee23b132a3fc0ab33e3b8089a4e16f1fc3c2115`. The coordinator read the [native results](<../target/a3-object-verification-20261208-175800-t162/logs/09_native_test_run.stdout.log>) and [default Miri results](<../target/a3-object-verification-20261208-175800-t162/logs/12_miri_default_run.stdout.log>), checked exact matching names/counts and all 13 command outcomes, and independently verified every [artifact digest](<../target/a3-object-verification-20261208-175800-t162/artifact_hashes.json>).

The object reference row advances to `tested`; status remains `tested`. This evidence is scoped to the exact library inputs captured by 162: no UEFI binary/entry/protocol/BootServices/firmware execution, PE/final-link/stack proof, or Tier 4/5 claim. Subsequent CPU-helper source work has its own review and execution gates and does not retroactively change this completed record.
