# hyper-v-rs — Bun-Style Split-Context Agent Workflow

This workflow operationalizes the 4-agent split-context loop from [Rewriting Bun in Rust](https://bun.com/blog/bun-in-rust) for `hyper-v-rs`.

---

## 1. The 4-Agent Loop & Convergence Gate

Every unit of work (1 crate slice, 1–5 tightly related files, or 1 compiler/test work-queue batch) executes this exact state machine:

```text
  [Work Queue Item]
          │
          ▼
  ┌───────────────────┐
  │ 1. Implementer    │  Sees: ref C++, AGENTS.md, PORTING.md, LIFETIMES.tsv,
  │    (writes code   │        FILE_MAP.tsv (read-only), TESTING.md, target crate
  │     + tests)      │  Output: edited/new Rust files (no reasoning shared onward)
  └─────────┬─────────┘
            │  (git diff / file contents ONLY)
      ┌─────┴─────┐
      ▼           ▼
┌───────────┐ ┌───────────┐
│2. Reviewer│ │3. Reviewer│  Fresh isolated contexts; NEVER see Implementer's thoughts;
│   A (ABI/ │ │  B (C++→  │  NEVER edit files; instructed to assume the port is buggy.
│  Hardware/│ │  Rust UB/ │  Both see AGENTS.md, PORTING.md, LIFETIMES.tsv;
│ Concurrency)│ Drift+Tests) Reviewer B also checks TESTING.md locked tests.
└─────┬─────┘ └─────┬─────┘
      └──────┬──────┘
             ▼
  ┌───────────────────┐
  │ 4. Fixer          │  Applies valid findings, adds regression tests, runs checks.
  │    (applies +     │  If systemic pattern found -> updates PORTING.md / AGENTS.md.
  │     updates docs) │  Cannot unilaterally dismiss findings or mark `reviewed`.
  └─────────┬─────────┘
            │
            ▼
  [Convergence Gate]
    - Any CRITICAL/HIGH finding fixed, OR any finding contested as false positive?
        YES -> Fresh isolated Re-Review of the fix diff (plus Coordinator sign-off
               on any contested dismissal) until 0 open CRITICAL/HIGH findings.
        NO  -> Coordinator updates `docs/FILE_MAP.tsv` (`reviewed` / `tested`)
               and commits explicit file paths only when the user requests a commit.
```

### Why Context Isolation Matters
If a reviewer reads the implementer's chain-of-thought ("I did X because Y seems fine"), the reviewer anchors to the same blind spots. By showing reviewers **only the diff + the reference C++ + the spec docs**, reviewers catch silent semantic drift, swapped bitfield orders, missing `volatile`, forgotten `CR0.WP` guards, weakened tests, and workaround comments.

---

## 2. Worktree, Parallelism & Ledger Protocol

1. **Non-overlapping ownership per parallel wave:**
   - During Phase A, parallel subagents must own **strictly disjoint write scopes**: separate crates/directories, or explicitly enumerated files recorded on the shared task board. The lead is orchestration-only: publish dependency interfaces, assign implementation/fixes to subagents, schedule isolated reviews and integration checks, and maintain documentation/ledger. Shared module roots/manifests have one explicitly assigned implementation owner; reserve their integration edit until related writers freeze. A worker failure leaves its source task queued rather than transferring implementation to the lead.
   - If the available delegation tool supports worktree isolation, overlapping writers must use separate worktrees and merge sequentially. Otherwise serialize overlapping scopes; default shared-directory delegation is not isolation. Format only owned files during implementation and serialize crate-wide formatting/builds after every required writer has frozen its source.
2. **Exclusive Coordinator ownership of `docs/FILE_MAP.tsv`:**
   - Parallel Implementers and Fixers MUST NOT edit `docs/FILE_MAP.tsv` (preventing concurrent write collisions).
   - The Coordinator updates `docs/FILE_MAP.tsv` sequentially as units transition: `pending` -> `ported` -> `reviewed` -> `tested`.
   - A file transitions to `reviewed` ONLY after both Reviewer A and Reviewer B inspect its diff and the Convergence Gate passes.
3. **Git rules (strictly enforced):**
   - Only when the user requests a commit, commit completed units using explicit paths, for example: `git add crates/shared/src/hypercall.rs docs/FILE_MAP.tsv && git commit -m "port(shared): hypercall ABI"`.
   - NEVER use `git stash`, `git reset --hard`, `git checkout -- .`, or `git add -A`.
4. **Batching builds & tests:**
   - Phase A: translate files first without running full workspace builds after every single file; run crate-level `cargo check` once a crate slice is complete.
   - Phase C/D/F: run `cargo check` / `cargo test` **once** per batch, capture and group diagnostics by crate/file, then dispatch parallel fix loops per crate.
   - Capture native output with an explicit UTF-8 encoding and preserve each exit status. Windows PowerShell `>` / `*>` may emit UTF-16; if an inspection tool reports a binary log, retain that raw artifact and transcode a separate UTF-8 copy. Do not repeat a completed run merely to change transcript encoding, and never count build/harness errors as test sensitivity.
   - Source-only approval and executed verification are separate evidence. Before marking a slice `tested`, run its documented default command without temporary `RUSTFLAGS`; verify delivered resource semantics for build fixes. Keep dependency/interpreter failures and warnings visible, and document any full-suite alternate Miri model rather than excluding tests.

---

## 3. Standard Prompt Templates

All subagents use `gemini-4-neon` (unless overridden by the user), through the session-advertised provider route: `antigravity_fe745ce7` or its `antigravity` alias. Use the available delegation tool and record the actual route; do not retry an unadvertised provider identifier. If child backends lack shared-task tools, the Coordinator records returned review/fix outcomes on the board.

### 3.1 Implementer Prompt Template
```text
Role: Implementer for hyper-v-rs (Bun-style mechanical C++ -> Rust port).

Read ONLY:
1. Reference C++ file(s): <EXACT PATHS in reference-hyper-reV>
2. Specs (read-only):
   - C:\Users\Administrator\Documents\hyper-v-rs\AGENTS.md
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\PORTING.md
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\LIFETIMES.tsv
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\FILE_MAP.tsv
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\TESTING.md (section for <CRATE>)
3. Target crate files under: C:\Users\Administrator\Documents\hyper-v-rs\crates\<CRATE>\

Task:
Mechanically port <REF FILES> to <TARGET RUST FILES>.
- Preserve control flow, naming, constants, and ABI layouts 1:1.
- Apply all mandatory C++ -> Rust safety fixes documented in docs/PORTING.md §5.
- Add compile-time `size_of` / `offset_of!` assertions for every external-ABI struct.
- Implement the locked unit tests specified in `docs/TESTING.md` for your module(s).
- NO stubs, NO `todo!()`, NO workaround comments justifying broken code.
- Do NOT edit `docs/FILE_MAP.tsv` (Coordinator updates it).
- Do NOT run destructive git commands. Report the exact files written and any spec ambiguities encountered.
```

### 3.2 Adversarial Reviewer A Prompt Template (ABI, Hardware, Concurrency)
```text
Role: Adversarial Reviewer A (ABI, Hardware Semantics & Concurrency) — READ-ONLY.

Do NOT edit any files. Assume this Rust port contains subtle bugs until proven otherwise.

Inspect ONLY:
1. Reference C++ file(s): <EXACT PATHS in reference-hyper-reV>
2. Ported Rust file(s) / git diff: <EXACT PATHS or diff>
3. Specs:
   - C:\Users\Administrator\Documents\hyper-v-rs\AGENTS.md
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\PORTING.md
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\LIFETIMES.tsv

Hunt specifically for:
1. ABI / layout bugs: wrong `#[repr(...)]`, missing padding or accidental `packed`, alignment UB (e.g., `&NtHeaders` / `&[SectionHeader]` over `&[u8]`), wrong bitfield bit positions (MSVC LSB-first), missing `size_of`/`offset_of!` asserts, wrong calling convention (`win64` vs `efiapi` vs `C`), COFF symbol casing/mangling mismatches in `global_asm!`.
2. Hardware & bare-metal bugs: missing `read_volatile`/`write_volatile` on MMIO or live page tables, wrong xAPIC ICR write order (high before low), missing `arch::write_protected` (`CR0.WP`) guard in `uefi-boot`, missing `cld` or wrong stack alignment in NMI ASM, `__chkstk`/`_fltused`/`.CRT$XCU` hazards, wrong Intel EPT vs AMD NPT bit mapping.
3. Concurrency & synchronization bugs: lock-order inversions, `RwSpinLock` read-to-write upgrade deadlocks, data races, locks or allocations reachable from NMI context, missing atomic memory ordering, Rust `&mut` aliasing UB on concurrent page tables/slab tables, unstable std/core features on `channel = "stable"`.

Output a numbered list of findings with exact `file:line`, severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), exact bug mechanism, and concrete fix. If zero issues remain, state `APPROVED (0 findings)` and list what you verified.
```

### 3.3 Adversarial Reviewer B Prompt Template (C++→Rust Semantic Drift, Lifetimes, Locked Tests)
```text
Role: Adversarial Reviewer B (C++→Rust Semantic Drift, Lifetimes & Locked Tests) — READ-ONLY.

Do NOT edit any files. Assume this Rust port contains subtle semantic drift or missing test coverage until proven otherwise.

Inspect ONLY:
1. Reference C++ file(s): <EXACT PATHS in reference-hyper-reV>
2. Ported Rust file(s) / git diff: <EXACT PATHS or diff>
3. Specs:
   - C:\Users\Administrator\Documents\hyper-v-rs\AGENTS.md
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\PORTING.md
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\LIFETIMES.tsv
   - C:\Users\Administrator\Documents\hyper-v-rs\docs\TESTING.md (section for <CRATE>)

Hunt specifically for:
1. Silent C++ -> Rust semantic drift:
   - Integer overflow/underflow/sign-extension/wrap differences,
   - `debug_assert!` dropping side effects in release,
   - Eager `unwrap_or(...)` evaluating side effects vs `unwrap_or_else`,
   - Struct field drop order (Rust drops top-to-bottom; C++ destroys bottom-to-top!),
   - Static `Drop` assumptions in `usermode` (Rust statics never drop on exit!),
   - Case sensitivity, radix parsing, exact stdout hex formatting, or CLI arg ordering drift.
2. Completeness & honesty checks:
   - Missing branches, dropped error checks, unported edge cases,
   - Any `todo!()`, stubbed returns, or paragraph-long comments rationalizing a workaround.
3. Locked test integrity (`docs/TESTING.md`):
   - Verify every locked test specified for these modules is implemented accurately, with zero `#[ignore]`, zero weakened assertions, and zero deleted tests.
4. Lifetime & ownership fidelity against `docs/LIFETIMES.tsv`.

Output a numbered list of findings with exact `file:line`, severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), exact mismatch against reference C++/specs, and concrete fix. If zero issues remain, state `APPROVED (0 findings)` and list what you verified.
```

### 3.4 Fixer Prompt Template
```text
Role: Fixer for hyper-v-rs.

Inputs:
- Ported Rust files: <EXACT PATHS>
- Reference C++ files: <EXACT PATHS>
- Reviewer A findings: <PASTE>
- Reviewer B findings: <PASTE>
- Specs: AGENTS.md, docs/PORTING.md, docs/LIFETIMES.tsv, docs/TESTING.md

Task:
1. Evaluate every finding rigorously against the reference C++ and specs.
2. Fix all valid findings directly in the Rust code (no workarounds). Do NOT unilaterally dismiss a finding — if you believe a finding is a false positive, flag it explicitly with `file:line` evidence for Coordinator sign-off and re-review.
3. Add or strengthen unit tests covering every fixed bug.
4. If any finding revealed a recurring or generalizable trap missing from `docs/PORTING.md` or `AGENTS.md`, report the exact spec update needed ("fix the process, not just the code").
5. Do NOT edit `docs/FILE_MAP.tsv` (Coordinator updates it after the Convergence Gate passes).
6. Run the relevant `cargo check` / `cargo test` command and report exact verification output.
```

---

## 4. Process-Improvement Feedback Loop

After every review round (starting with Phase 0 Gate 1 and the 3-file trial), record recurring agent mistakes in `docs/PORTING.md` §5 ("Semantic Traps & Process Guardrails") and `AGENTS.md` §4. Examples of triggers that require updating process docs:
- An agent writes a C-style bitshift off by 1 or assumes MSB-first bitfields -> reinforce explicit bit-range helper macro in `PORTING.md`.
- An agent uses `static mut` references or unstable `SyncUnsafeCell` on stable Rust 2024 -> reinforce `SyncCell<T>` / `Atomic*` in `PORTING.md`.
- An agent writes a multi-sentence comment justifying a stub or skipped check -> reject in review and reinforce `AGENTS.md` §1.3.
