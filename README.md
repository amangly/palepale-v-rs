# hyper-v-rs

Full Rust rewrite of [noahware/hyper-reV](https://github.com/noahware/hyper-reV) (Hyper-V memory introspection & reverse-engineering hypervisor attachment, UEFI boot driver, and usermode kernel debugger), executed using the **Bun-in-Rust** methodology ([bun.com/blog/bun-in-rust](https://bun.com/blog/bun-in-rust)).

## Methodology Overview

1. **All-at-once mechanical port first, idiomatic Rust later** — translate file-for-file preserving architecture, control flow, ABI layouts, and naming so every module maps 1:1 to `hyper-reV`. Defer `unsafe` reduction and idiomatic refactoring until after 100% behavioral & ABI test parity.
2. **Spec & lifetime table before code** — `docs/PORTING.md` and `docs/LIFETIMES.tsv` are authored and adversarially reviewed before porting starts, followed by a 3-file end-to-end trial port.
3. **Split-context 4-agent execution loop** — every unit of work runs `Implementer -> 2x Adversarial Reviewers (diff-only) -> Fixer`, fixing workflow rules whenever recurring defects appear.
4. **Upfront cycle-free crate DAG** — decomposed into 7 crates before Phase A so incremental compilation stays fast and `no_std` / UEFI / host-testable boundaries are enforced by Cargo.

## Crate Graph (Cycle-Free DAG)

```text
           ┌────────┐      ┌──────┐      ┌──────┐      ┌────┐
           │ shared │      │ ia32 │      │ apic │      │ pe │
           │ no_std │      │no_std│      │no_std│      │no_s│
           └───┬────┘      └──┬───┘      └──┬───┘      └─┬──┘
       ┌───────┼────────┐     │             │            │
       │       │        │     ├─────────────┼──────┐     │
       ▼       ▼        ▼     ▼             ▼      │     ▼
┌──────────────────┐  ┌─────────────────────────┐  │  ┌──────────┐
│     usermode     │  │   hyperv-attachment     │  └─▶│ uefi-boot│
│   (Windows std)  │  │ (no_std cdylib x86_64)  │     │ (UEFI)   │
│  depends: shared,│  │  features: intel | amd  │     │ depends: │
│           pe     │  │  depends: shared, ia32, │     │  shared, │
└──────────────────┘  │           apic          │     │  ia32, pe│
                      └─────────────────────────┘     └──────────┘
```

## Documentation Map

| File | Purpose |
|---|---|
| [AGENTS.md](AGENTS.md) | Mandatory hard rules for all coding and review agents |
| [docs/PLAN.md](docs/PLAN.md) | Master phased rewrite plan (Phase 0 through Phase G) |
| [docs/WORKFLOW.md](docs/WORKFLOW.md) | 4-agent split-context loop, prompt templates, git/worktree discipline |
| [docs/PORTING.md](docs/PORTING.md) | Authoritative C++ → Rust mapping, ABI specs, intrinsics/ASM, and 16 semantic traps |
| [docs/LIFETIMES.tsv](docs/LIFETIMES.tsv) | Exhaustive struct, union, enum, and global ownership/lifetime/concurrency table |
| [docs/FILE_MAP.tsv](docs/FILE_MAP.tsv) | 1:1 ledger of all 124 reference files + vendored crates to Rust modules |
| [docs/TESTING.md](docs/TESTING.md) | Locked test harness, ABI layout parity checks, synthetic hypervisor tests, binary verification |

## Build & Check Commands

Requires `stable` Rust with targets `x86_64-pc-windows-msvc` and `x86_64-unknown-uefi`:

```powershell
# Check host-native crates (shared, ia32, apic, pe, usermode)
cargo check-host

# Check bare-metal Hyper-V attachment (Intel VT-x / AMD-V)
cargo check-hva-intel
cargo check-hva-amd

# Check UEFI boot driver (pure Rust, zero EDK2/NASM)
cargo check-uefi

# Run host unit & ABI parity tests (including hyperv-attachment Intel & AMD unit suites)
cargo test-host
cargo test-hva-intel
cargo test-hva-amd

# Release builds
cargo build-hva-intel
cargo build-hva-amd
cargo build-uefi
cargo build-usermode
```

## Reference Source

The upstream C++ reference repository (`noahware/hyper-reV`) is treated as **strictly read-only** during the rewrite. Never modify reference files to make porting easier.
