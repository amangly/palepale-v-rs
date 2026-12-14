# AGENTS.md — `palepale-v-rs`

Rust 2024 (`stable`) port of `noahware/hyper-reV`. Details: `docs/ARCHITECTURE.md`, `docs/CONTRIBUTOR.md`, `docs/MILESTONE.md`.

## 1. Host Safety & Write Constraints

- Never write host SPI flash, UEFI NVRAM/MOK, BCD, or ESP, or trigger a host reboot, without explicit user authorization.
- Default installer/loader flows to dry-run (`ExecMode::DryRun`/`-DryRun`) and inspection to read-only; build/bundle scripts and tests must never mutate ESP, BCD, NVRAM, or SPI.
- Leave `\EFI\Microsoft\Boot\bootmgfw.efi` untouched in clean-BCD and DXE flows.
- Never edit upstream reference checkouts (`..\hyper-reV`, `..\insecure-boot`).
- Never run `git reset --hard`, `git stash`, `git checkout -- .`, `git clean -fd`, or force-push; stage explicit paths only (never `git add -A`/`git add .`).

## 2. Code & Bare-Metal Constraints

- Rust 2024 (`stable`): use `#[unsafe(no_mangle)]`/`unsafe extern`; never borrow `static mut` (use atomics, spinlocks, or `SyncCell<T>`, never `SyncUnsafeCell`).
- No stubs (`todo!()`, `unimplemented!()`, dummy returns, commented-out logic) to pass builds; never `#[ignore]`, delete, weaken, or `#[cfg(not(miri))]`-hide failing tests.
- Keep compile-time `size_of`/`offset_of!` checks on external-ABI structs; in `crates/pe`, read via `ptr::read_unaligned` and mutate byte slices (no unaligned typed references).
- `hyperv-attachment` (Ring -1): no `__chkstk`, `_fltused`, `.CRT$XCU`, or FP ops; stack frames `< 4096` B; keep `#[cfg(not(test))]` CRT routines in `global_asm!`.
- Keep NMI handling (`intr::nmi::process` -> `slat::hook::cache::handle`) lock-free and allocation-free.
- Access MMIO and live page tables via `volatile`/`AtomicU64` only (never `&mut`); write xAPIC `ICR_HIGH` (`+0x310`) before `ICR_LOW` (`+0x300`).
- Enforce `unsafe` preconditions at hardware/MMIO/table boundaries; preserve `docs/ARCHITECTURE.md` §4 invariants.
- `uefi-boot`/`dxe-loader`: pure Rust `no_std`, zero EDK II/NASM deps; route RO code writes via `arch::write_protected` (`WpGuard`/`CR0.WP`).
- Host crates: keep unwinding in `dev`/`release` (`panic = "abort"` only in `hva-*`/UEFI); never rely on `static` `Drop`; keep `hooks` before `arena` in `AppState`.
- Embed and verify one merged `requireAdministrator` manifest (`usermode`: `/MANIFEST:EMBED`/`/MANIFESTUAC:NO`/`/MANIFESTINPUT`; `loader-gui`: `resources/app.rc`, `gpui` `default-features = false`).

## 3. Build & Test Commands

Needs `stable` Rust (`x86_64-pc-windows-msvc`, `x86_64-unknown-uefi`). On Low-IL workspaces, set `CARGO_TARGET_DIR`/`TMP`/`TEMP` outside the repo (or run `scripts/build-all-high.ps1` / `scripts/build-securechain-high.ps1` elevated).

```powershell
# Root checks & unit tests
cargo check-host
cargo check-hva-intel
cargo check-hva-amd
cargo check-uefi
cargo check -p dxe-loader --target x86_64-unknown-uefi
cargo test-host
cargo test-hva-intel
cargo test-hva-amd
cargo test -p uefi-boot --lib
cargo test -p dxe-loader --lib

# Root release builds (copy hva-release\hyperv_attachment.dll after Intel before AMD)
cargo build-usermode
cargo build-uefi --features standalone-boot   # or --features ib-payload
cargo build-hva-intel
cargo build-hva-amd
cargo build --release -p dxe-loader --target x86_64-unknown-uefi

# Miri (nightly + miri)
cargo +nightly miri test -p shared -p ia32 -p apic -p pe
cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features intel
cargo +nightly miri test -p hyperv-attachment --lib --no-default-features --features amd

# Loader workspaces
cargo test --manifest-path tools/hyperv-rs-loader/Cargo.toml
cargo build --release --manifest-path tools/hyperv-rs-loader/Cargo.toml -p loader-cli
cargo test --manifest-path tools/hyperv-rs-loader/loader-gui/Cargo.toml
cargo build --release --manifest-path tools/hyperv-rs-loader/loader-gui/Cargo.toml --config tools/hyperv-rs-loader/loader-gui/.cargo/config.toml

# Secure-chain (needs LLVM clang, llvm-ar, LIBCLANG_PATH)
cargo build --manifest-path secure-chain/Cargo.toml -p ib-loader --target x86_64-unknown-uefi --release --features resident-payload
cargo build --manifest-path secure-chain/host/Cargo.toml --release --target x86_64-pc-windows-msvc
cargo test --manifest-path secure-chain/host/Cargo.toml
```

## 4. Verification & Evidence

- Review, formatting, `cargo check`, or `--no-run` is not test execution.
- Host tests, mocks, and Miri do not prove bare-metal UEFI, Ring -1 VMX/SVM, real TPM 2.0, or live Windows boot.
- QEMU/OVMF/`swtpm` passes are VM-scoped only, not physical-hardware proof (SPI/NVRAM writeability, real Secure Boot/MOK, hardware TPM).
- Never treat `unknown/unavailable` probes (e.g., Secure Boot) as `OFF` or platform attestation.
- Capture UTF-8 logs, check every exit code, and keep failing output; never fabricate results or report build/harness errors as passes.
- Bind logs and SHA-256 hashes to the exact tested snapshot; matching size or PE `vsize` is not byte equality.
- Verify toolchain/stdlib claims against the installed toolchain or primary docs; separate static predictions from executed output.

## 5. Licences & Attribution

- Root workspace and `tools/hyperv-rs-loader/`: MIT; preserve `noahware/hyper-reV` attribution.
- Vendored `secure-chain/` (`qwnd-real/insecure-boot`, `MIT OR Apache-2.0`) and `uACPI` (MIT): retain `secure-chain/LICENSE-MIT`, `secure-chain/LICENSE-APACHE`, and `secure-chain/third-party/uacpi/LICENSE`.
- Bundled fonts (`Outfit`, `Oxanium`, SIL OFL 1.1): keep and ship `Outfit-OFL.txt` and `Oxanium-OFL.txt` alongside the fonts.
- Static Games catalogue: retain `NOTICE.txt`; keep entries static, read-only, and nominative (no third-party artwork; no process, filesystem, or network inspection).
- Never commit or redistribute Microsoft-signed `shimx64.efi` or `mmx64.efi`.
