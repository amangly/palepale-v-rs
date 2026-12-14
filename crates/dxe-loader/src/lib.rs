#![no_std]

//! Pure-Rust UEFI DXE loader crate (`dxe-loader` / binary `jonas_dxe_rust`).
//!
//! Replaces the freestanding C DXE driver while reusing `uefi-boot`'s UEFI
//! protocol wrappers, pool global allocator (`UefiPoolAllocator`), and zero-alloc
//! `ConOut` logger alongside the workspace `pe` parser crate.

extern crate alloc;

pub mod efi_ext;
pub mod fat32;
pub mod loader;
pub mod pe32plus_map;
