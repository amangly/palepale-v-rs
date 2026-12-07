fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        // Apply bare-metal PE DLL linker flags ONLY to the cdylib artifact,
        // leaving `cargo test --lib` untouched on the host.
        println!("cargo:rustc-cdylib-link-arg=/NODEFAULTLIB");
        println!("cargo:rustc-cdylib-link-arg=/SUBSYSTEM:WINDOWS");
        println!("cargo:rustc-cdylib-link-arg=/ENTRY:entry_point");
        println!("cargo:rustc-cdylib-link-arg=/DYNAMICBASE");
        println!("cargo:rustc-cdylib-link-arg=/FIXED:NO");
    }
}
