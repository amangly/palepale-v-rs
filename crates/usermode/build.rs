use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=app.manifest");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("app.manifest");
        println!("cargo:rustc-link-arg-bin=palepale-v-rs=/MANIFEST:EMBED");
        // Authored `app.manifest` supplies the UAC `trustInfo` fragment.
        println!("cargo:rustc-link-arg-bin=palepale-v-rs=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=palepale-v-rs=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}
