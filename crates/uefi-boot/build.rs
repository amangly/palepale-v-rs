fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("uefi") {
        println!("cargo::rustc-link-arg-bin=uefi-boot=/subsystem:efi_boot_service_driver");
    }
    println!("cargo::rerun-if-changed=build.rs");
}
