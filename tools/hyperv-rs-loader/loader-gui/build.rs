use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_DXE_DRIVER_PATH: &str =
    r"C:\Users\Administrator\hvrs-name\x86_64-unknown-uefi\release\jonas_dxe_rust.efi";
const DEFAULT_FPT_DIR: &str = r"C:\Users\Administrator\Documents\jonas-hv\test-artifacts\spi\fpt_v16.1";

#[derive(Clone, Copy)]
enum ChildModeSpec {
    IbPayload,
    Standalone,
}

impl ChildModeSpec {
    const fn rust_expr(self) -> &'static str {
        match self {
            Self::IbPayload => "Some(loader_core::ChildImageMode::IbPayload)",
            Self::Standalone => "Some(loader_core::ChildImageMode::Standalone)",
        }
    }

    const fn expected_hva_marker(self) -> &'static str {
        match self {
            Self::IbPayload => r"\ib-hva.dll",
            Self::Standalone => r"\EFI\hyper-reV\hyperv-attachment.dll",
        }
    }

    const fn forbidden_hva_marker(self) -> &'static str {
        match self {
            Self::IbPayload => r"\EFI\hyper-reV\hyperv-attachment.dll",
            Self::Standalone => r"\ib-hva.dll",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::IbPayload => "ib-payload",
            Self::Standalone => "standalone",
        }
    }
}

struct ArtifactSpec {
    const_name: &'static str,
    file_name: &'static str,
    category: &'static str,
    child_mode: Option<ChildModeSpec>,
    is_pe: bool,
    expected_pe_subsystem: Option<u16>,
    required: bool,
    source_kind: SourceKind,
}

#[derive(Clone, Copy)]
enum SourceKind {
    StandaloneDist,
    ScriptDist,
    DxeDriver,
    VendorToolDir,
}

const ARTIFACTS: &[ArtifactSpec] = &[
    ArtifactSpec {
        const_name: "UEFI_BOOT_IB_PAYLOAD",
        file_name: "uefi-boot-ib-payload.efi",
        category: "ChildImage",
        child_mode: Some(ChildModeSpec::IbPayload),
        is_pe: true,
        expected_pe_subsystem: None,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "UEFI_BOOT_STANDALONE",
        file_name: "uefi-boot-standalone.efi",
        category: "ChildImage",
        child_mode: Some(ChildModeSpec::Standalone),
        is_pe: true,
        expected_pe_subsystem: None,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "HYPERV_ATTACHMENT_INTEL",
        file_name: "hyperv-attachment.dll",
        category: "Standalone",
        child_mode: None,
        is_pe: true,
        expected_pe_subsystem: None,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "HYPERV_ATTACHMENT_AMD",
        file_name: "hyperv-attachment.amd.dll",
        category: "Standalone",
        child_mode: None,
        is_pe: true,
        expected_pe_subsystem: None,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "PALEPALE_V_RS_EXE",
        file_name: "palepale-v-rs.exe",
        category: "Standalone",
        child_mode: None,
        is_pe: true,
        expected_pe_subsystem: None,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "JONAS_DXE_EFI",
        file_name: "jonas_dxe_rust.efi",
        category: "Firmware",
        child_mode: None,
        is_pe: true,
        expected_pe_subsystem: Some(11), // IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER
        required: true,
        source_kind: SourceKind::DxeDriver,
    },
    ArtifactSpec {
        const_name: "FPTW64_EXE",
        file_name: "FPTW64.exe",
        category: "VendorTool",
        child_mode: None,
        is_pe: true,
        expected_pe_subsystem: None,
        required: true,
        source_kind: SourceKind::VendorToolDir,
    },
    ArtifactSpec {
        const_name: "LOAD_BCD_PS1",
        file_name: "load-hyper-v-rs-bcd.ps1",
        category: "Script",
        child_mode: None,
        is_pe: false,
        expected_pe_subsystem: None,
        required: false,
        source_kind: SourceKind::ScriptDist,
    },
    ArtifactSpec {
        const_name: "UNLOAD_BCD_PS1",
        file_name: "unload-hyper-v-rs-bcd.ps1",
        category: "Script",
        child_mode: None,
        is_pe: false,
        expected_pe_subsystem: None,
        required: false,
        source_kind: SourceKind::ScriptDist,
    },
];

struct ResolvedArtifact {
    const_name: String,
    file_name: String,
    embedded_path: PathBuf,
    len: usize,
    sha256: [u8; 32],
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    for resource in [
        "resources/app.rc",
        "resources/app.manifest",
        "resources/icon.ico",
    ] {
        println!("cargo:rerun-if-changed={resource}");
    }
    println!("cargo:rerun-if-changed=embedded");
    println!("cargo:rerun-if-env-changed=HVRS_DXE_DRIVER_PATH");
    println!("cargo:rerun-if-env-changed=HVRS_FPT_DIR");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    if target_os == "windows" {
        let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
        let numeric_version: Vec<String> = [
            "CARGO_PKG_VERSION_MAJOR",
            "CARGO_PKG_VERSION_MINOR",
            "CARGO_PKG_VERSION_PATCH",
        ]
        .into_iter()
        .map(|key| {
            env::var(key)
                .expect("package version component")
                .parse::<u16>()
                .expect("Windows version component fits u16")
                .to_string()
        })
        .chain(std::iter::once("0".to_string()))
        .collect();
        let resource = fs::read_to_string(manifest_dir.join("resources/app.rc"))
            .expect("read palepale-v resource template")
            .replace("@VERSION_NUM@", &numeric_version.join(","))
            .replace("@VERSION@", &version)
            .replace(
                "@ICON@",
                &manifest_dir
                    .join("resources/icon.ico")
                    .to_string_lossy()
                    .replace('\\', "/"),
            )
            .replace(
                "@MANIFEST@",
                &manifest_dir
                    .join("resources/app.manifest")
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        let resource_path = out_dir.join("loader-gui.rc");
        fs::write(&resource_path, resource).expect("write generated loader-gui.rc");
        // GPUI's windows-manifest feature stays disabled: this is the sole
        // RT_MANIFEST for loader-gui, carrying requireAdministrator, PerMonitorV2,
        // SegmentHeap, Common-Controls 6, and Windows compatibility GUIDs.
        embed_resource::compile_for(&resource_path, ["loader-gui"], embed_resource::NONE)
            .manifest_required()
            .expect("embed palepale-v icon, version, and elevation manifest");
    }

    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .expect("resolve palepale-v repo root from loader-gui manifest dir");
    let dist_dir = repo_root.join("dist");
    let scripts_dir = repo_root.join("scripts");
    let dxe_driver_src = env::var("HVRS_DXE_DRIVER_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_DXE_DRIVER_PATH));
    let fpt_dir = env::var("HVRS_FPT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_FPT_DIR));
    if fpt_dir.is_dir() {
        println!("cargo:rerun-if-changed={}", fpt_dir.display());
    }

    let embedded_dir = manifest_dir.join("embedded");
    fs::create_dir_all(&embedded_dir)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", embedded_dir.display()));

    let mut embedded_names = BTreeSet::<String>::new();
    let mut resolved: Vec<Option<ResolvedArtifact>> = Vec::with_capacity(ARTIFACTS.len());
    for spec in ARTIFACTS {
        let embedded_path = embedded_dir.join(spec.file_name);
        println!("cargo:rerun-if-changed=embedded/{}", spec.file_name);

        let candidate_source = match spec.source_kind {
            SourceKind::StandaloneDist => {
                let p = dist_dir.join(spec.file_name);
                if p.is_file() { Some(p) } else { None }
            }
            SourceKind::ScriptDist => {
                let p_dist = dist_dir.join(spec.file_name);
                let p_scripts = scripts_dir.join(spec.file_name);
                if p_dist.is_file() {
                    Some(p_dist)
                } else if p_scripts.is_file() {
                    Some(p_scripts)
                } else {
                    None
                }
            }
            SourceKind::DxeDriver => {
                if dxe_driver_src.is_file() {
                    Some(dxe_driver_src.clone())
                } else {
                    None
                }
            }
            SourceKind::VendorToolDir => {
                let p = fpt_dir.join(spec.file_name);
                if p.is_file() { Some(p) } else { None }
            }
        };

        let expected_from_source = sync_from_source(candidate_source.as_deref(), &embedded_path);

        if !embedded_path.is_file() {
            if spec.required {
                panic!(
                    "required companion artifact '{}' missing from both source dir and {}",
                    spec.file_name,
                    embedded_path.display()
                );
            }
            resolved.push(None);
            continue;
        }

        let (len, dst_hash) = verify_embedded_copy(
            &embedded_path,
            spec.file_name,
            spec.is_pe,
            spec.expected_pe_subsystem,
            spec.child_mode,
            expected_from_source,
        );

        embedded_names.insert(spec.file_name.to_ascii_lowercase());
        resolved.push(Some(ResolvedArtifact {
            const_name: spec.const_name.to_string(),
            file_name: spec.file_name.to_string(),
            embedded_path,
            len,
            sha256: dst_hash,
        }));
    }

    // Collect any companion DLLs present alongside FPTW64.exe in `fpt_dir`.
    let mut fpt_dlls: Vec<ResolvedArtifact> = Vec::new();
    let mut dll_sources: Vec<(String, Option<PathBuf>)> = Vec::new();
    if fpt_dir.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&fpt_dir)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", fpt_dir.display()))
            .filter_map(|res| res.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
            })
            .collect();
        entries.sort();
        for src in entries {
            let fname = src
                .file_name()
                .and_then(|s| s.to_str())
                .expect("UTF-8 DLL filename")
                .to_string();
            dll_sources.push((fname, Some(src)));
        }
    }

    for (idx, (fname, src)) in dll_sources.into_iter().enumerate() {
        let embedded_path = embedded_dir.join(&fname);
        println!("cargo:rerun-if-changed=embedded/{fname}");
        let expected_from_source = sync_from_source(src.as_deref(), &embedded_path);
        let (len, dst_hash) =
            verify_embedded_copy(&embedded_path, &fname, true, None, None, expected_from_source);
        embedded_names.insert(fname.to_ascii_lowercase());
        fpt_dlls.push(ResolvedArtifact {
            const_name: format!("FPT_SUPPORT_DLL_{idx}"),
            file_name: fname,
            embedded_path,
            len,
            sha256: dst_hash,
        });
    }

    if let (Some(ib), Some(standalone)) = (&resolved[0], &resolved[1]) {
        assert_ne!(
            ib.sha256, standalone.sha256,
            "uefi-boot-ib-payload.efi and uefi-boot-standalone.efi must be distinct builds"
        );
    }

    // Enforce directory consistency: fail build if stale/unreferenced files sit in embedded/.
    let mut stray_files = Vec::new();
    for entry in fs::read_dir(&embedded_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", embedded_dir.display()))
        .flatten()
    {
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
            && !embedded_names.contains(&name.to_ascii_lowercase())
        {
            stray_files.push(name.to_string());
        }
    }
    stray_files.sort();
    assert!(
        stray_files.is_empty(),
        "loader-gui/embedded/ contains unreferenced/legacy file(s) not present in EMBEDDED_ARTIFACTS: {:?}",
        stray_files
    );

    let generated = generate_module(&resolved, &fpt_dlls);
    fs::write(out_dir.join("embedded_artifacts.rs"), generated)
        .expect("write OUT_DIR/embedded_artifacts.rs");
}

fn sync_from_source(src_path: Option<&Path>, embedded_path: &Path) -> Option<(usize, [u8; 32])> {
    let src_path = src_path?;
    println!("cargo:rerun-if-changed={}", src_path.display());
    let src_bytes = fs::read(src_path)
        .unwrap_or_else(|e| panic!("failed to read source {}: {e}", src_path.display()));
    assert!(
        !src_bytes.is_empty(),
        "source artifact {} is empty",
        src_path.display()
    );
    let src_hash = sha256(&src_bytes);

    let needs_copy = match fs::read(embedded_path) {
        Ok(existing) => existing.len() != src_bytes.len() || sha256(&existing) != src_hash,
        Err(_) => true,
    };
    if needs_copy {
        fs::write(embedded_path, &src_bytes).unwrap_or_else(|e| {
            panic!(
                "failed to copy {} -> {}: {e}",
                src_path.display(),
                embedded_path.display()
            )
        });
    }
    Some((src_bytes.len(), src_hash))
}

fn verify_embedded_copy(
    embedded_path: &Path,
    file_name: &str,
    is_pe: bool,
    expected_pe_subsystem: Option<u16>,
    child_mode: Option<ChildModeSpec>,
    expected_from_source: Option<(usize, [u8; 32])>,
) -> (usize, [u8; 32]) {
    let dst_bytes = fs::read(embedded_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", embedded_path.display()));
    assert!(
        !dst_bytes.is_empty(),
        "embedded artifact {} is empty",
        embedded_path.display()
    );
    if is_pe {
        verify_pe32plus(&dst_bytes, embedded_path, expected_pe_subsystem);
    }
    if let Some(mode) = child_mode {
        let expected_marker = encode_utf16le(mode.expected_hva_marker());
        let forbidden_marker = encode_utf16le(mode.forbidden_hva_marker());
        assert!(
            contains_subslice(&dst_bytes, &expected_marker),
            "embedded child artifact {file_name} (mode={}) missing expected UTF-16LE HVA marker '{}'",
            mode.label(),
            mode.expected_hva_marker()
        );
        assert!(
            !contains_subslice(&dst_bytes, &forbidden_marker),
            "embedded child artifact {file_name} (mode={}) unexpectedly contains '{}' marker",
            mode.label(),
            mode.forbidden_hva_marker()
        );
    }
    let dst_hash = sha256(&dst_bytes);
    if let Some((src_len, src_hash)) = expected_from_source {
        assert_eq!(
            dst_bytes.len(),
            src_len,
            "embedded artifact {file_name} length mismatch after copy"
        );
        assert_eq!(
            dst_hash, src_hash,
            "embedded artifact {file_name} SHA-256 mismatch after copy"
        );
    }
    (dst_bytes.len(), dst_hash)
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn verify_pe32plus(bytes: &[u8], path: &Path, expected_subsystem: Option<u16>) {
    assert!(
        bytes.len() >= 0x40 && &bytes[..2] == b"MZ",
        "embedded PE artifact {} missing MZ header",
        path.display()
    );
    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    assert!(
        lfanew + 24 + 70 <= bytes.len() && &bytes[lfanew..lfanew + 4] == b"PE\0\0",
        "embedded PE artifact {} missing valid PE\\0\\0 header",
        path.display()
    );
    let machine = u16::from_le_bytes([bytes[lfanew + 4], bytes[lfanew + 5]]);
    let opt_magic = u16::from_le_bytes([bytes[lfanew + 24], bytes[lfanew + 25]]);
    assert!(
        machine == 0x8664 && opt_magic == 0x020B,
        "embedded PE artifact {} expected X64 PE32+ (0x8664/0x020b), got 0x{machine:04x}/0x{opt_magic:04x}",
        path.display()
    );
    if let Some(exp_subsys) = expected_subsystem {
        let subsys = u16::from_le_bytes([bytes[lfanew + 24 + 68], bytes[lfanew + 24 + 69]]);
        assert_eq!(
            subsys,
            exp_subsys,
            "embedded PE artifact {} subsystem mismatch: got {subsys}, expected {exp_subsys}",
            path.display()
        );
    }
}

fn emit_const_block(s: &mut String, art: &ResolvedArtifact) {
    let escaped_path = art.embedded_path.display().to_string();
    let hex = sha256_hex(&art.sha256);
    let bytes_lit = art
        .sha256
        .iter()
        .map(|b| format!("0x{b:02x}"))
        .collect::<Vec<_>>()
        .join(", ");

    s.push_str(&format!(
        "pub const {name}: &[u8] = include_bytes!(r#\"{path}\"#);\n",
        name = art.const_name,
        path = escaped_path
    ));
    s.push_str(&format!(
        "pub const {name}_LEN: usize = {len};\n",
        name = art.const_name,
        len = art.len
    ));
    s.push_str(&format!(
        "pub const {name}_SHA256: [u8; 32] = [{bytes_lit}];\n",
        name = art.const_name
    ));
    s.push_str(&format!(
        "pub const {name}_SHA256_HEX: &str = \"{hex}\";\n",
        name = art.const_name
    ));
    s.push_str(&format!(
        "const _: () = assert!({name}.len() == {name}_LEN);\n\n",
        name = art.const_name
    ));
}

fn generate_module(resolved: &[Option<ResolvedArtifact>], fpt_dlls: &[ResolvedArtifact]) -> String {
    let mut s = String::new();
    s.push_str("// @generated by loader-gui/build.rs — do not edit by hand.\n\n");

    for art in resolved.iter().flatten() {
        emit_const_block(&mut s, art);
    }
    for dll in fpt_dlls {
        emit_const_block(&mut s, dll);
    }

    s.push_str("pub static FPT_SUPPORT_DLLS: &[loader_core::EmbeddedFile] = &[\n");
    for dll in fpt_dlls {
        s.push_str(&format!(
            "    loader_core::EmbeddedFile {{ name: \"{fname}\", category: loader_core::EmbeddedCategory::VendorTool, child_mode: None, bytes: {cname}, expected_len: {cname}_LEN, expected_sha256: {cname}_SHA256 }},\n",
            fname = dll.file_name,
            cname = dll.const_name,
        ));
    }
    s.push_str("];\n\n");

    let entry_expr = |idx: usize, optional: bool| -> String {
        let spec = &ARTIFACTS[idx];
        let child_mode_expr = spec
            .child_mode
            .map(ChildModeSpec::rust_expr)
            .unwrap_or("None");
        match &resolved[idx] {
            Some(art) => {
                let inner = format!(
                    "loader_core::EmbeddedFile {{ name: \"{fname}\", category: loader_core::EmbeddedCategory::{category}, child_mode: {child_mode_expr}, bytes: {cname}, expected_len: {cname}_LEN, expected_sha256: {cname}_SHA256 }}",
                    fname = art.file_name,
                    category = spec.category,
                    cname = art.const_name,
                );
                if optional {
                    format!("Some({inner})")
                } else {
                    inner
                }
            }
            None => "None".to_string(),
        }
    };

    s.push_str("pub static EMBEDDED_ARTIFACTS: loader_core::EmbeddedArtifacts = loader_core::EmbeddedArtifacts {\n");
    s.push_str(&format!(
        "    uefi_boot_ib_payload: {},\n",
        entry_expr(0, false)
    ));
    s.push_str(&format!(
        "    uefi_boot_standalone: {},\n",
        entry_expr(1, false)
    ));
    s.push_str(&format!(
        "    hva_intel: {},\n",
        entry_expr(2, false)
    ));
    s.push_str(&format!(
        "    hva_amd: {},\n",
        entry_expr(3, false)
    ));
    s.push_str(&format!(
        "    usermode_exe: {},\n",
        entry_expr(4, false)
    ));
    s.push_str(&format!(
        "    jonas_dxe_efi: {},\n",
        entry_expr(5, false)
    ));
    s.push_str(&format!(
        "    fpt_exe: {},\n",
        entry_expr(6, false)
    ));
    s.push_str("    fpt_support_dlls: FPT_SUPPORT_DLLS,\n");
    s.push_str(&format!(
        "    load_bcd_ps1: {},\n",
        entry_expr(7, true)
    ));
    s.push_str(&format!(
        "    unload_bcd_ps1: {},\n",
        entry_expr(8, true)
    ));
    s.push_str("};\n\n");

    s.push_str(
        "pub fn verify_embedded_artifacts() -> Result<Vec<loader_core::EmbeddedFileReport>, String> {\n\
         \x20\x20\x20\x20EMBEDDED_ARTIFACTS.verify_all()\n\
         }\n",
    );

    s
}

/// Pure-Rust FIPS 180-4 SHA-256 (self-contained in build.rs; zero build-dependencies).
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |st: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e);
        st[5] = st[5].wrapping_add(f);
        st[6] = st[6].wrapping_add(g);
        st[7] = st[7].wrapping_add(h);
    };

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }

    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let total_pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

    let first: &[u8; 64] = pad[..64].try_into().expect("first padded block");
    compress(&mut state, first);
    if total_pad_len == 128 {
        let second: &[u8; 64] = pad[64..128].try_into().expect("second padded block");
        compress(&mut state, second);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
