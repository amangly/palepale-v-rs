use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_SC_DIST_DIR: &str = r"C:\Users\Administrator\hyper-v-rs-securechain-dist";

struct ArtifactSpec {
    const_name: &'static str,
    file_name: &'static str,
    is_pe: bool,
    required: bool,
    source_kind: SourceKind,
}

#[derive(Clone, Copy)]
enum SourceKind {
    StandaloneDist,
    ScriptDist,
    SecureChainDist,
}

const ARTIFACTS: &[ArtifactSpec] = &[
    ArtifactSpec {
        const_name: "UEFI_BOOT_STANDALONE",
        file_name: "uefi-boot-standalone.efi",
        is_pe: true,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "HYPERV_ATTACHMENT_INTEL",
        file_name: "hyperv-attachment.dll",
        is_pe: true,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "HYPERV_ATTACHMENT_AMD",
        file_name: "hyperv-attachment.amd.dll",
        is_pe: true,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "HYPER_V_RS_EXE",
        file_name: "hyper-v-rs.exe",
        is_pe: true,
        required: true,
        source_kind: SourceKind::StandaloneDist,
    },
    ArtifactSpec {
        const_name: "LOAD_BCD_PS1",
        file_name: "load-hyper-v-rs-bcd.ps1",
        is_pe: false,
        required: false,
        source_kind: SourceKind::ScriptDist,
    },
    ArtifactSpec {
        const_name: "UNLOAD_BCD_PS1",
        file_name: "unload-hyper-v-rs-bcd.ps1",
        is_pe: false,
        required: false,
        source_kind: SourceKind::ScriptDist,
    },
    ArtifactSpec {
        const_name: "SC_IB_LOADER",
        file_name: "ib-loader.efi",
        is_pe: true,
        required: false,
        source_kind: SourceKind::SecureChainDist,
    },
    ArtifactSpec {
        const_name: "SC_UEFI_BOOT_IB_PAYLOAD",
        file_name: "uefi-boot-ib-payload.efi",
        is_pe: true,
        required: false,
        source_kind: SourceKind::SecureChainDist,
    },
    ArtifactSpec {
        const_name: "SC_IB_INSTALL",
        file_name: "ib-install.exe",
        is_pe: true,
        required: false,
        source_kind: SourceKind::SecureChainDist,
    },
    ArtifactSpec {
        const_name: "SC_IB_TCG_DUMP",
        file_name: "ib-tcg-dump.exe",
        is_pe: true,
        required: false,
        source_kind: SourceKind::SecureChainDist,
    },
];

struct ResolvedArtifact {
    const_name: &'static str,
    file_name: &'static str,
    embedded_path: PathBuf,
    len: usize,
    sha256: [u8; 32],
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-env-changed=HVRS_SECURECHAIN_DIST_DIR");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        let manifest = manifest_dir.join("app.manifest");
        println!("cargo:rustc-link-arg-bin=loader-gui=/MANIFEST:EMBED");
        // Authored `app.manifest` supplies the UAC `trustInfo` fragment.
        println!("cargo:rustc-link-arg-bin=loader-gui=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=loader-gui=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }

    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .expect("resolve hyper-v-rs repo root from loader-gui manifest dir");
    let dist_dir = repo_root.join("dist");
    let scripts_dir = repo_root.join("scripts");
    let sc_dist_dir = env::var("HVRS_SECURECHAIN_DIST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_SC_DIST_DIR));
    let embedded_dir = manifest_dir.join("embedded");
    fs::create_dir_all(&embedded_dir)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", embedded_dir.display()));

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
            SourceKind::SecureChainDist => {
                let p = sc_dist_dir.join(spec.file_name);
                if p.is_file() { Some(p) } else { None }
            }
        };

        let expected_from_source = if let Some(src_path) = candidate_source {
            println!("cargo:rerun-if-changed={}", src_path.display());
            let src_bytes = fs::read(&src_path)
                .unwrap_or_else(|e| panic!("failed to read source {}: {e}", src_path.display()));
            assert!(
                !src_bytes.is_empty(),
                "source artifact {} is empty",
                src_path.display()
            );
            let src_hash = sha256(&src_bytes);

            let needs_copy = match fs::read(&embedded_path) {
                Ok(existing) => existing.len() != src_bytes.len() || sha256(&existing) != src_hash,
                Err(_) => true,
            };
            if needs_copy {
                fs::write(&embedded_path, &src_bytes).unwrap_or_else(|e| {
                    panic!(
                        "failed to copy {} -> {}: {e}",
                        src_path.display(),
                        embedded_path.display()
                    )
                });
            }
            Some((src_bytes.len(), src_hash))
        } else {
            None
        };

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

        // Verify the in-crate embedded copy's bytes, length, PE magic, and SHA-256.
        let dst_bytes = fs::read(&embedded_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", embedded_path.display()));
        assert!(
            !dst_bytes.is_empty(),
            "embedded artifact {} is empty",
            embedded_path.display()
        );
        if spec.is_pe {
            assert!(
                dst_bytes.len() >= 0x40 && &dst_bytes[..2] == b"MZ",
                "embedded PE artifact {} missing MZ header",
                embedded_path.display()
            );
        }
        let dst_hash = sha256(&dst_bytes);
        if let Some((src_len, src_hash)) = expected_from_source {
            assert_eq!(
                dst_bytes.len(),
                src_len,
                "embedded artifact {} length mismatch after copy",
                spec.file_name
            );
            assert_eq!(
                dst_hash, src_hash,
                "embedded artifact {} SHA-256 mismatch after copy",
                spec.file_name
            );
        }

        resolved.push(Some(ResolvedArtifact {
            const_name: spec.const_name,
            file_name: spec.file_name,
            embedded_path,
            len: dst_bytes.len(),
            sha256: dst_hash,
        }));
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let generated = generate_module(&resolved);
    fs::write(out_dir.join("embedded_artifacts.rs"), generated)
        .expect("write OUT_DIR/embedded_artifacts.rs");
}

fn generate_module(resolved: &[Option<ResolvedArtifact>]) -> String {
    let mut s = String::new();
    s.push_str("// @generated by loader-gui/build.rs — do not edit by hand.\n\n");

    for art in resolved.iter().flatten() {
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

    let entry_expr = |idx: usize, category: &str, optional: bool| -> String {
        match &resolved[idx] {
            Some(art) => {
                let inner = format!(
                    "loader_core::EmbeddedFile {{ name: \"{fname}\", category: loader_core::EmbeddedCategory::{category}, bytes: {cname}, expected_len: {cname}_LEN, expected_sha256: {cname}_SHA256 }}",
                    fname = art.file_name,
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
        "    uefi_boot_standalone: {},\n",
        entry_expr(0, "Standalone", false)
    ));
    s.push_str(&format!(
        "    hva_intel: {},\n",
        entry_expr(1, "Standalone", false)
    ));
    s.push_str(&format!(
        "    hva_amd: {},\n",
        entry_expr(2, "Standalone", false)
    ));
    s.push_str(&format!(
        "    usermode_exe: {},\n",
        entry_expr(3, "Standalone", false)
    ));
    s.push_str(&format!(
        "    load_bcd_ps1: {},\n",
        entry_expr(4, "Script", true)
    ));
    s.push_str(&format!(
        "    unload_bcd_ps1: {},\n",
        entry_expr(5, "Script", true)
    ));
    s.push_str(&format!(
        "    sc_ib_loader: {},\n",
        entry_expr(6, "SecureChain", true)
    ));
    s.push_str(&format!(
        "    sc_uefi_boot_ib_payload: {},\n",
        entry_expr(7, "SecureChain", true)
    ));
    s.push_str(&format!(
        "    sc_ib_install: {},\n",
        entry_expr(8, "SecureChain", true)
    ));
    s.push_str(&format!(
        "    sc_ib_tcg_dump: {},\n",
        entry_expr(9, "SecureChain", true)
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
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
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

    let mut chunks = data.chunks_exact(64);
    for chunk in chunks.by_ref() {
        let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
        compress(&mut state, block);
    }

    let rem = chunks.remainder();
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
