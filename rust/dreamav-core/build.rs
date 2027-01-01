//! Build script: optionally embed a local closed-source detection rule pack.
//!
//! The private pack is never part of the public repository (the directory is
//! git-ignored).  When a pack exists at `private/smart_pack.json` (or at the
//! path in `DREAMAV_PRIVATE_PACK`), it is copied into `OUT_DIR` and embedded in
//! the crate so the native engine can evaluate it.  A public checkout without
//! the directory still builds normally with an empty stub.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    let private_dir = manifest_dir.join("private");
    println!("cargo:rerun-if-changed={}", private_dir.display());

    let explicit = env::var("DREAMAV_PRIVATE_PACK").unwrap_or_default();
    let pack_path: Option<PathBuf> = if !explicit.trim().is_empty() {
        println!("cargo:rerun-if-env-changed=DREAMAV_PRIVATE_PACK");
        let path = PathBuf::from(explicit.trim());
        println!("cargo:rerun-if-changed={}", path.display());
        if !path.is_file() {
            panic!(
                "DREAMAV_PRIVATE_PACK points to a missing file: {}",
                path.display()
            );
        }
        Some(path)
    } else {
        let candidate = private_dir.join("smart_pack.json");
        println!("cargo:rerun-if-changed={}", candidate.display());
        candidate.is_file().then_some(candidate)
    };

    let generated = if let Some(path) = pack_path {
        let bytes = fs::read(&path).expect("read private rule pack");
        fs::write(out_dir.join("private_smart_pack.json"), &bytes)
            .expect("copy private rule pack into OUT_DIR");
        "// Embedded local rule pack (not tracked by git).\n\
         pub fn pack_json() -> Option<&'static str> {\n\
             Some(include_str!(\"private_smart_pack.json\"))\n\
         }\n"
            .to_string()
    } else {
        "// Public checkout: no local private rule pack.\n\
         pub fn pack_json() -> Option<&'static str> {\n\
             None\n\
         }\n"
            .to_string()
    };
    fs::write(out_dir.join("private_pack.rs"), generated).expect("write private_pack.rs");
}
