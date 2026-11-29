use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());

    // XKCP source tree. Defaults to the pinned git submodule; override with
    // XKCP_DIR to point at an existing checkout/installation.
    let custom_xkcp_dir = std::env::var_os("XKCP_DIR").is_some();
    let xkcp_dir = std::env::var("XKCP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest.join("third_party/xkcp"));

    if !xkcp_dir.join("Makefile").exists() {
        panic!(
            "XKCP not found at {:?}.\n\
             Initialise the submodule first:\n    git submodule update --init --depth 1\n\
             or set XKCP_DIR to an existing XKCP checkout.",
            xkcp_dir
        );
    }

    let target = std::env::var("XKCP_TARGET").unwrap_or_else(|_| "x86-64".to_string());
    let lib_dir = xkcp_dir.join("bin").join(&target);
    let lib = lib_dir.join("libXKCP.a");
    let header_dir = lib_dir.join("libXKCP.a.headers");

    // Always let `make` verify libXKCP.a for the vendored submodule so
    // submodule updates never silently link a stale archive; for a custom
    // XKCP_DIR, only build if libXKCP.a is missing (it may be prebuilt/read-only).
    if !custom_xkcp_dir || !lib.exists() {
        let status = Command::new("make")
            .arg(format!("{target}/libXKCP.a"))
            .current_dir(&xkcp_dir)
            .status()
            .unwrap_or_else(|e| panic!("failed to spawn `make` for XKCP: {e}"));
        if !status.success() {
            panic!(
                "building XKCP failed (make {target}/libXKCP.a in {:?}). \
                 Ensure make/gcc/xsltproc are installed.",
                xkcp_dir
            );
        }
    }

    if !lib.exists() || !header_dir.exists() {
        panic!(
            "expected {:?} and {:?} after building XKCP",
            lib, header_dir
        );
    }

    // Compile the C shim against the freshly built XKCP headers.
    cc::Build::new()
        .file("c_shim/suw_ffi.c")
        .include(&header_dir)
        .opt_level(3)
        .compile("suw_ffi");

    // Link the static XKCP library.
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=XKCP");

    println!("cargo:rerun-if-changed=c_shim/suw_ffi.c");
    println!("cargo:rerun-if-changed={}", Path::new("build.rs").display());
    println!("cargo:rerun-if-changed={}", xkcp_dir.join("Makefile").display());
    let dot_git = xkcp_dir.join(".git");
    if dot_git.is_file() {
        println!("cargo:rerun-if-changed={}", dot_git.display());
        if let Ok(content) = std::fs::read_to_string(&dot_git) {
            if let Some(rel) = content.trim().strip_prefix("gitdir:") {
                let gitdir = xkcp_dir.join(rel.trim());
                let head = gitdir.join("HEAD");
                if head.exists() {
                    println!("cargo:rerun-if-changed={}", head.display());
                }
            }
        }
    } else if dot_git.is_dir() {
        let head = dot_git.join("HEAD");
        if head.exists() {
            println!("cargo:rerun-if-changed={}", head.display());
        }
    }
    println!("cargo:rerun-if-env-changed=XKCP_DIR");
    println!("cargo:rerun-if-env-changed=XKCP_TARGET");
}
