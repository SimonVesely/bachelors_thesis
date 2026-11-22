//! # Build script
//! ## About:
//! - Windows MSVC: delay-loads `wpcap.dll`, so FTPeek starts without Npcap and only the capture
//!   fails (proto_core::capture::live loads it at runtime)
//! - Windows without `dx bundle`: embeds `assets/icon/ftpeek.ico` into the exe
//!   (`dx bundle` sets DIOXUS_PRODUCT_NAME and embeds the icon itself)

fn main() {
    let windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if windows && msvc {
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:wpcap.dll");
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
    }
    git_hash();
    println!("cargo:rerun-if-env-changed=DIOXUS_PRODUCT_NAME");
    let dx_bundle = std::env::var_os("DIOXUS_PRODUCT_NAME").is_some();
    if windows && !dx_bundle {
        winresource::WindowsResource::new()
            .set_icon("assets/icon/ftpeek.ico")
            .compile()
            .expect("failed to embed the icon into FTPeek.exe");
    }
}

fn git_hash() {
    let hash = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=FTPEEK_GIT_HASH={hash}");

    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let git = std::path::Path::new(&manifest).join("../.git");
    for path in ["HEAD", "refs/heads", "packed-refs"] {
        let path = git.join(path);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}
