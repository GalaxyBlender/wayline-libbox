//! Links the native library.
//!
//! With `WLBOX_NATIVE_LIB_DIR` set, links the prebuilt library found there:
//! `libwlbox.a` statically, otherwise the shared library (or the import
//! library on Windows). Without it, builds `native/` as a static archive with
//! Go for the Cargo target, using the C compiler the `cc` crate selects for
//! cross targets.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=WLBOX_NATIVE_LIB_DIR");
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let native = manifest.join("../native");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();

    let lib_dir = match env::var_os("WLBOX_NATIVE_LIB_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => build_with_go(&native, &target_os),
    };
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    if lib_dir.join("libwlbox.a").exists() {
        println!("cargo:rustc-link-lib=static=wlbox");
        link_system_libraries(&target_os);
    } else {
        println!("cargo:rustc-link-lib=dylib=wlbox");
    }
    // Exposed to dependents as DEP_WLBOX_INCLUDE.
    println!("cargo:include={}", native.join("include").display());
}

fn build_with_go(native: &Path, target_os: &str) -> PathBuf {
    for input in [
        "cabi",
        "internal",
        "include",
        "go.mod",
        "go.sum",
        "BUILD_TAGS",
        "LDFLAGS",
    ] {
        println!("cargo:rerun-if-changed={}", native.join(input).display());
    }
    println!("cargo:rerun-if-env-changed=GO");
    let goos = match target_os {
        "linux" | "android" | "ios" => target_os,
        "macos" => "darwin",
        "windows" => panic!(
            "Windows links a prebuilt DLL: run `CC=x86_64-w64-mingw32-gcc tools/build-native.sh shared \
             windows/amd64` and set WLBOX_NATIVE_LIB_DIR to .local/native/windows-amd64"
        ),
        other => panic!("unsupported target OS {other}"),
    };
    let goarch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        other => panic!("unsupported target architecture {other}"),
    };

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let read = |name: &str| std::fs::read_to_string(native.join(name)).unwrap().trim().to_owned();
    let mut command = Command::new(env::var("GO").unwrap_or_else(|_| "go".into()));
    command
        .current_dir(native)
        .args(["build", "-buildmode=c-archive", "-trimpath", "-tags"])
        .arg(read("BUILD_TAGS"))
        .arg("-ldflags")
        .arg(read("LDFLAGS"))
        .arg("-o")
        .arg(out.join("libwlbox.a"))
        .arg("./cabi")
        .env("CGO_ENABLED", "1")
        .env("GOOS", goos)
        .env("GOARCH", goarch);
    if env::var("TARGET").unwrap() != env::var("HOST").unwrap() {
        let compiler = cc::Build::new().get_compiler();
        let flags = compiler
            .args()
            .iter()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        command
            .env("CC", compiler.path())
            .env("CGO_CFLAGS", &flags)
            .env("CGO_LDFLAGS", &flags);
    }
    let status = command
        .status()
        .expect("run go; install Go or set WLBOX_NATIVE_LIB_DIR");
    assert!(status.success(), "go build of the native library failed");
    out
}

fn link_system_libraries(target_os: &str) {
    let libraries: &[&str] = match target_os {
        "linux" => &["pthread", "dl", "m", "resolv"],
        "android" => &["log", "dl", "m"],
        "macos" | "ios" => &["resolv"],
        _ => &[],
    };
    for library in libraries {
        println!("cargo:rustc-link-lib={library}");
    }
    // Go leaves its own framework flags out of an archive.
    let frameworks: &[&str] = match target_os {
        "macos" => &["CoreFoundation", "Foundation", "IOKit", "Network", "Security"],
        "ios" => &["CoreFoundation", "Foundation", "Network", "Security", "UIKit"],
        _ => &[],
    };
    for framework in frameworks {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
