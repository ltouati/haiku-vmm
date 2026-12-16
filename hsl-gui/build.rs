// SPDX-License-Identifier: MIT
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=native/be_shim.cpp");
    println!("cargo:rerun-if-env-changed=HAIKU_NVMM");
    println!("cargo:rerun-if-env-changed=HAIKU_GXX");
    println!("cargo:rerun-if-env-changed=HAIKU_AR");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "haiku" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let obj_path = out_dir.join("be_shim.o");
    let lib_path = out_dir.join("libbe_shim.a");

    let host_os = env::var("HOST").unwrap_or_default();
    let is_native_haiku = host_os.contains("haiku");

    let mut cxx = Command::new(if let Ok(explicit) = env::var("HAIKU_GXX") {
        explicit
    } else if is_native_haiku {
        "g++".to_owned()
    } else {
        let nvmm = env::var("HAIKU_NVMM")
            .unwrap_or_else(|_| "/home/ltouati/projects/haiku/haiku-nvmm".to_owned());
        format!("{nvmm}/generated.x86_64/cross-tools-x86_64/bin/x86_64-unknown-haiku-g++")
    });

    cxx.args([
        "-std=c++17",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fno-exceptions",
        "-c",
        "native/be_shim.cpp",
        "-o",
    ])
    .arg(&obj_path);

    if !is_native_haiku {
        let nvmm = env::var("HAIKU_NVMM")
            .unwrap_or_else(|_| "/home/ltouati/projects/haiku/haiku-nvmm".to_owned());
        let devel_hdr = format!(
            "{nvmm}/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/headers"
        );
        for sub in [
            "",
            "/os",
            "/os/app",
            "/os/interface",
            "/os/support",
            "/os/kernel",
            "/os/storage",
            "/os/device",
            "/os/drivers",
            "/os/add-ons/graphics",
            "/posix",
            "/gnu",
            "/bsd",
        ] {
            cxx.arg("-idirafter").arg(format!("{devel_hdr}{sub}"));
        }
    }

    let status = cxx
        .status()
        .expect("failed to invoke C++ compiler for native/be_shim.cpp");
    assert!(
        status.success(),
        "compiling native/be_shim.cpp failed with {status}"
    );

    let ar_bin = if let Ok(explicit) = env::var("HAIKU_AR") {
        explicit
    } else if is_native_haiku {
        "ar".to_owned()
    } else {
        let nvmm = env::var("HAIKU_NVMM")
            .unwrap_or_else(|_| "/home/ltouati/projects/haiku/haiku-nvmm".to_owned());
        format!("{nvmm}/generated.x86_64/cross-tools-x86_64/bin/x86_64-unknown-haiku-ar")
    };

    let ar_status = Command::new(ar_bin)
        .args(["crus"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to invoke ar for libbe_shim.a");
    assert!(
        ar_status.success(),
        "archiving libbe_shim.a failed with {ar_status}"
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=be_shim");
    println!("cargo:rustc-link-lib=dylib=be");
    println!("cargo:rustc-link-lib=dylib=stdc++");
}
