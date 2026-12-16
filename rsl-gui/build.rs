// SPDX-License-Identifier: MIT
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn resolve_devel_headers_root(nvmm: &str) -> String {
    let direct = format!("{nvmm}/develop/headers");
    if Path::new(&direct).is_dir() {
        return direct;
    }
    format!(
        "{nvmm}/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/headers"
    )
}

fn haiku_devel_headers(nvmm: &str) -> Vec<String> {
    let devel_hdr = resolve_devel_headers_root(nvmm);
    [
        "",
        "/os",
        "/os/app",
        "/os/interface",
        "/os/media",
        "/os/support",
        "/os/kernel",
        "/os/storage",
        "/os/translation",
        "/os/device",
        "/os/drivers",
        "/os/add-ons/graphics",
        "/posix",
        "/gnu",
        "/bsd",
    ]
    .iter()
    .map(|sub| format!("{devel_hdr}{sub}"))
    .collect()
}

fn resolve_lib_dirs(nvmm: &str) -> (String, String, Option<String>) {
    let direct_devel = format!("{nvmm}/develop/lib");
    let direct_sys = format!("{nvmm}/lib");
    if Path::new(&direct_devel).is_dir() && Path::new(&direct_sys).is_dir() {
        return (direct_devel, direct_sys, None);
    }
    let devel_lib = format!(
        "{nvmm}/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/lib"
    );
    let sys_lib = format!(
        "{nvmm}/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku.hpkg/contents/lib"
    );
    let gcc_lib = format!(
        "{nvmm}/generated.x86_64/build_packages/gcc_syslibs-13.3.0_2023_08_10-6-x86_64/lib"
    );
    (devel_lib, sys_lib, Some(gcc_lib))
}

fn find_profile_dir(out_dir: &Path) -> Option<PathBuf> {
    // OUT_DIR is typically .../target/<triple>/<profile>/build/<crate>-<hash>/out
    let profile = env::var("PROFILE").ok()?;
    let candidate = out_dir.ancestors().nth(3)?;
    if candidate.file_name().and_then(|s| s.to_str()) == Some(profile.as_str()) {
        Some(candidate.to_path_buf())
    } else {
        None
    }
}

fn main() {
    for src in [
        "native/be_shim.cpp",
        "native/rsl_tray.cpp",
        "native/rsl_tray_protocol.h",
        "native/rsl_icon_hvif.h",
        "native/rsl_icon.rdef",
        "native/rsl_tray.rdef",
    ] {
        println!("cargo:rerun-if-changed={src}");
    }
    println!("cargo:rerun-if-env-changed=RENKU_SYSROOT");
    println!("cargo:rerun-if-env-changed=HAIKU_NVMM");
    println!("cargo:rerun-if-env-changed=HAIKU_GXX");
    println!("cargo:rerun-if-env-changed=HAIKU_AR");
    println!("cargo:rerun-if-env-changed=HAIKU_RC");
    println!("cargo:rerun-if-env-changed=HAIKU_XRES");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "haiku" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let obj_path = out_dir.join("be_shim.o");
    let lib_path = out_dir.join("libbe_shim.a");

    let host_os = env::var("HOST").unwrap_or_default();
    let is_native_haiku = host_os.contains("haiku");
    let nvmm = env::var("RENKU_SYSROOT")
        .or_else(|_| env::var("HAIKU_NVMM"))
        .unwrap_or_else(|_| "/home/ltouati/projects/haiku/haiku-nvmm".to_owned());

    let gxx_bin = if let Ok(explicit) = env::var("HAIKU_GXX") {
        explicit
    } else if is_native_haiku {
        "g++".to_owned()
    } else {
        let local_cross =
            format!("{nvmm}/generated.x86_64/cross-tools-x86_64/bin/x86_64-unknown-haiku-g++");
        if Path::new(&local_cross).is_file() {
            local_cross
        } else {
            "x86_64-unknown-haiku-g++".to_owned()
        }
    };

    // 1. Compile native/be_shim.cpp -> libbe_shim.a (RTTI enabled — required by libbe.so!).
    let mut cxx = Command::new(&gxx_bin);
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
        for dir in haiku_devel_headers(&nvmm) {
            cxx.arg("-idirafter").arg(dir);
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
        let local_ar =
            format!("{nvmm}/generated.x86_64/cross-tools-x86_64/bin/x86_64-unknown-haiku-ar");
        if Path::new(&local_ar).is_file() {
            local_ar
        } else {
            "x86_64-unknown-haiku-ar".to_owned()
        }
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

    // 2. Compile Deskbar replicant add-on `rsl-tray` (-shared -fPIC, RTTI enabled).
    let tray_out = out_dir.join("rsl-tray");
    let mut tray_cxx = Command::new(&gxx_bin);
    tray_cxx
        .args([
            "-std=c++17",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fno-exceptions",
            "-shared",
            "-fPIC",
            "native/rsl_tray.cpp",
            "-o",
        ])
        .arg(&tray_out);
    if !is_native_haiku {
        for dir in haiku_devel_headers(&nvmm) {
            tray_cxx.arg("-idirafter").arg(dir);
        }
        let (devel_lib, sys_lib, gcc_lib) = resolve_lib_dirs(&nvmm);
        tray_cxx
            .arg(format!("-B{devel_lib}"))
            .arg(format!("-L{devel_lib}"))
            .arg(format!("-L{sys_lib}"));
        if let Some(ref g) = gcc_lib
            && Path::new(g).is_dir()
        {
            tray_cxx.arg(format!("-L{g}"));
        }
    }
    tray_cxx.args(["-lbe", "-lroot", "-lstdc++"]);
    let tray_status = tray_cxx
        .status()
        .expect("failed to invoke C++ compiler for native/rsl_tray.cpp");
    assert!(
        tray_status.success(),
        "compiling native/rsl_tray.cpp failed with {tray_status}"
    );

    // 3. Compile HVIF icon resources (.rdef -> .rsrc) and attach to `rsl-tray`.
    let rc_bin = if let Ok(explicit) = env::var("HAIKU_RC") {
        explicit
    } else if is_native_haiku {
        "rc".to_owned()
    } else {
        format!("{nvmm}/generated.x86_64/objects/linux/x86_64/release/tools/rc/rc")
    };
    let xres_bin = if let Ok(explicit) = env::var("HAIKU_XRES") {
        explicit
    } else if is_native_haiku {
        "xres".to_owned()
    } else {
        format!("{nvmm}/generated.x86_64/objects/linux/x86_64/release/tools/xres")
    };

    let gui_rsrc = out_dir.join("rsl_icon.rsrc");
    let tray_rsrc = out_dir.join("rsl_tray.rsrc");
    if Path::new(&rc_bin).exists() || is_native_haiku {
        let st1 = Command::new(&rc_bin)
            .arg("-o")
            .arg(&gui_rsrc)
            .arg("native/rsl_icon.rdef")
            .status()
            .expect("failed to invoke RenkuOS rc for rsl_icon.rdef");
        assert!(st1.success(), "rc rsl_icon.rdef failed with {st1}");

        let st2 = Command::new(&rc_bin)
            .arg("-o")
            .arg(&tray_rsrc)
            .arg("native/rsl_tray.rdef")
            .status()
            .expect("failed to invoke RenkuOS rc for rsl_tray.rdef");
        assert!(st2.success(), "rc rsl_tray.rdef failed with {st2}");

        if Path::new(&xres_bin).exists() || is_native_haiku {
            let xst = Command::new(&xres_bin)
                .arg("-o")
                .arg(&tray_out)
                .arg(&tray_rsrc)
                .status()
                .expect("failed to invoke RenkuOS xres for rsl-tray");
            assert!(xst.success(), "xres rsl-tray failed with {xst}");
        }
    }

    // Copy `rsl-tray` and `rsl_icon.rsrc` next to the cargo output binaries so deployment is effortless.
    if let Some(profile_dir) = find_profile_dir(&out_dir) {
        let _ = fs::copy(&tray_out, profile_dir.join("rsl-tray"));
        if gui_rsrc.exists() {
            let _ = fs::copy(&gui_rsrc, profile_dir.join("rsl_icon.rsrc"));
        }
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=be_shim");
    println!("cargo:rustc-link-lib=dylib=be");
    println!("cargo:rustc-link-lib=dylib=media");
    println!("cargo:rustc-link-lib=dylib=translation");
    println!("cargo:rustc-link-lib=dylib=stdc++");
}
