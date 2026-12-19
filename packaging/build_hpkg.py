#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build an installable RenkuOS `.hpkg` bundle (`rsl-<version>-1-x86_64.hpkg`).

Stages cross-compiled host binaries (`vmm-cli`, `rsld`, `rsl`, `rsl-gui`, `rsl-tray`),
guest assets (`rsl-agent`, `rsl-bootstrap.cpio.gz`, slim `vmlinux-6.6.14`), and the
user-session `launch_daemon` job (`data/user_launch/rsl`), then invokes the `package create` tool.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

VMM_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RENKU_SYSROOT = Path(
    os.environ.get("RENKU_SYSROOT")
    or os.environ.get("HAIKU_NVMM")
    or str(VMM_ROOT.parent / "haiku-nvmm")
)

PACKAGE_INFO_TEMPLATE = """\
name\t\t\trsl
version\t\t\t{version}-1
architecture\t\tx86_64
summary\t\t\t"Renku Subsystem for Linux (RSL) — NVMM VMM & WSL2/WSLg Linux subsystem"
description\t\t"Run multi-core Linux shells, servers, and native Wayland GUI apps (including Chrome) on RenkuOS via NVMM with thin QCOW2 disks, zero-copy IVSHMEM framebuffers, audio/clipboard sync, and Deskbar integration."
packager\t\t"RenkuOS Contributors <dev@renkuos.org>"
vendor\t\t\t"RenkuOS"
licenses {{
\t"MIT"
}}
copyrights {{
\t"2026 RenkuOS Contributors"
}}
urls {{
\t"https://renkuos.org"
}}
provides {{
\trsl = {version}
\tcmd:rsl = {version}
\tcmd:rsld = {version}
\tcmd:vmm_cli = {version}
\tcmd:rsl_gui = {version}
}}
requires {{
\thaiku >= r1~beta5
\tcmd:curl
}}
"""


def find_package_tool(renku_sysroot: Path) -> Path:
    native = shutil.which("package")
    if native:
        return Path(native)
    cross = (
        renku_sysroot
        / "generated.x86_64/objects/linux/x86_64/release/tools/package/package"
    )
    if cross.is_file():
        return cross
    sys.exit(
        f"ERROR: `package` tool not found in PATH or '{cross}'. "
        "Set RENKU_SYSROOT (or HAIKU_NVMM) or run on RenkuOS."
    )


def copy_exec(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    dst.chmod(0o755)


def default_version() -> str:
    try:
        tag = subprocess.check_output(
            ["git", "describe", "--tags", "--abbrev=0", "--match", "v*.*.*"],
            cwd=VMM_ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if tag.startswith("v"):
            return tag[1:]
    except Exception:
        pass
    return "0.1.0"


def main() -> None:
    ap = argparse.ArgumentParser(description="Build rsl-*.hpkg for RenkuOS")
    ap.add_argument(
        "--version",
        default=default_version(),
        help="Package version (default: latest vX.Y.Z git tag, or 0.1.0)",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output .hpkg path (default: target/rsl-<version>-1-x86_64.hpkg)",
    )
    ap.add_argument(
        "--no-kernel",
        action="store_true",
        help="Omit kernels/vmlinux-7.3.9 / vmlinux-6.6.14 (smaller package if kernel is provided separately)",
    )
    ap.add_argument(
        "--no-bootstrap",
        action="store_true",
        help="Omit target/rsl-bootstrap.cpio.gz (breaks first-run auto-provisioning if omitted)",
    )
    args = ap.parse_args()

    out_hpkg = args.output or (VMM_ROOT / "target" / f"rsl-{args.version}-1-x86_64.hpkg")
    out_hpkg.parent.mkdir(parents=True, exist_ok=True)
    pkg_tool = find_package_tool(DEFAULT_RENKU_SYSROOT)

    renku_rel = VMM_ROOT / "target/x86_64-unknown-haiku/release"
    musl_rel = VMM_ROOT / "target/x86_64-unknown-linux-musl/release"

    tray_bin = renku_rel / "rsl-tray"
    if not tray_bin.is_file():
        candidates = sorted(
            (p for p in (VMM_ROOT / "target").rglob("rsl-tray") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if candidates:
            tray_bin = candidates[0]

    required_bins = {
        "bin/vmm-cli": renku_rel / "vmm-cli",
        "bin/rsld": renku_rel / "rsld",
        "bin/rsl": renku_rel / "rsl",
        "bin/rsl-gui": renku_rel / "rsl-gui",
        "data/rsl/rsl-tray": tray_bin,
        "data/rsl/rsl-agent": musl_rel / "rsl-agent",
    }
    for rel_dst, src in required_bins.items():
        if not src.is_file():
            sys.exit(f"ERROR: missing required binary '{src}' for '{rel_dst}'")

    with tempfile.TemporaryDirectory(prefix="rsl-hpkg-") as tmp:
        stage = Path(tmp)
        for rel_dst, src in required_bins.items():
            copy_exec(src, stage / rel_dst)

        # Install user-session launch_daemon job (`data/user_launch/` is read by RenkuOS user launch_daemon)
        launch_src = VMM_ROOT / "packaging/rsl.launch"
        launch_dst = stage / "data/user_launch/rsl"
        launch_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(launch_src, launch_dst)

        # Guest bootstrap initramfs (required for first-run QCOW2 auto-provisioning)
        if not args.no_bootstrap:
            bootstrap = VMM_ROOT / "target/rsl-bootstrap.cpio.gz"
            if not bootstrap.is_file():
                sys.exit(
                    f"ERROR: missing required guest bootstrap initramfs '{bootstrap}' "
                    "(run `python3 scripts/build_bootstrap_initrd.py -o target/rsl-bootstrap.cpio.gz` first, "
                    "or pass --no-bootstrap)"
                )
            shutil.copy2(bootstrap, stage / "data/rsl/rsl-bootstrap.cpio.gz")

        if not args.no_kernel:
            for kname in ("vmlinux-7.3.9", "vmlinux-6.6.14"):
                kernel = (VMM_ROOT / "kernels" / kname).resolve()
                if kernel.is_file():
                    shutil.copy2(kernel, stage / "data/rsl" / kname)
                    break

        # Optional VirGL 3D runtime libraries (libepoxy + libvirglrenderer) for VirtIO-GPU 3D
        renku_prefix_lib = VMM_ROOT / "scripts/vm_build/renku-prefix/lib"
        if renku_prefix_lib.is_dir():
            lib_dst = stage / "lib"
            for name in ("libepoxy.so.0.0.0", "libvirglrenderer.so.1.8.9"):
                src_lib = renku_prefix_lib / name
                if src_lib.is_file():
                    copy_exec(src_lib, lib_dst / name)
            if (lib_dst / "libepoxy.so.0.0.0").is_file():
                os.symlink("libepoxy.so.0.0.0", lib_dst / "libepoxy.so.0")
                os.symlink("libepoxy.so.0", lib_dst / "libepoxy.so")
            if (lib_dst / "libvirglrenderer.so.1.8.9").is_file():
                os.symlink("libvirglrenderer.so.1.8.9", lib_dst / "libvirglrenderer.so.1")
                os.symlink("libvirglrenderer.so.1", lib_dst / "libvirglrenderer.so")

        (stage / ".PackageInfo").write_text(
            PACKAGE_INFO_TEMPLATE.format(version=args.version), encoding="utf-8"
        )

        if out_hpkg.exists():
            out_hpkg.unlink()
        subprocess.run(
            [str(pkg_tool), "create", "-C", str(stage), str(out_hpkg)],
            check=True,
        )

    size_mib = out_hpkg.stat().st_size / (1024 * 1024)
    print(f"Built {out_hpkg} ({size_mib:.1f} MiB)")
    subprocess.run([str(pkg_tool), "list", str(out_hpkg)], check=True)


if __name__ == "__main__":
    main()
