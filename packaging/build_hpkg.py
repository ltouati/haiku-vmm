#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build an installable Haiku/RenkuOS `.hpkg` bundle (`rsl-<version>-1-x86_64.hpkg`).

Stages cross-compiled host binaries (`vmm-cli`, `rsld`, `rsl`, `rsl-gui`, `rsl-tray`),
guest assets (`rsl-agent`, `rsl-bootstrap.cpio.gz`, slim `vmlinux-6.6.14`), and the
user-session `launch_daemon` job (`data/user_launch/rsl`), then invokes Haiku's `package create` tool.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

VMM_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_HAIKU_NVMM = Path(
    os.environ.get("HAIKU_NVMM", str(VMM_ROOT.parent / "haiku-nvmm"))
)

PACKAGE_INFO_TEMPLATE = """\
name\t\t\trsl
version\t\t\t{version}-1
architecture\t\tx86_64
summary\t\t\t"Renku Subsystem for Linux (RSL) — NVMM VMM & WSL2/WSLg Linux subsystem"
description\t\t"Run multi-core Linux shells, servers, and native Wayland GUI apps (including Chrome) on RenkuOS/Haiku via NVMM with thin QCOW2 disks, zero-copy IVSHMEM framebuffers, audio/clipboard sync, and Deskbar integration."
packager\t\t"RenkuOS / Haiku VMM Contributors <dev@renkuos.org>"
vendor\t\t\t"RenkuOS"
licenses {{
\t"MIT"
}}
copyrights {{
\t"2026 RenkuOS / Haiku VMM Contributors"
}}
urls {{
\t"https://github.com/ltouati/haiku-vmm"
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


def find_package_tool(haiku_nvmm: Path) -> Path:
    native = shutil.which("package")
    if native:
        return Path(native)
    cross = (
        haiku_nvmm
        / "generated.x86_64/objects/linux/x86_64/release/tools/package/package"
    )
    if cross.is_file():
        return cross
    sys.exit(
        f"ERROR: Haiku `package` tool not found in PATH or '{cross}'. "
        "Set HAIKU_NVMM or run on Haiku."
    )


def copy_exec(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    dst.chmod(0o755)


def main() -> None:
    ap = argparse.ArgumentParser(description="Build rsl-*.hpkg for Haiku/RenkuOS")
    ap.add_argument("--version", default="0.1.0", help="Package version (default: 0.1.0)")
    ap.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output .hpkg path (default: target/rsl-<version>-1-x86_64.hpkg)",
    )
    ap.add_argument(
        "--no-kernel",
        action="store_true",
        help="Omit kernels/vmlinux-6.6.14 (smaller package if kernel is provided separately)",
    )
    args = ap.parse_args()

    out_hpkg = args.output or (VMM_ROOT / "target" / f"rsl-{args.version}-1-x86_64.hpkg")
    out_hpkg.parent.mkdir(parents=True, exist_ok=True)
    pkg_tool = find_package_tool(DEFAULT_HAIKU_NVMM)

    haiku_rel = VMM_ROOT / "target/x86_64-unknown-haiku/release"
    musl_rel = VMM_ROOT / "target/x86_64-unknown-linux-musl/release"

    required_bins = {
        "bin/vmm-cli": haiku_rel / "vmm-cli",
        "bin/rsld": haiku_rel / "rsld",
        "bin/rsl": haiku_rel / "rsl",
        "bin/rsl-gui": haiku_rel / "rsl-gui",
        "data/rsl/rsl-tray": haiku_rel / "rsl-tray",
        "data/rsl/rsl-agent": musl_rel / "rsl-agent",
    }
    for rel_dst, src in required_bins.items():
        if not src.is_file():
            sys.exit(f"ERROR: missing required binary '{src}' for '{rel_dst}'")

    with tempfile.TemporaryDirectory(prefix="rsl-hpkg-") as tmp:
        stage = Path(tmp)
        for rel_dst, src in required_bins.items():
            copy_exec(src, stage / rel_dst)

        # Install user-session launch_daemon job (`data/user_launch/` is read by Haiku's user launch_daemon)
        launch_src = VMM_ROOT / "packaging/rsl.launch"
        launch_dst = stage / "data/user_launch/rsl"
        launch_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(launch_src, launch_dst)

        # Optional guest bootstrap initramfs & slim Linux 6.6.14 kernel
        bootstrap = VMM_ROOT / "target/rsl-bootstrap.cpio.gz"
        if bootstrap.is_file():
            shutil.copy2(bootstrap, stage / "data/rsl/rsl-bootstrap.cpio.gz")

        kernel = (VMM_ROOT / "kernels/vmlinux-6.6.14").resolve()
        if not args.no_kernel and kernel.is_file():
            shutil.copy2(kernel, stage / "data/rsl/vmlinux-6.6.14")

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
