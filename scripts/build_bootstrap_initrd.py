#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build the tiny self-contained Linux bootstrap initramfs (`hsl-bootstrap.cpio.gz`).

When `hsld` boots for the first time and the target `.qcow2` disk does not yet
exist, `hsld` creates a thin-provisioned 64 GiB QCOW2 disk, stages a Linux
rootfs tarball + `hsl-agent` binary in a temporary directory shared over
VirtIO-9P (`tag=stage`), and boots `vmm-cli --initrd hsl-bootstrap.cpio.gz`.

Inside the VM, `/init`:
  1. Waits for `/dev/vda` and mounts the host staging directory at `/stage`.
  2. Formats `/dev/vda` as ext4 (with lazy init + nodiscard for instant thin provisioning).
  3. Extracts `/stage/rootfs.tar*` onto `/target`.
  4. Installs `/stage/hsl-agent` -> `/target/sbin/hsl-agent` (and optional `wl_demo`).
  5. Writes baseline `/etc/resolv.conf`, `/etc/hosts`, `/etc/hostname` and mountpoints.
  6. Unmounts cleanly, writes `/stage/.provision_ok`, and powers off via ACPI S5.
"""

import argparse
import gzip
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

INIT_SCRIPT = r"""#!/bin/sh
set -u

export PATH=/bin:/sbin:/usr/bin:/usr/sbin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

fail() {
    echo "hsl-bootstrap ERROR: $1"
    if [ -d /stage ]; then
        printf '%s\n' "$1" > /stage/.provision_err 2>/dev/null || true
        sync
        umount /stage 2>/dev/null || true
    fi
    sync
    poweroff -f
    sleep 5
    exit 1
}

echo "hsl-bootstrap: waiting for /dev/vda..."
i=0
while [ ! -b /dev/vda ] && [ "$i" -lt 50 ]; do
    usleep 100000 2>/dev/null || sleep 1
    i=$((i + 1))
done
[ -b /dev/vda ] || fail "/dev/vda block device did not appear"

mkdir -p /stage /target
mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=loose stage /stage \
    || fail "failed to mount VirtIO-9P stage share"

echo "hsl-bootstrap: formatting /dev/vda as ext4..."
/sbin/mke2fs -t ext4 -F -q \
    -E lazy_itable_init=1,lazy_journal_init=1,nodiscard \
    -L hsl-root /dev/vda \
    || fail "mke2fs failed on /dev/vda"

mount -t ext4 /dev/vda /target || fail "failed to mount new ext4 rootfs"

ROOTFS_TAR=""
for cand in /stage/rootfs.tar.gz /stage/rootfs.tgz /stage/rootfs.tar.xz /stage/rootfs.tar.bz2 /stage/rootfs.tar; do
    if [ -f "$cand" ]; then
        ROOTFS_TAR="$cand"
        break
    fi
done
[ -n "$ROOTFS_TAR" ] || fail "no rootfs tarball found in /stage"

echo "hsl-bootstrap: extracting $ROOTFS_TAR..."
case "$ROOTFS_TAR" in
    *.tar.gz|*.tgz)
        gunzip -c "$ROOTFS_TAR" | tar -xpf - -C /target || fail "failed to extract gzip rootfs tarball"
        ;;
    *.tar.xz)
        xzcat "$ROOTFS_TAR" | tar -xpf - -C /target || fail "failed to extract xz rootfs tarball"
        ;;
    *.tar.bz2)
        bzcat "$ROOTFS_TAR" | tar -xpf - -C /target || fail "failed to extract bzip2 rootfs tarball"
        ;;
    *.tar)
        tar -xpf "$ROOTFS_TAR" -C /target || fail "failed to extract tar rootfs"
        ;;
esac

if [ -f /stage/hsl-agent ]; then
    echo "hsl-bootstrap: installing /sbin/hsl-agent..."
    mkdir -p /target/sbin
    cp /stage/hsl-agent /target/sbin/hsl-agent || fail "failed to install /sbin/hsl-agent"
    chmod 0755 /target/sbin/hsl-agent
fi

if [ -f /stage/wl_demo ]; then
    mkdir -p /target/usr/local/bin
    cp /stage/wl_demo /target/usr/local/bin/wl_demo || true
    chmod 0755 /target/usr/local/bin/wl_demo || true
fi

mkdir -p /target/etc /target/proc /target/sys /target/dev /target/dev/pts /target/dev/shm \
         /target/tmp /target/tmp/.X11-unix /target/run/user/0 /target/mnt/boot
chmod 1777 /target/tmp /target/tmp/.X11-unix
chmod 0700 /target/run/user/0

printf 'nameserver 10.0.2.3\n' > /target/etc/resolv.conf
if [ ! -f /target/etc/hosts ]; then
    printf '127.0.0.1 localhost hsl\n::1 localhost ip6-localhost ip6-loopback\n' > /target/etc/hosts
fi
if [ ! -f /target/etc/hostname ]; then
    printf 'hsl\n' > /target/etc/hostname
fi

sync
umount /target || fail "failed to unmount /target"
echo "OK" > /stage/.provision_ok
sync
umount /stage || true

echo "hsl-bootstrap: provisioning complete, powering off."
sync
poweroff -f
sleep 5
"""


def find_shared_libs(binary: str) -> list[tuple[str, str]]:
    """Return list of (dest_rel_path, real_host_path) for all shared libs needed by binary."""
    out = subprocess.check_output(["ldd", binary], text=True)
    libs: list[tuple[str, str]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or "linux-vdso" in line:
            continue
        m = re.search(r"=>\s+(\S+)\s+\(", line)
        if m:
            path = m.group(1)
            libs.append((path.lstrip("/"), os.path.realpath(path)))
        else:
            m2 = re.match(r"(/\S+)\s+\(", line)
            if m2:
                path = m2.group(1)
                libs.append((path.lstrip("/"), os.path.realpath(path)))
    return libs


def build_initrd(output: Path) -> None:
    busybox = shutil.which("busybox")
    mke2fs = shutil.which("mke2fs") or "/usr/sbin/mke2fs"
    if not busybox or not os.path.exists(busybox):
        sys.exit("ERROR: static busybox binary not found on host")
    if not os.path.exists(mke2fs):
        sys.exit("ERROR: mke2fs binary not found on host")

    with tempfile.TemporaryDirectory(prefix="hsl-bootstrap-") as tmpdir:
        root = Path(tmpdir)
        for d in ["bin", "sbin", "usr/bin", "usr/sbin", "etc", "proc", "sys", "dev", "lib", "lib64", "stage", "target"]:
            (root / d).mkdir(parents=True, exist_ok=True)

        # Copy static busybox and create essential applet symlinks.
        bb_dst = root / "bin" / "busybox"
        shutil.copy2(busybox, bb_dst)
        bb_dst.chmod(0o755)
        applets = [
            "sh", "ash", "mount", "umount", "mkdir", "cp", "chmod", "cat", "echo",
            "printf", "tar", "gunzip", "zcat", "xzcat", "bzcat", "sync", "poweroff",
            "sleep", "usleep", "ls", "rm", "mv", "ln", "test", "[",
        ]
        for app in applets:
            link = root / "bin" / app
            if not link.exists():
                link.symlink_to("busybox")

        # Copy mke2fs + its shared libraries + /etc/mke2fs.conf.
        mke2fs_dst = root / "sbin" / "mke2fs"
        shutil.copy2(mke2fs, mke2fs_dst)
        mke2fs_dst.chmod(0o755)

        if os.path.exists("/etc/mke2fs.conf"):
            shutil.copy2("/etc/mke2fs.conf", root / "etc" / "mke2fs.conf")

        for dest_rel, real_path in find_shared_libs(mke2fs):
            dst = root / dest_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.exists():
                shutil.copy2(real_path, dst)

        # Write /init
        init_path = root / "init"
        init_path.write_text(INIT_SCRIPT, encoding="utf-8")
        init_path.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

        # Build cpio newc archive deterministically and gzip-compress it.
        output.parent.mkdir(parents=True, exist_ok=True)
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            filenames.sort()
            rel_dir = os.path.relpath(dirpath, root)
            if rel_dir != ".":
                files.append(rel_dir)
            for fn in filenames:
                files.append(os.path.relpath(os.path.join(dirpath, fn), root))
        cpio_proc = subprocess.run(
            ["cpio", "-o", "-H", "newc", "--quiet", "-R", "0:0"],
            input=("\n".join(files) + "\n").encode("utf-8"),
            cwd=root,
            stdout=subprocess.PIPE,
            check=True,
        )
        with open(output, "wb") as raw_out:
            with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=raw_out, mtime=0) as gz:
                gz.write(cpio_proc.stdout)

    size_kib = output.stat().st_size / 1024.0
    print(f"Built {output} ({size_kib:.1f} KiB)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build HSL bootstrap initramfs")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("target/hsl-bootstrap.cpio.gz"),
        help="Output cpio.gz path",
    )
    args = parser.parse_args()
    build_initrd(args.output)


if __name__ == "__main__":
    main()
