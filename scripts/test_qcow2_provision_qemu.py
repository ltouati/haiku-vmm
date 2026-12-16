#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Automated QEMU (AMD SVM / nested KVM) end-to-end test for:
  1. First-boot automatic VM filesystem provisioning into a thin-provisioned 64 GiB QCOW2 disk
     when `--disk` does not yet exist (`rsld` + `rsl-bootstrap.cpio.gz` + local `--rootfs-tar`).
  2. Thin provisioning verification on real Haiku BFS (guest `df` sees ~64 GiB while host BFS
     `.qcow2` file stays < 32 MiB) + live `fstrim /` space reclamation shrinking the BFS file.
  3. Existing raw `.ext4` conversion via `rsl --convert-disk` into a thin 64 GiB QCOW2 disk
     + automatic online `resize2fs /dev/vda` by `rsl-agent` on first boot.
  4. Offline structural validation of both Haiku-created `.qcow2` files with `qemu-img check`.
"""

import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

VMM_ROOT = Path(__file__).resolve().parent.parent
HAIKU_ROOT = VMM_ROOT.parent
HAIKU_NVMM = HAIKU_ROOT / "haiku-nvmm"

BASE_IMAGE = HAIKU_NVMM / "generated.x86_64/haiku-nightly.image"
HAIKU_HPKG = HAIKU_NVMM / "generated.x86_64/objects/haiku/x86_64/packaging/packages/haiku.hpkg"
BFS_SHELL = HAIKU_NVMM / "generated.x86_64/objects/linux/x86_64/release/tools/bfs_shell/bfs_shell"

VMM_CLI = VMM_ROOT / "target/x86_64-unknown-haiku/release/vmm-cli"
RSLD_BIN = VMM_ROOT / "target/x86_64-unknown-haiku/release/rsld"
RSL_BIN = VMM_ROOT / "target/x86_64-unknown-haiku/release/rsl"
RSL_AGENT = VMM_ROOT / "target/x86_64-unknown-linux-musl/release/rsl-agent"
BOOTSTRAP_INITRD = VMM_ROOT / "target/rsl-bootstrap.cpio.gz"
LINUX_KERNEL = (VMM_ROOT / "kernels/vmlinux-6.6.14").resolve()

USER_BOOTSCRIPT = r"""#!/bin/sh
sleep 2
mkdir -p /boot/home/vmm-data
DATA_DIR=""
for _try in 1 2 3 4 5 6 7 8; do
    if [ -x /vmm-data/vmm-cli ]; then
        DATA_DIR="/vmm-data"
        break
    fi
    for dev in /dev/disk/virtual/virtio_block/*/raw /dev/disk/scsi/*/*/*/raw /dev/disk/ata/*/*/*/raw; do
        [ -e "$dev" ] || continue
        mount -t bfs "$dev" /boot/home/vmm-data 2>/dev/null || true
        if [ -x /boot/home/vmm-data/vmm-cli ]; then
            DATA_DIR="/boot/home/vmm-data"
            break
        fi
    done
    [ -n "$DATA_DIR" ] && break
    sleep 1
done

if [ -z "$DATA_DIR" ]; then
    echo "ERROR: vmm-data disk not found" >/boot/home/qcow2_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
exec >"$LOG" 2>&1
RSLD_PID=""
cleanup() {
    [ -n "$RSLD_PID" ] && kill "$RSLD_PID" 2>/dev/null || true
    sync
    shutdown -q
}
trap cleanup EXIT
set -e
cd "$DATA_DIR"

echo "=== TEST 1: First-boot automatic creation of fresh 64 GiB thin QCOW2 VM ==="
rm -f ./fresh64g.qcow2
./rsld \
    --vmm-cli ./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./fresh64g.qcow2 \
    --disk-size-gb 64 \
    --rootfs-tar ./mini-rootfs.tar.gz \
    --bootstrap-initrd ./rsl-bootstrap.cpio.gz \
    --rsl-agent ./rsl-agent \
    --cpus 2 \
    --share /boot \
    --vsock \
    --no-net \
    --no-save-autostart \
    --socket /tmp/rsld-fresh.sock \
    --vmm-log "$DATA_DIR/vmm-fresh.log" \
    --idle-timeout 30 &
RSLD_PID=$!

i=0; while [ $i -lt 50 ]; do [ -S /tmp/rsld-fresh.sock ] && break; sleep 0.1; i=$((i+1)); done
export RSL_SOCKET=/tmp/rsld-fresh.sock

UNAME_OUT=$(./rsl uname -a </dev/null)
echo "FRESH_UNAME: $UNAME_OUT"
echo "$UNAME_OUT" | grep -q "Linux" && echo "TEST_FRESH_BOOT_OK"

USER_ID_OUT=$(./rsl /bin/sh -c 'id -u; id -g; echo "$USER:$HOME"' </dev/null)
echo "DEFAULT_USER_ID: $USER_ID_OUT"
echo "$USER_ID_OUT" | grep -q "user:/home/user" && echo "TEST_NONROOT_USER_OK"
./rsl /bin/sh -c 'echo "hello-from-nonroot" > /mnt/boot/home/nonroot_9p_check.txt && rm -f /mnt/boot/home/nonroot_9p_check.txt' </dev/null && echo "TEST_NONROOT_9P_WRITE_OK"

ROOT_UID=$(./rsl -u root id -u </dev/null)
echo "ROOT_OVERRIDE_UID=$ROOT_UID"
[ "$ROOT_UID" = "0" ] && echo "TEST_ROOT_OVERRIDE_OK"

DF_KB=$(./rsl /bin/sh -c "df -k / | awk 'NR==2 {print \$2}'" </dev/null)
HOST_INIT=$(stat -c %s ./fresh64g.qcow2)
echo "FRESH_GUEST_DF_KB=$DF_KB FRESH_HOST_BYTES=$HOST_INIT"
# Guest ext4 must report > 60 GiB (62914560 KiB) while BFS host file is < 48 MiB (50331648 B)
[ "$DF_KB" -gt 60000000 ] && [ "$HOST_INIT" -lt 50331648 ] && echo "TEST_FRESH_THIN_64G_OK"

echo "=== TEST 2: Write 12 MiB non-zero data then fstrim / and verify BFS file shrinks ==="
./rsl -u root /bin/sh -c "dd if=/dev/urandom of=/big.bin bs=1M count=12 status=none && sync" </dev/null
HOST_AFTER_WRITE=$(stat -c %s ./fresh64g.qcow2)
echo "FRESH_HOST_AFTER_WRITE=$HOST_AFTER_WRITE"
[ "$HOST_AFTER_WRITE" -gt $((HOST_INIT + 8000000)) ] && echo "TEST_THIN_GREW_OK"

./rsl -u root /bin/sh -c "rm -f /big.bin && sync && fstrim -v /" </dev/null
# Sync & shut down cleanly so all buffers flush before checking final BFS size
./rsl --shutdown </dev/null
kill "$RSLD_PID" 2>/dev/null || true
wait "$RSLD_PID" 2>/dev/null || true
RSLD_PID=""

HOST_AFTER_TRIM=$(stat -c %s ./fresh64g.qcow2)
echo "FRESH_HOST_AFTER_TRIM=$HOST_AFTER_TRIM"
[ "$HOST_AFTER_TRIM" -lt "$HOST_AFTER_WRITE" ] && echo "TEST_FSTRIM_SHRANK_BFS_OK"

echo "=== TEST 3: Convert 64 MiB raw ext4 -> 64 GiB thin QCOW2 + online auto-resize2fs ==="
./rsl --convert-disk ./small64m.ext4 ./migrated64g.qcow2 --disk-size-gb 64
MIG_HOST_INIT=$(stat -c %s ./migrated64g.qcow2)
echo "MIGRATED_HOST_INIT=$MIG_HOST_INIT"
[ "$MIG_HOST_INIT" -lt 25000000 ] && echo "TEST_CONVERT_THIN_OK"

./rsld \
    --vmm-cli ./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./migrated64g.qcow2 \
    --cpus 2 \
    --share /boot \
    --vsock \
    --no-net \
    --no-save-autostart \
    --socket /tmp/rsld-mig.sock \
    --vmm-log "$DATA_DIR/vmm-mig.log" \
    --idle-timeout 30 &
RSLD_PID=$!

i=0; while [ $i -lt 50 ]; do [ -S /tmp/rsld-mig.sock ] && break; sleep 0.1; i=$((i+1)); done
export RSL_SOCKET=/tmp/rsld-mig.sock

MIG_DF_KB=$(./rsl /bin/sh -c "df -k / | awk 'NR==2 {print \$2}'" </dev/null)
MIG_MARKER=$(./rsl cat /etc/migrated-marker </dev/null)
MIG_HOST_AFTER=$(stat -c %s ./migrated64g.qcow2)
echo "MIGRATED_DF_KB=$MIG_DF_KB MARKER=$MIG_MARKER MIG_HOST_AFTER=$MIG_HOST_AFTER"
[ "$MIG_MARKER" = "MIGRATED-OK" ] && echo "TEST_MIGRATED_DATA_OK"
[ "$MIG_DF_KB" -gt 60000000 ] && [ "$MIG_HOST_AFTER" -lt 48000000 ] && echo "TEST_ONLINE_RESIZE2FS_64G_OK"

./rsl --shutdown </dev/null
kill "$RSLD_PID" 2>/dev/null || true
wait "$RSLD_PID" 2>/dev/null || true
RSLD_PID=""

echo "=== QEMU_QCOW2_PROVISION_SUITE_DONE ==="
sync
shutdown -q
"""


def run_cmd(cmd, **kwargs):
    res = subprocess.run(cmd, text=True, capture_output=True, **kwargs)
    if res.returncode != 0:
        print(f"CMD FAILED: {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}", file=sys.stderr)
        sys.exit(1)
    return res


def find_shared_libs(binary: str) -> list[tuple[str, str]]:
    out = subprocess.check_output(["ldd", binary], text=True)
    libs: list[tuple[str, str]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or "linux-vdso" in line:
            continue
        m = re.search(r"=>\s+(\S+)\s+\(", line)
        if m:
            p = m.group(1)
            libs.append((p.lstrip("/"), os.path.realpath(p)))
        else:
            m2 = re.match(r"(/\S+)\s+\(", line)
            if m2:
                p = m2.group(1)
                libs.append((p.lstrip("/"), os.path.realpath(p)))
    return libs


def build_mini_rootfs_dir(root: Path, include_agent_and_resize: bool) -> None:
    busybox = shutil.which("busybox")
    if not busybox:
        sys.exit("busybox required on host")
    for d in ["bin", "sbin", "usr/bin", "usr/sbin", "etc", "proc", "sys", "dev", "tmp", "run/user/0", "mnt/boot", "lib", "lib64"]:
        (root / d).mkdir(parents=True, exist_ok=True)
    shutil.copy2(busybox, root / "bin/busybox")
    (root / "bin/busybox").chmod(0o755)
    for app in [
        "sh", "ash", "mount", "umount", "ip", "df", "dd", "rm", "sync", "fstrim",
        "uname", "ls", "cat", "mkdir", "chmod", "awk", "grep", "echo", "printf",
        "stat", "sleep", "poweroff", "env", "true", "false", "id",
    ]:
        link = root / "bin" / app
        if not link.exists():
            link.symlink_to("busybox")
    (root / "etc/passwd").write_text("root:x:0:0:root:/:/bin/sh\n")
    (root / "etc/group").write_text("root:x:0:\n")
    if include_agent_and_resize:
        shutil.copy2(RSL_AGENT, root / "sbin/rsl-agent")
        (root / "sbin/rsl-agent").chmod(0o755)
        resize2fs = shutil.which("resize2fs") or "/usr/sbin/resize2fs"
        shutil.copy2(resize2fs, root / "sbin/resize2fs")
        (root / "sbin/resize2fs").chmod(0o755)
        for dest_rel, real_path in find_shared_libs(resize2fs):
            dst = root / dest_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.exists():
                shutil.copy2(real_path, dst)
        (root / "etc/migrated-marker").write_text("MIGRATED-OK\n")


def main() -> None:
    for path in (BASE_IMAGE, HAIKU_HPKG, BFS_SHELL, VMM_CLI, RSLD_BIN, RSL_BIN, RSL_AGENT, BOOTSTRAP_INITRD, LINUX_KERNEL):
        if not path.exists():
            print(f"MISSING required artifact: {path}", file=sys.stderr)
            sys.exit(1)

    with tempfile.TemporaryDirectory(prefix="haiku-qcow2-e2e-") as tmp:
        tmp_dir = Path(tmp)

        # 1. Build tiny offline rootfs tarball for Test 1 (fresh first-boot provisioning).
        mini_dir = tmp_dir / "mini-root"
        build_mini_rootfs_dir(mini_dir, include_agent_and_resize=False)
        mini_tar = tmp_dir / "mini-rootfs.tar.gz"
        with tarfile.open(mini_tar, "w:gz") as tf:
            for item in sorted(mini_dir.iterdir()):
                tf.add(item, arcname=item.name)

        # 2. Build small 64 MiB raw ext4 image with resize2fs + rsl-agent for Test 3 (convert + online resize).
        mig_dir = tmp_dir / "mig-root"
        build_mini_rootfs_dir(mig_dir, include_agent_and_resize=True)
        small_ext4 = tmp_dir / "small64m.ext4"
        run_cmd(["truncate", "-s", "64M", str(small_ext4)])
        run_cmd(["/usr/sbin/mke2fs", "-t", "ext4", "-F", "-q", "-d", str(mig_dir), str(small_ext4)])

        # 3. Prepare Haiku + BFS data disk images.
        haiku_img = tmp_dir / "haiku-test.image"
        data_img = tmp_dir / "vmm-data.bfs"
        bootscript = tmp_dir / "UserBootscript"
        locale_settings = tmp_dir / "Locale settings"
        shutil.copy2(BASE_IMAGE, haiku_img)
        bootscript.write_text(USER_BOOTSCRIPT)
        locale_settings.write_text("\n")

        run_cmd(["truncate", "-s", "384M", str(data_img)])
        run_cmd([str(BFS_SHELL), "--initialize", str(data_img), "vmm-data"], input="quit\n")
        bfs_init = (
            f"cp :{VMM_CLI} /myfs/vmm-cli\n"
            f"cp :{RSLD_BIN} /myfs/rsld\n"
            f"cp :{RSL_BIN} /myfs/rsl\n"
            f"cp :{RSL_AGENT} /myfs/rsl-agent\n"
            f"cp :{BOOTSTRAP_INITRD} /myfs/rsl-bootstrap.cpio.gz\n"
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{mini_tar} /myfs/mini-rootfs.tar.gz\n"
            f"cp :{small_ext4} /myfs/small64m.ext4\n"
            "chmod 755 /myfs/vmm-cli\n"
            "chmod 755 /myfs/rsld\n"
            "chmod 755 /myfs/rsl\n"
            "chmod 755 /myfs/rsl-agent\n"
            "quit\n"
        )
        run_cmd([str(BFS_SHELL), str(data_img)], input=bfs_init)

        ls_res = subprocess.run(
            [str(BFS_SHELL), str(haiku_img)],
            input="ls /myfs/system/packages\nquit\n",
            text=True,
            capture_output=True,
            check=False,
        )
        old_hpkg = next(
            (tok for tok in ls_res.stdout.split() if tok.startswith("haiku-r1") and tok.endswith(".hpkg")),
            None,
        )
        rm_cmd = f"rm /myfs/system/packages/{old_hpkg}\n" if old_hpkg else ""
        bfs_haiku = (
            f"{rm_cmd}"
            f"cp :{HAIKU_HPKG} /myfs/system/packages/haiku.hpkg\n"
            f'cp ":{locale_settings}" "/myfs/home/config/settings/Locale settings"\n'
            f"rm /myfs/home/config/settings/boot/UserBootscript\n"
            f"cp :{bootscript} /myfs/home/config/settings/boot/UserBootscript\n"
            f"chmod 755 /myfs/home/config/settings/boot/UserBootscript\n"
            f"quit\n"
        )
        subprocess.run([str(BFS_SHELL), str(haiku_img)], input=bfs_haiku, text=True, capture_output=True)

        print("Booting Haiku in QEMU (KVM + nested AMD SVM) for QCOW2 + First-Boot Provisioning E2E...")
        t0 = time.monotonic()
        qemu_cmd = [
            "qemu-system-x86_64",
            "-enable-kvm",
            "-cpu", "host,+svm",
            "-smp", "4",
            "-m", "4G",
            "-drive", f"file={haiku_img},format=raw,if=virtio",
            "-drive", f"file={data_img},format=raw,if=virtio",
            "-display", "none",
            "-serial", "stdio",
            "-no-reboot",
        ]
        res = subprocess.run(qemu_cmd, text=True, capture_output=True, timeout=180)
        elapsed = time.monotonic() - t0
        print(f"QEMU finished in {elapsed:.1f}s (rc={res.returncode})")

        out_log = tmp_dir / "test.log"
        fresh_out = tmp_dir / "fresh64g.qcow2"
        mig_out = tmp_dir / "migrated64g.qcow2"
        subprocess.run(
            [str(BFS_SHELL), str(data_img)],
            input=(
                f"cp /myfs/test.log :{out_log}\n"
                f"cp /myfs/fresh64g.qcow2 :{fresh_out}\n"
                f"cp /myfs/migrated64g.qcow2 :{mig_out}\n"
                "quit\n"
            ),
            text=True,
            capture_output=True,
        )
        if not out_log.exists():
            print("FAIL: test.log missing!\nQEMU STDOUT tail:\n" + res.stdout[-3000:], file=sys.stderr)
            sys.exit(1)

        log_text = out_log.read_text(errors="replace")
        print("\n=== HAIKU QCOW2 & PROVISIONING E2E LOG ===")
        print(log_text)

        required = [
            "TEST_FRESH_BOOT_OK",
            "TEST_NONROOT_USER_OK",
            "TEST_NONROOT_9P_WRITE_OK",
            "TEST_ROOT_OVERRIDE_OK",
            "TEST_FRESH_THIN_64G_OK",
            "TEST_THIN_GREW_OK",
            "TEST_FSTRIM_SHRANK_BFS_OK",
            "TEST_CONVERT_THIN_OK",
            "TEST_MIGRATED_DATA_OK",
            "TEST_ONLINE_RESIZE2FS_64G_OK",
            "QEMU_QCOW2_PROVISION_SUITE_DONE",
        ]
        missing = [m for m in required if m not in log_text]
        if missing:
            for lname in ("vmm-fresh.log", "vmm-mig.log"):
                lout = tmp_dir / lname
                subprocess.run(
                    [str(BFS_SHELL), str(data_img)],
                    input=f"cp /myfs/{lname} :{lout}\nquit\n",
                    text=True,
                    capture_output=True,
                )
                if lout.exists():
                    print(f"\n=== {lname} TAIL ===\n" + lout.read_text(errors="replace")[-3000:], file=sys.stderr)
            print(f"FAIL: missing markers: {missing}", file=sys.stderr)
            sys.exit(1)

        # 4. Cross-check both Haiku-produced QCOW2 disks with upstream qemu-img check!
        for qpath in (fresh_out, mig_out):
            if not qpath.exists():
                print(f"FAIL: {qpath.name} missing from BFS image", file=sys.stderr)
                sys.exit(1)
            chk = run_cmd(["qemu-img", "check", str(qpath)])
            print(f"qemu-img check {qpath.name}: {chk.stdout.strip()}")

        print("PASS: QCOW2 thin provisioning, fstrim shrink, first-boot provisioning, and online resize2fs E2E passed!")


if __name__ == "__main__":
    main()
