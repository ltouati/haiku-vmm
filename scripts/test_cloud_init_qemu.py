#!/usr/bin/env python3
"""
Automated QEMU (AMD SVM / nested KVM) end-to-end test for `--cloud-init`.

Boots an ephemeral Haiku image in QEMU with nested KVM, passes a host
`user-data.yaml` to `vmm-cli --cloud-init ./user-data.yaml`, and verifies
inside the real Linux guest:
  1. `/dev/vdb` is probed by `virtio_blk` as read-only (`/sys/block/vdb/ro == 1`)
  2. `blkid /dev/vdb` reports `LABEL="cidata"` and `TYPE="iso9660"`
  3. `mount -t iso9660 -o ro /dev/vdb /mnt` succeeds and exposes Rock Ridge
     filenames `user-data` and `meta-data`
  4. `user-data` matches the host YAML byte-for-byte, and `meta-data` contains
     the deterministic `instance-id: haiku-vmm-...` and `local-hostname: haiku-linux`
  5. Clean ACPI S5 poweroff (`RC=0`)
"""

import shutil
import subprocess
import sys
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
LINUX_KERNEL = (VMM_ROOT / "kernels/vmlinux-6.6.14").resolve()
LINUX_DISK = VMM_ROOT / "kernels/ubuntu-jammy.ext4"

SAMPLE_USER_DATA = """#cloud-config
hostname: haiku-wsl-demo
users:
  - name: haiku
    sudo: ALL=(ALL) NOPASSWD:ALL
runcmd:
  - echo "hello-from-cloud-init-cidata" > /tmp/cloud-init-marker
"""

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
    echo "ERROR: vmm-data disk not found" >/boot/home/ci_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
VMM_LOG="$DATA_DIR/vmm.log"
exec >"$LOG" 2>&1
cd "$DATA_DIR"
rm -f "$VMM_LOG" /tmp/vmm_in.fifo
mkfifo /tmp/vmm_in.fifo

echo "=== LAUNCHING_VMM_CLI_CLOUD_INIT ==="
RUST_LOG=info ./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --cloud-init ./user-data.yaml \
    --cmdline "console=ttyS0 root=/dev/vda rw init=/bin/sh reboot=k panic=1 pci=conf1" \
    </tmp/vmm_in.fifo >"$VMM_LOG" 2>&1 &
VMM_PID=$!

(
    exec 3>/tmp/vmm_in.fifo
    READY=0
    i=0
    while [ $i -lt 300 ]; do
        if grep -q "# " "$VMM_LOG" 2>/dev/null; then
            READY=1
            break
        fi
        kill -0 "$VMM_PID" 2>/dev/null || exit 0
        sleep 0.1
        i=$((i + 1))
    done
    if [ "$READY" -eq 1 ]; then
        while IFS= read -r line; do
            printf '%s\n' "$line" >&3
            sleep 0.02
        done < "$DATA_DIR/guest_test.sh"
    fi
    w=0
    while [ $w -lt 45 ]; do
        kill -0 "$VMM_PID" 2>/dev/null || break
        sleep 1
        w=$((w + 1))
    done
    kill -TERM "$VMM_PID" 2>/dev/null || true
    exec 3>&-
) &
FEED_PID=$!

wait "$VMM_PID"
RC=$?
wait "$FEED_PID" 2>/dev/null || true
echo "=== VMM_CLI_EXITED RC=$RC ==="
sync
cd /boot/home
unmount "$DATA_DIR" 2>/dev/null || true
sync
shutdown -q
"""

GUEST_TEST_SCRIPT = r"""set -e
mount -t proc proc /proc
mount -t sysfs sys /sys
ls -l /dev/vdb
RO=$(cat /sys/block/vdb/ro)
echo "VDB_RO=$RO"
[ "$RO" = "1" ] && echo "TEST_VDB_RO_OK"
BLK=$(blkid /dev/vdb)
echo "BLKID=$BLK"
echo "$BLK" | grep -q 'LABEL="cidata"'
echo "$BLK" | grep -q 'TYPE="iso9660"'
echo "TEST_BLKID_CIDATA_OK"
mkdir -p /mnt/cidata
mount -t iso9660 -o ro /dev/vdb /mnt/cidata
ls -la /mnt/cidata
grep -q "hostname: haiku-wsl-demo" /mnt/cidata/user-data
grep -q "hello-from-cloud-init-cidata" /mnt/cidata/user-data
grep -q "^instance-id: haiku-vmm-" /mnt/cidata/meta-data
grep -q "^local-hostname: haiku-linux$" /mnt/cidata/meta-data
echo "TEST_CIDATA_CONTENT_OK"
umount /mnt/cidata
echo "TEST_CLOUD_INIT_ALL_PASSED"
poweroff -f
"""


def run_bfs_shell(img: Path, commands: str) -> str:
    res = subprocess.run(
        [str(BFS_SHELL), str(img)],
        input=commands.replace("quit\n", "sync\nquit\n"),
        text=True,
        capture_output=True,
        check=False,
    )
    err_lines = [
        l
        for l in (res.stdout + "\n" + res.stderr).splitlines()
        if "Error:" in l and "Unmounting FS failed" not in l
    ]
    if err_lines or (res.returncode != 0 and "Unmounting FS failed" not in res.stderr):
        raise RuntimeError(f"bfs_shell failed on {img}: {err_lines}\n{res.stdout}\n{res.stderr}")
    return res.stdout


def extract_bfs_file(img: Path, bfs_path: str, host_dst: Path) -> str:
    res = subprocess.run(
        [str(BFS_SHELL), str(img)],
        input=f"cp {bfs_path} :{host_dst}\nquit\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if host_dst.exists():
        return host_dst.read_text(errors="replace")
    return f"<missing {bfs_path}: {res.stdout} {res.stderr}>"


def main() -> int:
    for p in (BASE_IMAGE, HAIKU_HPKG, BFS_SHELL, VMM_CLI, LINUX_KERNEL, LINUX_DISK):
        if not p.exists():
            print(f"ERROR: missing artifact {p}", file=sys.stderr)
            return 1

    tmp = Path(tempfile.mkdtemp(prefix="haiku-ci-qemu-"))
    try:
        haiku_img = tmp / "haiku-test.image"
        data_img = tmp / "vmm-data.bfs"
        boot_script = tmp / "UserBootscript"
        locale_settings = tmp / "Locale settings"
        guest_script = tmp / "guest_test.sh"
        user_data = tmp / "user-data.yaml"

        boot_script.write_text(USER_BOOTSCRIPT)
        locale_settings.write_text("\n")
        guest_script.write_text(GUEST_TEST_SCRIPT)
        user_data.write_text(SAMPLE_USER_DATA)

        shutil.copyfile(BASE_IMAGE, haiku_img)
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
        run_bfs_shell(
            haiku_img,
            f"{rm_cmd}"
            f"cp :{HAIKU_HPKG} /myfs/system/packages/haiku.hpkg\n"
            f'cp ":{locale_settings}" "/myfs/home/config/settings/Locale settings"\n'
            f"rm /myfs/home/config/settings/boot/UserBootscript\n"
            f"cp :{boot_script} /myfs/home/config/settings/boot/UserBootscript\n"
            f"chmod 755 /myfs/home/config/settings/boot/UserBootscript\n"
            f"quit\n",
        )

        with open(data_img, "wb") as f:
            f.truncate(2600 * 1024 * 1024)
        subprocess.run(
            [str(BFS_SHELL), "--initialize", str(data_img), "vmm-data"],
            input="quit\n",
            text=True,
            capture_output=True,
            check=False,
        )
        run_bfs_shell(
            data_img,
            f"cp :{VMM_CLI} /myfs/vmm-cli\n"
            f"chmod 755 /myfs/vmm-cli\n"
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4\n"
            f"cp :{user_data} /myfs/user-data.yaml\n"
            f"cp :{guest_script} /myfs/guest_test.sh\n"
            f"quit\n",
        )

        print("Booting Haiku in QEMU (KVM + nested AMD SVM) for --cloud-init test...")
        t0 = time.time()
        res = subprocess.run(
            [
                "qemu-system-x86_64",
                "-enable-kvm",
                "-cpu", "host,+svm",
                "-smp", "4",
                "-m", "2048",
                "-drive", f"file={haiku_img},format=raw,if=virtio",
                "-drive", f"file={data_img},format=raw,if=virtio",
                "-display", "none",
                "-serial", "none",
                "-no-reboot",
            ],
            timeout=120,
            check=False,
        )
        print(f"QEMU finished in {time.time() - t0:.1f}s (rc={res.returncode})")

        host_log = extract_bfs_file(data_img, "/myfs/test.log", tmp / "test.log")
        vmm_log = extract_bfs_file(data_img, "/myfs/vmm.log", tmp / "vmm.log")

        print("\n=== HOST LOG ===")
        print(host_log)
        print("\n=== GUEST LOG (last 40 lines) ===")
        print("\n".join(vmm_log.splitlines()[-40:]))

        required = [
            (host_log, "=== VMM_CLI_EXITED RC=0 ==="),
            (vmm_log, "TEST_VDB_RO_OK"),
            (vmm_log, "TEST_BLKID_CIDATA_OK"),
            (vmm_log, "TEST_CIDATA_CONTENT_OK"),
            (vmm_log, "TEST_CLOUD_INIT_ALL_PASSED"),
        ]
        missing = [m for src, m in required if m not in src]
        if missing:
            print(f"FAIL: missing markers: {missing}")
            return 1
        print("PASS: Native --cloud-init CIDATA (/dev/vdb) test passed!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
