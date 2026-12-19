#!/usr/bin/env python3
"""
Automated QEMU (AMD SVM / nested KVM) end-to-end test for Phases 4 & 5:
  1. Slim Linux 6.6.14 kernel with Modern VirtIO 1.0 PCI (INTx + ISR_CFG)
  2. VirtIO-Vsock (Slot 9, IRQ 10, CID=3) driving `rsld --vsock --no-net --balloon`
     (full `rsl` execution with NO VirtIO-Net NIC attached!)
  3. VirtIO-Balloon (Slot 8, IRQ 9) with automatic Free Page Reporting probed by Linux
  4. VirtIO-Blk DISCARD (`discard_max_bytes > 0` and `fstrim /` succeeding)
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
RSLD_BIN = VMM_ROOT / "target/x86_64-unknown-haiku/release/rsld"
RSL_BIN = VMM_ROOT / "target/x86_64-unknown-haiku/release/rsl"
RSL_AGENT = VMM_ROOT / "target/x86_64-unknown-linux-musl/release/rsl-agent"
LINUX_KERNEL = (VMM_ROOT / "kernels/vmlinux-6.6.14").resolve()
LINUX_DISK = VMM_ROOT / "kernels/ubuntu-jammy.ext4"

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
    echo "ERROR: vmm-data disk not found" >/boot/home/modern_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
exec >"$LOG" 2>&1
set -e
cd "$DATA_DIR"

echo "=== STEP 1: Installing AF_VSOCK-enabled /sbin/rsl-agent into guest ext4 ==="
mkfifo /tmp/in.fifo
./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --share /boot \
    --cmdline "console=ttyS0 root=/dev/vda rw init=/bin/sh reboot=k panic=1 pci=conf1" \
    </tmp/in.fifo >"$DATA_DIR/install.log" 2>&1 &
VPID=$!
(
    exec 3>/tmp/in.fifo
    i=0; while [ $i -lt 300 ]; do grep -q "# " "$DATA_DIR/install.log" 2>/dev/null && break; sleep 0.1; i=$((i+1)); done
    printf 'mkdir -p /mnt/boot && mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=loose host /mnt/boot\n' >&3
    sleep 0.3
    printf 'cp /mnt/boot/home/vmm-data/rsl-agent /sbin/rsl-agent && chmod 755 /sbin/rsl-agent && sync && umount /mnt/boot && poweroff -f\n' >&3
    w=0; while [ $w -lt 40 ]; do kill -0 "$VPID" 2>/dev/null || break; sleep 0.5; w=$((w+1)); done
    exec 3>&-
) &
wait "$VPID"
echo "=== INSTALL_OK ==="

echo "=== STEP 2: Starting rsld in pure VirtIO-Vsock + Balloon mode (--vsock --no-net --balloon) ==="
./rsld \
    --vmm-cli ./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --share /boot \
    --vsock \
    --no-net \
    --balloon \
    --socket /tmp/rsld-vsock.sock \
    --vmm-log "$DATA_DIR/vmm.log" \
    --idle-timeout 30 &
RSLD_PID=$!

i=0; while [ $i -lt 50 ]; do [ -S /tmp/rsld-vsock.sock ] && break; sleep 0.1; i=$((i+1)); done
export RSL_SOCKET=/tmp/rsld-vsock.sock

# 1. Verify rsl executes cleanly over VirtIO-Vsock with NO NIC attached
PWD_OUT=$(./rsl pwd </dev/null)
echo "VSOCK_PWD=$PWD_OUT"
[ "$PWD_OUT" = "/mnt/boot/home/vmm-data" ] && echo "TEST_VSOCK_CWD_OK"

PIPE_OUT=$(printf 'modern virtio vsock\n' | ./rsl tr a-z A-Z)
echo "VSOCK_PIPE=$PIPE_OUT"
[ "$PIPE_OUT" = "MODERN VIRTIO VSOCK" ] && echo "TEST_VSOCK_PIPE_OK"

# Confirm eth0 does NOT exist (proving transport is 100% VirtIO-Vsock, not TCP/IP!)
NIC_CHECK=$(./rsl /bin/sh -c 'if [ -d /sys/class/net/eth0 ]; then echo HAS_ETH0; else echo NO_ETH0; fi' </dev/null)
echo "NIC_CHECK=$NIC_CHECK"
[ "$NIC_CHECK" = "NO_ETH0" ] && echo "TEST_VSOCK_NO_NET_OK"

# 2. Verify Modern VirtIO-Vsock & VirtIO-Balloon drivers bound in sysfs
DRV_CHECK=$(./rsl /bin/sh -c '
    echo "DRIVERS:"
    ls -1 /sys/bus/virtio/drivers/
    ls -1 /sys/bus/virtio/drivers/virtio_balloon/ 2>/dev/null | grep -q "^virtio" && echo "BALLOON_BOUND"
    ls -1 /sys/bus/virtio/drivers/vmw_vsock_virtio_transport/ 2>/dev/null | grep -q "^virtio" && echo "VSOCK_BOUND"
' </dev/null)
echo "$DRV_CHECK"
echo "$DRV_CHECK" | grep -q "BALLOON_BOUND" && echo "TEST_MODERN_BALLOON_BOUND_OK"
echo "$DRV_CHECK" | grep -q "VSOCK_BOUND" && echo "TEST_MODERN_VSOCK_BOUND_OK"

# 3. Verify VirtIO-Blk DISCARD advertised & fstrim / succeeds (FITRIM requires CAP_SYS_ADMIN)
DISCARD_OUT=$(./rsl -u root /bin/sh -c '
    DMAX=$(cat /sys/block/vda/queue/discard_max_bytes)
    echo "DISCARD_MAX=$DMAX"
    [ "$DMAX" -gt 0 ] && echo "DISCARD_ADV_OK"
    if command -v fstrim >/dev/null 2>&1; then
        fstrim -v / && echo "FSTRIM_OK"
    else
        python3 -c "import fcntl, struct, os; fd = os.open(\"/\", os.O_RDONLY); fcntl.ioctl(fd, 0xc0185879, bytearray(struct.pack(\"QQQ\", 0, 1<<60, 0))); os.close(fd)" && echo "FSTRIM_OK"
    fi
' </dev/null)
echo "$DISCARD_OUT"
echo "$DISCARD_OUT" | grep -q "DISCARD_ADV_OK" && echo "TEST_BLK_DISCARD_ADV_OK"
echo "$DISCARD_OUT" | grep -q "FSTRIM_OK" && echo "TEST_BLK_FSTRIM_OK"

# 4. Concurrent multiplexed sessions over VirtIO-Vsock
./rsl /bin/sh -c 'sleep 0.2; echo vsock-tab-1' </dev/null >/tmp/vt1 &
P1=$!
./rsl /bin/sh -c 'echo vsock-tab-2' </dev/null >/tmp/vt2 &
P2=$!
wait "$P1" "$P2"
[ "$(cat /tmp/vt1)" = "vsock-tab-1" ] && [ "$(cat /tmp/vt2)" = "vsock-tab-2" ] && echo "TEST_VSOCK_CONCURRENT_OK"

# 5. Clean shutdown over VirtIO-Vsock
./rsl --shutdown </dev/null
echo "TEST_VSOCK_SHUTDOWN_OK"

kill -TERM "$RSLD_PID" 2>/dev/null || true
wait "$RSLD_PID" 2>/dev/null || true
echo "=== QEMU_MODERN_VIRTIO_SUITE_DONE ==="
sync
cd /boot/home
unmount "$DATA_DIR" 2>/dev/null || true
sync
shutdown -q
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
    for p in (
        BASE_IMAGE,
        HAIKU_HPKG,
        BFS_SHELL,
        VMM_CLI,
        RSLD_BIN,
        RSL_BIN,
        RSL_AGENT,
        LINUX_KERNEL,
        LINUX_DISK,
    ):
        if not p.exists():
            print(f"ERROR: missing artifact {p}", file=sys.stderr)
            return 1

    tmp = Path(tempfile.mkdtemp(prefix="haiku-modern-virtio-qemu-"))
    try:
        haiku_img = tmp / "haiku-test.image"
        data_img = tmp / "vmm-data.bfs"
        boot_script = tmp / "UserBootscript"
        locale_settings = tmp / "Locale settings"

        boot_script.write_text(USER_BOOTSCRIPT)
        locale_settings.write_text("\n")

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
            f"cp :{RSLD_BIN} /myfs/rsld\n"
            f"chmod 755 /myfs/rsld\n"
            f"cp :{RSL_BIN} /myfs/rsl\n"
            f"chmod 755 /myfs/rsl\n"
            f"cp :{RSL_AGENT} /myfs/rsl-agent\n"
            f"chmod 755 /myfs/rsl-agent\n"
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4\n"
            f"quit\n",
        )

        print("Booting Haiku in QEMU (KVM + nested AMD SVM) for Modern VirtIO + Vsock + Balloon + DISCARD E2E...")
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
            timeout=150,
            check=False,
        )
        print(f"QEMU finished in {time.time() - t0:.1f}s (rc={res.returncode})")

        host_log = extract_bfs_file(data_img, "/myfs/test.log", tmp / "test.log")
        print("\n=== HAIKU MODERN VIRTIO TEST LOG ===")
        print(host_log)

        if "=== QEMU_MODERN_VIRTIO_SUITE_DONE ===" not in host_log:
            vmm_log = extract_bfs_file(data_img, "/myfs/vmm.log", tmp / "vmm.log")
            print("\n=== VMM LOG ===")
            print(vmm_log[-4000:])

        required = [
            "=== INSTALL_OK ===",
            "TEST_VSOCK_CWD_OK",
            "TEST_VSOCK_PIPE_OK",
            "TEST_VSOCK_NO_NET_OK",
            "TEST_MODERN_BALLOON_BOUND_OK",
            "TEST_MODERN_VSOCK_BOUND_OK",
            "TEST_BLK_DISCARD_ADV_OK",
            "TEST_BLK_FSTRIM_OK",
            "TEST_VSOCK_CONCURRENT_OK",
            "TEST_VSOCK_SHUTDOWN_OK",
            "=== QEMU_MODERN_VIRTIO_SUITE_DONE ===",
        ]
        missing = [m for m in required if m not in host_log]
        if missing:
            print(f"FAIL: missing markers: {missing}")
            return 1
        print("PASS: All QEMU (AMD SVM) Modern VirtIO 1.0 (Vsock + Balloon + Blk DISCARD) tests passed!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
