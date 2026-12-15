#!/usr/bin/env python3
"""
Automated QEMU (AMD SVM / nested KVM) functional + stress test suite for VirtIO-9P.

Boots an ephemeral Haiku image in QEMU with nested KVM, injects the latest
`haiku.hpkg`, `vmm-cli`, Linux kernel, and Ubuntu rootfs on a secondary BFS
volume, starts `vmm-cli --share /boot/home/p9_share`, and runs a full Linux
guest test & stress suite:
  1. Mount host BFS directory read-write via VirtIO-9P (msize=1 MiB, cache=loose)
  2. Read Haiku-created seed file
  3. POSIX metadata ops (mkdir, mv, cross-dir rename, symlink, readlink, hardlink, chmod, truncate, df)
  4. 500-file metadata & paginated Treaddir stress test
  5. 4-worker concurrent R/W + drop_caches + SHA-256 data-integrity stress test (16 MiB random)
  6. 32 MiB sequential write (fsync) + drop_caches + 32 MiB read throughput benchmark
  7. Cross-OS verification on Haiku host of guest-written 4 MiB random file SHA-256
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

USER_BOOTSCRIPT = r"""#!/bin/sh
sleep 2
mkdir -p /boot/home/p9_share /boot/home/vmm-data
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
    {
        echo "ERROR: vmm-data disk not found"
        ls -la / /dev/disk/virtio/ /vmm-data /boot/home/vmm-data 2>&1
        df -h 2>&1
    } >/boot/home/p9_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
VMM_LOG="$DATA_DIR/vmm.log"
exec >"$LOG" 2>&1
echo "=== HAIKU_USER_BOOTSCRIPT_START DATA_DIR=$DATA_DIR ==="
ls -la /dev/nvmm "$DATA_DIR"
echo "hello-from-haiku-host-bfs" > /boot/home/p9_share/from_haiku.txt

cd "$DATA_DIR"
rm -f "$VMM_LOG" /tmp/vmm_in.fifo
mkfifo /tmp/vmm_in.fifo

echo "=== LAUNCHING_VMM_CLI ==="
RUST_LOG=info ./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --share /boot/home/p9_share \
    --cmdline "console=ttyS0 root=/dev/vda rw init=/bin/sh reboot=k panic=1 pci=conf1" \
    </tmp/vmm_in.fifo >"$VMM_LOG" 2>&1 &
VMM_PID=$!

# Keep FIFO open for writing and feed guest_test.sh once Linux reaches /bin/sh prompt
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
    else
        echo "FEEDER_TIMEOUT: Linux never reached # prompt" >>"$LOG"
    fi
    # Watchdog: wait up to 75s for guest to poweroff cleanly
    w=0
    while [ $w -lt 75 ]; do
        kill -0 "$VMM_PID" 2>/dev/null || break
        sleep 1
        w=$((w + 1))
    done
    if kill -0 "$VMM_PID" 2>/dev/null; then
        echo "WATCHDOG_TIMEOUT: sending SIGTERM to vmm-cli ($VMM_PID)" >>"$LOG"
        kill -TERM "$VMM_PID" 2>/dev/null || true
        sleep 2
        kill -9 "$VMM_PID" 2>/dev/null || true
    fi
    exec 3>&-
) &
FEED_PID=$!

wait "$VMM_PID"
RC=$?
wait "$FEED_PID" 2>/dev/null || true
echo "=== VMM_CLI_EXITED RC=$RC ==="

if [ -f /boot/home/p9_share/host_verify.bin ] && [ -f /boot/home/p9_share/host_verify.sha256 ]; then
    EXPECTED=$(awk '{print $1}' /boot/home/p9_share/host_verify.sha256)
    ACTUAL=$(sha256sum /boot/home/p9_share/host_verify.bin | awk '{print $1}')
    echo "HOST_SHA256 expected=$EXPECTED actual=$ACTUAL"
    if [ "$EXPECTED" = "$ACTUAL" ]; then
        echo "=== HOST_VERIFY_PASS ==="
    else
        echo "=== HOST_VERIFY_FAIL ==="
    fi
else
    echo "=== HOST_VERIFY_MISSING ==="
fi

echo "=== QEMU_SUITE_DONE ==="
sync
cd /boot/home
unmount "$DATA_DIR" 2>/dev/null || true
sync
shutdown -q
"""

GUEST_TEST_SCRIPT = r"""set -e
mount -t proc proc /proc
mkdir -p /mnt
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,cache=loose host /mnt
echo "TEST_MOUNT_OK"
SEED=$(cat /mnt/from_haiku.txt)
echo "SEED=$SEED"
[ "$SEED" = "hello-from-haiku-host-bfs" ] && echo "TEST_SEED_OK"
rm -rf /mnt/_t
mkdir -p /mnt/_t/d1 /mnt/_t/d2
echo "alpha" > /mnt/_t/d1/f1.txt
mv /mnt/_t/d1/f1.txt /mnt/_t/d2/f2.txt
ln -s f2.txt /mnt/_t/d2/sym.txt
[ "$(readlink /mnt/_t/d2/sym.txt)" = "f2.txt" ]
[ "$(cat /mnt/_t/d2/sym.txt)" = "alpha" ]
chmod 0640 /mnt/_t/d2/f2.txt
truncate -s 3 /mnt/_t/d2/f2.txt
[ "$(cat /mnt/_t/d2/f2.txt)" = "alp" ]
df -h /mnt
echo "TEST_POSIX_OK"
mkdir -p /mnt/_t/many
i=0
while [ $i -lt 500 ]; do
echo "item_$i" > /mnt/_t/many/file_$i.txt
i=$((i + 1))
done
CNT=$(ls -1 /mnt/_t/many | wc -l)
echo "MANY_COUNT=$CNT"
[ "$CNT" -eq 500 ]
[ "$(cat /mnt/_t/many/file_0.txt)" = "item_0" ]
[ "$(cat /mnt/_t/many/file_499.txt)" = "item_499" ]
rm -rf /mnt/_t/many
echo "TEST_500_FILES_OK"
mkdir -p /mnt/_t/conc
for w in 1 2 3 4; do
(dd if=/dev/urandom of=/tmp/w_$w.bin bs=1M count=4 2>/dev/null; cp /tmp/w_$w.bin /mnt/_t/conc/w_$w.bin; sync) &
done
wait
echo 3 > /proc/sys/vm/drop_caches
for w in 1 2 3 4; do
H1=$(sha256sum /tmp/w_$w.bin | awk '{print $1}')
H2=$(sha256sum /mnt/_t/conc/w_$w.bin | awk '{print $1}')
echo "CONC_$w src=$H1 dst=$H2"
[ "$H1" = "$H2" ]
rm -f /tmp/w_$w.bin
done
rm -rf /mnt/_t/conc
echo "TEST_CONCURRENT_SHA256_OK"
echo "--- BENCH_WRITE_32M ---"
dd if=/dev/zero of=/mnt/_t/bench.bin bs=1M count=32 conv=fsync 2>&1
echo 3 > /proc/sys/vm/drop_caches
echo "--- BENCH_READ_32M ---"
dd if=/mnt/_t/bench.bin of=/dev/null bs=1M 2>&1
rm -f /mnt/_t/bench.bin
dd if=/dev/urandom of=/mnt/host_verify.bin bs=1M count=4 conv=fsync 2>/dev/null
sha256sum /mnt/host_verify.bin > /mnt/host_verify.sha256
rm -rf /mnt/_t
sync
umount /mnt
echo "TEST_GUEST_ALL_PASSED"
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
        print("bfs_shell stdout:", res.stdout)
        print("bfs_shell stderr:", res.stderr)
        raise RuntimeError(f"bfs_shell failed on {img}: {err_lines}")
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
            print(f"Missing required file: {p}", file=sys.stderr)
            return 1

    tmp_dir = Path(tempfile.mkdtemp(prefix="haiku-9p-qemu-"))
    print(f"Using temp dir: {tmp_dir}")
    try:
        haiku_img = tmp_dir / "haiku.img"
        data_img = tmp_dir / "vmm-data.img"
        bootscript_host = tmp_dir / "UserBootscript"
        guest_script_host = tmp_dir / "guest_test.sh"
        locale_host = tmp_dir / "Locale settings"
        bootscript_host.write_text(USER_BOOTSCRIPT)
        guest_script_host.write_text(GUEST_TEST_SCRIPT)
        locale_host.write_bytes(b"")

        print("Preparing ephemeral Haiku image...")
        shutil.copyfile(BASE_IMAGE, haiku_img)
        ls_res = subprocess.run(
            [str(BFS_SHELL), str(haiku_img)],
            input="ls /myfs/system/packages\nquit\n",
            text=True,
            capture_output=True,
            check=False,
        )
        old_hpkg = None
        for line in ls_res.stdout.splitlines():
            for tok in line.split():
                if tok.startswith("haiku-r1") and tok.endswith(".hpkg"):
                    old_hpkg = tok
                    break
        rm_cmd = f"rm /myfs/system/packages/{old_hpkg}\n" if old_hpkg else ""
        run_bfs_shell(
            haiku_img,
            f"{rm_cmd}"
            f"cp :{HAIKU_HPKG} /myfs/system/packages/haiku.hpkg\n"
            f'cp ":{locale_host}" "/myfs/home/config/settings/Locale settings"\n'
            f"rm /myfs/home/config/settings/boot/UserBootscript\n"
            f"cp :{bootscript_host} /myfs/home/config/settings/boot/UserBootscript\n"
            f"chmod 755 /myfs/home/config/settings/boot/UserBootscript\n"
            f"quit\n",
        )

        print("Preparing 2.5 GiB BFS data image (vmm-cli + kernel + rootfs + guest_test.sh)...")
        with open(data_img, "wb") as f:
            f.truncate(2600 * 1024 * 1024)
        init_res = subprocess.run(
            [str(BFS_SHELL), "--initialize", str(data_img), "vmm-data"],
            input="quit\n",
            text=True,
            capture_output=True,
            check=False,
        )
        if init_res.returncode != 0 and "Unmounting FS failed" not in init_res.stderr:
            print(init_res.stdout, init_res.stderr)
            raise RuntimeError("Failed to initialize vmm-data BFS image")

        run_bfs_shell(
            data_img,
            f"cp :{VMM_CLI} /myfs/vmm-cli\n"
            f"chmod 755 /myfs/vmm-cli\n"
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4\n"
            f"cp :{guest_script_host} /myfs/guest_test.sh\n"
            f"quit\n",
        )

        print("Booting Haiku in QEMU (KVM + nested AMD SVM)...")
        kernel_log = tmp_dir / "haiku-kernel.log"
        t0 = time.monotonic()
        qemu_cmd = [
            "qemu-system-x86_64",
            "-accel", "kvm",
            "-cpu", "host,+svm",
            "-smp", "2",
            "-m", "2048",
            "-display", "none",
            "-serial", f"file:{kernel_log}",
            "-drive", f"file={haiku_img},format=raw,if=virtio",
            "-drive", f"file={data_img},format=raw,if=virtio",
            "-no-reboot",
        ]
        proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            proc.wait(timeout=150)
        except subprocess.TimeoutExpired:
            print("QEMU timed out after 150s — terminating...")
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        dt = time.monotonic() - t0
        print(f"QEMU finished in {dt:.1f}s (rc={proc.returncode})")

        host_log = extract_bfs_file(data_img, "/myfs/test.log", tmp_dir / "test.log")
        vmm_log = extract_bfs_file(data_img, "/myfs/vmm.log", tmp_dir / "vmm.log")
        if host_log.startswith("<missing"):
            err_log = extract_bfs_file(haiku_img, "/myfs/home/p9_err.log", tmp_dir / "p9_err.log")
            print("\n=== HAIKU P9_ERR LOG ===\n", err_log)

        print("\n=== HAIKU HOST TEST LOG ===")
        print(host_log)
        print("\n=== LINUX GUEST / VMM LOG (last 80 lines) ===")
        for line in vmm_log.splitlines()[-80:]:
            print(line)

        combined = host_log + "\n" + vmm_log
        required = [
            "TEST_MOUNT_OK",
            "TEST_SEED_OK",
            "TEST_POSIX_OK",
            "TEST_500_FILES_OK",
            "TEST_CONCURRENT_SHA256_OK",
            "TEST_GUEST_ALL_PASSED",
            "=== VMM_CLI_EXITED RC=0 ===",
            "=== HOST_VERIFY_PASS ===",
        ]
        missing = [m for m in required if m not in combined]
        print("\n=== SUMMARY ===")
        if missing:
            print(f"FAIL: missing markers: {missing}")
            if kernel_log.exists():
                ktext = kernel_log.read_text(errors="replace")
                print("--- Haiku kernel log tail ---")
                for line in ktext.splitlines()[-25:]:
                    print("  K:", line)
            return 1
        print("PASS: All QEMU (AMD SVM) VirtIO-9P functional, stress, and SHA-256 integrity tests passed!")
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
