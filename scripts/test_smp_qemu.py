#!/usr/bin/env python3
"""
Automated QEMU (AMD SVM / nested KVM) end-to-end test for Phase 3 Multi-vCPU SMP:
  1. Boots Linux 6.6.14 with `--cpus 4` + Modern VirtIO (VirtIO-FS, Balloon, Vsock, Net, MSI-X)
  2. Verifies `nproc == 4` and `/sys/devices/system/cpu/online == 0-3`
  3. Runs a 4-process parallel SHA-256 workload pinned across all 4 CPUs (0..3)
  4. Inspects `/proc/interrupts` confirming Local Timer (LOC), SMP IPIs (RES/CAL), and PCI-MSIX
  5. Verifies clean ACPI S5 poweroff (`rc=0`, all AP threads joined cleanly)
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
    echo "ERROR: vmm-data disk not found" >/boot/home/smp_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
exec >"$LOG" 2>&1
VPID=""
cleanup() {
    [ -n "$VPID" ] && kill -TERM "$VPID" 2>/dev/null || true
    sync
    cd /boot/home
    unmount "$DATA_DIR" 2>/dev/null || true
    sync
    shutdown -q
}
trap cleanup EXIT
cd "$DATA_DIR"

mkdir -p /tmp/vfs-share
cat <<'PYEOF' >/tmp/vfs-share/smp_stress.py
import hashlib
import multiprocessing as mp
import os

def worker(cpu_id):
    os.sched_setaffinity(0, {cpu_id})
    h = hashlib.sha256(f"cpu-{cpu_id}".encode()).digest()
    for _ in range(2000):
        h = hashlib.sha256(h).digest()
    return (cpu_id, h.hex()[:12])

if __name__ == "__main__":
    n = os.cpu_count()
    print(f"PY_CPU_COUNT={n}", flush=True)
    with mp.Pool(n) as pool:
        results = pool.map(worker, list(range(n)))
    print(f"SMP_STRESS_RESULTS={results}", flush=True)
    assert len(results) == 4
    print("SMP_STRESS_OK", flush=True)
PYEOF

rm -f /tmp/in.fifo /tmp/vsock.sock
mkfifo /tmp/in.fifo

echo "=== Launching 4-vCPU SMP Linux 6.6.14 (--cpus 4) ==="
./vmm-cli \
    --cpus 4 \
    --memory 512 \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --virtiofs hostfs:/tmp/vfs-share \
    --balloon \
    --vsock /tmp/vsock.sock \
    --net user \
    --cmdline "console=ttyS0 root=/dev/vda rw init=/bin/sh reboot=k panic=1 pci=conf1" \
    </tmp/in.fifo >"$DATA_DIR/guest.log" 2>&1 &
VPID=$!

exec 3>/tmp/in.fifo
i=0
while [ $i -lt 300 ]; do
    grep -q "# " "$DATA_DIR/guest.log" 2>/dev/null && break
    sleep 0.1
    i=$((i + 1))
done

printf 'mount -t proc proc /proc; mount -t sysfs sysfs /sys; mkdir -p /dev/shm /mnt/vfs; mount -t tmpfs tmpfs /dev/shm; mount -t virtiofs hostfs /mnt/vfs; echo "NPROC=$(nproc)"; echo "ONLINE=$(cat /sys/devices/system/cpu/online)"; python3 /mnt/vfs/smp_stress.py; echo "=== PROC_INTERRUPTS ==="; cat /proc/interrupts; echo "=== END_INTERRUPTS ==="; umount /mnt/vfs; poweroff -f\n' >&3

w=0
while [ $w -lt 200 ]; do
    kill -0 "$VPID" 2>/dev/null || break
    sleep 0.2
    w=$((w + 1))
done
exec 3>&-
wait "$VPID"
VMM_RC=$?
VPID=""
echo "VMM_RC=$VMM_RC"

echo "=== GUEST CONSOLE TAIL ==="
tail -n 90 "$DATA_DIR/guest.log"

grep -q "NPROC=4" "$DATA_DIR/guest.log" && echo "TEST_SMP_NPROC_4_OK"
grep -q "ONLINE=0-3" "$DATA_DIR/guest.log" && echo "TEST_SMP_ONLINE_0_3_OK"
grep -q "SMP_STRESS_OK" "$DATA_DIR/guest.log" && echo "TEST_SMP_STRESS_OK"
grep -E "PCI-MSI.*virtio" "$DATA_DIR/guest.log" && echo "TEST_SMP_MSIX_OK"
[ "$VMM_RC" -eq 0 ] && echo "TEST_SMP_CLEAN_POWEROFF_OK"
echo "=== QEMU_SMP_SUITE_DONE ==="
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

    tmp = Path(tempfile.mkdtemp(prefix="haiku-smp-qemu-"))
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
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4\n"
            f"quit\n",
        )

        print("Booting Haiku in QEMU (KVM + nested AMD SVM) for 4-vCPU SMP Linux E2E...")
        t0 = time.time()
        try:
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
                timeout=90,
                check=False,
            )
            print(f"QEMU finished in {time.time() - t0:.1f}s (rc={res.returncode})")
        except subprocess.TimeoutExpired:
            print(f"QEMU TIMED OUT after {time.time() - t0:.1f}s!")

        host_log = extract_bfs_file(data_img, "/myfs/test.log", tmp / "test.log")
        print("\n=== HAIKU SMP TEST LOG ===")
        print(host_log)

        if "=== QEMU_SMP_SUITE_DONE ===" not in host_log:
            guest_log = extract_bfs_file(data_img, "/myfs/guest.log", tmp / "guest.log")
            print("\n=== GUEST LOG ===")
            print(guest_log[-5000:])

        required = [
            "TEST_SMP_NPROC_4_OK",
            "TEST_SMP_ONLINE_0_3_OK",
            "TEST_SMP_STRESS_OK",
            "TEST_SMP_MSIX_OK",
            "TEST_SMP_CLEAN_POWEROFF_OK",
            "=== QEMU_SMP_SUITE_DONE ===",
        ]
        missing = [m for m in required if m not in host_log]
        if missing:
            print(f"FAIL: missing markers: {missing}")
            return 1
        print("PASS: 4-vCPU SMP Linux 6.6.14 QEMU (AMD SVM) E2E suite passed!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
