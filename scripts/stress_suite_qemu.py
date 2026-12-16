#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Tier 2 Automated QEMU (AMD SVM / nested KVM) Stress & Performance Test Bed for RenkuOS VMM.

Boots an ephemeral Haiku image in QEMU with nested KVM, injects:
  - latest haiku.hpkg
  - vmm-cli (Haiku, with --stats-out telemetry)
  - vmm-bench (Haiku host server & client)
  - vmm-bench-linux (static musl Linux guest binary)
  - vmlinux-6.6.14 + ubuntu-jammy.ext4

Executes all 5 stress phases inside a 4-vCPU SMP Linux guest:
  Phase 1 — CPU & SMP: SHA-256 scaling, cross-vCPU pipe IPI latency, mmap/mprotect EPT churn, pvclock monotonicity
  Phase 2 — Low-level IO: PIO VM-exit rate + cross-vCPU head-of-line blocking under concurrent disk/FS writers
  Phase 3 — Storage: VirtIO-Blk (O_DIRECT + CRC32C verify + DISCARD), VirtIO-FS metadata/stream, VirtIO-9P metadata/stream
  Phase 4 — Network & IPC: VirtIO-Net user NAT (TCP bulk 1 & 4 streams, TCP_RR, TCP_CRR, UDP echo) + VirtIO-Vsock
  Phase 5 — Combined Soak: concurrent CPU + Disk + FS + Net stress + VMM --stats-out telemetry capture + clean ACPI S5 poweroff

Usage:
  python3 scripts/stress_suite_qemu.py [--out-dir /tmp/stress_out] [--cpus 4] [--duration 3] [--soak 5]
"""

import argparse
import json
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
VMM_BENCH_HAIKU = VMM_ROOT / "target/x86_64-unknown-haiku/release/vmm-bench"
VMM_BENCH_LINUX = VMM_ROOT / "target/x86_64-unknown-linux-musl/release/vmm-bench"
LINUX_KERNEL = (VMM_ROOT / "kernels/vmlinux-6.6.14").resolve()
LINUX_DISK = VMM_ROOT / "kernels/ubuntu-jammy.ext4"


def build_user_bootscript(cpus: int, duration: int, soak: int) -> str:
    return rf"""#!/bin/sh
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
    echo "ERROR: vmm-data disk not found" >/boot/home/stress_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
exec >"$LOG" 2>&1
HOST_SRV_PID=""
VPID=""
cleanup() {{
    [ -n "$HOST_SRV_PID" ] && kill -TERM "$HOST_SRV_PID" 2>/dev/null || true
    [ -n "$VPID" ] && kill -TERM "$VPID" 2>/dev/null || true
    sync
    cd /boot/home
    unmount "$DATA_DIR" 2>/dev/null || true
    sync
    shutdown -q
}}
trap cleanup EXIT
cd "$DATA_DIR"

mkdir -p /tmp/vfs-share /tmp/p9-share "$DATA_DIR/results"
cp "$DATA_DIR/vmm-bench-linux" /tmp/vfs-share/vmm-bench
chmod 755 /tmp/vfs-share/vmm-bench

# Start Haiku host benchmark server (TCP + UDP) on loopback (reachable from guest via 10.0.2.2)
./vmm-bench net-server --bind 127.0.0.1:19101 --udp-bind 127.0.0.1:19102 >"$DATA_DIR/host_srv.log" 2>&1 &
HOST_SRV_PID=$!
sleep 0.5

rm -f /tmp/in.fifo /tmp/vsock.sock
mkfifo /tmp/in.fifo

echo "=== Launching {cpus}-vCPU SMP Linux 6.6.14 Stress Suite ==="
./vmm-cli \
    --cpus {cpus} \
    --memory 768 \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --virtiofs hostfs:/tmp/vfs-share \
    --share host9p:/tmp/p9-share \
    --balloon \
    --vsock /tmp/vsock.sock \
    --net user \
    --stats-out "$DATA_DIR/results/vmm_telemetry.json" \
    --cmdline "console=ttyS0 root=/dev/vda rw init=/bin/sh reboot=k panic=1 pci=conf1" \
    </tmp/in.fifo >"$DATA_DIR/guest.log" 2>&1 &
VPID=$!

exec 3>/tmp/in.fifo
i=0
while [ $i -lt 350 ]; do
    grep -q "# " "$DATA_DIR/guest.log" 2>/dev/null && break
    kill -0 "$VPID" 2>/dev/null || break
    sleep 0.1
    i=$((i + 1))
done

cat <<'GUESTEOF' >&3
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mkdir -p /dev/shm /mnt/vfs /mnt/p9
mount -t tmpfs tmpfs /dev/shm
mount -t virtiofs hostfs /mnt/vfs
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,cache=loose host9p /mnt/p9
cp /mnt/vfs/vmm-bench /tmp/vmm-bench
chmod 755 /tmp/vmm-bench
ip link set eth0 up 2>/dev/null || ifconfig eth0 up 2>/dev/null || true
ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up 2>/dev/null || true
ip route add default via 10.0.2.2 2>/dev/null || route add default gw 10.0.2.2 2>/dev/null || true
echo "GUEST_SETUP_OK NPROC=$(nproc)"
/tmp/vmm-bench cpu --threads {cpus} --duration {duration} --json-out /mnt/vfs/guest_cpu.json && echo "PHASE_CPU_OK"
/tmp/vmm-bench io --duration {duration} --bg-disk /tmp/io_bg.bin --bg-fs /mnt/vfs --json-out /mnt/vfs/guest_io.json && echo "PHASE_IO_OK"
rm -f /tmp/io_bg.bin
/tmp/vmm-bench disk --path /tmp/disk_bench.bin --size-mib 16 --duration {duration} --direct --verify --discard --json-out /mnt/vfs/guest_disk_blk.json && echo "PHASE_DISK_OK"
rm -f /tmp/disk_bench.bin
/tmp/vmm-bench fs --dir /mnt/vfs --files 150 --stream-mib 8 --json-out /mnt/vfs/guest_fs_virtiofs.json && echo "PHASE_VFS_OK"
/tmp/vmm-bench fs --dir /mnt/p9 --files 100 --stream-mib 4 --json-out /mnt/vfs/guest_fs_9p.json && echo "PHASE_9P_OK"
/tmp/vmm-bench net-client --target 10.0.2.2:19101 --udp-target 10.0.2.2:19102 --streams 4 --bulk-mib 8 --duration {duration} --crr-conns 32 --json-out /mnt/vfs/guest_net_user.json && echo "PHASE_NET_OK"
/tmp/vmm-bench net-server --bind 0.0.0.0:19201 --vsock-port 19300 >/mnt/vfs/vsock_srv.log 2>&1 &
GSRV=$!
sleep 0.5
touch /mnt/vfs/vsock_ready.flag
w=0
while [ ! -f /mnt/vfs/vsock_done.flag ] && [ $w -lt 200 ]; do sleep 0.2; w=$((w + 1)); done
kill $GSRV 2>/dev/null || true
/tmp/vmm-bench soak --duration {soak} --threads {cpus} --disk-path /tmp/soak.bin --fs-dir /mnt/vfs --net-target 10.0.2.2:19101 --json-out /mnt/vfs/guest_soak.json && echo "PHASE_SOAK_OK"
rm -f /tmp/soak.bin
cat /proc/interrupts > /mnt/vfs/interrupts.txt
umount /mnt/p9
umount /mnt/vfs
poweroff -f
GUESTEOF

# Wait for guest AF_VSOCK server readiness flag, then run host->guest VirtIO-Vsock benchmark
w=0
while [ $w -lt 800 ]; do
    if [ -f /tmp/vfs-share/vsock_ready.flag ]; then
        echo "=== Running Host->Guest VirtIO-Vsock Benchmark ==="
        if ./vmm-bench vsock-client --uds /tmp/vsock.sock --port 19300 --bulk-mib 8 --duration {duration} --json-out "$DATA_DIR/results/guest_vsock.json"; then
            echo "PHASE_VSOCK_OK"
        else
            echo "PHASE_VSOCK_FAIL"
            cat /tmp/vfs-share/vsock_srv.log 2>/dev/null || true
        fi
        touch /tmp/vfs-share/vsock_done.flag
        break
    fi
    kill -0 "$VPID" 2>/dev/null || break
    sleep 0.2
    w=$((w + 1))
done

# Wait for VMM clean exit
w=0
while [ $w -lt 600 ]; do
    kill -0 "$VPID" 2>/dev/null || break
    sleep 0.2
    w=$((w + 1))
done
exec 3>&-
wait "$VPID"
VMM_RC=$?
VPID=""
echo "VMM_RC=$VMM_RC"

for f in guest_cpu.json guest_io.json guest_disk_blk.json guest_fs_virtiofs.json guest_fs_9p.json guest_net_user.json guest_soak.json interrupts.txt; do
    [ -f "/tmp/vfs-share/$f" ] && cp "/tmp/vfs-share/$f" "$DATA_DIR/results/$f"
done

echo "=== GUEST CONSOLE TAIL ==="
tail -n 60 "$DATA_DIR/guest.log"

for m in PHASE_CPU_OK PHASE_IO_OK PHASE_DISK_OK PHASE_VFS_OK PHASE_9P_OK PHASE_NET_OK PHASE_SOAK_OK; do
    grep -q "$m" "$DATA_DIR/guest.log" && echo "TEST_${{m}}"
done
[ -s "$DATA_DIR/results/vmm_telemetry.json" ] && echo "TEST_TELEMETRY_OK"
[ "$VMM_RC" -eq 0 ] && echo "TEST_CLEAN_POWEROFF_OK"
echo "=== QEMU_STRESS_SUITE_DONE ==="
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
        line
        for line in (res.stdout + "\n" + res.stderr).splitlines()
        if "Error:" in line and "Unmounting FS failed" not in line
    ]
    if err_lines or (res.returncode != 0 and "Unmounting FS failed" not in res.stderr):
        raise RuntimeError(f"bfs_shell failed on {img}: {err_lines}\n{res.stdout}\n{res.stderr}")
    return res.stdout


def extract_bfs_file(img: Path, bfs_path: str, host_dst: Path) -> bool:
    host_dst.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(BFS_SHELL), str(img)],
        input=f"cp {bfs_path} :{host_dst}\nquit\n",
        text=True,
        capture_output=True,
        check=False,
    )
    return host_dst.exists() and host_dst.stat().st_size > 0


def print_summary(results_dir: Path) -> None:
    print("\n================ STRESS TEST BED SUMMARY ================")
    def load(name: str):
        p = results_dir / name
        return json.loads(p.read_text()) if p.exists() else None

    if cpu := load("guest_cpu.json"):
        print(
            f"CPU ({cpu['threads']} vCPUs): SHA256 1T={cpu['sha256_single_mb_s']:.1f} MB/s, "
            f"{cpu['threads']}T={cpu['sha256_multi_mb_s']:.1f} MB/s (eff={cpu['scaling_efficiency']*100:.1f}%), "
            f"IPI p50={cpu['ipi_latency']['p50_us']:.1f}us p99={cpu['ipi_latency']['p99_us']:.1f}us, "
            f"mmap={cpu['mmap_ops_per_sec']:.1f} ops/s, clock_back={cpu['clock_backward_jumps']}"
        )
    if io := load("guest_io.json"):
        print(
            f"IO (PIO={io['pio_supported']}): 1T={io['pio_single_exits_per_sec']:.0f} exits/s, "
            f"contended={io['pio_contended_exits_per_sec']:.0f} exits/s, "
            f"HoL p99 baseline={io['hol_baseline_probe_latency']['p99_us']:.1f}us "
            f"under_io={io['hol_under_io_probe_latency']['p99_us']:.1f}us "
            f"(spike={io['hol_p99_spike_ratio']:.2f}x)"
        )
    if disk := load("guest_disk_blk.json"):
        print(
            f"Disk (VirtIO-Blk, direct={disk['direct_io']}): "
            f"seq W={disk['seq_write_mb_s']:.1f} R={disk['seq_read_mb_s']:.1f} MB/s, "
            f"rand4K R={disk['rand4k_read_iops']:.0f} W={disk['rand4k_write_iops']:.0f} IOPS, "
            f"fsync={disk['fsync_ops_per_sec']:.0f} ops/s, verify_err={disk['verify_errors']}"
        )
    if vfs := load("guest_fs_virtiofs.json"):
        print(
            f"VirtIO-FS: create={vfs['create_ops_per_sec']:.0f}/s stat={vfs['stat_ops_per_sec']:.0f}/s "
            f"stream W={vfs['stream_write_mb_s']:.1f} R={vfs['stream_read_mb_s']:.1f} MB/s"
        )
    if p9 := load("guest_fs_9p.json"):
        print(
            f"VirtIO-9P: create={p9['create_ops_per_sec']:.0f}/s stat={p9['stat_ops_per_sec']:.0f}/s "
            f"stream W={p9['stream_write_mb_s']:.1f} R={p9['stream_read_mb_s']:.1f} MB/s"
        )
    if net := load("guest_net_user.json"):
        print(
            f"VirtIO-Net (user): TX 1T={net['bulk_tx_single_mb_s']:.1f} {net['streams']}T={net['bulk_tx_multi_mb_s']:.1f} MB/s, "
            f"RX 1T={net['bulk_rx_single_mb_s']:.1f} {net['streams']}T={net['bulk_rx_multi_mb_s']:.1f} MB/s, "
            f"RR64 p50={net['tcp_rr_64b_latency']['p50_us']:.0f}us p99={net['tcp_rr_64b_latency']['p99_us']:.0f}us, "
            f"CRR={net['tcp_crr_conns_per_sec']:.1f}/s"
        )
    if vsock := load("guest_vsock.json"):
        print(
            f"VirtIO-Vsock: TX={vsock['bulk_tx_mb_s']:.1f} MB/s RX={vsock['bulk_rx_mb_s']:.1f} MB/s, "
            f"RR64 p50={vsock['rr_64b_latency']['p50_us']:.0f}us p99={vsock['rr_64b_latency']['p99_us']:.0f}us"
        )
    if soak := load("guest_soak.json"):
        print(
            f"Soak ({soak['elapsed_secs']:.1f}s): cpu={soak['cpu_blocks_hashed']} "
            f"disk={soak['disk_verified_ops']} fs={soak['fs_ops']} "
            f"net={soak['net_roundtrips']} errors={soak['errors']}"
        )
    if tel := load("vmm_telemetry.json"):
        s = tel["summary"]
        print(
            f"VMM Telemetry: exits={s['total_exits']} ({s['exits_per_sec']:.0f}/s), "
            f"io_lock avg_wait={s['io_lock_avg_wait_us']:.2f}us max_wait={s['io_lock_max_wait_us']:.1f}us "
            f"avg_hold={s['io_lock_avg_hold_us']:.2f}us max_hold={s['io_lock_max_hold_us']:.1f}us, "
            f"blk_avg={tel['virtio_blk']['sync_io_avg_us']:.1f}us fs_avg={tel['virtio_fs']['avg_us']:.1f}us"
        )
    print("=========================================================\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Tier 2 QEMU E2E Stress Test Bed for RenkuOS VMM")
    parser.add_argument("--out-dir", type=Path, default=None, help="Directory to save extracted JSON reports")
    parser.add_argument("--cpus", type=int, default=4, help="Guest vCPUs (default: 4)")
    parser.add_argument("--duration", type=int, default=3, help="Seconds per benchmark phase (default: 3)")
    parser.add_argument("--soak", type=int, default=5, help="Seconds for combined soak phase (default: 5)")
    parser.add_argument("--timeout", type=int, default=240, help="QEMU wall-clock timeout in seconds (default: 240)")
    args = parser.parse_args()

    for p in (
        BASE_IMAGE,
        HAIKU_HPKG,
        BFS_SHELL,
        VMM_CLI,
        VMM_BENCH_HAIKU,
        VMM_BENCH_LINUX,
        LINUX_KERNEL,
        LINUX_DISK,
    ):
        if not p.exists():
            print(f"ERROR: missing artifact {p} (run scripts/build_stress_bed.sh first)", file=sys.stderr)
            return 1

    tmp = Path(tempfile.mkdtemp(prefix="haiku-stress-qemu-"))
    results_dir = args.out_dir if args.out_dir else (tmp / "results")
    results_dir.mkdir(parents=True, exist_ok=True)

    try:
        haiku_img = tmp / "haiku-test.image"
        data_img = tmp / "vmm-data.bfs"
        boot_script = tmp / "UserBootscript"
        locale_settings = tmp / "Locale settings"

        boot_script.write_text(build_user_bootscript(args.cpus, args.duration, args.soak))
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
            f.truncate(2800 * 1024 * 1024)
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
            f"cp :{VMM_BENCH_HAIKU} /myfs/vmm-bench\n"
            f"chmod 755 /myfs/vmm-bench\n"
            f"cp :{VMM_BENCH_LINUX} /myfs/vmm-bench-linux\n"
            f"chmod 755 /myfs/vmm-bench-linux\n"
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4\n"
            f"quit\n",
        )

        print(f"Booting Haiku in QEMU (KVM + nested AMD SVM, {args.cpus} vCPUs) for full stress suite...")
        t0 = time.time()
        try:
            res = subprocess.run(
                [
                    "qemu-system-x86_64",
                    "-enable-kvm",
                    "-cpu", "host,+svm",
                    "-smp", str(max(args.cpus, 4)),
                    "-m", "2560",
                    "-drive", f"file={haiku_img},format=raw,if=virtio",
                    "-drive", f"file={data_img},format=raw,if=virtio",
                    "-display", "none",
                    "-serial", "none",
                    "-no-reboot",
                ],
                timeout=args.timeout,
                check=False,
            )
            print(f"QEMU finished in {time.time() - t0:.1f}s (rc={res.returncode})")
        except subprocess.TimeoutExpired:
            print(f"QEMU TIMED OUT after {time.time() - t0:.1f}s!")

        log_dst = results_dir / "test.log"
        extract_bfs_file(data_img, "/myfs/test.log", log_dst)
        host_log = log_dst.read_text(errors="replace") if log_dst.exists() else "<missing test.log>"

        for name in (
            "guest_cpu.json",
            "guest_io.json",
            "guest_disk_blk.json",
            "guest_fs_virtiofs.json",
            "guest_fs_9p.json",
            "guest_net_user.json",
            "guest_vsock.json",
            "guest_soak.json",
            "vmm_telemetry.json",
            "interrupts.txt",
        ):
            extract_bfs_file(data_img, f"/myfs/results/{name}", results_dir / name)

        print("\n=== HAIKU STRESS TEST LOG ===")
        print(host_log[-6000:])

        print_summary(results_dir)

        required = [
            "TEST_PHASE_CPU_OK",
            "TEST_PHASE_IO_OK",
            "TEST_PHASE_DISK_OK",
            "TEST_PHASE_VFS_OK",
            "TEST_PHASE_9P_OK",
            "TEST_PHASE_NET_OK",
            "PHASE_VSOCK_OK",
            "TEST_PHASE_SOAK_OK",
            "TEST_TELEMETRY_OK",
            "TEST_CLEAN_POWEROFF_OK",
            "=== QEMU_STRESS_SUITE_DONE ===",
        ]
        missing = [m for m in required if m not in host_log]
        if missing:
            extract_bfs_file(data_img, "/myfs/guest.log", results_dir / "guest.log")
            if (results_dir / "guest.log").exists():
                print("\n=== GUEST LOG TAIL ===")
                print((results_dir / "guest.log").read_text(errors="replace")[-4000:])
            print(f"FAIL: missing markers: {missing}")
            return 1

        print(f"PASS: Full RenkuOS VMM stress suite passed! Reports in {results_dir}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
