#!/bin/sh
# SPDX-License-Identifier: MIT
# Tier 3 Bare-Metal RenkuOS/Haiku VMM Stress & Performance Benchmark Suite.
#
# Runs:
#   1. Native RenkuOS host baseline (CPU, Disk, FS, Loopback TCP) via Haiku `vmm-bench`
#   2. Linux guest stress suite inside `vmm-cli --stats-out` across:
#      - 1-vCPU & N-vCPU SMP CPU / IPI / EPT-mmap / pvclock
#      - Low-level PIO VM-exit rate & cross-vCPU head-of-line blocking under disk/FS load
#      - VirtIO-Blk Raw disk (O_DIRECT + CRC verify), VirtIO-FS, VirtIO-9P
#      - VirtIO-Net User NAT (`smoltcp`), optional TAP, and VirtIO-Vsock
#      - Combined concurrent Soak stress test
#
# Expected files in WORK_DIR (default: current directory):
#   ./vmm-cli            (Haiku x86_64)
#   ./vmm-bench          (Haiku x86_64)
#   ./vmm-bench-linux    (static Linux musl x86_64)
#   ./vmlinux-6.6.14     (Linux kernel)
#   ./ubuntu-jammy.ext4  (Linux rootfs)

set -e

WORK_DIR="${WORK_DIR:-$(pwd)}"
OUT_DIR="${OUT_DIR:-$WORK_DIR/bench-results-$(date +%Y%m%d-%H%M%S)}"
CPUS="${CPUS:-4}"
MEM_MIB="${MEM_MIB:-1024}"
DURATION="${DURATION:-8}"
SOAK_DURATION="${SOAK_DURATION:-20}"
DISK_IMG="${DISK_IMG:-$WORK_DIR/ubuntu-jammy.ext4}"
KERNEL_IMG="${KERNEL_IMG:-$WORK_DIR/vmlinux-6.6.14}"

for bin in "$WORK_DIR/vmm-cli" "$WORK_DIR/vmm-bench" "$WORK_DIR/vmm-bench-linux" "$KERNEL_IMG" "$DISK_IMG"; do
    if [ ! -e "$bin" ]; then
        echo "ERROR: missing required file: $bin" >&2
        exit 1
    fi
done

mkdir -p "$OUT_DIR" "$OUT_DIR/vfs_share" "$OUT_DIR/p9_share"
cp "$WORK_DIR/vmm-bench-linux" "$OUT_DIR/vfs_share/vmm-bench"
chmod 755 "$OUT_DIR/vfs_share/vmm-bench"

HOST_SRV_PID=""
VMM_PID=""
cleanup() {
    [ -n "$HOST_SRV_PID" ] && kill -TERM "$HOST_SRV_PID" 2>/dev/null || true
    [ -n "$VMM_PID" ] && kill -TERM "$VMM_PID" 2>/dev/null || true
    rm -f /tmp/haiku_bench_in.fifo /tmp/haiku_bench_vsock.sock /tmp/haiku_host_disk.bin
}
trap cleanup EXIT

echo "============================================================"
echo "RenkuOS Tier 3 Bare-Metal VMM Stress Suite"
echo "Output: $OUT_DIR | CPUs: $CPUS | Mem: ${MEM_MIB} MiB"
echo "============================================================"

echo "--- [1/3] Running Native RenkuOS Host Baseline ---"
"$WORK_DIR/vmm-bench" cpu --threads "$CPUS" --duration "$DURATION" \
    --json-out "$OUT_DIR/host_cpu.json" >/dev/null
"$WORK_DIR/vmm-bench" disk --path /tmp/haiku_host_disk.bin --size-mib 64 --duration "$DURATION" --verify \
    --json-out "$OUT_DIR/host_disk.json" >/dev/null
rm -f /tmp/haiku_host_disk.bin
"$WORK_DIR/vmm-bench" fs --dir "$OUT_DIR/vfs_share" --files 400 --stream-mib 32 \
    --json-out "$OUT_DIR/host_fs.json" >/dev/null

# Start host net-server for both host loopback baseline and guest VirtIO-Net benchmark
"$WORK_DIR/vmm-bench" net-server --bind 127.0.0.1:19101 --udp-bind 127.0.0.1:19102 \
    >"$OUT_DIR/host_net_server.log" 2>&1 &
HOST_SRV_PID=$!
sleep 0.5
"$WORK_DIR/vmm-bench" net-client --target 127.0.0.1:19101 --udp-target 127.0.0.1:19102 \
    --streams 4 --bulk-mib 32 --duration "$DURATION" --crr-conns 64 \
    --json-out "$OUT_DIR/host_net.json" >/dev/null

echo "--- [2/3] Launching Linux Guest (--cpus $CPUS --memory $MEM_MIB) ---"
rm -f /tmp/haiku_bench_in.fifo /tmp/haiku_bench_vsock.sock
mkfifo /tmp/haiku_bench_in.fifo

"$WORK_DIR/vmm-cli" \
    --cpus "$CPUS" \
    --memory "$MEM_MIB" \
    --kernel "$KERNEL_IMG" \
    --disk "$DISK_IMG" \
    --virtiofs "hostfs:$OUT_DIR/vfs_share" \
    --share "host9p:$OUT_DIR/p9_share" \
    --net "user" \
    --vsock /tmp/haiku_bench_vsock.sock \
    --balloon \
    --stats-out "$OUT_DIR/vmm_telemetry.json" \
    --cmdline "console=ttyS0 root=/dev/vda rw init=/bin/sh reboot=k panic=1 pci=conf1" \
    </tmp/haiku_bench_in.fifo >"$OUT_DIR/guest_console.log" 2>&1 &
VMM_PID=$!

exec 3>/tmp/haiku_bench_in.fifo
i=0
while [ $i -lt 300 ]; do
    grep -q "# " "$OUT_DIR/guest_console.log" 2>/dev/null && break
    sleep 0.1
    i=$((i + 1))
done

cat <<EOF >&3
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mkdir -p /dev/shm /mnt/vfs /mnt/p9 /tmp/bench
mount -t tmpfs tmpfs /dev/shm
mount -t virtiofs hostfs /mnt/vfs
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,cache=loose host9p /mnt/p9
cp /mnt/vfs/vmm-bench /tmp/vmm-bench
chmod 755 /tmp/vmm-bench
ip link set eth0 up 2>/dev/null || ifconfig eth0 up 2>/dev/null || true
ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up 2>/dev/null || true
ip route add default via 10.0.2.2 2>/dev/null || route add default gw 10.0.2.2 2>/dev/null || true
cat /proc/interrupts > /mnt/vfs/interrupts_before.txt
/tmp/vmm-bench cpu --threads $CPUS --duration $DURATION --json-out /mnt/vfs/guest_cpu.json
/tmp/vmm-bench io --duration $DURATION --bg-disk /tmp/bench_io_bg.bin --bg-fs /mnt/vfs --json-out /mnt/vfs/guest_io.json
rm -f /tmp/bench_io_bg.bin
/tmp/vmm-bench disk --path /tmp/bench_disk.bin --size-mib 64 --duration $DURATION --direct --verify --discard --json-out /mnt/vfs/guest_disk_blk.json
rm -f /tmp/bench_disk.bin
/tmp/vmm-bench fs --dir /mnt/vfs --files 400 --stream-mib 32 --json-out /mnt/vfs/guest_fs_virtiofs.json
/tmp/vmm-bench fs --dir /mnt/p9 --files 200 --stream-mib 16 --json-out /mnt/vfs/guest_fs_9p.json
/tmp/vmm-bench net-client --target 10.0.2.2:19101 --udp-target 10.0.2.2:19102 --streams 4 --bulk-mib 32 --duration $DURATION --crr-conns 64 --json-out /mnt/vfs/guest_net_user.json
/tmp/vmm-bench net-server --bind 0.0.0.0:19201 --vsock-port 19300 >/mnt/vfs/guest_vsock_srv.log 2>&1 &
GSRV=\$!
sleep 0.5
touch /mnt/vfs/vsock_ready.flag
while [ ! -f /mnt/vfs/vsock_done.flag ]; do sleep 0.2; done
kill \$GSRV 2>/dev/null || true
/tmp/vmm-bench soak --duration $SOAK_DURATION --threads $CPUS --disk-path /tmp/soak.bin --fs-dir /mnt/vfs --net-target 10.0.2.2:19101 --json-out /mnt/vfs/guest_soak.json
rm -f /tmp/soak.bin
cat /proc/interrupts > /mnt/vfs/interrupts_after.txt
umount /mnt/p9
umount /mnt/vfs
poweroff -f
EOF

# Wait for guest AF_VSOCK server readiness flag, run host-side vsock-client benchmark, then signal guest
w=0
while [ $w -lt 1200 ]; do
    if [ -f "$OUT_DIR/vfs_share/vsock_ready.flag" ]; then
        echo "--- Running Host->Guest VirtIO-Vsock Benchmark ---"
        "$WORK_DIR/vmm-bench" vsock-client --uds /tmp/haiku_bench_vsock.sock --port 19300 \
            --bulk-mib 32 --duration "$DURATION" \
            --json-out "$OUT_DIR/guest_vsock.json" >/dev/null || true
        touch "$OUT_DIR/vfs_share/vsock_done.flag"
        break
    fi
    kill -0 "$VMM_PID" 2>/dev/null || break
    sleep 0.25
    w=$((w + 1))
done

wait "$VMM_PID"
VMM_RC=$?
VMM_PID=""
exec 3>&-

# Move guest JSON outputs up into OUT_DIR for easy comparison with bench_compare.py
for f in guest_cpu.json guest_io.json guest_disk_blk.json guest_fs_virtiofs.json guest_fs_9p.json guest_net_user.json guest_soak.json interrupts_before.txt interrupts_after.txt; do
    [ -f "$OUT_DIR/vfs_share/$f" ] && mv "$OUT_DIR/vfs_share/$f" "$OUT_DIR/$f"
done

echo "--- [3/3] Completed (VMM_RC=$VMM_RC). Reports saved in $OUT_DIR ---"
ls -lh "$OUT_DIR"/*.json 2>/dev/null || true
exit "$VMM_RC"
