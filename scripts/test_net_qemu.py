#!/usr/bin/env python3
"""
Automated QEMU (AMD SVM / nested KVM) end-to-end test suite for VirtIO-Net.

Boots an ephemeral Haiku image in QEMU with nested KVM, injects the latest
`haiku.hpkg`, `vmm-cli`, Linux kernel, and Ubuntu rootfs on a secondary BFS
volume, and tests BOTH VirtIO-Net backends in a single run:

  Phase 1 — User-mode NAT (`--net user,hostfwd=tcp:18080:8080`):
    1. Verify Linux `virtio_net` probes `eth0` with MAC `52:54:00:12:34:56`
    2. Real DHCPv4 DISCOVER -> DHCPOFFER (`10.0.2.15`, gw `10.0.2.2`, dns `10.0.2.3`)
    3. ICMP Echo (`ping -c 3 10.0.2.2`)
    4. Outbound TCP NAT (`guest -> 10.0.2.2:18081 -> Haiku host 127.0.0.1:18081`):
       transfer 2 MiB random payload and verify SHA-256 + throughput
    5. Host-to-guest TCP port forwarding (`Haiku host curl http://127.0.0.1:18080/ -> guest:8080`)
    6. Clean ACPI S5 poweroff (`RC=0`)

  Phase 2 — Direct L2 Haiku TAP (`--net tap:/dev/tap/0`):
    1. Create Haiku TAP interface via `ifconfig tap/0 192.168.100.1 255.255.255.0 up`
    2. Launch `vmm-cli --net tap:/dev/tap/0`
    3. Guest configures `192.168.100.2/24`, pings Haiku host `192.168.100.1`, and starts HTTP server
    4. Haiku host pings guest `192.168.100.2` and fetches HTTP response via `curl` over `/dev/tap/0`
    5. Clean ACPI S5 poweroff (`RC=0`)
"""

import hashlib
import os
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
    echo "ERROR: vmm-data disk not found" >/boot/home/net_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
VMM_USER_LOG="$DATA_DIR/vmm_user.log"
VMM_TAP_LOG="$DATA_DIR/vmm_tap.log"
exec >"$LOG" 2>&1
echo "=== HAIKU_NET_SUITE_START DATA_DIR=$DATA_DIR ==="
cd "$DATA_DIR"

run_guest_phase() {
    PHASE="$1"
    NET_ARG="$2"
    GUEST_SCRIPT="$3"
    OUT_LOG="$4"
    HOST_HOOK="$5"

    echo "=== PHASE_${PHASE}_START NET=${NET_ARG} ==="
    rm -f "$OUT_LOG" /tmp/vmm_in.fifo
    mkfifo /tmp/vmm_in.fifo

    RUST_LOG=info ./vmm-cli \
        --kernel ./vmlinux-6.6.14 \
        --disk ./ubuntu-jammy.ext4 \
        --net "$NET_ARG" \
        --cmdline "console=ttyS0 root=/dev/vda rw init=/bin/sh reboot=k panic=1 pci=conf1" \
        </tmp/vmm_in.fifo >"$OUT_LOG" 2>&1 &
    VMM_PID=$!

    (
        exec 3>/tmp/vmm_in.fifo
        READY=0
        i=0
        while [ $i -lt 300 ]; do
            if grep -q "# " "$OUT_LOG" 2>/dev/null; then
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
            done < "$GUEST_SCRIPT"
        else
            echo "FEEDER_TIMEOUT_${PHASE}" >>"$LOG"
        fi
        w=0
        while [ $w -lt 60 ]; do
            kill -0 "$VMM_PID" 2>/dev/null || break
            sleep 1
            w=$((w + 1))
        done
        if kill -0 "$VMM_PID" 2>/dev/null; then
            echo "WATCHDOG_TIMEOUT_${PHASE}: killing $VMM_PID" >>"$LOG"
            kill -TERM "$VMM_PID" 2>/dev/null || true
            sleep 2
            kill -9 "$VMM_PID" 2>/dev/null || true
        fi
        exec 3>&-
    ) &
    FEED_PID=$!

    if [ -n "$HOST_HOOK" ]; then
        "$HOST_HOOK" "$OUT_LOG" "$VMM_PID" &
        HOOK_PID=$!
    else
        HOOK_PID=""
    fi

    wait "$VMM_PID"
    RC=$?
    wait "$FEED_PID" 2>/dev/null || true
    [ -n "$HOOK_PID" ] && wait "$HOOK_PID" 2>/dev/null || true
    echo "=== PHASE_${PHASE}_EXITED RC=$RC ==="
}

# Host helper for Phase 1 (User-mode NAT):
#   1) Serve 2 MiB payload.bin on 127.0.0.1:18081 via netcat
#   2) Wait for GUEST_HTTP_READY and curl http://127.0.0.1:18080/ (hostfwd)
cat > /tmp/hook_user.sh <<'EOF'
#!/bin/sh
OUT_LOG="$1"
VMM_PID="$2"
nc -l -p 18081 < /boot/home/vmm-data/payload.bin >/boot/home/vmm-data/nc.log 2>&1 &
NC_PID=$!

i=0
while [ $i -lt 300 ]; do
    if grep -q "GUEST_HTTP_READY" "$OUT_LOG" 2>/dev/null; then
        sleep 0.2
        RESP=$(curl -s --max-time 5 http://127.0.0.1:18080/ || true)
        echo "HOSTFWD_RESPONSE=$RESP"
        if [ "$RESP" = "hello-from-linux-guest-via-hostfwd" ]; then
            echo "=== HOST_USER_HOSTFWD_PASS ==="
        else
            echo "=== HOST_USER_HOSTFWD_FAIL ==="
        fi
        break
    fi
    kill -0 "$VMM_PID" 2>/dev/null && sleep 0.1 || break
    i=$((i + 1))
done
kill "$NC_PID" 2>/dev/null || true
EOF
chmod 755 /tmp/hook_user.sh

# Host helper for Phase 2 (Haiku TAP /dev/tap/0):
#   Wait for GUEST_TAP_HTTP_READY, then ping & curl guest 192.168.100.2:8082
cat > /tmp/hook_tap.sh <<'EOF'
#!/bin/sh
OUT_LOG="$1"
VMM_PID="$2"
i=0
while [ $i -lt 300 ]; do
    if grep -q "GUEST_TAP_HTTP_READY" "$OUT_LOG" 2>/dev/null; then
        sleep 0.2
        if ping -c 2 192.168.100.2 >/dev/null 2>&1; then
            echo "=== HOST_TAP_PING_PASS ==="
        else
            echo "=== HOST_TAP_PING_FAIL ==="
        fi
        RESP=$(curl -s --max-time 5 http://192.168.100.2:8082/ || true)
        echo "TAP_RESPONSE=$RESP"
        if [ "$RESP" = "hello-from-linux-guest-over-haiku-tap" ]; then
            echo "=== HOST_TAP_HTTP_PASS ==="
        else
            echo "=== HOST_TAP_HTTP_FAIL ==="
        fi
        break
    fi
    kill -0 "$VMM_PID" 2>/dev/null && sleep 0.1 || break
    i=$((i + 1))
done
EOF
chmod 755 /tmp/hook_tap.sh

# --- Phase 1: User-mode NAT ---
run_guest_phase "USER" "user,hostfwd=tcp:18080:8080" "$DATA_DIR/guest_user_test.sh" "$VMM_USER_LOG" "/tmp/hook_user.sh"

# --- Phase 2: Direct L2 Haiku TAP ---
echo "=== CONFIGURING_HAIKU_TAP ==="
ifconfig tap/0 192.168.100.1 255.255.255.0 up
ls -la /dev/tap/0
ifconfig tap/0
run_guest_phase "TAP" "tap:/dev/tap/0" "$DATA_DIR/guest_tap_test.sh" "$VMM_TAP_LOG" "/tmp/hook_tap.sh"

echo "=== QEMU_NET_SUITE_DONE ==="
sync
cd /boot/home
unmount "$DATA_DIR" 2>/dev/null || true
sync
shutdown -q
"""

GUEST_USER_TEST_TEMPLATE = r"""set -e
mount -t proc proc /proc
mount -t sysfs sys /sys
ip link show eth0
MAC=$(cat /sys/class/net/eth0/address)
echo "GUEST_MAC=$MAC"
[ "$MAC" = "52:54:00:12:34:56" ] && echo "TEST_MAC_OK"
ip link set lo up
ip link set eth0 up
python3 - <<'PY'
import socket, struct

# Send a real DHCPv4 DISCOVER and verify DHCPOFFER from UserNetBackend
mac = bytes([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
xid = 0xCAFEBABE
pkt = bytearray(240)
pkt[0] = 1  # BOOTREQUEST
pkt[1] = 1  # Ethernet
pkt[2] = 6  # HLEN
struct.pack_into("!I", pkt, 4, xid)
struct.pack_into("!H", pkt, 10, 0x8000)  # broadcast flag
pkt[28:34] = mac
pkt[236:240] = b"\x63\x82\x53\x63"  # magic cookie
pkt += bytes([53, 1, 1, 255])  # DHCPDISCOVER + END

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"eth0\0")
s.bind(("0.0.0.0", 68))
s.settimeout(5.0)
s.sendto(pkt, ("255.255.255.255", 67))
resp, _ = s.recvfrom(1500)
s.close()

assert resp[0] == 2, f"Expected BOOTREPLY, got {resp[0]}"
assert struct.unpack_from("!I", resp, 4)[0] == xid
yiaddr = ".".join(str(b) for b in resp[16:20])
siaddr = ".".join(str(b) for b in resp[20:24])
print(f"DHCP_OFFER yiaddr={yiaddr} siaddr={siaddr}")
assert yiaddr == "10.0.2.15", f"Unexpected yiaddr {yiaddr}"
assert siaddr == "10.0.2.2", f"Unexpected siaddr {siaddr}"
print("TEST_DHCP_OK")
PY
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
ping -c 3 10.0.2.2
echo "TEST_PING_GW_OK"
python3 - <<'PY'
import hashlib, socket, time

expected_sha = "__PAYLOAD_SHA256__"
t0 = time.monotonic()
s = socket.create_connection(("10.0.2.2", 18081), timeout=10)
h = hashlib.sha256()
total = 0
target = 2 * 1024 * 1024
try:
    while total < target:
        chunk = s.recv(65536)
        if not chunk:
            break
        h.update(chunk)
        total += len(chunk)
except Exception as e:
    print(f"OUTBOUND_TCP_ERR total={total} err={e}", flush=True)
    raise
s.close()
dt = max(time.monotonic() - t0, 1e-6)
got_sha = h.hexdigest()
mbps = (total / (1024 * 1024)) / dt
print(f"OUTBOUND_TCP bytes={total} sha256={got_sha} speed={mbps:.1f} MiB/s")
assert total == 2 * 1024 * 1024, f"Short read {total}"
assert got_sha == expected_sha, f"SHA mismatch {got_sha} != {expected_sha}"
print("TEST_OUTBOUND_TCP_OK")
PY
python3 - <<'PY'
import socket

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 8080))
srv.listen(4)
srv.settimeout(15.0)
print("GUEST_" + "HTTP_READY", flush=True)
conn, _ = srv.accept()
conn.settimeout(5.0)
_ = conn.recv(1024)
body = b"hello-from-linux-guest-via-hostfwd"
resp = (
    b"HTTP/1.1 200 OK\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
conn.sendall(resp)
conn.close()
srv.close()
print("TEST_HOSTFWD_SERVED_OK", flush=True)
PY
echo "TEST_USER_GUEST_ALL_PASSED"
poweroff -f
"""

GUEST_TAP_TEST_SCRIPT = r"""set -e
mount -t proc proc /proc
mount -t sysfs sys /sys
ip link set lo up
ip link set eth0 up
ip addr add 192.168.100.2/24 dev eth0
ping -c 2 192.168.100.1
echo "TEST_TAP_PING_HOST_OK"
python3 - <<'PY'
import socket

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 8082))
srv.listen(4)
srv.settimeout(15.0)
print("GUEST_TAP_" + "HTTP_READY", flush=True)
conn, _ = srv.accept()
conn.settimeout(5.0)
_ = conn.recv(1024)
body = b"hello-from-linux-guest-over-haiku-tap"
resp = (
    b"HTTP/1.1 200 OK\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
conn.sendall(resp)
conn.close()
srv.close()
print("TEST_TAP_HTTP_SERVED_OK", flush=True)
PY
echo "TEST_TAP_GUEST_ALL_PASSED"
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
            print(f"ERROR: required artifact missing: {p}", file=sys.stderr)
            return 1

    tmp = Path(tempfile.mkdtemp(prefix="haiku-net-qemu-"))
    try:
        print(f"Using temp dir: {tmp}")
        haiku_img = tmp / "haiku-test.image"
        data_img = tmp / "vmm-data.bfs"
        boot_script = tmp / "UserBootscript"
        locale_settings = tmp / "Locale settings"
        guest_user_script = tmp / "guest_user_test.sh"
        guest_tap_script = tmp / "guest_tap_test.sh"
        payload_file = tmp / "payload.bin"

        # Generate deterministic 2 MiB random payload for outbound TCP SHA-256 test
        payload_bytes = os.urandom(2 * 1024 * 1024)
        payload_sha = hashlib.sha256(payload_bytes).hexdigest()
        payload_file.write_bytes(payload_bytes)

        boot_script.write_text(USER_BOOTSCRIPT)
        locale_settings.write_text("\n")
        guest_user_script.write_text(
            GUEST_USER_TEST_TEMPLATE.replace("__PAYLOAD_SHA256__", payload_sha)
        )
        guest_tap_script.write_text(GUEST_TAP_TEST_SCRIPT)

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
            f'cp ":{locale_settings}" "/myfs/home/config/settings/Locale settings"\n'
            f"rm /myfs/home/config/settings/boot/UserBootscript\n"
            f"cp :{boot_script} /myfs/home/config/settings/boot/UserBootscript\n"
            f"chmod 755 /myfs/home/config/settings/boot/UserBootscript\n"
            f"quit\n",
        )

        print("Preparing 2.5 GiB BFS data image (vmm-cli + kernel + rootfs + payload)...")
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
            "\n".join(
                [
                    f"cp :{VMM_CLI} /myfs/vmm-cli",
                    "chmod 755 /myfs/vmm-cli",
                    f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14",
                    f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4",
                    f"cp :{payload_file} /myfs/payload.bin",
                    f"cp :{guest_user_script} /myfs/guest_user_test.sh",
                    f"cp :{guest_tap_script} /myfs/guest_tap_test.sh",
                    "quit",
                ]
            )
            + "\n",
        )

        print("Booting Haiku in QEMU (KVM + nested AMD SVM)...")
        t0 = time.time()
        qemu_cmd = [
            "qemu-system-x86_64",
            "-enable-kvm",
            "-cpu",
            "host,+svm",
            "-smp",
            "4",
            "-m",
            "2048",
            "-drive",
            f"file={haiku_img},format=raw,if=virtio",
            "-drive",
            f"file={data_img},format=raw,if=virtio",
            "-display",
            "none",
            "-serial",
            "none",
            "-no-reboot",
        ]
        res = subprocess.run(qemu_cmd, timeout=180, check=False)
        elapsed = time.time() - t0
        print(f"QEMU finished in {elapsed:.1f}s (rc={res.returncode})")

        host_log = extract_bfs_file(data_img, "/myfs/test.log", tmp / "test.log")
        nc_log = extract_bfs_file(data_img, "/myfs/nc.log", tmp / "nc.log")
        user_log = extract_bfs_file(data_img, "/myfs/vmm_user.log", tmp / "vmm_user.log")
        tap_log = extract_bfs_file(data_img, "/myfs/vmm_tap.log", tmp / "vmm_tap.log")

        print("\n=== HAIKU HOST TEST LOG ===")
        print(host_log)
        if nc_log.strip() and not nc_log.startswith("<missing"):
            print("\n=== NC LOG ===")
            print(nc_log)
        print("\n=== PHASE 1 (USER NAT) GUEST LOG (last 50 lines) ===")
        print("\n".join(user_log.splitlines()[-50:]))
        print("\n=== PHASE 2 (HAIKU TAP) GUEST LOG (last 40 lines) ===")
        print("\n".join(tap_log.splitlines()[-40:]))

        required_host = [
            "=== PHASE_USER_EXITED RC=0 ===",
            "=== HOST_USER_HOSTFWD_PASS ===",
            "=== PHASE_TAP_EXITED RC=0 ===",
            "=== HOST_TAP_PING_PASS ===",
            "=== HOST_TAP_HTTP_PASS ===",
            "=== QEMU_NET_SUITE_DONE ===",
        ]
        required_user = [
            "TEST_MAC_OK",
            "TEST_DHCP_OK",
            "TEST_PING_GW_OK",
            "TEST_OUTBOUND_TCP_OK",
            "TEST_HOSTFWD_SERVED_OK",
            "TEST_USER_GUEST_ALL_PASSED",
        ]
        required_tap = [
            "TEST_TAP_PING_HOST_OK",
            "TEST_TAP_HTTP_SERVED_OK",
            "TEST_TAP_GUEST_ALL_PASSED",
        ]

        missing = []
        for m in required_host:
            if m not in host_log:
                missing.append(f"host:{m}")
        for m in required_user:
            if m not in user_log:
                missing.append(f"user:{m}")
        for m in required_tap:
            if m not in tap_log:
                missing.append(f"tap:{m}")

        print("\n=== SUMMARY ===")
        if missing:
            print(f"FAIL: missing markers: {missing}")
            return 1
        print("PASS: All QEMU (AMD SVM) VirtIO-Net user-NAT (DHCP/ICMP/TCP/hostfwd) and Haiku TAP (/dev/tap/0) tests passed!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
