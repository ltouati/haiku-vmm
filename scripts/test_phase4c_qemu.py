#!/usr/bin/env python3
"""
Automated QEMU (AMD SVM / nested KVM) end-to-end test for Phase 4c:
  1. PCI MSI-X via real nvmm_vlapic_msi() verified in guest /proc/interrupts
  2. VirtIO-FS (--virtiofs hostfs:/tmp/vfs-share): mount, RW, truncate, rename,
     symlink, readdir, statfs, host-visible persistence
  3. Dynamic VirtIO-Balloon (--balloon-ctl /tmp/balloon.sock): SET 64 ->
     actual_pages > 0 -> SET 0 -> actual_pages == 0
  4. Modern VirtIO-Net 1.0 + TX Checksum Offload (--net user,hostfwd=tcp:18080:8080):
     MTU=1500, TCP data round-trip through smoltcp hostfwd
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
HAIKU_GCC = HAIKU_NVMM / "generated.x86_64/cross-tools-x86_64/bin/x86_64-unknown-haiku-gcc"
DEVEL_LIB = HAIKU_NVMM / "generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/lib"
SYS_LIB = HAIKU_NVMM / "generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku.hpkg/contents/lib"
SYS_INC = HAIKU_NVMM / "generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/headers"
VMM_CLI = VMM_ROOT / "target/x86_64-unknown-haiku/release/vmm-cli"
LINUX_KERNEL = (VMM_ROOT / "kernels/vmlinux-6.6.14").resolve()
LINUX_DISK = VMM_ROOT / "kernels/ubuntu-jammy.ext4"

# Tiny standalone C helper for Haiku to send one command line to a Unix socket or TCP port.
SOCK_CMD_C = r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    int fd = -1;
    if (strcmp(argv[1], "unix") == 0) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return 3;
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        strncpy(sa.sun_path, argv[2], sizeof(sa.sun_path) - 1);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) return 4;
    } else if (strcmp(argv[1], "tcp") == 0) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return 3;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)atoi(argv[2]));
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) return 4;
    } else {
        return 2;
    }
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    const char *msg = argv[3];
    if (write(fd, msg, strlen(msg)) < 0) return 5;
    if (write(fd, "\n", 1) < 0) return 5;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        fputs(buf, stdout);
    }
    close(fd);
    return n > 0 ? 0 : 6;
}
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
    echo "ERROR: vmm-data disk not found" >/boot/home/phase4c_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
exec >"$LOG" 2>&1
cleanup() {
    kill -TERM "$VPID" 2>/dev/null || true
    sync
    cd /boot/home
    unmount "$DATA_DIR" 2>/dev/null || true
    sync
    shutdown -q
}
trap cleanup EXIT
cd "$DATA_DIR"

mkdir -p /tmp/vfs-share
echo "from-haiku-host" >/tmp/vfs-share/seed.txt
rm -f /tmp/in.fifo /tmp/balloon.sock /tmp/vsock.sock
mkfifo /tmp/in.fifo

echo "=== Launching vmm-cli with VirtIO-FS + Balloon-Ctl + Vsock + Modern VirtIO-Net (all MSI-X) ==="
./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --virtiofs hostfs:/tmp/vfs-share \
    --balloon-ctl /tmp/balloon.sock \
    --vsock /tmp/vsock.sock \
    --net user,hostfwd=tcp:18080:8080 \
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

# 1. Mount /proc and /sys (init=/bin/sh does not auto-mount them), then test VirtIO-FS
printf 'mount -t proc proc /proc; mount -t sysfs sysfs /sys; mkdir -p /mnt/vfs && mount -t virtiofs hostfs /mnt/vfs && cat /mnt/vfs/seed.txt && echo "from-linux-guest" >/mnt/vfs/out.txt && truncate -s 10 /mnt/vfs/out.txt && mv /mnt/vfs/out.txt /mnt/vfs/renamed.txt && ln -s seed.txt /mnt/vfs/link.txt && ls -1 /mnt/vfs | sort && df -k /mnt/vfs && echo GUEST_VFS_DONE\n' >&3
i=0; while [ $i -lt 100 ]; do grep -q "GUEST_VFS_DONE" "$DATA_DIR/guest.log" && break; sleep 0.1; i=$((i + 1)); done

# Check host-side visibility of VirtIO-FS writes
if [ -f /tmp/vfs-share/renamed.txt ] && [ "$(wc -c </tmp/vfs-share/renamed.txt)" -eq 10 ] && [ -L /tmp/vfs-share/link.txt ]; then
    echo "TEST_VIRTIOFS_RW_HOST_OK"
fi

# 2. Verify Modern VirtIO-Net 1.0 + TX Checksum Offload + hostfwd TCP roundtrip
cat <<'PYEOF' >/tmp/vfs-share/tcp_echo.py
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen(1)
print("TCP_READY", flush=True)
c, _ = s.accept()
d = c.recv(1024)
c.sendall(b"ECHO:" + d)
c.close()
s.close()
PYEOF
printf 'ip addr add 10.0.2.15/24 dev eth0 && ip link set eth0 up && ip route add default via 10.0.2.2 && echo "NET_MTU=$(cat /sys/class/net/eth0/mtu)" && python3 /mnt/vfs/tcp_echo.py &\n' >&3
i=0; while [ $i -lt 100 ]; do grep -q "TCP_READY" "$DATA_DIR/guest.log" && break; sleep 0.1; i=$((i + 1)); done

TCP_REPLY=$(./sock_cmd tcp 18080 "MODERN_NET_CSUM_TEST" || echo "SOCK_CMD_ERR=$?")
echo "TCP_REPLY=$TCP_REPLY"
[ "$TCP_REPLY" = "ECHO:MODERN_NET_CSUM_TEST" ] && echo "TEST_MODERN_NET_TCP_OK"

# 3. Verify Dynamic VirtIO-Balloon target inflation (SET 64 -> actual_pages > 0) and deflation (SET 0 -> 0)
S0=$(./sock_cmd unix /tmp/balloon.sock "STATS" || echo "SOCK_ERR=$?")
echo "BALLOON_INITIAL=$S0"
SET_INFLATE=$(./sock_cmd unix /tmp/balloon.sock "SET 64" || echo "SOCK_ERR=$?")
echo "BALLOON_SET64=$SET_INFLATE"
INFLATED=0
for _t in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    S=$(./sock_cmd unix /tmp/balloon.sock "STATS" || true)
    echo "BALLOON_POLL_INFLATE=$S"
    ACT=$(echo "$S" | sed -n 's/.*actual_pages=\([0-9]*\).*/\1/p')
    if [ -n "$ACT" ] && [ "$ACT" -gt 0 ]; then
        INFLATED=1
        break
    fi
    sleep 0.2
done
[ "$INFLATED" -eq 1 ] && echo "TEST_BALLOON_INFLATE_OK"

SET_DEFLATE=$(./sock_cmd unix /tmp/balloon.sock "SET 0" || echo "SOCK_ERR=$?")
echo "BALLOON_SET0=$SET_DEFLATE"
DEFLATED=0
for _t in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    S=$(./sock_cmd unix /tmp/balloon.sock "STATS" || true)
    echo "BALLOON_POLL_DEFLATE=$S"
    ACT=$(echo "$S" | sed -n 's/.*actual_pages=\([0-9]*\).*/\1/p')
    if [ "$ACT" = "0" ]; then
        DEFLATED=1
        break
    fi
    sleep 0.2
done
[ "$DEFLATED" -eq 1 ] && echo "TEST_BALLOON_DEFLATE_OK"

# 4. Inspect guest /proc/interrupts for real PCI-MSI-X interrupts!
printf 'echo "=== PROC_INTERRUPTS ==="; cat /proc/interrupts; echo "=== END_INTERRUPTS ==="; umount /mnt/vfs; poweroff -f\n' >&3
w=0; while [ $w -lt 60 ]; do kill -0 "$VPID" 2>/dev/null || break; sleep 0.2; w=$((w + 1)); done
exec 3>&-
wait "$VPID" || true

echo "=== GUEST CONSOLE TAIL ==="
tail -n 60 "$DATA_DIR/guest.log"

grep -q "from-haiku-host" "$DATA_DIR/guest.log" && echo "TEST_VIRTIOFS_READ_OK"
grep -q "NET_MTU=1500" "$DATA_DIR/guest.log" && echo "TEST_MODERN_NET_MTU_OK"
grep -E "PCI-MSI.*virtio" "$DATA_DIR/guest.log" && echo "TEST_PCI_MSIX_ACTIVE_OK"

echo "=== QEMU_PHASE4C_SUITE_DONE ==="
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
    for p in (BASE_IMAGE, HAIKU_HPKG, BFS_SHELL, HAIKU_GCC, VMM_CLI, LINUX_KERNEL, LINUX_DISK):
        if not p.exists():
            print(f"ERROR: missing artifact {p}", file=sys.stderr)
            return 1

    tmp = Path(tempfile.mkdtemp(prefix="haiku-phase4c-qemu-"))
    try:
        sock_c = tmp / "sock_cmd.c"
        sock_bin = tmp / "sock_cmd"
        sock_c.write_text(SOCK_CMD_C)
        gcc_res = subprocess.run(
            [
                str(HAIKU_GCC),
                "-O2",
                f"--sysroot={DEVEL_LIB.parent.parent}",
                f"-I{SYS_INC}",
                f"-I{SYS_INC}/posix",
                f"-I{SYS_INC}/os",
                f"-I{SYS_INC}/bsd",
                f"-B{DEVEL_LIB}",
                f"-L{SYS_LIB}",
                f"-L{DEVEL_LIB}",
                f"-Wl,-rpath-link,{SYS_LIB}",
                str(sock_c),
                "-lnetwork",
                "-o",
                str(sock_bin),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if gcc_res.returncode != 0:
            print(f"ERROR compiling sock_cmd:\n{gcc_res.stderr}", file=sys.stderr)
            return 1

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
            f"cp :{sock_bin} /myfs/sock_cmd\n"
            f"chmod 755 /myfs/sock_cmd\n"
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4\n"
            f"quit\n",
        )

        print("Booting Haiku in QEMU (KVM + nested AMD SVM) for Phase 4c (VirtIO-FS + Balloon-Ctl + Modern Net + PCI MSI-X) E2E...")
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
                timeout=60,
                check=False,
            )
            print(f"QEMU finished in {time.time() - t0:.1f}s (rc={res.returncode})")
        except subprocess.TimeoutExpired:
            print(f"QEMU TIMED OUT after {time.time() - t0:.1f}s!")

        host_log = extract_bfs_file(data_img, "/myfs/test.log", tmp / "test.log")
        print("\n=== HAIKU PHASE 4C TEST LOG ===")
        print(host_log)

        if "=== QEMU_PHASE4C_SUITE_DONE ===" not in host_log:
            guest_log = extract_bfs_file(data_img, "/myfs/guest.log", tmp / "guest.log")
            print("\n=== GUEST LOG ===")
            print(guest_log[-4000:])

        required = [
            "TEST_VIRTIOFS_RW_HOST_OK",
            "TEST_VIRTIOFS_READ_OK",
            "TEST_MODERN_NET_MTU_OK",
            "TEST_MODERN_NET_TCP_OK",
            "TEST_BALLOON_INFLATE_OK",
            "TEST_BALLOON_DEFLATE_OK",
            "TEST_PCI_MSIX_ACTIVE_OK",
            "=== QEMU_PHASE4C_SUITE_DONE ===",
        ]
        missing = [m for m in required if m not in host_log]
        if missing:
            print(f"FAIL: missing markers: {missing}")
            return 1
        print("PASS: All Phase 4c QEMU (AMD SVM) E2E tests passed (VirtIO-FS + Balloon-Ctl + Modern Net + PCI MSI-X)!")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
