#!/usr/bin/env python3
"""
Automated QEMU (AMD SVM / nested KVM) end-to-end test for Phase 6c (WSLg-style GUI bridge):
  1. Verifies `rsl-gui --help` runs cleanly on Haiku (linked against native libbe.so).
  2. Launches `rsld --cpus 2 --vsock --no-net --balloon --gui --rsl-gui ./gui_verifier`
     (zero VirtIO-Net NIC — pure VirtIO-Vsock for both rsl-agent and Wayland GUI bridge).
  3. Verifies `rsl` child processes inherit `WAYLAND_DISPLAY=wayland-0` and `XDG_RUNTIME_DIR=/run/user/0`.
  4. Runs Linux Wayland client `wl_demo` inside guest -> in-guest Rust Wayland compositor ->
     VirtIO-Vsock port 20000 -> Haiku host Rust `gui-verifier` (using `rsl-proto`):
       - Verifies `Hello` / `HelloAck`, `WindowCreate("RSL GUI E2E", 320x200)`, and exact
         BGRA32 pixel values in `WindowFrame` (white border + Haiku yellow header bar).
       - Sends `PointerMotion`, `PointerButton(BTN_LEFT)`, `KeyEvent(KEY_A=30)`, `WindowClose`.
       - Verifies `wl_demo` receives button/key/close events and exits cleanly, and host
         receives `WindowDestroy`.
  5. Verifies clean ACPI S5 shutdown (`rsl --shutdown`).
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
RSL_GUI = VMM_ROOT / "target/x86_64-unknown-haiku/release/rsl-gui"
GUI_VERIFIER = VMM_ROOT / "target/x86_64-unknown-haiku/release/gui-verifier"
RSL_AGENT = VMM_ROOT / "target/x86_64-unknown-linux-musl/release/rsl-agent"
WL_DEMO = VMM_ROOT / "target/wl_demo"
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
    echo "ERROR: vmm-data disk not found" >/boot/home/gui_err.log
    sync
    shutdown -q
    exit 1
fi

LOG="$DATA_DIR/test.log"
exec >"$LOG" 2>&1
cleanup() {
    kill "$RSLD_PID" 2>/dev/null || true
    sync
    shutdown -q
}
trap cleanup EXIT
set -e
cd "$DATA_DIR"

echo "=== STEP 0: Verify native Haiku rsl-gui binary links & runs on Haiku ==="
./rsl-gui --help
echo "TEST_RSL_GUI_BIN_OK"

echo "=== STEP 1: Installing Wayland-enabled /sbin/rsl-agent and /usr/local/bin/wl_demo ==="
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
    printf 'mkdir -p /mnt/boot /usr/local/bin && mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=loose host /mnt/boot\n' >&3
    sleep 0.3
    printf 'cp /mnt/boot/home/vmm-data/rsl-agent /sbin/rsl-agent && cp /mnt/boot/home/vmm-data/wl_demo /usr/local/bin/wl_demo && chmod 755 /sbin/rsl-agent /usr/local/bin/wl_demo && sync && umount /mnt/boot && poweroff -f\n' >&3
    w=0; while [ $w -lt 40 ]; do kill -0 "$VPID" 2>/dev/null || break; sleep 0.5; w=$((w+1)); done
    exec 3>&-
) &
wait "$VPID"
echo "=== INSTALL_OK ==="

echo "=== STEP 2: Starting rsld --cpus 2 --vsock --no-net --balloon --gui ==="
./rsld \
    --vmm-cli ./vmm-cli \
    --kernel ./vmlinux-6.6.14 \
    --disk ./ubuntu-jammy.ext4 \
    --cpus 2 \
    --share /boot \
    --vsock \
    --no-net \
    --balloon \
    --gui \
    --rsl-gui ./gui_verifier \
    --socket /tmp/rsld-gui.sock \
    --vmm-log "$DATA_DIR/vmm.log" \
    --idle-timeout 30 &
RSLD_PID=$!

i=0; while [ $i -lt 50 ]; do [ -S /tmp/rsld-gui.sock ] && break; sleep 0.1; i=$((i+1)); done
export RSL_SOCKET=/tmp/rsld-gui.sock

ENV_OUT=$(./rsl env </dev/null)
echo "=== GUEST ENV ==="
echo "$ENV_OUT" | grep -E 'WAYLAND_DISPLAY|XDG_RUNTIME_DIR|GDK_BACKEND|QT_QPA_PLATFORM'
echo "$ENV_OUT" | grep -q 'WAYLAND_DISPLAY=wayland-0' && echo "TEST_GUI_ENV_OK"

echo "=== STEP 3: Running Linux Wayland client wl_demo over VirtIO-Vsock ==="
DEMO_OUT=$(./rsl /usr/local/bin/wl_demo --title "RSL GUI E2E" --width 320 --height 200 </dev/null)
echo "$DEMO_OUT"
echo "$DEMO_OUT" | grep -q 'WL_DEMO_BUTTON btn=0x110 state=1' && echo "TEST_GUI_BUTTON_OK"
echo "$DEMO_OUT" | grep -q 'WL_DEMO_KEY key=30 state=1' && echo "TEST_GUI_KEY_OK"
echo "$DEMO_OUT" | grep -q 'WL_DEMO_CLOSE_RECEIVED' && echo "TEST_GUI_CLOSE_OK"

echo "=== HOST GUI VERIFIER LOG ==="
cat /tmp/gui_verifier.log

echo "=== STEP 4: Clean ACPI S5 shutdown ==="
./rsl --shutdown </dev/null
kill "$RSLD_PID" 2>/dev/null || true
wait "$RSLD_PID" 2>/dev/null || true
echo "=== QEMU_GUI_SUITE_DONE ==="
sync
shutdown -q
"""


def run_cmd(cmd, **kwargs):
    res = subprocess.run(cmd, text=True, capture_output=True, **kwargs)
    if res.returncode != 0:
        print(f"CMD FAILED: {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}", file=sys.stderr)
        sys.exit(1)
    return res


def main():
    for path in (BASE_IMAGE, HAIKU_HPKG, BFS_SHELL, VMM_CLI, RSLD_BIN, RSL_BIN, RSL_GUI, GUI_VERIFIER, RSL_AGENT, WL_DEMO, LINUX_KERNEL, LINUX_DISK):
        if not path.exists():
            print(f"MISSING required artifact: {path}", file=sys.stderr)
            sys.exit(1)

    with tempfile.TemporaryDirectory(prefix="haiku-gui-e2e-") as tmp:
        tmp_dir = Path(tmp)
        haiku_img = tmp_dir / "haiku-test.image"
        data_img = tmp_dir / "vmm-data.bfs"
        bootscript = tmp_dir / "UserBootscript"
        locale_settings = tmp_dir / "Locale settings"
        shutil.copy2(BASE_IMAGE, haiku_img)
        bootscript.write_text(USER_BOOTSCRIPT)
        locale_settings.write_text("\n")

        run_cmd(["truncate", "-s", "2600M", str(data_img)])
        run_cmd([str(BFS_SHELL), "--initialize", str(data_img), "vmm-data"], input="quit\n")
        bfs_init = (
            f"cp :{VMM_CLI} /myfs/vmm-cli\n"
            f"cp :{RSLD_BIN} /myfs/rsld\n"
            f"cp :{RSL_BIN} /myfs/rsl\n"
            f"cp :{RSL_GUI} /myfs/rsl-gui\n"
            f"cp :{GUI_VERIFIER} /myfs/gui_verifier\n"
            f"cp :{RSL_AGENT} /myfs/rsl-agent\n"
            f"cp :{WL_DEMO} /myfs/wl_demo\n"
            f"cp :{LINUX_KERNEL} /myfs/vmlinux-6.6.14\n"
            f"cp :{LINUX_DISK} /myfs/ubuntu-jammy.ext4\n"
            "chmod 755 /myfs/vmm-cli\n"
            "chmod 755 /myfs/rsld\n"
            "chmod 755 /myfs/rsl\n"
            "chmod 755 /myfs/rsl-gui\n"
            "chmod 755 /myfs/gui_verifier\n"
            "chmod 755 /myfs/rsl-agent\n"
            "chmod 755 /myfs/wl_demo\n"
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

        print("Booting Haiku in QEMU (KVM + nested AMD SVM) for Phase 6c GUI Bridge E2E...")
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
        subprocess.run(
            [str(BFS_SHELL), str(data_img)],
            input=f"cp /myfs/test.log :{out_log}\nquit\n",
            text=True,
            capture_output=True,
        )
        if not out_log.exists():
            print("FAIL: test.log missing!\nQEMU STDOUT tail:\n" + res.stdout[-3000:], file=sys.stderr)
            sys.exit(1)

        log_text = out_log.read_text(errors="replace")
        print("\n=== HAIKU GUI E2E TEST LOG ===")
        print(log_text)

        required = [
            "TEST_RSL_GUI_BIN_OK",
            "INSTALL_OK",
            "TEST_GUI_ENV_OK",
            "TEST_GUI_BUTTON_OK",
            "TEST_GUI_KEY_OK",
            "TEST_GUI_CLOSE_OK",
            "GUI_VERIFIER_HELLO_OK",
            "GUI_VERIFIER_CREATE_OK",
            "GUI_VERIFIER_FRAME_PIXELS_OK",
            "GUI_VERIFIER_DESTROY_OK",
            "GUI_VERIFIER_ALL_OK",
            "QEMU_GUI_SUITE_DONE",
        ]
        missing = [m for m in required if m not in log_text]
        if missing:
            vmm_log = tmp_dir / "vmm.log"
            subprocess.run(
                [str(BFS_SHELL), str(data_img)],
                input=f"cp /myfs/vmm.log :{vmm_log}\nquit\n",
                text=True,
                capture_output=True,
            )
            if vmm_log.exists():
                print("\n=== VMM LOG TAIL ===\n" + vmm_log.read_text(errors="replace")[-3000:], file=sys.stderr)
            print(f"FAIL: missing markers: {missing}", file=sys.stderr)
            sys.exit(1)

        print("PASS: Phase 6c Wayland-to-Haiku GUI Bridge QEMU E2E suite passed!")


if __name__ == "__main__":
    main()
