# Haiku VMM & HSL — Haiku Subsystem for Linux

A fast, modern **Rust NVMM Virtual Machine Monitor** (`vmm` / `vmm-cli`) and **WSL2/WSLg-style Linux subsystem** (`hsl` — *Haiku Subsystem for Linux*) for **Haiku** and **RenkuOS** (`x86_64`).

Run full multi-core Linux CLI toolchains, development servers, and **native Wayland GUI applications (including Google Chrome)** side-by-side with native Haiku apps — with ~1-second cold boots, thin-provisioned QCOW2 disks, zero-copy IVSHMEM framebuffers, bidirectional clipboard & keyboard layout sync, and a native BeOS/Haiku Deskbar tray controller.

---

## Screenshots (Bare-Metal RenkuOS/Haiku on Intel VMX)

### Linux Google Chrome Running Natively in a Haiku `BWindow` + Deskbar VM Control Popup
![Google Chrome running via HSL Wayland-to-BWindow bridge alongside the HSL Linux VM Deskbar popup](docs/images/hsl-chrome-desktop.png)

### `hsl` CLI (Linux 6.6.14 SMP, 4 vCPUs, Host `/mnt/boot` Mount) + VM Configuration Popup
![HSL terminal session showing Linux 6.6.14 SMP and host /mnt/boot access next to the HSL Linux VM popup](docs/images/hsl-terminal-and-popup.png)

### Native BeOS HVIF Deskbar Tray Icon (Live Running / Paused / Stopped Status Badges)
![BeOS HVIF isometric cube icon in Haiku Deskbar showing Running (Green), Paused (Amber), and Stopped (Gray) states](docs/images/hsl-deskbar-tray-states.png)

---

## Key Features

### Hypervisor & Virtual Devices (`vmm`, `vmm-cli`, `qcow2`)
- **Hardware-accelerated x86_64 virtualization** on Haiku's NVMM hypervisor (both **AMD SVM** and **Intel VMX**).
- **Multi-vCPU SMP** (`--cpus 1..=15`) with full `INIT`/`SIPI`, per-vCPU LAPIC MMIO/MSR, CPUID topology, and PCI **MSI-X** (`nvmm_vlapic_msi`).
- **Modern VirtIO 1.0 PCI MMIO devices**:
  - `VirtIO-Blk` (async MSI-X + `VIRTIO_BLK_F_DISCARD`) with pure-Rust **thin-provisioned QCOW2 v2/v3** disks (`64 KiB` clusters + online `fstrim` tail compaction).
  - `VirtIO-9P` (`9P2000.L` symlink-jailed host `/boot` sharing with host UID/GID remapping) and `VirtIO-FS` (FUSE v7).
  - `VirtIO-Net` 1.0 (`smoltcp` user-mode NAT with TX checksum offload + dynamic `--net-ctl` port forwarding, or Haiku TAP bridging).
  - `VirtIO-Vsock` (`CID=3`, zero-network guest↔host transport) and `VirtIO-Balloon` (Free Page Reporting + live `--balloon-ctl`).
  - Native `--cloud-init` auto-generated ISO9660 CIDATA seed disk (`/dev/vdb`).
- **32 MiB IVSHMEM PCI BAR** (`1AF4:1110`, Slot 11) for zero-copy GUI framebuffer transfers.
- **Lock-free VM-exit & VirtIO telemetry** (`--stats-out`) and a 3-tier benchmark/stress suite (`vmm-bench`).

### Haiku Subsystem for Linux (`hsl`, `hsld`, `hsl-agent`, `hsl-gui`)
- **Zero-friction WSL2 UX**: Lazy VM boot (~1s with the slim Linux 6.6.14 kernel), multiplexed interactive PTY & piped commands, non-root Linux user matching the host UID/GID, automatic `/boot` ↔ `/mnt/boot` CWD translation, automatic `localhost` port forwarding, and idle ACPI S5 auto-shutdown.
- **First-boot auto-provisioning**: Automatically fetches the latest Ubuntu or Alpine base rootfs, formats a sparse 64 GiB QCOW2 disk, installs `/sbin/hsl-agent`, and resizes online.
- **WSLg-style Wayland GUI Bridge (`hsl-gui` + `hsl-agent`)**:
  - Pure-Rust in-guest Wayland compositor (`wl_shm`, `xdg-shell`, `xdg_positioner` popups/context menus, subsurfaces) paired with a Rust Haiku `libbe.so` desktop bridge.
  - Zero-copy IVSHMEM framebuffer + `FrameAck` pacing (**240+ FPS @ 720p**, **210+ FPS @ 900p** on bare-metal Intel VMX).
  - **Bidirectional clipboard sharing** (`BClipboard` ↔ `wl_data_device`) and **live keyboard layout sync** (`get_key_map()` → XKB, including AZERTY/dead keys).
- **Native BeOS/Haiku Desktop Integration**:
  - Custom **HVIF vector icon (`BEOS:ICON`)** embedded in `hsl-gui` and `hsl-tray`.
  - **Deskbar tray replicant (`hsl-tray`)** with live status indicator (**Green** Running, **Amber** Paused, **Gray** Stopped), right-click quick actions menu, and left-click **VM Configuration & Control Popup** (Memory & CPU Core sliders, Idle timeout, Networking/Balloon/Host-Share/GUI toggles, `Start`, `Pause`/`Resume`, `Restart`, `Stop`, `Save`, and `Apply & Restart`).
  - Automatic Deskbar application shortcuts synced from Linux `.desktop` entries.

---

## Architecture

```mermaid
flowchart LR
    subgraph HaikuHost["Haiku / RenkuOS Host"]
        CLI["Terminal: hsl [cmd]"]
        TRAY["Deskbar Tray (hsl-tray)"]
        GUI["hsl-gui (Rust + libbe.so)"]
        HSLD["hsld (VM Supervisor)"]
        VMM["vmm-cli (NVMM VMM)"]
        BFS["Haiku BFS (/boot)"]
    end

    subgraph LinuxGuest["Linux 6.6.14 Guest (1..=15 vCPUs, MSI-X)"]
        AGENT["hsl-agent (PID 1 + Wayland Compositor)"]
        APPS["CLI Shells & Wayland Apps (Chrome, etc.)"]
        SHARE["/mnt/boot (VirtIO-9P / VirtIO-FS)"]
        DISK["Thin QCOW2 (/dev/vda)"]
    end

    CLI <-->|"UDS (/tmp/hsld.sock)"| HSLD
    TRAY <-->|"BMessage IPC"| GUI
    GUI <-->|"VM Control / Config"| HSLD
    HSLD --> VMM
    VMM <-->|"VirtIO-Vsock (CID=3)"| AGENT
    GUI <-->|"Vsock :20000 + 32 MiB IVSHMEM"| AGENT
    VMM <-->|"VirtIO-9P / VirtIO-FS"| SHARE
    VMM <-->|"Async VirtIO-Blk (QCOW2)"| DISK
    VMM --- BFS
    AGENT --- APPS
```

---

## Workspace Layout

| Crate | Description |
|---|---|
| [`vmm`](vmm/) | Core NVMM hypervisor library, SMP coordinator, Modern VirtIO 1.0 devices, IVSHMEM, telemetry |
| [`vmm-cli`](vmm-cli/) | Standalone NVMM virtual machine launcher CLI |
| [`qcow2`](qcow2/) | Pure-Rust QCOW2 v2/v3 thin-provisioned disk format with online `DISCARD` compaction |
| [`linux-loader`](linux-loader/) | Linux ELF / bzImage kernel loader and boot parameter builder |
| [`vmm-bench`](vmm-bench/) | Performance and stress benchmark suite |
| [`hsl-proto`](hsl-proto/) | Framed binary protocol shared by `hsld`, `hsl`, `hsl-agent`, and `hsl-gui` |
| [`hsl-agent`](hsl-agent/) | Static Linux musl guest init, session multiplexer, port watcher, and Wayland compositor |
| [`hsl-gui`](hsl-gui/) | Native Haiku GUI renderer, BeOS HVIF icon resources, `hsl-tray` Deskbar replicant, and VM Config Popup |
| [`hsl`](hsl/) | `hsld` background daemon, `hsl` CLI, auto-provisioning engine, and Deskbar shortcut manager |

---

## Quick Start (On Haiku / RenkuOS)

### 1. Start the HSL Daemon (auto-provisions Ubuntu on first boot)
```sh
./hsld \
  --kernel ./kernels/vmlinux-6.6.14 \
  --disk ./kernels/my-linux.qcow2 \
  --distro ubuntu --disk-size-gb 64 \
  --cpus 4 --memory 2048 \
  --vsock --balloon --gui
```
When started with `--gui`, `hsld` launches `hsl-gui --deskbar`, which automatically adds the **HSL** isometric cube icon to the Deskbar tray.

### 2. Run Linux Commands, Shells & GUI Apps
```sh
# Open an interactive Linux shell in your current Haiku directory (/mnt/boot/...)
./hsl

# Run a command directly
./hsl -- uname -a

# Launch a Linux Wayland GUI app natively on your Haiku desktop
./hsl -- google-chrome --ozone-platform=wayland --no-sandbox --disable-gpu

# Sync installed Linux .desktop apps into Haiku Deskbar shortcuts
./hsl --sync-shortcuts
```

### 3. Manage the VM (Deskbar Tray or CLI)
Click the **HSL** cube icon in the Deskbar tray to adjust **Memory**, **CPU Cores**, **Idle auto-shutdown**, and device toggles, or click **Start / Pause / Resume / Restart / Stop**. The same controls are available from the CLI:
```sh
./hsl --status
./hsl --start
./hsl --pause
./hsl --resume
./hsl --restart
./hsl --shutdown
```

---

## Building from Source

### Run Unit Tests & Lints (Linux Host)
```bash
cargo clippy --no-deps -p qcow2 -p hsl-proto -p hsl -p hsl-gui -p hsl-agent --all-targets -- -D warnings
cargo test -p qcow2 -p hsl-proto -p hsl -p hsl-gui -p hsl-agent
```

### Cross-Compile for Haiku (`x86_64-unknown-haiku`)
With a Haiku x86_64 cross-toolchain built in `$HAIKU_NVMM`:
```bash
HAIKU_NVMM=/path/to/haiku-nvmm
HAIKU_GCC=$HAIKU_NVMM/generated.x86_64/cross-tools-x86_64/bin/x86_64-unknown-haiku-gcc
DEVEL_LIB=$HAIKU_NVMM/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/lib
SYS_LIB=$HAIKU_NVMM/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku.hpkg/contents/lib
GCC_LIB=$HAIKU_NVMM/generated.x86_64/build_packages/gcc_syslibs-13.3.0_2023_08_10-6-x86_64/lib
XRES=$HAIKU_NVMM/generated.x86_64/objects/linux/x86_64/release/tools/xres

RUSTFLAGS="-C linker=$HAIKU_GCC -C link-arg=-B$DEVEL_LIB -C link-arg=-L$DEVEL_LIB -C link-arg=-L$SYS_LIB -C link-arg=-L$GCC_LIB -C link-arg=-L$(pwd) -C link-arg=-lroot -C link-arg=-lnetwork -C link-arg=-lbsd" \
  cargo +nightly build --release -Z build-std=std,panic_abort \
  --target x86_64-unknown-haiku \
  --bin vmm-cli --bin hsld --bin hsl --bin hsl-gui

# Attach BeOS HVIF icon + app signature resources to hsl-gui
$XRES -o target/x86_64-unknown-haiku/release/hsl-gui \
         target/x86_64-unknown-haiku/release/hsl_icon.rsrc
```

### Cross-Compile Static Linux Guest Agent (`x86_64-unknown-linux-musl`)
```bash
cargo build --release --target x86_64-unknown-linux-musl --bin hsl-agent
```

### QEMU Nested-SVM End-to-End Suites
```bash
python3 scripts/test_hsl_qemu.py
python3 scripts/test_modern_virtio_qemu.py
python3 scripts/test_phase4c_qemu.py
python3 scripts/test_smp_qemu.py
python3 scripts/test_gui_qemu.py
python3 scripts/test_qcow2_provision_qemu.py
```

---

## Roadmap

- [x] NVMM AMD SVM & Intel VMX hypervisor, multi-vCPU SMP (`--cpus 1..=15`), PCI MSI-X
- [x] Modern VirtIO 1.0 (`blk`, `9p`, `fs`, `net`, `vsock`, `balloon`, `cidata`) & thin QCOW2 with online `fstrim`
- [x] `hsld` / `hsl` daemon, non-root host-matched user, auto port forwarding, first-boot Ubuntu/Alpine provisioning
- [x] Rust `hsl-gui` Wayland-to-`BWindow` bridge, 32 MiB IVSHMEM zero-copy (240+ FPS), bidirectional clipboard, live Haiku keymap sync, Google Chrome support
- [x] BeOS HVIF vector icon, Deskbar tray replicant (`hsl-tray`), and live VM Configuration & Control Popup
- [ ] `haiku-open` / `xdg-open` URL & file opener + `haiku-run` (`binfmt_misc`) + optional PipeWire-to-MediaKit audio bridge
- [ ] Multi-distro registry (`hsl --list`, `hsl -d <distro>`, `--install`, `--import`, `--export`, `--unregister`)
- [ ] HaikuPorts `.hpkg` package & `launch_daemon` auto-start service

---

## License

Licensed under the [MIT License](https://opensource.org/licenses/MIT).
