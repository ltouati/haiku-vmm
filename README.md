# Haiku VMM & RSL — Renku Subsystem for Linux

A fast, modern **Rust NVMM Virtual Machine Monitor** (`vmm` / `vmm-cli`) and **WSL2/WSLg-style Linux subsystem** (`rsl` — *Renku Subsystem for Linux*) for **Haiku** and **RenkuOS** (`x86_64`).

Run full multi-core Linux CLI toolchains, development servers, and **native Wayland GUI applications (including Google Chrome)** side-by-side with native Haiku apps — with ~1-second cold boots, thin-provisioned QCOW2 disks, zero-copy IVSHMEM framebuffers, bidirectional clipboard & keyboard layout sync, and a native BeOS/Haiku Deskbar tray controller.

---

## Screenshots (Bare-Metal RenkuOS/Haiku on Intel VMX)

### Linux Google Chrome Running Natively in a Haiku `BWindow` + Deskbar VM Control Popup
![Google Chrome running via RSL Wayland-to-BWindow bridge alongside the RSL Linux VM Deskbar popup](docs/images/rsl-chrome-desktop.png)

### `rsl` CLI (Linux 6.6.14 SMP, 4 vCPUs, Host `/mnt/boot` Mount) + VM Configuration Popup
![RSL terminal session showing Linux 6.6.14 SMP and host /mnt/boot access next to the RSL Linux VM popup](docs/images/rsl-terminal-and-popup.png)

### Native BeOS HVIF Deskbar Tray Icon (Live Running / Paused / Stopped Status Badges)
![BeOS HVIF isometric cube icon in Haiku Deskbar showing Running (Green), Paused (Amber), and Stopped (Gray) states](docs/images/rsl-deskbar-tray-states.png)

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

### Renku Subsystem for Linux (`rsl`, `rsld`, `rsl-agent`, `rsl-gui`)
- **Zero-friction WSL2 UX**: Lazy VM boot (~1s with the slim Linux 6.6.14 kernel), multiplexed interactive PTY & piped commands, non-root Linux user matching the host UID/GID, automatic `/boot` ↔ `/mnt/boot` CWD translation, automatic `localhost` port forwarding, and idle ACPI S5 auto-shutdown.
- **First-boot auto-provisioning**: Automatically fetches the latest Ubuntu or Alpine base rootfs, formats a sparse 64 GiB QCOW2 disk, installs `/sbin/rsl-agent`, and resizes online.
- **WSLg-style Wayland GUI Bridge (`rsl-gui` + `rsl-agent`)**:
  - Pure-Rust in-guest Wayland compositor (`wl_shm`, `xdg-shell`, `xdg_positioner` popups/context menus, subsurfaces) paired with a Rust Haiku `libbe.so` desktop bridge.
  - Zero-copy IVSHMEM framebuffer + `FrameAck` pacing (**240+ FPS @ 720p**, **210+ FPS @ 900p** on bare-metal Intel VMX).
  - **Bidirectional clipboard sharing** (`BClipboard` ↔ `wl_data_device`) and **live keyboard layout sync** (`get_key_map()` → XKB, including AZERTY/dead keys).
- **Guest ↔ Host Shell & Media Interop (over `VirtIO-Vsock`)**:
  - `haiku-open` / `renku-open` / `xdg-open` opens URLs and `/mnt/boot/...` files natively in Haiku `/bin/open`.
  - `haiku-run` / `renku-run` executes Haiku host binaries from inside Linux shells with automatic `/mnt/boot` → `/boot` path translation.
  - `rsl-clip` / `wl-copy` / `wl-paste` provides headless CLI clipboard access to Haiku `BClipboard`.
  - `rsl-audio-play` + `/etc/asound.conf` streams stereo 48 kHz S16LE PCM audio to Haiku's Media Kit (`BSoundPlayer`).
- **Multi-Distro Management & Zero-Config Startup**:
  - `rsl --list`, `rsl -d <distro>`, `rsl --set-default`, `rsl --install <ubuntu|alpine|debian>`, `rsl --import`, `rsl --export`, `rsl --unregister`, plus a live **Distribution** selector dropdown in the Deskbar popup.
  - Zero-flag `rsld` auto-discovery, lazy `rsld` auto-spawn from `rsl`, Haiku `launch_daemon` service ([packaging/rsl.launch](packaging/rsl.launch)), HaikuPorts recipe ([packaging/rsl-0.1.0.recipe](packaging/rsl-0.1.0.recipe)), and `.hpkg` builder ([packaging/build_hpkg.py](packaging/build_hpkg.py)).
- **Native BeOS/Haiku Desktop Integration**:
  - Custom **HVIF vector icon (`BEOS:ICON`)** embedded in `rsl-gui` and `rsl-tray`.
  - **Deskbar tray replicant (`rsl-tray`)** with live status indicator (**Green** Running, **Amber** Paused, **Gray** Stopped), right-click quick actions menu, and left-click **VM Configuration & Control Popup** (Memory & CPU Core sliders, Idle timeout, Networking/Balloon/Host-Share/GUI toggles, `Start`, `Pause`/`Resume`, `Restart`, `Stop`, `Save`, and `Apply & Restart`).
  - Automatic Deskbar application shortcuts synced from Linux `.desktop` entries.

---

## Architecture

```mermaid
flowchart LR
    subgraph HaikuHost["Haiku / RenkuOS Host"]
        CLI["Terminal: rsl [cmd]"]
        TRAY["Deskbar Tray (rsl-tray)"]
        GUI["rsl-gui (Rust + libbe.so)"]
        RSLD["rsld (VM Supervisor)"]
        VMM["vmm-cli (NVMM VMM)"]
        BFS["Haiku BFS (/boot)"]
    end

    subgraph LinuxGuest["Linux 6.6.14 Guest (1..=15 vCPUs, MSI-X)"]
        AGENT["rsl-agent (PID 1 + Wayland Compositor)"]
        APPS["CLI Shells & Wayland Apps (Chrome, etc.)"]
        SHARE["/mnt/boot (VirtIO-9P / VirtIO-FS)"]
        DISK["Thin QCOW2 (/dev/vda)"]
    end

    CLI <-->|"UDS (/tmp/rsld.sock)"| RSLD
    TRAY <-->|"BMessage IPC"| GUI
    GUI <-->|"VM Control / Config"| RSLD
    RSLD --> VMM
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
| [`rsl-proto`](rsl-proto/) | Framed binary protocol shared by `rsld`, `rsl`, `rsl-agent`, and `rsl-gui` |
| [`rsl-agent`](rsl-agent/) | Static Linux musl guest init, session multiplexer, port watcher, and Wayland compositor |
| [`rsl-gui`](rsl-gui/) | Native Haiku GUI renderer, BeOS HVIF icon resources, `rsl-tray` Deskbar replicant, and VM Config Popup |
| [`rsl`](rsl/) | `rsld` background daemon, `rsl` CLI, auto-provisioning engine, and Deskbar shortcut manager |

---

## Quick Start (On Haiku / RenkuOS)

### 1. Start the RSL Daemon (auto-provisions Ubuntu on first boot)
```sh
./rsld \
  --kernel ./kernels/vmlinux-6.6.14 \
  --disk ./kernels/my-linux.qcow2 \
  --distro ubuntu --disk-size-gb 64 \
  --cpus 4 --memory 2048 \
  --vsock --balloon --gui
```
When started with `--gui`, `rsld` launches `rsl-gui --deskbar`, which automatically adds the **RSL** isometric cube icon to the Deskbar tray.

### 2. Run Linux Commands, Shells & GUI Apps
```sh
# Open an interactive Linux shell in your current Haiku directory (/mnt/boot/...)
./rsl

# Run a command directly
./rsl -- uname -a

# Launch a Linux Wayland GUI app natively on your Haiku desktop
./rsl -- google-chrome --ozone-platform=wayland --no-sandbox --disable-gpu

# Sync installed Linux .desktop apps into Haiku Deskbar shortcuts
./rsl --sync-shortcuts
```

### 3. Manage Distributions & VMs (Deskbar Tray or CLI)
Click the **RSL** cube icon in the Deskbar tray to switch distributions, adjust **Memory**, **CPU Cores**, **Idle auto-shutdown**, and device toggles, or click **Start / Pause / Resume / Restart / Stop**. The same controls are available from the CLI:
```sh
./rsl --list
./rsl --install alpine --memory 512 --cpus 2
./rsl -d alpine -- cat /etc/os-release
./rsl --set-default ubuntu
./rsl --import mydev ./rootfs.tar.gz
./rsl --export ubuntu ./ubuntu-backup.tar.gz
./rsl --unregister alpine

./rsl --status
./rsl --start
./rsl --pause
./rsl --resume
./rsl --restart
./rsl --shutdown
```

### 4. Haiku ↔ Linux Shell & Media Interop (Inside Linux)
```sh
haiku-open https://renkuos.org
haiku-open /mnt/boot/home/notes.txt
haiku-run uname -a
printf "hello RenkuOS" | rsl-clip
rsl-clip --get
```

### 5. Build an Installable `.hpkg` Package
```bash
python3 packaging/build_hpkg.py
# Produces target/rsl-0.1.0-1-x86_64.hpkg (includes binaries, kernel, guest assets & launch_daemon job)
```

---

## Building from Source

### Run Unit Tests & Lints (Linux Host)
```bash
cargo clippy --no-deps -p qcow2 -p rsl-proto -p rsl -p rsl-gui -p rsl-agent --all-targets -- -D warnings
cargo test -p qcow2 -p rsl-proto -p rsl -p rsl-gui -p rsl-agent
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
  --bin vmm-cli --bin rsld --bin rsl --bin rsl-gui

# Attach BeOS HVIF icon + app signature resources to rsl-gui
$XRES -o target/x86_64-unknown-haiku/release/rsl-gui \
         target/x86_64-unknown-haiku/release/rsl_icon.rsrc
```

### Cross-Compile Static Linux Guest Agent (`x86_64-unknown-linux-musl`)
```bash
cargo build --release --target x86_64-unknown-linux-musl --bin rsl-agent
```

### QEMU Nested-SVM End-to-End Suites
```bash
python3 scripts/test_rsl_qemu.py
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
- [x] `rsld` / `rsl` daemon, non-root host-matched user, auto port forwarding, first-boot Ubuntu/Alpine provisioning
- [x] Rust `rsl-gui` Wayland-to-`BWindow` bridge, 32 MiB IVSHMEM zero-copy (240+ FPS), bidirectional clipboard, live Haiku keymap sync, Google Chrome support
- [x] BeOS HVIF vector icon, Deskbar tray replicant (`rsl-tray`), and live VM Configuration & Control Popup
- [x] `haiku-open` / `xdg-open` URL & file opener, `haiku-run` host command bridge, `rsl-clip` CLI clipboard, and Haiku Media Kit (`BSoundPlayer`) audio bridge
- [x] Multi-distro registry (`rsl --list`, `rsl -d <distro>`, `--install`, `--import`, `--export`, `--unregister`) & Deskbar popup distro selector
- [x] Zero-config lazy `rsld` auto-spawn, Haiku `launch_daemon` job, HaikuPorts `.recipe`, and `.hpkg` package builder
- [ ] Phase 7 (Stretch): `VirtIO-GPU` + VirGL / Venus hardware GPU acceleration

---

## License

Licensed under the [MIT License](https://opensource.org/licenses/MIT).
