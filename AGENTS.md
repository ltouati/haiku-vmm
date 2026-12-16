# Agent Instructions — Renku VMM & RSL

## Project Overview

This repository implements a Rust **NVMM Virtual Machine Monitor** (`vmm`, `vmm-cli`) and a **WSL2/WSLg-style Linux subsystem** (`rsl` — *Renku Subsystem for Linux*) built exclusively for **RenkuOS** (`x86_64`, compiled using the `x86_64-unknown-haiku` Rust/GCC target triple) using the RenkuOS NVMM kernel hypervisor (AMD SVM and Intel VMX).

## Workspace Crates

| Crate | Target(s) | Responsibility |
|---|---|---|
| `vmm` | RenkuOS (`x86_64`), Linux (tests) | NVMM hypervisor wrapper, multi-vCPU SMP (`INIT`/`SIPI`, per-vCPU LAPIC/CPUID), Modern VirtIO 1.0 PCI MMIO + MSI-X (`blk`, `9p`, `net`, `balloon`, `vsock`, `fs`, `cidata`), IVSHMEM PCI BAR, lock-free telemetry |
| `vmm-cli` | RenkuOS | Standalone CLI runner for booting Linux kernels/disks on NVMM |
| `qcow2` | RenkuOS, Linux | Pure-Rust QCOW2 v2/v3 thin-provisioned virtual disk engine (64 KiB clusters, online `DISCARD`/`fstrim` tail compaction) |
| `linux-loader` | RenkuOS, Linux | ELF / bzImage Linux kernel loader & zero-page boot parameters |
| `vmm-bench` | RenkuOS, Linux | 3-tier VMM performance & stress benchmark suite |
| `rsl-proto` | RenkuOS, Linux | Wire protocol for `rsld` ↔ `rsl` / `rsl-agent` control, multiplexed PTY/exec, port updates, VM lifecycle/config, interop, audio, and Wayland GUI bridge |
| `rsl-agent` | Linux (`x86_64-unknown-linux-musl`) | Static in-guest PID 1 init + daemon: session multiplexer, `/proc/net/tcp` port watcher, interop shims (`renku-open`, `renku-run`, `rsl-clip`, `rsl-audio-play`), pure-Rust Wayland compositor (`wl_shm`, `xdg-shell`, `xdg_positioner`, IVSHMEM zero-copy, bidirectional clipboard, live XKB keymap) |
| `rsl-gui` | RenkuOS (`x86_64`), Linux (tests) | Native RenkuOS desktop renderer (Rust core + thin `libbe.so` C++ shim `native/be_shim.cpp`), audio bridge, Deskbar tray replicant (`native/rsl_tray.cpp`), HVIF vector icon (`native/rsl_icon.rdef`), and VM Configuration & Control Popup |
| `rsl` | RenkuOS, Linux (tests) | `rsld` background VM supervisor daemon, `rsl` CLI client, multi-distro registry, first-boot thin QCOW2 distro provisioning (`provision.rs`), guest↔host interop server, and Deskbar `.desktop` shortcut manager (`shortcuts.rs`) |

## PCI Device & MMIO Map (Do Not Collide)

| PCI Slot | Device | Notes |
|---|---|---|
| Slot 0 | Host Bridge | Standard PCI root |
| Slot 4 | `virtio-blk` (root `/dev/vda`) | Modern VirtIO 1.0 + MSI-X, raw or thin QCOW2, `VIRTIO_BLK_F_DISCARD` |
| Slot 5 | `virtio-9p` (`host:/boot`) | 9P2000.L symlink-jailed host filesystem + UID/GID remapping |
| Slot 6 | `virtio-net` | Modern VirtIO 1.0 + MSI-X + TX checksum offload (`smoltcp` user-NAT or RenkuOS TAP) |
| Slot 7 | `virtio-blk` (`cidata` `/dev/vdb`) | Read-only auto-generated ISO9660 cloud-init seed |
| Slot 8 | `virtio-balloon` | Modern VirtIO 1.0 + MSI-X, Free Page Reporting + `--balloon-ctl` UDS |
| Slot 9 | `virtio-vsock` (`CID=3`) | Modern VirtIO 1.0 + MSI-X, host UDS `<sock>` & `<sock>_<port>` |
| Slot 10 | `virtio-fs` (`--virtiofs`) | Modern VirtIO 1.0 + MSI-X, FUSE v7 symlink-jailed host share |
| Slot 11 | `ivshmem` (`1AF4:1110`) | 32 MiB zero-copy framebuffer BAR2 (`GPA 0xE400_0000`) for `rsl-gui` |

## Critical RenkuOS / NVMM Invariants

1. **NEVER pass `-fno-rtti` when compiling RenkuOS `libbe.so` C++** (`rsl-gui/native/be_shim.cpp`, `rsl-gui/native/rsl_tray.cpp`): `libbe.so` uses `dynamic_cast<BView*>` internally (e.g. `BWindow::_FindView`) and will segfault in `__dynamic_cast` if RTTI is disabled.
2. **Never call `BWindow::Quit()` synchronously inside `QuitRequested()`**: Remove the window from tracking maps and return `true` from `QuitRequested()`.
3. **Use `BMessenger` for cross-thread RenkuOS window/replicant messages**: Never dereference a raw `BWindow*` across threads without kernel-port-backed `BMessenger`.
4. **Export `BArchivable::Instantiate(BMessage*)` out-of-line in Deskbar add-ons**: Inline definitions inside the class body are not emitted into the dynamic symbol table and cause `instantiate_object` to fail in Deskbar.
5. **Maintain AMD SVM & Intel VMX parity**: Keep architectural reset/vCPU state (`TR.attrib = 0x008B`, `MSR_PAT`, `DR6`/`DR7`, `INIT`/`SIPI`, `IOAPIC_ID=15`, `nvmm_vlapic_msi`, CPUID topology) aligned across both hypervisor backends.
6. **Guest-to-host security boundaries**: Treat all guest inputs (VirtIO descriptors, GPA ranges, 9P/FUSE paths, Vsock/GUI/clipboard frames) as untrusted. Preserve symlink/traversal jails, checked arithmetic, and strict frame/dimension caps.
7. **Always deploy binaries atomically to RenkuOS**: Copy to `<binary>.new` and `mv -f <binary>.new <binary>`. Overwriting a running executable in-place on BFS causes crashes (`Segment violation`).

## Engineering & Review Workflow

1. **TDD first**: Write failing unit or integration tests before implementing fixes or features.
2. **Local verification**: Run `cargo clippy --no-deps --all-targets -- -D warnings` and `cargo test` for all modified crates.
3. **Cross-compilation & runtime verification**: Never claim a RenkuOS or guest change works merely because it compiles on Linux. Cross-compile for RenkuOS (`x86_64-unknown-haiku` target triple; and `x86_64-unknown-linux-musl` when modifying `rsl-agent`) and run the relevant QEMU nested-SVM E2E test in `scripts/` (and bare-metal RenkuOS hardware when available).
4. **Pre-commit audit**: Run `/strict-code-reviewer` (see `.agents/skills/strict-code-reviewer/SKILL.md`) and, for security-sensitive changes, `/security-reviewer` (see `.agents/skills/security-reviewer/SKILL.md`) before committing.
5. **Licensing & commits**:
   - New source files must include `// SPDX-License-Identifier: MIT` (or `/* SPDX-License-Identifier: MIT */`).
   - Every commit requires `Signed-off-by:` (`git commit -s`) and `Assisted-by: <tool-or-model>` when substantially AI-assisted.
   - Use imperative `subsystem: short summary` subjects under 72 characters.
   - Never commit local deploy shell scripts (`.gitignore` excludes `scripts/ssh_deploy.sh`), kernel images (`kernels/`), disk images (`*.ext4`, `*.qcow2`), or build artifacts (`target/`).

## Available Workspace Skills

- `/strict-code-reviewer` (`.agents/skills/strict-code-reviewer/SKILL.md`): Principal systems/virtualization code review gate.
- `/security-reviewer` (`.agents/skills/security-reviewer/SKILL.md`): Defensive security & guest-to-host isolation audit.
- `renku-build-and-test` (`.agents/skills/renku-build-and-test/SKILL.md`): Exact commands for RenkuOS/musl cross-compilation, HVIF `rc`/`xres` icon embedding, QEMU E2E suites, and atomic RenkuOS deployment.
