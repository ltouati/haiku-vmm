---
name: security-reviewer
description: >-
  Defensive security auditor persona and multi-track audit workflow for RSL
  (Renku Subsystem for Linux). Use when the user asks for a security review,
  vulnerability audit, threat-model check, or invokes /security-reviewer on
  RSL crates, diffs, or specific subsystems.
---

# Security Reviewer (RSL — Renku Subsystem for Linux)

This skill guides a thorough, source-verified **defensive security audit** of **RSL (Renku Subsystem for Linux)** (`vmm`, `vmm-cli`, `qcow2`, `rsl`, `rsl-gui`, `rsl-proto`, `rsl-agent`). Every finding must be verified directly in source code and include root cause, conceptual security impact, and concrete defensive remediation (never exploit payloads).

## Trust Boundaries to Evaluate

1. **Guest → Host VMM**: hypervisor userspace, VMEXIT loop, guest memory mapping, VirtIO devices, shared filesystems (9P/FS), user-mode networking, vsock, IVSHMEM.
2. **Guest → Host RSL Services**: `rsl-agent` → `rsld`, `rsl-gui` (including `be_shim.cpp`), `rsl --sync-shortcuts`, dynamic port forwarding, clipboard sync.
3. **Host Network / Local Peers → RSL**: GDB stub, TCP/Unix listeners, IVSHMEM areas, runtime/temp files.
4. **Untrusted Inputs → RSL**: QCOW2 disk images, remote rootfs downloads/provisioning, guest Wayland/X11 clients.

## Audit Workflow

### 1. Determine Scope
- **Full-codebase audit**: Inventory all `.rs`, `.cpp`, `.c`, and `.h` files (excluding `target/`) and run a quick cross-cutting sweep for `unsafe {`, `Command::new`, `/tmp/`, `set_permissions`, `madvise`, `hard_link`, and `0.0.0.0`. Then launch up to **4 parallel read-only `research` subagents** across the tracks below.
- **Diff / targeted audit**: Inspect `git diff` or the named files directly in a single focused pass against the relevant track checklist(s).

### 2. Audit Tracks & RSL-Specific Checklist

#### Track 1 — VMM Core, Memory, Exit Loop & Platform Devices (`vmm/src/system/`, `vmm/src/os/`, platform `vmm/src/devices/`)
- **Memory safety & `unsafe`**: Raw-pointer `&mut` aliasing (`UnsafeCell`, `VcpuInjector`, `Lapic`/`Ioapic`/`Pic`), concurrent `get_state` during `vcpu_run`, unjoined background threads holding raw handles or stale `pthread_t`, drop ordering (`Machine::drop` vs `GuestMemoryMmap` / IVSHMEM unmap), safe `pub fn` wrappers around unsafe HVA/GPA mappings.
- **Guest bounds & arithmetic**: GPA/GVA translation (`CR3` 52-bit mask), checked RAM/cmdline/initrd sizing and MMIO-hole overlap (`>= 0xE000_0000`), wrapping RIP/RBP math, PVClock range checks.
- **VMEXIT resilience & host exposure**: Unmapped MMIO / invalid MSR / unknown-exit crash or spin DoS; permissive host CPUID passthrough; GDB stub bind address (`0.0.0.0` vs `127.0.0.1`), auth, and thread cleanup; `PATH`-relative subprocesses (`addr2line`).

#### Track 2 — Shared Filesystems & Storage (`virtio_9p.rs`, `virtio_fs.rs`, `virtio_blk.rs`, `cidata.rs`, `qcow2/src/`)
- **Sandbox confinement**: `PathBuf`-based fids/inodes vs fd-pinned directories + `*at` syscalls; symlink fids used as parent dirs or in `readdir`/`statfs`; stale ancestor symlink swaps on retained `nodeid`/fid paths; check-then-act TOCTOU (`symlink_metadata` → `open`/`chmod`/`rename`/`hard_link`).
- **Host DoS & privilege leaks**: Opening FIFOs/device nodes without `O_NONBLOCK | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC` + `fstat().is_file()`; SUID/SGID bits (`0o6000`) and host `chown`; open-FD exhaustion vs `RLIMIT_NOFILE`; unbounded directory snapshot caching; unbounded `Twrite`/chain/batch heap allocations; raw `BlockBacking::File` writes past `disk_size`.
- **QCOW2 image safety**: Dirty refcounts (`QCOW2_INCOMPAT_DIRTY`) exposing metadata clusters as free, L1/L2/refcount overlap or out-of-bounds offsets, `QCOW2_OFLAG_COPIED` shared clusters, pre-`file_len` allocations, unbounded `free_clusters`, cluster-by-cluster `discard` / compaction amplification.

#### Track 3 — VirtIO Core, Networking, IPC & Misc (`virtio/mod.rs`, `virtio_pci*.rs`, `msix.rs`, `virtio_net.rs`, `net_*.rs`, `virtio_vsock.rs`, `virtio_balloon.rs`, `virtio_console.rs`, `virtio_rng.rs`)
- **Soundness & transport**: Unsound `Borrow`/`BorrowMut` outliving `MutexGuard`; empty PIO panics; unmasked features; writes to read-only `DEVICE_CFG`; live queue mutation; unvalidated MSI-X addresses forwarded to `vlapic_msi`.
- **Guest-triggered host OOM & CPU spins**: Uncapped descriptor allocations (`virtio_console` TX, `virtio_vsock` `rx_pending` control queue); unbounded SMP `pop_descriptor_chain` loops (`balloon`, `rng`, `console`); `madvise` PFN/RNG byte storms; RX-starved 100% CPU busy-spins in `vmm-net-worker` and `vmm-vsock-worker`.
- **Networking & sockets**: User-net loopback (`10.0.2.2 → 127.0.0.1`) and `169.254.0.0/16`/LAN SSRF; unconnected UDP reply spoofing; blocking `--net-ctl`/`--balloon-ctl` reads; Vsock `src_cid`/`dst_cid`/`type` validation and blocking `connect`; `posix_madvise` constant & host page-size checks in `virtio_balloon`.

#### Track 4 — CLI, RSL Daemon, Guest Agent, Protocol & GUI FFI (`vmm-cli/`, `rsl/`, `rsl-gui/`, `rsl-proto/`, `rsl-agent/`)
- **Auth & privilege boundaries**: Unauthenticated listeners (`rsl-agent` TCP `0.0.0.0:19999`, missing `AF_VSOCK` `VMADDR_CID_HOST` peer check); `Xwayland` running as root without `-auth`/`-nolisten tcp`; unfiltered guest `PortUpdate` binding privileged (`< 1024`) or reserved host localhost ports; `rsld` session leaks & uncapped threads; PID-reuse signal race.
- **Host file/command safety**: Hardlinks staged into guest-writable 9P shares (`provision.rs`); unverified remote rootfs downloads (missing HTTPS-only + SHA-256/signature); guest-writable `.provision_err` symlink/size reads; `shortcuts.rs` overwriting non-RSL Deskbar entries or missing `--` flag terminators; `/tmp` UDS `bind()`→`chmod()` TOCTOU and missing `is_socket()` checks; `O_CLOEXEC` on internal pipes; terminal escape injection & TUI UTF-8 panics.
- **GUI & C++ FFI (`rsl-gui`, `be_shim.cpp`, `wayland.rs`)**: `ShimApp*`/`ShimWindow*` UAF and `win_mu_` ↔ `LockLooper` lock inversion; window count & bitmap RAM exhaustion (`AllocateBitmap` before `dw == 0 || dh == 0`); 64-bit stride/blit bounds; Wayland client SHM `SIGBUS` killing PID 2; misaligned `cmsghdr` UB; `&[u8]` over peer-writable SHM; unprompted host clipboard push.

### 3. Verify & Report
1. **Direct Source Verification**: Before reporting, spot-verify every **Critical** and **High** finding directly with `read_file` to confirm exact file paths, line ranges, and code behavior. Deduplicate cross-track findings.
2. **Output Structure**:
   - **Executive Summary**: Scope, trust boundaries, severity count table (**Critical / High / Medium / Low-Info**).
   - **Findings Ordered by Severity**: Each with clickable `file://` links to exact line ranges, concrete root cause, conceptual security impact, and actionable remediation.
   - **Strong Existing Defenses**: Explicitly note verified controls that are already solid so the assessment stays accurate and balanced.
   - **Prioritized Remediation Roadmap**: Split into **P0 (immediate high-impact fixes)** and **P1 (architectural hardening)**.
   - For full multi-subsystem audits, write the full report to an artifact and give a concise executive summary in chat; for single-file/small-diff reviews, respond directly inline.
