---
name: renku-build-and-test
description: >-
  Build, cross-compile, embed HVIF resources, run QEMU E2E suites, and
  deploy Renku VMM / RSL binaries atomically to RenkuOS. Use whenever
  compiling for RenkuOS (x86_64-unknown-haiku target) or x86_64-unknown-linux-musl,
  attaching BEOS:ICON resources via rc/xres, or running scripts/test_*_qemu.py.
---

# Renku VMM & RSL Build, Test, and Deploy Runbook

## 1. Fast Linux Unit Tests & Clippy

Run before every cross-build or commit:

```bash
cargo clippy --no-deps -p qcow2 -p rsl-proto -p rsl -p rsl-gui -p rsl-agent --all-targets -- -D warnings
cargo test -p qcow2 -p rsl-proto -p rsl -p rsl-gui -p rsl-agent
```

## 2. Cross-Compile Host Binaries for RenkuOS (`x86_64`)

Requires the RenkuOS cross-toolchain built in `RENKU_SYSROOT` (default `/home/ltouati/projects/haiku/haiku-nvmm`) and `libnvmm.so` in the repo root. RenkuOS uses the `x86_64-unknown-haiku` Rust/GCC target triple.

```bash
RENKU_SYSROOT=${RENKU_SYSROOT:-/home/ltouati/projects/haiku/haiku-nvmm}
RENKU_GCC=$RENKU_SYSROOT/generated.x86_64/cross-tools-x86_64/bin/x86_64-unknown-haiku-gcc
DEVEL_LIB=$RENKU_SYSROOT/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/lib
SYS_LIB=$RENKU_SYSROOT/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku.hpkg/contents/lib
GCC_LIB=$RENKU_SYSROOT/generated.x86_64/build_packages/gcc_syslibs-13.3.0_2023_08_10-6-x86_64/lib
XRES=$RENKU_SYSROOT/generated.x86_64/objects/linux/x86_64/release/tools/xres

RUSTFLAGS="-C linker=$RENKU_GCC -C link-arg=-B$DEVEL_LIB -C link-arg=-L$DEVEL_LIB -C link-arg=-L$SYS_LIB -C link-arg=-L$GCC_LIB -C link-arg=-L$(pwd) -C link-arg=-lroot -C link-arg=-lnetwork -C link-arg=-lbsd" \
  cargo +nightly build --release -Z build-std=std,panic_abort \
  --target x86_64-unknown-haiku \
  --bin vmm-cli --bin rsld --bin rsl --bin rsl-gui --bin gui-verifier

# Embed the HVIF vector icon + app signature into rsl-gui
# (rsl-gui/build.rs already compiles rsl-tray and embeds rsl_tray.rsrc into it)
$XRES -o target/x86_64-unknown-haiku/release/rsl-gui \
         target/x86_64-unknown-haiku/release/rsl_icon.rsrc
```

Outputs in `target/x86_64-unknown-haiku/release/`:
- `vmm-cli`, `rsld`, `rsl`, `rsl-gui`, `rsl-tray`, `gui-verifier`, `rsl_icon.rsrc`

## 3. Cross-Compile Static Linux Guest Agent (`x86_64-unknown-linux-musl`)

```bash
cargo build --release --target x86_64-unknown-linux-musl --bin rsl-agent
```

Output: `target/x86_64-unknown-linux-musl/release/rsl-agent`

## 4. QEMU Nested AMD SVM End-to-End Test Suites

Run the relevant E2E script(s) after cross-compiling:

```bash
python3 scripts/test_rsl_qemu.py             # Core RSL daemon, PTY, port-fwd, idle shutdown
python3 scripts/test_modern_virtio_qemu.py   # Modern VirtIO 1.0, Vsock, Balloon, Blk DISCARD
python3 scripts/test_phase4c_qemu.py         # VirtIO-FS, Balloon-Ctl, Modern Net, PCI MSI-X
python3 scripts/test_smp_qemu.py             # Multi-vCPU SMP (--cpus N) + INIT/SIPI
python3 scripts/test_gui_qemu.py             # Wayland-to-RenkuOS GUI bridge & rsl-gui binary
python3 scripts/test_qcow2_provision_qemu.py # Thin QCOW2 + first-boot auto-provisioning
```

## 5. Atomic Deployment to Bare-Metal RenkuOS

**Never** `scp` directly over running binaries on RenkuOS BFS. Always stage as `*.new`, cleanly stop running daemons (`kill -TERM` — RenkuOS has no `pkill`), atomically `mv -f`, refresh MIME/HVIF icons with `mimeset -f`, and restart:

```bash
HOST=user@192.168.86.33
for bin in vmm-cli rsld rsl rsl-gui rsl-tray; do
  scp target/x86_64-unknown-haiku/release/$bin "$HOST:~/vmm-cli/$bin.new"
done

ssh "$HOST" '
  cd ~/vmm-cli
  ./rsl --shutdown 2>/dev/null || true
  hey application/x-vnd.RSL-GuiBridge quit 2>/dev/null || true
  for pid in $(ps | awk "/\.\/rsld|rsl-gui/{for(i=1;i<=NF;i++) if(\$i ~ /^[0-9]+$/){print \$i; break}}"); do
    kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 2
  for bin in vmm-cli rsld rsl rsl-gui rsl-tray; do
    [ -f "$bin.new" ] && mv -f "$bin.new" "$bin" && chmod +x "$bin"
  done
  mimeset -f ~/vmm-cli/rsl-gui ~/vmm-cli/rsl-tray
'
```
