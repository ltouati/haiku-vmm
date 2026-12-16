#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build all RenkuOS VMM stress test bed artifacts:
#   1. vmm-bench (static x86_64-unknown-linux-musl binary for Linux guests)
#   2. vmm-bench (native x86_64-unknown-haiku binary for host baseline & servers)
#   3. vmm-cli   (native x86_64-unknown-haiku binary with --stats-out telemetry)
#   4. Optionally run Tier 1 Rust micro-benchmarks (--run-tier1)

set -euo pipefail

VMM_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HAIKU_NVMM="${HAIKU_NVMM:-$(cd "$VMM_ROOT/../haiku-nvmm" && pwd)}"
RUN_TIER1=0
TIER1_JSON=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --run-tier1) RUN_TIER1=1; shift ;;
        --tier1-json) TIER1_JSON="$2"; RUN_TIER1=1; shift 2 ;;
        -h|--help)
            echo "Usage: $(basename "$0") [--run-tier1] [--tier1-json PATH]"
            exit 0
            ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

cd "$VMM_ROOT"

echo "=== [1/3] Building static Linux guest binary (vmm-bench, musl) ==="
cargo build --release -p vmm-bench --target x86_64-unknown-linux-musl

CROSS_BIN="$HAIKU_NVMM/generated.x86_64/cross-tools-x86_64/bin"
DEVEL_LIB="$HAIKU_NVMM/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku_devel.hpkg/contents/develop/lib"
SYS_LIB="$HAIKU_NVMM/generated.x86_64/objects/haiku/x86_64/packaging/packages_build/regular/hpkg_-haiku.hpkg/contents/lib"
GCC_LIB="$(find "$HAIKU_NVMM/generated.x86_64/build_packages" -maxdepth 2 -type d -name 'lib' -path '*gcc_syslibs*' | head -n 1)"

if [[ ! -x "$CROSS_BIN/x86_64-unknown-haiku-gcc" ]]; then
    echo "ERROR: Haiku cross-compiler not found under $CROSS_BIN" >&2
    exit 1
fi
if [[ -z "$GCC_LIB" ]]; then
    echo "ERROR: gcc_syslibs lib directory not found under $HAIKU_NVMM/generated.x86_64/build_packages" >&2
    exit 1
fi

echo "=== [2/3] Cross-compiling vmm-bench & vmm-cli for Haiku x86_64 ==="
PATH="$CROSS_BIN:$PATH" \
RUSTFLAGS="-C linker=x86_64-unknown-haiku-gcc -C link-arg=-B$DEVEL_LIB -C link-arg=-L$DEVEL_LIB -C link-arg=-L$SYS_LIB -C link-arg=-L$GCC_LIB -C link-arg=-L$VMM_ROOT -C link-arg=-Wl,-rpath-link,$SYS_LIB -C link-arg=-Wl,-rpath-link,$GCC_LIB -C link-arg=-lroot -C link-arg=-lnetwork -C link-arg=-lbsd" \
cargo build --release -Z build-std=std,panic_abort --target x86_64-unknown-haiku --bin vmm-bench --bin vmm-cli

echo "=== [3/3] Built artifacts ==="
ls -lh \
    "$VMM_ROOT/target/x86_64-unknown-linux-musl/release/vmm-bench" \
    "$VMM_ROOT/target/x86_64-unknown-haiku/release/vmm-bench" \
    "$VMM_ROOT/target/x86_64-unknown-haiku/release/vmm-cli"

if [[ "$RUN_TIER1" -eq 1 ]]; then
    echo "=== Running Tier 1 Rust micro-benchmarks ==="
    if [[ -n "$TIER1_JSON" ]]; then
        cargo bench -p vmm --bench vmm_microbench -- --json-out "$TIER1_JSON"
    else
        cargo bench -p vmm --bench vmm_microbench
    fi
fi
