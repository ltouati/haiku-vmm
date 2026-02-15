#!/bin/bash
set -e

SCRIPT_DIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
VMM_ROOT="$(realpath "$SCRIPT_DIR/..")"
IMAGE_NAME="haiku-rust-builder"

# Lib Path
NVMM_LIB="$VMM_ROOT/../haiku-nvmm/generated.x86_64/objects/haiku/x86_64/release/libs/libnvmm/libnvmm.so"

if [ ! -f "$NVMM_LIB" ]; then
    echo "Error: libnvmm.so not found at $NVMM_LIB"
    echo "Please build haiku-nvmm first."
    exit 1
fi


# Toolchain build script
TOOLCHAIN_SCRIPT="$VMM_ROOT/../haiku-nvmm/3rdparty/docker/cross-compiler/build-toolchain.sh"
cp "$TOOLCHAIN_SCRIPT" "$SCRIPT_DIR/docker/"

# Patch the script to use parallel build for cross-tools (missing in upstream script)
# Replaces "$HAIKU/configure $configureArgs" with "$HAIKU/configure -j$NCPU $configureArgs"
sed -i 's|\$HAIKU/configure \$configureArgs|$HAIKU/configure -j$NCPU $configureArgs|' "$SCRIPT_DIR/docker/build-toolchain.sh"

echo "Copying libnvmm.so to docker context..."
cp "$NVMM_LIB" "$SCRIPT_DIR/docker/"


# Check if image exists (we can improve this to check for changes, 
# for now forcing rebuild if no image, user can manually drop image to rebuild)
# Ideally we tag it based on lib checksum?
# For simplicity:
if [[ "$(docker images -q $IMAGE_NAME 2> /dev/null)" == "" ]]; then
  echo "Docker image '$IMAGE_NAME' not found. Building..."
  docker build -t $IMAGE_NAME -f "$SCRIPT_DIR/docker/Dockerfile" "$SCRIPT_DIR/docker"
else
  # Check if we should rebuild?
  echo "Docker image '$IMAGE_NAME' found."
fi
