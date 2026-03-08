#!/bin/bash
set -e

# Configuration
SSH_PORT="10022"
SSH_USER="user"
SSH_HOST="localhost"
SSH_OPTS="-C -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
VMM_SRC="$(dirname "$(dirname "$(realpath "${BASH_SOURCE[0]}")")")"
REMOTE_DIR="/boot/home/vmm-cli"


# 1. Ensure Docker Image Exists
echo "Checking Docker image..."
"$VMM_SRC/scripts/build_docker_image.sh"

# 2. Cross-Compile in Docker container
echo "Compiling vmm-cli for Haiku (Docker)..."
# We mount the source code into /src.
# We explicitly set target dir to target/haiku-cross to avoid locking local target? 
# actually cargo handles this well usually, but we might want to avoid permission issues.
# we use `id -u`:`id -g` if possible but cross image usually runs as root.
# simpler to just let it build.
docker run --rm \
    -v "$VMM_SRC:/src" \
    -w /src \
    haiku-rust-builder \
    env RUSTFLAGS="-C linker=x86_64-unknown-haiku-gcc -C link-arg=-lroot -C link-arg=-L/src" cargo build --release -Z build-std=std,panic_abort --target x86_64-unknown-haiku --bin vmm-cli

echo "=== Haiku VMM SSH Deploy & Run ==="
echo "Waiting for Haiku SSH (localhost:$SSH_PORT)..."

# Wait for SSH to be available
while ! nc -z localhost $SSH_PORT; do   
  sleep 1
done

echo "SSH is up! Deploying code..."
echo "=========================================="
echo "DEPLOYING VMM FIXES TO HAIKU..."
echo "=========================================="

# Wait for SSH to really be ready by trying to run a command
echo "Connecting to Haiku (Polling)..."
MAX_RETRIES=60
COUNT=0
while ! ssh -p $SSH_PORT $SSH_OPTS $SSH_USER@$SSH_HOST "echo SSH_READY"; do
  sleep 2
  COUNT=$((COUNT+1))
  if [ $COUNT -ge $MAX_RETRIES ]; then
    echo "Timed out waiting for SSH!"
    exit 1
  fi
done

# 3. Create remote directory if it doesn't exist
ssh -p $SSH_PORT $SSH_OPTS $SSH_USER@$SSH_HOST "mkdir -p $REMOTE_DIR"

# 4. Copy the compiled binary
BIN_PATH="$VMM_SRC/target/x86_64-unknown-haiku/release/vmm-cli"
echo "Copying binary from $BIN_PATH to Haiku /$REMOTE_DIR..."

if [ ! -f "$BIN_PATH" ]; then
    echo "Error: Binary not found at $BIN_PATH"
    exit 1
fi

scp -P $SSH_PORT $SSH_OPTS -C "$BIN_PATH" "$SSH_USER@$SSH_HOST:/tmp/vmm-cli"

# 4b. Sync kernels directory
if [ -d "$VMM_SRC/kernels" ] && [ "$(ls -A $VMM_SRC/kernels)" ]; then
    echo "Syncing kernels directory via explicit scp to avoid rsync sparse bugs..."
    ssh -p $SSH_PORT $SSH_OPTS $SSH_USER@$SSH_HOST "rm -rf $REMOTE_DIR/kernels && mkdir -p $REMOTE_DIR/kernels"
    scp -P $SSH_PORT $SSH_OPTS -r "$VMM_SRC/kernels/"* "$SSH_USER@$SSH_HOST:$REMOTE_DIR/kernels/"
else
    echo "WARNING: Local kernels directory missing or empty. Skipping sync (assuming remote has kernels)."
fi

# 5. Run the binary
echo "Running vmm-cli from /tmp..."
# We keep cd $REMOTE_DIR so that kernel paths (relative) are still found if they exist there.
ssh -p $SSH_PORT $SSH_OPTS -t $SSH_USER@$SSH_HOST "cd $REMOTE_DIR && killall vmm-cli || true; sleep 1; RUST_BACKTRACE=1 RUST_LOG=info /tmp/vmm-cli --kernel kernels/vmlinux-6.6.14 --disk kernels/ubuntu-jammy.ext4  --cmdline \"console=ttyS0 earlyprintk=serial,ttyS0,115200\" --gdb-port 1235 $@; echo \"VMM EXITED CODE $?\"; sleep 2"
