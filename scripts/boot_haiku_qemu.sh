#!/bin/bash
set -e

# Configuration
BOOT_DISK="/home/ltouati/projects/haiku/haiku-nvmm/main_partition.qcow2"
SCRIPT_DIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
VMM_SRC="$(realpath "$SCRIPT_DIR/..")"
BFS_SHELL="$SCRIPT_DIR/../../haiku-nvmm/generated.x86_64/objects/linux/x86_64/release/tools/bfs_shell/bfs_shell"
QEMU_SYSTEM="/home/ltouati/projects/qemu/build/qemu-system-x86_64"

# Function to prepare ephemeral disk
prepare_disk() {
    local source_vmdk="$1"
    local target_raw="$2"
    local disk_name="$3"

    if [ -f "$target_raw" ]; then
        if [ "$source_vmdk" -nt "$target_raw" ]; then
             echo "Source $source_vmdk is newer than $disk_name. Recreating..."
             rm "$target_raw"
        else
            echo "Checking integrity of existing $disk_name ($target_raw)..."
            # Run checkfs via bfs_shell. Suppress output unless error?
            # capturing output to variable to avoid spam unless needed?
            if echo "checkfs" | "$BFS_SHELL" "$target_raw" >/dev/null 2>&1; then
                echo "$disk_name is healthy. Reusing."
                return
            else
                echo "WARNING: $disk_name is corrupted (checkfs failed). Recreating..."
                rm "$target_raw"
            fi
        fi
    fi

    echo "Creating ephemeral $disk_name from $source_vmdk..."
    qemu-img convert -f qcow2 -O raw "$source_vmdk" "$target_raw"
}

# Argument Parsing
GDB_ENABLED=false
NODEPLOY=false
for arg in "$@"; do
  case $arg in
    --gdb)
      GDB_ENABLED=true
      shift
      ;;
    --intel)
      USE_INTEL=true
      shift
      ;;
    --monitor)
      MONITOR_ENABLED=true
      shift
      ;;
    --nodeploy)
      NODEPLOY=true
      shift
      ;;
  esac
done

if [ "$USE_INTEL" = true ]; then
  echo ">>> USING BOCHS EMULATION (Intel VMX) <<<"
  # QEMU args are ignored in this mode
else
  QEMU_ACCEL_ARGS="-accel kvm"
  QEMU_CPU_ARGS="-cpu host"
fi

if [ "$GDB_ENABLED" = true ]; then
  echo ">>> GDB DEBUGGING ENABLED <<<"
  echo "QEMU will wait for connection. Run in another terminal:"
  echo "  gdb qemu-system-x86_64"
  echo "  (gdb) target remote localhost:1234"
  # -s: shorthand for -gdb tcp::1234
  # -S: freeze CPU at startup (wait for 'c' in gdb)
  # -no-shutdown: don't exit QEMU on guest shutdown (triggered by -no-reboot on triple fault)
  QEMU_GDB_ARGS="-s -S -no-shutdown "
  # Enhanced logging for triple faults
  QEMU_LOG_ARGS="-d guest_errors,int,cpu_reset -D /tmp/qemu_host_log.txt"
  QEMU_GDB_ARGS=""
  QEMU_LOG_ARGS="-d guest_errors"
fi

if [ "$MONITOR_ENABLED" = true ]; then
  QEMU_MONITOR_ARGS="-monitor telnet:127.0.0.1:4444,server,nowait"
else
  QEMU_MONITOR_ARGS=""
fi

# 1. Prepare Ephemeral Disks
echo "=== Preparing Ephemeral RAW Images ==="
# We will not modify the original VMDKs. We work on RAW copies.
BOOT_RAW="/tmp/haiku-boot-ephemeral.raw"
prepare_disk "$BOOT_DISK" "$BOOT_RAW" "Boot Disk"

sync


# 3. Boot Haiku with QEMU
echo "=== Booting Haiku with Ephemeral Disks ==="

# Define tmux session name
SESSION="haiku-vmm"

# Check if session exists
if tmux has-session -t "$SESSION" 2>/dev/null; then
  echo "Killing existing tmux session $SESSION..."
  tmux kill-session -t "$SESSION"
fi

echo "Starting tmux session '$SESSION'..."

# Bochs settings
BOCHS_DIR="/home/ltouati/projects/bochs-3.0"
BOCHS_BIN="$BOCHS_DIR/bochs"
BOCHS_CONFIG="$BOCHS_DIR/test.txt"
export BXSHARE="$BOCHS_DIR"
if [ "$NODEPLOY" = true ]; then
  QEMU_MONITOR_ARGS="-monitor telnet:127.0.0.1:4444,server,nowait"
fi

# Create new session (start QEMU/Bochs in first pane)
# We use a wrapper to keep the pane open after QEMU exits
echo "Emulator output will be logged."
tmux new-session -d -s "$SESSION" -n "Haiku-VMM" "
  echo 'Starting Emulator...';
  if [ \"$GDB_ENABLED\" = true ]; then
      echo '!!! WAITING FOR GDB CONNECTION ONLY ON PORT 1234 !!!'
      echo '!!! USE: target remote localhost:1234 !!!'
  fi

  if [ \"$USE_INTEL\" = true ]; then
      echo '>>> STARTING BOCHS <<<'
      # Prepare custom config
      cp \"$BOCHS_CONFIG\" bochs_custom.rc
      
      if [ \"$GDB_ENABLED\" = true ]; then
          echo \"gdbstub: enabled=1, port=1234, text_base=0, data_base=0, bss_base=0\" >> bochs_custom.rc
      fi
      
      # Use the custom config
      $BOCHS_BIN -q -f bochs_custom.rc
  else
      $QEMU_SYSTEM \
        $QEMU_ACCEL_ARGS \
        $QEMU_CPU_ARGS \
        -m 4G \
        -smp 4 \
        -drive file='$BOOT_RAW',format=raw,index=0,media=disk,if=virtio \
        -netdev user,id=net0,hostfwd=tcp::10022-:22 \
        -device virtio-net-pci,netdev=net0 \
        -serial stdio \
        -no-reboot \
        $QEMU_LOG_ARGS \
        $QEMU_GDB_ARGS \
        $QEMU_MONITOR_ARGS \
        -usb -device usb-tablet 2>&1 | tee qemu.log;
  fi
  echo 'Emulator exited. Press Enter to close pane.'; 
  read"
if [ "$NODEPLOY" = false ]; then
  # Split window horizontally (Right side: Deployment)
  tmux split-window -h -t "$SESSION:0" "bash -c '$SCRIPT_DIR/ssh_deploy.sh 2>&1 | tee /tmp/vmm_deploy.log; echo \"Deployment finished.\"; exec bash'"
else   
  tmux split-window -h -t "$SESSION:0" "bash"
fi

# Split the Right pane (pane 1) vertically for GDB
if [ "$GDB_ENABLED" = true ]; then
  # Check for symbol files
  KERNEL_SYM="$SCRIPT_DIR/../../haiku-nvmm/generated.x86_64/objects/haiku/x86_64/debug_1/system/kernel/kernel_x86_64"
  VMM_SYM="$VMM_SRC/target/debug/vmm-cli"
  
  # Create a gdbinit file to avoid quoting hell in tmux/bash
  GDB_INIT="/tmp/haiku_vmm_gdb.init"
  echo "set confirm off" > "$GDB_INIT"
  echo "set pagination off" >> "$GDB_INIT"
  echo "set architecture i386:x86-64" >> "$GDB_INIT"
  echo "target remote 127.0.0.1:1234" >> "$GDB_INIT"

  # Embed debug_svm.gdb logic
  cat << 'EOF' >> "$GDB_INIT"

# Helper to verify Host State integrity
define verify_svm_integrity
    printf "--- SVM Host Integrity Check ---\n"
    
    # Dump all architectural state (IDTR, GDTR, Segments, etc.)
    monitor info registers
    
    printf "------------------------------\n"
end

# Command to release the busy loop
define release_svm
    if $argc != 1
        printf "Usage: release_svm <address_of_is_waiting>\n"
    else
        # Set the boolean at address to false (0). Assuming bool is 1 byte.
        set {char}$arg0 = 0
        printf "Released busy wait at %p\n", $arg0
        
        # Verify state immediately while we are paused
        verify_svm_integrity
        
        # Instructions for stepping
        printf "State dumped. You can now use 'si' to step forward instruction by instruction.\n"
    end
end

# Usage instructions
printf "Debug Script Loaded.\n"
printf "1. Wait for 'Is waiting address : <ADDR>' log in syslog.\n"
printf "2. Press Ctrl+C in GDB to stop execution (interrupt the busy loop).\n"
printf "3. Run 'release_svm <ADDR>' to unlock and dump state.\n"
EOF

  if [ -f "$KERNEL_SYM" ]; then
      echo "Found Kernel symbols: $KERNEL_SYM"
      echo "symbol-file $KERNEL_SYM" >> "$GDB_INIT"
  else
      echo "WARNING: Kernel symbols not found at $KERNEL_SYM"
  fi

  
  echo "hb x86_double_fault_exception(iframe*)" >> "$GDB_INIT"
  # Auto-start execution
  echo "source ~/.gef-2025.01.py" >> "$GDB_INIT"
  echo "gef config heap-analysis-helper False" >> "$GDB_INIT"
  echo "directory ../haiku-nvmm/" >> "$GDB_INIT"
  echo "directory ../haiku-nvmm/headers" >> "$GDB_INIT"
  echo "directory ../haiku-nvmm/src/system/kernel" >> "$GDB_INIT"
  echo "hb *0xffffffff88f10510" >> "$GDB_INIT"
  echo "hb *0xffffffff88f1059b" >> "$GDB_INIT"
  echo "c" >> "$GDB_INIT"

  tmux split-window -v -t "$SESSION:0.1" "bash -c 'until ss -lnt | grep -q :1234; do sleep 0.1; done; gdb -q -ex \"set pagination off\" -x $GDB_INIT; exec bash'"
elif [ "$USE_INTEL" = true ]; then
  # Intel/Bochs mode: Tail the log file in the bottom-right pane
  tmux split-window -v -t "$SESSION:0.1" "bash -c 'touch /tmp/bochsout.txt; tail -f /tmp/bochsout.txt'"
elif [ "$MONITOR_ENABLED" = true ]; then
  # Monitor mode: Telnet to QEMU monitor in bottom-right pane
  tmux split-window -v -t "$SESSION:0.1" "bash -c 'until ss -lnt | grep -q :4444; do sleep 0.1; done; telnet 127.0.0.1 4444; exec bash'"
else
  tmux split-window -v -t "$SESSION:0.1" "bash"
fi

if [ "$GDB_ENABLED" = true ]; then
  # Select GDB pane (Bottom-Right, index 2)
  tmux select-pane -t "$SESSION:0.2"
else
  # Select QEMU pane (Left, index 0)
  tmux select-pane -t "$SESSION:0.0"
fi

# Attach to session
echo "Attaching to tmux session..."
exec tmux attach-session -t "$SESSION"
