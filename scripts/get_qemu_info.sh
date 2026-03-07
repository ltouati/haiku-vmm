#!/bin/bash

# Configuration
MONITOR_IP="127.0.0.1"
MONITOR_PORT="4444"

echo "Connecting to QEMU Monitor at $MONITOR_IP:$MONITOR_PORT..."

# Python script to interact with QEMU monitor reliably through sockets
python3 << 'EOF'
import socket
import sys
import time
import re
import subprocess

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(('127.0.0.1', 4444))
    
    # Wait for the initial QEMU banner
    try:
        s.recv(4096)
    except socket.timeout:
        pass
        
    def execute_cmd(cmd, quiet=False):
        if not quiet:
            print(f'\n======================================================================')
            print(f'>>> {cmd}')
            print(f'======================================================================')
        s.sendall((cmd + '\n').encode())
        
        # Give QEMU monitor a moment to process and respond
        time.sleep(0.5)
        
        resp = b''
        try:
            while True:
                data = s.recv(65536)
                if not data:
                    break
                resp += data
                # Stop reading once we see the prompt again
                if b'(qemu)' in data:
                    break
        except socket.timeout:
            pass
            
        output = resp.decode('utf-8', 'ignore')
        lines = output.replace('\r\n', '\n').split('\n')
        clean_lines = [line for line in lines if not line.startswith('(qemu)') and cmd not in line]
        res = '\n'.join(clean_lines).strip()
        if not quiet:
            print(res)
        return res

    execute_cmd('info status')
    execute_cmd('info pci')
    cpus_out = execute_cmd('info cpus')
    
    # Parse CPU indices
    cpu_indices = re.findall(r'CPU #(\d+):', cpus_out)
    if not cpu_indices:
        cpu_indices = ['0']
        
    kernel_paths = [
        "/home/ltouati/projects/linux/vmlinux",
        "/home/ltouati/projects/haiku/haiku-nvmm/generated.x86_64/objects/haiku/x86_64/debug_1/system/kernel/kernel_x86_64"
    ]
    
    def resolve_sym(addr):
        for kpath in kernel_paths:
            try:
                res = subprocess.run(["addr2line", "-fe", kpath, addr], capture_output=True, text=True)
                if res.returncode == 0 and res.stdout.strip() and "??" not in res.stdout:
                    return res.stdout.strip().replace('\n', ' at ') + f" (in {kpath.split('/')[-1]})"
            except:
                pass
        return "?? at ??:0"

    for cpu_idx in cpu_indices:
        print(f'\n\n######################################################################')
        print(f'################### SWITCHING TO CPU #{cpu_idx} ##############################')
        print(f'######################################################################')
        execute_cmd(f'cpu {cpu_idx}', quiet=True)
        
        execute_cmd('info lapic')
        regs_out = execute_cmd('info registers')
        
        # Extract PC and RBP from regs_out
        pc_addr = None
        rbp_addr = None
        rsp_addr = None
        for line in regs_out.split('\n'):
            if 'RIP=' in line:
                m = re.search(r'RIP=([0-9a-fA-F]+)', line)
                if m: pc_addr = "0x" + m.group(1)
            if 'RBP=' in line:
                m = re.search(r'RBP=([0-9a-fA-F]+)', line)
                if m: rbp_addr = "0x" + m.group(1)
            if 'RSP=' in line:
                m = re.search(r'RSP=([0-9a-fA-F]+)', line)
                if m: rsp_addr = "0x" + m.group(1)
                
        execute_cmd('x /20i $pc')
        if rsp_addr:
            execute_cmd(f'x /64xg {rsp_addr}')
        
        print(f'\n======================================================================')
        print(f'>>> Resolving Call Stack using addr2line and Frame Pointers (CPU #{cpu_idx})')
        print(f'======================================================================')
        
        print(f"[PC]   {pc_addr} -> {resolve_sym(pc_addr)}")
        
        frames = 0
        curr_rbp = rbp_addr
        while curr_rbp and frames < 15 and curr_rbp != "0x0000000000000000":
            # Read the return address: 8 bytes above RBP
            mem_out = execute_cmd(f'x /1xg {curr_rbp}+8', quiet=True)
            
            ret_addr = None
            for line in mem_out.split('\n'):
                m = re.search(r': 0x([0-9a-fA-F]+)', line)
                if m:
                    ret_addr = "0x" + m.group(1)
                    break
            
            if ret_addr and ret_addr != "0x0000000000000000":
                print(f"[{frames:02d}] {ret_addr} -> {resolve_sym(ret_addr)}")
            else:
                break
                
            # Read next RBP
            rbp_out = execute_cmd(f'x /1xg {curr_rbp}', quiet=True)
            next_rbp = None
            for line in rbp_out.split('\n'):
                m = re.search(r': 0x([0-9a-fA-F]+)', line)
                if m:
                    next_rbp = "0x" + m.group(1)
                    break
            
            curr_rbp = next_rbp
            frames += 1
        
except ConnectionRefusedError:
    print('Connection refused. Is QEMU running and listening on port 4444?')
    sys.exit(1)
except Exception as e:
    import traceback
    traceback.print_exc()
    print(f'Error communicating with QEMU Monitor: {e}')
    sys.exit(1)
EOF
