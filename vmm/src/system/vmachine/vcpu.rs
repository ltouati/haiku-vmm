use crate::system::Machine;
use crate::system::backend::{HypervisorBackend, NvmmCpuidEntry};
use crate::system::nvmm::sys::{
    NVMM_X64_STATE_ALL, NVMM_X64_STATE_GPRS, NVMM_X64_STATE_INTR, NvmmX64State,
};
use crate::system::vmachine::regs;
use crate::system::vmachine::runner::VcpuRunner;
use crate::types::VmExit;
use crate::utils::translate_gva;
use anyhow::{Result, anyhow};
use log::debug;
use std::fmt::Write;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use vm_memory::{Bytes, GuestAddress, GuestMemory};

/// A Virtual CPU.
pub struct Vcpu<'a, B: HypervisorBackend> {
    pub(crate) _id: u32,
    pub machine: &'a Machine<B>,
    pub(crate) raw: B::VcpuHandle,
    /// Protected by `Mutex` so `Vcpu::drop` clears `tid` to 0 atomically with `kick()`/`stop()`,
    /// eliminating POSIX UB from `pthread_kill()` on a terminated/recycled thread ID.
    pub(crate) tid: Arc<Mutex<usize>>,
    /// Thread-local cached TID so steady-state `Vcpu::run()` skips locking `self.tid` on every VMEXIT.
    pub(crate) local_tid: usize,
    pub(crate) halted: Arc<Mutex<bool>>,
    pub(crate) condvar: Arc<Condvar>,
    pub(crate) interrupt_request_count: Arc<AtomicUsize>,
    pub(crate) dump_requested: Arc<AtomicBool>,
}

impl<B: HypervisorBackend> Drop for Vcpu<'_, B> {
    fn drop(&mut self) {
        if let Ok(mut tid) = self.tid.lock() {
            *tid = 0;
        }
        unsafe {
            let _ = self
                .machine
                .backend
                .vcpu_destroy(&mut *self.machine.raw_ptr(), &mut self.raw);
        }
    }
}

unsafe impl<B: HypervisorBackend> Send for Vcpu<'_, B> {}

impl<'a, B: HypervisorBackend> Vcpu<'a, B> {
    #[must_use]
    pub fn id(&self) -> u32 {
        self._id
    }

    /// Retrieve CPU State.
    pub fn get_state(&mut self, flags: u64) -> Result<NvmmX64State> {
        unsafe {
            self.machine
                .backend
                .get_vcpu_state(&mut *self.machine.raw_ptr(), &mut self.raw, flags)
        }
    }

    /// Check if Interrupts are enabled (RFLAGS.IF = 1).
    pub fn interrupts_enabled(&mut self) -> Result<bool> {
        let state = self.get_state(NVMM_X64_STATE_GPRS)?;
        Ok((state.gprs[regs::GPR_RFLAGS] & (1 << 9)) != 0)
    }

    /// Configure VCPU (e.g. CPUID).
    #[allow(clippy::too_many_arguments)]
    pub fn configure_cpuid(
        &mut self,
        leaf: u32,
        set_eax: u32,
        set_ebx: u32,
        set_ecx: u32,
        set_edx: u32,
        del_eax: u32,
        del_ebx: u32,
        del_ecx: u32,
        del_edx: u32,
    ) -> Result<()> {
        unsafe {
            self.machine.backend.configure_cpuid(
                &mut *self.machine.raw_ptr(),
                &mut self.raw,
                leaf,
                set_eax,
                set_ebx,
                set_ecx,
                set_edx,
                del_eax,
                del_ebx,
                del_ecx,
                del_edx,
            )
        }
    }

    /// Configure VCPU from Host CPUID with refinements.
    pub fn configure_from_host<F>(&mut self, mut refine: F) -> Result<()>
    where
        F: FnMut(&mut NvmmCpuidEntry),
    {
        let entries = self.machine.backend.get_host_cpuids()?;
        if entries.is_empty() {
            log::warn!("configure_from_host: No host CPUID entries found!");
        } else {
            debug!("configure_from_host: Found {} entries", entries.len());
        }

        for mut entry in entries {
            // Workaround: NVMM doesn't support sub-leaf configuration.
            // Leaves requiring sub-leaves cause infinite loops if passed incorrectly.
            // 0xB: Intel Extended Topology
            // 0x8000001d: AMD Cache Topology
            if entry.leaf == 0xB || entry.leaf == 0x8000_001d {
                self.configure_cpuid(entry.leaf, 0, 0, 0, 0, !0, !0, !0, !0)?;
                continue;
            }

            // NVMM doesn't support sub-leaves in configuration currently.
            // We skip them to avoid unpredictable behavior.
            if entry.sub_leaf.is_some() {
                continue;
            }

            // Apply refinement
            refine(&mut entry);

            // Mask FSGSBASE (Bit 0 of EBX, Leaf 7, Subleaf 0)
            // This forces Guest to use WRMSR to set GS_BASE, which we intercept.
            if entry.leaf == 7 && entry.sub_leaf.unwrap_or(0) == 0 {
                entry.ebx &= !1;
                debug!("CPUID Leaf 7: Masking FSGSBASE to force WRMSR usage");
            }

            // Debug Log important leaves
            if entry.leaf == 0 || entry.leaf == 1 || entry.leaf == 0x80000000 {
                debug!(
                    "CPUID Leaf {:#x}: EAX={:#x} EBX={:#x} ECX={:#x} EDX={:#x}",
                    entry.leaf, entry.eax, entry.ebx, entry.ecx, entry.edx
                );
            }

            // Calculate Set/Del masks
            // We want the resulting CPUID to match `entry` (after refinement).
            // So Set = entry.val, Del = !entry.val.
            // This forces bits to 1 if 1, and 0 if 0.
            let set_eax = entry.eax;
            let del_eax = !entry.eax;
            let set_ebx = entry.ebx;
            let del_ebx = !entry.ebx;
            let set_ecx = entry.ecx;
            let del_ecx = !entry.ecx;
            let set_edx = entry.edx;
            let del_edx = !entry.edx;

            self.configure_cpuid(
                entry.leaf, set_eax, set_ebx, set_ecx, set_edx, del_eax, del_ebx, del_ecx, del_edx,
            )?;
        }
        Ok(())
    }

    /// Set CPU State.
    pub fn set_state(&mut self, state: &NvmmX64State, flags: u64) -> Result<()> {
        unsafe {
            self.machine
                .backend
                .set_vcpu_state(&mut *self.machine.raw_ptr(), &mut self.raw, state, flags)
        }
    }

    /// Request Exit when Interrupts are enabled.
    pub fn request_interrupt_window(&mut self) -> Result<()> {
        unsafe {
            self.machine
                .backend
                .request_interrupt_window(&mut *self.machine.raw_ptr(), &mut self.raw)
        }
    }

    /// Inject an interrupt into the VCPU.
    pub fn inject_interrupt(&mut self, vector: u8) -> Result<()> {
        let mut injector = self.injector();
        injector.inject_interrupt(vector)
    }

    /// Create an injector that can be sent to other threads.
    pub fn injector(&self) -> VcpuInjector<B> {
        // Unsafe: Getting pointers to handles.
        // B::MachineHandle is owned by Machine. Machine is assumed pinned/stable during run.
        let mach_ptr = self.machine.raw_ptr();
        let vcpu_ptr = (&raw const self.raw).cast_mut();

        VcpuInjector {
            machine: mach_ptr,
            vcpu: vcpu_ptr,
            backend: self.machine.backend.clone(),
            tid: self.tid.clone(),
            halted: self.halted.clone(),
            condvar: self.condvar.clone(),
            interrupt_request_count: self.interrupt_request_count.clone(),
            dump_requested: self.dump_requested.clone(),
        }
    }

    /// Internal function to run the CPU once.
    #[allow(clippy::missing_panics_doc)]
    pub fn run(&mut self) -> Result<VmExit> {
        unsafe {
            // Only lock `self.tid` when this Vcpu migrates to a new OS thread (first run or move),
            // avoiding any mutex lock on the VMEXIT/VMENTRY hot path.
            let cur_tid = usize::try_from(libc::pthread_self()).unwrap_or(0);
            if cur_tid != self.local_tid
                && let Ok(mut tid) = self.tid.lock()
            {
                *tid = cur_tid;
                self.local_tid = cur_tid;
            }

            let exit_result = self
                .machine
                .backend
                .vcpu_run(&mut *self.machine.raw_ptr(), &mut self.raw);

            match exit_result {
                Ok(exit) => {
                    debug!("VM Exit Reason: {exit:?}");
                    Ok(exit)
                }
                Err(exit_result) => Err(anyhow!("VM Exit Reason: {exit_result:?}")),
            }
        }
    }

    pub fn get_rip(&mut self) -> Result<u64> {
        // NvmmX64State::default isn't const, but safe to default.
        let _state = NvmmX64State::default();
        self.get_state(regs::STATE_GPRS)
            .map(|s| s.gprs[regs::GPR_RIP])
    }

    pub fn runner(&mut self) -> VcpuRunner<'a, '_, B> {
        VcpuRunner::new(self)
    }

    pub fn advance_rip(&mut self, len: u64) -> Result<()> {
        let flags = NVMM_X64_STATE_GPRS | NVMM_X64_STATE_INTR;
        let mut state = self.get_state(flags)?;
        state.gprs[regs::GPR_RIP] = state.gprs[regs::GPR_RIP].wrapping_add(len);

        // Reset flags that are normally cleared after an instruction executes successfully
        state.gprs[regs::GPR_RFLAGS] &= !0x10000; // Clear RF (Resume Flag)
        state.intr.set_int_shadow(false);

        self.set_state(&state, flags)
    }
}

/// A thread-safe injector for VCPU interrupts.
pub struct VcpuInjector<B: HypervisorBackend> {
    machine: *mut B::MachineHandle,
    vcpu: *mut B::VcpuHandle,
    backend: Arc<B>,
    tid: Arc<Mutex<usize>>,
    halted: Arc<Mutex<bool>>,
    condvar: Arc<Condvar>,
    interrupt_request_count: Arc<AtomicUsize>,
    dump_requested: Arc<AtomicBool>,
}

impl<B: HypervisorBackend> Clone for VcpuInjector<B> {
    fn clone(&self) -> Self {
        Self {
            machine: self.machine,
            vcpu: self.vcpu,
            backend: self.backend.clone(),
            tid: self.tid.clone(),
            halted: self.halted.clone(),
            condvar: self.condvar.clone(),
            interrupt_request_count: self.interrupt_request_count.clone(),
            dump_requested: self.dump_requested.clone(),
        }
    }
}

unsafe impl<B: HypervisorBackend> Send for VcpuInjector<B> {}
unsafe impl<B: HypervisorBackend> Sync for VcpuInjector<B> {}

impl<B: HypervisorBackend> VcpuInjector<B> {
    pub fn inject_interrupt(&mut self, vector: u8) -> Result<()> {
        // Increment interrupt request count with Release ordering so device state writes
        // are visible to the VCPU thread observing the count with Acquire ordering.
        self.interrupt_request_count.fetch_add(1, Ordering::Release);

        // Wake up if halted
        if let Ok(mut halted) = self.halted.lock() {
            *halted = false;
            self.condvar.notify_all();
        }

        unsafe {
            if self
                .backend
                .vcpu_inject(&mut *self.machine, &mut *self.vcpu, vector)
                != 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        Ok(())
    }

    /// Kick the VCPU out of Halt state and execution.
    pub fn kick(&self) -> Result<()> {
        // Increment interrupt request count with Release ordering to pair with Acquire in runner.
        self.interrupt_request_count.fetch_add(1, Ordering::Release);

        // Wake up immediately if halted in userspace `condvar.wait_timeout()`.
        let was_halted = if let Ok(mut halted) = self.halted.lock() {
            let was = *halted;
            *halted = false;
            if was {
                self.condvar.notify_all();
            }
            was
        } else {
            false
        };

        // Only send SIGUSR1 when the vCPU was NOT parked on the halt condvar (i.e. it may be
        // executing inside `nvmm_vcpu_run()`). Skipping SIGUSR1 on condvar wakeups avoids a
        // redundant kernel signal and spurious `EINTR` (`VmExit::Interrupted`) immediately upon
        // re-entering `nvmm_vcpu_run()`.
        if !was_halted
            && let Ok(tid_guard) = self.tid.lock()
        {
            let tid = *tid_guard;
            if tid != 0 {
                let current_tid = unsafe { usize::try_from(libc::pthread_self()).unwrap_or(0) };
                if current_tid != tid {
                    unsafe {
                        libc::pthread_kill(tid as libc::pthread_t, libc::SIGUSR1);
                    }
                }
            }
        }

        Ok(())
    }

    /// Request a debug state dump to run safely on the vCPU thread at the next VM-exit
    /// (avoids concurrent comm-page reads while `nvmm_vcpu_run()` is active).
    pub fn request_debug_dump(&self) {
        self.dump_requested.store(true, Ordering::Release);
        let _ = self.kick();
    }

    /// Consume any pending debug dump request (called on the vCPU thread).
    #[must_use]
    pub fn take_debug_dump_request(&self) -> bool {
        self.dump_requested.swap(false, Ordering::AcqRel)
    }

    /// Stop the VCPU (signal only).
    pub fn stop(&self) -> Result<()> {
        debug!("VMM: Stopping VCPU");
        if let Ok(tid_guard) = self.tid.lock() {
            let tid = *tid_guard;
            if tid != 0 {
                let current_tid = unsafe { usize::try_from(libc::pthread_self()).unwrap_or(0) };
                if current_tid != tid {
                    unsafe {
                        libc::pthread_kill(tid as libc::pthread_t, libc::SIGUSR1);
                    }
                }
            }
        }
        Ok(())
    }

    /// Check if Interrupts are enabled (RFLAGS.IF = 1).
    pub fn interrupts_enabled(&self) -> Result<bool> {
        let state = self.get_state(NVMM_X64_STATE_GPRS)?;
        Ok((state.gprs[regs::GPR_RFLAGS] & (1 << 9)) != 0)
    }

    /// Dump the VCPU state (to log/syslog).
    pub fn dump(&self) -> Result<()> {
        unsafe {
            self.backend.vcpu_dump(&mut *self.machine, &mut *self.vcpu);
        }
        Ok(())
    }

    /// Retrieve CPU State (Thread-safe).
    pub fn get_state(&self, flags: u64) -> Result<NvmmX64State> {
        unsafe {
            self.backend
                .get_vcpu_state(&mut *self.machine, &mut *self.vcpu, flags)
        }
    }

    pub fn set_state(&self, state: &NvmmX64State, flags: u64) -> Result<()> {
        unsafe {
            self.backend
                .set_vcpu_state(&mut *self.machine, &mut *self.vcpu, state, flags)
        }
    }

    pub fn request_interrupt_window(&self) -> Result<()> {
        unsafe {
            self.backend
                .request_interrupt_window(&mut *self.machine, &mut *self.vcpu)
        }
    }

    /// Dump debug state with stack trace
    pub fn dump_debug_state<M: GuestMemory>(
        &self,
        mem: &M,
        kernel_path: Option<&std::path::Path>,
    ) -> Result<()> {
        let state = self.get_state(NVMM_X64_STATE_ALL)?;

        let rip = state.gprs[regs::GPR_RIP];
        let rbp = state.gprs[regs::GPR_RBP];
        let rsp = state.gprs[regs::GPR_RSP];
        let cr3 = state.crs[2];

        let rflags = state.gprs[regs::GPR_RFLAGS];
        let if_set = (rflags & (1 << 9)) != 0;

        debug!("RIP: {rip:016x}");
        debug!("RBP: {rbp:016x}");
        debug!("CR3: {cr3:016x}");
        debug!("RFLAGS: {rflags:016x} (IF={if_set})");

        // Walk Stack
        let mut stack_ips = Vec::new();
        stack_ips.push(rip);

        let mut current_rbp_gva = rbp;
        // Helps finding RAs when RBP chain is broken (e.g. optimized spinlocks)
        debug!("Raw Stack Dump (RSP: {rsp:#x}, CR3: {cr3:#x}):");
        let mut dump = String::new();
        for i in 0..32 {
            let addr_gva = rsp.wrapping_add(i * 8);
            if let Some(addr_gpa) = translate_gva(mem, cr3, addr_gva) {
                if let Ok(val) = mem.read_obj::<u64>(GuestAddress(addr_gpa)) {
                    if i % 4 == 0 {
                        let _ = write!(dump, "\n{addr_gva:#018x}: ");
                    }
                    let _ = write!(dump, "{val:#018x} ");
                } else {
                    dump.push_str("?????????????????? ");
                }
            } else {
                dump.push_str("UNMAPPED           ");
            }
        }
        debug!("{dump}");

        for _ in 0..20 {
            if current_rbp_gva == 0 || current_rbp_gva & 1 != 0 {
                break;
            }

            let Some(current_rbp_gpa) = translate_gva(mem, cr3, current_rbp_gva) else {
                break;
            };

            let next_rbp: u64 = match mem.read_obj(GuestAddress(current_rbp_gpa)) {
                Ok(val) => val,
                Err(_) => break,
            };

            let Some(ret_addr_gva) = current_rbp_gva.checked_add(8) else {
                break;
            };
            let Some(ret_addr_gpa) = translate_gva(mem, cr3, ret_addr_gva) else {
                break;
            };

            let ret_addr: u64 = match mem.read_obj(GuestAddress(ret_addr_gpa)) {
                Ok(val) => val,
                Err(_) => break,
            };

            if ret_addr == 0 {
                break;
            }

            stack_ips.push(ret_addr);
            current_rbp_gva = next_rbp;
        }

        if !stack_ips.is_empty() {
            // Only try addr2line if we have a kernel path
            if let Some(path) = kernel_path {
                debug!("Stack Trace:");
                // Resolve addr2line strictly from trusted fixed system paths (never PATH).
                let addr2line_bin = ["/boot/system/bin/addr2line", "/usr/bin/addr2line"]
                    .into_iter()
                    .find(|p| std::path::Path::new(p).is_file());
                if let Some(bin) = addr2line_bin {
                    let mut cmd = std::process::Command::new(bin);
                    cmd.arg("-e").arg(path).arg("-f");

                    for ip in &stack_ips {
                        cmd.arg(format!("{ip:x}"));
                    }

                    match cmd.output() {
                        Ok(output) => {
                            let stdout = String::from_utf8_lossy(&output.stdout);
                            let lines: Vec<&str> = stdout.lines().collect();
                            for (i, ip) in stack_ips.iter().enumerate() {
                                let func = lines.get(i * 2).unwrap_or(&"??");
                                let file = lines.get(i * 2 + 1).unwrap_or(&"??");
                                debug!("#{i:<2} {ip:#018x} in {func} at {file}");
                            }
                        }
                        Err(e) => {
                            debug!("Failed to run {bin}: {e}");
                        }
                    }
                } else {
                    for (i, ip) in stack_ips.iter().enumerate() {
                        debug!("#{i:<2} {ip:#018x}");
                    }
                }
            } else {
                debug!("Stack Trace (IPs only):");
                for (i, ip) in stack_ips.iter().enumerate() {
                    debug!("#{i:<2} {ip:#018x}");
                }
            }
        }

        let _ = self.dump(); // Also dump to kernel log
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;

    #[test]
    fn test_vcpu_run_mock() {
        let backend = Arc::new(MockBackend::new());
        // Set return value for vcpu_run
        // MockBackend vcpu_run returns result of behavior if queue set.
        // It passes &mut NvmmX64Exit.
        // We need to set up behavior to modify exit struct if valid?
        // But logic in backend.rs handles parsing.

        // Actually MockBackend behavior logic I implemented returns `i32`.
        // And `vcpu_run` in backend calls behavior, checks result.
        // If behavior returns 0, `vcpu_run` returns `Unknown(0)`.
        // If behavior returns non-zero, `vcpu_run` returns `Interrupted` (simplified).

        // I want to test clean exit.
        // backend logic: if exit_ptr !null, exit = *exit_ptr. Match reason.
        // Mock behavior has access to exit struct.
        // So behavior should WRITE to exit struct.

        backend.queue_run_behavior(|exit| {
            // Simulate IO exit
            exit.reason = crate::system::nvmm::sys::NVMM_EXIT_IO;
            exit.u.io.port = 0x80;
            exit.u.io.in_ = false;
            exit.u.io.operand_size = 1;
            exit.u.io.npc = 0x1234;
            0
        });

        // Machine and Vcpu creation needing mocked handles.
        // Machine<MockBackend>

        let test_machine = Machine::new(
            crate::system::backend::NvmmMachineHandle(Box::new(unsafe { std::mem::zeroed() })),
            backend.clone(),
        );

        // Create Vcpu
        let mut vcpu = test_machine.create_vcpu(0).expect("Failed to create vcpu");

        // Manually setup pointers for MockBackend expectations
        let mut exit_struct =
            Box::new(unsafe { std::mem::zeroed::<crate::system::nvmm::sys::NvmmX64Exit>() });
        // Need to set the pointer in the handle.
        // B::VcpuHandle is NvmmVcpuHandle(Box<NvmmVcpu>)
        // NvmmVcpu has fields exit: *mut NvmmX64Exit, etc.
        vcpu.raw.0.exit = &mut *exit_struct;

        let vm_exit = vcpu.run().expect("Vcpu run failed");

        match vm_exit {
            VmExit::Io { port, is_in, .. } => {
                assert_eq!(port, 0x80);
                assert!(!is_in);
            }
            _ => panic!("Expected Io exit, got {:?}", vm_exit),
        }
    }
}
