use crate::system::backend::HypervisorBackend;
use crate::system::nvmm::sys::{NVMM_X64_STATE_CRS, NVMM_X64_STATE_GPRS, NVMM_X64_STATE_SEGS};
use crate::system::vmachine::regs;
use crate::system::vmachine::runner::VcpuRunner;
use crate::types::VmExit;
use crate::utils::translate_gva;
use gdbstub::common::Signal;
use gdbstub::target;
use gdbstub::target::TargetError;
use gdbstub::target::ext::base::BaseOps;
use gdbstub::target::ext::base::singlethread::{
    SingleThreadBase, SingleThreadResume, SingleThreadSingleStep,
};
use gdbstub::target::{Target, TargetResult};
use gdbstub_arch::x86::reg::X86_64CoreRegs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use vm_memory::{Bytes, GuestMemory}; // Bytes unused // Ordering unused

pub struct VmmGdbTarget<'a, 'b, 'c, B: HypervisorBackend, M: GuestMemory> {
    pub runner: &'c mut VcpuRunner<'a, 'b, B>,
    pub guest_mem: &'c M,
    pub gdb_interrupt: Arc<AtomicBool>,
}

impl<B: HypervisorBackend, M: GuestMemory> Target for VmmGdbTarget<'_, '_, '_, B, M> {
    type Arch = gdbstub_arch::x86::X86_64_SSE;
    type Error = anyhow::Error;

    fn base_ops(&mut self) -> BaseOps<'_, Self::Arch, Self::Error> {
        BaseOps::SingleThread(self)
    }

    fn guard_rail_implicit_sw_breakpoints(&self) -> bool {
        true
    }
}
impl<B: HypervisorBackend, M: GuestMemory> SingleThreadResume for VmmGdbTarget<'_, '_, '_, B, M> {
    fn resume(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        loop {
            // Check Interrupt Flag
            if self.gdb_interrupt.load(Ordering::SeqCst) {
                self.gdb_interrupt.store(false, Ordering::SeqCst);
                return Ok(());
            }

            let exit_result = self
                .runner
                .step()
                .map_err(|e| anyhow::anyhow!("VCPU Step Failed {e}"))?;

            if let Some(exit) = exit_result {
                match exit {
                    VmExit::Shutdown => return Ok(()),
                    VmExit::Interrupted => {}
                    VmExit::Unknown(0) => {
                        log::warn!(
                            "Received VmExit::Unknown(0). This may be a spurious exit or an unhandled instruction. Continuing."
                        );
                    }
                    exit => return Err(anyhow::anyhow!("Unknown VMM exit: {exit:?}")),
                }
            }
        }
    }

    fn support_single_step(
        &mut self,
    ) -> Option<target::ext::base::singlethread::SingleThreadSingleStepOps<'_, Self>> {
        Some(self)
    }
}

impl<B: HypervisorBackend, M: GuestMemory> SingleThreadSingleStep
    for VmmGdbTarget<'_, '_, '_, B, M>
{
    fn step(&mut self, _signal: Option<Signal>) -> Result<(), Self::Error> {
        // Single Step logic
        // 1. Set TF
        let mut state = self.runner.vcpu.get_state(NVMM_X64_STATE_GPRS)?;
        state.gprs[regs::GPR_RFLAGS] |= 1 << 8; // Set TF
        self.runner.vcpu.set_state(&state, NVMM_X64_STATE_GPRS)?;

        // 2. Step
        let exit_result = self.runner.step()?;

        // 3. Clear TF
        let mut state = self.runner.vcpu.get_state(NVMM_X64_STATE_GPRS)?;
        state.gprs[regs::GPR_RFLAGS] &= !(1 << 8); // Clear TF
        self.runner.vcpu.set_state(&state, NVMM_X64_STATE_GPRS)?;

        // 4. Return result
        if let Some(exit) = exit_result {
            match exit {
                VmExit::Shutdown => return Ok(()),
                _ => return Err(anyhow::anyhow!("Unknown VMM exit")),
            }
        }

        Ok(())
    }
}

impl<B: HypervisorBackend, M: GuestMemory> SingleThreadBase for VmmGdbTarget<'_, '_, '_, B, M> {
    fn read_registers(&mut self, regs: &mut X86_64CoreRegs) -> TargetResult<(), Self> {
        let state = self
            .runner
            .vcpu
            .get_state(NVMM_X64_STATE_GPRS | NVMM_X64_STATE_SEGS)
            .map_err(TargetError::Fatal)?;

        regs.regs = [
            state.gprs[regs::GPR_RAX],
            state.gprs[regs::GPR_RBX],
            state.gprs[regs::GPR_RCX],
            state.gprs[regs::GPR_RDX],
            state.gprs[regs::GPR_RSI],
            state.gprs[regs::GPR_RDI],
            state.gprs[regs::GPR_RBP],
            state.gprs[regs::GPR_RSP],
            state.gprs[regs::GPR_R8],
            state.gprs[regs::GPR_R9],
            state.gprs[regs::GPR_R10],
            state.gprs[regs::GPR_R11],
            state.gprs[regs::GPR_R12],
            state.gprs[regs::GPR_R13],
            state.gprs[regs::GPR_R14],
            state.gprs[regs::GPR_R15],
        ];
        regs.rip = state.gprs[regs::GPR_RIP];
        regs.eflags = state.gprs[regs::GPR_RFLAGS] as u32;

        regs.segments = gdbstub_arch::x86::reg::X86SegmentRegs {
            cs: u32::from(state.segs[regs::SEG_CS].selector),
            ss: u32::from(state.segs[regs::SEG_SS].selector),
            ds: u32::from(state.segs[regs::SEG_DS].selector),
            es: u32::from(state.segs[regs::SEG_ES].selector),
            fs: u32::from(state.segs[regs::SEG_FS].selector),
            gs: u32::from(state.segs[regs::SEG_GS].selector),
        };

        Ok(())
    }

    fn write_registers(&mut self, regs: &X86_64CoreRegs) -> TargetResult<(), Self> {
        let mut state = self
            .runner
            .vcpu
            .get_state(NVMM_X64_STATE_GPRS)
            .map_err(TargetError::Fatal)?;

        state.gprs[regs::GPR_RAX] = regs.regs[0];
        state.gprs[regs::GPR_RBX] = regs.regs[1];
        state.gprs[regs::GPR_RCX] = regs.regs[2];
        state.gprs[regs::GPR_RDX] = regs.regs[3];
        state.gprs[regs::GPR_RSI] = regs.regs[4];
        state.gprs[regs::GPR_RDI] = regs.regs[5];
        state.gprs[regs::GPR_RBP] = regs.regs[6];
        state.gprs[regs::GPR_RSP] = regs.regs[7];
        state.gprs[regs::GPR_R8] = regs.regs[8];
        state.gprs[regs::GPR_R9] = regs.regs[9];
        state.gprs[regs::GPR_R10] = regs.regs[10];
        state.gprs[regs::GPR_R11] = regs.regs[11];
        state.gprs[regs::GPR_R12] = regs.regs[12];
        state.gprs[regs::GPR_R13] = regs.regs[13];
        state.gprs[regs::GPR_R14] = regs.regs[14];
        state.gprs[regs::GPR_R15] = regs.regs[15];

        state.gprs[regs::GPR_RIP] = regs.rip;
        state.gprs[regs::GPR_RFLAGS] =
            (state.gprs[regs::GPR_RFLAGS] & !0xFFFFFFFF) | u64::from(regs.eflags);

        self.runner
            .vcpu
            .set_state(&state, NVMM_X64_STATE_GPRS)
            .map_err(TargetError::Fatal)?;
        Ok(())
    }

    fn read_addrs(&mut self, start_addr: u64, data: &mut [u8]) -> TargetResult<usize, Self> {
        let state = self
            .runner
            .vcpu
            .get_state(NVMM_X64_STATE_CRS)
            .map_err(TargetError::Fatal)?;
        let paging_enabled = (state.crs[regs::CR0] & regs::CR0_PG) != 0;
        let cr3 = state.crs[regs::CR3];

        let mut offset = 0usize;
        while offset < data.len() {
            let cur_addr = start_addr.wrapping_add(offset as u64);
            let page_rem = (0x1000 - (cur_addr & 0xfff)) as usize;
            let chunk_len = std::cmp::min(data.len() - offset, page_rem);

            let gpa = if paging_enabled {
                let Some(gpa) = translate_gva(self.guest_mem, cr3, cur_addr) else {
                    return Err(TargetError::Errno(14)); // EFAULT
                };
                gpa
            } else {
                cur_addr
            };

            self.guest_mem
                .read_slice(
                    &mut data[offset..offset + chunk_len],
                    vm_memory::GuestAddress(gpa),
                )
                .map_err(|_| TargetError::Errno(14))?;
            offset += chunk_len;
        }
        Ok(data.len())
    }

    fn write_addrs(&mut self, start_addr: u64, data: &[u8]) -> TargetResult<(), Self> {
        let state = self
            .runner
            .vcpu
            .get_state(NVMM_X64_STATE_CRS)
            .map_err(TargetError::Fatal)?;
        let paging_enabled = (state.crs[regs::CR0] & regs::CR0_PG) != 0;
        let cr3 = state.crs[regs::CR3];

        let mut offset = 0usize;
        while offset < data.len() {
            let cur_addr = start_addr.wrapping_add(offset as u64);
            let page_rem = (0x1000 - (cur_addr & 0xfff)) as usize;
            let chunk_len = std::cmp::min(data.len() - offset, page_rem);

            let gpa = if paging_enabled {
                let Some(gpa) = translate_gva(self.guest_mem, cr3, cur_addr) else {
                    return Err(TargetError::Errno(14)); // EFAULT
                };
                gpa
            } else {
                cur_addr
            };

            self.guest_mem
                .write_slice(
                    &data[offset..offset + chunk_len],
                    vm_memory::GuestAddress(gpa),
                )
                .map_err(|_| TargetError::Errno(14))?;
            offset += chunk_len;
        }
        Ok(())
    }

    fn support_resume(
        &mut self,
    ) -> Option<target::ext::base::singlethread::SingleThreadResumeOps<'_, Self>> {
        Some(self)
    }
}
