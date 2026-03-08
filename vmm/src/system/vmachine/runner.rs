use crate::system::backend::HypervisorBackend;
use crate::system::nvmm::sys::NVMM_X64_STATE_ALL;
use crate::system::vmachine::regs;
use crate::system::vmachine::vcpu::{Vcpu, VcpuInjector};
use crate::types::{VmAction, VmExit};
use anyhow::{Result, anyhow};
use iced_x86::{Decoder, DecoderOptions};
use log::{error, info};
use std::sync::{Arc, Mutex};
use vm_device::device_manager::{MmioManager, PioManager};

pub type IoHandler<'b> = dyn FnMut(u16, bool, &[u8], u8, u64) -> Result<VmAction> + 'b;
pub type MemoryHandler<'b> = dyn FnMut(u64, bool, u8, [u8; 15], u64) -> Result<VmAction> + 'b;
pub type ShutdownHandler<'b> = dyn FnMut() -> Result<VmAction> + 'b;
pub type MsrHandler<'b> = dyn FnMut(u32, bool, u64, u64) -> Result<VmAction> + 'b;
pub type UnknownHandler<'b> = dyn FnMut(u64) -> Result<VmAction> + 'b;
pub type MonitorHandler<'b> = dyn FnMut(u64) -> Result<VmAction> + 'b;
pub type MwaitHandler<'b> = dyn FnMut(u64) -> Result<VmAction> + 'b;
pub type InterruptWindowHandler<'b> = dyn FnMut() -> Result<VmAction> + 'b;
pub type PreRunHandler<'b, B> = dyn FnMut(VcpuInjector<B>) -> Result<()> + 'b;
pub type StatsHandler<'b> = dyn FnMut(VmStatsEvent) + 'b;

#[derive(Debug, Clone)]
pub enum VmStatsEvent {
    Exit(String),
    Halted(bool),
}

pub struct VcpuRunner<'a, 'b, B: HypervisorBackend> {
    pub vcpu: &'b mut Vcpu<'a, B>,
    io_handler: Box<IoHandler<'b>>,
    memory_handler: Box<MemoryHandler<'b>>,
    shutdown_handler: Box<ShutdownHandler<'b>>,
    msr_handler: Box<MsrHandler<'b>>,
    unknown_handler: Box<UnknownHandler<'b>>,
    monitor_handler: Box<MonitorHandler<'b>>,
    mwait_handler: Box<MwaitHandler<'b>>,
    interrupt_window_handler: Box<InterruptWindowHandler<'b>>,
    pre_run_handler: Box<PreRunHandler<'b, B>>,
    stats_handler: Box<StatsHandler<'b>>,
    last_unknown_rip: u64,
    unknown_exit_count: u64,
}

impl<'a, 'b, B: HypervisorBackend> VcpuRunner<'a, 'b, B> {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(vcpu: &'b mut Vcpu<'a, B>) -> Self {
        let device_mgr_io = vcpu.machine.device_mgr.clone();
        let device_mgr_mem = vcpu.machine.device_mgr.clone();
        Self {
            vcpu,
            io_handler: Self::create_io_handler(device_mgr_io),
            shutdown_handler: Self::create_shutdown_handler(),
            msr_handler: Self::create_msr_handler(),
            memory_handler: Self::create_memory_handler(device_mgr_mem),
            unknown_handler: Self::create_unknown_handler(),
            monitor_handler: Box::new(|_| Ok(VmAction::Continue)),
            mwait_handler: Box::new(|_| Ok(VmAction::Continue)),
            interrupt_window_handler: Box::new(|| Ok(VmAction::Continue)),
            pre_run_handler: Box::new(|_| Ok(())),
            stats_handler: Box::new(|_| {}),
            last_unknown_rip: 0,
            unknown_exit_count: 0,
        }
    }

    fn create_io_handler(
        device_mgr: Arc<Mutex<vm_device::device_manager::IoManager>>,
    ) -> Box<IoHandler<'b>> {
        Box::new(move |port, is_in, data, op_size, npc| {
            let device_mgr = device_mgr.clone();
            let data = data.to_vec();

            if is_in {
                // Read
                // Default to 0xFF (Unmapped)
                let mut read_data = vec![0xffu8; op_size as usize];

                // Attempt read, ignore errors
                let _ = device_mgr
                    .lock()
                    .map_err(|_| anyhow!("Failed to lock device manager"))?
                    .pio_read(vm_device::bus::PioAddress(port), &mut read_data);

                let mut val = 0u64;
                for (i, byte) in read_data.iter().enumerate() {
                    val |= u64::from(*byte) << (i * 8);
                }

                let mask = if op_size >= 8 {
                    0xffff_ffff_ffff_ffff
                } else {
                    (1u64 << (op_size * 8)) - 1
                };

                Ok(VmAction::WriteRegMasked {
                    reg: regs::GPR_RAX,
                    val,
                    mask,
                    next_rip: npc,
                })
            } else {
                // Write
                // Ignore errors (e.g. unmapped ports)
                let _ = device_mgr
                    .lock()
                    .map_err(|_| anyhow!("Failed to lock device manager"))?
                    .pio_write(vm_device::bus::PioAddress(port), &data);

                Ok(VmAction::SetRip(npc))
            }
        })
    }

    fn create_shutdown_handler() -> Box<ShutdownHandler<'b>> {
        Box::new(|| {
            info!("VM Shutdown");
            Ok(VmAction::Shutdown)
        })
    }

    fn create_msr_handler() -> Box<MsrHandler<'b>> {
        Box::new(|msr, is_write, _, npc| {
            info!("Unhandled MSR Exit: msr={msr:#x}, is_write={is_write}");
            Ok(VmAction::SetRip(npc))
        })
    }

    fn create_memory_handler(
        device_mgr: Arc<Mutex<vm_device::device_manager::IoManager>>,
    ) -> Box<MemoryHandler<'b>> {
        Box::new(move |gpa, is_write, inst_len, inst_bytes, value| {
            let device_mgr = device_mgr.clone();

            let inst_slice = &inst_bytes[..inst_len as usize];
            let mut decoder = Decoder::with_ip(64, inst_slice, 0, DecoderOptions::NONE);
            let instruction = decoder.iter().next();
            let size = instruction.map_or(4, |i| i.memory_size().size());
            let (reg, mask) = instruction
                .and_then(|i| {
                    if is_write {
                        None
                    } else {
                        // Determine size/mask
                        use iced_x86::Register;
                        let op0 = i.op0_register();
                        let gpr = regs::reg_to_gpr(op0);
                        let mask = match op0 {
                            // 8-bit
                            Register::AL
                            | Register::CL
                            | Register::DL
                            | Register::BL
                            | Register::SPL
                            | Register::BPL
                            | Register::SIL
                            | Register::DIL
                            | Register::R8L
                            | Register::R9L
                            | Register::R10L
                            | Register::R11L
                            | Register::R12L
                            | Register::R13L
                            | Register::R14L
                            | Register::R15L
                            | Register::AH
                            | Register::CH
                            | Register::DH
                            | Register::BH => 0xFFu64,
                            // 16-bit
                            Register::AX
                            | Register::CX
                            | Register::DX
                            | Register::BX
                            | Register::SP
                            | Register::BP
                            | Register::SI
                            | Register::DI
                            | Register::R8W
                            | Register::R9W
                            | Register::R10W
                            | Register::R11W
                            | Register::R12W
                            | Register::R13W
                            | Register::R14W
                            | Register::R15W => 0xFFFFu64,
                            // 32-bit (zero extend to 64) and 64-bit
                            _ => 0xFFFF_FFFF_FFFF_FFFF,
                        };
                        Some((gpr, mask))
                    }
                })
                .unwrap_or((regs::GPR_RAX, 0xFFFF_FFFF_FFFF_FFFF));

            // CRITICAL FIX: Use actual decoded length, not the 'fetched length' (buffer size) from NVMM.
            // NVMM often returns 15 (max size). If we advance 15 for a 3-byte valid instruction, we skip code.
            let advance = instruction.map_or(u64::from(inst_len), |i| i.len() as u64);

            log::debug!(
                "MMIO: gpa={gpa:#x}, is_write={is_write}, size={size}, reg={reg}, advance={advance} (NVMM said {inst_len})"
            );

            if is_write {
                // Write
                let val_bytes = value.to_le_bytes();
                device_mgr
                    .lock()
                    .map_err(|_| anyhow!("Failed to lock device manager"))?
                    .mmio_write(vm_device::bus::MmioAddress(gpa), &val_bytes[..size])
                    .map_err(|e| {
                        anyhow!("MMIO Write Error: gpa={gpa:#x}, val={value:#x}, error={e:?}")
                    })?;
                Ok(VmAction::AdvanceRip(advance))
            } else {
                // Read
                let mut data = [0u8; 8];
                device_mgr
                    .lock()
                    .map_err(|_| anyhow!("Failed to lock device manager"))?
                    .mmio_read(vm_device::bus::MmioAddress(gpa), &mut data[..size])
                    .map_err(|e| anyhow!("MMIO Read Error: gpa={gpa:#x}, error={e:?}"))?;
                let val = u64::from_le_bytes(data);

                Ok(VmAction::WriteRegAndContinue {
                    reg,
                    val,
                    mask,
                    advance_rip: advance,
                })
            }
        })
    }

    fn create_unknown_handler() -> Box<UnknownHandler<'b>> {
        Box::new(|reason| {
            error!("Unknown VM Exit Reason: {reason:#x}");
            Ok(VmAction::Shutdown)
        })
    }

    #[must_use]
    pub fn on_io<F>(mut self, handler: F) -> Self
    where
        F: FnMut(u16, bool, &[u8], u8, u64) -> Result<VmAction> + 'b,
    {
        self.io_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_memory<F>(mut self, handler: F) -> Self
    where
        F: FnMut(u64, bool, u8, [u8; 15], u64) -> Result<VmAction> + 'b,
    {
        self.memory_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_shutdown<F>(mut self, handler: F) -> Self
    where
        F: FnMut() -> Result<VmAction> + 'b,
    {
        self.shutdown_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_msr<F>(mut self, handler: F) -> Self
    where
        F: FnMut(u32, bool, u64, u64) -> Result<VmAction> + 'b,
    {
        self.msr_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_unknown<F>(mut self, handler: F) -> Self
    where
        F: FnMut(u64) -> Result<VmAction> + 'b,
    {
        self.unknown_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_pre_run<F>(mut self, handler: F) -> Self
    where
        F: FnMut(VcpuInjector<B>) -> Result<()> + 'b,
    {
        self.pre_run_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_stats<F>(mut self, handler: F) -> Self
    where
        F: FnMut(VmStatsEvent) + 'b,
    {
        self.stats_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_monitor<F>(mut self, handler: F) -> Self
    where
        F: FnMut(u64) -> Result<VmAction> + 'b,
    {
        self.monitor_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_mwait<F>(mut self, handler: F) -> Self
    where
        F: FnMut(u64) -> Result<VmAction> + 'b,
    {
        self.mwait_handler = Box::new(handler);
        self
    }

    #[must_use]
    pub fn on_interrupt_window<F>(mut self, handler: F) -> Self
    where
        F: FnMut() -> Result<VmAction> + 'b,
    {
        self.interrupt_window_handler = Box::new(handler);
        self
    }

    pub fn run(&mut self) -> Result<VmExit> {
        loop {
            if let Some(exit) = self.step()? {
                return Ok(exit);
            }
        }
    }

    pub fn step(&mut self) -> Result<Option<VmExit>> {
        use log::error;

        // Execute Pre-Run Hook (e.g., Interrupt Injection)
        (self.pre_run_handler)(self.vcpu.injector())?;

        let last_interrupt_count = self
            .vcpu
            .interrupt_request_count
            .load(std::sync::atomic::Ordering::Relaxed);

        let exit = self.vcpu.run()?;
        if let VmExit::Io { port: _port, .. } = exit {
            // TEMP: Log ALL IO, even serial, to catch the panic message byte-by-byte
            if true {
                let rflags = self
                    .vcpu
                    .get_state(crate::system::vmachine::regs::STATE_GPRS)
                    .unwrap()
                    .gprs[crate::system::vmachine::regs::GPR_RFLAGS];
                log::debug!(
                    "VCPU Exit: {exit:?} (RFLAGS={rflags:#x}, IF={})",
                    (rflags & 0x200) != 0
                );
            }
        } else {
            log::debug!("VCPU Exit: {exit:?}");
        }
        (self.stats_handler)(VmStatsEvent::Exit(format!("{exit:?}")));

        let action = match exit {
            VmExit::Io {
                port,
                is_in,
                ref data,
                op_size,
                npc,
            } => (self.io_handler)(port, is_in, data, op_size, npc)?,
            VmExit::Memory {
                gpa,
                is_write,
                inst_len,
                inst_bytes,
                value,
            } => (self.memory_handler)(gpa, is_write, inst_len, inst_bytes, value)?,
            VmExit::Shutdown => {
                let rip = self.vcpu.get_rip().unwrap_or(0);
                error!("VM Shutdown detected at RIP={rip:#x}");
                if let Ok(state) = self.vcpu.get_state(NVMM_X64_STATE_ALL) {
                    error!(
                        "Shutdown State: RIP={:#x} RSP={:#x} RFLAGS={:#x}",
                        state.gprs[regs::GPR_RIP],
                        state.gprs[regs::GPR_RSP],
                        state.gprs[regs::GPR_RFLAGS]
                    );
                    error!(
                        "Segs: CS={:?} DS={:?} ES={:?} SS={:?}",
                        state.segs[regs::SEG_CS],
                        state.segs[regs::SEG_DS],
                        state.segs[regs::SEG_ES],
                        state.segs[regs::SEG_SS]
                    );
                    error!(
                        "CRs: CR0={:#x} CR3={:#x} CR4={:#x} EFER={:#x}",
                        state.crs[regs::CR0],
                        state.crs[regs::CR3],
                        state.crs[regs::CR4],
                        state.msrs[regs::MSR_EFER]
                    );
                }
                (self.shutdown_handler)()?
            }
            VmExit::RdMsr { msr, npc } => (self.msr_handler)(msr, false, 0, npc)?,
            VmExit::WrMsr { msr, val, npc } => (self.msr_handler)(msr, true, val, npc)?,
            VmExit::Monitor { npc } => (self.monitor_handler)(npc)?,
            VmExit::Mwait { npc } => (self.mwait_handler)(npc)?,
            VmExit::InterruptWindow => (self.interrupt_window_handler)()?,
            VmExit::Halted => {
                let mut halted = self.vcpu.halted.lock().unwrap();

                // Check if an interrupt was requested while we were running
                let current_interrupt_count = self
                    .vcpu
                    .interrupt_request_count
                    .load(std::sync::atomic::Ordering::Relaxed);

                #[allow(clippy::if_not_else)]
                if current_interrupt_count != last_interrupt_count {
                    *halted = false;
                    log::debug!(
                        "VCPU: Interrupt pending (Count {last_interrupt_count} -> {current_interrupt_count}), skipping halt"
                    );
                    VmAction::Continue
                } else {
                    *halted = true;
                    log::debug!("VCPU: Entering Wait Loop (Count {current_interrupt_count})");
                    (self.stats_handler)(VmStatsEvent::Halted(true));
                    while *halted {
                        let res = self
                            .vcpu
                            .condvar
                            .wait_timeout(halted, std::time::Duration::from_micros(500))
                            .unwrap();
                        halted = res.0;
                        if res.1.timed_out() {
                            *halted = false;
                            break;
                        }
                    }
                    (self.stats_handler)(VmStatsEvent::Halted(false));
                    log::debug!("VCPU: Woke from Wait Loop");
                    VmAction::Continue
                }
            }
            VmExit::Interrupted => VmAction::Return(VmExit::Interrupted),
            VmExit::Unknown(0) => {
                // NVMM on Haiku might return NONE(0) for unhandled instructions like MSRs.
                // We attempt to decode the instruction and skip it if it's a known safe-to-ignore instruction (like some MSR ops).
                self.handle_unknown_exit(0)?
            }
            VmExit::Unknown(reason) => self.handle_unknown_exit(reason)?,
        };

        match action {
            VmAction::Continue => Ok(None),
            VmAction::Shutdown => Ok(Some(VmExit::Shutdown)),
            VmAction::Return(exit) => Ok(Some(exit)),
            VmAction::AdvanceRip(len) => {
                self.vcpu.advance_rip(len)?;
                Ok(None)
            }
            VmAction::SetRip(rip) => {
                let mut state = self.vcpu.get_state(NVMM_X64_STATE_ALL)?;
                state.gprs[regs::GPR_RIP] = rip;
                self.vcpu.set_state(&state, NVMM_X64_STATE_ALL)?;
                Ok(None)
            }
            VmAction::WriteRegAndContinue {
                reg,
                val,
                mask,
                advance_rip,
            } => {
                let mut state = self.vcpu.get_state(regs::STATE_GPRS)?;
                let old_val = state.gprs[reg];
                state.gprs[reg] = (old_val & !mask) | (val & mask);
                let old_rip = state.gprs[regs::GPR_RIP];
                state.gprs[regs::GPR_RIP] = old_rip.wrapping_add(advance_rip);
                log::debug!(
                    "WriteRegAndContinue: Reg[{reg}] {old_val:#x}->{:#x}, RIP {old_rip:#x}->{:#x}",
                    state.gprs[reg],
                    state.gprs[regs::GPR_RIP]
                );
                self.vcpu.set_state(&state, regs::STATE_GPRS)?;
                Ok(None)
            }
            VmAction::WriteRegMasked {
                reg,
                val,
                mask,
                next_rip,
            } => {
                let mut state = self.vcpu.get_state(regs::STATE_GPRS)?;
                let old_val = state.gprs[reg];
                state.gprs[reg] = (old_val & !mask) | (val & mask);
                state.gprs[regs::GPR_RIP] = next_rip;
                self.vcpu.set_state(&state, regs::STATE_GPRS)?;
                Ok(None)
            }
            VmAction::WaitForInterrupt { inst_len } => {
                {
                    let mut halted = self.vcpu.halted.lock().unwrap();

                    let last_interrupt_count = self
                        .vcpu
                        .interrupt_request_count
                        .load(std::sync::atomic::Ordering::Relaxed);

                    let current_interrupt_count = self
                        .vcpu
                        .interrupt_request_count
                        .load(std::sync::atomic::Ordering::Relaxed);

                    #[allow(clippy::if_not_else)]
                    if current_interrupt_count != last_interrupt_count {
                        *halted = false;
                        log::debug!("VCPU: MWAIT - Interrupt pending, skipping wait.");
                    } else {
                        *halted = true;
                        // log::debug!("VCPU: MWAIT - Entering Wait Loop");
                        (self.stats_handler)(VmStatsEvent::Halted(true));
                        while *halted {
                            let res = self
                                .vcpu
                                .condvar
                                .wait_timeout(halted, std::time::Duration::from_micros(500))
                                .unwrap();
                            halted = res.0;
                            if res.1.timed_out() {
                                *halted = false;
                                break;
                            }
                        }
                        (self.stats_handler)(VmStatsEvent::Halted(false));
                        // log::debug!("VCPU: MWAIT - Woke from Wait Loop");
                    }
                } // MutexGuard dropped here

                // Always advance RIP after MWAIT (instruction retires)
                self.vcpu.advance_rip(inst_len)?;
                Ok(None)
            }
            VmAction::InjectInterrupt(vectors) => {
                let mut injector = self.vcpu.injector();
                for vector in vectors {
                    if let Err(e) = injector.inject_interrupt(vector) {
                        error!("InjectInterrupt: Failed to inject vector {vector}: {e}");
                    } else {
                        log::debug!("VMM: InjectInterrupt - injected vector {vector}");
                    }
                }
                Ok(None)
            }
        }
    }

    fn handle_unknown_exit(&mut self, reason: u64) -> Result<VmAction> {
        let rip = self.vcpu.get_rip().unwrap_or(0);

        // Loop Detection Logic
        if rip == self.last_unknown_rip {
            self.unknown_exit_count += 1;
        } else {
            self.last_unknown_rip = rip;
            self.unknown_exit_count = 1;
        }

        if self.unknown_exit_count > 1 && self.unknown_exit_count % 1000 == 0 {
            log::warn!(
                "Unknown Exit Loop detected at {rip:#x} count={} reason={reason:#x}",
                self.unknown_exit_count
            );
        }

        if let Ok(state) = self.vcpu.get_state(NVMM_X64_STATE_ALL) {
            // Only log VERBOSELY on first few occurrences
            if self.unknown_exit_count <= 1 {
                log::debug!(
                    "Unknown({reason:#x}) State: RIP={:#x} RSP={:#x} RFLAGS={:#x}",
                    state.gprs[regs::GPR_RIP],
                    state.gprs[regs::GPR_RSP],
                    state.gprs[regs::GPR_RFLAGS]
                );
            }
        }
        (self.unknown_handler)(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::Machine;
    use crate::system::backend::MockBackend;
    use crate::system::nvmm::sys::{
        NVMM_EXIT_IO, NVMM_EXIT_MEMORY, NVMM_EXIT_SHUTDOWN, NvmmX64Event, NvmmX64Exit,
        NvmmX64ExitIo, NvmmX64ExitMemory, NvmmX64State,
    };
    use std::sync::Arc;

    #[test]
    fn test_runner_io() {
        // Setup Backend
        let backend = Arc::new(MockBackend::new());

        // Queue Run Behaviors
        // 1. IO Exit (OUT 0x80)
        backend.queue_run_behavior(|exit| {
            exit.reason = NVMM_EXIT_IO;
            exit.u.io = NvmmX64ExitIo {
                in_: false,
                port: 0x80,
                seg: 0,
                address_size: 0,
                operand_size: 1,
                rep: false,
                str_: false,
                npc: 0x1005,
            };
            0
        });
        // 2. Shutdown Exit to break loop
        backend.queue_run_behavior(|exit| {
            exit.reason = NVMM_EXIT_SHUTDOWN;
            0
        });

        // Setup Machine & VCPU
        let mut test_machine = Machine {
            raw: crate::system::backend::NvmmMachineHandle(Box::new(unsafe { std::mem::zeroed() })),
            device_mgr: Arc::new(std::sync::Mutex::new(
                vm_device::device_manager::IoManager::new(),
            )),
            backend: backend.clone(),
        };

        let mut vcpu = Vcpu {
            _id: 0,
            machine: &mut test_machine,
            raw: crate::system::backend::NvmmVcpuHandle(Box::new(unsafe { std::mem::zeroed() })),
            tid: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            halted: Arc::new(std::sync::Mutex::new(false)),
            condvar: Arc::new(std::sync::Condvar::new()),
            interrupt_request_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        // Point exit struct to a local variable (since run() checks it)
        let mut exit_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64Exit>() });
        let mut event_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64Event>() });
        let mut state_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64State>() });

        vcpu.raw.0.exit = &mut *exit_struct;
        vcpu.raw.0.event = &mut *event_struct;
        vcpu.raw.0.state = &mut *state_struct;

        // Setup IO Handler Checker
        let io_called = Arc::new(std::sync::Mutex::new(false));
        let io_called_clone = io_called.clone();

        let mut runner = VcpuRunner::new(&mut vcpu)
            .on_io(move |port, is_in, _, _, _| {
                let io_called = io_called_clone.clone();
                assert_eq!(port, 0x80);
                assert!(!is_in);
                *io_called.lock().unwrap() = true;
                Ok(VmAction::Continue)
            })
            .on_shutdown(|| Ok(VmAction::Shutdown));

        // Run
        runner.run().unwrap();

        assert!(*io_called.lock().unwrap());
    }

    #[test]
    fn test_runner_mmio() {
        let backend = Arc::new(MockBackend::new());

        // Queue Run Behaviors
        // 1. MMIO Exit (Write 0x1000)
        backend.queue_run_behavior(|exit| {
            exit.reason = NVMM_EXIT_MEMORY;
            exit.u.mem = NvmmX64ExitMemory {
                prot: 2, // Write
                gpa: 0x1000,
                inst_len: 2,
                inst_bytes: [0x88, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // Minimal fake instruction
            };
            0
        });
        // 2. Shutdown
        backend.queue_run_behavior(|exit| {
            exit.reason = NVMM_EXIT_SHUTDOWN;
            0
        });

        let mut test_machine = Machine {
            raw: crate::system::backend::NvmmMachineHandle(Box::new(unsafe { std::mem::zeroed() })),
            device_mgr: Arc::new(std::sync::Mutex::new(
                vm_device::device_manager::IoManager::new(),
            )),
            backend: backend.clone(),
        };

        let mut vcpu = Vcpu {
            _id: 0,
            machine: &mut test_machine,
            raw: crate::system::backend::NvmmVcpuHandle(Box::new(unsafe { std::mem::zeroed() })),
            tid: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            halted: Arc::new(std::sync::Mutex::new(false)),
            condvar: Arc::new(std::sync::Condvar::new()),
            interrupt_request_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let mut exit_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64Exit>() });
        let mut event_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64Event>() });
        let mut state_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64State>() });

        vcpu.raw.0.exit = &mut *exit_struct;
        vcpu.raw.0.event = &mut *event_struct;
        vcpu.raw.0.state = &mut *state_struct;

        let mmio_called = Arc::new(std::sync::Mutex::new(false));
        let mmio_called_clone = mmio_called.clone();

        let mut runner = VcpuRunner::new(&mut vcpu)
            .on_memory(move |gpa, is_write, _, _, _| {
                let mmio_called = mmio_called_clone.clone();
                assert_eq!(gpa, 0x1000);
                assert!(is_write);
                *mmio_called.lock().unwrap() = true;
                Ok(VmAction::Continue)
            })
            .on_shutdown(|| Ok(VmAction::Shutdown));

        runner.run().unwrap();

        assert!(*mmio_called.lock().unwrap());
    }

    #[test]
    fn test_runner_shutdown() {
        let backend = Arc::new(MockBackend::new());

        // Queue Shutdown immediately
        backend.queue_run_behavior(|exit| {
            exit.reason = NVMM_EXIT_SHUTDOWN;
            0
        });

        let mut test_machine = Machine {
            raw: crate::system::backend::NvmmMachineHandle(Box::new(unsafe { std::mem::zeroed() })),
            device_mgr: Arc::new(std::sync::Mutex::new(
                vm_device::device_manager::IoManager::new(),
            )),
            backend: backend.clone(),
        };

        let mut vcpu = Vcpu {
            _id: 0,
            machine: &mut test_machine,
            raw: crate::system::backend::NvmmVcpuHandle(Box::new(unsafe { std::mem::zeroed() })),
            tid: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            halted: Arc::new(std::sync::Mutex::new(false)),
            condvar: Arc::new(std::sync::Condvar::new()),
            interrupt_request_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let mut exit_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64Exit>() });
        let mut event_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64Event>() });
        let mut state_struct = Box::new(unsafe { std::mem::zeroed::<NvmmX64State>() });

        vcpu.raw.0.exit = &mut *exit_struct;
        vcpu.raw.0.event = &mut *event_struct;
        vcpu.raw.0.state = &mut *state_struct;

        let shutdown_called = Arc::new(std::sync::Mutex::new(false));
        let shutdown_called_clone = shutdown_called.clone();

        let mut runner = VcpuRunner::new(&mut vcpu).on_shutdown(move || {
            let shutdown_called = shutdown_called_clone.clone();
            *shutdown_called.lock().unwrap() = true;
            Ok(VmAction::Shutdown)
        });

        runner.run().unwrap();
        assert!(*shutdown_called.lock().unwrap());
    }
}
