use crate::system::backend::HypervisorBackend;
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
pub type PreRunHandler<'b, B> = dyn FnMut(VcpuInjector<B>) -> Result<()> + 'b;
pub type StatsHandler<'b> = dyn FnMut(VmStatsEvent) + 'b;

#[derive(Debug, Clone)]
pub enum VmStatsEvent {
    Exit(String),
    Halted(bool),
}

pub struct VcpuRunner<'a, 'b, B: HypervisorBackend> {
    vcpu: &'b mut Vcpu<'a, B>,
    io_handler: Box<IoHandler<'b>>,
    memory_handler: Box<MemoryHandler<'b>>,
    shutdown_handler: Box<ShutdownHandler<'b>>,
    msr_handler: Box<MsrHandler<'b>>,
    unknown_handler: Box<UnknownHandler<'b>>,
    pre_run_handler: Box<PreRunHandler<'b, B>>,
    stats_handler: Box<StatsHandler<'b>>,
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
            pre_run_handler: Box::new(|_| Ok(())),
            stats_handler: Box::new(|_| {}),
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
        Box::new(|msr, is_write, _, _| {
            info!("Unhandled MSR Exit: msr={msr:#x}, is_write={is_write}");
            Ok(VmAction::Continue)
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

            log::debug!(
                "MMIO: gpa={gpa:#x}, is_write={is_write}, size={size}, reg={reg}, inst={instruction:?}"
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
                Ok(VmAction::AdvanceRip(u64::from(inst_len)))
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
                    advance_rip: u64::from(inst_len),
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

    pub fn run(mut self) -> Result<()> {
        use log::error;
        loop {
            // Execute Pre-Run Hook (e.g., Interrupt Injection)
            (self.pre_run_handler)(self.vcpu.injector())?;

            let last_interrupt_count = self
                .vcpu
                .interrupt_request_count
                .load(std::sync::atomic::Ordering::Relaxed);

            let exit = self.vcpu.run()?;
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
                    (self.shutdown_handler)()?
                }
                VmExit::RdMsr { msr, npc } => (self.msr_handler)(msr, false, 0, npc)?,
                VmExit::WrMsr { msr, val, npc } => (self.msr_handler)(msr, true, val, npc)?,
                VmExit::Halted => {
                    let mut halted = self.vcpu.halted.lock().unwrap();

                    // Check if an interrupt was requested while we were running
                    // We check this INSIDE the lock to avoid checking, then having an interrupt
                    // happen (which tries to take the lock to set halted=false), then we take
                    // the lock and overwrite halted=true.
                    let current_interrupt_count = self
                        .vcpu
                        .interrupt_request_count
                        .load(std::sync::atomic::Ordering::Relaxed);

                    #[allow(clippy::if_not_else)]
                    if current_interrupt_count != last_interrupt_count {
                        // Interrupt pending, don't halt
                        // We hold the lock, but we're about to release it and continue.
                        // We should ensure halted=false just in case, though the interrupt
                        // injector would have set it to false if it ran.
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
                            halted = self.vcpu.condvar.wait(halted).unwrap();
                        }
                        (self.stats_handler)(VmStatsEvent::Halted(false));
                        log::debug!("VCPU: Woke from Wait Loop");
                        VmAction::Continue
                    }
                }
                VmExit::Interrupted | VmExit::Unknown(0) => VmAction::Continue, // Just loop back to pre-run
                VmExit::Unknown(reason) => {
                    let rip = self.vcpu.get_rip().unwrap_or(0);
                    error!("Unknown Exit {reason:#x} at RIP={rip:#x}");
                    (self.unknown_handler)(reason)?
                }
            };

            match action {
                VmAction::Continue => {}
                VmAction::Shutdown => break,
                VmAction::AdvanceRip(len) => self.vcpu.advance_rip(len)?,
                VmAction::SetRip(rip) => {
                    let mut state = self.vcpu.get_state(regs::STATE_GPRS)?;
                    state.gprs[regs::GPR_RIP] = rip;
                    self.vcpu.set_state(&state, regs::STATE_GPRS)?;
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
                    state.gprs[regs::GPR_RIP] = state.gprs[regs::GPR_RIP].wrapping_add(advance_rip);
                    self.vcpu.set_state(&state, regs::STATE_GPRS)?;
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
                }
            }
        }
        Ok(())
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

        let runner = VcpuRunner::new(&mut vcpu)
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

        let runner = VcpuRunner::new(&mut vcpu)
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

        let runner = VcpuRunner::new(&mut vcpu).on_shutdown(move || {
            let shutdown_called = shutdown_called_clone.clone();
            *shutdown_called.lock().unwrap() = true;
            Ok(VmAction::Shutdown)
        });

        runner.run().unwrap();
        assert!(*shutdown_called.lock().unwrap());
    }
}
