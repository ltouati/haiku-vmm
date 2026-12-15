use crate::system::nvmm::sys::{
    NVMM_EXIT_HALTED, NVMM_EXIT_INT_READY, NVMM_EXIT_IO, NVMM_EXIT_MEMORY, NVMM_EXIT_MONITOR,
    NVMM_EXIT_MWAIT, NVMM_EXIT_RDMSR, NVMM_EXIT_SHUTDOWN, NVMM_EXIT_WRMSR, NVMM_VCPU_CONF_CPUID,
    NVMM_VCPU_EVENT_INTR, NVMM_X64_STATE_ALL, NVMM_X64_STATE_CRS, NVMM_X64_STATE_DRS,
    NVMM_X64_STATE_FPU, NVMM_X64_STATE_GPRS, NVMM_X64_STATE_INTR, NVMM_X64_STATE_MSRS,
    NVMM_X64_STATE_SEGS, NvmmCpuid, NvmmCpuidSet, NvmmMachine, NvmmVcpu, NvmmVcpuConfCpuid,
    NvmmVcpuConfCpuidMask, NvmmVcpuConfCpuidUnion, NvmmX64Event, NvmmX64EventUnion, NvmmX64State,
    nvmm_gpa_map, nvmm_hva_map, nvmm_machine_destroy, nvmm_vcpu_configure, nvmm_vcpu_create,
    nvmm_vcpu_destroy, nvmm_vcpu_dump, nvmm_vcpu_getstate, nvmm_vcpu_inject, nvmm_vcpu_run,
    nvmm_vcpu_setstate,
};
use crate::system::vmachine::regs;
use crate::types::VmExit;
use anyhow::{Result, anyhow};
use iced_x86::{Decoder, DecoderOptions, OpKind};

use std::ffi::c_void;
use std::io;

// Helper struct for host CPUID
#[derive(Debug, Clone)]
pub struct NvmmCpuidEntry {
    pub leaf: u32,
    pub sub_leaf: Option<u32>,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Trait to abstract NVMM hypervisor calls.
pub trait HypervisorBackend: Send + Sync {
    type MachineHandle: Send;
    type VcpuHandle: Send;

    /// Allocate a new VCPU handle.
    fn create_vcpu_handle(&self) -> Self::VcpuHandle;

    /// Destroy a machine.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn machine_destroy(&self, mach: &mut Self::MachineHandle) -> i32;

    /// Map a host virtual address.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn hva_map(&self, mach: &mut Self::MachineHandle, hva: usize, size: usize) -> i32;

    /// Map a guest physical address.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn gpa_map(
        &self,
        mach: &mut Self::MachineHandle,
        hva: usize,
        gpa: u64,
        size: usize,
        flags: i32,
    ) -> i32;

    /// Create a VCPU.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn vcpu_create(
        &self,
        mach: &mut Self::MachineHandle,
        cpuid: NvmmCpuid,
        vcpu: &mut Self::VcpuHandle,
    ) -> i32;

    /// Destroy a VCPU.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn vcpu_destroy(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
    ) -> i32;

    /// Run a VCPU.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn vcpu_run(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
    ) -> Result<VmExit>;

    /// Get VCPU state.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn get_vcpu_state(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        flags: u64,
    ) -> Result<NvmmX64State>;

    /// Set VCPU state.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn set_vcpu_state(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        state: &NvmmX64State,
        flags: u64,
    ) -> Result<()>;

    /// Configure CPUID.
    /// # Safety
    /// Dereferences raw pointers.
    #[allow(clippy::too_many_arguments)]
    unsafe fn configure_cpuid(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        leaf: u32,
        set_eax: u32,
        set_ebx: u32,
        set_ecx: u32,
        set_edx: u32,
        del_eax: u32,
        del_ebx: u32,
        del_ecx: u32,
        del_edx: u32,
    ) -> Result<()>;

    /// Inject an event into a VCPU.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn vcpu_inject(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        vector: u8,
    ) -> i32;

    /// Dump VCPU state.
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn vcpu_dump(&self, mach: &mut Self::MachineHandle, vcpu: &mut Self::VcpuHandle);

    /// Get Host CPUID entries supported/available.
    fn get_host_cpuids(&self) -> Result<Vec<NvmmCpuidEntry>>;

    /// Request an exit when the VCPU is ready for interrupts (IF=1).
    /// # Safety
    /// Dereferences raw pointers.
    unsafe fn request_interrupt_window(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
    ) -> Result<()>;

    /// Read vLAPIC register.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vlapic_read(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        reg: u64,
    ) -> Result<u64>;

    /// Write vLAPIC register.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vlapic_write(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        reg: u64,
        val: u64,
    ) -> Result<()>;

    /// Read vIOAPIC register.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vioapic_read(&self, mach: &mut Self::MachineHandle, reg: u32) -> Result<u64>;

    /// Write vIOAPIC register.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vioapic_write(
        &self,
        mach: &mut Self::MachineHandle,
        reg: u32,
        val: u64,
    ) -> Result<()>;

    /// Read vPIC register.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vpic_read(&self, mach: &mut Self::MachineHandle, port: u32) -> Result<u8>;

    /// Write vPIC register.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vpic_write(&self, mach: &mut Self::MachineHandle, port: u32, val: u8) -> Result<()>;

    /// Set IOAPIC IRQ line level.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vioapic_set_irq(
        &self,
        mach: &mut Self::MachineHandle,
        irq: i32,
        level: bool,
    ) -> Result<()>;

    /// Set PIC IRQ line level.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vpic_set_irq(
        &self,
        mach: &mut Self::MachineHandle,
        irq: i32,
        level: bool,
    ) -> Result<()>;

    /// Inject a PCI MSI/MSI-X message into the kernel vLAPIC subsystem.
    ///
    /// # Safety
    ///
    /// Dereferences raw pointers.
    unsafe fn vlapic_msi(
        &self,
        mach: &mut Self::MachineHandle,
        addr: u64,
        data: u32,
    ) -> Result<()>;
}

/// Real NVMM backend implementation.
pub struct NvmmBackend;

/// Wrapper for `NvmmMachine` to implement Send
pub struct NvmmMachineHandle(pub Box<NvmmMachine>);
unsafe impl Send for NvmmMachineHandle {}

/// Wrapper for `NvmmVcpu` to implement Send
pub struct NvmmVcpuHandle(pub Box<NvmmVcpu>);
unsafe impl Send for NvmmVcpuHandle {}

fn parse_nvmm_exit(
    exit: &crate::system::nvmm::sys::NvmmX64Exit,
    state: Option<&NvmmX64State>,
) -> VmExit {
    match exit.reason {
        NVMM_EXIT_IO => {
            let io_exit = unsafe { exit.u.io };

            let mut data = [0u8; 8];
            if !io_exit.in_
                && let Some(s) = state
            {
                let rax = s.gprs[regs::GPR_RAX];
                let len = usize::from(io_exit.operand_size).min(data.len());
                data[..len].copy_from_slice(&rax.to_le_bytes()[..len]);
            }

            VmExit::Io {
                port: io_exit.port,
                is_in: io_exit.in_,
                data,
                op_size: io_exit.operand_size,
                npc: io_exit.npc,
            }
        }
        NVMM_EXIT_MEMORY => {
            let mut value = 0;
            let mem = unsafe { exit.u.mem };
            let is_write = (mem.prot & 2) != 0;
            if is_write {
                let inst_len = std::cmp::min(usize::from(mem.inst_len), mem.inst_bytes.len());
                let inst_slice = &mem.inst_bytes[..inst_len];
                let mut decoder = Decoder::with_ip(64, inst_slice, 0, DecoderOptions::NONE);
                if let Some(instruction) = decoder.iter().next() {
                    let op1 = instruction.op1_kind();
                    if op1 == OpKind::Register {
                        let reg = instruction.op1_register();
                        if let Some(s) = state {
                            value = regs::read_gpr_reg(&s.gprs, reg);
                        }
                    } else {
                        match op1 {
                            OpKind::Immediate8
                            | OpKind::Immediate16
                            | OpKind::Immediate32
                            | OpKind::Immediate64
                            | OpKind::Immediate8to16
                            | OpKind::Immediate8to32
                            | OpKind::Immediate8to64
                            | OpKind::Immediate32to64 => {
                                value = instruction.immediate(1);
                            }
                            _ => {}
                        }
                    }
                }
            }
            VmExit::Memory {
                gpa: mem.gpa,
                is_write,
                inst_len: mem.inst_len,
                inst_bytes: mem.inst_bytes,
                value,
            }
        }
        NVMM_EXIT_RDMSR => {
            let msr_exit = unsafe { exit.u.rdmsr };
            VmExit::RdMsr {
                msr: msr_exit.msr,
                npc: msr_exit.npc,
            }
        }
        NVMM_EXIT_WRMSR => {
            let msr_exit = unsafe { exit.u.wrmsr };
            VmExit::WrMsr {
                msr: msr_exit.msr,
                val: msr_exit.val,
                npc: msr_exit.npc,
            }
        }
        NVMM_EXIT_SHUTDOWN => VmExit::Shutdown,
        NVMM_EXIT_INT_READY => VmExit::InterruptWindow,
        NVMM_EXIT_HALTED => {
            // On real x86-64, RFLAGS bit 1 is always 1; rflags == 0 only occurs in
            // zero-initialized mock exits, which we treat as resumable idle.
            let rflags = exit.exitstate.rflags;
            let interrupts_disabled = rflags != 0 && (rflags & 0x200) == 0;
            VmExit::Halted {
                interrupts_disabled,
            }
        }
        NVMM_EXIT_MONITOR => {
            let npc = unsafe { exit.u.insn.npc };
            if npc != 0 {
                VmExit::Monitor { npc }
            } else if let Some(s) = state {
                VmExit::Monitor {
                    npc: s.gprs[regs::GPR_RIP],
                }
            } else {
                VmExit::Unknown(NVMM_EXIT_MONITOR)
            }
        }
        NVMM_EXIT_MWAIT => {
            let npc = unsafe { exit.u.insn.npc };
            if npc != 0 {
                VmExit::Mwait { npc }
            } else if let Some(s) = state {
                VmExit::Mwait {
                    npc: s.gprs[regs::GPR_RIP],
                }
            } else {
                VmExit::Unknown(NVMM_EXIT_MWAIT)
            }
        }
        0xffff_ffff_ffff_ffff => {
            let hw = unsafe { exit.u.inv.hwcode };
            log::error!("NVMM: Hardware error or unhandled exit (hwcode={hw:#x})");
            VmExit::Unknown(0xffff_ffff_ffff_ffff)
        }
        r => VmExit::Unknown(r),
    }
}

impl HypervisorBackend for NvmmBackend {
    type MachineHandle = NvmmMachineHandle;
    type VcpuHandle = NvmmVcpuHandle;

    fn create_vcpu_handle(&self) -> Self::VcpuHandle {
        NvmmVcpuHandle(Box::new(unsafe { std::mem::zeroed() }))
    }

    unsafe fn machine_destroy(&self, mach: &mut Self::MachineHandle) -> i32 {
        unsafe { nvmm_machine_destroy(&raw mut *mach.0) }
    }

    unsafe fn hva_map(&self, mach: &mut Self::MachineHandle, hva: usize, size: usize) -> i32 {
        unsafe { nvmm_hva_map(&raw mut *mach.0, hva, size) }
    }

    unsafe fn gpa_map(
        &self,
        mach: &mut Self::MachineHandle,
        hva: usize,
        gpa: u64,
        size: usize,
        flags: i32,
    ) -> i32 {
        unsafe { nvmm_gpa_map(&raw mut *mach.0, hva, gpa, size, flags) }
    }

    unsafe fn vcpu_create(
        &self,
        mach: &mut Self::MachineHandle,
        cpuid: NvmmCpuid,
        vcpu: &mut Self::VcpuHandle,
    ) -> i32 {
        unsafe { nvmm_vcpu_create(&raw mut *mach.0, cpuid, &raw mut *vcpu.0) }
    }

    unsafe fn vcpu_destroy(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
    ) -> i32 {
        unsafe { nvmm_vcpu_destroy(&raw mut *mach.0, &raw mut *vcpu.0) }
    }

    unsafe fn vcpu_run(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
    ) -> Result<VmExit> {
        let ret = unsafe { nvmm_vcpu_run(&raw mut *mach.0, &raw mut *vcpu.0) };
        if ret != 0 {
            let err = io::Error::last_os_error();
            let raw_err = err.raw_os_error().unwrap_or(0);
            if raw_err == 4 || raw_err == -2147483638 {
                // EINTR (4) or B_INTERRUPTED (-2147483638)
                log::debug!("VMM: nvmm_vcpu_run interrupted (raw error {raw_err})");
                return Ok(VmExit::Interrupted);
            }
            log::error!("VMM: nvmm_vcpu_run failed: {err} (raw error {raw_err})");
            return Err(err.into());
        }

        let vcpu_ptr = &mut *vcpu.0;
        let exit_ptr = vcpu_ptr.exit;
        if exit_ptr.is_null() {
            return Err(anyhow!("Exit struct is null"));
        }
        let exit = unsafe { *exit_ptr };

        let state_ptr = vcpu_ptr.state;
        let state = if state_ptr.is_null() {
            None
        } else {
            Some(unsafe { &*state_ptr })
        };

        Ok(parse_nvmm_exit(&exit, state))
    }

    unsafe fn get_vcpu_state(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        flags: u64,
    ) -> Result<NvmmX64State> {
        let ret = unsafe { nvmm_vcpu_getstate(&raw mut *mach.0, &raw mut *vcpu.0, flags) };
        if ret != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let vcpu_ptr = &mut *vcpu.0;
        let state_ptr = vcpu_ptr.state;
        if state_ptr.is_null() {
            return Err(anyhow!("State ptr is null"));
        }
        Ok(unsafe { *state_ptr })
    }

    unsafe fn set_vcpu_state(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        state: &NvmmX64State,
        flags: u64,
    ) -> Result<()> {
        let vcpu_ptr = &mut *vcpu.0;
        let state_ptr = vcpu_ptr.state;
        if state_ptr.is_null() {
            return Err(anyhow!("State ptr is null"));
        }
        unsafe {
            let dst = &mut *state_ptr;
            if flags == NVMM_X64_STATE_ALL {
                *dst = *state;
            } else {
                if (flags & NVMM_X64_STATE_SEGS) != 0 {
                    dst.segs = state.segs;
                }
                if (flags & NVMM_X64_STATE_GPRS) != 0 {
                    dst.gprs = state.gprs;
                }
                if (flags & NVMM_X64_STATE_CRS) != 0 {
                    dst.crs = state.crs;
                }
                if (flags & NVMM_X64_STATE_DRS) != 0 {
                    dst.drs = state.drs;
                }
                if (flags & NVMM_X64_STATE_MSRS) != 0 {
                    dst.msrs = state.msrs;
                }
                if (flags & NVMM_X64_STATE_INTR) != 0 {
                    dst.intr = state.intr;
                }
                if (flags & NVMM_X64_STATE_FPU) != 0 {
                    dst.fpu = state.fpu;
                }
            }
        }
        let ret = unsafe { nvmm_vcpu_setstate(&raw mut *mach.0, &raw mut *vcpu.0, flags) };
        if ret != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    unsafe fn configure_cpuid(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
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
        let conf = NvmmVcpuConfCpuid {
            mask: 1,
            leaf,
            u: NvmmVcpuConfCpuidUnion {
                mask: NvmmVcpuConfCpuidMask {
                    set: NvmmCpuidSet {
                        eax: set_eax,
                        ebx: set_ebx,
                        ecx: set_ecx,
                        edx: set_edx,
                    },
                    del: NvmmCpuidSet {
                        eax: del_eax,
                        ebx: del_ebx,
                        ecx: del_ecx,
                        edx: del_edx,
                    },
                },
            },
        };
        let ret = unsafe {
            nvmm_vcpu_configure(
                &raw mut *mach.0,
                &raw mut *vcpu.0,
                NVMM_VCPU_CONF_CPUID,
                &raw const conf as *mut c_void,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    unsafe fn vcpu_inject(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        vector: u8,
    ) -> i32 {
        let vcpu_ptr = &mut *vcpu.0;
        let event_ptr = vcpu_ptr.event;
        if event_ptr.is_null() {
            return -1;
        }
        let event = NvmmX64Event {
            type_: NVMM_VCPU_EVENT_INTR,
            vector,
            u: NvmmX64EventUnion { pad: [0; 8] },
        };
        unsafe { *event_ptr = event };
        let ret = unsafe { nvmm_vcpu_inject(&raw mut *mach.0, &raw mut *vcpu.0) };
        if ret != 0 {
            log::debug!("VMM: nvmm_vcpu_inject failed: {ret}");
        } else {
            log::debug!("VMM: Backend Injected Vector {vector} (type=INTR)");
        }
        ret
    }

    unsafe fn vcpu_dump(&self, mach: &mut Self::MachineHandle, vcpu: &mut Self::VcpuHandle) {
        unsafe { nvmm_vcpu_dump(&raw mut *mach.0, &raw mut *vcpu.0) }
    }

    fn get_host_cpuids(&self) -> Result<Vec<NvmmCpuidEntry>> {
        let mut entries = Vec::new();

        // Standard Leaves
        // Get max basic leaf
        let max_basic = raw_cpuid::native_cpuid::cpuid_count(0, 0).eax;

        for i in 0..=max_basic {
            let res = raw_cpuid::native_cpuid::cpuid_count(i, 0);

            // Skip all-zero entries (unless it's leaf 0, which shouldn't be zero anyway)
            if i != 0 && res.eax == 0 && res.ebx == 0 && res.ecx == 0 && res.edx == 0 {
                continue;
            }

            entries.push(NvmmCpuidEntry {
                leaf: i,
                sub_leaf: None, // We treat index 0 as main, potentially add sub-leaves if significant
                eax: res.eax,
                ebx: res.ebx,
                ecx: res.ecx,
                edx: res.edx,
            });

            // Handle specific leaves with sub-leaves
            if i == 4
                || i == 7
                || i == 0xb
                || i == 0xd
                || i == 0xf
                || i == 0x10
                || i == 0x14
                || i == 0x18
                || i == 0x1f
            {
                // 4: Cache Params (deterministic)
                // 7: Extended Features
                // b: Topology
                // d: XSAVE
                // f: L3 Cache QoS
                // 10: RDT
                // 14: Processor Trace
                // 18: Address Translation
                // 1f: V2 Topology

                // We should iterate subleaves until invalid?
                // Loop 1..N
                for sub in 1..64 {
                    // Arbitrary limit
                    let sub_res = raw_cpuid::native_cpuid::cpuid_count(i, sub);
                    // Check validity condition (differ per leaf)
                    // For leaf 4, type=0 means invalid
                    if i == 4 && sub_res.eax.trailing_zeros() >= 5 {
                        break;
                    }
                    if i == 7
                        && sub > 0
                        && sub_res.eax == 0
                        && sub_res.ebx == 0
                        && sub_res.ecx == 0
                        && sub_res.edx == 0
                    {
                        break;
                    }
                    // For others, all-zero is usually a good stop indicator or matching leaf 0

                    entries.push(NvmmCpuidEntry {
                        leaf: i,
                        sub_leaf: Some(sub),
                        eax: sub_res.eax,
                        ebx: sub_res.ebx,
                        ecx: sub_res.ecx,
                        edx: sub_res.edx,
                    });
                }
            }
        }

        // Extended Leaves
        let max_ext = raw_cpuid::native_cpuid::cpuid_count(0x80000000, 0).eax;
        if max_ext >= 0x80000000 {
            for i in 0x80000000..=max_ext {
                let res = raw_cpuid::native_cpuid::cpuid_count(i, 0);

                // Skip all-zero entries
                if res.eax == 0 && res.ebx == 0 && res.ecx == 0 && res.edx == 0 {
                    continue;
                }

                entries.push(NvmmCpuidEntry {
                    leaf: i,
                    sub_leaf: None,
                    eax: res.eax,
                    ebx: res.ebx,
                    ecx: res.ecx,
                    edx: res.edx,
                });
            }
        }

        Ok(entries)
    }

    unsafe fn request_interrupt_window(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
    ) -> Result<()> {
        use crate::system::nvmm::sys::{NVMM_INTWIN_INT, nvmm_vcpu_intwin};
        let ret = unsafe { nvmm_vcpu_intwin(&raw mut *mach.0, &raw mut *vcpu.0, NVMM_INTWIN_INT) };
        if ret == 0 {
            log::debug!("VMM: Backend requested interrupt window (type=INT)");
            Ok(())
        } else {
            log::debug!("VMM: nvmm_vcpu_intwin failed: {ret}");
            Err(anyhow::anyhow!("Failed to request interrupt window"))
        }
    }

    unsafe fn vlapic_read(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        reg: u64,
    ) -> Result<u64> {
        use crate::system::nvmm::sys::nvmm_vlapic_read;
        let mut val = 0;
        let ret =
            unsafe { nvmm_vlapic_read(&raw mut *mach.0, &raw mut *vcpu.0, reg, &raw mut val) };
        if ret == 0 {
            Ok(val)
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vlapic_write(
        &self,
        mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
        reg: u64,
        val: u64,
    ) -> Result<()> {
        use crate::system::nvmm::sys::nvmm_vlapic_write;
        let ret = unsafe { nvmm_vlapic_write(&raw mut *mach.0, &raw mut *vcpu.0, reg, val) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vioapic_read(&self, mach: &mut Self::MachineHandle, reg: u32) -> Result<u64> {
        use crate::system::nvmm::sys::nvmm_vioapic_read;
        let mut val = 0;
        let ret = unsafe { nvmm_vioapic_read(&raw mut *mach.0, reg, &raw mut val) };
        if ret == 0 {
            Ok(val)
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vioapic_write(
        &self,
        mach: &mut Self::MachineHandle,
        reg: u32,
        val: u64,
    ) -> Result<()> {
        use crate::system::nvmm::sys::nvmm_vioapic_write;
        let ret = unsafe { nvmm_vioapic_write(&raw mut *mach.0, reg, val) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vpic_read(&self, mach: &mut Self::MachineHandle, port: u32) -> Result<u8> {
        use crate::system::nvmm::sys::nvmm_vpic_read;
        let mut val = 0;
        let ret = unsafe { nvmm_vpic_read(&raw mut *mach.0, port, &raw mut val) };
        if ret == 0 {
            Ok(val)
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vpic_write(&self, mach: &mut Self::MachineHandle, port: u32, val: u8) -> Result<()> {
        use crate::system::nvmm::sys::nvmm_vpic_write;
        let ret = unsafe { nvmm_vpic_write(&raw mut *mach.0, port, val) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vioapic_set_irq(
        &self,
        mach: &mut Self::MachineHandle,
        irq: i32,
        level: bool,
    ) -> Result<()> {
        use crate::system::nvmm::sys::nvmm_vioapic_set_irq;
        let ret = unsafe { nvmm_vioapic_set_irq(&raw mut *mach.0, irq, level) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vpic_set_irq(
        &self,
        mach: &mut Self::MachineHandle,
        irq: i32,
        level: bool,
    ) -> Result<()> {
        use crate::system::nvmm::sys::nvmm_vpic_set_irq;
        let ret = unsafe { nvmm_vpic_set_irq(&raw mut *mach.0, irq, level) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    unsafe fn vlapic_msi(
        &self,
        mach: &mut Self::MachineHandle,
        addr: u64,
        data: u32,
    ) -> Result<()> {
        use crate::system::nvmm::sys::nvmm_vlapic_msi;
        let ret = unsafe { nvmm_vlapic_msi(&raw mut *mach.0, addr, data) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().into())
        }
    }
}

#[cfg(test)]
pub struct MockBackend {
    #[allow(clippy::type_complexity)]
    pub run_behaviors: std::sync::Mutex<
        std::collections::VecDeque<
            Box<dyn Fn(&mut crate::system::nvmm::sys::NvmmX64Exit) -> i32 + Send + Sync>,
        >,
    >,
    pub msi_log: std::sync::Mutex<Vec<(u64, u32)>>,
}

#[cfg(test)]
impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl MockBackend {
    pub fn new() -> Self {
        Self {
            run_behaviors: std::sync::Mutex::new(std::collections::VecDeque::new()),
            msi_log: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn queue_run_behavior<F>(&self, behavior: F)
    where
        F: Fn(&mut crate::system::nvmm::sys::NvmmX64Exit) -> i32 + Send + Sync + 'static,
    {
        self.run_behaviors
            .lock()
            .expect("Poisoned lock")
            .push_back(Box::new(behavior));
    }
}

#[cfg(test)]
impl HypervisorBackend for MockBackend {
    type MachineHandle = NvmmMachineHandle;
    type VcpuHandle = NvmmVcpuHandle;

    fn create_vcpu_handle(&self) -> Self::VcpuHandle {
        NvmmVcpuHandle(Box::new(unsafe { std::mem::zeroed() }))
    }

    unsafe fn machine_destroy(&self, _mach: &mut Self::MachineHandle) -> i32 {
        0
    }
    unsafe fn hva_map(&self, _mach: &mut Self::MachineHandle, _hva: usize, _size: usize) -> i32 {
        0
    }
    unsafe fn gpa_map(
        &self,
        _mach: &mut Self::MachineHandle,
        _hva: usize,
        _gpa: u64,
        _size: usize,
        _flags: i32,
    ) -> i32 {
        0
    }
    unsafe fn vcpu_create(
        &self,
        _mach: &mut Self::MachineHandle,
        _cpuid: NvmmCpuid,
        _vcpu: &mut Self::VcpuHandle,
    ) -> i32 {
        0
    }
    unsafe fn vcpu_destroy(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
    ) -> i32 {
        0
    }
    unsafe fn vcpu_run(
        &self,
        _mach: &mut Self::MachineHandle,
        vcpu: &mut Self::VcpuHandle,
    ) -> Result<VmExit> {
        let mut behaviors = self.run_behaviors.lock().expect("Poisoned lock");
        if let Some(behavior) = behaviors.pop_front() {
            unsafe {
                let vcpu_ptr = &mut *vcpu.0;
                let exit_ptr = vcpu_ptr.exit;
                if !exit_ptr.is_null() {
                    let ret = behavior(&mut *exit_ptr);
                    if ret != 0 {
                        // For mock, returning error or interrupted
                        return Ok(VmExit::Interrupted); // Simplified
                    }
                    // For mock, we should interpret the exit struct set by behavior?
                    // But here behavior returns i32.
                    // Parse the exit struct
                    Ok(parse_nvmm_exit(&*exit_ptr, None))
                } else {
                    Err(anyhow!("Exit ptr null in mock"))
                }
            }
        } else {
            Ok(VmExit::Unknown(0))
        }
    }
    unsafe fn get_vcpu_state(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
        _flags: u64,
    ) -> Result<NvmmX64State> {
        Ok(NvmmX64State::default())
    }

    unsafe fn set_vcpu_state(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
        _state: &NvmmX64State,
        _flags: u64,
    ) -> Result<()> {
        Ok(())
    }

    unsafe fn configure_cpuid(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
        _leaf: u32,
        _set_eax: u32,
        _set_ebx: u32,
        _set_ecx: u32,
        _set_edx: u32,
        _del_eax: u32,
        _del_ebx: u32,
        _del_ecx: u32,
        _del_edx: u32,
    ) -> Result<()> {
        Ok(())
    }
    unsafe fn vcpu_inject(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
        _vector: u8,
    ) -> i32 {
        0
    }
    unsafe fn vcpu_dump(&self, _mach: &mut Self::MachineHandle, _vcpu: &mut Self::VcpuHandle) {}
    fn get_host_cpuids(&self) -> Result<Vec<NvmmCpuidEntry>> {
        Ok(vec![])
    }

    unsafe fn request_interrupt_window(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
    ) -> Result<()> {
        Ok(())
    }

    unsafe fn vlapic_read(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
        _reg: u64,
    ) -> Result<u64> {
        Ok(0)
    }

    unsafe fn vlapic_write(
        &self,
        _mach: &mut Self::MachineHandle,
        _vcpu: &mut Self::VcpuHandle,
        _reg: u64,
        _val: u64,
    ) -> Result<()> {
        Ok(())
    }

    unsafe fn vioapic_read(&self, _mach: &mut Self::MachineHandle, _reg: u32) -> Result<u64> {
        Ok(0)
    }

    unsafe fn vioapic_write(
        &self,
        _mach: &mut Self::MachineHandle,
        _reg: u32,
        _val: u64,
    ) -> Result<()> {
        Ok(())
    }

    unsafe fn vpic_read(&self, _mach: &mut Self::MachineHandle, _port: u32) -> Result<u8> {
        Ok(0)
    }

    unsafe fn vpic_write(
        &self,
        _mach: &mut Self::MachineHandle,
        _port: u32,
        _val: u8,
    ) -> Result<()> {
        Ok(())
    }

    unsafe fn vioapic_set_irq(
        &self,
        _mach: &mut Self::MachineHandle,
        _irq: i32,
        _level: bool,
    ) -> Result<()> {
        Ok(())
    }

    unsafe fn vpic_set_irq(
        &self,
        _mach: &mut Self::MachineHandle,
        _irq: i32,
        _level: bool,
    ) -> Result<()> {
        Ok(())
    }

    unsafe fn vlapic_msi(
        &self,
        _mach: &mut Self::MachineHandle,
        addr: u64,
        data: u32,
    ) -> Result<()> {
        self.msi_log
            .lock()
            .expect("Poisoned msi_log lock")
            .push((addr, data));
        Ok(())
    }
}
