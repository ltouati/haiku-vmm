//! Low-level FFI bindings to libnvmm
#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::pub_underscore_fields)]

use libc::{c_int, c_void, size_t, uintptr_t};

pub type NvmmMachid = u32;
pub type NvmmCpuid = u32;
pub type GpAddr = u64;
pub type GvAddr = u64;

// -----------------------------------------------------------------------------
// Structs from nvmm.h
// -----------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmAssistCallbacks {
    pub io: Option<extern "C" fn(*mut NvmmIo)>,
    pub mem: Option<extern "C" fn(*mut NvmmMem)>,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmMachine {
    pub machid: NvmmMachid,
    pub pages: *mut *mut NvmmCommPage,
    pub areas: *mut c_void,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmVcpu {
    pub cpuid: NvmmCpuid,
    pub cbs: NvmmAssistCallbacks,
    pub state: *mut NvmmX64State,
    pub event: *mut NvmmX64Event,
    pub exit: *mut NvmmX64Exit,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmIo {
    pub mach: *mut NvmmMachine,
    pub vcpu: *mut NvmmVcpu,
    pub port: u16,
    pub in_: bool, // C bool is usually 1 byte
    pub size: size_t,
    pub data: *mut u8,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmMem {
    pub mach: *mut NvmmMachine,
    pub vcpu: *mut NvmmVcpu,
    pub gpa: GpAddr,
    pub write: bool,
    pub size: size_t,
    pub data: *mut u8,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmCommPage {
    pub state_wanted: u64,
    pub state_cached: u64,
    pub state_commit: u64,
    pub state: NvmmX64State,
    pub event_commit: bool,
    pub event: NvmmX64Event,
}

// -----------------------------------------------------------------------------
// Structs from x86/nvmm_x86.h
// -----------------------------------------------------------------------------

// Segments
pub const NVMM_X64_SEG_ES: usize = 0;
pub const NVMM_X64_SEG_CS: usize = 1;
pub const NVMM_X64_SEG_SS: usize = 2;
pub const NVMM_X64_SEG_DS: usize = 3;
pub const NVMM_X64_SEG_FS: usize = 4;
pub const NVMM_X64_SEG_GS: usize = 5;
pub const NVMM_X64_SEG_GDT: usize = 6;
pub const NVMM_X64_SEG_IDT: usize = 7;
pub const NVMM_X64_SEG_LDT: usize = 8;
pub const NVMM_X64_SEG_TR: usize = 9;
pub const NVMM_X64_NSEG: usize = 10;
pub const NVMM_X64_NGPR: usize = 18;
pub const NVMM_X64_NCR: usize = 6;
pub const NVMM_X64_NDR: usize = 6;
pub const NVMM_X64_NMSR: usize = 11;

// MSR Indices
pub const NVMM_X64_MSR_EFER: usize = 0;
pub const NVMM_X64_MSR_STAR: usize = 1;
pub const NVMM_X64_MSR_LSTAR: usize = 2;
pub const NVMM_X64_MSR_CSTAR: usize = 3;
pub const NVMM_X64_MSR_SFMASK: usize = 4;
pub const NVMM_X64_MSR_KERNELGSBASE: usize = 5;
pub const NVMM_X64_MSR_SYSENTER_CS: usize = 6;
pub const NVMM_X64_MSR_SYSENTER_ESP: usize = 7;
pub const NVMM_X64_MSR_SYSENTER_EIP: usize = 8;
pub const NVMM_X64_MSR_PAT: usize = 9;
pub const NVMM_X64_MSR_TSC: usize = 10;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NvmmX64StateSeg {
    pub selector: u16,
    pub attrib: u16,
    pub limit: u32,
    pub base: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NvmmX64StateIntr {
    /// Bitfield: bit `0=int_shadow`, bit `1=int_window_exiting`, bit `2=nmi_window_exiting`, bit `3=evt_pending`
    pub flags: u64,
}

impl NvmmX64StateIntr {
    #[must_use]
    pub fn new() -> Self {
        Self { flags: 0 }
    }

    #[must_use]
    pub fn int_shadow(&self) -> bool {
        (self.flags & 1) != 0
    }

    pub fn set_int_shadow(&mut self, val: bool) {
        if val {
            self.flags |= 1;
        } else {
            self.flags &= !1;
        }
    }

    #[must_use]
    pub fn int_window_exiting(&self) -> bool {
        (self.flags & 2) != 0
    }

    pub fn set_int_window_exiting(&mut self, val: bool) {
        if val {
            self.flags |= 2;
        } else {
            self.flags &= !2;
        }
    }

    #[must_use]
    pub fn nmi_window_exiting(&self) -> bool {
        (self.flags & 4) != 0
    }

    pub fn set_nmi_window_exiting(&mut self, val: bool) {
        if val {
            self.flags |= 4;
        } else {
            self.flags &= !4;
        }
    }

    #[must_use]
    pub fn evt_pending(&self) -> bool {
        (self.flags & 8) != 0
    }
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct NvmmX64StateFpu {
    pub fx_cw: u16,
    pub fx_sw: u16,
    pub fx_tw: u8,
    pub fx_zero: u8,
    pub fx_opcode: u16,
    pub fx_ip: u64,
    pub fx_dp: u64,
    pub fx_mxcsr: u32,
    pub fx_mxcsr_mask: u32,
    pub fx_87_ac: [u8; 16 * 8],
    pub fx_xmm: [u8; 16 * 16],
    pub fx_rsvd: [u8; 96],
}
// Manually implement Debug for Fpu to avoid array churn
impl std::fmt::Debug for NvmmX64StateFpu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NvmmX64StateFpu {{ ... }}")
    }
}
impl Default for NvmmX64StateFpu {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NvmmX64State {
    pub segs: [NvmmX64StateSeg; NVMM_X64_NSEG],
    pub gprs: [u64; NVMM_X64_NGPR],
    pub crs: [u64; NVMM_X64_NCR],
    pub drs: [u64; NVMM_X64_NDR],
    pub msrs: [u64; NVMM_X64_NMSR],
    pub intr: NvmmX64StateIntr,
    pub fpu: NvmmX64StateFpu,
}

impl Default for NvmmX64State {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

// Exit Structs

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64ExitMemory {
    pub prot: c_int,
    pub gpa: GpAddr,
    pub inst_len: u8,
    pub inst_bytes: [u8; 15],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64ExitIo {
    pub in_: bool,
    pub port: u16,
    pub seg: i8,
    pub address_size: u8,
    pub operand_size: u8,
    pub rep: bool,
    pub str_: bool,
    pub npc: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64ExitRdMsr {
    pub msr: u32,
    pub _pad: u32,
    pub npc: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64ExitWrMsr {
    pub msr: u32,
    pub _pad: u32,
    pub val: u64,
    pub npc: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64ExitInsn {
    pub npc: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union NvmmX64ExitUnion {
    pub mem: NvmmX64ExitMemory,
    pub io: NvmmX64ExitIo,
    pub rdmsr: NvmmX64ExitRdMsr,
    pub wrmsr: NvmmX64ExitWrMsr,
    pub insn: NvmmX64ExitInsn,
    pub inv: NvmmX64ExitInvalid,
}
impl std::fmt::Debug for NvmmX64ExitUnion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NvmmX64ExitUnion {{ ... }}")
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64ExitInvalid {
    pub hwcode: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NvmmX64ExitState {
    pub rflags: u64,
    pub cr8: u64,
    /// Bitfield: bit 0=int_shadow, bit 1=int_window_exiting, bit 2=nmi_window_exiting, bit 3=evt_pending
    pub flags: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64Exit {
    pub reason: u64,
    pub u: NvmmX64ExitUnion,
    pub exitstate: NvmmX64ExitState,
}

// Event Structs

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64Event {
    pub type_: u32,
    pub vector: u8,
    pub u: NvmmX64EventUnion,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union NvmmX64EventUnion {
    pub excp: NvmmX64EventExcp,
    pub pad: [u8; 8],
}
impl std::fmt::Debug for NvmmX64EventUnion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NvmmX64EventUnion")
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct NvmmX64EventExcp {
    pub error: u64,
}

// CPUID Configuration Structs
#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmmVcpuConfCpuid {
    pub mask: u32, // bit 0: mask, bit 1: exit, bits 2-31: rsvd
    pub leaf: u32,
    pub u: NvmmVcpuConfCpuidUnion,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union NvmmVcpuConfCpuidUnion {
    pub mask: NvmmVcpuConfCpuidMask,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmVcpuConfCpuidMask {
    pub set: NvmmCpuidSet,
    pub del: NvmmCpuidSet,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct NvmmCpuidSet {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

pub const NVMM_VCPU_CONF_CPUID: u64 = 200;
pub const NVMM_VCPU_CONF_INTR: u64 = 1;

// --- Constants ---
pub const NVMM_VCPU_EVENT_EXCP: u32 = 0;
pub const NVMM_VCPU_EVENT_INTR: u32 = 1;

pub const NVMM_EXIT_NONE: u64 = 0x00;
pub const NVMM_EXIT_MEMORY: u64 = 0x01;
pub const NVMM_EXIT_IO: u64 = 0x02;
pub const NVMM_EXIT_SHUTDOWN: u64 = 0x1000;
pub const NVMM_EXIT_INT_READY: u64 = 0x1001;
pub const NVMM_EXIT_NMI_READY: u64 = 0x1002;
pub const NVMM_EXIT_HALTED: u64 = 0x1003;
pub const NVMM_EXIT_RDMSR: u64 = 0x2000;
pub const NVMM_EXIT_WRMSR: u64 = 0x2001;
pub const NVMM_EXIT_MONITOR: u64 = 0x2002;
pub const NVMM_EXIT_MWAIT: u64 = 0x2003;

// State flags
pub const NVMM_X64_STATE_SEGS: u64 = 0x01;
pub const NVMM_X64_STATE_GPRS: u64 = 0x02;
pub const NVMM_X64_STATE_CRS: u64 = 0x04;
pub const NVMM_X64_STATE_DRS: u64 = 0x08;
pub const NVMM_X64_STATE_MSRS: u64 = 0x10;
pub const NVMM_X64_STATE_INTR: u64 = 0x20;
pub const NVMM_X64_STATE_FPU: u64 = 0x40;
pub const NVMM_X64_STATE_ALL: u64 = NVMM_X64_STATE_SEGS
    | NVMM_X64_STATE_GPRS
    | NVMM_X64_STATE_CRS
    | NVMM_X64_STATE_DRS
    | NVMM_X64_STATE_MSRS
    | NVMM_X64_STATE_INTR
    | NVMM_X64_STATE_FPU;

pub const NVMM_INTWIN_INT: u32 = 0x01;
pub const NVMM_INTWIN_NMI: u32 = 0x02;

#[cfg(any(target_os = "netbsd", target_os = "haiku"))]
#[link(name = "nvmm")]
unsafe extern "C" {
    pub fn nvmm_init() -> c_int;
    pub fn nvmm_machine_create(mach: *mut NvmmMachine) -> c_int;
    pub fn nvmm_machine_destroy(mach: *mut NvmmMachine) -> c_int;

    pub fn nvmm_vcpu_create(mach: *mut NvmmMachine, cpuid: NvmmCpuid, vcpu: *mut NvmmVcpu)
    -> c_int;
    pub fn nvmm_vcpu_destroy(mach: *mut NvmmMachine, vcpu: *mut NvmmVcpu) -> c_int;
    pub fn nvmm_vcpu_configure(
        mach: *mut NvmmMachine,
        vcpu: *mut NvmmVcpu,
        key: u64,
        value: *mut c_void,
    ) -> c_int;
    pub fn nvmm_vcpu_run(mach: *mut NvmmMachine, vcpu: *mut NvmmVcpu) -> c_int;

    pub fn nvmm_hva_map(mach: *mut NvmmMachine, hva: uintptr_t, size: size_t) -> c_int;
    pub fn nvmm_gpa_map(
        mach: *mut NvmmMachine,
        hva: uintptr_t,
        gpa: GpAddr,
        size: size_t,
        flags: c_int,
    ) -> c_int;

    pub fn nvmm_vcpu_getstate(mach: *mut NvmmMachine, vcpu: *mut NvmmVcpu, flags: u64) -> c_int;
    pub fn nvmm_vcpu_setstate(mach: *mut NvmmMachine, vcpu: *mut NvmmVcpu, flags: u64) -> c_int;
    pub fn nvmm_vcpu_inject(mach: *mut NvmmMachine, vcpu: *mut NvmmVcpu) -> c_int;
    pub fn nvmm_vcpu_intwin(mach: *mut NvmmMachine, vcpu: *mut NvmmVcpu, flags: u32) -> c_int;
    pub fn nvmm_vcpu_dump(mach: *mut NvmmMachine, vcpu: *mut NvmmVcpu);
    pub fn nvmm_vlapic_read(
        mach: *mut NvmmMachine,
        vcpu: *mut NvmmVcpu,
        reg: u64,
        val: *mut u64,
    ) -> c_int;
    pub fn nvmm_vlapic_write(
        mach: *mut NvmmMachine,
        vcpu: *mut NvmmVcpu,
        reg: u64,
        val: u64,
    ) -> c_int;
    pub fn nvmm_vlapic_msi(mach: *mut NvmmMachine, addr: u64, data: u32) -> c_int;
    pub fn nvmm_vioapic_read(mach: *mut NvmmMachine, reg: u32, val: *mut u64) -> c_int;
    pub fn nvmm_vioapic_write(mach: *mut NvmmMachine, reg: u32, val: u64) -> c_int;
    pub fn nvmm_vpic_read(mach: *mut NvmmMachine, port: u32, val: *mut u8) -> c_int;
    pub fn nvmm_vpic_write(mach: *mut NvmmMachine, port: u32, val: u8) -> c_int;
    pub fn nvmm_vioapic_set_irq(mach: *mut NvmmMachine, irq: c_int, level: bool) -> c_int;
    pub fn nvmm_vpic_set_irq(mach: *mut NvmmMachine, irq: c_int, level: bool) -> c_int;
}

#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
#[must_use]
pub unsafe fn nvmm_init() -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_machine_create(_mach: *mut NvmmMachine) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_machine_destroy(_mach: *mut NvmmMachine) -> c_int {
    0
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_create(
    _mach: *mut NvmmMachine,
    _cpuid: NvmmCpuid,
    _vcpu: *mut NvmmVcpu,
) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_destroy(_mach: *mut NvmmMachine, _vcpu: *mut NvmmVcpu) -> c_int {
    0
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_configure(
    _mach: *mut NvmmMachine,
    _vcpu: *mut NvmmVcpu,
    _key: u64,
    _value: *mut c_void,
) -> c_int {
    0
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_run(_mach: *mut NvmmMachine, _vcpu: *mut NvmmVcpu) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_hva_map(_mach: *mut NvmmMachine, _hva: uintptr_t, _size: size_t) -> c_int {
    0
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_gpa_map(
    _mach: *mut NvmmMachine,
    _hva: uintptr_t,
    _gpa: GpAddr,
    _size: size_t,
    _flags: c_int,
) -> c_int {
    0
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_getstate(
    _mach: *mut NvmmMachine,
    _vcpu: *mut NvmmVcpu,
    _flags: u64,
) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_setstate(
    _mach: *mut NvmmMachine,
    _vcpu: *mut NvmmVcpu,
    _flags: u64,
) -> c_int {
    0
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_inject(_mach: *mut NvmmMachine, _vcpu: *mut NvmmVcpu) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_intwin(
    _mach: *mut NvmmMachine,
    _vcpu: *mut NvmmVcpu,
    _flags: u32,
) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vcpu_dump(_mach: *mut NvmmMachine, _vcpu: *mut NvmmVcpu) {}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vlapic_read(
    _mach: *mut NvmmMachine,
    _vcpu: *mut NvmmVcpu,
    _reg: u64,
    _val: *mut u64,
) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vlapic_write(
    _mach: *mut NvmmMachine,
    _vcpu: *mut NvmmVcpu,
    _reg: u64,
    _val: u64,
) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vlapic_msi(_mach: *mut NvmmMachine, _addr: u64, _data: u32) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vioapic_read(_mach: *mut NvmmMachine, _reg: u32, _val: *mut u64) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vioapic_write(_mach: *mut NvmmMachine, _reg: u32, _val: u64) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vpic_read(_mach: *mut NvmmMachine, _port: u32, _val: *mut u8) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vpic_write(_mach: *mut NvmmMachine, _port: u32, _val: u8) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vioapic_set_irq(_mach: *mut NvmmMachine, _irq: c_int, _level: bool) -> c_int {
    -1
}
#[cfg(not(any(target_os = "netbsd", target_os = "haiku")))]
pub unsafe fn nvmm_vpic_set_irq(_mach: *mut NvmmMachine, _irq: c_int, _level: bool) -> c_int {
    -1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn test_nvmm_abi_layout() {
        assert_eq!(size_of::<NvmmX64ExitMemory>(), 32);
        assert_eq!(size_of::<NvmmX64ExitIo>(), 24);
        assert_eq!(size_of::<NvmmX64ExitRdMsr>(), 16);
        assert_eq!(size_of::<NvmmX64ExitWrMsr>(), 24);
        assert_eq!(size_of::<NvmmX64ExitInsn>(), 8);
        assert_eq!(size_of::<NvmmX64ExitInvalid>(), 8);
        assert_eq!(size_of::<NvmmX64ExitState>(), 24);
        assert_eq!(size_of::<NvmmX64Exit>(), 64);
        assert_eq!(offset_of!(NvmmX64Exit, u), 8);
        assert_eq!(offset_of!(NvmmX64Exit, exitstate), 40);

        assert_eq!(size_of::<NvmmX64Event>(), 16);
        assert_eq!(offset_of!(NvmmX64Event, u), 8);

        assert_eq!(size_of::<NvmmX64StateFpu>(), 512);
        assert_eq!(align_of::<NvmmX64StateFpu>(), 16);
        assert_eq!(size_of::<NvmmX64State>(), 1008);
        assert_eq!(align_of::<NvmmX64State>(), 16);
        assert_eq!(offset_of!(NvmmX64State, fpu), 496);
    }
}
