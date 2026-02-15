use std::time::Instant;
use vm_device::MutDeviceMmio;
use vm_device::bus::MmioAddress;

// LAPIC Register Offsets
pub const APIC_ID: u64 = 0x20;
pub const APIC_VER: u64 = 0x30;
pub const APIC_TPR: u64 = 0x80;
pub const APIC_EOI: u64 = 0xB0;
pub const APIC_LDR: u64 = 0xD0;
pub const APIC_DFR: u64 = 0xE0;
pub const APIC_SPIV: u64 = 0xF0;
pub const APIC_ICR_LOW: u64 = 0x300;
pub const APIC_ICR_HIGH: u64 = 0x310;
pub const APIC_LVT_TIMER: u64 = 0x320;
pub const APIC_LVT_THERMAL: u64 = 0x330;
pub const APIC_LVT_PERF: u64 = 0x340;
pub const APIC_LVT_LINT0: u64 = 0x350;
pub const APIC_LVT_LINT1: u64 = 0x360;
pub const APIC_LVT_ERROR: u64 = 0x370;
pub const APIC_TMICT: u64 = 0x380; // Initial Count
pub const APIC_TMCCT: u64 = 0x390; // Current Count
pub const APIC_TDCR: u64 = 0x3E0; // Divide Configuration
// AMD Extended Interrupt LVT
pub const APIC_EILVT0: u64 = 0x500;
pub const APIC_EILVT1: u64 = 0x510;
pub const APIC_EILVT2: u64 = 0x520;
pub const APIC_EILVT3: u64 = 0x530;

// Base Address (Default)
pub const APIC_BASE: u64 = 0xFEE0_0000;

// Timer Modes (Bits 17:18 in LVT Timer)
pub const APIC_LVT_TIMER_ONESHOT: u32 = 0 << 17;
pub const APIC_LVT_TIMER_PERIODIC: u32 = 1 << 17;
pub const APIC_LVT_TIMER_TSCDEADLINE: u32 = 2 << 17;

#[allow(dead_code)]
const LAPIC_FREQ_HZ: u64 = 1_000_000_000; // 1 GHz base for simplicity / calculation

use crate::devices::ioapic::Ioapic;
use crate::system::backend::HypervisorBackend;
use std::sync::{Arc, Mutex};

pub struct Lapic<B: HypervisorBackend> {
    machine: *mut B::MachineHandle,
    vcpu: *mut B::VcpuHandle,
    backend: Arc<B>,
    #[allow(dead_code)]
    ioapic: Option<Arc<Mutex<Ioapic<B>>>>,
}

unsafe impl<B: HypervisorBackend> Send for Lapic<B> {}
unsafe impl<B: HypervisorBackend> Sync for Lapic<B> {}

impl<B: HypervisorBackend> Lapic<B> {
    pub fn new(
        machine: *mut B::MachineHandle,
        vcpu: *mut B::VcpuHandle,
        backend: Arc<B>,
        ioapic: Option<Arc<Mutex<Ioapic<B>>>>,
    ) -> Self {
        Self {
            machine,
            vcpu,
            backend,
            ioapic,
        }
    }

    pub fn reset(&mut self) {
        // Kernels usually handle reset or we can write default values
        self.write_reg(APIC_ID, 0);
        self.write_reg(APIC_SPIV, 0xFF);
        // ... more if needed
    }

    #[must_use]
    pub fn read_reg(&self, offset: u64) -> u32 {
        unsafe {
            self.backend
                .vlapic_read(&mut *self.machine, &mut *self.vcpu, offset)
                .unwrap_or(0) as u32
        }
    }

    pub fn write_reg(&mut self, offset: u64, val: u32) {
        unsafe {
            let _ = self.backend.vlapic_write(
                &mut *self.machine,
                &mut *self.vcpu,
                offset,
                u64::from(val),
            );
        }
    }

    // These are now handled by kernel or mapped to kernel calls
    pub fn set_in_service(&mut self, _vector: u8) {}
    pub fn clear_in_service(&mut self, _vector: u8) {}
    pub fn check_timer(&mut self) -> Option<u8> {
        None
    }
    #[must_use]
    pub fn peek_timer(&self) -> Option<Instant> {
        None
    }

    #[must_use]
    pub fn is_timer_expired(&self) -> bool {
        false
    }

    #[must_use]
    pub fn can_inject(&self, vector: u8) -> bool {
        let tpr = self.read_reg(APIC_TPR);
        let tpr_class = (tpr >> 4) & 0xF;
        let vector_class = u32::from(vector >> 4);
        vector_class > tpr_class
    }
}

impl<B: HypervisorBackend> MutDeviceMmio for Lapic<B> {
    fn mmio_read(&mut self, _base: MmioAddress, offset: u64, data: &mut [u8]) {
        let val = self.read_reg(offset);
        // Only support 4-byte reads for now
        if data.len() == 4 {
            data.copy_from_slice(&val.to_le_bytes());
        }
    }

    fn mmio_write(&mut self, _base: MmioAddress, offset: u64, data: &[u8]) {
        if data.len() == 4 {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(data);
            let val = u32::from_le_bytes(bytes);
            self.write_reg(offset, val);
        }
    }
}
