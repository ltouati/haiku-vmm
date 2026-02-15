use vm_device::MutDeviceMmio;
use vm_device::bus::{MmioAddress, MmioAddressOffset};
use zerocopy::{AsBytes, FromBytes, FromZeroes};

#[allow(dead_code)]
const IOAPIC_VERSION_ID: u32 = 0x00000020;
pub const IOAPIC_BASE_ADDRESS: u64 = 0xfec00000;
pub const IOAPIC_MEM_LENGTH_BYTES: u64 = 0x100;

// Register offsets
const IOREGSEL_OFF: u64 = 0x0;
const IOWIN_OFF: u64 = 0x10;
#[allow(dead_code)]
const IOEOIR_OFF: u64 = 0x40;

// Constants for IOAPIC direct register offset.
#[allow(dead_code)]
const IOAPIC_REG_ID: u8 = 0x00;
#[allow(dead_code)]
const IOAPIC_REG_VERSION: u8 = 0x01;
#[allow(dead_code)]
const IOAPIC_REG_ARBITRATION_ID: u8 = 0x02;

const NUM_IOAPIC_PINS: usize = 24;

#[derive(Debug, Default, Copy, Clone, FromBytes, AsBytes, FromZeroes)] // Added FromZeroes
#[repr(C)]
pub struct RedirectionEntry {
    lower: u32,
    upper: u32,
}

#[allow(dead_code)]
impl RedirectionEntry {
    fn vector(self) -> u8 {
        (self.lower & 0xFF) as u8
    }

    fn delivery_mode(self) -> u8 {
        ((self.lower >> 8) & 0x7) as u8
    }

    fn destination_mode(self) -> u8 {
        // 0: Physical, 1: Logical
        ((self.lower >> 11) & 0x1) as u8
    }

    fn delivery_status(self) -> u8 {
        ((self.lower >> 12) & 0x1) as u8
    }

    fn polarity(self) -> u8 {
        // 0: High active, 1: Low active
        ((self.lower >> 13) & 0x1) as u8
    }

    fn remote_irr(self) -> bool {
        (self.lower >> 14) & 0x1 != 0
    }

    fn set_remote_irr(&mut self, value: bool) {
        if value {
            self.lower |= 1 << 14;
        } else {
            self.lower &= !(1 << 14);
        }
    }

    fn trigger_mode(self) -> u8 {
        // 0: Edge, 1: Level
        ((self.lower >> 15) & 0x1) as u8
    }

    fn mask(self) -> bool {
        (self.lower >> 16) & 0x1 != 0
    }

    fn destination_id(self) -> u8 {
        ((self.upper >> 24) & 0xFF) as u8
    }
}

use crate::system::backend::HypervisorBackend;
use std::sync::Arc;

pub struct Ioapic<B: HypervisorBackend> {
    machine: *mut B::MachineHandle,
    backend: Arc<B>,
    ioregsel: u8,
    ioapicid: u32,
    // The following fields might be unused in kernel-backed mode but kept for structural compatibility
    #[allow(dead_code)]
    redirect_table: [RedirectionEntry; NUM_IOAPIC_PINS],
    #[allow(dead_code)]
    irq_level: [bool; NUM_IOAPIC_PINS],
    #[allow(dead_code)]
    pending_level: [bool; NUM_IOAPIC_PINS],
    #[allow(dead_code)]
    pending_edge: Vec<usize>,
    pub interrupt_evt: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

unsafe impl<B: HypervisorBackend> Send for Ioapic<B> {}
unsafe impl<B: HypervisorBackend> Sync for Ioapic<B> {}

impl<B: HypervisorBackend> Ioapic<B> {
    #[must_use]
    pub fn new(machine: *mut B::MachineHandle, backend: Arc<B>) -> Self {
        let mut redirect_table = [RedirectionEntry::default(); NUM_IOAPIC_PINS];
        for entry in &mut redirect_table {
            entry.lower |= 1 << 16; // Masked by default
        }

        Self {
            machine,
            backend,
            ioregsel: 0,
            ioapicid: 0,
            redirect_table,
            irq_level: [false; NUM_IOAPIC_PINS],
            pending_level: [false; NUM_IOAPIC_PINS],
            pending_edge: Vec::new(),
            interrupt_evt: std::sync::Arc::new((
                std::sync::Mutex::new(false),
                std::sync::Condvar::new(),
            )),
        }
    }

    pub fn set_id(&mut self, id: u8) {
        self.ioapicid = u32::from(id) << 24;
    }

    #[must_use]
    pub fn has_pending_edge(&self, _pin: usize) -> bool {
        false
    }

    #[must_use]
    pub fn get_pin_state(&self, _pin: usize) -> bool {
        false
    }
}

// ... read_register / write_register implementation ...

impl<B: HypervisorBackend> Ioapic<B> {
    fn read_register(&self) -> u32 {
        unsafe {
            self.backend
                .vioapic_read(&mut *self.machine, u32::from(self.ioregsel))
                .unwrap_or(0)
                .try_into()
                .unwrap()
        }
    }

    fn write_register(&mut self, val: u32) {
        unsafe {
            let _ = self.backend.vioapic_write(
                &mut *self.machine,
                u32::from(self.ioregsel),
                u64::from(val),
            );
        }
    }

    pub fn set_irq(&mut self, irq: usize, level: bool) {
        unsafe {
            let _ = self
                .backend
                .vioapic_set_irq(&mut *self.machine, i32::try_from(irq).unwrap_or(0), level);
        }
    }

    pub fn signal_eoi(&mut self, _vector: u8) {
        // Handled by kernel
    }

    #[must_use]
    pub fn has_pending_interrupts(&self) -> bool {
        // Kernel handles this, but userspace might need to know if it should request window.
        // For now, we return false and let the kernel handle it if it's full in-kernel.
        false
    }

    pub fn get_pending_interrupts(&mut self) -> Vec<u8> {
        Vec::new()
    }
}

impl<B: HypervisorBackend> MutDeviceMmio for Ioapic<B> {
    fn mmio_read(&mut self, _base: MmioAddress, offset: MmioAddressOffset, data: &mut [u8]) {
        if data.len() != 4 {
            return;
        }
        let val = match offset {
            IOREGSEL_OFF => u32::from(self.ioregsel),
            IOWIN_OFF => self.read_register(),
            _ => 0,
        };
        data.copy_from_slice(&val.to_le_bytes());
    }

    fn mmio_write(&mut self, _base: MmioAddress, offset: MmioAddressOffset, data: &[u8]) {
        if data.len() != 4 {
            return;
        }
        let val = u32::from_le_bytes(data.try_into().unwrap());
        match offset {
            IOREGSEL_OFF => self.ioregsel = val as u8,
            IOWIN_OFF => self.write_register(val),
            0x40 => {
                // EOI register write?
                // self.signal_eoi(val as u8);
            }
            _ => log::warn!("IOAPIC Write unknown offset {offset:#x}"),
        }
    }
}
