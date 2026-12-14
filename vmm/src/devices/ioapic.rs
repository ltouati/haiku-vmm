use vm_device::MutDeviceMmio;
use vm_device::bus::{MmioAddress, MmioAddressOffset};

pub const IOAPIC_BASE_ADDRESS: u64 = 0xfec00000;
pub const IOAPIC_MEM_LENGTH_BYTES: u64 = 0x100;

// Register offsets
const IOREGSEL_OFF: u64 = 0x0;
const IOWIN_OFF: u64 = 0x10;
const EOIR_OFF: u64 = 0x40;

use crate::system::backend::HypervisorBackend;
use std::sync::Arc;

pub struct Ioapic<B: HypervisorBackend> {
    machine: *mut B::MachineHandle,
    backend: Arc<B>,
    ioregsel: u8,
    pub interrupt_evt: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

unsafe impl<B: HypervisorBackend> Send for Ioapic<B> {}
unsafe impl<B: HypervisorBackend> Sync for Ioapic<B> {}

impl<B: HypervisorBackend> Ioapic<B> {
    #[must_use]
    pub fn new(machine: *mut B::MachineHandle, backend: Arc<B>) -> Self {
        Self {
            machine,
            backend,
            ioregsel: 0,
            interrupt_evt: std::sync::Arc::new((
                std::sync::Mutex::new(false),
                std::sync::Condvar::new(),
            )),
        }
    }

    pub fn set_id(&mut self, _id: u8) {}

    #[must_use]
    pub fn has_pending_edge(&self, _pin: usize) -> bool {
        false
    }

    #[must_use]
    pub fn get_pin_state(&self, _pin: usize) -> bool {
        false
    }
}

impl<B: HypervisorBackend> Ioapic<B> {
    fn read_register(&self) -> u32 {
        unsafe {
            self.backend
                .vioapic_read(&mut *self.machine, u32::from(self.ioregsel))
                .unwrap_or(0) as u32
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
            let _ = self.backend.vioapic_set_irq(
                &mut *self.machine,
                i32::try_from(irq).unwrap_or(0),
                level,
            );
        }
    }

    pub fn signal_eoi(&mut self, _vector: u8) {
        // Handled by kernel
    }

    #[must_use]
    pub fn has_pending_interrupts(&self) -> bool {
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
            EOIR_OFF => unsafe {
                let _ = self.backend.vioapic_write(
                    &mut *self.machine,
                    EOIR_OFF as u32,
                    u64::from(val & 0xFF),
                );
            },
            _ => log::trace!("IOAPIC Write unknown offset {offset:#x} = {val:#x}"),
        }
    }
}
