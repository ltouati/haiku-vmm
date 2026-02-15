use crate::system::backend::HypervisorBackend;
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;

const PIC_MASTER_CMD: u16 = 0x20;
const PIC_MASTER_DATA: u16 = 0x21;
const PIC_SLAVE_CMD: u16 = 0xA0;
const PIC_SLAVE_DATA: u16 = 0xA1;
#[allow(dead_code)]
const PIC_ELCR1: u16 = 0x4D0;
#[allow(dead_code)]
const PIC_ELCR2: u16 = 0x4D1;

pub struct Pic<B: HypervisorBackend> {
    machine: *mut B::MachineHandle,
    backend: std::sync::Arc<B>,
}

unsafe impl<B: HypervisorBackend> Send for Pic<B> {}
unsafe impl<B: HypervisorBackend> Sync for Pic<B> {}

impl<B: HypervisorBackend> Pic<B> {
    pub fn new(machine: *mut B::MachineHandle, backend: std::sync::Arc<B>) -> Self {
        Pic { machine, backend }
    }

    pub fn set_irq(&mut self, irq: u8, level: bool) {
        unsafe {
            let _ = self
                .backend
                .vpic_set_irq(&mut *self.machine, i32::from(irq), level);
        }
    }

    pub fn peek_external_interrupt(&mut self) -> Option<u8> {
        // Kernel handles this
        None
    }

    pub fn get_external_interrupt(&mut self) -> Option<u8> {
        // Kernel handles this
        None
    }

    #[must_use]
    pub fn get_master_state(&self) -> u8 {
        // Stub for now, used in linux.rs for diagnostics
        0
    }
}

impl<B: HypervisorBackend> MutDevicePio for Pic<B> {
    fn pio_read(&mut self, _base: PioAddress, offset: u16, data: &mut [u8]) {
        if data.len() != 1 {
            return;
        }
        let port = match offset {
            0 => PIC_MASTER_CMD,
            1 => PIC_MASTER_DATA,
            0x80 => PIC_SLAVE_CMD,
            0x81 => PIC_SLAVE_DATA,
            _ => return,
        };
        unsafe {
            if let Ok(val) = self.backend.vpic_read(&mut *self.machine, u32::from(port)) {
                data[0] = val;
            }
        }
    }

    fn pio_write(&mut self, _base: PioAddress, offset: u16, data: &[u8]) {
        if data.len() != 1 {
            return;
        }
        let port = match offset {
            0 => PIC_MASTER_CMD,
            1 => PIC_MASTER_DATA,
            0x80 => PIC_SLAVE_CMD,
            0x81 => PIC_SLAVE_DATA,
            _ => return,
        };
        unsafe {
            let _ = self
                .backend
                .vpic_write(&mut *self.machine, u32::from(port), data[0]);
        }
    }
}
