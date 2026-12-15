use crate::system::backend::HypervisorBackend;
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;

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
        log::debug!("PIC: set_irq(irq={irq}, level={level})");
        unsafe {
            let _ = self
                .backend
                .vpic_set_irq(&mut *self.machine, i32::from(irq), level);
            let _ = self
                .backend
                .vioapic_set_irq(&mut *self.machine, i32::from(irq), level);
        }
    }

    pub fn send_msi(&self, addr: u64, data: u32) {
        log::debug!("PIC/vLAPIC: send_msi(addr={addr:#x}, data={data:#x})");
        unsafe {
            if let Err(e) = self.backend.vlapic_msi(&mut *self.machine, addr, data) {
                log::warn!("nvmm_vlapic_msi({addr:#x}, {data:#x}) failed: {e}");
            }
        }
    }

    pub fn peek_external_interrupt(&mut self) -> Option<u8> {
        None
    }

    pub fn get_external_interrupt(&mut self) -> Option<u8> {
        None
    }

    #[must_use]
    pub fn get_master_state(&self) -> u8 {
        0
    }
}

impl<B: HypervisorBackend> MutDevicePio for Pic<B> {
    fn pio_read(&mut self, base: PioAddress, offset: u16, data: &mut [u8]) {
        if data.len() != 1 {
            return;
        }
        let port = base.0 + offset;
        unsafe {
            if let Ok(val) = self.backend.vpic_read(&mut *self.machine, u32::from(port)) {
                data[0] = val;
            }
        }
    }

    fn pio_write(&mut self, base: PioAddress, offset: u16, data: &[u8]) {
        if data.len() != 1 {
            return;
        }
        let val = data[0];
        let port = base.0 + offset;
        unsafe {
            let _ = self
                .backend
                .vpic_write(&mut *self.machine, u32::from(port), val);
        }
    }
}
