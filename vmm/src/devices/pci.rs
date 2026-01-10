use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;
use vm_device::device_manager::IoManager;

pub trait PciDevice: Send + Sync {
    fn read_config(&mut self, offset: u32, len: usize) -> u32;
    fn write_config(&mut self, offset: u32, val: u32, len: usize, io_mgr: &Mutex<IoManager>);
}

/// PCI Host Controller (Bus 0)
/// Handles Config Space Access (0xCF8, 0xCFC).
pub struct PciHost {
    config_addr: u32,
    devices: BTreeMap<u8, Arc<Mutex<dyn PciDevice>>>, // Device ID -> Device
    io_mgr: Arc<Mutex<IoManager>>,
}

impl PciHost {
    pub fn new(io_mgr: Arc<Mutex<IoManager>>) -> Self {
        Self {
            config_addr: 0,
            devices: BTreeMap::new(),
            io_mgr,
        }
    }

    pub fn add_device(&mut self, dev_id: u8, device: Arc<Mutex<dyn PciDevice>>) {
        self.devices.insert(dev_id, device);
    }
}

impl MutDevicePio for PciHost {
    fn pio_read(&mut self, _base: PioAddress, offset: u16, data: &mut [u8]) {
        let offset = u64::from(offset); // Cast for internal logic if needed, or use u16
        if offset == 0 {
            // 0xCF8 - Address Port
            let val = self.config_addr.to_le_bytes();
            data.copy_from_slice(&val[0..data.len()]);
        } else if (4..8).contains(&offset) {
            // 0xCFC..0xCFF - Data Port
            // Enable Bit (31) must be set
            if self.config_addr & 0x8000_0000 == 0 {
                data.fill(0xFF); // Abort/Invalid
                return;
            }

            let bus = ((self.config_addr >> 16) & 0xFF) as u8;
            let dev = ((self.config_addr >> 11) & 0x1F) as u8;
            // let _func = ((self.config_addr >> 8) & 0x07) as u8;
            // let _reg = (self.config_addr & 0xFC) as u32;

            if bus != 0 {
                data.fill(0xFF);
                return;
            }

            if let Some(device) = self.devices.get(&dev) {
                let mut guard = device.lock().expect("Poisoned PciDevice lock");

                // Address in Config Space:
                // self.config_addr & 0xFC gives Aligned DWORD register.
                // Port Offset (0..3) = offset - 4.
                // We always read the Aligned DWORD from the device.
                let aligned_offset = (self.config_addr & 0xFF) & 0xFC; // Ensure DWORD alignment
                let dword_val = guard.read_config(aligned_offset, 4);

                // Now extract bytes based on Port Offset
                let port_offset = (offset - 4) as usize;

                // Shift to get the bytes we want
                // Little Endian: Byte 0 is LSB.
                // If we want Byte 1 (Offset 5), we shift right by 8.
                let val_shifted = dword_val >> (port_offset * 8);
                let bytes = val_shifted.to_le_bytes();

                // Copy requested length
                if data.len() <= bytes.len() {
                    data.copy_from_slice(&bytes[0..data.len()]);
                } else {
                    // Should not happen for standard IO
                    data.fill(0xFF);
                }
            } else {
                data.fill(0xFF);
            }
        }
    }

    fn pio_write(&mut self, _base: PioAddress, offset: u16, data: &[u8]) {
        let offset = u64::from(offset);
        if offset == 0 {
            // 0xCF8
            if data.len() == 4 {
                self.config_addr = u32::from_le_bytes(data.try_into().unwrap());
            }
        } else if (4..8).contains(&offset) {
            // 0xCFC
            if self.config_addr & 0x8000_0000 == 0 {
                return;
            }
            let bus = ((self.config_addr >> 16) & 0xFF) as u8;
            let dev = ((self.config_addr >> 11) & 0x1F) as u8;

            if bus != 0 {
                return;
            }

            if let Some(device) = self.devices.get(&dev) {
                let mut guard = device.lock().expect("Poisoned PciDevice lock");

                // RMW Logic for robust partial writes
                let port_offset = (offset - 4) as u32;
                let byte_offset = ((self.config_addr & 0xFF) & 0xFC) | port_offset;
                let aligned_offset = byte_offset & !3;

                // 1. Read Current DWORD
                let mut dword_val = guard.read_config(aligned_offset, 4);

                // 2. Modify Bytes
                // Determine shift inside DWORD (0, 8, 16, 24)
                let shift = (byte_offset & 3) * 8;

                // Construct mask and value
                // data.len() is 1, 2, or 4.
                let mut mask = 0u32;
                let mut val_to_write = 0u32;

                for (i, &b) in data.iter().enumerate() {
                    let bit_shift = shift + (i as u32 * 8);
                    if bit_shift < 32 {
                        mask |= 0xFF << bit_shift;
                        val_to_write |= u32::from(b) << bit_shift;
                    }
                }

                // Clear masked bits and set new value
                dword_val &= !mask;
                dword_val |= val_to_write;

                // 3. Write Config (Aligned DWORD)
                guard.write_config(aligned_offset, dword_val, 4, &self.io_mgr);
            }
        }
    }
}
