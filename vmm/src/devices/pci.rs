use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;
use vm_device::device_manager::IoManager;

pub trait PciDevice: Send + Sync {
    fn read_config(&mut self, offset: u32, len: usize) -> u32;
    fn write_config(&mut self, offset: u32, val: u32, len: usize, io_mgr: &RwLock<IoManager>);
}

/// PCI Host Controller (Bus 0)
/// Handles Config Space Access (0xCF8, 0xCFC).
pub struct PciHost {
    config_addr: u32,
    devices: BTreeMap<u8, Arc<Mutex<dyn PciDevice>>>, // Device ID -> Device
    io_mgr: Arc<RwLock<IoManager>>,
    isa_bridge: Arc<Mutex<IsaBridge>>,
}

impl PciHost {
    #[must_use]
    pub fn new(io_mgr: Arc<RwLock<IoManager>>) -> Self {
        let isa_bridge = Arc::new(Mutex::new(IsaBridge::new()));
        let mut host = Self {
            config_addr: 0,
            devices: BTreeMap::new(),
            io_mgr,
            isa_bridge: isa_bridge.clone(),
        };

        // 00:00.0 Host Bridge
        host.add_device(0, Arc::new(Mutex::new(HostBridge::new())));

        // 00:01.0 ISA Bridge
        host.add_device(1, isa_bridge);

        host
    }

    pub fn add_device(&mut self, dev_id: u8, device: Arc<Mutex<dyn PciDevice>>) {
        self.devices.insert(dev_id, device);
    }

    #[must_use]
    pub fn route_pci_irq(&self, dev_id: u8, pin: u8) -> u8 {
        // pin: 0=A, 1=B, 2=C, 3=D (Legacy INTx)
        // v86 logic:
        // var pin = (space[0x3C >>> 2] >> 8 & 0xFF) - 1; (This is passed as `pin`)
        // var device = (pci_id >> 3) - 1 & 0xFF; (This implies dev_id is normalized? Passing raw dev_id)
        // var parent_pin = pin + device & 3;
        // var irq = this.isa_bridge_space8[0x60 + parent_pin];

        // We assume dev_id is slot number (e.g. 3 for 00:03.0).
        // v86 subtracts 1 from device? "device = (pci_id >> 3) - 1".
        // Let's assume input dev_id is the slot.
        // If dev_id=3 (Console), pin=0 (INTA).
        // parent_pin = (0 + 3 - 1) % 4 = 2. -> PIRQ C? or piracy?
        // Let's copy v86 exact logic assuming dev_id is passed same way.
        // dev_id in pci.rs is the key in map, derived from (config_addr >> 11) & 0x1F.
        // This is the Slot ID.
        let device_slot_minus_1 = dev_id.wrapping_sub(1);
        let parent_pin = (pin + device_slot_minus_1) & 3;

        let isa = self.isa_bridge.lock().expect("ISA Bridge Lock");
        isa.get_pirq(parent_pin as usize)
    }
}

pub struct HostBridge {
    config: [u8; 256],
}

impl Default for HostBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl HostBridge {
    #[must_use]
    pub fn new() -> Self {
        let mut config = [0u8; 256];
        // 00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)
        // 0x86, 0x80, 0x37, 0x12, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
        let init_vals = [
            0x86, 0x80, 0x37, 0x12, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x06, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // PAM0 at 0x59 = 0x10
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        config[..init_vals.len()].copy_from_slice(&init_vals);
        Self { config }
    }
}

impl PciDevice for HostBridge {
    fn read_config(&mut self, offset: u32, len: usize) -> u32 {
        let offset = offset as usize;
        let mut val = 0;
        for i in 0..len {
            if offset + i < 256 {
                val |= u32::from(self.config[offset + i]) << (i * 8);
            }
        }
        val
    }

    fn write_config(&mut self, offset: u32, val: u32, len: usize, _io_mgr: &RwLock<IoManager>) {
        if len == 0 || len > 4 {
            return;
        }
        let offset = offset as usize;
        for i in 0..len {
            let pos = offset + i;
            let byte = (val >> (i * 8)) as u8;
            match pos {
                0x04..=0x05 | 0x0C..=0x0D | 0x59..=0x5F => self.config[pos] = byte,
                0x06..=0x07 => self.config[pos] &= !byte, // RW1C status bits
                _ => {}
            }
        }
    }
}

pub struct IsaBridge {
    config: [u8; 256],
}

impl Default for IsaBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl IsaBridge {
    #[must_use]
    pub fn new() -> Self {
        let mut config = [0u8; 256];
        // 00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]
        let init_vals = [
            0x86, 0x80, 0x00, 0x70, 0x07, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0x06, 0x00, 0x00,
            0x00, 0x00,
        ];
        config[..init_vals.len()].copy_from_slice(&init_vals);

        // PIRQ Routing Control (0x60..0x63)
        // v86 Defaults:
        // 0x60 (PIRQA) -> 0x0A (IRQ 10)
        // 0x61 (PIRQB) -> 0x0B (IRQ 11)
        // 0x62 (PIRQC) -> 0x0A (IRQ 10)
        // 0x63 (PIRQD) -> 0x0B (IRQ 11)
        config[0x60] = 0x0A; // PIRQ A -> IRQ 10
        config[0x61] = 0x05; // PIRQ B -> IRQ 5  (Console)
        config[0x62] = 0x0A; // PIRQ C -> IRQ 10 (RNG)
        config[0x63] = 0x09; // PIRQ D -> IRQ 9  (Block)

        Self { config }
    }

    #[must_use]
    pub fn get_pirq(&self, index: usize) -> u8 {
        // PIIX3 PIRQ Routing Control: 0x60-0x63
        // index 0=PIRQA, 1=PIRQB, 2=PIRQC, 3=PIRQD
        if index < 4 {
            self.config[0x60 + index]
        } else {
            0
        }
    }
}

impl PciDevice for IsaBridge {
    fn read_config(&mut self, offset: u32, len: usize) -> u32 {
        let offset = offset as usize;
        let mut val = 0;
        for i in 0..len {
            if offset + i < 256 {
                val |= u32::from(self.config[offset + i]) << (i * 8);
            }
        }
        val
    }

    fn write_config(&mut self, offset: u32, val: u32, len: usize, _io_mgr: &RwLock<IoManager>) {
        if len == 0 || len > 4 {
            return;
        }
        let offset = offset as usize;
        for i in 0..len {
            let pos = offset + i;
            let byte = (val >> (i * 8)) as u8;
            match pos {
                0x04..=0x05 | 0x60..=0x63 => self.config[pos] = byte,
                0x06..=0x07 => self.config[pos] &= !byte, // RW1C status bits
                _ => {}
            }
        }
    }
}

impl MutDevicePio for PciHost {
    fn pio_read(&mut self, _base: PioAddress, offset: u16, data: &mut [u8]) {
        let offset = u64::from(offset); // Cast for internal logic if needed, or use u16
        if offset < 4 {
            // 0xCF8..0xCFB - Address Port
            let val = self.config_addr.to_le_bytes();
            for (i, byte_ref) in data.iter_mut().enumerate() {
                if offset as usize + i < 4 {
                    *byte_ref = val[offset as usize + i];
                } else {
                    *byte_ref = 0;
                }
            }
        } else if (4..8).contains(&offset) {
            // 0xCFC..0xCFF - Data Port
            // Enable Bit (31) must be set
            if self.config_addr & 0x8000_0000 == 0 {
                data.fill(0xFF); // Abort/Invalid
                return;
            }

            let bus = ((self.config_addr >> 16) & 0xFF) as u8;
            let dev = ((self.config_addr >> 11) & 0x1F) as u8;
            let func = ((self.config_addr >> 8) & 0x7) as u8;

            if bus != 0 || func != 0 {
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

                let bus = ((self.config_addr >> 16) & 0xFF) as u8;
                let dev = ((self.config_addr >> 11) & 0x1F) as u8;
                let func = ((self.config_addr >> 8) & 0x07) as u8;

                if (self.config_addr & 0x8000_0000) != 0 {
                    log::debug!(
                        "PCI Config READ: Bus={bus} Dev={dev} Func={func} Off={aligned_offset:#x} Val={dword_val:#x}"
                    );
                }

                // Copy requested length
                if data.len() <= bytes.len() {
                    data.copy_from_slice(&bytes[0..data.len()]);
                } else {
                    // Should not happen for standard IO
                    data.fill(0xFF);
                }
            } else {
                let aligned_offset = (self.config_addr & 0xFF) & 0xFC;
                log::debug!(
                    "PCI Config READ (Missing): Bus={bus} Dev={dev} Func={func} Off={aligned_offset:#x}"
                );
                data.fill(0xFF);
            }
        }
    }

    fn pio_write(&mut self, _base: PioAddress, offset: u16, data: &[u8]) {
        let offset = u64::from(offset);
        if offset < 4 {
            // 0xCF8, 0xCF9, 0xCFA, 0xCFB - Address Port
            let mut current_bytes = self.config_addr.to_le_bytes();
            for (i, &b) in data.iter().enumerate() {
                if offset as usize + i < 4 {
                    current_bytes[offset as usize + i] = b;
                }
            }
            self.config_addr = u32::from_le_bytes(current_bytes);
        } else if (4..8).contains(&offset) {
            // 0xCFC..0xCFF - Data Port
            if self.config_addr & 0x8000_0000 == 0 {
                return;
            }
            let bus = ((self.config_addr >> 16) & 0xFF) as u8;
            let dev = ((self.config_addr >> 11) & 0x1F) as u8;
            let func = ((self.config_addr >> 8) & 0x7) as u8;

            if bus != 0 || func != 0 {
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

                // Log write
                log::debug!(
                    "PCI Config WRITE: Bus={bus} Dev={dev} Off={aligned_offset:#x} Val={val_to_write:#x} (len={})",
                    data.len()
                );

                // Clear masked bits and set new value
                dword_val &= !mask;
                dword_val |= val_to_write;

                // 3. Write Config (Aligned DWORD)
                guard.write_config(aligned_offset, dword_val, 4, &self.io_mgr);
            } else {
                log::debug!("PCI Config WRITE (Missing): Bus={bus} Dev={dev} Off={offset:#x}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pci_single_byte_write_0xcfc() {
        let io_mgr = Arc::new(RwLock::new(IoManager::new()));
        let mut host = PciHost::new(io_mgr);

        // Select Bus 0, Dev 1 (ISA Bridge), Func 0, Reg 0x60 (PIRQA)
        let addr: u32 = 0x8000_0000 | (1 << 11) | 0x60;
        host.pio_write(PioAddress(0xCF8), 0, &addr.to_le_bytes());

        // Write a single byte to 0xCFC (offset 4)
        host.pio_write(PioAddress(0xCF8), 4, &[0x0B]);

        // Read it back
        let mut read_back = [0u8; 1];
        host.pio_read(PioAddress(0xCF8), 4, &mut read_back);
        assert_eq!(read_back[0], 0x0B);
    }
}
