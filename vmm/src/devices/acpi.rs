use crate::devices::pci::PciDevice;
use log::debug;
use std::sync::Mutex;
use std::time::Instant;
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;
use vm_device::device_manager::IoManager;

const PM1_STS: u16 = 0;
const PM1_EN: u16 = 2;
const PM1_CNT: u16 = 4;
const PM_T: u16 = 8;

const VENDOR_ID: u16 = 0x8086; // Intel
const DEVICE_ID: u16 = 0x7113; // PIIX4 ACPI

pub struct AcpiDevice {
    pm1_status: u16,
    pm1_enable: u16,
    pm1_cnt: u16,
    start_time: Instant,
}

impl Default for AcpiDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl AcpiDevice {
    #[must_use]
    pub fn new() -> Self {
        Self {
            pm1_status: 0,
            pm1_enable: 0,
            pm1_cnt: 0x01, // ACPI Enabled?
            start_time: Instant::now(),
        }
    }

    fn get_pm_timer(&self) -> u32 {
        let elapsed = self.start_time.elapsed();
        // 3.579545 MHz
        let ticks = (elapsed.as_secs_f64() * 3_579_545.0) as u32;
        ticks & 0xFFFFFF // 24-bit timer
    }
}

impl PciDevice for AcpiDevice {
    fn read_config(&mut self, offset: u32, _len: usize) -> u32 {
        match offset {
            0x00 => (u32::from(DEVICE_ID) << 16) | u32::from(VENDOR_ID),
            0x08 => 0x0680_0000, // Class: Bridge, Subclass: Other, Rev: 0
            _ => 0,
        }
    }

    fn write_config(&mut self, offset: u32, val: u32, _len: usize, _io_mgr: &Mutex<IoManager>) {
        debug!("ACPI PCI Config WRITE: offset={offset:#x}, val={val:#x}");
    }
}

impl MutDevicePio for AcpiDevice {
    fn pio_read(&mut self, _base: PioAddress, offset: u16, data: &mut [u8]) {
        debug!("ACPI READ: offset={offset} len={}", data.len());
        let addr = offset;
        match addr {
            PM1_STS | 1 => {
                // PM1_STS
                let val = self.pm1_status.to_le_bytes();
                data.copy_from_slice(&val[(addr - PM1_STS) as usize..data.len()]);
            }
            PM1_EN | 3 => {
                // PM1_EN
                let val = self.pm1_enable.to_le_bytes();
                data.copy_from_slice(&val[(addr - PM1_EN) as usize..data.len()]);
            }
            PM1_CNT | 5 => {
                // PM1_CNT
                let val = self.pm1_cnt.to_le_bytes();
                data.copy_from_slice(&val[(addr - PM1_CNT) as usize..data.len()]);
            }
            PM_T..=11 => {
                // PM_TMR
                let val = self.get_pm_timer().to_le_bytes();
                data.copy_from_slice(&val[(addr - PM_T) as usize..data.len()]);
            }
            _ => {
                data.fill(0xFF);
            }
        }
    }

    fn pio_write(&mut self, _base: PioAddress, offset: u16, data: &[u8]) {
        let addr = offset;
        let val = if data.len() == 2 {
            u16::from_le_bytes([data[0], data[1]])
        } else if data.len() == 1 {
            u16::from(data[0])
        } else {
            0
        };

        match addr {
            PM1_STS..=1 => {
                // PM1_STS: Write 1 to clear
                self.pm1_status &= !val;
                debug!("ACPI PM1_STS write: {val:#x}");
            }
            PM1_EN..=3 => {
                // PM1_EN
                self.pm1_enable = val;
                debug!("ACPI PM1_EN write: {val:#x}");
            }
            PM1_CNT..=5 => {
                // PM1_CNT
                self.pm1_cnt = val;
                debug!("ACPI PM1_CNT write: {val:#x}");

                // Bit 13 is SLP_EN (Sleep Enable)
                // Bits 10-12 is SLP_TYP (Sleep Type)
                if (val & (1 << 13)) != 0 {
                    let slp_typ = (val >> 10) & 0x7;
                    debug!("ACPI Sleep Requested: SlpTyp={slp_typ}");
                    if slp_typ == 0 {
                        // Soft Off (S5) - usually 0 in DSDT
                        debug!("ACPI Soft Off (S5) requested. Shutting down.");
                        std::process::exit(0);
                    }
                }
            }
            _ => {}
        }
    }
}
