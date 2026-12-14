use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;

const PM1_CNT_SLP_EN: u16 = 1 << 13;
const PM1_CNT_SLP_TYP_SHIFT: u16 = 10;
const PM1_CNT_SLP_TYP_MASK: u16 = 0x7;
const ACPI_S5_SLP_TYP: u16 = 5;

/// ACPI Power Management Emulator
/// Port 0x600: `PM1a_STS` (2 bytes)
/// Port 0x602: `PM1a_EN` (2 bytes)
/// Port 0x604: `PM1a_CNT` (2 bytes)
/// Port 0x608: `PM_TMR` (4 bytes)
pub struct AcpiPm {
    pm1a_sts: u16,
    pm1a_en: u16,
    pm1a_cnt: u16,
    start_time: Instant,
    shutdown_evt: Option<Arc<AtomicBool>>,
}

impl AcpiPm {
    #[must_use]
    pub fn new() -> Self {
        AcpiPm {
            pm1a_sts: 0,
            pm1a_en: 0,
            pm1a_cnt: 0,
            start_time: Instant::now(),
            shutdown_evt: None,
        }
    }

    #[must_use]
    pub fn with_shutdown_evt(shutdown_evt: Arc<AtomicBool>) -> Self {
        AcpiPm {
            shutdown_evt: Some(shutdown_evt),
            ..Self::new()
        }
    }

    fn get_tmr(&self) -> u32 {
        // PM_TMR runs at 3.579545 MHz
        let elapsed = self.start_time.elapsed().as_nanos();
        let ticks = (elapsed * 3579545) / 1_000_000_000;
        ticks as u32
    }
}

impl Default for AcpiPm {
    fn default() -> Self {
        Self::new()
    }
}

impl MutDevicePio for AcpiPm {
    fn pio_read(&mut self, _base: PioAddress, offset: u16, data: &mut [u8]) {
        match offset {
            0 => {
                // PM1a_STS
                if data.len() == 2 {
                    data.copy_from_slice(&self.pm1a_sts.to_le_bytes());
                } else if data.len() == 1 {
                    data[0] = (self.pm1a_sts & 0xFF) as u8;
                }
            }
            1 => {
                // PM1a_STS high byte
                if data.len() == 1 {
                    data[0] = (self.pm1a_sts >> 8) as u8;
                }
            }
            2 => {
                // PM1a_EN
                if data.len() == 2 {
                    data.copy_from_slice(&self.pm1a_en.to_le_bytes());
                } else if data.len() == 1 {
                    data[0] = (self.pm1a_en & 0xFF) as u8;
                }
            }
            3 => {
                // PM1a_EN high byte
                if data.len() == 1 {
                    data[0] = (self.pm1a_en >> 8) as u8;
                }
            }
            4 => {
                // PM1a_CNT
                if data.len() == 2 {
                    data.copy_from_slice(&self.pm1a_cnt.to_le_bytes());
                } else if data.len() == 1 {
                    data[0] = (self.pm1a_cnt & 0xFF) as u8;
                }
            }
            5 => {
                // PM1a_CNT high byte
                if data.len() == 1 {
                    data[0] = (self.pm1a_cnt >> 8) as u8;
                }
            }
            8..=11 => {
                // PM_TMR
                let tmr = self.get_tmr();
                let tmr_bytes = tmr.to_le_bytes();
                let off = (offset - 8) as usize;
                let len = data.len();
                if off + len <= 4 {
                    data.copy_from_slice(&tmr_bytes[off..off + len]);
                }
            }
            _ => {
                for b in data.iter_mut() {
                    *b = 0;
                }
            }
        }
    }

    fn pio_write(&mut self, _base: PioAddress, offset: u16, data: &[u8]) {
        match offset {
            0..=1 => {
                // `PM1a_STS` (Write 1 to clear)
                let mut val = 0u16;
                if data.len() == 2 {
                    val = u16::from_le_bytes([data[0], data[1]]);
                } else if data.len() == 1 {
                    if offset == 0 {
                        val = u16::from(data[0]);
                    } else {
                        val = u16::from(data[0]) << 8;
                    }
                }
                self.pm1a_sts &= !val;
            }
            2..=3 => {
                // `PM1a_EN`
                if data.len() == 2 {
                    self.pm1a_en = u16::from_le_bytes([data[0], data[1]]);
                } else if data.len() == 1 {
                    if offset == 2 {
                        self.pm1a_en = (self.pm1a_en & 0xFF00) | u16::from(data[0]);
                    } else {
                        self.pm1a_en = (self.pm1a_en & 0x00FF) | (u16::from(data[0]) << 8);
                    }
                }
            }
            4..=5 => {
                // PM1a_CNT
                if data.len() == 2 {
                    self.pm1a_cnt = u16::from_le_bytes([data[0], data[1]]);
                } else if data.len() == 1 {
                    if offset == 4 {
                        self.pm1a_cnt = (self.pm1a_cnt & 0xFF00) | u16::from(data[0]);
                    } else {
                        self.pm1a_cnt = (self.pm1a_cnt & 0x00FF) | (u16::from(data[0]) << 8);
                    }
                }
                let slp_typ = (self.pm1a_cnt >> PM1_CNT_SLP_TYP_SHIFT) & PM1_CNT_SLP_TYP_MASK;
                if (self.pm1a_cnt & PM1_CNT_SLP_EN) != 0 && slp_typ == ACPI_S5_SLP_TYP {
                    log::info!("ACPI PM: S5 poweroff requested (PM1a_CNT={:#x})", self.pm1a_cnt);
                    if let Some(evt) = &self.shutdown_evt {
                        evt.store(true, Ordering::SeqCst);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_acpi_pm_s5_poweroff_sets_shutdown_evt() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut pm = AcpiPm::with_shutdown_evt(shutdown.clone());

        // Non-sleep write must not trigger shutdown
        pm.pio_write(PioAddress(0x600), 4, &0x0001u16.to_le_bytes());
        assert!(!shutdown.load(Ordering::SeqCst));

        // SLP_EN (bit 13) | SLP_TYPa = 5 (bits 12:10) -> 0x3400
        let s5_cmd: u16 = PM1_CNT_SLP_EN | (ACPI_S5_SLP_TYP << PM1_CNT_SLP_TYP_SHIFT);
        pm.pio_write(PioAddress(0x600), 4, &s5_cmd.to_le_bytes());
        assert!(shutdown.load(Ordering::SeqCst));
    }
}
