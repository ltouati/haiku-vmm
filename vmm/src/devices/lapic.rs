use std::time::{Duration, Instant};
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

const LAPIC_FREQ_HZ: u64 = 1_000_000_000; // 1 GHz base for simplicity / calculation

use crate::devices::ioapic::Ioapic;
use std::sync::{Arc, Mutex};

pub struct Lapic {
    regs: [u32; 1024], // 4KB space, 4-byte registers
    timer_last_update: Instant,
    timer_target_expires: Option<Instant>,
    timer_period: Option<Duration>,
    ioapic: Option<Arc<Mutex<Ioapic>>>,
    isr: [u32; 8], // In-Service Register (256 bits)
    irr: [u32; 8], // Interrupt Request Register (256 bits)
}
impl Default for Lapic {
    fn default() -> Self {
        Self::new(None)
    }
}
impl Lapic {
    #[must_use]
    pub fn new(ioapic: Option<Arc<Mutex<Ioapic>>>) -> Self {
        let mut lapic = Lapic {
            regs: [0; 1024],
            timer_last_update: Instant::now(),
            timer_target_expires: None,
            timer_period: None,
            ioapic,
            isr: [0; 8],
            irr: [0; 8],
        };
        lapic.reset();
        lapic
    }

    pub fn reset(&mut self) {
        // default values
        self.regs[(APIC_VER / 4) as usize] = 0x50014; // Version 0x14, Max LVT 5
        self.regs[(APIC_SPIV / 4) as usize] = 0xFF; // Spurious Interrupt Vector (enabled)
        // Mask LVTs
        self.regs[(APIC_LVT_TIMER / 4) as usize] = 0x10000;
        self.regs[(APIC_LVT_THERMAL / 4) as usize] = 0x10000;
        self.regs[(APIC_LVT_PERF / 4) as usize] = 0x10000;
        self.regs[(APIC_LVT_LINT0 / 4) as usize] = 0x10000;
        self.regs[(APIC_LVT_LINT1 / 4) as usize] = 0x10000;
        self.regs[(APIC_LVT_ERROR / 4) as usize] = 0x10000;
        // Mask Extended LVTs (AMD)
        self.regs[(APIC_EILVT0 / 4) as usize] = 0x10000;
        self.regs[(APIC_EILVT1 / 4) as usize] = 0x10000;
        self.regs[(APIC_EILVT2 / 4) as usize] = 0x10000;
        self.regs[(APIC_EILVT3 / 4) as usize] = 0x10000;

        self.regs[(APIC_TMICT / 4) as usize] = 0;
        self.regs[(APIC_TMCCT / 4) as usize] = 0;
        self.regs[(APIC_TDCR / 4) as usize] = 0xB; // Divide by 1 (or whatever default)
    }

    #[must_use]
    pub fn read_reg(&self, offset: u64) -> u32 {
        let idx = (offset / 4) as usize;
        if idx >= self.regs.len() {
            return 0;
        }
        // Special handling for Current Count (TMCCT)
        let val = if offset == APIC_TMCCT {
            self.get_current_count()
        } else if (0x100..=0x17F).contains(&offset) {
            // ISR: 100H, 110H, ... 170H (32 bits each, 16-byte aligned)
            let reg_idx = ((offset - 0x100) / 16) as usize;
            if reg_idx < 8 { self.isr[reg_idx] } else { 0 }
        } else if (0x200..=0x27F).contains(&offset) {
            // IRR: 200H, 210H, ... 270H (32 bits each, 16-byte aligned)
            let reg_idx = ((offset - 0x200) / 16) as usize;
            if reg_idx < 8 { self.irr[reg_idx] } else { 0 }
        } else {
            self.regs[idx]
        };
        log::debug!("LAPIC Read: Offset {offset:#x}, Val {val:#x}");
        val
    }

    pub fn write_reg(&mut self, offset: u64, val: u32) {
        let idx = (offset / 4) as usize;
        if idx >= self.regs.len() {
            return;
        }

        log::debug!("LAPIC Write: Offset {offset:#x}, Val {val:#x}");

        match offset {
            APIC_TMICT => {
                log::debug!(
                    "LAPIC Timer Initial Count Set: {val} (TDCR={tdcr:#x})",
                    tdcr = self.regs[(APIC_TDCR / 4) as usize]
                );
                self.regs[idx] = val;
                self.update_timer(val);
            }
            APIC_LVT_TIMER | APIC_LVT_THERMAL | APIC_LVT_PERF | APIC_LVT_LINT0 | APIC_LVT_LINT1
            | APIC_LVT_ERROR => {
                self.regs[idx] = val;
            }
            APIC_SPIV => {
                // log::debug!("LAPIC SPIV Set: {:#x}", val);
                self.regs[idx] = val;
            }
            APIC_EOI => {
                // EOI (End of Interrupt)
                // Find highest priority ISR bit.
                // Scan 256 bits from 255 down to 0.
                let mut found_vector = None;
                for i in (0..8).rev() {
                    if self.isr[i] != 0 {
                        // Found non-zero u32
                        let val = self.isr[i];
                        // Find highest set bit in this u32
                        let bit = 31 - val.leading_zeros();
                        let vector = (i * 32) + bit as usize;
                        found_vector = Some(vector as u8);

                        // Clear the bit
                        self.isr[i] &= !(1 << bit);
                        break;
                    }
                }

                if let Some(vector) = found_vector {
                    log::debug!("LAPIC: EOI for Vector {vector}");
                    if let Some(mut io) = self.ioapic.as_ref().and_then(|i| i.lock().ok()) {
                        io.signal_eoi(vector);
                    }
                } else {
                    log::warn!("LAPIC: Spurious EOI (No ISR bit set)");
                }
            }
            APIC_TPR | APIC_DFR | APIC_LDR => {
                self.regs[idx] = val;
            }
            APIC_ICR_LOW | APIC_ICR_HIGH => {
                self.regs[idx] = val;
                // ICR writes trigger IPIs. We ignore these for now as we are single-VCPU,
                // but we must store them to avoid violating guest expectations.
            }
            0x100..=0x27F => {
                // ISR (0x100-0x170), TMR (0x180-0x1F0), IRR (0x200-0x270) are READ-ONLY.
                // VMWare panics if it sees writes to these "shadow" registers.
                log::warn!(
                    "LAPIC: Guest attempted illegal write to read-only register {offset:#x}"
                );
            }
            _ => {
                // Allow other writes for now, but log if they seem weird
                if offset % 16 != 0 {
                    log::warn!("LAPIC: Unaligned or unknown write to {offset:#x}");
                }
                self.regs[idx] = val;
            }
        }
    }

    pub fn set_in_service(&mut self, vector: u8) {
        let idx = (vector / 32) as usize;
        let bit = (vector % 32) as usize;
        self.isr[idx] |= 1 << bit;
        if vector != 48 && vector != 239 {
            log::debug!("LAPIC: Set ISR for Vector {vector}");
        }
    }

    pub fn clear_in_service(&mut self, vector: u8) {
        let idx = (vector / 32) as usize;
        let bit = (vector % 32) as usize;
        self.isr[idx] &= !(1 << bit);
        log::debug!("LAPIC: Cleared ISR for Vector {vector}");
    }

    fn get_current_count(&self) -> u32 {
        if let Some(expires) = self.timer_target_expires {
            let now = Instant::now();
            if now >= expires {
                return 0;
            }

            let remaining = expires - now;
            let ticks = (remaining.as_nanos() as u64 * LAPIC_FREQ_HZ) / 1_000_000_000;
            return ticks as u32;
        }
        0
    }

    fn update_timer(&mut self, initial_count: u32) {
        if initial_count == 0 {
            self.timer_target_expires = None;
            self.timer_period = None;
            return;
        }
        // Get divide factor from TDCR register
        let tdcr = self.regs[(APIC_TDCR / 4) as usize];
        let divide: u64 = match tdcr & 0b1011 {
            0b0000 => 2,
            0b0001 => 4,
            0b0010 => 8,
            0b0011 => 16,
            0b1000 => 32,
            0b1001 => 64,
            0b1010 => 128,
            0b1011 => 1,
            _ => 1,
        };
        // Period = (Initial * Divide) / Frequency
        let nanos = (u64::from(initial_count) * divide * 1_000_000_000) / LAPIC_FREQ_HZ;
        let period = Duration::from_nanos(nanos);

        log::error!(
            "LAPIC Timer Armed: InitCount={initial_count}, Divide={divide}, Period={period:?}"
        );

        self.timer_period = Some(period);
        self.timer_target_expires = Some(Instant::now() + period);
        self.timer_last_update = Instant::now();
    }

    #[must_use]
    pub fn peek_timer(&self) -> Option<Instant> {
        self.timer_target_expires
    }

    #[must_use]
    pub fn is_timer_expired(&self) -> bool {
        if let Some(expires) = self.timer_target_expires {
            Instant::now() >= expires
        } else {
            false
        }
    }

    pub fn check_timer(&mut self) -> Option<u8> {
        if let Some(expires) = self.timer_target_expires
            && Instant::now() >= expires
        {
            // Timer Expired!
            let lvt_timer = self.regs[(APIC_LVT_TIMER / 4) as usize];

            // Diagnostic: Log LVT Timer register state
            let masked = (lvt_timer & 0x10000) != 0;
            let vector = (lvt_timer & 0xFF) as u8;
            let mode = (lvt_timer >> 17) & 0x3;
            let now = Instant::now();
            log::error!(
                "LAPIC Timer check: LVT={lvt_timer:#x} vec={vector} masked={masked} mode={mode} expires@{:?}, now={:?}, diff={:?}",
                expires,
                now,
                if expires > now {
                    Some(expires - now)
                } else {
                    None
                }
            );

            if masked {
                log::debug!("LAPIC Timer expired but MASKED, suppressing.");
                // Still clear one-shot timer
                if mode == 0 {
                    self.timer_target_expires = None;
                } else if let Some(period) = self.timer_period {
                    self.timer_target_expires = Some(Instant::now() + period);
                }
                return None;
            }

            // CRITICAL FIX: Prevent injection of illegal vectors (0-15) which cause VMWare crashes.
            // Vectors 16-31 are reserved but 0-15 are definitely exceptions.
            if vector < 16 {
                log::warn!("LAPIC Timer expired with invalid vector {vector}, suppressing.");
                return None;
            }

            // Check TPR before returning
            if !self.can_inject(vector) {
                let tpr = self.regs[(APIC_TPR / 4) as usize];
                log::error!(
                    "LAPIC Timer expired but blocked by TPR (Vec {vector} <= TPR {tpr:#x})"
                );
                return None;
            }

            log::debug!("LAPIC Timer Expired! Vector: {vector}");

            if mode == 1 {
                // APIC_LVT_TIMER_PERIODIC
                if let Some(period) = self.timer_period {
                    self.timer_target_expires = Some(Instant::now() + period);
                }
            } else {
                self.timer_target_expires = None;
            }

            return Some(vector);
        }

        None
    }

    /// Check if a vector can be injected based on TPR.
    #[must_use]
    pub fn can_inject(&self, vector: u8) -> bool {
        let tpr = self.regs[(APIC_TPR / 4) as usize];
        let tpr_class = (tpr >> 4) & 0xF;
        let _tpr_sub = tpr & 0xF;

        let vector_class = u32::from(vector >> 4);
        let _vector_sub = u32::from(vector & 0xF);

        // "The processor does not accept interrupts with a priority class less than or equal to the TPR."
        // Ref: Intel SDM Vol 3A 10-24 (Task Priority Register)
        // Wait, strictly speaking: "Priority Class > TPR.Class" OR "Priority Class == TPR.Class && SubClass > TPR.SubClass"?
        // SDM says: "The processor performs a priority check by comparing the priority class of the interrupt with the priority class in the TPR. If the priority class of the interrupt is less than or equal to the TPR priority class, the interrupt is not accepted."
        // It seems it only compares the Class (Bits 4-7).

        vector_class > tpr_class
    }
}

impl MutDeviceMmio for Lapic {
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
