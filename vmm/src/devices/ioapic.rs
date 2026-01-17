// Ported from Crosvm
use log::warn;
use vm_device::MutDeviceMmio;
use vm_device::bus::{MmioAddress, MmioAddressOffset};
use zerocopy::{AsBytes, FromBytes, FromZeroes};

const IOAPIC_VERSION_ID: u32 = 0x00000020;
pub const IOAPIC_BASE_ADDRESS: u64 = 0xfec00000;
pub const IOAPIC_MEM_LENGTH_BYTES: u64 = 0x100;

// Register offsets
const IOREGSEL_OFF: u64 = 0x0;
const IOWIN_OFF: u64 = 0x10;
const IOEOIR_OFF: u64 = 0x40;

// Constants for IOAPIC direct register offset.
const IOAPIC_REG_ID: u8 = 0x00;
const IOAPIC_REG_VERSION: u8 = 0x01;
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

pub struct Ioapic {
    ioregsel: u8,
    ioapicid: u32,
    redirect_table: [RedirectionEntry; NUM_IOAPIC_PINS],
    irq_level: [bool; NUM_IOAPIC_PINS],
    // Store pending interrupts (vector)
    pending_level: [bool; NUM_IOAPIC_PINS],
    pending_edge: Vec<u8>,
}

impl Ioapic {
    #[must_use]
    pub fn new() -> Self {
        let mut redirect_table = [RedirectionEntry::default(); NUM_IOAPIC_PINS];
        for entry in &mut redirect_table {
            entry.lower |= 1 << 16; // Masked by default
        }

        Self {
            ioregsel: 0,
            ioapicid: 0,
            redirect_table,
            irq_level: [false; NUM_IOAPIC_PINS],
            pending_level: [false; NUM_IOAPIC_PINS],
            pending_edge: Vec::new(),
        }
    }
}

// ... read_register / write_register implementation ...

impl Ioapic {
    fn read_register(&self) -> u32 {
        match self.ioregsel {
            IOAPIC_REG_ID => self.ioapicid,
            IOAPIC_REG_VERSION => ((NUM_IOAPIC_PINS - 1) as u32) << 16 | IOAPIC_VERSION_ID,
            IOAPIC_REG_ARBITRATION_ID => 0,
            _ => {
                let sel = u64::from(self.ioregsel);
                if sel >= IOWIN_OFF {
                    let index = ((sel - IOWIN_OFF) / 2) as usize;
                    if index < NUM_IOAPIC_PINS {
                        let is_upper = (sel - IOWIN_OFF) % 2 == 1;
                        if is_upper {
                            self.redirect_table[index].upper
                        } else {
                            self.redirect_table[index].lower
                        }
                    } else {
                        !0
                    }
                } else {
                    !0
                }
            }
        }
    }

    fn write_register(&mut self, val: u32) {
        let sel = u64::from(self.ioregsel);
        match sel {
            _ if sel == u64::from(IOAPIC_REG_ID) => self.ioapicid = val & 0x0F000000,
            _ if sel == u64::from(IOAPIC_REG_VERSION)
                || sel == u64::from(IOAPIC_REG_ARBITRATION_ID) => {}
            IOEOIR_OFF => self.eoi(val as u8),
            _ => {
                if sel >= IOWIN_OFF {
                    let index = ((sel - IOWIN_OFF) / 2) as usize;
                    if index < NUM_IOAPIC_PINS {
                        let is_upper = (sel - IOWIN_OFF) % 2 == 1;
                        if is_upper {
                            self.redirect_table[index].upper = val;
                            eprintln!(
                                "IOAPIC: Write Pin {} Upper: {:#x} (DestID: {})",
                                index,
                                val,
                                self.redirect_table[index].destination_id()
                            );
                        } else {
                            // Preserve RO bits if needed, but mostly RW
                            let old = self.redirect_table[index].lower;
                            // Remote IRR is RO?
                            let remote_irr = old & (1 << 14);
                            self.redirect_table[index].lower = (val & !(1 << 14)) | remote_irr;

                            eprintln!(
                                "IOAPIC: Write Pin {} Lower: {:#x} (Vec: {}, Mask: {}, Trig: {}, Pol: {})",
                                index,
                                val,
                                self.redirect_table[index].vector(),
                                self.redirect_table[index].mask(),
                                self.redirect_table[index].trigger_mode(),
                                self.redirect_table[index].polarity()
                            );
                        }
                    }
                }
            }
        }
    }

    fn eoi(&mut self, vector: u8) {
        for entry in &mut self.redirect_table {
            if entry.vector() == vector && entry.trigger_mode() == 1 {
                // Level: EOI clears Remote IRR
                entry.set_remote_irr(false);
            }
        }
    }
}

impl Default for Ioapic {
    fn default() -> Self {
        Self::new()
    }
}

impl Ioapic {
    pub fn set_irq(&mut self, irq: usize, level: bool) {
        if irq >= NUM_IOAPIC_PINS {
            return;
        }

        let old_level = self.irq_level[irq];
        self.irq_level[irq] = level;

        let entry = &mut self.redirect_table[irq];

        if entry.mask() {
            return;
        }

        // Edge Triggered
        if entry.trigger_mode() == 0 {
            if level && !old_level {
                // Rising Edge -> Store pending
                self.pending_edge.push(entry.vector());
            }
        } else {
            // Level Triggered
            if level {
                // Assert line
                self.pending_level[irq] = true;
            } else {
                self.pending_level[irq] = false;
            }
        }
    }

    /// Returns a list of pending interrupt vectors to inject.
    pub fn get_pending_interrupts(&mut self) -> Vec<u8> {
        let mut pending = std::mem::take(&mut self.pending_edge);

        // Add pending level triggered interrupts
        for (i, &is_asserted) in self.pending_level.iter().enumerate() {
            if is_asserted {
                let entry = &mut self.redirect_table[i];
                if !entry.mask() && !entry.remote_irr() {
                    // Level: Set Remote IRR (In Service) upon delivery decision
                    log::debug!(
                        "IOAPIC: Delivering level vector {}. Setting Remote IRR.",
                        entry.vector()
                    );
                    entry.set_remote_irr(true);
                    pending.push(entry.vector());
                }
            }
        }

        pending
    }
}

impl MutDeviceMmio for Ioapic {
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
            //            IOEOIR_OFF => self.eoi(val as u8), // This is typically a register Write to 0x40? check spec. IOEOIR is at offset 0x40.
            0x40 => self.eoi(val as u8),
            _ => warn!("IOAPIC Write unknown offset {offset:#x}"),
        }
    }
}
