use log::{debug, warn};
use std::time::Instant;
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
    // Store pending interrupts (pin index) for Edge, to handle unmasking delay
    pending_edge: Vec<usize>,
    pub interrupt_evt: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

impl Ioapic {
    #[must_use]
    pub fn new(
        interrupt_evt: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    ) -> Self {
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
            interrupt_evt,
        }
    }

    pub fn set_id(&mut self, id: u8) {
        self.ioapicid = u32::from(id) << 24;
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
                        } else {
                            // Preserve RO bits if needed, but mostly RW
                            let old = self.redirect_table[index].lower;
                            // Remote IRR is RO?
                            let remote_irr = old & (1 << 14);
                            self.redirect_table[index].lower = (val & !(1 << 14)) | remote_irr;

                            let vector = self.redirect_table[index].vector();
                            log::debug!(
                                "IOAPIC: Guest wrote Redirection Entry for Pin {}. Vector: {}, Mask: {}, Trigger: {}, Polarity: {}, DestMode: {}, DeliveryMode: {}",
                                index,
                                vector,
                                self.redirect_table[index].mask(),
                                self.redirect_table[index].trigger_mode(),
                                self.redirect_table[index].polarity(),
                                self.redirect_table[index].destination_mode(),
                                self.redirect_table[index].delivery_mode()
                            );

                            debug!(
                                "IOAPIC: Write Pin {} Lower: {:#x} (Vec: {}, Mask: {}, Trig: {}, Pol: {})",
                                index,
                                val,
                                self.redirect_table[index].vector(),
                                self.redirect_table[index].mask(),
                                self.redirect_table[index].trigger_mode(),
                                self.redirect_table[index].polarity()
                            );

                            // Log Mask Change for Pin 2
                            if index == 2 && !self.redirect_table[index].mask() {
                                debug!(
                                    "IOAPIC: Pin 2 Unmasked! Pending Edge? {}",
                                    self.pending_edge.contains(&index)
                                );
                            }

                            // Check if unmasked and pending
                            if !self.redirect_table[index].mask()
                                && self.pending_edge.contains(&index)
                            {
                                debug!(
                                    "IOAPIC: Pin {} Unmasked with Pending Edge! (Vec {})",
                                    index,
                                    self.redirect_table[index].vector()
                                );
                                self.interrupt_evt.1.notify_one();
                            }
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
                log::debug!("IOAPIC: EOI for Vector {vector}, RemoteIRR cleared.");
            }
        }
    }

    pub fn signal_eoi(&mut self, vector: u8) {
        self.eoi(vector);
    }

    /// Diagnostic: Get human-readable state of a pin's redirection table entry.
    #[must_use]
    pub fn get_pin_state(&self, pin: usize) -> String {
        if pin >= NUM_IOAPIC_PINS {
            return format!("Pin {pin}: out of range");
        }
        let entry = &self.redirect_table[pin];
        let in_pending = self.pending_edge.contains(&pin);
        format!(
            "vec={} mask={} trigger={} remote_irr={} pending_edge={} level={}",
            entry.vector(),
            entry.mask(),
            if entry.trigger_mode() == 0 {
                "edge"
            } else {
                "level"
            },
            entry.remote_irr(),
            in_pending,
            self.irq_level[pin]
        )
    }
}

impl Default for Ioapic {
    fn default() -> Self {
        Self::new(std::sync::Arc::new((
            std::sync::Mutex::new(false),
            std::sync::Condvar::new(),
        )))
    }
}

impl Ioapic {
    /// Get pending level-triggered interrupts that are already In Service (RemoteIRR=True).
    /// This helps detect lost interrupts that need re-injection.
    #[must_use]
    pub fn get_stuck_interrupts(&self) -> Vec<u8> {
        let mut result = Vec::new();
        // Check pins 0..24
        for i in 0..24 {
            let entry = &self.redirect_table[i];
            // Only care about Level triggered, Unmasked, RemoteIRR=True
            if entry.trigger_mode() == 1 && !entry.mask() && entry.remote_irr() {
                result.push(entry.vector());
            }
        }
        result
    }

    pub fn set_irq(&mut self, irq: usize, level: bool) {
        if irq >= 24 {
            // NUM_IOAPIC_PINS
            return;
        }

        let old_level = self.irq_level[irq];
        self.irq_level[irq] = level;

        let entry = &mut self.redirect_table[irq];

        if irq == 9 {
            log::debug!(
                "IOAPIC Set IRQ 9 (VirtIO Block): level={level}, mask={}, trigger={}, remote_irr={}, vector={}",
                entry.mask(),
                entry.trigger_mode(),
                entry.remote_irr(),
                entry.vector()
            );
        }

        if irq == 2 {
            // debug!("IOAPIC: Set IRQ 2 Level: {level}, Mask: {}", entry.mask());
        }

        // Edge Triggered
        if entry.trigger_mode() == 0 {
            if level && !old_level {
                // Rising Edge -> Store pending (even if masked, to support delayed delivery)
                if self.pending_edge.contains(&irq) {
                    // debug!("IOAPIC: Rising Edge on Pin {irq} (Vec {}). Already buffered.", entry.vector());
                    // If already buffered and unmasked, maybe notify again just in case?
                    if !entry.mask() {
                        self.interrupt_evt.1.notify_one();
                    }
                } else {
                    if entry.vector() != 0 {
                        // debug!("IOAPIC: Rising Edge on Pin {irq} (Vec {}). Buffering.", entry.vector());
                    }
                    self.pending_edge.push(irq);
                    // Unmasked pending edge interrupt? Notify!
                    if !entry.mask() {
                        self.interrupt_evt.1.notify_one();
                    }
                }
            }
        } else {
            // Level Triggered

            // Notify if asserted, unmasked, and not in service
            if level && !entry.mask() && !entry.remote_irr() {
                self.interrupt_evt.1.notify_one();
            }
        }

        if level {
            // Assert line
            self.pending_level[irq] = true;
        } else {
            self.pending_level[irq] = false;
        }
    }

    /// Returns true if the given pin has a pending edge interrupt.
    #[must_use]
    pub fn has_pending_edge(&self, irq: usize) -> bool {
        self.pending_edge.contains(&irq)
    }

    /// Returns true if there are pending interrupts without consuming them.
    /// Use this when IF=0 to check if we need to request `INT_READY`.
    #[must_use]
    pub fn has_pending_interrupts(&self) -> bool {
        // Check for pending edge-triggered interrupts on unmasked pins
        for &irq in &self.pending_edge {
            if !self.redirect_table[irq].mask() {
                return true;
            }
        }
        // Check for pending level-triggered interrupts
        for (i, &is_asserted) in self.pending_level.iter().enumerate() {
            if is_asserted {
                let entry = &self.redirect_table[i];
                if entry.trigger_mode() == 1 && !entry.mask() && !entry.remote_irr() {
                    if i == 9 {
                        static mut LAST_PIN9_LOG: Option<Instant> = None;
                        let now = Instant::now();
                        let should_log = unsafe {
                            match LAST_PIN9_LOG {
                                Some(last) => now.duration_since(last).as_millis() >= 100,
                                None => true,
                            }
                        };
                        if should_log {
                            log::debug!(
                                "IOAPIC: Pin 9 is PENDING (Level, Unmasked, NoRemoteIRR) -> requesting window"
                            );
                            unsafe {
                                LAST_PIN9_LOG = Some(now);
                            }
                        }
                    }
                    return true;
                }
            }
        }
        false
    }

    /// Returns a list of pending interrupt vectors to inject.
    pub fn get_pending_interrupts(&mut self) -> Vec<u8> {
        let mut result = Vec::new();
        let mut next_pending_edge = Vec::new();

        // Process buffered edge interrupts
        // We take them all, filter by mask.
        // If unmasked -> deliver.
        // If masked -> keep in buffer (latch).
        for irq in self.pending_edge.drain(..) {
            let entry = &self.redirect_table[irq];
            if entry.mask() {
                // Still masked, keep it pending
                next_pending_edge.push(irq);
            } else {
                // Unmasked! Deliver it.
                result.push(entry.vector());
            }
        }
        self.pending_edge = next_pending_edge;

        // Add pending level triggered interrupts
        for (i, &is_asserted) in self.pending_level.iter().enumerate() {
            if is_asserted {
                let entry = &mut self.redirect_table[i];
                if entry.trigger_mode() == 1 && !entry.mask() && !entry.remote_irr() {
                    // Level: Set Remote IRR (In Service) upon delivery decision
                    // WORKAROUND: VirtIO Block (Pin 9) interrupt gets lost during injection/exit.
                    // If we set RemoteIRR, we deadlock because Guest never EOIs.
                    // By NOT setting RemoteIRR for Pin 9, we retry injection until Guest handles it and de-asserts the line.
                    if i == 9 {
                        log::debug!(
                            "IOAPIC: Delivering Level IRQ {} (Vec {}) (Workaround: No RemoteIRR).",
                            i,
                            entry.vector()
                        );
                    } else {
                        entry.set_remote_irr(true);
                        log::debug!(
                            "IOAPIC: Delivering Level IRQ {} (Vec {}). RemoteIRR set to TRUE.",
                            i,
                            entry.vector()
                        );
                    }
                    result.push(entry.vector());
                } else if i == 9 && entry.mask() {
                    // Diagnostic for stuck IRQ 9
                    static mut LOG_COUNT_9: usize = 0;
                    unsafe {
                        if LOG_COUNT_9 < 50 {
                            LOG_COUNT_9 += 1;
                            log::debug!(
                                "IOAPIC: Pin 9 Asserted but skipped. Mask: {}, Trigger: {}, RemoteIRR: {}, Vector: {}",
                                entry.mask(),
                                entry.trigger_mode(),
                                entry.remote_irr(),
                                entry.vector()
                            );
                        }
                    }
                }
            }
        }
        if !result.is_empty() {
            log::debug!("IOAPIC: Pending interrupts: {result:?}");
        }
        result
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
