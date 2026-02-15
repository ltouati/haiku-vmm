use std::io;
use std::sync::mpsc::Sender;
use vm_superio::Trigger;

/// Events sent over the interrupt channel.
#[derive(Debug, Clone)]
pub enum IrqEvent {
    /// Pulse an IRQ (Assert then Deassert immediately).
    Pulse(u8),
    /// Assert an IRQ line (Level 1).
    Assert(u8),
    /// Deassert an IRQ line (Level 0).
    Deassert(u8),
}

/// A Trigger implementation that sends an `IrqEvent::Pulse` to a channel.
/// Used by devices (like Serial) to signal interrupts without locking the PIC directly.
pub struct ChannelTrigger {
    sender: Sender<IrqEvent>,
    irq: u8,
}

impl ChannelTrigger {
    #[must_use]
    pub fn new(sender: Sender<IrqEvent>, irq: u8) -> Self {
        Self { sender, irq }
    }
}

impl Trigger for ChannelTrigger {
    type E = io::Error;

    fn trigger(&self) -> Result<(), Self::E> {
        self.sender
            .send(IrqEvent::Pulse(self.irq))
            .map_err(|e| io::Error::other(format!("Failed to send IRQ: {e}")))
    }
}
