use crate::devices::pic::Pic;
use crate::system::backend::HypervisorBackend;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use vm_device::MutDevicePio;
use vm_device::bus::{PioAddress, PioAddressOffset};
use vm_superio::serial::NoEvents;
use vm_superio::{Serial, Trigger};

use crate::system::vmachine::vcpu::VcpuInjector;

/// Trigger that signals a PIC IRQ.
struct PicTrigger<B: HypervisorBackend> {
    pic: Arc<Mutex<Pic<B>>>,
    mcr: Arc<AtomicU8>,
    irq: u8,
    injector: Arc<Mutex<Option<VcpuInjector<B>>>>,
}

impl<B: HypervisorBackend> Trigger for PicTrigger<B> {
    type E = io::Error;
    fn trigger(&self) -> Result<(), Self::E> {
        // Only trigger an interrupt if OUT2 (bit 3 of MCR) is set
        let mcr_val = self.mcr.load(Ordering::Acquire);
        if (mcr_val & 0x08) == 0 {
            log::debug!("SERIAL: IRQ {} masked by MCR OUT2", self.irq);
            return Ok(());
        }

        let mut p = self
            .pic
            .lock()
            .map_err(|_| io::Error::other("Poisoned lock"))?;
        log::debug!("SERIAL: Asserting IRQ {}", self.irq);
        // Assert the IRQ line. The PIC will deassert it on the next EOI.
        p.set_irq(self.irq, true);

        // Kick the VCPU to process the interrupt
        if let Some(inj) = self.injector.lock().unwrap().as_ref() {
            let _ = inj.kick();
        }
        Ok(())
    }
}

/// Serial Console Wrapper using vm-superio.
pub struct SerialConsole<B: HypervisorBackend> {
    device: Serial<PicTrigger<B>, NoEvents, Box<dyn Write + Send>>,
    pic: Arc<Mutex<Pic<B>>>,
    mcr: Arc<AtomicU8>,
    irq: u8,
    injector: Arc<Mutex<Option<VcpuInjector<B>>>>,
}

pub struct AsyncStdout {
    tx: std::sync::mpsc::Sender<Vec<u8>>,
}

impl Default for AsyncStdout {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncStdout {
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut stdout = io::stdout();
            while let Ok(data) = rx.recv() {
                if let Err(e) = stdout.write_all(&data) {
                    log::error!("AsyncStdout write error: {e}");
                    break;
                }
                let _ = stdout.flush();
            }
        });
        Self { tx }
    }
}

impl Write for AsyncStdout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.tx.send(buf.to_vec()).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AsyncStdout thread receiver disconnected",
            ));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<B: HypervisorBackend> SerialConsole<B> {
    /// Create a new `SerialConsole` instance.
    #[must_use]
    pub fn new(pic: Arc<Mutex<Pic<B>>>, output: Option<Box<dyn Write + Send>>) -> Self {
        let out: Box<dyn Write + Send> = output.unwrap_or_else(|| Box::new(AsyncStdout::new()));
        let pic_clone = pic.clone();
        let irq = 4; // COM1
        let mcr = Arc::new(AtomicU8::new(0));
        let mcr_clone = mcr.clone();
        let injector = Arc::new(Mutex::new(None));
        let trigger = PicTrigger {
            pic: pic_clone,
            mcr: mcr_clone,
            irq,
            injector: injector.clone(),
        };

        Self {
            device: Serial::new(trigger, out),
            pic,
            mcr,
            irq,
            injector,
        }
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>) {
        *self.injector.lock().unwrap() = Some(injector);
    }

    pub fn queue_input(&mut self, data: &[u8]) {
        if let Err(e) = self.device.enqueue_raw_bytes(data) {
            log::error!("Failed to enqueue serial input: {e:?}");
        }
    }
}

impl<B: HypervisorBackend> MutDevicePio for SerialConsole<B> {
    fn pio_read(&mut self, _base: PioAddress, offset: PioAddressOffset, data: &mut [u8]) {
        if data.len() != 1 {
            return;
        }
        data[0] = self.device.read(offset as u8);

        if offset == 2 {
            log::debug!("SERIAL: Read IIR=0x{:x}", data[0]);
        }

        // Deassert IRQ on IIR (offset 2) or RBR (offset 0) read.
        // This is a safety measure for both edge and level triggered modes
        // to ensure the line is released when the guest acknowledges the source.
        if let Some(mut p) = self.pic.lock().ok().filter(|_| matches!(offset, 0 | 2)) {
            p.set_irq(self.irq, false);
        }
    }

    fn pio_write(&mut self, _base: PioAddress, offset: PioAddressOffset, data: &[u8]) {
        if data.len() != 1 {
            return;
        }

        if offset == 1 {
            log::debug!("SERIAL: Write IER = {:#x}", data[0]);
        } else if offset == 4 {
            log::debug!("SERIAL: Write MCR = {:#x}", data[0]);
            self.mcr.store(data[0], Ordering::Release);
        }

        // THRE (Transmitter Holding Register Empty) interrupt synthesis.
        // If the guest enables THRE interrupt (IER bit 1), real 8250s immediately
        // fire an interrupt if the THR is empty. vm-superio only fires on THR write.
        // We synthesize a direct IRQ assertion here to satisfy the 8250 probe.
        if offset == 1 && (data[0] & 0x02) != 0 {
            log::debug!("SERIAL: IER THRE enabled — synthesizing interrupt assertion");
            if let Ok(mut p) = self.pic.lock() {
                p.set_irq(self.irq, true);
            }
        }

        if let Err(e) = self.device.write(offset as u8, data[0]) {
            log::error!("Serial write error: {e:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;
}
