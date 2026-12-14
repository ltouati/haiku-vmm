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
    tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Default for AsyncStdout {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncStdout {
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4096);
        let worker = std::thread::Builder::new()
            .name("vmm-serial-stdout".to_string())
            .spawn(move || {
                let mut stdout = io::stdout();
                let mut batch = Vec::with_capacity(256);
                while let Ok(first) = rx.recv() {
                    batch.clear();
                    batch.extend_from_slice(&first);
                    while batch.len() < 4096 {
                        match rx.try_recv() {
                            Ok(more) => batch.extend_from_slice(&more),
                            Err(_) => break,
                        }
                    }
                    if let Err(e) = stdout.write_all(&batch) {
                        log::error!("AsyncStdout write error: {e}");
                        break;
                    }
                    let _ = stdout.flush();
                }
            })
            .ok();
        Self {
            tx: Some(tx),
            worker,
        }
    }
}

impl Drop for AsyncStdout {
    fn drop(&mut self) {
        // Close the sender first so the worker drains any buffered console bytes and exits.
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Write for AsyncStdout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let Some(tx) = self.tx.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AsyncStdout closed",
            ));
        };
        tx.send(buf.to_vec()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AsyncStdout thread receiver disconnected",
            )
        })?;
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

    pub fn try_enqueue(&mut self, byte: u8) -> bool {
        self.device.enqueue_raw_bytes(&[byte]).is_ok()
    }
}

impl<B: HypervisorBackend> MutDevicePio for SerialConsole<B> {
    fn pio_read(&mut self, _base: PioAddress, offset: PioAddressOffset, data: &mut [u8]) {
        if data.len() != 1 {
            return;
        }

        // Deassert IRQ before reading so any manual re-assertion causes a clean edge
        if let Some(mut p) = self.pic.lock().ok().filter(|_| matches!(offset, 0 | 2)) {
            p.set_irq(self.irq, false);
        }

        let lsr_before = if offset == 2 {
            self.device.read(5) // LSR (safe here as we don't inject line errors)
        } else {
            0
        };
        data[0] = self.device.read(offset as u8);

        if offset == 2 {
            // IIR Read:
            // vm-superio might clear RDA prematurely. If data is still in FIFO (lsr_before bit 0),
            // and IIR says no interrupt (bit 0 = 1), override to RDA (0x04) and re-assert.
            if (data[0] & 1) != 0 && (lsr_before & 1) != 0 {
                data[0] = (data[0] & 0xC0) | 0x04;
                if let Ok(mut p) = self.pic.lock() {
                    p.set_irq(self.irq, true);
                }
            }
            log::debug!("SERIAL: Read IIR=0x{:x}", data[0]);
        } else if offset == 0 {
            // RBR Read:
            // vm-superio unconditionally drops RDA. If there's still data left,
            // we must manually bounce the IRQ so the edge-triggered PIC fires again.
            let lsr_after = self.device.read(5);
            if (lsr_after & 1) != 0 {
                if let Ok(mut p) = self.pic.lock() {
                    p.set_irq(self.irq, true);
                }
                if let Ok(guard) = self.injector.lock()
                    && let Some(inj) = guard.as_ref()
                {
                    let _ = inj.kick();
                }
            }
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
mod tests {}
