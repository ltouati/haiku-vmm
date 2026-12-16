use std::borrow::{Borrow, BorrowMut};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};

use vm_memory::{Address, Bytes, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::{DeviceType, default_signal_interrupt, signal_level_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

const VIRTIO_CONSOLE_F_SIZE: u64 = 0;
const VIRTIO_CONSOLE_F_MULTIPORT: u64 = 1;

#[repr(C, packed)]
#[derive(Default, Clone, Copy, Debug)]
pub struct VirtioConsoleConfig {
    pub cols: u16,
    pub rows: u16,
    pub max_nr_ports: u32,
    pub emerg_wr: u32,
}

/// Shared state for Console device.
struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    guest_mem: Option<GuestMemoryMmap>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
    rx_buffer: VecDeque<u8>,
    output: Arc<Mutex<Box<dyn Write + Send>>>,
}

/// `VirtIO` Console Device with synchronous TX.
pub struct ConsoleDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedState<B>>>,
    injector: Option<VcpuInjector<B>>,
}

impl<B: HypervisorBackend> ConsoleDevice<B> {
    pub fn new(output: Option<Box<dyn Write + Send>>) -> anyhow::Result<Self> {
        let mut queues = Vec::new();
        queues.push(
            Queue::new(256).map_err(|e| anyhow::anyhow!("Failed to create RX queue: {e:?}"))?,
        );
        queues.push(
            Queue::new(256).map_err(|e| anyhow::anyhow!("Failed to create TX queue: {e:?}"))?,
        );

        let console_config = VirtioConsoleConfig {
            cols: 80,
            rows: 24,
            max_nr_ports: 1,
            emerg_wr: 0,
        };

        let config_space = unsafe {
            std::slice::from_raw_parts(
                (&raw const console_config).cast::<u8>(),
                std::mem::size_of::<VirtioConsoleConfig>(),
            )
            .to_vec()
        };

        let mut device_features = 0u64;
        device_features |= 1 << VIRTIO_F_VERSION_1;
        device_features |= 1 << VIRTIO_CONSOLE_F_SIZE;

        let output = Arc::new(Mutex::new(output.unwrap_or_else(|| Box::new(io::stdout()))));

        let state = SharedState {
            config: VirtioConfig::new(device_features, queues, config_space),
            guest_mem: None,
            pic: None,
            irq_line: 0,
            level_trigger: false,
            rx_buffer: VecDeque::new(),
            output,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            injector: None,
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        self.injector = Some(injector);
        let mut state = self.state.lock().expect("Poisoned lock");
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state.lock().expect("Poisoned lock").level_trigger = enabled;
    }

    /// Queue input data from Host to be sent to Guest (bounded at 64 KiB).
    pub fn queue_input(&mut self, data: &[u8]) {
        const MAX_CONSOLE_RX_BUFFER: usize = 64 * 1024;
        let mut state = self.state.lock().expect("Poisoned lock");
        let avail = MAX_CONSOLE_RX_BUFFER.saturating_sub(state.rx_buffer.len());
        if avail > 0 {
            state.rx_buffer.extend(&data[..data.len().min(avail)]);
        }
        // Try to process RX immediately
        let mem_opt = state.guest_mem.clone();
        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        if mem_opt.is_some_and(|mem| Self::process_rx_inner(&mut state, &mem)) {
            if state.level_trigger {
                signal_level_interrupt(&mut state.config, pic.as_ref(), irq_line);
            } else {
                default_signal_interrupt(&mut state.config, pic.as_ref(), irq_line);
            }
        }
    }

    /// Process RX queue synchronously (bounded to one queue pass).
    fn process_rx_inner(state: &mut SharedState<B>, mem: &GuestMemoryMmap) -> bool {
        let queue = match state.config.queues.first_mut() {
            Some(q) => q,
            None => return false,
        };

        if state.rx_buffer.is_empty() {
            return false;
        }

        let mut used_any = false;
        let mut budget = usize::from(queue.size()).max(1);

        while budget > 0 {
            if state.rx_buffer.is_empty() {
                break;
            }
            let Some(chain) = queue.pop_descriptor_chain(mem) else {
                break;
            };
            budget -= 1;

            let head_index = chain.head_index();
            let mut total_written = 0;

            for desc in chain {
                if (desc.flags() & VRING_DESC_F_WRITE as u16) == 0 {
                    continue;
                }

                let desc_len = desc.len() as usize;
                let available = std::cmp::min(desc_len, state.rx_buffer.len());
                if available == 0 {
                    break;
                }

                let mut chunk = Vec::with_capacity(available);
                for _ in 0..available {
                    if let Some(b) = state.rx_buffer.pop_front() {
                        chunk.push(b);
                    } else {
                        break;
                    }
                }

                if !chunk.is_empty() && mem.write_slice(&chunk, desc.addr()).is_ok() {
                    total_written += chunk.len();
                }
            }

            let _ = queue.add_used(mem, head_index, total_written as u32);
            used_any = true;
            if total_written > 0 {
                log::debug!("VirtIO Console: Received {total_written} bytes from host");
            }
        }

        used_any
    }
}

use crate::devices::virtio::virtio_pci::VirtioConfigAccess;

impl<B: HypervisorBackend> VirtioConfigAccess for ConsoleDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for ConsoleDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Console as u32
    }
}

impl<B: HypervisorBackend> VirtioDeviceActions for ConsoleDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Console Activated (Synchronous Mode)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Console Reset");
        self.state.lock().expect("Poisoned lock").rx_buffer.clear();
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for ConsoleDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for ConsoleDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> VirtioMmioDevice for ConsoleDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        log::debug!("VirtIO Console Notify: queue={val}");

        let mut state = self.state.lock().expect("Poisoned lock");
        let Some(mem) = state.guest_mem.clone() else {
            return;
        };

        // Extract values for interrupt signaling
        let pic = state.pic.clone();
        let irq_line = state.irq_line;

        match val {
            0 => {
                // RX: Process synchronously
                if Self::process_rx_inner(&mut state, &mem) {
                    if let Some(inj) = self.injector.as_ref() {
                        let _ = inj.kick();
                    }
                    if state.level_trigger {
                        signal_level_interrupt(&mut state.config, pic.as_ref(), irq_line);
                    } else {
                        default_signal_interrupt(&mut state.config, pic.as_ref(), irq_line);
                    }
                }
            }
            1 => {
                // TX: Process synchronously
                let out_shared = state.output.clone();
                if let Some(queue) = state.config.queues.get_mut(1) {
                    let mut potential_interrupt = false;
                    let mut completions = Vec::new();

                    crate::devices::virtio::consume_queue_iterator(queue, &mem, |chain| {
                        const MAX_CONSOLE_TX_BYTES: usize = 64 * 1024;
                        let head_index = chain.head_index();
                        let mut stack_buf = [0u8; 4096];
                        let mut total_sent = 0usize;

                        {
                            let mut out = out_shared.lock().expect("Poisoned output lock");
                            'descs: for desc in chain {
                                if (desc.flags()
                                    & virtio_bindings::virtio_ring::VRING_DESC_F_WRITE as u16)
                                    != 0
                                {
                                    continue;
                                }

                                let mut remaining = (desc.len() as usize)
                                    .min(MAX_CONSOLE_TX_BYTES.saturating_sub(total_sent));
                                let mut offset = 0u64;
                                while remaining > 0 {
                                    let chunk = remaining.min(stack_buf.len());
                                    let Some(addr) = desc.addr().checked_add(offset) else {
                                        break 'descs;
                                    };
                                    if mem.read_slice(&mut stack_buf[..chunk], addr).is_err() {
                                        break 'descs;
                                    }
                                    let _ = out.write_all(&stack_buf[..chunk]);
                                    total_sent += chunk;
                                    offset += chunk as u64;
                                    remaining -= chunk;
                                }
                                if total_sent >= MAX_CONSOLE_TX_BYTES {
                                    break;
                                }
                            }
                            let _ = out.flush();
                        }

                        log::debug!("VirtIO Console TX: Sent {total_sent} bytes to host");
                        potential_interrupt = true;
                        completions.push(head_index);
                    });

                    for head_index in completions {
                        let _ = queue.add_used(&mem, head_index, 0);
                    }

                    if !potential_interrupt {
                        potential_interrupt = queue.needs_notification(&mem).unwrap_or(true);
                    }

                    if potential_interrupt {
                        if let Some(inj) = self.injector.as_ref() {
                            let _ = inj.kick();
                        }
                        if state.level_trigger {
                            signal_level_interrupt(&mut state.config, pic.as_ref(), irq_line);
                        } else {
                            default_signal_interrupt(&mut state.config, pic.as_ref(), irq_line);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
