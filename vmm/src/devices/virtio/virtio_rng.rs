use std::borrow::{Borrow, BorrowMut};
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};

use vm_memory::{Address, Bytes, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::DeviceType;
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

const CHUNK_SIZE: usize = 64;

/// Shared state for RNG device.
struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    guest_mem: Option<GuestMemoryMmap>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
}

/// `VirtIO` RNG Device with synchronous execution.
pub struct RngDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedState<B>>>,
    injector: Option<VcpuInjector<B>>,
}

impl<B: HypervisorBackend> RngDevice<B> {
    pub fn new() -> anyhow::Result<Self> {
        let mut queues = Vec::new();
        queues.push(Queue::new(256).map_err(|e| anyhow::anyhow!("Failed to create queue: {e:?}"))?);

        let config_space = Vec::new();
        let mut device_features = 0u64;
        device_features |= 1 << VIRTIO_F_VERSION_1;

        let state = SharedState {
            config: VirtioConfig::new(device_features, queues, config_space),
            guest_mem: None,
            pic: None,
            irq_line: 0,
            level_trigger: false,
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
}

impl<B: HypervisorBackend> VirtioDeviceType for RngDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Rng as u32
    }
}

use crate::devices::virtio::virtio_pci::VirtioConfigAccess;

impl<B: HypervisorBackend> VirtioConfigAccess for RngDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend> VirtioDeviceActions for RngDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO RNG Activated (Synchronous Mode)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO RNG Reset");
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for RngDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for RngDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> VirtioMmioDevice for RngDevice<B> {
    fn queue_notify(&mut self, _val: u32) {
        log::debug!("VirtIO RNG Notify");

        let mut state = self.state.lock().expect("Poisoned lock");
        let Some(mem) = state.guest_mem.clone() else {
            return;
        };

        // Extract values for interrupt signaling
        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        let use_level = state.level_trigger;

        let mut rng = StdRng::from_os_rng();
        let mut buf = [0u8; CHUNK_SIZE];
        let mut needs_interrupt = false;

        if let Some(queue) = state.config.queues.first_mut() {
            const MAX_RNG_BYTES_PER_CHAIN: usize = 64 * 1024;
            let mut budget = usize::from(queue.size()).max(1);
            while budget > 0 {
                let Some(chain) = queue.pop_descriptor_chain(&mem) else {
                    break;
                };
                budget -= 1;
                let head_index = chain.head_index();
                let mut total_written = 0usize;

                'descs: for desc in chain {
                    if (desc.flags() & virtio_bindings::virtio_ring::VRING_DESC_F_WRITE as u16) == 0
                    {
                        continue;
                    }

                    let len = (desc.len() as usize)
                        .min(MAX_RNG_BYTES_PER_CHAIN.saturating_sub(total_written));
                    let addr = desc.addr();
                    let mut offset = 0usize;

                    while offset < len {
                        let chunk_len = std::cmp::min(len - offset, buf.len());
                        rng.fill_bytes(&mut buf[..chunk_len]);

                        let Some(write_addr) = addr.checked_add(offset as u64) else {
                            log::error!("RNG: Address overflow");
                            break 'descs;
                        };

                        if mem.write_slice(&buf[..chunk_len], write_addr).is_err() {
                            log::error!("RNG: Failed to write to guest memory");
                            break 'descs;
                        }

                        offset += chunk_len;
                        total_written += chunk_len;
                    }
                    if total_written >= MAX_RNG_BYTES_PER_CHAIN {
                        break;
                    }
                }

                let _ = queue.add_used(&mem, head_index, total_written as u32);
                if let Some(inj) = self.injector.as_ref() {
                    let _ = inj.kick();
                }
                log::debug!("VirtIO RNG: Provided {total_written} bytes of entropy");
                needs_interrupt = true;
            }
            needs_interrupt |= queue.needs_notification(&mem).unwrap_or(true);
        }

        if needs_interrupt {
            crate::devices::virtio::signal_guest_interrupt(
                &mut state.config,
                pic.as_ref(),
                irq_line,
                use_level,
            );
        }
    }
}
