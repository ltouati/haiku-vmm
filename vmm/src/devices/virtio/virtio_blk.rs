use std::borrow::{Borrow, BorrowMut};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_blk::{
    VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_MQ, VIRTIO_BLK_F_SEG_MAX,
    VIRTIO_BLK_S_OK, virtio_blk_config,
};

use virtio_blk::defs::SECTOR_SHIFT;
use virtio_blk::request::{Request, RequestType};
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::{DeviceType, default_signal_interrupt, signal_level_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

/// Parsed block request.
struct ParsedRequest {
    request_type: RequestType,
    sector: u64,
    status_addr: GuestAddress,
    data_segments: Vec<DataSegment>,
}

enum DataSegment {
    Read { addr: GuestAddress, len: u32 },
    Write { data: Vec<u8> },
}

/// Shared state for Block device.
struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
    guest_mem: Option<GuestMemoryMmap>,
}

/// `VirtIO` Block Device with synchronous I/O.
pub struct BlockDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedState<B>>>,
    disk_file: Arc<Mutex<File>>,
    injector: Option<VcpuInjector<B>>,
}

impl<B: HypervisorBackend> BlockDevice<B> {
    pub fn new(disk_file: File) -> anyhow::Result<Self> {
        let mut queues = Vec::new();
        queues.push(Queue::new(256).map_err(|e| anyhow::anyhow!("Failed to create queue: {e:?}"))?);

        let metadata = disk_file.metadata()?;
        let disk_size = metadata.len();
        let capacity_sectors = disk_size >> SECTOR_SHIFT;

        let blk_config = virtio_blk_config {
            capacity: capacity_sectors.to_le(),
            seg_max: 31u32.to_le(),
            blk_size: 512u32.to_le(),
            num_queues: 1u16.to_le(),
            ..Default::default()
        };

        let mut device_features = 0u64;
        device_features |= 1 << VIRTIO_BLK_F_FLUSH;
        device_features |= 1 << VIRTIO_BLK_F_SEG_MAX;
        device_features |= 1 << VIRTIO_BLK_F_BLK_SIZE;
        device_features |= 1 << VIRTIO_BLK_F_MQ;
        // device_features |= 1 << VIRTIO_F_VERSION_1;

        let config_space = unsafe {
            std::slice::from_raw_parts(
                (&raw const blk_config).cast::<u8>(),
                std::mem::size_of::<virtio_blk_config>(),
            )
            .to_vec()
        };

        let state = SharedState {
            config: VirtioConfig::new(device_features, queues, config_space),
            pic: None,
            irq_line: 0,
            level_trigger: false,
            guest_mem: None,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            disk_file: Arc::new(Mutex::new(disk_file)),
            injector: None,
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, _injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        self.injector = Some(_injector);
        let mut state = self.state.lock().expect("Poisoned lock");
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        let mut state = self.state.lock().expect("Poisoned lock");
        state.level_trigger = enabled;
    }

    fn parse_request_from_chain(
        request: &Request,
        chain: &mut virtio_queue::DescriptorChain<&GuestMemoryMmap>,
    ) -> ParsedRequest {
        let mut data_segments = Vec::new();

        match request.request_type() {
            RequestType::In => {
                for (addr, len) in request.data() {
                    data_segments.push(DataSegment::Read {
                        addr: *addr,
                        len: *len,
                    });
                }
            }
            RequestType::Out => {
                for (addr, len) in request.data() {
                    let mut buf = vec![0u8; *len as usize];
                    if let Err(e) = chain.memory().read_slice(&mut buf, *addr) {
                        log::error!("Failed to read guest data for write: {e:?}");
                    }
                    data_segments.push(DataSegment::Write { data: buf });
                }
            }
            _ => {}
        }

        ParsedRequest {
            request_type: request.request_type(),
            sector: request.sector(),
            status_addr: request.status_addr(),
            data_segments,
        }
    }

    fn process_parsed_request(
        disk_file: &mut File,
        request: &ParsedRequest,
        mem: &GuestMemoryMmap,
    ) -> (u32, u8) {
        log::trace!(
            "BLK Req: type={:?} sector={} segment_count={}",
            request.request_type,
            request.sector,
            request.data_segments.len()
        );
        let mut status = VIRTIO_BLK_S_OK;
        let mut total_bytes = 0;

        match request.request_type {
            RequestType::In => {
                let offset = request.sector << SECTOR_SHIFT;
                let mut total_read = 0u64;

                for segment in &request.data_segments {
                    if let DataSegment::Read { addr, len } = segment {
                        log::debug!("VirtIO Block: Reading {} bytes to GPA {:#x}", len, addr.0);
                        let mut buf = vec![0u8; *len as usize];
                        if let Err(e) = disk_file.read_exact_at(&mut buf, offset + total_read) {
                            log::error!("Read failed at offset {}: {e}", offset + total_read);
                            status = virtio_bindings::virtio_blk::VIRTIO_BLK_S_IOERR;
                            break;
                        }
                        if let Err(e) = mem.write_slice(&buf, *addr) {
                            log::error!("Guest write failed: {e:?}");
                            status = virtio_bindings::virtio_blk::VIRTIO_BLK_S_IOERR;
                            break;
                        }
                        total_read += u64::from(*len);
                    }
                }
                total_bytes = total_read as u32;
            }
            RequestType::Out => {
                let offset = request.sector << SECTOR_SHIFT;
                let mut total_written = 0u64;

                for segment in &request.data_segments {
                    if let DataSegment::Write { data } = segment {
                        if let Err(e) = disk_file.write_all_at(data, offset + total_written) {
                            log::error!("Write failed at offset {}: {e}", offset + total_written);
                            status = virtio_bindings::virtio_blk::VIRTIO_BLK_S_IOERR;
                            break;
                        }
                        total_written += data.len() as u64;
                    }
                }
                total_bytes = total_written as u32;
            }
            RequestType::Flush => {
                if let Err(e) = disk_file.sync_all() {
                    log::error!("Flush failed: {e}");
                    status = virtio_bindings::virtio_blk::VIRTIO_BLK_S_IOERR;
                }
            }
            _ => {
                log::warn!("Unsupported block request type: {:?}", request.request_type);
                status = virtio_bindings::virtio_blk::VIRTIO_BLK_S_UNSUPP;
            }
        }

        // Write status byte
        if let Err(e) = mem.write_obj(status as u8, request.status_addr) {
            log::error!("Failed to write status: {e:?}");
        }

        let reported_len = match request.request_type {
            RequestType::In => total_bytes + 1,
            _ => 1,
        };

        (reported_len, status as u8)
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for BlockDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Block as u32
    }
}
impl<B: HypervisorBackend> VirtioDeviceActions for BlockDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Block Activated (Synchronous Mode)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Block Reset");
        Ok(())
    }
}
impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for BlockDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unsafe {
            let guard = self.state.lock().expect("Poisoned lock");
            let ptr = &raw const guard.config;
            &*ptr
        }
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for BlockDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unsafe {
            let mut guard = self.state.lock().expect("Poisoned lock");
            let ptr = &raw mut guard.config;
            &mut *ptr
        }
    }
}

use crate::devices::virtio::virtio_pci::VirtioConfigAccess;

// ... (existing imports)

impl<B: HypervisorBackend> VirtioConfigAccess for BlockDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend> VirtioMmioDevice for BlockDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        log::debug!("VirtIO Block Notify: queue={val}");

        let queue_idx = val as usize;
        let mut state = self.state.lock().expect("Poisoned lock");

        let Some(mem) = state.guest_mem.clone() else {
            return;
        };

        // Extract pic/irq before queue iteration
        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        let use_level = state.level_trigger;

        let mut needs_interrupt = false;

        // Process requests synchronously
        if let Some(queue) = state.config.queues.get_mut(queue_idx) {
            let mut processed_count = 0;
            log::debug!(
                "VirtIO Block: Checking queue {} (avail_idx={})",
                queue_idx,
                queue
                    .avail_idx(&mem, std::sync::atomic::Ordering::Acquire)
                    .map(|w| w.0)
                    .unwrap_or(0)
            );
            while let Some(mut chain) = queue.pop_descriptor_chain(&mem) {
                processed_count += 1;
                let head_index = chain.head_index();

                let request = match Request::parse(&mut chain) {
                    Ok(r) => {
                        log::debug!(
                            "VirtIO Block Request: type={:?} sector={}",
                            r.request_type(),
                            r.sector()
                        );
                        r
                    }
                    Err(e) => {
                        log::debug!("Failed to parse block request: {e}");
                        // Add the descriptor back to the used ring with an error status
                        let _ = queue.add_used(&mem, head_index, 1); // 1 byte for status
                        needs_interrupt = true;
                        continue;
                    }
                };

                let parsed = Self::parse_request_from_chain(&request, &mut chain);

                // Synchronous I/O
                let (used_len, _) = {
                    let mut file = self.disk_file.lock().expect("Poisoned lock");
                    Self::process_parsed_request(&mut file, &parsed, &mem)
                };

                let _ = queue.add_used(&mem, head_index, used_len);
                log::debug!("VirtIO Block Request Processed (head={head_index})");
                needs_interrupt = true; // A request was processed, so an interrupt might be needed
            }
            log::debug!("VirtIO Block: Processed {processed_count} requests");
            needs_interrupt |= queue.needs_notification(&mem).unwrap_or(true);
            log::debug!("VirtIO Block needs_interrupt={needs_interrupt}");
        }

        if needs_interrupt {
            if use_level {
                log::debug!("VirtIO Block Signaling Level Interrupt {irq_line}");
                signal_level_interrupt(&mut state.config, pic.as_ref(), irq_line);
            } else {
                log::debug!("VirtIO Block Signaling Edge Interrupt {irq_line}");
                default_signal_interrupt(&mut state.config, pic.as_ref(), irq_line);
            }
            // Kick VCPU *after* the interrupt is signaled and used ring is committed,
            // so the guest always sees a consistent view (no torn data races).
            drop(state);
            if let Some(inj) = self.injector.as_ref() {
                let _ = inj.kick();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;
    use tempfile::tempfile;

    #[test]
    fn test_block_device_new() {
        let file = tempfile().expect("Failed to create tempfile");
        file.set_len(1024 * 1024).expect("Failed to set length");

        let dev = BlockDevice::<MockBackend>::new(file).expect("Failed to create BlockDevice");
        assert_eq!(dev.device_type(), 2);

        let state = dev.state.lock().expect("Poisoned lock");
        let mut config = [0u8; 8];
        config.copy_from_slice(&state.config.config_space[0..8]);
        let capacity = u64::from_le_bytes(config);
        assert_eq!(capacity, 2048);
    }
}
