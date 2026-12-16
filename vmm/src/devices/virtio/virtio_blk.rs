use std::borrow::{Borrow, BorrowMut};
use std::fs::File;
use std::os::unix::fs::FileExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_blk::{
    VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_DISCARD, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_MQ,
    VIRTIO_BLK_F_RO, VIRTIO_BLK_F_SEG_MAX, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK,
    VIRTIO_BLK_S_UNSUPP, virtio_blk_config,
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
use crate::telemetry::VmmTelemetry;

/// Parsed block request.
struct ParsedRequest {
    request_type: RequestType,
    sector: u64,
    status_addr: GuestAddress,
    data_segments: Vec<DataSegment>,
    read_error: bool,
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

/// Backing storage for `BlockDevice`: raw host file, thin-provisioned QCOW2 image, or read-only memory.
enum BlockBacking {
    File(File),
    Qcow2(qcow2::Qcow2Image),
    MemoryReadOnly(Vec<u8>),
}

/// `VirtIO` Block Device with synchronous I/O.
pub struct BlockDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedState<B>>>,
    backing: Arc<Mutex<BlockBacking>>,
    injector: Option<VcpuInjector<B>>,
    telemetry: Option<Arc<VmmTelemetry>>,
}

impl<B: HypervisorBackend> BlockDevice<B> {
    pub fn new(disk_file: File) -> anyhow::Result<Self> {
        if qcow2::is_qcow2_file(&disk_file)? {
            let img = qcow2::Qcow2Image::open(disk_file, false)?;
            let virtual_size = img.virtual_size();
            let host_size = img.host_size().unwrap_or(0);
            let discard_align =
                (img.cluster_size() >> SECTOR_SHIFT).clamp(1, u64::from(u32::MAX)) as u32;
            log::info!(
                "VirtIO Block: opened thin-provisioned QCOW2 disk (virtual={} MiB, host={} KiB, cluster={} KiB)",
                virtual_size / (1024 * 1024),
                host_size / 1024,
                img.cluster_size() / 1024
            );
            return Self::from_backing(
                BlockBacking::Qcow2(img),
                virtual_size,
                false,
                discard_align,
            );
        }
        let metadata = disk_file.metadata()?;
        let disk_size = metadata.len();
        Self::from_backing(BlockBacking::File(disk_file), disk_size, false, 8)
    }

    /// Create a read-only (`VIRTIO_BLK_F_RO`) in-memory VirtIO block device (e.g. CIDATA seed ISO).
    pub fn new_read_only_memory(mut image: Vec<u8>) -> anyhow::Result<Self> {
        // Ensure exact 512-byte sector alignment.
        let rem = image.len() % 512;
        if rem != 0 {
            image.resize(image.len() + (512 - rem), 0);
        }
        let disk_size = image.len() as u64;
        Self::from_backing(BlockBacking::MemoryReadOnly(image), disk_size, true, 0)
    }

    fn from_backing(
        backing: BlockBacking,
        disk_size: u64,
        read_only: bool,
        discard_sector_alignment: u32,
    ) -> anyhow::Result<Self> {
        let mut queues = Vec::new();
        queues.push(Queue::new(256).map_err(|e| anyhow::anyhow!("Failed to create queue: {e:?}"))?);

        let capacity_sectors = disk_size >> SECTOR_SHIFT;

        let blk_config = virtio_blk_config {
            capacity: capacity_sectors.to_le(),
            seg_max: 31u32.to_le(),
            blk_size: 512u32.to_le(),
            num_queues: 1u16.to_le(),
            max_discard_sectors: if read_only { 0 } else { 2_097_152u32.to_le() },
            max_discard_seg: if read_only { 0 } else { 16u32.to_le() },
            discard_sector_alignment: if read_only {
                0
            } else {
                discard_sector_alignment.to_le()
            },
            ..Default::default()
        };

        let mut device_features = 0u64;
        device_features |= 1 << VIRTIO_BLK_F_SEG_MAX;
        device_features |= 1 << VIRTIO_BLK_F_BLK_SIZE;
        device_features |= 1 << VIRTIO_BLK_F_MQ;
        if read_only {
            device_features |= 1 << VIRTIO_BLK_F_RO;
        } else {
            device_features |= 1 << VIRTIO_BLK_F_FLUSH;
            device_features |= 1 << VIRTIO_BLK_F_DISCARD;
        }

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
            backing: Arc::new(Mutex::new(backing)),
            injector: None,
            telemetry: None,
        })
    }

    pub fn set_telemetry(&mut self, telemetry: Arc<VmmTelemetry>) {
        self.telemetry = Some(telemetry);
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
        let mut read_error = false;
        const MAX_DISCARD_BYTES: u32 = 16 * 1024;

        match request.request_type() {
            RequestType::In => {
                for (addr, len) in request.data() {
                    data_segments.push(DataSegment::Read {
                        addr: *addr,
                        len: *len,
                    });
                }
            }
            RequestType::Out | RequestType::Discard => {
                let mut total_discard = 0u32;
                for (addr, len) in request.data() {
                    if request.request_type() == RequestType::Discard {
                        total_discard = total_discard.saturating_add(*len);
                        if total_discard > MAX_DISCARD_BYTES {
                            read_error = true;
                            break;
                        }
                    }
                    let mut buf = vec![0u8; *len as usize];
                    if let Err(e) = chain.memory().read_slice(&mut buf, *addr) {
                        log::error!("Failed to read guest data for write/discard: {e:?}");
                        read_error = true;
                        break;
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
            read_error,
        }
    }

    fn process_parsed_request(
        backing: &mut BlockBacking,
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

        if request.read_error {
            let _ = mem.write_obj(VIRTIO_BLK_S_IOERR as u8, request.status_addr);
            return (1, VIRTIO_BLK_S_IOERR as u8);
        }

        match request.request_type {
            RequestType::In => {
                let Some(offset) = request.sector.checked_mul(1u64 << SECTOR_SHIFT) else {
                    let _ = mem.write_obj(VIRTIO_BLK_S_IOERR as u8, request.status_addr);
                    return (1, VIRTIO_BLK_S_IOERR as u8);
                };
                let mut total_read = 0u64;

                for segment in &request.data_segments {
                    if let DataSegment::Read { addr, len } = segment {
                        let Some(seg_off) = offset.checked_add(total_read) else {
                            status = VIRTIO_BLK_S_IOERR;
                            break;
                        };
                        log::debug!("VirtIO Block: Reading {} bytes to GPA {:#x}", len, addr.0);
                        match backing {
                            BlockBacking::File(disk_file) => {
                                let mut buf = vec![0u8; *len as usize];
                                if let Err(e) = disk_file.read_exact_at(&mut buf, seg_off) {
                                    log::error!("Read failed at offset {seg_off}: {e}");
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                }
                                if let Err(e) = mem.write_slice(&buf, *addr) {
                                    log::error!("Guest write failed: {e:?}");
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                }
                            }
                            BlockBacking::Qcow2(img) => {
                                let mut buf = vec![0u8; *len as usize];
                                if let Err(e) = img.read_at(seg_off, &mut buf) {
                                    log::error!("QCOW2 read failed at offset {seg_off}: {e}");
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                }
                                if let Err(e) = mem.write_slice(&buf, *addr) {
                                    log::error!("Guest write failed: {e:?}");
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                }
                            }
                            BlockBacking::MemoryReadOnly(image) => {
                                let Some(start) = usize::try_from(seg_off).ok() else {
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                };
                                let Some(end) = start.checked_add(*len as usize) else {
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                };
                                if end > image.len() {
                                    log::error!(
                                        "RO block read out of bounds: {start}..{end} > {}",
                                        image.len()
                                    );
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                }
                                if let Err(e) = mem.write_slice(&image[start..end], *addr) {
                                    log::error!("Guest write failed: {e:?}");
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                }
                            }
                        }
                        total_read += u64::from(*len);
                    }
                }
                total_bytes = total_read as u32;
            }
            RequestType::Out => match backing {
                BlockBacking::MemoryReadOnly(_) => {
                    log::warn!("VirtIO Block: rejected write to read-only device");
                    status = VIRTIO_BLK_S_IOERR;
                }
                BlockBacking::File(disk_file) => {
                    let Some(offset) = request.sector.checked_mul(1u64 << SECTOR_SHIFT) else {
                        let _ = mem.write_obj(VIRTIO_BLK_S_IOERR as u8, request.status_addr);
                        return (1, VIRTIO_BLK_S_IOERR as u8);
                    };
                    let mut total_written = 0u64;

                    for segment in &request.data_segments {
                        if let DataSegment::Write { data } = segment {
                            let Some(seg_off) = offset.checked_add(total_written) else {
                                status = VIRTIO_BLK_S_IOERR;
                                break;
                            };
                            if let Err(e) = disk_file.write_all_at(data, seg_off) {
                                log::error!("Write failed at offset {seg_off}: {e}");
                                status = VIRTIO_BLK_S_IOERR;
                                break;
                            }
                            total_written += data.len() as u64;
                        }
                    }
                    total_bytes = total_written as u32;
                }
                BlockBacking::Qcow2(img) => {
                    let Some(offset) = request.sector.checked_mul(1u64 << SECTOR_SHIFT) else {
                        let _ = mem.write_obj(VIRTIO_BLK_S_IOERR as u8, request.status_addr);
                        return (1, VIRTIO_BLK_S_IOERR as u8);
                    };
                    let mut total_written = 0u64;

                    for segment in &request.data_segments {
                        if let DataSegment::Write { data } = segment {
                            let Some(seg_off) = offset.checked_add(total_written) else {
                                status = VIRTIO_BLK_S_IOERR;
                                break;
                            };
                            if let Err(e) = img.write_at(seg_off, data) {
                                log::error!("QCOW2 write failed at offset {seg_off}: {e}");
                                status = VIRTIO_BLK_S_IOERR;
                                break;
                            }
                            total_written += data.len() as u64;
                        }
                    }
                    total_bytes = total_written as u32;
                }
            },
            RequestType::Flush => match backing {
                BlockBacking::File(disk_file) => {
                    if let Err(e) = disk_file.sync_all() {
                        log::error!("Flush failed: {e}");
                        status = VIRTIO_BLK_S_IOERR;
                    }
                }
                BlockBacking::Qcow2(img) => {
                    if let Err(e) = img.flush() {
                        log::error!("QCOW2 flush failed: {e}");
                        status = VIRTIO_BLK_S_IOERR;
                    }
                }
                BlockBacking::MemoryReadOnly(_) => {}
            },
            RequestType::Discard => {
                status = Self::process_discard(backing, &request.data_segments);
            }
            _ => {
                log::warn!("Unsupported block request type: {:?}", request.request_type);
                status = VIRTIO_BLK_S_UNSUPP;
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

    fn process_discard(backing: &mut BlockBacking, segments: &[DataSegment]) -> u32 {
        let disk_len = match backing {
            BlockBacking::File(disk_file) => match disk_file.metadata() {
                Ok(m) => m.len(),
                Err(_) => return VIRTIO_BLK_S_IOERR,
            },
            BlockBacking::Qcow2(img) => img.virtual_size(),
            BlockBacking::MemoryReadOnly(_) => {
                log::warn!("VirtIO Block: rejected DISCARD on read-only device");
                return VIRTIO_BLK_S_IOERR;
            }
        };

        let mut payload = Vec::new();
        for seg in segments {
            if let DataSegment::Write { data } = seg {
                payload.extend_from_slice(data);
            }
        }

        if payload.is_empty() || !payload.len().is_multiple_of(16) {
            return VIRTIO_BLK_S_IOERR;
        }

        // First validate all descriptors atomically before modifying any backing storage.
        let mut ranges = Vec::with_capacity(payload.len() / 16);
        let (chunks, _) = payload.as_chunks::<16>();
        for chunk in chunks {
            let sector = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            let num_sectors = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let flags = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);

            if flags != 0 {
                return VIRTIO_BLK_S_UNSUPP;
            }
            let Some(byte_offset) = sector.checked_mul(1u64 << SECTOR_SHIFT) else {
                return VIRTIO_BLK_S_IOERR;
            };
            let Some(byte_len) = u64::from(num_sectors).checked_mul(1u64 << SECTOR_SHIFT) else {
                return VIRTIO_BLK_S_IOERR;
            };
            let Some(byte_end) = byte_offset.checked_add(byte_len) else {
                return VIRTIO_BLK_S_IOERR;
            };
            if byte_end > disk_len {
                return VIRTIO_BLK_S_IOERR;
            }
            if byte_len > 0 {
                ranges.push((byte_offset, byte_len));
            }
        }

        match backing {
            BlockBacking::File(disk_file) => {
                for (byte_offset, byte_len) in ranges {
                    if let Err(e) = Self::punch_hole(disk_file, byte_offset, byte_len) {
                        log::error!("VirtIO Block DISCARD failed at {byte_offset}+{byte_len}: {e}");
                        return VIRTIO_BLK_S_IOERR;
                    }
                }
            }
            BlockBacking::Qcow2(img) => {
                for (byte_offset, byte_len) in ranges {
                    if let Err(e) = img.discard(byte_offset, byte_len) {
                        log::error!(
                            "VirtIO Block QCOW2 DISCARD failed at {byte_offset}+{byte_len}: {e}"
                        );
                        return VIRTIO_BLK_S_IOERR;
                    }
                }
            }
            BlockBacking::MemoryReadOnly(_) => return VIRTIO_BLK_S_IOERR,
        }

        VIRTIO_BLK_S_OK
    }

    #[cfg(target_os = "linux")]
    fn punch_hole(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
        let Ok(off_t) = libc::off_t::try_from(offset) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "discard offset overflow",
            ));
        };
        let Ok(len_t) = libc::off_t::try_from(len) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "discard length overflow",
            ));
        };
        let rc = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                off_t,
                len_t,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) {
            return Ok(());
        }
        Err(err)
    }

    #[cfg(not(target_os = "linux"))]
    fn punch_hole(_file: &File, _offset: u64, _len: u64) -> std::io::Result<()> {
        // Haiku BFS does not expose FALLOC_FL_PUNCH_HOLE; acknowledge DISCARD cleanly.
        Ok(())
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
                let io_start = self.telemetry.as_ref().map(|_| std::time::Instant::now());
                let (used_len, status_byte) = {
                    let mut backing = self.backing.lock().expect("Poisoned lock");
                    Self::process_parsed_request(&mut backing, &parsed, &mem)
                };
                if let (Some(telemetry), Some(start)) = (self.telemetry.as_ref(), io_start) {
                    let elapsed_ns = start.elapsed().as_nanos() as u64;
                    let ok = u32::from(status_byte) == VIRTIO_BLK_S_OK;
                    match parsed.request_type {
                        RequestType::In => {
                            let bytes = u64::from(used_len.saturating_sub(1));
                            telemetry.blk.record_read(bytes, elapsed_ns, ok);
                        }
                        RequestType::Out => {
                            let bytes: u64 = parsed
                                .data_segments
                                .iter()
                                .map(|s| match s {
                                    DataSegment::Write { data } => data.len() as u64,
                                    DataSegment::Read { .. } => 0,
                                })
                                .sum();
                            telemetry.blk.record_write(bytes, elapsed_ns, ok);
                        }
                        RequestType::Flush => telemetry.blk.record_flush(elapsed_ns, ok),
                        RequestType::Discard => telemetry.blk.record_discard(elapsed_ns, ok),
                        _ => {}
                    }
                }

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

    #[test]
    fn test_block_device_read_only_memory_reads_and_rejects_writes() {
        let mut image = vec![0u8; 4096];
        image[512..524].copy_from_slice(b"CIDATA-HELLO");
        let dev = BlockDevice::<MockBackend>::new_read_only_memory(image).unwrap();

        {
            let state = dev.state.lock().unwrap();
            assert_ne!(state.config.device_features & (1 << VIRTIO_BLK_F_RO), 0);
            let capacity = u64::from_le_bytes(state.config.config_space[0..8].try_into().unwrap());
            assert_eq!(capacity, 8); // 4096 / 512
        }

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 65536)]).unwrap();
        let mut backing = dev.backing.lock().unwrap();

        // 1. Valid read at sector 1
        let read_req = ParsedRequest {
            request_type: RequestType::In,
            sector: 1,
            status_addr: GuestAddress(0x100),
            data_segments: vec![DataSegment::Read {
                addr: GuestAddress(0x1000),
                len: 512,
            }],
            read_error: false,
        };
        let (used, status) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &read_req, &mem);
        assert_eq!(status, VIRTIO_BLK_S_OK as u8);
        assert_eq!(used, 513);
        let mut got = [0u8; 12];
        mem.read_slice(&mut got, GuestAddress(0x1000)).unwrap();
        assert_eq!(&got, b"CIDATA-HELLO");

        // 2. Out-of-bounds read must fail with IOERR (no panic)
        let oob_req = ParsedRequest {
            request_type: RequestType::In,
            sector: 100,
            status_addr: GuestAddress(0x101),
            data_segments: vec![DataSegment::Read {
                addr: GuestAddress(0x2000),
                len: 512,
            }],
            read_error: false,
        };
        let (_, oob_status) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &oob_req, &mem);
        assert_eq!(oob_status, VIRTIO_BLK_S_IOERR as u8);

        // 3. Sector-to-byte shift overflow (1 << 55) must return IOERR, never wrap to sector 0
        let overflow_req = ParsedRequest {
            request_type: RequestType::In,
            sector: 1u64 << 55,
            status_addr: GuestAddress(0x103),
            data_segments: vec![DataSegment::Read {
                addr: GuestAddress(0x3000),
                len: 512,
            }],
            read_error: false,
        };
        let (_, ovf_status) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &overflow_req, &mem);
        assert_eq!(ovf_status, VIRTIO_BLK_S_IOERR as u8);

        // 4. Write to RO device must fail with IOERR
        let write_req = ParsedRequest {
            request_type: RequestType::Out,
            sector: 0,
            status_addr: GuestAddress(0x102),
            data_segments: vec![DataSegment::Write {
                data: vec![0xAA; 512],
            }],
            read_error: false,
        };
        let (_, w_status) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &write_req, &mem);
        assert_eq!(w_status, VIRTIO_BLK_S_IOERR as u8);
    }

    #[test]
    fn test_block_device_discard_features_punch_hole_and_bounds() {
        use std::io::Write;
        use virtio_bindings::virtio_blk::{VIRTIO_BLK_F_DISCARD, VIRTIO_BLK_S_UNSUPP};

        let mut file = tempfile().expect("tempfile");
        let payload = vec![0x5Au8; 64 * 1024];
        file.write_all(&payload).unwrap();
        file.sync_all().unwrap();

        let dev = BlockDevice::<MockBackend>::new(file).unwrap();
        {
            let state = dev.state.lock().unwrap();
            assert_ne!(
                state.config.device_features & (1 << VIRTIO_BLK_F_DISCARD),
                0,
                "RW file disk must advertise VIRTIO_BLK_F_DISCARD"
            );
            let cfg: virtio_blk_config =
                unsafe { std::ptr::read_unaligned(state.config.config_space.as_ptr().cast()) };
            assert!(u32::from_le(cfg.max_discard_sectors) >= 1024);
            assert!(u32::from_le(cfg.max_discard_seg) >= 1);
            assert!(u32::from_le(cfg.discard_sector_alignment) >= 1);
        }

        // RO memory disk must NOT advertise VIRTIO_BLK_F_DISCARD
        let ro_dev = BlockDevice::<MockBackend>::new_read_only_memory(vec![0u8; 4096]).unwrap();
        assert_eq!(
            ro_dev.state.lock().unwrap().config.device_features & (1 << VIRTIO_BLK_F_DISCARD),
            0
        );

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 65536)]).unwrap();
        let make_discard = |sector: u64, num_sectors: u32, flags: u32| -> Vec<u8> {
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(&sector.to_le_bytes());
            b.extend_from_slice(&num_sectors.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b
        };

        let mut backing = dev.backing.lock().unwrap();

        // 1. Valid discard of 8 sectors (4 KiB) at sector 8 (offset 4096)
        let ok_req = ParsedRequest {
            request_type: RequestType::Discard,
            sector: 0,
            status_addr: GuestAddress(0x100),
            data_segments: vec![DataSegment::Write {
                data: make_discard(8, 8, 0),
            }],
            read_error: false,
        };
        let (used, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &ok_req, &mem);
        assert_eq!(used, 1);
        assert_eq!(st, VIRTIO_BLK_S_OK as u8);

        // On Linux, FALLOC_FL_PUNCH_HOLE zeroes the punched 4 KiB range while preserving neighbors.
        #[cfg(target_os = "linux")]
        {
            if let BlockBacking::File(ref f) = *backing {
                let mut before = [0u8; 4096];
                let mut punched = [0u8; 4096];
                let mut after = [0u8; 4096];
                f.read_exact_at(&mut before, 0).unwrap();
                f.read_exact_at(&mut punched, 4096).unwrap();
                f.read_exact_at(&mut after, 8192).unwrap();
                assert!(before.iter().all(|&b| b == 0x5A));
                assert!(punched.iter().all(|&b| b == 0x00));
                assert!(after.iter().all(|&b| b == 0x5A));
            }
        }

        // 2. Out-of-bounds discard -> IOERR
        let oob_req = ParsedRequest {
            request_type: RequestType::Discard,
            sector: 0,
            status_addr: GuestAddress(0x101),
            data_segments: vec![DataSegment::Write {
                data: make_discard(120, 32, 0),
            }],
            read_error: false,
        };
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &oob_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_IOERR as u8);

        // 3. Sector overflow (1 << 55) -> IOERR
        let ovf_req = ParsedRequest {
            request_type: RequestType::Discard,
            sector: 0,
            status_addr: GuestAddress(0x102),
            data_segments: vec![DataSegment::Write {
                data: make_discard(1u64 << 55, 8, 0),
            }],
            read_error: false,
        };
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &ovf_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_IOERR as u8);

        // 4. Non-zero flags -> UNSUPP per VirtIO spec 5.2.6.2
        let flags_req = ParsedRequest {
            request_type: RequestType::Discard,
            sector: 0,
            status_addr: GuestAddress(0x103),
            data_segments: vec![DataSegment::Write {
                data: make_discard(0, 8, 1),
            }],
            read_error: false,
        };
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &flags_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_UNSUPP as u8);

        // 5. Malformed payload length (not multiple of 16) -> IOERR
        let bad_len_req = ParsedRequest {
            request_type: RequestType::Discard,
            sector: 0,
            status_addr: GuestAddress(0x104),
            data_segments: vec![DataSegment::Write {
                data: vec![0u8; 12],
            }],
            read_error: false,
        };
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &bad_len_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_IOERR as u8);

        // 6. Discard on RO device -> IOERR
        let mut ro_backing = ro_dev.backing.lock().unwrap();
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut ro_backing, &ok_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_IOERR as u8);
    }

    #[test]
    fn test_block_device_qcow2_auto_detect_io_and_discard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk64g.qcow2");
        let virtual_size = 64u64 * 1024 * 1024 * 1024;
        drop(qcow2::Qcow2Image::create_empty(&path, virtual_size).unwrap());

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let dev = BlockDevice::<MockBackend>::new(file).unwrap();

        {
            let state = dev.state.lock().unwrap();
            let cfg: virtio_blk_config =
                unsafe { std::ptr::read_unaligned(state.config.config_space.as_ptr().cast()) };
            assert_eq!(u64::from_le(cfg.capacity), virtual_size >> SECTOR_SHIFT);
            assert_eq!(u32::from_le(cfg.discard_sector_alignment), 128); // 64 KiB clusters
        }

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 131_072)]).unwrap();
        let mut backing = dev.backing.lock().unwrap();
        let init_host_size = std::fs::metadata(&path).unwrap().len();

        // Write 64 KiB at sector 256 (offset 128 KiB).
        let write_req = ParsedRequest {
            request_type: RequestType::Out,
            sector: 256,
            status_addr: GuestAddress(0x100),
            data_segments: vec![DataSegment::Write {
                data: vec![0xA5u8; 65536],
            }],
            read_error: false,
        };
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &write_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_OK as u8);
        let after_write = std::fs::metadata(&path).unwrap().len();
        assert!(after_write > init_host_size);

        // Read back and verify.
        let read_req = ParsedRequest {
            request_type: RequestType::In,
            sector: 256,
            status_addr: GuestAddress(0x101),
            data_segments: vec![DataSegment::Read {
                addr: GuestAddress(0x1000),
                len: 4096,
            }],
            read_error: false,
        };
        let (used, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &read_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_OK as u8);
        assert_eq!(used, 4097);
        let mut got = [0u8; 4096];
        mem.read_slice(&mut got, GuestAddress(0x1000)).unwrap();
        assert!(got.iter().all(|&b| b == 0xA5));

        // Flush succeeds.
        let flush_req = ParsedRequest {
            request_type: RequestType::Flush,
            sector: 0,
            status_addr: GuestAddress(0x102),
            data_segments: vec![],
            read_error: false,
        };
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &flush_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_OK as u8);

        // Discard those 128 sectors (64 KiB) -> host QCOW2 file shrinks back!
        let mut dpay = Vec::with_capacity(16);
        dpay.extend_from_slice(&256u64.to_le_bytes());
        dpay.extend_from_slice(&128u32.to_le_bytes());
        dpay.extend_from_slice(&0u32.to_le_bytes());
        let discard_req = ParsedRequest {
            request_type: RequestType::Discard,
            sector: 0,
            status_addr: GuestAddress(0x103),
            data_segments: vec![DataSegment::Write { data: dpay }],
            read_error: false,
        };
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &discard_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_OK as u8);
        assert!(std::fs::metadata(&path).unwrap().len() < after_write);

        // Read back after discard returns zeroes.
        let (_, st) =
            BlockDevice::<MockBackend>::process_parsed_request(&mut backing, &read_req, &mem);
        assert_eq!(st, VIRTIO_BLK_S_OK as u8);
        mem.read_slice(&mut got, GuestAddress(0x1000)).unwrap();
        assert!(got.iter().all(|&b| b == 0x00));
    }
}
