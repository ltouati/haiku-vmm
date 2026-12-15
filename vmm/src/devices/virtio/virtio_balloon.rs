// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 Memory Balloon Device (`DeviceType::Balloon = 5`) with
//! automatic Free Page Reporting (`VIRTIO_BALLOON_F_REPORTING`) and OOM deflate
//! (`VIRTIO_BALLOON_F_DEFLATE_ON_OOM`).

use std::borrow::{Borrow, BorrowMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, default_signal_interrupt, signal_level_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

pub const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u32 = 2;
pub const VIRTIO_BALLOON_F_REPORTING: u32 = 5;

pub const BALLOON_INFLATE_Q: usize = 0;
pub const BALLOON_DEFLATE_Q: usize = 1;
pub const BALLOON_REPORTING_Q: usize = 2;
pub const BALLOON_PAGE_SIZE: u64 = 4096;

/// Must be >= Linux `PAGE_REPORTING_CAPACITY` (32).
const BALLOON_QUEUE_SIZE: u16 = 128;
/// Cap a single PFN descriptor read to 1 MiB (262,144 PFNs = 1 GiB) to prevent guest OOM DoS.
const MAX_PFN_DESC_BYTES: usize = 1024 * 1024;

struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
    guest_mem: Option<GuestMemoryMmap>,
}

pub struct VirtioBalloonDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedState<B>>>,
    injector: Option<VcpuInjector<B>>,
    reclaimed_pages: AtomicU64,
    reported_bytes: AtomicU64,
}

impl<B: HypervisorBackend> VirtioBalloonDevice<B> {
    pub fn new() -> anyhow::Result<Self> {
        let queues = vec![
            Queue::new(BALLOON_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create balloon inflateq: {e:?}"))?,
            Queue::new(BALLOON_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create balloon deflateq: {e:?}"))?,
            Queue::new(BALLOON_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create balloon reporting_vq: {e:?}"))?,
        ];

        let device_features = (1u64 << VIRTIO_F_VERSION_1)
            | (1u64 << VIRTIO_BALLOON_F_DEFLATE_ON_OOM)
            | (1u64 << VIRTIO_BALLOON_F_REPORTING);

        // struct virtio_balloon_config { __le32 num_pages; __le32 actual; }
        let config_space = vec![0u8; 8];

        let state = SharedState {
            config: VirtioConfig::new(device_features, queues, config_space),
            pic: None,
            irq_line: 0,
            level_trigger: false,
            guest_mem: None,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            injector: None,
            reclaimed_pages: AtomicU64::new(0),
            reported_bytes: AtomicU64::new(0),
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned balloon lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        self.injector = Some(injector);
        let mut state = self.state.lock().expect("Poisoned balloon lock");
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state
            .lock()
            .expect("Poisoned balloon lock")
            .level_trigger = enabled;
    }

    pub fn reclaimed_pages(&self) -> u64 {
        self.reclaimed_pages.load(Ordering::Relaxed)
    }

    pub fn reported_bytes(&self) -> u64 {
        self.reported_bytes.load(Ordering::Relaxed)
    }

    fn reclaim_guest_range(mem: &GuestMemoryMmap, gpa: u64, len: u64) -> bool {
        if len == 0 || !gpa.is_multiple_of(BALLOON_PAGE_SIZE) || !len.is_multiple_of(BALLOON_PAGE_SIZE) {
            return false;
        }
        let Ok(len_usize) = usize::try_from(len) else {
            return false;
        };
        let Ok(slice) = mem.get_slice(GuestAddress(gpa), len_usize) else {
            return false;
        };
        if slice.len() != len_usize {
            return false;
        }
        let guard = slice.ptr_guard();
        let ptr = guard.as_ptr();
        if !(ptr as usize).is_multiple_of(BALLOON_PAGE_SIZE as usize) {
            return false;
        }

        // SAFETY: `get_slice` verified that `[ptr, ptr + len_usize)` lies strictly within a
        // single anonymous GuestMemoryMmap region and both `ptr` and `len_usize` are 4 KiB-aligned.
        #[cfg(target_os = "linux")]
        let rc = unsafe { libc::madvise(ptr.cast_mut().cast(), len_usize, libc::MADV_DONTNEED) };

        #[cfg(not(target_os = "linux"))]
        let rc =
            unsafe { libc::posix_madvise(ptr.cast_mut().cast(), len_usize, libc::MADV_DONTNEED) };

        rc == 0
    }

    fn process_inflate_chain(
        &self,
        mem: &GuestMemoryMmap,
        chain: virtio_queue::DescriptorChain<&GuestMemoryMmap>,
    ) {
        let mut pfn_buf = Vec::new();
        for desc in chain {
            if desc.is_write_only() {
                continue;
            }
            let len = (desc.len() as usize).min(MAX_PFN_DESC_BYTES);
            let aligned_len = len & !3;
            if aligned_len == 0 {
                continue;
            }
            pfn_buf.resize(aligned_len, 0);
            if mem.read_slice(&mut pfn_buf, desc.addr()).is_err() {
                continue;
            }
            let (chunks, _) = pfn_buf.as_chunks::<4>();
            for chunk in chunks {
                let pfn = u32::from_le_bytes(*chunk);
                if let Some(gpa) = u64::from(pfn).checked_mul(BALLOON_PAGE_SIZE)
                    && Self::reclaim_guest_range(mem, gpa, BALLOON_PAGE_SIZE)
                {
                    self.reclaimed_pages.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn process_reporting_chain(
        &self,
        mem: &GuestMemoryMmap,
        chain: virtio_queue::DescriptorChain<&GuestMemoryMmap>,
    ) {
        for desc in chain {
            let gpa = desc.addr().0;
            let len = u64::from(desc.len());
            if Self::reclaim_guest_range(mem, gpa, len) {
                self.reported_bytes.fetch_add(len, Ordering::Relaxed);
            }
        }
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for VirtioBalloonDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Balloon as u32
    }
}

impl<B: HypervisorBackend> VirtioDeviceActions for VirtioBalloonDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Balloon activated (inflateq + deflateq + free-page reporting)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Balloon reset");
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for VirtioBalloonDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for VirtioBalloonDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> VirtioConfigAccess for VirtioBalloonDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned balloon lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend> VirtioMmioDevice for VirtioBalloonDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        let queue_idx = val as usize;
        let mut state = self.state.lock().expect("Poisoned balloon lock");
        let Some(mem) = state.guest_mem.clone() else {
            return;
        };
        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        let use_level = state.level_trigger;

        let mut needs_interrupt = false;
        if let Some(queue) = state.config.queues.get_mut(queue_idx) {
            while let Some(chain) = queue.pop_descriptor_chain(&mem) {
                let head_index = chain.head_index();
                match queue_idx {
                    BALLOON_INFLATE_Q => self.process_inflate_chain(&mem, chain),
                    BALLOON_DEFLATE_Q => {
                        // Host OS demand-zeroes previously reclaimed anonymous pages on fault.
                    }
                    BALLOON_REPORTING_Q => self.process_reporting_chain(&mem, chain),
                    _ => {}
                }
                let _ = queue.add_used(&mem, head_index, 0);
                needs_interrupt = true;
            }
        }

        if needs_interrupt {
            if use_level {
                signal_level_interrupt(&mut state.config, pic.as_ref(), irq_line);
            } else {
                default_signal_interrupt(&mut state.config, pic.as_ref(), irq_line);
            }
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
    use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use virtio_queue::QueueT;
    use vm_memory::{Bytes, GuestAddress};

    fn setup_queue_in_mem(
        mem: &GuestMemoryMmap,
        queue: &mut Queue,
        desc_addr: u64,
        avail_addr: u64,
        used_addr: u64,
    ) {
        queue.set_size(64);
        queue.set_desc_table_address(Some(desc_addr as u32), Some((desc_addr >> 32) as u32));
        queue.set_avail_ring_address(Some(avail_addr as u32), Some((avail_addr >> 32) as u32));
        queue.set_used_ring_address(Some(used_addr as u32), Some((used_addr >> 32) as u32));
        queue.set_ready(true);
        mem.write_slice(&[0u8; 64], GuestAddress(avail_addr)).unwrap();
        mem.write_slice(&[0u8; 64], GuestAddress(used_addr)).unwrap();
    }

    fn write_desc(
        mem: &GuestMemoryMmap,
        desc_table: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let base = desc_table + u64::from(idx) * 16;
        mem.write_slice(&addr.to_le_bytes(), GuestAddress(base)).unwrap();
        mem.write_slice(&len.to_le_bytes(), GuestAddress(base + 8)).unwrap();
        mem.write_slice(&flags.to_le_bytes(), GuestAddress(base + 12)).unwrap();
        mem.write_slice(&next.to_le_bytes(), GuestAddress(base + 14)).unwrap();
    }

    fn push_avail(mem: &GuestMemoryMmap, avail_addr: u64, avail_idx: u16, head: u16) {
        let ring_off = avail_addr + 4 + u64::from(avail_idx % 64) * 2;
        mem.write_slice(&head.to_le_bytes(), GuestAddress(ring_off)).unwrap();
        mem.write_slice(&(avail_idx + 1).to_le_bytes(), GuestAddress(avail_addr + 2))
            .unwrap();
    }

    #[test]
    fn test_balloon_features_inflate_deflate_and_free_page_reporting() {
        let mut dev = VirtioBalloonDevice::<MockBackend>::new().unwrap();
        assert_eq!(dev.device_type(), DeviceType::Balloon as u32);

        // Verify features, 3 queues (size >= 32 for PAGE_REPORTING_CAPACITY), and 8-byte config space
        dev.with_config(|cfg| {
            assert_ne!(cfg.device_features & (1u64 << VIRTIO_F_VERSION_1), 0);
            assert_ne!(
                cfg.device_features & (1u64 << VIRTIO_BALLOON_F_DEFLATE_ON_OOM),
                0
            );
            assert_ne!(
                cfg.device_features & (1u64 << VIRTIO_BALLOON_F_REPORTING),
                0
            );
            assert_eq!(cfg.queues.len(), 3);
            assert!(cfg.queues[BALLOON_REPORTING_Q].max_size() >= 32);
            assert_eq!(cfg.config_space.len(), 8);
        });

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        dev.set_memory(mem.clone());

        // Set up inflateq (0), deflateq (1), reporting_vq (2)
        dev.with_config(|cfg| {
            setup_queue_in_mem(&mem, &mut cfg.queues[0], 0x1000, 0x2000, 0x3000);
            setup_queue_in_mem(&mem, &mut cfg.queues[1], 0x4000, 0x5000, 0x6000);
            setup_queue_in_mem(&mem, &mut cfg.queues[2], 0x7000, 0x8000, 0x9000);
        });

        // Fill target guest pages 0x10000 (PFN 16) and 0x20000 (PFN 32) with non-zero data
        mem.write_slice(&vec![0xABu8; 4096], GuestAddress(0x10000))
            .unwrap();
        mem.write_slice(&vec![0xCDu8; 8192], GuestAddress(0x20000))
            .unwrap();

        // 1. Inflate PFN 16 (valid) + PFN 0x00FF_FFFF (out-of-RAM, must be safely ignored)
        let mut pfns = Vec::new();
        pfns.extend_from_slice(&16u32.to_le_bytes());
        pfns.extend_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        mem.write_slice(&pfns, GuestAddress(0xA000)).unwrap();
        write_desc(&mem, 0x1000, 0, 0xA000, pfns.len() as u32, 0, 0);
        push_avail(&mem, 0x2000, 0, 0);
        dev.queue_notify(BALLOON_INFLATE_Q as u32);
        assert_eq!(dev.reclaimed_pages(), 1);

        #[cfg(target_os = "linux")]
        {
            let mut check = [0xFFu8; 4096];
            mem.read_slice(&mut check, GuestAddress(0x10000)).unwrap();
            assert!(
                check.iter().all(|&b| b == 0),
                "MADV_DONTNEED must zero anonymous guest page"
            );
        }

        // 2. Deflate PFN 16 completes cleanly
        mem.write_slice(&16u32.to_le_bytes(), GuestAddress(0xA100))
            .unwrap();
        write_desc(&mem, 0x4000, 0, 0xA100, 4, 0, 0);
        push_avail(&mem, 0x5000, 0, 0);
        dev.queue_notify(BALLOON_DEFLATE_Q as u32);
        let used_idx: u16 = mem.read_obj(GuestAddress(0x6002)).unwrap();
        assert_eq!(used_idx, 1);

        // 3. Free Page Reporting: valid 8 KiB range at 0x20000 + invalid OOB range (0x9000_0000)
        write_desc(
            &mem,
            0x7000,
            0,
            0x20000,
            8192,
            VRING_DESC_F_WRITE as u16 | 1, // NEXT
            1,
        );
        write_desc(
            &mem,
            0x7000,
            1,
            0x9000_0000,
            4096,
            VRING_DESC_F_WRITE as u16,
            0,
        );
        push_avail(&mem, 0x8000, 0, 0);
        dev.queue_notify(BALLOON_REPORTING_Q as u32);
        assert_eq!(dev.reported_bytes(), 8192);
        let rep_used: u16 = mem.read_obj(GuestAddress(0x9002)).unwrap();
        assert_eq!(rep_used, 1);

        #[cfg(target_os = "linux")]
        {
            let mut check = [0xFFu8; 8192];
            mem.read_slice(&mut check, GuestAddress(0x20000)).unwrap();
            assert!(
                check.iter().all(|&b| b == 0),
                "free page reporting must reclaim guest range"
            );
        }
    }
}
