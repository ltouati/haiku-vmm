// SPDX-License-Identifier: MIT
//! Legacy VirtIO-Net PCI device (`DeviceType::Net`, PCI ID `0x1000`) with pluggable `NetBackend`.
//!
//! Architecture:
//! - Guest-facing VirtIO queues (Queue 0 = RX, Queue 1 = TX) with 10-byte legacy `virtio_net_hdr`
//!   (`VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_RING_F_INDIRECT_DESC`, no MRG_RXBUF).
//! - vCPU `queue_notify` never blocks on host I/O: TX chains are drained in microseconds into a
//!   bounded pending queue and completed immediately, then the dedicated `vmm-net-worker` thread
//!   is woken via `WakePipe`.
//! - The `vmm-net-worker` thread exclusively owns `Box<dyn NetBackend>`, sleeps in `poll(2)` with
//!   0% idle CPU, forwards TX frames to the backend, and injects RX frames into Queue 0 with
//!   level-triggered PCI interrupts + `VcpuInjector::kick()`.

use std::borrow::{Borrow, BorrowMut};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use virtio_bindings::virtio_ring::{VIRTIO_RING_F_INDIRECT_DESC, VRING_DESC_F_WRITE};
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueOwnedT, QueueT};
use vm_memory::{Address, Bytes, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::net_backend::{
    MAX_ETH_FRAME_LEN, NetBackend, WakeHandle, WakePipe,
};
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, signal_guest_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

const QUEUE_SIZE: u16 = 256;
const RX_QUEUE_IDX: usize = 0;
const TX_QUEUE_IDX: usize = 1;

/// Legacy `struct virtio_net_hdr` size (10 bytes when neither `MRG_RXBUF` nor `VERSION_1` is set).
pub const VIRTIO_NET_HDR_LEN: usize = 10;

/// VirtIO-Net feature bits (legacy 32-bit feature space).
const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_F_STATUS: u64 = 1 << 16;

/// Link status flag (`VIRTIO_NET_S_LINK_UP`).
const VIRTIO_NET_S_LINK_UP: u16 = 1;

/// Bounded queue depth for pending TX/RX frames to prevent guest-triggerable RAM exhaustion.
const MAX_PENDING_FRAMES: usize = 256;

/// Maximum poll interval when idle in the worker thread.
const WORKER_MAX_WAIT: Duration = Duration::from_millis(250);

struct SharedNetState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    guest_mem: Option<GuestMemoryMmap>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    injector: Option<VcpuInjector<B>>,
    irq_line: u8,
    level_trigger: bool,
    tx_pending: VecDeque<Vec<u8>>,
    rx_pending: VecDeque<Vec<u8>>,
    tx_scratch: Vec<u8>,
    tx_completions: Vec<u16>,
}

struct WorkerHandle {
    stop: Arc<AtomicBool>,
    waker: WakeHandle,
    join: JoinHandle<Box<dyn NetBackend>>,
}

/// VirtIO-Net device backed by any `NetBackend` implementation (`UserNetBackend` or `TapNetBackend`).
pub struct VirtioNetDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedNetState<B>>>,
    backend: Mutex<Option<Box<dyn NetBackend>>>,
    worker: Mutex<Option<WorkerHandle>>,
}

impl<B: HypervisorBackend> VirtioNetDevice<B> {
    pub fn new(mac: [u8; 6], backend: Box<dyn NetBackend>) -> anyhow::Result<Self> {
        let queues = vec![
            Queue::new(QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create VirtIO-Net RX queue: {e:?}"))?,
            Queue::new(QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create VirtIO-Net TX queue: {e:?}"))?,
        ];

        // Legacy VirtIO-Net config space:
        //   offset 0..6: mac[6]
        //   offset 6..8: status (u16 LE, bit 0 = LINK_UP)
        let mut config_space = Vec::with_capacity(8);
        config_space.extend_from_slice(&mac);
        config_space.extend_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());

        let device_features =
            VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | (1u64 << VIRTIO_RING_F_INDIRECT_DESC);

        let state = SharedNetState {
            config: VirtioConfig::new(device_features, queues, config_space),
            guest_mem: None,
            pic: None,
            injector: None,
            irq_line: 0,
            level_trigger: true,
            tx_pending: VecDeque::with_capacity(64),
            rx_pending: VecDeque::with_capacity(64),
            tx_scratch: Vec::with_capacity(VIRTIO_NET_HDR_LEN + MAX_ETH_FRAME_LEN),
            tx_completions: Vec::with_capacity(64),
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            backend: Mutex::new(Some(backend)),
            worker: Mutex::new(None),
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned VirtioNet lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        let mut state = self.state.lock().expect("Poisoned VirtioNet lock");
        state.injector = Some(injector);
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state
            .lock()
            .expect("Poisoned VirtioNet lock")
            .level_trigger = enabled;
    }

    fn stop_worker(&self) {
        let handle = self
            .worker
            .lock()
            .expect("Poisoned VirtioNet worker lock")
            .take();
        if let Some(handle) = handle {
            handle.stop.store(true, Ordering::Release);
            handle.waker.wake();
            if let Ok(backend) = handle.join.join() {
                *self
                    .backend
                    .lock()
                    .expect("Poisoned VirtioNet backend lock") = Some(backend);
            }
        }
    }

    /// Deliver as many frames from `state.rx_pending` as there are available RX descriptor chains.
    /// Returns `true` if at least one descriptor chain was added to the used ring.
    fn deliver_rx_locked(state: &mut SharedNetState<B>, mem: &GuestMemoryMmap) -> bool {
        let mut used_any = false;

        while !state.rx_pending.is_empty() {
            let Some(queue) = state.config.queues.get_mut(RX_QUEUE_IDX) else {
                break;
            };
            if !queue.ready() {
                break;
            }
            let Some(chain) = queue.iter(mem).ok().and_then(|mut it| it.next()) else {
                break;
            };

            let frame = state.rx_pending.pop_front().expect("checked non-empty");
            let head_index = chain.head_index();
            let hdr = [0u8; VIRTIO_NET_HDR_LEN];
            let total_needed = VIRTIO_NET_HDR_LEN + frame.len();
            let mut offset = 0usize;

            for desc in chain {
                if (desc.flags() & VRING_DESC_F_WRITE as u16) == 0 {
                    continue;
                }
                if offset >= total_needed {
                    break;
                }

                let desc_len = desc.len() as usize;
                let mut desc_pos = 0usize;

                // 1. Write remaining portion of 10-byte virtio_net_hdr
                if offset < VIRTIO_NET_HDR_LEN && desc_pos < desc_len {
                    let hdr_rem = VIRTIO_NET_HDR_LEN - offset;
                    let chunk = hdr_rem.min(desc_len - desc_pos);
                    if let Some(addr) = desc.addr().checked_add(desc_pos as u64) {
                        let _ = mem.write_slice(&hdr[offset..offset + chunk], addr);
                    }
                    offset += chunk;
                    desc_pos += chunk;
                }

                // 2. Write remaining portion of Ethernet frame
                if offset >= VIRTIO_NET_HDR_LEN && offset < total_needed && desc_pos < desc_len {
                    let frame_off = offset - VIRTIO_NET_HDR_LEN;
                    let frame_rem = frame.len() - frame_off;
                    let chunk = frame_rem.min(desc_len - desc_pos);
                    if let Some(addr) = desc.addr().checked_add(desc_pos as u64) {
                        let _ = mem.write_slice(&frame[frame_off..frame_off + chunk], addr);
                    }
                    offset += chunk;
                }
            }

            if offset < total_needed {
                log::warn!(
                    "VirtIO-Net RX descriptor chain too short ({offset} < {total_needed} bytes)"
                );
            }
            let _ = queue.add_used(mem, head_index, offset as u32);
            used_any = true;
        }

        used_any
    }

    fn raise_irq_locked(state: &mut SharedNetState<B>) {
        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        let level_trigger = state.level_trigger;
        let injector = state.injector.clone();
        signal_guest_interrupt(&mut state.config, pic.as_ref(), irq_line, level_trigger);
        if let Some(inj) = injector {
            let _ = inj.kick();
        }
    }

    fn run_worker(
        state: Arc<Mutex<SharedNetState<B>>>,
        mut backend: Box<dyn NetBackend>,
        wake_pipe: WakePipe,
        stop: Arc<AtomicBool>,
    ) -> Box<dyn NetBackend> {
        let mut local_tx: Vec<Vec<u8>> = Vec::with_capacity(32);
        let mut rx_buf = [0u8; MAX_ETH_FRAME_LEN + 64];

        while !stop.load(Ordering::Acquire) {
            wake_pipe.drain();

            // 1. Drain pending guest TX frames under short lock, then transmit outside lock.
            {
                let mut guard = state.lock().expect("Poisoned VirtioNet lock");
                while let Some(frame) = guard.tx_pending.pop_front() {
                    local_tx.push(frame);
                }
            }

            for frame in local_tx.drain(..) {
                if let Err(e) = backend.send_frame(&frame) {
                    log::debug!("VirtIO-Net backend TX error: {e}");
                }
            }

            // 2. Drive backend non-blocking maintenance (smoltcp / host sockets).
            if let Err(e) = backend.poll_now() {
                log::debug!("VirtIO-Net backend poll_now error: {e}");
            }

            // 3. Drain incoming frames from backend and inject into guest RX queue.
            let mut got_frames = Vec::new();
            let room = {
                let guard = state.lock().expect("Poisoned VirtioNet lock");
                MAX_PENDING_FRAMES.saturating_sub(guard.rx_pending.len())
            };
            for _ in 0..room {
                match backend.recv_frame(&mut rx_buf) {
                    Ok(Some(len)) if (14..=MAX_ETH_FRAME_LEN).contains(&len) => {
                        got_frames.push(rx_buf[..len].to_vec());
                    }
                    Ok(Some(_)) => {
                        // Drop runt or oversized frame
                    }
                    Ok(None) => break,
                    Err(e) => {
                        log::debug!("VirtIO-Net backend RX error: {e}");
                        break;
                    }
                }
            }

            let mut need_immediate_retry = false;
            {
                let mut guard = state.lock().expect("Poisoned VirtioNet lock");
                for frame in got_frames {
                    if guard.rx_pending.len() < MAX_PENDING_FRAMES {
                        guard.rx_pending.push_back(frame);
                    }
                }
                if !guard.rx_pending.is_empty()
                    && let Some(mem) = guard.guest_mem.clone()
                    && Self::deliver_rx_locked(&mut guard, &mem)
                {
                    Self::raise_irq_locked(&mut guard);
                }
                if !guard.tx_pending.is_empty() {
                    need_immediate_retry = true;
                }
            }

            if stop.load(Ordering::Acquire) {
                break;
            }
            if need_immediate_retry {
                continue;
            }

            // 4. Sleep in poll(2) until host network I/O, wake pipe, or timer expiry.
            if let Err(e) = backend.poll_and_wait(wake_pipe.rx_fd(), WORKER_MAX_WAIT) {
                log::debug!("VirtIO-Net backend poll_and_wait error: {e}");
                thread::sleep(Duration::from_millis(5));
            }
        }

        backend
    }
}

impl<B: HypervisorBackend> Drop for VirtioNetDevice<B> {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

impl<B: HypervisorBackend> VirtioConfigAccess for VirtioNetDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned VirtioNet lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for VirtioNetDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Net as u32
    }
}

impl<B: HypervisorBackend + 'static> VirtioDeviceActions for VirtioNetDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        let mut worker_guard = self.worker.lock().expect("Poisoned VirtioNet worker lock");
        if worker_guard.is_some() {
            return Ok(());
        }
        let Some(backend) = self
            .backend
            .lock()
            .expect("Poisoned VirtioNet backend lock")
            .take()
        else {
            return Ok(());
        };

        let wake_pipe =
            WakePipe::new().map_err(|e| anyhow::anyhow!("Failed to create net wake pipe: {e}"))?;
        let waker = wake_pipe.handle();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let state_clone = Arc::clone(&self.state);

        let join = thread::Builder::new()
            .name("vmm-net-worker".to_string())
            .spawn(move || Self::run_worker(state_clone, backend, wake_pipe, stop_clone))
            .map_err(|e| anyhow::anyhow!("Failed to spawn vmm-net-worker: {e}"))?;

        *worker_guard = Some(WorkerHandle { stop, waker, join });
        log::info!("VirtIO-Net activated (vmm-net-worker started)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        self.stop_worker();
        let mut state = self.state.lock().expect("Poisoned VirtioNet lock");
        state.tx_pending.clear();
        state.rx_pending.clear();
        for q in &mut state.config.queues {
            q.reset();
        }
        state.config.interrupt_status.store(0, Ordering::SeqCst);
        log::debug!("VirtIO-Net reset");
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for VirtioNetDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unsafe {
            let guard = self.state.lock().expect("Poisoned VirtioNet lock");
            let ptr = &raw const guard.config;
            &*ptr
        }
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for VirtioNetDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unsafe {
            let mut guard = self.state.lock().expect("Poisoned VirtioNet lock");
            let ptr = &raw mut guard.config;
            &mut *ptr
        }
    }
}

impl<B: HypervisorBackend + 'static> VirtioMmioDevice for VirtioNetDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        let mut wake_worker = false;

        {
            let mut state = self.state.lock().expect("Poisoned VirtioNet lock");
            let Some(mem) = state.guest_mem.clone() else {
                return;
            };

            match val as usize {
                RX_QUEUE_IDX => {
                    // Guest posted new RX buffers: deliver any queued frames immediately.
                    if !state.rx_pending.is_empty() && Self::deliver_rx_locked(&mut state, &mem) {
                        Self::raise_irq_locked(&mut state);
                    }
                    wake_worker = true;
                }
                TX_QUEUE_IDX => {
                    let mut used_any = false;
                    // Split borrows on SharedNetState to avoid any per-VMEXIT heap allocations.
                    let SharedNetState {
                        config,
                        tx_pending,
                        tx_scratch,
                        tx_completions,
                        ..
                    } = &mut *state;

                    tx_completions.clear();
                    if let Some(queue) = config.queues.get_mut(TX_QUEUE_IDX) {
                        let cap = VIRTIO_NET_HDR_LEN + MAX_ETH_FRAME_LEN;
                        crate::devices::virtio::consume_queue_iterator(queue, &mem, |chain| {
                            let head_index = chain.head_index();
                            tx_scratch.clear();

                            for desc in chain {
                                if (desc.flags() & VRING_DESC_F_WRITE as u16) != 0 {
                                    continue;
                                }
                                let rem = cap.saturating_sub(tx_scratch.len());
                                if rem == 0 {
                                    break;
                                }
                                let len = (desc.len() as usize).min(rem);
                                let old_len = tx_scratch.len();
                                tx_scratch.resize(old_len + len, 0);
                                if mem
                                    .read_slice(&mut tx_scratch[old_len..], desc.addr())
                                    .is_err()
                                {
                                    tx_scratch.truncate(old_len);
                                    break;
                                }
                            }

                            if tx_scratch.len() > VIRTIO_NET_HDR_LEN
                                && tx_pending.len() < MAX_PENDING_FRAMES
                            {
                                tx_pending.push_back(tx_scratch[VIRTIO_NET_HDR_LEN..].to_vec());
                            }
                            tx_completions.push(head_index);
                        });

                        for &head_index in tx_completions.iter() {
                            let _ = queue.add_used(&mem, head_index, 0);
                            used_any = true;
                        }
                    }

                    if used_any {
                        Self::raise_irq_locked(&mut state);
                        wake_worker = true;
                    }
                }
                _ => {}
            }
        }

        if wake_worker
            && let Some(worker) = self
                .worker
                .lock()
                .expect("Poisoned VirtioNet worker lock")
                .as_ref()
        {
            worker.waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::virtio::net_backend::DEFAULT_GUEST_MAC;
    use crate::system::backend::MockBackend;
    use std::os::fd::RawFd;
    use vm_memory::GuestAddress;

    struct LoopbackBackend {
        frames: VecDeque<Vec<u8>>,
    }

    impl NetBackend for LoopbackBackend {
        fn send_frame(&mut self, frame: &[u8]) -> std::io::Result<()> {
            self.frames.push_back(frame.to_vec());
            Ok(())
        }

        fn recv_frame(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
            let Some(f) = self.frames.pop_front() else {
                return Ok(None);
            };
            buf[..f.len()].copy_from_slice(&f);
            Ok(Some(f.len()))
        }

        fn poll_and_wait(&mut self, wake_rx_fd: RawFd, max_wait: Duration) -> std::io::Result<()> {
            let mut pfd = libc::pollfd {
                fd: wake_rx_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let _ = unsafe {
                libc::poll(
                    &raw mut pfd,
                    1,
                    max_wait.as_millis().min(50) as libc::c_int,
                )
            };
            Ok(())
        }
    }

    fn setup_legacy_queue(mem: &GuestMemoryMmap, queue: &mut Queue, base: u64) {
        let size = queue.max_size();
        let desc_size = 16 * u64::from(size);
        let avail_size = 6 + 2 * u64::from(size);
        let used_offset = (desc_size + avail_size + 4095) & !4095;
        queue.set_desc_table_address(Some(base as u32), Some((base >> 32) as u32));
        queue.set_avail_ring_address(
            Some((base + desc_size) as u32),
            Some(((base + desc_size) >> 32) as u32),
        );
        queue.set_used_ring_address(
            Some((base + used_offset) as u32),
            Some(((base + used_offset) >> 32) as u32),
        );
        queue.set_ready(true);
        // Zero rings
        let zeros = vec![0u8; (used_offset + 4096) as usize];
        mem.write_slice(&zeros, GuestAddress(base)).unwrap();
    }

    fn write_desc(mem: &GuestMemoryMmap, desc_base: u64, idx: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let off = desc_base + u64::from(idx) * 16;
        mem.write_obj(addr, GuestAddress(off)).unwrap();
        mem.write_obj(len, GuestAddress(off + 8)).unwrap();
        mem.write_obj(flags, GuestAddress(off + 12)).unwrap();
        mem.write_obj(next, GuestAddress(off + 14)).unwrap();
    }

    #[test]
    fn test_virtio_net_config_and_scatter_gather_tx_rx_loopback() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 2 * 1024 * 1024)]).unwrap();
        let backend = Box::new(LoopbackBackend {
            frames: VecDeque::new(),
        });
        let mut dev = VirtioNetDevice::<MockBackend>::new(DEFAULT_GUEST_MAC, backend).unwrap();
        dev.set_memory(mem.clone());

        // Verify config space: 6-byte MAC + u16 LINK_UP (1)
        dev.with_config(|cfg| {
            assert_eq!(&cfg.config_space[0..6], &DEFAULT_GUEST_MAC);
            assert_eq!(
                u16::from_le_bytes([cfg.config_space[6], cfg.config_space[7]]),
                VIRTIO_NET_S_LINK_UP
            );
            assert_ne!(cfg.device_features & VIRTIO_NET_F_MAC, 0);
            assert_ne!(cfg.device_features & VIRTIO_NET_F_STATUS, 0);
            setup_legacy_queue(&mem, &mut cfg.queues[RX_QUEUE_IDX], 0x10000);
            setup_legacy_queue(&mem, &mut cfg.queues[TX_QUEUE_IDX], 0x20000);
        });

        dev.activate().unwrap();

        // Post split-descriptor RX buffer (desc 0 = 10-byte hdr, desc 1 = 1514-byte payload)
        let rx_hdr_addr = 0x50000u64;
        let rx_body_addr = 0x51000u64;
        write_desc(
            &mem,
            0x10000,
            0,
            rx_hdr_addr,
            VIRTIO_NET_HDR_LEN as u32,
            (VRING_DESC_F_WRITE | virtio_bindings::virtio_ring::VRING_DESC_F_NEXT) as u16,
            1,
        );
        write_desc(
            &mem,
            0x10000,
            1,
            rx_body_addr,
            1514,
            VRING_DESC_F_WRITE as u16,
            0,
        );
        // Avail ring for RX (at 0x10000 + 256*16 = 0x11000)
        mem.write_obj(0u16, GuestAddress(0x11004)).unwrap(); // ring[0] = desc 0
        mem.write_obj(1u16, GuestAddress(0x11002)).unwrap(); // idx = 1
        dev.queue_notify(RX_QUEUE_IDX as u32);

        // Post split-descriptor TX packet (desc 0 = 10-byte hdr, desc 1 = 60-byte Ethernet frame)
        let tx_hdr_addr = 0x60000u64;
        let tx_body_addr = 0x61000u64;
        let mut frame = [0u8; 60];
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&DEFAULT_GUEST_MAC);
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        frame[14..24].copy_from_slice(b"VIRTIO-NET");
        mem.write_slice(&[0u8; VIRTIO_NET_HDR_LEN], GuestAddress(tx_hdr_addr))
            .unwrap();
        mem.write_slice(&frame, GuestAddress(tx_body_addr)).unwrap();

        write_desc(
            &mem,
            0x20000,
            0,
            tx_hdr_addr,
            VIRTIO_NET_HDR_LEN as u32,
            virtio_bindings::virtio_ring::VRING_DESC_F_NEXT as u16,
            1,
        );
        write_desc(&mem, 0x20000, 1, tx_body_addr, frame.len() as u32, 0, 0);
        mem.write_obj(0u16, GuestAddress(0x21004)).unwrap();
        mem.write_obj(1u16, GuestAddress(0x21002)).unwrap();
        dev.queue_notify(TX_QUEUE_IDX as u32);

        // Wait for worker thread to loop the frame back into RX used ring
        // Used ring for RX is at 0x10000 + align4096(4096 + 518) = 0x12000
        let mut rx_used_idx = 0u16;
        for _ in 0..100 {
            rx_used_idx = mem.read_obj::<u16>(GuestAddress(0x12002)).unwrap();
            if rx_used_idx >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(rx_used_idx, 1, "Expected 1 RX completion from loopback");

        let used_len = mem.read_obj::<u32>(GuestAddress(0x12008)).unwrap();
        assert_eq!(used_len as usize, VIRTIO_NET_HDR_LEN + frame.len());

        let mut got_body = [0u8; 60];
        mem.read_slice(&mut got_body, GuestAddress(rx_body_addr))
            .unwrap();
        assert_eq!(got_body, frame);

        // Reset must stop worker and preserve backend for re-activation
        dev.reset().unwrap();
        assert!(dev.backend.lock().unwrap().is_some());
    }
}
