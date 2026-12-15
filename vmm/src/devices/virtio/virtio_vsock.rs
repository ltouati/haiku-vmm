// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 Vsock Device (`DeviceType::Vsock = 19`, Slot 9, IRQ 10, MMIO BAR0 `0xE000_4000`)
//! with Firecracker-compatible host Unix-socket bridge (`CONNECT <guest_port>\n` -> `OK <host_port>\n`).

use std::borrow::{Borrow, BorrowMut};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_ring::{VIRTIO_RING_F_INDIRECT_DESC, VRING_DESC_F_WRITE};
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueOwnedT, QueueT};
use vm_memory::{Address, Bytes, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::net_backend::{WakeHandle, WakePipe};
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, signal_guest_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

pub const VMADDR_CID_HOST: u64 = 2;
pub const DEFAULT_GUEST_CID: u64 = 3;

pub const VSOCK_VQ_RX: usize = 0;
pub const VSOCK_VQ_TX: usize = 1;
pub const VSOCK_VQ_EVENT: usize = 2;

pub const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;

pub const VIRTIO_VSOCK_OP_REQUEST: u16 = 1;
pub const VIRTIO_VSOCK_OP_RESPONSE: u16 = 2;
pub const VIRTIO_VSOCK_OP_RST: u16 = 3;
pub const VIRTIO_VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VIRTIO_VSOCK_OP_RW: u16 = 5;
pub const VIRTIO_VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VIRTIO_VSOCK_OP_CREDIT_REQUEST: u16 = 7;

pub const VIRTIO_VSOCK_SHUTDOWN_RCV: u32 = 1;
pub const VIRTIO_VSOCK_SHUTDOWN_SEND: u32 = 2;

const VSOCK_HDR_LEN: usize = 44;
const VSOCK_QUEUE_SIZE: u16 = 128;
const HOST_BUF_ALLOC: u32 = 65536;
const MAX_RX_PAYLOAD: usize = 4096;
const MAX_TX_PACKET_BYTES: usize = VSOCK_HDR_LEN + 65536;
const MAX_PENDING_PKTS: usize = 256;
const MAX_VSOCK_CONNS: usize = 64;
const MAX_PENDING_HANDSHAKES: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HANDSHAKE_LINE: usize = 64;

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioVsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub r#type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

const _: () = {
    assert!(std::mem::size_of::<VirtioVsockHdr>() == VSOCK_HDR_LEN);
};

impl VirtioVsockHdr {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; VSOCK_HDR_LEN] {
        let mut out = [0u8; VSOCK_HDR_LEN];
        out[0..8].copy_from_slice(&{ self.src_cid }.to_le_bytes());
        out[8..16].copy_from_slice(&{ self.dst_cid }.to_le_bytes());
        out[16..20].copy_from_slice(&{ self.src_port }.to_le_bytes());
        out[20..24].copy_from_slice(&{ self.dst_port }.to_le_bytes());
        out[24..28].copy_from_slice(&{ self.len }.to_le_bytes());
        out[28..30].copy_from_slice(&{ self.r#type }.to_le_bytes());
        out[30..32].copy_from_slice(&{ self.op }.to_le_bytes());
        out[32..36].copy_from_slice(&{ self.flags }.to_le_bytes());
        out[36..40].copy_from_slice(&{ self.buf_alloc }.to_le_bytes());
        out[40..44].copy_from_slice(&{ self.fwd_cnt }.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < VSOCK_HDR_LEN {
            return None;
        }
        Some(Self {
            src_cid: u64::from_le_bytes(buf[0..8].try_into().ok()?),
            dst_cid: u64::from_le_bytes(buf[8..16].try_into().ok()?),
            src_port: u32::from_le_bytes(buf[16..20].try_into().ok()?),
            dst_port: u32::from_le_bytes(buf[20..24].try_into().ok()?),
            len: u32::from_le_bytes(buf[24..28].try_into().ok()?),
            r#type: u16::from_le_bytes(buf[28..30].try_into().ok()?),
            op: u16::from_le_bytes(buf[30..32].try_into().ok()?),
            flags: u32::from_le_bytes(buf[32..36].try_into().ok()?),
            buf_alloc: u32::from_le_bytes(buf[36..40].try_into().ok()?),
            fwd_cnt: u32::from_le_bytes(buf[40..44].try_into().ok()?),
        })
    }
}

struct VsockPacket {
    hdr: VirtioVsockHdr,
    payload: Vec<u8>,
}

struct SharedVsockState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    guest_cid: u64,
    guest_mem: Option<GuestMemoryMmap>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    injector: Option<VcpuInjector<B>>,
    irq_line: u8,
    level_trigger: bool,
    tx_pending: VecDeque<VsockPacket>,
    rx_pending: VecDeque<VsockPacket>,
}

struct WorkerHandle {
    stop: Arc<AtomicBool>,
    waker: WakeHandle,
    join: JoinHandle<UnixListener>,
}

struct PendingHandshake {
    stream: UnixStream,
    buf: Vec<u8>,
    accepted_at: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Connecting,
    Established,
}

struct VsockConn {
    stream: UnixStream,
    host_port: u32,
    guest_port: u32,
    state: ConnState,
    to_host: VecDeque<u8>,
    ok_prefix_remaining: usize,
    tx_cnt: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    credit_requested: bool,
    fwd_cnt: u32,
    last_sent_fwd_cnt: u32,
    host_eof_sent: bool,
    guest_shutdown_send: bool,
    host_write_closed: bool,
}

impl VsockConn {
    fn peer_free_credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }
}

pub struct VirtioVsockDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedVsockState<B>>>,
    uds_path: PathBuf,
    listener: Mutex<Option<UnixListener>>,
    worker: Mutex<Option<WorkerHandle>>,
}

impl<B: HypervisorBackend> VirtioVsockDevice<B> {
    pub fn new(guest_cid: u64, uds_path: PathBuf) -> anyhow::Result<Self> {
        anyhow::ensure!(
            guest_cid >= 3,
            "VirtIO-Vsock guest CID must be >= 3 (got {guest_cid})"
        );

        if uds_path.exists() {
            if UnixStream::connect(&uds_path).is_ok() {
                anyhow::bail!(
                    "VirtIO-Vsock socket '{}' is already served by another process",
                    uds_path.display()
                );
            }
            let _ = fs::remove_file(&uds_path);
        }
        if let Some(parent) = uds_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(&uds_path)?;
        let _ = fs::set_permissions(&uds_path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;

        let queues = vec![
            Queue::new(VSOCK_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create vsock rx queue: {e:?}"))?,
            Queue::new(VSOCK_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create vsock tx queue: {e:?}"))?,
            Queue::new(VSOCK_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create vsock event queue: {e:?}"))?,
        ];

        let device_features = (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_RING_F_INDIRECT_DESC);
        let config_space = guest_cid.to_le_bytes().to_vec();

        let state = SharedVsockState {
            config: VirtioConfig::new(device_features, queues, config_space),
            guest_cid,
            guest_mem: None,
            pic: None,
            injector: None,
            irq_line: 0,
            level_trigger: true,
            tx_pending: VecDeque::with_capacity(64),
            rx_pending: VecDeque::with_capacity(64),
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            uds_path,
            listener: Mutex::new(Some(listener)),
            worker: Mutex::new(None),
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned vsock lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        let mut state = self.state.lock().expect("Poisoned vsock lock");
        state.injector = Some(injector);
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state
            .lock()
            .expect("Poisoned vsock lock")
            .level_trigger = enabled;
    }

    fn stop_worker(&self) {
        let handle = self
            .worker
            .lock()
            .expect("Poisoned vsock worker lock")
            .take();
        if let Some(handle) = handle {
            handle.stop.store(true, Ordering::Release);
            handle.waker.wake();
            if let Ok(listener) = handle.join.join() {
                *self.listener.lock().expect("Poisoned vsock listener lock") = Some(listener);
            }
        }
    }

    fn deliver_rx_locked(state: &mut SharedVsockState<B>, mem: &GuestMemoryMmap) -> bool {
        let mut used_any = false;
        while !state.rx_pending.is_empty() {
            let Some(queue) = state.config.queues.get_mut(VSOCK_VQ_RX) else {
                break;
            };
            if !queue.ready() {
                break;
            }
            let Some(chain) = queue.iter(mem).ok().and_then(|mut it| it.next()) else {
                break;
            };

            let pkt = state.rx_pending.pop_front().expect("checked non-empty");
            let head_index = chain.head_index();
            let hdr_bytes = pkt.hdr.to_bytes();
            let total_needed = VSOCK_HDR_LEN + pkt.payload.len();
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

                if offset < VSOCK_HDR_LEN && desc_pos < desc_len {
                    let chunk = (VSOCK_HDR_LEN - offset).min(desc_len - desc_pos);
                    if let Some(addr) = desc.addr().checked_add(desc_pos as u64) {
                        let _ = mem.write_slice(&hdr_bytes[offset..offset + chunk], addr);
                    }
                    offset += chunk;
                    desc_pos += chunk;
                }

                if offset >= VSOCK_HDR_LEN && offset < total_needed && desc_pos < desc_len {
                    let pay_off = offset - VSOCK_HDR_LEN;
                    let chunk = (pkt.payload.len() - pay_off).min(desc_len - desc_pos);
                    if let Some(addr) = desc.addr().checked_add(desc_pos as u64) {
                        let _ = mem.write_slice(&pkt.payload[pay_off..pay_off + chunk], addr);
                    }
                    offset += chunk;
                }
            }

            if offset < total_needed {
                log::warn!(
                    "VirtIO-Vsock RX descriptor chain too short ({offset} < {total_needed})"
                );
            }
            let _ = queue.add_used(mem, head_index, offset as u32);
            used_any = true;
        }
        used_any
    }

    fn raise_irq_locked(state: &mut SharedVsockState<B>) {
        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        let level_trigger = state.level_trigger;
        let injector = state.injector.clone();
        signal_guest_interrupt(&mut state.config, pic.as_ref(), irq_line, level_trigger);
        if let Some(inj) = injector {
            let _ = inj.kick();
        }
    }

    fn make_ctrl_pkt(
        guest_cid: u64,
        host_port: u32,
        guest_port: u32,
        op: u16,
        flags: u32,
        fwd_cnt: u32,
    ) -> VsockPacket {
        VsockPacket {
            hdr: VirtioVsockHdr {
                src_cid: VMADDR_CID_HOST,
                dst_cid: guest_cid,
                src_port: host_port,
                dst_port: guest_port,
                len: 0,
                r#type: VIRTIO_VSOCK_TYPE_STREAM,
                op,
                flags,
                buf_alloc: HOST_BUF_ALLOC,
                fwd_cnt,
            },
            payload: Vec::new(),
        }
    }

    fn run_worker(
        state: Arc<Mutex<SharedVsockState<B>>>,
        listener: UnixListener,
        uds_path: PathBuf,
        wake_pipe: WakePipe,
        stop: Arc<AtomicBool>,
    ) -> UnixListener {
        let guest_cid = state.lock().expect("Poisoned vsock lock").guest_cid;
        let mut pending: Vec<PendingHandshake> = Vec::new();
        let mut conns: HashMap<(u32, u32), VsockConn> = HashMap::new();
        let mut next_host_port: u32 = 10000;
        let mut local_tx: Vec<VsockPacket> = Vec::with_capacity(32);
        let mut out_rx: Vec<VsockPacket> = Vec::with_capacity(32);
        let mut read_buf = [0u8; MAX_RX_PAYLOAD];

        while !stop.load(Ordering::Acquire) {
            wake_pipe.drain();

            // 1. Drain guest TX packets under short lock.
            {
                let mut guard = state.lock().expect("Poisoned vsock lock");
                while let Some(pkt) = guard.tx_pending.pop_front() {
                    local_tx.push(pkt);
                }
            }

            // 2. Process guest TX packets.
            for pkt in local_tx.drain(..) {
                let src_port = { pkt.hdr.src_port };
                let dst_port = { pkt.hdr.dst_port };
                let op = { pkt.hdr.op };
                let flags = { pkt.hdr.flags };
                let peer_buf_alloc = { pkt.hdr.buf_alloc };
                let peer_fwd_cnt = { pkt.hdr.fwd_cnt };
                let key = (dst_port, src_port);

                match op {
                    VIRTIO_VSOCK_OP_REQUEST => {
                        // Guest -> Host connection attempt: try `<uds_path>_<dst_port>`, else RST.
                        if conns.len() < MAX_VSOCK_CONNS && !conns.contains_key(&key) {
                            let target = PathBuf::from(format!(
                                "{}_{}",
                                uds_path.display(),
                                dst_port
                            ));
                            if let Ok(stream) = UnixStream::connect(&target) {
                                let _ = stream.set_nonblocking(true);
                                conns.insert(
                                    key,
                                    VsockConn {
                                        stream,
                                        host_port: dst_port,
                                        guest_port: src_port,
                                        state: ConnState::Established,
                                        to_host: VecDeque::new(),
                                        ok_prefix_remaining: 0,
                                        tx_cnt: 0,
                                        peer_buf_alloc,
                                        peer_fwd_cnt,
                                        credit_requested: false,
                                        fwd_cnt: 0,
                                        last_sent_fwd_cnt: 0,
                                        host_eof_sent: false,
                                        guest_shutdown_send: false,
                                        host_write_closed: false,
                                    },
                                );
                                out_rx.push(Self::make_ctrl_pkt(
                                    guest_cid,
                                    dst_port,
                                    src_port,
                                    VIRTIO_VSOCK_OP_RESPONSE,
                                    0,
                                    0,
                                ));
                                continue;
                            }
                        }
                        out_rx.push(Self::make_ctrl_pkt(
                            guest_cid,
                            dst_port,
                            src_port,
                            VIRTIO_VSOCK_OP_RST,
                            0,
                            0,
                        ));
                    }
                    VIRTIO_VSOCK_OP_RESPONSE => {
                        if let Some(conn) = conns.get_mut(&key) {
                            conn.peer_buf_alloc = peer_buf_alloc;
                            conn.peer_fwd_cnt = peer_fwd_cnt;
                            if conn.state == ConnState::Connecting {
                                conn.state = ConnState::Established;
                                let ok_msg = format!("OK {}\n", conn.host_port);
                                conn.ok_prefix_remaining = ok_msg.len();
                                conn.to_host.extend(ok_msg.as_bytes());
                            }
                        } else {
                            out_rx.push(Self::make_ctrl_pkt(
                                guest_cid,
                                dst_port,
                                src_port,
                                VIRTIO_VSOCK_OP_RST,
                                0,
                                0,
                            ));
                        }
                    }
                    VIRTIO_VSOCK_OP_RW => {
                        let mut overflow = false;
                        if let Some(conn) = conns.get_mut(&key) {
                            if conn.state != ConnState::Established {
                                overflow = true;
                            } else {
                                conn.peer_buf_alloc = peer_buf_alloc;
                                conn.peer_fwd_cnt = peer_fwd_cnt;
                                conn.credit_requested = false;
                                let buffered_guest =
                                    conn.to_host.len().saturating_sub(conn.ok_prefix_remaining);
                                if buffered_guest.saturating_add(pkt.payload.len())
                                    > HOST_BUF_ALLOC as usize
                                {
                                    overflow = true;
                                } else {
                                    conn.to_host.extend(pkt.payload);
                                }
                            }
                        } else {
                            out_rx.push(Self::make_ctrl_pkt(
                                guest_cid,
                                dst_port,
                                src_port,
                                VIRTIO_VSOCK_OP_RST,
                                0,
                                0,
                            ));
                        }
                        if overflow {
                            conns.remove(&key);
                            out_rx.push(Self::make_ctrl_pkt(
                                guest_cid,
                                dst_port,
                                src_port,
                                VIRTIO_VSOCK_OP_RST,
                                0,
                                0,
                            ));
                        }
                    }
                    VIRTIO_VSOCK_OP_CREDIT_UPDATE => {
                        if let Some(conn) = conns.get_mut(&key) {
                            conn.peer_buf_alloc = peer_buf_alloc;
                            conn.peer_fwd_cnt = peer_fwd_cnt;
                            conn.credit_requested = false;
                        }
                    }
                    VIRTIO_VSOCK_OP_CREDIT_REQUEST => {
                        if let Some(conn) = conns.get_mut(&key) {
                            conn.peer_buf_alloc = peer_buf_alloc;
                            conn.peer_fwd_cnt = peer_fwd_cnt;
                            conn.last_sent_fwd_cnt = conn.fwd_cnt;
                            out_rx.push(Self::make_ctrl_pkt(
                                guest_cid,
                                dst_port,
                                src_port,
                                VIRTIO_VSOCK_OP_CREDIT_UPDATE,
                                0,
                                conn.fwd_cnt,
                            ));
                        }
                    }
                    VIRTIO_VSOCK_OP_SHUTDOWN => {
                        if let Some(conn) = conns.get_mut(&key) {
                            if (flags & VIRTIO_VSOCK_SHUTDOWN_SEND) != 0 {
                                conn.guest_shutdown_send = true;
                            }
                            if (flags & VIRTIO_VSOCK_SHUTDOWN_RCV) != 0 {
                                conn.host_eof_sent = true;
                            }
                        }
                    }
                    VIRTIO_VSOCK_OP_RST => {
                        conns.remove(&key);
                    }
                    _ => {}
                }
            }

            // 3. Accept new host Unix connections (non-blocking).
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if pending.len() >= MAX_PENDING_HANDSHAKES {
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nonblocking(true);
                        pending.push(PendingHandshake {
                            stream,
                            buf: Vec::with_capacity(32),
                            accepted_at: Instant::now(),
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }

            // 4. Advance pending host "CONNECT <port>\n" handshakes.
            let now = Instant::now();
            let mut i = 0;
            while i < pending.len() {
                let mut remove = false;
                let mut connect_port: Option<u32> = None;

                if now.duration_since(pending[i].accepted_at) > HANDSHAKE_TIMEOUT {
                    remove = true;
                } else {
                    let mut tmp = [0u8; 64];
                    loop {
                        match pending[i].stream.read(&mut tmp) {
                            Ok(0) => {
                                remove = true;
                                break;
                            }
                            Ok(n) => {
                                pending[i].buf.extend_from_slice(&tmp[..n]);
                                if pending[i].buf.len() > MAX_HANDSHAKE_LINE {
                                    remove = true;
                                    break;
                                }
                                if let Some(nl) = pending[i].buf.iter().position(|&b| b == b'\n') {
                                    let line = String::from_utf8_lossy(&pending[i].buf[..nl]);
                                    if let Some(port_str) = line.trim().strip_prefix("CONNECT ")
                                        && let Ok(p) = port_str.trim().parse::<u32>()
                                        && p != 0
                                    {
                                        connect_port = Some(p);
                                    }
                                    remove = true;
                                    break;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                remove = true;
                                break;
                            }
                        }
                    }
                }

                if remove {
                    let ph = pending.swap_remove(i);
                    if let Some(guest_port) = connect_port
                        && conns.len() < MAX_VSOCK_CONNS
                    {
                        let mut host_port = next_host_port;
                        let mut found = false;
                        for _ in 0..50000 {
                            if !conns.contains_key(&(host_port, guest_port)) {
                                found = true;
                                break;
                            }
                            host_port = if host_port >= 60000 { 10000 } else { host_port + 1 };
                        }
                        if found {
                            next_host_port =
                                if host_port >= 60000 { 10000 } else { host_port + 1 };
                            conns.insert(
                                (host_port, guest_port),
                                VsockConn {
                                    stream: ph.stream,
                                    host_port,
                                    guest_port,
                                    state: ConnState::Connecting,
                                    to_host: VecDeque::new(),
                                    ok_prefix_remaining: 0,
                                    tx_cnt: 0,
                                    peer_buf_alloc: 0,
                                    peer_fwd_cnt: 0,
                                    credit_requested: false,
                                    fwd_cnt: 0,
                                    last_sent_fwd_cnt: 0,
                                    host_eof_sent: false,
                                    guest_shutdown_send: false,
                                    host_write_closed: false,
                                },
                            );
                            out_rx.push(Self::make_ctrl_pkt(
                                guest_cid,
                                host_port,
                                guest_port,
                                VIRTIO_VSOCK_OP_REQUEST,
                                0,
                                0,
                            ));
                        }
                    }
                } else {
                    i += 1;
                }
            }

            // 5. Flush guest->host buffers & read host->guest data for established connections.
            let rx_budget = {
                let guard = state.lock().expect("Poisoned vsock lock");
                MAX_PENDING_PKTS.saturating_sub(guard.rx_pending.len() + out_rx.len())
            };
            let mut rx_emitted = 0usize;
            let mut dead_keys: Vec<(u32, u32)> = Vec::new();

            for (&key, conn) in &mut conns {
                // 5a. Flush guest -> host writes
                while !conn.to_host.is_empty() {
                    let (front, _) = conn.to_host.as_slices();
                    match conn.stream.write(front) {
                        Ok(0) => {
                            dead_keys.push(key);
                            out_rx.push(Self::make_ctrl_pkt(
                                guest_cid,
                                conn.host_port,
                                conn.guest_port,
                                VIRTIO_VSOCK_OP_RST,
                                0,
                                conn.fwd_cnt,
                            ));
                            break;
                        }
                        Ok(n) => {
                            conn.to_host.drain(..n);
                            let banner_used = n.min(conn.ok_prefix_remaining);
                            conn.ok_prefix_remaining -= banner_used;
                            let guest_bytes = n - banner_used;
                            if guest_bytes > 0 {
                                conn.fwd_cnt = conn.fwd_cnt.wrapping_add(guest_bytes as u32);
                                if conn.fwd_cnt.wrapping_sub(conn.last_sent_fwd_cnt)
                                    >= HOST_BUF_ALLOC / 4
                                {
                                    conn.last_sent_fwd_cnt = conn.fwd_cnt;
                                    out_rx.push(Self::make_ctrl_pkt(
                                        guest_cid,
                                        conn.host_port,
                                        conn.guest_port,
                                        VIRTIO_VSOCK_OP_CREDIT_UPDATE,
                                        0,
                                        conn.fwd_cnt,
                                    ));
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            dead_keys.push(key);
                            out_rx.push(Self::make_ctrl_pkt(
                                guest_cid,
                                conn.host_port,
                                conn.guest_port,
                                VIRTIO_VSOCK_OP_RST,
                                0,
                                conn.fwd_cnt,
                            ));
                            break;
                        }
                    }
                }

                if dead_keys.last() == Some(&key) {
                    continue;
                }

                // Close host write half once guest shut down send and buffer drained.
                if conn.guest_shutdown_send && conn.to_host.is_empty() && !conn.host_write_closed {
                    let _ = conn.stream.shutdown(Shutdown::Write);
                    conn.host_write_closed = true;
                }

                // 5b. Read host -> guest data when established & peer has credit.
                if conn.state == ConnState::Established && !conn.host_eof_sent {
                    while rx_emitted < rx_budget {
                        let credit = conn.peer_free_credit() as usize;
                        if credit == 0 {
                            if !conn.credit_requested {
                                conn.credit_requested = true;
                                out_rx.push(Self::make_ctrl_pkt(
                                    guest_cid,
                                    conn.host_port,
                                    conn.guest_port,
                                    VIRTIO_VSOCK_OP_CREDIT_REQUEST,
                                    0,
                                    conn.fwd_cnt,
                                ));
                                rx_emitted += 1;
                            }
                            break;
                        }
                        let max_read = credit.min(MAX_RX_PAYLOAD);
                        match conn.stream.read(&mut read_buf[..max_read]) {
                            Ok(0) => {
                                conn.host_eof_sent = true;
                                out_rx.push(Self::make_ctrl_pkt(
                                    guest_cid,
                                    conn.host_port,
                                    conn.guest_port,
                                    VIRTIO_VSOCK_OP_SHUTDOWN,
                                    VIRTIO_VSOCK_SHUTDOWN_SEND,
                                    conn.fwd_cnt,
                                ));
                                rx_emitted += 1;
                                break;
                            }
                            Ok(n) => {
                                conn.tx_cnt = conn.tx_cnt.wrapping_add(n as u32);
                                conn.last_sent_fwd_cnt = conn.fwd_cnt;
                                out_rx.push(VsockPacket {
                                    hdr: VirtioVsockHdr {
                                        src_cid: VMADDR_CID_HOST,
                                        dst_cid: guest_cid,
                                        src_port: conn.host_port,
                                        dst_port: conn.guest_port,
                                        len: n as u32,
                                        r#type: VIRTIO_VSOCK_TYPE_STREAM,
                                        op: VIRTIO_VSOCK_OP_RW,
                                        flags: 0,
                                        buf_alloc: HOST_BUF_ALLOC,
                                        fwd_cnt: conn.fwd_cnt,
                                    },
                                    payload: read_buf[..n].to_vec(),
                                });
                                rx_emitted += 1;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                dead_keys.push(key);
                                out_rx.push(Self::make_ctrl_pkt(
                                    guest_cid,
                                    conn.host_port,
                                    conn.guest_port,
                                    VIRTIO_VSOCK_OP_RST,
                                    0,
                                    conn.fwd_cnt,
                                ));
                                rx_emitted += 1;
                                break;
                            }
                        }
                    }
                }

                if conn.guest_shutdown_send && conn.host_eof_sent && conn.to_host.is_empty() {
                    dead_keys.push(key);
                    out_rx.push(Self::make_ctrl_pkt(
                        guest_cid,
                        conn.host_port,
                        conn.guest_port,
                        VIRTIO_VSOCK_OP_RST,
                        0,
                        conn.fwd_cnt,
                    ));
                }
            }

            for key in dead_keys {
                conns.remove(&key);
            }

            // 6. Push outgoing RX packets & deliver to guest RX virtqueue.
            let (has_undelivered_rx, more_tx) = {
                let mut guard = state.lock().expect("Poisoned vsock lock");
                for pkt in out_rx.drain(..) {
                    if guard.rx_pending.len() < MAX_PENDING_PKTS {
                        guard.rx_pending.push_back(pkt);
                    }
                }
                if let Some(mem) = guard.guest_mem.clone()
                    && Self::deliver_rx_locked(&mut guard, &mem)
                {
                    Self::raise_irq_locked(&mut guard);
                }
                (!guard.rx_pending.is_empty(), !guard.tx_pending.is_empty())
            };
            if more_tx {
                continue;
            }

            // 7. Block in poll(2) with 0% idle CPU.
            let mut pfds = Vec::with_capacity(2 + pending.len() + conns.len());
            pfds.push(libc::pollfd {
                fd: wake_pipe.rx_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            pfds.push(libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            for ph in &pending {
                pfds.push(libc::pollfd {
                    fd: ph.stream.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            for conn in conns.values() {
                let mut ev: libc::c_short = 0;
                if !conn.to_host.is_empty() {
                    ev |= libc::POLLOUT;
                }
                if conn.state == ConnState::Established
                    && !conn.host_eof_sent
                    && conn.peer_free_credit() > 0
                    && !has_undelivered_rx
                {
                    ev |= libc::POLLIN;
                }
                pfds.push(libc::pollfd {
                    fd: conn.stream.as_raw_fd(),
                    events: ev,
                    revents: 0,
                });
            }

            let timeout_ms: libc::c_int = if !pending.is_empty() { 250 } else { -1 };
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    log::error!("VirtIO-Vsock worker poll error: {err}");
                    break;
                }
            }
        }

        listener
    }
}

impl<B: HypervisorBackend> Drop for VirtioVsockDevice<B> {
    fn drop(&mut self) {
        self.stop_worker();
        let _ = self.listener.lock().map(|mut l| l.take());
        let _ = fs::remove_file(&self.uds_path);
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for VirtioVsockDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Vsock as u32
    }
}

impl<B: HypervisorBackend + 'static> VirtioDeviceActions for VirtioVsockDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        let mut worker_slot = self.worker.lock().expect("Poisoned vsock worker lock");
        if worker_slot.is_some() {
            return Ok(());
        }
        let listener = self
            .listener
            .lock()
            .expect("Poisoned vsock listener lock")
            .take()
            .ok_or_else(|| anyhow::anyhow!("VirtIO-Vsock listener missing on activate"))?;

        let wake_pipe = WakePipe::new()?;
        let waker = wake_pipe.handle();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let state_c = Arc::clone(&self.state);
        let path_c = self.uds_path.clone();

        let join = thread::Builder::new()
            .name("vmm-vsock-worker".to_string())
            .spawn(move || Self::run_worker(state_c, listener, path_c, wake_pipe, stop_c))
            .map_err(|e| anyhow::anyhow!("Failed to spawn vmm-vsock-worker: {e}"))?;

        *worker_slot = Some(WorkerHandle { stop, waker, join });
        log::debug!("VirtIO-Vsock activated (UDS: {})", self.uds_path.display());
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        self.stop_worker();
        let mut state = self.state.lock().expect("Poisoned vsock lock");
        state.tx_pending.clear();
        state.rx_pending.clear();
        log::debug!("VirtIO-Vsock reset");
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for VirtioVsockDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for VirtioVsockDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> VirtioConfigAccess for VirtioVsockDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned vsock lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend + 'static> VirtioMmioDevice for VirtioVsockDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        let queue_idx = val as usize;
        let mut wake_worker = false;

        {
            let mut state = self.state.lock().expect("Poisoned vsock lock");
            let Some(mem) = state.guest_mem.clone() else {
                return;
            };

            match queue_idx {
                VSOCK_VQ_RX => {
                    if Self::deliver_rx_locked(&mut state, &mem) {
                        Self::raise_irq_locked(&mut state);
                    }
                    wake_worker = true;
                }
                VSOCK_VQ_TX => {
                    let mut completions = Vec::new();
                    let mut parsed_pkts = Vec::new();
                    if let Some(queue) = state.config.queues.get_mut(VSOCK_VQ_TX) {
                        while let Some(chain) = queue.pop_descriptor_chain(&mem) {
                            let head_index = chain.head_index();
                            let mut raw = Vec::new();
                            for desc in chain {
                                if (desc.flags() & VRING_DESC_F_WRITE as u16) != 0 {
                                    continue;
                                }
                                let remain = MAX_TX_PACKET_BYTES.saturating_sub(raw.len());
                                let to_read = (desc.len() as usize).min(remain);
                                if to_read == 0 {
                                    break;
                                }
                                let start = raw.len();
                                raw.resize(start + to_read, 0);
                                if mem.read_slice(&mut raw[start..], desc.addr()).is_err() {
                                    raw.truncate(start);
                                    break;
                                }
                            }
                            if let Some(hdr) = VirtioVsockHdr::from_bytes(&raw) {
                                let pay_len = ({ hdr.len } as usize)
                                    .min(raw.len().saturating_sub(VSOCK_HDR_LEN));
                                let payload = raw[VSOCK_HDR_LEN..VSOCK_HDR_LEN + pay_len].to_vec();
                                parsed_pkts.push(VsockPacket { hdr, payload });
                            }
                            completions.push(head_index);
                        }
                        for head_index in &completions {
                            let _ = queue.add_used(&mem, *head_index, 0);
                        }
                    }

                    for pkt in parsed_pkts {
                        if state.tx_pending.len() < MAX_PENDING_PKTS {
                            state.tx_pending.push_back(pkt);
                            wake_worker = true;
                        }
                    }
                    if !completions.is_empty() {
                        Self::raise_irq_locked(&mut state);
                    }
                }
                VSOCK_VQ_EVENT => {}
                _ => {}
            }
        }

        if wake_worker
            && let Ok(guard) = self.worker.lock()
            && let Some(ref handle) = *guard
        {
            handle.waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};
    use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use virtio_queue::QueueT;
    use vm_memory::{Bytes, GuestAddress};

    fn setup_queue(mem: &GuestMemoryMmap, queue: &mut Queue, desc: u64, avail: u64, used: u64) {
        queue.set_size(64);
        queue.set_desc_table_address(Some(desc as u32), Some((desc >> 32) as u32));
        queue.set_avail_ring_address(Some(avail as u32), Some((avail >> 32) as u32));
        queue.set_used_ring_address(Some(used as u32), Some((used >> 32) as u32));
        queue.set_ready(true);
        mem.write_slice(&[0u8; 256], GuestAddress(avail)).unwrap();
        mem.write_slice(&[0u8; 512], GuestAddress(used)).unwrap();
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

    fn push_avail(mem: &GuestMemoryMmap, avail_addr: u64, idx: u16, head: u16) {
        let ring_off = avail_addr + 4 + u64::from(idx % 64) * 2;
        mem.write_slice(&head.to_le_bytes(), GuestAddress(ring_off)).unwrap();
        mem.write_slice(&(idx + 1).to_le_bytes(), GuestAddress(avail_addr + 2))
            .unwrap();
    }

    fn wait_used(mem: &GuestMemoryMmap, used_addr: u64, expected: u16) -> (u32, u32) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let idx: u16 = mem.read_obj(GuestAddress(used_addr + 2)).unwrap();
            if idx >= expected {
                let elem_off = used_addr + 4 + u64::from((expected - 1) % 64) * 8;
                let id: u32 = mem.read_obj(GuestAddress(elem_off)).unwrap();
                let len: u32 = mem.read_obj(GuestAddress(elem_off + 4)).unwrap();
                return (id, len);
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for used_idx >= {expected}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn test_vsock_header_abi_config_and_stream_handshake_echo() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("vsock.sock");

        let mut dev =
            VirtioVsockDevice::<MockBackend>::new(DEFAULT_GUEST_CID, sock_path.clone()).unwrap();
        assert_eq!(dev.device_type(), DeviceType::Vsock as u32);
        dev.with_config(|cfg| {
            assert_ne!(cfg.device_features & (1u64 << VIRTIO_F_VERSION_1), 0);
            assert_eq!(cfg.queues.len(), 3);
            assert_eq!(cfg.config_space.len(), 8);
            let cid = u64::from_le_bytes(cfg.config_space[0..8].try_into().unwrap());
            assert_eq!(cid, DEFAULT_GUEST_CID);
        });

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 512 * 1024)]).unwrap();
        dev.set_memory(mem.clone());
        dev.with_config(|cfg| {
            setup_queue(&mem, &mut cfg.queues[VSOCK_VQ_RX], 0x1000, 0x2000, 0x3000);
            setup_queue(&mem, &mut cfg.queues[VSOCK_VQ_TX], 0x4000, 0x5000, 0x6000);
            setup_queue(&mem, &mut cfg.queues[VSOCK_VQ_EVENT], 0x7000, 0x8000, 0x9000);
        });
        dev.activate().unwrap();

        // Pre-post 8 RX buffers (4096 + 44 bytes each)
        for i in 0..8u16 {
            let buf_addr = 0x10000 + u64::from(i) * 0x2000;
            write_desc(
                &mem,
                0x1000,
                i,
                buf_addr,
                4096 + 44,
                VRING_DESC_F_WRITE as u16,
                0,
            );
            push_avail(&mem, 0x2000, i, i);
        }
        dev.queue_notify(VSOCK_VQ_RX as u32);

        // Host connects via Firecracker protocol: "CONNECT 19999\n"
        let mut host_stream = UnixStream::connect(&sock_path).unwrap();
        host_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        host_stream.write_all(b"CONNECT 19999\n").unwrap();

        // 1. Guest must receive OP_REQUEST on RX queue
        let (rx_id0, rx_len0) = wait_used(&mem, 0x3000, 1);
        assert_eq!(rx_len0, 44);
        let mut raw_hdr = [0u8; 44];
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id0) * 0x2000),
        )
        .unwrap();
        let req_hdr = VirtioVsockHdr::from_bytes(&raw_hdr).unwrap();
        assert_eq!({ req_hdr.src_cid }, VMADDR_CID_HOST);
        assert_eq!({ req_hdr.dst_cid }, DEFAULT_GUEST_CID);
        assert_eq!({ req_hdr.dst_port }, 19999);
        assert_eq!({ req_hdr.op }, VIRTIO_VSOCK_OP_REQUEST);
        let host_port = { req_hdr.src_port };

        // 2. Guest replies with OP_RESPONSE on TX queue
        let resp_hdr = VirtioVsockHdr {
            src_cid: DEFAULT_GUEST_CID,
            dst_cid: VMADDR_CID_HOST,
            src_port: 19999,
            dst_port: host_port,
            len: 0,
            r#type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_RESPONSE,
            flags: 0,
            buf_alloc: 65536,
            fwd_cnt: 0,
        };
        mem.write_slice(&resp_hdr.to_bytes(), GuestAddress(0x40000))
            .unwrap();
        write_desc(&mem, 0x4000, 0, 0x40000, 44, 0, 0);
        push_avail(&mem, 0x5000, 0, 0);
        dev.queue_notify(VSOCK_VQ_TX as u32);
        wait_used(&mem, 0x6000, 1);

        // Host must receive "OK <host_port>\n"
        let mut reader = BufReader::new(host_stream.try_clone().unwrap());
        let mut ok_line = String::new();
        reader.read_line(&mut ok_line).unwrap();
        assert_eq!(ok_line, format!("OK {host_port}\n"));

        // 3. Host writes payload -> guest receives OP_RW on RX queue
        host_stream.write_all(b"hello vsock!").unwrap();
        let (rx_id1, rx_len1) = wait_used(&mem, 0x3000, 2);
        assert_eq!(rx_len1, 44 + 12);
        let mut pkt = vec![0u8; rx_len1 as usize];
        mem.read_slice(
            &mut pkt,
            GuestAddress(0x10000 + u64::from(rx_id1) * 0x2000),
        )
        .unwrap();
        let rw_hdr = VirtioVsockHdr::from_bytes(&pkt).unwrap();
        assert_eq!({ rw_hdr.op }, VIRTIO_VSOCK_OP_RW);
        assert_eq!({ rw_hdr.len }, 12);
        assert_eq!(&pkt[44..], b"hello vsock!");

        // 4. Guest replies with OP_RW on TX queue -> host reads it back
        let reply_data = b"ack from guest";
        let tx_rw = VirtioVsockHdr {
            src_cid: DEFAULT_GUEST_CID,
            dst_cid: VMADDR_CID_HOST,
            src_port: 19999,
            dst_port: host_port,
            len: reply_data.len() as u32,
            r#type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_RW,
            flags: 0,
            buf_alloc: 65536,
            fwd_cnt: 12,
        };
        mem.write_slice(&tx_rw.to_bytes(), GuestAddress(0x41000))
            .unwrap();
        mem.write_slice(reply_data, GuestAddress(0x41000 + 44))
            .unwrap();
        write_desc(
            &mem,
            0x4000,
            1,
            0x41000,
            44 + reply_data.len() as u32,
            0,
            0,
        );
        push_avail(&mem, 0x5000, 1, 1);
        dev.queue_notify(VSOCK_VQ_TX as u32);
        wait_used(&mem, 0x6000, 2);

        let mut got = [0u8; 14];
        reader.read_exact(&mut got).unwrap();
        assert_eq!(&got, reply_data);

        // 5. Guest requests credit update -> receives OP_CREDIT_UPDATE with updated fwd_cnt
        let credit_req = VirtioVsockHdr {
            src_cid: DEFAULT_GUEST_CID,
            dst_cid: VMADDR_CID_HOST,
            src_port: 19999,
            dst_port: host_port,
            len: 0,
            r#type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_CREDIT_REQUEST,
            flags: 0,
            buf_alloc: 65536,
            fwd_cnt: 12,
        };
        mem.write_slice(&credit_req.to_bytes(), GuestAddress(0x42000))
            .unwrap();
        write_desc(&mem, 0x4000, 2, 0x42000, 44, 0, 0);
        push_avail(&mem, 0x5000, 2, 2);
        dev.queue_notify(VSOCK_VQ_TX as u32);
        let (rx_id2, rx_len2) = wait_used(&mem, 0x3000, 3);
        assert_eq!(rx_len2, 44);
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id2) * 0x2000),
        )
        .unwrap();
        let cu_hdr = VirtioVsockHdr::from_bytes(&raw_hdr).unwrap();
        assert_eq!({ cu_hdr.op }, VIRTIO_VSOCK_OP_CREDIT_UPDATE);
        assert_eq!({ cu_hdr.fwd_cnt }, reply_data.len() as u32);

        // 6. Guest initiates unknown port request -> receives immediate OP_RST
        let bad_req = VirtioVsockHdr {
            src_cid: DEFAULT_GUEST_CID,
            dst_cid: VMADDR_CID_HOST,
            src_port: 50000,
            dst_port: 12345,
            len: 0,
            r#type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_REQUEST,
            flags: 0,
            buf_alloc: 65536,
            fwd_cnt: 0,
        };
        mem.write_slice(&bad_req.to_bytes(), GuestAddress(0x43000))
            .unwrap();
        write_desc(&mem, 0x4000, 3, 0x43000, 44, 0, 0);
        push_avail(&mem, 0x5000, 3, 3);
        dev.queue_notify(VSOCK_VQ_TX as u32);
        let (rx_id3, rx_len3) = wait_used(&mem, 0x3000, 4);
        assert_eq!(rx_len3, 44);
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id3) * 0x2000),
        )
        .unwrap();
        let rst_hdr = VirtioVsockHdr::from_bytes(&raw_hdr).unwrap();
        assert_eq!({ rst_hdr.op }, VIRTIO_VSOCK_OP_RST);
        assert_eq!({ rst_hdr.dst_port }, 50000);

        dev.reset().unwrap();
    }
}
