// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 Vsock Device (`DeviceType::Vsock = 19`, Slot 9, IRQ 10, MMIO BAR0 `0xE000_4000`)
//! with Firecracker-compatible host Unix-socket bridge (`CONNECT <guest_port>\n` -> `OK <host_port>\n`).

use std::borrow::{Borrow, BorrowMut};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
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
use crate::devices::virtio::msix::MsixConfig;
use crate::devices::virtio::net_backend::{WakeHandle, WakePipe};
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, signal_virtio_queue_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;
use crate::telemetry::VmmTelemetry;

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
const VSOCK_QUEUE_SIZE: u16 = 512;
const HOST_BUF_ALLOC: u32 = 1_048_576;
// Linux 6.11+ / 7.x virtio_vsock posts single 4096-byte linear RX skb descriptors
// (header + payload <= 4096). Keep MAX_RX_PAYLOAD <= 4096 - VSOCK_HDR_LEN (4052)
// so no host->guest packet ever overflows a single RX descriptor.
const MAX_RX_PAYLOAD: usize = 4096 - VSOCK_HDR_LEN;
const MAX_TX_PACKET_BYTES: usize = VSOCK_HDR_LEN + 65536;
const MAX_PENDING_TX_PKTS: usize = 1024;
const MAX_PENDING_RX_DATA_PKTS: usize = 256;
const MAX_VSOCK_CONNS: usize = 64;
const MAX_PENDING_HANDSHAKES: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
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
    msix: Option<Arc<MsixConfig>>,
    injector: Option<VcpuInjector<B>>,
    irq_line: u8,
    level_trigger: bool,
    tx_pending: VecDeque<VsockPacket>,
    rx_pending: VecDeque<VsockPacket>,
    tx_scratch: Vec<u8>,
    tx_completions: Vec<u16>,
    telemetry: Option<Arc<VmmTelemetry>>,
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
    created_at: Instant,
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
    fn new(
        stream: UnixStream,
        host_port: u32,
        guest_port: u32,
        state: ConnState,
        peer_buf_alloc: u32,
        peer_fwd_cnt: u32,
    ) -> Self {
        Self {
            stream,
            host_port,
            guest_port,
            state,
            created_at: Instant::now(),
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
        }
    }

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

        let listener = crate::devices::virtio::bind_private_unix_listener(&uds_path)?;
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
            msix: None,
            injector: None,
            irq_line: 0,
            level_trigger: true,
            tx_pending: VecDeque::with_capacity(64),
            rx_pending: VecDeque::with_capacity(64),
            tx_scratch: Vec::with_capacity(VSOCK_HDR_LEN + MAX_RX_PAYLOAD),
            tx_completions: Vec::with_capacity(64),
            telemetry: None,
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

    pub fn set_msix(&mut self, msix: Arc<MsixConfig>) {
        self.state.lock().expect("Poisoned vsock lock").msix = Some(msix);
    }

    pub fn set_telemetry(&mut self, telemetry: Arc<VmmTelemetry>) {
        self.state.lock().expect("Poisoned vsock lock").telemetry = Some(telemetry);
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

    /// Drain guest TX chains into `state.tx_pending` without exceeding `MAX_PENDING_TX_PKTS`.
    /// Leaves remaining descriptors in the virtqueue for backpressure (zero silent drops).
    /// Returns `true` if at least one TX descriptor was completed.
    fn drain_tx_locked(state: &mut SharedVsockState<B>, mem: &GuestMemoryMmap) -> bool {
        let SharedVsockState {
            config,
            tx_pending,
            tx_scratch,
            tx_completions,
            telemetry,
            ..
        } = state;

        tx_completions.clear();
        let Some(queue) = config.queues.get_mut(VSOCK_VQ_TX) else {
            return false;
        };
        if !queue.ready() {
            return false;
        }

        while tx_pending.len() < MAX_PENDING_TX_PKTS {
            let Some(chain) = queue.pop_descriptor_chain(mem) else {
                break;
            };
            let head_index = chain.head_index();
            tx_scratch.clear();
            let mut desc_visits = 0usize;
            for desc in chain {
                desc_visits += 1;
                if desc_visits > 256 {
                    break;
                }
                if (desc.flags() & VRING_DESC_F_WRITE as u16) != 0 {
                    continue;
                }
                let remain = MAX_TX_PACKET_BYTES.saturating_sub(tx_scratch.len());
                let to_read = (desc.len() as usize).min(remain);
                if to_read == 0 {
                    break;
                }
                let start = tx_scratch.len();
                tx_scratch.resize(start + to_read, 0);
                if mem.read_slice(&mut tx_scratch[start..], desc.addr()).is_err() {
                    tx_scratch.truncate(start);
                    break;
                }
            }
            if let Some(hdr) = VirtioVsockHdr::from_bytes(tx_scratch) {
                let pay_len = ({ hdr.len } as usize)
                    .min(tx_scratch.len().saturating_sub(VSOCK_HDR_LEN));
                let payload = tx_scratch[VSOCK_HDR_LEN..VSOCK_HDR_LEN + pay_len].to_vec();
                if let Some(t) = telemetry.as_ref() {
                    t.vsock.record_tx(pay_len as u64);
                }
                tx_pending.push_back(VsockPacket { hdr, payload });
            }
            tx_completions.push(head_index);
        }

        for &head_index in tx_completions.iter() {
            let _ = queue.add_used(mem, head_index, 0);
        }
        !tx_completions.is_empty()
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

            let mut pkt = state.rx_pending.pop_front().expect("checked non-empty");
            let head_index = chain.head_index();

            let mut descs = Vec::with_capacity(4);
            let mut writable_cap = 0usize;
            for desc in chain {
                if descs.len() >= 256 {
                    break;
                }
                if (desc.flags() & VRING_DESC_F_WRITE as u16) != 0 {
                    writable_cap = writable_cap.saturating_add(desc.len() as usize);
                    descs.push((desc.addr(), desc.len() as usize));
                }
            }

            // If the guest posted a smaller RX descriptor chain than this data packet,
            // split the payload cleanly and re-queue the remainder instead of truncating.
            if !pkt.payload.is_empty() && writable_cap >= VSOCK_HDR_LEN {
                let max_pay = writable_cap - VSOCK_HDR_LEN;
                if pkt.payload.len() > max_pay && max_pay > 0 {
                    let remainder = pkt.payload.split_off(max_pay);
                    let mut tail_hdr = pkt.hdr;
                    tail_hdr.len = remainder.len() as u32;
                    pkt.hdr.len = max_pay as u32;
                    state.rx_pending.push_front(VsockPacket {
                        hdr: tail_hdr,
                        payload: remainder,
                    });
                }
            }

            let hdr_bytes = pkt.hdr.to_bytes();
            let total_needed = VSOCK_HDR_LEN + pkt.payload.len();
            let mut offset = 0usize;

            for (desc_addr, desc_len) in descs {
                if offset >= total_needed {
                    break;
                }
                let mut desc_pos = 0usize;

                if offset < VSOCK_HDR_LEN && desc_pos < desc_len {
                    let chunk = (VSOCK_HDR_LEN - offset).min(desc_len - desc_pos);
                    if let Some(addr) = desc_addr.checked_add(desc_pos as u64) {
                        let _ = mem.write_slice(&hdr_bytes[offset..offset + chunk], addr);
                    }
                    offset += chunk;
                    desc_pos += chunk;
                }

                if offset >= VSOCK_HDR_LEN && offset < total_needed && desc_pos < desc_len {
                    let pay_off = offset - VSOCK_HDR_LEN;
                    let chunk = (pkt.payload.len() - pay_off).min(desc_len - desc_pos);
                    if let Some(addr) = desc_addr.checked_add(desc_pos as u64) {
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
            if let Some(t) = state.telemetry.as_ref() {
                t.vsock.record_rx(pkt.payload.len() as u64);
            }
            used_any = true;
        }
        used_any
    }

    fn raise_irq_locked(state: &mut SharedVsockState<B>, queue_idx: usize) {
        let pic = state.pic.clone();
        let msix = state.msix.clone();
        let irq_line = state.irq_line;
        let level_trigger = state.level_trigger;
        let injector = state.injector.clone();
        let delivered_msix = signal_virtio_queue_interrupt(
            &mut state.config,
            msix.as_ref(),
            queue_idx,
            pic.as_ref(),
            irq_line,
            level_trigger,
        );
        if !delivered_msix
            && let Some(inj) = injector
        {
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

    fn connect_unix_nonblocking(target: &Path) -> io::Result<UnixStream> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::FromRawFd;

        let path_bytes = target.as_os_str().as_bytes();
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if path_bytes.is_empty() || path_bytes.len() >= addr.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vsock target path too long",
            ));
        }
        addr.sun_family = libc::AF_UNIX as _;
        for (dst, &b) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
            *dst = b as libc::c_char;
        }
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let _ = crate::devices::virtio::net_backend::set_cloexec(stream.as_raw_fd());
        stream.set_nonblocking(true)?;
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(err);
            }
            let mut pfd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&raw mut pfd, 1, 50) };
            if prc <= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "vsock target connect timed out",
                ));
            }
            let mut so_err: libc::c_int = 0;
            let mut so_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let grc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&raw mut so_err).cast::<libc::c_void>(),
                    &raw mut so_len,
                )
            };
            if grc != 0 {
                return Err(io::Error::last_os_error());
            }
            if so_err != 0 {
                return Err(io::Error::from_raw_os_error(so_err));
            }
        }
        Ok(stream)
    }

    fn handle_guest_tx_packet(
        guest_cid: u64,
        uds_path: &Path,
        conns: &mut HashMap<(u32, u32), VsockConn>,
        out_rx: &mut Vec<VsockPacket>,
        pkt: VsockPacket,
    ) {
        let src_cid = { pkt.hdr.src_cid };
        let dst_cid = { pkt.hdr.dst_cid };
        let pkt_type = { pkt.hdr.r#type };
        if src_cid != guest_cid
            || dst_cid != VMADDR_CID_HOST
            || pkt_type != VIRTIO_VSOCK_TYPE_STREAM
        {
            return;
        }
        let src_port = { pkt.hdr.src_port };
        let dst_port = { pkt.hdr.dst_port };
        let op = { pkt.hdr.op };
        let flags = { pkt.hdr.flags };
        let peer_buf_alloc = { pkt.hdr.buf_alloc };
        let peer_fwd_cnt = { pkt.hdr.fwd_cnt };
        let key = (dst_port, src_port);

        match op {
            VIRTIO_VSOCK_OP_REQUEST => {
                if conns.len() < MAX_VSOCK_CONNS && !conns.contains_key(&key) {
                    let target = PathBuf::from(format!("{}_{}", uds_path.display(), dst_port));
                    if let Ok(stream) = Self::connect_unix_nonblocking(&target) {
                        let sock_buf: libc::c_int = HOST_BUF_ALLOC as libc::c_int;
                        unsafe {
                            let _ = libc::setsockopt(
                                stream.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_SNDBUF,
                                (&raw const sock_buf).cast(),
                                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                            );
                            let _ = libc::setsockopt(
                                stream.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_RCVBUF,
                                (&raw const sock_buf).cast(),
                                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                            );
                        }
                        conns.insert(
                            key,
                            VsockConn::new(
                                stream,
                                dst_port,
                                src_port,
                                ConnState::Established,
                                peer_buf_alloc,
                                peer_fwd_cnt,
                            ),
                        );
                        out_rx.push(Self::make_ctrl_pkt(
                            guest_cid,
                            dst_port,
                            src_port,
                            VIRTIO_VSOCK_OP_RESPONSE,
                            0,
                            0,
                        ));
                        return;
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
                let mut reset_conn = false;
                if let Some(conn) = conns.get_mut(&key) {
                    if conn.state != ConnState::Established {
                        reset_conn = true;
                    } else {
                        conn.peer_buf_alloc = peer_buf_alloc;
                        conn.peer_fwd_cnt = peer_fwd_cnt;
                        conn.credit_requested = false;
                        let buffered_guest =
                            conn.to_host.len().saturating_sub(conn.ok_prefix_remaining);
                        if buffered_guest.saturating_add(pkt.payload.len())
                            > HOST_BUF_ALLOC as usize
                        {
                            reset_conn = true;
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
                if reset_conn {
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

    fn accept_and_advance_handshakes(
        guest_cid: u64,
        listener: &UnixListener,
        pending: &mut Vec<PendingHandshake>,
        conns: &mut HashMap<(u32, u32), VsockConn>,
        next_host_port: &mut u32,
        out_rx: &mut Vec<VsockPacket>,
    ) {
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

        let now = Instant::now();
        let mut i = 0;
        while i < pending.len() {
            let mut remove = false;
            let mut connect_port: Option<u32> = None;

            if now.duration_since(pending[i].accepted_at) > HANDSHAKE_TIMEOUT {
                remove = true;
            } else {
                // Read one byte at a time until '\n' so pipelined payload bytes after
                // "CONNECT <port>\n" stay untouched in the kernel socket receive buffer.
                let mut byte = [0u8; 1];
                loop {
                    match pending[i].stream.read(&mut byte) {
                        Ok(0) => {
                            remove = true;
                            break;
                        }
                        Ok(_) => {
                            if byte[0] == b'\n' {
                                let line = String::from_utf8_lossy(&pending[i].buf);
                                if let Some(port_str) = line.trim().strip_prefix("CONNECT ")
                                    && let Ok(p) = port_str.trim().parse::<u32>()
                                    && p != 0
                                {
                                    connect_port = Some(p);
                                }
                                remove = true;
                                break;
                            }
                            pending[i].buf.push(byte[0]);
                            if pending[i].buf.len() >= MAX_HANDSHAKE_LINE {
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
                    let mut host_port = *next_host_port;
                    let mut found = false;
                    for _ in 0..50000 {
                        if !conns.contains_key(&(host_port, guest_port)) {
                            found = true;
                            break;
                        }
                        host_port = if host_port >= 60000 { 10000 } else { host_port + 1 };
                    }
                    if found {
                        *next_host_port =
                            if host_port >= 60000 { 10000 } else { host_port + 1 };
                        conns.insert(
                            (host_port, guest_port),
                            VsockConn::new(
                                ph.stream,
                                host_port,
                                guest_port,
                                ConnState::Connecting,
                                0,
                                0,
                            ),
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
    }

    fn pump_connections(
        guest_cid: u64,
        conns: &mut HashMap<(u32, u32), VsockConn>,
        rx_data_budget: usize,
        read_buf: &mut [u8; MAX_RX_PAYLOAD],
        out_rx: &mut Vec<VsockPacket>,
    ) {
        let now = Instant::now();
        let mut rx_data_emitted = 0usize;
        let mut dead_keys: Vec<(u32, u32)> = Vec::new();

        for (&key, conn) in conns.iter_mut() {
            // Expire stalled Connecting sockets so repeated boot retries never exhaust slots.
            if conn.state == ConnState::Connecting
                && now.duration_since(conn.created_at) > CONNECT_TIMEOUT
            {
                dead_keys.push(key);
                out_rx.push(Self::make_ctrl_pkt(
                    guest_cid,
                    conn.host_port,
                    conn.guest_port,
                    VIRTIO_VSOCK_OP_RST,
                    0,
                    conn.fwd_cnt,
                ));
                continue;
            }

            // 1. Flush guest -> host writes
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

            if conn.guest_shutdown_send && conn.to_host.is_empty() && !conn.host_write_closed {
                let _ = conn.stream.shutdown(Shutdown::Write);
                conn.host_write_closed = true;
            }

            // 2. Read host -> guest data when established & peer has credit.
            if conn.state == ConnState::Established && !conn.host_eof_sent {
                while rx_data_emitted < rx_data_budget {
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
                        }
                        break;
                    }
                    // Proactively request credit update once half the guest receive window is in flight
                    // so the update arrives before the pipeline stalls at credit == 0.
                    if !conn.credit_requested
                        && conn.peer_buf_alloc > 0
                        && credit <= (conn.peer_buf_alloc as usize) / 2
                    {
                        conn.credit_requested = true;
                        out_rx.push(Self::make_ctrl_pkt(
                            guest_cid,
                            conn.host_port,
                            conn.guest_port,
                            VIRTIO_VSOCK_OP_CREDIT_REQUEST,
                            0,
                            conn.fwd_cnt,
                        ));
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
                            rx_data_emitted += 1;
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
    }

    fn handle_poll_hangups(
        guest_cid: u64,
        pfds: &[libc::pollfd],
        conn_keys: &[(u32, u32)],
        conn_pfd_start: usize,
        conns: &mut HashMap<(u32, u32), VsockConn>,
        out_rx: &mut Vec<VsockPacket>,
    ) {
        for (idx, &key) in conn_keys.iter().enumerate() {
            let revents = pfds[conn_pfd_start + idx].revents;
            if (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) == 0 {
                continue;
            }
            let Some(conn) = conns.get_mut(&key) else {
                continue;
            };
            if conn.state == ConnState::Connecting
                || (revents & (libc::POLLERR | libc::POLLNVAL)) != 0
            {
                let host_port = conn.host_port;
                let guest_port = conn.guest_port;
                let fwd_cnt = conn.fwd_cnt;
                conns.remove(&key);
                out_rx.push(Self::make_ctrl_pkt(
                    guest_cid,
                    host_port,
                    guest_port,
                    VIRTIO_VSOCK_OP_RST,
                    0,
                    fwd_cnt,
                ));
            } else if (revents & libc::POLLIN) == 0
                && conn.peer_free_credit() == 0
                && !conn.host_eof_sent
            {
                // Host disconnected while guest recv window is zero (so pump_connections cannot
                // read EOF) and no readable data is pending: emit SHUTDOWN once and stop polling.
                conn.host_eof_sent = true;
                out_rx.push(Self::make_ctrl_pkt(
                    guest_cid,
                    conn.host_port,
                    conn.guest_port,
                    VIRTIO_VSOCK_OP_SHUTDOWN,
                    VIRTIO_VSOCK_SHUTDOWN_SEND,
                    conn.fwd_cnt,
                ));
            }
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
        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(64);
        let mut conn_keys: Vec<(u32, u32)> = Vec::with_capacity(64);
        let mut read_buf = [0u8; MAX_RX_PAYLOAD];

        while !stop.load(Ordering::Acquire) {
            wake_pipe.drain();

            // 1. Drain pending guest TX packets within RX pending headroom so we never need to
            //    drop produced RX packets or desync flow-control accounting.
            const MAX_PENDING_RX_TOTAL: usize = 1024;
            let pending_rx_len = {
                let mut guard = state.lock().expect("Poisoned vsock lock");
                let mut headroom = MAX_PENDING_RX_TOTAL
                    .saturating_sub(guard.rx_pending.len())
                    .saturating_sub(out_rx.len());
                if headroom > 0 {
                    while headroom > 0
                        && let Some(pkt) = guard.tx_pending.pop_front()
                    {
                        local_tx.push(pkt);
                        headroom -= 1;
                    }
                    if headroom > 0
                        && let Some(mem) = guard.guest_mem.clone()
                        && Self::drain_tx_locked(&mut guard, &mem)
                    {
                        Self::raise_irq_locked(&mut guard, VSOCK_VQ_TX);
                        while headroom > 0
                            && let Some(pkt) = guard.tx_pending.pop_front()
                        {
                            local_tx.push(pkt);
                            headroom -= 1;
                        }
                    }
                }
                guard.rx_pending.len()
            };

            // 2. Process guest TX packets.
            for pkt in local_tx.drain(..) {
                Self::handle_guest_tx_packet(guest_cid, &uds_path, &mut conns, &mut out_rx, pkt);
            }

            // 3. Accept and advance Firecracker "CONNECT <port>\n" handshakes when RX has room.
            if pending_rx_len.saturating_add(out_rx.len()) < MAX_PENDING_RX_TOTAL {
                Self::accept_and_advance_handshakes(
                    guest_cid,
                    &listener,
                    &mut pending,
                    &mut conns,
                    &mut next_host_port,
                    &mut out_rx,
                );
            }

            // 4. Flush guest->host writes and read host->guest streams within RX data budget.
            let rx_headroom =
                MAX_PENDING_RX_TOTAL.saturating_sub(pending_rx_len.saturating_add(out_rx.len()));
            let rx_data_budget = MAX_PENDING_RX_DATA_PKTS
                .saturating_sub(pending_rx_len)
                .min(rx_headroom);
            Self::pump_connections(
                guest_cid,
                &mut conns,
                rx_data_budget,
                &mut read_buf,
                &mut out_rx,
            );

            // 5. Commit all produced RX packets (bounded upstream) and deliver to guest RX queue.
            let (has_undelivered_rx, more_tx) = {
                let mut guard = state.lock().expect("Poisoned vsock lock");
                for pkt in out_rx.drain(..) {
                    guard.rx_pending.push_back(pkt);
                }
                if let Some(mem) = guard.guest_mem.clone() {
                    let rx_irq = Self::deliver_rx_locked(&mut guard, &mem);
                    let tx_irq = if guard.tx_pending.len() < MAX_PENDING_TX_PKTS
                        && guard.rx_pending.len() < MAX_PENDING_RX_TOTAL
                    {
                        Self::drain_tx_locked(&mut guard, &mem)
                    } else {
                        false
                    };
                    if rx_irq {
                        Self::raise_irq_locked(&mut guard, VSOCK_VQ_RX);
                    }
                    if tx_irq {
                        Self::raise_irq_locked(&mut guard, VSOCK_VQ_TX);
                    }
                }
                (
                    !guard.rx_pending.is_empty(),
                    !guard.tx_pending.is_empty() && guard.rx_pending.len() < MAX_PENDING_RX_TOTAL,
                )
            };
            if more_tx {
                continue;
            }

            // 6. Block in poll(2) with 0% idle CPU.
            pfds.clear();
            conn_keys.clear();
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
            let conn_pfd_start = pfds.len();
            let mut has_connecting = false;
            for (&key, conn) in &conns {
                if conn.state == ConnState::Connecting {
                    has_connecting = true;
                }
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
                // Only watch POLLHUP on connecting sockets or established sockets with 0 peer credit
                // when RX is not backpressured (so POLLHUP never spins or preempts unread data).
                let watch_hup = conn.state == ConnState::Connecting
                    || (!has_undelivered_rx && !conn.host_eof_sent && conn.peer_free_credit() == 0);
                if ev != 0 || watch_hup {
                    pfds.push(libc::pollfd {
                        fd: conn.stream.as_raw_fd(),
                        events: ev,
                        revents: 0,
                    });
                    conn_keys.push(key);
                }
            }

            let timeout_ms: libc::c_int = if !pending.is_empty() || has_connecting {
                250
            } else {
                -1
            };
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    log::error!("VirtIO-Vsock worker poll error: {err}");
                    break;
                }
            } else if rc > 0 {
                Self::handle_poll_hangups(
                    guest_cid,
                    &pfds,
                    &conn_keys,
                    conn_pfd_start,
                    &mut conns,
                    &mut out_rx,
                );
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
                        Self::raise_irq_locked(&mut state, VSOCK_VQ_RX);
                    }
                    wake_worker = true;
                }
                VSOCK_VQ_TX => {
                    if Self::drain_tx_locked(&mut state, &mem) {
                        Self::raise_irq_locked(&mut state, VSOCK_VQ_TX);
                        wake_worker = true;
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

        let mut host_stream = UnixStream::connect(&sock_path).unwrap();
        host_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        host_stream.write_all(b"CONNECT 19999\n").unwrap();

        // 1. Guest receives OP_REQUEST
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

        // 2. Guest replies OP_RESPONSE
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

        let mut reader = BufReader::new(host_stream.try_clone().unwrap());
        let mut ok_line = String::new();
        reader.read_line(&mut ok_line).unwrap();
        assert_eq!(ok_line, format!("OK {host_port}\n"));

        // 3. Host writes payload -> guest receives OP_RW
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

        // 4. Guest replies OP_RW -> host reads it back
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

    #[test]
    fn test_vsock_pipelined_connect_preserves_payload_and_hup_on_zero_credit_tears_down() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("vsock-pipe.sock");

        let mut dev =
            VirtioVsockDevice::<MockBackend>::new(DEFAULT_GUEST_CID, sock_path.clone()).unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 512 * 1024)]).unwrap();
        dev.set_memory(mem.clone());
        dev.with_config(|cfg| {
            setup_queue(&mem, &mut cfg.queues[VSOCK_VQ_RX], 0x1000, 0x2000, 0x3000);
            setup_queue(&mem, &mut cfg.queues[VSOCK_VQ_TX], 0x4000, 0x5000, 0x6000);
            setup_queue(&mem, &mut cfg.queues[VSOCK_VQ_EVENT], 0x7000, 0x8000, 0x9000);
        });
        dev.activate().unwrap();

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

        // 1. Pipeline "CONNECT 20000\nPIPELINED" in ONE single write!
        let mut s1 = UnixStream::connect(&sock_path).unwrap();
        s1.write_all(b"CONNECT 20000\nPIPELINED").unwrap();

        let (rx_id0, _) = wait_used(&mem, 0x3000, 1);
        let mut raw_hdr = [0u8; 44];
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id0) * 0x2000),
        )
        .unwrap();
        let req_hdr = VirtioVsockHdr::from_bytes(&raw_hdr).unwrap();
        assert_eq!({ req_hdr.op }, VIRTIO_VSOCK_OP_REQUEST);
        let host_port = { req_hdr.src_port };

        // Guest replies with exact 9-byte window (matching "PIPELINED", leaving 0 credit after!)
        let resp = VirtioVsockHdr {
            src_cid: DEFAULT_GUEST_CID,
            dst_cid: VMADDR_CID_HOST,
            src_port: 20000,
            dst_port: host_port,
            len: 0,
            r#type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_RESPONSE,
            flags: 0,
            buf_alloc: 9,
            fwd_cnt: 0,
        };
        mem.write_slice(&resp.to_bytes(), GuestAddress(0x40000))
            .unwrap();
        write_desc(&mem, 0x4000, 0, 0x40000, 44, 0, 0);
        push_avail(&mem, 0x5000, 0, 0);
        dev.queue_notify(VSOCK_VQ_TX as u32);
        wait_used(&mem, 0x6000, 1);

        // Guest MUST receive the pipelined "PIPELINED" payload intact!
        let (rx_id1, rx_len1) = wait_used(&mem, 0x3000, 2);
        assert_eq!(rx_len1, 44 + 9);
        let mut pkt = vec![0u8; rx_len1 as usize];
        mem.read_slice(
            &mut pkt,
            GuestAddress(0x10000 + u64::from(rx_id1) * 0x2000),
        )
        .unwrap();
        assert_eq!(&pkt[44..], b"PIPELINED");

        // After filling the 9-byte window, worker proactively requests credit (used_idx = 3).
        let (rx_id_cr, rx_len_cr) = wait_used(&mem, 0x3000, 3);
        assert_eq!(rx_len_cr, 44);
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id_cr) * 0x2000),
        )
        .unwrap();
        assert_eq!(
            { VirtioVsockHdr::from_bytes(&raw_hdr).unwrap().op },
            VIRTIO_VSOCK_OP_CREDIT_REQUEST
        );

        // Drain "OK <host_port>\n" on host side so close(s1) is a clean FIN/POLLHUP (not RST/POLLERR).
        {
            let mut r = BufReader::new(s1.try_clone().unwrap());
            let mut ok = String::new();
            r.read_line(&mut ok).unwrap();
            assert_eq!(ok, format!("OK {host_port}\n"));
        }

        // 2. Peer credit is now 0; host closes s1 -> worker must detect POLLHUP and emit SHUTDOWN
        //    (without spinning).
        drop(s1);
        let (rx_id2, rx_len2) = wait_used(&mem, 0x3000, 4);
        assert_eq!(rx_len2, 44);
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id2) * 0x2000),
        )
        .unwrap();
        let hup_hdr = VirtioVsockHdr::from_bytes(&raw_hdr).unwrap();
        assert_eq!({ hup_hdr.op }, VIRTIO_VSOCK_OP_SHUTDOWN);

        // 3. Aborted Connecting socket -> host closes before OP_RESPONSE -> worker emits OP_RST
        let mut s2 = UnixStream::connect(&sock_path).unwrap();
        s2.write_all(b"CONNECT 20001\n").unwrap();
        let (rx_id3, _) = wait_used(&mem, 0x3000, 5);
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id3) * 0x2000),
        )
        .unwrap();
        assert_eq!({ VirtioVsockHdr::from_bytes(&raw_hdr).unwrap().op }, VIRTIO_VSOCK_OP_REQUEST);
        drop(s2);
        let (rx_id4, _) = wait_used(&mem, 0x3000, 6);
        mem.read_slice(
            &mut raw_hdr,
            GuestAddress(0x10000 + u64::from(rx_id4) * 0x2000),
        )
        .unwrap();
        assert_eq!({ VirtioVsockHdr::from_bytes(&raw_hdr).unwrap().op }, VIRTIO_VSOCK_OP_RST);

        dev.reset().unwrap();
    }
}
