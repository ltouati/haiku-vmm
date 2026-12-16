// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 Sound Device (`DeviceType::Sound = 25`, VirtIO 1.2 §5.14).
//!
//! Exposes a single stereo 16-bit PCM playback stream (`/dev/snd/pcmC0D0p` in Linux)
//! paced in real time by a background worker thread (`Condvar`-driven, 0% idle CPU)
//! and forwarded over the host `rsl-gui` audio Unix socket (`RSLA` header + framed
//! PCM chunks) straight to RenkuOS's `BSoundPlayer`.

use std::borrow::{Borrow, BorrowMut};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{DescriptorChain, Queue, QueueT};
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::msix::MsixConfig;
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, signal_virtio_queue_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

pub const SND_CONTROL_Q: usize = 0;
pub const SND_EVENT_Q: usize = 1;
pub const SND_TX_Q: usize = 2;
pub const SND_RX_Q: usize = 3;
const SND_QUEUE_SIZE: u16 = 64;

// VirtIO Sound control request codes (include/uapi/linux/virtio_snd.h)
const VIRTIO_SND_R_JACK_INFO: u32 = 0x0001;
const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;
const VIRTIO_SND_R_CHMAP_INFO: u32 = 0x0200;

// VirtIO Sound response status codes
const VIRTIO_SND_S_OK: u32 = 0x8000;
const VIRTIO_SND_S_BAD_MSG: u32 = 0x8001;
const VIRTIO_SND_S_NOT_SUPP: u32 = 0x8002;

// Dataflow direction & PCM format/rate/chmap constants
const VIRTIO_SND_D_OUTPUT: u8 = 0;
const VIRTIO_SND_D_INPUT: u8 = 1;
const VIRTIO_SND_PCM_FMT_S16: u8 = 5;

const VIRTIO_SND_PCM_RATE_8000: u8 = 1;
const VIRTIO_SND_PCM_RATE_11025: u8 = 2;
const VIRTIO_SND_PCM_RATE_16000: u8 = 3;
const VIRTIO_SND_PCM_RATE_22050: u8 = 4;
const VIRTIO_SND_PCM_RATE_32000: u8 = 5;
const VIRTIO_SND_PCM_RATE_44100: u8 = 6;
const VIRTIO_SND_PCM_RATE_48000: u8 = 7;
const VIRTIO_SND_PCM_RATE_96000: u8 = 10;

const SUPPORTED_RATES_MASK: u64 = (1u64 << VIRTIO_SND_PCM_RATE_8000)
    | (1u64 << VIRTIO_SND_PCM_RATE_11025)
    | (1u64 << VIRTIO_SND_PCM_RATE_16000)
    | (1u64 << VIRTIO_SND_PCM_RATE_22050)
    | (1u64 << VIRTIO_SND_PCM_RATE_32000)
    | (1u64 << VIRTIO_SND_PCM_RATE_44100)
    | (1u64 << VIRTIO_SND_PCM_RATE_48000)
    | (1u64 << VIRTIO_SND_PCM_RATE_96000);

const VIRTIO_SND_CHMAP_FL: u8 = 3;
const VIRTIO_SND_CHMAP_FR: u8 = 4;

const PCM_INFO_SIZE: usize = 32;
const CHMAP_INFO_SIZE: usize = 24;
const MAX_CTL_REQ_BYTES: usize = 4096;
const MAX_TX_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_AUDIO_CHUNK_LEN: usize = 65_536;
const AUDIO_MAGIC: [u8; 4] = *b"RSLA";
const CONNECT_RETRY_BACKOFF: Duration = Duration::from_millis(500);
const SINK_WRITE_TIMEOUT: Duration = Duration::from_millis(100);
const RELEASE_WAIT_CAP: Duration = Duration::from_millis(250);

type SinkFactory = Arc<dyn Fn() -> std::io::Result<Box<dyn Write + Send>> + Send + Sync>;
type SourceFactory = Arc<dyn Fn() -> std::io::Result<Box<dyn Read + Send>> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamPhase {
    Idle,
    Prepared,
    Running,
    Stopped,
}

#[derive(Clone, Copy, Debug)]
struct StreamParams {
    sample_rate: u32,
    channels: u16,
    period_bytes: u32,
    buffer_bytes: u32,
}

impl Default for StreamParams {
    fn default() -> Self {
        Self {
            sample_rate: 48_000,
            channels: 2,
            period_bytes: 3840,
            buffer_bytes: 15_360,
        }
    }
}

struct PendingTx {
    head_index: u16,
    status_addr: Option<GuestAddress>,
    status_len: u32,
    valid_stream: bool,
    pcm: Vec<u8>,
}

struct PendingRx {
    head_index: u16,
    pcm_descs: Vec<(GuestAddress, u32)>,
    status_addr: Option<GuestAddress>,
    status_len: u32,
    valid_stream: bool,
    pcm_bytes: usize,
}

struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    msix: Option<Arc<MsixConfig>>,
    injector: Option<VcpuInjector<B>>,
    irq_line: u8,
    level_trigger: bool,
    guest_mem: Option<GuestMemoryMmap>,
    phase: StreamPhase,
    params: StreamParams,
    /// True while the TX worker thread owns a popped TX descriptor not yet returned to `used`.
    tx_in_flight: bool,
    /// Set by `RELEASE`/`STOP`/reset so the worker flushes and closes the host audio socket.
    flush_sink: bool,
    /// Incremented on every `START`/`SET_PARAMS` so the worker resets pacing deadline & header.
    stream_epoch: u64,
    // Stream 1: Capture (VIRTIO_SND_D_INPUT / SND_RX_Q)
    rx_phase: StreamPhase,
    rx_params: StreamParams,
    rx_in_flight: bool,
    rx_flush: bool,
    rx_epoch: u64,
}

pub struct VirtioSndDevice<B: HypervisorBackend + 'static> {
    state: Arc<Mutex<SharedState<B>>>,
    cvar: Arc<Condvar>,
    rx_cvar: Arc<Condvar>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    rx_worker: Option<JoinHandle<()>>,
    sink_factory: SinkFactory,
    source_factory: SourceFactory,
}

fn rate_enum_to_hz(rate: u8) -> Option<u32> {
    match rate {
        VIRTIO_SND_PCM_RATE_8000 => Some(8_000),
        VIRTIO_SND_PCM_RATE_11025 => Some(11_025),
        VIRTIO_SND_PCM_RATE_16000 => Some(16_000),
        VIRTIO_SND_PCM_RATE_22050 => Some(22_050),
        VIRTIO_SND_PCM_RATE_32000 => Some(32_000),
        VIRTIO_SND_PCM_RATE_44100 => Some(44_100),
        VIRTIO_SND_PCM_RATE_48000 => Some(48_000),
        VIRTIO_SND_PCM_RATE_96000 => Some(96_000),
        _ => None,
    }
}

/// Wire framing matches `rsl_proto::interop::AudioStreamHeader` (`RSLA` + rate/ch/bits LE).
fn write_audio_header(w: &mut dyn Write, sample_rate: u32, channels: u16) -> std::io::Result<()> {
    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&AUDIO_MAGIC);
    hdr[4..8].copy_from_slice(&sample_rate.to_le_bytes());
    hdr[8..10].copy_from_slice(&channels.to_le_bytes());
    hdr[10..12].copy_from_slice(&16u16.to_le_bytes());
    w.write_all(&hdr)
}

fn write_audio_chunk(w: &mut dyn Write, pcm: &[u8]) -> std::io::Result<()> {
    if pcm.is_empty() {
        return w.write_all(&0u32.to_le_bytes());
    }
    for part in pcm.chunks(MAX_AUDIO_CHUNK_LEN) {
        w.write_all(&(part.len() as u32).to_le_bytes())?;
        w.write_all(part)?;
    }
    Ok(())
}

fn encode_pcm_info(direction: u8) -> [u8; PCM_INFO_SIZE] {
    let mut buf = [0u8; PCM_INFO_SIZE];
    // hda_fn_nid (0..4) = 0, features (4..8) = 0
    buf[8..16].copy_from_slice(&(1u64 << VIRTIO_SND_PCM_FMT_S16).to_le_bytes());
    buf[16..24].copy_from_slice(&SUPPORTED_RATES_MASK.to_le_bytes());
    buf[24] = direction;
    buf[25] = 1; // channels_min
    buf[26] = 2; // channels_max
    buf
}

fn encode_chmap_info(direction: u8) -> [u8; CHMAP_INFO_SIZE] {
    let mut buf = [0u8; CHMAP_INFO_SIZE];
    // hda_fn_nid (0..4) = 0
    buf[4] = direction;
    buf[5] = 2;
    buf[6] = VIRTIO_SND_CHMAP_FL;
    buf[7] = VIRTIO_SND_CHMAP_FR;
    buf
}

const MAX_SND_INFO_RESP_SIZE: usize = 4096;
const MAX_DESCS_PER_CHAIN: usize = 256;
const MAX_WRITABLE_DESCS: usize = 64;

fn read_chain_readable(
    chain: &mut DescriptorChain<&GuestMemoryMmap>,
    mem: &GuestMemoryMmap,
    max_bytes: usize,
) -> (Vec<u8>, Vec<(GuestAddress, u32)>, bool) {
    let mut req = Vec::new();
    let mut writable = Vec::new();
    let mut desc_count = 0usize;
    let mut truncated = false;
    for desc in chain {
        desc_count += 1;
        if desc_count > MAX_DESCS_PER_CHAIN {
            truncated = true;
            break;
        }
        if (desc.flags() & VRING_DESC_F_WRITE as u16) != 0 {
            if writable.len() >= MAX_WRITABLE_DESCS {
                truncated = true;
                break;
            }
            writable.push((desc.addr(), desc.len()));
        } else if req.len() < max_bytes {
            let take = (desc.len() as usize).min(max_bytes - req.len());
            if take > 0 {
                let start = req.len();
                req.resize(start + take, 0);
                if mem.read_slice(&mut req[start..], desc.addr()).is_err() {
                    req.truncate(start);
                }
            }
        }
    }
    (req, writable, truncated)
}

fn write_to_writable_descs(
    mem: &GuestMemoryMmap,
    writable: &[(GuestAddress, u32)],
    data: &[u8],
) -> u32 {
    let mut written = 0usize;
    for &(addr, len) in writable {
        if written >= data.len() {
            break;
        }
        let n = (len as usize).min(data.len() - written);
        if n > 0 && mem.write_slice(&data[written..written + n], addr).is_ok() {
            written += n;
        } else {
            break;
        }
    }
    written as u32
}

fn complete_tx_desc<B: HypervisorBackend>(
    state: &mut SharedState<B>,
    mem: &GuestMemoryMmap,
    head_index: u16,
    status_addr: Option<GuestAddress>,
    status_len: u32,
    status_code: u32,
) {
    let mut written = 0u32;
    if let Some(addr) = status_addr
        && status_len >= 8
    {
        let mut resp = [0u8; 8];
        resp[0..4].copy_from_slice(&status_code.to_le_bytes());
        // latency_bytes (4..8) = 0
        if mem.write_slice(&resp, addr).is_ok() {
            written = 8;
        }
    }
    if let Some(q) = state.config.queues.get_mut(SND_TX_Q) {
        let _ = q.add_used(mem, head_index, written);
    }
}

fn pop_next_tx<B: HypervisorBackend>(
    state: &mut SharedState<B>,
    mem: &GuestMemoryMmap,
) -> Option<PendingTx> {
    let q = state.config.queues.get_mut(SND_TX_Q)?;
    let mut chain = q.pop_descriptor_chain(mem)?;
    let head_index = chain.head_index();
    let (raw, writable, truncated) = read_chain_readable(&mut chain, mem, 4 + MAX_TX_PAYLOAD_BYTES);
    let (status_addr, status_len) = writable
        .first()
        .map_or((None, 0), |&(addr, len)| (Some(addr), len));
    let valid_stream = !truncated
        && raw.len() >= 4
        && u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) == 0;
    let pcm = if valid_stream && raw.len() > 4 {
        raw[4..].to_vec()
    } else {
        Vec::new()
    };
    Some(PendingTx {
        head_index,
        status_addr,
        status_len,
        valid_stream,
        pcm,
    })
}

fn pop_next_rx<B: HypervisorBackend>(
    state: &mut SharedState<B>,
    mem: &GuestMemoryMmap,
) -> Option<PendingRx> {
    let q = state.config.queues.get_mut(SND_RX_Q)?;
    let mut chain = q.pop_descriptor_chain(mem)?;
    let head_index = chain.head_index();
    let (raw, mut writable, truncated) = read_chain_readable(&mut chain, mem, 16);
    let valid_stream = !truncated
        && raw.len() >= 4
        && u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) == 1;
    let (status_addr, status_len) = writable
        .pop()
        .map_or((None, 0), |(addr, len)| (Some(addr), len));
    let pcm_bytes: usize = writable
        .iter()
        .map(|&(_, len)| len as usize)
        .sum::<usize>()
        .min(MAX_TX_PAYLOAD_BYTES);
    Some(PendingRx {
        head_index,
        pcm_descs: writable,
        status_addr,
        status_len,
        valid_stream,
        pcm_bytes,
    })
}

fn complete_rx_desc<B: HypervisorBackend>(
    state: &mut SharedState<B>,
    mem: &GuestMemoryMmap,
    rx: &PendingRx,
    pcm: &[u8],
    status: u32,
) {
    let mut written = write_to_writable_descs(mem, &rx.pcm_descs, pcm);
    let mut st = [0u8; 8];
    st[0..4].copy_from_slice(&status.to_le_bytes());
    if let Some(addr) = rx.status_addr {
        let n = (rx.status_len as usize).min(st.len());
        if n > 0 && mem.write_slice(&st[..n], addr).is_ok() {
            written = written.saturating_add(n as u32);
        }
    }
    if let Some(q) = state.config.queues.get_mut(SND_RX_Q) {
        let _ = q.add_used(mem, rx.head_index, written);
    }
}

fn signal_queue<B: HypervisorBackend>(
    state: &mut SharedState<B>,
    mem: &GuestMemoryMmap,
    qidx: usize,
) {
    let should_notify = state
        .config
        .queues
        .get_mut(qidx)
        .map(|q| q.needs_notification(mem).unwrap_or(true))
        .unwrap_or(true);
    if !should_notify {
        return;
    }
    let pic = state.pic.clone();
    let msix = state.msix.clone();
    let irq_line = state.irq_line;
    let use_level = state.level_trigger;
    signal_virtio_queue_interrupt(
        &mut state.config,
        msix.as_ref(),
        qidx,
        pic.as_ref(),
        irq_line,
        use_level,
    );
    if let Some(inj) = state.injector.as_ref() {
        let _ = inj.kick();
    }
}

impl<B: HypervisorBackend + 'static> VirtioSndDevice<B> {
    /// Create a VirtIO Sound device that streams playback PCM to `audio_socket` and
    /// captures optional microphone PCM from `<audio_socket>.in`.
    pub fn new(audio_socket: PathBuf) -> anyhow::Result<Self> {
        let tx_sock = audio_socket.clone();
        let factory: SinkFactory = Arc::new(move || {
            let stream = UnixStream::connect(&tx_sock)?;
            let _ = stream.set_write_timeout(Some(SINK_WRITE_TIMEOUT));
            Ok(Box::new(stream) as Box<dyn Write + Send>)
        });
        let mut rx_os = audio_socket.into_os_string();
        rx_os.push(".in");
        let rx_sock = PathBuf::from(rx_os);
        let source_factory: SourceFactory = Arc::new(move || {
            let stream = UnixStream::connect(&rx_sock)?;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            Ok(Box::new(stream) as Box<dyn Read + Send>)
        });
        Self::with_factories(factory, source_factory)
    }

    fn with_factories(
        sink_factory: SinkFactory,
        source_factory: SourceFactory,
    ) -> anyhow::Result<Self> {
        let queues = vec![
            Queue::new(SND_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create snd controlq: {e:?}"))?,
            Queue::new(SND_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create snd eventq: {e:?}"))?,
            Queue::new(SND_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create snd txq: {e:?}"))?,
            Queue::new(SND_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create snd rxq: {e:?}"))?,
        ];

        let device_features = 1u64 << VIRTIO_F_VERSION_1;

        // struct virtio_snd_config { __le32 jacks; __le32 streams; __le32 chmaps; }
        let mut config_space = vec![0u8; 12];
        config_space[0..4].copy_from_slice(&0u32.to_le_bytes()); // jacks = 0
        config_space[4..8].copy_from_slice(&2u32.to_le_bytes()); // streams = 2 (0=playback, 1=capture)
        config_space[8..12].copy_from_slice(&2u32.to_le_bytes()); // chmaps = 2

        let state = SharedState {
            config: VirtioConfig::new(device_features, queues, config_space),
            pic: None,
            msix: None,
            injector: None,
            irq_line: 0,
            level_trigger: false,
            guest_mem: None,
            phase: StreamPhase::Idle,
            params: StreamParams::default(),
            tx_in_flight: false,
            flush_sink: false,
            stream_epoch: 0,
            rx_phase: StreamPhase::Idle,
            rx_params: StreamParams::default(),
            rx_in_flight: false,
            rx_flush: false,
            rx_epoch: 0,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            cvar: Arc::new(Condvar::new()),
            rx_cvar: Arc::new(Condvar::new()),
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
            rx_worker: None,
            sink_factory,
            source_factory,
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned snd lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        let mut state = self.state.lock().expect("Poisoned snd lock");
        state.injector = Some(injector);
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state.lock().expect("Poisoned snd lock").level_trigger = enabled;
    }

    pub fn set_msix(&mut self, msix: Arc<MsixConfig>) {
        self.state.lock().expect("Poisoned snd lock").msix = Some(msix);
    }

    fn ensure_worker_started(&mut self) {
        if self.worker.is_none() {
            self.stop.store(false, Ordering::Release);
            let state = Arc::clone(&self.state);
            let cvar = Arc::clone(&self.cvar);
            let stop = Arc::clone(&self.stop);
            let factory = Arc::clone(&self.sink_factory);
            if let Ok(handle) = thread::Builder::new()
                .name("vmm-virtio-snd".into())
                .spawn(move || Self::tx_worker_loop(state, cvar, stop, factory))
            {
                self.worker = Some(handle);
            }
        }
        if self.rx_worker.is_none() {
            self.stop.store(false, Ordering::Release);
            let state = Arc::clone(&self.state);
            let rx_cvar = Arc::clone(&self.rx_cvar);
            let stop = Arc::clone(&self.stop);
            let source_factory = Arc::clone(&self.source_factory);
            if let Ok(handle) = thread::Builder::new()
                .name("vmm-virtio-snd-rx".into())
                .spawn(move || Self::rx_worker_loop(state, rx_cvar, stop, source_factory))
            {
                self.rx_worker = Some(handle);
            }
        }
    }

    fn stop_worker(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut guard) = self.state.lock() {
            guard.phase = StreamPhase::Idle;
            guard.flush_sink = true;
            guard.rx_phase = StreamPhase::Idle;
            guard.rx_flush = true;
            self.cvar.notify_all();
            self.rx_cvar.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.rx_worker.take() {
            let _ = handle.join();
        }
    }

    fn rx_worker_loop(
        state: Arc<Mutex<SharedState<B>>>,
        rx_cvar: Arc<Condvar>,
        stop: Arc<AtomicBool>,
        source_factory: SourceFactory,
    ) {
        let mut source: Option<Box<dyn Read + Send>> = None;
        let mut last_connect_fail: Option<Instant> = None;
        let mut active_epoch: u64 = 0;
        let mut next_deadline: Option<Instant> = None;

        while !stop.load(Ordering::Acquire) {
            let (rx, mem, params, epoch) = {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                loop {
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    if guard.rx_flush {
                        guard.rx_flush = false;
                        next_deadline = None;
                        source = None;
                    }
                    if guard.rx_phase == StreamPhase::Running
                        && let Some(mem) = guard.guest_mem.clone()
                        && let Some(rx) = pop_next_rx(&mut guard, &mem)
                    {
                        guard.rx_in_flight = true;
                        break (rx, mem, guard.rx_params, guard.rx_epoch);
                    }
                    guard = match rx_cvar.wait(guard) {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                }
            };

            if epoch != active_epoch {
                source = None;
                next_deadline = None;
                active_epoch = epoch;
            }

            let mut pcm = vec![0u8; rx.pcm_bytes];
            let status = if rx.valid_stream {
                if !pcm.is_empty() {
                    if source.is_none()
                        && last_connect_fail
                            .is_none_or(|t| t.elapsed() >= CONNECT_RETRY_BACKOFF)
                    {
                        match source_factory() {
                            Ok(s) => {
                                source = Some(s);
                                last_connect_fail = None;
                            }
                            Err(_) => {
                                last_connect_fail = Some(Instant::now());
                            }
                        }
                    }

                    let mut filled = 0usize;
                    if let Some(ref mut src) = source {
                        match src.read(&mut pcm) {
                            Ok(0) => {
                                source = None;
                            }
                            Ok(n) => filled = n,
                            Err(e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut => {}
                            Err(_) => {
                                source = None;
                            }
                        }
                    }

                    if filled < pcm.len() {
                        let bps =
                            u64::from(params.sample_rate) * u64::from(params.channels.max(1)) * 2;
                        let rem_bytes = (pcm.len() - filled) as u64;
                        if let Some(nanos) =
                            rem_bytes.saturating_mul(1_000_000_000).checked_div(bps)
                        {
                            let dur = Duration::from_nanos(nanos);
                            let now = Instant::now();
                            let target = next_deadline.map_or(now + dur, |d| d + dur);
                            if target > now {
                                thread::sleep((target - now).min(Duration::from_millis(50)));
                            }
                            next_deadline = Some(target);
                        }
                    }
                }
                VIRTIO_SND_S_OK
            } else {
                VIRTIO_SND_S_BAD_MSG
            };

            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            complete_rx_desc(&mut guard, &mem, &rx, &pcm, status);
            guard.rx_in_flight = false;
            signal_queue(&mut guard, &mem, SND_RX_Q);
            rx_cvar.notify_all();
        }
    }

    fn tx_worker_loop(
        state: Arc<Mutex<SharedState<B>>>,
        cvar: Arc<Condvar>,
        stop: Arc<AtomicBool>,
        factory: SinkFactory,
    ) {
        let mut sink: Option<Box<dyn Write + Send>> = None;
        let mut last_connect_fail: Option<Instant> = None;
        let mut active_epoch: u64 = 0;
        let mut next_deadline: Option<Instant> = None;

        while !stop.load(Ordering::Acquire) {
            let (tx, mem, params, epoch) = {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                loop {
                    if stop.load(Ordering::Acquire) {
                        drop(guard);
                        if let Some(mut s) = sink.take() {
                            let _ = write_audio_chunk(s.as_mut(), &[]);
                        }
                        return;
                    }
                    if guard.flush_sink {
                        guard.flush_sink = false;
                        next_deadline = None;
                        if let Some(mut s) = sink.take() {
                            drop(guard);
                            let _ = write_audio_chunk(s.as_mut(), &[]);
                            guard = match state.lock() {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                            continue;
                        }
                    }
                    if guard.phase == StreamPhase::Running
                        && let Some(mem) = guard.guest_mem.clone()
                        && let Some(tx) = pop_next_tx(&mut guard, &mem)
                    {
                        guard.tx_in_flight = true;
                        let params = guard.params;
                        let epoch = guard.stream_epoch;
                        break (tx, mem, params, epoch);
                    }
                    guard = match cvar.wait(guard) {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                }
            };

            if !tx.valid_stream {
                if let Ok(mut guard) = state.lock() {
                    complete_tx_desc(
                        &mut guard,
                        &mem,
                        tx.head_index,
                        tx.status_addr,
                        tx.status_len,
                        VIRTIO_SND_S_BAD_MSG,
                    );
                    guard.tx_in_flight = false;
                    signal_queue(&mut guard, &mem, SND_TX_Q);
                    cvar.notify_all();
                }
                continue;
            }

            if epoch != active_epoch {
                if let Some(mut s) = sink.take() {
                    let _ = write_audio_chunk(s.as_mut(), &[]);
                }
                active_epoch = epoch;
                next_deadline = None;
            }

            // Forward PCM payload to host rsl-gui audio bridge (outside state lock!).
            if !tx.pcm.is_empty() {
                let can_retry =
                    last_connect_fail.is_none_or(|t| t.elapsed() >= CONNECT_RETRY_BACKOFF);
                if sink.is_none() && can_retry {
                    if let Ok(mut s) = factory()
                        && write_audio_header(s.as_mut(), params.sample_rate, params.channels)
                            .is_ok()
                    {
                        sink = Some(s);
                        last_connect_fail = None;
                    } else {
                        last_connect_fail = Some(Instant::now());
                    }
                }
                if let Some(s) = sink.as_mut()
                    && write_audio_chunk(s.as_mut(), &tx.pcm).is_err()
                {
                    sink = None;
                    last_connect_fail = Some(Instant::now());
                }
            }

            // Pace period completion to real-time audio clock so ALSA gets exact hardware cadence.
            let bytes_per_sec = u64::from(params.sample_rate) * u64::from(params.channels) * 2;
            let period_ns = if bytes_per_sec > 0 && !tx.pcm.is_empty() {
                ((tx.pcm.len() as u128) * 1_000_000_000u128 / u128::from(bytes_per_sec))
                    .clamp(1_000_000, 200_000_000) as u64
            } else {
                10_000_000
            };
            let period_dur = Duration::from_nanos(period_ns);
            let now = Instant::now();
            let target = match next_deadline {
                Some(prev) if prev + period_dur > now => prev + period_dur,
                _ => now + period_dur,
            };
            // Clamp ahead-of-wallclock drift to 2 periods max.
            let max_ahead = now + period_dur.saturating_mul(2);
            let target = target.min(max_ahead);
            next_deadline = Some(target);

            // Wait interruptibly on Condvar until `target`, waking immediately on STOP/RELEASE/drop.
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            while !stop.load(Ordering::Acquire) && guard.phase == StreamPhase::Running {
                let rem = target.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                guard = match cvar.wait_timeout(guard, rem) {
                    Ok((g, _)) => g,
                    Err(_) => return,
                };
            }

            complete_tx_desc(
                &mut guard,
                &mem,
                tx.head_index,
                tx.status_addr,
                tx.status_len,
                VIRTIO_SND_S_OK,
            );
            guard.tx_in_flight = false;
            signal_queue(&mut guard, &mem, SND_TX_Q);
            cvar.notify_all();
        }

        if let Some(mut s) = sink.take() {
            let _ = write_audio_chunk(s.as_mut(), &[]);
        }
    }

    fn process_controlq(&mut self) {
        self.ensure_worker_started();
        let mut guard = self.state.lock().expect("Poisoned snd lock");
        let Some(mem) = guard.guest_mem.clone() else {
            return;
        };

        let budget = guard
            .config
            .queues
            .get(SND_CONTROL_Q)
            .map(|q| usize::from(q.size()).max(1))
            .unwrap_or(0);
        let mut completed_any = false;

        for _ in 0..budget {
            let Some((head_index, req, writable, truncated)) =
                guard.config.queues.get_mut(SND_CONTROL_Q).and_then(|q| {
                    let mut chain = q.pop_descriptor_chain(&mem)?;
                    let head = chain.head_index();
                    let (req, writable, truncated) =
                        read_chain_readable(&mut chain, &mem, MAX_CTL_REQ_BYTES);
                    Some((head, req, writable, truncated))
                })
            else {
                break;
            };

            let (next_guard, resp) = if truncated {
                (guard, VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec())
            } else {
                self.handle_control_req(guard, &mem, &req)
            };
            guard = next_guard;
            let written = write_to_writable_descs(&mem, &writable, &resp);
            if let Some(q) = guard.config.queues.get_mut(SND_CONTROL_Q) {
                let _ = q.add_used(&mem, head_index, written);
            }
            completed_any = true;
        }

        if completed_any {
            signal_queue(&mut guard, &mem, SND_CONTROL_Q);
        }
    }

    fn handle_control_req<'a>(
        &self,
        mut guard: std::sync::MutexGuard<'a, SharedState<B>>,
        mem: &GuestMemoryMmap,
        req: &[u8],
    ) -> (std::sync::MutexGuard<'a, SharedState<B>>, Vec<u8>) {
        if req.len() < 4 {
            return (guard, VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec());
        }
        let code = u32::from_le_bytes([req[0], req[1], req[2], req[3]]);
        let resp = match code {
            VIRTIO_SND_R_JACK_INFO => {
                if req.len() < 16 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    let count = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                    if count == 0 {
                        VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                    } else {
                        VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                    }
                }
            }
            VIRTIO_SND_R_PCM_INFO => {
                if req.len() < 16 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    let start_id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                    let count = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                    let size = u32::from_le_bytes([req[12], req[13], req[14], req[15]]) as usize;
                    if count > 0
                        && start_id.saturating_add(count) <= 2
                        && (PCM_INFO_SIZE..=MAX_SND_INFO_RESP_SIZE).contains(&size)
                        && let Some(payload_bytes) = size.checked_mul(count as usize)
                        && payload_bytes <= MAX_SND_INFO_RESP_SIZE
                        && let Some(total) = payload_bytes.checked_add(4)
                    {
                        let mut out = Vec::with_capacity(total);
                        out.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                        for sid in start_id..(start_id + count) {
                            let dir = if sid == 0 {
                                VIRTIO_SND_D_OUTPUT
                            } else {
                                VIRTIO_SND_D_INPUT
                            };
                            let base = out.len();
                            out.extend_from_slice(&encode_pcm_info(dir));
                            out.resize(base + size, 0);
                        }
                        out
                    } else {
                        VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                    }
                }
            }
            VIRTIO_SND_R_CHMAP_INFO => {
                if req.len() < 16 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    let start_id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                    let count = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                    let size = u32::from_le_bytes([req[12], req[13], req[14], req[15]]) as usize;
                    if count > 0
                        && start_id.saturating_add(count) <= 2
                        && (CHMAP_INFO_SIZE..=MAX_SND_INFO_RESP_SIZE).contains(&size)
                        && let Some(payload_bytes) = size.checked_mul(count as usize)
                        && payload_bytes <= MAX_SND_INFO_RESP_SIZE
                        && let Some(total) = payload_bytes.checked_add(4)
                    {
                        let mut out = Vec::with_capacity(total);
                        out.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                        for sid in start_id..(start_id + count) {
                            let dir = if sid == 0 {
                                VIRTIO_SND_D_OUTPUT
                            } else {
                                VIRTIO_SND_D_INPUT
                            };
                            let base = out.len();
                            out.extend_from_slice(&encode_chmap_info(dir));
                            out.resize(base + size, 0);
                        }
                        out
                    } else {
                        VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                    }
                }
            }
            VIRTIO_SND_R_PCM_SET_PARAMS => {
                if req.len() < 24 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    let stream_id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                    let buffer_bytes = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                    let period_bytes = u32::from_le_bytes([req[12], req[13], req[14], req[15]]);
                    let channels = req[20];
                    let format = req[21];
                    let rate = req[22];

                    if let Some(hz) = rate_enum_to_hz(rate) {
                        if stream_id > 1
                            || format != VIRTIO_SND_PCM_FMT_S16
                            || !(1..=2).contains(&channels)
                            || period_bytes == 0
                            || buffer_bytes < period_bytes
                        {
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                        } else {
                            let params = StreamParams {
                                sample_rate: hz,
                                channels: u16::from(channels),
                                period_bytes,
                                buffer_bytes,
                            };
                            if stream_id == 0 {
                                guard.params = params;
                                guard.stream_epoch = guard.stream_epoch.wrapping_add(1);
                            } else {
                                guard.rx_params = params;
                                guard.rx_epoch = guard.rx_epoch.wrapping_add(1);
                            }
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                    } else {
                        VIRTIO_SND_S_NOT_SUPP.to_le_bytes().to_vec()
                    }
                }
            }
            VIRTIO_SND_R_PCM_PREPARE => {
                if req.len() < 8 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    match u32::from_le_bytes([req[4], req[5], req[6], req[7]]) {
                        0 => {
                            guard.phase = StreamPhase::Prepared;
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        1 => {
                            guard.rx_phase = StreamPhase::Prepared;
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        _ => VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                    }
                }
            }
            VIRTIO_SND_R_PCM_START => {
                if req.len() < 8 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    match u32::from_le_bytes([req[4], req[5], req[6], req[7]]) {
                        0 => {
                            guard.phase = StreamPhase::Running;
                            guard.flush_sink = false;
                            self.cvar.notify_all();
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        1 => {
                            guard.rx_phase = StreamPhase::Running;
                            guard.rx_flush = false;
                            self.rx_cvar.notify_all();
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        _ => VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                    }
                }
            }
            VIRTIO_SND_R_PCM_STOP => {
                if req.len() < 8 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    match u32::from_le_bytes([req[4], req[5], req[6], req[7]]) {
                        0 => {
                            guard.phase = StreamPhase::Stopped;
                            guard.flush_sink = true;
                            self.cvar.notify_all();
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        1 => {
                            guard.rx_phase = StreamPhase::Stopped;
                            guard.rx_flush = true;
                            self.rx_cvar.notify_all();
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        _ => VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                    }
                }
            }
            VIRTIO_SND_R_PCM_RELEASE => {
                if req.len() < 8 {
                    VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec()
                } else {
                    match u32::from_le_bytes([req[4], req[5], req[6], req[7]]) {
                        0 => {
                            guard.phase = StreamPhase::Idle;
                            guard.flush_sink = true;
                            self.cvar.notify_all();

                            let deadline = Instant::now() + RELEASE_WAIT_CAP;
                            while guard.tx_in_flight {
                                let rem = deadline.saturating_duration_since(Instant::now());
                                if rem.is_zero() {
                                    break;
                                }
                                guard = match self.cvar.wait_timeout(guard, rem) {
                                    Ok((g, _)) => g,
                                    Err(e) => e.into_inner().0,
                                };
                            }

                            let mut drained = false;
                            let tx_budget = guard
                                .config
                                .queues
                                .get(SND_TX_Q)
                                .map(|q| usize::from(q.size()).max(1))
                                .unwrap_or(0);
                            for _ in 0..tx_budget {
                                let Some(tx) = pop_next_tx(&mut guard, mem) else {
                                    break;
                                };
                                complete_tx_desc(
                                    &mut guard,
                                    mem,
                                    tx.head_index,
                                    tx.status_addr,
                                    tx.status_len,
                                    VIRTIO_SND_S_OK,
                                );
                                drained = true;
                            }
                            if drained {
                                signal_queue(&mut guard, mem, SND_TX_Q);
                            }
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        1 => {
                            guard.rx_phase = StreamPhase::Idle;
                            guard.rx_flush = true;
                            self.rx_cvar.notify_all();

                            let deadline = Instant::now() + RELEASE_WAIT_CAP;
                            while guard.rx_in_flight {
                                let rem = deadline.saturating_duration_since(Instant::now());
                                if rem.is_zero() {
                                    break;
                                }
                                guard = match self.rx_cvar.wait_timeout(guard, rem) {
                                    Ok((g, _)) => g,
                                    Err(e) => e.into_inner().0,
                                };
                            }

                            let mut drained = false;
                            let rx_budget = guard
                                .config
                                .queues
                                .get(SND_RX_Q)
                                .map(|q| usize::from(q.size()).max(1))
                                .unwrap_or(0);
                            for _ in 0..rx_budget {
                                let Some(rx) = pop_next_rx(&mut guard, mem) else {
                                    break;
                                };
                                complete_rx_desc(&mut guard, mem, &rx, &[], VIRTIO_SND_S_OK);
                                drained = true;
                            }
                            if drained {
                                signal_queue(&mut guard, mem, SND_RX_Q);
                            }
                            VIRTIO_SND_S_OK.to_le_bytes().to_vec()
                        }
                        _ => VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                    }
                }
            }
            _ => VIRTIO_SND_S_NOT_SUPP.to_le_bytes().to_vec(),
        };
        (guard, resp)
    }
}

impl<B: HypervisorBackend + 'static> Drop for VirtioSndDevice<B> {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

impl<B: HypervisorBackend + 'static> VirtioDeviceType for VirtioSndDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Sound as u32
    }
}

impl<B: HypervisorBackend + 'static> VirtioConfigAccess for VirtioSndDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned snd lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend + 'static> VirtioDeviceActions for VirtioSndDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO-Snd activated (Modern PCI 1.0)");
        self.ensure_worker_started();
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO-Snd reset");
        self.stop_worker();
        Ok(())
    }
}

impl<B: HypervisorBackend + 'static> Borrow<VirtioConfig<Queue>> for VirtioSndDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend + 'static> BorrowMut<VirtioConfig<Queue>> for VirtioSndDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend + 'static> VirtioMmioDevice for VirtioSndDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        match val as usize {
            SND_CONTROL_Q => self.process_controlq(),
            SND_TX_Q => {
                self.ensure_worker_started();
                self.cvar.notify_all();
            }
            SND_RX_Q => {
                self.ensure_worker_started();
                self.rx_cvar.notify_all();
            }
            SND_EVENT_Q => {}
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use vm_memory::GuestMemoryMmap;

    fn setup_queue(
        mem: &GuestMemoryMmap,
        q: &mut Queue,
        desc_addr: u64,
        avail_addr: u64,
        used_addr: u64,
    ) {
        q.set_size(16);
        q.set_desc_table_address(Some(desc_addr as u32), Some((desc_addr >> 32) as u32));
        q.set_avail_ring_address(Some(avail_addr as u32), Some((avail_addr >> 32) as u32));
        q.set_used_ring_address(Some(used_addr as u32), Some((used_addr >> 32) as u32));
        q.set_ready(true);
        // Zero rings
        let zeros = vec![0u8; 512];
        mem.write_slice(&zeros, GuestAddress(desc_addr)).unwrap();
        mem.write_slice(&zeros, GuestAddress(avail_addr)).unwrap();
        mem.write_slice(&zeros, GuestAddress(used_addr)).unwrap();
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
        let off = desc_table + u64::from(idx) * 16;
        let mut entry = [0u8; 16];
        entry[0..8].copy_from_slice(&addr.to_le_bytes());
        entry[8..12].copy_from_slice(&len.to_le_bytes());
        entry[12..14].copy_from_slice(&flags.to_le_bytes());
        entry[14..16].copy_from_slice(&next.to_le_bytes());
        mem.write_slice(&entry, GuestAddress(off)).unwrap();
    }

    fn push_avail(mem: &GuestMemoryMmap, avail_addr: u64, head: u16) {
        let mut idx_bytes = [0u8; 2];
        mem.read_slice(&mut idx_bytes, GuestAddress(avail_addr + 2))
            .unwrap();
        let idx = u16::from_le_bytes(idx_bytes);
        let ring_off = avail_addr + 4 + u64::from(idx % 16) * 2;
        mem.write_slice(&head.to_le_bytes(), GuestAddress(ring_off))
            .unwrap();
        mem.write_slice(&(idx.wrapping_add(1)).to_le_bytes(), GuestAddress(avail_addr + 2))
            .unwrap();
    }

    fn read_used_idx(mem: &GuestMemoryMmap, used_addr: u64) -> u16 {
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(used_addr + 2)).unwrap();
        u16::from_le_bytes(b)
    }

    #[test]
    fn test_virtio_snd_control_and_tx_streaming_and_release_flush() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("rsl-audio.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let reader_thread = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut all = Vec::new();
            let _ = conn.read_to_end(&mut all);
            all
        });

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        let mut dev = VirtioSndDevice::<MockBackend>::new(sock_path).unwrap();
        dev.set_memory(mem.clone());

        // Verify config space: jacks=0, streams=2 (playback+capture), chmaps=2
        dev.with_config(|cfg| {
            assert_eq!(cfg.config_space.len(), 12);
            assert_eq!(u32::from_le_bytes(cfg.config_space[0..4].try_into().unwrap()), 0);
            assert_eq!(u32::from_le_bytes(cfg.config_space[4..8].try_into().unwrap()), 2);
            assert_eq!(u32::from_le_bytes(cfg.config_space[8..12].try_into().unwrap()), 2);
            setup_queue(&mem, &mut cfg.queues[SND_CONTROL_Q], 0x1000, 0x2000, 0x3000);
            setup_queue(&mem, &mut cfg.queues[SND_TX_Q], 0x4000, 0x5000, 0x6000);
        });
        dev.activate().unwrap();

        let send_ctl = |dev: &mut VirtioSndDevice<MockBackend>, req: &[u8], resp_len: u32| -> Vec<u8> {
            let req_addr = 0x10000u64;
            let resp_addr = 0x11000u64;
            mem.write_slice(req, GuestAddress(req_addr)).unwrap();
            mem.write_slice(&vec![0u8; resp_len as usize], GuestAddress(resp_addr))
                .unwrap();
            write_desc(
                &mem,
                0x1000,
                0,
                req_addr,
                req.len() as u32,
                virtio_bindings::virtio_ring::VRING_DESC_F_NEXT as u16,
                1,
            );
            write_desc(
                &mem,
                0x1000,
                1,
                resp_addr,
                resp_len,
                VRING_DESC_F_WRITE as u16,
                0,
            );
            push_avail(&mem, 0x2000, 0);
            dev.queue_notify(SND_CONTROL_Q as u32);
            let mut out = vec![0u8; resp_len as usize];
            mem.read_slice(&mut out, GuestAddress(resp_addr)).unwrap();
            out
        };

        // 1. PCM_INFO
        let mut pcm_q = [0u8; 16];
        pcm_q[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_INFO.to_le_bytes());
        pcm_q[8..12].copy_from_slice(&1u32.to_le_bytes());
        pcm_q[12..16].copy_from_slice(&(PCM_INFO_SIZE as u32).to_le_bytes());
        let resp = send_ctl(&mut dev, &pcm_q, (4 + PCM_INFO_SIZE) as u32);
        assert_eq!(
            u32::from_le_bytes(resp[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );
        assert_eq!(resp[4 + 24], VIRTIO_SND_D_OUTPUT);
        assert_eq!(resp[4 + 26], 2);

        // 2. CHMAP_INFO
        let mut ch_q = [0u8; 16];
        ch_q[0..4].copy_from_slice(&VIRTIO_SND_R_CHMAP_INFO.to_le_bytes());
        ch_q[8..12].copy_from_slice(&1u32.to_le_bytes());
        ch_q[12..16].copy_from_slice(&(CHMAP_INFO_SIZE as u32).to_le_bytes());
        let ch_resp = send_ctl(&mut dev, &ch_q, (4 + CHMAP_INFO_SIZE) as u32);
        assert_eq!(
            u32::from_le_bytes(ch_resp[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );
        assert_eq!(ch_resp[4 + 5], 2);
        assert_eq!(ch_resp[4 + 6], VIRTIO_SND_CHMAP_FL);
        assert_eq!(ch_resp[4 + 7], VIRTIO_SND_CHMAP_FR);

        // 3. SET_PARAMS (48 kHz, stereo, S16_LE, 1920-byte period = 10ms)
        let mut set_p = [0u8; 24];
        set_p[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_SET_PARAMS.to_le_bytes());
        set_p[8..12].copy_from_slice(&7680u32.to_le_bytes());
        set_p[12..16].copy_from_slice(&1920u32.to_le_bytes());
        set_p[20] = 2;
        set_p[21] = VIRTIO_SND_PCM_FMT_S16;
        set_p[22] = VIRTIO_SND_PCM_RATE_48000;
        let sp_resp = send_ctl(&mut dev, &set_p, 4);
        assert_eq!(
            u32::from_le_bytes(sp_resp[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );

        // Invalid rate must be rejected with S_NOT_SUPP
        let mut bad_p = set_p;
        bad_p[22] = 99;
        let bad_resp = send_ctl(&mut dev, &bad_p, 4);
        assert_eq!(
            u32::from_le_bytes(bad_resp[0..4].try_into().unwrap()),
            VIRTIO_SND_S_NOT_SUPP
        );

        // 4. PREPARE + enqueue 2 TX periods + START
        let mut prep = [0u8; 8];
        prep[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_PREPARE.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &prep, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );

        let pcm_payload = vec![0x5Au8; 1920];
        // TX chain 0: [xfer(4B) -> pcm(1920B) -> status(8B)]
        mem.write_slice(&0u32.to_le_bytes(), GuestAddress(0x12000)).unwrap();
        mem.write_slice(&pcm_payload, GuestAddress(0x13000)).unwrap();
        mem.write_slice(&[0u8; 8], GuestAddress(0x14000)).unwrap();
        write_desc(
            &mem,
            0x4000,
            0,
            0x12000,
            4,
            virtio_bindings::virtio_ring::VRING_DESC_F_NEXT as u16,
            1,
        );
        write_desc(
            &mem,
            0x4000,
            1,
            0x13000,
            pcm_payload.len() as u32,
            virtio_bindings::virtio_ring::VRING_DESC_F_NEXT as u16,
            2,
        );
        write_desc(&mem, 0x4000, 2, 0x14000, 8, VRING_DESC_F_WRITE as u16, 0);
        push_avail(&mem, 0x5000, 0);

        let mut start = [0u8; 8];
        start[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_START.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &start, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while read_used_idx(&mem, 0x6000) < 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(read_used_idx(&mem, 0x6000), 1);
        let mut tx_st = [0u8; 8];
        mem.read_slice(&mut tx_st, GuestAddress(0x14000)).unwrap();
        assert_eq!(
            u32::from_le_bytes(tx_st[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );

        // 5. STOP + enqueue an extra pending TX buffer + RELEASE -> must flush TX buffer + EOF!
        let mut stop_cmd = [0u8; 8];
        stop_cmd[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_STOP.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &stop_cmd, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );
        push_avail(&mem, 0x5000, 0);
        let mut rel = [0u8; 8];
        rel[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_RELEASE.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &rel, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );
        assert_eq!(
            read_used_idx(&mem, 0x6000),
            2,
            "RELEASE must synchronously flush pending TX descriptors"
        );

        drop(dev);
        let wire = reader_thread.join().unwrap();
        // Verify RSLA header (48000 Hz, 2ch, 16-bit) + 1920-byte PCM chunk + 0-byte EOF chunk
        assert!(wire.len() >= 12 + 4 + 1920 + 4);
        assert_eq!(&wire[0..4], b"RSLA");
        assert_eq!(u32::from_le_bytes(wire[4..8].try_into().unwrap()), 48_000);
        assert_eq!(u16::from_le_bytes(wire[8..10].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(wire[10..12].try_into().unwrap()), 16);
        assert_eq!(u32::from_le_bytes(wire[12..16].try_into().unwrap()), 1920);
        assert!(wire[16..16 + 1920].iter().all(|&b| b == 0x5A));
        assert_eq!(
            u32::from_le_bytes(wire[16 + 1920..20 + 1920].try_into().unwrap()),
            0
        );
    }

    #[test]
    fn test_virtio_snd_rejects_oversized_info_query() {
        let tmp = tempfile::tempdir().unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 64 * 1024)]).unwrap();
        let mut dev = VirtioSndDevice::<MockBackend>::new(tmp.path().join("unused.sock")).unwrap();
        dev.set_memory(mem.clone());

        // Oversized PCM_INFO (size = u32::MAX) must not OOM or wrap; must return BAD_MSG.
        let mut bad_pcm = [0u8; 16];
        bad_pcm[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_INFO.to_le_bytes());
        bad_pcm[8..12].copy_from_slice(&1u32.to_le_bytes());
        bad_pcm[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        let guard = dev.state.lock().unwrap();
        let (guard, resp) = dev.handle_control_req(guard, &mem, &bad_pcm);
        assert_eq!(
            u32::from_le_bytes(resp[0..4].try_into().unwrap()),
            VIRTIO_SND_S_BAD_MSG
        );

        // Oversized CHMAP_INFO (size = 100_000) must also return BAD_MSG.
        let mut bad_chmap = [0u8; 16];
        bad_chmap[0..4].copy_from_slice(&VIRTIO_SND_R_CHMAP_INFO.to_le_bytes());
        bad_chmap[8..12].copy_from_slice(&1u32.to_le_bytes());
        bad_chmap[12..16].copy_from_slice(&100_000u32.to_le_bytes());
        let (_guard, resp2) = dev.handle_control_req(guard, &mem, &bad_chmap);
        assert_eq!(
            u32::from_le_bytes(resp2[0..4].try_into().unwrap()),
            VIRTIO_SND_S_BAD_MSG
        );
    }

    #[test]
    fn test_virtio_snd_capture_rx_stream_and_release_flush() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("rsl-audio-cap.sock");
        let rx_sock_path = tmp.path().join("rsl-audio-cap.sock.in");
        let rx_listener = UnixListener::bind(&rx_sock_path).unwrap();

        let producer = thread::spawn(move || {
            let (mut conn, _) = rx_listener.accept().unwrap();
            let sample_block = vec![0x3Cu8; 1024];
            let _ = conn.write_all(&sample_block);
        });

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        let mut dev = VirtioSndDevice::<MockBackend>::new(sock_path).unwrap();
        dev.set_memory(mem.clone());

        dev.with_config(|cfg| {
            setup_queue(&mem, &mut cfg.queues[SND_CONTROL_Q], 0x1000, 0x2000, 0x3000);
            setup_queue(&mem, &mut cfg.queues[SND_RX_Q], 0x7000, 0x8000, 0x9000);
        });
        dev.activate().unwrap();

        let send_ctl = |dev: &mut VirtioSndDevice<MockBackend>, req: &[u8], resp_len: u32| -> Vec<u8> {
            mem.write_slice(req, GuestAddress(0x10000)).unwrap();
            write_desc(&mem, 0x1000, 0, 0x10000, req.len() as u32, 0x1, 1);
            write_desc(&mem, 0x1000, 1, 0x11000, resp_len, VRING_DESC_F_WRITE as u16, 0);
            push_avail(&mem, 0x2000, 0);
            dev.queue_notify(SND_CONTROL_Q as u32);
            let mut out = vec![0u8; resp_len as usize];
            mem.read_slice(&mut out, GuestAddress(0x11000)).unwrap();
            out
        };

        let mut info_req = [0u8; 16];
        info_req[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_INFO.to_le_bytes());
        info_req[4..8].copy_from_slice(&0u32.to_le_bytes());
        info_req[8..12].copy_from_slice(&2u32.to_le_bytes());
        info_req[12..16].copy_from_slice(&(PCM_INFO_SIZE as u32).to_le_bytes());
        let info_resp = send_ctl(&mut dev, &info_req, 4 + (PCM_INFO_SIZE as u32) * 2);
        assert_eq!(u32::from_le_bytes(info_resp[0..4].try_into().unwrap()), VIRTIO_SND_S_OK);
        assert_eq!(info_resp[4 + 24], VIRTIO_SND_D_OUTPUT);
        assert_eq!(info_resp[4 + PCM_INFO_SIZE + 24], VIRTIO_SND_D_INPUT);

        let mut setp = [0u8; 24];
        setp[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_SET_PARAMS.to_le_bytes());
        setp[4..8].copy_from_slice(&1u32.to_le_bytes());
        setp[8..12].copy_from_slice(&4096u32.to_le_bytes());
        setp[12..16].copy_from_slice(&1024u32.to_le_bytes());
        setp[20] = 1;
        setp[21] = VIRTIO_SND_PCM_FMT_S16;
        setp[22] = VIRTIO_SND_PCM_RATE_48000;
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &setp, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );

        let mut prep = [0u8; 8];
        prep[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_PREPARE.to_le_bytes());
        prep[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &prep, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );

        mem.write_slice(&1u32.to_le_bytes(), GuestAddress(0x20000)).unwrap();
        write_desc(&mem, 0x7000, 0, 0x20000, 4, 0x1, 1);
        write_desc(&mem, 0x7000, 1, 0x21000, 1024, (VRING_DESC_F_WRITE as u16) | 0x1, 2);
        write_desc(&mem, 0x7000, 2, 0x22000, 8, VRING_DESC_F_WRITE as u16, 0);
        push_avail(&mem, 0x8000, 0);
        dev.queue_notify(SND_RX_Q as u32);

        let mut start = [0u8; 8];
        start[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_START.to_le_bytes());
        start[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &start, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while read_used_idx(&mem, 0x9000) < 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(read_used_idx(&mem, 0x9000), 1);

        let mut captured = vec![0u8; 1024];
        mem.read_slice(&mut captured, GuestAddress(0x21000)).unwrap();
        assert!(captured.iter().all(|&b| b == 0x3C));

        let mut rx_st = [0u8; 8];
        mem.read_slice(&mut rx_st, GuestAddress(0x22000)).unwrap();
        assert_eq!(u32::from_le_bytes(rx_st[0..4].try_into().unwrap()), VIRTIO_SND_S_OK);

        let mut stop_cmd = [0u8; 8];
        stop_cmd[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_STOP.to_le_bytes());
        stop_cmd[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &stop_cmd, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );
        push_avail(&mem, 0x8000, 0);
        let mut rel = [0u8; 8];
        rel[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_RELEASE.to_le_bytes());
        rel[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(send_ctl(&mut dev, &rel, 4)[0..4].try_into().unwrap()),
            VIRTIO_SND_S_OK
        );
        assert_eq!(read_used_idx(&mem, 0x9000), 2);

        drop(dev);
        producer.join().unwrap();
    }
}
