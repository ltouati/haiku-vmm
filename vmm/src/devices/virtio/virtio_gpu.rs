// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 GPU 2D Device (`DeviceType::Gpu = 16`, VirtIO 1.2 §5.7).
//!
//! Phase 7a foundation: implements the full 2D controlq command set
//! (`GET_DISPLAY_INFO`, `RESOURCE_CREATE_2D`, `RESOURCE_UNREF`,
//! `RESOURCE_ATTACH_BACKING`, `RESOURCE_DETACH_BACKING`, `SET_SCANOUT`,
//! `TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`) with strict dimension, resource-count,
//! and scatter-gather bounds checks, plus a pluggable scanout flush sink.

use std::borrow::{Borrow, BorrowMut};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{DescriptorChain, Queue, QueueT};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::msix::MsixConfig;
use crate::devices::virtio::virgl::{
    DynVirglBackend, PIPE_TEXTURE_2D, VIRGL_CAPSET_VIRGL, VIRGL_CAPSET_VIRGL2,
    VIRGL_RES_BIND_SAMPLER_VIEW, VirglBackend, VirglBox, VirglResourceCreateArgs,
};
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, signal_virtio_queue_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

pub const GPU_CONTROL_Q: usize = 0;
pub const GPU_CURSOR_Q: usize = 1;
const GPU_QUEUE_SIZE: u16 = 256;

// VirtIO GPU feature bits
pub const VIRTIO_GPU_F_VIRGL: u32 = 0;
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;

// VirtIO GPU 2D & 3D control commands (include/uapi/linux/virtio_gpu.h)
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
pub const VIRTIO_GPU_CMD_GET_CAPSET_INFO: u32 = 0x0108;
pub const VIRTIO_GPU_CMD_GET_CAPSET: u32 = 0x0109;

// 3D (VirGL) commands
pub const VIRTIO_GPU_CMD_CTX_CREATE: u32 = 0x0200;
pub const VIRTIO_GPU_CMD_CTX_DESTROY: u32 = 0x0201;
pub const VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
pub const VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
pub const VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
pub const VIRTIO_GPU_CMD_SUBMIT_3D: u32 = 0x0207;

// VirtIO GPU response codes
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const VIRTIO_GPU_RESP_OK_CAPSET_INFO: u32 = 0x1102;
pub const VIRTIO_GPU_RESP_OK_CAPSET: u32 = 0x1103;
pub const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// Supported 32-bit pixel formats
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 68;

const CTRL_HDR_SIZE: usize = 24;
const MAX_SCANOUTS: usize = 16;
const MAX_RESOURCE_DIM: u32 = 8192;
const MAX_RESOURCE_DEPTH: u32 = 2048;
const MAX_RESOURCE_ARRAY: u32 = 2048;
const MAX_RESOURCE_LEVELS: u32 = 16;
const MAX_RESOURCE_SAMPLES: u32 = 16;
const MAX_RESOURCES: usize = 4096;
const MAX_CONTEXTS: usize = 256;
const MAX_BACKING_ENTRIES: usize = 16_384;
const MAX_CTL_REQ_BYTES: usize = 4 * 1024 * 1024;
const MAX_DESCS_PER_CHAIN: usize = 512;
const MAX_WRITABLE_DESCS: usize = 64;

/// Dirty rectangle flushed to a scanout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Callback invoked whenever the guest executes `VIRTIO_GPU_CMD_RESOURCE_FLUSH`
/// on the currently bound scanout resource.
pub type ScanoutFlushCallback = Arc<dyn Fn(u32, u32, GpuRect, &[u8]) + Send + Sync>;

#[derive(Clone, Copy, Debug)]
struct BackingEntry {
    addr: u64,
    length: u32,
}

struct GpuResource2d {
    width: u32,
    height: u32,
    format: u32,
    pixels: Vec<u8>,
    backing: Vec<BackingEntry>,
}

struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    msix: Option<Arc<MsixConfig>>,
    injector: Option<VcpuInjector<B>>,
    irq_line: u8,
    level_trigger: bool,
    guest_mem: Option<GuestMemoryMmap>,
    display_width: u32,
    display_height: u32,
    resources: HashMap<u32, GpuResource2d>,
    contexts: HashSet<u32>,
    scanout_resource_id: Option<u32>,
    flush_cb: Option<ScanoutFlushCallback>,
    virgl_enabled: bool,
    pending_ctrl: bool,
    pending_cursor: bool,
    pending_reset: bool,
}

/// Modern VirtIO 1.0 GPU 2D/3D (VirGL) device.
pub struct VirtioGpuDevice<B: HypervisorBackend + 'static> {
    state: Arc<Mutex<SharedState<B>>>,
    cvar: Arc<Condvar>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    /// Used only in synchronous test mode (`new_with_backend`).
    inline_virgl: Mutex<Option<Box<dyn VirglBackend>>>,
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn encode_ctrl_hdr(resp_type: u32, flags: u32, fence_id: u64, ctx_id: u32) -> [u8; CTRL_HDR_SIZE] {
    let mut hdr = [0u8; CTRL_HDR_SIZE];
    hdr[0..4].copy_from_slice(&resp_type.to_le_bytes());
    hdr[4..8].copy_from_slice(&flags.to_le_bytes());
    hdr[8..16].copy_from_slice(&fence_id.to_le_bytes());
    hdr[16..20].copy_from_slice(&ctx_id.to_le_bytes());
    hdr
}

fn is_supported_format(fmt: u32) -> bool {
    matches!(
        fmt,
        VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM
            | VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM
            | VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM
            | VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM
    )
}

fn read_chain(
    chain: &mut DescriptorChain<&GuestMemoryMmap>,
    mem: &GuestMemoryMmap,
) -> (Vec<u8>, Vec<(GuestAddress, u32)>, bool) {
    let mut req = Vec::new();
    let mut writable = Vec::new();
    let mut count = 0usize;
    let mut truncated = false;
    for desc in chain {
        count += 1;
        if count > MAX_DESCS_PER_CHAIN {
            truncated = true;
            break;
        }
        if (desc.flags() & VRING_DESC_F_WRITE as u16) != 0 {
            if writable.len() >= MAX_WRITABLE_DESCS {
                truncated = true;
                break;
            }
            writable.push((desc.addr(), desc.len()));
        } else if req.len() < MAX_CTL_REQ_BYTES {
            let take = (desc.len() as usize).min(MAX_CTL_REQ_BYTES - req.len());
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

fn write_writable(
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

/// Copy `len` bytes starting at `src_offset` within a scatter-gather backing list into `dst`.
fn read_from_backing(
    mem: &GuestMemoryMmap,
    backing: &[BackingEntry],
    mut src_offset: u64,
    dst: &mut [u8],
) -> bool {
    let mut dst_off = 0usize;
    for entry in backing {
        let elen = u64::from(entry.length);
        if src_offset >= elen {
            src_offset -= elen;
            continue;
        }
        let avail = (elen - src_offset) as usize;
        let to_read = avail.min(dst.len() - dst_off);
        let Some(gpa) = entry.addr.checked_add(src_offset) else {
            return false;
        };
        if mem
            .read_slice(&mut dst[dst_off..dst_off + to_read], GuestAddress(gpa))
            .is_err()
        {
            return false;
        }
        dst_off += to_read;
        src_offset = 0;
        if dst_off == dst.len() {
            return true;
        }
    }
    dst_off == dst.len()
}

/// Translate scatter-gather guest backing entries into host `libc::iovec` pointers for virglrenderer.
fn backing_to_iovecs(mem: &GuestMemoryMmap, entries: &[BackingEntry]) -> Option<Vec<libc::iovec>> {
    let mut iovs = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.length == 0 {
            continue;
        }
        let slice = mem
            .get_slice(GuestAddress(entry.addr), entry.length as usize)
            .ok()?;
        iovs.push(libc::iovec {
            iov_base: slice.ptr_guard_mut().as_ptr() as *mut libc::c_void,
            iov_len: entry.length as usize,
        });
    }
    Some(iovs)
}

impl<B: HypervisorBackend + 'static> VirtioGpuDevice<B> {
    /// Create a 2D-only VirtIO GPU device (synchronous, no background worker).
    pub fn new(display_width: u32, display_height: u32) -> anyhow::Result<Self> {
        Self::new_internal(display_width, display_height, false, None)
    }

    /// Create a VirtIO GPU device that attempts to initialize 3D VirGL (`libvirglrenderer.so`)
    /// on a dedicated GPU worker thread (preserving EGL thread affinity), falling back cleanly
    /// to 2D-only mode if `libvirglrenderer.so` is unavailable.
    pub fn new_with_virgl(display_width: u32, display_height: u32) -> anyhow::Result<Self> {
        let mut dev = Self::new_internal(display_width, display_height, false, None)?;
        let (tx, rx) = mpsc::channel::<bool>();
        let state = Arc::clone(&dev.state);
        let cvar = Arc::clone(&dev.cvar);
        let stop = Arc::clone(&dev.stop);
        let handle = thread::Builder::new()
            .name("vmm-virtio-gpu".into())
            .spawn(move || {
                let mut virgl: Option<Box<dyn VirglBackend>> =
                    match DynVirglBackend::try_load_and_init() {
                        Ok(b) => {
                            let _ = tx.send(true);
                            Some(Box::new(b))
                        }
                        Err(e) => {
                            log::info!("VirtIO-GPU: 3D VirGL disabled ({e}), running 2D-only");
                            let _ = tx.send(false);
                            None
                        }
                    };
                Self::worker_loop(state, cvar, stop, &mut virgl);
            })
            .map_err(|e| anyhow::anyhow!("Failed to spawn VirtIO-GPU worker thread: {e}"))?;

        let virgl_ok = rx.recv().unwrap_or(false);
        if virgl_ok {
            let mut guard = dev.state.lock().expect("Poisoned gpu lock");
            guard.virgl_enabled = true;
            guard.config.device_features |= 1u64 << VIRTIO_GPU_F_VIRGL;
            guard.config.config_space[12..16].copy_from_slice(&2u32.to_le_bytes()); // num_capsets = 2
        }
        dev.worker = Some(handle);
        Ok(dev)
    }

    /// Create a VirtIO GPU device backed by an injected `VirglBackend` (used in unit tests).
    pub fn new_with_backend(
        display_width: u32,
        display_height: u32,
        backend: Box<dyn VirglBackend>,
    ) -> anyhow::Result<Self> {
        Self::new_internal(display_width, display_height, true, Some(backend))
    }

    fn new_internal(
        display_width: u32,
        display_height: u32,
        virgl_enabled: bool,
        inline_virgl: Option<Box<dyn VirglBackend>>,
    ) -> anyhow::Result<Self> {
        let w = display_width.clamp(320, MAX_RESOURCE_DIM);
        let h = display_height.clamp(240, MAX_RESOURCE_DIM);
        let queues = vec![
            Queue::new(GPU_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create gpu controlq: {e:?}"))?,
            Queue::new(GPU_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create gpu cursorq: {e:?}"))?,
        ];

        let mut device_features = 1u64 << VIRTIO_F_VERSION_1;
        if virgl_enabled {
            device_features |= 1u64 << VIRTIO_GPU_F_VIRGL;
        }

        // struct virtio_gpu_config { __le32 events_read; __le32 events_clear; __le32 num_scanouts; __le32 num_capsets; }
        let mut config_space = vec![0u8; 16];
        config_space[8..12].copy_from_slice(&1u32.to_le_bytes()); // num_scanouts = 1
        let num_capsets: u32 = if virgl_enabled { 2 } else { 0 };
        config_space[12..16].copy_from_slice(&num_capsets.to_le_bytes());

        let state = SharedState {
            config: VirtioConfig::new(device_features, queues, config_space),
            pic: None,
            msix: None,
            injector: None,
            irq_line: 0,
            level_trigger: false,
            guest_mem: None,
            display_width: w,
            display_height: h,
            resources: HashMap::new(),
            contexts: HashSet::new(),
            scanout_resource_id: None,
            flush_cb: None,
            virgl_enabled,
            pending_ctrl: false,
            pending_cursor: false,
            pending_reset: false,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            cvar: Arc::new(Condvar::new()),
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
            inline_virgl: Mutex::new(inline_virgl),
        })
    }

    pub fn is_virgl_enabled(&self) -> bool {
        self.state.lock().expect("Poisoned gpu lock").virgl_enabled
    }

    fn worker_loop(
        state: Arc<Mutex<SharedState<B>>>,
        cvar: Arc<Condvar>,
        stop: Arc<AtomicBool>,
        virgl: &mut Option<Box<dyn VirglBackend>>,
    ) {
        while !stop.load(Ordering::Acquire) {
            let (do_ctrl, do_cursor, do_reset) = {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                while !stop.load(Ordering::Acquire)
                    && !guard.pending_ctrl
                    && !guard.pending_cursor
                    && !guard.pending_reset
                {
                    guard = match cvar.wait(guard) {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                }
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let dc = guard.pending_ctrl;
                let dcur = guard.pending_cursor;
                let dr = guard.pending_reset;
                guard.pending_ctrl = false;
                guard.pending_cursor = false;
                guard.pending_reset = false;
                (dc, dcur, dr)
            };

            if do_reset {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                if let Some(v) = virgl.as_deref_mut() {
                    for &res_id in guard.resources.keys() {
                        v.resource_unref(res_id);
                    }
                    for &ctx_id in &guard.contexts {
                        v.context_destroy(ctx_id);
                    }
                }
                guard.resources.clear();
                guard.contexts.clear();
                guard.scanout_resource_id = None;
            }
            if do_ctrl {
                Self::process_controlq_with(&state, virgl);
            }
            if do_cursor {
                Self::process_cursorq_with(&state);
            }
        }
    }

    pub fn set_flush_callback(&mut self, cb: ScanoutFlushCallback) {
        self.state.lock().expect("Poisoned gpu lock").flush_cb = Some(cb);
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned gpu lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        let mut state = self.state.lock().expect("Poisoned gpu lock");
        state.injector = Some(injector);
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state.lock().expect("Poisoned gpu lock").level_trigger = enabled;
    }

    pub fn set_msix(&mut self, msix: Arc<MsixConfig>) {
        self.state.lock().expect("Poisoned gpu lock").msix = Some(msix);
    }

    fn handle_ctrl_cmd(
        state: &mut SharedState<B>,
        mem: &GuestMemoryMmap,
        req: &[u8],
        mut virgl: Option<&mut (dyn VirglBackend + 'static)>,
    ) -> Vec<u8> {
        if req.len() < CTRL_HDR_SIZE {
            return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0, 0, 0).to_vec();
        }
        let cmd_type = read_u32_le(req, 0);
        let flags = read_u32_le(req, 4);
        let fence_id = read_u64_le(req, 8);
        let ctx_id = read_u32_le(req, 16);

        let resp = match cmd_type {
            VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                // Header (24B) + 16 * virtio_gpu_display_one (24B each) = 408B
                let mut resp = vec![0u8; CTRL_HDR_SIZE + MAX_SCANOUTS * 24];
                resp[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
                    VIRTIO_GPU_RESP_OK_DISPLAY_INFO,
                    flags,
                    fence_id,
                    ctx_id,
                ));
                // Scanout 0: { r: { x=0, y=0, width, height }, enabled=1, flags=0 }
                let s0 = CTRL_HDR_SIZE;
                resp[s0 + 8..s0 + 12].copy_from_slice(&state.display_width.to_le_bytes());
                resp[s0 + 12..s0 + 16].copy_from_slice(&state.display_height.to_le_bytes());
                resp[s0 + 16..s0 + 20].copy_from_slice(&1u32.to_le_bytes()); // enabled
                resp
            }
            VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                if req.len() < CTRL_HDR_SIZE + 16 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let res_id = read_u32_le(req, CTRL_HDR_SIZE);
                let format = read_u32_le(req, CTRL_HDR_SIZE + 4);
                let width = read_u32_le(req, CTRL_HDR_SIZE + 8);
                let height = read_u32_le(req, CTRL_HDR_SIZE + 12);
                if res_id == 0
                    || state.resources.contains_key(&res_id)
                    || !is_supported_format(format)
                    || width == 0
                    || height == 0
                    || width > MAX_RESOURCE_DIM
                    || height > MAX_RESOURCE_DIM
                {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                if state.resources.len() >= MAX_RESOURCES {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(byte_len) = (width as usize)
                    .checked_mul(height as usize)
                    .and_then(|px| px.checked_mul(4))
                else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                if let Some(v) = virgl.as_deref_mut() {
                    let args = VirglResourceCreateArgs {
                        handle: res_id,
                        target: PIPE_TEXTURE_2D,
                        format,
                        bind: VIRGL_RES_BIND_SAMPLER_VIEW,
                        width,
                        height,
                        depth: 1,
                        array_size: 1,
                        last_level: 0,
                        nr_samples: 0,
                        flags: 0,
                    };
                    if v.resource_create(args).is_err() {
                        return encode_ctrl_hdr(
                            VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                            flags,
                            fence_id,
                            ctx_id,
                        )
                        .to_vec();
                    }
                }
                state.resources.insert(
                    res_id,
                    GpuResource2d {
                        width,
                        height,
                        format,
                        pixels: if virgl.is_some() {
                            Vec::new()
                        } else {
                            vec![0u8; byte_len]
                        },
                        backing: Vec::new(),
                    },
                );
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_RESOURCE_UNREF => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let res_id = read_u32_le(req, CTRL_HDR_SIZE);
                if let Some(v) = virgl.as_deref_mut() {
                    v.resource_unref(res_id);
                    state.resources.remove(&res_id);
                } else if state.resources.remove(&res_id).is_none() {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                if state.scanout_resource_id == Some(res_id) {
                    state.scanout_resource_id = None;
                }
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let res_id = read_u32_le(req, CTRL_HDR_SIZE);
                let nr_entries = read_u32_le(req, CTRL_HDR_SIZE + 4) as usize;
                let needed = CTRL_HDR_SIZE + 8 + nr_entries.saturating_mul(16);
                if nr_entries > MAX_BACKING_ENTRIES || req.len() < needed {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(res) = state.resources.get_mut(&res_id) else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                let mut entries = Vec::with_capacity(nr_entries);
                for i in 0..nr_entries {
                    let base = CTRL_HDR_SIZE + 8 + i * 16;
                    let addr = read_u64_le(req, base);
                    let length = read_u32_le(req, base + 8);
                    entries.push(BackingEntry { addr, length });
                }
                if let Some(v) = virgl.as_deref_mut() {
                    if !res.backing.is_empty() {
                        v.resource_detach_iov(res_id);
                    }
                    let Some(iovs) = backing_to_iovecs(mem, &entries) else {
                        return encode_ctrl_hdr(
                            VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                            flags,
                            fence_id,
                            ctx_id,
                        )
                        .to_vec();
                    };
                    if v.resource_attach_iov(res_id, &iovs).is_err() {
                        return encode_ctrl_hdr(
                            VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                            flags,
                            fence_id,
                            ctx_id,
                        )
                        .to_vec();
                    }
                }
                res.backing = entries;
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let res_id = read_u32_le(req, CTRL_HDR_SIZE);
                if let Some(v) = virgl.as_deref_mut() {
                    v.resource_detach_iov(res_id);
                }
                let Some(res) = state.resources.get_mut(&res_id) else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                res.backing.clear();
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_SET_SCANOUT => {
                if req.len() < CTRL_HDR_SIZE + 24 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let scanout_id = read_u32_le(req, CTRL_HDR_SIZE + 16);
                let res_id = read_u32_le(req, CTRL_HDR_SIZE + 20);
                if scanout_id != 0 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                if res_id == 0 {
                    state.scanout_resource_id = None;
                    return encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id)
                        .to_vec();
                }
                if !state.resources.contains_key(&res_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                state.scanout_resource_id = Some(res_id);
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                if req.len() < CTRL_HDR_SIZE + 32 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let rx = read_u32_le(req, CTRL_HDR_SIZE);
                let ry = read_u32_le(req, CTRL_HDR_SIZE + 4);
                let rw = read_u32_le(req, CTRL_HDR_SIZE + 8);
                let rh = read_u32_le(req, CTRL_HDR_SIZE + 12);
                let offset = read_u64_le(req, CTRL_HDR_SIZE + 16);
                let res_id = read_u32_le(req, CTRL_HDR_SIZE + 24);
                let Some(res) = state.resources.get_mut(&res_id) else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                let _ = res.format;
                if rx.saturating_add(rw) > res.width || ry.saturating_add(rh) > res.height {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                if let Some(v) = virgl.as_deref_mut() {
                    let bx = VirglBox {
                        x: rx,
                        y: ry,
                        z: 0,
                        w: rw,
                        h: rh,
                        d: 1,
                    };
                    if v.transfer_write_iov(res_id, 0, 0, 0, 0, bx, offset).is_err() {
                        return encode_ctrl_hdr(
                            VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                            flags,
                            fence_id,
                            ctx_id,
                        )
                        .to_vec();
                    }
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
                } else {
                    let stride = (res.width as usize) * 4;
                    let row_bytes = (rw as usize) * 4;
                    for row in 0..(rh as usize) {
                        let dst_off = ((ry as usize) + row) * stride + (rx as usize) * 4;
                        let src_off = offset.saturating_add((row as u64) * (stride as u64));
                        if !read_from_backing(
                            mem,
                            &res.backing,
                            src_off,
                            &mut res.pixels[dst_off..dst_off + row_bytes],
                        ) {
                            return encode_ctrl_hdr(
                                VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                                flags,
                                fence_id,
                                ctx_id,
                            )
                            .to_vec();
                        }
                    }
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
                }
            }
            VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                if req.len() < CTRL_HDR_SIZE + 24 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let rect = GpuRect {
                    x: read_u32_le(req, CTRL_HDR_SIZE),
                    y: read_u32_le(req, CTRL_HDR_SIZE + 4),
                    width: read_u32_le(req, CTRL_HDR_SIZE + 8),
                    height: read_u32_le(req, CTRL_HDR_SIZE + 12),
                };
                let res_id = read_u32_le(req, CTRL_HDR_SIZE + 16);
                let Some(res) = state.resources.get(&res_id) else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                if state.scanout_resource_id == Some(res_id)
                    && !res.pixels.is_empty()
                    && let Some(cb) = state.flush_cb.as_ref()
                {
                    cb(res.width, res.height, rect, &res.pixels);
                }
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_GET_CAPSET_INFO => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_UNSPEC,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                let idx = read_u32_le(req, CTRL_HDR_SIZE);
                let capset_id = match idx {
                    0 => VIRGL_CAPSET_VIRGL,
                    1 => VIRGL_CAPSET_VIRGL2,
                    _ => {
                        return encode_ctrl_hdr(
                            VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                            flags,
                            fence_id,
                            ctx_id,
                        )
                        .to_vec();
                    }
                };
                let (max_ver, max_size) = v.get_capset_info(capset_id);
                let mut resp = vec![0u8; CTRL_HDR_SIZE + 16];
                resp[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
                    VIRTIO_GPU_RESP_OK_CAPSET_INFO,
                    flags,
                    fence_id,
                    ctx_id,
                ));
                resp[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&capset_id.to_le_bytes());
                resp[CTRL_HDR_SIZE + 4..CTRL_HDR_SIZE + 8].copy_from_slice(&max_ver.to_le_bytes());
                resp[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 12]
                    .copy_from_slice(&max_size.to_le_bytes());
                resp
            }
            VIRTIO_GPU_CMD_GET_CAPSET => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_UNSPEC,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                let capset_id = read_u32_le(req, CTRL_HDR_SIZE);
                let capset_ver = read_u32_le(req, CTRL_HDR_SIZE + 4);
                let (_, max_size) = v.get_capset_info(capset_id);
                let cap_len = (max_size as usize).min(64 * 1024);
                let mut resp = vec![0u8; CTRL_HDR_SIZE + cap_len];
                resp[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
                    VIRTIO_GPU_RESP_OK_CAPSET,
                    flags,
                    fence_id,
                    ctx_id,
                ));
                if cap_len > 0 {
                    v.fill_caps(capset_id, capset_ver, &mut resp[CTRL_HDR_SIZE..]);
                }
                resp
            }
            VIRTIO_GPU_CMD_CTX_CREATE => {
                if req.len() < CTRL_HDR_SIZE + 72 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id)
                        .to_vec();
                };
                if ctx_id == 0 || state.contexts.contains(&ctx_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                if state.contexts.len() >= MAX_CONTEXTS {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let nlen = (read_u32_le(req, CTRL_HDR_SIZE) as usize).min(64);
                let name = &req[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 8 + nlen];
                if v.context_create(ctx_id, name).is_err() {
                    encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec()
                } else {
                    state.contexts.insert(ctx_id);
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
                }
            }
            VIRTIO_GPU_CMD_CTX_DESTROY => {
                if let Some(v) = virgl.as_deref_mut() {
                    if !state.contexts.remove(&ctx_id) {
                        return encode_ctrl_hdr(
                            VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID,
                            flags,
                            fence_id,
                            ctx_id,
                        )
                        .to_vec();
                    }
                    v.context_destroy(ctx_id);
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
                } else {
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id).to_vec()
                }
            }
            VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id)
                        .to_vec();
                };
                if !state.contexts.contains(&ctx_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let res_id = read_u32_le(req, CTRL_HDR_SIZE);
                if !state.resources.contains_key(&res_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                v.ctx_attach_resource(ctx_id, res_id);
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id)
                        .to_vec();
                };
                if !state.contexts.contains(&ctx_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let res_id = read_u32_le(req, CTRL_HDR_SIZE);
                if !state.resources.contains_key(&res_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                v.ctx_detach_resource(ctx_id, res_id);
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_RESOURCE_CREATE_3D => {
                if req.len() < CTRL_HDR_SIZE + 48 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id)
                        .to_vec();
                };
                let res_id = read_u32_le(req, CTRL_HDR_SIZE);
                if res_id == 0 || state.resources.contains_key(&res_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                if state.resources.len() >= MAX_RESOURCES {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let args = VirglResourceCreateArgs {
                    handle: res_id,
                    target: read_u32_le(req, CTRL_HDR_SIZE + 4),
                    format: read_u32_le(req, CTRL_HDR_SIZE + 8),
                    bind: read_u32_le(req, CTRL_HDR_SIZE + 12),
                    width: read_u32_le(req, CTRL_HDR_SIZE + 16),
                    height: read_u32_le(req, CTRL_HDR_SIZE + 20),
                    depth: read_u32_le(req, CTRL_HDR_SIZE + 24),
                    array_size: read_u32_le(req, CTRL_HDR_SIZE + 28),
                    last_level: read_u32_le(req, CTRL_HDR_SIZE + 32),
                    nr_samples: read_u32_le(req, CTRL_HDR_SIZE + 36),
                    flags: read_u32_le(req, CTRL_HDR_SIZE + 40),
                };
                // Target 0 (PIPE_BUFFER) uses width as byte length (up to 256 MiB); textures are capped at MAX_RESOURCE_DIM.
                let valid_dims = if args.target == 0 {
                    args.width > 0
                        && args.width <= 256 * 1024 * 1024
                        && args.height <= 1
                        && args.depth <= 1
                } else {
                    args.width > 0
                        && args.height > 0
                        && args.width <= MAX_RESOURCE_DIM
                        && args.height <= MAX_RESOURCE_DIM
                        && args.depth <= MAX_RESOURCE_DEPTH
                };
                if !valid_dims
                    || args.array_size > MAX_RESOURCE_ARRAY
                    || args.last_level > MAX_RESOURCE_LEVELS
                    || args.nr_samples > MAX_RESOURCE_SAMPLES
                {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                if v.resource_create(args).is_err() {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                state.resources.insert(
                    res_id,
                    GpuResource2d {
                        width: args.width,
                        height: args.height,
                        format: args.format,
                        pixels: Vec::new(),
                        backing: Vec::new(),
                    },
                );
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D | VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D => {
                if req.len() < CTRL_HDR_SIZE + 48 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id)
                        .to_vec();
                };
                let bx = VirglBox {
                    x: read_u32_le(req, CTRL_HDR_SIZE),
                    y: read_u32_le(req, CTRL_HDR_SIZE + 4),
                    z: read_u32_le(req, CTRL_HDR_SIZE + 8),
                    w: read_u32_le(req, CTRL_HDR_SIZE + 12),
                    h: read_u32_le(req, CTRL_HDR_SIZE + 16),
                    d: read_u32_le(req, CTRL_HDR_SIZE + 20),
                };
                let offset = read_u64_le(req, CTRL_HDR_SIZE + 24);
                let res_id = read_u32_le(req, CTRL_HDR_SIZE + 32);
                if !state.resources.contains_key(&res_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let level = read_u32_le(req, CTRL_HDR_SIZE + 36);
                let stride = read_u32_le(req, CTRL_HDR_SIZE + 40);
                let layer_stride = read_u32_le(req, CTRL_HDR_SIZE + 44);
                let rc = if cmd_type == VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D {
                    v.transfer_write_iov(res_id, ctx_id, level, stride, layer_stride, bx, offset)
                } else {
                    v.transfer_read_iov(res_id, ctx_id, level, stride, layer_stride, bx, offset)
                };
                if rc.is_err() {
                    encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec()
                } else {
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
                }
            }
            VIRTIO_GPU_CMD_SUBMIT_3D => {
                if req.len() < CTRL_HDR_SIZE + 8 {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let Some(v) = virgl.as_deref_mut() else {
                    return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id)
                        .to_vec();
                };
                if !state.contexts.contains(&ctx_id) {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let size = read_u32_le(req, CTRL_HDR_SIZE) as usize;
                let payload_off = CTRL_HDR_SIZE + 8;
                let Some(payload_end) = payload_off.checked_add(size) else {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                };
                if !size.is_multiple_of(4) || req.len() < payload_end {
                    return encode_ctrl_hdr(
                        VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER,
                        flags,
                        fence_id,
                        ctx_id,
                    )
                    .to_vec();
                }
                let mut words = Vec::with_capacity(size / 4);
                for chunk in req[payload_off..payload_end].as_chunks::<4>().0 {
                    words.push(u32::from_le_bytes(*chunk));
                }
                if v.submit_cmd(ctx_id, &mut words).is_err() {
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id).to_vec()
                } else {
                    encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
                }
            }
            _ => encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id).to_vec(),
        };

        if (flags & VIRTIO_GPU_FLAG_FENCE) != 0
            && let Some(v) = virgl
        {
            let _ = v.create_fence(fence_id as u32, ctx_id);
            v.poll();
        }
        resp
    }

    fn process_controlq_with(
        state: &Arc<Mutex<SharedState<B>>>,
        virgl: &mut Option<Box<dyn VirglBackend>>,
    ) {
        let mut guard = state.lock().expect("Poisoned gpu lock");
        let Some(mem) = guard.guest_mem.clone() else {
            return;
        };
        let budget = guard
            .config
            .queues
            .get(GPU_CONTROL_Q)
            .map(|q| usize::from(q.size()).max(1))
            .unwrap_or(0);
        let mut completed = false;
        for _ in 0..budget {
            let Some((head, req, writable, truncated)) =
                guard.config.queues.get_mut(GPU_CONTROL_Q).and_then(|q| {
                    let mut chain = q.pop_descriptor_chain(&mem)?;
                    let head = chain.head_index();
                    let (req, writable, truncated) = read_chain(&mut chain, &mem);
                    Some((head, req, writable, truncated))
                })
            else {
                break;
            };
            let resp = if truncated {
                encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0, 0, 0).to_vec()
            } else {
                Self::handle_ctrl_cmd(&mut guard, &mem, &req, virgl.as_deref_mut())
            };
            let written = write_writable(&mem, &writable, &resp);
            if let Some(q) = guard.config.queues.get_mut(GPU_CONTROL_Q) {
                let _ = q.add_used(&mem, head, written);
            }
            completed = true;
        }
        if completed {
            let pic = guard.pic.clone();
            let msix = guard.msix.clone();
            let irq_line = guard.irq_line;
            let use_level = guard.level_trigger;
            signal_virtio_queue_interrupt(
                &mut guard.config,
                msix.as_ref(),
                GPU_CONTROL_Q,
                pic.as_ref(),
                irq_line,
                use_level,
            );
            if let Some(inj) = guard.injector.as_ref() {
                let _ = inj.kick();
            }
        }
    }

    fn process_cursorq_with(state: &Arc<Mutex<SharedState<B>>>) {
        let mut guard = state.lock().expect("Poisoned gpu lock");
        let Some(mem) = guard.guest_mem.clone() else {
            return;
        };
        let budget = guard
            .config
            .queues
            .get(GPU_CURSOR_Q)
            .map(|q| usize::from(q.size()).max(1))
            .unwrap_or(0);
        let mut completed = false;
        for _ in 0..budget {
            let Some(head) = guard.config.queues.get_mut(GPU_CURSOR_Q).and_then(|q| {
                let chain = q.pop_descriptor_chain(&mem)?;
                Some(chain.head_index())
            }) else {
                break;
            };
            if let Some(q) = guard.config.queues.get_mut(GPU_CURSOR_Q) {
                let _ = q.add_used(&mem, head, 0);
            }
            completed = true;
        }
        if completed {
            let pic = guard.pic.clone();
            let msix = guard.msix.clone();
            let irq_line = guard.irq_line;
            let use_level = guard.level_trigger;
            signal_virtio_queue_interrupt(
                &mut guard.config,
                msix.as_ref(),
                GPU_CURSOR_Q,
                pic.as_ref(),
                irq_line,
                use_level,
            );
            if let Some(inj) = guard.injector.as_ref() {
                let _ = inj.kick();
            }
        }
    }
}

impl<B: HypervisorBackend + 'static> Drop for VirtioGpuDevice<B> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.cvar.notify_all();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl<B: HypervisorBackend + 'static> VirtioDeviceType for VirtioGpuDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Gpu as u32
    }
}

impl<B: HypervisorBackend + 'static> VirtioConfigAccess for VirtioGpuDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned gpu lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend + 'static> VirtioDeviceActions for VirtioGpuDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO-GPU 2D activated (Modern PCI 1.0)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        if self.worker.is_some() {
            let mut guard = self.state.lock().expect("Poisoned gpu lock");
            guard.pending_reset = true;
            self.cvar.notify_one();
        } else {
            let mut guard = self.state.lock().expect("Poisoned gpu lock");
            let mut iv = self.inline_virgl.lock().expect("Poisoned inline virgl lock");
            if let Some(v) = iv.as_deref_mut() {
                for &res_id in guard.resources.keys() {
                    v.resource_unref(res_id);
                }
                for &ctx_id in &guard.contexts {
                    v.context_destroy(ctx_id);
                }
            }
            guard.resources.clear();
            guard.contexts.clear();
            guard.scanout_resource_id = None;
        }
        Ok(())
    }
}

impl<B: HypervisorBackend + 'static> Borrow<VirtioConfig<Queue>> for VirtioGpuDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend + 'static> BorrowMut<VirtioConfig<Queue>> for VirtioGpuDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend + 'static> VirtioMmioDevice for VirtioGpuDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        if self.worker.is_some() {
            let mut guard = self.state.lock().expect("Poisoned gpu lock");
            if val as usize == GPU_CONTROL_Q {
                guard.pending_ctrl = true;
            } else if val as usize == GPU_CURSOR_Q {
                guard.pending_cursor = true;
            }
            self.cvar.notify_one();
        } else if val as usize == GPU_CONTROL_Q {
            let mut iv = self.inline_virgl.lock().expect("Poisoned inline virgl lock");
            Self::process_controlq_with(&self.state, &mut iv);
        } else if val as usize == GPU_CURSOR_Q {
            Self::process_cursorq_with(&self.state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;

    #[test]
    fn test_virtio_gpu_2d_display_info_create_transfer_and_flush() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        let mut dev = VirtioGpuDevice::<MockBackend>::new(1280, 720).unwrap();
        dev.set_memory(mem.clone());

        let flushed = Arc::new(Mutex::new(Vec::<(u32, u32, GpuRect, Vec<u8>)>::new()));
        let flushed_c = Arc::clone(&flushed);
        dev.set_flush_callback(Arc::new(move |w, h, rect, pixels| {
            flushed_c.lock().unwrap().push((w, h, rect, pixels.to_vec()));
        }));

        let mut guard = dev.state.lock().unwrap();

        // 1. GET_DISPLAY_INFO
        let req_info = encode_ctrl_hdr(VIRTIO_GPU_CMD_GET_DISPLAY_INFO, 0, 1, 0);
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req_info, None);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_DISPLAY_INFO);
        assert_eq!(read_u32_le(&resp, CTRL_HDR_SIZE + 8), 1280);
        assert_eq!(read_u32_le(&resp, CTRL_HDR_SIZE + 12), 720);
        assert_eq!(read_u32_le(&resp, CTRL_HDR_SIZE + 16), 1);

        // 2. RESOURCE_CREATE_2D (4x4 BGRA) + reject oversized (9000x9000)
        let mut create = vec![0u8; CTRL_HDR_SIZE + 16];
        create[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
            0,
            2,
            0,
        ));
        create[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&1u32.to_le_bytes());
        create[CTRL_HDR_SIZE + 4..CTRL_HDR_SIZE + 8]
            .copy_from_slice(&VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM.to_le_bytes());
        create[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 12].copy_from_slice(&4u32.to_le_bytes());
        create[CTRL_HDR_SIZE + 12..CTRL_HDR_SIZE + 16].copy_from_slice(&4u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &create, None);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        let mut bad_create = create.clone();
        bad_create[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&2u32.to_le_bytes());
        bad_create[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 12].copy_from_slice(&9000u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &bad_create, None);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER);

        // 3. ATTACH_BACKING (64 bytes at guest GPA 0x10000 filled with 0xAB)
        let fb_gpa = 0x10000u64;
        mem.write_slice(&[0xABu8; 64], GuestAddress(fb_gpa))
            .unwrap();
        let mut attach = vec![0u8; CTRL_HDR_SIZE + 8 + 16];
        attach[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
            0,
            3,
            0,
        ));
        attach[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&1u32.to_le_bytes());
        attach[CTRL_HDR_SIZE + 4..CTRL_HDR_SIZE + 8].copy_from_slice(&1u32.to_le_bytes());
        attach[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 16].copy_from_slice(&fb_gpa.to_le_bytes());
        attach[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20].copy_from_slice(&64u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &attach, None);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 4. SET_SCANOUT (scanout 0 -> resource 1)
        let mut scanout = vec![0u8; CTRL_HDR_SIZE + 24];
        scanout[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_SET_SCANOUT,
            0,
            4,
            0,
        ));
        scanout[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20].copy_from_slice(&0u32.to_le_bytes());
        scanout[CTRL_HDR_SIZE + 20..CTRL_HDR_SIZE + 24].copy_from_slice(&1u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &scanout, None);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 5. TRANSFER_TO_HOST_2D (full 4x4 rect)
        let mut xfer = vec![0u8; CTRL_HDR_SIZE + 32];
        xfer[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
            0,
            5,
            0,
        ));
        xfer[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 12].copy_from_slice(&4u32.to_le_bytes());
        xfer[CTRL_HDR_SIZE + 12..CTRL_HDR_SIZE + 16].copy_from_slice(&4u32.to_le_bytes());
        xfer[CTRL_HDR_SIZE + 24..CTRL_HDR_SIZE + 28].copy_from_slice(&1u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &xfer, None);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 6. RESOURCE_FLUSH -> triggers flush callback with exact transferred pixels
        let mut flush = vec![0u8; CTRL_HDR_SIZE + 24];
        flush[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_RESOURCE_FLUSH,
            0,
            6,
            0,
        ));
        flush[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 12].copy_from_slice(&4u32.to_le_bytes());
        flush[CTRL_HDR_SIZE + 12..CTRL_HDR_SIZE + 16].copy_from_slice(&4u32.to_le_bytes());
        flush[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20].copy_from_slice(&1u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &flush, None);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        let f = flushed.lock().unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].0, 4);
        assert_eq!(f[0].1, 4);
        assert_eq!(
            f[0].2,
            GpuRect {
                x: 0,
                y: 0,
                width: 4,
                height: 4
            }
        );
        assert!(f[0].3.iter().all(|&b| b == 0xAB));
    }

    #[derive(Default)]
    struct MockVirgl {
        ops: Vec<String>,
    }

    impl VirglBackend for MockVirgl {
        fn get_capset_info(&mut self, capset_id: u32) -> (u32, u32) {
            self.ops.push(format!("capinfo:{capset_id}"));
            (2, 16)
        }
        fn fill_caps(&mut self, capset_id: u32, version: u32, out: &mut [u8]) {
            self.ops.push(format!("fillcaps:{capset_id}:{version}"));
            out.fill(0x42);
        }
        fn resource_create(&mut self, args: VirglResourceCreateArgs) -> Result<(), i32> {
            self.ops
                .push(format!("res_create:{}:{}x{}", args.handle, args.width, args.height));
            Ok(())
        }
        fn resource_unref(&mut self, res_id: u32) {
            self.ops.push(format!("res_unref:{res_id}"));
        }
        fn resource_attach_iov(&mut self, res_id: u32, iovs: &[libc::iovec]) -> Result<(), i32> {
            self.ops.push(format!("attach_iov:{res_id}:{}", iovs.len()));
            Ok(())
        }
        fn resource_detach_iov(&mut self, res_id: u32) {
            self.ops.push(format!("detach_iov:{res_id}"));
        }
        fn context_create(&mut self, ctx_id: u32, name: &[u8]) -> Result<(), i32> {
            self.ops.push(format!(
                "ctx_create:{ctx_id}:{}",
                String::from_utf8_lossy(name)
            ));
            Ok(())
        }
        fn context_destroy(&mut self, ctx_id: u32) {
            self.ops.push(format!("ctx_destroy:{ctx_id}"));
        }
        fn ctx_attach_resource(&mut self, ctx_id: u32, res_id: u32) {
            self.ops.push(format!("ctx_attach:{ctx_id}:{res_id}"));
        }
        fn ctx_detach_resource(&mut self, ctx_id: u32, res_id: u32) {
            self.ops.push(format!("ctx_detach:{ctx_id}:{res_id}"));
        }
        fn transfer_write_iov(
            &mut self,
            res_id: u32,
            ctx_id: u32,
            _level: u32,
            _stride: u32,
            _layer_stride: u32,
            _bx: VirglBox,
            _offset: u64,
        ) -> Result<(), i32> {
            self.ops.push(format!("xfer_write:{ctx_id}:{res_id}"));
            Ok(())
        }
        fn transfer_read_iov(
            &mut self,
            res_id: u32,
            ctx_id: u32,
            _level: u32,
            _stride: u32,
            _layer_stride: u32,
            _bx: VirglBox,
            _offset: u64,
        ) -> Result<(), i32> {
            self.ops.push(format!("xfer_read:{ctx_id}:{res_id}"));
            Ok(())
        }
        fn submit_cmd(&mut self, ctx_id: u32, cmd: &mut [u32]) -> Result<(), i32> {
            self.ops.push(format!("submit:{ctx_id}:{}", cmd.len()));
            Ok(())
        }
        fn create_fence(&mut self, fence_id: u32, ctx_id: u32) -> Result<(), i32> {
            self.ops.push(format!("fence:{ctx_id}:{fence_id}"));
            Ok(())
        }
        fn poll(&mut self) {
            self.ops.push("poll".into());
        }
    }

    #[test]
    fn test_virtio_gpu_3d_virgl_commands_and_fencing() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        let mut dev =
            VirtioGpuDevice::<MockBackend>::new_with_backend(1280, 720, Box::new(MockVirgl::default()))
                .unwrap();
        assert!(dev.is_virgl_enabled());
        dev.set_memory(mem.clone());

        let mut virgl = MockVirgl::default();
        let mut guard = dev.state.lock().unwrap();

        // 1. GET_CAPSET_INFO (index 1 -> VIRGL2)
        let mut req = vec![0u8; CTRL_HDR_SIZE + 8];
        req[..CTRL_HDR_SIZE]
            .copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_GET_CAPSET_INFO, 0, 0, 0));
        req[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&1u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_CAPSET_INFO);
        assert_eq!(read_u32_le(&resp, CTRL_HDR_SIZE), VIRGL_CAPSET_VIRGL2);
        assert_eq!(read_u32_le(&resp, CTRL_HDR_SIZE + 4), 2);
        assert_eq!(read_u32_le(&resp, CTRL_HDR_SIZE + 8), 16);

        // 2. GET_CAPSET
        let mut req = vec![0u8; CTRL_HDR_SIZE + 8];
        req[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_GET_CAPSET, 0, 0, 0));
        req[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&VIRGL_CAPSET_VIRGL2.to_le_bytes());
        req[CTRL_HDR_SIZE + 4..CTRL_HDR_SIZE + 8].copy_from_slice(&2u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_CAPSET);
        assert_eq!(&resp[CTRL_HDR_SIZE..], &[0x42u8; 16]);

        // 3. CTX_CREATE (ctx 7, "glxgears")
        let mut req = vec![0u8; CTRL_HDR_SIZE + 72];
        req[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_CTX_CREATE, 0, 0, 7));
        req[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&8u32.to_le_bytes());
        req[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 16].copy_from_slice(b"glxgears");
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 4. RESOURCE_CREATE_3D (res 10, PIPE_TEXTURE_2D 64x64)
        let mut req = vec![0u8; CTRL_HDR_SIZE + 48];
        req[..CTRL_HDR_SIZE]
            .copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_RESOURCE_CREATE_3D, 0, 0, 7));
        req[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&10u32.to_le_bytes());
        req[CTRL_HDR_SIZE + 4..CTRL_HDR_SIZE + 8].copy_from_slice(&2u32.to_le_bytes());
        req[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20].copy_from_slice(&64u32.to_le_bytes());
        req[CTRL_HDR_SIZE + 20..CTRL_HDR_SIZE + 24].copy_from_slice(&64u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 5. ATTACH_BACKING + CTX_ATTACH_RESOURCE
        let mut attach = vec![0u8; CTRL_HDR_SIZE + 8 + 16];
        attach[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
            0,
            0,
            7,
        ));
        attach[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&10u32.to_le_bytes());
        attach[CTRL_HDR_SIZE + 4..CTRL_HDR_SIZE + 8].copy_from_slice(&1u32.to_le_bytes());
        attach[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        attach[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20].copy_from_slice(&4096u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &attach, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        let mut ctx_att = vec![0u8; CTRL_HDR_SIZE + 8];
        ctx_att[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE,
            0,
            0,
            7,
        ));
        ctx_att[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&10u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &ctx_att, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        // 6. SUBMIT_3D (2 dwords) with VIRTIO_GPU_FLAG_FENCE (fence_id = 99)
        let mut submit = vec![0u8; CTRL_HDR_SIZE + 8 + 8];
        submit[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_SUBMIT_3D,
            VIRTIO_GPU_FLAG_FENCE,
            99,
            7,
        ));
        submit[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&8u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &submit, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
        assert_eq!(read_u64_le(&resp, 8), 99);

        assert!(virgl.ops.contains(&"ctx_create:7:glxgears".to_string()));
        assert!(virgl.ops.contains(&"res_create:10:64x64".to_string()));
        assert!(virgl.ops.contains(&"attach_iov:10:1".to_string()));
        assert!(virgl.ops.contains(&"ctx_attach:7:10".to_string()));
        assert!(virgl.ops.contains(&"submit:7:2".to_string()));
        assert!(virgl.ops.contains(&"fence:7:99".to_string()));
        assert!(virgl.ops.contains(&"poll".to_string()));
    }

    #[test]
    fn test_virtio_gpu_3d_security_validation() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        let mut dev = VirtioGpuDevice::<MockBackend>::new_with_backend(
            1280,
            720,
            Box::new(MockVirgl::default()),
        )
        .unwrap();
        dev.set_memory(mem.clone());

        let mut virgl = MockVirgl::default();
        let mut guard = dev.state.lock().unwrap();

        // 1. CTX_CREATE rejects ctx_id == 0
        let mut req = vec![0u8; CTRL_HDR_SIZE + 72];
        req[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_CTX_CREATE, 0, 0, 0));
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID);

        // 2. CTX_CREATE succeeds once for ctx_id == 5, then rejects duplicate
        req[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_CTX_CREATE, 0, 0, 5));
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID);

        // 3. RESOURCE_CREATE_3D rejects oversized texture width (target == 2 = PIPE_TEXTURE_2D)
        let mut bad_res = vec![0u8; CTRL_HDR_SIZE + 48];
        bad_res[..CTRL_HDR_SIZE]
            .copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_RESOURCE_CREATE_3D, 0, 0, 5));
        bad_res[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&20u32.to_le_bytes()); // res_id
        bad_res[CTRL_HDR_SIZE + 4..CTRL_HDR_SIZE + 8].copy_from_slice(&2u32.to_le_bytes()); // target = 2D
        bad_res[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20]
            .copy_from_slice(&(MAX_RESOURCE_DIM + 1).to_le_bytes());
        bad_res[CTRL_HDR_SIZE + 20..CTRL_HDR_SIZE + 24].copy_from_slice(&64u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &bad_res, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER);

        // 4. RESOURCE_CREATE_3D rejects excessive depth
        bad_res[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20].copy_from_slice(&64u32.to_le_bytes());
        bad_res[CTRL_HDR_SIZE + 24..CTRL_HDR_SIZE + 28]
            .copy_from_slice(&(MAX_RESOURCE_DEPTH + 1).to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &bad_res, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER);

        // 5. CTX_ATTACH_RESOURCE and TRANSFER_TO_HOST_3D reject unknown res_id
        let mut ctx_att = vec![0u8; CTRL_HDR_SIZE + 8];
        ctx_att[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE,
            0,
            0,
            5,
        ));
        ctx_att[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&999u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &ctx_att, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID);

        let mut xfer = vec![0u8; CTRL_HDR_SIZE + 48];
        xfer[..CTRL_HDR_SIZE].copy_from_slice(&encode_ctrl_hdr(
            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D,
            0,
            0,
            5,
        ));
        xfer[CTRL_HDR_SIZE + 32..CTRL_HDR_SIZE + 36].copy_from_slice(&999u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &xfer, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID);

        // 6. SUBMIT_3D and CTX_ATTACH_RESOURCE reject unknown ctx_id
        let mut bad_submit = vec![0u8; CTRL_HDR_SIZE + 8];
        bad_submit[..CTRL_HDR_SIZE]
            .copy_from_slice(&encode_ctrl_hdr(VIRTIO_GPU_CMD_SUBMIT_3D, 0, 0, 99));
        let resp =
            VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &bad_submit, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID);

        // 7. RESOURCE_CREATE_3D rejects zero width
        bad_res[CTRL_HDR_SIZE + 16..CTRL_HDR_SIZE + 20].copy_from_slice(&0u32.to_le_bytes());
        bad_res[CTRL_HDR_SIZE + 24..CTRL_HDR_SIZE + 28].copy_from_slice(&1u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &bad_res, Some(&mut virgl));
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER);
    }
}
