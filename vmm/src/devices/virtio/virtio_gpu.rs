// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 GPU 2D Device (`DeviceType::Gpu = 16`, VirtIO 1.2 §5.7).
//!
//! Phase 7a foundation: implements the full 2D controlq command set
//! (`GET_DISPLAY_INFO`, `RESOURCE_CREATE_2D`, `RESOURCE_UNREF`,
//! `RESOURCE_ATTACH_BACKING`, `RESOURCE_DETACH_BACKING`, `SET_SCANOUT`,
//! `TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`) with strict dimension, resource-count,
//! and scatter-gather bounds checks, plus a pluggable scanout flush sink.

use std::borrow::{Borrow, BorrowMut};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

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

pub const GPU_CONTROL_Q: usize = 0;
pub const GPU_CURSOR_Q: usize = 1;
const GPU_QUEUE_SIZE: u16 = 64;

// VirtIO GPU 2D control commands (include/uapi/linux/virtio_gpu.h)
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;

// VirtIO GPU response codes
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// Supported 32-bit pixel formats
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 68;

const CTRL_HDR_SIZE: usize = 24;
const MAX_SCANOUTS: usize = 16;
const MAX_RESOURCE_DIM: u32 = 4096;
const MAX_RESOURCES: usize = 64;
const MAX_BACKING_ENTRIES: usize = 1024;
const MAX_CTL_REQ_BYTES: usize = 64 * 1024;
const MAX_DESCS_PER_CHAIN: usize = 256;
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
    scanout_resource_id: Option<u32>,
    flush_cb: Option<ScanoutFlushCallback>,
}

/// Modern VirtIO 1.0 GPU 2D device.
pub struct VirtioGpuDevice<B: HypervisorBackend + 'static> {
    state: Arc<Mutex<SharedState<B>>>,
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

impl<B: HypervisorBackend + 'static> VirtioGpuDevice<B> {
    pub fn new(display_width: u32, display_height: u32) -> anyhow::Result<Self> {
        let w = display_width.clamp(320, MAX_RESOURCE_DIM);
        let h = display_height.clamp(240, MAX_RESOURCE_DIM);
        let queues = vec![
            Queue::new(GPU_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create gpu controlq: {e:?}"))?,
            Queue::new(GPU_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create gpu cursorq: {e:?}"))?,
        ];

        let device_features = 1u64 << VIRTIO_F_VERSION_1;

        // struct virtio_gpu_config { __le32 events_read; __le32 events_clear; __le32 num_scanouts; __le32 num_capsets; }
        let mut config_space = vec![0u8; 16];
        config_space[8..12].copy_from_slice(&1u32.to_le_bytes()); // num_scanouts = 1
        config_space[12..16].copy_from_slice(&0u32.to_le_bytes()); // num_capsets = 0 (2D)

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
            scanout_resource_id: None,
            flush_cb: None,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
        })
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
    ) -> Vec<u8> {
        if req.len() < CTRL_HDR_SIZE {
            return encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0, 0, 0).to_vec();
        }
        let cmd_type = read_u32_le(req, 0);
        let flags = read_u32_le(req, 4);
        let fence_id = read_u64_le(req, 8);
        let ctx_id = read_u32_le(req, 16);

        match cmd_type {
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
                state.resources.insert(
                    res_id,
                    GpuResource2d {
                        width,
                        height,
                        format,
                        pixels: vec![0u8; byte_len],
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
                if state.resources.remove(&res_id).is_none() {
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
                    && let Some(cb) = state.flush_cb.as_ref()
                {
                    cb(res.width, res.height, rect, &res.pixels);
                }
                encode_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, flags, fence_id, ctx_id).to_vec()
            }
            _ => encode_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, flags, fence_id, ctx_id).to_vec(),
        }
    }

    fn process_controlq(&mut self) {
        let mut guard = self.state.lock().expect("Poisoned gpu lock");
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
                Self::handle_ctrl_cmd(&mut guard, &mem, &req)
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
        let mut guard = self.state.lock().expect("Poisoned gpu lock");
        guard.resources.clear();
        guard.scanout_resource_id = None;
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
        if val as usize == GPU_CONTROL_Q {
            self.process_controlq();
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
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &req_info);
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
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &create);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_GPU_RESP_OK_NODATA);

        let mut bad_create = create.clone();
        bad_create[CTRL_HDR_SIZE..CTRL_HDR_SIZE + 4].copy_from_slice(&2u32.to_le_bytes());
        bad_create[CTRL_HDR_SIZE + 8..CTRL_HDR_SIZE + 12].copy_from_slice(&9000u32.to_le_bytes());
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &bad_create);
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
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &attach);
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
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &scanout);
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
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &xfer);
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
        let resp = VirtioGpuDevice::handle_ctrl_cmd(&mut guard, &mem, &flush);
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
}
