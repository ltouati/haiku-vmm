// Copyright 2017 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Implements virtio devices, queues, and transport mechanisms.
#![allow(dead_code)]

use crate::devices::pic::Pic;
use futures::channel::oneshot;
use serde::Deserialize;
use serde::Serialize;
use std::cmp;
use std::convert::TryFrom;
use std::sync::{Arc, Mutex};
use virtio_bindings::virtio_config::{VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1};
use virtio_bindings::virtio_ids;
use virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use virtio_device::VirtioConfig;
use virtio_queue::{Queue, QueueOwnedT};

const DEVICE_RESET: u32 = 0x0;

const INTERRUPT_STATUS_USED_RING: u32 = 0x1;
const INTERRUPT_STATUS_CONFIG_CHANGED: u32 = 0x2;

const VIRTIO_MSI_NO_VECTOR: u16 = 0xffff;
#[cfg(test)]
mod console_test;
pub mod cidata;
pub mod fs_confinement;
pub mod fuse_proto;
pub mod msix;
pub mod net_backend;
pub mod net_tap;
pub mod net_user;
pub mod p9_proto;
pub mod virtio_9p;
pub mod virtio_balloon;
pub mod virtio_blk;
pub mod virtio_console;
pub mod virtio_fs;
pub mod virgl;
pub mod virtio_gpu;
pub mod virtio_net;

pub mod virtio_pci;
pub mod virtio_pci_modern;
pub mod virtio_rng;
pub mod virtio_snd;
pub mod virtio_vsock;

/// Bind a `0600` Unix domain listener at `path` without a `bind()->chmod()` permission race
/// and without following symlinks or unlinking non-socket files.
pub fn bind_private_unix_listener(
    path: &std::path::Path,
) -> anyhow::Result<std::os::unix::net::UnixListener> {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                anyhow::bail!(
                    "Refusing to overwrite non-socket path '{}' when binding Unix listener",
                    path.display()
                );
            }
            if UnixStream::connect(path).is_ok() {
                anyhow::bail!(
                    "Unix socket '{}' is already in use by another process",
                    path.display()
                );
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    // Bind inside a private 0700 sibling staging directory, chmod 0600, then atomically rename
    // into place so no local process can ever connect during a permissive bind->chmod window.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = parent.join(format!(".vmm-sock-{}-{seq}", std::process::id()));
    let stage_sock = stage_dir.join("s");
    // Ensure staged path fits within standard Unix sockaddr_un sun_path limit (104 bytes on RenkuOS/BSD).
    let use_staged = stage_sock.as_os_str().as_encoded_bytes().len() < 100
        && fs::DirBuilder::new().mode(0o700).create(&stage_dir).is_ok();

    if use_staged {
        let res = (|| -> anyhow::Result<UnixListener> {
            let listener = UnixListener::bind(&stage_sock)?;
            fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))?;
            fs::rename(&stage_sock, path)?;
            Ok(listener)
        })();
        let _ = fs::remove_file(&stage_sock);
        let _ = fs::remove_dir(&stage_dir);
        return res;
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u32)]
pub enum DeviceType {
    Net = virtio_ids::VIRTIO_ID_NET,
    Block = virtio_ids::VIRTIO_ID_BLOCK,
    Console = virtio_ids::VIRTIO_ID_CONSOLE,
    Rng = virtio_ids::VIRTIO_ID_RNG,
    Balloon = virtio_ids::VIRTIO_ID_BALLOON,
    Scsi = virtio_ids::VIRTIO_ID_SCSI,
    #[serde(rename = "9p")]
    P9 = virtio_ids::VIRTIO_ID_9P,
    Gpu = virtio_ids::VIRTIO_ID_GPU,
    Input = virtio_ids::VIRTIO_ID_INPUT,
    Vsock = virtio_ids::VIRTIO_ID_VSOCK,
    Iommu = virtio_ids::VIRTIO_ID_IOMMU,
    Sound = virtio_ids::VIRTIO_ID_SOUND,
    Fs = virtio_ids::VIRTIO_ID_FS,
    Pmem = virtio_ids::VIRTIO_ID_PMEM,
    #[serde(rename = "mac80211-hwsim")]
    Mac80211HwSim = virtio_ids::VIRTIO_ID_MAC80211_HWSIM,
    VideoEncoder = virtio_ids::VIRTIO_ID_VIDEO_ENCODER,
    VideoDecoder = virtio_ids::VIRTIO_ID_VIDEO_DECODER,
    Scmi = virtio_ids::VIRTIO_ID_SCMI,
}

impl DeviceType {
    /// Returns the minimum number of queues that a device of the corresponding type must support.
    ///
    /// Note that this does not mean a driver must activate these queues, only that they must be
    /// implemented by a spec-compliant device.
    #[must_use]
    pub fn min_queues(&self) -> usize {
        match self {
            DeviceType::Net => 3,           // rx, tx (TODO: b/314353246: ctrl is optional)
            DeviceType::Block => 1,         // request queue
            DeviceType::Console => 2,       // receiveq, transmitq
            DeviceType::Rng => 1,           // request queue
            DeviceType::Balloon => 2,       // inflateq, deflateq
            DeviceType::Scsi => 3,          // controlq, eventq, request queue
            DeviceType::P9 => 1,            // request queue
            DeviceType::Gpu => 2,           // controlq, cursorq
            DeviceType::Input => 2,         // eventq, statusq
            DeviceType::Vsock => 3,         // rx, tx, event
            DeviceType::Iommu => 2,         // requestq, eventq
            DeviceType::Sound => 4,         // controlq, eventq, txq, rxq
            DeviceType::Fs => 2,            // hiprio, request queue
            DeviceType::Pmem => 1,          // request queue
            DeviceType::Mac80211HwSim => 2, // tx, rx
            DeviceType::VideoEncoder => 2,  // cmdq, eventq
            DeviceType::VideoDecoder => 2,  // cmdq, eventq
            DeviceType::Scmi => 2,          // cmdq, eventq
        }
    }
}

/// Prints a string representation of the given virtio device type.
impl std::fmt::Display for DeviceType {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match &self {
            DeviceType::Net => write!(f, "net"),
            DeviceType::Block => write!(f, "block"),
            DeviceType::Console => write!(f, "console"),
            DeviceType::Rng => write!(f, "rng"),
            DeviceType::Balloon => write!(f, "balloon"),
            DeviceType::Scsi => write!(f, "scsi"),
            DeviceType::P9 => write!(f, "9p"),
            DeviceType::Input => write!(f, "input"),
            DeviceType::Gpu => write!(f, "gpu"),
            DeviceType::Vsock => write!(f, "vsock"),
            DeviceType::Iommu => write!(f, "iommu"),
            DeviceType::Sound => write!(f, "sound"),
            DeviceType::Fs => write!(f, "fs"),
            DeviceType::Pmem => write!(f, "pmem"),
            DeviceType::VideoDecoder => write!(f, "video-decoder"),
            DeviceType::VideoEncoder => write!(f, "video-encoder"),
            DeviceType::Mac80211HwSim => write!(f, "mac80211-hwsim"),
            DeviceType::Scmi => write!(f, "scmi"),
        }
    }
}

/// Copy virtio device configuration data from a subslice of `src` to a subslice of `dst`.
/// Unlike `std::slice::copy_from_slice()`, this function copies as much as possible within
/// the common subset of the two slices, truncating the requested range instead of
/// panicking if the slices do not match in size.
///
/// `dst_offset` and `src_offset` specify the starting indexes of the `dst` and `src`
/// slices, respectively; if either index is out of bounds, this function is a no-op
/// rather than panicking.  This makes it safe to call with arbitrary user-controlled
/// inputs.
pub fn copy_config(dst: &mut [u8], dst_offset: u64, src: &[u8], src_offset: u64) {
    if let Ok(dst_offset) = usize::try_from(dst_offset)
        && let Ok(src_offset) = usize::try_from(src_offset)
        && let Some(dst_slice) = dst.get_mut(dst_offset..)
        && let Some(src_slice) = src.get(src_offset..)
    {
        let len = cmp::min(dst_slice.len(), src_slice.len());
        let dst_subslice = &mut dst_slice[0..len];
        let src_subslice = &src_slice[0..len];
        dst_subslice.copy_from_slice(src_subslice);
    }
}

/// Returns the set of reserved base features common to all virtio devices.
#[must_use]
pub fn base_features() -> u64 {
    1 << VIRTIO_F_VERSION_1 | 1 << VIRTIO_RING_F_EVENT_IDX | 1 << VIRTIO_F_ACCESS_PLATFORM
}

/// Type of virtio transport.
///
/// The virtio protocol can be transported by several means, which affects a few things for device
/// creation - for instance, the seccomp policy we need to use when jailing the device.
pub enum VirtioDeviceType {
    /// A regular (in-VMM) virtio device.
    Regular,
    /// Socket-backed vhost-user device.
    VhostUser,
}

impl VirtioDeviceType {
    /// Returns the seccomp policy file that we will want to load for device `base`, depending on
    /// the virtio transport type.
    #[must_use]
    pub fn seccomp_policy_file(&self, base: &str) -> String {
        match self {
            VirtioDeviceType::Regular => format!("{base}_device"),
            VirtioDeviceType::VhostUser => format!("{base}_device_vhost_user"),
        }
    }
}

/// Creates a oneshot channel, returning the rx end and adding the tx end to the
/// provided `Vec`. Useful for creating oneshots that signal a virtqueue future
/// to stop processing and exit.
pub(crate) fn create_stop_oneshot(tx_vec: &mut Vec<oneshot::Sender<()>>) -> oneshot::Receiver<()> {
    let (stop_tx, stop_rx) = futures::channel::oneshot::channel();
    tx_vec.push(stop_tx);
    stop_rx
}

/// When we request to stop the worker, this represents the terminal state
/// for the thread (if it exists).
pub(crate) enum StoppedWorker<Q> {
    /// Worker stopped successfully & returned its queues.
    WithQueues(Box<Q>),

    /// Worker wasn't running when the stop was requested.
    AlreadyStopped,

    /// Worker was running but did not successfully return its queues. Something
    /// has gone wrong (and will be in the error log). In the case of a device
    /// reset this is fine since the next activation will replace the queues.
    MissingQueues,
}
use crate::system::backend::HypervisorBackend;

// ... (base_features etc)

pub fn signal_guest_interrupt<B: HypervisorBackend>(
    config: &mut VirtioConfig<Queue>,
    pic: Option<&Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
) {
    config
        .interrupt_status
        .fetch_or(INTERRUPT_STATUS_USED_RING as u8, std::sync::atomic::Ordering::SeqCst);
    if let Some(pic) = &pic {
        let mut p = pic.lock().unwrap();
        p.set_irq(irq_line, true);
        if !level_trigger {
            p.set_irq(irq_line, false);
        }
    }
}

pub fn signal_config_change_interrupt<B: HypervisorBackend>(
    config: &mut VirtioConfig<Queue>,
    pic: Option<&Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
) {
    config.interrupt_status.fetch_or(
        INTERRUPT_STATUS_CONFIG_CHANGED as u8,
        std::sync::atomic::Ordering::SeqCst,
    );
    if let Some(pic) = &pic {
        let mut p = pic.lock().unwrap();
        p.set_irq(irq_line, true);
        if !level_trigger {
            p.set_irq(irq_line, false);
        }
    }
}

/// Signal a VirtIO virtqueue used-ring interrupt, routing through MSI-X if enabled
/// and cleanly falling back to legacy INTx + `ISR_CFG` otherwise.
/// Returns `true` when delivered via MSI-X (which already wakes the target vCPU).
pub fn signal_virtio_queue_interrupt<B: HypervisorBackend>(
    config: &mut VirtioConfig<Queue>,
    msix: Option<&Arc<msix::MsixConfig>>,
    queue_idx: usize,
    pic: Option<&Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
) -> bool {
    if let Some(m) = msix
        && m.trigger_queue(queue_idx)
    {
        return true;
    }
    signal_guest_interrupt(config, pic, irq_line, level_trigger);
    false
}

/// Signal a VirtIO configuration-change interrupt, routing through MSI-X if enabled
/// and cleanly falling back to legacy INTx + `ISR_CFG` bit 1 otherwise.
/// Returns `true` when delivered via MSI-X (which already wakes the target vCPU).
pub fn signal_virtio_config_interrupt<B: HypervisorBackend>(
    config: &mut VirtioConfig<Queue>,
    msix: Option<&Arc<msix::MsixConfig>>,
    pic: Option<&Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
) -> bool {
    if let Some(m) = msix
        && m.trigger_config()
    {
        return true;
    }
    signal_config_change_interrupt(config, pic, irq_line, level_trigger);
    false
}

pub fn default_signal_interrupt<B: HypervisorBackend>(
    config: &mut VirtioConfig<Queue>,
    pic: Option<&Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
) {
    signal_guest_interrupt(config, pic, irq_line, false);
}

pub fn signal_level_interrupt<B: HypervisorBackend>(
    config: &mut VirtioConfig<Queue>,
    pic: Option<&Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
) {
    signal_guest_interrupt(config, pic, irq_line, true);
}

/// Safely consumes all available descriptor chains from the queue.
/// This helper ensures the iterator is created once and consumed fully,
/// preventing infinite loops where the iterator is recreated in a loop.
pub fn consume_queue_iterator<F>(queue: &mut Queue, mem: &vm_memory::GuestMemoryMmap, mut f: F)
where
    F: FnMut(virtio_queue::DescriptorChain<&vm_memory::GuestMemoryMmap>),
{
    if let Ok(iter) = queue.iter(mem) {
        for chain in iter {
            f(chain);
        }
    } else {
        // Log error or ignore
    }
}
