//! High-performance, zero-copy VirtIO-9P (`9P2000.L`) host filesystem sharing device.
//!
//! Exposes a host directory (e.g. a RenkuOS host drive or `/boot/home`) read-write to the
//! Linux guest via the kernel's built-in `9pnet_virtio` + `9p` driver:
//!   `mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,cache=loose <tag> /mnt`
//!
//! Performance features:
//! - True zero-copy `Tread` (`pread`) and `Twrite` (`pwrite`) directly against guest RAM
//!   via `vm-memory`'s `VolatileSlice`, avoiding intermediate heap bounce buffers.
//! - Negotiates `VIRTIO_RING_F_INDIRECT_DESC` and up to 1 MiB `msize` / `iounit` on a
//!   256-entry virtqueue so large transfers execute in minimal VMEXITs.
//! - Keeps open `File` descriptors cached per fid and caches `Treaddir` snapshots for
//!   O(1) paginated directory reads.
//! - Reuses request/response/descriptor scratch buffers across requests (zero steady-state
//!   heap allocations in the VMEXIT path) and drains the entire avail ring per notify with
//!   a single coalesced IRQ.

use std::borrow::{Borrow, BorrowMut};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_ring::VIRTIO_RING_F_INDIRECT_DESC;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::fs_confinement::{
    ConfinedRoot, HOST_UTIME_NOW, HOST_UTIME_OMIT, SAFE_DIR_MODE_MASK, SAFE_FILE_MODE_MASK,
    StatMeta, fstat_fd,
};
use crate::devices::virtio::p9_proto::{
    LINUX_EBADF, LINUX_EEXIST, LINUX_EINVAL, LINUX_EIO, LINUX_EISDIR, LINUX_ELOOP, LINUX_EMFILE,
    LINUX_ENOENT, LINUX_ENOTDIR, LINUX_EOPNOTSUPP, P9_DOTL_ACCMODE, P9_DOTL_AT_REMOVEDIR,
    P9_DOTL_DIRECTORY, P9_DOTL_RDONLY, P9_GETATTR_BASIC, P9_HDR_SIZE, P9_LOCK_SUCCESS,
    P9_LOCK_TYPE_UNLCK, P9_MAX_MSIZE, P9_MIN_MSIZE, P9_NOFID, P9_RATTACH, P9_RCLUNK, P9_RFLUSH,
    P9_RFSYNC, P9_RGETATTR, P9_RGETLOCK, P9_RLCREATE, P9_RLINK, P9_RLOCK, P9_RLOPEN, P9_RMKDIR,
    P9_RREAD, P9_RREADDIR, P9_RREADLINK, P9_RREMOVE, P9_RRENAME, P9_RRENAMEAT, P9_RSETATTR,
    P9_RSTATFS, P9_RSYMLINK, P9_RUNLINKAT, P9_RVERSION, P9_RWALK, P9_RWRITE, P9_SETATTR_ATIME,
    P9_SETATTR_ATIME_SET, P9_SETATTR_MODE, P9_SETATTR_MTIME, P9_SETATTR_MTIME_SET,
    P9_SETATTR_SIZE, P9_TATTACH, P9_TAUTH, P9_TCLUNK, P9_TFLUSH, P9_TFSYNC,
    P9_TGETATTR, P9_TGETLOCK, P9_TLCREATE, P9_TLINK, P9_TLOCK, P9_TLOPEN, P9_TMKDIR, P9_TMKNOD,
    P9_TREAD, P9_TREADDIR, P9_TREADLINK, P9_TREMOVE, P9_TRENAME, P9_TRENAMEAT, P9_TSETATTR,
    P9_TSTATFS, P9_TSYMLINK, P9_TUNLINKAT, P9_TVERSION, P9_TWALK, P9_TWRITE, P9_TXATTRCREATE,
    P9_TXATTRWALK, P9_VERSION_2000L, P9Reader, P9Writer, Qid, encode_rlerror,
    io_error_to_linux_errno, mode_to_dtype, p9_flags_to_host_open, raw_errno_to_linux,
};
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, default_signal_interrupt, signal_level_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

/// VirtIO-9P feature bit 0: mount tag is present in device configuration space.
const VIRTIO_9P_F_MOUNT_TAG: u64 = 0;

/// Virtqueue size: 256 descriptors (supports up to ~1 MiB scatter-gather per request).
const P9_QUEUE_SIZE: u16 = 256;

/// Maximum descriptors accepted per virtqueue chain (defends against indirect table floods).
const MAX_DESCS_PER_CHAIN: usize = 512;

/// `V9FS_MAGIC` reported in `Rstatfs`.
const V9FS_MAGIC: u32 = 0x0102_1997;

/// Overhead of `Twrite` (23 bytes) rounded up to 24 bytes when computing `iounit`.
const P9_IOHDR_SIZE: u32 = 24;

/// Maximum concurrent fids allowed per VirtIO-9P device to prevent guest RAM exhaustion.
const MAX_FIDS: usize = 65_536;

/// Maximum simultaneously open host regular-file descriptors (kept well below `RLIMIT_NOFILE`).
const MAX_OPEN_FILES: usize = 256;

/// Maximum entries cached for a single directory snapshot and across all fids combined.
const MAX_DIR_ENTRIES: usize = 16_384;
const MAX_TOTAL_DIR_CACHE_ENTRIES: usize = 65_536;

struct CachedDirEntry {
    qid: Qid,
    dtype: u8,
    name: String,
}

struct FidEntry {
    path: PathBuf,
    file: Option<File>,
    dir_cache: Option<Vec<CachedDirEntry>>,
}

impl FidEntry {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            file: None,
            dir_cache: None,
        }
    }

    fn metadata(&self, root: &ConfinedRoot) -> Result<StatMeta, u32> {
        if let Some(f) = &self.file {
            fstat_fd(f.as_raw_fd()).map_err(|e| io_error_to_linux_errno(&e))
        } else {
            root.lstat(&self.path)
                .map_err(|e| io_error_to_linux_errno(&e))
        }
    }
}

fn stat_to_qid(meta: &StatMeta) -> Qid {
    Qid::from_mode_ino_mtime(meta.mode, meta.ino, meta.mtime, meta.ctime)
}

fn validate_child_name(name: &str) -> Result<&str, u32> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(LINUX_EINVAL);
    }
    Ok(name)
}

/// Scatter-gather descriptor segment in guest memory.
#[derive(Clone, Copy)]
struct DescSeg {
    addr: GuestAddress,
    len: usize,
}

/// Core 9P2000.L filesystem server state (decoupled from VirtIO transport for unit testing).
struct P9Server {
    root: ConfinedRoot,
    msize: u32,
    remap_root_id: Option<(u32, u32)>,
    fids: HashMap<u32, FidEntry>,
    open_file_count: usize,
    total_dir_cache_entries: usize,
    // Reusable scratch buffers to eliminate per-request heap allocations on the hot path
    out_segs: Vec<DescSeg>,
    in_segs: Vec<DescSeg>,
    req_buf: Vec<u8>,
    resp_buf: Vec<u8>,
    io_fallback: Vec<u8>,
}

impl P9Server {
    fn new(root_dir: PathBuf) -> anyhow::Result<Self> {
        let root = ConfinedRoot::open(root_dir)?;
        Ok(Self {
            root,
            msize: P9_MAX_MSIZE,
            remap_root_id: None,
            fids: HashMap::with_capacity(256),
            open_file_count: 0,
            total_dir_cache_entries: 0,
            out_segs: Vec::with_capacity(256),
            in_segs: Vec::with_capacity(256),
            req_buf: Vec::with_capacity(8192),
            resp_buf: Vec::with_capacity(8192),
            io_fallback: Vec::new(),
        })
    }

    fn root_dir(&self) -> &Path {
        self.root.root_path()
    }

    fn reset(&mut self) {
        self.fids.clear();
        self.open_file_count = 0;
        self.total_dir_cache_entries = 0;
        self.msize = P9_MAX_MSIZE;
    }

    fn clear_fid_resources(&mut self, entry: &mut FidEntry) {
        if entry.file.take().is_some() {
            self.open_file_count = self.open_file_count.saturating_sub(1);
        }
        if let Some(cache) = entry.dir_cache.take() {
            self.total_dir_cache_entries = self.total_dir_cache_entries.saturating_sub(cache.len());
        }
    }

    fn iounit(&self) -> u32 {
        self.msize.saturating_sub(P9_IOHDR_SIZE).max(4096)
    }

    /// Resolve a walk component relative to `cur` while staying strictly confined under `root_dir`.
    fn walk_step(&self, cur: &Path, comp: &str) -> Result<PathBuf, u32> {
        if comp.is_empty() || comp.contains('/') || comp.contains('\0') {
            return Err(LINUX_EINVAL);
        }
        let root_dir = self.root_dir();
        if comp == "." {
            return Ok(cur.to_path_buf());
        }
        if comp == ".." {
            if cur == root_dir {
                return Ok(root_dir.to_path_buf());
            }
            return Ok(cur.parent().unwrap_or(root_dir).to_path_buf());
        }
        let next = cur.join(comp);
        if !next.starts_with(root_dir) {
            return Err(LINUX_EINVAL);
        }
        Ok(next)
    }

    /// Copy `dst.len()` bytes starting at `skip` from `out_segs` in guest memory.
    fn read_out_bytes(
        mem: &GuestMemoryMmap,
        segs: &[DescSeg],
        mut skip: usize,
        dst: &mut [u8],
    ) -> Result<(), u32> {
        let mut written = 0usize;
        for seg in segs {
            if written == dst.len() {
                break;
            }
            if skip >= seg.len {
                skip -= seg.len;
                continue;
            }
            let avail = seg.len - skip;
            let to_read = avail.min(dst.len() - written);
            let addr = GuestAddress(seg.addr.0.wrapping_add(skip as u64));
            mem.read_slice(&mut dst[written..written + to_read], addr)
                .map_err(|_| LINUX_EIO)?;
            written += to_read;
            skip = 0;
        }
        if written == dst.len() {
            Ok(())
        } else {
            Err(LINUX_EINVAL)
        }
    }

    /// Scatter-write `src` starting at `skip` into `in_segs` in guest memory.
    fn write_in_bytes(
        mem: &GuestMemoryMmap,
        segs: &[DescSeg],
        mut skip: usize,
        src: &[u8],
    ) -> Result<usize, u32> {
        let mut copied = 0usize;
        for seg in segs {
            if copied == src.len() {
                break;
            }
            if skip >= seg.len {
                skip -= seg.len;
                continue;
            }
            let avail = seg.len - skip;
            let to_write = avail.min(src.len() - copied);
            let addr = GuestAddress(seg.addr.0.wrapping_add(skip as u64));
            mem.write_slice(&src[copied..copied + to_write], addr)
                .map_err(|_| LINUX_EIO)?;
            copied += to_write;
            skip = 0;
        }
        Ok(copied)
    }

    fn total_len(segs: &[DescSeg]) -> usize {
        segs.iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.len))
    }

    /// Handle one complete VirtIO descriptor chain and return `used_len`.
    fn handle_chain(
        &mut self,
        mem: &GuestMemoryMmap,
        chain: &mut virtio_queue::DescriptorChain<&GuestMemoryMmap>,
    ) -> u32 {
        self.out_segs.clear();
        self.in_segs.clear();

        let mut desc_count = 0usize;
        for desc in chain.by_ref() {
            desc_count += 1;
            if desc_count > MAX_DESCS_PER_CHAIN {
                if !self.in_segs.is_empty() {
                    let len = encode_rlerror(&mut self.resp_buf, 0, LINUX_EINVAL);
                    return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len])
                        .unwrap_or(0) as u32;
                }
                return 0;
            }
            let seg = DescSeg {
                addr: desc.addr(),
                len: desc.len() as usize,
            };
            if desc.is_write_only() {
                self.in_segs.push(seg);
            } else {
                self.out_segs.push(seg);
            }
        }

        if self.in_segs.is_empty() {
            return 0;
        }

        let mut hdr = [0u8; P9_HDR_SIZE];
        if Self::read_out_bytes(mem, &self.out_segs, 0, &mut hdr).is_err() {
            let len = encode_rlerror(&mut self.resp_buf, 0, LINUX_EINVAL);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        }

        let msg_size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let msg_type = hdr[4];
        let tag = u16::from_le_bytes([hdr[5], hdr[6]]);

        if msg_size < P9_HDR_SIZE {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        }

        // Fast zero-copy paths for Tread (116) and Twrite (118)
        match msg_type {
            P9_TREAD => return self.handle_tread_zerocopy(mem, tag),
            P9_TWRITE => return self.handle_twrite_zerocopy(mem, tag),
            _ => {}
        }

        // All metadata / control operations: read full payload into reusable `req_buf`
        let payload_len = msg_size - P9_HDR_SIZE;
        let max_req = (self.msize as usize).max(P9_MAX_MSIZE as usize);
        if payload_len > max_req {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        }

        self.req_buf.resize(payload_len, 0);
        if Self::read_out_bytes(mem, &self.out_segs, P9_HDR_SIZE, &mut self.req_buf).is_err() {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        }

        let in_cap = Self::total_len(&self.in_segs);
        let resp_len = match self.dispatch_control(msg_type, tag, in_cap) {
            Ok(len) => len,
            Err(errno) => encode_rlerror(&mut self.resp_buf, tag, errno),
        };

        Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..resp_len]).unwrap_or(0) as u32
    }

    /// Zero-copy `Tread`: `pread` directly from the open host fd into guest RAM `VolatileSlice`s.
    fn handle_tread_zerocopy(&mut self, mem: &GuestMemoryMmap, tag: u16) -> u32 {
        let mut args = [0u8; 16];
        if Self::read_out_bytes(mem, &self.out_segs, P9_HDR_SIZE, &mut args).is_err() {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        }

        let fid = u32::from_le_bytes([args[0], args[1], args[2], args[3]]);
        let offset = u64::from_le_bytes([
            args[4], args[5], args[6], args[7], args[8], args[9], args[10], args[11],
        ]);
        let req_count = u32::from_le_bytes([args[12], args[13], args[14], args[15]]) as usize;

        let Some(fd) = self
            .fids
            .get(&fid)
            .and_then(|e| e.file.as_ref())
            .map(AsRawFd::as_raw_fd)
        else {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EBADF);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        };

        // Rread header is 11 bytes: size[4] + type[1] + tag[2] + count[4]
        const RREAD_HDR_LEN: usize = P9_HDR_SIZE + 4;
        let in_cap = Self::total_len(&self.in_segs);
        if in_cap < RREAD_HDR_LEN {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        }
        let max_data = in_cap
            .saturating_sub(RREAD_HDR_LEN)
            .min((self.msize as usize).saturating_sub(RREAD_HDR_LEN))
            .min(req_count);

        let mut total_read = 0usize;
        let mut skip = RREAD_HDR_LEN;
        let mut cur_off = offset;

        for idx in 0..self.in_segs.len() {
            if total_read >= max_data {
                break;
            }
            let seg = self.in_segs[idx];
            if skip >= seg.len {
                skip -= seg.len;
                continue;
            }
            let avail = seg.len - skip;
            let mut seg_rem = avail.min(max_data - total_read);
            let mut seg_addr = GuestAddress(seg.addr.0.wrapping_add(skip as u64));
            skip = 0;

            while seg_rem > 0 {
                let Ok(off_t) = libc::off_t::try_from(cur_off) else {
                    let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
                    return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len])
                        .unwrap_or(0) as u32;
                };

                let n = if let Ok(vslice) = mem.get_slice(seg_addr, seg_rem) {
                    // Zero-copy direct pread into guest RAM
                    let guard = vslice.ptr_guard_mut();
                    let ptr = guard.as_ptr().cast::<libc::c_void>();
                    loop {
                        let r = unsafe { libc::pread(fd, ptr, seg_rem, off_t) };
                        if r < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::EINTR) {
                                continue;
                            }
                            let len = encode_rlerror(
                                &mut self.resp_buf,
                                tag,
                                io_error_to_linux_errno(&err),
                            );
                            return Self::write_in_bytes(
                                mem,
                                &self.in_segs,
                                0,
                                &self.resp_buf[..len],
                            )
                            .unwrap_or(0) as u32;
                        }
                        break r as usize;
                    }
                } else {
                    // Fallback if a descriptor spans a guest memory region boundary
                    let chunk = seg_rem.min(65536);
                    self.io_fallback.resize(chunk, 0);
                    let r = loop {
                        let r = unsafe {
                            libc::pread(fd, self.io_fallback.as_mut_ptr().cast(), chunk, off_t)
                        };
                        if r < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::EINTR) {
                                continue;
                            }
                            let len = encode_rlerror(
                                &mut self.resp_buf,
                                tag,
                                io_error_to_linux_errno(&err),
                            );
                            return Self::write_in_bytes(
                                mem,
                                &self.in_segs,
                                0,
                                &self.resp_buf[..len],
                            )
                            .unwrap_or(0) as u32;
                        }
                        break r as usize;
                    };
                    if r > 0 && mem.write_slice(&self.io_fallback[..r], seg_addr).is_err() {
                        let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EIO);
                        return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len])
                            .unwrap_or(0) as u32;
                    }
                    r
                };

                if n == 0 {
                    // EOF reached
                    let total_msg = (RREAD_HDR_LEN + total_read) as u32;
                    let mut rhdr = [0u8; RREAD_HDR_LEN];
                    rhdr[0..4].copy_from_slice(&total_msg.to_le_bytes());
                    rhdr[4] = P9_RREAD;
                    rhdr[5..7].copy_from_slice(&tag.to_le_bytes());
                    rhdr[7..11].copy_from_slice(&(total_read as u32).to_le_bytes());
                    let _ = Self::write_in_bytes(mem, &self.in_segs, 0, &rhdr);
                    return total_msg;
                }

                total_read += n;
                cur_off = cur_off.wrapping_add(n as u64);
                seg_addr = GuestAddress(seg_addr.0.wrapping_add(n as u64));
                seg_rem -= n;
            }
        }

        let total_msg = (RREAD_HDR_LEN + total_read) as u32;
        let mut rhdr = [0u8; RREAD_HDR_LEN];
        rhdr[0..4].copy_from_slice(&total_msg.to_le_bytes());
        rhdr[4] = P9_RREAD;
        rhdr[5..7].copy_from_slice(&tag.to_le_bytes());
        rhdr[7..11].copy_from_slice(&(total_read as u32).to_le_bytes());
        let _ = Self::write_in_bytes(mem, &self.in_segs, 0, &rhdr);
        total_msg
    }

    /// Zero-copy `Twrite`: `pwrite` directly from guest RAM `VolatileSlice`s to the open host fd.
    fn handle_twrite_zerocopy(&mut self, mem: &GuestMemoryMmap, tag: u16) -> u32 {
        const TWRITE_DATA_OFF: usize = P9_HDR_SIZE + 16; // hdr[7] + fid[4] + offset[8] + count[4]
        let mut args = [0u8; 16];
        if Self::read_out_bytes(mem, &self.out_segs, P9_HDR_SIZE, &mut args).is_err() {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        }

        let fid = u32::from_le_bytes([args[0], args[1], args[2], args[3]]);
        let offset = u64::from_le_bytes([
            args[4], args[5], args[6], args[7], args[8], args[9], args[10], args[11],
        ]);
        let req_count = u32::from_le_bytes([args[12], args[13], args[14], args[15]]) as usize;

        let Some(fd) = self
            .fids
            .get(&fid)
            .and_then(|e| e.file.as_ref())
            .map(AsRawFd::as_raw_fd)
        else {
            let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EBADF);
            return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0)
                as u32;
        };

        let out_avail = Self::total_len(&self.out_segs).saturating_sub(TWRITE_DATA_OFF);
        let max_write = (self.msize as usize).saturating_sub(TWRITE_DATA_OFF);
        let to_write_total = req_count.min(out_avail).min(max_write);

        let mut total_written = 0usize;
        let mut skip = TWRITE_DATA_OFF;
        let mut cur_off = offset;

        for idx in 0..self.out_segs.len() {
            if total_written >= to_write_total {
                break;
            }
            let seg = self.out_segs[idx];
            if skip >= seg.len {
                skip -= seg.len;
                continue;
            }
            let avail = seg.len - skip;
            let mut seg_rem = avail.min(to_write_total - total_written);
            let mut seg_addr = GuestAddress(seg.addr.0.wrapping_add(skip as u64));
            skip = 0;

            while seg_rem > 0 {
                let Ok(off_t) = libc::off_t::try_from(cur_off) else {
                    let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EINVAL);
                    return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len])
                        .unwrap_or(0) as u32;
                };

                let n = if let Ok(vslice) = mem.get_slice(seg_addr, seg_rem) {
                    // Zero-copy direct pwrite from guest RAM
                    let guard = vslice.ptr_guard();
                    let ptr = guard.as_ptr().cast::<libc::c_void>();
                    loop {
                        let r = unsafe { libc::pwrite(fd, ptr, seg_rem, off_t) };
                        if r < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::EINTR) {
                                continue;
                            }
                            let len = encode_rlerror(
                                &mut self.resp_buf,
                                tag,
                                io_error_to_linux_errno(&err),
                            );
                            return Self::write_in_bytes(
                                mem,
                                &self.in_segs,
                                0,
                                &self.resp_buf[..len],
                            )
                            .unwrap_or(0) as u32;
                        }
                        break r as usize;
                    }
                } else {
                    let chunk = seg_rem.min(65536);
                    self.io_fallback.resize(chunk, 0);
                    if mem
                        .read_slice(&mut self.io_fallback[..chunk], seg_addr)
                        .is_err()
                    {
                        let len = encode_rlerror(&mut self.resp_buf, tag, LINUX_EIO);
                        return Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len])
                            .unwrap_or(0) as u32;
                    }
                    loop {
                        let r = unsafe {
                            libc::pwrite(fd, self.io_fallback.as_ptr().cast(), chunk, off_t)
                        };
                        if r < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::EINTR) {
                                continue;
                            }
                            let len = encode_rlerror(
                                &mut self.resp_buf,
                                tag,
                                io_error_to_linux_errno(&err),
                            );
                            return Self::write_in_bytes(
                                mem,
                                &self.in_segs,
                                0,
                                &self.resp_buf[..len],
                            )
                            .unwrap_or(0) as u32;
                        }
                        break r as usize;
                    }
                };

                if n == 0 {
                    break;
                }
                total_written += n;
                cur_off = cur_off.wrapping_add(n as u64);
                seg_addr = GuestAddress(seg_addr.0.wrapping_add(n as u64));
                seg_rem -= n;
            }
        }

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RWRITE, tag);
        w.write_u32(total_written as u32);
        let len = w.finish();
        Self::write_in_bytes(mem, &self.in_segs, 0, &self.resp_buf[..len]).unwrap_or(0) as u32
    }

    fn dispatch_control(&mut self, msg_type: u8, tag: u16, in_cap: usize) -> Result<usize, u32> {
        match msg_type {
            P9_TVERSION => self.op_version(tag),
            P9_TAUTH => Err(LINUX_EOPNOTSUPP),
            P9_TATTACH => self.op_attach(tag),
            P9_TWALK => self.op_walk(tag),
            P9_TLOPEN => self.op_lopen(tag),
            P9_TLCREATE => self.op_lcreate(tag),
            P9_TGETATTR => self.op_getattr(tag),
            P9_TSETATTR => self.op_setattr(tag),
            P9_TREADDIR => self.op_readdir(tag, in_cap),
            P9_TSTATFS => self.op_statfs(tag),
            P9_TMKDIR => self.op_mkdir(tag),
            P9_TUNLINKAT => self.op_unlinkat(tag),
            P9_TREMOVE => self.op_remove(tag),
            P9_TRENAME => self.op_rename(tag),
            P9_TRENAMEAT => self.op_renameat(tag),
            P9_TSYMLINK => self.op_symlink(tag),
            P9_TREADLINK => self.op_readlink(tag),
            P9_TLINK => self.op_link(tag),
            P9_TFSYNC => self.op_fsync(tag),
            P9_TCLUNK => self.op_clunk(tag),
            P9_TFLUSH => self.op_flush(tag),
            P9_TLOCK => self.op_lock(tag),
            P9_TGETLOCK => self.op_getlock(tag),
            P9_TXATTRWALK | P9_TXATTRCREATE | P9_TMKNOD => Err(LINUX_EOPNOTSUPP),
            _ => {
                log::debug!("VirtIO-9P: Unsupported message type {msg_type}");
                Err(LINUX_EOPNOTSUPP)
            }
        }
    }

    fn op_version(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let client_msize = r.read_u32()?;
        let is_2000l = r.read_str()? == P9_VERSION_2000L;

        self.reset();
        self.msize = client_msize.clamp(P9_MIN_MSIZE, P9_MAX_MSIZE);
        let reply_ver = if is_2000l {
            P9_VERSION_2000L
        } else {
            "unknown"
        };
        log::info!(
            "VirtIO-9P: Negotiated version={reply_ver}, msize={} (client requested {client_msize})",
            self.msize
        );

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RVERSION, tag);
        w.write_u32(self.msize);
        w.write_str(reply_ver);
        Ok(w.finish())
    }

    fn insert_fid(&mut self, fid: u32, entry: FidEntry) -> Result<(), u32> {
        if !self.fids.contains_key(&fid) && self.fids.len() >= MAX_FIDS {
            return Err(LINUX_EMFILE);
        }
        if let Some(mut old) = self.fids.insert(fid, entry) {
            self.clear_fid_resources(&mut old);
        }
        Ok(())
    }

    fn invalidate_dir_cache(&mut self, fid: u32) {
        if let Some(entry) = self.fids.get_mut(&fid)
            && let Some(cache) = entry.dir_cache.take()
        {
            self.total_dir_cache_entries = self.total_dir_cache_entries.saturating_sub(cache.len());
        }
    }

    fn op_attach(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let _afid = r.read_u32()?;
        let _uname = r.read_str()?;
        let _aname = r.read_str()?;
        let _n_uname = r.read_u32().ok();

        if fid == P9_NOFID {
            return Err(LINUX_EINVAL);
        }
        let meta = self
            .root
            .lstat(self.root_dir())
            .map_err(|e| io_error_to_linux_errno(&e))?;
        let qid = stat_to_qid(&meta);
        self.insert_fid(fid, FidEntry::new(self.root_dir().to_path_buf()))?;

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RATTACH, tag);
        w.write_qid(qid);
        Ok(w.finish())
    }

    fn op_walk(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let newfid = r.read_u32()?;
        let nwname = usize::from(r.read_u16()?);
        if nwname > 16 || newfid == P9_NOFID {
            return Err(LINUX_EINVAL);
        }

        let mut names = Vec::with_capacity(nwname);
        for _ in 0..nwname {
            names.push(r.read_str()?.to_string());
        }

        let start_path = self.fids.get(&fid).ok_or(LINUX_ENOENT)?.path.clone();
        let mut cur_path = start_path;
        let mut cur_is_symlink = self
            .root
            .lstat(&cur_path)
            .map(|m| m.is_symlink())
            .unwrap_or(false);
        let mut wqids = Vec::with_capacity(nwname);

        for name in &names {
            // Never traverse through a symlink on the host (prevents sandbox escape outside root_dir;
            // Linux 9P resolves symlinks guest-side via Treadlink).
            if cur_is_symlink {
                if wqids.is_empty() {
                    return Err(LINUX_ENOTDIR);
                }
                break;
            }
            let next = match self.walk_step(&cur_path, name) {
                Ok(p) => p,
                Err(e) => {
                    if wqids.is_empty() {
                        return Err(e);
                    }
                    break;
                }
            };
            match self.root.lstat(&next) {
                Ok(meta) => {
                    cur_is_symlink = meta.is_symlink();
                    wqids.push(stat_to_qid(&meta));
                    cur_path = next;
                }
                Err(e) => {
                    if wqids.is_empty() {
                        return Err(io_error_to_linux_errno(&e));
                    }
                    break;
                }
            }
        }

        // Per 9P spec: install newfid only if all names were walked (including nwname == 0)
        if wqids.len() == nwname {
            if newfid == fid {
                if let Some(mut old) = self.fids.remove(&fid) {
                    self.clear_fid_resources(&mut old);
                }
                self.fids.insert(fid, FidEntry::new(cur_path));
            } else {
                self.insert_fid(newfid, FidEntry::new(cur_path))?;
            }
        }

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RWALK, tag);
        w.write_u16(wqids.len() as u16);
        for qid in wqids {
            w.write_qid(qid);
        }
        Ok(w.finish())
    }

    fn op_lopen(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let p9_flags = r.read_u32()?;
        let iounit = self.iounit();

        let (entry_path, already_open) = {
            let e = self.fids.get(&fid).ok_or(LINUX_ENOENT)?;
            (e.path.clone(), e.file.is_some())
        };
        let meta = self
            .root
            .lstat(&entry_path)
            .map_err(|e| io_error_to_linux_errno(&e))?;

        let qid = if meta.is_symlink() {
            // Never follow host symlinks on open (guest resolves via Treadlink)
            return Err(LINUX_ELOOP);
        } else if meta.is_dir() {
            if (p9_flags & P9_DOTL_ACCMODE) != P9_DOTL_RDONLY {
                return Err(LINUX_EISDIR);
            }
            if let Some(mut entry) = self.fids.remove(&fid) {
                self.clear_fid_resources(&mut entry);
                self.fids.insert(fid, entry);
            }
            stat_to_qid(&meta)
        } else if (p9_flags & P9_DOTL_DIRECTORY) != 0 {
            return Err(LINUX_ENOTDIR);
        } else {
            if !already_open && self.open_file_count >= MAX_OPEN_FILES {
                return Err(LINUX_EMFILE);
            }
            let host_flags = p9_flags_to_host_open(p9_flags);
            let file = self
                .root
                .open_regular_file(&entry_path, host_flags, None)
                .map_err(|e| io_error_to_linux_errno(&e))?;
            let fmeta = fstat_fd(file.as_raw_fd()).map_err(|e| io_error_to_linux_errno(&e))?;
            if let Some(mut entry) = self.fids.remove(&fid) {
                self.clear_fid_resources(&mut entry);
                entry.file = Some(file);
                self.open_file_count += 1;
                self.fids.insert(fid, entry);
            }
            stat_to_qid(&fmeta)
        };

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RLOPEN, tag);
        w.write_qid(qid);
        w.write_u32(iounit);
        Ok(w.finish())
    }

    fn op_lcreate(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let name = validate_child_name(r.read_str()?)?.to_string();
        let p9_flags = r.read_u32()?;
        let mode = r.read_u32()?;
        let _gid = r.read_u32()?;
        let iounit = self.iounit();

        let (parent_path, already_open) = {
            let e = self.fids.get(&fid).ok_or(LINUX_ENOENT)?;
            (e.path.clone(), e.file.is_some())
        };
        if !already_open && self.open_file_count >= MAX_OPEN_FILES {
            return Err(LINUX_EMFILE);
        }
        let child_path = self.walk_step(&parent_path, &name)?;
        let host_flags = p9_flags_to_host_open(p9_flags);
        let file = self
            .root
            .open_regular_file(&child_path, host_flags, Some(mode & SAFE_FILE_MODE_MASK))
            .map_err(|e| io_error_to_linux_errno(&e))?;
        let meta = fstat_fd(file.as_raw_fd()).map_err(|e| io_error_to_linux_errno(&e))?;
        let qid = stat_to_qid(&meta);

        if let Some(mut entry) = self.fids.remove(&fid) {
            self.clear_fid_resources(&mut entry);
            entry.path = child_path;
            entry.file = Some(file);
            self.open_file_count += 1;
            self.fids.insert(fid, entry);
        }

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RLCREATE, tag);
        w.write_qid(qid);
        w.write_u32(iounit);
        Ok(w.finish())
    }

    fn op_getattr(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let req_mask = r.read_u64()?;

        let entry = self.fids.get(&fid).ok_or(LINUX_ENOENT)?;
        let meta = entry.metadata(&self.root)?;
        let qid = stat_to_qid(&meta);
        let (uid, gid) = self.map_host_ids(meta.uid, meta.gid);

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RGETATTR, tag);
        w.write_u64(req_mask & P9_GETATTR_BASIC);
        w.write_qid(qid);
        w.write_u32(meta.mode);
        w.write_u32(uid);
        w.write_u32(gid);
        w.write_u64(meta.nlink);
        w.write_u64(meta.rdev);
        w.write_u64(meta.size);
        w.write_u64(meta.blksize.max(4096));
        w.write_u64(meta.blocks);
        w.write_u64(meta.atime as u64);
        w.write_u64(meta.atime_nsec as u64);
        w.write_u64(meta.mtime as u64);
        w.write_u64(meta.mtime_nsec as u64);
        w.write_u64(meta.ctime as u64);
        w.write_u64(meta.ctime_nsec as u64);
        w.write_u64(0); // btime_sec
        w.write_u64(0); // btime_nsec
        w.write_u64(0); // gen
        w.write_u64(0); // data_version
        Ok(w.finish())
    }

    fn op_setattr(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let valid = r.read_u32()?;
        let mode = r.read_u32()?;
        let _uid = r.read_u32()?;
        let _gid = r.read_u32()?;
        let size = r.read_u64()?;
        let atime_sec = r.read_u64()?;
        let atime_nsec = r.read_u64()?;
        let mtime_sec = r.read_u64()?;
        let mtime_nsec = r.read_u64()?;

        let entry = self.fids.get(&fid).ok_or(LINUX_ENOENT)?;
        let entry_path = entry.path.clone();
        let meta = entry.metadata(&self.root)?;
        let is_symlink = meta.is_symlink();

        if (valid & P9_SETATTR_SIZE) != 0 {
            if is_symlink {
                return Err(LINUX_ELOOP);
            }
            if let Some(f) = &entry.file {
                f.set_len(size).map_err(|e| io_error_to_linux_errno(&e))?;
            } else {
                let f = self
                    .root
                    .open_regular_file(&entry_path, libc::O_WRONLY, None)
                    .map_err(|e| io_error_to_linux_errno(&e))?;
                f.set_len(size).map_err(|e| io_error_to_linux_errno(&e))?;
            }
        }

        if (valid & P9_SETATTR_MODE) != 0 {
            if is_symlink {
                return Err(LINUX_EOPNOTSUPP);
            }
            let mask = if meta.is_dir() {
                SAFE_DIR_MODE_MASK
            } else {
                SAFE_FILE_MODE_MASK
            };
            let m = (mode & mask) as libc::mode_t;
            if let Some(f) = &entry.file {
                if unsafe { libc::fchmod(f.as_raw_fd(), m) } != 0 {
                    return Err(io_error_to_linux_errno(&io::Error::last_os_error()));
                }
            } else {
                self.root
                    .chmod(&entry_path, mode & mask)
                    .map_err(|e| io_error_to_linux_errno(&e))?;
            }
        }

        // Security: guest-initiated host UID/GID changes (`P9_SETATTR_UID`/`P9_SETATTR_GID`)
        // are intentionally ignored so guests cannot alter host file ownership without UID namespaces.

        if (valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME)) != 0 {
            let atime = if (valid & P9_SETATTR_ATIME) == 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_OMIT,
                }
            } else if (valid & P9_SETATTR_ATIME_SET) != 0 {
                libc::timespec {
                    tv_sec: atime_sec as libc::time_t,
                    tv_nsec: atime_nsec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_NOW,
                }
            };
            let mtime = if (valid & P9_SETATTR_MTIME) == 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_OMIT,
                }
            } else if (valid & P9_SETATTR_MTIME_SET) != 0 {
                libc::timespec {
                    tv_sec: mtime_sec as libc::time_t,
                    tv_nsec: mtime_nsec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_NOW,
                }
            };
            let times = [atime, mtime];
            if let Some(f) = &entry.file {
                if unsafe { libc::futimens(f.as_raw_fd(), times.as_ptr()) } != 0 {
                    return Err(io_error_to_linux_errno(&io::Error::last_os_error()));
                }
            } else {
                self.root
                    .utimens(&entry_path, times)
                    .map_err(|e| io_error_to_linux_errno(&e))?;
            }
        }

        let w = P9Writer::begin(&mut self.resp_buf, P9_RSETATTR, tag);
        Ok(w.finish())
    }

    fn op_readdir(&mut self, tag: u16, in_cap: usize) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let offset = r.read_u64()?;
        let req_count = r.read_u32()? as usize;

        const RREADDIR_HDR_LEN: usize = P9_HDR_SIZE + 4;
        let max_bytes = req_count
            .min(in_cap.saturating_sub(RREADDIR_HDR_LEN))
            .min((self.msize as usize).saturating_sub(RREADDIR_HDR_LEN));

        let (entry_path, need_refresh) = {
            let e = self.fids.get(&fid).ok_or(LINUX_ENOENT)?;
            (e.path.clone(), offset == 0 || e.dir_cache.is_none())
        };

        // Refresh directory snapshot when offset == 0 or cache is empty
        if need_refresh {
            self.invalidate_dir_cache(fid);
            let cur_meta = self
                .root
                .lstat(&entry_path)
                .map_err(|e| io_error_to_linux_errno(&e))?;
            if !cur_meta.is_dir() {
                return Err(LINUX_ENOTDIR);
            }
            let budget = MAX_DIR_ENTRIES
                .min(MAX_TOTAL_DIR_CACHE_ENTRIES.saturating_sub(self.total_dir_cache_entries));
            if budget < 2 {
                return Err(LINUX_EMFILE);
            }
            let children = self
                .root
                .read_dir_entries(&entry_path, budget.saturating_sub(2))
                .map_err(|e| io_error_to_linux_errno(&e))?;

            let mut items = Vec::with_capacity(children.len() + 2);
            items.push(CachedDirEntry {
                qid: stat_to_qid(&cur_meta),
                dtype: mode_to_dtype(cur_meta.mode),
                name: ".".to_string(),
            });

            let root_dir = self.root_dir();
            let parent_path = if entry_path == root_dir {
                root_dir
            } else {
                entry_path.parent().unwrap_or(root_dir)
            };
            let parent_meta = self.root.lstat(parent_path).unwrap_or(cur_meta);
            items.push(CachedDirEntry {
                qid: stat_to_qid(&parent_meta),
                dtype: mode_to_dtype(parent_meta.mode),
                name: "..".to_string(),
            });

            for (name, meta) in children {
                items.push(CachedDirEntry {
                    qid: stat_to_qid(&meta),
                    dtype: mode_to_dtype(meta.mode),
                    name,
                });
            }
            if let Some(entry) = self.fids.get_mut(&fid) {
                self.total_dir_cache_entries += items.len();
                entry.dir_cache = Some(items);
            }
        }

        let items = self
            .fids
            .get(&fid)
            .and_then(|e| e.dir_cache.as_deref())
            .unwrap_or(&[]);
        let start_idx = usize::try_from(offset).unwrap_or(items.len());

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RREADDIR, tag);
        w.write_u32(0); // placeholder for byte count
        let mut used = 0usize;

        for (i, item) in items.iter().enumerate().skip(start_idx) {
            let entry_len = 13 + 8 + 1 + 2 + item.name.len();
            if used + entry_len > max_bytes {
                break;
            }
            w.write_qid(item.qid);
            w.write_u64((i + 1) as u64);
            w.write_u8(item.dtype);
            w.write_str(&item.name);
            used += entry_len;
        }

        let total_len = w.finish();
        self.resp_buf[P9_HDR_SIZE..P9_HDR_SIZE + 4].copy_from_slice(&(used as u32).to_le_bytes());
        Ok(total_len)
    }

    fn op_statfs(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let _entry = self.fids.get(&fid).ok_or(LINUX_ENOENT)?;
        let st = self
            .root
            .statvfs()
            .map_err(|e| io_error_to_linux_errno(&e))?;

        let bsize = if st.f_frsize != 0 {
            st.f_frsize as u32
        } else {
            (st.f_bsize as u32).max(4096)
        };
        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RSTATFS, tag);
        w.write_u32(V9FS_MAGIC);
        w.write_u32(bsize);
        #[allow(clippy::unnecessary_cast)]
        {
            w.write_u64(st.f_blocks as u64);
            w.write_u64(st.f_bfree as u64);
            w.write_u64(st.f_bavail as u64);
            w.write_u64(st.f_files as u64);
            w.write_u64(st.f_ffree as u64);
        }
        w.write_u64(0); // fsid
        w.write_u32((st.f_namemax as u32).max(255));
        Ok(w.finish())
    }

    fn op_mkdir(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let dfid = r.read_u32()?;
        let name = validate_child_name(r.read_str()?)?.to_string();
        let mode = r.read_u32()?;
        let _gid = r.read_u32()?;

        let dir_path = self.fids.get(&dfid).ok_or(LINUX_ENOENT)?.path.clone();
        let new_path = self.walk_step(&dir_path, &name)?;
        self.root
            .mkdir(&new_path, mode)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.invalidate_dir_cache(dfid);
        let meta = self
            .root
            .lstat(&new_path)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RMKDIR, tag);
        w.write_qid(stat_to_qid(&meta));
        Ok(w.finish())
    }

    fn op_unlinkat(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let dfid = r.read_u32()?;
        let name = validate_child_name(r.read_str()?)?.to_string();
        let flags = r.read_u32()?;

        let dir_path = self.fids.get(&dfid).ok_or(LINUX_ENOENT)?.path.clone();
        let target = self.walk_step(&dir_path, &name)?;
        self.root
            .unlink(&target, (flags & P9_DOTL_AT_REMOVEDIR) != 0)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.invalidate_dir_cache(dfid);

        let w = P9Writer::begin(&mut self.resp_buf, P9_RUNLINKAT, tag);
        Ok(w.finish())
    }

    fn op_remove(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;

        // Per 9P spec, Tremove always clunks the fid even if removal fails
        let mut entry = self.fids.remove(&fid).ok_or(LINUX_ENOENT)?;
        self.clear_fid_resources(&mut entry);
        if entry.path == self.root_dir() {
            return Err(LINUX_EINVAL);
        }
        let meta = self
            .root
            .lstat(&entry.path)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.root
            .unlink(&entry.path, meta.is_dir())
            .map_err(|e| io_error_to_linux_errno(&e))?;

        let w = P9Writer::begin(&mut self.resp_buf, P9_RREMOVE, tag);
        Ok(w.finish())
    }

    fn op_rename(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let dfid = r.read_u32()?;
        let name = validate_child_name(r.read_str()?)?.to_string();

        let old_path = self.fids.get(&fid).ok_or(LINUX_ENOENT)?.path.clone();
        if old_path == self.root_dir() {
            return Err(LINUX_EINVAL);
        }
        let new_dir = self.fids.get(&dfid).ok_or(LINUX_ENOENT)?.path.clone();
        let new_path = self.walk_step(&new_dir, &name)?;

        self.root
            .rename(&old_path, &new_path, false)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        if let Some(entry) = self.fids.get_mut(&fid) {
            entry.path = new_path;
        }

        let w = P9Writer::begin(&mut self.resp_buf, P9_RRENAME, tag);
        Ok(w.finish())
    }

    fn op_renameat(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let olddirfid = r.read_u32()?;
        let oldname = validate_child_name(r.read_str()?)?.to_string();
        let newdirfid = r.read_u32()?;
        let newname = validate_child_name(r.read_str()?)?.to_string();

        let old_dir = self.fids.get(&olddirfid).ok_or(LINUX_ENOENT)?.path.clone();
        let new_dir = self.fids.get(&newdirfid).ok_or(LINUX_ENOENT)?.path.clone();
        let old_path = self.walk_step(&old_dir, &oldname)?;
        let new_path = self.walk_step(&new_dir, &newname)?;

        self.root
            .rename(&old_path, &new_path, false)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.invalidate_dir_cache(olddirfid);
        self.invalidate_dir_cache(newdirfid);

        let w = P9Writer::begin(&mut self.resp_buf, P9_RRENAMEAT, tag);
        Ok(w.finish())
    }

    fn op_symlink(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let name = validate_child_name(r.read_str()?)?.to_string();
        let symtgt = r.read_str()?.to_string();
        let _gid = r.read_u32()?;

        let dir_path = self.fids.get(&fid).ok_or(LINUX_ENOENT)?.path.clone();
        let link_path = self.walk_step(&dir_path, &name)?;
        self.root
            .symlink(&symtgt, &link_path)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.invalidate_dir_cache(fid);

        let meta = self
            .root
            .lstat(&link_path)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RSYMLINK, tag);
        w.write_qid(stat_to_qid(&meta));
        Ok(w.finish())
    }

    fn op_readlink(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let entry_path = self.fids.get(&fid).ok_or(LINUX_ENOENT)?.path.clone();
        let target = self
            .root
            .readlink(&entry_path)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        let target_str = String::from_utf8_lossy(&target);

        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RREADLINK, tag);
        w.write_str(&target_str);
        Ok(w.finish())
    }

    fn op_link(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let dfid = r.read_u32()?;
        let fid = r.read_u32()?;
        let name = validate_child_name(r.read_str()?)?.to_string();

        let target_path = self.fids.get(&fid).ok_or(LINUX_ENOENT)?.path.clone();
        let dir_path = self.fids.get(&dfid).ok_or(LINUX_ENOENT)?.path.clone();
        let new_path = self.walk_step(&dir_path, &name)?;
        if self.root.lstat(&new_path).is_ok() {
            return Err(LINUX_EEXIST);
        }
        self.root
            .hard_link(&target_path, &new_path)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.invalidate_dir_cache(dfid);

        let w = P9Writer::begin(&mut self.resp_buf, P9_RLINK, tag);
        Ok(w.finish())
    }

    fn op_fsync(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let datasync = r.read_u32()?;

        let entry = self.fids.get(&fid).ok_or(LINUX_ENOENT)?;
        if let Some(f) = &entry.file {
            let res = if datasync != 0 {
                f.sync_data()
            } else {
                f.sync_all()
            };
            if let Err(e) = res {
                let code = io_error_to_linux_errno(&e);
                // Some host filesystems return EINVAL on directory/special fsync
                if code != LINUX_EINVAL {
                    return Err(code);
                }
            }
        }
        let w = P9Writer::begin(&mut self.resp_buf, P9_RFSYNC, tag);
        Ok(w.finish())
    }

    fn op_clunk(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        if let Some(mut entry) = self.fids.remove(&fid) {
            self.clear_fid_resources(&mut entry);
        }
        let w = P9Writer::begin(&mut self.resp_buf, P9_RCLUNK, tag);
        Ok(w.finish())
    }

    fn op_flush(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let _oldtag = r.read_u16()?;
        let w = P9Writer::begin(&mut self.resp_buf, P9_RFLUSH, tag);
        Ok(w.finish())
    }

    fn op_lock(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let _lock_type = r.read_u8()?;
        let _flags = r.read_u32()?;
        let _start = r.read_u64()?;
        let _length = r.read_u64()?;
        let _proc_id = r.read_u32()?;
        let _client_id = r.read_str()?;

        if !self.fids.contains_key(&fid) {
            return Err(LINUX_EBADF);
        }
        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RLOCK, tag);
        w.write_u8(P9_LOCK_SUCCESS);
        Ok(w.finish())
    }

    fn op_getlock(&mut self, tag: u16) -> Result<usize, u32> {
        let mut r = P9Reader::new(&self.req_buf);
        let fid = r.read_u32()?;
        let _lock_type = r.read_u8()?;
        let start = r.read_u64()?;
        let length = r.read_u64()?;
        let proc_id = r.read_u32()?;
        let client_id = r.read_str()?.to_string();

        if !self.fids.contains_key(&fid) {
            return Err(LINUX_EBADF);
        }
        let mut w = P9Writer::begin(&mut self.resp_buf, P9_RGETLOCK, tag);
        w.write_u8(P9_LOCK_TYPE_UNLCK);
        w.write_u64(start);
        w.write_u64(length);
        w.write_u32(proc_id);
        w.write_str(&client_id);
        Ok(w.finish())
    }

    fn map_host_ids(&self, host_uid: u32, host_gid: u32) -> (u32, u32) {
        if let Some((gu, gg)) = self.remap_root_id {
            (
                if host_uid == 0 { gu } else { host_uid },
                if host_gid == 0 { gg } else { host_gid },
            )
        } else {
            (host_uid, host_gid)
        }
    }

    #[cfg(test)]
    fn unmap_guest_ids(&self, guest_uid: u32, guest_gid: u32) -> (u32, u32) {
        if let Some((gu, gg)) = self.remap_root_id {
            (
                if guest_uid == gu { 0 } else { guest_uid },
                if guest_gid == gg { 0 } else { guest_gid },
            )
        } else {
            (guest_uid, guest_gid)
        }
    }
}

struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
    level_trigger: bool,
    guest_mem: Option<GuestMemoryMmap>,
}

/// VirtIO-9P (`9P2000.L`) device exposing a host directory read-write to the guest.
pub struct Virtio9pDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedState<B>>>,
    server: Mutex<P9Server>,
    injector: Option<VcpuInjector<B>>,
}

impl<B: HypervisorBackend> Virtio9pDevice<B> {
    pub fn new(tag: &str, host_dir: PathBuf) -> anyhow::Result<Self> {
        let tag_bytes = tag.as_bytes();
        if tag_bytes.is_empty() || tag_bytes.len() > 255 {
            return Err(anyhow::anyhow!(
                "VirtIO-9P mount tag must be 1..=255 bytes (got '{}')",
                tag
            ));
        }

        let server = P9Server::new(host_dir)?;
        let queue = Queue::new(P9_QUEUE_SIZE)
            .map_err(|e| anyhow::anyhow!("Failed to create VirtIO-9P queue: {e:?}"))?;

        // VirtIO-9P config space: tag_len (u16 LE) followed by UTF-8 tag bytes (no NUL)
        let mut config_space = Vec::with_capacity(2 + tag_bytes.len());
        config_space.extend_from_slice(&(tag_bytes.len() as u16).to_le_bytes());
        config_space.extend_from_slice(tag_bytes);

        let device_features =
            (1u64 << VIRTIO_9P_F_MOUNT_TAG) | (1u64 << VIRTIO_RING_F_INDIRECT_DESC);

        let state = SharedState {
            config: VirtioConfig::new(device_features, vec![queue], config_space),
            pic: None,
            irq_line: 0,
            level_trigger: false,
            guest_mem: None,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            server: Mutex::new(server),
            injector: None,
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        if let Ok(mut state) = self.state.lock() {
            state.guest_mem = Some(mem);
        }
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        self.injector = Some(injector);
        if let Ok(mut state) = self.state.lock() {
            state.pic = Some(pic);
            state.irq_line = line;
        }
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        if let Ok(mut state) = self.state.lock() {
            state.level_trigger = enabled;
        }
    }

    /// Remap host `uid=0, gid=0` (e.g. RenkuOS single-user account) to `(uid, gid)`
    /// inside the Linux guest so a non-root Linux user can read and write `/mnt/boot`.
    pub fn set_remap_root_id(&mut self, uid: u32, gid: u32) {
        if let Ok(mut srv) = self.server.lock() {
            srv.remap_root_id = Some((uid, gid));
        }
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for Virtio9pDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::P9 as u32
    }
}

impl<B: HypervisorBackend> VirtioDeviceActions for Virtio9pDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO-9P Activated");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO-9P Reset");
        if let Ok(mut srv) = self.server.lock() {
            srv.reset();
        }
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for Virtio9pDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for Virtio9pDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> VirtioConfigAccess for Virtio9pDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend> VirtioMmioDevice for Virtio9pDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        let queue_idx = val as usize;
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(mem) = state.guest_mem.clone() else {
            return;
        };

        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        let use_level = state.level_trigger;
        let mut needs_interrupt = false;

        if let Some(queue) = state.config.queues.get_mut(queue_idx)
            && let Ok(mut server) = self.server.lock()
        {
            let mut budget = usize::from(P9_QUEUE_SIZE);
            while budget > 0 {
                let Some(mut chain) = queue.pop_descriptor_chain(&mem) else {
                    break;
                };
                budget -= 1;
                let head_index = chain.head_index();
                let used_len = server.handle_chain(&mem, &mut chain);
                let _ = queue.add_used(&mem, head_index, used_len);
                needs_interrupt = true;
            }
            if needs_interrupt {
                needs_interrupt |= queue.needs_notification(&mem).unwrap_or(true);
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

// Keep raw_errno_to_linux import cleanly used on platforms where libc::statvfs etc. map through it
const _: fn(i32) -> u32 = raw_errno_to_linux;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::virtio::p9_proto::{
        P9_DOTL_RDWR, P9_DOTL_TRUNC, P9_RLERROR, P9_VERSION_2000L,
    };
    use crate::system::backend::MockBackend;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn exec_control(srv: &mut P9Server, msg_type: u8, tag: u16, payload: &[u8]) -> (u8, Vec<u8>) {
        srv.req_buf.clear();
        srv.req_buf.extend_from_slice(payload);
        let len = match srv.dispatch_control(msg_type, tag, 65536) {
            Ok(l) => l,
            Err(e) => encode_rlerror(&mut srv.resp_buf, tag, e),
        };
        let rtype = srv.resp_buf[4];
        (rtype, srv.resp_buf[P9_HDR_SIZE..len].to_vec())
    }

    #[test]
    fn test_virtio_9p_config_space() {
        let dir = TempDir::new().unwrap();
        let dev = Virtio9pDevice::<MockBackend>::new("host", dir.path().to_path_buf()).unwrap();
        assert_eq!(dev.device_type(), 9);
        dev.with_config(|cfg| {
            assert_ne!(cfg.device_features & (1 << VIRTIO_9P_F_MOUNT_TAG), 0);
            assert_ne!(cfg.device_features & (1 << VIRTIO_RING_F_INDIRECT_DESC), 0);
            assert_eq!(&cfg.config_space[0..2], &4u16.to_le_bytes());
            assert_eq!(&cfg.config_space[2..], b"host");
        });
    }

    #[test]
    fn test_p9_full_rw_lifecycle_and_root_confinement() {
        let dir = TempDir::new().unwrap();
        let mut srv = P9Server::new(dir.path().to_path_buf()).unwrap();

        // 1. Tversion
        let mut p = Vec::new();
        p.extend_from_slice(&P9_MAX_MSIZE.to_le_bytes());
        p.extend_from_slice(&(P9_VERSION_2000L.len() as u16).to_le_bytes());
        p.extend_from_slice(P9_VERSION_2000L.as_bytes());
        let (rtype, rbody) = exec_control(&mut srv, P9_TVERSION, 1, &p);
        assert_eq!(rtype, P9_RVERSION);
        let mut r = P9Reader::new(&rbody);
        assert_eq!(r.read_u32().unwrap(), P9_MAX_MSIZE);
        assert_eq!(r.read_str().unwrap(), P9_VERSION_2000L);

        // 2. Tattach fid=1
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes()); // fid
        p.extend_from_slice(&P9_NOFID.to_le_bytes()); // afid
        p.extend_from_slice(&0u16.to_le_bytes()); // uname
        p.extend_from_slice(&0u16.to_le_bytes()); // aname
        p.extend_from_slice(&0u32.to_le_bytes()); // n_uname
        let (rtype, _) = exec_control(&mut srv, P9_TATTACH, 2, &p);
        assert_eq!(rtype, P9_RATTACH);

        // 3. Attempt path traversal escape via Twalk("..", "..") -> must clamp to root
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes()); // fid
        p.extend_from_slice(&2u32.to_le_bytes()); // newfid
        p.extend_from_slice(&2u16.to_le_bytes()); // nwname = 2
        for comp in ["..", ".."] {
            p.extend_from_slice(&(comp.len() as u16).to_le_bytes());
            p.extend_from_slice(comp.as_bytes());
        }
        let (rtype, _) = exec_control(&mut srv, P9_TWALK, 3, &p);
        assert_eq!(rtype, P9_RWALK);
        assert_eq!(srv.fids.get(&2).unwrap().path, srv.root_dir());

        // 4. Tmkdir "sub" under root fid=1
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&3u16.to_le_bytes());
        p.extend_from_slice(b"sub");
        p.extend_from_slice(&0o755u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        let (rtype, _) = exec_control(&mut srv, P9_TMKDIR, 4, &p);
        assert_eq!(rtype, P9_RMKDIR);
        assert!(dir.path().join("sub").is_dir());

        // 5. Twalk fid=1 -> newfid=3 ["sub"], then Tlcreate "hello.txt"
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&3u32.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&3u16.to_le_bytes());
        p.extend_from_slice(b"sub");
        let (rtype, _) = exec_control(&mut srv, P9_TWALK, 5, &p);
        assert_eq!(rtype, P9_RWALK);

        p.clear();
        p.extend_from_slice(&3u32.to_le_bytes());
        p.extend_from_slice(&9u16.to_le_bytes());
        p.extend_from_slice(b"hello.txt");
        p.extend_from_slice(&(P9_DOTL_RDWR | P9_DOTL_TRUNC).to_le_bytes());
        p.extend_from_slice(&0o644u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        let (rtype, _) = exec_control(&mut srv, P9_TLCREATE, 6, &p);
        assert_eq!(rtype, P9_RLCREATE);

        // 6. Zero-copy Twrite + Tread via GuestMemoryMmap
        let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let payload_bytes = b"RenkuOS host drive zero-copy 9P2000.L test!";
        let mut twrite_hdr = [0u8; P9_HDR_SIZE + 16];
        let twrite_size = (twrite_hdr.len() + payload_bytes.len()) as u32;
        twrite_hdr[0..4].copy_from_slice(&twrite_size.to_le_bytes());
        twrite_hdr[4] = P9_TWRITE;
        twrite_hdr[5..7].copy_from_slice(&7u16.to_le_bytes());
        twrite_hdr[7..11].copy_from_slice(&3u32.to_le_bytes()); // fid=3
        twrite_hdr[11..19].copy_from_slice(&0u64.to_le_bytes()); // offset=0
        twrite_hdr[19..23].copy_from_slice(&(payload_bytes.len() as u32).to_le_bytes());
        mem.write_slice(&twrite_hdr, GuestAddress(0x1000)).unwrap();
        mem.write_slice(payload_bytes, GuestAddress(0x2000))
            .unwrap();

        srv.out_segs = vec![
            DescSeg {
                addr: GuestAddress(0x1000),
                len: twrite_hdr.len(),
            },
            DescSeg {
                addr: GuestAddress(0x2000),
                len: payload_bytes.len(),
            },
        ];
        srv.in_segs = vec![DescSeg {
            addr: GuestAddress(0x3000),
            len: 64,
        }];
        let used = srv.handle_twrite_zerocopy(&mem, 7);
        assert_eq!(used, 11);
        let mut rwrite = [0u8; 11];
        mem.read_slice(&mut rwrite, GuestAddress(0x3000)).unwrap();
        assert_eq!(rwrite[4], P9_RWRITE);
        assert_eq!(
            u32::from_le_bytes([rwrite[7], rwrite[8], rwrite[9], rwrite[10]]) as usize,
            payload_bytes.len()
        );

        // Verify zero-copy Tread reads the exact bytes back into a separate guest page
        let mut tread_hdr = [0u8; P9_HDR_SIZE + 16];
        let tread_len = tread_hdr.len() as u32;
        tread_hdr[0..4].copy_from_slice(&tread_len.to_le_bytes());
        tread_hdr[4] = P9_TREAD;
        tread_hdr[5..7].copy_from_slice(&8u16.to_le_bytes());
        tread_hdr[7..11].copy_from_slice(&3u32.to_le_bytes()); // fid=3
        tread_hdr[11..19].copy_from_slice(&0u64.to_le_bytes()); // offset=0
        tread_hdr[19..23].copy_from_slice(&128u32.to_le_bytes()); // count=128
        mem.write_slice(&tread_hdr, GuestAddress(0x4000)).unwrap();
        srv.out_segs = vec![DescSeg {
            addr: GuestAddress(0x4000),
            len: tread_hdr.len(),
        }];
        srv.in_segs = vec![
            DescSeg {
                addr: GuestAddress(0x5000),
                len: 11,
            },
            DescSeg {
                addr: GuestAddress(0x6000),
                len: 128,
            },
        ];
        let used_rd = srv.handle_tread_zerocopy(&mem, 8);
        assert_eq!(used_rd as usize, 11 + payload_bytes.len());
        let mut read_back = vec![0u8; payload_bytes.len()];
        mem.read_slice(&mut read_back, GuestAddress(0x6000))
            .unwrap();
        assert_eq!(&read_back, payload_bytes);

        // Verify host filesystem actually holds the written data
        assert_eq!(
            fs::read(dir.path().join("sub/hello.txt")).unwrap(),
            payload_bytes
        );

        // 7. Treaddir on root returns ".", "..", "sub"
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&4096u32.to_le_bytes());
        let (rtype, rbody) = exec_control(&mut srv, P9_TREADDIR, 9, &p);
        assert_eq!(rtype, P9_RREADDIR);
        let mut dr = P9Reader::new(&rbody);
        let dcount = dr.read_u32().unwrap() as usize;
        assert!(dcount > 0);

        // 8. Reject invalid slash in mkdir name
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&4u16.to_le_bytes());
        p.extend_from_slice(b"a/b/");
        p.extend_from_slice(&0o755u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        let (rtype, _) = exec_control(&mut srv, P9_TMKDIR, 10, &p);
        assert_eq!(rtype, P9_RLERROR);
    }

    #[test]
    fn test_p9_scatter_gather_multipage_and_readdir_pagination() {
        let dir = TempDir::new().unwrap();
        let mut srv = P9Server::new(dir.path().to_path_buf()).unwrap();

        // Tattach fid=1
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&P9_NOFID.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TATTACH, 1, &p).0, P9_RATTACH);

        // Create 150 files to stress paginated Treaddir across small response buffers
        for i in 0..150u32 {
            fs::write(dir.path().join(format!("f_{i:03}.txt")), format!("v{i}")).unwrap();
        }
        let mut seen = Vec::new();
        let mut offset = 0u64;
        loop {
            p.clear();
            p.extend_from_slice(&1u32.to_le_bytes());
            p.extend_from_slice(&offset.to_le_bytes());
            p.extend_from_slice(&512u32.to_le_bytes()); // Small 512-byte chunk forces many pages
            let (rtype, rbody) = exec_control(&mut srv, P9_TREADDIR, 2, &p);
            assert_eq!(rtype, P9_RREADDIR);
            let mut r = P9Reader::new(&rbody);
            let count = r.read_u32().unwrap() as usize;
            if count == 0 {
                break;
            }
            let end_pos = 4 + count;
            let mut sub = P9Reader::new(&rbody[4..end_pos]);
            while let Ok(_qt) = sub.read_u8() {
                let _ver = sub.read_u32().unwrap();
                let _path = sub.read_u64().unwrap();
                offset = sub.read_u64().unwrap();
                let _dtype = sub.read_u8().unwrap();
                let name = sub.read_str().unwrap().to_string();
                seen.push(name);
            }
        }
        assert_eq!(seen.len(), 152); // "." + ".." + 150 files
        assert!(seen.contains(&".".to_string()));
        assert!(seen.contains(&"..".to_string()));
        assert!(seen.contains(&"f_149.txt".to_string()));

        // Multi-segment zero-copy scatter-gather Twrite (4 disjoint 4 KiB pages = 16 KiB) + Tread
        let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        // Walk & create big.bin on fid=10
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&10u32.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TWALK, 3, &p).0, P9_RWALK);

        p.clear();
        p.extend_from_slice(&10u32.to_le_bytes());
        p.extend_from_slice(&7u16.to_le_bytes());
        p.extend_from_slice(b"big.bin");
        p.extend_from_slice(&(P9_DOTL_RDWR | P9_DOTL_TRUNC).to_le_bytes());
        p.extend_from_slice(&0o644u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TLCREATE, 4, &p).0, P9_RLCREATE);

        let total = 16384usize;
        let expected: Vec<u8> = (0..total).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let mut twrite_hdr = [0u8; P9_HDR_SIZE + 16];
        let tw_sz = (twrite_hdr.len() + total) as u32;
        twrite_hdr[0..4].copy_from_slice(&tw_sz.to_le_bytes());
        twrite_hdr[4] = P9_TWRITE;
        twrite_hdr[5..7].copy_from_slice(&5u16.to_le_bytes());
        twrite_hdr[7..11].copy_from_slice(&10u32.to_le_bytes());
        twrite_hdr[11..19].copy_from_slice(&0u64.to_le_bytes());
        twrite_hdr[19..23].copy_from_slice(&(total as u32).to_le_bytes());
        mem.write_slice(&twrite_hdr, GuestAddress(0x1000)).unwrap();

        let src_pages = [0x4000u64, 0x8000, 0xC000, 0x10000];
        srv.out_segs = vec![DescSeg {
            addr: GuestAddress(0x1000),
            len: twrite_hdr.len(),
        }];
        for (i, &gpa) in src_pages.iter().enumerate() {
            mem.write_slice(&expected[i * 4096..(i + 1) * 4096], GuestAddress(gpa))
                .unwrap();
            srv.out_segs.push(DescSeg {
                addr: GuestAddress(gpa),
                len: 4096,
            });
        }
        srv.in_segs = vec![DescSeg {
            addr: GuestAddress(0x2000),
            len: 64,
        }];
        assert_eq!(srv.handle_twrite_zerocopy(&mem, 5), 11);

        // Scatter-read back into 4 completely different guest pages
        let mut tread_hdr = [0u8; P9_HDR_SIZE + 16];
        let tr_sz = tread_hdr.len() as u32;
        tread_hdr[0..4].copy_from_slice(&tr_sz.to_le_bytes());
        tread_hdr[4] = P9_TREAD;
        tread_hdr[5..7].copy_from_slice(&6u16.to_le_bytes());
        tread_hdr[7..11].copy_from_slice(&10u32.to_le_bytes());
        tread_hdr[11..19].copy_from_slice(&0u64.to_le_bytes());
        tread_hdr[19..23].copy_from_slice(&(total as u32).to_le_bytes());
        mem.write_slice(&tread_hdr, GuestAddress(0x3000)).unwrap();

        let dst_pages = [0x20000u64, 0x24000, 0x28000, 0x2C000];
        srv.out_segs = vec![DescSeg {
            addr: GuestAddress(0x3000),
            len: tread_hdr.len(),
        }];
        srv.in_segs = vec![DescSeg {
            addr: GuestAddress(0x18000),
            len: 11,
        }];
        for &gpa in &dst_pages {
            srv.in_segs.push(DescSeg {
                addr: GuestAddress(gpa),
                len: 4096,
            });
        }
        assert_eq!(srv.handle_tread_zerocopy(&mem, 6) as usize, 11 + total);

        let mut actual = vec![0u8; total];
        for (i, &gpa) in dst_pages.iter().enumerate() {
            mem.read_slice(&mut actual[i * 4096..(i + 1) * 4096], GuestAddress(gpa))
                .unwrap();
        }
        assert_eq!(actual, expected);

        // Tstatfs + Tsetattr truncate + Tfsync
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TSTATFS, 7, &p).0, P9_RSTATFS);

        p.clear();
        p.extend_from_slice(&10u32.to_le_bytes());
        p.extend_from_slice(&P9_SETATTR_SIZE.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes()); // mode
        p.extend_from_slice(&0u32.to_le_bytes()); // uid
        p.extend_from_slice(&0u32.to_le_bytes()); // gid
        p.extend_from_slice(&1234u64.to_le_bytes()); // size
        p.extend_from_slice(&[0u8; 32]); // times
        assert_eq!(exec_control(&mut srv, P9_TSETATTR, 8, &p).0, P9_RSETATTR);
        assert_eq!(
            fs::metadata(dir.path().join("big.bin")).unwrap().len(),
            1234
        );

        p.clear();
        p.extend_from_slice(&10u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TFSYNC, 9, &p).0, P9_RFSYNC);
    }

    #[test]
    fn test_p9_symlink_cannot_escape_root_and_dir_write_rejected() {
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"top-secret").unwrap();

        let shared = TempDir::new().unwrap();
        symlink(outside.path(), shared.path().join("escape_dir")).unwrap();
        symlink(&secret, shared.path().join("escape_file")).unwrap();

        let mut srv = P9Server::new(shared.path().to_path_buf()).unwrap();

        // Tattach fid=1
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&P9_NOFID.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TATTACH, 1, &p).0, P9_RATTACH);

        // Opening root directory for write must fail with EISDIR
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&P9_DOTL_RDWR.to_le_bytes());
        let (rtype, body) = exec_control(&mut srv, P9_TLOPEN, 2, &p);
        assert_eq!(rtype, P9_RLERROR);
        assert_eq!(P9Reader::new(&body).read_u32().unwrap(), LINUX_EISDIR);

        // Walking THROUGH a symlink ("escape_dir" -> "secret.txt") must stop at symlink (nwqid=1),
        // never installing newfid or revealing the outside file
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&2u32.to_le_bytes());
        p.extend_from_slice(&2u16.to_le_bytes());
        for comp in ["escape_dir", "secret.txt"] {
            p.extend_from_slice(&(comp.len() as u16).to_le_bytes());
            p.extend_from_slice(comp.as_bytes());
        }
        let (rtype, body) = exec_control(&mut srv, P9_TWALK, 3, &p);
        assert_eq!(rtype, P9_RWALK);
        assert_eq!(P9Reader::new(&body).read_u16().unwrap(), 1);
        assert!(!srv.fids.contains_key(&2));

        // Walking to "escape_file" itself succeeds (so Treadlink works), but Tlopen must fail with ELOOP
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&3u32.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&11u16.to_le_bytes());
        p.extend_from_slice(b"escape_file");
        assert_eq!(exec_control(&mut srv, P9_TWALK, 4, &p).0, P9_RWALK);

        p.clear();
        p.extend_from_slice(&3u32.to_le_bytes());
        p.extend_from_slice(&P9_DOTL_RDONLY.to_le_bytes());
        let (rtype, body) = exec_control(&mut srv, P9_TLOPEN, 5, &p);
        assert_eq!(rtype, P9_RLERROR);
        assert_eq!(P9Reader::new(&body).read_u32().unwrap(), LINUX_ELOOP);

        // Tsetattr truncate on symlink must also fail with ELOOP (not modify outside secret)
        p.clear();
        p.extend_from_slice(&3u32.to_le_bytes());
        p.extend_from_slice(&P9_SETATTR_SIZE.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&[0u8; 32]);
        let (rtype, body) = exec_control(&mut srv, P9_TSETATTR, 6, &p);
        assert_eq!(rtype, P9_RLERROR);
        assert_eq!(P9Reader::new(&body).read_u32().unwrap(), LINUX_ELOOP);
        assert_eq!(fs::read(&secret).unwrap(), b"top-secret");

        // Walking to "escape_dir" symlink fid=4: Tlcreate, Treaddir, Tmkdir on symlink fid MUST fail
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&4u32.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&10u16.to_le_bytes());
        p.extend_from_slice(b"escape_dir");
        assert_eq!(exec_control(&mut srv, P9_TWALK, 7, &p).0, P9_RWALK);

        p.clear();
        p.extend_from_slice(&4u32.to_le_bytes());
        p.extend_from_slice(&8u16.to_le_bytes());
        p.extend_from_slice(b"pwn2.txt");
        p.extend_from_slice(&(P9_DOTL_RDWR | P9_DOTL_TRUNC).to_le_bytes());
        p.extend_from_slice(&0o644u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TLCREATE, 8, &p).0, P9_RLERROR);
        assert!(!outside.path().join("pwn2.txt").exists());

        p.clear();
        p.extend_from_slice(&4u32.to_le_bytes());
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&4096u32.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TREADDIR, 9, &p).0, P9_RLERROR);

        // Stale ancestor swap: walk to a/target, replace a with symlink -> outside, Tlopen MUST fail
        fs::create_dir_all(shared.path().join("a")).unwrap();
        fs::write(shared.path().join("a/secret.txt"), b"inside").unwrap();
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&5u32.to_le_bytes());
        p.extend_from_slice(&2u16.to_le_bytes());
        for comp in ["a", "secret.txt"] {
            p.extend_from_slice(&(comp.len() as u16).to_le_bytes());
            p.extend_from_slice(comp.as_bytes());
        }
        assert_eq!(exec_control(&mut srv, P9_TWALK, 10, &p).0, P9_RWALK);
        fs::remove_dir_all(shared.path().join("a")).unwrap();
        symlink(outside.path(), shared.path().join("a")).unwrap();
        p.clear();
        p.extend_from_slice(&5u32.to_le_bytes());
        p.extend_from_slice(&P9_DOTL_RDONLY.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TLOPEN, 11, &p).0, P9_RLERROR);

        // FIFO open MUST fail non-blockingly instead of hanging VMM
        let fifo_path = shared.path().join("pipe_test");
        let cfifo = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o644) }, 0);
        p.clear();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&6u32.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&9u16.to_le_bytes());
        p.extend_from_slice(b"pipe_test");
        assert_eq!(exec_control(&mut srv, P9_TWALK, 12, &p).0, P9_RWALK);
        p.clear();
        p.extend_from_slice(&6u32.to_le_bytes());
        p.extend_from_slice(&P9_DOTL_RDONLY.to_le_bytes());
        assert_eq!(exec_control(&mut srv, P9_TLOPEN, 13, &p).0, P9_RLERROR);
    }

    #[test]
    fn test_p9_remap_root_id_maps_zero_and_preserves_other_ids() {
        let dir = tempfile::tempdir().unwrap();
        let mut srv = P9Server::new(dir.path().to_path_buf()).unwrap();
        assert_eq!(srv.map_host_ids(0, 0), (0, 0));
        srv.remap_root_id = Some((1000, 1000));
        assert_eq!(srv.map_host_ids(0, 0), (1000, 1000));
        assert_eq!(srv.map_host_ids(500, 0), (500, 1000));
        assert_eq!(srv.unmap_guest_ids(1000, 1000), (0, 0));
        assert_eq!(srv.unmap_guest_ids(2000, 1000), (2000, 0));
    }
}
