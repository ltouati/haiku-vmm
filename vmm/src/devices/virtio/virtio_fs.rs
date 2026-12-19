// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 Filesystem Device (`DeviceType::Fs = 26`, Slot 10, IRQ 11, MMIO BAR0 `0xE000_8000`)
//! speaking FUSE v7 over virtqueues (`hiprio` = 0, `requestq` = 1) with strict root confinement.

use std::borrow::{Borrow, BorrowMut};
use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_ring::{VIRTIO_RING_F_INDIRECT_DESC, VRING_DESC_F_WRITE};
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};
use vm_memory::{Bytes, GuestMemoryMmap};
use zerocopy::AsBytes;

use crate::devices::pic::Pic;
use crate::devices::virtio::fs_confinement::{
    ConfinedRoot, HOST_UTIME_NOW, HOST_UTIME_OMIT, SAFE_DIR_MODE_MASK, SAFE_FILE_MODE_MASK,
    StatMeta, fstat_fd, remap_root_ids,
};
use crate::devices::virtio::fuse_proto::{
    FATTR_ATIME, FATTR_ATIME_NOW, FATTR_MODE, FATTR_MTIME, FATTR_MTIME_NOW, FATTR_SIZE,
    FUSE_ACCESS, FUSE_ASYNC_READ, FUSE_ATOMIC_O_TRUNC, FUSE_BATCH_FORGET, FUSE_BIG_WRITES,
    FUSE_CACHE_SYMLINKS, FUSE_CREATE, FUSE_DESTROY, FUSE_DO_READDIRPLUS, FUSE_DONT_MASK,
    FUSE_FALLOCATE, FUSE_FLUSH, FUSE_FORGET, FUSE_FSYNC, FUSE_FSYNCDIR, FUSE_GETATTR, FUSE_INIT,
    FUSE_INTERRUPT, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_LINK, FUSE_LOOKUP,
    FUSE_LSEEK, FUSE_MAX_PAGES, FUSE_MKDIR, FUSE_OPEN, FUSE_OPENDIR, FUSE_PARALLEL_DIROPS,
    FUSE_READ, FUSE_READDIR, FUSE_READDIRPLUS, FUSE_READDIRPLUS_AUTO, FUSE_READLINK, FUSE_RELEASE,
    FUSE_RELEASEDIR, FUSE_RENAME, FUSE_RENAME2, FUSE_RMDIR, FUSE_ROOT_ID, FUSE_SETATTR,
    FUSE_STATFS, FUSE_SYMLINK, FUSE_SYNCFS, FUSE_UNLINK, FUSE_WRITE, FuseAttr, FuseAttrOut,
    FuseBatchForgetIn, FuseCreateIn, FuseDirent, FuseEntryOut, FuseFallocateIn, FuseFlushIn,
    FuseForgetIn, FuseForgetOne, FuseFsyncIn, FuseGetattrIn, FuseInHeader, FuseInitIn, FuseInitOut,
    FuseKstatfs, FuseLinkIn, FuseLseekIn, FuseLseekOut, FuseMkdirIn, FuseOpenIn, FuseOpenOut,
    FuseReadIn, FuseReleaseIn, FuseRename2In, FuseRenameIn, FuseSetattrIn, FuseWriteIn,
    FuseWriteOut, LINUX_EBADF, LINUX_EINVAL, LINUX_ENOENT, LINUX_ENOMEM, LINUX_ENOSYS,
    LINUX_EOPNOTSUPP, LINUX_EPERM, LINUX_RENAME_NOREPLACE, build_error_reply, build_ok_reply,
    fuse_rec_align, io_err_to_linux_errno, read_cstr, read_struct,
};
use crate::devices::virtio::msix::MsixConfig;
use crate::devices::virtio::p9_proto::p9_flags_to_host_open;
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{DeviceType, signal_virtio_queue_interrupt};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;
use crate::telemetry::VmmTelemetry;

pub const VIRTIO_FS_HIPRIO_Q: usize = 0;
pub const VIRTIO_FS_REQUEST_Q: usize = 1;

const FS_QUEUE_SIZE: u16 = 256;
const MAX_DESCS_PER_CHAIN: usize = 512;
const MAX_REQ_BYTES: usize = 1024 * 1024 + 4096;
const MAX_IO_BYTES: usize = 1024 * 1024;
const MAX_WRITE_ADVERTISED: u32 = 256 * 1024;
const MAX_PAGES_ADVERTISED: u16 = 64;
const MAX_INODES: usize = 65_536;
const MAX_OPEN_HANDLES: usize = 1_024;
const MAX_OPEN_FILES: usize = 256;
const MAX_DIR_ENTRIES: usize = 16_384;
const MAX_TOTAL_DIR_CACHE_ENTRIES: usize = 65_536;
const FATTR_FH: u32 = 1 << 6;

struct InodeEntry {
    path: PathBuf,
    nlookup: u64,
}

enum OpenHandle {
    File {
        file: File,
        nodeid: u64,
    },
    Dir {
        dir_path: PathBuf,
        entries: Vec<(String, StatMeta)>,
    },
}

struct FsServerState {
    root: ConfinedRoot,
    inodes: HashMap<u64, InodeEntry>,
    path_to_nodeid: HashMap<PathBuf, u64>,
    next_nodeid: u64,
    handles: HashMap<u64, OpenHandle>,
    open_file_count: usize,
    total_dir_cache_entries: usize,
    next_fh: u64,
    /// Guest `(uid, gid)` that host `uid=0` / `gid=0` is reported as (see
    /// `VirtioFsDevice::set_remap_root_id`).
    remap_root_id: Option<(u32, u32)>,
}

impl FsServerState {
    fn new(root_dir: PathBuf) -> anyhow::Result<Self> {
        let root = ConfinedRoot::open(root_dir)?;
        let root_path = root.root_path().to_path_buf();
        let mut inodes = HashMap::new();
        let mut path_to_nodeid = HashMap::new();
        inodes.insert(
            FUSE_ROOT_ID,
            InodeEntry {
                path: root_path.clone(),
                nlookup: u64::MAX,
            },
        );
        path_to_nodeid.insert(root_path, FUSE_ROOT_ID);
        Ok(Self {
            root,
            inodes,
            path_to_nodeid,
            next_nodeid: FUSE_ROOT_ID + 1,
            handles: HashMap::new(),
            open_file_count: 0,
            total_dir_cache_entries: 0,
            next_fh: 1,
            remap_root_id: None,
        })
    }

    fn root_dir(&self) -> &Path {
        self.root.root_path()
    }

    fn reset(&mut self) {
        self.handles.clear();
        self.open_file_count = 0;
        self.total_dir_cache_entries = 0;
        self.inodes.clear();
        self.path_to_nodeid.clear();
        let root_path = self.root_dir().to_path_buf();
        self.inodes.insert(
            FUSE_ROOT_ID,
            InodeEntry {
                path: root_path.clone(),
                nlookup: u64::MAX,
            },
        );
        self.path_to_nodeid.insert(root_path, FUSE_ROOT_ID);
        self.next_nodeid = FUSE_ROOT_ID + 1;
        self.next_fh = 1;
    }

    fn is_valid_name(name: &str) -> bool {
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\0')
    }

    fn path_for_node(&self, nodeid: u64) -> Result<PathBuf, i32> {
        self.inodes
            .get(&nodeid)
            .map(|e| e.path.clone())
            .ok_or(LINUX_ENOENT)
    }

    fn resolve_child(&self, parent_id: u64, name: &str) -> Result<PathBuf, i32> {
        if !Self::is_valid_name(name) {
            return Err(LINUX_EPERM);
        }
        let parent_path = if parent_id == FUSE_ROOT_ID {
            self.root_dir().to_path_buf()
        } else {
            self.path_for_node(parent_id)?
        };
        if !parent_path.starts_with(self.root_dir()) {
            return Err(LINUX_EPERM);
        }
        // Verify parent_path is a real confined directory with no symlink ancestors.
        let parent_meta = self
            .root
            .lstat(&parent_path)
            .map_err(|e| io_err_to_linux_errno(&e))?;
        if !parent_meta.is_dir() {
            return Err(LINUX_EPERM);
        }
        Ok(parent_path.join(name))
    }

    fn get_or_insert_node(&mut self, path: PathBuf, inc_lookup: u64) -> Result<u64, i32> {
        if let Some(&id) = self.path_to_nodeid.get(&path) {
            if let Some(entry) = self.inodes.get_mut(&id) {
                entry.nlookup = entry.nlookup.saturating_add(inc_lookup);
            }
            return Ok(id);
        }
        if self.inodes.len() >= MAX_INODES {
            return Err(LINUX_ENOMEM);
        }
        let id = self.next_nodeid;
        self.next_nodeid = self.next_nodeid.wrapping_add(1).max(FUSE_ROOT_ID + 1);
        self.path_to_nodeid.insert(path.clone(), id);
        self.inodes.insert(
            id,
            InodeEntry {
                path,
                nlookup: inc_lookup,
            },
        );
        Ok(id)
    }

    fn forget_node(&mut self, nodeid: u64, nlookup: u64) {
        if nodeid == FUSE_ROOT_ID {
            return;
        }
        let remove_path = if let Some(entry) = self.inodes.get_mut(&nodeid) {
            entry.nlookup = entry.nlookup.saturating_sub(nlookup);
            if entry.nlookup == 0 {
                Some(entry.path.clone())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(path) = remove_path {
            self.inodes.remove(&nodeid);
            if self.path_to_nodeid.get(&path) == Some(&nodeid) {
                self.path_to_nodeid.remove(&path);
            }
        }
    }

    fn alloc_fh(&mut self, handle: OpenHandle) -> Result<u64, i32> {
        if self.handles.len() >= MAX_OPEN_HANDLES {
            return Err(LINUX_ENOMEM);
        }
        match &handle {
            OpenHandle::File { .. } => {
                if self.open_file_count >= MAX_OPEN_FILES {
                    return Err(LINUX_ENOMEM);
                }
                self.open_file_count += 1;
            }
            OpenHandle::Dir { entries, .. } => {
                self.total_dir_cache_entries += entries.len();
            }
        }
        let fh = self.next_fh;
        self.next_fh = self.next_fh.wrapping_add(1).max(1);
        self.handles.insert(fh, handle);
        Ok(fh)
    }

    fn release_fh(&mut self, fh: u64) {
        if let Some(old) = self.handles.remove(&fh) {
            match old {
                OpenHandle::File { .. } => {
                    self.open_file_count = self.open_file_count.saturating_sub(1);
                }
                OpenHandle::Dir { entries, .. } => {
                    self.total_dir_cache_entries =
                        self.total_dir_cache_entries.saturating_sub(entries.len());
                }
            }
        }
    }

    fn stat_to_attr(&self, meta: &StatMeta) -> FuseAttr {
        let (uid, gid) = remap_root_ids(self.remap_root_id, meta.uid, meta.gid);
        FuseAttr {
            ino: meta.ino,
            size: meta.size,
            blocks: meta.blocks,
            atime: meta.atime as u64,
            mtime: meta.mtime as u64,
            ctime: meta.ctime as u64,
            atimensec: meta.atime_nsec as u32,
            mtimensec: meta.mtime_nsec as u32,
            ctimensec: meta.ctime_nsec as u32,
            mode: meta.mode,
            nlink: meta.nlink as u32,
            uid,
            gid,
            rdev: meta.rdev as u32,
            blksize: (meta.blksize as u32).max(4096),
            flags: 0,
        }
    }

    fn mode_to_dirent_type(mode: u32) -> u32 {
        (mode & 0o170000) >> 12
    }

    fn make_entry_out_with_meta(
        &mut self,
        path: PathBuf,
        meta: &StatMeta,
        inc_lookup: u64,
    ) -> Result<FuseEntryOut, i32> {
        let nodeid = self.get_or_insert_node(path, inc_lookup)?;
        Ok(FuseEntryOut {
            nodeid,
            generation: 0,
            entry_valid: 1,
            attr_valid: 1,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr: self.stat_to_attr(meta),
        })
    }

    fn make_entry_out(&mut self, path: PathBuf, inc_lookup: u64) -> Result<FuseEntryOut, i32> {
        let meta = self
            .root
            .lstat(&path)
            .map_err(|e| io_err_to_linux_errno(&e))?;
        self.make_entry_out_with_meta(path, &meta, inc_lookup)
    }

    fn dispatch(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        let (hdr, body) = read_struct::<FuseInHeader>(req)?;
        let unique = hdr.unique;

        match hdr.opcode {
            FUSE_FORGET => {
                if let Some((f_in, _)) = read_struct::<FuseForgetIn>(body) {
                    self.forget_node(hdr.nodeid, f_in.nlookup);
                }
                None
            }
            FUSE_BATCH_FORGET => {
                if let Some((bf_in, mut rest)) = read_struct::<FuseBatchForgetIn>(body) {
                    let count = (bf_in.count as usize).min(rest.len() / 16);
                    for _ in 0..count {
                        if let Some((one, next)) = read_struct::<FuseForgetOne>(rest) {
                            self.forget_node(one.nodeid, one.nlookup);
                            rest = next;
                        } else {
                            break;
                        }
                    }
                }
                None
            }
            FUSE_INTERRUPT => None,
            FUSE_INIT => Some(self.op_init(unique, body)),
            FUSE_DESTROY => {
                self.reset();
                Some(build_ok_reply(unique, &[]))
            }
            FUSE_LOOKUP => Some(self.op_lookup(unique, hdr.nodeid, body)),
            FUSE_GETATTR => Some(self.op_getattr(unique, hdr.nodeid, body)),
            FUSE_SETATTR => Some(self.op_setattr(unique, hdr.nodeid, body)),
            FUSE_READLINK => Some(self.op_readlink(unique, hdr.nodeid)),
            FUSE_SYMLINK => Some(self.op_symlink(unique, hdr.nodeid, body)),
            FUSE_MKDIR => Some(self.op_mkdir(unique, hdr.nodeid, body)),
            FUSE_UNLINK => Some(self.op_unlink(unique, hdr.nodeid, body)),
            FUSE_RMDIR => Some(self.op_rmdir(unique, hdr.nodeid, body)),
            FUSE_RENAME => Some(self.op_rename(unique, hdr.nodeid, body, false)),
            FUSE_RENAME2 => Some(self.op_rename(unique, hdr.nodeid, body, true)),
            FUSE_LINK => Some(self.op_link(unique, hdr.nodeid, body)),
            FUSE_OPEN => Some(self.op_open(unique, hdr.nodeid, body)),
            FUSE_CREATE => Some(self.op_create(unique, hdr.nodeid, body)),
            FUSE_READ => Some(self.op_read(unique, body)),
            FUSE_WRITE => Some(self.op_write(unique, body)),
            FUSE_FLUSH => Some(self.op_flush(unique, body)),
            FUSE_RELEASE => Some(self.op_release(unique, body)),
            FUSE_FSYNC | FUSE_FSYNCDIR => Some(self.op_fsync(unique, body)),
            FUSE_OPENDIR => Some(self.op_opendir(unique, hdr.nodeid)),
            FUSE_READDIR => Some(self.op_readdir(unique, body, false)),
            FUSE_READDIRPLUS => Some(self.op_readdir(unique, body, true)),
            FUSE_RELEASEDIR => Some(self.op_release(unique, body)),
            FUSE_STATFS => Some(self.op_statfs(unique)),
            FUSE_ACCESS | FUSE_SYNCFS => Some(build_ok_reply(unique, &[])),
            FUSE_FALLOCATE => Some(self.op_fallocate(unique, body)),
            FUSE_LSEEK => Some(self.op_lseek(unique, body)),
            _ => Some(build_error_reply(unique, LINUX_ENOSYS)),
        }
    }

    fn op_init(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let (minor, req_flags, max_readahead) =
            if let Some((init_in, _)) = read_struct::<FuseInitIn>(body) {
                (init_in.minor, init_in.flags, init_in.max_readahead)
            } else if body.len() >= 16 {
                let minor = u32::from_le_bytes(body[4..8].try_into().unwrap_or([0; 4]));
                let ra = u32::from_le_bytes(body[8..12].try_into().unwrap_or([0; 4]));
                let fl = u32::from_le_bytes(body[12..16].try_into().unwrap_or([0; 4]));
                (minor, fl, ra)
            } else {
                return build_error_reply(unique, LINUX_EINVAL);
            };

        let supported = FUSE_ASYNC_READ
            | FUSE_ATOMIC_O_TRUNC
            | FUSE_BIG_WRITES
            | FUSE_DONT_MASK
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_PARALLEL_DIROPS
            | FUSE_MAX_PAGES
            | FUSE_CACHE_SYMLINKS;

        let out = FuseInitOut {
            major: FUSE_KERNEL_VERSION,
            minor: minor.min(FUSE_KERNEL_MINOR_VERSION),
            max_readahead: max_readahead.min(128 * 1024),
            flags: req_flags & supported,
            max_background: 16,
            congestion_threshold: 12,
            max_write: MAX_WRITE_ADVERTISED,
            time_gran: 1,
            max_pages: MAX_PAGES_ADVERTISED,
            map_alignment: 0,
            flags2: 0,
            unused: [0; 7],
        };
        build_ok_reply(unique, out.as_bytes())
    }

    fn op_lookup(&mut self, unique: u64, parent_id: u64, body: &[u8]) -> Vec<u8> {
        let Some((name, _)) = read_cstr(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let path = match self.resolve_child(parent_id, name) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        match self.make_entry_out(path, 1) {
            Ok(entry) => build_ok_reply(unique, entry.as_bytes()),
            Err(e) => build_error_reply(unique, e),
        }
    }

    fn op_getattr(&mut self, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let meta = if let Some((ga_in, _)) = read_struct::<FuseGetattrIn>(body)
            && (ga_in.getattr_flags & 1) != 0
            && let Some(OpenHandle::File {
                file: f,
                nodeid: hnode,
            }) = self.handles.get(&ga_in.fh)
            && *hnode == nodeid
        {
            fstat_fd(f.as_raw_fd())
        } else {
            let path = match self.path_for_node(nodeid) {
                Ok(p) => p,
                Err(e) => return build_error_reply(unique, e),
            };
            self.root.lstat(&path)
        };
        match meta {
            Ok(m) => {
                let out = FuseAttrOut {
                    attr_valid: 1,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: self.stat_to_attr(&m),
                };
                build_ok_reply(unique, out.as_bytes())
            }
            Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
        }
    }

    fn op_setattr(&mut self, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let Some((sa_in, _)) = read_struct::<FuseSetattrIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let path = match self.path_for_node(nodeid) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        let meta = match self.root.lstat(&path) {
            Ok(m) => m,
            Err(e) => return build_error_reply(unique, io_err_to_linux_errno(&e)),
        };

        if (sa_in.valid & FATTR_SIZE) != 0 {
            if meta.is_symlink() {
                return build_error_reply(unique, LINUX_EPERM);
            }
            let res = if (sa_in.valid & FATTR_FH) != 0
                && let Some(OpenHandle::File {
                    file: f,
                    nodeid: hnode,
                }) = self.handles.get(&sa_in.fh)
                && *hnode == nodeid
            {
                f.set_len(sa_in.size)
            } else {
                self.root
                    .open_regular_file(&path, libc::O_WRONLY, None)
                    .and_then(|f| f.set_len(sa_in.size))
            };
            if let Err(e) = res {
                return build_error_reply(unique, io_err_to_linux_errno(&e));
            }
        }

        if (sa_in.valid & FATTR_MODE) != 0 && !meta.is_symlink() {
            let mask = if meta.is_dir() {
                SAFE_DIR_MODE_MASK
            } else {
                SAFE_FILE_MODE_MASK
            };
            if let Err(e) = self.root.chmod(&path, sa_in.mode & mask) {
                return build_error_reply(unique, io_err_to_linux_errno(&e));
            }
        }

        if (sa_in.valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW)) != 0 {
            let atime = if (sa_in.valid & FATTR_ATIME_NOW) != 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_NOW,
                }
            } else if (sa_in.valid & FATTR_ATIME) != 0 {
                libc::timespec {
                    tv_sec: sa_in.atime as libc::time_t,
                    tv_nsec: sa_in.atimensec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_OMIT,
                }
            };
            let mtime = if (sa_in.valid & FATTR_MTIME_NOW) != 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_NOW,
                }
            } else if (sa_in.valid & FATTR_MTIME) != 0 {
                libc::timespec {
                    tv_sec: sa_in.mtime as libc::time_t,
                    tv_nsec: sa_in.mtimensec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: HOST_UTIME_OMIT,
                }
            };
            if let Err(e) = self.root.utimens(&path, [atime, mtime]) {
                return build_error_reply(unique, io_err_to_linux_errno(&e));
            }
        }

        match self.root.lstat(&path) {
            Ok(m) => {
                let out = FuseAttrOut {
                    attr_valid: 1,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: self.stat_to_attr(&m),
                };
                build_ok_reply(unique, out.as_bytes())
            }
            Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
        }
    }

    fn op_readlink(&mut self, unique: u64, nodeid: u64) -> Vec<u8> {
        let path = match self.path_for_node(nodeid) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        match self.root.readlink(&path) {
            Ok(target) => build_ok_reply(unique, &target),
            Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
        }
    }

    fn op_symlink(&mut self, unique: u64, parent_id: u64, body: &[u8]) -> Vec<u8> {
        let Some((name, rest)) = read_cstr(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some((target, _)) = read_cstr(rest) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let link_path = match self.resolve_child(parent_id, name) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        if let Err(e) = self.root.symlink(target, &link_path) {
            return build_error_reply(unique, io_err_to_linux_errno(&e));
        }
        match self.make_entry_out(link_path, 1) {
            Ok(entry) => build_ok_reply(unique, entry.as_bytes()),
            Err(e) => build_error_reply(unique, e),
        }
    }

    fn op_mkdir(&mut self, unique: u64, parent_id: u64, body: &[u8]) -> Vec<u8> {
        let Some((mk_in, rest)) = read_struct::<FuseMkdirIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some((name, _)) = read_cstr(rest) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let path = match self.resolve_child(parent_id, name) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        let mode = mk_in.mode & !mk_in.umask & SAFE_DIR_MODE_MASK;
        if let Err(e) = self.root.mkdir(&path, mode) {
            return build_error_reply(unique, io_err_to_linux_errno(&e));
        }
        match self.make_entry_out(path, 1) {
            Ok(entry) => build_ok_reply(unique, entry.as_bytes()),
            Err(e) => build_error_reply(unique, e),
        }
    }

    fn op_unlink(&mut self, unique: u64, parent_id: u64, body: &[u8]) -> Vec<u8> {
        let Some((name, _)) = read_cstr(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let path = match self.resolve_child(parent_id, name) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        match self.root.unlink(&path, false) {
            Ok(()) => {
                self.path_to_nodeid.remove(&path);
                build_ok_reply(unique, &[])
            }
            Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
        }
    }

    fn op_rmdir(&mut self, unique: u64, parent_id: u64, body: &[u8]) -> Vec<u8> {
        let Some((name, _)) = read_cstr(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let path = match self.resolve_child(parent_id, name) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        match self.root.unlink(&path, true) {
            Ok(()) => {
                self.path_to_nodeid.remove(&path);
                build_ok_reply(unique, &[])
            }
            Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
        }
    }

    fn op_rename(&mut self, unique: u64, olddir: u64, body: &[u8], is_v2: bool) -> Vec<u8> {
        let (newdir, flags, rest) = if is_v2 {
            let Some((r2, rest)) = read_struct::<FuseRename2In>(body) else {
                return build_error_reply(unique, LINUX_EINVAL);
            };
            (r2.newdir, r2.flags, rest)
        } else {
            let Some((r1, rest)) = read_struct::<FuseRenameIn>(body) else {
                return build_error_reply(unique, LINUX_EINVAL);
            };
            (r1.newdir, 0, rest)
        };
        if (flags & !LINUX_RENAME_NOREPLACE) != 0 {
            return build_error_reply(unique, LINUX_EINVAL);
        }
        let Some((oldname, rest2)) = read_cstr(rest) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some((newname, _)) = read_cstr(rest2) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let old_path = match self.resolve_child(olddir, oldname) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        let new_path = match self.resolve_child(newdir, newname) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        if let Err(e) =
            self.root
                .rename(&old_path, &new_path, (flags & LINUX_RENAME_NOREPLACE) != 0)
        {
            return build_error_reply(unique, io_err_to_linux_errno(&e));
        }
        // Rebase both the renamed node and any cached descendant paths (for directory renames).
        let affected: Vec<(u64, PathBuf, PathBuf)> = self
            .inodes
            .iter()
            .filter_map(|(&id, entry)| {
                let rel = entry.path.strip_prefix(&old_path).ok()?;
                let updated = if rel.as_os_str().is_empty() {
                    new_path.clone()
                } else {
                    new_path.join(rel)
                };
                Some((id, entry.path.clone(), updated))
            })
            .collect();
        for (id, old_p, new_p) in affected {
            self.path_to_nodeid.remove(&old_p);
            self.path_to_nodeid.insert(new_p.clone(), id);
            if let Some(entry) = self.inodes.get_mut(&id) {
                entry.path = new_p;
            }
        }
        build_ok_reply(unique, &[])
    }

    fn op_link(&mut self, unique: u64, newdir: u64, body: &[u8]) -> Vec<u8> {
        let Some((lk_in, rest)) = read_struct::<FuseLinkIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some((name, _)) = read_cstr(rest) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let old_path = match self.path_for_node(lk_in.oldnodeid) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        let new_path = match self.resolve_child(newdir, name) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        if let Err(e) = self.root.hard_link(&old_path, &new_path) {
            return build_error_reply(unique, io_err_to_linux_errno(&e));
        }
        match self.make_entry_out(new_path, 1) {
            Ok(entry) => build_ok_reply(unique, entry.as_bytes()),
            Err(e) => build_error_reply(unique, e),
        }
    }

    fn open_confined_file(
        &self,
        path: &Path,
        linux_flags: u32,
        create_mode: Option<u32>,
    ) -> Result<File, i32> {
        if self.handles.len() >= MAX_OPEN_HANDLES || self.open_file_count >= MAX_OPEN_FILES {
            return Err(LINUX_ENOMEM);
        }
        let host_flags = p9_flags_to_host_open(linux_flags);
        self.root
            .open_regular_file(path, host_flags, create_mode.map(|m| m & SAFE_FILE_MODE_MASK))
            .map_err(|e| io_err_to_linux_errno(&e))
    }

    fn op_open(&mut self, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let Some((open_in, _)) = read_struct::<FuseOpenIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let path = match self.path_for_node(nodeid) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        let file = match self.open_confined_file(&path, open_in.flags, None) {
            Ok(f) => f,
            Err(e) => return build_error_reply(unique, e),
        };
        match self.alloc_fh(OpenHandle::File { file, nodeid }) {
            Ok(fh) => {
                let out = FuseOpenOut {
                    fh,
                    open_flags: 0,
                    padding: 0,
                };
                build_ok_reply(unique, out.as_bytes())
            }
            Err(e) => build_error_reply(unique, e),
        }
    }

    fn op_create(&mut self, unique: u64, parent_id: u64, body: &[u8]) -> Vec<u8> {
        let Some((cr_in, rest)) = read_struct::<FuseCreateIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some((name, _)) = read_cstr(rest) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let path = match self.resolve_child(parent_id, name) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        let mode = cr_in.mode & !cr_in.umask & SAFE_FILE_MODE_MASK;
        let file = match self.open_confined_file(&path, cr_in.flags, Some(mode)) {
            Ok(f) => f,
            Err(e) => return build_error_reply(unique, e),
        };
        let fmeta = match fstat_fd(file.as_raw_fd()) {
            Ok(m) => m,
            Err(e) => return build_error_reply(unique, io_err_to_linux_errno(&e)),
        };
        let entry = match self.make_entry_out_with_meta(path, &fmeta, 1) {
            Ok(e) => e,
            Err(e) => return build_error_reply(unique, e),
        };
        let fh = match self.alloc_fh(OpenHandle::File {
            file,
            nodeid: entry.nodeid,
        }) {
            Ok(fh) => fh,
            Err(e) => {
                self.forget_node(entry.nodeid, 1);
                return build_error_reply(unique, e);
            }
        };
        let open_out = FuseOpenOut {
            fh,
            open_flags: 0,
            padding: 0,
        };
        let mut payload = Vec::with_capacity(
            std::mem::size_of::<FuseEntryOut>() + std::mem::size_of::<FuseOpenOut>(),
        );
        payload.extend_from_slice(entry.as_bytes());
        payload.extend_from_slice(open_out.as_bytes());
        build_ok_reply(unique, &payload)
    }

    fn op_read(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some((rd_in, _)) = read_struct::<FuseReadIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some(OpenHandle::File { file, .. }) = self.handles.get(&rd_in.fh) else {
            return build_error_reply(unique, LINUX_EBADF);
        };
        let to_read = (rd_in.size as usize).min(MAX_IO_BYTES);
        let mut buf = vec![0u8; to_read];
        match file.read_at(&mut buf, rd_in.offset) {
            Ok(n) => build_ok_reply(unique, &buf[..n]),
            Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
        }
    }

    fn op_write(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some((wr_in, data)) = read_struct::<FuseWriteIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some(OpenHandle::File { file, .. }) = self.handles.get(&wr_in.fh) else {
            return build_error_reply(unique, LINUX_EBADF);
        };
        let to_write = (wr_in.size as usize).min(data.len()).min(MAX_IO_BYTES);
        match file.write_at(&data[..to_write], wr_in.offset) {
            Ok(n) => {
                let out = FuseWriteOut {
                    size: n as u32,
                    padding: 0,
                };
                build_ok_reply(unique, out.as_bytes())
            }
            Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
        }
    }

    fn op_flush(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some((fl_in, _)) = read_struct::<FuseFlushIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        if !self.handles.contains_key(&fl_in.fh) {
            return build_error_reply(unique, LINUX_EBADF);
        }
        build_ok_reply(unique, &[])
    }

    fn op_release(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some((rel_in, _)) = read_struct::<FuseReleaseIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        self.release_fh(rel_in.fh);
        build_ok_reply(unique, &[])
    }

    fn op_fsync(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some((fs_in, _)) = read_struct::<FuseFsyncIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        match self.handles.get(&fs_in.fh) {
            Some(OpenHandle::File { file: f, .. }) => {
                let res = if (fs_in.fsync_flags & 1) != 0 {
                    f.sync_data()
                } else {
                    f.sync_all()
                };
                match res {
                    Ok(()) => build_ok_reply(unique, &[]),
                    Err(e) => build_error_reply(unique, io_err_to_linux_errno(&e)),
                }
            }
            Some(OpenHandle::Dir { .. }) => build_ok_reply(unique, &[]),
            None => build_error_reply(unique, LINUX_EBADF),
        }
    }

    fn op_opendir(&mut self, unique: u64, nodeid: u64) -> Vec<u8> {
        let path = match self.path_for_node(nodeid) {
            Ok(p) => p,
            Err(e) => return build_error_reply(unique, e),
        };
        let cur_meta = match self.root.lstat(&path) {
            Ok(m) if m.is_dir() => m,
            Ok(_) => return build_error_reply(unique, LINUX_EPERM),
            Err(e) => return build_error_reply(unique, io_err_to_linux_errno(&e)),
        };
        let budget = MAX_DIR_ENTRIES
            .min(MAX_TOTAL_DIR_CACHE_ENTRIES.saturating_sub(self.total_dir_cache_entries));
        if budget < 2 {
            return build_error_reply(unique, LINUX_ENOMEM);
        }
        let children = match self.root.read_dir_entries(&path, budget.saturating_sub(2)) {
            Ok(c) => c,
            Err(e) => return build_error_reply(unique, io_err_to_linux_errno(&e)),
        };
        let parent_path = if path == self.root_dir() {
            self.root_dir()
        } else {
            path.parent().unwrap_or(self.root_dir())
        };
        let parent_meta = self.root.lstat(parent_path).unwrap_or(cur_meta);
        let mut entries = Vec::with_capacity(children.len() + 2);
        entries.push((".".to_string(), cur_meta));
        entries.push(("..".to_string(), parent_meta));
        entries.extend(children);

        match self.alloc_fh(OpenHandle::Dir {
            dir_path: path,
            entries,
        }) {
            Ok(fh) => {
                let out = FuseOpenOut {
                    fh,
                    open_flags: 0,
                    padding: 0,
                };
                build_ok_reply(unique, out.as_bytes())
            }
            Err(e) => build_error_reply(unique, e),
        }
    }

    fn op_readdir(&mut self, unique: u64, body: &[u8], plus: bool) -> Vec<u8> {
        let Some((rd_in, _)) = read_struct::<FuseReadIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let max_len = (rd_in.size as usize).min(MAX_IO_BYTES);
        let min_rec = if plus {
            fuse_rec_align(
                std::mem::size_of::<FuseEntryOut>() + std::mem::size_of::<FuseDirent>() + 1,
            )
        } else {
            fuse_rec_align(std::mem::size_of::<FuseDirent>() + 1)
        };
        let max_page_items = (max_len / min_rec.max(1)).saturating_add(1);

        // Extract only the bounded slice needed for this page instead of cloning the full directory.
        let (dir_path, page_items): (PathBuf, Vec<(usize, String, StatMeta)>) =
            match self.handles.get(&rd_in.fh) {
                Some(OpenHandle::Dir { dir_path, entries }) => {
                    let start_idx = usize::try_from(rd_in.offset).unwrap_or(entries.len());
                    let items = entries
                        .iter()
                        .enumerate()
                        .skip(start_idx)
                        .take(max_page_items)
                        .map(|(i, (name, meta))| (i, name.clone(), *meta))
                        .collect();
                    (dir_path.clone(), items)
                }
                _ => return build_error_reply(unique, LINUX_EBADF),
            };

        let mut out = Vec::new();
        for (idx, name, meta) in page_items {
            let name_bytes = name.as_bytes();
            let dirent = FuseDirent {
                ino: meta.ino,
                off: (idx + 1) as u64,
                namelen: name_bytes.len() as u32,
                r#type: Self::mode_to_dirent_type(meta.mode),
            };

            if plus {
                let rec_len = fuse_rec_align(
                    std::mem::size_of::<FuseEntryOut>()
                        + std::mem::size_of::<FuseDirent>()
                        + name_bytes.len(),
                );
                if out.len() + rec_len > max_len {
                    break;
                }
                let entry_out = if name == "." || name == ".." {
                    FuseEntryOut {
                        nodeid: 0,
                        generation: 0,
                        entry_valid: 1,
                        attr_valid: 1,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr: self.stat_to_attr(&meta),
                    }
                } else {
                    let child_path = dir_path.join(&name);
                    match self.make_entry_out_with_meta(child_path, &meta, 1) {
                        Ok(e) => e,
                        Err(_) => continue,
                    }
                };
                out.extend_from_slice(entry_out.as_bytes());
                out.extend_from_slice(dirent.as_bytes());
                out.extend_from_slice(name_bytes);
                let pad = rec_len
                    - (std::mem::size_of::<FuseEntryOut>()
                        + std::mem::size_of::<FuseDirent>()
                        + name_bytes.len());
                out.resize(out.len() + pad, 0);
            } else {
                let rec_len = fuse_rec_align(std::mem::size_of::<FuseDirent>() + name_bytes.len());
                if out.len() + rec_len > max_len {
                    break;
                }
                out.extend_from_slice(dirent.as_bytes());
                out.extend_from_slice(name_bytes);
                let pad = rec_len - (std::mem::size_of::<FuseDirent>() + name_bytes.len());
                out.resize(out.len() + pad, 0);
            }
        }

        build_ok_reply(unique, &out)
    }

    #[allow(clippy::unnecessary_cast)]
    fn op_statfs(&mut self, unique: u64) -> Vec<u8> {
        let st = match self.root.statvfs() {
            Ok(s) => s,
            Err(e) => return build_error_reply(unique, io_err_to_linux_errno(&e)),
        };
        let kst = FuseKstatfs {
            blocks: st.f_blocks as u64,
            bfree: st.f_bfree as u64,
            bavail: st.f_bavail as u64,
            files: st.f_files as u64,
            ffree: st.f_ffree as u64,
            bsize: st.f_bsize as u32,
            namelen: (st.f_namemax as u32).max(255),
            frsize: st.f_frsize as u32,
            padding: 0,
            spare: [0; 6],
        };
        build_ok_reply(unique, kst.as_bytes())
    }

    fn op_fallocate(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some((fa_in, _)) = read_struct::<FuseFallocateIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some(OpenHandle::File { file, .. }) = self.handles.get(&fa_in.fh) else {
            return build_error_reply(unique, LINUX_EBADF);
        };
        if fa_in.mode != 0 {
            return build_error_reply(unique, LINUX_EOPNOTSUPP);
        }
        let Some(new_end) = fa_in.offset.checked_add(fa_in.length) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        if let Ok(meta) = file.metadata()
            && new_end > meta.len()
            && let Err(e) = file.set_len(new_end)
        {
            return build_error_reply(unique, io_err_to_linux_errno(&e));
        }
        build_ok_reply(unique, &[])
    }

    fn op_lseek(&mut self, unique: u64, body: &[u8]) -> Vec<u8> {
        let Some((ls_in, _)) = read_struct::<FuseLseekIn>(body) else {
            return build_error_reply(unique, LINUX_EINVAL);
        };
        let Some(OpenHandle::File { file, .. }) = self.handles.get(&ls_in.fh) else {
            return build_error_reply(unique, LINUX_EBADF);
        };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        // SEEK_DATA (3) / SEEK_HOLE (4): treat entire file as contiguous data.
        let res_off = match ls_in.whence {
            3 => {
                if ls_in.offset >= len {
                    return build_error_reply(unique, 6); // ENXIO
                }
                ls_in.offset
            }
            4 => {
                if ls_in.offset >= len {
                    return build_error_reply(unique, 6); // ENXIO
                }
                len
            }
            _ => return build_error_reply(unique, LINUX_EINVAL),
        };
        let out = FuseLseekOut { offset: res_off };
        build_ok_reply(unique, out.as_bytes())
    }
}

struct SharedFsState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    msix: Option<Arc<MsixConfig>>,
    irq_line: u8,
    level_trigger: bool,
    guest_mem: Option<GuestMemoryMmap>,
    req_scratch: Vec<u8>,
    write_descs: Vec<(vm_memory::GuestAddress, usize)>,
}

pub struct VirtioFsDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedFsState<B>>>,
    fs: Mutex<FsServerState>,
    injector: Option<VcpuInjector<B>>,
    telemetry: Option<Arc<VmmTelemetry>>,
}

impl<B: HypervisorBackend> VirtioFsDevice<B> {
    pub fn new(tag: &str, root_dir: PathBuf) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !tag.is_empty() && tag.len() <= 36,
            "VirtIO-FS tag must be 1..=36 UTF-8 bytes"
        );
        let fs_state = FsServerState::new(root_dir)?;

        let queues = vec![
            Queue::new(FS_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create virtio-fs hiprio queue: {e:?}"))?,
            Queue::new(FS_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create virtio-fs request queue: {e:?}"))?,
        ];

        // struct virtio_fs_config { u8 tag[36]; __le32 num_request_queues; }
        let mut config_space = vec![0u8; 40];
        config_space[..tag.len()].copy_from_slice(tag.as_bytes());
        config_space[36..40].copy_from_slice(&1u32.to_le_bytes());

        let device_features = (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_RING_F_INDIRECT_DESC);

        let state = SharedFsState {
            config: VirtioConfig::new(device_features, queues, config_space),
            pic: None,
            msix: None,
            irq_line: 0,
            level_trigger: true,
            guest_mem: None,
            req_scratch: Vec::with_capacity(4096),
            write_descs: Vec::with_capacity(16),
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            fs: Mutex::new(fs_state),
            injector: None,
            telemetry: None,
        })
    }

    /// Report host `uid=0` / `gid=0` (the RenkuOS single-user account) as `(uid, gid)` to
    /// the Linux guest, so its non-root user owns, and can write to, the shared tree.
    /// Same contract as `Virtio9pDevice::set_remap_root_id`.
    pub fn set_remap_root_id(&mut self, uid: u32, gid: u32) {
        if let Ok(mut fs) = self.fs.lock() {
            fs.remap_root_id = Some((uid, gid));
        }
    }

    pub fn set_telemetry(&mut self, telemetry: Arc<VmmTelemetry>) {
        self.telemetry = Some(telemetry);
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned virtio-fs lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        self.injector = Some(injector);
        let mut state = self.state.lock().expect("Poisoned virtio-fs lock");
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state
            .lock()
            .expect("Poisoned virtio-fs lock")
            .level_trigger = enabled;
    }

    pub fn set_msix(&mut self, msix: Arc<MsixConfig>) {
        self.state.lock().expect("Poisoned virtio-fs lock").msix = Some(msix);
    }

    pub fn handle_fuse_request(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        self.fs
            .lock()
            .expect("Poisoned virtio-fs server lock")
            .dispatch(req)
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for VirtioFsDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Fs as u32
    }
}

impl<B: HypervisorBackend> VirtioDeviceActions for VirtioFsDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO-FS activated (FUSE v7 over Modern PCI)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        self.fs
            .lock()
            .expect("Poisoned virtio-fs server lock")
            .reset();
        log::debug!("VirtIO-FS reset");
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for VirtioFsDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for VirtioFsDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> VirtioConfigAccess for VirtioFsDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned virtio-fs lock");
        f(&mut guard.config)
    }
}

impl<B: HypervisorBackend> VirtioMmioDevice for VirtioFsDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        let queue_idx = val as usize;
        let mut state = self.state.lock().expect("Poisoned virtio-fs lock");
        let Some(mem) = state.guest_mem.clone() else {
            return;
        };
        let pic = state.pic.clone();
        let irq_line = state.irq_line;
        let use_level = state.level_trigger;

        let mut needs_interrupt = false;
        let SharedFsState {
            config,
            req_scratch,
            write_descs,
            ..
        } = &mut *state;

        if let Some(queue) = config.queues.get_mut(queue_idx) {
            let mut fs = self.fs.lock().expect("Poisoned virtio-fs server lock");
            let mut budget = usize::from(FS_QUEUE_SIZE);
            while budget > 0 {
                let Some(chain) = queue.pop_descriptor_chain(&mem) else {
                    break;
                };
                budget -= 1;
                let head_index = chain.head_index();
                req_scratch.clear();
                write_descs.clear();
                let mut read_failed = false;
                let mut oversized = false;
                let mut desc_count = 0usize;

                for desc in chain {
                    desc_count += 1;
                    if desc_count > MAX_DESCS_PER_CHAIN {
                        oversized = true;
                        break;
                    }
                    if (desc.flags() & VRING_DESC_F_WRITE as u16) != 0 {
                        write_descs.push((desc.addr(), desc.len() as usize));
                    } else if !oversized {
                        let dlen = desc.len() as usize;
                        if req_scratch.len().saturating_add(dlen) > MAX_REQ_BYTES {
                            // Skip remaining readable payload bytes, but keep walking the chain
                            // (bounded by MAX_DESCS_PER_CHAIN) so trailing write descriptors are
                            // still collected to deliver the `-EINVAL` reply.
                            oversized = true;
                            continue;
                        }
                        if dlen > 0 {
                            let start = req_scratch.len();
                            req_scratch.resize(start + dlen, 0);
                            if mem.read_slice(&mut req_scratch[start..], desc.addr()).is_err() {
                                read_failed = true;
                                break;
                            }
                        }
                    }
                }

                let fs_start = self.telemetry.as_ref().map(|_| std::time::Instant::now());
                let reply_opt = if read_failed {
                    None
                } else if oversized {
                    read_struct::<FuseInHeader>(req_scratch)
                        .map(|(hdr, _)| build_error_reply(hdr.unique, LINUX_EINVAL))
                } else {
                    fs.dispatch(req_scratch)
                };

                let mut written = 0usize;
                let mut reply_ok = !read_failed;
                if let Some(reply) = reply_opt {
                    if reply.len() >= 8 {
                        let err = i32::from_le_bytes([reply[4], reply[5], reply[6], reply[7]]);
                        if err != 0 {
                            reply_ok = false;
                        }
                    }
                    let mut off = 0usize;
                    for &(addr, dlen) in write_descs.iter() {
                        if off >= reply.len() {
                            break;
                        }
                        let chunk = (reply.len() - off).min(dlen);
                        if mem.write_slice(&reply[off..off + chunk], addr).is_err() {
                            break;
                        }
                        off += chunk;
                    }
                    written = off;
                }
                if let (Some(t), Some(start)) = (self.telemetry.as_ref(), fs_start) {
                    t.fs.record_request(
                        req_scratch.len() as u64,
                        written as u64,
                        start.elapsed().as_nanos() as u64,
                        reply_ok,
                    );
                }

                let _ = queue.add_used(&mem, head_index, written as u32);
                needs_interrupt = true;
            }
        }

        if needs_interrupt {
            let msix = state.msix.clone();
            let delivered_msix = signal_virtio_queue_interrupt(
                &mut state.config,
                msix.as_ref(),
                queue_idx,
                pic.as_ref(),
                irq_line,
                use_level,
            );
            drop(state);
            if !delivered_msix
                && let Some(inj) = self.injector.as_ref()
            {
                let _ = inj.kick();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::virtio::fuse_proto::*;
    use crate::system::backend::MockBackend;
    use std::mem::size_of;
    use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
    use zerocopy::{AsBytes, FromBytes};

    fn make_req(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique,
            nodeid,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        let mut out = Vec::with_capacity(hdr.len as usize);
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(body);
        out
    }

    fn meta_owned_by(uid: u32, gid: u32) -> StatMeta {
        StatMeta {
            ino: 42,
            mode: 0o040755,
            nlink: 1,
            uid,
            gid,
            rdev: 0,
            size: 0,
            blksize: 4096,
            blocks: 0,
            atime: 0,
            atime_nsec: 0,
            mtime: 0,
            mtime_nsec: 0,
            ctime: 0,
            ctime_nsec: 0,
        }
    }

    /// RenkuOS runs as `uid=0`, so without a remap every shared file looks root-owned
    /// with mode 0755 and the non-root Linux user cannot write to the share.
    #[test]
    fn test_virtio_fs_remap_root_id_reports_host_root_as_guest_user() {
        let root = tempfile::tempdir().unwrap();
        let mut state = FsServerState::new(root.path().to_path_buf()).unwrap();

        let attr = state.stat_to_attr(&meta_owned_by(0, 0));
        assert_eq!((attr.uid, attr.gid), (0, 0));

        state.remap_root_id = Some((1000, 1000));
        let attr = state.stat_to_attr(&meta_owned_by(0, 0));
        assert_eq!((attr.uid, attr.gid), (1000, 1000));
        // Only host root is remapped; any other owner is reported as it is.
        let attr = state.stat_to_attr(&meta_owned_by(500, 0));
        assert_eq!((attr.uid, attr.gid), (500, 1000));
        let attr = state.stat_to_attr(&meta_owned_by(500, 501));
        assert_eq!((attr.uid, attr.gid), (500, 501));
    }

    #[test]
    fn test_virtio_fs_set_remap_root_id_applies_to_served_attributes() {
        let root = tempfile::tempdir().unwrap();
        let mut dev =
            VirtioFsDevice::<MockBackend>::new("hostfs", root.path().to_path_buf()).unwrap();
        dev.set_remap_root_id(1000, 1000);
        assert_eq!(dev.fs.lock().unwrap().remap_root_id, Some((1000, 1000)));
    }

    #[test]
    fn test_virtio_fs_config_init_rw_dir_symlink_and_confinement() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"TOP-SECRET").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            root.path().join("escape_link"),
        )
        .unwrap();

        let mut dev =
            VirtioFsDevice::<MockBackend>::new("hostfs", root.path().to_path_buf()).unwrap();
        assert_eq!(dev.device_type(), DeviceType::Fs as u32);

        // 1. Verify 40-byte config space (tag[36] + num_request_queues=1) and features
        dev.with_config(|cfg| {
            assert_ne!(cfg.device_features & (1u64 << VIRTIO_F_VERSION_1), 0);
            assert_eq!(cfg.queues.len(), 2);
            assert_eq!(cfg.config_space.len(), 40);
            assert_eq!(&cfg.config_space[..6], b"hostfs");
            assert!(cfg.config_space[6..36].iter().all(|&b| b == 0));
            assert_eq!(
                u32::from_le_bytes(cfg.config_space[36..40].try_into().unwrap()),
                1
            );
        });

        // 2. FUSE_INIT negotiation
        let init_in = FuseInitIn {
            major: FUSE_KERNEL_VERSION,
            minor: FUSE_KERNEL_MINOR_VERSION,
            max_readahead: 131072,
            flags: FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_DO_READDIRPLUS | FUSE_MAX_PAGES,
            ..Default::default()
        };
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_INIT, 1, 0, init_in.as_bytes()))
            .unwrap();
        let out_hdr = FuseOutHeader::read_from(&rep[..16]).unwrap();
        assert_eq!(out_hdr.error, 0);
        assert_eq!(out_hdr.unique, 1);
        let init_out = FuseInitOut::read_from(&rep[16..16 + size_of::<FuseInitOut>()]).unwrap();
        assert_eq!(init_out.major, 7);
        assert!(init_out.max_write >= 65536);

        // 3. FUSE_CREATE + FUSE_WRITE + FUSE_READ + FUSE_RELEASE
        let mut create_body = FuseCreateIn {
            flags: libc::O_RDWR as u32 | libc::O_CREAT as u32,
            mode: 0o100644,
            umask: 0,
            open_flags: 0,
        }
        .as_bytes()
        .to_vec();
        create_body.extend_from_slice(b"hello.txt\0");
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_CREATE, 2, FUSE_ROOT_ID, &create_body))
            .unwrap();
        assert_eq!(FuseOutHeader::read_from(&rep[..16]).unwrap().error, 0);
        let entry = FuseEntryOut::read_from(&rep[16..16 + 128]).unwrap();
        let open_out = FuseOpenOut::read_from(&rep[16 + 128..16 + 144]).unwrap();
        assert!(entry.nodeid > FUSE_ROOT_ID);

        let mut wr_body = FuseWriteIn {
            fh: open_out.fh,
            offset: 0,
            size: 14,
            ..Default::default()
        }
        .as_bytes()
        .to_vec();
        wr_body.extend_from_slice(b"virtio-fs-test");
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_WRITE, 3, entry.nodeid, &wr_body))
            .unwrap();
        assert_eq!(FuseOutHeader::read_from(&rep[..16]).unwrap().error, 0);
        assert_eq!(FuseWriteOut::read_from(&rep[16..24]).unwrap().size, 14);

        let rd_in = FuseReadIn {
            fh: open_out.fh,
            offset: 0,
            size: 64,
            ..Default::default()
        };
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_READ, 4, entry.nodeid, rd_in.as_bytes()))
            .unwrap();
        assert_eq!(FuseOutHeader::read_from(&rep[..16]).unwrap().error, 0);
        assert_eq!(&rep[16..], b"virtio-fs-test");

        // Truncate via FUSE_SETATTR to 6 bytes -> "virtio"
        let sa_in = FuseSetattrIn {
            valid: FATTR_SIZE,
            fh: open_out.fh,
            size: 6,
            ..Default::default()
        };
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_SETATTR, 40, entry.nodeid, sa_in.as_bytes()))
            .unwrap();
        assert_eq!(FuseOutHeader::read_from(&rep[..16]).unwrap().error, 0);
        assert_eq!(std::fs::read(root.path().join("hello.txt")).unwrap(), b"virtio");

        // Release
        let rel_in = FuseReleaseIn {
            fh: open_out.fh,
            ..Default::default()
        };
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_RELEASE, 5, entry.nodeid, rel_in.as_bytes()))
            .unwrap();
        assert_eq!(FuseOutHeader::read_from(&rep[..16]).unwrap().error, 0);

        // 4. OPENDIR + READDIRPLUS + RELEASEDIR
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_OPENDIR, 41, FUSE_ROOT_ID, &[]))
            .unwrap();
        assert_eq!(FuseOutHeader::read_from(&rep[..16]).unwrap().error, 0);
        let dir_fh = FuseOpenOut::read_from(&rep[16..32]).unwrap().fh;
        let rd_dir = FuseReadIn {
            fh: dir_fh,
            offset: 0,
            size: 4096,
            ..Default::default()
        };
        let rep = dev
            .handle_fuse_request(&make_req(
                FUSE_READDIRPLUS,
                42,
                FUSE_ROOT_ID,
                rd_dir.as_bytes(),
            ))
            .unwrap();
        assert_eq!(FuseOutHeader::read_from(&rep[..16]).unwrap().error, 0);
        assert!(rep.len() > 16);
        let rel_dir = FuseReleaseIn {
            fh: dir_fh,
            ..Default::default()
        };
        let _ = dev.handle_fuse_request(&make_req(
            FUSE_RELEASEDIR,
            43,
            FUSE_ROOT_ID,
            rel_dir.as_bytes(),
        ));

        // 5. Security: LOOKUP ".." must be rejected, and OPEN on escape_link symlink escaping root
        //    must be rejected with EPERM (never reading TOP-SECRET).
        let rep = dev
            .handle_fuse_request(&make_req(FUSE_LOOKUP, 6, FUSE_ROOT_ID, b"..\0"))
            .unwrap();
        assert!(FuseOutHeader::read_from(&rep[..16]).unwrap().error < 0);

        let rep = dev
            .handle_fuse_request(&make_req(FUSE_LOOKUP, 7, FUSE_ROOT_ID, b"escape_link\0"))
            .unwrap();
        let esc_hdr = FuseOutHeader::read_from(&rep[..16]).unwrap();
        if esc_hdr.error == 0 {
            let esc_entry = FuseEntryOut::read_from(&rep[16..16 + 128]).unwrap();
            let open_in = FuseOpenIn {
                flags: 0,
                open_flags: 0,
            };
            let rep_open = dev
                .handle_fuse_request(&make_req(FUSE_OPEN, 8, esc_entry.nodeid, open_in.as_bytes()))
                .unwrap();
            assert!(
                FuseOutHeader::read_from(&rep_open[..16]).unwrap().error < 0,
                "opening symlink escaping root MUST fail"
            );
        }

        // 5b. Security: swapping an intermediate ancestor directory (`root/a` in `root/a/b`) to
        //     a symlink escaping root MUST be rejected on child lookup AND direct retained-nodeid OPEN/SETATTR.
        std::fs::create_dir_all(root.path().join("a/b")).unwrap();
        std::fs::write(root.path().join("a/b/leak.txt"), b"SAFE").unwrap();
        let rep_a = dev
            .handle_fuse_request(&make_req(FUSE_LOOKUP, 50, FUSE_ROOT_ID, b"a\0"))
            .unwrap();
        let node_a = FuseEntryOut::read_from(&rep_a[16..16 + size_of::<FuseEntryOut>()])
            .unwrap()
            .nodeid;
        let rep_b = dev
            .handle_fuse_request(&make_req(FUSE_LOOKUP, 51, node_a, b"b\0"))
            .unwrap();
        let node_b = FuseEntryOut::read_from(&rep_b[16..16 + size_of::<FuseEntryOut>()])
            .unwrap()
            .nodeid;
        let rep_leak = dev
            .handle_fuse_request(&make_req(FUSE_LOOKUP, 511, node_b, b"leak.txt\0"))
            .unwrap();
        let node_leak = FuseEntryOut::read_from(&rep_leak[16..16 + size_of::<FuseEntryOut>()])
            .unwrap()
            .nodeid;
        std::fs::create_dir_all(outside.path().join("b")).unwrap();
        std::fs::write(outside.path().join("b/leak.txt"), b"LEAK").unwrap();
        std::fs::remove_dir_all(root.path().join("a")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("a")).unwrap();
        let rep_esc = dev
            .handle_fuse_request(&make_req(FUSE_LOOKUP, 52, node_b, b"leak.txt\0"))
            .unwrap();
        assert!(
            FuseOutHeader::read_from(&rep_esc[..16]).unwrap().error < 0,
            "lookup through swapped intermediate ancestor symlink MUST fail"
        );
        let open_in = FuseOpenIn {
            flags: 0,
            open_flags: 0,
        };
        let rep_stale_open = dev
            .handle_fuse_request(&make_req(FUSE_OPEN, 53, node_leak, open_in.as_bytes()))
            .unwrap();
        assert!(
            FuseOutHeader::read_from(&rep_stale_open[..16]).unwrap().error < 0,
            "FUSE_OPEN on retained nodeid after intermediate ancestor symlink swap MUST fail"
        );

        // 5c. Security: FIFO open MUST fail non-blockingly instead of hanging VMM
        let fifo_path = root.path().join("pipe_test");
        let cfifo = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o644) }, 0);
        let rep_fifo = dev
            .handle_fuse_request(&make_req(FUSE_LOOKUP, 54, FUSE_ROOT_ID, b"pipe_test\0"))
            .unwrap();
        let node_fifo = FuseEntryOut::read_from(&rep_fifo[16..16 + size_of::<FuseEntryOut>()])
            .unwrap()
            .nodeid;
        let rep_fifo_open = dev
            .handle_fuse_request(&make_req(FUSE_OPEN, 55, node_fifo, open_in.as_bytes()))
            .unwrap();
        assert!(
            FuseOutHeader::read_from(&rep_fifo_open[..16]).unwrap().error < 0,
            "opening FIFO via virtio-fs MUST fail without blocking"
        );

        // 6. FUSE_FORGET produces NO reply (None)
        let forget_in = FuseForgetIn { nlookup: 1 };
        assert!(
            dev.handle_fuse_request(&make_req(FUSE_FORGET, 9, entry.nodeid, forget_in.as_bytes()))
                .is_none()
        );
    }
}
