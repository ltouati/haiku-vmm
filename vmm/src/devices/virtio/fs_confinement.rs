//! Directory-descriptor-pinned (`*at`) filesystem confinement shared by
//! VirtIO-9P and VirtIO-FS.
//!
//! Every host filesystem operation walks component-by-component from a pinned
//! `root_fd` using `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
//! and executes the final operation via POSIX `*at` syscalls with `O_NOFOLLOW` /
//! `AT_SYMLINK_NOFOLLOW`. This eliminates:
//! - Symlink-fid / stale-inode intermediate-ancestor sandbox escapes
//! - Check-then-act path TOCTOU races
//! - VMM vCPU hangs when opening host FIFOs or device nodes (`O_NONBLOCK | O_NOCTTY`
//!   + `fstat` regular-file verification)
//! - Guest-controlled setuid/setgid (`0o6000`) bit planting

use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

/// Strip SUID/SGID (`0o6000`) bits for directories; keep sticky bit (`0o1777`).
pub const SAFE_DIR_MODE_MASK: u32 = 0o1777;
/// Strip SUID/SGID/sticky (`0o7000`) bits for regular files.
pub const SAFE_FILE_MODE_MASK: u32 = 0o0777;

#[cfg(target_os = "haiku")]
pub const HOST_UTIME_NOW: libc::c_long = 1_000_000_000;
#[cfg(target_os = "haiku")]
pub const HOST_UTIME_OMIT: libc::c_long = 1_000_000_001;
#[cfg(not(target_os = "haiku"))]
pub const HOST_UTIME_NOW: libc::c_long = libc::UTIME_NOW;
#[cfg(not(target_os = "haiku"))]
pub const HOST_UTIME_OMIT: libc::c_long = libc::UTIME_OMIT;

/// Owner `(uid, gid)` a shared host file is reported with inside the guest.
///
/// RenkuOS runs as a single `uid=0` / `gid=0` account. With `remap = Some((uid, gid))`
/// that host root identity is presented as the guest's non-root user, so the guest
/// user owns the shared tree and can write to it. Any other host id passes through.
#[must_use]
pub fn remap_root_ids(remap: Option<(u32, u32)>, host_uid: u32, host_gid: u32) -> (u32, u32) {
    match remap {
        Some((guest_uid, guest_gid)) => (
            if host_uid == 0 { guest_uid } else { host_uid },
            if host_gid == 0 { guest_gid } else { host_gid },
        ),
        None => (host_uid, host_gid),
    }
}

/// Portable POSIX `stat` metadata snapshot extracted from `fstat` / `fstatat`.
#[derive(Clone, Copy, Debug)]
pub struct StatMeta {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blksize: u64,
    pub blocks: u64,
    pub atime: i64,
    pub atime_nsec: i64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

impl StatMeta {
    pub fn from_libc(st: &libc::stat) -> Self {
        #[allow(clippy::unnecessary_cast)]
        Self {
            ino: st.st_ino as u64,
            mode: st.st_mode as u32,
            nlink: st.st_nlink as u64,
            uid: st.st_uid as u32,
            gid: st.st_gid as u32,
            rdev: st.st_rdev as u64,
            size: st.st_size.max(0) as u64,
            blksize: (st.st_blksize as u64).max(4096),
            blocks: st.st_blocks.max(0) as u64,
            atime: st.st_atime as i64,
            atime_nsec: st.st_atime_nsec as i64,
            mtime: st.st_mtime as i64,
            mtime_nsec: st.st_mtime_nsec as i64,
            ctime: st.st_ctime as i64,
            ctime_nsec: st.st_ctime_nsec as i64,
        }
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn is_dir(&self) -> bool {
        (self.mode & libc::S_IFMT as u32) == libc::S_IFDIR as u32
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn is_file(&self) -> bool {
        (self.mode & libc::S_IFMT as u32) == libc::S_IFREG as u32
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn is_symlink(&self) -> bool {
        (self.mode & libc::S_IFMT as u32) == libc::S_IFLNK as u32
    }
}

pub fn fstat_fd(fd: RawFd) -> io::Result<StatMeta> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(StatMeta::from_libc(&st))
}

fn cstr_from_os(s: &OsStr) -> io::Result<CString> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn dup_fd_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

struct DirGuard(*mut libc::DIR);
impl Drop for DirGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

/// Pinned root directory handle enforcing symlink-free `*at` confinement.
pub struct ConfinedRoot {
    root_fd: OwnedFd,
    root_path: PathBuf,
}

impl ConfinedRoot {
    pub fn open(root_dir: PathBuf) -> anyhow::Result<Self> {
        let canonical = fs::canonicalize(&root_dir)?;
        if !canonical.is_dir() {
            return Err(anyhow::anyhow!(
                "Shared path is not a directory: {}",
                canonical.display()
            ));
        }
        let cpath = CString::new(canonical.as_os_str().as_bytes())
            .map_err(|_| anyhow::anyhow!("Invalid NUL byte in shared root path"))?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(anyhow::anyhow!(
                "Failed to pin shared root directory '{}': {}",
                canonical.display(),
                io::Error::last_os_error()
            ));
        }
        Ok(Self {
            root_fd: unsafe { OwnedFd::from_raw_fd(fd) },
            root_path: canonical,
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Extract validated normal path components relative to `root_path`.
    fn relative_components<'a>(&self, abs_path: &'a Path) -> io::Result<Vec<&'a OsStr>> {
        const MAX_PATH_DEPTH: usize = 64;
        const MAX_REL_PATH_BYTES: usize = 4096;

        let rel = abs_path
            .strip_prefix(&self.root_path)
            .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
        if rel.as_os_str().as_encoded_bytes().len() > MAX_REL_PATH_BYTES {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        let mut comps = Vec::new();
        for c in rel.components() {
            match c {
                Component::Normal(name) => {
                    if comps.len() >= MAX_PATH_DEPTH {
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    comps.push(name);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
            }
        }
        Ok(comps)
    }

    /// Walk component-by-component from `root_fd` opening only real directories (`O_NOFOLLOW`).
    fn walk_dir_components(&self, comps: &[&OsStr]) -> io::Result<OwnedFd> {
        if comps.is_empty() {
            return dup_fd_cloexec(self.root_fd.as_raw_fd());
        }
        let mut cur_fd = self.root_fd.as_raw_fd();
        let mut owned: Option<OwnedFd> = None;
        for &comp in comps {
            let cname = cstr_from_os(comp)?;
            let next_fd = unsafe {
                libc::openat(
                    cur_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let next_owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
            cur_fd = next_owned.as_raw_fd();
            owned = Some(next_owned);
        }
        owned.ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))
    }

    /// Open a confined directory path; fails with `ELOOP`/`ENOTDIR` if any component is a symlink.
    pub fn open_dir(&self, abs_path: &Path) -> io::Result<OwnedFd> {
        let comps = self.relative_components(abs_path)?;
        self.walk_dir_components(&comps)
    }

    /// Open the verified parent directory of `abs_path` and return `(parent_fd, leaf_cstr)`.
    /// Rejects `abs_path == root_path`.
    pub fn open_parent(&self, abs_path: &Path) -> io::Result<(OwnedFd, CString)> {
        let comps = self.relative_components(abs_path)?;
        let (&leaf, parent_comps) = comps
            .split_last()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EPERM))?;
        let leaf_cstr = cstr_from_os(leaf)?;
        let parent_fd = self.walk_dir_components(parent_comps)?;
        Ok((parent_fd, leaf_cstr))
    }

    /// Confined `lstat` (`AT_SYMLINK_NOFOLLOW`) walking all ancestors with `O_NOFOLLOW`.
    pub fn lstat(&self, abs_path: &Path) -> io::Result<StatMeta> {
        let comps = self.relative_components(abs_path)?;
        if comps.is_empty() {
            return fstat_fd(self.root_fd.as_raw_fd());
        }
        let (&leaf, parent_comps) = comps
            .split_last()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EPERM))?;
        let leaf_cstr = cstr_from_os(leaf)?;
        let parent_fd = self.walk_dir_components(parent_comps)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                leaf_cstr.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(StatMeta::from_libc(&st))
    }

    /// Safely open or create a **regular** file inside the confined root.
    ///
    /// Uses `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, verifies via `fstat`
    /// that the opened fd is a regular file (rejecting FIFOs, device nodes, sockets,
    /// and directories so the VMM thread can never block on a FIFO), strips SUID/SGID
    /// bits on creation, and clears `O_NONBLOCK` unless requested.
    pub fn open_regular_file(
        &self,
        abs_path: &Path,
        host_flags: libc::c_int,
        create_mode: Option<u32>,
    ) -> io::Result<File> {
        let (parent_fd, leaf) = self.open_parent(abs_path)?;
        let want_nonblock = (host_flags & libc::O_NONBLOCK) != 0;
        let mut open_flags =
            host_flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
        let mode: libc::c_uint = if let Some(m) = create_mode {
            open_flags |= libc::O_CREAT;
            libc::c_uint::from((m & SAFE_FILE_MODE_MASK) as u16)
        } else {
            // Never allow non-creating open paths (e.g. FUSE_OPEN / P9_TLOPEN) to create
            // 0000-mode phantom files if a guest passes O_CREAT|O_EXCL.
            open_flags &= !(libc::O_CREAT | libc::O_EXCL);
            0
        };
        let fd = unsafe { libc::openat(parent_fd.as_raw_fd(), leaf.as_ptr(), open_flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = fstat_fd(file.as_raw_fd())?;
        if meta.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::EISDIR));
        }
        if !meta.is_file() {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if !want_nonblock {
            let cur = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
            if cur >= 0 && (cur & libc::O_NONBLOCK) != 0 {
                let _ = unsafe {
                    libc::fcntl(file.as_raw_fd(), libc::F_SETFL, cur & !libc::O_NONBLOCK)
                };
            }
        }
        Ok(file)
    }

    pub fn mkdir(&self, abs_path: &Path, mode: u32) -> io::Result<()> {
        let (parent_fd, leaf) = self.open_parent(abs_path)?;
        let safe_mode = (mode & SAFE_DIR_MODE_MASK) as libc::mode_t;
        if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), safe_mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn unlink(&self, abs_path: &Path, is_dir: bool) -> io::Result<()> {
        let (parent_fd, leaf) = self.open_parent(abs_path)?;
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), flags) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn rename(&self, old_path: &Path, new_path: &Path, noreplace: bool) -> io::Result<()> {
        let (old_dir, old_leaf) = self.open_parent(old_path)?;
        let (new_dir, new_leaf) = self.open_parent(new_path)?;
        if noreplace {
            #[cfg(target_os = "linux")]
            {
                const RENAME_NOREPLACE: libc::c_uint = 1;
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        old_dir.as_raw_fd(),
                        old_leaf.as_ptr(),
                        new_dir.as_raw_fd(),
                        new_leaf.as_ptr(),
                        RENAME_NOREPLACE,
                    )
                };
                if rc == 0 {
                    return Ok(());
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOSYS) {
                    return Err(err);
                }
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    new_dir.as_raw_fd(),
                    new_leaf.as_ptr(),
                    &raw mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
            {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
        }
        if unsafe {
            libc::renameat(
                old_dir.as_raw_fd(),
                old_leaf.as_ptr(),
                new_dir.as_raw_fd(),
                new_leaf.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn symlink(&self, target: &str, link_path: &Path) -> io::Result<()> {
        let ctarget =
            CString::new(target.as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let (parent_fd, leaf) = self.open_parent(link_path)?;
        if unsafe { libc::symlinkat(ctarget.as_ptr(), parent_fd.as_raw_fd(), leaf.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn readlink(&self, abs_path: &Path) -> io::Result<Vec<u8>> {
        let (parent_fd, leaf) = self.open_parent(abs_path)?;
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            libc::readlinkat(
                parent_fd.as_raw_fd(),
                leaf.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(buf)
    }

    pub fn hard_link(&self, src_path: &Path, dst_path: &Path) -> io::Result<()> {
        let (src_dir, src_leaf) = self.open_parent(src_path)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                src_dir.as_raw_fd(),
                src_leaf.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let meta = StatMeta::from_libc(&st);
        if !meta.is_file() || (meta.mode & 0o6000) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let (dst_dir, dst_leaf) = self.open_parent(dst_path)?;
        // flags = 0: never follow symlinks on source path.
        if unsafe {
            libc::linkat(
                src_dir.as_raw_fd(),
                src_leaf.as_ptr(),
                dst_dir.as_raw_fd(),
                dst_leaf.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Confined chmod stripping SUID/SGID (`0o6000`) and rejecting symlinks.
    pub fn chmod(&self, abs_path: &Path, mode: u32) -> io::Result<()> {
        let comps = self.relative_components(abs_path)?;
        if comps.is_empty() {
            let m = (mode & SAFE_DIR_MODE_MASK) as libc::mode_t;
            if unsafe { libc::fchmod(self.root_fd.as_raw_fd(), m) } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        let meta = self.lstat(abs_path)?;
        if meta.is_symlink() {
            return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
        }
        if meta.is_dir() {
            let dir_fd = self.open_dir(abs_path)?;
            let m = (mode & SAFE_DIR_MODE_MASK) as libc::mode_t;
            if unsafe { libc::fchmod(dir_fd.as_raw_fd(), m) } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        let m = (mode & SAFE_FILE_MODE_MASK) as libc::mode_t;
        // Strictly use fchmod on an O_NOFOLLOW-opened fd to eliminate symlink swap TOCTOU.
        let file = match self.open_regular_file(abs_path, libc::O_RDONLY, None) {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                // Retry with O_WRONLY for write-only (e.g. 0200) regular files;
                // never fall back to symlink-following fchmodat(..., 0).
                self.open_regular_file(abs_path, libc::O_WRONLY, None)?
            }
            Err(e) => return Err(e),
        };
        if unsafe { libc::fchmod(file.as_raw_fd(), m) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn utimens(&self, abs_path: &Path, times: [libc::timespec; 2]) -> io::Result<()> {
        let comps = self.relative_components(abs_path)?;
        if comps.is_empty() {
            if unsafe { libc::futimens(self.root_fd.as_raw_fd(), times.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        let (parent_fd, leaf) = self.open_parent(abs_path)?;
        if unsafe {
            libc::utimensat(
                parent_fd.as_raw_fd(),
                leaf.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// List up to `max_entries` child entries (excluding `.` and `..`) of a confined directory.
    /// Rejects symlinks or non-directories deterministically via `open_dir`.
    pub fn read_dir_entries(
        &self,
        abs_path: &Path,
        max_entries: usize,
    ) -> io::Result<Vec<(String, StatMeta)>> {
        let dir_fd = self.open_dir(abs_path)?;
        let raw_fd = dir_fd.into_raw_fd();
        let dp = unsafe { libc::fdopendir(raw_fd) };
        if dp.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(raw_fd);
            }
            return Err(err);
        }
        let _guard = DirGuard(dp);
        let dir_raw = unsafe { libc::dirfd(dp) };
        let mut out = Vec::new();
        while out.len() < max_entries {
            let ent = unsafe { libc::readdir(dp) };
            if ent.is_null() {
                break;
            }
            let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let bytes = cname.to_bytes();
            if bytes == b"." || bytes == b".." || bytes.is_empty() {
                continue;
            }
            let Ok(name) = std::str::from_utf8(bytes) else {
                continue;
            };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_raw,
                    cname.as_ptr(),
                    &raw mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                continue;
            }
            out.push((name.to_string(), StatMeta::from_libc(&st)));
        }
        Ok(out)
    }

    pub fn statvfs(&self) -> io::Result<libc::statvfs> {
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(self.root_fd.as_raw_fd(), &raw mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_relative_components_rejects_excessive_depth() {
        let tmp = std::env::temp_dir().join(format!("rsl-fsconf-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let root = ConfinedRoot::open(tmp.clone()).unwrap();

        let mut deep = root.root_path().to_path_buf();
        for i in 0..65 {
            deep.push(format!("d{i}"));
        }
        let err = root.lstat(&deep).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_hard_link_rejects_symlink_and_chmod_handles_write_only() {
        let tmp = std::env::temp_dir().join(format!("rsl-fsconf-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let root = ConfinedRoot::open(tmp.clone()).unwrap();

        let target = root.root_path().join("target.txt");
        std::fs::write(&target, b"hello").unwrap();
        let link = root.root_path().join("sym");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // Hard-linking a symlink must be rejected.
        let dst = root.root_path().join("hard");
        let err = root.hard_link(&link, &dst).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        assert!(!dst.exists());

        // chmod on a write-only regular file (0200) must succeed via O_WRONLY without fchmodat.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o200)).unwrap();
        root.chmod(&target, 0o644).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
