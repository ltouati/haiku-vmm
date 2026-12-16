//! 9P2000.L wire protocol constants, framing, reader/writer helpers, and OS translation.
//!
//! All numeric `errno`, `O_*` open-flag, and `P9_GETATTR`/`P9_SETATTR` masks on the
//! 9P2000.L wire follow Linux x86_64 ABI values regardless of the host OS (e.g. RenkuOS).

use std::io;

/// Minimum valid 9P message header size: `size[4] + type[1] + tag[2]`.
pub const P9_HDR_SIZE: usize = 7;

/// Minimum `msize` allowed by 9P2000.L.
pub const P9_MIN_MSIZE: u32 = 4096;

/// Maximum `msize` we advertise (1 MiB) for high-throughput scatter-gather I/O.
pub const P9_MAX_MSIZE: u32 = 1024 * 1024;

pub const P9_VERSION_2000L: &str = "9P2000.L";
pub const P9_NOTAG: u16 = 0xFFFF;
pub const P9_NOFID: u32 = 0xFFFF_FFFF;

// 9P2000.L message types
pub const P9_TLERROR: u8 = 6;
pub const P9_RLERROR: u8 = 7;
pub const P9_TSTATFS: u8 = 8;
pub const P9_RSTATFS: u8 = 9;
pub const P9_TLOPEN: u8 = 12;
pub const P9_RLOPEN: u8 = 13;
pub const P9_TLCREATE: u8 = 14;
pub const P9_RLCREATE: u8 = 15;
pub const P9_TSYMLINK: u8 = 16;
pub const P9_RSYMLINK: u8 = 17;
pub const P9_TMKNOD: u8 = 18;
pub const P9_RMKNOD: u8 = 19;
pub const P9_TRENAME: u8 = 20;
pub const P9_RRENAME: u8 = 21;
pub const P9_TREADLINK: u8 = 22;
pub const P9_RREADLINK: u8 = 23;
pub const P9_TGETATTR: u8 = 24;
pub const P9_RGETATTR: u8 = 25;
pub const P9_TSETATTR: u8 = 26;
pub const P9_RSETATTR: u8 = 27;
pub const P9_TXATTRWALK: u8 = 30;
pub const P9_TXATTRCREATE: u8 = 32;
pub const P9_TREADDIR: u8 = 40;
pub const P9_RREADDIR: u8 = 41;
pub const P9_TFSYNC: u8 = 50;
pub const P9_RFSYNC: u8 = 51;
pub const P9_TLOCK: u8 = 52;
pub const P9_RLOCK: u8 = 53;
pub const P9_TGETLOCK: u8 = 54;
pub const P9_RGETLOCK: u8 = 55;
pub const P9_TLINK: u8 = 70;
pub const P9_RLINK: u8 = 71;
pub const P9_TMKDIR: u8 = 72;
pub const P9_RMKDIR: u8 = 73;
pub const P9_TRENAMEAT: u8 = 74;
pub const P9_RRENAMEAT: u8 = 75;
pub const P9_TUNLINKAT: u8 = 76;
pub const P9_RUNLINKAT: u8 = 77;
pub const P9_TVERSION: u8 = 100;
pub const P9_RVERSION: u8 = 101;
pub const P9_TAUTH: u8 = 102;
pub const P9_TATTACH: u8 = 104;
pub const P9_RATTACH: u8 = 105;
pub const P9_TFLUSH: u8 = 108;
pub const P9_RFLUSH: u8 = 109;
pub const P9_TWALK: u8 = 110;
pub const P9_RWALK: u8 = 111;
pub const P9_TREAD: u8 = 116;
pub const P9_RREAD: u8 = 117;
pub const P9_TWRITE: u8 = 118;
pub const P9_RWRITE: u8 = 119;
pub const P9_TCLUNK: u8 = 120;
pub const P9_RCLUNK: u8 = 121;
pub const P9_TREMOVE: u8 = 122;
pub const P9_RREMOVE: u8 = 123;

// QID types
pub const P9_QTDIR: u8 = 0x80;
pub const P9_QTSYMLINK: u8 = 0x02;
pub const P9_QTFILE: u8 = 0x00;

// 9P2000.L Tgetattr request_mask bits
pub const P9_GETATTR_MODE: u64 = 0x0000_0001;
pub const P9_GETATTR_NLINK: u64 = 0x0000_0002;
pub const P9_GETATTR_UID: u64 = 0x0000_0004;
pub const P9_GETATTR_GID: u64 = 0x0000_0008;
pub const P9_GETATTR_RDEV: u64 = 0x0000_0010;
pub const P9_GETATTR_ATIME: u64 = 0x0000_0020;
pub const P9_GETATTR_MTIME: u64 = 0x0000_0040;
pub const P9_GETATTR_CTIME: u64 = 0x0000_0080;
pub const P9_GETATTR_INO: u64 = 0x0000_0100;
pub const P9_GETATTR_SIZE: u64 = 0x0000_0200;
pub const P9_GETATTR_BLOCKS: u64 = 0x0000_0400;
pub const P9_GETATTR_BASIC: u64 = 0x0000_07FF;

// 9P2000.L Tsetattr valid mask bits
pub const P9_SETATTR_MODE: u32 = 0x0000_0001;
pub const P9_SETATTR_UID: u32 = 0x0000_0002;
pub const P9_SETATTR_GID: u32 = 0x0000_0004;
pub const P9_SETATTR_SIZE: u32 = 0x0000_0008;
pub const P9_SETATTR_ATIME: u32 = 0x0000_0010;
pub const P9_SETATTR_MTIME: u32 = 0x0000_0020;
pub const P9_SETATTR_CTIME: u32 = 0x0000_0040;
pub const P9_SETATTR_ATIME_SET: u32 = 0x0000_0080;
pub const P9_SETATTR_MTIME_SET: u32 = 0x0000_0100;

// 9P2000.L Linux open flags (octal, matching Linux x86_64 <asm-generic/fcntl.h>)
pub const P9_DOTL_RDONLY: u32 = 0o0000_0000;
pub const P9_DOTL_WRONLY: u32 = 0o0000_0001;
pub const P9_DOTL_RDWR: u32 = 0o0000_0002;
pub const P9_DOTL_ACCMODE: u32 = 0o0000_0003;
pub const P9_DOTL_CREAT: u32 = 0o0000_0100;
pub const P9_DOTL_EXCL: u32 = 0o0000_0200;
pub const P9_DOTL_TRUNC: u32 = 0o0000_1000;
pub const P9_DOTL_APPEND: u32 = 0o0000_2000;
pub const P9_DOTL_NONBLOCK: u32 = 0o0000_4000;
pub const P9_DOTL_DIRECTORY: u32 = 0o0020_0000;
pub const P9_DOTL_NOFOLLOW: u32 = 0o0040_0000;
pub const P9_DOTL_CLOEXEC: u32 = 0o0200_0000;

// 9P2000.L unlinkat flag (Linux AT_REMOVEDIR = 0x200)
pub const P9_DOTL_AT_REMOVEDIR: u32 = 0x0200;

// 9P2000.L lock status
pub const P9_LOCK_SUCCESS: u8 = 0;
pub const P9_LOCK_TYPE_UNLCK: u8 = 2;

// Linux x86_64 errno values returned in Rlerror
pub const LINUX_EPERM: u32 = 1;
pub const LINUX_ENOENT: u32 = 2;
pub const LINUX_EIO: u32 = 5;
pub const LINUX_EBADF: u32 = 9;
pub const LINUX_EAGAIN: u32 = 11;
pub const LINUX_ENOMEM: u32 = 12;
pub const LINUX_EACCES: u32 = 13;
pub const LINUX_EFAULT: u32 = 14;
pub const LINUX_EBUSY: u32 = 16;
pub const LINUX_EEXIST: u32 = 17;
pub const LINUX_EXDEV: u32 = 18;
pub const LINUX_ENODEV: u32 = 19;
pub const LINUX_ENOTDIR: u32 = 20;
pub const LINUX_EISDIR: u32 = 21;
pub const LINUX_EINVAL: u32 = 22;
pub const LINUX_EMFILE: u32 = 24;
pub const LINUX_ENOSPC: u32 = 28;
pub const LINUX_EROFS: u32 = 30;
pub const LINUX_EMLINK: u32 = 31;
pub const LINUX_ERANGE: u32 = 34;
pub const LINUX_ENAMETOOLONG: u32 = 36;
pub const LINUX_ENOSYS: u32 = 38;
pub const LINUX_ENOTEMPTY: u32 = 39;
pub const LINUX_ELOOP: u32 = 40;
pub const LINUX_EOPNOTSUPP: u32 = 95;

/// Dirent `d_type` values on the 9P2000.L wire (Linux `DT_*`).
pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

/// Translate a 9P2000.L Linux `O_*` bitmask into host OS `libc::O_*` flags.
#[must_use]
pub fn p9_flags_to_host_open(flags: u32) -> libc::c_int {
    let mut out = match flags & P9_DOTL_ACCMODE {
        P9_DOTL_WRONLY => libc::O_WRONLY,
        P9_DOTL_RDWR => libc::O_RDWR,
        _ => libc::O_RDONLY,
    };
    if (flags & P9_DOTL_CREAT) != 0 {
        out |= libc::O_CREAT;
    }
    if (flags & P9_DOTL_EXCL) != 0 {
        out |= libc::O_EXCL;
    }
    if (flags & P9_DOTL_TRUNC) != 0 {
        out |= libc::O_TRUNC;
    }
    if (flags & P9_DOTL_APPEND) != 0 {
        out |= libc::O_APPEND;
    }
    if (flags & P9_DOTL_NONBLOCK) != 0 {
        out |= libc::O_NONBLOCK;
    }
    if (flags & P9_DOTL_DIRECTORY) != 0 {
        out |= libc::O_DIRECTORY;
    }
    if (flags & P9_DOTL_NOFOLLOW) != 0 {
        out |= libc::O_NOFOLLOW;
    }
    if (flags & P9_DOTL_CLOEXEC) != 0 {
        out |= libc::O_CLOEXEC;
    }
    out
}

/// Convert a host `std::io::Error` (Linux or RenkuOS errno) to a Linux x86_64 errno code.
#[must_use]
pub fn io_error_to_linux_errno(err: &io::Error) -> u32 {
    if let Some(code) = err.raw_os_error() {
        return raw_errno_to_linux(code);
    }
    match err.kind() {
        io::ErrorKind::NotFound => LINUX_ENOENT,
        io::ErrorKind::PermissionDenied => LINUX_EACCES,
        io::ErrorKind::AlreadyExists => LINUX_EEXIST,
        io::ErrorKind::InvalidInput => LINUX_EINVAL,
        io::ErrorKind::WouldBlock => LINUX_EAGAIN,
        io::ErrorKind::IsADirectory => LINUX_EISDIR,
        io::ErrorKind::NotADirectory => LINUX_ENOTDIR,
        io::ErrorKind::DirectoryNotEmpty => LINUX_ENOTEMPTY,
        io::ErrorKind::ReadOnlyFilesystem => LINUX_EROFS,
        io::ErrorKind::Unsupported => LINUX_EOPNOTSUPP,
        io::ErrorKind::OutOfMemory => LINUX_ENOMEM,
        _ => LINUX_EIO,
    }
}

/// Map host `libc::E*` numeric errno to Linux x86_64 errno.
#[must_use]
pub fn raw_errno_to_linux(code: i32) -> u32 {
    match code {
        libc::EPERM => LINUX_EPERM,
        libc::ENOENT => LINUX_ENOENT,
        libc::EIO => LINUX_EIO,
        libc::EBADF => LINUX_EBADF,
        libc::EAGAIN => LINUX_EAGAIN,
        libc::ENOMEM => LINUX_ENOMEM,
        libc::EACCES => LINUX_EACCES,
        libc::EFAULT => LINUX_EFAULT,
        libc::EBUSY => LINUX_EBUSY,
        libc::EEXIST => LINUX_EEXIST,
        libc::EXDEV => LINUX_EXDEV,
        libc::ENODEV => LINUX_ENODEV,
        libc::ENOTDIR => LINUX_ENOTDIR,
        libc::EISDIR => LINUX_EISDIR,
        libc::EINVAL => LINUX_EINVAL,
        libc::EMFILE => LINUX_EMFILE,
        libc::ENOSPC => LINUX_ENOSPC,
        libc::EROFS => LINUX_EROFS,
        libc::EMLINK => LINUX_EMLINK,
        libc::ERANGE => LINUX_ERANGE,
        libc::ENAMETOOLONG => LINUX_ENAMETOOLONG,
        libc::ENOSYS => LINUX_ENOSYS,
        libc::ENOTEMPTY => LINUX_ENOTEMPTY,
        libc::ELOOP => LINUX_ELOOP,
        libc::EOPNOTSUPP => LINUX_EOPNOTSUPP,
        _ => LINUX_EIO,
    }
}

/// 13-byte 9P QID identifying a file on the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Qid {
    pub qtype: u8,
    pub version: u32,
    pub path: u64,
}

impl Qid {
    #[must_use]
    pub const fn from_mode_ino_mtime(mode: u32, ino: u64, mtime_sec: i64, ctime_sec: i64) -> Self {
        let ftype = mode & 0o170000;
        let qtype = match ftype {
            0o040000 => P9_QTDIR,
            0o120000 => P9_QTSYMLINK,
            _ => P9_QTFILE,
        };
        Self {
            qtype,
            version: (mtime_sec as u32) ^ (ctime_sec as u32),
            path: ino,
        }
    }
}

/// Convert POSIX `st_mode` file type bits into Linux `DT_*`.
#[must_use]
pub const fn mode_to_dtype(mode: u32) -> u8 {
    match mode & 0o170000 {
        0o010000 => DT_FIFO,
        0o020000 => DT_CHR,
        0o040000 => DT_DIR,
        0o060000 => DT_BLK,
        0o100000 => DT_REG,
        0o120000 => DT_LNK,
        0o140000 => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

/// Zero-allocation cursor over a 9P wire request byte slice.
pub struct P9Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> P9Reader<'a> {
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn read_u8(&mut self) -> Result<u8, u32> {
        let b = *self.buf.get(self.pos).ok_or(LINUX_EINVAL)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u16(&mut self) -> Result<u16, u32> {
        let slice = self.buf.get(self.pos..self.pos + 2).ok_or(LINUX_EINVAL)?;
        self.pos += 2;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32, u32> {
        let slice = self.buf.get(self.pos..self.pos + 4).ok_or(LINUX_EINVAL)?;
        self.pos += 4;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, u32> {
        let slice = self.buf.get(self.pos..self.pos + 8).ok_or(LINUX_EINVAL)?;
        self.pos += 8;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    pub fn read_str(&mut self) -> Result<&'a str, u32> {
        let len = usize::from(self.read_u16()?);
        let slice = self.buf.get(self.pos..self.pos + len).ok_or(LINUX_EINVAL)?;
        self.pos += len;
        std::str::from_utf8(slice).map_err(|_| LINUX_EINVAL)
    }
}

/// Reusable encoder writing a 9P response directly into a caller-owned `Vec<u8>`.
pub struct P9Writer<'a> {
    buf: &'a mut Vec<u8>,
}

impl<'a> P9Writer<'a> {
    pub fn begin(buf: &'a mut Vec<u8>, msg_type: u8, tag: u16) -> Self {
        buf.clear();
        buf.extend_from_slice(&[0u8; 4]); // placeholder for total message size
        buf.push(msg_type);
        buf.extend_from_slice(&tag.to_le_bytes());
        Self { buf }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_qid(&mut self, qid: Qid) {
        self.write_u8(qid.qtype);
        self.write_u32(qid.version);
        self.write_u64(qid.path);
    }

    pub fn write_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
        self.write_u16(len);
        self.buf.extend_from_slice(&bytes[..usize::from(len)]);
    }

    /// Finalize the 4-byte little-endian total size prefix and return the length.
    #[must_use]
    pub fn finish(self) -> usize {
        let total = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&total.to_le_bytes());
        self.buf.len()
    }
}

/// Encode a 9P2000.L `Rlerror` reply into `buf`.
pub fn encode_rlerror(buf: &mut Vec<u8>, tag: u16, linux_errno: u32) -> usize {
    let mut w = P9Writer::begin(buf, P9_RLERROR, tag);
    w.write_u32(linux_errno);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p9_writer_and_reader_roundtrip() {
        let mut buf = Vec::new();
        let qid = Qid {
            qtype: P9_QTDIR,
            version: 0x1234_5678,
            path: 0xDEAD_BEEF_CAFE_BABE,
        };
        let mut w = P9Writer::begin(&mut buf, P9_RATTACH, 42);
        w.write_qid(qid);
        w.write_str("host");
        let len = w.finish();
        assert_eq!(len, buf.len());

        let mut r = P9Reader::new(&buf);
        assert_eq!(r.read_u32().unwrap(), len as u32);
        assert_eq!(r.read_u8().unwrap(), P9_RATTACH);
        assert_eq!(r.read_u16().unwrap(), 42);
        assert_eq!(r.read_u8().unwrap(), P9_QTDIR);
        assert_eq!(r.read_u32().unwrap(), 0x1234_5678);
        assert_eq!(r.read_u64().unwrap(), 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(r.read_str().unwrap(), "host");
    }

    #[test]
    fn test_p9_open_flag_translation() {
        let f = p9_flags_to_host_open(P9_DOTL_RDWR | P9_DOTL_CREAT | P9_DOTL_TRUNC);
        assert_eq!(f & libc::O_RDWR, libc::O_RDWR);
        assert_ne!(f & libc::O_CREAT, 0);
        assert_ne!(f & libc::O_TRUNC, 0);
    }

    #[test]
    fn test_errno_translation() {
        assert_eq!(raw_errno_to_linux(libc::ENOENT), LINUX_ENOENT);
        assert_eq!(raw_errno_to_linux(libc::EACCES), LINUX_EACCES);
        assert_eq!(raw_errno_to_linux(libc::ENOTEMPTY), LINUX_ENOTEMPTY);
    }
}
