// SPDX-License-Identifier: MIT
//! Minimal, thread-safe Linux PTY allocation and resize helpers (glibc & musl compatible).

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use rsl_proto::WinSize;

/// Allocate a new Linux PTY master/slave pair with `O_CLOEXEC` and initial window size.
pub fn open_pty(size: WinSize) -> io::Result<(OwnedFd, OwnedFd)> {
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // Use TIOCGPTN to get the slave pty number in a completely thread-safe way (glibc & musl).
    let mut pty_num: libc::c_uint = 0;
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &raw mut pty_num) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let slave_path = CString::new(format!("/dev/pts/{pty_num}"))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid pts path"))?;

    let slave_raw = unsafe {
        libc::open(
            slave_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    resize_pty(master.as_raw_fd(), size.rows, size.cols)?;
    Ok((master, slave))
}

/// Update PTY window size (kernel automatically delivers `SIGWINCH` to foreground pgrp).
pub fn resize_pty(master_fd: RawFd, rows: u16, cols: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(master_fd, libc::TIOCSWINSZ, &raw const ws) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
