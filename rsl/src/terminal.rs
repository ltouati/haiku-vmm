// SPDX-License-Identifier: MIT
//! RenkuOS & Linux terminal helpers (`isatty`, `TIOCGWINSZ`, RAII raw mode with `VMIN=1, VTIME=0`).

use std::io;
use std::os::fd::RawFd;

use rsl_proto::WinSize;

#[must_use]
pub fn is_tty(fd: RawFd) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

#[must_use]
pub fn get_winsize(fd: RawFd) -> Option<WinSize> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut ws) } == 0
        && ws.ws_row > 0
        && ws.ws_col > 0
    {
        Some(WinSize {
            rows: ws.ws_row,
            cols: ws.ws_col,
        })
    } else {
        None
    }
}

/// RAII raw-mode terminal guard that always restores original `termios` on drop.
pub struct RawModeGuard {
    fd: RawFd,
    orig: libc::termios,
}

impl RawModeGuard {
    pub fn enter(fd: RawFd) -> io::Result<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &raw mut orig) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut raw = orig;
        raw.c_iflag &= !(libc::IGNBRK
            | libc::BRKINT
            | libc::PARMRK
            | libc::ISTRIP
            | libc::INLCR
            | libc::IGNCR
            | libc::ICRNL
            | libc::IXON);
        raw.c_oflag &= !libc::OPOST;
        raw.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
        raw.c_cflag &= !(libc::CSIZE | libc::PARENB);
        raw.c_cflag |= libc::CS8;
        // RenkuOS-safe VMIN=1, VTIME=0 (VMIN aliases VEOF on RenkuOS when ICANON is cleared).
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;

        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const raw) } != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { fd, orig })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.orig) };
    }
}
