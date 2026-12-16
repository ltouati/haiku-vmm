// SPDX-License-Identifier: MIT
//! Direct L2 TAP network backend for RenkuOS (`/dev/tap/<n>`) and Linux (`/dev/net/tun`).
//!
//! IMPORTANT RenkuOS detail (`src/add-ons/kernel/network/devices/tunnel/tunnel.cpp`):
//! RenkuOS's `tunnel_read` ignores `O_NONBLOCK` and always blocks in `fifo_dequeue_buffer`
//! with `B_INFINITE_TIMEOUT`, whereas `tunnel_select` (`poll(2)`) accurately reports
//! `POLLIN` when `send_queue` is non-empty. Therefore `TapNetBackend::recv_frame` ALWAYS
//! gates `read(2)` on a zero-timeout `poll(2)` check for `POLLIN`, ensuring it never
//! blocks the worker thread on RenkuOS or Linux.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::Duration;

use crate::devices::virtio::net_backend::{NetBackend, set_nonblocking};

pub struct TapNetBackend {
    fd: OwnedFd,
}

impl TapNetBackend {
    /// Wrap an already-open TAP or packet-oriented socket/device descriptor (also used by tests).
    pub fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let _ = set_nonblocking(fd.as_raw_fd());
        Ok(Self { fd })
    }

    /// Open a TAP device.
    ///
    /// - On RenkuOS: accepts `/dev/tap/0` or `tap/0` (normalized to `/dev/tap/0`).
    /// - On Linux: accepts an interface name like `tap0` (via `/dev/net/tun` + `TUNSETIFF`
    ///   with `IFF_TAP | IFF_NO_PI`), or an explicit path.
    pub fn open(target: &str) -> anyhow::Result<Self> {
        #[cfg(target_os = "haiku")]
        {
            let path = if target.starts_with('/') {
                target.to_string()
            } else if target.starts_with("tap/") {
                format!("/dev/{target}")
            } else {
                format!("/dev/tap/{target}")
            };
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "Failed to open RenkuOS TAP device '{path}': {e} (create it first with e.g. `ifconfig tap/0 192.168.100.1/24 up`)"
                    )
                })?;
            Self::from_fd(OwnedFd::from(file))
                .map_err(|e| anyhow::anyhow!("Failed to configure TAP '{path}': {e}"))
        }

        #[cfg(target_os = "linux")]
        {
            if target.starts_with('/') && target != "/dev/net/tun" {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(target)
                    .map_err(|e| anyhow::anyhow!("Failed to open TAP path '{target}': {e}"))?;
                return Self::from_fd(OwnedFd::from(file))
                    .map_err(|e| anyhow::anyhow!("Failed to configure TAP '{target}': {e}"));
            }

            let ifname = if target == "/dev/net/tun" { "" } else { target };
            open_linux_tap(ifname)
        }

        #[cfg(not(any(target_os = "haiku", target_os = "linux")))]
        {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(target)
                .map_err(|e| anyhow::anyhow!("Failed to open TAP device '{target}': {e}"))?;
            Self::from_fd(OwnedFd::from(file))
                .map_err(|e| anyhow::anyhow!("Failed to configure TAP '{target}': {e}"))
        }
    }

    fn is_readable_now(&self) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(rc > 0 && (pfd.revents & libc::POLLIN) != 0)
    }
}

#[cfg(target_os = "linux")]
fn open_linux_tap(ifname: &str) -> anyhow::Result<TapNetBackend> {
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TAP: libc::c_short = 0x0002;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }
    const _: () = assert!(std::mem::size_of::<IfReq>() == 40);

    if ifname.len() >= libc::IFNAMSIZ {
        anyhow::bail!("Linux TAP interface name '{ifname}' exceeds IFNAMSIZ");
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| anyhow::anyhow!("Failed to open /dev/net/tun: {e}"))?;

    let mut req = IfReq {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_flags: IFF_TAP | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    req.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());

    let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &raw mut req) };
    if rc < 0 {
        return Err(anyhow::anyhow!(
            "TUNSETIFF failed for TAP '{ifname}': {}",
            io::Error::last_os_error()
        ));
    }

    TapNetBackend::from_fd(OwnedFd::from(file))
        .map_err(|e| anyhow::anyhow!("Failed to configure Linux TAP '{ifname}': {e}"))
}

impl NetBackend for TapNetBackend {
    fn send_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.is_empty() {
            return Ok(());
        }
        let n = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast::<libc::c_void>(),
                frame.len(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        // Always gate read() behind poll(0) so RenkuOS's blocking tunnel_read never hangs.
        if !self.is_readable_now()? {
            return Ok(None);
        }
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(n as usize))
    }

    fn poll_and_wait(&mut self, wake_rx_fd: RawFd, max_wait: Duration) -> io::Result<()> {
        let mut pfds = [
            libc::pollfd {
                fd: wake_rx_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let timeout_ms = max_wait.as_millis().min(i32::MAX as u128) as libc::c_int;
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::virtio::net_backend::WakePipe;
    use std::os::fd::FromRawFd;

    #[test]
    fn test_tap_backend_frame_roundtrip_via_socketpair() {
        let mut fds = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()) },
            0
        );
        let tap_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let mut backend = TapNetBackend::from_fd(tap_fd).unwrap();
        let wake = WakePipe::new().unwrap();

        // Initially no frame ready; must return immediately without blocking.
        let mut rx_buf = [0u8; 2048];
        assert_eq!(backend.recv_frame(&mut rx_buf).unwrap(), None);

        // Guest -> TAP -> peer
        let tx_frame = [0xAAu8; 64];
        backend.send_frame(&tx_frame).unwrap();
        let mut peer_rx = [0u8; 128];
        let n = unsafe {
            libc::read(
                peer_fd.as_raw_fd(),
                peer_rx.as_mut_ptr().cast::<libc::c_void>(),
                peer_rx.len(),
            )
        };
        assert_eq!(n as usize, tx_frame.len());
        assert_eq!(&peer_rx[..tx_frame.len()], &tx_frame);

        // Peer -> TAP -> guest
        let incoming = [0x55u8; 72];
        let w = unsafe {
            libc::write(
                peer_fd.as_raw_fd(),
                incoming.as_ptr().cast::<libc::c_void>(),
                incoming.len(),
            )
        };
        assert_eq!(w as usize, incoming.len());
        backend
            .poll_and_wait(wake.rx_fd(), Duration::from_millis(50))
            .unwrap();
        let got = backend.recv_frame(&mut rx_buf).unwrap().unwrap();
        assert_eq!(got, incoming.len());
        assert_eq!(&rx_buf[..got], &incoming);
    }
}
