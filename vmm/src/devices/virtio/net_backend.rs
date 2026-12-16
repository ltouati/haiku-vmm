// SPDX-License-Identifier: MIT
//! Pluggable host network backend trait, CLI configuration parser, and POSIX wake-pipe.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Maximum Ethernet frame size without FCS (14-byte header + 1500 MTU + 4-byte VLAN margin).
pub const MAX_ETH_FRAME_LEN: usize = 1522;

/// Default locally-administered guest MAC address (`52:54:00:12:34:56`).
pub const DEFAULT_GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

/// Default user-mode NAT network layout (QEMU SLIRP compatible).
pub const DEFAULT_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
pub const DEFAULT_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
pub const DEFAULT_GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

/// Host-to-guest TCP port forwarding rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFwdRule {
    pub host_ip: Ipv4Addr,
    pub host_port: u16,
    pub guest_port: u16,
}

/// Configuration for the pure-Rust user-mode NAT (`smoltcp`) backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserNetConfig {
    pub guest_mac: [u8; 6],
    pub gateway_ip: Ipv4Addr,
    pub dns_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub host_fwds: Vec<HostFwdRule>,
    /// Optional explicit upstream DNS server (otherwise parsed from host `resolv.conf`).
    pub upstream_dns: Option<Ipv4Addr>,
    /// Optional Unix socket path for live runtime `ADD <port>` / `DEL <port>` hostfwd control.
    pub net_ctl_socket: Option<PathBuf>,
    /// Allow guest traffic to `gateway_ip` (`10.0.2.2`) to reach host `127.0.0.1` (default `true`;
    /// set `loopback=off` or `restrict=on` to isolate untrusted guests from host loopback services).
    pub allow_host_loopback: bool,
    /// When `true`, block guest outbound access to host loopback and private RFC1918 LANs.
    pub restrict: bool,
}

impl Default for UserNetConfig {
    fn default() -> Self {
        Self {
            guest_mac: DEFAULT_GUEST_MAC,
            gateway_ip: DEFAULT_GATEWAY_IP,
            dns_ip: DEFAULT_DNS_IP,
            guest_ip: DEFAULT_GUEST_IP,
            host_fwds: Vec::new(),
            upstream_dns: None,
            net_ctl_socket: None,
            allow_host_loopback: true,
            restrict: false,
        }
    }
}

/// Configuration for the direct L2 TAP backend (RenkuOS `/dev/tap/<n>` or Linux `tap<n>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapNetConfig {
    pub target: String,
    pub guest_mac: [u8; 6],
}

/// Selected network backend configuration for VirtIO-Net.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetConfig {
    User(UserNetConfig),
    Tap(TapNetConfig),
}

impl NetConfig {
    #[must_use]
    pub fn guest_mac(&self) -> [u8; 6] {
        match self {
            Self::User(cfg) => cfg.guest_mac,
            Self::Tap(cfg) => cfg.guest_mac,
        }
    }

    /// Parse a `--net` CLI specification.
    ///
    /// Supported forms:
    /// - `user`
    /// - `user,hostfwd=tcp:2222:22` (binds `127.0.0.1:2222 -> guest:22`)
    /// - `user,hostfwd=tcp:0.0.0.0:2222:22`
    /// - `user,hostfwd=tcp::2222-:22` (QEMU SLIRP syntax)
    /// - `user,dns=8.8.8.8,mac=52:54:00:aa:bb:cc`
    /// - `tap:/dev/tap/0` or `tap:tap0` (optional `,mac=...`)
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let mut parts = spec.split(',');
        let head = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Empty --net specification"))?;

        if head == "user" {
            let mut cfg = UserNetConfig::default();
            for opt in parts {
                let opt = opt.trim();
                if opt.is_empty() {
                    continue;
                }
                let (key, val) = opt
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("Invalid --net user option '{opt}' (expected key=value)"))?;
                match key {
                    "hostfwd" => cfg.host_fwds.push(parse_hostfwd(val)?),
                    "mac" => cfg.guest_mac = parse_mac(val)?,
                    "dns" => {
                        cfg.upstream_dns = Some(
                            val.parse::<Ipv4Addr>()
                                .map_err(|e| anyhow::anyhow!("Invalid DNS IP '{val}': {e}"))?,
                        );
                    }
                    "loopback" => {
                        cfg.allow_host_loopback = matches!(val, "on" | "true" | "1");
                    }
                    "restrict" => {
                        cfg.restrict = matches!(val, "on" | "true" | "1");
                        if cfg.restrict {
                            cfg.allow_host_loopback = false;
                        }
                    }
                    other => anyhow::bail!("Unknown --net user option '{other}'"),
                }
            }
            Ok(Self::User(cfg))
        } else if let Some(target) = head.strip_prefix("tap:") {
            let target = target.trim();
            if target.is_empty() {
                anyhow::bail!("Missing TAP device path/name in '--net {spec}'");
            }
            let mut cfg = TapNetConfig {
                target: target.to_string(),
                guest_mac: DEFAULT_GUEST_MAC,
            };
            for opt in parts {
                let opt = opt.trim();
                if opt.is_empty() {
                    continue;
                }
                let (key, val) = opt
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("Invalid --net tap option '{opt}'"))?;
                match key {
                    "mac" => cfg.guest_mac = parse_mac(val)?,
                    other => anyhow::bail!("Unknown --net tap option '{other}'"),
                }
            }
            Ok(Self::Tap(cfg))
        } else {
            anyhow::bail!(
                "Unsupported --net backend '{head}' (expected 'user[,hostfwd=...]' or 'tap:<device>')"
            );
        }
    }

    /// Instantiate the configured host backend.
    pub fn build_backend(&self) -> anyhow::Result<Box<dyn NetBackend>> {
        match self {
            Self::User(cfg) => Ok(Box::new(crate::devices::virtio::net_user::UserNetBackend::new(
                cfg.clone(),
            )?)),
            Self::Tap(cfg) => Ok(Box::new(crate::devices::virtio::net_tap::TapNetBackend::open(
                &cfg.target,
            )?)),
        }
    }
}

fn parse_mac(s: &str) -> anyhow::Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        anyhow::bail!("Invalid MAC address '{s}' (expected 6 colon-separated hex bytes)");
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16)
            .map_err(|_| anyhow::anyhow!("Invalid hex byte '{part}' in MAC '{s}'"))?;
    }
    // Reject multicast MACs (LSB of byte 0 set)
    if mac[0] & 1 != 0 {
        anyhow::bail!("Guest MAC '{s}' must be a unicast address");
    }
    Ok(mac)
}

fn parse_hostfwd(val: &str) -> anyhow::Result<HostFwdRule> {
    let rest = val
        .strip_prefix("tcp:")
        .ok_or_else(|| anyhow::anyhow!("hostfwd only supports tcp: (got '{val}')"))?;

    // Support both QEMU style `tcp:[host_ip]:host_port-[guest_ip]:guest_port`
    // and concise style `tcp:[host_ip:]host_port:guest_port`.
    if let Some((left, right)) = rest.split_once('-') {
        let (host_ip, host_port) = parse_opt_ip_port(left)?;
        let (_guest_ip, guest_port) = parse_opt_ip_port(right)?;
        return Ok(HostFwdRule {
            host_ip: host_ip.unwrap_or(Ipv4Addr::LOCALHOST),
            host_port,
            guest_port,
        });
    }

    let fields: Vec<&str> = rest.split(':').collect();
    match fields.as_slice() {
        [hp, gp] => Ok(HostFwdRule {
            host_ip: Ipv4Addr::LOCALHOST,
            host_port: parse_port(hp)?,
            guest_port: parse_port(gp)?,
        }),
        [ip, hp, gp] => {
            let host_ip = if ip.is_empty() {
                Ipv4Addr::LOCALHOST
            } else {
                ip.parse::<Ipv4Addr>()
                    .map_err(|e| anyhow::anyhow!("Invalid hostfwd bind IP '{ip}': {e}"))?
            };
            Ok(HostFwdRule {
                host_ip,
                host_port: parse_port(hp)?,
                guest_port: parse_port(gp)?,
            })
        }
        _ => anyhow::bail!(
            "Invalid hostfwd '{val}' (use tcp:HOST_PORT:GUEST_PORT or tcp:HOST_IP:HOST_PORT:GUEST_PORT)"
        ),
    }
}

fn parse_opt_ip_port(s: &str) -> anyhow::Result<(Option<Ipv4Addr>, u16)> {
    if let Some((ip_str, port_str)) = s.split_once(':') {
        let ip = if ip_str.is_empty() {
            None
        } else {
            Some(
                ip_str
                    .parse::<Ipv4Addr>()
                    .map_err(|e| anyhow::anyhow!("Invalid IP '{ip_str}' in hostfwd: {e}"))?,
            )
        };
        Ok((ip, parse_port(port_str)?))
    } else {
        Ok((None, parse_port(s)?))
    }
}

fn parse_port(s: &str) -> anyhow::Result<u16> {
    let p: u16 = s
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid port '{s}' in hostfwd"))?;
    if p == 0 {
        anyhow::bail!("Port 0 is not valid in hostfwd");
    }
    Ok(p)
}

/// Pluggable L2 Ethernet backend driven by `VirtioNetDevice`'s worker thread.
///
/// The worker thread owns the `NetBackend` exclusively (no internal mutex needed).
pub trait NetBackend: Send {
    /// Transmit one raw Ethernet frame (without `virtio_net_hdr`) from guest to host/network.
    fn send_frame(&mut self, frame: &[u8]) -> io::Result<()>;

    /// Non-blocking dequeue of one raw Ethernet frame destined for the guest.
    /// Returns `Ok(Some(len))` when `len` bytes were written into `buf`, or `Ok(None)`.
    fn recv_frame(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;

    /// Perform a non-blocking poll/maintenance step (e.g. drive `smoltcp` & non-blocking sockets).
    fn poll_now(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Sleep until either incoming network activity is ready, `wake_rx_fd` becomes readable,
    /// or `max_wait` elapses.
    fn poll_and_wait(&mut self, wake_rx_fd: RawFd, max_wait: Duration) -> io::Result<()>;
}

/// Non-blocking POSIX self-pipe used to wake the network worker thread out of `poll(2)`.
pub struct WakePipe {
    rx: OwnedFd,
    tx: Arc<OwnedFd>,
}

/// Cloneable handle that wakes a blocked `WakePipe`.
#[derive(Clone)]
pub struct WakeHandle {
    tx: Arc<OwnedFd>,
}

impl WakePipe {
    pub fn new() -> io::Result<Self> {
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let rx = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let tx = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_cloexec(rx.as_raw_fd())?;
        set_cloexec(tx.as_raw_fd())?;
        set_nonblocking(rx.as_raw_fd())?;
        set_nonblocking(tx.as_raw_fd())?;
        Ok(Self {
            rx,
            tx: Arc::new(tx),
        })
    }

    #[must_use]
    pub fn rx_fd(&self) -> RawFd {
        self.rx.as_raw_fd()
    }

    #[must_use]
    pub fn handle(&self) -> WakeHandle {
        WakeHandle {
            tx: Arc::clone(&self.tx),
        }
    }

    /// Drain all pending wake bytes so subsequent `poll()` calls block cleanly.
    pub fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe {
                libc::read(
                    self.rx.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
        }
    }
}

impl WakeHandle {
    /// Wake the worker thread (idempotent, never blocks).
    pub fn wake(&self) {
        let byte = 1u8;
        let _ = unsafe {
            libc::write(
                self.tx.as_raw_fd(),
                (&raw const byte).cast::<libc::c_void>(),
                1,
            )
        };
    }
}

/// Configure a POSIX file descriptor for non-blocking I/O (`O_NONBLOCK`).
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Configure `FD_CLOEXEC` on a POSIX file descriptor so it never leaks across `exec`.
pub fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_net_config_variants() {
        assert_eq!(
            NetConfig::parse("user").unwrap(),
            NetConfig::User(UserNetConfig::default())
        );

        let cfg = NetConfig::parse(
            "user,hostfwd=tcp:2222:22,hostfwd=tcp:0.0.0.0:8080:80,hostfwd=tcp::9000-:90,dns=8.8.8.8,mac=52:54:00:aa:bb:cc",
        )
        .unwrap();
        match cfg {
            NetConfig::User(u) => {
                assert_eq!(u.guest_mac, [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]);
                assert_eq!(u.upstream_dns, Some(Ipv4Addr::new(8, 8, 8, 8)));
                assert_eq!(u.host_fwds.len(), 3);
                assert_eq!(
                    u.host_fwds[0],
                    HostFwdRule {
                        host_ip: Ipv4Addr::LOCALHOST,
                        host_port: 2222,
                        guest_port: 22
                    }
                );
                assert_eq!(
                    u.host_fwds[1],
                    HostFwdRule {
                        host_ip: Ipv4Addr::UNSPECIFIED,
                        host_port: 8080,
                        guest_port: 80
                    }
                );
                assert_eq!(
                    u.host_fwds[2],
                    HostFwdRule {
                        host_ip: Ipv4Addr::LOCALHOST,
                        host_port: 9000,
                        guest_port: 90
                    }
                );
            }
            NetConfig::Tap(_) => panic!("Expected User config"),
        }

        let tap = NetConfig::parse("tap:/dev/tap/0,mac=52:54:00:11:22:33").unwrap();
        assert_eq!(
            tap,
            NetConfig::Tap(TapNetConfig {
                target: "/dev/tap/0".to_string(),
                guest_mac: [0x52, 0x54, 0x00, 0x11, 0x22, 0x33],
            })
        );

        // Reject multicast MAC and port 0
        assert!(NetConfig::parse("user,mac=01:00:5e:00:00:01").is_err());
        assert!(NetConfig::parse("user,hostfwd=tcp:0:22").is_err());
        assert!(NetConfig::parse("tap:").is_err());
        assert!(NetConfig::parse("unknown").is_err());
    }
}
