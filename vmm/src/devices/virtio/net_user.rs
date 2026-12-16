// SPDX-License-Identifier: MIT
//! Pure-Rust SLIRP-style user-mode NAT backend powered by `smoltcp`.
//!
//! Provides zero-configuration networking on both RenkuOS and Linux hosts:
//! - Virtual subnet `10.0.2.0/24` (gateway `10.0.2.2`, DNS `10.0.2.3`, guest `10.0.2.15`)
//! - Built-in DHCPv4 server (DISCOVER -> OFFER, REQUEST -> ACK)
//! - ARP & ICMP Echo Reply for gateway (`10.0.2.2`) and DNS (`10.0.2.3`) via `smoltcp`
//! - Outbound TCP NAT proxy (`any_ip = true`) with non-blocking POSIX `connect(2)`
//! - Outbound UDP NAT + DNS forwarder (reads RenkuOS/Linux `resolv.conf`, fallback `1.1.1.1`)
//! - Guest-to-host loopback alias (`10.0.2.2:<port>` -> host `127.0.0.1:<port>`)
//! - Host-to-guest TCP port forwarding (`--net user,hostfwd=tcp:HOST_PORT:GUEST_PORT`)

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant as StdInstant, SystemTime};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, IpAddress, IpCidr, IpListenEndpoint, IpProtocol, Ipv4Address, Ipv4Packet,
    Ipv4Repr, TcpPacket, UdpPacket, UdpRepr,
};

use crate::devices::virtio::net_backend::{
    HostFwdRule, MAX_ETH_FRAME_LEN, NetBackend, UserNetConfig, set_cloexec, set_nonblocking,
};

/// Virtual gateway MAC address (`52:54:00:12:35:02`, QEMU SLIRP convention).
const GATEWAY_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x35, 0x02];

const MAX_PHY_QUEUE: usize = 1024;
const MAX_TCP_CONNS: usize = 256;
const MAX_UDP_CONNS: usize = 256;
const MAX_DYNAMIC_HOSTFWDS: usize = 64;
const MAX_NET_CTL_CMD_BYTES: usize = 4096;
const DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const TCP_SOCKET_BUF_SIZE: usize = 256 * 1024;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const LISTEN_ORPHAN_TIMEOUT: Duration = Duration::from_secs(5);
const TIME_WAIT_GRACE: Duration = Duration::from_secs(2);
const ETH_MTU_WITH_HEADER: usize = 1514;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const DNS_PORT: u16 = 53;

/// In-memory Ethernet PHY bridging `VirtioNetDevice` and `smoltcp::iface::Interface`.
struct VirtualPhy {
    /// Guest -> smoltcp frames.
    rx_queue: VecDeque<Vec<u8>>,
    /// smoltcp -> Guest frames.
    tx_queue: VecDeque<Vec<u8>>,
    /// Recycled Ethernet frame buffers to avoid per-packet heap allocations.
    buf_pool: Vec<Vec<u8>>,
}

impl VirtualPhy {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(128),
            tx_queue: VecDeque::with_capacity(128),
            buf_pool: Vec::with_capacity(128),
        }
    }

    fn alloc_frame(&mut self, len: usize) -> Vec<u8> {
        if let Some(mut v) = self.buf_pool.pop() {
            v.resize(len, 0);
            v
        } else {
            vec![0u8; len]
        }
    }

    fn recycle_frame(&mut self, mut buf: Vec<u8>) {
        if self.buf_pool.len() < 256 && buf.capacity() <= 2048 {
            buf.clear();
            self.buf_pool.push(buf);
        }
    }

    fn push_rx(&mut self, frame: Vec<u8>) {
        if self.rx_queue.len() < MAX_PHY_QUEUE {
            self.rx_queue.push_back(frame);
        }
    }

    fn push_tx(&mut self, frame: Vec<u8>) {
        if self.tx_queue.len() < MAX_PHY_QUEUE {
            self.tx_queue.push_back(frame);
        }
    }
}

struct VirtualRxToken(Vec<u8>);

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    buf_pool: &'a mut Vec<Vec<u8>>,
}

impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = if let Some(mut v) = self.buf_pool.pop() {
            v.resize(len, 0);
            v
        } else {
            vec![0u8; len]
        };
        let res = f(&mut buf);
        if self.tx_queue.len() < MAX_PHY_QUEUE {
            self.tx_queue.push_back(buf);
        } else if self.buf_pool.len() < 256 && buf.capacity() <= 2048 {
            buf.clear();
            self.buf_pool.push(buf);
        }
        res
    }
}

impl Device for VirtualPhy {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_queue.pop_front()?;
        Some((
            VirtualRxToken(frame),
            VirtualTxToken {
                tx_queue: &mut self.tx_queue,
                buf_pool: &mut self.buf_pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_PHY_QUEUE {
            return None;
        }
        Some(VirtualTxToken {
            tx_queue: &mut self.tx_queue,
            buf_pool: &mut self.buf_pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = ETH_MTU_WITH_HEADER;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct TcpTuple {
    guest_ip: Ipv4Addr,
    guest_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

enum HostTcpState {
    Connecting {
        stream: TcpStream,
        started: StdInstant,
    },
    Connected {
        stream: TcpStream,
        to_host_buf: VecDeque<u8>,
        host_read_closed: bool,
        host_write_closed: bool,
    },
    /// Transient state used only to move `TcpStream` between variants without `dup(2)`.
    Transitioning,
}

struct TcpConn {
    tuple: TcpTuple,
    handle: SocketHandle,
    host: HostTcpState,
    created: StdInstant,
    time_wait_since: Option<StdInstant>,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct UdpKey {
    guest_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

struct UdpFlow {
    socket: UdpSocket,
    guest_ip: Ipv4Addr,
    target_addr: SocketAddrV4,
    last_active: StdInstant,
}

struct PendingNetCtl {
    stream: UnixStream,
    buf: Vec<u8>,
    accepted: StdInstant,
}

const MAX_PENDING_NET_CTL: usize = 8;
const NET_CTL_TIMEOUT: Duration = Duration::from_millis(200);

struct HostFwdListener {
    listener: TcpListener,
    host_ip: Ipv4Addr,
    host_port: u16,
    guest_port: u16,
    is_dynamic: bool,
}

/// Tracks upstream IPv4 DNS server with periodic `resolv.conf` `(mtime, len)` reload.
struct DnsResolverState {
    explicit: Option<Ipv4Addr>,
    candidates: Vec<PathBuf>,
    current_dns: Ipv4Addr,
    last_check: StdInstant,
    last_sig: Option<(PathBuf, Option<SystemTime>, u64)>,
}

impl DnsResolverState {
    fn new(explicit: Option<Ipv4Addr>) -> Self {
        Self::with_candidates(
            explicit,
            vec![
                PathBuf::from("/boot/system/settings/network/resolv.conf"),
                PathBuf::from("/etc/resolv.conf"),
            ],
        )
    }

    fn with_candidates(explicit: Option<Ipv4Addr>, candidates: Vec<PathBuf>) -> Self {
        let mut state = Self {
            explicit,
            candidates,
            current_dns: explicit.unwrap_or(Ipv4Addr::new(1, 1, 1, 1)),
            last_check: StdInstant::now(),
            last_sig: None,
        };
        if explicit.is_none() {
            state.reload_now();
        }
        state
    }

    #[must_use]
    fn current(&self) -> Ipv4Addr {
        self.current_dns
    }

    fn maybe_refresh(&mut self, now: StdInstant) {
        if self.explicit.is_some() || now.duration_since(self.last_check) < DNS_REFRESH_INTERVAL {
            return;
        }
        self.last_check = now;
        self.reload_now();
    }

    #[cfg(test)]
    fn force_refresh_for_test(&mut self) {
        if self.explicit.is_none() {
            self.reload_now();
        }
    }

    fn reload_now(&mut self) {
        for path in &self.candidates {
            let Ok(meta) = std::fs::metadata(path) else {
                continue;
            };
            let sig = (path.clone(), meta.modified().ok(), meta.len());
            if self.last_sig.as_ref() == Some(&sig) {
                return;
            }
            if let Some(ip) = parse_resolv_conf_dns(path) {
                if ip != self.current_dns {
                    log::info!(
                        "VirtIO-Net: upstream DNS updated to {ip} (from {})",
                        path.display()
                    );
                }
                self.current_dns = ip;
                self.last_sig = Some(sig);
                return;
            }
        }
    }
}

/// Pure-Rust user-mode NAT backend implementing `NetBackend`.
pub struct UserNetBackend {
    cfg: UserNetConfig,
    guest_mac: EthernetAddress,
    dns_state: DnsResolverState,
    epoch: StdInstant,
    phy: VirtualPhy,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_conns: Vec<TcpConn>,
    udp_flows: HashMap<UdpKey, UdpFlow>,
    fwd_listeners: Vec<HostFwdListener>,
    net_ctl: Option<(UnixListener, PathBuf)>,
    pending_net_ctl: Vec<PendingNetCtl>,
    next_ephemeral_port: u16,
    pollfds: Vec<libc::pollfd>,
    scratch: Vec<u8>,
}

impl Drop for UserNetBackend {
    fn drop(&mut self) {
        if let Some((_, path)) = self.net_ctl.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn is_restricted_destination(ip: Ipv4Addr) -> bool {
    if ip.is_private() {
        return true;
    }
    let o = ip.octets();
    // CGNAT 100.64.0.0/10 (RFC 6598)
    (o[0] == 100 && (o[1] & 0xC0) == 64)
        // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        // Reserved 240.0.0.0/4
        || o[0] >= 240
}

impl UserNetBackend {
    pub fn new(cfg: UserNetConfig) -> anyhow::Result<Self> {
        let dns_state = DnsResolverState::new(cfg.upstream_dns);
        let guest_mac = EthernetAddress(cfg.guest_mac);
        let epoch = StdInstant::now();

        let mut phy = VirtualPhy::new();
        let mut iface_cfg = IfaceConfig::new(EthernetAddress(GATEWAY_MAC).into());
        iface_cfg.random_seed = rand::random();
        let mut iface = Interface::new(iface_cfg, &mut phy, SmolInstant::from_millis(0));

        let gw = to_smol_v4(cfg.gateway_ip);
        let dns = to_smol_v4(cfg.dns_ip);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(gw), 24));
            if dns != gw {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(dns), 24));
            }
        });
        // Accept IPv4 packets addressed to ANY destination IP so smoltcp can terminate
        // guest outbound TCP connections to arbitrary internet hosts.
        iface.set_any_ip(true);

        let mut fwd_listeners = Vec::with_capacity(cfg.host_fwds.len());
        for rule in &cfg.host_fwds {
            let bind_addr = SocketAddrV4::new(rule.host_ip, rule.host_port);
            let listener = TcpListener::bind(bind_addr).map_err(|e| {
                anyhow::anyhow!(
                    "Failed to bind hostfwd tcp:{}:{} -> guest:{}: {e}",
                    rule.host_ip,
                    rule.host_port,
                    rule.guest_port
                )
            })?;
            listener.set_nonblocking(true)?;
            log::info!(
                "VirtIO-Net hostfwd: listening on {} -> {}:{}",
                bind_addr,
                cfg.guest_ip,
                rule.guest_port
            );
            fwd_listeners.push(HostFwdListener {
                listener,
                host_ip: rule.host_ip,
                host_port: rule.host_port,
                guest_port: rule.guest_port,
                is_dynamic: false,
            });
        }

        let net_ctl = if let Some(ctl_path) = cfg.net_ctl_socket.as_ref() {
            let listener = crate::devices::virtio::bind_private_unix_listener(ctl_path).map_err(
                |e| anyhow::anyhow!("Failed to bind --net-ctl '{}': {e}", ctl_path.display()),
            )?;
            listener.set_nonblocking(true)?;
            log::info!("VirtIO-Net control socket listening on {}", ctl_path.display());
            Some((listener, ctl_path.clone()))
        } else {
            None
        };

        log::info!(
            "VirtIO-Net user-mode NAT initialized: guest={} gw={} dns={} (upstream={})",
            cfg.guest_ip,
            cfg.gateway_ip,
            cfg.dns_ip,
            dns_state.current()
        );

        Ok(Self {
            cfg,
            guest_mac,
            dns_state,
            epoch,
            phy,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp_conns: Vec::new(),
            udp_flows: HashMap::new(),
            fwd_listeners,
            net_ctl,
            pending_net_ctl: Vec::new(),
            next_ephemeral_port: 40_000,
            pollfds: Vec::with_capacity(64),
            scratch: vec![0u8; 64 * 1024],
        })
    }

    /// Dynamically bind a new host-to-guest TCP forward at runtime (e.g. from `rsl-agent`).
    pub fn add_dynamic_hostfwd(&mut self, rule: HostFwdRule) -> io::Result<()> {
        if rule.host_port == 0 || rule.guest_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "port 0 not allowed",
            ));
        }
        // Never duplicate an existing static or dynamic binding.
        if self
            .fwd_listeners
            .iter()
            .any(|f| f.host_ip == rule.host_ip && f.host_port == rule.host_port)
        {
            return Ok(());
        }
        let dyn_count = self.fwd_listeners.iter().filter(|f| f.is_dynamic).count();
        if dyn_count >= MAX_DYNAMIC_HOSTFWDS {
            return Err(io::Error::other("MAX_DYNAMIC_HOSTFWDS reached"));
        }
        let bind_addr = SocketAddrV4::new(rule.host_ip, rule.host_port);
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        log::info!(
            "VirtIO-Net auto-hostfwd: bound {} -> {}:{}",
            bind_addr,
            self.cfg.guest_ip,
            rule.guest_port
        );
        self.fwd_listeners.push(HostFwdListener {
            listener,
            host_ip: rule.host_ip,
            host_port: rule.host_port,
            guest_port: rule.guest_port,
            is_dynamic: true,
        });
        Ok(())
    }

    /// Dynamically release a previously added dynamic host-to-guest TCP forward.
    /// Static CLI `hostfwd` bindings cannot be removed dynamically.
    pub fn remove_dynamic_hostfwd(&mut self, host_ip: Ipv4Addr, host_port: u16) -> bool {
        let before = self.fwd_listeners.len();
        self.fwd_listeners.retain(|f| {
            !(f.is_dynamic && f.host_ip == host_ip && f.host_port == host_port)
        });
        let removed = self.fwd_listeners.len() < before;
        if removed {
            log::info!("VirtIO-Net auto-hostfwd: released {host_ip}:{host_port}");
        }
        removed
    }

    fn poll_net_ctl(&mut self) {
        let now = StdInstant::now();
        if let Some((listener, _)) = self.net_ctl.as_ref() {
            while self.pending_net_ctl.len() < MAX_PENDING_NET_CTL {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stream.set_nonblocking(true).is_ok() {
                            self.pending_net_ctl.push(PendingNetCtl {
                                stream,
                                buf: Vec::with_capacity(64),
                                accepted: now,
                            });
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }

        let mut cmds: Vec<String> = Vec::new();
        let mut idx = 0;
        while idx < self.pending_net_ctl.len() {
            let mut done = false;
            {
                let client = &mut self.pending_net_ctl[idx];
                let mut tmp = [0u8; 512];
                loop {
                    let rem = MAX_NET_CTL_CMD_BYTES.saturating_sub(client.buf.len());
                    if rem == 0 {
                        done = true;
                        break;
                    }
                    let chunk = rem.min(tmp.len());
                    match client.stream.read(&mut tmp[..chunk]) {
                        Ok(0) => {
                            done = true;
                            break;
                        }
                        Ok(n) => {
                            client.buf.extend_from_slice(&tmp[..n]);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            done = true;
                            break;
                        }
                    }
                }
                if !done && now.duration_since(client.accepted) >= NET_CTL_TIMEOUT {
                    done = true;
                }
            }
            if done {
                let client = self.pending_net_ctl.swap_remove(idx);
                if let Ok(text) = String::from_utf8(client.buf) {
                    // Only process complete newline-terminated lines so timed-out or
                    // buffer-capped partial commands cannot be parsed as truncated ports.
                    if let Some(last_nl) = text.rfind('\n') {
                        cmds.push(text[..=last_nl].to_string());
                    }
                }
            } else {
                idx += 1;
            }
        }

        for batch in cmds {
            for line in batch.lines() {
                let mut parts = line.split_whitespace();
                let Some(op) = parts.next() else {
                    continue;
                };
                let Some(port) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
                    continue;
                };
                match op {
                    "ADD" => {
                        // Reject privileged ports (< 1024) on dynamic guest-triggered forwards.
                        if port < 1024 {
                            log::warn!("VirtIO-Net --net-ctl rejected privileged port ADD {port}");
                            continue;
                        }
                        if let Err(e) = self.add_dynamic_hostfwd(HostFwdRule {
                            host_ip: Ipv4Addr::LOCALHOST,
                            host_port: port,
                            guest_port: port,
                        }) {
                            log::debug!("VirtIO-Net --net-ctl ADD {port} skipped: {e}");
                        }
                    }
                    "DEL" => {
                        self.remove_dynamic_hostfwd(Ipv4Addr::LOCALHOST, port);
                    }
                    _ => {}
                }
            }
        }
    }

    fn now_smol(&self) -> SmolInstant {
        let micros = self.epoch.elapsed().as_micros();
        SmolInstant::from_micros(i64::try_from(micros).unwrap_or(i64::MAX))
    }

    fn alloc_ephemeral_port(&mut self) -> u16 {
        for _ in 0..20_000 {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = if p >= 60_000 { 40_000 } else { p + 1 };
            let in_use = self
                .tcp_conns
                .iter()
                .any(|c| c.tuple.remote_ip == self.cfg.gateway_ip && c.tuple.remote_port == p);
            if !in_use {
                return p;
            }
        }
        self.next_ephemeral_port
    }

    fn resolve_outbound_target(&mut self, dst_ip: Ipv4Addr, dst_port: u16) -> Option<Ipv4Addr> {
        if dst_ip == self.cfg.guest_ip
            || dst_ip.is_broadcast()
            || dst_ip.is_multicast()
            || dst_ip.is_unspecified()
            || dst_ip.is_loopback()
            || dst_ip.is_link_local()
        {
            return None;
        }
        if dst_ip == self.cfg.dns_ip {
            if dst_port != DNS_PORT {
                return None;
            }
            self.dns_state.maybe_refresh(StdInstant::now());
            return Some(self.dns_state.current());
        }
        if dst_ip == self.cfg.gateway_ip {
            if !self.cfg.allow_host_loopback {
                return None;
            }
            return Some(Ipv4Addr::LOCALHOST);
        }
        if self.cfg.restrict && is_restricted_destination(dst_ip) {
            return None;
        }
        Some(dst_ip)
    }

    fn handle_dhcp(&mut self, eth_src: EthernetAddress, udp_payload: &[u8]) -> bool {
        let Ok(pkt) = DhcpPacket::new_checked(udp_payload) else {
            return false;
        };
        let Ok(req) = DhcpRepr::parse(&pkt) else {
            return false;
        };

        let reply_type = match req.message_type {
            DhcpMessageType::Discover => DhcpMessageType::Offer,
            DhcpMessageType::Request => DhcpMessageType::Ack,
            _ => return true, // Consume other client DHCP messages silently
        };

        self.guest_mac = eth_src;
        let gw = to_smol_v4(self.cfg.gateway_ip);
        let guest_ip = to_smol_v4(self.cfg.guest_ip);
        let dns_ip = to_smol_v4(self.cfg.dns_ip);

        let reply = DhcpRepr {
            message_type: reply_type,
            transaction_id: req.transaction_id,
            secs: 0,
            client_hardware_address: req.client_hardware_address,
            client_ip: if reply_type == DhcpMessageType::Ack {
                req.client_ip
            } else {
                Ipv4Address::UNSPECIFIED
            },
            your_ip: guest_ip,
            server_ip: gw,
            router: Some(gw),
            subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: req.broadcast,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(gw),
            parameter_request_list: None,
            dns_servers: Some(std::iter::once(dns_ip).collect()),
            max_size: None,
            lease_duration: Some(86_400),
            renew_duration: Some(43_200),
            rebind_duration: Some(75_600),
            additional_options: &[],
        };

        let dhcp_len = reply.buffer_len();
        let mut dhcp_buf = vec![0u8; dhcp_len];
        if let Ok(mut out_pkt) = DhcpPacket::new_checked(&mut dhcp_buf) {
            if reply.emit(&mut out_pkt).is_err() {
                return true;
            }
        } else {
            return true;
        }

        let (dst_mac, dst_ip) = if req.broadcast || req.client_ip.is_unspecified() {
            (EthernetAddress::BROADCAST, Ipv4Address::BROADCAST)
        } else {
            (req.client_hardware_address, req.client_ip)
        };

        if let Some(frame) = build_udp_ipv4_eth_frame(
            EthernetAddress(GATEWAY_MAC),
            dst_mac,
            gw,
            dst_ip,
            DHCP_SERVER_PORT,
            DHCP_CLIENT_PORT,
            &dhcp_buf,
        ) {
            self.phy.push_tx(frame);
        }
        true
    }

    fn handle_guest_udp(
        &mut self,
        eth_src: EthernetAddress,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) {
        self.guest_mac = eth_src;

        let Some(target_ip) = self.resolve_outbound_target(dst_ip, dst_port) else {
            return;
        };
        let target_addr = SocketAddrV4::new(target_ip, dst_port);

        let key = UdpKey {
            guest_port: src_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
        };

        let now = StdInstant::now();
        if !self.udp_flows.contains_key(&key) {
            if self.udp_flows.len() >= MAX_UDP_CONNS
                && let Some(oldest_key) = self
                    .udp_flows
                    .iter()
                    .min_by_key(|(_, f)| f.last_active)
                    .map(|(k, _)| *k)
            {
                self.udp_flows.remove(&oldest_key);
            }

            let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) else {
                return;
            };
            if sock.set_nonblocking(true).is_err() {
                return;
            }
            self.udp_flows.insert(
                key,
                UdpFlow {
                    socket: sock,
                    guest_ip: src_ip,
                    target_addr,
                    last_active: now,
                },
            );
        }

        if let Some(flow) = self.udp_flows.get_mut(&key) {
            flow.guest_ip = src_ip;
            flow.target_addr = target_addr;
            flow.last_active = now;
            let _ = flow.socket.send_to(payload, target_addr);
        }
    }

    fn maybe_prepare_outbound_tcp(
        &mut self,
        eth_src: EthernetAddress,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) {
        self.guest_mac = eth_src;
        let Some(host_target_ip) = self.resolve_outbound_target(dst_ip, dst_port) else {
            return;
        };

        let tuple = TcpTuple {
            guest_ip: src_ip,
            guest_port: src_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
        };

        // Retransmitted SYN for an already-tracked tuple? Let smoltcp handle it directly.
        if self.tcp_conns.iter().any(|c| c.tuple == tuple) {
            return;
        }
        if self.tcp_conns.len() >= MAX_TCP_CONNS {
            log::warn!("VirtIO-Net: MAX_TCP_CONNS ({MAX_TCP_CONNS}) reached; dropping SYN");
            return;
        }

        let host_state = match connect_tcp_nonblocking(host_target_ip, dst_port) {
            Ok(state) => state,
            Err(e) => {
                log::debug!("VirtIO-Net outbound TCP connect {host_target_ip}:{dst_port} failed immediately: {e}");
                // Do not open a listening smoltcp socket so smoltcp replies with TCP RST.
                return;
            }
        };

        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]),
            TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]),
        );
        let listen_ep = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(to_smol_v4(dst_ip))),
            port: dst_port,
        };
        if sock.listen(listen_ep).is_err() {
            return;
        }

        let handle = self.sockets.add(sock);
        self.tcp_conns.push(TcpConn {
            tuple,
            handle,
            host: host_state,
            created: StdInstant::now(),
            time_wait_since: None,
        });
    }

    fn poll_hostfwd_listeners(&mut self) {
        let mut accepted = Vec::new();
        let avail = MAX_TCP_CONNS.saturating_sub(self.tcp_conns.len());
        'outer: for fwd in &self.fwd_listeners {
            while accepted.len() < avail {
                match fwd.listener.accept() {
                    Ok((stream, _peer)) => {
                        if stream.set_nonblocking(true).is_ok() {
                            let _ = stream.set_nodelay(true);
                            accepted.push((stream, fwd.guest_port));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            if accepted.len() >= avail {
                break 'outer;
            }
        }

        for (stream, guest_port) in accepted {
            if self.tcp_conns.len() >= MAX_TCP_CONNS {
                log::warn!("VirtIO-Net hostfwd: MAX_TCP_CONNS reached, rejecting connection");
                continue;
            }

            let local_port = self.alloc_ephemeral_port();
            let mut sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]),
                TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]),
            );
            let remote = (IpAddress::Ipv4(to_smol_v4(self.cfg.guest_ip)), guest_port);
            let local = (
                IpAddress::Ipv4(to_smol_v4(self.cfg.gateway_ip)),
                local_port,
            );
            if sock.connect(self.iface.context(), remote, local).is_err() {
                continue;
            }

            let handle = self.sockets.add(sock);
            self.tcp_conns.push(TcpConn {
                tuple: TcpTuple {
                    guest_ip: self.cfg.guest_ip,
                    guest_port,
                    remote_ip: self.cfg.gateway_ip,
                    remote_port: local_port,
                },
                handle,
                host: HostTcpState::Connected {
                    stream,
                    to_host_buf: VecDeque::new(),
                    host_read_closed: false,
                    host_write_closed: false,
                },
                created: StdInstant::now(),
                time_wait_since: None,
            });
        }
    }

    fn pump_udp(&mut self) {
        let now = StdInstant::now();
        let gw_mac = EthernetAddress(GATEWAY_MAC);
        let guest_mac = self.guest_mac;
        let mut out_frames = Vec::new();

        'flows: for (key, flow) in &mut self.udp_flows {
            while out_frames.len() < MAX_PHY_QUEUE {
                match flow.socket.recv_from(&mut self.scratch[..1472]) {
                    Ok((n, from)) => {
                        // Drop spoofed replies not originating from the expected remote endpoint.
                        if from != SocketAddr::V4(flow.target_addr) {
                            continue;
                        }
                        flow.last_active = now;
                        if let Some(frame) = build_udp_ipv4_eth_frame(
                            gw_mac,
                            guest_mac,
                            to_smol_v4(key.remote_ip),
                            to_smol_v4(flow.guest_ip),
                            key.remote_port,
                            key.guest_port,
                            &self.scratch[..n],
                        ) {
                            out_frames.push(frame);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            if out_frames.len() >= MAX_PHY_QUEUE {
                break 'flows;
            }
        }

        for frame in out_frames {
            self.phy.push_tx(frame);
        }

        self.udp_flows
            .retain(|_, flow| now.duration_since(flow.last_active) < UDP_IDLE_TIMEOUT);
    }

    fn pump_tcp(&mut self) {
        let now = StdInstant::now();
        let mut idx = 0;
        let mut to_remove_after_poll: Vec<SocketHandle> = Vec::new();

        while idx < self.tcp_conns.len() {
            let mut remove = false;
            let mut aborted = false;
            let handle = self.tcp_conns[idx].handle;
            let created = self.tcp_conns[idx].created;

            // 1. Advance non-blocking connect if still in progress (no dup(2) clone).
            let mut promote_connected = false;
            let mut connect_failed = false;

            if let HostTcpState::Connecting { stream, started } = &self.tcp_conns[idx].host {
                if now.duration_since(*started) >= TCP_CONNECT_TIMEOUT {
                    connect_failed = true;
                } else {
                    match check_connect_ready(stream.as_raw_fd()) {
                        ConnectStatus::InProgress => {}
                        ConnectStatus::Connected => promote_connected = true,
                        ConnectStatus::Failed => connect_failed = true,
                    }
                }
            }

            if connect_failed {
                let sock = self.sockets.get_mut::<TcpSocket>(handle);
                sock.abort();
                remove = true;
                aborted = true;
            } else if promote_connected {
                let prev = std::mem::replace(
                    &mut self.tcp_conns[idx].host,
                    HostTcpState::Transitioning,
                );
                if let HostTcpState::Connecting { stream, .. } = prev {
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.set_nodelay(true);
                    self.tcp_conns[idx].host = HostTcpState::Connected {
                        stream,
                        to_host_buf: VecDeque::new(),
                        host_read_closed: false,
                        host_write_closed: false,
                    };
                }
            }

            // 2. Pump bidirectional data when connected.
            if !remove
                && let HostTcpState::Connected {
                    stream,
                    to_host_buf,
                    host_read_closed,
                    host_write_closed,
                } = &mut self.tcp_conns[idx].host
            {
                let sock = self.sockets.get_mut::<TcpSocket>(handle);

                // Guest -> Host
                if !*host_write_closed {
                    // Drain from smoltcp into staging buffer if room
                    while sock.can_recv() && to_host_buf.len() < TCP_SOCKET_BUF_SIZE {
                        let max_pull = (TCP_SOCKET_BUF_SIZE - to_host_buf.len()).min(self.scratch.len());
                        match sock.recv_slice(&mut self.scratch[..max_pull]) {
                            Ok(0) => break,
                            Ok(n) => to_host_buf.extend(&self.scratch[..n]),
                            Err(_) => break,
                        }
                    }

                    // Flush staging buffer to host TCP socket
                    while !to_host_buf.is_empty() {
                        let (first, _) = to_host_buf.as_slices();
                        match stream.write(first) {
                            Ok(0) => {
                                *host_write_closed = true;
                                break;
                            }
                            Ok(n) => {
                                to_host_buf.drain(..n);
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => {
                                sock.abort();
                                remove = true;
                                aborted = true;
                                break;
                            }
                        }
                    }

                    // Propagate guest FIN to host once all buffered bytes are written
                    if !remove && to_host_buf.is_empty() && !sock.may_recv() && sock.state() != tcp::State::SynReceived && sock.state() != tcp::State::SynSent && sock.state() != tcp::State::Listen {
                        let _ = stream.shutdown(Shutdown::Write);
                        *host_write_closed = true;
                    }
                }

                // Host -> Guest
                if !remove && !*host_read_closed && sock.can_send() {
                    loop {
                        let free = sock.send_capacity().saturating_sub(sock.send_queue());
                        if free == 0 {
                            break;
                        }
                        let to_read = free.min(self.scratch.len());
                        match stream.read(&mut self.scratch[..to_read]) {
                            Ok(0) => {
                                *host_read_closed = true;
                                sock.close();
                                break;
                            }
                            Ok(n) => {
                                if sock.send_slice(&self.scratch[..n]).is_err() {
                                    sock.abort();
                                    remove = true;
                                    aborted = true;
                                    break;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => {
                                sock.abort();
                                remove = true;
                                aborted = true;
                                break;
                            }
                        }
                    }
                }
            }

            // 3. Reap closed, orphaned, or aged TimeWait sockets.
            if !remove {
                let sock = self.sockets.get::<TcpSocket>(handle);
                let st = sock.state();
                if st == tcp::State::Closed
                    || (st == tcp::State::Listen && now.duration_since(created) > LISTEN_ORPHAN_TIMEOUT)
                {
                    remove = true;
                } else if st == tcp::State::TimeWait {
                    let tw_start = *self.tcp_conns[idx].time_wait_since.get_or_insert(now);
                    if now.duration_since(tw_start) >= TIME_WAIT_GRACE {
                        remove = true;
                    }
                }
            }

            if remove {
                let conn = self.tcp_conns.swap_remove(idx);
                if aborted {
                    // Keep socket in SocketSet across one iface.poll() so smoltcp emits TCP RST.
                    to_remove_after_poll.push(conn.handle);
                } else {
                    self.sockets.remove(conn.handle);
                }
            } else {
                idx += 1;
            }
        }

        if !to_remove_after_poll.is_empty() {
            let smol_now = self.now_smol();
            let _ = self.iface.poll(smol_now, &mut self.phy, &mut self.sockets);
            for handle in to_remove_after_poll {
                self.sockets.remove(handle);
            }
        }
    }
}

impl NetBackend for UserNetBackend {
    fn send_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.len() < 14 || frame.len() > MAX_ETH_FRAME_LEN {
            return Ok(());
        }

        if let Ok(eth) = EthernetFrame::new_checked(frame)
            && eth.ethertype() == EthernetProtocol::Ipv4
            && let Ok(ip) = Ipv4Packet::new_checked(eth.payload())
            && ip.frag_offset() == 0
            && !ip.more_frags()
        {
            let src_ip = from_smol_v4(ip.src_addr());
            let dst_ip = from_smol_v4(ip.dst_addr());

            match ip.next_header() {
                IpProtocol::Udp => {
                    if let Ok(udp) = UdpPacket::new_checked(ip.payload()) {
                        let sp = udp.src_port();
                        let dp = udp.dst_port();
                        if sp == DHCP_CLIENT_PORT && dp == DHCP_SERVER_PORT {
                            if self.handle_dhcp(eth.src_addr(), udp.payload()) {
                                return Ok(());
                            }
                        } else {
                            self.handle_guest_udp(
                                eth.src_addr(),
                                src_ip,
                                sp,
                                dst_ip,
                                dp,
                                udp.payload(),
                            );
                            return Ok(());
                        }
                    }
                }
                IpProtocol::Tcp => {
                    if let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                        && tcp.syn()
                        && !tcp.ack()
                    {
                        self.maybe_prepare_outbound_tcp(
                            eth.src_addr(),
                            src_ip,
                            tcp.src_port(),
                            dst_ip,
                            tcp.dst_port(),
                        );
                    }
                }
                _ => {}
            }
        }

        // Feed Ethernet frame into smoltcp and poll immediately so any newly-created
        // listening TCP socket binds deterministically to this 4-tuple.
        let mut pooled = self.phy.alloc_frame(frame.len());
        pooled.copy_from_slice(frame);
        self.phy.push_rx(pooled);
        let now = self.now_smol();
        let _ = self.iface.poll(now, &mut self.phy, &mut self.sockets);
        Ok(())
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(frame) = self.phy.tx_queue.pop_front() else {
            return Ok(None);
        };
        let len = frame.len();
        if len > buf.len() {
            self.phy.recycle_frame(frame);
            return Ok(None);
        }
        buf[..len].copy_from_slice(&frame);
        self.phy.recycle_frame(frame);
        Ok(Some(len))
    }

    fn poll_now(&mut self) -> io::Result<()> {
        self.poll_net_ctl();
        self.poll_hostfwd_listeners();
        self.pump_udp();
        let now = self.now_smol();
        let _ = self.iface.poll(now, &mut self.phy, &mut self.sockets);
        self.pump_tcp();
        let now = self.now_smol();
        let _ = self.iface.poll(now, &mut self.phy, &mut self.sockets);
        Ok(())
    }

    fn poll_and_wait(&mut self, wake_rx_fd: RawFd, max_wait: Duration) -> io::Result<()> {
        // If we already have frames queued for the guest, return immediately.
        if !self.phy.tx_queue.is_empty() {
            return Ok(());
        }

        self.pollfds.clear();
        self.pollfds.push(libc::pollfd {
            fd: wake_rx_fd,
            events: libc::POLLIN,
            revents: 0,
        });

        if let Some((ctl_listener, _)) = self.net_ctl.as_ref() {
            self.pollfds.push(libc::pollfd {
                fd: ctl_listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        for client in &self.pending_net_ctl {
            self.pollfds.push(libc::pollfd {
                fd: client.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }

        for fwd in &self.fwd_listeners {
            self.pollfds.push(libc::pollfd {
                fd: fwd.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }

        for flow in self.udp_flows.values() {
            self.pollfds.push(libc::pollfd {
                fd: flow.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }

        let mut any_connecting = false;
        for conn in &self.tcp_conns {
            match &conn.host {
                HostTcpState::Connecting { stream, .. } => {
                    any_connecting = true;
                    self.pollfds.push(libc::pollfd {
                        fd: stream.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    });
                }
                HostTcpState::Connected {
                    stream,
                    to_host_buf,
                    host_read_closed,
                    host_write_closed,
                } => {
                    let sock = self.sockets.get::<TcpSocket>(conn.handle);
                    let mut ev = 0i16;
                    if !*host_read_closed && sock.can_send() {
                        ev |= libc::POLLIN;
                    }
                    if !*host_write_closed && !to_host_buf.is_empty() {
                        ev |= libc::POLLOUT;
                    }
                    if ev != 0 {
                        self.pollfds.push(libc::pollfd {
                            fd: stream.as_raw_fd(),
                            events: ev,
                            revents: 0,
                        });
                    }
                }
                HostTcpState::Transitioning => {}
            }
        }

        let now = self.now_smol();
        let mut wait = self
            .iface
            .poll_delay(now, &self.sockets)
            .map_or(max_wait, |d| Duration::from_micros(d.total_micros()).min(max_wait));
        if any_connecting {
            wait = wait.min(Duration::from_millis(200));
        }

        let timeout_ms = wait.as_millis().min(i32::MAX as u128) as libc::c_int;
        let rc = unsafe {
            libc::poll(
                self.pollfds.as_mut_ptr(),
                self.pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        Ok(())
    }
}

fn to_smol_v4(ip: Ipv4Addr) -> Ipv4Address {
    Ipv4Address::from_octets(ip.octets())
}

fn from_smol_v4(ip: Ipv4Address) -> Ipv4Addr {
    Ipv4Addr::from(ip.octets())
}

/// Build an Ethernet + IPv4 + UDP frame with valid IPv4 and UDP checksums.
fn build_udp_ipv4_eth_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv4Address,
    dst_ip: Ipv4Address,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len() + payload.len();
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };

    let total_len = eth_repr.buffer_len() + ip_repr.buffer_len() + udp_len;
    if total_len > MAX_ETH_FRAME_LEN {
        return None;
    }

    let mut frame = vec![0u8; total_len];
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
    eth_repr.emit(&mut eth_pkt);

    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
    let mut csum = ChecksumCapabilities::default();
    csum.ipv4 = Checksum::Both;
    csum.udp = Checksum::Both;
    ip_repr.emit(&mut ip_pkt, &csum);

    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(src_ip),
        &IpAddress::Ipv4(dst_ip),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &csum,
    );
    Some(frame)
}

/// Initiate a non-blocking IPv4 TCP connection (works identically on RenkuOS and Linux).
fn connect_tcp_nonblocking(ip: Ipv4Addr, port: u16) -> io::Result<HostTcpState> {
    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // Wrap immediately in OwnedFd so no error path can ever leak the descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    set_cloexec(owned.as_raw_fd())?;
    set_nonblocking(owned.as_raw_fd())?;

    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            owned.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&raw const one).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    #[cfg(target_os = "haiku")]
    {
        addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    addr.sin_family = libc::AF_INET as _;
    addr.sin_port = port.to_be();
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    };

    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let stream = TcpStream::from(owned);
    if rc == 0 {
        return Ok(HostTcpState::Connected {
            stream,
            to_host_buf: VecDeque::new(),
            host_read_closed: false,
            host_write_closed: false,
        });
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINPROGRESS) || err.kind() == io::ErrorKind::WouldBlock {
        Ok(HostTcpState::Connecting {
            stream,
            started: StdInstant::now(),
        })
    } else {
        Err(err)
    }
}

enum ConnectStatus {
    InProgress,
    Connected,
    Failed,
}

fn check_connect_ready(fd: RawFd) -> ConnectStatus {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    if rc < 0 {
        return ConnectStatus::Failed;
    }
    if rc == 0 {
        return ConnectStatus::InProgress;
    }
    let mut so_error: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let grc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut so_error).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if grc < 0 || so_error != 0 {
        ConnectStatus::Failed
    } else {
        ConnectStatus::Connected
    }
}

/// Parse the first valid IPv4 `nameserver` entry from a `resolv.conf` file.
fn parse_resolv_conf_dns(path: &Path) -> Option<Ipv4Addr> {
    let contents = std::fs::read_to_string(path).ok()?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let ip_str = rest.split_whitespace().next().unwrap_or("");
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                && !ip.is_unspecified()
            {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::virtio::net_backend::{DEFAULT_GUEST_MAC, HostFwdRule};
    use smoltcp::wire::{ArpOperation, ArpPacket, ArpRepr, Icmpv4Packet, Icmpv4Repr};

    #[test]
    fn test_user_net_dhcp_discover_and_request() {
        let mut backend = UserNetBackend::new(UserNetConfig::default()).unwrap();
        let client_mac = EthernetAddress(DEFAULT_GUEST_MAC);

        // Build DHCPDISCOVER
        let discover = DhcpRepr {
            message_type: DhcpMessageType::Discover,
            transaction_id: 0x1234_5678,
            secs: 0,
            client_hardware_address: client_mac,
            client_ip: Ipv4Address::UNSPECIFIED,
            your_ip: Ipv4Address::UNSPECIFIED,
            server_ip: Ipv4Address::UNSPECIFIED,
            router: None,
            subnet_mask: None,
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: true,
            requested_ip: None,
            client_identifier: None,
            server_identifier: None,
            parameter_request_list: None,
            dns_servers: None,
            max_size: None,
            lease_duration: None,
            renew_duration: None,
            rebind_duration: None,
            additional_options: &[],
        };
        let mut dhcp_bytes = vec![0u8; discover.buffer_len()];
        discover
            .emit(&mut DhcpPacket::new_unchecked(&mut dhcp_bytes))
            .unwrap();
        let frame = build_udp_ipv4_eth_frame(
            client_mac,
            EthernetAddress::BROADCAST,
            Ipv4Address::UNSPECIFIED,
            Ipv4Address::BROADCAST,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            &dhcp_bytes,
        )
        .unwrap();

        backend.send_frame(&frame).unwrap();

        let mut rx = [0u8; 2048];
        let n = backend.recv_frame(&mut rx).unwrap().expect("DHCPOFFER expected");
        let eth = EthernetFrame::new_checked(&rx[..n]).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.src_port(), DHCP_SERVER_PORT);
        assert_eq!(udp.dst_port(), DHCP_CLIENT_PORT);
        let dhcp_pkt = DhcpPacket::new_checked(udp.payload()).unwrap();
        let offer = DhcpRepr::parse(&dhcp_pkt).unwrap();
        assert_eq!(offer.message_type, DhcpMessageType::Offer);
        assert_eq!(offer.transaction_id, 0x1234_5678);
        assert_eq!(offer.your_ip, Ipv4Address::new(10, 0, 2, 15));
        assert_eq!(offer.router, Some(Ipv4Address::new(10, 0, 2, 2)));
        assert_eq!(
            offer.dns_servers.unwrap().as_slice(),
            &[Ipv4Address::new(10, 0, 2, 3)]
        );
    }

    #[test]
    fn test_user_net_arp_and_icmp_echo_gateway() {
        let mut backend = UserNetBackend::new(UserNetConfig::default()).unwrap();
        let client_mac = EthernetAddress(DEFAULT_GUEST_MAC);
        let guest_ip = Ipv4Address::new(10, 0, 2, 15);
        let gw_ip = Ipv4Address::new(10, 0, 2, 2);

        // 1. ARP Request for 10.0.2.2
        let arp_req = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: client_mac,
            source_protocol_addr: guest_ip,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: gw_ip,
        };
        let mut arp_frame = vec![0u8; 14 + arp_req.buffer_len()];
        let mut eth = EthernetFrame::new_unchecked(&mut arp_frame);
        EthernetRepr {
            src_addr: client_mac,
            dst_addr: EthernetAddress::BROADCAST,
            ethertype: EthernetProtocol::Arp,
        }
        .emit(&mut eth);
        arp_req.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
        backend.send_frame(&arp_frame).unwrap();

        let mut rx = [0u8; 2048];
        let n = backend.recv_frame(&mut rx).unwrap().expect("ARP reply expected");
        let eth = EthernetFrame::new_checked(&rx[..n]).unwrap();
        assert_eq!(eth.ethertype(), EthernetProtocol::Arp);
        let rep = ArpRepr::parse(&ArpPacket::new_checked(eth.payload()).unwrap()).unwrap();
        match rep {
            ArpRepr::EthernetIpv4 {
                operation,
                source_hardware_addr,
                source_protocol_addr,
                ..
            } => {
                assert_eq!(operation, ArpOperation::Reply);
                assert_eq!(source_hardware_addr, EthernetAddress(GATEWAY_MAC));
                assert_eq!(source_protocol_addr, gw_ip);
            }
            _ => panic!("Unexpected ARP variant"),
        }

        // 2. ICMP Echo Request to 10.0.2.2
        let echo = Icmpv4Repr::EchoRequest {
            ident: 0x42,
            seq_no: 1,
            data: b"ping-vmm",
        };
        let ip_repr = Ipv4Repr {
            src_addr: guest_ip,
            dst_addr: gw_ip,
            next_header: IpProtocol::Icmp,
            payload_len: echo.buffer_len(),
            hop_limit: 64,
        };
        let mut icmp_frame = vec![0u8; 14 + ip_repr.buffer_len() + echo.buffer_len()];
        let mut eth = EthernetFrame::new_unchecked(&mut icmp_frame);
        EthernetRepr {
            src_addr: client_mac,
            dst_addr: EthernetAddress(GATEWAY_MAC),
            ethertype: EthernetProtocol::Ipv4,
        }
        .emit(&mut eth);
        let mut csum = ChecksumCapabilities::default();
        csum.ipv4 = Checksum::Both;
        csum.icmpv4 = Checksum::Both;
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip_pkt, &csum);
        echo.emit(&mut Icmpv4Packet::new_unchecked(ip_pkt.payload_mut()), &csum);

        backend.send_frame(&icmp_frame).unwrap();
        let n = backend.recv_frame(&mut rx).unwrap().expect("ICMP EchoReply expected");
        let eth = EthernetFrame::new_checked(&rx[..n]).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let icmp = Icmpv4Repr::parse(&Icmpv4Packet::new_checked(ip.payload()).unwrap(), &csum).unwrap();
        assert_eq!(
            icmp,
            Icmpv4Repr::EchoReply {
                ident: 0x42,
                seq_no: 1,
                data: b"ping-vmm",
            }
        );
    }

    #[test]
    fn test_user_net_udp_loopback_proxy() {
        // Bind a host UDP echo server on 127.0.0.1:0
        let echo_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_port = echo_srv.local_addr().unwrap().port();
        echo_srv.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let srv_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            let (n, peer) = echo_srv.recv_from(&mut buf).unwrap();
            echo_srv.send_to(&buf[..n], peer).unwrap();
        });

        let mut backend = UserNetBackend::new(UserNetConfig::default()).unwrap();
        let frame = build_udp_ipv4_eth_frame(
            EthernetAddress(DEFAULT_GUEST_MAC),
            EthernetAddress(GATEWAY_MAC),
            Ipv4Address::new(10, 0, 2, 15),
            Ipv4Address::new(10, 0, 2, 2), // maps to host 127.0.0.1
            55555,
            srv_port,
            b"hello-udp-nat",
        )
        .unwrap();
        backend.send_frame(&frame).unwrap();

        let mut rx = [0u8; 2048];
        let deadline = StdInstant::now() + Duration::from_secs(2);
        let mut got = None;
        while StdInstant::now() < deadline {
            backend.poll_now().unwrap();
            if let Some(n) = backend.recv_frame(&mut rx).unwrap() {
                got = Some(rx[..n].to_vec());
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        srv_thread.join().unwrap();
        let reply_frame = got.expect("Expected UDP echo reply from host");
        let eth = EthernetFrame::new_checked(&reply_frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(ip.src_addr(), Ipv4Address::new(10, 0, 2, 2));
        assert_eq!(udp.src_port(), srv_port);
        assert_eq!(udp.dst_port(), 55555);
        assert_eq!(udp.payload(), b"hello-udp-nat");
    }

    #[test]
    fn test_user_net_tcp_outbound_and_hostfwd_end_to_end() {
        // 1. Host TCP echo server on 127.0.0.1:0 (tested via guest -> 10.0.2.2:<port>)
        let host_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let host_srv_port = host_srv.local_addr().unwrap().port();
        let srv_handle = std::thread::spawn(move || {
            let (mut s, _) = host_srv.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });

        // Pick a free port for hostfwd by binding/dropping momentarily
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        let fwd_port = tmp.local_addr().unwrap().port();
        drop(tmp);

        let cfg = UserNetConfig {
            host_fwds: vec![HostFwdRule {
                host_ip: Ipv4Addr::LOCALHOST,
                host_port: fwd_port,
                guest_port: 8080,
            }],
            ..UserNetConfig::default()
        };
        let mut backend = UserNetBackend::new(cfg).unwrap();

        // Build a simulated guest smoltcp stack talking Ethernet frames with UserNetBackend
        let mut guest_phy = VirtualPhy::new();
        let mut guest_iface = Interface::new(
            IfaceConfig::new(EthernetAddress(DEFAULT_GUEST_MAC).into()),
            &mut guest_phy,
            SmolInstant::from_millis(0),
        );
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 15), 24));
        });
        guest_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2))
            .unwrap();

        let mut guest_sockets = SocketSet::new(vec![]);

        // Guest outbound TCP client -> 10.0.2.2:host_srv_port
        let mut client_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        );
        client_sock
            .connect(
                guest_iface.context(),
                (IpAddress::v4(10, 0, 2, 2), host_srv_port),
                44444,
            )
            .unwrap();
        let client_h = guest_sockets.add(client_sock);

        // Guest listening TCP server on port 8080 (for hostfwd test)
        let mut guest_srv = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        );
        guest_srv.listen(8080).unwrap();
        let guest_srv_h = guest_sockets.add(guest_srv);

        // Host client connecting to forwarded port
        let fwd_client_handle = std::thread::spawn(move || {
            let mut s = TcpStream::connect(("127.0.0.1", fwd_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"ping-from-host").unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).unwrap();
            buf[..n].to_vec()
        });

        let start = StdInstant::now();
        let mut client_sent = false;
        let mut client_reply = Vec::new();
        let mut guest_srv_replied = false;
        let mut rx_buf = [0u8; 2048];

        while start.elapsed() < Duration::from_secs(4) {
            let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            let _ = guest_iface.poll(now, &mut guest_phy, &mut guest_sockets);

            // Pump Guest -> Backend
            while let Some(f) = guest_phy.tx_queue.pop_front() {
                backend.send_frame(&f).unwrap();
            }
            backend.poll_now().unwrap();

            // Pump Backend -> Guest
            while let Some(n) = backend.recv_frame(&mut rx_buf).unwrap() {
                guest_phy.push_rx(rx_buf[..n].to_vec());
            }
            let _ = guest_iface.poll(now, &mut guest_phy, &mut guest_sockets);

            // Drive guest outbound client
            {
                let cs = guest_sockets.get_mut::<TcpSocket>(client_h);
                if !client_sent && cs.can_send() {
                    cs.send_slice(b"hello-tcp-nat").unwrap();
                    client_sent = true;
                }
                if cs.can_recv() {
                    let mut tmp = [0u8; 64];
                    let n = cs.recv_slice(&mut tmp).unwrap();
                    client_reply.extend_from_slice(&tmp[..n]);
                }
            }

            // Drive guest inbound server (hostfwd)
            {
                let gs = guest_sockets.get_mut::<TcpSocket>(guest_srv_h);
                if !guest_srv_replied && gs.can_recv() {
                    let mut tmp = [0u8; 64];
                    let n = gs.recv_slice(&mut tmp).unwrap();
                    if &tmp[..n] == b"ping-from-host" && gs.can_send() {
                        gs.send_slice(b"pong-from-guest").unwrap();
                        guest_srv_replied = true;
                    }
                }
            }

            if client_reply == b"hello-tcp-nat" && guest_srv_replied {
                // One more pump so pong-from-guest reaches host thread
                for _ in 0..5 {
                    let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
                    let _ = guest_iface.poll(now, &mut guest_phy, &mut guest_sockets);
                    while let Some(f) = guest_phy.tx_queue.pop_front() {
                        backend.send_frame(&f).unwrap();
                    }
                    backend.poll_now().unwrap();
                    std::thread::sleep(Duration::from_millis(2));
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        srv_handle.join().unwrap();
        let fwd_resp = fwd_client_handle.join().unwrap();
        assert_eq!(client_reply, b"hello-tcp-nat");
        assert_eq!(fwd_resp, b"pong-from-guest");
    }

    #[test]
    fn test_user_net_tcp_connect_refused_emits_rst_promptly() {
        // Pick an unused port guaranteed to refuse connections
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = tmp.local_addr().unwrap().port();
        drop(tmp);

        let mut backend = UserNetBackend::new(UserNetConfig::default()).unwrap();
        let mut guest_phy = VirtualPhy::new();
        let mut guest_iface = Interface::new(
            IfaceConfig::new(EthernetAddress(DEFAULT_GUEST_MAC).into()),
            &mut guest_phy,
            SmolInstant::from_millis(0),
        );
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 15), 24));
        });
        guest_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2))
            .unwrap();

        let mut guest_sockets = SocketSet::new(vec![]);
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        sock.connect(
            guest_iface.context(),
            (IpAddress::v4(10, 0, 2, 2), closed_port),
            45000,
        )
        .unwrap();
        let h = guest_sockets.add(sock);

        let start = StdInstant::now();
        let mut rx_buf = [0u8; 2048];
        let mut closed = false;
        while start.elapsed() < Duration::from_secs(2) {
            let now = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            let _ = guest_iface.poll(now, &mut guest_phy, &mut guest_sockets);
            while let Some(f) = guest_phy.tx_queue.pop_front() {
                backend.send_frame(&f).unwrap();
            }
            backend.poll_now().unwrap();
            while let Some(n) = backend.recv_frame(&mut rx_buf).unwrap() {
                guest_phy.push_rx(rx_buf[..n].to_vec());
            }
            let _ = guest_iface.poll(now, &mut guest_phy, &mut guest_sockets);
            if guest_sockets.get::<TcpSocket>(h).state() == tcp::State::Closed {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(closed, "Expected prompt TCP RST closing guest socket");
    }

    #[test]
    fn test_user_net_blocks_direct_loopback_and_unspecified() {
        let mut backend = UserNetBackend::new(UserNetConfig::default()).unwrap();
        for bad_ip in [Ipv4Address::new(127, 0, 0, 1), Ipv4Address::UNSPECIFIED] {
            let udp_frame = build_udp_ipv4_eth_frame(
                EthernetAddress(DEFAULT_GUEST_MAC),
                EthernetAddress(GATEWAY_MAC),
                Ipv4Address::new(10, 0, 2, 15),
                bad_ip,
                41000,
                9999,
                b"blocked",
            )
            .unwrap();
            backend.send_frame(&udp_frame).unwrap();
        }
        assert!(
            backend.udp_flows.is_empty(),
            "Direct 127.0.0.1 / 0.0.0.0 UDP flows must be rejected"
        );
    }

    #[test]
    fn test_dns_resolver_reloads_on_file_update_and_respects_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 192.168.1.1\n").unwrap();

        let mut state = DnsResolverState::with_candidates(None, vec![resolv.clone()]);
        assert_eq!(state.current(), Ipv4Addr::new(192, 168, 1, 1));

        // Update file with a new nameserver and bumped mtime/content
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&resolv, "# updated\nnameserver 8.8.4.4\n").unwrap();
        state.force_refresh_for_test();
        assert_eq!(state.current(), Ipv4Addr::new(8, 8, 4, 4));

        // Explicit --net user,dns=... must never be overwritten by resolv.conf
        let mut explicit =
            DnsResolverState::with_candidates(Some(Ipv4Addr::new(9, 9, 9, 9)), vec![resolv]);
        explicit.force_refresh_for_test();
        assert_eq!(explicit.current(), Ipv4Addr::new(9, 9, 9, 9));
    }

    #[test]
    fn test_user_net_dynamic_add_and_remove_hostfwd_at_runtime() {
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        let dyn_port = tmp.local_addr().unwrap().port();
        drop(tmp);

        let mut backend = UserNetBackend::new(UserNetConfig::default()).unwrap();
        // Port is not bound yet
        assert!(TcpStream::connect(("127.0.0.1", dyn_port)).is_err());

        // Dynamically add hostfwd at runtime
        backend
            .add_dynamic_hostfwd(HostFwdRule {
                host_ip: Ipv4Addr::LOCALHOST,
                host_port: dyn_port,
                guest_port: dyn_port,
            })
            .unwrap();
        // Host port is now actively listening!
        let conn = TcpStream::connect(("127.0.0.1", dyn_port));
        assert!(conn.is_ok(), "Expected dynamic hostfwd port to be listening");
        drop(conn);

        // Removing dynamic hostfwd releases the host TCP port immediately
        assert!(backend.remove_dynamic_hostfwd(Ipv4Addr::LOCALHOST, dyn_port));
        assert!(TcpStream::connect(("127.0.0.1", dyn_port)).is_err());
    }

    #[test]
    fn test_user_net_ctl_unix_socket_add_del_and_static_protection() {
        let dir = tempfile::tempdir().unwrap();
        let ctl_sock = dir.path().join("netctl.sock");

        let t1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let static_port = t1.local_addr().unwrap().port();
        drop(t1);
        let t2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let dyn_port = t2.local_addr().unwrap().port();
        drop(t2);

        let cfg = UserNetConfig {
            host_fwds: vec![HostFwdRule {
                host_ip: Ipv4Addr::LOCALHOST,
                host_port: static_port,
                guest_port: 19999,
            }],
            net_ctl_socket: Some(ctl_sock.clone()),
            ..UserNetConfig::default()
        };
        let mut backend = UserNetBackend::new(cfg).unwrap();

        // Send ADD dyn_port + DEL static_port over Unix control socket
        {
            let mut s = std::os::unix::net::UnixStream::connect(&ctl_sock).unwrap();
            writeln!(s, "ADD {dyn_port}").unwrap();
            writeln!(s, "DEL {static_port}").unwrap();
        }
        backend.poll_now().unwrap();

        // Dynamic port must now be listening AND static port must remain protected
        assert!(TcpStream::connect(("127.0.0.1", dyn_port)).is_ok());
        assert!(TcpStream::connect(("127.0.0.1", static_port)).is_ok());

        // Send DEL dyn_port over Unix control socket
        {
            let mut s = std::os::unix::net::UnixStream::connect(&ctl_sock).unwrap();
            writeln!(s, "DEL {dyn_port}").unwrap();
        }
        backend.poll_now().unwrap();
        assert!(TcpStream::connect(("127.0.0.1", dyn_port)).is_err());

        drop(backend);
        assert!(!ctl_sock.exists(), "net_ctl socket should be unlinked on Drop");
    }

    #[test]
    fn test_net_ctl_ignores_unterminated_partial_line_and_restrict_blocks_cgnat() {
        assert!(is_restricted_destination(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_restricted_destination(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_restricted_destination(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_restricted_destination(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(is_restricted_destination(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_restricted_destination(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(!is_restricted_destination(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_restricted_destination(Ipv4Addr::new(100, 63, 255, 255)));

        let dir = tempfile::tempdir().unwrap();
        let ctl_sock = dir.path().join("netctl-partial.sock");
        let t = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = t.local_addr().unwrap().port();
        drop(t);

        let cfg = UserNetConfig {
            net_ctl_socket: Some(ctl_sock.clone()),
            ..UserNetConfig::default()
        };
        let mut backend = UserNetBackend::new(cfg).unwrap();

        // Write without trailing newline — must NOT be executed as a truncated command.
        {
            let mut s = std::os::unix::net::UnixStream::connect(&ctl_sock).unwrap();
            write!(s, "ADD {port}").unwrap();
        }
        backend.poll_now().unwrap();
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_err(),
            "unterminated net-ctl line must be ignored"
        );
    }
}
