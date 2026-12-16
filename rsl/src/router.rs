// SPDX-License-Identifier: MIT
//! Host-side `*.rsl.local` container & VM router for `rsld`.
//!
//! Assigns each routable guest target (`"vm"` -> `127.17.0.1`, Docker containers -> unique
//! `127.17.x.y`) a dedicated loopback alias IP on RenkuOS (`SIOCAIFADDR` + `SIOCADDRT
//! RTF_LOCAL|RTF_HOST`), syncs `/boot/system/settings/network/hosts`, and tunnels accepted
//! TCP connections over VirtIO-Vsock (`DEFAULT_TUNNEL_PORT = 20003`) to `target_ip:port`
//! inside the Linux VM.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rsl_proto::{
    ActiveRouteInfo, DEFAULT_TUNNEL_PORT, RSL_LOCAL_DOMAIN, RouteEntry, encode_tunnel_open,
    is_valid_route_name, update_managed_hosts,
};

use crate::RouteSink;

#[cfg(target_os = "haiku")]
pub const DEFAULT_HOST_HOSTS_PATH: &str = "/boot/system/settings/network/hosts";
#[cfg(not(target_os = "haiku"))]
pub const DEFAULT_HOST_HOSTS_PATH: &str = "/etc/hosts";

const VM_LOOPBACK_IP: Ipv4Addr = Ipv4Addr::new(127, 17, 0, 1);
const MAX_CONCURRENT_PROXY_CONNS: usize = 256;
const TUNNEL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

static ACTIVE_PROXY_CONNS: AtomicUsize = AtomicUsize::new(0);

struct ProxySlotGuard;

impl ProxySlotGuard {
    #[allow(deprecated)]
    fn try_acquire() -> Option<Self> {
        ACTIVE_PROXY_CONNS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CONCURRENT_PROXY_CONNS).then_some(n + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ProxySlotGuard {
    fn drop(&mut self) {
        ACTIVE_PROXY_CONNS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Strategy for managing loopback alias IPv4 addresses on the host OS.
pub trait LoopbackAliasBackend: Send + Sync {
    fn add_alias(&self, ip: Ipv4Addr) -> io::Result<()>;
    fn remove_alias(&self, ip: Ipv4Addr) -> io::Result<()>;
}

/// Transport endpoint for opening a fresh TCP tunnel stream to `rsl-agent`'s tunnel port.
#[derive(Clone, Debug)]
pub enum TunnelEndpoint {
    /// Firecracker-style Unix socket bridge (`CONNECT <port>\n` -> `OK <host_port>\n`).
    VsockUnix { socket_path: PathBuf, guest_port: u16 },
    /// Direct TCP tunnel server (used in pure-Rust unit tests).
    Tcp(SocketAddr),
}

enum TunnelStream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl TunnelStream {
    fn connect(endpoint: &TunnelEndpoint) -> io::Result<Self> {
        match endpoint {
            TunnelEndpoint::VsockUnix {
                socket_path,
                guest_port,
            } => {
                let mut stream = UnixStream::connect(socket_path)?;
                let _ = stream.set_read_timeout(Some(TUNNEL_HANDSHAKE_TIMEOUT));
                let _ = stream.set_write_timeout(Some(TUNNEL_HANDSHAKE_TIMEOUT));
                writeln!(stream, "CONNECT {guest_port}")?;
                stream.flush()?;
                let mut line = String::new();
                {
                    let mut reader = BufReader::new(&mut stream);
                    reader.read_line(&mut line)?;
                }
                if !line.starts_with("OK ") {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("vsock tunnel connect rejected: {}", line.trim()),
                    ));
                }
                let _ = stream.set_read_timeout(None);
                let _ = stream.set_write_timeout(None);
                Ok(Self::Unix(stream))
            }
            TunnelEndpoint::Tcp(addr) => {
                let stream = TcpStream::connect_timeout(addr, TUNNEL_HANDSHAKE_TIMEOUT)?;
                let _ = stream.set_nodelay(true);
                Ok(Self::Tcp(stream))
            }
        }
    }

    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Unix(s) => Ok(Self::Unix(s.try_clone()?)),
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
        }
    }

    fn shutdown_write(&self) {
        match self {
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
        }
    }
}

impl AsRawFd for TunnelStream {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Unix(s) => s.as_raw_fd(),
            Self::Tcp(s) => s.as_raw_fd(),
        }
    }
}

impl Read for TunnelStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for TunnelStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

#[cfg(target_os = "haiku")]
pub struct RenkuLoopbackBackend;

#[cfg(target_os = "haiku")]
impl RenkuLoopbackBackend {
    // Verified against haiku-nvmm/headers/posix/{sys/sockio.h,net/if.h,net/route.h,netinet/in.h}
    // and live-tested on RenkuOS x86_64: sizeof(ifaliasreq)=432, sizeof(ifreq)=88, sizeof(sockaddr_in)=32.
    const SIOCADDRT: libc::c_ulong = 8900;
    const SIOCDELRT: libc::c_ulong = 8901;
    const SIOCDIFADDR: libc::c_ulong = 8918;
    const SIOCAIFADDR: libc::c_ulong = 8919;
    const RTF_HOST: u32 = 0x0000_0004;
    const RTF_LOCAL: u32 = 0x0020_0000;
    const IF_NAMESIZE: usize = 32;

    fn fill_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr_storage {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let sin = (&raw mut storage).cast::<libc::sockaddr_in>();
        unsafe {
            (*sin).sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
            (*sin).sin_port = 0;
            (*sin).sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            };
        }
        storage
    }

    fn make_if_name() -> [libc::c_char; Self::IF_NAMESIZE] {
        let mut name = [0 as libc::c_char; Self::IF_NAMESIZE];
        for (dst, &src) in name.iter_mut().zip(b"loop".iter()) {
            *dst = src as libc::c_char;
        }
        name
    }
}

#[cfg(target_os = "haiku")]
#[repr(C)]
struct HaikuIfAliasReq {
    ifra_name: [libc::c_char; 32],
    ifra_index: libc::c_int,
    ifra_addr: libc::sockaddr_storage,
    ifra_broadaddr: libc::sockaddr_storage,
    ifra_mask: libc::sockaddr_storage,
    ifra_flags: u32,
}

#[cfg(target_os = "haiku")]
#[repr(C)]
struct HaikuRouteEntry {
    destination: *mut libc::sockaddr,
    mask: *mut libc::sockaddr,
    gateway: *mut libc::sockaddr,
    source: *mut libc::sockaddr,
    flags: u32,
    mtu: u32,
}

#[cfg(target_os = "haiku")]
#[repr(C)]
struct HaikuIfReqRoute {
    ifr_name: [libc::c_char; 32],
    ifr_route: HaikuRouteEntry,
    _pad: [u8; 16],
}

#[cfg(target_os = "haiku")]
#[repr(C)]
struct HaikuIfReqAddr {
    ifr_name: [libc::c_char; 32],
    ifr_addr: libc::sockaddr_in,
    _pad: [u8; 24],
}

#[cfg(target_os = "haiku")]
const _: () = {
    assert!(std::mem::size_of::<HaikuIfAliasReq>() == 432);
    assert!(std::mem::size_of::<HaikuIfReqRoute>() == 88);
    assert!(std::mem::size_of::<HaikuIfReqAddr>() == 88);
    assert!(std::mem::size_of::<libc::sockaddr_in>() == 32);
};

#[cfg(target_os = "haiku")]
impl LoopbackAliasBackend for RenkuLoopbackBackend {
    fn add_alias(&self, ip: Ipv4Addr) -> io::Result<()> {
        if ip == Ipv4Addr::LOCALHOST || ip.is_unspecified() {
            return Ok(());
        }
        // Remove any stale duplicate alias/route left by a prior SIGKILL'd rsld.
        let _ = self.remove_alias(ip);
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut req = HaikuIfAliasReq {
            ifra_name: Self::make_if_name(),
            ifra_index: 0,
            ifra_addr: Self::fill_sockaddr_in(ip),
            ifra_broadaddr: unsafe { std::mem::zeroed() },
            ifra_mask: Self::fill_sockaddr_in(Ipv4Addr::new(255, 255, 255, 255)),
            ifra_flags: 0,
        };
        let add_rc = unsafe {
            libc::ioctl(
                fd,
                Self::SIOCAIFADDR,
                &raw mut req,
                std::mem::size_of::<HaikuIfAliasReq>(),
            )
        };
        if add_rc < 0 {
            let err = io::Error::last_os_error();
            // EEXIST / EADDRINUSE is fine if a prior run left the alias around.
            if err.raw_os_error() != Some(libc::EEXIST)
                && err.raw_os_error() != Some(libc::EADDRINUSE)
            {
                unsafe { libc::close(fd) };
                return Err(err);
            }
        }

        let mut dst = Self::fill_sockaddr_in(ip);
        let mut rtreq = HaikuIfReqRoute {
            ifr_name: Self::make_if_name(),
            ifr_route: HaikuRouteEntry {
                destination: (&raw mut dst).cast::<libc::sockaddr>(),
                mask: std::ptr::null_mut(),
                gateway: std::ptr::null_mut(),
                source: std::ptr::null_mut(),
                flags: Self::RTF_LOCAL | Self::RTF_HOST,
                mtu: 0,
            },
            _pad: [0; 16],
        };
        let rt_rc = unsafe {
            libc::ioctl(
                fd,
                Self::SIOCADDRT,
                &raw mut rtreq,
                std::mem::size_of::<HaikuIfReqRoute>(),
            )
        };
        let rt_err = if rt_rc < 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        unsafe { libc::close(fd) };
        if let Some(err) = rt_err
            && err.raw_os_error() != Some(libc::EEXIST)
        {
            return Err(err);
        }
        Ok(())
    }

    fn remove_alias(&self, ip: Ipv4Addr) -> io::Result<()> {
        if ip == Ipv4Addr::LOCALHOST || ip.is_unspecified() {
            return Ok(());
        }
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut dst = Self::fill_sockaddr_in(ip);
        let mut rtreq = HaikuIfReqRoute {
            ifr_name: Self::make_if_name(),
            ifr_route: HaikuRouteEntry {
                destination: (&raw mut dst).cast::<libc::sockaddr>(),
                mask: std::ptr::null_mut(),
                gateway: std::ptr::null_mut(),
                source: std::ptr::null_mut(),
                flags: Self::RTF_LOCAL | Self::RTF_HOST,
                mtu: 0,
            },
            _pad: [0; 16],
        };
        unsafe {
            let _ = libc::ioctl(
                fd,
                Self::SIOCDELRT,
                &raw mut rtreq,
                std::mem::size_of::<HaikuIfReqRoute>(),
            );
        }

        let mut addr_sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr_sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        addr_sin.sin_family = libc::AF_INET as libc::sa_family_t;
        addr_sin.sin_port = 0;
        addr_sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        };
        let mut req = HaikuIfReqAddr {
            ifr_name: Self::make_if_name(),
            ifr_addr: addr_sin,
            _pad: [0; 24],
        };
        let rc = unsafe {
            libc::ioctl(
                fd,
                Self::SIOCDIFADDR,
                &raw mut req,
                std::mem::size_of::<HaikuIfReqAddr>(),
            )
        };
        let err = if rc < 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        unsafe { libc::close(fd) };
        if let Some(e) = err {
            return Err(e);
        }
        Ok(())
    }
}

/// No-op loopback backend used on Linux (where `127.0.0.0/8` is already locally routable)
/// and in unit tests.
pub struct NoopLoopbackBackend;

impl LoopbackAliasBackend for NoopLoopbackBackend {
    fn add_alias(&self, _ip: Ipv4Addr) -> io::Result<()> {
        Ok(())
    }

    fn remove_alias(&self, _ip: Ipv4Addr) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ListenerTarget {
    guest_ip: [u8; 4],
    guest_port: u16,
    is_tls: bool,
}

struct ActiveListener {
    target: ListenerTarget,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ActiveListener {
    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    fn join_stopped(&mut self) {
        self.signal_stop();
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ActiveListener {
    fn drop(&mut self) {
        self.join_stopped();
    }
}

fn stop_listeners_batch(mut listeners: Vec<ActiveListener>) {
    for l in &listeners {
        l.signal_stop();
    }
    for l in &mut listeners {
        l.join_stopped();
    }
}

struct RouterState {
    /// Stable mapping from route `id` (`"vm"` or container short ID) -> host loopback alias IP.
    id_to_ip: HashMap<String, Ipv4Addr>,
    /// Currently configured loopback alias IPs on the host OS.
    active_aliases: HashSet<Ipv4Addr>,
    /// Currently running per-(host_ip, port) TCP listeners.
    listeners: BTreeMap<(Ipv4Addr, u16), ActiveListener>,
    /// Next sequential fallback IP in `127.17.1.1..127.17.254.254`.
    next_fallback_seq: u16,
}

impl RouterState {
    fn new() -> Self {
        Self {
            id_to_ip: HashMap::new(),
            active_aliases: HashSet::new(),
            listeners: BTreeMap::new(),
            next_fallback_seq: 1,
        }
    }

    fn allocate_ip(&mut self, id: &str, guest_ip: [u8; 4]) -> Ipv4Addr {
        if id == "vm" {
            self.id_to_ip.insert(id.to_owned(), VM_LOOPBACK_IP);
            return VM_LOOPBACK_IP;
        }
        if let Some(&existing) = self.id_to_ip.get(id) {
            return existing;
        }
        let used: HashSet<Ipv4Addr> = self.id_to_ip.values().copied().collect();
        // Prefer deterministic `127.17.<c>.<d>` mirror of `172.17.<c>.<d>` when free.
        if guest_ip[0] == 172 && guest_ip[1] == 17 && (guest_ip[2] != 0 || guest_ip[3] >= 2) {
            let preferred = Ipv4Addr::new(127, 17, guest_ip[2], guest_ip[3]);
            if preferred != VM_LOOPBACK_IP && !used.contains(&preferred) {
                self.id_to_ip.insert(id.to_owned(), preferred);
                return preferred;
            }
        }
        // Sequential fallback in `127.17.1.1 .. 127.17.254.254`.
        for _ in 0..65_000 {
            let seq = self.next_fallback_seq;
            self.next_fallback_seq = self.next_fallback_seq.wrapping_add(1).max(1);
            let hi = ((seq >> 8) as u8).clamp(1, 254);
            let lo = (seq as u8).clamp(1, 254);
            let cand = Ipv4Addr::new(127, 17, hi, lo);
            if cand != VM_LOOPBACK_IP && !used.contains(&cand) {
                self.id_to_ip.insert(id.to_owned(), cand);
                return cand;
            }
        }
        // Unreachable with MAX_ROUTES = 128.
        Ipv4Addr::new(127, 17, 254, 254)
    }
}

/// Manages host loopback aliases, `/boot/system/settings/network/hosts`, and TCP/HTTPS tunnel
/// listeners for `*.rsl.local` VM & Docker/Podman container routes.
pub struct RouteManager {
    endpoint: TunnelEndpoint,
    hosts_path: PathBuf,
    loopback: Box<dyn LoopbackAliasBackend>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    snapshot: RwLock<Vec<ActiveRouteInfo>>,
    state: Mutex<RouterState>,
}

impl RouteManager {
    #[must_use]
    pub fn new(
        endpoint: TunnelEndpoint,
        hosts_path: PathBuf,
        loopback: Box<dyn LoopbackAliasBackend>,
    ) -> Self {
        Self {
            endpoint,
            hosts_path,
            loopback,
            tls_config: None,
            snapshot: RwLock::new(Vec::new()),
            state: Mutex::new(RouterState::new()),
        }
    }

    #[must_use]
    pub fn with_tls_config(mut self, tls_config: Option<Arc<rustls::ServerConfig>>) -> Self {
        self.tls_config = tls_config;
        self
    }

    #[must_use]
    pub fn for_vsock(vsock_socket: PathBuf) -> Self {
        #[cfg(target_os = "haiku")]
        let loopback: Box<dyn LoopbackAliasBackend> = Box::new(RenkuLoopbackBackend);
        #[cfg(not(target_os = "haiku"))]
        let loopback: Box<dyn LoopbackAliasBackend> = Box::new(NoopLoopbackBackend);

        let tls_config = crate::tls::ensure_local_tls_certs(&crate::distro::default_config_dir())
            .and_then(|p| crate::tls::build_server_config(&p))
            .ok();

        Self::new(
            TunnelEndpoint::VsockUnix {
                socket_path: vsock_socket,
                guest_port: DEFAULT_TUNNEL_PORT,
            },
            PathBuf::from(DEFAULT_HOST_HOSTS_PATH),
            loopback,
        )
        .with_tls_config(tls_config)
    }

    fn write_hosts_file(&self, entries: &[([u8; 4], Vec<String>)]) {
        let existing = fs::read_to_string(&self.hosts_path).unwrap_or_default();
        let updated = update_managed_hosts(&existing, entries);
        if updated == existing {
            return;
        }
        if let Some(parent) = self.hosts_path.parent() {
            static HOSTS_TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
            let seq = HOSTS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = parent.join(format!(".rsl-hosts.{}.{seq}.tmp", std::process::id()));
            if fs::write(&tmp, &updated).is_ok() && fs::rename(&tmp, &self.hosts_path).is_ok() {
                return;
            }
            let _ = fs::remove_file(&tmp);
        }
        let _ = fs::write(&self.hosts_path, updated);
    }

    fn spawn_listener(
        host_ip: Ipv4Addr,
        listen_port: u16,
        target: ListenerTarget,
        endpoint: TunnelEndpoint,
        tls_config: Option<Arc<rustls::ServerConfig>>,
    ) -> io::Result<ActiveListener> {
        let listener = TcpListener::bind(SocketAddrV4::new(host_ip, listen_port))?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thr = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name(format!("rsl-rt-{host_ip}:{listen_port}"))
            .spawn(move || {
                while !stop_thr.load(Ordering::Acquire) {
                    let mut pfd = libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&raw mut pfd, 1, 50) };
                    if stop_thr.load(Ordering::Acquire) {
                        break;
                    }
                    if prc <= 0 {
                        continue;
                    }
                    loop {
                        match listener.accept() {
                            Ok((client, _)) => {
                                if stop_thr.load(Ordering::Acquire) {
                                    break;
                                }
                                let _ = client.set_nonblocking(false);
                                let _ = client.set_nodelay(true);
                                let ep = endpoint.clone();
                                let tls_c = tls_config.clone();
                                let _ = thread::Builder::new()
                                    .name("rsl-rt-proxy".to_owned())
                                    .spawn(move || {
                                        if target.is_tls
                                            && let Some(cfg) = tls_c
                                        {
                                            proxy_tls_via_tunnel(
                                                client,
                                                target.guest_ip,
                                                target.guest_port,
                                                &ep,
                                                cfg,
                                            );
                                        } else {
                                            proxy_tcp_via_tunnel(
                                                client,
                                                target.guest_ip,
                                                target.guest_port,
                                                &ep,
                                            );
                                        }
                                    });
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
            })
            .map_err(io::Error::other)?;
        Ok(ActiveListener {
            target,
            stop,
            join: Some(join),
        })
    }
}

fn pick_auto_https_backend_port(ports: &[u16]) -> Option<u16> {
    if ports.contains(&443) {
        return None;
    }
    [80u16, 8080, 3000, 8000]
        .into_iter()
        .find(|&cand| ports.contains(&cand))
}

fn proxy_tls_via_tunnel(
    client: TcpStream,
    guest_ip: [u8; 4],
    guest_port: u16,
    endpoint: &TunnelEndpoint,
    tls_cfg: Arc<rustls::ServerConfig>,
) {
    let Some(_slot) = ProxySlotGuard::try_acquire() else {
        return;
    };
    let Ok(mut tunnel) = TunnelStream::connect(endpoint) else {
        return;
    };
    let hdr = encode_tunnel_open(guest_ip, guest_port);
    if tunnel.write_all(&hdr).is_err() || tunnel.flush().is_err() {
        return;
    }
    let mut status = [1u8; 1];
    if tunnel.read_exact(&mut status).is_err() || status[0] != 0 {
        return;
    }
    crate::tls::splice_tls_stream(client, tunnel, tls_cfg);
}

fn proxy_tcp_via_tunnel(
    mut client: TcpStream,
    guest_ip: [u8; 4],
    port: u16,
    endpoint: &TunnelEndpoint,
) {
    let Some(_slot) = ProxySlotGuard::try_acquire() else {
        return;
    };
    let Ok(mut tunnel) = TunnelStream::connect(endpoint) else {
        return;
    };
    let hdr = encode_tunnel_open(guest_ip, port);
    if tunnel.write_all(&hdr).is_err() || tunnel.flush().is_err() {
        return;
    }
    let mut status = [1u8; 1];
    if tunnel.read_exact(&mut status).is_err() || status[0] != 0 {
        return;
    }
    let (Ok(mut client_r), Ok(mut tunnel_w)) = (client.try_clone(), tunnel.try_clone()) else {
        return;
    };
    let c2t = thread::Builder::new()
        .name("rsl-rt-c2t".to_owned())
        .spawn(move || {
            let _ = io::copy(&mut client_r, &mut tunnel_w);
            tunnel_w.shutdown_write();
        });
    let _ = io::copy(&mut tunnel, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    if let Ok(h) = c2t {
        let _ = h.join();
    }
}

impl RouteSink for RouteManager {
    fn update_routes(&self, distro_name: &str, routes: &[RouteEntry]) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };

        let active_ids: HashSet<&str> = routes.iter().map(|r| r.id.as_str()).collect();
        st.id_to_ip.retain(|id, _| active_ids.contains(id.as_str()));

        let mut desired_aliases: HashSet<Ipv4Addr> = HashSet::new();
        let mut desired_listeners: BTreeMap<(Ipv4Addr, u16), ListenerTarget> = BTreeMap::new();
        let mut host_entries: Vec<([u8; 4], Vec<String>)> = Vec::new();
        let mut next_snapshot: Vec<ActiveRouteInfo> = Vec::new();

        for route in routes {
            let host_ip = st.allocate_ip(&route.id, route.target_ip);
            desired_aliases.insert(host_ip);

            let mut fqdns: Vec<String> = Vec::new();
            if route.id == "vm" {
                let d = distro_name.trim().to_ascii_lowercase();
                if is_valid_route_name(&d) {
                    fqdns.push(format!("{d}.{RSL_LOCAL_DOMAIN}"));
                }
                fqdns.push(RSL_LOCAL_DOMAIN.to_owned());
            } else {
                for name in &route.names {
                    if is_valid_route_name(name) {
                        fqdns.push(format!("{name}.{RSL_LOCAL_DOMAIN}"));
                    }
                }
            }
            if !fqdns.is_empty() {
                host_entries.push((host_ip.octets(), fqdns.clone()));
            }
            let mut active_ports = Vec::new();
            for &port in &route.ports {
                if port != 0 {
                    desired_listeners.insert(
                        (host_ip, port),
                        ListenerTarget {
                            guest_ip: route.target_ip,
                            guest_port: port,
                            is_tls: false,
                        },
                    );
                    active_ports.push(port);
                }
            }
            if self.tls_config.is_some()
                && let Some(http_port) = pick_auto_https_backend_port(&route.ports)
            {
                desired_listeners.insert(
                    (host_ip, 443),
                    ListenerTarget {
                        guest_ip: route.target_ip,
                        guest_port: http_port,
                        is_tls: true,
                    },
                );
                active_ports.push(443);
            }
            next_snapshot.push(ActiveRouteInfo {
                id: route.id.clone(),
                fqdns,
                host_ip: host_ip.octets(),
                target_ip: route.target_ip,
                ports: active_ports,
            });
        }

        // 1. Batch-stop listeners no longer present or whose guest target/TLS mode changed.
        let stale_keys: Vec<(Ipv4Addr, u16)> = st
            .listeners
            .iter()
            .filter(|(k, active)| desired_listeners.get(k) != Some(&active.target))
            .map(|(k, _)| *k)
            .collect();
        let stale_listeners: Vec<ActiveListener> = stale_keys
            .into_iter()
            .filter_map(|key| st.listeners.remove(&key))
            .collect();
        stop_listeners_batch(stale_listeners);

        // 2. Remove stale loopback aliases, add new ones.
        let stale_aliases: Vec<Ipv4Addr> = st
            .active_aliases
            .difference(&desired_aliases)
            .copied()
            .collect();
        for ip in stale_aliases {
            let _ = self.loopback.remove_alias(ip);
            st.active_aliases.remove(&ip);
        }
        for &ip in &desired_aliases {
            if !st.active_aliases.contains(&ip) {
                match self.loopback.add_alias(ip) {
                    Ok(()) => {
                        st.active_aliases.insert(ip);
                    }
                    Err(e) => {
                        eprintln!("rsld: failed to add loopback alias {ip}: {e}");
                    }
                }
            }
        }

        // 3. Spawn new TCP/HTTPS listeners on active loopback aliases.
        for ((host_ip, port), target) in desired_listeners {
            if !st.active_aliases.contains(&host_ip) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(slot) =
                st.listeners.entry((host_ip, port))
            {
                match Self::spawn_listener(
                    host_ip,
                    port,
                    target,
                    self.endpoint.clone(),
                    self.tls_config.clone(),
                ) {
                    Ok(active) => {
                        slot.insert(active);
                    }
                    Err(e) => {
                        eprintln!("rsld: failed to bind route {host_ip}:{port}: {e}");
                    }
                }
            }
        }

        // 4. Sync managed hosts block cleanly and publish lock-free snapshot.
        self.write_hosts_file(&host_entries);
        if let Ok(mut snap) = self.snapshot.write() {
            *snap = next_snapshot;
        }
    }

    fn clear_routes(&self) {
        if let Ok(mut snap) = self.snapshot.write() {
            snap.clear();
        }
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let keys: Vec<(Ipv4Addr, u16)> = st.listeners.keys().copied().collect();
        let stale_listeners: Vec<ActiveListener> = keys
            .into_iter()
            .filter_map(|k| st.listeners.remove(&k))
            .collect();
        stop_listeners_batch(stale_listeners);
        let aliases: Vec<Ipv4Addr> = st.active_aliases.drain().collect();
        for ip in aliases {
            let _ = self.loopback.remove_alias(ip);
        }
        st.id_to_ip.clear();
        self.write_hosts_file(&[]);
    }

    fn snapshot_routes(&self) -> Vec<ActiveRouteInfo> {
        self.snapshot
            .read()
            .map(|snap| snap.clone())
            .unwrap_or_default()
    }
}

impl Drop for RouteManager {
    fn drop(&mut self) {
        self.clear_routes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[derive(Default)]
    struct RecordingLoopback {
        added: Mutex<Vec<Ipv4Addr>>,
        removed: Mutex<Vec<Ipv4Addr>>,
    }

    impl LoopbackAliasBackend for RecordingLoopback {
        fn add_alias(&self, ip: Ipv4Addr) -> io::Result<()> {
            self.added.lock().unwrap().push(ip);
            Ok(())
        }
        fn remove_alias(&self, ip: Ipv4Addr) -> io::Result<()> {
            self.removed.lock().unwrap().push(ip);
            Ok(())
        }
    }

    #[test]
    fn test_route_manager_end_to_end_hosts_aliases_and_tcp_tunnel() {
        // 1. Mock guest HTTP server on ephemeral loopback port.
        let guest_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let guest_port = guest_srv.local_addr().unwrap().port();
        let guest_thr = thread::spawn(move || {
            let (mut s, _) = guest_srv.accept().unwrap();
            let mut req = [0u8; 4];
            s.read_exact(&mut req).unwrap();
            assert_eq!(&req, b"PING");
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nnginx").unwrap();
        });

        // 2. Mock guest TCP tunnel server (echoes tunnel protocol and connects to guest_srv).
        let tunnel_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let tunnel_addr = tunnel_srv.local_addr().unwrap();
        let tunnel_thr = thread::spawn(move || {
            let (mut s, _) = tunnel_srv.accept().unwrap();
            let mut hdr = [0u8; 7];
            s.read_exact(&mut hdr).unwrap();
            let (ip, port) = rsl_proto::decode_tunnel_open(&hdr).unwrap();
            assert_eq!(ip, [127, 0, 0, 1]);
            assert_eq!(port, guest_port);
            let mut up = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(&[0u8]).unwrap();
            let mut s_r = s.try_clone().unwrap();
            let mut up_w = up.try_clone().unwrap();
            let j = thread::spawn(move || {
                let _ = io::copy(&mut s_r, &mut up_w);
                let _ = up_w.shutdown(Shutdown::Write);
            });
            let _ = io::copy(&mut up, &mut s);
            let _ = s.shutdown(Shutdown::Write);
            let _ = j.join();
        });

        let hosts_path = std::env::temp_dir().join(format!(
            "rsl-router-hosts-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();

        let rec = Arc::new(RecordingLoopback::default());
        struct ArcWrap(Arc<RecordingLoopback>);
        impl LoopbackAliasBackend for ArcWrap {
            fn add_alias(&self, ip: Ipv4Addr) -> io::Result<()> {
                self.0.add_alias(ip)
            }
            fn remove_alias(&self, ip: Ipv4Addr) -> io::Result<()> {
                self.0.remove_alias(ip)
            }
        }

        let mgr = RouteManager::new(
            TunnelEndpoint::Tcp(tunnel_addr),
            hosts_path.clone(),
            Box::new(ArcWrap(Arc::clone(&rec))),
        );

        // Apply VM + Docker container routes.
        mgr.update_routes(
            "ubuntu",
            &[
                RouteEntry {
                    id: "vm".into(),
                    names: vec![],
                    target_ip: [127, 0, 0, 1],
                    ports: vec![guest_port],
                },
                RouteEntry {
                    id: "04af9e58b800".into(),
                    names: vec!["angry_lehmann".into(), "angry-lehmann".into()],
                    target_ip: [172, 17, 0, 2],
                    ports: vec![],
                },
            ],
        );

        let hosts_text = fs::read_to_string(&hosts_path).unwrap();
        assert!(hosts_text.contains("127.0.0.1 localhost\n"));
        assert!(hosts_text.contains("127.17.0.1 ubuntu.rsl.local rsl.local\n"));
        assert!(hosts_text.contains("127.17.0.2 angry_lehmann.rsl.local angry-lehmann.rsl.local\n"));
        assert_eq!(rec.added.lock().unwrap().len(), 2);

        // Connect to the VM's dedicated alias IP (`127.17.0.1:guest_port`) and verify tunnel data!
        let mut client = TcpStream::connect(("127.17.0.1", guest_port)).unwrap();
        client.write_all(b"PING").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut body = String::new();
        client.read_to_string(&mut body).unwrap();
        assert_eq!(body, "HTTP/1.1 200 OK\r\n\r\nnginx");

        // Clearing routes stops listeners, removes aliases, and restores original hosts file.
        mgr.clear_routes();
        assert_eq!(fs::read_to_string(&hosts_path).unwrap(), "127.0.0.1 localhost\n");
        assert_eq!(rec.removed.lock().unwrap().len(), 2);

        guest_thr.join().unwrap();
        tunnel_thr.join().unwrap();
        let _ = fs::remove_file(&hosts_path);
    }

    #[test]
    fn test_route_manager_rapid_service_churn_and_concurrent_snapshots() {
        let hosts_path = std::env::temp_dir().join(format!(
            "rsl-router-stress-hosts-{}",
            std::process::id()
        ));
        fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();

        let mgr = Arc::new(RouteManager::new(
            TunnelEndpoint::Tcp(SocketAddr::from(([127, 0, 0, 1], 1))),
            hosts_path.clone(),
            Box::new(NoopLoopbackBackend),
        ));

        // 4 concurrent snapshot reader threads (simulating rsl --routes + Deskbar polling)
        // asserting that snapshot_routes() never blocks for >= 50ms even during heavy churn.
        let stop_readers = Arc::new(AtomicBool::new(false));
        let mut reader_handles = Vec::new();
        for _ in 0..4 {
            let mgr_c = Arc::clone(&mgr);
            let stop_c = Arc::clone(&stop_readers);
            reader_handles.push(thread::spawn(move || {
                let mut reads = 0usize;
                while !stop_c.load(Ordering::Acquire) {
                    let t0 = Instant::now();
                    let _ = mgr_c.snapshot_routes();
                    assert!(
                        t0.elapsed() < Duration::from_millis(50),
                        "snapshot_routes() blocked for {:?}",
                        t0.elapsed()
                    );
                    reads += 1;
                    thread::sleep(Duration::from_millis(2));
                }
                reads
            }));
        }

        // Rapidly create, restart, mutate, and tear down multi-service routes across 25 rounds.
        for round in 0..25u16 {
            let base_port = 41_000 + (round % 5) * 10;
            let routes = vec![
                RouteEntry {
                    id: "vm".into(),
                    names: vec![],
                    target_ip: [127, 0, 0, 1],
                    ports: vec![base_port],
                },
                RouteEntry {
                    id: format!("svc{round:02}aaaaaa"),
                    names: vec![format!("web-{round}")],
                    target_ip: [172, 17, 0, 2],
                    ports: vec![base_port + 1, base_port + 2],
                },
                RouteEntry {
                    id: format!("api{round:02}bbbbbb"),
                    names: vec![format!("api-{round}")],
                    target_ip: [172, 17, 0, 3],
                    ports: vec![base_port + 3],
                },
            ];
            mgr.update_routes("ubuntu", &routes);
            let snap = mgr.snapshot_routes();
            assert_eq!(snap.len(), 3);

            // Stop half the services and verify immediate update.
            mgr.update_routes("ubuntu", &routes[..2]);
            let snap2 = mgr.snapshot_routes();
            assert_eq!(snap2.len(), 2);
        }

        mgr.clear_routes();
        assert!(mgr.snapshot_routes().is_empty());

        stop_readers.store(true, Ordering::Release);
        for h in reader_handles {
            let reads = h.join().unwrap();
            assert!(reads > 0);
        }

        let _ = fs::remove_file(&hosts_path);
    }
}
