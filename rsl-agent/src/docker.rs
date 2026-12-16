// SPDX-License-Identifier: MIT
//! Docker container route discovery (via `/var/run/docker.sock` HTTP/1.0), Linux `/etc/hosts`
//! managed block sync, and VirtIO-Vsock TCP tunnel server (`DEFAULT_TUNNEL_PORT = 20003`) for
//! `*.rsl.local` routing.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use rsl_proto::{
    MAX_ROUTE_NAMES, MAX_ROUTE_PORTS, MAX_ROUTES, RSL_LOCAL_DOMAIN, RouteEntry,
    decode_tunnel_open, is_valid_route_name, update_managed_hosts,
};

use crate::ports::{scan_pid_listening_ports, scan_vm_route_ports};

pub const DEFAULT_DOCKER_SOCK: &str = "/var/run/docker.sock";
pub const DEFAULT_PODMAN_SOCK: &str = "/run/podman/podman.sock";

/// Candidate Docker-compatible container runtime sockets to poll (Docker, rootful Podman,
/// and optionally rootless Podman for the default Linux user).
#[must_use]
pub fn default_container_sockets(default_uid: Option<u32>) -> Vec<PathBuf> {
    let mut sockets = vec![
        PathBuf::from(DEFAULT_DOCKER_SOCK),
        PathBuf::from(DEFAULT_PODMAN_SOCK),
    ];
    if let Some(uid) = default_uid {
        sockets.push(PathBuf::from(format!("/run/user/{uid}/podman/podman.sock")));
    }
    sockets
}
const MAX_DOCKER_HTTP_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const DOCKER_IO_TIMEOUT: Duration = Duration::from_secs(2);
const TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CONCURRENT_TUNNELS: usize = 256;

static ACTIVE_TUNNELS: AtomicUsize = AtomicUsize::new(0);

struct TunnelSlotGuard;

impl TunnelSlotGuard {
    #[allow(deprecated)]
    fn try_acquire() -> Option<Self> {
        ACTIVE_TUNNELS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CONCURRENT_TUNNELS).then_some(n + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for TunnelSlotGuard {
    fn drop(&mut self) {
        ACTIVE_TUNNELS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Shared allowlist of guest IPv4 addresses permitted as TCP tunnel targets
/// (`127.0.0.1` is always allowed, plus every currently-discovered container bridge IP).
#[derive(Clone, Default)]
pub struct AllowedTunnelTargets {
    ips: Arc<RwLock<HashSet<[u8; 4]>>>,
}

impl AllowedTunnelTargets {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_from_routes(&self, routes: &[RouteEntry]) {
        if let Ok(mut guard) = self.ips.write() {
            guard.clear();
            guard.insert([127, 0, 0, 1]);
            for r in routes {
                guard.insert(r.target_ip);
            }
        }
    }

    #[must_use]
    pub fn is_allowed(&self, ip: [u8; 4]) -> bool {
        if ip == [127, 0, 0, 1] {
            return true;
        }
        self.ips.read().is_ok_and(|g| g.contains(&ip))
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser (recursive descent with depth bound)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Num(n) => Some(*n),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            src: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_val(&mut self, depth: usize) -> Option<JsonVal> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' => self.consume_lit(b"true").then_some(JsonVal::Bool(true)),
            b'f' => self.consume_lit(b"false").then_some(JsonVal::Bool(false)),
            b'n' => self.consume_lit(b"null").then_some(JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => None,
        }
    }

    fn consume_lit(&mut self, lit: &[u8]) -> bool {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_str(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Some(out);
            }
            if b == b'\\' {
                let esc = *self.src.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(self.src.get(self.pos..self.pos + 4)?).ok()?;
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    _ => return None,
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Multi-byte UTF-8 sequence starting at self.pos - 1.
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.src[start..]).ok()?;
                let ch = rest.chars().next()?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        None
    }

    fn parse_num(&mut self) -> Option<JsonVal> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let int_end = self.pos;
        // Skip optional fraction/exponent (Docker JSON fields we use are integers).
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.src[start..int_end]).ok()?;
        let n = s.parse::<i64>().unwrap_or(0);
        Some(JsonVal::Num(n))
    }

    fn parse_arr(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            let v = self.parse_val(depth)?;
            map.insert(k, v);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonVal::Obj(map));
                }
                _ => return None,
            }
        }
    }
}

fn parse_json(s: &str) -> Option<JsonVal> {
    JsonParser::new(s).parse_val(0)
}

// ---------------------------------------------------------------------------
// Docker Engine API query & route extraction
// ---------------------------------------------------------------------------

fn docker_http_get(sock_path: &Path, path: &str) -> Option<String> {
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(DOCKER_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DOCKER_IO_TIMEOUT));
    let req = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;

    let mut raw = Vec::new();
    stream
        .take((MAX_DOCKER_HTTP_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() > MAX_DOCKER_HTTP_BYTES {
        return None;
    }
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header = std::str::from_utf8(&raw[..sep]).ok()?;
    let status_line = header.lines().next()?;
    if !status_line.contains(" 200 ") {
        return None;
    }
    std::str::from_utf8(&raw[sep + 4..]).ok().map(str::to_owned)
}

fn push_sanitized_name(names: &mut Vec<String>, raw: &str) {
    if names.len() >= MAX_ROUTE_NAMES {
        return;
    }
    let trimmed = raw
        .trim()
        .trim_start_matches('/')
        .to_ascii_lowercase();
    let stripped = trimmed
        .strip_suffix(&format!(".{RSL_LOCAL_DOMAIN}"))
        .unwrap_or(&trimmed);
    if is_valid_route_name(stripped) && !names.iter().any(|n| n == stripped) {
        names.push(stripped.to_owned());
    }
    if stripped.contains('_') && names.len() < MAX_ROUTE_NAMES {
        let hyphenated = stripped.replace('_', "-");
        if is_valid_route_name(&hyphenated) && !names.iter().any(|n| n == &hyphenated) {
            names.push(hyphenated);
        }
    }
}

/// Parsed Docker container metadata prior to `/proc/<pid>/net/tcp` port enrichment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredContainer {
    pub full_id: String,
    pub short_id: String,
    pub names: Vec<String>,
    pub target_ip: [u8; 4],
    pub declared_ports: BTreeSet<u16>,
}

/// Parse `GET /containers/json` response into running containers with private bridge IPv4s.
#[must_use]
pub fn parse_docker_containers_json(body: &str) -> Vec<DiscoveredContainer> {
    let Some(JsonVal::Arr(items)) = parse_json(body) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        if out.len() >= MAX_ROUTES.saturating_sub(1) {
            break;
        }
        let Some(full_id) = item.get("Id").and_then(JsonVal::as_str) else {
            continue;
        };
        if full_id.len() < 12 || !full_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let short_id = full_id[..12].to_ascii_lowercase();

        // Extract first non-empty IPv4 from NetworkSettings.Networks.*.IPAddress.
        let mut target_ip: Option<[u8; 4]> = None;
        if let Some(nets) = item
            .get("NetworkSettings")
            .and_then(|ns| ns.get("Networks"))
            .and_then(JsonVal::as_obj)
        {
            for net_obj in nets.values() {
                if let Some(ip_str) = net_obj.get("IPAddress").and_then(JsonVal::as_str)
                    && let Ok(v4) = ip_str.parse::<Ipv4Addr>()
                    && !v4.is_unspecified()
                    && !v4.is_loopback()
                {
                    target_ip = Some(v4.octets());
                    break;
                }
            }
        }
        // Host-networked containers share the VM's network namespace and are already
        // reachable via the `"vm"` route (`ubuntu.rsl.local` / `rsl.local`).
        let Some(target_ip) = target_ip else {
            continue;
        };

        let mut names = Vec::new();
        if let Some(labels) = item.get("Labels").and_then(JsonVal::as_obj) {
            if let Some(custom) = labels.get("rsl.domain").and_then(JsonVal::as_str) {
                push_sanitized_name(&mut names, custom);
            }
            if let (Some(svc), Some(proj)) = (
                labels
                    .get("com.docker.compose.service")
                    .and_then(JsonVal::as_str),
                labels
                    .get("com.docker.compose.project")
                    .and_then(JsonVal::as_str),
            ) {
                push_sanitized_name(&mut names, &format!("{svc}.{proj}"));
            }
        }
        if let Some(raw_names) = item.get("Names").and_then(JsonVal::as_arr) {
            for n in raw_names {
                if let Some(s) = n.as_str() {
                    push_sanitized_name(&mut names, s);
                }
            }
        }
        if names.is_empty() {
            names.push(short_id.clone());
        }

        let mut declared_ports = BTreeSet::new();
        if let Some(ports_arr) = item.get("Ports").and_then(JsonVal::as_arr) {
            for p in ports_arr {
                let is_tcp = p
                    .get("Type")
                    .and_then(JsonVal::as_str)
                    .is_none_or(|t| t.eq_ignore_ascii_case("tcp"));
                if is_tcp
                    && let Some(priv_port) = p.get("PrivatePort").and_then(JsonVal::as_i64)
                    && (1..=65535).contains(&priv_port)
                {
                    declared_ports.insert(priv_port as u16);
                }
            }
        }

        out.push(DiscoveredContainer {
            full_id: full_id.to_owned(),
            short_id,
            names,
            target_ip,
            declared_ports,
        });
    }
    out.sort_by(|a, b| a.short_id.cmp(&b.short_id));
    out
}

/// Extract `State.Pid` from `GET /containers/<id>/json`.
#[must_use]
pub fn parse_container_pid_json(body: &str) -> Option<u32> {
    let val = parse_json(body)?;
    let pid = val.get("State")?.get("Pid")?.as_i64()?;
    u32::try_from(pid).ok().filter(|&p| p > 0)
}

/// Scan the VM + all running containers across the given Docker-compatible sockets
/// (Docker, rootful Podman, rootless Podman) and return a deterministic `Vec<RouteEntry>` snapshot.
#[must_use]
pub fn scan_all_routes_from_sockets(
    sockets: &[PathBuf],
    exclude_vm_ports: &[u16],
) -> Vec<RouteEntry> {
    let mut routes = Vec::new();

    // 1. Always emit the VM route (`127.0.0.1`) with all VM listening ports (including < 1024).
    let vm_ports: Vec<u16> = scan_vm_route_ports(exclude_vm_ports)
        .into_iter()
        .take(MAX_ROUTE_PORTS)
        .collect();
    routes.push(RouteEntry {
        id: "vm".to_owned(),
        names: Vec::new(),
        target_ip: [127, 0, 0, 1],
        ports: vm_ports,
    });

    // 2. Discover running containers across every live Docker-compatible runtime socket.
    let mut seen_canon_socks: HashSet<PathBuf> = HashSet::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut container_routes: Vec<RouteEntry> = Vec::new();

    for sock in sockets {
        if container_routes.len() >= MAX_ROUTES.saturating_sub(1) {
            break;
        }
        let canon = fs::canonicalize(sock).unwrap_or_else(|_| sock.clone());
        if !seen_canon_socks.insert(canon) {
            continue;
        }
        let Some(body) = docker_http_get(sock, "/containers/json") else {
            continue;
        };
        for c in parse_docker_containers_json(&body) {
            if container_routes.len() >= MAX_ROUTES.saturating_sub(1) {
                break;
            }
            if !seen_ids.insert(c.short_id.clone()) {
                continue;
            }
            let mut ports = c.declared_ports;
            if let Some(inspect_body) =
                docker_http_get(sock, &format!("/containers/{}/json", c.full_id))
                && let Some(pid) = parse_container_pid_json(&inspect_body)
            {
                ports.extend(scan_pid_listening_ports(pid, &[]));
            }
            let port_list: Vec<u16> = ports.into_iter().take(MAX_ROUTE_PORTS).collect();
            container_routes.push(RouteEntry {
                id: c.short_id,
                names: c.names,
                target_ip: c.target_ip,
                ports: port_list,
            });
        }
    }

    container_routes.sort_by(|a, b| a.id.cmp(&b.id));
    routes.extend(container_routes);
    routes
}

/// Scan the VM + all running Docker containers (if `docker_sock` is available)
/// and return a deterministic `Vec<RouteEntry>` snapshot.
#[must_use]
pub fn scan_all_routes(docker_sock: &Path, exclude_vm_ports: &[u16]) -> Vec<RouteEntry> {
    scan_all_routes_from_sockets(&[docker_sock.to_path_buf()], exclude_vm_ports)
}

/// Sync the fenced `# BEGIN RSL CONTAINERS` section in Linux `/etc/hosts` so container
/// `*.rsl.local` hostnames resolve to their Docker bridge IPs inside the VM as well.
pub fn sync_guest_hosts(hosts_path: &Path, routes: &[RouteEntry]) {
    let mut entries: Vec<([u8; 4], Vec<String>)> = Vec::new();
    entries.push(([127, 0, 0, 1], vec![RSL_LOCAL_DOMAIN.to_owned()]));
    for r in routes {
        if r.id == "vm" {
            continue;
        }
        let fqdns: Vec<String> = r
            .names
            .iter()
            .map(|n| format!("{n}.{RSL_LOCAL_DOMAIN}"))
            .collect();
        if !fqdns.is_empty() {
            entries.push((r.target_ip, fqdns));
        }
    }
    let existing = fs::read_to_string(hosts_path).unwrap_or_default();
    let updated = update_managed_hosts(&existing, &entries);
    if updated != existing {
        let _ = fs::write(hosts_path, updated);
    }
}

// ---------------------------------------------------------------------------
// Bidirectional TCP tunnel handler (host -> vsock 20003 -> guest target_ip:port)
// ---------------------------------------------------------------------------

/// Handle a single accepted TCP tunnel stream (`[version: 1][ip: 4][port: 2 LE]` -> `[status: 1]`),
/// then splice bidirectionally to `target_ip:port` inside the guest.
pub fn handle_tunnel_stream<S>(mut client: S, allowed: &AllowedTunnelTargets)
where
    S: Read + Write + Send + 'static,
    S: TryCloneStream,
{
    let Some(_slot) = TunnelSlotGuard::try_acquire() else {
        let _ = client.write_all(&[1u8]);
        return;
    };

    let mut hdr = [0u8; 7];
    if client.read_exact(&mut hdr).is_err() {
        return;
    }
    let Ok((ip, port)) = decode_tunnel_open(&hdr) else {
        let _ = client.write_all(&[1u8]);
        return;
    };
    if !allowed.is_allowed(ip) {
        let _ = client.write_all(&[1u8]);
        return;
    }

    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port));
    let Ok(mut upstream) = TcpStream::connect_timeout(&target, TUNNEL_CONNECT_TIMEOUT) else {
        let _ = client.write_all(&[1u8]);
        return;
    };
    let _ = upstream.set_nodelay(true);
    if client.write_all(&[0u8]).is_err() || client.flush().is_err() {
        return;
    }

    let (Ok(mut client_r), Ok(mut upstream_w)) = (client.try_clone_stream(), upstream.try_clone())
    else {
        return;
    };

    let c2u = thread::Builder::new()
        .name("rsl-tun-c2u".to_owned())
        .spawn(move || {
            let _ = io::copy(&mut client_r, &mut upstream_w);
            let _ = upstream_w.shutdown(Shutdown::Write);
        });

    let _ = io::copy(&mut upstream, &mut client);
    client.shutdown_write();
    if let Ok(h) = c2u {
        let _ = h.join();
    }
}

/// Abstraction enabling both `AF_VSOCK` fd streams and `TcpStream` (for tests) to share
/// `handle_tunnel_stream` cleanly.
pub trait TryCloneStream: Sized {
    fn try_clone_stream(&self) -> io::Result<Self>;
    fn shutdown_write(&self);
}

impl TryCloneStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

#[cfg(target_os = "linux")]
pub mod vsock_tunnel {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::AtomicBool;

    const AF_VSOCK: libc::c_int = 40;
    const VMADDR_CID_HOST: u32 = 2;
    const VMADDR_CID_ANY: u32 = u32::MAX;

    #[repr(C)]
    struct SockAddrVm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_zero: [u8; 4],
    }

    pub struct VsockFdStream(OwnedFd);

    impl Read for VsockFdStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let n = unsafe {
                    libc::read(
                        self.0.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
    }

    impl Write for VsockFdStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            loop {
                let n = unsafe {
                    libc::write(
                        self.0.as_raw_fd(),
                        buf.as_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl TryCloneStream for VsockFdStream {
        fn try_clone_stream(&self) -> io::Result<Self> {
            let dup = unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(unsafe { OwnedFd::from_raw_fd(dup) }))
        }

        fn shutdown_write(&self) {
            unsafe {
                libc::shutdown(self.0.as_raw_fd(), libc::SHUT_WR);
            }
        }
    }

    /// Spawn the background `AF_VSOCK` TCP tunnel listener on `port` (`DEFAULT_TUNNEL_PORT`).
    pub fn spawn_vsock_tunnel_server(
        port: u16,
        allowed: AllowedTunnelTargets,
        stop: Arc<AtomicBool>,
    ) {
        let _ = thread::Builder::new()
            .name("rsl-tcp-tunnel".to_owned())
            .spawn(move || {
                let raw = unsafe {
                    libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                if raw < 0 {
                    return;
                }
                let listener = unsafe { OwnedFd::from_raw_fd(raw) };
                let addr = SockAddrVm {
                    svm_family: AF_VSOCK as libc::sa_family_t,
                    svm_reserved1: 0,
                    svm_port: u32::from(port),
                    svm_cid: VMADDR_CID_ANY,
                    svm_zero: [0; 4],
                };
                let bind_rc = unsafe {
                    libc::bind(
                        listener.as_raw_fd(),
                        (&raw const addr).cast::<libc::sockaddr>(),
                        std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
                    )
                };
                if bind_rc != 0 {
                    return;
                }
                if unsafe { libc::listen(listener.as_raw_fd(), 64) } != 0 {
                    return;
                }

                while !stop.load(Ordering::Acquire) {
                    let mut peer = SockAddrVm {
                        svm_family: 0,
                        svm_reserved1: 0,
                        svm_port: 0,
                        svm_cid: 0,
                        svm_zero: [0; 4],
                    };
                    let mut peer_len = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
                    let cfd = unsafe {
                        libc::accept4(
                            listener.as_raw_fd(),
                            (&raw mut peer).cast::<libc::sockaddr>(),
                            &raw mut peer_len,
                            libc::SOCK_CLOEXEC,
                        )
                    };
                    if cfd < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    let owned = unsafe { OwnedFd::from_raw_fd(cfd) };
                    if peer_len < std::mem::size_of::<SockAddrVm>() as libc::socklen_t
                        || peer.svm_family != AF_VSOCK as libc::sa_family_t
                        || peer.svm_cid != VMADDR_CID_HOST
                    {
                        drop(owned);
                        continue;
                    }
                    let stream = VsockFdStream(owned);
                    let allowed_clone = allowed.clone();
                    let _ = thread::Builder::new()
                        .name("rsl-tun-conn".to_owned())
                        .spawn(move || handle_tunnel_stream(stream, &allowed_clone));
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsl_proto::encode_tunnel_open;
    use std::net::TcpListener;

    #[test]
    fn test_parse_docker_containers_json_names_compose_ip_and_ports() {
        let sample = r#"[
          {
            "Id": "04af9e58b8001234567890abcdef1234567890abcdef1234567890abcdef1234",
            "Names": ["/angry_lehmann"],
            "Labels": {
              "com.docker.compose.service": "web",
              "com.docker.compose.project": "myapp"
            },
            "Ports": [
              {"PrivatePort": 80, "Type": "tcp"},
              {"PrivatePort": 53, "Type": "udp"}
            ],
            "NetworkSettings": {
              "Networks": {
                "bridge": {"IPAddress": "172.17.0.2"}
              }
            }
          },
          {
            "Id": "bbbbbbbbbbbb1234567890abcdef1234567890abcdef1234567890abcdef1234",
            "Names": ["/host_net_app"],
            "Labels": {},
            "Ports": [],
            "NetworkSettings": {
              "Networks": {
                "host": {"IPAddress": ""}
              }
            }
          }
        ]"#;

        let parsed = parse_docker_containers_json(sample);
        assert_eq!(parsed.len(), 1);
        let c = &parsed[0];
        assert_eq!(c.short_id, "04af9e58b800");
        assert_eq!(c.target_ip, [172, 17, 0, 2]);
        assert_eq!(
            c.names,
            vec!["web.myapp", "angry_lehmann", "angry-lehmann"]
        );
        assert_eq!(c.declared_ports, BTreeSet::from([80]));

        assert_eq!(
            parse_container_pid_json(r#"{"State":{"Running":true,"Pid":1234}}"#),
            Some(1234)
        );
        assert_eq!(parse_container_pid_json(r#"{"State":{"Pid":0}}"#), None);
    }

    #[test]
    fn test_tcp_tunnel_forwards_allowed_target_and_blocks_disallowed_ip() {
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let backend_thr = thread::spawn(move || {
            let (mut s, _) = backend.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"hello");
            s.write_all(b"world").unwrap();
        });

        let allowed = AllowedTunnelTargets::new();
        allowed.update_from_routes(&[RouteEntry {
            id: "vm".into(),
            names: vec![],
            target_ip: [127, 0, 0, 1],
            ports: vec![backend_port],
        }]);

        // 1. Allowed target (127.0.0.1:backend_port) succeeds and splices bidirectionally.
        let tun_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let tun_addr = tun_srv.local_addr().unwrap();
        let allowed_srv = allowed.clone();
        let srv_thr = thread::spawn(move || {
            let (s1, _) = tun_srv.accept().unwrap();
            handle_tunnel_stream(s1, &allowed_srv);
            let (s2, _) = tun_srv.accept().unwrap();
            handle_tunnel_stream(s2, &allowed_srv);
        });

        let mut cli = TcpStream::connect(tun_addr).unwrap();
        cli.write_all(&encode_tunnel_open([127, 0, 0, 1], backend_port))
            .unwrap();
        let mut status = [0xFFu8; 1];
        cli.read_exact(&mut status).unwrap();
        assert_eq!(status[0], 0);
        cli.write_all(b"hello").unwrap();
        let mut resp = [0u8; 5];
        cli.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, b"world");
        drop(cli);

        // 2. Disallowed external IP (1.1.1.1:80) is rejected with status = 1.
        let mut cli2 = TcpStream::connect(tun_addr).unwrap();
        cli2.write_all(&encode_tunnel_open([1, 1, 1, 1], 80))
            .unwrap();
        let mut status2 = [0xFFu8; 1];
        cli2.read_exact(&mut status2).unwrap();
        assert_eq!(status2[0], 1);
        drop(cli2);

        backend_thr.join().unwrap();
        srv_thr.join().unwrap();
    }

    #[test]
    fn test_scan_all_routes_merges_docker_and_podman_and_deduplicates_symlinks() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("rsl-podman-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let docker_sock = dir.join("docker.sock");
        let podman_sock = dir.join("podman.sock");
        let podman_symlink = dir.join("podman-link.sock");
        let missing_sock = dir.join("nonexistent.sock");

        let docker_json = r#"[{"Id":"111111111111aaaaaaaaaaaaaaaaaaaa","Names":["/docker_web"],"Ports":[{"PrivatePort":80,"Type":"tcp"}],"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.17.0.2"}}}}]"#;
        let podman_json = r#"[{"Id":"222222222222bbbbbbbbbbbbbbbbbbbb","Names":["/podman_api"],"Ports":[{"PrivatePort":3000,"Type":"tcp"}],"NetworkSettings":{"Networks":{"podman":{"IPAddress":"10.88.0.5"}}}}]"#;

        let spawn_mock_runtime = |sock_path: PathBuf, list_json: &'static str| {
            let listener = UnixListener::bind(&sock_path).unwrap();
            thread::spawn(move || {
                // Handle 2 requests: GET /containers/json + GET /containers/<id>/json
                for _ in 0..2 {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut req = [0u8; 512];
                    let n = stream.read(&mut req).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req[..n]);
                    let body = if req_str.starts_with("GET /containers/json") {
                        list_json
                    } else {
                        r#"{"State":{"Pid":0}}"#
                    };
                    let resp = format!(
                        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            })
        };

        let t1 = spawn_mock_runtime(docker_sock.clone(), docker_json);
        let t2 = spawn_mock_runtime(podman_sock.clone(), podman_json);
        std::os::unix::fs::symlink(&podman_sock, &podman_symlink).unwrap();

        let routes = scan_all_routes_from_sockets(
            &[docker_sock, podman_sock, podman_symlink, missing_sock],
            &[],
        );
        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].id, "vm");
        assert_eq!(routes[1].id, "111111111111");
        assert_eq!(routes[1].target_ip, [172, 17, 0, 2]);
        assert_eq!(routes[1].names, vec!["docker_web", "docker-web"]);
        assert_eq!(routes[1].ports, vec![80]);
        assert_eq!(routes[2].id, "222222222222");
        assert_eq!(routes[2].target_ip, [10, 88, 0, 5]);
        assert_eq!(routes[2].names, vec!["podman_api", "podman-api"]);
        assert_eq!(routes[2].ports, vec![3000]);

        let _ = fs::remove_dir_all(&dir);
    }
}
