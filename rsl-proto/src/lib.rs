// SPDX-License-Identifier: MIT
//! Wire protocol framing and RenkuOS <-> Linux path mapping for RSL (Renku Subsystem for Linux).

pub mod gui;
pub mod interop;

use std::io::{self, ErrorKind, Read, Write};

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_AGENT_PORT: u16 = 19_999;
pub const DEFAULT_TUNNEL_PORT: u16 = 20_003;
pub const TUNNEL_PROTOCOL_VERSION: u8 = 1;
pub const RSL_LOCAL_DOMAIN: &str = "rsl.local";
pub const DEFAULT_HOST_MOUNT: &str = "/mnt/boot";
pub const MAX_FRAME_LEN: usize = 256 * 1024;
pub const MAX_ARGV_ITEMS: usize = 1024;
pub const MAX_ENV_ITEMS: usize = 512;
pub const MAX_PORT_LIST: usize = 1024;
pub const MAX_ROUTES: usize = 128;
pub const MAX_ROUTE_NAMES: usize = 8;
pub const MAX_ROUTE_PORTS: usize = 64;
pub const MAX_ROUTE_NAME_LEN: usize = 128;

const TAG_HELLO: u8 = 0x01;
const TAG_HELLO_ACK: u8 = 0x02;
const TAG_OPEN_SESSION: u8 = 0x03;
const TAG_SESSION_OPENED: u8 = 0x04;
const TAG_STDIN: u8 = 0x05;
const TAG_STDOUT: u8 = 0x06;
const TAG_STDERR: u8 = 0x07;
const TAG_RESIZE: u8 = 0x08;
const TAG_SIGNAL: u8 = 0x09;
const TAG_EXIT: u8 = 0x0A;
const TAG_PORT_UPDATE: u8 = 0x0B;
const TAG_SHUTDOWN: u8 = 0x0C;
const TAG_PING: u8 = 0x0D;
const TAG_PONG: u8 = 0x0E;
const TAG_VM_CONTROL: u8 = 0x10;
const TAG_VM_STATUS: u8 = 0x11;
const TAG_VM_SET_CONFIG: u8 = 0x12;
const TAG_SWITCH_DISTRO: u8 = 0x13;
const TAG_ROUTES_UPDATE: u8 = 0x14;
const TAG_LIST_ROUTES: u8 = 0x15;
const TAG_ROUTES_LIST: u8 = 0x16;
const TAG_RESOURCE_STATS: u8 = 0x17;
const MAX_DISTRO_LIST: usize = 64;

/// Active host-routed `*.rsl.local` entry returned by `rsld` for `rsl --routes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveRouteInfo {
    pub id: String,
    pub fqdns: Vec<String>,
    pub host_ip: [u8; 4],
    pub target_ip: [u8; 4],
    pub ports: Vec<u16>,
}

/// A routable guest service endpoint (either `"vm"` for the Linux VM itself, or a
/// running Docker container) exposed under `*.rsl.local` on RenkuOS and inside Linux.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    /// Stable identifier (`"vm"` or container ID prefix).
    pub id: String,
    /// Hostname labels without the `.rsl.local` suffix (e.g. `["angry_lehmann", "angry-lehmann"]`).
    pub names: Vec<String>,
    /// Guest-side IPv4 address reachable from `rsl-agent` (`127.0.0.1` for VM, or bridge IP e.g. `172.17.0.2`).
    pub target_ip: [u8; 4],
    /// Listening TCP ports at `target_ip` (1..=65535).
    pub ports: Vec<u16>,
}

/// Validate a hostname (short label or FQDN) for safe inclusion in `/etc/hosts`
/// and RenkuOS `/boot/system/settings/network/hosts`.
#[must_use]
pub fn is_valid_route_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_ROUTE_NAME_LEN {
        return false;
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return false;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

/// Encode the 7-byte TCP tunnel open header: `[version: u8][ip: 4][port: u16 LE]`.
#[must_use]
pub fn encode_tunnel_open(ip: [u8; 4], port: u16) -> [u8; 7] {
    let p = port.to_le_bytes();
    [
        TUNNEL_PROTOCOL_VERSION,
        ip[0],
        ip[1],
        ip[2],
        ip[3],
        p[0],
        p[1],
    ]
}

/// Decode and validate a 7-byte TCP tunnel open header.
pub fn decode_tunnel_open(buf: &[u8; 7]) -> io::Result<([u8; 4], u16)> {
    if buf[0] != TUNNEL_PROTOCOL_VERSION {
        return Err(invalid_data(format!(
            "unsupported tunnel version {}",
            buf[0]
        )));
    }
    let ip = [buf[1], buf[2], buf[3], buf[4]];
    let port = u16::from_le_bytes([buf[5], buf[6]]);
    if port == 0 {
        return Err(invalid_data("tunnel target port cannot be 0"));
    }
    Ok((ip, port))
}

const HOSTS_BEGIN_MARKER: &str = "# BEGIN RSL CONTAINERS";
const HOSTS_END_MARKER: &str = "# END RSL CONTAINERS";

/// Return an updated hosts file body with a fenced `# BEGIN RSL CONTAINERS` .. `# END RSL CONTAINERS`
/// section replacing any prior RSL-managed section while preserving all user/system lines verbatim.
/// Passing an empty `entries` slice removes the managed section cleanly.
#[must_use]
pub fn update_managed_hosts(existing: &str, entries: &[([u8; 4], Vec<String>)]) -> String {
    let mut kept_lines: Vec<&str> = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == HOSTS_BEGIN_MARKER {
            in_block = true;
            continue;
        }
        if in_block {
            if trimmed == HOSTS_END_MARKER {
                in_block = false;
            }
            continue;
        }
        kept_lines.push(line);
    }
    while kept_lines.last().is_some_and(|l| l.trim().is_empty()) {
        kept_lines.pop();
    }

    let mut out = String::new();
    for line in &kept_lines {
        out.push_str(line);
        out.push('\n');
    }

    let mut managed_lines: Vec<String> = Vec::new();
    for (ip, fqdns) in entries {
        let valid: Vec<&str> = fqdns
            .iter()
            .map(String::as_str)
            .filter(|h| is_valid_route_name(h))
            .collect();
        if valid.is_empty() {
            continue;
        }
        managed_lines.push(format!(
            "{}.{}.{}.{} {}",
            ip[0],
            ip[1],
            ip[2],
            ip[3],
            valid.join(" ")
        ));
    }

    if !managed_lines.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(HOSTS_BEGIN_MARKER);
        out.push('\n');
        for line in managed_lines {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str(HOSTS_END_MARKER);
        out.push('\n');
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VmControlAction {
    Status = 0,
    Start = 1,
    Stop = 2,
    Pause = 3,
    Resume = 4,
    Restart = 5,
}

impl VmControlAction {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            0 => Ok(Self::Status),
            1 => Ok(Self::Start),
            2 => Ok(Self::Stop),
            3 => Ok(Self::Pause),
            4 => Ok(Self::Resume),
            5 => Ok(Self::Restart),
            other => Err(invalid_data(format!("unknown VmControlAction {other}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VmRunState {
    Stopped = 0,
    Running = 1,
    Paused = 2,
}

impl VmRunState {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            0 => Ok(Self::Stopped),
            1 => Ok(Self::Running),
            2 => Ok(Self::Paused),
            other => Err(invalid_data(format!("unknown VmRunState {other}"))),
        }
    }
}

/// Snapshot of runtime-configurable `rsld` VM parameters exchanged with the tray UI / CLI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VmConfigSnapshot {
    pub memory_mib: u64,
    pub cpus: u8,
    pub idle_timeout_secs: u64,
    pub enable_net: bool,
    pub enable_balloon: bool,
    pub enable_gui: bool,
    pub enable_share: bool,
    pub enable_audio: bool,
    pub enable_webcam: bool,
    pub enable_gpu_3d: bool,
    pub enable_docker: bool,
    pub disk_path: String,
    pub kernel_path: String,
    pub share_path: String,
    pub active_distro: String,
    pub available_distros: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinSize {
    pub rows: u16,
    pub cols: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Hello {
        version: u32,
    },
    HelloAck {
        version: u32,
        ok: bool,
    },
    OpenSession {
        id: u32,
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        pty: Option<WinSize>,
    },
    SessionOpened {
        id: u32,
        ok: bool,
        error: String,
    },
    Stdin {
        id: u32,
        data: Vec<u8>,
    },
    Stdout {
        id: u32,
        data: Vec<u8>,
    },
    Stderr {
        id: u32,
        data: Vec<u8>,
    },
    Resize {
        id: u32,
        rows: u16,
        cols: u16,
    },
    Signal {
        id: u32,
        sig: i32,
    },
    Exit {
        id: u32,
        code: i32,
    },
    PortUpdate {
        added: Vec<u16>,
        removed: Vec<u16>,
    },
    Shutdown,
    Ping,
    Pong,
    VmControl {
        action: VmControlAction,
    },
    VmStatus {
        state: VmRunState,
        active_sessions: u32,
        config: VmConfigSnapshot,
        ok: bool,
        message: String,
    },
    VmSetConfig {
        config: VmConfigSnapshot,
        restart_if_running: bool,
    },
    SwitchDistro {
        name: String,
        restart_if_running: bool,
    },
    /// Full snapshot of routable VM + Docker container endpoints for `*.rsl.local`.
    RoutesUpdate {
        routes: Vec<RouteEntry>,
    },
    /// Query `rsld` for all currently active `*.rsl.local` routes (`rsl --routes`).
    ListRoutes,
    /// Snapshot of currently active `*.rsl.local` routes served by `rsld`.
    RoutesList {
        routes: Vec<ActiveRouteInfo>,
    },
    /// Periodic guest CPU/RAM telemetry sent by `rsl-agent` to `rsld`.
    ResourceStats {
        cpu_pct_tenths: u16,
        mem_used_mib: u32,
        mem_total_mib: u32,
    },
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg.into())
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| invalid_data("field length overflow"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_str(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    push_bytes(out, s.as_bytes())
}

fn push_vm_config(out: &mut Vec<u8>, cfg: &VmConfigSnapshot) -> io::Result<()> {
    out.extend_from_slice(&cfg.memory_mib.to_le_bytes());
    out.push(cfg.cpus);
    out.extend_from_slice(&cfg.idle_timeout_secs.to_le_bytes());
    let flags = u8::from(cfg.enable_net)
        | (u8::from(cfg.enable_balloon) << 1)
        | (u8::from(cfg.enable_gui) << 2)
        | (u8::from(cfg.enable_share) << 3)
        | (u8::from(cfg.enable_audio) << 4)
        | (u8::from(cfg.enable_webcam) << 5)
        | (u8::from(cfg.enable_gpu_3d) << 6)
        | (u8::from(cfg.enable_docker) << 7);
    out.push(flags);
    push_str(out, &cfg.disk_path)?;
    push_str(out, &cfg.kernel_path)?;
    push_str(out, &cfg.share_path)?;
    push_str(out, &cfg.active_distro)?;
    if cfg.available_distros.len() > MAX_DISTRO_LIST {
        return Err(invalid_data("available_distros exceeds MAX_DISTRO_LIST"));
    }
    out.extend_from_slice(&(cfg.available_distros.len() as u16).to_le_bytes());
    for d in &cfg.available_distros {
        push_str(out, d)?;
    }
    Ok(())
}

fn push_u16_list(out: &mut Vec<u8>, list: &[u16]) -> io::Result<()> {
    if list.len() > MAX_PORT_LIST {
        return Err(invalid_data("port list exceeds MAX_PORT_LIST"));
    }
    out.extend_from_slice(&(list.len() as u16).to_le_bytes());
    for &p in list {
        out.extend_from_slice(&p.to_le_bytes());
    }
    Ok(())
}

/// Encode a `Frame` into its untagged-length payload bytes (starting with the 1-byte message tag).
pub fn encode_frame(frame: &Frame) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    match frame {
        Frame::Hello { version } => {
            out.push(TAG_HELLO);
            out.extend_from_slice(&version.to_le_bytes());
        }
        Frame::HelloAck { version, ok } => {
            out.push(TAG_HELLO_ACK);
            out.extend_from_slice(&version.to_le_bytes());
            out.push(u8::from(*ok));
        }
        Frame::OpenSession {
            id,
            argv,
            env,
            cwd,
            pty,
        } => {
            if argv.len() > MAX_ARGV_ITEMS {
                return Err(invalid_data("argv exceeds MAX_ARGV_ITEMS"));
            }
            if env.len() > MAX_ENV_ITEMS {
                return Err(invalid_data("env exceeds MAX_ENV_ITEMS"));
            }
            out.push(TAG_OPEN_SESSION);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&(argv.len() as u32).to_le_bytes());
            for arg in argv {
                push_str(&mut out, arg)?;
            }
            out.extend_from_slice(&(env.len() as u32).to_le_bytes());
            for (k, v) in env {
                push_str(&mut out, k)?;
                push_str(&mut out, v)?;
            }
            push_str(&mut out, cwd)?;
            match pty {
                Some(ws) => {
                    out.push(1);
                    out.extend_from_slice(&ws.rows.to_le_bytes());
                    out.extend_from_slice(&ws.cols.to_le_bytes());
                }
                None => out.push(0),
            }
        }
        Frame::SessionOpened { id, ok, error } => {
            out.push(TAG_SESSION_OPENED);
            out.extend_from_slice(&id.to_le_bytes());
            out.push(u8::from(*ok));
            push_str(&mut out, error)?;
        }
        Frame::Stdin { id, data } => {
            out.push(TAG_STDIN);
            out.extend_from_slice(&id.to_le_bytes());
            push_bytes(&mut out, data)?;
        }
        Frame::Stdout { id, data } => {
            out.push(TAG_STDOUT);
            out.extend_from_slice(&id.to_le_bytes());
            push_bytes(&mut out, data)?;
        }
        Frame::Stderr { id, data } => {
            out.push(TAG_STDERR);
            out.extend_from_slice(&id.to_le_bytes());
            push_bytes(&mut out, data)?;
        }
        Frame::Resize { id, rows, cols } => {
            out.push(TAG_RESIZE);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&rows.to_le_bytes());
            out.extend_from_slice(&cols.to_le_bytes());
        }
        Frame::Signal { id, sig } => {
            out.push(TAG_SIGNAL);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&sig.to_le_bytes());
        }
        Frame::Exit { id, code } => {
            out.push(TAG_EXIT);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&code.to_le_bytes());
        }
        Frame::PortUpdate { added, removed } => {
            out.push(TAG_PORT_UPDATE);
            push_u16_list(&mut out, added)?;
            push_u16_list(&mut out, removed)?;
        }
        Frame::Shutdown => out.push(TAG_SHUTDOWN),
        Frame::Ping => out.push(TAG_PING),
        Frame::Pong => out.push(TAG_PONG),
        Frame::VmControl { action } => {
            out.push(TAG_VM_CONTROL);
            out.push(*action as u8);
        }
        Frame::VmStatus {
            state,
            active_sessions,
            config,
            ok,
            message,
        } => {
            out.push(TAG_VM_STATUS);
            out.push(*state as u8);
            out.extend_from_slice(&active_sessions.to_le_bytes());
            out.push(u8::from(*ok));
            push_str(&mut out, message)?;
            push_vm_config(&mut out, config)?;
        }
        Frame::VmSetConfig {
            config,
            restart_if_running,
        } => {
            out.push(TAG_VM_SET_CONFIG);
            out.push(u8::from(*restart_if_running));
            push_vm_config(&mut out, config)?;
        }
        Frame::SwitchDistro {
            name,
            restart_if_running,
        } => {
            out.push(TAG_SWITCH_DISTRO);
            out.push(u8::from(*restart_if_running));
            push_str(&mut out, name)?;
        }
        Frame::RoutesUpdate { routes } => {
            if routes.len() > MAX_ROUTES {
                return Err(invalid_data("routes exceeds MAX_ROUTES"));
            }
            out.push(TAG_ROUTES_UPDATE);
            out.extend_from_slice(&(routes.len() as u16).to_le_bytes());
            for route in routes {
                if route.id.is_empty()
                    || route.id.len() > 64
                    || route.id.contains('\0')
                    || route.names.len() > MAX_ROUTE_NAMES
                    || route.ports.len() > MAX_ROUTE_PORTS
                {
                    return Err(invalid_data("invalid route entry bounds"));
                }
                push_str(&mut out, &route.id)?;
                out.extend_from_slice(&(route.names.len() as u16).to_le_bytes());
                for name in &route.names {
                    if !is_valid_route_name(name) {
                        return Err(invalid_data("invalid route hostname"));
                    }
                    push_str(&mut out, name)?;
                }
                out.extend_from_slice(&route.target_ip);
                out.extend_from_slice(&(route.ports.len() as u16).to_le_bytes());
                for &port in &route.ports {
                    if port == 0 {
                        return Err(invalid_data("route port cannot be 0"));
                    }
                    out.extend_from_slice(&port.to_le_bytes());
                }
            }
        }
        Frame::ListRoutes => out.push(TAG_LIST_ROUTES),
        Frame::RoutesList { routes } => {
            if routes.len() > MAX_ROUTES {
                return Err(invalid_data("routes list exceeds MAX_ROUTES"));
            }
            out.push(TAG_ROUTES_LIST);
            out.extend_from_slice(&(routes.len() as u16).to_le_bytes());
            for route in routes {
                if route.id.is_empty()
                    || route.id.len() > 64
                    || route.id.contains('\0')
                    || route.fqdns.len() > MAX_ROUTE_NAMES
                    || route.ports.len() > MAX_ROUTE_PORTS
                {
                    return Err(invalid_data("invalid active route info bounds"));
                }
                push_str(&mut out, &route.id)?;
                out.extend_from_slice(&(route.fqdns.len() as u16).to_le_bytes());
                for fqdn in &route.fqdns {
                    if !is_valid_route_name(fqdn) {
                        return Err(invalid_data("invalid active route fqdn"));
                    }
                    push_str(&mut out, fqdn)?;
                }
                out.extend_from_slice(&route.host_ip);
                out.extend_from_slice(&route.target_ip);
                out.extend_from_slice(&(route.ports.len() as u16).to_le_bytes());
                for &port in &route.ports {
                    if port == 0 {
                        return Err(invalid_data("active route port cannot be 0"));
                    }
                    out.extend_from_slice(&port.to_le_bytes());
                }
            }
        }
        Frame::ResourceStats {
            cpu_pct_tenths,
            mem_used_mib,
            mem_total_mib,
        } => {
            out.push(TAG_RESOURCE_STATS);
            out.extend_from_slice(&cpu_pct_tenths.to_le_bytes());
            out.extend_from_slice(&mem_used_mib.to_le_bytes());
            out.extend_from_slice(&mem_total_mib.to_le_bytes());
        }
    }

    if out.len() > MAX_FRAME_LEN {
        return Err(invalid_data(format!(
            "encoded frame size {} exceeds MAX_FRAME_LEN ({MAX_FRAME_LEN})",
            out.len()
        )));
    }
    Ok(out)
}

struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid_data("slice length overflow"))?;
        if end > self.buf.len() {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "truncated frame payload",
            ));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_bool(&mut self) -> io::Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(invalid_data(format!("invalid boolean byte {other}"))),
        }
    }

    fn read_u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn read_i32(&mut self) -> io::Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn read_vm_config(&mut self) -> io::Result<VmConfigSnapshot> {
        let memory_mib = self.read_u64()?;
        let cpus = self.read_u8()?;
        let idle_timeout_secs = self.read_u64()?;
        let flags = self.read_u8()?;
        let disk_path = self.read_str()?;
        let kernel_path = self.read_str()?;
        let share_path = self.read_str()?;
        let active_distro = self.read_str()?;
        let count = usize::from(self.read_u16()?);
        if count > MAX_DISTRO_LIST {
            return Err(invalid_data("available_distros exceeds MAX_DISTRO_LIST"));
        }
        let mut available_distros = Vec::with_capacity(count);
        for _ in 0..count {
            available_distros.push(self.read_str()?);
        }
        Ok(VmConfigSnapshot {
            memory_mib,
            cpus,
            idle_timeout_secs,
            enable_net: (flags & 1) != 0,
            enable_balloon: (flags & 2) != 0,
            enable_gui: (flags & 4) != 0,
            enable_share: (flags & 8) != 0,
            enable_audio: (flags & 16) != 0,
            enable_webcam: (flags & 32) != 0,
            enable_gpu_3d: (flags & 64) != 0,
            enable_docker: (flags & 128) != 0,
            disk_path,
            kernel_path,
            share_path,
            active_distro,
            available_distros,
        })
    }

    fn read_bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn read_str(&mut self) -> io::Result<String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| invalid_data("invalid UTF-8 in frame string"))
    }

    fn read_u16_list(&mut self) -> io::Result<Vec<u16>> {
        let count = usize::from(self.read_u16()?);
        if count > MAX_PORT_LIST {
            return Err(invalid_data("port list exceeds MAX_PORT_LIST"));
        }
        let mut out = Vec::with_capacity(count.min(self.remaining() / 2));
        for _ in 0..count {
            out.push(self.read_u16()?);
        }
        Ok(out)
    }

    fn finish(self) -> io::Result<()> {
        if self.pos != self.buf.len() {
            return Err(invalid_data(format!(
                "trailing {} bytes in frame payload",
                self.buf.len() - self.pos
            )));
        }
        Ok(())
    }
}

/// Decode a single frame payload (starting at the 1-byte tag).
pub fn decode_frame(payload: &[u8]) -> io::Result<Frame> {
    if payload.is_empty() || payload.len() > MAX_FRAME_LEN {
        return Err(invalid_data("invalid frame payload length"));
    }
    let mut r = SliceReader::new(payload);
    let tag = r.read_u8()?;
    let frame = match tag {
        TAG_HELLO => Frame::Hello {
            version: r.read_u32()?,
        },
        TAG_HELLO_ACK => Frame::HelloAck {
            version: r.read_u32()?,
            ok: r.read_bool()?,
        },
        TAG_OPEN_SESSION => {
            let id = r.read_u32()?;
            let argc = r.read_u32()? as usize;
            if argc > MAX_ARGV_ITEMS {
                return Err(invalid_data("argv exceeds MAX_ARGV_ITEMS"));
            }
            let mut argv = Vec::with_capacity(argc.min(r.remaining() / 4));
            for _ in 0..argc {
                let s = r.read_str()?;
                if s.contains('\0') {
                    return Err(invalid_data("NUL byte in argv"));
                }
                argv.push(s);
            }
            let envc = r.read_u32()? as usize;
            if envc > MAX_ENV_ITEMS {
                return Err(invalid_data("env exceeds MAX_ENV_ITEMS"));
            }
            let mut env = Vec::with_capacity(envc.min(r.remaining() / 8));
            for _ in 0..envc {
                let k = r.read_str()?;
                let v = r.read_str()?;
                if k.is_empty() || k.contains('\0') || k.contains('=') || v.contains('\0') {
                    return Err(invalid_data("invalid env key or value"));
                }
                env.push((k, v));
            }
            let cwd = r.read_str()?;
            if cwd.contains('\0') {
                return Err(invalid_data("NUL byte in cwd"));
            }
            let has_pty = r.read_bool()?;
            let pty = if has_pty {
                Some(WinSize {
                    rows: r.read_u16()?,
                    cols: r.read_u16()?,
                })
            } else {
                None
            };
            Frame::OpenSession {
                id,
                argv,
                env,
                cwd,
                pty,
            }
        }
        TAG_SESSION_OPENED => Frame::SessionOpened {
            id: r.read_u32()?,
            ok: r.read_bool()?,
            error: r.read_str()?,
        },
        TAG_STDIN => Frame::Stdin {
            id: r.read_u32()?,
            data: r.read_bytes()?,
        },
        TAG_STDOUT => Frame::Stdout {
            id: r.read_u32()?,
            data: r.read_bytes()?,
        },
        TAG_STDERR => Frame::Stderr {
            id: r.read_u32()?,
            data: r.read_bytes()?,
        },
        TAG_RESIZE => Frame::Resize {
            id: r.read_u32()?,
            rows: r.read_u16()?,
            cols: r.read_u16()?,
        },
        TAG_SIGNAL => Frame::Signal {
            id: r.read_u32()?,
            sig: r.read_i32()?,
        },
        TAG_EXIT => Frame::Exit {
            id: r.read_u32()?,
            code: r.read_i32()?,
        },
        TAG_PORT_UPDATE => Frame::PortUpdate {
            added: r.read_u16_list()?,
            removed: r.read_u16_list()?,
        },
        TAG_SHUTDOWN => Frame::Shutdown,
        TAG_PING => Frame::Ping,
        TAG_PONG => Frame::Pong,
        TAG_VM_CONTROL => Frame::VmControl {
            action: VmControlAction::from_u8(r.read_u8()?)?,
        },
        TAG_VM_STATUS => {
            let state = VmRunState::from_u8(r.read_u8()?)?;
            let active_sessions = r.read_u32()?;
            let ok = r.read_bool()?;
            let message = r.read_str()?;
            let config = r.read_vm_config()?;
            Frame::VmStatus {
                state,
                active_sessions,
                config,
                ok,
                message,
            }
        }
        TAG_VM_SET_CONFIG => {
            let restart_if_running = r.read_bool()?;
            let config = r.read_vm_config()?;
            Frame::VmSetConfig {
                config,
                restart_if_running,
            }
        }
        TAG_SWITCH_DISTRO => {
            let restart_if_running = r.read_bool()?;
            let name = r.read_str()?;
            Frame::SwitchDistro {
                name,
                restart_if_running,
            }
        }
        TAG_ROUTES_UPDATE => {
            let count = usize::from(r.read_u16()?);
            if count > MAX_ROUTES {
                return Err(invalid_data("routes exceeds MAX_ROUTES"));
            }
            let mut routes = Vec::with_capacity(count);
            for _ in 0..count {
                let id = r.read_str()?;
                if id.is_empty() || id.len() > 64 || id.contains('\0') {
                    return Err(invalid_data("invalid route id"));
                }
                let name_count = usize::from(r.read_u16()?);
                if name_count > MAX_ROUTE_NAMES {
                    return Err(invalid_data("route names exceeds MAX_ROUTE_NAMES"));
                }
                let mut names = Vec::with_capacity(name_count);
                for _ in 0..name_count {
                    let name = r.read_str()?;
                    if !is_valid_route_name(&name) {
                        return Err(invalid_data("invalid route hostname"));
                    }
                    names.push(name);
                }
                let ip_slice = r.take(4)?;
                let target_ip = [ip_slice[0], ip_slice[1], ip_slice[2], ip_slice[3]];
                let port_count = usize::from(r.read_u16()?);
                if port_count > MAX_ROUTE_PORTS {
                    return Err(invalid_data("route ports exceeds MAX_ROUTE_PORTS"));
                }
                let mut ports = Vec::with_capacity(port_count);
                for _ in 0..port_count {
                    let p = r.read_u16()?;
                    if p == 0 {
                        return Err(invalid_data("route port cannot be 0"));
                    }
                    ports.push(p);
                }
                routes.push(RouteEntry {
                    id,
                    names,
                    target_ip,
                    ports,
                });
            }
            Frame::RoutesUpdate { routes }
        }
        TAG_LIST_ROUTES => Frame::ListRoutes,
        TAG_ROUTES_LIST => {
            let count = usize::from(r.read_u16()?);
            if count > MAX_ROUTES {
                return Err(invalid_data("routes list exceeds MAX_ROUTES"));
            }
            let mut routes = Vec::with_capacity(count);
            for _ in 0..count {
                let id = r.read_str()?;
                if id.is_empty() || id.len() > 64 || id.contains('\0') {
                    return Err(invalid_data("invalid active route id"));
                }
                let fqdn_count = usize::from(r.read_u16()?);
                if fqdn_count > MAX_ROUTE_NAMES {
                    return Err(invalid_data("active route fqdns exceeds MAX_ROUTE_NAMES"));
                }
                let mut fqdns = Vec::with_capacity(fqdn_count);
                for _ in 0..fqdn_count {
                    let f = r.read_str()?;
                    if !is_valid_route_name(&f) {
                        return Err(invalid_data("invalid active route fqdn"));
                    }
                    fqdns.push(f);
                }
                let hip = r.take(4)?;
                let host_ip = [hip[0], hip[1], hip[2], hip[3]];
                let tip = r.take(4)?;
                let target_ip = [tip[0], tip[1], tip[2], tip[3]];
                let port_count = usize::from(r.read_u16()?);
                if port_count > MAX_ROUTE_PORTS {
                    return Err(invalid_data("active route ports exceeds MAX_ROUTE_PORTS"));
                }
                let mut ports = Vec::with_capacity(port_count);
                for _ in 0..port_count {
                    let p = r.read_u16()?;
                    if p == 0 {
                        return Err(invalid_data("active route port cannot be 0"));
                    }
                    ports.push(p);
                }
                routes.push(ActiveRouteInfo {
                    id,
                    fqdns,
                    host_ip,
                    target_ip,
                    ports,
                });
            }
            Frame::RoutesList { routes }
        }
        TAG_RESOURCE_STATS => {
            let cpu_pct_tenths = r.read_u16()?;
            let mem_used_mib = r.read_u32()?;
            let mem_total_mib = r.read_u32()?;
            Frame::ResourceStats {
                cpu_pct_tenths,
                mem_used_mib,
                mem_total_mib,
            }
        }
        other => return Err(invalid_data(format!("unknown frame tag 0x{other:02x}"))),
    };
    r.finish()?;
    Ok(frame)
}

/// Write a length-prefixed frame to `writer` in a single `write_all` call and flush.
pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    let payload = encode_frame(frame)?;
    let len = u32::try_from(payload.len()).map_err(|_| invalid_data("frame length overflow"))?;
    let mut wire = Vec::with_capacity(4 + payload.len());
    wire.extend_from_slice(&len.to_le_bytes());
    wire.extend_from_slice(&payload);
    writer.write_all(&wire)?;
    writer.flush()
}

/// Read a single length-prefixed frame from `reader`.
/// Returns `Ok(None)` only on clean 0-byte EOF at a frame boundary.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Frame>> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated frame length header",
                ));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(invalid_data(format!(
            "frame length {len} outside 1..={MAX_FRAME_LEN}"
        )));
    }

    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    reader.take(len as u64).read_to_end(&mut payload)?;
    if payload.len() != len {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "truncated frame payload",
        ));
    }
    decode_frame(&payload).map(Some)
}

/// Lexically normalize an absolute POSIX path (`/`-rooted), returning `None` if not absolute.
fn normalize_abs_path(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    Some(parts)
}

fn translate_prefix(path: &str, src_prefix: &str, dst_prefix: &str) -> Option<String> {
    let path_parts = normalize_abs_path(path)?;
    let src_parts = normalize_abs_path(src_prefix)?;
    let dst_parts = normalize_abs_path(dst_prefix)?;

    if path_parts.len() < src_parts.len() || path_parts[..src_parts.len()] != src_parts[..] {
        return None;
    }

    let mut out = String::new();
    for p in dst_parts.iter().chain(&path_parts[src_parts.len()..]) {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

/// Map a RenkuOS host path under `/boot` to the corresponding Linux VirtIO-9P mount path.
/// Returns `None` for relative paths or paths outside `/boot` (including `..` escapes).
#[must_use]
pub fn renku_to_linux_path(renku_path: &str, mount_root: &str) -> Option<String> {
    translate_prefix(renku_path, "/boot", mount_root)
}

/// Map a Linux path under `mount_root` (or the `/boot/home` bind mount when using
/// `DEFAULT_HOST_MOUNT`) back to the corresponding RenkuOS `/boot` path.
#[must_use]
pub fn linux_to_renku_path(linux_path: &str, mount_root: &str) -> Option<String> {
    translate_prefix(linux_path, mount_root, "/boot").or_else(|| {
        if mount_root == DEFAULT_HOST_MOUNT {
            translate_prefix(linux_path, "/boot/home", "/boot/home")
        } else {
            None
        }
    })
}

/// Bind a Unix domain listener privately (`0600`) without a `bind() -> chmod()` permission race
/// or symlink-following unlink: creates an exclusive `0700` staging directory beside `path`,
/// binds inside it, sets `0600`, and atomically renames the socket into place (falling back to
/// direct bind + `0600` only if the staging path would exceed `sockaddr_un.sun_path`).
#[cfg(unix)]
pub fn bind_private_unix_listener(
    path: &std::path::Path,
) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SOCK_SEQ: AtomicU64 = AtomicU64::new(0);
    // Conservative `sun_path` limit (108 bytes on Linux, 104–126 bytes on RenkuOS/BSD).
    const MAX_SUN_PATH_BYTES: usize = 100;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!("refusing to replace non-socket path '{}'", path.display()),
            ));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                ErrorKind::AddrInUse,
                format!("socket '{}' is already in use", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }

    let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = parent.join(format!(".r{:x}-{seq}", std::process::id()));
    let stage_sock = stage_dir.join("s");
    if stage_sock.as_os_str().as_bytes().len() >= MAX_SUN_PATH_BYTES {
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        return Ok(listener);
    }

    let mut db = std::fs::DirBuilder::new();
    db.mode(0o700);
    db.create(&stage_dir)?;

    let res = UnixListener::bind(&stage_sock).and_then(|listener| {
        std::fs::set_permissions(&stage_sock, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&stage_sock, path)?;
        Ok(listener)
    });
    let _ = std::fs::remove_dir_all(&stage_dir);
    res
}

/// Copy `dst.len()` bytes from peer-writable shared memory `src` into `dst` using relaxed atomic
/// loads so Rust never forms an immutable `&[u8]` reference over concurrently mutated memory.
///
/// # Safety
/// `src` must be valid for reads of `dst.len()` bytes for the duration of the call.
pub unsafe fn copy_shared_relaxed(src: *const u8, dst: &mut [u8]) {
    use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

    let len = dst.len();
    let mut i = 0usize;
    while i < len && !(unsafe { src.add(i) } as usize).is_multiple_of(8) {
        dst[i] = unsafe { (*src.add(i).cast::<AtomicU8>()).load(Ordering::Relaxed) };
        i += 1;
    }
    while i + 8 <= len {
        let word = unsafe { (*src.add(i).cast::<AtomicU64>()).load(Ordering::Relaxed) };
        dst[i..i + 8].copy_from_slice(&word.to_ne_bytes());
        i += 8;
    }
    while i < len {
        dst[i] = unsafe { (*src.add(i).cast::<AtomicU8>()).load(Ordering::Relaxed) };
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_all_frame_variants_roundtrip() {
        let samples = vec![
            Frame::Hello {
                version: PROTOCOL_VERSION,
            },
            Frame::HelloAck {
                version: PROTOCOL_VERSION,
                ok: true,
            },
            Frame::HelloAck {
                version: 99,
                ok: false,
            },
            Frame::OpenSession {
                id: 7,
                argv: vec!["/bin/bash".into(), "-lc".into(), "echo hi".into()],
                env: vec![
                    ("TERM".into(), "xterm-256color".into()),
                    ("LANG".into(), "C.UTF-8".into()),
                ],
                cwd: "/mnt/boot/home/projects".into(),
                pty: Some(WinSize {
                    rows: 40,
                    cols: 120,
                }),
            },
            Frame::OpenSession {
                id: 8,
                argv: vec!["ls".into()],
                env: vec![],
                cwd: "/".into(),
                pty: None,
            },
            Frame::SessionOpened {
                id: 7,
                ok: true,
                error: String::new(),
            },
            Frame::SessionOpened {
                id: 8,
                ok: false,
                error: "ENOENT".into(),
            },
            Frame::Stdin {
                id: 7,
                data: vec![0x00, 0x01, 0xFF, b'a'],
            },
            Frame::Stdin {
                id: 7,
                data: vec![],
            },
            Frame::Stdout {
                id: 7,
                data: b"binary\x00output\xff".to_vec(),
            },
            Frame::Stderr {
                id: 7,
                data: b"err line\n".to_vec(),
            },
            Frame::Resize {
                id: 7,
                rows: 50,
                cols: 160,
            },
            Frame::Signal { id: 7, sig: 2 },
            Frame::Exit { id: 7, code: 130 },
            Frame::PortUpdate {
                added: vec![3000, 8080],
                removed: vec![5173],
            },
            Frame::Shutdown,
            Frame::Ping,
            Frame::Pong,
            Frame::VmControl {
                action: VmControlAction::Pause,
            },
            Frame::VmStatus {
                state: VmRunState::Paused,
                active_sessions: 2,
                config: VmConfigSnapshot {
                    memory_mib: 2048,
                    cpus: 4,
                    idle_timeout_secs: 60,
                    enable_net: true,
                    enable_balloon: true,
                    enable_gui: true,
                    enable_share: true,
                    enable_audio: true,
                    enable_webcam: false,
                    enable_gpu_3d: true,
                    enable_docker: true,
                    disk_path: "/boot/home/vmm-cli/kernels/my-linux.qcow2".into(),
                    kernel_path: "/boot/home/vmm-cli/kernels/vmlinux-6.6.14".into(),
                    share_path: "/boot".into(),
                    active_distro: "ubuntu".into(),
                    available_distros: vec!["alpine".into(), "ubuntu".into()],
                },
                ok: true,
                message: "VM paused".into(),
            },
            Frame::VmSetConfig {
                config: VmConfigSnapshot {
                    memory_mib: 4096,
                    cpus: 6,
                    idle_timeout_secs: 0,
                    enable_net: true,
                    enable_balloon: true,
                    enable_gui: true,
                    enable_share: false,
                    enable_audio: false,
                    enable_webcam: true,
                    enable_gpu_3d: false,
                    enable_docker: true,
                    disk_path: "/boot/home/vmm-cli/kernels/my-linux.qcow2".into(),
                    kernel_path: "/boot/home/vmm-cli/kernels/vmlinux-6.6.14".into(),
                    share_path: "/boot".into(),
                    active_distro: "ubuntu".into(),
                    available_distros: vec!["ubuntu".into()],
                },
                restart_if_running: true,
            },
            Frame::SwitchDistro {
                name: "alpine".into(),
                restart_if_running: true,
            },
            Frame::RoutesUpdate {
                routes: vec![
                    RouteEntry {
                        id: "vm".into(),
                        names: vec![],
                        target_ip: [127, 0, 0, 1],
                        ports: vec![80, 3000],
                    },
                    RouteEntry {
                        id: "04af9e58b800".into(),
                        names: vec!["angry_lehmann".into(), "angry-lehmann".into()],
                        target_ip: [172, 17, 0, 2],
                        ports: vec![80, 443],
                    },
                ],
            },
            Frame::ListRoutes,
            Frame::RoutesList {
                routes: vec![ActiveRouteInfo {
                    id: "04af9e58b800".into(),
                    fqdns: vec!["angry_lehmann.rsl.local".into()],
                    host_ip: [127, 17, 0, 2],
                    target_ip: [172, 17, 0, 2],
                    ports: vec![80],
                }],
            },
        ];

        let mut wire = Vec::new();
        for frame in &samples {
            write_frame(&mut wire, frame).unwrap();
        }

        let mut cursor = Cursor::new(wire);
        let mut decoded = Vec::new();
        while let Some(f) = read_frame(&mut cursor).unwrap() {
            decoded.push(f);
        }
        assert_eq!(decoded, samples);
    }

    #[test]
    fn test_tunnel_open_and_managed_hosts_and_route_validation() {
        let hdr = encode_tunnel_open([172, 17, 0, 2], 80);
        assert_eq!(decode_tunnel_open(&hdr).unwrap(), ([172, 17, 0, 2], 80));
        assert!(decode_tunnel_open(&encode_tunnel_open([127, 0, 0, 1], 0)).is_err());
        let mut bad_ver = hdr;
        bad_ver[0] = 99;
        assert!(decode_tunnel_open(&bad_ver).is_err());

        assert!(is_valid_route_name("angry_lehmann.rsl.local"));
        assert!(is_valid_route_name("web.myproj"));
        assert!(!is_valid_route_name("bad name"));
        assert!(!is_valid_route_name("evil\n127.0.0.1 google.com"));
        assert!(!is_valid_route_name("-leading"));
        assert!(!is_valid_route_name("a..b"));

        let base = "127.0.0.1 localhost\n::1 localhost\n";
        let updated = update_managed_hosts(
            base,
            &[
                ([127, 17, 0, 1], vec!["ubuntu.rsl.local".into(), "rsl.local".into()]),
                ([127, 17, 0, 2], vec!["nginx.rsl.local".into(), "bad host".into()]),
            ],
        );
        assert!(updated.contains("127.0.0.1 localhost\n"));
        assert!(updated.contains("127.17.0.1 ubuntu.rsl.local rsl.local\n"));
        assert!(updated.contains("127.17.0.2 nginx.rsl.local\n"));
        assert!(!updated.contains("bad host"));

        // Re-applying replaces the block cleanly without duplication.
        let replaced = update_managed_hosts(&updated, &[([127, 17, 0, 3], vec!["db.rsl.local".into()])]);
        assert!(!replaced.contains("nginx.rsl.local"));
        assert!(replaced.contains("127.17.0.3 db.rsl.local\n"));

        // Clearing removes the entire managed block and restores original lines.
        let cleared = update_managed_hosts(&replaced, &[]);
        assert_eq!(cleared, base);
    }

    #[test]
    fn test_read_frame_rejects_oversized_and_truncated_and_unknown_tag() {
        // Zero-length frame must error
        let mut cur = Cursor::new(0u32.to_le_bytes());
        assert!(read_frame(&mut cur).is_err());

        // Oversized frame (> MAX_FRAME_LEN) must error without allocating huge buffer
        let too_big = (MAX_FRAME_LEN as u32) + 1;
        let mut cur = Cursor::new(too_big.to_le_bytes());
        assert!(read_frame(&mut cur).is_err());

        // Truncated payload mid-frame must error
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&10u32.to_le_bytes());
        truncated.extend_from_slice(&[0x01, 0x02]);
        let mut cur = Cursor::new(truncated);
        assert!(read_frame(&mut cur).is_err());

        // Partial 2-byte length header must error (not return Ok(None))
        let mut cur = Cursor::new([0x01u8, 0x00]);
        assert!(read_frame(&mut cur).is_err());

        // Unknown message tag must error
        assert!(decode_frame(&[0xFE]).is_err());

        // Trailing garbage inside a known frame must error
        assert!(decode_frame(&[TAG_SHUTDOWN, 0x99]).is_err());

        // Invalid boolean byte must error
        assert!(decode_frame(&[TAG_HELLO_ACK, 1, 0, 0, 0, 2]).is_err());

        // Encoding an oversized payload (> MAX_FRAME_LEN) must error
        let giant = Frame::Stdout {
            id: 1,
            data: vec![0u8; MAX_FRAME_LEN],
        };
        assert!(encode_frame(&giant).is_err());
    }

    #[test]
    fn test_renku_linux_path_translation_and_traversal_safety() {
        assert_eq!(
            renku_to_linux_path("/boot", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/mnt/boot")
        );
        assert_eq!(
            renku_to_linux_path("/boot/", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/mnt/boot")
        );
        assert_eq!(
            renku_to_linux_path("/boot/home/projects/vmm", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/mnt/boot/home/projects/vmm")
        );
        assert_eq!(
            renku_to_linux_path("/boot/home/a/../b/./c", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/mnt/boot/home/b/c")
        );
        // Must reject escaping /boot or paths outside /boot
        assert_eq!(
            renku_to_linux_path("/boot/../etc", DEFAULT_HOST_MOUNT),
            None
        );
        assert_eq!(
            renku_to_linux_path("/boot/home/../../etc", DEFAULT_HOST_MOUNT),
            None
        );
        assert_eq!(renku_to_linux_path("/tmp/foo", DEFAULT_HOST_MOUNT), None);
        assert_eq!(
            renku_to_linux_path("relative/path", DEFAULT_HOST_MOUNT),
            None
        );
        assert_eq!(renku_to_linux_path("/boot2/home", DEFAULT_HOST_MOUNT), None);

        // Reverse direction
        assert_eq!(
            linux_to_renku_path("/mnt/boot", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/boot")
        );
        assert_eq!(
            linux_to_renku_path("/mnt/boot/home/file.txt", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/boot/home/file.txt")
        );
        assert_eq!(
            linux_to_renku_path("/mnt/boot/home/../system", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/boot/system")
        );
        assert_eq!(
            linux_to_renku_path("/mnt/boot/../etc", DEFAULT_HOST_MOUNT),
            None
        );
        assert_eq!(
            linux_to_renku_path("/mnt/boot2/home", DEFAULT_HOST_MOUNT),
            None
        );
        assert_eq!(
            linux_to_renku_path("/boot/home/Desktop/doc.pdf", DEFAULT_HOST_MOUNT).as_deref(),
            Some("/boot/home/Desktop/doc.pdf")
        );
        assert_eq!(
            linux_to_renku_path("/boot/home/../../etc/passwd", DEFAULT_HOST_MOUNT),
            None
        );
        assert_eq!(
            linux_to_renku_path("/boot/vmlinuz", DEFAULT_HOST_MOUNT),
            None
        );
        assert_eq!(linux_to_renku_path("/etc/hosts", DEFAULT_HOST_MOUNT), None);
    }

    #[test]
    fn test_open_session_rejects_nul_bytes_and_invalid_env_keys() {
        let bad_argv = Frame::OpenSession {
            id: 1,
            argv: vec!["/bin/sh\0evil".into()],
            env: vec![],
            cwd: "/".into(),
            pty: None,
        };
        let wire = encode_frame(&bad_argv).unwrap();
        assert!(decode_frame(&wire).is_err());

        let bad_env = Frame::OpenSession {
            id: 1,
            argv: vec!["/bin/sh".into()],
            env: vec![("FOO=BAR".into(), "1".into())],
            cwd: "/".into(),
            pty: None,
        };
        let wire2 = encode_frame(&bad_env).unwrap();
        assert!(decode_frame(&wire2).is_err());

        let bad_cwd = Frame::OpenSession {
            id: 1,
            argv: vec!["/bin/sh".into()],
            env: vec![],
            cwd: "/tmp\0/etc".into(),
            pty: None,
        };
        let wire3 = encode_frame(&bad_cwd).unwrap();
        assert!(decode_frame(&wire3).is_err());
    }
}
