// SPDX-License-Identifier: MIT
//! `rsld` background VM manager and Unix-socket session multiplexer.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rsl_proto::{
    Frame, PROTOCOL_VERSION, VmConfigSnapshot, VmControlAction, VmRunState, read_frame, write_frame,
};

use crate::{AgentEndpoint, DaemonConfig, PortForwardSink, RouteSink, RunningVm, VmLauncher};

const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const AGENT_CONNECT_RETRY_DELAY: Duration = Duration::from_millis(25);
const MAX_DAEMON_CLIENTS: usize = 64;
const MIN_FORWARDABLE_PORT: u16 = 1024;

enum AgentStream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl AgentStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
            Self::Unix(s) => Ok(Self::Unix(s.try_clone()?)),
        }
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_read_timeout(dur),
            Self::Unix(s) => s.set_read_timeout(dur),
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_write_timeout(dur),
            Self::Unix(s) => s.set_write_timeout(dur),
        }
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.shutdown(how),
            Self::Unix(s) => s.shutdown(how),
        }
    }
}

impl Read for AgentStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for AgentStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Unix(s) => s.flush(),
        }
    }
}

type ClientWriter = Arc<Mutex<UnixStream>>;
type SessionRouter = Arc<Mutex<HashMap<u32, ClientWriter>>>;

struct ActiveVm {
    vm: Box<dyn RunningVm>,
    agent_writer: Arc<Mutex<AgentStream>>,
    agent_connected: Arc<AtomicBool>,
    reader_join: Option<JoinHandle<()>>,
    paused: bool,
}

struct DaemonInner {
    cfg: DaemonConfig,
    idle_timeout: Mutex<Option<Duration>>,
    launcher: Arc<dyn VmLauncher>,
    vm_state: Mutex<Option<ActiveVm>>,
    router: SessionRouter,
    next_session_id: AtomicU32,
    idle_since: Mutex<Option<Instant>>,
    resource_stats: Mutex<Option<(u16, u32, u32)>>,
    balloon_reclaimed_mib: AtomicU32,
    stop: AtomicBool,
    wake_tx: OwnedFd,
}

impl DaemonInner {
    fn wake(&self) {
        let b = 1u8;
        let _ = unsafe {
            libc::write(
                self.wake_tx.as_raw_fd(),
                (&raw const b).cast::<libc::c_void>(),
                1,
            )
        };
    }

    fn alloc_session_id(&self) -> u32 {
        loop {
            let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn mark_activity(&self) {
        if let Ok(mut idle) = self.idle_since.lock() {
            *idle = None;
        }
        if self.balloon_reclaimed_mib.swap(0, Ordering::AcqRel) > 0 {
            self.launcher.set_balloon_target_mib(0);
        }
    }

    fn check_mark_idle(&self) {
        let empty = self.router.lock().is_ok_and(|r| r.is_empty());
        if empty
            && let Ok(mut idle) = self.idle_since.lock()
            && idle.is_none()
        {
            *idle = Some(Instant::now());
            self.wake();
        }
    }

    /// Ensure the Linux VM is booted and the persistent `rsl-agent` control stream is connected.
    fn ensure_agent_writer(self: &Arc<Self>) -> anyhow::Result<Arc<Mutex<AgentStream>>> {
        let mut guard = self
            .vm_state
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned vm_state lock"))?;

        if let Some(active) = guard.as_mut() {
            if active.vm.is_alive() {
                if active.paused {
                    active.vm.resume()?;
                    active.paused = false;
                }
                if active.agent_connected.load(Ordering::Acquire) {
                    return Ok(Arc::clone(&active.agent_writer));
                }
                // VM is still alive, but the control stream dropped: reconnect cleanly.
                if let Some(j) = active.reader_join.take() {
                    let _ = j.join();
                }
                let endpoint = active.vm.agent_endpoint();
                if let Ok(stream) =
                    connect_and_handshake(&endpoint, &mut *active.vm, self.cfg.boot_timeout)
                {
                    let reader_stream = stream.try_clone()?;
                    let agent_writer = Arc::new(Mutex::new(stream));
                    let connected = Arc::new(AtomicBool::new(true));
                    let daemon_clone = Arc::clone(self);
                    let conn_clone = Arc::clone(&connected);
                    let sink = active.vm.port_sink();
                    let route_sink = active.vm.route_sink();
                    let reader_join = thread::Builder::new()
                        .name("rsld-agent-rx".to_string())
                        .spawn(move || {
                            run_agent_reader(
                                reader_stream,
                                daemon_clone,
                                conn_clone,
                                sink,
                                route_sink,
                            );
                        })?;
                    active.agent_writer = Arc::clone(&agent_writer);
                    active.agent_connected = connected;
                    active.reader_join = Some(reader_join);
                    self.mark_activity();
                    return Ok(agent_writer);
                }
            }
            // Previous VM died or became unreachable; clean it up and re-launch.
            if let Some(mut dead) = guard.take() {
                dead.vm.kill();
                if let Some(j) = dead.reader_join.take() {
                    let _ = j.join();
                }
            }
        }

        let mut vm = self.launcher.launch()?;
        let endpoint = vm.agent_endpoint();
        let stream = match connect_and_handshake(&endpoint, &mut *vm, self.cfg.boot_timeout) {
            Ok(s) => s,
            Err(e) => {
                vm.kill();
                return Err(e);
            }
        };

        let reader_stream = stream.try_clone()?;
        let agent_writer = Arc::new(Mutex::new(stream));
        let agent_connected = Arc::new(AtomicBool::new(true));
        let daemon_clone = Arc::clone(self);
        let conn_clone = Arc::clone(&agent_connected);
        let sink = vm.port_sink();
        let route_sink = vm.route_sink();

        let reader_join = thread::Builder::new()
            .name("rsld-agent-rx".to_string())
            .spawn(move || {
                run_agent_reader(reader_stream, daemon_clone, conn_clone, sink, route_sink);
            })?;

        *guard = Some(ActiveVm {
            vm,
            agent_writer: Arc::clone(&agent_writer),
            agent_connected,
            reader_join: Some(reader_join),
            paused: false,
        });
        self.mark_activity();
        Ok(agent_writer)
    }

    fn current_idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout.lock().ok().and_then(|g| *g)
    }

    fn vm_status_frame(&self, ok: bool, message: impl Into<String>) -> Frame {
        let state = match self.vm_state.lock() {
            Ok(mut guard) => {
                if let Some(active) = guard.as_mut() {
                    if active.vm.is_alive() {
                        if active.paused {
                            VmRunState::Paused
                        } else {
                            VmRunState::Running
                        }
                    } else {
                        if let Some(mut dead) = guard.take() {
                            dead.vm.kill();
                            if let Some(j) = dead.reader_join.take() {
                                let _ = j.join();
                            }
                        }
                        VmRunState::Stopped
                    }
                } else {
                    VmRunState::Stopped
                }
            }
            Err(_) => VmRunState::Stopped,
        };
        let active_sessions = self
            .router
            .lock()
            .map(|r| r.len() as u32)
            .unwrap_or(0);
        let mut config = self.launcher.config_snapshot();
        config.idle_timeout_secs = self
            .current_idle_timeout()
            .map_or(0, |d| d.as_secs());
        let message = message.into();
        let msg_str = if message.is_empty() && state == VmRunState::Running {
            if let Ok(g) = self.resource_stats.lock()
                && let Some((cpu_tenths, used_mib, total_mib)) = *g
            {
                let reclaimed = self.balloon_reclaimed_mib.load(Ordering::Acquire);
                if reclaimed > 0 {
                    format!(
                        "CPU {}.{}% · RAM {} / {} MiB (reclaimed {} MiB)",
                        cpu_tenths / 10,
                        cpu_tenths % 10,
                        used_mib,
                        total_mib,
                        reclaimed
                    )
                } else {
                    format!(
                        "CPU {}.{}% · RAM {} / {} MiB",
                        cpu_tenths / 10,
                        cpu_tenths % 10,
                        used_mib,
                        total_mib
                    )
                }
            } else {
                String::new()
            }
        } else {
            message
        };
        Frame::VmStatus {
            state,
            active_sessions,
            config,
            ok,
            message: msg_str,
        }
    }

    fn pause_vm(&self) -> anyhow::Result<()> {
        let mut guard = self
            .vm_state
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned vm_state lock"))?;
        let Some(active) = guard.as_mut() else {
            anyhow::bail!("VM is not running");
        };
        if !active.vm.is_alive() {
            anyhow::bail!("VM is not running");
        }
        if !active.paused {
            active.vm.pause()?;
            active.paused = true;
        }
        Ok(())
    }

    fn resume_vm(&self) -> anyhow::Result<()> {
        let mut guard = self
            .vm_state
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned vm_state lock"))?;
        let Some(active) = guard.as_mut() else {
            anyhow::bail!("VM is not running");
        };
        if !active.vm.is_alive() {
            anyhow::bail!("VM is not running");
        }
        if active.paused {
            active.vm.resume()?;
            active.paused = false;
            self.mark_activity();
        }
        Ok(())
    }

    fn handle_vm_control(self: &Arc<Self>, action: VmControlAction) -> Frame {
        match action {
            VmControlAction::Status => self.vm_status_frame(true, ""),
            VmControlAction::Start => match self.ensure_agent_writer() {
                Ok(_) => self.vm_status_frame(true, "VM started"),
                Err(e) => self.vm_status_frame(false, format!("Failed to start VM: {e}")),
            },
            VmControlAction::Stop => {
                self.shutdown_vm();
                self.vm_status_frame(true, "VM stopped")
            }
            VmControlAction::Pause => match self.pause_vm() {
                Ok(()) => self.vm_status_frame(true, "VM paused"),
                Err(e) => self.vm_status_frame(false, e.to_string()),
            },
            VmControlAction::Resume => match self.resume_vm() {
                Ok(()) => self.vm_status_frame(true, "VM resumed"),
                Err(e) => self.vm_status_frame(false, e.to_string()),
            },
            VmControlAction::Restart => {
                self.shutdown_vm();
                match self.ensure_agent_writer() {
                    Ok(_) => self.vm_status_frame(true, "VM restarted"),
                    Err(e) => self.vm_status_frame(false, format!("Failed to restart VM: {e}")),
                }
            }
        }
    }

    fn handle_vm_set_config(
        self: &Arc<Self>,
        cfg: &VmConfigSnapshot,
        restart_if_running: bool,
    ) -> Frame {
        if let Err(e) = self.launcher.update_config(cfg) {
            return self.vm_status_frame(false, e.to_string());
        }
        if let Ok(mut it) = self.idle_timeout.lock() {
            *it = if cfg.idle_timeout_secs == 0 {
                None
            } else {
                Some(Duration::from_secs(cfg.idle_timeout_secs))
            };
        }
        self.wake();

        let was_running = self
            .vm_state
            .lock()
            .is_ok_and(|mut g| g.as_mut().is_some_and(|a| a.vm.is_alive()));
        if restart_if_running && was_running {
            self.shutdown_vm();
            match self.ensure_agent_writer() {
                Ok(_) => self.vm_status_frame(true, "Configuration applied and VM restarted"),
                Err(e) => self.vm_status_frame(
                    false,
                    format!("Configuration saved, but VM restart failed: {e}"),
                ),
            }
        } else {
            self.vm_status_frame(
                true,
                if was_running {
                    "Configuration saved (will apply on next VM restart)"
                } else {
                    "Configuration saved"
                },
            )
        }
    }

    fn handle_switch_distro(self: &Arc<Self>, name: &str, restart_if_running: bool) -> Frame {
        let current = self.launcher.config_snapshot();
        if current.active_distro == name {
            return self.vm_status_frame(true, format!("Already using distro '{name}'"));
        }
        // Validate the target distro exists before tearing down any running VM.
        if let Err(e) = self.launcher.validate_distro(name) {
            return self.vm_status_frame(false, e.to_string());
        }
        let was_running = self
            .vm_state
            .lock()
            .is_ok_and(|mut g| g.as_mut().is_some_and(|a| a.vm.is_alive()));
        if was_running {
            self.shutdown_vm();
        }
        let new_idle = match self.launcher.switch_distro(name) {
            Ok(idle) => idle,
            Err(e) => return self.vm_status_frame(false, e.to_string()),
        };
        if let Ok(mut it) = self.idle_timeout.lock() {
            *it = if new_idle == 0 {
                None
            } else {
                Some(Duration::from_secs(new_idle))
            };
        }
        self.wake();
        if was_running && restart_if_running {
            match self.ensure_agent_writer() {
                Ok(_) => self.vm_status_frame(true, format!("Switched to '{name}' and started VM")),
                Err(e) => self.vm_status_frame(
                    false,
                    format!("Switched to '{name}' but VM start failed: {e}"),
                ),
            }
        } else {
            self.vm_status_frame(true, format!("Switched active distro to '{name}'"))
        }
    }

    fn shutdown_vm(&self) {
        if let Ok(mut rs) = self.resource_stats.lock() {
            *rs = None;
        }
        self.balloon_reclaimed_mib.store(0, Ordering::Release);
        // Hold `vm_state` across the entire teardown so a concurrent `ensure_agent_writer()`
        // cannot launch a new `vmm-cli` before the old one exits and releases `host_agent_port`.
        if let Ok(mut guard) = self.vm_state.lock()
            && let Some(mut active) = guard.take()
        {
            if active.paused {
                let _ = active.vm.resume();
                active.paused = false;
            }
            if let Ok(mut w) = active.agent_writer.lock() {
                let _ = write_frame(&mut *w, &Frame::Shutdown);
                let _ = w.shutdown(Shutdown::Both);
            }
            active.vm.wait_exit(SHUTDOWN_GRACE);
            if active.vm.is_alive() {
                active.vm.kill();
            }
            if let Some(j) = active.reader_join.take() {
                let _ = j.join();
            }
        }
        // Fail any lingering routed sessions cleanly.
        if let Ok(mut map) = self.router.lock() {
            for (_, client) in map.drain() {
                if let Ok(mut cw) = client.lock() {
                    let _ = write_frame(&mut *cw, &Frame::Exit { id: 1, code: 1 });
                }
            }
        }
        if let Ok(mut idle) = self.idle_since.lock() {
            *idle = None;
        }
    }

    fn maybe_idle_shutdown(&self) {
        let Some(timeout) = self.current_idle_timeout() else {
            return;
        };
        let is_paused = self
            .vm_state
            .lock()
            .is_ok_and(|g| g.as_ref().is_some_and(|a| a.paused));
        if is_paused {
            return;
        }
        let expired = {
            let empty = self.router.lock().is_ok_and(|r| r.is_empty());
            if !empty {
                false
            } else if let Ok(idle) = self.idle_since.lock() {
                idle.is_some_and(|t| t.elapsed() >= timeout)
            } else {
                false
            }
        };
        if expired {
            self.shutdown_vm();
        }
    }

    fn next_poll_timeout_ms(&self) -> libc::c_int {
        let Some(timeout) = self.current_idle_timeout() else {
            return -1;
        };
        let vm_active_unpaused = self
            .vm_state
            .lock()
            .is_ok_and(|g| g.as_ref().is_some_and(|a| !a.paused));
        if !vm_active_unpaused {
            return -1;
        }
        let empty = self.router.lock().is_ok_and(|r| r.is_empty());
        if !empty {
            return -1;
        }
        if let Ok(idle) = self.idle_since.lock()
            && let Some(since) = *idle
        {
            let rem = timeout.saturating_sub(since.elapsed());
            return rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        }
        -1
    }
}

fn connect_endpoint(endpoint: &AgentEndpoint) -> io::Result<AgentStream> {
    match endpoint {
        AgentEndpoint::Tcp(addr) => {
            let stream = TcpStream::connect_timeout(addr, Duration::from_millis(250))?;
            let _ = stream.set_nodelay(true);
            Ok(AgentStream::Tcp(stream))
        }
        AgentEndpoint::VsockUnix {
            socket_path,
            guest_port,
        } => {
            let mut stream = UnixStream::connect(socket_path)?;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
            writeln!(stream, "CONNECT {guest_port}")?;
            stream.flush()?;

            // Read "OK <local_port>\n" byte-by-byte so zero framed bytes are over-read.
            let mut line = Vec::with_capacity(32);
            let mut b = [0u8; 1];
            loop {
                stream.read_exact(&mut b)?;
                if b[0] == b'\n' {
                    break;
                }
                line.push(b[0]);
                if line.len() > 64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vsock bridge handshake line too long",
                    ));
                }
            }
            if !line.starts_with(b"OK ") {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "vsock bridge did not reply OK",
                ));
            }
            Ok(AgentStream::Unix(stream))
        }
    }
}

fn connect_and_handshake(
    endpoint: &AgentEndpoint,
    vm: &mut dyn RunningVm,
    timeout: Duration,
) -> anyhow::Result<AgentStream> {
    let deadline = Instant::now() + timeout;
    let mut last_err: Option<io::Error> = None;

    while Instant::now() < deadline {
        if !vm.is_alive() {
            anyhow::bail!("VM exited before rsl-agent became ready");
        }
        match connect_endpoint(endpoint) {
            Ok(mut stream) => {
                // Keep handshake timeout short (300ms) while guest kernel boots `rsl-agent`.
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
                if write_frame(
                    &mut stream,
                    &Frame::Hello {
                        version: PROTOCOL_VERSION,
                    },
                )
                .is_ok()
                    && let Ok(Some(Frame::HelloAck { ok: true, .. })) = read_frame(&mut stream)
                {
                    let _ = stream.set_read_timeout(None);
                    let _ = stream.set_write_timeout(None);
                    return Ok(stream);
                }
            }
            Err(e) => last_err = Some(e),
        }
        thread::sleep(AGENT_CONNECT_RETRY_DELAY);
    }

    anyhow::bail!(
        "Timed out waiting for rsl-agent at {endpoint:?} after {:?} (last err: {last_err:?})",
        timeout
    )
}

fn run_agent_reader(
    mut reader: AgentStream,
    daemon: Arc<DaemonInner>,
    agent_connected: Arc<AtomicBool>,
    port_sink: Option<Arc<dyn PortForwardSink>>,
    route_sink: Option<Arc<dyn RouteSink>>,
) {
    while let Ok(Some(frame)) = read_frame(&mut reader) {
        let (sid, rewritten, is_exit) = match frame {
            Frame::SessionOpened { id, ok, error } => {
                (id, Frame::SessionOpened { id: 1, ok, error }, !ok)
            }
            Frame::Stdout { id, data } => (id, Frame::Stdout { id: 1, data }, false),
            Frame::Stderr { id, data } => (id, Frame::Stderr { id: 1, data }, false),
            Frame::Exit { id, code } => (id, Frame::Exit { id: 1, code }, true),
            Frame::PortUpdate { added, removed } => {
                if let Some(sink) = port_sink.as_ref() {
                    let reserved = daemon.launcher.reserved_ports();
                    let safe_added: Vec<u16> = added
                        .into_iter()
                        .filter(|p| *p >= MIN_FORWARDABLE_PORT && !reserved.contains(p))
                        .collect();
                    let safe_removed: Vec<u16> = removed
                        .into_iter()
                        .filter(|p| *p >= MIN_FORWARDABLE_PORT && !reserved.contains(p))
                        .collect();
                    if !safe_added.is_empty() || !safe_removed.is_empty() {
                        sink.update_ports(&safe_added, &safe_removed);
                    }
                }
                continue;
            }
            Frame::RoutesUpdate { routes } => {
                if let Some(rsink) = route_sink.as_ref() {
                    let distro = daemon.launcher.config_snapshot().active_distro;
                    rsink.update_routes(&distro, &routes);
                }
                continue;
            }
            Frame::ResourceStats {
                cpu_pct_tenths,
                mem_used_mib,
                mem_total_mib,
            } => {
                if let Ok(mut rs) = daemon.resource_stats.lock() {
                    *rs = Some((cpu_pct_tenths, mem_used_mib, mem_total_mib));
                }
                // Automatic idle memory reclamation: when the VM has 0 active sessions for >= 20s
                // and VirtIO-Balloon is enabled, reclaim unused page cache (keeping >= 256 MiB headroom).
                let is_idle_long = daemon.router.lock().is_ok_and(|r| r.is_empty())
                    && daemon
                        .idle_since
                        .lock()
                        .is_ok_and(|i| i.is_some_and(|t| t.elapsed() >= Duration::from_secs(20)));
                if is_idle_long && daemon.launcher.config_snapshot().enable_balloon {
                    let reclaim = mem_total_mib
                        .saturating_sub(mem_used_mib)
                        .saturating_sub(256)
                        .min(mem_total_mib / 2);
                    if reclaim >= 64
                        && daemon.balloon_reclaimed_mib.load(Ordering::Acquire) != reclaim
                    {
                        daemon.launcher.set_balloon_target_mib(reclaim);
                        daemon
                            .balloon_reclaimed_mib
                            .store(reclaim, Ordering::Release);
                    }
                }
                continue;
            }
            Frame::Pong => continue,
            _ => continue,
        };

        let client_opt = if is_exit {
            daemon.router.lock().ok().and_then(|mut r| r.remove(&sid))
        } else {
            daemon.router.lock().ok().and_then(|r| r.get(&sid).cloned())
        };

        if let Some(client) = client_opt
            && let Ok(mut cw) = client.lock()
        {
            let _ = write_frame(&mut *cw, &rewritten);
        }

        if is_exit {
            daemon.check_mark_idle();
        }
    }

    agent_connected.store(false, Ordering::Release);
    if let Some(rsink) = route_sink.as_ref() {
        rsink.clear_routes();
    }

    // Agent disconnected: notify any still-attached clients with exit code 1.
    if let Ok(mut map) = daemon.router.lock() {
        for (_, client) in map.drain() {
            if let Ok(mut cw) = client.lock() {
                let _ = write_frame(&mut *cw, &Frame::Exit { id: 1, code: 1 });
            }
        }
    }
}

fn handle_client(mut reader: UnixStream, daemon: Arc<DaemonInner>) {
    let Ok(writer_clone) = reader.try_clone() else {
        return;
    };
    let client_writer: ClientWriter = Arc::new(Mutex::new(writer_clone));

    // Handshake with `rsl` client
    match read_frame(&mut reader) {
        Ok(Some(Frame::Hello { version })) if version == PROTOCOL_VERSION => {
            if let Ok(mut w) = client_writer.lock() {
                let _ = write_frame(
                    &mut *w,
                    &Frame::HelloAck {
                        version: PROTOCOL_VERSION,
                        ok: true,
                    },
                );
            }
        }
        _ => return,
    }

    let mut owned_sid: Option<u32> = None;
    let mut agent_writer_opt: Option<Arc<Mutex<AgentStream>>> = None;

    while let Ok(Some(frame)) = read_frame(&mut reader) {
        match frame {
            Frame::Ping => {
                if let Ok(mut w) = client_writer.lock() {
                    let _ = write_frame(&mut *w, &Frame::Pong);
                }
            }
            Frame::Shutdown => {
                daemon.shutdown_vm();
                if let Ok(mut w) = client_writer.lock() {
                    let _ = write_frame(&mut *w, &Frame::Pong);
                }
                break;
            }
            Frame::VmControl { action } => {
                let resp = daemon.handle_vm_control(action);
                if let Ok(mut w) = client_writer.lock() {
                    let _ = write_frame(&mut *w, &resp);
                }
            }
            Frame::ListRoutes => {
                let routes = daemon
                    .vm_state
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|a| a.vm.route_sink()))
                    .map(|rs| rs.snapshot_routes())
                    .unwrap_or_default();
                if let Ok(mut w) = client_writer.lock() {
                    let _ = write_frame(&mut *w, &Frame::RoutesList { routes });
                }
            }
            Frame::VmSetConfig {
                config,
                restart_if_running,
            } => {
                let resp = daemon.handle_vm_set_config(&config, restart_if_running);
                if let Ok(mut w) = client_writer.lock() {
                    let _ = write_frame(&mut *w, &resp);
                }
            }
            Frame::SwitchDistro {
                name,
                restart_if_running,
            } => {
                let resp = daemon.handle_switch_distro(&name, restart_if_running);
                if let Ok(mut w) = client_writer.lock() {
                    let _ = write_frame(&mut *w, &resp);
                }
            }
            Frame::OpenSession {
                argv,
                env,
                cwd,
                pty,
                ..
            } => {
                if owned_sid.is_some() {
                    if let Ok(mut w) = client_writer.lock() {
                        let _ = write_frame(
                            &mut *w,
                            &Frame::SessionOpened {
                                id: 1,
                                ok: false,
                                error: "session already open on this client connection".to_string(),
                            },
                        );
                    }
                    continue;
                }
                daemon.mark_activity();
                match daemon.ensure_agent_writer() {
                    Ok(aw) => {
                        let sid = daemon.alloc_session_id();
                        if let Ok(mut router) = daemon.router.lock() {
                            router.insert(sid, Arc::clone(&client_writer));
                        }
                        owned_sid = Some(sid);
                        agent_writer_opt = Some(Arc::clone(&aw));
                        let fwd = Frame::OpenSession {
                            id: sid,
                            argv,
                            env,
                            cwd,
                            pty,
                        };
                        let send_res = aw
                            .lock()
                            .map_err(|_| io::Error::other("poisoned agent lock"))
                            .and_then(|mut w| write_frame(&mut *w, &fwd));
                        if let Err(e) = send_res {
                            if let Ok(mut router) = daemon.router.lock() {
                                router.remove(&sid);
                            }
                            if let Ok(mut w) = client_writer.lock() {
                                let _ = write_frame(
                                    &mut *w,
                                    &Frame::SessionOpened {
                                        id: 1,
                                        ok: false,
                                        error: e.to_string(),
                                    },
                                );
                            }
                            break;
                        }
                    }
                    Err(e) => {
                        if let Ok(mut w) = client_writer.lock() {
                            let _ = write_frame(
                                &mut *w,
                                &Frame::SessionOpened {
                                    id: 1,
                                    ok: false,
                                    error: e.to_string(),
                                },
                            );
                        }
                        break;
                    }
                }
            }
            Frame::Stdin { data, .. } => {
                if let (Some(sid), Some(aw)) = (owned_sid, agent_writer_opt.as_ref())
                    && let Ok(mut w) = aw.lock()
                {
                    let _ = write_frame(&mut *w, &Frame::Stdin { id: sid, data });
                }
            }
            Frame::Resize { rows, cols, .. } => {
                if let (Some(sid), Some(aw)) = (owned_sid, agent_writer_opt.as_ref())
                    && let Ok(mut w) = aw.lock()
                {
                    let _ = write_frame(&mut *w, &Frame::Resize { id: sid, rows, cols });
                }
            }
            Frame::Signal { sig, .. } => {
                if let (Some(sid), Some(aw)) = (owned_sid, agent_writer_opt.as_ref())
                    && let Ok(mut w) = aw.lock()
                {
                    let _ = write_frame(&mut *w, &Frame::Signal { id: sid, sig });
                }
            }
            _ => {}
        }
    }

    // If the client dropped while its session was still active, clean up and signal the child.
    if let Some(sid) = owned_sid {
        let was_active = daemon
            .router
            .lock()
            .ok()
            .and_then(|mut r| r.remove(&sid))
            .is_some();
        if was_active {
            if let Some(aw) = agent_writer_opt.as_ref()
                && let Ok(mut w) = aw.lock()
            {
                let _ = write_frame(
                    &mut *w,
                    &Frame::Signal {
                        id: sid,
                        sig: libc::SIGHUP,
                    },
                );
            }
            daemon.check_mark_idle();
        }
    }
}

fn set_nonblocking_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Running `rsld` background daemon instance.
pub struct RslDaemon {
    inner: Arc<DaemonInner>,
    socket_path: PathBuf,
    accept_join: Option<JoinHandle<()>>,
}

impl RslDaemon {
    pub fn start(cfg: DaemonConfig, launcher: Arc<dyn VmLauncher>) -> anyhow::Result<Self> {
        let listener = rsl_proto::bind_private_unix_listener(&cfg.socket_path).map_err(|e| {
            if e.kind() == io::ErrorKind::AddrInUse {
                anyhow::anyhow!(
                    "Another rsld daemon is already listening on '{}'",
                    cfg.socket_path.display()
                )
            } else {
                e.into()
            }
        })?;
        listener.set_nonblocking(true)?;

        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let wake_rx = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wake_tx = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_nonblocking_cloexec(wake_rx.as_raw_fd())?;
        set_nonblocking_cloexec(wake_tx.as_raw_fd())?;

        let socket_path = cfg.socket_path.clone();
        let initial_idle = cfg.idle_timeout;
        let inner = Arc::new(DaemonInner {
            cfg,
            idle_timeout: Mutex::new(initial_idle),
            launcher,
            vm_state: Mutex::new(None),
            router: Arc::new(Mutex::new(HashMap::new())),
            next_session_id: AtomicU32::new(1),
            idle_since: Mutex::new(None),
            resource_stats: Mutex::new(None),
            balloon_reclaimed_mib: AtomicU32::new(0),
            stop: AtomicBool::new(false),
            wake_tx,
        });

        let inner_loop = Arc::clone(&inner);
        let accept_join = thread::Builder::new()
            .name("rsld-accept".to_string())
            .spawn(move || {
                run_accept_loop(listener, wake_rx, inner_loop);
            })?;

        // Launch persistent GUI renderer & Deskbar tray (if --gui enabled) now that socket is bound.
        if let Err(e) = inner.launcher.start_persistent_gui(&socket_path) {
            eprintln!("rsld warning: persistent GUI launch failed: {e}");
        }

        Ok(Self {
            inner,
            socket_path,
            accept_join: Some(accept_join),
        })
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.inner.stop.store(true, Ordering::Release);
        self.inner.wake();
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        self.inner.shutdown_vm();
        self.inner.launcher.stop_persistent_gui();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for RslDaemon {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn drain_pipe(fd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

struct ClientSlotGuard(Arc<AtomicUsize>);

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn run_accept_loop(listener: UnixListener, wake_rx: OwnedFd, daemon: Arc<DaemonInner>) {
    let active_clients = Arc::new(AtomicUsize::new(0));
    let mut pfds = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_rx.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    while !daemon.stop.load(Ordering::Acquire) {
        daemon.maybe_idle_shutdown();
        let timeout_ms = daemon.next_poll_timeout_ms();

        pfds[0].revents = 0;
        pfds[1].revents = 0;
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pfds[1].revents & libc::POLLIN) != 0 {
            drain_pipe(wake_rx.as_raw_fd());
        }
        if daemon.stop.load(Ordering::Acquire) {
            break;
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        #[allow(deprecated)]
                        if active_clients
                            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                                (n < MAX_DAEMON_CLIENTS).then_some(n + 1)
                            })
                            .is_err()
                        {
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let d = Arc::clone(&daemon);
                        let guard = ClientSlotGuard(Arc::clone(&active_clients));
                        if thread::Builder::new()
                            .name("rsld-client".to_string())
                            .spawn(move || {
                                let _guard = guard;
                                handle_client(stream, d);
                            })
                            .is_err()
                        {
                            // `guard` drops here and releases the slot.
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
    }
}
