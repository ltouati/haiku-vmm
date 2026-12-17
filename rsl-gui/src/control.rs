// SPDX-License-Identifier: MIT
//! Pure-Rust VM control & configuration client for `rsl-gui` talking to `rsld` over its
//! Unix domain socket using `rsl-proto`.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rsl_proto::{
    ActiveRouteInfo, Frame, PROTOCOL_VERSION, VmConfigSnapshot, VmControlAction, VmRunState,
    read_frame, write_frame,
};

/// Live status snapshot pushed to the Deskbar tray replicant and the Configuration Popup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmStatusSnapshot {
    pub state: VmRunState,
    pub config: VmConfigSnapshot,
    pub busy_message: Option<String>,
    pub notice_message: Option<String>,
    pub routes: Vec<ActiveRouteInfo>,
}

impl Default for VmStatusSnapshot {
    fn default() -> Self {
        Self {
            state: VmRunState::Stopped,
            config: VmConfigSnapshot::default(),
            busy_message: None,
            notice_message: None,
            routes: Vec::new(),
        }
    }
}

/// Format active routes as newline-separated `display_label\turl` rows for the Deskbar
/// Routes tab. Clicking any row opens `url` in RenkuOS's default web browser.
#[must_use]
pub fn format_routes_spec(routes: &[ActiveRouteInfo]) -> String {
    let mut lines = Vec::new();
    for r in routes {
        // Prefer an RFC-valid hostname without underscores (e.g. `angry-lehmann.rsl.local`)
        // so strict TLS hostname verification in WebPositive/WebKit matches cleanly.
        let primary_host = match r
            .fqdns
            .iter()
            .find(|h| !h.is_empty() && !h.contains('_'))
            .or_else(|| r.fqdns.first())
        {
            Some(h) if !h.is_empty() => h.as_str(),
            _ => continue,
        };
        let ip = format!(
            "{}.{}.{}.{}",
            r.host_ip[0], r.host_ip[1], r.host_ip[2], r.host_ip[3]
        );
        let tag = if r.id == "vm" { "VM" } else { "Container" };
        if r.ports.is_empty() {
            continue;
        }
        // Show HTTPS first when port 443 is active, then HTTP (80), then any other ports.
        let mut ordered_ports = r.ports.clone();
        ordered_ports.sort_by_key(|&p| match p {
            443 => (0u8, p),
            80 => (1u8, p),
            _ => (2u8, p),
        });
        ordered_ports.dedup();
        for port in ordered_ports {
            let url = match port {
                443 => format!("https://{primary_host}"),
                80 => format!("http://{primary_host}"),
                p => format!("http://{primary_host}:{p}"),
            };
            let label = format!("{url}   [{tag} · {ip}]");
            lines.push(format!("{label}\t{url}"));
        }
    }
    lines.join("\n")
}

/// Sink implemented by the platform backend (`RenkuBackend` or mock in tests) to receive
/// VM status updates for the Deskbar tray and Config Popup.
pub trait VmStatusSink: Send + Sync + 'static {
    fn on_vm_status_updated(&self, status: &VmStatusSnapshot);
}

/// Blocking client speaking `rsl-proto` VM control frames to `rsld`.
#[derive(Clone, Debug)]
pub struct VmController {
    daemon_sock: PathBuf,
}

impl VmController {
    #[must_use]
    pub fn new(daemon_sock: PathBuf) -> Self {
        Self { daemon_sock }
    }

    #[must_use]
    pub fn daemon_sock(&self) -> &Path {
        &self.daemon_sock
    }

    pub fn fetch_status(&self) -> Result<VmStatusSnapshot, String> {
        self.request(
            &Frame::VmControl {
                action: VmControlAction::Status,
            },
            Duration::from_secs(3),
        )
    }

    pub fn fetch_routes(&self) -> Result<Vec<ActiveRouteInfo>, String> {
        let mut stream = UnixStream::connect(&self.daemon_sock)
            .map_err(|e| format!("cannot connect to rsld ({}): {e}", self.daemon_sock.display()))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        write_frame(
            &mut stream,
            &Frame::Hello {
                version: PROTOCOL_VERSION,
            },
        )
        .map_err(|e| format!("rsld handshake write failed: {e}"))?;

        match read_frame(&mut stream).map_err(|e| format!("rsld handshake read failed: {e}"))? {
            Some(Frame::HelloAck { ok: true, .. }) => {}
            other => return Err(format!("unexpected rsld handshake reply: {other:?}")),
        }

        write_frame(&mut stream, &Frame::ListRoutes)
            .map_err(|e| format!("rsld ListRoutes write failed: {e}"))?;

        match read_frame(&mut stream).map_err(|e| format!("rsld RoutesList read failed: {e}"))? {
            Some(Frame::RoutesList { routes }) => Ok(routes),
            other => Err(format!("unexpected rsld routes reply: {other:?}")),
        }
    }

    pub fn control(&self, action: VmControlAction) -> Result<VmStatusSnapshot, String> {
        let timeout = match action {
            VmControlAction::Start | VmControlAction::Restart => Duration::from_secs(90),
            VmControlAction::Stop => Duration::from_secs(30),
            VmControlAction::Status | VmControlAction::Pause | VmControlAction::Resume => {
                Duration::from_secs(5)
            }
        };
        self.request(&Frame::VmControl { action }, timeout)
    }

    pub fn set_config(
        &self,
        config: VmConfigSnapshot,
        restart_if_running: bool,
    ) -> Result<VmStatusSnapshot, String> {
        let timeout = if restart_if_running {
            Duration::from_secs(90)
        } else {
            Duration::from_secs(5)
        };
        self.request(
            &Frame::VmSetConfig {
                config,
                restart_if_running,
            },
            timeout,
        )
    }

    pub fn switch_distro(
        &self,
        name: &str,
        restart_if_running: bool,
    ) -> Result<VmStatusSnapshot, String> {
        self.request(
            &Frame::SwitchDistro {
                name: name.to_owned(),
                restart_if_running,
            },
            Duration::from_secs(90),
        )
    }

    fn request(&self, req: &Frame, timeout: Duration) -> Result<VmStatusSnapshot, String> {
        let mut stream = UnixStream::connect(&self.daemon_sock)
            .map_err(|e| format!("cannot connect to rsld ({}): {e}", self.daemon_sock.display()))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        write_frame(
            &mut stream,
            &Frame::Hello {
                version: PROTOCOL_VERSION,
            },
        )
        .map_err(|e| format!("rsld handshake write failed: {e}"))?;

        match read_frame(&mut stream).map_err(|e| format!("rsld handshake read failed: {e}"))? {
            Some(Frame::HelloAck { ok: true, .. }) => {}
            Some(Frame::HelloAck { ok: false, version }) => {
                return Err(format!("rsld rejected protocol version {version}"));
            }
            other => return Err(format!("unexpected rsld handshake reply: {other:?}")),
        }

        write_frame(&mut stream, req).map_err(|e| format!("rsld request write failed: {e}"))?;

        match read_frame(&mut stream).map_err(|e| format!("rsld reply read failed: {e}"))? {
            Some(Frame::VmStatus {
                state,
                active_sessions: _,
                config,
                ok,
                message,
            }) => {
                if !ok && !message.is_empty() {
                    return Err(message);
                }
                Ok(VmStatusSnapshot {
                    state,
                    config,
                    busy_message: None,
                    notice_message: if message.is_empty() {
                        None
                    } else {
                        Some(message)
                    },
                    routes: Vec::new(),
                })
            }
            other => Err(format!("unexpected rsld reply: {other:?}")),
        }
    }
}

#[derive(Debug)]
enum ControlCmd {
    Action(VmControlAction),
    SetConfig {
        config: VmConfigSnapshot,
        restart_if_running: bool,
    },
    SwitchDistro(String),
    RefreshNow,
    Stop,
}

/// Asynchronous VM control service owned by `rsl-gui`:
/// - Never blocks the RenkuOS UI looper while starting/restarting/stopping the VM.
/// - Polls `rsld` every 2 seconds so CLI commands (`rsl --pause`, `rsl --shutdown`) are
///   reflected live in the Deskbar status badge and Configuration Popup.
pub struct VmControlService {
    controller: VmController,
    latest: Arc<Mutex<VmStatusSnapshot>>,
    cmd_tx: Mutex<Option<mpsc::Sender<ControlCmd>>>,
    stop_flag: Arc<AtomicBool>,
    poll_wake: Arc<(Mutex<bool>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
    poller: Mutex<Option<JoinHandle<()>>>,
}

impl VmControlService {
    pub fn start(daemon_sock: PathBuf, sink: Arc<dyn VmStatusSink>) -> Arc<Self> {
        let controller = VmController::new(daemon_sock);
        let latest = Arc::new(Mutex::new(VmStatusSnapshot::default()));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let poll_wake = Arc::new((Mutex::new(false), Condvar::new()));
        let (cmd_tx, cmd_rx) = mpsc::channel::<ControlCmd>();

        // Worker thread handles user-initiated actions sequentially without blocking UI.
        let w_ctrl = controller.clone();
        let w_latest = Arc::clone(&latest);
        let w_sink = Arc::clone(&sink);
        let w_wake = Arc::clone(&poll_wake);
        let worker = thread::Builder::new()
            .name("rsl-gui-vmctl".into())
            .spawn(move || {
                Self::worker_loop(w_ctrl, w_latest, w_sink, w_wake, cmd_rx);
            })
            .ok();

        // Poller thread keeps tray badge & popup synchronized every 2s.
        let p_ctrl = controller.clone();
        let p_latest = Arc::clone(&latest);
        let p_sink = Arc::clone(&sink);
        let p_stop = Arc::clone(&stop_flag);
        let p_wake = Arc::clone(&poll_wake);
        let poller = thread::Builder::new()
            .name("rsl-gui-vmpoll".into())
            .spawn(move || {
                Self::poll_loop(p_ctrl, p_latest, p_sink, p_stop, p_wake);
            })
            .ok();

        Arc::new(Self {
            controller,
            latest,
            cmd_tx: Mutex::new(Some(cmd_tx)),
            stop_flag,
            poll_wake,
            worker: Mutex::new(worker),
            poller: Mutex::new(poller),
        })
    }

    /// Return the most recently observed status snapshot (non-blocking).
    #[must_use]
    pub fn latest_status(&self) -> VmStatusSnapshot {
        self.latest.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn request_refresh(&self) {
        if let Ok(g) = self.cmd_tx.lock()
            && let Some(tx) = g.as_ref()
        {
            let _ = tx.send(ControlCmd::RefreshNow);
        }
    }

    pub fn dispatch_action(&self, action: VmControlAction) {
        if let Ok(g) = self.cmd_tx.lock()
            && let Some(tx) = g.as_ref()
        {
            let _ = tx.send(ControlCmd::Action(action));
        }
    }

    pub fn dispatch_set_config(&self, config: VmConfigSnapshot, restart_if_running: bool) {
        if let Ok(g) = self.cmd_tx.lock()
            && let Some(tx) = g.as_ref()
        {
            let _ = tx.send(ControlCmd::SetConfig {
                config,
                restart_if_running,
            });
        }
    }

    pub fn dispatch_switch_distro(&self, name: String) {
        if let Ok(g) = self.cmd_tx.lock()
            && let Some(tx) = g.as_ref()
        {
            let _ = tx.send(ControlCmd::SwitchDistro(name));
        }
    }

    #[must_use]
    pub fn controller(&self) -> &VmController {
        &self.controller
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        {
            let (lock, cv) = &*self.poll_wake;
            if let Ok(mut woken) = lock.lock() {
                *woken = true;
                cv.notify_all();
            }
        }
        if let Ok(mut g) = self.cmd_tx.lock()
            && let Some(tx) = g.take()
        {
            let _ = tx.send(ControlCmd::Stop);
        }
        if let Ok(mut h) = self.worker.lock()
            && let Some(handle) = h.take()
        {
            let _ = handle.join();
        }
        if let Ok(mut h) = self.poller.lock()
            && let Some(handle) = h.take()
        {
            let _ = handle.join();
        }
    }

    fn worker_loop(
        ctrl: VmController,
        latest: Arc<Mutex<VmStatusSnapshot>>,
        sink: Arc<dyn VmStatusSink>,
        poll_wake: Arc<(Mutex<bool>, Condvar)>,
        rx: mpsc::Receiver<ControlCmd>,
    ) {
        while let Ok(cmd) = rx.recv() {
            match cmd {
                ControlCmd::Stop => break,
                ControlCmd::RefreshNow => {
                    if let Ok(snap) = ctrl.fetch_status() {
                        Self::publish(&latest, &sink, snap);
                    }
                }
                ControlCmd::Action(action) => {
                    let busy_text = match action {
                        VmControlAction::Start => "Starting Linux VM…",
                        VmControlAction::Stop => "Stopping Linux VM…",
                        VmControlAction::Pause => "Pausing Linux VM…",
                        VmControlAction::Resume => "Resuming Linux VM…",
                        VmControlAction::Restart => "Restarting Linux VM…",
                        VmControlAction::Status => "Checking VM status…",
                    };
                    Self::publish_busy(&latest, &sink, busy_text);
                    match ctrl.control(action) {
                        Ok(mut snap) => {
                            if snap.notice_message.is_none() {
                                snap.notice_message = Some(match action {
                                    VmControlAction::Start => "VM started.".into(),
                                    VmControlAction::Stop => "VM stopped.".into(),
                                    VmControlAction::Pause => "VM paused.".into(),
                                    VmControlAction::Resume => "VM resumed.".into(),
                                    VmControlAction::Restart => "VM restarted.".into(),
                                    VmControlAction::Status => String::new(),
                                });
                                if snap.notice_message.as_deref() == Some("") {
                                    snap.notice_message = None;
                                }
                            }
                            Self::publish(&latest, &sink, snap);
                        }
                        Err(e) => Self::publish_error(&latest, &sink, e),
                    }
                    Self::nudge_poller(&poll_wake);
                }
                ControlCmd::SetConfig {
                    config,
                    restart_if_running,
                } => {
                    let busy_text = if restart_if_running {
                        "Applying config & restarting VM…"
                    } else {
                        "Saving configuration…"
                    };
                    Self::publish_busy(&latest, &sink, busy_text);
                    match ctrl.set_config(config, restart_if_running) {
                        Ok(mut snap) => {
                            if snap.notice_message.is_none() {
                                snap.notice_message = Some(if restart_if_running {
                                    "Configuration applied.".into()
                                } else {
                                    "Configuration saved.".into()
                                });
                            }
                            Self::publish(&latest, &sink, snap);
                        }
                        Err(e) => Self::publish_error(&latest, &sink, e),
                    }
                    Self::nudge_poller(&poll_wake);
                }
                ControlCmd::SwitchDistro(name) => {
                    let busy_text = format!("Switching to '{name}'…");
                    Self::publish_busy(&latest, &sink, &busy_text);
                    match ctrl.switch_distro(&name, true) {
                        Ok(snap) => Self::publish(&latest, &sink, snap),
                        Err(e) => Self::publish_error(&latest, &sink, e),
                    }
                    Self::nudge_poller(&poll_wake);
                }
            }
        }
    }

    fn poll_loop(
        ctrl: VmController,
        latest: Arc<Mutex<VmStatusSnapshot>>,
        sink: Arc<dyn VmStatusSink>,
        stop_flag: Arc<AtomicBool>,
        poll_wake: Arc<(Mutex<bool>, Condvar)>,
    ) {
        let mut first = true;
        while !stop_flag.load(Ordering::Acquire) {
            match ctrl.fetch_status() {
                Ok(mut snap) => {
                    snap.routes = if snap.state == VmRunState::Running {
                        ctrl.fetch_routes().unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let should_emit = {
                        let mut cur = latest.lock().unwrap_or_else(|e| e.into_inner());
                        if cur.busy_message.is_some() {
                            false
                        } else if first
                            || cur.state != snap.state
                            || cur.config != snap.config
                            || cur.routes != snap.routes
                        {
                            cur.state = snap.state;
                            cur.config = snap.config.clone();
                            cur.routes = snap.routes.clone();
                            first = false;
                            true
                        } else {
                            false
                        }
                    };
                    if should_emit {
                        let to_emit = latest
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or_else(|_| snap);
                        sink.on_vm_status_updated(&to_emit);
                    }
                }
                Err(_) if first => {
                    first = false;
                }
                Err(_) => {}
            }

            let (lock, cv) = &*poll_wake;
            if let Ok(guard) = lock.lock() {
                let (mut guard, _) = cv
                    .wait_timeout(guard, Duration::from_secs(1))
                    .unwrap_or_else(|e| e.into_inner());
                *guard = false;
            }
        }
    }

    fn publish(
        latest: &Mutex<VmStatusSnapshot>,
        sink: &Arc<dyn VmStatusSink>,
        snap: VmStatusSnapshot,
    ) {
        if let Ok(mut g) = latest.lock() {
            *g = snap.clone();
        }
        sink.on_vm_status_updated(&snap);
    }

    fn publish_busy(
        latest: &Mutex<VmStatusSnapshot>,
        sink: &Arc<dyn VmStatusSink>,
        msg: &str,
    ) {
        let snap = {
            let mut g = latest.lock().unwrap_or_else(|e| e.into_inner());
            g.busy_message = Some(msg.to_owned());
            g.notice_message = None;
            g.clone()
        };
        sink.on_vm_status_updated(&snap);
    }

    fn publish_error(
        latest: &Mutex<VmStatusSnapshot>,
        sink: &Arc<dyn VmStatusSink>,
        err: String,
    ) {
        let snap = {
            let mut g = latest.lock().unwrap_or_else(|e| e.into_inner());
            g.busy_message = None;
            g.notice_message = Some(format!("Error: {err}"));
            g.clone()
        };
        sink.on_vm_status_updated(&snap);
    }

    fn nudge_poller(poll_wake: &(Mutex<bool>, Condvar)) {
        let (lock, cv) = poll_wake;
        if let Ok(mut woken) = lock.lock() {
            *woken = true;
            cv.notify_all();
        }
    }
}

/// Decode a raw C `int32` action code from `rsl_tray_protocol.h` into `VmControlAction`.
#[must_use]
pub fn decode_vm_action(raw: i32) -> Option<VmControlAction> {
    match raw {
        0 => Some(VmControlAction::Status),
        1 => Some(VmControlAction::Start),
        2 => Some(VmControlAction::Stop),
        3 => Some(VmControlAction::Pause),
        4 => Some(VmControlAction::Resume),
        5 => Some(VmControlAction::Restart),
        _ => None,
    }
}

/// Encode `VmRunState` into the C `int32` constant shared with `rsl_tray_protocol.h`.
#[must_use]
pub const fn encode_vm_state(state: VmRunState) -> i32 {
    match state {
        VmRunState::Stopped => 0,
        VmRunState::Running => 1,
        VmRunState::Paused => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::os::unix::net::UnixListener;

    struct RecordingSink {
        updates: Mutex<Vec<VmStatusSnapshot>>,
    }

    impl RecordingSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                updates: Mutex::new(Vec::new()),
            })
        }
    }

    impl VmStatusSink for RecordingSink {
        fn on_vm_status_updated(&self, status: &VmStatusSnapshot) {
            self.updates.lock().unwrap().push(status.clone());
        }
    }

    fn temp_sock_path(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "rsl-gui-ctrl-{name}-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn test_vm_controller_status_control_and_set_config_roundtrip() {
        let sock = temp_sock_path("roundtrip");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let mut state = VmRunState::Stopped;
            let mut cfg = VmConfigSnapshot {
                memory_mib: 1024,
                cpus: 2,
                idle_timeout_secs: 60,
                enable_net: true,
                enable_balloon: true,
                enable_share: true,
                enable_gui: true,
                enable_audio: true,
                enable_webcam: false,
                enable_gpu_3d: false,
                enable_docker: true,
                disk_path: "/tmp/disk.qcow2".into(),
                kernel_path: "/tmp/vmlinux".into(),
                share_path: "/boot".into(),
                active_distro: "ubuntu".into(),
                available_distros: vec!["alpine".into(), "ubuntu".into()],
            };
            for _ in 0..5 {
                let (mut s, _) = listener.accept().unwrap();
                let hello = read_frame(&mut s).unwrap();
                assert!(matches!(hello, Some(Frame::Hello { .. })));
                write_frame(
                    &mut s,
                    &Frame::HelloAck {
                        version: PROTOCOL_VERSION,
                        ok: true,
                    },
                )
                .unwrap();
                match read_frame(&mut s).unwrap() {
                    Some(Frame::VmControl { action }) => {
                        match action {
                            VmControlAction::Status => {}
                            VmControlAction::Start | VmControlAction::Resume => {
                                state = VmRunState::Running;
                            }
                            VmControlAction::Pause => state = VmRunState::Paused,
                            VmControlAction::Stop => state = VmRunState::Stopped,
                            VmControlAction::Restart => state = VmRunState::Running,
                        }
                        write_frame(
                            &mut s,
                            &Frame::VmStatus {
                                state,
                                active_sessions: 0,
                                config: cfg.clone(),
                                ok: true,
                                message: String::new(),
                            },
                        )
                        .unwrap();
                    }
                    Some(Frame::VmSetConfig {
                        config,
                        restart_if_running,
                    }) => {
                        cfg = config;
                        if restart_if_running && state != VmRunState::Stopped {
                            state = VmRunState::Running;
                        }
                        write_frame(
                            &mut s,
                            &Frame::VmStatus {
                                state,
                                active_sessions: 0,
                                config: cfg.clone(),
                                ok: true,
                                message: String::new(),
                            },
                        )
                        .unwrap();
                    }
                    other => panic!("unexpected frame {other:?}"),
                }
            }
        });

        let ctrl = VmController::new(sock.clone());
        let s0 = ctrl.fetch_status().unwrap();
        assert_eq!(s0.state, VmRunState::Stopped);
        assert_eq!(s0.config.memory_mib, 1024);

        let s1 = ctrl.control(VmControlAction::Start).unwrap();
        assert_eq!(s1.state, VmRunState::Running);

        let s2 = ctrl.control(VmControlAction::Pause).unwrap();
        assert_eq!(s2.state, VmRunState::Paused);

        let mut updated = s2.config.clone();
        updated.memory_mib = 4096;
        updated.cpus = 4;
        updated.enable_net = false;
        let s3 = ctrl.set_config(updated, true).unwrap();
        assert_eq!(s3.state, VmRunState::Running);
        assert_eq!(s3.config.memory_mib, 4096);
        assert_eq!(s3.config.cpus, 4);
        assert!(!s3.config.enable_net);

        let s4 = ctrl.control(VmControlAction::Stop).unwrap();
        assert_eq!(s4.state, VmRunState::Stopped);

        srv.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn test_vm_control_service_dispatches_async_and_stops_cleanly() {
        let sock = temp_sock_path("service");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            let mut state = VmRunState::Stopped;
            let cfg = VmConfigSnapshot {
                memory_mib: 2048,
                cpus: 4,
                ..VmConfigSnapshot::default()
            };
            while !srv_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        if let Ok(Some(Frame::Hello { .. })) = read_frame(&mut s) {
                            let _ = write_frame(
                                &mut s,
                                &Frame::HelloAck {
                                    version: PROTOCOL_VERSION,
                                    ok: true,
                                },
                            );
                            if let Ok(Some(Frame::VmControl { action })) = read_frame(&mut s) {
                                if action == VmControlAction::Start {
                                    state = VmRunState::Running;
                                }
                                let _ = write_frame(
                                    &mut s,
                                    &Frame::VmStatus {
                                        state,
                                        active_sessions: 0,
                                        config: cfg.clone(),
                                        ok: true,
                                        message: String::new(),
                                    },
                                );
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let sink = RecordingSink::new();
        let svc = VmControlService::start(sock.clone(), sink.clone());
        svc.dispatch_action(VmControlAction::Start);

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if svc.latest_status().state == VmRunState::Running {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(svc.latest_status().state, VmRunState::Running);
        assert!(!sink.updates.lock().unwrap().is_empty());

        svc.stop();
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn test_action_and_state_codec() {
        assert_eq!(decode_vm_action(1), Some(VmControlAction::Start));
        assert_eq!(decode_vm_action(3), Some(VmControlAction::Pause));
        assert_eq!(decode_vm_action(4), Some(VmControlAction::Resume));
        assert_eq!(decode_vm_action(99), None);
        assert_eq!(encode_vm_state(VmRunState::Stopped), 0);
        assert_eq!(encode_vm_state(VmRunState::Running), 1);
        assert_eq!(encode_vm_state(VmRunState::Paused), 2);
    }

    #[test]
    fn test_format_routes_spec_orders_https_first_and_skips_portless_routes() {
        let routes = vec![
            ActiveRouteInfo {
                id: "vm".into(),
                fqdns: vec!["ubuntu.rsl.local".into(), "rsl.local".into()],
                host_ip: [127, 17, 0, 1],
                target_ip: [127, 0, 0, 1],
                ports: vec![],
            },
            ActiveRouteInfo {
                id: "04af9e58b800".into(),
                fqdns: vec!["web1.rsl.local".into()],
                host_ip: [127, 17, 0, 2],
                target_ip: [172, 17, 0, 2],
                ports: vec![80, 443, 8080],
            },
        ];
        let spec = format_routes_spec(&routes);
        let lines: Vec<&str> = spec.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("\thttps://web1.rsl.local"));
        assert!(lines[1].ends_with("\thttp://web1.rsl.local"));
        assert!(lines[2].ends_with("\thttp://web1.rsl.local:8080"));
    }
}
