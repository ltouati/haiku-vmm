// SPDX-License-Identifier: MIT
//! RSL (Renku Subsystem for Linux) background daemon (`rsld`) and client (`rsl`) library.

pub mod client;
pub mod daemon;
pub mod distro;
pub mod hostenv;
pub mod interop;
pub mod launcher;
pub mod provision;
pub mod router;
pub mod shortcuts;
pub mod snapshots;
pub mod terminal;
pub mod tls;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rsl_proto::{VmConfigSnapshot, WinSize};

pub use client::{
    client_exec_buffered, client_exec_stdio, client_exec_to_writer, client_list_routes,
    client_ping, client_shutdown, client_switch_distro, client_vm_control, client_vm_set_config,
};
pub use daemon::RslDaemon;

pub const DEFAULT_SOCKET_PATH: &str = "/tmp/rsld.sock";

/// Sink notified when the Linux guest opens or closes listening TCP ports.
pub trait PortForwardSink: Send + Sync {
    fn update_ports(&self, added: &[u16], removed: &[u16]);
}

/// Sink notified when the Linux guest publishes a new snapshot of routable VM + container
/// endpoints (`*.rsl.local`).
pub trait RouteSink: Send + Sync {
    fn update_routes(&self, distro_name: &str, routes: &[rsl_proto::RouteEntry]);
    fn clear_routes(&self);
    fn snapshot_routes(&self) -> Vec<rsl_proto::ActiveRouteInfo> {
        Vec::new()
    }
}

/// Transport endpoint used by `RslDaemon` to reach `rsl-agent` inside the Linux VM.
#[derive(Clone, Debug)]
pub enum AgentEndpoint {
    /// TCP connection (e.g. `UserNetBackend` hostfwd `127.0.0.1:19999`).
    Tcp(SocketAddr),
    /// Firecracker-compatible host Unix socket bridged to guest `VirtIO-Vsock`.
    VsockUnix {
        socket_path: PathBuf,
        guest_port: u32,
    },
}

/// Running VM instance owned by `RslDaemon`.
pub trait RunningVm: Send {
    fn agent_addr(&self) -> SocketAddr;
    fn agent_endpoint(&self) -> AgentEndpoint {
        AgentEndpoint::Tcp(self.agent_addr())
    }
    fn is_alive(&mut self) -> bool;
    fn wait_exit(&mut self, timeout: Duration);
    fn kill(&mut self);
    fn pause(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn resume(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn port_sink(&self) -> Option<std::sync::Arc<dyn PortForwardSink>> {
        None
    }
    fn route_sink(&self) -> Option<std::sync::Arc<dyn RouteSink>> {
        None
    }
}

/// Strategy for launching the Linux VM on demand (real `vmm-cli` or in-process mock in tests).
pub trait VmLauncher: Send + Sync + 'static {
    fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>>;
    fn config_snapshot(&self) -> VmConfigSnapshot {
        VmConfigSnapshot::default()
    }
    fn update_config(&self, _cfg: &VmConfigSnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn validate_distro(&self, _name: &str) -> anyhow::Result<()> {
        anyhow::bail!("multi-distro switching is not configured on this launcher")
    }
    fn switch_distro(&self, _name: &str) -> anyhow::Result<u64> {
        anyhow::bail!("multi-distro switching is not configured on this launcher")
    }
    fn start_persistent_gui(&self, _daemon_socket: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    fn stop_persistent_gui(&self) {}
    fn reserved_ports(&self) -> Vec<u16> {
        Vec::new()
    }
    /// Adjust dynamic VirtIO-Balloon target reclamation in MiB (`0` = deflate back to full RAM).
    fn set_balloon_target_mib(&self, _mib: u32) {}
}

pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub idle_timeout: Option<Duration>,
    pub boot_timeout: Duration,
}

pub struct ExecRequest {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub pty: Option<WinSize>,
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use rsl_agent::{AgentServer, ShutdownHandle};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    struct MockRunningVm {
        addr: SocketAddr,
        shutdown: ShutdownHandle,
        join: Option<thread::JoinHandle<()>>,
    }

    impl RunningVm for MockRunningVm {
        fn agent_addr(&self) -> SocketAddr {
            self.addr
        }

        fn is_alive(&mut self) -> bool {
            self.join.as_ref().is_some_and(|j| !j.is_finished())
        }

        fn wait_exit(&mut self, timeout: Duration) {
            let start = std::time::Instant::now();
            while self.is_alive() && start.elapsed() < timeout {
                thread::sleep(Duration::from_millis(10));
            }
            if !self.is_alive()
                && let Some(j) = self.join.take()
            {
                let _ = j.join();
            }
        }

        fn kill(&mut self) {
            self.shutdown.request_shutdown();
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    struct MockLauncher {
        launches: Arc<AtomicUsize>,
    }

    impl VmLauncher for MockLauncher {
        fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            let srv = AgentServer::bind("127.0.0.1:0")?;
            let addr = srv.local_addr();
            let shutdown = srv.shutdown_handle();
            let join = thread::spawn(move || {
                let _ = srv.run_until_stopped();
            });
            Ok(Box::new(MockRunningVm {
                addr,
                shutdown,
                join: Some(join),
            }))
        }
    }

    #[test]
    fn test_daemon_lazy_launch_multiplexes_concurrent_clients_and_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("rsld.sock");
        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = RslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: None,
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(MockLauncher {
                launches: Arc::clone(&launches),
            }),
        )
        .unwrap();

        assert_eq!(launches.load(Ordering::SeqCst), 0);
        assert!(client_ping(&sock).unwrap());

        let s1 = sock.clone();
        let t1 = thread::spawn(move || {
            client_exec_buffered(
                &s1,
                ExecRequest {
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "cat; echo e1 >&2; exit 7".into(),
                    ],
                    env: vec![],
                    cwd: "/tmp".into(),
                    pty: None,
                },
                b"payload-1\n",
            )
            .unwrap()
        });
        let s2 = sock.clone();
        let t2 = thread::spawn(move || {
            client_exec_buffered(
                &s2,
                ExecRequest {
                    argv: vec!["/bin/sh".into(), "-c".into(), "cat; exit 0".into()],
                    env: vec![],
                    cwd: "/tmp".into(),
                    pty: None,
                },
                b"payload-2\n",
            )
            .unwrap()
        });

        let (c1, out1, err1) = t1.join().unwrap();
        let (c2, out2, err2) = t2.join().unwrap();
        assert_eq!(
            (c1, out1, err1),
            (7, b"payload-1\n".to_vec(), b"e1\n".to_vec())
        );
        assert_eq!((c2, out2, err2), (0, b"payload-2\n".to_vec(), Vec::new()));

        // Both concurrent clients must share ONE VM launch
        assert_eq!(launches.load(Ordering::SeqCst), 1);

        // Explicit shutdown stops VM; next command lazily re-launches VM
        client_shutdown(&sock).unwrap();
        let (c3, out3, _) = client_exec_buffered(
            &sock,
            ExecRequest {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo rebooted".into()],
                env: vec![],
                cwd: "/tmp".into(),
                pty: None,
            },
            b"",
        )
        .unwrap();
        assert_eq!(c3, 0);
        assert_eq!(out3, b"rebooted\n");
        assert_eq!(launches.load(Ordering::SeqCst), 2);

        daemon.stop();
    }

    #[test]
    fn test_daemon_idle_auto_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("rsld-idle.sock");
        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = RslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: Some(Duration::from_millis(200)),
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(MockLauncher {
                launches: Arc::clone(&launches),
            }),
        )
        .unwrap();

        let (code, _, _) = client_exec_buffered(
            &sock,
            ExecRequest {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
                env: vec![],
                cwd: "/tmp".into(),
                pty: None,
            },
            b"",
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(launches.load(Ordering::SeqCst), 1);

        thread::sleep(Duration::from_millis(450));
        let (code2, _, _) = client_exec_buffered(
            &sock,
            ExecRequest {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo after-idle".into()],
                env: vec![],
                cwd: "/tmp".into(),
                pty: None,
            },
            b"",
        )
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(launches.load(Ordering::SeqCst), 2);

        daemon.stop();
    }

    #[test]
    fn test_daemon_refuses_to_hijack_live_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("live.sock");
        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = RslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: None,
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(MockLauncher {
                launches: Arc::clone(&launches),
            }),
        )
        .unwrap();

        // Starting a second daemon on the same live socket MUST fail cleanly
        let dup = RslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: None,
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(MockLauncher { launches }),
        );
        assert!(dup.is_err(), "Second rsld must not unlink a live socket");
        assert!(client_ping(&sock).unwrap());

        daemon.stop();
    }

    #[test]
    fn test_daemon_forwards_port_updates_from_agent_to_sink() {
        use std::sync::Mutex;

        struct RecordingSink {
            events: Mutex<Vec<(Vec<u16>, Vec<u16>)>>,
        }
        impl PortForwardSink for RecordingSink {
            fn update_ports(&self, added: &[u16], removed: &[u16]) {
                self.events
                    .lock()
                    .unwrap()
                    .push((added.to_vec(), removed.to_vec()));
            }
        }

        struct WatchingVm {
            addr: SocketAddr,
            shutdown: ShutdownHandle,
            sink: Arc<RecordingSink>,
            join: Option<thread::JoinHandle<()>>,
        }
        impl RunningVm for WatchingVm {
            fn agent_addr(&self) -> SocketAddr {
                self.addr
            }
            fn is_alive(&mut self) -> bool {
                self.join.as_ref().is_some_and(|j| !j.is_finished())
            }
            fn wait_exit(&mut self, timeout: Duration) {
                let start = std::time::Instant::now();
                while self.is_alive() && start.elapsed() < timeout {
                    thread::sleep(Duration::from_millis(10));
                }
                if let Some(j) = self.join.take() {
                    let _ = j.join();
                }
            }
            fn kill(&mut self) {
                self.shutdown.request_shutdown();
                if let Some(j) = self.join.take() {
                    let _ = j.join();
                }
            }
            fn port_sink(&self) -> Option<Arc<dyn PortForwardSink>> {
                Some(self.sink.clone() as Arc<dyn PortForwardSink>)
            }
        }
        struct WatchingLauncher {
            sink: Arc<RecordingSink>,
        }
        impl VmLauncher for WatchingLauncher {
            fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>> {
                let srv = AgentServer::bind("127.0.0.1:0")?.with_port_watcher(true);
                let addr = srv.local_addr();
                let shutdown = srv.shutdown_handle();
                let join = thread::spawn(move || {
                    let _ = srv.run_until_stopped();
                });
                Ok(Box::new(WatchingVm {
                    addr,
                    shutdown,
                    sink: Arc::clone(&self.sink),
                    join: Some(join),
                }))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("portwatch.sock");
        let sink = Arc::new(RecordingSink {
            events: Mutex::new(Vec::new()),
        });
        let daemon = RslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: None,
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(WatchingLauncher {
                sink: Arc::clone(&sink),
            }),
        )
        .unwrap();

        // Trigger lazy VM boot & agent connection
        let (code, _, _) = client_exec_buffered(
            &sock,
            ExecRequest {
                argv: vec!["/bin/true".into()],
                env: vec![],
                cwd: "/tmp".into(),
                pty: None,
            },
            b"",
        )
        .unwrap();
        assert_eq!(code, 0);

        // Open a wildcard 0.0.0.0:0 listener -> agent must detect & forward ADD <port>
        let probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let probe_port = probe.local_addr().unwrap().port();

        let mut saw_add = false;
        for _ in 0..30 {
            if sink
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|(added, _)| added.contains(&probe_port))
            {
                saw_add = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_add, "Expected PortUpdate ADD for port {probe_port}");

        // Close listener -> agent must detect & forward DEL <port>
        drop(probe);
        let mut saw_del = false;
        for _ in 0..30 {
            if sink
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|(_, removed)| removed.contains(&probe_port))
            {
                saw_del = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_del, "Expected PortUpdate DEL for port {probe_port}");

        daemon.stop();
    }

    #[test]
    fn test_daemon_connects_over_vsock_unix_bridge_handshake() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("rsld.sock");
        let vsock_bridge = dir.path().join("vsock.sock");

        // Start a real AgentServer on ephemeral TCP port and bridge it behind a mock
        // Firecracker-style Unix socket ("CONNECT 19999\n" -> "OK 10000\n").
        let srv = AgentServer::bind("127.0.0.1:0").unwrap();
        let tcp_addr = srv.local_addr();
        let shutdown = srv.shutdown_handle();
        let srv_join = thread::spawn(move || {
            let _ = srv.run_until_stopped();
        });

        let listener = UnixListener::bind(&vsock_bridge).unwrap();
        let bridge_join = thread::spawn(move || {
            let (mut uds, _) = listener.accept().unwrap();
            let mut line = String::new();
            {
                let mut r = BufReader::new(uds.try_clone().unwrap());
                r.read_line(&mut line).unwrap();
            }
            assert_eq!(line, "CONNECT 19999\n");
            uds.write_all(b"OK 10000\n").unwrap();
            uds.flush().unwrap();

            let mut tcp = std::net::TcpStream::connect(tcp_addr).unwrap();
            let mut uds_r = uds.try_clone().unwrap();
            let mut tcp_w = tcp.try_clone().unwrap();
            let t1 = thread::spawn(move || {
                let _ = std::io::copy(&mut uds_r, &mut tcp_w);
            });
            let _ = std::io::copy(&mut tcp, &mut uds);
            let _ = t1.join();
        });

        struct VsockMockVm {
            vsock_path: PathBuf,
            shutdown: ShutdownHandle,
            srv_join: Option<thread::JoinHandle<()>>,
        }
        impl RunningVm for VsockMockVm {
            fn agent_addr(&self) -> SocketAddr {
                "127.0.0.1:1".parse().unwrap()
            }
            fn agent_endpoint(&self) -> AgentEndpoint {
                AgentEndpoint::VsockUnix {
                    socket_path: self.vsock_path.clone(),
                    guest_port: 19999,
                }
            }
            fn is_alive(&mut self) -> bool {
                self.srv_join.as_ref().is_some_and(|j| !j.is_finished())
            }
            fn wait_exit(&mut self, timeout: Duration) {
                let start = std::time::Instant::now();
                while self.is_alive() && start.elapsed() < timeout {
                    thread::sleep(Duration::from_millis(10));
                }
                if !self.is_alive()
                    && let Some(j) = self.srv_join.take()
                {
                    let _ = j.join();
                }
            }
            fn kill(&mut self) {
                self.shutdown.request_shutdown();
                if let Some(j) = self.srv_join.take() {
                    let _ = j.join();
                }
            }
        }
        struct VsockLauncher {
            vm: std::sync::Mutex<Option<VsockMockVm>>,
        }
        impl VmLauncher for VsockLauncher {
            fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>> {
                Ok(Box::new(self.vm.lock().unwrap().take().unwrap()))
            }
        }

        let daemon = RslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: None,
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(VsockLauncher {
                vm: std::sync::Mutex::new(Some(VsockMockVm {
                    vsock_path: vsock_bridge,
                    shutdown,
                    srv_join: Some(srv_join),
                })),
            }),
        )
        .unwrap();

        let (code, stdout, _) = client_exec_buffered(
            &sock,
            ExecRequest {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo vsock-ok".into()],
                env: vec![],
                cwd: "/tmp".into(),
                pty: None,
            },
            b"",
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(stdout, b"vsock-ok\n");

        daemon.stop();
        let _ = bridge_join.join();
    }

    #[test]
    fn test_daemon_vm_control_start_pause_resume_stop_and_config() {
        use rsl_proto::{VmControlAction, VmRunState};
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("rsld-ctl.sock");

        let paused_flag = Arc::new(AtomicBool::new(false));
        let cfg_store = Arc::new(std::sync::Mutex::new(VmConfigSnapshot {
            memory_mib: 1024,
            cpus: 2,
            idle_timeout_secs: 60,
            enable_net: true,
            enable_balloon: true,
            enable_gui: true,
            enable_share: true,
            disk_path: "/disk.qcow2".into(),
            kernel_path: "/vmlinux".into(),
            share_path: "/boot".into(),
            ..VmConfigSnapshot::default()
        }));

        struct ControllableVm {
            addr: SocketAddr,
            shutdown: ShutdownHandle,
            join: Option<thread::JoinHandle<()>>,
            paused_flag: Arc<AtomicBool>,
        }
        impl RunningVm for ControllableVm {
            fn agent_addr(&self) -> SocketAddr {
                self.addr
            }
            fn is_alive(&mut self) -> bool {
                self.join.as_ref().is_some_and(|j| !j.is_finished())
            }
            fn wait_exit(&mut self, timeout: Duration) {
                let start = std::time::Instant::now();
                while self.is_alive() && start.elapsed() < timeout {
                    thread::sleep(Duration::from_millis(10));
                }
                if !self.is_alive()
                    && let Some(j) = self.join.take()
                {
                    let _ = j.join();
                }
            }
            fn kill(&mut self) {
                self.paused_flag.store(false, Ordering::SeqCst);
                self.shutdown.request_shutdown();
                if let Some(j) = self.join.take() {
                    let _ = j.join();
                }
            }
            fn pause(&mut self) -> anyhow::Result<()> {
                self.paused_flag.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn resume(&mut self) -> anyhow::Result<()> {
                self.paused_flag.store(false, Ordering::SeqCst);
                Ok(())
            }
        }

        struct ControllableLauncher {
            launches: Arc<AtomicUsize>,
            paused_flag: Arc<AtomicBool>,
            cfg: Arc<std::sync::Mutex<VmConfigSnapshot>>,
        }
        impl VmLauncher for ControllableLauncher {
            fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>> {
                self.launches.fetch_add(1, Ordering::SeqCst);
                let srv = AgentServer::bind("127.0.0.1:0")?;
                let addr = srv.local_addr();
                let shutdown = srv.shutdown_handle();
                let join = thread::spawn(move || {
                    let _ = srv.run_until_stopped();
                });
                Ok(Box::new(ControllableVm {
                    addr,
                    shutdown,
                    join: Some(join),
                    paused_flag: Arc::clone(&self.paused_flag),
                }))
            }
            fn config_snapshot(&self) -> VmConfigSnapshot {
                self.cfg.lock().unwrap().clone()
            }
            fn update_config(&self, new_cfg: &VmConfigSnapshot) -> anyhow::Result<()> {
                *self.cfg.lock().unwrap() = new_cfg.clone();
                Ok(())
            }
        }

        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = RslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: Some(Duration::from_secs(60)),
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(ControllableLauncher {
                launches: Arc::clone(&launches),
                paused_flag: Arc::clone(&paused_flag),
                cfg: Arc::clone(&cfg_store),
            }),
        )
        .unwrap();

        // 1) Initial state is Stopped
        let st = client_vm_control(&sock, VmControlAction::Status).unwrap();
        assert_eq!(st.state, VmRunState::Stopped);
        assert_eq!(st.config.memory_mib, 1024);
        assert_eq!(st.config.cpus, 2);

        // 2) Start -> Running
        let st = client_vm_control(&sock, VmControlAction::Start).unwrap();
        assert!(st.ok);
        assert_eq!(st.state, VmRunState::Running);
        assert_eq!(launches.load(Ordering::SeqCst), 1);

        // 3) Pause -> Paused
        let st = client_vm_control(&sock, VmControlAction::Pause).unwrap();
        assert!(st.ok);
        assert_eq!(st.state, VmRunState::Paused);
        assert!(paused_flag.load(Ordering::SeqCst));

        // 4) Resume -> Running
        let st = client_vm_control(&sock, VmControlAction::Resume).unwrap();
        assert!(st.ok);
        assert_eq!(st.state, VmRunState::Running);
        assert!(!paused_flag.load(Ordering::SeqCst));

        // 5) Update config + Apply & Restart -> launches == 2 with new memory/cpus
        let mut new_cfg = st.config;
        new_cfg.memory_mib = 4096;
        new_cfg.cpus = 4;
        new_cfg.idle_timeout_secs = 0;
        let st = client_vm_set_config(&sock, new_cfg, true).unwrap();
        assert!(st.ok);
        assert_eq!(st.state, VmRunState::Running);
        assert_eq!(st.config.memory_mib, 4096);
        assert_eq!(st.config.cpus, 4);
        assert_eq!(st.config.idle_timeout_secs, 0);
        assert_eq!(launches.load(Ordering::SeqCst), 2);

        // 5b) Switching to an unregistered distro must fail WITHOUT killing the running VM
        let bad = client_switch_distro(&sock, "nonexistent", true).unwrap();
        assert!(!bad.ok);
        assert_eq!(bad.state, VmRunState::Running);
        assert_eq!(launches.load(Ordering::SeqCst), 2);

        // 5c) Streaming client_exec_to_writer writes stdout directly to arbitrary Write sink
        let mut streamed = Vec::new();
        let (code, written, _) = client_exec_to_writer(
            &sock,
            ExecRequest {
                argv: vec!["/bin/sh".into(), "-c".into(), "printf 'stream-ok'".into()],
                env: vec![],
                cwd: "/tmp".into(),
                pty: None,
            },
            &[],
            &mut streamed,
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(written, 9);
        assert_eq!(streamed, b"stream-ok");

        // 6) Stop while Paused cleanly resumes & stops VM
        let _ = client_vm_control(&sock, VmControlAction::Pause).unwrap();
        let st = client_vm_control(&sock, VmControlAction::Stop).unwrap();
        assert!(st.ok);
        assert_eq!(st.state, VmRunState::Stopped);

        daemon.stop();
    }
}
