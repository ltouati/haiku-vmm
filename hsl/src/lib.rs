// SPDX-License-Identifier: MIT
//! HSL (Haiku Subsystem for Linux) background daemon (`hsld`) and client (`hsl`) library.

pub mod client;
pub mod daemon;
pub mod launcher;
pub mod terminal;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use hsl_proto::WinSize;

pub use client::{client_exec_buffered, client_exec_stdio, client_ping, client_shutdown};
pub use daemon::HslDaemon;

pub const DEFAULT_SOCKET_PATH: &str = "/tmp/hsld.sock";

/// Sink notified when the Linux guest opens or closes listening TCP ports.
pub trait PortForwardSink: Send + Sync {
    fn update_ports(&self, added: &[u16], removed: &[u16]);
}

/// Running VM instance owned by `HslDaemon`.
pub trait RunningVm: Send {
    fn agent_addr(&self) -> SocketAddr;
    fn is_alive(&mut self) -> bool;
    fn wait_exit(&mut self, timeout: Duration);
    fn kill(&mut self);
    fn port_sink(&self) -> Option<std::sync::Arc<dyn PortForwardSink>> {
        None
    }
}

/// Strategy for launching the Linux VM on demand (real `vmm-cli` or in-process mock in tests).
pub trait VmLauncher: Send + Sync + 'static {
    fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>>;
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
    use hsl_agent::{AgentServer, ShutdownHandle};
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
        let sock = dir.path().join("hsld.sock");
        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = HslDaemon::start(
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
        let sock = dir.path().join("hsld-idle.sock");
        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = HslDaemon::start(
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
        let daemon = HslDaemon::start(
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
        let dup = HslDaemon::start(
            DaemonConfig {
                socket_path: sock.clone(),
                idle_timeout: None,
                boot_timeout: Duration::from_secs(5),
            },
            Arc::new(MockLauncher { launches }),
        );
        assert!(dup.is_err(), "Second hsld must not unlink a live socket");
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
        let daemon = HslDaemon::start(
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
}
