// SPDX-License-Identifier: MIT
//! Production `VmLauncher` spawning `vmm-cli` as a managed child process.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::{AgentEndpoint, PortForwardSink, RunningVm, VmLauncher};

/// Configuration for launching a Linux VM via `vmm-cli`.
#[derive(Clone, Debug)]
pub struct VmmCliConfig {
    pub vmm_cli: PathBuf,
    pub kernel: PathBuf,
    pub disk: PathBuf,
    pub memory_mib: u64,
    pub num_cpus: u8,
    pub share_dir: Option<PathBuf>,
    pub cloud_init: Option<PathBuf>,
    pub init_path: String,
    pub host_agent_port: u16,
    pub guest_agent_port: u16,
    pub net_ctl_socket: Option<PathBuf>,
    pub vsock_socket: Option<PathBuf>,
    pub enable_net: bool,
    pub enable_balloon: bool,
    pub log_file: Option<PathBuf>,
}

pub struct VmmCliLauncher {
    cfg: VmmCliConfig,
}

impl VmmCliLauncher {
    #[must_use]
    pub fn new(cfg: VmmCliConfig) -> Self {
        Self { cfg }
    }
}

struct UnixNetCtlSink {
    path: PathBuf,
}

impl PortForwardSink for UnixNetCtlSink {
    fn update_ports(&self, added: &[u16], removed: &[u16]) {
        if added.is_empty() && removed.is_empty() {
            return;
        }
        if let Ok(mut stream) = UnixStream::connect(&self.path) {
            for &p in added {
                let _ = writeln!(stream, "ADD {p}");
            }
            for &p in removed {
                let _ = writeln!(stream, "DEL {p}");
            }
            let _ = stream.flush();
        }
    }
}

struct ChildRunningVm {
    child: Child,
    addr: SocketAddr,
    endpoint: AgentEndpoint,
    sink: Option<Arc<dyn PortForwardSink>>,
}

impl RunningVm for ChildRunningVm {
    fn agent_addr(&self) -> SocketAddr {
        self.addr
    }

    fn agent_endpoint(&self) -> AgentEndpoint {
        self.endpoint.clone()
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn wait_exit(&mut self, timeout: Duration) {
        let start = Instant::now();
        while start.elapsed() < timeout {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => thread::sleep(Duration::from_millis(25)),
            }
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn port_sink(&self) -> Option<Arc<dyn PortForwardSink>> {
        self.sink.clone()
    }
}

impl Drop for ChildRunningVm {
    fn drop(&mut self) {
        if self.is_alive() {
            self.kill();
        }
    }
}

impl VmLauncher for VmmCliLauncher {
    fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>> {
        let mut cmd = Command::new(&self.cfg.vmm_cli);
        cmd.arg("--kernel")
            .arg(&self.cfg.kernel)
            .arg("--disk")
            .arg(&self.cfg.disk)
            .arg("--memory")
            .arg(self.cfg.memory_mib.to_string())
            .arg("--cpus")
            .arg(self.cfg.num_cpus.clamp(1, 15).to_string())
            .arg("--cmdline")
            .arg(format!(
                "console=ttyS0 root=/dev/vda rw init={} reboot=k panic=1 pci=conf1",
                self.cfg.init_path
            ));

        if self.cfg.enable_net {
            cmd.arg("--net").arg(format!(
                "user,hostfwd=tcp:127.0.0.1:{}:{}",
                self.cfg.host_agent_port, self.cfg.guest_agent_port
            ));
            if let Some(net_ctl) = self.cfg.net_ctl_socket.as_ref() {
                cmd.arg("--net-ctl").arg(net_ctl);
            }
        }
        if let Some(vsock) = self.cfg.vsock_socket.as_ref() {
            cmd.arg("--vsock").arg(vsock);
        }
        if self.cfg.enable_balloon {
            cmd.arg("--balloon");
        }
        if let Some(share) = self.cfg.share_dir.as_ref() {
            cmd.arg("--share").arg(format!("host:{}", share.display()));
        }
        if let Some(ci) = self.cfg.cloud_init.as_ref() {
            cmd.arg("--cloud-init").arg(ci);
        }

        cmd.stdin(Stdio::null());
        if let Some(log_path) = self.cfg.log_file.as_ref() {
            let log_f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_path)?;
            let err_f = log_f.try_clone()?;
            cmd.stdout(Stdio::from(log_f)).stderr(Stdio::from(err_f));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }

        let child = cmd.spawn().map_err(|e| {
            anyhow::anyhow!(
                "Failed to spawn vmm-cli '{}': {e}",
                self.cfg.vmm_cli.display()
            )
        })?;

        let sink: Option<Arc<dyn PortForwardSink>> = if self.cfg.enable_net {
            self.cfg
                .net_ctl_socket
                .as_ref()
                .map(|p| Arc::new(UnixNetCtlSink { path: p.clone() }) as Arc<dyn PortForwardSink>)
        } else {
            None
        };

        let addr = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            self.cfg.host_agent_port,
        ));
        let endpoint = if let Some(vsock) = self.cfg.vsock_socket.as_ref() {
            AgentEndpoint::VsockUnix {
                socket_path: vsock.clone(),
                guest_port: u32::from(self.cfg.guest_agent_port),
            }
        } else {
            AgentEndpoint::Tcp(addr)
        };

        Ok(Box::new(ChildRunningVm {
            child,
            addr,
            endpoint,
            sink,
        }))
    }
}
