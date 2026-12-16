// SPDX-License-Identifier: MIT
//! Production `VmLauncher` spawning `vmm-cli` as a managed child process.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::provision::ProvisionConfig;
use crate::{AgentEndpoint, PortForwardSink, RunningVm, VmLauncher};

/// Derive the host Unix socket path `VirtioVsock` connects to when the guest
/// opens `AF_VSOCK (VMADDR_CID_HOST, gui_port)`: `<vsock_socket>_<gui_port>`.
#[must_use]
pub fn gui_vsock_socket_path(vsock_socket: &Path, gui_port: u16) -> PathBuf {
    PathBuf::from(format!("{}_{gui_port}", vsock_socket.display()))
}

/// Derive the host IVSHMEM area descriptor path shared between `vmm-cli` and `hsl-gui`.
#[must_use]
pub fn gui_shm_info_path(vsock_socket: &Path) -> PathBuf {
    PathBuf::from(format!("{}.fb.area", vsock_socket.display()))
}

/// Non-root Linux guest user identity passed to `hsl-agent` via `hsl.user=<name>:<uid>:<gid>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestUserSpec {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// When `true` (e.g. Haiku/Renku where host uid/gid is `0:0`), pass
    /// `--share-uid-gid <uid>:<gid>` so `/mnt/boot` is writable by the Linux user.
    pub remap_share_root: bool,
}

fn sanitize_linux_username(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase()
            || c == '_'
            || (!out.is_empty() && (c.is_ascii_digit() || c == '-'))
        {
            out.push(c);
            if out.len() == 32 {
                break;
            }
        }
    }
    if out.is_empty() || out == "root" {
        "user".to_string()
    } else {
        out
    }
}

/// Resolve the Linux guest user from host `(uid, gid)` and username.
/// On Haiku/Renku (`host_uid == 0`), maps to Linux `uid=1000, gid=1000` with
/// VirtIO-9P root remapping enabled so `/mnt/boot` stays seamlessly writable.
#[must_use]
pub fn resolve_guest_user_spec(
    host_uid: u32,
    host_gid: u32,
    requested_name: &str,
) -> Option<GuestUserSpec> {
    let trimmed = requested_name.trim();
    if trimmed.eq_ignore_ascii_case("root") || trimmed == "0" {
        return None;
    }
    let name = sanitize_linux_username(trimmed);
    let uid = if host_uid == 0 { 1000 } else { host_uid };
    let gid = if host_gid == 0 { 1000 } else { host_gid };
    Some(GuestUserSpec {
        name,
        uid,
        gid,
        remap_share_root: host_uid == 0 || host_gid == 0,
    })
}

/// Detect the current host user and derive the corresponding non-root Linux guest user.
#[must_use]
pub fn detect_host_guest_user(override_name: Option<&str>) -> Option<GuestUserSpec> {
    let host_uid = unsafe { libc::getuid() };
    let host_gid = unsafe { libc::getgid() };
    let env_user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
    let name = override_name.unwrap_or(&env_user);
    resolve_guest_user_spec(host_uid, host_gid, name)
}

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
    pub gui_binary: Option<PathBuf>,
    pub gui_port: u16,
    pub log_file: Option<PathBuf>,
    pub provision: Option<ProvisionConfig>,
    pub guest_user: Option<GuestUserSpec>,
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
    gui_child: Option<Child>,
    gui_socket: Option<PathBuf>,
    gui_shm_info: Option<PathBuf>,
    addr: SocketAddr,
    endpoint: AgentEndpoint,
    sink: Option<Arc<dyn PortForwardSink>>,
}

impl ChildRunningVm {
    fn stop_gui(&mut self) {
        if let Some(mut gui) = self.gui_child.take() {
            let _ = gui.kill();
            let _ = gui.wait();
        }
        if let Some(sock) = self.gui_socket.take() {
            let _ = std::fs::remove_file(sock);
        }
        if let Some(shm) = self.gui_shm_info.take() {
            let _ = std::fs::remove_file(shm);
        }
    }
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
                Ok(Some(_)) | Err(_) => {
                    self.stop_gui();
                    return;
                }
                Ok(None) => thread::sleep(Duration::from_millis(25)),
            }
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.stop_gui();
    }

    fn port_sink(&self) -> Option<Arc<dyn PortForwardSink>> {
        self.sink.clone()
    }
}

impl Drop for ChildRunningVm {
    fn drop(&mut self) {
        if self.is_alive() {
            self.kill();
        } else {
            self.stop_gui();
        }
    }
}

impl VmLauncher for VmmCliLauncher {
    fn launch(&self) -> anyhow::Result<Box<dyn RunningVm>> {
        if !self.cfg.disk.exists()
            && let Some(prov) = self.cfg.provision.as_ref()
        {
            crate::provision::ensure_disk_provisioned(prov)?;
        }

        let mut gui_child: Option<Child> = None;
        let mut gui_socket: Option<PathBuf> = None;
        let mut gui_shm_info: Option<PathBuf> = None;
        if let (Some(gui_bin), Some(vsock_path)) =
            (self.cfg.gui_binary.as_ref(), self.cfg.vsock_socket.as_ref())
        {
            let gui_sock = gui_vsock_socket_path(vsock_path, self.cfg.gui_port);
            let shm_info = gui_shm_info_path(vsock_path);
            let _ = std::fs::remove_file(&shm_info);
            let mut gcmd = Command::new(gui_bin);
            gcmd.arg("--unix")
                .arg(&gui_sock)
                .arg("--shm-area-file")
                .arg(&shm_info)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit());
            let mut gchild = gcmd.spawn().map_err(|e| {
                anyhow::anyhow!("Failed to spawn hsl-gui '{}': {e}", gui_bin.display())
            })?;
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(1) {
                if gui_sock.exists() {
                    break;
                }
                if let Ok(Some(status)) = gchild.try_wait() {
                    anyhow::bail!(
                        "hsl-gui '{}' exited early with status {status}",
                        gui_bin.display()
                    );
                }
                thread::sleep(Duration::from_millis(15));
            }
            gui_child = Some(gchild);
            gui_socket = Some(gui_sock);
            gui_shm_info = Some(shm_info);
        }
        let mut cmdline = format!(
            "console=ttyS0 root=/dev/vda rw init={} reboot=k panic=1 pci=conf1",
            self.cfg.init_path
        );
        if let Some(u) = self.cfg.guest_user.as_ref() {
            cmdline.push_str(&format!(" hsl.user={}:{}:{}", u.name, u.uid, u.gid));
        }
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
            .arg(cmdline);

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
        if let Some(shm_info) = gui_shm_info.as_ref() {
            cmd.arg("--gui-shm-info").arg(shm_info);
        }
        if self.cfg.enable_balloon {
            cmd.arg("--balloon");
        }
        if let Some(share) = self.cfg.share_dir.as_ref() {
            cmd.arg("--share").arg(format!("host:{}", share.display()));
            if let Some(u) = self.cfg.guest_user.as_ref()
                && u.remap_share_root
            {
                cmd.arg("--share-uid-gid")
                    .arg(format!("{}:{}", u.uid, u.gid));
            }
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

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                if let Some(mut gui) = gui_child {
                    let _ = gui.kill();
                    let _ = gui.wait();
                }
                anyhow::bail!(
                    "Failed to spawn vmm-cli '{}': {e}",
                    self.cfg.vmm_cli.display()
                );
            }
        };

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
            gui_child,
            gui_socket,
            gui_shm_info,
            addr,
            endpoint,
            sink,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gui_vsock_socket_path_matches_virtio_vsock_convention() {
        let p = gui_vsock_socket_path(Path::new("/tmp/hsld.vsock.sock"), 20_000);
        assert_eq!(p, PathBuf::from("/tmp/hsld.vsock.sock_20000"));
    }

    #[test]
    fn test_resolve_guest_user_spec_haiku_root_and_nonroot() {
        // Haiku/Renku host user has uid=0, gid=0 -> Linux uid=1000, gid=1000 + 9P root remap.
        assert_eq!(
            resolve_guest_user_spec(0, 0, "user"),
            Some(GuestUserSpec {
                name: "user".into(),
                uid: 1000,
                gid: 1000,
                remap_share_root: true,
            })
        );
        // Non-zero host uid/gid is preserved verbatim without root remapping.
        assert_eq!(
            resolve_guest_user_spec(1042, 1042, "Alice"),
            Some(GuestUserSpec {
                name: "alice".into(),
                uid: 1042,
                gid: 1042,
                remap_share_root: false,
            })
        );
        // Explicit root disables non-root drop.
        assert_eq!(resolve_guest_user_spec(0, 0, "root"), None);
    }
}
