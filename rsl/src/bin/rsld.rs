// SPDX-License-Identifier: MIT
//! `rsld` — Renku Subsystem for Linux background VM daemon.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use rsl::launcher::{VmmCliConfig, VmmCliLauncher, detect_host_guest_user};
use rsl::provision::{DEFAULT_CACHE_DIR, DEFAULT_DISK_SIZE_GB, Distro, ProvisionConfig};
use rsl::shortcuts::{DEFAULT_DAEMON_AUTOSTART_SCRIPT, write_daemon_autostart_script};
use rsl::{DEFAULT_SOCKET_PATH, DaemonConfig, RslDaemon};
use rsl_proto::DEFAULT_AGENT_PORT;
use rsl_proto::gui::DEFAULT_GUI_PORT;

fn absolutize(p: &PathBuf) -> PathBuf {
    let abs = if p.is_absolute() {
        p.clone()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.clone())
    };
    std::fs::canonicalize(&abs).unwrap_or(abs)
}

#[derive(Parser, Debug)]
#[command(name = "rsld", about = "Renku Subsystem for Linux background daemon")]
struct Args {
    /// Path to the `vmm-cli` binary
    #[arg(long, default_value = "./vmm-cli")]
    vmm_cli: PathBuf,

    /// Path to the Linux kernel image
    #[arg(short, long)]
    kernel: PathBuf,

    /// Path to the Linux rootfs disk image
    #[arg(short, long)]
    disk: PathBuf,

    /// Guest RAM in MiB
    #[arg(long, default_value_t = 512)]
    memory: u64,

    /// Number of guest vCPUs (1..=15)
    #[arg(long, default_value_t = 1)]
    cpus: u8,

    /// Host directory to share via VirtIO-9P (mounted at `/mnt/boot` inside Linux)
    #[arg(long, default_value = "/boot")]
    share: PathBuf,

    /// Disable host directory sharing
    #[arg(long)]
    no_share: bool,

    /// Optional cloud-init seed file or directory
    #[arg(long)]
    cloud_init: Option<PathBuf>,

    /// Linux init binary path
    #[arg(long, default_value = "/sbin/rsl-agent")]
    init: String,

    /// Localhost TCP port forwarded to guest `rsl-agent`
    #[arg(long, default_value_t = DEFAULT_AGENT_PORT)]
    agent_port: u16,

    /// Unix socket path for `rsl` clients
    #[arg(long, default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Idle timeout in seconds before auto-shutting down the Linux VM (0 = disable)
    #[arg(long, default_value_t = 60)]
    idle_timeout: u64,

    /// Maximum seconds to wait for `rsl-agent` on cold boot
    #[arg(long, default_value_t = 20)]
    boot_timeout: u64,

    /// Optional path to write `vmm-cli` console/log output
    #[arg(long)]
    vmm_log: Option<PathBuf>,

    /// Connect to `rsl-agent` over Modern VirtIO-Vsock instead of TCP hostfwd
    #[arg(long)]
    vsock: bool,

    /// Do not attach a VirtIO-Net NIC (requires `--vsock`)
    #[arg(long)]
    no_net: bool,

    /// Enable Modern VirtIO-Balloon automatic free-page memory reclamation
    #[arg(long)]
    balloon: bool,

    /// Enable WSLg-style Linux GUI bridge (auto-starts `rsl-gui` and enables `--vsock`)
    #[arg(long)]
    gui: bool,

    /// Path to the Haiku native `rsl-gui` renderer binary
    #[arg(long, default_value = "./rsl-gui")]
    rsl_gui: PathBuf,

    /// VirtIO-Vsock port used by the Linux GUI Wayland bridge
    #[arg(long, default_value_t = DEFAULT_GUI_PORT)]
    gui_port: u16,

    /// Do not update `/boot/home/config/settings/rsl/start-rsld.sh` for Deskbar auto-start
    #[arg(long)]
    no_save_autostart: bool,

    /// Virtual size in GiB when auto-creating a thin-provisioned QCOW2 disk on first boot
    #[arg(long, default_value_t = DEFAULT_DISK_SIZE_GB)]
    disk_size_gb: u64,

    /// Linux distro to auto-download on first boot if `--disk` does not exist (`ubuntu`, `ubuntu-latest`, `ubuntu-YY.MM`, or `alpine`)
    #[arg(long, default_value = "ubuntu")]
    distro: String,

    /// Optional local Linux rootfs tarball (`.tar.gz`/`.tar.xz`/`.tar`) for offline first-boot creation
    #[arg(long)]
    rootfs_tar: Option<PathBuf>,

    /// Path to bootstrap initramfs (`rsl-bootstrap.cpio.gz`) for first-boot formatting (defaults next to `vmm-cli`)
    #[arg(long)]
    bootstrap_initrd: Option<PathBuf>,

    /// Path to static Linux `rsl-agent` binary installed on first boot (defaults next to `vmm-cli`)
    #[arg(long)]
    rsl_agent: Option<PathBuf>,

    /// Optional raw `.ext4` image to import into a thin-provisioned QCOW2 if `--disk` does not exist
    #[arg(long)]
    import_raw: Option<PathBuf>,

    /// Cache directory for downloaded Linux rootfs tarballs
    #[arg(long, default_value = DEFAULT_CACHE_DIR)]
    cache_dir: PathBuf,

    /// Default Linux username for `rsl` sessions (defaults to host `$USER`; pass `root` to stay root)
    #[arg(long)]
    user: Option<String>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let use_vsock = args.vsock || args.gui;
    if args.no_net && !use_vsock {
        anyhow::bail!("--no-net requires --vsock so rsld can reach rsl-agent without a NIC");
    }
    if !(1..=15).contains(&args.cpus) {
        anyhow::bail!("--cpus must be between 1 and 15");
    }
    if !(1..=16_384).contains(&args.disk_size_gb) {
        anyhow::bail!("--disk-size-gb must be between 1 and 16384");
    }
    let distro = Distro::parse(&args.distro)?;

    let vmm_cli_abs = absolutize(&args.vmm_cli);
    let vmm_dir = vmm_cli_abs
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let kernel_abs = absolutize(&args.kernel);
    let disk_abs = absolutize(&args.disk);
    let share_abs = absolutize(&args.share);
    let rsl_gui_abs = absolutize(&args.rsl_gui);
    let cloud_init_abs = args.cloud_init.as_ref().map(absolutize);
    let rootfs_tar_abs = args.rootfs_tar.as_ref().map(absolutize);
    let bootstrap_initrd_abs = args
        .bootstrap_initrd
        .as_ref()
        .map(absolutize)
        .unwrap_or_else(|| vmm_dir.join("rsl-bootstrap.cpio.gz"));
    let rsl_agent_abs = args
        .rsl_agent
        .as_ref()
        .map(absolutize)
        .unwrap_or_else(|| vmm_dir.join("rsl-agent"));
    let wl_demo_cand = vmm_dir.join("wl_demo");
    let wl_demo_abs = wl_demo_cand.is_file().then_some(wl_demo_cand);
    let import_raw_abs = args.import_raw.as_ref().map(absolutize);
    let cache_dir_abs = absolutize(&args.cache_dir);

    if !args.no_save_autostart {
        let mut saved_args = vec![
            "--vmm-cli".into(),
            vmm_cli_abs.to_string_lossy().into_owned(),
            "--kernel".into(),
            kernel_abs.to_string_lossy().into_owned(),
            "--disk".into(),
            disk_abs.to_string_lossy().into_owned(),
            "--memory".into(),
            args.memory.to_string(),
            "--cpus".into(),
            args.cpus.to_string(),
            "--init".into(),
            args.init.clone(),
            "--agent-port".into(),
            args.agent_port.to_string(),
            "--socket".into(),
            args.socket.to_string_lossy().into_owned(),
            "--idle-timeout".into(),
            args.idle_timeout.to_string(),
            "--boot-timeout".into(),
            args.boot_timeout.to_string(),
            "--no-save-autostart".into(),
        ];
        if args.no_share {
            saved_args.push("--no-share".into());
        } else {
            saved_args.push("--share".into());
            saved_args.push(share_abs.to_string_lossy().into_owned());
        }
        if let Some(ci) = cloud_init_abs.as_ref() {
            saved_args.push("--cloud-init".into());
            saved_args.push(ci.to_string_lossy().into_owned());
        }
        if use_vsock {
            saved_args.push("--vsock".into());
        }
        if args.no_net {
            saved_args.push("--no-net".into());
        }
        if args.balloon {
            saved_args.push("--balloon".into());
        }
        if args.gui {
            saved_args.push("--gui".into());
            saved_args.push("--rsl-gui".into());
            saved_args.push(rsl_gui_abs.to_string_lossy().into_owned());
            saved_args.push("--gui-port".into());
            saved_args.push(args.gui_port.to_string());
        }
        saved_args.push("--disk-size-gb".into());
        saved_args.push(args.disk_size_gb.to_string());
        saved_args.push("--distro".into());
        saved_args.push(distro.as_str());
        saved_args.push("--bootstrap-initrd".into());
        saved_args.push(bootstrap_initrd_abs.to_string_lossy().into_owned());
        saved_args.push("--rsl-agent".into());
        saved_args.push(rsl_agent_abs.to_string_lossy().into_owned());
        saved_args.push("--cache-dir".into());
        saved_args.push(cache_dir_abs.to_string_lossy().into_owned());
        if let Some(rt) = rootfs_tar_abs.as_ref() {
            saved_args.push("--rootfs-tar".into());
            saved_args.push(rt.to_string_lossy().into_owned());
        }
        if let Some(ir) = import_raw_abs.as_ref() {
            saved_args.push("--import-raw".into());
            saved_args.push(ir.to_string_lossy().into_owned());
        }
        if let Some(u) = args.user.as_ref() {
            saved_args.push("--user".into());
            saved_args.push(u.clone());
        }
        if let Ok(self_exe) = std::env::current_exe().and_then(std::fs::canonicalize) {
            let _ = write_daemon_autostart_script(
                std::path::Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
                &self_exe,
                &saved_args,
            );
        }
    }

    let net_ctl_socket = if args.no_net {
        None
    } else {
        Some(args.socket.with_extension("netctl.sock"))
    };
    let vsock_socket = if use_vsock {
        Some(args.socket.with_extension("vsock.sock"))
    } else {
        None
    };
    let provision_cfg = ProvisionConfig {
        vmm_cli: vmm_cli_abs.clone(),
        kernel: kernel_abs.clone(),
        disk: disk_abs.clone(),
        disk_size_gb: args.disk_size_gb,
        memory_mib: args.memory,
        distro: distro.clone(),
        rootfs_tar: rootfs_tar_abs.clone(),
        bootstrap_initrd: bootstrap_initrd_abs.clone(),
        rsl_agent: rsl_agent_abs.clone(),
        wl_demo: wl_demo_abs,
        import_raw: import_raw_abs.clone(),
        cache_dir: cache_dir_abs.clone(),
        log_file: args.vmm_log.clone(),
    };
    let guest_user = detect_host_guest_user(args.user.as_deref());
    let share_default = share_abs.clone();
    let gui_default = rsl_gui_abs.clone();
    let persist_autostart =
        !args.no_save_autostart || args.socket == std::path::Path::new(rsl::DEFAULT_SOCKET_PATH);
    let on_config_updated: Option<rsl::launcher::ConfigUpdatedHook> =
        if persist_autostart {
            let vmm_cli_p = vmm_cli_abs.clone();
            let kernel_p = kernel_abs.clone();
            let disk_p = disk_abs.clone();
            let init_p = args.init.clone();
            let agent_port_p = args.agent_port;
            let socket_p = args.socket.clone();
            let boot_timeout_p = args.boot_timeout;
            let cloud_init_p = cloud_init_abs.clone();
            let gui_bin_p = rsl_gui_abs.clone();
            let gui_port_p = args.gui_port;
            let disk_size_gb_p = args.disk_size_gb;
            let distro_p = distro.as_str();
            let bootstrap_p = bootstrap_initrd_abs.clone();
            let rsl_agent_p = rsl_agent_abs.clone();
            let cache_p = cache_dir_abs.clone();
            let rootfs_tar_p = rootfs_tar_abs.clone();
            let import_raw_p = import_raw_abs.clone();
            let user_p = args.user.clone();
            Some(Arc::new(move |snap: &rsl_proto::VmConfigSnapshot| {
                let mut saved = vec![
                    "--vmm-cli".into(),
                    vmm_cli_p.to_string_lossy().into_owned(),
                    "--kernel".into(),
                    kernel_p.to_string_lossy().into_owned(),
                    "--disk".into(),
                    disk_p.to_string_lossy().into_owned(),
                    "--memory".into(),
                    snap.memory_mib.to_string(),
                    "--cpus".into(),
                    snap.cpus.to_string(),
                    "--init".into(),
                    init_p.clone(),
                    "--agent-port".into(),
                    agent_port_p.to_string(),
                    "--socket".into(),
                    socket_p.to_string_lossy().into_owned(),
                    "--idle-timeout".into(),
                    snap.idle_timeout_secs.to_string(),
                    "--boot-timeout".into(),
                    boot_timeout_p.to_string(),
                    "--no-save-autostart".into(),
                ];
                if snap.enable_share && !snap.share_path.is_empty() {
                    saved.push("--share".into());
                    saved.push(snap.share_path.clone());
                } else {
                    saved.push("--no-share".into());
                }
                if let Some(ci) = cloud_init_p.as_ref() {
                    saved.push("--cloud-init".into());
                    saved.push(ci.to_string_lossy().into_owned());
                }
                if use_vsock || snap.enable_gui {
                    saved.push("--vsock".into());
                }
                if !snap.enable_net {
                    saved.push("--no-net".into());
                }
                if snap.enable_balloon {
                    saved.push("--balloon".into());
                }
                if snap.enable_gui {
                    saved.push("--gui".into());
                    saved.push("--rsl-gui".into());
                    saved.push(gui_bin_p.to_string_lossy().into_owned());
                    saved.push("--gui-port".into());
                    saved.push(gui_port_p.to_string());
                }
                saved.push("--disk-size-gb".into());
                saved.push(disk_size_gb_p.to_string());
                saved.push("--distro".into());
                saved.push(distro_p.clone());
                saved.push("--bootstrap-initrd".into());
                saved.push(bootstrap_p.to_string_lossy().into_owned());
                saved.push("--rsl-agent".into());
                saved.push(rsl_agent_p.to_string_lossy().into_owned());
                saved.push("--cache-dir".into());
                saved.push(cache_p.to_string_lossy().into_owned());
                if let Some(rt) = rootfs_tar_p.as_ref() {
                    saved.push("--rootfs-tar".into());
                    saved.push(rt.to_string_lossy().into_owned());
                }
                if let Some(ir) = import_raw_p.as_ref() {
                    saved.push("--import-raw".into());
                    saved.push(ir.to_string_lossy().into_owned());
                }
                if let Some(u) = user_p.as_ref() {
                    saved.push("--user".into());
                    saved.push(u.clone());
                }
                if let Ok(self_exe) = std::env::current_exe().and_then(std::fs::canonicalize) {
                    let _ = write_daemon_autostart_script(
                        std::path::Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
                        &self_exe,
                        &saved,
                    );
                }
            }))
        } else {
            None
        };

    let launcher = Arc::new(VmmCliLauncher::new(VmmCliConfig {
        vmm_cli: vmm_cli_abs,
        kernel: kernel_abs,
        disk: disk_abs,
        memory_mib: args.memory,
        num_cpus: args.cpus,
        share_dir: if args.no_share { None } else { Some(share_abs) },
        cloud_init: cloud_init_abs,
        init_path: args.init,
        host_agent_port: args.agent_port,
        guest_agent_port: DEFAULT_AGENT_PORT,
        net_ctl_socket,
        vsock_socket,
        enable_net: !args.no_net,
        enable_balloon: args.balloon,
        gui_binary: if args.gui { Some(rsl_gui_abs) } else { None },
        gui_port: args.gui_port,
        log_file: args.vmm_log,
        provision: Some(provision_cfg),
        guest_user,
        default_share_dir: share_default,
        default_gui_binary: gui_default,
        on_config_updated,
    }));

    let idle_timeout = if args.idle_timeout == 0 {
        None
    } else {
        Some(Duration::from_secs(args.idle_timeout))
    };

    let daemon = RslDaemon::start(
        DaemonConfig {
            socket_path: args.socket.clone(),
            idle_timeout,
            boot_timeout: Duration::from_secs(args.boot_timeout),
        },
        launcher,
    )?;

    println!("rsld listening on {}", args.socket.display());

    let mut signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
    ])?;
    if let Some(_sig) = signals.forever().next() {
        println!("rsld shutting down...");
    }

    daemon.stop();
    Ok(())
}
