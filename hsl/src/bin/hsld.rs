// SPDX-License-Identifier: MIT
//! `hsld` — Haiku Subsystem for Linux background VM daemon.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use hsl::launcher::{VmmCliConfig, VmmCliLauncher};
use hsl::{DEFAULT_SOCKET_PATH, DaemonConfig, HslDaemon};
use hsl_proto::DEFAULT_AGENT_PORT;
use hsl_proto::gui::DEFAULT_GUI_PORT;

#[derive(Parser, Debug)]
#[command(name = "hsld", about = "Haiku Subsystem for Linux background daemon")]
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
    #[arg(long, default_value = "/sbin/hsl-agent")]
    init: String,

    /// Localhost TCP port forwarded to guest `hsl-agent`
    #[arg(long, default_value_t = DEFAULT_AGENT_PORT)]
    agent_port: u16,

    /// Unix socket path for `hsl` clients
    #[arg(long, default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Idle timeout in seconds before auto-shutting down the Linux VM (0 = disable)
    #[arg(long, default_value_t = 60)]
    idle_timeout: u64,

    /// Maximum seconds to wait for `hsl-agent` on cold boot
    #[arg(long, default_value_t = 20)]
    boot_timeout: u64,

    /// Optional path to write `vmm-cli` console/log output
    #[arg(long)]
    vmm_log: Option<PathBuf>,

    /// Connect to `hsl-agent` over Modern VirtIO-Vsock instead of TCP hostfwd
    #[arg(long)]
    vsock: bool,

    /// Do not attach a VirtIO-Net NIC (requires `--vsock`)
    #[arg(long)]
    no_net: bool,

    /// Enable Modern VirtIO-Balloon automatic free-page memory reclamation
    #[arg(long)]
    balloon: bool,

    /// Enable WSLg-style Linux GUI bridge (auto-starts `hsl-gui` and enables `--vsock`)
    #[arg(long)]
    gui: bool,

    /// Path to the Haiku native `hsl-gui` renderer binary
    #[arg(long, default_value = "./hsl-gui")]
    hsl_gui: PathBuf,

    /// VirtIO-Vsock port used by the Linux GUI Wayland bridge
    #[arg(long, default_value_t = DEFAULT_GUI_PORT)]
    gui_port: u16,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let use_vsock = args.vsock || args.gui;
    if args.no_net && !use_vsock {
        anyhow::bail!("--no-net requires --vsock so hsld can reach hsl-agent without a NIC");
    }
    if !(1..=15).contains(&args.cpus) {
        anyhow::bail!("--cpus must be between 1 and 15");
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
    let launcher = Arc::new(VmmCliLauncher::new(VmmCliConfig {
        vmm_cli: args.vmm_cli,
        kernel: args.kernel,
        disk: args.disk,
        memory_mib: args.memory,
        num_cpus: args.cpus,
        share_dir: if args.no_share {
            None
        } else {
            Some(args.share)
        },
        cloud_init: args.cloud_init,
        init_path: args.init,
        host_agent_port: args.agent_port,
        guest_agent_port: DEFAULT_AGENT_PORT,
        net_ctl_socket,
        vsock_socket,
        enable_net: !args.no_net,
        enable_balloon: args.balloon,
        gui_binary: if args.gui { Some(args.hsl_gui) } else { None },
        gui_port: args.gui_port,
        log_file: args.vmm_log,
    }));

    let idle_timeout = if args.idle_timeout == 0 {
        None
    } else {
        Some(Duration::from_secs(args.idle_timeout))
    };

    let daemon = HslDaemon::start(
        DaemonConfig {
            socket_path: args.socket.clone(),
            idle_timeout,
            boot_timeout: Duration::from_secs(args.boot_timeout),
        },
        launcher,
    )?;

    println!("hsld listening on {}", args.socket.display());

    let mut signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
    ])?;
    if let Some(_sig) = signals.forever().next() {
        println!("hsld shutting down...");
    }

    daemon.stop();
    Ok(())
}
