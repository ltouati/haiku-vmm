// SPDX-License-Identifier: MIT
//! `rsld` — Renku Subsystem for Linux background VM daemon.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use rsl::distro::{DistroEntry, DistroRegistry, default_config_dir, managed_disk_path};
use rsl::launcher::{VmmCliConfig, VmmCliLauncher, detect_host_guest_user};
use rsl::provision::{DEFAULT_CACHE_DIR, DEFAULT_DISK_SIZE_GB, Distro, ProvisionConfig};
use rsl::shortcuts::{DEFAULT_DAEMON_AUTOSTART_SCRIPT, write_daemon_autostart_script};
use rsl::{DEFAULT_SOCKET_PATH, DaemonConfig, RslDaemon};
use rsl_proto::DEFAULT_AGENT_PORT;
use rsl_proto::gui::DEFAULT_GUI_PORT;

fn absolutize(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    std::fs::canonicalize(&abs).unwrap_or(abs)
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn discover_binary(explicit: Option<&Path>, name: &str) -> PathBuf {
    if let Some(p) = explicit {
        return absolutize(p);
    }
    for cand in [
        exe_dir().join(name),
        PathBuf::from(".").join(name),
        PathBuf::from("/boot/system/bin").join(name),
        PathBuf::from("/boot/system/data/rsl").join(name),
    ] {
        if cand.is_file() {
            return absolutize(&cand);
        }
    }
    absolutize(&exe_dir().join(name))
}

fn discover_kernel(explicit: Option<&Path>, base_dir: &Path) -> anyhow::Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(absolutize(p));
    }
    let candidates = [
        base_dir.join("kernels/vmlinux-7.3.9"),
        base_dir.join("vmlinux-7.3.9"),
        PathBuf::from("/boot/system/data/rsl/vmlinux-7.3.9"),
        PathBuf::from("/boot/home/config/settings/rsl/vmlinux-7.3.9"),
        base_dir.join("kernels/vmlinux-6.6.14"),
        base_dir.join("vmlinux-6.6.14"),
        PathBuf::from("/boot/system/data/rsl/vmlinux-6.6.14"),
        PathBuf::from("/boot/home/config/settings/rsl/vmlinux-6.6.14"),
    ];
    for c in &candidates {
        if c.is_file() {
            return Ok(absolutize(c));
        }
    }
    // Scan sibling kernels/ directory for any `vmlinux*` file.
    if let Ok(rd) = std::fs::read_dir(base_dir.join("kernels")) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("vmlinux"))
            {
                return Ok(absolutize(&p));
            }
        }
    }
    anyhow::bail!(
        "could not locate Linux kernel image (pass --kernel <path> or place vmlinux-6.6.14 in '{}/kernels/' or '/boot/system/data/rsl/')",
        base_dir.display()
    )
}

#[derive(Parser, Debug)]
#[command(name = "rsld", about = "Renku Subsystem for Linux background daemon")]
struct Args {
    /// Path to the `vmm-cli` binary (auto-discovered next to `rsld` if omitted)
    #[arg(long)]
    vmm_cli: Option<PathBuf>,

    /// Path to the Linux kernel image (auto-discovered if omitted)
    #[arg(short, long)]
    kernel: Option<PathBuf>,

    /// Path to the Linux rootfs disk image (uses default registered distro if omitted)
    #[arg(short, long)]
    disk: Option<PathBuf>,

    /// Guest RAM in MiB (defaults to registered distro setting or 2048 MiB)
    #[arg(long)]
    memory: Option<u64>,

    /// Number of guest vCPUs (1..=15; defaults to registered distro setting or 4)
    #[arg(long)]
    cpus: Option<u8>,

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
    #[arg(long)]
    idle_timeout: Option<u64>,

    /// Maximum seconds to wait for `rsl-agent` on cold boot
    #[arg(long, default_value_t = 20)]
    boot_timeout: u64,

    /// Optional path to write `vmm-cli` console/log output
    #[arg(long)]
    vmm_log: Option<PathBuf>,

    /// Connect to `rsl-agent` over Modern VirtIO-Vsock instead of TCP hostfwd
    #[arg(long)]
    vsock: bool,

    /// Disable VirtIO-Vsock in zero-flag default mode
    #[arg(long)]
    no_vsock: bool,

    /// Do not attach a VirtIO-Net NIC (requires `--vsock`)
    #[arg(long)]
    no_net: bool,

    /// Enable Modern VirtIO-Balloon automatic free-page memory reclamation
    #[arg(long)]
    balloon: bool,

    /// Disable VirtIO-Balloon in zero-flag default mode
    #[arg(long)]
    no_balloon: bool,

    /// Enable WSLg-style Linux GUI bridge (auto-starts `rsl-gui` and enables `--vsock`)
    #[arg(long)]
    gui: bool,

    /// Disable GUI bridge in zero-flag default mode
    #[arg(long)]
    no_gui: bool,

    /// Path to the RenkuOS native `rsl-gui` renderer binary (auto-discovered if omitted)
    #[arg(long)]
    rsl_gui: Option<PathBuf>,

    /// VirtIO-Vsock port used by the Linux GUI Wayland bridge
    #[arg(long, default_value_t = DEFAULT_GUI_PORT)]
    gui_port: u16,

    /// Do not update `/boot/home/config/settings/rsl/start-rsld.sh` for Deskbar auto-start
    #[arg(long)]
    no_save_autostart: bool,

    /// Virtual size in GiB when auto-creating a thin-provisioned QCOW2 disk on first boot
    #[arg(long, default_value_t = DEFAULT_DISK_SIZE_GB)]
    disk_size_gb: u64,

    /// Linux distro to use / auto-download on first boot (`ubuntu`, `ubuntu-latest`, `ubuntu-YY.MM`, `alpine`, or `debian`)
    #[arg(long, default_value = "ubuntu")]
    distro: String,

    /// Optional local Linux rootfs tarball (`.tar.gz`/`.tar.xz`/`.tar`) for offline first-boot creation
    #[arg(long)]
    rootfs_tar: Option<PathBuf>,

    /// Path to bootstrap initramfs (`rsl-bootstrap.cpio.gz`) for first-boot formatting (auto-discovered if omitted)
    #[arg(long)]
    bootstrap_initrd: Option<PathBuf>,

    /// Path to static Linux `rsl-agent` binary installed on first boot (auto-discovered if omitted)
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

    /// Disable guest-to-host command execution (`renku-run`) while keeping `renku-open` and clipboard sync
    #[arg(long)]
    no_host_exec: bool,
}

fn main() -> anyhow::Result<()> {
    // A launch_daemon job starts us without PATH; curl, openssl and renku-run need one.
    rsl::hostenv::ensure_search_path();
    let args = Args::parse();

    let vmm_cli_abs = discover_binary(args.vmm_cli.as_deref(), "vmm-cli");
    let vmm_dir = vmm_cli_abs
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(exe_dir);
    let rsl_gui_abs = discover_binary(args.rsl_gui.as_deref(), "rsl-gui");
    let kernel_abs = discover_kernel(args.kernel.as_deref(), &vmm_dir)?;

    let is_default_socket = args.socket == Path::new(DEFAULT_SOCKET_PATH);
    let config_dir = default_config_dir();
    let use_registry = is_default_socket || args.disk.is_none();

    // Resolve active distro & disk from explicit `--disk` or multi-distro registry.
    let zero_flag_mode = args.disk.is_none();
    let (
        active_distro,
        disk_abs,
        resolved_distro_str,
        resolved_memory,
        resolved_cpus,
        resolved_idle,
        resolved_net,
        resolved_balloon,
        resolved_share,
        resolved_gui,
        resolved_audio,
        resolved_webcam,
        resolved_gpu_3d,
        resolved_docker,
        resolved_disk_gb,
    ) = if let Some(ref explicit_disk) = args.disk {
        let d_abs = absolutize(explicit_disk);
        let mem = args.memory.unwrap_or(512);
        let cpus = args.cpus.unwrap_or(1);
        let idle = args.idle_timeout.unwrap_or(60);
        let mut active_name = String::new();
        if use_registry && !args.no_save_autostart {
            if let Ok(mut reg) = DistroRegistry::load(&config_dir) {
                if let Some(existing) = reg.list().into_iter().find(|e| e.disk_path == d_abs) {
                    active_name = existing.name.clone();
                } else if reg.is_empty() {
                    let name = args.distro.clone();
                    let entry = DistroEntry {
                        name: name.clone(),
                        distro_kind: args.distro.clone(),
                        disk_path: d_abs.clone(),
                        disk_size_gb: args.disk_size_gb,
                        memory_mib: mem,
                        cpus,
                        idle_timeout_secs: idle,
                        enable_net: !args.no_net,
                        enable_balloon: args.balloon,
                        enable_share: !args.no_share,
                        enable_gui: args.gui,
                        enable_audio: args.gui,
                        enable_webcam: false,
                        enable_gpu_3d: false,
                        enable_docker: false,
                    };
                    if reg.upsert(entry, true).is_ok() {
                        let _ = reg.save();
                        active_name = name;
                    }
                }
            }
        } else if use_registry
            && let Ok(reg) = DistroRegistry::load(&config_dir)
            && let Some(existing) = reg.list().into_iter().find(|e| e.disk_path == d_abs)
        {
            active_name = existing.name.clone();
        }
        (
            active_name,
            d_abs,
            args.distro.clone(),
            mem,
            cpus,
            idle,
            !args.no_net,
            args.balloon,
            !args.no_share,
            args.gui,
            args.gui,
            false,
            false,
            false,
            args.disk_size_gb,
        )
    } else {
        // Zero-flag / registry mode: load default distro or bootstrap a default "ubuntu" entry.
        let mut reg = DistroRegistry::load(&config_dir)?;
        let entry = if let Some(def) = reg.default_entry().cloned() {
            def
        } else {
            let name = args.distro.clone();
            let mut e = DistroEntry::new_managed(&config_dir, &name, &args.distro);
            e.disk_path = managed_disk_path(&config_dir, &name);
            e.disk_size_gb = args.disk_size_gb;
            let host_cpus = std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 4) as u8)
                .unwrap_or(2);
            e.cpus = host_cpus;
            reg.upsert(e.clone(), true)?;
            reg.save()?;
            e
        };
        let default_gui = !args.no_gui && (args.gui || (entry.enable_gui && rsl_gui_abs.is_file()));
        (
            entry.name.clone(),
            entry.disk_path.clone(),
            entry.distro_kind.clone(),
            args.memory.unwrap_or(entry.memory_mib),
            args.cpus.unwrap_or(entry.cpus),
            args.idle_timeout.unwrap_or(entry.idle_timeout_secs),
            if args.no_net { false } else { entry.enable_net },
            if args.no_balloon {
                false
            } else {
                args.balloon || entry.enable_balloon
            },
            if args.no_share {
                false
            } else {
                entry.enable_share
            },
            default_gui,
            entry.enable_audio,
            entry.enable_webcam,
            entry.enable_gpu_3d,
            entry.enable_docker,
            entry.disk_size_gb,
        )
    };

    let use_vsock = if zero_flag_mode {
        !args.no_vsock || resolved_gui
    } else {
        args.vsock || resolved_gui
    };
    if !resolved_net && !use_vsock {
        anyhow::bail!("--no-net requires --vsock so rsld can reach rsl-agent without a NIC");
    }
    if !(1..=15).contains(&resolved_cpus) {
        anyhow::bail!("--cpus must be between 1 and 15");
    }
    if !(1..=16_384).contains(&resolved_disk_gb) {
        anyhow::bail!("--disk-size-gb must be between 1 and 16384");
    }
    let distro = Distro::parse(&resolved_distro_str).unwrap_or(Distro::UbuntuLts);

    let share_abs = absolutize(&args.share);
    let cloud_init_abs = args.cloud_init.as_ref().map(|p| absolutize(p));
    let rootfs_tar_abs = args.rootfs_tar.as_ref().map(|p| absolutize(p));
    let bootstrap_initrd_abs =
        discover_binary(args.bootstrap_initrd.as_deref(), "rsl-bootstrap.cpio.gz");
    let rsl_agent_abs = discover_binary(args.rsl_agent.as_deref(), "rsl-agent");
    let wl_demo_cand = vmm_dir.join("wl_demo");
    let wl_demo_abs = wl_demo_cand.is_file().then_some(wl_demo_cand);
    let import_raw_abs = args.import_raw.as_ref().map(|p| absolutize(p));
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
            resolved_memory.to_string(),
            "--cpus".into(),
            resolved_cpus.to_string(),
            "--init".into(),
            args.init.clone(),
            "--agent-port".into(),
            args.agent_port.to_string(),
            "--socket".into(),
            args.socket.to_string_lossy().into_owned(),
            "--idle-timeout".into(),
            resolved_idle.to_string(),
            "--boot-timeout".into(),
            args.boot_timeout.to_string(),
            "--no-save-autostart".into(),
        ];
        if !resolved_share {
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
        if !resolved_net {
            saved_args.push("--no-net".into());
        }
        if resolved_balloon {
            saved_args.push("--balloon".into());
        }
        if resolved_gui {
            saved_args.push("--gui".into());
            saved_args.push("--rsl-gui".into());
            saved_args.push(rsl_gui_abs.to_string_lossy().into_owned());
            saved_args.push("--gui-port".into());
            saved_args.push(args.gui_port.to_string());
        }
        saved_args.push("--disk-size-gb".into());
        saved_args.push(resolved_disk_gb.to_string());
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
        if args.no_host_exec {
            saved_args.push("--no-host-exec".into());
        }
        if let Ok(self_exe) = std::env::current_exe().and_then(std::fs::canonicalize) {
            let _ = write_daemon_autostart_script(
                Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
                &self_exe,
                &saved_args,
            );
        }
    }

    let net_ctl_socket = if !resolved_net {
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
        disk_size_gb: resolved_disk_gb,
        memory_mib: resolved_memory,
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
    let persist_autostart = !args.no_save_autostart || is_default_socket;
    let on_config_updated: Option<rsl::launcher::ConfigUpdatedHook> = if persist_autostart {
        let vmm_cli_p = vmm_cli_abs.clone();
        let kernel_p = kernel_abs.clone();
        let init_p = args.init.clone();
        let agent_port_p = args.agent_port;
        let socket_p = args.socket.clone();
        let boot_timeout_p = args.boot_timeout;
        let cloud_init_p = cloud_init_abs.clone();
        let gui_bin_p = rsl_gui_abs.clone();
        let gui_port_p = args.gui_port;
        let disk_size_gb_p = resolved_disk_gb;
        let distro_p = distro.as_str();
        let bootstrap_p = bootstrap_initrd_abs.clone();
        let rsl_agent_p = rsl_agent_abs.clone();
        let cache_p = cache_dir_abs.clone();
        let rootfs_tar_p = rootfs_tar_abs.clone();
        let import_raw_p = import_raw_abs.clone();
        let user_p = args.user.clone();
        let no_host_exec_p = args.no_host_exec;
        let cfg_dir_p = config_dir.clone();
        Some(Arc::new(move |snap: &rsl_proto::VmConfigSnapshot| {
            // Also persist updated resources to the active distro entry in distros.conf.
            if !snap.active_distro.is_empty()
                && let Ok(mut reg) = DistroRegistry::load(&cfg_dir_p)
                && let Some(mut entry) = reg.get(&snap.active_distro).cloned()
            {
                entry.memory_mib = snap.memory_mib;
                entry.cpus = snap.cpus;
                entry.idle_timeout_secs = snap.idle_timeout_secs;
                entry.enable_net = snap.enable_net;
                entry.enable_balloon = snap.enable_balloon;
                entry.enable_share = snap.enable_share;
                entry.enable_gui = snap.enable_gui;
                entry.enable_audio = snap.enable_audio;
                entry.enable_webcam = snap.enable_webcam;
                entry.enable_gpu_3d = snap.enable_gpu_3d;
                entry.enable_docker = snap.enable_docker;
                if reg.upsert(entry, false).is_ok() {
                    let _ = reg.save();
                }
            }
            let mut saved = vec![
                "--vmm-cli".into(),
                vmm_cli_p.to_string_lossy().into_owned(),
                "--kernel".into(),
                kernel_p.to_string_lossy().into_owned(),
                "--disk".into(),
                snap.disk_path.clone(),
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
            if no_host_exec_p {
                saved.push("--no-host-exec".into());
            }
            if let Ok(self_exe) = std::env::current_exe().and_then(std::fs::canonicalize) {
                let _ = write_daemon_autostart_script(
                    Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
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
        memory_mib: resolved_memory,
        num_cpus: resolved_cpus,
        share_dir: if !resolved_share {
            None
        } else {
            Some(share_abs)
        },
        cloud_init: cloud_init_abs,
        init_path: args.init,
        host_agent_port: args.agent_port,
        guest_agent_port: DEFAULT_AGENT_PORT,
        net_ctl_socket,
        vsock_socket,
        enable_net: resolved_net,
        enable_balloon: resolved_balloon,
        enable_audio: resolved_audio,
        enable_webcam: resolved_webcam,
        enable_gpu_3d: resolved_gpu_3d,
        enable_docker: resolved_docker,
        gui_binary: if resolved_gui {
            Some(rsl_gui_abs)
        } else {
            None
        },
        gui_port: args.gui_port,
        log_file: args.vmm_log,
        provision: Some(provision_cfg),
        guest_user,
        default_share_dir: share_default,
        default_gui_binary: if args.no_gui {
            PathBuf::new()
        } else {
            gui_default
        },
        on_config_updated,
        active_distro,
        config_dir: use_registry.then_some(config_dir),
        allow_host_exec: !args.no_host_exec,
    }));

    let idle_timeout = if resolved_idle == 0 {
        None
    } else {
        Some(Duration::from_secs(resolved_idle))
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
