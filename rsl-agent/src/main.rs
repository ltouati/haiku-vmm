// SPDX-License-Identifier: MIT
//! `rsl-agent` — Linux guest daemon (and optional PID 1 `/init` bootstrapper) for RSL.

use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use rsl_agent::{AgentServer, PreExecCreds};
use rsl_agent::user::{self, GuestUser};
#[cfg(target_os = "linux")]
use rsl_agent::wayland::{
    DEFAULT_WAYLAND_DISPLAY, DEFAULT_XDG_RUNTIME_DIR, GuiHostEndpoint, WaylandBridge,
};
use rsl_proto::gui::DEFAULT_GUI_PORT;
use rsl_proto::{DEFAULT_AGENT_PORT, DEFAULT_HOST_MOUNT};

fn run_best_effort(prog: &str, args: &[&str]) {
    let _ = Command::new(prog).args(args).status();
}

const RESIZE_THRESHOLD_BYTES: u64 = 128 * 1024 * 1024;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn should_resize_root(block_bytes: u64, fs_bytes: u64) -> bool {
    // ext4 reserves ~2-3% of raw partition size for superblocks, inode tables,
    // and journal, so `statvfs.f_blocks` is naturally ~97% of `block_bytes`.
    // Only trigger online resize2fs when >8% AND >128 MiB of the block device is unused.
    let min_expected_fs = (block_bytes / 100).saturating_mul(92);
    block_bytes > fs_bytes.saturating_add(RESIZE_THRESHOLD_BYTES) && fs_bytes < min_expected_fs
}

#[cfg(target_os = "linux")]
fn maybe_auto_resize_root() {
    let Ok(sectors_str) = fs::read_to_string("/sys/block/vda/size") else {
        return;
    };
    let Ok(sectors) = sectors_str.trim().parse::<u64>() else {
        return;
    };
    let Some(block_bytes) = sectors.checked_mul(512) else {
        return;
    };

    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let root_c = c"/";
    if unsafe { libc::statvfs(root_c.as_ptr(), &raw mut st) } != 0 {
        return;
    }
    let fs_bytes = (st.f_blocks as u64).saturating_mul(st.f_frsize as u64);
    if !should_resize_root(block_bytes, fs_bytes) {
        return;
    }

    let resize_bin = ["/sbin/resize2fs", "/usr/sbin/resize2fs"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("resize2fs");
    eprintln!(
        "rsl-agent: expanding root ext4 online ({} MiB -> {} MiB)...",
        fs_bytes / (1024 * 1024),
        block_bytes / (1024 * 1024)
    );
    match Command::new(resize_bin).arg("/dev/vda").status() {
        Ok(s) if s.success() => eprintln!("rsl-agent: online rootfs resize complete"),
        Ok(s) => eprintln!("rsl-agent: resize2fs exited with {s}"),
        Err(e) => eprintln!("rsl-agent: resize2fs skipped ({e})"),
    }
}

#[cfg(not(target_os = "linux"))]
fn maybe_auto_resize_root() {}

#[cfg(target_os = "linux")]
fn configure_guest_network_native() {
    use std::mem::zeroed;
    use std::net::Ipv4Addr;

    fn make_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr {
        let mut sa: libc::sockaddr_in = unsafe { zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        };
        unsafe { std::mem::transmute(sa) }
    }

    fn set_iface_ip_and_up(fd: libc::c_int, name: &str, ip: Ipv4Addr, mask: Ipv4Addr) -> bool {
        let mut ifr: libc::ifreq = unsafe { zeroed() };
        for (i, b) in name.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }
        ifr.ifr_ifru.ifru_addr = make_sockaddr_in(ip);
        if unsafe { libc::ioctl(fd, libc::SIOCSIFADDR as libc::Ioctl, &raw mut ifr) } != 0 {
            return false;
        }
        ifr.ifr_ifru.ifru_netmask = make_sockaddr_in(mask);
        let _ = unsafe { libc::ioctl(fd, libc::SIOCSIFNETMASK as libc::Ioctl, &raw mut ifr) };
        if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as libc::Ioctl, &raw mut ifr) } == 0 {
            let flags = unsafe { ifr.ifr_ifru.ifru_flags };
            ifr.ifr_ifru.ifru_flags = flags | (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            let _ = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as libc::Ioctl, &raw mut ifr) };
        }
        true
    }

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return;
    }

    let _ = set_iface_ip_and_up(
        fd,
        "lo",
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(255, 0, 0, 0),
    );

    if set_iface_ip_and_up(
        fd,
        "eth0",
        Ipv4Addr::new(10, 0, 2, 15),
        Ipv4Addr::new(255, 255, 255, 0),
    ) {
        let mut rt: libc::rtentry = unsafe { zeroed() };
        rt.rt_dst = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
        rt.rt_genmask = make_sockaddr_in(Ipv4Addr::UNSPECIFIED);
        rt.rt_gateway = make_sockaddr_in(Ipv4Addr::new(10, 0, 2, 2));
        rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
        let _ = unsafe { libc::ioctl(fd, libc::SIOCADDRT as libc::Ioctl, &raw mut rt) };
    }

    unsafe {
        libc::close(fd);
    }
}

#[cfg(not(target_os = "linux"))]
fn configure_guest_network_native() {}

/// Minimal PID 1 Linux guest bootstrap: mount virtual filesystems, configure `eth0`
/// for `UserNetBackend` (`10.0.2.15/24`, gw `10.0.2.2`, dns `10.0.2.3`), mount
/// the RenkuOS VirtIO-9P host drive at `/mnt/boot`, and ensure the configured non-root
/// Linux user exists if `rsl.user=<name>:<uid>:<gid>` is present on `/proc/cmdline`.
fn bootstrap_guest_init() -> Option<GuestUser> {
    let _ = fs::create_dir_all("/proc");
    let _ = fs::create_dir_all("/sys");
    let _ = fs::create_dir_all("/dev/pts");
    let _ = fs::create_dir_all("/dev/shm");
    let _ = fs::create_dir_all("/tmp");
    let _ = fs::create_dir_all("/tmp/.X11-unix");
    let _ = fs::create_dir_all("/run/user/0");
    let _ = fs::create_dir_all(DEFAULT_HOST_MOUNT);

    run_best_effort("mount", &["-t", "proc", "proc", "/proc"]);
    run_best_effort("mount", &["-t", "sysfs", "sysfs", "/sys"]);
    let _ = fs::create_dir_all("/sys/fs/cgroup");
    run_best_effort("mount", &["-t", "cgroup2", "cgroup2", "/sys/fs/cgroup"]);
    run_best_effort("mount", &["-t", "devpts", "devpts", "/dev/pts"]);
    run_best_effort("mount", &["-t", "tmpfs", "tmpfs", "/dev/shm"]);
    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        for (target, link) in [
            ("/proc/self/fd", "/dev/fd"),
            ("/proc/self/fd/0", "/dev/stdin"),
            ("/proc/self/fd/1", "/dev/stdout"),
            ("/proc/self/fd/2", "/dev/stderr"),
        ] {
            if !Path::new(link).exists() {
                let _ = symlink(target, link);
            }
        }
    }
    maybe_auto_resize_root();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions("/run/user/0", fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions("/tmp/.X11-unix", fs::Permissions::from_mode(0o1777));
    }

    configure_guest_network_native();
    let _ = fs::write("/etc/resolv.conf", "nameserver 10.0.2.3\n");

    // Prefer VirtIO-FS (FUSE v7) for 5-10x faster host I/O; fall back to VirtIO-9P if unavailable.
    let virtiofs_ok = Command::new("mount")
        .args(["-t", "virtiofs", "host", DEFAULT_HOST_MOUNT])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !virtiofs_ok {
        run_best_effort(
            "mount",
            &[
                "-t",
                "9p",
                "-o",
                "trans=virtio,version=9p2000.L,msize=512000,cache=loose",
                "host",
                DEFAULT_HOST_MOUNT,
            ],
        );
    }

    // Bind-mount RenkuOS `/boot/home` at `/boot/home` inside Linux so paths like
    // `/boot/home/Desktop` work identically in both RenkuOS and Linux.
    let host_home_src = format!("{DEFAULT_HOST_MOUNT}/home");
    let host_home_target = if bind_mount_dir(&host_home_src, "/boot/home") {
        Path::new("/boot/home")
    } else {
        Path::new(&host_home_src)
    };

    maybe_self_update_from_host();

    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if let Some(spec) = user::parse_cmdline_user(&cmdline) {
        match user::ensure_user_in_root(Path::new("/"), &spec) {
            Ok(resolved) => {
                if host_home_target.is_dir() {
                    user::ensure_host_home_symlinks(
                        &resolved.home,
                        host_home_target,
                        resolved.uid,
                        resolved.gid,
                    );
                }
                eprintln!(
                    "rsl-agent: default user '{}' (uid={}, gid={}, home={})",
                    resolved.name,
                    resolved.uid,
                    resolved.gid,
                    resolved.home.display()
                );
                return Some(resolved);
            }
            Err(e) => {
                eprintln!("rsl-agent: failed to ensure user '{}': {e}", spec.name);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn bind_mount_dir(src: &str, dst: &str) -> bool {
    let Ok(src_meta) = fs::symlink_metadata(src) else {
        return false;
    };
    if !src_meta.is_dir() {
        return false;
    }
    match fs::symlink_metadata(dst) {
        Ok(dst_meta) => {
            if !dst_meta.is_dir() {
                return false;
            }
        }
        Err(_) => {
            if fs::create_dir_all(dst).is_err() {
                return false;
            }
        }
    }
    let (Ok(c_src), Ok(c_dst)) = (
        std::ffi::CString::new(src),
        std::ffi::CString::new(dst),
    ) else {
        return false;
    };
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc == 0 {
        return true;
    }
    Command::new("mount")
        .args(["--bind", src, dst])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(target_os = "linux"))]
fn bind_mount_dir(_src: &str, _dst: &str) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn poweroff_guest() {
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
}

#[cfg(not(target_os = "linux"))]
fn poweroff_guest() {}

/// When running as PID 1, fork a child (PID 2) to run `AgentServer` while PID 1
/// reaps all reparented orphan zombies via `waitpid(-1)` and powers off the VM
/// cleanly once PID 2 exits.
#[cfg(target_os = "linux")]
fn run_pid1_reaper_if_needed() -> bool {
    if std::process::id() != 1 {
        return false;
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        // Child (PID 2): proceed to run AgentServer normally.
        return false;
    }
    // Parent (PID 1): reap every zombie until our agent child exits.
    loop {
        let mut status: libc::c_int = 0;
        let reaped = unsafe { libc::waitpid(-1, &raw mut status, 0) };
        if reaped == pid {
            break;
        }
        if reaped < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
    poweroff_guest();
    true
}

#[cfg(not(target_os = "linux"))]
fn run_pid1_reaper_if_needed() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn maybe_autostart_docker() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    let init_script = Path::new("/etc/init.d/docker");
    let Ok(meta) = fs::metadata(init_script) else {
        return;
    };
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return;
    }
    let sock = Path::new("/var/run/docker.sock");
    if UnixStream::connect(sock).is_ok() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("rsl-docker-autostart".into())
        .spawn(|| {
            let _ = fs::remove_file("/var/run/docker.sock");
            let _ = fs::remove_file("/var/run/docker.pid");
            let _ = Command::new("/etc/init.d/docker")
                .arg("start")
                .env(
                    "PATH",
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                )
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        });
}

#[cfg(not(target_os = "linux"))]
fn maybe_autostart_docker() {}

fn main() -> std::io::Result<()> {
    let raw_args: Vec<String> = env::args().collect();
    if let Some(code) = rsl_agent::interop::maybe_dispatch_multicall(&raw_args) {
        std::process::exit(code);
    }

    let mut listen_addr = format!("0.0.0.0:{DEFAULT_AGENT_PORT}");
    let mut init_mode = std::process::id() == 1;
    let mut enable_gui = true;
    let mut gui_port: u32 = u32::from(DEFAULT_GUI_PORT);
    let mut vsock_only = false;
    let mut allow_any_peer = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--init" => init_mode = true,
            "--no-gui" => enable_gui = false,
            "--vsock-only" => vsock_only = true,
            "--allow-any-peer" => allow_any_peer = true,
            "--gui-port" => {
                if let Some(p) = args.next()
                    && let Ok(parsed) = p.parse::<u32>()
                {
                    gui_port = parsed;
                }
            }
            "--listen" => {
                if let Some(a) = args.next() {
                    listen_addr = a;
                }
            }
            _ => {}
        }
    }

    let default_user = if init_mode {
        let u = bootstrap_guest_init();
        let agent_bin = env::current_exe().unwrap_or_else(|_| PathBuf::from("/sbin/rsl-agent"));
        rsl_agent::interop::install_guest_interop_shims(&agent_bin);
        if run_pid1_reaper_if_needed() {
            return Ok(());
        }
        u
    } else {
        None
    };

    // Read `/proc/cmdline` AFTER `bootstrap_guest_init()` has mounted `/proc`.
    if init_mode {
        if let Ok(cmdline) = fs::read_to_string("/proc/cmdline")
            && cmdline
                .split_whitespace()
                .any(|tok| tok == "rsl.vsock_only=1")
        {
            vsock_only = true;
        }
        if rsl_agent::features::GuestFeatures::from_proc_cmdline().docker {
            maybe_autostart_docker();
        }
    }

    #[cfg(target_os = "linux")]
    let xdg_runtime_dir = default_user
        .as_ref()
        .map(|u| PathBuf::from(format!("/run/user/{}", u.uid)))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_XDG_RUNTIME_DIR));

    #[cfg(target_os = "linux")]
    let guest_features = rsl_agent::features::GuestFeatures::from_proc_cmdline();
    #[cfg(target_os = "linux")]
    let enable_gui = enable_gui && guest_features.gui;
    #[cfg(target_os = "linux")]
    if init_mode {
        rsl_agent::features::spawn_feature_provisioner(guest_features);
    }

    #[cfg(target_os = "linux")]
    let _wayland_bridge: Option<WaylandBridge> = if enable_gui {
        let sock_path = xdg_runtime_dir.join(DEFAULT_WAYLAND_DISPLAY);
        match WaylandBridge::start(sock_path.clone(), GuiHostEndpoint::Vsock { port: gui_port }) {
            Ok(b) => {
                if let Some(ref u) = default_user {
                    use std::ffi::CString;
                    use std::os::unix::ffi::OsStrExt;
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(c) = CString::new(sock_path.as_os_str().as_bytes()) {
                        unsafe {
                            let _ =
                                libc::chown(c.as_ptr(), u.uid as libc::uid_t, u.gid as libc::gid_t);
                        }
                    }
                    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
                }
                eprintln!(
                    "rsl-agent Wayland bridge listening on {} -> AF_VSOCK port {gui_port}",
                    sock_path.display()
                );
                Some(b)
            }
            Err(e) => {
                eprintln!("rsl-agent Wayland bridge disabled: {e}");
                None
            }
        }
    } else {
        None
    };

    // When hardware VirtIO-Snd (/dev/snd/pcmC0D0p) is present, Linux apps (including Chrome)
    // play directly through ALSA dmix -> virtio-snd without needing a FIFO bridge or PulseAudio.
    // Fall back to AudioFifoBridge (+ optional PulseAudio) only on kernels without virtio-snd.
    #[cfg(target_os = "linux")]
    let has_hw_snd = rsl_agent::interop::has_hardware_sound_card();
    #[cfg(target_os = "linux")]
    if has_hw_snd {
        let _ = fs::remove_dir_all(xdg_runtime_dir.join("pulse"));
    }

    #[cfg(target_os = "linux")]
    let mut _audio_fifo: Option<rsl_agent::interop::AudioFifoBridge> =
        if !has_hw_snd && guest_features.audio && (init_mode || enable_gui) {
            match rsl_agent::interop::AudioFifoBridge::start(PathBuf::from(
                rsl_agent::interop::DEFAULT_AUDIO_FIFO_PATH,
            )) {
                Ok(b) => Some(b),
                Err(e) => {
                    eprintln!("rsl-agent audio FIFO bridge disabled: {e}");
                    None
                }
            }
        } else {
            None
        };

    // If PulseAudio is installed, auto-start a lightweight user PulseAudio server routing
    // real-time mixed 48 kHz stereo PCM into `/run/rsl-audio.pcm` (used by Chrome's sandboxed
    // AudioService and all PulseAudio-native Linux apps).
    #[cfg(target_os = "linux")]
    let mut pulseaudio_child: Option<Child> =
        if _audio_fifo.is_some() && Path::new("/usr/bin/pulseaudio").exists() {
            use std::os::unix::process::CommandExt;
            let pulse_dir = xdg_runtime_dir.join("pulse");
            let _ = fs::create_dir_all(&pulse_dir);
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&pulse_dir, fs::Permissions::from_mode(0o700));
            }
            if let Some(ref u) = default_user {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                if let Ok(c) = CString::new(pulse_dir.as_os_str().as_bytes()) {
                    unsafe {
                        let _ = libc::chown(c.as_ptr(), u.uid as libc::uid_t, u.gid as libc::gid_t);
                    }
                }
            }
            let pulse_sock = pulse_dir.join("native");
            let _ = fs::remove_file(&pulse_sock);
            let mut pa_cmd = Command::new("/usr/bin/pulseaudio");
            pa_cmd
                .args([
                    "--daemonize=no",
                    "--disallow-exit",
                    "--exit-idle-time=-1",
                    "--disable-shm=yes",
                    "-n",
                    "--load",
                    &format!(
                        "module-native-protocol-unix auth-anonymous=1 socket={}",
                        pulse_sock.display()
                    ),
                    "--load",
                    &format!(
                        "module-pipe-sink file={} format=s16le rate=48000 channels=2 sink_name=rsl_sink use_system_clock_for_timing=yes",
                        rsl_agent::interop::DEFAULT_AUDIO_FIFO_PATH
                    ),
                ]);
            if Path::new("/dev/snd/pcmC0D0c").exists() {
                pa_cmd.args([
                    "--load",
                    "module-alsa-source device=hw:0,0 format=s16le rate=48000 channels=2 tsched=0 source_name=rsl_mic source_properties=device.description=RSL_Microphone",
                ]);
            }
            pa_cmd
                .args(["--load", "module-suspend-on-idle timeout=1"])
                .env("XDG_RUNTIME_DIR", &xdg_runtime_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(ref u) = default_user {
                pa_cmd.env("HOME", &u.home).env("USER", &u.name);
                if let Some(creds) = PreExecCreds::from_user(u) {
                    // SAFETY: `PreExecCreds::apply` uses only async-signal-safe syscalls.
                    unsafe {
                        pa_cmd.pre_exec(move || creds.apply());
                    }
                }
            }
            pa_cmd.spawn().ok()
        } else {
            None
        };

    // If built-in v4l2loopback (/dev/video0) is present, start the on-demand webcam bridge
    // streaming frames from RenkuOS Media Kit (BMediaRecorder) over AF_VSOCK port 20003.
    #[cfg(target_os = "linux")]
    let mut _systemd_child = if init_mode {
        maybe_start_systemd()
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    if init_mode {
        // Periodic background fstrim so thin QCOW2 disks automatically reclaim freed blocks.
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(20));
            loop {
                let _ = Command::new("fstrim")
                    .arg("/")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                std::thread::sleep(std::time::Duration::from_secs(900));
            }
        });
    }

    #[cfg(target_os = "linux")]
    let mut _ssh_agent_bridge = if init_mode {
        let owner = default_user.as_ref().map(|u| (u.uid, u.gid));
        rsl_agent::interop::SshAgentGuestBridge::start(
            PathBuf::from(rsl_agent::interop::DEFAULT_SSH_AGENT_GUEST_SOCK),
            owner,
        )
        .ok()
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let mut _video_bridge: Option<rsl_agent::video::VideoBridge> =
        if guest_features.webcam && (init_mode || enable_gui) && Path::new("/dev/video0").exists() {
            match rsl_agent::video::VideoBridge::start(PathBuf::from("/dev/video0")) {
                Ok(b) => Some(b),
                Err(e) => {
                    eprintln!("rsl-agent video bridge disabled: {e}");
                    None
                }
            }
        } else {
            None
        };

    #[cfg(target_os = "linux")]
    let mut xwayland_child: Option<Child> =
        if _wayland_bridge.is_some() && Path::new("/usr/bin/Xwayland").exists() {
            use std::os::unix::process::CommandExt;
            // Remove stale X0 lock/socket left on the persistent root disk from a previous boot.
            let _ = std::fs::remove_file("/tmp/.X0-lock");
            let _ = std::fs::remove_file("/tmp/.X11-unix/X0");
            let wm_pair = std::os::unix::net::UnixStream::pair().ok();
            let mut xw_cmd = Command::new("/usr/bin/Xwayland");
            xw_cmd.args([":0", "-rootless", "-noreset", "-nolisten", "tcp"]);
            let wm_child_fd = wm_pair.as_ref().map(|(_, child_s)| {
                use std::os::fd::AsRawFd;
                let fd = child_s.as_raw_fd();
                xw_cmd.arg("-wm").arg(fd.to_string());
                fd
            });
            xw_cmd
                .env("XDG_RUNTIME_DIR", &xdg_runtime_dir)
                .env("WAYLAND_DISPLAY", DEFAULT_WAYLAND_DISPLAY)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let creds = default_user.as_ref().and_then(|u| {
                xw_cmd.env("HOME", &u.home).env("USER", &u.name);
                PreExecCreds::from_user(u)
            });
            if creds.is_some() || wm_child_fd.is_some() {
                // SAFETY: only async-signal-safe syscalls (`fcntl`, `setgid`, `setuid`).
                unsafe {
                    xw_cmd.pre_exec(move || {
                        if let Some(fd) = wm_child_fd {
                            let flags = libc::fcntl(fd, libc::F_GETFD);
                            if flags >= 0 {
                                libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                            }
                        }
                        if let Some(c) = creds {
                            c.apply()?;
                        }
                        Ok(())
                    });
                }
            }
            let child = xw_cmd.spawn().ok();
            if child.is_some()
                && let Some((parent_s, _child_s)) = wm_pair
            {
                spawn_xwayland_composite_redirector(parent_s);
            }
            child
        } else {
            None
        };

    // In guest init mode, restrict TCP fallback strictly to the host UserNetBackend gateway
    // (`10.0.2.2`) so unprivileged guest processes cannot connect to `127.0.0.1:19999` to run
    // commands as root; when `rsl.vsock_only=1` is set, skip binding TCP entirely.
    let allowed_tcp_peer = if init_mode && !allow_any_peer {
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)))
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let base_server = if vsock_only {
        match AgentServer::bind_vsock_only(u32::from(DEFAULT_AGENT_PORT)) {
            Ok(srv) => srv,
            Err(e) => {
                eprintln!("rsl-agent: AF_VSOCK bind failed ({e}), falling back to TCP");
                AgentServer::bind(&listen_addr)?
                    .with_allowed_tcp_peer(allowed_tcp_peer)
                    .with_vsock_port(u32::from(DEFAULT_AGENT_PORT))
            }
        }
    } else {
        AgentServer::bind(&listen_addr)?
            .with_allowed_tcp_peer(allowed_tcp_peer)
            .with_vsock_port(u32::from(DEFAULT_AGENT_PORT))
    };

    #[cfg(target_os = "linux")]
    let server = base_server
        .with_port_watcher(true)
        .with_default_user(default_user)
        .with_xdg_runtime_dir(xdg_runtime_dir);

    #[cfg(not(target_os = "linux"))]
    let server = {
        let _ = vsock_only;
        AgentServer::bind(&listen_addr)?
            .with_allowed_tcp_peer(allowed_tcp_peer)
            .with_vsock_port(u32::from(DEFAULT_AGENT_PORT))
            .with_port_watcher(true)
            .with_default_user(default_user)
    };
    let shutdown = server.shutdown_handle();
    if let Some(vp) = server.vsock_port() {
        if server.has_tcp_listener() {
            eprintln!(
                "rsl-agent listening on {} and AF_VSOCK port {vp}",
                server.local_addr()
            );
        } else {
            eprintln!("rsl-agent listening on AF_VSOCK port {vp} (vsock-only)");
        }
    } else {
        eprintln!("rsl-agent listening on {}", server.local_addr());
    }

    #[cfg(target_os = "linux")]
    let tunnel_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(target_os = "linux")]
    rsl_agent::docker::vsock_tunnel::spawn_vsock_tunnel_server(
        rsl_proto::DEFAULT_TUNNEL_PORT,
        server.tunnel_targets(),
        std::sync::Arc::clone(&tunnel_stop),
    );

    let res = server.run_until_stopped();

    #[cfg(target_os = "linux")]
    tunnel_stop.store(true, std::sync::atomic::Ordering::Release);

    #[cfg(target_os = "linux")]
    if let Some(mut pa) = pulseaudio_child.take() {
        let _ = pa.kill();
        let _ = pa.wait();
    }
    #[cfg(target_os = "linux")]
    if let Some(mut af) = _audio_fifo.take() {
        af.stop();
    }
    #[cfg(target_os = "linux")]
    if let Some(mut xw) = xwayland_child.take() {
        let _ = xw.kill();
        let _ = xw.wait();
    }

    if init_mode && std::process::id() == 1 && shutdown.is_requested() {
        poweroff_guest();
    }
    res
}

const HOST_AGENT_CANDIDATE: &str = "/mnt/boot/system/data/rsl/rsl-agent";
const GUEST_AGENT_PATH: &str = "/sbin/rsl-agent";
const MIN_AGENT_ELF_BYTES: u64 = 64 * 1024;
const MAX_AGENT_ELF_BYTES: u64 = 32 * 1024 * 1024;

/// Copy `host_bin` atomically over `guest_bin` if `host_bin` is a valid ELF64 Linux binary
/// whose contents differ from `guest_bin`. Returns `Ok(true)` if an update was written.
fn sync_agent_binary(host_bin: &Path, guest_bin: &Path) -> std::io::Result<bool> {
    let meta = fs::metadata(host_bin)?;
    if !meta.is_file() || meta.len() < MIN_AGENT_ELF_BYTES || meta.len() > MAX_AGENT_ELF_BYTES {
        return Ok(false);
    }
    let host_bytes = fs::read(host_bin)?;
    // Verify ELF64 little-endian x86_64 header (\x7fELF, class=2, data=1, e_machine=0x3e).
    if host_bytes.len() < 20
        || &host_bytes[0..4] != b"\x7fELF"
        || host_bytes[4] != 2
        || host_bytes[5] != 1
        || u16::from_le_bytes([host_bytes[18], host_bytes[19]]) != 0x3e
    {
        return Ok(false);
    }
    if let Ok(cur_bytes) = fs::read(guest_bin)
        && cur_bytes == host_bytes
    {
        return Ok(false);
    }
    let tmp_path = guest_bin.with_extension("new");
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(&host_bytes)?;
        f.sync_all()?;
        f.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    fs::rename(&tmp_path, guest_bin)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn maybe_self_update_from_host() {
    if std::env::var_os("RSL_AGENT_UPDATED").is_some() {
        return;
    }
    let host_bin = Path::new(HOST_AGENT_CANDIDATE);
    let guest_bin = Path::new(GUEST_AGENT_PATH);
    match sync_agent_binary(host_bin, guest_bin) {
        Ok(true) => {
            eprintln!("rsl-agent: updated {GUEST_AGENT_PATH} from host .hpkg; re-execing");
            if std::process::id() == 1 {
                use std::os::unix::process::CommandExt;
                let args: Vec<String> = std::env::args().skip(1).collect();
                let err = Command::new(guest_bin)
                    .args(&args)
                    .env("RSL_AGENT_UPDATED", "1")
                    .exec();
                eprintln!("rsl-agent: re-exec failed: {err}");
            }
        }
        Ok(false) => {}
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("rsl-agent: host self-update skipped: {e}");
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn maybe_self_update_from_host() {}

#[cfg(target_os = "linux")]
fn systemd_enabled() -> bool {
    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline")
        && cmdline.split_whitespace().any(|t| t == "rsl.systemd=1")
    {
        return true;
    }
    fs::read_to_string("/etc/rsl.conf")
        .map(|s| {
            s.lines().any(|l| {
                let t = l.trim();
                t == "systemd=true" || t == "systemd = true" || t == "systemd=1"
            })
        })
        .unwrap_or(false)
}

/// Optional WSL2-style systemd support: when `/etc/rsl.conf` has `systemd=true` (or
/// `rsl.systemd=1` is on `/proc/cmdline`), launch `/lib/systemd/systemd` inside a child
/// PID/mount namespace via `unshare --pid --fork --mount-proc` and record its PID in
/// `/run/rsl-systemd.pid` so `rsl` sessions enter it via `nsenter`.
#[cfg(target_os = "linux")]
fn maybe_start_systemd() -> Option<Child> {
    let _ = fs::remove_file("/run/rsl-systemd.pid");
    if !systemd_enabled()
        || !Path::new("/lib/systemd/systemd").exists()
        || !Path::new("/usr/bin/unshare").exists()
        || !Path::new("/usr/bin/nsenter").exists()
    {
        return None;
    }
    eprintln!("rsl-agent: starting optional systemd in child PID namespace");
    let child = Command::new("/usr/bin/unshare")
        .args([
            "--pid",
            "--fork",
            "--mount-proc",
            "/lib/systemd/systemd",
            "--system",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let unshare_pid = child.id();
    // Wait briefly for the forked systemd child of `unshare` to appear in /proc/<pid>/task/*/children.
    std::thread::spawn(move || {
        for _ in 0..40 {
            if let Ok(children) = fs::read_to_string(format!(
                "/proc/{unshare_pid}/task/{unshare_pid}/children"
            )) && let Some(sd_pid) = children.split_whitespace().next()
                && !sd_pid.is_empty()
            {
                let _ = fs::write("/run/rsl-systemd.pid", sd_pid);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
    Some(child)
}

/// Minimal X11 Composite client that sends `CompositeRedirectSubwindows(root, Manual)` on
/// `/tmp/.X11-unix/X0` and holds the connection open so `Xwayland -rootless` emits a separate
/// `wl_surface` (with `zwp_linux_dmabuf_v1` VirGL buffers) for every X11 top-level window.
#[cfg(target_os = "linux")]
fn spawn_xwayland_composite_redirector(mut stream: std::os::unix::net::UnixStream) {
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        use std::time::Duration;

        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        // X11 setup request (LSB-first 'l', protocol 11.0, no auth)
        let setup = [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        if stream.write_all(&setup).is_err() {
            return;
        }
        let mut hdr = [0u8; 8];
        if stream.read_exact(&mut hdr).is_err() || hdr[0] != 1 {
            return;
        }
        let add_words = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        if add_words > 65536 {
            return;
        }
        let mut body = vec![0u8; add_words * 4];
        if stream.read_exact(&mut body).is_err() || body.len() < 32 {
            return;
        }
        let vendor_len = u16::from_le_bytes([body[16], body[17]]) as usize;
        let num_formats = body[21] as usize;
        let off = 32 + ((vendor_len + 3) & !3) + num_formats * 8;
        if off + 4 > body.len() {
            return;
        }
        let root_win = u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);

        // QueryExtension("Composite") — opcode 98, len 5 words (20 bytes)
        let mut qext = [0u8; 20];
        qext[0] = 98;
        qext[2..4].copy_from_slice(&5u16.to_le_bytes());
        qext[4..6].copy_from_slice(&9u16.to_le_bytes());
        qext[8..17].copy_from_slice(b"Composite");
        if stream.write_all(&qext).is_err() {
            return;
        }
        let mut rep = [0u8; 32];
        if stream.read_exact(&mut rep).is_err() || rep[0] != 1 || rep[8] == 0 {
            return;
        }
        let comp_major = rep[9];

        // CompositeQueryVersion(0, 4) — minor 0, len 3 words (12 bytes)
        let mut qver = [0u8; 12];
        qver[0] = comp_major;
        qver[1] = 0;
        qver[2..4].copy_from_slice(&3u16.to_le_bytes());
        qver[4..8].copy_from_slice(&0u32.to_le_bytes());
        qver[8..12].copy_from_slice(&4u32.to_le_bytes());
        if stream.write_all(&qver).is_err() || stream.read_exact(&mut rep).is_err() {
            return;
        }

        // CompositeRedirectSubwindows(root_win, Manual=1) — minor 2, len 3 words (12 bytes)
        let mut redir = [0u8; 12];
        redir[0] = comp_major;
        redir[1] = 2;
        redir[2..4].copy_from_slice(&3u16.to_le_bytes());
        redir[4..8].copy_from_slice(&root_win.to_le_bytes());
        redir[8] = 1; // Manual
        if stream.write_all(&redir).is_err() {
            return;
        }

        // Keep connection open (draining any events) until Xwayland exits (EOF).
        let _ = stream.set_read_timeout(None);
        let mut sink = [0u8; 256];
        while let Ok(n) = stream.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{should_resize_root, sync_agent_binary};
    use std::fs;

    #[test]
    fn test_should_resize_root_threshold() {
        let mib = 1024 * 1024u64;
        let gib = 1024 * mib;
        assert!(should_resize_root(64 * gib, 2 * gib));
        assert!(should_resize_root(64 * gib, 50 * gib));
        assert!(!should_resize_root(64 * gib, 64 * gib));
        // Fresh 64 GiB ext4 reports ~63943 MiB data blocks (97.6%): must NOT trigger resize.
        assert!(!should_resize_root(64 * gib, 63_943 * mib));
        assert!(!should_resize_root(256 * mib, 200 * mib));
    }

    #[test]
    fn test_sync_agent_binary_validates_elf_and_updates_atomically() {
        let dir = std::env::temp_dir().join(format!("rsl-selfupd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let host = dir.join("host-agent");
        let guest = dir.join("guest-agent");

        // Non-ELF file is rejected.
        fs::write(&host, vec![0x41u8; 80 * 1024]).unwrap();
        assert!(!sync_agent_binary(&host, &guest).unwrap());
        assert!(!guest.exists());

        // Valid ELF64 x86_64 header updates guest atomically, and second call is a no-op.
        let mut elf = vec![0u8; 80 * 1024];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[18..20].copy_from_slice(&0x003eu16.to_le_bytes()); // EM_X86_64
        fs::write(&host, &elf).unwrap();
        assert!(sync_agent_binary(&host, &guest).unwrap());
        assert_eq!(fs::read(&guest).unwrap(), elf);
        assert!(!sync_agent_binary(&host, &guest).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
