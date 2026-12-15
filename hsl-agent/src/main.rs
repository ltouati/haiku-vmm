// SPDX-License-Identifier: MIT
//! `hsl-agent` — Linux guest daemon (and optional PID 1 `/init` bootstrapper) for HSL.

use std::env;
use std::fs;
use std::process::Command;

use hsl_agent::AgentServer;
use hsl_proto::{DEFAULT_AGENT_PORT, DEFAULT_HOST_MOUNT};

fn run_best_effort(prog: &str, args: &[&str]) {
    let _ = Command::new(prog).args(args).status();
}

/// Minimal PID 1 Linux guest bootstrap: mount virtual filesystems, configure `eth0`
/// for `UserNetBackend` (`10.0.2.15/24`, gw `10.0.2.2`, dns `10.0.2.3`), and mount
/// the Haiku VirtIO-9P host drive at `/mnt/boot`.
fn bootstrap_guest_init() {
    let _ = fs::create_dir_all("/proc");
    let _ = fs::create_dir_all("/sys");
    let _ = fs::create_dir_all("/dev/pts");
    let _ = fs::create_dir_all("/tmp");
    let _ = fs::create_dir_all(DEFAULT_HOST_MOUNT);

    run_best_effort("mount", &["-t", "proc", "proc", "/proc"]);
    run_best_effort("mount", &["-t", "sysfs", "sysfs", "/sys"]);
    run_best_effort("mount", &["-t", "devpts", "devpts", "/dev/pts"]);

    run_best_effort("ip", &["link", "set", "lo", "up"]);
    run_best_effort("ip", &["link", "set", "eth0", "up"]);
    run_best_effort("ip", &["addr", "replace", "10.0.2.15/24", "dev", "eth0"]);
    run_best_effort("ip", &["route", "replace", "default", "via", "10.0.2.2"]);
    let _ = fs::write("/etc/resolv.conf", "nameserver 10.0.2.3\n");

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

fn main() -> std::io::Result<()> {
    let mut listen_addr = format!("0.0.0.0:{DEFAULT_AGENT_PORT}");
    let mut init_mode = std::process::id() == 1;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--init" => init_mode = true,
            "--listen" => {
                if let Some(a) = args.next() {
                    listen_addr = a;
                }
            }
            _ => {}
        }
    }

    if init_mode {
        bootstrap_guest_init();
        if run_pid1_reaper_if_needed() {
            return Ok(());
        }
    }

    let server = AgentServer::bind(&listen_addr)?
        .with_vsock_port(u32::from(DEFAULT_AGENT_PORT))
        .with_port_watcher(true);
    let shutdown = server.shutdown_handle();
    if let Some(vp) = server.vsock_port() {
        eprintln!(
            "hsl-agent listening on {} and AF_VSOCK port {vp}",
            server.local_addr()
        );
    } else {
        eprintln!("hsl-agent listening on {}", server.local_addr());
    }

    let res = server.run_until_stopped();
    if init_mode && std::process::id() == 1 && shutdown.is_requested() {
        poweroff_guest();
    }
    res
}
