// SPDX-License-Identifier: MIT
//! `hsl` — WSL-style CLI client for running Linux shells & commands seamlessly on Haiku.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use hsl::provision::{DEFAULT_DISK_SIZE_GB, convert_raw_to_qcow2};
use hsl::shortcuts::{
    DEFAULT_DAEMON_AUTOSTART_SCRIPT, DEFAULT_DESKBAR_APPS_DIR, DEFAULT_SHORTCUT_SUBMENU,
    ShortcutSpec, create_shortcut, list_shortcuts, remove_shortcut, sync_desktop_entries,
};
use hsl::{
    DEFAULT_SOCKET_PATH, ExecRequest, client_exec_buffered, client_exec_stdio, client_shutdown,
    client_vm_control,
};
use hsl_proto::{DEFAULT_HOST_MOUNT, VmControlAction, VmRunState, haiku_to_linux_path};

#[derive(Parser, Debug)]
#[command(
    name = "hsl",
    about = "Run Linux shells and commands seamlessly on Haiku (via hsld)"
)]
struct Args {
    /// Path to `hsld` Unix socket (overrides `HSL_SOCKET`)
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Working directory inside Linux (defaults to mapped current Haiku `/boot/...` directory)
    #[arg(long)]
    cd: Option<String>,

    /// Run inside Linux as a specific user (e.g. `-u root`)
    #[arg(short = 'u', long)]
    user: Option<String>,

    /// Force allocating a Linux PTY even when running a single command
    #[arg(long)]
    pty: bool,

    /// Shut down the running Linux VM cleanly (ACPI S5)
    #[arg(long)]
    shutdown: bool,

    /// Start the Linux VM if stopped (or resume if paused)
    #[arg(long)]
    start: bool,

    /// Pause the running Linux VM (freeze vCPUs at 0% CPU)
    #[arg(long)]
    pause: bool,

    /// Resume a paused Linux VM
    #[arg(long)]
    resume: bool,

    /// Restart the Linux VM cleanly
    #[arg(long)]
    restart: bool,

    /// Check `hsld` and VM status & configuration
    #[arg(long)]
    status: bool,

    /// Create a Renku/Haiku Deskbar shortcut named `<NAME>` for the trailing Linux command
    #[arg(long, value_name = "NAME")]
    shortcut: Option<String>,

    /// Submenu under Deskbar -> Applications (pass "" for top-level Applications)
    #[arg(long, default_value = DEFAULT_SHORTCUT_SUBMENU)]
    menu: String,

    /// Override Deskbar Applications directory
    #[arg(long, default_value = DEFAULT_DESKBAR_APPS_DIR)]
    deskbar_dir: PathBuf,

    /// Launch the Deskbar shortcut inside Haiku Terminal (for CLI/TUI Linux apps)
    #[arg(long)]
    terminal: bool,

    /// List all HSL-managed Renku/Haiku Deskbar shortcuts
    #[arg(long)]
    list_shortcuts: bool,

    /// Remove an HSL-managed Renku/Haiku Deskbar shortcut by name
    #[arg(long, value_name = "NAME")]
    remove_shortcut: Option<String>,

    /// Sync Linux `.desktop` apps from `/usr/share/applications` into the Renku Deskbar
    #[arg(long)]
    sync_shortcuts: bool,

    /// With `--sync-shortcuts`, remove previously synced shortcuts whose `.desktop` file disappeared
    #[arg(long)]
    prune: bool,

    /// Convert a raw `.ext4` disk image into a thin-provisioned QCOW2 virtual disk
    #[arg(long, num_args = 2, value_names = ["RAW", "QCOW2"])]
    convert_disk: Option<Vec<PathBuf>>,

    /// Virtual size in GiB for `--convert-disk` (default: 64)
    #[arg(long, default_value_t = DEFAULT_DISK_SIZE_GB)]
    disk_size_gb: u64,

    /// Command and arguments to execute inside Linux (omit for interactive login shell)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

fn resolve_socket_path(arg: Option<PathBuf>) -> PathBuf {
    if let Some(p) = arg {
        return p;
    }
    if let Some(env_p) = std::env::var_os("HSL_SOCKET")
        && !env_p.is_empty()
    {
        return PathBuf::from(env_p);
    }
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

fn resolve_self_bin() -> PathBuf {
    std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .unwrap_or_else(|_| PathBuf::from("hsl"))
}

fn resolve_guest_cwd(explicit: Option<String>) -> String {
    if let Some(dir) = explicit {
        return haiku_to_linux_path(&dir, DEFAULT_HOST_MOUNT).unwrap_or(dir);
    }
    if let Ok(host_cwd) = std::env::current_dir()
        && let Some(s) = host_cwd.to_str()
        && let Some(mapped) = haiku_to_linux_path(s, DEFAULT_HOST_MOUNT)
    {
        return mapped;
    }
    String::new()
}

fn fetch_guest_desktop_files(sock: &Path) -> anyhow::Result<Vec<(String, String)>> {
    let script = r#"
for d in /usr/share/applications /usr/local/share/applications; do
    [ -d "$d" ] || continue
    for f in "$d"/*.desktop; do
        [ -f "$f" ] || continue
        printf '%s\0' "$f"
        cat "$f"
        printf '\0'
    done
done
"#;
    let req = ExecRequest {
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        env: vec![],
        cwd: "/".into(),
        pty: None,
    };
    let (code, stdout, stderr) = client_exec_buffered(sock, req, &[])?;
    if code != 0 {
        anyhow::bail!(
            "Failed to scan guest .desktop files (exit {code}): {}",
            String::from_utf8_lossy(&stderr)
        );
    }
    let mut parts = stdout.split(|&b| b == 0);
    let mut out = Vec::new();
    while let Some(path_bytes) = parts.next() {
        if path_bytes.is_empty() {
            break;
        }
        let Some(body_bytes) = parts.next() else {
            break;
        };
        out.push((
            String::from_utf8_lossy(path_bytes).into_owned(),
            String::from_utf8_lossy(body_bytes).into_owned(),
        ));
    }
    Ok(out)
}

fn main() -> ExitCode {
    let args = Args::parse();

    if let Some(paths) = args.convert_disk {
        let raw = &paths[0];
        let out = &paths[1];
        println!(
            "Converting '{}' -> thin {} GiB QCOW2 '{}'...",
            raw.display(),
            args.disk_size_gb,
            out.display()
        );
        return match convert_raw_to_qcow2(raw, out, args.disk_size_gb) {
            Ok(host_bytes) => {
                println!(
                    "Done: '{}' ({} MiB on host, {} GiB virtual)",
                    out.display(),
                    host_bytes / (1024 * 1024),
                    args.disk_size_gb
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("hsl --convert-disk failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    let sock = resolve_socket_path(args.socket);

    if args.list_shortcuts {
        return match list_shortcuts(&args.deskbar_dir) {
            Ok(list) => {
                if list.is_empty() {
                    println!(
                        "No HSL Deskbar shortcuts found under {}",
                        args.deskbar_dir.display()
                    );
                } else {
                    for sc in list {
                        let kind = if sc.terminal { "terminal" } else { "gui" };
                        let menu = if sc.submenu.is_empty() {
                            "Applications".to_string()
                        } else {
                            format!("Applications/{}", sc.submenu)
                        };
                        println!(
                            "{} [{}] ({}) -> {}",
                            sc.name, kind, menu, sc.command_display
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("hsl --list-shortcuts failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if let Some(name) = args.remove_shortcut {
        return match remove_shortcut(&args.deskbar_dir, &name, &args.menu) {
            Ok(true) => {
                println!("Removed Deskbar shortcut '{name}'");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                eprintln!("Deskbar shortcut '{name}' not found");
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("hsl --remove-shortcut failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if let Some(name) = args.shortcut {
        if args.command.is_empty() {
            eprintln!("hsl --shortcut requires a Linux command after `--`");
            return ExitCode::from(2);
        }
        let spec = ShortcutSpec {
            name: name.clone(),
            submenu: args.menu,
            hsl_bin: resolve_self_bin(),
            socket_path: sock,
            daemon_script: PathBuf::from(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
            command: args.command,
            terminal: args.terminal,
            source_desktop: None,
        };
        return match create_shortcut(&args.deskbar_dir, &spec) {
            Ok(path) => {
                println!("Created Deskbar shortcut '{name}' at {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("hsl --shortcut failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if args.sync_shortcuts {
        return match fetch_guest_desktop_files(&sock).and_then(|files| {
            sync_desktop_entries(
                &args.deskbar_dir,
                &args.menu,
                &resolve_self_bin(),
                &sock,
                Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
                &files,
                args.prune,
            )
            .map_err(Into::into)
        }) {
            Ok((created, pruned)) => {
                println!(
                    "Synced {created} Linux app shortcut(s) into {} (pruned {pruned})",
                    args.deskbar_dir.display()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("hsl --sync-shortcuts failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if args.status {
        match client_vm_control(&sock, VmControlAction::Status) {
            Ok(st) => {
                let state_str = match st.state {
                    VmRunState::Stopped => "Stopped",
                    VmRunState::Running => "Running",
                    VmRunState::Paused => "Paused",
                };
                println!(
                    "hsld is running ({}) — VM: {state_str} | {} MiB RAM | {} vCPU(s) | {} active session(s) | idle={}s",
                    sock.display(),
                    st.config.memory_mib,
                    st.config.cpus,
                    st.active_sessions,
                    st.config.idle_timeout_secs,
                );
                return ExitCode::SUCCESS;
            }
            Err(_) => {
                eprintln!("hsld is not running ({})", sock.display());
                return ExitCode::from(1);
            }
        }
    }

    for (flag, action) in [
        (args.start, VmControlAction::Start),
        (args.pause, VmControlAction::Pause),
        (args.resume, VmControlAction::Resume),
        (args.restart, VmControlAction::Restart),
    ] {
        if flag {
            return match client_vm_control(&sock, action) {
                Ok(st) if st.ok => {
                    if !st.message.is_empty() {
                        println!("{}", st.message);
                    }
                    ExitCode::SUCCESS
                }
                Ok(st) => {
                    eprintln!("hsl control failed: {}", st.message);
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("hsl control error: {e}");
                    ExitCode::from(1)
                }
            };
        }
    }

    if args.shutdown {
        return match client_shutdown(&sock) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("hsl --shutdown failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    let interactive_shell = args.command.is_empty();
    let argv = if interactive_shell {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi".to_string(),
        ]
    } else {
        args.command
    };

    let mut env = Vec::new();
    if let Some(run_user) = args.user {
        env.push(("HSL_RUN_USER".to_string(), run_user));
    }
    if let Ok(term) = std::env::var("TERM")
        && !term.is_empty()
    {
        env.push(("TERM".to_string(), term));
    } else {
        env.push(("TERM".to_string(), "xterm-256color".to_string()));
    }

    let req = ExecRequest {
        argv,
        env,
        cwd: resolve_guest_cwd(args.cd),
        pty: None,
    };

    match client_exec_stdio(&sock, req, interactive_shell || args.pty) {
        Ok(code) => ExitCode::from((code & 0xFF) as u8),
        Err(e) => {
            eprintln!("hsl error: {e}");
            ExitCode::from(1)
        }
    }
}
