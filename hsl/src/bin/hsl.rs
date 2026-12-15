// SPDX-License-Identifier: MIT
//! `hsl` — WSL-style CLI client for running Linux shells & commands seamlessly on Haiku.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use hsl::{
    DEFAULT_SOCKET_PATH, ExecRequest, client_exec_stdio, client_ping, client_shutdown,
};
use hsl_proto::{DEFAULT_HOST_MOUNT, haiku_to_linux_path};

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

    /// Force allocating a Linux PTY even when running a single command
    #[arg(long)]
    pty: bool,

    /// Shut down the running Linux VM cleanly (ACPI S5)
    #[arg(long)]
    shutdown: bool,

    /// Check whether `hsld` is running
    #[arg(long)]
    status: bool,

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

fn main() -> ExitCode {
    let args = Args::parse();
    let sock = resolve_socket_path(args.socket);

    if args.status {
        match client_ping(&sock) {
            Ok(true) => {
                println!("hsld is running ({})", sock.display());
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("hsld is not running ({})", sock.display());
                return ExitCode::from(1);
            }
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
        vec!["/bin/bash".to_string(), "-l".to_string()]
    } else {
        args.command
    };

    let mut env = Vec::new();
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
