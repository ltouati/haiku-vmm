// SPDX-License-Identifier: MIT
//! `rsl` client operations talking to `rsld` over its Unix domain socket.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use rsl_proto::{
    Frame, PROTOCOL_VERSION, VmConfigSnapshot, VmControlAction, VmRunState, read_frame, write_frame,
};

use crate::ExecRequest;
use crate::terminal::{RawModeGuard, get_winsize, is_tty};

fn connect_and_hello(socket_path: &Path) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket_path)?;
    write_frame(
        &mut stream,
        &Frame::Hello {
            version: PROTOCOL_VERSION,
        },
    )?;
    match read_frame(&mut stream)? {
        Some(Frame::HelloAck { ok: true, .. }) => Ok(stream),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "rsld handshake failed",
        )),
    }
}

/// Check whether `rsld` is reachable and responding to `Ping`.
pub fn client_ping(socket_path: &Path) -> io::Result<bool> {
    let mut s = connect_and_hello(socket_path)?;
    write_frame(&mut s, &Frame::Ping)?;
    Ok(matches!(read_frame(&mut s)?, Some(Frame::Pong)))
}

/// Ask `rsld` to cleanly shut down its running Linux VM (ACPI S5).
pub fn client_shutdown(socket_path: &Path) -> anyhow::Result<()> {
    let mut s = connect_and_hello(socket_path)?;
    write_frame(&mut s, &Frame::Shutdown)?;
    let _ = read_frame(&mut s)?;
    Ok(())
}

/// Result returned by `rsld` for VM control and configuration requests.
#[derive(Clone, Debug)]
pub struct VmStatusReply {
    pub state: VmRunState,
    pub active_sessions: u32,
    pub config: VmConfigSnapshot,
    pub ok: bool,
    pub message: String,
}

/// Query `rsld` for all currently active `*.rsl.local` VM and Docker container routes.
pub fn client_list_routes(
    socket_path: &Path,
) -> anyhow::Result<Vec<rsl_proto::ActiveRouteInfo>> {
    let mut s = connect_and_hello(socket_path)?;
    write_frame(&mut s, &Frame::ListRoutes)?;
    match read_frame(&mut s)? {
        Some(Frame::RoutesList { routes }) => Ok(routes),
        other => anyhow::bail!("Unexpected response to ListRoutes: {other:?}"),
    }
}

/// Send a `VmControl` action (`Status`, `Start`, `Stop`, `Pause`, `Resume`, `Restart`) to `rsld`.
pub fn client_vm_control(
    socket_path: &Path,
    action: VmControlAction,
) -> anyhow::Result<VmStatusReply> {
    let mut s = connect_and_hello(socket_path)?;
    write_frame(&mut s, &Frame::VmControl { action })?;
    match read_frame(&mut s)? {
        Some(Frame::VmStatus {
            state,
            active_sessions,
            config,
            ok,
            message,
        }) => Ok(VmStatusReply {
            state,
            active_sessions,
            config,
            ok,
            message,
        }),
        other => anyhow::bail!("Unexpected response to VmControl: {other:?}"),
    }
}

/// Update `rsld`'s runtime VM configuration (optionally restarting the VM if running).
pub fn client_vm_set_config(
    socket_path: &Path,
    config: VmConfigSnapshot,
    restart_if_running: bool,
) -> anyhow::Result<VmStatusReply> {
    let mut s = connect_and_hello(socket_path)?;
    write_frame(
        &mut s,
        &Frame::VmSetConfig {
            config,
            restart_if_running,
        },
    )?;
    match read_frame(&mut s)? {
        Some(Frame::VmStatus {
            state,
            active_sessions,
            config,
            ok,
            message,
        }) => Ok(VmStatusReply {
            state,
            active_sessions,
            config,
            ok,
            message,
        }),
        other => anyhow::bail!("Unexpected response to VmSetConfig: {other:?}"),
    }
}

/// Switch `rsld`'s active Linux distro to `name` (optionally restarting the VM if running).
pub fn client_switch_distro(
    socket_path: &Path,
    name: &str,
    restart_if_running: bool,
) -> anyhow::Result<VmStatusReply> {
    let mut s = connect_and_hello(socket_path)?;
    write_frame(
        &mut s,
        &Frame::SwitchDistro {
            name: name.to_owned(),
            restart_if_running,
        },
    )?;
    match read_frame(&mut s)? {
        Some(Frame::VmStatus {
            state,
            active_sessions,
            config,
            ok,
            message,
        }) => Ok(VmStatusReply {
            state,
            active_sessions,
            config,
            ok,
            message,
        }),
        other => anyhow::bail!("Unexpected response to SwitchDistro: {other:?}"),
    }
}

const MAX_BUFFERED_STDOUT_BYTES: usize = 8 * 1024 * 1024;

struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("buffered guest stdout exceeded {} byte limit", self.limit),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Run a non-interactive command through `rsld`, returning `(exit_code, stdout, stderr)`.
/// Stdout is capped at `MAX_BUFFERED_STDOUT_BYTES` (8 MiB); use `client_exec_to_writer`
/// for unbounded streaming commands such as `rsl --export`.
pub fn client_exec_buffered(
    socket_path: &Path,
    req: ExecRequest,
    stdin_data: &[u8],
) -> anyhow::Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut writer = BoundedVecWriter {
        buf: Vec::new(),
        limit: MAX_BUFFERED_STDOUT_BYTES,
    };
    let (code, _, stderr) = client_exec_to_writer(socket_path, req, stdin_data, &mut writer)?;
    Ok((code, writer.buf, stderr))
}

/// Run a non-interactive command through `rsld`, streaming guest stdout directly to `stdout_writer`
/// (constant RAM for arbitrarily large outputs such as `rsl --export`) and returning
/// `(exit_code, stdout_bytes_written, bounded_stderr)`.
pub fn client_exec_to_writer<W: Write>(
    socket_path: &Path,
    req: ExecRequest,
    stdin_data: &[u8],
    stdout_writer: &mut W,
) -> anyhow::Result<(i32, u64, Vec<u8>)> {
    const MAX_STDERR_BYTES: usize = 64 * 1024;

    let mut s = connect_and_hello(socket_path)?;
    write_frame(
        &mut s,
        &Frame::OpenSession {
            id: 1,
            argv: req.argv,
            env: req.env,
            cwd: req.cwd,
            pty: req.pty,
        },
    )?;

    match read_frame(&mut s)? {
        Some(Frame::SessionOpened { ok: true, .. }) => {}
        Some(Frame::SessionOpened { ok: false, error, .. }) => {
            anyhow::bail!("Failed to open remote session: {error}");
        }
        other => anyhow::bail!("Unexpected response to OpenSession: {other:?}"),
    }

    if !stdin_data.is_empty() {
        write_frame(
            &mut s,
            &Frame::Stdin {
                id: 1,
                data: stdin_data.to_vec(),
            },
        )?;
    }
    // Signal stdin EOF for piped command
    write_frame(&mut s, &Frame::Stdin { id: 1, data: vec![] })?;

    let mut written: u64 = 0;
    let mut stderr = Vec::new();
    while let Some(frame) = read_frame(&mut s)? {
        match frame {
            Frame::Stdout { data, .. } => {
                stdout_writer.write_all(&data)?;
                written = written.saturating_add(data.len() as u64);
            }
            Frame::Stderr { data, .. } => {
                if stderr.len() < MAX_STDERR_BYTES {
                    let take = data.len().min(MAX_STDERR_BYTES - stderr.len());
                    stderr.extend_from_slice(&data[..take]);
                }
            }
            Frame::Exit { code, .. } => {
                stdout_writer.flush()?;
                return Ok((code, written, stderr));
            }
            _ => {}
        }
    }
    anyhow::bail!("rsld closed connection before Exit")
}

/// Run an interactive or piped terminal session attached to host stdio, returning the guest exit code.
pub fn client_exec_stdio(socket_path: &Path, mut req: ExecRequest, want_pty: bool) -> anyhow::Result<i32> {
    let use_pty = want_pty && is_tty(libc::STDIN_FILENO) && is_tty(libc::STDOUT_FILENO);
    if use_pty && req.pty.is_none() {
        req.pty = Some(
            get_winsize(libc::STDOUT_FILENO).unwrap_or(rsl_proto::WinSize { rows: 24, cols: 80 }),
        );
    }

    let mut reader = connect_and_hello(socket_path)?;
    let writer = Arc::new(Mutex::new(reader.try_clone()?));

    {
        let mut w = writer
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned writer lock"))?;
        write_frame(
            &mut *w,
            &Frame::OpenSession {
                id: 1,
                argv: req.argv,
                env: req.env,
                cwd: req.cwd,
                pty: req.pty,
            },
        )?;
    }

    match read_frame(&mut reader)? {
        Some(Frame::SessionOpened { ok: true, .. }) => {}
        Some(Frame::SessionOpened { ok: false, error, .. }) => {
            anyhow::bail!("Failed to start Linux session: {error}");
        }
        other => anyhow::bail!("Unexpected handshake reply: {other:?}"),
    }

    let _raw_guard = if use_pty {
        Some(RawModeGuard::enter(libc::STDIN_FILENO)?)
    } else {
        None
    };

    let done = Arc::new(AtomicBool::new(false));

    // Forward SIGWINCH (resize) and non-PTY SIGINT/SIGTERM to guest
    let sig_list = if use_pty {
        vec![signal_hook::consts::SIGWINCH]
    } else {
        vec![signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM]
    };
    let mut sig_handle = None;
    if let Ok(mut signals) = signal_hook::iterator::Signals::new(&sig_list) {
        sig_handle = Some(signals.handle());
        let sig_writer = Arc::clone(&writer);
        let sig_done = Arc::clone(&done);
        let _ = thread::Builder::new()
            .name("rsl-signals".to_string())
            .spawn(move || {
                for sig in signals.forever() {
                    if sig_done.load(Ordering::Acquire) {
                        break;
                    }
                    let frame = if sig == signal_hook::consts::SIGWINCH {
                        let Some(ws) = get_winsize(libc::STDOUT_FILENO) else {
                            continue;
                        };
                        Frame::Resize {
                            id: 1,
                            rows: ws.rows,
                            cols: ws.cols,
                        }
                    } else {
                        Frame::Signal { id: 1, sig }
                    };
                    if let Ok(mut w) = sig_writer.lock()
                        && write_frame(&mut *w, &frame).is_err()
                    {
                        break;
                    }
                }
            });
    }

    // Forward host stdin -> remote session Stdin
    let stdin_writer = Arc::clone(&writer);
    let stdin_done = Arc::clone(&done);
    let _ = thread::Builder::new()
        .name("rsl-stdin".to_string())
        .spawn(move || {
            let mut buf = [0u8; 8192];
            while !stdin_done.load(Ordering::Acquire) {
                let n = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n > 0 {
                    let frame = Frame::Stdin {
                        id: 1,
                        data: buf[..n as usize].to_vec(),
                    };
                    if let Ok(mut w) = stdin_writer.lock()
                        && write_frame(&mut *w, &frame).is_err()
                    {
                        break;
                    }
                } else if n == 0 {
                    if !use_pty
                        && let Ok(mut w) = stdin_writer.lock()
                    {
                        let _ = write_frame(&mut *w, &Frame::Stdin { id: 1, data: vec![] });
                    }
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
            }
        });

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let mut exit_code = 1;

    while let Some(frame) = read_frame(&mut reader)? {
        match frame {
            Frame::Stdout { data, .. } => {
                let _ = stdout.write_all(&data);
                let _ = stdout.flush();
            }
            Frame::Stderr { data, .. } => {
                let _ = stderr.write_all(&data);
                let _ = stderr.flush();
            }
            Frame::Exit { code, .. } => {
                exit_code = code;
                break;
            }
            _ => {}
        }
    }

    done.store(true, Ordering::Release);
    if let Some(h) = sig_handle {
        h.close();
    }
    Ok(exit_code)
}
