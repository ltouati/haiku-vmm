// SPDX-License-Identifier: MIT
//! Host-side guest->host interoperability service (`renku-open`, `renku-run`, `rsl-clip`)
//! hosted by `rsld` on `<vsock_socket>_20001`.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rsl_proto::interop::{
    InteropRequest, InteropResponse, MAX_CLIP_LEN, MAX_INTEROP_ARGS, ValidatedOpenTarget,
    read_interop_request, translate_host_arg, validate_open_target, write_interop_response,
};
use rsl_proto::{DEFAULT_HOST_MOUNT, linux_to_renku_path};

const MAX_CONCURRENT_INTEROP_WORKERS: usize = 16;
const MAX_CMD_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_HOST_CMD_TIMEOUT: Duration = Duration::from_secs(60);

/// Platform executor abstraction for host-side interop actions (mockable in Linux unit tests).
pub trait HostInteropExecutor: Send + Sync + 'static {
    fn open_target(&self, target: &ValidatedOpenTarget) -> Result<(), String>;
    fn run_host_command(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), String>;
    fn clipboard_get(&self) -> Result<String, String>;
    fn clipboard_set(&self, text: &str) -> Result<(), String>;
}

/// Real RenkuOS host executor invoking `/boot/system/bin/open`,
/// `/boot/system/bin/clipboard`, and host binaries.
pub struct RenkuHostExecutor {
    pub allow_host_exec: bool,
    pub cmd_timeout: Duration,
}

impl Default for RenkuHostExecutor {
    fn default() -> Self {
        Self {
            allow_host_exec: true,
            cmd_timeout: DEFAULT_HOST_CMD_TIMEOUT,
        }
    }
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = (&mut reader).take(limit as u64).read_to_end(&mut out);
    out
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
    program: &str,
) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "host command '{program}' timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("failed waiting for '{program}': {e}")),
        }
    }
}

fn validate_safe_renku_open_path(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        // Non-existent paths are left to `/boot/system/bin/open` to report cleanly.
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to open symlink target '{}'",
            path.display()
        ));
    }
    if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
        return Err(format!(
            "refusing to open executable file '{}' via renku-open (use renku-run explicitly)",
            path.display()
        ));
    }
    Ok(())
}

impl HostInteropExecutor for RenkuHostExecutor {
    fn open_target(&self, target: &ValidatedOpenTarget) -> Result<(), String> {
        let arg = match target {
            ValidatedOpenTarget::Url(u) => u.as_str(),
            ValidatedOpenTarget::RenkuPath(p) => {
                validate_safe_renku_open_path(Path::new(p))?;
                p.as_str()
            }
        };
        let open_bin = if Path::new("/boot/system/bin/open").exists() {
            "/boot/system/bin/open"
        } else {
            "open"
        };
        let status = Command::new(open_bin)
            .arg(arg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("failed to launch '{open_bin}': {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("'{open_bin}' exited with status {status}"))
        }
    }

    fn run_host_command(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
        if !self.allow_host_exec {
            return Err("host command execution is disabled by rsld policy".into());
        }
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd
            && Path::new(dir).is_dir()
        {
            cmd.current_dir(dir);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn host command '{program}': {e}"))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_t = thread::spawn(move || {
            stdout_pipe
                .map(|p| read_bounded(p, MAX_CMD_OUTPUT_BYTES))
                .unwrap_or_default()
        });
        let err_t = thread::spawn(move || {
            stderr_pipe
                .map(|p| read_bounded(p, MAX_CMD_OUTPUT_BYTES))
                .unwrap_or_default()
        });
        let wait_res = wait_with_timeout(&mut child, self.cmd_timeout, program);
        let stdout = out_t.join().unwrap_or_default();
        let stderr = err_t.join().unwrap_or_default();
        let status = wait_res?;
        Ok((status.code().unwrap_or(1), stdout, stderr))
    }

    fn clipboard_get(&self) -> Result<String, String> {
        let clip_bin = if Path::new("/boot/system/bin/clipboard").exists() {
            "/boot/system/bin/clipboard"
        } else {
            "clipboard"
        };
        let mut child = Command::new(clip_bin)
            .arg("-p")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to invoke '{clip_bin} -p': {e}"))?;
        let data = child
            .stdout
            .take()
            .map(|p| read_bounded(p, MAX_CLIP_LEN))
            .unwrap_or_default();
        let _ = child.wait();
        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    fn clipboard_set(&self, text: &str) -> Result<(), String> {
        let clip_bin = if Path::new("/boot/system/bin/clipboard").exists() {
            "/boot/system/bin/clipboard"
        } else {
            "clipboard"
        };
        if text.is_empty() {
            let status = Command::new(clip_bin)
                .arg("-r")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| format!("failed to invoke '{clip_bin} -r': {e}"))?;
            return if status.success() {
                Ok(())
            } else {
                Err(format!("'{clip_bin} -r' failed with {status}"))
            };
        }
        let mut child = Command::new(clip_bin)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to invoke '{clip_bin} -i': {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let status = child
            .wait()
            .map_err(|e| format!("failed waiting for '{clip_bin} -i': {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("'{clip_bin} -i' failed with {status}"))
        }
    }
}

/// Dispatch one `InteropRequest` through strict validation and `executor`.
pub fn handle_interop_request(
    req: InteropRequest,
    executor: &dyn HostInteropExecutor,
) -> InteropResponse {
    match req {
        InteropRequest::Open { target } => match validate_open_target(&target) {
            Ok(valid) => match executor.open_target(&valid) {
                Ok(()) => InteropResponse::Ok {
                    message: String::new(),
                },
                Err(e) => InteropResponse::Error { message: e },
            },
            Err(e) => InteropResponse::Error { message: e },
        },
        InteropRequest::Run { program, args, cwd } => {
            if program.is_empty()
                || program.len() > 1024
                || program.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return InteropResponse::Error {
                    message: "invalid host program name".into(),
                };
            }
            if args.len() > MAX_INTEROP_ARGS {
                return InteropResponse::Error {
                    message: "too many arguments for host command".into(),
                };
            }
            let translated_prog = translate_host_arg(&program);
            let translated_args: Vec<String> = args.iter().map(|a| translate_host_arg(a)).collect();
            let translated_cwd = if cwd.is_empty() {
                None
            } else {
                linux_to_renku_path(&cwd, DEFAULT_HOST_MOUNT)
            };
            match executor.run_host_command(
                &translated_prog,
                &translated_args,
                translated_cwd.as_deref(),
            ) {
                Ok((exit_code, stdout, stderr)) => InteropResponse::RunResult {
                    exit_code,
                    stdout,
                    stderr,
                },
                Err(e) => InteropResponse::Error { message: e },
            }
        }
        InteropRequest::ClipGet => match executor.clipboard_get() {
            Ok(text) => InteropResponse::ClipData { text },
            Err(e) => InteropResponse::Error { message: e },
        },
        InteropRequest::ClipSet { text } => {
            if text.len() > MAX_CLIP_LEN {
                return InteropResponse::Error {
                    message: "clipboard payload exceeds 1 MiB limit".into(),
                };
            }
            match executor.clipboard_set(&text) {
                Ok(()) => InteropResponse::Ok {
                    message: String::new(),
                },
                Err(e) => InteropResponse::Error { message: e },
            }
        }
    }
}

/// Derive the host UDS path for `VirtioVsock` guest->host interop connections: `<vsock>_20001`.
#[must_use]
pub fn interop_vsock_socket_path(vsock_socket: &Path, port: u32) -> PathBuf {
    PathBuf::from(format!("{}_{port}", vsock_socket.display()))
}

struct WorkerGuard(Arc<AtomicUsize>);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Background Unix listener serving `InteropRequest`s forwarded by `VirtioVsock`.
pub struct InteropServer {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl InteropServer {
    pub fn start(
        socket_path: PathBuf,
        executor: Arc<dyn HostInteropExecutor>,
    ) -> io::Result<Self> {
        let listener = rsl_proto::bind_private_unix_listener(&socket_path)?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let active_workers = Arc::new(AtomicUsize::new(0));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("rsld-interop".into())
            .spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if active_workers.load(Ordering::Acquire)
                                >= MAX_CONCURRENT_INTEROP_WORKERS
                            {
                                drop(stream);
                                continue;
                            }
                            let exec = Arc::clone(&executor);
                            let workers = Arc::clone(&active_workers);
                            workers.fetch_add(1, Ordering::AcqRel);
                            let guard = WorkerGuard(workers);
                            if thread::Builder::new()
                                .name("rsld-iop-w".into())
                                .spawn(move || {
                                    let _guard = guard;
                                    Self::serve_connection(stream, exec.as_ref());
                                })
                                .is_err()
                            {
                                // `guard` is dropped here if spawn failed, decrementing `active_workers`.
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            socket_path,
            stop,
            accept_thread: Some(handle),
        })
    }

    fn serve_connection(mut stream: UnixStream, executor: &dyn HostInteropExecutor) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        if let Ok(Some(req)) = read_interop_request(&mut stream) {
            let resp = handle_interop_request(req, executor);
            let _ = write_interop_response(&mut stream, &resp);
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for InteropServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Resolve the host `SSH_AUTH_SOCK` path: prefer the `SSH_AUTH_SOCK` env var, otherwise
/// scan `/tmp/ssh-*/agent.*` for a Unix socket owned by the current user.
fn resolve_host_ssh_agent_sock(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path {
        return Some(p.to_path_buf());
    }
    if let Ok(val) = std::env::var("SSH_AUTH_SOCK") {
        let p = PathBuf::from(val);
        if p.exists() {
            return Some(p);
        }
    }
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let uid = unsafe { libc::geteuid() };
    let entries = std::fs::read_dir("/tmp").ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("ssh-") {
            continue;
        }
        let Ok(sub) = std::fs::read_dir(entry.path()) else {
            continue;
        };
        for f in sub.flatten() {
            if !f.file_name().to_string_lossy().starts_with("agent.") {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(f.path())
                && meta.file_type().is_socket()
                && meta.uid() == uid
            {
                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                if best.as_ref().is_none_or(|(t, _)| mtime > *t) {
                    best = Some((mtime, f.path()));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

/// Bidirectional byte proxy between guest vsock `<vsock_sock>_20004` and the host SSH agent.
pub struct SshAgentHostBridge {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl SshAgentHostBridge {
    pub fn start(socket_path: PathBuf) -> io::Result<Self> {
        Self::start_with_target(socket_path, None)
    }

    pub fn start_with_target(
        socket_path: PathBuf,
        target_override: Option<PathBuf>,
    ) -> io::Result<Self> {
        let listener = rsl_proto::bind_private_unix_listener(&socket_path)?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let active_workers = Arc::new(AtomicUsize::new(0));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("rsld-ssh-agent".into())
            .spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((guest_stream, _)) => {
                            if active_workers.load(Ordering::Acquire)
                                >= MAX_CONCURRENT_INTEROP_WORKERS
                            {
                                drop(guest_stream);
                                continue;
                            }
                            let target = target_override.clone();
                            let workers = Arc::clone(&active_workers);
                            workers.fetch_add(1, Ordering::AcqRel);
                            let guard = WorkerGuard(workers);
                            let _ = thread::Builder::new()
                                .name("rsld-ssh-w".into())
                                .spawn(move || {
                                    let _guard = guard;
                                    Self::proxy_connection(guest_stream, target.as_deref());
                                });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            socket_path,
            stop,
            accept_thread: Some(handle),
        })
    }

    fn proxy_connection(guest_stream: UnixStream, target_override: Option<&Path>) {
        let Some(host_sock) = resolve_host_ssh_agent_sock(target_override) else {
            return;
        };
        let Ok(host_stream) = UnixStream::connect(&host_sock) else {
            return;
        };
        let _ = guest_stream.set_nonblocking(false);
        let _ = host_stream.set_nonblocking(false);
        let (Ok(mut g_r), Ok(mut h_w)) = (guest_stream.try_clone(), host_stream.try_clone()) else {
            return;
        };
        let mut h_r = host_stream;
        let mut g_w = guest_stream;
        let t = thread::spawn(move || {
            let _ = io::copy(&mut g_r, &mut h_w);
            let _ = h_w.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut h_r, &mut g_w);
        let _ = g_w.shutdown(std::net::Shutdown::Write);
        let _ = t.join();
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for SshAgentHostBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsl_proto::interop::{read_interop_response, write_interop_request};
    use std::sync::Mutex;

    type RanCmd = (String, Vec<String>, Option<String>);

    struct MockExecutor {
        opened: Mutex<Vec<ValidatedOpenTarget>>,
        ran: Mutex<Vec<RanCmd>>,
        clip: Mutex<String>,
    }

    impl MockExecutor {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                opened: Mutex::new(Vec::new()),
                ran: Mutex::new(Vec::new()),
                clip: Mutex::new(String::new()),
            })
        }
    }

    impl HostInteropExecutor for MockExecutor {
        fn open_target(&self, target: &ValidatedOpenTarget) -> Result<(), String> {
            self.opened.lock().unwrap().push(target.clone());
            Ok(())
        }

        fn run_host_command(
            &self,
            program: &str,
            args: &[String],
            cwd: Option<&str>,
        ) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
            self.ran.lock().unwrap().push((
                program.to_owned(),
                args.to_vec(),
                cwd.map(str::to_owned),
            ));
            Ok((0, format!("ran:{program}").into_bytes(), Vec::new()))
        }

        fn clipboard_get(&self) -> Result<String, String> {
            Ok(self.clip.lock().unwrap().clone())
        }

        fn clipboard_set(&self, text: &str) -> Result<(), String> {
            *self.clip.lock().unwrap() = text.to_owned();
            Ok(())
        }
    }

    #[test]
    fn test_interop_server_open_run_and_clipboard_roundtrip() {
        let sock = std::env::temp_dir().join(format!("rsl-iop-test-{}.sock", std::process::id()));
        let exec = MockExecutor::new();
        let mut srv = InteropServer::start(sock.clone(), exec.clone()).unwrap();

        let send = |req: &InteropRequest| -> InteropResponse {
            let mut s = UnixStream::connect(&sock).unwrap();
            write_interop_request(&mut s, req).unwrap();
            read_interop_response(&mut s).unwrap().unwrap()
        };

        assert!(matches!(
            send(&InteropRequest::Open {
                target: "https://renkuos.org".into()
            }),
            InteropResponse::Ok { .. }
        ));
        assert!(matches!(
            send(&InteropRequest::Open {
                target: "/mnt/boot/home/doc.pdf".into()
            }),
            InteropResponse::Ok { .. }
        ));
        assert!(matches!(
            send(&InteropRequest::Open {
                target: "/mnt/boot/home/../../etc/passwd".into()
            }),
            InteropResponse::Error { .. }
        ));

        let run_resp = send(&InteropRequest::Run {
            program: "StyledEdit".into(),
            args: vec!["/mnt/boot/home/notes.txt".into(), "--line".into()],
            cwd: "/mnt/boot/home".into(),
        });
        assert_eq!(
            run_resp,
            InteropResponse::RunResult {
                exit_code: 0,
                stdout: b"ran:StyledEdit".to_vec(),
                stderr: Vec::new(),
            }
        );

        assert!(matches!(
            send(&InteropRequest::ClipSet {
                text: "RenkuOS clipboard".into()
            }),
            InteropResponse::Ok { .. }
        ));
        assert_eq!(
            send(&InteropRequest::ClipGet),
            InteropResponse::ClipData {
                text: "RenkuOS clipboard".into()
            }
        );

        assert_eq!(
            *exec.opened.lock().unwrap(),
            vec![
                ValidatedOpenTarget::Url("https://renkuos.org".into()),
                ValidatedOpenTarget::RenkuPath("/boot/home/doc.pdf".into()),
            ]
        );
        assert_eq!(
            *exec.ran.lock().unwrap(),
            vec![(
                "StyledEdit".into(),
                vec!["/boot/home/notes.txt".into(), "--line".into()],
                Some("/boot/home".into()),
            )]
        );

        srv.stop();
        assert!(!sock.exists());
    }

    #[test]
    fn test_renku_host_executor_policy_and_timeout() {
        let denied = RenkuHostExecutor {
            allow_host_exec: false,
            cmd_timeout: Duration::from_secs(1),
        };
        let err = denied.run_host_command("echo", &["hi".into()], None).unwrap_err();
        assert!(err.contains("disabled"));

        let timed = RenkuHostExecutor {
            allow_host_exec: true,
            cmd_timeout: Duration::from_millis(120),
        };
        let err = timed
            .run_host_command("/bin/sh", &["-c".into(), "sleep 5".into()], None)
            .unwrap_err();
        assert!(err.contains("timed out"), "unexpected error: {err}");
    }

    #[test]
    fn test_validate_safe_renku_open_path_blocks_symlinks_and_executables() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("rsl-open-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let doc = dir.join("report.pdf");
        std::fs::write(&doc, b"%PDF-1.7").unwrap();
        std::fs::set_permissions(&doc, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(validate_safe_renku_open_path(&doc).is_ok());
        assert!(validate_safe_renku_open_path(&dir).is_ok());

        let script = dir.join("evil.sh");
        std::fs::write(&script, b"#!/bin/sh\necho pwned\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = validate_safe_renku_open_path(&script).unwrap_err();
        assert!(err.contains("executable"), "unexpected err: {err}");

        let sym = dir.join("link.pdf");
        std::os::unix::fs::symlink(&doc, &sym).unwrap();
        let err2 = validate_safe_renku_open_path(&sym).unwrap_err();
        assert!(err2.contains("symlink"), "unexpected err: {err2}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ssh_agent_host_bridge_proxies_bytes() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("rsl-ssh-bridge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fake_agent_sock = dir.join("host-agent.sock");
        let bridge_sock = dir.join("vsock_20004");
        let agent_listener = UnixListener::bind(&fake_agent_sock).unwrap();

        let echo_thread = thread::spawn(move || {
            let (mut s, _) = agent_listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });

        let mut bridge =
            SshAgentHostBridge::start_with_target(bridge_sock.clone(), Some(fake_agent_sock))
                .unwrap();

        let mut client = UnixStream::connect(&bridge_sock).unwrap();
        let msg = b"\x00\x00\x00\x01\x0b"; // SSH_AGENTC_REQUEST_IDENTITIES
        client.write_all(msg).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, msg);

        echo_thread.join().unwrap();
        bridge.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
