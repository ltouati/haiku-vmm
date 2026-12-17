// SPDX-License-Identifier: MIT
//! `rsl-gui`: Native RenkuOS desktop renderer, Deskbar tray controller, and VM
//! Configuration Popup for Renku Subsystem for Linux (RSL).

use std::env;
use std::path::PathBuf;
use std::process;

use rsl_proto::gui::DEFAULT_GUI_PORT;

const DEFAULT_DAEMON_SOCK: &str = "/tmp/rsld.sock";

#[cfg_attr(not(target_os = "haiku"), allow(dead_code))]
struct CliArgs {
    endpoint: rsl_gui::session::ListenEndpoint,
    shm_area_file: Option<PathBuf>,
    daemon_sock: Option<PathBuf>,
    audio_unix: Option<PathBuf>,
    video_unix: Option<PathBuf>,
    deskbar: bool,
    no_clipboard: bool,
    tray_addon: Option<PathBuf>,
}

fn parse_args() -> CliArgs {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let launched_without_args = raw_args.is_empty();

    let mut unix_path: Option<PathBuf> = None;
    let mut tcp_port: u16 = DEFAULT_GUI_PORT;
    let mut shm_area_file: Option<PathBuf> = None;
    let mut daemon_sock: Option<PathBuf> = None;
    let mut audio_unix: Option<PathBuf> = None;
    let mut video_unix: Option<PathBuf> = None;
    let mut deskbar = false;
    let mut no_clipboard = false;
    let mut tray_addon: Option<PathBuf> = None;

    let mut args = raw_args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--unix" => {
                if let Some(p) = args.next() {
                    unix_path = Some(PathBuf::from(p));
                }
            }
            "--tcp" => {
                if let Some(p) = args.next()
                    && let Ok(parsed) = p.parse::<u16>()
                {
                    tcp_port = parsed;
                }
            }
            "--shm-area-file" => {
                if let Some(p) = args.next() {
                    shm_area_file = Some(PathBuf::from(p));
                }
            }
            "--daemon-sock" => {
                if let Some(p) = args.next() {
                    daemon_sock = Some(PathBuf::from(p));
                }
            }
            "--audio-unix" => {
                if let Some(p) = args.next() {
                    audio_unix = Some(PathBuf::from(p));
                }
            }
            "--video-unix" => {
                if let Some(p) = args.next() {
                    video_unix = Some(PathBuf::from(p));
                }
            }
            "--deskbar" => {
                deskbar = true;
            }
            "--no-clipboard" => {
                no_clipboard = true;
            }
            "--tray-addon" => {
                if let Some(p) = args.next() {
                    tray_addon = Some(PathBuf::from(p));
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: rsl-gui [--unix <socket_path> | --tcp <port>] \
                     [--shm-area-file <path>] [--daemon-sock <path>] [--deskbar] \
                     [--tray-addon <path>]"
                );
                process::exit(0);
            }
            other => {
                eprintln!("rsl-gui: unknown argument '{other}'");
                process::exit(2);
            }
        }
    }

    if launched_without_args {
        deskbar = true;
    }
    if deskbar && daemon_sock.is_none() {
        daemon_sock = Some(PathBuf::from(DEFAULT_DAEMON_SOCK));
    }

    let endpoint = match unix_path {
        Some(p) => rsl_gui::session::ListenEndpoint::Unix(p),
        None => rsl_gui::session::ListenEndpoint::Tcp(tcp_port),
    };
    CliArgs {
        endpoint,
        shm_area_file,
        daemon_sock,
        audio_unix,
        video_unix,
        deskbar,
        no_clipboard,
        tray_addon,
    }
}

#[cfg(target_os = "haiku")]
fn resolve_tray_addon(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p);
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("rsl-tray");
        if sibling.exists() {
            return Some(sibling);
        }
    }
    for system_cand in [
        "/boot/system/data/rsl/rsl-tray",
        "/boot/system/bin/rsl-tray",
    ] {
        let p = PathBuf::from(system_cand);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

#[cfg(target_os = "haiku")]
fn run_platform(cli: CliArgs) {
    use rsl_gui::backend::{GuiBackend, GuiEventHandler, VmConfigEdit, renku::RenkuBackend};
    use rsl_gui::control::{
        VmControlService, VmStatusSink, VmStatusSnapshot, decode_vm_action,
    };
    use rsl_gui::session::GuiSession;
    use rsl_gui::shm::ShmAttachment;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    struct AppEventHandler {
        session: Arc<GuiSession>,
        backend: Arc<RenkuBackend>,
        control: Option<Arc<VmControlService>>,
        tray_addon: Option<PathBuf>,
        install_deskbar: bool,
        cli_action_busy: Arc<AtomicBool>,
    }

    impl GuiEventHandler for AppEventHandler {
        fn on_ready(&self, screen_w: u32, screen_h: u32) {
            self.session.on_ready(screen_w, screen_h);
            if self.install_deskbar
                && let Some(ref tray_path) = self.tray_addon
            {
                self.backend.install_deskbar(tray_path);
            }
            if let Some(ref ctrl) = self.control {
                ctrl.request_refresh();
            }
        }

        fn on_pointer_enter(&self, wid: u32, x: f32, y: f32) {
            self.session.on_pointer_enter(wid, x, y);
        }

        fn on_pointer_leave(&self, wid: u32, x: f32, y: f32) {
            self.session.on_pointer_leave(wid, x, y);
        }

        fn on_pointer_motion(&self, wid: u32, x: f32, y: f32) {
            self.session.on_pointer_motion(wid, x, y);
        }

        fn on_pointer_wheel(&self, wid: u32, dx: f32, dy: f32) {
            self.session.on_pointer_wheel(wid, dx, dy);
        }

        fn on_pointer_button(&self, wid: u32, linux_btn: u32, pressed: bool) {
            self.session.on_pointer_button(wid, linux_btn, pressed);
        }

        fn on_key(&self, wid: u32, renku_key: i32, renku_mods: u32, pressed: bool, utf8: &str) {
            self.session.on_key(wid, renku_key, renku_mods, pressed, utf8);
        }

        fn on_configure(&self, wid: u32, width: u32, height: u32, active: bool) {
            self.session.on_configure(wid, width, height, active);
        }

        fn on_close_requested(&self, wid: u32) -> bool {
            self.session.on_close_requested(wid)
        }

        fn on_keymap_changed(&self) {
            self.session.on_keymap_changed();
        }

        fn on_clipboard_changed(&self) {
            self.session.on_clipboard_changed();
        }

        fn on_tray_toggle_popup(&self, screen_x: f32, screen_y: f32) {
            let snap = self
                .control
                .as_ref()
                .map(|c| {
                    c.request_refresh();
                    c.latest_status()
                })
                .unwrap_or_else(VmStatusSnapshot::default);
            self.backend.toggle_config_popup(screen_x, screen_y, &snap);
        }

        fn on_vm_action(&self, raw_action: i32) {
            if let (Some(ctrl), Some(action)) =
                (self.control.as_ref(), decode_vm_action(raw_action))
            {
                ctrl.dispatch_action(action);
            }
        }

        fn on_vm_set_config(&self, edit: VmConfigEdit, restart_if_running: bool) {
            if let Some(ref ctrl) = self.control {
                let mut cfg = ctrl.latest_status().config;
                cfg.memory_mib = u64::from(edit.memory_mib);
                cfg.cpus = u8::try_from(edit.cpus).unwrap_or(u8::MAX).max(1);
                cfg.idle_timeout_secs = edit.idle_timeout_secs;
                cfg.enable_net = edit.net_enabled;
                cfg.enable_balloon = edit.balloon_enabled;
                cfg.enable_share = edit.share_enabled;
                cfg.enable_gui = edit.gui_enabled;
                cfg.enable_audio = edit.audio_enabled;
                cfg.enable_webcam = edit.webcam_enabled;
                cfg.enable_gpu_3d = edit.gpu_3d_enabled;
                cfg.enable_docker = edit.docker_enabled;
                ctrl.dispatch_set_config(cfg, restart_if_running);
            }
        }

        fn on_vm_switch_distro(&self, name: String) {
            if let Some(ref ctrl) = self.control {
                ctrl.dispatch_switch_distro(name);
            }
        }

        fn on_rsl_cli_action(&self, action: String, arg: String) {
            if action == "open_terminal" {
                let _ = std::thread::Builder::new()
                    .name("rsl-gui-term".into())
                    .spawn(|| {
                        let _ = std::process::Command::new("/boot/system/apps/Terminal")
                            .arg("/boot/system/bin/rsl")
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn();
                    });
                return;
            }

            let is_compact = action == "compact";
            if !is_compact {
                let valid_token = !arg.is_empty()
                    && arg.len() <= 64
                    && arg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !arg.starts_with('.')
                    && !arg.contains("..");
                if !valid_token {
                    self.backend.set_popup_activity(
                        false,
                        "Invalid name — use letters, digits, '-', '_' or '.'.",
                        None,
                    );
                    return;
                }
            }

            let (args_vec, start_msg, switch_tab, notif_title): (
                Vec<String>,
                String,
                Option<i32>,
                String,
            ) = match action.as_str() {
                "compact" => (
                    vec!["--compact".into()],
                    "Compacting VM disk (fstrim)...".into(),
                    None,
                    "RSL Disk Compaction".into(),
                ),
                "add_distro" => (
                    vec!["--install".into(), arg.clone()],
                    format!("Adding '{arg}' distribution... (live output in Logs tab)"),
                    Some(3),
                    format!("RSL Distribution ({arg})"),
                ),
                "snap_create" => (
                    vec!["--snapshot".into(), arg.clone()],
                    format!("Creating snapshot '{arg}'..."),
                    None,
                    "RSL Snapshot".into(),
                ),
                "snap_restore" => (
                    vec!["--restore".into(), arg.clone()],
                    format!("Restoring snapshot '{arg}'..."),
                    None,
                    "RSL Snapshot".into(),
                ),
                "snap_delete" => (
                    vec!["--delete-snapshot".into(), arg.clone()],
                    format!("Deleting snapshot '{arg}'..."),
                    None,
                    "RSL Snapshot".into(),
                ),
                "install_app" => (
                    vec!["--install-app".into(), arg.clone()],
                    format!("Installing '{arg}'... (live output in Logs tab)"),
                    Some(3),
                    format!("RSL App Install ({arg})"),
                ),
                _ => return,
            };

            if self
                .cli_action_busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                self.backend.set_popup_activity(
                    true,
                    "Another task is already running — see Logs tab.",
                    Some(3),
                );
                return;
            }

            self.backend
                .set_popup_activity(true, &start_msg, switch_tab);

            let busy_flag = Arc::clone(&self.cli_action_busy);
            let backend = Arc::clone(&self.backend);
            let control = self.control.clone();
            let action_name = action;
            let arg_name = arg;

            let spawn_res = std::thread::Builder::new()
                .name("rsl-gui-cli-act".into())
                .spawn(move || {
                    let rsl_bin = if std::path::Path::new("/boot/system/bin/rsl").exists() {
                        "/boot/system/bin/rsl"
                    } else {
                        "rsl"
                    };

                    // For `add_distro` (`rsl --install`), append live output to `provision.log`
                    // so the Logs tab streams download/unpack progress in real time.
                    let output = std::process::Command::new(rsl_bin)
                        .args(&args_vec)
                        .stdin(std::process::Stdio::null())
                        .output();

                    let (ok, summary) = match output {
                        Ok(out) if out.status.success() => {
                            let stdout_str = String::from_utf8_lossy(&out.stdout);
                            let last_line = stdout_str
                                .lines()
                                .rev()
                                .find(|l| !l.trim().is_empty())
                                .map(str::trim)
                                .unwrap_or("");
                            let msg = match action_name.as_str() {
                                "install_app" if arg_name == "dev-tools" => {
                                    "Installed dev-tools in Linux VM.".into()
                                }
                                "install_app" => {
                                    format!("Installed {arg_name} — check Deskbar → Applications → Linux Apps.")
                                }
                                "add_distro" => {
                                    format!("Added '{arg_name}' distribution — select it in the dropdown.")
                                }
                                "compact" if !last_line.is_empty() => {
                                    format!("Compact complete: {last_line}")
                                }
                                "compact" => "VM disk compacted.".into(),
                                "snap_create" => format!("Created snapshot '{arg_name}'."),
                                "snap_restore" => format!("Restored snapshot '{arg_name}'."),
                                "snap_delete" => format!("Deleted snapshot '{arg_name}'."),
                                _ => "Task completed.".into(),
                            };
                            (true, msg)
                        }
                        Ok(out) => {
                            let stderr_str = String::from_utf8_lossy(&out.stderr);
                            let err_line = stderr_str
                                .lines()
                                .rev()
                                .find(|l| !l.trim().is_empty())
                                .map(str::trim)
                                .unwrap_or("command failed (see Logs tab)");
                            let short_err: String = err_line.chars().take(120).collect();
                            (false, format!("Failed: {short_err}"))
                        }
                        Err(e) => (false, format!("Failed to launch rsl: {e}")),
                    };

                    busy_flag.store(false, Ordering::Release);
                    backend.set_popup_activity(false, &summary, None);
                    backend.send_notification(&notif_title, &summary, !ok);
                    if let Some(ref ctrl) = control {
                        ctrl.request_refresh();
                    }
                });

            if spawn_res.is_err() {
                self.cli_action_busy.store(false, Ordering::Release);
                self.backend
                    .set_popup_activity(false, "Failed to start background task thread.", None);
            }
        }

        fn on_file_drop(&self, wid: u32, x: f32, y: f32, paths: String) {
            let mut uris = String::new();
            for line in paths.lines() {
                if let Some(linux_path) =
                    rsl_proto::renku_to_linux_path(line, rsl_proto::DEFAULT_HOST_MOUNT)
                {
                    uris.push_str("file://");
                    for b in linux_path.as_bytes() {
                        if b.is_ascii_alphanumeric()
                            || matches!(*b, b'/' | b'-' | b'_' | b'.' | b'~')
                        {
                            uris.push(*b as char);
                        } else {
                            uris.push_str(&format!("%{b:02X}"));
                        }
                    }
                    uris.push_str("\r\n");
                }
            }
            if !uris.is_empty() {
                self.session.on_file_drop(wid, x, y, uris);
            }
        }

        fn on_open_url(&self, url: String) {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return;
            }
            let _ = std::thread::Builder::new()
                .name("rsl-gui-open-url".into())
                .spawn(move || {
                    let open_bin = if std::path::Path::new("/boot/system/bin/open").exists() {
                        "/boot/system/bin/open"
                    } else {
                        "open"
                    };
                    let mut cmd = std::process::Command::new(open_bin);
                    cmd.arg(&url)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null());
                    let ca_bundle = std::path::Path::new(
                        "/boot/home/config/settings/rsl/certs/ca-bundle.pem",
                    );
                    if ca_bundle.is_file() {
                        cmd.env("CURL_CA_BUNDLE", ca_bundle);
                        cmd.env("SSL_CERT_FILE", ca_bundle);
                    }
                    let _ = cmd.status();
                });
        }
    }

    static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

    // Async-signal-safe: only sets an atomic flag; watcher thread calls `backend.quit()`.
    extern "C" fn on_signal(_sig: libc::c_int) {
        SIGNAL_STOP.store(true, Ordering::SeqCst);
    }

    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let backend = RenkuBackend::new();
    let done = Arc::new(AtomicBool::new(false));
    let watch_backend = Arc::clone(&backend);
    let watch_done = Arc::clone(&done);
    let sig_watcher = thread::Builder::new()
        .name("rsl-gui-sig".into())
        .spawn(move || {
            while !watch_done.load(Ordering::Acquire) {
                if SIGNAL_STOP.load(Ordering::SeqCst) {
                    watch_backend.quit();
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        })
        .ok();

    let session = GuiSession::new(
        cli.endpoint,
        ShmAttachment::new(cli.shm_area_file),
        Arc::clone(&backend) as Arc<dyn GuiBackend>,
    );
    if cli.no_clipboard {
        session.set_clipboard_enabled(false);
    }
    let control = cli.daemon_sock.map(|sock| {
        VmControlService::start(sock, Arc::clone(&backend) as Arc<dyn VmStatusSink>)
    });
    let mut audio_capture_bridge = cli.audio_unix.as_ref().and_then(|sock| {
        let mut in_os = sock.clone().into_os_string();
        in_os.push(".in");
        let in_sock = PathBuf::from(in_os);
        let source = rsl_gui::backend::renku::RenkuAudioSource::new();
        rsl_gui::audio::AudioCaptureBridge::start(in_sock, source).ok()
    });
    let mut audio_bridge = cli.audio_unix.and_then(|sock| {
        let sink = rsl_gui::backend::renku::RenkuAudioSink::new();
        rsl_gui::audio::AudioBridge::start(sock, sink).ok()
    });
    let mut video_capture_bridge = cli.video_unix.and_then(|sock| {
        let source = rsl_gui::backend::renku::RenkuVideoSource::new();
        rsl_gui::video::VideoCaptureBridge::start(sock, source).ok()
    });
    let tray_addon = resolve_tray_addon(cli.tray_addon);

    let handler: Arc<dyn GuiEventHandler> = Arc::new(AppEventHandler {
        session: Arc::clone(&session),
        backend: Arc::clone(&backend),
        control: control.clone(),
        tray_addon,
        install_deskbar: cli.deskbar,
        cli_action_busy: Arc::new(AtomicBool::new(false)),
    });
    backend.run_event_loop(handler);
    done.store(true, Ordering::Release);
    if let Some(ref mut ab) = audio_bridge {
        ab.stop();
    }
    if let Some(ref mut acb) = audio_capture_bridge {
        acb.stop();
    }
    if let Some(ref mut vcb) = video_capture_bridge {
        vcb.stop();
    }
    if let Some(ref ctrl) = control {
        ctrl.stop();
    }
    session.stop();
    if let Some(h) = sig_watcher {
        let _ = h.join();
    }
}

#[cfg(not(target_os = "haiku"))]
fn run_platform(_cli: CliArgs) {
    eprintln!(
        "rsl-gui requires RenkuOS libbe.so at runtime (use `cargo test -p rsl-gui` on Linux)."
    );
    process::exit(1);
}

fn main() {
    let cli = parse_args();
    run_platform(cli);
}
