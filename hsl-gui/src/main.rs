// SPDX-License-Identifier: MIT
//! `hsl-gui`: Native Haiku/RenkuOS desktop renderer for Linux Wayland apps over VirtIO-Vsock + IVSHMEM.

use std::env;
use std::path::PathBuf;
use std::process;

use hsl_proto::gui::DEFAULT_GUI_PORT;

fn parse_args() -> (hsl_gui::session::ListenEndpoint, Option<PathBuf>) {
    let mut unix_path: Option<PathBuf> = None;
    let mut tcp_port: u16 = DEFAULT_GUI_PORT;
    let mut shm_area_file: Option<PathBuf> = None;

    let mut args = env::args().skip(1);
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
            "--help" | "-h" => {
                println!(
                    "Usage: hsl-gui [--unix <socket_path> | --tcp <port>] [--shm-area-file <path>]"
                );
                process::exit(0);
            }
            other => {
                eprintln!("hsl-gui: unknown argument '{other}'");
                process::exit(2);
            }
        }
    }

    let endpoint = match unix_path {
        Some(p) => hsl_gui::session::ListenEndpoint::Unix(p),
        None => hsl_gui::session::ListenEndpoint::Tcp(tcp_port),
    };
    (endpoint, shm_area_file)
}

#[cfg(target_os = "haiku")]
fn run_platform(endpoint: hsl_gui::session::ListenEndpoint, shm_area_file: Option<PathBuf>) {
    use hsl_gui::backend::{GuiBackend, GuiEventHandler, haiku::HaikuBackend};
    use hsl_gui::session::GuiSession;
    use hsl_gui::shm::ShmAttachment;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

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

    let backend = HaikuBackend::new();
    let done = Arc::new(AtomicBool::new(false));
    let watch_backend = Arc::clone(&backend);
    let watch_done = Arc::clone(&done);
    let sig_watcher = thread::Builder::new()
        .name("hsl-gui-sig".into())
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
        endpoint,
        ShmAttachment::new(shm_area_file),
        Arc::clone(&backend) as Arc<dyn GuiBackend>,
    );
    let handler: Arc<dyn GuiEventHandler> = Arc::new(Arc::clone(&session));
    backend.run_event_loop(handler);
    done.store(true, Ordering::Release);
    session.stop();
    if let Some(h) = sig_watcher {
        let _ = h.join();
    }
}

#[cfg(not(target_os = "haiku"))]
fn run_platform(_endpoint: hsl_gui::session::ListenEndpoint, _shm_area_file: Option<PathBuf>) {
    eprintln!("hsl-gui requires Haiku/RenkuOS libbe.so at runtime (use `cargo test -p hsl-gui` on Linux).");
    process::exit(1);
}

fn main() {
    let (endpoint, shm_area_file) = parse_args();
    run_platform(endpoint, shm_area_file);
}
