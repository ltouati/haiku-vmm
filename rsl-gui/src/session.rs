// SPDX-License-Identifier: MIT
//! Core `rsl-gui` protocol session: Unix/TCP listener, `rsl-proto` framing, IVSHMEM zero-copy
//! frame blitting, `FrameAck` pacing, live keymap sync, and echo-suppressed clipboard sync.

use std::collections::HashSet;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_OPEN_WINDOWS: usize = 64;
const MAX_SHM_COPY_BYTES: usize = 32 * 1024 * 1024;

use rsl_proto::gui::{
    GUI_PROTOCOL_VERSION, GuiGuestMsg, GuiHostMsg, MAX_GUI_CLIPBOARD_LEN, MAX_GUI_KEYMAP_LEN,
    read_gui_guest_msg, write_gui_host_msg,
};

use crate::backend::{BlitRect, GuiBackend, GuiEventHandler};
use crate::keymap::{
    CompiledRenkuKeyMap, XKB_MOD_LOCK, XKB_MOD_MOD5, XKB_MOD_SHIFT, renku_keycode_to_evdev,
    renku_mods_to_xkb,
};
use crate::shm::ShmAttachment;

/// Listener endpoint for `rsl-gui` (`--unix` or `--tcp`).
#[derive(Clone, Debug)]
pub enum ListenEndpoint {
    Unix(PathBuf),
    Tcp(u16),
}

enum ClientStream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl ClientStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Unix(s) => Ok(Self::Unix(s.try_clone()?)),
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
        }
    }

    fn shutdown_both(&self) {
        match self {
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    fn raw_fd(&self) -> i32 {
        match self {
            Self::Unix(s) => s.as_raw_fd(),
            Self::Tcp(s) => s.as_raw_fd(),
        }
    }
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

enum GuiListener {
    Unix { listener: UnixListener, path: PathBuf },
    Tcp(TcpListener),
}

impl GuiListener {
    fn bind(endpoint: &ListenEndpoint) -> io::Result<Self> {
        match endpoint {
            ListenEndpoint::Unix(path) => {
                let listener = rsl_proto::bind_private_unix_listener(path)?;
                listener.set_nonblocking(true)?;
                Ok(Self::Unix {
                    listener,
                    path: path.clone(),
                })
            }
            ListenEndpoint::Tcp(port) => {
                let listener = TcpListener::bind(("127.0.0.1", *port))?;
                listener.set_nonblocking(true)?;
                Ok(Self::Tcp(listener))
            }
        }
    }

    fn accept(&self) -> io::Result<ClientStream> {
        match self {
            Self::Unix { listener, .. } => {
                let (s, _) = listener.accept()?;
                s.set_nonblocking(false)?;
                Ok(ClientStream::Unix(s))
            }
            Self::Tcp(listener) => {
                let (s, _) = listener.accept()?;
                s.set_nonblocking(false)?;
                let _ = s.set_nodelay(true);
                Ok(ClientStream::Tcp(s))
            }
        }
    }
}

impl Drop for GuiListener {
    fn drop(&mut self) {
        if let Self::Unix { path, .. } = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct ActiveSender {
    conn_id: u64,
    writer: ClientStream,
}

#[derive(Default)]
struct HostSender {
    inner: Mutex<Option<ActiveSender>>,
}

impl HostSender {
    fn set(&self, conn_id: u64, writer: ClientStream) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(ActiveSender { conn_id, writer });
        }
    }

    fn clear(&self, conn_id: u64) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.as_ref().is_some_and(|a| a.conn_id == conn_id)
        {
            *guard = None;
        }
    }

    fn shutdown_active(&self) {
        if let Ok(guard) = self.inner.lock()
            && let Some(active) = guard.as_ref()
        {
            active.writer.shutdown_both();
        }
    }

    fn send(&self, msg: &GuiHostMsg) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        let Some(active) = guard.as_mut() else {
            return false;
        };
        write_gui_host_msg(&mut active.writer, msg).is_ok()
    }
}

/// Core `rsl-gui` host session coordinating the native `GuiBackend` and the guest Wayland bridge.
pub struct GuiSession {
    endpoint: ListenEndpoint,
    backend: Arc<dyn GuiBackend>,
    sender: HostSender,
    shm: Mutex<ShmAttachment>,
    screen_w: AtomicU32,
    screen_h: AtomicU32,
    stop: AtomicBool,
    keymap_last: Mutex<String>,
    compiled_keymap: Mutex<CompiledRenkuKeyMap>,
    last_synthetic_evdev: Mutex<Option<u32>>,
    clipboard_last: Mutex<String>,
    clipboard_enabled: AtomicBool,
    open_windows: Mutex<HashSet<u32>>,
    active_windows: Mutex<HashSet<u32>>,
    close_sent: Mutex<HashSet<u32>>,
    server_thread: Mutex<Option<JoinHandle<()>>>,
}

impl GuiSession {
    #[must_use]
    pub fn new(
        endpoint: ListenEndpoint,
        shm: ShmAttachment,
        backend: Arc<dyn GuiBackend>,
    ) -> Arc<Self> {
        Arc::new(Self {
            endpoint,
            backend,
            sender: HostSender::default(),
            shm: Mutex::new(shm),
            screen_w: AtomicU32::new(1920),
            screen_h: AtomicU32::new(1080),
            stop: AtomicBool::new(false),
            keymap_last: Mutex::new(String::new()),
            compiled_keymap: Mutex::new(CompiledRenkuKeyMap::default()),
            last_synthetic_evdev: Mutex::new(None),
            clipboard_last: Mutex::new(String::new()),
            clipboard_enabled: AtomicBool::new(true),
            open_windows: Mutex::new(HashSet::new()),
            active_windows: Mutex::new(HashSet::new()),
            close_sent: Mutex::new(HashSet::new()),
            server_thread: Mutex::new(None),
        })
    }

    pub fn set_clipboard_enabled(&self, enabled: bool) {
        self.clipboard_enabled.store(enabled, Ordering::Release);
    }

    /// Start the background listener thread (called from `on_ready` or directly in tests).
    pub fn start_server(self: &Arc<Self>) -> io::Result<()> {
        let listener = GuiListener::bind(&self.endpoint)?;
        let session = Arc::clone(self);
        let handle = thread::Builder::new()
            .name("rsl-gui-srv".into())
            .spawn(move || session.server_loop(listener))
            .map_err(io::Error::other)?;
        if let Ok(mut slot) = self.server_thread.lock() {
            *slot = Some(handle);
        }
        Ok(())
    }

    /// Signal stop, interrupt active client socket, and join the listener thread.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.sender.shutdown_active();
        if let Ok(mut slot) = self.server_thread.lock()
            && let Some(h) = slot.take()
        {
            let _ = h.join();
        }
    }

    fn server_loop(self: Arc<Self>, listener: GuiListener) {
        let mut next_conn_id = 1u64;
        while !self.stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok(stream) => {
                    let conn_id = next_conn_id;
                    next_conn_id = next_conn_id.wrapping_add(1).max(1);
                    let rcvbuf: libc::c_int = 262_144;
                    unsafe {
                        libc::setsockopt(
                            stream.raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_RCVBUF,
                            (&rcvbuf as *const libc::c_int).cast(),
                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                        );
                    }
                    self.handle_connection(conn_id, stream);
                    self.sender.clear(conn_id);
                    if let Ok(mut ow) = self.open_windows.lock() {
                        ow.clear();
                    }
                    if let Ok(mut aw) = self.active_windows.lock() {
                        aw.clear();
                    }
                    if let Ok(mut cs) = self.close_sent.lock() {
                        cs.clear();
                    }
                    if let Ok(mut ls) = self.last_synthetic_evdev.lock() {
                        *ls = None;
                    }
                    self.backend.destroy_all_windows();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn handle_connection(&self, conn_id: u64, mut stream: ClientStream) {
        match read_gui_guest_msg(&mut stream) {
            Ok(GuiGuestMsg::Hello { version }) if version == GUI_PROTOCOL_VERSION => {}
            _ => return,
        }

        let ack = GuiHostMsg::HelloAck {
            version: GUI_PROTOCOL_VERSION,
            ok: true,
            screen_width: self.screen_w.load(Ordering::Acquire),
            screen_height: self.screen_h.load(Ordering::Acquire),
        };
        if write_gui_host_msg(&mut stream, &ack).is_err() {
            return;
        }
        let Ok(writer) = stream.try_clone() else {
            return;
        };
        self.sender.set(conn_id, writer);
        self.sync_host_keymap(true);
        // Do NOT push host clipboard unconditionally on connect; push lazily once a Linux window
        // actually gains focus (`on_configure(..., active: true)`) so a disconnected/reconnecting
        // guest cannot snoop native host clipboard contents without a focused Linux window.

        let attached_shm = self
            .shm
            .lock()
            .map(|mut s| s.try_attach())
            .unwrap_or(0);
        self.sender.send(&GuiHostMsg::FrameAck {
            window_id: 0,
            seq: attached_shm as u32,
        });

        let mut shm_scratch: Vec<u8> = Vec::new();
        while !self.stop.load(Ordering::SeqCst) {
            let msg = match read_gui_guest_msg(&mut stream) {
                Ok(m) => m,
                Err(_) => break,
            };
            match msg {
                GuiGuestMsg::Hello { .. } => {}
                GuiGuestMsg::WindowCreate {
                    window_id,
                    width,
                    height,
                    title,
                    ..
                } => {
                    if window_id == 0 {
                        continue;
                    }
                    let allowed = if let Ok(mut ow) = self.open_windows.lock() {
                        if !ow.contains(&window_id) && ow.len() >= MAX_OPEN_WINDOWS {
                            false
                        } else {
                            ow.insert(window_id);
                            true
                        }
                    } else {
                        false
                    };
                    if !allowed {
                        continue;
                    }
                    if let Ok(mut cs) = self.close_sent.lock() {
                        cs.remove(&window_id);
                    }
                    self.backend.create_window(window_id, width, height, &title);
                }
                GuiGuestMsg::WindowTitle { window_id, title } => {
                    self.backend.set_title(window_id, &title);
                }
                GuiGuestMsg::WindowIcon {
                    window_id,
                    png_bytes,
                    ..
                } => {
                    let known = self
                        .open_windows
                        .lock()
                        .is_ok_and(|ow| ow.contains(&window_id));
                    if known {
                        self.backend.set_window_icon(window_id, &png_bytes);
                    }
                }
                GuiGuestMsg::WindowFrame {
                    window_id,
                    buf_width,
                    buf_height,
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    stride,
                    pixels,
                } => {
                    self.backend.blit_window(
                        window_id,
                        BlitRect {
                            buf_w: buf_width,
                            buf_h: buf_height,
                            dx: damage_x,
                            dy: damage_y,
                            dw: damage_w,
                            dh: damage_h,
                            stride,
                        },
                        &pixels,
                    );
                    self.sender.send(&GuiHostMsg::FrameAck {
                        window_id,
                        seq: 0,
                    });
                }
                GuiGuestMsg::WindowFrameShm {
                    window_id,
                    buf_width,
                    buf_height,
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    stride,
                    shm_offset,
                    seq,
                } => {
                    std::sync::atomic::fence(Ordering::Acquire);
                    let copy_len = (stride as usize).checked_mul(damage_h as usize);
                    if let Some(len) = copy_len
                        && len > 0
                        && len <= MAX_SHM_COPY_BYTES
                    {
                        shm_scratch.resize(len, 0);
                        let copied = self
                            .shm
                            .lock()
                            .is_ok_and(|shm| shm.copy_range(shm_offset as usize, &mut shm_scratch));
                        if copied {
                            self.backend.blit_window(
                                window_id,
                                BlitRect {
                                    buf_w: buf_width,
                                    buf_h: buf_height,
                                    dx: damage_x,
                                    dy: damage_y,
                                    dw: damage_w,
                                    dh: damage_h,
                                    stride,
                                },
                                &shm_scratch,
                            );
                        }
                    }
                    self.sender.send(&GuiHostMsg::FrameAck { window_id, seq });
                }
                GuiGuestMsg::WindowDestroy { window_id } => {
                    if let Ok(mut ow) = self.open_windows.lock() {
                        ow.remove(&window_id);
                    }
                    if let Ok(mut aw) = self.active_windows.lock() {
                        aw.remove(&window_id);
                    }
                    if let Ok(mut cs) = self.close_sent.lock() {
                        cs.remove(&window_id);
                    }
                    self.backend.destroy_window(window_id);
                }
                GuiGuestMsg::ClipboardSet { text } => {
                    if !self.clipboard_enabled.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Ok(mut last) = self.clipboard_last.lock() {
                        *last = text.clone();
                    }
                    self.backend.write_clipboard(&text);
                }
            }
        }
    }

    pub fn sync_host_keymap(&self, force: bool) {
        let Some(compiled) = self.backend.read_compiled_keymap() else {
            return;
        };
        let xkb = compiled.xkb_keymap.clone();
        if xkb.is_empty() || xkb.len() > MAX_GUI_KEYMAP_LEN {
            return;
        }
        if let Ok(mut km) = self.compiled_keymap.lock() {
            *km = compiled;
        }
        {
            let Ok(mut last) = self.keymap_last.lock() else {
                return;
            };
            if !force && *last == xkb {
                return;
            }
            *last = xkb.clone();
        }
        self.sender.send(&GuiHostMsg::Keymap { xkb_keymap: xkb });
    }

    pub fn sync_host_clipboard(&self, force: bool) {
        if !self.clipboard_enabled.load(Ordering::Acquire) {
            return;
        }
        let Some(text) = self.backend.read_clipboard() else {
            return;
        };
        if text.len() > MAX_GUI_CLIPBOARD_LEN {
            return;
        }
        {
            let Ok(mut last) = self.clipboard_last.lock() else {
                return;
            };
            if !force && *last == text {
                return;
            }
            *last = text.clone();
        }
        self.sender.send(&GuiHostMsg::ClipboardUpdate { text });
    }
}

impl GuiEventHandler for Arc<GuiSession> {
    fn on_ready(&self, screen_w: u32, screen_h: u32) {
        self.screen_w.store(screen_w.max(640), Ordering::Release);
        self.screen_h.store(screen_h.max(480), Ordering::Release);
        if let Err(e) = self.start_server() {
            eprintln!("rsl-gui: failed to start listener: {e}");
            self.backend.quit();
        }
    }

    fn on_pointer_enter(&self, wid: u32, x: f32, y: f32) {
        self.sender.send(&GuiHostMsg::PointerEnter {
            window_id: wid,
            x,
            y,
        });
    }

    fn on_pointer_leave(&self, wid: u32, _x: f32, _y: f32) {
        self.sender.send(&GuiHostMsg::PointerLeave { window_id: wid });
    }

    fn on_pointer_motion(&self, wid: u32, x: f32, y: f32) {
        self.sender.send(&GuiHostMsg::PointerMotion {
            window_id: wid,
            x,
            y,
        });
    }

    fn on_pointer_wheel(&self, wid: u32, dx: f32, dy: f32) {
        self.sender.send(&GuiHostMsg::PointerWheel {
            window_id: wid,
            dx,
            dy,
        });
    }

    fn on_file_drop(&self, wid: u32, x: f32, y: f32, uris: String) {
        self.sender.send(&GuiHostMsg::FileDrop {
            window_id: wid,
            x,
            y,
            uris,
        });
    }

    fn on_pointer_button(&self, wid: u32, linux_btn: u32, pressed: bool) {
        self.sender.send(&GuiHostMsg::PointerButton {
            window_id: wid,
            button: linux_btn,
            pressed,
        });
    }

    fn on_key(&self, wid: u32, renku_key: i32, renku_mods: u32, pressed: bool, utf8: &str) {
        let xm = renku_mods_to_xkb(renku_mods);
        let evdev = renku_keycode_to_evdev(renku_key);
        if evdev != 0 {
            self.sender.send(&GuiHostMsg::KeyEvent {
                window_id: wid,
                keycode: evdev,
                pressed,
                mods_depressed: xm.depressed,
                mods_latched: xm.latched,
                mods_locked: xm.locked,
            });
            return;
        }

        // Fallback for synthetic input sources (e.g. HaikuRemoteDesktop) that deliver
        // `key == 0` alongside the UTF-8 character in `bytes`/`raw_char`.
        let resolved = if !utf8.is_empty() {
            self.compiled_keymap
                .lock()
                .ok()
                .and_then(|km| km.resolve_utf8(utf8))
        } else {
            None
        };

        if pressed {
            let Some(stroke) = resolved else {
                return;
            };
            if let Ok(mut last) = self.last_synthetic_evdev.lock() {
                *last = Some(stroke.evdev);
            }
            let base_depressed = xm.depressed & !(XKB_MOD_SHIFT | XKB_MOD_MOD5);
            let base_locked = xm.locked & !XKB_MOD_LOCK;
            self.sender.send(&GuiHostMsg::KeyEvent {
                window_id: wid,
                keycode: stroke.evdev,
                pressed: true,
                mods_depressed: base_depressed | stroke.layer_depressed,
                mods_latched: 0,
                mods_locked: base_locked | stroke.layer_locked,
            });
        } else {
            let release_evdev = resolved.map(|s| s.evdev).or_else(|| {
                self.last_synthetic_evdev
                    .lock()
                    .ok()
                    .and_then(|mut last| last.take())
            });
            if let Some(code) = release_evdev {
                if let Ok(mut last) = self.last_synthetic_evdev.lock()
                    && *last == Some(code)
                {
                    *last = None;
                }
                // Restore real host modifiers on release so synthetic Shift/Option never sticks.
                self.sender.send(&GuiHostMsg::KeyEvent {
                    window_id: wid,
                    keycode: code,
                    pressed: false,
                    mods_depressed: xm.depressed,
                    mods_latched: xm.latched,
                    mods_locked: xm.locked,
                });
            }
        }
    }

    fn on_configure(&self, wid: u32, width: u32, height: u32, active: bool) {
        if let Ok(mut aw) = self.active_windows.lock() {
            if active {
                aw.insert(wid);
            } else {
                aw.remove(&wid);
            }
        }
        self.sender.send(&GuiHostMsg::WindowConfigure {
            window_id: wid,
            width,
            height,
            active,
        });
        if active {
            // Sync host clipboard lazily when the user focuses a Linux window.
            self.sync_host_clipboard(false);
        }
    }

    fn on_close_requested(&self, wid: u32) -> bool {
        let already_sent = self
            .close_sent
            .lock()
            .map(|cs| cs.contains(&wid))
            .unwrap_or(false);
        let sent = self.sender.send(&GuiHostMsg::WindowClose { window_id: wid });
        if !sent || already_sent {
            if let Ok(mut ow) = self.open_windows.lock() {
                ow.remove(&wid);
            }
            if let Ok(mut aw) = self.active_windows.lock() {
                aw.remove(&wid);
            }
            if let Ok(mut cs) = self.close_sent.lock() {
                cs.remove(&wid);
            }
            return true;
        }
        if let Ok(mut cs) = self.close_sent.lock() {
            cs.insert(wid);
        }
        false
    }

    fn on_keymap_changed(&self) {
        self.sync_host_keymap(false);
    }

    fn on_clipboard_changed(&self) {
        // Only push background host clipboard changes when a Linux window is actively focused,
        // preventing passive clipboard snooping while the user works in native RenkuOS apps.
        let focused = self
            .active_windows
            .lock()
            .is_ok_and(|aw| !aw.is_empty());
        if focused {
            self.sync_host_clipboard(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keymap::{RENKU_CONTROL_KEY, RENKU_SHIFT_KEY, XKB_MOD_CTRL, XKB_MOD_SHIFT};
    use rsl_proto::gui::{read_gui_host_msg, write_gui_guest_msg};
    use std::time::Instant;

    #[derive(Default)]
    struct MockBackend {
        created: Mutex<Vec<(u32, u32, u32, String)>>,
        icons: Mutex<Vec<(u32, Vec<u8>)>>,
        blits: Mutex<Vec<(u32, BlitRect, Vec<u8>)>>,
        destroyed: Mutex<Vec<u32>>,
        clipboard: Mutex<Option<String>>,
        keymap: Mutex<Option<CompiledRenkuKeyMap>>,
    }

    impl GuiBackend for MockBackend {
        fn create_window(&self, wid: u32, width: u32, height: u32, title: &str) {
            self.created
                .lock()
                .unwrap()
                .push((wid, width, height, title.to_owned()));
        }
        fn set_title(&self, _wid: u32, _title: &str) {}
        fn set_window_icon(&self, wid: u32, png_bytes: &[u8]) {
            self.icons.lock().unwrap().push((wid, png_bytes.to_vec()));
        }
        fn blit_window(&self, wid: u32, rect: BlitRect, pixels: &[u8]) {
            let need = (rect.stride as usize) * (rect.dh as usize);
            self.blits
                .lock()
                .unwrap()
                .push((wid, rect, pixels[..need.min(pixels.len())].to_vec()));
        }
        fn destroy_window(&self, wid: u32) {
            self.destroyed.lock().unwrap().push(wid);
        }
        fn destroy_all_windows(&self) {}
        fn read_clipboard(&self) -> Option<String> {
            self.clipboard.lock().unwrap().clone()
        }
        fn write_clipboard(&self, text: &str) {
            *self.clipboard.lock().unwrap() = Some(text.to_owned());
        }
        fn read_xkb_keymap(&self) -> Option<String> {
            self.keymap
                .lock()
                .unwrap()
                .as_ref()
                .map(|c| c.xkb_keymap.clone())
        }
        fn read_compiled_keymap(&self) -> Option<CompiledRenkuKeyMap> {
            self.keymap.lock().unwrap().clone()
        }
        fn quit(&self) {}
    }

    #[test]
    fn test_session_ivshmem_frame_ack_keymap_clipboard_and_double_close() {
        let sock = std::env::temp_dir().join(format!(
            "rsl-gui-sess-{}-{}.sock",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let mock = Arc::new(MockBackend::default());
        let mut rev = std::collections::HashMap::new();
        rev.insert(
            "2".into(),
            crate::keymap::SyntheticKeyStroke {
                evdev: 3,
                layer_depressed: XKB_MOD_SHIFT,
                layer_locked: 0,
            },
        );
        *mock.keymap.lock().unwrap() = Some(CompiledRenkuKeyMap {
            xkb_keymap: "xkb_keymap { /* test */ };".into(),
            reverse_map: rev,
        });
        *mock.clipboard.lock().unwrap() = Some("Initial RenkuOS Clip".into());

        let mut shm_backing = vec![0u8; 8192];
        shm_backing[4096..4096 + 16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF].repeat(4));

        let session = GuiSession::new(
            ListenEndpoint::Unix(sock.clone()),
            ShmAttachment::from_test_bytes(shm_backing),
            Arc::clone(&mock) as Arc<dyn GuiBackend>,
        );
        session.on_ready(1440, 900);

        // Wait briefly for listener bind
        let mut client = loop {
            match UnixStream::connect(&sock) {
                Ok(s) => break s,
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        };

        // 1) Hello -> HelloAck + Keymap + FrameAck(0, 8192)
        //    (host clipboard is NOT pushed until a Linux window gains focus).
        write_gui_guest_msg(
            &mut client,
            &GuiGuestMsg::Hello {
                version: GUI_PROTOCOL_VERSION,
            },
        )
        .unwrap();
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::HelloAck {
                version: GUI_PROTOCOL_VERSION,
                ok: true,
                screen_width: 1440,
                screen_height: 900,
            }
        );
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::Keymap {
                xkb_keymap: "xkb_keymap { /* test */ };".into(),
            }
        );
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::FrameAck {
                window_id: 0,
                seq: 8192,
            }
        );

        // Background clipboard change while unfocused must NOT be pushed to guest.
        session.on_clipboard_changed();
        // Focusing window 7 triggers WindowConfigure + lazy ClipboardUpdate.
        session.on_configure(7, 2, 2, true);
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::WindowConfigure {
                window_id: 7,
                width: 2,
                height: 2,
                active: true,
            }
        );
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::ClipboardUpdate {
                text: "Initial RenkuOS Clip".into(),
            }
        );

        // 2) WindowCreate + WindowIcon + WindowFrameShm -> blits from SHM offset 4096 + returns FrameAck(7, 42)
        write_gui_guest_msg(
            &mut client,
            &GuiGuestMsg::WindowCreate {
                window_id: 7,
                width: 2,
                height: 2,
                title: "Chrome".into(),
                app_id: "chrome".into(),
            },
        )
        .unwrap();
        let fake_png = b"\x89PNG\r\n\x1a\nchrome-icon".to_vec();
        write_gui_guest_msg(
            &mut client,
            &GuiGuestMsg::WindowIcon {
                window_id: 7,
                app_id: "google-chrome".into(),
                png_bytes: fake_png.clone(),
            },
        )
        .unwrap();
        write_gui_guest_msg(
            &mut client,
            &GuiGuestMsg::WindowFrameShm {
                window_id: 7,
                buf_width: 2,
                buf_height: 2,
                damage_x: 0,
                damage_y: 0,
                damage_w: 2,
                damage_h: 2,
                stride: 8,
                shm_offset: 4096,
                seq: 42,
            },
        )
        .unwrap();
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::FrameAck {
                window_id: 7,
                seq: 42,
            }
        );
        assert_eq!(mock.created.lock().unwrap().len(), 1);
        assert_eq!(mock.icons.lock().unwrap().as_slice(), &[(7, fake_png)]);
        let blits = mock.blits.lock().unwrap();
        assert_eq!(blits.len(), 1);
        assert_eq!(blits[0].2, [0xAA, 0xBB, 0xCC, 0xFF].repeat(4));
        drop(blits);

        // 3) Guest ClipboardSet updates RenkuOS clipboard & suppresses echo on on_clipboard_changed()
        write_gui_guest_msg(
            &mut client,
            &GuiGuestMsg::ClipboardSet {
                text: "From Linux".into(),
            },
        )
        .unwrap();
        // Send a key event after brief sync so we know ClipboardSet was processed
        for _ in 0..50 {
            if mock.clipboard.lock().unwrap().as_deref() == Some("From Linux") {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(mock.clipboard.lock().unwrap().as_deref(), Some("From Linux"));
        session.on_clipboard_changed(); // MUST be suppressed (no echo!)
        session.on_key(7, 0x3c, RENKU_SHIFT_KEY | RENKU_CONTROL_KEY, true, "A");
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::KeyEvent {
                window_id: 7,
                keycode: 30,
                pressed: true,
                mods_depressed: XKB_MOD_SHIFT | XKB_MOD_CTRL,
                mods_latched: 0,
                mods_locked: 0,
            }
        );

        // 3b) Synthetic remote-desktop input (key == 0, bytes = "2", mods = 0 on French AZERTY):
        //     synthesizes evdev 3 + XKB_MOD_SHIFT on press and restores mods = 0 on release.
        session.on_key(7, 0, 0, true, "2");
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::KeyEvent {
                window_id: 7,
                keycode: 3,
                pressed: true,
                mods_depressed: XKB_MOD_SHIFT,
                mods_latched: 0,
                mods_locked: 0,
            }
        );
        session.on_key(7, 0, 0, false, "");
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::KeyEvent {
                window_id: 7,
                keycode: 3,
                pressed: false,
                mods_depressed: 0,
                mods_latched: 0,
                mods_locked: 0,
            }
        );

        // 4) Double close request: first returns false (wait for guest), second returns true (allow BWindow close)
        assert!(!session.on_close_requested(7));
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::WindowClose { window_id: 7 }
        );
        assert!(session.on_close_requested(7));
        assert_eq!(
            read_gui_host_msg(&mut client).unwrap(),
            GuiHostMsg::WindowClose { window_id: 7 }
        );

        drop(client);
        session.stop();
        let _ = std::fs::remove_file(&sock);
    }
}
