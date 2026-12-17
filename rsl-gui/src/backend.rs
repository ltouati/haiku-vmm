// SPDX-License-Identifier: MIT
//! GUI platform backend trait (`RenkuBackend` on RenkuOS via `be_shim.cpp`, plus `MockBackend`
//! for pure-Rust tests on Linux).

use crate::keymap::CompiledRenkuKeyMap;
#[cfg(target_os = "haiku")]
use std::sync::Arc;

/// User-edited VM configuration fields submitted from the native Configuration Popup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmConfigEdit {
    pub memory_mib: u32,
    pub cpus: u32,
    pub idle_timeout_secs: u64,
    pub net_enabled: bool,
    pub balloon_enabled: bool,
    pub share_enabled: bool,
    pub gui_enabled: bool,
    pub audio_enabled: bool,
    pub webcam_enabled: bool,
    pub gpu_3d_enabled: bool,
    pub docker_enabled: bool,
}

/// Blit rectangle parameters delivered to the native window backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlitRect {
    pub buf_w: u32,
    pub buf_h: u32,
    pub dx: u32,
    pub dy: u32,
    pub dw: u32,
    pub dh: u32,
    pub stride: u32,
}

/// Platform windowing, clipboard, and keymap backend.
pub trait GuiBackend: Send + Sync {
    fn create_window(&self, wid: u32, width: u32, height: u32, title: &str);
    fn set_title(&self, wid: u32, title: &str);
    fn set_window_icon(&self, _wid: u32, _png_bytes: &[u8]) {}
    fn blit_window(&self, wid: u32, rect: BlitRect, pixels: &[u8]);
    fn destroy_window(&self, wid: u32);
    fn destroy_all_windows(&self);
    fn read_clipboard(&self) -> Option<String>;
    fn write_clipboard(&self, text: &str);
    fn read_xkb_keymap(&self) -> Option<String>;
    fn read_compiled_keymap(&self) -> Option<CompiledRenkuKeyMap> {
        self.read_xkb_keymap().map(|xkb_keymap| CompiledRenkuKeyMap {
            xkb_keymap,
            reverse_map: std::collections::HashMap::new(),
        })
    }
    fn quit(&self);
}

/// Event callbacks invoked by the native platform UI loop into the Rust `GuiSession`
/// and optional Deskbar/VM control handler.
pub trait GuiEventHandler: Send + Sync + 'static {
    fn on_ready(&self, screen_w: u32, screen_h: u32);
    fn on_pointer_enter(&self, wid: u32, x: f32, y: f32);
    fn on_pointer_leave(&self, wid: u32, x: f32, y: f32);
    fn on_pointer_motion(&self, wid: u32, x: f32, y: f32);
    fn on_pointer_wheel(&self, wid: u32, dx: f32, dy: f32);
    fn on_pointer_button(&self, wid: u32, linux_btn: u32, pressed: bool);
    fn on_key(&self, wid: u32, renku_key: i32, renku_mods: u32, pressed: bool, utf8: &str);
    fn on_configure(&self, wid: u32, width: u32, height: u32, active: bool);
    /// Returns `true` if the window should close immediately (guest disconnected or repeated close).
    fn on_close_requested(&self, wid: u32) -> bool;
    fn on_keymap_changed(&self);
    fn on_clipboard_changed(&self);

    fn on_tray_toggle_popup(&self, _screen_x: f32, _screen_y: f32) {}
    fn on_vm_action(&self, _raw_action: i32) {}
    fn on_vm_set_config(&self, _edit: VmConfigEdit, _restart_if_running: bool) {}
    fn on_vm_switch_distro(&self, _name: String) {}
    fn on_open_url(&self, _url: String) {}
    fn on_file_drop(&self, _wid: u32, _x: f32, _y: f32, _paths: String) {}
    fn on_rsl_cli_action(&self, _action: String, _arg: String) {}
}

#[cfg(target_os = "haiku")]
pub mod renku {
    use super::*;
    use crate::control::{VmStatusSink, VmStatusSnapshot, encode_vm_state, format_routes_spec};
    use crate::keymap::{CompiledRenkuKeyMap, RenkuKeyMapView, compile_renku_keymap};
    use rsl_proto::gui::{BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, MAX_GUI_CLIPBOARD_LEN};
    use std::ffi::{CString, c_char, c_void};
    use std::path::Path;
    use std::sync::RwLock;

    const B_PRIMARY_MOUSE_BUTTON: u32 = 0x01;
    const B_SECONDARY_MOUSE_BUTTON: u32 = 0x02;
    const B_TERTIARY_MOUSE_BUTTON: u32 = 0x04;
    const RENKU_CHARS_SCAN_LIMIT: usize = 65_536;

    #[repr(C)]
    struct BeVmStatus {
        state: i32,
        memory_mib: u32,
        cpus: u32,
        idle_timeout_secs: u64,
        net_enabled: u8,
        balloon_enabled: u8,
        share_enabled: u8,
        gui_enabled: u8,
        audio_enabled: u8,
        webcam_enabled: u8,
        gpu_3d_enabled: u8,
        docker_enabled: u8,
        disk_path: *const c_char,
        kernel_path: *const c_char,
        busy_msg: *const c_char,
        notice_msg: *const c_char,
        active_distro: *const c_char,
        available_distros: *const c_char,
        routes_spec: *const c_char,
    }

    #[repr(C)]
    struct BeVmConfigEdit {
        memory_mib: u32,
        cpus: u32,
        idle_timeout_secs: u64,
        net_enabled: u8,
        balloon_enabled: u8,
        share_enabled: u8,
        gui_enabled: u8,
        audio_enabled: u8,
        webcam_enabled: u8,
        gpu_3d_enabled: u8,
        docker_enabled: u8,
    }

    #[repr(C)]
    struct BeCallbacks {
        user_data: *mut c_void,
        on_ready: extern "C" fn(*mut c_void, u32, u32),
        on_pointer: extern "C" fn(*mut c_void, u32, u8, f32, f32),
        on_button: extern "C" fn(*mut c_void, u32, u32, u8),
        on_key: extern "C" fn(*mut c_void, u32, i32, u32, u8, *const c_char, usize),
        on_configure: extern "C" fn(*mut c_void, u32, u32, u32, u8),
        on_close_req: extern "C" fn(*mut c_void, u32) -> u8,
        on_keymap_changed: extern "C" fn(*mut c_void),
        on_clipboard_changed: extern "C" fn(*mut c_void),
        on_tray_toggle_popup: extern "C" fn(*mut c_void, f32, f32),
        on_vm_action: extern "C" fn(*mut c_void, i32),
        on_vm_set_config: extern "C" fn(*mut c_void, *const BeVmConfigEdit, u8),
        on_vm_switch_distro: extern "C" fn(*mut c_void, *const c_char),
        on_open_url: extern "C" fn(*mut c_void, *const c_char),
        on_file_drop: extern "C" fn(*mut c_void, u32, f32, f32, *const c_char),
        on_rsl_cli_action: extern "C" fn(*mut c_void, *const c_char, *const c_char),
    }

    #[repr(C)]
    struct BeKeyMapRaw {
        caps_key: u32,
        scroll_key: u32,
        num_key: u32,
        left_shift_key: u32,
        right_shift_key: u32,
        left_command_key: u32,
        right_command_key: u32,
        left_control_key: u32,
        right_control_key: u32,
        left_option_key: u32,
        right_option_key: u32,
        menu_key: u32,
        normal_map: *const i32,
        shift_map: *const i32,
        option_map: *const i32,
        option_shift_map: *const i32,
        caps_map: *const i32,
        caps_shift_map: *const i32,
        option_caps_map: *const i32,
        option_caps_shift_map: *const i32,
        acute_dead_trigger: i32,
        grave_dead_trigger: i32,
        circumflex_dead_trigger: i32,
        dieresis_dead_trigger: i32,
        tilde_dead_trigger: i32,
        acute_tables: u32,
        grave_tables: u32,
        circumflex_tables: u32,
        dieresis_tables: u32,
        tilde_tables: u32,
        chars: *const u8,
    }

    #[repr(C)]
    pub struct BeAppHandle {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct BeAudioHandle {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct BeAudioInHandle {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct BeVideoInHandle {
        _private: [u8; 0],
    }

    unsafe extern "C" {
        fn be_audio_create() -> *mut BeAudioHandle;
        fn be_audio_configure(audio: *mut BeAudioHandle, sample_rate: u32, channels: u16);
        fn be_audio_write(audio: *mut BeAudioHandle, pcm: *const u8, len: usize);
        fn be_audio_flush(audio: *mut BeAudioHandle);
        fn be_audio_destroy(audio: *mut BeAudioHandle);
        fn be_audio_in_create() -> *mut BeAudioInHandle;
        fn be_audio_in_start(
            audio_in: *mut BeAudioInHandle,
            sample_rate: u32,
            channels: u16,
        ) -> bool;
        fn be_audio_in_read(
            audio_in: *mut BeAudioInHandle,
            out: *mut u8,
            max_len: usize,
            timeout_ms: u32,
        ) -> usize;
        fn be_audio_in_stop(audio_in: *mut BeAudioInHandle);
        fn be_audio_in_destroy(audio_in: *mut BeAudioInHandle);
        fn be_video_in_create() -> *mut BeVideoInHandle;
        fn be_video_in_start(
            video_in: *mut BeVideoInHandle,
            out_width: *mut u32,
            out_height: *mut u32,
            out_fps: *mut u32,
        ) -> bool;
        fn be_video_in_read(
            video_in: *mut BeVideoInHandle,
            out: *mut u8,
            max_len: usize,
            timeout_ms: u32,
            out_width: *mut u32,
            out_height: *mut u32,
        ) -> usize;
        fn be_video_in_stop(video_in: *mut BeVideoInHandle);
        fn be_video_in_destroy(video_in: *mut BeVideoInHandle);
        fn be_app_create(cb: BeCallbacks) -> *mut BeAppHandle;
        fn be_app_run(app: *mut BeAppHandle);
        fn be_app_quit(app: *mut BeAppHandle);
        fn be_app_destroy(app: *mut BeAppHandle);
        fn be_deskbar_install(app: *mut BeAppHandle, tray_addon_path: *const c_char);
        fn be_deskbar_remove(app: *mut BeAppHandle);
        fn be_vm_status_update(app: *mut BeAppHandle, status: *const BeVmStatus);
        fn be_config_popup_toggle(
            app: *mut BeAppHandle,
            screen_x: f32,
            screen_y: f32,
            status: *const BeVmStatus,
        );
        fn be_popup_set_activity(
            app: *mut BeAppHandle,
            busy: u8,
            text: *const c_char,
            switch_tab: i32,
        );
        fn be_notify(title: *const c_char, content: *const c_char, is_error: u8);
        fn be_win_create(app: *mut BeAppHandle, wid: u32, w: u32, h: u32, title: *const c_char);
        fn be_win_set_title(app: *mut BeAppHandle, wid: u32, title: *const c_char);
        fn be_win_set_icon(
            app: *mut BeAppHandle,
            wid: u32,
            png_bytes: *const u8,
            png_len: usize,
        );
        fn be_win_blit(
            app: *mut BeAppHandle,
            wid: u32,
            buf_w: u32,
            buf_h: u32,
            dx: u32,
            dy: u32,
            dw: u32,
            dh: u32,
            stride: u32,
            pixels: *const u8,
            pixel_len: usize,
        );
        fn be_win_destroy(app: *mut BeAppHandle, wid: u32);
        fn be_win_destroy_all(app: *mut BeAppHandle);
        fn be_clipboard_read(
            cb: extern "C" fn(*mut c_void, *const u8, usize),
            ud: *mut c_void,
        );
        fn be_clipboard_write(data: *const u8, len: usize);
        fn be_read_key_map(cb: extern "C" fn(*mut c_void, *const BeKeyMapRaw), ud: *mut c_void);
    }

    struct CallbackContext {
        handler: Arc<dyn GuiEventHandler>,
    }

    extern "C" fn cb_ready(ud: *mut c_void, sw: u32, sh: u32) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        ctx.handler.on_ready(sw, sh);
    }

    extern "C" fn cb_pointer(ud: *mut c_void, wid: u32, kind: u8, x: f32, y: f32) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        match kind {
            0 => ctx.handler.on_pointer_enter(wid, x, y),
            1 => ctx.handler.on_pointer_leave(wid, x, y),
            2 => ctx.handler.on_pointer_motion(wid, x, y),
            3 => ctx.handler.on_pointer_wheel(wid, x, y),
            _ => {}
        }
    }

    extern "C" fn cb_button(ud: *mut c_void, wid: u32, renku_mask_btn: u32, pressed: u8) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        let linux_btn = match renku_mask_btn {
            B_PRIMARY_MOUSE_BUTTON => BTN_LEFT,
            B_SECONDARY_MOUSE_BUTTON => BTN_RIGHT,
            B_TERTIARY_MOUSE_BUTTON => BTN_MIDDLE,
            _ => return,
        };
        ctx.handler.on_pointer_button(wid, linux_btn, pressed != 0);
    }

    extern "C" fn cb_key(
        ud: *mut c_void,
        wid: u32,
        key: i32,
        mods: u32,
        pressed: u8,
        utf8_ptr: *const c_char,
        utf8_len: usize,
    ) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        let utf8 = if !utf8_ptr.is_null() && utf8_len > 0 && utf8_len <= 16 {
            let bytes = unsafe { std::slice::from_raw_parts(utf8_ptr.cast::<u8>(), utf8_len) };
            std::str::from_utf8(bytes).unwrap_or("")
        } else {
            ""
        };
        ctx.handler.on_key(wid, key, mods, pressed != 0, utf8);
    }

    extern "C" fn cb_configure(ud: *mut c_void, wid: u32, w: u32, h: u32, active: u8) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        ctx.handler.on_configure(wid, w, h, active != 0);
    }

    extern "C" fn cb_close_req(ud: *mut c_void, wid: u32) -> u8 {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        u8::from(ctx.handler.on_close_requested(wid))
    }

    extern "C" fn cb_keymap_changed(ud: *mut c_void) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        ctx.handler.on_keymap_changed();
    }

    extern "C" fn cb_clipboard_changed(ud: *mut c_void) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        ctx.handler.on_clipboard_changed();
    }

    extern "C" fn cb_tray_toggle_popup(ud: *mut c_void, sx: f32, sy: f32) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        ctx.handler.on_tray_toggle_popup(sx, sy);
    }

    extern "C" fn cb_vm_action(ud: *mut c_void, action: i32) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        ctx.handler.on_vm_action(action);
    }

    extern "C" fn cb_vm_set_config(ud: *mut c_void, raw_ptr: *const BeVmConfigEdit, restart: u8) {
        if raw_ptr.is_null() {
            return;
        }
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        let raw = unsafe { &*raw_ptr };
        let edit = VmConfigEdit {
            memory_mib: raw.memory_mib,
            cpus: raw.cpus,
            idle_timeout_secs: raw.idle_timeout_secs,
            net_enabled: raw.net_enabled != 0,
            balloon_enabled: raw.balloon_enabled != 0,
            share_enabled: raw.share_enabled != 0,
            gui_enabled: raw.gui_enabled != 0,
            audio_enabled: raw.audio_enabled != 0,
            webcam_enabled: raw.webcam_enabled != 0,
            gpu_3d_enabled: raw.gpu_3d_enabled != 0,
            docker_enabled: raw.docker_enabled != 0,
        };
        ctx.handler.on_vm_set_config(edit, restart != 0);
    }

    extern "C" fn cb_vm_switch_distro(ud: *mut c_void, name_ptr: *const c_char) {
        if name_ptr.is_null() {
            return;
        }
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        if let Ok(name) = unsafe { std::ffi::CStr::from_ptr(name_ptr) }.to_str()
            && !name.is_empty()
        {
            ctx.handler.on_vm_switch_distro(name.to_owned());
        }
    }

    extern "C" fn cb_open_url(ud: *mut c_void, url_ptr: *const c_char) {
        if url_ptr.is_null() {
            return;
        }
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        if let Ok(url) = unsafe { std::ffi::CStr::from_ptr(url_ptr) }.to_str()
            && (url.starts_with("http://") || url.starts_with("https://"))
        {
            ctx.handler.on_open_url(url.to_owned());
        }
    }

    extern "C" fn cb_file_drop(
        ud: *mut c_void,
        wid: u32,
        x: f32,
        y: f32,
        paths_ptr: *const c_char,
    ) {
        if ud.is_null() || paths_ptr.is_null() {
            return;
        }
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        if let Ok(paths) = unsafe { std::ffi::CStr::from_ptr(paths_ptr) }.to_str()
            && !paths.is_empty()
        {
            ctx.handler.on_file_drop(wid, x, y, paths.to_owned());
        }
    }

    extern "C" fn cb_rsl_cli_action(
        ud: *mut c_void,
        action_ptr: *const c_char,
        arg_ptr: *const c_char,
    ) {
        if ud.is_null() || action_ptr.is_null() || arg_ptr.is_null() {
            return;
        }
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        if let (Ok(action), Ok(arg)) = (
            unsafe { std::ffi::CStr::from_ptr(action_ptr) }.to_str(),
            unsafe { std::ffi::CStr::from_ptr(arg_ptr) }.to_str(),
        ) {
            ctx.handler
                .on_rsl_cli_action(action.to_owned(), arg.to_owned());
        }
    }

    extern "C" fn cb_read_clipboard(ud: *mut c_void, data: *const u8, len: usize) {
        let out = unsafe { &mut *(ud.cast::<Option<String>>()) };
        if data.is_null() || len > MAX_GUI_CLIPBOARD_LEN {
            return;
        }
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        *out = Some(String::from_utf8_lossy(slice).into_owned());
    }

    unsafe fn opt_table<'a>(ptr: *const i32) -> Option<&'a [i32; 128]> {
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { &*(ptr.cast::<[i32; 128]>()) })
        }
    }

    extern "C" fn cb_read_keymap(ud: *mut c_void, raw_ptr: *const BeKeyMapRaw) {
        let out = unsafe { &mut *(ud.cast::<Option<CompiledRenkuKeyMap>>()) };
        if raw_ptr.is_null() {
            return;
        }
        let raw = unsafe { &*raw_ptr };
        if raw.chars.is_null() {
            return;
        }
        let tables = [
            unsafe { opt_table(raw.normal_map) },
            unsafe { opt_table(raw.shift_map) },
            unsafe { opt_table(raw.option_map) },
            unsafe { opt_table(raw.option_shift_map) },
            unsafe { opt_table(raw.caps_map) },
            unsafe { opt_table(raw.caps_shift_map) },
            unsafe { opt_table(raw.option_caps_map) },
            unsafe { opt_table(raw.option_caps_shift_map) },
        ];
        // Compute tight upper bound of valid `chars` buffer offsets from all key_map tables + dead keys.
        let mut max_end = 1usize;
        let mut account_off = |off: i32| {
            if off > 0 && (off as usize) < RENKU_CHARS_SCAN_LIMIT {
                let u = off as usize;
                let entry_len = usize::from(unsafe { *raw.chars.add(u) }).min(4);
                max_end = max_end.max(u + 1 + entry_len);
            }
        };
        for tbl in tables.into_iter().flatten() {
            for &off in tbl {
                account_off(off);
            }
        }
        for dead in [
            raw.acute_dead_trigger,
            raw.grave_dead_trigger,
            raw.circumflex_dead_trigger,
            raw.dieresis_dead_trigger,
            raw.tilde_dead_trigger,
        ] {
            account_off(dead);
        }
        let chars_slice = unsafe { std::slice::from_raw_parts(raw.chars, max_end) };

        let view = RenkuKeyMapView {
            caps_key: raw.caps_key,
            scroll_key: raw.scroll_key,
            num_key: raw.num_key,
            left_shift_key: raw.left_shift_key,
            right_shift_key: raw.right_shift_key,
            left_command_key: raw.left_command_key,
            right_command_key: raw.right_command_key,
            left_control_key: raw.left_control_key,
            right_control_key: raw.right_control_key,
            left_option_key: raw.left_option_key,
            right_option_key: raw.right_option_key,
            menu_key: raw.menu_key,
            normal_map: tables[0],
            shift_map: tables[1],
            option_map: tables[2],
            option_shift_map: tables[3],
            caps_map: tables[4],
            caps_shift_map: tables[5],
            option_caps_map: tables[6],
            option_caps_shift_map: tables[7],
            acute_dead_trigger: raw.acute_dead_trigger,
            grave_dead_trigger: raw.grave_dead_trigger,
            circumflex_dead_trigger: raw.circumflex_dead_trigger,
            dieresis_dead_trigger: raw.dieresis_dead_trigger,
            tilde_dead_trigger: raw.tilde_dead_trigger,
            acute_tables: raw.acute_tables,
            grave_tables: raw.grave_tables,
            circumflex_tables: raw.circumflex_tables,
            dieresis_tables: raw.dieresis_tables,
            tilde_tables: raw.tilde_tables,
            chars: chars_slice,
        };
        *out = Some(compile_renku_keymap(&view));
    }

    fn with_c_status<F: FnOnce(&BeVmStatus)>(status: &VmStatusSnapshot, f: F) {
        let c_disk = CString::new(status.config.disk_path.replace('\0', " ")).unwrap_or_default();
        let c_kernel =
            CString::new(status.config.kernel_path.replace('\0', " ")).unwrap_or_default();
        let c_busy = status
            .busy_message
            .as_deref()
            .and_then(|s| CString::new(s.replace('\0', " ")).ok());
        let c_notice = status
            .notice_message
            .as_deref()
            .and_then(|s| CString::new(s.replace('\0', " ")).ok());
        let c_active =
            CString::new(status.config.active_distro.replace('\0', " ")).unwrap_or_default();
        let joined_distros = status.config.available_distros.join("\n");
        let c_avail = CString::new(joined_distros.replace('\0', " ")).unwrap_or_default();
        let routes_str = format_routes_spec(&status.routes);
        let c_routes = CString::new(routes_str.replace('\0', " ")).unwrap_or_default();
        let raw = BeVmStatus {
            state: encode_vm_state(status.state),
            memory_mib: u32::try_from(status.config.memory_mib).unwrap_or(u32::MAX),
            cpus: u32::from(status.config.cpus),
            idle_timeout_secs: status.config.idle_timeout_secs,
            net_enabled: u8::from(status.config.enable_net),
            balloon_enabled: u8::from(status.config.enable_balloon),
            share_enabled: u8::from(status.config.enable_share),
            gui_enabled: u8::from(status.config.enable_gui),
            audio_enabled: u8::from(status.config.enable_audio),
            webcam_enabled: u8::from(status.config.enable_webcam),
            gpu_3d_enabled: u8::from(status.config.enable_gpu_3d),
            docker_enabled: u8::from(status.config.enable_docker),
            disk_path: c_disk.as_ptr(),
            kernel_path: c_kernel.as_ptr(),
            busy_msg: c_busy.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            notice_msg: c_notice.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            active_distro: c_active.as_ptr(),
            available_distros: c_avail.as_ptr(),
            routes_spec: c_routes.as_ptr(),
        };
        f(&raw);
    }

    pub struct RenkuBackend {
        // Guards the raw `BeAppHandle*` across concurrent worker threads so `be_app_destroy`
        // cannot race with an in-flight FFI call after `be_app_run` returns.
        app: RwLock<Option<usize>>,
    }

    impl RenkuBackend {
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                app: RwLock::new(None),
            })
        }

        fn with_app<F: FnOnce(*mut BeAppHandle)>(&self, f: F) {
            let Ok(guard) = self.app.read() else {
                return;
            };
            if let Some(raw) = *guard {
                f(raw as *mut BeAppHandle);
            }
        }

        /// Create `BApplication`, run its event loop until quit, and cleanly tear down.
        pub fn run_event_loop(&self, handler: Arc<dyn GuiEventHandler>) {
            let ctx = Box::into_raw(Box::new(CallbackContext { handler }));
            let cbs = BeCallbacks {
                user_data: ctx.cast::<c_void>(),
                on_ready: cb_ready,
                on_pointer: cb_pointer,
                on_button: cb_button,
                on_key: cb_key,
                on_configure: cb_configure,
                on_close_req: cb_close_req,
                on_keymap_changed: cb_keymap_changed,
                on_clipboard_changed: cb_clipboard_changed,
                on_tray_toggle_popup: cb_tray_toggle_popup,
                on_vm_action: cb_vm_action,
                on_vm_set_config: cb_vm_set_config,
                on_vm_switch_distro: cb_vm_switch_distro,
                on_open_url: cb_open_url,
                on_file_drop: cb_file_drop,
                on_rsl_cli_action: cb_rsl_cli_action,
            };
            let handle = unsafe { be_app_create(cbs) };
            if let Ok(mut guard) = self.app.write() {
                *guard = (!handle.is_null()).then_some(handle as usize);
            }
            unsafe {
                be_app_run(handle);
            }
            // Wait for every in-flight reader on worker threads to exit FFI before destroying.
            if let Ok(mut guard) = self.app.write() {
                *guard = None;
            }
            unsafe {
                be_app_destroy(handle);
                drop(Box::from_raw(ctx));
            }
        }

        pub fn install_deskbar(&self, tray_addon_path: &Path) {
            let s = tray_addon_path.to_string_lossy();
            if let Ok(c_path) = CString::new(s.as_ref()) {
                self.with_app(|app| unsafe { be_deskbar_install(app, c_path.as_ptr()) });
            }
        }

        pub fn remove_deskbar(&self) {
            self.with_app(|app| unsafe { be_deskbar_remove(app) });
        }

        pub fn toggle_config_popup(&self, screen_x: f32, screen_y: f32, status: &VmStatusSnapshot) {
            self.with_app(|app| {
                with_c_status(status, |raw| unsafe {
                    be_config_popup_toggle(app, screen_x, screen_y, raw);
                });
            });
        }

        pub fn set_popup_activity(&self, busy: bool, text: &str, switch_tab: Option<i32>) {
            let c_text = CString::new(text.replace('\0', " ")).unwrap_or_default();
            let tab = switch_tab.unwrap_or(-1);
            self.with_app(|app| unsafe {
                be_popup_set_activity(app, u8::from(busy), c_text.as_ptr(), tab);
            });
        }

        pub fn send_notification(&self, title: &str, content: &str, is_error: bool) {
            let c_title = CString::new(title.replace('\0', " ")).unwrap_or_default();
            let c_content = CString::new(content.replace('\0', " ")).unwrap_or_default();
            unsafe {
                be_notify(c_title.as_ptr(), c_content.as_ptr(), u8::from(is_error));
            }
        }
    }

    impl VmStatusSink for RenkuBackend {
        fn on_vm_status_updated(&self, status: &VmStatusSnapshot) {
            self.with_app(|app| {
                with_c_status(status, |raw| unsafe {
                    be_vm_status_update(app, raw);
                });
            });
        }
    }

    impl GuiBackend for RenkuBackend {
        fn create_window(&self, wid: u32, width: u32, height: u32, title: &str) {
            let c_title = CString::new(title.replace('\0', " ")).unwrap_or_default();
            self.with_app(|app| unsafe { be_win_create(app, wid, width, height, c_title.as_ptr()) });
        }

        fn set_title(&self, wid: u32, title: &str) {
            let c_title = CString::new(title.replace('\0', " ")).unwrap_or_default();
            self.with_app(|app| unsafe { be_win_set_title(app, wid, c_title.as_ptr()) });
        }

        fn set_window_icon(&self, wid: u32, png_bytes: &[u8]) {
            if png_bytes.is_empty() {
                return;
            }
            self.with_app(|app| unsafe {
                be_win_set_icon(app, wid, png_bytes.as_ptr(), png_bytes.len());
            });
        }

        fn blit_window(&self, wid: u32, rect: BlitRect, pixels: &[u8]) {
            self.with_app(|app| unsafe {
                be_win_blit(
                    app,
                    wid,
                    rect.buf_w,
                    rect.buf_h,
                    rect.dx,
                    rect.dy,
                    rect.dw,
                    rect.dh,
                    rect.stride,
                    pixels.as_ptr(),
                    pixels.len(),
                );
            });
        }

        fn destroy_window(&self, wid: u32) {
            self.with_app(|app| unsafe { be_win_destroy(app, wid) });
        }

        fn destroy_all_windows(&self) {
            self.with_app(|app| unsafe { be_win_destroy_all(app) });
        }

        fn read_clipboard(&self) -> Option<String> {
            let mut out: Option<String> = None;
            unsafe {
                be_clipboard_read(cb_read_clipboard, (&mut out as *mut Option<String>).cast());
            }
            out
        }

        fn write_clipboard(&self, text: &str) {
            unsafe {
                be_clipboard_write(text.as_ptr(), text.len());
            }
        }

        fn read_xkb_keymap(&self) -> Option<String> {
            self.read_compiled_keymap().map(|c| c.xkb_keymap)
        }

        fn read_compiled_keymap(&self) -> Option<CompiledRenkuKeyMap> {
            let mut out: Option<CompiledRenkuKeyMap> = None;
            unsafe {
                be_read_key_map(
                    cb_read_keymap,
                    (&mut out as *mut Option<CompiledRenkuKeyMap>).cast(),
                );
            }
            out
        }

        fn quit(&self) {
            self.with_app(|app| unsafe { be_app_quit(app) });
        }
    }

    /// Native RenkuOS Media Kit (`BSoundPlayer`) sink backing `AudioBridge`.
    pub struct RenkuAudioSink {
        handle: *mut BeAudioHandle,
    }

    // SAFETY: `RslAudioPlayer` synchronizes all ring-buffer & lifecycle ops internally.
    unsafe impl Send for RenkuAudioSink {}
    unsafe impl Sync for RenkuAudioSink {}

    impl RenkuAudioSink {
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                handle: unsafe { be_audio_create() },
            })
        }
    }

    impl Drop for RenkuAudioSink {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { be_audio_destroy(self.handle) };
                self.handle = std::ptr::null_mut();
            }
        }
    }

    impl crate::audio::AudioSink for RenkuAudioSink {
        fn configure(&self, header: rsl_proto::interop::AudioStreamHeader) {
            if !self.handle.is_null() {
                unsafe { be_audio_configure(self.handle, header.sample_rate, header.channels) };
            }
        }

        fn write_pcm(&self, pcm: &[u8]) {
            if !self.handle.is_null() && !pcm.is_empty() {
                unsafe { be_audio_write(self.handle, pcm.as_ptr(), pcm.len()) };
            }
        }

        fn flush(&self) {
            if !self.handle.is_null() {
                unsafe { be_audio_flush(self.handle) };
            }
        }
    }

    /// Native RenkuOS Media Kit (`BMediaRecorder`) microphone source backing `AudioCaptureBridge`.
    pub struct RenkuAudioSource {
        handle: *mut BeAudioInHandle,
    }

    // SAFETY: `RslAudioRecorder` synchronizes all ring-buffer & lifecycle ops internally.
    unsafe impl Send for RenkuAudioSource {}
    unsafe impl Sync for RenkuAudioSource {}

    impl RenkuAudioSource {
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                handle: unsafe { be_audio_in_create() },
            })
        }
    }

    impl Drop for RenkuAudioSource {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { be_audio_in_destroy(self.handle) };
                self.handle = std::ptr::null_mut();
            }
        }
    }

    impl crate::audio::AudioSource for RenkuAudioSource {
        fn start(&self, sample_rate: u32, channels: u16) -> bool {
            if self.handle.is_null() {
                return false;
            }
            unsafe { be_audio_in_start(self.handle, sample_rate, channels) }
        }

        fn read_pcm(&self, out: &mut [u8], timeout_ms: u32) -> usize {
            if self.handle.is_null() || out.is_empty() {
                return 0;
            }
            unsafe { be_audio_in_read(self.handle, out.as_mut_ptr(), out.len(), timeout_ms) }
        }

        fn stop(&self) {
            if !self.handle.is_null() {
                unsafe { be_audio_in_stop(self.handle) };
            }
        }
    }

    /// Native RenkuOS Media Kit (`BMediaRecorder`) webcam source backing `VideoCaptureBridge`.
    pub struct RenkuVideoSource {
        handle: *mut BeVideoInHandle,
    }

    // SAFETY: `RslVideoRecorder` synchronizes all frame-mailbox & lifecycle ops internally.
    unsafe impl Send for RenkuVideoSource {}
    unsafe impl Sync for RenkuVideoSource {}

    impl RenkuVideoSource {
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                handle: unsafe { be_video_in_create() },
            })
        }
    }

    impl Drop for RenkuVideoSource {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { be_video_in_destroy(self.handle) };
                self.handle = std::ptr::null_mut();
            }
        }
    }

    impl crate::video::VideoSource for RenkuVideoSource {
        fn start(&self) -> Option<(u32, u32, u32)> {
            if self.handle.is_null() {
                return None;
            }
            let mut w = 0u32;
            let mut h = 0u32;
            let mut fps = 30u32;
            let ok = unsafe { be_video_in_start(self.handle, &mut w, &mut h, &mut fps) };
            if ok { Some((w, h, fps)) } else { None }
        }

        fn read_frame(&self, out: &mut [u8], timeout_ms: u32) -> (usize, u32, u32) {
            if self.handle.is_null() || out.is_empty() {
                return (0, 0, 0);
            }
            let mut w = 0u32;
            let mut h = 0u32;
            let n = unsafe {
                be_video_in_read(
                    self.handle,
                    out.as_mut_ptr(),
                    out.len(),
                    timeout_ms,
                    &mut w,
                    &mut h,
                )
            };
            (n, w, h)
        }

        fn stop(&self) {
            if !self.handle.is_null() {
                unsafe { be_video_in_stop(self.handle) };
            }
        }
    }
}
