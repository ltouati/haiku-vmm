// SPDX-License-Identifier: MIT
//! GUI platform backend trait (`HaikuBackend` on Haiku via `be_shim.cpp`, plus `MockBackend`
//! for pure-Rust tests on Linux).

#[cfg(target_os = "haiku")]
use std::sync::Arc;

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
    fn blit_window(&self, wid: u32, rect: BlitRect, pixels: &[u8]);
    fn destroy_window(&self, wid: u32);
    fn destroy_all_windows(&self);
    fn read_clipboard(&self) -> Option<String>;
    fn write_clipboard(&self, text: &str);
    fn read_xkb_keymap(&self) -> Option<String>;
    fn quit(&self);
}

/// Event callbacks invoked by the native platform UI loop into the Rust `GuiSession`.
pub trait GuiEventHandler: Send + Sync + 'static {
    fn on_ready(&self, screen_w: u32, screen_h: u32);
    fn on_pointer_enter(&self, wid: u32, x: f32, y: f32);
    fn on_pointer_leave(&self, wid: u32, x: f32, y: f32);
    fn on_pointer_motion(&self, wid: u32, x: f32, y: f32);
    fn on_pointer_wheel(&self, wid: u32, dx: f32, dy: f32);
    fn on_pointer_button(&self, wid: u32, linux_btn: u32, pressed: bool);
    fn on_key(&self, wid: u32, haiku_key: i32, haiku_mods: u32, pressed: bool);
    fn on_configure(&self, wid: u32, width: u32, height: u32, active: bool);
    /// Returns `true` if the window should close immediately (guest disconnected or repeated close).
    fn on_close_requested(&self, wid: u32) -> bool;
    fn on_keymap_changed(&self);
    fn on_clipboard_changed(&self);
}

#[cfg(target_os = "haiku")]
pub mod haiku {
    use super::*;
    use crate::keymap::{HaikuKeyMapView, build_xkb_keymap_from_haiku};
    use hsl_proto::gui::{BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, MAX_GUI_CLIPBOARD_LEN};
    use std::ffi::{CString, c_char, c_void};
    use std::sync::atomic::{AtomicPtr, Ordering};

    const B_PRIMARY_MOUSE_BUTTON: u32 = 0x01;
    const B_SECONDARY_MOUSE_BUTTON: u32 = 0x02;
    const B_TERTIARY_MOUSE_BUTTON: u32 = 0x04;
    const HAIKU_CHARS_SCAN_LIMIT: usize = 65_536;

    #[repr(C)]
    struct BeCallbacks {
        user_data: *mut c_void,
        on_ready: extern "C" fn(*mut c_void, u32, u32),
        on_pointer: extern "C" fn(*mut c_void, u32, u8, f32, f32),
        on_button: extern "C" fn(*mut c_void, u32, u32, u8),
        on_key: extern "C" fn(*mut c_void, u32, i32, u32, u8),
        on_configure: extern "C" fn(*mut c_void, u32, u32, u32, u8),
        on_close_req: extern "C" fn(*mut c_void, u32) -> u8,
        on_keymap_changed: extern "C" fn(*mut c_void),
        on_clipboard_changed: extern "C" fn(*mut c_void),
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

    unsafe extern "C" {
        fn be_app_create(cb: BeCallbacks) -> *mut BeAppHandle;
        fn be_app_run(app: *mut BeAppHandle);
        fn be_app_quit(app: *mut BeAppHandle);
        fn be_app_destroy(app: *mut BeAppHandle);
        fn be_win_create(app: *mut BeAppHandle, wid: u32, w: u32, h: u32, title: *const c_char);
        fn be_win_set_title(app: *mut BeAppHandle, wid: u32, title: *const c_char);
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

    extern "C" fn cb_button(ud: *mut c_void, wid: u32, haiku_mask_btn: u32, pressed: u8) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        let linux_btn = match haiku_mask_btn {
            B_PRIMARY_MOUSE_BUTTON => BTN_LEFT,
            B_SECONDARY_MOUSE_BUTTON => BTN_RIGHT,
            B_TERTIARY_MOUSE_BUTTON => BTN_MIDDLE,
            _ => return,
        };
        ctx.handler.on_pointer_button(wid, linux_btn, pressed != 0);
    }

    extern "C" fn cb_key(ud: *mut c_void, wid: u32, key: i32, mods: u32, pressed: u8) {
        let ctx = unsafe { &*(ud.cast::<CallbackContext>()) };
        ctx.handler.on_key(wid, key, mods, pressed != 0);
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
        let out = unsafe { &mut *(ud.cast::<Option<String>>()) };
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
            if off > 0 && (off as usize) < HAIKU_CHARS_SCAN_LIMIT {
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

        let view = HaikuKeyMapView {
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
        *out = Some(build_xkb_keymap_from_haiku(&view));
    }

    pub struct HaikuBackend {
        app: AtomicPtr<BeAppHandle>,
    }

    impl HaikuBackend {
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                app: AtomicPtr::new(std::ptr::null_mut()),
            })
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
            };
            let handle = unsafe { be_app_create(cbs) };
            self.app.store(handle, Ordering::Release);
            unsafe {
                be_app_run(handle);
            }
            self.app.store(std::ptr::null_mut(), Ordering::Release);
            unsafe {
                be_app_destroy(handle);
                drop(Box::from_raw(ctx));
            }
        }
    }

    impl GuiBackend for HaikuBackend {
        fn create_window(&self, wid: u32, width: u32, height: u32, title: &str) {
            let app = self.app.load(Ordering::Acquire);
            if app.is_null() {
                return;
            }
            let c_title = CString::new(title.replace('\0', " ")).unwrap_or_default();
            unsafe { be_win_create(app, wid, width, height, c_title.as_ptr()) };
        }

        fn set_title(&self, wid: u32, title: &str) {
            let app = self.app.load(Ordering::Acquire);
            if app.is_null() {
                return;
            }
            let c_title = CString::new(title.replace('\0', " ")).unwrap_or_default();
            unsafe { be_win_set_title(app, wid, c_title.as_ptr()) };
        }

        fn blit_window(&self, wid: u32, rect: BlitRect, pixels: &[u8]) {
            let app = self.app.load(Ordering::Acquire);
            if app.is_null() {
                return;
            }
            unsafe {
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
            }
        }

        fn destroy_window(&self, wid: u32) {
            let app = self.app.load(Ordering::Acquire);
            if !app.is_null() {
                unsafe { be_win_destroy(app, wid) };
            }
        }

        fn destroy_all_windows(&self) {
            let app = self.app.load(Ordering::Acquire);
            if !app.is_null() {
                unsafe { be_win_destroy_all(app) };
            }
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
            let mut out: Option<String> = None;
            unsafe {
                be_read_key_map(cb_read_keymap, (&mut out as *mut Option<String>).cast());
            }
            out
        }

        fn quit(&self) {
            let app = self.app.load(Ordering::Acquire);
            if !app.is_null() {
                unsafe { be_app_quit(app) };
            }
        }
    }
}
