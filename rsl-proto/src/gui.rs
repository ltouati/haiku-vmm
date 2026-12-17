// SPDX-License-Identifier: MIT
//! Binary framing protocol between the in-guest Wayland bridge (`rsl-agent`)
//! and the native RenkuOS `BWindow` host renderer (`rsl-gui`) over VirtIO-Vsock.
//!
//! Wire format:
//!   `[payload_len: u32 LE][tag: u8][payload...]`
//! where `payload_len = 1 + payload.len()` and `1 <= payload_len <= MAX_GUI_FRAME_LEN`.
//! All integers are little-endian; floats are IEEE-754 `f32` LE; strings are
//! `[byte_len: u32 LE][utf8 bytes]`.

use std::io::{self, ErrorKind, Read, Write};

pub const GUI_PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_GUI_PORT: u16 = 20_000;
pub const MAX_GUI_DIM: u32 = 8192;
pub const MAX_GUI_STRING_LEN: usize = 4096;
pub const MAX_GUI_KEYMAP_LEN: usize = 256 * 1024;
pub const MAX_GUI_CLIPBOARD_LEN: usize = 1024 * 1024;
pub const MAX_GUI_ICON_BYTES: usize = 256 * 1024;
pub const MAX_GUI_APP_ID_LEN: usize = 256;
pub const MAX_GUI_FRAME_LEN: usize = 32 * 1024 * 1024 + 64;
pub const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

pub const TAG_GUI_HELLO: u8 = 0x01;
pub const TAG_GUI_WINDOW_CREATE: u8 = 0x02;
pub const TAG_GUI_WINDOW_TITLE: u8 = 0x03;
pub const TAG_GUI_WINDOW_FRAME: u8 = 0x04;
pub const TAG_GUI_WINDOW_DESTROY: u8 = 0x05;
pub const TAG_GUI_CLIPBOARD_SET: u8 = 0x06;
pub const TAG_GUI_WINDOW_FRAME_SHM: u8 = 0x07;
pub const TAG_GUI_WINDOW_ICON: u8 = 0x08;

pub const TAG_GUI_HELLO_ACK: u8 = 0x81;
pub const TAG_GUI_WINDOW_CONFIGURE: u8 = 0x82;
pub const TAG_GUI_WINDOW_CLOSE: u8 = 0x83;
pub const TAG_GUI_POINTER_ENTER: u8 = 0x84;
pub const TAG_GUI_POINTER_LEAVE: u8 = 0x85;
pub const TAG_GUI_POINTER_MOTION: u8 = 0x86;
pub const TAG_GUI_POINTER_BUTTON: u8 = 0x87;
pub const TAG_GUI_POINTER_WHEEL: u8 = 0x88;
pub const TAG_GUI_KEY_EVENT: u8 = 0x89;
pub const TAG_GUI_CLIPBOARD_UPDATE: u8 = 0x8A;
pub const TAG_GUI_KEYMAP: u8 = 0x8B;
pub const TAG_GUI_FRAME_ACK: u8 = 0x8C;
pub const TAG_GUI_FILE_DROP: u8 = 0x8D;

/// Linux input-event-codes button constants used in `PointerButton`.
pub const BTN_LEFT: u32 = 0x110;
pub const BTN_RIGHT: u32 = 0x111;
pub const BTN_MIDDLE: u32 = 0x112;

/// Messages sent from the Linux guest Wayland bridge to the RenkuOS host renderer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuiGuestMsg {
    Hello {
        version: u32,
    },
    WindowCreate {
        window_id: u32,
        width: u32,
        height: u32,
        title: String,
        app_id: String,
    },
    WindowTitle {
        window_id: u32,
        title: String,
    },
    /// BGRA32 (little-endian `B, G, R, A`, matching Wayland `ARGB8888`/`XRGB8888`
    /// and RenkuOS `B_RGB32`) damaged rectangle update.
    WindowFrame {
        window_id: u32,
        buf_width: u32,
        buf_height: u32,
        damage_x: u32,
        damage_y: u32,
        damage_w: u32,
        damage_h: u32,
        stride: u32,
        pixels: Vec<u8>,
    },
    WindowDestroy {
        window_id: u32,
    },
    ClipboardSet {
        text: String,
    },
    /// Zero-copy BGRA32 damaged rectangle stored at `shm_offset` in the shared IVSHMEM PCI BAR.
    WindowFrameShm {
        window_id: u32,
        buf_width: u32,
        buf_height: u32,
        damage_x: u32,
        damage_y: u32,
        damage_w: u32,
        damage_h: u32,
        stride: u32,
        shm_offset: u32,
        seq: u32,
    },
    /// Application PNG icon bytes resolved in the Linux guest for `window_id` / `app_id`.
    WindowIcon {
        window_id: u32,
        app_id: String,
        png_bytes: Vec<u8>,
    },
}

/// Messages sent from the RenkuOS host renderer to the Linux guest Wayland bridge.
#[derive(Clone, Debug, PartialEq)]
pub enum GuiHostMsg {
    HelloAck {
        version: u32,
        ok: bool,
        screen_width: u32,
        screen_height: u32,
    },
    WindowConfigure {
        window_id: u32,
        width: u32,
        height: u32,
        active: bool,
    },
    WindowClose {
        window_id: u32,
    },
    PointerEnter {
        window_id: u32,
        x: f32,
        y: f32,
    },
    PointerLeave {
        window_id: u32,
    },
    PointerMotion {
        window_id: u32,
        x: f32,
        y: f32,
    },
    PointerButton {
        window_id: u32,
        button: u32,
        pressed: bool,
    },
    PointerWheel {
        window_id: u32,
        dx: f32,
        dy: f32,
    },
    KeyEvent {
        window_id: u32,
        keycode: u32,
        pressed: bool,
        mods_depressed: u32,
        mods_latched: u32,
        mods_locked: u32,
    },
    ClipboardUpdate {
        text: String,
    },
    Keymap {
        xkb_keymap: String,
    },
    /// Host completed blitting frame `seq` for `window_id` (or `window_id == 0` on connect
    /// to advertise FrameAck pacing + cloned IVSHMEM size `seq` in bytes).
    FrameAck {
        window_id: u32,
        seq: u32,
    },
    /// RenkuOS Tracker file drag-and-drop (`text/uri-list`, `\r\n`-delimited `file:///mnt/boot/...`).
    FileDrop {
        window_id: u32,
        x: f32,
        y: f32,
        uris: String,
    },
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg.into())
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_f32(out: &mut Vec<u8>, v: f32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str, max_len: usize) -> io::Result<()> {
    if s.len() > max_len {
        return Err(invalid_data("string exceeds maximum allowed length"));
    }
    let len = u32::try_from(s.len()).map_err(|_| invalid_data("string length overflow"))?;
    push_u32(out, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct CursorReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CursorReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid_data("cursor overflow"))?;
        if end > self.buf.len() {
            return Err(invalid_data("truncated gui frame"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_bool(&mut self) -> io::Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid_data("invalid boolean byte in gui frame")),
        }
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_f32(&mut self) -> io::Result<f32> {
        let b = self.take(4)?;
        let v = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if !v.is_finite() {
            return Err(invalid_data("non-finite float in gui frame"));
        }
        Ok(v)
    }

    fn read_str(&mut self, max_len: usize) -> io::Result<String> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(invalid_data("gui string exceeds maximum length"));
        }
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| invalid_data("invalid UTF-8 in gui string"))
    }

    fn ensure_eof(&self) -> io::Result<()> {
        if self.pos != self.buf.len() {
            return Err(invalid_data("trailing bytes in gui frame"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct FrameGeometry {
    buf_width: u32,
    buf_height: u32,
    damage_x: u32,
    damage_y: u32,
    damage_w: u32,
    damage_h: u32,
    stride: u32,
    pixel_len: usize,
}

fn validate_frame_geometry(g: FrameGeometry) -> io::Result<()> {
    if g.buf_width == 0
        || g.buf_height == 0
        || g.buf_width > MAX_GUI_DIM
        || g.buf_height > MAX_GUI_DIM
    {
        return Err(invalid_data("gui buffer dimension out of range"));
    }
    if g.damage_w == 0 || g.damage_h == 0 {
        return Err(invalid_data("empty gui damage rectangle"));
    }
    let end_x = g
        .damage_x
        .checked_add(g.damage_w)
        .ok_or_else(|| invalid_data("damage_x + damage_w overflow"))?;
    let end_y = g
        .damage_y
        .checked_add(g.damage_h)
        .ok_or_else(|| invalid_data("damage_y + damage_h overflow"))?;
    if end_x > g.buf_width || end_y > g.buf_height {
        return Err(invalid_data("damage rectangle exceeds buffer bounds"));
    }
    let min_stride = g
        .damage_w
        .checked_mul(4)
        .ok_or_else(|| invalid_data("damage_w * 4 overflow"))?;
    let max_stride = MAX_GUI_DIM * 4;
    if g.stride < min_stride || g.stride > max_stride {
        return Err(invalid_data("stride out of allowed range"));
    }
    let expected_bytes = (g.stride as usize)
        .checked_mul(g.damage_h as usize)
        .ok_or_else(|| invalid_data("pixel byte count overflow"))?;
    if g.pixel_len != expected_bytes {
        return Err(invalid_data(
            "pixel payload length does not match stride * damage_h",
        ));
    }
    if expected_bytes > MAX_GUI_FRAME_LEN.saturating_sub(64) {
        return Err(invalid_data("pixel payload exceeds MAX_GUI_FRAME_LEN"));
    }
    Ok(())
}

fn validate_icon_bytes(png_bytes: &[u8]) -> io::Result<()> {
    if png_bytes.len() < PNG_SIGNATURE.len() || png_bytes.len() > MAX_GUI_ICON_BYTES {
        return Err(invalid_data("gui icon payload length out of range"));
    }
    if &png_bytes[..PNG_SIGNATURE.len()] != PNG_SIGNATURE {
        return Err(invalid_data("gui icon payload is not a valid PNG"));
    }
    Ok(())
}

/// Encode a `GuiGuestMsg` into its payload bytes (starting with the 1-byte tag).
pub fn encode_guest_msg(msg: &GuiGuestMsg) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    match msg {
        GuiGuestMsg::Hello { version } => {
            out.push(TAG_GUI_HELLO);
            push_u32(&mut out, *version);
        }
        GuiGuestMsg::WindowCreate {
            window_id,
            width,
            height,
            title,
            app_id,
        } => {
            if *width > MAX_GUI_DIM || *height > MAX_GUI_DIM {
                return Err(invalid_data("window dimensions exceed MAX_GUI_DIM"));
            }
            out.push(TAG_GUI_WINDOW_CREATE);
            push_u32(&mut out, *window_id);
            push_u32(&mut out, *width);
            push_u32(&mut out, *height);
            push_str(&mut out, title, MAX_GUI_STRING_LEN)?;
            push_str(&mut out, app_id, MAX_GUI_STRING_LEN)?;
        }
        GuiGuestMsg::WindowTitle { window_id, title } => {
            out.push(TAG_GUI_WINDOW_TITLE);
            push_u32(&mut out, *window_id);
            push_str(&mut out, title, MAX_GUI_STRING_LEN)?;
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
            validate_frame_geometry(FrameGeometry {
                buf_width: *buf_width,
                buf_height: *buf_height,
                damage_x: *damage_x,
                damage_y: *damage_y,
                damage_w: *damage_w,
                damage_h: *damage_h,
                stride: *stride,
                pixel_len: pixels.len(),
            })?;
            out.reserve(37 + pixels.len());
            out.push(TAG_GUI_WINDOW_FRAME);
            push_u32(&mut out, *window_id);
            push_u32(&mut out, *buf_width);
            push_u32(&mut out, *buf_height);
            push_u32(&mut out, *damage_x);
            push_u32(&mut out, *damage_y);
            push_u32(&mut out, *damage_w);
            push_u32(&mut out, *damage_h);
            push_u32(&mut out, *stride);
            push_u32(&mut out, pixels.len() as u32);
            out.extend_from_slice(pixels);
        }
        GuiGuestMsg::WindowDestroy { window_id } => {
            out.push(TAG_GUI_WINDOW_DESTROY);
            push_u32(&mut out, *window_id);
        }
        GuiGuestMsg::ClipboardSet { text } => {
            out.push(TAG_GUI_CLIPBOARD_SET);
            push_str(&mut out, text, MAX_GUI_CLIPBOARD_LEN)?;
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
            let expected_bytes = (*stride as usize)
                .checked_mul(*damage_h as usize)
                .ok_or_else(|| invalid_data("shm frame byte count overflow"))?;
            validate_frame_geometry(FrameGeometry {
                buf_width: *buf_width,
                buf_height: *buf_height,
                damage_x: *damage_x,
                damage_y: *damage_y,
                damage_w: *damage_w,
                damage_h: *damage_h,
                stride: *stride,
                pixel_len: expected_bytes,
            })?;
            out.push(TAG_GUI_WINDOW_FRAME_SHM);
            push_u32(&mut out, *window_id);
            push_u32(&mut out, *buf_width);
            push_u32(&mut out, *buf_height);
            push_u32(&mut out, *damage_x);
            push_u32(&mut out, *damage_y);
            push_u32(&mut out, *damage_w);
            push_u32(&mut out, *damage_h);
            push_u32(&mut out, *stride);
            push_u32(&mut out, *shm_offset);
            push_u32(&mut out, *seq);
        }
        GuiGuestMsg::WindowIcon {
            window_id,
            app_id,
            png_bytes,
        } => {
            validate_icon_bytes(png_bytes)?;
            out.reserve(13 + app_id.len() + png_bytes.len());
            out.push(TAG_GUI_WINDOW_ICON);
            push_u32(&mut out, *window_id);
            push_str(&mut out, app_id, MAX_GUI_APP_ID_LEN)?;
            push_u32(&mut out, png_bytes.len() as u32);
            out.extend_from_slice(png_bytes);
        }
    }
    if out.len() > MAX_GUI_FRAME_LEN {
        return Err(invalid_data(
            "encoded gui guest frame exceeds MAX_GUI_FRAME_LEN",
        ));
    }
    Ok(out)
}

/// Decode a `GuiGuestMsg` from payload bytes (starting with the 1-byte tag).
pub fn decode_guest_msg(payload: &[u8]) -> io::Result<GuiGuestMsg> {
    if payload.is_empty() || payload.len() > MAX_GUI_FRAME_LEN {
        return Err(invalid_data("invalid gui guest payload length"));
    }
    let mut r = CursorReader::new(payload);
    let tag = r.read_u8()?;
    let msg = match tag {
        TAG_GUI_HELLO => GuiGuestMsg::Hello {
            version: r.read_u32()?,
        },
        TAG_GUI_WINDOW_CREATE => {
            let window_id = r.read_u32()?;
            let width = r.read_u32()?;
            let height = r.read_u32()?;
            if width > MAX_GUI_DIM || height > MAX_GUI_DIM {
                return Err(invalid_data("window dimensions exceed MAX_GUI_DIM"));
            }
            let title = r.read_str(MAX_GUI_STRING_LEN)?;
            let app_id = r.read_str(MAX_GUI_STRING_LEN)?;
            GuiGuestMsg::WindowCreate {
                window_id,
                width,
                height,
                title,
                app_id,
            }
        }
        TAG_GUI_WINDOW_TITLE => GuiGuestMsg::WindowTitle {
            window_id: r.read_u32()?,
            title: r.read_str(MAX_GUI_STRING_LEN)?,
        },
        TAG_GUI_WINDOW_FRAME => {
            let window_id = r.read_u32()?;
            let buf_width = r.read_u32()?;
            let buf_height = r.read_u32()?;
            let damage_x = r.read_u32()?;
            let damage_y = r.read_u32()?;
            let damage_w = r.read_u32()?;
            let damage_h = r.read_u32()?;
            let stride = r.read_u32()?;
            let pixel_len = r.read_u32()? as usize;
            validate_frame_geometry(FrameGeometry {
                buf_width,
                buf_height,
                damage_x,
                damage_y,
                damage_w,
                damage_h,
                stride,
                pixel_len,
            })?;
            let pixels = r.take(pixel_len)?.to_vec();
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
            }
        }
        TAG_GUI_WINDOW_DESTROY => GuiGuestMsg::WindowDestroy {
            window_id: r.read_u32()?,
        },
        TAG_GUI_CLIPBOARD_SET => GuiGuestMsg::ClipboardSet {
            text: r.read_str(MAX_GUI_CLIPBOARD_LEN)?,
        },
        TAG_GUI_WINDOW_FRAME_SHM => {
            let window_id = r.read_u32()?;
            let buf_width = r.read_u32()?;
            let buf_height = r.read_u32()?;
            let damage_x = r.read_u32()?;
            let damage_y = r.read_u32()?;
            let damage_w = r.read_u32()?;
            let damage_h = r.read_u32()?;
            let stride = r.read_u32()?;
            let shm_offset = r.read_u32()?;
            let seq = r.read_u32()?;
            let expected_bytes = (stride as usize)
                .checked_mul(damage_h as usize)
                .ok_or_else(|| invalid_data("shm frame byte count overflow"))?;
            validate_frame_geometry(FrameGeometry {
                buf_width,
                buf_height,
                damage_x,
                damage_y,
                damage_w,
                damage_h,
                stride,
                pixel_len: expected_bytes,
            })?;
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
            }
        }
        TAG_GUI_WINDOW_ICON => {
            let window_id = r.read_u32()?;
            let app_id = r.read_str(MAX_GUI_APP_ID_LEN)?;
            let png_len = r.read_u32()? as usize;
            if png_len < PNG_SIGNATURE.len() || png_len > MAX_GUI_ICON_BYTES {
                return Err(invalid_data("gui icon payload length out of range"));
            }
            let png_bytes = r.take(png_len)?.to_vec();
            validate_icon_bytes(&png_bytes)?;
            GuiGuestMsg::WindowIcon {
                window_id,
                app_id,
                png_bytes,
            }
        }
        _ => return Err(invalid_data(format!("unknown gui guest tag {tag:#x}"))),
    };
    r.ensure_eof()?;
    Ok(msg)
}

/// Encode a `GuiHostMsg` into its payload bytes (starting with the 1-byte tag).
pub fn encode_host_msg(msg: &GuiHostMsg) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    match msg {
        GuiHostMsg::HelloAck {
            version,
            ok,
            screen_width,
            screen_height,
        } => {
            out.push(TAG_GUI_HELLO_ACK);
            push_u32(&mut out, *version);
            out.push(u8::from(*ok));
            push_u32(&mut out, *screen_width);
            push_u32(&mut out, *screen_height);
        }
        GuiHostMsg::WindowConfigure {
            window_id,
            width,
            height,
            active,
        } => {
            out.push(TAG_GUI_WINDOW_CONFIGURE);
            push_u32(&mut out, *window_id);
            push_u32(&mut out, *width);
            push_u32(&mut out, *height);
            out.push(u8::from(*active));
        }
        GuiHostMsg::WindowClose { window_id } => {
            out.push(TAG_GUI_WINDOW_CLOSE);
            push_u32(&mut out, *window_id);
        }
        GuiHostMsg::PointerEnter { window_id, x, y } => {
            out.push(TAG_GUI_POINTER_ENTER);
            push_u32(&mut out, *window_id);
            push_f32(&mut out, *x);
            push_f32(&mut out, *y);
        }
        GuiHostMsg::PointerLeave { window_id } => {
            out.push(TAG_GUI_POINTER_LEAVE);
            push_u32(&mut out, *window_id);
        }
        GuiHostMsg::PointerMotion { window_id, x, y } => {
            out.push(TAG_GUI_POINTER_MOTION);
            push_u32(&mut out, *window_id);
            push_f32(&mut out, *x);
            push_f32(&mut out, *y);
        }
        GuiHostMsg::PointerButton {
            window_id,
            button,
            pressed,
        } => {
            out.push(TAG_GUI_POINTER_BUTTON);
            push_u32(&mut out, *window_id);
            push_u32(&mut out, *button);
            out.push(u8::from(*pressed));
        }
        GuiHostMsg::PointerWheel { window_id, dx, dy } => {
            out.push(TAG_GUI_POINTER_WHEEL);
            push_u32(&mut out, *window_id);
            push_f32(&mut out, *dx);
            push_f32(&mut out, *dy);
        }
        GuiHostMsg::KeyEvent {
            window_id,
            keycode,
            pressed,
            mods_depressed,
            mods_latched,
            mods_locked,
        } => {
            out.push(TAG_GUI_KEY_EVENT);
            push_u32(&mut out, *window_id);
            push_u32(&mut out, *keycode);
            out.push(u8::from(*pressed));
            push_u32(&mut out, *mods_depressed);
            push_u32(&mut out, *mods_latched);
            push_u32(&mut out, *mods_locked);
        }
        GuiHostMsg::ClipboardUpdate { text } => {
            out.push(TAG_GUI_CLIPBOARD_UPDATE);
            push_str(&mut out, text, MAX_GUI_CLIPBOARD_LEN)?;
        }
        GuiHostMsg::Keymap { xkb_keymap } => {
            out.push(TAG_GUI_KEYMAP);
            push_str(&mut out, xkb_keymap, MAX_GUI_KEYMAP_LEN)?;
        }
        GuiHostMsg::FrameAck { window_id, seq } => {
            out.push(TAG_GUI_FRAME_ACK);
            push_u32(&mut out, *window_id);
            push_u32(&mut out, *seq);
        }
        GuiHostMsg::FileDrop {
            window_id,
            x,
            y,
            uris,
        } => {
            out.push(TAG_GUI_FILE_DROP);
            push_u32(&mut out, *window_id);
            push_f32(&mut out, *x);
            push_f32(&mut out, *y);
            push_str(&mut out, uris, MAX_GUI_CLIPBOARD_LEN)?;
        }
    }
    if out.len() > MAX_GUI_FRAME_LEN {
        return Err(invalid_data(
            "encoded gui host frame exceeds MAX_GUI_FRAME_LEN",
        ));
    }
    Ok(out)
}

/// Decode a `GuiHostMsg` from payload bytes (starting with the 1-byte tag).
pub fn decode_host_msg(payload: &[u8]) -> io::Result<GuiHostMsg> {
    if payload.is_empty() || payload.len() > MAX_GUI_FRAME_LEN {
        return Err(invalid_data("invalid gui host payload length"));
    }
    let mut r = CursorReader::new(payload);
    let tag = r.read_u8()?;
    let msg = match tag {
        TAG_GUI_HELLO_ACK => GuiHostMsg::HelloAck {
            version: r.read_u32()?,
            ok: r.read_bool()?,
            screen_width: r.read_u32()?,
            screen_height: r.read_u32()?,
        },
        TAG_GUI_WINDOW_CONFIGURE => GuiHostMsg::WindowConfigure {
            window_id: r.read_u32()?,
            width: r.read_u32()?,
            height: r.read_u32()?,
            active: r.read_bool()?,
        },
        TAG_GUI_WINDOW_CLOSE => GuiHostMsg::WindowClose {
            window_id: r.read_u32()?,
        },
        TAG_GUI_POINTER_ENTER => GuiHostMsg::PointerEnter {
            window_id: r.read_u32()?,
            x: r.read_f32()?,
            y: r.read_f32()?,
        },
        TAG_GUI_POINTER_LEAVE => GuiHostMsg::PointerLeave {
            window_id: r.read_u32()?,
        },
        TAG_GUI_POINTER_MOTION => GuiHostMsg::PointerMotion {
            window_id: r.read_u32()?,
            x: r.read_f32()?,
            y: r.read_f32()?,
        },
        TAG_GUI_POINTER_BUTTON => GuiHostMsg::PointerButton {
            window_id: r.read_u32()?,
            button: r.read_u32()?,
            pressed: r.read_bool()?,
        },
        TAG_GUI_POINTER_WHEEL => GuiHostMsg::PointerWheel {
            window_id: r.read_u32()?,
            dx: r.read_f32()?,
            dy: r.read_f32()?,
        },
        TAG_GUI_KEY_EVENT => GuiHostMsg::KeyEvent {
            window_id: r.read_u32()?,
            keycode: r.read_u32()?,
            pressed: r.read_bool()?,
            mods_depressed: r.read_u32()?,
            mods_latched: r.read_u32()?,
            mods_locked: r.read_u32()?,
        },
        TAG_GUI_CLIPBOARD_UPDATE => GuiHostMsg::ClipboardUpdate {
            text: r.read_str(MAX_GUI_CLIPBOARD_LEN)?,
        },
        TAG_GUI_KEYMAP => GuiHostMsg::Keymap {
            xkb_keymap: r.read_str(MAX_GUI_KEYMAP_LEN)?,
        },
        TAG_GUI_FRAME_ACK => GuiHostMsg::FrameAck {
            window_id: r.read_u32()?,
            seq: r.read_u32()?,
        },
        TAG_GUI_FILE_DROP => GuiHostMsg::FileDrop {
            window_id: r.read_u32()?,
            x: r.read_f32()?,
            y: r.read_f32()?,
            uris: r.read_str(MAX_GUI_CLIPBOARD_LEN)?,
        },
        _ => return Err(invalid_data(format!("unknown gui host tag {tag:#x}"))),
    };
    r.ensure_eof()?;
    Ok(msg)
}

fn write_framed<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len =
        u32::try_from(payload.len()).map_err(|_| invalid_data("gui frame length exceeds u32"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

fn read_framed<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_GUI_FRAME_LEN {
        return Err(invalid_data(format!("invalid gui frame length {len}")));
    }
    // Grow incrementally rather than pre-allocating up to 32 MiB from a 4-byte prefix alone.
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    r.take(len as u64).read_to_end(&mut payload)?;
    if payload.len() != len {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "truncated gui frame payload",
        ));
    }
    Ok(payload)
}

pub fn write_gui_guest_msg<W: Write>(w: &mut W, msg: &GuiGuestMsg) -> io::Result<()> {
    // Stream WindowFrame header + pixel slice directly to avoid a redundant multi-MiB copy.
    if let GuiGuestMsg::WindowFrame {
        window_id,
        buf_width,
        buf_height,
        damage_x,
        damage_y,
        damage_w,
        damage_h,
        stride,
        pixels,
    } = msg
    {
        validate_frame_geometry(FrameGeometry {
            buf_width: *buf_width,
            buf_height: *buf_height,
            damage_x: *damage_x,
            damage_y: *damage_y,
            damage_w: *damage_w,
            damage_h: *damage_h,
            stride: *stride,
            pixel_len: pixels.len(),
        })?;
        let payload_len = 37usize
            .checked_add(pixels.len())
            .ok_or_else(|| invalid_data("gui frame length overflow"))?;
        if payload_len > MAX_GUI_FRAME_LEN {
            return Err(invalid_data(
                "encoded gui guest frame exceeds MAX_GUI_FRAME_LEN",
            ));
        }
        let mut hdr = [0u8; 41];
        hdr[0..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
        hdr[4] = TAG_GUI_WINDOW_FRAME;
        hdr[5..9].copy_from_slice(&window_id.to_le_bytes());
        hdr[9..13].copy_from_slice(&buf_width.to_le_bytes());
        hdr[13..17].copy_from_slice(&buf_height.to_le_bytes());
        hdr[17..21].copy_from_slice(&damage_x.to_le_bytes());
        hdr[21..25].copy_from_slice(&damage_y.to_le_bytes());
        hdr[25..29].copy_from_slice(&damage_w.to_le_bytes());
        hdr[29..33].copy_from_slice(&damage_h.to_le_bytes());
        hdr[33..37].copy_from_slice(&stride.to_le_bytes());
        hdr[37..41].copy_from_slice(&(pixels.len() as u32).to_le_bytes());
        w.write_all(&hdr)?;
        w.write_all(pixels)?;
        return w.flush();
    }
    let payload = encode_guest_msg(msg)?;
    write_framed(w, &payload)
}

pub fn read_gui_guest_msg<R: Read>(r: &mut R) -> io::Result<GuiGuestMsg> {
    let payload = read_framed(r)?;
    decode_guest_msg(&payload)
}

pub fn write_gui_host_msg<W: Write>(w: &mut W, msg: &GuiHostMsg) -> io::Result<()> {
    let payload = encode_host_msg(msg)?;
    write_framed(w, &payload)
}

pub fn read_gui_host_msg<R: Read>(r: &mut R) -> io::Result<GuiHostMsg> {
    let payload = read_framed(r)?;
    decode_host_msg(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_gui_guest_msg_roundtrip_all_variants() {
        let msgs = vec![
            GuiGuestMsg::Hello {
                version: GUI_PROTOCOL_VERSION,
            },
            GuiGuestMsg::WindowCreate {
                window_id: 7,
                width: 800,
                height: 600,
                title: "Linux Terminal".into(),
                app_id: "org.example.term".into(),
            },
            GuiGuestMsg::WindowTitle {
                window_id: 7,
                title: "Updated Title".into(),
            },
            GuiGuestMsg::WindowFrame {
                window_id: 7,
                buf_width: 4,
                buf_height: 3,
                damage_x: 1,
                damage_y: 1,
                damage_w: 2,
                damage_h: 2,
                stride: 8,
                pixels: [0x11, 0x22, 0x33, 0xFF].repeat(4),
            },
            GuiGuestMsg::WindowDestroy { window_id: 7 },
            GuiGuestMsg::ClipboardSet {
                text: "hello renku".into(),
            },
            GuiGuestMsg::WindowIcon {
                window_id: 7,
                app_id: "google-chrome".into(),
                png_bytes: b"\x89PNG\r\n\x1a\nfake-png-body".to_vec(),
            },
        ];

        let mut buf = Vec::new();
        for msg in &msgs {
            write_gui_guest_msg(&mut buf, msg).expect("write guest msg");
        }
        let mut cursor = Cursor::new(buf);
        for expected in &msgs {
            let decoded = read_gui_guest_msg(&mut cursor).expect("read guest msg");
            assert_eq!(&decoded, expected);
        }
    }

    #[test]
    fn test_gui_host_msg_roundtrip_all_variants() {
        let msgs = vec![
            GuiHostMsg::HelloAck {
                version: GUI_PROTOCOL_VERSION,
                ok: true,
                screen_width: 1920,
                screen_height: 1080,
            },
            GuiHostMsg::WindowConfigure {
                window_id: 3,
                width: 1024,
                height: 768,
                active: true,
            },
            GuiHostMsg::WindowClose { window_id: 3 },
            GuiHostMsg::PointerEnter {
                window_id: 3,
                x: 12.5,
                y: 44.25,
            },
            GuiHostMsg::PointerLeave { window_id: 3 },
            GuiHostMsg::PointerMotion {
                window_id: 3,
                x: 100.0,
                y: 200.5,
            },
            GuiHostMsg::PointerButton {
                window_id: 3,
                button: BTN_LEFT,
                pressed: true,
            },
            GuiHostMsg::PointerWheel {
                window_id: 3,
                dx: 0.0,
                dy: -15.0,
            },
            GuiHostMsg::KeyEvent {
                window_id: 3,
                keycode: 30,
                pressed: true,
                mods_depressed: 1,
                mods_latched: 0,
                mods_locked: 2,
            },
            GuiHostMsg::ClipboardUpdate {
                text: "from renku".into(),
            },
        ];

        let mut buf = Vec::new();
        for msg in &msgs {
            write_gui_host_msg(&mut buf, msg).expect("write host msg");
        }
        let mut cursor = Cursor::new(buf);
        for expected in &msgs {
            let decoded = read_gui_host_msg(&mut cursor).expect("read host msg");
            assert_eq!(&decoded, expected);
        }
    }

    #[test]
    fn test_gui_rejects_invalid_damage_bounds_and_oversized_frames() {
        // Out-of-bounds damage rectangle
        let bad = GuiGuestMsg::WindowFrame {
            window_id: 1,
            buf_width: 10,
            buf_height: 10,
            damage_x: 8,
            damage_y: 0,
            damage_w: 4,
            damage_h: 2,
            stride: 16,
            pixels: vec![0; 32],
        };
        assert!(encode_guest_msg(&bad).is_err());

        // Mismatched pixel buffer length
        let bad_len = GuiGuestMsg::WindowFrame {
            window_id: 1,
            buf_width: 10,
            buf_height: 10,
            damage_x: 0,
            damage_y: 0,
            damage_w: 2,
            damage_h: 2,
            stride: 8,
            pixels: vec![0; 12],
        };
        assert!(encode_guest_msg(&bad_len).is_err());

        // Oversized wire frame rejected before allocation
        let oversized = ((MAX_GUI_FRAME_LEN as u32) + 1).to_le_bytes();
        let mut cur = Cursor::new(oversized.as_slice());
        assert_eq!(
            read_gui_guest_msg(&mut cur).unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        // Unknown tag rejected
        let mut bad_tag = Vec::new();
        bad_tag.extend_from_slice(&1u32.to_le_bytes());
        bad_tag.push(0xFE);
        let mut cur = Cursor::new(bad_tag);
        assert_eq!(
            read_gui_host_msg(&mut cur).unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        // Keymap roundtrip and size bound check
        let km = GuiHostMsg::Keymap {
            xkb_keymap: "xkb_keymap { xkb_keycodes { <ESC> = 9; }; };".into(),
        };
        let mut buf = Vec::new();
        write_gui_host_msg(&mut buf, &km).unwrap();
        let mut cur = Cursor::new(buf);
        assert_eq!(read_gui_host_msg(&mut cur).unwrap(), km);

        let too_big = GuiHostMsg::Keymap {
            xkb_keymap: "a".repeat(MAX_GUI_KEYMAP_LEN + 1),
        };
        assert!(encode_host_msg(&too_big).is_err());

        // WindowFrameShm & FrameAck roundtrip
        let shm_msg = GuiGuestMsg::WindowFrameShm {
            window_id: 7,
            buf_width: 1920,
            buf_height: 1080,
            damage_x: 10,
            damage_y: 20,
            damage_w: 640,
            damage_h: 360,
            stride: 640 * 4,
            shm_offset: 8 * 1024 * 1024,
            seq: 42,
        };
        let mut gbuf = Vec::new();
        write_gui_guest_msg(&mut gbuf, &shm_msg).unwrap();
        assert_eq!(gbuf.len(), 4 + 41);
        let mut gcur = Cursor::new(gbuf);
        assert_eq!(read_gui_guest_msg(&mut gcur).unwrap(), shm_msg);

        let ack = GuiHostMsg::FrameAck {
            window_id: 7,
            seq: 42,
        };
        let mut hbuf = Vec::new();
        write_gui_host_msg(&mut hbuf, &ack).unwrap();
        assert_eq!(hbuf.len(), 4 + 9);
        let mut hcur = Cursor::new(hbuf);
        assert_eq!(read_gui_host_msg(&mut hcur).unwrap(), ack);

        // Reject NaN/Inf floats and zero-size damage rectangles
        let nan_msg = GuiHostMsg::PointerMotion {
            window_id: 1,
            x: f32::NAN,
            y: 10.0,
        };
        let nan_wire = encode_host_msg(&nan_msg).unwrap();
        assert!(decode_host_msg(&nan_wire).is_err());

        let empty_dmg = GuiGuestMsg::WindowFrame {
            window_id: 1,
            buf_width: 10,
            buf_height: 10,
            damage_x: 0,
            damage_y: 0,
            damage_w: 0,
            damage_h: 2,
            stride: 8,
            pixels: vec![0; 16],
        };
        assert!(encode_guest_msg(&empty_dmg).is_err());

        // WindowIcon rejects non-PNG header, empty payload, and oversized payload
        let bad_png = GuiGuestMsg::WindowIcon {
            window_id: 1,
            app_id: "google-chrome".into(),
            png_bytes: b"NOT_A_PNG_DATA".to_vec(),
        };
        assert!(encode_guest_msg(&bad_png).is_err());

        let mut oversized_png = PNG_SIGNATURE.to_vec();
        oversized_png.resize(MAX_GUI_ICON_BYTES + 1, 0);
        let too_big_icon = GuiGuestMsg::WindowIcon {
            window_id: 1,
            app_id: "google-chrome".into(),
            png_bytes: oversized_png,
        };
        assert!(encode_guest_msg(&too_big_icon).is_err());

        // Raw decode rejects malformed PNG signature even with valid length
        let mut raw_bad_icon = Vec::new();
        raw_bad_icon.push(TAG_GUI_WINDOW_ICON);
        raw_bad_icon.extend_from_slice(&1u32.to_le_bytes());
        raw_bad_icon.extend_from_slice(&4u32.to_le_bytes());
        raw_bad_icon.extend_from_slice(b"test");
        raw_bad_icon.extend_from_slice(&8u32.to_le_bytes());
        raw_bad_icon.extend_from_slice(b"12345678");
        assert!(decode_guest_msg(&raw_bad_icon).is_err());
    }
}
