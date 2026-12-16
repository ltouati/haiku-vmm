// SPDX-License-Identifier: MIT
//! Headless E2E GUI protocol verifier binary used by `scripts/test_gui_qemu.py` on RenkuOS.

use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process;

use rsl_proto::gui::{
    BTN_LEFT, GUI_PROTOCOL_VERSION, GuiGuestMsg, GuiHostMsg, read_gui_guest_msg, write_gui_host_msg,
};

fn main() {
    let mut unix_path: Option<PathBuf> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--unix" {
            unix_path = args.next().map(PathBuf::from);
        } else if arg == "--shm-area-file" || arg == "--daemon-sock" || arg == "--audio-unix" {
            let _ = args.next();
        }
    }
    let Some(path) = unix_path else {
        process::exit(2);
    };

    let _ = fs::remove_file(&path);
    let Ok(listener) = UnixListener::bind(&path) else {
        process::exit(3);
    };
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));

    let mut out = File::create("/tmp/gui_verifier.log").ok();
    let mut logf = |line: &str| {
        if let Some(ref mut f) = out {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
    };
    logf("GUI_VERIFIER_LISTENING");

    let Ok((mut conn, _)) = listener.accept() else {
        process::exit(6);
    };

    match read_gui_guest_msg(&mut conn) {
        Ok(GuiGuestMsg::Hello { version }) if version == GUI_PROTOCOL_VERSION => {}
        _ => {
            logf("ERR_BAD_HELLO");
            process::exit(7);
        }
    }

    if write_gui_host_msg(
        &mut conn,
        &GuiHostMsg::HelloAck {
            version: GUI_PROTOCOL_VERSION,
            ok: true,
            screen_width: 1280,
            screen_height: 720,
        },
    )
    .is_err()
    {
        process::exit(8);
    }
    logf("GUI_VERIFIER_HELLO_OK");

    let mut wid = 0u32;
    let mut got_create = false;
    let mut got_frame = false;
    let mut got_destroy = false;

    while !got_destroy {
        let Ok(msg) = read_gui_guest_msg(&mut conn) else {
            break;
        };
        match msg {
            GuiGuestMsg::WindowCreate {
                window_id,
                width,
                height,
                title,
                ..
            } => {
                wid = window_id;
                if width == 320 && height == 200 && title == "RSL GUI E2E" {
                    got_create = true;
                    logf("GUI_VERIFIER_CREATE_OK");
                }
            }
            GuiGuestMsg::WindowFrame {
                buf_width,
                buf_height,
                stride,
                pixels,
                ..
            } if !got_frame => {
                let o1 = (10usize * stride as usize) + 40;
                if buf_width == 320
                    && buf_height == 200
                    && o1 + 4 <= pixels.len()
                    && pixels[0..4] == [0xFF, 0xFF, 0xFF, 0xFF]
                    && pixels[o1..o1 + 4] == [0x00, 0xCC, 0xFF, 0xFF]
                {
                    got_frame = true;
                    logf("GUI_VERIFIER_FRAME_PIXELS_OK");
                }
                let _ = write_gui_host_msg(
                    &mut conn,
                    &GuiHostMsg::PointerMotion {
                        window_id: wid,
                        x: 50.0,
                        y: 50.0,
                    },
                );
                let _ = write_gui_host_msg(
                    &mut conn,
                    &GuiHostMsg::PointerButton {
                        window_id: wid,
                        button: BTN_LEFT,
                        pressed: true,
                    },
                );
                let _ = write_gui_host_msg(
                    &mut conn,
                    &GuiHostMsg::KeyEvent {
                        window_id: wid,
                        keycode: 30,
                        pressed: true,
                        mods_depressed: 0,
                        mods_latched: 0,
                        mods_locked: 0,
                    },
                );
                let _ = write_gui_host_msg(&mut conn, &GuiHostMsg::WindowClose { window_id: wid });
            }
            GuiGuestMsg::WindowDestroy { window_id } if window_id == wid => {
                got_destroy = true;
                logf("GUI_VERIFIER_DESTROY_OK");
            }
            _ => {}
        }
    }

    if got_create && got_frame && got_destroy {
        logf("GUI_VERIFIER_ALL_OK");
    }
    let _ = fs::remove_file(&path);
    process::exit(if got_create && got_frame && got_destroy { 0 } else { 9 });
}
