// SPDX-License-Identifier: MIT
//! RenkuOS raw keycode, modifier, and live `key_map` -> XKB translation for Linux Wayland apps.

use std::collections::HashMap;
use std::fmt::Write as _;

// RenkuOS InterfaceDefs.h modifier bitmasks
pub const RENKU_SHIFT_KEY: u32 = 0x0000_0001;
pub const RENKU_COMMAND_KEY: u32 = 0x0000_0002;
pub const RENKU_CONTROL_KEY: u32 = 0x0000_0004;
pub const RENKU_CAPS_LOCK: u32 = 0x0000_0008;
pub const RENKU_SCROLL_LOCK: u32 = 0x0000_0010;
pub const RENKU_NUM_LOCK: u32 = 0x0000_0020;
pub const RENKU_OPTION_KEY: u32 = 0x0000_0040;
pub const RENKU_MENU_KEY: u32 = 0x0000_0080;

// RenkuOS InterfaceDefs.h key_map dead-key table bitmasks
pub const RENKU_OPTION_CAPS_SHIFT_TABLE: u32 = 0x0000_0002;
pub const RENKU_OPTION_CAPS_TABLE: u32 = 0x0000_0004;
pub const RENKU_OPTION_SHIFT_TABLE: u32 = 0x0000_0008;
pub const RENKU_OPTION_TABLE: u32 = 0x0000_0010;
pub const RENKU_CAPS_SHIFT_TABLE: u32 = 0x0000_0020;
pub const RENKU_CAPS_TABLE: u32 = 0x0000_0040;
pub const RENKU_SHIFT_TABLE: u32 = 0x0000_0080;
pub const RENKU_NORMAL_TABLE: u32 = 0x0000_0100;

// Standard XKB real modifier bit positions (fixed by XKB spec)
pub const XKB_MOD_SHIFT: u32 = 1 << 0;
pub const XKB_MOD_LOCK: u32 = 1 << 1; // CapsLock
pub const XKB_MOD_CTRL: u32 = 1 << 2;
pub const XKB_MOD_MOD1: u32 = 1 << 3; // Alt / RenkuOS Command
pub const XKB_MOD_MOD2: u32 = 1 << 4; // NumLock
pub const XKB_MOD_MOD4: u32 = 1 << 6; // Super / Menu
pub const XKB_MOD_MOD5: u32 = 1 << 7; // ISO_Level3_Shift / RenkuOS Option (AltGr)

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XkbMods {
    pub depressed: u32,
    pub latched: u32,
    pub locked: u32,
}

#[must_use]
pub fn renku_mods_to_xkb(renku_mods: u32) -> XkbMods {
    let mut out = XkbMods::default();
    if (renku_mods & RENKU_SHIFT_KEY) != 0 {
        out.depressed |= XKB_MOD_SHIFT;
    }
    if (renku_mods & RENKU_CONTROL_KEY) != 0 {
        out.depressed |= XKB_MOD_CTRL;
    }
    if (renku_mods & RENKU_COMMAND_KEY) != 0 {
        out.depressed |= XKB_MOD_MOD1;
    }
    if (renku_mods & RENKU_OPTION_KEY) != 0 {
        out.depressed |= XKB_MOD_MOD5;
    }
    if (renku_mods & RENKU_MENU_KEY) != 0 {
        out.depressed |= XKB_MOD_MOD4;
    }
    if (renku_mods & RENKU_CAPS_LOCK) != 0 {
        out.locked |= XKB_MOD_LOCK;
    }
    if (renku_mods & RENKU_NUM_LOCK) != 0 {
        out.locked |= XKB_MOD_MOD2;
    }
    out
}

/// Map RenkuOS raw keycode (`0x01..=0x6a`) to Linux evdev keycode (`0` if unmapped).
#[must_use]
pub fn renku_keycode_to_evdev(renku_key: i32) -> u32 {
    match renku_key {
        0x01 => 1,   // KEY_ESC
        0x02 => 59,  // KEY_F1
        0x03 => 60,  // KEY_F2
        0x04 => 61,  // KEY_F3
        0x05 => 62,  // KEY_F4
        0x06 => 63,  // KEY_F5
        0x07 => 64,  // KEY_F6
        0x08 => 65,  // KEY_F7
        0x09 => 66,  // KEY_F8
        0x0a => 67,  // KEY_F9
        0x0b => 68,  // KEY_F10
        0x0c => 87,  // KEY_F11
        0x0d => 88,  // KEY_F12
        0x0e => 99,  // KEY_SYSRQ
        0x0f => 70,  // KEY_SCROLLLOCK
        0x10 => 119, // KEY_PAUSE

        0x11 => 41,  // KEY_GRAVE
        0x12 => 2,   // KEY_1
        0x13 => 3,   // KEY_2
        0x14 => 4,   // KEY_3
        0x15 => 5,   // KEY_4
        0x16 => 6,   // KEY_5
        0x17 => 7,   // KEY_6
        0x18 => 8,   // KEY_7
        0x19 => 9,   // KEY_8
        0x1a => 10,  // KEY_9
        0x1b => 11,  // KEY_0
        0x1c => 12,  // KEY_MINUS
        0x1d => 13,  // KEY_EQUAL
        0x1e => 14,  // KEY_BACKSPACE
        0x1f => 110, // KEY_INSERT
        0x20 => 102, // KEY_HOME
        0x21 => 104, // KEY_PAGEUP
        0x22 => 69,  // KEY_NUMLOCK
        0x23 => 98,  // KEY_KPSLASH
        0x24 => 55,  // KEY_KPASTERISK
        0x25 => 74,  // KEY_KPMINUS

        0x26 => 15,  // KEY_TAB
        0x27 => 16,  // KEY_Q
        0x28 => 17,  // KEY_W
        0x29 => 18,  // KEY_E
        0x2a => 19,  // KEY_R
        0x2b => 20,  // KEY_T
        0x2c => 21,  // KEY_Y
        0x2d => 22,  // KEY_U
        0x2e => 23,  // KEY_I
        0x2f => 24,  // KEY_O
        0x30 => 25,  // KEY_P
        0x31 => 26,  // KEY_LEFTBRACE
        0x32 => 27,  // KEY_RIGHTBRACE
        0x33 => 43,  // KEY_BACKSLASH
        0x34 => 111, // KEY_DELETE
        0x35 => 107, // KEY_END
        0x36 => 109, // KEY_PAGEDOWN
        0x37 => 71,  // KEY_KP7
        0x38 => 72,  // KEY_KP8
        0x39 => 73,  // KEY_KP9
        0x3a => 78,  // KEY_KPPLUS

        0x3b => 58, // KEY_CAPSLOCK
        0x3c => 30, // KEY_A
        0x3d => 31, // KEY_S
        0x3e => 32, // KEY_D
        0x3f => 33, // KEY_F
        0x40 => 34, // KEY_G
        0x41 => 35, // KEY_H
        0x42 => 36, // KEY_J
        0x43 => 37, // KEY_K
        0x44 => 38, // KEY_L
        0x45 => 39, // KEY_SEMICOLON
        0x46 => 40, // KEY_APOSTROPHE
        0x47 => 28, // KEY_ENTER
        0x48 => 75, // KEY_KP4
        0x49 => 76, // KEY_KP5
        0x4a => 77, // KEY_KP6

        0x4b => 42,  // KEY_LEFTSHIFT
        0x4c => 44,  // KEY_Z
        0x4d => 45,  // KEY_X
        0x4e => 46,  // KEY_C
        0x4f => 47,  // KEY_V
        0x50 => 48,  // KEY_B
        0x51 => 49,  // KEY_N
        0x52 => 50,  // KEY_M
        0x53 => 51,  // KEY_COMMA
        0x54 => 52,  // KEY_DOT
        0x55 => 53,  // KEY_SLASH
        0x56 => 54,  // KEY_RIGHTSHIFT
        0x57 => 103, // KEY_UP
        0x58 => 79,  // KEY_KP1
        0x59 => 80,  // KEY_KP2
        0x5a => 81,  // KEY_KP3
        0x5b => 96,  // KEY_KPENTER

        0x5c => 29,  // KEY_LEFTCTRL
        0x5d => 56,  // KEY_LEFTALT
        0x5e => 57,  // KEY_SPACE
        0x5f => 100, // KEY_RIGHTALT
        0x60 => 97,  // KEY_RIGHTCTRL
        0x61 => 105, // KEY_LEFT
        0x62 => 108, // KEY_DOWN
        0x63 => 106, // KEY_RIGHT
        0x64 => 82,  // KEY_KP0
        0x65 => 83,  // KEY_KPDOT
        0x66 => 125, // KEY_LEFTMETA
        0x67 => 126, // KEY_RIGHTMETA
        0x68 => 127, // KEY_COMPOSE
        0x69 => 86,  // KEY_102ND (ISO < / >)
        0x6a => 117, // KEY_KPEQUAL
        _ => 0,
    }
}

/// Portable view of RenkuOS's `struct key_map` + `char* key_buffer`.
pub struct RenkuKeyMapView<'a> {
    pub caps_key: u32,
    pub scroll_key: u32,
    pub num_key: u32,
    pub left_shift_key: u32,
    pub right_shift_key: u32,
    pub left_command_key: u32,
    pub right_command_key: u32,
    pub left_control_key: u32,
    pub right_control_key: u32,
    pub left_option_key: u32,
    pub right_option_key: u32,
    pub menu_key: u32,

    pub normal_map: Option<&'a [i32; 128]>,
    pub shift_map: Option<&'a [i32; 128]>,
    pub option_map: Option<&'a [i32; 128]>,
    pub option_shift_map: Option<&'a [i32; 128]>,
    pub caps_map: Option<&'a [i32; 128]>,
    pub caps_shift_map: Option<&'a [i32; 128]>,
    pub option_caps_map: Option<&'a [i32; 128]>,
    pub option_caps_shift_map: Option<&'a [i32; 128]>,

    pub acute_dead_trigger: i32,
    pub grave_dead_trigger: i32,
    pub circumflex_dead_trigger: i32,
    pub dieresis_dead_trigger: i32,
    pub tilde_dead_trigger: i32,

    pub acute_tables: u32,
    pub grave_tables: u32,
    pub circumflex_tables: u32,
    pub dieresis_tables: u32,
    pub tilde_tables: u32,

    pub chars: &'a [u8],
}

impl Default for RenkuKeyMapView<'_> {
    fn default() -> Self {
        Self {
            caps_key: 0x3b,
            scroll_key: 0x0f,
            num_key: 0x22,
            left_shift_key: 0x4b,
            right_shift_key: 0x56,
            left_command_key: 0x5d,
            right_command_key: 0x5f,
            left_control_key: 0x5c,
            right_control_key: 0x60,
            left_option_key: 0x66,
            right_option_key: 0x67,
            menu_key: 0x68,
            normal_map: None,
            shift_map: None,
            option_map: None,
            option_shift_map: None,
            caps_map: None,
            caps_shift_map: None,
            option_caps_map: None,
            option_caps_shift_map: None,
            acute_dead_trigger: 0,
            grave_dead_trigger: 0,
            circumflex_dead_trigger: 0,
            dieresis_dead_trigger: 0,
            tilde_dead_trigger: 0,
            acute_tables: 0,
            grave_tables: 0,
            circumflex_tables: 0,
            dieresis_tables: 0,
            tilde_tables: 0,
            chars: &[],
        }
    }
}

fn read_renku_char_entry(chars: &[u8], offset: i32) -> Option<&str> {
    if offset <= 0 {
        return None;
    }
    let off = offset as usize;
    let &len_byte = chars.get(off)?;
    let len = usize::from(len_byte);
    if len == 0 || len > 4 {
        return None;
    }
    let slice = chars.get(off + 1..off + 1 + len)?;
    std::str::from_utf8(slice).ok()
}

fn codepoint_to_xkb_keysym(ch: char) -> String {
    let cp = ch as u32;
    let named = match cp {
        0x08 => Some("BackSpace"),
        0x09 => Some("Tab"),
        0x0A | 0x0D => Some("Return"),
        0x1B => Some("Escape"),
        0x20 => Some("space"),
        0x21 => Some("exclam"),
        0x22 => Some("quotedbl"),
        0x23 => Some("numbersign"),
        0x24 => Some("dollar"),
        0x25 => Some("percent"),
        0x26 => Some("ampersand"),
        0x27 => Some("apostrophe"),
        0x28 => Some("parenleft"),
        0x29 => Some("parenright"),
        0x2A => Some("asterisk"),
        0x2B => Some("plus"),
        0x2C => Some("comma"),
        0x2D => Some("minus"),
        0x2E => Some("period"),
        0x2F => Some("slash"),
        0x3A => Some("colon"),
        0x3B => Some("semicolon"),
        0x3C => Some("less"),
        0x3D => Some("equal"),
        0x3E => Some("greater"),
        0x3F => Some("question"),
        0x40 => Some("at"),
        0x5B => Some("bracketleft"),
        0x5C => Some("backslash"),
        0x5D => Some("bracketright"),
        0x5E => Some("asciicircum"),
        0x5F => Some("underscore"),
        0x60 => Some("grave"),
        0x7B => Some("braceleft"),
        0x7C => Some("bar"),
        0x7D => Some("braceright"),
        0x7E => Some("asciitilde"),
        0x7F => Some("Delete"),
        _ => None,
    };
    if let Some(name) = named {
        return name.to_owned();
    }
    if ch.is_ascii_alphanumeric() {
        return ch.to_string();
    }
    if (0x80..=0x10_FFFF).contains(&cp) {
        return format!("U{cp:04X}");
    }
    "NoSymbol".to_owned()
}

fn fixed_functional_symbol(renku_key: i32) -> Option<&'static str> {
    Some(match renku_key {
        0x01 => "[ Escape ]",
        0x02 => "[ F1 ]",
        0x03 => "[ F2 ]",
        0x04 => "[ F3 ]",
        0x05 => "[ F4 ]",
        0x06 => "[ F5 ]",
        0x07 => "[ F6 ]",
        0x08 => "[ F7 ]",
        0x09 => "[ F8 ]",
        0x0a => "[ F9 ]",
        0x0b => "[ F10 ]",
        0x0c => "[ F11 ]",
        0x0d => "[ F12 ]",
        0x0e => "[ Print ]",
        0x10 => "[ Pause ]",
        0x1e => "[ BackSpace ]",
        0x1f => "[ Insert ]",
        0x20 => "[ Home ]",
        0x21 => "[ Prior ]",
        0x23 => "[ KP_Divide ]",
        0x24 => "[ KP_Multiply ]",
        0x25 => "[ KP_Subtract ]",
        0x26 => "type=\"TWO_LEVEL\", [ Tab, ISO_Left_Tab ]",
        0x34 => "[ Delete ]",
        0x35 => "[ End ]",
        0x36 => "[ Next ]",
        0x37 => "type=\"KEYPAD\", [ KP_Home, KP_7 ]",
        0x38 => "type=\"KEYPAD\", [ KP_Up, KP_8 ]",
        0x39 => "type=\"KEYPAD\", [ KP_Prior, KP_9 ]",
        0x3a => "[ KP_Add ]",
        0x47 => "[ Return ]",
        0x48 => "type=\"KEYPAD\", [ KP_Left, KP_4 ]",
        0x49 => "type=\"KEYPAD\", [ KP_Begin, KP_5 ]",
        0x4a => "type=\"KEYPAD\", [ KP_Right, KP_6 ]",
        0x57 => "[ Up ]",
        0x58 => "type=\"KEYPAD\", [ KP_End, KP_1 ]",
        0x59 => "type=\"KEYPAD\", [ KP_Down, KP_2 ]",
        0x5a => "type=\"KEYPAD\", [ KP_Next, KP_3 ]",
        0x5b => "[ KP_Enter ]",
        0x5e => "[ space ]",
        0x61 => "[ Left ]",
        0x62 => "[ Down ]",
        0x63 => "[ Right ]",
        0x64 => "type=\"KEYPAD\", [ KP_Insert, KP_0 ]",
        0x65 => "type=\"KEYPAD\", [ KP_Delete, KP_Decimal ]",
        0x6a => "[ KP_Equal ]",
        _ => return None,
    })
}

fn lookup_dead_key_sym(
    km: &RenkuKeyMapView<'_>,
    offset: i32,
    table_mask: u32,
    utf8: &str,
    dead_triggers: &[Option<&str>; 5],
) -> Option<&'static str> {
    const DEAD_SYMS: [&str; 5] = [
        "dead_acute",
        "dead_grave",
        "dead_circumflex",
        "dead_diaeresis",
        "dead_tilde",
    ];
    let dead_offsets = [
        km.acute_dead_trigger,
        km.grave_dead_trigger,
        km.circumflex_dead_trigger,
        km.dieresis_dead_trigger,
        km.tilde_dead_trigger,
    ];
    let dead_tables = [
        km.acute_tables,
        km.grave_tables,
        km.circumflex_tables,
        km.dieresis_tables,
        km.tilde_tables,
    ];
    for i in 0..5 {
        if (dead_tables[i] & table_mask) == 0 || dead_offsets[i] <= 0 {
            continue;
        }
        if offset == dead_offsets[i] || dead_triggers[i].is_some_and(|t| t == utf8) {
            return Some(DEAD_SYMS[i]);
        }
    }
    None
}

fn lookup_layer_sym(
    km: &RenkuKeyMapView<'_>,
    table: Option<&[i32; 128]>,
    fallback_table: Option<&[i32; 128]>,
    key: usize,
    table_mask: u32,
    fallback_mask: u32,
    dead_triggers: &[Option<&str>; 5],
) -> String {
    let mut off = table.map_or(0, |t| t[key]);
    let mut eff_mask = table_mask;
    let utf8 = if let Some(s) = read_renku_char_entry(km.chars, off) {
        s
    } else if let Some(fb) = fallback_table {
        off = fb[key];
        eff_mask = fallback_mask;
        match read_renku_char_entry(km.chars, off) {
            Some(s) => s,
            None => return "NoSymbol".to_owned(),
        }
    } else {
        return "NoSymbol".to_owned();
    };

    if let Some(dead) = lookup_dead_key_sym(km, off, eff_mask, utf8, dead_triggers) {
        return dead.to_owned();
    }
    match utf8.chars().next() {
        Some(ch) if (ch as u32) != 0 => codepoint_to_xkb_keysym(ch),
        _ => "NoSymbol".to_owned(),
    }
}

/// Evdev keycode and XKB layer modifiers required to synthesize a UTF-8 character
/// when an input source (such as `HaikuRemoteDesktop`) omits the hardware scancode (`key == 0`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyntheticKeyStroke {
    pub evdev: u32,
    pub layer_depressed: u32,
    pub layer_locked: u32,
}

/// Synthesized XKB keymap string paired with its reverse UTF-8 -> `(evdev, layer_mods)` table.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CompiledRenkuKeyMap {
    pub xkb_keymap: String,
    pub reverse_map: HashMap<String, SyntheticKeyStroke>,
}

impl CompiledRenkuKeyMap {
    #[must_use]
    pub fn resolve_utf8(&self, utf8: &str) -> Option<SyntheticKeyStroke> {
        lookup_synthetic_control_key(utf8).or_else(|| self.reverse_map.get(utf8).copied())
    }
}

/// Fixed non-printable/control UTF-8 bytes emitted by RenkuOS `B_KEY_DOWN` messages.
#[must_use]
pub fn lookup_synthetic_control_key(utf8: &str) -> Option<SyntheticKeyStroke> {
    let evdev = match utf8 {
        "\x1b" => 1,         // KEY_ESC
        "\x08" => 14,        // KEY_BACKSPACE
        "\t" => 15,          // KEY_TAB
        "\r" | "\n" => 28,   // KEY_ENTER
        " " => 57,           // KEY_SPACE
        "\x7f" => 111,       // KEY_DELETE
        "\x1c" => 105,       // B_LEFT_ARROW -> KEY_LEFT
        "\x1d" => 106,       // B_RIGHT_ARROW -> KEY_RIGHT
        "\x1e" => 103,       // B_UP_ARROW -> KEY_UP
        "\x1f" => 108,       // B_DOWN_ARROW -> KEY_DOWN
        _ => return None,
    };
    Some(SyntheticKeyStroke {
        evdev,
        layer_depressed: 0,
        layer_locked: 0,
    })
}

/// Synthesize a complete, self-contained XKB keymap (compatible with `libxkbcommon`)
/// directly from RenkuOS's active `key_map` structure and character buffer.
#[must_use]
pub fn build_xkb_keymap_from_renku(km: &RenkuKeyMapView<'_>) -> String {
    compile_renku_keymap(km).xkb_keymap
}

/// Synthesize both the XKB keymap string and its reverse UTF-8 lookup table in one pass.
#[must_use]
pub fn compile_renku_keymap(km: &RenkuKeyMapView<'_>) -> CompiledRenkuKeyMap {
    let dead_triggers = [
        read_renku_char_entry(km.chars, km.acute_dead_trigger),
        read_renku_char_entry(km.chars, km.grave_dead_trigger),
        read_renku_char_entry(km.chars, km.circumflex_dead_trigger),
        read_renku_char_entry(km.chars, km.dieresis_dead_trigger),
        read_renku_char_entry(km.chars, km.tilde_dead_trigger),
    ];
    let mut reverse_best: HashMap<String, (u8, SyntheticKeyStroke)> = HashMap::new();

    let mut out = String::with_capacity(12_288);
    out.push_str("xkb_keymap {\n");

    // 1. xkb_keycodes (xkb_code = evdev + 8)
    out.push_str("xkb_keycodes \"renku\" {\n    minimum = 8;\n    maximum = 255;\n");
    for hk in 0x01i32..=0x6a {
        let evdev = renku_keycode_to_evdev(hk);
        if evdev != 0 {
            let _ = writeln!(out, "    <K{evdev:03}> = {};", evdev + 8);
        }
    }
    out.push_str("};\n");

    // 2. xkb_types: exact 8-level Shift x Lock x Mod5(Option) mapping matching RenkuOS's tables.
    out.push_str(
        "xkb_types \"renku\" {\n\
         \x20   virtual_modifiers NumLock,Alt,LevelThree,Super;\n\
         \x20   type \"ONE_LEVEL\" {\n\
         \x20       modifiers = none;\n\
         \x20       level_name[Level1] = \"Any\";\n\
         \x20   };\n\
         \x20   type \"TWO_LEVEL\" {\n\
         \x20       modifiers = Shift;\n\
         \x20       map[Shift] = Level2;\n\
         \x20       level_name[Level1] = \"Base\";\n\
         \x20       level_name[Level2] = \"Shift\";\n\
         \x20   };\n\
         \x20   type \"KEYPAD\" {\n\
         \x20       modifiers = Shift+Mod2;\n\
         \x20       map[None] = Level1;\n\
         \x20       map[Shift] = Level2;\n\
         \x20       map[Mod2] = Level2;\n\
         \x20       map[Shift+Mod2] = Level1;\n\
         \x20       level_name[Level1] = \"Base\";\n\
         \x20       level_name[Level2] = \"Number\";\n\
         \x20   };\n\
         \x20   type \"EIGHT_LEVEL_RENKU\" {\n\
         \x20       modifiers = Shift+Lock+Mod5;\n\
         \x20       map[None] = Level1;\n\
         \x20       map[Shift] = Level2;\n\
         \x20       map[Mod5] = Level3;\n\
         \x20       map[Shift+Mod5] = Level4;\n\
         \x20       map[Lock] = Level5;\n\
         \x20       map[Shift+Lock] = Level6;\n\
         \x20       map[Lock+Mod5] = Level7;\n\
         \x20       map[Shift+Lock+Mod5] = Level8;\n\
         \x20       level_name[Level1] = \"Base\";\n\
         \x20       level_name[Level2] = \"Shift\";\n\
         \x20       level_name[Level3] = \"Option\";\n\
         \x20       level_name[Level4] = \"Option+Shift\";\n\
         \x20       level_name[Level5] = \"Caps\";\n\
         \x20       level_name[Level6] = \"Caps+Shift\";\n\
         \x20       level_name[Level7] = \"Option+Caps\";\n\
         \x20       level_name[Level8] = \"Option+Caps+Shift\";\n\
         \x20   };\n\
         };\n",
    );

    // 3. xkb_compatibility
    out.push_str(
        "xkb_compatibility \"renku\" {\n\
         \x20   interpret Caps_Lock+AnyOfOrNone(all) { action = LockMods(modifiers=Lock); };\n\
         \x20   interpret Num_Lock+AnyOfOrNone(all) { action = LockMods(modifiers=Mod2); };\n\
         \x20   interpret ISO_Level3_Shift+AnyOfOrNone(all) { action = SetMods(modifiers=Mod5,clearLocks); };\n\
         \x20   interpret Any+AnyOf(all) { action = SetMods(modifiers=modMapMods,clearLocks); };\n\
         };\n",
    );

    // 4. xkb_symbols
    out.push_str("xkb_symbols \"renku\" {\n");
    let mut shift_keys = Vec::new();
    let mut lock_keys = Vec::new();
    let mut ctrl_keys = Vec::new();
    let mut mod1_keys = Vec::new();
    let mut mod2_keys = Vec::new();
    let mut mod4_keys = Vec::new();
    let mut mod5_keys = Vec::new();

    for hk in 0x01i32..=0x6a {
        let evdev = renku_keycode_to_evdev(hk);
        if evdev == 0 {
            continue;
        }
        let kname = format!("<K{evdev:03}>");
        let uhk = hk as u32;

        if uhk == km.left_shift_key {
            let _ = writeln!(out, "    key {kname} {{ [ Shift_L ] }};");
            shift_keys.push(kname);
            continue;
        }
        if uhk == km.right_shift_key {
            let _ = writeln!(out, "    key {kname} {{ [ Shift_R ] }};");
            shift_keys.push(kname);
            continue;
        }
        if uhk == km.caps_key {
            let _ = writeln!(out, "    key {kname} {{ [ Caps_Lock ] }};");
            lock_keys.push(kname);
            continue;
        }
        if uhk == km.left_control_key {
            let _ = writeln!(out, "    key {kname} {{ [ Control_L ] }};");
            ctrl_keys.push(kname);
            continue;
        }
        if uhk == km.right_control_key {
            let _ = writeln!(out, "    key {kname} {{ [ Control_R ] }};");
            ctrl_keys.push(kname);
            continue;
        }
        if uhk == km.left_command_key {
            let _ = writeln!(out, "    key {kname} {{ [ Alt_L ] }};");
            mod1_keys.push(kname);
            continue;
        }
        if uhk == km.right_command_key {
            let _ = writeln!(out, "    key {kname} {{ [ Alt_R ] }};");
            mod1_keys.push(kname);
            continue;
        }
        if uhk == km.left_option_key || uhk == km.right_option_key {
            let _ = writeln!(out, "    key {kname} {{ [ ISO_Level3_Shift ] }};");
            mod5_keys.push(kname);
            continue;
        }
        if uhk == km.num_key {
            let _ = writeln!(out, "    key {kname} {{ [ Num_Lock ] }};");
            mod2_keys.push(kname);
            continue;
        }
        if uhk == km.scroll_key {
            let _ = writeln!(out, "    key {kname} {{ [ Scroll_Lock ] }};");
            continue;
        }
        if uhk == km.menu_key {
            let _ = writeln!(out, "    key {kname} {{ [ Super_L ] }};");
            mod4_keys.push(kname);
            continue;
        }
        if let Some(fixed) = fixed_functional_symbol(hk) {
            let _ = writeln!(out, "    key {kname} {{ {fixed} }};");
            continue;
        }

        let kidx = hk as usize;
        let l1 = lookup_layer_sym(
            km,
            km.normal_map,
            None,
            kidx,
            RENKU_NORMAL_TABLE,
            0,
            &dead_triggers,
        );
        let l2 = lookup_layer_sym(
            km,
            km.shift_map,
            km.normal_map,
            kidx,
            RENKU_SHIFT_TABLE,
            RENKU_NORMAL_TABLE,
            &dead_triggers,
        );
        let l3 = lookup_layer_sym(
            km,
            km.option_map,
            km.normal_map,
            kidx,
            RENKU_OPTION_TABLE,
            RENKU_NORMAL_TABLE,
            &dead_triggers,
        );
        let l4 = lookup_layer_sym(
            km,
            km.option_shift_map,
            km.shift_map,
            kidx,
            RENKU_OPTION_SHIFT_TABLE,
            RENKU_SHIFT_TABLE,
            &dead_triggers,
        );
        let l5 = lookup_layer_sym(
            km,
            km.caps_map,
            km.normal_map,
            kidx,
            RENKU_CAPS_TABLE,
            RENKU_NORMAL_TABLE,
            &dead_triggers,
        );
        let l6 = lookup_layer_sym(
            km,
            km.caps_shift_map,
            km.shift_map,
            kidx,
            RENKU_CAPS_SHIFT_TABLE,
            RENKU_SHIFT_TABLE,
            &dead_triggers,
        );
        let l7 = lookup_layer_sym(
            km,
            km.option_caps_map,
            km.caps_map,
            kidx,
            RENKU_OPTION_CAPS_TABLE,
            RENKU_CAPS_TABLE,
            &dead_triggers,
        );
        let l8 = lookup_layer_sym(
            km,
            km.option_caps_shift_map,
            km.caps_shift_map,
            kidx,
            RENKU_OPTION_CAPS_SHIFT_TABLE,
            RENKU_CAPS_SHIFT_TABLE,
            &dead_triggers,
        );

        if l1 == "NoSymbol" && l2 == "NoSymbol" && l3 == "NoSymbol" && l4 == "NoSymbol" {
            continue;
        }
        let _ = writeln!(
            out,
            "    key {kname} {{ type=\"EIGHT_LEVEL_RENKU\", [ {l1}, {l2}, {l3}, {l4}, {l5}, {l6}, {l7}, {l8} ] }};"
        );

        let reverse_layers = [
            (0u8, km.normal_map, RENKU_NORMAL_TABLE, 0u32, 0u32),
            (1u8, km.shift_map, RENKU_SHIFT_TABLE, XKB_MOD_SHIFT, 0u32),
            (2u8, km.option_map, RENKU_OPTION_TABLE, XKB_MOD_MOD5, 0u32),
            (
                3u8,
                km.option_shift_map,
                RENKU_OPTION_SHIFT_TABLE,
                XKB_MOD_SHIFT | XKB_MOD_MOD5,
                0u32,
            ),
            (4u8, km.caps_map, RENKU_CAPS_TABLE, 0u32, XKB_MOD_LOCK),
            (
                5u8,
                km.caps_shift_map,
                RENKU_CAPS_SHIFT_TABLE,
                XKB_MOD_SHIFT,
                XKB_MOD_LOCK,
            ),
            (
                6u8,
                km.option_caps_map,
                RENKU_OPTION_CAPS_TABLE,
                XKB_MOD_MOD5,
                XKB_MOD_LOCK,
            ),
            (
                7u8,
                km.option_caps_shift_map,
                RENKU_OPTION_CAPS_SHIFT_TABLE,
                XKB_MOD_SHIFT | XKB_MOD_MOD5,
                XKB_MOD_LOCK,
            ),
        ];
        for (prio, table, mask, layer_depressed, layer_locked) in reverse_layers {
            let Some(tbl) = table else {
                continue;
            };
            let off = tbl[kidx];
            let Some(utf8) = read_renku_char_entry(km.chars, off) else {
                continue;
            };
            if utf8.is_empty() || utf8.chars().next().is_none_or(|c| c.is_control()) {
                continue;
            }
            if lookup_dead_key_sym(km, off, mask, utf8, &dead_triggers).is_some() {
                continue;
            }
            let stroke = SyntheticKeyStroke {
                evdev,
                layer_depressed,
                layer_locked,
            };
            match reverse_best.get(utf8) {
                Some(&(existing_prio, _)) if existing_prio <= prio => {}
                _ => {
                    reverse_best.insert(utf8.to_owned(), (prio, stroke));
                }
            }
        }
    }

    for (mod_name, keys) in [
        ("Shift", &shift_keys),
        ("Lock", &lock_keys),
        ("Control", &ctrl_keys),
        ("Mod1", &mod1_keys),
        ("Mod2", &mod2_keys),
        ("Mod4", &mod4_keys),
        ("Mod5", &mod5_keys),
    ] {
        if !keys.is_empty() {
            let _ = writeln!(out, "    modifier_map {mod_name} {{ {} }};", keys.join(", "));
        }
    }

    out.push_str("};\n};\n");
    CompiledRenkuKeyMap {
        xkb_keymap: out,
        reverse_map: reverse_best
            .into_iter()
            .map(|(ch, (_, stroke))| (ch, stroke))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_renku_keycode_and_modifier_translation() {
        assert_eq!(renku_keycode_to_evdev(0x01), 1);
        assert_eq!(renku_keycode_to_evdev(0x3c), 30); // KEY_A
        assert_eq!(renku_keycode_to_evdev(0x47), 28); // KEY_ENTER
        assert_eq!(renku_keycode_to_evdev(0x5e), 57); // KEY_SPACE
        assert_eq!(renku_keycode_to_evdev(0x69), 86); // KEY_102ND (ISO < / >)
        assert_eq!(renku_keycode_to_evdev(0x00), 0);
        assert_eq!(renku_keycode_to_evdev(0xff), 0);

        let xm = renku_mods_to_xkb(
            RENKU_SHIFT_KEY
                | RENKU_CONTROL_KEY
                | RENKU_COMMAND_KEY
                | RENKU_OPTION_KEY
                | RENKU_CAPS_LOCK,
        );
        assert_eq!(
            xm.depressed,
            XKB_MOD_SHIFT | XKB_MOD_CTRL | XKB_MOD_MOD1 | XKB_MOD_MOD5
        );
        assert_eq!(xm.locked, XKB_MOD_LOCK);
    }

    #[test]
    fn test_french_azerty_keymap_synthesis_with_dead_keys_and_mac_mods() {
        let mut chars = vec![0u8]; // offset 0 = empty
        let mut push_ch = |s: &str| -> i32 {
            let off = chars.len() as i32;
            chars.push(s.len() as u8);
            chars.extend_from_slice(s.as_bytes());
            off
        };

        let mut normal = [0i32; 128];
        let mut shift = [0i32; 128];
        let mut option = [0i32; 128];
        let mut option_shift = [0i32; 128];
        let mut caps = [0i32; 128];
        let mut caps_shift = [0i32; 128];

        // French AZERTY: Q->a, A->q, 2->é/2/~, [^]->dead_circumflex/dead_diaeresis, ISO 0x69->< / >
        normal[0x27] = push_ch("a");
        shift[0x27] = push_ch("A");
        caps[0x27] = push_ch("A");
        caps_shift[0x27] = push_ch("a");

        normal[0x3c] = push_ch("q");
        shift[0x3c] = push_ch("Q");

        normal[0x13] = push_ch("é");
        shift[0x13] = push_ch("2");
        option[0x13] = push_ch("~");

        let circ_off = push_ch("^");
        let dier_off = push_ch("¨");
        normal[0x31] = circ_off;
        shift[0x31] = dier_off;

        normal[0x69] = push_ch("<");
        shift[0x69] = push_ch(">");
        option_shift[0x69] = push_ch("€");

        let km = RenkuKeyMapView {
            // Simulate MacBook swapped Command/Option keys
            left_command_key: 0x66,
            left_option_key: 0x5d,
            normal_map: Some(&normal),
            shift_map: Some(&shift),
            option_map: Some(&option),
            option_shift_map: Some(&option_shift),
            caps_map: Some(&caps),
            caps_shift_map: Some(&caps_shift),
            circumflex_dead_trigger: circ_off,
            dieresis_dead_trigger: dier_off,
            circumflex_tables: RENKU_NORMAL_TABLE,
            dieresis_tables: RENKU_SHIFT_TABLE,
            chars: &chars,
            ..Default::default()
        };

        let compiled = compile_renku_keymap(&km);
        let xkb = &compiled.xkb_keymap;
        assert!(xkb.contains("<K016> = 24;")); // physical Q -> xkb 24
        assert!(xkb.contains("key <K016> { type=\"EIGHT_LEVEL_RENKU\", [ a, A, a, A, A, a, A, a ] };"));
        assert!(xkb.contains("key <K030> { type=\"EIGHT_LEVEL_RENKU\", [ q, Q,"));
        assert!(xkb.contains("key <K003> { type=\"EIGHT_LEVEL_RENKU\", [ U00E9, 2, asciitilde,"));
        assert!(xkb.contains("key <K026> { type=\"EIGHT_LEVEL_RENKU\", [ dead_circumflex, dead_diaeresis,"));
        assert!(xkb.contains("key <K086> { type=\"EIGHT_LEVEL_RENKU\", [ less, greater, less, U20AC,"));
        assert!(xkb.contains("key <K125> { [ Alt_L ] };")); // MacBook swapped Command
        assert!(xkb.contains("key <K056> { [ ISO_Level3_Shift ] };")); // MacBook swapped Option

        // Reverse lookup for synthetic (key == 0) remote-desktop input:
        assert_eq!(
            compiled.resolve_utf8("é"),
            Some(SyntheticKeyStroke {
                evdev: 3,
                layer_depressed: 0,
                layer_locked: 0,
            })
        );
        assert_eq!(
            compiled.resolve_utf8("2"),
            Some(SyntheticKeyStroke {
                evdev: 3,
                layer_depressed: XKB_MOD_SHIFT,
                layer_locked: 0,
            })
        );
        assert_eq!(
            compiled.resolve_utf8("~"),
            Some(SyntheticKeyStroke {
                evdev: 3,
                layer_depressed: XKB_MOD_MOD5,
                layer_locked: 0,
            })
        );
        assert_eq!(
            compiled.resolve_utf8("€"),
            Some(SyntheticKeyStroke {
                evdev: 86,
                layer_depressed: XKB_MOD_SHIFT | XKB_MOD_MOD5,
                layer_locked: 0,
            })
        );
        // Dead-key triggers are skipped so synthetic lookup won't leave dead-key state stuck.
        assert_eq!(compiled.resolve_utf8("^"), None);
        // Control characters resolve via fixed table.
        assert_eq!(
            compiled.resolve_utf8("\n"),
            Some(SyntheticKeyStroke {
                evdev: 28,
                layer_depressed: 0,
                layer_locked: 0,
            })
        );
    }
}
