// SPDX-License-Identifier: MIT
// Haiku raw keycode, modifier, and live key_map -> XKB translation for Linux Wayland apps.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace hsl_gui {

// Haiku InterfaceDefs.h modifier bitmasks
constexpr uint32_t kHaikuShiftKey = 0x00000001u;
constexpr uint32_t kHaikuCommandKey = 0x00000002u;
constexpr uint32_t kHaikuControlKey = 0x00000004u;
constexpr uint32_t kHaikuCapsLock = 0x00000008u;
constexpr uint32_t kHaikuScrollLock = 0x00000010u;
constexpr uint32_t kHaikuNumLock = 0x00000020u;
constexpr uint32_t kHaikuOptionKey = 0x00000040u;
constexpr uint32_t kHaikuMenuKey = 0x00000080u;

// Haiku InterfaceDefs.h key_map dead-key table bitmasks
constexpr uint32_t kHaikuControlTable = 0x00000001u;
constexpr uint32_t kHaikuOptionCapsShiftTable = 0x00000002u;
constexpr uint32_t kHaikuOptionCapsTable = 0x00000004u;
constexpr uint32_t kHaikuOptionShiftTable = 0x00000008u;
constexpr uint32_t kHaikuOptionTable = 0x00000010u;
constexpr uint32_t kHaikuCapsShiftTable = 0x00000020u;
constexpr uint32_t kHaikuCapsTable = 0x00000040u;
constexpr uint32_t kHaikuShiftTable = 0x00000080u;
constexpr uint32_t kHaikuNormalTable = 0x00000100u;

// Standard XKB real modifier bit positions (fixed by XKB spec)
constexpr uint32_t kXkbModShift = 1u << 0;
constexpr uint32_t kXkbModLock = 1u << 1;  // CapsLock
constexpr uint32_t kXkbModCtrl = 1u << 2;
constexpr uint32_t kXkbModMod1 = 1u << 3;  // Alt / Haiku Command
constexpr uint32_t kXkbModMod2 = 1u << 4;  // NumLock
constexpr uint32_t kXkbModMod4 = 1u << 6;  // Super / Menu
constexpr uint32_t kXkbModMod5 = 1u << 7;  // ISO_Level3_Shift / Haiku Option (AltGr)

struct XkbMods {
    uint32_t depressed = 0;
    uint32_t latched = 0;
    uint32_t locked = 0;
};

inline XkbMods HaikuModsToXkb(uint32_t haiku_mods) {
    XkbMods out;
    if (haiku_mods & kHaikuShiftKey) out.depressed |= kXkbModShift;
    if (haiku_mods & kHaikuControlKey) out.depressed |= kXkbModCtrl;
    if (haiku_mods & kHaikuCommandKey) out.depressed |= kXkbModMod1;
    if (haiku_mods & kHaikuOptionKey) out.depressed |= kXkbModMod5;
    if (haiku_mods & kHaikuMenuKey) out.depressed |= kXkbModMod4;
    if (haiku_mods & kHaikuCapsLock) out.locked |= kXkbModLock;
    if (haiku_mods & kHaikuNumLock) out.locked |= kXkbModMod2;
    return out;
}

// Map Haiku raw keycode (0x01..0x6a, per Haiku keymap numbering) to Linux evdev keycode.
// Returns 0 if unmapped.
inline uint32_t HaikuKeycodeToEvdev(int32_t haiku_key) {
    switch (haiku_key) {
        case 0x01: return 1;    // KEY_ESC
        case 0x02: return 59;   // KEY_F1
        case 0x03: return 60;   // KEY_F2
        case 0x04: return 61;   // KEY_F3
        case 0x05: return 62;   // KEY_F4
        case 0x06: return 63;   // KEY_F5
        case 0x07: return 64;   // KEY_F6
        case 0x08: return 65;   // KEY_F7
        case 0x09: return 66;   // KEY_F8
        case 0x0a: return 67;   // KEY_F9
        case 0x0b: return 68;   // KEY_F10
        case 0x0c: return 87;   // KEY_F11
        case 0x0d: return 88;   // KEY_F12
        case 0x0e: return 99;   // KEY_SYSRQ (PrintScreen)
        case 0x0f: return 70;   // KEY_SCROLLLOCK
        case 0x10: return 119;  // KEY_PAUSE

        case 0x11: return 41;   // KEY_GRAVE (`)
        case 0x12: return 2;    // KEY_1
        case 0x13: return 3;    // KEY_2
        case 0x14: return 4;    // KEY_3
        case 0x15: return 5;    // KEY_4
        case 0x16: return 6;    // KEY_5
        case 0x17: return 7;    // KEY_6
        case 0x18: return 8;    // KEY_7
        case 0x19: return 9;    // KEY_8
        case 0x1a: return 10;   // KEY_9
        case 0x1b: return 11;   // KEY_0
        case 0x1c: return 12;   // KEY_MINUS
        case 0x1d: return 13;   // KEY_EQUAL
        case 0x1e: return 14;   // KEY_BACKSPACE
        case 0x1f: return 110;  // KEY_INSERT
        case 0x20: return 102;  // KEY_HOME
        case 0x21: return 104;  // KEY_PAGEUP
        case 0x22: return 69;   // KEY_NUMLOCK
        case 0x23: return 98;   // KEY_KPSLASH
        case 0x24: return 55;   // KEY_KPASTERISK
        case 0x25: return 74;   // KEY_KPMINUS

        case 0x26: return 15;   // KEY_TAB
        case 0x27: return 16;   // KEY_Q
        case 0x28: return 17;   // KEY_W
        case 0x29: return 18;   // KEY_E
        case 0x2a: return 19;   // KEY_R
        case 0x2b: return 20;   // KEY_T
        case 0x2c: return 21;   // KEY_Y
        case 0x2d: return 22;   // KEY_U
        case 0x2e: return 23;   // KEY_I
        case 0x2f: return 24;   // KEY_O
        case 0x30: return 25;   // KEY_P
        case 0x31: return 26;   // KEY_LEFTBRACE
        case 0x32: return 27;   // KEY_RIGHTBRACE
        case 0x33: return 43;   // KEY_BACKSLASH
        case 0x34: return 111;  // KEY_DELETE
        case 0x35: return 107;  // KEY_END
        case 0x36: return 109;  // KEY_PAGEDOWN
        case 0x37: return 71;   // KEY_KP7
        case 0x38: return 72;   // KEY_KP8
        case 0x39: return 73;   // KEY_KP9
        case 0x3a: return 78;   // KEY_KPPLUS

        case 0x3b: return 58;   // KEY_CAPSLOCK
        case 0x3c: return 30;   // KEY_A
        case 0x3d: return 31;   // KEY_S
        case 0x3e: return 32;   // KEY_D
        case 0x3f: return 33;   // KEY_F
        case 0x40: return 34;   // KEY_G
        case 0x41: return 35;   // KEY_H
        case 0x42: return 36;   // KEY_J
        case 0x43: return 37;   // KEY_K
        case 0x44: return 38;   // KEY_L
        case 0x45: return 39;   // KEY_SEMICOLON
        case 0x46: return 40;   // KEY_APOSTROPHE
        case 0x47: return 28;   // KEY_ENTER
        case 0x48: return 75;   // KEY_KP4
        case 0x49: return 76;   // KEY_KP5
        case 0x4a: return 77;   // KEY_KP6

        case 0x4b: return 42;   // KEY_LEFTSHIFT
        case 0x4c: return 44;   // KEY_Z
        case 0x4d: return 45;   // KEY_X
        case 0x4e: return 46;   // KEY_C
        case 0x4f: return 47;   // KEY_V
        case 0x50: return 48;   // KEY_B
        case 0x51: return 49;   // KEY_N
        case 0x52: return 50;   // KEY_M
        case 0x53: return 51;   // KEY_COMMA
        case 0x54: return 52;   // KEY_DOT
        case 0x55: return 53;   // KEY_SLASH
        case 0x56: return 54;   // KEY_RIGHTSHIFT
        case 0x57: return 103;  // KEY_UP
        case 0x58: return 79;   // KEY_KP1
        case 0x59: return 80;   // KEY_KP2
        case 0x5a: return 81;   // KEY_KP3
        case 0x5b: return 96;   // KEY_KPENTER

        case 0x5c: return 29;   // KEY_LEFTCTRL
        case 0x5d: return 56;   // KEY_LEFTALT (default PC Command / Mac Option)
        case 0x5e: return 57;   // KEY_SPACE
        case 0x5f: return 100;  // KEY_RIGHTALT (default PC Command / Mac Option)
        case 0x60: return 97;   // KEY_RIGHTCTRL
        case 0x61: return 105;  // KEY_LEFT
        case 0x62: return 108;  // KEY_DOWN
        case 0x63: return 106;  // KEY_RIGHT
        case 0x64: return 82;   // KEY_KP0
        case 0x65: return 83;   // KEY_KPDOT
        case 0x66: return 125;  // KEY_LEFTMETA (default PC Option / Mac Command)
        case 0x67: return 126;  // KEY_RIGHTMETA (default PC Option / Mac Command)
        case 0x68: return 127;  // KEY_COMPOSE (Menu)
        case 0x69: return 86;   // KEY_102ND (ISO < / > key next to Left Shift)
        case 0x6a: return 117;  // KEY_KPEQUAL
        default: return 0;
    }
}

// Portable view of Haiku's `struct key_map` + `char* key_buffer` (from get_key_map()).
struct HaikuKeyMapView {
    uint32_t caps_key = 0x3b;
    uint32_t scroll_key = 0x0f;
    uint32_t num_key = 0x22;
    uint32_t left_shift_key = 0x4b;
    uint32_t right_shift_key = 0x56;
    uint32_t left_command_key = 0x5d;
    uint32_t right_command_key = 0x5f;
    uint32_t left_control_key = 0x5c;
    uint32_t right_control_key = 0x60;
    uint32_t left_option_key = 0x66;
    uint32_t right_option_key = 0x67;
    uint32_t menu_key = 0x68;

    const int32_t* normal_map = nullptr;
    const int32_t* shift_map = nullptr;
    const int32_t* option_map = nullptr;
    const int32_t* option_shift_map = nullptr;
    const int32_t* caps_map = nullptr;
    const int32_t* caps_shift_map = nullptr;
    const int32_t* option_caps_map = nullptr;
    const int32_t* option_caps_shift_map = nullptr;

    int32_t acute_dead_trigger = 0;
    int32_t grave_dead_trigger = 0;
    int32_t circumflex_dead_trigger = 0;
    int32_t dieresis_dead_trigger = 0;
    int32_t tilde_dead_trigger = 0;

    uint32_t acute_tables = 0;
    uint32_t grave_tables = 0;
    uint32_t circumflex_tables = 0;
    uint32_t dieresis_tables = 0;
    uint32_t tilde_tables = 0;

    const char* chars = nullptr;
    size_t chars_size = 0;
};

namespace detail {

inline bool ReadHaikuCharEntry(const char* chars, size_t chars_size, int32_t offset,
                               std::string& out_utf8) {
    out_utf8.clear();
    if (chars == nullptr || offset <= 0) return false;
    size_t off = static_cast<size_t>(offset);
    if (off >= chars_size) return false;
    uint8_t len = static_cast<uint8_t>(chars[off]);
    if (len == 0 || len > 4) return false;
    if (off + 1u + len > chars_size) return false;
    out_utf8.assign(chars + off + 1u, len);
    return true;
}

inline uint32_t DecodeFirstUtf8Codepoint(const std::string& utf8) {
    if (utf8.empty()) return 0;
    uint8_t b0 = static_cast<uint8_t>(utf8[0]);
    if (b0 < 0x80u) {
        return b0;
    }
    if ((b0 & 0xE0u) == 0xC0u && utf8.size() >= 2) {
        uint8_t b1 = static_cast<uint8_t>(utf8[1]);
        if ((b1 & 0xC0u) != 0x80u) return 0;
        uint32_t cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
        return cp >= 0x80u ? cp : 0;
    }
    if ((b0 & 0xF0u) == 0xE0u && utf8.size() >= 3) {
        uint8_t b1 = static_cast<uint8_t>(utf8[1]);
        uint8_t b2 = static_cast<uint8_t>(utf8[2]);
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return 0;
        uint32_t cp = ((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
        return (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) ? cp : 0;
    }
    if ((b0 & 0xF8u) == 0xF0u && utf8.size() >= 4) {
        uint8_t b1 = static_cast<uint8_t>(utf8[1]);
        uint8_t b2 = static_cast<uint8_t>(utf8[2]);
        uint8_t b3 = static_cast<uint8_t>(utf8[3]);
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return 0;
        uint32_t cp = ((b0 & 0x07u) << 18) | ((b1 & 0x3Fu) << 12) | ((b2 & 0x3Fu) << 6) | (b3 & 0x3Fu);
        return (cp >= 0x10000u && cp <= 0x10FFFFu) ? cp : 0;
    }
    return 0;
}

inline std::string CodepointToXkbKeysym(uint32_t cp) {
    switch (cp) {
        case 0x08: return "BackSpace";
        case 0x09: return "Tab";
        case 0x0A:
        case 0x0D: return "Return";
        case 0x1B: return "Escape";
        case 0x20: return "space";
        case 0x21: return "exclam";
        case 0x22: return "quotedbl";
        case 0x23: return "numbersign";
        case 0x24: return "dollar";
        case 0x25: return "percent";
        case 0x26: return "ampersand";
        case 0x27: return "apostrophe";
        case 0x28: return "parenleft";
        case 0x29: return "parenright";
        case 0x2A: return "asterisk";
        case 0x2B: return "plus";
        case 0x2C: return "comma";
        case 0x2D: return "minus";
        case 0x2E: return "period";
        case 0x2F: return "slash";
        case 0x3A: return "colon";
        case 0x3B: return "semicolon";
        case 0x3C: return "less";
        case 0x3D: return "equal";
        case 0x3E: return "greater";
        case 0x3F: return "question";
        case 0x40: return "at";
        case 0x5B: return "bracketleft";
        case 0x5C: return "backslash";
        case 0x5D: return "bracketright";
        case 0x5E: return "asciicircum";
        case 0x5F: return "underscore";
        case 0x60: return "grave";
        case 0x7B: return "braceleft";
        case 0x7C: return "bar";
        case 0x7D: return "braceright";
        case 0x7E: return "asciitilde";
        case 0x7F: return "Delete";
        default: break;
    }
    if ((cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z')) {
        return std::string(1, static_cast<char>(cp));
    }
    if (cp >= 0x80u && cp <= 0x10FFFFu) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "U%04X", cp);
        return std::string(buf);
    }
    return "NoSymbol";
}

inline std::string XkbKeyName(uint32_t evdev) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "<K%03u>", evdev);
    return std::string(buf);
}

inline const char* FixedFunctionalSymbol(int32_t haiku_key) {
    switch (haiku_key) {
        case 0x01: return "[ Escape ]";
        case 0x02: return "[ F1 ]";
        case 0x03: return "[ F2 ]";
        case 0x04: return "[ F3 ]";
        case 0x05: return "[ F4 ]";
        case 0x06: return "[ F5 ]";
        case 0x07: return "[ F6 ]";
        case 0x08: return "[ F7 ]";
        case 0x09: return "[ F8 ]";
        case 0x0a: return "[ F9 ]";
        case 0x0b: return "[ F10 ]";
        case 0x0c: return "[ F11 ]";
        case 0x0d: return "[ F12 ]";
        case 0x0e: return "[ Print ]";
        case 0x10: return "[ Pause ]";
        case 0x1e: return "[ BackSpace ]";
        case 0x1f: return "[ Insert ]";
        case 0x20: return "[ Home ]";
        case 0x21: return "[ Prior ]";
        case 0x23: return "[ KP_Divide ]";
        case 0x24: return "[ KP_Multiply ]";
        case 0x25: return "[ KP_Subtract ]";
        case 0x26: return "type=\"TWO_LEVEL\", [ Tab, ISO_Left_Tab ]";
        case 0x34: return "[ Delete ]";
        case 0x35: return "[ End ]";
        case 0x36: return "[ Next ]";
        case 0x37: return "type=\"KEYPAD\", [ KP_Home, KP_7 ]";
        case 0x38: return "type=\"KEYPAD\", [ KP_Up, KP_8 ]";
        case 0x39: return "type=\"KEYPAD\", [ KP_Prior, KP_9 ]";
        case 0x3a: return "[ KP_Add ]";
        case 0x47: return "[ Return ]";
        case 0x48: return "type=\"KEYPAD\", [ KP_Left, KP_4 ]";
        case 0x49: return "type=\"KEYPAD\", [ KP_Begin, KP_5 ]";
        case 0x4a: return "type=\"KEYPAD\", [ KP_Right, KP_6 ]";
        case 0x57: return "[ Up ]";
        case 0x58: return "type=\"KEYPAD\", [ KP_End, KP_1 ]";
        case 0x59: return "type=\"KEYPAD\", [ KP_Down, KP_2 ]";
        case 0x5a: return "type=\"KEYPAD\", [ KP_Next, KP_3 ]";
        case 0x5b: return "[ KP_Enter ]";
        case 0x5e: return "[ space ]";
        case 0x61: return "[ Left ]";
        case 0x62: return "[ Down ]";
        case 0x63: return "[ Right ]";
        case 0x64: return "type=\"KEYPAD\", [ KP_Insert, KP_0 ]";
        case 0x65: return "type=\"KEYPAD\", [ KP_Delete, KP_Decimal ]";
        case 0x6a: return "[ KP_Equal ]";
        default: return nullptr;
    }
}

inline const char* LookupDeadKeySym(const HaikuKeyMapView& km, int32_t offset,
                                    uint32_t table_mask, const std::string& utf8,
                                    const std::array<std::string, 5>& dead_triggers) {
    static constexpr const char* kDeadSyms[5] = {
        "dead_acute",
        "dead_grave",
        "dead_circumflex",
        "dead_diaeresis",
        "dead_tilde",
    };
    const int32_t dead_offsets[5] = {
        km.acute_dead_trigger,
        km.grave_dead_trigger,
        km.circumflex_dead_trigger,
        km.dieresis_dead_trigger,
        km.tilde_dead_trigger,
    };
    const uint32_t dead_tables[5] = {
        km.acute_tables,
        km.grave_tables,
        km.circumflex_tables,
        km.dieresis_tables,
        km.tilde_tables,
    };
    for (int i = 0; i < 5; ++i) {
        if ((dead_tables[i] & table_mask) == 0) continue;
        if (dead_offsets[i] <= 0) continue;
        if (offset == dead_offsets[i]
            || (!dead_triggers[i].empty() && utf8 == dead_triggers[i])) {
            return kDeadSyms[i];
        }
    }
    return nullptr;
}

inline std::string LookupLayerSym(const HaikuKeyMapView& km, const int32_t* table,
                                  const int32_t* fallback_table, int32_t key,
                                  uint32_t table_mask, uint32_t fallback_mask,
                                  const std::array<std::string, 5>& dead_triggers) {
    int32_t off = (table != nullptr) ? table[key] : 0;
    uint32_t eff_mask = table_mask;
    std::string utf8;
    if (!ReadHaikuCharEntry(km.chars, km.chars_size, off, utf8)) {
        if (fallback_table != nullptr) {
            off = fallback_table[key];
            eff_mask = fallback_mask;
            if (!ReadHaikuCharEntry(km.chars, km.chars_size, off, utf8)) {
                return "NoSymbol";
            }
        } else {
            return "NoSymbol";
        }
    }
    if (const char* dead = LookupDeadKeySym(km, off, eff_mask, utf8, dead_triggers)) {
        return std::string(dead);
    }
    uint32_t cp = DecodeFirstUtf8Codepoint(utf8);
    if (cp == 0) return "NoSymbol";
    return CodepointToXkbKeysym(cp);
}

}  // namespace detail

// Synthesize a complete, self-contained XKB keymap (compatible with libxkbcommon)
// directly from Haiku/RenkuOS's active `key_map` structure and character buffer.
inline std::string BuildXkbKeymapFromHaiku(const HaikuKeyMapView& km) {
    std::array<std::string, 5> dead_triggers;
    detail::ReadHaikuCharEntry(km.chars, km.chars_size, km.acute_dead_trigger, dead_triggers[0]);
    detail::ReadHaikuCharEntry(km.chars, km.chars_size, km.grave_dead_trigger, dead_triggers[1]);
    detail::ReadHaikuCharEntry(km.chars, km.chars_size, km.circumflex_dead_trigger, dead_triggers[2]);
    detail::ReadHaikuCharEntry(km.chars, km.chars_size, km.dieresis_dead_trigger, dead_triggers[3]);
    detail::ReadHaikuCharEntry(km.chars, km.chars_size, km.tilde_dead_trigger, dead_triggers[4]);

    std::string out;
    out.reserve(12288);
    out += "xkb_keymap {\n";

    // 1. xkb_keycodes: declare every mapped Haiku physical keycode (xkb_code = evdev + 8).
    out += "xkb_keycodes \"renku\" {\n";
    out += "    minimum = 8;\n";
    out += "    maximum = 255;\n";
    for (int32_t hk = 0x01; hk <= 0x6a; ++hk) {
        uint32_t evdev = HaikuKeycodeToEvdev(hk);
        if (evdev == 0) continue;
        char line[48];
        std::snprintf(line, sizeof(line), "    <K%03u> = %u;\n", evdev, evdev + 8u);
        out += line;
    }
    out += "};\n";

    // 2. xkb_types: exact 8-level Shift x Lock x Mod5(Option) mapping matching Haiku's tables.
    out += "xkb_types \"renku\" {\n";
    out += "    virtual_modifiers NumLock,Alt,LevelThree,Super;\n";
    out += "    type \"ONE_LEVEL\" {\n";
    out += "        modifiers = none;\n";
    out += "        level_name[Level1] = \"Any\";\n";
    out += "    };\n";
    out += "    type \"TWO_LEVEL\" {\n";
    out += "        modifiers = Shift;\n";
    out += "        map[Shift] = Level2;\n";
    out += "        level_name[Level1] = \"Base\";\n";
    out += "        level_name[Level2] = \"Shift\";\n";
    out += "    };\n";
    out += "    type \"KEYPAD\" {\n";
    out += "        modifiers = Shift+Mod2;\n";
    out += "        map[None] = Level1;\n";
    out += "        map[Shift] = Level2;\n";
    out += "        map[Mod2] = Level2;\n";
    out += "        map[Shift+Mod2] = Level1;\n";
    out += "        level_name[Level1] = \"Base\";\n";
    out += "        level_name[Level2] = \"Number\";\n";
    out += "    };\n";
    out += "    type \"EIGHT_LEVEL_HAIKU\" {\n";
    out += "        modifiers = Shift+Lock+Mod5;\n";
    out += "        map[None] = Level1;\n";
    out += "        map[Shift] = Level2;\n";
    out += "        map[Mod5] = Level3;\n";
    out += "        map[Shift+Mod5] = Level4;\n";
    out += "        map[Lock] = Level5;\n";
    out += "        map[Shift+Lock] = Level6;\n";
    out += "        map[Lock+Mod5] = Level7;\n";
    out += "        map[Shift+Lock+Mod5] = Level8;\n";
    out += "        level_name[Level1] = \"Base\";\n";
    out += "        level_name[Level2] = \"Shift\";\n";
    out += "        level_name[Level3] = \"Option\";\n";
    out += "        level_name[Level4] = \"Option+Shift\";\n";
    out += "        level_name[Level5] = \"Caps\";\n";
    out += "        level_name[Level6] = \"Caps+Shift\";\n";
    out += "        level_name[Level7] = \"Option+Caps\";\n";
    out += "        level_name[Level8] = \"Option+Caps+Shift\";\n";
    out += "    };\n";
    out += "};\n";

    // 3. xkb_compatibility
    out += "xkb_compatibility \"renku\" {\n";
    out += "    interpret Caps_Lock+AnyOfOrNone(all) { action = LockMods(modifiers=Lock); };\n";
    out += "    interpret Num_Lock+AnyOfOrNone(all) { action = LockMods(modifiers=Mod2); };\n";
    out += "    interpret ISO_Level3_Shift+AnyOfOrNone(all) { action = SetMods(modifiers=Mod5,clearLocks); };\n";
    out += "    interpret Any+AnyOf(all) { action = SetMods(modifiers=modMapMods,clearLocks); };\n";
    out += "};\n";

    // 4. xkb_symbols: modifiers from Haiku's active modifier assignments + all mapped keys.
    out += "xkb_symbols \"renku\" {\n";
    std::string shift_keys, lock_keys, ctrl_keys, mod1_keys, mod2_keys, mod4_keys, mod5_keys;
    auto append_mod = [](std::string& list, const std::string& name) {
        if (!list.empty()) list += ", ";
        list += name;
    };

    for (int32_t hk = 0x01; hk <= 0x6a; ++hk) {
        uint32_t evdev = HaikuKeycodeToEvdev(hk);
        if (evdev == 0) continue;
        std::string kname = detail::XkbKeyName(evdev);
        uint32_t uhk = static_cast<uint32_t>(hk);

        if (uhk == km.left_shift_key) {
            out += "    key " + kname + " { [ Shift_L ] };\n";
            append_mod(shift_keys, kname);
            continue;
        }
        if (uhk == km.right_shift_key) {
            out += "    key " + kname + " { [ Shift_R ] };\n";
            append_mod(shift_keys, kname);
            continue;
        }
        if (uhk == km.caps_key) {
            out += "    key " + kname + " { [ Caps_Lock ] };\n";
            append_mod(lock_keys, kname);
            continue;
        }
        if (uhk == km.left_control_key) {
            out += "    key " + kname + " { [ Control_L ] };\n";
            append_mod(ctrl_keys, kname);
            continue;
        }
        if (uhk == km.right_control_key) {
            out += "    key " + kname + " { [ Control_R ] };\n";
            append_mod(ctrl_keys, kname);
            continue;
        }
        if (uhk == km.left_command_key) {
            out += "    key " + kname + " { [ Alt_L ] };\n";
            append_mod(mod1_keys, kname);
            continue;
        }
        if (uhk == km.right_command_key) {
            out += "    key " + kname + " { [ Alt_R ] };\n";
            append_mod(mod1_keys, kname);
            continue;
        }
        if (uhk == km.left_option_key || uhk == km.right_option_key) {
            out += "    key " + kname + " { [ ISO_Level3_Shift ] };\n";
            append_mod(mod5_keys, kname);
            continue;
        }
        if (uhk == km.num_key) {
            out += "    key " + kname + " { [ Num_Lock ] };\n";
            append_mod(mod2_keys, kname);
            continue;
        }
        if (uhk == km.scroll_key) {
            out += "    key " + kname + " { [ Scroll_Lock ] };\n";
            continue;
        }
        if (uhk == km.menu_key) {
            out += "    key " + kname + " { [ Super_L ] };\n";
            append_mod(mod4_keys, kname);
            continue;
        }

        if (const char* fixed = detail::FixedFunctionalSymbol(hk)) {
            out += "    key " + kname + " { " + fixed + " };\n";
            continue;
        }

        // Printable / dead key: synthesize all 8 Haiku modifier levels verbatim.
        std::string l1 = detail::LookupLayerSym(
            km, km.normal_map, nullptr, hk, kHaikuNormalTable, 0, dead_triggers);
        std::string l2 = detail::LookupLayerSym(
            km, km.shift_map, km.normal_map, hk, kHaikuShiftTable, kHaikuNormalTable, dead_triggers);
        std::string l3 = detail::LookupLayerSym(
            km, km.option_map, km.normal_map, hk, kHaikuOptionTable, kHaikuNormalTable, dead_triggers);
        std::string l4 = detail::LookupLayerSym(
            km, km.option_shift_map, km.shift_map, hk, kHaikuOptionShiftTable, kHaikuShiftTable, dead_triggers);
        std::string l5 = detail::LookupLayerSym(
            km, km.caps_map, km.normal_map, hk, kHaikuCapsTable, kHaikuNormalTable, dead_triggers);
        std::string l6 = detail::LookupLayerSym(
            km, km.caps_shift_map, km.shift_map, hk, kHaikuCapsShiftTable, kHaikuShiftTable, dead_triggers);
        std::string l7 = detail::LookupLayerSym(
            km, km.option_caps_map, km.caps_map, hk, kHaikuOptionCapsTable, kHaikuCapsTable, dead_triggers);
        std::string l8 = detail::LookupLayerSym(
            km, km.option_caps_shift_map, km.caps_shift_map, hk,
            kHaikuOptionCapsShiftTable, kHaikuCapsShiftTable, dead_triggers);

        if (l1 == "NoSymbol" && l2 == "NoSymbol" && l3 == "NoSymbol" && l4 == "NoSymbol") {
            continue;
        }
        out += "    key " + kname + " { type=\"EIGHT_LEVEL_HAIKU\", [ "
            + l1 + ", " + l2 + ", " + l3 + ", " + l4 + ", "
            + l5 + ", " + l6 + ", " + l7 + ", " + l8 + " ] };\n";
    }

    if (!shift_keys.empty()) out += "    modifier_map Shift { " + shift_keys + " };\n";
    if (!lock_keys.empty()) out += "    modifier_map Lock { " + lock_keys + " };\n";
    if (!ctrl_keys.empty()) out += "    modifier_map Control { " + ctrl_keys + " };\n";
    if (!mod1_keys.empty()) out += "    modifier_map Mod1 { " + mod1_keys + " };\n";
    if (!mod2_keys.empty()) out += "    modifier_map Mod2 { " + mod2_keys + " };\n";
    if (!mod4_keys.empty()) out += "    modifier_map Mod4 { " + mod4_keys + " };\n";
    if (!mod5_keys.empty()) out += "    modifier_map Mod5 { " + mod5_keys + " };\n";

    out += "};\n";
    out += "};\n";
    return out;
}

}  // namespace hsl_gui
