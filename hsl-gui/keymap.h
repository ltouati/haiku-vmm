// SPDX-License-Identifier: MIT
// Haiku raw keycode & modifier translation to Linux evdev keycodes and XKB masks.
#pragma once

#include <cstdint>

namespace hsl_gui {

// Haiku InterfaceDefs.h modifier bitmasks
constexpr uint32_t kHaikuShiftKey = 0x00000001u;
constexpr uint32_t kHaikuCommandKey = 0x00000002u;
constexpr uint32_t kHaikuControlKey = 0x00000004u;
constexpr uint32_t kHaikuCapsLock = 0x00000008u;
constexpr uint32_t kHaikuOptionKey = 0x00000040u;

// Standard XKB modifier masks (matching MINIMAL_XKB_KEYMAP in hsl-agent/src/wayland.rs)
constexpr uint32_t kXkbModShift = 1u << 0;
constexpr uint32_t kXkbModLock = 1u << 1;
constexpr uint32_t kXkbModCtrl = 1u << 2;
constexpr uint32_t kXkbModMod1 = 1u << 3;  // Alt
constexpr uint32_t kXkbModMod4 = 1u << 6;  // Super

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
    if (haiku_mods & kHaikuOptionKey) out.depressed |= kXkbModMod4;
    if (haiku_mods & kHaikuCapsLock) out.locked |= kXkbModLock;
    return out;
}

// Map Haiku raw keycode (0x01..0x69, per Haiku US-International.keymap) to Linux evdev keycode.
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

        case 0x5c: return 29;   // KEY_LEFTCTRL
        case 0x5d: return 56;   // KEY_LEFTALT (Haiku Command)
        case 0x5e: return 57;   // KEY_SPACE
        case 0x5f: return 100;  // KEY_RIGHTALT
        case 0x60: return 97;   // KEY_RIGHTCTRL
        case 0x61: return 105;  // KEY_LEFT
        case 0x62: return 108;  // KEY_DOWN
        case 0x63: return 106;  // KEY_RIGHT
        case 0x66: return 125;  // KEY_LEFTMETA
        case 0x67: return 126;  // KEY_RIGHTMETA
        default: return 0;
    }
}

}  // namespace hsl_gui
