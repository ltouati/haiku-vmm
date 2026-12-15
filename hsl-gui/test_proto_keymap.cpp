// SPDX-License-Identifier: MIT
// Host unit tests for hsl-gui binary protocol & Haiku->evdev keymap.
#include "gui_proto.h"
#include "keymap.h"

#include <cassert>
#include <cstdio>
#include <sys/socket.h>

int main() {
    using namespace hsl_gui;

    // 1. Keymap and modifier conversion
    assert(HaikuKeycodeToEvdev(0x01) == 1);    // ESC
    assert(HaikuKeycodeToEvdev(0x3c) == 30);   // A
    assert(HaikuKeycodeToEvdev(0x47) == 28);   // ENTER
    assert(HaikuKeycodeToEvdev(0x5e) == 57);   // SPACE
    assert(HaikuKeycodeToEvdev(0x57) == 103);  // UP
    assert(HaikuKeycodeToEvdev(0x61) == 105);  // LEFT
    assert(HaikuKeycodeToEvdev(0x62) == 108);  // DOWN
    assert(HaikuKeycodeToEvdev(0x63) == 106);  // RIGHT
    assert(HaikuKeycodeToEvdev(0x999) == 0);

    XkbMods mods = HaikuModsToXkb(kHaikuShiftKey | kHaikuControlKey | kHaikuCapsLock);
    assert(mods.depressed == (kXkbModShift | kXkbModCtrl));
    assert(mods.locked == kXkbModLock);
    assert(mods.latched == 0);

    // 2. Guest WindowFrame decode + strict bounds validation
    std::vector<uint8_t> good;
    good.push_back(kTagWindowFrame);
    PushU32(good, 42);   // window_id
    PushU32(good, 4);    // buf_width
    PushU32(good, 4);    // buf_height
    PushU32(good, 1);    // damage_x
    PushU32(good, 1);    // damage_y
    PushU32(good, 2);    // damage_w
    PushU32(good, 2);    // damage_h
    PushU32(good, 8);    // stride
    PushU32(good, 16);   // pixel_len
    for (int i = 0; i < 4; ++i) {
        good.push_back(0x11);
        good.push_back(0x22);
        good.push_back(0x33);
        good.push_back(0xFF);
    }
    GuestMsg parsed;
    assert(DecodeGuestPayload(good.data(), good.size(), parsed));
    assert(parsed.tag == kTagWindowFrame);
    assert(parsed.window_id == 42);
    assert(parsed.damage_w == 2 && parsed.damage_h == 2);
    assert(parsed.pixels.size() == 16);
    assert(parsed.pixels[0] == 0x11 && parsed.pixels[3] == 0xFF);

    // Out-of-bounds damage rejected
    std::vector<uint8_t> bad_bounds = good;
    bad_bounds[13] = 3;  // damage_x = 3, damage_w = 2 -> 5 > 4
    assert(!DecodeGuestPayload(bad_bounds.data(), bad_bounds.size(), parsed));

    // Trailing byte rejected
    std::vector<uint8_t> trailing = good;
    trailing.push_back(0x00);
    assert(!DecodeGuestPayload(trailing.data(), trailing.size(), parsed));

    // 3. Socketpair framed round-trip for HostMsg
    int sv[2] = {-1, -1};
    assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    HostMsg ack;
    ack.tag = kTagHelloAck;
    ack.version = kGuiProtocolVersion;
    ack.flag = true;
    ack.width = 1920;
    ack.height = 1080;
    assert(WriteHostMsg(sv[0], ack));

    uint8_t hdr[4];
    assert(ReadExact(sv[1], hdr, 4));
    uint32_t plen = static_cast<uint32_t>(hdr[0]) | (static_cast<uint32_t>(hdr[1]) << 8)
        | (static_cast<uint32_t>(hdr[2]) << 16) | (static_cast<uint32_t>(hdr[3]) << 24);
    assert(plen == 14);  // 1 tag + 4 ver + 1 ok + 4 w + 4 h
    std::vector<uint8_t> body(plen);
    assert(ReadExact(sv[1], body.data(), plen));
    assert(body[0] == kTagHelloAck);
    assert(body[5] == 1);

    ::close(sv[0]);
    ::close(sv[1]);

    std::printf("hsl-gui C++ proto/keymap tests PASSED\n");
    return 0;
}
