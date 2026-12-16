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
    assert(HaikuKeycodeToEvdev(0x69) == 86);   // ISO 102nd (< / >)
    assert(HaikuKeycodeToEvdev(0x6a) == 117);  // KP_EQUAL
    assert(HaikuKeycodeToEvdev(0x999) == 0);

    XkbMods mods = HaikuModsToXkb(
        kHaikuShiftKey | kHaikuControlKey | kHaikuOptionKey | kHaikuCapsLock | kHaikuNumLock);
    assert(mods.depressed == (kXkbModShift | kXkbModCtrl | kXkbModMod5));
    assert(mods.locked == (kXkbModLock | kXkbModMod2));
    assert(mods.latched == 0);

    // 1b. Dynamic Haiku key_map -> XKB keymap synthesis (French MacBook AZERTY subset)
    std::string char_buf(1, '\0');
    auto add_entry = [&](const char* utf8) -> int32_t {
        int32_t off = static_cast<int32_t>(char_buf.size());
        size_t len = std::strlen(utf8);
        char_buf.push_back(static_cast<char>(len));
        char_buf.append(utf8, len);
        return off;
    };
    std::array<int32_t, 128> normal_m{}, shift_m{}, opt_m{}, opt_shift_m{};
    std::array<int32_t, 128> caps_m{}, caps_shift_m{}, opt_caps_m{}, opt_caps_shift_m{};

    // Key 0x27 (evdev 16): a / A (AZERTY)
    normal_m[0x27] = add_entry("a");
    shift_m[0x27] = caps_m[0x27] = caps_shift_m[0x27] = add_entry("A");
    // Key 0x13 (evdev 3): é / 2 / ë / É on CapsLock
    normal_m[0x13] = add_entry("\xc3\xa9");
    shift_m[0x13] = caps_shift_m[0x13] = add_entry("2");
    caps_m[0x13] = add_entry("\xc3\x89");
    opt_m[0x13] = add_entry("\xc3\xab");
    // Key 0x16 (evdev 6): ( / 5 / { / [
    normal_m[0x16] = caps_m[0x16] = add_entry("(");
    shift_m[0x16] = caps_shift_m[0x16] = add_entry("5");
    opt_m[0x16] = opt_caps_m[0x16] = add_entry("{");
    opt_shift_m[0x16] = opt_caps_shift_m[0x16] = add_entry("[");
    // Key 0x31 (evdev 26): dead ^ / dead ¨
    int32_t off_circ = add_entry("^");
    int32_t off_dier = add_entry("\xc2\xa8");
    normal_m[0x31] = caps_m[0x31] = off_circ;
    shift_m[0x31] = caps_shift_m[0x31] = off_dier;
    // Key 0x32 (evdev 27): $ / * / €
    normal_m[0x32] = caps_m[0x32] = add_entry("$");
    shift_m[0x32] = caps_shift_m[0x32] = add_entry("*");
    opt_m[0x32] = opt_caps_m[0x32] = add_entry("\xe2\x82\xac");
    // Key 0x69 (evdev 86): < / >
    normal_m[0x69] = caps_m[0x69] = add_entry("<");
    shift_m[0x69] = caps_shift_m[0x69] = add_entry(">");

    HaikuKeyMapView km;
    km.left_command_key = 0x66;
    km.right_command_key = 0x67;
    km.left_option_key = 0x5d;
    km.right_option_key = 0x5f;
    km.normal_map = normal_m.data();
    km.shift_map = shift_m.data();
    km.option_map = opt_m.data();
    km.option_shift_map = opt_shift_m.data();
    km.caps_map = caps_m.data();
    km.caps_shift_map = caps_shift_m.data();
    km.option_caps_map = opt_caps_m.data();
    km.option_caps_shift_map = opt_caps_shift_m.data();
    km.circumflex_dead_trigger = off_circ;
    km.circumflex_tables = kHaikuNormalTable | kHaikuCapsTable;
    km.dieresis_dead_trigger = off_dier;
    km.dieresis_tables = kHaikuShiftTable | kHaikuCapsShiftTable;
    km.chars = char_buf.data();
    km.chars_size = char_buf.size();

    std::string xkb = BuildXkbKeymapFromHaiku(km);
    assert(xkb.find("<K016> = 24;") != std::string::npos);
    assert(xkb.find("<K086> = 94;") != std::string::npos);
    assert(xkb.find("key <K016> { type=\"EIGHT_LEVEL_HAIKU\", [ a, A,") != std::string::npos);
    assert(xkb.find("key <K003> { type=\"EIGHT_LEVEL_HAIKU\", [ U00E9, 2, U00EB, 2, U00C9,") != std::string::npos);
    assert(xkb.find("key <K006> { type=\"EIGHT_LEVEL_HAIKU\", [ parenleft, 5, braceleft, bracketleft,") != std::string::npos);
    assert(xkb.find("key <K026> { type=\"EIGHT_LEVEL_HAIKU\", [ dead_circumflex, dead_diaeresis,") != std::string::npos);
    assert(xkb.find("key <K027> { type=\"EIGHT_LEVEL_HAIKU\", [ dollar, asterisk, U20AC,") != std::string::npos);
    assert(xkb.find("key <K086> { type=\"EIGHT_LEVEL_HAIKU\", [ less, greater,") != std::string::npos);
    assert(xkb.find("modifier_map Mod5 { <K056>, <K100> };") != std::string::npos);
    assert(xkb.find("modifier_map Mod1 { <K125>, <K126> };") != std::string::npos);

    // Verify kTagKeymap wire framing
    HostMsg km_msg;
    km_msg.tag = kTagKeymap;
    km_msg.text = xkb;
    std::vector<uint8_t> km_wire;
    assert(EncodeHostPayload(km_msg, km_wire));
    assert(km_wire.size() == 1u + 4u + xkb.size());
    assert(km_wire[0] == kTagKeymap);

    // Verify kTagWindowFrameShm decode & kTagFrameAck encode
    std::vector<uint8_t> shm_pkt;
    shm_pkt.push_back(kTagWindowFrameShm);
    PushU32(shm_pkt, 7);          // window_id
    PushU32(shm_pkt, 1920);       // width
    PushU32(shm_pkt, 1080);       // height
    PushU32(shm_pkt, 10);         // dx
    PushU32(shm_pkt, 20);         // dy
    PushU32(shm_pkt, 640);        // dw
    PushU32(shm_pkt, 360);        // dh
    PushU32(shm_pkt, 640u * 4u);  // stride
    PushU32(shm_pkt, 8u * 1024u * 1024u);  // shm_offset
    PushU32(shm_pkt, 99);         // seq
    GuestMsg shm_parsed;
    assert(DecodeGuestPayload(shm_pkt.data(), shm_pkt.size(), shm_parsed));
    assert(shm_parsed.tag == kTagWindowFrameShm);
    assert(shm_parsed.window_id == 7 && shm_parsed.shm_offset == 8u * 1024u * 1024u);
    assert(shm_parsed.seq == 99);

    HostMsg fack;
    fack.tag = kTagFrameAck;
    fack.window_id = 7;
    fack.code = 99;
    std::vector<uint8_t> fack_wire;
    assert(EncodeHostPayload(fack, fack_wire));
    assert(fack_wire.size() == 9u && fack_wire[0] == kTagFrameAck);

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

    // ClipboardSet / ClipboardUpdate roundtrip (including >64 KiB payload & 1 MiB limit)
    {
        std::string big_clip(128u * 1024u, 'C');
        std::vector<uint8_t> cbuf;
        cbuf.push_back(kTagClipboardSet);
        PushU32(cbuf, static_cast<uint32_t>(big_clip.size()));
        cbuf.insert(cbuf.end(), big_clip.begin(), big_clip.end());
        GuestMsg decoded{};
        assert(DecodeGuestPayload(cbuf.data(), cbuf.size(), decoded));
        assert(decoded.tag == kTagClipboardSet);
        assert(decoded.title == big_clip);

        HostMsg upd{};
        upd.tag = kTagClipboardUpdate;
        upd.text = big_clip;
        std::vector<uint8_t> enc;
        assert(EncodeHostPayload(upd, enc));
        assert(enc.size() == 1 + 4 + big_clip.size());

        HostMsg too_big{};
        too_big.tag = kTagClipboardUpdate;
        too_big.text.assign(kMaxGuiClipboardLen + 1, 'X');
        enc.clear();
        assert(!EncodeHostPayload(too_big, enc));
    }

    ::close(sv[0]);
    ::close(sv[1]);

    std::printf("hsl-gui C++ proto/keymap tests PASSED\n");
    return 0;
}
