// SPDX-License-Identifier: MIT
// Binary framing protocol matching `hsl-proto/src/gui.rs` byte-for-byte.
#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <unistd.h>

namespace hsl_gui {

constexpr uint32_t kGuiProtocolVersion = 1;
constexpr uint16_t kDefaultGuiPort = 20000;
constexpr uint32_t kMaxGuiDim = 8192;
constexpr size_t kMaxGuiStringLen = 4096;
constexpr size_t kMaxGuiKeymapLen = 256u * 1024u;
constexpr size_t kMaxGuiClipboardLen = 1024u * 1024u;
constexpr size_t kMaxGuiFrameLen = 32u * 1024u * 1024u + 64u;

constexpr uint8_t kTagHello = 0x01;
constexpr uint8_t kTagWindowCreate = 0x02;
constexpr uint8_t kTagWindowTitle = 0x03;
constexpr uint8_t kTagWindowFrame = 0x04;
constexpr uint8_t kTagWindowDestroy = 0x05;
constexpr uint8_t kTagClipboardSet = 0x06;
constexpr uint8_t kTagWindowFrameShm = 0x07;

constexpr uint8_t kTagHelloAck = 0x81;
constexpr uint8_t kTagWindowConfigure = 0x82;
constexpr uint8_t kTagWindowClose = 0x83;
constexpr uint8_t kTagPointerEnter = 0x84;
constexpr uint8_t kTagPointerLeave = 0x85;
constexpr uint8_t kTagPointerMotion = 0x86;
constexpr uint8_t kTagPointerButton = 0x87;
constexpr uint8_t kTagPointerWheel = 0x88;
constexpr uint8_t kTagKeyEvent = 0x89;
constexpr uint8_t kTagClipboardUpdate = 0x8A;
constexpr uint8_t kTagKeymap = 0x8B;
constexpr uint8_t kTagFrameAck = 0x8C;

constexpr uint32_t kBtnLeft = 0x110;
constexpr uint32_t kBtnRight = 0x111;
constexpr uint32_t kBtnMiddle = 0x112;

struct GuestMsg {
    uint8_t tag = 0;
    uint32_t version = 0;
    uint32_t window_id = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t damage_x = 0;
    uint32_t damage_y = 0;
    uint32_t damage_w = 0;
    uint32_t damage_h = 0;
    uint32_t stride = 0;
    uint32_t shm_offset = 0;
    uint32_t seq = 0;
    std::string title;
    std::string app_id;
    std::vector<uint8_t> pixels;
};

struct HostMsg {
    uint8_t tag = 0;
    uint32_t version = 0;
    bool flag = false;
    uint32_t window_id = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    float x = 0.0f;
    float y = 0.0f;
    uint32_t code = 0;
    uint32_t mods_depressed = 0;
    uint32_t mods_latched = 0;
    uint32_t mods_locked = 0;
    std::string text;
};

inline void PushU32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

inline void PushF32(std::vector<uint8_t>& out, float f) {
    uint32_t bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    PushU32(out, bits);
}

inline bool PushString(std::vector<uint8_t>& out, const std::string& s, size_t max_len) {
    if (s.size() > max_len) {
        return false;
    }
    PushU32(out, static_cast<uint32_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
    return true;
}

class Reader {
public:
    Reader(const uint8_t* data, size_t len) : data_(data), len_(len), pos_(0) {}

    bool ReadU8(uint8_t& v) {
        if (pos_ + 1 > len_) return false;
        v = data_[pos_++];
        return true;
    }

    bool ReadU32(uint32_t& v) {
        if (pos_ + 4 > len_) return false;
        v = static_cast<uint32_t>(data_[pos_])
            | (static_cast<uint32_t>(data_[pos_ + 1]) << 8)
            | (static_cast<uint32_t>(data_[pos_ + 2]) << 16)
            | (static_cast<uint32_t>(data_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }

    bool ReadString(std::string& out, size_t max_len) {
        uint32_t slen = 0;
        if (!ReadU32(slen) || slen > max_len || pos_ + slen > len_) {
            return false;
        }
        out.assign(reinterpret_cast<const char*>(data_ + pos_), slen);
        pos_ += slen;
        return true;
    }

    bool ReadBytes(std::vector<uint8_t>& out, size_t count) {
        if (pos_ + count > len_) return false;
        out.assign(data_ + pos_, data_ + pos_ + count);
        pos_ += count;
        return true;
    }

    bool AtEnd() const { return pos_ == len_; }

private:
    const uint8_t* data_;
    size_t len_;
    size_t pos_;
};

inline bool DecodeGuestPayload(const uint8_t* data, size_t len, GuestMsg& out) {
    out = GuestMsg{};
    Reader r(data, len);
    if (!r.ReadU8(out.tag)) return false;

    switch (out.tag) {
        case kTagHello:
            return r.ReadU32(out.version) && r.AtEnd();
        case kTagWindowCreate:
            if (!r.ReadU32(out.window_id) || !r.ReadU32(out.width) || !r.ReadU32(out.height)) {
                return false;
            }
            if (out.width > kMaxGuiDim || out.height > kMaxGuiDim) return false;
            return r.ReadString(out.title, kMaxGuiStringLen)
                && r.ReadString(out.app_id, kMaxGuiStringLen)
                && r.AtEnd();
        case kTagWindowTitle:
            return r.ReadU32(out.window_id)
                && r.ReadString(out.title, kMaxGuiStringLen)
                && r.AtEnd();
        case kTagWindowFrame: {
            uint32_t pixel_len = 0;
            if (!r.ReadU32(out.window_id) || !r.ReadU32(out.width) || !r.ReadU32(out.height)
                || !r.ReadU32(out.damage_x) || !r.ReadU32(out.damage_y)
                || !r.ReadU32(out.damage_w) || !r.ReadU32(out.damage_h)
                || !r.ReadU32(out.stride) || !r.ReadU32(pixel_len)) {
                return false;
            }
            if (out.width > kMaxGuiDim || out.height > kMaxGuiDim) return false;
            uint64_t end_x = static_cast<uint64_t>(out.damage_x) + out.damage_w;
            uint64_t end_y = static_cast<uint64_t>(out.damage_y) + out.damage_h;
            if (end_x > out.width || end_y > out.height) return false;
            uint64_t min_stride = static_cast<uint64_t>(out.damage_w) * 4u;
            if (out.damage_h > 0 && out.stride < min_stride) return false;
            uint64_t expected = static_cast<uint64_t>(out.stride) * out.damage_h;
            if (expected != pixel_len || expected > kMaxGuiFrameLen - 64u) return false;
            return r.ReadBytes(out.pixels, pixel_len) && r.AtEnd();
        }
        case kTagWindowDestroy:
            return r.ReadU32(out.window_id) && r.AtEnd();
        case kTagClipboardSet:
            return r.ReadString(out.title, kMaxGuiClipboardLen) && r.AtEnd();
        case kTagWindowFrameShm: {
            if (!r.ReadU32(out.window_id) || !r.ReadU32(out.width) || !r.ReadU32(out.height)
                || !r.ReadU32(out.damage_x) || !r.ReadU32(out.damage_y)
                || !r.ReadU32(out.damage_w) || !r.ReadU32(out.damage_h)
                || !r.ReadU32(out.stride) || !r.ReadU32(out.shm_offset)
                || !r.ReadU32(out.seq)) {
                return false;
            }
            if (out.width > kMaxGuiDim || out.height > kMaxGuiDim) return false;
            uint64_t end_x = static_cast<uint64_t>(out.damage_x) + out.damage_w;
            uint64_t end_y = static_cast<uint64_t>(out.damage_y) + out.damage_h;
            if (end_x > out.width || end_y > out.height) return false;
            uint64_t min_stride = static_cast<uint64_t>(out.damage_w) * 4u;
            if (out.damage_h > 0 && out.stride < min_stride) return false;
            return r.AtEnd();
        }
        default:
            return false;
    }
}

inline bool EncodeHostPayload(const HostMsg& msg, std::vector<uint8_t>& out) {
    out.clear();
    out.push_back(msg.tag);
    switch (msg.tag) {
        case kTagHelloAck:
            PushU32(out, msg.version);
            out.push_back(msg.flag ? 1 : 0);
            PushU32(out, msg.width);
            PushU32(out, msg.height);
            return true;
        case kTagWindowConfigure:
            PushU32(out, msg.window_id);
            PushU32(out, msg.width);
            PushU32(out, msg.height);
            out.push_back(msg.flag ? 1 : 0);
            return true;
        case kTagWindowClose:
            PushU32(out, msg.window_id);
            return true;
        case kTagPointerEnter:
        case kTagPointerMotion:
        case kTagPointerWheel:
            PushU32(out, msg.window_id);
            PushF32(out, msg.x);
            PushF32(out, msg.y);
            return true;
        case kTagPointerLeave:
            PushU32(out, msg.window_id);
            return true;
        case kTagPointerButton:
            PushU32(out, msg.window_id);
            PushU32(out, msg.code);
            out.push_back(msg.flag ? 1 : 0);
            return true;
        case kTagKeyEvent:
            PushU32(out, msg.window_id);
            PushU32(out, msg.code);
            out.push_back(msg.flag ? 1 : 0);
            PushU32(out, msg.mods_depressed);
            PushU32(out, msg.mods_latched);
            PushU32(out, msg.mods_locked);
            return true;
        case kTagClipboardUpdate:
            return PushString(out, msg.text, kMaxGuiClipboardLen);
        case kTagKeymap:
            return PushString(out, msg.text, kMaxGuiKeymapLen);
        case kTagFrameAck:
            PushU32(out, msg.window_id);
            PushU32(out, msg.code);
            return true;
        default:
            return false;
    }
}

inline bool ReadExact(int fd, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

inline bool WriteAll(int fd, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

inline bool ReadGuestMsg(int fd, GuestMsg& out) {
    uint8_t hdr[4];
    if (!ReadExact(fd, hdr, 4)) return false;
    uint32_t len = static_cast<uint32_t>(hdr[0])
        | (static_cast<uint32_t>(hdr[1]) << 8)
        | (static_cast<uint32_t>(hdr[2]) << 16)
        | (static_cast<uint32_t>(hdr[3]) << 24);
    if (len == 0 || len > kMaxGuiFrameLen) return false;
    std::vector<uint8_t> payload(len);
    if (!ReadExact(fd, payload.data(), len)) return false;
    return DecodeGuestPayload(payload.data(), payload.size(), out);
}

inline bool WriteHostMsg(int fd, const HostMsg& msg) {
    std::vector<uint8_t> payload;
    if (!EncodeHostPayload(msg, payload)) return false;
    if (payload.empty() || payload.size() > kMaxGuiFrameLen) return false;
    std::vector<uint8_t> framed;
    framed.reserve(4 + payload.size());
    PushU32(framed, static_cast<uint32_t>(payload.size()));
    framed.insert(framed.end(), payload.begin(), payload.end());
    return WriteAll(fd, framed.data(), framed.size());
}

}  // namespace hsl_gui
