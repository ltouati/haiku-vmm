// SPDX-License-Identifier: MIT
// Thin C++ `libbe.so` shim exposing RenkuOS BApplication / BWindow / BView / BBitmap /
// BClipboard / BScreen / BDeskbar / get_key_map() and the native RSL VM Configuration
// & Control Popup over a flat `extern "C"` ABI for Rust `rsl-gui`.
// All protocol framing, XKB synthesis, IVSHMEM management, and daemon IPC live in Rust.

#include <Application.h>
#include <Bitmap.h>
#include <Box.h>
#include <Button.h>
#include <CheckBox.h>
#include <Clipboard.h>
#include <ControlLook.h>
#include <DataIO.h>
#include <Deskbar.h>
#include <Entry.h>
#include <Path.h>
#include <IconUtils.h>
#include <InterfaceDefs.h>
#include <LayoutBuilder.h>
#include <ListItem.h>
#include <ListView.h>
#include <MediaRecorder.h>
#include <MediaRoster.h>
#include <MenuField.h>
#include <MenuItem.h>
#include <Message.h>
#include <Messenger.h>
#include <Mime.h>
#include <Notification.h>
#include <OS.h>
#include <PopUpMenu.h>
#include <Roster.h>
#include <Screen.h>
#include <ScrollView.h>
#include <SeparatorView.h>
#include <Slider.h>
#include <SoundPlayer.h>
#include <String.h>
#include <StringView.h>
#include <TabView.h>
#include <TextControl.h>
#include <TextView.h>
#include <TranslationUtils.h>
#include <View.h>
#include <Window.h>
#include <dirent.h>
#include <sys/stat.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

#include "rsl_icon_hvif.h"
#include "rsl_tray_protocol.h"

extern "C" {

struct BeVmStatus {
    int32_t state;            // 0=Stopped, 1=Running, 2=Paused
    uint32_t memory_mib;
    uint32_t cpus;
    uint64_t idle_timeout_secs;
    uint8_t net_enabled;
    uint8_t balloon_enabled;
    uint8_t share_enabled;
    uint8_t gui_enabled;
    uint8_t audio_enabled;
    uint8_t webcam_enabled;
    uint8_t gpu_3d_enabled;
    uint8_t docker_enabled;
    const char* disk_path;
    const char* kernel_path;
    const char* busy_msg;
    const char* notice_msg;
    const char* active_distro;
    const char* available_distros;
    const char* routes_spec;
};

struct BeVmConfigEdit {
    uint32_t memory_mib;
    uint32_t cpus;
    uint64_t idle_timeout_secs;
    uint8_t net_enabled;
    uint8_t balloon_enabled;
    uint8_t share_enabled;
    uint8_t gui_enabled;
    uint8_t audio_enabled;
    uint8_t webcam_enabled;
    uint8_t gpu_3d_enabled;
    uint8_t docker_enabled;
};

struct BeCallbacks {
    void* user_data;
    void (*on_ready)(void* ud, uint32_t screen_w, uint32_t screen_h);
    void (*on_pointer)(void* ud, uint32_t wid, uint8_t kind, float x, float y);
    void (*on_button)(void* ud, uint32_t wid, uint32_t renku_mask_btn, uint8_t pressed);
    void (*on_key)(void* ud, uint32_t wid, int32_t renku_key, uint32_t renku_mods, uint8_t pressed,
                   const char* utf8, size_t utf8_len);
    void (*on_configure)(void* ud, uint32_t wid, uint32_t w, uint32_t h, uint8_t active);
    uint8_t (*on_close_req)(void* ud, uint32_t wid);
    void (*on_keymap_changed)(void* ud);
    void (*on_clipboard_changed)(void* ud);
    void (*on_tray_toggle_popup)(void* ud, float screen_x, float screen_y);
    void (*on_vm_action)(void* ud, int32_t action);
    void (*on_vm_set_config)(void* ud, const BeVmConfigEdit* cfg, uint8_t restart_if_running);
    void (*on_vm_switch_distro)(void* ud, const char* name);
    void (*on_open_url)(void* ud, const char* url);
    void (*on_file_drop)(void* ud, uint32_t wid, float x, float y, const char* paths);
    void (*on_rsl_cli_action)(void* ud, const char* action, const char* arg);
};

struct BeKeyMapRaw {
    uint32_t caps_key;
    uint32_t scroll_key;
    uint32_t num_key;
    uint32_t left_shift_key;
    uint32_t right_shift_key;
    uint32_t left_command_key;
    uint32_t right_command_key;
    uint32_t left_control_key;
    uint32_t right_control_key;
    uint32_t left_option_key;
    uint32_t right_option_key;
    uint32_t menu_key;
    const int32_t* normal_map;
    const int32_t* shift_map;
    const int32_t* option_map;
    const int32_t* option_shift_map;
    const int32_t* caps_map;
    const int32_t* caps_shift_map;
    const int32_t* option_caps_map;
    const int32_t* option_caps_shift_map;
    int32_t acute_dead_trigger;
    int32_t grave_dead_trigger;
    int32_t circumflex_dead_trigger;
    int32_t dieresis_dead_trigger;
    int32_t tilde_dead_trigger;
    uint32_t acute_tables;
    uint32_t grave_tables;
    uint32_t circumflex_tables;
    uint32_t dieresis_tables;
    uint32_t tilde_tables;
    const uint8_t* chars;
};

struct BeAppHandle;
struct BeAudioHandle;
struct BeAudioInHandle;
struct BeVideoInHandle;

}  // extern "C"

namespace {

constexpr uint32_t kMaxDim = 8192;
constexpr size_t kMaxWindows = 64;
constexpr size_t kMaxIconPngBytes = 256 * 1024;
constexpr int32_t kMaxIconSourceDim = 1024;
constexpr int32_t kMaxDeskbarIconDim = 64;
constexpr size_t kMaxTotalBitmapBytes = 512ULL * 1024ULL * 1024ULL;
constexpr uint8_t kPtrEnter = 0;
constexpr uint8_t kPtrLeave = 1;
constexpr uint8_t kPtrMotion = 2;
constexpr uint8_t kPtrWheel = 3;

std::atomic<size_t> gTotalBitmapBytes{0};

constexpr uint32_t kMsgPopStart = 'PSrt';
constexpr uint32_t kMsgPopPause = 'PPau';
constexpr uint32_t kMsgPopRestart = 'PRst';
constexpr uint32_t kMsgPopStop = 'PStp';
constexpr uint32_t kMsgPopMemChanged = 'PMem';
constexpr uint32_t kMsgPopCpuChanged = 'PCpu';
constexpr uint32_t kMsgPopFieldEdited = 'PEdt';
constexpr uint32_t kMsgPopSave = 'PSav';
constexpr uint32_t kMsgPopApply = 'PApp';
constexpr uint32_t kMsgPopClose = 'PCls';
constexpr uint32_t kMsgPopUpdate = 'PUpd';
constexpr uint32_t kMsgPopSelectDistro = 'PDst';
constexpr uint32_t kMsgPopAddDistro = 'PAdd';
constexpr uint32_t kMsgPopRouteClicked = 'PRtc';
constexpr uint32_t kMsgPopSnapCreate = 'PSCr';
constexpr uint32_t kMsgPopSnapRestore = 'PSRs';
constexpr uint32_t kMsgPopSnapDelete = 'PSDl';
constexpr uint32_t kMsgPopSnapRefresh = 'PSRf';
constexpr uint32_t kMsgPopCompactDisk = 'PCmp';
constexpr uint32_t kMsgPopOpenTerm = 'PTrm';
constexpr uint32_t kMsgPopLogsRefresh = 'PLRf';
constexpr uint32_t kMsgPopInstallApp = 'PIns';
constexpr uint32_t kMsgPopActivity = 'PAct';

struct WindowIconData {
    int32_t width = 0;
    int32_t height = 0;
    std::vector<uint8_t> bgra;
    uint64_t hash = 0;
};

uint64_t HashIconData(int32_t w, int32_t h, const std::vector<uint8_t>& bgra) {
    uint64_t hval = 14695981039346656037ULL;
    auto mix = [&](uint8_t b) {
        hval ^= static_cast<uint64_t>(b);
        hval *= 1099511628211ULL;
    };
    for (int shift = 0; shift < 32; shift += 8) {
        mix(static_cast<uint8_t>((static_cast<uint32_t>(w) >> shift) & 0xFFu));
        mix(static_cast<uint8_t>((static_cast<uint32_t>(h) >> shift) & 0xFFu));
    }
    for (uint8_t b : bgra) {
        mix(b);
    }
    return hval == 0 ? 1ULL : hval;
}

bool DecodePngToIcon(const uint8_t* png_bytes, size_t png_len, WindowIconData* out) {
    if (png_bytes == nullptr || out == nullptr || png_len < 8 || png_len > kMaxIconPngBytes) {
        return false;
    }
    BMemoryIO mem(png_bytes, png_len);
    BBitmap* decoded = BTranslationUtils::GetBitmap(&mem);
    if (decoded == nullptr || decoded->InitCheck() != B_OK) {
        delete decoded;
        return false;
    }
    const int32_t src_w = decoded->Bounds().IntegerWidth() + 1;
    const int32_t src_h = decoded->Bounds().IntegerHeight() + 1;
    if (src_w <= 0 || src_h <= 0 || src_w > kMaxIconSourceDim || src_h > kMaxIconSourceDim) {
        delete decoded;
        return false;
    }

    BBitmap* rgba_bmp = decoded;
    bool force_opaque = false;
    const color_space cs = decoded->ColorSpace();
    if (cs == B_RGB32) {
        force_opaque = true;
    } else if (cs != B_RGBA32) {
        auto* converted = new (std::nothrow) BBitmap(
            BRect(0, 0, static_cast<float>(src_w - 1), static_cast<float>(src_h - 1)), B_RGBA32);
        if (converted == nullptr || converted->InitCheck() != B_OK
            || converted->ImportBits(decoded) != B_OK) {
            delete converted;
            delete decoded;
            return false;
        }
        delete decoded;
        rgba_bmp = converted;
    }

    const auto* src_bits = static_cast<const uint8_t*>(rgba_bmp->Bits());
    const int32_t src_bpr = rgba_bmp->BytesPerRow();
    const int32_t src_len = rgba_bmp->BitsLength();
    if (src_bits == nullptr || src_bpr < src_w * 4
        || static_cast<int64_t>(src_h) * src_bpr > static_cast<int64_t>(src_len)) {
        delete rgba_bmp;
        return false;
    }

    int32_t dst_w = src_w;
    int32_t dst_h = src_h;
    if (src_w > kMaxDeskbarIconDim || src_h > kMaxDeskbarIconDim) {
        const int32_t max_side = std::max(src_w, src_h);
        dst_w = std::max<int32_t>(1, (src_w * kMaxDeskbarIconDim + max_side / 2) / max_side);
        dst_h = std::max<int32_t>(1, (src_h * kMaxDeskbarIconDim + max_side / 2) / max_side);
    }

    std::vector<uint8_t> bgra(static_cast<size_t>(dst_w) * static_cast<size_t>(dst_h) * 4u, 0);
    if (dst_w == src_w && dst_h == src_h) {
        for (int32_t y = 0; y < dst_h; ++y) {
            const uint8_t* srow = src_bits + static_cast<size_t>(y) * static_cast<size_t>(src_bpr);
            uint8_t* drow = bgra.data() + static_cast<size_t>(y) * static_cast<size_t>(dst_w) * 4u;
            std::memcpy(drow, srow, static_cast<size_t>(dst_w) * 4u);
            if (force_opaque) {
                for (int32_t x = 0; x < dst_w; ++x) {
                    drow[static_cast<size_t>(x) * 4u + 3u] = 255u;
                }
            }
        }
    } else {
        // Premultiplied-alpha box/area downsampling for crisp edges without dark halos.
        for (int32_t dy = 0; dy < dst_h; ++dy) {
            const int32_t y0 = (dy * src_h) / dst_h;
            const int32_t y1 = std::max(y0 + 1, ((dy + 1) * src_h + dst_h - 1) / dst_h);
            const int32_t cy1 = std::min(y1, src_h);
            for (int32_t dx = 0; dx < dst_w; ++dx) {
                const int32_t x0 = (dx * src_w) / dst_w;
                const int32_t x1 = std::max(x0 + 1, ((dx + 1) * src_w + dst_w - 1) / dst_w);
                const int32_t cx1 = std::min(x1, src_w);
                uint64_t sum_b = 0;
                uint64_t sum_g = 0;
                uint64_t sum_r = 0;
                uint64_t sum_a = 0;
                uint64_t count = 0;
                for (int32_t sy = y0; sy < cy1; ++sy) {
                    const uint8_t* srow =
                        src_bits + static_cast<size_t>(sy) * static_cast<size_t>(src_bpr);
                    for (int32_t sx = x0; sx < cx1; ++sx) {
                        const uint8_t* px = srow + static_cast<size_t>(sx) * 4u;
                        const uint64_t a = force_opaque ? 255ULL : static_cast<uint64_t>(px[3]);
                        sum_b += static_cast<uint64_t>(px[0]) * a;
                        sum_g += static_cast<uint64_t>(px[1]) * a;
                        sum_r += static_cast<uint64_t>(px[2]) * a;
                        sum_a += a;
                        ++count;
                    }
                }
                uint8_t* dst = bgra.data()
                    + (static_cast<size_t>(dy) * static_cast<size_t>(dst_w)
                       + static_cast<size_t>(dx)) * 4u;
                if (count > 0 && sum_a > 0) {
                    dst[0] = static_cast<uint8_t>(std::min<uint64_t>(255ULL, (sum_b + sum_a / 2) / sum_a));
                    dst[1] = static_cast<uint8_t>(std::min<uint64_t>(255ULL, (sum_g + sum_a / 2) / sum_a));
                    dst[2] = static_cast<uint8_t>(std::min<uint64_t>(255ULL, (sum_r + sum_a / 2) / sum_a));
                    dst[3] = static_cast<uint8_t>(std::min<uint64_t>(255ULL, (sum_a + count / 2) / count));
                }
            }
        }
    }

    delete rgba_bmp;
    out->width = dst_w;
    out->height = dst_h;
    out->hash = HashIconData(dst_w, dst_h, bgra);
    out->bgra = std::move(bgra);
    return true;
}

struct OwnedVmStatus {
    int32_t state = kVmStateStopped;
    uint32_t memory_mib = 2048;
    uint32_t cpus = 2;
    uint64_t idle_timeout_secs = 0;
    bool net_enabled = true;
    bool balloon_enabled = true;
    bool share_enabled = true;
    bool gui_enabled = true;
    bool audio_enabled = false;
    bool webcam_enabled = false;
    bool gpu_3d_enabled = false;
    bool docker_enabled = false;
    std::string disk_path;
    std::string kernel_path;
    std::string busy_msg;
    std::string notice_msg;
    std::string active_distro;
    std::string available_distros;
    std::string routes_spec;

    static OwnedVmStatus FromC(const BeVmStatus* s) {
        OwnedVmStatus out;
        if (s == nullptr) return out;
        out.state = s->state;
        out.memory_mib = s->memory_mib;
        out.cpus = s->cpus;
        out.idle_timeout_secs = s->idle_timeout_secs;
        out.net_enabled = s->net_enabled != 0;
        out.balloon_enabled = s->balloon_enabled != 0;
        out.share_enabled = s->share_enabled != 0;
        out.gui_enabled = s->gui_enabled != 0;
        out.audio_enabled = s->audio_enabled != 0;
        out.webcam_enabled = s->webcam_enabled != 0;
        out.gpu_3d_enabled = s->gpu_3d_enabled != 0;
        out.docker_enabled = s->docker_enabled != 0;
        if (s->disk_path != nullptr) out.disk_path = s->disk_path;
        if (s->kernel_path != nullptr) out.kernel_path = s->kernel_path;
        if (s->busy_msg != nullptr) out.busy_msg = s->busy_msg;
        if (s->notice_msg != nullptr) out.notice_msg = s->notice_msg;
        if (s->active_distro != nullptr) out.active_distro = s->active_distro;
        if (s->available_distros != nullptr) out.available_distros = s->available_distros;
        if (s->routes_spec != nullptr) out.routes_spec = s->routes_spec;
        return out;
    }
};

const char* StateDisplayName(int32_t state) {
    switch (state) {
        case kVmStateRunning:
            return "Running";
        case kVmStatePaused:
            return "Paused";
        default:
            return "Stopped";
    }
}

rgb_color StateBadgeColor(int32_t state) {
    switch (state) {
        case kVmStateRunning:
            return {46, 184, 98, 255};
        case kVmStatePaused:
            return {232, 152, 24, 255};
        default:
            return {135, 144, 156, 255};
    }
}

class RslIconView : public BView {
public:
    explicit RslIconView(int32 side)
        : BView("rsl_icon", B_WILL_DRAW), side_(std::max<int32>(16, side)) {
        SetExplicitSize(BSize(static_cast<float>(side_ - 1), static_cast<float>(side_ - 1)));
        bitmap_ = new BBitmap(
            BRect(0, 0, static_cast<float>(side_ - 1), static_cast<float>(side_ - 1)),
            B_RGBA32);
        if (bitmap_->InitCheck() != B_OK
            || BIconUtils::GetVectorIcon(kRslIconHvif, sizeof(kRslIconHvif), bitmap_) != B_OK) {
            delete bitmap_;
            bitmap_ = nullptr;
        }
    }

    ~RslIconView() override {
        delete bitmap_;
        bitmap_ = nullptr;
    }

    void SetVmState(int32_t state) {
        if (state_ != state) {
            state_ = state;
            Invalidate();
        }
    }

    void AttachedToWindow() override {
        BView::AttachedToWindow();
        AdoptParentColors();
        if (Parent() != nullptr) {
            SetViewColor(Parent()->ViewColor());
        }
    }

    void Draw(BRect) override {
        BRect b = Bounds();
        if (bitmap_ != nullptr) {
            SetDrawingMode(B_OP_ALPHA);
            SetBlendingMode(B_PIXEL_ALPHA, B_ALPHA_OVERLAY);
            DrawBitmap(bitmap_, bitmap_->Bounds(), b);
            SetDrawingMode(B_OP_COPY);
        }
        float r = std::max(4.0f, static_cast<float>(side_) * 0.14f);
        BPoint c(b.right - r - 1.0f, b.bottom - r - 1.0f);
        SetHighColor(20, 24, 30, 255);
        FillEllipse(c, r + 1.2f, r + 1.2f);
        SetHighColor(StateBadgeColor(state_));
        FillEllipse(c, r, r);
    }

private:
    int32 side_;
    BBitmap* bitmap_ = nullptr;
    int32_t state_ = kVmStateStopped;
};

class ShimView : public BView {
public:
    ShimView(uint32_t wid, BRect frame, BeCallbacks cb)
        : BView(frame, "rsl_surface", B_FOLLOW_ALL, B_WILL_DRAW | B_FRAME_EVENTS | B_NAVIGABLE),
          wid_(wid),
          cb_(cb) {
        SetViewColor(B_TRANSPARENT_COLOR);
        AllocateBitmap(static_cast<uint32_t>(frame.IntegerWidth() + 1),
                       static_cast<uint32_t>(frame.IntegerHeight() + 1));
    }

    ~ShimView() override {
        if (bitmap_ != nullptr && Window() != nullptr) Sync();
        ReleaseBitmap();
    }

    void ApplyFrame(uint32_t buf_w, uint32_t buf_h, uint32_t dx, uint32_t dy,
                    uint32_t dw, uint32_t dh, uint32_t src_stride,
                    const uint8_t* pixels, size_t pixel_len) {
        if (buf_w == 0 || buf_h == 0 || buf_w > kMaxDim || buf_h > kMaxDim) return;
        if (dw == 0 || dh == 0 || pixels == nullptr) return;
        if (static_cast<uint64_t>(dx) + dw > buf_w
            || static_cast<uint64_t>(dy) + dh > buf_h) {
            return;
        }
        uint64_t copy_bytes64 = static_cast<uint64_t>(dw) * 4ULL;
        if (copy_bytes64 == 0 || src_stride < copy_bytes64) return;
        uint64_t req_src_bytes = static_cast<uint64_t>(dh - 1) * static_cast<uint64_t>(src_stride)
            + copy_bytes64;
        if (req_src_bytes > static_cast<uint64_t>(pixel_len)) return;

        if (bitmap_ == nullptr || buf_w != bmp_w_ || buf_h != bmp_h_) {
            AllocateBitmap(buf_w, buf_h);
        }
        if (bitmap_ == nullptr) return;
        if (static_cast<uint64_t>(dx) + dw > bmp_w_
            || static_cast<uint64_t>(dy) + dh > bmp_h_) {
            return;
        }
        uint8_t* dst_base = static_cast<uint8_t*>(bitmap_->Bits());
        int32 dst_bpr_i32 = bitmap_->BytesPerRow();
        int32 dst_bits_len_i32 = bitmap_->BitsLength();
        if (dst_base == nullptr || dst_bpr_i32 <= 0 || dst_bits_len_i32 <= 0) return;

        uint64_t dst_bpr = static_cast<uint64_t>(dst_bpr_i32);
        uint64_t dst_bits_len = static_cast<uint64_t>(dst_bits_len_i32);
        uint64_t max_dst_end = static_cast<uint64_t>(dy + dh - 1) * dst_bpr
            + static_cast<uint64_t>(dx) * 4ULL + copy_bytes64;
        if (max_dst_end > dst_bits_len) return;

        size_t copy_bytes = static_cast<size_t>(copy_bytes64);
        uint64_t total_copy64 = copy_bytes64 * static_cast<uint64_t>(dh);
        if (dx == 0 && dw == bmp_w_ && static_cast<uint64_t>(src_stride) == dst_bpr
            && copy_bytes64 == static_cast<uint64_t>(src_stride)
            && total_copy64 <= static_cast<uint64_t>(pixel_len)) {
            uint8_t* dst_row = dst_base + static_cast<size_t>(static_cast<uint64_t>(dy) * dst_bpr);
            std::memcpy(dst_row, pixels, static_cast<size_t>(total_copy64));
        } else {
            for (uint32_t row = 0; row < dh; ++row) {
                uint64_t src_off = static_cast<uint64_t>(row) * static_cast<uint64_t>(src_stride);
                if (src_off + copy_bytes64 > static_cast<uint64_t>(pixel_len)) break;
                uint64_t dst_off = static_cast<uint64_t>(dy + row) * dst_bpr
                    + static_cast<uint64_t>(dx) * 4ULL;
                if (dst_off + copy_bytes64 > dst_bits_len) break;
                std::memcpy(dst_base + static_cast<size_t>(dst_off),
                            pixels + static_cast<size_t>(src_off), copy_bytes);
            }
        }
        BRect dirty(static_cast<float>(dx), static_cast<float>(dy),
                    static_cast<float>(dx + dw - 1), static_cast<float>(dy + dh - 1));
        DrawBitmapAsync(bitmap_, dirty, dirty);
        Flush();
    }

    void Draw(BRect updateRect) override {
        if (bitmap_ != nullptr) {
            BRect bmp_bounds = bitmap_->Bounds();
            BRect draw_rect = updateRect & bmp_bounds;
            if (draw_rect.IsValid()) {
                DrawBitmap(bitmap_, draw_rect, draw_rect);
            }
            // Fill any exposed right/bottom strips when the host window is resized faster
            // than the Linux client commits a matching buffer (prevents trailing window borders).
            SetHighColor(32, 32, 36);
            if (updateRect.right > bmp_bounds.right) {
                BRect right_strip(std::max(updateRect.left, bmp_bounds.right + 1.0f),
                                  updateRect.top, updateRect.right, updateRect.bottom);
                if (right_strip.IsValid()) FillRect(right_strip);
            }
            if (updateRect.bottom > bmp_bounds.bottom) {
                BRect bottom_strip(updateRect.left,
                                   std::max(updateRect.top, bmp_bounds.bottom + 1.0f),
                                   std::min(updateRect.right, bmp_bounds.right),
                                   updateRect.bottom);
                if (bottom_strip.IsValid()) FillRect(bottom_strip);
            }
        } else {
            SetHighColor(32, 32, 36);
            FillRect(updateRect);
        }
    }

    void MouseMoved(BPoint where, uint32 transit, const BMessage*) override {
        if (transit == B_ENTERED_VIEW) {
            cb_.on_pointer(cb_.user_data, wid_, kPtrEnter, where.x, where.y);
        } else if (transit == B_EXITED_VIEW) {
            cb_.on_pointer(cb_.user_data, wid_, kPtrLeave, where.x, where.y);
        } else if (transit == B_INSIDE_VIEW) {
            cb_.on_pointer(cb_.user_data, wid_, kPtrMotion, where.x, where.y);
        }
    }

    void MouseDown(BPoint where) override {
        MakeFocus(true);
        BMessage* cur = Window() ? Window()->CurrentMessage() : nullptr;
        int32 buttons = B_PRIMARY_MOUSE_BUTTON;
        if (cur != nullptr) cur->FindInt32("buttons", &buttons);
        uint32_t prev = buttons_down_;
        uint32_t now = static_cast<uint32_t>(buttons);
        buttons_down_ = now;
        cb_.on_pointer(cb_.user_data, wid_, kPtrMotion, where.x, where.y);
        EmitButtons(prev, now);
    }

    void MouseUp(BPoint) override {
        BMessage* cur = Window() ? Window()->CurrentMessage() : nullptr;
        int32 buttons = 0;
        if (cur != nullptr) cur->FindInt32("buttons", &buttons);
        uint32_t prev = buttons_down_;
        uint32_t now = static_cast<uint32_t>(buttons);
        buttons_down_ = now;
        EmitButtons(prev, now);
    }

    void MessageReceived(BMessage* msg) override {
        switch (msg->what) {
            case B_MOUSE_WHEEL_CHANGED: {
                float dx = 0.0f, dy = 0.0f;
                msg->FindFloat("be:wheel_delta_x", &dx);
                msg->FindFloat("be:wheel_delta_y", &dy);
                cb_.on_pointer(cb_.user_data, wid_, kPtrWheel, dx * 15.0f, dy * 15.0f);
                return;
            }
            case B_SIMPLE_DATA: {
                if (cb_.on_file_drop != nullptr) {
                    BPoint drop_pt(0.0f, 0.0f);
                    if (msg->WasDropped()) {
                        drop_pt = ConvertFromScreen(msg->DropPoint());
                    }
                    std::string paths;
                    entry_ref ref;
                    for (int32 i = 0; i < 64 && msg->FindRef("refs", i, &ref) == B_OK; ++i) {
                        BPath p(&ref);
                        if (p.InitCheck() == B_OK && p.Path() != nullptr) {
                            if (!paths.empty()) paths.push_back('\n');
                            paths.append(p.Path());
                        }
                    }
                    if (!paths.empty()) {
                        cb_.on_file_drop(cb_.user_data, wid_, drop_pt.x, drop_pt.y, paths.c_str());
                    }
                }
                return;
            }
            case B_KEY_DOWN:
            case B_KEY_UP:
            case B_UNMAPPED_KEY_DOWN:
            case B_UNMAPPED_KEY_UP: {
                int32 repeat_count = 0;
                bool pressed = (msg->what == B_KEY_DOWN || msg->what == B_UNMAPPED_KEY_DOWN);
                if (pressed && msg->FindInt32("be:key_repeat", &repeat_count) == B_OK
                    && repeat_count > 0) {
                    return;
                }
                int32 raw_key = 0, raw_mods = 0;
                msg->FindInt32("key", &raw_key);
                msg->FindInt32("modifiers", &raw_mods);
                const char* utf8 = nullptr;
                size_t utf8_len = 0;
                char raw_char_buf[2] = {0, 0};
                if (msg->FindString("bytes", &utf8) == B_OK && utf8 != nullptr) {
                    utf8_len = std::strlen(utf8);
                } else {
                    int32 raw_ch = 0;
                    if (msg->FindInt32("raw_char", &raw_ch) == B_OK && raw_ch > 0 && raw_ch <= 0x7f) {
                        raw_char_buf[0] = static_cast<char>(raw_ch);
                        utf8 = raw_char_buf;
                        utf8_len = 1;
                    }
                }
                cb_.on_key(cb_.user_data, wid_, raw_key, static_cast<uint32_t>(raw_mods),
                           pressed ? 1 : 0, utf8, utf8_len);
                return;
            }
            default:
                BView::MessageReceived(msg);
        }
    }

private:
    void ReleaseBitmap() {
        if (bitmap_ != nullptr) {
            delete bitmap_;
            bitmap_ = nullptr;
        }
        if (bmp_bytes_ > 0) {
            gTotalBitmapBytes.fetch_sub(bmp_bytes_, std::memory_order_acq_rel);
            bmp_bytes_ = 0;
        }
        bmp_w_ = 0;
        bmp_h_ = 0;
    }

    void AllocateBitmap(uint32_t w, uint32_t h) {
        if (bitmap_ != nullptr && Window() != nullptr) Sync();
        ReleaseBitmap();
        if (w == 0 || h == 0 || w > kMaxDim || h > kMaxDim) return;
        size_t need = static_cast<size_t>(w) * static_cast<size_t>(h) * 4u;
        size_t prev = gTotalBitmapBytes.load(std::memory_order_acquire);
        while (true) {
            if (need > kMaxTotalBitmapBytes || prev > kMaxTotalBitmapBytes - need) {
                return;
            }
            if (gTotalBitmapBytes.compare_exchange_weak(
                    prev, prev + need, std::memory_order_acq_rel, std::memory_order_acquire)) {
                break;
            }
        }
        BRect bounds(0, 0, static_cast<float>(w - 1), static_cast<float>(h - 1));
        bitmap_ = new BBitmap(bounds, B_RGB32);
        if (bitmap_->InitCheck() != B_OK || bitmap_->Bits() == nullptr || bitmap_->BitsLength() <= 0) {
            delete bitmap_;
            bitmap_ = nullptr;
            gTotalBitmapBytes.fetch_sub(need, std::memory_order_acq_rel);
            return;
        }
        std::memset(bitmap_->Bits(), 0x20, static_cast<size_t>(bitmap_->BitsLength()));
        bmp_w_ = w;
        bmp_h_ = h;
        bmp_bytes_ = need;
    }

    void EmitButtons(uint32_t prev, uint32_t now) {
        constexpr uint32_t kMasks[3] = {
            B_PRIMARY_MOUSE_BUTTON,
            B_SECONDARY_MOUSE_BUTTON,
            B_TERTIARY_MOUSE_BUTTON,
        };
        for (uint32_t m : kMasks) {
            bool was = (prev & m) != 0;
            bool is = (now & m) != 0;
            if (was != is) {
                cb_.on_button(cb_.user_data, wid_, m, is ? 1 : 0);
            }
        }
    }

    uint32_t wid_;
    BeCallbacks cb_;
    BBitmap* bitmap_ = nullptr;
    uint32_t bmp_w_ = 0;
    uint32_t bmp_h_ = 0;
    size_t bmp_bytes_ = 0;
    uint32_t buttons_down_ = 0;
};

class ShimApp;

class ShimWindow : public BWindow {
public:
    ShimWindow(ShimApp* app, uint32_t wid, uint32_t w, uint32_t h, const char* title, BeCallbacks cb)
        : BWindow(InitialFrame(wid, w, h),
                  (title != nullptr && title[0] != '\0') ? title : "Linux App",
                  B_TITLED_WINDOW, B_ASYNCHRONOUS_CONTROLS),
          app_(app),
          wid_(wid),
          cb_(cb) {
        view_ = new ShimView(wid_, Bounds(), cb_);
        AddChild(view_);
        view_->MakeFocus(true);
    }

    ShimView* SurfaceView() const { return view_; }
    void AllowClose() { force_close_ = true; }

    void FrameResized(float newW, float newH) override {
        cb_.on_configure(cb_.user_data, wid_,
                         static_cast<uint32_t>(std::max(1.0f, newW + 1.0f)),
                         static_cast<uint32_t>(std::max(1.0f, newH + 1.0f)),
                         IsActive() ? 1 : 0);
    }

    void WindowActivated(bool active) override;

    bool QuitRequested() override;

private:
    static BRect InitialFrame(uint32_t wid, uint32_t width, uint32_t height) {
        BScreen screen(B_MAIN_SCREEN_ID);
        BRect sf = screen.Frame();
        uint32_t max_w = kMaxDim, max_h = kMaxDim;
        if (sf.IsValid()) {
            max_w = static_cast<uint32_t>(std::max(320.0f, sf.Width() - 60.0f));
            max_h = static_cast<uint32_t>(std::max(240.0f, sf.Height() - 88.0f));
        }
        uint32_t w = std::clamp(width, 64u, max_w);
        uint32_t h = std::clamp(height, 64u, max_h);
        float ox = 40.0f + static_cast<float>((wid % 6u) * 28u);
        float oy = 36.0f + static_cast<float>((wid % 6u) * 28u);
        if (sf.IsValid()) {
            if (ox + static_cast<float>(w) > sf.right - 8.0f) {
                ox = std::max(8.0f, sf.right - static_cast<float>(w) - 8.0f);
            }
            if (oy + static_cast<float>(h) > sf.bottom - 8.0f) {
                oy = std::max(32.0f, sf.bottom - static_cast<float>(h) - 8.0f);
            }
        }
        return BRect(ox, oy, ox + static_cast<float>(w - 1), oy + static_cast<float>(h - 1));
    }

    ShimApp* app_;
    uint32_t wid_;
    BeCallbacks cb_;
    ShimView* view_ = nullptr;
    bool force_close_ = false;
};

class ConfigPopupWindow : public BWindow {
public:
    ConfigPopupWindow(ShimApp* app, BeCallbacks cb, const OwnedVmStatus& initial,
                      BPoint anchorPt, bool initial_cli_busy,
                      const std::string& initial_activity)
        : BWindow(BRect(100, 100, 520, 480), "RSL Linux VM",
                  B_TITLED_WINDOW_LOOK, B_NORMAL_WINDOW_FEEL,
                  B_NOT_RESIZABLE | B_NOT_ZOOMABLE | B_AUTO_UPDATE_SIZE_LIMITS
                      | B_ASYNCHRONOUS_CONTROLS | B_CLOSE_ON_ESCAPE),
          app_(app),
          cb_(cb),
          cli_busy_(initial_cli_busy) {
        // Query host RAM and CPU limits for safe slider bounds.
        system_info sys{};
        max_mem_mib_ = 8192;
        max_cpus_ = 8;
        if (get_system_info(&sys) == B_OK) {
            uint64_t host_mib =
                (static_cast<uint64_t>(sys.max_pages) * B_PAGE_SIZE) / (1024ULL * 1024ULL);
            uint64_t cap = std::clamp<uint64_t>((host_mib * 3) / 4, 512, 32768);
            cap = (cap / 128) * 128;
            max_mem_mib_ = static_cast<uint32_t>(std::max<uint64_t>(512, cap));
            max_cpus_ = std::clamp<uint32_t>(static_cast<uint32_t>(sys.cpu_count), 1u, 15u);
        }
        if (initial.memory_mib > max_mem_mib_) {
            max_mem_mib_ = ((initial.memory_mib + 127) / 128) * 128;
        }
        if (initial.cpus > max_cpus_) {
            max_cpus_ = std::min<uint32_t>(initial.cpus, 15u);
        }

        // Header banner: HVIF icon + title + live state string.
        icon_view_ = new RslIconView(40);
        auto* title_view = new BStringView("title", "Renku Subsystem for Linux");
        title_view->SetFont(be_bold_font);
        status_view_ = new BStringView("status", "Status: Stopped");

        // Distribution selector dropdown.
        distro_menu_ = new BPopUpMenu("(default)");
        distro_field_ = new BMenuField("distro_field", "Distribution:", distro_menu_);

        // VM Lifecycle buttons.
        start_btn_ = new BButton("start", "Start", new BMessage(kMsgPopStart));
        pause_btn_ = new BButton("pause", "Pause", new BMessage(kMsgPopPause));
        restart_btn_ = new BButton("restart", "Restart", new BMessage(kMsgPopRestart));
        stop_btn_ = new BButton("stop", "Stop", new BMessage(kMsgPopStop));

        // Resources BBox.
        auto* res_box = new BBox("resources_box");
        res_box->SetLabel("Resources");

        int32 min_mem_step = 2;  // 256 MiB
        int32 max_mem_step = std::max<int32>(4, static_cast<int32>(max_mem_mib_ / 128));
        mem_slider_ = new BSlider("mem_slider", "Memory: 2048 MiB",
                                  new BMessage(kMsgPopMemChanged),
                                  min_mem_step, max_mem_step, B_HORIZONTAL);
        mem_slider_->SetModificationMessage(new BMessage(kMsgPopMemChanged));
        mem_slider_->SetHashMarks(B_HASH_MARKS_BOTTOM);
        mem_slider_->SetHashMarkCount(std::min<int32>(9, max_mem_step - min_mem_step + 1));
        BString max_mem_lbl;
        max_mem_lbl.SetToFormat("%" B_PRIu32 " MiB", max_mem_mib_);
        mem_slider_->SetLimitLabels("256 MiB", max_mem_lbl.String());
        mem_slider_->SetExplicitMinSize(BSize(340.0f, B_SIZE_UNSET));

        cpu_slider_ = new BSlider("cpu_slider", "CPU Cores: 2",
                                  new BMessage(kMsgPopCpuChanged),
                                  1, static_cast<int32>(max_cpus_), B_HORIZONTAL);
        cpu_slider_->SetModificationMessage(new BMessage(kMsgPopCpuChanged));
        cpu_slider_->SetHashMarks(B_HASH_MARKS_BOTTOM);
        cpu_slider_->SetHashMarkCount(static_cast<int32>(std::min<uint32_t>(max_cpus_, 8u)));
        BString max_cpu_lbl;
        max_cpu_lbl.SetToFormat("%" B_PRIu32, max_cpus_);
        cpu_slider_->SetLimitLabels("1", max_cpu_lbl.String());

        idle_ctrl_ = new BTextControl("idle_ctrl", "Idle auto-shutdown (sec, 0 = off):",
                                      "0", new BMessage(kMsgPopFieldEdited));
        idle_ctrl_->SetModificationMessage(new BMessage(kMsgPopFieldEdited));

        float pad = be_control_look->DefaultItemSpacing();
        BLayoutBuilder::Group<>(res_box, B_VERTICAL, pad * 0.7f)
            .SetInsets(pad, pad * 2.0f, pad, pad)
            .Add(mem_slider_)
            .Add(cpu_slider_)
            .Add(idle_ctrl_);

        // Devices & Integration BBox.
        auto* dev_box = new BBox("devices_box");
        dev_box->SetLabel("Devices & Integration");

        net_cb_ = new BCheckBox("net_cb", "User-mode networking",
                                new BMessage(kMsgPopFieldEdited));
        balloon_cb_ = new BCheckBox("balloon_cb", "VirtIO memory balloon",
                                    new BMessage(kMsgPopFieldEdited));
        share_cb_ = new BCheckBox("share_cb", "Share host /boot drive",
                                  new BMessage(kMsgPopFieldEdited));
        gui_cb_ = new BCheckBox("gui_cb", "GUI window bridge",
                                new BMessage(kMsgPopFieldEdited));
        audio_cb_ = new BCheckBox("audio_cb", "Audio & microphone",
                                  new BMessage(kMsgPopFieldEdited));
        webcam_cb_ = new BCheckBox("webcam_cb", "Webcam passthrough",
                                   new BMessage(kMsgPopFieldEdited));
        gpu_3d_cb_ = new BCheckBox("gpu_3d_cb", "3D acceleration (VirGL)",
                                   new BMessage(kMsgPopFieldEdited));
        docker_cb_ = new BCheckBox("docker_cb", "Docker engine",
                                   new BMessage(kMsgPopFieldEdited));

        BLayoutBuilder::Grid<>(dev_box, pad, pad * 0.5f)
            .SetInsets(pad, pad * 2.0f, pad, pad)
            .Add(net_cb_, 0, 0)
            .Add(balloon_cb_, 1, 0)
            .Add(share_cb_, 0, 1)
            .Add(gui_cb_, 1, 1)
            .Add(audio_cb_, 0, 2)
            .Add(webcam_cb_, 1, 2)
            .Add(gpu_3d_cb_, 0, 3)
            .Add(docker_cb_, 1, 3);

        // Notice / disk info line.
        notice_view_ = new BStringView("notice", "");
        notice_view_->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));

        // Bottom actions.
        save_btn_ = new BButton("save", "Save", new BMessage(kMsgPopSave));
        apply_btn_ = new BButton("apply", "Apply & Restart", new BMessage(kMsgPopApply));
        close_btn_ = new BButton("close", "Close", new BMessage(kMsgPopClose));

        // Tab 1: Configuration
        auto* config_tab = new BView("Configuration", B_WILL_DRAW);
        config_tab->SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
        BLayoutBuilder::Group<>(config_tab, B_VERTICAL, pad)
            .SetInsets(pad)
            .Add(distro_field_)
            .AddGroup(B_HORIZONTAL, pad * 0.7f)
                .Add(start_btn_)
                .Add(pause_btn_)
                .Add(restart_btn_)
                .Add(stop_btn_)
            .End()
            .Add(res_box)
            .Add(dev_box)
            .Add(notice_view_)
            .AddGroup(B_HORIZONTAL, pad * 0.7f)
                .AddGlue()
                .Add(save_btn_)
                .Add(apply_btn_)
            .End();

        // Tab 2: Routes (clickable *.rsl.local endpoints opening default browser)
        auto* routes_tab = new BView("Routes", B_WILL_DRAW);
        routes_tab->SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
        auto* routes_hint = new BStringView(
            "routes_hint",
            "Click any active *.rsl.local endpoint to open it in your default browser:");
        routes_list_ = new BListView("routes_list", B_SINGLE_SELECTION_LIST);
        routes_list_->SetSelectionMessage(new BMessage(kMsgPopRouteClicked));
        routes_list_->SetExplicitMinSize(BSize(360.0f, 180.0f));
        auto* routes_scroll = new BScrollView(
            "routes_scroll", routes_list_, 0, false, true, B_FANCY_BORDER);
        BLayoutBuilder::Group<>(routes_tab, B_VERTICAL, pad * 0.7f)
            .SetInsets(pad)
            .Add(routes_hint)
            .Add(routes_scroll, 1.0f);

        // Tab 3: Snapshots & Disk compaction
        auto* snaps_tab = new BView("Snapshots", B_WILL_DRAW);
        snaps_tab->SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
        disk_usage_view_ = new BStringView("disk_usage", "Disk image: —");
        disk_usage_view_->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));
        compact_btn_ = new BButton("compact_disk", "Compact disk", new BMessage(kMsgPopCompactDisk));
        snap_name_ctrl_ = new BTextControl("snap_name", "New snapshot:", "", nullptr);
        snap_create_btn_ = new BButton("snap_create", "Create", new BMessage(kMsgPopSnapCreate));
        snap_list_ = new BListView("snap_list", B_SINGLE_SELECTION_LIST);
        snap_list_->SetExplicitMinSize(BSize(360.0f, 130.0f));
        auto* snap_scroll = new BScrollView(
            "snap_scroll", snap_list_, 0, false, true, B_FANCY_BORDER);
        snap_restore_btn_ = new BButton("snap_restore", "Restore", new BMessage(kMsgPopSnapRestore));
        snap_delete_btn_ = new BButton("snap_delete", "Delete", new BMessage(kMsgPopSnapDelete));
        auto* snap_refresh_btn = new BButton("snap_refresh", "Refresh", new BMessage(kMsgPopSnapRefresh));
        BLayoutBuilder::Group<>(snaps_tab, B_VERTICAL, pad * 0.7f)
            .SetInsets(pad)
            .AddGroup(B_HORIZONTAL, pad * 0.5f)
                .Add(disk_usage_view_, 1.0f)
                .Add(compact_btn_)
            .End()
            .AddGroup(B_HORIZONTAL, pad * 0.5f)
                .Add(snap_name_ctrl_, 1.0f)
                .Add(snap_create_btn_)
            .End()
            .Add(snap_scroll, 1.0f)
            .AddGroup(B_HORIZONTAL, pad * 0.5f)
                .Add(snap_restore_btn_)
                .Add(snap_delete_btn_)
                .AddGlue()
                .Add(snap_refresh_btn)
            .End();

        // Tab 4: Logs (live boot & feature auto-provisioning log)
        auto* logs_tab = new BView("Logs", B_WILL_DRAW);
        logs_tab->SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
        logs_view_ = new BTextView("logs_view");
        logs_view_->MakeEditable(false);
        logs_view_->SetStylable(false);
        logs_view_->SetExplicitMinSize(BSize(360.0f, 170.0f));
        auto* logs_scroll = new BScrollView(
            "logs_scroll", logs_view_, 0, false, true, B_FANCY_BORDER);
        auto* logs_refresh_btn = new BButton("logs_refresh", "Refresh", new BMessage(kMsgPopLogsRefresh));
        BLayoutBuilder::Group<>(logs_tab, B_VERTICAL, pad * 0.7f)
            .SetInsets(pad)
            .Add(logs_scroll, 1.0f)
            .AddGroup(B_HORIZONTAL, pad * 0.5f)
                .AddGlue()
                .Add(logs_refresh_btn)
            .End();

        tab_view_ = new BTabView("rsl_tabs", B_WIDTH_FROM_LABEL);
        tab_view_->AddTab(config_tab);
        tab_view_->AddTab(routes_tab);
        tab_view_->AddTab(snaps_tab);
        tab_view_->AddTab(logs_tab);

        // Persistent global activity banner visible across all tabs (never overwritten by
        // periodic CPU/RAM telemetry updates).
        activity_view_ = new BStringView("activity", initial_activity.c_str());
        activity_view_->SetFont(be_bold_font);
        activity_view_->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));

        auto* open_term_btn = new BButton("open_term", "Open Terminal", new BMessage(kMsgPopOpenTerm));
        auto* apps_menu = new BPopUpMenu("Install App", false, false);
        for (const char* app : {"chrome", "vscode", "firefox", "dev-tools"}) {
            auto* m = new BMessage(kMsgPopInstallApp);
            m->AddString("app", app);
            apps_menu->AddItem(new BMenuItem(app, m));
        }
        apps_menu->SetTargetForItems(this);
        apps_field_ = new BMenuField("install_app", nullptr, apps_menu);

        BLayoutBuilder::Group<>(this, B_VERTICAL, pad)
            .SetInsets(B_USE_WINDOW_INSETS)
            .AddGroup(B_HORIZONTAL, pad)
                .Add(icon_view_)
                .AddGroup(B_VERTICAL, 2.0f)
                    .Add(title_view)
                    .Add(status_view_)
                .End()
                .AddGlue()
            .End()
            .Add(activity_view_)
            .Add(tab_view_, 1.0f)
            .AddGroup(B_HORIZONTAL, pad * 0.7f)
                .Add(open_term_btn)
                .Add(apps_field_)
                .AddGlue()
                .Add(close_btn_)
            .End();

        routes_list_->SetTarget(this);
        ApplyStatus(initial, true);
        SyncCliControlsEnabled();
        PositionNearAnchor(anchorPt);
    }

    void ApplyStatus(const OwnedVmStatus& st, bool force_controls) {
        current_ = st;
        icon_view_->SetVmState(st.state);

        BString status_txt;
        if (!st.busy_msg.empty()) {
            status_txt.SetToFormat("Status: %s", st.busy_msg.c_str());
        } else {
            status_txt.SetToFormat("Status: %s  (%" B_PRIu32 " MiB, %" B_PRIu32 " %s)",
                                   StateDisplayName(st.state), st.memory_mib, st.cpus,
                                   st.cpus == 1 ? "core" : "cores");
        }
        status_view_->SetText(status_txt.String());

        bool busy = !st.busy_msg.empty();
        RebuildDistroMenu(st.active_distro, st.available_distros, busy || cli_busy_);
        RebuildRoutesList(st.routes_spec);
        RefreshSnapshotsList(st.active_distro);
        RefreshDiskUsage(st.disk_path);
        RefreshLogsView();
        SyncCliControlsEnabled();
        start_btn_->SetEnabled(!busy && st.state == kVmStateStopped);
        pause_btn_->SetLabel(st.state == kVmStatePaused ? "Resume" : "Pause");
        pause_btn_->SetEnabled(!busy && st.state != kVmStateStopped);
        restart_btn_->SetEnabled(!busy && st.state != kVmStateStopped);
        stop_btn_->SetEnabled(!busy && st.state != kVmStateStopped);

        if (force_controls || !dirty_) {
            syncing_controls_ = true;
            uint32_t mem = st.memory_mib > 0 ? st.memory_mib : 2048;
            int32 mem_step = std::clamp<int32>(
                static_cast<int32>((mem + 64) / 128), 2,
                static_cast<int32>(max_mem_mib_ / 128));
            mem_slider_->SetValue(mem_step);
            UpdateMemoryLabel(static_cast<uint32_t>(mem_step) * 128u);

            int32 cpus = std::clamp<int32>(
                static_cast<int32>(st.cpus > 0 ? st.cpus : 1), 1,
                static_cast<int32>(max_cpus_));
            cpu_slider_->SetValue(cpus);
            UpdateCpuLabel(static_cast<uint32_t>(cpus));

            BString idle_str;
            idle_str.SetToFormat("%" B_PRIu64, static_cast<uint64>(st.idle_timeout_secs));
            idle_ctrl_->SetText(idle_str.String());

            net_cb_->SetValue(st.net_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            balloon_cb_->SetValue(st.balloon_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            share_cb_->SetValue(st.share_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            gui_cb_->SetValue(st.gui_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            audio_cb_->SetValue(st.audio_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            webcam_cb_->SetValue(st.webcam_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            gpu_3d_cb_->SetValue(st.gpu_3d_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            docker_cb_->SetValue(st.docker_enabled ? B_CONTROL_ON : B_CONTROL_OFF);
            dirty_ = false;
            syncing_controls_ = false;
        }

        save_btn_->SetEnabled(!busy && dirty_);
        apply_btn_->SetEnabled(!busy && dirty_ && st.state != kVmStateStopped);

        if (!st.notice_msg.empty()) {
            notice_view_->SetText(st.notice_msg.c_str());
        } else if (dirty_ && st.state != kVmStateStopped) {
            notice_view_->SetText("Unsaved changes — click Apply & Restart to activate now.");
        } else if (dirty_) {
            notice_view_->SetText("Unsaved changes — click Save to persist.");
        } else if (!st.disk_path.empty()) {
            BString info;
            info.SetToFormat("Disk: %s", st.disk_path.c_str());
            notice_view_->SetText(info.String());
        } else {
            notice_view_->SetText("");
        }
    }

    void MessageReceived(BMessage* msg) override {
        switch (msg->what) {
            case kMsgPopStart:
                EmitAction(kVmActionStart);
                return;
            case kMsgPopPause:
                EmitAction(current_.state == kVmStatePaused ? kVmActionResume : kVmActionPause);
                return;
            case kMsgPopRestart:
                EmitAction(kVmActionRestart);
                return;
            case kMsgPopStop:
                EmitAction(kVmActionStop);
                return;
            case kMsgPopMemChanged:
                UpdateMemoryLabel(static_cast<uint32_t>(mem_slider_->Value()) * 128u);
                SyncDirtyState();
                return;
            case kMsgPopCpuChanged:
                UpdateCpuLabel(static_cast<uint32_t>(cpu_slider_->Value()));
                SyncDirtyState();
                return;
            case kMsgPopFieldEdited:
                SyncDirtyState();
                return;
            case kMsgPopSave:
                EmitSetConfig(false);
                return;
            case kMsgPopApply:
                EmitSetConfig(true);
                return;
            case kMsgPopClose:
                PostMessage(B_QUIT_REQUESTED);
                return;
            case kMsgPopSelectDistro: {
                const char* name = nullptr;
                if (msg->FindString("distro", &name) == B_OK && name != nullptr && name[0] != '\0'
                    && cb_.on_vm_switch_distro != nullptr) {
                    dirty_ = false;
                    cb_.on_vm_switch_distro(cb_.user_data, name);
                }
                return;
            }
            case kMsgPopAddDistro: {
                const char* kind = nullptr;
                if (msg->FindString("kind", &kind) == B_OK && kind != nullptr && kind[0] != '\0'
                    && cb_.on_rsl_cli_action != nullptr) {
                    if (cli_busy_) {
                        ApplyActivity(true, "Another task is already running — see Logs tab.", 3);
                        return;
                    }
                    BString note;
                    note.SetToFormat("Adding %s distribution... (see Logs tab)", kind);
                    ApplyActivity(true, note.String(), 3);
                    cb_.on_rsl_cli_action(cb_.user_data, "add_distro", kind);
                }
                return;
            }
            case kMsgPopSnapCreate: {
                if (snap_name_ctrl_ != nullptr && cb_.on_rsl_cli_action != nullptr) {
                    if (cli_busy_) {
                        ApplyActivity(true, "Another task is already running — please wait.", -1);
                        return;
                    }
                    const char* raw_name = snap_name_ctrl_->Text();
                    std::string name = raw_name != nullptr ? raw_name : "";
                    while (!name.empty() && (name.front() == ' ' || name.front() == '\t')) {
                        name.erase(name.begin());
                    }
                    while (!name.empty() && (name.back() == ' ' || name.back() == '\t')) {
                        name.pop_back();
                    }
                    if (name.empty()) {
                        ApplyActivity(false, "Enter a snapshot name first (e.g. clean-install).", -1);
                        return;
                    }
                    if (!IsValidCliToken(name)) {
                        ApplyActivity(false, "Invalid snapshot name — use letters, digits, '-', '_' or '.'.", -1);
                        return;
                    }
                    BString note;
                    note.SetToFormat("Creating snapshot '%s'...", name.c_str());
                    ApplyActivity(true, note.String(), -1);
                    cb_.on_rsl_cli_action(cb_.user_data, "snap_create", name.c_str());
                    snap_name_ctrl_->SetText("");
                }
                return;
            }
            case kMsgPopSnapRestore: {
                if (snap_list_ != nullptr && cb_.on_rsl_cli_action != nullptr) {
                    if (cli_busy_) {
                        ApplyActivity(true, "Another task is already running — please wait.", -1);
                        return;
                    }
                    int32 sel = snap_list_->CurrentSelection();
                    if (sel >= 0 && static_cast<size_t>(sel) < snap_names_.size()
                        && !snap_names_[static_cast<size_t>(sel)].empty()) {
                        const std::string& sname = snap_names_[static_cast<size_t>(sel)];
                        BString note;
                        note.SetToFormat("Restoring snapshot '%s'...", sname.c_str());
                        ApplyActivity(true, note.String(), -1);
                        cb_.on_rsl_cli_action(cb_.user_data, "snap_restore", sname.c_str());
                    } else {
                        ApplyActivity(false, "Select a snapshot from the list first.", -1);
                    }
                }
                return;
            }
            case kMsgPopSnapDelete: {
                if (snap_list_ != nullptr && cb_.on_rsl_cli_action != nullptr) {
                    if (cli_busy_) {
                        ApplyActivity(true, "Another task is already running — please wait.", -1);
                        return;
                    }
                    int32 sel = snap_list_->CurrentSelection();
                    if (sel >= 0 && static_cast<size_t>(sel) < snap_names_.size()
                        && !snap_names_[static_cast<size_t>(sel)].empty()) {
                        const std::string& sname = snap_names_[static_cast<size_t>(sel)];
                        BString note;
                        note.SetToFormat("Deleting snapshot '%s'...", sname.c_str());
                        ApplyActivity(true, note.String(), -1);
                        cb_.on_rsl_cli_action(cb_.user_data, "snap_delete", sname.c_str());
                    } else {
                        ApplyActivity(false, "Select a snapshot from the list first.", -1);
                    }
                }
                return;
            }
            case kMsgPopSnapRefresh: {
                last_snap_distro_.clear();
                RefreshSnapshotsList(current_.active_distro);
                RefreshDiskUsage(current_.disk_path);
                if (!cli_busy_) {
                    ApplyActivity(false, "Snapshots & disk usage refreshed.", -1);
                }
                return;
            }
            case kMsgPopCompactDisk: {
                if (cb_.on_rsl_cli_action != nullptr) {
                    if (cli_busy_) {
                        ApplyActivity(true, "Another task is already running — please wait.", -1);
                        return;
                    }
                    ApplyActivity(true, "Compacting VM disk (fstrim)...", -1);
                    cb_.on_rsl_cli_action(cb_.user_data, "compact", "root");
                }
                return;
            }
            case kMsgPopOpenTerm: {
                if (cb_.on_rsl_cli_action != nullptr) {
                    if (!cli_busy_) {
                        ApplyActivity(false, "Opening RSL Terminal...", -1);
                    }
                    cb_.on_rsl_cli_action(cb_.user_data, "open_terminal", "rsl");
                }
                return;
            }
            case kMsgPopLogsRefresh: {
                last_logs_text_.clear();
                RefreshLogsView();
                return;
            }
            case kMsgPopInstallApp: {
                const char* app = nullptr;
                if (msg->FindString("app", &app) == B_OK && app != nullptr && app[0] != '\0'
                    && cb_.on_rsl_cli_action != nullptr) {
                    if (cli_busy_) {
                        ApplyActivity(true, "Another task is already running — see Logs tab.", 3);
                        return;
                    }
                    BString note;
                    note.SetToFormat("Installing %s... (live output in Logs tab)", app);
                    ApplyActivity(true, note.String(), 3);
                    cb_.on_rsl_cli_action(cb_.user_data, "install_app", app);
                }
                return;
            }
            case kMsgPopActivity: {
                bool busy = false;
                msg->FindBool("busy", &busy);
                const char* txt = nullptr;
                std::string text;
                if (msg->FindString("text", &txt) == B_OK && txt != nullptr) {
                    text = txt;
                }
                int32 switch_tab = -1;
                msg->FindInt32("switch_tab", &switch_tab);
                ApplyActivity(busy, text, switch_tab);
                return;
            }
            case kMsgPopRouteClicked: {
                if (routes_list_ != nullptr) {
                    int32 sel = routes_list_->CurrentSelection();
                    if (sel >= 0 && static_cast<size_t>(sel) < route_urls_.size()) {
                        const std::string& url = route_urls_[static_cast<size_t>(sel)];
                        if (!url.empty() && cb_.on_open_url != nullptr) {
                            if (!cli_busy_) {
                                BString note;
                                note.SetToFormat("Opening %s in browser...", url.c_str());
                                ApplyActivity(false, note.String(), -1);
                            }
                            cb_.on_open_url(cb_.user_data, url.c_str());
                        }
                    }
                    routes_list_->DeselectAll();
                }
                return;
            }
            case kMsgPopUpdate: {
                OwnedVmStatus snap;
                msg->FindInt32("state", &snap.state);
                msg->FindUInt32("memory_mib", &snap.memory_mib);
                msg->FindUInt32("cpus", &snap.cpus);
                uint64 idle = 0;
                if (msg->FindUInt64("idle", &idle) == B_OK) snap.idle_timeout_secs = idle;
                msg->FindBool("net", &snap.net_enabled);
                msg->FindBool("balloon", &snap.balloon_enabled);
                msg->FindBool("share", &snap.share_enabled);
                msg->FindBool("gui", &snap.gui_enabled);
                msg->FindBool("audio", &snap.audio_enabled);
                msg->FindBool("webcam", &snap.webcam_enabled);
                msg->FindBool("gpu_3d", &snap.gpu_3d_enabled);
                msg->FindBool("docker", &snap.docker_enabled);
                const char* s = nullptr;
                if (msg->FindString("disk", &s) == B_OK && s != nullptr) snap.disk_path = s;
                if (msg->FindString("kernel", &s) == B_OK && s != nullptr) snap.kernel_path = s;
                if (msg->FindString("busy", &s) == B_OK && s != nullptr) snap.busy_msg = s;
                if (msg->FindString("notice", &s) == B_OK && s != nullptr) snap.notice_msg = s;
                if (msg->FindString("active_distro", &s) == B_OK && s != nullptr) {
                    snap.active_distro = s;
                }
                if (msg->FindString("available_distros", &s) == B_OK && s != nullptr) {
                    snap.available_distros = s;
                }
                if (msg->FindString("routes_spec", &s) == B_OK && s != nullptr) {
                    snap.routes_spec = s;
                }
                bool distro_changed = (snap.active_distro != current_.active_distro);
                ApplyStatus(snap, distro_changed);
                return;
            }
            default:
                BWindow::MessageReceived(msg);
        }
    }

    bool QuitRequested() override;

private:
    void PositionNearAnchor(BPoint anchorPt) {
        Layout(true);
        BScreen screen(B_MAIN_SCREEN_ID);
        BRect sf = screen.Frame();
        if (!sf.IsValid()) {
            MoveTo(100.0f, 80.0f);
            return;
        }

        BSize minSz = GetLayout() != nullptr ? GetLayout()->MinSize() : BSize(420, 380);
        float max_w = std::max(420.0f, sf.Width() - 48.0f);
        float max_h = std::max(360.0f, sf.Height() - 96.0f);
        float w = std::clamp(minSz.width, 400.0f, max_w);
        float h = std::clamp(minSz.height, 340.0f, max_h);
        ResizeTo(w, h);

        BDeskbar deskbar;
        BRect df = deskbar.Frame();
        bool has_deskbar = df.IsValid() && df.Width() > 0.0f && df.Height() > 0.0f;

        // Default anchor: right next to the Deskbar tray when no explicit click point was given.
        BPoint anchor = anchorPt;
        if (anchor.x < 0.0f || anchor.y < 0.0f) {
            if (has_deskbar) {
                anchor = BPoint(df.right - 24.0f, (df.top + df.bottom) * 0.5f);
            } else {
                anchor = BPoint(sf.right - 24.0f, sf.top + 24.0f);
            }
        }

        bool bottom_half = anchor.y > (sf.top + sf.bottom) * 0.5f;
        bool right_half = anchor.x > (sf.left + sf.right) * 0.5f;

        float x = right_half ? (anchor.x - w) : (anchor.x + 12.0f);
        float bottom_limit = sf.bottom - 16.0f;
        if (has_deskbar && df.top > (sf.top + sf.bottom) * 0.5f) {
            bottom_limit = std::min(bottom_limit, df.top - 12.0f);
        }
        float y = bottom_half ? (bottom_limit - h) : (anchor.y + 28.0f);

        if (x < sf.left + 12.0f) x = sf.left + 12.0f;
        if (x + w > sf.right - 12.0f) x = std::max(sf.left + 12.0f, sf.right - w - 12.0f);
        if (y + h > bottom_limit) y = std::max(sf.top + 32.0f, bottom_limit - h);
        if (y < sf.top + 32.0f) y = sf.top + 32.0f;
        MoveTo(x, y);
    }

    void UpdateMemoryLabel(uint32_t mib) {
        BString lbl;
        lbl.SetToFormat("Memory: %" B_PRIu32 " MiB", mib);
        mem_slider_->SetLabel(lbl.String());
    }

    void UpdateCpuLabel(uint32_t cpus) {
        BString lbl;
        lbl.SetToFormat("CPU Cores: %" B_PRIu32, cpus);
        cpu_slider_->SetLabel(lbl.String());
    }

    uint64_t ParseIdleText() const {
        const char* idle_txt = idle_ctrl_->Text();
        if (idle_txt == nullptr || idle_txt[0] == '\0') return 0;
        char* endp = nullptr;
        unsigned long long v = std::strtoull(idle_txt, &endp, 10);
        return (endp != idle_txt) ? static_cast<uint64_t>(v) : current_.idle_timeout_secs;
    }

    void SyncDirtyState() {
        if (syncing_controls_) return;
        uint32_t cur_mem = current_.memory_mib > 0 ? current_.memory_mib : 2048;
        int32 expected_mem_step = std::clamp<int32>(
            static_cast<int32>((cur_mem + 64) / 128), 2,
            static_cast<int32>(max_mem_mib_ / 128));
        int32 expected_cpus = std::clamp<int32>(
            static_cast<int32>(current_.cpus > 0 ? current_.cpus : 1), 1,
            static_cast<int32>(max_cpus_));

        bool changed = (mem_slider_->Value() != expected_mem_step)
            || (cpu_slider_->Value() != expected_cpus)
            || (ParseIdleText() != current_.idle_timeout_secs)
            || ((net_cb_->Value() == B_CONTROL_ON) != current_.net_enabled)
            || ((balloon_cb_->Value() == B_CONTROL_ON) != current_.balloon_enabled)
            || ((share_cb_->Value() == B_CONTROL_ON) != current_.share_enabled)
            || ((gui_cb_->Value() == B_CONTROL_ON) != current_.gui_enabled)
            || ((audio_cb_->Value() == B_CONTROL_ON) != current_.audio_enabled)
            || ((webcam_cb_->Value() == B_CONTROL_ON) != current_.webcam_enabled)
            || ((gpu_3d_cb_->Value() == B_CONTROL_ON) != current_.gpu_3d_enabled)
            || ((docker_cb_->Value() == B_CONTROL_ON) != current_.docker_enabled);

        dirty_ = changed;
        bool busy = !current_.busy_msg.empty();
        save_btn_->SetEnabled(!busy && dirty_);
        apply_btn_->SetEnabled(!busy && dirty_ && current_.state != kVmStateStopped);
        if (dirty_ && current_.state != kVmStateStopped) {
            notice_view_->SetText("Unsaved changes — click Apply & Restart to activate now.");
        } else if (dirty_) {
            notice_view_->SetText("Unsaved changes — click Save to persist.");
        } else if (!current_.notice_msg.empty()) {
            notice_view_->SetText(current_.notice_msg.c_str());
        } else if (!current_.disk_path.empty()) {
            BString info;
            info.SetToFormat("Disk: %s", current_.disk_path.c_str());
            notice_view_->SetText(info.String());
        } else {
            notice_view_->SetText("");
        }
    }

    void EmitAction(int32_t action) {
        if (cb_.on_vm_action != nullptr) {
            cb_.on_vm_action(cb_.user_data, action);
        }
    }

    void EmitSetConfig(bool restart_if_running) {
        if (cb_.on_vm_set_config == nullptr) return;
        BeVmConfigEdit edit{};
        edit.memory_mib = static_cast<uint32_t>(std::max<int32>(2, mem_slider_->Value())) * 128u;
        edit.cpus = static_cast<uint32_t>(std::max<int32>(1, cpu_slider_->Value()));
        const char* idle_txt = idle_ctrl_->Text();
        if (idle_txt != nullptr && idle_txt[0] != '\0') {
            char* endp = nullptr;
            unsigned long long v = std::strtoull(idle_txt, &endp, 10);
            if (endp != idle_txt) {
                edit.idle_timeout_secs = static_cast<uint64_t>(v);
            }
        }
        edit.net_enabled = (net_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        edit.balloon_enabled = (balloon_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        edit.share_enabled = (share_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        edit.gui_enabled = (gui_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        edit.audio_enabled = (audio_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        edit.webcam_enabled = (webcam_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        edit.gpu_3d_enabled = (gpu_3d_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        edit.docker_enabled = (docker_cb_->Value() == B_CONTROL_ON) ? 1 : 0;
        dirty_ = false;
        cb_.on_vm_set_config(cb_.user_data, &edit, restart_if_running ? 1 : 0);
    }

    ShimApp* app_;
    BeCallbacks cb_;
    OwnedVmStatus current_;
    uint32_t max_mem_mib_ = 8192;
    uint32_t max_cpus_ = 8;
    bool dirty_ = false;
    bool syncing_controls_ = false;

    void RebuildDistroMenu(const std::string& active, const std::string& avail, bool busy) {
        if (distro_menu_ == nullptr || distro_field_ == nullptr) return;
        distro_field_->SetEnabled(!busy && !avail.empty());
        if (avail == last_avail_distros_ && active == last_active_distro_) {
            // Re-sync the marked item in case a failed SwitchDistro left the user's
            // clicked item marked in BPopUpMenu while the daemon kept `active`.
            BMenuItem* marked = distro_menu_->FindMarked();
            if (!active.empty() && (marked == nullptr || active != marked->Label())) {
                for (int32 i = 0; i < distro_menu_->CountItems(); ++i) {
                    BMenuItem* it = distro_menu_->ItemAt(i);
                    if (it != nullptr) {
                        it->SetMarked(active == it->Label());
                    }
                }
            }
            return;
        }
        last_avail_distros_ = avail;
        last_active_distro_ = active;

        while (distro_menu_->CountItems() > 0) {
            delete distro_menu_->RemoveItem(static_cast<int32>(0));
        }

        if (avail.empty()) {
            const char* lbl = active.empty() ? "(custom disk)" : active.c_str();
            auto* item = new BMenuItem(lbl, nullptr);
            item->SetMarked(true);
            distro_menu_->AddItem(item);
            return;
        }

        size_t pos = 0;
        bool any_marked = false;
        while (pos <= avail.size()) {
            size_t nl = avail.find('\n', pos);
            std::string name =
                (nl == std::string::npos) ? avail.substr(pos) : avail.substr(pos, nl - pos);
            if (!name.empty()) {
                auto* m = new BMessage(kMsgPopSelectDistro);
                m->AddString("distro", name.c_str());
                auto* item = new BMenuItem(name.c_str(), m);
                if (name == active) {
                    item->SetMarked(true);
                    any_marked = true;
                }
                distro_menu_->AddItem(item);
            }
            if (nl == std::string::npos) break;
            pos = nl + 1;
        }
        if (!any_marked && distro_menu_->CountItems() > 0) {
            distro_menu_->ItemAt(0)->SetMarked(true);
        }
        distro_menu_->AddSeparatorItem();
        auto* add_menu = new BMenu("Add distribution");
        for (const char* kind : {"ubuntu", "alpine", "debian", "fedora"}) {
            auto* m = new BMessage(kMsgPopAddDistro);
            m->AddString("kind", kind);
            add_menu->AddItem(new BMenuItem(kind, m));
        }
        add_menu->SetTargetForItems(this);
        distro_menu_->AddItem(add_menu);
        distro_menu_->SetTargetForItems(this);
    }

    void RefreshSnapshotsList(const std::string& active_distro) {
        if (snap_list_ == nullptr) return;
        std::string distro = active_distro.empty() ? "ubuntu" : active_distro;
        std::string dir_path = "/boot/home/config/settings/rsl/snapshots/" + distro;
        std::vector<std::string> found;
        if (DIR* d = opendir(dir_path.c_str())) {
            while (struct dirent* ent = readdir(d)) {
                std::string name(ent->d_name);
                if (name.size() > 6 && name.compare(name.size() - 6, 6, ".qcow2") == 0) {
                    found.push_back(name.substr(0, name.size() - 6));
                }
            }
            closedir(d);
        }
        std::sort(found.begin(), found.end());
        if (distro == last_snap_distro_ && found == snap_names_ && snap_list_->CountItems() > 0) {
            return;
        }
        last_snap_distro_ = distro;
        while (snap_list_->CountItems() > 0) {
            delete snap_list_->RemoveItem(static_cast<int32>(0));
        }
        snap_names_.clear();
        if (found.empty()) {
            auto* empty_item = new BStringItem("No snapshots yet — enter a name above and click Create.");
            empty_item->SetEnabled(false);
            snap_list_->AddItem(empty_item);
            snap_names_.push_back("");
            return;
        }
        for (const auto& s : found) {
            snap_list_->AddItem(new BStringItem(s.c_str()));
            snap_names_.push_back(s);
        }
    }

    void RefreshDiskUsage(const std::string& disk_path) {
        if (disk_usage_view_ == nullptr || disk_path.empty()) return;
        struct stat st {};
        if (stat(disk_path.c_str(), &st) == 0 && st.st_size >= 0) {
            uint64_t mib = static_cast<uint64_t>(st.st_size) / (1024ULL * 1024ULL);
            BString txt;
            txt.SetToFormat("Disk image: %" B_PRIu64 " MiB (thin QCOW2)", mib);
            disk_usage_view_->SetText(txt.String());
        }
    }

    static bool IsValidCliToken(const std::string& s) {
        if (s.empty() || s.size() > 64 || s[0] == '.' || s.find("..") != std::string::npos) {
            return false;
        }
        for (unsigned char c : s) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                  || c == '-' || c == '_' || c == '.')) {
                return false;
            }
        }
        return true;
    }

    void SyncCliControlsEnabled() {
        bool vm_busy = !current_.busy_msg.empty();
        bool locked = vm_busy || cli_busy_;
        if (apps_field_ != nullptr) apps_field_->SetEnabled(!cli_busy_);
        if (compact_btn_ != nullptr) compact_btn_->SetEnabled(!locked);
        if (snap_create_btn_ != nullptr) snap_create_btn_->SetEnabled(!locked);
        if (snap_restore_btn_ != nullptr) snap_restore_btn_->SetEnabled(!locked);
        if (snap_delete_btn_ != nullptr) snap_delete_btn_->SetEnabled(!locked);
        if (distro_field_ != nullptr) {
            distro_field_->SetEnabled(!locked && !current_.available_distros.empty());
        }
    }

    void ApplyActivity(bool busy, const std::string& text, int32_t switch_tab) {
        cli_busy_ = busy;
        if (activity_view_ != nullptr) {
            activity_view_->SetText(text.c_str());
        }
        SyncCliControlsEnabled();
        if (switch_tab >= 0 && tab_view_ != nullptr && switch_tab < tab_view_->CountTabs()) {
            tab_view_->Select(switch_tab);
        }
        last_snap_distro_.clear();
        RefreshSnapshotsList(current_.active_distro);
        RefreshDiskUsage(current_.disk_path);
        RefreshLogsView();
    }

    void RefreshLogsView() {
        if (logs_view_ == nullptr) return;
        std::string text;
        if (FILE* f = fopen("/boot/home/config/settings/rsl/provision.log", "rb")) {
            constexpr long kMaxTailBytes = 16384;
            bool truncated = false;
            if (fseek(f, 0, SEEK_END) == 0) {
                long sz = ftell(f);
                if (sz > kMaxTailBytes) {
                    fseek(f, -kMaxTailBytes, SEEK_END);
                    truncated = true;
                } else {
                    fseek(f, 0, SEEK_SET);
                }
            }
            char buf[kMaxTailBytes + 1];
            size_t n = fread(buf, 1, kMaxTailBytes, f);
            buf[n] = '\0';
            text.assign(buf, n);
            fclose(f);
            if (truncated) {
                size_t nl = text.find('\n');
                if (nl != std::string::npos && nl + 1 < text.size()) {
                    text.erase(0, nl + 1);
                }
            }
        }
        if (text.empty()) {
            text = "No provisioning logs yet — start the VM, toggle a feature, or install an app to see live output.";
        }
        if (text != last_logs_text_) {
            last_logs_text_ = text;
            logs_view_->SetText(text.c_str());
            logs_view_->ScrollToOffset(logs_view_->TextLength());
        }
    }

    void RebuildRoutesList(const std::string& routes_spec) {
        if (routes_list_ == nullptr) return;
        if (routes_spec == last_routes_spec_ && routes_list_->CountItems() > 0) return;
        last_routes_spec_ = routes_spec;

        while (routes_list_->CountItems() > 0) {
            delete routes_list_->RemoveItem(static_cast<int32>(0));
        }
        route_urls_.clear();

        if (routes_spec.empty()) {
            auto* empty_item = new BStringItem("No active routes — start a VM or container service.");
            empty_item->SetEnabled(false);
            routes_list_->AddItem(empty_item);
            route_urls_.push_back("");
            return;
        }

        size_t pos = 0;
        while (pos <= routes_spec.size()) {
            size_t nl = routes_spec.find('\n', pos);
            std::string line = (nl == std::string::npos)
                                   ? routes_spec.substr(pos)
                                   : routes_spec.substr(pos, nl - pos);
            if (!line.empty()) {
                size_t tab = line.find('\t');
                std::string label = (tab == std::string::npos) ? line : line.substr(0, tab);
                std::string url = (tab == std::string::npos) ? line : line.substr(tab + 1);
                routes_list_->AddItem(new BStringItem(label.c_str()));
                route_urls_.push_back(std::move(url));
            }
            if (nl == std::string::npos) break;
            pos = nl + 1;
        }
    }

    RslIconView* icon_view_ = nullptr;
    BStringView* status_view_ = nullptr;
    BStringView* activity_view_ = nullptr;
    BTabView* tab_view_ = nullptr;
    BButton* compact_btn_ = nullptr;
    BMenuField* apps_field_ = nullptr;
    bool cli_busy_ = false;
    BPopUpMenu* distro_menu_ = nullptr;
    BMenuField* distro_field_ = nullptr;
    std::string last_active_distro_;
    std::string last_avail_distros_;
    BListView* routes_list_ = nullptr;
    std::string last_routes_spec_;
    std::vector<std::string> route_urls_;
    BTextControl* snap_name_ctrl_ = nullptr;
    BButton* snap_create_btn_ = nullptr;
    BButton* snap_restore_btn_ = nullptr;
    BButton* snap_delete_btn_ = nullptr;
    BListView* snap_list_ = nullptr;
    std::vector<std::string> snap_names_;
    std::string last_snap_distro_;
    BStringView* disk_usage_view_ = nullptr;
    BTextView* logs_view_ = nullptr;
    std::string last_logs_text_;
    BButton* start_btn_ = nullptr;
    BButton* pause_btn_ = nullptr;
    BButton* restart_btn_ = nullptr;
    BButton* stop_btn_ = nullptr;
    BSlider* mem_slider_ = nullptr;
    BSlider* cpu_slider_ = nullptr;
    BTextControl* idle_ctrl_ = nullptr;
    BCheckBox* net_cb_ = nullptr;
    BCheckBox* balloon_cb_ = nullptr;
    BCheckBox* share_cb_ = nullptr;
    BCheckBox* gui_cb_ = nullptr;
    BCheckBox* audio_cb_ = nullptr;
    BCheckBox* webcam_cb_ = nullptr;
    BCheckBox* gpu_3d_cb_ = nullptr;
    BCheckBox* docker_cb_ = nullptr;
    BStringView* notice_view_ = nullptr;
    BButton* save_btn_ = nullptr;
    BButton* apply_btn_ = nullptr;
    BButton* close_btn_ = nullptr;
};

class ShimApp : public BApplication {
public:
    explicit ShimApp(BeCallbacks cb)
        : BApplication(kRslGuiSignature), cb_(cb) {}

    ~ShimApp() override {
        RemoveFromDeskbar();
        CloseConfigPopup();
        StopClipboardWatch();
        DestroyAllWindows();
    }

    void ReadyToRun() override {
        // Ensure our own binary's HVIF icon & MIME info are registered for Tracker.
        image_info self_img{};
        int32 cookie = 0;
        if (get_next_image_info(B_CURRENT_TEAM, &cookie, &self_img) == B_OK) {
            update_mime_info(self_img.name, 0, 1, B_UPDATE_MIME_INFO_FORCE_KEEP_TYPE);
        }

        uint32_t sw = 1920, sh = 1080;
        BScreen screen(B_MAIN_SCREEN_ID);
        BRect f = screen.Frame();
        if (f.IsValid()) {
            sw = static_cast<uint32_t>(std::max(640.0f, f.Width() + 1.0f));
            sh = static_cast<uint32_t>(std::max(480.0f, f.Height() + 1.0f));
        }
        if (be_clipboard != nullptr && be_clipboard->StartWatching(BMessenger(this)) == B_OK) {
            watching_clipboard_ = true;
        }
        cb_.on_ready(cb_.user_data, sw, sh);
    }

    void RequestAppQuit() {
        allow_app_quit_.store(true, std::memory_order_release);
        PostMessage(B_QUIT_REQUESTED);
    }

    bool QuitRequested() override {
        // When Deskbar's "Close all" sends B_QUIT_REQUESTED to this team while Linux
        // windows are open, close the Linux windows cleanly instead of killing the
        // persistent background tray host.
        if (!allow_app_quit_.load(std::memory_order_acquire)) {
            std::vector<BMessenger> open;
            {
                std::lock_guard<std::mutex> lock(win_mu_);
                open.reserve(windows_.size());
                for (const auto& kv : windows_) {
                    open.push_back(kv.second);
                }
            }
            if (!open.empty()) {
                for (auto& msgr : open) {
                    msgr.SendMessage(B_QUIT_REQUESTED);
                }
                return false;
            }
        }
        UpdateDeskbarTeamEntry("", nullptr);
        RemoveFromDeskbar();
        CloseConfigPopup();
        StopClipboardWatch();
        DestroyAllWindows();
        return true;
    }

    void MessageReceived(BMessage* msg) override {
        switch (msg->what) {
            case B_KEY_MAP_LOADED:
                cb_.on_keymap_changed(cb_.user_data);
                return;
            case B_CLIPBOARD_CHANGED:
                cb_.on_clipboard_changed(cb_.user_data);
                return;
            case kMsgTrayRegister: {
                BMessenger tray;
                if (msg->FindMessenger("tray", &tray) == B_OK && tray.IsValid()) {
                    OwnedVmStatus snap;
                    {
                        std::lock_guard<std::mutex> lock(tray_mu_);
                        tray_messenger_ = tray;
                        has_tray_messenger_ = true;
                        snap = last_status_;
                    }
                    PushStatusToTray(tray, snap);
                }
                return;
            }
            case kMsgToggleConfigPopup: {
                BPoint where(-1.0f, -1.0f);
                msg->FindPoint("where", &where);
                if (cb_.on_tray_toggle_popup != nullptr) {
                    cb_.on_tray_toggle_popup(cb_.user_data, where.x, where.y);
                }
                return;
            }
            case kMsgVmAction: {
                int32 action = -1;
                if (msg->FindInt32("action", &action) == B_OK && cb_.on_vm_action != nullptr) {
                    cb_.on_vm_action(cb_.user_data, action);
                }
                return;
            }
            default:
                BApplication::MessageReceived(msg);
        }
    }

    void InstallInDeskbar(const char* tray_addon_path) {
        if (tray_addon_path == nullptr || tray_addon_path[0] == '\0') return;
        update_mime_info(tray_addon_path, 0, 1, B_UPDATE_MIME_INFO_FORCE_UPDATE_ALL);
        create_app_meta_mime(tray_addon_path, 0, 1, 1);

        BDeskbar deskbar;
        if (!deskbar.IsRunning()) return;
        if (deskbar.HasItem(kRslTrayReplicantName)) {
            deskbar_installed_ = true;
            return;
        }
        entry_ref ref;
        if (get_ref_for_path(tray_addon_path, &ref) == B_OK) {
            if (deskbar.AddItem(&ref) == B_OK) {
                deskbar_installed_ = true;
            }
        }
    }

    void RemoveFromDeskbar() {
        if (!deskbar_installed_) return;
        deskbar_installed_ = false;
        BDeskbar deskbar;
        if (deskbar.IsRunning() && deskbar.HasItem(kRslTrayReplicantName)) {
            deskbar.RemoveItem(kRslTrayReplicantName);
        }
    }

    void UpdateVmStatus(const BeVmStatus* raw) {
        OwnedVmStatus snap = OwnedVmStatus::FromC(raw);
        BMessenger tray;
        bool send_tray = false;
        {
            std::lock_guard<std::mutex> lock(tray_mu_);
            last_status_ = snap;
            if (has_tray_messenger_ && tray_messenger_.IsValid()) {
                tray = tray_messenger_;
                send_tray = true;
            }
        }
        if (send_tray) {
            PushStatusToTray(tray, snap);
        }

        BMessenger popup_msgr;
        bool send_popup = false;
        {
            std::lock_guard<std::mutex> lock(popup_mu_);
            if (has_popup_messenger_ && popup_messenger_.IsValid()) {
                popup_msgr = popup_messenger_;
                send_popup = true;
            }
        }
        if (send_popup) {
            BMessage upd(kMsgPopUpdate);
            upd.AddInt32("state", snap.state);
            upd.AddUInt32("memory_mib", snap.memory_mib);
            upd.AddUInt32("cpus", snap.cpus);
            upd.AddUInt64("idle", snap.idle_timeout_secs);
            upd.AddBool("net", snap.net_enabled);
            upd.AddBool("balloon", snap.balloon_enabled);
            upd.AddBool("share", snap.share_enabled);
            upd.AddBool("gui", snap.gui_enabled);
            upd.AddBool("audio", snap.audio_enabled);
            upd.AddBool("webcam", snap.webcam_enabled);
            upd.AddBool("gpu_3d", snap.gpu_3d_enabled);
            upd.AddBool("docker", snap.docker_enabled);
            upd.AddString("disk", snap.disk_path.c_str());
            upd.AddString("kernel", snap.kernel_path.c_str());
            upd.AddString("busy", snap.busy_msg.c_str());
            upd.AddString("notice", snap.notice_msg.c_str());
            upd.AddString("active_distro", snap.active_distro.c_str());
            upd.AddString("available_distros", snap.available_distros.c_str());
            upd.AddString("routes_spec", snap.routes_spec.c_str());
            popup_msgr.SendMessage(&upd);
        }
    }

    void ToggleConfigPopup(float screen_x, float screen_y, const BeVmStatus* raw) {
        OwnedVmStatus snap = OwnedVmStatus::FromC(raw);
        {
            std::lock_guard<std::mutex> lock(tray_mu_);
            last_status_ = snap;
        }

        BMessenger existing_msgr;
        bool has_existing = false;
        {
            std::lock_guard<std::mutex> lock(popup_mu_);
            if (has_popup_messenger_ && popup_messenger_.IsValid()) {
                existing_msgr = popup_messenger_;
                has_existing = true;
            }
        }
        if (has_existing) {
            // Toggle closed if already open (safe kernel-port message, zero UAF risk).
            existing_msgr.SendMessage(B_QUIT_REQUESTED);
            return;
        }

        bool init_cli_busy = false;
        std::string init_activity;
        {
            std::lock_guard<std::mutex> lock(popup_mu_);
            init_cli_busy = last_activity_busy_;
            init_activity = last_activity_msg_;
        }

        auto* popup = new ConfigPopupWindow(this, cb_, snap, BPoint(screen_x, screen_y),
                                            init_cli_busy, init_activity);
        {
            std::lock_guard<std::mutex> lock(popup_mu_);
            config_popup_ = popup;
            popup_messenger_ = BMessenger(popup);
            has_popup_messenger_ = true;
        }
        popup->Show();
    }

    void SetPopupActivity(bool busy, const char* text, int32_t switch_tab) {
        std::string msg_str = (text != nullptr) ? text : "";
        BMessenger popup_msgr;
        bool send_popup = false;
        {
            std::lock_guard<std::mutex> lock(popup_mu_);
            last_activity_busy_ = busy;
            last_activity_msg_ = msg_str;
            if (has_popup_messenger_ && popup_messenger_.IsValid()) {
                popup_msgr = popup_messenger_;
                send_popup = true;
            }
        }
        if (send_popup) {
            BMessage act(kMsgPopActivity);
            act.AddBool("busy", busy);
            act.AddString("text", msg_str.c_str());
            act.AddInt32("switch_tab", switch_tab);
            popup_msgr.SendMessage(&act);
        }
    }

    void ForgetConfigPopup(ConfigPopupWindow* expected) {
        std::lock_guard<std::mutex> lock(popup_mu_);
        if (config_popup_ == expected) {
            config_popup_ = nullptr;
            popup_messenger_ = BMessenger();
            has_popup_messenger_ = false;
        }
    }

    void CloseConfigPopup() {
        BMessenger msgr;
        bool has_msgr = false;
        {
            std::lock_guard<std::mutex> lock(popup_mu_);
            config_popup_ = nullptr;
            if (has_popup_messenger_ && popup_messenger_.IsValid()) {
                msgr = popup_messenger_;
                has_msgr = true;
            }
            popup_messenger_ = BMessenger();
            has_popup_messenger_ = false;
        }
        if (has_msgr && msgr.LockTarget()) {
            // Synchronously quit the popup looper so no popup thread can invoke `cb_`
            // after `~ShimApp()` frees `CallbackContext`.
            BLooper* looper = nullptr;
            auto* popup = dynamic_cast<ConfigPopupWindow*>(msgr.Target(&looper));
            if (popup != nullptr) {
                popup->Quit();
            } else if (looper != nullptr) {
                looper->Unlock();
            }
        }
    }

    void CreateWindow(uint32_t wid, uint32_t w, uint32_t h, const char* title) {
        if (wid == 0) return;
        DestroyWindow(wid);
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            if (windows_.size() >= kMaxWindows) return;
        }
        const char* safe_title = (title != nullptr && title[0] != '\0') ? title : "Linux App";
        auto* win = new ShimWindow(this, wid, w, h, safe_title, cb_);
        BMessenger msgr(win);
        bool inserted = false;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            if (windows_.size() < kMaxWindows) {
                windows_[wid] = msgr;
                window_titles_[wid] = safe_title;
                focused_wid_ = wid;
                inserted = true;
            }
        }
        if (!inserted) {
            win->AllowClose();
            win->Quit();
            return;
        }
        win->Show();
        SyncDeskbarTaskbar();
    }

    void ForgetWindow(uint32_t wid, ShimWindow* expected) {
        bool erased = false;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            auto it = windows_.find(wid);
            if (it != windows_.end()) {
                BLooper* looper = nullptr;
                it->second.Target(&looper);
                if (looper == expected || !it->second.IsValid()) {
                    windows_.erase(it);
                    window_titles_.erase(wid);
                    window_icons_.erase(wid);
                    if (focused_wid_ == wid) {
                        focused_wid_ = windows_.empty() ? 0 : windows_.begin()->first;
                    }
                    erased = true;
                }
            }
        }
        if (erased) SyncDeskbarTaskbar();
    }

    void NoteWindowFocused(uint32_t wid) {
        bool changed = false;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            if (windows_.find(wid) != windows_.end() && focused_wid_ != wid) {
                focused_wid_ = wid;
                changed = true;
            }
        }
        if (changed) SyncDeskbarTaskbar();
    }

    void SetWindowTitle(uint32_t wid, const char* title) {
        const char* safe_title = (title != nullptr && title[0] != '\0') ? title : "Linux App";
        BMessenger msgr;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            auto it = windows_.find(wid);
            if (it == windows_.end()) return;
            msgr = it->second;
            window_titles_[wid] = safe_title;
        }
        if (msgr.LockTarget()) {
            BLooper* looper = nullptr;
            auto* win = dynamic_cast<ShimWindow*>(msgr.Target(&looper));
            if (win != nullptr) {
                win->SetTitle(safe_title);
            }
            if (looper != nullptr) looper->Unlock();
        }
        SyncDeskbarTaskbar();
    }

    void SetWindowIcon(uint32_t wid, const uint8_t* png_bytes, size_t png_len) {
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            if (windows_.find(wid) == windows_.end()) return;
        }
        WindowIconData decoded;
        if (!DecodePngToIcon(png_bytes, png_len, &decoded)) return;
        bool updated = false;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            if (windows_.find(wid) != windows_.end()) {
                window_icons_[wid] = std::move(decoded);
                updated = true;
            }
        }
        if (updated) SyncDeskbarTaskbar();
    }

    void BlitWindow(uint32_t wid, uint32_t buf_w, uint32_t buf_h, uint32_t dx, uint32_t dy,
                    uint32_t dw, uint32_t dh, uint32_t stride,
                    const uint8_t* pixels, size_t pixel_len) {
        BMessenger msgr;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            auto it = windows_.find(wid);
            if (it == windows_.end()) return;
            msgr = it->second;
        }
        if (msgr.LockTarget()) {
            BLooper* looper = nullptr;
            auto* win = dynamic_cast<ShimWindow*>(msgr.Target(&looper));
            if (win != nullptr && win->SurfaceView() != nullptr) {
                win->SurfaceView()->ApplyFrame(
                    buf_w, buf_h, dx, dy, dw, dh, stride, pixels, pixel_len);
            }
            if (looper != nullptr) looper->Unlock();
        }
    }

    void DestroyWindow(uint32_t wid) {
        BMessenger msgr;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            auto it = windows_.find(wid);
            if (it == windows_.end()) return;
            msgr = it->second;
            windows_.erase(it);
            window_titles_.erase(wid);
            window_icons_.erase(wid);
        }
        if (msgr.LockTarget()) {
            BLooper* looper = nullptr;
            auto* win = dynamic_cast<ShimWindow*>(msgr.Target(&looper));
            if (win != nullptr) {
                win->AllowClose();
                win->Quit();
            } else if (looper != nullptr) {
                looper->Unlock();
            }
        }
        SyncDeskbarTaskbar();
    }

    void DestroyAllWindows() {
        std::unordered_map<uint32_t, BMessenger> copy;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            copy.swap(windows_);
            window_titles_.clear();
            window_icons_.clear();
        }
        for (auto& kv : copy) {
            if (kv.second.LockTarget()) {
                BLooper* looper = nullptr;
                auto* win = dynamic_cast<ShimWindow*>(kv.second.Target(&looper));
                if (win != nullptr) {
                    win->AllowClose();
                    win->Quit();
                } else if (looper != nullptr) {
                    looper->Unlock();
                }
            }
        }
        SyncDeskbarTaskbar();
    }

private:
    static std::string ExtractAppLabel(const std::string& title) {
        if (title.empty() || title == "Linux App") return "Linux Apps";
        const std::string sep = " - ";
        size_t pos = title.rfind(sep);
        std::string label = (pos != std::string::npos && pos + sep.size() < title.size())
            ? title.substr(pos + sep.size())
            : title;
        while (!label.empty() && (label.front() == ' ' || label.front() == '\t')) {
            label.erase(label.begin());
        }
        while (!label.empty() && (label.back() == ' ' || label.back() == '\t')) {
            label.pop_back();
        }
        if (label.empty()) return "Linux Apps";
        if (label.size() > 48) label.resize(48);
        return label;
    }

    void SyncDeskbarTaskbar() {
        std::string desired;
        WindowIconData desired_icon;
        bool has_icon = false;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            if (!windows_.empty()) {
                // Prefer the currently focused Linux window's app name and icon so
                // switching between concurrent Linux apps (e.g. Chrome + VS Code)
                // updates the Deskbar taskbar label & RGBA icon live instead of
                // losing the icon under a generic "Linux Apps" placeholder.
                uint32_t primary_wid = (focused_wid_ != 0 && windows_.find(focused_wid_) != windows_.end())
                                           ? focused_wid_
                                           : windows_.begin()->first;
                auto tit = window_titles_.find(primary_wid);
                desired = ExtractAppLabel(tit != window_titles_.end() ? tit->second : "");
                if (desired.empty()) desired = "Linux Apps";

                auto iit = window_icons_.find(primary_wid);
                if (iit != window_icons_.end()) {
                    desired_icon = iit->second;
                    has_icon = true;
                } else {
                    for (const auto& kv : windows_) {
                        auto it = window_icons_.find(kv.first);
                        if (it != window_icons_.end()) {
                            desired_icon = it->second;
                            has_icon = true;
                            break;
                        }
                    }
                }
            }
        }
        UpdateDeskbarTeamEntry(desired, has_icon ? &desired_icon : nullptr);
    }

    void UpdateDeskbarTeamEntry(const std::string& desired_label,
                                const WindowIconData* desired_icon) {
        std::lock_guard<std::mutex> lock(taskbar_mu_);
        const uint64_t desired_hash = (desired_icon != nullptr) ? desired_icon->hash : 0;
        if (desired_label == taskbar_label_ && desired_hash == taskbar_icon_hash_) return;

        app_info info{};
        if (GetAppInfo(&info) != B_OK) return;

        BMessenger deskbar("application/x-vnd.Be-TSKB");
        if (!deskbar.IsValid()) return;

        if (!taskbar_label_.empty()) {
            BMessage quit_msg(B_SOME_APP_QUIT);
            quit_msg.AddInt32("be:team", info.team);
            deskbar.SendMessage(&quit_msg);
        }
        if (!desired_label.empty()) {
            entry_ref ref = info.ref;
            ref.set_name(desired_label.c_str());
            BMessage launch_msg(B_SOME_APP_LAUNCHED);
            launch_msg.AddInt32("be:team", info.team);
            launch_msg.AddInt32("be:flags", static_cast<int32>(B_SINGLE_LAUNCH));
            launch_msg.AddString("be:signature", info.signature);
            launch_msg.AddRef("be:ref", &ref);
            if (desired_icon != nullptr && desired_icon->width > 0 && desired_icon->height > 0
                && !desired_icon->bgra.empty()) {
                launch_msg.AddInt32("be:icon_width", desired_icon->width);
                launch_msg.AddInt32("be:icon_height", desired_icon->height);
                launch_msg.AddData("be:icon_rgba", B_RAW_TYPE,
                                   desired_icon->bgra.data(), desired_icon->bgra.size());
            }
            deskbar.SendMessage(&launch_msg);
        }
        taskbar_label_ = desired_label;
        taskbar_icon_hash_ = desired_hash;
    }

    static void PushStatusToTray(BMessenger& tray, const OwnedVmStatus& snap) {
        BMessage st(kMsgTrayStatus);
        st.AddInt32("state", snap.state);
        st.AddUInt32("memory_mib", snap.memory_mib);
        st.AddUInt32("cpus", snap.cpus);
        tray.SendMessage(&st);
    }

    void StopClipboardWatch() {
        if (watching_clipboard_ && be_clipboard != nullptr) {
            be_clipboard->StopWatching(BMessenger(this));
            watching_clipboard_ = false;
        }
    }

    BeCallbacks cb_;
    std::mutex win_mu_;
    std::unordered_map<uint32_t, BMessenger> windows_;
    std::unordered_map<uint32_t, std::string> window_titles_;
    std::unordered_map<uint32_t, WindowIconData> window_icons_;
    uint32_t focused_wid_ = 0;
    std::mutex taskbar_mu_;
    std::string taskbar_label_;
    uint64_t taskbar_icon_hash_ = 0;
    std::atomic<bool> allow_app_quit_{false};
    std::mutex popup_mu_;
    ConfigPopupWindow* config_popup_ = nullptr;
    BMessenger popup_messenger_;
    bool has_popup_messenger_ = false;
    bool last_activity_busy_ = false;
    std::string last_activity_msg_;
    std::mutex tray_mu_;
    BMessenger tray_messenger_;
    bool has_tray_messenger_ = false;
    OwnedVmStatus last_status_;
    bool watching_clipboard_ = false;
    bool deskbar_installed_ = false;
};

void ShimWindow::WindowActivated(bool active) {
    if (active) {
        cb_.on_keymap_changed(cb_.user_data);
        if (app_ != nullptr) app_->NoteWindowFocused(wid_);
    }
    BRect b = Bounds();
    cb_.on_configure(cb_.user_data, wid_,
                     static_cast<uint32_t>(std::max(1.0f, b.Width() + 1.0f)),
                     static_cast<uint32_t>(std::max(1.0f, b.Height() + 1.0f)),
                     active ? 1 : 0);
}

bool ShimWindow::QuitRequested() {
    if (force_close_) return true;
    if (cb_.on_close_req(cb_.user_data, wid_) != 0) {
        if (app_ != nullptr) app_->ForgetWindow(wid_, this);
        return true;
    }
    return false;
}

bool ConfigPopupWindow::QuitRequested() {
    if (app_ != nullptr) app_->ForgetConfigPopup(this);
    return true;
}

class RslAudioPlayer {
public:
    static constexpr size_t kRingSize = 192 * 1024;  // ~1.0s @ 48 kHz stereo S16LE

    RslAudioPlayer() : ring_(kRingSize, 0) {}

    ~RslAudioPlayer() {
        stopping_.store(true, std::memory_order_release);
        std::lock_guard<std::mutex> plock(player_mu_);
        StopPlayerLocked();
    }

    void Configure(uint32_t sample_rate, uint16_t channels) {
        std::lock_guard<std::mutex> plock(player_mu_);
        ConfigureLocked(sample_rate, channels);
    }

    void WritePcm(const uint8_t* data, size_t len) {
        if (data == nullptr || len == 0) return;
        std::lock_guard<std::mutex> plock(player_mu_);
        if (player_ == nullptr) {
            ConfigureLocked(rate_, channels_);
        }
        if (player_ == nullptr) return;

        size_t offset = 0;
        int wait_iters = 0;
        while (offset < len && !stopping_.load(std::memory_order_acquire)) {
            size_t wrote = 0;
            {
                std::lock_guard<std::mutex> lock(mu_);
                size_t avail = kRingSize - count_;
                size_t to_write = std::min(len - offset, avail);
                if (to_write > 0) {
                    size_t first = std::min(to_write, kRingSize - wpos_);
                    std::memcpy(ring_.data() + wpos_, data + offset, first);
                    if (to_write > first) {
                        std::memcpy(ring_.data(), data + offset + first, to_write - first);
                    }
                    wpos_ = (wpos_ + to_write) % kRingSize;
                    count_ += to_write;
                    wrote = to_write;
                }
            }
            if (wrote > 0) {
                offset += wrote;
                wait_iters = 0;
            } else {
                // Pace unthrottled ALSA/raw writers to hardware playback speed without hanging.
                if (++wait_iters > 50) break;
                snooze(5000);
            }
        }
    }

    void Flush() {
        std::lock_guard<std::mutex> plock(player_mu_);
        // Wait briefly for buffered samples to drain (up to 1.2s), then stop to save CPU.
        for (int i = 0; i < 60 && !stopping_.load(std::memory_order_acquire); ++i) {
            size_t rem = 0;
            {
                std::lock_guard<std::mutex> lock(mu_);
                rem = count_;
            }
            if (rem == 0) break;
            snooze(20000);
        }
        StopPlayerLocked();
    }

private:
    // Caller must hold `player_mu_` (and MUST NOT hold `mu_`).
    void ConfigureLocked(uint32_t sample_rate, uint16_t channels) {
        uint32_t rate = std::clamp<uint32_t>(sample_rate, 8000u, 192000u);
        uint16_t ch = (channels == 1) ? 1 : 2;
        if (player_ != nullptr && rate == rate_ && ch == channels_) {
            return;
        }
        StopPlayerLocked();
        {
            std::lock_guard<std::mutex> lock(mu_);
            rpos_ = 0;
            wpos_ = 0;
            count_ = 0;
            rate_ = rate;
            channels_ = ch;
        }
        media_raw_audio_format fmt = media_raw_audio_format::wildcard;
        fmt.frame_rate = static_cast<float>(rate);
        fmt.channel_count = ch;
        fmt.format = media_raw_audio_format::B_AUDIO_SHORT;
        fmt.byte_order = B_MEDIA_LITTLE_ENDIAN;

        auto* p = new BSoundPlayer(&fmt, "RSL Audio", &RslAudioPlayer::PlayCallback, nullptr, this);
        status_t init_err = p->InitCheck();
        if (init_err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BSoundPlayer::InitCheck failed (%d)\n",
                         static_cast<int>(init_err));
            delete p;
            return;
        }
        p->SetVolume(1.0f);
        p->SetHasData(true);
        status_t start_err = p->Start();
        if (start_err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BSoundPlayer::Start failed (%d)\n",
                         static_cast<int>(start_err));
            delete p;
            return;
        }
        player_ = p;
    }

    // Caller must hold `player_mu_` (and MUST NOT hold `mu_` so `Stop` cannot deadlock with `PlayCallback`).
    void StopPlayerLocked() {
        if (player_ != nullptr) {
            player_->Stop(true, true);
            delete player_;
            player_ = nullptr;
        }
    }

    static void PlayCallback(void* cookie, void* buffer, size_t size,
                             const media_raw_audio_format&) {
        auto* self = static_cast<RslAudioPlayer*>(cookie);
        auto* dst = static_cast<uint8_t*>(buffer);
        size_t copied = 0;
        {
            std::lock_guard<std::mutex> lock(self->mu_);
            copied = std::min(size, self->count_);
            if (copied > 0) {
                size_t first = std::min(copied, kRingSize - self->rpos_);
                std::memcpy(dst, self->ring_.data() + self->rpos_, first);
                if (copied > first) {
                    std::memcpy(dst + first, self->ring_.data(), copied - first);
                }
                self->rpos_ = (self->rpos_ + copied) % kRingSize;
                self->count_ -= copied;
            }
        }
        if (copied < size) {
            std::memset(dst + copied, 0, size - copied);
        }
    }

    std::atomic<bool> stopping_{false};
    std::mutex player_mu_;
    BSoundPlayer* player_ = nullptr;
    std::mutex mu_;
    std::vector<uint8_t> ring_;
    size_t rpos_ = 0;
    size_t wpos_ = 0;
    size_t count_ = 0;
    uint32_t rate_ = 48000;
    uint16_t channels_ = 2;
};

// On-demand RenkuOS Media Kit microphone capture backed by BMediaRecorder.
// Captures from BMediaRoster::GetAudioInput() and converts/resamples into
// little-endian S16 PCM in a bounded ring buffer for VirtIO-Snd Stream 1.
class RslAudioRecorder {
public:
    static constexpr size_t kRingSize = 192 * 1024;  // ~1.0s at 48 kHz stereo S16LE

    RslAudioRecorder() : ring_(kRingSize, 0) {}

    ~RslAudioRecorder() {
        Stop();
    }

    bool Start(uint32_t sample_rate, uint16_t channels) {
        std::lock_guard<std::mutex> rlock(recorder_mu_);
        StopLocked();

        {
            std::lock_guard<std::mutex> lock(mu_);
            rpos_ = 0;
            wpos_ = 0;
            count_ = 0;
            target_rate_ = std::clamp<uint32_t>(sample_rate, 8000u, 192000u);
            target_channels_ = (channels == 1) ? 1 : 2;
            resample_pos_ = 0.0;
            prev_l_ = 0.0f;
            prev_r_ = 0.0f;
            stopped_ = false;
        }

        status_t err = B_OK;
        BMediaRoster* roster = BMediaRoster::Roster(&err);
        if (roster == nullptr || err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRoster::Roster failed for mic (%d)\n",
                         static_cast<int>(err));
            return false;
        }

        media_node input_node;
        err = roster->GetAudioInput(&input_node);
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRoster::GetAudioInput failed (%d)\n",
                         static_cast<int>(err));
            return false;
        }

        auto* rec = new BMediaRecorder("RSL Microphone", B_MEDIA_RAW_AUDIO);
        if (rec->InitCheck() != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::InitCheck failed (%d)\n",
                         static_cast<int>(rec->InitCheck()));
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        media_format accepted;
        accepted.type = B_MEDIA_RAW_AUDIO;
        accepted.u.raw_audio = media_raw_audio_format::wildcard;
        rec->SetAcceptedFormat(accepted);

        media_output audio_output;
        int32 out_count = 0;
        err = roster->GetFreeOutputsFor(input_node, &audio_output, 1, &out_count,
                                        B_MEDIA_RAW_AUDIO);
        if (err != B_OK || out_count < 1) {
            std::fprintf(stderr,
                         "rsl-gui: GetFreeOutputsFor audio input failed (%d, count=%d)\n",
                         static_cast<int>(err), static_cast<int>(out_count));
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        media_format record_format;
        record_format.type = B_MEDIA_RAW_AUDIO;
        record_format.u.raw_audio = audio_output.format.u.raw_audio;

        err = rec->SetHooks(&RslAudioRecorder::RecordCallback, nullptr, this);
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::SetHooks failed (%d)\n",
                         static_cast<int>(err));
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        err = rec->Connect(input_node, &audio_output, &record_format);
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::Connect failed (%d)\n",
                         static_cast<int>(err));
            rec->SetHooks(nullptr, nullptr, nullptr);
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        err = rec->Start();
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::Start failed (%d)\n",
                         static_cast<int>(err));
            rec->Disconnect();
            rec->SetHooks(nullptr, nullptr, nullptr);
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        recorder_ = rec;
        input_node_ = input_node;
        has_input_node_ = true;
        return true;
    }

    size_t Read(uint8_t* out, size_t max_len, uint32_t timeout_ms) {
        if (out == nullptr || max_len == 0) return 0;
        std::unique_lock<std::mutex> lock(mu_);
        size_t frame_bytes = static_cast<size_t>(target_channels_) * 2;
        if (count_ < frame_bytes && !stopped_ && timeout_ms > 0) {
            cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [this, frame_bytes]() {
                return stopped_ || count_ >= frame_bytes;
            });
        }
        size_t avail = std::min(max_len, count_);
        avail -= (avail % frame_bytes);
        if (avail == 0) return 0;

        size_t first = std::min(avail, kRingSize - rpos_);
        std::memcpy(out, ring_.data() + rpos_, first);
        if (avail > first) {
            std::memcpy(out + first, ring_.data(), avail - first);
        }
        rpos_ = (rpos_ + avail) % kRingSize;
        count_ -= avail;
        return avail;
    }

    void Stop() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            stopped_ = true;
        }
        cv_.notify_all();
        std::lock_guard<std::mutex> rlock(recorder_mu_);
        StopLocked();
    }

private:
    // Caller must hold `recorder_mu_` and MUST NOT hold `mu_`.
    void StopLocked() {
        if (recorder_ != nullptr) {
            recorder_->Stop(true);
            if (recorder_->IsConnected()) {
                recorder_->Disconnect();
            }
            recorder_->SetHooks(nullptr, nullptr, nullptr);
            delete recorder_;
            recorder_ = nullptr;
        }
        if (has_input_node_) {
            if (BMediaRoster* roster = BMediaRoster::CurrentRoster()) {
                roster->ReleaseNode(input_node_);
            }
            has_input_node_ = false;
        }
    }

    static float ReadSampleF32(const uint8_t* p, uint32_t fmt) {
        switch (fmt) {
            case media_raw_audio_format::B_AUDIO_FLOAT: {
                float v = 0.0f;
                std::memcpy(&v, p, sizeof(v));
                if (!std::isfinite(v)) return 0.0f;
                return std::clamp(v, -1.0f, 1.0f);
            }
            case media_raw_audio_format::B_AUDIO_SHORT: {
                int16_t v = 0;
                std::memcpy(&v, p, sizeof(v));
                return static_cast<float>(v) / 32768.0f;
            }
            case media_raw_audio_format::B_AUDIO_INT: {
                int32_t v = 0;
                std::memcpy(&v, p, sizeof(v));
                return static_cast<float>(v) / 2147483648.0f;
            }
            case media_raw_audio_format::B_AUDIO_UCHAR:
                return (static_cast<float>(p[0]) - 128.0f) / 128.0f;
            case media_raw_audio_format::B_AUDIO_CHAR:
                return static_cast<float>(static_cast<int8_t>(p[0])) / 128.0f;
            default:
                return 0.0f;
        }
    }

    static inline int16_t FloatToS16(float v) {
        float clamped = std::clamp(v, -1.0f, 1.0f);
        return static_cast<int16_t>(std::lround(clamped * 32767.0f));
    }

    static void RecordCallback(void* cookie, bigtime_t, void* data, size_t size,
                               const media_format& format) {
        auto* self = static_cast<RslAudioRecorder*>(cookie);
        if (self == nullptr || data == nullptr || size == 0) return;
        if (format.type != B_MEDIA_RAW_AUDIO) return;

        const media_raw_audio_format& rf = format.u.raw_audio;
        const uint32_t src_ch = rf.channel_count > 0 ? rf.channel_count : 1;
        if (src_ch > 64) return;
        const size_t sample_bytes = rf.format & media_raw_audio_format::B_AUDIO_SIZE_MASK;
        if (sample_bytes == 0 || sample_bytes > 4) return;
        const size_t frame_bytes = sample_bytes * src_ch;
        const size_t num_frames = size / frame_bytes;
        if (num_frames == 0 || num_frames > 192000) return;

        const auto* raw = static_cast<const uint8_t*>(data);
        const double src_rate = rf.frame_rate > 1000.0f ? static_cast<double>(rf.frame_rate) : 48000.0;

        // Decode source frames into stereo float pairs (L, R).
        std::vector<float> src_lr;
        src_lr.resize(num_frames * 2);
        for (size_t i = 0; i < num_frames; ++i) {
            const uint8_t* fp = raw + i * frame_bytes;
            float l = ReadSampleF32(fp, rf.format);
            float r = (src_ch >= 2) ? ReadSampleF32(fp + sample_bytes, rf.format) : l;
            src_lr[i * 2] = l;
            src_lr[i * 2 + 1] = r;
        }

        std::lock_guard<std::mutex> lock(self->mu_);
        if (self->stopped_) return;

        const uint16_t dst_ch = self->target_channels_;
        const double dst_rate = static_cast<double>(self->target_rate_);
        const size_t out_frame_bytes = static_cast<size_t>(dst_ch) * 2;

        auto push_frame = [&](float l, float r) {
            uint8_t buf[4];
            if (dst_ch == 1) {
                int16_t s = FloatToS16((l + r) * 0.5f);
                buf[0] = static_cast<uint8_t>(s & 0xff);
                buf[1] = static_cast<uint8_t>((s >> 8) & 0xff);
            } else {
                int16_t sl = FloatToS16(l);
                int16_t sr = FloatToS16(r);
                buf[0] = static_cast<uint8_t>(sl & 0xff);
                buf[1] = static_cast<uint8_t>((sl >> 8) & 0xff);
                buf[2] = static_cast<uint8_t>(sr & 0xff);
                buf[3] = static_cast<uint8_t>((sr >> 8) & 0xff);
            }
            // Drop oldest frame on overflow so capture latency stays bounded.
            if (self->count_ + out_frame_bytes > kRingSize) {
                size_t drop = (self->count_ + out_frame_bytes) - kRingSize;
                self->rpos_ = (self->rpos_ + drop) % kRingSize;
                self->count_ -= drop;
            }
            for (size_t b = 0; b < out_frame_bytes; ++b) {
                self->ring_[self->wpos_] = buf[b];
                self->wpos_ = (self->wpos_ + 1) % kRingSize;
            }
            self->count_ += out_frame_bytes;
        };

        if (std::fabs(src_rate - dst_rate) < 1.0) {
            for (size_t i = 0; i < num_frames; ++i) {
                push_frame(src_lr[i * 2], src_lr[i * 2 + 1]);
            }
        } else {
            const double step = src_rate / dst_rate;
            double pos = self->resample_pos_;
            while (pos < static_cast<double>(num_frames)) {
                float l0, r0, l1, r1;
                double frac;
                if (pos < 0.0) {
                    l0 = self->prev_l_;
                    r0 = self->prev_r_;
                    l1 = src_lr[0];
                    r1 = src_lr[1];
                    frac = pos + 1.0;
                } else {
                    size_t idx = static_cast<size_t>(pos);
                    frac = pos - static_cast<double>(idx);
                    l0 = src_lr[idx * 2];
                    r0 = src_lr[idx * 2 + 1];
                    if (idx + 1 < num_frames) {
                        l1 = src_lr[(idx + 1) * 2];
                        r1 = src_lr[(idx + 1) * 2 + 1];
                    } else {
                        l1 = l0;
                        r1 = r0;
                    }
                }
                float f = static_cast<float>(frac);
                push_frame(l0 + (l1 - l0) * f, r0 + (r1 - r0) * f);
                pos += step;
            }
            self->resample_pos_ = pos - static_cast<double>(num_frames);
        }
        self->prev_l_ = src_lr[(num_frames - 1) * 2];
        self->prev_r_ = src_lr[(num_frames - 1) * 2 + 1];
        self->cv_.notify_one();
    }

    std::mutex recorder_mu_;
    BMediaRecorder* recorder_ = nullptr;
    media_node input_node_{};
    bool has_input_node_ = false;

    std::mutex mu_;
    std::condition_variable cv_;
    std::vector<uint8_t> ring_;
    size_t rpos_ = 0;
    size_t wpos_ = 0;
    size_t count_ = 0;
    uint32_t target_rate_ = 48000;
    uint16_t target_channels_ = 2;
    double resample_pos_ = 0.0;
    float prev_l_ = 0.0f;
    float prev_r_ = 0.0f;
    bool stopped_ = true;
};

// On-demand RenkuOS Media Kit webcam capture backed by BMediaRecorder.
// Captures from BMediaRoster::GetVideoInput() (FaceTime HD, USB UVC, etc.),
// converts frames to packed YUYV (4:2:2), and holds the newest frame in a
// single-slot mailbox so capture latency never grows unbounded.
class RslVideoRecorder {
public:
    RslVideoRecorder() = default;

    ~RslVideoRecorder() {
        Stop();
    }

    bool Start(uint32_t* out_width, uint32_t* out_height, uint32_t* out_fps) {
        std::lock_guard<std::mutex> rlock(recorder_mu_);
        StopLocked();

        {
            std::lock_guard<std::mutex> lock(mu_);
            latest_frame_.clear();
            width_ = 0;
            height_ = 0;
            fps_ = 30;
            frame_seq_ = 0;
            read_seq_ = 0;
            stopped_ = false;
        }

        status_t err = B_OK;
        BMediaRoster* roster = BMediaRoster::Roster(&err);
        if (roster == nullptr || err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRoster::Roster failed for webcam (%d)\n",
                         static_cast<int>(err));
            return false;
        }

        media_node input_node;
        err = roster->GetVideoInput(&input_node);
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRoster::GetVideoInput failed (%d)\n",
                         static_cast<int>(err));
            return false;
        }

        auto* rec = new BMediaRecorder("RSL Webcam", B_MEDIA_RAW_VIDEO);
        if (rec->InitCheck() != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::InitCheck failed for webcam (%d)\n",
                         static_cast<int>(rec->InitCheck()));
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        media_format accepted;
        accepted.type = B_MEDIA_RAW_VIDEO;
        accepted.u.raw_video = media_raw_video_format::wildcard;
        rec->SetAcceptedFormat(accepted);

        media_output video_output;
        int32 out_count = 0;
        err = roster->GetFreeOutputsFor(input_node, &video_output, 1, &out_count,
                                        B_MEDIA_RAW_VIDEO);
        if (err != B_OK || out_count < 1) {
            std::fprintf(stderr,
                         "rsl-gui: GetFreeOutputsFor video input failed (%d, count=%d)\n",
                         static_cast<int>(err), static_cast<int>(out_count));
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        media_format record_format;
        record_format.type = B_MEDIA_RAW_VIDEO;
        record_format.u.raw_video = video_output.format.u.raw_video;

        err = rec->SetHooks(&RslVideoRecorder::RecordCallback, nullptr, this);
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::SetHooks failed for webcam (%d)\n",
                         static_cast<int>(err));
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        err = rec->Connect(input_node, &video_output, &record_format);
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::Connect failed for webcam (%d)\n",
                         static_cast<int>(err));
            rec->SetHooks(nullptr, nullptr, nullptr);
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        err = rec->Start();
        if (err != B_OK) {
            std::fprintf(stderr, "rsl-gui: BMediaRecorder::Start failed for webcam (%d)\n",
                         static_cast<int>(err));
            rec->Disconnect();
            rec->SetHooks(nullptr, nullptr, nullptr);
            delete rec;
            roster->ReleaseNode(input_node);
            return false;
        }

        const media_raw_video_format& negotiated = rec->Format().u.raw_video;
        uint32_t w = negotiated.display.line_width & ~1u;
        uint32_t h = negotiated.display.line_count;
        uint32_t fps = negotiated.field_rate >= 1.0f
                           ? static_cast<uint32_t>(std::lround(negotiated.field_rate))
                           : 30u;
        fps = std::clamp<uint32_t>(fps, 1u, 120u);

        {
            std::lock_guard<std::mutex> lock(mu_);
            width_ = w;
            height_ = h;
            fps_ = fps;
        }
        if (out_width != nullptr) *out_width = w;
        if (out_height != nullptr) *out_height = h;
        if (out_fps != nullptr) *out_fps = fps;

        recorder_ = rec;
        input_node_ = input_node;
        has_input_node_ = true;
        return true;
    }

    size_t Read(uint8_t* out, size_t max_len, uint32_t timeout_ms, uint32_t* out_width,
                uint32_t* out_height) {
        if (out == nullptr || max_len == 0) return 0;
        std::unique_lock<std::mutex> lock(mu_);
        if (frame_seq_ == read_seq_ && !stopped_ && timeout_ms > 0) {
            cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [this]() {
                return stopped_ || frame_seq_ != read_seq_;
            });
        }
        if (frame_seq_ == read_seq_ || latest_frame_.empty()) {
            return 0;
        }
        size_t n = latest_frame_.size();
        if (n > max_len) {
            read_seq_ = frame_seq_;
            return 0;
        }
        std::memcpy(out, latest_frame_.data(), n);
        if (out_width != nullptr) *out_width = width_;
        if (out_height != nullptr) *out_height = height_;
        read_seq_ = frame_seq_;
        return n;
    }

    void Stop() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            stopped_ = true;
        }
        cv_.notify_all();
        std::lock_guard<std::mutex> rlock(recorder_mu_);
        StopLocked();
    }

private:
    // Caller must hold `recorder_mu_` and MUST NOT hold `mu_`.
    void StopLocked() {
        if (recorder_ != nullptr) {
            recorder_->Stop(true);
            if (recorder_->IsConnected()) {
                recorder_->Disconnect();
            }
            recorder_->SetHooks(nullptr, nullptr, nullptr);
            delete recorder_;
            recorder_ = nullptr;
        }
        if (has_input_node_) {
            if (BMediaRoster* roster = BMediaRoster::CurrentRoster()) {
                roster->ReleaseNode(input_node_);
            }
            has_input_node_ = false;
        }
    }

    static inline uint8_t ClampU8(int v) {
        return static_cast<uint8_t>(std::clamp(v, 0, 255));
    }

    static inline void RgbPairToYuyv(int r0, int g0, int b0, int r1, int g1, int b1,
                                     uint8_t* dst) {
        int y0 = ((66 * r0 + 129 * g0 + 25 * b0 + 128) >> 8) + 16;
        int y1 = ((66 * r1 + 129 * g1 + 25 * b1 + 128) >> 8) + 16;
        int rm = (r0 + r1) >> 1;
        int gm = (g0 + g1) >> 1;
        int bm = (b0 + b1) >> 1;
        int u = ((-38 * rm - 74 * gm + 112 * bm + 128) >> 8) + 128;
        int v = ((112 * rm - 94 * gm - 18 * bm + 128) >> 8) + 128;
        dst[0] = ClampU8(y0);
        dst[1] = ClampU8(u);
        dst[2] = ClampU8(y1);
        dst[3] = ClampU8(v);
    }

    static void RecordCallback(void* cookie, bigtime_t, void* data, size_t size,
                               const media_format& format) {
        auto* self = static_cast<RslVideoRecorder*>(cookie);
        if (self == nullptr || data == nullptr || size == 0) return;
        if (format.type != B_MEDIA_RAW_VIDEO) return;

        const media_raw_video_format& vf = format.u.raw_video;
        uint32_t w = vf.display.line_width & ~1u;
        uint32_t h = vf.display.line_count;
        if (w == 0 || h == 0 || w > 3840 || h > 2160) return;

        const auto* src = static_cast<const uint8_t*>(data);
        const color_space cs = vf.display.format;
        const size_t yuyv_row = static_cast<size_t>(w) * 2;
        const size_t yuyv_total = yuyv_row * h;

        std::vector<uint8_t> yuyv(yuyv_total, 0);

        if (cs == B_YCbCr422) {
            size_t stride = vf.display.bytes_per_row >= yuyv_row ? vf.display.bytes_per_row : yuyv_row;
            if (stride > size / h) return;
            for (uint32_t y = 0; y < h; ++y) {
                std::memcpy(yuyv.data() + y * yuyv_row, src + y * stride, yuyv_row);
            }
        } else if (cs == B_RGB32 || cs == B_RGBA32) {
            size_t min_row = static_cast<size_t>(w) * 4;
            size_t stride = vf.display.bytes_per_row >= min_row ? vf.display.bytes_per_row : min_row;
            if (stride > size / h) return;
            for (uint32_t y = 0; y < h; ++y) {
                const uint8_t* srow = src + y * stride;
                uint8_t* drow = yuyv.data() + y * yuyv_row;
                for (uint32_t x = 0; x < w; x += 2) {
                    const uint8_t* p0 = srow + x * 4;
                    const uint8_t* p1 = p0 + 4;
                    // Haiku/RenkuOS B_RGB32 is BGRA in memory on little-endian x86_64.
                    RgbPairToYuyv(p0[2], p0[1], p0[0], p1[2], p1[1], p1[0], drow + x * 2);
                }
            }
        } else if (cs == B_RGB24 || cs == B_RGB24_BIG) {
            size_t min_row = static_cast<size_t>(w) * 3;
            size_t stride = vf.display.bytes_per_row >= min_row ? vf.display.bytes_per_row : min_row;
            if (stride > size / h) return;
            const bool big = (cs == B_RGB24_BIG);
            for (uint32_t y = 0; y < h; ++y) {
                const uint8_t* srow = src + y * stride;
                uint8_t* drow = yuyv.data() + y * yuyv_row;
                for (uint32_t x = 0; x < w; x += 2) {
                    const uint8_t* p0 = srow + x * 3;
                    const uint8_t* p1 = p0 + 3;
                    if (big) {
                        RgbPairToYuyv(p0[0], p0[1], p0[2], p1[0], p1[1], p1[2], drow + x * 2);
                    } else {
                        RgbPairToYuyv(p0[2], p0[1], p0[0], p1[2], p1[1], p1[0], drow + x * 2);
                    }
                }
            }
        } else if (cs == B_RGB16) {
            size_t min_row = static_cast<size_t>(w) * 2;
            size_t stride = vf.display.bytes_per_row >= min_row ? vf.display.bytes_per_row : min_row;
            if (stride > size / h) return;
            for (uint32_t y = 0; y < h; ++y) {
                const uint8_t* srow = src + y * stride;
                uint8_t* drow = yuyv.data() + y * yuyv_row;
                for (uint32_t x = 0; x < w; x += 2) {
                    uint16_t v0 = static_cast<uint16_t>(srow[x * 2] | (srow[x * 2 + 1] << 8));
                    uint16_t v1 = static_cast<uint16_t>(srow[x * 2 + 2] | (srow[x * 2 + 3] << 8));
                    int r0 = ((v0 >> 11) & 0x1f) * 255 / 31;
                    int g0 = ((v0 >> 5) & 0x3f) * 255 / 63;
                    int b0 = (v0 & 0x1f) * 255 / 31;
                    int r1 = ((v1 >> 11) & 0x1f) * 255 / 31;
                    int g1 = ((v1 >> 5) & 0x3f) * 255 / 63;
                    int b1 = (v1 & 0x1f) * 255 / 31;
                    RgbPairToYuyv(r0, g0, b0, r1, g1, b1, drow + x * 2);
                }
            }
        } else {
            return;
        }

        std::lock_guard<std::mutex> lock(self->mu_);
        if (self->stopped_) return;
        self->width_ = w;
        self->height_ = h;
        self->latest_frame_ = std::move(yuyv);
        self->frame_seq_++;
        self->cv_.notify_one();
    }

    std::mutex recorder_mu_;
    BMediaRecorder* recorder_ = nullptr;
    media_node input_node_{};
    bool has_input_node_ = false;

    std::mutex mu_;
    std::condition_variable cv_;
    std::vector<uint8_t> latest_frame_;
    uint32_t width_ = 0;
    uint32_t height_ = 0;
    uint32_t fps_ = 30;
    uint64_t frame_seq_ = 0;
    uint64_t read_seq_ = 0;
    bool stopped_ = true;
};

}  // namespace

extern "C" {

BeAppHandle* be_app_create(BeCallbacks cb) {
    return reinterpret_cast<BeAppHandle*>(new ShimApp(cb));
}

void be_app_run(BeAppHandle* app) {
    if (app != nullptr) {
        reinterpret_cast<ShimApp*>(app)->Run();
    }
}

void be_app_quit(BeAppHandle* app) {
    if (app != nullptr) {
        reinterpret_cast<ShimApp*>(app)->RequestAppQuit();
    }
}

void be_app_destroy(BeAppHandle* app) {
    delete reinterpret_cast<ShimApp*>(app);
}

void be_deskbar_install(BeAppHandle* app, const char* tray_addon_path) {
    if (app != nullptr) {
        reinterpret_cast<ShimApp*>(app)->InstallInDeskbar(tray_addon_path);
    }
}

void be_deskbar_remove(BeAppHandle* app) {
    if (app != nullptr) {
        reinterpret_cast<ShimApp*>(app)->RemoveFromDeskbar();
    }
}

void be_vm_status_update(BeAppHandle* app, const BeVmStatus* status) {
    if (app != nullptr && status != nullptr) {
        reinterpret_cast<ShimApp*>(app)->UpdateVmStatus(status);
    }
}

void be_config_popup_toggle(BeAppHandle* app, float screen_x, float screen_y,
                            const BeVmStatus* status) {
    if (app != nullptr && status != nullptr) {
        reinterpret_cast<ShimApp*>(app)->ToggleConfigPopup(screen_x, screen_y, status);
    }
}

void be_popup_set_activity(BeAppHandle* app, uint8_t busy, const char* text, int32_t switch_tab) {
    if (app != nullptr) {
        reinterpret_cast<ShimApp*>(app)->SetPopupActivity(busy != 0, text, switch_tab);
    }
}

void be_notify(const char* title, const char* content, uint8_t is_error) {
    BNotification notif(is_error != 0 ? B_ERROR_NOTIFICATION : B_INFORMATION_NOTIFICATION);
    notif.SetGroup("RSL");
    notif.SetTitle(title != nullptr ? title : "RSL");
    notif.SetContent(content != nullptr ? content : "");
    notif.Send();
}

void be_win_create(BeAppHandle* app, uint32_t wid, uint32_t w, uint32_t h, const char* title) {
    if (app != nullptr) reinterpret_cast<ShimApp*>(app)->CreateWindow(wid, w, h, title);
}

void be_win_set_title(BeAppHandle* app, uint32_t wid, const char* title) {
    if (app != nullptr) reinterpret_cast<ShimApp*>(app)->SetWindowTitle(wid, title);
}

void be_win_set_icon(BeAppHandle* app, uint32_t wid, const uint8_t* png_bytes, size_t png_len) {
    if (app != nullptr) {
        reinterpret_cast<ShimApp*>(app)->SetWindowIcon(wid, png_bytes, png_len);
    }
}

void be_win_blit(BeAppHandle* app, uint32_t wid, uint32_t buf_w, uint32_t buf_h,
                 uint32_t dx, uint32_t dy, uint32_t dw, uint32_t dh, uint32_t stride,
                 const uint8_t* pixels, size_t pixel_len) {
    if (app != nullptr) {
        reinterpret_cast<ShimApp*>(app)->BlitWindow(
            wid, buf_w, buf_h, dx, dy, dw, dh, stride, pixels, pixel_len);
    }
}

void be_win_destroy(BeAppHandle* app, uint32_t wid) {
    if (app != nullptr) reinterpret_cast<ShimApp*>(app)->DestroyWindow(wid);
}

void be_win_destroy_all(BeAppHandle* app) {
    if (app != nullptr) reinterpret_cast<ShimApp*>(app)->DestroyAllWindows();
}

void be_clipboard_read(void (*cb)(void* ud, const uint8_t* data, size_t len), void* ud) {
    if (be_clipboard == nullptr || cb == nullptr) return;
    if (be_clipboard->Lock()) {
        BMessage* clip = be_clipboard->Data();
        const void* raw = nullptr;
        ssize_t raw_len = 0;
        if (clip != nullptr
            && clip->FindData("text/plain", B_MIME_TYPE, &raw, &raw_len) == B_OK
            && raw != nullptr && raw_len >= 0) {
            cb(ud, static_cast<const uint8_t*>(raw), static_cast<size_t>(raw_len));
        }
        be_clipboard->Unlock();
    }
}

void be_clipboard_write(const uint8_t* data, size_t len) {
    if (be_clipboard == nullptr) return;
    if (be_clipboard->Lock()) {
        be_clipboard->Clear();
        BMessage* clip = be_clipboard->Data();
        if (clip != nullptr) {
            if (data != nullptr && len > 0) {
                clip->AddData("text/plain", B_MIME_TYPE, data, len);
            }
            be_clipboard->Commit();
        }
        be_clipboard->Unlock();
    }
}

void be_read_key_map(void (*cb)(void* ud, const BeKeyMapRaw* km), void* ud) {
    if (cb == nullptr) return;
    key_map* map = nullptr;
    char* chars = nullptr;
    get_key_map(&map, &chars);
    if (map != nullptr && chars != nullptr) {
        BeKeyMapRaw raw{};
        raw.caps_key = map->caps_key;
        raw.scroll_key = map->scroll_key;
        raw.num_key = map->num_key;
        raw.left_shift_key = map->left_shift_key;
        raw.right_shift_key = map->right_shift_key;
        raw.left_command_key = map->left_command_key;
        raw.right_command_key = map->right_command_key;
        raw.left_control_key = map->left_control_key;
        raw.right_control_key = map->right_control_key;
        raw.left_option_key = map->left_option_key;
        raw.right_option_key = map->right_option_key;
        raw.menu_key = map->menu_key;
        raw.normal_map = map->normal_map;
        raw.shift_map = map->shift_map;
        raw.option_map = map->option_map;
        raw.option_shift_map = map->option_shift_map;
        raw.caps_map = map->caps_map;
        raw.caps_shift_map = map->caps_shift_map;
        raw.option_caps_map = map->option_caps_map;
        raw.option_caps_shift_map = map->option_caps_shift_map;
        raw.acute_dead_trigger = map->acute_dead_key[1];
        raw.grave_dead_trigger = map->grave_dead_key[1];
        raw.circumflex_dead_trigger = map->circumflex_dead_key[1];
        raw.dieresis_dead_trigger = map->dieresis_dead_key[1];
        raw.tilde_dead_trigger = map->tilde_dead_key[1];
        raw.acute_tables = map->acute_tables;
        raw.grave_tables = map->grave_tables;
        raw.circumflex_tables = map->circumflex_tables;
        raw.dieresis_tables = map->dieresis_tables;
        raw.tilde_tables = map->tilde_tables;
        raw.chars = reinterpret_cast<const uint8_t*>(chars);
        cb(ud, &raw);
    }
    std::free(map);
    std::free(chars);
}

BeAudioHandle* be_audio_create() {
    return reinterpret_cast<BeAudioHandle*>(new RslAudioPlayer());
}

void be_audio_configure(BeAudioHandle* audio, uint32_t sample_rate, uint16_t channels) {
    if (audio != nullptr) {
        reinterpret_cast<RslAudioPlayer*>(audio)->Configure(sample_rate, channels);
    }
}

void be_audio_write(BeAudioHandle* audio, const uint8_t* pcm, size_t len) {
    if (audio != nullptr) {
        reinterpret_cast<RslAudioPlayer*>(audio)->WritePcm(pcm, len);
    }
}

void be_audio_flush(BeAudioHandle* audio) {
    if (audio != nullptr) {
        reinterpret_cast<RslAudioPlayer*>(audio)->Flush();
    }
}

void be_audio_destroy(BeAudioHandle* audio) {
    delete reinterpret_cast<RslAudioPlayer*>(audio);
}

BeAudioInHandle* be_audio_in_create() {
    return reinterpret_cast<BeAudioInHandle*>(new RslAudioRecorder());
}

bool be_audio_in_start(BeAudioInHandle* audio_in, uint32_t sample_rate, uint16_t channels) {
    if (audio_in == nullptr) return false;
    return reinterpret_cast<RslAudioRecorder*>(audio_in)->Start(sample_rate, channels);
}

size_t be_audio_in_read(BeAudioInHandle* audio_in, uint8_t* out, size_t max_len,
                        uint32_t timeout_ms) {
    if (audio_in == nullptr) return 0;
    return reinterpret_cast<RslAudioRecorder*>(audio_in)->Read(out, max_len, timeout_ms);
}

void be_audio_in_stop(BeAudioInHandle* audio_in) {
    if (audio_in != nullptr) {
        reinterpret_cast<RslAudioRecorder*>(audio_in)->Stop();
    }
}

void be_audio_in_destroy(BeAudioInHandle* audio_in) {
    delete reinterpret_cast<RslAudioRecorder*>(audio_in);
}

BeVideoInHandle* be_video_in_create() {
    return reinterpret_cast<BeVideoInHandle*>(new RslVideoRecorder());
}

bool be_video_in_start(BeVideoInHandle* video_in, uint32_t* out_width, uint32_t* out_height,
                       uint32_t* out_fps) {
    if (video_in == nullptr) return false;
    return reinterpret_cast<RslVideoRecorder*>(video_in)->Start(out_width, out_height, out_fps);
}

size_t be_video_in_read(BeVideoInHandle* video_in, uint8_t* out, size_t max_len,
                        uint32_t timeout_ms, uint32_t* out_width, uint32_t* out_height) {
    if (video_in == nullptr) return 0;
    return reinterpret_cast<RslVideoRecorder*>(video_in)->Read(out, max_len, timeout_ms,
                                                               out_width, out_height);
}

void be_video_in_stop(BeVideoInHandle* video_in) {
    if (video_in != nullptr) {
        reinterpret_cast<RslVideoRecorder*>(video_in)->Stop();
    }
}

void be_video_in_destroy(BeVideoInHandle* video_in) {
    delete reinterpret_cast<RslVideoRecorder*>(video_in);
}

}  // extern "C"
