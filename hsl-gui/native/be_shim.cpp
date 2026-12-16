// SPDX-License-Identifier: MIT
// Thin C++ `libbe.so` shim exposing Haiku BApplication / BWindow / BView / BBitmap /
// BClipboard / BScreen / get_key_map() over a flat `extern "C"` ABI for Rust `hsl-gui`.
// All protocol framing, XKB synthesis, IVSHMEM management, and state live in Rust.

#include <Application.h>
#include <Bitmap.h>
#include <Clipboard.h>
#include <InterfaceDefs.h>
#include <Message.h>
#include <Messenger.h>
#include <Screen.h>
#include <View.h>
#include <Window.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>

extern "C" {

struct BeCallbacks {
    void* user_data;
    void (*on_ready)(void* ud, uint32_t screen_w, uint32_t screen_h);
    void (*on_pointer)(void* ud, uint32_t wid, uint8_t kind, float x, float y);
    void (*on_button)(void* ud, uint32_t wid, uint32_t haiku_mask_btn, uint8_t pressed);
    void (*on_key)(void* ud, uint32_t wid, int32_t haiku_key, uint32_t haiku_mods, uint8_t pressed);
    void (*on_configure)(void* ud, uint32_t wid, uint32_t w, uint32_t h, uint8_t active);
    uint8_t (*on_close_req)(void* ud, uint32_t wid);
    void (*on_keymap_changed)(void* ud);
    void (*on_clipboard_changed)(void* ud);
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

}  // extern "C"

namespace {

constexpr uint32_t kMaxDim = 8192;
constexpr uint8_t kPtrEnter = 0;
constexpr uint8_t kPtrLeave = 1;
constexpr uint8_t kPtrMotion = 2;
constexpr uint8_t kPtrWheel = 3;

class ShimView : public BView {
public:
    ShimView(uint32_t wid, BRect frame, BeCallbacks cb)
        : BView(frame, "hsl_surface", B_FOLLOW_ALL, B_WILL_DRAW | B_FRAME_EVENTS | B_NAVIGABLE),
          wid_(wid),
          cb_(cb) {
        SetViewColor(B_TRANSPARENT_COLOR);
        AllocateBitmap(static_cast<uint32_t>(frame.IntegerWidth() + 1),
                       static_cast<uint32_t>(frame.IntegerHeight() + 1));
    }

    ~ShimView() override {
        if (bitmap_ != nullptr && Window() != nullptr) Sync();
        delete bitmap_;
        bitmap_ = nullptr;
    }

    void ApplyFrame(uint32_t buf_w, uint32_t buf_h, uint32_t dx, uint32_t dy,
                    uint32_t dw, uint32_t dh, uint32_t src_stride,
                    const uint8_t* pixels, size_t pixel_len) {
        if (buf_w == 0 || buf_h == 0 || buf_w > kMaxDim || buf_h > kMaxDim) return;
        if (bitmap_ == nullptr || buf_w != bmp_w_ || buf_h != bmp_h_) {
            AllocateBitmap(buf_w, buf_h);
        }
        if (bitmap_ == nullptr || dw == 0 || dh == 0) return;
        if (static_cast<uint64_t>(dx) + dw > bmp_w_
            || static_cast<uint64_t>(dy) + dh > bmp_h_) {
            return;
        }
        uint8_t* dst_base = static_cast<uint8_t*>(bitmap_->Bits());
        int32 dst_bpr = bitmap_->BytesPerRow();
        size_t copy_bytes = static_cast<size_t>(dw) * 4u;
        size_t total_copy = copy_bytes * static_cast<size_t>(dh);
        if (dx == 0 && dw == bmp_w_ && dst_bpr > 0
            && src_stride == static_cast<uint32_t>(dst_bpr)
            && copy_bytes == src_stride && total_copy <= pixel_len) {
            uint8_t* dst_row = dst_base + static_cast<size_t>(dy) * static_cast<size_t>(dst_bpr);
            std::memcpy(dst_row, pixels, total_copy);
        } else {
            for (uint32_t row = 0; row < dh; ++row) {
                size_t src_off = static_cast<size_t>(row) * src_stride;
                if (src_off + copy_bytes > pixel_len) break;
                uint8_t* dst_row = dst_base
                    + static_cast<size_t>(dy + row) * static_cast<size_t>(dst_bpr)
                    + static_cast<size_t>(dx) * 4u;
                std::memcpy(dst_row, pixels + src_off, copy_bytes);
            }
        }
        BRect dirty(static_cast<float>(dx), static_cast<float>(dy),
                    static_cast<float>(dx + dw - 1), static_cast<float>(dy + dh - 1));
        DrawBitmapAsync(bitmap_, dirty, dirty);
        Flush();
    }

    void Draw(BRect updateRect) override {
        if (bitmap_ != nullptr) {
            DrawBitmap(bitmap_, updateRect, updateRect);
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
                cb_.on_key(cb_.user_data, wid_, raw_key, static_cast<uint32_t>(raw_mods),
                           pressed ? 1 : 0);
                return;
            }
            default:
                BView::MessageReceived(msg);
        }
    }

private:
    void AllocateBitmap(uint32_t w, uint32_t h) {
        if (bitmap_ != nullptr && Window() != nullptr) Sync();
        delete bitmap_;
        bitmap_ = nullptr;
        bmp_w_ = 0;
        bmp_h_ = 0;
        if (w == 0 || h == 0 || w > kMaxDim || h > kMaxDim) return;
        BRect bounds(0, 0, static_cast<float>(w - 1), static_cast<float>(h - 1));
        bitmap_ = new BBitmap(bounds, B_RGB32);
        if (bitmap_->InitCheck() != B_OK) {
            delete bitmap_;
            bitmap_ = nullptr;
            return;
        }
        std::memset(bitmap_->Bits(), 0x20, static_cast<size_t>(bitmap_->BitsLength()));
        bmp_w_ = w;
        bmp_h_ = h;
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

    void WindowActivated(bool active) override {
        if (active) cb_.on_keymap_changed(cb_.user_data);
        BRect b = Bounds();
        cb_.on_configure(cb_.user_data, wid_,
                         static_cast<uint32_t>(std::max(1.0f, b.Width() + 1.0f)),
                         static_cast<uint32_t>(std::max(1.0f, b.Height() + 1.0f)),
                         active ? 1 : 0);
    }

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

class ShimApp : public BApplication {
public:
    explicit ShimApp(BeCallbacks cb)
        : BApplication("application/x-vnd.HSL-GuiBridge"), cb_(cb) {}

    ~ShimApp() override {
        StopClipboardWatch();
        DestroyAllWindows();
    }

    void ReadyToRun() override {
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

    bool QuitRequested() override {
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
            default:
                BApplication::MessageReceived(msg);
        }
    }

    void CreateWindow(uint32_t wid, uint32_t w, uint32_t h, const char* title) {
        if (wid == 0) return;
        DestroyWindow(wid);
        auto* win = new ShimWindow(this, wid, w, h, title, cb_);
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            windows_[wid] = win;
        }
        win->Show();
    }

    void ForgetWindow(uint32_t wid, ShimWindow* expected) {
        std::lock_guard<std::mutex> lock(win_mu_);
        auto it = windows_.find(wid);
        if (it != windows_.end() && it->second == expected) {
            windows_.erase(it);
        }
    }

    void SetWindowTitle(uint32_t wid, const char* title) {
        std::lock_guard<std::mutex> lock(win_mu_);
        auto it = windows_.find(wid);
        if (it != windows_.end() && it->second->LockLooper()) {
            it->second->SetTitle((title != nullptr && title[0] != '\0') ? title : "Linux App");
            it->second->UnlockLooper();
        }
    }

    void BlitWindow(uint32_t wid, uint32_t buf_w, uint32_t buf_h, uint32_t dx, uint32_t dy,
                    uint32_t dw, uint32_t dh, uint32_t stride,
                    const uint8_t* pixels, size_t pixel_len) {
        std::lock_guard<std::mutex> lock(win_mu_);
        auto it = windows_.find(wid);
        if (it != windows_.end() && it->second->LockLooper()) {
            it->second->SurfaceView()->ApplyFrame(
                buf_w, buf_h, dx, dy, dw, dh, stride, pixels, pixel_len);
            it->second->UnlockLooper();
        }
    }

    void DestroyWindow(uint32_t wid) {
        ShimWindow* win = nullptr;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            auto it = windows_.find(wid);
            if (it == windows_.end()) return;
            win = it->second;
            windows_.erase(it);
        }
        if (win->LockLooper()) {
            win->AllowClose();
            win->Quit();
        }
    }

    void DestroyAllWindows() {
        std::unordered_map<uint32_t, ShimWindow*> copy;
        {
            std::lock_guard<std::mutex> lock(win_mu_);
            copy.swap(windows_);
        }
        for (auto& kv : copy) {
            if (kv.second->LockLooper()) {
                kv.second->AllowClose();
                kv.second->Quit();
            }
        }
    }

private:
    void StopClipboardWatch() {
        if (watching_clipboard_ && be_clipboard != nullptr) {
            be_clipboard->StopWatching(BMessenger(this));
            watching_clipboard_ = false;
        }
    }

    BeCallbacks cb_;
    std::mutex win_mu_;
    std::unordered_map<uint32_t, ShimWindow*> windows_;
    bool watching_clipboard_ = false;
};

bool ShimWindow::QuitRequested() {
    if (force_close_) return true;
    if (cb_.on_close_req(cb_.user_data, wid_) != 0) {
        if (app_ != nullptr) app_->ForgetWindow(wid_, this);
        return true;
    }
    return false;
}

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
        reinterpret_cast<ShimApp*>(app)->PostMessage(B_QUIT_REQUESTED);
    }
}

void be_app_destroy(BeAppHandle* app) {
    delete reinterpret_cast<ShimApp*>(app);
}

void be_win_create(BeAppHandle* app, uint32_t wid, uint32_t w, uint32_t h, const char* title) {
    if (app != nullptr) reinterpret_cast<ShimApp*>(app)->CreateWindow(wid, w, h, title);
}

void be_win_set_title(BeAppHandle* app, uint32_t wid, const char* title) {
    if (app != nullptr) reinterpret_cast<ShimApp*>(app)->SetWindowTitle(wid, title);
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

}  // extern "C"
