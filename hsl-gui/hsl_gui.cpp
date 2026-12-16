// SPDX-License-Identifier: MIT
// Native Haiku BApplication / BWindow / BBitmap host renderer for HSL GUI bridge.
//
// Listens on a Unix socket (e.g. `/tmp/hsld.vsock.sock_20000` bridged via VirtIO-Vsock)
// or TCP port, receives framed `hsl_proto::gui` messages from `hsl-agent`'s in-guest
// Wayland compositor, renders each Linux toplevel window as a native Haiku `BWindow`
// backed by `BBitmap(B_RGB32)`, and forwards keyboard/mouse/resize/close events back.

#include "gui_proto.h"
#include "keymap.h"

#include <Application.h>
#include <Bitmap.h>
#include <Clipboard.h>
#include <InterfaceDefs.h>
#include <Message.h>
#include <Messenger.h>
#include <OS.h>
#include <Screen.h>
#include <View.h>
#include <Window.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

using namespace hsl_gui;

constexpr uint32_t kMsgCreateWindow = 'HCRE';
constexpr uint32_t kMsgTitleWindow = 'HTIT';
constexpr uint32_t kMsgFrameWindow = 'HFRM';
constexpr uint32_t kMsgFrameShmWindow = 'HSHM';
constexpr uint32_t kMsgDestroyWindow = 'HDES';
constexpr uint32_t kMsgDestroyAll = 'HDAL';
constexpr uint32_t kMsgClipboardSet = 'HCLP';
constexpr uint32_t kMsgSyncKeymap = 'HKMP';

std::string BuildCurrentHaikuXkbKeymap() {
    key_map* map = nullptr;
    char* chars = nullptr;
    get_key_map(&map, &chars);
    if (map == nullptr || chars == nullptr) {
        std::free(map);
        std::free(chars);
        return {};
    }
    HaikuKeyMapView view;
    view.caps_key = map->caps_key;
    view.scroll_key = map->scroll_key;
    view.num_key = map->num_key;
    view.left_shift_key = map->left_shift_key;
    view.right_shift_key = map->right_shift_key;
    view.left_command_key = map->left_command_key;
    view.right_command_key = map->right_command_key;
    view.left_control_key = map->left_control_key;
    view.right_control_key = map->right_control_key;
    view.left_option_key = map->left_option_key;
    view.right_option_key = map->right_option_key;
    view.menu_key = map->menu_key;
    view.normal_map = map->normal_map;
    view.shift_map = map->shift_map;
    view.option_map = map->option_map;
    view.option_shift_map = map->option_shift_map;
    view.caps_map = map->caps_map;
    view.caps_shift_map = map->caps_shift_map;
    view.option_caps_map = map->option_caps_map;
    view.option_caps_shift_map = map->option_caps_shift_map;
    view.acute_dead_trigger = map->acute_dead_key[1];
    view.grave_dead_trigger = map->grave_dead_key[1];
    view.circumflex_dead_trigger = map->circumflex_dead_key[1];
    view.dieresis_dead_trigger = map->dieresis_dead_key[1];
    view.tilde_dead_trigger = map->tilde_dead_key[1];
    view.acute_tables = map->acute_tables;
    view.grave_tables = map->grave_tables;
    view.circumflex_tables = map->circumflex_tables;
    view.dieresis_tables = map->dieresis_tables;
    view.tilde_tables = map->tilde_tables;
    view.chars = chars;
    view.chars_size = SIZE_MAX;
    std::string xkb = BuildXkbKeymapFromHaiku(view);
    std::free(map);
    std::free(chars);
    return xkb;
}

std::atomic<bool> gStopRequested{false};
std::atomic<BApplication*> gAppInstance{nullptr};

void SignalHandler(int) {
    gStopRequested.store(true);
    BApplication* app = gAppInstance.load();
    if (app != nullptr) {
        app->PostMessage(B_QUIT_REQUESTED);
    }
}

class HostSender {
public:
    void SetFd(int fd) {
        std::lock_guard<std::mutex> lock(mu_);
        fd_ = fd;
    }

    void ClearFd(int expected_fd) {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ == expected_fd) {
            fd_ = -1;
        }
    }

    void ShutdownActive() {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }

    bool Send(const HostMsg& msg) {
        std::lock_guard<std::mutex> lock(mu_);
        if (fd_ < 0) return false;
        return WriteHostMsg(fd_, msg);
    }

private:
    std::mutex mu_;
    int fd_ = -1;
};

class HslGuestView : public BView {
public:
    HslGuestView(uint32_t window_id, BRect frame, std::shared_ptr<HostSender> sender)
        : BView(frame, "hsl_surface", B_FOLLOW_ALL, B_WILL_DRAW | B_FRAME_EVENTS | B_NAVIGABLE),
          window_id_(window_id),
          sender_(std::move(sender)) {
        SetViewColor(B_TRANSPARENT_COLOR);
        AllocateBitmap(static_cast<uint32_t>(frame.IntegerWidth() + 1),
                       static_cast<uint32_t>(frame.IntegerHeight() + 1));
    }

    ~HslGuestView() override {
        if (bitmap_ != nullptr && Window() != nullptr) {
            Sync();
        }
        delete bitmap_;
        bitmap_ = nullptr;
    }

    void ApplyFrame(uint32_t buf_w, uint32_t buf_h, uint32_t dx, uint32_t dy,
                    uint32_t dw, uint32_t dh, uint32_t src_stride,
                    const uint8_t* pixels, size_t pixel_len) {
        if (buf_w == 0 || buf_h == 0 || buf_w > kMaxGuiDim || buf_h > kMaxGuiDim) {
            return;
        }
        if (bitmap_ == nullptr || buf_w != bmp_w_ || buf_h != bmp_h_) {
            AllocateBitmap(buf_w, buf_h);
        }
        if (bitmap_ == nullptr || dw == 0 || dh == 0) {
            return;
        }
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
            uint8_t* dst_row = dst_base
                + static_cast<size_t>(dy) * static_cast<size_t>(dst_bpr);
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

    void MouseMoved(BPoint where, uint32 transit, const BMessage* /*dragMsg*/) override {
        HostMsg m;
        m.window_id = window_id_;
        m.x = where.x;
        m.y = where.y;
        if (transit == B_ENTERED_VIEW) {
            m.tag = kTagPointerEnter;
            sender_->Send(m);
        } else if (transit == B_EXITED_VIEW) {
            m.tag = kTagPointerLeave;
            sender_->Send(m);
        } else if (transit == B_INSIDE_VIEW) {
            m.tag = kTagPointerMotion;
            sender_->Send(m);
        }
    }

    void MouseDown(BPoint where) override {
        MakeFocus(true);
        BMessage* cur = Window() ? Window()->CurrentMessage() : nullptr;
        int32 buttons = B_PRIMARY_MOUSE_BUTTON;
        if (cur != nullptr) {
            cur->FindInt32("buttons", &buttons);
        }
        uint32_t prev = buttons_down_;
        uint32_t now = static_cast<uint32_t>(buttons);
        buttons_down_ = now;
        SendMotionIfNeeded(where);
        EmitButtonTransitions(prev, now);
    }

    void MouseUp(BPoint /*where*/) override {
        BMessage* cur = Window() ? Window()->CurrentMessage() : nullptr;
        int32 buttons = 0;
        if (cur != nullptr) {
            cur->FindInt32("buttons", &buttons);
        }
        uint32_t prev = buttons_down_;
        uint32_t now = static_cast<uint32_t>(buttons);
        buttons_down_ = now;
        EmitButtonTransitions(prev, now);
    }

    void MessageReceived(BMessage* msg) override {
        switch (msg->what) {
            case B_MOUSE_WHEEL_CHANGED: {
                float dx = 0.0f;
                float dy = 0.0f;
                msg->FindFloat("be:wheel_delta_x", &dx);
                msg->FindFloat("be:wheel_delta_y", &dy);
                HostMsg hm;
                hm.tag = kTagPointerWheel;
                hm.window_id = window_id_;
                hm.x = dx * 15.0f;
                hm.y = dy * 15.0f;
                sender_->Send(hm);
                return;
            }
            case B_KEY_DOWN:
            case B_KEY_UP:
            case B_UNMAPPED_KEY_DOWN:
            case B_UNMAPPED_KEY_UP: {
                // Per Wayland spec, do not send duplicate key-press events on OS repeat;
                // Wayland clients handle key repeat smoothly via wl_keyboard.repeat_info.
                int32 repeat_count = 0;
                if ((msg->what == B_KEY_DOWN || msg->what == B_UNMAPPED_KEY_DOWN)
                    && msg->FindInt32("be:key_repeat", &repeat_count) == B_OK
                    && repeat_count > 0) {
                    return;
                }
                int32 raw_key = 0;
                int32 raw_mods = 0;
                msg->FindInt32("key", &raw_key);
                msg->FindInt32("modifiers", &raw_mods);
                uint32_t evdev = HaikuKeycodeToEvdev(raw_key);
                if (evdev != 0) {
                    bool pressed = (msg->what == B_KEY_DOWN || msg->what == B_UNMAPPED_KEY_DOWN);
                    XkbMods xm = HaikuModsToXkb(static_cast<uint32_t>(raw_mods));
                    HostMsg hm;
                    hm.tag = kTagKeyEvent;
                    hm.window_id = window_id_;
                    hm.code = evdev;
                    hm.flag = pressed;
                    hm.mods_depressed = xm.depressed;
                    hm.mods_latched = xm.latched;
                    hm.mods_locked = xm.locked;
                    sender_->Send(hm);
                }
                return;
            }
            default:
                BView::MessageReceived(msg);
                return;
        }
    }

private:
    void AllocateBitmap(uint32_t w, uint32_t h) {
        if (bitmap_ != nullptr && Window() != nullptr) {
            Sync();
        }
        delete bitmap_;
        bitmap_ = nullptr;
        bmp_w_ = 0;
        bmp_h_ = 0;
        if (w == 0 || h == 0 || w > kMaxGuiDim || h > kMaxGuiDim) return;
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

    void SendMotionIfNeeded(BPoint where) {
        HostMsg m;
        m.tag = kTagPointerMotion;
        m.window_id = window_id_;
        m.x = where.x;
        m.y = where.y;
        sender_->Send(m);
    }

    void EmitButtonTransitions(uint32_t prev, uint32_t now) {
        struct BtnMap { uint32_t haiku_mask; uint32_t linux_btn; };
        constexpr BtnMap kBtns[] = {
            {B_PRIMARY_MOUSE_BUTTON, kBtnLeft},
            {B_SECONDARY_MOUSE_BUTTON, kBtnRight},
            {B_TERTIARY_MOUSE_BUTTON, kBtnMiddle},
        };
        for (const auto& b : kBtns) {
            bool was = (prev & b.haiku_mask) != 0;
            bool is = (now & b.haiku_mask) != 0;
            if (was != is) {
                HostMsg hm;
                hm.tag = kTagPointerButton;
                hm.window_id = window_id_;
                hm.code = b.linux_btn;
                hm.flag = is;
                sender_->Send(hm);
            }
        }
    }

    uint32_t window_id_;
    std::shared_ptr<HostSender> sender_;
    BBitmap* bitmap_ = nullptr;
    uint32_t bmp_w_ = 0;
    uint32_t bmp_h_ = 0;
    uint32_t buttons_down_ = 0;
};

class HslGuestWindow : public BWindow {
public:
    HslGuestWindow(uint32_t window_id, uint32_t width, uint32_t height,
                   const std::string& title, std::shared_ptr<HostSender> sender)
        : BWindow(InitialFrame(window_id, width, height),
                  title.empty() ? "Linux App" : title.c_str(),
                  B_TITLED_WINDOW, B_ASYNCHRONOUS_CONTROLS),
          window_id_(window_id),
          sender_(std::move(sender)) {
        view_ = new HslGuestView(window_id_, Bounds(), sender_);
        AddChild(view_);
        view_->MakeFocus(true);
    }

    HslGuestView* SurfaceView() const { return view_; }

    void AllowClose() { force_close_ = true; }

    void FrameResized(float newWidth, float newHeight) override {
        HostMsg hm;
        hm.tag = kTagWindowConfigure;
        hm.window_id = window_id_;
        hm.width = static_cast<uint32_t>(std::max(1.0f, newWidth + 1.0f));
        hm.height = static_cast<uint32_t>(std::max(1.0f, newHeight + 1.0f));
        hm.flag = IsActive();
        sender_->Send(hm);
    }

    void WindowActivated(bool active) override {
        if (active) {
            BMessage sync(kMsgSyncKeymap);
            be_app_messenger.SendMessage(&sync);
        }
        BRect b = Bounds();
        HostMsg hm;
        hm.tag = kTagWindowConfigure;
        hm.window_id = window_id_;
        hm.width = static_cast<uint32_t>(std::max(1.0f, b.Width() + 1.0f));
        hm.height = static_cast<uint32_t>(std::max(1.0f, b.Height() + 1.0f));
        hm.flag = active;
        sender_->Send(hm);
    }

    bool QuitRequested() override {
        if (force_close_) {
            return true;
        }
        HostMsg hm;
        hm.tag = kTagWindowClose;
        hm.window_id = window_id_;
        // Always route forced close through HslGuiApp::kMsgDestroyWindow so
        // `windows_` erases this pointer before Quit() deletes `this`.
        if (!sender_->Send(hm) || close_sent_) {
            BMessage m(kMsgDestroyWindow);
            m.AddUInt32("wid", window_id_);
            be_app_messenger.SendMessage(&m);
            return false;
        }
        close_sent_ = true;
        return false;
    }

private:
    static BRect InitialFrame(uint32_t window_id, uint32_t width, uint32_t height) {
        BScreen screen(B_MAIN_SCREEN_ID);
        BRect sf = screen.Frame();
        uint32_t max_w = kMaxGuiDim;
        uint32_t max_h = kMaxGuiDim;
        if (sf.IsValid()) {
            max_w = static_cast<uint32_t>(std::max(320.0f, sf.Width() - 60.0f));
            max_h = static_cast<uint32_t>(std::max(240.0f, sf.Height() - 88.0f));
        }
        uint32_t w = std::clamp(width, 64u, max_w);
        uint32_t h = std::clamp(height, 64u, max_h);
        float offset_x = 40.0f + static_cast<float>((window_id % 6u) * 28u);
        float offset_y = 36.0f + static_cast<float>((window_id % 6u) * 28u);
        if (sf.IsValid()) {
            if (offset_x + static_cast<float>(w) > sf.right - 8.0f) {
                offset_x = std::max(8.0f, sf.right - static_cast<float>(w) - 8.0f);
            }
            if (offset_y + static_cast<float>(h) > sf.bottom - 8.0f) {
                offset_y = std::max(32.0f, sf.bottom - static_cast<float>(h) - 8.0f);
            }
        }
        return BRect(offset_x, offset_y,
                     offset_x + static_cast<float>(w - 1),
                     offset_y + static_cast<float>(h - 1));
    }

    uint32_t window_id_;
    std::shared_ptr<HostSender> sender_;
    HslGuestView* view_ = nullptr;
    bool force_close_ = false;
    bool close_sent_ = false;
};

struct FramePayload {
    uint32_t window_id = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t dx = 0;
    uint32_t dy = 0;
    uint32_t dw = 0;
    uint32_t dh = 0;
    uint32_t stride = 0;
    std::vector<uint8_t> pixels;
};

class HslGuiApp : public BApplication {
public:
    HslGuiApp(std::string unix_path, uint16_t tcp_port, std::string shm_area_file)
        : BApplication("application/x-vnd.HSL-GuiBridge"),
          unix_path_(std::move(unix_path)),
          tcp_port_(tcp_port),
          shm_area_file_(std::move(shm_area_file)),
          sender_(std::make_shared<HostSender>()) {
        gAppInstance.store(this);
    }

    ~HslGuiApp() override {
        gAppInstance.store(nullptr);
        StopClipboardWatch();
        StopServer();
        DetachShmArea();
    }

    void ReadyToRun() override {
        BScreen screen(B_MAIN_SCREEN_ID);
        BRect f = screen.Frame();
        if (f.IsValid()) {
            screen_w_ = static_cast<uint32_t>(std::max(640.0f, f.Width() + 1.0f));
            screen_h_ = static_cast<uint32_t>(std::max(480.0f, f.Height() + 1.0f));
        }

        if (be_clipboard != nullptr && be_clipboard->StartWatching(BMessenger(this)) == B_OK) {
            watching_clipboard_ = true;
        }

        if (!BindListener()) {
            std::fprintf(stderr, "hsl-gui: failed to bind listener\n");
            PostMessage(B_QUIT_REQUESTED);
            return;
        }
        server_thread_ = std::thread([this]() { ServerLoop(); });
    }

    bool QuitRequested() override {
        StopClipboardWatch();
        StopServer();
        DestroyAllWindows();
        return true;
    }

    void MessageReceived(BMessage* msg) override {
        switch (msg->what) {
            case kMsgCreateWindow: {
                uint32_t wid = static_cast<uint32_t>(msg->GetUInt32("wid", 0));
                uint32_t w = static_cast<uint32_t>(msg->GetUInt32("w", 640));
                uint32_t h = static_cast<uint32_t>(msg->GetUInt32("h", 480));
                const char* title = msg->GetString("title", "Linux App");
                if (wid == 0) return;
                DestroyWindow(wid);
                auto* win = new HslGuestWindow(wid, w, h, title, sender_);
                windows_[wid] = win;
                win->Show();
                return;
            }
            case kMsgTitleWindow: {
                uint32_t wid = static_cast<uint32_t>(msg->GetUInt32("wid", 0));
                const char* title = msg->GetString("title", "Linux App");
                auto it = windows_.find(wid);
                if (it != windows_.end() && it->second->LockLooper()) {
                    it->second->SetTitle(title);
                    it->second->UnlockLooper();
                }
                return;
            }
            case kMsgFrameWindow: {
                void* raw_ptr = nullptr;
                if (msg->FindPointer("frame", &raw_ptr) != B_OK || raw_ptr == nullptr) return;
                std::unique_ptr<FramePayload> fp(static_cast<FramePayload*>(raw_ptr));
                auto it = windows_.find(fp->window_id);
                if (it != windows_.end() && it->second->LockLooper()) {
                    it->second->SurfaceView()->ApplyFrame(
                        fp->width, fp->height, fp->dx, fp->dy, fp->dw, fp->dh,
                        fp->stride, fp->pixels.data(), fp->pixels.size());
                    it->second->UnlockLooper();
                }
                HostMsg ack;
                ack.tag = kTagFrameAck;
                ack.window_id = fp->window_id;
                ack.code = 0;
                sender_->Send(ack);
                return;
            }
            case kMsgFrameShmWindow: {
                uint32_t wid = static_cast<uint32_t>(msg->GetUInt32("wid", 0));
                uint32_t w = static_cast<uint32_t>(msg->GetUInt32("w", 0));
                uint32_t h = static_cast<uint32_t>(msg->GetUInt32("h", 0));
                uint32_t dx = static_cast<uint32_t>(msg->GetUInt32("dx", 0));
                uint32_t dy = static_cast<uint32_t>(msg->GetUInt32("dy", 0));
                uint32_t dw = static_cast<uint32_t>(msg->GetUInt32("dw", 0));
                uint32_t dh = static_cast<uint32_t>(msg->GetUInt32("dh", 0));
                uint32_t stride = static_cast<uint32_t>(msg->GetUInt32("stride", 0));
                uint32_t shm_off = static_cast<uint32_t>(msg->GetUInt32("off", 0));
                uint32_t seq = static_cast<uint32_t>(msg->GetUInt32("seq", 0));
                std::atomic_thread_fence(std::memory_order_acquire);
                {
                    std::lock_guard<std::mutex> shm_lock(shm_mu_);
                    uint64_t need = static_cast<uint64_t>(shm_off)
                        + static_cast<uint64_t>(stride) * dh;
                    if (shm_ptr_ != nullptr && need <= shm_size_) {
                        auto it = windows_.find(wid);
                        if (it != windows_.end() && it->second->LockLooper()) {
                            it->second->SurfaceView()->ApplyFrame(
                                w, h, dx, dy, dw, dh, stride,
                                shm_ptr_ + shm_off, shm_size_ - shm_off);
                            it->second->UnlockLooper();
                        }
                    }
                }
                HostMsg ack;
                ack.tag = kTagFrameAck;
                ack.window_id = wid;
                ack.code = seq;
                sender_->Send(ack);
                return;
            }
            case kMsgDestroyWindow: {
                uint32_t wid = static_cast<uint32_t>(msg->GetUInt32("wid", 0));
                DestroyWindow(wid);
                return;
            }
            case kMsgDestroyAll: {
                DestroyAllWindows();
                return;
            }
            case kMsgClipboardSet: {
                const void* raw = nullptr;
                ssize_t raw_len = 0;
                std::string text;
                if (msg->FindData("text", B_RAW_TYPE, &raw, &raw_len) == B_OK
                    && raw != nullptr && raw_len >= 0
                    && static_cast<size_t>(raw_len) <= kMaxGuiClipboardLen) {
                    text.assign(static_cast<const char*>(raw), static_cast<size_t>(raw_len));
                } else {
                    const char* s = msg->GetString("text", "");
                    text.assign(s);
                }
                {
                    std::lock_guard<std::mutex> lock(clipboard_mu_);
                    last_clipboard_ = text;
                }
                if (be_clipboard != nullptr && be_clipboard->Lock()) {
                    be_clipboard->Clear();
                    BMessage* clip = be_clipboard->Data();
                    if (clip != nullptr) {
                        if (!text.empty()) {
                            clip->AddData("text/plain", B_MIME_TYPE, text.data(), text.size());
                        }
                        be_clipboard->Commit();
                    }
                    be_clipboard->Unlock();
                }
                return;
            }
            case B_CLIPBOARD_CHANGED: {
                SyncHostClipboard(false);
                return;
            }
            case B_KEY_MAP_LOADED:
            case kMsgSyncKeymap: {
                SyncHostKeymap(false);
                return;
            }
            default:
                BApplication::MessageReceived(msg);
                return;
        }
    }

private:
    bool BindListener() {
        if (!unix_path_.empty()) {
            ::unlink(unix_path_.c_str());
            listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
            if (listen_fd_ < 0) return false;
            sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            if (unix_path_.size() >= sizeof(addr.sun_path)) {
                ::close(listen_fd_);
                listen_fd_ = -1;
                return false;
            }
            std::strncpy(addr.sun_path, unix_path_.c_str(), sizeof(addr.sun_path) - 1);
            if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
                ::close(listen_fd_);
                listen_fd_ = -1;
                return false;
            }
            ::chmod(unix_path_.c_str(), 0600);
            if (::listen(listen_fd_, 4) < 0) {
                ::close(listen_fd_);
                listen_fd_ = -1;
                ::unlink(unix_path_.c_str());
                return false;
            }
            return true;
        }

        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) return false;
        int opt = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(tcp_port_);
        if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0
            || ::listen(listen_fd_, 4) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        return true;
    }

    void StopServer() {
        gStopRequested.store(true);
        sender_->ShutdownActive();
        if (listen_fd_ >= 0) {
            ::shutdown(listen_fd_, SHUT_RDWR);
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        if (server_thread_.joinable()) {
            server_thread_.join();
        }
        if (!unix_path_.empty()) {
            ::unlink(unix_path_.c_str());
        }
    }

    void ServerLoop() {
        BMessenger self(this);
        while (!gStopRequested.load()) {
            pollfd pfd{};
            pfd.fd = listen_fd_;
            pfd.events = POLLIN;
            int rc = ::poll(&pfd, 1, 200);
            if (rc <= 0) continue;

            int client_fd = ::accept(listen_fd_, nullptr, nullptr);
            if (client_fd < 0) continue;
            int rcvbuf = 262144;
            ::setsockopt(client_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
            HandleConnection(client_fd, self);
            sender_->ClearFd(client_fd);
            ::close(client_fd);
            BMessage clear(kMsgDestroyAll);
            self.SendMessage(&clear);
        }
    }

    void HandleConnection(int fd, BMessenger& self) {
        GuestMsg hello;
        if (!ReadGuestMsg(fd, hello) || hello.tag != kTagHello
            || hello.version != kGuiProtocolVersion) {
            return;
        }

        HostMsg ack;
        ack.tag = kTagHelloAck;
        ack.version = kGuiProtocolVersion;
        ack.flag = true;
        ack.width = screen_w_;
        ack.height = screen_h_;
        if (!WriteHostMsg(fd, ack)) {
            return;
        }
        sender_->SetFd(fd);
        SyncHostKeymap(true);
        SyncHostClipboard(true);
        size_t attached_shm = TryAttachShmArea();
        HostMsg cap;
        cap.tag = kTagFrameAck;
        cap.window_id = 0;
        cap.code = static_cast<uint32_t>(attached_shm);
        sender_->Send(cap);

        while (!gStopRequested.load()) {
            GuestMsg msg;
            if (!ReadGuestMsg(fd, msg)) {
                break;
            }
            switch (msg.tag) {
                case kTagWindowCreate: {
                    BMessage m(kMsgCreateWindow);
                    m.AddUInt32("wid", msg.window_id);
                    m.AddUInt32("w", msg.width);
                    m.AddUInt32("h", msg.height);
                    m.AddString("title", msg.title.c_str());
                    self.SendMessage(&m);
                    break;
                }
                case kTagWindowTitle: {
                    BMessage m(kMsgTitleWindow);
                    m.AddUInt32("wid", msg.window_id);
                    m.AddString("title", msg.title.c_str());
                    self.SendMessage(&m);
                    break;
                }
                case kTagWindowFrame: {
                    auto fp = std::make_unique<FramePayload>();
                    fp->window_id = msg.window_id;
                    fp->width = msg.width;
                    fp->height = msg.height;
                    fp->dx = msg.damage_x;
                    fp->dy = msg.damage_y;
                    fp->dw = msg.damage_w;
                    fp->dh = msg.damage_h;
                    fp->stride = msg.stride;
                    fp->pixels = std::move(msg.pixels);
                    BMessage m(kMsgFrameWindow);
                    m.AddPointer("frame", fp.get());
                    if (self.SendMessage(&m) == B_OK) {
                        fp.release();
                    }
                    break;
                }
                case kTagWindowFrameShm: {
                    BMessage m(kMsgFrameShmWindow);
                    m.AddUInt32("wid", msg.window_id);
                    m.AddUInt32("w", msg.width);
                    m.AddUInt32("h", msg.height);
                    m.AddUInt32("dx", msg.damage_x);
                    m.AddUInt32("dy", msg.damage_y);
                    m.AddUInt32("dw", msg.damage_w);
                    m.AddUInt32("dh", msg.damage_h);
                    m.AddUInt32("stride", msg.stride);
                    m.AddUInt32("off", msg.shm_offset);
                    m.AddUInt32("seq", msg.seq);
                    self.SendMessage(&m);
                    break;
                }
                case kTagWindowDestroy: {
                    BMessage m(kMsgDestroyWindow);
                    m.AddUInt32("wid", msg.window_id);
                    self.SendMessage(&m);
                    break;
                }
                case kTagClipboardSet: {
                    BMessage m(kMsgClipboardSet);
                    if (!msg.title.empty()) {
                        m.AddData("text", B_RAW_TYPE, msg.title.data(), msg.title.size());
                    }
                    self.SendMessage(&m);
                    break;
                }
                default:
                    break;
            }
        }
    }

    void DestroyWindow(uint32_t wid) {
        auto it = windows_.find(wid);
        if (it == windows_.end()) return;
        HslGuestWindow* win = it->second;
        windows_.erase(it);
        if (win->LockLooper()) {
            win->AllowClose();
            win->Quit();
        }
    }

    void DestroyAllWindows() {
        auto copy = std::move(windows_);
        windows_.clear();
        for (auto& kv : copy) {
            if (kv.second->LockLooper()) {
                kv.second->AllowClose();
                kv.second->Quit();
            }
        }
    }

    size_t TryAttachShmArea() {
        std::lock_guard<std::mutex> lock(shm_mu_);
        if (shm_area_file_.empty()) {
            return shm_size_;
        }
        FILE* f = std::fopen(shm_area_file_.c_str(), "r");
        if (f == nullptr) return shm_size_;
        int32 source_id = -1;
        unsigned long long sz = 0;
        int parsed = std::fscanf(f, "%d %llu", &source_id, &sz);
        std::fclose(f);
        if (parsed != 2 || source_id < 0 || sz < 4096 || sz > (256ull * 1024ull * 1024ull)) {
            return shm_size_;
        }
        if (shm_ptr_ != nullptr && shm_source_id_ == source_id) {
            return shm_size_;
        }
        DetachShmAreaLocked();
        void* cloned_addr = nullptr;
        area_id aid = ::clone_area("hsl_gui_fb", &cloned_addr, B_ANY_ADDRESS,
                                   B_READ_AREA, static_cast<area_id>(source_id));
        if (aid < 0 || cloned_addr == nullptr) {
            std::fprintf(stderr, "hsl-gui: clone_area(%d) failed: %d\n", source_id, aid);
            return 0;
        }
        area_info info{};
        if (::get_area_info(aid, &info) != B_OK || info.size < 4096) {
            std::fprintf(stderr, "hsl-gui: get_area_info(%d) failed\n", aid);
            ::delete_area(aid);
            return 0;
        }
        size_t safe_size = std::min(static_cast<size_t>(sz), info.size);
        shm_area_ = aid;
        shm_source_id_ = source_id;
        shm_size_ = safe_size;
        shm_ptr_ = static_cast<const uint8_t*>(cloned_addr);
        return shm_size_;
    }

    void DetachShmAreaLocked() {
        shm_ptr_ = nullptr;
        shm_size_ = 0;
        shm_source_id_ = -1;
        if (shm_area_ >= 0) {
            ::delete_area(shm_area_);
            shm_area_ = -1;
        }
    }

    void DetachShmArea() {
        std::lock_guard<std::mutex> lock(shm_mu_);
        DetachShmAreaLocked();
    }

    void StopClipboardWatch() {
        if (watching_clipboard_ && be_clipboard != nullptr) {
            be_clipboard->StopWatching(BMessenger(this));
            watching_clipboard_ = false;
        }
    }

    void SyncHostClipboard(bool force) {
        if (be_clipboard == nullptr) return;
        std::string text;
        bool has_text = false;
        if (be_clipboard->Lock()) {
            BMessage* clip = be_clipboard->Data();
            const void* raw = nullptr;
            ssize_t raw_len = 0;
            if (clip != nullptr
                && clip->FindData("text/plain", B_MIME_TYPE, &raw, &raw_len) == B_OK
                && raw != nullptr && raw_len >= 0) {
                size_t len = static_cast<size_t>(raw_len);
                if (len <= kMaxGuiClipboardLen) {
                    text.assign(static_cast<const char*>(raw), len);
                    has_text = true;
                }
            }
            be_clipboard->Unlock();
        }
        if (!has_text) return;
        {
            std::lock_guard<std::mutex> lock(clipboard_mu_);
            if (!force && text == last_clipboard_) return;
            last_clipboard_ = text;
        }
        HostMsg cm;
        cm.tag = kTagClipboardUpdate;
        cm.text = std::move(text);
        sender_->Send(cm);
    }

    void SyncHostKeymap(bool force) {
        std::string xkb = BuildCurrentHaikuXkbKeymap();
        if (xkb.empty() || xkb.size() > kMaxGuiKeymapLen) return;
        {
            std::lock_guard<std::mutex> lock(keymap_mu_);
            if (!force && xkb == last_keymap_) return;
            last_keymap_ = xkb;
        }
        HostMsg km;
        km.tag = kTagKeymap;
        km.text = std::move(xkb);
        sender_->Send(km);
    }

    std::string unix_path_;
    uint16_t tcp_port_ = kDefaultGuiPort;
    std::string shm_area_file_;
    int listen_fd_ = -1;
    uint32_t screen_w_ = 1920;
    uint32_t screen_h_ = 1080;
    std::mutex shm_mu_;
    area_id shm_area_ = -1;
    int32 shm_source_id_ = -1;
    const uint8_t* shm_ptr_ = nullptr;
    size_t shm_size_ = 0;
    std::shared_ptr<HostSender> sender_;
    std::thread server_thread_;
    std::unordered_map<uint32_t, HslGuestWindow*> windows_;
    std::mutex keymap_mu_;
    std::string last_keymap_;
    std::mutex clipboard_mu_;
    std::string last_clipboard_;
    bool watching_clipboard_ = false;
};

}  // namespace

int main(int argc, char** argv) {
    std::string unix_path;
    std::string shm_area_file;
    uint16_t tcp_port = hsl_gui::kDefaultGuiPort;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--unix") == 0 && i + 1 < argc) {
            unix_path = argv[++i];
        } else if (std::strcmp(argv[i], "--tcp") == 0 && i + 1 < argc) {
            tcp_port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (std::strcmp(argv[i], "--shm-area-file") == 0 && i + 1 < argc) {
            shm_area_file = argv[++i];
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::printf("Usage: hsl-gui [--unix <socket_path> | --tcp <port>] [--shm-area-file <path>]\n");
            return 0;
        }
    }

    ::signal(SIGINT, SignalHandler);
    ::signal(SIGTERM, SignalHandler);
    ::signal(SIGPIPE, SIG_IGN);

    HslGuiApp app(std::move(unix_path), tcp_port, std::move(shm_area_file));
    app.Run();
    return 0;
}
