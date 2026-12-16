// SPDX-License-Identifier: MIT
// Lightweight Deskbar tray replicant add-on (`hsl-tray`) for Haiku Subsystem for Linux (HSL).
// Renders the BeOS/Haiku HVIF vector icon with a live VM state badge (Running/Paused/Stopped),
// opens the HSL VM Configuration & Control Popup on left-click, and provides a native
// context menu on right-click. All VM control logic lives in Rust `hsl-gui` + `hsld`.

#include <Bitmap.h>
#include <Deskbar.h>
#include <IconUtils.h>
#include <InterfaceDefs.h>
#include <MenuItem.h>
#include <Message.h>
#include <Messenger.h>
#include <PopUpMenu.h>
#include <Roster.h>
#include <String.h>
#include <View.h>
#include <Window.h>

#include <algorithm>
#include <cstdint>
#include <cstring>

#include "hsl_icon_hvif.h"
#include "hsl_tray_protocol.h"

namespace {

constexpr uint32_t kMsgRemoveSelf = 'HRMV';

const char* StateLabel(int32_t state) {
    switch (state) {
        case kVmStateRunning:
            return "Running";
        case kVmStatePaused:
            return "Paused";
        default:
            return "Stopped";
    }
}

rgb_color BadgeColor(int32_t state) {
    switch (state) {
        case kVmStateRunning:
            return {46, 204, 113, 255};  // Vivid green
        case kVmStatePaused:
            return {245, 166, 35, 255};  // Warm amber
        default:
            return {142, 150, 162, 255};  // Neutral gray
    }
}

}  // namespace

class _EXPORT HslTrayView : public BView {
public:
    explicit HslTrayView(BRect frame)
        : BView(frame, kHslTrayReplicantName, B_FOLLOW_NONE,
                B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE) {}

    explicit HslTrayView(BMessage* archive)
        : BView(archive) {
        if (archive != nullptr) {
            archive->FindInt32("vm_state", &vm_state_);
            archive->FindUInt32("memory_mib", &memory_mib_);
            archive->FindUInt32("cpus", &cpus_);
        }
    }

    ~HslTrayView() override {
        delete icon_bitmap_;
        icon_bitmap_ = nullptr;
    }

    static HslTrayView* Instantiate(BMessage* archive);

    status_t Archive(BMessage* archive, bool deep = true) const override {
        status_t st = BView::Archive(archive, deep);
        if (st != B_OK) return st;
        st = archive->AddString("add_on", kHslTraySignature);
        if (st != B_OK) return st;
        st = archive->AddString("class", "HslTrayView");
        if (st != B_OK) return st;
        archive->AddInt32("vm_state", vm_state_);
        archive->AddUInt32("memory_mib", memory_mib_);
        archive->AddUInt32("cpus", cpus_);
        return B_OK;
    }

    void AttachedToWindow() override {
        BView::AttachedToWindow();
        AdoptParentColors();
        if (Parent() != nullptr) {
            SetViewColor(Parent()->ViewColor());
            SetLowColor(Parent()->ViewColor());
        } else {
            SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
            SetLowUIColor(B_PANEL_BACKGROUND_COLOR);
        }
        RenderIcon();
        UpdateToolTip();

        if (be_roster != nullptr) {
            be_roster->StartWatching(BMessenger(this),
                                     B_REQUEST_LAUNCHED | B_REQUEST_QUIT);
        }
        RegisterWithGui();
    }

    void DetachedFromWindow() override {
        if (be_roster != nullptr) {
            be_roster->StopWatching(BMessenger(this));
        }
        BView::DetachedFromWindow();
    }

    void FrameResized(float, float) override {
        RenderIcon();
        Invalidate();
    }

    void Draw(BRect updateRect) override {
        BRect b = Bounds();
        SetHighColor(LowColor());
        FillRect(updateRect);

        if (icon_bitmap_ != nullptr) {
            SetDrawingMode(B_OP_ALPHA);
            SetBlendingMode(B_PIXEL_ALPHA, B_ALPHA_OVERLAY);
            DrawBitmap(icon_bitmap_, icon_bitmap_->Bounds(), b);
            SetDrawingMode(B_OP_COPY);
        }

        // Status badge dot in bottom-right corner with a crisp dark ring.
        float dim = std::min(b.Width(), b.Height());
        float r = std::clamp(dim * 0.13f, 2.2f, 3.2f);
        BPoint center(b.right - r - 1.0f, b.bottom - r - 1.0f);
        SetHighColor(20, 24, 30, 255);
        FillEllipse(center, r + 1.0f, r + 1.0f);
        SetHighColor(BadgeColor(vm_state_));
        FillEllipse(center, r, r);
    }

    void MouseDown(BPoint where) override {
        BMessage* cur = Window() != nullptr ? Window()->CurrentMessage() : nullptr;
        int32 buttons = B_PRIMARY_MOUSE_BUTTON;
        if (cur != nullptr) {
            cur->FindInt32("buttons", &buttons);
        }

        BPoint screenPt = where;
        ConvertToScreen(&screenPt);

        if ((buttons & B_SECONDARY_MOUSE_BUTTON) != 0) {
            ShowContextMenu(screenPt);
            return;
        }

        // Left-click (or middle-click): toggle the Configuration & Control Popup.
        BMessage toggle(kMsgToggleConfigPopup);
        toggle.AddPoint("where", screenPt);
        SendToGui(toggle);
    }

    void MessageReceived(BMessage* msg) override {
        switch (msg->what) {
            case kMsgTrayStatus: {
                int32 st = vm_state_;
                uint32 mem = memory_mib_;
                uint32 cpus = cpus_;
                msg->FindInt32("state", &st);
                msg->FindUInt32("memory_mib", &mem);
                msg->FindUInt32("cpus", &cpus);
                vm_state_ = st;
                memory_mib_ = mem;
                cpus_ = cpus;
                UpdateToolTip();
                Invalidate();
                return;
            }
            case B_SOME_APP_LAUNCHED: {
                const char* sig = nullptr;
                if (msg->FindString("be:signature", &sig) == B_OK
                    && sig != nullptr && std::strcmp(sig, kHslGuiSignature) == 0) {
                    RegisterWithGui();
                }
                return;
            }
            case B_SOME_APP_QUIT: {
                const char* sig = nullptr;
                if (msg->FindString("be:signature", &sig) == B_OK
                    && sig != nullptr && std::strcmp(sig, kHslGuiSignature) == 0) {
                    vm_state_ = kVmStateStopped;
                    UpdateToolTip();
                    Invalidate();
                }
                return;
            }
            case kMsgToggleConfigPopup:
            case kMsgVmAction: {
                SendToGui(*msg);
                return;
            }
            case kMsgRemoveSelf: {
                BDeskbar deskbar;
                deskbar.RemoveItem(kHslTrayReplicantName);
                return;
            }
            default:
                BView::MessageReceived(msg);
        }
    }

private:
    void RenderIcon() {
        delete icon_bitmap_;
        icon_bitmap_ = nullptr;

        BRect b = Bounds();
        int32 side = std::max(16, static_cast<int32>(std::min(b.Width(), b.Height()) + 1.0f));
        auto* bmp = new BBitmap(BRect(0, 0, static_cast<float>(side - 1),
                                      static_cast<float>(side - 1)),
                                B_RGBA32);
        if (bmp->InitCheck() != B_OK) {
            delete bmp;
            return;
        }
        if (BIconUtils::GetVectorIcon(kHslIconHvif, sizeof(kHslIconHvif), bmp) != B_OK) {
            delete bmp;
            return;
        }
        icon_bitmap_ = bmp;
    }

    void UpdateToolTip() {
        BString tip;
        if (memory_mib_ > 0 && cpus_ > 0) {
            tip.SetToFormat("HSL Linux VM — %s (%" B_PRIu32 " MiB, %" B_PRIu32 " %s)\n"
                            "Click to configure & control VM",
                            StateLabel(vm_state_), memory_mib_, cpus_,
                            cpus_ == 1 ? "core" : "cores");
        } else {
            tip.SetToFormat("HSL Linux VM — %s\nClick to configure & control VM",
                            StateLabel(vm_state_));
        }
        SetToolTip(tip.String());
    }

    void RegisterWithGui() {
        BMessenger gui(kHslGuiSignature);
        if (!gui.IsValid()) {
            return;
        }
        BMessage reg(kMsgTrayRegister);
        reg.AddMessenger("tray", BMessenger(this));
        gui.SendMessage(&reg);
    }

    void SendToGui(const BMessage& msg) {
        BMessenger gui(kHslGuiSignature);
        if (gui.IsValid()) {
            BMessage copy(msg);
            gui.SendMessage(&copy);
        }
    }

    void ShowContextMenu(BPoint screenPt) {
        auto* menu = new BPopUpMenu("HSLTrayMenu", false, false);
        menu->SetFont(be_plain_font);
        menu->SetAsyncAutoDestruct(true);

        BString header;
        if (memory_mib_ > 0 && cpus_ > 0) {
            header.SetToFormat("HSL Linux VM: %s (%" B_PRIu32 " MiB, %" B_PRIu32 " vCPU)",
                               StateLabel(vm_state_), memory_mib_, cpus_);
        } else {
            header.SetToFormat("HSL Linux VM: %s", StateLabel(vm_state_));
        }
        auto* headerItem = new BMenuItem(header.String(), nullptr);
        headerItem->SetEnabled(false);
        menu->AddItem(headerItem);
        menu->AddSeparatorItem();

        auto* cfgMsg = new BMessage(kMsgToggleConfigPopup);
        cfgMsg->AddPoint("where", screenPt);
        menu->AddItem(new BMenuItem("Configure VM" B_UTF8_ELLIPSIS, cfgMsg));
        menu->AddSeparatorItem();

        auto addAction = [&](const char* label, int32_t action, bool enabled) {
            auto* m = new BMessage(kMsgVmAction);
            m->AddInt32("action", action);
            auto* item = new BMenuItem(label, m);
            item->SetEnabled(enabled);
            menu->AddItem(item);
        };

        if (vm_state_ == kVmStatePaused) {
            addAction("Resume VM", kVmActionResume, true);
            addAction("Restart VM", kVmActionRestart, true);
            addAction("Stop VM", kVmActionStop, true);
        } else if (vm_state_ == kVmStateRunning) {
            addAction("Start VM", kVmActionStart, false);
            addAction("Pause VM", kVmActionPause, true);
            addAction("Restart VM", kVmActionRestart, true);
            addAction("Stop VM", kVmActionStop, true);
        } else {
            addAction("Start VM", kVmActionStart, true);
            addAction("Pause VM", kVmActionPause, false);
            addAction("Stop VM", kVmActionStop, false);
        }

        menu->AddSeparatorItem();
        menu->AddItem(new BMenuItem("Remove from Deskbar", new BMessage(kMsgRemoveSelf)));
        menu->SetTargetForItems(this);
        menu->Go(screenPt, true, true, true);
    }

    BBitmap* icon_bitmap_ = nullptr;
    int32_t vm_state_ = kVmStateStopped;
    uint32_t memory_mib_ = 0;
    uint32_t cpus_ = 0;
};

HslTrayView*
HslTrayView::Instantiate(BMessage* archive) {
    if (!validate_instantiation(archive, "HslTrayView")) {
        return nullptr;
    }
    return new HslTrayView(archive);
}

extern "C" _EXPORT BView*
instantiate_deskbar_item(float maxWidth, float maxHeight) {
    float side = std::max(16.0f, std::min(maxWidth, maxHeight));
    return new HslTrayView(BRect(0.0f, 0.0f, side - 1.0f, side - 1.0f));
}
