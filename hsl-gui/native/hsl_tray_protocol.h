// SPDX-License-Identifier: MIT
// Shared BMessage protocol constants between the Deskbar replicant (`hsl-tray`)
// and the Rust/libbe GUI bridge (`hsl-gui`).
#ifndef HSL_TRAY_PROTOCOL_H
#define HSL_TRAY_PROTOCOL_H

#include <cstdint>

static constexpr const char* kHslGuiSignature = "application/x-vnd.HSL-GuiBridge";
static constexpr const char* kHslTraySignature = "application/x-vnd.HSL-Tray";
static constexpr const char* kHslTrayReplicantName = "HSLTray";

// Deskbar replicant -> hsl-gui: register BMessenger ("tray") for live status pushes.
static constexpr uint32_t kMsgTrayRegister = 'HREG';

// hsl-gui -> Deskbar replicant: live VM status update
// Fields: "state" (int32: 0=Stopped, 1=Running, 2=Paused),
//         "memory_mib" (uint32), "cpus" (uint32).
static constexpr uint32_t kMsgTrayStatus = 'HSTS';

// Deskbar replicant -> hsl-gui: toggle or show the VM Configuration & Control Popup.
// Optional field: "where" (BPoint in screen coordinates).
static constexpr uint32_t kMsgToggleConfigPopup = 'HCFG';

// Deskbar replicant -> hsl-gui: trigger a VM lifecycle action directly.
// Field: "action" (int32: 1=Start, 2=Stop, 3=Pause, 4=Resume, 5=Restart).
static constexpr uint32_t kMsgVmAction = 'HVAC';

static constexpr int32_t kVmStateStopped = 0;
static constexpr int32_t kVmStateRunning = 1;
static constexpr int32_t kVmStatePaused = 2;

static constexpr int32_t kVmActionStatus = 0;
static constexpr int32_t kVmActionStart = 1;
static constexpr int32_t kVmActionStop = 2;
static constexpr int32_t kVmActionPause = 3;
static constexpr int32_t kVmActionResume = 4;
static constexpr int32_t kVmActionRestart = 5;

#endif  // HSL_TRAY_PROTOCOL_H
