// SPDX-License-Identifier: MIT
// Shared BMessage protocol constants between the Deskbar replicant (`rsl-tray`)
// and the Rust/libbe GUI bridge (`rsl-gui`).
#ifndef RSL_TRAY_PROTOCOL_H
#define RSL_TRAY_PROTOCOL_H

#include <cstdint>

static constexpr const char* kRslGuiSignature = "application/x-vnd.RSL-GuiBridge";
static constexpr const char* kRslTraySignature = "application/x-vnd.RSL-Tray";
static constexpr const char* kRslTrayReplicantName = "RSLTray";

// Deskbar replicant -> rsl-gui: register BMessenger ("tray") for live status pushes.
static constexpr uint32_t kMsgTrayRegister = 'RREG';

// rsl-gui -> Deskbar replicant: live VM status update
// Fields: "state" (int32: 0=Stopped, 1=Running, 2=Paused),
//         "memory_mib" (uint32), "cpus" (uint32).
static constexpr uint32_t kMsgTrayStatus = 'RSTS';

// Deskbar replicant -> rsl-gui: toggle or show the VM Configuration & Control Popup.
// Optional field: "where" (BPoint in screen coordinates).
static constexpr uint32_t kMsgToggleConfigPopup = 'RCFG';

// Deskbar replicant -> rsl-gui: trigger a VM lifecycle action directly.
// Field: "action" (int32: 1=Start, 2=Stop, 3=Pause, 4=Resume, 5=Restart).
static constexpr uint32_t kMsgVmAction = 'RVAC';

static constexpr int32_t kVmStateStopped = 0;
static constexpr int32_t kVmStateRunning = 1;
static constexpr int32_t kVmStatePaused = 2;

static constexpr int32_t kVmActionStatus = 0;
static constexpr int32_t kVmActionStart = 1;
static constexpr int32_t kVmActionStop = 2;
static constexpr int32_t kVmActionPause = 3;
static constexpr int32_t kVmActionResume = 4;
static constexpr int32_t kVmActionRestart = 5;

#endif  // RSL_TRAY_PROTOCOL_H
