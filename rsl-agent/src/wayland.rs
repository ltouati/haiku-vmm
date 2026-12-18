// SPDX-License-Identifier: MIT
//! Lightweight in-guest Wayland compositor bridging Linux Wayland clients
//! (`/run/user/0/wayland-0`) to the RenkuOS host `rsl-gui` renderer over
//! `rsl_proto::gui` (VirtIO-Vsock port 20000 or Unix socket for tests).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rsl_proto::gui::{
    GUI_PROTOCOL_VERSION, GuiGuestMsg, GuiHostMsg, MAX_GUI_APP_ID_LEN, MAX_GUI_CLIPBOARD_LEN,
    MAX_GUI_DIM, MAX_GUI_ICON_BYTES, PNG_SIGNATURE, read_gui_host_msg, write_gui_guest_msg,
};

pub const DEFAULT_XDG_RUNTIME_DIR: &str = "/run/user/0";
pub const DEFAULT_WAYLAND_DISPLAY: &str = "wayland-0";

const AF_VSOCK: libc::c_int = 40;
const VMADDR_CID_HOST: u32 = 2;
const MAX_SHM_POOL_SIZE: usize = 256 * 1024 * 1024;
const MAX_FRAME_STRIP_BYTES: usize = 8 * 1024 * 1024;
const MAX_QUEUED_FRAME_BYTES: usize = 16 * 1024 * 1024;
const IVSHMEM_SLOT_BYTES: usize = 8 * 1024 * 1024;
const FRAME_ACK_TIMEOUT: Duration = Duration::from_millis(50);
const MFD_NOEXEC_SEAL: libc::c_uint = 0x0008;
const MAX_WL_MSG_SIZE: usize = 4096;
const MAX_PENDING_FDS: usize = 64;
const MAX_WL_OBJECTS: usize = 16_384;
const WL_SERVER_ID_START: u32 = 0xFF00_0000;
const MAX_LIVE_DATA_OFFERS: usize = 64;
const MAX_DATA_SOURCE_MIMES: usize = 32;
const MAX_CONCURRENT_CLIPBOARD_IO: usize = 8;
const CLIPBOARD_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_WL_CLIENTS: usize = 64;
const MAX_PENDING_DAMAGE: usize = 256;
const MAX_PENDING_FRAME_CBS: usize = 128;
const MAX_REGION_RECTS: usize = 64;
const MAX_CLIENT_SHM_POOLS: usize = 64;
const MAX_CLIENT_SHM_BYTES: usize = 512 * 1024 * 1024;

static ACTIVE_CLIPBOARD_IO: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct ClipboardIoGuard;

impl ClipboardIoGuard {
    #[allow(deprecated)]
    fn try_acquire() -> Option<Self> {
        ACTIVE_CLIPBOARD_IO
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CONCURRENT_CLIPBOARD_IO).then_some(n + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ClipboardIoGuard {
    fn drop(&mut self) {
        ACTIVE_CLIPBOARD_IO.fetch_sub(1, Ordering::AcqRel);
    }
}

// Wayland SHM pixel formats
const WL_SHM_FORMAT_ARGB8888: u32 = 0;
const WL_SHM_FORMAT_XRGB8888: u32 = 1;

// Wayland seat capabilities
const WL_SEAT_CAPABILITY_POINTER: u32 = 1;
const WL_SEAT_CAPABILITY_KEYBOARD: u32 = 2;

// Wayland xdg_toplevel states & decoration modes (xdg_wm_base v2)
const XDG_TOPLEVEL_STATE_ACTIVATED: u32 = 4;
const XDG_TOPLEVEL_STATE_TILED_LEFT: u32 = 5;
const XDG_TOPLEVEL_STATE_TILED_RIGHT: u32 = 6;
const XDG_TOPLEVEL_STATE_TILED_TOP: u32 = 7;
const XDG_TOPLEVEL_STATE_TILED_BOTTOM: u32 = 8;
const ZXDG_DECORATION_MODE_SERVER_SIDE: u32 = 2;

// Wayland keyboard keymap format
const WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1: u32 = 1;

// Global registry IDs
const GLOBAL_COMPOSITOR: u32 = 1;
const GLOBAL_SHM: u32 = 2;
const GLOBAL_XDG_WM_BASE: u32 = 3;
const GLOBAL_SEAT: u32 = 4;
const GLOBAL_OUTPUT: u32 = 5;
const GLOBAL_SUBCOMPOSITOR: u32 = 6;
const GLOBAL_DATA_DEVICE_MGR: u32 = 7;
const GLOBAL_XDG_DECORATION_MGR: u32 = 8;
const GLOBAL_LINUX_DMABUF: u32 = 9;
const GLOBAL_FRACTIONAL_SCALE_MGR: u32 = 10;
const GLOBAL_VIEWPORTER: u32 = 11;

// DRM FourCC formats & modifiers for zwp_linux_dmabuf_v1
const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241; // 'AR24'
const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258; // 'XR24'
const DRM_FORMAT_ABGR8888: u32 = 0x3432_4241; // 'AB24'
const DRM_FORMAT_XBGR8888: u32 = 0x3432_4258; // 'XB24'
const DRM_FORMAT_MOD_LINEAR: u64 = 0;
const DRM_FORMAT_MOD_INVALID: u64 = 0x00ff_ffff_ffff_ffff;
const ZWP_LINUX_BUFFER_PARAMS_FLAGS_Y_INVERT: u32 = 1;
const MAX_DMABUF_BUFFERS: usize = 256;
const MAX_DMABUF_PARAMS: usize = 64;

// Linux DRM / VirtIO-GPU ioctl numbers (x86_64 UAPI)
const DRM_IOCTL_GEM_CLOSE: libc::c_ulong = 0x4008_6409;
const DRM_IOCTL_PRIME_FD_TO_HANDLE: libc::c_ulong = 0xC00C_642E;
const DRM_IOCTL_VIRTGPU_MAP: libc::c_ulong = 0xC010_6441;
const DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST: libc::c_ulong = 0xC02C_6446;
const DRM_IOCTL_VIRTGPU_WAIT: libc::c_ulong = 0xC008_6448;

const DMABUF_SUPPORTED_FORMATS: &[u32] = &[
    DRM_FORMAT_ARGB8888,
    DRM_FORMAT_XRGB8888,
    DRM_FORMAT_ABGR8888,
    DRM_FORMAT_XBGR8888,
];

#[repr(C)]
struct DrmGemClose {
    handle: u32,
    pad: u32,
}

#[repr(C)]
struct DrmPrimeHandle {
    handle: u32,
    flags: u32,
    fd: i32,
}

#[repr(C)]
struct DrmVirtgpuMap {
    offset: u64,
    handle: u32,
    pad: u32,
}

#[repr(C)]
struct DrmVirtgpu3dBox {
    x: u32,
    y: u32,
    z: u32,
    w: u32,
    h: u32,
    d: u32,
}

#[repr(C)]
struct DrmVirtgpu3dTransferFromHost {
    bo_handle: u32,
    bx: DrmVirtgpu3dBox,
    level: u32,
    offset: u32,
    stride: u32,
    layer_stride: u32,
}

#[repr(C)]
struct DrmVirtgpu3dWait {
    handle: u32,
    flags: u32,
}

/// Minimal valid XKB v1 US QWERTY keymap matching standard Linux evdev keycodes (+8 XKB offset).
const MINIMAL_XKB_KEYMAP: &str = r#"xkb_keymap {
xkb_keycodes "(unnamed)" {
    minimum = 8;
    maximum = 255;
    <ESC>  = 9;
    <AE01> = 10; <AE02> = 11; <AE03> = 12; <AE04> = 13; <AE05> = 14;
    <AE06> = 15; <AE07> = 16; <AE08> = 17; <AE09> = 18; <AE10> = 19;
    <AE11> = 20; <AE12> = 21; <BKSP> = 22; <TAB>  = 23;
    <AD01> = 24; <AD02> = 25; <AD03> = 26; <AD04> = 27; <AD05> = 28;
    <AD06> = 29; <AD07> = 30; <AD08> = 31; <AD09> = 32; <AD10> = 33;
    <AD11> = 34; <AD12> = 35; <RTRN> = 36; <LCTL> = 37;
    <AC01> = 38; <AC02> = 39; <AC03> = 40; <AC04> = 41; <AC05> = 42;
    <AC06> = 43; <AC07> = 44; <AC08> = 45; <AC09> = 46; <AC10> = 47;
    <AC11> = 48; <TLDE> = 49; <LFSH> = 50; <BKSL> = 51;
    <AB01> = 52; <AB02> = 53; <AB03> = 54; <AB04> = 55; <AB05> = 56;
    <AB06> = 57; <AB07> = 58; <AB08> = 59; <AB09> = 60; <AB10> = 61;
    <RTSH> = 62; <LALT> = 64; <SPCE> = 65; <CAPS> = 66;
    <FK01> = 67; <FK02> = 68; <FK03> = 69; <FK04> = 70; <FK05> = 71;
    <FK06> = 72; <FK07> = 73; <FK08> = 74; <FK09> = 75; <FK10> = 76;
    <FK11> = 95; <FK12> = 96; <RCTL> = 105; <RALT> = 108;
    <HOME> = 110; <UP> = 111; <PGUP> = 112; <LEFT> = 113; <RGHT> = 114;
    <END> = 115; <DOWN> = 116; <PGDN> = 117; <INS> = 118; <DELE> = 119;
    <LWIN> = 133; <RWIN> = 134;
};
xkb_types "(unnamed)" {
    virtual_modifiers NumLock,Alt,LevelThree,Super;
    type "ONE_LEVEL" {
        modifiers = none;
        level_name[Level1] = "Any";
    };
    type "ALPHABETIC" {
        modifiers = Shift+Lock;
        map[Shift] = Level2;
        map[Lock] = Level2;
        level_name[Level1] = "Base";
        level_name[Level2] = "Caps";
    };
    type "TWO_LEVEL" {
        modifiers = Shift;
        map[Shift] = Level2;
        level_name[Level1] = "Base";
        level_name[Level2] = "Shift";
    };
};
xkb_compatibility "(unnamed)" {
    interpret Any+AnyOf(all) { action = SetMods(modifiers=modMapMods,clearLocks); };
};
xkb_symbols "(unnamed)" {
    key <ESC>  { [ Escape ] };
    key <AE01> { [ 1, exclam ] };
    key <AE02> { [ 2, at ] };
    key <AE03> { [ 3, numbersign ] };
    key <AE04> { [ 4, dollar ] };
    key <AE05> { [ 5, percent ] };
    key <AE06> { [ 6, asciicircum ] };
    key <AE07> { [ 7, ampersand ] };
    key <AE08> { [ 8, asterisk ] };
    key <AE09> { [ 9, parenleft ] };
    key <AE10> { [ 0, parenright ] };
    key <AE11> { [ minus, underscore ] };
    key <AE12> { [ equal, plus ] };
    key <BKSP> { [ BackSpace ] };
    key <TAB>  { [ Tab, ISO_Left_Tab ] };
    key <AD01> { [ q, Q ] }; key <AD02> { [ w, W ] }; key <AD03> { [ e, E ] };
    key <AD04> { [ r, R ] }; key <AD05> { [ t, T ] }; key <AD06> { [ y, Y ] };
    key <AD07> { [ u, U ] }; key <AD08> { [ i, I ] }; key <AD09> { [ o, O ] };
    key <AD10> { [ p, P ] }; key <AD11> { [ bracketleft, braceleft ] };
    key <AD12> { [ bracketright, braceright ] }; key <RTRN> { [ Return ] };
    key <LCTL> { [ Control_L ] };
    key <AC01> { [ a, A ] }; key <AC02> { [ s, S ] }; key <AC03> { [ d, D ] };
    key <AC04> { [ f, F ] }; key <AC05> { [ g, G ] }; key <AC06> { [ h, H ] };
    key <AC07> { [ j, J ] }; key <AC08> { [ k, K ] }; key <AC09> { [ l, L ] };
    key <AC10> { [ semicolon, colon ] }; key <AC11> { [ apostrophe, quotedbl ] };
    key <TLDE> { [ grave, asciitilde ] }; key <LFSH> { [ Shift_L ] };
    key <BKSL> { [ backslash, bar ] };
    key <AB01> { [ z, Z ] }; key <AB02> { [ x, X ] }; key <AB03> { [ c, C ] };
    key <AB04> { [ v, V ] }; key <AB05> { [ b, B ] }; key <AB06> { [ n, N ] };
    key <AB07> { [ m, M ] }; key <AB08> { [ comma, less ] };
    key <AB09> { [ period, greater ] }; key <AB10> { [ slash, question ] };
    key <RTSH> { [ Shift_R ] }; key <LALT> { [ Alt_L ] };
    key <SPCE> { [ space ] }; key <CAPS> { [ Caps_Lock ] };
    key <FK01> { [ F1 ] }; key <FK02> { [ F2 ] }; key <FK03> { [ F3 ] };
    key <FK04> { [ F4 ] }; key <FK05> { [ F5 ] }; key <FK06> { [ F6 ] };
    key <FK07> { [ F7 ] }; key <FK08> { [ F8 ] }; key <FK09> { [ F9 ] };
    key <FK10> { [ F10 ] }; key <FK11> { [ F11 ] }; key <FK12> { [ F12 ] };
    key <RCTL> { [ Control_R ] }; key <RALT> { [ Alt_R ] };
    key <HOME> { [ Home ] }; key <UP>   { [ Up ] }; key <PGUP> { [ Prior ] };
    key <LEFT> { [ Left ] }; key <RGHT> { [ Right ] }; key <END> { [ End ] };
    key <DOWN> { [ Down ] }; key <PGDN> { [ Next ] };
    key <INS>  { [ Insert ] }; key <DELE> { [ Delete ] };
    key <LWIN> { [ Super_L ] }; key <RWIN> { [ Super_R ] };
    modifier_map Shift   { <LFSH>, <RTSH> };
    modifier_map Lock    { <CAPS> };
    modifier_map Control { <LCTL>, <RCTL> };
    modifier_map Mod1    { <LALT>, <RALT> };
    modifier_map Mod4    { <LWIN>, <RWIN> };
};
};
"#;

#[repr(C)]
struct SockAddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

/// Where the in-guest Wayland bridge connects to reach the RenkuOS host `rsl-gui` renderer.
#[derive(Clone, Debug)]
pub enum GuiHostEndpoint {
    /// VirtIO-Vsock `(VMADDR_CID_HOST = 2, port)`.
    Vsock { port: u32 },
    /// Unix domain socket (used in host unit tests).
    Unix(PathBuf),
}

enum HostStream {
    Unix(UnixStream),
    Fd(OwnedFd),
}

impl HostStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Unix(s) => Ok(Self::Unix(s.try_clone()?)),
            Self::Fd(fd) => {
                let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
                if dup < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self::Fd(unsafe { OwnedFd::from_raw_fd(dup) }))
            }
        }
    }
}

impl Read for HostStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Fd(fd) => loop {
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() != ErrorKind::Interrupted {
                    return Err(err);
                }
            },
        }
    }
}

impl Write for HostStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Fd(fd) => loop {
                let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() != ErrorKind::Interrupted {
                    return Err(err);
                }
            },
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Fd(_) => Ok(()),
        }
    }
}

fn connect_host_stream(endpoint: &GuiHostEndpoint) -> io::Result<HostStream> {
    match endpoint {
        GuiHostEndpoint::Unix(path) => Ok(HostStream::Unix(UnixStream::connect(path)?)),
        GuiHostEndpoint::Vsock { port } => {
            let raw_fd =
                unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let addr = SockAddrVm {
                svm_family: AF_VSOCK as libc::sa_family_t,
                svm_reserved1: 0,
                svm_port: *port,
                svm_cid: VMADDR_CID_HOST,
                svm_flags: 0,
                svm_zero: [0; 3],
            };
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(HostStream::Fd(fd))
        }
    }
}

/// Pipe-backed wakeup queue delivering `GuiHostMsg` events into a Wayland client thread.
struct ClientEventQueue {
    queue: Mutex<VecDeque<GuiHostMsg>>,
    wake_rx: OwnedFd,
    wake_tx: OwnedFd,
}

impl ClientEventQueue {
    fn new() -> io::Result<Self> {
        let mut fds = [0 as RawFd; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            queue: Mutex::new(VecDeque::new()),
            wake_rx: unsafe { OwnedFd::from_raw_fd(fds[0]) },
            wake_tx: unsafe { OwnedFd::from_raw_fd(fds[1]) },
        })
    }

    fn rx_fd(&self) -> RawFd {
        self.wake_rx.as_raw_fd()
    }

    fn push(&self, msg: GuiHostMsg) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(msg);
        }
        let b = [1u8];
        let _ = unsafe { libc::write(self.wake_tx.as_raw_fd(), b.as_ptr().cast(), 1) };
    }

    fn drain(&self) -> Vec<GuiHostMsg> {
        let mut drain_buf = [0u8; 64];
        loop {
            let n = unsafe {
                libc::read(
                    self.wake_rx.as_raw_fd(),
                    drain_buf.as_mut_ptr().cast(),
                    drain_buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
        }
        self.queue
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }
}

/// Mapped IVSHMEM PCI BAR2 ring buffer (`4 x 8 MiB = 32 MiB`) shared directly with RenkuOS
/// `rsl-gui` for zero-copy, zero-VM-exit framebuffer transfers.
struct IvshmemRing {
    _file: fs::File,
    ptr: *mut u8,
    len: usize,
    slot_bytes: usize,
    num_slots: usize,
    next_slot: usize,
    next_seq: u32,
}

// SAFETY: Access to `IvshmemRing` is serialized through `Mutex<Option<IvshmemRing>>`.
unsafe impl Send for IvshmemRing {}

impl IvshmemRing {
    /// Discover the `ivshmem-plain` PCI device (`1af4:1110`) via Linux sysfs, enable memory
    /// space, and `mmap` its prefetchable BAR2 (`resource2`).
    fn open_pci() -> Option<Self> {
        let entries = fs::read_dir("/sys/bus/pci/devices").ok()?;
        for entry in entries.flatten() {
            let dir = entry.path();
            let Ok(vendor) = fs::read_to_string(dir.join("vendor")) else {
                continue;
            };
            let Ok(device) = fs::read_to_string(dir.join("device")) else {
                continue;
            };
            if vendor.trim().eq_ignore_ascii_case("0x1af4")
                && device.trim().eq_ignore_ascii_case("0x1110")
            {
                let _ = fs::write(dir.join("enable"), b"1");
                if let Ok(ring) = Self::from_path(&dir.join("resource2"), IVSHMEM_SLOT_BYTES) {
                    return Some(ring);
                }
            }
        }
        None
    }

    fn from_path(path: &Path, slot_bytes: usize) -> io::Result<Self> {
        let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len() as usize;
        if len < slot_bytes || slot_bytes < 4096 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "ivshmem region smaller than one slot",
            ));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let num_slots = (len / slot_bytes).clamp(1, 8);
        Ok(Self {
            _file: file,
            ptr: ptr.cast::<u8>(),
            len,
            slot_bytes,
            num_slots,
            next_slot: 0,
            next_seq: 1,
        })
    }

    fn alloc_slot(&mut self, needed_bytes: usize) -> Option<(u32, u32, &mut [u8])> {
        if needed_bytes == 0 || needed_bytes > self.slot_bytes {
            return None;
        }
        let slot_off = self.next_slot * self.slot_bytes;
        if slot_off + needed_bytes > self.len {
            return None;
        }
        self.next_slot = (self.next_slot + 1) % self.num_slots;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr.add(slot_off), needed_bytes) };
        Some((slot_off as u32, seq, slice))
    }
}

impl Drop for IvshmemRing {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

struct OutboundQueue {
    msgs: VecDeque<GuiGuestMsg>,
    queued_frame_bytes: usize,
    writer_active: bool,
}

fn msg_frame_bytes(msg: &GuiGuestMsg) -> usize {
    match msg {
        GuiGuestMsg::WindowFrame { pixels, .. } => pixels.len(),
        GuiGuestMsg::WindowIcon { png_bytes, .. } => png_bytes.len(),
        _ => 0,
    }
}

/// Shared link between all Wayland clients and the single RenkuOS host GUI renderer connection.
/// Uses a dedicated async writer thread (`rsl-gui-tx`) so multi-hundred-KiB frame transfers over
/// VirtIO-Vsock never block `WaylandClient::run` from forwarding keyboard/mouse input events.
struct SharedHostBridge {
    endpoint: GuiHostEndpoint,
    connect_lock: Mutex<()>,
    tx: Mutex<OutboundQueue>,
    tx_data_cv: Condvar,
    tx_space_cv: Condvar,
    screen_size: Mutex<(u32, u32)>,
    keymap: Mutex<String>,
    clipboard: Mutex<(u64, String)>,
    ivshmem: Mutex<Option<IvshmemRing>>,
    host_shm_size: AtomicU32,
    host_supports_ack: AtomicBool,
    in_flight_shm: AtomicU32,
    next_window_id: AtomicU32,
    conn_gen: AtomicU64,
    window_routes: Mutex<HashMap<u32, Arc<ClientEventQueue>>>,
    client_queues: Mutex<Vec<Weak<ClientEventQueue>>>,
    stop: Arc<AtomicBool>,
}

impl SharedHostBridge {
    #[cfg(test)]
    fn new(endpoint: GuiHostEndpoint, stop: Arc<AtomicBool>) -> Arc<Self> {
        Self::new_with_ivshmem(endpoint, stop, None)
    }

    fn new_with_ivshmem(
        endpoint: GuiHostEndpoint,
        stop: Arc<AtomicBool>,
        ivshmem: Option<IvshmemRing>,
    ) -> Arc<Self> {
        Arc::new(Self {
            endpoint,
            connect_lock: Mutex::new(()),
            tx: Mutex::new(OutboundQueue {
                msgs: VecDeque::new(),
                queued_frame_bytes: 0,
                writer_active: false,
            }),
            tx_data_cv: Condvar::new(),
            tx_space_cv: Condvar::new(),
            screen_size: Mutex::new((1920, 1080)),
            keymap: Mutex::new(MINIMAL_XKB_KEYMAP.to_owned()),
            clipboard: Mutex::new((0, String::new())),
            ivshmem: Mutex::new(ivshmem),
            host_shm_size: AtomicU32::new(0),
            host_supports_ack: AtomicBool::new(false),
            in_flight_shm: AtomicU32::new(0),
            next_window_id: AtomicU32::new(1),
            conn_gen: AtomicU64::new(0),
            window_routes: Mutex::new(HashMap::new()),
            client_queues: Mutex::new(Vec::new()),
            stop,
        })
    }

    fn host_supports_ack(&self) -> bool {
        self.host_supports_ack.load(Ordering::Acquire)
    }

    fn conn_gen(&self) -> u64 {
        self.conn_gen.load(Ordering::Acquire)
    }

    /// Attempt zero-copy frame transmission through the IVSHMEM PCI BAR ring.
    /// Returns `Some(strips_sent)` if all strips were written to IVSHMEM and queued as 45-byte
    /// `WindowFrameShm` descriptors; returns `None` if SHM is unavailable or saturated.
    fn try_send_frame_shm(
        self: &Arc<Self>,
        wid: u32,
        buf_size: (u32, u32),
        damage: (u32, u32, u32, u32),
        src_origin: (u32, u32),
        src_pixels: &[u8],
        src_stride: usize,
    ) -> Option<u32> {
        let host_sz = self.host_shm_size.load(Ordering::Acquire) as usize;
        if host_sz == 0 {
            return None;
        }
        let (buf_w, buf_h) = buf_size;
        let (dx, dy, dw, dh) = damage;
        let (src_x, src_y) = src_origin;
        if dw == 0 || dh == 0 {
            return Some(0);
        }
        let row_bytes = (dw as usize) * 4;
        let mut guard = self.ivshmem.lock().ok()?;
        let ring = guard.as_mut()?;
        let effective_len = ring.len.min(host_sz);
        if effective_len < ring.slot_bytes || row_bytes > ring.slot_bytes {
            return None;
        }
        let max_rows = (ring.slot_bytes / row_bytes).max(1) as u32;
        let num_strips = dh.div_ceil(max_rows);
        // Never overwrite an un-acked IVSHMEM slot or wrap within a single multi-strip frame.
        let in_flight = self.in_flight_shm.load(Ordering::Acquire) as usize;
        if (num_strips as usize) > ring.num_slots
            || in_flight.saturating_add(num_strips as usize) > ring.num_slots
        {
            return None;
        }
        let mut msgs = Vec::with_capacity(num_strips as usize);
        let mut y_off = 0u32;
        while y_off < dh {
            let strip_h = (dh - y_off).min(max_rows);
            let needed = row_bytes * (strip_h as usize);
            let (shm_off, seq, dst) = ring.alloc_slot(needed)?;
            if (shm_off as usize) + needed > effective_len {
                return None;
            }
            if src_x == 0 && src_stride == row_bytes {
                let src_off = ((src_y + y_off) as usize) * src_stride;
                if src_off + needed <= src_pixels.len() {
                    dst[..needed].copy_from_slice(&src_pixels[src_off..src_off + needed]);
                }
            } else {
                for row in 0..(strip_h as usize) {
                    let src_off =
                        ((src_y + y_off) as usize + row) * src_stride + (src_x as usize) * 4;
                    let dst_off = row * row_bytes;
                    if src_off + row_bytes <= src_pixels.len() {
                        dst[dst_off..dst_off + row_bytes]
                            .copy_from_slice(&src_pixels[src_off..src_off + row_bytes]);
                    }
                }
            }
            msgs.push(GuiGuestMsg::WindowFrameShm {
                window_id: wid,
                buf_width: buf_w,
                buf_height: buf_h,
                damage_x: dx,
                damage_y: dy + y_off,
                damage_w: dw,
                damage_h: strip_h,
                stride: row_bytes as u32,
                shm_offset: shm_off,
                seq,
            });
            y_off += strip_h;
        }
        std::sync::atomic::fence(Ordering::Release);
        self.in_flight_shm.fetch_add(num_strips, Ordering::AcqRel);
        drop(guard);
        let mut sent = 0u32;
        for m in msgs {
            if self.send(m).is_ok() {
                sent += 1;
            }
        }
        if sent < num_strips {
            let unsent = num_strips - sent;
            #[allow(deprecated)]
            let _ = self
                .in_flight_shm
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                    Some(v.saturating_sub(unsent))
                });
        }
        Some(sent)
    }

    fn register_client(&self, queue: &Arc<ClientEventQueue>) {
        if let Ok(mut clients) = self.client_queues.lock() {
            clients.retain(|w| w.strong_count() > 0);
            clients.push(Arc::downgrade(queue));
        }
    }

    fn current_keymap(&self) -> String {
        self.keymap
            .lock()
            .map(|k| k.clone())
            .unwrap_or_else(|_| MINIMAL_XKB_KEYMAP.to_owned())
    }

    fn current_clipboard(&self) -> (u64, String) {
        self.clipboard
            .lock()
            .map(|c| c.clone())
            .unwrap_or_else(|_| (0, String::new()))
    }

    fn broadcast_clipboard(&self, text: &str, skip_origin: Option<&Arc<ClientEventQueue>>) {
        let targets: Vec<Arc<ClientEventQueue>> = self
            .client_queues
            .lock()
            .map(|mut list| {
                list.retain(|w| w.strong_count() > 0);
                list.iter().filter_map(Weak::upgrade).collect()
            })
            .unwrap_or_default();
        for q in targets {
            if let Some(orig) = skip_origin
                && Arc::ptr_eq(&q, orig)
            {
                continue;
            }
            q.push(GuiHostMsg::ClipboardUpdate {
                text: text.to_owned(),
            });
        }
    }

    fn next_clipboard_epoch(&self) -> u64 {
        if let Ok(mut cb) = self.clipboard.lock() {
            cb.0 = cb.0.wrapping_add(1).max(1);
            cb.0
        } else {
            0
        }
    }

    fn set_clipboard_from_host(&self, text: String) {
        if let Ok(mut cb) = self.clipboard.lock() {
            cb.0 = cb.0.wrapping_add(1).max(1);
            cb.1 = text.clone();
        }
        self.broadcast_clipboard(&text, None);
    }

    fn set_clipboard_from_client(
        self: &Arc<Self>,
        origin: &Arc<ClientEventQueue>,
        raw_bytes: &[u8],
        expected_epoch: u64,
    ) -> bool {
        let text = clamp_utf8_clipboard(raw_bytes, MAX_GUI_CLIPBOARD_LEN);
        if text.is_empty() {
            return false;
        }
        if let Ok(mut cb) = self.clipboard.lock() {
            if expected_epoch != 0 && cb.0 != expected_epoch {
                // Superseded by a newer host or guest selection; discard stale async pipe read.
                return false;
            }
            cb.0 = cb.0.wrapping_add(1).max(1);
            cb.1 = text.clone();
        }
        self.broadcast_clipboard(&text, Some(origin));
        let _ = self.send(GuiGuestMsg::ClipboardSet { text });
        true
    }

    fn notify_stop(&self) {
        self.tx_data_cv.notify_all();
        self.tx_space_cv.notify_all();
    }

    fn alloc_window_id(&self) -> u32 {
        self.next_window_id.fetch_add(1, Ordering::Relaxed)
    }

    fn register_window(&self, window_id: u32, queue: Arc<ClientEventQueue>) {
        if let Ok(mut routes) = self.window_routes.lock() {
            routes.insert(window_id, queue);
        }
    }

    fn unregister_window(&self, window_id: u32) {
        if let Ok(mut routes) = self.window_routes.lock() {
            routes.remove(&window_id);
        }
    }

    fn screen_size(&self) -> (u32, u32) {
        self.screen_size.lock().map(|s| *s).unwrap_or((1920, 1080))
    }

    /// Lazily establish the host GUI connection (with `Hello` / `HelloAck` handshake)
    /// and spawn dedicated `rsl-gui-rx` and `rsl-gui-tx` I/O threads if not already connected.
    fn ensure_connected(self: &Arc<Self>) -> io::Result<()> {
        if self.tx.lock().is_ok_and(|q| q.writer_active) {
            return Ok(());
        }
        let _connect_guard = self
            .connect_lock
            .lock()
            .map_err(|_| io::Error::other("poisoned host connect lock"))?;
        if self.tx.lock().is_ok_and(|q| q.writer_active) {
            return Ok(());
        }

        let mut stream = connect_host_stream(&self.endpoint)?;
        write_gui_guest_msg(
            &mut stream,
            &GuiGuestMsg::Hello {
                version: GUI_PROTOCOL_VERSION,
            },
        )?;
        match read_gui_host_msg(&mut stream)? {
            GuiHostMsg::HelloAck {
                version,
                ok,
                screen_width,
                screen_height,
            } if version == GUI_PROTOCOL_VERSION && ok => {
                if let Ok(mut sz) = self.screen_size.lock()
                    && screen_width > 0
                    && screen_height > 0
                {
                    *sz = (
                        screen_width.min(MAX_GUI_DIM),
                        screen_height.min(MAX_GUI_DIM),
                    );
                }
            }
            other => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("unexpected GUI HelloAck: {other:?}"),
                ));
            }
        }

        let reader_stream = stream.try_clone()?;
        {
            let mut q = self
                .tx
                .lock()
                .map_err(|_| io::Error::other("poisoned host tx lock"))?;
            q.writer_active = true;
        }
        self.conn_gen.fetch_add(1, Ordering::AcqRel);

        let rx_bridge = Arc::clone(self);
        thread::Builder::new()
            .name("rsl-gui-rx".into())
            .spawn(move || rx_bridge.host_reader_loop(reader_stream))
            .map_err(io::Error::other)?;

        let tx_bridge = Arc::clone(self);
        thread::Builder::new()
            .name("rsl-gui-tx".into())
            .spawn(move || tx_bridge.host_writer_loop(stream))
            .map_err(io::Error::other)?;
        Ok(())
    }

    fn host_writer_loop(&self, mut writer: HostStream) {
        loop {
            let next = {
                let Ok(mut q) = self.tx.lock() else {
                    return;
                };
                while q.msgs.is_empty() && q.writer_active && !self.stop.load(Ordering::SeqCst) {
                    let Ok(guard) = self.tx_data_cv.wait(q) else {
                        return;
                    };
                    q = guard;
                }
                if let Some(msg) = q.msgs.pop_front() {
                    q.queued_frame_bytes =
                        q.queued_frame_bytes.saturating_sub(msg_frame_bytes(&msg));
                    self.tx_space_cv.notify_all();
                    Some(msg)
                } else {
                    None
                }
            };
            let Some(msg) = next else {
                break;
            };
            if let Err(e) = write_gui_guest_msg(&mut writer, &msg) {
                WaylandClient::log_client_disconnect(None, "host_writer_loop", &e);
                break;
            }
        }
        if let Ok(mut q) = self.tx.lock() {
            q.writer_active = false;
            q.msgs.clear();
            q.queued_frame_bytes = 0;
            self.tx_space_cv.notify_all();
        }
    }

    fn host_reader_loop(&self, mut reader: HostStream) {
        while !self.stop.load(Ordering::SeqCst) {
            match read_gui_host_msg(&mut reader) {
                Ok(GuiHostMsg::Keymap { xkb_keymap }) => {
                    if !xkb_keymap.is_empty() {
                        if let Ok(mut km) = self.keymap.lock() {
                            *km = xkb_keymap.clone();
                        }
                        let targets: Vec<Arc<ClientEventQueue>> = self
                            .client_queues
                            .lock()
                            .map(|mut list| {
                                list.retain(|w| w.strong_count() > 0);
                                list.iter().filter_map(Weak::upgrade).collect()
                            })
                            .unwrap_or_default();
                        for q in targets {
                            q.push(GuiHostMsg::Keymap {
                                xkb_keymap: xkb_keymap.clone(),
                            });
                        }
                    }
                }
                Ok(GuiHostMsg::ClipboardUpdate { text }) => {
                    self.set_clipboard_from_host(text);
                }
                Ok(GuiHostMsg::FrameAck { window_id: 0, seq }) => {
                    // Capability announcement from host: FrameAck pacing enabled + cloned SHM size.
                    self.host_supports_ack.store(true, Ordering::Release);
                    self.host_shm_size.store(seq, Ordering::Release);
                }
                Ok(msg) => {
                    if let GuiHostMsg::FrameAck { window_id, seq } = msg
                        && window_id != 0
                        && seq != 0
                    {
                        #[allow(deprecated)]
                        let _ = self.in_flight_shm.fetch_update(
                            Ordering::AcqRel,
                            Ordering::Acquire,
                            |v| Some(v.saturating_sub(1)),
                        );
                    }
                    let target_id = match &msg {
                        GuiHostMsg::WindowConfigure { window_id, .. }
                        | GuiHostMsg::WindowClose { window_id }
                        | GuiHostMsg::PointerEnter { window_id, .. }
                        | GuiHostMsg::PointerLeave { window_id }
                        | GuiHostMsg::PointerMotion { window_id, .. }
                        | GuiHostMsg::PointerButton { window_id, .. }
                        | GuiHostMsg::PointerWheel { window_id, .. }
                        | GuiHostMsg::KeyEvent { window_id, .. }
                        | GuiHostMsg::FrameAck { window_id, .. }
                        | GuiHostMsg::FileDrop { window_id, .. } => Some(*window_id),
                        GuiHostMsg::HelloAck { .. }
                        | GuiHostMsg::ClipboardUpdate { .. }
                        | GuiHostMsg::Keymap { .. } => None,
                    };
                    if let Some(wid) = target_id {
                        let sink = self
                            .window_routes
                            .lock()
                            .ok()
                            .and_then(|r| r.get(&wid).cloned());
                        if let Some(q) = sink {
                            q.push(msg);
                        }
                    }
                }
                Err(e) => {
                    WaylandClient::log_client_disconnect(None, "host_reader_loop", &e);
                    break;
                }
            }
        }
        // Mark writer inactive and reset negotiated capabilities so reconnect starts clean.
        self.host_supports_ack.store(false, Ordering::Release);
        self.host_shm_size.store(0, Ordering::Release);
        self.in_flight_shm.store(0, Ordering::Release);
        if let Ok(mut q) = self.tx.lock() {
            q.writer_active = false;
            self.tx_data_cv.notify_all();
            self.tx_space_cv.notify_all();
        }
    }

    fn send(self: &Arc<Self>, msg: GuiGuestMsg) -> io::Result<()> {
        self.send_tracked(msg).map(|_| ())
    }

    /// Enqueue `msg` for the host writer thread. Returns `Ok(true)` if a new wire message
    /// was queued, or `Ok(false)` if an identical-rect `WindowFrame` was coalesced in-place.
    fn send_tracked(self: &Arc<Self>, msg: GuiGuestMsg) -> io::Result<bool> {
        self.ensure_connected()?;
        let msg_bytes = msg_frame_bytes(&msg);
        let mut q = self
            .tx
            .lock()
            .map_err(|_| io::Error::other("poisoned host tx lock"))?;

        // Coalesce back-to-back identical-rect frames in-place so rapid cursor/omnibox
        // redraws never build up frame latency while an earlier frame is draining.
        if msg_bytes > 0
            && let (
                Some(GuiGuestMsg::WindowFrame {
                    window_id: prev_wid,
                    buf_width: prev_bw,
                    buf_height: prev_bh,
                    damage_x: prev_dx,
                    damage_y: prev_dy,
                    damage_w: prev_dw,
                    damage_h: prev_dh,
                    stride: prev_stride,
                    pixels: prev_pixels,
                }),
                GuiGuestMsg::WindowFrame {
                    window_id,
                    buf_width,
                    buf_height,
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    stride,
                    pixels,
                },
            ) = (q.msgs.back_mut(), &msg)
            && *prev_wid == *window_id
            && *prev_bw == *buf_width
            && *prev_bh == *buf_height
            && *prev_dx == *damage_x
            && *prev_dy == *damage_y
            && *prev_dw == *damage_w
            && *prev_dh == *damage_h
            && *prev_stride == *stride
            && prev_pixels.len() == pixels.len()
        {
            prev_pixels.copy_from_slice(pixels);
            return Ok(false);
        }

        if msg_bytes > 0 {
            while q.writer_active
                && !q.msgs.is_empty()
                && q.queued_frame_bytes.saturating_add(msg_bytes) > MAX_QUEUED_FRAME_BYTES
                && !self.stop.load(Ordering::SeqCst)
            {
                q = self
                    .tx_space_cv
                    .wait(q)
                    .map_err(|_| io::Error::other("poisoned host tx lock"))?;
            }
        }
        if !q.writer_active {
            return Err(io::Error::new(
                ErrorKind::NotConnected,
                "GUI host disconnected",
            ));
        }
        q.queued_frame_bytes = q.queued_frame_bytes.saturating_add(msg_bytes);
        q.msgs.push_back(msg);
        self.tx_data_cv.notify_one();
        Ok(true)
    }
}

/// Safe reader over a Wayland client's SHM pool.
/// Uses `mmap` + relaxed atomic loads ONLY when the kernel confirms `F_SEAL_SHRINK` (immune to
/// client `ftruncate` `SIGBUS`); otherwise reads via `pread(2)` so a malicious client cannot
/// trigger `SIGBUS` or violate Rust `&[u8]` aliasing rules.
struct ShmPool {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
}

fn verify_shm_fd_size(fd: RawFd, needed: usize) -> io::Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "wl_shm_pool fd is not a regular file",
        ));
    }
    if st.st_size < 0 || (st.st_size as u64) < (needed as u64) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "wl_shm_pool fd smaller than requested size",
        ));
    }
    Ok(())
}

fn is_fd_shrink_sealed(fd: RawFd) -> bool {
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    seals >= 0 && (seals & libc::F_SEAL_SHRINK) != 0
}

impl ShmPool {
    fn new(fd: OwnedFd, size: usize) -> io::Result<Self> {
        if size == 0 || size > MAX_SHM_POOL_SIZE {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid wl_shm_pool size",
            ));
        }
        verify_shm_fd_size(fd.as_raw_fd(), size)?;
        let ptr = if is_fd_shrink_sealed(fd.as_raw_fd()) {
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            p.cast::<u8>()
        } else {
            std::ptr::null_mut()
        };
        Ok(Self {
            fd,
            ptr,
            len: size,
        })
    }

    fn resize(&mut self, new_size: usize) -> io::Result<()> {
        if new_size < self.len || new_size > MAX_SHM_POOL_SIZE {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid wl_shm_pool resize",
            ));
        }
        verify_shm_fd_size(self.fd.as_raw_fd(), new_size)?;
        if !self.ptr.is_null() {
            let new_ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    new_size,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    self.fd.as_raw_fd(),
                    0,
                )
            };
            if new_ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
            self.ptr = new_ptr.cast::<u8>();
        }
        self.len = new_size;
        Ok(())
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        if !self.ptr.is_null() {
            unsafe { rsl_proto::copy_shared_relaxed(self.ptr.add(offset), dst) };
            return true;
        }
        let mut done = 0usize;
        while done < dst.len() {
            let Ok(off) = libc::off_t::try_from(offset + done) else {
                return false;
            };
            let n = unsafe {
                libc::pread(
                    self.fd.as_raw_fd(),
                    dst[done..].as_mut_ptr().cast::<libc::c_void>(),
                    dst.len() - done,
                    off,
                )
            };
            if n > 0 {
                done += n as usize;
            } else if n < 0 && io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            } else {
                // Client truncated the backing fd: zero-fill remainder safely instead of SIGBUS.
                dst[done..].fill(0);
                return true;
            }
        }
        true
    }
}

impl Drop for ShmPool {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
        }
    }
}

struct DmabufBacking {
    drm_fd: Option<Arc<OwnedFd>>,
    _dmabuf_fd: OwnedFd,
    bo_handle: u32,
    is_virtgpu: bool,
    ptr: *mut u8,
    map_len: usize,
    y_invert: bool,
    swap_rb: bool,
    opaque: bool,
}

impl DmabufBacking {
    #[allow(clippy::too_many_arguments)]
    fn import(
        drm_fd: Option<Arc<OwnedFd>>,
        dmabuf_fd: OwnedFd,
        offset: usize,
        stride: usize,
        height: usize,
        format: u32,
        flags: u32,
    ) -> io::Result<Self> {
        let map_len = stride
            .checked_mul(height)
            .and_then(|n| n.checked_add(offset))
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "dmabuf size overflow"))?;
        if map_len == 0 || map_len > MAX_CLIENT_SHM_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "dmabuf size out of range",
            ));
        }

        let mut bo_handle: u32 = 0;
        let mut is_virtgpu = false;
        let mut ptr: *mut u8 = std::ptr::null_mut();

        if let Some(ref dfd) = drm_fd {
            let mut prime = DrmPrimeHandle {
                handle: 0,
                flags: 0,
                fd: dmabuf_fd.as_raw_fd(),
            };
            let rc = unsafe {
                libc::ioctl(
                    dfd.as_raw_fd(),
                    DRM_IOCTL_PRIME_FD_TO_HANDLE as _,
                    &mut prime,
                )
            };
            if rc == 0 && prime.handle != 0 {
                bo_handle = prime.handle;
                let mut vmap = DrmVirtgpuMap {
                    offset: 0,
                    handle: bo_handle,
                    pad: 0,
                };
                let mrc = unsafe {
                    libc::ioctl(dfd.as_raw_fd(), DRM_IOCTL_VIRTGPU_MAP as _, &mut vmap)
                };
                if mrc == 0 {
                    let p = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            map_len,
                            libc::PROT_READ,
                            libc::MAP_SHARED,
                            dfd.as_raw_fd(),
                            vmap.offset as libc::off_t,
                        )
                    };
                    if p != libc::MAP_FAILED {
                        ptr = p.cast();
                        is_virtgpu = true;
                    }
                }
            }
        }

        if ptr.is_null() {
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    dmabuf_fd.as_raw_fd(),
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                let err = io::Error::last_os_error();
                if bo_handle != 0
                    && let Some(ref dfd) = drm_fd
                {
                    let mut close = DrmGemClose {
                        handle: bo_handle,
                        pad: 0,
                    };
                    unsafe {
                        libc::ioctl(dfd.as_raw_fd(), DRM_IOCTL_GEM_CLOSE as _, &mut close);
                    }
                }
                return Err(err);
            }
            ptr = p.cast();
        }

        let swap_rb = matches!(format, DRM_FORMAT_ABGR8888 | DRM_FORMAT_XBGR8888);
        let opaque = matches!(format, DRM_FORMAT_XRGB8888 | DRM_FORMAT_XBGR8888);
        let y_invert = (flags & ZWP_LINUX_BUFFER_PARAMS_FLAGS_Y_INVERT) != 0;

        Ok(Self {
            drm_fd,
            _dmabuf_fd: dmabuf_fd,
            bo_handle,
            is_virtgpu,
            ptr,
            map_len,
            y_invert,
            swap_rb,
            opaque,
        })
    }

    fn sync_from_host(&self, x: u32, y: u32, w: u32, h: u32) {
        if !self.is_virtgpu || self.bo_handle == 0 {
            return;
        }
        let Some(ref dfd) = self.drm_fd else {
            return;
        };
        let mut xfer = DrmVirtgpu3dTransferFromHost {
            bo_handle: self.bo_handle,
            bx: DrmVirtgpu3dBox {
                x,
                y,
                z: 0,
                w,
                h,
                d: 1,
            },
            level: 0,
            offset: 0,
            stride: 0,
            layer_stride: 0,
        };
        let rc = unsafe {
            libc::ioctl(
                dfd.as_raw_fd(),
                DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST as _,
                &mut xfer,
            )
        };
        if rc == 0 {
            let mut wait = DrmVirtgpu3dWait {
                handle: self.bo_handle,
                flags: 0,
            };
            unsafe {
                libc::ioctl(dfd.as_raw_fd(), DRM_IOCTL_VIRTGPU_WAIT as _, &mut wait);
            }
        }
    }

    fn slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.map_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr, self.map_len) }
        }
    }
}

impl Drop for DmabufBacking {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.map_len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast(), self.map_len);
            }
        }
        if self.bo_handle != 0
            && let Some(ref dfd) = self.drm_fd
        {
            let mut close = DrmGemClose {
                handle: self.bo_handle,
                pad: 0,
            };
            unsafe {
                libc::ioctl(dfd.as_raw_fd(), DRM_IOCTL_GEM_CLOSE as _, &mut close);
            }
        }
    }
}

struct DmabufPlaneParam {
    fd: OwnedFd,
    offset: u32,
    stride: u32,
    modifier: u64,
}

#[derive(Default)]
struct DmabufParamsState {
    plane0: Option<DmabufPlaneParam>,
    invalid_plane: bool,
    used: bool,
}

enum BufferBacking {
    Shm(Rc<RefCell<ShmPool>>),
    Dmabuf(DmabufBacking),
}

struct BufferInfo {
    backing: BufferBacking,
    offset: usize,
    width: u32,
    height: u32,
    stride: u32,
    format: u32,
}

struct SurfaceFrame {
    width: u32,
    height: u32,
    format: u32,
    pixels: Vec<u8>,
}

type RegionRects = Vec<(i32, i32, i32, i32)>;

#[derive(Default)]
struct SurfaceState {
    pending_buffer: Option<Option<u32>>,
    last_frame: Option<SurfaceFrame>,
    /// Pending damage rects `(x, y, w, h, is_buffer_coords)`.
    /// `wl_surface.damage` sets `is_buffer_coords = false` (scaled by `buffer_scale` on commit);
    /// `wl_surface.damage_buffer` sets `is_buffer_coords = true`.
    pending_damage: Vec<(i32, i32, i32, i32, bool)>,
    pending_frame_cbs: Vec<u32>,
    xdg_surface_id: Option<u32>,
    /// Double-buffered `wl_surface.set_input_region` (`None` = no change, `Some(None)` = full surface,
    /// `Some(Some(rects))` = explicit union of rects; empty vec = input pass-through).
    pending_input_region: Option<Option<RegionRects>>,
    /// Committed input region (`None` = full surface accepts input, `Some(rects)` = explicit rects).
    input_region: Option<RegionRects>,
    /// Double-buffered `wl_surface.set_buffer_scale` (default committed scale is 1).
    pending_buffer_scale: Option<i32>,
    buffer_scale: i32,
    /// Double-buffered `wp_viewport.set_destination(width, height)` (`Some(None)` clears it).
    pending_viewport_dst: Option<Option<(i32, i32)>>,
    viewport_dst: Option<(i32, i32)>,
}

struct SubsurfaceState {
    surface_id: u32,
    parent_id: u32,
    x: i32,
    y: i32,
    pending_x: i32,
    pending_y: i32,
}

#[derive(Default, Clone, Copy)]
struct XdgPositionerState {
    width: i32,
    height: i32,
    anchor_x: i32,
    anchor_y: i32,
    anchor_w: i32,
    anchor_h: i32,
    anchor: u32,
    gravity: u32,
    constraint_adjustment: u32,
    offset_x: i32,
    offset_y: i32,
}

struct XdgPopupState {
    xdg_surface_id: u32,
    surface_id: u32,
    parent_xdg_surface_id: u32,
    x: i32,
    y: i32,
    grabbed: bool,
}

struct XdgSurfaceState {
    surface_id: u32,
    toplevel_id: Option<u32>,
    popup_id: Option<u32>,
    initial_configure_sent: bool,
    window_geometry: Option<(i32, i32, u32, u32)>,
}

struct XdgToplevelState {
    xdg_surface_id: u32,
    surface_id: u32,
    window_id: u32,
    created_on_gen: u64,
    last_sent_size: (u32, u32),
    last_crop: (i32, i32),
    pending_frame_cbs: Vec<u32>,
    pending_acks: u32,
    awaiting_ack: Option<Instant>,
    close_requested_count: u32,
    title: String,
    app_id: String,
    icon_sent: bool,
}

const MAX_DESKTOP_FILE_BYTES: u64 = 64 * 1024;

fn is_safe_icon_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

fn read_valid_png(path: &Path) -> Option<Vec<u8>> {
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() < PNG_SIGNATURE.len() as u64 {
        return None;
    }
    if meta.len() > MAX_GUI_ICON_BYTES as u64 {
        return None;
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_GUI_ICON_BYTES));
    file.take((MAX_GUI_ICON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() < PNG_SIGNATURE.len() || bytes.len() > MAX_GUI_ICON_BYTES {
        return None;
    }
    if &bytes[..PNG_SIGNATURE.len()] != PNG_SIGNATURE {
        return None;
    }
    Some(bytes)
}

fn parse_desktop_icon_entry(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_DESKTOP_FILE_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    let mut in_desktop_entry = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if in_desktop_entry && let Some(val) = line.strip_prefix("Icon=") {
            let icon = val.trim();
            if !icon.is_empty() && icon.len() <= 256 && !icon.contains('\0') {
                return Some(icon.to_owned());
            }
        }
    }
    None
}

fn is_allowed_abs_icon_path(icon_path: &str) -> bool {
    let allowed_prefix = icon_path.starts_with("/usr/share/")
        || icon_path.starts_with("/usr/local/share/")
        || icon_path.starts_with("/opt/");
    if !allowed_prefix || icon_path.contains("..") || icon_path.contains('\0') {
        return false;
    }
    icon_path
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
}

fn push_unique_token(list: &mut Vec<String>, token: &str) {
    let trimmed = token
        .strip_suffix(".png")
        .or_else(|| token.strip_suffix(".PNG"))
        .unwrap_or(token);
    if is_safe_icon_token(trimmed) && !list.iter().any(|existing| existing == trimmed) {
        list.push(trimmed.to_owned());
    }
}

fn resolve_app_icon_png_in_root(root: &Path, raw_app_id: &str) -> Option<Vec<u8>> {
    let base_id = raw_app_id
        .trim()
        .strip_suffix(".desktop")
        .unwrap_or(raw_app_id.trim());
    if !is_safe_icon_token(base_id) {
        return None;
    }

    let mut icon_tokens: Vec<String> = Vec::new();
    let lower_id = base_id.to_ascii_lowercase();
    let desktop_dirs = [
        root.join("usr/share/applications"),
        root.join("usr/local/share/applications"),
    ];
    let mut desktop_names = vec![format!("{base_id}.desktop")];
    if lower_id != base_id {
        desktop_names.push(format!("{lower_id}.desktop"));
    }

    'desktop_lookup: for dir in &desktop_dirs {
        for fname in &desktop_names {
            if let Some(icon_val) = parse_desktop_icon_entry(&dir.join(fname)) {
                if icon_val.starts_with('/') {
                    if is_allowed_abs_icon_path(&icon_val)
                        && let Some(png) = read_valid_png(&root.join(icon_val.trim_start_matches('/')))
                    {
                        return Some(png);
                    }
                } else {
                    push_unique_token(&mut icon_tokens, &icon_val);
                }
                break 'desktop_lookup;
            }
        }
    }

    push_unique_token(&mut icon_tokens, base_id);
    if lower_id != base_id {
        push_unique_token(&mut icon_tokens, &lower_id);
    }
    if let Some(last_seg) = base_id.rsplit('.').next()
        && last_seg != base_id
    {
        push_unique_token(&mut icon_tokens, last_seg);
        let last_lower = last_seg.to_ascii_lowercase();
        if last_lower != last_seg {
            push_unique_token(&mut icon_tokens, &last_lower);
        }
    }

    const SIZES: [&str; 7] = [
        "48x48", "64x64", "32x32", "128x128", "24x24", "16x16", "256x256",
    ];
    let icon_roots = [
        root.join("usr/share/icons/hicolor"),
        root.join("usr/local/share/icons/hicolor"),
    ];

    for token in &icon_tokens {
        let filename = format!("{token}.png");
        for icon_root in &icon_roots {
            for size in SIZES {
                let candidate = icon_root.join(size).join("apps").join(&filename);
                if let Some(png) = read_valid_png(&candidate) {
                    return Some(png);
                }
            }
        }
        for fallback_dir in [root.join("usr/share/pixmaps"), root.join("usr/share/icons")] {
            let candidate = fallback_dir.join(&filename);
            if let Some(png) = read_valid_png(&candidate) {
                return Some(png);
            }
        }
    }
    None
}

fn resolve_app_icon_png(app_id: &str) -> Option<Vec<u8>> {
    resolve_app_icon_png_in_root(Path::new("/"), app_id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjKind {
    Display,
    Registry,
    Compositor,
    Shm,
    ShmPool,
    Buffer,
    Surface,
    Region,
    XdgWmBase,
    XdgSurface,
    XdgToplevel,
    XdgPositioner,
    XdgPopup,
    XdgDecorationMgr,
    XdgToplevelDecoration,
    Seat,
    Pointer,
    Keyboard,
    Output,
    Subcompositor,
    Subsurface,
    DataDeviceMgr,
    DataSource,
    DataDevice,
    DataOffer,
    LinuxDmabuf,
    LinuxBufferParams,
    LinuxDmabufFeedback,
    FractionalScaleMgr,
    FractionalScale,
    Viewporter,
    Viewport,
}

/// Wayland wire-format message encoder/decoder helpers.
struct WlMsgWriter {
    buf: Vec<u8>,
}

impl WlMsgWriter {
    fn new(object_id: u32, opcode: u16) -> Self {
        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(&object_id.to_le_bytes());
        buf.extend_from_slice(&u32::from(opcode).to_le_bytes());
        Self { buf }
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    fn i32(&mut self, v: i32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    fn fixed(&mut self, v: f32) -> &mut Self {
        let f = (v * 256.0).round().clamp(i32::MIN as f32, i32::MAX as f32) as i32;
        self.i32(f)
    }

    fn string(&mut self, s: &str) -> &mut Self {
        let bytes = s.as_bytes();
        let len_with_nul = (bytes.len() + 1) as u32;
        self.u32(len_with_nul);
        self.buf.extend_from_slice(bytes);
        self.buf.push(0);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        self
    }

    fn array(&mut self, data: &[u8]) -> &mut Self {
        self.u32(data.len() as u32);
        self.buf.extend_from_slice(data);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        self
    }

    fn finish(mut self) -> Vec<u8> {
        let size = (self.buf.len() as u32) << 16;
        let opcode =
            u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) & 0xFFFF;
        self.buf[4..8].copy_from_slice(&(size | opcode).to_le_bytes());
        self.buf
    }
}

struct WlArgReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WlArgReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u32(&mut self) -> io::Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(io::Error::new(ErrorKind::InvalidData, "truncated wl u32"));
        }
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn i32(&mut self) -> io::Result<i32> {
        Ok(self.u32()? as i32)
    }

    fn string(&mut self) -> io::Result<String> {
        let len = self.u32()? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let padded = (len + 3) & !3;
        if self.pos + padded > self.buf.len() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "truncated wl string",
            ));
        }
        let raw = &self.buf[self.pos..self.pos + len];
        self.pos += padded;
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }
}

#[repr(C)]
struct AlignedCmsgBuf<const N: usize> {
    _align: [libc::cmsghdr; 0],
    buf: [u8; N],
}

fn wait_sock_writable(sock_fd: RawFd, timeout_ms: i32) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd: sock_fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(err);
    }
    if rc == 0 {
        return Err(io::Error::new(
            ErrorKind::TimedOut,
            "wayland client socket send timeout",
        ));
    }
    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
        return Err(io::Error::new(
            ErrorKind::BrokenPipe,
            "wayland client socket closed while sending",
        ));
    }
    Ok(())
}

fn send_with_opt_fd(sock_fd: RawFd, data: &[u8], fd: Option<RawFd>) -> io::Result<()> {
    if fd.is_none() {
        let mut written = 0;
        while written < data.len() {
            let n = unsafe {
                libc::send(
                    sock_fd,
                    data[written..].as_ptr().cast(),
                    data.len() - written,
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == ErrorKind::WouldBlock {
                    wait_sock_writable(sock_fd, 500)?;
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "wayland client closed",
                ));
            }
            written += n as usize;
        }
        return Ok(());
    }

    let raw_fd = fd.unwrap();
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf {
        _align: [],
        buf: [0u8; 64],
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
    if cmsg_space > cmsg_buf.buf.len() {
        return Err(io::Error::other("cmsg buffer too small"));
    }
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&raw const raw_fd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    loop {
        let n = unsafe { libc::sendmsg(sock_fd, &raw const msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == ErrorKind::WouldBlock {
                wait_sock_writable(sock_fd, 500)?;
                continue;
            }
            return Err(err);
        }
        let sent = n as usize;
        if sent < data.len() {
            return send_with_opt_fd(sock_fd, &data[sent..], None);
        }
        return Ok(());
    }
}

fn recv_with_fds(
    sock_fd: RawFd,
    buf: &mut [u8],
    fds_out: &mut VecDeque<OwnedFd>,
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf {
        _align: [],
        buf: [0u8; 256],
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.buf.len() as _;

    let n = loop {
        let r = unsafe { libc::recvmsg(sock_fd, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break r as usize;
    };

    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let data_len =
                    ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = data_len / std::mem::size_of::<RawFd>();
                for i in 0..count {
                    let mut raw_fd: RawFd = 0;
                    std::ptr::copy_nonoverlapping(
                        data_ptr.add(i * std::mem::size_of::<RawFd>()),
                        (&raw mut raw_fd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    let owned = OwnedFd::from_raw_fd(raw_fd);
                    if fds_out.len() < MAX_PENDING_FDS {
                        fds_out.push_back(owned);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }

    Ok(n)
}

fn create_keymap_memfd(keymap_text: &str) -> io::Result<(OwnedFd, u32)> {
    let bytes = keymap_text.as_bytes();
    let total_len = bytes.len() + 1; // NUL-terminated per Wayland XKB spec
    let mut raw_fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"rsl-keymap".as_ptr(),
            libc::MFD_CLOEXEC | MFD_NOEXEC_SEAL,
        ) as RawFd
    };
    if raw_fd < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        raw_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"rsl-keymap".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
    }
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut with_nul = Vec::with_capacity(total_len);
    with_nul.extend_from_slice(bytes);
    with_nul.push(0);
    let mut written = 0;
    while written < with_nul.len() {
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                with_nul[written..].as_ptr().cast(),
                with_nul.len() - written,
            )
        };
        if n <= 0 {
            return Err(io::Error::last_os_error());
        }
        written += n as usize;
    }
    let _ = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) };
    Ok((fd, total_len as u32))
}

/// Probe `/dev/dri/renderD128` (VirtIO-GPU 3D render node) and return `(fd, st_rdev)`.
#[cfg(target_os = "linux")]
fn probe_drm_render_node() -> Option<(Arc<OwnedFd>, u64)> {
    let raw = unsafe {
        libc::open(
            c"/dev/dri/renderD128".as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some((Arc::new(fd), st.st_rdev as u64))
}

#[cfg(not(target_os = "linux"))]
fn probe_drm_render_node() -> Option<(Arc<OwnedFd>, u64)> {
    None
}

/// Build a sealed read-only memfd containing the `zwp_linux_dmabuf_feedback_v1` format table
/// (each entry is 16 bytes: `{ u32 format, u32 pad, u64 modifier }`).
fn create_dmabuf_format_table_memfd(entries: &[(u32, u64)]) -> io::Result<(OwnedFd, u32)> {
    let mut raw_fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"rsl-dmabuf-fmt".as_ptr(),
            libc::MFD_CLOEXEC | MFD_NOEXEC_SEAL,
        ) as RawFd
    };
    if raw_fd < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        raw_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"rsl-dmabuf-fmt".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
    }
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut bytes = Vec::with_capacity(entries.len() * 16);
    for &(fmt, modifier) in entries {
        bytes.extend_from_slice(&fmt.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&modifier.to_le_bytes());
    }
    let mut written = 0;
    while written < bytes.len() {
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if n <= 0 {
            return Err(io::Error::last_os_error());
        }
        written += n as usize;
    }
    let _ = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) };
    Ok((fd, bytes.len() as u32))
}

/// Query the peer PID of a Unix domain socket via `SO_PEERCRED` (Linux only).
#[cfg(target_os = "linux")]
fn unix_peer_pid(fd: RawFd) -> Option<i32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc == 0 && cred.pid > 1 {
        Some(cred.pid)
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn unix_peer_pid(_fd: RawFd) -> Option<i32> {
    None
}

/// Gracefully terminate a Wayland client process on repeated/force host window close.
/// Sends `SIGTERM` first (to the process group if `pid` is its own group leader, like apps
/// spawned by `rsl-agent`, otherwise to `pid` alone), and pins the exact process instance
/// with `pidfd_open` so a wedged client that ignores `SIGTERM` is escalated to `SIGKILL`
/// after `grace` with zero PID-reuse race.
#[cfg(target_os = "linux")]
fn terminate_peer_process(pid: i32) {
    terminate_peer_process_with_grace(pid, Duration::from_secs(3));
}

#[cfg(target_os = "linux")]
fn terminate_peer_process_with_grace(pid: i32, grace: Duration) {
    let self_pid = std::process::id() as i32;
    if pid <= 1 || pid == self_pid {
        return;
    }

    // Pin the exact process instance BEFORE sending SIGTERM so the watchdog cannot kill a
    // recycled PID even if the original process exits immediately.
    let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) as RawFd };
    let pidfd = if pidfd_raw >= 0 {
        Some(unsafe { OwnedFd::from_raw_fd(pidfd_raw) })
    } else {
        None
    };

    let pgid = unsafe { libc::getpgid(pid) };
    let self_pgid = unsafe { libc::getpgid(0) };
    unsafe {
        if pgid == pid && pgid != self_pgid && pgid > 1 {
            libc::kill(-pid, libc::SIGTERM);
        } else {
            libc::kill(pid, libc::SIGTERM);
        }
    }

    if let Some(pfd) = pidfd {
        let _ = thread::Builder::new()
            .name("rsl-wl-reap".into())
            .spawn(move || {
                let deadline = Instant::now() + grace;
                loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        unsafe {
                            let _ = libc::syscall(
                                libc::SYS_pidfd_send_signal,
                                pfd.as_raw_fd(),
                                libc::SIGKILL,
                                std::ptr::null::<libc::c_void>(),
                                0u32,
                            );
                        }
                        break;
                    }
                    let timeout_ms = rem.as_millis().min(i32::MAX as u128) as i32;
                    let mut pollfd = libc::pollfd {
                        fd: pfd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&raw mut pollfd, 1, timeout_ms) };
                    if rc > 0 {
                        // Process exited cleanly on SIGTERM.
                        break;
                    }
                    if rc < 0 && io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                        break;
                    }
                }
            });
    }
}

#[cfg(not(target_os = "linux"))]
fn terminate_peer_process(_pid: i32) {}

/// Compute `xdg_popup` `(x, y)` relative to its parent's window geometry per `xdg_positioner`
/// `anchor` (0..=8) and `gravity` (0..=8) enums + `(offset_x, offset_y)`.
fn compute_positioner_origin(pos: &XdgPositionerState, pw: i32, ph: i32) -> (i32, i32) {
    // xdg_positioner.anchor:
    // 0=none, 1=top, 2=bottom, 3=left, 4=right, 5=top_left, 6=bottom_left, 7=top_right, 8=bottom_right
    let ax = match pos.anchor {
        3 | 5 | 6 => pos.anchor_x,
        4 | 7 | 8 => pos.anchor_x.saturating_add(pos.anchor_w),
        _ => pos.anchor_x.saturating_add(pos.anchor_w / 2),
    };
    let ay = match pos.anchor {
        1 | 5 | 7 => pos.anchor_y,
        2 | 6 | 8 => pos.anchor_y.saturating_add(pos.anchor_h),
        // Preserve legacy bottom-anchor default when client leaves anchor=0 & gravity=0
        0 if pos.gravity == 0 => pos.anchor_y.saturating_add(pos.anchor_h),
        _ => pos.anchor_y.saturating_add(pos.anchor_h / 2),
    };
    // xdg_positioner.gravity:
    // 0=none, 1=top, 2=bottom, 3=left, 4=right, 5=top_left, 6=bottom_left, 7=top_right, 8=bottom_right
    let gx = match pos.gravity {
        4 | 7 | 8 => ax,
        3 | 5 | 6 => ax.saturating_sub(pw),
        0 if pos.anchor == 0 => pos.anchor_x,
        _ => ax.saturating_sub(pw / 2),
    };
    let gy = match pos.gravity {
        2 | 6 | 8 => ay,
        1 | 5 | 7 => ay.saturating_sub(ph),
        0 if pos.anchor == 0 => ay,
        _ => ay.saturating_sub(ph / 2),
    };
    (
        gx.saturating_add(pos.offset_x),
        gy.saturating_add(pos.offset_y),
    )
}

/// Per-client Wayland protocol state machine.
struct WaylandClient {
    stream: UnixStream,
    peer_pid: Option<i32>,
    force_disconnect: bool,
    bridge: Arc<SharedHostBridge>,
    host_events: Arc<ClientEventQueue>,
    start_time: Instant,
    serial: u32,
    objects: HashMap<u32, ObjKind>,
    pools: HashMap<u32, Rc<RefCell<ShmPool>>>,
    buffers: HashMap<u32, BufferInfo>,
    regions: HashMap<u32, RegionRects>,
    surfaces: HashMap<u32, SurfaceState>,
    subsurfaces: HashMap<u32, SubsurfaceState>,
    surface_to_subsurface: HashMap<u32, u32>,
    surface_children: HashMap<u32, Vec<u32>>,
    positioners: HashMap<u32, XdgPositionerState>,
    popups: HashMap<u32, XdgPopupState>,
    popup_order: Vec<u32>,
    xdg_surfaces: HashMap<u32, XdgSurfaceState>,
    toplevels: HashMap<u32, XdgToplevelState>,
    window_to_toplevel: HashMap<u32, u32>,
    outputs: Vec<u32>,
    pointers: Vec<u32>,
    keyboards: Vec<u32>,
    data_devices: Vec<u32>,
    data_sources: HashMap<u32, Vec<String>>,
    active_selection_source: Option<u32>,
    data_offers: HashMap<u32, String>,
    data_offer_order: VecDeque<u32>,
    next_server_obj_id: u32,
    last_offered_clipboard_gen: u64,
    focused_kb_surface: Option<u32>,
    focused_ptr_surface: Option<u32>,
    last_ptr_pos: (f32, f32),
    drm_render_fd: Option<Arc<OwnedFd>>,
    drm_render_dev_t: Option<u64>,
    dmabuf_params: HashMap<u32, DmabufParamsState>,
    is_xwayland_client: bool,
    cursor_surfaces: HashSet<u32>,
    viewports: HashMap<u32, u32>,
    deferred_frame_cbs: Vec<(Instant, u32)>,
}

fn is_pid_xwayland(pid: Option<i32>) -> bool {
    let Some(p) = pid else {
        return false;
    };
    fs::read_to_string(format!("/proc/{p}/comm"))
        .map(|s| s.trim() == "Xwayland")
        .unwrap_or(false)
}

/// Compute `(wl_output.scale, wp_fractional_scale_v1.preferred_scale)` from the host screen
/// resolution and optional `RSL_SCALE` override (e.g. `1`, `1.5`, `2`).
/// Automatically enables 2x HiDPI on Retina / 4K-class displays (`>= 2560x1440`).
fn compute_output_scale(screen_w: u32, screen_h: u32, env_override: Option<&str>) -> (i32, u32) {
    if let Some(raw) = env_override
        && let Ok(v) = raw.trim().parse::<f32>()
        && v.is_finite()
        && v >= 1.0
    {
        let clamped = v.clamp(1.0, 3.0);
        let int_scale = (clamped.round() as i32).clamp(1, 3);
        let frac_120 = (clamped * 120.0).round() as u32;
        return (int_scale, frac_120);
    }
    if screen_w >= 2560 && screen_h >= 1440 {
        (2, 240)
    } else {
        (1, 120)
    }
}

impl WaylandClient {
    fn new(stream: UnixStream, bridge: Arc<SharedHostBridge>) -> io::Result<Self> {
        let peer_pid = unix_peer_pid(stream.as_raw_fd());
        let is_xwayland_client = is_pid_xwayland(peer_pid);
        let mut objects = HashMap::new();
        objects.insert(1, ObjKind::Display);
        let host_events = Arc::new(ClientEventQueue::new()?);
        bridge.register_client(&host_events);
        let (drm_render_fd, drm_render_dev_t) = match probe_drm_render_node() {
            Some((fd, dev_t)) => (Some(fd), Some(dev_t)),
            None => {
                // In unit tests without /dev/dri/renderD128, still expose a synthetic dev_t so
                // zwp_linux_dmabuf_v1 protocol tests run deterministically in CI.
                #[cfg(test)]
                let fallback = (None, Some(0x0000_0000_0000_E280u64));
                #[cfg(not(test))]
                let fallback = (None, None);
                fallback
            }
        };
        Ok(Self {
            stream,
            peer_pid,
            force_disconnect: false,
            bridge,
            host_events,
            start_time: Instant::now(),
            serial: 1,
            objects,
            pools: HashMap::new(),
            buffers: HashMap::new(),
            regions: HashMap::new(),
            surfaces: HashMap::new(),
            subsurfaces: HashMap::new(),
            surface_to_subsurface: HashMap::new(),
            surface_children: HashMap::new(),
            positioners: HashMap::new(),
            popups: HashMap::new(),
            popup_order: Vec::new(),
            xdg_surfaces: HashMap::new(),
            toplevels: HashMap::new(),
            window_to_toplevel: HashMap::new(),
            outputs: Vec::new(),
            pointers: Vec::new(),
            keyboards: Vec::new(),
            data_devices: Vec::new(),
            data_sources: HashMap::new(),
            active_selection_source: None,
            data_offers: HashMap::new(),
            data_offer_order: VecDeque::new(),
            next_server_obj_id: WL_SERVER_ID_START,
            last_offered_clipboard_gen: 0,
            focused_kb_surface: None,
            focused_ptr_surface: None,
            last_ptr_pos: (0.0, 0.0),
            drm_render_fd,
            drm_render_dev_t,
            dmabuf_params: HashMap::new(),
            is_xwayland_client,
            cursor_surfaces: HashSet::new(),
            viewports: HashMap::new(),
            deferred_frame_cbs: Vec::new(),
        })
    }

    fn alloc_server_obj_id(&mut self) -> u32 {
        for _ in 0..=MAX_LIVE_DATA_OFFERS {
            let id = self.next_server_obj_id;
            self.next_server_obj_id = if id >= 0xFFFF_FFFE {
                WL_SERVER_ID_START
            } else {
                id + 1
            };
            if !self.objects.contains_key(&id) {
                return id;
            }
        }
        self.next_server_obj_id
    }

    fn announce_clipboard_selection(&mut self, text: &str) -> io::Result<()> {
        for &dd_id in &self.data_devices.clone() {
            if text.is_empty() {
                let mut sel = WlMsgWriter::new(dd_id, 5); // wl_data_device.selection(NULL)
                sel.u32(0);
                self.send_wl(sel.finish())?;
                continue;
            }
            while self.data_offers.len() >= MAX_LIVE_DATA_OFFERS {
                if let Some(old_id) = self.data_offer_order.pop_front() {
                    self.data_offers.remove(&old_id);
                    self.objects.remove(&old_id);
                } else {
                    break;
                }
            }
            let offer_id = self.alloc_server_obj_id();
            self.objects.insert(offer_id, ObjKind::DataOffer);
            self.data_offers.insert(offer_id, text.to_owned());
            self.data_offer_order.push_back(offer_id);

            let mut doff = WlMsgWriter::new(dd_id, 0); // wl_data_device.data_offer(offer_id)
            doff.u32(offer_id);
            self.send_wl(doff.finish())?;

            for mime in ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"] {
                let mut offer = WlMsgWriter::new(offer_id, 0); // wl_data_offer.offer(mime)
                offer.string(mime);
                self.send_wl(offer.finish())?;
            }

            let mut sel = WlMsgWriter::new(dd_id, 5); // wl_data_device.selection(offer_id)
            sel.u32(offer_id);
            self.send_wl(sel.finish())?;
        }
        Ok(())
    }

    fn sync_clipboard_offer_if_needed(&mut self) -> io::Result<()> {
        if self.data_devices.is_empty() || self.active_selection_source.is_some() {
            return Ok(());
        }
        let (clip_gen, text) = self.bridge.current_clipboard();
        if clip_gen != 0 && clip_gen != self.last_offered_clipboard_gen {
            self.last_offered_clipboard_gen = clip_gen;
            self.announce_clipboard_selection(&text)?;
        }
        Ok(())
    }

    fn surface_scale(&self, surf_id: u32) -> f32 {
        let Some(surf) = self.surfaces.get(&surf_id) else {
            return 1.0;
        };
        if let Some((dw, dh)) = surf.viewport_dst
            && dw > 0
            && dh > 0
            && let Some(ref f) = surf.last_frame
            && f.width > 1
            && f.height > 1
        {
            let sx = f.width as f32 / dw as f32;
            if sx.is_finite() && (0.5..=4.0).contains(&sx) {
                return sx;
            }
        }
        surf.buffer_scale.max(1) as f32
    }

    fn output_scale(&self) -> i32 {
        let (sw, sh) = self.bridge.screen_size();
        let env = std::env::var("RSL_SCALE").ok();
        compute_output_scale(sw, sh, env.as_deref()).0
    }

    fn preferred_scale_120(&self) -> u32 {
        let (sw, sh) = self.bridge.screen_size();
        let env = std::env::var("RSL_SCALE").ok();
        compute_output_scale(sw, sh, env.as_deref()).1
    }

    fn next_serial(&mut self) -> u32 {
        let s = self.serial;
        self.serial = self.serial.wrapping_add(1).max(1);
        s
    }

    fn timestamp_ms(&self) -> u32 {
        self.start_time.elapsed().as_millis() as u32
    }

    fn send_wl(&self, msg: Vec<u8>) -> io::Result<()> {
        send_with_opt_fd(self.stream.as_raw_fd(), &msg, None)
    }

    fn send_wl_with_fd(&self, msg: Vec<u8>, fd: RawFd) -> io::Result<()> {
        send_with_opt_fd(self.stream.as_raw_fd(), &msg, Some(fd))
    }

    fn send_delete_id(&self, id: u32) -> io::Result<()> {
        let mut w = WlMsgWriter::new(1, 1); // wl_display.delete_id
        w.u32(id);
        self.send_wl(w.finish())
    }

    fn insert_obj(&mut self, id: u32, kind: ObjKind) -> io::Result<()> {
        if self.objects.len() >= MAX_WL_OBJECTS {
            return Err(io::Error::other("wayland object table limit reached"));
        }
        self.objects.insert(id, kind);
        Ok(())
    }

    fn run(mut self, stop: Arc<AtomicBool>) {
        let mut rx_buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 4096];
        let mut fds: VecDeque<OwnedFd> = VecDeque::new();

        while !stop.load(Ordering::SeqCst) {
            let mut pfds = [
                libc::pollfd {
                    fd: self.stream.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.host_events.rx_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            let mut poll_ms = if self.toplevels.values().any(|t| t.awaiting_ack.is_some()) {
                16
            } else {
                100
            };
            if let Some(earliest) = self.deferred_frame_cbs.iter().map(|(at, _)| *at).min() {
                let rem = earliest.saturating_duration_since(Instant::now());
                let rem_ms = rem.as_millis().clamp(1, 16) as i32;
                poll_ms = poll_ms.min(rem_ms);
            }
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, poll_ms) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if let Err(e) = self.flush_timed_out_frame_cbs() {
                Self::log_client_disconnect(self.peer_pid, "flush_timed_out_frame_cbs", &e);
                self.cleanup_windows();
                return;
            }
            if let Err(e) = self.flush_deferred_frame_cbs() {
                Self::log_client_disconnect(self.peer_pid, "flush_deferred_frame_cbs", &e);
                self.cleanup_windows();
                return;
            }
            if rc == 0 {
                continue;
            }

            if (pfds[1].revents & libc::POLLIN) != 0 {
                for ev in self.host_events.drain() {
                    if let Err(e) = self.handle_host_event(ev) {
                        Self::log_client_disconnect(self.peer_pid, "handle_host_event", &e);
                        self.cleanup_windows();
                        return;
                    }
                    if self.force_disconnect {
                        self.cleanup_windows();
                        return;
                    }
                }
            }

            if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                match recv_with_fds(self.stream.as_raw_fd(), &mut tmp, &mut fds) {
                    Ok(0) => break,
                    Ok(n) => {
                        rx_buf.extend_from_slice(&tmp[..n]);
                        if let Err(e) = self.drain_wl_messages(&mut rx_buf, &mut fds) {
                            Self::log_client_disconnect(self.peer_pid, "drain_wl_messages", &e);
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => {
                        Self::log_client_disconnect(self.peer_pid, "recv_with_fds", &e);
                        break;
                    }
                }
            }
        }

        self.cleanup_windows();
    }

    fn log_client_disconnect(peer_pid: Option<i32>, stage: &str, err: &io::Error) {
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/tmp/rsl-wayland.log")
        {
            let _ = writeln!(f, "pid={peer_pid:?} stage={stage} err={err}");
        }
    }

    fn fire_frame_callbacks(&self, cbs: Vec<u32>) -> io::Result<()> {
        if cbs.is_empty() {
            return Ok(());
        }
        let ts = self.timestamp_ms();
        for cb_id in cbs {
            let mut done = WlMsgWriter::new(cb_id, 0);
            done.u32(ts);
            self.send_wl(done.finish())?;
            self.send_delete_id(cb_id)?;
        }
        Ok(())
    }

    fn flush_deferred_frame_cbs(&mut self) -> io::Result<()> {
        if self.deferred_frame_cbs.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let mut ready = Vec::new();
        self.deferred_frame_cbs.retain(|&(fire_at, cb_id)| {
            if now >= fire_at {
                ready.push(cb_id);
                false
            } else {
                true
            }
        });
        self.fire_frame_callbacks(ready)
    }

    fn flush_timed_out_frame_cbs(&mut self) -> io::Result<()> {
        let now = Instant::now();
        let mut to_fire = Vec::new();
        for tl in self.toplevels.values_mut() {
            if let Some(sent_at) = tl.awaiting_ack
                && now.duration_since(sent_at) >= FRAME_ACK_TIMEOUT
            {
                tl.awaiting_ack = None;
                tl.pending_acks = 0;
                to_fire.append(&mut tl.pending_frame_cbs);
            }
        }
        self.fire_frame_callbacks(to_fire)
    }

    fn cleanup_windows(&mut self) {
        let wids: Vec<u32> = self.window_to_toplevel.keys().copied().collect();
        for wid in wids {
            self.bridge.unregister_window(wid);
            let _ = self
                .bridge
                .send(GuiGuestMsg::WindowDestroy { window_id: wid });
        }
        self.window_to_toplevel.clear();
        self.toplevels.clear();
    }

    fn drain_wl_messages(
        &mut self,
        rx_buf: &mut Vec<u8>,
        fds: &mut VecDeque<OwnedFd>,
    ) -> io::Result<()> {
        let mut consumed = 0;
        while rx_buf.len() - consumed >= 8 {
            let hdr = &rx_buf[consumed..consumed + 8];
            let obj_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let size_op = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let opcode = (size_op & 0xFFFF) as u16;
            let size = (size_op >> 16) as usize;
            if !(8..=MAX_WL_MSG_SIZE).contains(&size) || !size.is_multiple_of(4) {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("invalid wayland message size {size}"),
                ));
            }
            if rx_buf.len() - consumed < size {
                break;
            }
            let payload = rx_buf[consumed + 8..consumed + size].to_vec();
            consumed += size;
            self.dispatch_wl(obj_id, opcode, &payload, fds)?;
        }
        if consumed > 0 {
            rx_buf.drain(..consumed);
        }
        Ok(())
    }

    fn dispatch_wl(
        &mut self,
        obj_id: u32,
        opcode: u16,
        payload: &[u8],
        fds: &mut VecDeque<OwnedFd>,
    ) -> io::Result<()> {
        let Some(&kind) = self.objects.get(&obj_id) else {
            return Ok(());
        };
        let mut r = WlArgReader::new(payload);

        match (kind, opcode) {
            // wl_display
            (ObjKind::Display, 0) => {
                // sync(callback: new_id)
                let cb_id = r.u32()?;
                let serial = self.next_serial();
                let mut done = WlMsgWriter::new(cb_id, 0);
                done.u32(serial);
                self.send_wl(done.finish())?;
                self.send_delete_id(cb_id)?;
            }
            (ObjKind::Display, 1) => {
                // get_registry(registry: new_id)
                let reg_id = r.u32()?;
                self.insert_obj(reg_id, ObjKind::Registry)?;
                let globals = [
                    (GLOBAL_COMPOSITOR, "wl_compositor", 4u32),
                    (GLOBAL_SHM, "wl_shm", 1),
                    (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2),
                    (GLOBAL_SEAT, "wl_seat", 5),
                    (GLOBAL_OUTPUT, "wl_output", 2),
                    (GLOBAL_SUBCOMPOSITOR, "wl_subcompositor", 1),
                    (GLOBAL_DATA_DEVICE_MGR, "wl_data_device_manager", 3),
                    (GLOBAL_XDG_DECORATION_MGR, "zxdg_decoration_manager_v1", 1),
                    (GLOBAL_FRACTIONAL_SCALE_MGR, "wp_fractional_scale_manager_v1", 1),
                    (GLOBAL_VIEWPORTER, "wp_viewporter", 1),
                ];
                for (name, iface, ver) in globals {
                    let mut g = WlMsgWriter::new(reg_id, 0);
                    g.u32(name).string(iface).u32(ver);
                    self.send_wl(g.finish())?;
                }
                if self.drm_render_dev_t.is_some() {
                    let mut g = WlMsgWriter::new(reg_id, 0);
                    g.u32(GLOBAL_LINUX_DMABUF)
                        .string("zwp_linux_dmabuf_v1")
                        .u32(4);
                    self.send_wl(g.finish())?;
                }
            }

            // wl_registry.bind
            (ObjKind::Registry, 0) => {
                let name = r.u32()?;
                let _iface = r.string()?;
                let version = r.u32()?;
                let new_id = r.u32()?;
                match name {
                    GLOBAL_COMPOSITOR => self.insert_obj(new_id, ObjKind::Compositor)?,
                    GLOBAL_SHM => {
                        self.insert_obj(new_id, ObjKind::Shm)?;
                        for fmt in [WL_SHM_FORMAT_ARGB8888, WL_SHM_FORMAT_XRGB8888] {
                            let mut w = WlMsgWriter::new(new_id, 0);
                            w.u32(fmt);
                            self.send_wl(w.finish())?;
                        }
                    }
                    GLOBAL_XDG_WM_BASE => self.insert_obj(new_id, ObjKind::XdgWmBase)?,
                    GLOBAL_SEAT => {
                        self.insert_obj(new_id, ObjKind::Seat)?;
                        let mut cap = WlMsgWriter::new(new_id, 0);
                        cap.u32(WL_SEAT_CAPABILITY_POINTER | WL_SEAT_CAPABILITY_KEYBOARD);
                        self.send_wl(cap.finish())?;
                        let mut nm = WlMsgWriter::new(new_id, 1);
                        nm.string("renku");
                        self.send_wl(nm.finish())?;
                    }
                    GLOBAL_OUTPUT => {
                        self.insert_obj(new_id, ObjKind::Output)?;
                        self.outputs.push(new_id);
                        // Connect lazily so we advertise the real RenkuOS screen resolution.
                        let _ = self.bridge.ensure_connected();
                        let (sw, sh) = self.bridge.screen_size();
                        let mut geo = WlMsgWriter::new(new_id, 0);
                        geo.i32(0)
                            .i32(0)
                            .i32(340)
                            .i32(190)
                            .i32(0)
                            .string("RenkuOS")
                            .string("RSL Display")
                            .i32(0);
                        self.send_wl(geo.finish())?;
                        let mut mode = WlMsgWriter::new(new_id, 1);
                        mode.u32(3).i32(sw as i32).i32(sh as i32).i32(60_000);
                        self.send_wl(mode.finish())?;
                        let mut scale = WlMsgWriter::new(new_id, 3);
                        scale.i32(self.output_scale());
                        self.send_wl(scale.finish())?;
                        let done = WlMsgWriter::new(new_id, 2);
                        self.send_wl(done.finish())?;
                    }
                    GLOBAL_SUBCOMPOSITOR => self.insert_obj(new_id, ObjKind::Subcompositor)?,
                    GLOBAL_DATA_DEVICE_MGR => self.insert_obj(new_id, ObjKind::DataDeviceMgr)?,
                    GLOBAL_XDG_DECORATION_MGR => {
                        self.insert_obj(new_id, ObjKind::XdgDecorationMgr)?;
                    }
                    GLOBAL_FRACTIONAL_SCALE_MGR => {
                        self.insert_obj(new_id, ObjKind::FractionalScaleMgr)?;
                    }
                    GLOBAL_VIEWPORTER => {
                        self.insert_obj(new_id, ObjKind::Viewporter)?;
                    }
                    GLOBAL_LINUX_DMABUF if self.drm_render_dev_t.is_some() => {
                        self.insert_obj(new_id, ObjKind::LinuxDmabuf)?;
                        if version < 4 {
                            for &fmt in DMABUF_SUPPORTED_FORMATS {
                                let mut f = WlMsgWriter::new(new_id, 0); // format
                                f.u32(fmt);
                                self.send_wl(f.finish())?;
                                if version >= 3 {
                                    for &modifier in &[DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_MOD_INVALID]
                                    {
                                        let mut m = WlMsgWriter::new(new_id, 1); // modifier
                                        m.u32(fmt)
                                            .u32((modifier >> 32) as u32)
                                            .u32(modifier as u32);
                                        self.send_wl(m.finish())?;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            // wl_compositor
            (ObjKind::Compositor, 0) => {
                let surf_id = r.u32()?;
                self.insert_obj(surf_id, ObjKind::Surface)?;
                self.surfaces.insert(surf_id, SurfaceState::default());
            }
            (ObjKind::Compositor, 1) => {
                let reg_id = r.u32()?;
                self.insert_obj(reg_id, ObjKind::Region)?;
                self.regions.insert(reg_id, Vec::new());
            }

            // wl_region
            (ObjKind::Region, 0) => {
                self.regions.remove(&obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::Region, 1) => {
                // add(x, y, width, height)
                let x = r.i32()?;
                let y = r.i32()?;
                let w = r.i32()?;
                let h = r.i32()?;
                if w > 0
                    && h > 0
                    && let Some(rects) = self.regions.get_mut(&obj_id)
                    && rects.len() < MAX_REGION_RECTS
                {
                    rects.push((x, y, w, h));
                }
            }
            (ObjKind::Region, 2) => {
                // subtract(x, y, width, height): drop any rect completely covered by (x,y,w,h)
                let sx = r.i32()?;
                let sy = r.i32()?;
                let sw = r.i32()?;
                let sh = r.i32()?;
                if sw > 0
                    && sh > 0
                    && let Some(rects) = self.regions.get_mut(&obj_id)
                {
                    let sx2 = sx.saturating_add(sw);
                    let sy2 = sy.saturating_add(sh);
                    rects.retain(|&(rx, ry, rw, rh)| {
                        !(rx >= sx
                            && ry >= sy
                            && rx.saturating_add(rw) <= sx2
                            && ry.saturating_add(rh) <= sy2)
                    });
                }
            }

            // wl_shm.create_pool
            (ObjKind::Shm, 0) => {
                let pool_id = r.u32()?;
                let size = r.i32()?;
                let Some(fd) = fds.pop_front() else {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "wl_shm.create_pool missing fd",
                    ));
                };
                if size <= 0 {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "wl_shm.create_pool non-positive size",
                    ));
                }
                let total_pool_bytes: usize = self
                    .pools
                    .values()
                    .fold(0usize, |acc, p| acc.saturating_add(p.borrow().len));
                if self.pools.len() >= MAX_CLIENT_SHM_POOLS
                    || total_pool_bytes.saturating_add(size as usize) > MAX_CLIENT_SHM_BYTES
                {
                    return Err(io::Error::new(
                        ErrorKind::OutOfMemory,
                        "client exceeded SHM pool limit",
                    ));
                }
                let pool = Rc::new(RefCell::new(ShmPool::new(fd, size as usize)?));
                self.insert_obj(pool_id, ObjKind::ShmPool)?;
                self.pools.insert(pool_id, pool);
            }

            // wl_shm_pool
            (ObjKind::ShmPool, 0) => {
                // create_buffer(id, offset, width, height, stride, format)
                let buf_id = r.u32()?;
                let offset = r.i32()?;
                let width = r.i32()?;
                let height = r.i32()?;
                let stride = r.i32()?;
                let format = r.u32()?;
                if offset < 0
                    || width <= 0
                    || height <= 0
                    || stride < width.saturating_mul(4)
                    || (width as u32) > MAX_GUI_DIM
                    || (height as u32) > MAX_GUI_DIM
                {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "invalid wl_shm_pool.create_buffer dimensions",
                    ));
                }
                if format != WL_SHM_FORMAT_ARGB8888 && format != WL_SHM_FORMAT_XRGB8888 {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("unsupported wl_shm format {format}"),
                    ));
                }
                let Some(pool_rc) = self.pools.get(&obj_id).cloned() else {
                    return Err(io::Error::new(ErrorKind::InvalidData, "unknown shm pool"));
                };
                let byte_span =
                    (stride as usize)
                        .checked_mul(height as usize)
                        .ok_or_else(|| {
                            io::Error::new(ErrorKind::InvalidInput, "buffer size overflow")
                        })?;
                let needed = (offset as usize).checked_add(byte_span).ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidInput, "buffer size overflow")
                })?;
                if needed > pool_rc.borrow().len {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "wl_buffer exceeds wl_shm_pool size",
                    ));
                }
                self.insert_obj(buf_id, ObjKind::Buffer)?;
                self.buffers.insert(
                    buf_id,
                    BufferInfo {
                        backing: BufferBacking::Shm(pool_rc),
                        offset: offset as usize,
                        width: width as u32,
                        height: height as u32,
                        stride: stride as u32,
                        format,
                    },
                );
            }
            (ObjKind::ShmPool, 1) => {
                // destroy: remove protocol ID; existing wl_buffers retain their Rc<RefCell<ShmPool>>.
                self.pools.remove(&obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::ShmPool, 2) => {
                // resize
                let new_size = r.i32()?;
                if new_size <= 0 {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "invalid wl_shm_pool resize",
                    ));
                }
                if let Some(pool_rc) = self.pools.get(&obj_id) {
                    let old_len = pool_rc.borrow().len;
                    let delta = (new_size as usize).saturating_sub(old_len);
                    let total_pool_bytes: usize = self
                        .pools
                        .values()
                        .fold(0usize, |acc, p| acc.saturating_add(p.borrow().len));
                    if total_pool_bytes.saturating_add(delta) > MAX_CLIENT_SHM_BYTES {
                        return Err(io::Error::new(
                            ErrorKind::OutOfMemory,
                            "client exceeded SHM pool limit on resize",
                        ));
                    }
                    pool_rc.borrow_mut().resize(new_size as usize)?;
                }
            }

            // wl_buffer.destroy
            (ObjKind::Buffer, 0) => {
                self.buffers.remove(&obj_id);
                self.objects.remove(&obj_id);
                if obj_id < WL_SERVER_ID_START {
                    self.send_delete_id(obj_id)?;
                }
            }

            // wl_surface
            (ObjKind::Surface, 0) => {
                if self.focused_ptr_surface == Some(obj_id) {
                    self.focused_ptr_surface = None;
                }
                if self.focused_kb_surface == Some(obj_id) {
                    self.focused_kb_surface = None;
                }
                self.cursor_surfaces.remove(&obj_id);
                self.viewports.retain(|_, &mut sid| sid != obj_id);
                if let Some(surf) = self.surfaces.remove(&obj_id)
                    && let Some(xs_id) = surf.xdg_surface_id
                    && xs_id >= WL_SERVER_ID_START
                {
                    self.destroy_synthetic_xwayland_window(xs_id);
                }
                if let Some(sub_id) = self.surface_to_subsurface.remove(&obj_id)
                    && let Some(sub) = self.subsurfaces.remove(&sub_id)
                    && let Some(ch) = self.surface_children.get_mut(&sub.parent_id)
                {
                    ch.retain(|&id| id != sub_id);
                }
                self.surface_children.remove(&obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::Surface, 1) => {
                // attach(buffer, x, y)
                let buf_id = r.u32()?;
                if let Some(surf) = self.surfaces.get_mut(&obj_id) {
                    surf.pending_buffer = Some(if buf_id == 0 { None } else { Some(buf_id) });
                }
            }
            (ObjKind::Surface, 2) | (ObjKind::Surface, 9) => {
                // damage(x,y,w,h) [surface-local] or damage_buffer(x,y,w,h) [buffer pixels]
                let is_buffer_coords = opcode == 9;
                let x = r.i32()?;
                let y = r.i32()?;
                let w = r.i32()?;
                let h = r.i32()?;
                if let Some(surf) = self.surfaces.get_mut(&obj_id) {
                    if surf.pending_damage.len() >= MAX_PENDING_DAMAGE {
                        surf.pending_damage.clear();
                        surf.pending_damage.push((0, 0, i32::MAX, i32::MAX, true));
                    } else {
                        surf.pending_damage.push((x, y, w, h, is_buffer_coords));
                    }
                }
            }
            (ObjKind::Surface, 3) => {
                // frame(callback: new_id)
                let cb_id = r.u32()?;
                if let Some(surf) = self.surfaces.get_mut(&obj_id)
                    && surf.pending_frame_cbs.len() < MAX_PENDING_FRAME_CBS
                {
                    surf.pending_frame_cbs.push(cb_id);
                }
            }
            (ObjKind::Surface, 5) => {
                // set_input_region(region: object) — 0 means infinite (default full surface)
                let reg_id = r.u32()?;
                let region_val = if reg_id == 0 {
                    None
                } else {
                    Some(self.regions.get(&reg_id).cloned().unwrap_or_default())
                };
                if let Some(surf) = self.surfaces.get_mut(&obj_id) {
                    surf.pending_input_region = Some(region_val);
                }
            }
            (ObjKind::Surface, 6) => {
                // commit
                self.handle_surface_commit(obj_id)?;
            }
            (ObjKind::Surface, 8) => {
                // set_buffer_scale(scale: int)
                let scale = r.i32()?;
                if scale > 0
                    && let Some(surf) = self.surfaces.get_mut(&obj_id)
                {
                    surf.pending_buffer_scale = Some(scale.clamp(1, 4));
                }
            }

            // xdg_wm_base
            (ObjKind::XdgWmBase, 0) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::XdgWmBase, 1) => {
                let pos_id = r.u32()?;
                self.insert_obj(pos_id, ObjKind::XdgPositioner)?;
                self.positioners
                    .insert(pos_id, XdgPositionerState::default());
            }
            (ObjKind::XdgWmBase, 2) => {
                // get_xdg_surface(id, surface)
                let xdg_id = r.u32()?;
                let surf_id = r.u32()?;
                self.insert_obj(xdg_id, ObjKind::XdgSurface)?;
                self.xdg_surfaces.insert(
                    xdg_id,
                    XdgSurfaceState {
                        surface_id: surf_id,
                        toplevel_id: None,
                        popup_id: None,
                        initial_configure_sent: false,
                        window_geometry: None,
                    },
                );
                if let Some(surf) = self.surfaces.get_mut(&surf_id) {
                    surf.xdg_surface_id = Some(xdg_id);
                }
            }

            // xdg_positioner
            (ObjKind::XdgPositioner, 0) => {
                self.positioners.remove(&obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::XdgPositioner, 1) => {
                // set_size(width, height)
                let w = r.i32()?;
                let h = r.i32()?;
                if let Some(pos) = self.positioners.get_mut(&obj_id) {
                    pos.width = w;
                    pos.height = h;
                }
            }
            (ObjKind::XdgPositioner, 2) => {
                // set_anchor_rect(x, y, w, h)
                let x = r.i32()?;
                let y = r.i32()?;
                let w = r.i32()?;
                let h = r.i32()?;
                if let Some(pos) = self.positioners.get_mut(&obj_id) {
                    pos.anchor_x = x;
                    pos.anchor_y = y;
                    pos.anchor_w = w;
                    pos.anchor_h = h;
                }
            }
            (ObjKind::XdgPositioner, 3) => {
                // set_anchor(anchor: u32)
                let anchor = r.u32()?;
                if let Some(pos) = self.positioners.get_mut(&obj_id) {
                    pos.anchor = anchor;
                }
            }
            (ObjKind::XdgPositioner, 4) => {
                // set_gravity(gravity: u32)
                let gravity = r.u32()?;
                if let Some(pos) = self.positioners.get_mut(&obj_id) {
                    pos.gravity = gravity;
                }
            }
            (ObjKind::XdgPositioner, 5) => {
                // set_constraint_adjustment(constraint_adjustment: u32)
                let adj = r.u32()?;
                if let Some(pos) = self.positioners.get_mut(&obj_id) {
                    pos.constraint_adjustment = adj;
                }
            }
            (ObjKind::XdgPositioner, 6) => {
                // set_offset(x: i32, y: i32)
                let x = r.i32()?;
                let y = r.i32()?;
                if let Some(pos) = self.positioners.get_mut(&obj_id) {
                    pos.offset_x = x;
                    pos.offset_y = y;
                }
            }

            // xdg_surface
            (ObjKind::XdgSurface, 0) => {
                self.xdg_surfaces.remove(&obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::XdgSurface, 1) => {
                // get_toplevel(id)
                let tl_id = r.u32()?;
                let surf_id = self
                    .xdg_surfaces
                    .get(&obj_id)
                    .map(|x| x.surface_id)
                    .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing xdg_surface"))?;
                if let Some(xs) = self.xdg_surfaces.get_mut(&obj_id) {
                    xs.toplevel_id = Some(tl_id);
                }
                let wid = self.bridge.alloc_window_id();
                self.insert_obj(tl_id, ObjKind::XdgToplevel)?;
                self.toplevels.insert(
                    tl_id,
                    XdgToplevelState {
                        xdg_surface_id: obj_id,
                        surface_id: surf_id,
                        window_id: wid,
                        created_on_gen: 0,
                        last_sent_size: (0, 0),
                        last_crop: (0, 0),
                        pending_frame_cbs: Vec::new(),
                        pending_acks: 0,
                        awaiting_ack: None,
                        close_requested_count: 0,
                        title: String::from("Linux App"),
                        app_id: String::new(),
                        icon_sent: false,
                    },
                );
                self.window_to_toplevel.insert(wid, tl_id);
                self.bridge
                    .register_window(wid, Arc::clone(&self.host_events));
            }
            (ObjKind::XdgSurface, 2) => {
                // get_popup(id, parent, positioner)
                let popup_id = r.u32()?;
                let parent_xs = r.u32()?;
                let pos_id = r.u32()?;
                let surf_id = self
                    .xdg_surfaces
                    .get(&obj_id)
                    .map(|x| x.surface_id)
                    .unwrap_or(0);
                if let Some(xs) = self.xdg_surfaces.get_mut(&obj_id) {
                    xs.popup_id = Some(popup_id);
                }
                let pos = self.positioners.get(&pos_id).copied().unwrap_or_default();
                let pw = if pos.width > 0 { pos.width } else { 200 };
                let ph = if pos.height > 0 { pos.height } else { 150 };
                let (mut px, mut py) = compute_positioner_origin(&pos, pw, ph);
                // Keep constrained popups (e.g. right-click context menus) inside the toplevel window.
                if pos.constraint_adjustment != 0
                    && let Some(tl_id) = self.find_toplevel_for_xdg_surface(parent_xs)
                    && let Some(tl) = self.toplevels.get(&tl_id)
                    && tl.last_sent_size.0 > 0
                    && tl.last_sent_size.1 > 0
                {
                    let root_scale = self.surface_scale(tl.surface_id);
                    let (par_px, par_py) = self.xdg_surface_window_origin(parent_xs);
                    let par_x = (par_px as f32 / root_scale).round() as i32;
                    let par_y = (par_py as f32 / root_scale).round() as i32;
                    let win_log_w = (tl.last_sent_size.0 as f32 / root_scale).round() as i32;
                    let win_log_h = (tl.last_sent_size.1 as f32 / root_scale).round() as i32;
                    let max_x = win_log_w.saturating_sub(pw).max(0);
                    let max_y = win_log_h.saturating_sub(ph).max(0);
                    let abs_x = par_x.saturating_add(px).clamp(0, max_x);
                    let abs_y = par_y.saturating_add(py).clamp(0, max_y);
                    px = abs_x.saturating_sub(par_x);
                    py = abs_y.saturating_sub(par_y);
                }
                self.insert_obj(popup_id, ObjKind::XdgPopup)?;
                self.popups.insert(
                    popup_id,
                    XdgPopupState {
                        xdg_surface_id: obj_id,
                        surface_id: surf_id,
                        parent_xdg_surface_id: parent_xs,
                        x: px,
                        y: py,
                        grabbed: false,
                    },
                );
                self.popup_order.push(popup_id);
                let serial = self.next_serial();
                let mut pc = WlMsgWriter::new(popup_id, 0);
                pc.i32(px).i32(py).i32(pw).i32(ph);
                self.send_wl(pc.finish())?;
                let mut xc = WlMsgWriter::new(obj_id, 0);
                xc.u32(serial);
                self.send_wl(xc.finish())?;
            }
            (ObjKind::XdgSurface, 3) => {
                // set_window_geometry(x, y, width, height)
                let gx = r.i32()?;
                let gy = r.i32()?;
                let gw = r.i32()?;
                let gh = r.i32()?;
                if let Some(xs) = self.xdg_surfaces.get_mut(&obj_id) {
                    if gw > 0 && gh > 0 {
                        xs.window_geometry = Some((gx, gy, gw as u32, gh as u32));
                    } else {
                        xs.window_geometry = None;
                    }
                }
            }

            // xdg_toplevel
            (ObjKind::XdgToplevel, 0) => {
                // destroy
                if let Some(tl) = self.toplevels.remove(&obj_id) {
                    self.window_to_toplevel.remove(&tl.window_id);
                    self.bridge.unregister_window(tl.window_id);
                    if tl.created_on_gen != 0 {
                        let _ = self.bridge.send(GuiGuestMsg::WindowDestroy {
                            window_id: tl.window_id,
                        });
                    }
                }
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::XdgToplevel, 2) => {
                // set_title
                let title = r.string()?;
                let notify = if let Some(tl) = self.toplevels.get_mut(&obj_id) {
                    tl.title.clone_from(&title);
                    if tl.created_on_gen != 0 {
                        Some(tl.window_id)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(window_id) = notify {
                    let _ = self
                        .bridge
                        .send(GuiGuestMsg::WindowTitle { window_id, title });
                }
            }
            (ObjKind::XdgToplevel, 3) => {
                // set_app_id
                let app_id = r.string()?;
                let should_send_icon = if let Some(tl) = self.toplevels.get_mut(&obj_id) {
                    let changed = tl.app_id != app_id;
                    if changed {
                        tl.app_id = app_id;
                        tl.icon_sent = false;
                    }
                    tl.created_on_gen != 0 && !tl.icon_sent && !tl.app_id.is_empty()
                } else {
                    false
                };
                if should_send_icon {
                    self.send_window_icon_if_available(obj_id);
                }
            }

            // xdg_popup destroy & grab
            (ObjKind::XdgPopup, 0) => {
                let dirty = self.popups.get(&obj_id).and_then(|p| {
                    let f = self.surfaces.get(&p.surface_id)?.last_frame.as_ref()?;
                    let (ox, oy) = self.popup_surface_window_origin(obj_id);
                    Some((ox, oy, f.width as i32, f.height as i32))
                });
                let removed = self.popups.remove(&obj_id);
                self.popup_order.retain(|&id| id != obj_id);
                let parent_tl = removed
                    .as_ref()
                    .and_then(|p| self.find_toplevel_for_xdg_surface(p.parent_xdg_surface_id));
                if let Some(p) = removed
                    && self.focused_ptr_surface == Some(p.surface_id)
                {
                    self.focused_ptr_surface = None;
                }
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
                if let Some(tl_id) = parent_tl {
                    let dirty_slice = dirty.map(|r| [r]);
                    let _ =
                        self.present_toplevel(tl_id, dirty_slice.as_ref().map(|a| a.as_slice()));
                }
            }
            (ObjKind::XdgPopup, 1) => {
                // grab(seat: object, serial: u32)
                let _seat = r.u32()?;
                let _serial = r.u32()?;
                if let Some(pop) = self.popups.get_mut(&obj_id) {
                    pop.grabbed = true;
                }
            }

            // zxdg_decoration_manager_v1
            (ObjKind::XdgDecorationMgr, 0) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::XdgDecorationMgr, 1) => {
                // get_toplevel_decoration(id, toplevel)
                let dec_id = r.u32()?;
                let _tl_id = r.u32()?;
                self.insert_obj(dec_id, ObjKind::XdgToplevelDecoration)?;
                let mut cfg = WlMsgWriter::new(dec_id, 0);
                cfg.u32(ZXDG_DECORATION_MODE_SERVER_SIDE);
                self.send_wl(cfg.finish())?;
            }
            (ObjKind::XdgToplevelDecoration, 0) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::XdgToplevelDecoration, 1 | 2) => {
                // set_mode / unset_mode -> always enforce server-side (RenkuOS titlebar)
                let mut cfg = WlMsgWriter::new(obj_id, 0);
                cfg.u32(ZXDG_DECORATION_MODE_SERVER_SIDE);
                self.send_wl(cfg.finish())?;
            }

            // wl_seat
            (ObjKind::Seat, 0) => {
                // get_pointer
                let ptr_id = r.u32()?;
                self.insert_obj(ptr_id, ObjKind::Pointer)?;
                self.pointers.push(ptr_id);
            }
            (ObjKind::Seat, 1) => {
                // get_keyboard: eagerly connect to host GUI so its active keymap syncs promptly.
                let kb_id = r.u32()?;
                self.insert_obj(kb_id, ObjKind::Keyboard)?;
                self.keyboards.push(kb_id);
                let _ = self.bridge.ensure_connected();
                let keymap_text = self.bridge.current_keymap();
                if let Ok((keymap_fd, keymap_size)) = create_keymap_memfd(&keymap_text) {
                    let mut km = WlMsgWriter::new(kb_id, 0);
                    km.u32(WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1).u32(keymap_size);
                    self.send_wl_with_fd(km.finish(), keymap_fd.as_raw_fd())?;
                }
                let mut rep = WlMsgWriter::new(kb_id, 5);
                rep.i32(25).i32(400);
                self.send_wl(rep.finish())?;
            }
            (ObjKind::Seat, 3) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::Pointer, 0) => {
                // set_cursor(serial: uint, surface: object, hotspot_x: int, hotspot_y: int)
                let _serial = r.u32()?;
                let cursor_surf = r.u32()?;
                if cursor_surf != 0 {
                    self.cursor_surfaces.insert(cursor_surf);
                }
            }
            (ObjKind::Pointer, 1) => {
                self.pointers.retain(|&id| id != obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::Keyboard, 0) => {
                self.keyboards.retain(|&id| id != obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }

            // wl_subcompositor / wl_subsurface (full position & z-order compositing)
            (ObjKind::Subcompositor, 0) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::Subcompositor, 1) => {
                // get_subsurface(id, surface, parent)
                let sub_id = r.u32()?;
                let surf_id = r.u32()?;
                let parent_id = r.u32()?;
                self.insert_obj(sub_id, ObjKind::Subsurface)?;
                self.subsurfaces.insert(
                    sub_id,
                    SubsurfaceState {
                        surface_id: surf_id,
                        parent_id,
                        x: 0,
                        y: 0,
                        pending_x: 0,
                        pending_y: 0,
                    },
                );
                self.surface_to_subsurface.insert(surf_id, sub_id);
                let children = self.surface_children.entry(parent_id).or_default();
                if !children.contains(&sub_id) {
                    children.push(sub_id);
                }
            }
            (ObjKind::Subsurface, 0) => {
                // destroy: compute old bounding rect before removing so the host cleanly erases it.
                let parent_tl = self
                    .subsurfaces
                    .get(&obj_id)
                    .and_then(|s| self.find_owning_toplevel(s.parent_id));
                let dirty = parent_tl.and_then(|tl_id| {
                    let sub = self.subsurfaces.get(&obj_id)?;
                    let f = self.surfaces.get(&sub.surface_id)?.last_frame.as_ref()?;
                    let rects = [(0, 0, f.width as i32, f.height as i32)];
                    self.translate_surface_damage(tl_id, sub.surface_id, &rects)
                });
                if let Some(sub) = self.subsurfaces.remove(&obj_id) {
                    if self.focused_ptr_surface == Some(sub.surface_id) {
                        self.focused_ptr_surface = None;
                    }
                    self.surface_to_subsurface.remove(&sub.surface_id);
                    if let Some(ch) = self.surface_children.get_mut(&sub.parent_id) {
                        ch.retain(|&id| id != obj_id);
                    }
                }
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
                if let Some(tl_id) = parent_tl
                    && let Some(rects) = dirty
                {
                    let _ = self.present_toplevel(tl_id, Some(&rects));
                }
            }
            (ObjKind::Subsurface, 1) => {
                // set_position(x, y)
                let x = r.i32()?;
                let y = r.i32()?;
                if let Some(sub) = self.subsurfaces.get_mut(&obj_id) {
                    sub.pending_x = x;
                    sub.pending_y = y;
                }
            }
            (ObjKind::Subsurface, 2) => {
                // place_above(sibling_surface)
                let sibling_surf = r.u32()?;
                if let Some(parent_id) = self.subsurfaces.get(&obj_id).map(|s| s.parent_id)
                    && let Some(ch) = self.surface_children.get_mut(&parent_id)
                {
                    ch.retain(|&id| id != obj_id);
                    if let Some(&sib_sub) = self.surface_to_subsurface.get(&sibling_surf)
                        && let Some(pos) = ch.iter().position(|&id| id == sib_sub)
                    {
                        ch.insert(pos + 1, obj_id);
                    } else {
                        ch.push(obj_id);
                    }
                }
            }
            (ObjKind::Subsurface, 3) => {
                // place_below(sibling_surface)
                let sibling_surf = r.u32()?;
                if let Some(parent_id) = self.subsurfaces.get(&obj_id).map(|s| s.parent_id)
                    && let Some(ch) = self.surface_children.get_mut(&parent_id)
                {
                    ch.retain(|&id| id != obj_id);
                    if let Some(&sib_sub) = self.surface_to_subsurface.get(&sibling_surf)
                        && let Some(pos) = ch.iter().position(|&id| id == sib_sub)
                    {
                        ch.insert(pos, obj_id);
                    } else {
                        ch.insert(0, obj_id);
                    }
                }
            }
            // wl_data_device_manager
            (ObjKind::DataDeviceMgr, 0) => {
                // create_data_source(id)
                let ds_id = r.u32()?;
                self.insert_obj(ds_id, ObjKind::DataSource)?;
                self.data_sources.insert(ds_id, Vec::new());
            }
            (ObjKind::DataDeviceMgr, 1) => {
                // get_data_device(id, seat)
                let dd_id = r.u32()?;
                let _seat_id = r.u32()?;
                self.insert_obj(dd_id, ObjKind::DataDevice)?;
                self.data_devices.push(dd_id);
                let _ = self.bridge.ensure_connected();
                let (clip_gen, text) = self.bridge.current_clipboard();
                if clip_gen != 0 && !text.is_empty() && self.active_selection_source.is_none() {
                    self.last_offered_clipboard_gen = clip_gen;
                    self.announce_clipboard_selection(&text)?;
                }
            }
            // wl_data_source
            (ObjKind::DataSource, 0) => {
                // offer(mime_type)
                let mime = r.string()?;
                if let Some(mimes) = self.data_sources.get_mut(&obj_id)
                    && mimes.len() < MAX_DATA_SOURCE_MIMES
                    && !mimes.iter().any(|m| m == &mime)
                {
                    mimes.push(mime);
                }
            }
            (ObjKind::DataSource, 1) => {
                // destroy
                if self.active_selection_source == Some(obj_id) {
                    self.active_selection_source = None;
                }
                self.data_sources.remove(&obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            // wl_data_device
            (ObjKind::DataDevice, 1) => {
                // set_selection(source, serial)
                let source_id = r.u32()?;
                let _serial = r.u32()?;
                if let Some(old_src) = self.active_selection_source
                    && old_src != source_id
                {
                    let cancel = WlMsgWriter::new(old_src, 2); // wl_data_source.cancelled
                    self.send_wl(cancel.finish())?;
                }
                if source_id == 0 {
                    self.active_selection_source = None;
                } else if let Some(mimes) = self.data_sources.get(&source_id) {
                    self.active_selection_source = Some(source_id);
                    if let Some(mime) = choose_text_mime(mimes).map(str::to_owned) {
                        let mut pipe_fds = [-1i32; 2];
                        let rc = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) };
                        if rc == 0 {
                            let epoch = self.bridge.next_clipboard_epoch();
                            let read_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
                            let write_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
                            let mut send_ev = WlMsgWriter::new(source_id, 1); // wl_data_source.send(mime, fd)
                            send_ev.string(&mime);
                            self.send_wl_with_fd(send_ev.finish(), write_fd.as_raw_fd())?;
                            drop(write_fd);
                            spawn_clipboard_pipe_reader(
                                read_fd,
                                Arc::clone(&self.bridge),
                                Arc::clone(&self.host_events),
                                epoch,
                            );
                        }
                    }
                }
            }
            (ObjKind::DataDevice, 2) => {
                // release
                self.data_devices.retain(|&id| id != obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            // wl_data_offer
            (ObjKind::DataOffer, 1) => {
                // receive(mime_type, fd)
                let _mime = r.string()?;
                if let Some(fd) = fds.pop_front()
                    && let Some(text) = self.data_offers.get(&obj_id)
                {
                    write_bytes_to_fd_async(fd, text.as_bytes().to_vec());
                }
            }
            (ObjKind::DataOffer, 2) => {
                // destroy (server-allocated ID >= 0xFF00_0000: must NOT emit wl_display.delete_id!)
                self.data_offers.remove(&obj_id);
                self.data_offer_order.retain(|&id| id != obj_id);
                self.objects.remove(&obj_id);
            }

            // zwp_linux_dmabuf_v1
            (ObjKind::LinuxDmabuf, 0) => {
                // destroy
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::LinuxDmabuf, 1) => {
                // create_params(params_id: new_id)
                let params_id = r.u32()?;
                if self.dmabuf_params.len() >= MAX_DMABUF_PARAMS {
                    return Err(io::Error::new(
                        ErrorKind::OutOfMemory,
                        "too many live zwp_linux_buffer_params_v1 objects",
                    ));
                }
                self.insert_obj(params_id, ObjKind::LinuxBufferParams)?;
                self.dmabuf_params
                    .insert(params_id, DmabufParamsState::default());
            }
            (ObjKind::LinuxDmabuf, 2) => {
                // get_default_feedback(id: new_id)
                let fb_id = r.u32()?;
                self.insert_obj(fb_id, ObjKind::LinuxDmabufFeedback)?;
                self.send_dmabuf_feedback(fb_id)?;
            }
            (ObjKind::LinuxDmabuf, 3) => {
                // get_surface_feedback(id: new_id, surface: object)
                let fb_id = r.u32()?;
                let _surface_id = r.u32()?;
                self.insert_obj(fb_id, ObjKind::LinuxDmabufFeedback)?;
                self.send_dmabuf_feedback(fb_id)?;
            }

            // zwp_linux_dmabuf_feedback_v1
            (ObjKind::LinuxDmabufFeedback, 0) => {
                // destroy
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }

            // zwp_linux_buffer_params_v1
            (ObjKind::LinuxBufferParams, 0) => {
                // destroy
                self.dmabuf_params.remove(&obj_id);
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::LinuxBufferParams, 1) => {
                // add(fd: fd, plane_idx: uint, offset: uint, stride: uint, mod_hi: uint, mod_lo: uint)
                let fd = fds.pop_front().ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        "zwp_linux_buffer_params_v1.add missing fd",
                    )
                })?;
                let plane_idx = r.u32()?;
                let offset = r.u32()?;
                let stride = r.u32()?;
                let mod_hi = r.u32()?;
                let mod_lo = r.u32()?;
                let modifier = (u64::from(mod_hi) << 32) | u64::from(mod_lo);
                if let Some(params) = self.dmabuf_params.get_mut(&obj_id) {
                    if plane_idx == 0 && params.plane0.is_none() {
                        params.plane0 = Some(DmabufPlaneParam {
                            fd,
                            offset,
                            stride,
                            modifier,
                        });
                    } else {
                        params.invalid_plane = true;
                    }
                }
            }
            (ObjKind::LinuxBufferParams, 2) => {
                // create(width: int, height: int, format: uint, flags: uint)
                let width = r.i32()?;
                let height = r.i32()?;
                let format = r.u32()?;
                let flags = r.u32()?;
                let buf_id = self.alloc_server_obj_id();
                if self
                    .create_dmabuf_buffer(obj_id, buf_id, width, height, format, flags)
                    .is_ok()
                {
                    let mut ev = WlMsgWriter::new(obj_id, 0); // created(buffer: new_id)
                    ev.u32(buf_id);
                    self.send_wl(ev.finish())?;
                } else {
                    let ev = WlMsgWriter::new(obj_id, 1); // failed()
                    self.send_wl(ev.finish())?;
                }
            }
            (ObjKind::LinuxBufferParams, 3) => {
                // create_immed(buffer_id: new_id, width: int, height: int, format: uint, flags: uint)
                let buf_id = r.u32()?;
                let width = r.i32()?;
                let height = r.i32()?;
                let format = r.u32()?;
                let flags = r.u32()?;
                self.create_dmabuf_buffer(obj_id, buf_id, width, height, format, flags)?;
            }
            // wp_fractional_scale_manager_v1
            (ObjKind::FractionalScaleMgr, 0) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::FractionalScaleMgr, 1) => {
                // get_fractional_scale(id: new_id, surface: object)
                let fs_id = r.u32()?;
                let _surf_id = r.u32()?;
                self.insert_obj(fs_id, ObjKind::FractionalScale)?;
                let _ = self.bridge.ensure_connected();
                let mut ev = WlMsgWriter::new(fs_id, 0); // preferred_scale(scale)
                ev.u32(self.preferred_scale_120());
                self.send_wl(ev.finish())?;
            }
            (ObjKind::FractionalScale, 0) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            // wp_viewporter
            (ObjKind::Viewporter, 0) => {
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::Viewporter, 1) => {
                // get_viewport(id: new_id, surface: object)
                let vp_id = r.u32()?;
                let surf_id = r.u32()?;
                self.insert_obj(vp_id, ObjKind::Viewport)?;
                self.viewports.insert(vp_id, surf_id);
            }
            (ObjKind::Viewport, 0) => {
                // destroy: also clears viewport destination per wp_viewporter spec
                if let Some(surf_id) = self.viewports.remove(&obj_id)
                    && let Some(surf) = self.surfaces.get_mut(&surf_id)
                {
                    surf.pending_viewport_dst = Some(None);
                }
                self.objects.remove(&obj_id);
                self.send_delete_id(obj_id)?;
            }
            (ObjKind::Viewport, 2) => {
                // set_destination(width: int, height: int) — (-1, -1) unsets destination
                let w = r.i32()?;
                let h = r.i32()?;
                if let Some(&surf_id) = self.viewports.get(&obj_id)
                    && let Some(surf) = self.surfaces.get_mut(&surf_id)
                {
                    if w > 0 && h > 0 {
                        surf.pending_viewport_dst = Some(Some((w, h)));
                    } else {
                        surf.pending_viewport_dst = Some(None);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn send_dmabuf_feedback(&self, fb_id: u32) -> io::Result<()> {
        let Some(dev_t) = self.drm_render_dev_t else {
            return Ok(());
        };
        let mut entries = Vec::with_capacity(DMABUF_SUPPORTED_FORMATS.len() * 2);
        for &fmt in DMABUF_SUPPORTED_FORMATS {
            entries.push((fmt, DRM_FORMAT_MOD_LINEAR));
            entries.push((fmt, DRM_FORMAT_MOD_INVALID));
        }
        let (table_fd, table_size) = create_dmabuf_format_table_memfd(&entries)?;

        // 1. format_table(fd, size) — opcode 1
        let mut ft = WlMsgWriter::new(fb_id, 1);
        ft.u32(table_size);
        self.send_wl_with_fd(ft.finish(), table_fd.as_raw_fd())?;

        // 2. main_device(dev_t as 8 LE bytes) — opcode 2
        let dev_bytes = dev_t.to_le_bytes();
        let mut md = WlMsgWriter::new(fb_id, 2);
        md.array(&dev_bytes);
        self.send_wl(md.finish())?;

        // 3. tranche_target_device(dev_t) — opcode 4
        let mut td = WlMsgWriter::new(fb_id, 4);
        td.array(&dev_bytes);
        self.send_wl(td.finish())?;

        // 4. tranche_formats(u16 indices) — opcode 5
        let mut idx_bytes = Vec::with_capacity(entries.len() * 2);
        for i in 0..entries.len() {
            idx_bytes.extend_from_slice(&(i as u16).to_le_bytes());
        }
        let mut tf = WlMsgWriter::new(fb_id, 5);
        tf.array(&idx_bytes);
        self.send_wl(tf.finish())?;

        // 5. tranche_flags(0) — opcode 6
        let mut tfl = WlMsgWriter::new(fb_id, 6);
        tfl.u32(0);
        self.send_wl(tfl.finish())?;

        // 6. tranche_done() — opcode 3
        self.send_wl(WlMsgWriter::new(fb_id, 3).finish())?;

        // 7. done() — opcode 0
        self.send_wl(WlMsgWriter::new(fb_id, 0).finish())?;
        Ok(())
    }

    fn create_dmabuf_buffer(
        &mut self,
        params_id: u32,
        buf_id: u32,
        width: i32,
        height: i32,
        format: u32,
        flags: u32,
    ) -> io::Result<()> {
        let dmabuf_count = self
            .buffers
            .values()
            .filter(|b| matches!(b.backing, BufferBacking::Dmabuf(_)))
            .count();
        if dmabuf_count >= MAX_DMABUF_BUFFERS {
            return Err(io::Error::new(
                ErrorKind::OutOfMemory,
                "client exceeded live dmabuf buffer limit",
            ));
        }
        let Some(params) = self.dmabuf_params.get_mut(&params_id) else {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "unknown zwp_linux_buffer_params_v1",
            ));
        };
        if params.used || params.invalid_plane {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid or already-used zwp_linux_buffer_params_v1",
            ));
        }
        params.used = true;
        let Some(plane0) = params.plane0.take() else {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "zwp_linux_buffer_params_v1 missing plane 0",
            ));
        };
        if width <= 0
            || height <= 0
            || width as u32 > MAX_GUI_DIM
            || height as u32 > MAX_GUI_DIM
            || !DMABUF_SUPPORTED_FORMATS.contains(&format)
            || (plane0.modifier != DRM_FORMAT_MOD_LINEAR
                && plane0.modifier != DRM_FORMAT_MOD_INVALID)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "unsupported dmabuf dimensions, format, or modifier",
            ));
        }
        let min_stride = (width as usize)
            .checked_mul(4)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "dmabuf stride overflow"))?;
        if (plane0.stride as usize) < min_stride {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "dmabuf stride smaller than row width",
            ));
        }

        let backing = DmabufBacking::import(
            self.drm_render_fd.clone(),
            plane0.fd,
            plane0.offset as usize,
            plane0.stride as usize,
            height as usize,
            format,
            flags,
        )?;
        let wl_fmt = if matches!(format, DRM_FORMAT_XRGB8888 | DRM_FORMAT_XBGR8888) {
            WL_SHM_FORMAT_XRGB8888
        } else {
            WL_SHM_FORMAT_ARGB8888
        };
        self.insert_obj(buf_id, ObjKind::Buffer)?;
        self.buffers.insert(
            buf_id,
            BufferInfo {
                backing: BufferBacking::Dmabuf(backing),
                offset: plane0.offset as usize,
                width: width as u32,
                height: height as u32,
                stride: plane0.stride,
                format: wl_fmt,
            },
        );
        Ok(())
    }

    /// Copy only the damaged sub-rectangle from `buf_id` into `surf_id`'s cached frame when
    /// dimensions match (avoiding multi-megabyte allocations/copies on small typing updates).
    fn update_surface_frame(&mut self, surf_id: u32, buf_id: u32, damage: &[(i32, i32, i32, i32)]) {
        let Some(info) = self.buffers.get(&buf_id) else {
            return;
        };
        let (bw, bh, stride, offset, format) = (
            info.width,
            info.height,
            info.stride as usize,
            info.offset,
            info.format,
        );
        let Some(dst_stride) = (bw as usize).checked_mul(4) else {
            return;
        };
        let Some(total_bytes) = dst_stride.checked_mul(bh as usize) else {
            return;
        };

        let Some(surf) = self.surfaces.get_mut(&surf_id) else {
            return;
        };

        let can_reuse = surf
            .last_frame
            .as_ref()
            .is_some_and(|f| f.width == bw && f.height == bh && f.pixels.len() == total_bytes);

        let (dx, dy, dw, dh) = if can_reuse && !damage.is_empty() {
            compute_clipped_damage(bw, bh, damage)
        } else {
            (0, 0, bw, bh)
        };
        if dw == 0 || dh == 0 {
            return;
        }

        let frame = if can_reuse {
            let f = surf.last_frame.as_mut().unwrap();
            f.format = format;
            f
        } else {
            surf.last_frame = Some(SurfaceFrame {
                width: bw,
                height: bh,
                format,
                pixels: vec![0u8; total_bytes],
            });
            surf.last_frame.as_mut().unwrap()
        };

        let copy_bytes = (dw as usize) * 4;
        let pool_rc = match &info.backing {
            BufferBacking::Shm(p) => Rc::clone(p),
            BufferBacking::Dmabuf(dmabuf) => {
                let sync_y = if dmabuf.y_invert {
                    bh.saturating_sub(dy.saturating_add(dh))
                } else {
                    dy
                };
                dmabuf.sync_from_host(dx, sync_y, dw, dh);
                let src = dmabuf.slice();
                for row in 0..(dh as usize) {
                    let y = (dy as usize) + row;
                    let src_y = if dmabuf.y_invert {
                        (bh as usize).saturating_sub(1 + y)
                    } else {
                        y
                    };
                    let src_off = offset + src_y * stride + (dx as usize) * 4;
                    let dst_off = y * dst_stride + (dx as usize) * 4;
                    if src_off + copy_bytes <= src.len()
                        && dst_off + copy_bytes <= frame.pixels.len()
                    {
                        let dst_row = &mut frame.pixels[dst_off..dst_off + copy_bytes];
                        dst_row.copy_from_slice(&src[src_off..src_off + copy_bytes]);
                        if dmabuf.swap_rb {
                            for px in dst_row.as_chunks_mut::<4>().0 {
                                px.swap(0, 2);
                                if dmabuf.opaque {
                                    px[3] = 0xFF;
                                }
                            }
                        } else if dmabuf.opaque {
                            for px in dst_row.as_chunks_mut::<4>().0 {
                                px[3] = 0xFF;
                            }
                        }
                    }
                }
                return;
            }
        };
        let pool = pool_rc.borrow();
        // Fast-path contiguous full-width updates in a single read_at (avoids 720-1080 pread
        // syscalls per frame when the client SHM fd is not F_SEAL_SHRINK-sealed).
        if dx == 0 && copy_bytes == stride && stride == dst_stride {
            let total_copy = copy_bytes * (dh as usize);
            let src_off = offset + (dy as usize) * stride;
            let dst_off = (dy as usize) * dst_stride;
            if dst_off + total_copy <= frame.pixels.len()
                && pool.read_at(src_off, &mut frame.pixels[dst_off..dst_off + total_copy])
                && format == WL_SHM_FORMAT_XRGB8888
            {
                for px in frame.pixels[dst_off..dst_off + total_copy]
                    .as_chunks_mut::<4>()
                    .0
                {
                    px[3] = 0xFF;
                }
            }
        } else if pool.ptr.is_null()
            && dh > 1
            && let Some(span_bytes) = (dh as usize - 1)
                .checked_mul(stride)
                .and_then(|b| b.checked_add(copy_bytes))
            && span_bytes <= MAX_FRAME_STRIP_BYTES
        {
            // Single pread(2) covering the entire damaged sub-rect span instead of dh syscalls.
            let base_src = offset + (dy as usize) * stride + (dx as usize) * 4;
            let mut tmp = vec![0u8; span_bytes];
            if pool.read_at(base_src, &mut tmp) {
                for row in 0..(dh as usize) {
                    let y = (dy as usize) + row;
                    let tmp_off = row * stride;
                    let dst_off = y * dst_stride + (dx as usize) * 4;
                    if tmp_off + copy_bytes <= tmp.len()
                        && dst_off + copy_bytes <= frame.pixels.len()
                    {
                        frame.pixels[dst_off..dst_off + copy_bytes]
                            .copy_from_slice(&tmp[tmp_off..tmp_off + copy_bytes]);
                        if format == WL_SHM_FORMAT_XRGB8888 {
                            for px in frame.pixels[dst_off..dst_off + copy_bytes]
                                .as_chunks_mut::<4>()
                                .0
                            {
                                px[3] = 0xFF;
                            }
                        }
                    }
                }
            }
        } else {
            for row in 0..(dh as usize) {
                let y = (dy as usize) + row;
                let src_off = offset + y * stride + (dx as usize) * 4;
                let dst_off = y * dst_stride + (dx as usize) * 4;
                if dst_off + copy_bytes <= frame.pixels.len()
                    && pool.read_at(src_off, &mut frame.pixels[dst_off..dst_off + copy_bytes])
                    && format == WL_SHM_FORMAT_XRGB8888
                {
                    for px in frame.pixels[dst_off..dst_off + copy_bytes]
                        .as_chunks_mut::<4>()
                        .0
                    {
                        px[3] = 0xFF;
                    }
                }
            }
        }
    }

    fn find_toplevel_for_xdg_surface(&self, mut xs_id: u32) -> Option<u32> {
        for _ in 0..16 {
            let xs = self.xdg_surfaces.get(&xs_id)?;
            if let Some(tl) = xs.toplevel_id {
                return Some(tl);
            }
            let pop_id = xs.popup_id?;
            xs_id = self.popups.get(&pop_id)?.parent_xdg_surface_id;
        }
        None
    }

    fn find_owning_toplevel(&self, mut surf_id: u32) -> Option<u32> {
        for _ in 0..16 {
            if let Some(xs_id) = self.surfaces.get(&surf_id).and_then(|s| s.xdg_surface_id)
                && let Some(tl) = self.find_toplevel_for_xdg_surface(xs_id)
            {
                return Some(tl);
            }
            let &sub_id = self.surface_to_subsurface.get(&surf_id)?;
            surf_id = self.subsurfaces.get(&sub_id)?.parent_id;
        }
        None
    }

    fn collect_subsurface_layers(
        &self,
        parent_surf_id: u32,
        ox: i32,
        oy: i32,
        depth: u8,
        out: &mut Vec<(u32, i32, i32)>,
    ) {
        if depth >= 16 {
            return;
        }
        let Some(children) = self.surface_children.get(&parent_surf_id) else {
            return;
        };
        let parent_scale = self.surface_scale(parent_surf_id);
        for &sub_id in children {
            if let Some(sub) = self.subsurfaces.get(&sub_id) {
                let nx = ox.saturating_add((sub.x as f32 * parent_scale).round() as i32);
                let ny = oy.saturating_add((sub.y as f32 * parent_scale).round() as i32);
                out.push((sub.surface_id, nx, ny));
                self.collect_subsurface_layers(sub.surface_id, nx, ny, depth + 1, out);
            }
        }
    }

    /// Origin of an `xdg_surface`'s window geometry in its owning toplevel's physical pixel coords.
    fn xdg_surface_window_origin(&self, mut xs_id: u32) -> (i32, i32) {
        let mut x = 0i32;
        let mut y = 0i32;
        for _ in 0..16 {
            let Some(xs) = self.xdg_surfaces.get(&xs_id) else {
                break;
            };
            if xs.toplevel_id.is_some() {
                break;
            }
            let Some(pop_id) = xs.popup_id else {
                break;
            };
            let Some(pop) = self.popups.get(&pop_id) else {
                break;
            };
            let parent_scale = self
                .xdg_surfaces
                .get(&pop.parent_xdg_surface_id)
                .map(|pxs| self.surface_scale(pxs.surface_id))
                .unwrap_or(1.0);
            x = x.saturating_add((pop.x as f32 * parent_scale).round() as i32);
            y = y.saturating_add((pop.y as f32 * parent_scale).round() as i32);
            xs_id = pop.parent_xdg_surface_id;
        }
        (x, y)
    }

    /// Top-left of a popup's `wl_surface` buffer in its owning toplevel's physical pixel coords
    /// (subtracting the popup's own CSD `window_geometry` inset if set).
    fn popup_surface_window_origin(&self, popup_id: u32) -> (i32, i32) {
        let Some(pop) = self.popups.get(&popup_id) else {
            return (0, 0);
        };
        let pop_scale = self.surface_scale(pop.surface_id);
        let (gx, gy) = match self
            .xdg_surfaces
            .get(&pop.xdg_surface_id)
            .and_then(|xs| xs.window_geometry)
        {
            Some((x, y, _, _)) if x >= 0 && y >= 0 => (
                (x as f32 * pop_scale).round() as i32,
                (y as f32 * pop_scale).round() as i32,
            ),
            _ => (0, 0),
        };
        let (win_x, win_y) = self.xdg_surface_window_origin(pop.xdg_surface_id);
        (win_x.saturating_sub(gx), win_y.saturating_sub(gy))
    }

    fn collect_popup_layers(&self, root_xs_id: u32, out: &mut Vec<(u32, i32, i32)>) {
        self.collect_popup_layers_depth(root_xs_id, 0, out);
    }

    fn collect_popup_layers_depth(
        &self,
        parent_xs_id: u32,
        depth: u8,
        out: &mut Vec<(u32, i32, i32)>,
    ) {
        if depth >= 8 {
            return;
        }
        for &pop_id in &self.popup_order {
            if let Some(pop) = self.popups.get(&pop_id)
                && pop.parent_xdg_surface_id == parent_xs_id
            {
                let (ox, oy) = self.popup_surface_window_origin(pop_id);
                out.push((pop.surface_id, ox, oy));
                self.collect_subsurface_layers(pop.surface_id, ox, oy, 1, out);
                self.collect_popup_layers_depth(pop.xdg_surface_id, depth + 1, out);
            }
        }
    }

    fn send_frame_strips(
        &self,
        wid: u32,
        buf_size: (u32, u32),
        damage: (u32, u32, u32, u32),
        src_origin: (u32, u32),
        src_pixels: &[u8],
        src_stride: usize,
    ) -> u32 {
        let (buf_w, buf_h) = buf_size;
        let (dx, dy, dw, dh) = damage;
        let (src_x, src_y) = src_origin;
        if dw == 0 || dh == 0 {
            return 0;
        }
        if let Some(strips) = self
            .bridge
            .try_send_frame_shm(wid, buf_size, damage, src_origin, src_pixels, src_stride)
        {
            return strips;
        }
        let row_bytes = (dw as usize) * 4;
        let max_rows_per_strip = (MAX_FRAME_STRIP_BYTES / row_bytes).max(1) as u32;
        let mut y_off = 0u32;
        let mut sent_strips = 0u32;
        while y_off < dh {
            let strip_h = (dh - y_off).min(max_rows_per_strip);
            let mut pixels = vec![0u8; row_bytes * (strip_h as usize)];
            for row in 0..(strip_h as usize) {
                let src_off = ((src_y + y_off) as usize + row) * src_stride + (src_x as usize) * 4;
                let dst_off = row * row_bytes;
                if src_off + row_bytes <= src_pixels.len() {
                    pixels[dst_off..dst_off + row_bytes]
                        .copy_from_slice(&src_pixels[src_off..src_off + row_bytes]);
                }
            }
            if let Ok(true) = self.bridge.send_tracked(GuiGuestMsg::WindowFrame {
                window_id: wid,
                buf_width: buf_w,
                buf_height: buf_h,
                damage_x: dx,
                damage_y: dy + y_off,
                damage_w: dw,
                damage_h: strip_h,
                stride: row_bytes as u32,
                pixels,
            }) {
                sent_strips += 1;
            }
            y_off += strip_h;
        }
        sent_strips
    }

    fn present_toplevel(
        &mut self,
        tl_id: u32,
        window_damage: Option<&[(i32, i32, i32, i32)]>,
    ) -> io::Result<u32> {
        let cur_gen = self.bridge.conn_gen();
        let Some((root_surf_id, root_xs_id, wid, created, last_size, last_crop)) =
            self.toplevels.get(&tl_id).map(|t| {
                (
                    t.surface_id,
                    t.xdg_surface_id,
                    t.window_id,
                    cur_gen != 0 && t.created_on_gen == cur_gen,
                    t.last_sent_size,
                    t.last_crop,
                )
            })
        else {
            return Ok(0);
        };

        let mut sub_layers: Vec<(u32, i32, i32)> = Vec::new();
        self.collect_subsurface_layers(root_surf_id, 0, 0, 0, &mut sub_layers);
        let mut popup_layers: Vec<(u32, i32, i32)> = Vec::new();
        self.collect_popup_layers(root_xs_id, &mut popup_layers);

        // Compute base toplevel dimensions strictly from root + non-popup subsurfaces.
        // Never trigger WindowCreate from an early xdg_popup before the main window renders!
        let (mut base_w, mut base_h) = self
            .surfaces
            .get(&root_surf_id)
            .and_then(|s| s.last_frame.as_ref())
            .filter(|f| f.width > 1 || f.height > 1)
            .map(|f| (f.width, f.height))
            .unwrap_or((0, 0));

        let mut has_sub_frames = false;
        for &(sid, ox, oy) in &sub_layers {
            if let Some(f) = self.surfaces.get(&sid).and_then(|s| s.last_frame.as_ref()) {
                has_sub_frames = true;
                let right = ox.saturating_add(f.width as i32).max(0) as u32;
                let bottom = oy.saturating_add(f.height as i32).max(0) as u32;
                base_w = base_w.max(right);
                base_h = base_h.max(bottom);
            }
        }
        base_w = base_w.min(MAX_GUI_DIM);
        base_h = base_h.min(MAX_GUI_DIM);
        if base_w <= 1 || base_h <= 1 {
            return Ok(0);
        }

        let has_popup_frames = popup_layers.iter().any(|(sid, _, _)| {
            self.surfaces
                .get(sid)
                .is_some_and(|s| s.last_frame.is_some())
        });

        // Apply xdg_surface.set_window_geometry(gx, gy, gw, gh) (logical coords -> physical pixels)
        // to strip CSD drop-shadow insets so the app sits flush inside the native RenkuOS BWindow.
        let root_scale = self.surface_scale(root_surf_id);
        let (crop_x, crop_y, out_w, out_h) = match self
            .xdg_surfaces
            .get(&root_xs_id)
            .and_then(|xs| xs.window_geometry)
        {
            Some((gx, gy, gw, gh)) if gx >= 0 && gy >= 0 && gw >= 2 && gh >= 2 => {
                let pgx = (gx as f32 * root_scale).round() as i32;
                let pgy = (gy as f32 * root_scale).round() as i32;
                let pgw = (gw as f32 * root_scale).round().max(2.0) as u32;
                let pgh = (gh as f32 * root_scale).round().max(2.0) as u32;
                let avail_w = base_w.saturating_sub(pgx as u32);
                let avail_h = base_h.saturating_sub(pgy as u32);
                if avail_w >= 2 && avail_h >= 2 {
                    (pgx, pgy, pgw.min(avail_w), pgh.min(avail_h))
                } else {
                    (0, 0, base_w, base_h)
                }
            }
            _ => (0, 0, base_w, base_h),
        };

        let force_full = !created || last_size != (out_w, out_h) || last_crop != (crop_x, crop_y);
        let (dx, dy, dw, dh) = if force_full {
            (0, 0, out_w, out_h)
        } else if let Some(rects) = window_damage {
            compute_clipped_damage(out_w, out_h, rects)
        } else {
            (0, 0, out_w, out_h)
        };
        if dw == 0 || dh == 0 {
            return Ok(0);
        }

        self.ensure_host_window_created(tl_id, out_w, out_h);
        if let Some(tl) = self.toplevels.get_mut(&tl_id) {
            tl.last_sent_size = (out_w, out_h);
            tl.last_crop = (crop_x, crop_y);
        }

        // Fast zero-allocation partial-damage path: single root surface (even with CSD crop!).
        if !has_sub_frames && !has_popup_frames {
            if let Some(frame) = self
                .surfaces
                .get(&root_surf_id)
                .and_then(|s| s.last_frame.as_ref())
            {
                let src_x = (crop_x as u32).saturating_add(dx);
                let src_y = (crop_y as u32).saturating_add(dy);
                let strips = self.send_frame_strips(
                    wid,
                    (out_w, out_h),
                    (dx, dy, dw, dh),
                    (src_x, src_y),
                    &frame.pixels,
                    (frame.width as usize) * 4,
                );
                return Ok(strips);
            }
            return Ok(0);
        }

        // Composite ONLY the dirty rectangle `(dx, dy, dw, dh)` into a minimal region buffer.
        let region_stride = (dw as usize) * 4;
        let mut region = vec![0u8; region_stride * (dh as usize)];
        for px in region.as_chunks_mut::<4>().0 {
            *px = [0xFF, 0xFF, 0xFF, 0xFF];
        }

        let dx_i = dx as i32;
        let dy_i = dy as i32;
        if let Some(root_f) = self
            .surfaces
            .get(&root_surf_id)
            .and_then(|s| s.last_frame.as_ref())
            && (root_f.width > 1 || root_f.height > 1)
        {
            blit_frame_into_canvas(
                &mut region,
                dw,
                dh,
                root_f,
                -crop_x - dx_i,
                -crop_y - dy_i,
                false,
            );
        }
        for &(sid, ox, oy) in &sub_layers {
            if let Some(f) = self.surfaces.get(&sid).and_then(|s| s.last_frame.as_ref()) {
                let blend = f.format == WL_SHM_FORMAT_ARGB8888;
                blit_frame_into_canvas(
                    &mut region,
                    dw,
                    dh,
                    f,
                    ox.saturating_sub(crop_x).saturating_sub(dx_i),
                    oy.saturating_sub(crop_y).saturating_sub(dy_i),
                    blend,
                );
            }
        }
        // Per xdg-shell spec, xdg_popup coordinates are already relative to parent window_geometry.
        for &(sid, ox, oy) in &popup_layers {
            if let Some(f) = self.surfaces.get(&sid).and_then(|s| s.last_frame.as_ref()) {
                let blend = f.format == WL_SHM_FORMAT_ARGB8888;
                blit_frame_into_canvas(
                    &mut region,
                    dw,
                    dh,
                    f,
                    ox.saturating_sub(dx_i),
                    oy.saturating_sub(dy_i),
                    blend,
                );
            }
        }

        let strips = self.send_frame_strips(
            wid,
            (out_w, out_h),
            (dx, dy, dw, dh),
            (0, 0),
            &region,
            region_stride,
        );
        Ok(strips)
    }

    fn window_geometry_offset(&self, window_id: u32) -> (f32, f32) {
        let Some(&tl_id) = self.window_to_toplevel.get(&window_id) else {
            return (0.0, 0.0);
        };
        let Some(tl) = self.toplevels.get(&tl_id) else {
            return (0.0, 0.0);
        };
        let root_scale = self.surface_scale(tl.surface_id);
        match self
            .xdg_surfaces
            .get(&tl.xdg_surface_id)
            .and_then(|xs| xs.window_geometry)
        {
            Some((gx, gy, gw, gh)) if gx >= 0 && gy >= 0 && gw >= 2 && gh >= 2 => (
                (gx as f32 * root_scale).round(),
                (gy as f32 * root_scale).round(),
            ),
            _ => (0.0, 0.0),
        }
    }

    fn ensure_host_window_created(&mut self, tl_id: u32, width: u32, height: u32) {
        let _ = self.bridge.ensure_connected();
        let cur_gen = self.bridge.conn_gen();
        if cur_gen == 0 {
            return;
        }
        let create_msg = if let Some(tl) = self.toplevels.get_mut(&tl_id) {
            if tl.created_on_gen != cur_gen {
                tl.created_on_gen = cur_gen;
                tl.icon_sent = false;
                Some(GuiGuestMsg::WindowCreate {
                    window_id: tl.window_id,
                    width,
                    height,
                    title: tl.title.clone(),
                    app_id: tl.app_id.clone(),
                })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(msg) = create_msg {
            let _ = self.bridge.send(msg);
            self.send_window_icon_if_available(tl_id);
        }
    }

    fn send_window_icon_if_available(&mut self, tl_id: u32) {
        let lookup = self.toplevels.get_mut(&tl_id).and_then(|tl| {
            if tl.created_on_gen == 0 || tl.icon_sent || tl.app_id.is_empty() {
                return None;
            }
            tl.icon_sent = true;
            Some((tl.window_id, tl.app_id.clone()))
        });
        let Some((window_id, mut app_id)) = lookup else {
            return;
        };
        if let Some(png_bytes) = resolve_app_icon_png(&app_id) {
            if app_id.len() > MAX_GUI_APP_ID_LEN {
                app_id.truncate(MAX_GUI_APP_ID_LEN);
            }
            let _ = self.bridge.send(GuiGuestMsg::WindowIcon {
                window_id,
                app_id,
                png_bytes,
            });
        }
    }

    /// Translate `damage_rects` from `surf_id` local coordinates into the cropped
    /// toplevel window coordinate space (`None` means full-window repaint).
    fn translate_surface_damage(
        &self,
        tl_id: u32,
        surf_id: u32,
        damage_rects: &[(i32, i32, i32, i32)],
    ) -> Option<Vec<(i32, i32, i32, i32)>> {
        let tl = self.toplevels.get(&tl_id)?;
        let root_scale = self.surface_scale(tl.surface_id);
        let (crop_x, crop_y) = match self
            .xdg_surfaces
            .get(&tl.xdg_surface_id)
            .and_then(|xs| xs.window_geometry)
        {
            Some((gx, gy, gw, gh)) if gx >= 0 && gy >= 0 && gw >= 2 && gh >= 2 => (
                (gx as f32 * root_scale).round() as i32,
                (gy as f32 * root_scale).round() as i32,
            ),
            _ => (0, 0),
        };

        let (off_x, off_y) = if surf_id == tl.surface_id {
            (-crop_x, -crop_y)
        } else if let Some((&pop_id, _)) = self.popups.iter().find(|(_, p)| p.surface_id == surf_id)
        {
            self.popup_surface_window_origin(pop_id)
        } else {
            let mut cur = surf_id;
            let mut ox = 0i32;
            let mut oy = 0i32;
            for _ in 0..16 {
                let Some(&sub_id) = self.surface_to_subsurface.get(&cur) else {
                    break;
                };
                let Some(sub) = self.subsurfaces.get(&sub_id) else {
                    break;
                };
                let parent_scale = self.surface_scale(sub.parent_id);
                ox = ox.saturating_add((sub.x as f32 * parent_scale).round() as i32);
                oy = oy.saturating_add((sub.y as f32 * parent_scale).round() as i32);
                cur = sub.parent_id;
                if cur == tl.surface_id {
                    break;
                }
            }
            if cur == tl.surface_id {
                (ox.saturating_sub(crop_x), oy.saturating_sub(crop_y))
            } else {
                let (&pop_id, _) = self.popups.iter().find(|(_, p)| p.surface_id == cur)?;
                let (px, py) = self.popup_surface_window_origin(pop_id);
                (ox.saturating_add(px), oy.saturating_add(py))
            }
        };

        if damage_rects.is_empty() {
            if surf_id != tl.surface_id
                && let Some(f) = self
                    .surfaces
                    .get(&surf_id)
                    .and_then(|s| s.last_frame.as_ref())
            {
                return Some(vec![(off_x, off_y, f.width as i32, f.height as i32)]);
            }
            return None;
        }

        Some(
            damage_rects
                .iter()
                .map(|&(x, y, w, h)| (x.saturating_add(off_x), y.saturating_add(off_y), w, h))
                .collect(),
        )
    }

    fn destroy_synthetic_xwayland_window(&mut self, xs_id: u32) {
        self.objects.remove(&xs_id);
        if let Some(xs) = self.xdg_surfaces.remove(&xs_id)
            && let Some(tl_id) = xs.toplevel_id
        {
            self.objects.remove(&tl_id);
            if let Some(tl) = self.toplevels.remove(&tl_id) {
                self.window_to_toplevel.remove(&tl.window_id);
                self.bridge.unregister_window(tl.window_id);
                if tl.created_on_gen != 0 {
                    let _ = self.bridge.send(GuiGuestMsg::WindowDestroy {
                        window_id: tl.window_id,
                    });
                }
            }
        }
    }

    fn handle_surface_commit(&mut self, surf_id: u32) -> io::Result<()> {
        let pending_buf_dims = self
            .surfaces
            .get(&surf_id)
            .and_then(|s| s.pending_buffer.flatten())
            .and_then(|bid| self.buffers.get(&bid))
            .map(|b| (b.width, b.height));
        let (pending_buf, damage_rects, frame_cbs, xdg_surface_id) = {
            let Some(surf) = self.surfaces.get_mut(&surf_id) else {
                return Ok(());
            };
            if let Some(scale) = surf.pending_buffer_scale.take() {
                surf.buffer_scale = scale.clamp(1, 4);
            }
            if let Some(vp_dst) = surf.pending_viewport_dst.take() {
                surf.viewport_dst = vp_dst;
            }
            let buf_dims = pending_buf_dims
                .or_else(|| surf.last_frame.as_ref().map(|f| (f.width, f.height)));
            let scale = if let Some((dw, dh)) = surf.viewport_dst
                && dw > 0
                && dh > 0
                && let Some((bw, bh)) = buf_dims
                && bw > 1
                && bh > 1
            {
                let sx = bw as f32 / dw as f32;
                if sx.is_finite() && (0.5..=4.0).contains(&sx) {
                    sx
                } else {
                    surf.buffer_scale.max(1) as f32
                }
            } else {
                surf.buffer_scale.max(1) as f32
            };
            let pb = surf.pending_buffer.take();
            let dmg: Vec<(i32, i32, i32, i32)> = std::mem::take(&mut surf.pending_damage)
                .into_iter()
                .map(|(x, y, w, h, is_buf)| {
                    if is_buf || (scale - 1.0).abs() < f32::EPSILON {
                        (x, y, w, h)
                    } else {
                        (
                            (x as f32 * scale).floor() as i32,
                            (y as f32 * scale).floor() as i32,
                            (w as f32 * scale).ceil() as i32,
                            (h as f32 * scale).ceil() as i32,
                        )
                    }
                })
                .collect();
            let cbs = std::mem::take(&mut surf.pending_frame_cbs);
            if let Some(reg) = surf.pending_input_region.take() {
                surf.input_region = reg;
            }
            (pb, dmg, cbs, surf.xdg_surface_id)
        };

        // Commit pending positions for any direct child subsurfaces (per Wayland spec),
        // tracking whether any subsurface moved so its previous location is also repainted.
        let mut subsurface_moved = false;
        if let Some(children) = self.surface_children.get(&surf_id).cloned() {
            for sub_id in children {
                if let Some(sub) = self.subsurfaces.get_mut(&sub_id)
                    && (sub.x != sub.pending_x || sub.y != sub.pending_y)
                {
                    sub.x = sub.pending_x;
                    sub.y = sub.pending_y;
                    subsurface_moved = true;
                }
            }
        }

        // Snapshot committed buffer (partial copy when dimensions match!) and immediately release.
        // Record previous frame dimensions so shrinking/unmapping a popup or subsurface also
        // repaints the newly exposed pixels underneath it.
        let old_dims = self
            .surfaces
            .get(&surf_id)
            .and_then(|s| s.last_frame.as_ref())
            .map(|f| (f.width, f.height));
        let mut committed_new_frame = false;
        if let Some(opt_buf) = pending_buf {
            match opt_buf {
                Some(buf_id) => {
                    self.update_surface_frame(surf_id, buf_id, &damage_rects);
                    committed_new_frame = true;
                    let rel = WlMsgWriter::new(buf_id, 0);
                    self.send_wl(rel.finish())?;
                }
                None => {
                    if let Some(surf) = self.surfaces.get_mut(&surf_id) {
                        surf.last_frame = None;
                    }
                    committed_new_frame = true;
                }
            }
        }
        let new_dims = self
            .surfaces
            .get(&surf_id)
            .and_then(|s| s.last_frame.as_ref())
            .map(|f| (f.width, f.height));

        // Promote rootless Xwayland surfaces (wl_surface with no xdg_surface/subsurface/cursor role)
        // into synthetic host windows so legacy X11 apps (e.g. glxgears, xterm) render natively.
        if xdg_surface_id.is_none()
            && self.is_xwayland_client
            && !self.surface_to_subsurface.contains_key(&surf_id)
            && !self.cursor_surfaces.contains(&surf_id)
            && new_dims.is_some()
        {
            let xs_id = self.alloc_server_obj_id();
            self.objects.insert(xs_id, ObjKind::XdgSurface);
            let tl_id = self.alloc_server_obj_id();
            self.objects.insert(tl_id, ObjKind::XdgToplevel);
            let window_id = self.bridge.alloc_window_id();
            self.bridge
                .register_window(window_id, Arc::clone(&self.host_events));
            self.xdg_surfaces.insert(
                xs_id,
                XdgSurfaceState {
                    surface_id: surf_id,
                    toplevel_id: Some(tl_id),
                    popup_id: None,
                    initial_configure_sent: true,
                    window_geometry: None,
                },
            );
            self.toplevels.insert(
                tl_id,
                XdgToplevelState {
                    xdg_surface_id: xs_id,
                    surface_id: surf_id,
                    window_id,
                    created_on_gen: 0,
                    last_sent_size: (0, 0),
                    last_crop: (0, 0),
                    pending_frame_cbs: Vec::new(),
                    pending_acks: 0,
                    awaiting_ack: None,
                    close_requested_count: 0,
                    title: "X11 Application".to_string(),
                    app_id: "xwayland".to_string(),
                    icon_sent: false,
                },
            );
            self.window_to_toplevel.insert(window_id, tl_id);
            if let Some(surf) = self.surfaces.get_mut(&surf_id) {
                surf.xdg_surface_id = Some(xs_id);
            }
        } else if let Some(xs_id) = xdg_surface_id
            && xs_id >= WL_SERVER_ID_START
            && new_dims.is_none()
        {
            // Xwayland unmapped the window by committing a NULL buffer.
            if let Some(surf) = self.surfaces.get_mut(&surf_id) {
                surf.xdg_surface_id = None;
            }
            self.destroy_synthetic_xwayland_window(xs_id);
        }

        // Send initial xdg_toplevel.configure + wl_surface.enter(output) on first commit.
        if let Some(xs_id) = xdg_surface_id {
            let need_init = self
                .xdg_surfaces
                .get(&xs_id)
                .is_some_and(|xs| !xs.initial_configure_sent && xs.toplevel_id.is_some());
            if need_init {
                let tl_id = self.xdg_surfaces[&xs_id].toplevel_id.unwrap();
                if let Some(xs) = self.xdg_surfaces.get_mut(&xs_id) {
                    xs.initial_configure_sent = true;
                }
                for &out_id in &self.outputs.clone() {
                    let mut ent = WlMsgWriter::new(surf_id, 0); // wl_surface.enter
                    ent.u32(out_id);
                    self.send_wl(ent.finish())?;
                }
                let serial = self.next_serial();
                let mut states = Vec::with_capacity(4);
                states.extend_from_slice(&XDG_TOPLEVEL_STATE_ACTIVATED.to_le_bytes());
                let mut tc = WlMsgWriter::new(tl_id, 0);
                tc.i32(0).i32(0).array(&states);
                self.send_wl(tc.finish())?;
                let mut xc = WlMsgWriter::new(xs_id, 0);
                xc.u32(serial);
                self.send_wl(xc.finish())?;
            }
        }

        // Present owning toplevel using ONLY the translated dirty rectangle for sub-ms updates!
        let mut presented_tl: Option<(u32, u32)> = None;
        if (committed_new_frame || !damage_rects.is_empty() || subsurface_moved)
            && let Some(tl_id) = self.find_owning_toplevel(surf_id)
        {
            let translated_damage = if subsurface_moved {
                None
            } else if old_dims != new_dims {
                let mut combined = damage_rects;
                if let Some((ow, oh)) = old_dims {
                    combined.push((0, 0, ow as i32, oh as i32));
                }
                if let Some((nw, nh)) = new_dims {
                    combined.push((0, 0, nw as i32, nh as i32));
                }
                self.translate_surface_damage(tl_id, surf_id, &combined)
            } else {
                self.translate_surface_damage(tl_id, surf_id, &damage_rects)
            };
            let strips = self.present_toplevel(tl_id, translated_damage.as_deref())?;
            if strips > 0 {
                presented_tl = Some((tl_id, strips));
            }
        }

        // Pace wl_surface.frame callbacks to host FrameAck when supported so video players
        // (e.g. YouTube) render at display cadence instead of queueing redundant frames.
        // For commits that did not present a toplevel buffer (e.g. Firefox's hidden VSync
        // root surface), pace at ~60 Hz (16 ms) instead of firing synchronously at 0 ms,
        // which would otherwise spin the client's main thread at 4,000+ Hz and starve UI startup.
        if !frame_cbs.is_empty() {
            if let Some((tl_id, strips)) = presented_tl {
                if self.bridge.host_supports_ack()
                    && let Some(tl) = self.toplevels.get_mut(&tl_id)
                {
                    let avail = MAX_PENDING_FRAME_CBS.saturating_sub(tl.pending_frame_cbs.len());
                    tl.pending_frame_cbs
                        .extend(frame_cbs.into_iter().take(avail));
                    tl.pending_acks = tl.pending_acks.saturating_add(strips);
                    tl.awaiting_ack = Some(Instant::now());
                } else {
                    self.fire_frame_callbacks(frame_cbs)?;
                }
            } else {
                let fire_at = Instant::now() + Duration::from_millis(16);
                let avail = MAX_PENDING_FRAME_CBS.saturating_sub(self.deferred_frame_cbs.len());
                for cb_id in frame_cbs.into_iter().take(avail) {
                    self.deferred_frame_cbs.push((fire_at, cb_id));
                }
            }
        }
        Ok(())
    }

    fn surface_accepts_input(&self, surf_id: u32, local_x: f32, local_y: f32) -> bool {
        let Some(surf) = self.surfaces.get(&surf_id) else {
            return false;
        };
        let Some(rects) = surf.input_region.as_deref() else {
            return true;
        };
        rects.iter().any(|&(rx, ry, rw, rh)| {
            rw > 0
                && rh > 0
                && local_x >= rx as f32
                && local_x < (rx.saturating_add(rw)) as f32
                && local_y >= ry as f32
                && local_y < (ry.saturating_add(rh)) as f32
        })
    }

    /// Hit-test a pointer position `(wx, wy)` in window coordinates against topmost open
    /// popups first, then interactive child `wl_subsurface`s (e.g. Chrome's "Restore pages?"
    /// bubble), falling back to the toplevel root surface.
    /// Returns `(target_surface_id, surface_local_x, surface_local_y, hit_popup_id)`.
    fn hit_test_pointer(
        &self,
        window_id: u32,
        wx: f32,
        wy: f32,
    ) -> Option<(u32, f32, f32, Option<u32>)> {
        let &tl_id = self.window_to_toplevel.get(&window_id)?;
        let tl = self.toplevels.get(&tl_id)?;

        // 1. Check topmost open xdg_popups (and any child subsurfaces they own).
        for &pop_id in self.popup_order.iter().rev() {
            let Some(pop) = self.popups.get(&pop_id) else {
                continue;
            };
            if self.find_toplevel_for_xdg_surface(pop.xdg_surface_id) != Some(tl_id) {
                continue;
            }
            let (surf_ox, surf_oy) = self.popup_surface_window_origin(pop_id);
            let mut pop_subs = Vec::new();
            self.collect_subsurface_layers(pop.surface_id, surf_ox, surf_oy, 1, &mut pop_subs);
            for &(sub_surf_id, sub_ox, sub_oy) in pop_subs.iter().rev() {
                if let Some(sf) = self
                    .surfaces
                    .get(&sub_surf_id)
                    .and_then(|s| s.last_frame.as_ref())
                {
                    let phys_lx = wx - sub_ox as f32;
                    let phys_ly = wy - sub_oy as f32;
                    if phys_lx >= 0.0
                        && phys_lx < sf.width as f32
                        && phys_ly >= 0.0
                        && phys_ly < sf.height as f32
                    {
                        let s = self.surface_scale(sub_surf_id);
                        let lx = phys_lx / s;
                        let ly = phys_ly / s;
                        if self.surface_accepts_input(sub_surf_id, lx, ly) {
                            return Some((sub_surf_id, lx, ly, Some(pop_id)));
                        }
                    }
                }
            }

            let root_frame = self
                .surfaces
                .get(&pop.surface_id)
                .and_then(|s| s.last_frame.as_ref());
            let has_any_frame = root_frame.is_some()
                || pop_subs.iter().any(|&(sid, _, _)| {
                    self.surfaces
                        .get(&sid)
                        .and_then(|s| s.last_frame.as_ref())
                        .is_some()
                });
            if !has_any_frame {
                continue;
            }
            let (win_x, win_y) = self.xdg_surface_window_origin(pop.xdg_surface_id);
            let pop_scale = self.surface_scale(pop.surface_id);
            let (vis_w, vis_h) = match self
                .xdg_surfaces
                .get(&pop.xdg_surface_id)
                .and_then(|xs| xs.window_geometry)
            {
                Some((_, _, gw, gh)) if gw > 0 && gh > 0 => (
                    (gw as f32 * pop_scale).round() as i32,
                    (gh as f32 * pop_scale).round() as i32,
                ),
                _ => match root_frame {
                    Some(frame) => (frame.width as i32, frame.height as i32),
                    None => continue,
                },
            };
            if wx >= win_x as f32
                && wx < (win_x + vis_w) as f32
                && wy >= win_y as f32
                && wy < (win_y + vis_h) as f32
            {
                let lx = (wx - surf_ox as f32) / pop_scale;
                let ly = (wy - surf_oy as f32) / pop_scale;
                if self.surface_accepts_input(pop.surface_id, lx, ly) {
                    return Some((pop.surface_id, lx, ly, Some(pop_id)));
                }
            }
        }

        // 2. Check interactive child wl_subsurfaces of the toplevel (topmost first).
        // Chrome renders modeless bubbles ("Restore pages?", bookmarks, downloads, extensions)
        // as child wl_subsurfaces positioned over the main window surface.
        let (ox, oy) = self.window_geometry_offset(window_id);
        let mut sub_layers = Vec::new();
        self.collect_subsurface_layers(tl.surface_id, -(ox as i32), -(oy as i32), 1, &mut sub_layers);
        for &(sub_surf_id, sub_wx, sub_wy) in sub_layers.iter().rev() {
            let Some(sf) = self
                .surfaces
                .get(&sub_surf_id)
                .and_then(|s| s.last_frame.as_ref())
            else {
                continue;
            };
            let phys_lx = wx - sub_wx as f32;
            let phys_ly = wy - sub_wy as f32;
            if phys_lx >= 0.0
                && phys_lx < sf.width as f32
                && phys_ly >= 0.0
                && phys_ly < sf.height as f32
            {
                let s = self.surface_scale(sub_surf_id);
                let lx = phys_lx / s;
                let ly = phys_ly / s;
                if self.surface_accepts_input(sub_surf_id, lx, ly) {
                    return Some((sub_surf_id, lx, ly, None));
                }
            }
        }

        let root_scale = self.surface_scale(tl.surface_id);
        Some((
            tl.surface_id,
            (wx + ox) / root_scale,
            (wy + oy) / root_scale,
            None,
        ))
    }

    fn set_pointer_focus(&mut self, surf_id: u32, sx: f32, sy: f32) -> io::Result<()> {
        if self.focused_ptr_surface == Some(surf_id) {
            return Ok(());
        }
        if let Some(prev) = self.focused_ptr_surface.take() {
            let s_lv = self.next_serial();
            for &ptr in &self.pointers.clone() {
                let mut lv = WlMsgWriter::new(ptr, 1);
                lv.u32(s_lv).u32(prev);
                self.send_wl(lv.finish())?;
            }
        }
        let s_ent = self.next_serial();
        for &ptr in &self.pointers.clone() {
            let mut ent = WlMsgWriter::new(ptr, 0);
            ent.u32(s_ent).u32(surf_id).fixed(sx).fixed(sy);
            self.send_wl(ent.finish())?;
        }
        self.focused_ptr_surface = Some(surf_id);
        Ok(())
    }

    fn handle_host_event(&mut self, ev: GuiHostMsg) -> io::Result<()> {
        let ts = self.timestamp_ms();
        match ev {
            GuiHostMsg::WindowConfigure {
                window_id,
                width,
                height,
                active,
            } => {
                let Some(&tl_id) = self.window_to_toplevel.get(&window_id) else {
                    return Ok(());
                };
                let Some(tl) = self.toplevels.get(&tl_id) else {
                    return Ok(());
                };
                let xs_id = tl.xdg_surface_id;
                let surf_id = tl.surface_id;

                if tl_id < WL_SERVER_ID_START {
                    // Advertise all four TILED states (xdg_wm_base v2) when sending an explicit
                    // host window size so GTK3/Firefox strictly honors (width, height) and drops
                    // invisible CSD shadow margins instead of ignoring non-interactive configures.
                    let mut states = Vec::with_capacity(20);
                    if active {
                        states.extend_from_slice(&XDG_TOPLEVEL_STATE_ACTIVATED.to_le_bytes());
                    }
                    if width > 0 && height > 0 {
                        states.extend_from_slice(&XDG_TOPLEVEL_STATE_TILED_LEFT.to_le_bytes());
                        states.extend_from_slice(&XDG_TOPLEVEL_STATE_TILED_RIGHT.to_le_bytes());
                        states.extend_from_slice(&XDG_TOPLEVEL_STATE_TILED_TOP.to_le_bytes());
                        states.extend_from_slice(&XDG_TOPLEVEL_STATE_TILED_BOTTOM.to_le_bytes());
                    }
                    let scale = self.surface_scale(surf_id);
                    let log_w = if width > 0 {
                        (width as f32 / scale).round().max(1.0) as u32
                    } else {
                        0
                    };
                    let log_h = if height > 0 {
                        (height as f32 / scale).round().max(1.0) as u32
                    } else {
                        0
                    };
                    let serial = self.next_serial();
                    let mut tc = WlMsgWriter::new(tl_id, 0);
                    tc.i32(log_w as i32).i32(log_h as i32).array(&states);
                    self.send_wl(tc.finish())?;
                    let mut xc = WlMsgWriter::new(xs_id, 0);
                    xc.u32(serial);
                    self.send_wl(xc.finish())?;
                }

                // Sync wl_keyboard focus with RenkuOS window activation.
                if active && self.focused_kb_surface != Some(surf_id) {
                    if let Some(prev) = self.focused_kb_surface.take() {
                        let s = self.next_serial();
                        for &kb in &self.keyboards.clone() {
                            let mut lv = WlMsgWriter::new(kb, 2);
                            lv.u32(s).u32(prev);
                            self.send_wl(lv.finish())?;
                        }
                    }
                    // Per Wayland spec, announce selection offer immediately before keyboard enter.
                    self.sync_clipboard_offer_if_needed()?;
                    let s = self.next_serial();
                    for &kb in &self.keyboards.clone() {
                        let mut ent = WlMsgWriter::new(kb, 1);
                        ent.u32(s).u32(surf_id).array(&[]);
                        self.send_wl(ent.finish())?;
                    }
                    self.focused_kb_surface = Some(surf_id);
                } else if !active && self.focused_kb_surface == Some(surf_id) {
                    let s = self.next_serial();
                    for &kb in &self.keyboards.clone() {
                        let mut lv = WlMsgWriter::new(kb, 2);
                        lv.u32(s).u32(surf_id);
                        self.send_wl(lv.finish())?;
                    }
                    self.focused_kb_surface = None;
                }
            }
            GuiHostMsg::WindowClose { window_id } => {
                if let Some(&tl_id) = self.window_to_toplevel.get(&window_id) {
                    if tl_id >= WL_SERVER_ID_START {
                        // Synthetic Xwayland window: tear down the host window without killing Xwayland.
                        if let Some(tl) = self.toplevels.get(&tl_id) {
                            let xs_id = tl.xdg_surface_id;
                            let surf_id = tl.surface_id;
                            if let Some(surf) = self.surfaces.get_mut(&surf_id) {
                                surf.xdg_surface_id = None;
                            }
                            self.destroy_synthetic_xwayland_window(xs_id);
                        }
                        return Ok(());
                    }
                    let count = if let Some(tl) = self.toplevels.get_mut(&tl_id) {
                        tl.close_requested_count = tl.close_requested_count.saturating_add(1);
                        tl.close_requested_count
                    } else {
                        1
                    };
                    let close = WlMsgWriter::new(tl_id, 1);
                    let _ = self.send_wl(close.finish());
                    // On a repeated close request (host force-closed the BWindow because the
                    // client ignored or hung on the first xdg_toplevel.close), tear down the
                    // window and terminate the client process cleanly if no windows remain.
                    if count >= 2 {
                        if let Some(tl) = self.toplevels.remove(&tl_id) {
                            self.window_to_toplevel.remove(&tl.window_id);
                            self.bridge.unregister_window(tl.window_id);
                            if tl.created_on_gen != 0 {
                                let _ = self.bridge.send(GuiGuestMsg::WindowDestroy {
                                    window_id: tl.window_id,
                                });
                            }
                        }
                        if self.toplevels.is_empty() {
                            if let Some(pid) = self.peer_pid {
                                terminate_peer_process(pid);
                            }
                            self.force_disconnect = true;
                        }
                    }
                }
            }
            GuiHostMsg::PointerEnter { window_id, x, y } => {
                self.last_ptr_pos = (x, y);
                let Some((surf_id, sx, sy, _)) = self.hit_test_pointer(window_id, x, y) else {
                    return Ok(());
                };
                self.set_pointer_focus(surf_id, sx, sy)?;
                for &ptr in &self.pointers.clone() {
                    self.send_wl(WlMsgWriter::new(ptr, 5).finish())?;
                }
            }
            GuiHostMsg::PointerLeave { window_id: _ } => {
                if let Some(surf_id) = self.focused_ptr_surface.take() {
                    let serial = self.next_serial();
                    for &ptr in &self.pointers.clone() {
                        let mut lv = WlMsgWriter::new(ptr, 1);
                        lv.u32(serial).u32(surf_id);
                        self.send_wl(lv.finish())?;
                        self.send_wl(WlMsgWriter::new(ptr, 5).finish())?;
                    }
                }
            }
            GuiHostMsg::PointerMotion { window_id, x, y } => {
                self.last_ptr_pos = (x, y);
                let Some((surf_id, sx, sy, _)) = self.hit_test_pointer(window_id, x, y) else {
                    return Ok(());
                };
                self.set_pointer_focus(surf_id, sx, sy)?;
                for &ptr in &self.pointers.clone() {
                    let mut m = WlMsgWriter::new(ptr, 2);
                    m.u32(ts).fixed(sx).fixed(sy);
                    self.send_wl(m.finish())?;
                    self.send_wl(WlMsgWriter::new(ptr, 5).finish())?;
                }
            }
            GuiHostMsg::PointerButton {
                window_id,
                button,
                pressed,
            } => {
                let (wx, wy) = self.last_ptr_pos;
                let hit = self.hit_test_pointer(window_id, wx, wy);
                // If clicking outside an active grabbed popup, dismiss it via xdg_popup.popup_done.
                if pressed
                    && let Some(&tl_id) = self.window_to_toplevel.get(&window_id)
                    && hit.is_none_or(|(_, _, _, pop)| pop.is_none())
                {
                    let to_dismiss: Vec<u32> = self
                        .popup_order
                        .iter()
                        .rev()
                        .copied()
                        .filter(|pid| {
                            self.popups.get(pid).is_some_and(|p| {
                                p.grabbed
                                    && self.find_toplevel_for_xdg_surface(p.xdg_surface_id)
                                        == Some(tl_id)
                            })
                        })
                        .collect();
                    for pid in to_dismiss {
                        self.send_wl(WlMsgWriter::new(pid, 1).finish())?;
                    }
                }
                if let Some((surf_id, sx, sy, _)) = hit {
                    self.set_pointer_focus(surf_id, sx, sy)?;
                }
                let serial = self.next_serial();
                for &ptr in &self.pointers.clone() {
                    let mut b = WlMsgWriter::new(ptr, 3);
                    b.u32(serial).u32(ts).u32(button).u32(u32::from(pressed));
                    self.send_wl(b.finish())?;
                    self.send_wl(WlMsgWriter::new(ptr, 5).finish())?;
                }
            }
            GuiHostMsg::PointerWheel {
                window_id: _,
                dx,
                dy,
            } => {
                for &ptr in &self.pointers.clone() {
                    if dy.abs() > f32::EPSILON {
                        let mut ax = WlMsgWriter::new(ptr, 4);
                        ax.u32(ts).u32(0).fixed(dy);
                        self.send_wl(ax.finish())?;
                    }
                    if dx.abs() > f32::EPSILON {
                        let mut ax = WlMsgWriter::new(ptr, 4);
                        ax.u32(ts).u32(1).fixed(dx);
                        self.send_wl(ax.finish())?;
                    }
                    self.send_wl(WlMsgWriter::new(ptr, 5).finish())?;
                }
            }
            GuiHostMsg::KeyEvent {
                window_id,
                keycode,
                pressed,
                mods_depressed,
                mods_latched,
                mods_locked,
            } => {
                if let Some(surf_id) = self
                    .window_to_toplevel
                    .get(&window_id)
                    .and_then(|tl| self.toplevels.get(tl))
                    .map(|t| t.surface_id)
                    && self.focused_kb_surface != Some(surf_id)
                {
                    self.sync_clipboard_offer_if_needed()?;
                    let s = self.next_serial();
                    for &kb in &self.keyboards.clone() {
                        let mut ent = WlMsgWriter::new(kb, 1);
                        ent.u32(s).u32(surf_id).array(&[]);
                        self.send_wl(ent.finish())?;
                    }
                    self.focused_kb_surface = Some(surf_id);
                }
                let s_mod = self.next_serial();
                let s_key = self.next_serial();
                for &kb in &self.keyboards.clone() {
                    let mut md = WlMsgWriter::new(kb, 4);
                    md.u32(s_mod)
                        .u32(mods_depressed)
                        .u32(mods_latched)
                        .u32(mods_locked)
                        .u32(0);
                    self.send_wl(md.finish())?;
                    let mut k = WlMsgWriter::new(kb, 3);
                    k.u32(s_key).u32(ts).u32(keycode).u32(u32::from(pressed));
                    self.send_wl(k.finish())?;
                }
            }
            GuiHostMsg::Keymap { xkb_keymap } => {
                if !self.keyboards.is_empty()
                    && let Ok((keymap_fd, keymap_size)) = create_keymap_memfd(&xkb_keymap)
                {
                    for &kb in &self.keyboards.clone() {
                        let mut km = WlMsgWriter::new(kb, 0);
                        km.u32(WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1).u32(keymap_size);
                        self.send_wl_with_fd(km.finish(), keymap_fd.as_raw_fd())?;
                    }
                }
            }
            GuiHostMsg::FrameAck { window_id, .. } => {
                if let Some(&tl_id) = self.window_to_toplevel.get(&window_id)
                    && let Some(tl) = self.toplevels.get_mut(&tl_id)
                {
                    tl.pending_acks = tl.pending_acks.saturating_sub(1);
                    if tl.pending_acks == 0 {
                        tl.awaiting_ack = None;
                        let cbs = std::mem::take(&mut tl.pending_frame_cbs);
                        self.fire_frame_callbacks(cbs)?;
                    }
                }
            }
            GuiHostMsg::ClipboardUpdate { text } => {
                if let Some(src_id) = self.active_selection_source.take() {
                    let cancel = WlMsgWriter::new(src_id, 2); // wl_data_source.cancelled
                    self.send_wl(cancel.finish())?;
                }
                let (clip_gen, _) = self.bridge.current_clipboard();
                self.last_offered_clipboard_gen = clip_gen;
                self.announce_clipboard_selection(&text)?;
            }
            GuiHostMsg::FileDrop {
                window_id,
                x,
                y,
                uris,
            } => {
                let Some((surf_id, sx, sy, _)) = self.hit_test_pointer(window_id, x, y) else {
                    return Ok(());
                };
                if uris.is_empty() || self.data_devices.is_empty() {
                    return Ok(());
                }
                for &dd_id in &self.data_devices.clone() {
                    let offer_id = self.alloc_server_obj_id();
                    if self.data_offer_order.len() >= MAX_LIVE_DATA_OFFERS
                        && let Some(evicted) = self.data_offer_order.pop_front()
                    {
                        self.data_offers.remove(&evicted);
                        self.objects.remove(&evicted);
                    }
                    self.objects.insert(offer_id, ObjKind::DataOffer);
                    self.data_offers.insert(offer_id, uris.clone());
                    self.data_offer_order.push_back(offer_id);

                    // wl_data_device.data_offer(offer_id)
                    let mut dof = WlMsgWriter::new(dd_id, 0);
                    dof.u32(offer_id);
                    self.send_wl(dof.finish())?;

                    // wl_data_offer.offer("text/uri-list") + source_actions(COPY=1) + action(COPY=1)
                    for mime in ["text/uri-list", "text/plain;charset=utf-8"] {
                        let mut om = WlMsgWriter::new(offer_id, 0);
                        om.string(mime);
                        self.send_wl(om.finish())?;
                    }
                    let mut sa = WlMsgWriter::new(offer_id, 1); // source_actions
                    sa.u32(1); // WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY
                    self.send_wl(sa.finish())?;
                    let mut act = WlMsgWriter::new(offer_id, 2); // action
                    act.u32(1);
                    self.send_wl(act.finish())?;

                    // wl_data_device.enter(serial, surface, x, y, offer_id)
                    let serial = self.next_serial();
                    let mut ent = WlMsgWriter::new(dd_id, 1);
                    ent.u32(serial)
                        .u32(surf_id)
                        .fixed(sx)
                        .fixed(sy)
                        .u32(offer_id);
                    self.send_wl(ent.finish())?;

                    // wl_data_device.drop() (opcode 4) + leave() (opcode 2)
                    self.send_wl(WlMsgWriter::new(dd_id, 4).finish())?;
                    self.send_wl(WlMsgWriter::new(dd_id, 2).finish())?;
                }
            }
            GuiHostMsg::HelloAck { .. } => {}
        }
        Ok(())
    }
}

/// Convert raw clipboard bytes to valid UTF-8 strictly bounded to `max_bytes` on a UTF-8
/// character boundary so lossy U+FFFD expansion can never exceed `MAX_GUI_CLIPBOARD_LEN`.
fn clamp_utf8_clipboard(raw: &[u8], max_bytes: usize) -> String {
    let mut text = String::from_utf8_lossy(raw).into_owned();
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Choose the best UTF-8 text MIME type offered by a Wayland `wl_data_source`.
fn choose_text_mime(mimes: &[String]) -> Option<&str> {
    const PREFERRED: &[&str] = &[
        "text/plain;charset=utf-8",
        "UTF8_STRING",
        "text/plain",
        "STRING",
    ];
    for &want in PREFERRED {
        if let Some(found) = mimes.iter().find(|m| m.eq_ignore_ascii_case(want)) {
            return Some(found.as_str());
        }
    }
    None
}

/// Write clipboard bytes to a client-supplied paste pipe without risking compositor deadlock.
/// Small pastes (<= 64 KiB) complete inline with `O_NONBLOCK` and zero thread overhead;
/// larger pastes continue on a short-lived bounded writer thread (`CLIPBOARD_IO_TIMEOUT`).
fn write_bytes_to_fd_async(fd: OwnedFd, data: Vec<u8>) {
    if data.is_empty() {
        return;
    }
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let mut written = 0usize;
    while written < data.len() {
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                data[written..].as_ptr().cast(),
                data.len() - written,
            )
        };
        if n > 0 {
            written += n as usize;
        } else if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == ErrorKind::WouldBlock {
                let Some(io_guard) = ClipboardIoGuard::try_acquire() else {
                    return;
                };
                let _ = thread::Builder::new().name("rsl-clip-tx".into()).spawn(move || {
                    let _guard = io_guard;
                    let deadline = Instant::now() + CLIPBOARD_IO_TIMEOUT;
                    let mut pos = written;
                    while pos < data.len() {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let mut pfd = libc::pollfd {
                            fd: fd.as_raw_fd(),
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        let prc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(200) as i32) };
                        if prc < 0 {
                            if io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                                continue;
                            }
                            break;
                        }
                        if prc == 0 {
                            continue;
                        }
                        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                            break;
                        }
                        let w = unsafe {
                            libc::write(
                                fd.as_raw_fd(),
                                data[pos..].as_ptr().cast(),
                                data.len() - pos,
                            )
                        };
                        if w > 0 {
                            pos += w as usize;
                        } else if w < 0 {
                            let e = io::Error::last_os_error();
                            if e.kind() == ErrorKind::Interrupted || e.kind() == ErrorKind::WouldBlock {
                                continue;
                            }
                            break;
                        } else {
                            break;
                        }
                    }
                });
                return;
            }
            break;
        } else {
            break;
        }
    }
}

/// Read copied UTF-8 text from a client's `wl_data_source.send` pipe on a bounded background
/// thread so slow or stalled clients can never block the Wayland event loop.
fn spawn_clipboard_pipe_reader(
    read_fd: OwnedFd,
    bridge: Arc<SharedHostBridge>,
    origin: Arc<ClientEventQueue>,
    expected_epoch: u64,
) {
    let Some(io_guard) = ClipboardIoGuard::try_acquire() else {
        return;
    };
    let _ = thread::Builder::new()
        .name("rsl-clip-rx".into())
        .spawn(move || {
            let _guard = io_guard;
            unsafe {
                let flags = libc::fcntl(read_fd.as_raw_fd(), libc::F_GETFL);
                if flags >= 0 {
                    let _ =
                        libc::fcntl(read_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
            let deadline = Instant::now() + CLIPBOARD_IO_TIMEOUT;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            while buf.len() < MAX_GUI_CLIPBOARD_LEN {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: read_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(200) as i32) };
                if prc < 0 {
                    if io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if prc == 0 {
                    continue;
                }
                let max_read = chunk.len().min(MAX_GUI_CLIPBOARD_LEN - buf.len());
                let n = unsafe { libc::read(read_fd.as_raw_fd(), chunk.as_mut_ptr().cast(), max_read) };
                if n > 0 {
                    buf.extend_from_slice(&chunk[..n as usize]);
                } else if n == 0 {
                    break;
                } else {
                    let e = io::Error::last_os_error();
                    if e.kind() == ErrorKind::Interrupted || e.kind() == ErrorKind::WouldBlock {
                        continue;
                    }
                    break;
                }
            }
            if !buf.is_empty() {
                bridge.set_clipboard_from_client(&origin, &buf, expected_epoch);
            }
        });
}

/// Blit a BGRA32 surface frame onto a destination canvas at `(ox, oy)` with optional
/// premultiplied Porter-Duff `SRC_OVER` alpha blending (standard Wayland `ARGB8888`).
fn blit_frame_into_canvas(
    canvas: &mut [u8],
    cw: u32,
    ch: u32,
    frame: &SurfaceFrame,
    ox: i32,
    oy: i32,
    blend_alpha: bool,
) {
    let cw_i = cw as i32;
    let ch_i = ch as i32;
    let dst_x0 = ox.max(0);
    let dst_y0 = oy.max(0);
    let dst_x1 = ox.saturating_add(frame.width as i32).min(cw_i);
    let dst_y1 = oy.saturating_add(frame.height as i32).min(ch_i);
    if dst_x0 >= dst_x1 || dst_y0 >= dst_y1 {
        return;
    }
    let src_x0 = (dst_x0 - ox) as usize;
    let src_y0 = (dst_y0 - oy) as usize;
    let copy_w = (dst_x1 - dst_x0) as usize;
    let copy_h = (dst_y1 - dst_y0) as usize;
    let src_stride = (frame.width as usize) * 4;
    let dst_stride = (cw as usize) * 4;

    for row in 0..copy_h {
        let s_off = (src_y0 + row) * src_stride + src_x0 * 4;
        let d_off = ((dst_y0 as usize) + row) * dst_stride + (dst_x0 as usize) * 4;
        let s_slice = &frame.pixels[s_off..s_off + copy_w * 4];
        let d_slice = &mut canvas[d_off..d_off + copy_w * 4];
        if !blend_alpha {
            d_slice.copy_from_slice(s_slice);
        } else {
            for (sp, dp) in s_slice
                .as_chunks::<4>()
                .0
                .iter()
                .zip(d_slice.as_chunks_mut::<4>().0.iter_mut())
            {
                let a = u16::from(sp[3]);
                if a == 255 {
                    *dp = *sp;
                } else if a > 0 {
                    // Wayland ARGB8888 is premultiplied: out = src + dst * (1 - a).
                    let inv = 255 - a;
                    dp[0] = sp[0].saturating_add(((u16::from(dp[0]) * inv) / 255) as u8);
                    dp[1] = sp[1].saturating_add(((u16::from(dp[1]) * inv) / 255) as u8);
                    dp[2] = sp[2].saturating_add(((u16::from(dp[2]) * inv) / 255) as u8);
                    dp[3] = 0xFF;
                }
            }
        }
    }
}

/// Compute the clipped bounding box of Wayland damage rectangles within `(0, 0, buf_w, buf_h)`.
/// If no damage rects were supplied, returns the full buffer rectangle.
fn compute_clipped_damage(
    buf_w: u32,
    buf_h: u32,
    rects: &[(i32, i32, i32, i32)],
) -> (u32, u32, u32, u32) {
    if buf_w == 0 || buf_h == 0 {
        return (0, 0, 0, 0);
    }
    if rects.is_empty() {
        return (0, 0, buf_w, buf_h);
    }
    let bw = i64::from(buf_w);
    let bh = i64::from(buf_h);
    let mut min_x = bw;
    let mut min_y = bh;
    let mut max_x = 0i64;
    let mut max_y = 0i64;
    for &(rx, ry, rw, rh) in rects {
        if rw <= 0 || rh <= 0 {
            continue;
        }
        let x0 = i64::from(rx).clamp(0, bw);
        let y0 = i64::from(ry).clamp(0, bh);
        let x1 = (i64::from(rx) + i64::from(rw)).clamp(0, bw);
        let y1 = (i64::from(ry) + i64::from(rh)).clamp(0, bh);
        if x1 > x0 && y1 > y0 {
            min_x = min_x.min(x0);
            min_y = min_y.min(y0);
            max_x = max_x.max(x1);
            max_y = max_y.max(y1);
        }
    }
    if max_x <= min_x || max_y <= min_y {
        return (0, 0, 0, 0);
    }
    (
        min_x as u32,
        min_y as u32,
        (max_x - min_x) as u32,
        (max_y - min_y) as u32,
    )
}

/// Background Wayland compositor server listening on a Unix socket (e.g. `/run/user/0/wayland-0`).
pub struct WaylandBridge {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    bridge: Arc<SharedHostBridge>,
    accept_thread: Option<JoinHandle<()>>,
}

impl WaylandBridge {
    /// Start the Wayland compositor on `socket_path`, bridging GUI traffic to `host_endpoint`.
    pub fn start(socket_path: PathBuf, host_endpoint: GuiHostEndpoint) -> io::Result<Self> {
        Self::start_with_ivshmem(socket_path, host_endpoint, IvshmemRing::open_pci())
    }

    fn start_with_ivshmem(
        socket_path: PathBuf,
        host_endpoint: GuiHostEndpoint,
        ivshmem: Option<IvshmemRing>,
    ) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        if let Ok(meta) = fs::symlink_metadata(&socket_path) {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "refusing to remove non-socket path '{}'",
                        socket_path.display()
                    ),
                ));
            }
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;

        struct WlClientGuard(Arc<AtomicUsize>);
        impl Drop for WlClientGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let active_clients = Arc::new(AtomicUsize::new(0));
        let bridge = SharedHostBridge::new_with_ivshmem(host_endpoint, Arc::clone(&stop), ivshmem);
        let bridge_bg = Arc::clone(&bridge);
        let stop_bg = Arc::clone(&stop);

        let accept_thread = thread::Builder::new()
            .name("rsl-wayland".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            #[allow(deprecated)]
                            if active_clients
                                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                                    (n < MAX_WL_CLIENTS).then_some(n + 1)
                                })
                                .is_err()
                            {
                                drop(stream);
                                continue;
                            }
                            let guard = WlClientGuard(Arc::clone(&active_clients));
                            let _ = stream.set_nonblocking(true);
                            let b = Arc::clone(&bridge_bg);
                            let s = Arc::clone(&stop_bg);
                            let _ = thread::Builder::new().name("rsl-wl-client".into()).spawn(
                                move || {
                                    let _guard = guard;
                                    if let Ok(client) = WaylandClient::new(stream, b) {
                                        client.run(s);
                                    }
                                },
                            );
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(e) => {
                    WaylandClient::log_client_disconnect(None, "host_reader_loop", &e);
                    break;
                }
                    }
                }
            })
            .map_err(io::Error::other)?;

        Ok(Self {
            socket_path,
            stop,
            bridge,
            accept_thread: Some(accept_thread),
        })
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for WaylandBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.bridge.notify_stop();
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsl_proto::gui::{BTN_LEFT, read_gui_guest_msg, write_gui_host_msg};

    fn wl_recv_one(fd: RawFd) -> (u32, u16, Vec<u8>, Vec<OwnedFd>) {
        let mut hdr = [0u8; 8];
        let mut fds = VecDeque::new();
        let mut got = 0;
        while got < 8 {
            let n = recv_with_fds(fd, &mut hdr[got..], &mut fds).expect("recv wl hdr");
            assert!(n > 0, "unexpected EOF");
            got += n;
        }
        let obj_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let size_op = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let opcode = (size_op & 0xFFFF) as u16;
        let size = (size_op >> 16) as usize;
        let mut payload = vec![0u8; size - 8];
        let mut pgot = 0;
        while pgot < payload.len() {
            let n = recv_with_fds(fd, &mut payload[pgot..], &mut fds).expect("recv wl body");
            assert!(n > 0);
            pgot += n;
        }
        (obj_id, opcode, payload, fds.into_iter().collect())
    }

    #[test]
    fn test_compute_clipped_damage_clips_and_unions() {
        assert_eq!(compute_clipped_damage(100, 50, &[]), (0, 0, 100, 50));
        assert_eq!(
            compute_clipped_damage(100, 50, &[(-10, 5, 30, 10), (40, 20, 90, 40)]),
            (0, 5, 100, 45)
        );
        assert_eq!(
            compute_clipped_damage(100, 50, &[(200, 200, 10, 10)]),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn test_wayland_bridge_end_to_end_window_frame_and_input_events() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rsl-wl-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host-gui.sock");
        let wl_sock = tmp_dir.join("wayland-0");

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let bridge =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock.clone()))
                .expect("start WaylandBridge");

        // Mock RenkuOS rsl-gui host thread
        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let hello = read_gui_guest_msg(&mut conn).unwrap();
            assert_eq!(
                hello,
                GuiGuestMsg::Hello {
                    version: GUI_PROTOCOL_VERSION
                }
            );
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1440,
                    screen_height: 900,
                },
            )
            .unwrap();

            let create = read_gui_guest_msg(&mut conn).unwrap();
            let wid = match create {
                GuiGuestMsg::WindowCreate {
                    window_id,
                    width,
                    height,
                    title,
                    app_id,
                } => {
                    assert_eq!(width, 4);
                    assert_eq!(height, 4);
                    assert_eq!(title, "Hello RenkuOS");
                    assert_eq!(app_id, "demo.app");
                    window_id
                }
                other => panic!("expected WindowCreate, got {other:?}"),
            };

            // First commit populates the entire freshly created host bitmap (4x4).
            let frame1 = read_gui_guest_msg(&mut conn).unwrap();
            match frame1 {
                GuiGuestMsg::WindowFrame {
                    window_id,
                    buf_width,
                    buf_height,
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    stride,
                    pixels,
                } => {
                    assert_eq!(window_id, wid);
                    assert_eq!((buf_width, buf_height), (4, 4));
                    assert_eq!((damage_x, damage_y, damage_w, damage_h), (0, 0, 4, 4));
                    assert_eq!(stride, 16);
                    // XRGB8888 input had alpha=0x00; bridge must force alpha=0xFF.
                    assert_eq!(pixels, [0xAA, 0xBB, 0xCC, 0xFF].repeat(16));
                }
                other => panic!("expected initial full WindowFrame, got {other:?}"),
            }

            // Second commit with damage_buffer(1, 1, 2, 2) must ship ONLY the 2x2 patch.
            let frame2 = read_gui_guest_msg(&mut conn).unwrap();
            match frame2 {
                GuiGuestMsg::WindowFrame {
                    window_id,
                    buf_width,
                    buf_height,
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    stride,
                    pixels,
                } => {
                    assert_eq!(window_id, wid);
                    assert_eq!((buf_width, buf_height), (4, 4));
                    assert_eq!((damage_x, damage_y, damage_w, damage_h), (1, 1, 2, 2));
                    assert_eq!(stride, 8);
                    assert_eq!(pixels, [0xAA, 0xBB, 0xCC, 0xFF].repeat(4));
                }
                other => panic!("expected partial WindowFrame, got {other:?}"),
            }

            // Send host resize, click, key press, and close back to the Linux Wayland client.
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::WindowConfigure {
                    window_id: wid,
                    width: 640,
                    height: 480,
                    active: true,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::PointerButton {
                    window_id: wid,
                    button: BTN_LEFT,
                    pressed: true,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::KeyEvent {
                    window_id: wid,
                    keycode: 30,
                    pressed: true,
                    mods_depressed: 1,
                    mods_latched: 0,
                    mods_locked: 0,
                },
            )
            .unwrap();
            write_gui_host_msg(&mut conn, &GuiHostMsg::WindowClose { window_id: wid }).unwrap();

            let destroy = read_gui_guest_msg(&mut conn).unwrap();
            assert_eq!(destroy, GuiGuestMsg::WindowDestroy { window_id: wid });
        });

        // Synthetic Linux Wayland client connecting to wayland-0
        let client = UnixStream::connect(&wl_sock).unwrap();
        let cfd = client.as_raw_fd();

        // 1. wl_display.get_registry(2) + sync(3)
        let mut w = WlMsgWriter::new(1, 1);
        w.u32(2);
        send_with_opt_fd(cfd, &w.finish(), None).unwrap();
        let mut w = WlMsgWriter::new(1, 0);
        w.u32(3);
        send_with_opt_fd(cfd, &w.finish(), None).unwrap();

        // Drain registry globals until wl_callback(3).done
        let mut saw_compositor = false;
        let mut saw_xdg = false;
        let mut saw_deco = false;
        loop {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 2 && op == 0 {
                let mut r = WlArgReader::new(&payload);
                let _name = r.u32().unwrap();
                let iface = r.string().unwrap();
                if iface == "wl_compositor" {
                    saw_compositor = true;
                } else if iface == "xdg_wm_base" {
                    saw_xdg = true;
                } else if iface == "zxdg_decoration_manager_v1" {
                    saw_deco = true;
                }
            }
            if oid == 3 && op == 0 {
                break;
            }
        }
        assert!(saw_compositor && saw_xdg && saw_deco);

        // 2. Bind compositor(10), shm(11), xdg_wm_base(12), seat(13), deco_mgr(14)
        for (name, iface, ver, id) in [
            (GLOBAL_COMPOSITOR, "wl_compositor", 4u32, 10u32),
            (GLOBAL_SHM, "wl_shm", 1, 11),
            (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2, 12),
            (GLOBAL_SEAT, "wl_seat", 5, 13),
            (
                GLOBAL_XDG_DECORATION_MGR,
                "zxdg_decoration_manager_v1",
                1,
                14,
            ),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(name).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }

        // Get pointer(15) + keyboard(16)
        let mut gp = WlMsgWriter::new(13, 0);
        gp.u32(15);
        send_with_opt_fd(cfd, &gp.finish(), None).unwrap();
        let mut gk = WlMsgWriter::new(13, 1);
        gk.u32(16);
        send_with_opt_fd(cfd, &gk.finish(), None).unwrap();

        // Create surface(20) -> xdg_surface(21) -> xdg_toplevel(22) + decoration(23)
        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut xs = WlMsgWriter::new(12, 2);
        xs.u32(21).u32(20);
        send_with_opt_fd(cfd, &xs.finish(), None).unwrap();
        let mut tl = WlMsgWriter::new(21, 1);
        tl.u32(22);
        send_with_opt_fd(cfd, &tl.finish(), None).unwrap();
        let mut dc = WlMsgWriter::new(14, 1);
        dc.u32(23).u32(22);
        send_with_opt_fd(cfd, &dc.finish(), None).unwrap();

        // Set title + app_id + initial commit
        let mut st = WlMsgWriter::new(22, 2);
        st.string("Hello RenkuOS");
        send_with_opt_fd(cfd, &st.finish(), None).unwrap();
        let mut sa = WlMsgWriter::new(22, 3);
        sa.string("demo.app");
        send_with_opt_fd(cfd, &sa.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        // Expect keymap fd + server-side decoration + initial xdg_surface.configure
        let mut saw_keymap_fd = false;
        let mut saw_ssd = false;
        loop {
            let (oid, op, payload, fds) = wl_recv_one(cfd);
            if oid == 16 && op == 0 && !fds.is_empty() {
                saw_keymap_fd = true;
            }
            if oid == 23 && op == 0 {
                let mut r = WlArgReader::new(&payload);
                assert_eq!(r.u32().unwrap(), ZXDG_DECORATION_MODE_SERVER_SIDE);
                saw_ssd = true;
            }
            if oid == 21 && op == 0 {
                break;
            }
        }
        assert!(saw_keymap_fd && saw_ssd);

        // 3. Create 4x4 XRGB8888 memfd buffer filled with [0xAA, 0xBB, 0xCC, 0x00]
        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-test-buf".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        assert!(memfd_raw >= 0);
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        let img = [0xAAu8, 0xBB, 0xCC, 0x00].repeat(16);
        let written = unsafe { libc::write(memfd.as_raw_fd(), img.as_ptr().cast(), img.len()) };
        assert_eq!(written as usize, img.len());

        let mut cp = WlMsgWriter::new(11, 0);
        cp.u32(30).i32(img.len() as i32);
        send_with_opt_fd(cfd, &cp.finish(), Some(memfd.as_raw_fd())).unwrap();
        let mut cb = WlMsgWriter::new(30, 0);
        cb.u32(31)
            .i32(0)
            .i32(4)
            .i32(4)
            .i32(16)
            .u32(WL_SHM_FORMAT_XRGB8888);
        send_with_opt_fd(cfd, &cb.finish(), None).unwrap();

        // First commit: attach(31, 0, 0) + frame(32) + commit (full initial frame).
        let mut att = WlMsgWriter::new(20, 1);
        att.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &att.finish(), None).unwrap();
        let mut frm = WlMsgWriter::new(20, 3);
        frm.u32(32);
        send_with_opt_fd(cfd, &frm.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        // Second commit: attach(31, 0, 0) + damage_buffer(1, 1, 2, 2) + commit (partial 2x2 patch).
        let mut att2 = WlMsgWriter::new(20, 1);
        att2.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &att2.finish(), None).unwrap();
        let mut dmg = WlMsgWriter::new(20, 9);
        dmg.i32(1).i32(1).i32(2).i32(2);
        send_with_opt_fd(cfd, &dmg.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        // 4. Verify client receives buffer.release, frame.done, configure(640x480), pointer click, key 30, close
        let mut saw_release = false;
        let mut saw_frame_done = false;
        let mut saw_resize = false;
        let mut saw_click = false;
        let mut saw_key = false;
        let mut saw_close = false;
        while !saw_close {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            match (oid, op) {
                (31, 0) => saw_release = true,
                (32, 0) => saw_frame_done = true,
                (22, 0) => {
                    let mut r = WlArgReader::new(&payload);
                    if r.i32().unwrap() == 640 && r.i32().unwrap() == 480 {
                        saw_resize = true;
                    }
                }
                (15, 3) => {
                    let mut r = WlArgReader::new(&payload);
                    let _serial = r.u32().unwrap();
                    let _time = r.u32().unwrap();
                    if r.u32().unwrap() == BTN_LEFT && r.u32().unwrap() == 1 {
                        saw_click = true;
                    }
                }
                (16, 3) => {
                    let mut r = WlArgReader::new(&payload);
                    let _serial = r.u32().unwrap();
                    let _time = r.u32().unwrap();
                    if r.u32().unwrap() == 30 && r.u32().unwrap() == 1 {
                        saw_key = true;
                    }
                }
                (22, 1) => saw_close = true,
                _ => {}
            }
        }
        assert!(saw_release && saw_frame_done && saw_resize && saw_click && saw_key && saw_close);

        drop(client);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_wayland_subsurface_compositing_and_buffer_release() {
        // Simulates Chromium's Ozone Wayland architecture:
        // root xdg_toplevel surface gets a 1x1 dummy buffer while its child wl_subsurface
        // at (0, 0) carries the real 8x8 window content.
        let tmp_dir =
            std::env::temp_dir().join(format!("rsl-wayland-sub-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host.sock");
        let wl_sock = tmp_dir.join("wayland-0");

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let host_thread = thread::spawn(move || {
            let (mut s, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut s).unwrap();
            write_gui_host_msg(
                &mut s,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1440,
                    screen_height: 900,
                },
            )
            .unwrap();
            let create = read_gui_guest_msg(&mut s).unwrap();
            match create {
                GuiGuestMsg::WindowCreate { width, height, .. } => {
                    assert_eq!((width, height), (8, 8));
                }
                other => panic!("expected WindowCreate(8,8), got {other:?}"),
            }
            let frame = read_gui_guest_msg(&mut s).unwrap();
            match frame {
                GuiGuestMsg::WindowFrame {
                    buf_width,
                    buf_height,
                    pixels,
                    ..
                } => {
                    assert_eq!((buf_width, buf_height), (8, 8));
                    assert_eq!(&pixels[0..4], &[0x11, 0x22, 0x33, 0xFF]);
                }
                other => panic!("expected WindowFrame, got {other:?}"),
            }
        });

        let bridge =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock)).unwrap();
        let client = UnixStream::connect(&wl_sock).unwrap();
        let cfd = client.as_raw_fd();

        // Bind compositor(10), shm(11), xdg_wm_base(12), subcompositor(13), output(14)
        let mut reg = WlMsgWriter::new(1, 1);
        reg.u32(2);
        send_with_opt_fd(cfd, &reg.finish(), None).unwrap();
        let mut sy = WlMsgWriter::new(1, 0);
        sy.u32(3);
        send_with_opt_fd(cfd, &sy.finish(), None).unwrap();
        loop {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 3 && op == 0 {
                break;
            }
        }
        let _ = wl_recv_one(cfd); // delete_id(3)
        for (g, iface, ver, id) in [
            (GLOBAL_COMPOSITOR, "wl_compositor", 4, 10),
            (GLOBAL_SHM, "wl_shm", 1, 11),
            (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2, 12),
            (GLOBAL_SUBCOMPOSITOR, "wl_subcompositor", 1, 13),
            (GLOBAL_OUTPUT, "wl_output", 2, 14),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(g).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }
        // Drain shm formats (2) + output events (4)
        for _ in 0..6 {
            let _ = wl_recv_one(cfd);
        }

        // Create root surface(20) -> xdg_surface(21) -> xdg_toplevel(22), initial commit
        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut gx = WlMsgWriter::new(12, 2);
        gx.u32(21).u32(20);
        send_with_opt_fd(cfd, &gx.finish(), None).unwrap();
        let mut gt = WlMsgWriter::new(21, 1);
        gt.u32(22);
        send_with_opt_fd(cfd, &gt.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        // Wait for wl_surface.enter(14) + xdg_toplevel.configure + xdg_surface.configure
        let mut saw_enter = false;
        loop {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 20 && op == 0 {
                saw_enter = true;
            }
            if oid == 21 && op == 0 {
                break;
            }
        }
        assert!(saw_enter, "root surface must receive wl_surface.enter");

        // Create child surface(23) + subsurface(24, surf=23, parent=20)
        let mut cs2 = WlMsgWriter::new(10, 0);
        cs2.u32(23);
        send_with_opt_fd(cfd, &cs2.finish(), None).unwrap();
        let mut gsub = WlMsgWriter::new(13, 1);
        gsub.u32(24).u32(23).u32(20);
        send_with_opt_fd(cfd, &gsub.finish(), None).unwrap();

        // Create SHM pool(30) with 1x1 dummy (buf 31) and 8x8 content (buf 32)
        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-sub-test".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        let mut pool_bytes = vec![0u8; 4 + 8 * 8 * 4];
        for px in pool_bytes[4..].as_chunks_mut::<4>().0 {
            *px = [0x11, 0x22, 0x33, 0xFF];
        }
        let _ = unsafe {
            libc::write(
                memfd.as_raw_fd(),
                pool_bytes.as_ptr().cast(),
                pool_bytes.len(),
            )
        };

        let mut cp = WlMsgWriter::new(11, 0);
        cp.u32(30).i32(pool_bytes.len() as i32);
        send_with_opt_fd(cfd, &cp.finish(), Some(memfd.as_raw_fd())).unwrap();
        let mut b1 = WlMsgWriter::new(30, 0);
        b1.u32(31)
            .i32(0)
            .i32(1)
            .i32(1)
            .i32(4)
            .u32(WL_SHM_FORMAT_ARGB8888);
        send_with_opt_fd(cfd, &b1.finish(), None).unwrap();
        let mut b2 = WlMsgWriter::new(30, 0);
        b2.u32(32)
            .i32(4)
            .i32(8)
            .i32(8)
            .i32(32)
            .u32(WL_SHM_FORMAT_XRGB8888);
        send_with_opt_fd(cfd, &b2.finish(), None).unwrap();

        // Destroy wl_shm_pool#30 BEFORE committing wl_buffers (Chromium's exact Wayland idiom!):
        // outstanding wl_buffers must keep the mmap alive until wl_buffer.destroy.
        send_with_opt_fd(cfd, &WlMsgWriter::new(30, 1).finish(), None).unwrap();
        let (del_oid, del_op, _, _) = wl_recv_one(cfd);
        assert_eq!(
            (del_oid, del_op),
            (1, 1),
            "expected delete_id for destroyed pool"
        );

        // Attach 1x1 dummy to root(20) and commit (must release buf 31 without creating 1x1 window)
        let mut a1 = WlMsgWriter::new(20, 1);
        a1.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &a1.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        let (oid, op, _, _) = wl_recv_one(cfd);
        assert_eq!((oid, op), (31, 0), "root 1x1 dummy buffer must be released");

        // Attach 8x8 content to child subsurface(23) and commit -> triggers WindowCreate(8,8) + Frame + release(32)!
        let mut a2 = WlMsgWriter::new(23, 1);
        a2.u32(32).i32(0).i32(0);
        send_with_opt_fd(cfd, &a2.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(23, 6).finish(), None).unwrap();
        let (oid, op, _, _) = wl_recv_one(cfd);
        assert_eq!((oid, op), (32, 0), "subsurface buffer must be released");

        drop(client);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_wayland_window_geometry_cropping_and_popup_gating() {
        let tmp_dir =
            std::env::temp_dir().join(format!("rsl-wayland-geom-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host.sock");
        let wl_sock = tmp_dir.join("wayland-0");

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let host_thread = thread::spawn(move || {
            let (mut s, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut s).unwrap();
            write_gui_host_msg(
                &mut s,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1440,
                    screen_height: 900,
                },
            )
            .unwrap();
            let create = read_gui_guest_msg(&mut s).unwrap();
            match create {
                GuiGuestMsg::WindowCreate {
                    window_id,
                    width,
                    height,
                    ..
                } => {
                    assert_eq!((width, height), (10, 8));
                    let frame = read_gui_guest_msg(&mut s).unwrap();
                    match frame {
                        GuiGuestMsg::WindowFrame {
                            buf_width,
                            buf_height,
                            pixels,
                            ..
                        } => {
                            assert_eq!((buf_width, buf_height), (10, 8));
                            assert_eq!(&pixels[0..4], &[0x44, 0x55, 0x66, 0xFF]);
                        }
                        other => panic!("expected WindowFrame, got {other:?}"),
                    }
                    write_gui_host_msg(
                        &mut s,
                        &GuiHostMsg::PointerMotion {
                            window_id,
                            x: 5.0,
                            y: 7.0,
                        },
                    )
                    .unwrap();
                    // Second commit carries a small 3x2 damage rect at raw (6, 4) -> cropped (4, 3)!
                    let partial = read_gui_guest_msg(&mut s).unwrap();
                    match partial {
                        GuiGuestMsg::WindowFrame {
                            buf_width,
                            buf_height,
                            damage_x,
                            damage_y,
                            damage_w,
                            damage_h,
                            pixels,
                            ..
                        } => {
                            assert_eq!((buf_width, buf_height), (10, 8));
                            assert_eq!((damage_x, damage_y, damage_w, damage_h), (4, 3, 3, 2));
                            assert_eq!(pixels.len(), 3 * 2 * 4);
                        }
                        other => panic!("expected partial WindowFrame, got {other:?}"),
                    }
                }
                other => panic!("expected WindowCreate(10,8), got {other:?}"),
            }
            let _ = read_gui_guest_msg(&mut s);
        });

        let bridge =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock)).unwrap();
        let client = UnixStream::connect(&wl_sock).unwrap();
        let cfd = client.as_raw_fd();

        let mut reg = WlMsgWriter::new(1, 1);
        reg.u32(2);
        send_with_opt_fd(cfd, &reg.finish(), None).unwrap();
        let mut sy = WlMsgWriter::new(1, 0);
        sy.u32(3);
        send_with_opt_fd(cfd, &sy.finish(), None).unwrap();
        loop {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 3 && op == 0 {
                break;
            }
        }
        let _ = wl_recv_one(cfd); // delete_id(3)
        for (g, iface, ver, id) in [
            (GLOBAL_COMPOSITOR, "wl_compositor", 4, 10),
            (GLOBAL_SHM, "wl_shm", 1, 11),
            (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2, 12),
            (GLOBAL_SEAT, "wl_seat", 5, 13),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(g).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }
        for _ in 0..4 {
            let _ = wl_recv_one(cfd);
        }
        let mut gp = WlMsgWriter::new(13, 0);
        gp.u32(14);
        send_with_opt_fd(cfd, &gp.finish(), None).unwrap();

        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut gx = WlMsgWriter::new(12, 2);
        gx.u32(21).u32(20);
        send_with_opt_fd(cfd, &gx.finish(), None).unwrap();
        let mut gt = WlMsgWriter::new(21, 1);
        gt.u32(22);
        send_with_opt_fd(cfd, &gt.finish(), None).unwrap();
        let mut wg = WlMsgWriter::new(21, 3);
        wg.i32(2).i32(1).i32(10).i32(8);
        send_with_opt_fd(cfd, &wg.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        let _ = wl_recv_one(cfd);
        let _ = wl_recv_one(cfd);

        let mut cs_p = WlMsgWriter::new(10, 0);
        cs_p.u32(23);
        send_with_opt_fd(cfd, &cs_p.finish(), None).unwrap();
        let mut gx_p = WlMsgWriter::new(12, 2);
        gx_p.u32(24).u32(23);
        send_with_opt_fd(cfd, &gx_p.finish(), None).unwrap();
        let mut pos = WlMsgWriter::new(12, 1);
        pos.u32(25);
        send_with_opt_fd(cfd, &pos.finish(), None).unwrap();
        let mut pop = WlMsgWriter::new(24, 2);
        pop.u32(26).u32(21).u32(25);
        send_with_opt_fd(cfd, &pop.finish(), None).unwrap();
        let _ = wl_recv_one(cfd);
        let _ = wl_recv_one(cfd);

        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-geom-test".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        let pop_bytes = 4 * 4 * 4;
        let root_w = 14usize;
        let root_h = 11usize;
        let mut pool_bytes = vec![0u8; pop_bytes + root_w * root_h * 4];
        for y in 1..9 {
            for x in 2..12 {
                let off = pop_bytes + (y * root_w + x) * 4;
                pool_bytes[off..off + 4].copy_from_slice(&[0x44, 0x55, 0x66, 0xFF]);
            }
        }
        let _ = unsafe {
            libc::write(
                memfd.as_raw_fd(),
                pool_bytes.as_ptr().cast(),
                pool_bytes.len(),
            )
        };
        let mut cp = WlMsgWriter::new(11, 0);
        cp.u32(30).i32(pool_bytes.len() as i32);
        send_with_opt_fd(cfd, &cp.finish(), Some(memfd.as_raw_fd())).unwrap();
        let mut bp = WlMsgWriter::new(30, 0);
        bp.u32(31)
            .i32(0)
            .i32(4)
            .i32(4)
            .i32(16)
            .u32(WL_SHM_FORMAT_ARGB8888);
        send_with_opt_fd(cfd, &bp.finish(), None).unwrap();
        let mut br = WlMsgWriter::new(30, 0);
        br.u32(32)
            .i32(pop_bytes as i32)
            .i32(root_w as i32)
            .i32(root_h as i32)
            .i32((root_w * 4) as i32)
            .u32(WL_SHM_FORMAT_ARGB8888);
        send_with_opt_fd(cfd, &br.finish(), None).unwrap();

        let mut ap = WlMsgWriter::new(23, 1);
        ap.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &ap.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(23, 6).finish(), None).unwrap();
        assert_eq!(wl_recv_one(cfd).0, 31);

        send_with_opt_fd(cfd, &WlMsgWriter::new(26, 0).finish(), None).unwrap();
        let _ = wl_recv_one(cfd);
        let mut ar = WlMsgWriter::new(20, 1);
        ar.u32(32).i32(0).i32(0);
        send_with_opt_fd(cfd, &ar.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        let mut saw_shifted_motion = false;
        for _ in 0..8 {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 14 && op == 2 {
                let mut r = WlArgReader::new(&payload);
                let _ts = r.u32().unwrap();
                let fx = r.i32().unwrap();
                let fy = r.i32().unwrap();
                assert_eq!((fx, fy), (7 * 256, 8 * 256));
                saw_shifted_motion = true;
                break;
            }
        }
        assert!(saw_shifted_motion);

        // Second commit with small damage_buffer(6, 4, 3, 2) -> must ship ONLY a 3x2 patch at (4, 3)!
        let mut ar2 = WlMsgWriter::new(20, 1);
        ar2.u32(32).i32(0).i32(0);
        send_with_opt_fd(cfd, &ar2.finish(), None).unwrap();
        let mut dmg2 = WlMsgWriter::new(20, 9);
        dmg2.i32(6).i32(4).i32(3).i32(2);
        send_with_opt_fd(cfd, &dmg2.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        let mut saw_release2 = false;
        for _ in 0..8 {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 32 && op == 0 {
                saw_release2 = true;
                break;
            }
        }
        assert!(saw_release2);

        drop(client);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_wayland_popup_shrink_and_destroy_partial_damage() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rsl-wl-popshrink-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host-gui.sock");
        let wl_sock = tmp_dir.join("wayland-0");

        let (f2_seen_tx, f2_seen_rx) = std::sync::mpsc::channel::<()>();
        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let bridge =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock.clone()))
                .expect("start WaylandBridge");

        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut conn).unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1920,
                    screen_height: 1080,
                },
            )
            .unwrap();

            // 1. WindowCreate 20x16 + initial full root frame (blue: B=0xFF, G=0, R=0, A=0xFF).
            let _ = read_gui_guest_msg(&mut conn).unwrap();
            let f1 = read_gui_guest_msg(&mut conn).unwrap();
            match f1 {
                GuiGuestMsg::WindowFrame {
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    ..
                } => assert_eq!((damage_x, damage_y, damage_w, damage_h), (0, 0, 20, 16)),
                other => panic!("expected initial root WindowFrame, got {other:?}"),
            }

            // 2. Popup opens at (4, 3) with size 6x6 (green) -> ONLY (4, 3, 6, 6) shipped!
            let f2 = read_gui_guest_msg(&mut conn).unwrap();
            match f2 {
                GuiGuestMsg::WindowFrame {
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    pixels,
                    ..
                } => {
                    assert_eq!((damage_x, damage_y, damage_w, damage_h), (4, 3, 6, 6));
                    assert_eq!(&pixels[0..4], &[0x00, 0xFF, 0x00, 0xFF]);
                }
                other => panic!("expected popup open partial WindowFrame, got {other:?}"),
            }
            let _ = f2_seen_tx.send(());

            // 3. Popup shrinks to 6x2 (red) -> dirty rect MUST cover old 6x6 at (4, 3) so rows 2..6
            //    revert to blue root pixels while rows 0..2 are red!
            let f3 = read_gui_guest_msg(&mut conn).unwrap();
            match f3 {
                GuiGuestMsg::WindowFrame {
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    pixels,
                    ..
                } => {
                    assert_eq!((damage_x, damage_y, damage_w, damage_h), (4, 3, 6, 6));
                    // Row 0 of patch (popup red)
                    assert_eq!(&pixels[0..4], &[0x00, 0x00, 0xFF, 0xFF]);
                    // Row 3 of patch (exposed root blue)
                    let row3 = 3 * 6 * 4;
                    assert_eq!(&pixels[row3..row3 + 4], &[0xFF, 0x00, 0x00, 0xFF]);
                }
                other => panic!("expected popup shrink partial WindowFrame, got {other:?}"),
            }

            // 4. Popup destroyed -> dirty rect MUST cover ONLY (4, 3, 6, 2) restored to blue!
            let f4 = read_gui_guest_msg(&mut conn).unwrap();
            match f4 {
                GuiGuestMsg::WindowFrame {
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    pixels,
                    ..
                } => {
                    assert_eq!((damage_x, damage_y, damage_w, damage_h), (4, 3, 6, 2));
                    assert_eq!(pixels, [0xFF, 0x00, 0x00, 0xFF].repeat(12));
                }
                other => panic!("expected popup destroy partial WindowFrame, got {other:?}"),
            }

            let _ = read_gui_guest_msg(&mut conn);
        });

        let client = UnixStream::connect(&wl_sock).unwrap();
        let cfd = client.as_raw_fd();

        // Bind compositor(10), shm(11), xdg_wm_base(12)
        for (name, iface, ver, id) in [
            (1u32, "wl_compositor", 4u32, 10u32),
            (2, "wl_shm", 1, 11),
            (3, "xdg_wm_base", 2, 12),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(name).string(iface).u32(ver).u32(id);
            if name == 1 {
                let mut gr = WlMsgWriter::new(1, 1);
                gr.u32(2);
                send_with_opt_fd(cfd, &gr.finish(), None).unwrap();
            }
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }
        let mut sync = WlMsgWriter::new(1, 0);
        sync.u32(3);
        send_with_opt_fd(cfd, &sync.finish(), None).unwrap();
        loop {
            let (oid, _, _, _) = wl_recv_one(cfd);
            if oid == 3 {
                break;
            }
        }

        // Root toplevel surface 20 (20x16)
        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut gxs = WlMsgWriter::new(12, 2);
        gxs.u32(21).u32(20);
        send_with_opt_fd(cfd, &gxs.finish(), None).unwrap();
        let mut gtl = WlMsgWriter::new(21, 1);
        gtl.u32(22);
        send_with_opt_fd(cfd, &gtl.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        let init_serial = loop {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 21 && op == 0 {
                break WlArgReader::new(&payload).u32().unwrap();
            }
        };
        let mut ack = WlMsgWriter::new(21, 4);
        ack.u32(init_serial);
        send_with_opt_fd(cfd, &ack.finish(), None).unwrap();

        // Pool with root (20x16 blue), pop_big (6x6 green), pop_small (6x2 red)
        let root_bytes = 20 * 16 * 4;
        let big_bytes = 6 * 6 * 4;
        let small_bytes = 6 * 2 * 4;
        let mut pool_data: Vec<u8> = Vec::with_capacity(root_bytes + big_bytes + small_bytes);
        pool_data.extend_from_slice(&[0xFF, 0x00, 0x00, 0xFF].repeat(20 * 16));
        pool_data.extend_from_slice(&[0x00, 0xFF, 0x00, 0xFF].repeat(6 * 6));
        pool_data.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF].repeat(6 * 2));
        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-popshrink-buf".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        unsafe {
            libc::write(
                memfd.as_raw_fd(),
                pool_data.as_ptr().cast(),
                pool_data.len(),
            )
        };

        let mut cp = WlMsgWriter::new(11, 0);
        cp.u32(30).i32(pool_data.len() as i32);
        send_with_opt_fd(cfd, &cp.finish(), Some(memfd.as_raw_fd())).unwrap();
        for (bid, off, w, h) in [
            (31u32, 0usize, 20i32, 16i32),
            (32, root_bytes, 6, 6),
            (33, root_bytes + big_bytes, 6, 2),
        ] {
            let mut b = WlMsgWriter::new(30, 0);
            b.u32(bid)
                .i32(off as i32)
                .i32(w)
                .i32(h)
                .i32(w * 4)
                .u32(WL_SHM_FORMAT_ARGB8888);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }

        // Commit root surface
        let mut ar = WlMsgWriter::new(20, 1);
        ar.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &ar.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        assert_eq!(wl_recv_one(cfd).0, 31);

        // Create popup at (4, 3)
        let mut pcs = WlMsgWriter::new(10, 0);
        pcs.u32(23);
        send_with_opt_fd(cfd, &pcs.finish(), None).unwrap();
        let mut pxs = WlMsgWriter::new(12, 2);
        pxs.u32(24).u32(23);
        send_with_opt_fd(cfd, &pxs.finish(), None).unwrap();
        let mut gpos = WlMsgWriter::new(12, 1);
        gpos.u32(25);
        send_with_opt_fd(cfd, &gpos.finish(), None).unwrap();
        let mut ps = WlMsgWriter::new(25, 1);
        ps.i32(6).i32(6);
        send_with_opt_fd(cfd, &ps.finish(), None).unwrap();
        let mut pa = WlMsgWriter::new(25, 2);
        pa.i32(4).i32(3).i32(0).i32(0);
        send_with_opt_fd(cfd, &pa.finish(), None).unwrap();
        let mut gp = WlMsgWriter::new(24, 2);
        gp.u32(26).u32(21).u32(25);
        send_with_opt_fd(cfd, &gp.finish(), None).unwrap();
        let _ = wl_recv_one(cfd); // popup configure
        let _ = wl_recv_one(cfd); // xdg_surface configure

        // Commit 6x6 popup and wait for host to receive f2 before shrinking (same rect would coalesce).
        let mut ap1 = WlMsgWriter::new(23, 1);
        ap1.u32(32).i32(0).i32(0);
        send_with_opt_fd(cfd, &ap1.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(23, 6).finish(), None).unwrap();
        assert_eq!(wl_recv_one(cfd).0, 32);
        f2_seen_rx.recv().unwrap();

        // Shrink popup to 6x2 with damage only on the new 6x2 area
        let mut ap2 = WlMsgWriter::new(23, 1);
        ap2.u32(33).i32(0).i32(0);
        send_with_opt_fd(cfd, &ap2.finish(), None).unwrap();
        let mut pdmg = WlMsgWriter::new(23, 9);
        pdmg.i32(0).i32(0).i32(6).i32(2);
        send_with_opt_fd(cfd, &pdmg.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(23, 6).finish(), None).unwrap();
        assert_eq!(wl_recv_one(cfd).0, 33);

        // Destroy popup
        send_with_opt_fd(cfd, &WlMsgWriter::new(26, 0).finish(), None).unwrap();
        let _ = wl_recv_one(cfd); // delete_id(26)

        drop(client);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_shared_host_bridge_coalesces_identical_rect_frames() {
        let stop = Arc::new(AtomicBool::new(false));
        let bridge = SharedHostBridge::new(
            GuiHostEndpoint::Unix(PathBuf::from("/nonexistent")),
            Arc::clone(&stop),
        );
        // Simulate an active writer whose socket is momentarily busy so messages queue up.
        {
            let mut q = bridge.tx.lock().unwrap();
            q.writer_active = true;
        }
        bridge
            .send(GuiGuestMsg::WindowFrame {
                window_id: 1,
                buf_width: 100,
                buf_height: 100,
                damage_x: 10,
                damage_y: 20,
                damage_w: 2,
                damage_h: 2,
                stride: 8,
                pixels: vec![0x11; 16],
            })
            .unwrap();
        // Same rect: must coalesce in-place with latest pixel bytes.
        bridge
            .send(GuiGuestMsg::WindowFrame {
                window_id: 1,
                buf_width: 100,
                buf_height: 100,
                damage_x: 10,
                damage_y: 20,
                damage_w: 2,
                damage_h: 2,
                stride: 8,
                pixels: vec![0x22; 16],
            })
            .unwrap();
        // Different rect: must NOT coalesce.
        bridge
            .send(GuiGuestMsg::WindowFrame {
                window_id: 1,
                buf_width: 100,
                buf_height: 100,
                damage_x: 30,
                damage_y: 40,
                damage_w: 2,
                damage_h: 2,
                stride: 8,
                pixels: vec![0x33; 16],
            })
            .unwrap();

        let q = bridge.tx.lock().unwrap();
        assert_eq!(q.msgs.len(), 2);
        assert_eq!(q.queued_frame_bytes, 32);
        match &q.msgs[0] {
            GuiGuestMsg::WindowFrame { pixels, .. } => assert_eq!(pixels, &vec![0x22; 16]),
            other => panic!("expected coalesced frame, got {other:?}"),
        }
        match &q.msgs[1] {
            GuiGuestMsg::WindowFrame {
                damage_x, pixels, ..
            } => {
                assert_eq!(*damage_x, 30);
                assert_eq!(pixels, &vec![0x33; 16]);
            }
            other => panic!("expected second frame, got {other:?}"),
        }
    }

    #[test]
    fn test_wayland_bridge_propagates_live_host_keymap() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rsl-wl-keymap-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host-gui.sock");
        let wl_sock = tmp_dir.join("wayland-0");

        let custom_km = "xkb_keymap { xkb_keycodes \"renku-fr\" { <K016> = 24; }; };";
        let custom_km_host = custom_km.to_owned();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let bridge =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock.clone()))
                .expect("start WaylandBridge");

        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut conn).unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1920,
                    screen_height: 1080,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::Keymap {
                    xkb_keymap: custom_km_host,
                },
            )
            .unwrap();
            let _ = done_rx.recv();
        });

        let client = UnixStream::connect(&wl_sock).unwrap();
        let cfd = client.as_raw_fd();

        // Get registry and bind wl_seat (global 4 -> id 13), then get_keyboard(15).
        let mut gr = WlMsgWriter::new(1, 1);
        gr.u32(2);
        send_with_opt_fd(cfd, &gr.finish(), None).unwrap();
        let mut bs = WlMsgWriter::new(2, 0);
        bs.u32(GLOBAL_SEAT).string("wl_seat").u32(5).u32(13);
        send_with_opt_fd(cfd, &bs.finish(), None).unwrap();
        let mut gk = WlMsgWriter::new(13, 1);
        gk.u32(15);
        send_with_opt_fd(cfd, &gk.finish(), None).unwrap();

        let mut saw_custom_keymap = false;
        for _ in 0..32 {
            let (oid, op, payload, fds) = wl_recv_one(cfd);
            if oid == 15 && op == 0 {
                let mut r = WlArgReader::new(&payload);
                let fmt = r.u32().unwrap();
                let sz = r.u32().unwrap() as usize;
                assert_eq!(fmt, WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1);
                let fd = fds.into_iter().next().expect("keymap fd");
                let mut buf = vec![0u8; sz];
                unsafe {
                    libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET);
                    let n = libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), sz);
                    assert_eq!(n as usize, sz);
                }
                if buf.strip_suffix(&[0]) == Some(custom_km.as_bytes()) {
                    saw_custom_keymap = true;
                    break;
                }
            }
        }
        assert!(
            saw_custom_keymap,
            "expected live host XKB keymap on wl_keyboard"
        );

        let _ = done_tx.send(());
        drop(client);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_wayland_xdg_positioner_constraint_adjustment_and_popup_interaction() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rsl-wl-rclick-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host-gui.sock");
        let wl_sock = tmp_dir.join("wayland-0");

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let bridge =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock.clone()))
                .expect("start WaylandBridge");

        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut conn).unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1920,
                    screen_height: 1080,
                },
            )
            .unwrap();

            // WindowCreate(20x16) + initial root frame
            let wid = match read_gui_guest_msg(&mut conn).unwrap() {
                GuiGuestMsg::WindowCreate { window_id, .. } => window_id,
                other => panic!("expected WindowCreate, got {other:?}"),
            };
            let _ = read_gui_guest_msg(&mut conn).unwrap(); // root frame
            let _ = read_gui_guest_msg(&mut conn).unwrap(); // popup frame

            // Hover inside the clamped popup at (12, 8) -> should enter popup surface 23
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::PointerMotion {
                    window_id: wid,
                    x: 12.0,
                    y: 8.0,
                },
            )
            .unwrap();
            // Click outside the popup at (1, 1) -> should emit xdg_popup.popup_done
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::PointerMotion {
                    window_id: wid,
                    x: 1.0,
                    y: 1.0,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::PointerButton {
                    window_id: wid,
                    button: BTN_LEFT,
                    pressed: true,
                },
            )
            .unwrap();

            let _ = read_gui_guest_msg(&mut conn);
        });

        let client = UnixStream::connect(&wl_sock).unwrap();
        let cfd = client.as_raw_fd();

        let mut gr = WlMsgWriter::new(1, 1);
        gr.u32(2);
        send_with_opt_fd(cfd, &gr.finish(), None).unwrap();
        for (g, iface, ver, id) in [
            (GLOBAL_COMPOSITOR, "wl_compositor", 4u32, 10u32),
            (GLOBAL_SHM, "wl_shm", 1, 11),
            (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2, 12),
            (GLOBAL_SEAT, "wl_seat", 5, 13),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(g).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }
        let mut gp_ptr = WlMsgWriter::new(13, 0);
        gp_ptr.u32(14);
        send_with_opt_fd(cfd, &gp_ptr.finish(), None).unwrap();
        let mut sync = WlMsgWriter::new(1, 0);
        sync.u32(3);
        send_with_opt_fd(cfd, &sync.finish(), None).unwrap();
        loop {
            if wl_recv_one(cfd).0 == 3 {
                break;
            }
        }

        // Root 20x16 toplevel surface 20
        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut gxs = WlMsgWriter::new(12, 2);
        gxs.u32(21).u32(20);
        send_with_opt_fd(cfd, &gxs.finish(), None).unwrap();
        let mut gtl = WlMsgWriter::new(21, 1);
        gtl.u32(22);
        send_with_opt_fd(cfd, &gtl.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        loop {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 21 && op == 0 {
                break;
            }
        }

        // Pool with root (20x16) and popup (14x12 with window_geometry(2,1,10,10))
        let root_bytes = 20 * 16 * 4;
        let pop_bytes = 14 * 12 * 4;
        let pool_data = vec![0xFFu8; root_bytes + pop_bytes];
        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-rclick-buf".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        unsafe {
            libc::write(
                memfd.as_raw_fd(),
                pool_data.as_ptr().cast(),
                pool_data.len(),
            )
        };
        let mut cp = WlMsgWriter::new(11, 0);
        cp.u32(30).i32(pool_data.len() as i32);
        send_with_opt_fd(cfd, &cp.finish(), Some(memfd.as_raw_fd())).unwrap();
        for (bid, off, w, h) in [(31u32, 0usize, 20i32, 16i32), (32, root_bytes, 14, 12)] {
            let mut b = WlMsgWriter::new(30, 0);
            b.u32(bid)
                .i32(off as i32)
                .i32(w)
                .i32(h)
                .i32(w * 4)
                .u32(WL_SHM_FORMAT_ARGB8888);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }
        let mut ar = WlMsgWriter::new(20, 1);
        ar.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &ar.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        assert_eq!(wl_recv_one(cfd).0, 31);

        // Right-click popup using exact Chrome xdg_positioner opcodes (including opcode 5 = 1 u32!)
        let mut pcs = WlMsgWriter::new(10, 0);
        pcs.u32(23);
        send_with_opt_fd(cfd, &pcs.finish(), None).unwrap();
        let mut pxs = WlMsgWriter::new(12, 2);
        pxs.u32(24).u32(23);
        send_with_opt_fd(cfd, &pxs.finish(), None).unwrap();
        let mut gpos = WlMsgWriter::new(12, 1);
        gpos.u32(25);
        send_with_opt_fd(cfd, &gpos.finish(), None).unwrap();
        let mut pa = WlMsgWriter::new(25, 2);
        pa.i32(14).i32(10).i32(1).i32(1);
        send_with_opt_fd(cfd, &pa.finish(), None).unwrap();
        let mut ps = WlMsgWriter::new(25, 1);
        ps.i32(10).i32(10);
        send_with_opt_fd(cfd, &ps.finish(), None).unwrap();
        let mut pan = WlMsgWriter::new(25, 3); // set_anchor
        pan.u32(6);
        send_with_opt_fd(cfd, &pan.finish(), None).unwrap();
        let mut pgr = WlMsgWriter::new(25, 4); // set_gravity
        pgr.u32(8);
        send_with_opt_fd(cfd, &pgr.finish(), None).unwrap();
        let mut pcadj = WlMsgWriter::new(25, 5); // set_constraint_adjustment (4 bytes!)
        pcadj.u32(41);
        send_with_opt_fd(cfd, &pcadj.finish(), None).unwrap();
        let mut poff = WlMsgWriter::new(25, 6); // set_offset (8 bytes!)
        poff.i32(0).i32(0);
        send_with_opt_fd(cfd, &poff.finish(), None).unwrap();

        let mut gp = WlMsgWriter::new(24, 2);
        gp.u32(26).u32(21).u32(25);
        send_with_opt_fd(cfd, &gp.finish(), None).unwrap();
        let mut grab = WlMsgWriter::new(26, 1);
        grab.u32(13).u32(1);
        send_with_opt_fd(cfd, &grab.finish(), None).unwrap();
        let mut pgeom = WlMsgWriter::new(24, 3);
        pgeom.i32(2).i32(1).i32(10).i32(10);
        send_with_opt_fd(cfd, &pgeom.finish(), None).unwrap();

        // Verify popup configure clamped (14, 11) of size (10, 10) inside (20, 16) -> (10, 6)!
        let (oid, op, payload, _) = wl_recv_one(cfd);
        assert_eq!((oid, op), (26, 0));
        let mut r = WlArgReader::new(&payload);
        assert_eq!(
            (
                r.i32().unwrap(),
                r.i32().unwrap(),
                r.i32().unwrap(),
                r.i32().unwrap()
            ),
            (10, 6, 10, 10)
        );
        let _ = wl_recv_one(cfd); // xdg_surface.configure

        // Commit popup frame
        let mut ap = WlMsgWriter::new(23, 1);
        ap.u32(32).i32(0).i32(0);
        send_with_opt_fd(cfd, &ap.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(23, 6).finish(), None).unwrap();
        assert_eq!(wl_recv_one(cfd).0, 32);

        // Verify pointer enters popup surface 23 with local coords (12 - (10-2), 8 - (6-1)) = (4, 3)
        // AND subsequent click outside sends xdg_popup#26.popup_done (op 1).
        let mut saw_popup_enter = false;
        let mut saw_popup_done = false;
        for _ in 0..24 {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 14 && op == 0 {
                let mut r = WlArgReader::new(&payload);
                let _serial = r.u32().unwrap();
                let surf = r.u32().unwrap();
                let fx = r.i32().unwrap();
                let fy = r.i32().unwrap();
                if surf == 23 {
                    assert_eq!((fx, fy), (4 * 256, 3 * 256));
                    saw_popup_enter = true;
                }
            }
            if oid == 26 && op == 1 {
                saw_popup_done = true;
                break;
            }
        }
        assert!(
            saw_popup_enter,
            "expected wl_pointer.enter on popup surface 23"
        );
        assert!(
            saw_popup_done,
            "expected xdg_popup.popup_done on outside click"
        );

        drop(client);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_wayland_ivshmem_zero_copy_and_frame_ack_pacing() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rsl-wl-ivshmem-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host-gui.sock");
        let wl_sock = tmp_dir.join("wayland-0");
        let shm_file_path = tmp_dir.join("ivshmem.bin");
        let shm_size = 64 * 1024usize;
        fs::write(&shm_file_path, vec![0u8; shm_size]).unwrap();
        let ring = IvshmemRing::from_path(&shm_file_path, 16 * 1024).unwrap();

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let bridge = WaylandBridge::start_with_ivshmem(
            wl_sock.clone(),
            GuiHostEndpoint::Unix(host_sock.clone()),
            Some(ring),
        )
        .expect("start WaylandBridge with IVSHMEM");

        let shm_host_path = shm_file_path.clone();
        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut conn).unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1920,
                    screen_height: 1080,
                },
            )
            .unwrap();
            // Advertise FrameAck pacing + cloned IVSHMEM size (64 KiB)
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::FrameAck {
                    window_id: 0,
                    seq: shm_size as u32,
                },
            )
            .unwrap();

            let wid = match read_gui_guest_msg(&mut conn).unwrap() {
                GuiGuestMsg::WindowCreate { window_id, .. } => window_id,
                other => panic!("expected WindowCreate, got {other:?}"),
            };

            // Must receive zero-copy 45-byte WindowFrameShm (NOT WindowFrame!)
            let (shm_off, seq) = match read_gui_guest_msg(&mut conn).unwrap() {
                GuiGuestMsg::WindowFrameShm {
                    window_id,
                    buf_width,
                    buf_height,
                    damage_x,
                    damage_y,
                    damage_w,
                    damage_h,
                    stride,
                    shm_offset,
                    seq,
                } => {
                    assert_eq!(window_id, wid);
                    assert_eq!((buf_width, buf_height), (4, 4));
                    assert_eq!((damage_x, damage_y, damage_w, damage_h), (0, 0, 4, 4));
                    assert_eq!(stride, 16);
                    (shm_offset as usize, seq)
                }
                other => panic!("expected WindowFrameShm, got {other:?}"),
            };

            // Verify pixels landed directly in the shared IVSHMEM file!
            let shm_bytes = fs::read(&shm_host_path).unwrap();
            assert_eq!(
                &shm_bytes[shm_off..shm_off + 64],
                &[0x12u8, 0x34, 0x56, 0xFF].repeat(16)[..]
            );

            // Send FrameAck to release wl_callback.done!
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::FrameAck {
                    window_id: wid,
                    seq,
                },
            )
            .unwrap();

            let _ = read_gui_guest_msg(&mut conn);
        });

        let client = UnixStream::connect(&wl_sock).unwrap();
        let cfd = client.as_raw_fd();

        // Bind compositor(10), shm(11), xdg_wm_base(12), seat(13) -> get_keyboard(15) connects host eagerly.
        let mut gr = WlMsgWriter::new(1, 1);
        gr.u32(2);
        send_with_opt_fd(cfd, &gr.finish(), None).unwrap();
        for (g, iface, ver, id) in [
            (GLOBAL_COMPOSITOR, "wl_compositor", 4u32, 10u32),
            (GLOBAL_SHM, "wl_shm", 1, 11),
            (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2, 12),
            (GLOBAL_SEAT, "wl_seat", 5, 13),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(g).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }
        let mut gk = WlMsgWriter::new(13, 1);
        gk.u32(15);
        send_with_opt_fd(cfd, &gk.finish(), None).unwrap();
        let mut sync = WlMsgWriter::new(1, 0);
        sync.u32(3);
        send_with_opt_fd(cfd, &sync.finish(), None).unwrap();
        loop {
            if wl_recv_one(cfd).0 == 3 {
                break;
            }
        }
        // Brief pause so host_reader_loop processes FrameAck(0, 64 KiB) capability before commit.
        thread::sleep(Duration::from_millis(20));

        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut gxs = WlMsgWriter::new(12, 2);
        gxs.u32(21).u32(20);
        send_with_opt_fd(cfd, &gxs.finish(), None).unwrap();
        let mut gtl = WlMsgWriter::new(21, 1);
        gtl.u32(22);
        send_with_opt_fd(cfd, &gtl.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        loop {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 21 && op == 0 {
                break;
            }
        }

        let img = [0x12u8, 0x34, 0x56, 0x00].repeat(16);
        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-ivshmem-buf".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        unsafe { libc::write(memfd.as_raw_fd(), img.as_ptr().cast(), img.len()) };
        let mut cp = WlMsgWriter::new(11, 0);
        cp.u32(30).i32(img.len() as i32);
        send_with_opt_fd(cfd, &cp.finish(), Some(memfd.as_raw_fd())).unwrap();
        let mut cb = WlMsgWriter::new(30, 0);
        cb.u32(31)
            .i32(0)
            .i32(4)
            .i32(4)
            .i32(16)
            .u32(WL_SHM_FORMAT_XRGB8888);
        send_with_opt_fd(cfd, &cb.finish(), None).unwrap();

        let mut att = WlMsgWriter::new(20, 1);
        att.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &att.finish(), None).unwrap();
        let mut frm = WlMsgWriter::new(20, 3);
        frm.u32(32);
        send_with_opt_fd(cfd, &frm.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        // Must receive both wl_buffer#31.release and paced wl_callback#32.done!
        let mut saw_rel = false;
        let mut saw_done = false;
        while !(saw_rel && saw_done) {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 31 && op == 0 {
                saw_rel = true;
            }
            if oid == 32 && op == 0 {
                saw_done = true;
            }
        }

        drop(client);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ivshmem_multistrip_ack_and_ring_saturation_fallback() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rsl-wl-ivshmem-sat-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host-gui.sock");
        let shm_file_path = tmp_dir.join("ivshmem.bin");
        // 2 slots x 4096 B = 8192 B
        fs::write(&shm_file_path, vec![0u8; 8192]).unwrap();
        let ring = IvshmemRing::from_path(&shm_file_path, 4096).unwrap();

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let bridge = SharedHostBridge::new_with_ivshmem(
            GuiHostEndpoint::Unix(host_sock.clone()),
            Arc::clone(&stop),
            Some(ring),
        );

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut conn).unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1280,
                    screen_height: 720,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::FrameAck {
                    window_id: 0,
                    seq: 8192,
                },
            )
            .unwrap();
            ready_tx.send(()).unwrap();

            // Expect 2 WindowFrameShm strips filling both ring slots
            let m1 = read_gui_guest_msg(&mut conn).unwrap();
            let m2 = read_gui_guest_msg(&mut conn).unwrap();
            let seq1 = match m1 {
                GuiGuestMsg::WindowFrameShm { seq, .. } => seq,
                other => panic!("expected WindowFrameShm #1, got {other:?}"),
            };
            let seq2 = match m2 {
                GuiGuestMsg::WindowFrameShm { seq, .. } => seq,
                other => panic!("expected WindowFrameShm #2, got {other:?}"),
            };

            // Ack both strips to release both IVSHMEM slots
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::FrameAck {
                    window_id: 1,
                    seq: seq1,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::FrameAck {
                    window_id: 1,
                    seq: seq2,
                },
            )
            .unwrap();

            // Expect 3rd frame to resume using IVSHMEM after slots freed
            let m3 = read_gui_guest_msg(&mut conn).unwrap();
            assert!(matches!(m3, GuiGuestMsg::WindowFrameShm { .. }));
            let _ = done_rx.recv();
        });

        bridge.ensure_connected().unwrap();
        ready_rx.recv().unwrap();
        // Wait briefly for host_reader_loop to apply FrameAck(0, 8192).
        for _ in 0..50 {
            if bridge.host_shm_size.load(Ordering::Acquire) == 8192 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        // Frame 1: 64x32 = 8192 B -> splits into 2 x 4096 B strips -> saturates 2-slot ring!
        let pixels = vec![0xAAu8; 64 * 32 * 4];
        assert_eq!(
            bridge.try_send_frame_shm(1, (64, 32), (0, 0, 64, 32), (0, 0), &pixels, 64 * 4),
            Some(2)
        );
        // Ring is now saturated (2/2 in-flight): must refuse overwrite and return None (vsock fallback)!
        assert_eq!(
            bridge.try_send_frame_shm(1, (64, 32), (0, 0, 32, 16), (0, 0), &pixels, 64 * 4),
            None
        );

        // Wait for host acks to release both in-flight slots
        for _ in 0..100 {
            if bridge.in_flight_shm.load(Ordering::Acquire) == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(bridge.in_flight_shm.load(Ordering::Acquire), 0);

        // Now IVSHMEM must succeed again!
        assert_eq!(
            bridge.try_send_frame_shm(1, (64, 32), (0, 0, 32, 16), (0, 0), &pixels, 64 * 4),
            Some(1)
        );

        done_tx.send(()).unwrap();
        stop.store(true, Ordering::SeqCst);
        bridge.notify_stop();
        host_thread.join().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_wayland_clipboard_bidirectional_and_cross_client() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rsl-wl-clip-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host-gui.sock");
        let wl_sock = tmp_dir.join("wayland-0");

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let bridge =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock.clone()))
                .expect("start WaylandBridge");

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut conn).unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1280,
                    screen_height: 720,
                },
            )
            .unwrap();
            // 1) Host pushes initial clipboard text ("Hello from RenkuOS 🚀")
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::ClipboardUpdate {
                    text: "Hello from RenkuOS 🚀".into(),
                },
            )
            .unwrap();

            // 2) Wait for guest Linux client to copy text back to host!
            let copied = read_gui_guest_msg(&mut conn).unwrap();
            assert_eq!(
                copied,
                GuiGuestMsg::ClipboardSet {
                    text: "Copied from Linux Chrome!".into(),
                }
            );

            // 3) Host overwrites clipboard -> must cancel guest's active wl_data_source
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::ClipboardUpdate {
                    text: "Back from RenkuOS".into(),
                },
            )
            .unwrap();

            let _ = done_rx.recv();
        });

        let bind_data_device = |cfd: RawFd| {
            let mut gr = WlMsgWriter::new(1, 1);
            gr.u32(2);
            send_with_opt_fd(cfd, &gr.finish(), None).unwrap();
            for (g, iface, ver, id) in [
                (GLOBAL_SEAT, "wl_seat", 5u32, 13u32),
                (GLOBAL_DATA_DEVICE_MGR, "wl_data_device_manager", 3, 14),
            ] {
                let mut b = WlMsgWriter::new(2, 0);
                b.u32(g).string(iface).u32(ver).u32(id);
                send_with_opt_fd(cfd, &b.finish(), None).unwrap();
            }
            let mut gdd = WlMsgWriter::new(14, 1); // get_data_device(15, seat=13)
            gdd.u32(15).u32(13);
            send_with_opt_fd(cfd, &gdd.finish(), None).unwrap();
            let mut sync = WlMsgWriter::new(1, 0);
            sync.u32(3);
            send_with_opt_fd(cfd, &sync.finish(), None).unwrap();
        };

        let recv_selection_offer = |cfd: RawFd| -> (u32, Vec<String>) {
            let mut offer_id = 0u32;
            let mut mimes = Vec::new();
            loop {
                let (oid, op, pl, _) = wl_recv_one(cfd);
                if oid == 15 && op == 0 {
                    offer_id = u32::from_le_bytes(pl[0..4].try_into().unwrap());
                    assert!(offer_id >= WL_SERVER_ID_START);
                } else if oid == offer_id && offer_id != 0 && op == 0 {
                    let mut r = WlArgReader::new(&pl);
                    mimes.push(r.string().unwrap());
                } else if oid == 15 && op == 5 {
                    let sel = u32::from_le_bytes(pl[0..4].try_into().unwrap());
                    assert_eq!(sel, offer_id);
                    return (offer_id, mimes);
                }
            }
        };

        let paste_from_offer = |cfd: RawFd, offer_id: u32| -> String {
            let mut fds = [-1i32; 2];
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            let mut rfile = unsafe { fs::File::from_raw_fd(fds[0]) };
            let wfd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let mut rec = WlMsgWriter::new(offer_id, 1); // wl_data_offer.receive
            rec.string("text/plain;charset=utf-8");
            send_with_opt_fd(cfd, &rec.finish(), Some(wfd.as_raw_fd())).unwrap();
            drop(wfd);
            let mut out = String::new();
            rfile.read_to_string(&mut out).unwrap();
            // Destroy server-allocated offer (must NOT trigger delete_id)
            send_with_opt_fd(cfd, &WlMsgWriter::new(offer_id, 2).finish(), None).unwrap();
            out
        };

        // Client A connects & pastes initial RenkuOS clipboard!
        let client_a = UnixStream::connect(&wl_sock).unwrap();
        let fd_a = client_a.as_raw_fd();
        bind_data_device(fd_a);
        let (offer_a, mimes_a) = recv_selection_offer(fd_a);
        assert!(mimes_a.iter().any(|m| m == "text/plain;charset=utf-8"));
        assert_eq!(paste_from_offer(fd_a, offer_a), "Hello from RenkuOS 🚀");

        // Connect Client B before Client A copies so Client B receives cross-client selection!
        let client_b = UnixStream::connect(&wl_sock).unwrap();
        let fd_b = client_b.as_raw_fd();
        bind_data_device(fd_b);
        let (offer_b0, _) = recv_selection_offer(fd_b);
        assert_eq!(paste_from_offer(fd_b, offer_b0), "Hello from RenkuOS 🚀");

        // Client A creates wl_data_source(20), offers UTF-8 text, and calls set_selection(20, 1)
        let mut cds = WlMsgWriter::new(14, 0);
        cds.u32(20);
        send_with_opt_fd(fd_a, &cds.finish(), None).unwrap();
        let mut off = WlMsgWriter::new(20, 0);
        off.string("text/plain;charset=utf-8");
        send_with_opt_fd(fd_a, &off.finish(), None).unwrap();
        let mut ss = WlMsgWriter::new(15, 1);
        ss.u32(20).u32(1);
        send_with_opt_fd(fd_a, &ss.finish(), None).unwrap();

        // Client A receives wl_data_source#20.send("text/plain;charset=utf-8", fd)
        loop {
            let (oid, op, pl, recv_fds) = wl_recv_one(fd_a);
            if oid == 20 && op == 1 {
                let mut r = WlArgReader::new(&pl);
                assert_eq!(r.string().unwrap(), "text/plain;charset=utf-8");
                let mut wfile = fs::File::from(recv_fds.into_iter().next().unwrap());
                wfile.write_all(b"Copied from Linux Chrome!").unwrap();
                drop(wfile);
                break;
            }
        }

        // Client B receives Client A's copied text!
        let (offer_b1, _) = recv_selection_offer(fd_b);
        assert_eq!(paste_from_offer(fd_b, offer_b1), "Copied from Linux Chrome!");

        // Client A must receive wl_data_source#20.cancelled AND new host selection ("Back from RenkuOS")!
        let mut saw_cancelled = false;
        let mut new_offer = 0u32;
        loop {
            let (oid, op, pl, _) = wl_recv_one(fd_a);
            if oid == 20 && op == 2 {
                saw_cancelled = true;
            } else if oid == 15 && op == 0 {
                new_offer = u32::from_le_bytes(pl[0..4].try_into().unwrap());
            } else if oid == 15 && op == 5 && saw_cancelled && new_offer != 0 {
                break;
            }
        }
        assert_eq!(paste_from_offer(fd_a, new_offer), "Back from RenkuOS");

        done_tx.send(()).unwrap();
        drop(client_a);
        drop(client_b);
        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_clipboard_utf8_clamp_and_stale_epoch_rejection() {
        // Invalid single bytes (0xFF) expand 1B -> 3B (U+FFFD) under lossy conversion;
        // clamp_utf8_clipboard must strictly enforce max_bytes on a char boundary.
        let bad_bytes = vec![0xFFu8; 20];
        let clamped = clamp_utf8_clipboard(&bad_bytes, 10);
        assert!(clamped.len() <= 10);
        assert_eq!(clamped.len(), 9); // 3 x 3-byte U+FFFD
        let full_limit = vec![0xFFu8; MAX_GUI_CLIPBOARD_LEN];
        let clamped_max = clamp_utf8_clipboard(&full_limit, MAX_GUI_CLIPBOARD_LEN);
        assert!(clamped_max.len() <= MAX_GUI_CLIPBOARD_LEN);
        assert!(
            rsl_proto::gui::encode_guest_msg(&GuiGuestMsg::ClipboardSet { text: clamped_max })
                .is_ok()
        );

        // Stale async clipboard epoch must not overwrite a newer host selection.
        let stop = Arc::new(AtomicBool::new(false));
        let bridge = SharedHostBridge::new(
            GuiHostEndpoint::Unix(PathBuf::from("/nonexistent-clip-epoch.sock")),
            stop,
        );
        let origin = Arc::new(ClientEventQueue::new().unwrap());
        let stale_epoch = bridge.next_clipboard_epoch();
        bridge.set_clipboard_from_host("Newer RenkuOS Copy".into());
        assert!(!bridge.set_clipboard_from_client(&origin, b"Stale Linux Copy", stale_epoch));
        assert_eq!(bridge.current_clipboard().1, "Newer RenkuOS Copy");
    }

    #[test]
    fn test_positioner_anchor_gravity_and_subsurface_bubble_hit_testing() {
        // 1. Verify xdg_positioner anchor=BOTTOM_RIGHT(8) + gravity=BOTTOM_LEFT(6) + offset.
        let pos = XdgPositionerState {
            width: 320,
            height: 140,
            anchor_x: 1000,
            anchor_y: 40,
            anchor_w: 32,
            anchor_h: 28,
            anchor: 8,  // bottom_right -> (1032, 68)
            gravity: 6, // bottom_left  -> (1032 - 320, 68) = (712, 68)
            constraint_adjustment: 0,
            offset_x: -4,
            offset_y: 2,
        };
        assert_eq!(compute_positioner_origin(&pos, 320, 140), (708, 70));

        // 2. End-to-end Chrome-style wl_subsurface bubble ("Restore pages?") hit testing
        //    + empty input_region pass-through + repeated WindowClose force-disconnect.
        let tmp_dir = std::env::temp_dir().join(format!("rsl-wl-bubble-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let host_sock = tmp_dir.join("host.sock");
        let wl_sock = tmp_dir.join("wayland-0");
        let host_listener = UnixListener::bind(&host_sock).unwrap();

        let host_thread = thread::spawn(move || {
            let (mut conn, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut conn).unwrap(); // Hello
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1280,
                    screen_height: 800,
                },
            )
            .unwrap();
            let wid = loop {
                if let GuiGuestMsg::WindowCreate { window_id, .. } =
                    read_gui_guest_msg(&mut conn).unwrap()
                {
                    break window_id;
                }
            };
            // Wait for the bubble subsurface frame to be presented.
            let _ = read_gui_guest_msg(&mut conn).unwrap();

            // Click inside the interactive bubble subsurface:
            // toplevel crop=(16, 10), bubble positioned at (216, 60) -> window coords (200, 50), size 100x50.
            // Window coords (225, 65) -> bubble-local (25, 15).
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::PointerMotion {
                    window_id: wid,
                    x: 225.0,
                    y: 65.0,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::PointerButton {
                    window_id: wid,
                    button: BTN_LEFT,
                    pressed: true,
                },
            )
            .unwrap();

            // Click on the pass-through overlay (empty input_region) at window coords (30, 30) ->
            // must pass through to root toplevel surface (46, 40)!
            write_gui_host_msg(
                &mut conn,
                &GuiHostMsg::PointerMotion {
                    window_id: wid,
                    x: 30.0,
                    y: 30.0,
                },
            )
            .unwrap();

            // Two consecutive WindowClose requests must force-destroy the window.
            write_gui_host_msg(&mut conn, &GuiHostMsg::WindowClose { window_id: wid }).unwrap();
            write_gui_host_msg(&mut conn, &GuiHostMsg::WindowClose { window_id: wid }).unwrap();

            let mut got_destroy = false;
            for _ in 0..8 {
                match read_gui_guest_msg(&mut conn) {
                    Ok(GuiGuestMsg::WindowDestroy { window_id }) if window_id == wid => {
                        got_destroy = true;
                        break;
                    }
                    Ok(_) => continue,
                    Err(e) => {
                    WaylandClient::log_client_disconnect(None, "host_reader_loop", &e);
                    break;
                }
                }
            }
            assert!(got_destroy, "repeated WindowClose must emit WindowDestroy");
        });

        let bridge = WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock)).unwrap();
        let client = UnixStream::connect(&wl_sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let cfd = client.as_raw_fd();

        // Bind compositor(3), shm(4), xdg_wm_base(5), seat(6), subcompositor(7), pointer(8)
        let mut reg = WlMsgWriter::new(1, 1);
        reg.u32(2);
        send_with_opt_fd(cfd, &reg.finish(), None).unwrap();
        for (glob, id, iface, ver) in [
            (GLOBAL_COMPOSITOR, 3u32, "wl_compositor", 4u32),
            (GLOBAL_SHM, 4, "wl_shm", 1),
            (GLOBAL_XDG_WM_BASE, 5, "xdg_wm_base", 2),
            (GLOBAL_SEAT, 6, "wl_seat", 5),
            (GLOBAL_SUBCOMPOSITOR, 7, "wl_subcompositor", 1),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(glob).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }
        let mut gp = WlMsgWriter::new(6, 0);
        gp.u32(8);
        send_with_opt_fd(cfd, &gp.finish(), None).unwrap();

        // Create SHM pool (400x200 root + 100x50 bubble + 60x60 overlay)
        let pool_path = tmp_dir.join("shm.bin");
        let root_bytes = 400 * 200 * 4;
        let bubble_bytes = 100 * 50 * 4;
        let overlay_bytes = 60 * 60 * 4;
        fs::write(&pool_path, vec![0xFFu8; root_bytes + bubble_bytes + overlay_bytes]).unwrap();
        let pool_file = fs::File::open(&pool_path).unwrap();
        let mut cp = WlMsgWriter::new(4, 0);
        cp.u32(9)
            .i32((root_bytes + bubble_bytes + overlay_bytes) as i32);
        send_with_opt_fd(cfd, &cp.finish(), Some(pool_file.as_raw_fd())).unwrap();

        // Buffers: 10 (root 400x200), 11 (bubble 100x50), 12 (overlay 60x60)
        for (bid, off, w, h) in [
            (10u32, 0i32, 400i32, 200i32),
            (11, root_bytes as i32, 100, 50),
            (12, (root_bytes + bubble_bytes) as i32, 60, 60),
        ] {
            let mut cb = WlMsgWriter::new(9, 0);
            cb.u32(bid).i32(off).i32(w).i32(h).i32(w * 4).u32(WL_SHM_FORMAT_XRGB8888);
            send_with_opt_fd(cfd, &cb.finish(), None).unwrap();
        }

        // Surfaces: 13 (root), 14 (interactive bubble), 15 (pass-through overlay)
        for sid in [13u32, 14, 15] {
            let mut cs = WlMsgWriter::new(3, 0);
            cs.u32(sid);
            send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        }
        // Empty wl_region(16) -> set_input_region on overlay surface 15
        let mut cr = WlMsgWriter::new(3, 1);
        cr.u32(16);
        send_with_opt_fd(cfd, &cr.finish(), None).unwrap();
        let mut sir = WlMsgWriter::new(15, 5);
        sir.u32(16);
        send_with_opt_fd(cfd, &sir.finish(), None).unwrap();

        // xdg_surface(17) + xdg_toplevel(18) on root surface 13 with window_geometry(16, 10, 368, 180)
        let mut gxs = WlMsgWriter::new(5, 2);
        gxs.u32(17).u32(13);
        send_with_opt_fd(cfd, &gxs.finish(), None).unwrap();
        let mut gtl = WlMsgWriter::new(17, 1);
        gtl.u32(18);
        send_with_opt_fd(cfd, &gtl.finish(), None).unwrap();
        let mut wg = WlMsgWriter::new(17, 3);
        wg.i32(16).i32(10).i32(368).i32(180);
        send_with_opt_fd(cfd, &wg.finish(), None).unwrap();

        // Subsurface 19 (bubble surf 14 -> parent 13 at 216, 60) & 20 (overlay surf 15 -> parent 13 at 16, 10)
        for (sub_id, surf_id, sx, sy) in [(19u32, 14u32, 216i32, 60i32), (20, 15, 16, 10)] {
            let mut gs = WlMsgWriter::new(7, 1);
            gs.u32(sub_id).u32(surf_id).u32(13);
            send_with_opt_fd(cfd, &gs.finish(), None).unwrap();
            let mut sp = WlMsgWriter::new(sub_id, 1);
            sp.i32(sx).i32(sy);
            send_with_opt_fd(cfd, &sp.finish(), None).unwrap();
        }

        // Attach & commit overlay(15), bubble(14), then root(13)
        for (sid, bid) in [(15u32, 12u32), (14, 11), (13, 10)] {
            let mut at = WlMsgWriter::new(sid, 1);
            at.u32(bid).i32(0).i32(0);
            send_with_opt_fd(cfd, &at.finish(), None).unwrap();
            send_with_opt_fd(cfd, &WlMsgWriter::new(sid, 6).finish(), None).unwrap();
        }

        // Collect Wayland events until socket closes on 2nd WindowClose
        let mut entered_bubble = false;
        let mut entered_root_passthrough = false;
        let mut got_bubble_click = false;
        let mut rx = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = recv_with_fds(cfd, &mut buf, &mut VecDeque::new()) {
            if n == 0 {
                break;
            }
            rx.extend_from_slice(&buf[..n]);
            while rx.len() >= 8 {
                let obj = u32::from_le_bytes(rx[0..4].try_into().unwrap());
                let word = u32::from_le_bytes(rx[4..8].try_into().unwrap());
                let op = (word & 0xffff) as u16;
                let sz = (word >> 16) as usize;
                if rx.len() < sz {
                    break;
                }
                let msg: Vec<u8> = rx.drain(..sz).collect();
                if obj == 8 && op == 0 && msg.len() >= 24 {
                    // wl_pointer.enter(serial, surface, x_fixed, y_fixed)
                    let surf = u32::from_le_bytes(msg[12..16].try_into().unwrap());
                    let fx = i32::from_le_bytes(msg[16..20].try_into().unwrap()) / 256;
                    let fy = i32::from_le_bytes(msg[20..24].try_into().unwrap()) / 256;
                    if surf == 14 && fx == 25 && fy == 15 {
                        entered_bubble = true;
                    }
                    if surf == 13 && fx == 46 && fy == 40 {
                        entered_root_passthrough = true;
                    }
                } else if obj == 8 && op == 3 && entered_bubble {
                    got_bubble_click = true;
                }
            }
        }

        host_thread.join().unwrap();
        drop(bridge);
        let _ = fs::remove_dir_all(&tmp_dir);

        assert!(entered_bubble, "pointer must enter wl_subsurface bubble at exact local (25, 15)");
        assert!(got_bubble_click, "click must be delivered to wl_subsurface bubble");
        assert!(
            entered_root_passthrough,
            "empty input_region overlay subsurface must pass pointer events to root surface"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_terminate_peer_process_sigterm_and_pidfd_sigkill_escalation() {
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::{Command, Stdio};

        // 1. Normal process exits cleanly on SIGTERM.
        let mut normal = Command::new("/bin/sh");
        normal
            .args(["-c", "sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            normal.pre_exec(|| {
                let _ = libc::setpgid(0, 0);
                Ok(())
            });
        }
        let mut child1 = normal.spawn().unwrap();
        let pid1 = child1.id() as i32;
        terminate_peer_process_with_grace(pid1, Duration::from_millis(500));
        let st1 = child1.wait().unwrap();
        assert_eq!(st1.signal(), Some(libc::SIGTERM));

        // 2. Wedged process ignoring SIGTERM is escalated cleanly via pidfd_send_signal(SIGKILL).
        let mut wedged = Command::new("/bin/sh");
        wedged
            .args(["-c", "trap '' TERM; echo ready; sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            wedged.pre_exec(|| {
                let _ = libc::setpgid(0, 0);
                Ok(())
            });
        }
        let mut child2 = wedged.spawn().unwrap();
        // Wait until shell has installed the SIGTERM trap before signaling.
        let mut ready_buf = [0u8; 16];
        let _ = child2.stdout.as_mut().unwrap().read(&mut ready_buf);
        let pid2 = child2.id() as i32;
        terminate_peer_process_with_grace(pid2, Duration::from_millis(150));
        let st2 = child2.wait().unwrap();
        assert_eq!(st2.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn test_resolve_app_icon_png_desktop_hicolor_and_traversal_rejection() {
        let root = std::env::temp_dir().join(format!(
            "rsl-icon-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let apps_dir = root.join("usr/share/applications");
        let hicolor_48 = root.join("usr/share/icons/hicolor/48x48/apps");
        let hicolor_16 = root.join("usr/share/icons/hicolor/16x16/apps");
        let opt_dir = root.join("opt/demo");
        fs::create_dir_all(&apps_dir).unwrap();
        fs::create_dir_all(&hicolor_48).unwrap();
        fs::create_dir_all(&hicolor_16).unwrap();
        fs::create_dir_all(&opt_dir).unwrap();

        let png48 = b"\x89PNG\r\n\x1a\n48x48-chrome".to_vec();
        let png16 = b"\x89PNG\r\n\x1a\n16x16-chrome".to_vec();
        let png_opt = b"\x89PNG\r\n\x1a\nopt-demo-icon".to_vec();

        fs::write(
            apps_dir.join("google-chrome.desktop"),
            "[Desktop Entry]\nName=Google Chrome\nIcon=google-chrome\n",
        )
        .unwrap();
        fs::write(hicolor_48.join("google-chrome.png"), &png48).unwrap();
        fs::write(hicolor_16.join("google-chrome.png"), &png16).unwrap();

        // Prefers 48x48 over 16x16 via .desktop Icon= lookup.
        assert_eq!(
            resolve_app_icon_png_in_root(&root, "google-chrome"),
            Some(png48.clone())
        );

        // Absolute icon path inside /opt/ works when valid PNG.
        fs::write(
            apps_dir.join("opt-app.desktop"),
            "[Desktop Entry]\nIcon=/opt/demo/logo.png\n",
        )
        .unwrap();
        fs::write(opt_dir.join("logo.png"), &png_opt).unwrap();
        assert_eq!(
            resolve_app_icon_png_in_root(&root, "opt-app"),
            Some(png_opt)
        );

        // Rejects path traversal, non-PNG files, and disallowed absolute paths.
        assert_eq!(resolve_app_icon_png_in_root(&root, "../etc/passwd"), None);
        assert_eq!(resolve_app_icon_png_in_root(&root, "a/b"), None);
        fs::write(hicolor_48.join("bad-format.png"), b"not-a-png-header").unwrap();
        assert_eq!(resolve_app_icon_png_in_root(&root, "bad-format"), None);
        fs::write(
            apps_dir.join("evil.desktop"),
            "[Desktop Entry]\nIcon=/etc/secret.png\n",
        )
        .unwrap();
        assert_eq!(resolve_app_icon_png_in_root(&root, "evil"), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wayland_linux_dmabuf_v4_feedback_and_commit() {
        let dir = std::env::temp_dir().join(format!("rsl-wl-dmabuf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let host_sock = dir.join("host.sock");
        let host_listener = UnixListener::bind(&host_sock).unwrap();

        let host_thread = thread::spawn(move || {
            let (mut s, _) = host_listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let hello = read_gui_guest_msg(&mut s).unwrap();
            assert!(matches!(hello, GuiGuestMsg::Hello { .. }));
            write_gui_host_msg(
                &mut s,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 1280,
                    screen_height: 720,
                },
            )
            .unwrap();
            loop {
                match read_gui_guest_msg(&mut s).unwrap() {
                    GuiGuestMsg::WindowFrame {
                        buf_width,
                        buf_height,
                        pixels,
                        ..
                    } => {
                        return (buf_width, buf_height, pixels);
                    }
                    _ => continue,
                }
            }
        });

        let wl_sock = dir.join("wayland-0");
        let _server = WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock)).unwrap();
        let client = UnixStream::connect(&wl_sock).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
        let cfd = client.as_raw_fd();

        // 1. get_registry(2) + sync(3), verify zwp_linux_dmabuf_v1 v4 is advertised
        let mut gr = WlMsgWriter::new(1, 1);
        gr.u32(2);
        send_with_opt_fd(cfd, &gr.finish(), None).unwrap();
        let mut sy = WlMsgWriter::new(1, 0);
        sy.u32(3);
        send_with_opt_fd(cfd, &sy.finish(), None).unwrap();

        let mut saw_dmabuf = false;
        loop {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 2 && op == 0 {
                let mut r = WlArgReader::new(&payload);
                let name = r.u32().unwrap();
                let iface = r.string().unwrap();
                let ver = r.u32().unwrap();
                if name == GLOBAL_LINUX_DMABUF {
                    assert_eq!(iface, "zwp_linux_dmabuf_v1");
                    assert_eq!(ver, 4);
                    saw_dmabuf = true;
                }
            }
            if oid == 3 && op == 0 {
                break;
            }
        }
        assert!(saw_dmabuf);

        // 2. Bind compositor(10), xdg_wm_base(12), zwp_linux_dmabuf_v1(15, v4)
        for (name, iface, ver, id) in [
            (GLOBAL_COMPOSITOR, "wl_compositor", 4u32, 10u32),
            (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2, 12),
            (GLOBAL_LINUX_DMABUF, "zwp_linux_dmabuf_v1", 4, 15),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(name).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }

        // 3. Request default feedback (id 16) and verify format_table fd + main_device + done
        let mut fb = WlMsgWriter::new(15, 2);
        fb.u32(16);
        send_with_opt_fd(cfd, &fb.finish(), None).unwrap();

        let mut saw_table_fd = false;
        let mut saw_main_dev = false;
        loop {
            let (oid, op, payload, fd) = wl_recv_one(cfd);
            if oid == 16 && op == 1 {
                assert!(!fd.is_empty());
                let mut r = WlArgReader::new(&payload);
                let sz = r.u32().unwrap();
                assert!(sz >= 32 && sz.is_multiple_of(16));
                saw_table_fd = true;
            } else if oid == 16 && op == 2 {
                assert!(payload.len() >= 12); // array len (4) + 8-byte dev_t
                saw_main_dev = true;
            } else if oid == 16 && op == 0 {
                break;
            }
        }
        assert!(saw_table_fd && saw_main_dev);

        // 4. Create surface(20) + xdg_surface(21) + xdg_toplevel(22), ack configure
        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut gx = WlMsgWriter::new(12, 2);
        gx.u32(21).u32(20);
        send_with_opt_fd(cfd, &gx.finish(), None).unwrap();
        let mut gt = WlMsgWriter::new(21, 1);
        gt.u32(22);
        send_with_opt_fd(cfd, &gt.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        loop {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 21 && op == 0 {
                break;
            }
        }

        // 5. Create a 2x2 XBGR8888 Y_INVERT dmabuf via create_immed(31):
        //    row 0 (bottom) = R=0x10, G=0x20, B=0x30, A=0x00
        //    row 1 (top)    = R=0xAA, G=0xBB, B=0xCC, A=0x00
        //    After Y_INVERT + XBGR->BGRA swap + opaque alpha, row 0 should be [0xCC, 0xBB, 0xAA, 0xFF].
        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-dmabuf-test".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        assert!(memfd_raw >= 0);
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        let mut img = Vec::new();
        img.extend_from_slice(&[0x10u8, 0x20, 0x30, 0x00].repeat(2));
        img.extend_from_slice(&[0xAAu8, 0xBB, 0xCC, 0x00].repeat(2));
        let written = unsafe { libc::write(memfd.as_raw_fd(), img.as_ptr().cast(), img.len()) };
        assert_eq!(written as usize, img.len());

        // create_params(30)
        let mut cp = WlMsgWriter::new(15, 1);
        cp.u32(30);
        send_with_opt_fd(cfd, &cp.finish(), None).unwrap();
        // add(fd, plane_idx=0, offset=0, stride=8, mod_hi=0, mod_lo=0)
        let mut add = WlMsgWriter::new(30, 1);
        add.u32(0).u32(0).u32(8).u32(0).u32(0);
        send_with_opt_fd(cfd, &add.finish(), Some(memfd.as_raw_fd())).unwrap();
        // create_immed(buf=31, w=2, h=2, fmt=XBGR8888, flags=Y_INVERT)
        let mut ci = WlMsgWriter::new(30, 3);
        ci.u32(31)
            .i32(2)
            .i32(2)
            .u32(DRM_FORMAT_XBGR8888)
            .u32(ZWP_LINUX_BUFFER_PARAMS_FLAGS_Y_INVERT);
        send_with_opt_fd(cfd, &ci.finish(), None).unwrap();

        // attach(31, 0, 0) + damage(0, 0, 2, 2) + commit
        let mut att = WlMsgWriter::new(20, 1);
        att.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &att.finish(), None).unwrap();
        let mut dmg = WlMsgWriter::new(20, 2);
        dmg.i32(0).i32(0).i32(2).i32(2);
        send_with_opt_fd(cfd, &dmg.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        let (w, h, pixels) = host_thread.join().unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(&pixels[0..4], &[0xCC, 0xBB, 0xAA, 0xFF]);
        assert_eq!(&pixels[8..12], &[0x30, 0x20, 0x10, 0xFF]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wayland_hidpi_scaling_roundtrip() {
        assert_eq!(compute_output_scale(1920, 1080, None), (1, 120));
        assert_eq!(compute_output_scale(2880, 1800, None), (2, 240));
        assert_eq!(compute_output_scale(2880, 1800, Some("1")), (1, 120));
        assert_eq!(compute_output_scale(1920, 1080, Some("1.5")), (2, 180));

        let dir = std::env::temp_dir().join(format!("rsl-wl-hidpi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let host_sock = dir.join("host.sock");
        let wl_sock = dir.join("wayland-0");

        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let host_thread = thread::spawn(move || {
            let (mut hs, _) = host_listener.accept().unwrap();
            let _ = read_gui_guest_msg(&mut hs).unwrap();
            write_gui_host_msg(
                &mut hs,
                &GuiHostMsg::HelloAck {
                    version: GUI_PROTOCOL_VERSION,
                    ok: true,
                    screen_width: 2880,
                    screen_height: 1800,
                },
            )
            .unwrap();
            let mut created_dims = None;
            let mut wid = 0u32;
            for _ in 0..8 {
                match read_gui_guest_msg(&mut hs).unwrap() {
                    GuiGuestMsg::WindowCreate {
                        window_id,
                        width,
                        height,
                        ..
                    } => {
                        wid = window_id;
                        created_dims = Some((width, height));
                    }
                    GuiGuestMsg::WindowFrame {
                        buf_width,
                        buf_height,
                        ..
                    } => {
                        assert_eq!(created_dims, Some((200, 100)));
                        assert_eq!((buf_width, buf_height), (200, 100));
                        break;
                    }
                    _ => {}
                }
            }
            // Send physical resize (400x300) and pointer enter (40, 20) in cropped physical coords.
            write_gui_host_msg(
                &mut hs,
                &GuiHostMsg::WindowConfigure {
                    window_id: wid,
                    width: 400,
                    height: 300,
                    active: true,
                },
            )
            .unwrap();
            write_gui_host_msg(
                &mut hs,
                &GuiHostMsg::PointerEnter {
                    window_id: wid,
                    x: 40.0,
                    y: 20.0,
                },
            )
            .unwrap();
            // Wait for WindowDestroy when the client disconnects.
            let _ = hs.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = read_gui_guest_msg(&mut hs);
        });

        let server =
            WaylandBridge::start(wl_sock.clone(), GuiHostEndpoint::Unix(host_sock.clone())).unwrap();

        let client = UnixStream::connect(&wl_sock).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
        let cfd = client.as_raw_fd();

        // Bind compositor(10), shm(11), xdg_wm_base(12), seat(13), output(14), fractional_scale(15)
        let mut gr = WlMsgWriter::new(1, 1);
        gr.u32(2);
        send_with_opt_fd(cfd, &gr.finish(), None).unwrap();
        for (name, iface, ver, id) in [
            (GLOBAL_COMPOSITOR, "wl_compositor", 4u32, 10u32),
            (GLOBAL_SHM, "wl_shm", 1, 11),
            (GLOBAL_XDG_WM_BASE, "xdg_wm_base", 2, 12),
            (GLOBAL_SEAT, "wl_seat", 5, 13),
            (GLOBAL_OUTPUT, "wl_output", 2, 14),
            (
                GLOBAL_FRACTIONAL_SCALE_MGR,
                "wp_fractional_scale_manager_v1",
                1,
                15,
            ),
        ] {
            let mut b = WlMsgWriter::new(2, 0);
            b.u32(name).string(iface).u32(ver).u32(id);
            send_with_opt_fd(cfd, &b.finish(), None).unwrap();
        }

        // Verify wl_output.scale(2)
        let mut output_scale = 0i32;
        loop {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 14 && op == 3 {
                output_scale = WlArgReader::new(&payload).i32().unwrap();
            } else if oid == 14 && op == 2 {
                break;
            }
        }
        assert_eq!(output_scale, 2);

        // Bind pointer(16), create surface(20), get_fractional_scale(17)
        let mut gp = WlMsgWriter::new(13, 0);
        gp.u32(16);
        send_with_opt_fd(cfd, &gp.finish(), None).unwrap();
        let mut cs = WlMsgWriter::new(10, 0);
        cs.u32(20);
        send_with_opt_fd(cfd, &cs.finish(), None).unwrap();
        let mut gfs = WlMsgWriter::new(15, 1);
        gfs.u32(17).u32(20);
        send_with_opt_fd(cfd, &gfs.finish(), None).unwrap();

        let pref_scale = loop {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 17 && op == 0 {
                break WlArgReader::new(&payload).u32().unwrap();
            }
        };
        assert_eq!(pref_scale, 240);

        // Create xdg_surface(21) + xdg_toplevel(22), initial commit, wait for configure
        let mut gx = WlMsgWriter::new(12, 2);
        gx.u32(21).u32(20);
        send_with_opt_fd(cfd, &gx.finish(), None).unwrap();
        let mut gt = WlMsgWriter::new(21, 1);
        gt.u32(22);
        send_with_opt_fd(cfd, &gt.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();
        loop {
            let (oid, op, _, _) = wl_recv_one(cfd);
            if oid == 21 && op == 0 {
                break;
            }
        }

        // Create 220x120 physical SHM buffer (scale=2, logical 110x60) + window_geometry(5, 5, 100, 50)
        // -> cropped physical size should be 200x100 with physical offset (10, 10).
        let buf_bytes = 220 * 120 * 4;
        let memfd_raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"wl-hidpi-test".as_ptr(),
                libc::MFD_CLOEXEC,
            ) as RawFd
        };
        assert!(memfd_raw >= 0);
        let memfd = unsafe { OwnedFd::from_raw_fd(memfd_raw) };
        assert_eq!(unsafe { libc::ftruncate(memfd.as_raw_fd(), buf_bytes as i64) }, 0);

        let mut cp = WlMsgWriter::new(11, 0);
        cp.u32(30).i32(buf_bytes);
        send_with_opt_fd(cfd, &cp.finish(), Some(memfd.as_raw_fd())).unwrap();
        let mut cb = WlMsgWriter::new(30, 0);
        cb.u32(31)
            .i32(0)
            .i32(220)
            .i32(120)
            .i32(220 * 4)
            .u32(WL_SHM_FORMAT_ARGB8888);
        send_with_opt_fd(cfd, &cb.finish(), None).unwrap();

        let mut wg = WlMsgWriter::new(21, 3); // set_window_geometry(5, 5, 100, 50)
        wg.i32(5).i32(5).i32(100).i32(50);
        send_with_opt_fd(cfd, &wg.finish(), None).unwrap();
        let mut sc = WlMsgWriter::new(20, 8); // set_buffer_scale(2)
        sc.i32(2);
        send_with_opt_fd(cfd, &sc.finish(), None).unwrap();
        let mut att = WlMsgWriter::new(20, 1);
        att.u32(31).i32(0).i32(0);
        send_with_opt_fd(cfd, &att.finish(), None).unwrap();
        let mut dmg = WlMsgWriter::new(20, 2); // logical damage(0, 0, 110, 60)
        dmg.i32(0).i32(0).i32(110).i32(60);
        send_with_opt_fd(cfd, &dmg.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        // Expect xdg_toplevel.configure(200, 150) and wl_pointer.enter at logical (25.0, 15.0)
        let mut got_cfg = None;
        let mut got_ptr = None;
        while got_cfg.is_none() || got_ptr.is_none() {
            let (oid, op, payload, _) = wl_recv_one(cfd);
            if oid == 22 && op == 0 {
                let mut r = WlArgReader::new(&payload);
                let w = r.i32().unwrap();
                let h = r.i32().unwrap();
                got_cfg = Some((w, h));
            } else if oid == 16 && op == 0 {
                let mut r = WlArgReader::new(&payload);
                let _serial = r.u32().unwrap();
                let surf = r.u32().unwrap();
                let sx = r.i32().unwrap() as f32 / 256.0;
                let sy = r.i32().unwrap() as f32 / 256.0;
                assert_eq!(surf, 20);
                got_ptr = Some((sx, sy));
            }
        }
        assert_eq!(got_cfg, Some((200, 150)));
        assert_eq!(got_ptr, Some((25.0, 15.0)));

        // Verify wp_viewporter.set_destination(110, 60) with buffer_scale=1 (Chromium/Electron path)
        // preserves 2x scaling without error.
        let mut bvp = WlMsgWriter::new(2, 0);
        bvp.u32(GLOBAL_VIEWPORTER)
            .string("wp_viewporter")
            .u32(1)
            .u32(18);
        send_with_opt_fd(cfd, &bvp.finish(), None).unwrap();
        let mut gvp = WlMsgWriter::new(18, 1); // get_viewport(19, surface=20)
        gvp.u32(19).u32(20);
        send_with_opt_fd(cfd, &gvp.finish(), None).unwrap();
        let mut sc1 = WlMsgWriter::new(20, 8); // reset buffer_scale to 1
        sc1.i32(1);
        send_with_opt_fd(cfd, &sc1.finish(), None).unwrap();
        let mut dst = WlMsgWriter::new(19, 2); // set_destination(110, 60) for 220x120 buffer
        dst.i32(110).i32(60);
        send_with_opt_fd(cfd, &dst.finish(), None).unwrap();
        send_with_opt_fd(cfd, &WlMsgWriter::new(20, 6).finish(), None).unwrap();

        drop(client);
        drop(server);
        host_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
