// SPDX-License-Identifier: MIT
//! On-demand V4L2 loopback webcam feeder for Linux guests.
//!
//! Opens `/dev/video0` (provided by built-in `v4l2loopback`), subscribes to
//! `V4L2_EVENT_PRI_CLIENT_USAGE`, and stays completely idle (0% CPU, host camera LED off)
//! until a Linux app (such as Google Chrome) opens `/dev/video0`. While at least one reader
//! is active, connects to RenkuOS `rsl-gui` over `AF_VSOCK (VMADDR_CID_HOST, 20003)` and
//! pumps YUYV frames into `/dev/video0`.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rsl_proto::interop::{
    DEFAULT_VIDEO_PORT, VIDEO_DEFAULT_HEIGHT, VIDEO_DEFAULT_WIDTH, VIDEO_FOURCC_YUYV,
    read_video_frame, read_video_header,
};

use crate::interop::connect_host_vsock;

const VIDIOC_S_FMT: libc::c_ulong = 0xc0d0_5605;
const VIDIOC_SUBSCRIBE_EVENT: libc::c_ulong = 0x4020_565a;
const VIDIOC_DQEVENT: libc::c_ulong = 0x8088_5659;

const V4L2_BUF_TYPE_VIDEO_OUTPUT: u32 = 2;
const V4L2_FIELD_NONE: u32 = 1;
const V4L2_EVENT_PRIVATE_START: u32 = 0x0800_0000;
const V4L2_EVENT_PRI_CLIENT_USAGE: u32 = V4L2_EVENT_PRIVATE_START + 0x08E0_0000 + 1;
const V4L2_EVENT_SUB_FL_SEND_INITIAL: u32 = 0x0001;

#[repr(C)]
struct V4l2PixFormat {
    width: u32,
    height: u32,
    pixelformat: u32,
    field: u32,
    bytesperline: u32,
    sizeimage: u32,
    colorspace: u32,
    priv_field: u32,
    flags: u32,
    ycbcr_enc: u32,
    quantization: u32,
    xfer_func: u32,
}

#[repr(C)]
struct V4l2Format {
    buf_type: u32,
    _pad: u32,
    pix: V4l2PixFormat,
    _rest: [u8; 200 - 48],
}

#[repr(C)]
struct V4l2EventSubscription {
    ev_type: u32,
    id: u32,
    flags: u32,
    reserved: [u32; 5],
}

#[repr(C)]
struct V4l2Event {
    ev_type: u32,
    _pad: u32,
    u: [u8; 64],
    pending: u32,
    sequence: u32,
    tv_sec: i64,
    tv_nsec: i64,
    id: u32,
    reserved: [u32; 8],
}

fn v4l2_set_yuyv_format(fd: libc::c_int, width: u32, height: u32) -> io::Result<()> {
    let mut fmt = V4l2Format {
        buf_type: V4L2_BUF_TYPE_VIDEO_OUTPUT,
        _pad: 0,
        pix: V4l2PixFormat {
            width,
            height,
            pixelformat: VIDEO_FOURCC_YUYV,
            field: V4L2_FIELD_NONE,
            bytesperline: width * 2,
            sizeimage: width * height * 2,
            colorspace: 0,
            priv_field: 0,
            flags: 0,
            ycbcr_enc: 0,
            quantization: 0,
            xfer_func: 0,
        },
        _rest: [0u8; 200 - 48],
    };
    let rc = unsafe { libc::ioctl(fd, VIDIOC_S_FMT as _, &mut fmt as *mut V4l2Format) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn v4l2_subscribe_client_usage(fd: libc::c_int) -> io::Result<()> {
    let mut sub = V4l2EventSubscription {
        ev_type: V4L2_EVENT_PRI_CLIENT_USAGE,
        id: 0,
        flags: V4L2_EVENT_SUB_FL_SEND_INITIAL,
        reserved: [0u32; 5],
    };
    let rc = unsafe {
        libc::ioctl(
            fd,
            VIDIOC_SUBSCRIBE_EVENT as _,
            &mut sub as *mut V4l2EventSubscription,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Poll `fd` for `POLLPRI` up to `timeout_ms` and dequeue any pending `CLIENT_USAGE` events,
/// returning `Some(latest_reader_count)` if at least one event arrived.
fn v4l2_poll_client_usage(fd: libc::c_int, timeout_ms: libc::c_int) -> Option<u32> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLPRI,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms) };
    if n <= 0 || (pfd.revents & libc::POLLPRI) == 0 {
        return None;
    }

    let mut latest = None;
    loop {
        let mut ev = V4l2Event {
            ev_type: 0,
            _pad: 0,
            u: [0u8; 64],
            pending: 0,
            sequence: 0,
            tv_sec: 0,
            tv_nsec: 0,
            id: 0,
            reserved: [0u32; 8],
        };
        let rc = unsafe { libc::ioctl(fd, VIDIOC_DQEVENT as _, &mut ev as *mut V4l2Event) };
        if rc < 0 {
            break;
        }
        if ev.ev_type == V4L2_EVENT_PRI_CLIENT_USAGE {
            latest = Some(u32::from_ne_bytes([ev.u[0], ev.u[1], ev.u[2], ev.u[3]]));
        }
        if ev.pending == 0 {
            break;
        }
    }
    latest
}

/// Nearest-neighbor scale a packed YUYV (`4:2:2`) frame from `(src_w, src_h)` to `(dst_w, dst_h)`.
/// Both `src_w` and `dst_w` must be even.
pub fn scale_yuyv(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst: &mut Vec<u8>,
    dst_w: u32,
    dst_h: u32,
) {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    dst.resize(dw * dh * 2, 0);
    if sw < 2 || sh == 0 || dw < 2 || dh == 0 || src.len() < sw * sh * 2 {
        return;
    }
    let src_pairs = sw / 2;
    let dst_pairs = dw / 2;
    for y in 0..dh {
        let sy = (y * sh) / dh;
        let srow = &src[sy * sw * 2..(sy + 1) * sw * 2];
        let drow = &mut dst[y * dw * 2..(y + 1) * dw * 2];
        for px in 0..dst_pairs {
            let spx = (px * src_pairs) / dst_pairs;
            let si = spx * 4;
            let di = px * 4;
            drow[di..di + 4].copy_from_slice(&srow[si..si + 4]);
        }
    }
}

/// Probe the host webcam once to discover its native resolution so `/dev/video0` can advertise
/// the hardware's exact dimensions before Chrome opens it.
fn probe_host_webcam_resolution() -> Option<(u32, u32)> {
    let mut stream = connect_host_vsock(DEFAULT_VIDEO_PORT).ok()?;
    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let hdr = read_video_header(&mut stream).ok()?;
    Some((hdr.width, hdr.height))
}

/// Background V4L2 webcam bridge feeding `/dev/video0` lazily whenever a Linux client opens it.
pub struct VideoBridge {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl VideoBridge {
    pub fn start(dev_path: PathBuf) -> io::Result<Self> {
        if !Path::new(&dev_path).exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("V4L2 device '{}' not found", dev_path.display()),
            ));
        }

        // Allow unprivileged guest users (and Chrome's sandboxed capture process) to open /dev/video0.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dev_path, std::fs::Permissions::from_mode(0o666));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("rsl-video-bridge".into())
            .spawn(move || Self::worker_loop(dev_path, stop_c))?;

        Ok(Self {
            stop,
            thread: Some(handle),
        })
    }

    fn worker_loop(dev_path: PathBuf, stop: Arc<AtomicBool>) {
        let mut dev = match OpenOptions::new().read(true).write(true).open(&dev_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("rsl-agent: cannot open '{}': {e}", dev_path.display());
                return;
            }
        };
        let fd = dev.as_raw_fd();

        // Discover native camera resolution once (falls back to 640x480 if host camera isn't ready).
        let (mut cur_w, mut cur_h) =
            probe_host_webcam_resolution().unwrap_or((VIDEO_DEFAULT_WIDTH, VIDEO_DEFAULT_HEIGHT));

        if let Err(e) = v4l2_set_yuyv_format(fd, cur_w, cur_h) {
            eprintln!("rsl-agent: VIDIOC_S_FMT({cur_w}x{cur_h}) failed: {e}");
            return;
        }
        // Seed one neutral dark YUYV frame (Y=16, U=128, V=128) so exclusive_caps=1 immediately
        // advertises V4L2_CAP_VIDEO_CAPTURE to Chrome's enumerateDevices().
        let mut blank = vec![0u8; (cur_w as usize) * (cur_h as usize) * 2];
        for px in blank.as_chunks_mut::<4>().0 {
            px[0] = 16;
            px[1] = 128;
            px[2] = 16;
            px[3] = 128;
        }
        let _ = dev.write_all(&blank);

        if let Err(e) = v4l2_subscribe_client_usage(fd) {
            eprintln!("rsl-agent: VIDIOC_SUBSCRIBE_EVENT(CLIENT_USAGE) failed: {e}");
            return;
        }

        let mut active_readers: u32 = 0;
        let mut frame_buf = Vec::new();
        let mut scaled_buf = Vec::new();

        while !stop.load(Ordering::Acquire) {
            if active_readers == 0 {
                if let Some(count) = v4l2_poll_client_usage(fd, 200) {
                    active_readers = count;
                }
                continue;
            }

            // At least one Linux client is capturing from /dev/video0: connect to host camera.
            let mut stream = match connect_host_vsock(DEFAULT_VIDEO_PORT) {
                Ok(s) => s,
                Err(_) => {
                    if let Some(count) = v4l2_poll_client_usage(fd, 250) {
                        active_readers = count;
                    }
                    continue;
                }
            };

            let tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 150_000,
            };
            unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &tv as *const libc::timeval as *const libc::c_void,
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }

            let hdr = match read_video_header(&mut stream) {
                Ok(h) => h,
                Err(_) => {
                    if let Some(count) = v4l2_poll_client_usage(fd, 200) {
                        active_readers = count;
                    }
                    continue;
                }
            };

            if (hdr.width != cur_w || hdr.height != cur_h)
                && v4l2_set_yuyv_format(fd, hdr.width, hdr.height).is_ok()
            {
                cur_w = hdr.width;
                cur_h = hdr.height;
            }

            while !stop.load(Ordering::Acquire) && active_readers > 0 {
                if let Some(count) = v4l2_poll_client_usage(fd, 0) {
                    active_readers = count;
                    if active_readers == 0 {
                        break;
                    }
                }
                match read_video_frame(&mut stream, &mut frame_buf) {
                    Ok(Some(n)) => {
                        let expected = (cur_w as usize) * (cur_h as usize) * 2;
                        let to_write = if hdr.width == cur_w && hdr.height == cur_h && n == expected
                        {
                            &frame_buf[..n]
                        } else {
                            scale_yuyv(
                                &frame_buf[..n],
                                hdr.width,
                                hdr.height,
                                &mut scaled_buf,
                                cur_w,
                                cur_h,
                            );
                            &scaled_buf[..]
                        };
                        let _ = dev.write_all(to_write);
                    }
                    Ok(None) => break,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
            // Dropping `stream` closes the vsock connection and stops host BMediaRecorder.
            drop(stream);
            if active_readers > 0 {
                thread::sleep(Duration::from_millis(100));
            }
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for VideoBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v4l2_struct_sizes_match_linux_x86_64_abi() {
        assert_eq!(std::mem::size_of::<V4l2PixFormat>(), 48);
        assert_eq!(std::mem::size_of::<V4l2Format>(), 208);
        assert_eq!(std::mem::size_of::<V4l2EventSubscription>(), 32);
        assert_eq!(std::mem::size_of::<V4l2Event>(), 136);
    }

    #[test]
    fn test_scale_yuyv_downscales_and_upscales_cleanly() {
        // 4x2 YUYV frame (16 bytes): top row = [10, 128, 20, 128], bottom row = [200, 128, 210, 128]
        let src = vec![
            10, 128, 20, 128, 30, 128, 40, 128, // row 0
            200, 128, 210, 128, 220, 128, 230, 128, // row 1
        ];
        let mut dst = Vec::new();
        scale_yuyv(&src, 4, 2, &mut dst, 2, 2);
        assert_eq!(dst.len(), 2 * 2 * 2);
        assert_eq!(&dst[0..4], &[10, 128, 20, 128]);
        assert_eq!(&dst[4..8], &[200, 128, 210, 128]);
    }
}
