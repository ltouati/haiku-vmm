// SPDX-License-Identifier: MIT
//! Host-side webcam capture bridge listening on `<vsock_socket>_20003` for Linux guest
//! `rsl-agent` V4L2 loopback connections and streaming YUYV frames from RenkuOS Media Kit
//! (`BMediaRecorder`).

use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rsl_proto::interop::{
    MAX_VIDEO_FRAME_LEN, VIDEO_FOURCC_YUYV, VideoStreamHeader, write_video_frame,
    write_video_header,
};

/// Platform webcam capture source (`RenkuVideoSource` on RenkuOS via `BMediaRecorder`, mock in tests).
pub trait VideoSource: Send + Sync + 'static {
    /// Start camera capture, returning negotiated `(width, height, fps)` if known immediately
    /// (width/height may be `0` until the first frame arrives).
    fn start(&self) -> Option<(u32, u32, u32)>;
    /// Read the next YUYV frame into `out`, returning `(bytes_written, width, height)`.
    fn read_frame(&self, out: &mut [u8], timeout_ms: u32) -> (usize, u32, u32);
    fn stop(&self);
}

/// Background Unix listener on `<vsock_socket>_20003` streaming YUYV frames from RenkuOS
/// Media Kit (`BMediaRecorder`) to the Linux guest `rsl-agent` V4L2 loopback feeder.
/// Starts hardware capture lazily on client connect and stops it immediately on disconnect
/// so the camera LED is only lit while a Linux app is actively capturing.
pub struct VideoCaptureBridge {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl VideoCaptureBridge {
    pub fn start(socket_path: PathBuf, source: Arc<dyn VideoSource>) -> io::Result<Self> {
        let listener = rsl_proto::bind_private_unix_listener(&socket_path)?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("rsl-gui-video-in".into())
            .spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            Self::handle_client(stream, source.as_ref(), &stop_c);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            socket_path,
            stop,
            thread: Some(handle),
        })
    }

    fn handle_client(mut stream: UnixStream, source: &dyn VideoSource, stop: &AtomicBool) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        let Some((init_w, init_h, init_fps)) = source.start() else {
            return;
        };

        let mut buf = vec![0u8; MAX_VIDEO_FRAME_LEN.min(1920 * 1080 * 2)];
        let mut header_sent = false;
        let fps = init_fps.clamp(1, 120);

        if init_w > 0 && init_h > 0 && init_w.is_multiple_of(2) {
            let hdr = VideoStreamHeader {
                width: init_w,
                height: init_h,
                fps,
                fourcc: VIDEO_FOURCC_YUYV,
            };
            if write_video_header(&mut stream, &hdr).is_err() {
                source.stop();
                return;
            }
            header_sent = true;
        }

        let mut idle_ticks = 0u32;
        while !stop.load(Ordering::Acquire) {
            let (n, fw, fh) = source.read_frame(&mut buf, 100);
            if n > 0 {
                idle_ticks = 0;
                if !header_sent {
                    if fw == 0 || fh == 0 || !fw.is_multiple_of(2) {
                        continue;
                    }
                    let hdr = VideoStreamHeader {
                        width: fw,
                        height: fh,
                        fps,
                        fourcc: VIDEO_FOURCC_YUYV,
                    };
                    if write_video_header(&mut stream, &hdr).is_err() {
                        break;
                    }
                    header_sent = true;
                }
                if write_video_frame(&mut stream, &buf[..n]).is_err() {
                    break;
                }
            } else {
                idle_ticks = idle_ticks.saturating_add(1);
                // Probe peer disconnect while idle so we turn off the camera promptly.
                if idle_ticks >= 3 {
                    idle_ticks = 0;
                    let _ = stream.set_nonblocking(true);
                    let mut probe = [0u8; 1];
                    let closed = matches!(std::io::Read::read(&mut stream, &mut probe), Ok(0));
                    let _ = stream.set_nonblocking(false);
                    if closed {
                        break;
                    }
                }
            }
        }
        source.stop();
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for VideoCaptureBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsl_proto::interop::{read_video_frame, read_video_header};
    use std::sync::Mutex;

    struct MockVideoSource {
        started: AtomicBool,
        stopped: AtomicBool,
        frames: Mutex<Vec<Vec<u8>>>,
    }

    impl MockVideoSource {
        fn new(frames: Vec<Vec<u8>>) -> Arc<Self> {
            Arc::new(Self {
                started: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                frames: Mutex::new(frames),
            })
        }
    }

    impl VideoSource for MockVideoSource {
        fn start(&self) -> Option<(u32, u32, u32)> {
            self.started.store(true, Ordering::Release);
            Some((4, 2, 30))
        }

        fn read_frame(&self, out: &mut [u8], _timeout_ms: u32) -> (usize, u32, u32) {
            let mut guard = self.frames.lock().unwrap();
            if guard.is_empty() {
                drop(guard);
                thread::sleep(Duration::from_millis(10));
                return (0, 4, 2);
            }
            let f = guard.remove(0);
            let n = out.len().min(f.len());
            out[..n].copy_from_slice(&f[..n]);
            (n, 4, 2)
        }

        fn stop(&self) {
            self.stopped.store(true, Ordering::Release);
        }
    }

    #[test]
    fn test_video_capture_bridge_streams_frames_and_stops_on_disconnect() {
        let sock =
            std::env::temp_dir().join(format!("rsl-video-in-test-{}.sock", std::process::id()));
        let frame = vec![0x80u8; 4 * 2 * 2];
        let src = MockVideoSource::new(vec![frame.clone()]);
        let mut bridge = VideoCaptureBridge::start(sock.clone(), src.clone()).unwrap();

        assert!(!src.started.load(Ordering::Acquire));

        let mut client = UnixStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let hdr = read_video_header(&mut client).unwrap();
        assert_eq!(
            hdr,
            VideoStreamHeader {
                width: 4,
                height: 2,
                fps: 30,
                fourcc: VIDEO_FOURCC_YUYV,
            }
        );
        let mut got = Vec::new();
        assert_eq!(
            read_video_frame(&mut client, &mut got).unwrap(),
            Some(frame.len())
        );
        assert_eq!(got, frame);
        assert!(src.started.load(Ordering::Acquire));

        drop(client);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !src.stopped.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(src.stopped.load(Ordering::Acquire));

        bridge.stop();
        assert!(!sock.exists());
    }
}
