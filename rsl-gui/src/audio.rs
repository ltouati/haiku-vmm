// SPDX-License-Identifier: MIT
//! Host-side PCM audio bridge listening on `<vsock_socket>_20002` for Linux guest audio streams
//! (`rsl-audio-play` / ALSA `default` / PulseAudio pipe-sink) and forwarding stereo 16-bit PCM
//! to RenkuOS's Media Kit (`BSoundPlayer`).

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rsl_proto::interop::{
    AudioStreamHeader, MAX_AUDIO_CHUNK_LEN, read_audio_chunk, read_audio_header,
};

/// Platform audio playback sink (`RenkuAudioSink` on RenkuOS via `BSoundPlayer`, mock in tests).
pub trait AudioSink: Send + Sync + 'static {
    fn configure(&self, header: AudioStreamHeader);
    fn write_pcm(&self, pcm: &[u8]);
    fn flush(&self);
}

/// Background Unix listener accepting guest PCM audio streams over `VirtIO-Vsock` port `20002`.
pub struct AudioBridge {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AudioBridge {
    pub fn start(socket_path: PathBuf, sink: Arc<dyn AudioSink>) -> io::Result<Self> {
        let listener = rsl_proto::bind_private_unix_listener(&socket_path)?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("rsl-gui-audio".into())
            .spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            Self::handle_stream(stream, sink.as_ref(), &stop_c);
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

    fn handle_stream(stream: UnixStream, sink: &dyn AudioSink, stop: &AtomicBool) {
        Self::handle_stream_with_timeout(stream, sink, stop, Duration::from_secs(2));
    }

    fn handle_stream_with_timeout(
        mut stream: UnixStream,
        sink: &dyn AudioSink,
        stop: &AtomicBool,
        idle_timeout: Duration,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let hdr = match read_audio_header(&mut stream) {
            Ok(h) => h,
            Err(_) => return,
        };
        sink.configure(hdr);

        let mut buf = Vec::with_capacity(MAX_AUDIO_CHUNK_LEN.min(16_384));
        let mut last_data = std::time::Instant::now();
        while !stop.load(Ordering::Acquire) {
            match read_audio_chunk(&mut stream, &mut buf) {
                Ok(Some(n)) => {
                    last_data = std::time::Instant::now();
                    sink.write_pcm(&buf[..n]);
                }
                Ok(None) => break,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if last_data.elapsed() >= idle_timeout {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        sink.flush();
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for AudioBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Platform audio capture source (`RenkuAudioSource` on RenkuOS via `BMediaRecorder`, mock in tests).
pub trait AudioSource: Send + Sync + 'static {
    fn start(&self, sample_rate: u32, channels: u16) -> bool;
    fn read_pcm(&self, out: &mut [u8], timeout_ms: u32) -> usize;
    fn stop(&self);
}

/// Background Unix listener on `<audio_socket>.in` streaming raw 48 kHz stereo S16LE PCM
/// from the RenkuOS microphone (`BMediaRecorder`) to `VirtioSndDevice` Stream 1 (`VIRTIO_SND_D_INPUT`).
/// Starts hardware capture lazily on client connect and stops it immediately on disconnect.
pub struct AudioCaptureBridge {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AudioCaptureBridge {
    pub fn start(socket_path: PathBuf, source: Arc<dyn AudioSource>) -> io::Result<Self> {
        let listener = rsl_proto::bind_private_unix_listener(&socket_path)?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("rsl-gui-audio-in".into())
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

    fn handle_client(mut stream: UnixStream, source: &dyn AudioSource, stop: &AtomicBool) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        if !source.start(48_000, 2) {
            return;
        }

        let mut buf = [0u8; 3840]; // 20 ms at 48 kHz stereo S16LE
        let mut idle_ticks = 0u32;
        while !stop.load(Ordering::Acquire) {
            let n = source.read_pcm(&mut buf, 50);
            if n > 0 {
                idle_ticks = 0;
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            } else {
                idle_ticks = idle_ticks.saturating_add(1);
                // Periodically probe whether the peer closed the capture socket while silent.
                if idle_ticks >= 4 {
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

impl Drop for AudioCaptureBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsl_proto::interop::{write_audio_chunk, write_audio_header};
    use std::sync::Mutex;

    struct RecordingSink {
        headers: Mutex<Vec<AudioStreamHeader>>,
        bytes: Mutex<Vec<u8>>,
        flushed: AtomicBool,
    }

    impl RecordingSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                headers: Mutex::new(Vec::new()),
                bytes: Mutex::new(Vec::new()),
                flushed: AtomicBool::new(false),
            })
        }
    }

    impl AudioSink for RecordingSink {
        fn configure(&self, header: AudioStreamHeader) {
            self.headers.lock().unwrap().push(header);
        }

        fn write_pcm(&self, pcm: &[u8]) {
            self.bytes.lock().unwrap().extend_from_slice(pcm);
        }

        fn flush(&self) {
            self.flushed.store(true, Ordering::Release);
        }
    }

    #[test]
    fn test_audio_bridge_streams_pcm_and_flushes_cleanly() {
        let sock = std::env::temp_dir().join(format!("rsl-audio-test-{}.sock", std::process::id()));
        let sink = RecordingSink::new();
        let mut bridge = AudioBridge::start(sock.clone(), sink.clone()).unwrap();

        let mut client = UnixStream::connect(&sock).unwrap();
        let hdr = AudioStreamHeader::default();
        write_audio_header(&mut client, &hdr).unwrap();
        write_audio_chunk(&mut client, &[0x10, 0x20, 0x30, 0x40]).unwrap();
        write_audio_chunk(&mut client, &[0x50, 0x60]).unwrap();
        write_audio_chunk(&mut client, &[]).unwrap();
        drop(client);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !sink.flushed.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(*sink.headers.lock().unwrap(), vec![hdr]);
        assert_eq!(*sink.bytes.lock().unwrap(), vec![0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
        assert!(sink.flushed.load(Ordering::Acquire));

        bridge.stop();
        assert!(!sock.exists());
    }

    #[test]
    fn test_audio_bridge_drops_stalled_client_on_idle_timeout() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let sink = RecordingSink::new();
        let stop = AtomicBool::new(false);
        let hdr = AudioStreamHeader::default();
        write_audio_header(&mut client, &hdr).unwrap();
        // Keep `client` open without sending any PCM chunks.
        let started = std::time::Instant::now();
        AudioBridge::handle_stream_with_timeout(
            server,
            sink.as_ref(),
            &stop,
            Duration::from_millis(300),
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(sink.flushed.load(Ordering::Acquire));
        drop(client);
    }

    struct MockAudioSource {
        started: AtomicBool,
        stopped: AtomicBool,
        payload: Mutex<Vec<u8>>,
    }

    impl MockAudioSource {
        fn new(data: Vec<u8>) -> Arc<Self> {
            Arc::new(Self {
                started: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                payload: Mutex::new(data),
            })
        }
    }

    impl AudioSource for MockAudioSource {
        fn start(&self, _sample_rate: u32, _channels: u16) -> bool {
            self.started.store(true, Ordering::Release);
            true
        }

        fn read_pcm(&self, out: &mut [u8], _timeout_ms: u32) -> usize {
            let mut guard = self.payload.lock().unwrap();
            if guard.is_empty() {
                drop(guard);
                thread::sleep(Duration::from_millis(10));
                return 0;
            }
            let n = out.len().min(guard.len());
            out[..n].copy_from_slice(&guard[..n]);
            guard.drain(..n);
            n
        }

        fn stop(&self) {
            self.stopped.store(true, Ordering::Release);
        }
    }

    #[test]
    fn test_audio_capture_bridge_streams_pcm_and_stops_on_disconnect() {
        use std::io::Read;

        let sock =
            std::env::temp_dir().join(format!("rsl-audio-in-test-{}.sock.in", std::process::id()));
        let expected = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let src = MockAudioSource::new(expected.clone());
        let mut bridge = AudioCaptureBridge::start(sock.clone(), src.clone()).unwrap();

        assert!(!src.started.load(Ordering::Acquire));

        let mut client = UnixStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut got = vec![0u8; expected.len()];
        client.read_exact(&mut got).unwrap();
        assert_eq!(got, expected);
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
