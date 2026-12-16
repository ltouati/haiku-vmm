// SPDX-License-Identifier: MIT
//! Host-side PCM audio bridge listening on `<vsock_socket>_20002` for Linux guest audio streams
//! (`rsl-audio-play` / ALSA `default` / PulseAudio pipe-sink) and forwarding stereo 16-bit PCM
//! to RenkuOS's Media Kit (`BSoundPlayer`).

use std::io;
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
}
