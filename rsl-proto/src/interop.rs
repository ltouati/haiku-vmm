// SPDX-License-Identifier: MIT
//! Wire protocol for guest -> host RenkuOS interoperability over VirtIO-Vsock:
//! - Port `20001`: `renku-open` / `xdg-open`, `renku-run`, and `rsl-clip` (`wl-copy`/`wl-paste`)
//! - Port `20002`: stereo 48 kHz S16LE PCM audio streaming to RenkuOS Media Kit (`BSoundPlayer`)

use std::io::{self, Read, Write};

use crate::{DEFAULT_HOST_MOUNT, linux_to_renku_path};

pub const DEFAULT_INTEROP_PORT: u32 = 20_001;
pub const DEFAULT_AUDIO_PORT: u32 = 20_002;
pub const DEFAULT_VIDEO_PORT: u32 = 20_003;
pub const DEFAULT_SSH_AGENT_PORT: u32 = 20_004;

pub const MAX_INTEROP_FRAME_LEN: usize = 2 * 1024 * 1024;
pub const MAX_INTEROP_ARGS: usize = 128;
pub const MAX_OPEN_TARGET_LEN: usize = 4096;
pub const MAX_CLIP_LEN: usize = 1024 * 1024;

pub const AUDIO_MAGIC: [u8; 4] = *b"RSLA";
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const AUDIO_CHANNELS: u16 = 2;
pub const AUDIO_BITS_PER_SAMPLE: u16 = 16;
pub const MAX_AUDIO_CHUNK_LEN: usize = 65_536;

pub const VIDEO_MAGIC: [u8; 4] = *b"RSLV";
pub const VIDEO_FOURCC_YUYV: u32 = u32::from_le_bytes(*b"YUYV");
pub const VIDEO_DEFAULT_WIDTH: u32 = 640;
pub const VIDEO_DEFAULT_HEIGHT: u32 = 480;
pub const VIDEO_DEFAULT_FPS: u32 = 30;
pub const MAX_VIDEO_WIDTH: u32 = 3840;
pub const MAX_VIDEO_HEIGHT: u32 = 2160;
pub const MAX_VIDEO_FRAME_LEN: usize = (MAX_VIDEO_WIDTH as usize) * (MAX_VIDEO_HEIGHT as usize) * 2;

const REQ_OPEN: u8 = 0x01;
const REQ_RUN: u8 = 0x02;
const REQ_CLIP_GET: u8 = 0x03;
const REQ_CLIP_SET: u8 = 0x04;

const RESP_OK: u8 = 0x81;
const RESP_ERROR: u8 = 0x82;
const RESP_RUN_RESULT: u8 = 0x83;
const RESP_CLIP_DATA: u8 = 0x84;

/// Guest -> Host interop request over `AF_VSOCK (VMADDR_CID_HOST, 20001)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InteropRequest {
    Open {
        target: String,
    },
    Run {
        program: String,
        args: Vec<String>,
        cwd: String,
    },
    ClipGet,
    ClipSet {
        text: String,
    },
}

/// Host -> Guest interop response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InteropResponse {
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
    RunResult {
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    ClipData {
        text: String,
    },
}

/// Validated target for `renku-open` / `xdg-open`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedOpenTarget {
    Url(String),
    RenkuPath(String),
}

/// Audio stream header sent once at the start of a `VirtIO-Vsock` port `20002` connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioStreamHeader {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
}

impl Default for AudioStreamHeader {
    fn default() -> Self {
        Self {
            sample_rate: AUDIO_SAMPLE_RATE,
            channels: AUDIO_CHANNELS,
            bits_per_sample: AUDIO_BITS_PER_SAMPLE,
        }
    }
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) -> io::Result<()> {
    let len = u32::try_from(b.len()).map_err(|_| invalid_data("field length overflow"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn push_str(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    push_bytes(out, s.as_bytes())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid_data("reader offset overflow"))?;
        if end > self.buf.len() {
            return Err(invalid_data("truncated interop frame"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn read_i32(&mut self) -> io::Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn read_bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn read_str(&mut self) -> io::Result<String> {
        let b = self.read_bytes()?;
        String::from_utf8(b).map_err(|_| invalid_data("invalid UTF-8 in interop frame"))
    }
}

fn write_framed<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_INTEROP_FRAME_LEN {
        return Err(invalid_data("interop frame exceeds MAX_INTEROP_FRAME_LEN"));
    }
    let len = payload.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

fn read_framed<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_INTEROP_FRAME_LEN {
        return Err(invalid_data(format!("invalid interop frame length {len}")));
    }
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    r.take(len as u64).read_to_end(&mut payload)?;
    if payload.len() != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated interop frame payload",
        ));
    }
    Ok(Some(payload))
}

pub fn write_interop_request<W: Write>(w: &mut W, req: &InteropRequest) -> io::Result<()> {
    let mut out = Vec::with_capacity(64);
    match req {
        InteropRequest::Open { target } => {
            out.push(REQ_OPEN);
            push_str(&mut out, target)?;
        }
        InteropRequest::Run { program, args, cwd } => {
            if args.len() > MAX_INTEROP_ARGS {
                return Err(invalid_data("interop Run args exceed MAX_INTEROP_ARGS"));
            }
            out.push(REQ_RUN);
            push_str(&mut out, program)?;
            out.extend_from_slice(&(args.len() as u32).to_le_bytes());
            for a in args {
                push_str(&mut out, a)?;
            }
            push_str(&mut out, cwd)?;
        }
        InteropRequest::ClipGet => {
            out.push(REQ_CLIP_GET);
        }
        InteropRequest::ClipSet { text } => {
            if text.len() > MAX_CLIP_LEN {
                return Err(invalid_data("clipboard text exceeds MAX_CLIP_LEN"));
            }
            out.push(REQ_CLIP_SET);
            push_str(&mut out, text)?;
        }
    }
    write_framed(w, &out)
}

pub fn read_interop_request<R: Read>(r: &mut R) -> io::Result<Option<InteropRequest>> {
    let Some(payload) = read_framed(r)? else {
        return Ok(None);
    };
    let mut rd = Reader::new(&payload);
    let tag = rd.read_u8()?;
    let req = match tag {
        REQ_OPEN => {
            let target = rd.read_str()?;
            if target.contains('\0') {
                return Err(invalid_data("NUL byte in open target"));
            }
            InteropRequest::Open { target }
        }
        REQ_RUN => {
            let program = rd.read_str()?;
            if program.contains('\0') {
                return Err(invalid_data("NUL byte in program name"));
            }
            let argc = rd.read_u32()? as usize;
            if argc > MAX_INTEROP_ARGS {
                return Err(invalid_data("interop Run argc exceeds MAX_INTEROP_ARGS"));
            }
            let mut args = Vec::with_capacity(argc.min(64));
            for _ in 0..argc {
                let a = rd.read_str()?;
                if a.contains('\0') {
                    return Err(invalid_data("NUL byte in interop arg"));
                }
                args.push(a);
            }
            let cwd = rd.read_str()?;
            if cwd.contains('\0') {
                return Err(invalid_data("NUL byte in interop cwd"));
            }
            InteropRequest::Run { program, args, cwd }
        }
        REQ_CLIP_GET => InteropRequest::ClipGet,
        REQ_CLIP_SET => {
            let text = rd.read_str()?;
            if text.len() > MAX_CLIP_LEN {
                return Err(invalid_data("clipboard text exceeds MAX_CLIP_LEN"));
            }
            InteropRequest::ClipSet { text }
        }
        other => return Err(invalid_data(format!("unknown InteropRequest tag 0x{other:02x}"))),
    };
    if rd.pos != payload.len() {
        return Err(invalid_data("trailing bytes in InteropRequest"));
    }
    Ok(Some(req))
}

pub fn write_interop_response<W: Write>(w: &mut W, resp: &InteropResponse) -> io::Result<()> {
    let mut out = Vec::with_capacity(64);
    match resp {
        InteropResponse::Ok { message } => {
            out.push(RESP_OK);
            push_str(&mut out, message)?;
        }
        InteropResponse::Error { message } => {
            out.push(RESP_ERROR);
            push_str(&mut out, message)?;
        }
        InteropResponse::RunResult {
            exit_code,
            stdout,
            stderr,
        } => {
            out.push(RESP_RUN_RESULT);
            out.extend_from_slice(&exit_code.to_le_bytes());
            push_bytes(&mut out, stdout)?;
            push_bytes(&mut out, stderr)?;
        }
        InteropResponse::ClipData { text } => {
            out.push(RESP_CLIP_DATA);
            push_str(&mut out, text)?;
        }
    }
    write_framed(w, &out)
}

pub fn read_interop_response<R: Read>(r: &mut R) -> io::Result<Option<InteropResponse>> {
    let Some(payload) = read_framed(r)? else {
        return Ok(None);
    };
    let mut rd = Reader::new(&payload);
    let tag = rd.read_u8()?;
    let resp = match tag {
        RESP_OK => InteropResponse::Ok {
            message: rd.read_str()?,
        },
        RESP_ERROR => InteropResponse::Error {
            message: rd.read_str()?,
        },
        RESP_RUN_RESULT => {
            let exit_code = rd.read_i32()?;
            let stdout = rd.read_bytes()?;
            let stderr = rd.read_bytes()?;
            InteropResponse::RunResult {
                exit_code,
                stdout,
                stderr,
            }
        }
        RESP_CLIP_DATA => InteropResponse::ClipData {
            text: rd.read_str()?,
        },
        other => {
            return Err(invalid_data(format!(
                "unknown InteropResponse tag 0x{other:02x}"
            )));
        }
    };
    if rd.pos != payload.len() {
        return Err(invalid_data("trailing bytes in InteropResponse"));
    }
    Ok(Some(resp))
}

/// Validate and translate a guest target passed to `renku-open` / `xdg-open`.
///
/// Only allows safe web/mail URLs (`http://`, `https://`, `mailto:`) or traversal-free
/// paths under `/mnt/boot` (translated to `/boot/...`) or `/boot/...`.
pub fn validate_open_target(raw: &str) -> Result<ValidatedOpenTarget, String> {
    let target = raw.trim();
    if target.is_empty() {
        return Err("open target cannot be empty".into());
    }
    if target.len() > MAX_OPEN_TARGET_LEN {
        return Err("open target exceeds maximum length".into());
    }
    if target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("open target contains control characters".into());
    }
    // Never allow option injection into RenkuOS `/bin/open`.
    if target.starts_with('-') {
        return Err("open target cannot start with '-'".into());
    }

    let lower = target.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
    {
        return Ok(ValidatedOpenTarget::Url(target.to_owned()));
    }

    if let Some(renku_path) = linux_to_renku_path(target, DEFAULT_HOST_MOUNT) {
        return Ok(ValidatedOpenTarget::RenkuPath(renku_path));
    }

    if (target == "/boot" || target.starts_with("/boot/"))
        && !target.split('/').any(|seg| seg == "..")
    {
        return Ok(ValidatedOpenTarget::RenkuPath(target.to_owned()));
    }

    Err(format!(
        "unsupported open target '{target}': expected http(s)://, mailto:, or a path under /mnt/boot"
    ))
}

/// Translate `/mnt/boot/...` path arguments to RenkuOS `/boot/...` paths when invoking
/// host commands via `renku-run`. Non-`/mnt/boot` arguments pass through unchanged.
#[must_use]
pub fn translate_host_arg(arg: &str) -> String {
    if let Some(renku_path) = linux_to_renku_path(arg, DEFAULT_HOST_MOUNT) {
        renku_path
    } else {
        arg.to_owned()
    }
}

/// Encode an `AudioStreamHeader` (12 bytes: magic + sample_rate + channels + bits_per_sample).
pub fn write_audio_header<W: Write>(w: &mut W, hdr: &AudioStreamHeader) -> io::Result<()> {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&AUDIO_MAGIC);
    buf[4..8].copy_from_slice(&hdr.sample_rate.to_le_bytes());
    buf[8..10].copy_from_slice(&hdr.channels.to_le_bytes());
    buf[10..12].copy_from_slice(&hdr.bits_per_sample.to_le_bytes());
    w.write_all(&buf)?;
    w.flush()
}

/// Decode and validate an `AudioStreamHeader`.
pub fn read_audio_header<R: Read>(r: &mut R) -> io::Result<AudioStreamHeader> {
    let mut buf = [0u8; 12];
    r.read_exact(&mut buf)?;
    if buf[0..4] != AUDIO_MAGIC {
        return Err(invalid_data("invalid audio stream magic"));
    }
    let sample_rate = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let channels = u16::from_le_bytes(buf[8..10].try_into().unwrap());
    let bits_per_sample = u16::from_le_bytes(buf[10..12].try_into().unwrap());
    if !(8_000..=192_000).contains(&sample_rate)
        || !(1..=2).contains(&channels)
        || bits_per_sample != 16
    {
        return Err(invalid_data(format!(
            "unsupported audio format: {sample_rate} Hz, {channels} ch, {bits_per_sample}-bit"
        )));
    }
    Ok(AudioStreamHeader {
        sample_rate,
        channels,
        bits_per_sample,
    })
}

/// Write a PCM audio chunk (`len == 0` signals clean end-of-stream).
pub fn write_audio_chunk<W: Write>(w: &mut W, pcm: &[u8]) -> io::Result<()> {
    if pcm.len() > MAX_AUDIO_CHUNK_LEN {
        return Err(invalid_data("audio chunk exceeds MAX_AUDIO_CHUNK_LEN"));
    }
    let len = pcm.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    if !pcm.is_empty() {
        w.write_all(pcm)?;
    }
    Ok(())
}

/// Read the next PCM audio chunk (`Ok(None)` on EOF or 0-length end marker).
pub fn read_audio_chunk<R: Read>(r: &mut R, out: &mut Vec<u8>) -> io::Result<Option<usize>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_AUDIO_CHUNK_LEN {
        return Err(invalid_data(format!(
            "audio chunk length {len} exceeds MAX_AUDIO_CHUNK_LEN"
        )));
    }
    out.resize(len, 0);
    r.read_exact(out)?;
    Ok(Some(len))
}

/// Video stream header sent once at the start of a `VirtIO-Vsock` port `20003` connection
/// (host webcam -> Linux guest V4L2 loopback).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoStreamHeader {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub fourcc: u32,
}

impl Default for VideoStreamHeader {
    fn default() -> Self {
        Self {
            width: VIDEO_DEFAULT_WIDTH,
            height: VIDEO_DEFAULT_HEIGHT,
            fps: VIDEO_DEFAULT_FPS,
            fourcc: VIDEO_FOURCC_YUYV,
        }
    }
}

/// Write a `VideoStreamHeader` (`RSLV` + width/height/fps/fourcc LE).
pub fn write_video_header<W: Write>(w: &mut W, h: &VideoStreamHeader) -> io::Result<()> {
    let mut buf = [0u8; 20];
    buf[0..4].copy_from_slice(&VIDEO_MAGIC);
    buf[4..8].copy_from_slice(&h.width.to_le_bytes());
    buf[8..12].copy_from_slice(&h.height.to_le_bytes());
    buf[12..16].copy_from_slice(&h.fps.to_le_bytes());
    buf[16..20].copy_from_slice(&h.fourcc.to_le_bytes());
    w.write_all(&buf)?;
    w.flush()
}

/// Read and validate a `VideoStreamHeader`.
pub fn read_video_header<R: Read>(r: &mut R) -> io::Result<VideoStreamHeader> {
    let mut buf = [0u8; 20];
    r.read_exact(&mut buf)?;
    if buf[0..4] != VIDEO_MAGIC {
        return Err(invalid_data("invalid video stream magic"));
    }
    let width = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let height = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    let fps = u32::from_le_bytes(buf[12..16].try_into().unwrap());
    let fourcc = u32::from_le_bytes(buf[16..20].try_into().unwrap());
    if width == 0
        || height == 0
        || width > MAX_VIDEO_WIDTH
        || height > MAX_VIDEO_HEIGHT
        || !width.is_multiple_of(2)
        || fps == 0
        || fps > 120
        || fourcc != VIDEO_FOURCC_YUYV
    {
        return Err(invalid_data(format!(
            "unsupported video format: {width}x{height}@{fps} fourcc=0x{fourcc:08x}"
        )));
    }
    Ok(VideoStreamHeader {
        width,
        height,
        fps,
        fourcc,
    })
}

/// Write a raw video frame (`len == 0` signals clean end-of-stream).
pub fn write_video_frame<W: Write>(w: &mut W, frame: &[u8]) -> io::Result<()> {
    if frame.len() > MAX_VIDEO_FRAME_LEN {
        return Err(invalid_data("video frame exceeds MAX_VIDEO_FRAME_LEN"));
    }
    let len = frame.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    if !frame.is_empty() {
        w.write_all(frame)?;
    }
    Ok(())
}

/// Read the next video frame (`Ok(None)` on EOF or 0-length end marker).
pub fn read_video_frame<R: Read>(r: &mut R, out: &mut Vec<u8>) -> io::Result<Option<usize>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_VIDEO_FRAME_LEN {
        return Err(invalid_data(format!(
            "video frame length {len} exceeds MAX_VIDEO_FRAME_LEN"
        )));
    }
    out.resize(len, 0);
    r.read_exact(out)?;
    Ok(Some(len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_interop_request_and_response_roundtrip() {
        let reqs = vec![
            InteropRequest::Open {
                target: "https://renkuos.org".into(),
            },
            InteropRequest::Run {
                program: "StyledEdit".into(),
                args: vec!["/mnt/boot/home/notes.txt".into()],
                cwd: "/mnt/boot/home".into(),
            },
            InteropRequest::ClipGet,
            InteropRequest::ClipSet {
                text: "hello RenkuOS".into(),
            },
        ];
        for req in &reqs {
            let mut wire = Vec::new();
            write_interop_request(&mut wire, req).unwrap();
            let decoded = read_interop_request(&mut Cursor::new(wire))
                .unwrap()
                .unwrap();
            assert_eq!(&decoded, req);
        }

        let resps = vec![
            InteropResponse::Ok {
                message: "opened".into(),
            },
            InteropResponse::Error {
                message: "denied".into(),
            },
            InteropResponse::RunResult {
                exit_code: 0,
                stdout: b"out".to_vec(),
                stderr: b"err".to_vec(),
            },
            InteropResponse::ClipData {
                text: "clipboard".into(),
            },
        ];
        for resp in &resps {
            let mut wire = Vec::new();
            write_interop_response(&mut wire, resp).unwrap();
            let decoded = read_interop_response(&mut Cursor::new(wire))
                .unwrap()
                .unwrap();
            assert_eq!(&decoded, resp);
        }
    }

    #[test]
    fn test_validate_open_target_urls_paths_and_security_rejections() {
        assert_eq!(
            validate_open_target("https://renkuos.org/docs").unwrap(),
            ValidatedOpenTarget::Url("https://renkuos.org/docs".into())
        );
        assert_eq!(
            validate_open_target("mailto:dev@renkuos.org").unwrap(),
            ValidatedOpenTarget::Url("mailto:dev@renkuos.org".into())
        );
        assert_eq!(
            validate_open_target("/mnt/boot/home/notes.txt").unwrap(),
            ValidatedOpenTarget::RenkuPath("/boot/home/notes.txt".into())
        );
        assert_eq!(
            validate_open_target("/boot/home/Desktop").unwrap(),
            ValidatedOpenTarget::RenkuPath("/boot/home/Desktop".into())
        );

        // Security rejections: path traversal, option injection, control chars, non-shared paths, javascript:
        assert!(validate_open_target("/mnt/boot/home/../../etc/passwd").is_err());
        assert!(validate_open_target("/boot/home/../system").is_err());
        assert!(validate_open_target("--help").is_err());
        assert!(validate_open_target("https://renkuos.org\nfoo").is_err());
        assert!(validate_open_target("javascript:alert(1)").is_err());
        assert!(validate_open_target("/etc/shadow").is_err());
    }

    #[test]
    fn test_audio_header_and_chunk_roundtrip_and_bounds() {
        let mut wire = Vec::new();
        let hdr = AudioStreamHeader::default();
        write_audio_header(&mut wire, &hdr).unwrap();
        write_audio_chunk(&mut wire, &[1, 2, 3, 4]).unwrap();
        write_audio_chunk(&mut wire, &[]).unwrap();

        let mut cur = Cursor::new(wire);
        assert_eq!(read_audio_header(&mut cur).unwrap(), hdr);
        let mut buf = Vec::new();
        assert_eq!(read_audio_chunk(&mut cur, &mut buf).unwrap(), Some(4));
        assert_eq!(buf, vec![1, 2, 3, 4]);
        assert_eq!(read_audio_chunk(&mut cur, &mut buf).unwrap(), None);

        // Oversized chunk rejected
        let mut bad = Vec::new();
        bad.extend_from_slice(&((MAX_AUDIO_CHUNK_LEN as u32) + 1).to_le_bytes());
        assert!(read_audio_chunk(&mut Cursor::new(bad), &mut buf).is_err());
    }

    #[test]
    fn test_video_header_and_frame_roundtrip_and_bounds() {
        let mut wire = Vec::new();
        let hdr = VideoStreamHeader {
            width: 1280,
            height: 720,
            fps: 30,
            fourcc: VIDEO_FOURCC_YUYV,
        };
        write_video_header(&mut wire, &hdr).unwrap();
        write_video_frame(&mut wire, &[0x80, 0x10, 0x80, 0x20]).unwrap();
        write_video_frame(&mut wire, &[]).unwrap();

        let mut cur = Cursor::new(wire);
        assert_eq!(read_video_header(&mut cur).unwrap(), hdr);
        let mut buf = Vec::new();
        assert_eq!(read_video_frame(&mut cur, &mut buf).unwrap(), Some(4));
        assert_eq!(buf, vec![0x80, 0x10, 0x80, 0x20]);
        assert_eq!(read_video_frame(&mut cur, &mut buf).unwrap(), None);

        // Odd width and oversized frame rejected
        let mut bad_hdr = Vec::new();
        write_video_header(
            &mut bad_hdr,
            &VideoStreamHeader {
                width: 641,
                height: 480,
                fps: 30,
                fourcc: VIDEO_FOURCC_YUYV,
            },
        )
        .unwrap();
        assert!(read_video_header(&mut Cursor::new(bad_hdr)).is_err());

        let mut bad_len = Vec::new();
        bad_len.extend_from_slice(&((MAX_VIDEO_FRAME_LEN as u32) + 1).to_le_bytes());
        assert!(read_video_frame(&mut Cursor::new(bad_len), &mut buf).is_err());
    }
}
