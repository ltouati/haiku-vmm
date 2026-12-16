// SPDX-License-Identifier: MIT
//! Guest-side RenkuOS/Haiku interop multi-call shims (`haiku-open`/`xdg-open`,
//! `haiku-run`/`renku-run`, `rsl-clip`/`wl-copy`/`wl-paste`, `rsl-audio-play`)
//! communicating with the Haiku host over `AF_VSOCK (VMADDR_CID_HOST, 20001/20002)`.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use rsl_proto::interop::{
    AUDIO_BITS_PER_SAMPLE, AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AudioStreamHeader,
    DEFAULT_AUDIO_PORT, DEFAULT_INTEROP_PORT, InteropRequest, InteropResponse, MAX_AUDIO_CHUNK_LEN,
    MAX_CLIP_LEN, read_interop_response, write_audio_chunk, write_audio_header,
    write_interop_request,
};

#[cfg(target_os = "linux")]
const VMADDR_CID_HOST: u32 = 2;

/// Connect to the Haiku host over `AF_VSOCK` (`VMADDR_CID_HOST`, `port`).
#[cfg(target_os = "linux")]
fn connect_host_vsock(port: u32) -> io::Result<std::fs::File> {
    use std::os::unix::io::FromRawFd;

    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_port = port;
    addr.svm_cid = VMADDR_CID_HOST;
    let rc = unsafe {
        libc::connect(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(not(target_os = "linux"))]
fn connect_host_vsock(_port: u32) -> io::Result<std::fs::File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_VSOCK client requires Linux guest",
    ))
}

fn send_interop(req: &InteropRequest) -> io::Result<InteropResponse> {
    let mut stream = connect_host_vsock(DEFAULT_INTEROP_PORT)?;
    write_interop_request(&mut stream, req)?;
    read_interop_response(&mut stream)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "host closed interop socket"))
}

/// If `rsl-agent` was invoked via one of its multi-call interop symlink names
/// (`haiku-open`, `renku-open`, `xdg-open`, `haiku-run`, `renku-run`, `rsl-clip`,
/// `wl-copy`, `wl-paste`, `rsl-audio-play`), execute that command and return `Some(exit_code)`.
#[must_use]
pub fn maybe_dispatch_multicall(args: &[String]) -> Option<i32> {
    let prog = args.first()?;
    let base = Path::new(prog).file_name()?.to_str()?;
    let rest = &args[1..];
    match base {
        "haiku-open" | "renku-open" | "xdg-open" => Some(cmd_open(rest)),
        "haiku-run" | "renku-run" => Some(cmd_run(rest)),
        "rsl-clip" => Some(cmd_clip(rest)),
        "wl-copy" => Some(cmd_wl_copy(rest)),
        "wl-paste" => Some(cmd_wl_paste(rest)),
        "rsl-audio-play" => Some(cmd_audio_play(rest)),
        _ => None,
    }
}

fn cmd_open(args: &[String]) -> i32 {
    let Some(raw) = args.first() else {
        eprintln!("Usage: haiku-open <url | /mnt/boot/...>");
        return 2;
    };
    // Resolve relative paths under `/mnt/boot` to absolute paths before sending.
    let target = if !raw.contains("://") && !raw.starts_with("mailto:") && !raw.starts_with('/') {
        env::current_dir()
            .map(|d| d.join(raw).to_string_lossy().into_owned())
            .unwrap_or_else(|_| raw.clone())
    } else {
        raw.clone()
    };
    match send_interop(&InteropRequest::Open { target }) {
        Ok(InteropResponse::Ok { .. }) => 0,
        Ok(InteropResponse::Error { message }) => {
            eprintln!("haiku-open: {message}");
            1
        }
        Ok(other) => {
            eprintln!("haiku-open: unexpected reply {other:?}");
            1
        }
        Err(e) => {
            eprintln!("haiku-open: failed to contact host ({e})");
            1
        }
    }
}

fn cmd_run(args: &[String]) -> i32 {
    let Some((program, rest)) = args.split_first() else {
        eprintln!("Usage: haiku-run <host-command> [args...]");
        return 2;
    };
    let cwd = env::current_dir()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    match send_interop(&InteropRequest::Run {
        program: program.clone(),
        args: rest.to_vec(),
        cwd,
    }) {
        Ok(InteropResponse::RunResult {
            exit_code,
            stdout,
            stderr,
        }) => {
            let _ = io::stdout().write_all(&stdout);
            let _ = io::stderr().write_all(&stderr);
            exit_code
        }
        Ok(InteropResponse::Error { message }) => {
            eprintln!("haiku-run: {message}");
            1
        }
        Ok(other) => {
            eprintln!("haiku-run: unexpected reply {other:?}");
            1
        }
        Err(e) => {
            eprintln!("haiku-run: failed to contact host ({e})");
            1
        }
    }
}

fn read_stdin_bounded(limit: usize) -> io::Result<String> {
    let mut buf = Vec::new();
    io::stdin().take((limit + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > limit {
        buf.truncate(limit);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn cmd_clip(args: &[String]) -> i32 {
    if matches!(args.first().map(String::as_str), Some("-o" | "--get" | "get")) {
        return cmd_wl_paste(&[]);
    }
    if matches!(args.first().map(String::as_str), Some("-c" | "--clear")) {
        return send_clip_set(String::new());
    }
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        println!("Usage: rsl-clip [-o|--get | -c|--clear | <text> | < stdin]");
        return 0;
    }
    cmd_wl_copy(args)
}

fn send_clip_set(text: String) -> i32 {
    match send_interop(&InteropRequest::ClipSet { text }) {
        Ok(InteropResponse::Ok { .. }) => 0,
        Ok(InteropResponse::Error { message }) => {
            eprintln!("rsl-clip: {message}");
            1
        }
        Ok(_) => 1,
        Err(e) => {
            eprintln!("rsl-clip: failed to contact host ({e})");
            1
        }
    }
}

fn cmd_wl_copy(args: &[String]) -> i32 {
    // Skip common wl-copy flags (`-n`, `--clear`, `-t <mime>`, `--`).
    let mut text_parts = Vec::new();
    let mut i = 0;
    let mut end_of_opts = false;
    while i < args.len() {
        if end_of_opts {
            text_parts.push(args[i].as_str());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => {
                end_of_opts = true;
                i += 1;
            }
            "-c" | "--clear" => return send_clip_set(String::new()),
            "-t" | "--type" => {
                i += 2;
            }
            "-n" | "--trim-newline" | "-p" | "--primary" | "-f" | "--foreground" => {
                i += 1;
            }
            other => {
                text_parts.push(other);
                i += 1;
            }
        }
    }
    let text = if !text_parts.is_empty() {
        text_parts.join(" ")
    } else {
        match read_stdin_bounded(MAX_CLIP_LEN) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("rsl-clip: failed reading stdin: {e}");
                return 1;
            }
        }
    };
    send_clip_set(text)
}

fn cmd_wl_paste(args: &[String]) -> i32 {
    let no_newline = args.iter().any(|a| a == "-n" || a == "--no-newline");
    match send_interop(&InteropRequest::ClipGet) {
        Ok(InteropResponse::ClipData { text }) => {
            let _ = io::stdout().write_all(text.as_bytes());
            if !no_newline && !text.is_empty() && !text.ends_with('\n') {
                let _ = io::stdout().write_all(b"\n");
            }
            0
        }
        Ok(InteropResponse::Error { message }) => {
            eprintln!("rsl-clip: {message}");
            1
        }
        Ok(_) => 1,
        Err(e) => {
            eprintln!("rsl-clip: failed to contact host ({e})");
            1
        }
    }
}

/// Parse a minimal RIFF/WAVE header (if present) and return `(AudioStreamHeader, data_offset)`.
pub fn parse_wav_prefix(buf: &[u8]) -> Option<(AudioStreamHeader, usize)> {
    if buf.len() < 44 || &buf[0..4] != b"RIFF" || &buf[8..12] != b"WAVE" {
        return None;
    }
    let mut pos = 12usize;
    let mut sample_rate = AUDIO_SAMPLE_RATE;
    let mut channels = AUDIO_CHANNELS;
    let mut bits = AUDIO_BITS_PER_SAMPLE;
    while pos + 8 <= buf.len() {
        let id = &buf[pos..pos + 4];
        let size = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().ok()?) as usize;
        let data_start = pos + 8;
        if id == b"fmt " && size >= 16 && data_start + 16 <= buf.len() {
            let audio_fmt = u16::from_le_bytes(buf[data_start..data_start + 2].try_into().ok()?);
            if audio_fmt != 1 {
                return None; // Only uncompressed PCM
            }
            channels = u16::from_le_bytes(buf[data_start + 2..data_start + 4].try_into().ok()?);
            sample_rate = u32::from_le_bytes(buf[data_start + 4..data_start + 8].try_into().ok()?);
            bits = u16::from_le_bytes(buf[data_start + 14..data_start + 16].try_into().ok()?);
        } else if id == b"data" {
            if !(8_000..=192_000).contains(&sample_rate)
                || !(1..=2).contains(&channels)
                || bits != 16
            {
                return None;
            }
            return Some((
                AudioStreamHeader {
                    sample_rate,
                    channels,
                    bits_per_sample: bits,
                },
                data_start,
            ));
        }
        pos = data_start.saturating_add(size.saturating_add(size & 1));
    }
    None
}

fn cmd_audio_play(args: &[String]) -> i32 {
    let mut reader: Box<dyn Read> = match args.first() {
        Some(path) if path != "-" => match fs::File::open(path) {
            Ok(f) => Box::new(f),
            Err(e) => {
                eprintln!("rsl-audio-play: cannot open '{path}': {e}");
                return 1;
            }
        },
        _ => Box::new(io::stdin()),
    };

    let mut first_buf = vec![0u8; 4096];
    let first_n = match reader.read(&mut first_buf) {
        Ok(0) => return 0,
        Ok(n) => n,
        Err(e) => {
            eprintln!("rsl-audio-play: read failed: {e}");
            return 1;
        }
    };

    let (hdr, pcm_start) = match parse_wav_prefix(&first_buf[..first_n]) {
        Some((h, off)) => (h, off),
        None => (AudioStreamHeader::default(), 0),
    };

    let mut stream = match connect_host_vsock(DEFAULT_AUDIO_PORT) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rsl-audio-play: failed to connect to host audio bridge ({e})");
            return 1;
        }
    };

    if let Err(e) = write_audio_header(&mut stream, &hdr) {
        eprintln!("rsl-audio-play: header write failed: {e}");
        return 1;
    }
    if pcm_start < first_n
        && let Err(e) = write_audio_chunk(&mut stream, &first_buf[pcm_start..first_n])
    {
        eprintln!("rsl-audio-play: write failed: {e}");
        return 1;
    }

    let mut chunk = vec![0u8; MAX_AUDIO_CHUNK_LEN.min(8192)];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if write_audio_chunk(&mut stream, &chunk[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = write_audio_chunk(&mut stream, &[]);
    0
}

/// Install multi-call interop symlinks in `/usr/local/bin` and configure default ALSA routing
/// to `rsl-audio-play` (best-effort on guest boot).
pub fn install_guest_interop_shims(agent_path: &Path) {
    let bin_dir = Path::new("/usr/local/bin");
    let _ = fs::create_dir_all(bin_dir);

    let always_links = [
        "haiku-open",
        "renku-open",
        "haiku-run",
        "renku-run",
        "rsl-clip",
        "rsl-audio-play",
    ];
    for name in always_links {
        let link = bin_dir.join(name);
        let _ = fs::remove_file(&link);
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(agent_path, &link);
    }

    // Only provide fallback shims for standard Linux desktop tools if not already installed.
    for fallback in ["xdg-open", "wl-copy", "wl-paste"] {
        let link = bin_dir.join(fallback);
        let usr_bin = Path::new("/usr/bin").join(fallback);
        if !link.exists() && !usr_bin.exists() {
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink(agent_path, &link);
        }
    }

    // Route ALSA default PCM to Haiku host BSoundPlayer if /etc/asound.conf is absent.
    let asound = Path::new("/etc/asound.conf");
    if !asound.exists() {
        let conf = "# Auto-generated by rsl-agent for RenkuOS/Haiku Media Kit audio playback\n\
pcm.!default {\n\
    type file\n\
    slave.pcm \"null\"\n\
    format S16_LE\n\
    rate 48000\n\
    channels 2\n\
    file \"|/usr/local/bin/rsl-audio-play\"\n\
}\n";
        let _ = fs::write(asound, conf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_wav_prefix_pcm_and_raw_fallback() {
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&40u32.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
        wav.extend_from_slice(&2u16.to_le_bytes()); // stereo
        wav.extend_from_slice(&44_100u32.to_le_bytes()); // 44.1 kHz
        wav.extend_from_slice(&(44_100u32 * 4).to_le_bytes());
        wav.extend_from_slice(&4u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&4u32.to_le_bytes());
        wav.extend_from_slice(&[1, 2, 3, 4]);

        let (hdr, off) = parse_wav_prefix(&wav).unwrap();
        assert_eq!(hdr.sample_rate, 44_100);
        assert_eq!(hdr.channels, 2);
        assert_eq!(hdr.bits_per_sample, 16);
        assert_eq!(off, 44);

        assert!(parse_wav_prefix(&[0u8; 64]).is_none());

        // Malformed sample rate (0 Hz) must be rejected rather than forwarded to host.
        let mut bad_wav = wav.clone();
        bad_wav[24..28].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_wav_prefix(&bad_wav).is_none());
    }
}
