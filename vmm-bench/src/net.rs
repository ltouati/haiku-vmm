// SPDX-License-Identifier: MIT
//! Network (VirtIO-Net User NAT / TAP) and VirtIO-Vsock streaming & latency benchmarks.
//!
//! Framing protocol (shared across TCP and Vsock):
//! - Request header: 9 bytes = [op: u8, length: u64 LE]
//!   - op 1 (BULK_TX): client writes `length` bytes; server replies with [received: u64 LE, crc32c: u32 LE] (12 bytes)
//!   - op 2 (BULK_RX): server writes `length` deterministic bytes; client verifies received length
//!   - op 3 (RR):      client loops writing `length` bytes and reading `length` echoed bytes until EOF

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::stats::{LatencyRecorder, LatencySummary, Rng64, crc32c, json_escape};

const OP_BULK_TX: u8 = 1;
const OP_BULK_RX: u8 = 2;
const OP_RR: u8 = 3;

const IO_BUF_SIZE: usize = 64 * 1024;

fn handle_stream<S: Read + Write>(mut stream: S) {
    let mut hdr = [0u8; 9];
    if stream.read_exact(&mut hdr).is_err() {
        return;
    }
    let op = hdr[0];
    let len = u64::from_le_bytes(hdr[1..9].try_into().unwrap());
    let mut buf = vec![0u8; IO_BUF_SIZE];

    match op {
        OP_BULK_TX => {
            let mut rem = len;
            let mut total = 0u64;
            let mut crc_acc = 0u32;
            while rem > 0 {
                let want = (rem as usize).min(buf.len());
                match stream.read(&mut buf[..want]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        crc_acc ^= crc32c(&buf[..n]);
                        total += n as u64;
                        rem -= n as u64;
                    }
                }
            }
            let mut resp = [0u8; 12];
            resp[0..8].copy_from_slice(&total.to_le_bytes());
            resp[8..12].copy_from_slice(&crc_acc.to_le_bytes());
            let _ = stream.write_all(&resp);
            let _ = stream.flush();
        }
        OP_BULK_RX => {
            let mut rng = Rng64::new(0xBEEF_1234);
            rng.fill_bytes(&mut buf);
            let mut rem = len;
            while rem > 0 {
                let send = (rem as usize).min(buf.len());
                if stream.write_all(&buf[..send]).is_err() {
                    break;
                }
                rem -= send as u64;
            }
            let _ = stream.flush();
        }
        OP_RR => {
            let msg_len = (len as usize).clamp(1, IO_BUF_SIZE);
            let mut msg = vec![0u8; msg_len];
            loop {
                if stream.read_exact(&mut msg).is_err() {
                    break;
                }
                if stream.write_all(&msg).is_err() {
                    break;
                }
            }
        }
        _ => {}
    }
}

/// Start TCP (and optional UDP + Linux AF_VSOCK) benchmark echo/sink server.
pub fn serve(bind_tcp: &str, udp_bind: Option<&str>, vsock_port: Option<u32>) -> io::Result<()> {
    if let Some(udp_addr) = udp_bind {
        let sock = UdpSocket::bind(udp_addr)?;
        eprintln!("vmm-bench net-server: UDP listening on {udp_addr}");
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                    let _ = sock.send_to(&buf[..n], peer);
                }
            }
        });
    }

    if let Some(vport) = vsock_port {
        #[cfg(target_os = "linux")]
        {
            spawn_vsock_server(vport)?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = vport;
            eprintln!("vmm-bench net-server: --vsock-port is only supported on Linux guests");
        }
    }

    let listener = TcpListener::bind(bind_tcp)?;
    eprintln!("vmm-bench net-server: TCP listening on {bind_tcp}");
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                thread::spawn(move || handle_stream(stream));
            }
            Err(e) => {
                eprintln!("vmm-bench net-server accept error: {e}");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn spawn_vsock_server(port: u32) -> io::Result<()> {
    use std::os::unix::io::FromRawFd;

    const AF_VSOCK: libc::c_int = 40;
    const VMADDR_CID_ANY: u32 = u32::MAX;

    #[repr(C)]
    struct SockAddrVm {
        svm_family: u16,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let addr = SockAddrVm {
        svm_family: AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_ANY,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    let rc = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if unsafe { libc::listen(fd, 64) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    eprintln!("vmm-bench net-server: AF_VSOCK listening on port {port}");
    thread::spawn(move || loop {
        let client_fd = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if client_fd < 0 {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        let file = unsafe { std::fs::File::from_raw_fd(client_fd) };
        thread::spawn(move || handle_stream(file));
    });
    Ok(())
}

fn do_bulk_tx<S: Read + Write>(mut stream: S, bytes: u64) -> io::Result<(f64, bool)> {
    let mut hdr = [0u8; 9];
    hdr[0] = OP_BULK_TX;
    hdr[1..9].copy_from_slice(&bytes.to_le_bytes());
    let mut buf = vec![0u8; IO_BUF_SIZE];
    let mut rng = Rng64::new(0x701_701);
    rng.fill_bytes(&mut buf);

    let start = Instant::now();
    stream.write_all(&hdr)?;
    let mut rem = bytes;
    while rem > 0 {
        let chunk = (rem as usize).min(buf.len());
        stream.write_all(&buf[..chunk])?;
        rem -= chunk as u64;
    }
    stream.flush()?;
    let mut resp = [0u8; 12];
    stream.read_exact(&mut resp)?;
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let recvd = u64::from_le_bytes(resp[0..8].try_into().unwrap());
    let mb_s = (recvd as f64 / (1024.0 * 1024.0)) / elapsed;
    Ok((mb_s, recvd == bytes))
}

fn do_bulk_rx<S: Read + Write>(mut stream: S, bytes: u64) -> io::Result<(f64, bool)> {
    let mut hdr = [0u8; 9];
    hdr[0] = OP_BULK_RX;
    hdr[1..9].copy_from_slice(&bytes.to_le_bytes());
    let mut buf = vec![0u8; IO_BUF_SIZE];

    let start = Instant::now();
    stream.write_all(&hdr)?;
    stream.flush()?;
    let mut got = 0u64;
    while got < bytes {
        let want = ((bytes - got) as usize).min(buf.len());
        let n = stream.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        got += n as u64;
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let mb_s = (got as f64 / (1024.0 * 1024.0)) / elapsed;
    Ok((mb_s, got == bytes))
}

fn do_rr<S: Read + Write>(
    mut stream: S,
    msg_size: usize,
    duration: Duration,
) -> io::Result<(f64, LatencySummary)> {
    let mut hdr = [0u8; 9];
    hdr[0] = OP_RR;
    hdr[1..9].copy_from_slice(&(msg_size as u64).to_le_bytes());
    stream.write_all(&hdr)?;
    stream.flush()?;

    let send_buf = vec![0x55u8; msg_size];
    let mut recv_buf = vec![0u8; msg_size];
    let mut rec = LatencyRecorder::new(32_768);
    let start = Instant::now();
    let mut ops = 0u64;
    while start.elapsed() < duration {
        let t0 = Instant::now();
        stream.write_all(&send_buf)?;
        stream.read_exact(&mut recv_buf)?;
        rec.record_ns(t0.elapsed().as_nanos() as u64);
        ops += 1;
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    Ok((ops as f64 / elapsed, rec.summarize()))
}

pub struct NetClientConfig {
    pub target: String,
    pub udp_target: Option<String>,
    pub streams: usize,
    pub bulk_mib: u64,
    pub duration_secs: f64,
    pub crr_conns: usize,
}

pub struct NetClientResult {
    pub target: String,
    pub streams: usize,
    pub bulk_tx_single_mb_s: f64,
    pub bulk_rx_single_mb_s: f64,
    pub bulk_tx_multi_mb_s: f64,
    pub bulk_rx_multi_mb_s: f64,
    pub tcp_rr_64b_ops_s: f64,
    pub tcp_rr_64b_latency: LatencySummary,
    pub tcp_rr_1k_ops_s: f64,
    pub tcp_rr_1k_latency: LatencySummary,
    pub tcp_crr_conns_per_sec: f64,
    pub tcp_crr_errors: u64,
    pub udp_64b_pps: f64,
    pub udp_64b_loss_pct: f64,
    pub udp_1400b_pps: f64,
    pub udp_1400b_loss_pct: f64,
    pub integrity_ok: bool,
}

impl NetClientResult {
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"suite\": \"net\",");
        let _ = writeln!(out, "  \"target\": {},", json_escape(&self.target));
        let _ = writeln!(out, "  \"streams\": {},", self.streams);
        let _ = writeln!(
            out,
            "  \"bulk_tx_single_mb_s\": {:.3},",
            self.bulk_tx_single_mb_s
        );
        let _ = writeln!(
            out,
            "  \"bulk_rx_single_mb_s\": {:.3},",
            self.bulk_rx_single_mb_s
        );
        let _ = writeln!(
            out,
            "  \"bulk_tx_multi_mb_s\": {:.3},",
            self.bulk_tx_multi_mb_s
        );
        let _ = writeln!(
            out,
            "  \"bulk_rx_multi_mb_s\": {:.3},",
            self.bulk_rx_multi_mb_s
        );
        let _ = writeln!(out, "  \"tcp_rr_64b_ops_s\": {:.2},", self.tcp_rr_64b_ops_s);
        let _ = writeln!(
            out,
            "  \"tcp_rr_64b_latency\": {},",
            self.tcp_rr_64b_latency.to_json()
        );
        let _ = writeln!(out, "  \"tcp_rr_1k_ops_s\": {:.2},", self.tcp_rr_1k_ops_s);
        let _ = writeln!(
            out,
            "  \"tcp_rr_1k_latency\": {},",
            self.tcp_rr_1k_latency.to_json()
        );
        let _ = writeln!(
            out,
            "  \"tcp_crr_conns_per_sec\": {:.2},",
            self.tcp_crr_conns_per_sec
        );
        let _ = writeln!(out, "  \"tcp_crr_errors\": {},", self.tcp_crr_errors);
        let _ = writeln!(out, "  \"udp_64b_pps\": {:.2},", self.udp_64b_pps);
        let _ = writeln!(out, "  \"udp_64b_loss_pct\": {:.3},", self.udp_64b_loss_pct);
        let _ = writeln!(out, "  \"udp_1400b_pps\": {:.2},", self.udp_1400b_pps);
        let _ = writeln!(out, "  \"udp_1400b_loss_pct\": {:.3},", self.udp_1400b_loss_pct);
        let _ = writeln!(out, "  \"integrity_ok\": {}", self.integrity_ok);
        let _ = write!(out, "}}");
        out
    }
}

fn connect_tcp(target: &str) -> io::Result<TcpStream> {
    let addr: SocketAddr = target
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
    Ok(s)
}

fn bench_udp_echo(target: &str, pkt_size: usize, duration: Duration) -> (f64, f64) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return (0.0, 100.0);
    };
    if sock.connect(target).is_err() {
        return (0.0, 100.0);
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));

    let mut tx = vec![0x33u8; pkt_size.max(8)];
    let mut rx = vec![0u8; pkt_size.max(8) + 64];
    let mut sent = 0u64;
    let mut recvd = 0u64;
    let start = Instant::now();
    while start.elapsed() < duration {
        tx[0..8].copy_from_slice(&sent.to_le_bytes());
        if sock.send(&tx).is_ok() {
            sent += 1;
            if sock.recv(&mut rx).is_ok() {
                recvd += 1;
            }
        }
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let loss = if sent > 0 {
        ((sent.saturating_sub(recvd)) as f64 * 100.0) / sent as f64
    } else {
        0.0
    };
    (recvd as f64 / elapsed, loss)
}

pub fn run_net_client(cfg: &NetClientConfig) -> io::Result<NetClientResult> {
    let bytes = cfg.bulk_mib.max(1) * 1024 * 1024;
    let phase = Duration::from_secs_f64((cfg.duration_secs / 4.0).clamp(0.3, 20.0));
    let mut integrity_ok = true;

    let (tx1, ok1) = do_bulk_tx(connect_tcp(&cfg.target)?, bytes)?;
    integrity_ok &= ok1;

    let (rx1, ok2) = do_bulk_rx(connect_tcp(&cfg.target)?, bytes)?;
    integrity_ok &= ok2;

    let streams = cfg.streams.max(1);
    let (tx_multi, rx_multi) = if streams == 1 {
        (tx1, rx1)
    } else {
        let per_stream = (bytes / streams as u64).max(256 * 1024);
        let t_tx = Instant::now();
        let ok_cnt = Arc::new(AtomicU64::new(0));
        let mut hs = Vec::with_capacity(streams);
        for _ in 0..streams {
            let tgt = cfg.target.clone();
            let ok_c = ok_cnt.clone();
            hs.push(thread::spawn(move || {
                if let Ok(s) = connect_tcp(&tgt)
                    && let Ok((_, ok)) = do_bulk_tx(s, per_stream)
                    && ok
                {
                    ok_c.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        for h in hs {
            let _ = h.join();
        }
        let tx_m = ((ok_cnt.load(Ordering::Relaxed) * per_stream) as f64 / (1024.0 * 1024.0))
            / t_tx.elapsed().as_secs_f64().max(1e-9);
        integrity_ok &= ok_cnt.load(Ordering::Relaxed) == streams as u64;

        let t_rx = Instant::now();
        let ok_cnt_r = Arc::new(AtomicU64::new(0));
        let mut hs_r = Vec::with_capacity(streams);
        for _ in 0..streams {
            let tgt = cfg.target.clone();
            let ok_c = ok_cnt_r.clone();
            hs_r.push(thread::spawn(move || {
                if let Ok(s) = connect_tcp(&tgt)
                    && let Ok((_, ok)) = do_bulk_rx(s, per_stream)
                    && ok
                {
                    ok_c.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        for h in hs_r {
            let _ = h.join();
        }
        let rx_m = ((ok_cnt_r.load(Ordering::Relaxed) * per_stream) as f64 / (1024.0 * 1024.0))
            / t_rx.elapsed().as_secs_f64().max(1e-9);
        integrity_ok &= ok_cnt_r.load(Ordering::Relaxed) == streams as u64;
        (tx_m, rx_m)
    };

    let (rr64_ops, rr64_lat) = do_rr(connect_tcp(&cfg.target)?, 64, phase)?;
    let (rr1k_ops, rr1k_lat) = do_rr(connect_tcp(&cfg.target)?, 1024, phase)?;

    // TCP_CRR: rapid connect + 64-byte echo + close
    let crr_target = cfg.crr_conns.max(1);
    let t_crr = Instant::now();
    let mut crr_ok = 0u64;
    let mut crr_err = 0u64;
    for _ in 0..crr_target {
        match connect_tcp(&cfg.target) {
            Ok(mut s) => {
                let mut hdr = [0u8; 9];
                hdr[0] = OP_RR;
                hdr[1..9].copy_from_slice(&64u64.to_le_bytes());
                let msg = [0x77u8; 64];
                let mut echo = [0u8; 64];
                if s.write_all(&hdr).is_ok()
                    && s.write_all(&msg).is_ok()
                    && s.read_exact(&mut echo).is_ok()
                {
                    crr_ok += 1;
                } else {
                    crr_err += 1;
                }
            }
            Err(_) => crr_err += 1,
        }
    }
    let crr_rate = crr_ok as f64 / t_crr.elapsed().as_secs_f64().max(1e-9);

    let (udp64_pps, udp64_loss, udp1400_pps, udp1400_loss) = if let Some(u) = &cfg.udp_target {
        let (p1, l1) = bench_udp_echo(u, 64, phase);
        let (p2, l2) = bench_udp_echo(u, 1400, phase);
        (p1, l1, p2, l2)
    } else {
        (0.0, 0.0, 0.0, 0.0)
    };

    Ok(NetClientResult {
        target: cfg.target.clone(),
        streams,
        bulk_tx_single_mb_s: tx1,
        bulk_rx_single_mb_s: rx1,
        bulk_tx_multi_mb_s: tx_multi,
        bulk_rx_multi_mb_s: rx_multi,
        tcp_rr_64b_ops_s: rr64_ops,
        tcp_rr_64b_latency: rr64_lat,
        tcp_rr_1k_ops_s: rr1k_ops,
        tcp_rr_1k_latency: rr1k_lat,
        tcp_crr_conns_per_sec: crr_rate,
        tcp_crr_errors: crr_err,
        udp_64b_pps: udp64_pps,
        udp_64b_loss_pct: udp64_loss,
        udp_1400b_pps: udp1400_pps,
        udp_1400b_loss_pct: udp1400_loss,
        integrity_ok,
    })
}

/// Host-side VirtIO-Vsock client speaking Firecracker `CONNECT <port>\n` -> `OK <host_port>\n`.
fn connect_vsock_uds(uds: &Path, port: u32) -> io::Result<UnixStream> {
    let mut s = UnixStream::connect(uds)?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    writeln!(s, "CONNECT {port}")?;
    s.flush()?;

    let mut line = Vec::with_capacity(32);
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b)?;
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
        if line.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vsock handshake line too long",
            ));
        }
    }
    let resp = String::from_utf8_lossy(&line);
    if !resp.starts_with("OK ") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("vsock CONNECT failed: {resp}"),
        ));
    }
    Ok(s)
}

pub struct VsockResult {
    pub uds: String,
    pub port: u32,
    pub bulk_tx_mb_s: f64,
    pub bulk_rx_mb_s: f64,
    pub rr_64b_ops_s: f64,
    pub rr_64b_latency: LatencySummary,
    pub rr_4k_ops_s: f64,
    pub rr_4k_latency: LatencySummary,
    pub integrity_ok: bool,
}

impl VsockResult {
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"suite\": \"vsock\",");
        let _ = writeln!(out, "  \"uds\": {},", json_escape(&self.uds));
        let _ = writeln!(out, "  \"port\": {},", self.port);
        let _ = writeln!(out, "  \"bulk_tx_mb_s\": {:.3},", self.bulk_tx_mb_s);
        let _ = writeln!(out, "  \"bulk_rx_mb_s\": {:.3},", self.bulk_rx_mb_s);
        let _ = writeln!(out, "  \"rr_64b_ops_s\": {:.2},", self.rr_64b_ops_s);
        let _ = writeln!(out, "  \"rr_64b_latency\": {},", self.rr_64b_latency.to_json());
        let _ = writeln!(out, "  \"rr_4k_ops_s\": {:.2},", self.rr_4k_ops_s);
        let _ = writeln!(out, "  \"rr_4k_latency\": {},", self.rr_4k_latency.to_json());
        let _ = writeln!(out, "  \"integrity_ok\": {}", self.integrity_ok);
        let _ = write!(out, "}}");
        out
    }
}

pub fn run_vsock_client(
    uds: &Path,
    port: u32,
    bulk_mib: u64,
    duration_secs: f64,
) -> io::Result<VsockResult> {
    let bytes = bulk_mib.max(1) * 1024 * 1024;
    let phase = Duration::from_secs_f64((duration_secs / 2.0).clamp(0.3, 20.0));

    let (tx_mb_s, ok1) = do_bulk_tx(connect_vsock_uds(uds, port)?, bytes)?;
    let (rx_mb_s, ok2) = do_bulk_rx(connect_vsock_uds(uds, port)?, bytes)?;
    let (rr64_ops, rr64_lat) = do_rr(connect_vsock_uds(uds, port)?, 64, phase)?;
    let (rr4k_ops, rr4k_lat) = do_rr(connect_vsock_uds(uds, port)?, 4096, phase)?;

    Ok(VsockResult {
        uds: uds.display().to_string(),
        port,
        bulk_tx_mb_s: tx_mb_s,
        bulk_rx_mb_s: rx_mb_s,
        rr_64b_ops_s: rr64_ops,
        rr_64b_latency: rr64_lat,
        rr_4k_ops_s: rr4k_ops,
        rr_4k_latency: rr4k_lat,
        integrity_ok: ok1 && ok2,
    })
}
