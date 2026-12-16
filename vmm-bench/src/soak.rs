// SPDX-License-Identifier: MIT
//! Combined concurrent multi-subsystem soak stress test (CPU + Disk + FS + Network).

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::stats::{Rng64, crc32c, pin_thread_to_cpu, sha256};

pub struct SoakConfig {
    pub duration_secs: f64,
    pub threads: usize,
    pub disk_path: Option<PathBuf>,
    pub fs_dir: Option<PathBuf>,
    pub net_target: Option<String>,
}

pub struct SoakResult {
    pub elapsed_secs: f64,
    pub cpu_blocks_hashed: u64,
    pub disk_verified_ops: u64,
    pub fs_ops: u64,
    pub net_roundtrips: u64,
    pub errors: u64,
}

impl SoakResult {
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"suite\": \"soak\",");
        let _ = writeln!(out, "  \"elapsed_secs\": {:.3},", self.elapsed_secs);
        let _ = writeln!(out, "  \"cpu_blocks_hashed\": {},", self.cpu_blocks_hashed);
        let _ = writeln!(out, "  \"disk_verified_ops\": {},", self.disk_verified_ops);
        let _ = writeln!(out, "  \"fs_ops\": {},", self.fs_ops);
        let _ = writeln!(out, "  \"net_roundtrips\": {},", self.net_roundtrips);
        let _ = writeln!(out, "  \"errors\": {}", self.errors);
        let _ = write!(out, "}}");
        out
    }
}

pub fn run(cfg: &SoakConfig) -> SoakResult {
    let stop = Arc::new(AtomicBool::new(false));
    let cpu_ops = Arc::new(AtomicU64::new(0));
    let disk_ops = Arc::new(AtomicU64::new(0));
    let fs_ops = Arc::new(AtomicU64::new(0));
    let net_ops = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    let cpu_workers = cfg.threads.max(1);
    for tid in 0..cpu_workers {
        let stop_c = stop.clone();
        let ops_c = cpu_ops.clone();
        handles.push(thread::spawn(move || {
            pin_thread_to_cpu(tid);
            let mut buf = vec![0x42u8; 32 * 1024];
            let mut local = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                let d = sha256(&buf);
                buf[0] ^= d[0];
                local += 1;
            }
            ops_c.fetch_add(local, Ordering::Relaxed);
        }));
    }

    if let Some(disk_path) = cfg.disk_path.clone() {
        let stop_c = stop.clone();
        let ops_c = disk_ops.clone();
        let err_c = errors.clone();
        handles.push(thread::spawn(move || {
            let Ok(file) = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&disk_path)
            else {
                err_c.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let span = 8 * 1024 * 1024u64;
            let _ = file.set_len(span);
            let blocks = span / 4096;
            let mut rng = Rng64::new(0x50A4_D15C);
            let mut wbuf = vec![0u8; 4096];
            let mut rbuf = vec![0u8; 4096];
            let mut local = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                let blk = rng.next_u64() % blocks;
                rng.fill_bytes(&mut wbuf[..4092]);
                let csum = crc32c(&wbuf[..4092]);
                wbuf[4092..4096].copy_from_slice(&csum.to_le_bytes());
                let off = blk * 4096;
                if file.write_all_at(&wbuf, off).is_err() || file.read_exact_at(&mut rbuf, off).is_err()
                {
                    err_c.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                let stored = u32::from_le_bytes(rbuf[4092..4096].try_into().unwrap());
                if stored != crc32c(&rbuf[..4092]) || rbuf != wbuf {
                    err_c.fetch_add(1, Ordering::Relaxed);
                }
                local += 1;
                if local.is_multiple_of(128) {
                    let _ = file.sync_data();
                }
            }
            ops_c.fetch_add(local, Ordering::Relaxed);
        }));
    }

    if let Some(fs_dir) = cfg.fs_dir.clone() {
        let stop_c = stop.clone();
        let ops_c = fs_ops.clone();
        let err_c = errors.clone();
        handles.push(thread::spawn(move || {
            let work = fs_dir.join(format!("vmm_bench_soak_{}", std::process::id()));
            if fs::create_dir_all(&work).is_err() {
                err_c.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let payload = vec![0xCDu8; 4096];
            let mut rbuf = vec![0u8; 4096];
            let mut local = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                let p1 = work.join(format!("s_{}.tmp", local % 64));
                let p2 = work.join(format!("s_{}.dat", local % 64));
                let ok = File::create(&p1)
                    .and_then(|mut f| f.write_all(&payload))
                    .and_then(|()| fs::rename(&p1, &p2))
                    .and_then(|()| File::open(&p2))
                    .and_then(|mut f| f.read_exact(&mut rbuf))
                    .and_then(|()| fs::remove_file(&p2))
                    .is_ok();
                if !ok || rbuf != payload {
                    err_c.fetch_add(1, Ordering::Relaxed);
                }
                local += 1;
            }
            let _ = fs::remove_dir_all(&work);
            ops_c.fetch_add(local, Ordering::Relaxed);
        }));
    }

    if let Some(target) = cfg.net_target.clone() {
        let stop_c = stop.clone();
        let ops_c = net_ops.clone();
        let err_c = errors.clone();
        handles.push(thread::spawn(move || {
            let Ok(addr) = target.parse::<SocketAddr>() else {
                err_c.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(10)) else {
                err_c.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut hdr = [0u8; 9];
            hdr[0] = 3; // OP_RR
            hdr[1..9].copy_from_slice(&512u64.to_le_bytes());
            if stream.write_all(&hdr).is_err() {
                err_c.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let send = [0x99u8; 512];
            let mut recv = [0u8; 512];
            let mut local = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                if stream.write_all(&send).is_err() || stream.read_exact(&mut recv).is_err() {
                    err_c.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                if recv != send {
                    err_c.fetch_add(1, Ordering::Relaxed);
                }
                local += 1;
            }
            ops_c.fetch_add(local, Ordering::Relaxed);
        }));
    }

    let start = Instant::now();
    thread::sleep(Duration::from_secs_f64(cfg.duration_secs.max(0.5)));
    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }

    SoakResult {
        elapsed_secs: start.elapsed().as_secs_f64(),
        cpu_blocks_hashed: cpu_ops.load(Ordering::Relaxed),
        disk_verified_ops: disk_ops.load(Ordering::Relaxed),
        fs_ops: fs_ops.load(Ordering::Relaxed),
        net_roundtrips: net_ops.load(Ordering::Relaxed),
        errors: errors.load(Ordering::Relaxed),
    }
}
