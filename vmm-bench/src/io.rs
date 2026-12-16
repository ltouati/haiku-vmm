// SPDX-License-Identifier: MIT
//! Low-level I/O, VM-exit rate, and cross-vCPU lock contention (head-of-line blocking) benchmarks.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::stats::{LatencyRecorder, LatencySummary, Rng64, available_cpus, pin_thread_to_cpu};

pub struct IoConfig {
    pub duration_secs: f64,
    pub bg_disk_path: Option<PathBuf>,
    pub bg_fs_dir: Option<PathBuf>,
    pub pio_port: u16,
    pub probe_pio: bool,
}

pub struct IoResult {
    pub pio_supported: bool,
    pub pio_port: u16,
    pub pio_single_exits_per_sec: f64,
    pub pio_single_latency: LatencySummary,
    pub pio_contended_exits_per_sec: f64,
    pub pio_contended_latency: LatencySummary,
    pub hol_baseline_probe_latency: LatencySummary,
    pub hol_under_io_probe_latency: LatencySummary,
    pub hol_p99_spike_ratio: f64,
    pub bg_io_ops_completed: u64,
}

impl IoResult {
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"suite\": \"io\",");
        let _ = writeln!(out, "  \"pio_supported\": {},", self.pio_supported);
        let _ = writeln!(out, "  \"pio_port\": {},", self.pio_port);
        let _ = writeln!(
            out,
            "  \"pio_single_exits_per_sec\": {:.2},",
            self.pio_single_exits_per_sec
        );
        let _ = writeln!(
            out,
            "  \"pio_single_latency\": {},",
            self.pio_single_latency.to_json()
        );
        let _ = writeln!(
            out,
            "  \"pio_contended_exits_per_sec\": {:.2},",
            self.pio_contended_exits_per_sec
        );
        let _ = writeln!(
            out,
            "  \"pio_contended_latency\": {},",
            self.pio_contended_latency.to_json()
        );
        let _ = writeln!(
            out,
            "  \"hol_baseline_probe_latency\": {},",
            self.hol_baseline_probe_latency.to_json()
        );
        let _ = writeln!(
            out,
            "  \"hol_under_io_probe_latency\": {},",
            self.hol_under_io_probe_latency.to_json()
        );
        let _ = writeln!(out, "  \"hol_p99_spike_ratio\": {:.3},", self.hol_p99_spike_ratio);
        let _ = writeln!(out, "  \"bg_io_ops_completed\": {}", self.bg_io_ops_completed);
        let _ = write!(out, "}}");
        out
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn try_enable_pio(port: u16) -> bool {
    unsafe { libc::ioperm(libc::c_ulong::from(port), 4, 1) == 0 }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn try_enable_pio(_port: u16) -> bool {
    false
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[inline]
unsafe fn inl(port: u16) -> u32 {
    let val: u32;
    unsafe {
        std::arch::asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") val,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
#[inline]
unsafe fn inl(_port: u16) -> u32 {
    0
}

fn bench_pio_reads(port: u16, threads: usize, duration: Duration) -> (f64, LatencySummary) {
    let stop = Arc::new(AtomicBool::new(false));
    let total_exits = Arc::new(AtomicU64::new(0));

    let mut bg = Vec::new();
    for tid in 1..threads {
        let stop_c = stop.clone();
        let exits_c = total_exits.clone();
        bg.push(thread::spawn(move || {
            pin_thread_to_cpu(tid);
            if !try_enable_pio(port) {
                return;
            }
            let mut local = 0u64;
            let mut sink = 0u32;
            while !stop_c.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    sink ^= unsafe { inl(port) };
                }
                local += 64;
            }
            std::hint::black_box(sink);
            exits_c.fetch_add(local, Ordering::Relaxed);
        }));
    }

    pin_thread_to_cpu(0);
    let mut rec = LatencyRecorder::new(32_768);
    let start = Instant::now();
    let mut local = 0u64;
    let mut sink = 0u32;
    while start.elapsed() < duration {
        let t0 = Instant::now();
        sink ^= unsafe { inl(port) };
        rec.record_ns(t0.elapsed().as_nanos() as u64);
        local += 1;
    }
    std::hint::black_box(sink);
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    stop.store(true, Ordering::Release);
    for h in bg {
        let _ = h.join();
    }
    let total = local + total_exits.load(Ordering::Relaxed);
    (total as f64 / elapsed, rec.summarize())
}

/// Latency probe on CPU 0: if `pio_ok` is true, measures individual PIO reads (which acquire
/// `Machine::device_mgr` in the VMM); otherwise measures tight `nanosleep(50us)` / pipe wakeup
/// scheduling jitter.
fn run_latency_probe(pio_ok: bool, port: u16, duration: Duration) -> LatencySummary {
    pin_thread_to_cpu(0);
    let mut rec = LatencyRecorder::new(32_768);
    let start = Instant::now();
    let mut sink = 0u32;

    if pio_ok {
        while start.elapsed() < duration {
            let t0 = Instant::now();
            sink ^= unsafe { inl(port) };
            rec.record_ns(t0.elapsed().as_nanos() as u64);
            // Small pause to avoid starving background I/O thread on single-vCPU guests
            if available_cpus() == 1 {
                thread::yield_now();
            }
        }
        std::hint::black_box(sink);
    } else {
        while start.elapsed() < duration {
            let t0 = Instant::now();
            thread::sleep(Duration::from_micros(200));
            let dt = t0.elapsed().as_nanos() as u64;
            rec.record_ns(dt.saturating_sub(200_000));
        }
    }
    rec.summarize()
}

pub fn run(cfg: &IoConfig) -> IoResult {
    let phase = Duration::from_secs_f64((cfg.duration_secs / 3.0).clamp(0.3, 20.0));
    let pio_ok = cfg.probe_pio && try_enable_pio(cfg.pio_port);
    let ncpus = available_cpus();

    let (pio_single_rate, pio_single_lat) = if pio_ok {
        bench_pio_reads(cfg.pio_port, 1, phase)
    } else {
        (0.0, LatencySummary::default())
    };

    let (pio_contended_rate, pio_contended_lat) = if pio_ok && ncpus > 1 {
        bench_pio_reads(cfg.pio_port, ncpus.min(4), phase)
    } else {
        (pio_single_rate, pio_single_lat.clone())
    };

    // Head-of-line blocking probe: baseline vs concurrent background disk/FS writers
    let hol_baseline = run_latency_probe(pio_ok, cfg.pio_port, phase);

    let bg_ops = Arc::new(AtomicU64::new(0));
    let stop_bg = Arc::new(AtomicBool::new(false));
    let mut bg_handles = Vec::new();

    if let Some(disk_path) = cfg.bg_disk_path.clone() {
        let stop_c = stop_bg.clone();
        let ops_c = bg_ops.clone();
        bg_handles.push(thread::spawn(move || {
            pin_thread_to_cpu(if available_cpus() > 1 { 1 } else { 0 });
            if let Ok(file) = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&disk_path)
            {
                let _ = file.set_len(16 * 1024 * 1024);
                let mut rng = Rng64::new(0xD15C_B007);
                let mut buf = vec![0u8; 64 * 1024];
                rng.fill_bytes(&mut buf);
                let mut off = 0u64;
                let mut local = 0u64;
                while !stop_c.load(Ordering::Relaxed) {
                    if file.write_all_at(&buf, off).is_err() {
                        break;
                    }
                    let _ = file.sync_data();
                    off = (off + buf.len() as u64) % (16 * 1024 * 1024);
                    local += 1;
                }
                ops_c.fetch_add(local, Ordering::Relaxed);
            }
        }));
    }

    if let Some(fs_dir) = cfg.bg_fs_dir.clone() {
        let stop_c = stop_bg.clone();
        let ops_c = bg_ops.clone();
        bg_handles.push(thread::spawn(move || {
            pin_thread_to_cpu(if available_cpus() > 2 { 2 } else { available_cpus() - 1 });
            let sub = fs_dir.join("vmm_bench_io_bg");
            let _ = std::fs::create_dir_all(&sub);
            let payload = vec![0xA5u8; 4096];
            let mut i = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                let p = sub.join(format!("f_{}.bin", i % 64));
                if let Ok(mut f) = File::create(&p) {
                    let _ = std::io::Write::write_all(&mut f, &payload);
                }
                let _ = std::fs::metadata(&p);
                i += 1;
            }
            let _ = std::fs::remove_dir_all(&sub);
            ops_c.fetch_add(i, Ordering::Relaxed);
        }));
    }

    let hol_under_io = if bg_handles.is_empty() {
        hol_baseline.clone()
    } else {
        thread::sleep(Duration::from_millis(50));
        let res = run_latency_probe(pio_ok, cfg.pio_port, phase);
        stop_bg.store(true, Ordering::Release);
        for h in bg_handles {
            let _ = h.join();
        }
        res
    };

    let spike_ratio = if hol_baseline.p99_us > 0.001 {
        hol_under_io.p99_us / hol_baseline.p99_us
    } else {
        1.0
    };

    IoResult {
        pio_supported: pio_ok,
        pio_port: cfg.pio_port,
        pio_single_exits_per_sec: pio_single_rate,
        pio_single_latency: pio_single_lat,
        pio_contended_exits_per_sec: pio_contended_rate,
        pio_contended_latency: pio_contended_lat,
        hol_baseline_probe_latency: hol_baseline,
        hol_under_io_probe_latency: hol_under_io,
        hol_p99_spike_ratio: spike_ratio,
        bg_io_ops_completed: bg_ops.load(Ordering::Relaxed),
    }
}
