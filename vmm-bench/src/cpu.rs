// SPDX-License-Identifier: MIT
//! CPU, SMP IPI, EPT/TLB memory churn, and monotonic timekeeping benchmarks.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use crate::stats::{LatencyRecorder, LatencySummary, Rng64, available_cpus, pin_thread_to_cpu, sha256};

pub struct CpuConfig {
    pub threads: usize,
    pub duration_secs: f64,
    pub mmap_region_mib: usize,
    pub skip_ipi: bool,
    pub skip_mmap: bool,
}

pub struct CpuResult {
    pub threads: usize,
    pub available_cpus: usize,
    pub sha256_single_mb_s: f64,
    pub sha256_multi_mb_s: f64,
    pub scaling_efficiency: f64,
    pub ipi_roundtrips_per_sec: f64,
    pub ipi_latency: LatencySummary,
    pub mmap_ops_per_sec: f64,
    pub page_faults_per_sec: f64,
    pub clock_calls_per_sec: f64,
    pub clock_ns_per_call: f64,
    pub clock_backward_jumps: u64,
}

impl CpuResult {
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"suite\": \"cpu\",");
        let _ = writeln!(out, "  \"threads\": {},", self.threads);
        let _ = writeln!(out, "  \"available_cpus\": {},", self.available_cpus);
        let _ = writeln!(out, "  \"sha256_single_mb_s\": {:.3},", self.sha256_single_mb_s);
        let _ = writeln!(out, "  \"sha256_multi_mb_s\": {:.3},", self.sha256_multi_mb_s);
        let _ = writeln!(out, "  \"scaling_efficiency\": {:.4},", self.scaling_efficiency);
        let _ = writeln!(
            out,
            "  \"ipi_roundtrips_per_sec\": {:.2},",
            self.ipi_roundtrips_per_sec
        );
        let _ = writeln!(out, "  \"ipi_latency\": {},", self.ipi_latency.to_json());
        let _ = writeln!(out, "  \"mmap_ops_per_sec\": {:.2},", self.mmap_ops_per_sec);
        let _ = writeln!(out, "  \"page_faults_per_sec\": {:.2},", self.page_faults_per_sec);
        let _ = writeln!(out, "  \"clock_calls_per_sec\": {:.2},", self.clock_calls_per_sec);
        let _ = writeln!(out, "  \"clock_ns_per_call\": {:.2},", self.clock_ns_per_call);
        let _ = writeln!(out, "  \"clock_backward_jumps\": {}", self.clock_backward_jumps);
        let _ = write!(out, "}}");
        out
    }
}

fn bench_sha256_workers(threads: usize, duration: Duration) -> f64 {
    let stop = Arc::new(AtomicBool::new(false));
    let total_bytes = Arc::new(AtomicU64::new(0));
    let barrier = Arc::new(Barrier::new(threads + 1));

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let stop_c = stop.clone();
        let bytes_c = total_bytes.clone();
        let bar_c = barrier.clone();
        handles.push(thread::spawn(move || {
            pin_thread_to_cpu(tid);
            let mut rng = Rng64::new(0x1337_0000 + tid as u64);
            let mut buf = vec![0u8; 64 * 1024];
            rng.fill_bytes(&mut buf);
            bar_c.wait();
            let mut local_bytes = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                let d = sha256(&buf);
                buf[0] ^= d[0];
                local_bytes += buf.len() as u64;
            }
            bytes_c.fetch_add(local_bytes, Ordering::Relaxed);
        }));
    }

    barrier.wait();
    let start = Instant::now();
    thread::sleep(duration);
    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let bytes = total_bytes.load(Ordering::Relaxed);
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed
}

fn bench_ipi_ping_pong(duration: Duration) -> (f64, LatencySummary) {
    let mut a2b = [0i32; 2];
    let mut b2a = [0i32; 2];
    if unsafe { libc::pipe(a2b.as_mut_ptr()) != 0 || libc::pipe(b2a.as_mut_ptr()) != 0 } {
        return (0.0, LatencySummary::default());
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let ncpus = available_cpus();
    let peer_cpu = if ncpus > 1 { 1 } else { 0 };

    let r_b = a2b[0];
    let w_b = b2a[1];
    let peer = thread::spawn(move || {
        pin_thread_to_cpu(peer_cpu);
        let mut byte = [0u8; 1];
        while !stop_c.load(Ordering::Relaxed) {
            let n = unsafe { libc::read(r_b, byte.as_mut_ptr().cast(), 1) };
            if n <= 0 {
                break;
            }
            let m = unsafe { libc::write(w_b, byte.as_ptr().cast(), 1) };
            if m <= 0 {
                break;
            }
        }
    });

    pin_thread_to_cpu(0);
    let w_a = a2b[1];
    let r_a = b2a[0];
    let mut byte = [0x5Au8; 1];
    let mut rec = LatencyRecorder::new(32_768);
    let start = Instant::now();
    let mut roundtrips = 0u64;

    while start.elapsed() < duration {
        let t0 = Instant::now();
        let w = unsafe { libc::write(w_a, byte.as_ptr().cast(), 1) };
        if w != 1 {
            break;
        }
        let r = unsafe { libc::read(r_a, byte.as_mut_ptr().cast(), 1) };
        if r != 1 {
            break;
        }
        rec.record_ns(t0.elapsed().as_nanos() as u64);
        roundtrips += 1;
    }

    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    stop.store(true, Ordering::Release);
    unsafe {
        libc::close(w_a);
        libc::close(r_a);
    }
    let _ = peer.join();
    unsafe {
        libc::close(r_b);
        libc::close(w_b);
    }

    (roundtrips as f64 / elapsed, rec.summarize())
}

fn bench_mmap_churn(threads: usize, region_mib: usize, duration: Duration) -> (f64, f64) {
    let region_bytes = (region_mib.max(1) * 1024 * 1024).min(64 * 1024 * 1024);
    let page_size = 4096usize;
    let pages_per_region = (region_bytes / page_size) as u64;

    let stop = Arc::new(AtomicBool::new(false));
    let total_ops = Arc::new(AtomicU64::new(0));
    let total_faults = Arc::new(AtomicU64::new(0));
    let barrier = Arc::new(Barrier::new(threads + 1));

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let stop_c = stop.clone();
        let ops_c = total_ops.clone();
        let faults_c = total_faults.clone();
        let bar_c = barrier.clone();
        handles.push(thread::spawn(move || {
            pin_thread_to_cpu(tid);
            bar_c.wait();
            let mut local_ops = 0u64;
            let mut local_faults = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                unsafe {
                    let ptr = libc::mmap(
                        std::ptr::null_mut(),
                        region_bytes,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    );
                    if ptr == libc::MAP_FAILED {
                        break;
                    }
                    let slice = std::slice::from_raw_parts_mut(ptr.cast::<u8>(), region_bytes);
                    let mut off = 0usize;
                    while off < region_bytes {
                        std::ptr::write_volatile(&mut slice[off], (local_ops as u8).wrapping_add(1));
                        off += page_size;
                    }
                    let _ = libc::mprotect(ptr, region_bytes, libc::PROT_READ);
                    let _ = libc::mprotect(ptr, region_bytes, libc::PROT_READ | libc::PROT_WRITE);
                    let _ = libc::munmap(ptr, region_bytes);
                }
                local_ops += 1;
                local_faults += pages_per_region;
            }
            ops_c.fetch_add(local_ops, Ordering::Relaxed);
            faults_c.fetch_add(local_faults, Ordering::Relaxed);
        }));
    }

    barrier.wait();
    let start = Instant::now();
    thread::sleep(duration);
    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    (
        total_ops.load(Ordering::Relaxed) as f64 / elapsed,
        total_faults.load(Ordering::Relaxed) as f64 / elapsed,
    )
}

fn bench_monotonic_clock(threads: usize, duration: Duration) -> (f64, f64, u64) {
    let stop = Arc::new(AtomicBool::new(false));
    let total_calls = Arc::new(AtomicU64::new(0));
    let backwards = Arc::new(AtomicU64::new(0));
    let barrier = Arc::new(Barrier::new(threads + 1));

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let stop_c = stop.clone();
        let calls_c = total_calls.clone();
        let back_c = backwards.clone();
        let bar_c = barrier.clone();
        handles.push(thread::spawn(move || {
            pin_thread_to_cpu(tid);
            bar_c.wait();
            let mut local_calls = 0u64;
            let mut local_back = 0u64;
            let mut prev = monotonic_ns();
            while !stop_c.load(Ordering::Relaxed) {
                for _ in 0..256 {
                    let now = monotonic_ns();
                    if now < prev {
                        local_back += 1;
                    }
                    prev = now;
                }
                local_calls += 256;
            }
            calls_c.fetch_add(local_calls, Ordering::Relaxed);
            back_c.fetch_add(local_back, Ordering::Relaxed);
        }));
    }

    barrier.wait();
    let start = Instant::now();
    thread::sleep(duration);
    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let calls = total_calls.load(Ordering::Relaxed);
    let rate = calls as f64 / elapsed;
    let ns_per_call = if calls > 0 {
        (elapsed * 1e9 * threads as f64) / calls as f64
    } else {
        0.0
    };
    (rate, ns_per_call, backwards.load(Ordering::Relaxed))
}

fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

pub fn run(cfg: &CpuConfig) -> CpuResult {
    let avail = available_cpus();
    let threads = cfg.threads.max(1);
    let phase = Duration::from_secs_f64((cfg.duration_secs / 4.0).clamp(0.25, 30.0));

    let single = bench_sha256_workers(1, phase);
    let multi = if threads == 1 {
        single
    } else {
        bench_sha256_workers(threads, phase)
    };
    let scaling = if single > 0.0 {
        multi / (single * threads as f64)
    } else {
        0.0
    };

    let (ipi_rate, ipi_lat) = if cfg.skip_ipi {
        (0.0, LatencySummary::default())
    } else {
        bench_ipi_ping_pong(phase)
    };

    let (mmap_ops, faults) = if cfg.skip_mmap {
        (0.0, 0.0)
    } else {
        bench_mmap_churn(threads, cfg.mmap_region_mib, phase)
    };

    let (clock_rate, clock_ns, clock_back) =
        bench_monotonic_clock(threads, Duration::from_secs_f64(phase.as_secs_f64().min(1.0)));

    CpuResult {
        threads,
        available_cpus: avail,
        sha256_single_mb_s: single,
        sha256_multi_mb_s: multi,
        scaling_efficiency: scaling,
        ipi_roundtrips_per_sec: ipi_rate,
        ipi_latency: ipi_lat,
        mmap_ops_per_sec: mmap_ops,
        page_faults_per_sec: faults,
        clock_calls_per_sec: clock_rate,
        clock_ns_per_call: clock_ns,
        clock_backward_jumps: clock_back,
    }
}
