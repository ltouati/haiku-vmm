// SPDX-License-Identifier: MIT
//! Lock-free atomic VMM performance and stress telemetry.
//!
//! Designed for negligible hot-path overhead (relaxed atomic increments only when
//! enabled via `--stats-out <path>`), capturing:
//! - Per-vCPU VM-exit breakdown and exits/sec
//! - Global `device_mgr` mutex contention (wait time + hold time)
//! - Per-device VirtIO-Blk, VirtIO-Net, VirtIO-FS, and VirtIO-Vsock counters

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::types::VmExit;

#[inline]
fn fetch_max_relaxed(atom: &AtomicU64, val: u64) {
    let mut cur = atom.load(Ordering::Relaxed);
    while val > cur {
        match atom.compare_exchange_weak(cur, val, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// Per-vCPU exit and lock contention counters.
#[derive(Default)]
pub struct VcpuTelemetry {
    pub exit_io: AtomicU64,
    pub exit_memory: AtomicU64,
    pub exit_rdmsr: AtomicU64,
    pub exit_wrmsr: AtomicU64,
    pub exit_interrupted: AtomicU64,
    pub exit_halted: AtomicU64,
    pub exit_monitor: AtomicU64,
    pub exit_mwait: AtomicU64,
    pub exit_interrupt_window: AtomicU64,
    pub exit_shutdown: AtomicU64,
    pub exit_unknown: AtomicU64,
    pub io_lock_ops: AtomicU64,
    pub io_lock_wait_ns: AtomicU64,
    pub io_lock_max_wait_ns: AtomicU64,
    pub io_lock_hold_ns: AtomicU64,
    pub io_lock_max_hold_ns: AtomicU64,
}

impl VcpuTelemetry {
    pub fn record_exit_kind(&self, kind: &str) {
        let counter = match kind {
            "Io" => &self.exit_io,
            "Memory" => &self.exit_memory,
            "RdMsr" => &self.exit_rdmsr,
            "WrMsr" => &self.exit_wrmsr,
            "Interrupted" => &self.exit_interrupted,
            "Halted" => &self.exit_halted,
            "Monitor" => &self.exit_monitor,
            "Mwait" => &self.exit_mwait,
            "InterruptWindow" => &self.exit_interrupt_window,
            "Shutdown" => &self.exit_shutdown,
            _ => &self.exit_unknown,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_exit(&self, exit: &VmExit) {
        self.record_exit_kind(exit.kind());
    }

    pub fn record_io_lock(&self, wait_ns: u64, hold_ns: u64) {
        self.io_lock_ops.fetch_add(1, Ordering::Relaxed);
        self.io_lock_wait_ns.fetch_add(wait_ns, Ordering::Relaxed);
        self.io_lock_hold_ns.fetch_add(hold_ns, Ordering::Relaxed);
        fetch_max_relaxed(&self.io_lock_max_wait_ns, wait_ns);
        fetch_max_relaxed(&self.io_lock_max_hold_ns, hold_ns);
    }

    #[must_use]
    pub fn total_exits(&self) -> u64 {
        self.exit_io.load(Ordering::Relaxed)
            + self.exit_memory.load(Ordering::Relaxed)
            + self.exit_rdmsr.load(Ordering::Relaxed)
            + self.exit_wrmsr.load(Ordering::Relaxed)
            + self.exit_interrupted.load(Ordering::Relaxed)
            + self.exit_halted.load(Ordering::Relaxed)
            + self.exit_monitor.load(Ordering::Relaxed)
            + self.exit_mwait.load(Ordering::Relaxed)
            + self.exit_interrupt_window.load(Ordering::Relaxed)
            + self.exit_shutdown.load(Ordering::Relaxed)
            + self.exit_unknown.load(Ordering::Relaxed)
    }
}

/// VirtIO-Block telemetry counters.
#[derive(Default)]
pub struct BlockTelemetry {
    pub read_ops: AtomicU64,
    pub write_ops: AtomicU64,
    pub flush_ops: AtomicU64,
    pub discard_ops: AtomicU64,
    pub read_bytes: AtomicU64,
    pub write_bytes: AtomicU64,
    pub sync_io_total_ns: AtomicU64,
    pub sync_io_max_ns: AtomicU64,
    pub errors: AtomicU64,
}

impl BlockTelemetry {
    pub fn record_read(&self, bytes: u64, elapsed_ns: u64, ok: bool) {
        self.read_ops.fetch_add(1, Ordering::Relaxed);
        self.read_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.sync_io_total_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        fetch_max_relaxed(&self.sync_io_max_ns, elapsed_ns);
        if !ok {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_write(&self, bytes: u64, elapsed_ns: u64, ok: bool) {
        self.write_ops.fetch_add(1, Ordering::Relaxed);
        self.write_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.sync_io_total_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        fetch_max_relaxed(&self.sync_io_max_ns, elapsed_ns);
        if !ok {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_flush(&self, elapsed_ns: u64, ok: bool) {
        self.flush_ops.fetch_add(1, Ordering::Relaxed);
        self.sync_io_total_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        fetch_max_relaxed(&self.sync_io_max_ns, elapsed_ns);
        if !ok {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_discard(&self, elapsed_ns: u64, ok: bool) {
        self.discard_ops.fetch_add(1, Ordering::Relaxed);
        self.sync_io_total_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        fetch_max_relaxed(&self.sync_io_max_ns, elapsed_ns);
        if !ok {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// VirtIO-Net telemetry counters.
#[derive(Default)]
pub struct NetTelemetry {
    pub tx_frames: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub tx_drops: AtomicU64,
    pub tx_csum_offloads: AtomicU64,
    pub rx_frames: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub rx_drops: AtomicU64,
}

impl NetTelemetry {
    pub fn record_tx(&self, bytes: u64, csum_offloaded: bool) {
        self.tx_frames.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        if csum_offloaded {
            self.tx_csum_offloads.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_tx_drop(&self) {
        self.tx_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rx(&self, bytes: u64) {
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_rx_drop(&self) {
        self.rx_drops.fetch_add(1, Ordering::Relaxed);
    }
}

/// VirtIO-FS telemetry counters.
#[derive(Default)]
pub struct FsTelemetry {
    pub requests: AtomicU64,
    pub read_bytes: AtomicU64,
    pub write_bytes: AtomicU64,
    pub total_ns: AtomicU64,
    pub max_ns: AtomicU64,
    pub errors: AtomicU64,
}

impl FsTelemetry {
    pub fn record_request(&self, req_bytes: u64, reply_bytes: u64, elapsed_ns: u64, ok: bool) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.write_bytes.fetch_add(req_bytes, Ordering::Relaxed);
        self.read_bytes.fetch_add(reply_bytes, Ordering::Relaxed);
        self.total_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        fetch_max_relaxed(&self.max_ns, elapsed_ns);
        if !ok {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// VirtIO-Vsock telemetry counters.
#[derive(Default)]
pub struct VsockTelemetry {
    pub tx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_drops: AtomicU64,
}

impl VsockTelemetry {
    pub fn record_tx(&self, bytes: u64) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_rx(&self, bytes: u64) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Aggregate VMM telemetry shared across vCPU threads and VirtIO devices.
pub struct VmmTelemetry {
    started_at: Instant,
    num_cpus: u8,
    memory_mib: u64,
    vcpus: Vec<VcpuTelemetry>,
    pub blk: BlockTelemetry,
    pub net: NetTelemetry,
    pub fs: FsTelemetry,
    pub vsock: VsockTelemetry,
}

impl VmmTelemetry {
    #[must_use]
    pub fn new(num_cpus: u8, memory_mib: u64) -> Self {
        let count = usize::from(num_cpus.max(1));
        let mut vcpus = Vec::with_capacity(count);
        for _ in 0..count {
            vcpus.push(VcpuTelemetry::default());
        }
        Self {
            started_at: Instant::now(),
            num_cpus: num_cpus.max(1),
            memory_mib,
            vcpus,
            blk: BlockTelemetry::default(),
            net: NetTelemetry::default(),
            fs: FsTelemetry::default(),
            vsock: VsockTelemetry::default(),
        }
    }

    #[must_use]
    pub fn vcpu(&self, id: u32) -> &VcpuTelemetry {
        self.vcpus
            .get(id as usize)
            .unwrap_or(&self.vcpus[0])
    }

    /// Serialize current telemetry snapshot to pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let elapsed_secs = self.started_at.elapsed().as_secs_f64().max(1e-9);

        let mut total_exits = 0u64;
        let mut total_io_exits = 0u64;
        let mut total_mem_exits = 0u64;
        let mut total_msr_exits = 0u64;
        let mut total_halted_exits = 0u64;
        let mut total_lock_ops = 0u64;
        let mut total_lock_wait_ns = 0u64;
        let mut total_lock_hold_ns = 0u64;
        let mut max_lock_wait_ns = 0u64;
        let mut max_lock_hold_ns = 0u64;

        for v in &self.vcpus {
            total_exits += v.total_exits();
            total_io_exits += v.exit_io.load(Ordering::Relaxed);
            total_mem_exits += v.exit_memory.load(Ordering::Relaxed);
            total_msr_exits +=
                v.exit_rdmsr.load(Ordering::Relaxed) + v.exit_wrmsr.load(Ordering::Relaxed);
            total_halted_exits += v.exit_halted.load(Ordering::Relaxed);
            total_lock_ops += v.io_lock_ops.load(Ordering::Relaxed);
            total_lock_wait_ns += v.io_lock_wait_ns.load(Ordering::Relaxed);
            total_lock_hold_ns += v.io_lock_hold_ns.load(Ordering::Relaxed);
            max_lock_wait_ns = max_lock_wait_ns.max(v.io_lock_max_wait_ns.load(Ordering::Relaxed));
            max_lock_hold_ns = max_lock_hold_ns.max(v.io_lock_max_hold_ns.load(Ordering::Relaxed));
        }

        let exits_per_sec = total_exits as f64 / elapsed_secs;
        let avg_lock_wait_us = if total_lock_ops > 0 {
            (total_lock_wait_ns as f64 / total_lock_ops as f64) / 1_000.0
        } else {
            0.0
        };
        let avg_lock_hold_us = if total_lock_ops > 0 {
            (total_lock_hold_ns as f64 / total_lock_ops as f64) / 1_000.0
        } else {
            0.0
        };

        let blk_ops = self.blk.read_ops.load(Ordering::Relaxed)
            + self.blk.write_ops.load(Ordering::Relaxed)
            + self.blk.flush_ops.load(Ordering::Relaxed)
            + self.blk.discard_ops.load(Ordering::Relaxed);
        let blk_total_ns = self.blk.sync_io_total_ns.load(Ordering::Relaxed);
        let blk_avg_us = if blk_ops > 0 {
            (blk_total_ns as f64 / blk_ops as f64) / 1_000.0
        } else {
            0.0
        };

        let fs_reqs = self.fs.requests.load(Ordering::Relaxed);
        let fs_total_ns = self.fs.total_ns.load(Ordering::Relaxed);
        let fs_avg_us = if fs_reqs > 0 {
            (fs_total_ns as f64 / fs_reqs as f64) / 1_000.0
        } else {
            0.0
        };

        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"num_cpus\": {},", self.num_cpus);
        let _ = writeln!(out, "  \"memory_mib\": {},", self.memory_mib);
        let _ = writeln!(out, "  \"elapsed_secs\": {:.6},", elapsed_secs);
        let _ = writeln!(out, "  \"summary\": {{");
        let _ = writeln!(out, "    \"total_exits\": {},", total_exits);
        let _ = writeln!(out, "    \"exits_per_sec\": {:.2},", exits_per_sec);
        let _ = writeln!(out, "    \"io_exits\": {},", total_io_exits);
        let _ = writeln!(out, "    \"memory_exits\": {},", total_mem_exits);
        let _ = writeln!(out, "    \"msr_exits\": {},", total_msr_exits);
        let _ = writeln!(out, "    \"halted_exits\": {},", total_halted_exits);
        let _ = writeln!(out, "    \"io_lock_ops\": {},", total_lock_ops);
        let _ = writeln!(out, "    \"io_lock_avg_wait_us\": {:.3},", avg_lock_wait_us);
        let _ = writeln!(
            out,
            "    \"io_lock_max_wait_us\": {:.3},",
            max_lock_wait_ns as f64 / 1_000.0
        );
        let _ = writeln!(out, "    \"io_lock_avg_hold_us\": {:.3},", avg_lock_hold_us);
        let _ = writeln!(
            out,
            "    \"io_lock_max_hold_us\": {:.3}",
            max_lock_hold_ns as f64 / 1_000.0
        );
        let _ = writeln!(out, "  }},");

        let _ = writeln!(out, "  \"vcpus\": [");
        for (idx, v) in self.vcpus.iter().enumerate() {
            let comma = if idx + 1 < self.vcpus.len() { "," } else { "" };
            let _ = writeln!(out, "    {{");
            let _ = writeln!(out, "      \"id\": {},", idx);
            let _ = writeln!(out, "      \"total_exits\": {},", v.total_exits());
            let _ = writeln!(out, "      \"io\": {},", v.exit_io.load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "      \"memory\": {},",
                v.exit_memory.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"rdmsr\": {},",
                v.exit_rdmsr.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"wrmsr\": {},",
                v.exit_wrmsr.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"interrupted\": {},",
                v.exit_interrupted.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"halted\": {},",
                v.exit_halted.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"interrupt_window\": {},",
                v.exit_interrupt_window.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"shutdown\": {},",
                v.exit_shutdown.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"unknown\": {},",
                v.exit_unknown.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"io_lock_ops\": {},",
                v.io_lock_ops.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"io_lock_wait_ns\": {},",
                v.io_lock_wait_ns.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "      \"io_lock_hold_ns\": {}",
                v.io_lock_hold_ns.load(Ordering::Relaxed)
            );
            let _ = writeln!(out, "    }}{}", comma);
        }
        let _ = writeln!(out, "  ],");

        let _ = writeln!(out, "  \"virtio_blk\": {{");
        let _ = writeln!(
            out,
            "    \"read_ops\": {},",
            self.blk.read_ops.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"write_ops\": {},",
            self.blk.write_ops.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"flush_ops\": {},",
            self.blk.flush_ops.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"discard_ops\": {},",
            self.blk.discard_ops.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"read_bytes\": {},",
            self.blk.read_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"write_bytes\": {},",
            self.blk.write_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "    \"sync_io_avg_us\": {:.3},", blk_avg_us);
        let _ = writeln!(
            out,
            "    \"sync_io_max_us\": {:.3},",
            self.blk.sync_io_max_ns.load(Ordering::Relaxed) as f64 / 1_000.0
        );
        let _ = writeln!(
            out,
            "    \"errors\": {}",
            self.blk.errors.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "  }},");

        let _ = writeln!(out, "  \"virtio_net\": {{");
        let _ = writeln!(
            out,
            "    \"tx_frames\": {},",
            self.net.tx_frames.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"tx_bytes\": {},",
            self.net.tx_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"tx_drops\": {},",
            self.net.tx_drops.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"tx_csum_offloads\": {},",
            self.net.tx_csum_offloads.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"rx_frames\": {},",
            self.net.rx_frames.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"rx_bytes\": {},",
            self.net.rx_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"rx_drops\": {}",
            self.net.rx_drops.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "  }},");

        let _ = writeln!(out, "  \"virtio_fs\": {{");
        let _ = writeln!(out, "    \"requests\": {},", fs_reqs);
        let _ = writeln!(
            out,
            "    \"read_bytes\": {},",
            self.fs.read_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"write_bytes\": {},",
            self.fs.write_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "    \"avg_us\": {:.3},", fs_avg_us);
        let _ = writeln!(
            out,
            "    \"max_us\": {:.3},",
            self.fs.max_ns.load(Ordering::Relaxed) as f64 / 1_000.0
        );
        let _ = writeln!(
            out,
            "    \"errors\": {}",
            self.fs.errors.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "  }},");

        let _ = writeln!(out, "  \"virtio_vsock\": {{");
        let _ = writeln!(
            out,
            "    \"tx_packets\": {},",
            self.vsock.tx_packets.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"tx_bytes\": {},",
            self.vsock.tx_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"rx_packets\": {},",
            self.vsock.rx_packets.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"rx_bytes\": {},",
            self.vsock.rx_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    \"tx_drops\": {}",
            self.vsock.tx_drops.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "  }}");
        let _ = writeln!(out, "}}");
        out
    }

    pub fn write_json(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write as _;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(path)?;
        f.write_all(self.to_json().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_records_and_serializes_valid_json() {
        let t = VmmTelemetry::new(2, 512);
        t.vcpu(0).record_exit_kind("Io");
        t.vcpu(0).record_exit_kind("Memory");
        t.vcpu(1).record_exit_kind("Halted");
        t.vcpu(0).record_io_lock(500, 12_000);
        t.vcpu(1).record_io_lock(8_000, 2_000);
        t.blk.record_read(4096, 15_000, true);
        t.blk.record_write(8192, 25_000, true);
        t.net.record_tx(1500, true);
        t.net.record_rx(1500);
        t.fs.record_request(128, 4096, 9_000, true);
        t.vsock.record_tx(1024);
        t.vsock.record_rx(2048);

        let json = t.to_json();
        assert!(json.contains("\"num_cpus\": 2"));
        assert!(json.contains("\"total_exits\": 3"));
        assert!(json.contains("\"read_bytes\": 4096"));
        assert!(json.contains("\"tx_csum_offloads\": 1"));
        assert!(json.contains("\"tx_packets\": 1"));
    }
}
