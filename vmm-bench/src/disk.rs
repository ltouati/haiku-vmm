// SPDX-License-Identifier: MIT
//! Disk & VirtIO-Blk storage benchmark: sequential RW, random 4 KiB read/write/mixed,
//! fsync durability storm, optional O_DIRECT, DISCARD/hole-punch, and CRC32C verification.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::stats::{LatencyRecorder, LatencySummary, Rng64, crc32c, json_escape};

const ALIGN_BYTES: usize = 4096;
const SEQ_BLOCK_SIZE: usize = 128 * 1024;
const RAND_BLOCK_SIZE: usize = 4096;

pub struct DiskConfig {
    pub path: PathBuf,
    pub size_mib: u64,
    pub duration_secs: f64,
    pub direct: bool,
    pub verify: bool,
    pub discard: bool,
}

pub struct DiskResult {
    pub path: String,
    pub size_mib: u64,
    pub direct_io: bool,
    pub seq_write_mb_s: f64,
    pub seq_read_mb_s: f64,
    pub rand4k_read_iops: f64,
    pub rand4k_read_latency: LatencySummary,
    pub rand4k_write_iops: f64,
    pub rand4k_write_latency: LatencySummary,
    pub rand4k_mix_iops: f64,
    pub rand4k_mix_latency: LatencySummary,
    pub fsync_ops_per_sec: f64,
    pub fsync_latency: LatencySummary,
    pub discard_supported: bool,
    pub discard_ms: f64,
    pub verify_blocks_checked: u64,
    pub verify_errors: u64,
}

impl DiskResult {
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"suite\": \"disk\",");
        let _ = writeln!(out, "  \"path\": {},", json_escape(&self.path));
        let _ = writeln!(out, "  \"size_mib\": {},", self.size_mib);
        let _ = writeln!(out, "  \"direct_io\": {},", self.direct_io);
        let _ = writeln!(out, "  \"seq_write_mb_s\": {:.3},", self.seq_write_mb_s);
        let _ = writeln!(out, "  \"seq_read_mb_s\": {:.3},", self.seq_read_mb_s);
        let _ = writeln!(out, "  \"rand4k_read_iops\": {:.2},", self.rand4k_read_iops);
        let _ = writeln!(
            out,
            "  \"rand4k_read_latency\": {},",
            self.rand4k_read_latency.to_json()
        );
        let _ = writeln!(out, "  \"rand4k_write_iops\": {:.2},", self.rand4k_write_iops);
        let _ = writeln!(
            out,
            "  \"rand4k_write_latency\": {},",
            self.rand4k_write_latency.to_json()
        );
        let _ = writeln!(out, "  \"rand4k_mix_iops\": {:.2},", self.rand4k_mix_iops);
        let _ = writeln!(
            out,
            "  \"rand4k_mix_latency\": {},",
            self.rand4k_mix_latency.to_json()
        );
        let _ = writeln!(out, "  \"fsync_ops_per_sec\": {:.2},", self.fsync_ops_per_sec);
        let _ = writeln!(out, "  \"fsync_latency\": {},", self.fsync_latency.to_json());
        let _ = writeln!(out, "  \"discard_supported\": {},", self.discard_supported);
        let _ = writeln!(out, "  \"discard_ms\": {:.3},", self.discard_ms);
        let _ = writeln!(out, "  \"verify_blocks_checked\": {},", self.verify_blocks_checked);
        let _ = writeln!(out, "  \"verify_errors\": {}", self.verify_errors);
        let _ = write!(out, "}}");
        out
    }
}

/// 4 KiB-aligned buffer required for Linux `O_DIRECT`.
struct AlignedBuf {
    raw: Vec<u8>,
    offset: usize,
    len: usize,
}

impl AlignedBuf {
    fn new(len: usize) -> Self {
        let raw = vec![0u8; len + ALIGN_BYTES];
        let ptr = raw.as_ptr() as usize;
        let rem = ptr % ALIGN_BYTES;
        let offset = if rem == 0 { 0 } else { ALIGN_BYTES - rem };
        Self { raw, offset, len }
    }

    fn as_slice(&self) -> &[u8] {
        &self.raw[self.offset..self.offset + self.len]
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.raw[self.offset..self.offset + self.len]
    }
}

fn open_disk_file(path: &Path, direct: bool) -> io::Result<(File, bool)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if direct {
            match OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .custom_flags(libc::O_DIRECT)
                .open(path)
            {
                Ok(f) => return Ok((f, true)),
                Err(_) => {
                    // Fallback to buffered if filesystem (e.g. tmpfs) rejects O_DIRECT
                }
            }
        }
    }
    let _ = direct;
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    Ok((f, false))
}

#[cfg(target_os = "linux")]
fn try_discard(file: &File, len: u64) -> bool {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            0,
            len as libc::off_t,
        )
    };
    rc == 0
}

#[cfg(not(target_os = "linux"))]
fn try_discard(_file: &File, _len: u64) -> bool {
    false
}

/// Stamp a 4 KiB block with deterministic block index + PRNG payload + trailing CRC32C.
fn fill_verified_block(buf: &mut [u8], block_idx: u64, generation: u64) {
    let mut rng = Rng64::new(
        block_idx
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(generation.wrapping_mul(0xBF58_476D_1CE4_E5B9))
            ^ 0xA5A5_5A5A_1234_5678,
    );
    let len = buf.len();
    buf[0..8].copy_from_slice(&block_idx.to_le_bytes());
    buf[8..16].copy_from_slice(&generation.to_le_bytes());
    rng.fill_bytes(&mut buf[16..len - 4]);
    let csum = crc32c(&buf[..len - 4]);
    buf[len - 4..len].copy_from_slice(&csum.to_le_bytes());
}

fn check_verified_block(buf: &[u8], expected_idx: u64, expected_gen: u64) -> bool {
    if buf.len() < 20 {
        return false;
    }
    let idx = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let generation = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let stored = u32::from_le_bytes(buf[buf.len() - 4..].try_into().unwrap());
    let computed = crc32c(&buf[..buf.len() - 4]);
    idx == expected_idx && generation == expected_gen && stored == computed
}

pub fn run(cfg: &DiskConfig) -> io::Result<DiskResult> {
    let total_bytes = cfg.size_mib.max(1) * 1024 * 1024;
    let (file, direct_active) = open_disk_file(&cfg.path, cfg.direct)?;

    // Only set_len on regular files (block devices cannot be truncated)
    if file.metadata().map(|m| m.is_file()).unwrap_or(true) {
        let cur_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if cur_len < total_bytes {
            file.set_len(total_bytes)?;
        }
    }

    let phase = Duration::from_secs_f64((cfg.duration_secs / 5.0).clamp(0.3, 30.0));
    let mut seq_buf = AlignedBuf::new(SEQ_BLOCK_SIZE);
    let mut rng = Rng64::new(0x5E0_DA7A);
    rng.fill_bytes(seq_buf.as_mut_slice());

    // 1. Sequential Write (at least one full pass or `phase` duration)
    let t_sw = Instant::now();
    let mut written = 0u64;
    let mut off = 0u64;
    while off < total_bytes {
        let chunk = (total_bytes - off).min(SEQ_BLOCK_SIZE as u64) as usize;
        file.write_all_at(&seq_buf.as_slice()[..chunk], off)?;
        off += chunk as u64;
        written += chunk as u64;
    }
    file.sync_data()?;
    let seq_write_mb_s = (written as f64 / (1024.0 * 1024.0)) / t_sw.elapsed().as_secs_f64().max(1e-9);

    // 2. Sequential Read
    let t_sr = Instant::now();
    let mut read_total = 0u64;
    let mut off = 0u64;
    while off < total_bytes {
        let chunk = (total_bytes - off).min(SEQ_BLOCK_SIZE as u64) as usize;
        file.read_exact_at(&mut seq_buf.as_mut_slice()[..chunk], off)?;
        off += chunk as u64;
        read_total += chunk as u64;
    }
    let seq_read_mb_s = (read_total as f64 / (1024.0 * 1024.0)) / t_sr.elapsed().as_secs_f64().max(1e-9);

    let num_4k_blocks = (total_bytes / RAND_BLOCK_SIZE as u64).max(1);
    let mut blk_buf = AlignedBuf::new(RAND_BLOCK_SIZE);

    // 3. Random 4 KiB Read
    let mut r_rec = LatencyRecorder::new(32_768);
    let t_rr = Instant::now();
    let mut r_ops = 0u64;
    while t_rr.elapsed() < phase {
        let blk = rng.next_u64() % num_4k_blocks;
        let t0 = Instant::now();
        file.read_exact_at(blk_buf.as_mut_slice(), blk * RAND_BLOCK_SIZE as u64)?;
        r_rec.record_ns(t0.elapsed().as_nanos() as u64);
        r_ops += 1;
    }
    let rand4k_read_iops = r_ops as f64 / t_rr.elapsed().as_secs_f64().max(1e-9);

    // 4. Random 4 KiB Write
    rng.fill_bytes(blk_buf.as_mut_slice());
    let mut w_rec = LatencyRecorder::new(32_768);
    let t_rw = Instant::now();
    let mut w_ops = 0u64;
    while t_rw.elapsed() < phase {
        let blk = rng.next_u64() % num_4k_blocks;
        let t0 = Instant::now();
        file.write_all_at(blk_buf.as_slice(), blk * RAND_BLOCK_SIZE as u64)?;
        w_rec.record_ns(t0.elapsed().as_nanos() as u64);
        w_ops += 1;
    }
    file.sync_data()?;
    let rand4k_write_iops = w_ops as f64 / t_rw.elapsed().as_secs_f64().max(1e-9);

    // 5. Random 4 KiB Mixed 70% Read / 30% Write
    let mut m_rec = LatencyRecorder::new(32_768);
    let t_rm = Instant::now();
    let mut m_ops = 0u64;
    while t_rm.elapsed() < phase {
        let blk = rng.next_u64() % num_4k_blocks;
        let is_write = (rng.next_u64() % 10) < 3;
        let t0 = Instant::now();
        if is_write {
            file.write_all_at(blk_buf.as_slice(), blk * RAND_BLOCK_SIZE as u64)?;
        } else {
            file.read_exact_at(blk_buf.as_mut_slice(), blk * RAND_BLOCK_SIZE as u64)?;
        }
        m_rec.record_ns(t0.elapsed().as_nanos() as u64);
        m_ops += 1;
    }
    let rand4k_mix_iops = m_ops as f64 / t_rm.elapsed().as_secs_f64().max(1e-9);

    // 6. fsync durability storm (4 KiB write + sync_data)
    let mut f_rec = LatencyRecorder::new(16_384);
    let t_fs = Instant::now();
    let mut f_ops = 0u64;
    while t_fs.elapsed() < phase && f_ops < 2000 {
        let blk = (f_ops * 7) % num_4k_blocks;
        let t0 = Instant::now();
        file.write_all_at(blk_buf.as_slice(), blk * RAND_BLOCK_SIZE as u64)?;
        file.sync_data()?;
        f_rec.record_ns(t0.elapsed().as_nanos() as u64);
        f_ops += 1;
    }
    let fsync_ops_per_sec = f_ops as f64 / t_fs.elapsed().as_secs_f64().max(1e-9);

    // 7. Optional DISCARD / punch hole
    let (discard_supported, discard_ms) = if cfg.discard {
        let t_d = Instant::now();
        let ok = try_discard(&file, total_bytes);
        (ok, t_d.elapsed().as_secs_f64() * 1_000.0)
    } else {
        (false, 0.0)
    };

    // 8. Optional CRC32C data integrity verification
    let mut verify_blocks = 0u64;
    let mut verify_errors = 0u64;
    if cfg.verify {
        let count = num_4k_blocks.min(2048);
        let generation = 42u64;
        for blk in 0..count {
            fill_verified_block(blk_buf.as_mut_slice(), blk, generation);
            file.write_all_at(blk_buf.as_slice(), blk * RAND_BLOCK_SIZE as u64)?;
        }
        file.sync_all()?;
        for blk in 0..count {
            file.read_exact_at(blk_buf.as_mut_slice(), blk * RAND_BLOCK_SIZE as u64)?;
            verify_blocks += 1;
            if !check_verified_block(blk_buf.as_slice(), blk, generation) {
                verify_errors += 1;
            }
        }
    }

    Ok(DiskResult {
        path: cfg.path.display().to_string(),
        size_mib: cfg.size_mib,
        direct_io: direct_active,
        seq_write_mb_s,
        seq_read_mb_s,
        rand4k_read_iops,
        rand4k_read_latency: r_rec.summarize(),
        rand4k_write_iops,
        rand4k_write_latency: w_rec.summarize(),
        rand4k_mix_iops,
        rand4k_mix_latency: m_rec.summarize(),
        fsync_ops_per_sec,
        fsync_latency: f_rec.summarize(),
        discard_supported,
        discard_ms,
        verify_blocks_checked: verify_blocks,
        verify_errors,
    })
}
