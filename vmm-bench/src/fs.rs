// SPDX-License-Identifier: MIT
//! Shared filesystem (VirtIO-FS / VirtIO-9P / native FS) metadata & streaming RW benchmark.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use crate::stats::{LatencyRecorder, LatencySummary, Rng64, crc32c, json_escape};

pub struct FsConfig {
    pub dir: PathBuf,
    pub files: usize,
    pub file_size_kb: usize,
    pub stream_mib: usize,
}

pub struct FsResult {
    pub dir: String,
    pub files: usize,
    pub create_ops_per_sec: f64,
    pub create_latency: LatencySummary,
    pub stat_ops_per_sec: f64,
    pub stat_latency: LatencySummary,
    pub readdir_entries_per_sec: f64,
    pub rename_ops_per_sec: f64,
    pub unlink_ops_per_sec: f64,
    pub stream_write_mb_s: f64,
    pub stream_read_mb_s: f64,
    pub integrity_ok: bool,
}

impl FsResult {
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"suite\": \"fs\",");
        let _ = writeln!(out, "  \"dir\": {},", json_escape(&self.dir));
        let _ = writeln!(out, "  \"files\": {},", self.files);
        let _ = writeln!(out, "  \"create_ops_per_sec\": {:.2},", self.create_ops_per_sec);
        let _ = writeln!(out, "  \"create_latency\": {},", self.create_latency.to_json());
        let _ = writeln!(out, "  \"stat_ops_per_sec\": {:.2},", self.stat_ops_per_sec);
        let _ = writeln!(out, "  \"stat_latency\": {},", self.stat_latency.to_json());
        let _ = writeln!(
            out,
            "  \"readdir_entries_per_sec\": {:.2},",
            self.readdir_entries_per_sec
        );
        let _ = writeln!(out, "  \"rename_ops_per_sec\": {:.2},", self.rename_ops_per_sec);
        let _ = writeln!(out, "  \"unlink_ops_per_sec\": {:.2},", self.unlink_ops_per_sec);
        let _ = writeln!(out, "  \"stream_write_mb_s\": {:.3},", self.stream_write_mb_s);
        let _ = writeln!(out, "  \"stream_read_mb_s\": {:.3},", self.stream_read_mb_s);
        let _ = writeln!(out, "  \"integrity_ok\": {}", self.integrity_ok);
        let _ = write!(out, "}}");
        out
    }
}

pub fn run(cfg: &FsConfig) -> io::Result<FsResult> {
    let work = cfg.dir.join(format!("vmm_bench_fs_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work)?;

    let num_dirs = 16usize;
    for d in 0..num_dirs {
        fs::create_dir_all(work.join(format!("d{d:02}")))?;
    }

    let n = cfg.files.max(16);
    let mut payload = vec![0u8; cfg.file_size_kb.max(1) * 1024];
    let mut rng = Rng64::new(0xF5_57A7);
    rng.fill_bytes(&mut payload);

    // 1. Create + write small files
    let mut create_rec = LatencyRecorder::new(16_384);
    let t_create = Instant::now();
    for i in 0..n {
        let p = work.join(format!("d{:02}/f_{i:06}.dat", i % num_dirs));
        let t0 = Instant::now();
        let mut f = File::create(&p)?;
        f.write_all(&payload)?;
        create_rec.record_ns(t0.elapsed().as_nanos() as u64);
    }
    let create_ops_per_sec = n as f64 / t_create.elapsed().as_secs_f64().max(1e-9);

    // 2. Stat storm
    let mut stat_rec = LatencyRecorder::new(16_384);
    let t_stat = Instant::now();
    for i in 0..n {
        let p = work.join(format!("d{:02}/f_{i:06}.dat", i % num_dirs));
        let t0 = Instant::now();
        let _ = fs::metadata(&p)?;
        stat_rec.record_ns(t0.elapsed().as_nanos() as u64);
    }
    let stat_ops_per_sec = n as f64 / t_stat.elapsed().as_secs_f64().max(1e-9);

    // 3. Readdir across subdirectories
    let t_rd = Instant::now();
    let mut entries = 0usize;
    for d in 0..num_dirs {
        for ent in fs::read_dir(work.join(format!("d{d:02}")))? {
            let _ = ent?;
            entries += 1;
        }
    }
    let readdir_entries_per_sec = entries as f64 / t_rd.elapsed().as_secs_f64().max(1e-9);

    // 4. Rename storm
    let t_ren = Instant::now();
    for i in 0..n {
        let src = work.join(format!("d{:02}/f_{i:06}.dat", i % num_dirs));
        let dst = work.join(format!("d{:02}/r_{i:06}.dat", i % num_dirs));
        fs::rename(&src, &dst)?;
    }
    let rename_ops_per_sec = n as f64 / t_ren.elapsed().as_secs_f64().max(1e-9);

    // 5. Unlink storm
    let t_un = Instant::now();
    for i in 0..n {
        let dst = work.join(format!("d{:02}/r_{i:06}.dat", i % num_dirs));
        fs::remove_file(&dst)?;
    }
    let unlink_ops_per_sec = n as f64 / t_un.elapsed().as_secs_f64().max(1e-9);

    // 6. Streaming large file write + read + CRC32C verify
    let stream_path = work.join("stream.bin");
    let stream_bytes = cfg.stream_mib.max(1) * 1024 * 1024;
    let mut chunk = vec![0u8; 64 * 1024];
    rng.fill_bytes(&mut chunk);
    let expected_chunk_crc = crc32c(&chunk);

    let t_sw = Instant::now();
    {
        let mut f = File::create(&stream_path)?;
        let mut rem = stream_bytes;
        while rem > 0 {
            let w = rem.min(chunk.len());
            f.write_all(&chunk[..w])?;
            rem -= w;
        }
        f.sync_all()?;
    }
    let stream_write_mb_s =
        (stream_bytes as f64 / (1024.0 * 1024.0)) / t_sw.elapsed().as_secs_f64().max(1e-9);

    let mut integrity_ok = true;
    let t_sr = Instant::now();
    {
        let mut f = File::open(&stream_path)?;
        let mut rbuf = vec![0u8; chunk.len()];
        let mut rem = stream_bytes;
        while rem > 0 {
            let r = rem.min(rbuf.len());
            f.read_exact(&mut rbuf[..r])?;
            if r == chunk.len() && crc32c(&rbuf) != expected_chunk_crc {
                integrity_ok = false;
            }
            rem -= r;
        }
    }
    let stream_read_mb_s =
        (stream_bytes as f64 / (1024.0 * 1024.0)) / t_sr.elapsed().as_secs_f64().max(1e-9);

    let _ = fs::remove_dir_all(&work);

    Ok(FsResult {
        dir: cfg.dir.display().to_string(),
        files: n,
        create_ops_per_sec,
        create_latency: create_rec.summarize(),
        stat_ops_per_sec,
        stat_latency: stat_rec.summarize(),
        readdir_entries_per_sec,
        rename_ops_per_sec,
        unlink_ops_per_sec,
        stream_write_mb_s,
        stream_read_mb_s,
        integrity_ok,
    })
}
