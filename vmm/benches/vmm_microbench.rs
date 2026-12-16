// SPDX-License-Identifier: MIT
//! Tier 1 Host-Only Rust Micro-Benchmarks for RenkuOS VMM.
//!
//! Runs with zero VM boot time via `MockBackend` + `GuestMemoryMmap` to profile
//! pure Rust hot paths:
//!   - `IoManager` global mutex contention (1 vs 4 threads)
//!   - `iced-x86` MMIO instruction decoding
//!   - `Qcow2Image` (cold alloc, warm overwrite, rand 4K, L2 cache thrash >512 tables, discard)
//!   - `BlockDevice` full VirtIO descriptor-ring round-trip (Raw vs QCOW2)
//!   - `VirtioNetDevice` TX checksum offload + `UserNetBackend` (`smoltcp`) ICMP Echo loop
//!   - `VirtioFsDevice` FUSE v7 lookup / write / read
//!   - `VirtioVsockHdr` encode/decode
//!
//! Usage:
//!   cargo bench -p vmm --bench vmm_microbench
//!   cargo bench -p vmm --bench vmm_microbench -- --json-out /tmp/tier1.json

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::hint::black_box;
use std::mem::size_of;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use iced_x86::{Decoder, DecoderOptions};
use qcow2::Qcow2Image;
use virtio_bindings::virtio_blk::VIRTIO_BLK_T_IN;
use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
use virtio_device::VirtioMmioDevice;
use virtio_queue::QueueT;
use vm_device::MutDevicePio;
use vm_device::bus::{PioAddress, PioRange};
use vm_device::device_manager::{IoManager, PioManager};
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
use zerocopy::{AsBytes, FromBytes};

use vmm::devices::virtio::fuse_proto::{
    FUSE_ASYNC_READ, FUSE_BIG_WRITES, FUSE_CREATE, FUSE_DO_READDIRPLUS, FUSE_INIT,
    FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_LOOKUP, FUSE_MAX_PAGES, FUSE_READ,
    FUSE_ROOT_ID, FUSE_WRITE, FuseCreateIn, FuseEntryOut, FuseInHeader, FuseInitIn, FuseOutHeader,
    FuseReadIn, FuseWriteIn,
};
use vmm::devices::virtio::net_backend::{NetBackend, UserNetConfig};
use vmm::devices::virtio::net_user::UserNetBackend;
use vmm::devices::virtio::virtio_blk::BlockDevice;
use vmm::devices::virtio::virtio_fs::VirtioFsDevice;
use vmm::devices::virtio::virtio_net::complete_tx_checksum;
use vmm::devices::virtio::virtio_pci::VirtioConfigAccess;
use vmm::devices::virtio::virtio_vsock::VirtioVsockHdr;
use vmm::system::backend::NvmmBackend;

struct BenchEntry {
    name: String,
    unit: &'static str,
    value: f64,
    ns_per_op: f64,
}

struct DummyPio {
    counter: u32,
}

impl MutDevicePio for DummyPio {
    fn pio_read(&mut self, _base: PioAddress, _offset: vm_device::bus::PioAddressOffset, data: &mut [u8]) {
        self.counter = self.counter.wrapping_add(1);
        let b = self.counter.to_le_bytes();
        let n = data.len().min(4);
        data[..n].copy_from_slice(&b[..n]);
    }

    fn pio_write(&mut self, _base: PioAddress, _offset: vm_device::bus::PioAddressOffset, data: &[u8]) {
        if let Some(&first) = data.first() {
            self.counter = self.counter.wrapping_add(u32::from(first));
        }
    }
}

fn bench_io_manager_pio(threads: usize, duration: Duration) -> (f64, f64) {
    let mut mgr = IoManager::new();
    let dev = Arc::new(Mutex::new(DummyPio { counter: 0 }));
    mgr.register_pio(PioRange::new(PioAddress(0x608), 8).unwrap(), dev)
        .unwrap();
    let mgr = Arc::new(RwLock::new(mgr));

    let stop = Arc::new(AtomicBool::new(false));
    let ops = Arc::new(AtomicU64::new(0));
    let bar = Arc::new(Barrier::new(threads + 1));

    let mut hs = Vec::with_capacity(threads);
    for _ in 0..threads {
        let mgr_c = mgr.clone();
        let stop_c = stop.clone();
        let ops_c = ops.clone();
        let bar_c = bar.clone();
        hs.push(thread::spawn(move || {
            let mut buf = [0u8; 4];
            let mut local = 0u64;
            bar_c.wait();
            while !stop_c.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    let guard = mgr_c.read().unwrap();
                    let _ = guard.pio_read(PioAddress(0x608), &mut buf);
                    black_box(buf);
                }
                local += 64;
            }
            ops_c.fetch_add(local, Ordering::Relaxed);
        }));
    }

    bar.wait();
    let start = Instant::now();
    thread::sleep(duration);
    stop.store(true, Ordering::Release);
    for h in hs {
        h.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let total = ops.load(Ordering::Relaxed);
    let rate = total as f64 / elapsed;
    let ns = (elapsed * 1e9 * threads as f64) / total.max(1) as f64;
    (rate, ns)
}

fn bench_iced_mmio_decode(duration: Duration) -> (f64, f64) {
    // Representative x86_64 MMIO instructions: mov eax, [rcx+0x10]; mov [rdx], r8d; movzx eax, word ptr [rsi]
    let samples: [&[u8]; 3] = [
        &[0x8b, 0x41, 0x10],
        &[0x44, 0x89, 0x02],
        &[0x0f, 0xb7, 0x06],
    ];
    let start = Instant::now();
    let mut ops = 0u64;
    let mut acc = 0usize;
    while start.elapsed() < duration {
        for _ in 0..1024 {
            let bytes = samples[(ops as usize) % samples.len()];
            let mut decoder = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
            if let Some(inst) = decoder.iter().next() {
                acc = acc.wrapping_add(inst.len());
            }
            ops += 1;
        }
    }
    black_box(acc);
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    (ops as f64 / elapsed, (elapsed * 1e9) / ops.max(1) as f64)
}

fn bench_qcow2(results: &mut Vec<BenchEntry>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bench.qcow2");
    // 4 GiB virtual disk -> 512 MiB per L2 table -> 8 L1 entries; to exceed 512 L2 cache entries
    // we create a 512 GiB sparse virtual disk (1024 L2 tables of 512 MiB each = 512 GiB)
    let mut img = Qcow2Image::create_empty(&path, 512 * 1024 * 1024 * 1024).unwrap();
    let buf64 = vec![0xA5u8; 64 * 1024];
    let mut rbuf4 = vec![0u8; 4096];

    // 1. Cold cluster allocation (16 MiB sequential = 256 clusters)
    let cold_clusters = 256u64;
    let t0 = Instant::now();
    for i in 0..cold_clusters {
        img.write_at(i * 65536, &buf64).unwrap();
    }
    let dt = t0.elapsed().as_secs_f64().max(1e-9);
    let mb_s = (cold_clusters as f64 * 64.0 / 1024.0) / dt;
    results.push(BenchEntry {
        name: "qcow2_cold_alloc_64k".into(),
        unit: "MB/s",
        value: mb_s,
        ns_per_op: (dt * 1e9) / cold_clusters as f64,
    });

    // 2. Warm overwrite (16 MiB sequential over already-allocated clusters)
    let t1 = Instant::now();
    for i in 0..cold_clusters {
        img.write_at(i * 65536, &buf64).unwrap();
    }
    let dt1 = t1.elapsed().as_secs_f64().max(1e-9);
    results.push(BenchEntry {
        name: "qcow2_warm_overwrite_64k".into(),
        unit: "MB/s",
        value: (cold_clusters as f64 * 64.0 / 1024.0) / dt1,
        ns_per_op: (dt1 * 1e9) / cold_clusters as f64,
    });

    // 3. Random 4 KiB read within warm region
    let mut seed = 0x1234_5678_9ABC_DEF0u64;
    let rand_ops = 8000u64;
    let t2 = Instant::now();
    for _ in 0..rand_ops {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        let off = (seed % (cold_clusters * 16)) * 4096;
        img.read_at(off, &mut rbuf4).unwrap();
        black_box(rbuf4[0]);
    }
    let dt2 = t2.elapsed().as_secs_f64().max(1e-9);
    results.push(BenchEntry {
        name: "qcow2_rand4k_read_warm".into(),
        unit: "IOPS",
        value: rand_ops as f64 / dt2,
        ns_per_op: (dt2 * 1e9) / rand_ops as f64,
    });

    // 4. L2 cache thrash: touch 600 distinct L2 tables (each L2 covers 512 MiB @ 64K clusters)
    //    exceeding MAX_L2_CACHE_ENTRIES = 512
    let l2_span = 512 * 1024 * 1024u64;
    let w4 = [0x5Au8; 4096];
    let tables = 540u64;
    for t in 0..tables {
        img.write_at(t * l2_span, &w4).unwrap();
    }
    let thrash_ops = 2000u64;
    let t3 = Instant::now();
    for i in 0..thrash_ops {
        let off = (i % tables) * l2_span;
        img.read_at(off, &mut rbuf4).unwrap();
        black_box(rbuf4[0]);
    }
    let dt3 = t3.elapsed().as_secs_f64().max(1e-9);
    results.push(BenchEntry {
        name: "qcow2_l2_thrash_4k_read".into(),
        unit: "IOPS",
        value: thrash_ops as f64 / dt3,
        ns_per_op: (dt3 * 1e9) / thrash_ops as f64,
    });

    // 5. Discard + re-allocate 128 clusters
    let t4 = Instant::now();
    img.discard(0, 128 * 65536).unwrap();
    for i in 0..128u64 {
        img.write_at(i * 65536, &buf64).unwrap();
    }
    let dt4 = t4.elapsed().as_secs_f64().max(1e-9);
    results.push(BenchEntry {
        name: "qcow2_discard_realloc_64k".into(),
        unit: "MB/s",
        value: (128.0 * 64.0 / 1024.0) / dt4,
        ns_per_op: (dt4 * 1e9) / 128.0,
    });
}

/// Drive a real VirtIO descriptor ring through `BlockDevice::queue_notify(0)`.
fn bench_virtio_blk_ring(is_qcow2: bool, iters: u64) -> (f64, f64) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(if is_qcow2 { "d.qcow2" } else { "d.raw" });
    if is_qcow2 {
        let mut img = Qcow2Image::create_empty(&path, 8 * 1024 * 1024).unwrap();
        let data = vec![0x77u8; 64 * 1024];
        for i in 0..16u64 {
            img.write_at(i * 65536, &data).unwrap();
        }
        img.flush().unwrap();
    } else {
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        f.set_len(8 * 1024 * 1024).unwrap();
    }

    let file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let mut dev = BlockDevice::<NvmmBackend>::new(file).unwrap();
    let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 2 * 1024 * 1024)]).unwrap();
    dev.set_memory(mem.clone());

    let desc_addr = 0x1000u64;
    let avail_addr = 0x2000u64;
    let used_addr = 0x3000u64;
    let hdr_addr = 0x4000u64;
    let data_addr = 0x5000u64;
    let status_addr = 0x7000u64;

    dev.with_config(|cfg| {
        let q = &mut cfg.queues[0];
        q.set_size(256);
        q.set_desc_table_address(Some(desc_addr as u32), Some(0));
        q.set_avail_ring_address(Some(avail_addr as u32), Some(0));
        q.set_used_ring_address(Some(used_addr as u32), Some(0));
        q.set_ready(true);
    });

    // Write static 3-descriptor chain (0: req hdr 16B, 1: 4KiB read buf, 2: 1B status)
    let write_desc = |idx: u64, addr: u64, len: u32, flags: u16, next: u16| {
        let base = desc_addr + idx * 16;
        mem.write_obj(addr, GuestAddress(base)).unwrap();
        mem.write_obj(len, GuestAddress(base + 8)).unwrap();
        mem.write_obj(flags, GuestAddress(base + 12)).unwrap();
        mem.write_obj(next, GuestAddress(base + 14)).unwrap();
    };
    write_desc(0, hdr_addr, 16, VRING_DESC_F_NEXT as u16, 1);
    write_desc(
        1,
        data_addr,
        4096,
        (VRING_DESC_F_NEXT | VRING_DESC_F_WRITE) as u16,
        2,
    );
    write_desc(2, status_addr, 1, VRING_DESC_F_WRITE as u16, 0);

    // Virtio-blk request header: type = IN, reserved = 0, sector = 0
    mem.write_obj(VIRTIO_BLK_T_IN, GuestAddress(hdr_addr)).unwrap();
    mem.write_obj(0u32, GuestAddress(hdr_addr + 4)).unwrap();
    mem.write_obj(0u64, GuestAddress(hdr_addr + 8)).unwrap();

    let t0 = Instant::now();
    for i in 0..iters {
        let sector = (i % 256) * 8;
        mem.write_obj(sector, GuestAddress(hdr_addr + 8)).unwrap();
        let avail_slot = i % 256;
        mem.write_obj(0u16, GuestAddress(avail_addr + 4 + avail_slot * 2))
            .unwrap();
        mem.write_obj((i + 1) as u16, GuestAddress(avail_addr + 2))
            .unwrap();
        dev.queue_notify(0);
    }
    let dt = t0.elapsed().as_secs_f64().max(1e-9);
    (iters as f64 / dt, (dt * 1e9) / iters as f64)
}

fn bench_net_tx_checksum(duration: Duration) -> (f64, f64) {
    let mut frame = vec![0x3Cu8; 1514];
    frame[12] = 0x08;
    frame[13] = 0x00; // IPv4
    frame[23] = 6; // TCP
    let start = Instant::now();
    let mut ops = 0u64;
    while start.elapsed() < duration {
        for _ in 0..512 {
            frame[50] = 0;
            frame[51] = 0;
            complete_tx_checksum(&mut frame, 34, 16);
            black_box(frame[50]);
        }
        ops += 512;
    }
    let dt = start.elapsed().as_secs_f64().max(1e-9);
    let mb_s = (ops as f64 * 1500.0 / (1024.0 * 1024.0)) / dt;
    (mb_s, (dt * 1e9) / ops.max(1) as f64)
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in hdr.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_icmp_echo_frame(seq: u16) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 64];
    // Dst MAC: gateway 52:54:00:12:35:02, Src MAC: guest 52:54:00:12:34:56
    f[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x35, 0x02]);
    f[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header: 10.0.2.15 -> 10.0.2.2, ICMP (proto=1)
    let ip = &mut f[14..34];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(84u16).to_be_bytes());
    ip[4..6].copy_from_slice(&seq.to_be_bytes());
    ip[8] = 64;
    ip[9] = 1;
    ip[12..16].copy_from_slice(&[10, 0, 2, 15]);
    ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
    let ip_csum = ipv4_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    // ICMP echo request (type=8, code=0)
    let icmp = &mut f[34..98];
    icmp[0] = 8;
    icmp[4..6].copy_from_slice(&1u16.to_be_bytes());
    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
    let ic_csum = ipv4_checksum(icmp);
    icmp[2..4].copy_from_slice(&ic_csum.to_be_bytes());
    f
}

fn build_arp_request_frame() -> Vec<u8> {
    let mut f = vec![0u8; 42];
    f[0..6].copy_from_slice(&[0xFF; 6]); // Broadcast
    f[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]); // Guest MAC
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes()); // ARP
    f[14..16].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
    f[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    f[18] = 6; // HLEN
    f[19] = 4; // PLEN
    f[20..22].copy_from_slice(&1u16.to_be_bytes()); // Request
    f[22..28].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[28..32].copy_from_slice(&[10, 0, 2, 15]);
    f[32..38].copy_from_slice(&[0; 6]);
    f[38..42].copy_from_slice(&[10, 0, 2, 2]);
    f
}

fn bench_smoltcp_icmp_echo(iters: u64) -> (f64, f64) {
    let mut backend = UserNetBackend::new(UserNetConfig::default()).unwrap();
    let mut rx = [0u8; 2048];
    // Prime smoltcp ARP neighbor table for 10.0.2.15
    backend.send_frame(&build_arp_request_frame()).unwrap();
    backend.poll_now().unwrap();
    while backend.recv_frame(&mut rx).unwrap().is_some() {}

    let t0 = Instant::now();
    let mut replies = 0u64;
    for i in 1..=iters {
        let frame = build_icmp_echo_frame(i as u16);
        backend.send_frame(&frame).unwrap();
        backend.poll_now().unwrap();
        while let Some(n) = backend.recv_frame(&mut rx).unwrap() {
            if n >= 35 && rx[12] == 0x08 && rx[13] == 0x00 && rx[34] == 0 {
                replies += 1;
            }
        }
    }
    let dt = t0.elapsed().as_secs_f64().max(1e-9);
    assert!(replies > 0, "expected ICMP echo replies from smoltcp");
    (replies as f64 / dt, (dt * 1e9) / replies as f64)
}

fn make_fuse_req(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
    let hdr = FuseInHeader {
        len: (size_of::<FuseInHeader>() + body.len()) as u32,
        opcode,
        unique,
        nodeid,
        uid: 0,
        gid: 0,
        pid: 1,
        total_extlen: 0,
        padding: 0,
    };
    let mut out = Vec::with_capacity(hdr.len as usize);
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

fn bench_virtio_fs(results: &mut Vec<BenchEntry>) {
    let root = tempfile::tempdir().unwrap();
    let mut dev = VirtioFsDevice::<NvmmBackend>::new("hostfs", root.path().to_path_buf()).unwrap();

    let init_in = FuseInitIn {
        major: FUSE_KERNEL_VERSION,
        minor: FUSE_KERNEL_MINOR_VERSION,
        max_readahead: 131072,
        flags: FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_DO_READDIRPLUS | FUSE_MAX_PAGES,
        ..Default::default()
    };
    let _ = dev
        .handle_fuse_request(&make_fuse_req(FUSE_INIT, 1, 0, init_in.as_bytes()))
        .unwrap();

    // Create test file
    let mut create_body = FuseCreateIn {
        flags: libc::O_RDWR as u32 | libc::O_CREAT as u32,
        mode: 0o100644,
        umask: 0,
        open_flags: 0,
    }
    .as_bytes()
    .to_vec();
    create_body.extend_from_slice(b"bench.bin\0");
    let rep = dev
        .handle_fuse_request(&make_fuse_req(FUSE_CREATE, 2, FUSE_ROOT_ID, &create_body))
        .unwrap();
    let out_hdr = FuseOutHeader::read_from(&rep[..16]).unwrap();
    assert_eq!(out_hdr.error, 0);
    let entry = FuseEntryOut::read_from(&rep[16..16 + size_of::<FuseEntryOut>()]).unwrap();
    let fh_off = 16 + size_of::<FuseEntryOut>();
    let fh = u64::from_le_bytes(rep[fh_off..fh_off + 8].try_into().unwrap());

    // 1. FUSE_LOOKUP rate (highlights fs::canonicalize cost)
    let lookup_req = make_fuse_req(FUSE_LOOKUP, 3, FUSE_ROOT_ID, b"bench.bin\0");
    let lookup_iters = 5000u64;
    let t0 = Instant::now();
    for _ in 0..lookup_iters {
        let r = dev.handle_fuse_request(&lookup_req).unwrap();
        black_box(r.len());
    }
    let dt0 = t0.elapsed().as_secs_f64().max(1e-9);
    results.push(BenchEntry {
        name: "virtio_fs_fuse_lookup".into(),
        unit: "ops/s",
        value: lookup_iters as f64 / dt0,
        ns_per_op: (dt0 * 1e9) / lookup_iters as f64,
    });

    // 2. FUSE_WRITE 64 KiB
    let payload = vec![0x61u8; 64 * 1024];
    let mut wr_body = FuseWriteIn {
        fh,
        offset: 0,
        size: payload.len() as u32,
        write_flags: 0,
        lock_owner: 0,
        flags: 0,
        padding: 0,
    }
    .as_bytes()
    .to_vec();
    wr_body.extend_from_slice(&payload);
    let wr_req = make_fuse_req(FUSE_WRITE, 4, entry.nodeid, &wr_body);
    let rw_iters = 1000u64;
    let t1 = Instant::now();
    for _ in 0..rw_iters {
        let r = dev.handle_fuse_request(&wr_req).unwrap();
        black_box(r.len());
    }
    let dt1 = t1.elapsed().as_secs_f64().max(1e-9);
    results.push(BenchEntry {
        name: "virtio_fs_fuse_write_64k".into(),
        unit: "MB/s",
        value: (rw_iters as f64 * 64.0 / 1024.0) / dt1,
        ns_per_op: (dt1 * 1e9) / rw_iters as f64,
    });

    // 3. FUSE_READ 64 KiB
    let rd_in = FuseReadIn {
        fh,
        offset: 0,
        size: 64 * 1024,
        read_flags: 0,
        lock_owner: 0,
        flags: 0,
        padding: 0,
    };
    let rd_req = make_fuse_req(FUSE_READ, 5, entry.nodeid, rd_in.as_bytes());
    let t2 = Instant::now();
    for _ in 0..rw_iters {
        let r = dev.handle_fuse_request(&rd_req).unwrap();
        black_box(r.len());
    }
    let dt2 = t2.elapsed().as_secs_f64().max(1e-9);
    results.push(BenchEntry {
        name: "virtio_fs_fuse_read_64k".into(),
        unit: "MB/s",
        value: (rw_iters as f64 * 64.0 / 1024.0) / dt2,
        ns_per_op: (dt2 * 1e9) / rw_iters as f64,
    });
}

fn bench_vsock_hdr(duration: Duration) -> (f64, f64) {
    let hdr = VirtioVsockHdr {
        src_cid: 3,
        dst_cid: 2,
        src_port: 10001,
        dst_port: 5000,
        len: 4096,
        r#type: 1,
        op: 5,
        flags: 0,
        buf_alloc: 1_048_576,
        fwd_cnt: 65536,
    };
    let start = Instant::now();
    let mut ops = 0u64;
    let mut acc = 0u32;
    while start.elapsed() < duration {
        for _ in 0..2048 {
            let raw = hdr.to_bytes();
            let parsed = VirtioVsockHdr::from_bytes(&raw).unwrap();
            let pay_len = parsed.len;
            acc = acc.wrapping_add(pay_len);
        }
        ops += 2048;
    }
    black_box(acc);
    let dt = start.elapsed().as_secs_f64().max(1e-9);
    (ops as f64 / dt, (dt * 1e9) / ops.max(1) as f64)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut json_out: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--json-out"
            && let Some(p) = args.get(i + 1)
        {
            json_out = Some(PathBuf::from(p));
            i += 1;
        }
        i += 1;
    }

    let phase = Duration::from_millis(300);
    let mut results = Vec::new();

    let (r1, ns1) = bench_io_manager_pio(1, phase);
    results.push(BenchEntry {
        name: "io_manager_pio_1t".into(),
        unit: "ops/s",
        value: r1,
        ns_per_op: ns1,
    });

    let (r4, ns4) = bench_io_manager_pio(4, phase);
    results.push(BenchEntry {
        name: "io_manager_pio_4t".into(),
        unit: "ops/s",
        value: r4,
        ns_per_op: ns4,
    });

    let (dec_r, dec_ns) = bench_iced_mmio_decode(phase);
    results.push(BenchEntry {
        name: "mmio_iced_x86_decode".into(),
        unit: "ops/s",
        value: dec_r,
        ns_per_op: dec_ns,
    });

    bench_qcow2(&mut results);

    let (blk_raw_r, blk_raw_ns) = bench_virtio_blk_ring(false, 4000);
    results.push(BenchEntry {
        name: "virtio_blk_raw_ring_4k".into(),
        unit: "IOPS",
        value: blk_raw_r,
        ns_per_op: blk_raw_ns,
    });

    let (blk_qc_r, blk_qc_ns) = bench_virtio_blk_ring(true, 4000);
    results.push(BenchEntry {
        name: "virtio_blk_qcow2_ring_4k".into(),
        unit: "IOPS",
        value: blk_qc_r,
        ns_per_op: blk_qc_ns,
    });

    let (csum_mb, csum_ns) = bench_net_tx_checksum(phase);
    results.push(BenchEntry {
        name: "virtio_net_tx_csum_1500b".into(),
        unit: "MB/s",
        value: csum_mb,
        ns_per_op: csum_ns,
    });

    let (icmp_r, icmp_ns) = bench_smoltcp_icmp_echo(5000);
    results.push(BenchEntry {
        name: "net_user_smoltcp_icmp_echo".into(),
        unit: "pps",
        value: icmp_r,
        ns_per_op: icmp_ns,
    });

    bench_virtio_fs(&mut results);

    let (vs_r, vs_ns) = bench_vsock_hdr(phase);
    results.push(BenchEntry {
        name: "virtio_vsock_hdr_roundtrip".into(),
        unit: "ops/s",
        value: vs_r,
        ns_per_op: vs_ns,
    });

    println!(
        "{:<30} {:>14} {:<8} {:>12}",
        "BENCHMARK", "THROUGHPUT", "UNIT", "NS/OP"
    );
    println!("{}", "-".repeat(68));
    for r in &results {
        println!(
            "{:<30} {:>14.2} {:<8} {:>12.1}",
            r.name, r.value, r.unit, r.ns_per_op
        );
    }

    if let Some(path) = json_out {
        let mut json = String::from("{\n  \"suite\": \"tier1_microbench\",\n  \"benchmarks\": {\n");
        for (idx, r) in results.iter().enumerate() {
            let comma = if idx + 1 < results.len() { "," } else { "" };
            let _ = writeln!(
                json,
                "    \"{}\": {{\"value\": {:.3}, \"unit\": \"{}\", \"ns_per_op\": {:.2}}}{}",
                r.name, r.value, r.unit, r.ns_per_op, comma
            );
        }
        json.push_str("  }\n}\n");
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, json).unwrap();
        println!("\nWrote Tier 1 JSON report to {}", path.display());
    }
}
