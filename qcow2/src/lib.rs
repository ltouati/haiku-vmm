// SPDX-License-Identifier: MIT
//! Pure-Rust thin-provisioned QCOW2 v2/v3 virtual disk engine.
//!
//! Provides WSL2-VHDX-equivalent thin provisioning and `DISCARD` (`fstrim`) space
//! reclamation on filesystems without native sparse-file support (such as RenkuOS BFS),
//! while maintaining full on-disk compatibility with `qemu-img`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static CONVERT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const QCOW2_MAGIC: u32 = 0x5146_49FB; // "QFI\xfb"
pub const QCOW2_DEFAULT_CLUSTER_BITS: u32 = 16; // 64 KiB clusters
const QCOW2_V3_HEADER_SIZE: u32 = 104;
const QCOW2_OFLAG_COPIED: u64 = 1 << 63;
const QCOW2_OFLAG_COMPRESSED: u64 = 1 << 62;
const QCOW2_L2_ZERO_FLAG: u64 = 1 << 0;
const QCOW2_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const QCOW2_INCOMPAT_DIRTY: u64 = 1 << 0;
const MAX_VIRTUAL_SIZE: u64 = 16 * 1024 * 1024 * 1024 * 1024; // 16 TiB
const MAX_L2_CACHE_ENTRIES: usize = 512;
const MAX_FREE_CLUSTERS: usize = 65_536;
const MAX_COMPACT_RELOCATIONS_PER_CALL: usize = 256;
const MAX_COMPACT_OWNERS: usize = 65_536;

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg.into())
}

fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_be_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn write_be_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

fn write_be_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn write_be_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (prefix, aligned, suffix) = unsafe { buf.align_to::<u128>() };
    prefix.iter().all(|&b| b == 0)
        && aligned.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

/// Quick probe: returns `true` if `file` begins with the 4-byte QCOW2 magic (`QFI\xfb`).
pub fn is_qcow2_file(file: &File) -> io::Result<bool> {
    let mut magic = [0u8; 4];
    match file.read_exact_at(&mut magic, 0) {
        Ok(()) => Ok(u32::from_be_bytes(magic) == QCOW2_MAGIC),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

/// Pure-Rust QCOW2 v2/v3 thin-provisioned virtual disk image.
pub struct Qcow2Image {
    file: File,
    read_only: bool,
    virtual_size: u64,
    cluster_bits: u32,
    cluster_size: u64,
    l2_entries: u64,
    l1_table_offset: u64,
    l1_table: Vec<u64>,
    l2_cache: HashMap<u64, Vec<u64>>,
    refcount_table_offset: u64,
    refcount_table: Vec<u64>,
    refcount_bits: u32,
    refcount_block_entries: u64,
    next_free_offset: u64,
    free_clusters: BTreeSet<u64>,
    reserved_meta: HashSet<u64>,
    l2_clusters: HashSet<u64>,
    cluster_scratch: Vec<u8>,
    dirty_since_flush: bool,
}

impl Qcow2Image {
    /// Open and validate an existing QCOW2 v2/v3 image.
    pub fn open(file: File, read_only: bool) -> io::Result<Self> {
        let mut hdr = [0u8; 104];
        file.read_exact_at(&mut hdr[..72], 0)?;
        let magic = read_be_u32(&hdr, 0);
        if magic != QCOW2_MAGIC {
            return Err(invalid_data("not a QCOW2 file"));
        }
        let version = read_be_u32(&hdr, 4);
        if version != 2 && version != 3 {
            return Err(invalid_data(format!("unsupported QCOW2 version {version}")));
        }
        let backing_file_offset = read_be_u64(&hdr, 8);
        if backing_file_offset != 0 {
            return Err(invalid_data("QCOW2 backing files are not supported"));
        }
        let cluster_bits = read_be_u32(&hdr, 20);
        if !(9..=21).contains(&cluster_bits) {
            return Err(invalid_data(format!(
                "invalid QCOW2 cluster_bits {cluster_bits}"
            )));
        }
        let cluster_size = 1u64 << cluster_bits;
        let virtual_size = read_be_u64(&hdr, 24);
        if virtual_size == 0 || virtual_size > MAX_VIRTUAL_SIZE {
            return Err(invalid_data(format!(
                "invalid QCOW2 virtual size {virtual_size}"
            )));
        }
        let crypt_method = read_be_u32(&hdr, 32);
        if crypt_method != 0 {
            return Err(invalid_data("encrypted QCOW2 images are not supported"));
        }
        let l1_size = read_be_u32(&hdr, 36) as usize;
        let l1_table_offset = read_be_u64(&hdr, 40);
        let refcount_table_offset = read_be_u64(&hdr, 48);
        let refcount_table_clusters = read_be_u32(&hdr, 56) as u64;
        let nb_snapshots = read_be_u32(&hdr, 60);
        if nb_snapshots != 0 {
            return Err(invalid_data("QCOW2 internal snapshots are not supported"));
        }

        let mut refcount_order = 4u32; // v2 fixed 16-bit refcounts
        if version == 3 {
            file.read_exact_at(&mut hdr[72..104], 72)?;
            let incompat = read_be_u64(&hdr, 72);
            if (incompat & !QCOW2_INCOMPAT_DIRTY) != 0 {
                return Err(invalid_data(format!(
                    "unsupported QCOW2 incompatible features {incompat:#x}"
                )));
            }
            if !read_only && (incompat & QCOW2_INCOMPAT_DIRTY) != 0 {
                return Err(invalid_data(
                    "refusing to open dirty QCOW2 image read-write without refcount repair",
                ));
            }
            refcount_order = read_be_u32(&hdr, 96);
            if refcount_order != 4 {
                return Err(invalid_data(format!(
                    "unsupported QCOW2 refcount_order {refcount_order} (expected 4 / 16-bit)"
                )));
            }
            let header_length = read_be_u32(&hdr, 100);
            if header_length < QCOW2_V3_HEADER_SIZE || u64::from(header_length) > cluster_size {
                return Err(invalid_data(format!(
                    "invalid QCOW2 v3 header_length {header_length}"
                )));
            }
        }
        let needs_clear_autoclear = version == 3 && !read_only && read_be_u64(&hdr, 88) != 0;
        let refcount_bits = 1u32 << refcount_order; // 16 bits
        let refcount_block_entries = (cluster_size * 8) / u64::from(refcount_bits);
        let l2_entries = cluster_size / 8;

        let min_l1_entries = virtual_size.div_ceil(cluster_size * l2_entries).max(1) as usize;
        if l1_size < min_l1_entries || l1_size > 4 * 1024 * 1024 {
            return Err(invalid_data(format!("invalid QCOW2 l1_size {l1_size}")));
        }
        if l1_table_offset == 0
            || refcount_table_offset == 0
            || !l1_table_offset.is_multiple_of(cluster_size)
            || !refcount_table_offset.is_multiple_of(cluster_size)
            || refcount_table_clusters == 0
        {
            return Err(invalid_data("invalid or misaligned QCOW2 metadata offsets"));
        }

        let file_len = file.metadata()?.len();
        let next_free_offset = file_len
            .div_ceil(cluster_size)
            .checked_mul(cluster_size)
            .ok_or_else(|| invalid_data("QCOW2 file length overflow"))?;

        let l1_bytes_u64 = (l1_size as u64)
            .checked_mul(8)
            .ok_or_else(|| invalid_data("L1 table size overflow"))?;
        let l1_end = l1_table_offset
            .checked_add(l1_bytes_u64)
            .ok_or_else(|| invalid_data("L1 table offset overflow"))?;
        if l1_end > file_len {
            return Err(invalid_data("QCOW2 L1 table extends past end of file"));
        }

        let rft_bytes_u64 = refcount_table_clusters
            .checked_mul(cluster_size)
            .ok_or_else(|| invalid_data("refcount table size overflow"))?;
        let rft_bytes =
            usize::try_from(rft_bytes_u64).map_err(|_| invalid_data("refcount table too large"))?;
        if rft_bytes > 64 * 1024 * 1024 {
            return Err(invalid_data("refcount table exceeds 64 MiB limit"));
        }
        let rft_end = refcount_table_offset
            .checked_add(rft_bytes_u64)
            .ok_or_else(|| invalid_data("refcount table offset overflow"))?;
        if rft_end > file_len {
            return Err(invalid_data("QCOW2 refcount table extends past end of file"));
        }

        // Track every reserved metadata cluster (Header, L1 table, Refcount table, Refcount blocks)
        // and verify none of them overlap each other.
        let mut reserved_meta = HashSet::new();
        reserved_meta.insert(0u64);
        let l1_clusters = l1_bytes_u64.div_ceil(cluster_size);
        for i in 0..l1_clusters {
            let off = l1_table_offset + i * cluster_size;
            if !reserved_meta.insert(off) {
                return Err(invalid_data("QCOW2 L1 table overlaps reserved metadata"));
            }
        }
        for i in 0..refcount_table_clusters {
            let off = refcount_table_offset + i * cluster_size;
            if !reserved_meta.insert(off) {
                return Err(invalid_data(
                    "QCOW2 refcount table overlaps reserved metadata",
                ));
            }
        }

        let mut l1_raw = vec![0u8; l1_size * 8];
        file.read_exact_at(&mut l1_raw, l1_table_offset)?;
        let mut l1_table = Vec::with_capacity(l1_size);
        for chunk in l1_raw.as_chunks::<8>().0 {
            let entry = u64::from_be_bytes(*chunk);
            let l2_off = entry & QCOW2_OFFSET_MASK;
            if l2_off != 0
                && (!l2_off.is_multiple_of(cluster_size)
                    || l2_off >= next_free_offset
                    || reserved_meta.contains(&l2_off))
            {
                return Err(invalid_data("invalid or overlapping QCOW2 L2 table offset"));
            }
            l1_table.push(entry);
        }

        let mut rft_raw = vec![0u8; rft_bytes];
        file.read_exact_at(&mut rft_raw, refcount_table_offset)?;
        let mut refcount_table = Vec::with_capacity(rft_bytes / 8);
        for chunk in rft_raw.as_chunks::<8>().0 {
            let entry = u64::from_be_bytes(*chunk);
            let rfb_off = entry & QCOW2_OFFSET_MASK;
            if rfb_off != 0
                && (!rfb_off.is_multiple_of(cluster_size)
                    || rfb_off >= next_free_offset
                    || !reserved_meta.insert(rfb_off))
            {
                return Err(invalid_data(
                    "invalid or overlapping QCOW2 refcount block offset",
                ));
            }
            refcount_table.push(entry);
        }

        // Also record all live L2 table clusters so neither free_clusters nor data reads/writes
        // can ever overlap or recycle L2 metadata.
        let mut live_l2_clusters = HashSet::new();
        for &entry in &l1_table {
            let l2_off = entry & QCOW2_OFFSET_MASK;
            if l2_off != 0 {
                if reserved_meta.contains(&l2_off) {
                    return Err(invalid_data("QCOW2 L2 table overlaps refcount block"));
                }
                if !live_l2_clusters.insert(l2_off) {
                    return Err(invalid_data("duplicate QCOW2 L2 table offset"));
                }
            }
        }

        // Per QCOW2 spec, clear unknown autoclear_features on read-write open ONLY after all
        // header/L1/refcount metadata checks have succeeded so corrupt images are never mutated.
        if needs_clear_autoclear {
            file.write_all_at(&0u64.to_be_bytes(), 88)?;
        }

        // Recover previously discarded mid-file clusters (refcount == 0) up to MAX_FREE_CLUSTERS
        // while strictly excluding all reserved metadata and L2 table clusters.
        let mut free_clusters = BTreeSet::new();
        if !read_only {
            let host_clusters = next_free_offset >> cluster_bits;
            let mut rfb_buf = vec![0u8; cluster_size as usize];
            'scan: for (rft_idx, &entry) in refcount_table.iter().enumerate() {
                let base_cluster = (rft_idx as u64).saturating_mul(refcount_block_entries);
                if base_cluster >= host_clusters {
                    break;
                }
                let rfb_off = entry & QCOW2_OFFSET_MASK;
                if rfb_off == 0 {
                    continue;
                }
                file.read_exact_at(&mut rfb_buf, rfb_off)?;
                let limit = (host_clusters - base_cluster).min(refcount_block_entries) as usize;
                for (i, chunk) in rfb_buf.as_chunks::<2>().0.iter().take(limit).enumerate() {
                    let cidx = base_cluster + i as u64;
                    let coff = cidx << cluster_bits;
                    if reserved_meta.contains(&coff) || live_l2_clusters.contains(&coff) {
                        continue;
                    }
                    if u16::from_be_bytes(*chunk) == 0 {
                        free_clusters.insert(coff);
                        if free_clusters.len() >= MAX_FREE_CLUSTERS {
                            break 'scan;
                        }
                    }
                }
            }
        }

        Ok(Self {
            file,
            read_only,
            virtual_size,
            cluster_bits,
            cluster_size,
            l2_entries,
            l1_table_offset,
            l1_table,
            l2_cache: HashMap::new(),
            refcount_table_offset,
            refcount_table,
            refcount_bits,
            refcount_block_entries,
            next_free_offset,
            free_clusters,
            reserved_meta,
            l2_clusters: live_l2_clusters,
            cluster_scratch: Vec::new(),
            dirty_since_flush: false,
        })
    }

    /// Create a brand-new empty thin-provisioned QCOW2 v3 image of `virtual_size` bytes
    /// (64 KiB clusters, ~256 KiB initial size on disk even for a 64 GiB virtual disk).
    pub fn create_empty(path: &Path, virtual_size: u64) -> io::Result<Self> {
        Self::create_empty_internal(path, virtual_size, QCOW2_DEFAULT_CLUSTER_BITS, false)
    }

    /// Internal helper allowing tests to exercise smaller cluster sizes (e.g. refcount block growth).
    #[cfg(test)]
    pub(crate) fn create_empty_with_cluster_bits(
        path: &Path,
        virtual_size: u64,
        cluster_bits: u32,
    ) -> io::Result<Self> {
        Self::create_empty_internal(path, virtual_size, cluster_bits, false)
    }

    fn create_empty_internal(
        path: &Path,
        virtual_size: u64,
        cluster_bits: u32,
        exclusive: bool,
    ) -> io::Result<Self> {
        if !(9..=21).contains(&cluster_bits) {
            return Err(invalid_data(format!("invalid cluster_bits {cluster_bits}")));
        }
        let cluster_size = 1u64 << cluster_bits;
        if virtual_size == 0 || virtual_size > MAX_VIRTUAL_SIZE {
            return Err(invalid_data(format!("invalid virtual_size {virtual_size}")));
        }
        // Round virtual_size up to 512-byte sector boundary.
        let virtual_size = virtual_size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or_else(|| invalid_data("virtual_size overflow"))?;
        let l2_entries = cluster_size / 8;
        let l1_entries = virtual_size.div_ceil(cluster_size * l2_entries).max(1);
        let l1_clusters = (l1_entries * 8).div_ceil(cluster_size);

        // Layout:
        //   Cluster 0: QCOW2 v3 header
        //   Cluster 1: Refcount table (1 cluster = cluster_size/8 refcount blocks)
        //   Cluster 2: Refcount block 0
        //   Cluster 3..3+l1_clusters: L1 table
        let rft_offset = cluster_size;
        let rfb0_offset = 2 * cluster_size;
        let l1_offset = 3 * cluster_size;
        let total_meta_clusters = 3 + l1_clusters;
        let refcount_block_entries = (cluster_size * 8) / 16;
        if total_meta_clusters > refcount_block_entries {
            return Err(invalid_data(
                "initial metadata exceeds first refcount block",
            ));
        }
        let initial_file_len = total_meta_clusters * cluster_size;

        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if exclusive {
            opts.create_new(true);
        } else {
            opts.create(true).truncate(true);
        }
        let mut file = opts.open(path)?;

        let mut hdr = vec![0u8; cluster_size as usize];
        write_be_u32(&mut hdr, 0, QCOW2_MAGIC);
        write_be_u32(&mut hdr, 4, 3); // version 3
        write_be_u64(&mut hdr, 8, 0); // backing_file_offset
        write_be_u32(&mut hdr, 16, 0); // backing_file_size
        write_be_u32(&mut hdr, 20, cluster_bits);
        write_be_u64(&mut hdr, 24, virtual_size);
        write_be_u32(&mut hdr, 32, 0); // crypt_method
        write_be_u32(&mut hdr, 36, l1_entries as u32);
        write_be_u64(&mut hdr, 40, l1_offset);
        write_be_u64(&mut hdr, 48, rft_offset);
        write_be_u32(&mut hdr, 56, 1); // refcount_table_clusters
        write_be_u32(&mut hdr, 60, 0); // nb_snapshots
        write_be_u64(&mut hdr, 64, 0); // snapshots_offset
        write_be_u64(&mut hdr, 72, 0); // incompatible_features
        write_be_u64(&mut hdr, 80, 0); // compatible_features
        write_be_u64(&mut hdr, 88, 0); // autoclear_features
        write_be_u32(&mut hdr, 96, 4); // refcount_order = 4 (16-bit)
        write_be_u32(&mut hdr, 100, QCOW2_V3_HEADER_SIZE);
        file.write_all_at(&hdr, 0)?;

        // Refcount table at Cluster 1: entry 0 -> Cluster 2 (refcount block 0).
        let mut rft = vec![0u8; cluster_size as usize];
        write_be_u64(&mut rft, 0, rfb0_offset);
        file.write_all_at(&rft, rft_offset)?;

        // Refcount block 0 at Cluster 2: mark metadata clusters 0..total_meta_clusters as refcount=1.
        let mut rfb = vec![0u8; cluster_size as usize];
        for c in 0..(total_meta_clusters as usize) {
            write_be_u16(&mut rfb, c * 2, 1);
        }
        file.write_all_at(&rfb, rfb0_offset)?;

        // Zero-initialized L1 table at Cluster 3..
        let zero_cluster = vec![0u8; cluster_size as usize];
        for i in 0..l1_clusters {
            file.write_all_at(&zero_cluster, l1_offset + i * cluster_size)?;
        }
        file.set_len(initial_file_len)?;
        file.sync_data()?;
        file.seek(SeekFrom::Start(0))?;

        Self::open(file, false)
    }

    /// Convert a raw disk image into a thin-provisioned QCOW2 v3 image of at least
    /// `min_virtual_size` bytes, skipping all-zero 64 KiB clusters so the resulting QCOW2
    /// occupies only used blocks on RenkuOS BFS. Atomically renames into `qcow2_path`.
    pub fn convert_raw(
        raw_path: &Path,
        qcow2_path: &Path,
        min_virtual_size: u64,
    ) -> io::Result<u64> {
        let mut raw = File::open(raw_path)?;
        let raw_len = raw.metadata()?.len();
        let virtual_size = raw_len
            .max(min_virtual_size)
            .div_ceil(512)
            .checked_mul(512)
            .ok_or_else(|| invalid_data("QCOW2 virtual_size overflow"))?;

        let seq = CONVERT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = qcow2_path.with_extension(format!("qcow2.tmp.{}.{seq}", std::process::id()));
        let res = (|| -> io::Result<u64> {
            let mut img =
                Self::create_empty_internal(&tmp_path, virtual_size, QCOW2_DEFAULT_CLUSTER_BITS, true)?;
            let cs = img.cluster_size as usize;
            let mut buf = vec![0u8; cs];
            let mut off = 0u64;

            while off < raw_len {
                let to_read = ((raw_len - off) as usize).min(cs);
                let slice = &mut buf[..to_read];
                raw.read_exact(slice)?;
                if !is_all_zero(slice) {
                    img.write_at(off, slice)?;
                }
                off += to_read as u64;
            }
            img.flush()?;
            let final_host_len = img.file.metadata()?.len();
            drop(img);
            std::fs::rename(&tmp_path, qcow2_path)?;
            Ok(final_host_len)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }

    #[must_use]
    pub fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub fn host_size(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    #[must_use]
    pub fn cluster_size(&self) -> u64 {
        self.cluster_size
    }

    fn validate_cluster_offset(&self, offset: u64) -> io::Result<()> {
        if offset == 0
            || !offset.is_multiple_of(self.cluster_size)
            || offset >= self.next_free_offset
            || self.reserved_meta.contains(&offset)
        {
            return Err(invalid_data(
                "invalid, out-of-bounds, or metadata-overlapping QCOW2 cluster offset",
            ));
        }
        Ok(())
    }

    fn validate_data_cluster_offset(&self, offset: u64) -> io::Result<()> {
        self.validate_cluster_offset(offset)?;
        if self.l2_clusters.contains(&offset) {
            return Err(invalid_data(
                "QCOW2 data cluster offset overlaps an L2 metadata table",
            ));
        }
        Ok(())
    }

    fn load_l2_table(&mut self, l2_offset: u64) -> io::Result<&Vec<u64>> {
        self.validate_cluster_offset(l2_offset)?;
        if !self.l2_cache.contains_key(&l2_offset) {
            if self.l2_cache.len() >= MAX_L2_CACHE_ENTRIES
                && let Some(&evict_key) = self.l2_cache.keys().next()
            {
                self.l2_cache.remove(&evict_key);
            }
            let mut raw = vec![0u8; self.cluster_size as usize];
            self.file.read_exact_at(&mut raw, l2_offset)?;
            let mut entries = Vec::with_capacity(self.l2_entries as usize);
            for chunk in raw.as_chunks::<8>().0 {
                entries.push(u64::from_be_bytes(*chunk));
            }
            self.l2_cache.insert(l2_offset, entries);
        }
        Ok(&self.l2_cache[&l2_offset])
    }

    fn alloc_cluster(&mut self) -> io::Result<u64> {
        let offset = if let Some(reused) = self.free_clusters.pop_first() {
            reused
        } else {
            let off = self.next_free_offset;
            self.next_free_offset = self
                .next_free_offset
                .checked_add(self.cluster_size)
                .ok_or_else(|| invalid_data("QCOW2 host offset overflow"))?;
            off
        };
        self.set_refcount(offset, 1)?;
        Ok(offset)
    }

    fn set_refcount(&mut self, cluster_offset: u64, value: u16) -> io::Result<()> {
        let cluster_idx = cluster_offset >> self.cluster_bits;
        let rft_idx = usize::try_from(cluster_idx / self.refcount_block_entries)
            .map_err(|_| invalid_data("QCOW2 refcount table index overflow"))?;
        let rfb_idx = usize::try_from(cluster_idx % self.refcount_block_entries)
            .map_err(|_| invalid_data("QCOW2 refcount block index overflow"))?;

        if rft_idx >= self.refcount_table.len() {
            return Err(invalid_data("QCOW2 refcount table capacity exceeded"));
        }

        let mut rfb_offset = self.refcount_table[rft_idx] & QCOW2_OFFSET_MASK;
        if rfb_offset == 0 {
            // Allocate a fresh zeroed refcount block cluster.
            rfb_offset = self.next_free_offset;
            self.next_free_offset = self
                .next_free_offset
                .checked_add(self.cluster_size)
                .ok_or_else(|| invalid_data("QCOW2 host offset overflow"))?;
            self.reserved_meta.insert(rfb_offset);
            let zero_block = vec![0u8; self.cluster_size as usize];
            self.file.write_all_at(&zero_block, rfb_offset)?;
            self.refcount_table[rft_idx] = rfb_offset;
            self.file.write_all_at(
                &rfb_offset.to_be_bytes(),
                self.refcount_table_offset + (rft_idx as u64) * 8,
            )?;
            // Mark the refcount block cluster itself as refcount=1.
            self.set_refcount(rfb_offset, 1)?;
        } else if !rfb_offset.is_multiple_of(self.cluster_size)
            || rfb_offset >= self.next_free_offset
        {
            return Err(invalid_data("invalid QCOW2 refcount block offset"));
        }

        debug_assert_eq!(self.refcount_bits, 16);
        let byte_off = rfb_offset + (rfb_idx as u64) * 2;
        self.file.write_all_at(&value.to_be_bytes(), byte_off)?;
        self.dirty_since_flush = true;
        Ok(())
    }

    fn ensure_l2_table(&mut self, l1_idx: usize) -> io::Result<u64> {
        let existing = self.l1_table[l1_idx] & QCOW2_OFFSET_MASK;
        if existing != 0 {
            if !existing.is_multiple_of(self.cluster_size) {
                return Err(invalid_data("misaligned QCOW2 L2 table offset"));
            }
            return Ok(existing);
        }
        let l2_offset = self.alloc_cluster()?;
        let zeros = vec![0u8; self.cluster_size as usize];
        self.file.write_all_at(&zeros, l2_offset)?;
        let entry = l2_offset | QCOW2_OFLAG_COPIED;
        self.l1_table[l1_idx] = entry;
        self.l2_clusters.insert(l2_offset);
        self.file.write_all_at(
            &entry.to_be_bytes(),
            self.l1_table_offset + (l1_idx as u64) * 8,
        )?;
        self.dirty_since_flush = true;
        if self.l2_cache.len() >= MAX_L2_CACHE_ENTRIES
            && let Some(&evict_key) = self.l2_cache.keys().next()
        {
            self.l2_cache.remove(&evict_key);
        }
        self.l2_cache
            .insert(l2_offset, vec![0u64; self.l2_entries as usize]);
        Ok(l2_offset)
    }

    fn shrink_trailing_free_clusters(&mut self) -> io::Result<()> {
        let mut shrank = false;
        while self.next_free_offset > self.cluster_size {
            let tail = self.next_free_offset - self.cluster_size;
            if self.free_clusters.remove(&tail) {
                self.next_free_offset = tail;
                shrank = true;
            } else {
                break;
            }
        }
        if shrank {
            self.file.set_len(self.next_free_offset)?;
            self.dirty_since_flush = true;
        }
        Ok(())
    }

    /// Relocate live data/L2 clusters sitting behind discarded holes so trailing
    /// space can be truncated with `set_len` (reclaiming real blocks on RenkuOS BFS).
    fn compact_tail_and_shrink(&mut self) -> io::Result<()> {
        self.shrink_trailing_free_clusters()?;
        let Some(&lowest_free) = self.free_clusters.first() else {
            return Ok(());
        };
        if lowest_free >= self.next_free_offset {
            return Ok(());
        }

        #[derive(Clone, Copy)]
        enum Owner {
            L2Table { l1_idx: usize },
            DataCluster { l1_idx: usize, l2_idx: usize },
        }

        // Map only uniquely owned clusters located above `lowest_free` so compaction is
        // O(live_tail) and never relocates a shared/duplicate cluster offset.
        let mut owners: HashMap<u64, Option<Owner>> = HashMap::new();
        let mut register_owner = |off: u64, owner: Owner| -> bool {
            if !owners.contains_key(&off) && owners.len() >= MAX_COMPACT_OWNERS {
                return false;
            }
            owners
                .entry(off)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(owner));
            true
        };
        let l1_len = self.l1_table.len();
        for l1_idx in 0..l1_len {
            let l2_off = self.l1_table[l1_idx] & QCOW2_OFFSET_MASK;
            if l2_off == 0 {
                continue;
            }
            if l2_off > lowest_free
                && !self.reserved_meta.contains(&l2_off)
                && !register_owner(l2_off, Owner::L2Table { l1_idx })
            {
                return Ok(());
            }
            let l2_entries = self.load_l2_table(l2_off)?.clone();
            for (l2_idx, entry) in l2_entries.into_iter().enumerate() {
                if (entry & QCOW2_OFLAG_COMPRESSED) != 0 {
                    continue;
                }
                let data_off = entry & QCOW2_OFFSET_MASK;
                if data_off > lowest_free
                    && !self.reserved_meta.contains(&data_off)
                    && !register_owner(data_off, Owner::DataCluster { l1_idx, l2_idx })
                {
                    // Abort compaction cleanly rather than relocating with an incomplete owners map.
                    return Ok(());
                }
            }
        }

        let mut buf = vec![0u8; self.cluster_size as usize];
        let mut shrank = false;
        let mut relocations = 0usize;
        while self.next_free_offset > self.cluster_size
            && relocations < MAX_COMPACT_RELOCATIONS_PER_CALL
        {
            let tail = self.next_free_offset - self.cluster_size;
            if self.reserved_meta.contains(&tail) {
                break;
            }
            if self.free_clusters.remove(&tail) {
                self.next_free_offset = tail;
                shrank = true;
                continue;
            }
            let Some(&dst) = self.free_clusters.first() else {
                break;
            };
            if dst >= tail {
                break;
            }
            let Some(Some(owner)) = owners.remove(&tail) else {
                // Header, refcount table/block, L1 table, or shared cluster at tail — stop here.
                break;
            };
            relocations += 1;
            let dst = self.free_clusters.pop_first().unwrap();

            // Copy cluster payload `tail -> dst`, mark `dst` refcount=1, switch metadata
            // pointer atomically, then drop `tail` refcount to 0 and truncate.
            self.file.read_exact_at(&mut buf, tail)?;
            self.file.write_all_at(&buf, dst)?;
            self.set_refcount(dst, 1)?;

            match owner {
                Owner::L2Table { l1_idx } => {
                    let old_flags = self.l1_table[l1_idx] & !QCOW2_OFFSET_MASK;
                    let new_entry = dst | old_flags | QCOW2_OFLAG_COPIED;
                    self.l1_table[l1_idx] = new_entry;
                    self.l2_clusters.remove(&tail);
                    self.l2_clusters.insert(dst);
                    self.file.write_all_at(
                        &new_entry.to_be_bytes(),
                        self.l1_table_offset + (l1_idx as u64) * 8,
                    )?;
                    if let Some(cached) = self.l2_cache.remove(&tail) {
                        self.l2_cache.insert(dst, cached);
                    }
                }
                Owner::DataCluster { l1_idx, l2_idx } => {
                    let l2_off = self.l1_table[l1_idx] & QCOW2_OFFSET_MASK;
                    let old_entry = self.load_l2_table(l2_off)?[l2_idx];
                    let old_flags = old_entry & !QCOW2_OFFSET_MASK;
                    let new_entry = dst | old_flags | QCOW2_OFLAG_COPIED;
                    self.file
                        .write_all_at(&new_entry.to_be_bytes(), l2_off + (l2_idx as u64) * 8)?;
                    if let Some(cached) = self.l2_cache.get_mut(&l2_off) {
                        cached[l2_idx] = new_entry;
                    }
                }
            }

            self.set_refcount(tail, 0)?;
            self.next_free_offset = tail;
            shrank = true;
        }

        if shrank {
            self.file.set_len(self.next_free_offset)?;
            self.dirty_since_flush = true;
        }
        Ok(())
    }

    /// Read `buf.len()` bytes starting at guest virtual byte offset `guest_offset`.
    pub fn read_at(&mut self, guest_offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = guest_offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| invalid_data("QCOW2 read offset overflow"))?;
        if end > self.virtual_size {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "QCOW2 read past virtual disk end",
            ));
        }

        let mut done = 0usize;
        while done < buf.len() {
            let cur = guest_offset + done as u64;
            let cluster_idx = cur >> self.cluster_bits;
            let in_cluster = (cur & (self.cluster_size - 1)) as usize;
            let chunk_len = (buf.len() - done).min((self.cluster_size as usize) - in_cluster);
            let l1_idx = (cluster_idx / self.l2_entries) as usize;
            let l2_idx = (cluster_idx % self.l2_entries) as usize;

            let l2_offset = self.l1_table.get(l1_idx).copied().unwrap_or(0) & QCOW2_OFFSET_MASK;
            if l2_offset == 0 {
                buf[done..done + chunk_len].fill(0);
            } else {
                let l2_entry = self.load_l2_table(l2_offset)?[l2_idx];
                if (l2_entry & QCOW2_OFLAG_COMPRESSED) != 0 {
                    return Err(io::Error::new(
                        ErrorKind::Unsupported,
                        "compressed QCOW2 clusters are not supported",
                    ));
                }
                let data_off = l2_entry & QCOW2_OFFSET_MASK;
                if data_off == 0 || (l2_entry & QCOW2_L2_ZERO_FLAG) != 0 {
                    buf[done..done + chunk_len].fill(0);
                } else {
                    self.validate_data_cluster_offset(data_off)?;
                    self.file.read_exact_at(
                        &mut buf[done..done + chunk_len],
                        data_off + in_cluster as u64,
                    )?;
                }
            }
            done += chunk_len;
        }
        Ok(())
    }

    /// Write `chunk` at `in_cluster` inside a zero-initialized cluster at host `cluster_off`,
    /// reusing `self.cluster_scratch` to avoid per-allocation 64 KiB heap churn.
    fn write_zero_padded_cluster(
        &mut self,
        cluster_off: u64,
        in_cluster: usize,
        chunk: &[u8],
    ) -> io::Result<()> {
        let cs = self.cluster_size as usize;
        if chunk.len() < cs {
            if self.cluster_scratch.len() != cs {
                self.cluster_scratch.resize(cs, 0);
            } else {
                self.cluster_scratch.fill(0);
            }
            self.cluster_scratch[in_cluster..in_cluster + chunk.len()].copy_from_slice(chunk);
            self.file.write_all_at(&self.cluster_scratch, cluster_off)?;
        } else {
            self.file.write_all_at(chunk, cluster_off)?;
        }
        self.dirty_since_flush = true;
        Ok(())
    }

    /// Write `buf` starting at guest virtual byte offset `guest_offset`, allocating host
    /// clusters lazily on demand.
    pub fn write_at(&mut self, guest_offset: u64, buf: &[u8]) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "QCOW2 image is read-only",
            ));
        }
        let end = guest_offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| invalid_data("QCOW2 write offset overflow"))?;
        if end > self.virtual_size {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "QCOW2 write past virtual disk end",
            ));
        }

        let mut done = 0usize;
        while done < buf.len() {
            let cur = guest_offset + done as u64;
            let cluster_idx = cur >> self.cluster_bits;
            let in_cluster = (cur & (self.cluster_size - 1)) as usize;
            let chunk_len = (buf.len() - done).min((self.cluster_size as usize) - in_cluster);
            let chunk = &buf[done..done + chunk_len];
            let l1_idx = (cluster_idx / self.l2_entries) as usize;
            let l2_idx = (cluster_idx % self.l2_entries) as usize;

            let existing_l2_off = self.l1_table[l1_idx] & QCOW2_OFFSET_MASK;
            let existing_l2_entry = if existing_l2_off == 0 {
                0
            } else {
                self.load_l2_table(existing_l2_off)?[l2_idx]
            };
            if (existing_l2_entry & QCOW2_OFLAG_COMPRESSED) != 0 {
                return Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "compressed QCOW2 clusters are not supported",
                ));
            }
            let existing_data_off = existing_l2_entry & QCOW2_OFFSET_MASK;
            let is_unallocated_or_zero =
                existing_data_off == 0 || (existing_l2_entry & QCOW2_L2_ZERO_FLAG) != 0;

            // Avoid allocating a host cluster if writing zeroes to an already-zero/unallocated range.
            if is_unallocated_or_zero && is_all_zero(chunk) {
                done += chunk_len;
                continue;
            }

            let l2_off = self.ensure_l2_table(l1_idx)?;
            let data_off = if existing_data_off == 0 {
                let new_off = self.alloc_cluster()?;
                // For partial-cluster writes, initialize the whole newly allocated cluster to zero
                // so unwritten bytes read as zero rather than stale recycled bytes.
                self.write_zero_padded_cluster(new_off, in_cluster, chunk)?;
                let new_entry = new_off | QCOW2_OFLAG_COPIED;
                self.file
                    .write_all_at(&new_entry.to_be_bytes(), l2_off + (l2_idx as u64) * 8)?;
                if let Some(cached) = self.l2_cache.get_mut(&l2_off) {
                    cached[l2_idx] = new_entry;
                }
                done += chunk_len;
                continue;
            } else if (existing_l2_entry & QCOW2_L2_ZERO_FLAG) != 0 {
                self.validate_data_cluster_offset(existing_data_off)?;
                if (existing_l2_entry & QCOW2_OFLAG_COPIED) == 0 {
                    return Err(io::Error::new(
                        ErrorKind::Unsupported,
                        "shared non-COPIED QCOW2 clusters are not writable",
                    ));
                }
                self.write_zero_padded_cluster(existing_data_off, in_cluster, chunk)?;
                let new_entry = existing_data_off | QCOW2_OFLAG_COPIED;
                self.file
                    .write_all_at(&new_entry.to_be_bytes(), l2_off + (l2_idx as u64) * 8)?;
                if let Some(cached) = self.l2_cache.get_mut(&l2_off) {
                    cached[l2_idx] = new_entry;
                }
                done += chunk_len;
                continue;
            } else {
                self.validate_data_cluster_offset(existing_data_off)?;
                if (existing_l2_entry & QCOW2_OFLAG_COPIED) == 0 {
                    return Err(io::Error::new(
                        ErrorKind::Unsupported,
                        "shared non-COPIED QCOW2 clusters are not writable",
                    ));
                }
                existing_data_off
            };

            self.file
                .write_all_at(chunk, data_off + in_cluster as u64)?;
            self.dirty_since_flush = true;
            done += chunk_len;
        }
        Ok(())
    }

    /// Discard (TRIM) `[guest_offset, guest_offset + len)`. Releases every full cluster
    /// strictly covered by the range, recycles it for future allocations, and truncates
    /// trailing freed clusters from the host file (reclaiming real BFS blocks!).
    pub fn discard(&mut self, guest_offset: u64, len: u64) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "QCOW2 image is read-only",
            ));
        }
        if len == 0 {
            return Ok(());
        }
        let end = guest_offset
            .checked_add(len)
            .ok_or_else(|| invalid_data("QCOW2 discard offset overflow"))?;
        if end > self.virtual_size {
            return Err(invalid_data("QCOW2 discard past virtual disk end"));
        }

        // Only free clusters completely covered by [guest_offset, end).
        let first_full_cluster = guest_offset.div_ceil(self.cluster_size);
        let last_full_cluster_excl = end / self.cluster_size;
        if first_full_cluster >= last_full_cluster_excl {
            return Ok(());
        }

        let mut cluster_idx = first_full_cluster;
        let mut freed_any = false;
        while cluster_idx < last_full_cluster_excl {
            let l1_idx = (cluster_idx / self.l2_entries) as usize;
            let l2_idx = (cluster_idx % self.l2_entries) as usize;
            let l2_off = self.l1_table.get(l1_idx).copied().unwrap_or(0) & QCOW2_OFFSET_MASK;
            if l2_off == 0 {
                // Jump straight to the start of the next L1 entry (avoids O(virtual_size) CPU DoS).
                let next_l1_start = ((l1_idx as u64).saturating_add(1)).saturating_mul(self.l2_entries);
                cluster_idx = next_l1_start.max(cluster_idx + 1);
                continue;
            }
            let l2_entry = self.load_l2_table(l2_off)?[l2_idx];
            if (l2_entry & QCOW2_OFLAG_COMPRESSED) != 0 {
                cluster_idx += 1;
                continue;
            }
            let data_off = l2_entry & QCOW2_OFFSET_MASK;
            if data_off == 0 {
                cluster_idx += 1;
                continue;
            }
            self.validate_data_cluster_offset(data_off)?;
            if (l2_entry & QCOW2_OFLAG_COPIED) == 0 {
                cluster_idx += 1;
                continue;
            }
            // Clear L2 entry -> unallocated (reads as zeroes), decrement refcount -> 0, recycle cluster.
            self.file
                .write_all_at(&0u64.to_be_bytes(), l2_off + (l2_idx as u64) * 8)?;
            if let Some(cached) = self.l2_cache.get_mut(&l2_off) {
                cached[l2_idx] = 0;
            }
            self.set_refcount(data_off, 0)?;
            if self.free_clusters.len() < MAX_FREE_CLUSTERS {
                self.free_clusters.insert(data_off);
            }
            self.dirty_since_flush = true;
            freed_any = true;
            cluster_idx += 1;
        }

        if freed_any {
            self.compact_tail_and_shrink()
        } else {
            Ok(())
        }
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if !self.dirty_since_flush {
            return Ok(());
        }
        self.file.sync_data()?;
        self.dirty_since_flush = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::SystemTime;

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "vmm-qcow2-{name}-{}-{nanos}.qcow2",
            std::process::id()
        ))
    }

    fn assert_qemu_img_check(path: &Path) {
        if let Ok(out) = Command::new("qemu-img")
            .args(["check", path.to_str().unwrap()])
            .output()
        {
            assert!(
                out.status.success(),
                "qemu-img check failed for {}:\n{}\n{}",
                path.display(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn test_qcow2_thin_alloc_read_write_discard_shrink_and_qemu_img_check() {
        let path = tmp_path("thin");
        let virtual_size = 64u64 * 1024 * 1024 * 1024; // 64 GiB virtual!
        let mut img = Qcow2Image::create_empty(&path, virtual_size).expect("create 64 GiB qcow2");
        assert_eq!(img.virtual_size(), virtual_size);

        // Initial host size for 64 GiB virtual disk must be tiny (<= 512 KiB).
        let init_host = img.host_size().unwrap();
        assert!(init_host <= 512 * 1024, "init_host={init_host} too big");

        // Unallocated reads return zeroes without growing host file.
        let mut zbuf = vec![0xAAu8; 8192];
        img.read_at(10 * 1024 * 1024 * 1024, &mut zbuf).unwrap();
        assert!(zbuf.iter().all(|&b| b == 0));
        assert_eq!(img.host_size().unwrap(), init_host);

        // Writing zeroes to unallocated area must NOT allocate clusters.
        img.write_at(128 * 1024, &vec![0u8; 65536]).unwrap();
        assert_eq!(img.host_size().unwrap(), init_host);

        // Write pattern spanning across a 64 KiB cluster boundary (offset 65536 - 512, len 4096).
        let off = 65536 - 512;
        let pattern: Vec<u8> = (0..4096).map(|i| ((i * 31) & 0xFF) as u8).collect();
        img.write_at(off, &pattern).unwrap();
        let after_write = img.host_size().unwrap();
        assert!(after_write > init_host);

        // Read back across boundary and verify unwritten parts of clusters remain zero.
        let mut rd = vec![0u8; 4096];
        img.read_at(off, &mut rd).unwrap();
        assert_eq!(rd, pattern);
        let mut edge = vec![0xFFu8; 512];
        img.read_at(0, &mut edge).unwrap();
        assert!(edge.iter().all(|&b| b == 0));

        // Reopen from disk and verify persistence.
        img.flush().unwrap();
        drop(img);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(is_qcow2_file(&f).unwrap());
        let mut img = Qcow2Image::open(f, false).unwrap();
        let mut rd2 = vec![0u8; 4096];
        img.read_at(off, &mut rd2).unwrap();
        assert_eq!(rd2, pattern);

        // Discard both clusters -> reads return zeroes AND trailing host clusters shrink back!
        img.discard(0, 131_072).unwrap();
        let mut after_trim = vec![0x55u8; 4096];
        img.read_at(off, &mut after_trim).unwrap();
        assert!(after_trim.iter().all(|&b| b == 0));
        assert!(img.host_size().unwrap() < after_write);
        img.flush().unwrap();
        drop(img);

        assert_qemu_img_check(&path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_qcow2_convert_raw_skips_zero_clusters_and_passes_qemu_img_check() {
        let raw_path = tmp_path("src").with_extension("raw");
        let qcow2_path = tmp_path("dst");

        // 2 MiB raw image with only 1 non-zero 4 KiB block at offset 1 MiB.
        let mut raw = vec![0u8; 2 * 1024 * 1024];
        for (i, b) in raw[1024 * 1024..1024 * 1024 + 4096].iter_mut().enumerate() {
            *b = ((i + 7) & 0xFF) as u8;
        }
        std::fs::write(&raw_path, &raw).unwrap();

        let host_len =
            Qcow2Image::convert_raw(&raw_path, &qcow2_path, 64 * 1024 * 1024 * 1024).unwrap();
        assert!(
            host_len < 512 * 1024,
            "expected <512 KiB thin QCOW2, got {host_len}"
        );

        let f = OpenOptions::new().read(true).open(&qcow2_path).unwrap();
        let mut img = Qcow2Image::open(f, true).unwrap();
        assert_eq!(img.virtual_size(), 64 * 1024 * 1024 * 1024);
        let mut check = vec![0u8; 4096];
        img.read_at(1024 * 1024, &mut check).unwrap();
        assert_eq!(check, &raw[1024 * 1024..1024 * 1024 + 4096]);
        drop(img);

        assert_qemu_img_check(&qcow2_path);
        let _ = std::fs::remove_file(&raw_path);
        let _ = std::fs::remove_file(&qcow2_path);
    }

    #[test]
    fn test_qcow2_partial_discard_preserves_edge_clusters() {
        let path = tmp_path("partial");
        let mut img = Qcow2Image::create_empty(&path, 1024 * 1024).unwrap();
        // Write 3 clusters (0, 1, 2) with distinct non-zero bytes.
        img.write_at(0, &vec![0x11u8; 65536]).unwrap();
        img.write_at(65536, &vec![0x22u8; 65536]).unwrap();
        img.write_at(131_072, &vec![0x33u8; 65536]).unwrap();

        // Discard [4096, 131_072 + 4096): only cluster 1 is strictly inside; clusters 0 & 2 are partial.
        img.discard(4096, 131_072).unwrap();

        let mut c0 = vec![0u8; 65536];
        let mut c1 = vec![0xFFu8; 65536];
        let mut c2 = vec![0u8; 65536];
        img.read_at(0, &mut c0).unwrap();
        img.read_at(65536, &mut c1).unwrap();
        img.read_at(131_072, &mut c2).unwrap();
        assert!(c0.iter().all(|&b| b == 0x11), "cluster 0 must be preserved");
        assert!(c1.iter().all(|&b| b == 0x00), "cluster 1 must be discarded");
        assert!(c2.iter().all(|&b| b == 0x33), "cluster 2 must be preserved");

        drop(img);
        assert_qemu_img_check(&path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_qcow2_reopen_reuses_discarded_mid_file_clusters_and_passes_qemu_img_check() {
        let path = tmp_path("reuse");
        let mut img = Qcow2Image::create_empty(&path, 4 * 1024 * 1024).unwrap();
        img.write_at(0, &vec![0xAAu8; 65536]).unwrap();
        img.write_at(65536, &vec![0xBBu8; 65536]).unwrap();
        img.write_at(131_072, &vec![0xCCu8; 65536]).unwrap();
        let size_with_three = img.host_size().unwrap();

        // Discard middle cluster (cluster 1): tail compaction relocates cluster 2 into
        // cluster 1's slot and immediately shrinks the host file by 1 cluster!
        img.discard(65536, 65536).unwrap();
        let size_after_compact = img.host_size().unwrap();
        assert_eq!(
            size_after_compact,
            size_with_three - 65536,
            "tail compaction must shrink host file when discarding mid-file cluster"
        );
        // Cluster 2's data must remain completely intact after relocation.
        let mut check_c2 = vec![0u8; 65536];
        img.read_at(131_072, &mut check_c2).unwrap();
        assert!(check_c2.iter().all(|&b| b == 0xCC));
        img.flush().unwrap();
        drop(img);

        // Reopen and verify persistence + qemu-img check.
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut img = Qcow2Image::open(f, false).unwrap();
        let mut check_c0 = vec![0u8; 65536];
        let mut check_c1 = vec![0xFFu8; 65536];
        img.read_at(0, &mut check_c0).unwrap();
        img.read_at(65536, &mut check_c1).unwrap();
        img.read_at(131_072, &mut check_c2).unwrap();
        assert!(check_c0.iter().all(|&b| b == 0xAA));
        assert!(check_c1.iter().all(|&b| b == 0x00));
        assert!(check_c2.iter().all(|&b| b == 0xCC));
        drop(img);

        assert_qemu_img_check(&path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_qcow2_discard_compacts_many_clusters_behind_pinned_tail_and_passes_qemu_img_check() {
        let path = tmp_path("compact_many");
        let mut img = Qcow2Image::create_empty(&path, 4u64 * 1024 * 1024 * 1024).unwrap();
        // Write 16 clusters in L1[0], then 1 cluster in L1[2] (forces a second L2 table at tail!).
        for c in 0..16u64 {
            img.write_at(c * 65536, &vec![(c as u8) + 1; 65536])
                .unwrap();
        }
        let hi_off = 1024u64 * 1024 * 1024; // L1[2]
        img.write_at(hi_off, &vec![0xEFu8; 65536]).unwrap();
        let peak_host = img.host_size().unwrap();

        // Discard all 16 clusters in L1[0]: both the L2 table and data cluster for L1[2]
        // sit at the tail and must be compacted forward, shrinking host file by ~1 MiB!
        img.discard(0, 16 * 65536).unwrap();
        let after_host = img.host_size().unwrap();
        assert!(
            after_host <= peak_host - 16 * 65536,
            "expected >= 1 MiB shrink: peak={peak_host}, after={after_host}"
        );

        let mut verify_hi = vec![0u8; 65536];
        img.read_at(hi_off, &mut verify_hi).unwrap();
        assert!(verify_hi.iter().all(|&b| b == 0xEF));
        img.flush().unwrap();
        drop(img);

        assert_qemu_img_check(&path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_qcow2_multi_l2_and_read_only_rejection() {
        let path = tmp_path("multil2");
        let mut img = Qcow2Image::create_empty(&path, 4u64 * 1024 * 1024 * 1024).unwrap();
        // L2 covers 512 MiB; write in L1[0] and L1[4] (2 GiB offset).
        let off_hi = 2u64 * 1024 * 1024 * 1024 + 4096;
        img.write_at(0, b"LOW-CLUSTER").unwrap();
        img.write_at(off_hi, b"HIGH-CLUSTER").unwrap();
        img.flush().unwrap();
        drop(img);

        let f = OpenOptions::new().read(true).open(&path).unwrap();
        let mut ro = Qcow2Image::open(f, true).unwrap();
        let mut b1 = [0u8; 11];
        let mut b2 = [0u8; 12];
        ro.read_at(0, &mut b1).unwrap();
        ro.read_at(off_hi, &mut b2).unwrap();
        assert_eq!(&b1, b"LOW-CLUSTER");
        assert_eq!(&b2, b"HIGH-CLUSTER");
        assert_eq!(
            ro.write_at(0, b"X").unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            ro.discard(0, 65536).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        drop(ro);

        assert_qemu_img_check(&path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_qcow2_refcount_block_growth_passes_qemu_img_check() {
        let path = tmp_path("rfbgrow");
        // cluster_bits=10 (1 KiB clusters): 512 refcounts per refcount block.
        // Writing 600 distinct clusters forces allocation of Refcount Block 1!
        let mut img =
            Qcow2Image::create_empty_with_cluster_bits(&path, 2 * 1024 * 1024, 10).unwrap();
        let mut blk = vec![0u8; 1024];
        for i in 0..600u64 {
            blk.fill(((i % 251) + 1) as u8);
            img.write_at(i * 1024, &blk).unwrap();
        }
        img.flush().unwrap();
        for i in 0..600u64 {
            img.read_at(i * 1024, &mut blk).unwrap();
            assert!(blk.iter().all(|&b| b == ((i % 251) + 1) as u8));
        }
        drop(img);

        assert_qemu_img_check(&path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_qcow2_rejects_data_cluster_overlapping_l2_table_and_duplicate_l2() {
        let path = tmp_path("l2overlap");
        // 1 GiB virtual size with 64 KiB clusters has l1_size == 2 so L1[0] and L1[1] both exist.
        let mut img = Qcow2Image::create_empty(&path, 1024 * 1024 * 1024).unwrap();
        img.write_at(0, b"HELLO").unwrap();
        img.flush().unwrap();
        let l1_off = img.l1_table_offset;
        let l2_off = img.l1_table[0] & QCOW2_OFFSET_MASK;
        assert_ne!(l2_off, 0);
        drop(img);

        // 1. Corrupt L2[0] to point to the L2 table cluster itself.
        let f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let corrupt_entry = l2_off | QCOW2_OFLAG_COPIED;
        f.write_all_at(&corrupt_entry.to_be_bytes(), l2_off).unwrap();
        drop(f);

        let f2 = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let mut opened = Qcow2Image::open(f2, false).unwrap();
        let mut buf = [0u8; 16];
        let err = opened.read_at(0, &mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let err_w = opened.write_at(0, b"X").unwrap_err();
        assert_eq!(err_w.kind(), ErrorKind::InvalidData);
        drop(opened);

        // 2. Duplicate L2 table offset in L1[1] must be rejected on open.
        let f3 = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        f3.write_all_at(&corrupt_entry.to_be_bytes(), l1_off + 8).unwrap();
        drop(f3);

        let f4 = OpenOptions::new().read(true).open(&path).unwrap();
        let open_err = Qcow2Image::open(f4, true).err().expect("duplicate L2 must fail open");
        assert_eq!(open_err.kind(), ErrorKind::InvalidData);

        let _ = std::fs::remove_file(&path);
    }
}
