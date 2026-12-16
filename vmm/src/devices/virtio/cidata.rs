// SPDX-License-Identifier: MIT
//! Pure-Rust cloud-init NoCloud CIDATA ISO-9660 (Rock Ridge + Joliet) image builder.
//!
//! Generates an in-memory read-only ISO-9660 filesystem labeled `cidata` containing
//! `user-data`, `meta-data`, and optionally `network-config`, compatible with Linux
//! `isofs` (Rock Ridge `SP`/`NM`/`PX` and Joliet UCS-2BE), `blkid` (`LABEL="cidata"`),
//! and `cloud-init`'s `DataSourceNoCloud` without requiring external tools (`mkisofs`,
//! `genisoimage`, or `mkfs.vfat`) on RenkuOS.

use std::io::Read;
use std::path::Path;

/// ISO-9660 logical block size (2048 bytes, exact multiple of 512-byte VirtIO-Blk sectors).
const SECTOR_SIZE: usize = 2048;

/// Maximum allowed size per individual cloud-init seed file (4 MiB).
const MAX_SEED_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Fixed sector layout for the minimal single-directory ISO-9660 image.
const PVD_SECTOR: u32 = 16;
const SVD_SECTOR: u32 = 17;
const TERM_SECTOR: u32 = 18;
const PRIMARY_ROOT_SECTOR: u32 = 19;
const PRIMARY_L_PATH_SECTOR: u32 = 20;
const PRIMARY_M_PATH_SECTOR: u32 = 21;
const JOLIET_ROOT_SECTOR: u32 = 22;
const JOLIET_L_PATH_SECTOR: u32 = 23;
const JOLIET_M_PATH_SECTOR: u32 = 24;
const FIRST_DATA_SECTOR: u32 = 25;

/// Cloud-init NoCloud seed files to package into a CIDATA ISO image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudInitSeed {
    pub user_data: Vec<u8>,
    pub meta_data: Vec<u8>,
    pub network_config: Option<Vec<u8>>,
}

impl CloudInitSeed {
    /// Load a cloud-init seed from either:
    /// - a single file path (used as `user-data`, with deterministic auto-generated `meta-data`), or
    /// - a directory containing `user-data`, optional `meta-data`, and optional `network-config`.
    pub fn from_path(path: &Path) -> anyhow::Result<Self> {
        let meta = std::fs::metadata(path)
            .map_err(|e| anyhow::anyhow!("Failed to access cloud-init path '{}': {e}", path.display()))?;

        if meta.is_dir() {
            let user_data_path = path.join("user-data");
            let user_data = read_capped_file(&user_data_path)?;

            let meta_data_path = path.join("meta-data");
            let meta_data = match read_optional_capped_file(&meta_data_path)? {
                Some(bytes) => bytes,
                None => default_meta_data(&user_data),
            };

            let net_cfg_path = path.join("network-config");
            let network_config = read_optional_capped_file(&net_cfg_path)?;

            Ok(Self {
                user_data,
                meta_data,
                network_config,
            })
        } else {
            let user_data = read_capped_file(path)?;
            let meta_data = default_meta_data(&user_data);
            Ok(Self {
                user_data,
                meta_data,
                network_config: None,
            })
        }
    }

    /// Build a complete, sector-aligned ISO-9660 (`LABEL="cidata"`) + Rock Ridge + Joliet image.
    #[must_use]
    pub fn build_iso(&self) -> Vec<u8> {
        struct EntrySpec<'a> {
            iso_name: &'a [u8],
            real_name: &'a str,
            data: &'a [u8],
            lba: u32,
        }

        let mut files: Vec<EntrySpec<'_>> = Vec::with_capacity(3);
        let mut next_lba = FIRST_DATA_SECTOR;

        // ISO-9660 requires directory entries sorted lexically by file identifier.
        // Order: META_DAT;1 < NETWORK_;1 < USER_DAT;1.
        let ordered = [
            (b"META_DAT;1".as_slice(), "meta-data", Some(self.meta_data.as_slice())),
            (
                b"NETWORK_;1".as_slice(),
                "network-config",
                self.network_config.as_deref(),
            ),
            (b"USER_DAT;1".as_slice(), "user-data", Some(self.user_data.as_slice())),
        ];
        for (iso_name, real_name, data_opt) in ordered {
            if let Some(data) = data_opt {
                assert!(
                    data.len() <= MAX_SEED_FILE_BYTES,
                    "cloud-init seed '{real_name}' exceeds MAX_SEED_FILE_BYTES"
                );
                let lba = next_lba;
                let sectors = data.len().div_ceil(SECTOR_SIZE).max(1) as u32;
                next_lba = next_lba
                    .checked_add(sectors)
                    .expect("CIDATA ISO sector overflow");
                files.push(EntrySpec {
                    iso_name,
                    real_name,
                    data,
                    lba,
                });
            }
        }

        let total_sectors = next_lba;
        let mut image = vec![0u8; total_sectors as usize * SECTOR_SIZE];

        // 1. Primary Volume Descriptor (Sector 16)
        write_volume_descriptor(
            sector_mut(&mut image, PVD_SECTOR),
            1,
            false,
            total_sectors,
            PRIMARY_ROOT_SECTOR,
            PRIMARY_L_PATH_SECTOR,
            PRIMARY_M_PATH_SECTOR,
        );

        // 2. Joliet Supplementary Volume Descriptor (Sector 17)
        write_volume_descriptor(
            sector_mut(&mut image, SVD_SECTOR),
            2,
            true,
            total_sectors,
            JOLIET_ROOT_SECTOR,
            JOLIET_L_PATH_SECTOR,
            JOLIET_M_PATH_SECTOR,
        );

        // 3. Volume Descriptor Set Terminator (Sector 18)
        {
            let term = sector_mut(&mut image, TERM_SECTOR);
            term[0] = 0xFF;
            term[1..6].copy_from_slice(b"CD001");
            term[6] = 1;
        }

        // 4. Primary Root Directory (Sector 19) with Rock Ridge SP/PX/NM entries
        {
            let dir = sector_mut(&mut image, PRIMARY_ROOT_SECTOR);
            let mut pos = 0usize;

            // "." entry with SUSP SP signature + PX attributes
            let mut dot_su = Vec::with_capacity(43);
            dot_su.extend_from_slice(&[b'S', b'P', 7, 1, 0xBE, 0xEF, 0]);
            append_rr_px(&mut dot_su, 0o040_555, 2);
            pos += write_dir_record(&mut dir[pos..], PRIMARY_ROOT_SECTOR, SECTOR_SIZE as u32, 0x02, &[0x00], &dot_su);

            // ".." entry
            pos += write_dir_record(&mut dir[pos..], PRIMARY_ROOT_SECTOR, SECTOR_SIZE as u32, 0x02, &[0x01], &[]);

            for f in &files {
                let mut su = Vec::with_capacity(64);
                append_rr_nm(&mut su, f.real_name);
                append_rr_px(&mut su, 0o100_444, 1);
                pos += write_dir_record(&mut dir[pos..], f.lba, f.data.len() as u32, 0x00, f.iso_name, &su);
            }
        }

        // 5. Primary Path Tables (Sectors 20 & 21)
        write_path_table(sector_mut(&mut image, PRIMARY_L_PATH_SECTOR), PRIMARY_ROOT_SECTOR, false);
        write_path_table(sector_mut(&mut image, PRIMARY_M_PATH_SECTOR), PRIMARY_ROOT_SECTOR, true);

        // 6. Joliet Root Directory (Sector 22) with UTF-16BE filenames
        {
            let dir = sector_mut(&mut image, JOLIET_ROOT_SECTOR);
            let mut pos = 0usize;
            pos += write_dir_record(&mut dir[pos..], JOLIET_ROOT_SECTOR, SECTOR_SIZE as u32, 0x02, &[0x00], &[]);
            pos += write_dir_record(&mut dir[pos..], JOLIET_ROOT_SECTOR, SECTOR_SIZE as u32, 0x02, &[0x01], &[]);

            for f in &files {
                let ucs2 = encode_utf16be(f.real_name);
                pos += write_dir_record(&mut dir[pos..], f.lba, f.data.len() as u32, 0x00, &ucs2, &[]);
            }
        }

        // 7. Joliet Path Tables (Sectors 23 & 24)
        write_path_table(sector_mut(&mut image, JOLIET_L_PATH_SECTOR), JOLIET_ROOT_SECTOR, false);
        write_path_table(sector_mut(&mut image, JOLIET_M_PATH_SECTOR), JOLIET_ROOT_SECTOR, true);

        // 8. Write contiguous file payloads
        for f in &files {
            let start = f.lba as usize * SECTOR_SIZE;
            image[start..start + f.data.len()].copy_from_slice(f.data);
        }

        image
    }
}

fn read_optional_capped_file(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    match std::fs::File::open(path) {
        Ok(file) => read_capped_open_file(path, file).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::anyhow!(
            "Failed to open cloud-init file '{}': {e}",
            path.display()
        )),
    }
}

fn read_capped_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    let file = std::fs::File::open(path)
        .map_err(|e| anyhow::anyhow!("Failed to open cloud-init file '{}': {e}", path.display()))?;
    read_capped_open_file(path, file)
}

fn read_capped_open_file(path: &Path, file: std::fs::File) -> anyhow::Result<Vec<u8>> {
    let meta = file.metadata().map_err(|e| {
        anyhow::anyhow!("Failed to stat cloud-init file '{}': {e}", path.display())
    })?;
    if !meta.file_type().is_file() {
        anyhow::bail!(
            "Cloud-init path '{}' is not a regular file",
            path.display()
        );
    }
    let mut buf = Vec::new();
    file.take((MAX_SEED_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| anyhow::anyhow!("Failed to read cloud-init file '{}': {e}", path.display()))?;
    if buf.len() > MAX_SEED_FILE_BYTES {
        anyhow::bail!(
            "Cloud-init file '{}' exceeds {} MiB limit",
            path.display(),
            MAX_SEED_FILE_BYTES / (1024 * 1024)
        );
    }
    Ok(buf)
}

/// Generate a deterministic `meta-data` YAML document keyed by FNV-1a hash of `user-data`,
/// so editing `user-data` changes `instance-id` and triggers re-provisioning while unmodified
/// reboots keep the same `instance-id`.
fn default_meta_data(user_data: &[u8]) -> Vec<u8> {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in user_data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("instance-id: renku-vmm-{hash:016x}\nlocal-hostname: renku-linux\n").into_bytes()
}

fn sector_mut(image: &mut [u8], lba: u32) -> &mut [u8] {
    let start = lba as usize * SECTOR_SIZE;
    &mut image[start..start + SECTOR_SIZE]
}

fn write_both16(dst: &mut [u8], v: u16) {
    dst[0..2].copy_from_slice(&v.to_le_bytes());
    dst[2..4].copy_from_slice(&v.to_be_bytes());
}

fn write_both32(dst: &mut [u8], v: u32) {
    dst[0..4].copy_from_slice(&v.to_le_bytes());
    dst[4..8].copy_from_slice(&v.to_be_bytes());
}

fn encode_utf16be(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out
}

fn write_ascii_padded(dst: &mut [u8], s: &str) {
    dst.fill(b' ');
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
}

fn write_utf16be_padded(dst: &mut [u8], s: &str) {
    for chunk in dst.as_chunks_mut::<2>().0 {
        chunk[0] = 0x00;
        chunk[1] = b' ';
    }
    let encoded = encode_utf16be(s);
    let n = encoded.len().min(dst.len());
    dst[..n].copy_from_slice(&encoded[..n]);
}

fn write_volume_descriptor(
    sec: &mut [u8],
    vd_type: u8,
    joliet: bool,
    total_sectors: u32,
    root_lba: u32,
    l_path_lba: u32,
    m_path_lba: u32,
) {
    sec[0] = vd_type;
    sec[1..6].copy_from_slice(b"CD001");
    sec[6] = 1; // Version

    if joliet {
        write_utf16be_padded(&mut sec[8..40], "LINUX");
        write_utf16be_padded(&mut sec[40..72], "cidata");
        // Joliet UCS-2 Level 3 escape sequence ("%/E")
        sec[88..91].copy_from_slice(&[0x25, 0x2F, 0x45]);
    } else {
        write_ascii_padded(&mut sec[8..40], "LINUX");
        write_ascii_padded(&mut sec[40..72], "cidata");
    }

    write_both32(&mut sec[80..88], total_sectors);
    write_both16(&mut sec[120..124], 1); // Volume set size
    write_both16(&mut sec[124..128], 1); // Volume sequence number
    write_both16(&mut sec[128..132], SECTOR_SIZE as u16); // Logical block size
    write_both32(&mut sec[132..140], 10); // Path table size (single root entry)
    sec[140..144].copy_from_slice(&l_path_lba.to_le_bytes());
    sec[148..152].copy_from_slice(&m_path_lba.to_be_bytes());

    // Root Directory Record (34 bytes at offset 156..190)
    write_dir_record(&mut sec[156..190], root_lba, SECTOR_SIZE as u32, 0x02, &[0x00], &[]);

    if joliet {
        write_utf16be_padded(&mut sec[190..318], "");
        write_utf16be_padded(&mut sec[318..446], "RENKU-VMM");
        write_utf16be_padded(&mut sec[446..574], "RENKU-VMM");
        write_utf16be_padded(&mut sec[574..702], "CLOUD-INIT");
    } else {
        write_ascii_padded(&mut sec[190..318], "");
        write_ascii_padded(&mut sec[318..446], "RENKU-VMM");
        write_ascii_padded(&mut sec[446..574], "RENKU-VMM");
        write_ascii_padded(&mut sec[574..702], "CLOUD-INIT");
    }

    // Creation/Modification dates (17 bytes each: YYYYMMDDHHMMSScc + tz)
    let ts = b"2026010100000000\0";
    sec[813..830].copy_from_slice(ts);
    sec[830..847].copy_from_slice(ts);
    let zero_ts = b"0000000000000000\0";
    sec[847..864].copy_from_slice(zero_ts);
    sec[864..881].copy_from_slice(zero_ts);
    sec[881] = 1; // File structure version
}

fn write_path_table(sec: &mut [u8], root_lba: u32, big_endian: bool) {
    sec[0] = 1; // Length of directory identifier (root = "\0")
    sec[1] = 0; // Extended attribute record length
    if big_endian {
        sec[2..6].copy_from_slice(&root_lba.to_be_bytes());
        sec[6..8].copy_from_slice(&1u16.to_be_bytes()); // Parent directory number = 1
    } else {
        sec[2..6].copy_from_slice(&root_lba.to_le_bytes());
        sec[6..8].copy_from_slice(&1u16.to_le_bytes());
    }
    sec[8] = 0x00; // Root identifier
    sec[9] = 0x00; // Padding byte
}

fn write_dir_record(
    dst: &mut [u8],
    lba: u32,
    data_len: u32,
    flags: u8,
    file_id: &[u8],
    system_use: &[u8],
) -> usize {
    let id_pad = usize::from(file_id.len().is_multiple_of(2));
    let raw_len = 33 + file_id.len() + id_pad + system_use.len();
    let rec_len = raw_len + (raw_len % 2);
    debug_assert!(rec_len <= 254, "ISO-9660 directory record exceeds 254 bytes");

    dst[0] = rec_len as u8;
    dst[1] = 0; // Extended attribute length
    write_both32(&mut dst[2..10], lba);
    write_both32(&mut dst[10..18], data_len);
    // Recording date: 2026-01-01 00:00:00 UTC (years since 1900 = 126)
    dst[18..25].copy_from_slice(&[126, 1, 1, 0, 0, 0, 0]);
    dst[25] = flags;
    dst[26] = 0; // File unit size
    dst[27] = 0; // Interleave gap size
    write_both16(&mut dst[28..32], 1); // Volume sequence number
    dst[32] = file_id.len() as u8;
    dst[33..33 + file_id.len()].copy_from_slice(file_id);
    let su_off = 33 + file_id.len() + id_pad;
    dst[su_off..su_off + system_use.len()].copy_from_slice(system_use);
    rec_len
}

/// Append a Rock Ridge `NM` (Alternate Name) System Use entry.
fn append_rr_nm(su: &mut Vec<u8>, name: &str) {
    let bytes = name.as_bytes();
    su.push(b'N');
    su.push(b'M');
    su.push((5 + bytes.len()) as u8);
    su.push(1); // Version
    su.push(0); // Flags (complete name)
    su.extend_from_slice(bytes);
}

/// Append a Rock Ridge `PX` (POSIX file attributes, 36-byte v1) System Use entry.
fn append_rr_px(su: &mut Vec<u8>, mode: u32, nlink: u32) {
    let start = su.len();
    su.resize(start + 36, 0);
    let s = &mut su[start..start + 36];
    s[0] = b'P';
    s[1] = b'X';
    s[2] = 36;
    s[3] = 1;
    write_both32(&mut s[4..12], mode);
    write_both32(&mut s[12..20], nlink);
    write_both32(&mut s[20..28], 0); // uid = 0
    write_both32(&mut s[28..36], 0); // gid = 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidata_iso_structure_and_payloads() {
        let seed = CloudInitSeed {
            user_data: b"#cloud-config\npackages:\n  - curl\n".to_vec(),
            meta_data: b"instance-id: test-1\nlocal-hostname: testvm\n".to_vec(),
            network_config: Some(b"version: 2\nethernets:\n  eth0:\n    dhcp4: true\n".to_vec()),
        };

        let iso = seed.build_iso();
        assert_eq!(iso.len() % SECTOR_SIZE, 0);
        assert_eq!(iso.len() % 512, 0);

        // Verify PVD signature and "cidata" label
        let pvd = &iso[PVD_SECTOR as usize * SECTOR_SIZE..(PVD_SECTOR as usize + 1) * SECTOR_SIZE];
        assert_eq!(pvd[0], 1);
        assert_eq!(&pvd[1..6], b"CD001");
        assert_eq!(std::str::from_utf8(&pvd[40..72]).unwrap().trim(), "cidata");

        // Verify Joliet SVD signature and "%/E" escape sequence
        let svd = &iso[SVD_SECTOR as usize * SECTOR_SIZE..(SVD_SECTOR as usize + 1) * SECTOR_SIZE];
        assert_eq!(svd[0], 2);
        assert_eq!(&svd[1..6], b"CD001");
        assert_eq!(&svd[88..91], &[0x25, 0x2F, 0x45]);

        // Verify Terminator
        let term = &iso[TERM_SECTOR as usize * SECTOR_SIZE..];
        assert_eq!(term[0], 0xFF);
        assert_eq!(&term[1..6], b"CD001");

        // Verify primary root directory entries (Rock Ridge NM names + exact file payloads)
        let root = &iso[PRIMARY_ROOT_SECTOR as usize * SECTOR_SIZE
            ..(PRIMARY_ROOT_SECTOR as usize + 1) * SECTOR_SIZE];
        let mut off = 0usize;
        let mut found = Vec::new();
        while root[off] != 0 {
            let rec_len = root[off] as usize;
            let rec = &root[off..off + rec_len];
            let lba = u32::from_le_bytes(rec[2..6].try_into().unwrap());
            let data_len = u32::from_le_bytes(rec[10..14].try_into().unwrap()) as usize;
            let flags = rec[25];
            let id_len = rec[32] as usize;
            if flags == 0 {
                // Parse Rock Ridge NM entry from System Use area
                let mut su = 33 + id_len + usize::from(id_len.is_multiple_of(2));
                let mut rr_name = None;
                while su + 4 <= rec_len {
                    let sig = &rec[su..su + 2];
                    let elen = rec[su + 2] as usize;
                    if elen < 4 || su + elen > rec_len {
                        break;
                    }
                    if sig == b"NM" {
                        rr_name = Some(std::str::from_utf8(&rec[su + 5..su + elen]).unwrap().to_string());
                    }
                    su += elen;
                }
                let start = lba as usize * SECTOR_SIZE;
                found.push((rr_name.unwrap(), iso[start..start + data_len].to_vec()));
            }
            off += rec_len;
        }

        assert_eq!(found.len(), 3);
        assert_eq!(found[0], ("meta-data".to_string(), seed.meta_data));
        assert_eq!(
            found[1],
            ("network-config".to_string(), seed.network_config.unwrap())
        );
        assert_eq!(found[2], ("user-data".to_string(), seed.user_data));
    }

    #[test]
    fn test_cidata_from_file_and_dir() {
        let dir = tempfile::tempdir().unwrap();
        let ud = dir.path().join("user-data.yaml");
        std::fs::write(&ud, b"#cloud-config\nhostname: renku-guest\n").unwrap();

        let seed1 = CloudInitSeed::from_path(&ud).unwrap();
        assert_eq!(seed1.user_data, b"#cloud-config\nhostname: renku-guest\n");
        let meta_str = std::str::from_utf8(&seed1.meta_data).unwrap();
        assert!(meta_str.contains("instance-id: renku-vmm-"));
        assert!(seed1.network_config.is_none());

        // Directory mode
        let seed_dir = dir.path().join("seed");
        std::fs::create_dir(&seed_dir).unwrap();
        std::fs::write(seed_dir.join("user-data"), b"#cloud-config\n").unwrap();
        std::fs::write(seed_dir.join("meta-data"), b"instance-id: custom-42\n").unwrap();
        let seed2 = CloudInitSeed::from_path(&seed_dir).unwrap();
        assert_eq!(seed2.meta_data, b"instance-id: custom-42\n");

        // Oversized file (> 4 MiB) must be rejected by bounded reader
        let huge = dir.path().join("huge.yaml");
        std::fs::write(&huge, vec![b'a'; MAX_SEED_FILE_BYTES + 1]).unwrap();
        assert!(CloudInitSeed::from_path(&huge).is_err());
    }
}
