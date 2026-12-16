// SPDX-License-Identifier: MIT
//! First-boot automatic Linux rootfs provisioning and raw-to-QCOW2 disk conversion.
//!
//! When `rsld` launches a VM whose target `--disk` does not yet exist:
//! - If `import_raw` is provided, converts the raw `.ext4` image into a thin-provisioned
//!   64 GiB (configurable) QCOW2 disk, skipping all-zero 64 KiB clusters.
//! - Otherwise, creates an empty thin-provisioned QCOW2 disk, obtains the requested Linux
//!   distro rootfs tarball (local `--rootfs-tar` or downloaded via `curl`), stages the
//!   tarball + `rsl-agent` over VirtIO-9P, and boots `vmm-cli --initrd <bootstrap>` to
//!   format `/dev/vda` as ext4, extract the rootfs, and install `/sbin/rsl-agent`.

use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};

pub const DEFAULT_DISK_SIZE_GB: u64 = 64;
pub const DEFAULT_CACHE_DIR: &str = "/boot/home/config/settings/rsl/cache";
pub const UBUNTU_RELEASES_INDEX_URL: &str = "https://cdimage.ubuntu.com/ubuntu-base/releases/";
pub const ALPINE_LATEST_YAML_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml";
pub const ALPINE_LATEST_BASE_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/";
pub const DISTRO_UBUNTU_FALLBACK_URL: &str = "https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/ubuntu-base-26.04.1-base-amd64.tar.gz";
pub const DISTRO_ALPINE_FALLBACK_URL: &str = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/alpine-minirootfs-3.25.1-x86_64.tar.gz";
pub const DISTRO_DEBIAN_FALLBACK_URL: &str = "https://github.com/debuerreotype/docker-debian-artifacts/raw/dist-amd64/bookworm/slim/rootfs.tar.xz";

const MIN_DISK_SIZE_GB: u64 = 1;
const MAX_DISK_SIZE_GB: u64 = 16 * 1024; // 16 TiB
const GIB: u64 = 1024 * 1024 * 1024;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Distro {
    /// Latest released Ubuntu Base LTS (dynamically discovered, e.g. 26.04.1).
    UbuntuLts,
    /// Latest released Ubuntu Base including interim releases (e.g. 26.10).
    UbuntuLatest,
    /// Specific Ubuntu Base release series (`YY.MM`, e.g. `26.04`, `24.04`, `26.10`).
    UbuntuSeries(String),
    /// Latest stable Alpine Linux minirootfs (dynamically discovered, e.g. 3.25.1).
    Alpine,
    /// Official Debian stable (bookworm) slim rootfs tarball.
    Debian,
}

fn is_valid_ubuntu_series(s: &str) -> bool {
    let Some((yy, mm)) = s.split_once('.') else {
        return false;
    };
    yy.len() == 2
        && mm.len() == 2
        && yy.bytes().all(|b| b.is_ascii_digit())
        && (mm == "04" || mm == "10")
}

impl Distro {
    pub fn parse(name: &str) -> anyhow::Result<Self> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "ubuntu" | "ubuntu-lts" => Ok(Self::UbuntuLts),
            "ubuntu-latest" | "ubuntu-interim" => Ok(Self::UbuntuLatest),
            "alpine" | "alpine-latest" => Ok(Self::Alpine),
            "debian" | "debian-stable" | "debian-bookworm" => Ok(Self::Debian),
            _ => {
                if let Some(series) = lower.strip_prefix("ubuntu-")
                    && is_valid_ubuntu_series(series)
                {
                    return Ok(Self::UbuntuSeries(series.to_string()));
                }
                bail!(
                    "unsupported distro '{name}' (expected 'ubuntu', 'ubuntu-latest', 'ubuntu-YY.MM', 'alpine', or 'debian')"
                );
            }
        }
    }

    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::UbuntuLts => "ubuntu".to_string(),
            Self::UbuntuLatest => "ubuntu-latest".to_string(),
            Self::UbuntuSeries(s) => format!("ubuntu-{s}"),
            Self::Alpine => "alpine".to_string(),
            Self::Debian => "debian".to_string(),
        }
    }

    #[must_use]
    pub fn fallback_url(&self) -> String {
        match self {
            Self::UbuntuLts | Self::UbuntuLatest => DISTRO_UBUNTU_FALLBACK_URL.to_string(),
            Self::UbuntuSeries(s) => {
                format!("{UBUNTU_RELEASES_INDEX_URL}{s}/release/ubuntu-base-{s}-base-amd64.tar.gz")
            }
            Self::Alpine => DISTRO_ALPINE_FALLBACK_URL.to_string(),
            Self::Debian => DISTRO_DEBIAN_FALLBACK_URL.to_string(),
        }
    }
}

fn parse_version_tuple(ver: &str) -> Option<Vec<u32>> {
    let parts: Vec<u32> = ver
        .split('.')
        .map(|p| p.parse::<u32>().ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() { None } else { Some(parts) }
}

/// Extract release series directories (`YY.MM`, e.g. `26.04`, `26.10`) from the Ubuntu
/// `cdimage` HTML directory index, sorted newest-first.
fn parse_ubuntu_release_dirs(html: &str, lts_only: bool) -> Vec<String> {
    let mut found: Vec<(u32, u32, String)> = Vec::new();
    let mut rest = html;
    while let Some(pos) = rest.find("href=\"") {
        rest = &rest[pos + 6..];
        let Some(end) = rest.find('"') else {
            break;
        };
        let href = &rest[..end];
        rest = &rest[end + 1..];
        let Some(trimmed) = href.strip_suffix('/') else {
            continue;
        };
        if !is_valid_ubuntu_series(trimmed) {
            continue;
        }
        let Some((yy_s, mm_s)) = trimmed.split_once('.') else {
            continue;
        };
        let (Ok(yy), Ok(mm)) = (yy_s.parse::<u32>(), mm_s.parse::<u32>()) else {
            continue;
        };
        if lts_only && !(mm == 4 && yy.is_multiple_of(2)) {
            continue;
        }
        if !found.iter().any(|(_, _, s)| s == trimmed) {
            found.push((yy, mm, trimmed.to_string()));
        }
    }
    found.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
    found.into_iter().map(|(_, _, s)| s).collect()
}

/// Extract the highest-version `ubuntu-base-*-base-amd64.tar.gz` filename from a release
/// HTML index page.
fn parse_latest_ubuntu_tarball(html: &str) -> Option<String> {
    let mut best: Option<(Vec<u32>, String)> = None;
    let mut rest = html;
    let prefix = "ubuntu-base-";
    let suffix = "-base-amd64.tar.gz";
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        if let Some(end) = after.find(suffix) {
            let ver_str = &after[..end];
            if !ver_str.is_empty()
                && ver_str.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && let Some(ver) = parse_version_tuple(ver_str)
            {
                let fname = format!("{prefix}{ver_str}{suffix}");
                if best.as_ref().is_none_or(|(bver, _)| ver > *bver) {
                    best = Some((ver, fname));
                }
            }
            rest = &after[end + suffix.len()..];
        } else {
            break;
        }
    }
    best.map(|(_, f)| f)
}

fn is_safe_tarball_filename(fname: &str) -> bool {
    !fname.is_empty()
        && fname.len() <= 128
        && !fname.contains("..")
        && !fname.starts_with('.')
        && !fname.starts_with('-')
        && fname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse Alpine's `latest-releases.yaml` for the `alpine-minirootfs` tarball filename and optional SHA-256.
fn parse_alpine_latest_yaml_with_sha256(yaml: &str) -> Option<(String, Option<String>)> {
    let mut in_minirootfs = false;
    let mut found_file: Option<String> = None;
    let mut found_sha256: Option<String> = None;
    for line in yaml.lines() {
        let trimmed = line.trim();
        let is_new_item = trimmed.starts_with('-');
        let body = trimmed.trim_start_matches('-').trim();
        if is_new_item && in_minirootfs && found_file.is_some() {
            break;
        }
        if let Some(flavor) = body.strip_prefix("flavor:") {
            in_minirootfs = flavor.trim() == "alpine-minirootfs";
            if in_minirootfs {
                found_file = None;
                found_sha256 = None;
            }
        } else if in_minirootfs && let Some(file_val) = body.strip_prefix("file:") {
            let fname = file_val.trim().trim_matches('"').trim_matches('\'');
            if fname.starts_with("alpine-minirootfs-")
                && fname.ends_with(".tar.gz")
                && is_safe_tarball_filename(fname)
            {
                found_file = Some(fname.to_string());
            }
        } else if in_minirootfs && let Some(sha_val) = body.strip_prefix("sha256:") {
            let hex = sha_val.trim().trim_matches('"').trim_matches('\'');
            if is_valid_sha256_hex(hex) {
                found_sha256 = Some(hex.to_ascii_lowercase());
            }
        }
    }
    found_file.map(|f| (f, found_sha256))
}

/// Parse Alpine's `latest-releases.yaml` for the `alpine-minirootfs` tarball filename.
#[cfg_attr(not(test), allow(dead_code))]
fn parse_alpine_latest_yaml(yaml: &str) -> Option<String> {
    parse_alpine_latest_yaml_with_sha256(yaml).map(|(f, _)| f)
}

/// Parse a `SHA256SUMS` text file (`<64-hex>  <filename>` or `*<filename>`) for `target_file`.
fn parse_sha256sums_for_file(text: &str, target_file: &str) -> Option<String> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(hex) = parts.next() else {
            continue;
        };
        let Some(raw_fname) = parts.next() else {
            continue;
        };
        let fname = raw_fname
            .trim_start_matches('*')
            .trim_start_matches("./");
        if fname == target_file && is_valid_sha256_hex(hex) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

/// Pure-Rust FIPS 180-4 SHA-256 streaming digest (avoids adding external crypto crates).
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let add = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            state[i] = state[i].wrapping_add(add[i]);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let blk: [u8; 64] = data[..64].try_into().unwrap();
            Self::compress(&mut self.state, &blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);
        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }
}

fn verify_file_sha256(path: &Path, expected_hex: &str) -> anyhow::Result<()> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hasher.finalize_hex();
    if !actual.eq_ignore_ascii_case(expected_hex) {
        bail!(
            "SHA-256 mismatch for '{}': expected {}, got {}",
            path.display(),
            expected_hex.to_ascii_lowercase(),
            actual
        );
    }
    Ok(())
}

fn curl_fetch_text(url: &str) -> Option<String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "15",
            url,
        ])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Resolve the latest official `(download_url, cache_filename, optional_sha256)` for `distro`,
/// falling back cleanly to the pinned latest known release if the index query fails.
fn resolve_distro_download(distro: &Distro) -> (String, String, Option<String>) {
    match distro {
        Distro::Alpine => {
            if let Some(yaml) = curl_fetch_text(ALPINE_LATEST_YAML_URL)
                && let Some((fname, sha256)) = parse_alpine_latest_yaml_with_sha256(&yaml)
            {
                return (format!("{ALPINE_LATEST_BASE_URL}{fname}"), fname, sha256);
            }
        }
        Distro::UbuntuSeries(series) => {
            let rel_url = format!("{UBUNTU_RELEASES_INDEX_URL}{series}/release/");
            if let Some(html) = curl_fetch_text(&rel_url)
                && let Some(fname) = parse_latest_ubuntu_tarball(&html)
            {
                let sha = curl_fetch_text(&format!("{rel_url}SHA256SUMS"))
                    .and_then(|s| parse_sha256sums_for_file(&s, &fname));
                return (format!("{rel_url}{fname}"), fname, sha);
            }
        }
        Distro::Debian => {
            return (
                DISTRO_DEBIAN_FALLBACK_URL.to_string(),
                "debian-bookworm-slim-amd64.tar.xz".to_string(),
                None,
            );
        }
        Distro::UbuntuLts | Distro::UbuntuLatest => {
            let lts_only = matches!(distro, Distro::UbuntuLts);
            if let Some(index_html) = curl_fetch_text(UBUNTU_RELEASES_INDEX_URL) {
                for series in parse_ubuntu_release_dirs(&index_html, lts_only)
                    .into_iter()
                    .take(4)
                {
                    let rel_url = format!("{UBUNTU_RELEASES_INDEX_URL}{series}/release/");
                    if let Some(html) = curl_fetch_text(&rel_url)
                        && let Some(fname) = parse_latest_ubuntu_tarball(&html)
                    {
                        let sha = curl_fetch_text(&format!("{rel_url}SHA256SUMS"))
                            .and_then(|s| parse_sha256sums_for_file(&s, &fname));
                        return (format!("{rel_url}{fname}"), fname, sha);
                    }
                }
            }
        }
    }

    let url = distro.fallback_url();
    let fname = url
        .rsplit('/')
        .next()
        .filter(|s| is_safe_tarball_filename(s))
        .unwrap_or("rootfs.tar.gz")
        .to_string();
    (url, fname, None)
}

/// Configuration for automatic first-boot QCOW2 disk provisioning.
#[derive(Clone, Debug)]
pub struct ProvisionConfig {
    pub vmm_cli: PathBuf,
    pub kernel: PathBuf,
    pub disk: PathBuf,
    pub disk_size_gb: u64,
    pub memory_mib: u64,
    pub distro: Distro,
    pub rootfs_tar: Option<PathBuf>,
    pub bootstrap_initrd: PathBuf,
    pub rsl_agent: PathBuf,
    pub wl_demo: Option<PathBuf>,
    pub import_raw: Option<PathBuf>,
    pub cache_dir: PathBuf,
    pub log_file: Option<PathBuf>,
}

/// Outcome returned by `ensure_disk_provisioned`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvisionOutcome {
    AlreadyExists,
    ConvertedFromRaw { host_bytes: u64, virtual_bytes: u64 },
    ProvisionedFresh { host_bytes: u64, virtual_bytes: u64 },
}

struct TempPathGuard {
    path: PathBuf,
    is_dir: bool,
    armed: bool,
}

impl TempPathGuard {
    fn file(path: PathBuf) -> Self {
        Self {
            path,
            is_dir: false,
            armed: true,
        }
    }

    fn dir(path: PathBuf) -> Self {
        Self {
            path,
            is_dir: true,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.armed {
            if self.is_dir {
                let _ = fs::remove_dir_all(&self.path);
            } else {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

fn validate_disk_size_gb(disk_size_gb: u64) -> anyhow::Result<u64> {
    if !(MIN_DISK_SIZE_GB..=MAX_DISK_SIZE_GB).contains(&disk_size_gb) {
        bail!(
            "--disk-size-gb must be between {MIN_DISK_SIZE_GB} and {MAX_DISK_SIZE_GB}, got {disk_size_gb}"
        );
    }
    disk_size_gb
        .checked_mul(GIB)
        .ok_or_else(|| anyhow::anyhow!("disk size overflow"))
}

/// Stage a host file into `dst` as an isolated copy (never a symlink or hardlink, so the
/// bootstrap guest mounted over VirtIO-9P cannot mutate host binaries or cached tarballs).
fn stage_file(src: &Path, dst: &Path) -> anyhow::Result<()> {
    if fs::symlink_metadata(dst).is_ok() {
        let _ = fs::remove_file(dst);
    }
    fs::copy(src, dst)
        .with_context(|| format!("failed to stage '{}' -> '{}'", src.display(), dst.display()))?;
    Ok(())
}

/// Choose the staged tarball filename preserving compression extension for `/init`.
fn staged_tarball_name(src: &Path) -> &'static str {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.ends_with(".tar.xz") {
        "rootfs.tar.xz"
    } else if name.ends_with(".tar.bz2") {
        "rootfs.tar.bz2"
    } else if name.ends_with(".tar") {
        "rootfs.tar"
    } else {
        "rootfs.tar.gz"
    }
}

/// Download a distro rootfs tarball into `cache_dir` atomically via `curl` if not already cached.
fn resolve_or_download_tarball(cfg: &ProvisionConfig) -> anyhow::Result<PathBuf> {
    if let Some(local) = cfg.rootfs_tar.as_ref() {
        if !local.is_file() {
            bail!("--rootfs-tar '{}' does not exist", local.display());
        }
        return Ok(local.clone());
    }

    fs::create_dir_all(&cfg.cache_dir).with_context(|| {
        format!(
            "failed to create rootfs cache dir '{}'",
            cfg.cache_dir.display()
        )
    })?;
    let (url, cache_filename, expected_sha256) = resolve_distro_download(&cfg.distro);
    if !is_safe_tarball_filename(&cache_filename) {
        bail!("unsafe rootfs tarball filename '{cache_filename}'");
    }
    let cached = cfg.cache_dir.join(&cache_filename);
    if cached.is_file() && fs::metadata(&cached).is_ok_and(|m| m.len() > 0) {
        let cache_valid = match expected_sha256.as_deref() {
            Some(expected) => match verify_file_sha256(&cached, expected) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!(
                        "rsl-provision: cached rootfs '{}' failed checksum ({e}); removing and re-downloading",
                        cached.display()
                    );
                    let _ = fs::remove_file(&cached);
                    false
                }
            },
            None => true,
        };
        if cache_valid {
            eprintln!(
                "rsl-provision: using cached {} rootfs '{}'",
                cfg.distro.as_str(),
                cached.display()
            );
            return Ok(cached);
        }
    }

    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = cfg
        .cache_dir
        .join(format!(".dl-{}-{seq}.tar.gz.part", std::process::id()));
    let mut guard = TempPathGuard::file(tmp.clone());

    eprintln!(
        "rsl-provision: downloading {} rootfs from {url}...",
        cfg.distro.as_str()
    );
    let status = Command::new("curl")
        .args([
            "-fSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--retry",
            "2",
            "-o",
        ])
        .arg(&tmp)
        .arg(&url)
        .stdin(Stdio::null())
        .status()
        .context("failed to execute `curl` to download Linux rootfs (pass --rootfs-tar to use a local tarball)")?;
    if !status.success() {
        bail!("curl download of '{url}' failed with status {status}");
    }
    if fs::metadata(&tmp).map_or(0, |m| m.len()) == 0 {
        bail!("downloaded tarball from '{url}' is empty");
    }
    if let Some(ref expected) = expected_sha256 {
        verify_file_sha256(&tmp, expected)?;
    }

    fs::rename(&tmp, &cached).with_context(|| {
        format!(
            "failed to move downloaded tarball into '{}'",
            cached.display()
        )
    })?;
    guard.disarm();
    Ok(cached)
}

/// Convert a raw `.ext4` image into a thin-provisioned QCOW2 v3 image of at least
/// `disk_size_gb` GiB, skipping all-zero 64 KiB clusters.
pub fn convert_raw_to_qcow2(
    raw_path: &Path,
    qcow2_path: &Path,
    disk_size_gb: u64,
) -> anyhow::Result<u64> {
    if !raw_path.is_file() {
        bail!("raw disk image '{}' does not exist", raw_path.display());
    }
    let min_virtual = validate_disk_size_gb(disk_size_gb)?;
    if let Some(parent) = qcow2_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    qcow2::Qcow2Image::convert_raw(raw_path, qcow2_path, min_virtual).with_context(|| {
        format!(
            "failed to convert '{}' -> '{}'",
            raw_path.display(),
            qcow2_path.display()
        )
    })
}

/// Ensure `cfg.disk` exists; if missing, automatically provision a thin-provisioned QCOW2
/// disk (either by importing `cfg.import_raw` or by running the first-boot bootstrap VM).
pub fn ensure_disk_provisioned(cfg: &ProvisionConfig) -> anyhow::Result<ProvisionOutcome> {
    if cfg.disk.exists() {
        return Ok(ProvisionOutcome::AlreadyExists);
    }

    let virtual_bytes = validate_disk_size_gb(cfg.disk_size_gb)?;
    let parent_dir = cfg
        .disk
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_dir)?;

    if let Some(raw_src) = cfg.import_raw.as_ref() {
        eprintln!(
            "rsl-provision: converting raw '{}' -> thin {} GiB QCOW2 '{}'...",
            raw_src.display(),
            cfg.disk_size_gb,
            cfg.disk.display()
        );
        let host_bytes = convert_raw_to_qcow2(raw_src, &cfg.disk, cfg.disk_size_gb)?;
        eprintln!(
            "rsl-provision: conversion complete (host={} MiB, virtual={} GiB)",
            host_bytes / (1024 * 1024),
            cfg.disk_size_gb
        );
        return Ok(ProvisionOutcome::ConvertedFromRaw {
            host_bytes,
            virtual_bytes,
        });
    }

    if !cfg.vmm_cli.is_file() {
        bail!(
            "first-boot provisioning requires vmm-cli binary '{}'",
            cfg.vmm_cli.display()
        );
    }
    if !cfg.kernel.is_file() {
        bail!(
            "first-boot provisioning requires Linux kernel '{}'",
            cfg.kernel.display()
        );
    }
    if !cfg.bootstrap_initrd.is_file() {
        bail!(
            "first-boot provisioning requires bootstrap initramfs '{}' (generate with scripts/build_bootstrap_initrd.py or pass --bootstrap-initrd)",
            cfg.bootstrap_initrd.display()
        );
    }
    if !cfg.rsl_agent.is_file() {
        bail!(
            "first-boot provisioning requires static Linux rsl-agent binary '{}' (pass --rsl-agent)",
            cfg.rsl_agent.display()
        );
    }

    let tarball = resolve_or_download_tarball(cfg)?;

    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = parent_dir.join(format!(".rsl-stage-{}-{seq}", std::process::id()));
    let mut db = fs::DirBuilder::new();
    db.mode(0o700);
    db.create(&stage_dir)?;
    let _stage_guard = TempPathGuard::dir(stage_dir.clone());

    let staged_tar_name = staged_tarball_name(&tarball);
    stage_file(&tarball, &stage_dir.join(staged_tar_name))?;
    stage_file(&cfg.rsl_agent, &stage_dir.join("rsl-agent"))?;
    if let Some(wl) = cfg.wl_demo.as_ref()
        && wl.is_file()
    {
        let _ = stage_file(wl, &stage_dir.join("wl_demo"));
    }

    let tmp_disk = parent_dir.join(format!(".rsl-disk-{}-{seq}.qcow2.tmp", std::process::id()));
    let mut disk_guard = TempPathGuard::file(tmp_disk.clone());
    drop(
        qcow2::Qcow2Image::create_empty(&tmp_disk, virtual_bytes).with_context(|| {
            format!(
                "failed to create empty {} GiB QCOW2 at '{}'",
                cfg.disk_size_gb,
                tmp_disk.display()
            )
        })?,
    );

    eprintln!(
        "rsl-provision: initializing fresh {} GiB thin QCOW2 rootfs ({}) at '{}'...",
        cfg.disk_size_gb,
        tarball
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rootfs"),
        cfg.disk.display()
    );

    let mut cmd = Command::new(&cfg.vmm_cli);
    cmd.arg("--kernel")
        .arg(&cfg.kernel)
        .arg("--initrd")
        .arg(&cfg.bootstrap_initrd)
        .arg("--disk")
        .arg(&tmp_disk)
        .arg("--memory")
        .arg(cfg.memory_mib.max(256).to_string())
        .arg("--cpus")
        .arg("1")
        .arg("--share")
        .arg(format!("stage:{}", stage_dir.display()))
        .arg("--cmdline")
        .arg("console=ttyS0 rdinit=/init reboot=k panic=1 pci=conf1")
        .stdin(Stdio::null());

    if let Some(log_path) = cfg.log_file.as_ref() {
        let log_f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(log_path)?;
        let err_f = log_f.try_clone()?;
        cmd.stdout(Stdio::from(log_f)).stderr(Stdio::from(err_f));
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::inherit());
    }

    let status = cmd.status().with_context(|| {
        format!(
            "failed to run bootstrap vmm-cli '{}'",
            cfg.vmm_cli.display()
        )
    })?;

    let err_marker = stage_dir.join(".provision_err");
    if let Ok(meta) = fs::symlink_metadata(&err_marker)
        && meta.file_type().is_file()
    {
        let mut msg_bytes = Vec::new();
        if let Ok(f) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&err_marker)
            && f.metadata().is_ok_and(|m| m.is_file())
        {
            let _ = f.take(4096).read_to_end(&mut msg_bytes);
        }
        let msg = String::from_utf8_lossy(&msg_bytes);
        bail!("guest bootstrap failed: {}", msg.trim());
    }
    let ok_marker = stage_dir.join(".provision_ok");
    if !fs::symlink_metadata(&ok_marker).is_ok_and(|m| m.file_type().is_file()) {
        bail!(
            "bootstrap VM exited ({status}) without creating .provision_ok marker (check vmm log)"
        );
    }
    if !status.success() {
        bail!("bootstrap VM exited with non-zero status {status}");
    }

    let host_bytes = fs::metadata(&tmp_disk)?.len();
    fs::rename(&tmp_disk, &cfg.disk).with_context(|| {
        format!(
            "failed to finalize provisioned disk '{}'",
            cfg.disk.display()
        )
    })?;
    disk_guard.disarm();

    eprintln!(
        "rsl-provision: ready! '{}' (host={} MiB, virtual={} GiB)",
        cfg.disk.display(),
        host_bytes / (1024 * 1024),
        cfg.disk_size_gb
    );

    Ok(ProvisionOutcome::ProvisionedFresh {
        host_bytes,
        virtual_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_distro_parse_and_dynamic_parsers() {
        assert_eq!(Distro::parse("ubuntu").unwrap(), Distro::UbuntuLts);
        assert_eq!(
            Distro::parse("ubuntu-latest").unwrap(),
            Distro::UbuntuLatest
        );
        assert_eq!(
            Distro::parse("ubuntu-26.04").unwrap(),
            Distro::UbuntuSeries("26.04".into())
        );
        assert_eq!(Distro::parse("alpine").unwrap(), Distro::Alpine);
        assert!(Distro::parse("windows").is_err());
        assert!(Distro::parse("ubuntu-26.07").is_err());
        assert!(Distro::UbuntuLts.fallback_url().ends_with(".tar.gz"));
        assert!(Distro::Alpine.fallback_url().ends_with(".tar.gz"));

        let index_html = r#"
            <a href="22.04/">22.04/</a>
            <a href="24.04/">24.04/</a>
            <a href="25.10/">25.10/</a>
            <a href="26.04/">26.04/</a>
            <a href="26.10/">26.10/</a>
            <a href="27.04/">27.04/</a>
        "#;
        assert_eq!(
            parse_ubuntu_release_dirs(index_html, true),
            vec!["26.04", "24.04", "22.04"]
        );
        assert_eq!(
            parse_ubuntu_release_dirs(index_html, false),
            vec!["27.04", "26.10", "26.04", "25.10", "24.04", "22.04"]
        );

        let rel_html = r#"
            <a href="ubuntu-base-26.04-base-amd64.tar.gz">old</a>
            <a href="ubuntu-base-26.04.2-base-amd64.tar.gz">new</a>
            <a href="ubuntu-base-26.04.1-base-amd64.tar.gz">mid</a>
        "#;
        assert_eq!(
            parse_latest_ubuntu_tarball(rel_html).as_deref(),
            Some("ubuntu-base-26.04.2-base-amd64.tar.gz")
        );

        let alpine_yaml = r#"
- flavor: alpine-standard
  file: alpine-standard-3.25.1-x86_64.iso
- flavor: alpine-minirootfs
  file: alpine-minirootfs-3.25.1-x86_64.tar.gz
"#;
        assert_eq!(
            parse_alpine_latest_yaml(alpine_yaml).as_deref(),
            Some("alpine-minirootfs-3.25.1-x86_64.tar.gz")
        );
    }

    #[test]
    fn test_staged_tarball_name_preserves_compression() {
        assert_eq!(
            staged_tarball_name(Path::new("/tmp/alpine.tar.gz")),
            "rootfs.tar.gz"
        );
        assert_eq!(
            staged_tarball_name(Path::new("/tmp/ubuntu.tar.xz")),
            "rootfs.tar.xz"
        );
        assert_eq!(
            staged_tarball_name(Path::new("/tmp/root.tar.bz2")),
            "rootfs.tar.bz2"
        );
        assert_eq!(
            staged_tarball_name(Path::new("/tmp/root.tar")),
            "rootfs.tar"
        );
    }

    #[test]
    fn test_ensure_disk_provisioned_noop_when_disk_exists() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("existing.qcow2");
        fs::write(&disk, b"already here").unwrap();

        let cfg = ProvisionConfig {
            vmm_cli: dir.path().join("vmm-cli"),
            kernel: dir.path().join("vmlinux"),
            disk,
            disk_size_gb: 64,
            memory_mib: 512,
            distro: Distro::Alpine,
            rootfs_tar: None,
            bootstrap_initrd: dir.path().join("initrd"),
            rsl_agent: dir.path().join("rsl-agent"),
            wl_demo: None,
            import_raw: None,
            cache_dir: dir.path().join("cache"),
            log_file: None,
        };
        assert_eq!(
            ensure_disk_provisioned(&cfg).unwrap(),
            ProvisionOutcome::AlreadyExists
        );
    }

    #[test]
    fn test_ensure_disk_provisioned_imports_raw_into_thin_qcow2() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("old.ext4");
        let mut raw_data = vec![0u8; 2 * 1024 * 1024];
        raw_data[65536..65536 + 12].copy_from_slice(b"EXT4-MIGRATE");
        fs::write(&raw, &raw_data).unwrap();

        let disk = dir.path().join("new.qcow2");
        let cfg = ProvisionConfig {
            vmm_cli: dir.path().join("vmm-cli"),
            kernel: dir.path().join("vmlinux"),
            disk: disk.clone(),
            disk_size_gb: 64,
            memory_mib: 512,
            distro: Distro::UbuntuLts,
            rootfs_tar: None,
            bootstrap_initrd: dir.path().join("initrd"),
            rsl_agent: dir.path().join("rsl-agent"),
            wl_demo: None,
            import_raw: Some(raw),
            cache_dir: dir.path().join("cache"),
            log_file: None,
        };

        let outcome = ensure_disk_provisioned(&cfg).unwrap();
        match outcome {
            ProvisionOutcome::ConvertedFromRaw {
                host_bytes,
                virtual_bytes,
            } => {
                assert_eq!(virtual_bytes, 64 * GIB);
                assert!(host_bytes < 512 * 1024, "host_bytes={host_bytes}");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        let f = fs::File::open(&disk).unwrap();
        let mut img = qcow2::Qcow2Image::open(f, true).unwrap();
        assert_eq!(img.virtual_size(), 64 * GIB);
        let mut got = [0u8; 12];
        img.read_at(65536, &mut got).unwrap();
        assert_eq!(&got, b"EXT4-MIGRATE");
    }

    #[test]
    fn test_ensure_disk_provisioned_fresh_with_mock_vmm_cli_and_error_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("vmlinux");
        let initrd = dir.path().join("rsl-bootstrap.cpio.gz");
        let agent = dir.path().join("rsl-agent");
        let tar = dir.path().join("mini.tar.gz");
        fs::write(&kernel, b"k").unwrap();
        fs::write(&initrd, b"i").unwrap();
        fs::write(&agent, b"a").unwrap();
        fs::write(&tar, b"t").unwrap();

        // 1. Mock vmm-cli that verifies staged files exist & writes .provision_ok.
        let mock_vmm = dir.path().join("mock-vmm-cli");
        fs::write(
            &mock_vmm,
            r#"#!/bin/sh
set -e
STAGE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --share) STAGE="${2#stage:}"; shift 2 ;;
        *) shift ;;
    esac
done
[ -f "$STAGE/rootfs.tar.gz" ]
[ -f "$STAGE/rsl-agent" ]
echo "OK" > "$STAGE/.provision_ok"
"#,
        )
        .unwrap();
        fs::set_permissions(&mock_vmm, fs::Permissions::from_mode(0o755)).unwrap();

        let disk = dir.path().join("fresh.qcow2");
        let cfg = ProvisionConfig {
            vmm_cli: mock_vmm,
            kernel: kernel.clone(),
            disk: disk.clone(),
            disk_size_gb: 64,
            memory_mib: 512,
            distro: Distro::Alpine,
            rootfs_tar: Some(tar.clone()),
            bootstrap_initrd: initrd.clone(),
            rsl_agent: agent.clone(),
            wl_demo: None,
            import_raw: None,
            cache_dir: dir.path().join("cache"),
            log_file: None,
        };

        let outcome = ensure_disk_provisioned(&cfg).unwrap();
        assert!(matches!(
            outcome,
            ProvisionOutcome::ProvisionedFresh {
                virtual_bytes,
                ..
            } if virtual_bytes == 64 * GIB
        ));
        assert!(disk.is_file());
        let f = fs::File::open(&disk).unwrap();
        assert!(qcow2::is_qcow2_file(&f).unwrap());

        // 2. Mock failing vmm-cli writes .provision_err -> must surface error & leave no temp files.
        let bad_vmm = dir.path().join("bad-vmm-cli");
        fs::write(
            &bad_vmm,
            r#"#!/bin/sh
STAGE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --share) STAGE="${2#stage:}"; shift 2 ;;
        *) shift ;;
    esac
done
echo "simulated mke2fs failure" > "$STAGE/.provision_err"
exit 0
"#,
        )
        .unwrap();
        fs::set_permissions(&bad_vmm, fs::Permissions::from_mode(0o755)).unwrap();

        let fail_disk = dir.path().join("failed.qcow2");
        let fail_cfg = ProvisionConfig {
            vmm_cli: bad_vmm,
            disk: fail_disk.clone(),
            ..cfg
        };
        let err = ensure_disk_provisioned(&fail_cfg).unwrap_err();
        assert!(
            err.to_string().contains("simulated mke2fs failure"),
            "unexpected err: {err}"
        );
        assert!(!fail_disk.exists());
        // Verify no leftover .rsl-stage-* or .rsl-disk-* temp artifacts.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".rsl-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn test_stage_file_copies_without_hardlinking_and_sha256_verification() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("rsl-agent");
        let dst = dir.path().join("staged-agent");
        fs::write(&src, b"abc").unwrap();

        stage_file(&src, &dst).unwrap();
        assert_ne!(
            fs::metadata(&src).unwrap().ino(),
            fs::metadata(&dst).unwrap().ino(),
            "stage_file must copy rather than hardlink so guest cannot mutate host binaries"
        );
        // FIPS 180-4 SHA-256("abc")
        let abc_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        verify_file_sha256(&dst, abc_sha256).unwrap();
        assert!(verify_file_sha256(&dst, &"0".repeat(64)).is_err());

        let yaml = format!(
            "- flavor: alpine-minirootfs\n  file: alpine-minirootfs-3.25.1-x86_64.tar.gz\n  sha256: {abc_sha256}\n"
        );
        assert_eq!(
            parse_alpine_latest_yaml_with_sha256(&yaml),
            Some((
                "alpine-minirootfs-3.25.1-x86_64.tar.gz".to_string(),
                Some(abc_sha256.to_string())
            ))
        );
        // Reject unsafe traversal/shell chars in YAML file field.
        let evil_yaml = "- flavor: alpine-minirootfs\n  file: alpine-minirootfs-3.25;id.tar.gz\n";
        assert_eq!(parse_alpine_latest_yaml_with_sha256(evil_yaml), None);
    }
}
