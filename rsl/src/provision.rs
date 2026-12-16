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

/// Parse Alpine's `latest-releases.yaml` for the `alpine-minirootfs` tarball filename.
fn parse_alpine_latest_yaml(yaml: &str) -> Option<String> {
    let mut in_minirootfs = false;
    for line in yaml.lines() {
        let trimmed = line.trim().trim_start_matches('-').trim();
        if let Some(flavor) = trimmed.strip_prefix("flavor:") {
            in_minirootfs = flavor.trim() == "alpine-minirootfs";
        } else if in_minirootfs && let Some(file_val) = trimmed.strip_prefix("file:") {
            let fname = file_val.trim().trim_matches('"').trim_matches('\'');
            if fname.starts_with("alpine-minirootfs-")
                && fname.ends_with(".tar.gz")
                && !fname.contains('/')
            {
                return Some(fname.to_string());
            }
        }
    }
    None
}

fn curl_fetch_text(url: &str) -> Option<String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "15", url])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Resolve the latest official `(download_url, cache_filename)` for `distro`, falling back
/// cleanly to the pinned latest known release if the index query fails.
fn resolve_distro_download(distro: &Distro) -> (String, String) {
    match distro {
        Distro::Alpine => {
            if let Some(yaml) = curl_fetch_text(ALPINE_LATEST_YAML_URL)
                && let Some(fname) = parse_alpine_latest_yaml(&yaml)
            {
                return (format!("{ALPINE_LATEST_BASE_URL}{fname}"), fname);
            }
        }
        Distro::UbuntuSeries(series) => {
            let rel_url = format!("{UBUNTU_RELEASES_INDEX_URL}{series}/release/");
            if let Some(html) = curl_fetch_text(&rel_url)
                && let Some(fname) = parse_latest_ubuntu_tarball(&html)
            {
                return (format!("{rel_url}{fname}"), fname);
            }
        }
        Distro::Debian => {
            return (
                DISTRO_DEBIAN_FALLBACK_URL.to_string(),
                "debian-bookworm-slim-amd64.tar.xz".to_string(),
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
                        return (format!("{rel_url}{fname}"), fname);
                    }
                }
            }
        }
    }

    let url = distro.fallback_url();
    let fname = url
        .rsplit('/')
        .next()
        .unwrap_or("rootfs.tar.gz")
        .to_string();
    (url, fname)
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

/// Stage a host file into `dst` as a real directory entry (never a symlink, because
/// VirtIO-9P returns symlinks verbatim for guest-side resolution). Uses fast zero-copy
/// `hard_link` first and falls back to `fs::copy` across filesystems.
fn stage_file(src: &Path, dst: &Path) -> anyhow::Result<()> {
    if dst.exists() {
        let _ = fs::remove_file(dst);
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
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
    let (url, cache_filename) = resolve_distro_download(&cfg.distro);
    let cached = cfg.cache_dir.join(&cache_filename);
    if cached.is_file() && fs::metadata(&cached).is_ok_and(|m| m.len() > 0) {
        eprintln!(
            "rsl-provision: using cached {} rootfs '{}'",
            cfg.distro.as_str(),
            cached.display()
        );
        return Ok(cached);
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
        .args(["-fSL", "--retry", "2", "-o"])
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
    fs::create_dir_all(&stage_dir)?;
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
    if err_marker.is_file() {
        let msg = fs::read_to_string(&err_marker).unwrap_or_default();
        bail!("guest bootstrap failed: {}", msg.trim());
    }
    let ok_marker = stage_dir.join(".provision_ok");
    if !ok_marker.is_file() {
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
}
