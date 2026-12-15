// SPDX-License-Identifier: MIT
//! First-boot automatic Linux rootfs provisioning and raw-to-QCOW2 disk conversion.
//!
//! When `hsld` launches a VM whose target `--disk` does not yet exist:
//! - If `import_raw` is provided, converts the raw `.ext4` image into a thin-provisioned
//!   64 GiB (configurable) QCOW2 disk, skipping all-zero 64 KiB clusters.
//! - Otherwise, creates an empty thin-provisioned QCOW2 disk, obtains the requested Linux
//!   distro rootfs tarball (local `--rootfs-tar` or downloaded via `curl`), stages the
//!   tarball + `hsl-agent` over VirtIO-9P, and boots `vmm-cli --initrd <bootstrap>` to
//!   format `/dev/vda` as ext4, extract the rootfs, and install `/sbin/hsl-agent`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};

pub const DEFAULT_DISK_SIZE_GB: u64 = 64;
pub const DEFAULT_CACHE_DIR: &str = "/boot/home/config/settings/hsl/cache";
pub const DISTRO_UBUNTU_URL: &str = "https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-amd64.tar.gz";
pub const DISTRO_ALPINE_URL: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.3-x86_64.tar.gz";

const MIN_DISK_SIZE_GB: u64 = 1;
const MAX_DISK_SIZE_GB: u64 = 16 * 1024; // 16 TiB
const GIB: u64 = 1024 * 1024 * 1024;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Distro {
    Ubuntu,
    Alpine,
}

impl Distro {
    pub fn parse(name: &str) -> anyhow::Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ubuntu" | "ubuntu-22.04" | "jammy" => Ok(Self::Ubuntu),
            "alpine" | "alpine-3.20" => Ok(Self::Alpine),
            other => bail!("unsupported distro '{other}' (expected 'ubuntu' or 'alpine')"),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ubuntu => "ubuntu",
            Self::Alpine => "alpine",
        }
    }

    #[must_use]
    pub const fn rootfs_url(self) -> &'static str {
        match self {
            Self::Ubuntu => DISTRO_UBUNTU_URL,
            Self::Alpine => DISTRO_ALPINE_URL,
        }
    }

    #[must_use]
    pub const fn cache_filename(self) -> &'static str {
        match self {
            Self::Ubuntu => "ubuntu-base-22.04.5-base-amd64.tar.gz",
            Self::Alpine => "alpine-minirootfs-3.20.3-x86_64.tar.gz",
        }
    }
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
    pub hsl_agent: PathBuf,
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
    let cached = cfg.cache_dir.join(cfg.distro.cache_filename());
    if cached.is_file() && fs::metadata(&cached).is_ok_and(|m| m.len() > 0) {
        eprintln!(
            "hsl-provision: using cached {} rootfs '{}'",
            cfg.distro.as_str(),
            cached.display()
        );
        return Ok(cached);
    }

    let url = cfg.distro.rootfs_url();
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = cfg
        .cache_dir
        .join(format!(".dl-{}-{seq}.tar.gz.part", std::process::id()));
    let mut guard = TempPathGuard::file(tmp.clone());

    eprintln!(
        "hsl-provision: downloading {} rootfs from {url}...",
        cfg.distro.as_str()
    );
    let status = Command::new("curl")
        .args(["-fSL", "--retry", "2", "-o"])
        .arg(&tmp)
        .arg(url)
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
            "hsl-provision: converting raw '{}' -> thin {} GiB QCOW2 '{}'...",
            raw_src.display(),
            cfg.disk_size_gb,
            cfg.disk.display()
        );
        let host_bytes = convert_raw_to_qcow2(raw_src, &cfg.disk, cfg.disk_size_gb)?;
        eprintln!(
            "hsl-provision: conversion complete (host={} MiB, virtual={} GiB)",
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
    if !cfg.hsl_agent.is_file() {
        bail!(
            "first-boot provisioning requires static Linux hsl-agent binary '{}' (pass --hsl-agent)",
            cfg.hsl_agent.display()
        );
    }

    let tarball = resolve_or_download_tarball(cfg)?;

    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = parent_dir.join(format!(".hsl-stage-{}-{seq}", std::process::id()));
    fs::create_dir_all(&stage_dir)?;
    let _stage_guard = TempPathGuard::dir(stage_dir.clone());

    let staged_tar_name = staged_tarball_name(&tarball);
    stage_file(&tarball, &stage_dir.join(staged_tar_name))?;
    stage_file(&cfg.hsl_agent, &stage_dir.join("hsl-agent"))?;
    if let Some(wl) = cfg.wl_demo.as_ref()
        && wl.is_file()
    {
        let _ = stage_file(wl, &stage_dir.join("wl_demo"));
    }

    let tmp_disk = parent_dir.join(format!(".hsl-disk-{}-{seq}.qcow2.tmp", std::process::id()));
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
        "hsl-provision: initializing fresh {} GiB thin QCOW2 rootfs ({}) at '{}'...",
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
        "hsl-provision: ready! '{}' (host={} MiB, virtual={} GiB)",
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
    fn test_distro_parse_and_urls() {
        assert_eq!(Distro::parse("ubuntu").unwrap(), Distro::Ubuntu);
        assert_eq!(Distro::parse("Jammy").unwrap(), Distro::Ubuntu);
        assert_eq!(Distro::parse("alpine").unwrap(), Distro::Alpine);
        assert!(Distro::parse("windows").is_err());
        assert!(Distro::Ubuntu.rootfs_url().ends_with(".tar.gz"));
        assert!(Distro::Alpine.rootfs_url().ends_with(".tar.gz"));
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
            hsl_agent: dir.path().join("hsl-agent"),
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
            distro: Distro::Ubuntu,
            rootfs_tar: None,
            bootstrap_initrd: dir.path().join("initrd"),
            hsl_agent: dir.path().join("hsl-agent"),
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
        let initrd = dir.path().join("hsl-bootstrap.cpio.gz");
        let agent = dir.path().join("hsl-agent");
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
[ -f "$STAGE/hsl-agent" ]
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
            hsl_agent: agent.clone(),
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
        // Verify no leftover .hsl-stage-* or .hsl-disk-* temp artifacts.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".hsl-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
