// SPDX-License-Identifier: MIT
//! Named QCOW2 disk snapshot management for RSL (Renku Subsystem for Linux).
//!
//! Snapshots are stored as atomic, crash-consistent copies of a distribution's
//! thin-provisioned QCOW2 disk under `<config_dir>/snapshots/<distro>/<name>.qcow2`.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, bail};

use crate::distro::validate_distro_name;

const MAX_SNAPSHOT_NAME_LEN: usize = 48;
static SNAP_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Metadata for a saved VM disk snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified_epoch_secs: u64,
}

/// Validate a user-supplied snapshot name against path traversal and control characters.
pub fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SNAPSHOT_NAME_LEN {
        bail!("snapshot name must be 1..={MAX_SNAPSHOT_NAME_LEN} characters");
    }
    if name.starts_with('.') || name.starts_with('-') {
        bail!("snapshot name '{name}' cannot start with '.' or '-'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("snapshot name '{name}' may only contain ASCII letters, digits, '.', '_', or '-'");
    }
    Ok(())
}

/// Directory holding snapshots for a specific distribution: `<config_dir>/snapshots/<distro>`.
#[must_use]
pub fn distro_snapshots_dir(config_dir: &Path, distro: &str) -> PathBuf {
    config_dir.join("snapshots").join(distro)
}

/// Canonical snapshot file path: `<config_dir>/snapshots/<distro>/<name>.qcow2`.
#[must_use]
pub fn snapshot_file_path(config_dir: &Path, distro: &str, name: &str) -> PathBuf {
    distro_snapshots_dir(config_dir, distro).join(format!("{name}.qcow2"))
}

fn copy_file_atomic(src: &Path, dst: &Path) -> Result<u64> {
    let src_meta = fs::symlink_metadata(src)
        .with_context(|| format!("cannot stat source disk '{}'", src.display()))?;
    if !src_meta.is_file() {
        bail!("source disk '{}' is not a regular file", src.display());
    }

    let parent = dst
        .parent()
        .ok_or_else(|| anyhow::anyhow!("destination '{}' has no parent directory", dst.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory '{}'", parent.display()))?;

    let seq = SNAP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".rsl-snap-{}-{seq}.tmp", std::process::id()));

    let res = (|| -> Result<u64> {
        let mut reader = File::open(src)
            .with_context(|| format!("failed to open '{}' for reading", src.display()))?;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("failed to create temp file '{}'", tmp.display()))?;
        let bytes = io::copy(&mut reader, &mut writer)
            .with_context(|| format!("failed copying '{}' to '{}'", src.display(), tmp.display()))?;
        writer.sync_all()?;
        drop(writer);
        fs::rename(&tmp, dst)
            .with_context(|| format!("failed to rename '{}' to '{}'", tmp.display(), dst.display()))?;
        Ok(bytes)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Create a named snapshot of `disk_path` for `distro`.
pub fn create_snapshot(
    config_dir: &Path,
    distro: &str,
    disk_path: &Path,
    name: &str,
    overwrite: bool,
) -> Result<SnapshotInfo> {
    validate_distro_name(distro)?;
    validate_snapshot_name(name)?;

    let dst = snapshot_file_path(config_dir, distro, name);
    if dst.exists() && !overwrite {
        bail!(
            "snapshot '{name}' already exists for distro '{distro}' (delete it first or choose another name)"
        );
    }

    let size_bytes = copy_file_atomic(disk_path, &dst)?;
    let modified_epoch_secs = fs::metadata(&dst)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());

    Ok(SnapshotInfo {
        name: name.to_owned(),
        path: dst,
        size_bytes,
        modified_epoch_secs,
    })
}

/// List all saved snapshots for `distro`, sorted alphabetically by name.
pub fn list_snapshots(config_dir: &Path, distro: &str) -> Result<Vec<SnapshotInfo>> {
    validate_distro_name(distro)?;
    let dir = distro_snapshots_dir(config_dir, distro);
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("failed to read snapshots dir '{}'", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = fname.strip_suffix(".qcow2") else {
            continue;
        };
        if validate_snapshot_name(stem).is_err() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified_epoch_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        out.push(SnapshotInfo {
            name: stem.to_owned(),
            path,
            size_bytes: meta.len(),
            modified_epoch_secs,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Restore a saved snapshot atomically over `disk_path`.
pub fn restore_snapshot(
    config_dir: &Path,
    distro: &str,
    disk_path: &Path,
    name: &str,
) -> Result<u64> {
    validate_distro_name(distro)?;
    validate_snapshot_name(name)?;
    let src = snapshot_file_path(config_dir, distro, name);
    if !src.is_file() {
        bail!("snapshot '{name}' does not exist for distro '{distro}'");
    }
    copy_file_atomic(&src, disk_path)
}

/// Delete a saved snapshot for `distro`.
pub fn delete_snapshot(config_dir: &Path, distro: &str, name: &str) -> Result<()> {
    validate_distro_name(distro)?;
    validate_snapshot_name(name)?;
    let path = snapshot_file_path(config_dir, distro, name);
    if !path.exists() {
        bail!("snapshot '{name}' does not exist for distro '{distro}'");
    }
    fs::remove_file(&path)
        .with_context(|| format!("failed to delete snapshot '{}'", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_snapshot_name_rejects_traversal_and_bad_chars() {
        assert!(validate_snapshot_name("clean-install").is_ok());
        assert!(validate_snapshot_name("pre_upgrade.1").is_ok());
        assert!(validate_snapshot_name("").is_err());
        assert!(validate_snapshot_name(".hidden").is_err());
        assert!(validate_snapshot_name("-dash").is_err());
        assert!(validate_snapshot_name("../escape").is_err());
        assert!(validate_snapshot_name("a/b").is_err());
        assert!(validate_snapshot_name("bad name").is_err());
    }

    #[test]
    fn test_snapshot_create_list_restore_and_delete_roundtrip() {
        let dir = std::env::temp_dir().join(format!("rsl-snap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let disk = dir.join("ubuntu.qcow2");
        fs::write(&disk, b"QCOW2-STATE-V1").unwrap();

        // Create snapshot "v1"
        let info = create_snapshot(&dir, "ubuntu", &disk, "v1", false).unwrap();
        assert_eq!(info.name, "v1");
        assert_eq!(info.size_bytes, 14);
        assert!(info.path.is_file());

        // Duplicate create without overwrite must fail
        assert!(create_snapshot(&dir, "ubuntu", &disk, "v1", false).is_err());

        // Mutate live disk and create second snapshot "v2"
        fs::write(&disk, b"QCOW2-STATE-V2-MODIFIED").unwrap();
        create_snapshot(&dir, "ubuntu", &disk, "v2", false).unwrap();

        let listed = list_snapshots(&dir, "ubuntu").unwrap();
        let names: Vec<&str> = listed.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["v1", "v2"]);

        // Restore "v1" and verify live disk bytes revert cleanly
        let restored_bytes = restore_snapshot(&dir, "ubuntu", &disk, "v1").unwrap();
        assert_eq!(restored_bytes, 14);
        assert_eq!(fs::read(&disk).unwrap(), b"QCOW2-STATE-V1");

        // Delete "v1"
        delete_snapshot(&dir, "ubuntu", "v1").unwrap();
        let listed2 = list_snapshots(&dir, "ubuntu").unwrap();
        assert_eq!(listed2.len(), 1);
        assert_eq!(listed2[0].name, "v2");

        // Deleting missing snapshot fails cleanly
        assert!(delete_snapshot(&dir, "ubuntu", "v1").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
