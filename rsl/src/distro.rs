// SPDX-License-Identifier: MIT
//! Multi-distro registry and storage layout for RSL (Renku Subsystem for Linux).
//!
//! Stores per-distro configuration in `<config_dir>/distros.conf` and managed
//! thin-provisioned QCOW2 rootfs images under `<config_dir>/distros/<name>/rootfs.qcow2`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static DISTRO_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use anyhow::{Context, Result, bail};

use crate::provision::DEFAULT_DISK_SIZE_GB;

pub const DEFAULT_CONFIG_DIR: &str = "/boot/home/config/settings/rsl";
const REGISTRY_FILE: &str = "distros.conf";
const MAX_DISTRO_NAME_LEN: usize = 48;

/// Resolve the RSL configuration directory (`$RSL_CONFIG_DIR` or `/boot/home/config/settings/rsl`).
#[must_use]
pub fn default_config_dir() -> PathBuf {
    if let Some(env_dir) = std::env::var_os("RSL_CONFIG_DIR")
        && !env_dir.is_empty()
    {
        return PathBuf::from(env_dir);
    }
    PathBuf::from(DEFAULT_CONFIG_DIR)
}

/// Validate a user-supplied distro name against path traversal and control characters.
pub fn validate_distro_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_DISTRO_NAME_LEN {
        bail!("distro name must be 1..={MAX_DISTRO_NAME_LEN} characters");
    }
    if name.starts_with('.') || name.starts_with('-') {
        bail!("distro name '{name}' cannot start with '.' or '-'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("distro name '{name}' may only contain ASCII letters, digits, '.', '_', or '-'");
    }
    Ok(())
}

/// Per-distro persisted VM configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistroEntry {
    pub name: String,
    pub distro_kind: String,
    pub disk_path: PathBuf,
    pub disk_size_gb: u64,
    pub memory_mib: u64,
    pub cpus: u8,
    pub idle_timeout_secs: u64,
    pub enable_net: bool,
    pub enable_balloon: bool,
    pub enable_share: bool,
    pub enable_gui: bool,
    pub enable_audio: bool,
    pub enable_webcam: bool,
    pub enable_gpu_3d: bool,
    pub enable_docker: bool,
}

impl DistroEntry {
    #[must_use]
    pub fn new_managed(config_dir: &Path, name: &str, distro_kind: &str) -> Self {
        Self {
            name: name.to_owned(),
            distro_kind: distro_kind.to_owned(),
            disk_path: managed_disk_path(config_dir, name),
            disk_size_gb: DEFAULT_DISK_SIZE_GB,
            memory_mib: 2048,
            cpus: 4,
            idle_timeout_secs: 60,
            enable_net: true,
            enable_balloon: true,
            enable_share: true,
            enable_gui: false,
            enable_audio: false,
            enable_webcam: false,
            enable_gpu_3d: false,
            enable_docker: false,
        }
    }
}

/// Canonical managed disk path `<config_dir>/distros/<name>/rootfs.qcow2`.
#[must_use]
pub fn managed_disk_path(config_dir: &Path, name: &str) -> PathBuf {
    config_dir.join("distros").join(name).join("rootfs.qcow2")
}

/// Persistent multi-distro registry backed by `<config_dir>/distros.conf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistroRegistry {
    config_dir: PathBuf,
    default_name: Option<String>,
    entries: BTreeMap<String, DistroEntry>,
}

impl DistroRegistry {
    pub fn load(config_dir: impl AsRef<Path>) -> Result<Self> {
        let config_dir = config_dir.as_ref().to_path_buf();
        let path = config_dir.join(REGISTRY_FILE);
        if !path.exists() {
            return Ok(Self {
                config_dir,
                default_name: None,
                entries: BTreeMap::new(),
            });
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read distro registry '{}'", path.display()))?;
        Self::parse(config_dir, &raw)
    }

    fn parse(config_dir: PathBuf, raw: &str) -> Result<Self> {
        let mut default_name: Option<String> = None;
        let mut entries: BTreeMap<String, DistroEntry> = BTreeMap::new();
        let mut current: Option<DistroEntry> = None;

        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("[distro.").and_then(|s| s.strip_suffix(']')) {
                if let Some(prev) = current.take() {
                    entries.insert(prev.name.clone(), prev);
                }
                if validate_distro_name(rest).is_ok() {
                    current = Some(DistroEntry::new_managed(&config_dir, rest, "ubuntu"));
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            if let Some(entry) = current.as_mut() {
                match k {
                    "kind" => entry.distro_kind = v.to_owned(),
                    "disk" => entry.disk_path = PathBuf::from(v),
                    "disk_size_gb" => {
                        if let Ok(n) = v.parse::<u64>() {
                            entry.disk_size_gb = n.clamp(1, 16_384);
                        }
                    }
                    "memory_mib" => {
                        if let Ok(n) = v.parse::<u64>() {
                            entry.memory_mib = n.clamp(128, 65_536);
                        }
                    }
                    "cpus" => {
                        if let Ok(n) = v.parse::<u8>() {
                            entry.cpus = n.clamp(1, 15);
                        }
                    }
                    "idle_timeout_secs" => {
                        if let Ok(n) = v.parse::<u64>() {
                            entry.idle_timeout_secs = n;
                        }
                    }
                    "enable_net" => entry.enable_net = v == "true" || v == "1",
                    "enable_balloon" => entry.enable_balloon = v == "true" || v == "1",
                    "enable_share" => entry.enable_share = v == "true" || v == "1",
                    "enable_gui" => entry.enable_gui = v == "true" || v == "1",
                    "enable_audio" => entry.enable_audio = v == "true" || v == "1",
                    "enable_webcam" => entry.enable_webcam = v == "true" || v == "1",
                    "enable_gpu_3d" => entry.enable_gpu_3d = v == "true" || v == "1",
                    "enable_docker" => entry.enable_docker = v == "true" || v == "1",
                    _ => {}
                }
            } else if k == "default" && !v.is_empty() {
                default_name = Some(v.to_owned());
            }
        }
        if let Some(last) = current.take() {
            entries.insert(last.name.clone(), last);
        }
        if let Some(ref def) = default_name
            && !entries.contains_key(def)
        {
            default_name = entries.keys().next().cloned();
        }
        if default_name.is_none() {
            default_name = entries.keys().next().cloned();
        }
        Ok(Self {
            config_dir,
            default_name,
            entries,
        })
    }

    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.config_dir).with_context(|| {
            format!(
                "failed to create RSL config dir '{}'",
                self.config_dir.display()
            )
        })?;
        let mut out = String::from("# RSL (Renku Subsystem for Linux) distro registry\n");
        if let Some(ref def) = self.default_name {
            out.push_str(&format!("default={def}\n"));
        }
        for entry in self.entries.values() {
            out.push_str(&format!(
                "\n[distro.{}]\n\
                 kind={}\n\
                 disk={}\n\
                 disk_size_gb={}\n\
                 memory_mib={}\n\
                 cpus={}\n\
                 idle_timeout_secs={}\n\
                 enable_net={}\n\
                 enable_balloon={}\n\
                 enable_share={}\n\
                 enable_gui={}\n\
                 enable_audio={}\n\
                 enable_webcam={}\n\
                 enable_gpu_3d={}\n\
                 enable_docker={}\n",
                entry.name,
                entry.distro_kind,
                entry.disk_path.display(),
                entry.disk_size_gb,
                entry.memory_mib,
                entry.cpus,
                entry.idle_timeout_secs,
                entry.enable_net,
                entry.enable_balloon,
                entry.enable_share,
                entry.enable_gui,
                entry.enable_audio,
                entry.enable_webcam,
                entry.enable_gpu_3d,
                entry.enable_docker,
            ));
        }

        let target = self.config_dir.join(REGISTRY_FILE);
        let seq = DISTRO_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .config_dir
            .join(format!(".{REGISTRY_FILE}.tmp.{}-{seq}", std::process::id()));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        if let Err(e) = f.write_all(out.as_bytes()).and_then(|()| f.flush()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| {
                format!(
                    "failed to atomically write distro registry '{}'",
                    target.display()
                )
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    #[must_use]
    pub fn default_name(&self) -> Option<&str> {
        self.default_name.as_deref()
    }

    #[must_use]
    pub fn default_entry(&self) -> Option<&DistroEntry> {
        self.default_name
            .as_deref()
            .and_then(|n| self.entries.get(n))
            .or_else(|| self.entries.values().next())
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&DistroEntry> {
        self.entries.get(name)
    }

    #[must_use]
    pub fn list(&self) -> Vec<&DistroEntry> {
        self.entries.values().collect()
    }

    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn upsert(&mut self, mut entry: DistroEntry, make_default: bool) -> Result<()> {
        validate_distro_name(&entry.name)?;
        let kind = entry.distro_kind.trim();
        if kind.is_empty() || kind.bytes().any(|b| b < 0x20 || b == 0x7f) {
            bail!("distro kind cannot be empty or contain control characters");
        }
        entry.distro_kind = kind.to_owned();
        let disk_str = entry
            .disk_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("distro disk path must be valid UTF-8"))?;
        if disk_str.trim().is_empty() || disk_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
            bail!("distro disk path cannot be empty or contain control characters");
        }
        entry.cpus = entry.cpus.clamp(1, 15);
        entry.memory_mib = entry.memory_mib.clamp(128, 65_536);
        let name = entry.name.clone();
        self.entries.insert(name.clone(), entry);
        if make_default || self.default_name.is_none() {
            self.default_name = Some(name);
        }
        Ok(())
    }

    pub fn set_default(&mut self, name: &str) -> Result<()> {
        if !self.entries.contains_key(name) {
            bail!("distro '{name}' is not registered (use `rsl --list` to see installed distros)");
        }
        self.default_name = Some(name.to_owned());
        Ok(())
    }

    /// Unregister `name`. If `delete_managed_disk` is true and the entry's disk lives inside
    /// `<config_dir>/distros/<name>/`, deletes that managed directory as well.
    pub fn unregister(&mut self, name: &str, delete_managed_disk: bool) -> Result<DistroEntry> {
        let removed = self
            .entries
            .remove(name)
            .ok_or_else(|| anyhow::anyhow!("distro '{name}' is not registered"))?;
        if self.default_name.as_deref() == Some(name) {
            self.default_name = self.entries.keys().next().cloned();
        }
        if delete_managed_disk {
            let managed_dir = self.config_dir.join("distros").join(name);
            if removed.disk_path.starts_with(&managed_dir) && managed_dir.exists() {
                let _ = fs::remove_dir_all(&managed_dir);
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cfg_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rsl-distro-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_validate_distro_name_rejects_traversal_and_bad_chars() {
        assert!(validate_distro_name("ubuntu").is_ok());
        assert!(validate_distro_name("alpine-3.21_dev").is_ok());
        assert!(validate_distro_name("").is_err());
        assert!(validate_distro_name("../escape").is_err());
        assert!(validate_distro_name(".hidden").is_err());
        assert!(validate_distro_name("-flag").is_err());
        assert!(validate_distro_name("bad/name").is_err());
        assert!(validate_distro_name("bad space").is_err());
    }

    #[test]
    fn test_registry_crud_persistence_and_managed_disk_cleanup() {
        let dir = temp_cfg_dir("crud");
        let mut reg = DistroRegistry::load(&dir).unwrap();
        assert!(reg.is_empty());

        let mut ubuntu = DistroEntry::new_managed(&dir, "ubuntu", "ubuntu");
        ubuntu.memory_mib = 3072;
        ubuntu.cpus = 4;
        reg.upsert(ubuntu.clone(), true).unwrap();

        let mut alpine = DistroEntry::new_managed(&dir, "alpine", "alpine");
        alpine.memory_mib = 512;
        alpine.cpus = 2;
        alpine.enable_gui = false;
        reg.upsert(alpine.clone(), false).unwrap();
        reg.save().unwrap();

        // Reload from disk and verify exact equality.
        let mut reloaded = DistroRegistry::load(&dir).unwrap();
        assert_eq!(reloaded.default_name(), Some("ubuntu"));
        assert_eq!(reloaded.names(), vec!["alpine", "ubuntu"]);
        assert_eq!(reloaded.get("ubuntu").unwrap().memory_mib, 3072);
        assert!(!reloaded.get("alpine").unwrap().enable_gui);

        reloaded.set_default("alpine").unwrap();
        assert_eq!(reloaded.default_name(), Some("alpine"));
        assert!(reloaded.set_default("missing").is_err());

        // Create fake managed disk for alpine and verify unregister cleans it up
        // and promotes ubuntu back to default.
        fs::create_dir_all(alpine.disk_path.parent().unwrap()).unwrap();
        fs::write(&alpine.disk_path, b"qcow2").unwrap();
        assert!(alpine.disk_path.exists());

        reloaded.unregister("alpine", true).unwrap();
        assert!(!alpine.disk_path.exists());
        assert_eq!(reloaded.default_name(), Some("ubuntu"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_upsert_rejects_control_char_and_newline_injection() {
        let dir = temp_cfg_dir("inject");
        let mut reg = DistroRegistry::load(&dir).unwrap();

        let mut bad_disk = DistroEntry::new_managed(&dir, "ubuntu", "ubuntu");
        bad_disk.disk_path = PathBuf::from("/boot/home/a.qcow2\n[distro.pwn]\nkind=alpine");
        assert!(reg.upsert(bad_disk, true).is_err());

        let mut bad_kind = DistroEntry::new_managed(&dir, "ubuntu", "ubuntu\nmemory_mib=65536");
        bad_kind.disk_path = PathBuf::from("/boot/home/a.qcow2");
        assert!(reg.upsert(bad_kind, true).is_err());

        let mut empty_disk = DistroEntry::new_managed(&dir, "ubuntu", "ubuntu");
        empty_disk.disk_path = PathBuf::from("");
        assert!(reg.upsert(empty_disk, true).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
