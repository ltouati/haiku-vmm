// SPDX-License-Identifier: MIT
//! Modular Linux guest feature gating and on-demand package provisioning.
//!
//! Parses `rsl.features=<csv>` from `/proc/cmdline` (`gui`, `audio`, `webcam`, `gpu3d`,
//! `docker`, or `none`) so users running lean CLI/Docker VMs don't pay for desktop, audio,
//! webcam, or 3D stacks, while enabling any feature automatically installs its missing
//! guest packages in the background on first boot.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;

/// Active guest features requested by `rsld` via kernel cmdline `rsl.features=...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestFeatures {
    pub gui: bool,
    pub audio: bool,
    pub webcam: bool,
    pub gpu_3d: bool,
    pub docker: bool,
}

impl Default for GuestFeatures {
    fn default() -> Self {
        Self {
            gui: true,
            audio: true,
            webcam: true,
            gpu_3d: true,
            docker: true,
        }
    }
}

impl GuestFeatures {
    /// Parse `rsl.features=...` from a Linux kernel command line string.
    /// If `rsl.features=` is absent, returns `GuestFeatures::default()` for legacy compatibility.
    #[must_use]
    pub fn from_cmdline(cmdline: &str) -> Self {
        let Some(token) = cmdline
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("rsl.features="))
        else {
            return Self::default();
        };
        let mut f = Self {
            gui: false,
            audio: false,
            webcam: false,
            gpu_3d: false,
            docker: false,
        };
        if token == "none" || token.is_empty() {
            return f;
        }
        for part in token.split(',') {
            match part.trim() {
                "gui" => f.gui = true,
                "audio" => f.audio = true,
                "webcam" => f.webcam = true,
                "gpu3d" | "3d" | "gpu" => f.gpu_3d = true,
                "docker" => f.docker = true,
                _ => {}
            }
        }
        f
    }

    #[must_use]
    pub fn from_proc_cmdline() -> Self {
        let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        Self::from_cmdline(&cmdline)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PkgManager {
    Apt,
    Apk,
    Dnf,
}

fn detect_pkg_manager() -> Option<PkgManager> {
    if Path::new("/usr/bin/apt-get").exists() {
        Some(PkgManager::Apt)
    } else if Path::new("/sbin/apk").exists() || Path::new("/usr/sbin/apk").exists() {
        Some(PkgManager::Apk)
    } else if Path::new("/usr/bin/dnf").exists() {
        Some(PkgManager::Dnf)
    } else {
        None
    }
}

fn any_exists(paths: &[&str]) -> bool {
    paths.iter().any(|p| Path::new(p).exists())
}

/// Compute the list of packages missing for the enabled `features` on `pm`.
fn missing_packages(features: GuestFeatures, pm: PkgManager) -> Vec<&'static str> {
    let mut pkgs = Vec::new();
    if features.gui && !any_exists(&["/usr/bin/Xwayland"]) {
        match pm {
            PkgManager::Apt => pkgs.extend_from_slice(&["xwayland", "fonts-dejavu-core"]),
            PkgManager::Apk => pkgs.extend_from_slice(&["xwayland", "font-dejavu"]),
            PkgManager::Dnf => {
                pkgs.extend_from_slice(&["xorg-x11-server-Xwayland", "dejavu-sans-fonts"]);
            }
        }
    }
    if features.audio
        && !any_exists(&[
            "/usr/lib/x86_64-linux-gnu/libasound.so.2",
            "/usr/lib/libasound.so.2",
        ])
    {
        match pm {
            PkgManager::Apt => {
                let has_t64 = Command::new("/usr/bin/apt-cache")
                    .args(["show", "libasound2t64"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                pkgs.push(if has_t64 { "libasound2t64" } else { "libasound2" });
            }
            PkgManager::Apk | PkgManager::Dnf => pkgs.push("alsa-lib"),
        }
    }
    if features.gpu_3d
        && !any_exists(&[
            "/usr/lib/x86_64-linux-gnu/libEGL.so.1",
            "/usr/lib/libEGL.so.1",
        ])
    {
        match pm {
            PkgManager::Apt => {
                pkgs.extend_from_slice(&["libegl1", "libgles2", "libgl1-mesa-dri"]);
            }
            PkgManager::Apk => {
                pkgs.extend_from_slice(&["mesa-egl", "mesa-gles", "mesa-dri-gallium"]);
            }
            PkgManager::Dnf => {
                pkgs.extend_from_slice(&["mesa-libEGL", "mesa-libGLES", "mesa-dri-drivers"]);
            }
        }
    }
    if features.docker && !any_exists(&["/usr/bin/dockerd", "/usr/sbin/dockerd"]) {
        match pm {
            PkgManager::Apt => pkgs.push("docker.io"),
            PkgManager::Apk | PkgManager::Dnf => pkgs.push("docker"),
        }
    }
    pkgs
}

/// Spawn a non-blocking background thread that installs any missing guest packages required
/// by the enabled `features` (no-op in <1ms when already installed).
pub fn spawn_feature_provisioner(features: GuestFeatures) {
    let Some(pm) = detect_pkg_manager() else {
        return;
    };
    let pkgs = missing_packages(features, pm);
    if pkgs.is_empty() {
        return;
    }

    let _ = thread::Builder::new()
        .name("rsl-feature-prov".into())
        .spawn(move || {
            eprintln!(
                "rsl-agent: installing missing packages for enabled features: {}",
                pkgs.join(" ")
            );
            let ok = match pm {
                PkgManager::Apt => {
                    let _ = Command::new("/usr/bin/apt-get")
                        .args(["update", "-qq"])
                        .env("DEBIAN_FRONTEND", "noninteractive")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    let mut cmd = Command::new("/usr/bin/apt-get");
                    cmd.args(["install", "-y", "-qq", "--no-install-recommends"])
                        .args(&pkgs)
                        .env("DEBIAN_FRONTEND", "noninteractive")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    cmd.status().map(|s| s.success()).unwrap_or(false)
                }
                PkgManager::Apk => {
                    let mut cmd = Command::new("apk");
                    cmd.args(["add", "--no-cache"])
                        .args(&pkgs)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    cmd.status().map(|s| s.success()).unwrap_or(false)
                }
                PkgManager::Dnf => {
                    let mut cmd = Command::new("/usr/bin/dnf");
                    cmd.args(["install", "-y", "-q"])
                        .args(&pkgs)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    cmd.status().map(|s| s.success()).unwrap_or(false)
                }
            };
            if ok {
                eprintln!("rsl-agent: feature packages installed successfully");
                if features.docker {
                    let _ = Command::new("/bin/sh")
                        .args(["-c", "service docker start || dockerd >/dev/null 2>&1 &"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            } else {
                eprintln!(
                    "rsl-agent: warning: failed to auto-install some feature packages ({})",
                    pkgs.join(" ")
                );
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_guest_features_from_cmdline() {
        assert_eq!(
            GuestFeatures::from_cmdline("console=ttyS0 root=/dev/vda rw"),
            GuestFeatures::default()
        );
        assert_eq!(
            GuestFeatures::from_cmdline("console=ttyS0 rsl.features=none"),
            GuestFeatures {
                gui: false,
                audio: false,
                webcam: false,
                gpu_3d: false,
                docker: false,
            }
        );
        assert_eq!(
            GuestFeatures::from_cmdline("console=ttyS0 rsl.features=docker"),
            GuestFeatures {
                gui: false,
                audio: false,
                webcam: false,
                gpu_3d: false,
                docker: true,
            }
        );
        assert_eq!(
            GuestFeatures::from_cmdline("rsl.features=gui,audio,webcam,gpu3d,docker"),
            GuestFeatures {
                gui: true,
                audio: true,
                webcam: true,
                gpu_3d: true,
                docker: true,
            }
        );
    }
}
