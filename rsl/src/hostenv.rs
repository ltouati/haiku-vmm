// SPDX-License-Identifier: MIT
//! Host process environment fix-ups for `rsld` and `rsl`.
//!
//! `rsld` is normally started by a RenkuOS user `launch_daemon` job. Such a job gets a bare
//! environment (`HOME`, `PWD`, `SAFEMODE`) with no `PATH`, while `rsld` runs host tools by
//! name: `curl` to download a rootfs, `openssl` for the local CA, and whatever `renku-run`
//! asks for. Without a search path every one of those fails to start.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The command search path RenkuOS gives an interactive session whose home is `home`
/// (what `/boot/system/boot/SetupEnvironment` exports), without the leading `.`: a daemon
/// should not resolve commands relative to its working directory.
#[must_use]
pub fn default_search_path(home: &Path) -> OsString {
    const HOME_DIRS: [&str; 3] = ["config/non-packaged/bin", "config/bin", "config/apps"];
    const SYSTEM_DIRS: [&str; 4] = [
        "/boot/system/non-packaged/bin",
        "/bin",
        "/boot/system/apps",
        "/boot/system/preferences",
    ];
    let mut path = OsString::new();
    for dir in HOME_DIRS {
        path.push(home.join(dir));
        path.push(":");
    }
    path.push(SYSTEM_DIRS.join(":"));
    path
}

/// The value `PATH` has to be set to, or `None` when `current` can be used as it is.
#[must_use]
pub fn missing_search_path(current: Option<&OsStr>, home: &Path) -> Option<OsString> {
    match current {
        Some(path) if !path.is_empty() => None,
        _ => Some(default_search_path(home)),
    }
}

/// Give this process, and every tool it starts, a command search path if it has none.
///
/// Call this first thing in `main`, before any thread exists: changing the environment
/// of a multi-threaded process is not safe.
pub fn ensure_search_path() {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| OsString::from("/boot/home"));
    if let Some(path) = missing_search_path(std::env::var_os("PATH").as_deref(), Path::new(&home)) {
        // SAFETY: called at the start of `main`, while the process is single-threaded.
        unsafe { std::env::set_var("PATH", path) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_missing_search_path_only_fills_in_an_absent_or_empty_path() {
        let home = Path::new("/boot/home");
        let expected = OsString::from(
            "/boot/home/config/non-packaged/bin:/boot/home/config/bin:/boot/home/config/apps:\
             /boot/system/non-packaged/bin:/bin:/boot/system/apps:/boot/system/preferences",
        );
        assert_eq!(default_search_path(home), expected);

        // A launch_daemon job has no PATH at all.
        assert_eq!(missing_search_path(None, home), Some(expected.clone()));
        assert_eq!(
            missing_search_path(Some(OsStr::new("")), home),
            Some(expected)
        );
        // Whatever the user's shell set is left alone.
        assert_eq!(
            missing_search_path(Some(OsStr::new("/custom/bin")), home),
            None
        );

        // The home directory is honoured, and "." is never searched.
        let other = default_search_path(Path::new("/boot/home2"));
        let other = other.to_string_lossy();
        assert!(other.starts_with("/boot/home2/config/non-packaged/bin:"));
        assert!(!other.split(':').any(|dir| dir == "." || dir.is_empty()));
    }
}
