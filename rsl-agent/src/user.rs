// SPDX-License-Identifier: MIT
//! Linux guest non-root user provisioning and per-session credential resolution.
//!
//! Reads `rsl.user=<name>:<uid>:<gid>` from `/proc/cmdline` during PID 1 startup,
//! idempotently creates the matching Linux user/group/home/sudoers entry, and resolves
//! per-session credentials (including `RSL_RUN_USER=root` overrides from `rsl -u`).

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Internal environment variable used by `rsl -u <user>` to override the default guest user.
pub const RSL_RUN_USER_ENV: &str = "RSL_RUN_USER";

/// Parsed default non-root guest user identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestUser {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: String,
    pub supp_gids: Vec<u32>,
}

/// Validate a POSIX-safe lowercase Linux username (`[a-z_][a-z0-9_-]{0,31}`, never `"root"`).
#[must_use]
pub fn is_valid_guest_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || name == "root" {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Parse `rsl.user=<name>:<uid>:<gid>` from a Linux `/proc/cmdline` string.
#[must_use]
pub fn parse_cmdline_user(cmdline: &str) -> Option<GuestUser> {
    for tok in cmdline.split_whitespace() {
        let Some(val) = tok.strip_prefix("rsl.user=") else {
            continue;
        };
        let mut parts = val.split(':');
        let name = parts.next()?;
        let uid: u32 = parts.next()?.parse().ok()?;
        let gid: u32 = parts.next()?.parse().ok()?;
        if parts.next().is_some() || uid == 0 || gid == 0 || !is_valid_guest_username(name) {
            return None;
        }
        return Some(GuestUser {
            name: name.to_string(),
            uid,
            gid,
            home: PathBuf::from(format!("/home/{name}")),
            shell: "/bin/sh".to_string(),
            supp_gids: Vec::new(),
        });
    }
    None
}

/// Look up an existing user in `<root>/etc/passwd` by username.
pub fn lookup_passwd_user(root: &Path, username: &str) -> Option<GuestUser> {
    let content = fs::read_to_string(root.join("etc/passwd")).ok()?;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 7 && cols[0] == username {
            let uid: u32 = cols[2].parse().ok()?;
            let gid: u32 = cols[3].parse().ok()?;
            let home = PathBuf::from(cols[5]);
            let shell = cols[6].to_string();
            let supp_gids = lookup_supplementary_gids(root, username, gid);
            return Some(GuestUser {
                name: username.to_string(),
                uid,
                gid,
                home,
                shell,
                supp_gids,
            });
        }
    }
    None
}

fn lookup_supplementary_gids(root: &Path, username: &str, primary_gid: u32) -> Vec<u32> {
    let Ok(content) = fs::read_to_string(root.join("etc/group")) else {
        return vec![primary_gid];
    };
    let mut gids = vec![primary_gid];
    for line in content.lines() {
        let cols: Vec<&str> = line.trim().split(':').collect();
        if cols.len() >= 4
            && let Ok(gid) = cols[2].parse::<u32>()
            && cols[3].split(',').any(|m| m.trim() == username)
            && !gids.contains(&gid)
        {
            gids.push(gid);
        }
    }
    gids
}

fn chown_path(path: &Path, uid: u32, gid: u32) {
    if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            let _ = libc::chown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
        }
    }
}

fn append_line(path: &Path, line: &str) -> io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{line}")?;
    Ok(())
}

fn add_user_to_group_line(group_path: &Path, group_name: &str, username: &str) -> io::Result<()> {
    let Ok(content) = fs::read_to_string(group_path) else {
        return Ok(());
    };
    let mut changed = false;
    let mut out = String::with_capacity(content.len() + username.len() + 2);
    for line in content.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() == 4 && cols[0] == group_name {
            let members: Vec<&str> = cols[3]
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .collect();
            if !members.contains(&username) {
                let new_members = if members.is_empty() {
                    username.to_string()
                } else {
                    format!("{},{username}", cols[3])
                };
                out.push_str(&format!(
                    "{}:{}:{}:{new_members}\n",
                    cols[0], cols[1], cols[2]
                ));
                changed = true;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if changed {
        fs::write(group_path, out)?;
    }
    Ok(())
}

fn copy_skel_files(skel_dir: &Path, home_dir: &Path, uid: u32, gid: u32) {
    let Ok(entries) = fs::read_dir(skel_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let src = entry.path();
        let dst = home_dir.join(entry.file_name());
        if dst.exists() {
            continue;
        }
        if src.is_file() && fs::copy(&src, &dst).is_ok() {
            chown_path(&dst, uid, gid);
        }
    }
}

/// Idempotently ensure `spec` exists under `root` (pass `Path::new("/")` in production)
/// with `/etc/group`, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers.d/<name>`, home dir,
/// and `/run/user/<uid>`. Returns the resolved `GuestUser`.
pub fn ensure_user_in_root(root: &Path, spec: &GuestUser) -> io::Result<GuestUser> {
    if let Some(existing) = lookup_passwd_user(root, &spec.name) {
        let _ = fs::create_dir_all(
            root.join(existing.home.strip_prefix("/").unwrap_or(&existing.home)),
        );
        let home_full = root.join(existing.home.strip_prefix("/").unwrap_or(&existing.home));
        chown_path(&home_full, existing.uid, existing.gid);
        let run_dir = root.join(format!("run/user/{}", existing.uid));
        let _ = fs::create_dir_all(&run_dir);
        let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));
        chown_path(&run_dir, existing.uid, existing.gid);
        return Ok(existing);
    }

    let etc_dir = root.join("etc");
    fs::create_dir_all(&etc_dir)?;

    let shell = if root.join("bin/bash").exists() || root.join("usr/bin/bash").exists() {
        "/bin/bash".to_string()
    } else {
        "/bin/sh".to_string()
    };

    // 1. Ensure primary group in /etc/group + add to sudo/wheel if those groups exist.
    let group_path = etc_dir.join("group");
    let group_content = fs::read_to_string(&group_path).unwrap_or_default();
    let has_group_name = group_content
        .lines()
        .any(|l| l.split(':').next() == Some(spec.name.as_str()));
    let has_gid = group_content
        .lines()
        .any(|l| l.split(':').nth(2) == Some(&spec.gid.to_string()));
    if !has_group_name && !has_gid {
        append_line(&group_path, &format!("{}:x:{}:", spec.name, spec.gid))?;
    }
    let _ = add_user_to_group_line(&group_path, "sudo", &spec.name);
    let _ = add_user_to_group_line(&group_path, "wheel", &spec.name);
    let _ = add_user_to_group_line(&group_path, "docker", &spec.name);

    // 2. Ensure user in /etc/passwd (avoid UID collision if another account owns spec.uid).
    let passwd_path = etc_dir.join("passwd");
    let passwd_content = fs::read_to_string(&passwd_path).unwrap_or_default();
    let mut uid = spec.uid;
    while passwd_content
        .lines()
        .any(|l| l.split(':').nth(2) == Some(&uid.to_string()))
    {
        uid = uid.saturating_add(1);
    }
    append_line(
        &passwd_path,
        &format!(
            "{}:x:{}:{}:RSL User:{}:{}",
            spec.name,
            uid,
            spec.gid,
            spec.home.display(),
            shell
        ),
    )?;

    // 3. Add locked-password entry to /etc/shadow if it exists.
    let shadow_path = etc_dir.join("shadow");
    if shadow_path.is_file() {
        let shadow_content = fs::read_to_string(&shadow_path).unwrap_or_default();
        if !shadow_content
            .lines()
            .any(|l| l.split(':').next() == Some(spec.name.as_str()))
        {
            let _ = append_line(&shadow_path, &format!("{}:!:::::::", spec.name));
        }
    }

    // 4. Grant passwordless sudo via /etc/sudoers.d/<name>.
    let sudoers_dir = etc_dir.join("sudoers.d");
    if fs::create_dir_all(&sudoers_dir).is_ok() {
        let _ = fs::set_permissions(&sudoers_dir, fs::Permissions::from_mode(0o750));
        let sudoers_file = sudoers_dir.join(&spec.name);
        if fs::write(
            &sudoers_file,
            format!("{} ALL=(ALL) NOPASSWD: ALL\n", spec.name),
        )
        .is_ok()
        {
            let _ = fs::set_permissions(&sudoers_file, fs::Permissions::from_mode(0o440));
            chown_path(&sudoers_file, 0, 0);
        }
    }

    // 5. Create home directory + seed /etc/skel dotfiles + /run/user/<uid>.
    let home_rel = spec.home.strip_prefix("/").unwrap_or(&spec.home);
    let home_full = root.join(home_rel);
    let newly_created = !home_full.exists();
    fs::create_dir_all(&home_full)?;
    let _ = fs::set_permissions(&home_full, fs::Permissions::from_mode(0o755));
    chown_path(&home_full, uid, spec.gid);
    if newly_created {
        copy_skel_files(&etc_dir.join("skel"), &home_full, uid, spec.gid);
    }

    let run_dir = root.join(format!("run/user/{uid}"));
    fs::create_dir_all(&run_dir)?;
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));
    chown_path(&run_dir, uid, spec.gid);

    let supp_gids = lookup_supplementary_gids(root, &spec.name, spec.gid);
    Ok(GuestUser {
        name: spec.name.clone(),
        uid,
        gid: spec.gid,
        home: spec.home.clone(),
        shell,
        supp_gids,
    })
}

/// Resolve the effective user for an `OpenSession` request, honoring optional
/// `RSL_RUN_USER=<user>` in `env`. Returns `Ok(None)` when the session should run as root.
pub fn resolve_session_user(
    root: &Path,
    default_user: Option<&GuestUser>,
    env: &[(String, String)],
) -> io::Result<Option<GuestUser>> {
    let override_user = env
        .iter()
        .rev()
        .find(|(k, _)| k == RSL_RUN_USER_ENV)
        .map(|(_, v)| v.trim());

    match override_user {
        Some("") | None => Ok(default_user.map(|def| {
            let mut u = def.clone();
            u.supp_gids = lookup_supplementary_gids(root, &u.name, u.gid);
            u
        })),
        Some("root") | Some("0") => Ok(None),
        Some(name) => {
            if let Some(def) = default_user
                && def.name == name
            {
                let mut u = def.clone();
                u.supp_gids = lookup_supplementary_gids(root, &u.name, u.gid);
                return Ok(Some(u));
            }
            lookup_passwd_user(root, name).map(Some).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Linux user '{name}' not found in /etc/passwd"),
                )
            })
        }
    }
}

/// Core XDG user data folders always ensured in `/boot/home` and symlinked into Linux `$HOME`.
const ALWAYS_LINKED_HOST_DIRS: &[&str] = &["Desktop", "Documents", "Downloads", "Pictures"];

/// Additional host folders symlinked into Linux `$HOME` if they already exist in `/boot/home`.
const OPTIONAL_LINKED_HOST_DIRS: &[&str] = &["Music", "Videos", "Projects"];

fn lchown_path(path: &Path, uid: u32, gid: u32) {
    if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            let _ = libc::lchown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
        }
    }
}

/// Idempotently symlink standard user data folders (`Desktop`, `Documents`, `Downloads`,
/// `Pictures`, and existing `Music`/`Videos`/`Projects`) from Linux `home_dir` (ext4) to
/// `host_home_dir` (`/boot/home` on RenkuOS BFS).
///
/// Safety guarantees:
/// - Existing symlinks are left untouched.
/// - Empty directories in `home_dir` (e.g. default empty `~/Downloads`) are replaced with symlinks.
/// - Non-empty directories or regular files in `home_dir` are NEVER overwritten or removed.
pub fn ensure_host_home_symlinks(home_dir: &Path, host_home_dir: &Path, uid: u32, gid: u32) {
    let is_real_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if !is_real_dir(home_dir) || !is_real_dir(host_home_dir) {
        return;
    }
    for &name in ALWAYS_LINKED_HOST_DIRS {
        let target = host_home_dir.join(name);
        if fs::symlink_metadata(&target).is_err() {
            let _ = fs::create_dir_all(&target);
        }
        if is_real_dir(&target) {
            link_dir_if_safe(&home_dir.join(name), &target, uid, gid);
        }
    }
    for &name in OPTIONAL_LINKED_HOST_DIRS {
        let target = host_home_dir.join(name);
        if is_real_dir(&target) {
            link_dir_if_safe(&home_dir.join(name), &target, uid, gid);
        }
    }
}

fn link_dir_if_safe(link_path: &Path, target: &Path, uid: u32, gid: u32) {
    if let Ok(meta) = fs::symlink_metadata(link_path) {
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_dir() {
            let is_empty = fs::read_dir(link_path)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(false);
            if !is_empty || fs::remove_dir(link_path).is_err() {
                return;
            }
        } else {
            return;
        }
    }
    #[cfg(unix)]
    if std::os::unix::fs::symlink(target, link_path).is_ok() {
        lchown_path(link_path, uid, gid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cmdline_user_valid_and_invalid() {
        let u = parse_cmdline_user(
            "console=ttyS0 root=/dev/vda rw init=/sbin/rsl-agent rsl.user=user:1000:1000 panic=1",
        )
        .expect("valid rsl.user");
        assert_eq!(u.name, "user");
        assert_eq!(u.uid, 1000);
        assert_eq!(u.gid, 1000);
        assert_eq!(u.home, PathBuf::from("/home/user"));

        assert!(parse_cmdline_user("console=ttyS0 rsl.user=root:0:0").is_none());
        assert!(parse_cmdline_user("console=ttyS0 rsl.user=user:0:1000").is_none());
        assert!(parse_cmdline_user("console=ttyS0 rsl.user=../evil:1000:1000").is_none());
        assert!(parse_cmdline_user("console=ttyS0 rsl.user=BadUpper:1000:1000").is_none());
    }

    #[test]
    fn test_ensure_user_in_root_idempotent_and_sudo_and_override() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root_buf = std::env::temp_dir().join(format!(
            "rsl-agent-user-test-{}-{nanos}",
            std::process::id()
        ));
        let root = root_buf.as_path();
        fs::create_dir_all(root.join("etc/skel")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("bin/bash"), b"").unwrap();
        fs::write(root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
        fs::write(root.join("etc/group"), "root:x:0:\nsudo:x:27:\n").unwrap();
        fs::write(root.join("etc/shadow"), "root:*:19000:0:99999:7:::\n").unwrap();
        fs::write(root.join("etc/skel/.bashrc"), "PS1='\\u@\\h:\\w\\$ '\n").unwrap();

        let spec = GuestUser {
            name: "user".into(),
            uid: 1000,
            gid: 1000,
            home: PathBuf::from("/home/user"),
            shell: "/bin/sh".into(),
            supp_gids: vec![],
        };
        let created = ensure_user_in_root(root, &spec).unwrap();
        assert_eq!(created.uid, 1000);
        assert_eq!(created.gid, 1000);
        assert_eq!(created.shell, "/bin/bash");
        assert!(created.supp_gids.contains(&1000));
        assert!(created.supp_gids.contains(&27));
        assert!(root.join("home/user/.bashrc").is_file());
        assert!(root.join("run/user/1000").is_dir());
        assert_eq!(
            fs::read_to_string(root.join("etc/sudoers.d/user")).unwrap(),
            "user ALL=(ALL) NOPASSWD: ALL\n"
        );

        // Idempotent second call must not duplicate passwd/group lines.
        let again = ensure_user_in_root(root, &spec).unwrap();
        assert_eq!(again, created);
        assert_eq!(
            fs::read_to_string(root.join("etc/passwd"))
                .unwrap()
                .lines()
                .filter(|l| l.starts_with("user:"))
                .count(),
            1
        );

        // Session user resolution: default -> user, RSL_RUN_USER=root -> None, unknown -> Err.
        assert_eq!(
            resolve_session_user(root, Some(&created), &[]).unwrap(),
            Some(created.clone())
        );

        // Live /etc/group refresh: adding `user` to `docker` group after boot is picked up immediately.
        append_line(&root.join("etc/group"), "docker:x:999:user").unwrap();
        let refreshed = resolve_session_user(root, Some(&created), &[])
            .unwrap()
            .expect("resolved user");
        assert!(refreshed.supp_gids.contains(&999));

        assert_eq!(
            resolve_session_user(
                root,
                Some(&created),
                &[(RSL_RUN_USER_ENV.into(), "root".into())]
            )
            .unwrap(),
            None
        );
        assert!(
            resolve_session_user(
                root,
                Some(&created),
                &[(RSL_RUN_USER_ENV.into(), "ghost".into())]
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&root_buf);
    }

    #[test]
    fn test_ensure_host_home_symlinks_creates_and_preserves_nonempty() {
        let base = std::env::temp_dir().join(format!("rsl-home-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let linux_home = base.join("linux_home");
        let host_home = base.join("boot_home");
        fs::create_dir_all(&linux_home).unwrap();
        fs::create_dir_all(&host_home).unwrap();
        fs::create_dir_all(host_home.join("Projects")).unwrap();

        // Empty ~/Downloads should be replaced with a symlink; non-empty ~/Pictures must be kept.
        fs::create_dir_all(linux_home.join("Downloads")).unwrap();
        fs::create_dir_all(linux_home.join("Pictures")).unwrap();
        fs::write(linux_home.join("Pictures/local.png"), b"keep").unwrap();

        ensure_host_home_symlinks(&linux_home, &host_home, 1000, 1000);

        for name in ["Desktop", "Documents", "Downloads", "Projects"] {
            let p = linux_home.join(name);
            assert!(
                fs::symlink_metadata(&p).unwrap().file_type().is_symlink(),
                "{name} should be symlinked"
            );
            assert_eq!(fs::read_link(&p).unwrap(), host_home.join(name));
        }
        // Non-empty ~/Pictures must not be clobbered.
        assert!(
            !fs::symlink_metadata(linux_home.join("Pictures"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read(linux_home.join("Pictures/local.png")).unwrap(),
            b"keep"
        );
        // Optional dir that does not exist on host should not be created.
        assert!(!linux_home.join("Music").exists());
        assert!(!host_home.join("Music").exists());

        // Idempotent second call succeeds cleanly.
        ensure_host_home_symlinks(&linux_home, &host_home, 1000, 1000);
        let _ = fs::remove_dir_all(&base);
    }
}
