// SPDX-License-Identifier: MIT
//! RenkuOS Deskbar shortcut manager for Linux applications launched via `rsl`.
//!
//! Creates, lists, removes, and syncs executable Deskbar menu entries under
//! `/boot/home/config/settings/deskbar/menu/Applications/<submenu>/<name>` so Linux
//! GUI (and optional `--terminal` TUI/CLI) apps launch directly from the Deskbar.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_SYNCED_SHORTCUTS: usize = 256;
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default RenkuOS user Deskbar Applications menu directory.
pub const DEFAULT_DESKBAR_APPS_DIR: &str = "/boot/home/config/settings/deskbar/menu/Applications";
/// Default submenu under Deskbar -> Applications.
pub const DEFAULT_SHORTCUT_SUBMENU: &str = "Linux";
/// Saved `rsld` launch script used by Deskbar shortcuts to auto-start `rsld` on demand.
pub const DEFAULT_DAEMON_AUTOSTART_SCRIPT: &str = "/boot/home/config/settings/rsl/start-rsld.sh";

const SHORTCUT_MARKER: &str = "# RSL-DESKBAR-SHORTCUT-V1";
const LEGACY_SHORTCUT_MARKER: &str = "# HSL-DESKBAR-SHORTCUT-V1";

/// Specification for creating a Deskbar shortcut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutSpec {
    pub name: String,
    pub submenu: String,
    pub rsl_bin: PathBuf,
    pub socket_path: PathBuf,
    pub daemon_script: PathBuf,
    pub command: Vec<String>,
    pub terminal: bool,
    pub source_desktop: Option<String>,
}

/// Metadata parsed back from an existing RSL-managed Deskbar shortcut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutInfo {
    pub name: String,
    pub submenu: String,
    pub path: PathBuf,
    pub command_display: String,
    pub terminal: bool,
    pub source_desktop: Option<String>,
}

/// Parsed Freedesktop `.desktop` application entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopEntry {
    pub name: String,
    pub exec: Vec<String>,
    pub terminal: bool,
    pub icon: Option<String>,
    pub comment: Option<String>,
}

/// Strict POSIX single-quote escaping safe for arbitrary filenames and arguments.
#[must_use]
pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Validate a Deskbar menu item or submenu name against path traversal and control bytes.
pub fn validate_menu_segment(name: &str, allow_empty: bool) -> io::Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        if allow_empty {
            return Ok(String::new());
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shortcut name must not be empty",
        ));
    }
    if trimmed.starts_with('.') || trimmed.starts_with('-') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shortcut name must not start with '.' or '-'",
        ));
    }
    if trimmed
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shortcut name contains invalid path or control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Split a Freedesktop `Exec=` line respecting quotes/escapes and stripping `%f`/`%u`/etc. field codes.
#[must_use]
pub fn parse_desktop_exec(exec: &str) -> Vec<String> {
    let mut raw_tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = exec.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            c if c.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    raw_tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        raw_tokens.push(cur);
    }

    let mut cleaned = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        // Drop standalone Freedesktop field codes like %u, %U, %f, %F, %i, %c, %k.
        if tok.len() == 2 && tok.starts_with('%') && tok != "%%" {
            continue;
        }
        // Strip inline field codes while converting %% -> %.
        let mut out = String::with_capacity(tok.len());
        let mut it = tok.chars().peekable();
        while let Some(ch) = it.next() {
            if ch == '%'
                && let Some(&next) = it.peek()
            {
                it.next();
                if next == '%' {
                    out.push('%');
                }
                continue;
            }
            out.push(ch);
        }
        if !out.is_empty() {
            cleaned.push(out);
        }
    }
    cleaned
}

/// Parse a Freedesktop `.desktop` file's `[Desktop Entry]` section.
/// Returns `None` for non-Application, `NoDisplay=true`, or `Hidden=true` entries.
#[must_use]
pub fn parse_desktop_entry(content: &str) -> Option<DesktopEntry> {
    let mut in_entry = false;
    let mut entry_type = None;
    let mut name = None;
    let mut exec = None;
    let mut terminal = false;
    let mut no_display = false;
    let mut hidden = false;
    let mut icon = None;
    let mut comment = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "Type" => entry_type = Some(val.to_owned()),
            "Name" => name = Some(val.to_owned()),
            "Exec" => exec = Some(val.to_owned()),
            "Terminal" => terminal = val.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            "Icon" if !val.is_empty() => icon = Some(val.to_owned()),
            "Comment" if !val.is_empty() => comment = Some(val.to_owned()),
            _ => {}
        }
    }

    if entry_type.as_deref() != Some("Application") || no_display || hidden {
        return None;
    }
    let name = name.filter(|n| !n.is_empty())?;
    let exec_argv = parse_desktop_exec(&exec?);
    if exec_argv.is_empty() {
        return None;
    }
    Some(DesktopEntry {
        name,
        exec: exec_argv,
        terminal,
        icon,
        comment,
    })
}

/// Render the executable Deskbar shortcut script for `spec`.
pub fn render_shortcut_script(spec: &ShortcutSpec) -> io::Result<String> {
    let clean_name = validate_menu_segment(&spec.name, false)?;
    if spec.command.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shortcut command must not be empty",
        ));
    }

    let rsl_q = shell_quote(&spec.rsl_bin.to_string_lossy());
    let sock_q = shell_quote(&spec.socket_path.to_string_lossy());
    let autostart_q = shell_quote(&spec.daemon_script.to_string_lossy());
    let app_name_q = shell_quote(&clean_name);
    let prog_q = shell_quote(&spec.command[0]);
    let msg_id_raw: String = clean_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let msg_id_q = shell_quote(&format!("rsl-launch-{msg_id_raw}"));
    let quoted_cmd: Vec<String> = spec.command.iter().map(|a| shell_quote(a)).collect();
    let cmd_joined = quoted_cmd.join(" ");
    let cmd_display = spec.command.join(" ").replace(['\r', '\n'], " ");

    let mut script = String::new();
    script.push_str("#!/bin/sh\n");
    script.push_str(SHORTCUT_MARKER);
    script.push('\n');
    script.push_str(&format!("# RSL-CMD: {cmd_display}\n"));
    script.push_str(&format!("# RSL-TERMINAL: {}\n", spec.terminal));
    if let Some(src) = spec.source_desktop.as_deref() {
        let safe_src = src.replace(['\r', '\n'], "");
        script.push_str(&format!("# RSL-SOURCE: {safe_src}\n"));
    }
    script.push_str(&format!("APP_NAME={app_name_q}\n"));
    script.push_str(&format!("APP_PROG={prog_q}\n"));
    script.push_str(&format!("NOTIFY_ID={msg_id_q}\n"));
    script.push_str(&format!("RSL_BIN={rsl_q}\n"));
    script.push_str(&format!("RSL_SOCK={sock_q}\n"));
    script.push_str(&format!("RSLD_AUTOSTART={autostart_q}\n"));
    script.push_str(
        "NOTIFY_BIN=\"${RSL_NOTIFY_BIN:-/boot/system/bin/notify}\"\n\
         ALERT_BIN=\"${RSL_ALERT_BIN:-/boot/system/bin/alert}\"\n\
         rsl_notify() {\n\
         \tif [ -x \"$NOTIFY_BIN\" ]; then\n\
         \t\t\"$NOTIFY_BIN\" --group 'RSL' --type \"$1\" --title \"$2\" --messageID \"$NOTIFY_ID\" --timeout 5 \"$3\" >/dev/null 2>&1 || true\n\
         \tfi\n\
         }\n\
         rsl_alert() {\n\
         \tif [ -x \"$ALERT_BIN\" ]; then\n\
         \t\t\"$ALERT_BIN\" --stop \"$1\" 'OK' >/dev/null 2>&1 || true\n\
         \telse\n\
         \t\trsl_notify error \"Failed to launch $APP_NAME\" \"$1\"\n\
         \tfi\n\
         }\n\
         if [ ! -x \"$RSL_BIN\" ]; then\n\
         \trsl_alert \"Cannot launch $APP_NAME: rsl client not found at $RSL_BIN.\"\n\
         \texit 1\n\
         fi\n\
         STATUS_OUT=$(\"$RSL_BIN\" --socket \"$RSL_SOCK\" --status 2>&1)\n\
         STATUS_RC=$?\n\
         if [ \"$STATUS_RC\" -ne 0 ]; then\n\
         \trsl_notify information \"Starting $APP_NAME\" 'Starting RSL daemon and booting Linux VM...'\n\
         \tif [ -x \"$RSLD_AUTOSTART\" ]; then\n\
         \t\t\"$RSLD_AUTOSTART\" >/dev/null 2>&1 &\n\
         \telse\n\
         \t\tRSLD_FALLBACK=\"$(dirname \"$RSL_BIN\")/rsld\"\n\
         \t\tif [ -x \"$RSLD_FALLBACK\" ]; then\n\
         \t\t\t\"$RSLD_FALLBACK\" --socket \"$RSL_SOCK\" >/dev/null 2>&1 &\n\
         \t\telif [ -x /boot/system/bin/rsld ]; then\n\
         \t\t\t/boot/system/bin/rsld --socket \"$RSL_SOCK\" >/dev/null 2>&1 &\n\
         \t\tfi\n\
         \tfi\n\
         \ti=0\n\
         \twhile [ $i -lt 50 ]; do\n\
         \t\t\"$RSL_BIN\" --socket \"$RSL_SOCK\" --status >/dev/null 2>&1 && break\n\
         \t\tsleep 0.1\n\
         \t\ti=$((i + 1))\n\
         \tdone\n\
         \tif ! \"$RSL_BIN\" --socket \"$RSL_SOCK\" --status >/dev/null 2>&1; then\n\
         \t\trsl_alert \"Could not start RSL daemon (rsld) to launch $APP_NAME.\n\nCheck /tmp/rsld.log or start RSL from the Deskbar tray.\"\n\
         \t\texit 1\n\
         \tfi\n\
         else\n\
         \tcase \"$STATUS_OUT\" in\n\
         \t\t*'VM: Stopped'*|*'VM: Paused'*)\n\
         \t\t\trsl_notify information \"Starting $APP_NAME\" 'Booting Linux VM — window will appear shortly...'\n\
         \t\t\t;;\n\
         \tesac\n\
         fi\n",
    );

    if spec.terminal {
        let title_q = shell_quote(&clean_name);
        script.push_str(&format!(
            "exec /boot/system/apps/Terminal -t {title_q} \"$RSL_BIN\" --socket \"$RSL_SOCK\" --pty -- {cmd_joined}\n"
        ));
    } else {
        script.push_str(&format!(
            "ERR_LOG=$(mktemp /tmp/rsl-launch.XXXXXX 2>/dev/null || true)\n\
             [ -n \"$ERR_LOG\" ] && trap 'rm -f \"$ERR_LOG\"' EXIT\n\
             START_TS=$(date +%s 2>/dev/null || echo 0)\n\
             if [ -n \"$ERR_LOG\" ]; then\n\
             \t\"$RSL_BIN\" --socket \"$RSL_SOCK\" -- {cmd_joined} 2>\"$ERR_LOG\"\n\
             else\n\
             \t\"$RSL_BIN\" --socket \"$RSL_SOCK\" -- {cmd_joined}\n\
             fi\n\
             RC=$?\n\
             if [ \"$RC\" -ne 0 ]; then\n\
             \tEND_TS=$(date +%s 2>/dev/null || echo 0)\n\
             \tELAPSED=$((END_TS - START_TS))\n\
             \tERR_SNIP=\"\"\n\
             \t[ -n \"$ERR_LOG\" ] && ERR_SNIP=$(tail -n 12 \"$ERR_LOG\" 2>/dev/null)\n\
             \tcase \"$ERR_SNIP\" in\n\
             \t\t*'rsl error:'*'No such file or directory'*|*'rsl error:'*'not found'*|*'rsl error:'*'cannot find'*)\n\
             \t\t\trsl_alert \"Failed to launch $APP_NAME.\n\n'$APP_PROG' does not appear to be installed in the active Linux distribution.\n\nDetails:\n$ERR_SNIP\"\n\
             \t\t\t;;\n\
             \t\t*'rsl error:'*)\n\
             \t\t\trsl_alert \"Failed to launch $APP_NAME.\n\n$ERR_SNIP\"\n\
             \t\t\t;;\n\
             \t\t*)\n\
             \t\t\tif [ \"$RC\" -eq 127 ]; then\n\
             \t\t\t\trsl_alert \"Failed to launch $APP_NAME.\n\n'$APP_PROG' does not appear to be installed in the active Linux distribution.\"\n\
             \t\t\telif [ \"$RC\" -ne 130 ] && [ \"$RC\" -ne 137 ] && [ \"$RC\" -ne 143 ] && [ \"$ELAPSED\" -lt 10 ]; then\n\
             \t\t\t\tif [ -n \"$ERR_SNIP\" ]; then\n\
             \t\t\t\t\trsl_alert \"$APP_NAME failed to launch (exit code $RC).\n\n$ERR_SNIP\"\n\
             \t\t\t\telse\n\
             \t\t\t\t\trsl_alert \"$APP_NAME exited unexpectedly (exit code $RC).\"\n\
             \t\t\t\tfi\n\
             \t\t\tfi\n\
             \t\t\t;;\n\
             \tesac\n\
             fi\n\
             exit \"$RC\"\n"
        ));
    }
    Ok(script)
}

/// Write an executable Deskbar shortcut under `menu_root[/submenu]/<name>`.
pub fn create_shortcut(menu_root: &Path, spec: &ShortcutSpec) -> io::Result<PathBuf> {
    let clean_name = validate_menu_segment(&spec.name, false)?;
    let clean_submenu = validate_menu_segment(&spec.submenu, true)?;
    let script = render_shortcut_script(spec)?;

    let target_dir = if clean_submenu.is_empty() {
        menu_root.to_path_buf()
    } else {
        menu_root.join(&clean_submenu)
    };
    fs::create_dir_all(&target_dir)?;

    let target_path = target_dir.join(&clean_name);
    if let Ok(meta) = fs::symlink_metadata(&target_path)
        && (!meta.file_type().is_file()
            || parse_shortcut_file(&target_path, &clean_submenu).is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to overwrite non-RSL file '{}'",
                target_path.display()
            ),
        ));
    }
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = target_dir.join(format!(".{clean_name}.rsl.tmp.{}-{seq}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)?;
    if let Err(e) = f.write_all(script.as_bytes()).and_then(|()| f.flush()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(target_os = "haiku")]
    apply_renku_shortcut_attrs(&target_path, spec);

    Ok(target_path)
}

#[cfg(target_os = "haiku")]
fn apply_renku_shortcut_attrs(path: &Path, spec: &ShortcutSpec) {
    use std::process::Command;
    let _ = Command::new("/boot/system/bin/mimeset")
        .args(["-f", "--"])
        .arg(path)
        .status();
    let cmd_str = spec.command.join(" ");
    let _ = Command::new("/boot/system/bin/addattr")
        .args(["-t", "string", "--", "RSL:CMD", &cmd_str])
        .arg(path)
        .status();
    // Copy a native RenkuOS vector icon onto the shortcut so Deskbar shows a crisp icon.
    let icon_src = if spec.terminal {
        "/boot/system/apps/Terminal"
    } else {
        "/boot/system/apps/WebPositive"
    };
    let _ = Command::new("/boot/system/bin/copyattr")
        .args(["-n", "BEOS:ICON", "--", icon_src])
        .arg(path)
        .status();
}

fn parse_shortcut_file(path: &Path, submenu: &str) -> Option<ShortcutInfo> {
    let content = fs::read_to_string(path).ok()?;
    let mut lines = content.lines();
    if lines.next()? != "#!/bin/sh" {
        return None;
    }
    let marker = lines.next()?;
    if marker != SHORTCUT_MARKER && marker != LEGACY_SHORTCUT_MARKER {
        return None;
    }
    let mut command_display = String::new();
    let mut terminal = false;
    let mut source_desktop = None;
    for line in lines.take(8) {
        if let Some(rest) = line
            .strip_prefix("# RSL-CMD: ")
            .or_else(|| line.strip_prefix("# HSL-CMD: "))
        {
            command_display = rest.to_owned();
        } else if let Some(rest) = line
            .strip_prefix("# RSL-TERMINAL: ")
            .or_else(|| line.strip_prefix("# HSL-TERMINAL: "))
        {
            terminal = rest.trim() == "true";
        } else if let Some(rest) = line
            .strip_prefix("# RSL-SOURCE: ")
            .or_else(|| line.strip_prefix("# HSL-SOURCE: "))
        {
            source_desktop = Some(rest.to_owned());
        }
    }
    let name = path.file_name()?.to_string_lossy().into_owned();
    Some(ShortcutInfo {
        name,
        submenu: submenu.to_owned(),
        path: path.to_path_buf(),
        command_display,
        terminal,
        source_desktop,
    })
}

/// List all RSL-managed Deskbar shortcuts under `menu_root` (top-level and one submenu deep).
pub fn list_shortcuts(menu_root: &Path) -> io::Result<Vec<ShortcutInfo>> {
    let mut out = Vec::new();
    if !menu_root.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(menu_root)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            if let Some(info) = parse_shortcut_file(&path, "") {
                out.push(info);
            }
        } else if path.is_dir() {
            let sub = entry.file_name().to_string_lossy().into_owned();
            for sub_entry in fs::read_dir(&path)? {
                let sub_entry = sub_entry?;
                let sub_path = sub_entry.path();
                if sub_path.is_file()
                    && let Some(info) = parse_shortcut_file(&sub_path, &sub)
                {
                    out.push(info);
                }
            }
        }
    }
    out.sort_by(|a, b| a.submenu.cmp(&b.submenu).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

/// Remove an RSL-managed Deskbar shortcut by name & submenu. Refuses to delete non-RSL files.
pub fn remove_shortcut(menu_root: &Path, name: &str, submenu: &str) -> io::Result<bool> {
    let clean_name = validate_menu_segment(name, false)?;
    let clean_submenu = validate_menu_segment(submenu, true)?;
    let dir = if clean_submenu.is_empty() {
        menu_root.to_path_buf()
    } else {
        menu_root.join(&clean_submenu)
    };
    let path = dir.join(&clean_name);
    if !path.exists() {
        return Ok(false);
    }
    if parse_shortcut_file(&path, &clean_submenu).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "'{}' is not an RSL-managed Deskbar shortcut",
                path.display()
            ),
        ));
    }
    fs::remove_file(&path)?;
    if !clean_submenu.is_empty()
        && fs::read_dir(&dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(false)
    {
        let _ = fs::remove_dir(&dir);
    }
    Ok(true)
}

/// Synchronize a batch of `(source_path, desktop_file_contents)` pairs into Deskbar shortcuts.
/// When `prune` is true, previously synced shortcuts whose `source_desktop` is no longer present
/// in `submenu` are removed cleanly (manual shortcuts without `source_desktop` are untouched).
pub fn sync_desktop_entries(
    menu_root: &Path,
    submenu: &str,
    rsl_bin: &Path,
    socket_path: &Path,
    daemon_script: &Path,
    desktop_files: &[(String, String)],
    prune: bool,
) -> io::Result<(usize, usize)> {
    let clean_submenu = validate_menu_segment(submenu, true)?;
    let mut active_names = HashSet::new();
    let mut created = 0usize;

    for (src_path, body) in desktop_files.iter().take(MAX_SYNCED_SHORTCUTS) {
        let Some(entry) = parse_desktop_entry(body) else {
            continue;
        };
        let safe_name: String = entry
            .name
            .chars()
            .map(|c| {
                if c == '/' || c == '\\' || c.is_control() {
                    '-'
                } else {
                    c
                }
            })
            .collect();
        let Ok(clean_name) = validate_menu_segment(&safe_name, false) else {
            continue;
        };
        let spec = ShortcutSpec {
            name: clean_name.clone(),
            submenu: clean_submenu.clone(),
            rsl_bin: rsl_bin.to_path_buf(),
            socket_path: socket_path.to_path_buf(),
            daemon_script: daemon_script.to_path_buf(),
            command: entry.exec,
            terminal: entry.terminal,
            source_desktop: Some(src_path.clone()),
        };
        match create_shortcut(menu_root, &spec) {
            Ok(_) => {
                active_names.insert(clean_name);
                created += 1;
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("rsl-shortcuts: skipping '{clean_name}': {e}");
            }
            Err(e) => return Err(e),
        }
    }

    let mut pruned = 0usize;
    if prune {
        for existing in list_shortcuts(menu_root)? {
            if existing.submenu == clean_submenu
                && existing.source_desktop.is_some()
                && !active_names.contains(&existing.name)
                && remove_shortcut(menu_root, &existing.name, &clean_submenu)?
            {
                pruned += 1;
            }
        }
    }
    Ok((created, pruned))
}

/// Persist the current `rsld` invocation into an executable `start-rsld.sh` script (`0700`)
/// so Deskbar shortcuts can automatically wake `rsld` (with `--gui`) on demand.
pub fn write_daemon_autostart_script(
    script_path: &Path,
    rsld_bin: &Path,
    raw_args: &[String],
) -> io::Result<()> {
    if let Some(parent) = script_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut cmd = shell_quote(&rsld_bin.to_string_lossy());
    for arg in raw_args {
        cmd.push(' ');
        cmd.push_str(&shell_quote(arg));
    }
    let content = format!(
        "#!/bin/sh\n# Auto-generated by rsld for RenkuOS Deskbar shortcuts\nexec {cmd}\n"
    );
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = script_path.with_extension(format!("tmp.{}-{seq}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.flush()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, script_path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::SystemTime;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("rsl-sc-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_shell_quote_and_name_validation_prevent_injection_and_traversal() {
        assert_eq!(shell_quote("simple"), "'simple'");
        assert_eq!(shell_quote("it's $(rm -rf /)"), "'it'\\''s $(rm -rf /)'");

        assert!(validate_menu_segment("", false).is_err());
        assert_eq!(validate_menu_segment("", true).unwrap(), "");
        assert!(validate_menu_segment("..", false).is_err());
        assert!(validate_menu_segment("../evil", false).is_err());
        assert!(validate_menu_segment("a/b", false).is_err());
        assert!(validate_menu_segment("bad\nname", false).is_err());
        assert!(validate_menu_segment("-flag", false).is_err());
        assert!(validate_menu_segment(".hidden", false).is_err());
        assert_eq!(
            validate_menu_segment("  Wayland Demo ", false).unwrap(),
            "Wayland Demo"
        );
    }

    #[test]
    fn test_parse_desktop_entry_and_field_code_stripping() {
        let desktop = r#"
[Desktop Entry]
Type=Application
Name=Foot Terminal
Comment=Fast Wayland terminal
Exec=/usr/bin/foot --title="My Shell" %U --arg=%%literal
Terminal=false
Icon=foot

[Desktop Action new-window]
Name=New Window
Exec=/usr/bin/foot --new
"#;
        let parsed = parse_desktop_entry(desktop).expect("valid desktop entry");
        assert_eq!(parsed.name, "Foot Terminal");
        assert_eq!(
            parsed.exec,
            vec!["/usr/bin/foot", "--title=My Shell", "--arg=%literal"]
        );
        assert!(!parsed.terminal);
        assert_eq!(parsed.icon.as_deref(), Some("foot"));

        let hidden =
            "[Desktop Entry]\nType=Application\nName=Hidden\nExec=/bin/true\nNoDisplay=true\n";
        assert!(parse_desktop_entry(hidden).is_none());
    }

    #[test]
    fn test_create_list_remove_and_protect_non_rsl_files() {
        let root = temp_dir("crud");
        let spec = ShortcutSpec {
            name: "Wayland Demo".into(),
            submenu: "Linux".into(),
            rsl_bin: PathBuf::from("/boot/home/vmm-cli/rsl"),
            socket_path: PathBuf::from("/tmp/rsld.sock"),
            daemon_script: PathBuf::from("/boot/home/config/settings/rsl/start-rsld.sh"),
            command: vec![
                "/usr/local/bin/wl_demo".into(),
                "--title".into(),
                "Hello World".into(),
            ],
            terminal: false,
            source_desktop: None,
        };
        let path = create_shortcut(&root, &spec).expect("create shortcut");
        assert!(path.exists());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("'/usr/local/bin/wl_demo' '--title' 'Hello World'"));
        assert!(!body.contains("/boot/system/apps/Terminal"));

        // Non-RSL file in same folder must not appear in list or be removable.
        let foreign = root.join("Linux/NativeApp");
        fs::write(&foreign, "#!/bin/sh\necho native\n").unwrap();

        let listed = list_shortcuts(&root).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Wayland Demo");
        assert_eq!(listed[0].submenu, "Linux");
        assert!(!listed[0].terminal);

        assert!(remove_shortcut(&root, "NativeApp", "Linux").is_err());
        assert!(foreign.exists());
        // Overwriting a non-RSL file via create_shortcut must also be refused.
        let overwrite_spec = ShortcutSpec {
            name: "NativeApp".into(),
            ..spec.clone()
        };
        assert_eq!(
            create_shortcut(&root, &overwrite_spec).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read_to_string(&foreign).unwrap(), "#!/bin/sh\necho native\n");
        assert!(remove_shortcut(&root, "Wayland Demo", "Linux").unwrap());
        assert!(!path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_terminal_shortcut_and_sync_prune_preserves_manual() {
        let root = temp_dir("sync");
        let manual = ShortcutSpec {
            name: "Custom Tool".into(),
            submenu: "Linux".into(),
            rsl_bin: PathBuf::from("/boot/home/vmm-cli/rsl"),
            socket_path: PathBuf::from("/tmp/rsld.sock"),
            daemon_script: PathBuf::from("/tmp/start-rsld.sh"),
            command: vec!["htop".into()],
            terminal: true,
            source_desktop: None,
        };
        let p = create_shortcut(&root, &manual).unwrap();
        let body = fs::read_to_string(&p).unwrap();
        assert!(body.contains("/boot/system/apps/Terminal -t 'Custom Tool'"));
        assert!(body.contains("--pty -- 'htop'"));

        let d1 = (
            "/usr/share/applications/app1.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName=App One\nExec=/usr/bin/app1 %u\n".to_string(),
        );
        let d2 = (
            "/usr/share/applications/app2.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName=App Two\nExec=/usr/bin/app2\nTerminal=true\n"
                .to_string(),
        );
        let (created, pruned) = sync_desktop_entries(
            &root,
            "Linux",
            Path::new("/boot/home/vmm-cli/rsl"),
            Path::new("/tmp/rsld.sock"),
            Path::new("/tmp/start-rsld.sh"),
            &[d1.clone(), d2],
            true,
        )
        .unwrap();
        assert_eq!((created, pruned), (2, 0));
        assert_eq!(list_shortcuts(&root).unwrap().len(), 3);

        // Second sync without app2 should prune app2 while keeping app1 and manual Custom Tool.
        let (created2, pruned2) = sync_desktop_entries(
            &root,
            "Linux",
            Path::new("/boot/home/vmm-cli/rsl"),
            Path::new("/tmp/rsld.sock"),
            Path::new("/tmp/start-rsld.sh"),
            &[d1],
            true,
        )
        .unwrap();
        assert_eq!((created2, pruned2), (1, 1));
        let names: Vec<String> = list_shortcuts(&root)
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, vec!["App One", "Custom Tool"]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_write_daemon_autostart_script_quotes_args_and_sets_0700() {
        let root = temp_dir("autostart");
        let sp = root.join("rsl/start-rsld.sh");
        write_daemon_autostart_script(
            &sp,
            Path::new("/boot/home/vmm-cli/rsld"),
            &["--cpus".into(), "4".into(), "--gui".into()],
        )
        .unwrap();
        assert_eq!(
            fs::metadata(&sp).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let body = fs::read_to_string(&sp).unwrap();
        assert!(body.contains("exec '/boot/home/vmm-cli/rsld' '--cpus' '4' '--gui'"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_shortcut_script_notifies_on_stopped_vm_and_alerts_on_missing_app() {
        use std::process::Command;

        let root = temp_dir("feedback");
        let notify_log = root.join("notify.log");
        let alert_log = root.join("alert.log");

        let mock_notify = root.join("mock-notify.sh");
        fs::write(
            &mock_notify,
            format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n", notify_log.display()),
        )
        .unwrap();
        fs::set_permissions(&mock_notify, fs::Permissions::from_mode(0o755)).unwrap();

        let mock_alert = root.join("mock-alert.sh");
        fs::write(
            &mock_alert,
            format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n", alert_log.display()),
        )
        .unwrap();
        fs::set_permissions(&mock_alert, fs::Permissions::from_mode(0o755)).unwrap();

        // Mock rsl reporting VM: Stopped on --status and "No such file or directory" on exec.
        let mock_rsl = root.join("mock-rsl.sh");
        fs::write(
            &mock_rsl,
            "#!/bin/sh\n\
             for a in \"$@\"; do\n\
               if [ \"$a\" = '--status' ]; then\n\
                 echo 'rsld is running (/tmp/rsld.sock) — VM: Stopped | distro=ubuntu'\n\
                 exit 0\n\
               fi\n\
             done\n\
             echo 'rsl error: Failed to start Linux session: No such file or directory (os error 2)' >&2\n\
             exit 1\n",
        )
        .unwrap();
        fs::set_permissions(&mock_rsl, fs::Permissions::from_mode(0o755)).unwrap();

        let spec = ShortcutSpec {
            name: "Google Chrome".into(),
            submenu: "Linux".into(),
            rsl_bin: mock_rsl,
            socket_path: PathBuf::from("/tmp/rsld.sock"),
            daemon_script: root.join("nonexistent-start.sh"),
            command: vec!["/usr/bin/google-chrome-stable".into()],
            terminal: false,
            source_desktop: Some("/usr/share/applications/google-chrome.desktop".into()),
        };
        let sc = create_shortcut(&root, &spec).unwrap();

        // Syntax check with /bin/sh -n first.
        assert!(Command::new("/bin/sh").arg("-n").arg(&sc).status().unwrap().success());

        let status = Command::new(&sc)
            .env("RSL_NOTIFY_BIN", &mock_notify)
            .env("RSL_ALERT_BIN", &mock_alert)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(1));

        let nlog = fs::read_to_string(&notify_log).unwrap();
        assert!(nlog.contains("Starting Google Chrome"), "notify log: {nlog}");
        assert!(nlog.contains("Booting Linux VM"), "notify log: {nlog}");

        let alog = fs::read_to_string(&alert_log).unwrap();
        assert!(
            alog.contains("does not appear to be installed"),
            "alert log: {alog}"
        );
        assert!(
            alog.contains("/usr/bin/google-chrome-stable"),
            "alert log: {alog}"
        );

        // Legacy HSL-managed shortcut must also be recognized so sync/remove can upgrade it.
        let legacy = root.join("Linux/LegacyApp");
        fs::write(
            &legacy,
            "#!/bin/sh\n# HSL-DESKBAR-SHORTCUT-V1\n# HSL-CMD: foo\n# HSL-TERMINAL: false\n# HSL-SOURCE: /usr/share/applications/foo.desktop\n",
        )
        .unwrap();
        let listed = list_shortcuts(&root).unwrap();
        assert!(listed.iter().any(|s| s.name == "LegacyApp" && s.source_desktop.is_some()));

        let _ = fs::remove_dir_all(&root);
    }
}
