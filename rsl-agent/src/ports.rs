// SPDX-License-Identifier: MIT
//! Linux `/proc/net/tcp` and `/proc/net/tcp6` listening-port scanner & diff tracker.

use std::collections::BTreeSet;

/// Check whether a hex IP address from `/proc/net/tcp` (8 hex chars, host-endian u32 on LE x86_64)
/// or `/proc/net/tcp6` (32 hex chars) represents a loopback-only address (`127.0.0.0/8` or `::1`).
fn is_loopback_hex_addr(hex_addr: &str) -> bool {
    match hex_addr.len() {
        8 => {
            // On little-endian x86_64, `127.x.y.z` is printed as `ZZYYXX7F` (lowest byte is 0x7F).
            u32::from_str_radix(hex_addr, 16)
                .map(|raw| (raw & 0xFF) == 127)
                .unwrap_or(true)
        }
        32 => {
            // `::1` in Linux /proc/net/tcp6 on LE x86_64 is `00000000000000000000000001000000`
            // (or IPv4-mapped `::ffff:127.x.y.z` -> `0000000000000000FFFF0000ZZYYXX7F`).
            if hex_addr.eq_ignore_ascii_case("00000000000000000000000001000000") {
                return true;
            }
            if hex_addr[..24].eq_ignore_ascii_case("0000000000000000FFFF0000") {
                return is_loopback_hex_addr(&hex_addr[24..]);
            }
            false
        }
        _ => true,
    }
}

/// Parse Linux `/proc/net/tcp` or `/proc/net/tcp6` contents and return listening TCP ports
/// bound on wildcard (`0.0.0.0`, `::`) or non-loopback guest addresses, excluding port `0`
/// and `exclude_port` (the internal `rsl-agent` port).
#[must_use]
pub fn parse_proc_net_tcp(contents: &str, exclude_port: u16) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for line in contents.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _sl = fields.next();
        let Some(local_addr) = fields.next() else {
            continue;
        };
        let _rem_addr = fields.next();
        let Some(state) = fields.next() else {
            continue;
        };
        // State 0A = TCP_LISTEN
        if !state.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((addr_hex, port_hex)) = local_addr.split_once(':') else {
            continue;
        };
        if is_loopback_hex_addr(addr_hex) {
            continue;
        }
        if let Ok(port) = u16::from_str_radix(port_hex, 16)
            && port != 0
            && port != exclude_port
        {
            ports.insert(port);
        }
    }
    ports
}

/// Scan `/proc/net/tcp` and `/proc/net/tcp6` on Linux for forwardable listening ports.
#[must_use]
pub fn scan_system_listening_ports(exclude_port: u16) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            ports.extend(parse_proc_net_tcp(&text, exclude_port));
        }
    }
    ports
}

/// Parse Linux `/proc/net/tcp` or `/proc/net/tcp6` and return ALL listening TCP ports
/// (including `127.0.0.1` and `::1`), excluding port `0` and any port in `exclude_ports`.
/// Used for dedicated `*.rsl.local` routes (VM and Docker containers).
#[must_use]
pub fn parse_proc_net_tcp_all(contents: &str, exclude_ports: &[u16]) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for line in contents.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _sl = fields.next();
        let Some(local_addr) = fields.next() else {
            continue;
        };
        let _rem_addr = fields.next();
        let Some(state) = fields.next() else {
            continue;
        };
        if !state.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((addr_hex, port_hex)) = local_addr.split_once(':') else {
            continue;
        };
        // Skip systemd-resolved local stub (127.0.0.53:53 -> hex 3500007F:0035).
        if addr_hex.eq_ignore_ascii_case("3500007F") && port_hex.eq_ignore_ascii_case("0035") {
            continue;
        }
        if let Ok(port) = u16::from_str_radix(port_hex, 16)
            && port != 0
            && !exclude_ports.contains(&port)
        {
            ports.insert(port);
        }
    }
    ports
}

/// Scan `/proc/net/tcp{,6}` for all VM-level listening TCP ports (including `< 1024`).
#[must_use]
pub fn scan_vm_route_ports(exclude_ports: &[u16]) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            ports.extend(parse_proc_net_tcp_all(&text, exclude_ports));
        }
    }
    ports
}

/// Scan `/proc/<pid>/net/tcp{,6}` for all listening TCP ports inside a container's netns.
#[must_use]
pub fn scan_pid_listening_ports(pid: u32, exclude_ports: &[u16]) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    if pid == 0 {
        return ports;
    }
    for sub in ["tcp", "tcp6"] {
        let path = format!("/proc/{pid}/net/{sub}");
        if let Ok(text) = std::fs::read_to_string(&path) {
            ports.extend(parse_proc_net_tcp_all(&text, exclude_ports));
        }
    }
    ports
}

/// Tracks active listening ports across polls and computes `(added, removed)` diffs.
#[derive(Default)]
pub struct PortWatcher {
    active: BTreeSet<u16>,
}

impl PortWatcher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn diff(&mut self, current: BTreeSet<u16>) -> Option<(Vec<u16>, Vec<u16>)> {
        let added: Vec<u16> = current.difference(&self.active).copied().collect();
        let removed: Vec<u16> = self.active.difference(&current).copied().collect();
        if added.is_empty() && removed.is_empty() {
            return None;
        }
        self.active = current;
        Some((added, removed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_net_tcp_v4_and_v6_filters_states_and_loopback() {
        let sample_v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:22B8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001
   1: 00000000:4E1F 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002
   2: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003
   3: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004
   4: 0F02000A:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1005
   5: 00000000:0BB8 0202000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 1006
";
        let ports = parse_proc_net_tcp(sample_v4, 19_999);
        assert_eq!(ports, BTreeSet::from([8080, 8888]));

        let sample_v6 = "\
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000001000000:1388 00000000000000000000000000000000:0000 0A
   2: 0000000000000000FFFF00000100007F:1770 00000000000000000000000000000000:0000 0A
";
        let ports_v6 = parse_proc_net_tcp(sample_v6, 19_999);
        assert_eq!(ports_v6, BTreeSet::from([3000]));
    }

    #[test]
    fn test_port_watcher_diff_tracks_added_and_removed() {
        let mut w = PortWatcher::new();
        assert_eq!(w.diff(BTreeSet::new()), None);
        assert_eq!(
            w.diff(BTreeSet::from([3000, 8080])),
            Some((vec![3000, 8080], vec![]))
        );
        assert_eq!(w.diff(BTreeSet::from([3000, 8080])), None);
        assert_eq!(
            w.diff(BTreeSet::from([8080, 9000])),
            Some((vec![9000], vec![3000]))
        );
        assert_eq!(w.diff(BTreeSet::new()), Some((vec![], vec![8080, 9000])));
    }
}
