use crate::paths::Paths;
use crate::sudo_window;
use crate::ui::UserError;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

const PROTECTED_PROCESSES: &[&str] = &[
    "systemd",
    "init",
    "sshd",
    "sudo",
    "sudo-rs",
    "su",
    "pkexec",
    "polkitd",
    "gauntlet",
    "dnsmasq",
    "dbus-daemon",
    "dbus-broker",
    "login",
    "agetty",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "tmux",
    "screen",
    "cron",
    "atd",
    "udevd",
    "systemd-udevd",
    "systemd-journald",
    "systemd-resolved",
    "systemd-logind",
    "networkmanager",
    "gdm",
    "gdm3",
    "sddm",
    "lightdm",
    "xorg",
    "gnome-shell",
    "plasmashell",
];

/// Validate a program name for `gauntlet block-app` / `unblock-app`.
/// Accepts plain ASCII executable names (`[a-z0-9._-]`, 1–64 chars), normalized
/// to lowercase, and rejects flags, paths, whitespace, and critical system daemons.
pub fn validate_app_name(raw: &str) -> Result<String, UserError> {
    if raw.is_empty() {
        return Err(UserError::new(
            "Invalid program name: input is empty.",
            "A process/executable name such as `firefox` or `steam` is required.",
            "Pass a plain program name like `sudo gauntlet block-app firefox`.",
        ));
    }
    if raw.starts_with('-') {
        return Err(UserError::new(
            format!("Invalid program name `{raw}`: leading hyphens/flags are not allowed."),
            "Program names must be plain executable names, not flags.",
            "Pass a plain program name such as `firefox` or `discord`.",
        ));
    }
    if raw.len() > 64 {
        return Err(UserError::new(
            format!("Invalid program name `{raw}`: exceeds 64 characters."),
            "Process names cannot exceed 64 ASCII characters.",
            "Pass only the executable basename, e.g. `firefox`.",
        ));
    }
    if !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains("..")
    {
        return Err(UserError::new(
            format!("Invalid program name `{raw}`."),
            "Program names must be single ASCII basenames without paths, spaces, or control characters.",
            "Pass the executable name only, e.g. `sudo gauntlet block-app firefox`.",
        ));
    }

    let lowered = raw.to_ascii_lowercase();
    if !lowered
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(UserError::new(
            format!("Invalid program name `{raw}`: contains disallowed characters."),
            "Program names may contain only ASCII letters, digits, hyphens, underscores, and dots.",
            "Pass a plain executable name such as `firefox` or `steam`.",
        ));
    }

    if PROTECTED_PROCESSES.contains(&lowered.as_str()) {
        return Err(UserError::new(
            format!("Cannot block `{lowered}`: it is a protected system process."),
            "Blocking essential system or shell processes can lock you out of your session.",
            "Choose an application name such as `firefox`, `discord`, or `steam`.",
        ));
    }

    Ok(lowered)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KilledProcess {
    pub pid: i32,
    pub comm: String,
    pub matched_rule: String,
}

/// Kill any running user processes belonging to `target_user` that match
/// `blocked_apps`. Sends `SIGTERM`, waits 250ms, then `SIGKILL` to survivors.
/// Never touches root daemons, PID 1, or `gauntlet` itself.
pub fn enforce_blocked_apps(
    paths: &Paths,
    target_user: &str,
    blocked_apps: &[String],
) -> Vec<KilledProcess> {
    if blocked_apps.is_empty() || paths.skip_sudo_cmds {
        return Vec::new();
    }

    let Some(target_uid) = sudo_window::lookup_uid(&paths.passwd_file, target_user) else {
        return Vec::new();
    };

    let rules: Vec<String> = blocked_apps
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let ppid_map = read_ppid_map();
    let self_pid = std::process::id() as i32;
    let self_ancestors = collect_ancestors(&ppid_map, self_pid);

    let mut matched: Vec<KilledProcess> = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };

    for entry in entries.filter_map(|e| e.ok()) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if pid <= 1 || self_ancestors.contains(&pid) {
            continue;
        }
        let proc_dir = entry.path();
        if read_ruid(&proc_dir) != Some(target_uid) {
            continue;
        }
        let comm = fs::read_to_string(proc_dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if comm.is_empty() || comm == "gauntlet" {
            continue;
        }
        let exe_base = fs::read_link(proc_dir.join("exe"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        let cmdline_base = read_cmdline_basename(&proc_dir);

        if let Some(rule) = match_app_rule(&rules, &comm, exe_base.as_deref(), cmdline_base.as_deref()) {
            matched.push(KilledProcess {
                pid,
                comm,
                matched_rule: rule.to_string(),
            });
        }
    }

    if matched.is_empty() {
        return matched;
    }

    for proc in &matched {
        unsafe {
            libc::kill(proc.pid, libc::SIGTERM);
        }
    }
    thread::sleep(Duration::from_millis(250));
    for proc in &matched {
        if Path::new(&format!("/proc/{}", proc.pid)).exists() {
            unsafe {
                libc::kill(proc.pid, libc::SIGKILL);
            }
        }
    }

    matched
}

pub fn match_app_rule<'a>(
    rules: &'a [String],
    comm: &str,
    exe_base: Option<&str>,
    cmdline_base: Option<&str>,
) -> Option<&'a str> {
    let comm_l = comm.to_ascii_lowercase();
    let exe_l = exe_base.map(|s| s.to_ascii_lowercase());
    let cmd_l = cmdline_base.map(|s| s.to_ascii_lowercase());

    for rule in rules {
        let bin_variant = format!("{rule}-bin");
        if comm_l == *rule
            || comm_l == bin_variant
            || exe_l.as_deref() == Some(rule.as_str())
            || exe_l.as_deref() == Some(bin_variant.as_str())
            || cmd_l.as_deref() == Some(rule.as_str())
            || cmd_l.as_deref() == Some(bin_variant.as_str())
        {
            return Some(rule.as_str());
        }
    }
    None
}

fn read_ruid(proc_dir: &Path) -> Option<u32> {
    let status = fs::read_to_string(proc_dir.join("status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

fn read_cmdline_basename(proc_dir: &Path) -> Option<String> {
    let bytes = fs::read(proc_dir.join("cmdline")).ok()?;
    let first = bytes.split(|&b| b == 0).next()?;
    if first.is_empty() {
        return None;
    }
    let arg0 = String::from_utf8_lossy(first);
    Path::new(arg0.as_ref())
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
}

fn read_ppid_map() -> HashMap<i32, i32> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if let Ok(stat) = fs::read_to_string(entry.path().join("stat")) {
            if let Some(close) = stat.rfind(')') {
                if let Some(rest) = stat.get(close + 2..) {
                    if let Some(ppid) = rest
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse::<i32>().ok())
                    {
                        map.insert(pid, ppid);
                    }
                }
            }
        }
    }
    map
}

fn collect_ancestors(ppid_map: &HashMap<i32, i32>, start_pid: i32) -> HashSet<i32> {
    let mut set = HashSet::new();
    let mut cur = start_pid;
    for _ in 0..64 {
        if cur <= 1 || !set.insert(cur) {
            break;
        }
        match ppid_map.get(&cur) {
            Some(&ppid) => cur = ppid,
            None => break,
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_app_names_and_protects_critical_processes() {
        assert_eq!(validate_app_name("Firefox").unwrap(), "firefox");
        assert_eq!(validate_app_name("steam_client").unwrap(), "steam_client");
        assert!(validate_app_name("").is_err());
        assert!(validate_app_name("--help").is_err());
        assert!(validate_app_name("/usr/bin/firefox").is_err());
        assert!(validate_app_name("fire fox").is_err());
        assert!(validate_app_name("systemd").is_err());
        assert!(validate_app_name("bash").is_err());
        assert!(validate_app_name("gauntlet").is_err());
        assert!(validate_app_name("sudo").is_err());
    }

    #[test]
    fn matches_comm_exe_cmdline_and_bin_suffix() {
        let rules = vec!["firefox".to_string(), "discord".to_string()];
        assert_eq!(
            match_app_rule(&rules, "firefox-bin", Some("firefox-bin"), None),
            Some("firefox")
        );
        assert_eq!(
            match_app_rule(&rules, "MainThread", Some("Discord"), None),
            Some("discord")
        );
        assert_eq!(
            match_app_rule(&rules, "python3", Some("python3"), Some("firefox")),
            Some("firefox")
        );
        assert_eq!(
            match_app_rule(&rules, "code", Some("code"), Some("code")),
            None
        );
    }
}
