use crate::config::Config;
use crate::dns;
use crate::domain;
use crate::logbook;
use crate::paths::Paths;
use crate::state::State;
use crate::ui::{self, UserError};
use anyhow::Result;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Default filename created by `gauntlet export` when no path is provided.
pub const DEFAULT_EXPORT_FILENAME: &str = "gauntlet-blocklist.txt";

/// Maximum file size accepted by `gauntlet import` (10 MiB).
const MAX_IMPORT_BYTES: u64 = 10 * 1024 * 1024;

/// Standard loopback / broadcast hostnames found in third-party hosts files
/// that should never be imported as blocked domains.
const HOSTS_IGNORED: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBlocklist {
    pub domains: Vec<String>,
    pub skipped_invalid: usize,
}

/// Parse a blocklist string into validated, deduplicated, sorted domains.
///
/// Accepts plain domain lists, `#` comments (full-line or inline), and standard
/// hosts-file entries (`0.0.0.0`, `127.0.0.1`, `::1`, `::`). Invalid tokens are
/// safely skipped and counted so users can import third-party lists with zero flags.
pub fn parse_blocklist(input: &str) -> ParsedBlocklist {
    let mut domains = BTreeSet::new();
    let mut skipped_invalid = 0usize;

    for raw_line in input.lines() {
        let without_comment = match raw_line.split_once('#') {
            Some((before, _)) => before,
            None => raw_line,
        };
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let candidates: &[&str] = match tokens.as_slice() {
            [first, rest @ ..] if is_hosts_sink_ip(first) => rest,
            _ => &tokens,
        };

        for candidate in candidates {
            let lower = candidate.to_ascii_lowercase();
            if HOSTS_IGNORED.contains(&lower.as_str()) {
                continue;
            }
            match domain::validate_domain(candidate) {
                Ok(valid) => {
                    domains.insert(valid);
                }
                Err(_) => {
                    skipped_invalid += 1;
                }
            }
        }
    }

    ParsedBlocklist {
        domains: domains.into_iter().collect(),
        skipped_invalid,
    }
}

fn is_hosts_sink_ip(token: &str) -> bool {
    matches!(token, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
}

fn read_source_file(source: &str) -> Result<String> {
    let path = Path::new(source);
    let meta = fs::metadata(path).map_err(|e| {
        UserError::new(
            format!("Cannot read `{source}`: {e}."),
            "The blocklist file must exist and be readable.",
            "Check the path and run `sudo gauntlet import blocklist.txt`.",
        )
    })?;

    if !meta.is_file() {
        return Err(UserError::new(
            format!("Cannot import `{source}`: not a regular file."),
            "`gauntlet import` reads plain text blocklist files.",
            "Pass a text file path, e.g. `sudo gauntlet import blocklist.txt`.",
        )
        .into());
    }

    if meta.len() > MAX_IMPORT_BYTES {
        return Err(UserError::new(
            format!("Cannot import `{source}`: file exceeds the 10 MiB limit."),
            "Blocklist files are capped at 10 MiB.",
            "Trim the file or split it into smaller lists.",
        )
        .into());
    }

    fs::read_to_string(path).map_err(|e| {
        UserError::new(
            format!("Cannot read `{source}`: {e}."),
            "The file must be valid UTF-8 plain text.",
            "Save the file as plain UTF-8 text and try again.",
        )
        .into()
    })
}

/// Import domains from a text or hosts-format file into the blocklist.
/// Additive only: never removes existing blocked domains.
pub fn run_import(paths: &Paths, source: &str) -> Result<()> {
    if !paths.can_write_privileged() {
        return Err(UserError::new(
            "Cannot import domains without root privileges.",
            "The blocklist configuration is root-only so rules cannot be bypassed.",
            format!("Run `sudo gauntlet import {source}`."),
        )
        .into());
    }

    let Some(mut cfg) = Config::load(paths)? else {
        return Err(UserError::new(
            "Cannot import domains: Gauntlet is not initialized.",
            format!(
                "Configuration file {} does not exist.",
                paths.config_file().display()
            ),
            "Run `sudo gauntlet init` first.",
        )
        .into());
    };

    let raw = read_source_file(source)?;
    let parsed = parse_blocklist(&raw);

    if parsed.domains.is_empty() {
        if parsed.skipped_invalid > 0 {
            println!(
                "No valid domains found in `{source}` ({} invalid skipped).",
                parsed.skipped_invalid
            );
        } else {
            println!("No domains found in `{source}`.");
        }
        return Ok(());
    }

    let existing: BTreeSet<String> = cfg.domains.iter().cloned().collect();
    let mut added_count = 0usize;
    let mut already_count = 0usize;

    for dom in parsed.domains {
        if existing.contains(&dom) {
            already_count += 1;
        } else {
            cfg.domains.push(dom);
            added_count += 1;
        }
    }

    if added_count > 0 {
        cfg.domains.sort();
        cfg.domains.dedup();
        cfg.save(paths)?;
        if let Some(mut state) = State::load(paths).ok().flatten() {
            state.domains = cfg.domains.clone();
            state.rules_count = cfg.domains.len();
            if state.in_window {
                let _ = dns::reload_if_active(paths, &cfg.domains);
            }
            let _ = state.save(paths);
        }
        let _ = logbook::append(
            paths,
            "config",
            "domain_imported",
            &format!("imported {added_count} domain(s) from {source}"),
        );
    }

    let mut details = Vec::new();
    if already_count > 0 {
        details.push(format!("{already_count} already blocked"));
    }
    if parsed.skipped_invalid > 0 {
        details.push(format!("{} invalid skipped", parsed.skipped_invalid));
    }

    let suffix = if details.is_empty() {
        String::new()
    } else {
        format!(" ({})", details.join(", "))
    };

    println!(
        "{} Imported {added_count} domain(s) from `{source}`{suffix}. Total blocked: {}.",
        ui::green("OK"),
        cfg.domains.len()
    );

    Ok(())
}

/// Export the current domain blocklist (one sorted domain per line) to a file.
/// Defaults to `gauntlet-blocklist.txt` in the current directory. No root required (SEC-8).
pub fn run_export(paths: &Paths, dest: Option<&str>) -> Result<()> {
    let Some(state) = State::load(paths)? else {
        return Err(UserError::new(
            "Cannot export blocklist: Gauntlet is not initialized.",
            "No state file was found yet.",
            "Run `sudo gauntlet init` first.",
        )
        .into());
    };

    let mut domains = state.domains;
    domains.sort();
    domains.dedup();

    let mut out = String::new();
    for dom in &domains {
        out.push_str(dom);
        out.push('\n');
    }

    let target = dest.unwrap_or(DEFAULT_EXPORT_FILENAME);
    fs::write(target, out.as_bytes()).map_err(|e| {
        UserError::new(
            format!("Cannot write `{target}`: {e}."),
            "Check that the directory exists and is writable.",
            "Run `gauntlet export` or pass a writable path like `gauntlet export ~/blocklist.txt`.",
        )
    })?;

    println!(
        "{} Exported {} domain(s) to `{target}`.",
        ui::green("OK"),
        domains.len()
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_plain_comments_hosts_and_skips_invalid() {
        let raw = r#"
# Social media
reddit.com
  X.COM  # inline comment

0.0.0.0 youtube.com
127.0.0.1 www.tiktok.com instagram.com
::1 localhost
::1 localhost.localdomain
:: news.ycombinator.com
https://bad.example/path
-flag
reddit.com
"#;
        let parsed = parse_blocklist(raw);
        assert_eq!(parsed.skipped_invalid, 2);
        assert_eq!(
            parsed.domains,
            vec![
                "instagram.com",
                "news.ycombinator.com",
                "reddit.com",
                "www.tiktok.com",
                "x.com",
                "youtube.com",
            ]
        );
    }

    #[test]
    fn import_and_export_roundtrip() {
        let dir = tempdir().unwrap();
        let paths = Paths::for_test(dir.path());

        let mut cfg = Config::new("alice".into());
        cfg.domains = vec!["reddit.com".into()];
        cfg.save(&paths).unwrap();

        let state = State {
            schema_version: 1,
            initialized: true,
            enabled: true,
            target_user: "alice".into(),
            in_window: false,
            active_windows: vec![],
            schedule: vec![],
            next_transition_unix: None,
            next_transition_label: None,
            next_transition_into_window: None,
            rules_count: 1,
            domains: vec!["reddit.com".into()],
            blocked_apps: vec![],
            dns_active: false,
            dns_status: "inactive".into(),
            dns_down_since_unix: None,
            dns_fail_open: false,
            firewall_active: false,
            firewall_status: "inactive".into(),
            sudo_window_enabled: false,
            sudo_window_active: false,
            sudo_window_status: "inactive".into(),
            root_lock_enabled: false,
            root_lock_active: false,
            root_equiv_groups: vec![],
            ended_root_shells: 0,
            covered_browsers: vec![],
            uncovered_browsers: vec![],
            browser_restart_warnings: vec![],
            last_tick_unix: 0,
            last_transition_unix: None,
            last_transition_kind: None,
            tick_count: 0,
            reconciled_gap_seconds: None,
        };
        state.save(&paths).unwrap();

        let import_path = dir.path().join("sites.txt");
        fs::write(&import_path, "# list\nreddit.com\n0.0.0.0 x.com\nyoutube.com\n").unwrap();

        run_import(&paths, import_path.to_str().unwrap()).unwrap();

        let updated_cfg = Config::load(&paths).unwrap().unwrap();
        assert_eq!(updated_cfg.domains, vec!["reddit.com", "x.com", "youtube.com"]);

        let updated_state = State::load(&paths).unwrap().unwrap();
        assert_eq!(
            updated_state.domains,
            vec!["reddit.com", "x.com", "youtube.com"]
        );
        assert_eq!(updated_state.rules_count, 3);

        let export_path = dir.path().join("exported.txt");
        run_export(&paths, Some(export_path.to_str().unwrap())).unwrap();
        let exported = fs::read_to_string(&export_path).unwrap();
        assert_eq!(exported, "reddit.com\nx.com\nyoutube.com\n");
    }

    #[test]
    fn export_fails_cleanly_when_uninitialized() {
        let dir = tempdir().unwrap();
        let paths = Paths::for_test(dir.path());
        let err = run_export(&paths, None).unwrap_err();
        let user_err = err.downcast_ref::<UserError>().unwrap();
        assert!(user_err.what.contains("not initialized"));
    }
}
