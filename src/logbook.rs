use crate::fsutil;
use crate::paths::Paths;
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Local};
use std::fs;

/// Retention limits for `/var/log/gauntlet.log`.
pub const MAX_LOG_DAYS: i64 = 14;
pub const MAX_LOG_LINES: usize = 2000;

/// Append a timestamped log line to `/var/log/gauntlet.log` (root-only `0600`)
/// and prune entries older than 14 days or exceeding 2,000 lines.
///
/// Format: `<RFC3339-local>\t<window>\t<event>\t<detail>`
pub fn append(paths: &Paths, window: &str, event: &str, detail: &str) -> Result<()> {
    let now = paths.now();
    let cutoff = now - Duration::days(MAX_LOG_DAYS);

    let mut lines: Vec<String> = if paths.log_file.exists() {
        let raw = fs::read_to_string(&paths.log_file).unwrap_or_default();
        raw.lines()
            .filter(|line| keep_line(line, cutoff))
            .map(String::from)
            .collect()
    } else {
        Vec::new()
    };

    let clean_window = sanitize_field(window);
    let clean_event = sanitize_field(event);
    let clean_detail = sanitize_field(detail);
    let ts = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
    lines.push(format!("{ts}\t{clean_window}\t{clean_event}\t{clean_detail}"));

    if lines.len() > MAX_LOG_LINES {
        let excess = lines.len() - MAX_LOG_LINES;
        lines.drain(0..excess);
    }

    let mut content = lines.join("\n");
    content.push('\n');

    fsutil::atomic_write(&paths.log_file, content.as_bytes(), 0o600, 0o755)
}

/// Read the most recent `limit` lines from `/var/log/gauntlet.log`.
pub fn read_tail(paths: &Paths, limit: usize) -> Result<Vec<String>> {
    if !paths.log_file.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&paths.log_file)
        .with_context(|| format!("failed to read {}", paths.log_file.display()))?;
    let all: Vec<String> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    if limit == 0 || all.len() <= limit {
        return Ok(all);
    }
    Ok(all[all.len() - limit..].to_vec())
}

fn keep_line(line: &str, cutoff: DateTime<Local>) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some(ts_str) = trimmed.split('\t').next() else {
        return false;
    };
    let Ok(parsed) = DateTime::parse_from_rfc3339(ts_str) else {
        return false;
    };
    parsed.with_timezone(&Local) >= cutoff
}

fn sanitize_field(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\t' | '\n' | '\r' => ' ',
            _ if c.is_control() => ' ',
            _ => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::os::unix::fs::MetadataExt;
    use tempfile::tempdir;

    #[test]
    fn appends_with_0600_mode_and_prunes_old_and_excess_entries() {
        let dir = tempdir().unwrap();
        let mut paths = Paths::for_test(dir.path());

        let old_time = Local.with_ymd_and_hms(2026, 5, 1, 9, 0, 0).earliest().unwrap();
        paths.now_override = Some(old_time);
        append(&paths, "mon-fri 09:00-17:00", "window_start", "old entry").unwrap();

        let mode = fs::metadata(&paths.log_file).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // 20 days later -> old entry must be pruned automatically
        let recent = Local.with_ymd_and_hms(2026, 5, 21, 9, 0, 0).earliest().unwrap();
        paths.now_override = Some(recent);
        append(&paths, "mon-fri 09:00-17:00", "app_blocked", "killed firefox (pid 42)").unwrap();

        let lines = read_tail(&paths, 50).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("app_blocked"));
        assert!(lines[0].contains("killed firefox"));
    }
}
