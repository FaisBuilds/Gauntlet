use crate::logbook;
use crate::paths::Paths;
use crate::ui::UserError;
use anyhow::Result;

/// Print recent timestamped Gauntlet events from root-only `/var/log/gauntlet.log`.
/// Never invokes a pager or shell (SEC-4).
pub fn run_log(paths: &Paths, lines: usize) -> Result<()> {
    if !paths.can_write_privileged() {
        return Err(UserError::new(
            "Cannot read Gauntlet log without root privileges.",
            format!(
                "The log file {} is root-only (mode 0600) to protect privacy.",
                paths.log_file.display()
            ),
            "Run `sudo gauntlet log` outside an active window.",
        )
        .into());
    }

    let capped = lines.clamp(1, logbook::MAX_LOG_LINES);
    let entries = logbook::read_tail(paths, capped)?;
    if entries.is_empty() {
        println!("No log entries yet.");
        return Ok(());
    }

    for line in entries {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 4 {
            println!("{}  [{}]  {}: {}", parts[0], parts[1], parts[2], parts[3]);
        } else {
            println!("{line}");
        }
    }

    Ok(())
}
