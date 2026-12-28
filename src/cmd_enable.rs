use crate::config::Config;
use crate::enforce;
use crate::logbook;
use crate::paths::Paths;
use crate::state::State;
use crate::ui::{self, UserError};
use anyhow::Result;

/// Enable or disable Gauntlet enforcement (outside a window ONLY — v1.1).
pub fn run_set_enabled(paths: &Paths, enable: bool) -> Result<()> {
    let verb = if enable { "enable" } else { "disable" };

    // Refuse cleanly during an active window (even when invoked without sudo).
    if let Some(state) = State::load(paths).ok().flatten() {
        if state.in_window {
            let until = match &state.next_transition_label {
                Some(t) => format!(" (until {t})"),
                None => String::new(),
            };
            return Err(UserError::new(
                format!("Cannot {verb} Gauntlet: a window is active{until}."),
                "Gauntlet cannot be enabled or disabled while a blocking window is active.",
                format!("Wait until the window ends, then run `sudo gauntlet {verb}`."),
            )
            .into());
        }
    }

    if !paths.can_write_privileged() {
        return Err(UserError::new(
            format!("Cannot {verb} Gauntlet without root privileges."),
            "Changing Gauntlet's enabled state modifies root-only configuration.",
            format!("Run `sudo gauntlet {verb}`."),
        )
        .into());
    }

    let Some(mut cfg) = Config::load(paths)? else {
        return Err(UserError::new(
            format!("Cannot {verb} Gauntlet: Gauntlet is not initialized."),
            format!(
                "Configuration file {} does not exist.",
                paths.config_file().display()
            ),
            "Run `sudo gauntlet init` first.",
        )
        .into());
    };

    if cfg.enabled == enable {
        println!(
            "Gauntlet is already {}.",
            if enable { "enabled" } else { "disabled" }
        );
        return Ok(());
    }

    cfg.enabled = enable;
    cfg.save(paths)?;
    let _ = logbook::append(
        paths,
        "config",
        if enable { "enabled" } else { "disabled" },
        if enable {
            "Gauntlet enforcement re-enabled"
        } else {
            "Gauntlet enforcement paused outside window"
        },
    );
    let state = enforce::run(paths)?;

    if enable {
        println!("{} Gauntlet enabled.", ui::green("OK"));
        println!(
            "Window: {}",
            if state.in_window {
                "inside window"
            } else {
                "outside window"
            }
        );
    } else {
        println!(
            "{} Gauntlet disabled. Scheduled windows are paused; rules and schedule are kept.",
            ui::yellow("PAUSED")
        );
        println!("Re-enable anytime with `sudo gauntlet enable`.");
    }

    Ok(())
}

/// Enable or disable optional root-account locking during windows (outside a window ONLY — v1.1).
pub fn run_set_root_lock(paths: &Paths, enable: bool) -> Result<()> {
    if let Some(state) = State::load(paths).ok().flatten() {
        if state.in_window {
            let until = match &state.next_transition_label {
                Some(t) => format!(" (until {t})"),
                None => String::new(),
            };
            return Err(UserError::new(
                format!("Cannot change root-account lock: a window is active{until}."),
                "Root-account lock settings cannot be changed during an active window.",
                "Wait until the window ends, then run `sudo gauntlet root-lock on|off`.",
            )
            .into());
        }
    }

    if !paths.can_write_privileged() {
        return Err(UserError::new(
            "Cannot change root-account lock without root privileges.",
            "This setting modifies root-only configuration.",
            "Run `sudo gauntlet root-lock on` or `sudo gauntlet root-lock off`.",
        )
        .into());
    }

    let Some(mut cfg) = Config::load(paths)? else {
        return Err(UserError::new(
            "Cannot change root-account lock: Gauntlet is not initialized.",
            format!(
                "Configuration file {} does not exist.",
                paths.config_file().display()
            ),
            "Run `sudo gauntlet init` first.",
        )
        .into());
    };

    cfg.lock_root_account = enable;
    cfg.save(paths)?;
    let _ = logbook::append(
        paths,
        "config",
        "root_lock_setting",
        if enable {
            "optional root-account lock during windows enabled"
        } else {
            "optional root-account lock during windows disabled"
        },
    );
    let _ = enforce::run(paths)?;

    if enable {
        println!(
            "{} Root-account lock during windows enabled (if root has a password set, it will be locked during windows and restored on exit/recover).",
            ui::green("OK")
        );
    } else {
        println!("{} Root-account lock during windows disabled.", ui::green("OK"));
    }

    Ok(())
}
