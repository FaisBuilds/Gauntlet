use crate::apps;
use crate::config::Config;
use crate::logbook;
use crate::paths::Paths;
use crate::state::State;
use crate::ui::{self, UserError};
use anyhow::Result;

/// Add one or more program names to kill during active windows (`gauntlet block-app <name>...`).
pub fn run_block_app(paths: &Paths, names: &[String]) -> Result<()> {
    if names.is_empty() {
        return Err(UserError::new(
            "Cannot block program: no program name was provided.",
            "`gauntlet block-app` requires one or more executable names.",
            "Run `sudo gauntlet block-app firefox`.",
        )
        .into());
    }

    let mut validated = Vec::with_capacity(names.len());
    for raw in names {
        validated.push(apps::validate_app_name(raw)?);
    }

    if !paths.can_write_privileged() {
        return Err(UserError::new(
            "Cannot block programs without root privileges.",
            "Program blocking rules are stored in root-only configuration.",
            "Run `sudo gauntlet block-app <name>`.",
        )
        .into());
    }

    let Some(mut cfg) = Config::load(paths)? else {
        return Err(UserError::new(
            "Cannot block programs: Gauntlet is not initialized.",
            format!(
                "Configuration file {} does not exist.",
                paths.config_file().display()
            ),
            "Run `sudo gauntlet init` first.",
        )
        .into());
    };

    let mut added = Vec::new();
    let mut already = Vec::new();
    for app in validated {
        if cfg.blocked_apps.contains(&app) {
            already.push(app);
        } else {
            cfg.blocked_apps.push(app.clone());
            added.push(app);
        }
    }

    if !added.is_empty() {
        cfg.blocked_apps.sort();
        cfg.save(paths)?;

        if let Some(mut state) = State::load(paths).ok().flatten() {
            state.blocked_apps = cfg.blocked_apps.clone();
            if state.in_window {
                let killed = apps::enforce_blocked_apps(paths, &cfg.target_user, &added);
                let window_label = if state.active_windows.is_empty() {
                    "active-window".to_string()
                } else {
                    state.active_windows.join(", ")
                };
                for k in &killed {
                    let _ = logbook::append(
                        paths,
                        &window_label,
                        "app_blocked",
                        &format!("killed {} (pid {}, rule {})", k.comm, k.pid, k.matched_rule),
                    );
                }
            }
            let _ = state.save(paths);
        }

        let _ = logbook::append(
            paths,
            "config",
            "block_app_added",
            &format!("added blocked app(s): {}", added.join(", ")),
        );
    }

    for app in &added {
        println!(
            "{} Added blocked program `{app}` (terminated during active windows).",
            ui::green("OK")
        );
    }
    for app in &already {
        println!("Already blocked: `{app}`.");
    }

    Ok(())
}

/// Remove one or more blocked program names (outside a window ONLY).
pub fn run_unblock_app(paths: &Paths, names: &[String]) -> Result<()> {
    if names.is_empty() {
        return Err(UserError::new(
            "Cannot unblock program: no program name was provided.",
            "`gauntlet unblock-app` requires one or more executable names.",
            "Run `sudo gauntlet unblock-app firefox` outside an active window.",
        )
        .into());
    }

    if let Some(state) = State::load(paths).ok().flatten() {
        if state.in_window {
            let label = names.join(", ");
            let until = match &state.next_transition_label {
                Some(t) => format!(" (until {t})"),
                None => String::new(),
            };
            return Err(UserError::new(
                format!("Cannot unblock {label}: a window is active{until}."),
                "Program rules can be added but not removed during a window.",
                "Wait until the window ends, then run `sudo gauntlet unblock-app <name>`.",
            )
            .into());
        }
    }

    let mut validated = Vec::with_capacity(names.len());
    for raw in names {
        validated.push(apps::validate_app_name(raw)?);
    }

    if !paths.can_write_privileged() {
        return Err(UserError::new(
            "Cannot unblock programs without root privileges.",
            "Program blocking rules are stored in root-only configuration.",
            "Run `sudo gauntlet unblock-app <name>`.",
        )
        .into());
    }

    let Some(mut cfg) = Config::load(paths)? else {
        return Err(UserError::new(
            "Cannot unblock programs: Gauntlet is not initialized.",
            format!(
                "Configuration file {} does not exist.",
                paths.config_file().display()
            ),
            "Run `sudo gauntlet init` first.",
        )
        .into());
    };

    let mut removed = Vec::new();
    let mut not_found = Vec::new();
    for app in validated {
        if let Some(pos) = cfg.blocked_apps.iter().position(|a| a == &app) {
            cfg.blocked_apps.remove(pos);
            removed.push(app);
        } else {
            not_found.push(app);
        }
    }

    if !removed.is_empty() {
        cfg.save(paths)?;
        if let Some(mut state) = State::load(paths).ok().flatten() {
            state.blocked_apps = cfg.blocked_apps.clone();
            let _ = state.save(paths);
        }
        let _ = logbook::append(
            paths,
            "config",
            "block_app_removed",
            &format!("removed blocked app(s): {}", removed.join(", ")),
        );
    }

    for app in &removed {
        println!("{} Removed blocked program `{app}`.", ui::green("OK"));
    }
    for app in &not_found {
        println!("Not in blocked programs list: `{app}`.");
    }

    Ok(())
}
