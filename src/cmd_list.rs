use crate::paths::Paths;
use crate::state::State;
use anyhow::Result;

/// List blocked domains and blocked programs from world-readable `state.json` (no root required — SEC-8).
pub fn run_list(paths: &Paths) -> Result<()> {
    let Some(state) = State::load(paths)? else {
        println!("Gauntlet is not initialized yet.");
        println!("Run `sudo gauntlet init` to get started.");
        return Ok(());
    };

    if state.domains.is_empty() && state.blocked_apps.is_empty() {
        println!("No domains or programs blocked yet.");
        println!("Add a domain with `sudo gauntlet add reddit.com` or a program with `sudo gauntlet block-app firefox`.");
        return Ok(());
    }

    if !state.domains.is_empty() {
        println!("Blocked domains ({}):", state.domains.len());
        for dom in &state.domains {
            println!("  {dom}");
        }
    }
    if !state.blocked_apps.is_empty() {
        println!("Blocked programs ({}):", state.blocked_apps.len());
        for app in &state.blocked_apps {
            println!("  {app}");
        }
    }
    Ok(())
}
