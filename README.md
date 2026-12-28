<div align="center">

<img src="docs/logo.png" alt="Gauntlet" width="88" />

# Gauntlet

**Block the site. Take away sudo. When the window ends, it unlocks itself.**

A schedule-based self-control website blocker for Ubuntu desktops — simple, quiet, and local.

<br>

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Ubuntu](https://img.shields.io/badge/platform-Ubuntu-E95420)](#supported-platforms)
[![Made with Rust](https://img.shields.io/badge/made%20with-Rust-orange)](#how-it-works)
[![Latest Release](https://img.shields.io/github/v/release/FaisBuilds/Gauntlet?color=E5484D)](https://github.com/FaisBuilds/Gauntlet/releases/latest)

<br>

<!-- Demo GIF slot: drop docs/gauntlet-demo.gif in the repo and uncomment the two lines below -->
<!-- <img src="docs/gauntlet-demo.gif" alt="Gauntlet demo: running init, observing the DNS block and sudo denial, and automatic unlock" width="800" /> -->
<!-- <sub>Set a schedule → hit a blocked site → try `sudo` → everything unlocks automatically when the window ends.</sub> -->

</div>

---

Every Linux blocker has the same weak spot: the person who installed it can turn it off in the exact moment it was meant to help. Gauntlet removes that ability during scheduled windows by replacing your `sudo` access with a single-command whitelist (`gauntlet add`), while blocking distracting domains and every one of their subdomains at the DNS layer across every app on the machine. When the window ends, everything unlocks by itself.

No account. No telemetry. No network calls. No root certificate. Nothing leaves your machine.

## Install

### One-command install (Ubuntu)

Read the short installer script first if you prefer: [`packaging/web-install.sh`](packaging/web-install.sh) (`curl -fsSL https://raw.githubusercontent.com/FaisBuilds/Gauntlet/main/packaging/web-install.sh`).

```bash
curl -fsSL https://raw.githubusercontent.com/FaisBuilds/Gauntlet/main/packaging/web-install.sh | sh
```

The script downloads the `.deb` and `SHA256SUMS` from [GitHub Releases](https://github.com/FaisBuilds/Gauntlet/releases/latest), verifies the SHA-256 checksum, asks for `sudo`, and installs it with `apt-get`.

### Download `.deb` directly

Grab `gauntlet_<version>_amd64.deb` (and `SHA256SUMS`) from the [latest release](https://github.com/FaisBuilds/Gauntlet/releases/latest):

```bash
sha256sum -c SHA256SUMS
sudo apt install ./gauntlet_*_amd64.deb
```

Or build it from source: `packaging/build-deb.sh`.

## Quick start

```bash
sudo gauntlet init                               # pre-flight checks, browser DoH-off policies, 5-minute trial
sudo gauntlet add reddit.com                     # blocks reddit.com and all subdomains (whitelisted during windows)
sudo gauntlet remove reddit.com                  # outside a window only
sudo gauntlet import blocklist.txt               # bulk-import domains from a file
gauntlet export                                  # saves your blocklist to gauntlet-blocklist.txt (no sudo)
sudo gauntlet block-app firefox steam            # terminate listed programs during active windows
sudo gauntlet unblock-app steam                  # outside a window only
gauntlet list                                    # list blocked domains and programs (no sudo)
sudo gauntlet schedule set mon-fri 09:00-17:00   # set a blocking schedule
sudo gauntlet schedule add sat,sun 10:00-14:00   # add another window
gauntlet schedule show                           # view schedule (no sudo)
gauntlet status                                  # window, next transition, DNS, firewall, sudo wall, browsers, health
sudo gauntlet log                                # timestamped event log (root-only, auto-pruned, no pager)
sudo gauntlet disable                            # pause windows while keeping rules (outside a window only)
sudo gauntlet enable                             # resume enforcement (outside a window only)
sudo gauntlet root-lock on                       # optional: lock root password during windows (outside a window only)
sudo gauntlet uninstall                          # outside a window only: purges package and leaves nothing behind
```

On first run, `sudo gauntlet init` starts a real **5-minute trial window** that blocks `gauntlet-trial.example.com` and activates the sudo wall so you can observe both the DNS block and `sudo apt remove gauntlet` being denied before everything unlocks automatically.

## How it works

One Rust binary (`gauntlet`) and a one-minute `systemd` timer — no long-running Gauntlet daemon, no browser extensions, no gamification.

- **Schedule (`gauntlet-enforce.timer`)**: runs `gauntlet enforce` every minute (`Persistent=true`) and writes world-readable `/var/lib/gauntlet/state.json` so `status`, `list`, and `schedule show` need no `sudo`. Survives reboots and reconciles suspend/resume within 60 seconds.
- **Sudo window**: during an active window, Gauntlet verifies its SHA-256-checksummed backup, validates and installs `/etc/sudoers.d/99-gauntlet` (`!ALL` + `/usr/bin/gauntlet add *`) with `visudo -cf`, removes `sudo`/`admin` group membership, invalidates cached sudo timestamps, and terminates pre-window root shells (including inside `tmux`). If the backup is missing or corrupt, Gauntlet fails toward access and leaves `sudo` intact.
- **DNS + Firewall lockdown**: during windows, Gauntlet runs its own `gauntlet-dnsmasq.service` (using `dnsmasq-base`, never touching system `dnsmasq`) with `address=/<domain>/#`, answers `NXDOMAIN` for Firefox's DoH canary (`use-application-dns.net`), blocks public DoH hostnames, and installs a dedicated `table inet gauntlet` `nftables` table redirecting IPv4/IPv6 port 53 and dropping port 853 (without flushing other tables, so `ufw` and Docker stay intact). If the local resolver stays down for > 60 seconds, Gauntlet fails open and restores normal DNS loudly.
- **Browser DoH policies**: installed at `init` for Chromium (snap/deb), Google Chrome, Brave, and Firefox, and kept across windows. `gauntlet status` explicitly lists both covered and uncovered browsers.

## What it does not do

Stops your weak-moment self using a normal desktop session. It does **not** stop a live USB, GRUB recovery mode, physical access, VPNs, proxies, Tor Browser, raw IPs, portable/Flatpak browsers outside managed policy paths, or bypasses prepared before `init`.

## Recovery (break-glass)

If a bug ever locks you out:

1. Reboot, hold Shift (or Esc) for the GRUB menu → Advanced options for Ubuntu → recovery mode → root shell.
2. If the filesystem is read-only: `mount -o remount,rw /`
3. Run `gauntlet recover`. It restores `sudo` from the verified backup (or last-known-good copy), removes enforcement rules, and prints every action reverted.

## Supported platforms

Ubuntu Desktop (current LTS and newest release) with `systemd`, `nftables`, and `dnsmasq-base`.

Fedora and Arch are planned. 👍 [this issue](https://github.com/FaisBuilds/Gauntlet/issues/1) if you want them.

## Development

```bash
cargo test --locked
cargo test --locked --features dev-escape
cargo clippy --locked --all-targets -- -D warnings
packaging/build-deb.sh
```

All live window tests run inside an Ubuntu KVM VM via [`tests/vm/vm.sh`](tests/vm/vm.sh) — never on the host. See [`docs/PRD.md`](docs/PRD.md) and [`TEST_PLAN.md`](TEST_PLAN.md).

## License & Privacy

MIT. See [LICENSE](LICENSE) and [docs/PRIVACY.md](docs/PRIVACY.md). No accounts, no telemetry, no network calls.
