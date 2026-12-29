# Gauntlet — Deep Technical Learning & Mastery Guide

> A complete, codebase-grounded engineering reference for **Gauntlet v1.2.0**. Every path, function, constant, and flow below is verified directly against this repository.

---

## 1. Project Overview & Problem Statement

Every desktop self-control blocker on Linux shares one structural failure mode: **the person who installed it holds `sudo`**. When focus breaks, a hosts-file blocker, browser extension, or background daemon can be disabled in ten seconds with `sudo nano /etc/hosts` or `sudo systemctl stop ...`.

**Gauntlet** solves this locally on Ubuntu Desktop with zero accounts, zero telemetry, zero network calls, and zero HTTPS root certificates:
- During scheduled time windows, Gauntlet blocks configured domains **and all of their subdomains** across every application on the system using a dedicated local DNS resolver (`dnsmasq-base`).
- It seals the two easiest DNS bypasses: **DNS-over-HTTPS (DoH)** via persistent enterprise browser policies + DoH endpoint blocking, and **raw port 53 / DNS-over-TLS (port 853)** via an isolated `nftables` table (`table inet gauntlet`) that coexists with `ufw` and Docker.
- It closes configured desktop applications via `/proc` inspection (`block-app`).
- Most importantly, it **removes your `sudo` access** for the duration of the window and replaces it with a single-command whitelist (`/usr/bin/gauntlet add *`) so you can tighten the blocklist mid-window, but cannot loosen, stop, or uninstall Gauntlet until the clock runs out.
- When the window ends — even across reboots or laptop sleep — a `systemd` timer automatically reconciles the machine back to normal.

---

## 2. System Architecture & Component Communication

### 2.1 Architectural Style: Stateless Level-Triggered Reconciliation

Gauntlet deliberately avoids running a custom long-lived root daemon. Instead, it uses the **Kubernetes/systemd reconciliation pattern**:

- **Edge-triggered (fragile):** "Schedule a job at 09:00 to lock and a job at 17:00 to unlock." If the laptop is asleep at 17:00 and wakes at 19:00, the unlock event was missed and the user stays locked.
- **Level-triggered (Gauntlet's design):** Every 60 seconds (and 5 seconds after boot), `systemd` executes `/usr/bin/gauntlet enforce`. Each invocation reads the desired state (`/etc/gauntlet/config.toml`), checks the current local wall clock, computes `in_window: bool`, and **converges** every OS subsystem idempotently toward either the locked or unlocked state.

```mermaid
flowchart TD
    User["Desktop User (unprivileged UID)"]
    ReadCLI["Read-only CLI (no sudo)<br/>status | list | export | schedule show"]
    WriteCLI["Privileged CLI (sudo)<br/>init | add | remove | import | block-app<br/>schedule | enable | disable | root-lock | log | uninstall"]
    StateFile["/var/lib/gauntlet/state.json<br/>(0644 world-readable snapshot)"]
    ConfigFile["/etc/gauntlet/config.toml<br/>(0600 root-only source of truth)"]
    Timer["systemd: gauntlet-enforce.timer<br/>OnCalendar=*:00, OnBootSec=5s, Persistent=true"]
    Enforce["gauntlet enforce (root, oneshot)<br/>src/enforce.rs::run()"]

    User --> ReadCLI
    User --> WriteCLI
    ReadCLI -->|reads| StateFile
    WriteCLI -->|atomic_write 0600| ConfigFile
    Timer -->|triggers every 60s| Enforce
    ConfigFile -->|read| Enforce
    Enforce -->|atomic_write 0644| StateFile

    Enforce --> DNS["DNS Layer (src/dns.rs)<br/>gauntlet-dnsmasq.service + /etc/resolv.conf<br/>+ systemd-resolved drop-in"]
    Enforce --> FW["Firewall Layer (src/firewall.rs)<br/>nftables table inet gauntlet<br/>redir :53 -> :53, drop :853"]
    Enforce --> Sudo["Sudo Wall (src/sudo_window.rs)<br/>SHA-256 backup + /etc/sudoers.d/99-gauntlet<br/>+ gpasswd -d + ts wipe + kill root shells"]
    Enforce --> Apps["App Blocker (src/apps.rs)<br/>/proc scan + SIGTERM/SIGKILL"]
    Enforce --> Log["Event Log (src/logbook.rs)<br/>/var/log/gauntlet.log (0600, auto-pruned)"]
```

### 2.2 Privilege Separation & On-Disk State Layout

All paths are centralized in `src/paths.rs` (`Paths`). Notice the strict permission boundary between **authoritative configuration** (root-only `0600` in `0700` dir) and **read-only status projection** (world-readable `0644`):

| File Path | Mode | Owner | Purpose & Why This Permission |
|---|---|---|---|
| `/etc/gauntlet/` | `0700` | `root` | Directory invisible/unwritable to desktop user; prevents inspecting or tampering with backups/rules. |
| `/etc/gauntlet/config.toml` | `0600` | `root` | Authoritative config (`Config` struct in `src/config.rs`): target user, schedule, domains, blocked apps, trial state, `enabled`, `lock_root_account`. |
| `/etc/gauntlet/sudo-backup.json` | `0600` | `root` | Primary SHA-256 checksummed record of pre-window `sudo`/`admin` groups. |
| `/etc/gauntlet/sudo-backup.last-good.json` | `0600` | `root` | Secondary verified fallback copy used by `apply_window_end` / `gauntlet recover` if primary is damaged. |
| `/etc/gauntlet/dnsmasq.conf` | `0644` | `root` | Rendered `dnsmasq` rules (must be `0644` so `dnsmasq` after dropping privileges to `nobody` can read/re-read it; parent dir `/etc/gauntlet` is `0700` so `dnsmasq` opens it as root before dropping to `nobody`). |
| `/etc/gauntlet/resolv-backup.json` | `0600` | `root` | Records whether original `/etc/resolv.conf` was a symlink (and its exact target) or a regular file (and its contents). |
| `/etc/gauntlet/gauntlet.nft` | `0600` | `root` | Rendered `nftables` ruleset validated with `nft -c -f` before applying. |
| `/etc/gauntlet/root-lock-backup.json` | `0600` | `root` | Marker written *only* if Gauntlet itself locked the root password (`passwd -l root`) so it knows to run `passwd -u root` on exit. |
| `/var/lib/gauntlet/state.json` | `0644` | `root` | World-readable JSON projection written on every enforcement tick (`State` struct in `src/state.rs`). Enables `status`, `list`, `export`, and `schedule show` to run **without `sudo`**. |
| `/var/log/gauntlet.log` | `0600` | `root` | Tab-separated timestamped audit log, auto-pruned to 14 days / 2,000 lines (`src/logbook.rs`). |
| `/etc/sudoers.d/99-gauntlet` | `0440` | `root` | Active only during a window (`sudo` strictly requires `0440` on drop-in files and refuses to parse world-writable or overly permissive files). |
| `/etc/systemd/resolved.conf.d/gauntlet.conf` | `0644` | `root` | Active only during a window; sets `DNSStubListener=no`. |
| `/etc/firefox/policies/policies.json` (+ Chromium/Chrome/Brave `gauntlet-doh.json`) | `0644` | `root` | Installed at `init` and kept permanently across windows because browsers only load enterprise policies at browser startup. |

---

## 3. Core Technical Domains — From Fundamentals to Code

### 3.1 Operating Systems Internals (Linux)

#### A. Users, UIDs, EUIDs, Supplementary Groups, and `loginuid`
In Linux, every process carries several identity attributes maintained in the kernel's `task_struct` and exposed in `/proc/<pid>/`:
- **Real UID (`ruid`):** Who started the process (first field of `Uid:` in `/proc/<pid>/status`). Used by `src/apps.rs::read_ruid` so `block-app` kills only processes belonging to `target_user`, never root daemons.
- **Effective UID (`euid`):** The privilege level the kernel checks for syscalls and file permissions (second field of `Uid:` in `/proc/<pid>/status`). `paths.rs::is_root()` checks `libc::geteuid() == 0`.
- **Supplementary groups (`/etc/group` vs kernel credential table):** Crucial Linux subtlety! When you remove a user from the `sudo` group via `gpasswd -d alice sudo`, `/etc/group` updates immediately — **but already-open shells still hold `gid 27 (sudo)` in their kernel credential table until they re-login!** That is why Gauntlet cannot rely on `gpasswd -d` alone: it ALSO installs `/etc/sudoers.d/99-gauntlet` with `alice ALL=(ALL:ALL) !ALL` (which `sudo` checks by username on every invocation, blocking even already-open terminals!).
- **Audit Login UID (`/proc/<pid>/loginuid`):** Set once by PAM when a user logs in (SSH, GDM, TTY) and **inherited immutably across `sudo`, `su`, and `tmux`**. When a user opens `sudo -i` before a window starts, that root shell has `euid = 0` (root), **but its `loginuid` is still the desktop user's UID (e.g., `1000`)** — whereas real system daemons (`sshd`, `systemd`, `cron`) have `loginuid = 4294967295` (`u32::MAX`, meaning "unset"). `src/sudo_window.rs::terminate_pre_window_root_shells` uses `p.euid == 0 && p.loginuid == Some(target_uid)` combined with an ancestor check for `sudo`/`sudo-rs`/`su`/`pkexec` to kill pre-window root shells (even detached inside `tmux`!) with zero risk of killing system daemons.

#### B. How `sudo` and `/etc/sudoers.d/` Actually Evaluate Rules
`sudo` reads `/etc/sudoers` top-to-bottom, and at the bottom Ubuntu's default file has `@includedir /etc/sudoers.d`, which loads drop-in files in **lexicographical (ASCII) sort order** (ignoring files containing `.` or ending in `~`).

**Critical rule of `sudoers`: LAST MATCH WINS.**
1. `/etc/sudoers` has `%sudo ALL=(ALL:ALL) ALL` near the top.
2. When Gauntlet writes `/etc/sudoers.d/99-gauntlet`:
   ```sudoers
   alice ALL=(ALL:ALL) !ALL
   alice ALL=(root) /usr/bin/gauntlet add *
   ```
   - Line 1 (`!ALL`) comes *after* `%sudo`, overriding full root access even for open shells that still have cached `sudo` group membership.
   - Line 2 comes *after* `!ALL`, re-allowing **only** `/usr/bin/gauntlet add *`.
3. **Why pre-flight checks sort order (`src/sudo_window.rs:331`):** If some other file like `/etc/sudoers.d/zz-admin` existed, it would sort *after* `99-gauntlet` and override `!ALL`! Pre-flight detects both direct user rules (`alice ...`) and files sorting after `99-gauntlet`, and safely disables the sudo window rather than giving a false sense of security.
4. **Sudo credential caching (`timestamp_timeout`):** Normally `sudo` caches authentication for 5–15 minutes in `/run/sudo/ts/<user>` (or `/run/sudo-rs/ts/<uid>` on newer Ubuntu with Rust `sudo-rs`). `invalidate_sudo_timestamps` (`src/sudo_window.rs:716`) deletes timestamp files across all four known directories by both username and UID.

#### C. POSIX Atomic File Writes (`temp -> chmod -> fsync -> rename`)
If a root process writes directly to `/etc/gauntlet/config.toml` using `fs::write` (which calls `open(O_TRUNC)` followed by `write()`):
1. A crash or power cut between `O_TRUNC` and `write()` leaves a **0-byte corrupted file**.
2. A concurrent reader (`gauntlet status` reading `state.json`) can observe a half-written JSON document and fail to parse it.
3. Creating a file with default umask (`0644`) and calling `chmod(0600)` *after* writing creates a brief TOCTOU window where root-only data is world-readable.

`src/fsutil.rs::atomic_write` prevents all three:
1. Creates `.{filename}.tmp.{pid}` in the **exact same parent directory** (required so `rename(2)` stays on the same filesystem mount and never fails with `EXDEV`).
2. Calls `file.set_permissions(0o600)` **before** writing sensitive bytes.
3. Writes all bytes and calls `file.sync_all()` (`fsync(2)`) so data reaches storage before the directory entry points to it.
4. Calls `fs::rename(&tmp_path, path)` — on POSIX filesystems, `rename(2)` atomically swaps the directory entry; readers see either the complete old inode or the complete new inode, never a partial file.
5. Also note a subtle bonus used in `src/dns.rs:334`: `rename(2)` onto a symlink **replaces the symlink itself** rather than writing through the symlink to `/run/systemd/resolve/stub-resolv.conf`!

#### D. Process Signals (`SIGTERM`, `SIGKILL`, `SIGPIPE`) & `/proc` Inspection
- **Graceful-then-forceful termination (`src/apps.rs:176-190`, `src/sudo_window.rs:786-799`):** Gauntlet sends `SIGTERM` (signal 15, catchable so an app can flush buffers/exit cleanly), sleeps `250ms`, checks if `/proc/<pid>` still exists, and sends `SIGKILL` (signal 9, uncatchable kernel termination) only to survivors.
- **Why `SIGPIPE` matters in Rust CLIs (`src/main.rs:36-38`):** In Unix, when you run `gauntlet status | grep -q "inside window"`, `grep -q` exits as soon as it finds a match, closing the read end of the pipe. When the writer writes more bytes, the kernel normally sends `SIGPIPE` to silently terminate the writer. However, Rust's `std` ignores `SIGPIPE` at startup (`SIG_IGN`) so `write()` returns `EPIPE` instead — and `println!` **panics** on `EPIPE`! Calling `libc::signal(libc::SIGPIPE, libc::SIG_DFL)` at the top of `main()` restores clean Unix pipeline behavior.
- **Parsing `/proc/<pid>/stat` safely (`src/sudo_window.rs:861`, `src/apps.rs:258`):** Format is `pid (comm) state ppid ...`. Because a process name `comm` can itself contain spaces or parentheses (e.g., `(Web Content)` or `(foo)bar)`), naively splitting on whitespace breaks! Both modules use `rfind(')')` to locate the *closing* parenthesis before parsing `state` and `ppid`.
- **Self-preservation (`collect_ancestors`):** Walking `ppid` from `std::process::id()` up to PID 1 (and also protecting any concurrent `comm == "gauntlet"` process's ancestors in `sudo_window.rs:762-766`) guarantees that `sudo gauntlet init` or a concurrent 1-minute timer tick never kills an active `gauntlet` CLI command mid-run.

#### E. `systemd` Units, Timers, and Startup Readiness
Gauntlet installs three units (`packaging/systemd/`):
1. **`gauntlet-enforce.timer`:**
   - `OnBootSec=5s` — runs 5 seconds after boot (ensuring mid-window reboots immediately re-apply DNS/firewall/sudo locks).
   - `OnCalendar=*-*-* *:*:00` — fires at second `:00` of every minute.
   - `AccuracySec=1s` — prevents systemd's default 1-minute timer coalescing jitter.
   - `Persistent=true` — stores last trigger timestamp on disk; if the machine was off or suspended across a trigger, `systemd` fires immediately on wake.
2. **`gauntlet-enforce.service`:** `Type=oneshot`, `After=local-fs.target`, `ExecStart=/usr/bin/gauntlet enforce`.
3. **`gauntlet-dnsmasq.service`:** `Type=simple`, `Restart=on-failure`, `RestartSec=2s`, `ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/gauntlet/dnsmasq.conf --pid-file= --user=nobody`.
   - **Important `systemd` subtlety:** `Type=simple` tells `systemd` to consider the service "active" the microsecond `execve()` starts — **before** `dnsmasq` has finished parsing its config and binding UDP port 53. That is why `dns::probe_local_resolver` retries up to 5 times × 150ms.

---

### 3.2 Networking Internals (DNS, DoH, DoT, `nftables`)

#### A. How DNS Resolution Works on Ubuntu Desktop (Normal vs Locked)

```mermaid
flowchart LR
    subgraph Normal["Outside Window (Ubuntu Default)"]
        App1["Any App / Browser"] -->|/etc/resolv.conf -> 127.0.0.53| Resolved1["systemd-resolved<br/>Stub Listener :53"]
        Resolved1 -->|reads DHCP/VPN DNS| Upstream1["ISP / Router / VPN DNS"]
    end

    subgraph Locked["Inside Active Window (Gauntlet Enforced)"]
        App2["Any App / Browser<br/>(DoH disabled by policy)"] -->|/etc/resolv.conf -> 127.0.0.1| Dnsmasq["gauntlet-dnsmasq.service<br/>(127.0.0.1:53 & ::1:53, uid=nobody)"]
        Bypass["App trying 1.1.1.1:53 directly"] -->|nftables dns_redirect<br/>skuid != nobody| Dnsmasq
        DoT["App trying 1.1.1.1:853 (DoT)"] -->|nftables dot_drop| Drop["DROPPED"]
        Dnsmasq -->|blocked domain or DoH host| Sink["0.0.0.0 / :: or NXDOMAIN"]
        Dnsmasq -->|allowed domain<br/>skuid == nobody bypasses NAT| Upstream2["/run/systemd/resolve/resolv.conf<br/>(managed by systemd-resolved)"]
    end
```

**Why Gauntlet keeps `systemd-resolved` running with `DNSStubListener=no` (`src/dns.rs:219-227`):**
- On Ubuntu, `systemd-resolved` manages DHCP/Wi-Fi/VPN DNS server updates and writes the real upstream resolvers to `/run/systemd/resolve/resolv.conf`.
- If Gauntlet *stopped* `systemd-resolved`, switching Wi-Fi networks mid-window would leave stale upstreams!
- Instead, Gauntlet drops `/etc/systemd/resolved.conf.d/gauntlet.conf` with `DNSStubListener=no` and restarts `systemd-resolved`. This frees port 53 on loopback while `systemd-resolved` continues updating `/run/systemd/resolve/resolv.conf`, which `gauntlet-dnsmasq` watches via `resolv-file=/run/systemd/resolve/resolv.conf`!
- **Critical ordering rule:**
  - On **start:** Start `gauntlet-dnsmasq` (bound only to `127.0.0.1` + `::1`, which does *not* conflict with `systemd-resolved`'s `127.0.0.53`!) → disable `DNSStubListener` & restart `systemd-resolved` → swap `/etc/resolv.conf` to `127.0.0.1`. Zero DNS gap!
  - On **end:** Restore `/etc/resolv.conf` symlink **first** → stop `gauntlet-dnsmasq` → remove drop-in & restart `systemd-resolved`. If you restarted `systemd-resolved` *before* restoring `/etc/resolv.conf`, `systemd-resolved` would see Gauntlet's static `nameserver 127.0.0.1` as a foreign file and fail to re-enable stub resolution!

#### B. Wildcard Blocking, DoH Canary, and Raw RFC 1035 DNS Probing (`src/dns.rs`)
- **`address=/reddit.com/#`:** In `dnsmasq`, `/#` returns `0.0.0.0` for `A` queries and `::` for `AAAA` queries for `reddit.com` **and every subdomain** (`old.reddit.com`, `www.reddit.com`, `a.b.reddit.com`). Clients immediately get `Connection refused` (or `Couldn't connect to server`) with zero timeout wait!
- **Firefox DoH Canary (`address=/use-application-dns.net/`):** Notice the trailing slash with **no `#`**. That instructs `dnsmasq` to return `NXDOMAIN` (RFC 1035 RCODE 3), which is Mozilla's official network-level signal telling Firefox to disable DNS-over-HTTPS.
- **Public DoH Hostnames (`PUBLIC_DOH_HOSTNAMES`):** 23 well-known DoH endpoints (`dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, `dns.nextdns.io`, `doh.mullvad.net`, etc.) are also blocked during active windows so even an unmanaged app trying to bootstrap DoH by hostname fails.
- **Hand-crafted RFC 1035 UDP DNS Health Probe (`probe_local_resolver`, `src/dns.rs:110-154`):**
  Instead of shelling out to `dig` (which might not be installed), Gauntlet builds a raw 41-byte DNS query packet directly in Rust over `UdpSocket`:
  ```text
  Header (12 bytes):
    0x47, 0x41   -> Transaction ID ("GA")
    0x01, 0x00   -> Flags: QR=0 (query), Opcode=0, RD=1 (recursion desired)
    0x00, 0x01   -> QDCOUNT = 1 question
    0x00, 0x00   -> ANCOUNT = 0
    0x00, 0x00   -> NSCOUNT = 0
    0x00, 0x00   -> ARCOUNT = 0
  Question:
    Length-prefixed labels: \x13use-application-dns\x03net\x00
    0x00, 0x01   -> QTYPE = A (1)
    0x00, 0x01   -> QCLASS = IN (1)
  ```
  It sends this to `127.0.0.1:53` and checks that the reply is `>= 12` bytes, echoes Transaction ID `0x4741`, and has the QR response bit (`resp[2] & 0x80 != 0`) set. Zero external dependencies, sub-millisecond verification.

#### C. Linux Netfilter & `nftables` (`src/firewall.rs`)
`nftables` is the modern Linux kernel packet-filtering framework (replacing `iptables`/`ip6tables`). Look at `render_ruleset(dnsmasq_uid)` (`src/firewall.rs:23-43`):

```nft
table inet gauntlet
delete table inet gauntlet
table inet gauntlet {
    chain dns_redirect {
        type nat hook output priority dstnat; policy accept;
        oifname "lo" return
        meta skuid 65534 return
        meta l4proto { udp, tcp } th dport 53 redirect to :53
    }

    chain dot_drop {
        type filter hook output priority filter; policy accept;
        meta l4proto { udp, tcp } th dport 853 drop
    }
}
```

Why every single line here matters:
1. **`table inet gauntlet` + `delete table inet gauntlet` + `table inet gauntlet { ... }`:** Creating the table before deleting it makes the script **idempotent** (`delete table` fails if the table doesn't exist yet, so declaring an empty one first guarantees `nft -f` succeeds atomically whether it's the first run or a reload — and **never** calls `flush ruleset`, so `ufw` and Docker tables remain 100% untouched!).
2. **`inet` family:** Applies simultaneously to **both IPv4 and IPv6** packets (so an app querying `2606:4700:4700::1111` over IPv6 cannot bypass IPv4 rules).
3. **`hook output`:** Intercepts locally originated traffic leaving the host.
4. **`oifname "lo" return`:** Don't NAT packets already going to loopback.
5. **`meta skuid 65534 return` (CRITICAL!):** Matches the socket owner UID (`nobody`, looked up from `/etc/passwd`). Without this line, `gauntlet-dnsmasq`'s own upstream queries to `8.8.8.8:53` or router `:53` would get redirected **back to itself in an infinite loop**, breaking all internet!
6. **`th dport 53 redirect to :53`:** Transport-header destination port 53 (UDP or TCP) is transparently DNAT'd to local port 53 (`gauntlet-dnsmasq`).
7. **`th dport 853 drop`:** Drops DNS-over-TLS (RFC 7858) on both TCP and UDP (DoQ/DoT).
8. **Syntax validation first:** `apply_window_start` runs `nft -c -f /etc/gauntlet/gauntlet.nft` (`-c` = check/dry-run) before `nft -f`.

#### D. Browser Enterprise Policies (`src/browsers.rs`)
Why DNS + `nftables` alone isn't enough: modern browsers speak **DNS-over-HTTPS (DoH)** over TCP/UDP port **443** (indistinguishable from normal HTTPS websites by port alone!). Blocking port 443 would break the entire web.

Instead, Gauntlet uses the official enterprise policy mechanism built into every major browser:
- **Chromium (snap & deb), Google Chrome, Brave:** Writes `gauntlet-doh.json` containing `{"DnsOverHttpsMode": "off"}` into their managed policy directories (`/etc/opt/chrome/policies/managed/`, `/etc/brave/policies/managed/`, `/etc/chromium/policies/managed/`, `/var/snap/chromium/current/policies/managed/`).
- **Firefox (snap & deb):** Unlike Chromium (which loads multiple `.json` files in a directory), Firefox reads a **single** `/etc/firefox/policies/policies.json` (and `/usr/lib/firefox/distribution/policies.json`). `merge_firefox_policy` parses any existing JSON, inserts only `"DNSOverHTTPS": {"Enabled": false, "Locked": true}` under `"policies"`, and preserves every other enterprise policy (like `DisableTelemetry`). On uninstall, `remove_firefox_doh_policy` deletes only the `DNSOverHTTPS` key and removes the file only if `policies` becomes empty.
- **Startup caveat detection (`firefox_running_older_than_policy`):** Browsers only read enterprise policies when launched. Gauntlet compares `/proc/<firefox_pid>` modification time against `policies.json`'s `mtime` and warns in `gauntlet status` if Firefox was started before `init`.
- **Honest uncovered reporting (`uncovered_browser_specs`):** Explicitly detects Edge, Vivaldi, Opera, LibreWolf, Tor Browser, and Flatpak browsers (whose sandbox isolates them from `/etc` policy paths) and lists them in `gauntlet status`.

---

### 3.3 Security Engineering Model

Gauntlet defines explicit security invariants across the codebase (`SEC-1` through `SEC-8`):

| Invariant | What It Guarantees | Where Enforced |
|---|---|---|
| **SEC-1 (Privilege Gatekeeper)** | `gauntlet add` is the ONLY whitelisted sudo command; intercepts raw `OsString` args **before `clap`** so zero flags (`-h`, `--help`, `--version`, `--`) can ever execute as root. Also, root release builds ignore all `GAUNTLET_*` env overrides. | `src/main.rs:46-49`, `src/paths.rs:48-52` |
| **SEC-2 (Strict Domain Grammar)** | All-or-nothing validation: ASCII-only, lowercase, labels `[a-z0-9-]` (1–63 chars, no leading/trailing `-`), `>= 2` labels, total `<= 253`, non-numeric TLD (rejects raw IPv4), rejects leading `-`, whitespace, control chars, schemes, paths, ports, wildcards. | `src/domain.rs:13-155` |
| **SEC-3 (Structured Rendering)** | Config files (`dnsmasq.conf`, `99-gauntlet`, `gauntlet.nft`, `config.toml`) are always generated from validated structured data — never raw string concatenation of untrusted input. Prevents newline/directive injection. | `src/dns.rs:69`, `src/sudo_window.rs:450`, `src/firewall.rs:23` |
| **SEC-4 (No Shell Invocation)** | External binaries (`visudo`, `gpasswd`, `usermod`, `passwd`, `systemctl`, `dnsmasq`, `nft`, `apt-get`, `dpkg-query`) are ALWAYS invoked via `std::process::Command::new(prog).args([...])` (direct `execve`), never `sh -c`. Eliminates shell metacharacter injection. | Everywhere `Command::new` is used |
| **SEC-5 (Fail-Open Safety Rails)** | Never strip `sudo` without first verifying the SHA-256 checksum of `sudo-backup.json` and running `visudo -cf`. Never lock `root` without verifying `root-lock-backup.json`. If local DNS stays dead `>= 60s`, tear down DNS + firewall loudly. | `src/sudo_window.rs:474-514, 650-665`, `src/enforce.rs:144-166` |
| **SEC-6 (Strict File Modes)** | Root-only config/backups/logs written atomically with `0600` in `0700` dirs; sudoers drop-in `0440`; world-readable state snapshot `0644`. | `src/fsutil.rs`, `src/config.rs`, `src/state.rs`, `src/logbook.rs` |
| **SEC-8 (Least Privilege UX)** | Read-only commands (`status`, `list`, `export`, `schedule show`) read `state.json` without root; no command ever invokes a pager or `$EDITOR` as root. | `src/cmd_status.rs`, `src/cmd_list.rs`, `src/cmd_transfer.rs`, `src/cmd_log.rs` |

#### Compile-Time Isolation of `dev-escape`
Testing live windows in a VM requires a way to escape a lock during development without waiting 5 minutes, **without ever shipping a backdoor to users**.
- `Cargo.toml` defines `dev-escape = []` (NOT in `default`).
- `Command::DevEscape` (`src/cli.rs:84`), `trigger_dev_escape`, and `apply_dev_escape` (`src/enforce.rs:437-466`) are compiled out completely via `#[cfg(feature = "dev-escape")]`.
- Three independent guards enforce this:
  1. Unit/integration test `default_build_does_not_expose_dev_escape` (`tests/feature1_walking_skeleton.rs`).
  2. `packaging/build-deb.sh:14-17` aborts packaging if `./target/release/gauntlet --help` contains `dev-escape`.
  3. `.github/workflows/ci.yml` and `release.yml` both check `Cargo.toml` and the compiled release binary.

---

### 3.4 Rust Language & Toolchain Deep-Dive

| Crate / Feature | Version | Why It Exists Here | Key Internals Used |
|---|---|---|---|
| `clap` (`derive`) | 4 | Declarative CLI subcommand parsing & help output. | `#[derive(Parser, Subcommand, ValueEnum)]` in `src/cli.rs` — intentionally bypassed for `add`. |
| `chrono` (`clock`, `std`, `serde`) | 0.4 | Local timezone wall-clock & calendar math for schedules and logs. | `DateTime<Local>`, `NaiveDate`, `Local.from_local_datetime().earliest()` (handles DST spring-forward/fall-back ambiguities cleanly in `src/schedule.rs`). |
| `serde` + `toml` + `serde_json` | 1 / 0.8 / 1 | Strongly typed config (`config.toml`), state (`state.json`), and backups (`*.json`). | `#[serde(default)]` enables backward-compatible schema evolution across v1.0 → v1.1 → v1.2 without breaking existing user configs! |
| `sha2` | 0.10 | Cryptographic SHA-256 checksums for `sudo-backup.json`. | `Sha256::new()`, `update()`, `finalize()` in `src/sudo_window.rs:75`. |
| `libc` | 0.2 | Direct POSIX syscalls not wrapped by `std`. | `libc::geteuid()`, `libc::kill(pid, SIGTERM/SIGKILL)`, `libc::signal(SIGPIPE, SIG_DFL)`. |
| `anyhow` | 1 | Ergonomic error propagation with context chains (`.with_context(...)`). | Downcasting `err.downcast_ref::<UserError>()` in `src/main.rs:84` separates clean 3-part user errors (What / Why / Next step) from unexpected system errors. |
| `tempfile` (dev-only) | 3 | Isolated temporary root directories for rootless unit & integration tests. | `tempdir()` paired with `Paths::for_test(dir.path())`. |

---

### 3.5 Packaging, Supply-Chain Verification & CI/CD

- **Debian `.deb` layout (`packaging/build-deb.sh`):**
  - Installs `/usr/bin/gauntlet` (`0755`), three units in `/usr/lib/systemd/system/`, docs in `/usr/share/doc/gauntlet/`, and declares `Depends: libc6, systemd, nftables, dnsmasq-base`.
  - Built with `dpkg-deb --root-owner-group` (ensures files inside the `.deb` are owned by `root:root`, not the build user's UID!).
- **Debian Maintainer Scripts (`packaging/debian/`):**
  - `preinst`: no-op — safe for `unattended-upgrades`, never interrupts an active window.
  - `postinst`: runs `systemctl daemon-reload` on `configure` and prints the next-step hint if uninitialized.
  - `prerm`: **refuses `apt remove`/`apt purge` while `"in_window": true` in `state.json`** (second layer of defense behind the sudo wall!). Outside a window, disables/stops Gauntlet's systemd units cleanly.
  - `postrm`: on `remove`/`purge`, deletes `table inet gauntlet`, removes systemd units/drop-ins and `99-gauntlet`; on `purge`, deletes `/etc/gauntlet`, `/var/lib/gauntlet`, `/var/log/gauntlet.log`, and Chromium policy files.
- **One-Command Installer (`packaging/web-install.sh`):**
  - POSIX `/bin/sh` with `set -eu` and `trap 'rm -rf "$TMPDIR"' EXIT`.
  - Fetches `SHA256SUMS` from `releases/latest/download`, resolves the matching `_<arch>.deb`, downloads it, verifies `sha256sum` **before** calling `sudo apt-get install -y`.
- **GitHub Actions (`.github/workflows/ci.yml` & `release.yml`):**
  - `ci.yml` runs on every push/PR: verifies `dev-escape` is not default, runs `cargo test --locked`, `cargo test --locked --features dev-escape`, `cargo clippy --locked --all-targets -- -D warnings`, and verifies release binary has no `dev-escape`.
  - `release.yml` runs on `v*` tags: runs tests, calls `packaging/build-deb.sh`, and uploads `dist/*.deb` + `dist/SHA256SUMS` to GitHub Releases.

---

## 4. Complete Codebase Map

| File | Responsibility | Key Entry Points / Symbols |
|---|---|---|
| `src/main.rs` | Process bootstrap, `SIGPIPE` restore, pre-`clap` `add` gatekeeper, command dispatch, top-level error formatting | `main()`, `finish()` |
| `src/cli.rs` | `clap` CLI schema (`Init`, `Add`, `Remove`, `List`, `Import`, `Export`, `BlockApp`, `UnblockApp`, `Log`, `Enable`, `Disable`, `RootLock`, `Status`, `Schedule`, `Recover`, `Uninstall`, hidden `Enforce`, gated `DevEscape`) | `Cli`, `Command`, `ScheduleAction`, `ToggleState` |
| `src/paths.rs` | Centralized system paths, test sandboxing (`Paths::for_test`), root env-override blocker (`SEC-1`) | `Paths::from_env()`, `Paths::for_test()`, `can_write_privileged()`, `is_root()` |
| `src/fsutil.rs` | Crash-consistent POSIX atomic file writer | `atomic_write()` |
| `src/ui.rs` | Three-part plain-English error formatter (`What` / `Why` / `Try`) & TTY-aware ANSI colors | `UserError`, `format_error()`, `green()`, `red()` |
| `src/config.rs` | Root-only `/etc/gauntlet/config.toml` model (`0600`) | `Config::load()`, `Config::save()` |
| `src/state.rs` | World-readable `/var/lib/gauntlet/state.json` snapshot (`0644`) | `State::load()`, `State::save()` |
| `src/domain.rs` | Strict SEC-2 ASCII/punycode domain validator | `validate_domain()` |
| `src/schedule.rs` | Day/time parser (ranges, lists, `daily`, overnight windows spanning midnight), DST-safe evaluator, adjacent window merger | `ScheduleWindow::parse()`, `evaluate_schedule()` |
| `src/enforce.rs` | Core 1-minute level-triggered reconciler, trial lifecycle, 60s DNS fail-open, suspend/resume gap detection | `run()`, `GAP_THRESHOLD_SECS`, `RESOLVER_FAIL_OPEN_SECS` |
| `src/sudo_window.rs` | Pre-flight sudoers audit, dual SHA-256 backup, `visudo -cf` whitelist install, `gpasswd`/`usermod`, timestamp wipe, `/proc` root-shell termination, optional `root-lock` | `run_preflight()`, `write_verified_backup()`, `apply_window_start()`, `apply_window_end()`, `apply_root_lock_start/end()` |
| `src/dns.rs` | `dnsmasq.conf` generator, RFC 1035 UDP probe, `systemd-resolved` drop-in, `/etc/resolv.conf` symlink backup/restore | `render_dnsmasq_conf()`, `probe_local_resolver()`, `apply_window_start()`, `apply_window_end()`, `reload_if_active()` |
| `src/firewall.rs` | Isolated `table inet gauntlet` (`nft -c -f` + `nft -f`) with `lo` & `nobody` UID exemptions | `render_ruleset()`, `apply_window_start()`, `apply_window_end()` |
| `src/browsers.rs` | Managed DoH-off policies for Chromium/Chrome/Brave/Firefox, non-destructive Firefox JSON merge, restart & uncovered browser detection | `install_policies()`, `inspect_coverage()`, `remove_policies()` |
| `src/apps.rs` | App name validation (protected system process list), `/proc` `comm`/`exe`/`cmdline` matching (`-bin` suffix aware), `SIGTERM`/`SIGKILL` enforcement | `validate_app_name()`, `enforce_blocked_apps()`, `match_app_rule()` |
| `src/logbook.rs` | Root-only `0600` tab-delimited event log with automatic 14-day / 2,000-line pruning | `append()`, `read_tail()` |
| `src/cmd_init.rs` | Guided setup, pre-flight, backup, browser policies, systemd timer install, 5-minute trial launch | `run_init()` |
| `src/cmd_add.rs` | Whitelisted mid-window domain addition + immediate `dnsmasq` reload | `run_add()` |
| `src/cmd_remove.rs` | Outside-window domain removal | `run_remove()` |
| `src/cmd_transfer.rs` | Flagless `import <file>` (plain & hosts-file parser, 10 MiB cap, auto-skip invalid) and non-root `export [file]` | `parse_blocklist()`, `run_import()`, `run_export()` |
| `src/cmd_block_app.rs` | `block-app` & `unblock-app` CLI handlers | `run_block_app()`, `run_unblock_app()` |
| `src/cmd_schedule.rs` | `schedule show` (non-root), `schedule set`, `schedule add` (outside-window) | `run_schedule()` |
| `src/cmd_enable.rs` | `enable`, `disable`, `root-lock on\|off` (outside-window) | `run_set_enabled()`, `run_set_root_lock()` |
| `src/cmd_status.rs` | Non-root rich health/window/countdown dashboard | `run_status()` |
| `src/cmd_list.rs` | Non-root blocked domains & apps listing | `run_list()` |
| `src/cmd_log.rs` | Root-only pagerless log viewer (`-n 30`) | `run_log()` |
| `src/cmd_recover.rs` | Break-glass root-shell recovery even with missing `config.toml` | `run_recover()` |
| `src/cmd_uninstall.rs` | Outside-window full cleanup + `apt-get purge -y gauntlet` | `run_uninstall()` |
| `tests/vm/vm.sh` | Unprivileged QEMU/KVM Ubuntu 24.04 snapshot harness (live OS testing) | `create`, `start`, `restore`, `ssh`, `scp-to` |

---

## 5. End-to-End Execution Flows (Behind the Scenes)

### 5.1 Window Transition Lifecycle (Sequence)

```mermaid
sequenceDiagram
    participant T as systemd timer (60s)
    participant E as gauntlet enforce
    participant D as dns.rs / dnsmasq
    participant R as systemd-resolved
    participant F as firewall.rs / nftables
    participant S as sudo_window.rs
    participant A as apps.rs

    T->>E: ExecStart=/usr/bin/gauntlet enforce (root)
    E->>E: Load /etc/gauntlet/config.toml & state.json
    E->>E: evaluate_schedule(now) + trial check -> in_window = true

    E->>D: apply_window_start(effective_domains)
    D->>D: Render /etc/gauntlet/dnsmasq.conf & run `dnsmasq --test -C`
    D->>D: Restart gauntlet-dnsmasq.service (127.0.0.1:53 & ::1:53)
    D->>R: Write DNSStubListener=no drop-in & restart systemd-resolved
    D->>D: Backup /etc/resolv.conf -> swap atomically to 127.0.0.1
    E->>D: probe_local_resolver() (raw UDP RFC 1035 packet, 5x150ms)

    alt Resolver healthy
        E->>F: apply_window_start() -> nft -c -f & nft -f (table inet gauntlet)
    else Resolver down >= 60s
        E->>F: apply_window_end() (FAIL-OPEN)
        E->>D: apply_window_end() (restore normal DNS loudly)
    end

    E->>S: apply_window_start(target_user)
    S->>S: Verify SHA-256 of sudo-backup.json (fail-open if invalid!)
    S->>S: Render 99-gauntlet & validate with `visudo -cf`
    S->>S: Install /etc/sudoers.d/99-gauntlet (0440)
    S->>S: gpasswd -d user sudo/admin + wipe /run/sudo*/ts
    S->>S: Scan /proc (euid=0, loginuid=user, exempt gauntlet ancestors) -> SIGTERM/SIGKILL

    E->>A: enforce_blocked_apps() -> scan /proc (ruid=user) -> SIGTERM/SIGKILL
    E->>E: Atomic write /var/lib/gauntlet/state.json (0644) & append /var/log/gauntlet.log
```

### 5.2 Schedule Evaluation Math (`src/schedule.rs`)
How does `evaluate_schedule` handle **overnight windows** (e.g., `mon-fri 22:00-02:00`), **overlapping/adjacent windows** (e.g., `09:00-12:00` + `12:00-17:00`), and **Daylight Saving Time** without off-by-one bugs?
1. **Checking `in_window`:** Each `ScheduleWindow::is_active_at(now)` checks today's interval (`start <= now < end`) AND, for overnight windows (`end < start`), checks whether **yesterday's** window rolled past midnight into today (`now < end` and yesterday's weekday is in `days`).
2. **Finding `next_transition` (`src/schedule.rs:462-484`):**
   - Generates all candidate start/end boundary timestamps across `today - 1 day` through `today + 8 days` (covering a full week plus rollover edges).
   - Filters to `t > now`, sorts, and deduplicates.
   - Finds the **first** candidate `t` where `any_window_active(t) != in_window`.
   - **Why this is so clean:** Adjacent or overlapping windows (`09:00-12:00` and `12:00-17:00`) automatically merge! At `12:00`, `any_window_active(12:00)` is still `true == in_window`, so `12:00` is skipped and `next_transition` accurately reports `17:00`!

### 5.3 What Happens During `sudo gauntlet add reddit.com` Inside a Window
1. User types `sudo gauntlet add reddit.com`.
2. `sudo` checks `/etc/sudoers.d/99-gauntlet`: user is denied `!ALL`, then explicitly allowed `(root) /usr/bin/gauntlet add *`. `sudo` prompts for user password (or authenticates) and calls `execve("/usr/bin/gauntlet", ["gauntlet", "add", "reddit.com"])` as `euid = 0`.
3. `src/main.rs:36` restores `SIGPIPE`.
4. `Paths::from_env()` sees `is_root() == true` and release mode → ignores all `GAUNTLET_*` env vars, locking paths to `/etc/gauntlet`, `/var/lib/gauntlet`, etc.
5. `src/main.rs:46` sees `raw_args[1] == "add"` → jumps directly to `cmd_add::run_add(&paths, &raw_args[2..])` **without ever invoking `clap`**.
6. `cmd_add::run_add` validates every domain via `domain::validate_domain("reddit.com")`.
7. Appends `"reddit.com"`, sorts `cfg.domains`, atomically saves `/etc/gauntlet/config.toml` (`0600`).
8. Updates `/var/lib/gauntlet/state.json` (`0644`), sees `state.in_window == true`, calls `dns::reload_if_active` (regenerates `/etc/gauntlet/dnsmasq.conf` and restarts `gauntlet-dnsmasq.service`), and logs `domain_added` to `/var/log/gauntlet.log`.
9. Within ~50ms, `reddit.com` and `old.reddit.com` resolve to `0.0.0.0`.

### 5.4 What Happens During `sudo gauntlet import hosts.txt` & `gauntlet export` (`src/cmd_transfer.rs`)
- **`import`:**
  1. Verifies root privileges and initialized config.
  2. Checks `fs::metadata`: rejects non-regular files (like `/dev/zero` or directories) and files > `10 MiB` (`MAX_IMPORT_BYTES`) before reading into RAM.
  3. `parse_blocklist` strips `#` comments (full-line and inline), strips hosts-file sink IPs (`0.0.0.0`, `127.0.0.1`, `::`, `::1`), ignores standard loopback hostnames (`localhost`, `localhost.localdomain`, `broadcasthost`, `ip6-localhost`, etc.), runs `domain::validate_domain` on every remaining token (safely skipping invalid entries and counting them), and deduplicates in a `BTreeSet`.
  4. Merges additively into `cfg.domains` (never removes existing rules), saves atomically, reloads DNS if active, logs `domain_imported`.
- **`export`:**
  1. Runs **without `sudo`** by reading world-readable `state.json`.
  2. Writes sorted, deduplicated domains (one per line) to `gauntlet-blocklist.txt` by default (or the user's custom path).

---

## 6. Real Bugs Encountered & Engineering Lessons

These are actual defects caught during live Ubuntu 24.04 KVM VM testing and fixed in this codebase:

1. **`dnsmasq` `-C` argument handling (`src/dns.rs:193`, `packaging/systemd/gauntlet-dnsmasq.service`):**
   - *Bug:* Early unit/test invocation didn't bind `--conf-file=` / `-C <path>` cleanly, causing `gauntlet-dnsmasq.service` to exit immediately on Ubuntu 24.04.
   - *Lesson:* Always pass `--conf-file=/etc/gauntlet/dnsmasq.conf` explicitly in systemd `ExecStart`, and always validate with `dnsmasq --test -C <path>` before restarting.
2. **`systemd-resolved` teardown ordering (`src/dns.rs:268-290`):**
   - *Bug:* Restarting `systemd-resolved` while `/etc/resolv.conf` still contained Gauntlet's static `nameserver 127.0.0.1` caused `systemd-resolved` to treat it as a foreign unmanaged file and skip stub resolution.
   - *Lesson:* Teardown must be the strict mirror of setup: restore `/etc/resolv.conf` symlink **first**, stop `gauntlet-dnsmasq`, *then* delete the drop-in and restart `systemd-resolved`.
3. **`Type=simple` DNS readiness race (`src/dns.rs:141-152`):**
   - *Bug:* Immediately after `systemctl restart gauntlet-dnsmasq.service` returned 0, a single UDP probe to `127.0.0.1:53` intermittently timed out because `dnsmasq` had not finished binding the socket yet.
   - *Lesson:* `Type=simple` only confirms `execve()` succeeded, not that sockets are listening. Retry with short backoff (5 × 150ms) or use `Type=notify` / socket activation.
4. **`sudo gauntlet init` killing its own parent `sudo` (`src/sudo_window.rs:756-766`):**
   - *Bug:* When `init` immediately activated the 5-minute trial, `terminate_pre_window_root_shells` saw the user's `sudo` parent (`euid=0`, `loginuid=target_uid`, `comm="sudo"`) and killed it mid-command.
   - *Lesson:* Process-killing code must always walk `/proc` up to PID 1 and exempt both `self_pid`'s ancestor chain **and** any concurrent `comm == "gauntlet"` process's ancestors (so the 1-minute timer can't kill an interactive `sudo gauntlet add` either!).
5. **Rust `SIGPIPE` panic in shell pipelines (`src/main.rs:36-38`):**
   - *Bug:* `gauntlet status | grep -q "inside window"` panicked with `Broken pipe (os error 32)`.
   - *Lesson:* Rust's `std` ignores `SIGPIPE` by default; Unix CLIs meant for piping must restore `SIG_DFL`.

---

## 7. Engineering Decisions, Trade-offs & Limitations

| Area | Choice Made | Trade-off / Limitation | Potential Improvement |
|---|---|---|---|
| **Enforcement engine** | 1-minute `systemd` timer (`Type=oneshot`) | Zero idle RAM, survives reboot/sleep cleanly. Trade-off: `block-app` has up to 59s latency between launching a blocked app and termination. | Optional `fanotify` or `cgroup`/netlink proc-connector listener for instant app kills without polling. |
| **Network blocking** | Local DNS (`dnsmasq-base`) + `nftables` (`:53` redirect, `:853` drop) + browser DoH policies | Zero root CA cert, works across all apps, coexists with `ufw`/Docker. Trade-off: cannot block individual URL paths (e.g., YouTube Shorts only), VPNs, Tor, or raw IPs. | Intentionally kept out of v1 — path blocking requires either extensions (bypassable) or HTTPS MITM (security risk). |
| **Storage format** | `config.toml` (TOML) + `state.json` (JSON) | Human-inspectable, zero DB dependency, trivial atomic writes. Trade-off: rewriting entire `config.toml` + `state.json` every minute doesn't scale well past ~50,000+ imported domains. | Store large domain sets in `/etc/gauntlet/domains.list`, keep only `rules_count` in `state.json`, and reload `dnsmasq` only when the list hash changes. |
| **OS target** | Ubuntu Desktop (`apt`/`.deb`, `sudo`/`admin`, `systemd-resolved`) | Tight, VM-verified reliability on one distro. Trade-off: Fedora (`wheel`, SELinux) and Arch (`wheel`, `pacman`) aren't supported yet. | Introduce a `DistroProfile` abstraction (admin groups, SELinux `restorecon`, resolver backend) + `.rpm` / `PKGBUILD` in CI. |
| **Failure mode** | Fail-open on corrupt sudo backup or >60s dead local DNS; fail-closed on input validation | Guarantees Gauntlet won't brick the user's workstation. Trade-off: a persistently crashing `dnsmasq` temporarily drops the block after 60s. | Emit desktop notifications (`notify-send`) on fail-open so the user notices immediately. |
| **Sudoers safety** | Refuse sudo-window if unhandled custom sudoers rules exist | Never breaks custom enterprise/dev sudo configs. Trade-off: cloud-init VMs with `/etc/sudoers.d/90-cloud-init-users` need that rule removed before sudo-window enables. | Documented clearly in `init` output and `gauntlet status`. |

---

## 8. Debugging & Troubleshooting Playbook

| Symptom | First Diagnostic Command | Root Cause to Check | Resolution |
|---|---|---|---|
| **Blocked site still loads in browser** | `gauntlet status` then `curl -I https://<domain>` | 1. Browser still open from before `init` (policy not loaded yet).<br/>2. Flatpak/uncovered browser.<br/>3. VPN or HTTP/3 QUIC connection cached.<br/>4. `dns_fail_open` active. | Restart browser; check `Browsers` line in `gauntlet status`; verify `dig <domain> @127.0.0.1` returns `0.0.0.0`. |
| **Internet broke during a window** | `gauntlet status` | `gauntlet-dnsmasq` crashed or upstream `/run/systemd/resolve/resolv.conf` empty (e.g., captive portal). | Wait 60s for automatic fail-open (`RESOLVER_FAIL_OPEN_SECS`); check `systemctl status gauntlet-dnsmasq` and `journalctl -u gauntlet-enforce.service` after unlock. |
| **`sudo` wasn't locked during window** | `gauntlet status` | Look at `Sudo window: off — ...`: unhandled user rule in `/etc/sudoers.d/` or primary `sudo-backup.json` failed SHA-256 verification. | Inspect `sudo_window_disabled_reason`; remove unhandled custom rule and re-run `sudo gauntlet init`. |
| **Timer stopped / stale `last_tick`** | `gauntlet status` + `systemctl status gauntlet-enforce.timer` | Timer disabled or failed service tick. | `sudo systemctl enable --now gauntlet-enforce.timer` (outside window) and check `journalctl -u gauntlet-enforce.service -n 50`. |
| **Emergency lockout recovery** | Boot GRUB → Recovery Mode → root shell | Bug or disk corruption left `99-gauntlet` or stripped groups behind. | `mount -o remount,rw /` (if read-only) → run `gauntlet recover` (uses verified `sudo-backup.json` or `last-good` fallback, restores groups, removes `99-gauntlet`, clears `nftables` & DNS). |

---

## 9. Core Concepts Mastery Checklist

Before considering yourself fluent in everything this project touches, make sure you can explain each of these from scratch on a whiteboard:

- [ ] **Linux identity model:** `ruid` vs `euid` vs supplementary groups vs `/proc/<pid>/loginuid`, and why `gpasswd -d` alone doesn't revoke `sudo` in an already-open shell.
- [ ] **`sudoers` evaluation:** Why last-match-wins makes `99-gauntlet` override `%sudo`, why `!ALL` must come *before* `/usr/bin/gauntlet add *`, and why `sudoers` globs require binary-level pre-`clap` argument validation.
- [ ] **POSIX atomicity:** Why `temp -> chmod -> fsync -> rename` in the same directory prevents truncation, partial reads, permission races, and symlink target clobbering.
- [ ] **Ubuntu DNS stack:** `systemd-resolved` stub listener (`127.0.0.53`) vs `/run/systemd/resolve/resolv.conf`, why `DNSStubListener=no` beats stopping `systemd-resolved`, and why `/etc/resolv.conf` must be restored *before* restarting `systemd-resolved`.
- [ ] **RFC 1035 & DoH/DoT:** Anatomy of a UDP DNS query packet, how `address=/domain/#` differs from `address=/use-application-dns.net/`, and why port 853 (DoT) can be dropped in `nftables` while DoH (port 443) requires browser policies + endpoint blocking.
- [ ] **`nftables` internals:** `inet` family, `output` `nat` vs `filter` hooks, why `meta skuid <nobody>` prevents an infinite DNS loop, and why `table inet gauntlet; delete table inet gauntlet; table inet gauntlet { ... }` is atomic and Docker/`ufw`-safe.
- [ ] **Level-triggered reconciliation:** Why stateless 60s `systemd` ticks + `Persistent=true` outperform edge-triggered schedulers across sleep/reboot.
- [ ] **Fail-open vs fail-closed:** Where Gauntlet fails closed (input validation, `add` gatekeeper, `prerm` removal guard) vs where it fails open (corrupt sudo backup, >60s dead DNS).
- [ ] **Rust systems patterns:** Restoring `SIGPIPE`, `#[cfg(feature = "...")]` compile-time exclusion, `Paths` dependency injection for rootless testing, and `serde(default)` forward compatibility.
- [ ] **Debian packaging:** `dpkg-deb --root-owner-group` and the `preinst`/`postinst`/`prerm`/`postrm` lifecycle during install, upgrade, remove, and purge.

---

## 10. Comprehensive Technical Interview Question Bank

### Architecture & Design

**1. Why didn't you build Gauntlet as a persistent background daemon in Rust?**
> A custom root daemon introduces long-lived state, memory management over weeks of uptime, crash supervision, and manual clock-jump detection across laptop sleep/wake. By using `systemd` (`gauntlet-enforce.timer` with `Persistent=true` and `OnBootSec=5s`) driving a stateless `Type=oneshot` reconciler (`gauntlet enforce`), Linux's init system handles scheduling, boot catch-up, suspend recovery, and logging (`journald`). Each run takes milliseconds, uses zero idle RAM, and converges the system idempotently from `config.toml`.

**2. Why split persistence into `/etc/gauntlet/config.toml` (`0600`) and `/var/lib/gauntlet/state.json` (`0644`)?**
> Classic CQRS-style privilege separation on the filesystem. `config.toml` is authoritative and must be root-only (`0600` in `0700` dir) so the user cannot tamper with schedules or rules. Meanwhile, read commands (`gauntlet status`, `list`, `export`, `schedule show`) shouldn't require `sudo` — especially during an active window when `sudo` is revoked! Having `gauntlet enforce` atomically publish a world-readable `state.json` snapshot (`0644`) lets unprivileged commands inspect live state safely without exposing write access or trusting `state.json` as an enforcement input.

**3. How does your schedule engine handle overnight windows (`22:00-02:00`), adjacent windows (`09:00-12:00` + `12:00-17:00`), and DST transitions?**
> In `src/schedule.rs`, `is_active_at(now)` checks both today's interval and (for overnight windows where `end < start`) whether yesterday's window carried past midnight into today. To compute `next_transition`, `evaluate_schedule` enumerates all window boundary timestamps across `[today - 1, today + 8]`, resolves local wall times via `chrono`'s `Local.from_local_datetime().earliest()` (safe across DST shifts), sorts/deduplicates future boundaries, and selects the first boundary where the aggregate `any_window_active(t)` flips relative to `in_window`. That naturally merges adjacent or overlapping windows so `09:00-12:00` + `12:00-17:00` reports a single transition at `17:00`.

### Linux OS & Security

**4. Removing a user from the `sudo` group via `gpasswd -d` doesn't affect already-open terminal shells. How does Gauntlet close that gap?**
> Already-open processes retain their cached supplementary groups (`gid 27`) in the kernel until re-login. Gauntlet closes this in three layers (`src/sudo_window.rs`):
> 1. Installs `/etc/sudoers.d/99-gauntlet` containing `<user> ALL=(ALL:ALL) !ALL` followed by `<user> ALL=(root) /usr/bin/gauntlet add *`. Because `sudoers` uses last-match-wins and evaluates user rules on every invocation, even an open terminal with cached `sudo` group membership is immediately denied.
> 2. Wipes cached sudo authentication timestamps across `/run/sudo/ts`, `/var/run/sudo/ts`, `/run/sudo-rs/ts`, and `/var/lib/sudo/ts` (by both username and UID).
> 3. Scans `/proc` for already-elevated shells (`euid == 0`, `loginuid == target_uid`, ancestor in `sudo`/`sudo-rs`/`su`/`pkexec`) and terminates them with `SIGTERM` → 250ms → `SIGKILL` — while exempting `gauntlet`'s own ancestor chain and any concurrent `gauntlet` CLI process.

**5. Why is `/usr/bin/gauntlet add *` in `sudoers` dangerous if implemented naively, and how did you secure it?**
> A `sudoers` wildcard (`*`) allows any flags or crafted arguments to be passed to the binary as `root`. Three major exploits exist if you're careless:
> 1. **Pager escape:** Passing `--help` to a `clap` CLI or pager-enabled command can spawn `less` as root, where typing `!sh` yields a root shell. Fix: `src/main.rs:46` intercepts `raw_args[1] == "add"` **before `clap` ever runs**, rejecting every leading `-`.
> 2. **Config injection:** Passing `reddit.com\nscript=/tmp/pwn.sh` could inject arbitrary directives into `dnsmasq.conf` (which runs hooks as root). Fix: `domain::validate_domain` enforces a strict ASCII hostname grammar (`[a-z0-9.-]`, no whitespace/control chars) all-or-nothing, and `render_dnsmasq_conf` re-validates every domain before rendering.
> 3. **Environment variable redirection:** Running `sudo GAUNTLET_CONFIG_DIR=/tmp/fake gauntlet add x.com` could hijack paths. Fix: `Paths::from_env()` ignores all `GAUNTLET_*` overrides whenever `is_root() && !cfg!(feature = "dev-escape")`.

**6. How do you guarantee Gauntlet won't permanently lock a user out of `sudo` if a bug or disk error happens?**
> Four layers of defense:
> 1. **Pre-flight audit (`run_preflight`):** Never touches custom/unhandled `sudoers` configurations.
> 2. **Dual SHA-256 verified backups:** `write_verified_backup` writes both `sudo-backup.json` and `sudo-backup.last-good.json` atomically (`0600`) and re-reads/verifies both. Before *every* window start, `apply_window_start` re-verifies the primary backup's SHA-256 digest — if corrupt or missing, it **fails open** and leaves `sudo` intact.
> 3. **`visudo -cf` staging:** `99-gauntlet` is syntax-checked by `visudo` in a staged file before being atomically renamed into `/etc/sudoers.d/`.
> 4. **Break-glass `gauntlet recover`:** Works from a GRUB recovery root shell even if `config.toml` is deleted, falling back to `sudo-backup.last-good.json` if needed, restoring groups, removing `99-gauntlet`, tearing down firewall/DNS, and disabling the timer.

### Networking

**7. Walk through what happens to a DNS packet from `curl https://old.reddit.com` vs `curl https://1.1.1.1` vs `dig @8.8.8.8 old.reddit.com` during a window.**
> - `curl https://old.reddit.com`: glibc reads `/etc/resolv.conf` (`nameserver 127.0.0.1`), sends UDP query to `gauntlet-dnsmasq`. Rule `address=/reddit.com/#` matches the subdomain and returns `0.0.0.0` (and `::`). `curl` tries connecting to `0.0.0.0:443` and immediately fails with `Connection refused`.
> - `dig @8.8.8.8 old.reddit.com`: bypasses `/etc/resolv.conf` and sends a UDP packet directly to `8.8.8.8:53`. Linux netfilter's `output` `nat` hook (`table inet gauntlet`, chain `dns_redirect`) sees `oifname != "lo"`, `skuid != nobody`, `dport == 53`, and transparently redirects it to local `:53` (`gauntlet-dnsmasq`), which still returns `0.0.0.0`.
> - `curl https://1.1.1.1`: raw IP connection on port 443 without DNS. Gauntlet intentionally does **not** block raw IPs (explicitly documented as out of scope; blocking IP ranges on port 443 would require deep packet inspection or breaking shared CDN IPs).

**8. Why does `table inet gauntlet` exempt `meta skuid <nobody>`? What happens if you remove that single line?**
> `gauntlet-dnsmasq.service` starts as root to bind privileged port 53, then drops privileges to UID `nobody` (65534) via `--user=nobody`. When an allowed domain (e.g., `github.com`) is queried, `gauntlet-dnsmasq` forwards the query upstream over port 53 as UID `nobody`. Without `meta skuid 65534 return`, `dns_redirect` would intercept `dnsmasq`'s own outbound upstream query and redirect it back to `127.0.0.1:53` in an infinite loop — breaking DNS for every allowed site on the internet.

**9. Why disable `systemd-resolved`'s stub listener via a drop-in instead of running `systemctl stop systemd-resolved`?**
> `systemd-resolved` owns two jobs on Ubuntu: (1) listening on `127.0.0.53:53` (the stub listener), and (2) tracking dynamic upstream DNS servers from NetworkManager/DHCP/VPNs and writing them to `/run/systemd/resolve/resolv.conf`. Setting `DNSStubListener=no` disables only job #1 while keeping job #2 alive, so if the user switches Wi-Fi networks mid-window, `gauntlet-dnsmasq` automatically picks up the new upstream resolvers from `/run/systemd/resolve/resolv.conf`.

### Testing, Debugging & Scaling

**10. How do you unit-test a root Linux system tool that edits `/etc/sudoers.d`, `nftables`, and `systemd` without risking your developer machine?**
> Two-tier testing strategy:
> 1. **Rootless deterministic suite (`cargo test --locked` — 38 tests in <0.2s):** Every OS path and external command toggle is injected through `src/paths.rs` (`Paths::for_test(tempdir)`). This tests schedule math, domain validation, atomic file modes, SHA-256 backup tampering, Firefox JSON policy merging, `nftables`/`dnsmasq` rendering, and 60s fail-open state machines without touching real `/etc`.
> 2. **Isolated QEMU/KVM Ubuntu 24.04 VM (`tests/vm/vm.sh`):** Real `.deb` installation, real `visudo`, real `nft`, real `dnsmasq-base`, real `systemd-resolved` ordering, real `sudo` denial, and real `gauntlet recover` are verified inside a disposable KVM VM restored to a `clean-base` snapshot after every run.

**11. If a user imports a 200,000-domain StevenBlack hosts file via `sudo gauntlet import`, what bottlenecks appear and how would you redesign for it?**
> Currently: (1) `cmd_transfer.rs` caps imports at `10 MiB` (`MAX_IMPORT_BYTES`), (2) storing 200k domains inside `config.toml` and copying the entire `Vec<String>` into `state.json` on every 60-second tick causes heavy TOML/JSON serialization churn every minute, and (3) `dnsmasq` parsing 200k `address=/.../#` lines slows restarts.
> **Redesign:** Store domains in a dedicated newline-delimited `/etc/gauntlet/domains.list` (or hashed file), store only `rules_count` + `domains_sha256` in `state.json`, have `gauntlet list`/`export` read a separate `0644` domain list file, and skip regenerating/restarting `gauntlet-dnsmasq` whenever `domains_sha256` hasn't changed.

**12. How would you port Gauntlet cleanly to Fedora and Arch Linux?**
> Three distro-specific differences must be abstracted behind a `DistroProfile` trait:
> 1. **Admin groups:** Ubuntu uses `sudo`/`admin`; Fedora and Arch use `wheel`.
> 2. **Mandatory Access Control (Fedora SELinux):** Writing `/etc/sudoers.d/99-gauntlet`, `/etc/resolv.conf`, or `/etc/systemd/resolved.conf.d/gauntlet.conf` on Fedora requires preserving or restoring SELinux file contexts (`restorecon`) so `sudo` and `systemd-resolved` aren't denied by SELinux policy.
> 3. **Packaging & DNS backend:** Add `.rpm` spec (Fedora) and `PKGBUILD` (Arch) to CI, detect whether `systemd-resolved` or direct `NetworkManager` owns `/etc/resolv.conf`, and add Fedora/Arch cloud-init images to `tests/vm/vm.sh` for live verification.
