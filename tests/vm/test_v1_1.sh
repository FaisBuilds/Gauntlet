#!/usr/bin/env bash
# Live Ubuntu VM verification script for v1.1 features:
#   - Program blocking (`gauntlet block-app` / `unblock-app`)
#   - Root-only auto-pruned event log (`gauntlet log`)
#   - Pause / resume (`gauntlet disable` / `gauntlet enable`)
#   - Optional root-account lock during windows (`gauntlet root-lock on`)
# Run INSIDE the Ubuntu VM (never on the host!).
set -euo pipefail

if [[ "$(systemd-detect-virt || true)" == "none" ]]; then
    echo "REFUSING TO RUN ON BARE-METAL HOST. Run this script inside an Ubuntu VM." >&2
    exit 1
fi

SUDO() { echo tester | sudo -S "$@" 2>/dev/null; }
BIN="${1:-/tmp/gauntlet}"

echo "=== 1. Install binary and dependencies ==="
SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq
SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsmasq-base nftables >/dev/null
SUDO install -m 0755 "$BIN" /usr/bin/gauntlet

echo "=== 2. Set temporary root password to test optional root-account lock ==="
SUDO bash -c 'echo "root:rootpass123" | chpasswd'
SUDO passwd -S root | tee /tmp/root_pre.txt
awk '{exit ($2 == "P" ? 0 : 1)}' /tmp/root_pre.txt

echo "=== 3. Init (--no-trial --lock-root), block dummy app ==="
SUDO gauntlet init --no-trial --lock-root
cp /bin/sleep /tmp/gauntlet-dummy-app
chmod +x /tmp/gauntlet-dummy-app
SUDO gauntlet block-app gauntlet-dummy-app
gauntlet list | grep -q "gauntlet-dummy-app"

# Start the dummy user process BEFORE the window
/tmp/gauntlet-dummy-app 300 &
APP_PID=$!
sleep 0.5
test -d "/proc/$APP_PID"
echo "Started dummy user app PID=$APP_PID"

echo "=== 4. Enter a 2-minute real window ==="
while (( $(date +%S | sed "s/^0//") > 40 )); do sleep 1; done
START_HM="$(date -d "+1 minute" +%H:%M)"
END_HM="$(date -d "+3 minutes" +%H:%M)"
echo "Now: $(date +%H:%M:%S) | Window: ${START_HM}-${END_HM}"
SUDO gauntlet schedule set daily "${START_HM}-${END_HM}"

DEADLINE=$((SECONDS + 90))
while (( SECONDS < DEADLINE )); do
    if gauntlet status | grep -q "inside window"; then
        break
    fi
    sleep 2
done
echo "=== 5. Inside window ($(date +%H:%M:%S)) ==="
gauntlet status
gauntlet status | grep -q "Root lock:   on (active"

echo "=== 6. Verify blocked app was killed during window ==="
sleep 1
if test -d "/proc/$APP_PID"; then
    echo "FAIL: blocked app PID $APP_PID is still running!" >&2
    exit 1
fi
echo "V1_1_BLOCK_APP_KILLED_PASS"

echo "=== 7. Verify disable & unblock-app refused during window ==="
if gauntlet disable >/dev/null 2>&1; then
    echo "FAIL: gauntlet disable succeeded during window!" >&2
    exit 1
fi
if gauntlet unblock-app gauntlet-dummy-app >/dev/null 2>&1; then
    echo "FAIL: gauntlet unblock-app succeeded during window!" >&2
    exit 1
fi
echo "V1_1_MID_WINDOW_REFUSALS_PASS"

echo "=== 8. Verify optional root-account lock denied su during window ==="
if python3 - <<'PY'
import os, pty, select, sys, time
pid, master = pty.fork()
if pid == 0:
    os.execvp("su", ["su", "-c", "id", "root"])
buf = b""
sent = False
deadline = time.time() + 5
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.5)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not sent and b"password" in buf.lower():
            os.write(master, b"rootpass123\n")
            sent = True
_, status = os.waitpid(pid, 0)
os.close(master)
sys.exit(os.waitstatus_to_exitcode(status))
PY
then
    echo "FAIL: su to root succeeded while root-lock was active!" >&2
    exit 1
fi
echo "V1_1_ROOT_LOCK_SU_DENIED_PASS"

echo "=== 9. Wait for window end (${END_HM}) and verify root unlocked + log + disable/enable ==="
DEADLINE=$((SECONDS + 180))
while (( SECONDS < DEADLINE )); do
    if gauntlet status | grep -q "outside window"; then
        break
    fi
    sleep 2
done
echo "Now: $(date +%H:%M:%S)"
gauntlet status

# Verify root account password was restored automatically!
SUDO passwd -S root | tee /tmp/root_post.txt
awk '{exit ($2 == "P" ? 0 : 1)}' /tmp/root_post.txt
echo "V1_1_ROOT_UNLOCKED_ON_EXIT_PASS"

# Verify root-only log file permissions and contents
SUDO stat -c "%a %U:%G %n" /var/log/gauntlet.log
[[ "$(SUDO stat -c '%a' /var/log/gauntlet.log)" == "600" ]]
! cat /var/log/gauntlet.log 2>/dev/null
SUDO gauntlet log -n 30 | tee /tmp/gauntlet_log.out
grep -q "window_entered" /tmp/gauntlet_log.out
grep -q "app_blocked" /tmp/gauntlet_log.out
grep -q "gauntlet-dummy-app" /tmp/gauntlet_log.out
grep -q "window_exited" /tmp/gauntlet_log.out
grep -q "root_unlocked" /tmp/gauntlet_log.out
echo "V1_1_LOG_VERIFIED_PASS"

# Verify disable pauses future windows and enable resumes
SUDO gauntlet disable
SUDO gauntlet schedule set daily 00:00-24:00
SUDO gauntlet enforce
gauntlet status | grep -q "disabled"
SUDO id | grep -q "uid=0(root)"
CUR_HR="$(date +%H)"
if [[ "$CUR_HR" == "03" ]]; then SCHED="05:00-06:00"; else SCHED="03:00-04:00"; fi
SUDO gauntlet schedule set daily "$SCHED"
SUDO gauntlet enable
gauntlet status | grep -q "outside window"
echo "V1_1_ENABLE_DISABLE_PASS"

# Verify uninstall cleans /var/log/gauntlet.log too
SUDO gauntlet uninstall
test ! -e /var/log/gauntlet.log
echo "V1_1_ALL_VM_PASS"
