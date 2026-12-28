use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn init_sandbox(root: &Path) {
    fs::create_dir_all(root.join("run/systemd/system")).unwrap();
    fs::create_dir_all(root.join("run/systemd/resolve")).unwrap();
    fs::create_dir_all(root.join("etc/sudoers.d")).unwrap();
    fs::write(
        root.join("etc/sudoers"),
        "root ALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
    )
    .unwrap();
    fs::write(root.join("etc/group"), "root:x:0:\nsudo:x:27:testuser\n").unwrap();
    fs::write(
        root.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/bash\ntestuser:x:1000:1000::/home/testuser:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
    )
    .unwrap();
    fs::write(
        root.join("run/systemd/resolve/resolv.conf"),
        "nameserver 1.1.1.1\n",
    )
    .unwrap();
    symlink(
        "../run/systemd/resolve/stub-resolv.conf",
        root.join("etc/resolv.conf"),
    )
    .unwrap();
}

fn gauntlet_cmd(root: &Path, now: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gauntlet"));
    cmd.env("GAUNTLET_CONFIG_DIR", root.join("etc/gauntlet"))
        .env("GAUNTLET_STATE_DIR", root.join("var/lib/gauntlet"))
        .env("GAUNTLET_SYSTEMD_DIR", root.join("etc/systemd/system"))
        .env("GAUNTLET_SYSTEMD_RUN_DIR", root.join("run/systemd/system"))
        .env("GAUNTLET_SUDOERS_FILE", root.join("etc/sudoers"))
        .env("GAUNTLET_SUDOERS_D_DIR", root.join("etc/sudoers.d"))
        .env("GAUNTLET_GROUP_FILE", root.join("etc/group"))
        .env("GAUNTLET_PASSWD_FILE", root.join("etc/passwd"))
        .env("GAUNTLET_RESOLV_CONF", root.join("etc/resolv.conf"))
        .env(
            "GAUNTLET_RESOLVED_CONF_D",
            root.join("etc/systemd/resolved.conf.d"),
        )
        .env(
            "GAUNTLET_UPSTREAM_RESOLV",
            root.join("run/systemd/resolve/resolv.conf"),
        )
        .env("GAUNTLET_POLICY_ROOT", root)
        .env("GAUNTLET_LOG_FILE", root.join("var/log/gauntlet.log"))
        .env("GAUNTLET_NO_SYSTEMCTL", "1")
        .env("GAUNTLET_NO_SUDO_CMDS", "1")
        .env("GAUNTLET_NO_DNS_CMDS", "1")
        .env("GAUNTLET_NO_NFT_CMDS", "1")
        .env("GAUNTLET_NOW", now)
        .env("NO_COLOR", "1")
        .env("USER", "testuser")
        .env_remove("SUDO_USER");
    cmd
}

fn run_ok(root: &Path, now: &str, args: &[&str]) -> String {
    let out = gauntlet_cmd(root, now).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "expected success for {:?}\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_err(root: &Path, now: &str, args: &[&str]) -> Output {
    let out = gauntlet_cmd(root, now).args(args).output().unwrap();
    assert!(
        !out.status.success(),
        "expected failure for {:?}\nstdout: {}",
        args,
        String::from_utf8_lossy(&out.stdout)
    );
    out
}

#[test]
fn v1_1_block_app_enable_disable_root_lock_and_log_lifecycle() {
    let dir = tempdir().unwrap();
    init_sandbox(dir.path());

    // 1. Init with --no-trial and --lock-root
    run_ok(
        dir.path(),
        "2026-06-01 08:30:00",
        &["init", "--no-trial", "--lock-root"],
    );

    // 2. block-app rejects protected processes & invalid names, accepts valid apps
    let bad = run_err(dir.path(), "2026-06-01 08:30:00", &["block-app", "systemd"]);
    assert!(String::from_utf8_lossy(&bad.stderr).contains("protected system process"));

    run_ok(
        dir.path(),
        "2026-06-01 08:30:00",
        &["block-app", "Firefox", "steam"],
    );
    run_ok(dir.path(), "2026-06-01 08:30:00", &["add", "reddit.com"]);

    let list_out = run_ok(dir.path(), "2026-06-01 08:30:00", &["list"]);
    assert!(list_out.contains("reddit.com"), "{list_out}");
    assert!(list_out.contains("firefox"), "{list_out}");
    assert!(list_out.contains("steam"), "{list_out}");

    // 3. Set schedule & enter window
    run_ok(
        dir.path(),
        "2026-06-01 08:30:00",
        &["schedule", "set", "mon-fri", "09:00-17:00"],
    );
    run_ok(dir.path(), "2026-06-01 09:00:00", &["enforce"]);

    let st_in = run_ok(dir.path(), "2026-06-01 09:00:05", &["status"]);
    assert!(st_in.contains("1 domain(s), 2 program(s)"), "{st_in}");
    assert!(st_in.contains("Root lock:   on (active"), "{st_in}");
    assert!(dir.path().join("etc/gauntlet/root-lock-backup.json").exists());

    // During window: disable, unblock-app, and root-lock changes MUST be denied
    let dis_err = run_err(dir.path(), "2026-06-01 09:01:00", &["disable"]);
    assert!(String::from_utf8_lossy(&dis_err.stderr).contains("Cannot disable Gauntlet"));

    let unblk_err = run_err(
        dir.path(),
        "2026-06-01 09:01:00",
        &["unblock-app", "firefox"],
    );
    assert!(String::from_utf8_lossy(&unblk_err.stderr).contains("Cannot unblock firefox"));

    let rl_err = run_err(dir.path(), "2026-06-01 09:01:00", &["root-lock", "off"]);
    assert!(String::from_utf8_lossy(&rl_err.stderr).contains("Cannot change root-account lock"));

    // 4. Exit window -> root-lock marker removed, disable/unblock-app now work
    run_ok(dir.path(), "2026-06-01 17:00:00", &["enforce"]);
    assert!(!dir.path().join("etc/gauntlet/root-lock-backup.json").exists());

    run_ok(dir.path(), "2026-06-01 17:01:00", &["unblock-app", "steam"]);
    let list2 = run_ok(dir.path(), "2026-06-01 17:01:00", &["list"]);
    assert!(!list2.contains("steam"), "{list2}");
    assert!(list2.contains("firefox"), "{list2}");

    // 5. Disable outside window -> even at next day 09:00, window does NOT activate!
    run_ok(dir.path(), "2026-06-01 17:02:00", &["disable"]);
    run_ok(dir.path(), "2026-06-02 09:30:00", &["enforce"]);
    let st_dis = run_ok(dir.path(), "2026-06-02 09:30:05", &["status"]);
    assert!(st_dis.contains("disabled"), "{st_dis}");
    assert!(!dir.path().join("etc/sudoers.d/99-gauntlet").exists());
    assert!(!dir.path().join("etc/gauntlet/gauntlet.nft").exists());

    // Re-enable outside window (18:00)
    run_ok(dir.path(), "2026-06-02 18:00:00", &["enable"]);
    let st_en = run_ok(dir.path(), "2026-06-02 18:00:05", &["status"]);
    assert!(st_en.contains("outside window"), "{st_en}");

    // 6. Verify root-only log file (`0600`) and `gauntlet log` output
    let log_path = dir.path().join("var/log/gauntlet.log");
    assert_eq!(fs::metadata(&log_path).unwrap().mode() & 0o777, 0o600);
    let log_out = run_ok(dir.path(), "2026-06-02 18:00:05", &["log", "-n", "50"]);
    assert!(log_out.contains("initialized"), "{log_out}");
    assert!(log_out.contains("block_app_added"), "{log_out}");
    assert!(log_out.contains("window_entered"), "{log_out}");
    assert!(log_out.contains("window_exited"), "{log_out}");
    assert!(log_out.contains("disabled"), "{log_out}");
    assert!(log_out.contains("enabled"), "{log_out}");

    // 7. Uninstall removes log file cleanly too
    run_ok(dir.path(), "2026-06-02 18:01:00", &["uninstall"]);
    assert!(!log_path.exists());
}
