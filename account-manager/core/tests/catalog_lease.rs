//! Exercise the production rendezvous, rather than the unit-fixture override.
#![cfg(unix)]

use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use coding_agent_manager_lib::account_authority::ModelCatalogLease;
use coding_agent_manager_lib::error::Error;

const CHILD_ENV: &str = "CAM_CATALOG_LEASE_TEST_CHILD";

#[test]
fn catalog_lease_child() {
    let Some(mode) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let data = std::env::var_os("CAM_TEST_DATA").unwrap();
    let result = if mode == "refresh" {
        ModelCatalogLease::for_refresh(Path::new(&data))
    } else {
        ModelCatalogLease::for_supervise(Path::new(&data))
    };
    if std::env::var_os("CAM_TEST_EXPECT_BUSY").is_some() {
        assert!(matches!(result, Err(Error::AccountAuthorityBusy { .. })));
        return;
    }
    let _lease = result.unwrap();
    if let Some(ready) = std::env::var_os("CAM_TEST_READY") {
        fs::write(ready, b"ready").unwrap();
        let mut byte = [0];
        // EOF releases the holder when the parent closes its pipe.
        std::io::stdin().read_exact(&mut byte).unwrap_err();
    }
}

struct Holder(Child);

impl Drop for Holder {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn child(root: &Path, configuration: &str, mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "catalog_lease_child", "--nocapture"])
        .env(CHILD_ENV, mode)
        .env("HOME", root.join(configuration).join("home"))
        .env("XDG_DATA_HOME", root.join(configuration).join("xdg"))
        .env("TMPDIR", root.join(configuration).join("tmp"))
        .env("CAM_TEST_DATA", root.join(configuration).join("accounts"))
        .env_remove("CAM_TEST_READY")
        .env_remove("CAM_TEST_EXPECT_BUSY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    command
}

#[test]
fn different_home_and_data_environments_still_exclude_refresh_across_processes() {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root = root.path().canonicalize().unwrap();
    for (index, held_mode, probe_mode) in [(0, "supervise", "refresh"), (1, "refresh", "supervise")]
    {
        let ready = root.join(format!("ready-{index}"));
        let mut holder_command = child(&root, "first", held_mode);
        holder_command
            .env("CAM_TEST_READY", &ready)
            .stdin(Stdio::piped());
        let mut holder = Holder(holder_command.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(
                holder.0.try_wait().unwrap().is_none(),
                "lease holder exited before ready"
            );
            assert!(
                Instant::now() < deadline,
                "lease holder readiness timed out"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let output = child(&root, "second", probe_mode)
            .env("CAM_TEST_EXPECT_BUSY", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        drop(holder.0.stdin.take());
        assert!(holder.0.wait().unwrap().success());
        let output = child(&root, "second", probe_mode).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
