use anyhow::{Context, Result};
use git2::Repository;
use multi_agent_runtime_system::agent_lifecycle::{AgentLaunchMetadata, AgentRegistry};
use serde_json::Value;
use std::{
    path::Path,
    process::{Child, Command},
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mars");

struct SleepChild(Child);

impl SleepChild {
    fn spawn() -> Result<Self> {
        let program = [
            "/run/current-system/sw/bin/sleep",
            "/usr/bin/sleep",
            "/bin/sleep",
        ]
        .into_iter()
        .map(Path::new)
        .find(|path| path.is_file())
        .context("sleep executable")?;
        Ok(Self(
            Command::new(program)
                .arg("60")
                .spawn()
                .context("spawn sleep")?,
        ))
    }
}

impl Drop for SleepChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn agents_list_and_stop_json_surface_registered_process() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    Repository::init(temp.path()).context("init repository")?;
    let registry = AgentRegistry::open(temp.path())?;
    let mut child = SleepChild::spawn()?;
    let pid = child.0.id();
    registry.register(
        &AgentLaunchMetadata::new(temp.path(), "worker", "cli-run", "cli-task")?,
        pid,
        vec!["sleep".to_string(), "60".to_string()],
    )?;

    let list = Command::new(BIN)
        .args([
            "agents",
            "list",
            "--repo",
            temp.path().to_str().context("repo path utf8")?,
            "--run-id",
            "cli-run",
            "--json",
        ])
        .output()
        .context("run agents list")?;
    assert!(
        list.status.success(),
        "agents list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let listed: Value = serde_json::from_slice(&list.stdout).context("parse agents list JSON")?;
    assert_eq!(listed["observed_coordination_depth"], 1);
    assert_eq!(listed["agents"][0]["pid"], pid);
    assert_eq!(listed["agents"][0]["role"], "worker");
    assert_eq!(listed["agents"][0]["run_id"], "cli-run");
    assert_eq!(listed["agents"][0]["task_id"], "cli-task");
    assert_eq!(listed["agents"][0]["observed_depth"], 0);
    assert!(listed["agents"][0].get("parent").is_none());

    let stop = Command::new(BIN)
        .args([
            "agents",
            "stop",
            &pid.to_string(),
            "--repo",
            temp.path().to_str().context("repo path utf8")?,
            "--wait-seconds",
            "1",
            "--json",
        ])
        .output()
        .context("run agents stop")?;
    assert!(
        stop.status.success(),
        "agents stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let stopped: Value = serde_json::from_slice(&stop.stdout).context("parse agents stop JSON")?;
    assert_eq!(stopped["stopped"][0]["process"]["pid"], pid);
    assert_eq!(stopped["stopped"][0]["outcome"], "terminated");
    assert!(!child.0.wait().context("wait stopped child")?.success());
    Ok(())
}

#[test]
fn agents_list_json_exposes_parent_linkage() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    Repository::init(temp.path()).context("init repository")?;
    let registry = AgentRegistry::open(temp.path())?;
    let mut child = SleepChild::spawn()?;
    let pid = child.0.id();
    registry.register(
        &AgentLaunchMetadata::new(temp.path(), "worker", "cli-run", "cli-task")?
            .with_parent("cli-parent")?,
        pid,
        vec!["sleep".to_string(), "60".to_string()],
    )?;

    let list = Command::new(BIN)
        .args([
            "agents",
            "list",
            "--repo",
            temp.path().to_str().context("repo path utf8")?,
            "--run-id",
            "cli-run",
            "--json",
        ])
        .output()
        .context("run agents list")?;
    assert!(
        list.status.success(),
        "agents list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let listed: Value = serde_json::from_slice(&list.stdout).context("parse agents list JSON")?;
    assert_eq!(listed["observed_coordination_depth"], 2);
    assert_eq!(listed["agents"][0]["pid"], pid);
    assert_eq!(listed["agents"][0]["parent"], "cli-parent");
    assert_eq!(listed["agents"][0]["observed_depth"], 1);
    let _ = child.0.kill();
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn agents_list_and_stop_route_retained_and_primary_registries() -> Result<()> {
    let temp = TempDir::new()?;
    Repository::init(temp.path())?;
    let registry = AgentRegistry::open(temp.path())?;
    let retained = registry.repo().join(".maco/agents");
    let primary = registry.registry_path();
    let primary_dir = primary.parent().context("primary registry directory")?;
    let retained_child = SleepChild::spawn()?;
    let next_retained_child = SleepChild::spawn()?;
    let run_id = "shared-run";
    let register = |child: &SleepChild, run_id, task_id| {
        registry.register(
            &AgentLaunchMetadata::new(registry.repo(), "worker", run_id, task_id)?,
            child.0.id(),
            vec!["sleep".into(), "60".into()],
        )
    };
    let retained_record = register(&retained_child, run_id, "retained-task")?;
    let next = register(&next_retained_child, run_id, "shared-task")?;
    std::fs::create_dir(retained.parent().context("retained registry parent")?)?;
    std::fs::rename(primary_dir, &retained)?;
    let retained_state = retained.join("registry.json");
    let before = std::fs::read(&retained_state)?;

    let repo = registry.repo().to_str().context("repo path utf8")?;
    let agents = |args: &[&str]| {
        Command::new(BIN)
            .arg("agents")
            .args(args)
            .args(["--repo", repo, "--json"])
            .output()
    };
    let json = |args: &[&str]| -> Result<Value> {
        let output = agents(args)?;
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let listed = json(&["list", "--run-id", run_id])?;
    let agents_in_run = listed["agents"].as_array().context("agent array")?;
    assert_eq!(agents_in_run.len(), 2);
    for pid in [retained_record.pid, next.pid] {
        assert!(agents_in_run.iter().any(|entry| entry["pid"] == pid));
    }
    assert_eq!(std::fs::read(&retained_state)?, before);
    assert!(!primary_dir.exists());

    let primary_child = SleepChild::spawn()?;
    let primary_record = register(&primary_child, run_id, "shared-task")?;
    let unrelated_child = SleepChild::spawn()?;
    let unrelated_record = register(&unrelated_child, "other-run", "other-task")?;
    let primary_before = std::fs::read(&primary)?;
    let listed = json(&["list", "--run-id", run_id])?;
    assert_eq!(listed["agents"].as_array().context("agent array")?.len(), 3);

    let ambiguous = agents(&["stop", "shared-task", "--wait-seconds", "1"])?;
    assert!(!ambiguous.status.success());
    let reason = String::from_utf8_lossy(&ambiguous.stderr);
    assert!(reason.contains("ambiguous"));
    for pid in [primary_record.pid, next.pid] {
        assert!(reason.contains(&format!("pid={pid}")));
    }
    assert_eq!(std::fs::read(&primary)?, primary_before);
    assert_eq!(std::fs::read(&retained_state)?, before);

    let stopped = json(&["stop", "retained-task", "--wait-seconds", "1"])?;
    assert_eq!(stopped["stopped"][0]["process"]["pid"], retained_record.pid);
    assert_eq!(stopped["stopped"][0]["outcome"], "terminated");
    assert_eq!(std::fs::read(&primary)?, primary_before);
    let retained_after: Value = serde_json::from_slice(&std::fs::read(&retained_state)?)?;
    assert_eq!(retained_after["processes"], serde_json::json!([&next]));

    let stopped = json(&["stop", "--all", "--run-id", run_id, "--wait-seconds", "1"])?;
    let entries = stopped["stopped"].as_array().context("stop entries")?;
    assert_eq!(entries.len(), 2);
    for pid in [primary_record.pid, next.pid] {
        assert!(entries
            .iter()
            .any(|entry| { entry["process"]["pid"] == pid && entry["outcome"] == "terminated" }));
    }
    let listed = json(&["list"])?;
    assert_eq!(listed["agents"].as_array().context("agent array")?.len(), 1);
    assert_eq!(listed["agents"][0]["pid"], unrelated_record.pid);
    Ok(())
}
