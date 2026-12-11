use super::*;
use std::cell::RefCell;

const TABLE: &str = "  NAME              STATE           VERSION\n* Ubuntu            Running         2\n  Other Distro      Stopped         2\n";
const VERSION: &str = env!("CARGO_PKG_VERSION");

struct FakeProbe {
    table: Result<String, String>,
    running: Result<String, String>,
    guest: Result<String, String>,
    calls: RefCell<Vec<Observation>>,
}

impl WslDoctorProbe for FakeProbe {
    fn observe(&self, observation: &Observation) -> Result<String, String> {
        self.calls.borrow_mut().push(observation.clone());
        match observation {
            Observation::Distributions => self.table.clone(),
            Observation::Running => self.running.clone(),
            Observation::Guest(_) => self.guest.clone(),
        }
    }
}

fn ready_json() -> serde_json::Value {
    serde_json::json!({
        "systemd": true, "cgroup_v2": true, "delegated_cgroup": true,
        "helpers_available": [true, true, true, true, true, true, true],
        "runtime_directory": "/run/user/1000",
        "mars": {"path": "/usr/local/bin/mars", "version": VERSION, "source_revision": FIXTURE_REVISION},
        "codex": "/usr/bin/codex"
    })
}

fn probe(json: serde_json::Value) -> FakeProbe {
    FakeProbe {
        table: Ok(TABLE.into()),
        running: Ok("Ubuntu\n".into()),
        guest: Ok(json.to_string()),
        calls: RefCell::new(Vec::new()),
    }
}

fn row<'a>(rows: &'a [Check], id: &str) -> &'a Check {
    rows.iter().find(|row| row.id == id).unwrap()
}

fn evaluate_probe(probe: &FakeProbe) -> Vec<Check> {
    evaluate_route(probe).checks
}

fn evaluate_route(probe: &FakeProbe) -> crate::host_storage::WslRoute {
    evaluate_windows_wsl_route(&collect(probe, None), &fixture_build(VERSION))
}

#[test]
fn ready_wsl2_has_build_parity_and_requires_launch_and_login_qualification() {
    let probe = probe(ready_json());
    let rows = evaluate_probe(&probe);
    for id in [
        "wsl_distribution",
        "wsl_systemd",
        "wsl_cgroup_v2",
        "wsl_delegated_cgroup",
        "wsl_containment_helpers",
        "wsl_runtime_directory",
        "wsl_mars_version",
        "wsl_runtime_executable",
    ] {
        assert_eq!(row(&rows, id).status, Status::Pass, "{id}");
    }
    assert!(rows.iter().all(|row| row.status != Status::Fail));
    assert_eq!(row(&rows, "wsl_authentication").status, Status::Warn);
    assert!(row(&rows, "wsl_authentication")
        .reason
        .contains("separate from native Windows"));
    assert_eq!(row(&rows, "wsl_live_qualification").status, Status::Warn);
    assert!(row(&rows, "wsl_live_qualification")
        .reason
        .contains("/init.scope"));
    assert_eq!(
        *probe.calls.borrow(),
        [
            Observation::Distributions,
            Observation::Running,
            Observation::Guest("Ubuntu".into())
        ]
    );
}

#[test]
fn same_package_version_cannot_hide_a_different_or_unstructured_build() {
    for (revision, message) in [
        (
            serde_json::json!("fedcba9876543210fedcba9876543210fedcba98"),
            "clean source revisions differ",
        ),
        (
            serde_json::Value::Null,
            "valid clean structured build identity",
        ),
        (
            serde_json::json!("not-a-revision"),
            "valid clean structured build identity",
        ),
    ] {
        let mut json = ready_json();
        json["mars"]["source_revision"] = revision;
        let route = evaluate_route(&probe(json));
        assert_eq!(route.version_parity.status, Status::Fail);
        assert!(route.version_parity.reason.contains(message));
    }
}

#[test]
fn native_build_parity_requires_a_known_clean_identity() {
    let snapshot = collect(&probe(ready_json()), None);
    for (state, revision) in [("dirty", FIXTURE_REVISION), ("unknown", "")] {
        let native = crate::build_identity::resolve_recorded_identity(VERSION, revision, state);
        let route = evaluate_windows_wsl_route(&snapshot, &native);
        assert_eq!(route.version_parity.status, Status::Fail, "{state}");
        assert!(route
            .version_parity
            .reason
            .contains("launcher requires one"));
    }
}

#[test]
fn login_metadata_is_actionable_without_claiming_active_authentication() {
    for (status, reason) in [
        ("private_marker_present", "metadata is present"),
        ("private_marker_missing", "a keyring or CAM may be in use"),
        ("home_missing", "home path is missing"),
        ("unverified", "check CODEX_HOME placement and ownership"),
    ] {
        let mut json = ready_json();
        json["codex_login"] = status.into();
        let route = evaluate_route(&probe(json));
        assert_eq!(route.login_separation.status, Status::Warn);
        assert!(route.login_separation.reason.contains(reason));
        assert!(route.login_separation.reason.contains("provider validity"));
    }
}

#[test]
fn missing_wsl_stopped_unknown_and_wsl1_never_invoke_guest_or_start_a_distro() {
    for (table, running) in [
        (
            Err("system wsl.exe is unavailable".into()),
            Ok("Ubuntu\n".into()),
        ),
        (Ok(String::new()), Ok("Ubuntu\n".into())),
        (Ok(TABLE.into()), Ok(String::new())),
        (Ok(TABLE.into()), Err("running-state probe failed".into())),
        (
            Ok(TABLE.replace("Running         2", "Running         1")),
            Ok("Ubuntu\n".into()),
        ),
    ] {
        let mut probe = probe(ready_json());
        probe.table = table;
        probe.running = running;
        let rows = evaluate_probe(&probe);
        assert_eq!(row(&rows, "wsl_distribution").status, Status::Fail);
        assert!(probe
            .calls
            .borrow()
            .iter()
            .all(|call| !matches!(call, Observation::Guest(_))));
        assert_eq!(row(&rows, "wsl_systemd").status, Status::Warn);
    }
}

#[test]
fn explicit_distro_overrides_default_and_missing_selection_does_not_fall_back() {
    let mut probe = probe(ready_json());
    probe.running = Ok("Other Distro\n".into());
    let snapshot = collect(&probe, Some("Other Distro"));
    assert_eq!(snapshot.distribution.unwrap().name, "Other Distro");
    assert_eq!(
        probe.calls.borrow().last(),
        Some(&Observation::Guest("Other Distro".into()))
    );
    for name in ["Missing", "", "--install", "Ubuntu\nOther"] {
        probe.calls.borrow_mut().clear();
        assert!(collect(&probe, Some(name)).distribution.is_err());
        assert!(probe
            .calls
            .borrow()
            .iter()
            .all(|call| !matches!(call, Observation::Guest(_))));
    }
}

#[test]
fn ambiguous_default_distribution_does_not_invoke_a_guest() {
    let mut probe = probe(ready_json());
    probe.table = Ok(TABLE.replace("  Other Distro", "* Other Distro"));
    let snapshot = collect(&probe, None);
    assert!(snapshot.distribution.unwrap_err().contains("ambiguous"));
    assert_eq!(*probe.calls.borrow(), [Observation::Distributions]);
}

#[test]
fn absent_systemd_or_delegated_cgroup_is_a_blocker_with_setup_remedy() {
    for (key, id) in [
        ("systemd", "wsl_systemd"),
        ("delegated_cgroup", "wsl_delegated_cgroup"),
    ] {
        let mut json = ready_json();
        json[key] = false.into();
        let rows = evaluate_probe(&probe(json));
        assert_eq!(row(&rows, id).status, Status::Fail);
        assert!(row(&rows, id).remedy.contains("mars-wsl-setup.ps1"));
    }
}

#[test]
fn missing_mars_unknown_version_and_version_mismatch_fail_clearly() {
    for version in [serde_json::json!("999.0.0"), serde_json::Value::Null] {
        let mut json = ready_json();
        json["mars"]["version"] = version;
        let rows = evaluate_probe(&probe(json));
        let check = row(&rows, "wsl_mars_version");
        assert_eq!(check.status, Status::Fail);
        assert!(check.reason.contains(&format!("native version={VERSION}")));
    }
    let mut json = ready_json();
    json["mars"] = serde_json::Value::Null;
    let rows = evaluate_probe(&probe(json));
    assert_eq!(row(&rows, "wsl_mars_version").status, Status::Fail);
    assert!(row(&rows, "wsl_mars_version")
        .reason
        .contains("binary missing"));
}

#[test]
fn missing_codex_and_guest_transport_or_json_failures_are_blockers() {
    let mut json = ready_json();
    json["codex"] = serde_json::Value::Null;
    let rows = evaluate_probe(&probe(json));
    assert_eq!(row(&rows, "wsl_runtime_executable").status, Status::Fail);
    for guest in [
        Err("guest probe timed out".into()),
        Ok("invalid JSON".into()),
        Ok("{}".into()),
    ] {
        let mut probe = probe(ready_json());
        probe.guest = guest;
        let rows = evaluate_probe(&probe);
        assert_eq!(row(&rows, "wsl_guest_probe").status, Status::Fail);
        assert_eq!(row(&rows, "wsl_mars_version").status, Status::Warn);
    }
}

#[test]
fn localized_lists_and_utf16_with_or_without_bom_are_supported() {
    let text =
        "  名前                状態       バージョン\r\n* Ubuntu 日本語       実行中     2\r\n";
    for bom in [false, true] {
        let mut bytes = if bom { vec![0xff, 0xfe] } else { Vec::new() };
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let parsed = distributions(&decode_output(&bytes).unwrap()).unwrap();
        assert_eq!(
            parsed,
            [Distribution {
                name: "Ubuntu 日本語".into(),
                version: 2,
                default: true
            }]
        );
    }
    assert_eq!(decode_output(text.as_bytes()).unwrap(), text);
    assert!(decode_output(&[0xff]).is_err());
    assert!(decode_output(&[0xff, 0xfe, 0]).is_err());
    assert!(decode_output(&[0xff, 0xfe, 0, 0xd8]).is_err());
}

#[test]
fn readonly_probe_plan_uses_no_shell_profiles_setup_login_or_mutation() {
    assert_eq!(
        Observation::Distributions.arguments(),
        ["--list", "--verbose"]
    );
    assert_eq!(
        Observation::Running.arguments(),
        ["--list", "--running", "--quiet"]
    );
    let args = Observation::Guest("A Distro; literal".into()).arguments();
    assert_eq!(
        &args[..9],
        [
            "--distribution",
            "A Distro; literal",
            "--cd",
            "/",
            "--exec",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-c"
        ]
    );
    assert_eq!(args[9], GUEST_READ_ONLY);
    for forbidden in [
        "sudo",
        "--install",
        "--shutdown",
        "--terminate",
        "loginctl",
        "write_text",
        "mkdir",
        "systemctl start",
    ] {
        assert!(!GUEST_READ_ONLY.contains(forbidden), "{forbidden}");
    }
    assert!(GUEST_READ_ONLY.contains("open(path, 'r')"));
    assert!(GUEST_READ_ONLY.contains("stdin=subprocess.DEVNULL"));
    // The temp inventory excludes credential names before stat/open.
    assert!(GUEST_READ_ONLY.contains("'auth.json', 'credentials', 'credentials.json'"));
    // Inspect the native transport without ever executing it, on every target.
    let native = include_str!("native.rs");
    assert!(native.contains(".creation_flags(CREATE_NO_WINDOW)"));
    assert!(native.contains("const CREATE_NO_WINDOW: u32 = 0x0800_0000"));
    assert!(native.contains(".stdin(Stdio::null())"));
    assert!(native.contains(".args(observation.arguments())"));
    assert!(native.contains("TIMEOUT"));
    let probe = probe(ready_json());
    let before = (
        probe.table.clone(),
        probe.running.clone(),
        probe.guest.clone(),
    );
    let snapshot = collect(&probe, None);
    let build = fixture_build(VERSION);
    let first = serde_json::to_vec(&evaluate_windows_wsl_route(&snapshot, &build)).unwrap();
    assert_eq!(
        first,
        serde_json::to_vec(&evaluate_windows_wsl_route(&snapshot, &build)).unwrap()
    );
    assert_eq!(
        before,
        (
            probe.table.clone(),
            probe.running.clone(),
            probe.guest.clone()
        )
    );
    assert_eq!(
        probe.calls.borrow().len(),
        3,
        "evaluation never invokes a probe"
    );
}

#[test]
fn windows_diagnostics_preserve_json_fields_and_failures_propagate_to_exit() {
    use super::super::{
        evaluate,
        tests::{assert_report_contract, healthy_doctor_snapshot},
        write_report,
    };
    let mut snapshot = healthy_doctor_snapshot();
    let linux = serde_json::to_value(evaluate(&snapshot)).unwrap();
    snapshot.windows_wsl = Some(evaluate_route(&probe(ready_json())));
    assert_eq!(
        serde_json::to_value(evaluate(&snapshot)).unwrap(),
        linux,
        "Linux must ignore Windows observations"
    );
    assert_report_contract(&evaluate(&snapshot));
    snapshot.linux = false;
    snapshot.runtime_executable = Err("native runtime unavailable".into());
    let mut output = Vec::new();
    write_report(&snapshot, true, &mut output).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(json["schema_version"], 2);
    assert_eq!(json["scope"], linux["scope"]);
    assert_eq!(
        json.as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "checks",
            "has_failures",
            "schema_version",
            "scope",
            "storage"
        ]
    );
    assert_report_contract(&evaluate(&snapshot));
    let route = &json["storage"]["observations"]["wsl_route"];
    assert_eq!(route["distro"], "Ubuntu");
    assert_eq!(route["version_parity"]["status"], "PASS");
    assert_eq!(route["systemd"], true);
    assert_eq!(route["cgroup_v2"], true);
    assert_eq!(route["guest_mars"], "/usr/local/bin/mars");
    assert_eq!(route["guest_codex"], "/usr/bin/codex");
    assert_eq!(route["login_separation"]["status"], "WARN");
    assert_eq!(route["checks"].as_array().unwrap().len(), 10);
    for index in [2, 3, 4, 5] {
        assert_eq!(json["checks"][index]["status"], "PASS");
    }
    for current in json["checks"].as_array().unwrap() {
        assert_eq!(
            current
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["id", "reason", "remedy", "status"]
        );
    }
    assert_eq!(json["has_failures"], false);
    assert_eq!(json["checks"][0]["status"], "WARN");
    assert!(json["checks"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("WSL2"));
    assert!(json["checks"][0]["reason"]
        .as_str()
        .unwrap()
        .contains(VERSION));
    assert!(json["checks"][7]["reason"]
        .as_str()
        .unwrap()
        .contains("/init.scope"));
    assert!(json["checks"][7]["remedy"]
        .as_str()
        .unwrap()
        .contains("delegated systemd user service"));
    assert!(json["checks"][8]["reason"]
        .as_str()
        .unwrap()
        .contains("separate from native Windows"));
    assert!(json["checks"][8]["remedy"]
        .as_str()
        .unwrap()
        .contains("authenticate"));
    let mut bad = ready_json();
    bad["mars"]["version"] = "999.0.0".into();
    snapshot.windows_wsl = Some(evaluate_route(&probe(bad)));
    assert_report_contract(&evaluate(&snapshot));
    for json in [false, true] {
        assert!(write_report(&snapshot, json, &mut Vec::new()).is_err());
    }
}

#[test]
fn windows_guest_failures_update_existing_rows_and_keep_the_full_report_contract() {
    use super::super::{
        evaluate,
        tests::{assert_report_contract, healthy_doctor_snapshot},
    };

    for (key, value, index) in [
        ("codex", serde_json::Value::Null, 2),
        (
            "helpers_available",
            serde_json::json!([false, true, true, true, true, true, true]),
            3,
        ),
        ("delegated_cgroup", false.into(), 4),
        ("runtime_directory", serde_json::Value::Null, 5),
        ("systemd", false.into(), 0),
        ("cgroup_v2", false.into(), 0),
    ] {
        let mut json = ready_json();
        json[key] = value;
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.windows_wsl = Some(evaluate_route(&probe(json)));
        let report = evaluate(&snapshot);
        assert_report_contract(&report);
        assert!(report.has_failures);
        assert_eq!(report.checks[index].status, Status::Fail, "{key}");
        assert!(
            report.checks[index].remedy.contains("WSL2")
                || report.checks[index].remedy.contains("mars-wsl-setup.ps1")
        );
    }

    for guest in [
        Err("guest probe timed out".into()),
        Ok("invalid JSON".into()),
    ] {
        let mut probe = probe(ready_json());
        probe.guest = guest;
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.windows_wsl = Some(evaluate_route(&probe));
        let report = evaluate(&snapshot);
        assert_report_contract(&report);
        assert_eq!(report.checks[0].status, Status::Fail);
        assert!(report.checks[2..6]
            .iter()
            .all(|row| row.status == Status::Warn));
        assert!(report
            .storage
            .observations
            .wsl_route
            .as_ref()
            .unwrap()
            .checks
            .iter()
            .any(|row| row.id == "wsl_guest_probe" && row.status == Status::Fail));
    }

    let mut unavailable = probe(ready_json());
    unavailable.table = Err("system wsl.exe is unavailable".into());
    let mut snapshot = healthy_doctor_snapshot();
    snapshot.linux = false;
    snapshot.windows_wsl = Some(evaluate_route(&unavailable));
    let report = evaluate(&snapshot);
    assert_report_contract(&report);
    assert_eq!(report.checks[0].status, Status::Fail);
    assert!(report.checks[0].reason.contains("wsl.exe is unavailable"));
    assert_eq!(*unavailable.calls.borrow(), [Observation::Distributions]);
}

#[test]
fn guest_file_policy_accepts_only_root_owned_sticky_non_world_writable_store() {
    // Execute the actual trusted() definition against an entirely virtual filesystem.
    // No WSL, Nix installation, permissions changes, or real guest files are needed.
    const FIXTURE: &str = r#"
import pathlib, stat, sys, types
namespace = {}
exec(sys.argv[1].split('\nuid = os.getuid()', 1)[0], namespace)
nodes = {path: types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
         for path in ('/', '/nix', '/nix/store', '/nix/store/package', '/nix/store/package/bin')}
target = '/nix/store/package/bin/codex'
nodes[target] = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o555)
class FixturePath(pathlib.PurePosixPath):
    def lstat(self):
        return nodes[str(self)]
namespace['pathlib'] = types.SimpleNamespace(Path=FixturePath)
namespace['os'] = types.SimpleNamespace(listxattr=lambda path: [])
trusted = namespace['trusted']
for uid, kind, mode, expected in (
    (0, stat.S_IFDIR, 0o1775, target),
    (0, stat.S_IFDIR, 0o775, None),
    (0, stat.S_IFDIR, 0o1777, None),
    (1000, stat.S_IFDIR, 0o1775, None),
    (0, stat.S_IFREG, 0o1775, None),
):
    nodes['/nix/store'] = types.SimpleNamespace(st_uid=uid, st_mode=kind | mode)
    assert trusted(target, owners=(0, 1000)) == expected, (uid, kind, oct(mode))
# Sticky directories must not relax the executable's own file policy.
nodes['/nix/store'] = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o1775)
for mode in (0o775, 0o1775, 0o1777):
    nodes[target] = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | mode)
    assert trusted(target) is None, oct(mode)
"#;
    let mut command = std::process::Command::new(if cfg!(windows) { "python" } else { "python3" });
    command
        .args(["-I", "-B", "-c", FIXTURE, GUEST_READ_ONLY])
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let output = command
        .output()
        .expect("Python 3 is required for the offline guest-policy fixture");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn wsl_diagnostic_text_escapes_controls() {
    let mut json = ready_json();
    json["mars"]["version"] = "bad\n\t\u{1b}".into();
    let rows = evaluate_probe(&probe(json));
    assert!(row(&rows, "wsl_mars_version")
        .reason
        .contains("bad\\n\\t\\u{1b}"));
    assert!(rows
        .iter()
        .all(|row| !row.reason.chars().any(char::is_control)));
}
