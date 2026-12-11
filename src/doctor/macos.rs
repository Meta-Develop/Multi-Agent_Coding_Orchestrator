//! Offline file-policy observations only: no subprocesses, login, or launch qualification.
//! Compiled for tests on every target; only native collection depends on macOS.

use super::{check, one_line, Check, Status};
use crate::host_storage::MacOsRoute;
use crate::process_runner::MACOS_REQUIRED_CONTAINMENT_REFUSAL;

const TOOL_REMEDY: &str = "check the root-owned executable and safe ancestors at a fixed system entry under /opt/homebrew/bin, /usr/local/bin, /usr/bin, or /bin; group/world-writable paths are refused; PATH is not used";
const CONTAINMENT_REMEDY: &str =
    "run the entire workflow on a qualified Linux coordinator until a reviewed Darwin containment backend lands";
const MAX_OBSERVATION_CHARS: usize = 1024;

/// Injectable observations keep evaluation independent of the host and ambient PATH.
struct MacOsObservations {
    arch: String,
    trusted_git: Result<String, String>,
    trusted_gh: Result<String, String>,
}

fn bounded_one_line(value: &str) -> String {
    one_line(
        &value
            .chars()
            .take(MAX_OBSERVATION_CHARS)
            .collect::<String>(),
    )
}

fn tool_check(id: &'static str, observation: &Result<String, String>) -> Check {
    match observation {
        Ok(path) => check(
            id,
            Status::Pass,
            &format!(
                "trusted executable (file policy only): {}",
                bounded_one_line(path)
            ),
            TOOL_REMEDY,
        ),
        Err(error) => check(id, Status::Fail, &bounded_one_line(error), TOOL_REMEDY),
    }
}

fn evaluate(observations: &MacOsObservations) -> MacOsRoute {
    MacOsRoute {
        arch: bounded_one_line(&observations.arch),
        trusted_git: tool_check("trusted_git", &observations.trusted_git),
        trusted_gh: tool_check("trusted_gh", &observations.trusted_gh),
        containment_status: check(
            "containment_status",
            Status::Fail,
            MACOS_REQUIRED_CONTAINMENT_REFUSAL,
            CONTAINMENT_REMEDY,
        ),
        interim_routes: vec![
            check(
                "linux_vm",
                Status::Warn,
                "Linux VM with systemd and cgroup v2; readiness and live containment not checked",
                "run matching Linux mars doctor inside a delegated systemd user service and qualify containment in the VM",
            ),
            check(
                "remote_linux_ssh_trust",
                Status::Warn,
                "--ssh-trust requires a qualified Linux coordinator. The remote Linux executor is a candidate route and still needs qualification",
                "run --ssh-trust from a qualified Linux coordinator and explicitly supply operator trust. Qualify remote Linux containment using docs/qualification/supervised-ssh.md",
            ),
        ],
    }
}

#[cfg(target_os = "macos")]
pub(super) fn collect_native() -> MacOsRoute {
    // Resolve and inspect files through the existing trust policy; never execute git/gh.
    let trusted = |name| {
        crate::merge::resolve_trusted_executable(name)
            .map(|path| path.to_string_lossy().into_owned())
            .map_err(|error| error.to_string())
    };
    evaluate(&MacOsObservations {
        arch: std::env::consts::ARCH.to_owned(),
        trusted_git: trusted("git"),
        trusted_gh: trusted("gh"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::tests::{assert_report_contract, healthy_doctor_snapshot};

    fn healthy_observations(arch: &str) -> MacOsObservations {
        MacOsObservations {
            arch: arch.to_owned(),
            trusted_git: Ok("/usr/bin/git".to_owned()),
            trusted_gh: Ok("/opt/homebrew/Cellar/gh/1/bin/gh".to_owned()),
        }
    }

    fn macos_snapshot(observations: &MacOsObservations) -> crate::doctor::Snapshot {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.macos_route = Some(evaluate(observations));
        snapshot
    }

    fn assert_no_control_characters(value: &serde_json::Value) {
        match value {
            serde_json::Value::String(text) => assert!(
                !text
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
                "unsanitized observation: {text:?}"
            ),
            serde_json::Value::Array(items) => {
                for item in items {
                    assert_no_control_characters(item);
                }
            }
            serde_json::Value::Object(fields) => {
                for value in fields.values() {
                    assert_no_control_characters(value);
                }
            }
            _ => {}
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_collection_reports_darwin_admission_and_architecture() {
        let route = collect_native();
        assert_eq!(route.arch, std::env::consts::ARCH);
        assert_eq!(route.containment_status.status, Status::Fail);
        assert_eq!(
            route.containment_status.reason,
            MACOS_REQUIRED_CONTAINMENT_REFUSAL,
        );
    }

    #[test]
    fn healthy_tools_never_admit_local_macos_writable_runtime() {
        for arch in ["aarch64", "x86_64"] {
            let snapshot = macos_snapshot(&healthy_observations(arch));
            let report = crate::doctor::evaluate(&snapshot);
            assert_report_contract(&report);
            let route = report.storage.observations.macos_route.as_ref().unwrap();
            assert_eq!(route.arch, arch);
            assert_eq!(route.trusted_git.status, Status::Pass);
            assert_eq!(route.trusted_gh.status, Status::Pass);
            assert!(route.trusted_git.reason.contains("file policy only"));
            assert!(route.trusted_gh.reason.contains("file policy only"));
            assert_eq!(route.containment_status.status, Status::Fail);
            assert!(route
                .containment_status
                .reason
                .contains("MacOsHasNoReviewedProfile"));
            assert!(report.has_failures);
            assert_eq!(report.checks[0].status, Status::Fail);
            for expected in [
                arch,
                "trusted git=PASS",
                "trusted gh=PASS",
                "refused before spawn",
            ] {
                assert!(report.checks[0].reason.contains(expected));
            }
            // A tool file-policy success cannot qualify protocols, accounts, or launches.
            assert!(report.checks[6..]
                .iter()
                .all(|row| row.status == Status::Warn));
            for json in [false, true] {
                assert!(crate::doctor::write_report(&snapshot, json, &mut Vec::new()).is_err());
            }
        }
    }

    #[test]
    fn missing_or_untrusted_tools_are_reported_independently() {
        for (git_missing, gh_missing) in [(true, false), (false, true), (true, true)] {
            let mut observations = healthy_observations("aarch64");
            if git_missing {
                observations.trusted_git = Err("no trusted git at fixed system entries".into());
            }
            if gh_missing {
                observations.trusted_gh = Err("gh refused: unsafe owner or mode".into());
            }
            let report = crate::doctor::evaluate(&macos_snapshot(&observations));
            assert_report_contract(&report);
            let route = report.storage.observations.macos_route.as_ref().unwrap();
            for (row, missing) in [
                (&route.trusted_git, git_missing),
                (&route.trusted_gh, gh_missing),
            ] {
                assert_eq!(
                    row.status,
                    if missing { Status::Fail } else { Status::Pass }
                );
                if missing {
                    assert!(row.remedy.contains("root-owned"));
                    assert!(row.remedy.contains("PATH is not used"));
                    assert!(report.checks[0].reason.contains(&row.reason));
                }
            }
            assert_eq!(report.checks[0].status, Status::Fail);
        }
    }

    #[test]
    fn interim_routes_are_guidance_without_live_qualification() {
        let report = crate::doctor::evaluate(&macos_snapshot(&healthy_observations("aarch64")));
        let route = report.storage.observations.macos_route.as_ref().unwrap();
        assert_eq!(
            route
                .interim_routes
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            ["linux_vm", "remote_linux_ssh_trust"]
        );
        assert!(route
            .interim_routes
            .iter()
            .all(|row| row.status == Status::Warn));
        for expected in [
            "Linux VM",
            "systemd",
            "cgroup v2",
            "--ssh-trust",
            "still needs qualification",
        ] {
            assert!(report.checks[0].reason.contains(expected));
        }
        let ssh_route = &route.interim_routes[1];
        assert!(ssh_route.reason.contains("qualified Linux coordinator"));
        assert!(ssh_route.remedy.contains("qualified Linux coordinator"));
        assert!(report.checks[0]
            .remedy
            .contains("entire workflow on a Linux coordinator"));
        assert!(report.checks[0].remedy.contains("reviewed Darwin backend"));
        assert!(report.checks[0]
            .remedy
            .contains("Qualify the Linux route separately"));
    }

    #[test]
    fn macos_schema_v2_and_text_remain_bounded_and_sanitized() {
        let mut observations = healthy_observations("aarch64\n\r\t\0\u{1b}\u{2028}\u{2029}");
        observations.trusted_git = Ok("/usr/bin/git\n\r\t\0\u{1b}".into());
        observations.trusted_gh = Err("unsafe\n\r\t\0\u{1b}\u{2028}\u{2029}".repeat(2048));
        let report = crate::doctor::evaluate(&macos_snapshot(&observations));
        // Checks exact keys, all 11 host IDs, WARN rows 6.., all 10 storage IDs,
        // failure aggregation, and the fixed 24-line text layout on every OS.
        assert_report_contract(&report);
        let json = serde_json::to_value(&report).unwrap();
        assert_no_control_characters(&json);
        assert!(json["storage"]["observations"].get("macos_route").is_some());
        assert!(report.checks[0].reason.contains("\\n"));
        assert!(report.checks[0].reason.len() < 32 * 1024);
        let mut text = Vec::new();
        crate::doctor::render(&report, false, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert_eq!(text.lines().count(), 24);
        for line in text.lines() {
            assert!(!line.chars().any(char::is_control));
        }
    }

    #[test]
    fn linux_snapshot_omits_macos_route_even_if_one_is_injected() {
        let mut snapshot = healthy_doctor_snapshot();
        assert!(snapshot.macos_route.is_none());
        for injected in [false, true] {
            if injected {
                snapshot.macos_route = Some(evaluate(&healthy_observations("aarch64")));
            }
            let report = crate::doctor::evaluate(&snapshot);
            assert_report_contract(&report);
            assert_eq!(report.checks[0].status, Status::Pass);
            assert_eq!(report.checks[0].reason, "Linux");
            assert!(report.storage.observations.macos_route.is_none());
            let json = serde_json::to_value(&report).unwrap();
            assert!(json["storage"]["observations"].get("macos_route").is_none());
        }
    }

    #[test]
    fn other_non_linux_snapshot_omits_macos_route() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        let report = crate::doctor::evaluate(&snapshot);
        assert_report_contract(&report);
        assert_eq!(report.checks[0].reason, "this platform is not Linux");
        let json = serde_json::to_value(&report).unwrap();
        assert!(json["storage"]["observations"].get("macos_route").is_none());
    }
}
