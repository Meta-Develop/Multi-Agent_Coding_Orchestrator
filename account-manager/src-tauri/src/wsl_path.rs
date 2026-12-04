//! Read-only path coordinates resolved within the selected WSL distribution.
use crate::session_client::{capture, failure, SessionError};
use crate::session_routes::{Execution, Identity};
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::time::Duration;

const PATH_TRANSLATOR: &str = include_str!("../../../scripts/workbench-wsl-path.py");

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PathCoordinate {
    pub linux_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_path: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeclaredPathInput {
    Linux(String),
    WindowsLocal {
        normalized: String,
        drive_letter: char,
    },
}

fn clean_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
}

fn linux_path(value: &str) -> bool {
    // Keep readiness's existing Linux path semantics, excluding network roots.
    clean_text(value) && value.starts_with('/') && !value.starts_with("//")
}

fn path_failure(code: &str) -> SessionError {
    let (code, message) = match code {
        "operator_required" => ("operator_required", "Use the existing non-root Linux operator in the selected WSL distribution."),
        "path_inaccessible" => ("path_inaccessible", "The repository path is missing or inaccessible in the selected WSL distribution."),
        "cross_drive_junction" => ("cross_drive_junction", "The repository resolves to a different Windows drive. Select its physical path on the original drive."),
        "unsupported_network_path" => ("unsupported_network_path", "Use an absolute Linux path or a local Windows drive path. Network, UNC and device paths are unsupported."),
        "wslpath_unavailable" => ("wslpath_unavailable", "The selected WSL distribution needs a trusted executable at /usr/bin/wslpath."),
        "invalid_path" => ("invalid_path", "Enter a valid absolute Linux path or local Windows drive path."),
        _ => ("path_translation_failed", "The selected WSL distribution did not return verified repository path coordinates."),
    };
    failure(code, message, false)
}

pub fn parse_declared_repo_input(raw: &str) -> Result<DeclaredPathInput, SessionError> {
    if !clean_text(raw) {
        return Err(path_failure("invalid_path"));
    }
    let local = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let bytes = local.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && b"/\\".contains(&bytes[2])
    {
        let parts: Vec<_> = local[3..]
            .split(['/', '\\'])
            .filter(|p| !p.is_empty())
            .collect();
        if parts.iter().any(|p| matches!(*p, "." | "..")) {
            return Err(path_failure("invalid_path"));
        }
        let drive_letter = char::from(bytes[0].to_ascii_uppercase());
        return Ok(DeclaredPathInput::WindowsLocal {
            normalized: format!("{drive_letter}:\\{}", parts.join("\\")),
            drive_letter,
        });
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(path_failure("unsupported_network_path"));
    }
    if linux_path(raw) {
        return Ok(DeclaredPathInput::Linux(raw.into()));
    }
    if raw.contains("://") {
        return Err(path_failure("unsupported_network_path"));
    }
    Err(path_failure("invalid_path"))
}

pub(crate) fn path_command(command: &mut Command, distribution: &str) {
    command.args([
        "--distribution",
        distribution,
        "--exec",
        "/usr/bin/python3",
        "-I",
        "-c",
        PATH_TRANSLATOR,
    ]);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    version: u8,
    ok: bool,
    result: Option<PathResult>,
    error: Option<PathError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathResult {
    linux_path: String,
    windows_path: Option<String>,
    drive_letter: Option<char>,
    canonical_changed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathError {
    code: String,
}

pub(crate) fn decode_path_response(
    bytes: &[u8],
    exit: Option<i32>,
    expected_drive: Option<char>,
) -> Result<PathCoordinate, SessionError> {
    let invalid = || path_failure("path_translation_failed");
    let wire: Wire = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if wire.version != 1 || wire.ok != wire.result.is_some() || wire.ok != wire.error.is_none() {
        return Err(invalid());
    }
    if let Some(error) = wire.error {
        if exit != Some(1) {
            return Err(invalid());
        }
        return Err(path_failure(&error.code));
    }
    let result = wire.result.ok_or_else(invalid)?;
    if exit != Some(0) || !linux_path(&result.linux_path) {
        return Err(invalid());
    }
    match (&result.windows_path, result.drive_letter) {
        (Some(windows), Some(drive)) => {
            // Guest coordinates must be ordinary local drive paths, never an
            // extended device prefix or a network path disguised as a result.
            let bytes = windows.as_bytes();
            if bytes.len() < 3 || bytes[2] != b'\\' || windows.contains('/') {
                return Err(invalid());
            }
            let DeclaredPathInput::WindowsLocal { drive_letter, .. } =
                parse_declared_repo_input(windows).map_err(|_| invalid())?
            else {
                return Err(invalid());
            };
            if !drive.is_ascii_alphabetic() || !drive_letter.eq_ignore_ascii_case(&drive) {
                return Err(invalid());
            }
            if expected_drive.is_some_and(|expected| !expected.eq_ignore_ascii_case(&drive_letter))
            {
                return Err(path_failure("cross_drive_junction"));
            }
        }
        (None, None) if expected_drive.is_none() && !result.canonical_changed => {}
        _ => return Err(invalid()),
    }
    Ok(PathCoordinate {
        linux_path: result.linux_path,
        windows_path: result.windows_path,
    })
}

pub(crate) fn resolve_repo_path_in_wsl(
    execution: &Execution,
    raw: &str,
) -> Result<PathCoordinate, SessionError> {
    match parse_declared_repo_input(raw)? {
        DeclaredPathInput::Linux(linux) => Ok(PathCoordinate {
            linux_path: linux,
            windows_path: None,
        }),
        DeclaredPathInput::WindowsLocal {
            normalized,
            drive_letter,
        } => {
            let distribution = match &execution.identity {
                Identity::Ssh => {
                    return Err(failure(
                        "unsupported_windows_path",
                        "Local Windows paths require a selected local WSL distribution.",
                        false,
                    ))
                }
                Identity::Wsl { distribution } => distribution,
            };
            let mut command = Command::new(execution.command().get_program());
            path_command(&mut command, distribution);
            let input =
                serde_json::to_vec(&serde_json::json!({"path": normalized, "kind": "windows"}))
                    .map_err(|_| path_failure("invalid_path"))?;
            let output = capture(command, input, Duration::from_secs(15))?;
            decode_path_response(&output.stdout, output.exit, Some(drive_letter))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_local_drives_and_preserves_linux_paths() {
        for (raw, normalized) in [
            (r"i:\projects\project", r"I:\projects\project"),
            ("I:/projects//project/", r"I:\projects\project"),
            (r"\\?\i:\projects\project", r"I:\projects\project"),
            (
                r"I:\作業\project with spaces",
                r"I:\作業\project with spaces",
            ),
            ("i:/", "I:\\"),
            (r"I:\\projects\\project\\", r"I:\projects\project"),
        ] {
            assert_eq!(
                parse_declared_repo_input(raw).unwrap(),
                DeclaredPathInput::WindowsLocal {
                    normalized: normalized.into(),
                    drive_letter: 'I',
                }
            );
        }
        for path in [
            "/",
            "/repo with spaces",
            "/作業/project",
            "/repo/../project",
            "/repo//./project/",
        ] {
            assert_eq!(
                parse_declared_repo_input(path).unwrap(),
                DeclaredPathInput::Linux(path.into())
            );
        }
    }

    #[test]
    fn rejects_network_devices_relative_traversal_and_controls() {
        for path in [
            r"\\server\share\repo",
            "//server/share/repo",
            r"\\?\UNC\server\share",
            r"\\.\disk",
            r"\\?\Volume{123}\repo",
            "file://server/repo",
            r"\\wsl.localhost\Guest\repo",
            r"\\wsl$\Guest\repo",
        ] {
            assert_eq!(
                parse_declared_repo_input(path).unwrap_err().code,
                "unsupported_network_path"
            );
        }
        for path in [
            "",
            "repo",
            "I:repo",
            "I:",
            r"I:\repo\..\other",
            r"I:\.\repo",
            "I:\\repo\0",
            "/repo\r\n",
            "/repo\u{85}",
        ] {
            assert_eq!(
                parse_declared_repo_input(path).unwrap_err().code,
                "invalid_path"
            );
        }
        assert!(parse_declared_repo_input(&format!("/{}", "x".repeat(4096))).is_err());
        assert!(parse_declared_repo_input(&format!("/{}", "x".repeat(4095))).is_ok());
    }

    #[test]
    fn command_uses_only_fixed_python_and_embedded_source() {
        let mut command = Command::new("wsl-transport");
        path_command(&mut command, "Chosen Guest");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "--distribution",
                "Chosen Guest",
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-c",
                PATH_TRANSLATOR,
            ]
        );
    }

    fn response() -> serde_json::Value {
        json!({"version":1,"ok":true,"result":{
            "linux_path":"/custom/i/repo", "windows_path":r"I:\repo", "drive_letter":"I", "canonical_changed":false
        }})
    }

    #[test]
    fn validates_coordinates_and_drive_agreement() {
        let mut value = response();
        let decode = |value: &serde_json::Value, drive| {
            decode_path_response(&serde_json::to_vec(value).unwrap(), Some(0), drive)
        };
        assert_eq!(
            decode(&value, Some('i')).unwrap().windows_path.as_deref(),
            Some(r"I:\repo")
        );
        assert_eq!(
            decode(&value, Some('J')).unwrap_err().code,
            "cross_drive_junction"
        );
        for path in [
            r"\\server\share",
            r"\\wsl.localhost\Guest\repo",
            r"\\wsl$\Guest\repo",
            r"\\?\I:\repo",
            "I:repo",
            "I:/repo",
            r"I:\repo\..\other",
            "I:\\repo\n",
        ] {
            value["result"]["windows_path"] = json!(path);
            assert!(decode(&value, Some('I')).is_err());
        }
        value = response();
        value["result"]["drive_letter"] = json!("J");
        assert!(decode(&value, Some('I')).is_err());
        value["result"]["windows_path"] = json!(null);
        value["result"]["drive_letter"] = json!(null);
        assert!(decode(&value, Some('I')).is_err());
        assert_eq!(decode(&value, None).unwrap().windows_path, None);
    }

    #[test]
    fn rejects_malformed_envelopes_exits_and_linux_paths() {
        for exit in [None, Some(1), Some(2), Some(255)] {
            assert!(decode_path_response(
                &serde_json::to_vec(&response()).unwrap(),
                exit,
                Some('I')
            )
            .is_err());
        }
        for bytes in [b"".as_slice(), b"not json", b"{}", b"[]"] {
            assert!(decode_path_response(bytes, Some(0), None).is_err());
        }
        for (pointer, forged) in [
            ("/version", json!(2)),
            ("/ok", json!(false)),
            ("/error", json!({"code":"invalid_path"})),
            ("/extra", json!(true)),
            ("/result/extra", json!(true)),
            ("/result/linux_path", json!("relative")),
            ("/result/linux_path", json!("//server/repo")),
            ("/result/linux_path", json!("/repo\0")),
            (
                "/result/linux_path",
                json!(format!("/{}", "x".repeat(4096))),
            ),
            ("/result/drive_letter", json!("II")),
            ("/result/canonical_changed", json!(null)),
        ] {
            let mut value = response();
            // Index assignment also covers fields absent in the valid envelope.
            let keys: Vec<_> = pointer.trim_start_matches('/').split('/').collect();
            let mut target = &mut value;
            for key in &keys[..keys.len() - 1] {
                target = &mut target[*key];
            }
            target[keys[keys.len() - 1]] = forged;
            assert!(
                decode_path_response(&serde_json::to_vec(&value).unwrap(), Some(0), Some('I'))
                    .is_err(),
                "{pointer}"
            );
        }
    }

    #[test]
    fn projects_only_fixed_error_messages() {
        for code in [
            "operator_required",
            "path_inaccessible",
            "cross_drive_junction",
            "unsupported_network_path",
            "wslpath_unavailable",
            "invalid_path",
            "PRIVATE",
        ] {
            let value = json!({"version":1,"ok":false,"error":{"code":code}});
            let bytes = serde_json::to_vec(&value).unwrap();
            let error = decode_path_response(&bytes, Some(1), Some('I')).unwrap_err();
            assert_eq!(
                error.code,
                if code == "PRIVATE" {
                    "path_translation_failed"
                } else {
                    code
                }
            );
            assert!(!error.message.contains("PRIVATE"));
            assert!(!error.ambiguous);
            for exit in [Some(0), Some(2), None] {
                assert_eq!(
                    decode_path_response(&bytes, exit, None).unwrap_err().code,
                    "path_translation_failed"
                );
            }
            let mut forged = value;
            forged["error"]["message"] = json!("PRIVATE");
            assert_eq!(
                decode_path_response(&serde_json::to_vec(&forged).unwrap(), Some(1), None)
                    .unwrap_err()
                    .code,
                "path_translation_failed"
            );
        }
    }
}
