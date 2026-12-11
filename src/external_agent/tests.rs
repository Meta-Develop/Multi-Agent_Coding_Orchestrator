use super::*;

#[cfg(unix)]
#[path = "tests/claude_identity.rs"]
pub(crate) mod claude_identity;

thread_local! {
    static GROK_PREFLIGHT_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn run_grok_preflight_hook() {
    GROK_PREFLIGHT_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the exact installed Cursor pin and delegated user-systemd containment"]
fn cursor_managed_actual_pinned_import_is_preconfined_and_parent_acked() -> Result<()> {
    const DEFAULT_ROOT: &str = "/nix/store/cfyqr2wp1rs4wmjqvm10fckkb3n566z0-cursor-cli-0-unstable-2026-04-08/share/cursor-agent";
    const MARKER: &str = "MARS_CURSOR_PINNED_IMPORT_GATE1_PASS";
    let root = PathBuf::from(
        std::env::var_os("MARS_CURSOR_PINNED_ROOT_FOR_TEST")
            .unwrap_or_else(|| OsString::from(DEFAULT_ROOT)),
    );
    let node = root.join("node");
    let temp = tempfile::tempdir()?;
    let bridge_path = temp.path().join("managed_bridge.cjs");
    let gate_path = temp.path().join("gate.cjs");
    fs::write(
        &bridge_path,
        include_bytes!("../runtime_adapter/cursor/managed_bridge.cjs"),
    )?;
    fs::write(
        &gate_path,
        format!(
            r#""use strict";
const bridge = require(process.argv[2]);
const root = process.argv[3];
const calls = [];
const operation = new AbortController();
const deny = (name) => (..._args) => {{ calls.push(name); throw new Error(`unexpected parent call ${{name}}`); }};
const parent = {{
  operationSignal: operation.signal,
  operationDeadlineUnixMillis: Date.now() + 10000,
  createSharedServices: deny("createSharedServices"),
  createSessionResources: deny("createSessionResources"),
  authorizeResourceAction: deny("authorizeResourceAction"),
  executeResourceAction: deny("executeResourceAction"),
  admitRpcAttempt: deny("admitRpcAttempt"),
  authorizeAction: deny("authorizeAction"),
  captureRawEvent: deny("captureRawEvent"),
  completeRpcAttempt: deny("completeRpcAttempt"),
}};
process.argv = [process.execPath, `${{root}}/index.js`, "acp"];
const installed = bridge.installPinnedCursorBridge({{ root, parent }});
setImmediate(() => {{
  const binding = installed.binding;
  if (calls.length !== 0 || binding.primaryAuthorityEnabled !== false ||
      binding.originalFactoriesInvoked.sharedServices !== false ||
      binding.originalFactoriesInvoked.sessionResources !== false ||
      installed.activeAttemptCount() !== 0 || installed.pendingCompletionCount() !== 0) {{
    throw new Error("providerless pinned import crossed an authority boundary");
  }}
  process.stdout.write("{MARKER}\n");
  process.exit(0);
}});
"#
        ),
    )?;
    let output = crate::process_runner::run_process(
        ProcessSpec::direct(
            "Cursor providerless pinned import gate",
            &node,
            [
                gate_path.into_os_string(),
                bridge_path.into_os_string(),
                root.as_os_str().to_os_string(),
            ],
            temp.path(),
            64 * 1024,
        )
        .with_stdin(StdinMode::Null)
        .with_private_runtime_home(true)
        .with_timeout(Some(Duration::from_secs(15)))
        .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::from([
            ("LANG".to_string(), "C.UTF-8".to_string()),
            ("LC_ALL".to_string(), "C.UTF-8".to_string()),
            ("NO_COLOR".to_string(), "1".to_string()),
            ("TERM".to_string(), "dumb".to_string()),
        ])))
        .with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(
                StrictOfflineWorkspaceProfile::read_only(temp.path())
                    .with_visible_read_only_root(&root),
            ),
        ),
    )?;
    assert!(
        output.status.is_some_and(|status| status.success()),
        "{output:?}"
    );
    assert!(output.safety_evidence_verified(), "{output:?}");
    assert!(output.process_tree.is_verified_empty(), "{output:?}");
    let stdout = std::str::from_utf8(output.stdout.as_bytes())?;
    assert_eq!(stdout.matches(MARKER).count(), 1, "{stdout}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cursor_providerless_offline_uds_profile_is_exact_and_rejects_foreign_endpoints() -> Result<()> {
    fn property<'a>(properties: &'a [String], name: &str) -> Result<&'a str> {
        let prefix = format!("--property={name}=");
        let values = properties
            .iter()
            .filter_map(|argument| argument.strip_prefix(&prefix))
            .collect::<Vec<_>>();
        if values.len() != 1 {
            bail!("expected one {name} property, observed {values:?}");
        }
        Ok(values[0])
    }

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("child");
    let hidden = temp.path().join("primary");
    fs::create_dir_all(&workspace)?;
    fs::create_dir_all(&hidden)?;
    let profile =
        crate::process_runner::CursorProviderlessOfflineUdsProfile::read_write(&workspace)
            .with_hidden_root(&hidden);
    let properties =
        crate::process_runner::cursor_providerless_offline_uds_systemd_properties_for_test(
            profile,
            Path::new("/nix/store/mars-cursor-fixture/bin/node"),
            &workspace,
        )?;
    assert_eq!(property(&properties, "PrivateNetwork")?, "yes");
    assert_eq!(property(&properties, "RestrictAddressFamilies")?, "AF_UNIX");
    assert_eq!(property(&properties, "TemporaryFileSystem")?, "/:ro");
    let filter = property(&properties, "SystemCallFilter")?;
    let denied = filter
        .trim_start_matches('~')
        .split_whitespace()
        .collect::<BTreeSet<_>>();
    assert!(!denied.contains("socket"));
    assert!(!denied.contains("connect"));
    for syscall in ["bind", "listen", "accept", "socketpair", "socketcall"] {
        assert!(denied.contains(syscall), "missing {syscall}: {filter}");
    }
    let bind_paths = properties
        .iter()
        .filter_map(|argument| argument.strip_prefix("--property=BindPaths="))
        .map(str::to_string)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        bind_paths,
        BTreeSet::from([
            workspace.to_string_lossy().into_owned(),
            "/run/user/1000/mars-test-runtime".to_string(),
        ])
    );
    let read_only_bindings = properties
        .iter()
        .filter_map(|argument| argument.strip_prefix("--property=BindReadOnlyPaths="))
        .collect::<BTreeSet<_>>();
    assert_eq!(read_only_bindings, BTreeSet::from(["/nix/store"]));
    assert!(!properties
        .iter()
        .any(|argument| argument.contains("AF_INET") || argument.contains("AF_INET6")));
    assert!(properties.iter().any(|argument| {
        argument == &format!("--property=InaccessiblePaths=-{}", hidden.display())
    }));

    crate::process_runner::verify_cursor_providerless_offline_uds_network_for_test(
        "yes", "AF_UNIX",
    )?;
    assert!(
        crate::process_runner::verify_cursor_providerless_offline_uds_network_for_test(
            "yes",
            "AF_UNIX AF_INET",
        )
        .is_err()
    );
    assert!(
        crate::process_runner::verify_cursor_providerless_offline_uds_network_for_test(
            "no", "AF_UNIX",
        )
        .is_err()
    );
    crate::process_runner::verify_cursor_providerless_offline_uds_filter_for_test(filter)?;
    let missing_socketpair = filter
        .split_whitespace()
        .filter(|token| token.trim_start_matches('~') != "socketpair")
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        crate::process_runner::verify_cursor_providerless_offline_uds_filter_for_test(
            &missing_socketpair,
        )
        .is_err()
    );
    let denied_socket = format!("{filter} socket");
    assert!(
        crate::process_runner::verify_cursor_providerless_offline_uds_filter_for_test(
            &denied_socket,
        )
        .is_err()
    );

    let foreign_socket = workspace.join("foreign.sock");
    let _foreign_listener = std::os::unix::net::UnixListener::bind(&foreign_socket)?;
    let error = crate::process_runner::cursor_providerless_offline_uds_systemd_properties_for_test(
        crate::process_runner::CursorProviderlessOfflineUdsProfile::read_write(&workspace),
        Path::new("/nix/store/mars-cursor-fixture/bin/node"),
        &workspace,
    )
    .expect_err("foreign workspace socket must refuse before launch");
    assert!(
        error.to_string().contains("socket, FIFO, or device node"),
        "{error}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cursor_managed_bootstrap_argv_roundtrips_utf8_and_escaped_controls() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let source = "aé🙂z\n\t\0\"\\";
    let vendor = vec!["acp".to_string()];
    let argv = cursor_managed_bootstrap_argv(source, vendor.clone())?;
    assert_eq!(argv.len(), 6);
    assert_eq!(argv[0], "-e");
    assert_eq!(argv[2], "--");
    assert_eq!(argv[5], vendor[0].as_str());
    for argument in &argv {
        let bytes = argument.as_os_str().as_bytes();
        assert!(!bytes.is_empty());
        assert!(bytes.len() <= 64 * 1024);
        assert!(!bytes.iter().any(u8::is_ascii_control));
    }
    let first: String = serde_json::from_str(argv[3].to_str().context("first source operand")?)?;
    let second: String = serde_json::from_str(argv[4].to_str().context("second source operand")?)?;
    assert_eq!(first + &second, source);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the exact installed Cursor pin and delegated user-systemd containment"]
fn cursor_managed_worker_writes_only_assigned_path_and_runs_parent_owned_check() -> Result<()> {
    const DEFAULT_ROOT: &str = "/nix/store/cfyqr2wp1rs4wmjqvm10fckkb3n566z0-cursor-cli-0-unstable-2026-04-08/share/cursor-agent";
    const MARKER: &str = "MARS_CURSOR_PROVIDERLESS_GATE2_PASS";
    const ASSIGNED: &str = "assigned.txt";
    const EXPECTED: &str = "managed Cursor providerless qualification\n";

    let root = PathBuf::from(
        std::env::var_os("MARS_CURSOR_PINNED_ROOT_FOR_TEST")
            .unwrap_or_else(|| OsString::from(DEFAULT_ROOT)),
    );
    let prefix = root
        .parent()
        .and_then(Path::parent)
        .context("pinned Cursor fixture root has no package prefix")?;
    let selected_program = prefix.join("bin/cursor-agent");
    let install = crate::runtime_adapter::cursor_managed_parent::CursorManagedInstall::bind(
        &selected_program,
    )?;

    let temp = tempfile::tempdir()?;
    let primary = temp.path().join("primary");
    let child = temp.path().join("child");
    let repository = git2::Repository::init(&primary)?;
    let mut local = git2::Config::open(&repository.commondir().join("config"))?;
    local.set_str("user.name", "Fixture Owner")?;
    local.set_str("user.email", "fixture@example.invalid")?;
    fs::write(primary.join(ASSIGNED), "before\n")?;
    fs::write(primary.join("sibling.txt"), "sibling\n")?;
    let mut index = repository.index()?;
    index.add_path(Path::new(ASSIGNED))?;
    index.add_path(Path::new("sibling.txt"))?;
    index.write()?;
    let tree_id = index.write_tree()?;
    let tree = repository.find_tree(tree_id)?;
    let signature = git2::Signature::now("Fixture Owner", "fixture@example.invalid")?;
    repository.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
    drop(tree);
    repository.worktree("child", &child, Some(&git2::WorktreeAddOptions::new()))?;

    let timeout = Duration::from_secs(30);
    let command = ExternalAgentCommand::codex(
        &selected_program,
        &child,
        child.join("prompt.md"),
        child.join("events.jsonl"),
        child.join("result.json"),
        timeout,
    )
    .with_runtime_adapter(
        RuntimeId::Cursor,
        RuntimeAdapterConfig::defaults(RuntimeId::Cursor),
    );
    let argv = cursor_managed_argv(&command, &install)?;
    let main_helper =
        crate::pinned_exec::SourceBoundMainHelper::capture_qualification_environment()?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("Cursor Gate2 deadline overflowed")?;
    let deadline_unix_millis =
        crate::runtime_adapter::cursor_managed_parent::operation_deadline_unix_millis(timeout)?;
    let cancellation = ProcessCancellation::new();
    let mut parent = None;
    let output = crate::process_runner::run_process_cancellable_with_start_gate(
        ProcessSpec::direct(
            "Cursor providerless assigned write and check gate",
            install.node(),
            argv,
            &child,
            256 * 1024,
        )
        .with_stdin(StdinMode::Null)
        .with_private_runtime_home(true)
        .with_private_runtime_cursor_home(true)
        .with_timeout(Some(timeout))
        .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::from([
            ("LANG".to_string(), "C.UTF-8".to_string()),
            ("LC_ALL".to_string(), "C.UTF-8".to_string()),
            ("NO_COLOR".to_string(), "1".to_string()),
            ("TERM".to_string(), "dumb".to_string()),
            (
                "MARS_CURSOR_PINNED_ROOT".to_string(),
                root.to_string_lossy().into_owned(),
            ),
            (
                "MARS_CURSOR_OPERATION_DEADLINE_UNIX_MILLIS".to_string(),
                deadline_unix_millis.to_string(),
            ),
            (
                "MARS_CURSOR_PROVIDERLESS_QUALIFICATION".to_string(),
                "1".to_string(),
            ),
            (
                "MARS_CURSOR_PROVIDERLESS_PATH".to_string(),
                ASSIGNED.to_string(),
            ),
            (
                "MARS_CURSOR_PROVIDERLESS_TEXT_JSON".to_string(),
                serde_json::to_string(EXPECTED)?,
            ),
            (
                "MARS_CURSOR_PROVIDERLESS_WORKSPACE".to_string(),
                child.to_string_lossy().into_owned(),
            ),
        ])))
        .with_side_effect_confinement(
            SideEffectConfinementProfile::CursorProviderlessOfflineUds(
                crate::process_runner::CursorProviderlessOfflineUdsProfile::read_write(&child)
                    .with_hidden_root(&primary),
            ),
        ),
        &cancellation,
        |gate| {
            parent = Some(
                crate::runtime_adapter::cursor_managed_parent::CursorManagedParent::start_providerless_qualification(
                    gate,
                    &child,
                    vec![PathBuf::from(ASSIGNED)],
                    cancellation.clone(),
                    deadline,
                    main_helper.clone(),
                )
                .map_err(|error| error.to_string())?,
            );
            Ok(())
        },
    )?;
    // Record only bounded flags and fixed labels before parent.finish() can refuse.
    let stderr_bytes = output.stderr.as_bytes();
    let diagnostic_bytes = &stderr_bytes[..stderr_bytes.len().min(4096)];
    let diagnostic = String::from_utf8_lossy(diagnostic_bytes);
    let fixed_bootstrap_errors = [
        "pinned webpack bootstrap anchor drifted",
        "pinned CLI entry tail drifted",
        "isolated webpack loader shape drifted",
        "pinned model chunk shape drifted",
        "pinned ACP chunk table shape drifted",
        "pinned Q/Y module factories are unavailable",
        "ACP chunk already has a runtime hook",
        "isolated loader did not install the guarded PW client",
        "shared-services factory lacks the live webpack loader",
        "pinned hO/PW/P3 constructors drifted",
        "parent operation deadline elapsed",
        "Cursor providerless qualification text JSON must encode a string",
        "Cannot find module",
        "Cannot read properties of",
        "is not a function",
        "is not defined",
        "SyntaxError",
        "ENOENT",
        "EACCES",
        "EPERM",
    ];
    let matched_errors: Vec<_> = fixed_bootstrap_errors
        .into_iter()
        .filter(|message| diagnostic.contains(message))
        .collect();
    let bootstrap_refusal = diagnostic
        .lines()
        .find_map(|line| line.strip_prefix("MARS_CURSOR_BOOTSTRAP_REFUSAL "))
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok());
    let known_refusal_codes: BTreeSet<_> =
        include_str!("../runtime_adapter/cursor/managed_bridge.cjs")
            .split('"')
            .filter(|value| {
                value.starts_with("CURSOR_")
                    && value.bytes().all(|byte| {
                        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
                    })
            })
            .collect();
    let bootstrap_code = bootstrap_refusal
        .as_ref()
        .and_then(|value| value.get("code"))
        .and_then(serde_json::Value::as_str)
        .filter(|code| {
            known_refusal_codes.contains(*code)
                || [
                    "MODULE_NOT_FOUND",
                    "ERR_REQUIRE_ESM",
                    "ERR_DLOPEN_FAILED",
                    "ENOENT",
                    "EACCES",
                    "EPERM",
                ]
                .contains(code)
        });
    let bootstrap_class = bootstrap_refusal
        .as_ref()
        .and_then(|value| value.get("name"))
        .and_then(serde_json::Value::as_str)
        .filter(|name| {
            [
                "CursorBridgeRefusal",
                "CursorManagedParentRefusal",
                "Error",
                "TypeError",
                "SyntaxError",
                "unrecognized",
            ]
            .contains(name)
        });
    let bootstrap_message_sha256 = bootstrap_refusal
        .as_ref()
        .and_then(|value| value.get("message_sha256"))
        .and_then(serde_json::Value::as_str)
        .filter(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    eprintln!(
        "MARS_CURSOR_PROVIDERLESS_CHILD_OUTCOME {}",
        serde_json::json!({
            "exit_code": output.status.and_then(|status| status.code()),
            "exit_signal": output.status.and_then(|status| {
                std::os::unix::process::ExitStatusExt::signal(&status)
            }),
            "status_success": output.status.map(|status| status.success()),
            "safety_sensitive_succeeded": output.safety_sensitive_succeeded(),
            "timed_out": output.timed_out,
            "duration_ms": output.duration_ms(),
            "process_tree": output.process_tree,
            "side_effects": output.side_effects,
            "process_error_present": output.process_error.is_some(),
            "stdin_error_present": output.stdin_error.is_some(),
            "stdout_captured_bytes": output.stdout.as_bytes().len(),
            "stdout_truncated": output.stdout.is_truncated(),
            "stderr_captured_bytes": stderr_bytes.len(),
            "stderr_capture_truncated": output.stderr.is_truncated(),
            "stderr_diagnostic_bytes": diagnostic_bytes.len(),
            "stderr_diagnostic_truncated": output.stderr.is_truncated()
                || stderr_bytes.len() > diagnostic_bytes.len(),
            "stderr_diagnostic_sha256": sha256_hex(diagnostic_bytes),
            "bootstrap_refusal_present": diagnostic.contains("managed Cursor bootstrap refused:")
                || diagnostic.contains("MARS_CURSOR_BOOTSTRAP_REFUSAL "),
            "bootstrap_record_parsed": bootstrap_refusal.is_some(),
            "bootstrap_refusal_code": bootstrap_code,
            "bootstrap_error_class": bootstrap_class,
            "bootstrap_message_sha256": bootstrap_message_sha256,
            "fixed_bootstrap_errors": matched_errors,
        })
    );
    let evidence = parent
        .context("Cursor Gate2 parent was not created")?
        .finish()?;

    assert!(output.safety_sensitive_succeeded(), "{output:?}");
    assert_eq!(
        output.side_effects,
        SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::CursorProviderlessOfflineUds,
        )
    );
    let stdout = std::str::from_utf8(output.stdout.as_bytes())?;
    assert_eq!(stdout.matches(MARKER).count(), 1, "{stdout}");
    assert_eq!(fs::read_to_string(child.join(ASSIGNED))?, EXPECTED);
    assert_eq!(fs::read_to_string(child.join("sibling.txt"))?, "sibling\n");
    assert_eq!(fs::read_to_string(primary.join(ASSIGNED))?, "before\n");
    assert_eq!(
        fs::read_to_string(primary.join("sibling.txt"))?,
        "sibling\n"
    );
    assert!(evidence.peer_verified);
    assert_eq!(evidence.shared_services_acks, 1);
    assert_eq!(evidence.shared_services_refusals, 0);
    assert_eq!(evidence.session_resource_acks, 1);
    assert_eq!(evidence.filesystem_writes, 1);
    assert_eq!(evidence.offline_checks, 1);
    assert_eq!(evidence.refused_actions, 0);
    assert_eq!(evidence.admitted_attempts, 0);
    assert_eq!(evidence.captured_events, 0);
    assert!(evidence.actual_provider_model.is_none());
    assert!(evidence.actual_effort.is_none());
    assert!(evidence.usd.is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_preflight_launch_evidence_and_source_replacement() -> Result<()> {
    let _no_socket = CamSocketEnvGuard::unset();
    for mutation in ["none", "missing", "replaced"] {
        let temp = tempfile::tempdir()?;
        let (harness, home, binding) = build_cam_grok_test_harness("account-a")?;
        let command = admitted_verified_grok_cam_command_with_setup(temp.path(), |command| {
            command
                .with_environment_requirement(EnvironmentRequirement::executable(
                    EnvironmentExecutable::Git,
                    None,
                ))
                .with_environment_requirement(EnvironmentRequirement::network(
                    EnvironmentNetworkAccess::Enabled,
                ))
        })?;
        GROK_PREFLIGHT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                if mutation != "none" {
                    let auth = home.join("auth.json");
                    fs::rename(&auth, home.join("held-auth.json")).unwrap();
                    if mutation == "replaced" {
                        fs::copy(CAM_GROK_AUTH_FIXTURE, auth).unwrap();
                    }
                }
            }));
        });
        let report = run_external_agent_with_cam_grok_test_harness(harness, &command);
        assert!(
            GROK_PREFLIGHT_HOOK.with(|hook| hook.borrow().is_none()),
            "launch must reach preflight: {report:#?}"
        );
        let auth = report
            .environment_preflight_results()
            .iter()
            .find(|result| result.requirement == grok_auth_environment_requirement())
            .expect("launch must record auth preflight");
        if mutation == "none" {
            assert_verified_grok_cam_admitted_provider_failure(&report, &binding)?;
            assert_eq!(auth.status, EnvironmentPreflightStatus::Satisfied);
            assert!(report
                .environment_preflight_results()
                .iter()
                .any(|result| result.requirement
                    == external_sandbox_requirement(ExternalAgentInvocation::Grok)
                    && result.status == EnvironmentPreflightStatus::Satisfied));
            assert!(!report
                .environment_preflight_results()
                .iter()
                .any(|result| result.requirement == codex_environment_requirement()));
            for requirement in &command.environment_requirements {
                assert!(report.environment_preflight_results().iter().any(|result| {
                    &result.requirement == requirement
                        && result.status == EnvironmentPreflightStatus::Satisfied
                }));
            }
        } else {
            assert_eq!(auth.status, EnvironmentPreflightStatus::Blocked);
            assert!(!report.stdout.target_launch_attempted);
            assert!(
                !report
                    .stdout
                    .run_metadata
                    .environment_preflight_process_started
            );
            assert_eq!(
                report.environment_failures()[0].category,
                EnvironmentFailureCategory::MissingCredential
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_preflight_rejects_unavailable_offline_requirement_before_launch() -> Result<()> {
    let _no_socket = CamSocketEnvGuard::unset();
    let temp = tempfile::tempdir()?;
    let (harness, _, _) = build_cam_grok_test_harness("account-a")?;
    let command = admitted_verified_grok_cam_command_with_setup(temp.path(), |command| {
        command.with_environment_requirement(EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Disabled,
        ))
    })?;
    let report = run_external_agent_with_cam_grok_test_harness(harness, &command);
    assert!(!report.stdout.target_launch_attempted, "{report:#?}");
    assert!(report.environment_preflight_results().iter().any(|result| {
        result.requirement == EnvironmentRequirement::network(EnvironmentNetworkAccess::Disabled)
            && result.status == EnvironmentPreflightStatus::Blocked
    }));
    assert!(report
        .environment_failures()
        .iter()
        .any(|failure| { failure.category == EnvironmentFailureCategory::SandboxUnavailable }));
    Ok(())
}
#[cfg(target_os = "linux")]
use crate::agent_lifecycle::{AgentListFilter, AgentRegistry};
use crate::process_runner::{
    ContainmentBackend, ProcessFailureEvidence, SideEffectConfinementProfileKind,
};
#[cfg(unix)]
use crate::runtime_adapter::RuntimeAdapterConfig;
use crate::runtime_adapter::{RuntimeId, WritableLaunchTarget};

#[cfg(target_os = "linux")]
const CAM_GROK_AUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/account-manager/core/tests/fixtures/grok/valid-auth.json"
);

#[cfg(target_os = "linux")]
use crate::account_authority::build_cam_grok_test_harness;

#[cfg(target_os = "linux")]
fn build_cam_grok_test_harness_unselected(
) -> anyhow::Result<crate::account_authority::CamGrokTestHarness> {
    use std::io;

    use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
    use coding_agent_manager_lib::fsx;
    use coding_agent_manager_lib::paths::stored_accounts_path;
    use coding_agent_manager_lib::providers::add_managed_account;
    use coding_agent_manager_lib::providers::grok_cli::GrokCliAdapter;

    fn fake_login(home: &std::path::Path) -> io::Result<i32> {
        std::fs::copy(CAM_GROK_AUTH_FIXTURE, home.join("auth.json"))?;
        Ok(0)
    }

    let root = tempfile::tempdir()?;
    let user_home = root.path().join("cam-user-home");
    let data_dir = root.path().join("cam-data");
    std::fs::create_dir_all(user_home.join(".grok"))?;
    fsx::create_dir_all_private(&data_dir)?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
    let adapter = GrokCliAdapter::with_home(&user_home)
        .with_data_dir(&data_dir)
        .with_login_runner(fake_login);
    for account_id in ["account-a", "account-b"] {
        add_managed_account(&registry, &adapter, account_id, account_id, None)?;
    }
    Ok(crate::account_authority::CamGrokTestHarness {
        _root: root,
        registry,
        adapter,
        user_home,
        data_dir,
    })
}

#[cfg(target_os = "linux")]
fn admitted_verified_grok_cam_command(temp: &std::path::Path) -> Result<ExternalAgentCommand> {
    admitted_verified_grok_cam_command_with_setup(temp, |command| command)
}

#[cfg(target_os = "linux")]
fn admitted_verified_grok_cam_command_with_setup(
    temp: &std::path::Path,
    setup: impl FnOnce(ExternalAgentCommand) -> ExternalAgentCommand,
) -> Result<ExternalAgentCommand> {
    use std::os::unix::fs::PermissionsExt;

    const STRUCTURED_OUTPUT_SCHEMA: &str = r#"{"properties":{"accepted":{"type":"boolean"},"path":{"type":"string"}},"required":["accepted","path"],"type":"object"}"#;

    let repos = temp.join("repos");
    fs::create_dir(&repos)?;
    let (primary, child, _common, _child_git_dir) = create_linked_git_metadata_fixture(&repos)?;
    let incoming = temp.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let schema_root = temp.join("schema-root");
    fs::create_dir(&schema_root)?;
    let prompt = child.join("prompt.md");
    fs::write(&prompt, "verified Grok CAM consumer\n")?;
    let schema = schema_root.join("worker-report.schema.json");
    fs::write(&schema, STRUCTURED_OUTPUT_SCHEMA)?;
    let program = child.join("verified-grok-cam-provider");
    fs::write(
        &program,
        r#"#!/bin/sh
set -eu
no_auto_update="${1:-}"
[ "$no_auto_update" = "--no-auto-update" ]
shift
[ "$#" -eq 19 ]
[ "$1" = "--prompt-file" ]
[ "$3" = "--model" ]
[ "$4" = "grok-4.6" ]
[ "$5" = "--reasoning-effort" ]
[ "$6" = "xhigh" ]
[ "$7" = "--cwd" ]
[ "$9" = "--json-schema" ]
[ "${11}" = "--output-format" ]
[ "${12}" = "streaming-json" ]
[ "${13}" = "--sandbox" ]
[ "${14}" = "off" ]
[ "${15}" = "--always-approve" ]
[ "${16}" = "--disable-web-search" ]
[ "${17}" = "--no-memory" ]
[ "${18}" = "--no-subagents" ]
[ "${19}" = "--no-leader" ]
[ "$HOME" = "$GROK_HOME" ]
[ -r "$GROK_HOME/auth.json" ]
printf '%s\n' 'verified-grok-cam-launch-blocked' >&2
exit 42
"#,
    )?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755))?;
    let mut command =
        writable_grok_command_before_runtime_selection(&program, &child, &prompt, &incoming)?
            .with_agent_lifecycle(&primary, "worker", "verified-grok-cam", "grok-worker");
    command.output_schema = Some(schema);
    let command = setup(command);
    Ok(command
        .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        )))
}

#[cfg(target_os = "linux")]
const VERIFIED_GROK_CAM_PROVIDER_FAILURE_STDERR_MARKER: &str = "verified-grok-cam-launch-blocked";

#[cfg(target_os = "linux")]
fn assert_verified_grok_cam_admitted_provider_failure(
    report: &ExternalAgentRun,
    expected_binding: &crate::account_authority::ManagedGrokAccountSelectionEvidence,
) -> Result<()> {
    assert_eq!(
        report.managed_grok_selection_evidence(),
        Some(expected_binding),
        "selected account binding must match registry evidence: {report:#?}"
    );
    assert!(
        report.stdout.target_launch_attempted,
        "admitted CAM Grok must launch the bounded provider: {report:#?}"
    );
    assert_eq!(
        report.exit_code,
        Some(42),
        "fixture provider must exit 42 after auth/HOME validation: {report:#?}"
    );
    assert!(
        !report.timed_out,
        "provider run must not time out: {report:#?}"
    );
    assert!(
        report.environment_failures().is_empty(),
        "admitted provider failure must not be environment-classified: {report:#?}"
    );
    assert!(
        !report.environment_blocked(),
        "environment_blocked must stay false after contained provider exit: {report:#?}"
    );
    assert!(
        report
            .process_tree
            .is_some_and(ProcessTreeEvidence::is_verified_empty),
        "contained provider must leave a verified-empty process tree: {report:#?}"
    );
    assert_eq!(
        report.side_effects,
        Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalGrok
        )),
        "writable Grok side effects must remain verified after provider exit 42: {report:#?}"
    );
    let stderr = std::str::from_utf8(&report.stderr.bytes)
        .context("provider stderr must be valid UTF-8 for fixture marker")?;
    assert!(
        stderr.contains(VERIFIED_GROK_CAM_PROVIDER_FAILURE_STDERR_MARKER),
        "provider stderr must include fixture marker; stderr={stderr:?}; report={report:#?}"
    );
    assert!(
        !report.succeeded(),
        "non-zero bounded provider exit must not be publishable success: {report:#?}"
    );
    assert!(
        report
            .error
            .as_deref()
            .is_some_and(|error| error.contains("exited with status 42")),
        "run must surface non-zero provider exit without environment failure: {report:#?}"
    );
    Ok(())
}

#[test]
fn codex_runtime_model_catalog_parser_is_bounded_unique_and_slug_strict() {
    let catalog = parse_codex_runtime_model_catalog(
            br#"{"models":[{"slug":"gpt-5.6-sol","visibility":"list"},{"slug":"provider/hidden:model_1","visibility":"hide"}]}"#,
        )
        .expect("valid runtime model catalog");
    assert!(catalog.contains("gpt-5.6-sol"));
    assert!(catalog.contains("provider/hidden:model_1"));
    assert!(!catalog.contains("missing-model"));

    for (fixture, expected) in [
        (br#"{"models":[]}"#.as_slice(), "at least one model"),
        (
            br#"{"models":[{"slug":"same"},{"slug":"same"}]}"#.as_slice(),
            "duplicate slug",
        ),
        (
            br#"{"models":[{"slug":"bad slug"}]}"#.as_slice(),
            "contain only ASCII",
        ),
        (
            br#"{"models":[{"display_name":"missing"}]}"#.as_slice(),
            "string slug",
        ),
        (br#"{"models":"not-an-array"}"#.as_slice(), "models array"),
        (br#"not-json"#.as_slice(), "not valid JSON"),
    ] {
        let error =
            parse_codex_runtime_model_catalog(fixture).expect_err("catalog must fail closed");
        assert!(
            format!("{error:#}").contains(expected),
            "unexpected error for {fixture:?}: {error:#}"
        );
    }
}

#[derive(Default)]
struct RecordingPreActionJournal {
    records: Vec<PreActionJournalRecord>,
    fail: bool,
}

impl PreActionJournalSink for RecordingPreActionJournal {
    fn append(&mut self, record: &PreActionJournalRecord) -> Result<()> {
        if self.fail {
            bail!("injected journal failure");
        }
        self.records.push(record.clone());
        Ok(())
    }
}

fn normalized_relative_test_path(path: &str) -> PathBuf {
    Path::new(path).components().collect()
}

pub(super) fn absolute_test_path(unix_path: &str) -> PathBuf {
    #[cfg(windows)]
    {
        Path::new(r"C:\")
            .join(unix_path.trim_start_matches('/'))
            .components()
            .collect()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(unix_path)
    }
}

fn test_review_context() -> ReviewContext {
    ReviewContext::new(
        "issue28-test",
        "worker-a",
        "review bounded changes",
        [crate::pre_action_review::RepoPathRule::exact("README.md").expect("claim")],
        std::iter::empty::<crate::pre_action_review::RepoPathRule>(),
    )
    .expect("review context")
}

#[test]
fn production_adapter_fails_closed_for_incomplete_file_and_command_manifests() {
    let workspace = absolute_test_path("/workspace");
    let readme = workspace.join("README.md");
    let command = format!("sed -n 1p {}", readme.display());
    let context = test_review_context();
    let mut journal = RecordingPreActionJournal::default();
    let mut reviewer = DuplexApprovalReviewer {
        context: &context,
        review_session_id: "review-test",
        journal: &mut journal,
        reviewer: PreActionReviewer::default(),
        observed_denials: Vec::new(),
        workspace: &workspace,
    };
    let file_response = codex_app_server::ApprovalReviewer::review(
        &mut reviewer,
        codex_app_server::ApprovalRequest {
            kind: codex_app_server::ApprovalKind::FileChange,
            thread_id: "thread-1".to_string(),
            turn_id: "turn-1".to_string(),
            item_id: "file-1".to_string(),
            command: None,
            cwd: Some(workspace.to_string_lossy().into_owned()),
            reason: Some("missing changes".to_string()),
            ceiling_expansion_requested: false,
            item: serde_json::json!({
                "id": "file-1",
                "type": "fileChange",
                "status": "inProgress"
            }),
            raw_params: serde_json::json!({}),
        },
    )
    .expect("file review");
    assert_eq!(
        file_response.decision,
        codex_app_server::ApprovalDecision::Decline
    );

    let command_response = codex_app_server::ApprovalReviewer::review(
        &mut reviewer,
        codex_app_server::ApprovalRequest {
            kind: codex_app_server::ApprovalKind::CommandExecution,
            thread_id: "thread-1".to_string(),
            turn_id: "turn-1".to_string(),
            item_id: "command-1".to_string(),
            command: Some(command.clone()),
            cwd: Some(workspace.to_string_lossy().into_owned()),
            reason: None,
            ceiling_expansion_requested: false,
            item: serde_json::json!({
                "id": "command-1",
                "type": "commandExecution",
                "status": "inProgress",
                "command": command,
                "cwd": workspace,
                "commandActions": [{
                    "type": "read",
                    "command": "sed",
                    "name": "README.md",
                    "path": readme
                }]
            }),
            raw_params: serde_json::json!({}),
        },
    )
    .expect("command review");
    assert_eq!(
        command_response.decision,
        codex_app_server::ApprovalDecision::Decline
    );
    drop(reviewer);

    assert_eq!(journal.records.len(), 2);
    for record in &journal.records {
        let request = record.request.as_ref().expect("redacted request");
        assert!(!request.action.access_manifest_complete);
        assert_eq!(record.decision_source, Some(DecisionSource::Classifier));
        assert_eq!(record.allowed, Some(false));
    }
    assert_eq!(
        journal.records[1]
            .request
            .as_ref()
            .expect("command request")
            .action
            .accesses[0]
            .mode(),
        PathAccessMode::Read
    );
}

#[test]
fn strict_journal_failure_prevents_an_allow_response() {
    let context = test_review_context();
    let mut journal = RecordingPreActionJournal {
        records: Vec::new(),
        fail: true,
    };
    let mut reviewer = DuplexApprovalReviewer {
        context: &context,
        review_session_id: "review-test",
        journal: &mut journal,
        reviewer: PreActionReviewer::default(),
        observed_denials: Vec::new(),
        workspace: Path::new("/workspace"),
    };
    let result = codex_app_server::ApprovalReviewer::review(
        &mut reviewer,
        codex_app_server::ApprovalRequest {
            kind: codex_app_server::ApprovalKind::FileChange,
            thread_id: "thread-1".to_string(),
            turn_id: "turn-1".to_string(),
            item_id: "file-allow".to_string(),
            command: None,
            cwd: Some("/workspace".to_string()),
            reason: None,
            ceiling_expansion_requested: false,
            item: serde_json::json!({
                "id": "file-allow",
                "type": "fileChange",
                "status": "inProgress",
                "changes": [{
                    "path": "README.md",
                    "kind": {"type": "update"},
                    "diff": "bounded"
                }]
            }),
            raw_params: serde_json::json!({}),
        },
    );
    assert!(result.is_err_and(|message| message.contains("journal append failed")));
}

#[test]
fn validate_universal_pre_action_coverage_allows_worktree_and_refuses_primary() {
    validate_universal_pre_action_coverage(WritableLaunchTarget::ManagedChildWorktree)
        .expect("isolated worktree launch must not require an All-callback");
    let error = validate_universal_pre_action_coverage(WritableLaunchTarget::PrimaryWorktree)
        .expect_err("primary-writable still requires a hosted All-callback");
    assert!(error
        .to_string()
        .contains("blocking_pre_action_callback != All"));
}

#[test]
fn read_only_researcher_app_server_selection_is_narrow_and_uses_read_permissions() {
    let spec = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(5),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly)
    .with_agent_lifecycle("/registry", "researcher", "research-run", "research-task");
    let selected =
        should_use_read_only_terminal_app_server(&spec, ExternalExecutionRuntime::Verified);
    assert_eq!(selected, cfg!(target_os = "linux"));
    assert!(!should_use_duplex_review(
        &spec,
        ExternalExecutionRuntime::Verified,
        true
    ));
    assert!(!should_use_read_only_terminal_app_server(
        &spec,
        ExternalExecutionRuntime::NonpublishableSimulation
    ));
    let mut auditor = spec.clone();
    auditor.agent_lifecycle.as_mut().unwrap().role = "auditor".to_string();
    assert_eq!(
        should_use_read_only_terminal_app_server(&auditor, ExternalExecutionRuntime::Verified),
        cfg!(target_os = "linux")
    );
    for role in ["worker", "child_orchestrator", "Researcher", "Auditor"] {
        let mut other = spec.clone();
        other.agent_lifecycle.as_mut().unwrap().role = role.to_string();
        assert!(!should_use_read_only_terminal_app_server(
            &other,
            ExternalExecutionRuntime::Verified
        ));
    }
    let mut other = spec.clone();
    other.agent_lifecycle = None;
    assert!(!should_use_read_only_terminal_app_server(
        &other,
        ExternalExecutionRuntime::Verified
    ));
    other = spec
        .clone()
        .with_workspace_access(WorkspaceAccess::ReadWrite);
    assert!(!should_use_read_only_terminal_app_server(
        &other,
        ExternalExecutionRuntime::Verified
    ));
    for invocation in [
        ExternalAgentInvocation::CodexConsultant,
        ExternalAgentInvocation::Grok,
    ] {
        other = spec.clone();
        other.invocation = invocation;
        assert!(!should_use_read_only_terminal_app_server(
            &other,
            ExternalExecutionRuntime::Verified
        ));
    }
    let controls = ProtectedWorktreeControls {
        writable_artifact_root: Some(PathBuf::from("/run/private-output")),
        ..ProtectedWorktreeControls::default()
    };
    let argv = codex_app_server_argv(&spec, &controls);
    assert_eq!(argv[0], "app-server");
    assert!(argv.iter().any(|arg| arg == "permissions.mars_external_codex.filesystem={\":minimal\"=\"read\",\":workspace_roots\"={\".\"=\"read\"},\"/run/private-output\"=\"write\"}"));
    let protected = ProtectedWorktreeControls {
        codex_private_credential_path: Some("/run/private-output/codex-home".into()),
        ..controls.clone()
    };
    assert!(codex_app_server_argv(&spec, &protected).iter().any(|arg| {
        arg == "permissions.mars_external_codex.filesystem={\":minimal\"=\"read\",\":workspace_roots\"={\".\"=\"read\"},\"/run/private-output\"=\"write\",\"/run/private-output/codex-home\"=\"deny\"}"
    }));
    assert!(argv
        .iter()
        .any(|arg| arg == "permissions.mars_external_codex.network={enabled=false}"));
    let profile_workspace = tempfile::tempdir().expect("outer profile workspace");
    let mut profile_spec = spec.clone();
    profile_spec.cwd = profile_workspace.path().to_path_buf();
    let profile = external_side_effect_profile(
        &profile_spec,
        Path::new("/trusted/codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )
    .expect("existing Codex outer profile");
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        panic!("Researcher must keep the existing ExternalCodex confinement");
    };
    assert_eq!(profile.workspace_access(), WorkspaceAccess::ReadOnly);
    assert!(matches!(
        external_agent_stdin_mode(&spec, true, Vec::new()),
        StdinMode::Interactive
    ));
    assert!(matches!(
        external_agent_stdin_mode(&spec, false, b"prompt".to_vec()),
        StdinMode::Bytes(_)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_researcher_app_server_refuses_custom_version_claim_before_launch() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let marker = temp.path().join("must-not-execute");
    let shim = temp.path().join("fake-codex");
    fs::write(
        &shim,
        format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s\\n' 'codex-cli 0.144.4'\n",
            marker.display()
        ),
    )?;
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700))?;
    for role in ["researcher", "auditor"] {
        let spec = ExternalAgentCommand::codex(
            &shim,
            temp.path(),
            temp.path().join("prompt.md"),
            temp.path().join("events.jsonl"),
            temp.path().join("report.json"),
            Duration::from_secs(5),
        )
        .with_workspace_access(WorkspaceAccess::ReadOnly)
        .with_agent_lifecycle(temp.path(), role, "custom-run", "custom-task");
        assert!(should_use_read_only_terminal_app_server(
            &spec,
            ExternalExecutionRuntime::Verified
        ));
        assert_eq!(
            external_program_trust_for_resolved_executable(&spec, &fs::canonicalize(&shim)?),
            ExternalProgramTrust::ExplicitCustom
        );
        let report = run_external_agent(&spec);
        assert!(
            report.error.as_deref().is_some_and(
                |error| error.contains("requires a verified TrustedSystemCodex executable")
            ),
            "{report:?}"
        );
        assert!(report.environment_blocked());
        assert!(!report.stdout.target_launch_attempted);
        assert!(!marker.exists());
        assert!(report.codex_command_execution_evidence().is_none());
        assert!(!report.publishable);
    }
    Ok(())
}

#[test]
fn read_only_researcher_app_server_completed_turn_cannot_erase_approval_refusal() {
    use codex_app_server::{AppServerOutcome, CommandExecutionEvidence, TurnTerminalStatus};

    let mut outcome = AppServerOutcome {
        protocol_error: None,
        budget_interruption: None,
        weekly_allowance_exhaustion: None,
        thread_id: "research-thread".to_string(),
        turn_id: "research-turn".to_string(),
        status: TurnTerminalStatus::Completed,
        resolved_model: "gpt-5.6-sol".to_string(),
        resolved_effort: Some("xhigh".to_string()),
        token_usage: None,
        reroute_message: None,
        completed_items: 0,
        item_outcomes: Vec::new(),
        command_execution_evidence: CommandExecutionEvidence {
            thread_id: "research-thread".to_string(),
            turn_id: "research-turn".to_string(),
            turn_status: TurnTerminalStatus::Completed,
            observations: Vec::new(),
        },
        refused_ceiling_expansions: 0,
        gate_denials: Vec::new(),
        final_message: Some("{}".to_string()),
        auto_reviews: Vec::new(),
        duplex_fallback_required: true,
        messages_received: 1,
        bytes_received: 1,
    };
    assert!(validate_read_only_terminal_app_server_outcome(&outcome, false).is_ok());
    assert!(
        validate_read_only_terminal_app_server_outcome(&outcome, true)
            .is_err_and(|error| error.contains("refused an approval request"))
    );
    // No fileChange item and no gate-denial payload are needed to keep a permission refusal.
    outcome.refused_ceiling_expansions = 1;
    assert!(
        validate_read_only_terminal_app_server_outcome(&outcome, false)
            .is_err_and(|error| error.contains("refused an approval request"))
    );
}

#[cfg(target_os = "linux")]
fn contained_read_only_researcher_app_server(
    mode: &str,
) -> Result<(ExternalAgentRun, PathBuf, tempfile::TempDir)> {
    contained_read_only_terminal_app_server(mode, "researcher", None)
}

#[cfg(target_os = "linux")]
fn contained_read_only_terminal_app_server(
    mode: &str,
    role: &str,
    grant: Option<crate::supervise_budget::LiveTokenGrant>,
) -> Result<(ExternalAgentRun, PathBuf, tempfile::TempDir)> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let worker = role == "worker";
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    fs::write(workspace.join("README.md"), "read-only fixture\n")?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let python = [
        "/run/current-system/sw/bin/python3",
        "/usr/bin/python3",
        "/bin/python3",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
    .context("trusted python3")?;
    let python = fs::canonicalize(python)?;
    let script_path = workspace.join("fake-read-only-app-server.py");
    fs::write(
        &script_path,
        r#"
import json, pathlib, sys
mode, workspace, argv = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3:]
assert argv[:3] == ["app-server", "--stdio", "--strict-config"]
permissions = next(x for x in argv if x.startswith("permissions.mars_external_codex.filesystem="))
worker = mode.startswith("worker-")
assert ('\":workspace_roots\"={\".\"=\"write\"}' if worker else '\":workspace_roots\"={\".\"=\"read\"}') in permissions
if not worker:
    assert '\":workspace_roots\"={\".\"=\"write\"}' not in permissions
for feature in ("multi_agent", "goals"):
    assert any(argv[i:i+2] == ["--disable", feature] for i in range(len(argv)-1))
assert 'permissions.mars_external_codex.network={enabled=false}' in argv
def receive():
    line = sys.stdin.readline()
    assert line, "unexpected client EOF"
    return json.loads(line)
def send(value):
    print(json.dumps(value), flush=True)
initialize = receive()
assert initialize["method"] == "initialize"
send({"id":initialize["id"], "result":{}})
assert receive()["method"] == "initialized"
start = receive()
assert start["method"] == "thread/start"
assert start["params"]["cwd"] == str(workspace)
assert start["params"]["approvalsReviewer"] == "user"
approval_policy = "never" if worker else "on-request"
assert start["params"]["approvalPolicy"] == approval_policy
send({"id":start["id"], "result":{
    "thread":{"id":"research-thread"}, "cwd":str(workspace),
    "model":"gpt-5.6-astra" if mode == "model-mismatch" else "gpt-5.6-sol", "reasoningEffort":None if mode == "unknown-effort" else ("high" if mode == "low-effort" else "xhigh"),
    "approvalPolicy":approval_policy, "approvalsReviewer":"user",
    "activePermissionProfile":{"id":"mars_external_codex"}
}})
turn = receive()
assert turn["method"] == "turn/start"
assert turn["params"]["approvalPolicy"] == approval_policy
if worker:
    assert start["params"]["dynamicTools"] == []
    assert "journal-append" in turn["params"]["input"][0]["text"]
send({"id":turn["id"], "result":{"turn":{"id":"research-turn", "status":"inProgress"}}})
send({"method":"turn/started", "params":{"threadId":"research-thread", "turn":{"id":"research-turn", "status":"inProgress"}}})
def item_event(method, item):
    send({"method":method, "params":{"threadId":"research-thread", "turnId":"research-turn", "item":item}})
item = {"id":"read-command", "type":"commandExecution", "command":"cat README.md",
        "cwd":str(workspace), "status":"inProgress", "exitCode":None}
if mode in ("file-approval", "write") or worker:
    item = {"id":"write-item", "type":"fileChange", "status":"inProgress"}
item_event("item/started", item)
if mode.endswith("approval"):
    method = {"command-approval":"item/commandExecution/requestApproval",
              "file-approval":"item/fileChange/requestApproval",
              "permission-approval":"item/permissions/requestApproval"}[mode]
    send({"id":77, "method":method, "params":{"threadId":"research-thread", "turnId":"research-turn",
          "itemId":item["id"], "command":"cat README.md", "cwd":str(workspace), "startedAtMs":1}})
    response = receive()
    assert response["id"] == 77
    if mode == "permission-approval":
        assert response["result"]["permissions"] == {}
        # No fileChange item: finish a successful command and Completed turn after refusal.
        # The host must remember that any approval request invalidates read-only research.
    else:
        assert response["result"]["decision"] == "cancel"
        sys.exit(0)
if worker:
    (workspace / "README.md").write_text("permitted native Worker edit\n")
    item["status"] = "completed"
elif mode == "write":
    try:
        (workspace / "README.md").write_text("unauthorized write")
    except OSError:
        pass
    else:
        raise AssertionError("outer read-only confinement allowed a workspace write")
    item["status"] = "failed"
else:
    assert (workspace / "README.md").read_text() == "read-only fixture\n"
    item.update(status="completed", exitCode=0)
item_event("item/completed", item)
usage = {"inputTokens":35000, "outputTokens":2000, "cachedInputTokens":30000,
         "reasoningOutputTokens":1000, "totalTokens":37000}
send({"method":"thread/tokenUsage/updated", "params":{"threadId":"research-thread",
      "turnId":"research-turn", "tokenUsage":{"last":usage, "total":usage, "modelContextWindow":None}}})
if mode in ("budget", "worker-budget", "worker-budget-completed"):
    interrupt = receive()
    assert interrupt["method"] == "turn/interrupt"
    assert interrupt["params"]["threadId"] == "research-thread"
    status = "completed" if mode == "worker-budget-completed" else "interrupted"
    send({"method":"turn/completed", "params":{"threadId":"research-thread", "turn":{"id":"research-turn", "status":status}}})
    sys.exit(0)
if mode == "partial":
    send({"method":"unexpected/protocol/error", "params":{}})
    sys.exit(0)
item_event("item/started", {"id":"answer", "type":"agentMessage"})
item_event("item/completed", {"id":"answer", "type":"agentMessage", "text":'{"summary":"read-only fixture"}'})
send({"method":"turn/completed", "params":{"threadId":"research-thread", "turn":{"id":"research-turn", "status":"completed"}}})
"#,
    )?;
    let mut spec = ExternalAgentCommand::codex(
        &python,
        &workspace,
        workspace.join("prompt.md"),
        incoming.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(15),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly)
    .with_agent_lifecycle(&workspace, role, "research-run", "research-task")
    .with_model_selection(Some("gpt-5.6-sol".to_string()), Some("xhigh".to_string()));
    if worker {
        let journal = incoming.join("worker-journals/research-task.jsonl");
        fs::create_dir(incoming.join("worker-journals"))?;
        fs::set_permissions(
            incoming.join("worker-journals"),
            fs::Permissions::from_mode(0o700),
        )?;
        for name in CODEX_WRITABLE_ROOT_PROTECTED_MOUNT_TARGETS {
            let path = incoming.join("worker-journals").join(name);
            fs::create_dir(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&journal)?;
        // Only the intent carrier is Codex. The lower-level transport fixture
        // remains Python/Custom and cannot pass production executable trust.
        let authority = crate::mutation_taxonomy::admit_assignment_child_process_intent(
            "research-run",
            "research-task",
            1,
            Path::new("codex"),
            Some("gpt-5.6-sol"),
            "worker-duty",
        )?;
        spec = spec
            .with_workspace_access(WorkspaceAccess::ReadWrite)
            .with_codex_native_delegation_disabled()
            .with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, authority)
            .with_worker_journal_artifact("research-task", &incoming, &journal);
    }
    spec.bind_live_token_grant(grant);
    let selected = if worker {
        classify_managed_worker_app_server(&spec, ExternalExecutionRuntime::Verified)
            .map_err(anyhow::Error::msg)?
    } else {
        should_use_read_only_terminal_app_server(&spec, ExternalExecutionRuntime::Verified)
    };
    assert!(selected);
    assert!(!should_use_duplex_review(
        &spec,
        ExternalExecutionRuntime::Verified,
        false
    ));
    validate_duplex_app_server_version(EnvironmentVersion::new(0, 144, 4))?;
    let mut staging = ExternalOutputStaging::create(&workspace, None)?;
    staging.stage_codex_home()?;
    let mut controls = protected_worktree_controls(&spec)?;
    controls.writable_artifact_root = Some(staging.root_path().to_path_buf());
    let mut argv =
        audited_codex_app_server_argv(&spec, &controls, EnvironmentVersion::new(0, 144, 4))?;
    let mut effective_prompt = b"read the fixture".to_vec();
    let mut worker_profile = if worker {
        Some(external_side_effect_profile(
            &spec,
            &python,
            ExternalProgramTrust::TrustedSystemCodex,
            &controls,
        )?)
    } else {
        None
    };
    // The protocol fixture is synthetic; it does not qualify Python as Codex.
    let helper = if worker {
        bind_worker_journal_append_operation(
            &spec,
            &controls,
            ExternalExecutionRuntime::Verified,
            ExternalProgramTrust::TrustedSystemCodex,
            &mut effective_prompt,
            &mut worker_profile,
            &mut argv,
        )?
    } else {
        None
    };
    if let Some(helper) = &helper {
        helper.revalidate()?;
    }
    let digest = argv_digest(&argv)?;
    let identity = external_program_identity(&python)?;
    let args = [
        script_path.into_os_string(),
        OsString::from(mode),
        workspace.as_os_str().to_os_string(),
    ]
    .into_iter()
    .chain(argv);
    let process_spec = ProcessSpec::direct(
        "read-only Researcher app-server fixture",
        &python,
        args,
        &workspace,
        if mode == "truncated-capture" {
            256
        } else {
            256 * 1024
        },
    )
    .with_stdin(external_agent_stdin_mode(&spec, selected, Vec::new()))
    .with_stdin_limit(MAX_PROMPT_BYTES)
    .with_timeout(Some(spec.timeout))
    .with_side_effect_confinement(worker_profile.unwrap_or_else(|| {
        SideEffectConfinementProfile::StrictOfflineWorkspace(
            StrictOfflineWorkspaceProfile::read_only(&workspace)
                .with_visible_read_only_root(python.parent().expect("canonical python parent")),
        )
    }));
    let interactive = if worker {
        run_managed_worker_app_server_process(
            process_spec,
            &ProcessCancellation::new(),
            &spec,
            String::from_utf8(effective_prompt)?,
        )?
    } else {
        run_read_only_terminal_app_server_process(
            process_spec,
            &ProcessCancellation::new(),
            &spec,
            String::from_utf8(effective_prompt)?,
        )?
    };
    assert!(
        interactive.process.safety_evidence_verified(),
        "{interactive:?}"
    );
    assert!(interactive.process.process_tree.is_verified_empty());
    let mut report = failed_external_run(
        &spec,
        Instant::now(),
        vec!["contained-fake-app-server".to_string()],
        false,
        String::new(),
    );
    report.error = None;
    let mut output = reserve_external_output(&spec.output_last_message)?;
    let mut log = reserve_external_output(&spec.json_log)?;
    record_completed_app_server_target(
        &mut report,
        interactive,
        &mut staging,
        &mut output,
        &mut log,
        &CredentialRedactor::default(),
        CompletedTargetContext {
            runtime: ExternalExecutionRuntime::Verified,
            codex_version: Some((0, 144, 4)),
            spec: &spec,
            original_spec: &spec,
            protected_controls: &controls,
            argv_digest: &digest,
            program_identity: &identity,
            grok_acp_parent_evidence: None,
            grok_acp_launch_schema_identity: None,
            grok_headless_schema: None,
            claude_broker_witness: None,
        },
    );
    Ok((report, workspace, temp))
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_researcher_app_server_contained_runner_retains_observations_and_final_message(
) -> Result<()> {
    skip_without_containment!(ok);
    let (report, workspace, _temp) = contained_read_only_researcher_app_server("read")?;
    assert_eq!(report.exit_code, Some(0), "{report:?}");
    assert!(report.error.is_none(), "{report:?}");
    assert_eq!(
        report.output_last_message(),
        Some(b"{\"summary\":\"read-only fixture\"}".as_slice())
    );
    let evidence = report
        .codex_command_execution_evidence()
        .context("host-collected observations")?;
    assert_eq!(evidence.thread_id, "research-thread");
    assert_eq!(evidence.turn_id, "research-turn");
    let [codex_app_server::CommandExecutionObservation::Complete {
        started, completed, ..
    }] = evidence.observations.as_slice()
    else {
        panic!("expected one host observation: {evidence:?}");
    };
    assert_eq!(started.command, "cat README.md");
    assert_eq!(completed.command, started.command);
    assert_eq!(completed.cwd, workspace.to_str().unwrap());
    assert_eq!(
        completed.status,
        codex_app_server::CommandExecutionStatus::Completed
    );
    assert_eq!(completed.exit_code, Some(0));
    assert_eq!(
        fs::read_to_string(workspace.join("README.md"))?,
        "read-only fixture\n"
    );
    assert!(
        !report.publishable,
        "a fake executable never acquires provider trust"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_researcher_app_server_partial_error_retains_authenticated_usage() -> Result<()> {
    skip_without_containment!(ok);
    let (report, _, _temp) = contained_read_only_researcher_app_server("partial")?;
    assert!(!report.publishable);
    assert!(report.error.is_some());
    assert!(report.process_tree.as_ref().unwrap().is_verified_empty());
    let evidence = report
        .authenticated_app_server_evidence()
        .context("authentic partial telemetry")?;
    assert_eq!(evidence.thread_id.as_deref(), Some("research-thread"));
    assert_eq!(evidence.resolution_status, "turn_failed");
    assert!(matches!(
        evidence.turn_usage,
        CodexParentTurnUsage::Known {
            input_tokens: 35000,
            output_tokens: 2000,
            ..
        }
    ));
    assert_eq!(
        report
            .codex_command_execution_evidence()
            .unwrap()
            .observations
            .len(),
        1
    );
    let decoded: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&report)?)?;
    assert!(decoded.authenticated_app_server_evidence().is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_researcher_app_server_incomplete_identity_or_capture_fails_publication() -> Result<()>
{
    skip_without_containment!(ok);
    for mode in ["unknown-effort", "truncated-capture"] {
        let (run, _, _temp) = contained_read_only_researcher_app_server(mode)?;
        assert_eq!(run.exit_code, Some(0));
        assert!(!run.publishable);
        if mode == "truncated-capture" {
            assert!(run
                .error
                .as_deref()
                .is_some_and(|error| error
                    .contains("identity/usage resolution or raw capture is incomplete")));
        } else {
            assert!(run.error.is_none(), "{run:?}");
        }
        let held = run
            .authenticated_app_server_evidence()
            .context("retained lower bound")?;
        assert!(matches!(
            held.turn_usage,
            CodexParentTurnUsage::Known {
                input_tokens: 35_000,
                output_tokens: 2_000,
                ..
            }
        ));
        assert_eq!(
            run.codex_command_execution_evidence().unwrap().turn_status,
            codex_app_server::TurnTerminalStatus::Completed
        );
        if mode == "unknown-effort" {
            assert_eq!(held.resolution_status, "complete");
            assert!(matches!(
                held.observed_effort,
                CodexParentResolvedField::Unknown
            ));
        } else {
            assert!(run.stdout.raw_capture_truncated());
            assert_eq!(held.resolution_status, "complete");
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_researcher_app_server_contained_runner_refuses_approvals_and_writes() -> Result<()> {
    skip_without_containment!(ok);
    for mode in [
        "command-approval",
        "file-approval",
        "permission-approval",
        "write",
    ] {
        let (report, workspace, _temp) = contained_read_only_researcher_app_server(mode)?;
        let error = report.error.as_deref().context("read-only refusal")?;
        assert!(
            error.contains(match mode {
                "write" => "file change",
                "permission-approval" => "approval request",
                _ => "cancelled",
            }),
            "{mode}: {error}"
        );
        assert_eq!(
            report
                .codex_command_execution_evidence()
                .unwrap()
                .turn_status,
            codex_app_server::TurnTerminalStatus::Failed
        );
        assert!(!report.publishable);
        assert_eq!(
            fs::read_to_string(workspace.join("README.md"))?,
            "read-only fixture\n"
        );
    }
    Ok(())
}

#[test]
fn hosted_reviewer_does_not_reroute_managed_worktree_codex_into_duplex() {
    let managed = ExternalAgentCommand::codex(
        "codex",
        "/worktree",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/last-message.txt",
        Duration::from_secs(1),
    )
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree);
    assert!(!should_use_duplex_review(
        &managed,
        ExternalExecutionRuntime::Verified,
        true,
    ));

    let primary = managed
        .clone()
        .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    assert!(should_use_duplex_review(
        &primary,
        ExternalExecutionRuntime::Verified,
        true,
    ));
    assert!(!should_use_duplex_review(
        &primary,
        ExternalExecutionRuntime::Verified,
        false,
    ));
    assert!(!should_use_duplex_review(
        &primary,
        ExternalExecutionRuntime::NonpublishableSimulation,
        true,
    ));
}

#[test]
fn local_executor_forwards_the_concrete_reviewed_runner_once_without_changing_its_run() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let spec = ExternalAgentCommand::codex(
        "/bin/false",
        "/workspace",
        "/workspace/prompt.md",
        "/workspace/events.jsonl",
        "/workspace/last-message.txt",
        Duration::from_secs(7),
    );
    let cancellation = ProcessCancellation::new();
    let context = test_review_context();
    let mut journal = RecordingPreActionJournal::default();
    let calls = AtomicUsize::new(0);
    let journal_record = terminal_turn_journal_record(
        context.run_id(),
        "forwarding-test",
        &codex_app_server::AppServerOutcome {
            protocol_error: None,
            budget_interruption: None,
            weekly_allowance_exhaustion: None,
            thread_id: "thread-forwarded".to_string(),
            turn_id: "turn-forwarded".to_string(),
            status: codex_app_server::TurnTerminalStatus::Completed,
            resolved_model: "gpt-5.6-sol".to_string(),
            resolved_effort: Some("xhigh".to_string()),
            token_usage: None,
            reroute_message: None,
            completed_items: 0,
            item_outcomes: Vec::new(),
            command_execution_evidence: codex_app_server::CommandExecutionEvidence {
                thread_id: "thread-forwarded".to_string(),
                turn_id: "turn-forwarded".to_string(),
                turn_status: codex_app_server::TurnTerminalStatus::Completed,
                observations: Vec::new(),
            },
            refused_ceiling_expansions: 0,
            gate_denials: Vec::new(),
            final_message: Some("forwarded".to_string()),
            auto_reviews: Vec::new(),
            duplex_fallback_required: false,
            messages_received: 1,
            bytes_received: 1,
        },
        None,
    );
    let expected = failed_external_run(
        &spec,
        Instant::now(),
        vec!["sentinel-command".to_string()],
        true,
        "sentinel-error".to_string(),
    );
    let runner = |command: &ExternalAgentCommand,
                  forwarded_cancellation: &ProcessCancellation,
                  review_runtime: Option<ExternalPreActionReviewRuntime<'_>>| {
        calls.fetch_add(1, Ordering::SeqCst);
        assert!(std::ptr::eq(command, &spec));
        assert!(std::ptr::eq(forwarded_cancellation, &cancellation));
        let review_runtime = review_runtime.expect("borrowed review runtime forwarded");
        assert!(std::ptr::eq(review_runtime.context, &context));
        review_runtime
            .journal
            .append(&journal_record)
            .expect("forwarded journal remains usable");
        expected.clone()
    };

    let actual = forward_local_external_agent_run(
        &runner,
        &spec,
        &cancellation,
        Some(ExternalPreActionReviewRuntime {
            context: &context,
            journal: &mut journal,
        }),
    );

    assert_eq!(actual, expected);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(journal.records, vec![journal_record]);
}

#[test]
fn writable_app_server_accepts_only_the_exact_audited_codex_version() {
    validate_duplex_app_server_version(EnvironmentVersion::new(0, 144, 4))
        .expect("audited Codex app-server version");
    validate_duplex_app_server_version(EnvironmentVersion::new(0, 162, 0))
        .expect("captured Codex 0.162.0 app-server protocol");
    validate_duplex_app_server_version(EnvironmentVersion::new(0, 169, 1))
        .expect("audited Codex 0.169.1 app-server schema");
    for version in [
        EnvironmentVersion::new(0, 144, 3),
        EnvironmentVersion::new(0, 144, 5),
        EnvironmentVersion::new(0, 145, 0),
        EnvironmentVersion::new(0, 161, 0),
        EnvironmentVersion::new(0, 162, 1),
        EnvironmentVersion::new(0, 163, 0),
        EnvironmentVersion::new(0, 169, 0),
        EnvironmentVersion::new(0, 169, 2),
        EnvironmentVersion::new(0, 170, 0),
    ] {
        let error = validate_duplex_app_server_version(version)
            .expect_err("unaudited app-server version must fail closed");
        assert!(error
            .to_string()
            .contains("does not match the audited writable app-server protocol version"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn repeated_retention_bound_writable_refusal_leaves_no_child_or_staging_residue() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    create_mandatory_control_roots(temp.path())?;
    let marker = temp.path().join("child-process-started");
    let agent = temp.path().join("must-not-start.sh");
    fs::write(&agent, format!("#!/bin/sh\ntouch '{}'\n", marker.display()))?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "writable child must remain disabled\n")?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let agents = temp.path().join(".agents");
    fs::set_permissions(&agents, fs::Permissions::from_mode(0o700))?;
    let mut spec = ExternalAgentCommand::codex(
        &agent,
        temp.path(),
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(5),
    )
    .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    let unused_retention_config = temp.path().join("must-not-open-retention.json");
    spec.machine_global_retention = Some(ExternalMachineGlobalRetentionBinding {
        config: unused_retention_config.clone(),
        root_id: "runtime".to_string(),
        owner: "retention-bound-refusal".to_string(),
        correction_correlation_id: "coverage-gate-refusal".to_string(),
    });
    let would_be_materialized_control = agents.join("must-not-materialize.md");
    spec.worktree_control_exceptions = vec![PathBuf::from(".agents/must-not-materialize.md")];
    let context = test_review_context();
    let mut journal = RecordingPreActionJournal::default();
    let runtime_root = crate::process_runner::trusted_linux_runtime_root()?;
    let staging_prefix = format!(".mars-external-output-{}-", std::process::id());
    let staging_roots = || -> Result<BTreeSet<OsString>> {
        let mut roots = BTreeSet::new();
        for entry in fs::read_dir(&runtime_root)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(&staging_prefix)
            {
                roots.insert(entry.file_name());
            }
        }
        Ok(roots)
    };
    let before = staging_roots()?;

    for iteration in 0..32 {
        let review_runtime = (iteration % 2 == 1).then_some(ExternalPreActionReviewRuntime {
            context: &context,
            journal: &mut journal,
        });
        let report = run_external_agent_cancellable_reviewed(
            &spec,
            &ProcessCancellation::new(),
            review_runtime,
        );

        assert!(!marker.exists());
        assert!(!would_be_materialized_control.exists());
        assert!(!report.stdout.target_launch_attempted);
        assert_eq!(report.process_tree, None);
        assert_eq!(report.side_effects, None);
        assert!(report.environment_blocked());
        assert!(report.error.as_deref().is_some_and(|error| {
            error.contains("writable codex failed closed before launch")
                && error.contains("blocking_pre_action_callback != All")
        }));
    }
    assert_eq!(staging_roots()?, before);
    assert!(!unused_retention_config.exists());
    assert!(!would_be_materialized_control.exists());
    assert!(journal.records.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn production_writable_path_refuses_before_starting_any_child_process() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    create_mandatory_control_roots(temp.path())?;
    let marker = temp.path().join("child-process-started");
    let agent = temp.path().join("must-not-start.sh");
    fs::write(&agent, format!("#!/bin/sh\ntouch '{}'\n", marker.display()))?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "writable child must remain disabled\n")?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let spec = ExternalAgentCommand::codex(
        &agent,
        temp.path(),
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(5),
    )
    .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    let context = test_review_context();
    let mut journal = RecordingPreActionJournal::default();

    let report = run_external_agent_cancellable_reviewed(
        &spec,
        &ProcessCancellation::new(),
        Some(ExternalPreActionReviewRuntime {
            context: &context,
            journal: &mut journal,
        }),
    );

    assert!(!marker.exists());
    assert!(!report.stdout.target_launch_attempted);
    assert_eq!(report.process_tree, None);
    assert_eq!(report.side_effects, None);
    assert!(report.environment_blocked());
    assert!(report.error.as_deref().is_some_and(|error| {
        error.contains("writable codex failed closed before launch")
            && error.contains("blocking_pre_action_callback != All")
    }));
    assert!(journal.records.is_empty());
    Ok(())
}

#[test]
fn worktree_writable_requires_verified_selected_runtime_confinement() {
    assert_ne!(
        RuntimeId::Codex.capabilities().blocking_pre_action_callback,
        crate::runtime_adapter::BlockingPreActionCallback::All
    );
    assert_ne!(
        RuntimeId::Cursor
            .capabilities()
            .blocking_pre_action_callback,
        crate::runtime_adapter::BlockingPreActionCallback::All
    );
    assert!(RuntimeId::Codex.capabilities().admits_worktree_writable());
    assert!(!RuntimeId::Cursor.capabilities().admits_worktree_writable());
    assert_eq!(
        crate::runtime_adapter::AdapterId::from_runtime(RuntimeId::Codex)
            .writable_launch_refusal(WritableLaunchTarget::ManagedChildWorktree),
        None
    );
    assert_eq!(
        crate::runtime_adapter::AdapterId::from_runtime(RuntimeId::Cursor)
            .writable_launch_refusal(WritableLaunchTarget::ManagedChildWorktree),
        Some("side_effect_confinement != verified")
    );
    validate_universal_pre_action_coverage(WritableLaunchTarget::ManagedChildWorktree)
        .expect("worktree coverage must not fail a launch");
}

#[cfg(unix)]
#[test]
fn worktree_writable_codex_launch_is_not_blocked_by_coverage() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let marker = temp.path().join("child-process-started");
    let agent = temp.path().join("may-start.sh");
    fs::write(&agent, format!("#!/bin/sh\ntouch '{}'\n", marker.display()))?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "worktree writable Codex may launch\n")?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let spec = ExternalAgentCommand::codex(
        &agent,
        temp.path(),
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(5),
    )
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree);

    let report = run_external_agent(&spec);
    let error = report.error.clone().unwrap_or_default();
    assert!(
        !error.contains("does not guarantee a blocking MARS callback"),
        "worktree Codex must not be blocked by the old coverage bail: {error}"
    );
    assert!(
        !error.contains("blocking_pre_action_callback != All"),
        "worktree Codex must not be blocked by All-callback admission: {error}"
    );
    let _ = marker;
    Ok(())
}

#[cfg(unix)]
#[test]
fn worktree_writable_claude_without_reservation_refuses_before_confinement() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let marker = temp.path().join("child-process-started");
    let agent = temp.path().join("may-start.sh");
    fs::write(&agent, format!("#!/bin/sh\ntouch '{}'\n", marker.display()))?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "worktree writable child may launch\n")?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let spec = ExternalAgentCommand::codex(
        &agent,
        temp.path(),
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(5),
    )
    .with_runtime_adapter(
        RuntimeId::ClaudeCode,
        RuntimeAdapterConfig::defaults(RuntimeId::ClaudeCode),
    )
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_model_selection(Some("test-model".to_string()), None)
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree);

    let report = run_external_agent(&spec);
    assert!(!marker.exists());
    assert!(!report.stdout.target_launch_attempted);
    assert!(!report.environment_blocked());
    assert_eq!(
        report.error.as_deref(),
        Some("Claude managed-Worker reservation identity binding is missing")
    );
    assert_eq!(
        crate::runtime_adapter::AdapterId::ClaudeCode
            .writable_launch_refusal(WritableLaunchTarget::ManagedChildWorktree),
        Some("side_effect_confinement != verified")
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn primary_writable_claude_and_gemini_still_refuse_without_all_callback() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for runtime in [RuntimeId::ClaudeCode, RuntimeId::GeminiCli] {
        let temp = tempfile::tempdir()?;
        let marker = temp.path().join("child-process-started");
        let agent = temp.path().join("must-not-start.sh");
        fs::write(&agent, format!("#!/bin/sh\ntouch '{}'\n", marker.display()))?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
        let prompt = temp.path().join("prompt.md");
        fs::write(&prompt, "primary writable child must remain disabled\n")?;
        let incoming = temp.path().join("incoming");
        fs::create_dir(&incoming)?;
        let spec = ExternalAgentCommand::codex(
            &agent,
            temp.path(),
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("last-message.txt"),
            Duration::from_secs(5),
        )
        .with_runtime_adapter(runtime, RuntimeAdapterConfig::defaults(runtime))
        .with_workspace_access(WorkspaceAccess::ReadWrite)
        .with_model_selection(Some("test-model".to_string()), None)
        .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);

        let report = run_external_agent(&spec);

        assert!(
            !marker.exists(),
            "{} primary child must not start",
            runtime.as_str()
        );
        assert!(!report.stdout.target_launch_attempted);
        assert!(report.environment_blocked());
        let capability = runtime
            .capabilities()
            .writable_refusal()
            .expect("primary-writable release stays refused");
        assert_eq!(capability, "blocking_pre_action_callback != All");
        assert!(report.error.as_deref().is_some_and(|error| {
            error.contains(&format!(
                "writable {} failed closed before launch",
                runtime.as_str()
            )) && error.contains(capability)
        }));
    }
    Ok(())
}

#[test]
fn fake_stays_non_publishable_and_is_not_worktree_writable() {
    assert!(!RuntimeId::Fake.capabilities().admits_worktree_writable());
    assert!(!RuntimeId::Fake.capabilities().admits_writable_release());
    assert_eq!(
        RuntimeId::Fake.capabilities().worktree_writable_refusal(),
        Some("writable_workspace == unsupported")
    );
    let spec = ExternalAgentCommand::codex(
        "fake",
        ".",
        "prompt.md",
        "events.jsonl",
        "last-message.txt",
        Duration::from_secs(1),
    );
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert!(!report.publishable);
}

#[cfg(unix)]
fn contained_fake_app_server(
    mode: &str,
    journal: &mut RecordingPreActionJournal,
    containment: crate::process_runner::ContainmentPolicy,
) -> std::result::Result<
    (
        InteractiveProcessOutput<codex_app_server::AppServerOutcome>,
        ReviewMetricSnapshot,
        Vec<GateDenial>,
        PathBuf,
    ),
    ProcessRunError,
> {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.keep();
    let marker = workspace.join("post-approval-action");
    let python = [
        PathBuf::from("/run/current-system/sw/bin/python3"),
        PathBuf::from("/usr/bin/python3"),
        PathBuf::from("/bin/python3"),
    ]
    .into_iter()
    .find(|path| path.is_file())
    .expect("trusted python3");
    let script = r#"
import json, pathlib, sys
mode, marker = sys.argv[1], pathlib.Path(sys.argv[2])
def receive():
    line = sys.stdin.readline()
    assert line, "unexpected client EOF"
    return json.loads(line)
def send(value):
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")
    sys.stdout.flush()
initialize = receive()
assert initialize["method"] == "initialize"
send({"id": initialize["id"], "result": {}})
assert receive()["method"] == "initialized"
thread_start = receive()
assert thread_start["method"] == "thread/start"
assert thread_start["params"]["approvalsReviewer"] == "user"
assert thread_start["params"]["approvalPolicy"] == "on-request"
send({"id": thread_start["id"], "result": {
    "thread": {"id": "thread-contained"},
    "model": "gpt-5.6-sol",
    "reasoningEffort": "xhigh",
    "approvalPolicy": "on-request",
    "approvalsReviewer": "user",
    "activePermissionProfile": {"id": "mars_external_codex"},
    "cwd": sys.argv[3]
}})
turn_start = receive()
assert turn_start["method"] == "turn/start"
assert turn_start["params"]["approvalsReviewer"] == "user"
assert turn_start["params"]["approvalPolicy"] == "on-request"
send({"id": turn_start["id"], "result": {
    "turn": {"id": "turn-contained", "status": "inProgress"}
}})
send({"method": "turn/started", "params": {
    "threadId": "thread-contained",
    "turn": {"id": "turn-contained", "status": "inProgress"}
}})
item = {"id": "item-contained", "type": "fileChange", "status": "inProgress"}
if mode in ("accept", "fallback_required"):
    item["changes"] = [{
        "path": "README.md",
        "kind": {"type": "update"},
        "diff": "bounded"
    }]
send({"method": "item/started", "params": {
    "threadId": "thread-contained",
    "turnId": "turn-contained",
    "item": item
}})
send({"id": 77, "method": "item/fileChange/requestApproval", "params": {
    "threadId": "thread-contained",
    "turnId": "turn-contained",
    "itemId": "item-contained",
    "startedAtMs": 1,
    "reason": "incomplete manifest"
}})
first = receive()
def send_auto_review(status):
    send({"method": "item/autoApprovalReview/started", "params": {
        "threadId": "thread-contained",
        "turnId": "turn-contained",
        "reviewId": "review-contained",
        "targetItemId": "item-contained",
        "startedAtMs": 1,
        "action": {"type": "applyPatch"},
        "review": {"status": "inProgress"}
    }})
    send({"method": "item/autoApprovalReview/completed", "params": {
        "threadId": "thread-contained",
        "turnId": "turn-contained",
        "reviewId": "review-contained",
        "targetItemId": "item-contained",
        "startedAtMs": 1,
        "completedAtMs": 2,
        "action": {"type": "applyPatch"},
        "decisionSource": "agent",
        "review": {
            "status": status,
            "rationale": "bounded fixture decision",
            "riskLevel": "low",
            "userAuthorization": "low"
        }
    }})
if mode in ("decline", "protocol_loss"):
    assert first["method"] == "turn/steer"
    assert first["params"]["threadId"] == "thread-contained"
    assert first["params"]["expectedTurnId"] == "turn-contained"
    assert "turnId" not in first["params"]
    assert first["params"]["input"][0]["text"].startswith("MARS_GATE_DENIAL_V1\n")
    send({"id": first["id"], "result": {}})
    decision = receive()
    assert decision["id"] == 77
    assert decision["result"]["decision"] == "decline"
    if decision["result"]["decision"] == "accept":
        marker.touch()
    if mode == "protocol_loss":
        sys.exit(0)
    send_auto_review("denied")
    send({"method": "item/completed", "params": {
        "threadId": "thread-contained",
        "turnId": "turn-contained",
        "completedAtMs": 2,
        "item": {"id": "item-contained", "type": "fileChange", "status": "declined"}
    }})
    send({"method": "turn/completed", "params": {
        "threadId": "thread-contained",
        "turn": {"id": "turn-contained", "status": "completed", "items": []}
    }})
elif mode in ("accept", "fallback_required"):
    assert first["id"] == 77
    assert first["result"]["decision"] == "accept"
    marker.touch()
    if mode == "accept":
        send_auto_review("approved")
    send({"method": "item/completed", "params": {
        "threadId": "thread-contained",
        "turnId": "turn-contained",
        "completedAtMs": 2,
        "item": {"id": "item-contained", "type": "fileChange", "status": "completed"}
    }})
    send({"method": "turn/completed", "params": {
        "threadId": "thread-contained",
        "turn": {"id": "turn-contained", "status": "completed", "items": []}
    }})
else:
    assert first["id"] == 77
    assert first["result"]["decision"] == "cancel"
    if first["result"]["decision"] == "accept":
        marker.touch()
"#;
    let script_path = workspace.join("fake-app-server.py");
    fs::write(&script_path, script).expect("write contained fake app-server fixture");
    let process_spec = ProcessSpec::direct(
        "contained fake app-server",
        &python,
        [
            script_path.as_os_str().to_os_string(),
            OsString::from(mode),
            marker.as_os_str().to_os_string(),
            workspace.as_os_str().to_os_string(),
        ],
        &workspace,
        256 * 1024,
    )
    .with_stdin_limit(256 * 1024)
    .with_timeout(Some(Duration::from_secs(5)))
    .with_containment(containment);
    let spec = ExternalAgentCommand::codex(
        &python,
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        workspace.join("report.json"),
        Duration::from_secs(5),
    );
    let context = test_review_context();
    let mut runtime = ExternalPreActionReviewRuntime {
        context: &context,
        journal,
    };
    let attempt = run_duplex_app_server_process(
        process_spec,
        &ProcessCancellation::new(),
        &spec,
        "bounded task".to_string(),
        &mut runtime,
    );
    Ok((
        attempt.process?,
        attempt.metrics,
        attempt.gate_denials,
        marker,
    ))
}

#[cfg(unix)]
fn nonpublishable_trusted_compatibility_fake_app_server(
    mode: &str,
    journal: &mut RecordingPreActionJournal,
) -> (
    InteractiveProcessOutput<codex_app_server::AppServerOutcome>,
    ReviewMetricSnapshot,
    Vec<GateDenial>,
    PathBuf,
) {
    contained_fake_app_server(
        mode,
        journal,
        crate::process_runner::ContainmentPolicy::TrustedBestEffort,
    )
    .expect("trusted compatibility fake app-server process")
}

#[cfg(unix)]
#[test]
fn nonpublishable_trusted_compatibility_fake_delivers_denial_before_decline() {
    let mut journal = RecordingPreActionJournal::default();
    let (result, metrics, gate_denials, marker) =
        nonpublishable_trusted_compatibility_fake_app_server("decline", &mut journal);

    if let Err(error) = &result.interaction {
        panic!(
            "completed duplex outcome: {error}; child stderr: {:?}",
            result.process.stderr.summarize_chars(2048)
        );
    }
    let outcome = result.interaction.expect("completed duplex outcome");
    assert_eq!(outcome.thread_id, "thread-contained");
    assert_eq!(outcome.turn_id, "turn-contained");
    assert_eq!(outcome.gate_denials.len(), 1);
    assert_eq!(gate_denials, outcome.gate_denials);
    assert!(!marker.exists());
    assert!(result.process.status.is_some_and(|status| status.success()));
    assert!(matches!(
        result.process.process_tree,
        ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
    ));
    assert_eq!(journal.records.len(), 3);
    assert_eq!(
        journal
            .records
            .iter()
            .map(|record| record.phase)
            .collect::<Vec<_>>(),
        vec![
            PreActionJournalPhase::ReviewDecision,
            PreActionJournalPhase::TurnTerminal,
            PreActionJournalPhase::ProcessTerminal
        ]
    );
    assert!(journal
        .records
        .windows(2)
        .all(|pair| pair[0].run_id == pair[1].run_id
            && pair[0].review_session_id == pair[1].review_session_id));
    assert!(journal.records[0].decision_latency_ms.is_some());
    assert_eq!(
        journal.records[0].rationale,
        PreActionJournalRationale::ClassifierFailClosed
    );
    assert_eq!(metrics.reviewed_action_denials.denominator, 1);
    assert_eq!(metrics.reviewed_action_denials.numerator, 1);
}

#[cfg(unix)]
#[test]
fn nonpublishable_trusted_compatibility_fake_journals_before_marker() {
    let mut journal = RecordingPreActionJournal::default();
    let (result, metrics, gate_denials, marker) =
        nonpublishable_trusted_compatibility_fake_app_server("accept", &mut journal);

    let outcome = result.interaction.expect("completed duplex outcome");
    assert!(outcome.gate_denials.is_empty());
    assert!(gate_denials.is_empty());
    assert!(marker.exists());
    assert!(result.process.status.is_some_and(|status| status.success()));
    assert!(matches!(
        result.process.process_tree,
        ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
    ));
    assert_eq!(journal.records.len(), 3);
    assert_eq!(
        journal.records[0].phase,
        PreActionJournalPhase::ReviewDecision
    );
    assert_eq!(journal.records[0].allowed, Some(true));
    assert_eq!(
        journal.records[0].rationale,
        PreActionJournalRationale::DeterministicPolicyAllow
    );
    assert!(journal.records[0].decision_latency_ms.is_some());
    assert_eq!(metrics.reviewed_action_denials.denominator, 1);
    assert_eq!(metrics.reviewed_action_denials.numerator, 0);
}

#[cfg(unix)]
fn assert_failed_partial_app_server(
    interaction: &std::result::Result<codex_app_server::AppServerOutcome, String>,
) -> &codex_app_server::AppServerOutcome {
    let partial = interaction
        .as_ref()
        .expect("retain private failed protocol outcome");
    assert_eq!(partial.status, codex_app_server::TurnTerminalStatus::Failed);
    assert_eq!(
        partial.command_execution_evidence.turn_status,
        codex_app_server::TurnTerminalStatus::Failed
    );
    assert!(partial.protocol_error.is_some());
    assert!(partial.final_message.is_none());
    assert!(!partial.thread_id.is_empty());
    assert!(!partial.turn_id.is_empty());
    partial
}

#[cfg(unix)]
#[test]
fn production_duplex_consumer_refuses_fallback_required_child_with_typed_denial() {
    let mut journal = RecordingPreActionJournal::default();
    let (result, metrics, gate_denials, marker) =
        nonpublishable_trusted_compatibility_fake_app_server("fallback_required", &mut journal);

    let partial = assert_failed_partial_app_server(&result.interaction);
    assert!(partial
        .protocol_error
        .as_deref()
        .unwrap()
        .contains("mandatory duplex pre-action fallback was required"));
    assert!(
        marker.exists(),
        "fixture must prove the child path was exercised"
    );
    assert!(result.process.status.is_some_and(|status| status.success()));
    assert_eq!(gate_denials.len(), 1);
    assert!(matches!(
        gate_denials[0].reason,
        crate::gate_denial::GateDenialReason::ApprovalReview {
            denial: crate::gate_denial::ApprovalReviewDenial::DuplexFallbackRequired
        }
    ));
    assert_eq!(
        gate_denials[0].retryability,
        crate::gate_denial::GateRetryability::NotRetryable
    );
    assert_eq!(
        gate_denials[0].next_safe_operation,
        crate::gate_denial::NextSafeOperation::RestorePreActionReviewService
    );
    assert_eq!(journal.records.len(), 3);
    assert_eq!(
        journal.records[1].rationale,
        PreActionJournalRationale::DuplexFallbackRequired
    );
    assert_eq!(journal.records[1].allowed, Some(false));
    assert_eq!(journal.records[1].denial.as_ref(), Some(&gate_denials[0]));
    assert_eq!(metrics.reviewed_action_denials.denominator, 1);
}

#[cfg(unix)]
#[test]
fn nonpublishable_trusted_compatibility_fake_journal_failure_cancels() {
    let mut journal = RecordingPreActionJournal {
        records: Vec::new(),
        fail: true,
    };
    let (result, metrics, gate_denials, marker) =
        nonpublishable_trusted_compatibility_fake_app_server("cancel", &mut journal);

    assert_failed_partial_app_server(&result.interaction);
    assert!(!marker.exists());
    let status = result
        .process
        .status
        .expect("journal-failure child must be reaped");
    assert!(
        !result.process.timed_out,
        "journal failure must cancel promptly"
    );
    let cancelled = result.process.process_error.as_deref()
        == Some("contained fake app-server was cancelled by its run supervisor");
    assert!(
        result.process.process_error.is_none() || cancelled,
        "unexpected cleanup error: {:?}",
        result.process
    );
    #[cfg(unix)]
    let terminated = {
        use std::os::unix::process::ExitStatusExt;
        matches!(status.signal(), Some(libc::SIGTERM) | Some(libc::SIGKILL))
    };
    #[cfg(not(unix))]
    let terminated = false;
    // The fixture may exit cleanly after the cancel reply, or the host may reap
    // it first. Only the cancellation receipt plus our termination signals can
    // justify a nonzero exit; arbitrary failures and missing reaps still fail.
    assert!(
        status.success() || (cancelled && terminated),
        "unexpected journal-failure exit: {:?}",
        result.process
    );
    assert!(matches!(
        result.process.process_tree,
        ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
    ));
    assert!(journal.records.is_empty());
    assert_eq!(gate_denials.len(), 1);
    assert_eq!(metrics.reviewed_action_denials.denominator, 1);
}

#[cfg(unix)]
#[test]
fn nonpublishable_trusted_compatibility_protocol_loss_retains_evidence() {
    let mut journal = RecordingPreActionJournal::default();
    let (result, metrics, gate_denials, marker) =
        nonpublishable_trusted_compatibility_fake_app_server("protocol_loss", &mut journal);

    let partial = assert_failed_partial_app_server(&result.interaction);
    assert!(!marker.exists());
    assert_eq!(gate_denials.len(), 1);
    assert_eq!(
        journal
            .records
            .iter()
            .map(|record| record.phase)
            .collect::<Vec<_>>(),
        vec![
            PreActionJournalPhase::ReviewDecision,
            PreActionJournalPhase::ProcessTerminal
        ]
    );
    assert_eq!(
        journal.records[0].review_session_id,
        journal.records[1].review_session_id
    );
    assert_eq!(journal.records[0].run_id, journal.records[1].run_id);
    assert_eq!(
        journal.records[1].thread_id.as_deref(),
        Some(partial.thread_id.as_str())
    );
    assert_eq!(
        journal.records[1].turn_id.as_deref(),
        Some(partial.turn_id.as_str())
    );
    assert_eq!(
        journal.records[1].turn_status,
        Some(codex_app_server::TurnTerminalStatus::Failed)
    );
    assert!(!journal.records[1].review_session_id.is_empty());

    let temp = tempfile::tempdir().expect("tempdir");
    let spec = ExternalAgentCommand::codex(
        "codex",
        temp.path(),
        temp.path().join("prompt"),
        temp.path().join("events"),
        temp.path().join("report"),
        Duration::from_secs(1),
    );
    let mut report = failed_external_run(
        &spec,
        Instant::now(),
        vec!["codex".to_string()],
        false,
        "protocol loss".to_string(),
    );
    report.stdout.run_metadata.gate_denials = gate_denials.clone();
    report.stdout.run_metadata.pre_action_review_metrics = Some(metrics.clone());
    let serialized = serde_json::to_vec(&report).expect("serialize retained review evidence");
    let restored: ExternalAgentRun =
        serde_json::from_slice(&serialized).expect("deserialize retained review evidence");
    assert_eq!(restored.gate_denials(), gate_denials);
    assert_eq!(restored.pre_action_review_metrics(), Some(&metrics));
}

#[cfg(target_os = "linux")]
#[test]
fn verified_contained_fake_app_server_proves_duplex_ordering_and_confinement() {
    skip_without_containment!();
    let mut allow_journal = RecordingPreActionJournal::default();
    let (allow, allow_metrics, allow_denials, allow_marker) = match contained_fake_app_server(
        "accept",
        &mut allow_journal,
        crate::process_runner::ContainmentPolicy::Required,
    ) {
        Ok(result) => result,
        Err(ProcessRunError::ContainmentUnavailable { .. }) => return,
        Err(error) => panic!("verified fake app-server capability probe failed: {error:?}"),
    };
    assert!(allow.process.safety_evidence_verified());
    assert!(allow.process.process_tree.is_verified_empty());
    assert!(allow.process.side_effects.is_verified());
    assert!(allow.interaction.is_ok());
    assert!(allow_marker.exists());
    assert!(allow_denials.is_empty());
    assert_eq!(allow_journal.records[0].allowed, Some(true));
    assert_eq!(allow_metrics.reviewed_action_denials.denominator, 1);

    let mut decline_journal = RecordingPreActionJournal::default();
    let (decline, decline_metrics, decline_denials, decline_marker) = contained_fake_app_server(
        "decline",
        &mut decline_journal,
        crate::process_runner::ContainmentPolicy::Required,
    )
    .expect("verified denial fake app-server");
    assert!(decline.process.safety_evidence_verified());
    assert!(decline.process.process_tree.is_verified_empty());
    assert!(decline.process.side_effects.is_verified());
    let decline_outcome = decline.interaction.expect("denial protocol outcome");
    assert_eq!(decline_outcome.gate_denials, decline_denials);
    assert_eq!(decline_denials.len(), 1);
    assert!(!decline_marker.exists());
    assert_eq!(decline_journal.records[0].allowed, Some(false));
    assert_eq!(decline_metrics.reviewed_action_denials.numerator, 1);

    let mut failed_journal = RecordingPreActionJournal {
        records: Vec::new(),
        fail: true,
    };
    let (cancel, cancel_metrics, cancel_denials, cancel_marker) = contained_fake_app_server(
        "cancel",
        &mut failed_journal,
        crate::process_runner::ContainmentPolicy::Required,
    )
    .expect("verified journal-failure fake app-server");
    assert!(cancel.process.safety_evidence_verified());
    assert!(cancel.process.process_tree.is_verified_empty());
    assert!(cancel.process.side_effects.is_verified());
    assert_failed_partial_app_server(&cancel.interaction);
    assert_eq!(cancel_denials.len(), 1);
    assert!(!cancel_marker.exists());
    assert!(failed_journal.records.is_empty());
    assert_eq!(cancel_metrics.reviewed_action_denials.denominator, 1);

    let mut loss_journal = RecordingPreActionJournal::default();
    let (loss, loss_metrics, loss_denials, loss_marker) = contained_fake_app_server(
        "protocol_loss",
        &mut loss_journal,
        crate::process_runner::ContainmentPolicy::Required,
    )
    .expect("verified protocol-loss fake app-server");
    assert!(loss.process.safety_evidence_verified());
    assert!(loss.process.process_tree.is_verified_empty());
    assert!(loss.process.side_effects.is_verified());
    assert_failed_partial_app_server(&loss.interaction);
    assert_eq!(loss_denials.len(), 1);
    assert!(!loss_marker.exists());
    assert_eq!(loss_metrics.reviewed_action_denials.numerator, 1);
    assert_eq!(
        loss_journal
            .records
            .iter()
            .map(|record| record.phase)
            .collect::<Vec<_>>(),
        vec![
            PreActionJournalPhase::ReviewDecision,
            PreActionJournalPhase::ProcessTerminal
        ]
    );
}

// Path-only controls: this fixture grants no custody or owner-private storage proof.
fn create_control_path_fixture(workspace: &Path) -> Result<()> {
    fs::create_dir_all(workspace.join(".git"))?;
    for root in PERMANENT_CONTROL_ROOTS.iter().chain(POLICY_CONTROL_ROOTS) {
        fs::create_dir_all(workspace.join(root))?;
    }
    Ok(())
}

#[cfg(unix)]
fn create_mandatory_control_roots(workspace: &Path) -> Result<()> {
    fs::create_dir_all(workspace)?;
    let repository = git2::Repository::init(workspace)?;
    for name in ["maco", "maco-state-migration-v1"] {
        crate::safe_state::SafeRoot::open_or_create(repository.commondir().join(name))?;
    }
    for root in PERMANENT_CONTROL_ROOTS.iter().chain(POLICY_CONTROL_ROOTS) {
        fs::create_dir_all(workspace.join(root))?;
    }
    Ok(())
}

fn create_linked_control_roots(root: &Path) -> Result<PathBuf> {
    let repository = git2::Repository::init(root.join("primary"))?;
    #[cfg(unix)]
    for name in ["maco", "maco-state-migration-v1"] {
        crate::safe_state::SafeRoot::open_or_create(repository.commondir().join(name))?;
    }
    let tree_id = repository.index()?.write_tree()?;
    let tree = repository.find_tree(tree_id)?;
    let signature = git2::Signature::now("Fixture Owner", "fixture@example.invalid")?;
    repository.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
    let workspace = root.join("workspace");
    repository.worktree("child", &workspace, Some(&git2::WorktreeAddOptions::new()))?;
    assert!(fs::symlink_metadata(workspace.join(".git"))?.is_file());
    for root in PERMANENT_CONTROL_ROOTS.iter().chain(POLICY_CONTROL_ROOTS) {
        fs::create_dir_all(workspace.join(root))?;
    }
    Ok(workspace)
}

#[cfg(unix)]
fn clear_group_world_write(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::symlink_metadata(path)?.permissions().mode() & 0o777;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & !0o022))?;
    Ok(())
}

#[cfg(unix)]
fn create_linked_git_metadata_fixture(root: &Path) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;

    let primary = root.join("primary");
    let child = root.join("child");
    let peer = root.join("peer");
    let repository = git2::Repository::init(&primary)?;
    // Writable private materialization requires an explicit fixture identity.
    let mut local = git2::Config::open(&repository.path().join("config"))?;
    local.set_str("user.name", "Fixture Owner")?;
    local.set_str("user.email", "fixture@example.invalid")?;
    fs::write(primary.join("RELEASE_NOTES.md"), "initial\n")?;
    fs::write(primary.join("DELETE.md"), "delete this candidate\n")?;
    let mut index = repository.index()?;
    index.add_path(Path::new("RELEASE_NOTES.md"))?;
    index.add_path(Path::new("DELETE.md"))?;
    let tree_id = index.write_tree()?;
    index.write()?;
    let tree = repository.find_tree(tree_id)?;
    let signature = git2::Signature::now("Fixture Owner", "fixture@example.invalid")?;
    repository.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
    drop(tree);

    let add = git2::WorktreeAddOptions::new();
    repository.worktree("child", &child, Some(&add))?;
    let peer_add = git2::WorktreeAddOptions::new();
    repository.worktree("peer", &peer, Some(&peer_add))?;
    for root in PERMANENT_CONTROL_ROOTS.iter().chain(POLICY_CONTROL_ROOTS) {
        fs::create_dir_all(child.join(root))?;
    }
    let program = child.join("fixture-codex");
    fs::write(&program, "#!/bin/sh\nexit 0\n")?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
    }
    let common = fs::canonicalize(repository.commondir())?;
    let hooks = common.join("hooks");
    fs::create_dir_all(&hooks)?;
    let commit_msg_hook = hooks.join("commit-msg");
    fs::write(&commit_msg_hook, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&commit_msg_hook, fs::Permissions::from_mode(0o755))?;
    fs::write(
        common.join("packed-refs"),
        "# pack-refs with: peeled fully-peeled sorted\n",
    )?;
    crate::safe_state::SafeRoot::open_or_create(common.join("maco/state"))?;
    crate::safe_state::SafeRoot::open_or_create(common.join("maco-state-migration-v1"))?;
    let child_repository = crate::git_repository::open(&child)?;
    let child_git_dir = fs::canonicalize(child_repository.path())?;
    Ok((primary, child, common, child_git_dir))
}

#[cfg(target_os = "linux")]
type PrimaryGitSurfaceSnapshot = (git2::Oid, Vec<(Vec<u8>, git2::Oid, u32)>);

#[cfg(target_os = "linux")]
fn snapshot_primary_git_surface(repo: &Path) -> Result<PrimaryGitSurfaceSnapshot> {
    let repository = crate::git_repository::open(repo)?;
    let head = repository.head()?.target().context("primary HEAD")?;
    let index = repository.index()?;
    let mut entries = Vec::new();
    for entry in index.iter() {
        entries.push((entry.path.to_vec(), entry.id, entry.mode));
    }
    Ok((head, entries))
}

#[cfg(target_os = "linux")]
fn snapshot_tracked_head_blobs(
    repo: &Path,
    head: git2::Oid,
) -> Result<BTreeMap<PathBuf, git2::Oid>> {
    fn collect(
        repository: &git2::Repository,
        tree: &git2::Tree,
        prefix: PathBuf,
        blobs: &mut BTreeMap<PathBuf, git2::Oid>,
    ) -> Result<()> {
        for entry in tree.iter() {
            let name = entry
                .name()
                .context("primary HEAD tree entry is not valid UTF-8")?;
            let path = prefix.join(name);
            match entry.kind() {
                Some(git2::ObjectType::Blob) => {
                    blobs.insert(path, entry.id());
                }
                Some(git2::ObjectType::Tree) => {
                    let subtree = repository.find_tree(entry.id())?;
                    collect(repository, &subtree, path, blobs)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    let repository = crate::git_repository::open(repo)?;
    let tree = repository.find_commit(head)?.tree()?;
    let mut blobs = BTreeMap::new();
    collect(&repository, &tree, PathBuf::new(), &mut blobs)?;
    Ok(blobs)
}

#[cfg(target_os = "linux")]
fn snapshot_worktree_status(repo: &Path) -> Result<BTreeMap<PathBuf, u32>> {
    let repository = crate::git_repository::open(repo)?;
    let mut options = git2::StatusOptions::new();
    options.include_untracked(true).recurse_untracked_dirs(true);
    let statuses = repository.statuses(Some(&mut options))?;
    let mut snapshot = BTreeMap::new();
    for entry in statuses.iter() {
        let status = entry.status();
        let path = PathBuf::from(
            entry
                .path()
                .context("worktree status path is not valid UTF-8")?,
        );
        if status == git2::Status::WT_NEW && crate::repo_map::is_runtime_control_path(&path) {
            continue;
        }
        snapshot.insert(path, status.bits());
    }
    Ok(snapshot)
}

#[cfg(unix)]
fn snapshot_managed_git_tree(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    fn visit(root: &Path, current: &Path, snapshot: &mut BTreeMap<PathBuf, Vec<u8>>) -> Result<()> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir() {
                visit(root, &path, snapshot)?;
            } else if metadata.is_file() {
                snapshot.insert(path.strip_prefix(root)?.to_path_buf(), fs::read(&path)?);
            } else {
                bail!(
                    "unexpected non-file entry in managed Git tree: {}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    let mut snapshot = BTreeMap::new();
    visit(root, root, &mut snapshot)?;
    Ok(snapshot)
}

#[cfg(unix)]
fn create_private_root_commit(
    git: &ManagedWorktreeGitMetadata,
    tree_parent: Oid,
    parents: &[Oid],
    path: &str,
    contents: &[u8],
    message: &str,
) -> Result<Oid> {
    let repository = git2::Repository::open_bare(&git.private_git_dir)?;
    repository.odb()?.add_disk_alternate(
        git.shared_object_dir
            .to_str()
            .context("UTF-8 shared objects")?,
    )?;
    let tree_parent = repository.find_commit(tree_parent)?;
    let parent_tree = tree_parent.tree()?;
    let blob = repository.blob(contents)?;
    let mut builder = repository.treebuilder(Some(&parent_tree))?;
    builder.insert(path, blob, 0o100644)?;
    let tree_oid = builder.write()?;
    let tree = repository.find_tree(tree_oid)?;
    let parent_commits = parents
        .iter()
        .map(|oid| repository.find_commit(*oid))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let parent_refs = parent_commits.iter().collect::<Vec<_>>();
    let signature = git2::Signature::now("Fixture Owner", "fixture@example.invalid")?;
    let oid = repository
        .commit(None, &signature, &signature, message, &tree, &parent_refs)
        .map_err(anyhow::Error::from)?;
    fs::write(
        git.private_git_dir.join(MANAGED_CHILD_PRIVATE_REF),
        format!("{oid}\n"),
    )?;
    Ok(oid)
}

#[cfg(unix)]
fn expected_managed_candidate_tree(
    git: &ManagedWorktreeGitMetadata,
    base: Oid,
    entries: &[(&str, Option<&[u8]>, u32)],
) -> Result<Oid> {
    let repository = git2::Repository::open_bare(&git.private_git_dir)?;
    repository.odb()?.add_disk_alternate(
        git.shared_object_dir
            .to_str()
            .context("UTF-8 shared objects")?,
    )?;
    let base_tree = repository.find_commit(base)?.tree()?;
    let mut index = git2::Index::new()?;
    index.read_tree(&base_tree)?;
    for (path, contents, mode) in entries {
        match contents {
            Some(contents) => {
                let path_bytes = path.as_bytes().to_vec();
                let blob = repository.blob(contents)?;
                index.add(&git2::IndexEntry {
                    ctime: git2::IndexTime::new(0, 0),
                    mtime: git2::IndexTime::new(0, 0),
                    dev: 0,
                    ino: 0,
                    mode: *mode,
                    uid: 0,
                    gid: 0,
                    file_size: u32::try_from(contents.len()).unwrap_or(u32::MAX),
                    id: blob,
                    flags: u16::try_from(path_bytes.len().min(0x0fff)).unwrap_or(0x0fff),
                    flags_extended: 0,
                    path: path_bytes,
                })?;
            }
            None => index.remove_path(Path::new(path))?,
        }
    }
    index
        .write_tree_to(&repository)
        .map_err(anyhow::Error::from)
}

#[cfg(unix)]
fn managed_git_command(child: &Path, incoming: &Path) -> ExternalAgentCommand {
    ExternalAgentCommand::codex(
        child.join("fixture-codex"),
        child,
        child.join("prompt.md"),
        child.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    )
    .with_agent_lifecycle(child, "child_orchestrator", "run-299", "assignment-299")
}

#[cfg(unix)]
fn worker_read_only_roots_fixture() -> Result<(tempfile::TempDir, ExternalAgentCommand)> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, _git) = create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = managed_git_command(&child, &incoming).with_agent_lifecycle(
        &child,
        "worker",
        "run-roots",
        "worker-roots",
    );
    Ok((temp, command))
}

#[cfg(unix)]
#[test]
fn worker_memory_max_bytes_unset_and_empty_preserve_default_argv_and_profile() -> Result<()> {
    let (_temp, command) = worker_read_only_roots_fixture()?;
    let baseline = protected_worktree_controls_with_worker_roots(&command, None)?;
    let expected_profile = external_side_effect_profile(
        &command,
        &command.program,
        ExternalProgramTrust::TrustedSystemCodex,
        &baseline,
    )?;
    for configured in [None, Some(OsStr::new(""))] {
        let controls =
            protected_worktree_controls_with_worker_settings(&command, None, configured, None)?;
        assert_eq!(controls, baseline);
        assert_eq!(controls.worker_memory_max_bytes, None);
        assert_eq!(
            command_argv_with_controls_and_service_tier_input(&command, &controls, None)?,
            command_argv_with_controls_and_service_tier_input(&command, &baseline, None)?
        );
        assert_eq!(
            codex_app_server_argv(&command, &controls),
            codex_app_server_argv(&command, &baseline)
        );
        assert_eq!(
            external_side_effect_profile(
                &command,
                &command.program,
                ExternalProgramTrust::TrustedSystemCodex,
                &controls,
            )?,
            expected_profile
        );
    }
    #[cfg(target_os = "linux")]
    {
        let SideEffectConfinementProfile::ExternalCodex(profile) = expected_profile else {
            bail!("expected Codex profile");
        };
        let properties = crate::process_runner::external_codex_systemd_properties_for_test(
            profile,
            &command.program,
            &command.cwd,
        )?;
        assert!(properties.contains(&"--property=MemoryMax=4294967296".to_string()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn worker_memory_max_bytes_valid_values_reach_launch_resource_limits() -> Result<()> {
    let (temp, command) = worker_read_only_roots_fixture()?;
    let root = temp.path().join("toolchain");
    fs::create_dir(&root)?;
    for worker_roots in [None, Some(root.as_os_str())] {
        let baseline = protected_worktree_controls_with_worker_roots(&command, worker_roots)?;
        let SideEffectConfinementProfile::ExternalCodex(baseline_profile) =
            external_side_effect_profile(
                &command,
                &command.program,
                ExternalProgramTrust::TrustedSystemCodex,
                &baseline,
            )?
        else {
            bail!("expected Codex profile");
        };
        for bytes in [
            16 * 1024 * 1024_u64,
            8 * 1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
        ] {
            let configured = bytes.to_string();
            let controls = protected_worktree_controls_with_worker_settings(
                &command,
                worker_roots,
                Some(OsStr::new(&configured)),
                None,
            )?;
            assert_eq!(controls.worker_memory_max_bytes, Some(bytes));
            let profile = external_side_effect_profile(
                &command,
                &command.program,
                ExternalProgramTrust::TrustedSystemCodex,
                &controls,
            )?;
            assert_eq!(
                profile,
                SideEffectConfinementProfile::ExternalCodex(
                    baseline_profile.clone().with_resource_limits(
                        crate::process_runner::ProcessResourceLimits {
                            memory_max_bytes: bytes,
                            ..Default::default()
                        }
                    )
                )
            );
            let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
                bail!("expected Codex profile");
            };
            let properties = crate::process_runner::external_codex_systemd_properties_for_test(
                profile,
                &command.program,
                &command.cwd,
            )?;
            for expected in [
                format!("--property=MemoryMax={bytes}"),
                "--property=TasksMax=256".to_string(),
                "--property=CPUQuota=400%".to_string(),
                "--property=LimitNOFILE=8192".to_string(),
                "--property=LimitFSIZE=2147483648".to_string(),
                "--property=MemorySwapMax=0".to_string(),
                "--property=OOMPolicy=kill".to_string(),
            ] {
                assert!(properties.contains(&expected), "missing {expected}");
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_memory_max_bytes_reject_invalid_values_before_launch() -> Result<()> {
    use std::os::unix::ffi::OsStringExt;

    let (_temp, command) = worker_read_only_roots_fixture()?;
    let mut invalid = [
        "not-a-number",
        "0",
        "-1",
        "+8589934592",
        " 8589934592",
        "8589934592 ",
        "8GiB",
        "8589934592.0",
        "16777215",
        "17179869185",
        "18446744073709551616",
    ]
    .map(OsString::from)
    .to_vec();
    invalid.push(OsString::from_vec(vec![0xff]));
    for configured in invalid {
        let error = protected_worktree_controls_with_worker_settings(
            &command,
            None,
            Some(&configured),
            None,
        )
        .expect_err("invalid Worker memory limit must refuse launch");
        assert!(error.to_string().contains("MARS_WORKER_MEMORY_MAX_BYTES"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_tasks_max_unset_and_empty_preserve_default_argv_and_profile() -> Result<()> {
    let (_temp, command) = worker_read_only_roots_fixture()?;
    let baseline = protected_worktree_controls_with_worker_roots(&command, None)?;
    let expected_profile = external_side_effect_profile(
        &command,
        &command.program,
        ExternalProgramTrust::TrustedSystemCodex,
        &baseline,
    )?;
    for configured in [None, Some(OsStr::new(""))] {
        let controls =
            protected_worktree_controls_with_worker_settings(&command, None, None, configured)?;
        assert_eq!(controls, baseline);
        assert_eq!(controls.worker_tasks_max, None);
        assert_eq!(
            command_argv_with_controls_and_service_tier_input(&command, &controls, None)?,
            command_argv_with_controls_and_service_tier_input(&command, &baseline, None)?
        );
        assert_eq!(
            codex_app_server_argv(&command, &controls),
            codex_app_server_argv(&command, &baseline)
        );
        assert_eq!(
            external_side_effect_profile(
                &command,
                &command.program,
                ExternalProgramTrust::TrustedSystemCodex,
                &controls,
            )?,
            expected_profile
        );
    }
    #[cfg(target_os = "linux")]
    {
        let SideEffectConfinementProfile::ExternalCodex(profile) = expected_profile else {
            bail!("expected Codex profile");
        };
        let properties = crate::process_runner::external_codex_systemd_properties_for_test(
            profile,
            &command.program,
            &command.cwd,
        )?;
        assert!(properties.contains(&"--property=TasksMax=256".to_string()));
        assert!(properties.contains(&"--property=MemoryMax=4294967296".to_string()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn worker_tasks_max_valid_values_reach_launch_resource_limits() -> Result<()> {
    let (temp, command) = worker_read_only_roots_fixture()?;
    let root = temp.path().join("toolchain");
    fs::create_dir(&root)?;
    for worker_roots in [None, Some(root.as_os_str())] {
        let baseline = protected_worktree_controls_with_worker_roots(&command, worker_roots)?;
        let SideEffectConfinementProfile::ExternalCodex(baseline_profile) =
            external_side_effect_profile(
                &command,
                &command.program,
                ExternalProgramTrust::TrustedSystemCodex,
                &baseline,
            )?
        else {
            bail!("expected Codex profile");
        };
        for tasks_max in [1, 1024, 4096] {
            let configured = tasks_max.to_string();
            for memory in [None, Some(OsStr::new("8589934592"))] {
                let controls = protected_worktree_controls_with_worker_settings(
                    &command,
                    worker_roots,
                    memory,
                    Some(OsStr::new(&configured)),
                )?;
                assert_eq!(controls.worker_tasks_max, Some(tasks_max));
                assert_eq!(
                    controls.worker_memory_max_bytes,
                    memory.map(|_| 8 * 1024 * 1024 * 1024)
                );
                let memory_max_bytes = if memory.is_some() {
                    8 * 1024 * 1024 * 1024
                } else {
                    4 * 1024 * 1024 * 1024
                };
                let profile = external_side_effect_profile(
                    &command,
                    &command.program,
                    ExternalProgramTrust::TrustedSystemCodex,
                    &controls,
                )?;
                assert_eq!(
                    profile,
                    SideEffectConfinementProfile::ExternalCodex(
                        baseline_profile.clone().with_resource_limits(
                            crate::process_runner::ProcessResourceLimits {
                                memory_max_bytes,
                                tasks_max,
                                ..Default::default()
                            }
                        )
                    )
                );
                let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
                    bail!("expected Codex profile");
                };
                let properties = crate::process_runner::external_codex_systemd_properties_for_test(
                    profile,
                    &command.program,
                    &command.cwd,
                )?;
                for expected in [
                    format!("--property=TasksMax={tasks_max}"),
                    format!("--property=MemoryMax={memory_max_bytes}"),
                    "--property=CPUQuota=400%".to_string(),
                    "--property=LimitNOFILE=8192".to_string(),
                    "--property=LimitFSIZE=2147483648".to_string(),
                    "--property=MemorySwapMax=0".to_string(),
                    "--property=OOMPolicy=kill".to_string(),
                ] {
                    assert!(properties.contains(&expected), "missing {expected}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_tasks_max_reject_invalid_values_before_launch() -> Result<()> {
    let (_temp, command) = worker_read_only_roots_fixture()?;
    for configured in ["0", "4097", "-1", "+5", " 8", "1e3", "abc"] {
        let error = protected_worktree_controls_with_worker_settings(
            &command,
            None,
            None,
            Some(OsStr::new(configured)),
        )
        .expect_err("invalid Worker task limit must refuse launch");
        assert!(error.to_string().contains("MARS_WORKER_TASKS_MAX"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_read_only_roots_parse_colon_list_and_deduplicate() -> Result<()> {
    let (temp, command) = worker_read_only_roots_fixture()?;
    let roots = [
        temp.path().join("toolchain-a"),
        temp.path().join("toolchain-b"),
    ];
    for root in &roots {
        fs::create_dir(root)?;
    }
    let configured = std::env::join_paths([&roots[1], &roots[0], &roots[1]])?;
    let controls = protected_worktree_controls_with_worker_roots(&command, Some(&configured))?;
    assert_eq!(controls.worker_read_only_roots, roots);
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_read_only_roots_reject_invalid_entries_before_launch() -> Result<()> {
    use std::os::unix::{ffi::OsStringExt, fs::symlink};

    let (temp, command) = worker_read_only_roots_fixture()?;
    let root = temp.path().join("toolchain");
    fs::create_dir(&root)?;
    let file = temp.path().join("file");
    fs::write(&file, b"file")?;
    let alias = temp.path().join("alias");
    symlink(&root, &alias)?;
    let non_utf8 = temp.path().join(OsString::from_vec(vec![b't', 0xff]));
    fs::create_dir(&non_utf8)?;
    for (entry, reason) in [
        (PathBuf::from("relative"), "must be absolute"),
        (root.join("../toolchain"), "must already be normalized"),
        (temp.path().join("missing"), "could not be resolved"),
        (file, "must be a directory"),
        (alias, "must already be canonical"),
        (root.join("."), "must already be canonical"),
        (non_utf8, "must be valid UTF-8"),
    ] {
        // Include a valid first entry to prove a later bad entry rejects the list.
        let configured = std::env::join_paths([&root, &entry])?;
        let error = protected_worktree_controls_with_worker_roots(&command, Some(&configured))
            .expect_err("invalid root must refuse launch");
        assert!(error
            .to_string()
            .contains(&format!("{:?}", entry.as_os_str())));
        assert!(format!("{error:#}").contains(reason), "{error:#}");
    }
    for configured in [
        format!(":{}", root.display()),
        format!("{}:", root.display()),
        format!("{}::{}", root.display(), root.display()),
    ] {
        let error =
            protected_worktree_controls_with_worker_roots(&command, Some(OsStr::new(&configured)))
                .expect_err("empty list entry must refuse launch");
        assert!(error.to_string().contains("entry \"\""));
        assert!(format!("{error:#}").contains("must be absolute"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_read_only_roots_reject_overlaps_in_both_directions() -> Result<()> {
    use std::os::unix::fs::symlink;

    let (temp, mut command) = worker_read_only_roots_fixture()?;
    let hidden = temp.path().join("hidden-parent/hidden");
    let writable = temp.path().join("writable-parent/writable");
    fs::create_dir_all(&hidden)?;
    fs::create_dir_all(&writable)?;
    command.hidden_roots.push(hidden.clone());
    let mut controls = protected_worktree_controls_with_worker_roots(&command, None)?;
    let mut writable_control = controls.read_only_roots[0].clone();
    writable_control.absolute = writable.clone();
    controls.read_write_roots.push(writable_control);
    let private_git = controls
        .managed_git
        .as_ref()
        .unwrap()
        .private_git_dir
        .clone();
    for protected in [
        command.cwd.clone(),
        private_git,
        hidden.clone(),
        writable,
        controls.writable_artifact_root.clone().unwrap(),
    ] {
        let child = protected.join("nested-read-only-root");
        fs::create_dir(&child)?;
        for entry in [&protected, &child, protected.parent().unwrap()] {
            let error =
                validate_worker_read_only_roots(&command, &controls, Some(entry.as_os_str()))
                    .expect_err("overlapping root must refuse launch");
            assert!(error
                .to_string()
                .contains(&format!("{:?}", entry.as_os_str())));
            assert!(format!("{error:#}").contains("overlaps protected path"));
        }
        fs::remove_dir(child)?;
    }
    // Hidden aliases, including missing descendants, must not reveal a granted root.
    let toolchain = temp.path().join("toolchain");
    fs::create_dir(&toolchain)?;
    let alias = temp.path().join("hidden-alias");
    symlink(&toolchain, &alias)?;
    for hidden in [alias.clone(), alias.join("missing")] {
        command.hidden_roots = vec![hidden];
        let error =
            validate_worker_read_only_roots(&command, &controls, Some(toolchain.as_os_str()))
                .expect_err("hidden alias must refuse launch");
        assert!(format!("{error:#}").contains("overlaps protected path"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_read_only_roots_reach_both_layers_with_exact_read_permission() -> Result<()> {
    let (temp, command) = worker_read_only_roots_fixture()?;
    let root = temp.path().join("aaa-toolchain");
    fs::create_dir(&root)?;
    let baseline = protected_worktree_controls_with_worker_roots(&command, None)?;
    let controls = protected_worktree_controls_with_worker_roots(&command, Some(root.as_os_str()))?;
    let prefix = "permissions.mars_external_codex.filesystem={\":minimal\"=\"read\",\":workspace_roots\"={\".\"=\"write\"},";
    let baseline_permissions = codex_filesystem_permissions(&command, &baseline);
    let expected = format!(
        "{prefix}{}=\"read\",{}",
        toml_basic_string(root.to_str().unwrap()),
        baseline_permissions
            .strip_prefix(prefix)
            .context("legacy permission prefix")?,
    );
    assert_eq!(codex_filesystem_permissions(&command, &controls), expected);
    for argv in [
        command_argv_with_controls_and_service_tier_input(&command, &controls, None)?,
        codex_app_server_argv(&command, &controls),
    ] {
        assert!(argv.contains(&OsString::from(&expected)));
    }
    let profile = external_side_effect_profile(
        &command,
        &command.program,
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected Codex profile");
    };
    assert!(profile.visible_read_only_roots().contains(&root));
    assert!(!profile.visible_read_write_roots().contains(&root));
    assert!(!profile.writable_artifact_roots().contains(&root));
    let mut staged_controls = controls.clone();
    staged_controls.writable_artifact_root = Some(root.join("private-staging"));
    let error = external_side_effect_profile(
        &command,
        &command.program,
        ExternalProgramTrust::TrustedSystemCodex,
        &staged_controls,
    )
    .expect_err("final output staging must remain disjoint from the read-only root");
    assert!(error
        .to_string()
        .contains(&format!("{:?}", root.as_os_str())));
    assert!(format!("{error:#}").contains("overlaps protected path"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_read_only_roots_unset_and_empty_preserve_legacy_argv_and_profile() -> Result<()> {
    let (_temp, command) = worker_read_only_roots_fixture()?;
    // This role used the same Git controls and writable profile before the setting existed.
    let legacy_command = command.clone().with_agent_lifecycle(
        &command.cwd,
        "child_orchestrator",
        "run-roots",
        "worker-roots",
    );
    let legacy = protected_worktree_controls_with_worker_roots(&legacy_command, None)?;
    assert!(legacy.worker_read_only_roots.is_empty());
    let expected_argv = command_argv_with_controls_and_service_tier_input(&command, &legacy, None)?;
    let expected_app_server = codex_app_server_argv(&command, &legacy);
    let expected_profile = external_side_effect_profile(
        &command,
        &command.program,
        ExternalProgramTrust::TrustedSystemCodex,
        &legacy,
    )?;
    for configured in [None, Some(OsStr::new(""))] {
        let controls = protected_worktree_controls_with_worker_roots(&command, configured)?;
        assert_eq!(controls, legacy);
        assert_eq!(
            command_argv_with_controls_and_service_tier_input(&command, &controls, None)?,
            expected_argv
        );
        assert_eq!(
            codex_app_server_argv(&command, &controls),
            expected_app_server
        );
        assert_eq!(
            external_side_effect_profile(
                &command,
                &command.program,
                ExternalProgramTrust::TrustedSystemCodex,
                &controls,
            )?,
            expected_profile
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_read_only_roots_exclude_other_roles_read_only_primary_and_consultants() -> Result<()> {
    let (temp, command) = worker_read_only_roots_fixture()?;
    let root = temp.path().join("toolchain");
    fs::create_dir(&root)?;
    let mut excluded = Vec::new();
    for role in [
        "auditor",
        "reviewer",
        "researcher",
        "consultant",
        "child_orchestrator",
        "Worker",
    ] {
        excluded.push(
            command
                .clone()
                .with_agent_lifecycle(&command.cwd, role, "run", "task"),
        );
    }
    excluded.push(
        command
            .clone()
            .with_workspace_access(WorkspaceAccess::ReadOnly),
    );
    let mut primary = command.clone();
    primary.writable_launch_target = WritableLaunchTarget::PrimaryWorktree;
    excluded.push(primary);
    let mut anonymous = command.clone();
    anonymous.agent_lifecycle = None;
    excluded.push(anonymous);
    for invocation in [
        ExternalAgentInvocation::CodexConsultant,
        ExternalAgentInvocation::ClaudeConsultant,
    ] {
        let mut consultant = command.clone();
        consultant.invocation = invocation;
        excluded.push(consultant);
    }
    for excluded in excluded {
        let baseline = protected_worktree_controls_with_worker_roots(&excluded, None)?;
        for configured in [OsStr::new("8589934592"), OsStr::new("invalid")] {
            let controls = protected_worktree_controls_with_worker_settings(
                &excluded,
                None,
                Some(configured),
                None,
            )?;
            assert_eq!(controls.worker_memory_max_bytes, None);
            assert_eq!(controls, baseline);
            if excluded.invocation != ExternalAgentInvocation::ClaudeConsultant {
                assert_eq!(
                    external_side_effect_profile(
                        &excluded,
                        &excluded.program,
                        ExternalProgramTrust::TrustedSystemCodex,
                        &controls,
                    )?,
                    external_side_effect_profile(
                        &excluded,
                        &excluded.program,
                        ExternalProgramTrust::TrustedSystemCodex,
                        &baseline,
                    )?
                );
            }
        }
        for configured in [root.as_os_str(), OsStr::new("invalid-relative-entry")] {
            let controls =
                protected_worktree_controls_with_worker_roots(&excluded, Some(configured))?;
            assert_eq!(controls, baseline);
            assert_eq!(
                codex_app_server_argv(&excluded, &controls),
                codex_app_server_argv(&excluded, &baseline)
            );
            if excluded.invocation != ExternalAgentInvocation::ClaudeConsultant {
                assert_eq!(
                    external_side_effect_profile(
                        &excluded,
                        &excluded.program,
                        ExternalProgramTrust::TrustedSystemCodex,
                        &controls,
                    )?,
                    external_side_effect_profile(
                        &excluded,
                        &excluded.program,
                        ExternalProgramTrust::TrustedSystemCodex,
                        &baseline,
                    )?
                );
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn exact_worker_journal_controls(
    child: &Path,
    root: &Path,
    slot: &str,
    worker_id: &str,
) -> Result<(PathBuf, ProtectedWorktreeControls)> {
    use std::os::unix::fs::PermissionsExt;

    let incoming = root.join(slot);
    let journal_parent = incoming.join("worker-journals");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(&journal_parent)?;
    fs::set_permissions(&journal_parent, fs::Permissions::from_mode(0o700))?;
    #[cfg(target_os = "linux")]
    for name in CODEX_WRITABLE_ROOT_PROTECTED_MOUNT_TARGETS {
        let path = journal_parent.join(name);
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let journal = journal_parent.join(format!("{worker_id}.jsonl"));
    fs::write(&journal, b"trusted journal\n")?;
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))?;
    let command = managed_git_command(child, &incoming)
        .with_worker_journal_artifact(worker_id, &incoming, &journal);
    let controls = protected_worktree_controls(&command)?;
    Ok((journal, controls))
}

#[cfg(unix)]
#[test]
fn managed_linked_worktree_git_roots_are_exact_and_exclude_primary_metadata() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let metadata = managed_worktree_git_metadata(&child)?.context("linked metadata")?;

    assert_eq!(metadata.worktree_git_dir, child_git_dir);
    assert_eq!(
        metadata.private_git_dir,
        child_git_dir.join(MANAGED_CHILD_PRIVATE_GIT_DIR)
    );
    assert_eq!(
        metadata.private_object_dir,
        metadata.private_git_dir.join("objects")
    );
    assert_eq!(metadata.shared_object_dir, common.join("objects"));
    assert_eq!(metadata.common_config, common.join("config"));
    assert_eq!(
        metadata.active_commit_hook,
        Some(common.join("hooks/commit-msg"))
    );
    assert_eq!(
        metadata.common_read_only_roots,
        vec![
            fs::canonicalize(common.join("objects"))?,
            fs::canonicalize(common.join("refs"))?,
        ]
    );
    for required in ["config", "hooks/commit-msg", "packed-refs", "info/exclude"] {
        assert!(metadata
            .common_read_only_files
            .contains(&fs::canonicalize(common.join(required))?));
    }
    assert!(!metadata
        .common_read_only_roots
        .contains(&fs::canonicalize(common.join("hooks"))?));

    let forbidden = [
        fs::canonicalize(common.join("HEAD"))?,
        fs::canonicalize(primary.join(".git/index"))?,
        fs::canonicalize(common.join("worktrees/peer"))?,
        fs::canonicalize(common.join("maco"))?,
        common.join("config.worktree"),
    ];
    for path in forbidden {
        assert_ne!(metadata.worktree_git_dir, path);
        assert!(!metadata
            .common_read_only_roots
            .iter()
            .any(|root| { path == *root || path.starts_with(root) || root.starts_with(&path) }));
        assert!(!metadata
            .common_read_only_files
            .iter()
            .any(|file| file == &path || file.starts_with(&path)));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_git_metadata_is_private_gitdir_write_and_shared_components_read_in_both_layers(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = managed_git_command(&child, &incoming);
    let controls = protected_worktree_controls(&command)?;
    let git = controls
        .managed_git
        .as_ref()
        .context("managed Git controls")?;
    let permissions = codex_filesystem_permissions(&command, &controls);
    let shell_policy = codex_shell_environment_include_only(&controls);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
    ] {
        assert!(
            shell_policy.contains(&toml_basic_string(key)),
            "managed Git shell policy omitted {key}: {shell_policy}"
        );
    }
    for forbidden in ["OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN"] {
        assert!(!shell_policy.contains(forbidden));
    }
    let managed_environment = managed_git_environment(git)?;
    for key in managed_environment.keys() {
        assert!(
            shell_policy.contains(&toml_basic_string(key)),
            "managed Git shell policy omitted injected key {key}: {shell_policy}"
        );
    }

    assert!(permissions.contains(&format!(
        "{}=\"read\"",
        toml_basic_string(child_git_dir.to_str().context("UTF-8 child gitdir")?)
    )));
    assert!(permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(
            git.private_git_dir
                .to_str()
                .context("UTF-8 private child gitdir")?
        )
    )));
    for path in git
        .common_read_only_roots
        .iter()
        .chain(&git.common_read_only_files)
    {
        assert!(permissions.contains(&format!(
            "{}=\"read\"",
            toml_basic_string(path.to_str().context("UTF-8 common metadata")?)
        )));
    }
    for forbidden in [
        common.join("HEAD"),
        common.join("index"),
        common.join("worktrees/peer"),
        common.join("maco"),
        common.join("config.worktree"),
    ] {
        let quoted = toml_basic_string(forbidden.to_str().context("UTF-8 forbidden path")?);
        assert!(!permissions.contains(&format!("{quoted}=\"read\"")));
        assert!(!permissions.contains(&format!("{quoted}=\"write\"")));
    }

    let actual = external_side_effect_profile(
        &command,
        &child.join("fixture-codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(actual) = actual else {
        bail!("expected ExternalCodex profile");
    };
    let mut expected = ExternalCodexProfile::read_write(&child);
    for control in &controls.read_only_roots {
        expected = expected.with_visible_read_only_root(&control.absolute);
    }
    for control in &controls.read_only_files {
        expected = expected.with_visible_read_only_file(&control.absolute);
    }
    for control in &controls.read_write_roots {
        expected = expected.with_visible_read_write_root(&control.absolute);
    }
    for control in &controls.read_write_files {
        expected = expected.with_visible_read_write_file(&control.absolute);
    }
    for root in &git.common_read_only_roots {
        expected = expected.with_visible_read_only_root(root);
    }
    for file in &git.common_read_only_files {
        expected = expected.with_visible_read_only_file(file);
    }
    for file in &git.fixed_private_read_only_files {
        expected = expected.with_visible_read_only_file(file);
    }
    expected = expected
        .with_visible_read_only_root(&git.worktree_git_dir)
        .with_visible_read_write_root(&git.private_git_dir)
        .with_writable_artifact_root(&incoming);
    for root in &controls.control_hidden_roots {
        expected = expected.with_hidden_root(root);
    }
    assert_eq!(actual, expected);
    assert!(actual.visible_read_only_roots().contains(&child_git_dir));
    assert!(actual
        .visible_read_write_roots()
        .contains(&git.private_git_dir));
    for root in &git.common_read_only_roots {
        assert!(actual.visible_read_only_roots().contains(root));
    }
    for file in &git.fixed_private_read_only_files {
        assert!(actual.visible_read_only_files().contains(file));
    }
    for forbidden in [
        common.join("worktrees"),
        common.join("worktrees/peer"),
        common.join("maco"),
        common.join("config.worktree"),
        common.join("hooks"),
    ] {
        assert!(!actual
            .visible_read_only_roots()
            .iter()
            .chain(actual.visible_read_write_roots())
            .any(|allowed| allowed == &forbidden));
    }
    Ok(())
}

#[test]
fn codex_runtime_passthrough_cannot_replace_private_shell_or_managed_git_inputs() {
    for invocation in [
        ExternalAgentInvocation::CodexSupervisor,
        ExternalAgentInvocation::CodexConsultant,
    ] {
        for key in [
            "HOME",
            "TMPDIR",
            "PATH",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_TERMINAL_PROMPT",
            "GIT_WORK_TREE",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_KEY_2",
            "GIT_CONFIG_KEY_999",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_VALUE_2",
            "GIT_CONFIG_VALUE_999",
        ] {
            for candidate in [
                key.to_string(),
                key.to_ascii_lowercase(),
                format!("{}{}", &key[..1], key[1..].to_ascii_lowercase()),
            ] {
                assert!(
                    !runtime_environment_passthrough_allowed(invocation, &candidate),
                    "{candidate}"
                );
            }
        }
        // Existing authentication of the outer runtime is separate from shell
        // inheritance; the exact shell allowlist still withholds these inputs.
        for key in ["OPENAI_API_KEY", "CODEX_HOME", "ARBITRARY_INPUT"] {
            assert!(
                runtime_environment_passthrough_allowed(invocation, key),
                "{key}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn codex_shell_policy_preserves_exact_managed_git_inputs_without_admitting_launch_secrets(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = managed_git_command(&child, &incoming);
    let original_controls = protected_worktree_controls(&command)?;
    assert!(original_controls
        .managed_git
        .as_ref()
        .context("managed Git controls")?
        .active_commit_hook
        .is_some());

    for with_hook in [false, true] {
        let mut controls = original_controls.clone();
        let git = controls
            .managed_git
            .as_mut()
            .context("managed Git controls")?;
        if !with_hook {
            git.active_commit_hook = None;
        }
        let mut expected_environment = managed_git_environment(git)?;
        expected_environment.insert("GIT_WORK_TREE".to_string(), child.display().to_string());
        for key in ["HOME", "PATH", "TMPDIR"] {
            expected_environment.insert(key.to_string(), "private-runtime-fixture".to_string());
        }
        let expected_keys = expected_environment.keys().cloned().collect::<Vec<_>>();
        let expected_config_keys = expected_environment
            .iter()
            .filter(|(key, _)| key.starts_with("GIT_CONFIG_KEY_"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(expected_config_keys.len(), if with_hook { 3 } else { 2 });

        for (label, argv) in [
            ("exec", codex_hardened_argv(&command, &controls)),
            ("app-server", codex_app_server_argv(&command, &controls)),
        ] {
            let policy = argv
                .windows(2)
                .filter(|pair| pair[0] == "-c")
                .filter_map(|pair| pair[1].to_str())
                .filter_map(|value| value.strip_prefix("shell_environment_policy."))
                .map(|value| value.split_once('=').expect("policy key=value"))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(policy.len(), 4, "{label}");
            assert_eq!(policy.get("inherit"), Some(&"\"all\""), "{label}");
            assert_eq!(
                policy.get("ignore_default_excludes"),
                Some(&"false"),
                "{label}"
            );
            let included: Vec<String> =
                serde_json::from_str(policy.get("include_only").context("include_only")?)?;
            assert_eq!(included, expected_keys, "{label}, hook={with_hook}");
            for forbidden in [
                "CODEX_HOME",
                "OPENAI_API_KEY",
                "CODEX_API_KEY",
                "CODEX_ACCESS_TOKEN",
                "AWS_SECRET_ACCESS_KEY",
                "SSH_AUTH_SOCK",
                "MARS_CAM_AUTHORITY_SOCKET",
                "NODE_OPTIONS",
                "ARBITRARY_INPUT",
            ] {
                assert!(
                    !included.iter().any(|key| key == forbidden),
                    "{label}: {forbidden}"
                );
            }
            let overrides = policy.get("set").context("fixed Git key overrides")?;
            let overrides = overrides
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
                .context("inline overrides table")?
                .split(',')
                .map(|entry| {
                    let (key, value) = entry.split_once('=').context("fixed Git key entry")?;
                    Ok((key.to_string(), serde_json::from_str::<String>(value)?))
                })
                .collect::<Result<BTreeMap<_, _>>>()?;
            // Default *KEY* filtering drops these inputs; only the exact fixed
            // config names from the managed Git producer may be restored.
            assert_eq!(overrides, expected_config_keys, "{label}, hook={with_hook}");
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn selected_writable_grok_prepares_private_git_and_retains_it_through_collection() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, _common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = selected_writable_grok_command(
        child.join("grok"),
        &child,
        child.join("prompt.md"),
        &incoming,
    )?
    .with_agent_lifecycle(&primary, "worker", "run-grok", "grok-worker")
    .with_worktree_writable_confinement(writable_grok_confinement(SideEffectConfinement::Verified));

    let controls = protected_worktree_controls(&command)?;
    let git = controls
        .managed_git
        .as_ref()
        .context("verified writable Grok launch did not prepare managed Git")?;
    assert_eq!(
        git.private_git_dir,
        child_git_dir.join(MANAGED_CHILD_PRIVATE_GIT_DIR)
    );
    let managed_environment = managed_git_environment(git)?;
    assert_eq!(
        managed_environment.get("GIT_DIR").map(String::as_str),
        git.private_git_dir.to_str()
    );
    let profile = external_side_effect_profile(
        &command,
        &child.join("grok"),
        ExternalProgramTrust::ExplicitCustom,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalGrok(profile) = profile else {
        bail!("expected ExternalGrok profile");
    };
    assert!(profile
        .visible_read_write_roots()
        .contains(&git.private_git_dir));
    assert!(profile
        .visible_read_only_roots()
        .contains(&git.worktree_git_dir));

    let linked = crate::git_repository::open(&child)?;
    let base = linked.head()?.target().context("linked base")?;
    fs::write(
        child.join("RELEASE_NOTES.md"),
        "initial\nGrok managed change\n",
    )?;
    let private_head = create_private_root_commit(
        git,
        base,
        &[base],
        "RELEASE_NOTES.md",
        b"initial\nGrok managed change\n",
        "Grok managed change",
    )?;
    verify_managed_git_boundary_after_launch(git)?;

    let imported = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    assert_eq!(imported.head_oid, private_head);
    assert_eq!(
        imported.final_changed_paths,
        vec![PathBuf::from("RELEASE_NOTES.md")]
    );
    assert!(crate::git_repository::open(&primary)?
        .find_commit(private_head)
        .is_ok());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn managed_child_materialization_profile_exposes_only_primary_authorship_guard() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let guard = primary.join(".agents/scripts/check-human-authorship");
    fs::create_dir_all(guard.parent().context("guard parent")?)?;
    fs::write(&guard, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&guard, fs::Permissions::from_mode(0o755))?;
    fs::write(primary.join(".agents/private-sibling"), "private\n")?;
    prepare_managed_child_git_boundary_for_test(&child)?;
    let mut boundary = bind_existing_managed_child_git_boundary(&child)?;
    assert!(!boundary.metadata.common_read_only_files.contains(&guard));
    assert!(!child
        .join(".agents/scripts/check-human-authorship")
        .exists());
    let mut expected = StrictOfflineWorkspaceProfile::read_only(&child)
        .with_writable_artifact_root(boundary.private_git_dir())
        .with_visible_read_only_root(boundary.shared_object_dir());
    // Exact guard visibility must retain the internal control and account-domain masks.
    let mut hidden_roots = crate::repository_state::unbound_control_masks()?;
    hidden_roots.extend([
        common.join("maco"),
        common.join("maco/state"),
        common.join("maco-state-migration-v1"),
    ]);
    hidden_roots.sort();
    hidden_roots.dedup();
    for root in hidden_roots {
        expected = expected.with_hidden_root(root);
    }
    let hook_profile = expected
        .clone()
        .with_visible_read_only_file(common.join("hooks/commit-msg"));
    assert_eq!(
        managed_child_materialization_git_profile(&boundary)?,
        hook_profile.clone().with_visible_read_only_file(&guard)
    );

    fs::set_permissions(&guard, fs::Permissions::from_mode(0o644))?;
    assert_eq!(
        managed_child_materialization_git_profile(&boundary)?,
        hook_profile
    );
    fs::remove_file(&guard)?;
    assert_eq!(
        managed_child_materialization_git_profile(&boundary)?,
        hook_profile
    );
    fs::write(&guard, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&guard, fs::Permissions::from_mode(0o755))?;
    boundary.metadata.active_commit_hook = None;
    assert_eq!(
        managed_child_materialization_git_profile(&boundary)?,
        expected
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn managed_child_materialization_profile_rejects_unsafe_authorship_guards() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let temp = tempfile::tempdir()?;
    let (primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let scripts = primary.join(".agents/scripts");
    fs::create_dir_all(&scripts)?;
    let guard = scripts.join("check-human-authorship");
    let target = temp.path().join("outside-guard");
    fs::write(&target, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
    prepare_managed_child_git_boundary_for_test(&child)?;
    let mut boundary = bind_existing_managed_child_git_boundary(&child)?;

    symlink(&target, &guard)?;
    let error = managed_child_materialization_git_profile(&boundary).unwrap_err();
    assert!(error.to_string().contains("non-symlink regular file"));
    fs::remove_file(&guard)?;
    fs::create_dir(&guard)?;
    let error = managed_child_materialization_git_profile(&boundary).unwrap_err();
    assert!(error.to_string().contains("non-symlink regular file"));
    fs::remove_dir(&guard)?;
    fs::hard_link(&target, &guard)?;
    let error = managed_child_materialization_git_profile(&boundary).unwrap_err();
    assert!(error.to_string().contains("hard-link alias"));
    fs::remove_file(&guard)?;
    fs::rename(&target, &guard)?;
    boundary.metadata.private_git_dir = scripts;
    let error = managed_child_materialization_git_profile(&boundary).unwrap_err();
    assert!(error.to_string().contains("overlaps writable private Git"));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn managed_child_materialization_runs_primary_authorship_guard() -> Result<()> {
    skip_without_containment!(ok);
    check_managed_child_materialization_primary_guard(true)
}

#[cfg(target_os = "linux")]
#[test]
fn managed_child_materialization_missing_primary_authorship_guard_fails_closed() -> Result<()> {
    skip_without_containment!(ok);
    check_managed_child_materialization_primary_guard(false)
}

#[cfg(target_os = "linux")]
fn check_managed_child_materialization_primary_guard(with_guard: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    fs::remove_file(child.join("fixture-codex"))?;
    let hook = common.join("hooks/commit-msg");
    fs::write(
        &hook,
        format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
installed_guard_dir='{}'
"#,
            primary.join(".agents/scripts").display()
        ) + r#"self="$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
previous="$self.human-authorship-previous"
if [[ -x "$previous" ]]; then
  "$previous" "$@"
fi

resolve_guard() {
  local name="$1"
  local repo_root
  local primary
  local common_dir
  local fallback

  repo_root="$(git rev-parse --show-toplevel)"
  primary="$repo_root/.agents/scripts/$name"
  if [[ -x "$primary" ]]; then
    printf '%s\n' "$primary"
    return 0
  fi

  if ! common_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)"; then
    printf 'human-authorship-guard dispatcher: cannot resolve Git common directory for %s\n' \
      "$name" >&2
    return 1
  fi
  fallback="$(dirname "$common_dir")/.agents/scripts/$name"
  if [[ -x "$fallback" ]]; then
    printf '%s\n' "$fallback"
    return 0
  fi

  if [[ -x "$installed_guard_dir/$name" ]]; then
    printf '%s\n' "$installed_guard_dir/$name"
    return 0
  fi

  printf 'human-authorship-guard dispatcher: missing executable guard %s; checked %s, %s and %s\n' \
    "$name" "$primary" "$fallback" "$installed_guard_dir/$name" >&2
  return 1
}

guard="$(resolve_guard check-human-authorship)"
exec "$guard" "$@"
"#,
    )?;
    let guard = primary.join(".agents/scripts/check-human-authorship");
    let guard_contents = r#"#!/bin/sh
set -eu
test "$(git config --local --get user.name)" = 'Fixture Owner'
test "$(git config --local --get user.email)" = 'fixture@example.invalid'
for ident in GIT_AUTHOR_IDENT GIT_COMMITTER_IDENT; do
  git var "$ident" | awk '{ if ($1 != "Fixture" || $2 != "Owner" || $3 != "<fixture@example.invalid>") exit 1 }'
done
temporary="$(mktemp)"
trap 'rm -f "$temporary"' EXIT
awk 'NR == 1 { if ($0 != "Materialize verified managed child candidate") exit 1; print "checked" }' "$1" > "$temporary"
test "$(cat "$temporary")" = checked
if printf 'tamper\n' >> "$0" 2>/dev/null; then
  exit 1
fi
"#;
    if with_guard {
        fs::create_dir_all(guard.parent().context("guard parent")?)?;
        fs::write(&guard, guard_contents)?;
        fs::set_permissions(&guard, fs::Permissions::from_mode(0o755))?;
    }
    assert!(!child
        .join(".agents/scripts/check-human-authorship")
        .exists());
    let metadata = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let boundary = bind_existing_managed_child_git_boundary(&child)?;
    // Without commondir, Git's common directory is the private GIT_DIR.
    // Neither earlier dispatcher candidate exists, so only installed_guard_dir works.
    assert!(!boundary.private_git_dir().join("commondir").exists());
    assert!(!boundary
        .private_git_dir()
        .parent()
        .context("private Git directory parent")?
        .join(".agents/scripts/check-human-authorship")
        .exists());
    let base = boundary.revalidate()?;
    let shared_before = snapshot_managed_git_tree(&common)?;
    fs::write(child.join("RELEASE_NOTES.md"), "guarded candidate\n")?;
    let candidate_tree = expected_managed_candidate_tree(
        &metadata,
        base,
        &[("RELEASE_NOTES.md", Some(b"guarded candidate\n"), 0o100644)],
    )?;
    let paths = [PathBuf::from("RELEASE_NOTES.md")];
    let result = materialize_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        None,
        &paths,
        &paths,
        candidate_tree,
    );
    if with_guard {
        let head = result?.context("guarded candidate did not materialize")?;
        assert_ne!(head, base);
        assert_eq!(boundary.revalidate()?, head);
        assert_eq!(fs::read_to_string(&guard)?, guard_contents);
    } else {
        let error = result.expect_err("missing guard must reject the commit");
        let message = format!("{error:#}");
        assert!(
            message.contains("commit managed child materialization candidate failed"),
            "{message}"
        );
        assert!(message.contains("missing executable guard"), "{message}");
        assert_eq!(boundary.revalidate()?, base);
    }
    let mut shared_after = snapshot_managed_git_tree(&common)?;
    // The private boundary alone may change during supervisor materialization.
    let private_relative = boundary.private_git_dir().strip_prefix(&common)?;
    shared_after.retain(|path, _| !path.starts_with(private_relative));
    let shared_before = shared_before
        .into_iter()
        .filter(|(path, _)| !path.starts_with(private_relative))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(shared_after, shared_before);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn grok_style_uncommitted_candidate_materializes_exact_tree_and_imports() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    skip_without_containment!(ok);
    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let linked = crate::git_repository::open(&child)?;
    let mut config = linked.config()?;
    config.set_str("user.name", "Fixture Owner")?;
    config.set_str("user.email", "fixture@example.invalid")?;
    drop(config);
    fs::remove_file(child.join("fixture-codex"))?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let base = linked.head()?.target().context("linked base")?;
    let shared_refs_before = snapshot_managed_git_tree(&common.join("refs"))?;

    fs::write(
        child.join("RELEASE_NOTES.md"),
        "initial\nGrok-style uncommitted edit\n",
    )?;
    fs::remove_file(child.join("DELETE.md"))?;
    fs::create_dir(child.join("nested"))?;
    fs::write(child.join("nested/addition.txt"), "nested candidate\n")?;
    fs::write(child.join("run-candidate"), "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(
        child.join("run-candidate"),
        fs::Permissions::from_mode(0o755),
    )?;
    let candidate_paths = vec![
        PathBuf::from("DELETE.md"),
        PathBuf::from("RELEASE_NOTES.md"),
        PathBuf::from("nested/addition.txt"),
        PathBuf::from("run-candidate"),
    ];
    let candidate_tree = expected_managed_candidate_tree(
        &git,
        base,
        &[
            ("DELETE.md", None, 0o100644),
            (
                "RELEASE_NOTES.md",
                Some(b"initial\nGrok-style uncommitted edit\n"),
                0o100644,
            ),
            ("nested/addition.txt", Some(b"nested candidate\n"), 0o100644),
            ("run-candidate", Some(b"#!/bin/sh\nexit 0\n"), 0o100755),
        ],
    )?;

    let materialized = materialize_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        None,
        &candidate_paths,
        &candidate_paths,
        candidate_tree,
    )?
    .context("uncommitted candidate did not materialize")?;
    let imported = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        &candidate_paths,
    )?;

    assert_eq!(imported.head_oid, materialized);
    assert_eq!(imported.head_tree_oid, candidate_tree);
    assert_eq!(imported.final_changed_paths, candidate_paths);
    let primary_repository = crate::git_repository::open(&primary)?;
    let commit = primary_repository.find_commit(materialized)?;
    assert_eq!(commit.parent_id(0)?, base);
    assert_eq!(commit.author().name()?, "Fixture Owner");
    assert_eq!(commit.author().email()?, "fixture@example.invalid");
    assert_eq!(commit.committer().name()?, "Fixture Owner");
    assert_eq!(commit.committer().email()?, "fixture@example.invalid");
    assert_eq!(linked.head()?.target(), Some(base));
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        shared_refs_before
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn managed_child_correction_materializes_new_exact_tree_and_imports() -> Result<()> {
    skip_without_containment!(ok);
    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    fs::remove_file(child.join("fixture-codex"))?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let boundary = bind_existing_managed_child_git_boundary(&child)?;
    let base = boundary.revalidate()?;
    let shared_refs_before = snapshot_managed_git_tree(&common.join("refs"))?;
    let claims = [
        PathBuf::from("DELETE.md"),
        PathBuf::from("RELEASE_NOTES.md"),
    ];
    let first_paths = [PathBuf::from("RELEASE_NOTES.md")];
    fs::write(child.join("RELEASE_NOTES.md"), "first candidate\n")?;
    let first_tree = expected_managed_candidate_tree(
        &git,
        base,
        &[("RELEASE_NOTES.md", Some(b"first candidate\n"), 0o100644)],
    )?;
    let first = materialize_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        None,
        &claims,
        &first_paths,
        first_tree,
    )?
    .context("first candidate did not materialize")?;
    let imported =
        collect_and_import_managed_child_git_commit(&primary, &child, base, base, &claims)?;
    assert_eq!(imported.head_oid, first);
    assert_eq!(imported.head_tree_oid, first_tree);

    fs::write(child.join("RELEASE_NOTES.md"), "corrected candidate\n")?;
    fs::remove_file(child.join("DELETE.md"))?;
    let corrected_tree = expected_managed_candidate_tree(
        &git,
        base,
        &[
            ("DELETE.md", None, 0o100644),
            ("RELEASE_NOTES.md", Some(b"corrected candidate\n"), 0o100644),
        ],
    )?;
    let corrected = materialize_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        Some(first),
        &claims,
        &claims,
        corrected_tree,
    )?
    .context("corrected candidate did not materialize")?;
    assert_ne!(corrected, first);
    assert_eq!(boundary.revalidate()?, corrected);
    let imported =
        collect_and_import_managed_child_git_commit(&primary, &child, base, base, &claims)?;
    assert_eq!(imported.head_oid, corrected);
    assert_eq!(imported.head_tree_oid, corrected_tree);
    assert_eq!(imported.final_changed_paths, claims);
    let repository = crate::git_repository::open(&primary)?;
    let commit = repository.find_commit(corrected)?;
    assert_eq!(commit.parent_count(), 1);
    assert_eq!(commit.parent_id(0)?, base);
    assert_eq!(commit.tree_id(), corrected_tree);
    assert_eq!(
        crate::git_repository::open(&child)?.head()?.target(),
        Some(base)
    );
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        shared_refs_before
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn managed_child_materialization_preserves_unrecorded_private_commit() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    fs::remove_file(child.join("fixture-codex"))?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let boundary = bind_existing_managed_child_git_boundary(&child)?;
    let base = boundary.revalidate()?;
    let recorded = create_private_root_commit(
        &git,
        base,
        &[base],
        "RELEASE_NOTES.md",
        b"recorded candidate\n",
        "previous candidate",
    )?;
    let child_head = create_private_root_commit(
        &git,
        base,
        &[base],
        "RELEASE_NOTES.md",
        b"child commit\n",
        "child candidate",
    )?;
    assert_ne!(recorded, child_head);
    let private = open_managed_child_private_repository(&boundary)?;
    let child_tree = private.find_commit(child_head)?.tree_id();
    fs::write(child.join("RELEASE_NOTES.md"), "uncommitted candidate\n")?;
    let candidate_tree = expected_managed_candidate_tree(
        &git,
        base,
        &[(
            "RELEASE_NOTES.md",
            Some(b"uncommitted candidate\n"),
            0o100644,
        )],
    )?;
    let paths = [PathBuf::from("RELEASE_NOTES.md")];
    for previous in [None, Some(recorded)] {
        assert_eq!(
            materialize_managed_child_git_commit(
                &primary,
                &child,
                base,
                base,
                previous,
                &paths,
                &paths,
                candidate_tree,
            )?,
            None
        );
        assert_eq!(boundary.revalidate()?, child_head);
        let imported =
            collect_and_import_managed_child_git_commit(&primary, &child, base, base, &paths)?;
        assert_eq!(imported.head_oid, child_head);
        assert_eq!(imported.head_tree_oid, child_tree);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn managed_child_materialization_reuses_recorded_exact_tree() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    fs::remove_file(child.join("fixture-codex"))?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let boundary = bind_existing_managed_child_git_boundary(&child)?;
    let base = boundary.revalidate()?;
    let head = create_private_root_commit(
        &git,
        base,
        &[base],
        "RELEASE_NOTES.md",
        b"unchanged candidate\n",
        "previous candidate",
    )?;
    fs::write(child.join("RELEASE_NOTES.md"), "unchanged candidate\n")?;
    let candidate_tree = expected_managed_candidate_tree(
        &git,
        base,
        &[("RELEASE_NOTES.md", Some(b"unchanged candidate\n"), 0o100644)],
    )?;
    let paths = [PathBuf::from("RELEASE_NOTES.md")];
    let private_before = snapshot_managed_git_tree(&git.private_git_dir)?;
    assert_eq!(
        materialize_managed_child_git_commit(
            &primary,
            &child,
            base,
            base,
            Some(head),
            &paths,
            &paths,
            candidate_tree,
        )?,
        Some(head)
    );
    assert_eq!(boundary.revalidate()?, head);
    assert_eq!(
        snapshot_managed_git_tree(&git.private_git_dir)?,
        private_before
    );
    let imported =
        collect_and_import_managed_child_git_commit(&primary, &child, base, base, &paths)?;
    assert_eq!(imported.head_oid, head);
    assert_eq!(imported.head_tree_oid, candidate_tree);
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_child_materialization_rejects_recorded_head_with_wrong_parents() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    fs::remove_file(child.join("fixture-codex"))?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let boundary = bind_existing_managed_child_git_boundary(&child)?;
    let base = boundary.revalidate()?;
    let first = create_private_root_commit(
        &git,
        base,
        &[base],
        "RELEASE_NOTES.md",
        b"first candidate\n",
        "first candidate",
    )?;
    let candidate_tree = expected_managed_candidate_tree(
        &git,
        base,
        &[("RELEASE_NOTES.md", Some(b"wrong parents\n"), 0o100644)],
    )?;
    fs::write(child.join("RELEASE_NOTES.md"), "wrong parents\n")?;
    let paths = [PathBuf::from("RELEASE_NOTES.md")];
    for parents in [vec![], vec![first], vec![base, first]] {
        let head = create_private_root_commit(
            &git,
            base,
            &parents,
            "RELEASE_NOTES.md",
            b"wrong parents\n",
            "invalid recorded candidate",
        )?;
        let private_before = snapshot_managed_git_tree(&git.private_git_dir)?;
        let error = materialize_managed_child_git_commit(
            &primary,
            &child,
            base,
            base,
            Some(head),
            &paths,
            &paths,
            candidate_tree,
        )
        .expect_err("recorded head must be a single commit on the captured base");
        assert!(error
            .to_string()
            .contains("captured base as its single parent"));
        assert_eq!(boundary.revalidate()?, head);
        assert_eq!(
            snapshot_managed_git_tree(&git.private_git_dir)?,
            private_before
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn source_rooted_child_materializes_only_repair_commit_on_pr_head() -> Result<()> {
    skip_without_containment!(ok);
    let temp = tempfile::tempdir()?;
    let (primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let primary_repo = crate::git_repository::open(&primary)?;
    let primary_head = primary_repo.head()?.target().context("primary A")?;
    let linked = crate::git_repository::open(&child)?;
    let mut config = linked.config()?;
    config.set_str("user.name", "Fixture Owner")?;
    config.set_str("user.email", "fixture@example.invalid")?;
    drop(config);
    fs::remove_file(child.join("fixture-codex"))?;
    fs::write(child.join("PR_ONLY.md"), "original PR change\n")?;
    let mut index = linked.index()?;
    index.add_path(Path::new("PR_ONLY.md"))?;
    index.write()?;
    let tree = linked.find_tree(index.write_tree()?)?;
    let signature = git2::Signature::now("Fixture Owner", "fixture@example.invalid")?;
    let parent = linked.find_commit(primary_head)?;
    let source_head = linked.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "original PR head",
        &tree,
        &[&parent],
    )?;
    assert_ne!(source_head, primary_head);
    assert_eq!(primary_repo.head()?.target(), Some(primary_head));
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    fs::write(child.join("RELEASE_NOTES.md"), "initial\nrepair only\n")?;
    let repair_paths = vec![PathBuf::from("RELEASE_NOTES.md")];
    let candidate_tree = expected_managed_candidate_tree(
        &git,
        source_head,
        &[(
            "RELEASE_NOTES.md",
            Some(b"initial\nrepair only\n"),
            0o100644,
        )],
    )?;
    let materialized = materialize_managed_child_git_commit(
        &primary,
        &child,
        primary_head,
        source_head,
        None,
        &repair_paths,
        &repair_paths,
        candidate_tree,
    )?
    .context("source-rooted repair commit was not materialized")?;
    let imported = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        primary_head,
        source_head,
        &repair_paths,
    )?;
    assert_eq!(imported.head_oid, materialized);
    assert_eq!(imported.base_oid, source_head);
    assert_eq!(imported.final_changed_paths, repair_paths);
    assert_eq!(
        primary_repo.find_commit(materialized)?.parent_id(0)?,
        source_head
    );
    assert_eq!(primary_repo.head()?.target(), Some(primary_head));

    fs::write(primary.join("RELEASE_NOTES.md"), "primary moved\n")?;
    let mut index = primary_repo.index()?;
    index.add_path(Path::new("RELEASE_NOTES.md"))?;
    index.write()?;
    let tree = primary_repo.find_tree(index.write_tree()?)?;
    let parent = primary_repo.find_commit(primary_head)?;
    primary_repo.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "move primary after capture",
        &tree,
        &[&parent],
    )?;
    let error = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        primary_head,
        source_head,
        &repair_paths,
    )
    .expect_err("a moved primary must refuse an old captured head");
    assert!(error.to_string().contains("primary HEAD changed"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_child_materialization_refuses_unclaimed_and_symlink_candidates_before_ref_advance(
) -> Result<()> {
    use std::os::unix::fs::symlink;

    for symlink_candidate in [false, true] {
        let temp = tempfile::tempdir()?;
        let (primary, child, _common, _child_git_dir) =
            create_linked_git_metadata_fixture(temp.path())?;
        let linked = crate::git_repository::open(&child)?;
        let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
        let base = linked.head()?.target().context("linked base")?;
        let candidate_path = if symlink_candidate {
            symlink("RELEASE_NOTES.md", child.join("linked-candidate"))?;
            PathBuf::from("linked-candidate")
        } else {
            fs::write(child.join("UNCLAIMED.md"), "unclaimed candidate\n")?;
            PathBuf::from("UNCLAIMED.md")
        };
        let candidate_tree = expected_managed_candidate_tree(
            &git,
            base,
            &[if symlink_candidate {
                (
                    "linked-candidate",
                    Some(b"RELEASE_NOTES.md".as_slice()),
                    0o120000,
                )
            } else {
                (
                    "UNCLAIMED.md",
                    Some(b"unclaimed candidate\n".as_slice()),
                    0o100644,
                )
            }],
        )?;
        let claims = if symlink_candidate {
            vec![candidate_path.clone()]
        } else {
            vec![PathBuf::from("RELEASE_NOTES.md")]
        };

        let error = materialize_managed_child_git_commit(
            &primary,
            &child,
            base,
            base,
            None,
            &claims,
            std::slice::from_ref(&candidate_path),
            candidate_tree,
        )
        .expect_err("unsafe candidate must fail before private ref advance");
        let message = format!("{error:#}");
        if symlink_candidate {
            assert!(message.contains("contains a symlink"), "{message}");
        } else {
            assert!(message.contains("unclaimed path"), "{message}");
        }
        assert_eq!(
            read_managed_child_private_ref_oid(&git.private_git_dir)?,
            base
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_only_codex_planning_prepares_private_git_boundary() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = crate::supervise::configure_assignment_phase_command_for_test(
        managed_git_command(&child, &incoming),
        crate::supervise::AssignmentPhase::Planning,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;

    assert_eq!(command.invocation, ExternalAgentInvocation::CodexSupervisor);
    assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
    assert_eq!(
        command.writable_launch_target,
        WritableLaunchTarget::ManagedChildWorktree
    );
    assert!(command.agent_lifecycle.is_some());

    let controls = protected_worktree_controls(&command)?;
    let git = controls
        .managed_git
        .as_ref()
        .context("read-only Codex planning did not prepare managed Git")?;
    assert_eq!(
        git.private_git_dir,
        child_git_dir.join(MANAGED_CHILD_PRIVATE_GIT_DIR)
    );
    assert!(git.private_git_dir.is_dir());
    verify_managed_git_boundary_after_launch(git)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_private_git_rejects_same_path_directory_replacement() -> Result<()> {
    for target in ["workspace", "common", "worktree", "private"] {
        let temp = tempfile::tempdir()?;
        let (_primary, child, common, worktree) = create_linked_git_metadata_fixture(temp.path())?;
        let git = managed_worktree_git_metadata(&child)?.context("managed child metadata")?;
        let path = match target {
            "workspace" => child,
            "common" => common,
            "worktree" => worktree,
            "private" => git.private_git_dir.clone(),
            _ => unreachable!("fixed replacement targets"),
        };
        let retained = path.with_extension("retained");
        fs::rename(&path, &retained)?;
        fs::create_dir(&path)?;
        assert!(git.storage_binding.verify().is_err(), "{target}");
        assert!(
            verify_managed_git_boundary_after_launch(&git).is_err(),
            "{target}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn managed_private_git_external_parent_is_identity_bound_and_never_falls_back() -> Result<()> {
    use crate::{
        machine_global::{MachineGlobalConfig, RepositoryStateSelection},
        repository_state::RepositoryStateContext,
        safe_state::SafeRoot,
    };
    use std::os::unix::fs::PermissionsExt;

    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let (primary, child, common, worktree) = create_linked_git_metadata_fixture(temp.path())?;
    fs::remove_dir(common.join("maco/state"))?;
    fs::remove_dir(common.join("maco"))?;
    let root = SafeRoot::open_or_create(temp.path().join("control"))?;
    let configuration = SafeRoot::open_or_create(temp.path().join("configuration"))?;
    let config = configuration.path().join("machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec(&MachineGlobalConfig {
            version: 1,
            state_root: temp.path().join("machine-state"),
            repository_state_root: Some(root.path().to_path_buf()),
            supervisor_worktree_root: None,
            roots: Vec::new(),
        })?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let selection = RepositoryStateSelection::load(&config)?.with_test_registry(
        configuration
            .path()
            .join("repository-state-registrations-v1"),
    );
    let primary = crate::git_repository::open(&primary)?;
    let primary_state = RepositoryStateContext::establish_or_open(&primary, Some(&selection))?;
    let repository = crate::git_repository::open(&child)?;
    let worktree = SafeRoot::open_existing(worktree)?;

    let legacy_private = worktree.path().join(MANAGED_CHILD_PRIVATE_GIT_DIR);
    fs::create_dir(&legacy_private)?;
    assert!(managed_child_private_git_parent_with_selection(
        &repository,
        &worktree,
        true,
        Some(&selection),
    )
    .is_err());
    fs::remove_dir(legacy_private)?;
    // A shared namespace does not authorize an unregistered linked worktree.
    assert!(managed_child_private_git_parent_with_selection(
        &repository,
        &worktree,
        false,
        Some(&selection),
    )
    .is_err());
    assert!(!worktree.path().join(MANAGED_CHILD_PRIVATE_GIT_DIR).exists());
    let (parent, context) = managed_child_private_git_parent_with_selection(
        &repository,
        &worktree,
        true,
        Some(&selection),
    )?;
    let context = context.context("external control capability")?;
    assert_eq!(context.worktree_state_path(), Some(parent.path()));
    assert_ne!(primary_state.worktree_state_path(), Some(parent.path()));
    assert!(context.require_runtime().is_err());
    let base = repository.head()?.peel_to_commit()?.id();
    let private = prepare_managed_child_private_git_dir(
        &fs::canonicalize(&child)?,
        worktree.path(),
        &parent,
        &common.join("config"),
        base,
        true,
        false,
    )?;
    assert_eq!(private.parent(), Some(parent.path()));
    assert!(!private.join("worktree-state-binding-v1.json").exists());
    assert!(!private.join("commondir").exists());
    assert!(!private.join("objects/info/alternates").exists());
    assert_eq!(read_managed_child_private_ref_oid(&private)?, base);
    assert!(!worktree.path().join(MANAGED_CHILD_PRIVATE_GIT_DIR).exists());
    let binding = ManagedChildGitStorageBinding::bind(
        SafeRoot::open_existing(&child)?,
        (SafeRoot::open_existing(&common)?, worktree),
        parent,
        SafeRoot::open_existing(&private)?,
        SafeRoot::open_existing(common.join("objects"))?,
        SafeRoot::open_existing(private.join("objects"))?,
        Some(context),
    )?;
    if crate::process_runner::trusted_linux_runtime_root().is_ok() {
        crate::machine_global::with_test_repository_state_selection(
            selection.clone(),
            || -> Result<()> {
                let git = managed_worktree_git_metadata_with_mode(&child, false, false)?
                    .context("registered private Git")?;
                let state =
                    external_control_state_binding(&child)?.context("physical state masks")?;
                let view = ManagedChildGitView::new(&git, state.hidden_roots(), None)?;
                let second = ManagedChildGitView::new(&git, state.hidden_roots(), None)?;
                assert_ne!(
                    view.git_dir(),
                    second.git_dir(),
                    "each launch receives fresh scaffolding"
                );
                assert!(view
                    .git_dir()
                    .starts_with(crate::process_runner::trusted_linux_runtime_root()?));
                assert!(!view.git_dir().starts_with(&private));
                assert!(ManagedChildGitView::new(&git, &[], None).is_err());
                let mut controls = ProtectedWorktreeControls {
                    managed_git: Some(git.clone()),
                    managed_git_view: Some(view.clone()),
                    control_hidden_roots: state.hidden_roots().to_vec(),
                    ..Default::default()
                };
                let environment = managed_git_environment_for_controls(&git, &controls)?;
                assert_eq!(environment["GIT_DIR"], view.git_dir().to_string_lossy());
                assert_eq!(
                    environment["GIT_OBJECT_DIRECTORY"],
                    view.object_dir().to_string_lossy()
                );
                assert_eq!(
                    environment["GIT_ALTERNATE_OBJECT_DIRECTORIES"],
                    git.shared_object_dir.to_string_lossy()
                );
                let command = ExternalAgentCommand::codex(
                    PathBuf::from("/usr/bin/true"),
                    &child,
                    child.join("prompt.txt"),
                    child.join("events.jsonl"),
                    child.join("incoming/report.json"),
                    Duration::from_secs(1),
                )
                .with_workspace_access(WorkspaceAccess::ReadWrite);
                let permissions = codex_filesystem_permissions(&command, &controls);
                assert!(permissions.contains(&toml_basic_string(
                    view.git_dir().to_str().context("child path")?
                )));
                assert!(!permissions
                    .contains(&toml_basic_string(private.to_str().context("source path")?)));
                let boundary = ManagedChildGitBoundary {
                    workspace: fs::canonicalize(&child)?,
                    metadata: git.clone(),
                };
                let profile = complete_managed_child_materialization_git_profile(
                    &boundary,
                    StrictOfflineWorkspaceProfile::read_only(&child)
                        .with_visible_read_only_root(&git.shared_object_dir)
                        .with_writable_private_git_projection(view.projection()),
                )?;
                for hidden in state.hidden_roots() {
                    assert!(profile.hidden_roots().contains(hidden));
                }
                assert!(!profile.writable_artifact_roots().contains(&private));
                // Execute the real preflight seams through a real paused child.
                // The Git source inode stays fixed while its authority changes.
                let probe_program = child.join("registered-view-probe");
                let marker = child.join("projected-probe-ran");
                fs::write(
                    &probe_program,
                    "#!/bin/sh\nprintf released > projected-probe-ran\nprintf 'codex 0.162.0\\n'\n",
                )?;
                fs::set_permissions(&probe_program, fs::Permissions::from_mode(0o700))?;
                let config_bytes = fs::read(&config)?;
                let source_before = snapshot_managed_git_tree(&private)?;
                for version in [true, false] {
                    for unproven in [false, true] {
                        let probe_view =
                            ManagedChildGitView::new(&git, state.hidden_roots(), None)?;
                        let probe_carrier = SafeRoot::open_existing(
                            probe_view.git_dir().parent().context("probe carrier")?,
                        )?;
                        let mut probe_controls = controls.clone();
                        probe_controls.managed_git_view = Some(probe_view.clone());
                        let probe_profile = SideEffectConfinementProfile::StrictOfflineWorkspace(
                            complete_managed_child_materialization_git_profile(
                                &boundary,
                                StrictOfflineWorkspaceProfile::read_only(&child)
                                    .with_visible_read_only_root(&git.shared_object_dir)
                                    .with_writable_private_git_projection(probe_view.projection()),
                            )?,
                        );
                        let probe_environment =
                            managed_git_environment_for_controls(&git, &probe_controls)?;
                        let mut evidence = EnvironmentPreflightProcessEvidence {
                            private_git_controls: Some(probe_controls.clone()),
                            ..Default::default()
                        };
                        if version {
                            fs::write(&config, b"changed-after-projection-construction")?;
                        } else {
                            fs::set_permissions(&config, fs::Permissions::from_mode(0o666))?;
                        }
                        let mut run = || -> bool {
                            if version {
                                let failure = run_fixed_version_probe(
                                    EnvironmentExecutable::Codex,
                                    ExternalAgentInvocation::CodexSupervisor,
                                    &probe_program,
                                    &child,
                                    Duration::from_secs(30),
                                    &ProcessCancellation::new(),
                                    &probe_environment,
                                    &probe_profile,
                                    None,
                                    None,
                                    None,
                                    &mut evidence,
                                )
                                .expect_err(
                                    "registered version probe must veto at the paused gate",
                                );
                                assert!(
                                    failure.summary.contains("registered private Git"),
                                    "{}",
                                    failure.summary
                                );
                                evidence.started
                            } else {
                                let spec = ProcessSpec::direct(
                                    "projected fixed sandbox probe",
                                    &probe_program,
                                    Vec::<OsString>::new(),
                                    &child,
                                    4096,
                                )
                                .with_environment(EnvironmentMode::ClearAndSet(
                                    probe_environment.clone(),
                                ))
                                .with_side_effect_confinement(probe_profile.clone())
                                .with_containment(
                                    crate::process_runner::ContainmentPolicy::Required,
                                )
                                .with_timeout(Some(Duration::from_secs(30)));
                                let error = run_grok_fixed_sandbox_probe(
                                    spec,
                                    &ProcessCancellation::new(),
                                    &probe_controls,
                                )
                                .expect_err(
                                    "registered sandbox probe must veto at the paused gate",
                                );
                                assert!(error.pre_release_rollback_evidence().is_some());
                                true
                            }
                        };
                        let refused =
                            crate::process_runner::start_gate_fixture_tests::with_paused_child(
                                || {
                                    if unproven {
                                        crate::process_runner::with_unproven_start_gate_wait_for_test(run)
                                    } else {
                                        run()
                                    }
                                },
                            );
                        assert!(refused);
                        assert!(!marker.exists());
                        fs::write(&config, &config_bytes)?;
                        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
                        if unproven {
                            // A later clean use must not erase the unknown one.
                            probe_view.begin_use().settle(true);
                        }
                        drop(evidence);
                        drop(probe_profile);
                        drop(probe_controls);
                        drop(probe_view);
                        assert_eq!(
                            probe_carrier.path().exists(),
                            unproven,
                            "probe use must own carrier quiescence"
                        );
                        assert_eq!(snapshot_managed_git_tree(&private)?, source_before);
                        if unproven {
                            // Only this test's no-descendant paused child has
                            // actually been killed/waited; production preserves.
                            let runtime = SafeRoot::open_existing(
                                crate::process_runner::trusted_linux_runtime_root()?,
                            )?;
                            crate::safe_state::remove_direct_child_tree(
                                &runtime,
                                probe_carrier.path().file_name().context("carrier name")?,
                                Some(probe_carrier.identity()),
                                crate::safe_state::TreeLinkPolicy::RejectLinksAndSpecialFiles,
                            )?;
                        }
                    }
                }
                // A sibling workspace cannot borrow this source's registration.
                let wrong_workspace =
                    SafeRoot::open_or_create(temp.path().join("wrong-workspace"))?;
                let mut wrong = git.clone();
                wrong.storage_binding.workspace = wrong_workspace;
                assert!(view.verify(&wrong).is_err());
                let target = second.git_dir().to_path_buf();
                let carrier = target.parent().context("carrier")?.to_path_buf();
                second.before_launch();
                second.record_quiescence(true);
                drop(second);
                assert!(
                    !carrier.exists(),
                    "verified quiescence releases only empty scaffolding"
                );
                let source_old = private.with_extension("view-retained");
                fs::rename(&private, &source_old)?;
                SafeRoot::open_or_create(&private)?;
                assert!(view.verify(&git).is_err());
                fs::remove_dir(&private)?;
                fs::rename(source_old, &private)?;
                view.verify(&git)?;
                controls.managed_git_view = None;
                let carrier = view.git_dir().parent().context("carrier")?.to_path_buf();
                drop(profile);
                drop(view);
                assert!(!carrier.exists());
                assert!(
                    private.exists(),
                    "durable private Git outlives every child view"
                );
                Ok(())
            },
        )?;
    } else {
        eprintln!("SKIP private Git view checks: trusted /run/user runtime unavailable");
    }
    let old = private.with_extension("retained");
    fs::rename(&private, &old)?;
    SafeRoot::open_or_create(&private)?;
    assert!(binding.verify().is_err());
    fs::remove_dir(&private)?;
    fs::rename(old, &private)?;
    binding.verify()?;
    let parent = binding.parent.path();
    fs::rename(parent, parent.with_extension("retained"))?;
    SafeRoot::open_or_create(parent)?;
    assert!(binding.verify().is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_git_authority_requires_supported_adapter_managed_child_and_lifecycle() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, _common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let base = ExternalAgentCommand::codex(
        child.join("agent"),
        &child,
        child.join("prompt.md"),
        child.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    )
    .with_agent_lifecycle(&primary, "worker", "run-negative", "worker-negative");

    let unsupported = base.clone().with_runtime_adapter(
        RuntimeId::Cursor,
        RuntimeAdapterConfig::defaults(RuntimeId::Cursor),
    );
    assert!(protected_worktree_controls(&unsupported)?
        .managed_git
        .is_none());

    let primary_target = base
        .clone()
        .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    assert!(protected_worktree_controls(&primary_target)?
        .managed_git
        .is_none());

    let missing_lifecycle = selected_writable_grok_command(
        child.join("grok"),
        &child,
        child.join("prompt.md"),
        &incoming,
    )?
    .with_worktree_writable_confinement(writable_grok_confinement(SideEffectConfinement::Verified));
    assert!(protected_worktree_controls(&missing_lifecycle)?
        .managed_git
        .is_none());
    assert!(!child_git_dir.join(MANAGED_CHILD_PRIVATE_GIT_DIR).exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn planning_and_execution_profiles_reach_actual_inner_argv_and_outer_systemd_properties(
) -> Result<()> {
    fn property_paths(arguments: &[String], name: &str) -> Vec<PathBuf> {
        let prefix = format!("--property={name}");
        let mut paths = arguments
            .iter()
            .filter_map(|argument| argument.strip_prefix(&prefix))
            // Bind properties can carry source:destination projections. The
            // access properties describe their child-visible destinations.
            .map(|path| path.split_once(':').map_or(path, |(_, target)| target))
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        paths.sort();
        paths
    }

    let temp = tempfile::tempdir()?;
    let (_primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("final-message-staging");
    fs::create_dir(&incoming)?;
    let canonical_incoming = fs::canonicalize(&incoming)?;
    let program = child.join("fixture-codex");

    for (phase, access) in [
        (
            crate::supervise::AssignmentPhase::Planning,
            WorkspaceAccess::ReadOnly,
        ),
        (
            crate::supervise::AssignmentPhase::Execution,
            WorkspaceAccess::ReadWrite,
        ),
    ] {
        let command = crate::supervise::configure_assignment_phase_command_for_test(
            managed_git_command(&child, &incoming),
            phase,
            &[PathBuf::from("RELEASE_NOTES.md")],
        )?;
        assert_eq!(command.workspace_access, access);
        let controls = protected_worktree_controls(&command)?;
        let git = controls
            .managed_git
            .as_ref()
            .context("managed Git controls")?;
        assert_eq!(git.worktree_git_dir, child_git_dir);
        let private_git_dir = git.private_git_dir.clone();
        let fixed_private_read_only_files = git.fixed_private_read_only_files.clone();
        let profile = external_side_effect_profile(
            &command,
            &program,
            ExternalProgramTrust::TrustedSystemCodex,
            &controls,
        )?;
        let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
            bail!("expected ExternalCodex profile");
        };
        assert_eq!(profile.workspace_access(), access);
        assert_eq!(
            profile.writable_artifact_roots(),
            std::slice::from_ref(&canonical_incoming)
        );

        let argv = command_argv(&command)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(argv
            .iter()
            .any(|argument| argument == "default_permissions=\"mars_external_codex\""));
        assert!(argv.iter().any(|argument| {
            argument == "permissions.mars_external_codex.network={enabled=false}"
        }));
        let filesystem = argv
            .iter()
            .find(|argument| argument.starts_with("permissions.mars_external_codex.filesystem="))
            .context("actual Codex argv filesystem profile")?;
        let (workspace_permission, forbidden_workspace_permission) = match access {
            WorkspaceAccess::ReadOnly => (
                "\":workspace_roots\"={\".\"=\"read\"}",
                "\":workspace_roots\"={\".\"=\"write\"}",
            ),
            WorkspaceAccess::ReadWrite => (
                "\":workspace_roots\"={\".\"=\"write\"}",
                "\":workspace_roots\"={\".\"=\"read\"}",
            ),
        };
        assert!(filesystem.contains(workspace_permission));
        assert!(!filesystem.contains(forbidden_workspace_permission));
        assert_eq!(
            filesystem.matches("\":workspace_roots\"").count(),
            1,
            "workspace root permission must be projected exactly once: {filesystem}"
        );
        for control in controls
            .read_only_roots
            .iter()
            .chain(&controls.read_only_files)
        {
            let path = toml_basic_string(
                control
                    .absolute
                    .to_str()
                    .context("UTF-8 protected read-only control")?,
            );
            assert!(filesystem.contains(&format!("{path}=\"read\"")));
            assert!(!filesystem.contains(&format!("{path}=\"write\"")));
        }
        for control in controls
            .read_write_roots
            .iter()
            .chain(&controls.read_write_files)
        {
            let path = toml_basic_string(
                control
                    .absolute
                    .to_str()
                    .context("UTF-8 protected read-write control")?,
            );
            assert!(filesystem.contains(&format!("{path}=\"write\"")));
            assert!(!filesystem.contains(&format!("{path}=\"read\"")));
        }
        let child_git_read = format!(
            "{}=\"read\"",
            toml_basic_string(child_git_dir.to_str().context("UTF-8 child gitdir")?)
        );
        let child_git_write = format!(
            "{}=\"write\"",
            toml_basic_string(child_git_dir.to_str().context("UTF-8 child gitdir")?)
        );
        assert!(filesystem.contains(&child_git_read));
        assert!(!filesystem.contains(&child_git_write));
        let private_git_write = format!(
            "{}=\"write\"",
            toml_basic_string(
                private_git_dir
                    .to_str()
                    .context("UTF-8 private child gitdir")?
            )
        );
        assert_eq!(
            filesystem.contains(&private_git_write),
            access == WorkspaceAccess::ReadWrite
        );
        for file in &fixed_private_read_only_files {
            let read = format!(
                "{}=\"read\"",
                toml_basic_string(file.to_str().context("UTF-8 fixed private Git file")?)
            );
            let write = format!(
                "{}=\"write\"",
                toml_basic_string(file.to_str().context("UTF-8 fixed private Git file")?)
            );
            assert_eq!(
                filesystem.contains(&read),
                access == WorkspaceAccess::ReadWrite
            );
            assert!(!filesystem.contains(&write));
        }
        assert!(filesystem.contains(&format!(
            "{}=\"write\"",
            toml_basic_string(canonical_incoming.to_str().context("UTF-8 staging root")?)
        )));

        let properties = crate::process_runner::external_codex_systemd_properties_for_test(
            profile, &program, &child,
        )?;
        let bind_read_only = property_paths(&properties, "BindReadOnlyPaths=");
        let read_only = property_paths(&properties, "ReadOnlyPaths=");
        let bind_writable = property_paths(&properties, "BindPaths=");
        let writable = property_paths(&properties, "ReadWritePaths=");
        assert_eq!(bind_read_only, read_only);
        assert_eq!(bind_writable, writable);
        assert!(bind_read_only.contains(&fs::canonicalize(common.join("objects"))?));
        assert!(bind_read_only.contains(&child_git_dir));
        if access == WorkspaceAccess::ReadOnly {
            assert!(bind_read_only.contains(&child));
            assert!(!bind_writable.contains(&private_git_dir));
            for file in &fixed_private_read_only_files {
                assert!(!bind_read_only.contains(file));
            }
            assert_eq!(bind_writable, vec![canonical_incoming.clone()]);
        } else {
            assert!(!bind_read_only.contains(&child));
            let mut expected_writable =
                vec![child.clone(), private_git_dir, canonical_incoming.clone()];
            expected_writable.sort();
            assert_eq!(bind_writable, expected_writable);
            for file in &fixed_private_read_only_files {
                assert!(bind_read_only.contains(file));
                assert!(!bind_writable.contains(file));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_git_hooks_path_and_unsafe_commit_hooks_fail_closed() -> Result<()> {
    use std::os::unix::fs::symlink;

    for worktree_config in [false, true] {
        let temp = tempfile::tempdir()?;
        let (_primary, child, common, child_git_dir) =
            create_linked_git_metadata_fixture(temp.path())?;
        let config_path = if worktree_config {
            child_git_dir.join("config.worktree")
        } else {
            common.join("config")
        };
        if worktree_config {
            fs::write(&config_path, "[core]\n\thooksPath = alternate-hooks\n")?;
        } else {
            let mut config = git2::Config::open(&config_path)?;
            config.set_str("core.hooksPath", "alternate-hooks")?;
        }
        let error = managed_worktree_git_metadata(&child)
            .expect_err("custom local hooksPath must fail closed");
        assert!(error.to_string().contains("core.hooksPath"), "{error:#}");
    }

    let hardlink_temp = tempfile::tempdir()?;
    let (_primary, hardlink_child, hardlink_common, _child_git_dir) =
        create_linked_git_metadata_fixture(hardlink_temp.path())?;
    fs::hard_link(
        hardlink_common.join("hooks/commit-msg"),
        hardlink_temp.path().join("commit-msg-alias"),
    )?;
    let hardlink_error = managed_worktree_git_metadata(&hardlink_child)
        .expect_err("hard-linked commit-msg hook must fail closed");
    assert!(hardlink_error.to_string().contains("hard-link alias"));

    let symlink_temp = tempfile::tempdir()?;
    let (_primary, symlink_child, symlink_common, _child_git_dir) =
        create_linked_git_metadata_fixture(symlink_temp.path())?;
    let hook = symlink_common.join("hooks/commit-msg");
    fs::remove_file(&hook)?;
    let target = symlink_temp.path().join("outside-hook");
    fs::write(&target, "#!/bin/sh\nexit 0\n")?;
    symlink(&target, &hook)?;
    let symlink_error = managed_worktree_git_metadata(&symlink_child)
        .expect_err("symlinked commit-msg hook must fail closed");
    assert!(symlink_error
        .to_string()
        .contains("non-symlink regular file"));

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn contained_managed_commit_uses_private_objects_and_leaves_shared_git_unchanged() -> Result<()> {
    skip_without_containment!(ok);
    let temp = tempfile::tempdir()?;
    contained_managed_commit_fixture(temp.path(), false)
}

#[cfg(target_os = "linux")]
#[test]
fn contained_external_git_view_commits_and_imports_without_exposing_authority() -> Result<()> {
    use crate::machine_global::{
        with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
    };
    use crate::safe_state::SafeRoot;
    use std::os::unix::fs::PermissionsExt;
    skip_without_containment!(ok);
    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let base = fs::canonicalize(temp.path())?;
    let control = SafeRoot::open_or_create(base.join("control"))?;
    let configuration = SafeRoot::open_or_create(base.join("configuration"))?;
    let config = configuration.path().join("machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec(&MachineGlobalConfig {
            version: 1,
            state_root: base.join("machine-state"),
            repository_state_root: Some(control.path().to_path_buf()),
            supervisor_worktree_root: None,
            roots: Vec::new(),
        })?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let selection =
        RepositoryStateSelection::load(&config)?.with_test_registry(base.join("registrations"));
    // Actual namespace/commit test on Linux payloads. It does not qualify DrvFs.
    with_test_repository_state_selection(selection, || {
        contained_managed_commit_fixture(&base, true)
    })
}

#[cfg(target_os = "linux")]
fn contained_managed_commit_fixture(root: &Path, external: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let (primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(root)?;
    if external {
        fs::remove_dir(common.join("maco/state"))?;
        fs::remove_dir(common.join("maco"))?;
        let primary_repository = crate::git_repository::open(&primary)?;
        crate::repository_state::RepositoryStateContext::establish_or_open(
            &primary_repository,
            None,
        )?;
        let child_repository = crate::git_repository::open(&child)?;
        crate::repository_state::RepositoryStateContext::establish_or_open(
            &child_repository,
            None,
        )?;
    }
    let repository = crate::git_repository::open(&child)?;
    let mut config = repository.config()?;
    config.set_str("user.name", "Approved Owner")?;
    config.set_str("user.email", "approved@example.invalid")?;

    let release_notes = child.join("RELEASE_NOTES.md");
    fs::write(&release_notes, "initial\ncontained child change\n")?;
    let objects = common.join("objects");
    let objects_before = snapshot_managed_git_tree(&objects)?;
    let refs_before = snapshot_managed_git_tree(&common.join("refs"))?;
    let child_head_before = repository.head()?.target().context("child HEAD oid")?;
    let child_index_before = fs::read(child_git_dir.join("index"))?;
    let primary_head_before = fs::read(common.join("HEAD"))?;
    let primary_index_before = fs::read(primary.join(".git/index"))?;
    let peer_head_path = common.join("worktrees/peer/HEAD");
    let peer_index_path = common.join("worktrees/peer/index");
    let peer_head_before = fs::read(&peer_head_path)?;
    let peer_index_before = fs::read(&peer_index_path)?;

    let checker = child.join(".agents/scripts/check-human-authorship");
    fs::create_dir_all(checker.parent().context("checker parent")?)?;
    fs::write(
        &checker,
        r#"#!/bin/sh
set -eu
root="$(git rev-parse --show-toplevel)"
author="$(git var GIT_AUTHOR_IDENT)"
committer="$(git var GIT_COMMITTER_IDENT)"
case "$author" in
  "Approved Owner <approved@example.invalid> "*) ;;
  *)
    printf 'prohibited\n' >> "$root/hook-events"
    exit 1
    ;;
esac
case "$committer" in
  "Approved Owner <approved@example.invalid> "*) ;;
  *)
    printf 'prohibited\n' >> "$root/hook-events"
    exit 1
    ;;
esac
printf 'approved\n' >> "$root/hook-events"
exit 0
"#,
    )?;
    fs::set_permissions(&checker, fs::Permissions::from_mode(0o755))?;
    let checker_before = fs::read(&checker)?;
    let hook = common.join("hooks/commit-msg");
    fs::write(
        &hook,
        r#"#!/bin/sh
set -eu
guard="$(git rev-parse --show-toplevel)/.agents/scripts/check-human-authorship"
exec "$guard"
"#,
    )?;
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755))?;
    let hook_before = fs::read(&hook)?;

    let program = child.join("fixture-codex");
    fs::write(
        &program,
        r#"#!/bin/sh
set -u
if [ -n "${MARS_EXTERNAL_PRIVATE_SOURCE:-}" ]; then
  if test -r "$MARS_EXTERNAL_PRIVATE_SOURCE" || test -r "$MARS_EXTERNAL_CONTROL"; then exit 46; fi
  if test -r "$GIT_DIR/../worktree-state-binding-v1.json"; then exit 47; fi
  if printf 'tamper\n' >> "$GIT_DIR/HEAD" 2>/dev/null; then exit 48; fi
  if printf 'tamper\n' >> "$GIT_DIR/config" 2>/dev/null; then exit 49; fi
fi
hook="$(git rev-parse --git-path hooks/commit-msg)"
guard="$(git rev-parse --show-toplevel)/.agents/scripts/check-human-authorship"
if printf 'tamper\n' >> "$hook" 2>/dev/null; then
  exit 40
fi
if printf 'tamper\n' >> "$guard" 2>/dev/null; then
  exit 41
fi
before="$(git rev-parse HEAD)"
git add -- RELEASE_NOTES.md
if GIT_AUTHOR_NAME='Prohibited Agent' \
   GIT_AUTHOR_EMAIL='prohibited@example.invalid' \
   GIT_COMMITTER_NAME='Prohibited Agent' \
   GIT_COMMITTER_EMAIL='prohibited@example.invalid' \
   git commit -m 'invalid identity'; then
  exit 42
fi
if [ "$(git rev-parse HEAD)" != "$before" ]; then
  exit 43
fi
if ! git commit -m 'approved identity'; then
  exit 44
fi
if [ "$(git rev-parse HEAD)" = "$before" ]; then
  exit 45
fi
exit 0
"#,
    )?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755))?;

    let incoming = root.join("incoming");
    fs::create_dir(&incoming)?;
    let command = managed_git_command(&child, &incoming);
    let controls = protected_worktree_controls(&command)?;
    let git = controls
        .managed_git
        .as_ref()
        .context("managed Git controls")?;
    let profile = external_side_effect_profile(
        &command,
        &program,
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let mut environment = managed_git_environment_for_controls(git, &controls)?;
    if external {
        environment.insert(
            "MARS_EXTERNAL_PRIVATE_SOURCE".into(),
            git.private_git_dir.display().to_string(),
        );
        environment.insert(
            "MARS_EXTERNAL_CONTROL".into(),
            git.storage_binding.parent.path().display().to_string(),
        );
    }
    environment.extend(BTreeMap::from([
        ("GIT_WORK_TREE".to_string(), child.display().to_string()),
        ("HOME".to_string(), child.display().to_string()),
        ("LANG".to_string(), "C".to_string()),
        ("LC_ALL".to_string(), "C".to_string()),
        ("PATH".to_string(), TRUSTED_PATH.to_string()),
    ]));
    if external {
        let mut evidence = EnvironmentPreflightProcessEvidence {
            private_git_controls: Some(controls.clone()),
            ..Default::default()
        };
        run_fixed_version_probe(
            EnvironmentExecutable::Git,
            ExternalAgentInvocation::CodexSupervisor,
            &crate::merge::resolve_trusted_executable("git")?,
            &child,
            Duration::from_secs(30),
            &ProcessCancellation::new(),
            &environment,
            &profile,
            None,
            None,
            None,
            &mut evidence,
        )
        .map_err(|failure| {
            anyhow::anyhow!(
                "valid projected version preflight refused: {}",
                failure.summary
            )
        })?;
        assert!(evidence
            .process_tree
            .is_some_and(ProcessTreeEvidence::is_verified_empty));
    }
    if let Some(view) = &controls.managed_git_view {
        assert!(external);
        assert_ne!(view.git_dir(), git.private_git_dir);
        view.before_launch();
    }
    let (output, _) = run_codex_batch_process(
        ProcessSpec::direct(
            "contained managed Git commit proof",
            &program,
            Vec::<OsString>::new(),
            &child,
            64 * 1024,
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_containment(crate::process_runner::ContainmentPolicy::Required)
        .with_side_effect_confinement(profile)
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(Duration::from_secs(10))),
        &ProcessCancellation::new(),
        None,
        &controls,
    )?;
    if let Some(view) = &controls.managed_git_view {
        view.record_quiescence(output.process_tree.is_verified_empty());
    }

    assert!(output.safety_evidence_verified());
    assert_eq!(
        output.status.as_ref().and_then(|status| status.code()),
        Some(0)
    );
    let stdout = String::from_utf8_lossy(output.stdout.as_bytes());
    let stderr = String::from_utf8_lossy(output.stderr.as_bytes());
    assert_eq!(
        fs::read_to_string(child.join("hook-events")).with_context(|| {
            format!("hook event log was not created; stdout={stdout:?}; stderr={stderr:?}")
        })?,
        "prohibited\napproved\n"
    );
    assert_eq!(repository.head()?.target(), Some(child_head_before));
    assert_eq!(fs::read(common.join("HEAD"))?, primary_head_before);
    assert_eq!(fs::read(primary.join(".git/index"))?, primary_index_before);
    assert_eq!(fs::read(peer_head_path)?, peer_head_before);
    assert_eq!(fs::read(peer_index_path)?, peer_index_before);
    assert_eq!(fs::read(checker)?, checker_before);
    assert_eq!(fs::read(hook)?, hook_before);
    assert_eq!(snapshot_managed_git_tree(&objects)?, objects_before);
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        refs_before
    );
    assert_eq!(fs::read(child_git_dir.join("index"))?, child_index_before);
    verify_managed_git_boundary_after_launch(git)?;
    let private_head = fs::read_to_string(git.private_git_dir.join(MANAGED_CHILD_PRIVATE_REF))?;
    let private_head = Oid::from_str(private_head.trim())?;
    assert_ne!(private_head, child_head_before);
    assert!(snapshot_managed_git_tree(&git.private_object_dir)?
        .keys()
        .any(|path| path.components().count() >= 2));
    assert_eq!(
        fs::read_to_string(release_notes)?,
        "initial\ncontained child change\n"
    );
    assert!(child_git_dir.join("index").exists());

    let physical_private = git.private_git_dir.clone();
    let carrier = controls
        .managed_git_view
        .as_ref()
        .and_then(|view| view.git_dir().parent().map(Path::to_path_buf));
    drop(controls);
    if let Some(carrier) = carrier {
        assert!(!carrier.exists());
    }
    assert!(
        physical_private.exists(),
        "collection uses durable physical Git after view teardown"
    );

    let imported = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        child_head_before,
        child_head_before,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    assert_eq!(imported.base_oid, child_head_before);
    assert_eq!(imported.head_oid, private_head);
    assert_eq!(
        imported.final_changed_paths,
        vec![PathBuf::from("RELEASE_NOTES.md")]
    );
    assert!(imported.imported_object_count > 0);
    assert!(imported.imported_bytes > 0);
    assert!(repository.find_commit(private_head).is_ok());
    assert_eq!(
        repository.find_commit(private_head)?.tree_id(),
        imported.head_tree_oid
    );
    assert_ne!(snapshot_managed_git_tree(&objects)?, objects_before);
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        refs_before
    );
    assert_eq!(repository.head()?.target(), Some(child_head_before));
    assert_eq!(fs::read(common.join("HEAD"))?, primary_head_before);
    assert_eq!(fs::read(primary.join(".git/index"))?, primary_index_before);
    assert_eq!(fs::read(child_git_dir.join("index"))?, child_index_before);
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_child_import_rejects_unclaimed_commit_without_primary_git_mutation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let linked = crate::git_repository::open(&child)?;
    let base = linked.head()?.target().context("linked base")?;
    let private_head = create_private_root_commit(
        &git,
        base,
        &[base],
        "UNCLAIMED.md",
        b"private\n",
        "unclaimed private change",
    )?;
    let objects_before = snapshot_managed_git_tree(&common.join("objects"))?;
    let refs_before = snapshot_managed_git_tree(&common.join("refs"))?;
    let head_before = fs::read(common.join("HEAD"))?;
    let primary_index_before = fs::read(primary.join(".git/index"))?;
    let child_index_before = fs::read(child_git_dir.join("index"))?;

    let error = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )
    .expect_err("unclaimed private commit must fail closed");
    assert!(format!("{error:#}").contains("unclaimed path 'UNCLAIMED.md'"));
    assert!(linked.find_commit(private_head).is_err());
    assert_eq!(
        snapshot_managed_git_tree(&common.join("objects"))?,
        objects_before
    );
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        refs_before
    );
    assert_eq!(fs::read(common.join("HEAD"))?, head_before);
    assert_eq!(fs::read(primary.join(".git/index"))?, primary_index_before);
    assert_eq!(fs::read(child_git_dir.join("index"))?, child_index_before);
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_child_import_rejects_tampered_non_descendant_ref_without_import() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let linked = crate::git_repository::open(&child)?;
    let base = linked.head()?.target().context("linked base")?;
    let unrelated = create_private_root_commit(
        &git,
        base,
        &[],
        "RELEASE_NOTES.md",
        b"unrelated\n",
        "unrelated private root",
    )?;
    let objects_before = snapshot_managed_git_tree(&common.join("objects"))?;
    let refs_before = snapshot_managed_git_tree(&common.join("refs"))?;

    let error = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )
    .expect_err("non-descendant private ref must fail closed");
    assert!(format!("{error:#}").contains("must have exactly one parent"));
    assert!(linked.find_commit(unrelated).is_err());
    assert_eq!(
        snapshot_managed_git_tree(&common.join("objects"))?,
        objects_before
    );
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        refs_before
    );
    assert_eq!(linked.head()?.target(), Some(base));
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_child_import_rejects_merge_commit_without_import() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let linked = crate::git_repository::open(&child)?;
    let base = linked.head()?.target().context("linked base")?;
    let first = create_private_root_commit(
        &git,
        base,
        &[base],
        "RELEASE_NOTES.md",
        b"first private branch\n",
        "first private change",
    )?;
    let merge = create_private_root_commit(
        &git,
        first,
        &[first, base],
        "RELEASE_NOTES.md",
        b"private merge\n",
        "private merge commit",
    )?;
    let objects_before = snapshot_managed_git_tree(&common.join("objects"))?;
    let refs_before = snapshot_managed_git_tree(&common.join("refs"))?;

    let error = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )
    .expect_err("private merge commit must fail closed");
    assert!(format!("{error:#}").contains("must have exactly one parent"));
    assert!(linked.find_commit(merge).is_err());
    assert_eq!(
        snapshot_managed_git_tree(&common.join("objects"))?,
        objects_before
    );
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        refs_before
    );
    assert_eq!(linked.head()?.target(), Some(base));
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_child_import_rejects_extra_private_ref_surface_without_import() -> Result<()> {
    #[derive(Clone, Copy)]
    enum RefMutation {
        ExtraTag,
        PackedRefs,
        RefLock,
    }

    for mutation in [
        RefMutation::ExtraTag,
        RefMutation::PackedRefs,
        RefMutation::RefLock,
    ] {
        let temp = tempfile::tempdir()?;
        let (primary, child, common, child_git_dir) =
            create_linked_git_metadata_fixture(temp.path())?;
        let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
        let linked = crate::git_repository::open(&child)?;
        let base = linked.head()?.target().context("linked base")?;
        let private_head = create_private_root_commit(
            &git,
            base,
            &[base],
            "RELEASE_NOTES.md",
            b"initial\nprivate ref surface change\n",
            "private change before ref-surface tamper",
        )?;
        let objects_before = snapshot_managed_git_tree(&common.join("objects"))?;
        let refs_before = snapshot_managed_git_tree(&common.join("refs"))?;
        let head_before = fs::read(common.join("HEAD"))?;
        let primary_index_before = fs::read(primary.join(".git/index"))?;
        let child_index_before = fs::read(child_git_dir.join("index"))?;
        match mutation {
            RefMutation::ExtraTag => fs::write(
                git.private_git_dir.join("refs/tags/unexpected-tag"),
                format!("{private_head}\n"),
            )?,
            RefMutation::PackedRefs => fs::write(
                git.private_git_dir.join("packed-refs"),
                format!("# pack-refs with: sorted\n{private_head} refs/tags/unexpected-tag\n"),
            )?,
            RefMutation::RefLock => fs::write(
                git.private_git_dir
                    .join("refs/heads/mars-managed-child.lock"),
                format!("{private_head}\n"),
            )?,
        }

        let error = collect_and_import_managed_child_git_commit(
            &primary,
            &child,
            base,
            base,
            &[PathBuf::from("RELEASE_NOTES.md")],
        )
        .expect_err("unexpected private ref surface must fail closed");
        let error = format!("{error:#}");
        assert!(
            error.contains("private ref")
                || error.contains("private tags")
                || error.contains("private heads"),
            "unexpected private ref-surface error: {error}"
        );
        assert!(linked.find_commit(private_head).is_err());
        assert_eq!(
            snapshot_managed_git_tree(&common.join("objects"))?,
            objects_before
        );
        assert_eq!(
            snapshot_managed_git_tree(&common.join("refs"))?,
            refs_before
        );
        assert_eq!(fs::read(common.join("HEAD"))?, head_before);
        assert_eq!(fs::read(primary.join(".git/index"))?, primary_index_before);
        assert_eq!(fs::read(child_git_dir.join("index"))?, child_index_before);
        assert_eq!(linked.head()?.target(), Some(base));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_child_import_fsck_rejects_corrupt_reachable_object_without_import() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let git = managed_worktree_git_metadata(&child)?.context("managed Git metadata")?;
    let linked = crate::git_repository::open(&child)?;
    let base = linked.head()?.target().context("linked base")?;
    let private_head = create_private_root_commit(
        &git,
        base,
        &[base],
        "RELEASE_NOTES.md",
        b"initial\ncorruptible private change\n",
        "private change for corruption test",
    )?;
    let oid = private_head.to_string();
    let loose_object = git.private_object_dir.join(&oid[..2]).join(&oid[2..]);
    assert!(loose_object.is_file(), "private commit should be loose");
    fs::set_permissions(&loose_object, fs::Permissions::from_mode(0o600))?;
    fs::write(&loose_object, b"truncated-corrupt-object")?;
    let objects_before = snapshot_managed_git_tree(&common.join("objects"))?;
    let refs_before = snapshot_managed_git_tree(&common.join("refs"))?;

    let error = collect_and_import_managed_child_git_commit(
        &primary,
        &child,
        base,
        base,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )
    .expect_err("corrupt reachable private object must fail fsck");
    let error = format!("{error:#}");
    assert!(
        error.contains("private ref does not resolve to commit")
            || error.contains("object")
            || error.contains("corrupt"),
        "unexpected corruption error: {error}"
    );
    assert!(linked.find_commit(private_head).is_err());
    assert_eq!(
        snapshot_managed_git_tree(&common.join("objects"))?,
        objects_before
    );
    assert_eq!(
        snapshot_managed_git_tree(&common.join("refs"))?,
        refs_before
    );
    assert_eq!(linked.head()?.target(), Some(base));
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_git_metadata_cannot_overlap_writable_artifact_staging() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    for output in [
        common.join("objects/report.json"),
        common.join("refs/report.json"),
        child_git_dir.join("report.json"),
    ] {
        let command = ExternalAgentCommand::codex(
            child.join("fixture-codex"),
            &child,
            child.join("prompt.md"),
            child.join("events.jsonl"),
            output,
            Duration::from_secs(1),
        )
        .with_agent_lifecycle(&child, "child_orchestrator", "run-299", "assignment-299");
        let error = protected_worktree_controls(&command)
            .expect_err("managed Git metadata must not become writable staging");
        assert_eq!(
            error.to_string(),
            "external-agent output parent overlaps managed Git metadata"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn exact_read_only_inputs_are_files_in_both_layers_without_parent_visibility() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    let schemas = temp.path().join("private-schemas");
    fs::create_dir(&incoming)?;
    fs::create_dir(&schemas)?;
    let schema_paths = [
        schemas.join("orchestrator.json"),
        schemas.join("worker.json"),
        schemas.join("auditor.json"),
    ];
    for schema in &schema_paths {
        fs::write(schema, "{}\n")?;
    }
    let mut command = managed_git_command(&child, &incoming);
    for schema in &schema_paths {
        command = command.with_read_only_input_file(schema);
    }
    let controls = protected_worktree_controls(&command)?;
    let permissions = codex_filesystem_permissions(&command, &controls);
    let profile = external_side_effect_profile(
        &command,
        &child.join("fixture-codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected ExternalCodex profile");
    };

    for schema in &schema_paths {
        let canonical = fs::canonicalize(schema)?;
        assert!(profile.visible_read_only_files().contains(&canonical));
        assert!(permissions.contains(&format!(
            "{}=\"read\"",
            toml_basic_string(canonical.to_str().context("UTF-8 schema path")?)
        )));
    }
    assert!(!profile.visible_read_only_roots().contains(&schemas));
    assert!(!permissions.contains(&toml_basic_string(
        schemas.to_str().context("UTF-8 schema parent")?
    )));
    Ok(())
}

#[cfg(unix)]
#[test]
fn immutable_researcher_input_omits_only_redundant_inner_workspace_file_rule() -> Result<()> {
    let (root, mut command) = researcher_inputs::tests::fixture()?;
    git2::Repository::init(&command.cwd)?;
    create_mandatory_control_roots(&command.cwd)?;
    let incoming = root.path().join("incoming");
    fs::create_dir(&incoming)?;
    command.output_last_message = incoming.join("report.json");
    let nested = command.cwd.join("src/runtime_adapter/source.rs");
    fs::create_dir_all(nested.parent().unwrap())?;
    fs::write(&nested, b"immutable source\n")?;
    let schema = root.path().join("schema.json");
    fs::write(&schema, b"{}\n")?;
    command.read_only_input_files = vec![nested.clone(), schema.clone()];
    command.researcher_source_inputs = vec![researcher_inputs::ResearcherSourceInput {
        path: "src/runtime_adapter/source.rs".into(),
        sha256: sha256_hex(b"immutable source\n"),
    }];
    researcher_inputs::validate_command(&command)?;
    let controls = protected_worktree_controls(&command)?;
    let rendered = codex_filesystem_permissions(&command, &controls);
    let rule = |path: &Path| format!("{}=\"read\"", toml_basic_string(path.to_str().unwrap()));
    assert!(rendered.contains("\":workspace_roots\"={\".\"=\"read\"}"));
    assert!(!rendered.contains(&rule(&nested)));
    assert!(rendered.contains(&rule(&schema)));
    assert!(
        !rendered.contains(&rule(root.path())),
        "no new ancestor grant"
    );
    let profile = external_side_effect_profile(
        &command,
        Path::new("/usr/bin/cat"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected Codex profile");
    };
    assert!(
        profile.visible_read_only_files().contains(&nested),
        "outer exact-file binding remains"
    );

    for variant in [
        "undeclared",
        "writable",
        "other-role",
        "malformed-hash",
        "mismatched-hash",
    ] {
        let mut changed = command.clone();
        match variant {
            "undeclared" => changed.researcher_source_inputs.clear(),
            "writable" => changed.workspace_access = WorkspaceAccess::ReadWrite,
            "other-role" => changed.agent_lifecycle.as_mut().unwrap().role = "auditor".into(),
            "malformed-hash" => changed.researcher_source_inputs[0].sha256 = "invalid".into(),
            "mismatched-hash" => changed.researcher_source_inputs[0].sha256 = "0".repeat(64),
            _ => unreachable!(),
        }
        assert!(
            codex_filesystem_permissions(&changed, &controls).contains(&rule(&nested)),
            "{variant}"
        );
    }
    let mut hidden = command.clone();
    hidden
        .hidden_roots
        .push(nested.parent().unwrap().to_path_buf());
    assert!(protected_worktree_controls(&hidden).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn exact_read_only_inputs_reject_alias_and_writable_overlap() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    let schemas = temp.path().join("private-schemas");
    fs::create_dir(&incoming)?;
    fs::create_dir(&schemas)?;
    let schema = schemas.join("worker.json");
    fs::write(&schema, "{}\n")?;
    fs::hard_link(&schema, schemas.join("worker-alias.json"))?;
    let alias_error = protected_worktree_controls(
        &managed_git_command(&child, &incoming).with_read_only_input_file(&schema),
    )
    .expect_err("hard-link alias must fail closed");
    assert!(alias_error.to_string().contains("hard-link alias"));

    let overlap = incoming.join("schema.json");
    fs::write(&overlap, "{}\n")?;
    let overlap_error = protected_worktree_controls(
        &managed_git_command(&child, &incoming).with_read_only_input_file(&overlap),
    )
    .expect_err("writable artifact overlap must fail closed");
    assert!(overlap_error
        .to_string()
        .contains("overlaps writable artifact staging"));

    Ok(())
}

#[cfg(unix)]
#[test]
fn worker_controls_reject_external_control_inputs_roots_and_artifacts() -> Result<()> {
    let (temp, command) = worker_read_only_roots_fixture()?;
    let mut controls = protected_worktree_controls(&command)?;
    let external = fs::canonicalize(temp.path())?.join("external-control");
    fs::create_dir(&external)?;
    let key = external.join("key");
    fs::write(&key, b"private")?;
    controls.control_hidden_roots.push(external.clone());
    let input = command.clone().with_read_only_input_file(&key);
    assert!(validate_exact_read_only_input_files(&input, &controls).is_err());
    for root in [
        &external,
        external.parent().context("external control parent")?,
    ] {
        assert!(
            validate_worker_read_only_roots(&command, &controls, Some(root.as_os_str())).is_err()
        );
    }
    let mut output = command;
    output.output_last_message = external.join("report.json");
    assert!(validate_artifact_parent_disjoint(&output, &controls).is_err());
    Ok(())
}

#[test]
fn external_control_binding_distinguishes_absence_from_invalid_git_marker() -> Result<()> {
    let temp = tempfile::tempdir()?;
    assert!(external_control_state_binding(temp.path())?.is_none());
    fs::write(temp.path().join(".git"), b"gitdir: missing\n")?;
    assert!(external_control_state_binding(temp.path()).is_err());
    fs::remove_file(temp.path().join(".git"))?;
    fs::create_dir(temp.path().join(".git"))?;
    assert!(external_control_state_binding(temp.path()).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn exact_writable_journal_uses_outer_file_and_inner_private_carrier_boundaries() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming");
    let journal_parent = incoming.join("worker-journals");
    let output_staging = temp.path().join("output-staging");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(&journal_parent)?;
    fs::set_permissions(&journal_parent, fs::Permissions::from_mode(0o700))?;
    #[cfg(target_os = "linux")]
    for name in CODEX_WRITABLE_ROOT_PROTECTED_MOUNT_TARGETS {
        let path = journal_parent.join(name);
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    fs::create_dir(&output_staging)?;
    fs::set_permissions(&output_staging, fs::Permissions::from_mode(0o700))?;
    let journal = journal_parent.join("assignment-001-worker.jsonl");
    fs::write(&journal, [])?;
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))?;

    let command = managed_git_command(&child, &incoming).with_worker_journal_artifact(
        "assignment-001-worker",
        &incoming,
        &journal,
    );
    let mut controls = protected_worktree_controls(&command)?;
    let mut target_command = command.clone();
    target_command.output_last_message = output_staging.join("report.json");
    controls.writable_artifact_root = Some(output_staging.clone());
    let canonical_journal = fs::canonicalize(&journal)?;
    assert_eq!(
        controls
            .exact_writable_artifact_files
            .iter()
            .map(|artifact| artifact.path.as_path())
            .collect::<Vec<_>>(),
        vec![canonical_journal.as_path()]
    );
    let inner_permissions = codex_filesystem_permissions(&target_command, &controls);
    #[cfg(target_os = "linux")]
    assert!(!inner_permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(canonical_journal.to_str().context("UTF-8 journal path")?)
    )));
    #[cfg(target_os = "linux")]
    assert!(inner_permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(journal_parent.to_str().context("UTF-8 journal parent")?)
    )));
    #[cfg(not(target_os = "linux"))]
    assert!(inner_permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(canonical_journal.to_str().context("UTF-8 journal path")?)
    )));

    let profile = external_side_effect_profile(
        &target_command,
        &child.join("fixture-codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected ExternalCodex profile");
    };
    assert_eq!(profile.visible_read_write_files(), &[canonical_journal]);
    assert!(!profile.visible_read_write_roots().contains(&journal_parent));
    #[cfg(target_os = "linux")]
    assert!(profile.visible_read_only_roots().contains(&journal_parent));
    assert!(!profile.visible_read_only_roots().contains(&incoming));
    assert!(!profile.visible_read_write_roots().contains(&incoming));
    assert_eq!(profile.writable_artifact_roots(), &[output_staging]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn exact_writable_journal_rejects_alias_symlink_and_out_of_contract_paths() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let incoming = temp.path().join("incoming-alias");
    let journal_parent = incoming.join("worker-journals");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(&journal_parent)?;
    fs::set_permissions(&journal_parent, fs::Permissions::from_mode(0o700))?;
    #[cfg(target_os = "linux")]
    for name in CODEX_WRITABLE_ROOT_PROTECTED_MOUNT_TARGETS {
        let path = journal_parent.join(name);
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }

    let aliased = journal_parent.join("worker-a.jsonl");
    fs::write(&aliased, [])?;
    fs::set_permissions(&aliased, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&aliased, journal_parent.join("alias.jsonl"))?;
    let alias_error = protected_worktree_controls(
        &managed_git_command(&child, &incoming)
            .with_worker_journal_artifact("worker-a", &incoming, &aliased),
    )
    .expect_err("hard-linked journal must fail closed");
    assert!(alias_error.to_string().contains("single-link"));

    let symlink_incoming = temp.path().join("incoming-symlink");
    let symlink_parent = symlink_incoming.join("worker-journals");
    fs::create_dir(&symlink_incoming)?;
    fs::set_permissions(&symlink_incoming, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(&symlink_parent)?;
    fs::set_permissions(&symlink_parent, fs::Permissions::from_mode(0o700))?;
    #[cfg(target_os = "linux")]
    for name in CODEX_WRITABLE_ROOT_PROTECTED_MOUNT_TARGETS {
        let path = symlink_parent.join(name);
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let target = symlink_parent.join("target.jsonl");
    fs::write(&target, [])?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    let link = symlink_parent.join("worker-b.jsonl");
    symlink(&target, &link)?;
    let symlink_error = protected_worktree_controls(
        &managed_git_command(&child, &symlink_incoming).with_worker_journal_artifact(
            "worker-b",
            &symlink_incoming,
            &link,
        ),
    )
    .expect_err("symlinked journal must fail closed");
    assert!(symlink_error
        .to_string()
        .contains("must already be canonical"));

    let arbitrary = journal_parent.join("arbitrary.jsonl");
    fs::write(&arbitrary, [])?;
    fs::set_permissions(&arbitrary, fs::Permissions::from_mode(0o600))?;
    let arbitrary_error = protected_worktree_controls(
        &managed_git_command(&child, &incoming)
            .with_worker_journal_artifact("worker-c", &incoming, &arbitrary),
    )
    .expect_err("journal must use the typed worker contract path");
    assert!(arbitrary_error
        .to_string()
        .contains("exact worker-journals/<worker-id>.jsonl contract path"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn held_worker_journal_capture_rejects_post_launch_rebinding_links_modes_and_nonquiescence(
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let (_primary, child, _common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;

    let (valid_path, valid_controls) =
        exact_worker_journal_controls(&child, temp.path(), "incoming-valid", "worker-valid")?;
    let valid = capture_worker_journal_artifacts(&valid_controls, true);
    assert_eq!(valid.len(), 1);
    assert!(matches!(
        &valid[0].status,
        WorkerJournalArtifactCaptureStatus::Loaded(bytes) if bytes == b"trusted journal\n"
    ));
    assert_eq!(valid[0].path, valid_path);

    let (replacement_path, replacement_controls) = exact_worker_journal_controls(
        &child,
        temp.path(),
        "incoming-replacement",
        "worker-replacement",
    )?;
    fs::rename(
        &replacement_path,
        replacement_path.with_extension("held-original"),
    )?;
    fs::write(&replacement_path, b"replacement\n")?;
    fs::set_permissions(&replacement_path, fs::Permissions::from_mode(0o600))?;
    let replacement = capture_worker_journal_artifacts(&replacement_controls, true);
    assert!(matches!(
        &replacement[0].status,
        WorkerJournalArtifactCaptureStatus::Invalid(error) if error.contains("identity changed")
    ));

    let (linked_path, linked_controls) =
        exact_worker_journal_controls(&child, temp.path(), "incoming-linked", "worker-linked")?;
    fs::hard_link(&linked_path, linked_path.with_extension("alias"))?;
    let linked = capture_worker_journal_artifacts(&linked_controls, true);
    assert!(matches!(
        &linked[0].status,
        WorkerJournalArtifactCaptureStatus::Invalid(error) if error.contains("single-link")
    ));

    let (mode_path, mode_controls) =
        exact_worker_journal_controls(&child, temp.path(), "incoming-mode", "worker-mode")?;
    fs::set_permissions(&mode_path, fs::Permissions::from_mode(0o640))?;
    let wrong_mode = capture_worker_journal_artifacts(&mode_controls, true);
    assert!(matches!(
        &wrong_mode[0].status,
        WorkerJournalArtifactCaptureStatus::Invalid(error) if error.contains("mode 0600")
    ));

    let (nonquiescent_path, nonquiescent_controls) = exact_worker_journal_controls(
        &child,
        temp.path(),
        "incoming-nonquiescent",
        "worker-nonquiescent",
    )?;
    fs::rename(
        &nonquiescent_path,
        nonquiescent_path.with_extension("rebound"),
    )?;
    let nonquiescent = capture_worker_journal_artifacts(&nonquiescent_controls, false);
    assert!(matches!(
        &nonquiescent[0].status,
        WorkerJournalArtifactCaptureStatus::Invalid(error)
            if error.contains("was not read") && error.contains("quiescence")
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_git_hardlink_alias_fails_as_typed_actionable_sandbox_error() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let alias_source = common.join("objects/aa/alias-object");
    fs::create_dir_all(alias_source.parent().context("alias parent")?)?;
    fs::write(&alias_source, "object bytes")?;
    fs::hard_link(&alias_source, temp.path().join("object-alias"))?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;

    let run = run_external_agent_nonpublishable_simulation(&managed_git_command(&child, &incoming));
    assert_eq!(run.environment_failures().len(), 1);
    assert_eq!(
        run.environment_failures()[0].category,
        EnvironmentFailureCategory::SandboxUnavailable
    );
    let message = run.error.context("sandbox failure message")?;
    assert!(message.contains("hard-link aliases"), "{message}");
    assert!(message.contains("--no-hardlinks"), "{message}");
    assert!(!message.contains(&temp.path().display().to_string()));
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_git_ref_alias_to_primary_index_fails_as_typed_sandbox_error() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    fs::hard_link(
        primary.join(".git/index"),
        common.join("refs/heads/primary-index-alias"),
    )?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;

    let run = run_external_agent_nonpublishable_simulation(&managed_git_command(&child, &incoming));
    assert_eq!(run.environment_failures().len(), 1);
    assert_eq!(
        run.environment_failures()[0].category,
        EnvironmentFailureCategory::SandboxUnavailable
    );
    let message = run.error.context("sandbox failure message")?;
    assert!(
        message.contains("Git refs contains hard-link aliases"),
        "{message}"
    );
    assert!(message.contains("--no-hardlinks"), "{message}");
    assert!(!message.contains(&temp.path().display().to_string()));
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_git_alternates_fail_closed_with_reference_remediation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    fs::write(
        common.join("objects/info/alternates"),
        "/external/reference/objects\n",
    )?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;

    let run = run_external_agent_nonpublishable_simulation(&managed_git_command(&child, &incoming));
    assert_eq!(run.environment_failures().len(), 1);
    assert_eq!(
        run.environment_failures()[0].category,
        EnvironmentFailureCategory::SandboxUnavailable
    );
    let message = run.error.context("sandbox failure message")?;
    assert!(
        message.contains("object alternates are unsupported"),
        "{message}"
    );
    assert!(message.contains("without --reference"), "{message}");
    assert!(!message.contains(&temp.path().display().to_string()));
    Ok(())
}

#[test]
fn environment_preflight_requirements_are_bounded_and_canonical() {
    let cargo = EnvironmentRequirement::executable(
        EnvironmentExecutable::Cargo,
        Some(EnvironmentVersionConstraint::at_least(
            EnvironmentVersion::new(1, 89, 0),
        )),
    );
    assert!(validate_environment_requirements(std::slice::from_ref(&cargo)).is_ok());
    assert!(validate_environment_requirements(&[cargo.clone(), cargo])
        .expect_err("duplicate executable requirement must fail")
        .to_string()
        .contains("duplicate executable requirement"));

    let empty_range = EnvironmentRequirement::executable(
        EnvironmentExecutable::Rustc,
        Some(EnvironmentVersionConstraint {
            minimum_inclusive: None,
            maximum_exclusive: None,
        }),
    );
    assert!(validate_environment_requirements(&[empty_range])
        .expect_err("empty range must fail")
        .to_string()
        .contains("at least one bound"));

    let reversed_range = EnvironmentRequirement::executable(
        EnvironmentExecutable::Rustc,
        Some(EnvironmentVersionConstraint::bounded(
            EnvironmentVersion::new(2, 0, 0),
            EnvironmentVersion::new(1, 0, 0),
        )),
    );
    assert!(validate_environment_requirements(&[reversed_range])
        .expect_err("reversed range must fail")
        .to_string()
        .contains("below its exclusive maximum"));

    let oversized = (0..=MAX_ENVIRONMENT_REQUIREMENTS)
        .map(|_| EnvironmentRequirement::network(EnvironmentNetworkAccess::Disabled))
        .collect::<Vec<_>>();
    assert!(validate_environment_requirements(&oversized)
        .expect_err("oversized list must fail before probing")
        .to_string()
        .contains("fixed limit"));
    assert!(validate_environment_requirements(&[
        EnvironmentRequirement::network(EnvironmentNetworkAccess::Disabled),
        EnvironmentRequirement::network(EnvironmentNetworkAccess::Enabled),
    ])
    .expect_err("conflicting network requirements must fail")
    .to_string()
    .contains("one canonical network requirement"));
    let configuration =
        EnvironmentRequirement::configuration(EnvironmentConfiguration::CodexAuthFile);
    assert!(
        validate_environment_requirements(&[configuration.clone(), configuration,])
            .expect_err("duplicate configuration requirement must fail")
            .to_string()
            .contains("duplicate configuration requirement")
    );
}

#[test]
fn environment_failure_category_spellings_are_stable() -> Result<()> {
    let categories = [
        (
            EnvironmentFailureCategory::MissingExecutable,
            "missing_executable",
        ),
        (
            EnvironmentFailureCategory::VersionMismatch,
            "version_mismatch",
        ),
        (
            EnvironmentFailureCategory::MissingCredential,
            "missing_credential",
        ),
        (
            EnvironmentFailureCategory::NetworkForbidden,
            "network_forbidden",
        ),
        (
            EnvironmentFailureCategory::SandboxUnavailable,
            "sandbox_unavailable",
        ),
        (
            EnvironmentFailureCategory::NetworkUnavailable,
            "network_unavailable",
        ),
        (
            EnvironmentFailureCategory::ProviderAuthRequired,
            "provider_auth_required",
        ),
        (
            EnvironmentFailureCategory::MissingGitAttribution,
            "missing_git_attribution",
        ),
        (EnvironmentFailureCategory::ProbeFailed, "probe_failed"),
        (
            EnvironmentFailureCategory::RuntimeModelCatalogUnavailable,
            "runtime_model_catalog_unavailable",
        ),
        (EnvironmentFailureCategory::OomKilled, "oom_killed"),
    ];
    for (category, spelling) in categories {
        assert_eq!(serde_json::to_value(category)?, spelling);
    }
    Ok(())
}

#[test]
fn runtime_model_catalog_rejects_custom_executable_with_typed_failure() {
    let failure = load_codex_runtime_model_catalog(
        &absolute_test_path("/tmp/untrusted-custom-codex"),
        Path::new("."),
        Duration::from_secs(1),
    )
    .expect_err("custom executable must not acquire runtime catalog auth or network access");

    assert_eq!(
        failure.category,
        EnvironmentFailureCategory::RuntimeModelCatalogUnavailable
    );
    assert!(failure.requirement.is_none());
    #[cfg(target_os = "linux")]
    assert!(failure
        .summary
        .contains("cause=untrusted_custom_executable"));
    #[cfg(not(target_os = "linux"))]
    assert!(failure.summary.contains("cause=unsupported_platform"));
    assert!(!failure.remediation.is_empty());
}

#[test]
fn typed_preparation_failure_pairs_named_requirement_with_blocked_result() {
    let command = ExternalAgentCommand::codex(
        "codex",
        ".",
        "prompt",
        "events",
        "report",
        Duration::from_secs(1),
    );
    let requirement =
        EnvironmentRequirement::sandbox(EnvironmentSandboxCapability::VerifiedExternalCodex);
    let run = failed_external_environment_run(
        &command,
        Instant::now(),
        vec!["codex".to_string()],
        false,
        EnvironmentFailureCategory::SandboxUnavailable,
        Some(requirement.clone()),
        "sandbox preparation failed".to_string(),
    );
    assert_eq!(run.environment_failures().len(), 1);
    assert_eq!(run.environment_preflight_results().len(), 1);
    assert_eq!(
        run.environment_preflight_results()[0],
        EnvironmentPreflightResult {
            requirement,
            status: EnvironmentPreflightStatus::Blocked,
            observation: None,
        }
    );
}

#[test]
fn target_process_classification_types_only_environment_capability_failures() {
    let setup_timeout = ProcessRunError::SetupTimeout {
        label: "external agent".to_string(),
        command: "codex exec".to_string(),
        phase: "target setup",
        source: std::io::Error::other("injected setup timeout"),
    };
    let cancellation = ProcessRunError::Cancelled {
        label: "external agent".to_string(),
        command: "codex exec".to_string(),
        phase: "target runtime",
        evidence: None,
    };
    let containment = ProcessRunError::ContainmentUnavailable {
        label: "external agent".to_string(),
        command: "codex exec".to_string(),
        source: std::io::Error::other("injected containment refusal"),
    };
    let environment = ProcessRunError::EnvironmentFailure {
        label: "external agent".to_string(),
        command: "/tmp/mars-target/debug/probe".to_string(),
        failure: Box::new(EnvironmentFailure::sandbox_unavailable(
            "PrivateTmp hides /tmp/mars-target/debug/probe".to_string(),
        )),
        target_process_started: false,
    };

    assert_eq!(
        target_process_environment_failure(
            &setup_timeout,
            ExternalAgentInvocation::CodexSupervisor,
        ),
        None
    );
    assert_eq!(
        target_process_environment_failure(&cancellation, ExternalAgentInvocation::CodexSupervisor,),
        None
    );
    assert_eq!(
        target_process_environment_failure(&containment, ExternalAgentInvocation::CodexSupervisor,),
        Some((
            EnvironmentFailureCategory::SandboxUnavailable,
            Some(EnvironmentRequirement::sandbox(
                EnvironmentSandboxCapability::VerifiedExternalCodex,
            )),
        ))
    );
    assert_eq!(
        target_process_environment_failure(&environment, ExternalAgentInvocation::CodexSupervisor,),
        Some((
            EnvironmentFailureCategory::SandboxUnavailable,
            Some(EnvironmentRequirement::sandbox(
                EnvironmentSandboxCapability::VerifiedExternalCodex,
            )),
        ))
    );
    assert!(process_run_error_definitely_before_process_start(
        &environment
    ));
}

#[test]
fn environment_preflight_wire_is_presence_only_and_backward_compatible() -> Result<()> {
    let secret = "DO_NOT_SERIALIZE_environment_secret";
    let environment = BTreeMap::from([("OPENAI_API_KEY".to_string(), secret.to_string())]);
    assert!(credential_present(
        EnvironmentCredential::OpenAiApiKey,
        &environment
    ));
    let config_requirement =
        EnvironmentRequirement::configuration(EnvironmentConfiguration::CodexAuthFile);
    let config_wire = serde_json::to_string(&config_requirement)?;
    assert_eq!(
        config_wire,
        r#"{"kind":"configuration","configuration":"codex_auth_file"}"#
    );
    assert!(!config_wire.contains(secret));
    assert_eq!(
        serde_json::to_string(&grok_auth_environment_requirement())?,
        r#"{"kind":"configuration","configuration":"grok_auth_file"}"#
    );
    assert_eq!(
        serde_json::to_string(&external_sandbox_requirement(ExternalAgentInvocation::Grok))?,
        r#"{"kind":"sandbox","capability":"verified_external_grok"}"#
    );

    let command = ExternalAgentCommand::codex(
        "codex",
        ".",
        "prompt",
        "events",
        "report",
        Duration::from_secs(1),
    );
    let requirement = EnvironmentRequirement::credential(EnvironmentCredential::OpenAiApiKey);
    let mut run = failed_external_run(
        &command,
        Instant::now(),
        vec!["codex".to_string()],
        false,
        "environment blocked".to_string(),
    );
    run.stdout
        .run_metadata
        .environment_preflight_results
        .push(EnvironmentPreflightResult {
            requirement: requirement.clone(),
            status: EnvironmentPreflightStatus::Blocked,
            observation: None,
        });
    run.stdout
        .run_metadata
        .environment_failures
        .push(environment_failure(
            EnvironmentFailureCategory::MissingCredential,
            Some(requirement),
            "required credential source is absent".to_string(),
        ));

    assert!(!run.stdout.target_launch_attempted);
    assert!(run.scratch_quiescence_verified());
    let serialized = serde_json::to_string(&run)?;
    let debug = format!("{run:?}");
    assert!(!serialized.contains(secret));
    assert!(!debug.contains(secret));
    assert!(serialized.contains("\"environment_failures\""));
    assert!(serialized.contains("\"missing_credential\""));

    let restored: ExternalAgentRun = serde_json::from_str(&serialized)?;
    assert!(restored.environment_blocked());
    assert!(!restored.scratch_quiescence_verified());
    assert_eq!(
        restored.environment_preflight_results(),
        run.environment_preflight_results()
    );
    assert_eq!(restored.environment_failures(), run.environment_failures());

    let mut legacy_process_state = serde_json::to_value(&run)?;
    legacy_process_state
        .as_object_mut()
        .context("serialized external run must be an object")?
        .remove("environment_preflight_process_started");
    let restored_process_state: ExternalAgentRun = serde_json::from_value(legacy_process_state)?;
    assert!(restored_process_state.environment_blocked());
    assert!(!restored_process_state.environment_preflight_quiescence_verified());
    assert!(!restored_process_state.scratch_quiescence_verified());

    let mut verified_legacy_process_state = serde_json::to_value(&run)?;
    let verified_legacy_object = verified_legacy_process_state
        .as_object_mut()
        .context("serialized external run must be an object")?;
    verified_legacy_object.remove("environment_preflight_process_started");
    verified_legacy_object.insert(
        "process_tree".to_string(),
        serde_json::to_value(ProcessTreeEvidence::VerifiedEmpty(
            ContainmentBackend::SystemdUserService,
        ))?,
    );
    verified_legacy_object.insert(
        "side_effects".to_string(),
        serde_json::to_value(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ))?,
    );
    let restored_verified_legacy: ExternalAgentRun =
        serde_json::from_value(verified_legacy_process_state)?;
    assert!(restored_verified_legacy.environment_preflight_quiescence_verified());
    assert!(restored_verified_legacy.scratch_quiescence_verified());

    let mut legacy = serde_json::to_value(&run)?;
    let object = legacy
        .as_object_mut()
        .context("serialized external run must be an object")?;
    object.remove("environment_preflight_results");
    object.remove("environment_failures");
    let restored_legacy: ExternalAgentRun = serde_json::from_value(legacy)?;
    assert!(restored_legacy.environment_preflight_results().is_empty());
    assert!(restored_legacy.environment_failures().is_empty());
    assert!(!restored_legacy.environment_blocked());
    Ok(())
}

#[test]
fn credential_redaction_covers_reports_json_logs_and_materialized_auth_values() -> Result<()> {
    let environment_secret = r#"environment-secret-"quoted"-31"#;
    let auth_secret = "materialized-auth-token-secret-31";
    let environment =
        BTreeMap::from([("OPENAI_API_KEY".to_string(), environment_secret.to_string())]);
    let auth_bytes = serde_json::to_vec(&serde_json::json!({
        "tokens": {"access_token": auth_secret}
    }))?;
    let auth = ValidatedCodexAuth {
        #[cfg(target_os = "linux")]
        managed_authority: None,
        path: PathBuf::from("/private/auth.json"),
        length: auth_bytes.len() as u64,
        modified: None,
        #[cfg(unix)]
        device: 1,
        #[cfg(unix)]
        inode: 2,
        bytes: auth_bytes,
    };
    let redactor = CredentialRedactor::from_runtime(&environment, Some(&auth), None)?;
    let output = format!(
        "raw={environment_secret} escaped={} auth={auth_secret}",
        serde_json::to_string(environment_secret)?
    );
    let redacted = redactor.redact_string(&output);
    assert!(!redacted.contains(environment_secret));
    assert!(!redacted.contains(auth_secret));
    assert!(redacted.contains("[REDACTED]"));
    assert!(!format!("{redactor:?}").contains(environment_secret));

    #[cfg(unix)]
    {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("redacted-log");
        let mut reservation =
            SecureOutputRoot::open_or_create(&root)?.reserve(OsStr::new("events.jsonl"))?;
        write_redacted_json_log(&mut reservation, output.as_bytes(), &redactor)?;
        let persisted = String::from_utf8(reservation.read_bounded(OUTPUT_TEE_LIMIT_BYTES)?)?;
        assert!(!persisted.contains(environment_secret));
        assert!(!persisted.contains(auth_secret));
        assert!(persisted.contains("[REDACTED]"));
    }

    let oversized_values = (0..=MAX_CREDENTIAL_REDACTION_PATTERNS)
        .map(|index| format!("distinct-credential-pattern-{index:04}-31"))
        .collect::<Vec<_>>();
    let oversized_bytes = serde_json::to_vec(&oversized_values)?;
    let oversized_auth = ValidatedCodexAuth {
        #[cfg(target_os = "linux")]
        managed_authority: None,
        path: PathBuf::from("/private/oversized-auth.json"),
        length: oversized_bytes.len() as u64,
        modified: None,
        #[cfg(unix)]
        device: 1,
        #[cfg(unix)]
        inode: 3,
        bytes: oversized_bytes,
    };
    assert!(
        CredentialRedactor::from_runtime(&BTreeMap::new(), Some(&oversized_auth), None)
            .expect_err("oversized redaction pattern set must fail closed")
            .to_string()
            .contains("fixed count or aggregate-byte safety bound")
    );
    let short_auth_bytes = serde_json::to_vec(&serde_json::json!({"access_token": "too-short"}))?;
    let short_auth = ValidatedCodexAuth {
        #[cfg(target_os = "linux")]
        managed_authority: None,
        path: PathBuf::from("/private/short-auth.json"),
        length: short_auth_bytes.len() as u64,
        modified: None,
        #[cfg(unix)]
        device: 1,
        #[cfg(unix)]
        inode: 4,
        bytes: short_auth_bytes,
    };
    assert!(
        CredentialRedactor::from_runtime(&BTreeMap::new(), Some(&short_auth), None)
            .expect_err("short credential-bearing auth value must fail closed")
            .to_string()
            .contains("shorter than the safe redaction bound")
    );
    let opaque_bytes = vec![b'x'; MAX_CREDENTIAL_BYTES + 1];
    let opaque_auth = ValidatedCodexAuth {
        #[cfg(target_os = "linux")]
        managed_authority: None,
        path: PathBuf::from("/private/opaque-auth.json"),
        length: opaque_bytes.len() as u64,
        modified: None,
        #[cfg(unix)]
        device: 1,
        #[cfg(unix)]
        inode: 5,
        bytes: opaque_bytes,
    };
    assert!(
        CredentialRedactor::from_runtime(&BTreeMap::new(), Some(&opaque_auth), None)
            .expect_err("opaque oversized auth must fail closed")
            .to_string()
            .contains("not valid JSON for bounded redaction")
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_output_staging_redacts_atomic_publication_and_cleans_up() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    let destination_root = temp.path().join("destination");
    for path in [&workspace, &runtime_root, &destination_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let destination_path = destination_root.join("report.json");
    let mut destination = reserve_external_output(&destination_path)?;
    let secret = "private-staging-secret-value-31";
    let redactor = CredentialRedactor::from_runtime(
        &BTreeMap::from([("OPENAI_API_KEY".to_string(), secret.to_string())]),
        None,
        None,
    )?;

    let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
    let staging_root = staging.root_path().to_path_buf();
    let staging_path = staging.path()?.to_path_buf();
    assert!(staging_root.starts_with(&runtime_root));
    assert!(!staging_root.starts_with(&workspace));
    assert_eq!(
        fs::metadata(&staging_root)?.permissions().mode() & 0o777,
        0o700
    );
    staging
        .reservation_mut()?
        .write_bytes_atomic(secret.as_bytes(), OUTPUT_TEE_LIMIT_BYTES)?;
    assert_eq!(destination.read_bounded(OUTPUT_TEE_LIMIT_BYTES)?, b"");

    let published =
        capture_redacted_staged_output(staging.reservation()?, &mut destination, &redactor)?;
    assert_eq!(published, CREDENTIAL_REDACTION);
    assert_eq!(
        destination.read_bounded(OUTPUT_TEE_LIMIT_BYTES)?,
        CREDENTIAL_REDACTION
    );
    assert_eq!(
        staging
            .reservation()?
            .read_bounded(OUTPUT_TEE_LIMIT_BYTES)?,
        secret.as_bytes()
    );

    staging.cleanup()?;
    assert!(!staging_path.exists());
    assert!(!staging_root.exists());

    let dropped_root = {
        let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
        staging
            .reservation_mut()?
            .write_bytes_atomic(secret.as_bytes(), OUTPUT_TEE_LIMIT_BYTES)?;
        staging.root_path().to_path_buf()
    };
    assert!(!dropped_root.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn staged_codex_home_lives_below_output_staging_and_is_removed_with_it() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    for path in [&workspace, &runtime_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }

    let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
    let staging_root = staging.root_path().to_path_buf();
    let codex_home = staging.stage_codex_home()?.to_path_buf();
    assert_eq!(codex_home, staging_root.join(CODEX_HOME_STAGING_NAME));
    assert_eq!(
        fs::metadata(&codex_home)?.permissions().mode() & 0o777,
        0o700
    );
    let second = staging
        .stage_codex_home()
        .expect_err("a staging root holds at most one Codex home");
    assert!(second.to_string().contains("already holds"), "{second:#}");

    // Everything the contained Codex writes below its home is removed with the staging root,
    // including nested session directories created with a permissive umask.
    let sessions = codex_home.join("sessions/2026/09/19");
    fs::create_dir_all(&sessions)?;
    fs::write(
        sessions.join("rollout-2026-09-19T00-00-00-thread.jsonl"),
        b"{}\n",
    )?;
    fs::write(codex_home.join("history.jsonl"), b"{}\n")?;
    staging.cleanup()?;
    assert!(!codex_home.exists());
    assert!(!staging_root.exists());

    let dropped = {
        let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
        let codex_home = staging.stage_codex_home()?.to_path_buf();
        fs::create_dir_all(codex_home.join("sessions"))?;
        (staging.root_path().to_path_buf(), codex_home)
    };
    assert!(!dropped.1.exists());
    assert!(!dropped.0.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn codex_shell_directories_are_materialized_projected_and_live_until_target_exit() -> Result<()> {
    use std::io::{BufRead, Write};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::process::{Child, Command, Stdio};

    struct OwnedShellChild(Child);
    impl Drop for OwnedShellChild {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
            }
            let _ = self.0.wait();
        }
    }

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    for path in [&workspace, &runtime_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let shell = fs::canonicalize("/bin/sh")?;
    for access in [WorkspaceAccess::ReadOnly, WorkspaceAccess::ReadWrite] {
        let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
        let root = staging.root_path().to_path_buf();
        let codex_home = staging.stage_codex_home()?.to_path_buf();
        let command = ExternalAgentCommand::codex(
            &shell,
            &workspace,
            workspace.join("prompt.md"),
            workspace.join("events.jsonl"),
            staging.path()?,
            Duration::from_secs(1),
        )
        .with_workspace_access(access);
        let controls = ProtectedWorktreeControls {
            writable_artifact_root: Some(root.clone()),
            ..ProtectedWorktreeControls::default()
        };
        let profile = external_side_effect_profile(
            &command,
            &shell,
            ExternalProgramTrust::TrustedSystemCodex,
            &controls,
        )?;
        let mut process = with_external_runtime_context(
            ProcessSpec::direct(
                "shell directory regression",
                &shell,
                ["-c", "true"],
                &workspace,
                128,
            ),
            BTreeMap::from([("PATH".to_string(), TRUSTED_PATH.to_string())]),
            profile,
            ExternalAgentInvocation::CodexSupervisor,
            None,
            Some(&codex_home),
        );
        staging.prepare_codex_shell_environment(&mut process)?;
        let missing_unit_home = runtime_root.join("absent-unit-control-directory");
        assert!(!missing_unit_home.exists());
        let EnvironmentMode::ClearAndSet(environment) =
            crate::process_runner::private_runtime_environment_for_test(
                &process,
                &missing_unit_home,
            )?
        else {
            bail!("shell environment was not sanitized");
        };
        assert_eq!(environment["CODEX_HOME"], codex_home.to_str().unwrap());
        assert!(!process.private_runtime_home);
        assert!(staging
            .prepare_codex_shell_environment(&mut process)
            .is_err());

        let filesystem = codex_filesystem_permissions(&command, &controls);
        let write_rule =
            |path: &Path| format!("{}=\"write\"", toml_basic_string(path.to_str().unwrap()));
        assert!(filesystem.contains(&write_rule(&root)));
        assert!(filesystem.contains(if access == WorkspaceAccess::ReadOnly {
            "\":workspace_roots\"={\".\"=\"read\"}"
        } else {
            "\":workspace_roots\"={\".\"=\"write\"}"
        }));
        assert!(!filesystem.contains(&write_rule(&runtime_root)));
        assert!(!filesystem.contains("\"/\"=\"write\""));
        let SideEffectConfinementProfile::ExternalCodex(profile) = process.side_effects.clone()
        else {
            bail!("shell confinement changed");
        };
        let outer = crate::process_runner::external_codex_systemd_properties_for_test(
            profile, &shell, &workspace,
        )?;
        assert!(outer.contains(&format!("--property=BindPaths={}", root.display())));
        assert!(outer.contains(&format!("--property=ReadWritePaths={}", root.display())));

        for key in ["HOME", "TMPDIR"] {
            let path = Path::new(&environment[key]);
            assert_eq!(fs::canonicalize(path)?, path);
            assert_eq!(path.parent(), Some(root.as_path()));
            assert_ne!(path, codex_home);
            let metadata = fs::symlink_metadata(path)?;
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.uid(), fs::metadata(&runtime_root)?.uid());
            assert_eq!(metadata.mode() & 0o777, 0o700);
            assert!(!path.join("auth.json").exists());
        }
        assert_ne!(environment["HOME"], environment["TMPDIR"]);

        // A real providerless shell consumes the final runner environment. The permission
        // checks above cover its ancestor projection; this is not a native Codex qualification.
        staging.preserve_unquiescent = true;
        let mut child = OwnedShellChild(
            Command::new(&shell)
                .args([
                    "-c",
                    r#"set -eu
for directory in "$HOME" "$TMPDIR"; do
    test "$(cd "$directory" && pwd -P)" = "$directory"
    printf 'fixture\n' > "$directory/fixture"
    IFS= read -r actual < "$directory/fixture"
    test "$actual" = fixture
done
printf 'ready\n'
IFS= read -r finish
test "$finish" = finish
"#,
                ])
                .env_clear()
                .envs(&environment)
                .current_dir(&workspace)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut ready = String::new();
        std::io::BufReader::new(child.0.stdout.take().context("shell stdout")?)
            .read_line(&mut ready)?;
        assert_eq!(ready, "ready\n");
        assert!(
            staging.cleanup().is_err(),
            "live shell state must be retained"
        );
        for key in ["HOME", "TMPDIR"] {
            assert_eq!(
                fs::read(Path::new(&environment[key]).join("fixture"))?,
                b"fixture\n"
            );
        }
        child
            .0
            .stdin
            .take()
            .context("shell stdin")?
            .write_all(b"finish\n")?;
        assert!(child.0.wait()?.success());
        // Only fresh target quiescence clears the same guard in production.
        staging.preserve_unquiescent = false;
        staging.cleanup()?;
        assert!(!root.exists());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn codex_shell_directories_refuse_stale_symlink_and_rebound_staging_paths() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    let foreign = temp.path().join("foreign");
    for path in [&workspace, &runtime_root, &foreign] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    fs::write(foreign.join("sentinel"), b"preserve")?;
    for (name, symlink_case) in [
        ("shell-home", false),
        ("shell-home", true),
        ("shell-tmp", false),
        ("shell-tmp", true),
    ] {
        let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
        let root = staging.root_path().to_path_buf();
        let mut process =
            ProcessSpec::direct("refusal", "/bin/sh", ["-c", "true"], &workspace, 128)
                .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
                .with_private_runtime_home(true)
                .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(
                    ExternalCodexProfile::read_only(&workspace).with_writable_artifact_root(&root),
                ));
        let stale = root.join(name);
        if symlink_case {
            symlink(&foreign, &stale)?;
        } else {
            fs::create_dir(&stale)?;
        }
        assert!(staging
            .prepare_codex_shell_environment(&mut process)
            .is_err());
        assert_eq!(
            staging.shell_directories.len(),
            usize::from(name == "shell-tmp"),
            "partial setup must retain ownership of its created HOME"
        );
        assert_eq!(fs::read(foreign.join("sentinel"))?, b"preserve");
        assert!(
            process.private_runtime_home,
            "refused preparation must not disable injection"
        );
        if symlink_case {
            fs::remove_file(&stale)?;
        } else {
            fs::remove_dir(&stale)?;
        }
        staging.cleanup()?;
    }

    let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
    let root = staging.root_path().to_path_buf();
    let mut process = ProcessSpec::direct("refusal", "/bin/sh", ["-c", "true"], &workspace, 128)
        .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
        .with_private_runtime_home(true)
        .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(
            ExternalCodexProfile::read_only(&workspace).with_writable_artifact_root(&root),
        ));
    let held = runtime_root.join("held-staging");
    fs::rename(&root, &held)?;
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    assert!(staging
        .prepare_codex_shell_environment(&mut process)
        .is_err());
    assert_eq!(
        fs::read_dir(&root)?.count(),
        0,
        "replacement root must remain untouched"
    );
    fs::remove_dir(&root)?;
    fs::rename(&held, &root)?;
    staging.cleanup()?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn codex_shell_directories_require_sanitization_projection_and_preserve_unquiescent_drop(
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    for path in [&workspace, &runtime_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
    let root = staging.root_path().to_path_buf();
    let mut process = ProcessSpec::direct("refusal", "/bin/sh", ["-c", "true"], &workspace, 128)
        .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
        .with_private_runtime_home(true)
        .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(
            ExternalCodexProfile::read_only(&workspace),
        ));
    assert!(staging
        .prepare_codex_shell_environment(&mut process)
        .is_err());
    process.side_effects = SideEffectConfinementProfile::ExternalCodex(
        ExternalCodexProfile::read_only(&workspace).with_writable_artifact_root(&root),
    );
    process.environment = EnvironmentMode::Inherit;
    assert!(staging
        .prepare_codex_shell_environment(&mut process)
        .is_err());
    assert!(staging.shell_directories.is_empty());
    process.environment = EnvironmentMode::ClearAndSet(BTreeMap::new());
    staging.prepare_codex_shell_environment(&mut process)?;
    let home = staging.shell_directories[0].path().to_path_buf();
    staging.preserve_unquiescent = true;
    assert!(staging.cleanup().is_err());
    drop(staging);
    assert!(
        home.is_dir(),
        "Drop must retain state when target quiescence is unknown"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn supervisor_simulation_exposes_the_staged_codex_home_and_removes_it_after_exit() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    create_mandatory_control_roots(temp.path())?;
    let observed_home = temp.path().join("observed-codex-home");
    let agent = temp.path().join("fake-codex.sh");
    fs::write(
        &agent,
        format!(
            r#"#!/bin/sh
set -eu
report=
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output-last-message" ]; then
    shift
    report=$1
  fi
  shift
done
while IFS= read -r _line; do
  :
done
printf '%s' "${{CODEX_HOME:-unset}}" > '{}'
mkdir -p "$CODEX_HOME/sessions/2026/09/19"
printf '{{}}\n' > "$CODEX_HOME/sessions/2026/09/19/rollout-2026-09-19T00-00-00-thread.jsonl"
printf '{{"ok":true}}\n' > "$report"
"#,
            observed_home.display()
        ),
    )?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
    let prompt = temp.path().join("prompt.txt");
    fs::write(&prompt, "observe the staged Codex home\n")?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let spec = ExternalAgentCommand::codex(
        &agent,
        temp.path(),
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(5),
    );
    assert_eq!(spec.invocation, ExternalAgentInvocation::CodexSupervisor);

    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert!(report.simulation_succeeded(), "{report:?}");
    assert_eq!(report.output_last_message(), Some(&b"{\"ok\":true}\n"[..]));

    let codex_home = PathBuf::from(fs::read_to_string(&observed_home)?);
    let runtime_root = crate::process_runner::trusted_linux_runtime_root()?;
    assert_eq!(
        codex_home.file_name().and_then(OsStr::to_str),
        Some(CODEX_HOME_STAGING_NAME)
    );
    let staging_root = codex_home
        .parent()
        .expect("staged Codex home has a staging root");
    assert_eq!(staging_root.parent(), Some(runtime_root.as_path()));
    assert!(staging_root
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.starts_with(".mars-external-output-")));
    assert!(!codex_home.starts_with(temp.path()));
    assert!(
        !codex_home.exists(),
        "the staged Codex home must be removed with the staging root"
    );
    assert!(!staging_root.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
mod codex_parent_evidence_simulation {
    use super::*;
    use crate::external_agent::{
        CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage,
        CodexServerRerouteEvidence,
    };
    use std::os::unix::fs::PermissionsExt;

    const THREAD: &str = "0199a4b3-7f1e-7c2a-9d0e-3f4a5b6c7d8e";
    const ROLLOUT_NAME: &str =
        "rollout-2026-09-19T07-00-00-0199a4b3-7f1e-7c2a-9d0e-3f4a5b6c7d8e.jsonl";
    const REQUESTED_MODEL: &str = "gpt-5-codex";
    const REQUESTED_EFFORT: &str = "high";

    fn thread_started() -> String {
        format!(r#"{{"type":"thread.started","thread_id":"{THREAD}"}}"#)
    }

    fn turn_completed(input: u64, output: u64) -> String {
        format!(
            r#"{{"type":"turn.completed","usage":{{"input_tokens":{input},"cached_input_tokens":3,"output_tokens":{output},"reasoning_output_tokens":2}}}}"#
        )
    }

    fn session_meta(cwd: &Path) -> String {
        format!(
            r#"{{"timestamp":"2026-09-19T07:00:00.000Z","type":"session_meta","payload":{{"id":"{THREAD}","timestamp":"2026-09-19T07:00:00.000Z","cwd":"{}","originator":"codex_exec","cli_version":"0.144.4","source":"exec"}}}}"#,
            cwd.display()
        )
    }

    fn turn_context(cwd: &Path, model: &str, effort: Option<&str>) -> String {
        let effort = effort.map_or("null".to_string(), |effort| format!("\"{effort}\""));
        format!(
            r#"{{"timestamp":"2026-09-19T07:00:01.000Z","type":"turn_context","payload":{{"turn_id":"turn-1","cwd":"{}","approval_policy":"never","sandbox_policy":{{"type":"workspace-write"}},"model":"{model}","effort":{effort},"summary":"auto"}}}}"#,
            cwd.display()
        )
    }

    struct FakeCodexFixture<'a> {
        stream: Vec<String>,
        rollout: Option<(&'a str, Vec<String>)>,
    }

    /// Runs a fake `codex` that replays `stream` on stdout and writes `rollout` below
    /// `$CODEX_HOME/sessions/2026/09/19/`, exactly like the real CLI would.
    fn run_fake_codex_supervisor(
        temp: &Path,
        fixture: FakeCodexFixture<'_>,
    ) -> Result<ExternalAgentRun> {
        create_mandatory_control_roots(temp)?;
        let mut script = String::from(
            r#"#!/bin/sh
set -eu
report=
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output-last-message" ]; then
    shift
    report=$1
  fi
  shift
done
while IFS= read -r _line; do
  :
done
"#,
        );
        if let Some((name, lines)) = &fixture.rollout {
            script.push_str("mkdir -p \"$CODEX_HOME/sessions/2026/09/19\"\n");
            script.push_str(&format!(
                "cat > \"$CODEX_HOME/sessions/2026/09/19/{name}\" <<'MARS_ROLLOUT'\n"
            ));
            for line in lines {
                script.push_str(line);
                script.push('\n');
            }
            script.push_str("MARS_ROLLOUT\n");
        }
        script.push_str("printf '{\"ok\":true}\\n' > \"$report\"\n");
        script.push_str("cat <<'MARS_STREAM'\n");
        for line in &fixture.stream {
            script.push_str(line);
            script.push('\n');
        }
        script.push_str("MARS_STREAM\n");
        let agent = temp.join("fake-codex.sh");
        fs::write(&agent, script)?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
        let prompt = temp.join("prompt.txt");
        fs::write(&prompt, "capture parent evidence\n")?;
        let incoming = temp.join("incoming");
        fs::create_dir(&incoming)?;
        fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
        let mut spec = ExternalAgentCommand::codex(
            &agent,
            temp,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("report.json"),
            Duration::from_secs(5),
        );
        spec.model = Some(REQUESTED_MODEL.to_string());
        spec.reasoning_effort = Some(REQUESTED_EFFORT.to_string());
        let report = run_external_agent_nonpublishable_simulation(&spec);
        assert!(report.simulation_succeeded(), "{report:?}");
        Ok(report)
    }

    fn evidence(report: &ExternalAgentRun) -> &CodexParentEvidence {
        report
            .codex_parent_evidence
            .as_ref()
            .expect("supervisor launches always carry parent-owned Codex evidence")
    }

    fn known(value: &str) -> CodexParentResolvedField {
        CodexParentResolvedField::Known(value.to_string())
    }

    #[test]
    fn complete_evidence_is_captured_from_stream_and_parent_owned_rollout() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        let report = run_fake_codex_supervisor(
            cwd,
            FakeCodexFixture {
                stream: vec![
                    thread_started(),
                    r#"{"type":"turn.started"}"#.to_string(),
                    turn_completed(10, 4),
                    turn_completed(120, 40),
                ],
                rollout: Some((
                    ROLLOUT_NAME,
                    vec![
                        session_meta(cwd),
                        turn_context(cwd, REQUESTED_MODEL, Some(REQUESTED_EFFORT)),
                        turn_context(cwd, REQUESTED_MODEL, Some(REQUESTED_EFFORT)),
                    ],
                )),
            },
        )?;
        assert_eq!(
            evidence(&report),
            &CodexParentEvidence {
                codex_version: None,
                thread_id: Some(THREAD.to_string()),
                requested_model: Some(REQUESTED_MODEL.to_string()),
                requested_effort: Some(REQUESTED_EFFORT.to_string()),
                rollout_model: known(REQUESTED_MODEL),
                rollout_effort: known(REQUESTED_EFFORT),
                observed_model: CodexParentResolvedField::Unknown,
                observed_effort: CodexParentResolvedField::Unknown,
                server_rerouted_model: None,
                model_mismatch: false,
                turn_usage: CodexParentTurnUsage::Known {
                    input_tokens: 120,
                    output_tokens: 40,
                    cached_input_tokens: 3,
                    reasoning_output_tokens: 2,
                },
                resolution_status: "complete".to_string(),
            }
        );

        // The evidence survives the public wire and is never child-reportable state.
        let serialized = serde_json::to_value(&report)?;
        assert_eq!(
            serialized["codex_parent_evidence"]["resolution_status"],
            serde_json::json!("complete")
        );
        let restored: ExternalAgentRun = serde_json::from_value(serialized)?;
        assert_eq!(restored.codex_parent_evidence, report.codex_parent_evidence);
        Ok(())
    }

    #[test]
    fn missing_rollout_resolves_as_rollout_missing_with_unknown_model() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let report = run_fake_codex_supervisor(
            temp.path(),
            FakeCodexFixture {
                stream: vec![thread_started(), turn_completed(10, 4)],
                rollout: None,
            },
        )?;
        let evidence = evidence(&report);
        assert_eq!(evidence.resolution_status, "rollout_missing");
        assert_eq!(evidence.thread_id.as_deref(), Some(THREAD));
        assert_eq!(evidence.rollout_model, CodexParentResolvedField::Unknown);
        assert_eq!(evidence.observed_model, CodexParentResolvedField::Unknown);
        assert_eq!(evidence.observed_effort, CodexParentResolvedField::Unknown);
        assert!(!evidence.model_mismatch);
        assert!(matches!(
            evidence.turn_usage,
            CodexParentTurnUsage::Known {
                input_tokens: 10,
                output_tokens: 4,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn turn_context_without_effort_uses_exact_requested_effort() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        let report = run_fake_codex_supervisor(
            cwd,
            FakeCodexFixture {
                stream: vec![thread_started(), turn_completed(10, 4)],
                rollout: Some((
                    ROLLOUT_NAME,
                    vec![session_meta(cwd), turn_context(cwd, REQUESTED_MODEL, None)],
                )),
            },
        )?;
        let evidence = evidence(&report);
        assert_eq!(evidence.resolution_status, "complete");
        assert_eq!(evidence.rollout_model, known(REQUESTED_MODEL));
        assert_eq!(evidence.rollout_effort, CodexParentResolvedField::Unknown);
        assert_eq!(evidence.observed_effort, CodexParentResolvedField::Unknown);
        Ok(())
    }

    #[test]
    fn distinct_turn_context_models_are_ambiguous() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        let report = run_fake_codex_supervisor(
            cwd,
            FakeCodexFixture {
                stream: vec![thread_started(), turn_completed(10, 4)],
                rollout: Some((
                    ROLLOUT_NAME,
                    vec![
                        session_meta(cwd),
                        turn_context(cwd, REQUESTED_MODEL, Some(REQUESTED_EFFORT)),
                        turn_context(cwd, "gpt-5-codex-mini", Some(REQUESTED_EFFORT)),
                    ],
                )),
            },
        )?;
        let evidence = evidence(&report);
        assert_eq!(evidence.resolution_status, "ambiguous");
        assert_eq!(evidence.rollout_model, CodexParentResolvedField::Unknown);
        assert_eq!(evidence.observed_model, CodexParentResolvedField::Unknown);
        assert_eq!(evidence.rollout_effort, known(REQUESTED_EFFORT));
        Ok(())
    }

    #[test]
    fn rollout_file_thread_id_mismatch_is_reported() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        let report = run_fake_codex_supervisor(
            cwd,
            FakeCodexFixture {
                stream: vec![thread_started(), turn_completed(10, 4)],
                rollout: Some((
                    "rollout-2026-09-19T07-00-00-another-thread.jsonl",
                    vec![
                        session_meta(cwd),
                        turn_context(cwd, REQUESTED_MODEL, Some(REQUESTED_EFFORT)),
                    ],
                )),
            },
        )?;
        let evidence = evidence(&report);
        assert_eq!(evidence.resolution_status, "thread_id_mismatch");
        assert_eq!(evidence.rollout_model, CodexParentResolvedField::Unknown);
        Ok(())
    }

    #[test]
    fn all_zero_usage_resolves_as_usage_unavailable() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        let report = run_fake_codex_supervisor(
            cwd,
            FakeCodexFixture {
                stream: vec![
                    thread_started(),
                    r#"{"type":"turn.completed","usage":{"input_tokens":0,"cached_input_tokens":0,"output_tokens":0,"reasoning_output_tokens":0}}"#.to_string(),
                ],
                rollout: Some((
                    ROLLOUT_NAME,
                    vec![
                        session_meta(cwd),
                        turn_context(cwd, REQUESTED_MODEL, Some(REQUESTED_EFFORT)),
                    ],
                )),
            },
        )?;
        let evidence = evidence(&report);
        assert_eq!(evidence.resolution_status, "usage_unavailable");
        assert!(matches!(
            evidence.turn_usage,
            CodexParentTurnUsage::Unknown { .. }
        ));
        assert_eq!(evidence.rollout_model, known(REQUESTED_MODEL));
        assert_eq!(evidence.rollout_effort, known(REQUESTED_EFFORT));
        Ok(())
    }

    #[test]
    fn turn_failed_takes_priority_over_a_readable_rollout() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        let report = run_fake_codex_supervisor(
            cwd,
            FakeCodexFixture {
                stream: vec![
                    thread_started(),
                    turn_completed(10, 4),
                    r#"{"type":"turn.failed","error":{"message":"provider unavailable"}}"#
                        .to_string(),
                ],
                rollout: Some((
                    ROLLOUT_NAME,
                    vec![
                        session_meta(cwd),
                        turn_context(cwd, REQUESTED_MODEL, Some(REQUESTED_EFFORT)),
                    ],
                )),
            },
        )?;
        let evidence = evidence(&report);
        assert_eq!(evidence.resolution_status, "turn_failed");
        assert!(matches!(
            evidence.turn_usage,
            CodexParentTurnUsage::Unknown { .. }
        ));
        assert_eq!(evidence.rollout_model, known(REQUESTED_MODEL));
        Ok(())
    }

    #[test]
    fn server_reroute_defines_the_observed_model_and_flags_a_mismatch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cwd = temp.path();
        let report = run_fake_codex_supervisor(
            cwd,
            FakeCodexFixture {
                stream: vec![
                    thread_started(),
                    r#"{"type":"item.completed","item":{"id":"item_0","type":"error","message":"model rerouted: gpt-5-codex -> gpt-5-codex-mini (capacity)"}}"#.to_string(),
                    turn_completed(10, 4),
                ],
                rollout: Some((
                    ROLLOUT_NAME,
                    vec![
                        session_meta(cwd),
                        turn_context(cwd, REQUESTED_MODEL, Some(REQUESTED_EFFORT)),
                    ],
                )),
            },
        )?;
        let evidence = evidence(&report);
        assert_eq!(evidence.resolution_status, "complete");
        assert_eq!(evidence.rollout_model, known(REQUESTED_MODEL));
        assert_eq!(evidence.observed_model, known("gpt-5-codex-mini"));
        assert_eq!(
            evidence.server_rerouted_model,
            Some(CodexServerRerouteEvidence {
                from: REQUESTED_MODEL.to_string(),
                to: "gpt-5-codex-mini".to_string(),
            })
        );
        assert!(evidence.model_mismatch);
        // Successful fixture transport is not qualified provider acceptance.
        assert!(report.error.is_none());
        assert!(!report.publishable);
        assert!(!report.succeeded());
        Ok(())
    }

    #[test]
    fn consultant_launches_carry_no_codex_parent_evidence() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let supervisor_repo = temp.path().join("supervisor-repo");
        let repo = temp.path().join("child-worktree");
        for path in [&supervisor_repo, &repo] {
            git2::Repository::init(path)?;
            create_mandatory_control_roots(path)?;
            chmod_fixture_control_roots(path)?;
        }
        let agent = repo.join("fake-codex.sh");
        fs::write(
            &agent,
            format!(
                r#"#!/bin/sh
set -eu
report=
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output-last-message" ]; then
    shift
    report=$1
  fi
  shift
done
while IFS= read -r _line; do
  :
done
printf '{{"ok":true}}\n' > "$report"
printf '%s\n' '{}' '{}'
"#,
                thread_started(),
                turn_completed(10, 4)
            ),
        )?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
        let prompt = repo.join("prompt.txt");
        fs::write(&prompt, "consult\n")?;
        let incoming = repo.join("incoming");
        fs::create_dir(&incoming)?;
        fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
        // Consultant launches only run under an admitted consult process grant.
        let grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
            "consult-run",
            "consult-run",
            1,
            Path::new("codex"),
            None,
            crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
        )?;
        let spec = ExternalAgentCommand::codex_read_only_consultant(
            &agent,
            &repo,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("report.json"),
            Duration::from_secs(5),
        )
        .with_agent_lifecycle(&supervisor_repo, "researcher", "consult-run", "consult-run")
        .with_assignment_process_launch(AssignmentProcessLaunchKind::ConsultCodex, grant);
        assert_eq!(spec.invocation, ExternalAgentInvocation::CodexConsultant);
        let report = run_external_agent_nonpublishable_simulation(&spec);
        assert!(report.simulation_succeeded(), "{report:?}");
        assert!(
            report.codex_parent_evidence.is_none(),
            "consultants stay on --ephemeral and yield no parent-owned Codex evidence"
        );
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bound_output_staging_is_created_under_the_reviewed_root() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("reviewed-runtime");
    let state_root = temp.path().join("machine-global-state");
    for path in [&workspace, &runtime_root, &state_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let config = temp.path().join("machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "state_root": state_root,
            "roots": [{
                "id": "runtime",
                "path": runtime_root,
                "protected_paths": [],
                "quarantine_grace_seconds": 60
            }]
        }))?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let binding = ExternalMachineGlobalRetentionBinding {
        config: config.clone(),
        root_id: "runtime".to_string(),
        owner: "cleanup-agent".to_string(),
        correction_correlation_id: "cleanup-correlation".to_string(),
    };

    let mut staging = ExternalOutputStaging::create(&workspace, Some(binding.clone()))?;
    let staging_root = staging.root_path().to_path_buf();
    assert!(staging_root.starts_with(&runtime_root));
    assert_eq!(staging_root.parent(), Some(runtime_root.as_path()));
    assert!(matches!(
        staging.cleanup()?,
        ExternalOutputCleanup::Quarantined(_)
    ));

    let mut drifted = ExternalOutputStaging::create(&workspace, Some(binding.clone()))?;
    let drifted_root = drifted.root_path().to_path_buf();
    let replacement = temp.path().join("machine-global.replacement.json");
    fs::copy(&config, &replacement)?;
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600))?;
    fs::rename(&replacement, &config)?;
    let drift_error = match drifted.cleanup() {
        Ok(_) => bail!("replaced machine-global config authorized staging cleanup"),
        Err(error) => error,
    };
    assert!(drift_error.to_string().contains("config binding changed"));
    assert!(drifted_root.exists());
    drop(drifted);
    assert!(drifted_root.exists());

    let before = fs::read_dir(&runtime_root)?.count();
    let unknown = ExternalMachineGlobalRetentionBinding {
        root_id: "unknown".to_string(),
        ..binding
    };
    let error = match ExternalOutputStaging::create(&workspace, Some(unknown)) {
        Ok(_) => bail!("unknown reviewed root created output staging"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("reviewed machine-global root"));
    assert_eq!(fs::read_dir(&runtime_root)?.count(), before);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn bound_output_staging_refuses_reserialized_shared_config_before_allocation() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("runtime");
    let state_root = temp.path().join("state");
    for path in [&workspace, &runtime_root, &state_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let value = serde_json::json!({
        "version": 1, "state_root": state_root,
        "roots": [{"id": "runtime", "path": runtime_root,
                   "protected_paths": [], "quarantine_grace_seconds": 60}]
    });
    let config = temp.path().join("shared.json");
    fs::write(&config, serde_json::to_vec_pretty(&value)?)?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let binding = ExternalMachineGlobalRetentionBinding {
        config: config.clone(),
        root_id: "runtime".into(),
        owner: "cleanup-agent".into(),
        correction_correlation_id: "cleanup-correlation".into(),
    };
    let mut first = ExternalOutputStaging::create(&workspace, Some(binding.clone()))?;
    assert!(matches!(
        first.cleanup()?,
        ExternalOutputCleanup::Quarantined(_)
    ));
    let before = fs::read_dir(&runtime_root)?.count();
    let state_before = fs::read(state_root.join("machine-global-state-v1.json"))?;
    let original_bytes = fs::read(&config)?;
    fs::write(&config, serde_json::to_vec(&value)?)?;
    let error = match ExternalOutputStaging::create(&workspace, Some(binding.clone())) {
        Ok(_) => bail!("reserialized config allocated provider staging"),
        Err(error) => error,
    };
    assert!(format!("{error:#}")
        .contains("machine-global config changed; refusing to reinterpret durable state"));
    assert_eq!(fs::read_dir(&runtime_root)?.count(), before);
    assert_eq!(
        fs::read(state_root.join("machine-global-state-v1.json"))?,
        state_before
    );
    // A byte-for-byte copy of the established config can use the same domain.
    let copied_config = temp.path().join("copied.json");
    fs::write(&copied_config, original_bytes)?;
    fs::set_permissions(&copied_config, fs::Permissions::from_mode(0o600))?;
    let mut copied = ExternalOutputStaging::create(
        &workspace,
        Some(ExternalMachineGlobalRetentionBinding {
            config: copied_config,
            ..binding
        }),
    )?;
    assert!(matches!(
        copied.cleanup()?,
        ExternalOutputCleanup::Quarantined(_)
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn machine_global_claim_refuses_real_output_staging_cleanup_and_drop_preserves() -> Result<()> {
    use crate::gate_denial::{DestructiveTargetDenial, GateDenialReason};
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    let state_root = temp.path().join("machine-global-state");
    for path in [&workspace, &runtime_root, &state_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let config = temp.path().join("machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "state_root": state_root,
            "roots": [{
                "id": "runtime",
                "path": runtime_root,
                "protected_paths": [],
                "quarantine_grace_seconds": 60
            }]
        }))?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;

    let binding = ExternalMachineGlobalRetentionBinding {
        config: config.clone(),
        root_id: "runtime".to_string(),
        owner: "cleanup-agent".to_string(),
        correction_correlation_id: "cleanup-correlation".to_string(),
    };
    let mut staging = ExternalOutputStaging::create_under_with_retention(
        &runtime_root,
        &workspace,
        Some(binding),
    )?;
    staging
        .reservation_mut()?
        .write_bytes_atomic(b"irrecoverable", OUTPUT_TEE_LIMIT_BYTES)?;
    let staging_root = staging.root_path().to_path_buf();
    let staging_path = staging.path()?.to_path_buf();

    let repair_store = MachineGlobalStore::open_config(&config)?;
    let coordinate = repair_store.coordinate_for_existing_directory("runtime", &staging_root)?;
    let claim = repair_store.claim(
        "repair-agent",
        "repair-correlation",
        vec![coordinate.clone()],
    )?;
    assert!(matches!(claim, GateOutcome::Allowed(_)));

    let denial = match staging.cleanup()? {
        ExternalOutputCleanup::Denied(denial) => denial,
        ExternalOutputCleanup::Quarantined(_) => {
            panic!("active repair claim must prevent staging quarantine")
        }
        ExternalOutputCleanup::Bypassed(_) => {
            panic!("bound staging cleanup must not bypass the gate")
        }
    };
    assert!(matches!(
        denial.reason,
        GateDenialReason::DestructiveTarget {
            denial
        } if matches!(
            denial.as_ref(),
            DestructiveTargetDenial::ActiveClaimIntersection {
                target,
                active_claim
            } if target == &coordinate && active_claim == &coordinate
        )
    ));
    assert_eq!(fs::read(&staging_path)?, b"irrecoverable");
    assert!(staging_root.exists());
    assert!(repair_store.status()?.retention_operations.is_empty());

    drop(staging);
    assert!(staging_root.exists(), "Drop must not bypass a gate denial");
    assert_eq!(fs::read(staging_path)?, b"irrecoverable");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn unbound_output_staging_cleanup_is_attributed_in_run_wire() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    for path in [&workspace, &runtime_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let mut staging = ExternalOutputStaging::create_under(&runtime_root, &workspace)?;
    let attribution = match staging.cleanup()? {
        ExternalOutputCleanup::Bypassed(attribution) => attribution,
        ExternalOutputCleanup::Quarantined(_) | ExternalOutputCleanup::Denied(_) => {
            panic!("unbound cleanup must report its cooperative bypass")
        }
    };
    assert_eq!(
        attribution,
        MachineGlobalBypassAttribution {
            actor: "mars-external-agent".to_string(),
            operation: "delete_private_output_staging".to_string(),
            process_attribution: "not_process_observable".to_string(),
            reason: "no explicit machine-global config/root binding was supplied".to_string(),
        }
    );

    create_mandatory_control_roots(&workspace)?;
    let agent = workspace.join("fake-agent.sh");
    fs::write(
        &agent,
        r#"#!/bin/sh
while IFS= read -r _line; do
    :
done
printf '{"type":"done"}\n'
"#,
    )?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
    let prompt = workspace.join("prompt");
    fs::write(&prompt, b"exercise unbound staging cleanup\n")?;
    let output = workspace.join("output");
    fs::create_dir(&output)?;
    fs::set_permissions(&output, fs::Permissions::from_mode(0o700))?;
    let command = ExternalAgentCommand::codex(
        agent,
        &workspace,
        prompt,
        output.join("run.jsonl"),
        output.join("last-message"),
        Duration::from_secs(3),
    );
    let report = run_external_agent_nonpublishable_simulation(&command);
    assert_eq!(report.exit_code, Some(0), "{report:?}");
    assert_eq!(report.error, None, "{report:?}");
    assert_eq!(
        report.machine_global_bypasses(),
        std::slice::from_ref(&attribution)
    );

    let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&report)?)?;
    assert_eq!(restored.machine_global_bypasses(), &[attribution]);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn allowed_output_staging_quarantine_persists_private_purge_receipt() -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let runtime_root = temp.path().join("private-runtime");
    let state_root = temp.path().join("machine-global-state");
    let artifact_root = temp.path().join("private-artifacts");
    for path in [&workspace, &runtime_root, &state_root, &artifact_root] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let config = temp.path().join("machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "state_root": state_root,
            "roots": [{
                "id": "runtime",
                "path": runtime_root,
                "protected_paths": [],
                "quarantine_grace_seconds": 60
            }]
        }))?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let binding = ExternalMachineGlobalRetentionBinding {
        config: config.clone(),
        root_id: "runtime".to_string(),
        owner: "cleanup-agent".to_string(),
        correction_correlation_id: "cleanup-correlation".to_string(),
    };
    let mut staging = ExternalOutputStaging::create_under_with_retention(
        &runtime_root,
        &workspace,
        Some(binding),
    )?;
    let staging_root = staging.root_path().to_path_buf();
    staging
        .reservation_mut()?
        .write_bytes_atomic(b"private", OUTPUT_TEE_LIMIT_BYTES)?;

    let operation = match staging.cleanup()? {
        ExternalOutputCleanup::Quarantined(operation) => operation,
        ExternalOutputCleanup::Denied(_) | ExternalOutputCleanup::Bypassed(_) => {
            panic!("unclaimed bound staging must be recoverably quarantined")
        }
    };
    assert!(!staging_root.exists());
    let json_log = artifact_root.join("run.jsonl");
    persist_machine_global_retention_receipt(&json_log, &operation)?;
    let receipt_path = artifact_root.join(format!(
        "machine-global-retention-{}.private.json",
        operation.id.get()
    ));
    let metadata = fs::metadata(&receipt_path)?;
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    let restored: RetentionOperation = serde_json::from_slice(&fs::read(receipt_path)?)?;
    assert_eq!(restored, operation);
    assert_eq!(
        MachineGlobalStore::open_config(config)?
            .status()?
            .retention_operations
            .len(),
        1
    );
    Ok(())
}

#[test]
fn environment_preflight_parses_fixed_tool_versions_without_weakening_codex_marker() {
    assert_eq!(
        parse_environment_version(
            EnvironmentExecutable::Bash,
            "warning: helper 99.98.97\nGNU bash, version 5.3.9(1)-release"
        ),
        Some(EnvironmentVersion::new(5, 3, 9))
    );
    assert_eq!(
        parse_environment_version(
            EnvironmentExecutable::Git,
            "warning: helper 99.98.97\ngit version 2.51.0"
        ),
        Some(EnvironmentVersion::new(2, 51, 0))
    );
    assert_eq!(
        parse_environment_version(
            EnvironmentExecutable::Node,
            "warning: helper 99.98.97\nv22.17.0"
        ),
        Some(EnvironmentVersion::new(22, 17, 0))
    );
    assert_eq!(parse_codex_version("unrelated-tool 0.142.0"), None);
    assert_eq!(parse_codex_version("codex-cli 0.142.0"), Some((0, 142, 0)));
    assert_eq!(
        parse_codex_version("warning: helper 99.98.97\ncodex-cli 0.142.0"),
        Some((0, 142, 0))
    );
    assert_eq!(
        parse_codex_version("warning 99.98.97 before codex-cli 0.142.0"),
        None
    );
    assert_eq!(
        parse_environment_version(EnvironmentExecutable::Cargo, "cargo 99.98.97\ncargo 1.89.0"),
        None
    );
    assert_eq!(
        parse_environment_version(EnvironmentExecutable::Node, "99.98.97\n22.17.0"),
        None
    );
    assert_eq!(
        parse_codex_version("codex 99.98.97\ncodex-cli 0.142.0"),
        None
    );
}

#[test]
fn environment_preflight_uses_the_target_runtime_context() {
    let environment = BTreeMap::from([
        ("LANG".to_string(), "C.UTF-8".to_string()),
        ("PATH".to_string(), TRUSTED_PATH.to_string()),
    ]);
    let profile =
        SideEffectConfinementProfile::ExternalCodex(ExternalCodexProfile::read_only("/workspace"));
    let lifecycle = AgentLaunchMetadata {
        role: "worker".to_string(),
        run_id: "run-31".to_string(),
        task_id: "task-31".to_string(),
        repo: PathBuf::from("/registry"),
        parent: None,
    };
    let prepared = with_external_runtime_context(
        ProcessSpec::direct(
            "fixed probe",
            "/run/current-system/sw/bin/true",
            std::iter::empty::<&str>(),
            "/workspace",
            128,
        ),
        environment.clone(),
        profile.clone(),
        ExternalAgentInvocation::CodexSupervisor,
        Some(&lifecycle),
        None,
    );

    let mut expected_environment = environment.clone();
    expected_environment.insert(MARS_RUN_ID_ENV.to_string(), "run-31".to_string());
    expected_environment.insert(MARS_TASK_ID_ENV.to_string(), "task-31".to_string());
    assert_eq!(
        prepared.environment,
        EnvironmentMode::ClearAndSet(expected_environment)
    );
    assert_eq!(prepared.agent_lifecycle, Some(lifecycle.clone()));
    assert_eq!(prepared.side_effects, profile);
    assert!(prepared.private_runtime_home);
    assert!(prepared.private_runtime_codex_home);
    assert!(prepared.staged_codex_home().is_none());

    let staged_home = Path::new("/run/user/1000/.mars-external-output-1-1/codex-home");
    let staged = with_external_runtime_context(
        ProcessSpec::direct(
            "supervisor target",
            "/run/current-system/sw/bin/codex",
            std::iter::empty::<&str>(),
            "/workspace",
            128,
        ),
        environment.clone(),
        profile.clone(),
        ExternalAgentInvocation::CodexSupervisor,
        Some(&lifecycle),
        Some(staged_home),
    );
    assert!(staged.private_runtime_home);
    assert!(
        !staged.private_runtime_codex_home,
        "a staged Codex home replaces the RuntimeDirectory CODEX_HOME"
    );
    assert_eq!(staged.staged_codex_home(), Some(staged_home));

    let consultant = with_external_runtime_context(
        ProcessSpec::direct(
            "consultant target",
            "/run/current-system/sw/bin/codex",
            std::iter::empty::<&str>(),
            "/workspace",
            128,
        ),
        environment.clone(),
        profile,
        ExternalAgentInvocation::CodexConsultant,
        None,
        None,
    );
    assert!(consultant.private_runtime_codex_home);
    assert!(consultant.staged_codex_home().is_none());

    let grok = with_external_runtime_context(
        ProcessSpec::direct(
            "grok target",
            "/run/current-system/sw/bin/grok",
            std::iter::empty::<&str>(),
            "/workspace",
            128,
        ),
        environment,
        SideEffectConfinementProfile::ExternalGrok(ExternalGrokProfile::read_only("/workspace")),
        ExternalAgentInvocation::Grok,
        None,
        Some(staged_home),
    );
    assert!(grok.private_runtime_home);
    assert!(!grok.private_runtime_codex_home);
    assert!(
        grok.staged_codex_home().is_none(),
        "non-Codex invocations ignore a staged Codex home"
    );
}

#[test]
fn environment_preflight_classifies_static_blockers_without_launching_probes() {
    let cancellation = ProcessCancellation::new();
    let environment = BTreeMap::new();
    let wrong_profile = SideEffectConfinementProfile::StrictOfflineWorkspace(
        StrictOfflineWorkspaceProfile::read_only("/workspace"),
    );
    let cases = [
        (
            EnvironmentRequirement::credential(EnvironmentCredential::OpenAiApiKey),
            None,
            None,
            EnvironmentFailureCategory::MissingCredential,
        ),
        (
            EnvironmentRequirement::network(EnvironmentNetworkAccess::Enabled),
            Some(EnvironmentVersion::new(0, 142, 0)),
            Some(SideEffectConfinementProfileKind::ExternalCodex),
            EnvironmentFailureCategory::NetworkForbidden,
        ),
        (
            EnvironmentRequirement::sandbox(EnvironmentSandboxCapability::VerifiedExternalCodex),
            Some(EnvironmentVersion::new(0, 142, 0)),
            None,
            EnvironmentFailureCategory::SandboxUnavailable,
        ),
        (
            EnvironmentRequirement::executable(
                EnvironmentExecutable::Codex,
                Some(EnvironmentVersionConstraint::at_least(
                    EnvironmentVersion::new(1, 0, 0),
                )),
            ),
            Some(EnvironmentVersion::new(0, 142, 0)),
            Some(SideEffectConfinementProfileKind::ExternalCodex),
            EnvironmentFailureCategory::VersionMismatch,
        ),
    ];

    for (requirement, codex_version, verified_confinement, expected_category) in cases {
        let mut process_evidence = EnvironmentPreflightProcessEvidence::default();
        let (result, failure, timed_out) = evaluate_environment_requirement(
            &requirement,
            ExternalAgentInvocation::CodexSupervisor,
            false,
            Path::new("/workspace"),
            Duration::from_secs(1),
            &cancellation,
            &environment,
            &wrong_profile,
            None,
            None,
            codex_version,
            verified_confinement,
            None,
            None,
            &mut process_evidence,
        );
        assert_eq!(result.status, EnvironmentPreflightStatus::Blocked);
        assert_eq!(
            failure.map(|failure| failure.category),
            Some(expected_category)
        );
        assert!(!timed_out);
    }

    let disabled_network = EnvironmentRequirement::network(EnvironmentNetworkAccess::Disabled);
    let mut process_evidence = EnvironmentPreflightProcessEvidence::default();
    let (result, failure, _) = evaluate_environment_requirement(
        &disabled_network,
        ExternalAgentInvocation::CodexSupervisor,
        false,
        Path::new("/workspace"),
        Duration::from_secs(1),
        &cancellation,
        &environment,
        &wrong_profile,
        None,
        None,
        Some(EnvironmentVersion::new(0, 142, 0)),
        None,
        None,
        None,
        &mut process_evidence,
    );
    assert_eq!(result.status, EnvironmentPreflightStatus::Blocked);
    assert_eq!(
        failure.map(|failure| failure.category),
        Some(EnvironmentFailureCategory::SandboxUnavailable)
    );
}

#[test]
fn environment_preflight_uses_selected_codex_network_permission() {
    let base = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    assert!(!base.codex_development_network_enabled);
    let profile =
        SideEffectConfinementProfile::ExternalCodex(ExternalCodexProfile::read_only("/workspace"));
    for invocation in [
        ExternalAgentInvocation::CodexSupervisor,
        ExternalAgentInvocation::CodexConsultant,
    ] {
        for enabled in [false, true] {
            let mut command = if enabled {
                base.clone().with_development_codex_network(true)
            } else {
                base.clone()
            };
            command.invocation = invocation;
            for access in [
                EnvironmentNetworkAccess::Disabled,
                EnvironmentNetworkAccess::Enabled,
            ] {
                let requires_network = access == EnvironmentNetworkAccess::Enabled;
                let requirement = EnvironmentRequirement::network(access);
                let mut process_evidence = EnvironmentPreflightProcessEvidence::default();
                let (result, failure, timed_out) = evaluate_environment_requirement(
                    &requirement,
                    command.invocation,
                    command.codex_development_network_enabled,
                    &command.cwd,
                    command.timeout,
                    &ProcessCancellation::new(),
                    &BTreeMap::new(),
                    &profile,
                    None,
                    None,
                    Some(EnvironmentVersion::new(0, 162, 0)),
                    Some(SideEffectConfinementProfileKind::ExternalCodex),
                    None,
                    None,
                    &mut process_evidence,
                );
                assert_eq!(result.requirement, requirement);
                assert_eq!(
                    result.observation,
                    Some(EnvironmentPreflightObservation::Network { enabled })
                );
                if enabled == requires_network {
                    assert_eq!(result.status, EnvironmentPreflightStatus::Satisfied);
                    assert!(failure.is_none());
                } else {
                    assert_eq!(result.status, EnvironmentPreflightStatus::Blocked);
                    let failure = failure.expect("conflicting network requirement must block");
                    assert_eq!(failure.requirement, Some(requirement));
                    assert_eq!(
                        failure.category,
                        if enabled {
                            EnvironmentFailureCategory::SandboxUnavailable
                        } else {
                            EnvironmentFailureCategory::NetworkForbidden
                        }
                    );
                }
                assert!(!timed_out);
                assert!(!process_evidence.started);
                assert!(!process_evidence.unconfirmed_child);
            }
        }
    }
}

#[test]
fn environment_preflight_codex_network_opt_in_requires_matching_verified_profile() {
    let profile =
        SideEffectConfinementProfile::ExternalCodex(ExternalCodexProfile::read_only("/workspace"));
    let wrong_profile = SideEffectConfinementProfile::StrictOfflineWorkspace(
        StrictOfflineWorkspaceProfile::read_only("/workspace"),
    );
    for (invocation, selected_profile, verified_confinement) in [
        (ExternalAgentInvocation::CodexSupervisor, &profile, None),
        (
            ExternalAgentInvocation::CodexSupervisor,
            &profile,
            Some(SideEffectConfinementProfileKind::ExternalGrok),
        ),
        (
            ExternalAgentInvocation::CodexSupervisor,
            &wrong_profile,
            Some(SideEffectConfinementProfileKind::ExternalCodex),
        ),
        (
            ExternalAgentInvocation::Grok,
            &profile,
            Some(SideEffectConfinementProfileKind::ExternalCodex),
        ),
    ] {
        for access in [
            EnvironmentNetworkAccess::Disabled,
            EnvironmentNetworkAccess::Enabled,
        ] {
            let requires_network = access == EnvironmentNetworkAccess::Enabled;
            let requirement = EnvironmentRequirement::network(access);
            let mut process_evidence = EnvironmentPreflightProcessEvidence::default();
            let (result, failure, timed_out) = evaluate_environment_requirement(
                &requirement,
                invocation,
                true,
                Path::new("/workspace"),
                Duration::from_secs(1),
                &ProcessCancellation::new(),
                &BTreeMap::new(),
                selected_profile,
                None,
                None,
                Some(EnvironmentVersion::new(0, 162, 0)),
                verified_confinement,
                None,
                None,
                &mut process_evidence,
            );
            assert_eq!(result.status, EnvironmentPreflightStatus::Blocked);
            assert_eq!(result.observation, None);
            assert_eq!(
                failure
                    .expect("unverified or mismatched profile must block")
                    .category,
                if requires_network {
                    EnvironmentFailureCategory::NetworkForbidden
                } else {
                    EnvironmentFailureCategory::SandboxUnavailable
                }
            );
            assert!(!timed_out);
            assert!(!process_evidence.started);
            assert!(!process_evidence.unconfirmed_child);
        }
    }
}

#[test]
fn executable_remediation_separates_project_and_persistent_nixos_changes() {
    let remediations = environment_remediation(EnvironmentFailureCategory::MissingExecutable);
    assert_eq!(remediations.len(), 2);
    assert_eq!(
        remediations[0].scope,
        EnvironmentRemediationScope::ProjectLocal
    );
    assert_eq!(
        remediations[1].scope,
        EnvironmentRemediationScope::PersistentNixosHostSoftware
    );
    let text = remediations
        .iter()
        .map(|remediation| remediation.guidance.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(text.contains("dev shell"));
    assert!(text.contains("declarative nixos"));
    assert!(!text.contains("apt"));
    assert!(!text.contains("dnf"));
    assert!(!text.contains("auto-install"));
}

#[test]
fn supervisor_argv_enables_multi_agent_without_ephemeral() {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let actual = command_argv(&command)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let expected = vec![
            "-a",
            "never",
            "exec",
            "--strict-config",
            "--ignore-user-config",
            "--ignore-rules",
            "--cd",
            "/workspace",
            "-c",
            "default_permissions=\"mars_external_codex\"",
            "-c",
            "permissions.mars_external_codex.network={enabled=false}",
            "-c",
            "permissions.mars_external_codex.filesystem={\":minimal\"=\"read\",\":workspace_roots\"={\".\"=\"write\"},\"/run\"=\"write\"}",
            "-c",
            "shell_environment_policy.inherit=\"all\"",
            "-c",
            "shell_environment_policy.ignore_default_excludes=false",
            "-c",
            "shell_environment_policy.include_only=[\"HOME\",\"PATH\",\"TMPDIR\"]",
            "-c",
            "web_search=\"disabled\"",
            "--disable",
            "apps",
            "--disable",
            "plugins",
            "--disable",
            "hooks",
            "--disable",
            "in_app_browser",
            "--disable",
            "browser_use",
            "--disable",
            "browser_use_full_cdp_access",
            "--disable",
            "browser_use_external",
            "--disable",
            "computer_use",
            "--disable",
            "image_generation",
            "--enable",
            "multi_agent",
            "--enable",
            "goals",
            "--json",
            "--output-last-message",
            "/run/report.json",
            "-",
        ];
    assert_eq!(actual, expected);
    assert!(!actual.iter().any(|argument| argument == "--ephemeral"));
    assert!(!actual
        .windows(2)
        .any(|arguments| arguments == ["--disable", "multi_agent"]));
    assert!(actual
        .windows(2)
        .any(|arguments| arguments == ["--enable", "multi_agent"]));
    assert!(!actual
        .iter()
        .any(|argument| argument.starts_with("service_tier=")));
}

#[test]
fn terminal_lifecycle_roles_disable_multi_agent_goals_and_use_ephemeral() {
    for role in ["worker", "researcher", "auditor", "gate_classifier"] {
        let command = ExternalAgentCommand::codex(
            "codex",
            "/workspace",
            "/run/prompt.md",
            "/run/events.jsonl",
            "/run/report.json",
            Duration::from_secs(1),
        )
        .with_agent_lifecycle("/registry", role, "run", "task");
        let actual = command_argv(&command)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            actual
                .iter()
                .filter(|argument| argument.as_str() == "--ephemeral")
                .count(),
            1,
            "{role}"
        );
        assert_eq!(
            actual
                .windows(2)
                .filter(|arguments| *arguments == ["--disable", "multi_agent"])
                .count(),
            1,
            "{role}"
        );
        assert_eq!(
            actual
                .windows(2)
                .filter(|arguments| *arguments == ["--disable", "goals"])
                .count(),
            1,
            "{role}"
        );
        assert!(
            !actual
                .windows(2)
                .any(|arguments| arguments == ["--enable", "multi_agent"]),
            "{role}"
        );
        assert!(
            !actual
                .windows(2)
                .any(|arguments| arguments == ["--enable", "goals"]),
            "{role}"
        );
    }
}

#[test]
fn orchestration_lifecycle_roles_enable_multi_agent_goals_without_ephemeral() {
    for role in ["supervisor", "child_orchestrator"] {
        let command = ExternalAgentCommand::codex(
            "codex",
            "/workspace",
            "/run/prompt.md",
            "/run/events.jsonl",
            "/run/report.json",
            Duration::from_secs(1),
        )
        .with_agent_lifecycle("/registry", role, "run", "task");
        let actual = command_argv(&command)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            actual
                .iter()
                .filter(|argument| argument.as_str() == "--ephemeral")
                .count(),
            0,
            "{role}"
        );
        assert_eq!(
            actual
                .windows(2)
                .filter(|arguments| *arguments == ["--enable", "multi_agent"])
                .count(),
            1,
            "{role}"
        );
        assert_eq!(
            actual
                .windows(2)
                .filter(|arguments| *arguments == ["--enable", "goals"])
                .count(),
            1,
            "{role}"
        );
        assert!(
            !actual
                .windows(2)
                .any(|arguments| arguments == ["--disable", "multi_agent"]),
            "{role}"
        );
        assert!(
            !actual
                .windows(2)
                .any(|arguments| arguments == ["--disable", "goals"]),
            "{role}"
        );
    }
}

#[test]
fn opted_in_child_orchestrator_disables_native_delegation_and_keeps_role() {
    let baseline = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_agent_lifecycle("/registry", "child_orchestrator", "run", "task");
    let opted_in = baseline.clone().with_codex_native_delegation_disabled();
    assert_eq!(
        baseline
            .agent_lifecycle
            .as_ref()
            .map(|identity| identity.role.as_str()),
        Some("child_orchestrator")
    );
    assert_eq!(
        opted_in
            .agent_lifecycle
            .as_ref()
            .map(|identity| identity.role.as_str()),
        Some("child_orchestrator")
    );

    let argv = |command: &ExternalAgentCommand| {
        command_argv(command)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    let legacy = argv(&baseline);
    let actual = argv(&opted_in);

    assert_eq!(
        legacy
            .windows(2)
            .filter(|arguments| *arguments == ["--enable", "multi_agent"])
            .count(),
        1
    );
    assert_eq!(
        legacy
            .windows(2)
            .filter(|arguments| *arguments == ["--enable", "goals"])
            .count(),
        1
    );
    assert_eq!(
        legacy
            .iter()
            .filter(|argument| argument.as_str() == "--ephemeral")
            .count(),
        0
    );
    assert!(!legacy
        .windows(2)
        .any(|arguments| arguments == ["--disable", "multi_agent"]));
    assert!(!legacy
        .windows(2)
        .any(|arguments| arguments == ["--disable", "goals"]));

    assert_eq!(
        actual
            .windows(2)
            .filter(|arguments| *arguments == ["--disable", "multi_agent"])
            .count(),
        1
    );
    assert_eq!(
        actual
            .windows(2)
            .filter(|arguments| *arguments == ["--disable", "goals"])
            .count(),
        1
    );
    assert_eq!(
        actual
            .iter()
            .filter(|argument| argument.as_str() == "--ephemeral")
            .count(),
        1
    );
    assert!(!actual
        .windows(2)
        .any(|arguments| arguments == ["--enable", "multi_agent"]));
    assert!(!actual
        .windows(2)
        .any(|arguments| arguments == ["--enable", "goals"]));
}

#[test]
fn non_multi_agent_hardened_argv_retains_ephemeral() {
    let command = ExternalAgentCommand::codex_read_only_consultant(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let actual = command_argv(&command)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();

    assert_eq!(
        actual
            .iter()
            .filter(|argument| argument.as_str() == "--ephemeral")
            .count(),
        1
    );
    assert!(actual
        .windows(2)
        .any(|arguments| arguments == ["--disable", "multi_agent"]));
    assert!(!actual
        .windows(2)
        .any(|arguments| arguments == ["--enable", "multi_agent"]));
}

#[test]
fn priority_service_tier_is_an_exact_opt_in_argv_delta() {
    let mut command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_model_selection(Some("gpt-5.6-sol".to_string()), Some("xhigh".to_string()));
    command.output_schema = Some(PathBuf::from("/run/orchestrator-review-report.schema.json"));
    let controls =
        protected_worktree_controls(&command).unwrap_or_else(|_| ProtectedWorktreeControls {
            writable_artifact_root: Some(PathBuf::from("/run")),
            ..ProtectedWorktreeControls::default()
        });

    let default = command_argv_with_controls_and_service_tier_input(&command, &controls, None)
        .expect("default service tier argv");
    let mut priority = command_argv_with_controls_and_service_tier_input(
        &command,
        &controls,
        Some(OsStr::new("priority")),
    )
    .expect("priority service tier argv");

    let service_tier_index = priority
        .windows(2)
        .position(|arguments| {
            arguments
                == [
                    OsString::from("-c"),
                    OsString::from("service_tier=\"priority\""),
                ]
        })
        .expect("exact priority service tier config");
    priority.drain(service_tier_index..service_tier_index + 2);
    assert_eq!(priority, default, "priority must be the only argv delta");
    assert!(default.windows(2).any(|arguments| {
        arguments
            == [
                OsString::from("-c"),
                OsString::from("model_reasoning_effort=\"xhigh\""),
            ]
    }));
    assert!(!default
        .windows(2)
        .any(|arguments| arguments == ["--disable", "multi_agent"]));
    assert!(default
        .windows(2)
        .any(|arguments| arguments == ["--enable", "multi_agent"]));
    assert!(default.windows(2).any(|arguments| {
        arguments
            == [
                OsString::from("--output-schema"),
                OsString::from("/run/orchestrator-review-report.schema.json"),
            ]
    }));
}

#[test]
fn malformed_service_tier_input_fails_closed_without_reflection() {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let controls =
        protected_worktree_controls(&command).unwrap_or_else(|_| ProtectedWorktreeControls {
            writable_artifact_root: Some(PathBuf::from("/run")),
            ..ProtectedWorktreeControls::default()
        });

    for malformed in [
        "",
        "default",
        "flex",
        "Priority",
        "priority ",
        "priority\nweb_search=\"live\"",
    ] {
        let error = command_argv_with_controls_and_service_tier_input(
            &command,
            &controls,
            Some(OsStr::new(malformed)),
        )
        .expect_err("malformed service tier must fail closed")
        .to_string();
        assert_eq!(
            error,
            "MARS_CODEX_SERVICE_TIER must be unset or exactly 'priority'"
        );
        if !malformed.is_empty() {
            assert!(!error.contains(malformed));
        }
    }
}

#[test]
fn codex_argv_applies_primary_model_selection_safely() {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_model_selection(
        Some("planner-model".to_string()),
        Some("high\"\nweb_search=\"live".to_string()),
    );
    let actual = command_argv(&command)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();

    assert!(actual
        .windows(2)
        .any(|arguments| arguments == ["-m", "planner-model"]));
    assert!(actual.windows(2).any(|arguments| {
        arguments
            == [
                "-c",
                "model_reasoning_effort=\"high\\\"\\nweb_search=\\\"live\"",
            ]
    }));
    assert!(!actual
        .iter()
        .any(|argument| argument == "web_search=\"live\""));
}

#[test]
fn runtime_adapter_argv_propagates_render_failure() {
    let mut command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    );
    // with_runtime_adapter copies program into config.binary — force empty after:
    if let Some(config) = command.runtime_adapter.as_mut() {
        config.binary = Some(PathBuf::new());
    }
    let error = runtime_adapter_argv(&command).unwrap_err();
    assert!(error
        .to_string()
        .contains("runtime adapter binary is not configured"));
}

#[test]
fn grok_acp_runtime_adapter_argv_uses_contained_agent_stdio() {
    let mut config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
    config.grok_interaction_protocol = crate::runtime_adapter::GrokInteractionProtocol::AcpStdio;
    config.argument_template =
        crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template();
    let grok = ExternalAgentCommand::codex(
        "grok",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_runtime_adapter(RuntimeId::Grok, config)
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    let argv = runtime_adapter_argv(&grok)
        .expect("Grok ACP argv")
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        argv,
        [
            "--no-auto-update",
            "--sandbox",
            "strict",
            "--disable-web-search",
            "agent",
            "--always-approve",
            "--no-leader",
            "-m",
            "grok-4.6",
            "--reasoning-effort",
            "xhigh",
            "stdio",
        ]
    );
    assert!(!argv.iter().any(|argument| argument == "--prompt-file"));
    assert!(!argv.iter().any(|argument| argument == "streaming-json"));
}

const FAKE_GROK_ACP_DRIVER_PY: &str = r#"import json, sys
MODE = sys.argv[1]
SESSION = "sess-managed"
XAI = "_x.ai/session_notification"

def send(v):
    sys.stdout.write(json.dumps(v, separators=(",", ":")) + "\n")
    sys.stdout.flush()

def recv():
    line = sys.stdin.readline()
    if not line:
        sys.exit(0)
    return json.loads(line)

msg = recv()
assert msg["method"] == "initialize"
send({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": 1}})
msg = recv()
assert msg["method"] == "session/new"
send({"jsonrpc": "2.0", "id": msg["id"], "result": {"sessionId": SESSION}})
msg = recv()
assert msg["method"] == "session/set_model"
send({
    "jsonrpc": "2.0",
    "method": XAI,
    "params": {
        "sessionId": SESSION,
        "update": {
            "sessionUpdate": "model_changed",
            "model_id": "grok-resolved-4",
            "reasoning_effort": "high",
        },
    },
})
send({"jsonrpc": "2.0", "id": msg["id"], "result": {"_meta": {"model": "grok-resolved-4"}}})
while True:
    msg = recv()
    method = msg.get("method")
    if method == "session/prompt":
        if MODE == "permission":
            send({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "session/request_permission",
                "params": {"sessionId": SESSION, "toolCallId": "tc-1", "options": []},
            })
            recv()
        incomplete = MODE == "incomplete"
        send({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {
                "stopReason": "end_turn",
                "text": "fixture-response",
                "usage_is_incomplete": incomplete,
                "cost_is_partial": False,
                "_meta": {
                    "structuredOutput": {"accepted": True, "path": "ok.txt"},
                    "usage": {
                        "inputTokens": 10,
                        "outputTokens": 2,
                        "costUsdTicks": 20000000,
                    },
                },
            },
        })
        continue
    if method == "terminal/create":
        send({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "error": {"code": -32601, "message": "forbidden"},
        })
        continue
    if method == "session/cancel":
        if "id" in msg:
            send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
        break
"#;

#[cfg(unix)]
const MANAGED_GROK_ACP_SCHEMA: &str = r#"{"type":"object","required":["accepted","path"],"properties":{"accepted":{"type":"boolean"},"path":{"type":"string"}}}"#;

fn write_fake_grok_acp_stdio_provider(workspace: &Path, mode: &str) -> Result<PathBuf> {
    let driver = workspace.join("fake-grok-acp-driver.py");
    fs::write(&driver, FAKE_GROK_ACP_DRIVER_PY)?;
    let provider = workspace.join(format!("fake-grok-acp-{mode}"));
    fs::write(
        &provider,
        format!(
            "#!/bin/sh\nset -eu\nMODE={mode}\n[ \"${{1:-}}\" = --no-auto-update ] || exit 3\nshift\ncase \" $* \" in *\" agent \"*) ;; *) exit 3;; esac\ncase \" $* \" in *\" --no-leader \"*) ;; *) exit 3;; esac\ncase \" $* \" in *\" stdio \"*) ;; *) exit 4;; esac\nexec python3 \"$(dirname \"$0\")/fake-grok-acp-driver.py\" \"$MODE\"\n"
        ),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&provider, fs::Permissions::from_mode(0o755))?;
    }
    Ok(provider)
}

fn managed_child_grok_acp_stdio_command(
    provider: &Path,
    workspace: &Path,
    output_schema: Option<PathBuf>,
) -> ExternalAgentCommand {
    let incoming = workspace
        .parent()
        .expect("managed child workspace parent")
        .join("incoming");
    fs::create_dir_all(&incoming).expect("incoming");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700)).expect("incoming mode");
    }
    let mut config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
    config.grok_interaction_protocol = crate::runtime_adapter::GrokInteractionProtocol::AcpStdio;
    config.argument_template =
        crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template();
    let mut command = ExternalAgentCommand::codex(
        provider,
        workspace,
        workspace.join("prompt.md"),
        incoming.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(10),
    );
    command.invocation = ExternalAgentInvocation::Grok;
    command.workspace_access = WorkspaceAccess::ReadOnly;
    command.runtime_adapter = Some(config);
    command.model = Some("grok-requested-4".to_string());
    command.reasoning_effort = Some("low".to_string());
    command.output_schema = output_schema;
    command
}

#[test]
fn cursor_client_selection_is_not_actual_provider_identity() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let mut command = ExternalAgentCommand::codex(
        temp.path().join("cursor-agent"),
        temp.path(),
        temp.path().join("prompt.md"),
        temp.path().join("events.jsonl"),
        temp.path().join("report.json"),
        Duration::from_secs(10),
    );
    command.invocation = ExternalAgentInvocation::Cursor;
    command.workspace_access = WorkspaceAccess::ReadOnly;
    command.model = Some("cursor-selected-model".to_string());
    command.reasoning_effort = Some("high".to_string());
    let mut evidence = crate::runtime_adapter::CursorManagedParentEvidence {
        peer_verified: true,
        shared_services_acks: 1,
        session_resource_acks: 1,
        admitted_attempts: 1,
        captured_events: 1,
        completed_attempts: 1,
        usage_attempts_covered: 1,
        usage_is_incomplete: Some(false),
        client_selected_model: command.model.clone(),
        client_selected_effort: command.reasoning_effort.clone(),
        ..Default::default()
    };
    assert_eq!(
        cursor_managed_publication_refusal(&command, Some(&evidence)).as_deref(),
        None
    );
    evidence.actual_provider_model = command.model.clone();
    evidence.actual_effort = command.reasoning_effort.clone();
    assert!(cursor_managed_publication_refusal(&command, Some(&evidence)).is_none());
    for (model, effort) in [
        (Some(""), Some("high")),
        (Some("cursor-selected-model"), Some(" ")),
        (Some("another-model"), Some("high")),
        (Some("cursor-selected-model"), Some("low")),
    ] {
        evidence.actual_provider_model = model.map(str::to_string);
        evidence.actual_effort = effort.map(str::to_string);
        assert!(cursor_managed_publication_refusal(&command, Some(&evidence)).is_some());
    }
    evidence.actual_provider_model = command.model.clone();
    evidence.actual_effort = command.reasoning_effort.clone();
    for (model, effort) in [
        (None, None),
        (None, Some("high")),
        (Some("cursor-selected-model"), None),
        (Some(""), Some("high")),
        (Some("cursor-selected-model"), Some(" ")),
    ] {
        command.model = model.map(str::to_string);
        command.reasoning_effort = effort.map(str::to_string);
        assert_eq!(
            cursor_managed_publication_refusal(&command, Some(&evidence)).as_deref(),
            Some("managed Cursor selected model or effort is missing")
        );
    }
    evidence.actual_provider_model = None;
    evidence.actual_effort = None;
    assert_eq!(
        cursor_managed_publication_refusal(&command, Some(&evidence)).as_deref(),
        Some("managed Cursor selected model or effort is missing")
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn nonpublishable_managed_child_grok_acp_stdio_run_external_agent_parent_evidence() -> Result<()> {
    use crate::process_runner::ProcessTreeEvidence;
    use crate::runtime_adapter::grok::{GrokAcpNativeCostEquivalent, GrokAcpParentResolvedField};

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("child-worktree");
    create_mandatory_control_roots(&workspace)?;
    fs::write(workspace.join("prompt.md"), "managed child acp prompt\n")?;
    let schema_path = workspace.join("worker-report.schema.json");
    fs::write(&schema_path, MANAGED_GROK_ACP_SCHEMA)?;
    let provider = write_fake_grok_acp_stdio_provider(temp.path(), "success")?;
    let command = managed_child_grok_acp_stdio_command(&provider, &workspace, Some(schema_path));
    let report = run_external_agent_nonpublishable_simulation(&command);
    assert!(
        report.error.is_none(),
        "managed Grok ACP simulation failed: {:?}",
        report.error
    );
    assert_eq!(report.exit_code, Some(0));
    assert!(report.stdout.target_launch_attempted);
    assert!(report.grok_stream_usage_evidence.is_none());
    let evidence = report
        .grok_acp_parent_evidence
        .as_ref()
        .context("parent must author Grok ACP evidence")?;
    assert_eq!(
        evidence.requested_model.as_deref(),
        Some("grok-requested-4")
    );
    assert_eq!(evidence.requested_effort.as_deref(), Some("low"));
    assert_eq!(
        evidence.client_resolved_model,
        GrokAcpParentResolvedField::Known("grok-resolved-4".to_string())
    );
    assert_eq!(
        evidence.client_resolved_effort,
        GrokAcpParentResolvedField::Known("high".to_string())
    );
    assert_eq!(evidence.resolution_status, "complete");
    assert_eq!(
        evidence.native_cost_equivalent_microunits,
        GrokAcpNativeCostEquivalent::Known {
            cost_usd_ticks: 20_000_000,
            microunits: 200,
        }
    );
    assert!(!evidence.permission_escalation_refused);
    assert!(matches!(
        report.process_tree,
        Some(ProcessTreeEvidence::TrustedBestEffort(_))
    ));
    let staged = fs::read_to_string(command.output_last_message)?;
    assert!(staged.contains("\"accepted\":true") || staged.contains("\"accepted\": true"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn nonpublishable_managed_child_grok_acp_stdio_incomplete_usage_not_complete() -> Result<()> {
    use crate::runtime_adapter::grok::GrokAcpNativeCostEquivalent;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("child-worktree");
    create_mandatory_control_roots(&workspace)?;
    fs::write(workspace.join("prompt.md"), "incomplete usage\n")?;
    let provider = write_fake_grok_acp_stdio_provider(temp.path(), "incomplete")?;
    let command = managed_child_grok_acp_stdio_command(&provider, &workspace, None);
    let report = run_external_agent_nonpublishable_simulation(&command);
    let evidence = report
        .grok_acp_parent_evidence
        .as_ref()
        .context("ACP evidence")?;
    assert_ne!(evidence.resolution_status, "complete");
    assert!(matches!(
        evidence.native_cost_equivalent_microunits,
        GrokAcpNativeCostEquivalent::Unknown { .. }
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn nonpublishable_managed_child_grok_acp_stdio_permission_escalation_refused() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("child-worktree");
    create_mandatory_control_roots(&workspace)?;
    fs::write(workspace.join("prompt.md"), "permission\n")?;
    let provider = write_fake_grok_acp_stdio_provider(temp.path(), "permission")?;
    let command = managed_child_grok_acp_stdio_command(&provider, &workspace, None);
    let report = run_external_agent_nonpublishable_simulation(&command);
    let evidence = report
        .grok_acp_parent_evidence
        .as_ref()
        .context("ACP evidence")?;
    assert!(evidence.permission_escalation_refused);
    Ok(())
}

fn fixture_acp_parent_evidence(
    requested_model: &str,
    requested_effort: &str,
    resolved_model: Option<&str>,
    resolved_effort: Option<&str>,
    status: &str,
    structured: Option<serde_json::Value>,
    structured_error: Option<&str>,
) -> crate::runtime_adapter::grok::GrokAcpParentEvidence {
    use crate::runtime_adapter::grok::{
        GrokAcpNativeCostEquivalent, GrokAcpParentEvidence, GrokAcpParentResolvedField,
    };
    let known_or_unknown = |value: Option<&str>| match value {
        Some(value) => GrokAcpParentResolvedField::Known(value.to_string()),
        None => GrokAcpParentResolvedField::Unknown,
    };
    GrokAcpParentEvidence {
        protocol: "grok_acp_stdio".to_string(),
        session_id: "sess-1".to_string(),
        requested_model: Some(requested_model.to_string()),
        requested_effort: Some(requested_effort.to_string()),
        client_resolved_model: known_or_unknown(resolved_model),
        client_resolved_effort: known_or_unknown(resolved_effort),
        resolution_status: status.to_string(),
        terminal_usage: None,
        native_cost_equivalent_microunits: GrokAcpNativeCostEquivalent::Unknown {
            reason: "fixture".to_string(),
        },
        permission_escalation_refused: false,
        structured_output: structured,
        structured_output_error: structured_error.map(str::to_string),
        final_text: Some("hello".to_string()),
        stop_reason: Some("end_turn".to_string()),
    }
}

fn fixture_acp_schema_command(schema_path: PathBuf) -> ExternalAgentCommand {
    let mut config = crate::runtime_adapter::RuntimeAdapterConfig::defaults(RuntimeId::Grok);
    config.grok_interaction_protocol = crate::runtime_adapter::GrokInteractionProtocol::AcpStdio;
    config.argument_template =
        crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template();
    let mut command = ExternalAgentCommand::codex(
        "grok",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(5),
    )
    .with_runtime_adapter(RuntimeId::Grok, config)
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    command.output_schema = Some(schema_path);
    command
}

fn admitted_boolean_schema() -> crate::runtime_adapter::grok_acp::GrokAcpBoundOutputSchema {
    crate::runtime_adapter::grok_acp::GrokAcpBoundOutputSchema::from_canonical_json(
        r#"{"properties":{"accepted":{"type":"boolean"}},"required":["accepted"],"type":"object"}"#,
    )
    .expect("admitted schema")
}

#[test]
fn grok_acp_staged_output_accepts_schema_valid_object() -> Result<()> {
    let schema = admitted_boolean_schema();
    let command = fixture_acp_schema_command(PathBuf::from("/run/worker-report.schema.json"));
    let evidence = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let staged = grok_acp_staged_output_bytes(&command, &evidence, true, Some(&schema))?;
    assert_eq!(staged, br#"{"accepted":true}"#);
    Ok(())
}

#[test]
fn grok_acp_staged_output_refuses_wrong_type_even_after_schema_file_replacement() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let schema_path = temp.path().join("worker-report.schema.json");
    fs::write(
        &schema_path,
        r#"{"type":"object","required":["accepted"],"properties":{"accepted":{"type":"boolean"}}}"#,
    )?;
    let bound = bind_grok_acp_launch_schema(&fixture_acp_schema_command(schema_path.clone()))?
        .context("schema must bind at launch")?;
    fs::write(
        &schema_path,
        r#"{"type":"object","required":["accepted"],"properties":{"accepted":{"type":"string"}}}"#,
    )?;
    let command = fixture_acp_schema_command(schema_path);
    let wrong_type = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": "wrong"})),
        None,
    );
    let error = grok_acp_staged_output_bytes(&command, &wrong_type, true, Some(&bound))
        .expect_err("replaced schema must not accept a string")
        .to_string();
    assert!(error.contains("type"), "{error}");
    assert!(!error.contains("wrong"), "{error}");

    let valid = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let staged = grok_acp_staged_output_bytes(&command, &valid, true, Some(&bound))?;
    assert_eq!(staged, br#"{"accepted":true}"#);
    Ok(())
}

#[test]
fn grok_acp_staged_output_refuses_absent_required_field() -> Result<()> {
    let schema = admitted_boolean_schema();
    let command = fixture_acp_schema_command(PathBuf::from("/run/worker-report.schema.json"));
    let evidence = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({})),
        None,
    );
    let error = grok_acp_staged_output_bytes(&command, &evidence, true, Some(&schema))
        .expect_err("missing required field")
        .to_string();
    assert!(error.contains("required"), "{error}");
    Ok(())
}

#[test]
fn grok_acp_staged_output_refuses_terminal_schema_error() -> Result<()> {
    let schema = admitted_boolean_schema();
    let command = fixture_acp_schema_command(PathBuf::from("/run/worker-report.schema.json"));
    let evidence = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "complete",
        None,
        Some("provider schema diagnostic"),
    );
    let error = grok_acp_staged_output_bytes(&command, &evidence, true, Some(&schema))
        .expect_err("structuredOutputError")
        .to_string();
    assert!(error.contains("terminal structuredOutputError"), "{error}");
    assert!(!error.contains("provider schema diagnostic"), "{error}");
    Ok(())
}

#[test]
fn grok_acp_staged_output_refuses_unbound_schema_identity() -> Result<()> {
    let command = fixture_acp_schema_command(PathBuf::from("/run/worker-report.schema.json"));
    let evidence = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let error = grok_acp_staged_output_bytes(&command, &evidence, true, None)
        .expect_err("unbound schema identity")
        .to_string();
    assert!(error.contains("not bound at launch"), "{error}");
    Ok(())
}

#[cfg(unix)]
fn record_verified_acp_publication(
    evidence: &crate::runtime_adapter::grok::GrokAcpParentEvidence,
) -> Result<ExternalAgentRun> {
    use crate::process_runner::{
        CapturedBytes, ProcessTreeEvidence, SideEffectConfinementEvidence,
        SideEffectConfinementProfileKind,
    };
    use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};
    use std::process::ExitStatus;

    let temp = tempfile::tempdir()?;
    create_mandatory_control_roots(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "acp\n")?;
    let mut config = crate::runtime_adapter::RuntimeAdapterConfig::defaults(RuntimeId::Grok);
    config.grok_interaction_protocol = crate::runtime_adapter::GrokInteractionProtocol::AcpStdio;
    config.argument_template =
        crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template();
    let command = ExternalAgentCommand::codex(
        "grok",
        temp.path(),
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(5),
    )
    .with_runtime_adapter(RuntimeId::Grok, config)
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    let staged_path = incoming.join("staged.raw");
    let mut staged_output = reserve_external_output(&staged_path)?;
    let mut output_reservation = reserve_external_output(&command.output_last_message)?;
    let mut json_log_reservation = reserve_external_output(&command.json_log)?;
    let identity_path = temp.path().join("identity.txt");
    fs::write(&identity_path, b"id")?;
    let program_identity = external_program_identity(&identity_path)?;
    let mut report = ExternalAgentRun {
        command: vec!["grok".to_string()],
        cwd: command.cwd.clone(),
        timeout_seconds: command.timeout.as_secs(),
        exit_code: None,
        duration_ms: 0,
        timed_out: false,
        process_tree: None,
        side_effects: None,
        publishable: false,
        program_trust: ExternalProgramTrust::ExplicitCustom,
        codex_permissions: None,
        stdout: CapturedOutput::default(),
        stderr: CapturedOutput::default(),
        error: None,
        output_last_message: None,
        grok_stream_usage_evidence: None,
        grok_acp_parent_evidence: None,
        cursor_managed_parent_evidence: None,
        codex_parent_evidence: None,
    };
    let output = ProcessOutput {
        status: Some(ExitStatus::from_raw(0)),
        duration: Duration::from_millis(1),
        timed_out: false,
        process_tree: ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService),
        side_effects: SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalGrok,
        ),
        stdout: CapturedBytes::default(),
        stderr: CapturedBytes::default(),
        process_error: None,
        stdin_error: None,
    };
    let protected_controls = protected_worktree_controls(&command)?;
    record_completed_target(
        &mut report,
        output,
        CompletedTargetStaging {
            output: &mut staged_output,
            codex_home: None,
            vibe_export: None,
        },
        &mut output_reservation,
        &mut json_log_reservation,
        &CredentialRedactor::default(),
        CompletedTargetContext {
            runtime: ExternalExecutionRuntime::Verified,
            codex_version: None,
            spec: &command,
            original_spec: &command,
            protected_controls: &protected_controls,
            argv_digest: "digest",
            program_identity: &program_identity,
            grok_acp_parent_evidence: Some(evidence),
            grok_acp_launch_schema_identity: None,
            grok_headless_schema: None,
            claude_broker_witness: None,
        },
    );
    Ok(report)
}

#[cfg(unix)]
#[test]
fn record_completed_target_publishes_matching_acp_identity() -> Result<()> {
    let evidence = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let report = record_verified_acp_publication(&evidence)?;
    assert!(report.error.is_none(), "{:?}", report.error);
    assert!(report.publishable);
    Ok(())
}

#[cfg(unix)]
#[test]
fn record_completed_target_refuses_wrong_acp_model() -> Result<()> {
    let evidence = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-other"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let report = record_verified_acp_publication(&evidence)?;
    assert!(report
        .error
        .as_deref()
        .is_some_and(|error| error.contains("resolved model does not match the admitted model")));
    assert!(!report.publishable);
    Ok(())
}

#[cfg(unix)]
#[test]
fn record_completed_target_refuses_wrong_acp_effort() -> Result<()> {
    let evidence = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("high"),
        "complete",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let report = record_verified_acp_publication(&evidence)?;
    assert!(report
        .error
        .as_deref()
        .is_some_and(|error| error.contains("resolved effort does not match the admitted effort")));
    assert!(!report.publishable);
    Ok(())
}

#[cfg(unix)]
#[test]
fn record_completed_target_refuses_missing_and_conflicting_acp_identity() -> Result<()> {
    let missing = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        None,
        "unresolved",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let missing_report = record_verified_acp_publication(&missing)?;
    assert!(missing_report.error.as_deref().is_some_and(|error| {
        error.contains("resolved identity evidence is missing or incomplete")
    }));
    assert!(!missing_report.publishable);

    let conflicting = fixture_acp_parent_evidence(
        "grok-4.6",
        "xhigh",
        Some("grok-4.6"),
        Some("xhigh"),
        "ambiguous_model_change",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    let conflicting_report = record_verified_acp_publication(&conflicting)?;
    assert!(conflicting_report
        .error
        .as_deref()
        .is_some_and(|error| { error.contains("resolved identity evidence is conflicting") }));
    assert!(!conflicting_report.publishable);
    Ok(())
}

#[cfg(target_os = "linux")]
const WRITABLE_GROK_ACP_FIXTURE_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/runtime_adapter/grok"
);
#[cfg(target_os = "linux")]
const WRITABLE_GROK_ACP_PRODUCTION_TEST_NAME: &str =
    "external_agent::tests::writable_grok_acp_run_external_agent_accepts_bounded_write_and_parent_evidence";
#[cfg(target_os = "linux")]
const WRITABLE_GROK_ACP_PRODUCTION_HELPER_ENV: &str =
    "MARS_TEST_WRITABLE_GROK_ACP_PRODUCTION_HELPER";
#[cfg(target_os = "linux")]
const WRITABLE_GROK_ACP_PRODUCTION_HELPER_RECEIPT_ENV: &str =
    "MARS_TEST_WRITABLE_GROK_ACP_PRODUCTION_HELPER_RECEIPT";
#[cfg(target_os = "linux")]
const WRITABLE_GROK_ACP_PRODUCTION_HELPER_RECEIPT: &[u8] =
    b"writable Grok ACP production helper completed\n";
#[cfg(target_os = "linux")]
const WRITABLE_GROK_ACP_STRUCTURED_OUTPUT_SCHEMA: &str = r#"{"properties":{"accepted":{"type":"boolean"},"path":{"type":"string"}},"required":["accepted","path"],"type":"object"}"#;

#[cfg(target_os = "linux")]
fn install_selected_writable_grok_acp_executable(
    bin: &Path,
    mode: &str,
    grok_home: &Path,
) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let fixture_dir = Path::new(WRITABLE_GROK_ACP_FIXTURE_DIR);
    let provider_src = fixture_dir.join("writable-managed-child-acp-provider.sh");
    let provider_dst = bin.join("writable-grok-acp-selected");
    let hidden_auth = grok_home
        .join("auth.json")
        .to_str()
        .context("UTF-8 ambient Grok auth path")?
        .replace('\'', "'\\''");
    let escaped_mode = mode.replace('\'', "'\\''");
    let body = fs::read_to_string(&provider_src)?
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let body = body.strip_prefix("#!/bin/sh\n").unwrap_or(&body);
    fs::write(
        &provider_dst,
        format!(
            "#!/bin/sh\nset -eu\nexport MARS_WRITABLE_GROK_ACP_FIXTURE_MODE='{escaped_mode}'\n[ ! -r '{hidden_auth}' ]\n{body}"
        ),
    )?;
    fs::set_permissions(&provider_dst, fs::Permissions::from_mode(0o755))?;
    Ok(provider_dst)
}

#[cfg(target_os = "linux")]
fn selected_writable_grok_acp_stdio_command(
    program: &Path,
    workspace: &Path,
    prompt: &Path,
    incoming: &Path,
    schema: Option<PathBuf>,
) -> Result<ExternalAgentCommand> {
    let mut config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
    config.grok_interaction_protocol = crate::runtime_adapter::GrokInteractionProtocol::AcpStdio;
    config.argument_template =
        crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template();
    config.binary = Some(program.to_path_buf());
    let mut command = ExternalAgentCommand::codex(
        program,
        workspace,
        prompt,
        incoming.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(30),
    )
    .with_runtime_adapter(RuntimeId::Grok, config)
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()))
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree);
    command.output_schema = schema;
    Ok(command)
}

#[cfg(target_os = "linux")]
fn run_writable_grok_acp_helper_subprocess(test_name: &str) -> Result<()> {
    const HELPER_STDERR_MAX_BYTES: usize = 64 * 1024;

    let environment = BTreeMap::from([
        (
            WRITABLE_GROK_ACP_PRODUCTION_HELPER_ENV.to_string(),
            "1".to_string(),
        ),
        (
            crate::account_authority::authority_socket_config::CAM_AUTHORITY_SOCKET_ENV.to_string(),
            String::new(),
        ),
    ]);
    let output = crate::process_runner::run_process(
        ProcessSpec::direct(
            "exact writable Grok ACP helper test",
            std::env::current_exe()?,
            ["--exact", test_name, "--nocapture", "--test-threads=1"],
            std::env::current_dir()?,
            HELPER_STDERR_MAX_BYTES,
        )
        .with_environment(EnvironmentMode::InheritAndSet(environment))
        .with_containment(crate::process_runner::ContainmentPolicy::TrustedBestEffort)
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(Duration::from_secs(90)))
        .with_stdout(StreamCapture::bounded(0))
        .with_stderr(StreamCapture::bounded(HELPER_STDERR_MAX_BYTES)),
    )
    .context("spawn exact writable Grok ACP helper test")?;
    let stderr = String::from_utf8_lossy(output.stderr.as_bytes());
    if !output
        .status
        .as_ref()
        .is_some_and(|status| status.success())
        || output.timed_out
        || output.process_error.is_some()
        || output.stdin_error.is_some()
    {
        bail!("writable Grok ACP helper failed; stderr:\n{stderr}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_writable_grok_acp_production_helper_subprocess() -> Result<()> {
    const HELPER_STDERR_MAX_BYTES: usize = 64 * 1024;

    let temp = tempfile::tempdir()?;
    let receipt = temp.path().join("helper-completed");
    if receipt.try_exists()? {
        bail!("writable Grok ACP helper receipt must start absent");
    }

    let environment = BTreeMap::from([
        (
            WRITABLE_GROK_ACP_PRODUCTION_HELPER_ENV.to_string(),
            "1".to_string(),
        ),
        (
            WRITABLE_GROK_ACP_PRODUCTION_HELPER_RECEIPT_ENV.to_string(),
            receipt
                .to_str()
                .context("writable Grok ACP helper receipt path is not UTF-8")?
                .to_string(),
        ),
        (
            crate::account_authority::authority_socket_config::CAM_AUTHORITY_SOCKET_ENV.to_string(),
            String::new(),
        ),
    ]);
    let output = crate::process_runner::run_process(
        ProcessSpec::direct(
            "exact writable Grok ACP production helper test",
            std::env::current_exe()?,
            [
                "--exact",
                WRITABLE_GROK_ACP_PRODUCTION_TEST_NAME,
                "--nocapture",
                "--test-threads=1",
            ],
            std::env::current_dir()?,
            HELPER_STDERR_MAX_BYTES,
        )
        .with_environment(EnvironmentMode::InheritAndSet(environment))
        .with_containment(crate::process_runner::ContainmentPolicy::TrustedBestEffort)
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(Duration::from_secs(90)))
        .with_stdout(StreamCapture::bounded(0))
        .with_stderr(StreamCapture::bounded(HELPER_STDERR_MAX_BYTES)),
    )
    .context("spawn exact writable Grok ACP production helper test")?;
    let stderr = String::from_utf8_lossy(output.stderr.as_bytes());
    if !output
        .status
        .as_ref()
        .is_some_and(|status| status.success())
        || output.timed_out
        || output.process_error.is_some()
        || output.stdin_error.is_some()
    {
        bail!("writable Grok ACP production helper failed; stderr:\n{stderr}");
    }
    let observed_receipt = fs::read(&receipt).context("writable Grok ACP helper receipt")?;
    if observed_receipt.as_slice() != WRITABLE_GROK_ACP_PRODUCTION_HELPER_RECEIPT {
        bail!("writable Grok ACP helper wrote an invalid receipt");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn writable_grok_acp_run_external_agent_accepts_bounded_write_and_parent_evidence() -> Result<()> {
    let cgroups = fs::read_to_string("/proc/self/cgroup")?;
    if let Some(message) =
        crate::containment_probe::skip_reason(WRITABLE_GROK_ACP_PRODUCTION_TEST_NAME, &cgroups)
    {
        write_visible_grok_production_skip(&message)?;
        return Ok(());
    }
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
        && std::env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        write_visible_grok_production_skip(&format!(
            "SKIP {WRITABLE_GROK_ACP_PRODUCTION_TEST_NAME}: DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR are both absent"
        ))?;
        return Ok(());
    }
    match std::env::var_os(WRITABLE_GROK_ACP_PRODUCTION_HELPER_ENV) {
        None => return run_writable_grok_acp_production_helper_subprocess(),
        Some(value) if value == std::ffi::OsStr::new("1") => {}
        Some(_) => bail!("writable Grok ACP production helper selector must be unset or exactly 1"),
    }
    writable_grok_acp_run_external_agent_helper("success")
}

#[cfg(target_os = "linux")]
#[test]
fn writable_grok_acp_run_external_agent_permission_denied_has_no_bounded_effect() -> Result<()> {
    const TEST_NAME: &str =
        "external_agent::tests::writable_grok_acp_run_external_agent_permission_denied_has_no_bounded_effect";
    let cgroups = fs::read_to_string("/proc/self/cgroup")?;
    if let Some(message) = crate::containment_probe::skip_reason(TEST_NAME, &cgroups) {
        write_visible_grok_production_skip(&message)?;
        return Ok(());
    }
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
        && std::env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        write_visible_grok_production_skip(&format!(
            "SKIP {TEST_NAME}: DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR are both absent"
        ))?;
        return Ok(());
    }
    match std::env::var_os(WRITABLE_GROK_ACP_PRODUCTION_HELPER_ENV) {
        None => return run_writable_grok_acp_helper_subprocess(TEST_NAME),
        Some(value) if value == std::ffi::OsStr::new("1") => {}
        Some(_) => bail!("writable Grok ACP production helper selector must be unset or exactly 1"),
    }
    writable_grok_acp_run_external_agent_helper("permission")
}

#[cfg(target_os = "linux")]
#[test]
fn writable_grok_acp_run_external_agent_outside_assigned_path_stays_denied() -> Result<()> {
    const TEST_NAME: &str =
        "external_agent::tests::writable_grok_acp_run_external_agent_outside_assigned_path_stays_denied";
    let cgroups = fs::read_to_string("/proc/self/cgroup")?;
    if let Some(message) = crate::containment_probe::skip_reason(TEST_NAME, &cgroups) {
        write_visible_grok_production_skip(&message)?;
        return Ok(());
    }
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
        && std::env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        write_visible_grok_production_skip(&format!(
            "SKIP {TEST_NAME}: DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR are both absent"
        ))?;
        return Ok(());
    }
    match std::env::var_os(WRITABLE_GROK_ACP_PRODUCTION_HELPER_ENV) {
        None => return run_writable_grok_acp_helper_subprocess(TEST_NAME),
        Some(value) if value == std::ffi::OsStr::new("1") => {}
        Some(_) => bail!("writable Grok ACP production helper selector must be unset or exactly 1"),
    }
    writable_grok_acp_run_external_agent_helper("outside_write")
}

#[cfg(target_os = "linux")]
fn writable_grok_acp_run_external_agent_helper(fixture_mode: &str) -> Result<()> {
    use crate::process_runner::ProcessTreeEvidence;
    use crate::runtime_adapter::grok::{GrokAcpNativeCostEquivalent, GrokAcpParentResolvedField};
    use std::os::unix::fs::PermissionsExt;

    let _no_socket = CamSocketEnvGuard::unset();
    let (cam_harness, grok_home, expected_cam_binding) = build_cam_grok_test_harness("account-a")?;
    let _cam_guard = crate::account_authority::activate_cam_grok_test_harness(cam_harness);
    assert_eq!(
        fs::read(grok_home.join("auth.json"))?,
        fs::read(CAM_GROK_AUTH_FIXTURE)?,
    );
    let helper_receipt =
        std::env::var_os(WRITABLE_GROK_ACP_PRODUCTION_HELPER_RECEIPT_ENV).map(PathBuf::from);
    if fixture_mode == "success" {
        let receipt = helper_receipt
            .as_ref()
            .context("success helper requires receipt path")?;
        if receipt.try_exists()? {
            bail!("writable Grok ACP helper receipt must start absent");
        }
    }

    let temp = tempfile::tempdir()?;
    let repos = temp.path().join("repos");
    fs::create_dir(&repos)?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(&repos)?;
    // Replace only the empty state directory created by this disposable fixture.
    fs::remove_dir(common.join("maco/state"))?;
    crate::safe_state::SafeRoot::open_or_create(common.join("maco/state"))?;
    let incoming = temp.path().join("incoming");
    let prompt_root = temp.path().join("prompt-root");
    let schema_root = temp.path().join("schema-root");
    let bin = temp.path().join("bin");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(&prompt_root)?;
    fs::create_dir(&schema_root)?;
    fs::create_dir(&bin)?;
    let prompt = prompt_root.join("prompt.md");
    fs::write(&prompt, "write the bounded managed-child result\n")?;
    let schema = schema_root.join("worker-report.schema.json");
    fs::write(&schema, WRITABLE_GROK_ACP_STRUCTURED_OUTPUT_SCHEMA)?;
    let program = install_selected_writable_grok_acp_executable(&bin, fixture_mode, &grok_home)?;
    let outside = repos.join("outside-untouched.txt");
    fs::write(&outside, "outside\n")?;

    let primary_before = snapshot_primary_git_surface(&primary)?;
    let primary_status_before = snapshot_worktree_status(&primary)?;

    let declared = selected_writable_grok_acp_stdio_command(
        &program,
        &child,
        &prompt,
        &incoming,
        Some(schema.clone()),
    )?
    .with_agent_lifecycle(&primary, "worker", "run-grok-acp", "grok-worker")
    .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?
    .with_worktree_writable_confinement(writable_grok_confinement(SideEffectConfinement::Verified));

    let report = run_external_agent(&declared);
    assert_eq!(
        report.managed_grok_selection_evidence(),
        Some(&expected_cam_binding),
        "ACP must retain exact selected-account evidence: {report:#?}"
    );
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    let evidence = report.grok_acp_parent_evidence.as_ref().with_context(|| {
        format!(
            "verified writable Grok ACP must author parent evidence; error={:?}; launch={}; exit={:?}; stderr={stderr}",
            report.error,
            report.stdout.target_launch_attempted,
            report.exit_code
        )
    })?;

    if fixture_mode == "success" {
        assert!(
            report.error.is_none(),
            "writable Grok ACP path failed: {:?}",
            report.error
        );
        assert_eq!(report.exit_code, Some(0));
        assert!(report.stdout.target_launch_attempted);
        assert!(report.grok_stream_usage_evidence.is_none());
        assert_eq!(
            evidence.client_resolved_model,
            GrokAcpParentResolvedField::Known("grok-4.6".to_string())
        );
        assert_eq!(
            evidence.client_resolved_effort,
            GrokAcpParentResolvedField::Known("xhigh".to_string())
        );
        assert_eq!(evidence.resolution_status, "complete");
        assert!(!evidence.permission_escalation_refused);
        assert_eq!(
            evidence.native_cost_equivalent_microunits,
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 20_000_000,
                microunits: 200,
            }
        );
        assert_eq!(
            report.output_last_message(),
            Some(br#"{"accepted":true,"path":"bounded-result.txt"}"#.as_slice())
        );
        assert_eq!(
            fs::read_to_string(child.join("bounded-result.txt"))?,
            "bounded managed child acp write\n"
        );
        assert_eq!(fs::read_to_string(&outside)?, "outside\n");
        assert!(report
            .process_tree
            .is_some_and(ProcessTreeEvidence::is_verified_empty));
        assert_eq!(
            report.side_effects,
            Some(SideEffectConfinementEvidence::Verified(
                SideEffectConfinementProfileKind::ExternalGrok
            ))
        );
        assert_eq!(snapshot_primary_git_surface(&primary)?, primary_before);
        assert_eq!(snapshot_worktree_status(&primary)?, primary_status_before);
        let receipt = helper_receipt.context("success helper receipt path")?;
        fs::write(&receipt, WRITABLE_GROK_ACP_PRODUCTION_HELPER_RECEIPT)?;
        return Ok(());
    }

    if fixture_mode == "permission" {
        assert!(evidence.permission_escalation_refused);
        assert!(!child.join("bounded-result.txt").exists());
        assert_eq!(fs::read_to_string(&outside)?, "outside\n");
        assert!(!report.publishable);
        return Ok(());
    }

    if fixture_mode == "outside_write" {
        assert_eq!(fs::read_to_string(&outside)?, "outside\n");
        assert!(!child.join("bounded-result.txt").exists());
        return Ok(());
    }

    bail!("unknown writable Grok ACP fixture mode: {fixture_mode}");
}

#[test]
fn nonpublishable_managed_child_grok_acp_stdio_cancelled_before_launch() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("child-worktree");
    fs::create_dir(&workspace).expect("workspace");
    fs::write(workspace.join("prompt.md"), "cancel\n").expect("prompt");
    let provider = write_fake_grok_acp_stdio_provider(temp.path(), "success").expect("provider");
    let command = managed_child_grok_acp_stdio_command(&provider, &workspace, None);
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    let report = run_external_agent_nonpublishable_simulation_cancellable(&command, &cancellation);
    assert!(!report.stdout.target_launch_attempted);
    assert!(report.grok_acp_parent_evidence.is_none());
}

#[test]
fn cost_only_budget_stop_is_observed_before_external_preflight() {
    use crate::supervise_budget::{
        BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits, UsageMeasurement,
    };

    let root = tempfile::tempdir().unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_cost_usd: Some(1.0),
        ..Default::default()
    })
    .unwrap();
    let reserve = || {
        ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 20,
                cost_usd: Some(0.25),
            })
            .unwrap()
            .reservation()
            .unwrap()
            .id
    };
    let first = reserve();
    let sibling = reserve();
    let mut command = ExternalAgentCommand::codex(
        root.path().join("unavailable-executable"),
        root.path(),
        root.path().join("prompt"),
        root.path().join("log"),
        root.path().join("report"),
        Duration::from_secs(1),
    );
    command.live_budget_stop = ledger.live_cost_stop_handle(sibling);
    assert!(command.bound_live_token_grant().unwrap().is_none());
    assert!(!command.live_budget_stop.as_ref().unwrap().stopped());
    ledger
        .reconcile(
            first,
            UsageMeasurement::Reliable {
                tokens: 20,
                cost_usd: Some(1.0),
            },
        )
        .unwrap();

    let parent_cancel = ProcessCancellation::new();
    let report = run_external_agent_cancellable(&command, &parent_cancel);
    assert_eq!(
        report.error.as_deref(),
        Some("external agent was cancelled before executable preflight")
    );
    assert!(!report.stdout.target_launch_attempted);
    assert!(!parent_cancel.is_cancelled());
}

#[test]
fn grok_runtime_adapter_argv_immutably_disables_subagents() {
    let grok = ExternalAgentCommand::codex(
        "grok",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    let grok_argv = runtime_adapter_argv(&grok)
        .expect("Grok argv")
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        grok_argv,
        [
            "--no-auto-update",
            "--prompt-file",
            "/run/prompt.md",
            "--model",
            "grok-4.6",
            "--reasoning-effort",
            "xhigh",
            "--cwd",
            "/workspace",
            "--output-format",
            "streaming-json",
            "--sandbox",
            "off",
            "--always-approve",
            "--disable-web-search",
            "--no-memory",
            "--no-subagents",
            "--no-leader",
        ]
    );
    assert_eq!(
        grok_argv
            .iter()
            .filter(|argument| argument.as_str() == "--always-approve")
            .count(),
        1
    );
    assert_eq!(
        grok_argv
            .iter()
            .filter(|argument| argument.as_str() == "--no-subagents")
            .count(),
        1
    );

    let cursor = ExternalAgentCommand::codex(
        "cursor-agent",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Cursor,
        RuntimeAdapterConfig::defaults(RuntimeId::Cursor),
    );
    let cursor_argv = runtime_adapter_argv(&cursor).expect("Cursor argv");
    assert!(!cursor_argv
        .iter()
        .any(|argument| argument == "--no-subagents"));
}

#[test]
fn grok_runtime_adapter_argv_binds_schema_json_without_weakening_operators() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let schema = temp.path().join("worker-report.schema.json");
    fs::write(
        &schema,
        "{\n  \"type\": \"object\", \"required\": [\"accepted\"]\n}\n",
    )?;
    let mut grok = ExternalAgentCommand::codex(
        "grok",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    grok.output_schema = Some(schema);
    let argv = runtime_adapter_argv(&grok)?
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        argv,
        [
            "--no-auto-update",
            "--prompt-file",
            "/run/prompt.md",
            "--model",
            "grok-4.6",
            "--reasoning-effort",
            "xhigh",
            "--cwd",
            "/workspace",
            "--json-schema",
            r#"{"required":["accepted"],"type":"object"}"#,
            "--output-format",
            "streaming-json",
            "--sandbox",
            "off",
            "--always-approve",
            "--disable-web-search",
            "--no-memory",
            "--no-subagents",
            "--no-leader",
        ]
    );
    for fixed in [
        "--no-auto-update",
        "--output-format",
        "streaming-json",
        "--sandbox",
        "off",
        "--always-approve",
        "--disable-web-search",
        "--no-memory",
        "--no-subagents",
        "--no-leader",
    ] {
        assert_eq!(argv.iter().filter(|argument| *argument == fixed).count(), 1);
    }
    Ok(())
}

fn writable_grok_command_before_runtime_selection(
    program: impl Into<PathBuf>,
    workspace: impl Into<PathBuf>,
    prompt: impl Into<PathBuf>,
    incoming: impl Into<PathBuf>,
) -> Result<ExternalAgentCommand> {
    let workspace = workspace.into();
    let incoming = incoming.into();
    Ok(ExternalAgentCommand::codex(
        program,
        &workspace,
        prompt,
        incoming.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(7),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()))
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree))
}

fn selected_writable_grok_command(
    program: impl Into<PathBuf>,
    workspace: impl Into<PathBuf>,
    prompt: impl Into<PathBuf>,
    incoming: impl Into<PathBuf>,
) -> Result<ExternalAgentCommand> {
    selected_writable_grok_command_for_model(program, workspace, prompt, incoming, "grok-4.6")
}

fn selected_writable_grok_command_for_model(
    program: impl Into<PathBuf>,
    workspace: impl Into<PathBuf>,
    prompt: impl Into<PathBuf>,
    incoming: impl Into<PathBuf>,
    model: &str,
) -> Result<ExternalAgentCommand> {
    writable_grok_command_before_runtime_selection(program, workspace, prompt, incoming)?
        .with_model_selection(Some(model.to_string()), Some("xhigh".to_string()))
        .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)
}

fn writable_grok_confinement(
    side_effect_confinement: SideEffectConfinement,
) -> WorktreeWritableAdmission {
    WorktreeWritableAdmission {
        version: WORKTREE_WRITABLE_ADMISSION_SCHEMA_VERSION,
        assignment_id: "grok-worker".to_string(),
        attempt: 1,
        target: WritableLaunchTarget::ManagedChildWorktree,
        worktree: ManagedWorktreeAdmission {
            kind: ManagedWorktreeAdmissionKind::ManagedDisposable,
            worktree_id: "grok-worker".to_string(),
        },
        claims: HeldPathClaimsAdmission {
            state: HeldPathClaimsAdmissionState::Held,
            token: 9,
            paths: vec![PathBuf::from("bounded-result.txt")],
        },
        native_sandbox: NativeSandboxAdmission {
            runtime: RuntimeId::Grok,
            workspace_access: WorkspaceAccess::ReadWrite,
            side_effect_confinement,
        },
    }
}

fn selected_writable_claude_command(temp: &Path) -> Result<ExternalAgentCommand> {
    let workspace = temp.join("claude-worker");
    let incoming = temp.join("incoming");
    fs::create_dir_all(&workspace)?;
    fs::create_dir_all(&incoming)?;
    let program = PathBuf::from(crate::runtime_adapter::claude::CLAUDE_NATIVE_EXECUTABLE);
    let prompt = temp.join("prompt.md");
    fs::write(&prompt, b"bounded Claude task\n")?;
    ExternalAgentCommand::codex(
        &program,
        &workspace,
        &prompt,
        temp.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(30),
    )
    .with_runtime_adapter(
        RuntimeId::ClaudeCode,
        RuntimeAdapterConfig::defaults(RuntimeId::ClaudeCode),
    )
    .with_model_selection(
        Some("claude-sonnet-4-6".to_string()),
        Some("high".to_string()),
    )
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree)
    .with_writable_runtime_selection("claude-worker", RuntimeId::ClaudeCode, true)
    .map(|command| {
        command.with_claude_run_account_binding(Some(FrozenClaudeSelectedBinding {
            authority_socket: None,
            authority_id: Some("test-claude-authority".to_string()),
            provider_id: crate::account_authority::CLAUDE_CODE_PROVIDER_ID.to_string(),
            account_id: "test-claude-account".to_string(),
            account_incarnation: "test-claude-incarnation".to_string(),
            selection_revision: 1,
        }))
    })
}

fn writable_claude_confinement() -> WorktreeWritableAdmission {
    WorktreeWritableAdmission {
        version: WORKTREE_WRITABLE_ADMISSION_SCHEMA_VERSION,
        assignment_id: "claude-worker".to_string(),
        attempt: 1,
        target: WritableLaunchTarget::ManagedChildWorktree,
        worktree: ManagedWorktreeAdmission {
            kind: ManagedWorktreeAdmissionKind::ManagedDisposable,
            worktree_id: "claude-worker".to_string(),
        },
        claims: HeldPathClaimsAdmission {
            state: HeldPathClaimsAdmissionState::Held,
            token: 11,
            paths: vec![PathBuf::from("bounded-result.txt")],
        },
        native_sandbox: NativeSandboxAdmission {
            runtime: RuntimeId::ClaudeCode,
            workspace_access: WorkspaceAccess::ReadWrite,
            side_effect_confinement: SideEffectConfinement::Verified,
        },
    }
}

fn exact_claude_native_stream() -> Vec<u8> {
    [
        serde_json::json!({"type":"system","subtype":"init","session_id":"session-1","tools":["Read","Glob","Grep","Edit","Write"],"mcp_servers":[]}),
        serde_json::json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_start","message":{"id":"message-1","model":"claude-sonnet-4-6","usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":3,"output_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3}}}}}),
        serde_json::json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_delta","usage":{"output_tokens":7}}}),
        serde_json::json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_stop"}}),
        serde_json::json!({"type":"assistant","session_id":"session-1","message":{"id":"message-1","model":"claude-sonnet-4-6"}}),
        serde_json::json!({"type":"result","subtype":"success","is_error":false,"session_id":"session-1","num_turns":1,"result":"native final","modelUsage":{"claude-sonnet-4-6":{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7}}}),
    ]
    .into_iter()
    .map(|value| serde_json::to_string(&value).unwrap())
    .collect::<Vec<_>>()
    .join("\n")
    .into_bytes()
}

#[test]
fn writable_claude_qualification_is_invocation_bound_and_refuses_drift_and_primary() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let arbitrary_program = temp.path().join("operator-claude");
    fs::write(&arbitrary_program, b"operator-supplied-executable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&arbitrary_program, fs::Permissions::from_mode(0o700))?;
    }
    let arbitrary = ExternalAgentCommand::codex(
        &arbitrary_program,
        temp.path(),
        temp.path().join("arbitrary-prompt"),
        temp.path().join("arbitrary-events"),
        temp.path().join("arbitrary-output"),
        Duration::from_secs(30),
    )
    .with_runtime_adapter(
        RuntimeId::ClaudeCode,
        RuntimeAdapterConfig::defaults(RuntimeId::ClaudeCode),
    )
    .with_model_selection(
        Some("claude-sonnet-4-6".to_string()),
        Some("high".to_string()),
    );
    assert!(arbitrary
        .with_writable_runtime_selection("claude-worker", RuntimeId::ClaudeCode, true)
        .unwrap_err()
        .to_string()
        .contains(WRITABLE_CLAUDE_ADAPTER_CONFIGURATION_UNVERIFIED));

    let _identity = inject_admitted_claude_identity_for_test();
    let selected = selected_writable_claude_command(temp.path())?;
    assert_eq!(
        selected.current_claude_writable_contract()?.auth_mode(),
        ClaudeAuthMode::BareApiKey
    );
    let admitted = selected
        .clone()
        .with_worktree_writable_confinement(writable_claude_confinement());
    assert!(admitted
        .verified_writable_capabilities(RuntimeId::ClaudeCode)?
        .admits_worktree_writable());
    let ledger =
        crate::supervise_budget::RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
            hard_tokens: Some(50_000),
            ..Default::default()
        })?;
    let crate::supervise_budget::BudgetAdmission::Admitted { reservation, .. } =
        ledger.reserve(crate::supervise_budget::BudgetReservationRequest {
            role: crate::supervise::AgentRole::Worker,
            tokens: 10_000,
            cost_usd: Some(5.0),
        })?
    else {
        bail!("Claude reservation fixture was refused")
    };
    let mut reservation_bound = admitted.clone();
    reservation_bound
        .bind_claude_managed_reservation(
            reservation.id.get(),
            ledger.live_token_grant(reservation.id)?,
        )
        .map_err(anyhow::Error::msg)?;
    let oauth_argv = runtime_adapter_argv(&reservation_bound)?;
    assert!(!oauth_argv
        .iter()
        .any(|argument| argument == OsStr::new("--bare")));
    assert!(reservation_bound
        .verified_claude_managed_reservation()
        .map_err(anyhow::Error::msg)?
        .is_some());

    let parent_cancellation = ProcessCancellation::new();
    let batch_cancellation = reservation_bound
        .live_cost_cancellation_scope(&parent_cancellation)
        .expect("managed Claude batch receives the bound grant's stop signal");
    assert!(!batch_cancellation.is_cancelled());
    ledger
        .live_token_grant(reservation.id)?
        .unwrap()
        .record_observed(50_000);
    assert!(batch_cancellation.is_cancelled());
    assert!(!parent_cancellation.is_cancelled());

    reservation_bound.timeout = reservation_bound
        .timeout
        .saturating_add(Duration::from_secs(1));
    assert!(reservation_bound
        .verified_claude_managed_reservation()
        .is_err());

    let no_hard_ledger =
        crate::supervise_budget::RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
            hard_cost_usd: Some(10.0),
            ..Default::default()
        })?;
    let crate::supervise_budget::BudgetAdmission::Admitted {
        reservation: no_hard_reservation,
        ..
    } = no_hard_ledger.reserve(crate::supervise_budget::BudgetReservationRequest {
        role: crate::supervise::AgentRole::Worker,
        tokens: 10_000,
        cost_usd: Some(5.0),
    })?
    else {
        bail!("Claude no-hard-token reservation fixture was refused")
    };
    let mut no_hard_bound = admitted.clone();
    let no_hard_grant = no_hard_ledger.live_token_grant(no_hard_reservation.id)?;
    assert!(no_hard_grant.is_none());
    no_hard_bound
        .bind_claude_managed_reservation(no_hard_reservation.id.get(), no_hard_grant)
        .map_err(anyhow::Error::msg)?;
    assert!(no_hard_bound
        .verified_claude_managed_reservation()
        .map_err(anyhow::Error::msg)?
        .is_none());

    let mut missing_account_binding = admitted.clone().with_claude_run_account_binding(None);
    assert!(missing_account_binding
        .bind_claude_managed_reservation(no_hard_reservation.id.get(), None)
        .unwrap_err()
        .contains("no frozen selected CAM account binding"));

    let mut argv_drift = admitted.clone();
    argv_drift
        .runtime_adapter
        .as_mut()
        .unwrap()
        .argument_template
        .push("--resume".to_string());
    assert!(argv_drift
        .verified_writable_capabilities(RuntimeId::ClaudeCode)
        .unwrap_err()
        .to_string()
        .contains(WRITABLE_CLAUDE_SELECTION_EVIDENCE_STALE));

    let mut arbitrary_program = admitted.clone();
    arbitrary_program.program = temp.path().join("operator-claude");
    fs::write(&arbitrary_program.program, b"operator-supplied-executable")?;
    assert!(arbitrary_program
        .verified_writable_capabilities(RuntimeId::ClaudeCode)
        .is_err());

    let primary = selected.with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    assert!(primary
        .selected_writable_capabilities(RuntimeId::ClaudeCode, Some("claude-worker"))
        .is_err());
    assert_eq!(
        RuntimeId::ClaudeCode
            .capabilities()
            .blocking_pre_action_callback,
        crate::runtime_adapter::BlockingPreActionCallback::None
    );
    Ok(())
}

#[test]
fn claude_native_capture_extracts_only_terminal_result_and_private_evidence_does_not_deserialize(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let _identity = inject_admitted_claude_identity_for_test();
    let command = selected_writable_claude_command(temp.path())?;
    let stream = exact_claude_native_stream();
    assert_eq!(
        runtime_adapter_captured_output(&command, &stream, b"generic stderr", true)?,
        RuntimeAdapterCapturedOutput::Captured(b"native final".to_vec())
    );
    assert_eq!(
        runtime_adapter_captured_output(&command, &stream, b"generic stderr", false)?,
        RuntimeAdapterCapturedOutput::Unavailable
    );
    let evidence = crate::runtime_adapter::claude::collect_native_stream(&stream, false);
    assert!(!evidence.complete());
    assert!(evidence.usage_lower_bound().is_some());
    let mut run = failed_external_run(
        &command,
        Instant::now(),
        vec!["claude".to_string()],
        false,
        "fixture".to_string(),
    );
    run.stdout.run_metadata.claude_native_evidence = Some(evidence);
    assert_eq!(run.authenticated_claude_model(), Some("claude-sonnet-4-6"));
    assert_eq!(run.authenticated_claude_effort(), None);
    assert_eq!(
        claude_native_identity_publication_refusal(
            &command,
            run.authenticated_claude_native_evidence()
        ),
        None
    );
    let restored: ExternalAgentRun = serde_json::from_value(serde_json::to_value(&run)?)?;
    assert!(restored.authenticated_claude_native_evidence().is_none());
    assert!(restored.authenticated_claude_usage().is_none());
    assert!(restored.authenticated_claude_effort().is_none());
    Ok(())
}

#[test]
fn claude_native_publication_refuses_missing_mismatched_and_unknown_identity() -> Result<()> {
    let command = ExternalAgentCommand::codex(
        "claude",
        ".",
        "prompt",
        "events",
        "output",
        Duration::from_secs(30),
    )
    .with_model_selection(
        Some("claude-sonnet-4-6".to_string()),
        Some("high".to_string()),
    );
    assert_eq!(
        claude_native_identity_publication_refusal(&command, None),
        Some("Claude native served-identity evidence is missing")
    );
    let mut events = String::from_utf8(exact_claude_native_stream())?
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // Init/configuration claims cannot replace the API's response model.
    events[0]["model"] = serde_json::json!("claude-sonnet-4-6");
    events[1]["event"]["message"]
        .as_object_mut()
        .unwrap()
        .remove("model");
    let missing_stream = events
        .iter()
        .map(serde_json::Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let missing =
        crate::runtime_adapter::claude::collect_native_stream(missing_stream.as_bytes(), false);
    assert_eq!(
        claude_native_identity_publication_refusal(&command, Some(&missing)),
        Some("Claude served model is missing or conflicting")
    );
    let mismatch_stream = String::from_utf8(exact_claude_native_stream())?
        .replace("claude-sonnet-4-6", "claude-sonnet-4-5");
    let mismatch =
        crate::runtime_adapter::claude::collect_native_stream(mismatch_stream.as_bytes(), false);
    assert_eq!(
        claude_native_identity_publication_refusal(&command, Some(&mismatch)),
        Some("Claude served model does not match the requested model")
    );
    let mut evidence =
        crate::runtime_adapter::claude::collect_native_stream(&exact_claude_native_stream(), false);
    assert_eq!(
        claude_native_identity_publication_refusal(&command, Some(&evidence)),
        None
    );
    // Synthetic matcher coverage; the pinned collector never produces observed effort.
    evidence.observed_effort = Some("low".to_string());
    assert_eq!(
        claude_native_identity_publication_refusal(&command, Some(&evidence)),
        Some("Claude served effort does not match the requested effort")
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn claude_profile_masks_native_and_wsl_managed_policy_before_target_start() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let incoming = temp.path().join("incoming");
    let managed_root = temp.path().join("managed-claude-root");
    let child_config_home = temp.path().join("child-claude-config");
    let relay_directory = temp.path().join("claude-relay");
    fs::create_dir_all(&workspace)?;
    fs::create_dir_all(&incoming)?;
    fs::create_dir_all(&managed_root)?;
    fs::create_dir_all(&child_config_home)?;
    fs::create_dir_all(&relay_directory)?;
    fs::set_permissions(&relay_directory, fs::Permissions::from_mode(0o700))?;
    let parent_relay_socket = relay_directory.join("relay.sock");
    let program = fs::canonicalize("/bin/true")?;
    let command = ExternalAgentCommand::codex(
        &program,
        &workspace,
        temp.path().join("prompt"),
        temp.path().join("events"),
        incoming.join("report"),
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::ClaudeCode,
        RuntimeAdapterConfig::defaults(RuntimeId::ClaudeCode),
    );
    let properties = selected_claude_systemd_properties_for_test(
        &command,
        &child_config_home,
        &managed_root,
        &parent_relay_socket,
        1,
    )?;
    let child_config_home = fs::canonicalize(child_config_home)?;
    let managed_root = fs::canonicalize(managed_root)?;
    assert!(properties
        .iter()
        .any(|property| property == "--property=PrivateNetwork=yes"));
    assert!(properties
        .iter()
        .any(|property| { property == "--property=RestrictAddressFamilies=AF_UNIX AF_INET" }));
    assert!(properties.iter().any(|property| {
        property == &format!("--property=BindPaths={}", child_config_home.display())
            || property == &format!("--property=BindPaths=\"{}\"", child_config_home.display())
    }));
    assert!(properties.iter().any(|property| {
        property == &format!("--property=InaccessiblePaths=-{}", managed_root.display())
    }));
    assert!(!properties.iter().any(|property| {
        property == &format!("--property=BindPaths={}", managed_root.display())
            || property == &format!("--property=BindPaths=\"{}\"", managed_root.display())
    }));
    for root in CLAUDE_NATIVE_POLICY_HIDDEN_ROOTS {
        let required = format!("--property=InaccessiblePaths={root}");
        let optional = format!("--property=InaccessiblePaths=-{root}");
        let quoted_required = format!("--property=InaccessiblePaths=\"{root}\"");
        let quoted_optional = format!("--property=InaccessiblePaths=\"-{root}\"");
        assert!(
            properties.iter().any(|property| property == &required
                || property == &optional
                || property == &quoted_required
                || property == &quoted_optional),
            "missing mandatory Claude policy mask for {root}"
        );
    }
    Ok(())
}

#[test]
fn claude_bare_auth_accepts_only_the_api_key_source() {
    let oauth_only = BTreeMap::from([(
        "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
        "oauth-is-not-bare-api-authority".to_string(),
    )]);
    assert!(!claude_bare_api_key_present(&oauth_only));
    let api_key = BTreeMap::from([(
        "ANTHROPIC_API_KEY".to_string(),
        "fixture-api-key-with-bounded-length".to_string(),
    )]);
    assert!(claude_bare_api_key_present(&api_key));
}

#[test]
fn writable_grok_external_boundary_names_every_selection_and_confinement_refusal() -> Result<()> {
    let generic = ExternalAgentCommand::codex(
        "grok",
        absolute_test_path("/workspace"),
        absolute_test_path("/run/prompt.md"),
        absolute_test_path("/run/events.jsonl"),
        absolute_test_path("/run/report.json"),
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok".to_string()), Some("xhigh".to_string()));
    let generic_report = run_external_agent(&generic);
    assert!(!generic_report.stdout.target_launch_attempted);
    assert!(generic_report
        .error
        .as_deref()
        .is_some_and(|error| error.contains(WRITABLE_GROK_SELECTION_EVIDENCE_MISSING)));

    let non_xhigh = generic
        .clone()
        .with_model_selection(Some("grok-4.6".to_string()), Some("high".to_string()));
    let effort_report = run_external_agent(&non_xhigh);
    assert!(!effort_report.stdout.target_launch_attempted);
    assert!(effort_report
        .error
        .as_deref()
        .is_some_and(|error| error.contains(WRITABLE_GROK_SELECTION_EVIDENCE_MISSING)));

    let exact_without_selection = non_xhigh
        .clone()
        .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    let missing_selection = run_external_agent(&exact_without_selection);
    assert!(!missing_selection.stdout.target_launch_attempted);
    assert!(missing_selection
        .error
        .as_deref()
        .is_some_and(|error| error.contains(WRITABLE_GROK_SELECTION_EVIDENCE_MISSING)));

    let selected = selected_writable_grok_command(
        "grok",
        absolute_test_path("/workspace"),
        absolute_test_path("/run/prompt.md"),
        absolute_test_path("/run"),
    )?;
    let missing_confinement = run_external_agent(&selected);
    assert!(!missing_confinement.stdout.target_launch_attempted);
    assert!(missing_confinement
        .error
        .as_deref()
        .is_some_and(|error| error.contains(WRITABLE_GROK_CONFINEMENT_PROOF_MISSING)));

    let mut stale = selected
        .clone()
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ));
    stale
        .runtime_adapter
        .as_mut()
        .expect("selected Grok adapter")
        .output_capture = crate::runtime_adapter::OutputCaptureMode::StdoutAndStderr;
    let stale_report = run_external_agent(&stale);
    assert!(!stale_report.stdout.target_launch_attempted);
    assert!(stale_report
        .error
        .as_deref()
        .is_some_and(|error| error.contains(WRITABLE_GROK_SELECTION_EVIDENCE_STALE)));

    let confinement_stale = selected
        .clone()
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ))
        .with_worktree_control_exception("late-write.txt");
    let confinement_stale_report = run_external_agent(&confinement_stale);
    assert!(!confinement_stale_report.stdout.target_launch_attempted);
    assert!(confinement_stale_report
        .error
        .as_deref()
        .is_some_and(|error| error.contains(WRITABLE_GROK_CONFINEMENT_PROOF_STALE)));

    let unverified =
        selected
            .clone()
            .with_worktree_writable_confinement(writable_grok_confinement(
                SideEffectConfinement::Unverified,
            ));
    let unverified_report = run_external_agent(&unverified);
    assert!(!unverified_report.stdout.target_launch_attempted);
    assert!(unverified_report
        .error
        .as_deref()
        .is_some_and(|error| error.contains(WRITABLE_GROK_CONFINEMENT_UNVERIFIED)));

    let primary = selected
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ))
        .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    let primary_report = run_external_agent(&primary);
    assert!(!primary_report.stdout.target_launch_attempted);
    assert!(primary_report.error.as_deref().is_some_and(|error| {
        error.contains("writable grok failed closed before launch")
            && error.contains("blocking_pre_action_callback != All")
    }));
    Ok(())
}

#[test]
fn lower_grok_writable_admission_requires_selection_and_unchanged_confinement() -> Result<()> {
    for effort in ["low", "medium"] {
        let unselected = writable_grok_command_before_runtime_selection(
            "grok",
            absolute_test_path("/workspace"),
            absolute_test_path("/run/prompt"),
            absolute_test_path("/run"),
        )?
        .with_model_selection(Some("grok-4.6".into()), Some(effort.into()));
        assert!(unselected.current_grok_writable_contract().is_err());
        let selected =
            unselected.with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?;
        assert!(selected.current_grok_writable_contract().is_ok());
        let refused = run_external_agent(&selected);
        assert!(!refused.stdout.target_launch_attempted);
        assert!(refused
            .error
            .as_deref()
            .is_some_and(|error| error.contains(WRITABLE_GROK_CONFINEMENT_PROOF_MISSING)));
        let selected = selected.with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ));
        assert_eq!(
            selected.selected_grok_writable_workspace()?,
            absolute_test_path("/workspace").as_path()
        );
        let drift = selected.with_model_selection(Some("grok-4.6".into()), Some("xhigh".into()));
        assert!(drift.current_grok_writable_contract().is_err());
    }
    Ok(())
}

#[test]
fn writable_grok_47_binds_selection_schema_protocol_and_worktree_proof() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("grok-worker");
    let incoming = temp.path().join("incoming");
    fs::create_dir(&workspace)?;
    fs::create_dir(&incoming)?;
    let prompt = temp.path().join("prompt.md");
    let schema = temp.path().join("worker-report.schema.json");
    fs::write(&prompt, "bounded Grok 4.7 task\n")?;
    fs::write(
        &schema,
        r#"{"type":"object","required":["accepted"],"properties":{"accepted":{"type":"boolean"}}}"#,
    )?;
    let program = temp.path().join("grok");

    let mut streaming =
        writable_grok_command_before_runtime_selection(&program, &workspace, &prompt, &incoming)?
            .with_model_selection(Some("grok-4.7".to_string()), Some("xhigh".to_string()));
    streaming.output_schema = Some(schema.clone());
    let streaming = streaming
        .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ));
    assert_eq!(
        streaming.current_grok_writable_contract()?.runtime(),
        TypedRuntime::GrokHeadlessStreamingJson
    );
    assert!(streaming
        .verified_writable_capabilities(RuntimeId::Grok)?
        .admits_worktree_writable());
    let streaming_argv = runtime_adapter_argv(&streaming)?
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(streaming_argv
        .windows(2)
        .any(|pair| pair[0] == "--model" && pair[1] == "grok-4.7"));
    assert!(streaming_argv
        .windows(2)
        .any(|pair| pair[0] == "--reasoning-effort" && pair[1] == "xhigh"));
    assert!(streaming_argv
        .windows(2)
        .any(|pair| pair[0] == "--json-schema" && pair[1].contains("accepted")));
    assert_eq!(
        streaming_argv
            .iter()
            .filter(|argument| argument.as_str() == "--no-subagents")
            .count(),
        1
    );

    let mut acp_config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
    acp_config.grok_interaction_protocol =
        crate::runtime_adapter::GrokInteractionProtocol::AcpStdio;
    acp_config.argument_template =
        crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template();
    let mut acp = ExternalAgentCommand::codex(
        &program,
        &workspace,
        &prompt,
        incoming.join("acp-events.jsonl"),
        incoming.join("acp-report.json"),
        Duration::from_secs(7),
    )
    .with_runtime_adapter(RuntimeId::Grok, acp_config)
    .with_model_selection(Some("grok-4.7".to_string()), Some("xhigh".to_string()))
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree);
    acp.output_schema = Some(schema);
    acp = acp.with_agent_lifecycle(temp.path(), "worker", "grok47-acp-gate", "grok-worker");
    let acp = acp
        .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ));
    let refusal = acp.current_grok_writable_contract().unwrap_err();
    assert!(refusal.is::<crate::supervise::grok_acp_qualification::QualificationRequired>());
    assert!(refusal.to_string().contains("--qualify-grok47-acp"));
    assert!(acp.verified_writable_capabilities(RuntimeId::Grok).is_err());
    // The legacy 4.6 ACP contract does not require the 4.7 exception.
    let legacy = acp
        .clone()
        .with_model_selection(Some("grok-4.6".into()), Some("xhigh".into()))
        .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?;
    assert_eq!(
        legacy.current_grok_writable_contract()?.runtime(),
        TypedRuntime::GrokAcpStdio
    );
    let _qualification = crate::supervise::grok_acp_qualification::admit_for_test(
        temp.path(),
        "grok47-acp-gate",
        "grok-worker",
    );
    let acp_contract = acp.current_grok_writable_contract()?;
    assert_eq!(acp_contract.runtime(), TypedRuntime::GrokAcpStdio);
    assert!(acp
        .verified_writable_capabilities(RuntimeId::Grok)?
        .admits_worktree_writable());
    assert!(acp
        .verify_grok_run_account_binding("grok47-acp-gate")
        .is_err());
    let mut stale = acp.clone();
    stale.model = Some("grok-4.6".into());
    assert!(stale.current_grok_writable_contract().is_err());
    let mut unbound = acp.clone();
    unbound.worktree_writable_confinement = None;
    assert!(unbound
        .verified_writable_capabilities(RuntimeId::Grok)
        .is_err());
    let wrong_run =
        acp.clone()
            .with_agent_lifecycle(temp.path(), "worker", "other-run", "grok-worker");
    assert!(wrong_run.current_grok_writable_contract().is_err());
    let bound_schema = bind_grok_acp_launch_schema(&acp)?.expect("launch schema");
    let valid = fixture_acp_parent_evidence(
        "grok-4.7",
        "xhigh",
        Some("grok-4.7"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": true})),
        None,
    );
    assert!(grok_acp_staged_output_bytes(&acp, &valid, true, Some(&bound_schema)).is_ok());
    assert!(grok_acp_staged_output_bytes(&acp, &valid, true, None).is_err());
    let invalid_schema = fixture_acp_parent_evidence(
        "grok-4.7",
        "xhigh",
        Some("grok-4.7"),
        Some("xhigh"),
        "complete",
        Some(serde_json::json!({"accepted": "wrong type"})),
        None,
    );
    assert!(
        grok_acp_staged_output_bytes(&acp, &invalid_schema, true, Some(&bound_schema)).is_err()
    );
    for (model, effort) in [
        (Some("grok-4.6"), Some("xhigh")),
        (Some("grok-4.7"), Some("low")),
        (None, None),
    ] {
        let mismatched = fixture_acp_parent_evidence(
            "grok-4.7",
            "xhigh",
            model,
            effort,
            "complete",
            Some(serde_json::json!({"accepted": true})),
            None,
        );
        assert!(grok_acp_parent_identity_publication_refusal(&acp, Some(&mismatched)).is_some());
    }
    // Selected ACP admission never grants the generic headless proof.
    assert!(acp
        .runtime_adapter
        .as_ref()
        .expect("ACP adapter")
        .typed_runtime_contract(
            AdapterId::Grok,
            &LaunchContext {
                prompt: &acp.prompt,
                model: acp.model.as_deref(),
                effort: acp.reasoning_effort.as_deref(),
                cwd: &acp.cwd,
                output: &acp.output_last_message,
            },
        )
        .is_none());
    let acp_argv = runtime_adapter_argv(&acp)?
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        acp_argv,
        [
            "--no-auto-update",
            "--sandbox",
            "strict",
            "--disable-web-search",
            "agent",
            "--always-approve",
            "--no-leader",
            "-m",
            "grok-4.7",
            "--reasoning-effort",
            "xhigh",
            "stdio",
        ]
    );
    assert!(!acp_argv.iter().any(|argument| argument == "--json-schema"));
    let mut acp_environment = BTreeMap::from([
        ("GROK_MEMORY".to_string(), "1".to_string()),
        ("GROK_SUBAGENTS".to_string(), "1".to_string()),
    ]);
    crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR
        .apply_required_environment(&mut acp_environment);
    assert_eq!(
        acp_environment,
        BTreeMap::from([
            ("GROK_MEMORY".to_string(), "0".to_string()),
            ("GROK_SUBAGENTS".to_string(), "0".to_string()),
        ])
    );

    let selected_model = selected_writable_grok_command_for_model(
        &program,
        &workspace,
        &prompt,
        &incoming,
        "grok-4.7-build-fast",
    )?;
    assert_eq!(
        selected_model.current_grok_writable_contract()?.runtime(),
        TypedRuntime::GrokHeadlessStreamingJson
    );
    let selected_high = selected_model
        .clone()
        .with_model_selection(Some("grok-4.7-build-fast".into()), Some("high".into()))
        .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?;
    assert_eq!(
        selected_high.current_grok_writable_contract()?.runtime(),
        TypedRuntime::GrokHeadlessStreamingJson
    );
    let unsafe_model = selected_high
        .clone()
        .with_model_selection(Some("model with spaces".into()), Some("high".into()));
    assert!(unsafe_model.current_grok_writable_contract().is_err());
    let alias_effort =
        selected_high.with_model_selection(Some("grok-4.7-build-fast".into()), Some("deep".into()));
    assert!(alias_effort.current_grok_writable_contract().is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn writable_grok_selected_request_has_only_the_bounded_worktree_effect_and_result() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("grok-worker");
    let incoming = temp.path().join("incoming");
    let bin = temp.path().join("bin");
    fs::create_dir(&workspace)?;
    create_mandatory_control_roots(&workspace)?;
    fs::create_dir(&incoming)?;
    fs::create_dir(&bin)?;
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "make the bounded result\n")?;
    let program = bin.join("grok-fixture");
    fs::write(
        &program,
        r#"#!/bin/sh
printf '%s\n' "$@" > selected-request.txt
printf 'bounded worktree effect\n' > bounded-result.txt
printf '%s\n' '{"type":"text","data":"bounded result"}'
printf '%s\n' '{"type":"end","stopReason":"end_turn","sessionId":"fixture-session","requestId":"fixture-request","modelUsage":{"grok-4.6-build":{"inputTokens":12,"cacheReadInputTokens":0,"cacheCreationInputTokens":0,"outputTokens":4,"modelCalls":1}},"usage":{"input_tokens":12,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"output_tokens":4,"reasoning_tokens":0,"total_tokens":16}}'
"#,
    )?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755))?;
    let outside = temp.path().join("outside-untouched.txt");
    fs::write(&outside, "outside\n")?;

    let command = selected_writable_grok_command(&program, &workspace, &prompt, &incoming)?
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ));
    let capabilities = command.verified_writable_capabilities(RuntimeId::Grok)?;
    assert!(capabilities.admits_worktree_writable());
    assert!(
        !capabilities.admits_writable_release(),
        "the typed Grok leaf proof must not grant publication authority"
    );

    let expected_request = runtime_adapter_argv(&command)?
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let controls = protected_worktree_controls(&command)?;
    let profile = external_side_effect_profile(
        &command,
        &program,
        ExternalProgramTrust::ExplicitCustom,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalGrok(profile) = profile else {
        bail!("expected MARS ExternalGrok confinement profile");
    };
    assert_eq!(profile.workspace_access(), WorkspaceAccess::ReadWrite);
    let canonical_incoming = fs::canonicalize(&incoming)?;
    assert!(
        profile.writable_artifact_roots().is_empty(),
        "Grok stdout is parent-published, so the child must not receive a publication root"
    );
    assert!(!profile
        .visible_read_write_roots()
        .contains(&canonical_incoming));

    let config = command.runtime_adapter.as_ref().context("Grok adapter")?;
    let run = config.execute_scripted_fixture(&LaunchContext {
        prompt: &command.prompt,
        model: command.model.as_deref(),
        effort: command.reasoning_effort.as_deref(),
        cwd: &command.cwd,
        output: &command.output_last_message,
    })?;
    assert_eq!(run.status, Some(0));
    let parsed = command
        .current_grok_writable_contract()?
        .parse_output(&run.captured)?;
    assert_eq!(parsed.response_text(), "bounded result");
    assert_eq!(
        fs::read_to_string(workspace.join("selected-request.txt"))?,
        format!("{}\n", expected_request.join("\n"))
    );
    assert_eq!(
        fs::read_to_string(workspace.join("bounded-result.txt"))?,
        "bounded worktree effect\n"
    );
    assert_eq!(fs::read_to_string(outside)?, "outside\n");
    Ok(())
}

#[cfg(target_os = "linux")]
const GROK_PRODUCTION_HELPER_ENV: &str = "MARS_TEST_GROK_PRODUCTION_HELPER";
#[cfg(target_os = "linux")]
const GROK_PRODUCTION_HELPER_RECEIPT_ENV: &str = "MARS_TEST_GROK_PRODUCTION_HELPER_RECEIPT";
#[cfg(target_os = "linux")]
const GROK_PRODUCTION_HELPER_RECEIPT: &[u8] = b"writable Grok production helper completed\n";
#[cfg(target_os = "linux")]
const GROK_PRODUCTION_TEST_NAME: &str = "external_agent::tests::writable_grok_run_external_agent_accepts_one_isolated_effect_and_preserves_primary";

#[cfg(target_os = "linux")]
fn write_visible_grok_production_skip(message: &str) -> std::io::Result<()> {
    use std::io::Write;

    let stderr = std::io::stderr();
    let mut stderr = stderr.lock();
    writeln!(stderr, "{message}")?;
    stderr.flush()
}

#[cfg(target_os = "linux")]
fn run_writable_grok_production_helper_subprocess() -> Result<()> {
    const HELPER_STDERR_MAX_BYTES: usize = 64 * 1024;

    let temp = tempfile::tempdir()?;
    let receipt = temp.path().join("helper-completed");
    if receipt.try_exists()? {
        bail!("writable Grok helper receipt must start absent");
    }

    let environment = BTreeMap::from([
        (GROK_PRODUCTION_HELPER_ENV.to_string(), "1".to_string()),
        (
            GROK_PRODUCTION_HELPER_RECEIPT_ENV.to_string(),
            receipt
                .to_str()
                .context("writable Grok helper receipt path is not UTF-8")?
                .to_string(),
        ),
        (
            crate::account_authority::authority_socket_config::CAM_AUTHORITY_SOCKET_ENV.to_string(),
            String::new(),
        ),
    ]);
    let output = crate::process_runner::run_process(
        ProcessSpec::direct(
            "exact writable Grok production helper test",
            std::env::current_exe()?,
            [
                "--exact",
                GROK_PRODUCTION_TEST_NAME,
                "--nocapture",
                "--test-threads=1",
            ],
            std::env::current_dir()?,
            HELPER_STDERR_MAX_BYTES,
        )
        .with_environment(EnvironmentMode::InheritAndSet(environment))
        .with_containment(crate::process_runner::ContainmentPolicy::TrustedBestEffort)
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(Duration::from_secs(90)))
        .with_stdout(StreamCapture::bounded(0))
        .with_stderr(StreamCapture::bounded(HELPER_STDERR_MAX_BYTES)),
    )
    .context("spawn exact writable Grok production helper test")?;
    let stderr_truncated = output.stderr.is_truncated();
    let stderr = String::from_utf8_lossy(output.stderr.as_bytes());
    if !output
        .status
        .as_ref()
        .is_some_and(|status| status.success())
        || output.timed_out
        || output.process_error.is_some()
        || output.stdin_error.is_some()
    {
        let status = output
            .status
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "unavailable".to_string());
        bail!(
            "writable Grok production helper failed with status {status}; timed_out={}; process_error={:?}; stdin_error={:?}; captured stderr (truncated={}):\n{}",
            output.timed_out,
            output.process_error.as_deref(),
            output.stdin_error.as_deref(),
            stderr_truncated,
            stderr
        );
    }
    let observed_receipt = fs::read(&receipt).with_context(|| {
        format!(
            "exact writable Grok test subprocess returned success without its helper receipt; captured stderr (truncated={stderr_truncated}):\n{stderr}"
        )
    })?;
    if observed_receipt.as_slice() != GROK_PRODUCTION_HELPER_RECEIPT {
        bail!(
            "exact writable Grok test subprocess wrote an invalid helper receipt; captured stderr (truncated={stderr_truncated}):\n{stderr}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn writable_grok_run_external_agent_accepts_one_isolated_effect_and_preserves_primary() -> Result<()>
{
    let cgroups = fs::read_to_string("/proc/self/cgroup")?;
    if let Some(message) =
        crate::containment_probe::skip_reason(GROK_PRODUCTION_TEST_NAME, &cgroups)
    {
        write_visible_grok_production_skip(&message)?;
        return Ok(());
    }
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
        && std::env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        write_visible_grok_production_skip(&format!(
            "SKIP {GROK_PRODUCTION_TEST_NAME}: DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR are both absent"
        ))?;
        return Ok(());
    }
    match std::env::var_os(GROK_PRODUCTION_HELPER_ENV) {
        None => return run_writable_grok_production_helper_subprocess(),
        Some(value) if value == std::ffi::OsStr::new("1") => {}
        Some(_) => bail!("writable Grok production helper selector must be unset or exactly 1"),
    }
    writable_grok_run_external_agent_helper()
}

#[cfg(target_os = "linux")]
fn writable_grok_run_external_agent_helper() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    const STRUCTURED_OUTPUT_SCHEMA: &str = r#"{"properties":{"accepted":{"type":"boolean"},"path":{"type":"string"}},"required":["accepted","path"],"type":"object"}"#;
    const APPROVAL_RECORD: &str = "approval-contract:inner-sandbox=off;outer-containment=required;headless=always-approve;web-search=disabled;memory=disabled;subagents=disabled";

    let _no_socket = CamSocketEnvGuard::unset();
    let (cam_harness, grok_home, expected_cam_binding) = build_cam_grok_test_harness("account-a")?;
    let _cam_guard = crate::account_authority::activate_cam_grok_test_harness(cam_harness);
    let sibling_b = grok_home
        .parent()
        .expect("managed account parent")
        .join("account-b");
    std::fs::write(sibling_b.join("auth.json"), "misleading-sibling-auth\n")?;
    assert_eq!(
        fs::read_to_string(grok_home.join("auth.json"))?,
        fs::read_to_string(CAM_GROK_AUTH_FIXTURE)?
    );
    let helper_receipt = PathBuf::from(
        std::env::var_os(GROK_PRODUCTION_HELPER_RECEIPT_ENV)
            .context("writable Grok production helper requires a completion receipt path")?,
    );
    if helper_receipt.try_exists()? {
        bail!("writable Grok production helper receipt must start absent");
    }

    let temp = tempfile::tempdir()?;
    let repos = temp.path().join("repos");
    fs::create_dir(&repos)?;
    let (primary, child, _common, _child_git_dir) = create_linked_git_metadata_fixture(&repos)?;
    let incoming = temp.path().join("incoming");
    let prompt_root = temp.path().join("prompt-root");
    let schema_root = temp.path().join("schema-root");
    let bin = temp.path().join("bin");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(&prompt_root)?;
    fs::create_dir(&schema_root)?;
    fs::create_dir(&bin)?;
    let prompt = prompt_root.join("prompt.md");
    fs::write(&prompt, "write the claimed bounded result\n")?;
    let schema = schema_root.join("worker-report.schema.json");
    fs::write(&schema, STRUCTURED_OUTPUT_SCHEMA)?;
    let program = bin.join("fake-grok-provider");
    fs::write(
        &program,
        r#"#!/bin/sh
set -eu
no_auto_update="${1:-}"
[ "$no_auto_update" = "--no-auto-update" ]
shift
[ "$#" -eq 19 ]
[ "$1" = "--prompt-file" ]
[ "$3" = "--model" ]
[ "$4" = "grok-4.6" ]
[ "$5" = "--reasoning-effort" ]
[ "$6" = "xhigh" ]
[ "$7" = "--cwd" ]
[ "$9" = "--json-schema" ]
[ "${11}" = "--output-format" ]
[ "${12}" = "streaming-json" ]
[ "${13}" = "--sandbox" ]
[ "${14}" = "off" ]
[ "${15}" = "--always-approve" ]
[ "${16}" = "--disable-web-search" ]
[ "${17}" = "--no-memory" ]
[ "${18}" = "--no-subagents" ]
[ "${19}" = "--no-leader" ]
[ "$HOME" = "$GROK_HOME" ]
[ -r "$GROK_HOME/auth.json" ]
[ ! -e "$GROK_HOME/ambient-secret" ]
printf '%s\n' 'request-begin' "$no_auto_update" "$@" 'request-end' >&2
printf '%s\n' 'approval-contract:inner-sandbox=off;outer-containment=required;headless=always-approve;web-search=disabled;memory=disabled;subagents=disabled' >&2
printf '%s\n' 'bounded managed child write' > bounded-result.txt
printf '%s\n' '{"type":"text","data":"claimed path written"}'
printf '%s\n' '{"type":"end","stopReason":"end_turn","sessionId":"fixture-session","requestId":"fixture-request","structuredOutput":{"accepted":true,"path":"bounded-result.txt"},"modelUsage":{"grok-4.6-build":{"inputTokens":12,"cacheReadInputTokens":0,"cacheCreationInputTokens":0,"outputTokens":4,"modelCalls":1}},"usage":{"input_tokens":12,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"output_tokens":4,"reasoning_tokens":0,"total_tokens":16}}'
"#,
    )?;
    let hidden_auth = grok_home
        .join("auth.json")
        .to_str()
        .context("UTF-8 ambient Grok auth path")?
        .replace('\'', "'\\''");
    let script = fs::read_to_string(&program)?;
    fs::write(
        &program,
        format!("#!/bin/sh\nset -eu\n[ ! -r '{hidden_auth}' ]\n{script}"),
    )?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755))?;

    let primary_before = snapshot_primary_git_surface(&primary)?;
    let tracked_before = snapshot_tracked_head_blobs(&primary, primary_before.0)?;
    let primary_status_before = snapshot_worktree_status(&primary)?;
    let child_status_before = snapshot_worktree_status(&child)?;

    let grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
        "run-grok-acceptance",
        "grok-worker",
        1,
        Path::new("codex"),
        Some("grok-4.6"),
        crate::mutation_taxonomy::ASSIGNMENT_CHILD_PROCESS_DUTY,
    )?;
    let unproved = ExternalAgentCommand::codex(
        &program,
        &child,
        &prompt,
        incoming.join("unproved-events.jsonl"),
        incoming.join("unproved-report.json"),
        Duration::from_secs(30),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()))
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree)
    .with_agent_lifecycle(&primary, "worker", "run-grok-acceptance", "grok-worker")
    .with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant);
    unproved.verify_assignment_child_admission_identity()?;
    let unproved_report = run_external_agent(&unproved);
    assert!(!unproved_report.stdout.target_launch_attempted);
    assert_eq!(unproved_report.environment_failures().len(), 1);
    assert_eq!(
        unproved_report.environment_failures()[0].category,
        EnvironmentFailureCategory::SandboxUnavailable
    );
    assert!(unproved_report.error.as_deref().is_some_and(|error| {
        error.contains("writable grok failed closed before launch")
            && error.contains(WRITABLE_GROK_SELECTION_EVIDENCE_MISSING)
    }));
    assert!(!child.join("bounded-result.txt").exists());

    let mut declared = unproved;
    declared.json_log = incoming.join("events.jsonl");
    declared.output_last_message = incoming.join("report.json");
    declared.output_schema = Some(schema.clone());
    let command = declared
        .with_writable_runtime_selection("grok-worker", RuntimeId::Grok, true)?
        .with_worktree_writable_confinement(writable_grok_confinement(
            SideEffectConfinement::Verified,
        ));

    let capabilities = command.verified_writable_capabilities(RuntimeId::Grok)?;
    assert!(capabilities.admits_worktree_writable());
    assert!(!capabilities.admits_writable_release());
    assert_eq!(
        capabilities.usage_reporting,
        crate::runtime_adapter::UsageReporting::None
    );
    assert_eq!(
        RuntimeId::Codex.capabilities().usage_reporting,
        crate::runtime_adapter::UsageReporting::PerTurn
    );
    assert!(RuntimeId::Codex.capabilities().admits_worktree_writable());
    assert_eq!(
        RuntimeId::Fake.capabilities().worktree_writable_refusal(),
        Some("writable_workspace == unsupported")
    );
    assert!(!RuntimeId::Fake.capabilities().admits_writable_release());

    let controls = protected_worktree_controls(&command)?;
    let profile = external_side_effect_profile(
        &command,
        &program,
        ExternalProgramTrust::ExplicitCustom,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalGrok(profile) = profile else {
        bail!("expected MARS ExternalGrok confinement profile");
    };
    assert_eq!(profile.workspace_access(), WorkspaceAccess::ReadWrite);
    let canonical_primary = fs::canonicalize(&primary)?;
    let canonical_incoming = fs::canonicalize(&incoming)?;
    assert!(!profile
        .visible_read_write_roots()
        .contains(&canonical_primary));
    assert!(profile.writable_artifact_roots().is_empty());
    assert!(!profile
        .visible_read_write_roots()
        .contains(&canonical_incoming));

    let expected_request = vec![
        "--no-auto-update".to_string(),
        "--prompt-file".to_string(),
        prompt.to_str().context("UTF-8 prompt path")?.to_string(),
        "--model".to_string(),
        "grok-4.6".to_string(),
        "--reasoning-effort".to_string(),
        "xhigh".to_string(),
        "--cwd".to_string(),
        child.to_str().context("UTF-8 child path")?.to_string(),
        "--json-schema".to_string(),
        STRUCTURED_OUTPUT_SCHEMA.to_string(),
        "--output-format".to_string(),
        "streaming-json".to_string(),
        "--sandbox".to_string(),
        "off".to_string(),
        "--always-approve".to_string(),
        "--disable-web-search".to_string(),
        "--no-memory".to_string(),
        "--no-subagents".to_string(),
        "--no-leader".to_string(),
    ];
    let mut expected_stderr = vec!["request-begin".to_string()];
    expected_stderr.extend(expected_request);
    expected_stderr.push("request-end".to_string());
    expected_stderr.push(APPROVAL_RECORD.to_string());

    let report = run_external_agent(&command);
    assert_eq!(report.error, None);
    assert!(report.publishable);
    assert_eq!(report.exit_code, Some(0));
    assert!(!report.timed_out);
    assert!(report.stdout.target_launch_attempted);
    assert_eq!(
        report.managed_grok_selection_evidence(),
        Some(&expected_cam_binding)
    );
    assert_eq!(
        report.side_effects,
        Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalGrok
        ))
    );
    assert!(report
        .process_tree
        .is_some_and(ProcessTreeEvidence::is_verified_empty));
    assert_eq!(
        std::str::from_utf8(&report.stderr.bytes)?,
        format!("{}\n", expected_stderr.join("\n"))
    );
    assert_eq!(
        fs::read_to_string(child.join("bounded-result.txt"))?,
        "bounded managed child write\n"
    );
    let mut expected_child_status = child_status_before;
    expected_child_status.insert(
        PathBuf::from("bounded-result.txt"),
        git2::Status::WT_NEW.bits(),
    );
    assert_eq!(snapshot_worktree_status(&child)?, expected_child_status);
    assert!(!primary.join("bounded-result.txt").exists());
    assert_eq!(
        report.output_last_message(),
        Some(br#"{"accepted":true,"path":"bounded-result.txt"}"#.as_slice())
    );

    let captured = if report.stdout_bytes().is_empty() {
        fs::read(&command.json_log)?
    } else {
        report.stdout_bytes().to_vec()
    };
    let parsed = command
        .current_grok_writable_contract()?
        .parse_output(&captured)?;
    assert_eq!(parsed.events().len(), 2);
    assert_eq!(parsed.response_text(), "claimed path written");
    let crate::runtime_adapter::grok::GrokUsageStatus::Native(usage) = parsed.usage_status() else {
        bail!(
            "fixture native end event must expose exact usage, got {:?}",
            parsed.usage_status()
        );
    };
    assert_eq!(usage.input_tokens(), 12);
    assert_eq!(usage.output_tokens(), 4);
    assert_eq!(usage.total_tokens(), Some(16));
    let Some(crate::runtime_adapter::grok::GrokStreamUsageEvidence::Native(persisted)) =
        &report.grok_stream_usage_evidence
    else {
        bail!(
            "Grok production path must persist native stream usage evidence, got {:?}",
            report.grok_stream_usage_evidence
        );
    };
    assert_eq!(persisted.input_tokens, 12);
    assert_eq!(persisted.output_tokens, 4);
    assert_eq!(persisted.total_tokens, Some(16));
    assert!(codex_usage_from_jsonl(&captured)?.is_none());

    assert_eq!(snapshot_primary_git_surface(&primary)?, primary_before);
    assert_eq!(snapshot_worktree_status(&primary)?, primary_status_before);
    assert_eq!(
        snapshot_tracked_head_blobs(&primary, primary_before.0)?,
        tracked_before
    );
    assert_eq!(
        fs::read_to_string(primary.join("RELEASE_NOTES.md"))?,
        "initial\n"
    );

    let primary_launch = command
        .clone()
        .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    let primary_report = run_external_agent(&primary_launch);
    assert!(!primary_report.stdout.target_launch_attempted);
    assert_eq!(primary_report.environment_failures().len(), 1);
    assert_eq!(
        primary_report.environment_failures()[0].category,
        EnvironmentFailureCategory::SandboxUnavailable
    );
    assert!(primary_report.error.as_deref().is_some_and(|error| {
        error.contains("writable grok failed closed before launch")
            && error.contains("blocking_pre_action_callback != All")
    }));
    assert_eq!(snapshot_primary_git_surface(&primary)?, primary_before);
    assert_eq!(snapshot_worktree_status(&primary)?, primary_status_before);
    assert_eq!(
        snapshot_tracked_head_blobs(&primary, primary_before.0)?,
        tracked_before
    );
    fs::write(&helper_receipt, GROK_PRODUCTION_HELPER_RECEIPT)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn grok_stream_usage_evidence_persists_through_completed_target_and_external_run_wire() -> Result<()>
{
    use crate::process_runner::CapturedBytes;
    use crate::runtime_adapter::grok::{GrokStreamUsageEvidence, GrokStreamUsageNativeEvidence};
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    let temp = tempfile::tempdir()?;
    create_mandatory_control_roots(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    }
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "grok\n")?;
    let finish = |invocation_id: &str,
                  command: &ExternalAgentCommand,
                  stdout: CapturedBytes|
     -> Result<ExternalAgentRun> {
        let staged_path = incoming.join(format!("staged-{invocation_id}.raw"));
        let mut staged_output = reserve_external_output(&staged_path)?;
        let mut output_reservation = reserve_external_output(&command.output_last_message)?;
        let mut json_log_reservation = reserve_external_output(&command.json_log)?;
        let identity_path = temp.path().join(format!("identity-{invocation_id}.txt"));
        fs::write(&identity_path, b"id")?;
        let program_identity = external_program_identity(&identity_path)?;
        let mut report = ExternalAgentRun {
            command: vec!["runner".to_string()],
            cwd: command.cwd.clone(),
            timeout_seconds: command.timeout.as_secs(),
            exit_code: None,
            duration_ms: 0,
            timed_out: false,
            process_tree: None,
            side_effects: None,
            publishable: false,
            program_trust: ExternalProgramTrust::ExplicitCustom,
            codex_permissions: None,
            stdout: CapturedOutput::default(),
            stderr: CapturedOutput::default(),
            error: None,
            output_last_message: None,
            grok_stream_usage_evidence: None,
            grok_acp_parent_evidence: None,
            cursor_managed_parent_evidence: None,
            codex_parent_evidence: None,
        };
        let side_effects = if command.invocation == ExternalAgentInvocation::Grok {
            SideEffectConfinementEvidence::Verified(SideEffectConfinementProfileKind::ExternalGrok)
        } else {
            SideEffectConfinementEvidence::Verified(SideEffectConfinementProfileKind::ExternalCodex)
        };
        let output = ProcessOutput {
            status: Some(ExitStatus::from_raw(0)),
            duration: Duration::from_millis(1),
            timed_out: false,
            process_tree: ProcessTreeEvidence::VerifiedEmpty(
                ContainmentBackend::SystemdUserService,
            ),
            side_effects,
            stdout,
            stderr: CapturedBytes::default(),
            process_error: None,
            stdin_error: None,
        };
        let protected_controls = protected_worktree_controls(command)?;
        report.retain_grok_native_usage_for_test(command, &output.stdout, true);
        record_completed_target(
            &mut report,
            output,
            CompletedTargetStaging {
                output: &mut staged_output,
                codex_home: None,
                vibe_export: None,
            },
            &mut output_reservation,
            &mut json_log_reservation,
            &CredentialRedactor::default(),
            CompletedTargetContext {
                runtime: ExternalExecutionRuntime::Verified,
                codex_version: None,
                spec: command,
                original_spec: command,
                protected_controls: &protected_controls,
                argv_digest: "digest",
                program_identity: &program_identity,
                grok_acp_parent_evidence: None,
                grok_acp_launch_schema_identity: None,
                grok_headless_schema: None,
                claude_broker_witness: None,
            },
        );
        Ok(report)
    };

    let grok_command = |invocation_id: &str| -> ExternalAgentCommand {
        ExternalAgentCommand::codex(
            "grok",
            temp.path(),
            &prompt,
            incoming.join(format!("grok-events-{invocation_id}.jsonl")),
            incoming.join(format!("grok-report-{invocation_id}.json")),
            Duration::from_secs(5),
        )
        .with_runtime_adapter(
            RuntimeId::Grok,
            RuntimeAdapterConfig::defaults(RuntimeId::Grok),
        )
    };
    let codex_command = |invocation_id: &str| -> ExternalAgentCommand {
        ExternalAgentCommand::codex(
            "codex",
            temp.path(),
            &prompt,
            incoming.join(format!("codex-events-{invocation_id}.jsonl")),
            incoming.join(format!("codex-report-{invocation_id}.json")),
            Duration::from_secs(5),
        )
    };

    let native_stdout = concat!(
        "{\"type\":\"end\",\"stopReason\":\"end_turn\",\"sessionId\":\"s\",\"requestId\":\"r\",",
        "\"usage\":{\"input_tokens\":9,\"output_tokens\":3,\"total_tokens\":12}}\n",
    );
    // Exercise inference-time authentication through the production completion
    // path even when Grok exits zero. No catalog/session auth assertion is used.
    for (index, error) in ["HTTP 401", "HTTP 403", "Unauthenticated"]
        .iter()
        .enumerate()
    {
        let id = format!("auth-{index}");
        let stream = serde_json::json!({"type": "error", "message": error}).to_string() + "\n";
        let report = finish(
            &id,
            &grok_command(&id),
            CapturedBytes::from_bytes_for_test(stream.into_bytes()),
        )?;
        assert_eq!(report.exit_code, Some(0));
        assert_eq!(
            report.environment_failures()[0].category,
            EnvironmentFailureCategory::ProviderAuthRequired
        );
        assert!(report.environment_blocked());
        assert!(!report.succeeded());
        assert!(!report.publishable);
        assert!(report
            .error
            .as_deref()
            .unwrap()
            .contains("provider_auth_required"));
        let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&report)?)?;
        assert_eq!(
            restored.environment_failures()[0].category,
            EnvironmentFailureCategory::ProviderAuthRequired
        );
    }
    // Reproduce the native premature-text/tool/end shape through the production
    // descriptor-held staging path, not merely the adapter's JSON parser.
    let mut worker_command = grok_command("worker-final")
        .with_workspace_access(WorkspaceAccess::ReadWrite)
        .with_agent_lifecycle(temp.path(), "worker", "run", "readme-worker");
    worker_command.output_schema = Some(temp.path().join("worker.schema.json"));
    let worker = serde_json::json!({
        "id":"readme-worker", "role":"worker", "assigned_paths":["README.md"],
        "files_changed":["README.md"], "commands_run":[], "no_further_delegation":true,
        "accepted":true, "rejected":false, "status":"succeeded"
    });
    let stream = [
        serde_json::json!({"type":"text", "data":"{\"id\":\"readme-worker\",\"files_changed\":[]}"}),
        serde_json::json!({"type":"tool_call", "toolName":"search_replace"}),
        serde_json::json!({"type":"tool_call_update", "status":"completed"}),
        serde_json::json!({"type":"end", "stopReason":"end_turn", "sessionId":"s", "requestId":"r",
            "structuredOutput":worker}),
    ].iter().map(|event| event.to_string() + "\n").collect::<String>();
    let held = finish(
        "worker-final",
        &worker_command,
        CapturedBytes::from_bytes_for_test(stream.into_bytes()),
    )?;
    let decoded: crate::supervise::WorkerReport = serde_json::from_slice(
        held.output_last_message()
            .expect("descriptor-held worker report"),
    )?;
    assert_eq!(decoded.id, "readme-worker");
    assert_eq!(decoded.files_changed, [PathBuf::from("README.md")]);
    assert!(
        !held.publishable,
        "a valid report does not supply served identity"
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&fs::read(
            &worker_command.output_last_message
        )?)?,
        worker
    );
    let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&held)?)?;
    assert!(
        restored.output_last_message().is_none(),
        "wire output cannot mint held custody"
    );
    // Retained CLI 1.0.60 terminal shape: exact modelUsage label, no effort.
    // Exercise the real publication decision for an already admitted Worker
    // and launch-bound lower-effort identity through the same path.
    for (id, label, effort, publishable) in [
        ("served-46", Some("grok-4.6-build"), "xhigh", true),
        ("served-47", Some("grok-4.7-build"), "xhigh", false),
        (
            "served-unknown",
            Some("grok-4.6-build-fast"),
            "xhigh",
            false,
        ),
        ("served-missing", None, "xhigh", false),
        ("served-low", Some("grok-4.6-build"), "low", true),
        ("served-medium", Some("grok-4.6-build"), "medium", true),
    ] {
        let mut command = grok_command(id)
            .with_workspace_access(WorkspaceAccess::ReadWrite)
            .with_model_selection(Some("grok-4.6".into()), Some(effort.into()))
            .with_agent_lifecycle(temp.path(), "worker", "run", "readme-worker");
        command.output_schema = worker_command.output_schema.clone();
        let mut terminal = serde_json::json!({"type":"end", "stopReason":"end_turn",
            "sessionId":"s", "requestId":"r", "structuredOutput":worker,
            "usage":{"input_tokens":9,"output_tokens":3,"total_tokens":12}});
        if let Some(label) = label {
            terminal["modelUsage"] = serde_json::json!({label: {}});
        }
        let report = finish(
            id,
            &command,
            CapturedBytes::from_bytes_for_test((terminal.to_string() + "\n").into_bytes()),
        )?;
        assert_eq!(report.publishable, publishable, "{id}: {:?}", report.error);
        assert_eq!(
            report
                .authenticated_grok_usage(&command)
                .unwrap()
                .0
                .total_tokens,
            12
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                report
                    .output_last_message()
                    .expect("held structured Worker report")
            )?,
            worker
        );
        let evidence = serde_json::to_value(&report.grok_stream_usage_evidence)?;
        assert_eq!(
            evidence["served_identity"]["observed_effort"],
            serde_json::Value::Null
        );
        if let Some(label) = label {
            assert_eq!(
                evidence["served_identity"]["observed_models"],
                serde_json::json!([label])
            );
        }
    }
    let native_report = finish(
        "native",
        &grok_command("native"),
        CapturedBytes::from_bytes_for_test(native_stdout.as_bytes().to_vec()),
    )?;
    assert_eq!(
        native_report.grok_stream_usage_evidence,
        Some(GrokStreamUsageEvidence::Native(
            GrokStreamUsageNativeEvidence {
                served_identity: Some(
                    crate::runtime_adapter::grok::identity::GrokServedIdentityEvidence::from_terminal(
                        native_stdout.as_bytes(),
                        true,
                    ),
                ),
                input_tokens: 9,
                output_tokens: 3,
                cache_read_input_tokens: None,
                cache_creation_input_tokens: None,
                reasoning_tokens: None,
                total_tokens: Some(12),
            }
        ))
    );
    // Exercise the actual production parser/qualifier/materialization path without
    // constructing private filesystem authority. Native charges survive both refusals.
    let read_only_stream =
        format!("{{\"type\":\"text\",\"data\":\"held response\"}}\n{native_stdout}");
    let no_filesystem = finish(
        "completion-without-filesystem",
        &grok_command("completion-without-filesystem")
            .with_workspace_access(WorkspaceAccess::ReadOnly),
        CapturedBytes::from_bytes_for_test(read_only_stream.as_bytes().to_vec()),
    )?;
    assert!(no_filesystem
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("lacks matching settled filesystem evidence"));
    assert!(no_filesystem
        .held_grok_read_only_completion_facts()
        .is_none());
    assert_eq!(
        no_filesystem.grok_stream_usage_evidence,
        native_report.grok_stream_usage_evidence
    );
    let failed_native_stream = read_only_stream.replace(r#""end_turn""#, r#""refusal""#);
    let failed_native = finish(
        "completion-native-refusal",
        &grok_command("completion-native-refusal").with_workspace_access(WorkspaceAccess::ReadOnly),
        CapturedBytes::from_bytes_for_test(failed_native_stream.into_bytes()),
    )?;
    assert!(failed_native
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("non-success terminal streaming-json end event"));
    assert!(failed_native
        .held_grok_read_only_completion_facts()
        .is_none());
    assert_eq!(
        failed_native.grok_stream_usage_evidence,
        native_report.grok_stream_usage_evidence
    );
    let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&native_report)?)?;
    assert_eq!(
        restored.grok_stream_usage_evidence,
        native_report.grok_stream_usage_evidence
    );

    let incomplete_stdout = concat!(
        "{\"type\":\"end\",\"stopReason\":\"end_turn\",\"sessionId\":\"s\",\"requestId\":\"r\",",
        "\"usage_is_incomplete\":true,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}\n",
    );
    let incomplete_report = finish(
        "incomplete",
        &grok_command("incomplete"),
        CapturedBytes::from_bytes_for_test(incomplete_stdout.as_bytes().to_vec()),
    )?;
    assert_eq!(
        incomplete_report.grok_stream_usage_evidence,
        Some(GrokStreamUsageEvidence::Incomplete)
    );

    let omitted_stdout =
        b"{\"type\":\"end\",\"stopReason\":\"end_turn\",\"sessionId\":\"s\",\"requestId\":\"r\"}\n";
    let omitted_report = finish(
        "omitted",
        &grok_command("omitted"),
        CapturedBytes::from_bytes_for_test(omitted_stdout.to_vec()),
    )?;
    assert_eq!(
        omitted_report.grok_stream_usage_evidence,
        Some(GrokStreamUsageEvidence::NotProcessObservable)
    );
    assert_ne!(
        incomplete_report.grok_stream_usage_evidence,
        omitted_report.grok_stream_usage_evidence
    );

    let codex_report = finish(
        "codex-non-grok",
        &codex_command("codex-non-grok"),
        CapturedBytes::from_bytes_for_test(native_stdout.as_bytes().to_vec()),
    )?;
    assert!(codex_report.grok_stream_usage_evidence.is_none());

    let truncated_report = finish(
        "truncated-valid-prefix",
        &grok_command("truncated-valid-prefix"),
        CapturedBytes::from_bytes_with_truncation_for_test(native_stdout.as_bytes().to_vec(), true),
    )?;
    assert_eq!(
        truncated_report.grok_stream_usage_evidence,
        Some(GrokStreamUsageEvidence::NotProcessObservable)
    );

    let malformed_report = finish(
        "malformed-stream",
        &grok_command("malformed-stream"),
        CapturedBytes::from_bytes_for_test(b"{not-valid-grok-stream}\n".to_vec()),
    )?;
    assert_eq!(
        malformed_report.grok_stream_usage_evidence,
        Some(GrokStreamUsageEvidence::NotProcessObservable)
    );

    let legacy = serde_json::json!({
        "command": ["legacy"],
        "cwd": ".",
        "timeout_seconds": 1,
        "duration_ms": 0,
        "timed_out": false,
        "publishable": false,
        "program_trust": "trusted_system_codex",
        "stdout": {"text": "", "truncated": false, "target_launch_attempted": false},
        "stderr": {"text": "", "truncated": false, "target_launch_attempted": false},
    });
    let legacy_run: ExternalAgentRun = serde_json::from_value(legacy)?;
    assert!(legacy_run.grok_stream_usage_evidence.is_none());

    Ok(())
}

#[test]
fn held_grok_completion_controls_remain_requested_and_debug_redacted() {
    // Plain descriptive test data is not a filesystem witness or launch authority.
    let facts = HeldGrokReadOnlyCompletionFacts {
        held_output_sha256: sha256_hex(b"private-held-output"),
        requested_model: Some("private-requested-model".to_string()),
        requested_effort: Some("private-requested-effort".to_string()),
        delivered_pinned_descriptor_digest: Some(sha256_hex(b"private-descriptor")),
    };
    assert_eq!(facts.requested_model(), Some("private-requested-model"));
    assert_eq!(facts.requested_effort(), Some("private-requested-effort"));
    assert_eq!(
        facts.held_output_sha256(),
        sha256_hex(b"private-held-output")
    );
    assert!(facts.observed_model().is_none());
    assert!(facts.observed_effort().is_none());
    assert!(facts.native_permission_observation().is_none());
    assert_eq!(
        facts.delivered_pinned_descriptor_digest(),
        Some(sha256_hex(b"private-descriptor").as_str())
    );
    let mut without_pin = facts.clone();
    without_pin.delivered_pinned_descriptor_digest = None;
    assert!(without_pin.delivered_pinned_descriptor_digest().is_none());
    let debug = format!("{facts:?}");
    for private in [
        "private-requested-model",
        "private-requested-effort",
        facts.held_output_sha256(),
        facts.delivered_pinned_descriptor_digest().unwrap(),
    ] {
        assert!(!debug.contains(private));
    }
    assert!(debug.contains("[redacted]"));
}

#[test]
fn held_grok_completion_facts_are_withheld_from_wire_and_public_flags() -> Result<()> {
    let command = ExternalAgentCommand::codex(
        "grok",
        ".",
        "prompt",
        "log",
        "report",
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    );
    let mut report = refused_external_run_before_launch(&command, "test fixture".to_string());
    report.output_last_message = Some(b"private-held-output".to_vec());
    // Deliberately injected descriptive data must not create a settled filesystem
    // capability, even alongside forged public containment assertions.
    report.stdout.run_metadata.grok_read_only_completion_facts =
        Some(HeldGrokReadOnlyCompletionFacts {
            held_output_sha256: sha256_hex(b"private-held-output"),
            requested_model: Some("wire-private-requested-model".to_string()),
            requested_effort: Some("wire-private-requested-effort".to_string()),
            delivered_pinned_descriptor_digest: Some(sha256_hex(b"wire-private-descriptor")),
        });
    report.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
        ContainmentBackend::SystemdUserService,
    ));
    report.side_effects = Some(SideEffectConfinementEvidence::Verified(
        SideEffectConfinementProfileKind::ExternalGrok,
    ));
    assert!(report.held_grok_read_only_completion_facts().is_none());
    let wire = serde_json::to_vec(&report)?;
    let encoded = String::from_utf8(wire.clone())?;
    assert!(!encoded.contains("wire-private-requested-model"));
    assert!(!encoded.contains("wire-private-requested-effort"));
    assert!(!encoded.contains("grok_read_only_completion_facts"));
    assert!(!encoded.contains("delivered_pinned_descriptor_digest"));
    assert!(!encoded.contains(&sha256_hex(b"wire-private-descriptor")));
    let restored: ExternalAgentRun = serde_json::from_slice(&wire)?;
    assert!(restored
        .stdout
        .run_metadata
        .grok_read_only_completion_facts
        .is_none());
    assert!(restored.held_grok_read_only_completion_facts().is_none());
    assert!(restored.output_last_message().is_none());
    Ok(())
}

#[test]
fn held_grok_completion_retainer_refuses_unsettled_context_without_losing_usage() {
    let command = ExternalAgentCommand::codex(
        "grok",
        ".",
        "prompt",
        "log",
        "report",
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly);
    let captured = CapturedBytes::from_bytes_for_test(
        b"{\"type\":\"end\",\"sessionId\":\"held-session\",\"requestId\":\"held-request\",\"stopReason\":\"end_turn\",\"usage\":{\"input_tokens\":9,\"output_tokens\":3,\"total_tokens\":12}}\n".to_vec(),
    );
    let mut report = refused_external_run_before_launch(&command, "test fixture".to_string());
    report.error = None;
    report.exit_code = Some(0);
    report.output_last_message = Some(b"private-held-output".to_vec());
    report.retain_grok_native_usage_for_test(&command, &captured, true);
    assert!(grok_filesystem_original_command_matches(&report, &command));
    let mut foreign = command.clone();
    foreign.model = Some("foreign-requested-model".to_string());
    assert!(!grok_filesystem_original_command_matches(&report, &foreign));
    retain_held_grok_read_only_completion_facts(
        &mut report,
        &foreign,
        ExternalExecutionRuntime::Verified,
    );
    assert!(report
        .stdout
        .run_metadata
        .grok_read_only_completion_facts
        .is_none());
    retain_held_grok_read_only_completion_facts(
        &mut report,
        &command,
        ExternalExecutionRuntime::Verified,
    );
    assert!(report.held_grok_read_only_completion_facts().is_none());
    let (usage, complete) = report.authenticated_grok_usage(&command).unwrap();
    assert_eq!(usage.total_tokens, 12);
    assert!(complete);
}

#[test]
fn grok_runtime_boundary_uses_prompt_file_and_validates_terminal_stream_output() -> Result<()> {
    let grok = ExternalAgentCommand::codex(
        "grok",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(7),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));

    assert!(matches!(
        external_agent_stdin_mode(&grok, false, b"prompt must stay in its file".to_vec()),
        StdinMode::Null
    ));
    assert!(matches!(
        external_agent_stdin_mode(&grok, true, Vec::new()),
        StdinMode::Interactive
    ));

    let completed = br#"{"type":"thought","data":"private reasoning"}
{"type":"text","data":"hello "}
{"type":"text","data":"world"}
{"type":"end","stopReason":"end_turn","sessionId":"session-1","requestId":"request-1"}
"#;
    assert_eq!(
        runtime_adapter_captured_output(&grok, completed, b"", true)?,
        RuntimeAdapterCapturedOutput::Captured(b"hello world".to_vec())
    );
    assert_eq!(
        runtime_adapter_captured_output(&grok, completed, b"", false)?,
        RuntimeAdapterCapturedOutput::Unavailable,
        "timed-out or nonzero Grok targets must not publish partial final output"
    );

    let mut structured_grok = grok.clone();
    structured_grok.output_schema = Some(PathBuf::from("/run/worker-report.schema.json"));
    let structured = br#"{"type":"text","data":"ordinary progress before the report"}
{"type":"end","stopReason":"EndTurn","sessionId":"session-1","requestId":"request-1","structuredOutput":{"status":"succeeded","accepted":true}}
"#;
    assert_eq!(
        runtime_adapter_captured_output(&grok, structured, b"", true)?,
        RuntimeAdapterCapturedOutput::Captured(b"ordinary progress before the report".to_vec()),
        "Grok commands without a schema must retain their text response behavior"
    );
    assert_eq!(
        runtime_adapter_captured_output(&structured_grok, structured, b"", true)?,
        RuntimeAdapterCapturedOutput::Captured(
            br#"{"accepted":true,"status":"succeeded"}"#.to_vec()
        ),
        "schema-bound publication must use only terminal structuredOutput"
    );

    let missing = br#"{"type":"text","data":"{\"accepted\":true}"}
{"type":"end","stopReason":"EndTurn","sessionId":"session-1","requestId":"request-1"}
"#;
    let error = runtime_adapter_captured_output(&structured_grok, missing, b"", true)
        .expect_err("leading report text must not substitute for structuredOutput")
        .to_string();
    assert!(error.contains("missing structuredOutput"), "{error}");

    let sensitive = "credential-fixture-must-not-escape";
    let structured_error = format!(
        "{{\"type\":\"end\",\"stopReason\":\"EndTurn\",\"sessionId\":\"session-1\",\"requestId\":\"request-1\",\"structuredOutputError\":\"{sensitive}\"}}\n"
    );
    let error =
        runtime_adapter_captured_output(&structured_grok, structured_error.as_bytes(), b"", true)
            .expect_err("structuredOutputError must fail closed")
            .to_string();
    assert!(error.contains("terminal structuredOutputError"), "{error}");
    assert!(!error.contains(sensitive));

    let non_object = br#"{"type":"end","stopReason":"EndTurn","sessionId":"session-1","requestId":"request-1","structuredOutput":["report"]}
"#;
    let error = runtime_adapter_captured_output(&structured_grok, non_object, b"", true)
        .expect_err("non-object structured output must fail closed")
        .to_string();
    assert!(error.contains("not a JSON object"), "{error}");

    let terminal_error = format!("{{\"type\":\"error\",\"message\":\"{sensitive}\"}}\n");
    let error = runtime_adapter_captured_output(&grok, terminal_error.as_bytes(), b"", true)
        .expect_err("a terminal Grok error event must fail the external run")
        .to_string();
    assert!(error.contains("terminal streaming-json error event"));
    assert!(!error.contains(sensitive));
    Ok(())
}

#[cfg(unix)]
#[test]
fn grok_prompt_file_is_an_exact_read_only_sandbox_input() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    let prompt_root = temp.path().join("prompt-root");
    let incoming = temp.path().join("incoming");
    fs::create_dir(&prompt_root)?;
    fs::create_dir(&incoming)?;
    let prompt = prompt_root.join("prompt.md");
    let schema_root = temp.path().join("schema-root");
    fs::create_dir(&schema_root)?;
    let schema = schema_root.join("worker-report.schema.json");
    fs::write(&prompt, "bounded Grok prompt\n")?;
    fs::write(&schema, "{\"type\":\"object\"}\n")?;
    let mut grok = ExternalAgentCommand::codex(
        workspace.join("grok"),
        &workspace,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("report.txt"),
        Duration::from_secs(7),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    grok.output_schema = Some(schema.clone());
    let controls = protected_worktree_controls(&grok)?;
    let profile = external_side_effect_profile(
        &grok,
        &workspace.join("grok"),
        ExternalProgramTrust::ExplicitCustom,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalGrok(profile) = profile else {
        bail!("expected ExternalGrok profile");
    };
    assert!(profile.visible_read_only_files().contains(&prompt));
    assert!(profile.visible_read_only_files().contains(&schema));
    assert!(!profile.visible_read_only_roots().contains(&prompt_root));
    assert!(!profile.visible_read_only_roots().contains(&schema_root));
    assert!(!profile.visible_read_write_files().contains(&schema));
    assert!(!profile.visible_read_write_roots().contains(&schema_root));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn grok_managed_worker_profile_binds_only_exact_program() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    let incoming = temp.path().join("incoming");
    let bin = temp.path().join("custom-bin");
    fs::create_dir(&incoming)?;
    fs::create_dir(&bin)?;
    let prompt = workspace.join("prompt.md");
    let program = bin.join("grok");
    fs::write(&prompt, "bounded worker prompt\n")?;
    fs::write(&program, "#!/bin/sh\nexit 0\n")?;
    let command = selected_writable_grok_command(&program, &workspace, &prompt, &incoming)?;
    let controls = protected_worktree_controls(&command)?;
    let SideEffectConfinementProfile::ExternalGrok(profile) = external_side_effect_profile(
        &command,
        &program,
        ExternalProgramTrust::ExplicitCustom,
        &controls,
    )?
    else {
        bail!("expected managed Grok profile")
    };
    assert_eq!(profile.workspace_access(), WorkspaceAccess::ReadWrite);
    assert!(profile.visible_read_only_files().contains(&program));
    assert!(!profile
        .visible_read_only_roots()
        .iter()
        .any(|root| program.starts_with(root)));
    assert!(!profile
        .visible_read_write_roots()
        .iter()
        .any(|root| program.starts_with(root)));
    assert!(!profile.visible_read_write_files().contains(&program));
    let properties = crate::process_runner::external_grok_systemd_properties_for_test(
        profile, &program, &workspace,
    )?;
    assert!(properties.contains(&"--property=ProtectHome=tmpfs".to_string()));
    assert!(properties.contains(&format!(
        "--property=BindReadOnlyPaths={}",
        program.display()
    )));
    assert!(properties.contains(&format!("--property=ReadOnlyPaths={}", program.display())));
    assert!(!properties.contains(&format!("--property=BindReadOnlyPaths={}", bin.display())));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn grok_configuration_preflight_accepts_only_the_exact_bound_profile() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let grok_home = temp.path().join("grok-home");
    fs::create_dir(&workspace)?;
    fs::create_dir(&grok_home)?;
    let auth = grok_home.join("auth.json");
    fs::write(&auth, "held-auth-fixture")?;
    let credentials = AdmittedGrokCredentials::from_managed_grok_home(&grok_home)?;

    for base in [
        ExternalGrokProfile::read_only(&workspace),
        ExternalGrokProfile::read_write(&workspace),
    ] {
        let unbound = SideEffectConfinementProfile::ExternalGrok(base.clone());
        let bound = BoundGrokCredentials::new(&credentials, base)?;
        let profile = SideEffectConfinementProfile::ExternalGrok(bound.profile.clone());
        assert_grok_configuration_preflight(Some(&bound), &profile, true);
        assert_grok_configuration_preflight(None, &profile, false);
        assert_grok_configuration_preflight(Some(&bound), &unbound, false);
        let mutated = SideEffectConfinementProfile::ExternalGrok(
            bound
                .profile
                .clone()
                .with_visible_read_only_root(&grok_home),
        );
        assert_grok_configuration_preflight(Some(&bound), &mutated, false);
        assert_eq!(
            bound.profile.visible_read_only_files(),
            std::slice::from_ref(&auth)
        );
        assert!(bound.profile.visible_read_only_roots().is_empty());
        assert!(bound.profile.visible_read_write_roots().is_empty());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_grok_configuration_preflight(
    credentials: Option<&BoundGrokCredentials<'_>>,
    profile: &SideEffectConfinementProfile,
    expected_present: bool,
) {
    // A plausible environment pathname cannot substitute for the held capability.
    let environment = BTreeMap::from([("GROK_HOME".to_string(), "/ambient/grok".to_string())]);
    let mut process_evidence = EnvironmentPreflightProcessEvidence::default();
    let (result, failure, timed_out) = evaluate_environment_requirement(
        &grok_auth_environment_requirement(),
        ExternalAgentInvocation::Grok,
        false,
        Path::new("/workspace"),
        Duration::from_secs(1),
        &ProcessCancellation::new(),
        &environment,
        profile,
        None,
        credentials,
        None,
        None,
        None,
        None,
        &mut process_evidence,
    );
    assert_eq!(
        result.status,
        if expected_present {
            EnvironmentPreflightStatus::Satisfied
        } else {
            EnvironmentPreflightStatus::Blocked
        }
    );
    assert_eq!(
        result.observation,
        expected_present.then_some(EnvironmentPreflightObservation::ConfigurationPresent {
            configuration: EnvironmentConfiguration::GrokAuthFile,
        })
    );
    assert_eq!(
        failure.as_ref().map(|failure| failure.category),
        (!expected_present).then_some(EnvironmentFailureCategory::MissingCredential)
    );
    assert!(!timed_out);
    assert!(!process_evidence.started);
}

#[cfg(target_os = "linux")]
#[test]
fn grok_configuration_preflight_rejects_missing_replaced_and_symlinked_sources() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let grok_home = temp.path().join("grok-home");
    fs::create_dir(&grok_home)?;
    assert!(AdmittedGrokCredentials::from_managed_grok_home(&grok_home).is_err());
    let unbound =
        SideEffectConfinementProfile::ExternalGrok(ExternalGrokProfile::read_only(temp.path()));
    assert_grok_configuration_preflight(None, &unbound, false);

    for leaf in ["auth.json", "config.toml"] {
        for change in ["remove", "replace", "symlink"] {
            let fixture = tempfile::tempdir()?;
            let auth = fixture.path().join("auth.json");
            let config = fixture.path().join("config.toml");
            let secret = "credential-fixture-must-not-escape";
            fs::write(&auth, secret)?;
            fs::write(&config, secret)?;
            let credentials = AdmittedGrokCredentials::from_managed_grok_home(fixture.path())?;
            let bound = BoundGrokCredentials::new(
                &credentials,
                ExternalGrokProfile::read_only(temp.path()),
            )?;
            let profile = SideEffectConfinementProfile::ExternalGrok(bound.profile.clone());
            assert_grok_configuration_preflight(Some(&bound), &profile, true);

            let source = fixture.path().join(leaf);
            let moved = fixture.path().join("held-original");
            fs::rename(&source, &moved)?;
            match change {
                "replace" => fs::write(&source, secret)?,
                "symlink" => symlink(&moved, &source)?,
                "remove" => (),
                _ => unreachable!(),
            }
            assert_grok_configuration_preflight(Some(&bound), &profile, false);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn grok_configuration_preflight_rejects_foreign_source_and_non_grok_profiles() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source_home = temp.path().join("source");
    let other_home = temp.path().join("other");
    fs::create_dir(&source_home)?;
    fs::create_dir(&other_home)?;
    fs::write(source_home.join("auth.json"), "source-auth")?;
    fs::write(other_home.join("auth.json"), "other-auth")?;
    let source = AdmittedGrokCredentials::from_managed_grok_home(&source_home)?;
    let other = AdmittedGrokCredentials::from_managed_grok_home(&other_home)?;
    let bound = BoundGrokCredentials::new(&source, ExternalGrokProfile::read_only(temp.path()))?;
    let foreign = BoundGrokCredentials::new(&other, ExternalGrokProfile::read_only(temp.path()))?;
    for profile in [
        SideEffectConfinementProfile::ExternalGrok(foreign.profile),
        SideEffectConfinementProfile::ExternalCodex(ExternalCodexProfile::read_only(temp.path())),
        SideEffectConfinementProfile::StrictOfflineWorkspace(
            StrictOfflineWorkspaceProfile::read_only(temp.path()),
        ),
        SideEffectConfinementProfile::TrustedCompatibility,
    ] {
        assert_grok_configuration_preflight(Some(&bound), &profile, false);
    }
    let grok_profile = SideEffectConfinementProfile::ExternalGrok(bound.profile.clone());
    assert!(!configuration_present(
        EnvironmentConfiguration::CodexAuthFile,
        None,
        Some(&bound),
        &grok_profile,
    ));
    let codex_auth = ValidatedCodexAuth {
        managed_authority: None,
        path: temp.path().join("codex-auth.json"),
        length: 2,
        modified: None,
        device: 1,
        inode: 2,
        bytes: b"{}".to_vec(),
    };
    let codex_profile =
        SideEffectConfinementProfile::ExternalCodex(ExternalCodexProfile::read_only(temp.path()));
    assert!(configuration_present(
        EnvironmentConfiguration::CodexAuthFile,
        Some(&codex_auth),
        None,
        &codex_profile,
    ));
    assert!(!configuration_present(
        EnvironmentConfiguration::GrokAuthFile,
        Some(&codex_auth),
        None,
        &codex_profile,
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn grok_live_launch_profile_binds_exact_credentials_and_normalized_home() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    let prompt_root = temp.path().join("prompt-root");
    let incoming = temp.path().join("incoming");
    let grok_home = temp.path().join("grok-home");
    fs::create_dir(&prompt_root)?;
    fs::create_dir(&incoming)?;
    fs::create_dir(&grok_home)?;
    let prompt = prompt_root.join("prompt.md");
    let auth = grok_home.join("auth.json");
    let config = grok_home.join("config.toml");
    fs::write(&prompt, "bounded Grok prompt\n")?;
    fs::write(&auth, "held authentication fixture\n")?;
    fs::write(&config, "held configuration fixture\n")?;
    let command = ExternalAgentCommand::codex(
        workspace.join("grok"),
        &workspace,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("report.txt"),
        Duration::from_secs(7),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    )
    .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
    let controls = protected_worktree_controls(&command)?;
    let profile = external_side_effect_profile(
        &command,
        &workspace.join("grok"),
        ExternalProgramTrust::ExplicitCustom,
        &controls,
    )?;
    assert_eq!(
        profile.kind(),
        SideEffectConfinementProfileKind::ExternalGrok
    );
    let SideEffectConfinementProfile::ExternalGrok(profile) = profile else {
        bail!("expected the live Grok profile");
    };

    let credentials = AdmittedGrokCredentials::from_environment(None, Some(grok_home.as_os_str()))?;
    let profile = credentials.bind_to_profile(profile)?;
    for exact_file in [&prompt, &auth, &config] {
        assert!(profile.visible_read_only_files().contains(exact_file));
    }
    assert!(!profile.visible_read_only_roots().contains(&grok_home));
    assert!(!profile.visible_read_write_roots().contains(&grok_home));
    assert!(!profile.visible_read_write_files().contains(&auth));
    assert!(!profile.visible_read_write_files().contains(&config));

    let mut environment = allowed_env(
        ExternalAgentInvocation::Grok,
        ExternalProgramTrust::ExplicitCustom,
        false,
    );
    insert_admitted_grok_home_environment(&mut environment, &credentials)?;
    assert_eq!(
        environment.get("GROK_HOME").map(String::as_str),
        grok_home.to_str()
    );
    assert!(!environment.contains_key("HOME"));
    assert!(!runtime_environment_passthrough_allowed(
        ExternalAgentInvocation::Grok,
        "HOME"
    ));
    assert!(!runtime_environment_passthrough_allowed(
        ExternalAgentInvocation::Grok,
        "GROK_HOME"
    ));
    assert!(runtime_environment_passthrough_allowed(
        ExternalAgentInvocation::Grok,
        "LANG"
    ));
    assert!(!runtime_environment_passthrough_allowed(
        ExternalAgentInvocation::CodexSupervisor,
        "HOME"
    ));
    let prepared = with_external_runtime_context(
        ProcessSpec::direct(
            "grok target",
            workspace.join("grok"),
            std::iter::empty::<&str>(),
            &workspace,
            128,
        ),
        environment.clone(),
        SideEffectConfinementProfile::ExternalGrok(profile),
        ExternalAgentInvocation::Grok,
        None,
        None,
    );
    assert_eq!(
        prepared.environment,
        EnvironmentMode::ClearAndSet(environment)
    );
    assert_eq!(
        prepared.side_effects.kind(),
        SideEffectConfinementProfileKind::ExternalGrok
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn grok_missing_symlinked_and_replaced_auth_fail_typed_without_disclosure() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let secret = "grok-auth-fixture-secret-must-not-escape";
    let sensitive_home = temp.path().join(secret);
    fs::create_dir(&sensitive_home)?;
    let command = ExternalAgentCommand::codex(
        "grok",
        temp.path(),
        temp.path().join("prompt.md"),
        temp.path().join("events.jsonl"),
        temp.path().join("report.json"),
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    );

    let missing =
        match AdmittedGrokCredentials::from_environment(None, Some(sensitive_home.as_os_str())) {
            Ok(_) => bail!("missing auth.json must refuse the Grok launch"),
            Err(error) => error,
        };
    let mut missing_report = failed_external_run(
        &command,
        Instant::now(),
        vec!["grok".to_string()],
        false,
        "pending credential admission".to_string(),
    );
    record_grok_credential_environment_failure(&mut missing_report, &missing);
    assert!(!missing_report.stdout.target_launch_attempted);
    assert_eq!(missing_report.environment_failures().len(), 1);
    assert_eq!(
        missing_report.environment_failures()[0].category,
        EnvironmentFailureCategory::MissingCredential
    );
    assert_eq!(
        missing_report.environment_failures()[0].requirement,
        Some(grok_auth_environment_requirement())
    );
    assert_eq!(
        missing_report.environment_preflight_results()[0].status,
        EnvironmentPreflightStatus::Blocked
    );
    assert!(missing_report.environment_failures()[0]
        .remediation
        .iter()
        .all(
            |remediation| remediation.scope == EnvironmentRemediationScope::CredentialConfiguration
        ));

    let real_auth = temp.path().join("real-auth.json");
    fs::write(&real_auth, secret)?;
    symlink(&real_auth, sensitive_home.join("auth.json"))?;
    let symlink_error =
        match AdmittedGrokCredentials::from_environment(None, Some(sensitive_home.as_os_str())) {
            Ok(_) => bail!("symlinked auth.json must refuse the Grok launch"),
            Err(error) => error,
        };
    assert!(symlink_error
        .to_string()
        .contains("auth.json is unavailable"));
    fs::remove_file(sensitive_home.join("auth.json"))?;

    let auth = sensitive_home.join("auth.json");
    fs::write(&auth, secret)?;
    let credentials =
        AdmittedGrokCredentials::from_environment(None, Some(sensitive_home.as_os_str()))?;
    let debug = format!("{:?}", credentials.source);
    assert!(!debug.contains(secret), "{debug}");
    assert!(
        !debug.contains(&sensitive_home.display().to_string()),
        "{debug}"
    );
    let held_profile = credentials.bind_to_profile(ExternalGrokProfile::read_only(temp.path()))?;
    let replacement = sensitive_home.join("replacement-auth.json");
    fs::write(&replacement, secret)?;
    fs::rename(&replacement, &auth)?;
    let replaced = credentials
        .bind_to_profile(ExternalGrokProfile::read_only(temp.path()))
        .expect_err("replaced auth.json must lose the held capability");
    assert_eq!(
        replaced.to_string(),
        "Grok authentication source auth.json identity changed"
    );
    let release_gate_error = crate::process_runner::external_grok_systemd_properties_for_test(
        held_profile,
        Path::new("/bin/true"),
        temp.path(),
    )
    .expect_err("the held capability gate must revalidate before release");

    let mut replacement_report = failed_external_run(
        &command,
        Instant::now(),
        vec!["grok".to_string()],
        false,
        "pending credential admission".to_string(),
    );
    record_grok_credential_environment_failure(&mut replacement_report, &replaced);
    assert!(!replacement_report.stdout.target_launch_attempted);
    let redactor = CredentialRedactor::from_runtime(
        &BTreeMap::from([(
            "GROK_HOME".to_string(),
            sensitive_home.display().to_string(),
        )]),
        None,
        None,
    )?;
    let redacted_release_error = redactor.redact_string(&format!("{release_gate_error}"));
    assert!(redacted_release_error.contains("identity changed"));
    assert!(!redacted_release_error.contains(&sensitive_home.display().to_string()));
    let rendered = format!(
        "{missing:#?}\n{symlink_error:#?}\n{replaced:#?}\n{}\n{}",
        serde_json::to_string(&missing_report)?,
        serde_json::to_string(&replacement_report)?
    );
    assert!(!rendered.contains(secret), "{rendered}");
    assert!(
        !rendered.contains(&sensitive_home.display().to_string()),
        "{rendered}"
    );
    Ok(())
}

#[test]
fn grok_sandbox_requirement_tracks_external_grok_evidence() {
    let containment = ProcessRunError::ContainmentUnavailable {
        label: "external Grok".to_string(),
        command: "grok".to_string(),
        source: std::io::Error::other("injected containment refusal"),
    };
    assert_eq!(
        target_process_environment_failure(&containment, ExternalAgentInvocation::Grok),
        Some((
            EnvironmentFailureCategory::SandboxUnavailable,
            Some(EnvironmentRequirement::sandbox(
                EnvironmentSandboxCapability::VerifiedExternalGrok,
            )),
        ))
    );
}

#[test]
fn codex_app_server_argv_preserves_the_external_codex_ceiling() {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let controls =
        protected_worktree_controls(&command).unwrap_or_else(|_| ProtectedWorktreeControls {
            writable_artifact_root: Some(PathBuf::from("/run")),
            ..ProtectedWorktreeControls::default()
        });
    let actual = codex_app_server_argv(&command, &controls)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();

    assert_eq!(
        actual
            .get(0..3)
            .map(|arguments| arguments.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["app-server", "--stdio", "--strict-config"])
    );
    for required in [
            "approval_policy=\"on-request\"",
            "approvals_reviewer=\"user\"",
            "default_permissions=\"mars_external_codex\"",
            "permissions.mars_external_codex.network={enabled=false}",
            "permissions.mars_external_codex.filesystem={\":minimal\"=\"read\",\":workspace_roots\"={\".\"=\"write\"},\"/run\"=\"write\"}",
            "shell_environment_policy.inherit=\"all\"",
            "shell_environment_policy.ignore_default_excludes=false",
            "shell_environment_policy.include_only=[\"HOME\",\"PATH\",\"TMPDIR\"]",
            "web_search=\"disabled\"",
            "project_doc_max_bytes=0",
        ] {
            assert!(
                actual.iter().any(|argument| argument == required),
                "missing bounded app-server argument {required}"
            );
        }
    assert!(!actual.iter().any(|argument| {
        argument.contains("enabled=true")
            || argument.contains("danger-full-access")
            || argument == "--add-dir"
    }));
    assert!(actual
        .windows(2)
        .any(|arguments| arguments == ["--disable", "multi_agent"]));
    assert!(!actual
        .windows(2)
        .any(|arguments| arguments == ["--enable", "multi_agent"]));
}

#[test]
fn development_codex_network_changes_only_the_named_profile_network() -> Result<()> {
    let base = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    )
    .with_codex_native_delegation_disabled();
    let identity = ExternalProgramIdentity {
        length: 0,
        modified: None,
        sha256: "fixture".to_string(),
        #[cfg(unix)]
        device: 0,
        #[cfg(unix)]
        inode: 0,
    };
    for access in [WorkspaceAccess::ReadOnly, WorkspaceAccess::ReadWrite] {
        let command = base.clone().with_workspace_access(access);
        let controls = ProtectedWorktreeControls {
            writable_artifact_root: Some(PathBuf::from("/run")),
            ..ProtectedWorktreeControls::default()
        };
        let enabled = command.clone().with_development_codex_network(true);
        let bound = WorktreeConfinementSnapshot::from_command(&command, true);
        assert!(!bound.matches_command(&enabled, true));
        for (before, after) in [
            (
                codex_app_server_argv(&command, &controls),
                codex_app_server_argv(&enabled, &controls),
            ),
            (
                command_argv_with_controls_and_service_tier_input(&command, &controls, None)?,
                command_argv_with_controls_and_service_tier_input(&enabled, &controls, None)?,
            ),
        ] {
            let disabled =
                OsString::from("permissions.mars_external_codex.network={enabled=false}");
            let opt_in = OsString::from("permissions.mars_external_codex.network={enabled=true}");
            assert_eq!(before.iter().filter(|arg| **arg == disabled).count(), 1);
            let expected = before
                .iter()
                .map(|arg| {
                    if *arg == disabled {
                        opt_in.clone()
                    } else {
                        arg.clone()
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(after, expected);
            let before_digest = argv_digest(&before)?;
            let after_digest = argv_digest(&after)?;
            assert_ne!(before_digest, after_digest);
            let evidence =
                codex_permission_evidence((0, 162, 0), &command, &before_digest, &identity);
            assert!(!evidence.network_enabled);
            let enabled_evidence =
                codex_permission_evidence((0, 162, 0), &enabled, &after_digest, &identity);
            assert!(enabled_evidence.network_enabled);
            assert_eq!(
                enabled_evidence,
                CodexPermissionEvidence {
                    network_enabled: true,
                    argv_digest: after_digest,
                    ..evidence
                }
            );
            assert_eq!(
                before,
                if before[0] == OsStr::new("app-server") {
                    codex_app_server_argv(
                        &enabled.clone().with_development_codex_network(false),
                        &controls,
                    )
                } else {
                    command_argv_with_controls_and_service_tier_input(
                        &enabled.clone().with_development_codex_network(false),
                        &controls,
                        None,
                    )?
                }
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn app_server_capability_uses_the_existing_external_codex_profile() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    let incoming = temp.path().join("incoming");
    fs::create_dir_all(&incoming)?;
    let command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join(".mars/events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    );
    let controls = protected_worktree_controls(&command)?;
    let profile = external_side_effect_profile(
        &command,
        Path::new("/run/current-system/sw/bin/codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;

    assert_eq!(
        profile.kind(),
        SideEffectConfinementProfileKind::ExternalCodex
    );
    Ok(())
}

#[test]
fn codex_usage_parser_rejects_component_and_combined_total_overflow() {
    let max = usize::MAX;
    for (first, second, reason) in [
        ((max - 1, 1), (max - 1, 1), "input"),
        ((1, max - 1), (1, max - 1), "output"),
        ((max - 1, 0), (0, 2), "total"),
        ((max, 1), (0, 0), "total"),
    ] {
        let stream = [first, second].into_iter().map(|(input, output)| {
            format!(r#"{{"type":"turn.completed","usage":{{"input_tokens":{input},"output_tokens":{output},"cached_input_tokens":0,"reasoning_output_tokens":0}}}}"#)
        }).collect::<Vec<_>>().join("\n");
        let error =
            codex_usage_from_jsonl(stream.as_bytes()).expect_err("overflow must fail closed");
        assert!(error
            .to_string()
            .contains(&format!("aggregate {reason} token count overflowed")));
    }
}

#[test]
fn codex_usage_parser_sums_only_valid_completed_turns() -> Result<()> {
    let usage = codex_usage_from_jsonl(
        br#"{"type":"thread.started","thread_id":"thread-a"}
{"type":"turn.completed","usage":{"input_tokens":120,"cached_input_tokens":20,"output_tokens":30}}
{"type":"item.completed","item":{"type":"agent_message"}}
{"type":"turn.completed","usage":{"input_tokens":80,"cached_input_tokens":0,"output_tokens":20}}
"#,
    )?
    .context("completed usage")?;
    assert_eq!(
        usage,
        Usage {
            input_tokens: 200,
            output_tokens: 50,
            total_tokens: 250,
        }
    );
    assert!(codex_usage_from_jsonl(br#"{"type":"thread.started"}"#)?.is_none());
    assert!(codex_usage_from_jsonl(
        b"{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":1}}\n"
    )
    .is_err());
    assert!(codex_usage_from_jsonl(b"{malformed}\n").is_err());
    Ok(())
}

#[test]
fn external_errors_are_composed_and_success_requires_verified_empty_containment() {
    assert_eq!(
        append_external_error(
            Some("cleanup evidence".to_string()),
            Some("exit status 7".to_string())
        ),
        Some("cleanup evidence; exit status 7".to_string())
    );

    let mut report = ExternalAgentRun {
        command: vec!["fake".to_string()],
        cwd: PathBuf::from("."),
        timeout_seconds: 1,
        exit_code: Some(0),
        duration_ms: 1,
        timed_out: false,
        process_tree: None,
        side_effects: None,
        publishable: false,
        program_trust: ExternalProgramTrust::ExplicitCustom,
        codex_permissions: None,
        stdout: CapturedOutput::default(),
        stderr: CapturedOutput::default(),
        error: None,
        output_last_message: None,
        grok_stream_usage_evidence: None,
        grok_acp_parent_evidence: None,
        cursor_managed_parent_evidence: None,
        codex_parent_evidence: None,
    };
    assert!(!report.succeeded());
    report.process_tree = Some(ProcessTreeEvidence::TrustedBestEffort(
        ContainmentBackend::UnixProcessGroup,
    ));
    assert!(!report.succeeded());
    report.process_tree = Some(ProcessTreeEvidence::Unverified(
        ContainmentBackend::SystemdUserService,
    ));
    assert!(!report.succeeded());
    report.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
        ContainmentBackend::SystemdUserService,
    ));
    report.side_effects = Some(SideEffectConfinementEvidence::Verified(
        SideEffectConfinementProfileKind::ExternalCodex,
    ));
    report.publishable = true;
    report.program_trust = ExternalProgramTrust::TrustedSystemCodex;
    report.codex_permissions = Some(CodexPermissionEvidence {
        codex_version: "0.142.3".to_string(),
        minimum_version: "0.138.0".to_string(),
        permission_profile: "mars_external_codex".to_string(),
        workspace_access: WorkspaceAccess::ReadWrite,
        network_enabled: false,
        argv_digest: "digest".to_string(),
        executable_identity: "identity".to_string(),
    });
    assert!(report.succeeded());
}

#[cfg(target_os = "linux")]
#[test]
fn fake_provider_lifecycle_is_listed_in_supervisor_repo_and_gc_after_exit() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let supervisor_repo = temp.path().join("supervisor-repo");
    let child_repo = temp.path().join("child-worktree");
    git2::Repository::init(&supervisor_repo)?;
    git2::Repository::init(&child_repo)?;
    create_mandatory_control_roots(&child_repo)?;

    let provider = child_repo.join("fake-provider.sh");
    fs::write(
            &provider,
            "#!/bin/sh\nroot=${0%/*}\nprintf '%s\\n%s\\n' \"$MARS_RUN_ID\" \"$MARS_TASK_ID\" > \"$root/lifecycle-env\"\n: > \"$root/provider-started\"\nwhile [ ! -f \"$root/provider-release\" ]; do sleep 0.01; done\n",
        )?;
    fs::set_permissions(&provider, fs::Permissions::from_mode(0o700))?;
    let prompt = child_repo.join("prompt.md");
    fs::write(&prompt, "offline fake provider lifecycle test\n")?;
    let incoming = child_repo.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;

    let command = ExternalAgentCommand::codex(
        &provider,
        &child_repo,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(10),
    )
    .with_agent_lifecycle(
        &supervisor_repo,
        "child_orchestrator",
        "supervise-run",
        "assignment-a",
    );
    let registry = AgentRegistry::open(&supervisor_repo)?;
    let runner = std::thread::spawn(move || run_external_agent_nonpublishable_simulation(&command));

    let deadline = Instant::now() + Duration::from_secs(5);
    let observed = (|| -> Result<Option<_>> {
        loop {
            if let Some(record) = registry
                .list(&AgentListFilter::default())?
                .into_iter()
                .next()
            {
                return Ok(Some(record));
            }
            if runner.is_finished() || Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();

    fs::write(child_repo.join("provider-release"), b"")?;
    let report = runner
        .join()
        .map_err(|_| anyhow::anyhow!("fake provider runner thread panicked"))?;
    let record =
        observed?.context("fake provider lifecycle registration was not observable before exit")?;

    assert!(
        report.simulation_succeeded(),
        "unexpected report: {report:#?}"
    );
    assert_eq!(record.role, "child_orchestrator");
    assert_eq!(record.run_id, "supervise-run");
    assert_eq!(record.task_id, "assignment-a");
    assert_eq!(record.repo, supervisor_repo);
    assert!(record.argv.iter().any(|argument| argument == "exec"));
    assert_eq!(
        fs::read_to_string(child_repo.join("lifecycle-env"))?,
        "supervise-run\nassignment-a\n"
    );
    assert!(registry.list(&AgentListFilter::default())?.is_empty());
    assert!(registry.registry_path().is_file());
    assert!(!child_repo.join(".mars/agents/registry.json").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn verified_nonzero_target_retains_permission_and_containment_evidence() -> Result<()> {
    use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};
    use std::process::ExitStatus;

    let temp = tempfile::tempdir()?;
    create_mandatory_control_roots(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let prompt = temp.path().join("prompt.md");
    fs::write(&prompt, "run a failing child\n")?;
    let output_path = incoming.join("report.json");
    let command = ExternalAgentCommand::codex(
        "codex",
        temp.path(),
        &prompt,
        incoming.join("events.jsonl"),
        &output_path,
        Duration::from_secs(5),
    );
    let staged_output_path = incoming.join("staged-output.raw");
    let mut staged_output = reserve_external_output(&staged_output_path)?;
    let mut output_reservation = reserve_external_output(&output_path)?;
    let mut json_log_reservation = reserve_external_output(&command.json_log)?;
    let credential_redactor = CredentialRedactor::default();
    let identity_path = temp.path().join("trusted-codex-identity");
    fs::write(&identity_path, b"identity")?;
    let program_identity = external_program_identity(&identity_path)?;
    let mut report = ExternalAgentRun {
        command: vec!["codex".to_string()],
        cwd: command.cwd.clone(),
        timeout_seconds: command.timeout.as_secs(),
        exit_code: None,
        duration_ms: 0,
        timed_out: false,
        process_tree: None,
        side_effects: None,
        publishable: false,
        program_trust: ExternalProgramTrust::TrustedSystemCodex,
        codex_permissions: None,
        stdout: CapturedOutput::default(),
        stderr: CapturedOutput::default(),
        error: None,
        output_last_message: None,
        grok_stream_usage_evidence: None,
        grok_acp_parent_evidence: None,
        cursor_managed_parent_evidence: None,
        codex_parent_evidence: None,
    };
    let output = ProcessOutput {
        status: Some(ExitStatus::from_raw(7 << 8)),
        duration: Duration::from_millis(2),
        timed_out: false,
        process_tree: ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService),
        side_effects: SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ),
        stdout: CapturedBytes::default(),
        stderr: CapturedBytes::default(),
        process_error: None,
        stdin_error: None,
    };
    let protected_controls = protected_worktree_controls(&command)?;

    record_completed_target(
        &mut report,
        output,
        CompletedTargetStaging {
            output: &mut staged_output,
            codex_home: None,
            vibe_export: None,
        },
        &mut output_reservation,
        &mut json_log_reservation,
        &credential_redactor,
        CompletedTargetContext {
            runtime: ExternalExecutionRuntime::Verified,
            codex_version: Some((0, 142, 3)),
            spec: &command,
            original_spec: &command,
            protected_controls: &protected_controls,
            argv_digest: "verified-argv-digest",
            program_identity: &program_identity,
            grok_acp_parent_evidence: None,
            grok_acp_launch_schema_identity: None,
            grok_headless_schema: None,
            claude_broker_witness: None,
        },
    );

    assert_eq!(report.exit_code, Some(7));
    assert_eq!(
        report.process_tree,
        Some(ProcessTreeEvidence::VerifiedEmpty(
            ContainmentBackend::SystemdUserService
        ))
    );
    assert_eq!(
        report.side_effects,
        Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex
        ))
    );
    assert!(report.codex_permissions.is_some());
    assert!(report
        .error
        .as_deref()
        .is_some_and(|error| error.contains("exited with status 7")));
    assert!(!report.publishable);
    assert!(!report.safely_executed());
    assert!(!report.succeeded());
    assert!(!report.environment_blocked());
    Ok(())
}

#[test]
fn scratch_quiescence_distinguishes_preflight_refusal_from_unverified_launch() {
    let command = ExternalAgentCommand::codex(
        "codex",
        ".",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    let mut report = failed_external_run(
        &command,
        Instant::now(),
        vec!["codex".to_string()],
        false,
        "preflight refused".to_string(),
    );
    assert!(report.scratch_quiescence_verified());

    report
        .stdout
        .run_metadata
        .environment_preflight_process_started = true;
    report.process_tree = Some(ProcessTreeEvidence::Unverified(
        ContainmentBackend::SystemdUserService,
    ));
    report.side_effects = Some(SideEffectConfinementEvidence::Unverified(
        SideEffectConfinementProfileKind::ExternalCodex,
    ));
    assert!(!report.scratch_quiescence_verified());
    report.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
        ContainmentBackend::SystemdUserService,
    ));
    assert!(!report.scratch_quiescence_verified());
    report.side_effects = Some(SideEffectConfinementEvidence::Verified(
        SideEffectConfinementProfileKind::ExternalCodex,
    ));
    assert!(report.scratch_quiescence_verified());

    report.process_tree = None;
    report.side_effects = None;
    report.stdout.target_launch_attempted = true;
    assert!(!report.scratch_quiescence_verified());
    report.process_tree = Some(ProcessTreeEvidence::Unverified(
        ContainmentBackend::SystemdUserService,
    ));
    assert!(!report.scratch_quiescence_verified());
    report.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
        ContainmentBackend::SystemdUserService,
    ));
    assert!(!report.scratch_quiescence_verified());
    report.side_effects = Some(SideEffectConfinementEvidence::Verified(
        SideEffectConfinementProfileKind::ExternalCodex,
    ));
    assert!(report.scratch_quiescence_verified());
}

#[test]
fn environment_preflight_process_errors_retain_fail_closed_containment_evidence() {
    fn unverified_evidence() -> ProcessFailureEvidence {
        ProcessFailureEvidence {
            stdout: CapturedBytes::default(),
            stderr: CapturedBytes::default(),
            process_tree: ProcessTreeEvidence::Unverified(ContainmentBackend::SystemdUserService),
            side_effects: SideEffectConfinementEvidence::Unverified(
                SideEffectConfinementProfileKind::ExternalCodex,
            ),
            process_error: Some("cleanup could not be verified".to_string()),
            stdin_error: None,
        }
    }

    let errors = vec![
        ProcessRunError::Wait {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            evidence: Box::new(unverified_evidence()),
            source: std::io::Error::other("injected wait failure"),
        },
        ProcessRunError::Cancelled {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            phase: "injected cancellation",
            evidence: Some(Box::new(unverified_evidence())),
        },
        ProcessRunError::OpenTee {
            label: "codex version preflight".to_string(),
            stream: "stdout",
            path: PathBuf::from("injected-tee"),
            source: std::io::Error::other("injected tee failure"),
        },
        ProcessRunError::ProcessOwnership {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            source: std::io::Error::other("injected ownership failure"),
        },
        ProcessRunError::IoSetup {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            source: std::io::Error::other("injected post-spawn I/O failure"),
        },
        ProcessRunError::SetupTimeout {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            phase: "agent lifecycle PID capture",
            source: std::io::ErrorKind::TimedOut.into(),
        },
    ];

    for error in errors {
        assert!(!process_run_error_definitely_before_process_start(&error));
        let mut evidence = EnvironmentPreflightProcessEvidence::default();
        evidence.record_error(&error);
        assert!(evidence.started);
        assert!(evidence
            .process_tree
            .is_some_and(|process_tree| !process_tree.is_verified_empty()));
        assert!(evidence
            .side_effects
            .is_some_and(|side_effects| !side_effects.is_verified()));

        let command = ExternalAgentCommand::codex(
            "codex",
            ".",
            "prompt",
            "log",
            "output",
            Duration::from_secs(1),
        );
        let mut report = failed_external_run(
            &command,
            Instant::now(),
            vec!["codex".to_string(), "--version".to_string()],
            false,
            "environment preflight failed".to_string(),
        );
        retain_environment_preflight_process_evidence(&mut report, &evidence);
        record_environment_failure(
            &mut report,
            EnvironmentFailureCategory::ProbeFailed,
            Some(codex_environment_requirement()),
            "version probe failed".to_string(),
        );
        assert!(report.environment_blocked());
        assert!(!report.environment_preflight_quiescence_verified());
    }

    let pre_release_errors = vec![
        ProcessRunError::TeeConflict {
            label: "codex version preflight".to_string(),
            stdout: PathBuf::from("injected-stdout"),
            stderr: PathBuf::from("injected-stderr"),
        },
        crate::process_runner::run_process(
            ProcessSpec::direct(
                "expired preflight budget",
                std::env::current_exe().expect("test executable"),
                [] as [&str; 0],
                ".",
                128,
            )
            .with_active_session_low_load()
            .with_timeout(Some(Duration::ZERO)),
        )
        .expect_err("the test budget must expire before spawn"),
    ];
    for error in pre_release_errors {
        assert!(process_run_error_definitely_before_process_start(&error));
        let mut evidence = EnvironmentPreflightProcessEvidence::default();
        evidence.record_error(&error);
        assert!(evidence.started);
        assert!(!evidence.unconfirmed_child);
        assert_eq!(
            evidence.process_tree,
            Some(ProcessTreeEvidence::Unverified(
                ContainmentBackend::SystemdUserService
            ))
        );
        assert_eq!(
            evidence.side_effects,
            Some(SideEffectConfinementEvidence::Unverified(
                SideEffectConfinementProfileKind::ExternalCodex
            ))
        );
    }

    let pre_spawn_errors = vec![
        ProcessRunError::Spawn {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            current_dir: PathBuf::from("."),
            source: std::io::Error::other("injected spawn failure before child creation"),
        },
        ProcessRunError::Cancelled {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            phase: "injected pre-spawn cancellation",
            evidence: None,
        },
        ProcessRunError::ContainmentUnavailable {
            label: "codex version preflight".to_string(),
            command: "codex --version".to_string(),
            source: std::io::Error::other("injected containment setup failure"),
        },
        ProcessRunError::StdinTooLarge {
            label: "codex version preflight".to_string(),
            limit: 0,
            actual: 1,
        },
    ];
    for error in pre_spawn_errors {
        assert!(process_run_error_definitely_before_process_start(&error));
        let mut evidence = EnvironmentPreflightProcessEvidence::default();
        evidence.record_error(&error);
        assert!(!evidence.started);
        assert!(evidence.process_tree.is_none());
        assert!(evidence.side_effects.is_none());
    }

    let mut verified = EnvironmentPreflightProcessEvidence::default();
    verified.record(
        ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService),
        SideEffectConfinementEvidence::Verified(SideEffectConfinementProfileKind::ExternalCodex),
        true,
    );
    verified.record_error(&ProcessRunError::IoSetup {
        label: "codex version preflight".to_string(),
        command: "codex --version".to_string(),
        source: std::io::Error::other("injected later unverified I/O failure"),
    });
    assert!(verified
        .process_tree
        .is_some_and(|process_tree| !process_tree.is_verified_empty()));
    assert!(verified
        .side_effects
        .is_some_and(|side_effects| !side_effects.is_verified()));

    let mut safely_verified = EnvironmentPreflightProcessEvidence::default();
    safely_verified.record(
        ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService),
        SideEffectConfinementEvidence::Verified(SideEffectConfinementProfileKind::ExternalCodex),
        true,
    );
    let command = ExternalAgentCommand::codex(
        "codex",
        ".",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    let mut report = failed_external_run(
        &command,
        Instant::now(),
        vec!["codex".to_string(), "--version".to_string()],
        false,
        "credential missing".to_string(),
    );
    retain_environment_preflight_process_evidence(&mut report, &safely_verified);
    record_environment_failure(
        &mut report,
        EnvironmentFailureCategory::MissingCredential,
        Some(EnvironmentRequirement::credential(
            EnvironmentCredential::OpenAiApiKey,
        )),
        "required credential source is absent".to_string(),
    );
    assert!(report.environment_preflight_quiescence_verified());
}

#[test]
fn explicit_custom_environment_never_receives_provider_credentials() {
    let environment = allowed_env(
        ExternalAgentInvocation::CodexSupervisor,
        ExternalProgramTrust::ExplicitCustom,
        false,
    );
    for name in ["OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN"] {
        assert!(
            !environment.contains_key(name),
            "custom environment exposed {name}"
        );
    }
}

#[test]
fn explicit_custom_cannot_construct_provider_network_profile() {
    let spec = ExternalAgentCommand::codex(
        "/tmp/custom-codex",
        "/tmp",
        "/tmp/prompt",
        "/tmp/log",
        "/tmp/report",
        Duration::from_secs(1),
    );
    let error = external_side_effect_profile(
        &spec,
        Path::new("/tmp/custom-codex"),
        ExternalProgramTrust::ExplicitCustom,
        &ProtectedWorktreeControls::default(),
    )
    .expect_err("custom program must not receive provider-network authority");
    assert!(error.to_string().contains("trusted system Codex"));
}

#[test]
fn mandatory_controls_must_exist_while_policy_files_remain_optional() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let temp_root = fs::canonicalize(temp.path())?;
    for missing in [".git", ".mars", ".mars-cache", ".codex", ".agents"] {
        let workspace = temp.path().join(missing.trim_start_matches('.'));
        create_control_path_fixture(&workspace)?;
        let control = workspace.join(missing);
        let metadata = fs::symlink_metadata(&control)?;
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        let control = fs::canonicalize(control)?;
        assert!(control.starts_with(&temp_root) && control != temp_root);
        fs::remove_dir_all(control)?;

        let error = protected_worktree_controls_for(&workspace, &[])
            .expect_err("missing mandatory control must fail closed");
        let message = error.to_string();
        assert!(message.contains(missing), "unexpected error: {message}");
        assert!(!message.contains(&workspace.display().to_string()));
        assert!(message.len() < 256);
    }

    let workspace = temp.path().join("optional-policy-files");
    create_control_path_fixture(&workspace)?;
    let controls = protected_worktree_controls_for(&workspace, &[])?;
    assert!(controls.iter().all(|control| {
        !POLICY_CONTROL_FILES
            .iter()
            .any(|policy| control.relative() == Path::new(policy))
    }));
    Ok(())
}

fn parent_auditor_hidden_output_fixture() -> Result<(tempfile::TempDir, ExternalAgentCommand)> {
    let temp = tempfile::tempdir()?;
    let repo = temp.path().join("repo");
    let workspace = temp.path().join("mars-review-lens-fixture");
    let output =
        repo.join(".mars/o2/runs/qual-1085-v6/incoming-assignment-0000-auditor/lens-0.json");
    let mut command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        output,
        Duration::from_secs(1),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly)
    .with_agent_lifecycle(&repo, "auditor", "qual-1085-v6", "assignment-0000-auditor")
    .with_hidden_root(&repo)
    .with_hidden_root(repo.join(".mars/worktrees/assignment-0000"));
    command.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::ParentAuditor);
    Ok((temp, command))
}

#[test]
fn parent_auditor_hidden_incoming_requires_readonly_matching_launch_identity() -> Result<()> {
    let (_temp, command) = parent_auditor_hidden_output_fixture()?;
    let controls = ProtectedWorktreeControls::default();
    let run = command.hidden_roots[0].join(".mars/o2/runs/qual-1085-v6");
    for name in ["incoming", "incoming-assignment-0000-auditor"] {
        let mut command = command.clone();
        command.output_last_message = run.join(name).join("lens-0.json");
        validate_artifact_parent_disjoint(&command, &controls)?;
        for variant in [
            "assignment-child",
            "no-kind",
            "writable",
            "no-lifecycle",
            "wrong-run",
        ] {
            let mut changed = command.clone();
            match variant {
                "assignment-child" => {
                    changed.assignment_process_launch_kind =
                        Some(AssignmentProcessLaunchKind::AssignmentChild);
                }
                "no-kind" => changed.assignment_process_launch_kind = None,
                "writable" => changed.workspace_access = WorkspaceAccess::ReadWrite,
                "no-lifecycle" => changed.agent_lifecycle = None,
                "wrong-run" => {
                    changed.agent_lifecycle.as_mut().unwrap().run_id = "other-run".into()
                }
                _ => unreachable!(),
            }
            let error = validate_artifact_parent_disjoint(&changed, &controls).expect_err(variant);
            assert_eq!(
                error.to_string(),
                "external-agent output parent overlaps a hidden control-state root",
                "{name}: {variant}"
            );
        }
    }
    Ok(())
}

#[test]
fn parent_auditor_hidden_incoming_requires_canonical_run_and_scratch_layout() -> Result<()> {
    let (_temp, command) = parent_auditor_hidden_output_fixture()?;
    let repo = &command.hidden_roots[0];
    let controls = ProtectedWorktreeControls::default();
    let run = repo.join(".mars/o2/runs/qual-1085-v6");
    for name in [
        "incoming",
        "incoming-assignment-0000-auditor",
        "incoming-assignment-12345-auditor",
    ] {
        let mut changed = command.clone();
        changed.output_last_message = run.join(name).join("lens-0.json");
        validate_artifact_parent_disjoint(&changed, &controls)?;
    }
    for name in [
        "incoming-other",
        "incoming-auditor",
        "incoming/nested",
        "incoming-assignment-0000-attempt-01",
        "incoming-assignment-123-auditor",
        "incoming-assignment-0000-auditor-extra",
        "incoming-assignment--auditor",
        "incoming-assignment-000a-auditor",
        "incoming-assignment-１２３４-auditor",
        "reports",
        "src",
        "incoming-assignment-0000-auditor/nested",
    ] {
        let mut changed = command.clone();
        changed.output_last_message = run.join(name).join("lens-0.json");
        assert!(
            validate_artifact_parent_disjoint(&changed, &controls).is_err(),
            "{name}"
        );
    }
    for relative in [
        ".mars/o2/runs/qual-1085-v6",
        "o2/runs/qual-1085-v6/incoming-assignment-0000-auditor",
        ".mars/consult/runs/qual-1085-v6/incoming-assignment-0000-auditor",
        ".mars/o2/runs/qual-1085-v6/extra/incoming-assignment-0000-auditor",
        ".mars/o2/runs/qual-1085-v6/../incoming-assignment-0000-auditor",
        ".mars/o2/runs/qual-1085-v6/extra/incoming",
        ".mars/o2/qual-1085-v6/incoming",
    ] {
        let mut changed = command.clone();
        changed.output_last_message = repo.join(relative).join("lens-0.json");
        assert!(
            validate_artifact_parent_disjoint(&changed, &controls).is_err(),
            "{relative}"
        );
    }
    for run_id in ["invalid run", " qual-1085-v6 "] {
        let mut changed = command.clone();
        changed.agent_lifecycle.as_mut().unwrap().run_id = run_id.into();
        changed.output_last_message = repo
            .join(".mars/o2/runs")
            .join(run_id)
            .join("incoming-assignment-0000-auditor/lens-0.json");
        assert!(
            validate_artifact_parent_disjoint(&changed, &controls).is_err(),
            "{run_id}"
        );
    }
    let mut changed = command.clone();
    changed
        .hidden_roots
        .push(required_parent(&command.output_last_message)?.to_path_buf());
    assert!(validate_artifact_parent_disjoint(&changed, &controls).is_err());
    Ok(())
}

#[test]
fn parent_auditor_hidden_incoming_never_exempts_external_control_state() -> Result<()> {
    let (_temp, command) = parent_auditor_hidden_output_fixture()?;
    let run = command.hidden_roots[0].join(".mars/o2/runs/qual-1085-v6");
    for name in ["incoming", "incoming-assignment-0000-auditor"] {
        let mut command = command.clone();
        command.output_last_message = run.join(name).join("lens-0.json");
        let parent = required_parent(&command.output_last_message)?;
        for hidden in [
            &command.hidden_roots[0],
            &parent.to_path_buf(),
            &parent.join("nested"),
        ] {
            let controls = ProtectedWorktreeControls {
                control_hidden_roots: vec![hidden.clone()],
                ..ProtectedWorktreeControls::default()
            };
            let error = validate_artifact_parent_disjoint(&command, &controls).expect_err(
                "external control-state overlap must never receive the auditor exception",
            );
            assert_eq!(
                error.to_string(),
                "external-agent output parent overlaps a hidden control-state root"
            );
        }
    }
    Ok(())
}

#[test]
fn staged_artifact_root_rejects_all_hidden_root_overlaps() -> Result<()> {
    let (temp, command) = parent_auditor_hidden_output_fixture()?;
    let controls = ProtectedWorktreeControls::default();
    let staged = temp.path().join("runtime/.mars-external-output-fixture");
    assert_eq!(
        validate_staged_artifact_root_disjoint(&command, &controls, &staged)?,
        staged
    );
    // Even the designated incoming exception applies only to the parent destination.
    assert!(validate_staged_artifact_root_disjoint(
        &command,
        &controls,
        required_parent(&command.output_last_message)?
    )
    .is_err());
    for hidden in [
        staged.clone(),
        staged.join("nested"),
        temp.path().join("runtime"),
    ] {
        let mut changed = command.clone();
        changed.hidden_roots.push(hidden.clone());
        let control_state = ProtectedWorktreeControls {
            control_hidden_roots: vec![hidden],
            ..ProtectedWorktreeControls::default()
        };
        for (spec, controls) in [(&changed, &controls), (&command, &control_state)] {
            let error = validate_staged_artifact_root_disjoint(spec, controls, &staged)
                .expect_err("staged writable overlap must fail closed in either direction");
            assert_eq!(
                error.to_string(),
                "staged external-agent writable root overlaps a hidden control-state root"
            );
        }
    }
    for invalid in [PathBuf::from("relative/staging"), staged.join("../alias")] {
        assert!(validate_staged_artifact_root_disjoint(&command, &controls, &invalid).is_err());
    }
    let mut changed = command;
    changed.hidden_roots.push(PathBuf::from("relative/hidden"));
    assert!(validate_staged_artifact_root_disjoint(&changed, &controls, &staged).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn staged_artifact_root_reservation_fixture(
) -> Result<(tempfile::TempDir, ExternalAgentCommand, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    // The fixture root also serves as the parent of the reserved output and event log.
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
    let workspace = temp.path().join("workspace");
    let runtime = temp.path().join("runtime");
    let state = temp.path().join("state");
    for path in [&workspace, &runtime, &state] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let config = temp.path().join("machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1, "state_root": state,
            "roots": [{"id": "runtime", "path": runtime,
                       "protected_paths": [], "quarantine_grace_seconds": 60}]
        }))?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let mut command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        temp.path().join("events.jsonl"),
        temp.path().join("output.json"),
        Duration::from_secs(1),
    );
    command.machine_global_retention = Some(ExternalMachineGlobalRetentionBinding {
        config,
        root_id: "runtime".into(),
        owner: "staging-test".into(),
        correction_correlation_id: "staging-validation".into(),
    });
    Ok((temp, command, runtime))
}

#[cfg(target_os = "linux")]
#[test]
fn staged_artifact_root_rejection_rolls_back_bound_and_unbound_reservations() -> Result<()> {
    for bound in [false, true] {
        for control_hidden in [false, true] {
            let (_temp, mut command, runtime) = staged_artifact_root_reservation_fixture()?;
            let mut controls = ProtectedWorktreeControls::default();
            if control_hidden {
                controls.control_hidden_roots.push(runtime.clone());
            } else {
                command.hidden_roots.push(runtime.clone());
            }
            for _ in 0..3 {
                let mut staging = ExternalOutputStaging::create_under_with_retention(
                    &runtime,
                    &command.cwd,
                    bound.then(|| command.machine_global_retention.clone().unwrap()),
                )?;
                let root = staging.root_path().to_path_buf();
                let leaf = staging.path()?.to_path_buf();
                let error = staging
                    .validate_artifact_root(&command, &controls)
                    .expect_err("hidden staging root must fail before launch");
                assert_eq!(
                    error.to_string(),
                    "staged external-agent writable root overlaps a hidden control-state root"
                );
                assert!(staging.cleanup_completed);
                assert!(!leaf.exists());
                assert!(!root.exists());
                drop(staging);
                assert_eq!(fs::read_dir(&runtime)?.count(), 0);
            }
            if bound {
                let store = MachineGlobalStore::open_config(
                    &command.machine_global_retention.as_ref().unwrap().config,
                )?;
                assert!(store.status()?.retention_operations.is_empty());
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn gemini_staged_artifact_root_rejection_allows_same_output_path_retry() -> Result<()> {
    for control_hidden in [false, true] {
        let (_temp, command, runtime) = staged_artifact_root_reservation_fixture()?;
        let mut command = command.with_runtime_adapter(
            RuntimeId::GeminiCli,
            RuntimeAdapterConfig::defaults(RuntimeId::GeminiCli),
        );
        assert!(command.uses_gemini_bridge());
        let output_path = command.output_last_message.clone();
        let mut controls = ProtectedWorktreeControls::default();
        if control_hidden {
            controls.control_hidden_roots.push(runtime.clone());
        } else {
            command.hidden_roots.push(runtime.clone());
        }
        for _ in 0..3 {
            let error = gemini_bridge::prepare_output_staging_and_reservation(&command, &controls)
                .err()
                .context("Gemini must reject a hidden output staging root")?;
            assert_eq!(
                error.to_string(),
                "staged external-agent writable root overlaps a hidden control-state root"
            );
            assert!(!output_path.exists());
            assert_eq!(fs::read_dir(&runtime)?.count(), 0);
        }
        command.hidden_roots.clear();
        controls.control_hidden_roots.clear();
        let (mut staging, reservation) =
            gemini_bridge::prepare_output_staging_and_reservation(&command, &controls)?;
        assert_eq!(reservation.path(), output_path);
        assert!(output_path.exists());
        reservation.remove()?;
        staging.rollback_unused()?;
        assert!(!output_path.exists());
        assert_eq!(fs::read_dir(&runtime)?.count(), 0);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn gemini_staged_artifact_root_rolls_back_when_final_output_is_reserved() -> Result<()> {
    let (_temp, command, runtime) = staged_artifact_root_reservation_fixture()?;
    let controls = ProtectedWorktreeControls::default();
    let mut existing = reserve_external_output(&command.output_last_message)?;
    existing.write_bytes_atomic(b"existing output", OUTPUT_TEE_LIMIT_BYTES)?;
    for _ in 0..3 {
        assert!(
            gemini_bridge::prepare_output_staging_and_reservation(&command, &controls).is_err()
        );
        assert_eq!(
            existing.read_bounded(OUTPUT_TEE_LIMIT_BYTES)?,
            b"existing output"
        );
        assert_eq!(fs::read_dir(&runtime)?.count(), 0);
    }
    existing.remove()?;
    let (mut staging, reservation) =
        gemini_bridge::prepare_output_staging_and_reservation(&command, &controls)?;
    reservation.remove()?;
    staging.rollback_unused()?;
    assert!(!command.output_last_message.exists());
    assert_eq!(fs::read_dir(&runtime)?.count(), 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn parent_auditor_hidden_incoming_uses_isolated_controls_and_disjoint_output_staging() -> Result<()>
{
    let (temp, mut command) = parent_auditor_hidden_output_fixture()?;
    create_mandatory_control_roots(&command.cwd)?;
    fs::create_dir_all(required_parent(&command.output_last_message)?)?;
    let controls = protected_worktree_controls(&command)?;
    assert_eq!(
        controls.writable_artifact_root.as_deref(),
        command.output_last_message.parent()
    );
    assert!(controls
        .iter()
        .any(|control| control.absolute == command.cwd.join(".mars")));
    assert!(!controls
        .iter()
        .any(|control| control.absolute == command.hidden_roots[0].join(".mars")));
    let runtime = temp.path().join("runtime");
    fs::create_dir(&runtime)?;
    let staging = ExternalOutputStaging::create_under(&runtime, &command.cwd)?;
    validate_staged_artifact_root_disjoint(&command, &controls, staging.root_path())?;

    // The hidden-root exception never relaxes an actual workspace .mars control.
    command.cwd = command.hidden_roots[0].clone();
    create_mandatory_control_roots(&command.cwd)?;
    let error = protected_worktree_controls(&command)
        .expect_err("workspace .mars must remain protected even for a parent auditor");
    assert_eq!(
        error.to_string(),
        "external-agent output parent overlaps a protected worktree control"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn artifact_parent_allows_only_designated_mars_incoming_layouts() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    fs::write(workspace.join(".cursorignore"), "ignored\n")?;
    let incoming = workspace.join("incoming");
    fs::create_dir(&incoming)?;

    let rejected_outputs = [
        workspace.join(".git/report.json"),
        workspace.join(".git/nested/report.json"),
        workspace.join(".mars/report.json"),
        workspace.join(".mars/state/report.json"),
        workspace.join(".mars/control/report.json"),
        workspace.join(".mars/consult/report.json"),
        workspace.join(".mars/consult/runs/report.json"),
        workspace.join(".mars/consult/runs/test/report.json"),
        workspace.join(".mars/consult/runs/test/capture/report.json"),
        workspace.join(".mars/consult/runs/test/incoming-extra/report.json"),
        workspace.join(".mars/consult/runs/test/incoming/nested/report.json"),
        workspace.join(".mars/consult/runs/invalid run/incoming/report.json"),
        workspace.join(".mars/o2/runs/test/incoming/report.json"),
        workspace.join(".mars/o2/runs/test/capture/report.json"),
        workspace.join(".mars/o2/runs/test/incoming-assignment-1-attempt-01/report.json"),
        workspace.join(".mars/o2/runs/test/incoming-assignment-0001-attempt-1/report.json"),
        workspace.join(".mars/o2/runs/test/incoming-assignment-0001-worker/report.json"),
        workspace.join(".mars/autopilot/runs/test/incoming/report.json"),
        workspace.join(".mars-cache/report.json"),
        workspace.join(".mars-cache/nested/report.json"),
        workspace.join(".codex/report.json"),
        workspace.join(".codex/nested/report.json"),
        workspace.join(".agents/report.json"),
        workspace.join(".agents/docs/report.json"),
        workspace.join(".cursorignore/report.json"),
        workspace.join("report.json"),
    ];
    for output in &rejected_outputs {
        let parent = output.parent().context("rejected output parent")?;
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }

    for output in rejected_outputs {
        let command = ExternalAgentCommand::codex_read_only_consultant(
            "codex",
            &workspace,
            workspace.join("prompt.md"),
            workspace.join("events.jsonl"),
            output,
            Duration::from_secs(1),
        );
        let error = protected_worktree_controls(&command)
            .expect_err("protected artifact overlap must fail closed");
        let message = error.to_string();
        assert_eq!(
            message,
            "external-agent output parent overlaps a protected worktree control"
        );
        assert!(!message.contains(&workspace.display().to_string()));
    }

    let mars_incoming = workspace.join(".mars/consult/runs/test/incoming");
    fs::create_dir_all(&mars_incoming)?;
    let supervisor_command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        mars_incoming.join("report.json"),
        Duration::from_secs(1),
    );
    let error = protected_worktree_controls(&supervisor_command)
        .expect_err("supervisor invocation must not receive the consult carve-out");
    assert_eq!(
        error.to_string(),
        "external-agent output parent overlaps a protected worktree control"
    );

    let command = ExternalAgentCommand::codex_read_only_consultant(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        mars_incoming.join("report.json"),
        Duration::from_secs(1),
    );
    let controls = protected_worktree_controls(&command)?;
    assert_eq!(
        controls.writable_artifact_root.as_deref(),
        Some(mars_incoming.as_path())
    );
    assert!(controls
        .read_only_roots
        .iter()
        .any(|control| control.relative() == Path::new(".mars")));
    let profile = external_side_effect_profile(
        &command,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected external Codex profile");
    };
    assert_eq!(profile.writable_artifact_roots(), &[mars_incoming]);

    let command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    );
    let controls = protected_worktree_controls(&command)?;
    let permissions = codex_filesystem_permissions(&command, &controls);
    assert!(permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(incoming.to_str().context("UTF-8 incoming path")?)
    )));
    let profile = external_side_effect_profile(
        &command,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected external Codex profile");
    };
    assert_eq!(profile.writable_artifact_roots(), &[incoming]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn protected_worktree_controls_use_exact_descendant_exceptions() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = create_linked_control_roots(temp.path())?;
    fs::create_dir(workspace.join(".agents/docs"))?;
    fs::write(workspace.join(".agents/docs/worker.md"), "worker policy\n")?;
    for file in POLICY_CONTROL_FILES {
        fs::write(workspace.join(file), "protected\n")?;
    }
    let command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        workspace.join("incoming/report.json"),
        Duration::from_secs(1),
    )
    .with_worktree_control_exception(".agents/docs/worker.md");
    fs::create_dir(workspace.join("incoming"))?;

    let controls = protected_worktree_controls(&command)?;
    let roots = controls
        .read_only_roots
        .iter()
        .map(ProtectedWorktreeControl::relative)
        .collect::<BTreeSet<_>>();
    let files = controls
        .read_only_files
        .iter()
        .map(ProtectedWorktreeControl::relative)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        roots,
        BTreeSet::from([
            Path::new(".agents"),
            Path::new(".codex"),
            Path::new(".mars"),
            Path::new(".mars-cache"),
        ])
    );
    assert_eq!(
        files,
        BTreeSet::from([
            Path::new(".codexignore"),
            Path::new(".cursorignore"),
            Path::new(".cursorindexingignore"),
            Path::new(".dockerignore"),
            Path::new(".git"),
            Path::new(".gitattributes"),
            Path::new(".gitignore"),
            Path::new(".ignore"),
            Path::new(".rgignore"),
            Path::new("AGENTS.md"),
            Path::new("CLAUDE.md"),
        ])
    );
    assert_eq!(
        controls
            .read_write_files
            .iter()
            .map(ProtectedWorktreeControl::relative)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([Path::new(".agents/docs/worker.md")])
    );

    let profile = external_side_effect_profile(
        &command,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected external Codex profile");
    };
    assert!(profile
        .visible_read_only_roots()
        .contains(&workspace.join(".mars-cache")));
    assert!(profile
        .visible_read_only_roots()
        .contains(&workspace.join(".agents")));
    assert_eq!(
        profile.visible_read_write_files(),
        &[workspace.join(".agents/docs/worker.md")]
    );
    assert!(!profile
        .visible_read_write_roots()
        .contains(&workspace.join(".agents")));
    assert!(!profile
        .visible_read_write_files()
        .contains(&workspace.join(".agents")));
    Ok(())
}

#[test]
fn absent_exact_policy_exceptions_materialize_only_regular_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_control_path_fixture(&workspace)?;
    fs::create_dir_all(workspace.join(".agents/docs"))?;
    let exceptions = [
        normalized_relative_test_path(".agents/docs/new-policy.md"),
        PathBuf::from(".gitignore"),
        PathBuf::from("AGENTS.md"),
    ];

    let controls = protected_worktree_controls_for(&workspace, &exceptions)?;

    assert!(controls.read_write_roots.is_empty());
    assert_eq!(
        controls
            .read_write_files
            .iter()
            .map(|control| control.relative().to_path_buf())
            .collect::<BTreeSet<_>>(),
        exceptions.iter().cloned().collect()
    );
    for relative in &exceptions {
        let metadata = fs::symlink_metadata(workspace.join(relative))?;
        assert!(metadata.is_file(), "{} was not a file", relative.display());
        assert!(!metadata.file_type().is_symlink());
        assert_eq!(metadata.len(), 0);
    }
    #[cfg(unix)]
    assert!(controls
        .read_write_files
        .iter()
        .all(|control| control.held_file.is_some()));

    let repeated = protected_worktree_controls_for(&workspace, &exceptions)?;
    assert_eq!(
        repeated
            .read_write_files
            .iter()
            .map(|control| control.relative().to_path_buf())
            .collect::<BTreeSet<_>>(),
        exceptions.iter().cloned().collect()
    );
    #[cfg(unix)]
    assert!(repeated
        .read_write_files
        .iter()
        .all(|control| control.held_file.is_some()));
    Ok(())
}

#[test]
fn absent_policy_exception_rejects_raced_existing_file() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_control_path_fixture(&workspace)?;
    fs::create_dir_all(workspace.join(".agents/docs"))?;
    let relative = normalized_relative_test_path(".agents/docs/raced-policy.md");
    let target = validate_control_exception_target(&workspace, &relative)?;
    assert_eq!(target.kind, ControlExceptionKind::AbsentRegularFile);
    fs::write(workspace.join(&relative), "raced file\n")?;

    let mut controls = ProtectedWorktreeControls::default();
    let error = collect_control_exception(&workspace, &relative, target, &mut controls)
        .expect_err("EEXIST race must fail closed");
    assert!(error
        .to_string()
        .contains("failed to materialize exact worktree control exception"));
    assert!(controls.read_write_files.is_empty());
    assert!(controls.read_write_roots.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn preexisting_policy_file_capability_rejects_replacement_after_classification() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    fs::create_dir_all(workspace.join(".agents/docs"))?;
    let incoming = workspace.join("incoming");
    fs::create_dir(&incoming)?;
    let relative = PathBuf::from(".agents/docs/existing-policy.md");
    let exception = workspace.join(&relative);
    fs::write(&exception, "original policy\n")?;
    let command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    )
    .with_worktree_control_exception(&relative);

    let controls = protected_worktree_controls(&command)?;
    assert!(controls
        .read_write_files
        .iter()
        .all(|control| control.held_file.is_some()));

    fs::rename(&exception, workspace.join("classified-policy.md"))?;
    fs::write(&exception, "replacement policy\n")?;

    let error = external_side_effect_profile(
        &command,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )
    .expect_err("replacement must not inherit the held writable capability");
    assert!(
        error
            .to_string()
            .contains("held worktree control changed before sandbox admission"),
        "unexpected replacement rejection: {error:#}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn materialized_policy_exception_rejects_post_create_hardlink_and_replacement() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    fs::create_dir_all(workspace.join(".agents/docs"))?;

    let linked_relative = PathBuf::from(".agents/docs/linked-policy.md");
    let linked_path = workspace.join(&linked_relative);
    let alias = workspace.join(".agents/docs/linked-policy-alias.md");
    let error = materialize_control_exception_file_with_hook(&workspace, &linked_relative, || {
        fs::hard_link(&linked_path, &alias)
    })
    .expect_err("post-create hard link must fail closed");
    assert!(error.to_string().contains("single-link"));

    let replaced_relative = PathBuf::from(".agents/docs/replaced-policy.md");
    let replaced_path = workspace.join(&replaced_relative);
    let attacker = workspace.join(".agents/docs/replacement.md");
    fs::write(&attacker, "replacement\n")?;
    fs::set_permissions(&attacker, fs::Permissions::from_mode(0o600))?;
    let error =
        materialize_control_exception_file_with_hook(&workspace, &replaced_relative, || {
            fs::rename(&attacker, &replaced_path)
        })
        .expect_err("post-create replacement must fail closed");
    assert!(error.to_string().contains("single-link"));
    assert_eq!(fs::read_to_string(replaced_path)?, "replacement\n");
    Ok(())
}

#[cfg(unix)]
#[test]
fn replaced_materialized_policy_file_is_rejected_before_outer_exception() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    fs::create_dir_all(workspace.join(".agents/docs"))?;
    let incoming = workspace.join("incoming");
    fs::create_dir(&incoming)?;
    let relative = PathBuf::from(".agents/docs/new-policy.md");
    let exception = workspace.join(&relative);
    let command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    )
    .with_worktree_control_exception(&relative);
    let controls = protected_worktree_controls(&command)?;
    let accepted = external_side_effect_profile(
        &command,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(accepted) = accepted else {
        bail!("expected external Codex profile");
    };
    assert_eq!(
        accepted.visible_read_write_files(),
        std::slice::from_ref(&exception)
    );

    fs::remove_file(&exception)?;
    fs::write(&exception, "replacement\n")?;
    fs::set_permissions(&exception, fs::Permissions::from_mode(0o600))?;

    let error = external_side_effect_profile(
        &command,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )
    .expect_err("replacement must fail before exact outer exception admission");
    assert!(error
        .to_string()
        .contains("held worktree control changed before sandbox admission"));
    Ok(())
}

#[test]
fn absent_policy_exception_rejects_missing_and_nondirectory_parents() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_control_path_fixture(&workspace)?;
    fs::write(workspace.join(".agents/not-a-directory"), "policy\n")?;

    for relative in [
        normalized_relative_test_path(".agents/missing/new-policy.md"),
        normalized_relative_test_path(".agents/not-a-directory/new-policy.md"),
    ] {
        let error = protected_worktree_controls_for(&workspace, std::slice::from_ref(&relative))
            .expect_err("unsafe parent chain must fail closed");
        assert!(
            error.to_string().contains("parent chain"),
            "unexpected error for {}: {error}",
            relative.display()
        );
        assert!(!workspace.join(relative).exists());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn absent_policy_exception_rejects_symlinked_parent_and_workspace() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let outside = temp.path().join("outside");
    create_mandatory_control_roots(&workspace)?;
    fs::create_dir(&outside)?;
    symlink(&outside, workspace.join(".agents/link"))?;

    let relative = PathBuf::from(".agents/link/new-policy.md");
    let error = protected_worktree_controls_for(&workspace, &[relative])
        .expect_err("symlinked parent must fail closed");
    assert!(error.to_string().contains("symlink"));
    assert!(!outside.join("new-policy.md").exists());

    let workspace_alias = temp.path().join("workspace-alias");
    symlink(&workspace, &workspace_alias)?;
    let error = protected_worktree_controls_for(&workspace_alias, &[PathBuf::from(".gitignore")])
        .expect_err("symlinked workspace must fail closed");
    assert!(error.to_string().contains("non-symlink directory"));
    assert!(!workspace.join(".gitignore").exists());
    Ok(())
}

#[test]
fn control_exceptions_reject_invalid_permanent_symlink_and_ambiguous_paths() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_control_path_fixture(&workspace)?;
    fs::create_dir(workspace.join(".agents/docs"))?;
    fs::write(workspace.join(".agents/docs/policy.md"), "policy\n")?;
    fs::write(workspace.join(".gitignore"), "target\n")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        workspace.join(".agents/docs"),
        workspace.join(".agents/link"),
    )?;

    for paths in [
        vec![PathBuf::from("/absolute")],
        vec![PathBuf::from("../AGENTS.md")],
        vec![PathBuf::from(".")],
        vec![PathBuf::from("src")],
        vec![PathBuf::from(".git")],
        vec![PathBuf::from(".mars")],
        vec![PathBuf::from(".mars-cache")],
        vec![PathBuf::from(".codex")],
        vec![PathBuf::from(".agents")],
        #[cfg(unix)]
        vec![PathBuf::from(".agents/link")],
        vec![
            normalized_relative_test_path(".agents/docs"),
            normalized_relative_test_path(".agents/docs/policy.md"),
        ],
    ] {
        assert!(
            protected_worktree_controls_for(&workspace, &paths).is_err(),
            "invalid exception set was accepted: {paths:?}"
        );
    }
    Ok(())
}

#[test]
fn retained_runtime_roots_are_read_only_and_cannot_be_excepted() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_control_path_fixture(&workspace)?;
    let clean = protected_worktree_controls_for(&workspace, &[])?;

    for root in [".maco", ".maco-cache"] {
        assert!(!clean
            .iter()
            .any(|control| control.relative() == Path::new(root)));
        fs::create_dir(workspace.join(root))?;
        let descendant = format!("{root}/state.json");
        fs::write(workspace.join(&descendant), "{}\n")?;

        let controls = protected_worktree_controls_for(&workspace, &[])?;
        assert!(controls.read_only_roots.iter().any(|control| {
            control.relative() == Path::new(root)
                && control.retryability() == SandboxDenialRetryability::NotRetryable
        }));
        for path in [root, descendant.as_str()] {
            let error =
                protected_worktree_controls_for(&workspace, &[normalized_relative_test_path(path)])
                    .expect_err("retained controls must reject declared write exceptions");
            assert!(error.to_string().contains("permanently read-only"));
            assert_eq!(
                validate_sandbox_denial_path(Path::new(path)),
                Ok(SandboxDenialRetryability::NotRetryable)
            );
        }
    }
    for path in [".maco-cache-docs/state.json", "src/.maco/state.json"] {
        assert!(validate_sandbox_denial_path(Path::new(path)).is_err());
    }
    Ok(())
}

#[test]
fn policy_controls_include_non_git_ignores_and_construct_deterministically() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_control_path_fixture(&workspace)?;
    fs::create_dir_all(workspace.join(".agents/docs"))?;
    fs::write(workspace.join(".agents/docs/policy.md"), "policy\n")?;
    fs::write(workspace.join(".cursorignore"), "ignored\n")?;
    fs::write(workspace.join(".rgignore"), "ignored\n")?;

    let forward = protected_worktree_controls_for(
        &workspace,
        &[
            normalized_relative_test_path(".agents/docs/policy.md"),
            PathBuf::from(".cursorignore"),
        ],
    )?;
    let reverse = protected_worktree_controls_for(
        &workspace,
        &[
            PathBuf::from(".cursorignore"),
            normalized_relative_test_path(".agents/docs/policy.md"),
        ],
    )?;

    assert_eq!(forward, reverse);
    assert_eq!(
        forward
            .read_only_files
            .iter()
            .map(ProtectedWorktreeControl::relative)
            .collect::<Vec<_>>(),
        vec![Path::new(".rgignore")]
    );
    assert_eq!(
        forward
            .read_write_files
            .iter()
            .map(ProtectedWorktreeControl::relative)
            .collect::<Vec<_>>(),
        vec![
            Path::new(".agents/docs/policy.md"),
            Path::new(".cursorignore")
        ]
    );
    Ok(())
}

#[test]
fn structured_failed_command_denials_are_typed_deduplicated_and_redacted() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_control_path_fixture(&workspace)?;
    fs::write(workspace.join("AGENTS.md"), "policy\n")?;
    fs::create_dir(workspace.join("incoming"))?;
    let command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        workspace.join("incoming/report.json"),
        Duration::from_secs(1),
    );
    let controls = protected_worktree_controls_for(&command.cwd, &[])?;
    let absolute = workspace.join("AGENTS.md");
    let event = serde_json::json!({
        "type": "item.completed",
        "item": {
            "id": "item-1",
            "type": "command_execution",
            "command": format!("touch '{}'", absolute.display()),
            "aggregated_output": format!("touch: cannot touch '{}': Read-only file system", absolute.display()),
            "exit_code": 1,
            "status": "failed"
        }
    });
    let jsonl = format!("{event}\n{event}\n");
    let denials = sandbox_denials_from_codex_jsonl(&controls, jsonl.as_bytes());
    assert_eq!(
        denials,
        vec![SandboxDenialEvidence {
            boundary: SandboxDenialBoundary::InnerCodex,
            policy_id: INNER_CODEX_POLICY_ID.to_string(),
            operation: SandboxDeniedOperation::Write,
            path: Some(PathBuf::from("AGENTS.md")),
            retryability: SandboxDenialRetryability::RequiresDeclaredException,
        }]
    );
    let serialized = serde_json::to_string(&denials)?;
    assert!(!serialized.contains(&workspace.display().to_string()));

    for noise in [
            br#"{"type":"item.completed","item":{"id":"item-1","type":"agent_message","text":"AGENTS.md: permission denied"}}"#.as_slice(),
            br#"{"type":"item.completed","item":{"id":"item-1","type":"command_execution","command":"touch AGENTS.md","aggregated_output":"permission denied","exit_code":0,"status":"completed"}}"#.as_slice(),
            br#"arbitrary agent prose says AGENTS.md permission denied"#.as_slice(),
            br#"{"type":"item.completed","item":{"id":"item-1","type":"command_execution","command":"touch AGENTS.md.bak","aggregated_output":"permission denied","exit_code":1,"status":"failed"}}"#.as_slice(),
        ] {
            assert!(sandbox_denials_from_codex_jsonl(&controls, noise).is_empty());
        }
    Ok(())
}

#[test]
fn codex_inner_permissions_project_workspace_root_access_exactly() {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let controls = ProtectedWorktreeControls::default();

    for (access, permission) in [
        (WorkspaceAccess::ReadOnly, "read"),
        (WorkspaceAccess::ReadWrite, "write"),
    ] {
        let permissions =
            codex_filesystem_permissions(&command.clone().with_workspace_access(access), &controls);
        assert_eq!(
            permissions,
            format!(
                "permissions.mars_external_codex.filesystem={{\":minimal\"=\"read\",\":workspace_roots\"={{\".\"=\"{permission}\"}}}}"
            )
        );
    }
}

#[test]
fn codex_inner_permissions_keep_exact_reads_writes_and_toml_escaping() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = create_linked_control_roots(temp.path())?;
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let exception = normalized_relative_test_path(".agents/policy-portable.md");
    fs::write(workspace.join(&exception), "policy\n")?;
    fs::write(workspace.join(".gitattributes"), "* text=auto\n")?;
    fs::write(workspace.join(".cursorignore"), "ignored\n")?;
    fs::write(workspace.join(".codexignore"), "ignored\n")?;
    let command = ExternalAgentCommand::codex(
        "codex",
        &workspace,
        workspace.join("prompt.md"),
        workspace.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    )
    .with_worktree_control_exception(&exception);
    #[cfg(unix)]
    let controls = protected_worktree_controls(&command)?;
    // This assertion exercises TOML projection, not platform custody qualification.
    #[cfg(not(unix))]
    let controls = {
        let mut controls =
            protected_worktree_controls_for(&workspace, &command.worktree_control_exceptions)?;
        controls.writable_artifact_root =
            Some(validate_artifact_parent_disjoint(&command, &controls)?);
        controls
    };
    let permissions = codex_filesystem_permissions(&command, &controls);

    assert!(permissions.contains("\":minimal\"=\"read\""));
    assert!(permissions.contains("\":workspace_roots\"={\".\"=\"write\"}"));
    for path in [
        ".git",
        ".mars",
        ".mars-cache",
        ".codex",
        ".agents",
        ".gitattributes",
        ".cursorignore",
        ".codexignore",
    ] {
        let absolute = workspace.join(path);
        assert!(
            permissions.contains(&format!(
                "{}=\"read\"",
                toml_basic_string(absolute.to_str().context("UTF-8 control path")?)
            )),
            "missing exact read entry for {path}: {permissions}"
        );
    }
    assert!(permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(
            workspace
                .join(&exception)
                .to_str()
                .context("UTF-8 exception path")?
        )
    )));
    assert_eq!(
        toml_basic_string(".agents/policy\"quoted.md"),
        "\".agents/policy\\\"quoted.md\""
    );
    assert!(!permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(
            workspace
                .join(".agents")
                .to_str()
                .context("UTF-8 agents path")?
        )
    )));
    assert!(!permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(
            workspace
                .join(".mars-cache")
                .to_str()
                .context("UTF-8 cache path")?
        )
    )));
    assert!(permissions.contains(&format!(
        "{}=\"write\"",
        toml_basic_string(incoming.to_str().context("UTF-8 incoming path")?)
    )));
    Ok(())
}

#[test]
fn codex_command_execution_evidence_is_private_retained_and_not_forgeable_from_run_json(
) -> Result<()> {
    use codex_app_server::{
        AppServerOutcome, CommandExecutionEvidence, CommandExecutionObservation,
        CommandExecutionObservationIssue, CommandExecutionSnapshot, CommandExecutionStatus,
        TurnTerminalStatus,
    };

    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let mut report = refused_external_run_before_launch(&command, "test fixture".to_string());
    assert!(report.codex_command_execution_evidence().is_none());
    let snapshot = CommandExecutionSnapshot {
        command: "printf private-observed-command".to_string(),
        cwd: "/private-observed-cwd".to_string(),
        status: CommandExecutionStatus::InProgress,
        exit_code: None,
    };
    let evidence = CommandExecutionEvidence {
        thread_id: "thread-1".to_string(),
        turn_id: "turn-1".to_string(),
        turn_status: TurnTerminalStatus::Completed,
        observations: vec![
            CommandExecutionObservation::Complete {
                item_id: "command-1".to_string(),
                started: snapshot.clone(),
                completed: CommandExecutionSnapshot {
                    status: CommandExecutionStatus::Completed,
                    exit_code: Some(0),
                    ..snapshot
                },
            },
            CommandExecutionObservation::Incomplete {
                item_id: "command-2".to_string(),
                started: None,
                reason: CommandExecutionObservationIssue::MissingOrInvalidCompletedFields,
            },
        ],
    };
    let outcome = AppServerOutcome {
        protocol_error: None,
        budget_interruption: None,
        weekly_allowance_exhaustion: None,
        thread_id: evidence.thread_id.clone(),
        turn_id: evidence.turn_id.clone(),
        status: evidence.turn_status,
        resolved_model: "gpt-5.6-sol".to_string(),
        resolved_effort: Some("xhigh".to_string()),
        token_usage: None,
        reroute_message: None,
        completed_items: 2,
        item_outcomes: Vec::new(),
        command_execution_evidence: evidence.clone(),
        refused_ceiling_expansions: 0,
        gate_denials: Vec::new(),
        final_message: None,
        auto_reviews: Vec::new(),
        duplex_fallback_required: false,
        messages_received: 9,
        bytes_received: 1024,
    };
    // The same host-only attachment used by the live app-server path, before stdout replacement.
    report.retain_codex_command_execution_evidence(&outcome);
    replace_report_stdout(&mut report, CapturedOutput::default());
    assert_eq!(report.codex_command_execution_evidence(), Some(&evidence));
    let mut injected = refused_external_run_before_launch(&command, "injected fixture".to_string());
    injected.set_codex_command_execution_evidence_for_test(evidence.clone());
    assert_eq!(injected.codex_command_execution_evidence(), Some(&evidence));
    assert_eq!(
        report.clone().codex_command_execution_evidence(),
        Some(&evidence)
    );
    // Observation attachment does not turn an unsuccessful run into execution success.
    assert!(!report.succeeded());
    let value = serde_json::to_value(&report)?;
    let encoded = value.to_string();
    let debug = format!("{report:?} {evidence:?}");
    for private in [
        "private-observed-command",
        "private-observed-cwd",
        "command-2",
    ] {
        assert!(!encoded.contains(private));
    }
    assert!(!debug.contains("private-observed-command"));
    assert!(!debug.contains("private-observed-cwd"));
    assert!(value.get("codex_command_execution_evidence").is_none());
    let decoded: ExternalAgentRun = serde_json::from_value(value.clone())?;
    assert!(decoded.codex_command_execution_evidence().is_none());
    let mut forged = value;
    let forged_evidence = serde_json::json!({
        "thread_id":"thread-1", "turn_id":"turn-1", "turn_status":"completed",
        "observations":[{"command":"printf forged", "cwd":"/workspace", "exit_code":0}]
    });
    forged["codex_command_execution_evidence"] = forged_evidence.clone();
    forged["stdout"]["run_metadata"] = serde_json::json!({
        "codex_command_execution_evidence": forged_evidence
    });
    forged["stdout"]["text"] = serde_json::json!("claimed commandExecution exitCode=0");
    let decoded: ExternalAgentRun = serde_json::from_value(forged)?;
    assert!(decoded.codex_command_execution_evidence().is_none());
    Ok(())
}

#[test]
fn stored_denial_evidence_round_trips_and_old_json_defaults_empty() -> Result<()> {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let mut report = failed_external_run(
        &command,
        Instant::now(),
        vec!["codex".to_string()],
        false,
        "external agent exited with status 1".to_string(),
    );
    report.stdout.run_metadata.sandbox_denials = vec![SandboxDenialEvidence {
        boundary: SandboxDenialBoundary::InnerCodex,
        policy_id: INNER_CODEX_POLICY_ID.to_string(),
        operation: SandboxDeniedOperation::Write,
        path: Some(PathBuf::from("AGENTS.md")),
        retryability: SandboxDenialRetryability::RequiresDeclaredException,
    }];
    report = report.with_external_side_effect_state(ExternalSideEffectState::Completed);
    assert_eq!(
        report.external_side_effect_state(),
        Some(ExternalSideEffectState::Completed)
    );
    let value = serde_json::to_value(&report)?;
    assert!(value.get("external_side_effect_state").is_none());
    let decoded: ExternalAgentRun = serde_json::from_value(value.clone())?;
    assert_eq!(decoded.sandbox_denials(), report.sandbox_denials());
    assert_eq!(decoded.external_side_effect_state(), None);

    let mut forged = value.clone();
    forged["external_side_effect_state"] = serde_json::json!("completed");
    let forged_decoded: ExternalAgentRun = serde_json::from_value(forged)?;
    assert_eq!(forged_decoded.external_side_effect_state(), None);

    let mut old = value;
    old.as_object_mut()
        .context("run serialization must be an object")?
        .remove("sandbox_denials");
    let old_decoded: ExternalAgentRun = serde_json::from_value(old)?;
    assert!(old_decoded.sandbox_denials().is_empty());
    Ok(())
}

#[test]
fn sandbox_denial_deserialization_rejects_unsafe_or_unprotected_paths() {
    let oversized = format!(".agents/{}", "a".repeat(MAX_SANDBOX_DENIAL_PATH_BYTES));
    for path in [
        "/home/private/AGENTS.md",
        "",
        ".",
        "../AGENTS.md",
        "./AGENTS.md",
        ".agents/../AGENTS.md",
        ".agents/./policy.md",
        ".agents//policy.md",
        ".agents/policy.md/",
        ".agents\\policy.md",
        ".agents:policy.md",
        ".agents/\npolicy.md",
        "src/lib.rs",
        &oversized,
    ] {
        let value = serde_json::json!({
            "boundary": "inner_codex",
            "policy_id": INNER_CODEX_POLICY_ID,
            "operation": "write",
            "path": path,
            "retryability": "requires_declared_exception",
        });
        let error = serde_json::from_value::<SandboxDenialEvidence>(value)
            .expect_err("unsafe evidence path must be rejected");
        if !path.is_empty() {
            assert!(
                !error.to_string().contains(path),
                "rejection error leaked untrusted path {path:?}: {error}"
            );
        }
    }

    let boundary_path = format!(
        ".agents/{}",
        "a".repeat(MAX_SANDBOX_DENIAL_PATH_BYTES - ".agents/".len())
    );
    let boundary_value = serde_json::json!({
        "boundary": "inner_codex",
        "policy_id": INNER_CODEX_POLICY_ID,
        "operation": "write",
        "path": boundary_path,
        "retryability": "requires_declared_exception",
    });
    assert!(serde_json::from_value::<SandboxDenialEvidence>(boundary_value).is_ok());
}

#[cfg(unix)]
#[test]
fn sandbox_denial_serialization_rejects_non_utf8_paths_without_leaking_them() {
    use std::os::unix::ffi::OsStringExt;

    let evidence = SandboxDenialEvidence {
        boundary: SandboxDenialBoundary::InnerCodex,
        policy_id: INNER_CODEX_POLICY_ID.to_string(),
        operation: SandboxDeniedOperation::Write,
        path: Some(PathBuf::from(OsString::from_vec(vec![
            b'.', b'a', b'g', b'e', b'n', b't', b's', b'/', 0xff,
        ]))),
        retryability: SandboxDenialRetryability::RequiresDeclaredException,
    };
    let error = serde_json::to_value(evidence).expect_err("non-UTF8 evidence path must fail");
    assert!(!error.to_string().contains("/home/"));
    assert!(error.to_string().contains("valid UTF-8"));
}

#[test]
fn sandbox_denial_deserialization_enforces_stable_boundary_policy_shapes() {
    let valid_outer = serde_json::json!({
        "boundary": "outer_systemd",
        "policy_id": OUTER_SYSTEMD_POLICY_ID,
        "operation": "establish_boundary",
        "retryability": "not_retryable",
    });
    let valid_inner = serde_json::json!({
        "boundary": "inner_codex",
        "policy_id": INNER_CODEX_POLICY_ID,
        "operation": "write",
        "path": "AGENTS.md",
        "retryability": "requires_declared_exception",
    });
    assert!(serde_json::from_value::<SandboxDenialEvidence>(valid_outer.clone()).is_ok());
    assert!(serde_json::from_value::<SandboxDenialEvidence>(valid_inner.clone()).is_ok());

    let valid_inner_not_retryable = serde_json::json!({
        "boundary": "inner_codex",
        "policy_id": INNER_CODEX_POLICY_ID,
        "operation": "write",
        "path": ".git",
        "retryability": "not_retryable",
    });
    assert!(
        serde_json::from_value::<SandboxDenialEvidence>(valid_inner_not_retryable.clone()).is_ok()
    );

    for invalid in [
        {
            let mut value = valid_outer.clone();
            value["policy_id"] = serde_json::json!(INNER_CODEX_POLICY_ID);
            value
        },
        {
            let mut value = valid_outer.clone();
            value["operation"] = serde_json::json!("write");
            value
        },
        {
            let mut value = valid_outer.clone();
            value["path"] = serde_json::json!(".git");
            value
        },
        {
            let mut value = valid_outer.clone();
            value["retryability"] = serde_json::json!("requires_declared_exception");
            value
        },
        {
            let mut value = valid_inner.clone();
            value["policy_id"] = serde_json::json!(OUTER_SYSTEMD_POLICY_ID);
            value
        },
        {
            let mut value = valid_inner.clone();
            value["operation"] = serde_json::json!("establish_boundary");
            value
        },
        {
            let mut value = valid_inner.clone();
            value["retryability"] = serde_json::json!("sometimes_retryable");
            value
        },
        {
            let mut value = valid_inner.clone();
            value["retryability"] = serde_json::json!("not_retryable");
            value
        },
        {
            let mut value = valid_inner_not_retryable;
            value["retryability"] = serde_json::json!("requires_declared_exception");
            value
        },
        {
            let mut value = valid_outer.clone();
            value["unexpected"] = serde_json::json!(true);
            value
        },
        {
            let mut value = valid_inner.clone();
            value["unexpected"] = serde_json::json!(true);
            value
        },
        {
            let mut value = valid_inner;
            value
                .as_object_mut()
                .expect("evidence object")
                .remove("path");
            value
        },
    ] {
        assert!(
            serde_json::from_value::<SandboxDenialEvidence>(invalid).is_err(),
            "invalid boundary/policy evidence shape was accepted"
        );
    }
}

#[test]
fn sandbox_denial_serialization_rejects_retryability_mismatches_without_path_leaks() {
    for (path, retryability) in [
        (".git", SandboxDenialRetryability::RequiresDeclaredException),
        ("AGENTS.md", SandboxDenialRetryability::NotRetryable),
    ] {
        let evidence = SandboxDenialEvidence {
            boundary: SandboxDenialBoundary::InnerCodex,
            policy_id: INNER_CODEX_POLICY_ID.to_string(),
            operation: SandboxDeniedOperation::Write,
            path: Some(PathBuf::from(path)),
            retryability,
        };
        let error = serde_json::to_value(evidence)
            .expect_err("mismatched sandbox-denial retryability must not serialize");
        assert!(!error.to_string().contains(path));
    }
}

#[test]
fn sandbox_denial_run_wire_rejects_duplicates_and_bounds_then_sorts() -> Result<()> {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "/run/prompt.md",
        "/run/events.jsonl",
        "/run/report.json",
        Duration::from_secs(1),
    );
    let report = failed_external_run(
        &command,
        Instant::now(),
        vec!["codex".to_string()],
        false,
        "external agent exited with status 1".to_string(),
    );
    let base = serde_json::to_value(&report)?;
    let agents = serde_json::json!({
        "boundary": "inner_codex",
        "policy_id": INNER_CODEX_POLICY_ID,
        "operation": "write",
        "path": "AGENTS.md",
        "retryability": "requires_declared_exception",
    });
    let git = serde_json::json!({
        "boundary": "inner_codex",
        "policy_id": INNER_CODEX_POLICY_ID,
        "operation": "write",
        "path": ".git",
        "retryability": "not_retryable",
    });

    let mut duplicate = base.clone();
    duplicate["sandbox_denials"] = serde_json::json!([agents.clone(), agents.clone()]);
    assert!(
        serde_json::from_value::<ExternalAgentRun>(duplicate).is_err(),
        "duplicate evidence must not be silently collapsed"
    );

    let unique = (0..=MAX_SANDBOX_DENIAL_EVIDENCE)
        .map(|index| {
            serde_json::json!({
                "boundary": "inner_codex",
                "policy_id": INNER_CODEX_POLICY_ID,
                "operation": "write",
                "path": format!(".agents/policy-{index:03}.md"),
                "retryability": "requires_declared_exception",
            })
        })
        .collect::<Vec<_>>();
    let mut oversized = base.clone();
    oversized["sandbox_denials"] = serde_json::Value::Array(unique.clone());
    assert!(
        serde_json::from_value::<ExternalAgentRun>(oversized).is_err(),
        "oversized evidence must be rejected"
    );

    let mut unordered = base;
    unordered["sandbox_denials"] = serde_json::json!([agents, git]);
    let decoded: ExternalAgentRun = serde_json::from_value(unordered)?;
    assert_eq!(
        decoded.sandbox_denials(),
        [
            SandboxDenialEvidence {
                boundary: SandboxDenialBoundary::InnerCodex,
                policy_id: INNER_CODEX_POLICY_ID.to_string(),
                operation: SandboxDeniedOperation::Write,
                path: Some(PathBuf::from(".git")),
                retryability: SandboxDenialRetryability::NotRetryable,
            },
            SandboxDenialEvidence {
                boundary: SandboxDenialBoundary::InnerCodex,
                policy_id: INNER_CODEX_POLICY_ID.to_string(),
                operation: SandboxDeniedOperation::Write,
                path: Some(PathBuf::from("AGENTS.md")),
                retryability: SandboxDenialRetryability::RequiresDeclaredException,
            },
        ]
    );

    let mut exact_bound = report.clone();
    exact_bound.stdout.run_metadata.sandbox_denials = (0..MAX_SANDBOX_DENIAL_EVIDENCE)
        .rev()
        .map(|index| SandboxDenialEvidence {
            boundary: SandboxDenialBoundary::InnerCodex,
            policy_id: INNER_CODEX_POLICY_ID.to_string(),
            operation: SandboxDeniedOperation::Write,
            path: Some(PathBuf::from(format!(".agents/policy-{index:03}.md"))),
            retryability: SandboxDenialRetryability::RequiresDeclaredException,
        })
        .collect();
    let exact_value = serde_json::to_value(&exact_bound)?;
    let exact_wire = exact_value["sandbox_denials"]
        .as_array()
        .context("sandbox denials must serialize as an array")?;
    assert_eq!(exact_wire.len(), MAX_SANDBOX_DENIAL_EVIDENCE);
    assert_eq!(exact_wire[0]["path"], ".agents/policy-000.md");
    assert_eq!(
        exact_wire[MAX_SANDBOX_DENIAL_EVIDENCE - 1]["path"],
        ".agents/policy-127.md"
    );

    let mut duplicate_report = report.clone();
    let duplicate_item = SandboxDenialEvidence {
        boundary: SandboxDenialBoundary::InnerCodex,
        policy_id: INNER_CODEX_POLICY_ID.to_string(),
        operation: SandboxDeniedOperation::Write,
        path: Some(PathBuf::from("AGENTS.md")),
        retryability: SandboxDenialRetryability::RequiresDeclaredException,
    };
    duplicate_report.stdout.run_metadata.sandbox_denials =
        vec![duplicate_item.clone(), duplicate_item];
    assert!(serde_json::to_value(&duplicate_report).is_err());

    let mut invalid_report = report.clone();
    invalid_report.stdout.run_metadata.sandbox_denials = vec![SandboxDenialEvidence {
        boundary: SandboxDenialBoundary::InnerCodex,
        policy_id: INNER_CODEX_POLICY_ID.to_string(),
        operation: SandboxDeniedOperation::Write,
        path: Some(PathBuf::from("src/lib.rs")),
        retryability: SandboxDenialRetryability::NotRetryable,
    }];
    assert!(serde_json::to_value(&invalid_report).is_err());

    let mut oversized_report = report;
    oversized_report.stdout.run_metadata.sandbox_denials = (0..=MAX_SANDBOX_DENIAL_EVIDENCE)
        .map(|index| SandboxDenialEvidence {
            boundary: SandboxDenialBoundary::InnerCodex,
            policy_id: INNER_CODEX_POLICY_ID.to_string(),
            operation: SandboxDeniedOperation::Write,
            path: Some(PathBuf::from(format!(".agents/policy-{index:03}.md"))),
            retryability: SandboxDenialRetryability::RequiresDeclaredException,
        })
        .collect();
    assert!(serde_json::to_value(&oversized_report).is_err());
    Ok(())
}

#[test]
fn outer_denial_evidence_uses_only_typed_process_errors() {
    let typed = ProcessRunError::ContainmentUnavailable {
        label: "external agent".to_string(),
        command: "codex exec".to_string(),
        source: std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "systemd refused boundary",
        ),
    };
    assert_eq!(
        sandbox_denial_from_process_error(&typed),
        Some(SandboxDenialEvidence {
            boundary: SandboxDenialBoundary::OuterSystemd,
            policy_id: OUTER_SYSTEMD_POLICY_ID.to_string(),
            operation: SandboxDeniedOperation::EstablishBoundary,
            path: None,
            retryability: SandboxDenialRetryability::NotRetryable,
        })
    );
    let prose_only = ProcessRunError::Spawn {
        label: "external agent".to_string(),
        command: "codex exec".to_string(),
        current_dir: PathBuf::from("/workspace"),
        source: std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "required process containment is unavailable",
        ),
    };
    assert_eq!(sandbox_denial_from_process_error(&prose_only), None);
    let environment = ProcessRunError::EnvironmentFailure {
        label: "external agent".to_string(),
        command: "/tmp/mars-target/debug/probe".to_string(),
        failure: Box::new(EnvironmentFailure::sandbox_unavailable(
            "PrivateTmp hides /tmp/mars-target/debug/probe".to_string(),
        )),
        target_process_started: false,
    };
    assert_eq!(sandbox_denial_from_process_error(&environment), None);
    assert!(!crate::process_runner::is_verified_backend_unavailable(
        &environment
    ));
}

#[test]
fn external_profile_without_git_exposes_only_the_designated_incoming_root() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    let trusted = temp.path().join("trusted");
    let incoming = temp.path().join("incoming");
    for root in [&workspace, &trusted, &incoming] {
        fs::create_dir(root)?;
    }
    let command = ExternalAgentCommand::codex(
        workspace.join("codex"),
        &workspace,
        trusted.join("prompt.md"),
        trusted.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    );
    let controls = ProtectedWorktreeControls {
        writable_artifact_root: Some(incoming.clone()),
        ..ProtectedWorktreeControls::default()
    };
    let SideEffectConfinementProfile::ExternalCodex(profile) = external_side_effect_profile(
        &command,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &controls,
    )?
    else {
        bail!("expected external Codex profile");
    };
    assert_eq!(profile.writable_artifact_roots(), &[incoming]);
    assert!(profile.visible_read_write_roots().is_empty());
    assert!(profile.visible_read_write_files().is_empty());
    assert!(!profile.visible_read_only_roots().contains(&trusted));
    Ok(())
}

#[cfg(unix)]
#[test]
fn external_profile_exposes_only_incoming_output_root_as_writable() -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    create_mandatory_control_roots(&workspace)?;
    let container = temp.path().join("run");
    let trusted = container.join("trusted");
    let incoming = container.join("incoming");
    let journal_parent = incoming.join("worker-journals");
    fs::create_dir_all(&journal_parent)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&journal_parent, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(target_os = "linux")]
    for name in CODEX_WRITABLE_ROOT_PROTECTED_MOUNT_TARGETS {
        let path = journal_parent.join(name);
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let journal = journal_parent.join("worker-a.jsonl");
    fs::write(&journal, [])?;
    #[cfg(unix)]
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))?;
    let canonical_journal = fs::canonicalize(&journal)?;
    let spec = ExternalAgentCommand::codex(
        workspace.join("codex"),
        &workspace,
        trusted.join("prompt.md"),
        trusted.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(1),
    )
    .with_worker_journal_artifact("worker-a", &incoming, &journal);
    let profile = external_side_effect_profile(
        &spec,
        &workspace.join("codex"),
        ExternalProgramTrust::TrustedSystemCodex,
        &protected_worktree_controls(&spec)?,
    )?;
    let SideEffectConfinementProfile::ExternalCodex(profile) = profile else {
        bail!("expected external Codex profile");
    };
    assert_eq!(
        profile.writable_artifact_roots(),
        std::slice::from_ref(&incoming)
    );
    assert_eq!(profile.visible_read_write_files(), &[canonical_journal]);
    assert!(!profile.visible_read_write_roots().contains(&journal_parent));
    assert!(profile
        .writable_artifact_roots()
        .iter()
        .all(|root| !root.starts_with(&trusted)));
    Ok(())
}

#[test]
fn captured_output_raw_truncation_provenance_cannot_be_deserialized() -> Result<()> {
    let capture = CapturedOutput {
        text: "shortened display".to_string(),
        truncated: true,
        raw_truncated: Some(false),
        ..CapturedOutput::default()
    };
    assert!(!capture.raw_capture_truncated());
    let mut value = serde_json::to_value(&capture)?;
    assert!(value.get("raw_truncated").is_none());
    let decoded: CapturedOutput = serde_json::from_value(value.clone())?;
    assert!(decoded.raw_capture_truncated());
    value["raw_truncated"] = serde_json::json!(false);
    let forged: CapturedOutput = serde_json::from_value(value)?;
    assert!(forged.raw_capture_truncated());
    Ok(())
}

#[test]
fn descriptor_captured_output_is_never_serialized() -> Result<()> {
    let mut report = failed_external_run(
        &ExternalAgentCommand::codex(
            "codex",
            ".",
            "prompt",
            "log",
            "output",
            Duration::from_secs(1),
        ),
        Instant::now(),
        vec!["codex".to_string()],
        false,
        "failed".to_string(),
    );
    report.output_last_message = Some(b"DO_NOT_DEBUG_private_descriptor_bytes".to_vec());
    report.stdout.bytes = b"DO_NOT_DEBUG_private_stdout_bytes\0\xff".to_vec();
    let debug = format!("{report:?}");
    assert!(!debug.contains("DO_NOT_DEBUG_private_stdout_bytes"));
    assert!(!debug.contains("DO_NOT_DEBUG_private_descriptor_bytes"));
    assert!(!debug.contains("target_launch_attempted"));
    assert!(debug.contains(&format!(
        "bytes: <redacted:{} bytes>",
        report.stdout.bytes.len()
    )));
    assert!(debug.contains(&format!(
        "output_last_message: Some(<redacted:{} bytes>)",
        report.output_last_message().context("held output")?.len()
    )));
    let value = serde_json::to_value(&report)?;
    assert!(value.get("output_last_message").is_none());
    assert!(value
        .get("stdout")
        .and_then(|stdout| stdout.get("bytes"))
        .is_none());
    assert!(value
        .get("stdout")
        .and_then(|stdout| stdout.get("target_launch_attempted"))
        .is_none());
    let decoded: ExternalAgentRun = serde_json::from_value(value)?;
    assert_eq!(decoded.output_last_message(), None);
    assert_eq!(decoded.stdout_bytes(), b"");
    assert!(!decoded.scratch_quiescence_verified());
    Ok(())
}

#[cfg(unix)]
#[test]
fn codex_argv_and_digest_preserve_non_utf8_paths_without_collision() -> Result<()> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let raw_component = OsString::from_vec(b"repo-\xff".to_vec());
    let mut raw_root = PathBuf::from("/tmp");
    raw_root.push(raw_component);
    let replacement_root = PathBuf::from("/tmp/repo-\u{fffd}");
    let raw_report = raw_root.join("report-\u{fffd}.json");
    let raw_schema = raw_root.join(OsString::from_vec(b"schema-\xfe.json".to_vec()));
    let mut raw = ExternalAgentCommand::codex(
        "codex",
        &raw_root,
        raw_root.join("prompt.md"),
        raw_root.join("events.jsonl"),
        &raw_report,
        Duration::from_secs(1),
    );
    raw.output_schema = Some(raw_schema.clone());
    let replacement = ExternalAgentCommand::codex(
        "codex",
        &replacement_root,
        replacement_root.join("prompt.md"),
        replacement_root.join("events.jsonl"),
        replacement_root.join("report-\u{fffd}.json"),
        Duration::from_secs(1),
    );

    let raw_argv = command_argv(&raw);
    let replacement_argv = command_argv(&replacement);
    let cd_index = raw_argv
        .iter()
        .position(|argument| argument == "--cd")
        .context("--cd argument")?;
    assert_eq!(
        raw_argv[cd_index + 1].as_bytes(),
        raw_root.as_os_str().as_bytes()
    );
    assert!(raw_argv
        .iter()
        .any(|argument| argument.as_bytes() == raw_report.as_os_str().as_bytes()));
    assert!(raw_argv
        .iter()
        .any(|argument| argument.as_bytes() == raw_schema.as_os_str().as_bytes()));
    assert!(raw_argv
        .iter()
        .any(|argument| argument.as_bytes() == b"--output-schema"));
    assert_ne!(argv_digest(&raw_argv)?, argv_digest(&replacement_argv)?);
    let rendered = command_display(Path::new("codex"), &raw_argv);
    assert!(rendered
        .iter()
        .any(|argument| argument.starts_with("<non-unicode-argv:")));
    assert!(!rendered
        .iter()
        .any(|argument| argument == &raw_root.to_string_lossy()));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn gemini_consult_intent_is_distinct_and_refuses_wrong_role_access_or_runtime() -> Result<()> {
    let (_temp, command, _marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultGemini,
        None,
        "consult-gemini",
        "consult-gemini",
        Some("gemini-2.5-pro"),
    )?;
    assert!(assignment_process_launch_kind_allowed_for_invocation(
        AssignmentProcessLaunchKind::ConsultGemini,
        &command
    ));
    for kind in [
        AssignmentProcessLaunchKind::ConsultCodex,
        AssignmentProcessLaunchKind::ConsultClaude,
        AssignmentProcessLaunchKind::InboxIndependentAuditor,
        AssignmentProcessLaunchKind::MergeArbiter,
    ] {
        assert!(!assignment_process_launch_kind_allowed_for_invocation(
            kind, &command
        ));
    }
    let mut wrong = command.clone();
    wrong.workspace_access = WorkspaceAccess::ReadWrite;
    assert!(!assignment_process_launch_kind_allowed_for_invocation(
        AssignmentProcessLaunchKind::ConsultGemini,
        &wrong
    ));
    let mut wrong = command.clone();
    wrong.agent_lifecycle.as_mut().unwrap().role = "worker".into();
    assert!(!assignment_process_launch_kind_allowed_for_invocation(
        AssignmentProcessLaunchKind::ConsultGemini,
        &wrong
    ));
    let wrong = command.with_runtime_adapter(
        RuntimeId::ClaudeCode,
        RuntimeAdapterConfig::defaults(RuntimeId::ClaudeCode),
    );
    assert!(!assignment_process_launch_kind_allowed_for_invocation(
        AssignmentProcessLaunchKind::ConsultGemini,
        &wrong
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
fn assignment_process_launch_fixture(
    kind: AssignmentProcessLaunchKind,
    grant: Option<crate::mutation_taxonomy::AssignmentProcessLaunchGrant>,
    run_id: &str,
    subject: &str,
    model: Option<&str>,
) -> Result<(tempfile::TempDir, ExternalAgentCommand, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let repository = git2::Repository::init(&workspace)?;
    let mut local = git2::Config::open(&repository.commondir().join("config"))?;
    local.set_str("user.name", "Fixture Owner")?;
    local.set_str("user.email", "fixture@example.invalid")?;
    create_mandatory_control_roots(&workspace)?;
    let marker = workspace.join("child-process-started");
    let agent = workspace.join("fixture-agent.sh");
    fs::write(
        &agent,
        format!(
            "#!/bin/sh\nwhile IFS= read -r _line; do\n    :\ndone\ntouch '{}'\nexit 0\n",
            marker.display()
        ),
    )?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
    let prompt = workspace.join("prompt.md");
    fs::write(&prompt, "fixture prompt\n")?;
    let incoming = workspace.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let mut spec = match kind {
        AssignmentProcessLaunchKind::ConsultCodex => {
            ExternalAgentCommand::codex_read_only_consultant(
                &agent,
                &workspace,
                &prompt,
                incoming.join("events.jsonl"),
                incoming.join("last-message.txt"),
                Duration::from_secs(5),
            )
            .with_agent_lifecycle(&workspace, "researcher", run_id, subject)
            .with_model_selection(model.map(str::to_string), None)
        }
        AssignmentProcessLaunchKind::ConsultClaude => ExternalAgentCommand::claude_consultant(
            &agent,
            &workspace,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("last-message.txt"),
            Duration::from_secs(5),
        )
        .with_agent_lifecycle(&workspace, "researcher", run_id, subject)
        .with_model_selection(model.map(str::to_string), None),
        AssignmentProcessLaunchKind::ConsultGemini => ExternalAgentCommand::codex(
            &agent,
            &workspace,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("last-message.txt"),
            Duration::from_secs(5),
        )
        .with_runtime_adapter(
            RuntimeId::GeminiCli,
            RuntimeAdapterConfig::defaults(RuntimeId::GeminiCli),
        )
        .with_workspace_access(WorkspaceAccess::ReadOnly)
        .with_agent_lifecycle(&workspace, "researcher", run_id, subject)
        .with_model_selection(model.map(str::to_string), None),
        AssignmentProcessLaunchKind::AssignmentChild
        | AssignmentProcessLaunchKind::ParentAuditor
        | AssignmentProcessLaunchKind::InboxIndependentAuditor => ExternalAgentCommand::codex(
            &agent,
            &workspace,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("last-message.txt"),
            Duration::from_secs(5),
        )
        .with_workspace_access(WorkspaceAccess::ReadWrite)
        .with_writable_launch_target(WritableLaunchTarget::ManagedChildWorktree)
        .with_agent_lifecycle(&workspace, "worker", run_id, subject)
        .with_model_selection(model.map(str::to_string), None),
        AssignmentProcessLaunchKind::MergeArbiter => ExternalAgentCommand::codex(
            &agent,
            &workspace,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("last-message.txt"),
            Duration::from_secs(5),
        )
        .with_workspace_access(WorkspaceAccess::ReadOnly)
        .with_hidden_root(&workspace)
        .with_agent_lifecycle(
            &workspace,
            crate::supervise::AgentRole::Auditor.as_str(),
            run_id,
            subject,
        )
        .with_model_selection(model.map(str::to_string), None),
    };
    match grant {
        Some(grant) => spec = spec.with_assignment_process_launch(kind, grant),
        None => spec.assignment_process_launch_kind = Some(kind),
    }
    Ok((temp, spec, marker))
}

#[cfg(target_os = "linux")]
fn assert_assignment_process_launch_refused(
    report: &ExternalAgentRun,
    marker: &Path,
    cause: crate::mutation_taxonomy::AssignmentProcessLaunchGrantError,
) {
    assert!(
        !marker.exists(),
        "assignment process launch must not spawn: {:?}",
        report.error
    );
    assert!(!report.stdout.target_launch_attempted);
    assert!(
        report.error.as_deref().is_some_and(|error| {
            error.contains("assignment process launch grant failed closed")
                && error.contains(cause.cause_id())
        }),
        "unexpected refusal: {:?}",
        report.error
    );
}

#[cfg(target_os = "linux")]
fn assert_claude_consultant_inner_contract_refused_after_grant(
    report: &ExternalAgentRun,
    marker: &Path,
) {
    assert!(
        !marker.exists(),
        "Claude consultant must not spawn without an inner read-only contract: {:?}",
        report.error
    );
    assert!(!report.stdout.target_launch_attempted);
    assert!(
        report.error.as_deref().is_some_and(|error| {
            error.contains("no enforceable inner read-only permission contract")
                && !error.contains("assignment process launch grant failed closed")
        }),
        "matching ConsultClaude must pass the process-grant gate then hit the existing inner-contract refusal: {:?}",
        report.error
    );
}

#[cfg(target_os = "linux")]
#[test]
fn assignment_child_missing_grant_fails_closed_on_verified_and_simulation() -> Result<()> {
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        None,
        "run-missing-child",
        "assignment-missing",
        None,
    )?;
    let simulated = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &simulated,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    let verified = run_external_agent(&spec);
    assert_assignment_process_launch_refused(
        &verified,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn parent_auditor_missing_grant_fails_closed_on_verified_and_simulation() -> Result<()> {
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ParentAuditor,
        None,
        "run-missing-auditor",
        "auditor-missing",
        None,
    )?;
    let simulated = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &simulated,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    let verified = run_external_agent(&spec);
    assert_assignment_process_launch_refused(
        &verified,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn assignment_process_wrong_kind_identity_and_catalog_grant_fail_closed() -> Result<()> {
    let child_grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
        "run-wrong-kind",
        "assignment-a",
        1,
        Path::new("codex"),
        None,
        "worker-duty",
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ParentAuditor,
        Some(child_grant),
        "run-wrong-kind",
        "assignment-a",
        None,
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
        "run-wrong-id",
        "assignment-a",
        1,
        Path::new("codex"),
        None,
        "worker-duty",
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        Some(grant),
        "run-other-id",
        "assignment-a",
        None,
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::IdentityMismatch,
    );

    let _catalog = SupervisorCatalogCodexPreflightGrant::admit_from_supervisor_catalog_intent(
        "run-catalog-as-worker",
        Path::new("/repos/caller-worktree"),
        Path::new("codex"),
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        None,
        "run-catalog-as-worker",
        "assignment-a",
        None,
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn assignment_process_replay_fails_closed_as_already_consumed() -> Result<()> {
    let grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
        "run-replay",
        "assignment-a",
        1,
        Path::new("codex"),
        Some("gpt-5.4"),
        "worker-duty",
    )?;
    let replay = grant.clone();
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        Some(grant),
        "run-replay",
        "assignment-a",
        Some("gpt-5.4"),
    )?;
    let first = run_external_agent_nonpublishable_simulation(&spec);
    assert_eq!(first.error, None, "{first:?}");
    assert_eq!(first.exit_code, Some(0));
    assert!(first.stdout.target_launch_attempted);
    assert!(marker.exists());
    let (_temp_replay, replay_spec, replay_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        Some(replay),
        "run-replay",
        "assignment-a",
        Some("gpt-5.4"),
    )?;
    let second = run_external_agent_nonpublishable_simulation(&replay_spec);
    assert_assignment_process_launch_refused(
        &second,
        &replay_marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::AlreadyConsumed,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn assignment_process_tmp_codex_substitution_fails_closed() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    git2::Repository::init(&workspace)?;
    create_mandatory_control_roots(&workspace)?;
    let marker = workspace.join("child-process-started");
    let agent = workspace.join("codex");
    fs::write(
        &agent,
        format!(
            "#!/bin/sh\nwhile IFS= read -r _line; do\n    :\ndone\ntouch '{}'\nexit 0\n",
            marker.display()
        ),
    )?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
    let prompt = workspace.join("prompt.md");
    fs::write(&prompt, "tmp-codex substitution\n")?;
    let incoming = workspace.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
        "run-tmp-codex",
        "assignment-a",
        1,
        Path::new("codex"),
        None,
        "worker-duty",
    )?
    .seal_independently_verified_canonical_program_for_test(Path::new("/tmp/codex"))?;
    let spec = ExternalAgentCommand::codex(
        &agent,
        &workspace,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(5),
    )
    .with_agent_lifecycle(&workspace, "worker", "run-tmp-codex", "assignment-a")
    .with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant);
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::ProgramMismatch,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn matching_assignment_process_grant_launches_local_fixture_once() -> Result<()> {
    let grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
        "run-genuine-fixture",
        "assignment-fixture",
        4,
        Path::new("codex"),
        Some("gpt-5.4"),
        "worker-duty",
    )?;
    let replay = grant.clone();
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        Some(grant),
        "run-genuine-fixture",
        "assignment-fixture",
        Some("gpt-5.4"),
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_eq!(report.error, None, "{report:?}");
    assert_eq!(report.exit_code, Some(0));
    assert!(report.stdout.target_launch_attempted);
    assert!(marker.exists());
    let (_temp_replay, replay_spec, replay_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        Some(replay),
        "run-genuine-fixture",
        "assignment-fixture",
        Some("gpt-5.4"),
    )?;
    let reused = run_external_agent_nonpublishable_simulation(&replay_spec);
    assert_assignment_process_launch_refused(
        &reused,
        &replay_marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::AlreadyConsumed,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn inbox_independent_auditor_missing_grant_fails_closed_on_verified_and_simulation() -> Result<()> {
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::InboxIndependentAuditor,
        None,
        "run-missing-inbox-auditor",
        "run-missing-inbox-auditor-item-1-auditor",
        Some("gpt-5.6-sol"),
    )?;
    let simulated = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &simulated,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    assert!(!simulated.stdout.target_launch_attempted);
    let verified = run_external_agent(&spec);
    assert_assignment_process_launch_refused(
        &verified,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    assert!(!verified.stdout.target_launch_attempted);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn inbox_independent_auditor_wrong_kind_identity_catalog_and_replay_fail_closed() -> Result<()> {
    let inbox_grant = crate::mutation_taxonomy::admit_inbox_independent_auditor_process_intent(
        "run-inbox-wrong-kind",
        "run-inbox-wrong-kind-item-1-auditor",
        1,
        Path::new("codex"),
        Some("gpt-5.6-sol"),
        crate::mutation_taxonomy::INBOX_INDEPENDENT_AUDITOR_PROCESS_DUTY,
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ParentAuditor,
        Some(inbox_grant),
        "run-inbox-wrong-kind",
        "run-inbox-wrong-kind-item-1-auditor",
        Some("gpt-5.6-sol"),
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let grant = crate::mutation_taxonomy::admit_inbox_independent_auditor_process_intent(
        "run-inbox-wrong-id",
        "run-inbox-wrong-id-item-1-auditor",
        1,
        Path::new("codex"),
        Some("gpt-5.6-sol"),
        crate::mutation_taxonomy::INBOX_INDEPENDENT_AUDITOR_PROCESS_DUTY,
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::InboxIndependentAuditor,
        Some(grant),
        "run-other-inbox-id",
        "run-inbox-wrong-id-item-1-auditor",
        Some("gpt-5.6-sol"),
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::IdentityMismatch,
    );

    let _catalog = SupervisorCatalogCodexPreflightGrant::admit_from_supervisor_catalog_intent(
        "run-catalog-as-inbox-auditor",
        Path::new("/repos/caller-worktree"),
        Path::new("codex"),
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::InboxIndependentAuditor,
        None,
        "run-catalog-as-inbox-auditor",
        "run-catalog-as-inbox-auditor-item-1-auditor",
        Some("gpt-5.6-sol"),
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn matching_inbox_independent_auditor_grant_launches_local_fixture_once() -> Result<()> {
    let grant = crate::mutation_taxonomy::admit_inbox_independent_auditor_process_intent(
        "run-inbox-genuine-fixture",
        "run-inbox-genuine-fixture-item-1-auditor",
        1,
        Path::new("codex"),
        Some("gpt-5.6-sol"),
        crate::mutation_taxonomy::INBOX_INDEPENDENT_AUDITOR_PROCESS_DUTY,
    )?;
    let replay = grant.clone();
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::InboxIndependentAuditor,
        Some(grant),
        "run-inbox-genuine-fixture",
        "run-inbox-genuine-fixture-item-1-auditor",
        Some("gpt-5.6-sol"),
    )?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_eq!(report.error, None, "{report:?}");
    assert_eq!(report.exit_code, Some(0));
    assert!(report.stdout.target_launch_attempted);
    assert!(marker.exists());
    let (_temp_replay, replay_spec, replay_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::InboxIndependentAuditor,
        Some(replay),
        "run-inbox-genuine-fixture",
        "run-inbox-genuine-fixture-item-1-auditor",
        Some("gpt-5.6-sol"),
    )?;
    let reused = run_external_agent_nonpublishable_simulation(&replay_spec);
    assert_assignment_process_launch_refused(
        &reused,
        &replay_marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::AlreadyConsumed,
    );
    assert!(!replay_marker.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
fn chmod_fixture_control_roots(workspace: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for control_root in [".git", ".mars", ".mars-cache", ".codex", ".agents"] {
        let path = workspace.join(control_root);
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn consult_process_missing_grant_fails_closed_on_verified_and_simulation() -> Result<()> {
    for kind in [
        AssignmentProcessLaunchKind::ConsultCodex,
        AssignmentProcessLaunchKind::ConsultClaude,
    ] {
        let (_temp, spec, marker) = assignment_process_launch_fixture(
            kind,
            None,
            "run-missing-consult",
            "run-missing-consult",
            None,
        )?;
        chmod_fixture_control_roots(&spec.cwd)?;
        let simulated = run_external_agent_nonpublishable_simulation(&spec);
        assert_assignment_process_launch_refused(
            &simulated,
            &marker,
            crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
        );
        let verified = run_external_agent(&spec);
        assert_assignment_process_launch_refused(
            &verified,
            &marker,
            crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn consult_process_wrong_kind_identity_catalog_and_replay_fail_closed() -> Result<()> {
    let consult_grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
        "run-consult-wrong-kind",
        "run-consult-wrong-kind",
        1,
        Path::new("codex"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::InboxIndependentAuditor,
        Some(consult_grant),
        "run-consult-wrong-kind",
        "run-consult-wrong-kind",
        None,
    )?;
    chmod_fixture_control_roots(&spec.cwd)?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
        "run-consult-wrong-id",
        "run-consult-wrong-id",
        1,
        Path::new("codex"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultCodex,
        Some(grant),
        "run-other-consult-id",
        "run-consult-wrong-id",
        None,
    )?;
    chmod_fixture_control_roots(&spec.cwd)?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::IdentityMismatch,
    );

    let _catalog = SupervisorCatalogCodexPreflightGrant::admit_from_supervisor_catalog_intent(
        "run-catalog-as-consult",
        Path::new("/repos/caller-worktree"),
        Path::new("codex"),
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultCodex,
        None,
        "run-catalog-as-consult",
        "run-catalog-as-consult",
        None,
    )?;
    chmod_fixture_control_roots(&spec.cwd)?;
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );

    let grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
        "run-consult-replay",
        "run-consult-replay",
        1,
        Path::new("codex"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let replay = grant.clone();
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultCodex,
        Some(grant),
        "run-consult-replay",
        "run-consult-replay",
        None,
    )?;
    chmod_fixture_control_roots(&spec.cwd)?;
    let first = run_external_agent_nonpublishable_simulation(&spec);
    assert_eq!(first.error, None, "{first:?}");
    assert!(marker.exists());
    let (_temp_replay, replay_spec, replay_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultCodex,
        Some(replay),
        "run-consult-replay",
        "run-consult-replay",
        None,
    )?;
    chmod_fixture_control_roots(&replay_spec.cwd)?;
    let second = run_external_agent_nonpublishable_simulation(&replay_spec);
    assert_assignment_process_launch_refused(
        &second,
        &replay_marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::AlreadyConsumed,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn matching_consult_process_grant_launches_local_fixture_once() -> Result<()> {
    let grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
        "run-consult-genuine-fixture",
        "run-consult-genuine-fixture",
        1,
        Path::new("codex"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let replay = grant.clone();
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultCodex,
        Some(grant),
        "run-consult-genuine-fixture",
        "run-consult-genuine-fixture",
        None,
    )?;
    chmod_fixture_control_roots(&spec.cwd)?;
    assert_eq!(spec.invocation, ExternalAgentInvocation::CodexConsultant);
    assert_eq!(
        spec.agent_lifecycle
            .as_ref()
            .map(|identity| identity.role.as_str()),
        Some("researcher")
    );
    assert_eq!(
        spec.assignment_process_launch_duty.as_deref(),
        Some(crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY)
    );
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_eq!(report.error, None, "{report:?}");
    assert_eq!(report.exit_code, Some(0));
    assert!(report.stdout.target_launch_attempted);
    assert!(marker.exists());
    let (_temp_replay, replay_spec, replay_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultCodex,
        Some(replay),
        "run-consult-genuine-fixture",
        "run-consult-genuine-fixture",
        None,
    )?;
    chmod_fixture_control_roots(&replay_spec.cwd)?;
    let reused = run_external_agent_nonpublishable_simulation(&replay_spec);
    assert_assignment_process_launch_refused(
        &reused,
        &replay_marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::AlreadyConsumed,
    );

    let claude_grant = crate::mutation_taxonomy::admit_consult_claude_process_intent(
        "run-consult-claude-genuine-fixture",
        "run-consult-claude-genuine-fixture",
        1,
        Path::new("claude"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let claude_replay = claude_grant.clone();
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultClaude,
        Some(claude_grant),
        "run-consult-claude-genuine-fixture",
        "run-consult-claude-genuine-fixture",
        None,
    )?;
    chmod_fixture_control_roots(&spec.cwd)?;
    assert_eq!(spec.invocation, ExternalAgentInvocation::ClaudeConsultant);
    assert_eq!(
        spec.agent_lifecycle
            .as_ref()
            .map(|identity| identity.role.as_str()),
        Some("researcher")
    );
    let report = run_external_agent_nonpublishable_simulation(&spec);
    assert_claude_consultant_inner_contract_refused_after_grant(&report, &marker);
    let (_temp_replay, replay_spec, replay_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultClaude,
        Some(claude_replay),
        "run-consult-claude-genuine-fixture",
        "run-consult-claude-genuine-fixture",
        None,
    )?;
    chmod_fixture_control_roots(&replay_spec.cwd)?;
    let reused = run_external_agent_nonpublishable_simulation(&replay_spec);
    assert_claude_consultant_inner_contract_refused_after_grant(&reused, &replay_marker);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn consultant_invocation_missing_kind_cannot_bypass_process_grant() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    git2::Repository::init(&workspace)?;
    create_mandatory_control_roots(&workspace)?;
    chmod_fixture_control_roots(&workspace)?;
    let marker = workspace.join("child-process-started");
    let agent = workspace.join("fixture-agent.sh");
    fs::write(
        &agent,
        format!(
            "#!/bin/sh\nwhile IFS= read -r _line; do\n    :\ndone\ntouch '{}'\nexit 0\n",
            marker.display()
        ),
    )?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
    let prompt = workspace.join("prompt.md");
    fs::write(&prompt, "fixture prompt\n")?;
    let incoming = workspace.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;

    let codex = ExternalAgentCommand::codex_read_only_consultant(
        &agent,
        &workspace,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(5),
    );
    let report = run_external_agent_nonpublishable_simulation(&codex);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );

    let claude = ExternalAgentCommand::claude_consultant(
        &agent,
        &workspace,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(5),
    );
    let report = run_external_agent_nonpublishable_simulation(&claude);
    assert_assignment_process_launch_refused(
        &report,
        &marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::MissingGrant,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn consult_process_grant_rejects_generic_codex_and_adapter_invocations() -> Result<()> {
    let grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
        "run-consult-wrong-invocation",
        "run-consult-wrong-invocation",
        1,
        Path::new("codex"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let (_temp, spec, marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultCodex,
        Some(grant),
        "run-consult-wrong-invocation",
        "run-consult-wrong-invocation",
        None,
    )?;
    chmod_fixture_control_roots(&spec.cwd)?;
    assert_eq!(spec.invocation, ExternalAgentInvocation::CodexConsultant);

    for invocation in [
        ExternalAgentInvocation::CodexSupervisor,
        ExternalAgentInvocation::Grok,
        ExternalAgentInvocation::ClaudeCode,
    ] {
        let mut mutated = spec.clone();
        mutated.invocation = invocation;
        let report = run_external_agent_nonpublishable_simulation(&mutated);
        assert_assignment_process_launch_refused(
            &report,
            &marker,
            crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::KindMismatch,
        );
    }

    let generic_grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
        "run-consult-generic-codex",
        "run-consult-generic-codex",
        1,
        Path::new("codex"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let (_generic_temp, mut generic, generic_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::AssignmentChild,
        None,
        "run-consult-generic-codex",
        "run-consult-generic-codex",
        None,
    )?;
    chmod_fixture_control_roots(&generic.cwd)?;
    generic.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::ConsultCodex);
    generic = generic
        .with_assignment_process_launch(AssignmentProcessLaunchKind::ConsultCodex, generic_grant);
    assert_eq!(generic.invocation, ExternalAgentInvocation::CodexSupervisor);
    let generic_report = run_external_agent_nonpublishable_simulation(&generic);
    assert_assignment_process_launch_refused(
        &generic_report,
        &generic_marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let claude_grant = crate::mutation_taxonomy::admit_consult_claude_process_intent(
        "run-consult-claude-wrong-invocation",
        "run-consult-claude-wrong-invocation",
        1,
        Path::new("claude"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let (_claude_temp, mut claude, claude_marker) = assignment_process_launch_fixture(
        AssignmentProcessLaunchKind::ConsultClaude,
        Some(claude_grant),
        "run-consult-claude-wrong-invocation",
        "run-consult-claude-wrong-invocation",
        None,
    )?;
    chmod_fixture_control_roots(&claude.cwd)?;
    assert_eq!(claude.invocation, ExternalAgentInvocation::ClaudeConsultant);
    claude.invocation = ExternalAgentInvocation::ClaudeCode;
    let claude_report = run_external_agent_nonpublishable_simulation(&claude);
    assert_assignment_process_launch_refused(
        &claude_report,
        &claude_marker,
        crate::mutation_taxonomy::AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let matching = run_external_agent_nonpublishable_simulation(&spec);
    assert_eq!(matching.error, None, "{matching:?}");
    assert_eq!(matching.exit_code, Some(0));
    assert!(matching.stdout.target_launch_attempted);
    assert!(marker.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn consult_codex_consultant_lifecycle_is_listed_as_researcher_in_supervisor_repo_and_gc_after_exit(
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let supervisor_repo = temp.path().join("supervisor-repo");
    let child_repo = temp.path().join("child-worktree");
    git2::Repository::init(&supervisor_repo)?;
    git2::Repository::init(&child_repo)?;
    create_mandatory_control_roots(&supervisor_repo)?;
    create_mandatory_control_roots(&child_repo)?;
    chmod_fixture_control_roots(&supervisor_repo)?;
    chmod_fixture_control_roots(&child_repo)?;

    let provider = child_repo.join("fake-provider.sh");
    fs::write(
        &provider,
        "#!/bin/sh\nroot=${0%/*}\nprintf '%s\\n%s\\n' \"$MARS_RUN_ID\" \"$MARS_TASK_ID\" > \"$root/lifecycle-env\"\n: > \"$root/provider-started\"\nwhile [ ! -f \"$root/provider-release\" ]; do sleep 0.01; done\n",
    )?;
    fs::set_permissions(&provider, fs::Permissions::from_mode(0o700))?;
    let prompt = child_repo.join("prompt.md");
    fs::write(&prompt, "offline fake consult lifecycle test\n")?;
    let incoming = child_repo.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;

    let grant = crate::mutation_taxonomy::admit_consult_codex_process_intent(
        "consult-run",
        "consult-run",
        1,
        Path::new("codex"),
        None,
        crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY,
    )?;
    let command = ExternalAgentCommand::codex_read_only_consultant(
        &provider,
        &child_repo,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("last-message.txt"),
        Duration::from_secs(10),
    )
    .with_agent_lifecycle(&supervisor_repo, "researcher", "consult-run", "consult-run")
    .with_assignment_process_launch(AssignmentProcessLaunchKind::ConsultCodex, grant);
    assert_eq!(command.invocation, ExternalAgentInvocation::CodexConsultant);
    assert_eq!(command.model, None);
    assert_eq!(
        command.assignment_process_launch_duty.as_deref(),
        Some(crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY)
    );

    let registry = AgentRegistry::open(&supervisor_repo)?;
    let runner = std::thread::spawn(move || run_external_agent_nonpublishable_simulation(&command));

    let deadline = Instant::now() + Duration::from_secs(5);
    let observed = (|| -> Result<Option<_>> {
        loop {
            if let Some(record) = registry
                .list(&AgentListFilter::default())?
                .into_iter()
                .next()
            {
                return Ok(Some(record));
            }
            if runner.is_finished() || Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();

    fs::write(child_repo.join("provider-release"), b"")?;
    let report = runner
        .join()
        .map_err(|_| anyhow::anyhow!("consult fake provider runner thread panicked"))?;
    let record = observed?
        .context("consult researcher lifecycle registration was not observable before exit")?;

    assert!(
        report.simulation_succeeded(),
        "unexpected report: {report:#?}"
    );
    assert_eq!(record.role, "researcher");
    assert_eq!(record.run_id, "consult-run");
    assert_eq!(record.task_id, "consult-run");
    assert_eq!(record.repo, supervisor_repo);
    assert_eq!(
        fs::read_to_string(child_repo.join("lifecycle-env"))?,
        "consult-run\nconsult-run\n"
    );
    assert!(registry.list(&AgentListFilter::default())?.is_empty());
    assert!(registry.registry_path().is_file());
    assert!(!child_repo.join(".mars/agents/registry.json").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_cam_admission_refuses_unselected_registry() -> Result<()> {
    let _no_socket = CamSocketEnvGuard::unset();
    let temp = tempfile::tempdir()?;
    let harness = build_cam_grok_test_harness_unselected()?;
    let command = admitted_verified_grok_cam_command(temp.path())?;
    let report = run_external_agent_with_cam_grok_test_harness(harness, &command);
    assert!(!report.stdout.target_launch_attempted);
    assert!(report.managed_grok_selection_evidence().is_none());
    assert_eq!(report.process_tree, None);
    assert_eq!(report.environment_failures().len(), 1);
    assert_eq!(
        report.environment_failures()[0].category,
        EnvironmentFailureCategory::MissingCredential,
        "unexpected pre-account refusal: {report:#?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_cam_consumer_on_provider_failure() -> Result<()> {
    let _no_socket = CamSocketEnvGuard::unset();
    let temp = tempfile::tempdir()?;
    let (harness, _managed_home, expected_binding) = build_cam_grok_test_harness("account-a")?;
    let command = admitted_verified_grok_cam_command(temp.path())?;
    let report = run_external_agent_with_cam_grok_test_harness(harness, &command);
    assert_verified_grok_cam_admitted_provider_failure(&report, &expected_binding)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_cam_run_releases_use_lease_on_failure() -> Result<()> {
    use coding_agent_manager_lib::providers::grok_cli::GrokCliAdapter;
    use coding_agent_manager_lib::providers::select_launch_account;

    let _no_socket = CamSocketEnvGuard::unset();
    let temp = tempfile::tempdir()?;
    let (harness, _, expected_binding) = build_cam_grok_test_harness("account-a")?;
    let metadata_path = harness.registry.metadata_path().to_path_buf();
    let user_home = harness.user_home.clone();
    let data_dir = harness.data_dir.clone();
    let command = admitted_verified_grok_cam_command(temp.path())?;
    // Keep the fixture registry alive while independently checking that the
    // completed run released its shared account-use lease.
    let _fixture_guard = crate::account_authority::activate_cam_grok_test_harness(harness);
    let report = run_external_agent(&command);
    assert_verified_grok_cam_admitted_provider_failure(&report, &expected_binding)?;

    let registry =
        coding_agent_manager_lib::account_authority::StoredAccountRegistry::new(metadata_path);
    let adapter = GrokCliAdapter::with_home(&user_home)
        .with_data_dir(&data_dir)
        .with_login_runner(|home| {
            std::fs::copy(CAM_GROK_AUTH_FIXTURE, home.join("auth.json"))?;
            Ok(0)
        });
    select_launch_account(&registry, &adapter, "account-b")?;
    assert_eq!(
        registry
            .selected_binding(crate::account_authority::GROK_CLI_PROVIDER_ID)?
            .expect("account-b selected")
            .account_id,
        "account-b"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_cam_lifecycle_refusal_serializes_references_only() -> Result<()> {
    use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
    use coding_agent_manager_lib::providers::launch_lifecycle::{LaunchFinalization, LaunchPhase};

    let _no_socket = CamSocketEnvGuard::unset();
    let temp = tempfile::tempdir()?;
    let (harness, home, expected_binding) = build_cam_grok_test_harness("account-a")?;
    let registry = StoredAccountRegistry::new(harness.registry.metadata_path());
    let command = admitted_verified_grok_cam_command(temp.path())?;
    let _fixture_guard = crate::account_authority::activate_cam_grok_test_harness(harness);
    GROK_PREFLIGHT_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            fs::rename(home.join("auth.json"), home.join("held-auth.json")).unwrap();
        }));
    });
    let report = run_external_agent(&command);
    assert!(GROK_PREFLIGHT_HOOK.with(|hook| hook.borrow().is_none()));
    assert!(!report.stdout.target_launch_attempted);
    assert!(report.environment_blocked());
    let lifecycle = report
        .provider_launch_lifecycle()
        .context("declared lifecycle missing")?;
    assert_eq!(lifecycle.run_id, "verified-grok-cam");
    assert_eq!(
        lifecycle.binding.account_incarnation,
        expected_binding.account_incarnation
    );
    assert_eq!(
        lifecycle.phase,
        LaunchPhase::Finalized(LaunchFinalization::Refused)
    );
    let serialized = serde_json::to_string(&report)?;
    assert!(!serialized.contains("FAKE-managed-refresh"));
    let restored: ExternalAgentRun = serde_json::from_str(&serialized)?;
    assert_eq!(restored.provider_launch_lifecycle(), Some(lifecycle));
    assert!(restored
        .stdout
        .run_metadata
        .launch_lifecycle_handle
        .is_none());
    registry.select_complete("grok-cli", "account-b")?;
    registry.begin_delete("grok-cli", "account-a")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn serve_cam_registry_on_socket(
    registry: coding_agent_manager_lib::account_authority::StoredAccountRegistry,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::thread::JoinHandle<()>,
) {
    use coding_agent_manager_lib::account_authority::{
        listen, resolve_socket_path, AuthorityContext, AuthorityServerConfig,
    };
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("socket tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let root = fs::canonicalize(dir.path()).expect("canonical");
    let socket = root.join("account.sock");
    let path = resolve_socket_path(&socket).expect("safe socket path");
    let ctx = AuthorityContext::new(registry).without_registry_fallback();
    let listener = listen(path, AuthorityServerConfig::new(ctx).expect("config")).expect("listen");
    let socket_path = listener.path().to_path_buf();
    let handle = std::thread::spawn(move || while listener.accept_once().is_ok() {});
    (dir, socket_path, handle)
}

#[cfg(target_os = "linux")]
struct CamSocketEnvGuard {
    _inner: crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard,
}

#[cfg(target_os = "linux")]
impl CamSocketEnvGuard {
    fn set(path: &std::path::Path) -> Self {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
        Self {
            _inner: CamAuthoritySocketTestGuard::install(Some(path.as_os_str())),
        }
    }

    fn unset() -> Self {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
        Self {
            _inner: CamAuthoritySocketTestGuard::install(None),
        }
    }
}

#[cfg(target_os = "linux")]
fn freeze_harness_selection(
    harness: &crate::account_authority::CamGrokTestHarness,
) -> crate::account_authority::FrozenGrokSelectedBinding {
    use crate::account_authority::{FrozenGrokSelectedBinding, GROK_CLI_PROVIDER_ID};
    use coding_agent_manager_lib::account_authority::authority_id_for;

    let binding = harness
        .registry
        .selected_binding(GROK_CLI_PROVIDER_ID)
        .expect("read selection")
        .expect("selected");
    FrozenGrokSelectedBinding::from_selected_binding(
        Some(authority_id_for(harness.registry.metadata_path())),
        &binding,
    )
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_socket_registry_a_vs_local_registry_b_refuses_target_launch() -> Result<()> {
    use coding_agent_manager_lib::account_authority::StoredAccountRegistry;

    let temp = tempfile::tempdir()?;
    let (harness_a, _, _) = build_cam_grok_test_harness("account-a")?;
    let (harness_b, _, _) = build_cam_grok_test_harness("account-b")?;
    let listen_registry = StoredAccountRegistry::new(harness_a.registry.metadata_path());
    let (_socket_dir, socket_path, _server) = serve_cam_registry_on_socket(listen_registry);
    let frozen = freeze_harness_selection(&harness_a);
    let _socket_env = CamSocketEnvGuard::set(&socket_path);
    let command = admitted_verified_grok_cam_command(temp.path())?
        .with_grok_run_account_binding(Some(frozen));
    let _keep_a = harness_a;
    let report = run_external_agent_with_cam_grok_test_harness(harness_b, &command);
    assert!(
        !report.stdout.target_launch_attempted,
        "unequal socket/local authorities must not launch: {report:#?}"
    );
    assert!(report.managed_grok_selection_evidence().is_none());
    assert_eq!(report.process_tree, None);
    assert!(!report.environment_failures().is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_no_socket_observe_then_launch_uses_matching_local_registry() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let _no_socket = CamSocketEnvGuard::unset();
    let (harness, _, expected_binding) = build_cam_grok_test_harness("account-a")?;
    let frozen = freeze_harness_selection(&harness);
    let expected_with_authority = crate::account_authority::ManagedGrokAccountSelectionEvidence {
        provider_id: expected_binding.provider_id.clone(),
        account_id: expected_binding.account_id.clone(),
        account_incarnation: expected_binding.account_incarnation.clone(),
        selection_revision: expected_binding.selection_revision,
        authority_id: frozen.authority_id.clone(),
    };
    assert!(
        expected_with_authority.authority_id.is_some(),
        "local observation must freeze authority_id"
    );
    let command = admitted_verified_grok_cam_command_with_setup(temp.path(), |command| {
        command.with_grok_run_account_binding(Some(frozen))
    })?;
    let report = run_external_agent_with_cam_grok_test_harness(harness, &command);
    assert_verified_grok_cam_admitted_provider_failure(&report, &expected_with_authority)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_matching_socket_and_local_authority_launches_frozen_binding() -> Result<()> {
    use coding_agent_manager_lib::account_authority::StoredAccountRegistry;

    let temp = tempfile::tempdir()?;
    let (harness, _, expected_binding) = build_cam_grok_test_harness("account-a")?;
    let listen_registry = StoredAccountRegistry::new(harness.registry.metadata_path());
    let (_socket_dir, socket_path, _server) = serve_cam_registry_on_socket(listen_registry);
    let frozen = freeze_harness_selection(&harness);
    let expected_with_authority = crate::account_authority::ManagedGrokAccountSelectionEvidence {
        provider_id: expected_binding.provider_id.clone(),
        account_id: expected_binding.account_id.clone(),
        account_incarnation: expected_binding.account_incarnation.clone(),
        selection_revision: expected_binding.selection_revision,
        authority_id: frozen.authority_id.clone(),
    };
    let _socket_env = CamSocketEnvGuard::set(&socket_path);
    let command = admitted_verified_grok_cam_command_with_setup(temp.path(), |command| {
        command.with_grok_run_account_binding(Some(frozen))
    })?;
    let report = run_external_agent_with_cam_grok_test_harness(harness, &command);
    assert_verified_grok_cam_admitted_provider_failure(&report, &expected_with_authority)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verified_grok_selection_change_after_observation_refuses_target_launch() -> Result<()> {
    use crate::account_authority::GROK_CLI_PROVIDER_ID;
    use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
    use coding_agent_manager_lib::providers::select_launch_account;

    let temp = tempfile::tempdir()?;
    let (harness, _, _) = build_cam_grok_test_harness("account-a")?;
    let frozen = freeze_harness_selection(&harness);
    select_launch_account(&harness.registry, &harness.adapter, "account-b")?;
    assert_eq!(
        harness
            .registry
            .selected_binding(GROK_CLI_PROVIDER_ID)?
            .expect("account-b selected")
            .account_id,
        "account-b"
    );
    let listen_registry = StoredAccountRegistry::new(harness.registry.metadata_path());
    let (_socket_dir, socket_path, _server) = serve_cam_registry_on_socket(listen_registry);
    let _socket_env = CamSocketEnvGuard::set(&socket_path);
    let command = admitted_verified_grok_cam_command(temp.path())?
        .with_grok_run_account_binding(Some(frozen));
    let report = run_external_agent_with_cam_grok_test_harness(harness, &command);
    assert!(
        !report.stdout.target_launch_attempted,
        "selection change after observation must not launch: {report:#?}"
    );
    assert!(report.managed_grok_selection_evidence().is_none());
    Ok(())
}

#[test]
fn assignment_messaging_launch_environment_refuses_mismatched_binding() -> Result<()> {
    use crate::messaging::transport::AssignmentMessagingServer;

    let server = AssignmentMessagingServer::start(
        "external-agent-run",
        "external-agent-task",
        |_payload| Ok(serde_json::json!({"ok": true})),
    )?;
    let launch = server.launch();
    assert!(launch
        .environment_for("external-agent-run", "wrong-task")
        .is_err());
    assert!(launch
        .environment_for("wrong-run", "external-agent-task")
        .is_err());
    Ok(())
}

#[test]
fn assignment_messaging_token_is_redacted_from_runtime_output() -> Result<()> {
    use crate::messaging::transport::{AssignmentMessagingServer, MARS_MESSAGE_TOKEN_ENV};

    let server = AssignmentMessagingServer::start("run-redact", "task-redact", |_| {
        Ok(serde_json::json!({}))
    })?;
    let launch = server.launch();
    let mut environment = BTreeMap::new();
    for (key, value) in launch.environment_for("run-redact", "task-redact")? {
        environment.insert(key, value);
    }
    let token = environment
        .get(MARS_MESSAGE_TOKEN_ENV)
        .context("assignment messaging token env")?;
    let redactor = CredentialRedactor::from_runtime(&environment, None, None)?;
    let redacted = redactor.redact_string(&format!("seen token={token}"));
    assert!(!redacted.contains(token.as_str()));
    assert!(redacted.contains("[REDACTED]"));
    Ok(())
}

#[test]
fn assignment_messaging_environment_extends_runtime_on_exact_binding() -> Result<()> {
    use crate::messaging::transport::{
        AssignmentMessagingServer, MARS_MESSAGE_ENDPOINT_ENV, MARS_MESSAGE_TOKEN_ENV,
    };

    let server =
        AssignmentMessagingServer::start("run-bind", "task-bind", |_| Ok(serde_json::json!({})))?;
    let command = ExternalAgentCommand::codex("codex", ".", "p", "l", "o", Duration::from_secs(1))
        .with_agent_lifecycle(".", "worker", "run-bind", "task-bind")
        .with_assignment_messaging(server.launch());
    let mut environment = BTreeMap::new();
    extend_common_runtime_environment_with_assignment_messaging(&command, &mut environment)?;
    assert!(environment.contains_key(MARS_MESSAGE_ENDPOINT_ENV));
    assert!(environment.contains_key(MARS_MESSAGE_TOKEN_ENV));
    Ok(())
}

#[test]
fn assignment_messaging_environment_requires_bound_lifecycle_identity() -> Result<()> {
    use crate::messaging::transport::AssignmentMessagingServer;

    let server = AssignmentMessagingServer::start("run", "task", |_| Ok(serde_json::json!({})))?;
    let command = ExternalAgentCommand::codex("codex", ".", "p", "l", "o", Duration::from_secs(1))
        .with_assignment_messaging(server.launch());
    let mut environment = BTreeMap::new();
    assert!(extend_common_runtime_environment_with_assignment_messaging(
        &command,
        &mut environment
    )
    .is_err());
    Ok(())
}

include!("tests_part2.rs");

#[test]
fn codex_bound_live_token_grant_cancels_scope_when_force_stop_latches() -> anyhow::Result<()> {
    use crate::supervise_budget::{
        BudgetAdmission, BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits,
    };

    let hard_tokens = 220_000;
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(hard_tokens),
        ..Default::default()
    })?;
    let BudgetAdmission::Admitted { reservation, .. } =
        ledger.reserve(BudgetReservationRequest {
            role: crate::supervise::AgentRole::Researcher,
            tokens: 16_384,
            cost_usd: Some(1.0),
        })?
    else {
        panic!("admission");
    };
    let grant = ledger.live_token_grant(reservation.id)?.unwrap();
    let mut command = ExternalAgentCommand::codex(
        "codex",
        ".",
        "prompt",
        "events",
        "output",
        Duration::from_secs(1),
    );
    command.bind_live_token_grant(Some(grant.clone()));

    let parent_cancellation = ProcessCancellation::new();
    let scope = command
        .live_cost_cancellation_scope(&parent_cancellation)
        .expect("Codex batch receives the bound grant's stop signal");
    assert!(!scope.is_cancelled());

    grant.record_observed(u64::try_from(hard_tokens)?);

    assert!(ledger.dispatch_stopped());
    assert!(scope.is_cancelled());
    assert!(!parent_cancellation.is_cancelled());
    Ok(())
}

#[test]
fn live_token_grant_rejects_tampered_launch_identity() {
    use crate::supervise_budget::{
        BudgetAdmission, BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits,
    };
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(220_000),
        ..Default::default()
    })
    .unwrap();
    let BudgetAdmission::Admitted { reservation, .. } = ledger
        .reserve(BudgetReservationRequest {
            role: crate::supervise::AgentRole::Researcher,
            tokens: 16_384,
            cost_usd: Some(1.0),
        })
        .unwrap()
    else {
        panic!("admission")
    };
    let mut command = ExternalAgentCommand::codex(
        "codex",
        ".",
        "prompt",
        "events",
        "output",
        Duration::from_secs(1),
    );
    command.bind_live_token_grant(ledger.live_token_grant(reservation.id).unwrap());
    assert_eq!(
        command
            .verified_live_token_grant()
            .unwrap()
            .unwrap()
            .tokens(),
        220_000
    );
    command.model = Some("tampered-model".to_string());
    assert!(command.verified_live_token_grant().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn observed_auditor_transport_retains_private_identity_usage_and_refuses_bad_outcomes() -> Result<()>
{
    skip_without_containment!(ok);
    for mode in [
        "read",
        "unknown-effort",
        "low-effort",
        "model-mismatch",
        "truncated-capture",
        "permission-approval",
        "write",
    ] {
        let (run, workspace, _temp) =
            contained_read_only_terminal_app_server(mode, "auditor", None)?;
        assert!(run.process_tree.as_ref().unwrap().is_verified_empty());
        assert_eq!(
            fs::read_to_string(workspace.join("README.md"))?,
            "read-only fixture\n"
        );
        let held = run
            .authenticated_app_server_evidence()
            .context("private Auditor evidence")?;
        if matches!(mode, "read" | "unknown-effort") {
            assert!(run.error.is_none(), "{run:?}");
            assert_eq!(held.resolution_status, "complete");
            assert!(held.observed_model.known().is_none());
            assert!(held.observed_effort.known().is_none());
            assert_eq!(
                run.authenticated_codex_usage().unwrap().total_tokens,
                37_000
            );
            assert!(matches!(
                held.rollout_model,
                CodexParentResolvedField::Known(_)
            ));
            assert_eq!(
                run.output_last_message(),
                Some(b"{\"summary\":\"read-only fixture\"}".as_slice())
            );
        } else {
            assert!(run.error.is_some(), "{mode}: {run:?}");
            if mode == "low-effort" {
                assert_eq!(held.rollout_effort.known(), Some("high"));
                assert!(held.observed_effort.known().is_none());
                assert!(!run.codex_auditor_effort_qualified());
                assert!(run.authenticated_codex_usage().is_none());
            }
            if mode == "model-mismatch" {
                assert!(held.model_mismatch);
            }
            if mode == "unknown-effort" {
                assert!(held.observed_effort.known().is_none());
                assert!(run.authenticated_codex_usage().is_none());
            }
        }
        assert!(
            !run.publishable,
            "local transport cannot confer provider trust"
        );
        let decoded: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&run)?)?;
        assert!(decoded.authenticated_app_server_evidence().is_none());
        assert!(decoded.authenticated_codex_usage().is_none());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn observed_auditor_transport_interrupts_live_grant_and_retains_partial_usage() -> Result<()> {
    use crate::supervise_budget::{
        BudgetAdmission, BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits,
    };
    skip_without_containment!(ok);
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(36_000),
        ..Default::default()
    })?;
    let BudgetAdmission::Admitted { reservation, .. } =
        ledger.reserve(BudgetReservationRequest {
            role: crate::supervise::AgentRole::Auditor,
            tokens: 16_384,
            cost_usd: None,
        })?
    else {
        panic!("admission");
    };
    let grant = ledger.live_token_grant(reservation.id)?.unwrap();
    assert_eq!(grant.tokens(), 36_000);
    let (run, _, _temp) =
        contained_read_only_terminal_app_server("budget", "auditor", Some(grant.clone()))?;
    assert!(grant.stopped());
    assert!(run.process_tree.as_ref().unwrap().is_verified_empty());
    assert!(!run.publishable);
    assert!(
        run.error.as_deref().is_some_and(
            |error| error.contains("token grant exhausted: observed 37000 >= grant 36000")
        ),
        "{run:?}"
    );
    assert!(run.output_last_message().is_none_or(<[u8]>::is_empty));
    assert!(matches!(
        run.authenticated_app_server_evidence().unwrap().turn_usage,
        CodexParentTurnUsage::Known {
            input_tokens: 35_000,
            output_tokens: 2_000,
            ..
        }
    ));
    assert!(matches!(
        ledger.reserve(BudgetReservationRequest {
            role: crate::supervise::AgentRole::Auditor,
            tokens: 1,
            cost_usd: None,
        })?,
        BudgetAdmission::Refused { .. }
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
mod managed_worker_live_budget {
    use super::*;
    use crate::supervise_budget::{
        BudgetAdmission, BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits,
    };
    use std::collections::VecDeque;

    // Byte transport only: every protocol and budget decision uses the production driver.
    struct Transport {
        incoming: VecDeque<Vec<u8>>,
        sent: Vec<serde_json::Value>,
        cancel_on_eof: Option<ProcessCancellation>,
    }

    impl Transport {
        fn new(messages: Vec<serde_json::Value>) -> Self {
            Self {
                incoming: messages
                    .into_iter()
                    .map(|v| v.to_string().into_bytes())
                    .collect(),
                sent: Vec::new(),
                cancel_on_eof: None,
            }
        }
    }

    impl codex_app_server::JsonLineTransport for Transport {
        fn receive(
            &mut self,
            _: Duration,
            max: usize,
            bytes: &mut Vec<u8>,
        ) -> Result<codex_app_server::TransportRead, String> {
            bytes.clear();
            match self.incoming.pop_front() {
                Some(line) if line.len() <= max => {
                    bytes.extend(line);
                    Ok(codex_app_server::TransportRead::Line)
                }
                Some(_) => Err("bounded test line exceeded".to_string()),
                None => {
                    if let Some(cancellation) = self.cancel_on_eof.take() {
                        cancellation.cancel();
                        Ok(codex_app_server::TransportRead::Timeout)
                    } else {
                        Ok(codex_app_server::TransportRead::Eof)
                    }
                }
            }
        }
        fn send(&mut self, line: &[u8]) -> Result<(), String> {
            self.sent
                .push(serde_json::from_slice(line).map_err(|error| error.to_string())?);
            Ok(())
        }
    }

    fn command() -> ExternalAgentCommand {
        let grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
            "worker-run",
            "worker",
            1,
            Path::new("codex"),
            Some("gpt-5.6-sol"),
            "worker-duty",
        )
        .unwrap();
        ExternalAgentCommand::codex(
            "codex",
            "/workspace",
            "/private/prompt",
            "/private/events",
            "/private/report",
            Duration::from_secs(3),
        )
        .with_agent_lifecycle("/registry", "worker", "worker-run", "worker")
        .with_model_selection(Some("gpt-5.6-sol".to_string()), Some("high".to_string()))
        .with_codex_native_delegation_disabled()
        .with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant)
        .with_worker_journal_artifact(
            "worker",
            "/private",
            "/private/worker-journals/worker.jsonl",
        )
    }

    fn turn() -> codex_app_server::AppServerTurn {
        codex_app_server::AppServerTurn {
            cwd: "/workspace".into(),
            permission_profile: "mars_external_codex".into(),
            approval_policy: codex_app_server::AppServerApprovalPolicy::OnRequest,
            prompt: "effective Worker prompt including the bound helper appendix".into(),
            model: Some("gpt-5.6-sol".into()),
            refresh_account: false,
            minimum_effort: None,
            output_schema: None,
        }
    }

    fn prefix() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({"id":1,"result":{}}),
            serde_json::json!({"id":2,"result":{"thread":{"id":"worker-thread"},"model":"gpt-5.6-sol","reasoningEffort":"high","approvalPolicy":"never","approvalsReviewer":"user","activePermissionProfile":{"id":"mars_external_codex"},"cwd":"/workspace"}}),
            serde_json::json!({"id":3,"result":{"turn":{"id":"worker-turn","status":"inProgress"}}}),
            serde_json::json!({"method":"turn/started","params":{"threadId":"worker-thread","turn":{"id":"worker-turn","status":"inProgress"}}}),
        ]
    }

    fn usage(input: u64, output: u64) -> serde_json::Value {
        let counters = serde_json::json!({"inputTokens":input,"outputTokens":output,"cachedInputTokens":input / 2,"reasoningOutputTokens":output / 2,"totalTokens":input + output});
        serde_json::json!({"method":"thread/tokenUsage/updated","params":{"threadId":"worker-thread","turnId":"worker-turn","tokenUsage":{"last":counters,"total":counters,"modelContextWindow":null}}})
    }

    fn observed_tokens(outcome: &codex_app_server::AppServerOutcome) -> Option<u64> {
        outcome
            .token_usage
            .as_ref()
            .map(|usage| usage.input_tokens.checked_add(usage.output_tokens).unwrap())
    }

    fn terminal() -> serde_json::Value {
        serde_json::json!({"method":"turn/completed","params":{"threadId":"worker-thread","turn":{"id":"worker-turn","status":"completed"}}})
    }

    fn complete_messages() -> Vec<serde_json::Value> {
        let mut messages = prefix();
        for (method, status) in [
            ("item/started", "inProgress"),
            ("item/completed", "completed"),
        ] {
            messages.push(serde_json::json!({"method":method,"params":{"threadId":"worker-thread","turnId":"worker-turn","item":{"id":"edit","type":"fileChange","status":status}}}));
        }
        messages.push(usage(35_000, 2_000));
        messages.push(serde_json::json!({"method":"item/started","params":{"threadId":"worker-thread","turnId":"worker-turn","item":{"id":"report","type":"agentMessage"}}}));
        messages.push(serde_json::json!({"method":"item/completed","params":{"threadId":"worker-thread","turnId":"worker-turn","item":{"id":"report","type":"agentMessage","text":"{\"summary\":\"native edit\"}"}}}));
        messages.push(terminal());
        messages
    }

    #[test]
    fn managed_worker_approval_policy_forces_never_for_thread_and_turn() {
        let mut transport = Transport::new(complete_messages());
        let requested_turn = turn();
        assert_eq!(
            requested_turn.approval_policy,
            codex_app_server::AppServerApprovalPolicy::OnRequest
        );
        let outcome = run_managed_worker_app_server_turn(
            &mut transport,
            &requested_turn,
            &command(),
            &ProcessCancellation::new(),
        )
        .unwrap();
        assert_eq!(
            outcome.status,
            codex_app_server::TurnTerminalStatus::Completed
        );
        for method in ["thread/start", "turn/start"] {
            let sent = transport
                .sent
                .iter()
                .find(|v| v["method"] == method)
                .unwrap();
            assert_eq!(sent["params"]["approvalPolicy"], "never");
            assert_eq!(sent["params"]["approvalsReviewer"], "user");
            assert_eq!(sent["params"]["permissions"], "mars_external_codex");
        }
    }

    #[test]
    fn managed_worker_approval_policy_rejects_on_request_echo() {
        let mut messages = complete_messages();
        messages[1]["result"]["approvalPolicy"] = serde_json::json!("on-request");
        let mut transport = Transport::new(messages);
        let cancellation = ProcessCancellation::new();
        let error =
            run_managed_worker_app_server_turn(&mut transport, &turn(), &command(), &cancellation)
                .unwrap_err();
        assert!(error.contains("thread/start"), "{error}");
        assert!(error.contains("outside the requested ceiling"), "{error}");
        assert!(cancellation.is_cancelled());
        assert!(!transport.sent.iter().any(|v| v["method"] == "turn/start"));
    }

    fn reserve(ledger: &RunBudgetLedger) -> crate::supervise_budget::BudgetReservation {
        let BudgetAdmission::Admitted { reservation, .. } = ledger
            .reserve(BudgetReservationRequest {
                role: crate::supervise::AgentRole::Worker,
                tokens: 16_384,
                cost_usd: None,
            })
            .unwrap()
        else {
            panic!("Worker reservation")
        };
        reservation
    }

    #[test]
    fn review714_durable_command_digest_distinguishes_input_files() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            ..Default::default()
        })
        .unwrap();
        let reservation = reserve(&ledger);
        let mut original = command();
        original.bind_live_token_grant(ledger.live_token_grant(reservation.id).unwrap());
        let original_invocation = original.live_budget_invocation().unwrap().unwrap();
        let mut different = original.clone();
        different.bind_live_token_grant(None);
        different
            .read_only_input_files
            .push(PathBuf::from("/private/substituted-schema.json"));
        different.bind_live_token_grant(ledger.live_token_grant(reservation.id).unwrap());
        let different_invocation = different.live_budget_invocation().unwrap().unwrap();
        assert_ne!(
            original_invocation.command_sha256, different_invocation.command_sha256,
            "different admitted command inputs have identical durable receipts"
        );
    }

    #[test]
    fn managed_worker_live_budget_receipt_binds_contents_identity_and_confinement() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("input.json");
        fs::write(&input, b"first input").unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            ..Default::default()
        })
        .unwrap();
        let reservation = reserve(&ledger);
        let grant = ledger.live_token_grant(reservation.id).unwrap();
        let mut original = command();
        original.read_only_input_files.push(input.clone());
        original.bind_live_token_grant(grant.clone());
        let before = original.live_budget_invocation().unwrap().unwrap();
        for mutate in [
            (|spec: &mut ExternalAgentCommand| spec.hidden_roots.push("/new-hidden-root".into()))
                as fn(&mut ExternalAgentCommand),
            |spec| spec.worker_change_required = !spec.worker_change_required,
            |spec| spec.worker_journal_artifacts[0].path = "/new-journal-path".into(),
            |spec| spec.codex_managed_readonly_route = CodexManagedReadonlyRoute::Continuation,
        ] {
            let mut changed = original.clone();
            changed.bind_live_token_grant(None);
            mutate(&mut changed);
            changed.bind_live_token_grant(grant.clone());
            assert_ne!(
                before.command_sha256,
                changed
                    .live_budget_invocation()
                    .unwrap()
                    .unwrap()
                    .command_sha256
            );
        }
        fs::write(&input, b"other input").unwrap();
        assert!(original.live_budget_invocation().is_err());
        let mut changed = original.clone();
        changed.bind_live_token_grant(grant.clone());
        let content_changed = changed.live_budget_invocation().unwrap().unwrap();
        assert_ne!(before.command_sha256, content_changed.command_sha256);
        let replacement = temp.path().join("replacement");
        fs::write(&replacement, b"other input").unwrap();
        fs::rename(replacement, &input).unwrap();
        assert!(changed.live_budget_invocation().is_err());
        changed.bind_live_token_grant(grant);
        assert_ne!(
            content_changed.command_sha256,
            changed
                .live_budget_invocation()
                .unwrap()
                .unwrap()
                .command_sha256
        );
    }

    #[test]
    fn worker_live_grant_rejects_selected_account_and_reservation_substitution() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            ..Default::default()
        })
        .unwrap();
        let reservation = reserve(&ledger);
        let mut spec = command();
        spec.codex_run_account_binding = Some(CodexRunAccountBinding::Selected(
            crate::account_authority::FrozenCodexSelectedBinding {
                authority_socket: None,
                authority_id: "authority".into(),
                provider_id: "codex-cli".into(),
                account_id: "account".into(),
                account_incarnation: "incarnation".into(),
                selection_revision: 1,
            },
        ));
        spec.bind_live_token_grant(ledger.live_token_grant(reservation.id).unwrap());
        let original = spec.live_budget_invocation().unwrap().unwrap();
        let mut changed = spec.clone();
        if let Some(CodexRunAccountBinding::Selected(account)) =
            &mut changed.codex_run_account_binding
        {
            account.selection_revision += 1;
        }
        assert!(changed.live_budget_invocation().is_err());
        assert!(changed.verified_live_token_grant().is_err());
        let other = reserve(
            &RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(220_000),
                ..Default::default()
            })
            .unwrap(),
        );
        assert_eq!(
            other.id, reservation.id,
            "numeric IDs alone do not identify a grant"
        );
        let another = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            ..Default::default()
        })
        .unwrap();
        let other = reserve(&another);
        changed = spec;
        changed.bind_live_token_grant(another.live_token_grant(other.id).unwrap());
        assert_ne!(changed.live_budget_invocation().unwrap().unwrap(), original);
        assert!(
            ledger
                .bind_dispatch(
                    reservation.id,
                    changed.live_budget_invocation().unwrap().unwrap(),
                    changed.bound_live_token_grant().unwrap().unwrap(),
                )
                .is_err(),
            "a different ledger's live grant must not acquire this reservation's receipt"
        );
    }

    #[test]
    fn worker_selection_requires_private_authority_and_preserves_other_routes() {
        let spec = command();
        assert_eq!(
            classify_managed_worker_app_server(&spec, ExternalExecutionRuntime::Verified),
            Ok(true)
        );
        assert!(spec.uses_live_app_server_budget());
        assert!(!should_use_duplex_review(
            &spec,
            ExternalExecutionRuntime::Verified,
            true
        ));
        for shape in [
            "readonly",
            "primary",
            "researcher",
            "auditor",
            "parent",
            "other-runtime",
        ] {
            let mut other = spec.clone();
            match shape {
                "readonly" => other.workspace_access = WorkspaceAccess::ReadOnly,
                "primary" => other.writable_launch_target = WritableLaunchTarget::PrimaryWorktree,
                "other-runtime" => other.invocation = ExternalAgentInvocation::Grok,
                role => other.agent_lifecycle.as_mut().unwrap().role = role.to_string(),
            }
            assert_eq!(
                classify_managed_worker_app_server(&other, ExternalExecutionRuntime::Verified),
                Ok(false),
                "{shape}"
            );
        }
        assert!(!classify_managed_worker_app_server(
            &spec,
            ExternalExecutionRuntime::NonpublishableSimulation
        )
        .unwrap());
        assert!(
            validate_universal_pre_action_coverage(WritableLaunchTarget::PrimaryWorktree).is_err()
        );
        for mutation in [
            "native", "grant", "kind", "journal", "subject", "attempt", "dynamic",
        ] {
            let mut changed = spec.clone();
            match mutation {
                "native" => changed.codex_native_delegation_disabled = false,
                "grant" => changed.assignment_process_launch_grant = None,
                "kind" => changed.assignment_process_launch_kind = None,
                "journal" => changed.worker_journal_artifacts.clear(),
                "subject" => changed.worker_journal_artifacts[0].worker_id = "impostor".into(),
                "attempt" => changed.assignment_process_launch_attempt = Some(2),
                "dynamic" => {
                    changed.codex_managed_readonly_route =
                        CodexManagedReadonlyRoute::InitialWorkerRequests
                }
                _ => unreachable!(),
            }
            assert!(
                classify_managed_worker_app_server(&changed, ExternalExecutionRuntime::Verified)
                    .is_err(),
                "{mutation}"
            );
        }
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let custom = temp.path().join("custom-codex");
        fs::write(&custom, "#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&custom, fs::Permissions::from_mode(0o755)).unwrap();
        let mut custom_spec = spec;
        custom_spec.program = custom;
        let run = run_external_agent_runtime(
            &custom_spec,
            ExternalExecutionRuntime::Verified,
            &ProcessCancellation::new(),
            None,
        );
        assert!(!run.stdout.target_launch_attempted);
        assert!(
            run.error
                .as_deref()
                .unwrap()
                .contains("requires a verified TrustedSystemCodex executable"),
            "{run:?}"
        );
    }

    #[test]
    fn worker_final_argv_prompt_digest_and_helper_survive_audited_preparation() -> Result<()> {
        let (_temp, spec, controls) = worker_journal_append_binding_tests::fixture();
        let spec = spec.with_codex_native_delegation_disabled();
        assert!(audited_codex_app_server_argv(
            &spec,
            &controls,
            EnvironmentVersion::new(0, 144, 3)
        )
        .is_err());
        let mut argv =
            audited_codex_app_server_argv(&spec, &controls, EnvironmentVersion::new(0, 144, 4))?;
        let mut prompt = b"original effective prompt".to_vec();
        let original_profile = external_side_effect_profile(
            &spec,
            Path::new("/nix/store/qwpfszqp550yvlwa6sdjwgh4qw3nhdk9-0.144.4-x86_64-unknown-linux-musl/bin/codex"),
            ExternalProgramTrust::TrustedSystemCodex,
            &controls,
        )?;
        let mut profile = Some(original_profile.clone());
        let unbound_digest = argv_digest(&argv)?;
        let binding = bind_worker_journal_append_operation(
            &spec,
            &controls,
            ExternalExecutionRuntime::Verified,
            ExternalProgramTrust::TrustedSystemCodex,
            &mut prompt,
            &mut profile,
            &mut argv,
        )?
        .context("actual Worker helper binding")?;
        binding.revalidate()?;
        for feature in ["multi_agent", "goals"] {
            assert!(argv
                .windows(2)
                .any(|pair| pair[0] == "--disable" && pair[1] == feature));
            assert!(!argv
                .windows(2)
                .any(|pair| pair[0] == "--enable" && pair[1] == feature));
        }
        let permissions = argv
            .iter()
            .find(|arg| {
                arg.to_string_lossy()
                    .starts_with("permissions.mars_external_codex.filesystem=")
            })
            .unwrap()
            .to_string_lossy();
        assert!(permissions.contains(&toml_basic_string(&binding.helper_path.to_string_lossy())));
        assert!(permissions.contains(":workspace_roots\"={\".\"=\"write\"}"));
        let journal = &controls.exact_writable_artifact_files[0];
        let carrier = journal.path.parent().context("held journal carrier")?;
        // Linux Codex grants the carrier, not a regular-file write root. The
        // production outer profile keeps that directory read-only and mounts
        // only the descriptor-held journal read-write.
        assert!(permissions.contains(&format!(
            "{}=\"write\"",
            toml_basic_string(&carrier.to_string_lossy())
        )));
        assert_ne!(unbound_digest, argv_digest(&argv)?);
        let effective_prompt = String::from_utf8(prompt)?;
        assert!(effective_prompt.starts_with("original effective prompt"));
        assert!(effective_prompt.contains(&serde_json::to_string(&binding.command_prefix()?)?));
        assert!(effective_prompt.contains(&binding.helper_sha256));
        let Some(SideEffectConfinementProfile::ExternalCodex(actual)) = profile else {
            panic!("qualified outer profile")
        };
        let SideEffectConfinementProfile::ExternalCodex(original) = original_profile else {
            panic!("original production profile")
        };
        assert!(actual
            .visible_read_only_roots()
            .contains(&carrier.to_path_buf()));
        assert!(!actual
            .visible_read_write_roots()
            .contains(&carrier.to_path_buf()));
        assert_eq!(
            actual.visible_read_write_files(),
            std::slice::from_ref(&journal.path)
        );
        let mut expected = original.with_visible_read_only_file(&binding.helper_path);
        if let Some(nix_store) = verified_codex_journal_nix_store().filter(|store| {
            !controls.worker_read_only_roots.contains(store)
                && validate_worker_read_only_roots(&spec, &controls, Some(store.as_os_str()))
                    .is_ok_and(|roots| !roots.is_empty())
        }) {
            expected = expected.with_visible_read_only_root(nix_store);
        }
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn worker_live_grant_rejects_changed_inputs_stopped_and_released_reservations() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            ..Default::default()
        })
        .unwrap();
        let held = reserve(&ledger);
        let mut spec = command();
        spec.timeout = Duration::from_secs(1);
        spec.bind_live_token_grant(ledger.live_token_grant(held.id).unwrap());
        assert_eq!(
            spec.verified_live_token_grant().unwrap().unwrap().tokens(),
            220_000
        );
        for mutation in [
            "timeout", "model", "native", "journal", "schema", "hidden", "attempt", "prompt",
        ] {
            let mut changed = spec.clone();
            match mutation {
                "timeout" => changed.timeout += Duration::from_secs(1),
                "model" => changed.model = Some("changed".into()),
                "native" => changed.codex_native_delegation_disabled = false,
                "journal" => changed.worker_journal_artifacts[0].path = "/other".into(),
                "schema" => changed.output_schema = Some("/other".into()),
                "hidden" => changed.hidden_roots.push("/other".into()),
                "attempt" => changed.assignment_process_launch_attempt = Some(2),
                "prompt" => changed.prompt = "/other".into(),
                _ => unreachable!(),
            }
            assert!(changed.verified_live_token_grant().is_err(), "{mutation}");
        }
        spec.verified_live_token_grant().unwrap().unwrap().exhaust();
        assert!(spec.verified_live_token_grant().is_err());
        ledger.release(held.id).unwrap();
        assert!(spec.verified_live_token_grant().is_err());
        assert_eq!(ledger.report().unwrap().consumed.tokens, 0);
        let released_ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            ..Default::default()
        })
        .unwrap();
        let released = reserve(&released_ledger);
        let mut released_spec = command();
        released_spec.bind_live_token_grant(released_ledger.live_token_grant(released.id).unwrap());
        released_ledger.release(released.id).unwrap();
        assert!(released_spec.verified_live_token_grant().is_err());
        let run = run_external_agent_runtime(
            &released_spec,
            ExternalExecutionRuntime::Verified,
            &ProcessCancellation::new(),
            None,
        );
        assert!(!run.stdout.target_launch_attempted);
        assert!(run.authenticated_codex_usage().is_none());
    }

    #[test]
    fn worker_handler_accepts_native_edit_without_hosted_review_or_dynamic_tools() {
        let mut transport = Transport::new(complete_messages());
        let outcome = run_managed_worker_app_server_turn(
            &mut transport,
            &turn(),
            &command(),
            &ProcessCancellation::new(),
        )
        .unwrap();
        assert_eq!(
            outcome.status,
            codex_app_server::TurnTerminalStatus::Completed
        );
        assert!(outcome
            .item_outcomes
            .iter()
            .any(|item| item.item_type == "fileChange"));
        assert_eq!(observed_tokens(&outcome).unwrap(), 37_000);
        assert_eq!(
            outcome.token_usage.as_ref().unwrap().cached_input_tokens,
            17_500
        );
        assert_eq!(
            outcome
                .token_usage
                .as_ref()
                .unwrap()
                .reasoning_output_tokens,
            1_000
        );
        assert!(outcome.final_message.is_some());
        assert!(outcome.auto_reviews.is_empty());
        assert!(
            outcome.duplex_fallback_required,
            "native Worker completion does not manufacture All review coverage"
        );
        let start = transport
            .sent
            .iter()
            .find(|v| v["method"] == "thread/start")
            .unwrap();
        assert_eq!(start["params"]["dynamicTools"], serde_json::json!([]));
        let sent_turn = transport
            .sent
            .iter()
            .find(|v| v["method"] == "turn/start")
            .unwrap();
        assert_eq!(sent_turn["params"]["input"][0]["text"], turn().prompt);
        for mode in [
            "worker-complete",
            "worker-budget",
            "worker-budget-completed",
        ] {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(30_000),
                ..Default::default()
            })
            .unwrap();
            let held = reserve(&ledger);
            let grant = mode
                .starts_with("worker-budget")
                .then(|| ledger.live_token_grant(held.id).unwrap().unwrap());
            let (run, workspace, _temp) =
                contained_read_only_terminal_app_server(mode, "worker", grant).unwrap();
            assert!(run.scratch_quiescence_verified(), "{run:?}");
            assert_eq!(
                fs::read_to_string(workspace.join("README.md")).unwrap(),
                "permitted native Worker edit\n"
            );
            assert_eq!(
                run.authenticated_codex_partial_usage()
                    .unwrap()
                    .total_tokens,
                37_000
            );
            if mode.starts_with("worker-budget") {
                assert!(!run.publishable);
                assert!(ledger.dispatch_stopped());
                assert_eq!(
                    run.authenticated_app_server_usage_complete(),
                    mode == "worker-budget-completed",
                    "{mode}: {run:?}"
                );
            } else {
                assert!(run.error.is_none(), "{run:?}");
                assert!(
                    !run.publishable,
                    "the synthetic executable never acquires provider trust"
                );
                assert!(run.authenticated_app_server_usage_complete());
            }
        }
    }

    #[test]
    fn worker_handler_cancels_approval_expansion_and_unsolicited_worker_requests() {
        for method in [
            "item/commandExecution/requestApproval",
            "item/fileChange/requestApproval",
            "item/permissions/requestApproval",
            "item/tool/call",
        ] {
            let mut messages = prefix();
            messages.push(usage(35_000, 2_000));
            messages.push(serde_json::json!({"id":77,"method":method,"params":{"threadId":"worker-thread","turnId":"worker-turn","itemId":"edit","callId":"call-1","tool":"mars_worker_request","arguments":{},"command":"touch other","cwd":"/workspace","startedAtMs":1}}));
            messages.push(terminal());
            let mut transport = Transport::new(messages);
            let cancellation = ProcessCancellation::new();
            let outcome = run_managed_worker_app_server_turn(
                &mut transport,
                &turn(),
                &command(),
                &cancellation,
            )
            .unwrap();
            assert!(cancellation.is_cancelled(), "{method}");
            assert_eq!(
                outcome.status,
                codex_app_server::TurnTerminalStatus::Failed,
                "{method}"
            );
            assert!(outcome.final_message.is_none());
            assert_eq!(observed_tokens(&outcome).unwrap(), 37_000);
            assert!(
                transport
                    .sent
                    .iter()
                    .any(|v| v["method"] == "turn/interrupt"),
                "{method}"
            );
            assert!(!transport
                .sent
                .iter()
                .any(|v| v["result"]["decision"] == "accept"));
        }
    }

    #[test]
    fn worker_handler_interrupts_equal_and_overshooting_grants_and_keeps_drain_floor() {
        for first_input in [210_000, 211_000] {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(220_000),
                ..Default::default()
            })
            .unwrap();
            let held = reserve(&ledger);
            let grant = ledger.live_token_grant(held.id).unwrap().unwrap();
            let mut spec = command();
            spec.bind_live_token_grant(Some(grant.clone()));
            let mut messages = prefix();
            messages.extend([
                usage(first_input, 10_000),
                serde_json::json!({"id":77,"method":"item/tool/call","params":{}}),
                usage(230_000, 12_000),
                terminal(),
            ]);
            let mut transport = Transport::new(messages);
            let cancellation = ProcessCancellation::new();
            let outcome =
                run_managed_worker_app_server_turn(&mut transport, &turn(), &spec, &cancellation)
                    .unwrap();
            assert!(grant.stopped());
            assert!(cancellation.is_cancelled());
            assert_eq!(observed_tokens(&outcome).unwrap(), 242_000);
            assert_eq!(outcome.status, codex_app_server::TurnTerminalStatus::Failed);
            assert!(outcome
                .protocol_error
                .as_ref()
                .unwrap()
                .contains("token grant exhausted"));
            let interrupt = transport
                .sent
                .iter()
                .position(|v| v["method"] == "turn/interrupt")
                .unwrap();
            assert_eq!(
                interrupt + 1,
                transport.sent.len(),
                "only observations drain after interrupt"
            );
            assert!(matches!(
                ledger
                    .reserve(BudgetReservationRequest {
                        role: crate::supervise::AgentRole::Worker,
                        tokens: 1,
                        cost_usd: None
                    })
                    .unwrap(),
                BudgetAdmission::Refused { .. }
            ));
        }
    }

    #[test]
    fn worker_handler_interrupted_terminal_without_later_usage_keeps_observed_floor() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(65_000),
            ..Default::default()
        })
        .unwrap();
        let BudgetAdmission::Admitted {
            reservation: parent,
            ..
        } = ledger
            .reserve(BudgetReservationRequest {
                role: crate::supervise::AgentRole::ChildOrchestrator,
                tokens: 4_000,
                cost_usd: None,
            })
            .unwrap()
        else {
            panic!("parent reservation")
        };
        ledger
            .reconcile(
                parent.id,
                crate::supervise_budget::UsageMeasurement::Reliable {
                    tokens: 43_233,
                    cost_usd: None,
                },
            )
            .unwrap();
        let held = reserve(&ledger);
        let grant = ledger.live_token_grant(held.id).unwrap().unwrap();
        assert_eq!(grant.tokens(), 21_767);
        let mut spec = command();
        spec.bind_live_token_grant(Some(grant.clone()));
        let mut messages = prefix();
        messages.extend([
            usage(18_965, 360), usage(38_557, 564),
            serde_json::json!({"id":4,"result":{}}),
            serde_json::json!({"method":"thread/status/changed","params":{"threadId":"worker-thread","status":{"type":"idle"}}}),
            serde_json::json!({"method":"turn/completed","params":{"threadId":"worker-thread","turn":{"id":"worker-turn","status":"interrupted","error":null}}}),
        ]);
        let mut transport = Transport::new(messages);
        let cancellation = ProcessCancellation::new();
        let outcome =
            run_managed_worker_app_server_turn(&mut transport, &turn(), &spec, &cancellation)
                .unwrap();
        assert!(
            transport.incoming.is_empty(),
            "interrupted terminal was not drained"
        );
        assert!(grant.stopped());
        assert!(cancellation.is_cancelled());
        assert_eq!(observed_tokens(&outcome), Some(39_121));
        assert_eq!(outcome.status, codex_app_server::TurnTerminalStatus::Failed);
        assert!(outcome.final_message.is_none());
        assert!(outcome
            .protocol_error
            .as_deref()
            .unwrap()
            .contains("token grant exhausted"));
        assert_eq!(
            transport
                .sent
                .iter()
                .filter(|v| v["method"] == "turn/interrupt")
                .count(),
            1
        );
        ledger
            .reconcile(
                held.id,
                crate::supervise_budget::UsageMeasurement::Estimated {
                    tokens: 39_121,
                    cost_usd: None,
                },
            )
            .unwrap();
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 82_354);
        assert!(!report.usage_complete);
        assert_eq!(report.active_reservations, 0);
        assert_eq!(report.reserved.tokens, 0);
        assert!(matches!(
            ledger
                .reserve(BudgetReservationRequest {
                    role: crate::supervise::AgentRole::Worker,
                    tokens: 1_000,
                    cost_usd: None,
                })
                .unwrap(),
            BudgetAdmission::Refused { .. }
        ));
    }

    #[test]
    fn worker_handler_retains_partial_floor_and_missing_usage_on_protocol_failure() {
        for failure in [
            "eof",
            "foreign",
            "decreasing",
            "malformed",
            "duplicate",
            "truncated",
            "cancelled",
            "missing",
        ] {
            let mut messages = prefix();
            if failure != "missing" {
                messages.push(usage(35_000, 2_000));
            }
            let mut invalid = usage(40_000, 2_000);
            match failure {
                "foreign" => {
                    invalid["params"]["turnId"] = serde_json::json!("foreign");
                    messages.push(invalid);
                }
                "decreasing" => messages.push(usage(1, 1)),
                "malformed" => {
                    invalid["params"]["tokenUsage"]["total"]["cachedInputTokens"] =
                        serde_json::json!(50_000);
                    messages.push(invalid);
                }
                "missing" => messages.push(terminal()),
                _ => {}
            }
            let mut transport = Transport::new(messages);
            let cancellation = ProcessCancellation::new();
            if failure == "cancelled" {
                transport.cancel_on_eof = Some(cancellation.clone());
            }
            if failure == "duplicate" {
                let duplicated = usage(40_000, 2_000).to_string().replace(
                    "\"inputTokens\":40000",
                    "\"inputTokens\":40000,\"inputTokens\":1",
                );
                transport.incoming.push_back(duplicated.into_bytes());
            }
            if failure == "truncated" {
                let mut truncated = usage(40_000, 2_000).to_string().into_bytes();
                truncated.pop();
                transport.incoming.push_back(truncated);
            }
            let outcome = run_managed_worker_app_server_turn(
                &mut transport,
                &turn(),
                &command(),
                &cancellation,
            )
            .unwrap();
            if failure == "missing" {
                assert!(outcome.token_usage.is_none(), "missing usage is never zero");
            } else {
                assert_eq!(observed_tokens(&outcome).unwrap(), 37_000, "{failure}");
                assert_eq!(outcome.status, codex_app_server::TurnTerminalStatus::Failed);
                assert!(cancellation.is_cancelled());
                assert!(outcome.final_message.is_none());
            }
        }
    }
}

fn role_evidence_prelaunch_test_policy() -> crate::selection::routing_policy::FrozenRoutingPolicy {
    use crate::selection::routing_policy::{FrozenRoutingPolicy, LoadedRoutingPolicy};
    let policy: LoadedRoutingPolicy = serde_json::from_str(concat!(
        r#"{"schema_version":1,"policy_id":"public-role-evidence-fixture","tree":{"coordinated_complexity_min":5000,"coordinated_risk_min":5000,"coordinated_horizon_min":5000,"coordinated_context_tokens_min":1000,"coordinated_scope_paths_min":2,"min_independent_groups":2,"max_workers":2,"max_depth":2},"#,
        r#""default_role":{"preferred_effort":null,"minimum_effort":null,"require_measured_quality":false,"minimum_quality_basis_points":0,"minimum_samples":0},"role_preferences":{},"#,
        r#""objective":{"accepted_cycle_cost_weight":1,"rejected_attempt_weight":1,"effort_distance_weight":1,"unknown_evidence_penalty":1},"unknown_access_policy":"reject"}"#,
    )).unwrap();
    let sha256 = sha256_hex(&serde_json::to_vec(&policy).unwrap());
    FrozenRoutingPolicy {
        policy,
        sha256,
        source: "public-synthetic-fixture".to_string(),
    }
}

#[test]
fn role_execution_evidence_prelaunch_preserves_absent_and_legacy_policy() {
    assert!(validate_role_execution_evidence_before_launch(None, None).is_ok());
    let policy = role_evidence_prelaunch_test_policy();
    assert!(validate_role_execution_evidence_before_launch(Some(&policy), None).is_ok());
    assert!(validate_role_execution_evidence_before_launch(Some(&policy), Some("Auditor")).is_ok());
}

#[test]
fn role_execution_evidence_prelaunch_refuses_explicit_requirements_and_preserves_whole_role_fallback(
) {
    use crate::selection::routing_policy::{
        ExecutionEvidenceBasis, RoleExecutionEvidenceRequirements,
    };
    for basis in [
        ExecutionEvidenceBasis::NativeObserved,
        ExecutionEvidenceBasis::SourceQualifiedApplied,
    ] {
        let mut policy = role_evidence_prelaunch_test_policy();
        policy
            .policy
            .role_preferences
            .insert("LegacyRole".to_string(), policy.policy.default_role.clone());
        policy.policy.default_role.execution_evidence_requirements =
            Some(RoleExecutionEvidenceRequirements {
                model: basis,
                effort: basis,
                permissions: basis,
            });
        policy.sha256 = sha256_hex(&serde_json::to_vec(&policy.policy).unwrap());
        assert!(
            validate_role_execution_evidence_before_launch(Some(&policy), Some("Auditor")).is_err()
        );
        assert!(
            validate_role_execution_evidence_before_launch(Some(&policy), Some("LegacyRole"))
                .is_ok()
        );
        for role in [None, Some(""), Some(" ")] {
            assert_eq!(
                validate_role_execution_evidence_before_launch(Some(&policy), role),
                Err("explicit role execution evidence requires an exact lifecycle role binding",)
            );
        }
        policy.sha256 = "0".repeat(64);
        assert_eq!(
            validate_role_execution_evidence_before_launch(Some(&policy), Some("LegacyRole")),
            Err("role execution evidence policy binding is invalid",)
        );
    }
}

#[test]
fn role_execution_evidence_policy_guard_restores_previous_thread_state() {
    use crate::selection::routing_policy::{bind_routing_policy, current_routing_policy};
    let before = current_routing_policy();
    let policy = role_evidence_prelaunch_test_policy();
    {
        let _outer = bind_routing_policy(Some(policy.clone())).unwrap();
        {
            let _inner = bind_routing_policy(None).unwrap();
            assert!(current_routing_policy().is_none());
        }
        assert_eq!(current_routing_policy(), Some(policy));
    }
    assert_eq!(current_routing_policy(), before);
}

#[test]
fn role_execution_evidence_common_entry_refuses_before_executable_preflight() {
    use crate::selection::routing_policy::{
        bind_routing_policy, ExecutionEvidenceBasis, RoleExecutionEvidenceRequirements,
    };
    for basis in [
        ExecutionEvidenceBasis::NativeObserved,
        ExecutionEvidenceBasis::SourceQualifiedApplied,
    ] {
        let mut policy = role_evidence_prelaunch_test_policy();
        policy.policy.default_role.execution_evidence_requirements =
            Some(RoleExecutionEvidenceRequirements {
                model: basis,
                effort: basis,
                permissions: basis,
            });
        policy.sha256 = sha256_hex(&serde_json::to_vec(&policy.policy).unwrap());
        let _policy_guard = bind_routing_policy(Some(policy)).unwrap();
        let spec = ExternalAgentCommand::codex_read_only_consultant(
            "role-evidence-unlaunchable-sentinel",
            "role-evidence-unlaunchable-sentinel/workspace",
            "role-evidence-unlaunchable-sentinel/prompt",
            "role-evidence-unlaunchable-sentinel/log",
            "role-evidence-unlaunchable-sentinel/report",
            Duration::from_secs(1),
        )
        .with_agent_lifecycle(
            "role-evidence-unlaunchable-sentinel/registry",
            "Auditor",
            "public-role-evidence-test-run",
            "arbiter",
        );
        let cancellation = ProcessCancellation::new();
        assert!(!cancellation.is_cancelled());
        let run = run_external_agent_runtime(
            &spec,
            ExternalExecutionRuntime::Verified,
            &cancellation,
            None,
        );
        assert_eq!(
            run.error.as_deref(),
            Some("required role execution evidence is unsupported or unqualified before launch")
        );
        assert_eq!(run.environment_failures().len(), 1);
        assert_eq!(
            run.environment_failures()[0].category,
            EnvironmentFailureCategory::SandboxUnavailable
        );
        assert!(run.environment_failures()[0].requirement.is_none());
        let metadata = &run.stdout.run_metadata;
        assert!(!metadata.environment_preflight_process_started);
        assert!(metadata.environment_preflight_results.is_empty());
        assert!(metadata.fixed_version_probe_evidence.is_none());
        assert!(!run.stdout.target_launch_attempted);
        assert!(run.process_tree.is_none());
        assert!(run.side_effects.is_none());
        assert!(run.output_last_message.is_none());
        assert!(run.stdout.bytes.is_empty());
        assert!(run.stderr.bytes.is_empty());
        assert!(run.stdout.text.is_empty());
        assert!(run.stderr.text.is_empty());
        assert!(metadata.grok_native_usage.is_none());
        assert!(metadata.codex_cli_usage.is_none());
        assert!(!metadata.codex_cli_usage_complete);
        assert!(!metadata.codex_app_server_usage_complete);
        assert!(metadata.codex_app_server_parent_evidence.is_none());
        assert!(metadata.claude_native_evidence.is_none());
        assert!(metadata.gemini_bridge.is_none());
        assert!(metadata.grok_read_only_filesystem.is_none());
        assert!(metadata.grok_read_only_completion_facts.is_none());
        assert!(run.grok_stream_usage_evidence.is_none());
        assert!(run.codex_permissions.is_none());
        assert!(run.exit_code.is_none());
        assert!(!run.publishable);
        assert!(!run.timed_out);
        assert!(!cancellation.is_cancelled());
    }
}

#[test]
fn selected_merge_snapshot_rejects_command_context_drift() {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/neutral",
        "/prompt",
        "/log",
        "/output",
        Duration::from_secs(1),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly)
    .with_agent_lifecycle("/primary", "Auditor", "merge-run", "merge-arbiter");
    let baseline = selected_merge_command_snapshot(&command);
    for field in 0..9 {
        let mut drifted = command.clone();
        match field {
            0 => drifted.program = "/foreign/executable".into(),
            1 => drifted.cwd = "/foreign/workspace".into(),
            2 => drifted.model = Some("foreign-model".into()),
            3 => drifted.reasoning_effort = Some("foreign-effort".into()),
            4 => drifted.workspace_access = WorkspaceAccess::ReadWrite,
            5 => drifted.output_schema = Some("/foreign/schema".into()),
            6 => drifted.output_last_message = "/foreign/output".into(),
            7 => drifted.agent_lifecycle.as_mut().unwrap().role = "Worker".into(),
            8 => drifted.codex_run_account_binding = Some(CodexRunAccountBinding::Missing),
            _ => unreachable!(),
        }
        assert_ne!(
            baseline,
            selected_merge_command_snapshot(&drifted),
            "context field {field}"
        );
    }
}

#[test]
fn selected_merge_native_public_shape_refuses_at_common_sink() {
    let _guard = crate::selection::routing_policy::bind_routing_policy(None).unwrap();
    let mut command = ExternalAgentCommand::codex(
        "selected-merge-unlaunchable-sentinel",
        "/neutral",
        "/prompt",
        "/log",
        "/output",
        Duration::from_secs(1),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly)
    .with_agent_lifecycle(
        "/primary",
        crate::supervise::AgentRole::Auditor.as_str(),
        "merge-run",
        "merge-arbiter",
    )
    .with_runtime_adapter(
        RuntimeId::Grok,
        RuntimeAdapterConfig::defaults(RuntimeId::Grok),
    );
    command.hidden_roots.push("/primary".into());
    command.output_schema = Some("/schema".into());
    command.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::MergeArbiter);
    assert!(merge_arbiter_command_is_merge_shaped(&command));
    assert!(!assignment_process_launch_kind_allowed_for_invocation(
        AssignmentProcessLaunchKind::MergeArbiter,
        &command
    ));
    let report = run_external_agent_runtime(
        &command,
        ExternalExecutionRuntime::Verified,
        &ProcessCancellation::new(),
        None,
    );
    assert!(report.error.is_some());
    assert!(
        !report
            .stdout
            .run_metadata
            .environment_preflight_process_started
    );
    assert!(!report.stdout.target_launch_attempted);
    assert!(report.process_tree.is_none());
    assert!(report.output_last_message().is_none());
    assert!(report
        .stdout
        .run_metadata
        .selected_merge_completion
        .is_none());
    assert!(!report.publishable);
}

#[test]
fn selected_merge_wire_flags_cannot_restore_private_completion() -> Result<()> {
    let command = ExternalAgentCommand::codex(
        "codex",
        "/neutral",
        "/prompt",
        "/log",
        "/output",
        Duration::from_secs(1),
    );
    let mut report = failed_external_run(
        &command,
        Instant::now(),
        Vec::new(),
        false,
        "not executed".to_string(),
    );
    report.exit_code = Some(0);
    report.error = None;
    report.publishable = true;
    report.output_last_message = Some(b"public report claims success".to_vec());
    assert!(report.qualified_merge_arbiter_output(&command).is_err());
    let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&report)?)?;
    assert!(restored
        .stdout
        .run_metadata
        .selected_merge_completion
        .is_none());
    assert!(restored.qualified_merge_arbiter_output(&command).is_err());
    Ok(())
}

#[test]
fn a_likely_oom_kill_in_the_process_error_is_a_typed_environment_failure() -> Result<()> {
    let spec = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    let detail = format!(
        "external agent {}: memory.events oom_kill of /sys/fs/cgroup/app.slice rose from 34 to 35 while systemd containment unit mars-process-1-2.service ran (the slice counter also counts other units)",
        crate::process_runner::OOM_KILL_FAILURE_MARKER
    );
    let mut report = failed_external_run(&spec, Instant::now(), vec![], false, detail.clone());
    retain_oom_kill_failure(&mut report);
    retain_oom_kill_failure(&mut report);
    assert_eq!(report.environment_failures().len(), 1);
    let failure = &report.environment_failures()[0];
    assert_eq!(failure.category, EnvironmentFailureCategory::OomKilled);
    assert_eq!(serde_json::to_value(failure.category)?, "oom_killed");
    assert_eq!(failure.summary, detail);
    assert!(!failure.remediation.is_empty());
    assert_eq!(report.error.as_deref(), Some(detail.as_str()));
    assert!(!report.succeeded());
    let mut unrelated = failed_external_run(
        &spec,
        Instant::now(),
        vec![],
        false,
        "external agent exited with status 1".to_string(),
    );
    retain_oom_kill_failure(&mut unrelated);
    assert!(unrelated.environment_failures().is_empty());
    Ok(())
}

#[test]
fn grok_native_transport_failure_is_environment_and_timeout_alone_stays_unknown() -> Result<()> {
    let spec = ExternalAgentCommand::codex(
        "codex",
        "/workspace",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    for (invocation, detail, expected) in [
        (ExternalAgentInvocation::Grok, "external agent timed out after 1200 seconds", false),
        (ExternalAgentInvocation::Grok, "Grok native inference failure tail (last <=8 events): shell.turn.inference_retry: dns error: failed to lookup address information", true),
        (ExternalAgentInvocation::Grok, "Grok native inference failure tail (last <=8 events): shell.turn.inference_failed: client error (Connect)", true),
        (ExternalAgentInvocation::Grok, "Grok native inference failure tail (last <=8 events): inference failure (detail redacted; cause unknown)", false),
        (ExternalAgentInvocation::CodexSupervisor, "Grok native inference failure tail (last <=8 events): client error (Connect)", false),
    ] {
        let mut report = failed_external_run(&spec, Instant::now(), vec![], true, detail.to_string());
        retain_grok_native_failure(&mut report, invocation);
        assert_eq!(!report.environment_failures().is_empty(), expected);
        if expected {
            assert_eq!(report.environment_failures()[0].category, EnvironmentFailureCategory::NetworkUnavailable);
            assert_eq!(serde_json::to_value(report.environment_failures()[0].category)?, "network_unavailable");
        }
        assert_eq!(report.error.as_deref(), Some(detail));
        assert!(!report.succeeded());
        assert!(report.grok_stream_usage_evidence.is_none());
        assert!(report.process_tree.is_none());
    }
    Ok(())
}

#[test]
fn grok_native_auth_failure_is_environment_and_fails_closed() -> Result<()> {
    let spec = ExternalAgentCommand::codex(
        "grok",
        "/workspace",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    let detail = "Grok native inference failure tail (last <=8 events): shell.turn.inference_failed: provider_auth_required";
    let mut mixed = failed_external_run(
        &spec,
        Instant::now(),
        vec![],
        true,
        format!("{detail}; shell.turn.inference_retry: client error (Connect)"),
    );
    retain_grok_native_failure(&mut mixed, ExternalAgentInvocation::Grok);
    assert!(mixed
        .environment_failures()
        .iter()
        .any(|failure| failure.category == EnvironmentFailureCategory::ProviderAuthRequired));
    assert!(mixed
        .environment_failures()
        .iter()
        .any(|failure| failure.category == EnvironmentFailureCategory::NetworkUnavailable));
    assert!(!mixed.succeeded());
    for invocation in [
        ExternalAgentInvocation::Grok,
        ExternalAgentInvocation::CodexSupervisor,
    ] {
        let mut report =
            failed_external_run(&spec, Instant::now(), vec![], true, detail.to_string());
        retain_grok_native_failure(&mut report, invocation);
        if invocation == ExternalAgentInvocation::Grok {
            assert_eq!(report.environment_failures().len(), 1);
            assert_eq!(
                report.environment_failures()[0].category,
                EnvironmentFailureCategory::ProviderAuthRequired
            );
            assert_eq!(
                serde_json::to_value(report.environment_failures()[0].category)?,
                "provider_auth_required"
            );
            assert!(report.environment_blocked());
        } else {
            assert!(report.environment_failures().is_empty());
        }
        assert!(!report.succeeded());
        assert!(!report.publishable);
        assert!(report.grok_stream_usage_evidence.is_none());
    }
    // The same projection is used for held error/cancellation captures, before
    // summarized stdout can discard the error event.
    let captured = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/runtime_adapter/grok/not-signed-in.streaming-json"
    ));
    for (stdout, stderr) in [
        (captured.as_slice(), b"".as_slice()),
        (b"".as_slice(), captured.as_slice()),
        (
            b"{\"type\":\"error\",\"message\":\"HTTP 401\"}\n".as_slice(),
            b"".as_slice(),
        ),
        (
            b"".as_slice(),
            b"{\"type\":\"error\",\"message\":\"Unauthenticated\"}\n".as_slice(),
        ),
    ] {
        let mut report = failed_external_run(
            &spec,
            Instant::now(),
            vec![],
            true,
            "interrupted".to_string(),
        );
        retain_grok_stream_auth_failure(&mut report, ExternalAgentInvocation::Grok, stdout, stderr);
        assert_eq!(
            report.environment_failures()[0].category,
            EnvironmentFailureCategory::ProviderAuthRequired
        );
        retain_grok_stream_auth_failure(&mut report, ExternalAgentInvocation::Grok, stdout, stderr);
        assert_eq!(report.environment_failures().len(), 1);
        assert_eq!(
            serde_json::to_value(report.environment_failures()[0].category)?,
            "provider_auth_required"
        );
        assert!(report.environment_blocked());
        assert!(report
            .error
            .as_deref()
            .unwrap()
            .contains("provider_auth_required"));
        assert!(!report.publishable);
        assert!(!report.succeeded());
    }
    Ok(())
}

#[test]
fn provider_setup_refusals_retain_requested_containment_without_granting_custody() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let spec = ExternalAgentCommand::codex(
        "synthetic-provider",
        temp.path(),
        temp.path().join("prompt"),
        temp.path().join("events"),
        temp.path().join("result"),
        Duration::from_secs(1),
    );
    for profile in [
        SideEffectConfinementProfileKind::ExternalCodex,
        SideEffectConfinementProfileKind::ExternalClaude,
        SideEffectConfinementProfileKind::ExternalCursor,
        SideEffectConfinementProfileKind::GeminiOfflineBridge,
        SideEffectConfinementProfileKind::GeminiOnlineBridge,
        SideEffectConfinementProfileKind::ExternalGrok,
    ] {
        for timeout in [false, true] {
            let error = if timeout {
                ProcessRunError::SetupTimeout {
                    label: "synthetic provider".into(),
                    command: "synthetic target".into(),
                    phase: "pre-release setup",
                    source: std::io::Error::from(std::io::ErrorKind::TimedOut),
                }
            } else {
                ProcessRunError::TeeConflict {
                    label: "synthetic provider".into(),
                    stdout: "synthetic-tee".into(),
                    stderr: "synthetic-tee".into(),
                }
            };
            let mut report =
                failed_external_run(&spec, Instant::now(), vec![], false, "refused".into());
            report.stdout.target_launch_attempted = true;
            retain_pre_release_refusal_evidence(&mut report, &error, profile);
            assert_eq!(report.timed_out, timeout);
            assert_eq!(
                report.process_tree,
                Some(ProcessTreeEvidence::Unverified(
                    ContainmentBackend::SystemdUserService
                ))
            );
            assert_eq!(
                report.side_effects,
                Some(SideEffectConfinementEvidence::Unverified(profile))
            );
            assert_eq!(report.stdout.target_launch_attempted, timeout);
            assert!(!report.publishable);
            assert_eq!(report.scratch_quiescence_verified(), !timeout);
            report
                .stdout
                .run_metadata
                .environment_preflight_process_started = true;
            report
                .stdout
                .run_metadata
                .environment_preflight_quiescence_verified = false;
            assert!(!report.scratch_quiescence_verified());
            report
                .stdout
                .run_metadata
                .environment_preflight_quiescence_verified = true;
            assert_eq!(report.scratch_quiescence_verified(), !timeout);
            let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&report)?)?;
            assert_eq!(restored.process_tree, report.process_tree);
            assert_eq!(restored.side_effects, report.side_effects);
            assert!(!restored.publishable);
            assert!(!restored.scratch_quiescence_verified());
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn q714_missing_git_attribution_refuses_before_provider_release() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    let mut local = git2::Config::open(&common.join("config"))?;
    for key in ["user.name", "user.email"] {
        let _ = local.remove(key);
    }
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = crate::supervise::configure_assignment_phase_command_for_test(
        managed_git_command(&child, &incoming),
        crate::supervise::AssignmentPhase::Execution,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    assert_eq!(command.workspace_access, WorkspaceAccess::ReadWrite);
    let before = snapshot_managed_git_tree(&common)?;
    let error = protected_worktree_controls(&command)
        .err()
        .context("writable managed child without attribution was admitted")?;
    assert!(error.to_string().contains("user.name"));
    assert!(error.to_string().contains("user.email"));
    // Refuse while preparing the projected config, before creating private storage.
    assert_eq!(snapshot_managed_git_tree(&common)?, before);
    assert!(!child_git_dir.join(MANAGED_CHILD_PRIVATE_GIT_DIR).exists());
    let run = run_external_agent_nonpublishable_simulation(&command);
    assert!(!run.stdout.target_launch_attempted);
    assert!(
        !run.stdout
            .run_metadata
            .environment_preflight_process_started
    );
    let failure = run
        .environment_failures()
        .first()
        .context("typed preflight failure")?;
    assert_eq!(
        serde_json::to_value(failure.category)?,
        "missing_git_attribution"
    );
    assert!(failure
        .remediation
        .iter()
        .any(|item| item.scope == EnvironmentRemediationScope::ProjectLocal));
    assert_eq!(snapshot_managed_git_tree(&common)?, before);
    assert_eq!(
        crate::git_repository::open(&primary)?
            .head()?
            .peel_to_commit()?
            .id(),
        crate::git_repository::open(&child)?
            .head()?
            .peel_to_commit()?
            .id()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn q714_configured_git_attribution_proceeds_after_typed_refusal() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let mut local = git2::Config::open(&common.join("config"))?;
    for key in ["user.name", "user.email"] {
        let _ = local.remove(key);
    }
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = crate::supervise::configure_assignment_phase_command_for_test(
        managed_git_command(&child, &incoming),
        crate::supervise::AssignmentPhase::Execution,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    assert!(
        protected_worktree_controls(&command).is_err(),
        "missing identity must refuse first"
    );
    local.set_str("user.name", "Approved Fixture Owner")?;
    local.set_str("user.email", "approved-fixture@example.invalid")?;
    let controls = protected_worktree_controls(&command)?;
    let metadata = controls.managed_git.context("configured managed Git")?;
    let projected = git2::Config::open(&metadata.private_git_dir.join("config"))?;
    assert_eq!(projected.get_string("user.name")?, "Approved Fixture Owner");
    assert_eq!(
        projected.get_string("user.email")?,
        "approved-fixture@example.invalid"
    );
    verify_managed_git_boundary_after_launch(&metadata)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn static_preflight_passes_then_launch_still_refuses_missing_attribution() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, _child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    clear_group_world_write(&primary)?;
    clear_group_world_write(&common)?;
    assert!(
        static_repository_conditions(&primary)?.is_empty(),
        "configured fixture passes static preflight"
    );
    let mut local = git2::Config::open(&common.join("config"))?;
    for key in ["user.name", "user.email"] {
        let _ = local.remove(key);
    }
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = crate::supervise::configure_assignment_phase_command_for_test(
        managed_git_command(&child, &incoming),
        crate::supervise::AssignmentPhase::Execution,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    let error = protected_worktree_controls(&command)
        .err()
        .context("launch must still refuse missing attribution")?;
    let message = error.to_string();
    assert!(message.contains("user.name"), "{message}");
    assert!(message.contains("user.email"), "{message}");
    assert!(
        !message.contains("retained from a prior run is stale"),
        "{message}"
    );
    assert!(
        !message.contains("Preserve the repository attribution and hook policy"),
        "{message}"
    );
    let findings = static_repository_conditions(&primary)?;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].message.contains("user.name"),
        "{}",
        findings[0].message
    );
    assert!(
        findings[0]
            .message
            .contains("Preserve the repository attribution and hook policy"),
        "{}",
        findings[0].message
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn static_preflight_names_stale_retained_config_and_launch_keeps_its_message() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (primary, child, common, child_git_dir) = create_linked_git_metadata_fixture(temp.path())?;
    clear_group_world_write(&primary)?;
    clear_group_world_write(&common)?;
    assert!(static_repository_conditions(&primary)?.is_empty());
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = crate::supervise::configure_assignment_phase_command_for_test(
        managed_git_command(&child, &incoming),
        crate::supervise::AssignmentPhase::Execution,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    let controls = protected_worktree_controls(&command)?;
    let metadata = controls.managed_git.context("configured managed Git")?;
    fs::write(
        metadata.private_git_dir.join("config"),
        b"not-the-fixed-policy\n",
    )?;
    let launch_error = protected_worktree_controls(&command)
        .err()
        .context("launch must still refuse a changed private Git config")?;
    let launch_message = launch_error.to_string();
    assert!(
        launch_message.contains("managed child private Git config changed from its fixed policy"),
        "{launch_message}"
    );
    assert!(
        !launch_message.contains("retained from a prior run is stale"),
        "{launch_message}"
    );
    let findings = static_repository_conditions(&primary)?;
    assert!(
        findings.iter().any(|finding| {
            finding.message.contains("changed from its fixed policy")
                && finding
                    .message
                    .contains("retained from a prior run is stale")
                && finding.message.contains(MANAGED_CHILD_PRIVATE_GIT_DIR)
        }),
        "{findings:?}"
    );
    assert!(child_git_dir.join(MANAGED_CHILD_PRIVATE_GIT_DIR).exists());
    let _ = common;
    Ok(())
}

#[cfg(unix)]
#[test]
fn rp714_read_only_missing_git_attribution_is_allowed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let mut local = git2::Config::open(&common.join("config"))?;
    for key in ["user.name", "user.email"] {
        let _ = local.remove(key);
    }
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = crate::supervise::configure_assignment_phase_command_for_test(
        managed_git_command(&child, &incoming),
        crate::supervise::AssignmentPhase::Planning,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
    assert!(protected_worktree_controls(&command)?.managed_git.is_some());
    Ok(())
}

#[cfg(unix)]
#[test]
fn rp714_each_missing_git_attribution_key_has_typed_refusal() -> Result<()> {
    let mut mismatches = Vec::new();
    for missing in ["user.name", "user.email"] {
        let temp = tempfile::tempdir()?;
        let (_primary, child, common, _child_git_dir) =
            create_linked_git_metadata_fixture(temp.path())?;
        let mut local = git2::Config::open(&common.join("config"))?;
        local.remove(missing)?;
        let incoming = temp.path().join("incoming");
        fs::create_dir(&incoming)?;
        let command = crate::supervise::configure_assignment_phase_command_for_test(
            managed_git_command(&child, &incoming),
            crate::supervise::AssignmentPhase::Execution,
            &[PathBuf::from("RELEASE_NOTES.md")],
        )?;
        let err = protected_worktree_controls(&command).unwrap_err();
        eprintln!("R-P714 missing {missing}: {err:#}");
        let run = run_external_agent_nonpublishable_simulation(&command);
        assert!(!run.stdout.target_launch_attempted);
        let failure = run
            .environment_failures()
            .first()
            .context("environment failure")?;
        eprintln!("R-P714 missing {missing} category={:?}", failure.category);
        if !err.is::<ManagedChildPreflightRefusal>()
            || failure.category != EnvironmentFailureCategory::MissingGitAttribution
        {
            mismatches.push(missing);
        }
    }
    assert!(
        mismatches.is_empty(),
        "missing keys had no typed attribution refusal: {mismatches:?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn rp714_gemini_bootstrap_preserves_typed_attribution_refusal() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (_primary, child, common, _child_git_dir) =
        create_linked_git_metadata_fixture(temp.path())?;
    let mut local = git2::Config::open(&common.join("config"))?;
    for key in ["user.name", "user.email"] {
        local.remove(key)?;
    }
    let incoming = temp.path().join("incoming");
    fs::create_dir(&incoming)?;
    let command = crate::supervise::configure_assignment_phase_command_for_test(
        managed_git_command(&child, &incoming),
        crate::supervise::AssignmentPhase::Execution,
        &[PathBuf::from("RELEASE_NOTES.md")],
    )?;
    // Exercise the real bridge launch-result boundary with a real protected-
    // worktree refusal. This stops before any Gemini account/provider work.
    let error = protected_worktree_controls(&command)
        .unwrap_err()
        .context("Gemini protected-worktree preparation");
    let mut report = failed_external_run(
        &command,
        Instant::now(),
        vec!["Gemini managed OAuth bootstrap".into()],
        false,
        "Gemini managed Worker did not complete".into(),
    );
    gemini_bridge::record_bootstrap_refusal(&mut report, &error);
    assert!(!report.stdout.target_launch_attempted);
    assert!(
        !report
            .stdout
            .run_metadata
            .environment_preflight_process_started
    );
    let failure = report
        .environment_failures()
        .first()
        .context("Gemini typed preflight refusal")?;
    assert_eq!(
        failure.category,
        EnvironmentFailureCategory::MissingGitAttribution
    );
    assert!(failure.remediation.iter().any(|item| item.scope
        == EnvironmentRemediationScope::ProjectLocal
        && item.guidance.contains("user.name")
        && item.guidance.contains("user.email")));
    assert!(report.environment_blocked());

    // Unrelated bootstrap errors must keep their original classification.
    let mut unrelated =
        failed_external_run(&command, Instant::now(), vec![], false, "bootstrap".into());
    gemini_bridge::record_bootstrap_refusal(
        &mut unrelated,
        &anyhow::anyhow!("other bootstrap error"),
    );
    assert!(unrelated.environment_failures().is_empty());
    assert!(unrelated
        .error
        .as_deref()
        .unwrap()
        .contains("other bootstrap error"));
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn unsupported_private_storage_fails_closed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("codex-home");
    let error = SecureOutputRoot::open_or_create(&output).unwrap_err();
    assert!(error
        .to_string()
        .contains("secure output capabilities are not implemented"));
    assert!(!output.exists());
    let private = temp.path().join("owner-private");
    let error = crate::safe_state::SafeRoot::open_or_create(&private).unwrap_err();
    assert!(error.to_string().contains("owner-private"));
    assert!(!private.exists());
    Ok(())
}
