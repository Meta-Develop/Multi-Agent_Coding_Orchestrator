use super::*;
use crate::supervise::scheduler::normal_intake_observations;
use coding_agent_manager_lib::account_authority::ModelAccessOutcome;
use std::os::unix::fs::PermissionsExt;

struct DeviceFixture {
    root: tempfile::TempDir,
    codex: PathBuf,
    grok: PathBuf,
}

impl DeviceFixture {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let codex = root.path().join("usr/bin/codex");
        let grok = root.path().join("run/current-system/sw/bin/grok");
        fs::create_dir_all(codex.parent().unwrap())?;
        fs::write(&codex, "#!/bin/sh\ntouch \"${0}.executed\"\nexit 99\n")?;
        fs::set_permissions(&codex, fs::Permissions::from_mode(0o555))?;
        // Existing thread-local trusted-system fixture substitutes only the
        // location; production executable/ancestor permission checks still run.
        crate::external_agent::set_injected_trusted_codex_executable_for_test(Some(codex.clone()));
        Ok(Self { root, codex, grok })
    }

    fn qualify(&self, runtime: SupervisorRuntime) -> Result<PathBuf> {
        let program = match runtime {
            SupervisorRuntime::Codex => PathBuf::from("codex"),
            SupervisorRuntime::Grok => {
                crate::runtime_adapter::grok::resolve_configured_grok_executable(Some(
                    self.grok.as_os_str(),
                ))?
            }
            _ => bail!("unexpected fixture runtime"),
        };
        crate::external_agent::qualify_runtime_executable_for_selection(
            runtime,
            &program,
            self.root.path(),
        )
    }
}

impl Drop for DeviceFixture {
    fn drop(&mut self) {
        crate::external_agent::set_injected_trusted_codex_executable_for_test(None);
        assert!(!self.codex.with_extension("executed").exists());
        assert!(!self.grok.with_extension("executed").exists());
    }
}

fn worker_plan() -> Result<SupervisorPlan> {
    let mut plan = test_plan();
    plan.task = "Create marker.txt with one line: ready".into();
    plan.assignments = vec![serde_json::from_value(json!({
        "id":"first-task", "phase":"execution", "role":"worker",
        "assigned_paths":["marker.txt"]
    }))?];
    plan.role_models.clear();
    Ok(plan)
}

fn select(
    observations: &[(SupervisorRuntime, AccountObserveResult)],
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    let temp = tempfile::tempdir()?;
    let frozen = crate::selection::routing_policy::load_routing_policy(temp.path())?;
    select_normal_account_intake_with_history(
        &worker_plan()?,
        &frozen,
        observations,
        &test_admission(),
        &default_resolved_profile(),
        None,
    )
}

#[test]
fn normal_intake_missing_grok_scores_qualified_codex_only() -> Result<()> {
    let device = DeviceFixture::new()?;
    let mut observed = Vec::new();
    let (accounts, reasons) = normal_intake_observations(
        [SupervisorRuntime::Grok, SupervisorRuntime::Codex],
        |runtime| device.qualify(runtime),
        |runtime| {
            observed.push(runtime);
            let (provider, model) = if runtime == SupervisorRuntime::Codex {
                ("codex-cli", FRONTIER_PROFILE_MODEL)
            } else {
                ("grok-cli", "grok-4.7-build-fast")
            };
            Ok(Some(qualified_account_fixture(provider, model, "low")))
        },
    )?;
    assert_eq!(observed, [SupervisorRuntime::Codex]);
    let reasons: Value = serde_json::from_str(&reasons)?;
    assert_eq!(reasons[0]["runtime"], "grok");
    assert_eq!(reasons[0]["reason"], "missing_executable");
    assert!(reasons[0]["detail"]
        .as_str()
        .unwrap()
        .contains("/run/current-system/sw/bin/grok"));
    let (selected, decision) = select(&accounts)?;
    assert_eq!(
        selected
            .context("eligible Codex account")?
            .candidate()
            .runtime,
        "codex"
    );
    assert!(decision
        .normalized_input
        .catalogs
        .iter()
        .all(|catalog| catalog.runtime == "codex"));
    assert!(decision
        .candidate_set
        .iter()
        .all(|entry| entry.candidate.runtime == "codex"));
    Ok(())
}

#[test]
fn normal_intake_supported_alternate_grok_remains_a_scored_candidate() -> Result<()> {
    let mut device = DeviceFixture::new()?;
    device.grok = device.root.path().join("opt/qualified/grok");
    fs::create_dir_all(device.grok.parent().unwrap())?;
    fs::copy(&device.codex, &device.grok)?;
    let (accounts, reasons) = normal_intake_observations(
        [SupervisorRuntime::Grok, SupervisorRuntime::Codex],
        |runtime| device.qualify(runtime),
        |runtime| {
            if runtime == SupervisorRuntime::Codex {
                return Ok(None);
            }
            Ok(Some(qualified_account_fixture(
                "grok-cli",
                "grok-4.7-build-fast",
                "low",
            )))
        },
    )?;
    assert!(reasons.contains("no_selected_account"));
    let (selected, decision) = select(&accounts)?;
    let selected = selected.context("qualified alternate Grok")?;
    assert_eq!(selected.candidate().runtime, "grok");
    assert_eq!(selected.candidate().model, "grok-4.7-build-fast");
    assert_eq!(decision.status, DecisionStatus::Selected);
    // Device qualification must not turn account denial into eligibility.
    let mut denied = accounts;
    denied[0]
        .1
        .models
        .as_mut()
        .unwrap()
        .content
        .as_mut()
        .unwrap()
        .models[0]
        .access = ModelAccessOutcome::Unavailable;
    assert!(select(&denied)?.0.is_none());
    Ok(())
}

#[test]
fn normal_intake_none_qualify_reports_missing_and_unsafe_without_observation() -> Result<()> {
    let device = DeviceFixture::new()?;
    let error = normal_intake_observations(
        [SupervisorRuntime::Grok, SupervisorRuntime::Codex],
        |runtime| {
            if runtime == SupervisorRuntime::Grok {
                return device.qualify(runtime);
            }
            crate::external_agent::qualify_runtime_executable_for_selection(
                runtime,
                Path::new("untrusted-path-codex"),
                device.root.path(),
            )
        },
        |_| panic!("unlaunchable runtimes must not read account state"),
    )
    .unwrap_err();
    let message = error.to_string();
    assert!(message.contains("before dispatch"));
    let reasons: Value = serde_json::from_str(message.split_once("runtime_reasons=").unwrap().1)?;
    assert_eq!(reasons[0]["reason"], "missing_executable");
    assert_eq!(reasons[1]["reason"], "unsafe_selection");
    assert!(reasons[1]["detail"]
        .as_str()
        .unwrap()
        .contains("ambient PATH and relative resolution are refused"));
    Ok(())
}

#[test]
fn normal_intake_launchable_binary_requires_selected_account_and_safe_identity() -> Result<()> {
    let device = DeviceFixture::new()?;
    let error = normal_intake_observations(
        [SupervisorRuntime::Codex],
        |runtime| device.qualify(runtime),
        |_| Ok(None),
    )
    .unwrap_err();
    assert!(error.to_string().contains("no_selected_account"));
    let link = device.root.path().join("grok-link");
    std::os::unix::fs::symlink(&device.codex, &link)?;
    assert!(
        crate::runtime_adapter::grok::resolve_configured_grok_executable(Some(link.as_os_str()))
            .unwrap_err()
            .to_string()
            .contains("may not be a symlink")
    );
    let unsafe_binary = device.root.path().join("unsafe-grok");
    fs::copy(&device.codex, &unsafe_binary)?;
    fs::set_permissions(&unsafe_binary, fs::Permissions::from_mode(0o777))?;
    assert!(
        crate::external_agent::qualify_runtime_executable_for_selection(
            SupervisorRuntime::Grok,
            &unsafe_binary,
            device.root.path(),
        )
        .unwrap_err()
        .to_string()
        .contains("not group/world-writable")
    );
    // A safe arbitrary executable is still not the qualified Claude pin.
    assert!(
        crate::external_agent::qualify_runtime_executable_for_selection(
            SupervisorRuntime::ClaudeCode,
            &device.codex,
            device.root.path(),
        )
        .is_err()
    );
    // A missing adapter pin cannot relabel a present arbitrary executable as
    // merely absent: the supplied executable failed runtime qualification.
    let error = normal_intake_observations(
        [SupervisorRuntime::GeminiCli],
        |runtime| {
            crate::external_agent::qualify_runtime_executable_for_selection(
                runtime,
                &device.codex,
                device.root.path(),
            )
        },
        |_| panic!("unqualified adapter must not read account state"),
    )
    .unwrap_err();
    assert!(error.to_string().contains("unsafe_selection"));
    assert!(!error.to_string().contains("missing_executable"));
    Ok(())
}
