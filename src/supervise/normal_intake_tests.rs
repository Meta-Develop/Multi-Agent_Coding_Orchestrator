use super::*;
use crate::supervise::scheduler::{normal_intake_observations, qualify_normal_intake_runtime};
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
#[ignore = "requires exact installed Cursor vendor sources; no programs are launched"]
fn normal_intake_cursor_checks_bound_node_before_account_scoring() -> Result<()> {
    use crate::external_agent::{
        qualify_runtime_executable_for_selection, RuntimeExecutableQualificationRefused,
    };
    use crate::runtime_adapter::cursor_managed_parent::CursorManagedInstall;

    // Only read the vendor sources. Both executable fixtures are marker scripts,
    // so this exercises real source binding without running Cursor or Node.
    let source = PathBuf::from(std::env::var_os("MARS_CURSOR_PINNED_ROOT_FOR_TEST").unwrap_or_else(|| {
        "/nix/store/cfyqr2wp1rs4wmjqvm10fckkb3n566z0-cursor-cli-0-unstable-2026-04-08/share/cursor-agent".into()
    }));
    let device = DeviceFixture::new()?;
    let prefix = fs::canonicalize(device.root.path())?.join("cursor");
    let root = prefix.join("share/cursor-agent");
    let wrapper = prefix.join("bin/cursor-agent");
    let node = root.join("node");
    fs::create_dir_all(wrapper.parent().unwrap())?;
    fs::create_dir_all(&root)?;
    fs::copy(&device.codex, &wrapper)?;
    fs::copy(&device.codex, &node)?;
    for file in [
        "index.js",
        "414.index.js",
        "357.index.js",
        "361.index.js",
        "156.index.js",
    ] {
        fs::copy(source.join(file), root.join(file))?;
    }
    let qualify_cursor = || {
        qualify_runtime_executable_for_selection(
            SupervisorRuntime::Cursor,
            &wrapper,
            device.root.path(),
        )
    };
    assert_eq!(CursorManagedInstall::bind(&wrapper)?.node(), node);
    assert_eq!(qualify_cursor()?, wrapper);

    // The Node ancestors below share/ are separate from the safe bin/ wrapper.
    // bind() permits these executable/ancestor modes; final spawn does not.
    let share = prefix.join("share");
    for (path, safe_mode, unsafe_mode, cause) in [
        (&node, 0o555, 0o775, "not group/world-writable"),
        (&node, 0o555, 0o557, "not group/world-writable"),
        (&root, 0o755, 0o775, "ancestor is group/world-writable"),
        (&share, 0o755, 0o757, "ancestor is group/world-writable"),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(unsafe_mode))?;
        assert_eq!(CursorManagedInstall::bind(&wrapper)?.node(), node);
        // Ordinary external admission of the wrapper still succeeds.
        assert_eq!(
            qualify_runtime_executable_for_selection(
                SupervisorRuntime::Grok,
                &wrapper,
                device.root.path()
            )?,
            wrapper
        );
        let error = qualify_cursor().expect_err("unsafe bound Node must refuse qualification");
        assert!(
            error.is::<RuntimeExecutableQualificationRefused>(),
            "{error:#}"
        );
        let message = format!("{error:#}");
        assert!(message.contains(cause), "{message}");
        assert!(message.contains(path.to_str().unwrap()), "{message}");

        let (accounts, reasons) = normal_intake_observations(
            [SupervisorRuntime::Cursor, SupervisorRuntime::Codex],
            |runtime| {
                if runtime == SupervisorRuntime::Cursor {
                    qualify_cursor()
                } else {
                    device.qualify(runtime)
                }
            },
            |runtime| {
                assert_eq!(
                    runtime,
                    SupervisorRuntime::Codex,
                    "unsafe Cursor must not observe accounts or enter scoring"
                );
                Ok(Some(qualified_account_fixture(
                    "codex-cli",
                    FRONTIER_PROFILE_MODEL,
                    "low",
                )))
            },
        )?;
        let reasons: Value = serde_json::from_str(&reasons)?;
        assert_eq!(reasons.as_array().unwrap().len(), 1);
        assert_eq!(reasons[0]["runtime"], "cursor");
        assert_eq!(reasons[0]["reason"], "unsafe_selection");
        assert!(reasons[0]["detail"].as_str().unwrap().contains(cause));
        let (selected, decision) = select(&accounts)?;
        assert_eq!(
            selected
                .context("qualified alternative")?
                .candidate()
                .runtime,
            "codex"
        );
        assert!(decision
            .candidate_set
            .iter()
            .all(|entry| entry.candidate.runtime == "codex"));

        fs::set_permissions(path, fs::Permissions::from_mode(safe_mode))?;
        assert_eq!(qualify_cursor()?, wrapper);
    }
    assert!(!wrapper.with_extension("executed").exists());
    assert!(!node.with_extension("executed").exists());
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

#[test]
fn normal_intake_safe_custom_codex_is_refused_before_account_scoring() -> Result<()> {
    let mut device = DeviceFixture::new()?;
    let custom = device.root.path().join("custom-codex");
    fs::copy(&device.codex, &custom)?;
    device.grok = device.root.path().join("grok");
    fs::copy(&device.codex, &device.grok)?;
    let error = independently_verified_supervisor_catalog_codex_executable(
        &custom,
        device.root.path(),
    ).unwrap_err();
    assert!(error.to_string().contains("untrusted_custom_executable"));
    let (accounts, reasons) = normal_intake_observations(
        [SupervisorRuntime::Codex, SupervisorRuntime::Grok],
        |runtime| if runtime == SupervisorRuntime::Codex {
            qualify_normal_intake_runtime(device.root.path(), runtime, Some(&custom))
        } else {
            device.qualify(runtime)
        },
        |runtime| {
            assert_eq!(runtime, SupervisorRuntime::Grok,
                "production-rejected Codex must never read accounts or enter scoring");
            Ok(Some(qualified_account_fixture("grok-cli", "grok-4.7-build-fast", "low")))
        },
    )?;
    let reasons: Value = serde_json::from_str(&reasons)?;
    assert_eq!(reasons[0]["reason"], "unsafe_selection");
    assert!(reasons[0]["detail"].as_str().unwrap().contains(custom.to_str().unwrap()));
    let (selected, decision) = select(&accounts)?;
    assert_eq!(selected.context("qualified alternative")?.candidate().runtime, "grok");
    assert!(decision.candidate_set.iter().all(|entry| entry.candidate.runtime == "grok"));
    assert!(!custom.with_extension("executed").exists());
    // The explicit trusted identity still passes the independent production gate.
    assert_eq!(independently_verified_supervisor_catalog_codex_executable(
        &device.codex, device.root.path()).map_err(|failure| anyhow!(failure.summary))?, fs::canonicalize(&device.codex)?);
    assert_eq!(qualify_normal_intake_runtime(device.root.path(),
        SupervisorRuntime::Codex, Some(&device.codex))?, fs::canonicalize(&device.codex)?);
    Ok(())
}

#[test]
fn normal_intake_codex_override_cannot_displace_qualified_alternative() -> Result<()> {
    let mut device = DeviceFixture::new()?;
    let root = fs::canonicalize(device.root.path())?;
    device.grok = root.join("grok");
    fs::copy(&device.codex, &device.grok)?;
    // A qualified logical Codex is installed, but dispatch would use the override.
    assert!(
        qualify_normal_intake_runtime(device.root.path(), SupervisorRuntime::Codex, None).is_ok()
    );
    let missing = root.join("missing-codex");
    let writable = root.join("writable-codex");
    fs::copy(&device.codex, &writable)?;
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o777))?;
    let link = root.join("codex-link");
    std::os::unix::fs::symlink(&device.codex, &link)?;
    for (program, reason) in [
        (missing.as_path(), "missing_executable"),
        (Path::new("relative-codex"), "unsafe_selection"),
        (writable.as_path(), "unsafe_selection"),
        (link.as_path(), "unsafe_selection"),
    ] {
        let (accounts, reasons) = normal_intake_observations(
            [SupervisorRuntime::Codex, SupervisorRuntime::Grok],
            |runtime| {
                if runtime == SupervisorRuntime::Codex {
                    qualify_normal_intake_runtime(device.root.path(), runtime, Some(program))
                } else {
                    device.qualify(runtime)
                }
            },
            |runtime| {
                assert_eq!(
                    runtime,
                    SupervisorRuntime::Grok,
                    "refused Codex must not observe accounts"
                );
                Ok(Some(qualified_account_fixture(
                    "grok-cli",
                    "grok-4.7-build-fast",
                    "low",
                )))
            },
        )?;
        let reasons: Value = serde_json::from_str(&reasons)?;
        assert_eq!(reasons[0]["runtime"], "codex");
        assert_eq!(reasons[0]["reason"], reason);
        assert!(reasons[0]["detail"]
            .as_str()
            .unwrap()
            .contains(&program.display().to_string()));
        let (selected, decision) = select(&accounts)?;
        assert_eq!(
            selected
                .context("qualified alternative")?
                .candidate()
                .runtime,
            "grok"
        );
        assert!(decision
            .candidate_set
            .iter()
            .all(|entry| entry.candidate.runtime == "grok"));
    }
    assert!(!writable.with_extension("executed").exists());
    Ok(())
}

#[test]
fn normal_intake_and_cross_runtime_dispatch_use_the_same_codex_program() -> Result<()> {
    use crate::supervise::assignment_execution::selected_runtime_program;
    use crate::supervise::runtime_executables;

    let device = DeviceFixture::new()?;
    let repo = device.root.path().join("repo");
    fs::create_dir(&repo)?;
    git2::Repository::init(&repo)?;
    let repo = fs::canonicalize(repo)?;
    let trusted = fs::canonicalize(&device.codex)?;
    let mut options = SupervisorRunOptions {
        repo: repo.clone(),
        plan_file: repo.join("plan.json"),
        run_id: RunId::new("intake-cross-dispatch")?,
        parent_node: None,
        codex_bin: trusted.clone(),
        runtime: SupervisorRuntime::Codex,
        allow_dirty_primary: false,
        allow_live_run_collision: false,
        development_codex_network: false,
        admission_overrides: SupervisorAdmissionConfig::default(),
        budget_overrides: RunBudgetLimits::default(),
        budget_max_duration_seconds: None,
        machine_global_retention: None,
    };
    let qualify_dispatch = |options: &SupervisorRunOptions| -> Result<PathBuf> {
        let program = selected_runtime_program(SupervisorRuntime::Codex, options)?;
        crate::external_agent::qualify_runtime_executable_for_selection(
            SupervisorRuntime::Codex,
            &program,
            &repo,
        )
    };
    assert_eq!(
        qualify_normal_intake_runtime(&repo, SupervisorRuntime::Codex, Some(&trusted))?,
        trusted
    );
    assert_eq!(qualify_dispatch(&options)?, trusted);
    // A non-Codex primary's executable must never become secondary Codex's binary.
    options.runtime = SupervisorRuntime::Grok;
    options.codex_bin = device.grok.clone();
    assert_eq!(
        selected_runtime_program(SupervisorRuntime::Codex, &options)?,
        Path::new("codex")
    );
    assert_eq!(
        qualify_normal_intake_runtime(&repo, SupervisorRuntime::Codex, None)?,
        qualify_dispatch(&options)?
    );
    // A mixed-runtime frozen binding wins for both primary and secondary dispatch.
    fs::create_dir_all(device.grok.parent().unwrap())?;
    fs::copy(&device.codex, &device.grok)?;
    let grok = fs::canonicalize(&device.grok)?;
    let _bound = runtime_executables::bind_new(
        &repo,
        &options.run_id,
        SupervisorRuntime::Grok,
        &grok,
        &[(SupervisorRuntime::Codex, trusted.clone())],
    )?;
    assert_eq!(
        qualify_normal_intake_runtime(&repo, SupervisorRuntime::Codex, Some(&device.grok))?,
        trusted
    );
    assert_eq!(qualify_dispatch(&options)?, trusted);
    assert_eq!(
        qualify_normal_intake_runtime(&repo, SupervisorRuntime::Grok, Some(&trusted))?,
        selected_runtime_program(SupervisorRuntime::Grok, &options)?,
    );
    assert!(
        qualify_normal_intake_runtime(&repo, SupervisorRuntime::Cursor, Some(&trusted)).is_err()
    );
    assert!(selected_runtime_program(SupervisorRuntime::Cursor, &options).is_err());
    assert!(!trusted.with_extension("executed").exists());
    Ok(())
}
