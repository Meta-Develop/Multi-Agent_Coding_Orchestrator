//! Retained ownership inventory for processes directly launched by MARS.
//! Provider-launched descendants are covered by the target's whole boundary,
//! but are not represented as independently observed helper launches.

use super::*;

const MAX_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum HelperKind {
    Catalog,
    VersionProbe,
    Target,
}

#[derive(Serialize)]
struct HelperReceipt {
    kind: HelperKind,
    program: Option<PathBuf>,
    process_tree: Option<ProcessTreeEvidence>,
    side_effects: Option<SideEffectConfinementEvidence>,
}

impl HelperReceipt {
    fn complete(&self) -> bool {
        self.process_tree.is_some() && self.side_effects.is_some()
    }

    fn quiescent(&self) -> bool {
        self.process_tree
            .is_some_and(ProcessTreeEvidence::is_verified_empty)
            && self
                .side_effects
                .is_some_and(SideEffectConfinementEvidence::is_verified)
    }
}

#[derive(Serialize)]
struct HelperInventory<'a> {
    version: u32,
    owner: &'a Value,
    scope: &'static str,
    exclusions: [&'static str; 2],
    complete: bool,
    quiescence_verified: bool,
    helpers: &'a [HelperReceipt],
}

fn persist(
    writer: &mut ArtifactRunWriter,
    path: &Path,
    owner: &Value,
    helpers: &[HelperReceipt],
) -> Result<()> {
    let complete = helpers.iter().all(HelperReceipt::complete);
    let inventory = HelperInventory {
        version: 1,
        owner,
        scope: "mars_direct_catalog_version_and_target_launches",
        exclusions: [
            "Provider-spawned journal wrappers and commands have no independent MARS launch observation; the target receipt covers their entire owned process boundary.",
            "CAM service internals and operator/build/watchdog processes are not spawned by this supervisor and are outside this inventory.",
        ],
        complete,
        quiescence_verified: helpers.iter().all(HelperReceipt::quiescent),
        helpers,
    };
    let mut bytes = serde_json::to_vec_pretty(&inventory)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_BYTES {
        bail!("helper inventory exceeds its byte limit");
    }
    if writer.run_dir().join(path).exists() {
        if writer.read_authenticated(path, MAX_BYTES)? != bytes {
            bail!("helper inventory contradicts retained process receipts");
        }
    } else {
        writer.write_bytes(path, &bytes, ArtifactFileDisposition::PrivateEvidence)?;
    }
    if !complete {
        let missing = helpers
            .iter()
            .enumerate()
            .filter(|(_, helper)| !helper.complete())
            .map(|(index, helper)| {
                format!(
                    "helper[{index}] kind={} process_tree_missing={} side_effects_missing={}",
                    serde_json::to_string(&helper.kind).expect("helper kind serializes"),
                    helper.process_tree.is_none(),
                    helper.side_effects.is_none(),
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        bail!("spawned helper is missing a typed containment/quiescence receipt: {missing}; retained inventory: {}; inspect the bound command summary's error and environment_failures for the original operational failure before a fresh run", path.display());
    }
    Ok(())
}

pub(super) fn persist_target(
    writer: &mut ArtifactRunWriter,
    summary: &Path,
    owner: &Value,
    run: &ExternalAgentRun,
) -> Result<()> {
    let mut helpers = Vec::new();
    for probe in run.version_probe_receipts() {
        helpers.push(HelperReceipt {
            kind: HelperKind::VersionProbe,
            program: Some(probe.program.clone()),
            process_tree: probe.process_tree,
            side_effects: probe.side_effects,
        });
    }
    if let Some(probe) = run
        .fixed_version_probe_evidence()
        .filter(|_| run.version_probe_receipts().is_empty())
    {
        helpers.push(HelperReceipt {
            kind: HelperKind::VersionProbe,
            program: None,
            process_tree: Some(probe.process_tree),
            side_effects: Some(probe.side_effects),
        });
    }
    if run.stdout.target_launch_attempted {
        helpers.push(HelperReceipt {
            kind: HelperKind::Target,
            program: run.command.first().map(PathBuf::from),
            process_tree: run.process_tree,
            side_effects: run.side_effects,
        });
    }
    persist(
        writer,
        &summary.with_extension("helper-inventory.json"),
        owner,
        &helpers,
    )
}

pub(super) fn persist_catalog(
    writer: &mut ArtifactRunWriter,
    acquisition: &RuntimeModelCatalogAcquisition,
) -> Result<()> {
    let probe = match acquisition {
        Ok(RuntimeModelCatalog::Codex(catalog)) => catalog.probe_receipt.as_ref(),
        Err(failure) => failure.catalog_probe_receipt.as_ref(),
        _ => None,
    };
    let Some(probe) = probe else {
        return Ok(());
    };
    let owner = json!({
        "run_id": writer.run_dir().file_name().and_then(|name| name.to_str()),
        "task_id": "supervisor-catalog", "parent": null, "attempt": 1,
        "runtime": "codex", "program": probe.program,
    });
    persist(
        writer,
        Path::new("logs/catalog.helper-inventory.json"),
        &owner,
        &[HelperReceipt {
            kind: HelperKind::Catalog,
            program: Some(probe.program.clone()),
            process_tree: probe.process_tree,
            side_effects: probe.side_effects,
        }],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_agent::HelperProcessReceipt;
    use crate::process_runner::{ContainmentBackend, SideEffectConfinementProfileKind};

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_observed_helper_receipt_survives_authenticated_inventory() -> Result<()> {
        use crate::process_runner::{
            run_process, ExternalCodexProfile, ProcessSpec, SideEffectConfinementProfile, StdinMode,
        };

        skip_without_containment!(ok);
        let (_temp, repo) = super::super::tests::injected_repository();
        let program = crate::process_runner::trusted_system_executable(
            "sh",
            &["/bin/sh", "/usr/bin/sh", "/run/current-system/sw/bin/sh"],
        )?;
        // Only the runner's observation of this exact owned child can supply
        // the receipt. A nonzero child exit still needs honest safety evidence.
        for exit in [0, 7] {
            let id = RunId::new(format!("observed-helper-{exit}"))?;
            let lifecycle = crate::agent_lifecycle::AgentLaunchMetadata::new(
                &repo,
                "worker",
                id.as_str(),
                "owned-helper",
            )?;
            let result = run_process(
                ProcessSpec::direct(
                    "helper inventory child-only fixture",
                    &program,
                    ["-c", &format!("printf helper-observed; exit {exit}")],
                    &repo,
                    128,
                )
                .with_stdin(StdinMode::Null)
                .with_timeout(Some(Duration::from_secs(10)))
                .with_private_runtime_home(true)
                .with_private_runtime_codex_home(true)
                .with_agent_lifecycle(lifecycle)
                .with_side_effect_confinement(
                    SideEffectConfinementProfile::ExternalCodex(ExternalCodexProfile::read_only(
                        &repo,
                    )),
                ),
            );
            let observed = result.as_ref().map_err(|error| anyhow!("{error}"))?;
            assert!(observed.safety_evidence_verified(), "{observed:?}");
            assert_eq!(observed.status.and_then(|status| status.code()), Some(exit));
            assert_eq!(observed.stdout.as_bytes(), b"helper-observed");
            let receipt = HelperProcessReceipt::capture(&program, &result);
            assert_eq!(receipt.process_tree, Some(observed.process_tree));
            assert_eq!(receipt.side_effects, Some(observed.side_effects));

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                id.clone(),
                "test",
            )?;
            let path = Path::new("logs/observed.helper-inventory.json");
            persist(
                &mut writer,
                path,
                &json!({"run_id": id.as_str(), "task_id": "owned-helper", "attempt": 1}),
                &[HelperReceipt {
                    kind: HelperKind::VersionProbe,
                    program: Some(receipt.program),
                    process_tree: receipt.process_tree,
                    side_effects: receipt.side_effects,
                }],
            )?;
            let retained: Value =
                serde_json::from_slice(&writer.read_authenticated(path, MAX_BYTES)?)?;
            assert_eq!(retained["complete"], true);
            assert_eq!(retained["quiescence_verified"], true);
            assert_eq!(
                retained["helpers"][0]["process_tree"],
                serde_json::to_value(observed.process_tree)?
            );
            assert_eq!(
                retained["helpers"][0]["side_effects"],
                serde_json::to_value(observed.side_effects)?
            );
            assert_eq!(
                retained["helpers"][0]["program"],
                serde_json::to_value(&program)?
            );
        }
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn kernel_observed_helper_cancellation_and_start_gate_rollback() -> Result<()> {
        use crate::process_runner::{
            run_process_cancellable_with_start_gate, ExternalCodexProfile, ProcessCancellation,
            ProcessSpec, SideEffectConfinementProfile, StdinMode,
        };

        skip_without_containment!(ok);
        let (_temp, repo) = super::super::tests::injected_repository();
        let program = crate::process_runner::trusted_system_executable(
            "sh",
            &["/bin/sh", "/usr/bin/sh", "/run/current-system/sw/bin/sh"],
        )?;
        for cancel in [false, true] {
            let cancellation = ProcessCancellation::new();
            let marker = repo.join("helper-target-released");
            let spec = ProcessSpec::direct(
                "helper pre-release failure fixture",
                &program,
                ["-c", "touch helper-target-released"],
                &repo,
                128,
            )
            .with_stdin(StdinMode::Null)
            .with_timeout(Some(Duration::from_secs(10)))
            .with_private_runtime_home(true)
            .with_private_runtime_codex_home(true)
            .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(
                ExternalCodexProfile::read_only(&repo),
            ));
            let mut attached = false;
            let result = run_process_cancellable_with_start_gate(spec, &cancellation, |_| {
                attached = true;
                if cancel {
                    cancellation.cancel();
                    Ok(())
                } else {
                    Err("fixture owner refused release".into())
                }
            });
            assert!(
                attached,
                "fixture must reach the real contained start gate: {result:?}"
            );
            let error = result.as_ref().expect_err("target must not be released");
            let evidence = if cancel {
                error.cancellation_evidence()
            } else {
                error.pre_release_rollback_evidence()
            }
            .context("runner must return typed cleanup evidence")?;
            assert!(evidence.process_tree.is_verified_empty(), "{evidence:?}");
            assert!(evidence.side_effects.is_verified(), "{evidence:?}");
            assert!(!marker.exists());
            let receipt = HelperProcessReceipt::capture(&program, &result);
            let id = RunId::new(format!("helper-pre-release-{cancel}"))?;
            let mut writer =
                ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Supervise, id, "test")?;
            let path = Path::new("logs/pre-release.helper-inventory.json");
            persist(
                &mut writer,
                path,
                &json!({"cancelled": cancel}),
                &[HelperReceipt {
                    kind: HelperKind::VersionProbe,
                    program: Some(receipt.program),
                    process_tree: receipt.process_tree,
                    side_effects: receipt.side_effects,
                }],
            )?;
            let retained: Value =
                serde_json::from_slice(&writer.read_authenticated(path, MAX_BYTES)?)?;
            assert_eq!(retained["complete"], true);
            assert_eq!(retained["quiescence_verified"], true);
        }
        Ok(())
    }

    #[test]
    fn untyped_helper_failure_retains_unknowns_and_identifies_the_missing_observation() -> Result<()>
    {
        use crate::process_runner::ProcessRunError;

        let (_temp, repo) = super::super::tests::injected_repository();
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            RunId::new("missing-helper")?,
            "test",
        )?;
        let result = Err(ProcessRunError::ProcessOwnership {
            label: "owned version helper".into(),
            command: "child-only --version".into(),
            source: std::io::Error::other("cleanup verified empty; not a typed receipt"),
        });
        let receipt = HelperProcessReceipt::capture(Path::new("owned-helper"), &result);
        let path = Path::new("logs/missing.helper-inventory.json");
        let error = persist(
            &mut writer,
            path,
            &json!({"task_id": "owned-helper"}),
            &[HelperReceipt {
                kind: HelperKind::VersionProbe,
                program: Some(receipt.program),
                process_tree: receipt.process_tree,
                side_effects: receipt.side_effects,
            }],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("spawned helper is missing a typed containment/quiescence receipt"));
        assert!(error.contains("kind=\"version_probe\""));
        assert!(error.contains("process_tree_missing=true side_effects_missing=true"));
        assert!(error.contains("logs/missing.helper-inventory.json"));
        let retained: Value = serde_json::from_slice(&writer.read_authenticated(path, MAX_BYTES)?)?;
        assert_eq!(retained["complete"], false);
        assert_eq!(retained["quiescence_verified"], false);
        assert!(retained["helpers"][0]["process_tree"].is_null());
        assert!(retained["helpers"][0]["side_effects"].is_null());
        Ok(())
    }

    #[test]
    fn catalog_helper_inventory_retains_failed_probe_and_refuses_missing_receipts() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        for missing in [false, true] {
            let id = RunId::new(format!("catalog-inventory-{missing}"))?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                id.clone(),
                "test",
            )?;
            let mut failure =
                EnvironmentFailure::runtime_model_catalog("failed catalog parsing".into());
            failure.catalog_probe_receipt = Some(HelperProcessReceipt {
                program: PathBuf::from("captured-codex"),
                process_tree: (!missing).then_some(ProcessTreeEvidence::VerifiedEmpty(
                    ContainmentBackend::SystemdUserService,
                )),
                side_effects: Some(SideEffectConfinementEvidence::Verified(
                    SideEffectConfinementProfileKind::ExternalCodex,
                )),
            });
            let result = persist_catalog(&mut writer, &Err(Box::new(failure)));
            assert_eq!(result.is_err(), missing);
            let retained: Value =
                serde_json::from_slice(&writer.read_authenticated(
                    Path::new("logs/catalog.helper-inventory.json"),
                    MAX_BYTES,
                )?)?;
            assert_eq!(retained["complete"], !missing);
            assert_eq!(retained["quiescence_verified"], !missing);
            assert_eq!(retained["owner"]["run_id"], id.as_str());
            assert_eq!(retained["helpers"][0]["kind"], "catalog");
        }
        Ok(())
    }
}
