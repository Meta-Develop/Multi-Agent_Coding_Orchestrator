//! Parent-owned argv validation of an already captured candidate.
use super::*;
use crate::process_runner::{run_process_cancellable, ProcessCancellation};
use std::time::Instant;
mod cargo_dependencies;
pub(crate) use cargo_dependencies::CargoDependencies;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandObservationStatus {
    Passed,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandObservation {
    pub status: CommandObservationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub materialized_tree: Option<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub message: Option<String>,
}

impl CommandObservation {
    pub(crate) fn unknown(message: impl Into<String>) -> Self {
        Self {
            status: CommandObservationStatus::Unknown,
            materialized_tree: None,
            exit_code: None,
            timed_out: false,
            duration_ms: 0,
            message: Some(message.into()),
        }
    }
}

/// The caller must hold the candidate's write lease and bind this observation to
/// the preview and operator-owned argv. This function grants no merge authority.
pub(crate) fn run(
    preview: &MergeApplyPreview,
    argv: &[String],
    deadline: Instant,
    cancellation: &ProcessCancellation,
) -> CommandObservation {
    run_check(preview, argv, deadline, cancellation, false, None)
}

/// The bounded Cargo adapter must observe at least one passing libtest test.
/// A successful Cargo invocation that selected zero tests is not a check pass.
pub(crate) fn run_check(
    preview: &MergeApplyPreview,
    argv: &[String],
    deadline: Instant,
    cancellation: &ProcessCancellation,
    require_libtest_result: bool,
    cargo_dependencies: Option<&CargoDependencies>,
) -> CommandObservation {
    let started = Instant::now();
    let result = (|| -> Result<CommandObservation> {
        let (program, _) = argv.split_first().context("validation argv is empty")?;
        if program.is_empty() || argv.iter().any(|arg| arg.contains('\0')) {
            bail!("validation argv contains an invalid program or NUL");
        }
        if cancellation.is_cancelled() || Instant::now() >= deadline {
            bail!("validation deadline or cancellation prevents candidate preparation");
        }
        let sandbox = CandidateValidationSandbox::create_exact_with_local_git_options(
            preview,
            MergeLocalGitOptions::default(),
        )?;
        let environment_root = sandbox.validation_environment_root();
        let redactor = validation_diagnostics_redactor(&environment_root)
            .with_private_value(
                "validation-workspace",
                sandbox.path().to_string_lossy().into_owned(),
            )
            .with_private_value(
                "validation-control",
                sandbox.git_context.directory.to_string_lossy().into_owned(),
            );
        let mut environment = validation_command_environment(&environment_root)?;
        let profile = isolated_check_profile(
            sandbox.path(),
            &environment_root,
            &sandbox.git_context.directory,
        )?;
        let (command, profile) = if require_libtest_result {
            cargo_dependencies::prepare_cargo(
                cargo_dependencies.context("Cargo check requires pinned dependencies")?,
                preview,
                argv,
                sandbox.path(),
                &sandbox.git_context.directory,
                &mut environment,
                profile,
            )?
        } else {
            ensure_no_cargo_dependencies(cargo_dependencies)?;
            validate_relative_program(program, sandbox.path(), &environment)?;
            (argv.to_vec(), command_profile(profile, program))
        };
        let (program, args) = command.split_first().context("validation argv is empty")?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || cancellation.is_cancelled() {
            bail!("validation deadline or cancellation prevents command dispatch");
        }
        let output = run_process_cancellable(
            ProcessSpec::direct(
                "parent held-out validation",
                program,
                args,
                sandbox.path(),
                VALIDATION_CAPTURE_LIMIT_BYTES,
            )
            .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
                profile,
            ))
            .with_environment(EnvironmentMode::ClearAndSet(environment))
            .with_stdin(StdinMode::Null)
            .with_timeout(Some(remaining.min(CANDIDATE_VALIDATION_PROCESS_TIMEOUT))),
            cancellation,
        );
        let mut observation = match output {
            Ok(output) => {
                let verified = require_verified_process_output(
                    "parent held-out validation",
                    &output,
                    SideEffectConfinementProfileKind::StrictOfflineWorkspace,
                );
                let test_executed = !require_libtest_result
                    || (!output.stdout.is_truncated()
                        && String::from_utf8_lossy(output.stdout.as_bytes())
                            .lines()
                            .any(|line| {
                                line.strip_prefix("test result: ok. ")
                                    .and_then(|rest| rest.split_once(" passed;"))
                                    .and_then(|(count, _)| count.parse::<u64>().ok())
                                    .is_some_and(|count| count > 0)
                            }));
                let completed = verified.is_ok()
                    && !output.timed_out
                    && !cancellation.is_cancelled()
                    && Instant::now() < deadline
                    && output.status.is_some()
                    && output.process_error.is_none()
                    && output.stdin_error.is_none();
                CommandObservation {
                    materialized_tree: Some(preview.candidate.snapshot_tree.to_string()),
                    status: if !completed {
                        CommandObservationStatus::Unknown
                    } else if !test_executed {
                        CommandObservationStatus::Failed
                    } else if output.status.is_some_and(|status| status.success()) {
                        CommandObservationStatus::Passed
                    } else {
                        CommandObservationStatus::Failed
                    },
                    exit_code: output.status.and_then(|status| status.code()),
                    timed_out: output.timed_out,
                    duration_ms: output.duration_ms(),
                    message: verified
                        .err()
                        .map(|error| error.to_string())
                        .or_else(|| candidate_validation_message(&output, &redactor)),
                }
            }
            Err(error) => {
                CommandObservation::unknown(format!("validation process unavailable: {error}"))
            }
        };
        // Integrity is independent of exit status, including failed or interrupted commands.
        let integrity = sandbox.enforce_candidate_integrity(
            preview,
            ValidationReport {
                name: "held-out candidate integrity".into(),
                status: ValidationStatus::Passed,
                message: None,
                paths: Vec::new(),
            },
        );
        if integrity.status != ValidationStatus::Passed {
            observation.status = CommandObservationStatus::Failed;
            observation.message = integrity.message;
        }
        if let Some(message) = observation.message.as_mut() {
            *message = redact_validation_diagnostic(&redactor, message);
        }
        Ok(observation)
    })();
    let mut observation = result.unwrap_or_else(|_| {
        // Preparation errors may contain private repository paths; retain only the failure class.
        CommandObservation::unknown("candidate validation preparation or deadline unavailable")
    });
    if observation.status == CommandObservationStatus::Passed
        && (cancellation.is_cancelled() || Instant::now() >= deadline)
    {
        observation.status = CommandObservationStatus::Unknown;
        observation.message =
            Some("validation integrity completed after cancellation or deadline".into());
    }
    observation.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    observation
}

fn ensure_no_cargo_dependencies(dependencies: Option<&CargoDependencies>) -> Result<()> {
    if dependencies.is_some() {
        bail!("non-Cargo check cannot expose Cargo inputs");
    }
    Ok(())
}

fn public_program_path(path: &Path) -> bool {
    ["/bin", "/usr/bin", "/nix/store"]
        .iter()
        .any(|root| path.starts_with(root) && Path::new(root).is_dir())
}

fn validate_relative_program(
    program: &str,
    workspace: &Path,
    environment: &BTreeMap<String, String>,
) -> Result<()> {
    if Path::new(program).is_absolute() {
        return Ok(());
    }
    let workspace = fs::canonicalize(workspace)?;
    let executable = |candidate: &Path, workspace_program: bool| {
        let Ok(resolved) = fs::canonicalize(candidate) else {
            return false;
        };
        // Workspace scripts must not resolve through a symlink outside the
        // captured tree. PATH entries must exist in the admitted public view.
        let visible = if workspace_program {
            resolved.starts_with(&workspace)
        } else {
            public_program_path(candidate) && public_program_path(&resolved)
        };
        if !visible {
            return false;
        }
        let Ok(metadata) = fs::metadata(resolved) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return false;
            }
        }
        metadata.is_file()
    };
    // Match exec lookup using the actual isolated PATH, whose NixOS system
    // directory is already resolved into /nix/store. Never use the ambient PATH
    // or the parent's cwd, and never infer launch failure from target exit 127.
    let available = if program.contains(std::path::MAIN_SEPARATOR) {
        executable(&workspace.join(program), true)
    } else {
        environment.get("PATH").is_some_and(|path| {
            env::split_paths(path).any(|directory| executable(&directory.join(program), false))
        })
    };
    if !available {
        bail!("relative validation executable is unavailable in the isolated view");
    }
    Ok(())
}

fn command_profile(
    profile: StrictOfflineWorkspaceProfile,
    program: &str,
) -> StrictOfflineWorkspaceProfile {
    let path = Path::new(program);
    // Relative invocations use the isolated workspace and trusted validation
    // PATH/exec lookup, never a file bound from the parent's current directory.
    if !path.is_absolute() {
        return profile;
    }
    // isolated_check_profile has already admitted these fixed public roots
    // (and verified any /bin alias). Both invocation and resolved program must
    // be supplied by that view before omitting the redundant no-symlink bind.
    if public_program_path(path)
        && fs::canonicalize(path)
            .is_ok_and(|resolved| public_program_path(&resolved) && resolved.is_file())
    {
        profile
    } else {
        profile.with_visible_read_only_file(program)
    }
}

// An empty host filesystem plus explicit public OS tools and private run inputs.
// Never grant the primary repository, ambient HOME, /etc, /run or cache roots.
fn isolated_check_profile(
    workspace: &Path,
    environment: &Path,
    control: &Path,
) -> Result<StrictOfflineWorkspaceProfile> {
    let profile = StrictOfflineWorkspaceProfile::read_only(workspace)
        // The target must never rewrite Git config/hooks/objects consumed by the
        // parent's subsequent integrity capture. Only private build state is RW.
        .with_visible_read_only_root(control)
        .with_writable_artifact_root(environment)
        .with_isolated_host_view();
    Ok(profile.with_public_system_directories()?)
}

#[cfg(test)]
mod tests;
