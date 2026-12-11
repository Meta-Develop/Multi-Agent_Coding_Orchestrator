use crate::{
    agent::{
        self, AgentRunOptions, AgentRunReport, AgentValidationCommand, AgentWorktreeReusePolicy,
        ProviderCommandPolicy,
    },
    agent_lifecycle::{AgentListFilter, AgentProcessRecord, AgentRegistry, AgentStopReport},
    artifacts::{
        self, ArtifactRetentionFamily, ArtifactRetentionPolicy, ResolvedRunId, RunArtifactFamily,
    },
    autopilot,
    consult::{self, ConsultAskOptions, ConsultantRuntime, DEFAULT_CONSULT_TIMEOUT_SECONDS},
    decision_ref::{parse_decision_ref_cli, DecisionRef, DecisionRefError},
    hierarchy_ledger::{is_coordinator_role_label, observe_hierarchy, ObservedHierarchyNode},
    inbox::{
        self, InboxMachineGlobalInput, InboxPermissionMode, InboxRunOptions, InboxScanOptions,
        InboxWatchOptions, InboxWorkspaceRunOptions, InboxWorkspaceScanOptions,
        InboxWorkspaceWatchOptions,
    },
    live_claim::{self, LiveClock},
    llm::{FakeProvider, PromptContext, ProviderCapabilities, Redactor, RepoExcerpt, WorkProposal},
    machine_global::{
        machine_global_config_content_binding, DestructiveTargetInput, GateOutcome,
        MachineGlobalClaimSummary, MachineGlobalClaimToken, MachineGlobalConfig,
        MachineGlobalRetentionBinding, MachineGlobalStore, RepositoryStateSelection,
        RetentionOperationId, RetentionOperationToken,
    },
    megafile::{
        MegafileAssessment, MegafileReport, MegafileStore, MegafileThresholdCalibration,
        MegafileThresholds,
    },
    merge::{
        self, ArbitrationSideSpec, CandidateValidationCommand, MegafileMergePolicy,
        MergeApplyOptions, MergeApplyPreview, MergeApplyReport, MergeArbitrationOptions,
        MergeArbitrationReport, MergeCandidate, MergeCollectOptions, MergeForceOptions,
        MergePreviewOptions, ValidationEvidenceBundle, ValidationReport,
    },
    orchestration_event::{
        append_external_orchestration_event, normalize_orchestration_node_id,
        ExternalOrchestrationPayload, OrchestrationEventKind, OrchestrationRole,
    },
    orchestrator::{
        self, AgentRunStatus, OrchestrationResumeOptions, OrchestrationRunControls,
        OrchestrationRunOptions, OrchestrationSummary, RunId, SemanticCoordinationMode,
        WorktreeReusePolicy,
    },
    protected_path::DeclaredPathCoordinate,
    publication::coordination_journal::CoordinationOwnerIdentity,
    publication::{
        self,
        coordination_mode::{
            configure_remote_coordination, disable_remote_coordination,
            remote_coordination_authority_observation, remote_coordination_status,
        },
        ForgeKind, IssuePublicationOptions, PrPublicationOptions, PrPublicationReport,
        PrPublicationStatus,
    },
    repo_map::{self, IncompleteRepoMap, RepoEntryKind, RepoMap},
    repo_semantic::{self, SemanticRepoMap},
    review::{self, ReviewPrOptions, ReviewerConfig, ReviewerMode},
    safe_state::BoundedRegularReader,
    scope::{self, ScopeServeOptions},
    semantic_coord::{
        SemanticCoordinationReport, SemanticIntentRequest, SemanticIntentStore, SemanticIntentToken,
    },
    state_migration,
    supervise::{self, SupervisorRunOptions},
    sync::{normalize_repo_relative_path, ClaimToken},
    sync_store::{
        ClaimLivenessReport, ClaimStatusReport, ClaimTelemetryOutcome, ClaimTiming,
        MegafileClaimWarning, OwnerReport, SyncStore,
    },
    worktree::{
        install_primary_worktree_guard, sweep_workspace_worktrees,
        uninstall_primary_worktree_guard, verify_primary_worktree_guard, worktree_report_path_text,
        RepositoryInfo, WorktreeCreateOptions, WorktreeGcOptions, WorktreeGcReason,
        WorktreeGcReport, WorktreeGcStatus, WorktreeLifecycleOptions, WorktreeLifecycleReport,
        WorktreeManager, WorktreeRecord, WorktreeRetentionPolicy, WorktreeSweepDiscoveryStatus,
        WorktreeSweepFailureKind, WorktreeSweepOptions, WorktreeSweepReport,
        WorktreeSweepRepositoryStatus, WorktreeSweepRootKind, WorktreeTargetLivenessCause,
        WorktreeTargetLivenessEvidence, WorktreeTargetLivenessSource,
    },
};
use anyhow::{bail, Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_CONSULT_QUESTION_FILE_BYTES: u64 = 64 * 1024;
const MAX_ISSUE_BODY_FILE_BYTES: u64 = 512 * 1024;
const MAX_ORCHESTRATION_SUMMARY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ORCHESTRATION_SUMMARY_AGENTS: usize = 256;
const MAX_ORCHESTRATION_AGENT_ID_BYTES: usize = 256;
const MAX_ORCHESTRATION_SUMMARY_PATHS: usize = 16 * 1024;
const MAX_VALIDATION_INPUT_FILES: usize = 1024;
const MAX_VALIDATION_INPUT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VALIDATION_INPUT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_VALIDATION_REPORTS: usize = 1024;
const MAX_VALIDATION_REPORT_NAME_BYTES: usize = 1024;
const MAX_VALIDATION_REPORT_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_VALIDATION_REPORT_PATHS: usize = 8192;
const MAX_AGENT_TASK_BYTES: u64 = 32 * 1024;
const MAX_FAKE_PROPOSAL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FAKE_PROPOSAL_ITEMS: usize = 256;
const MAX_PROMPT_TASK_BYTES: u64 = 32 * 1024;
const MAX_PROMPT_EXCERPT_BYTES: u64 = 32 * 1024;
const MAX_PROMPT_EXCERPT_TOTAL_BYTES: usize = 48 * 1024;
const MAX_PROMPT_PATHS: usize = 64;
const MAX_SUPERVISE_GOAL_FILE_BYTES: u64 = 256 * 1024;
// Match the core supervisor reader while retaining bytes for its parser;
// actual external execution consumes the resulting loaded plan in memory.
const MAX_SUPERVISE_PLAN_PREFLIGHT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MACHINE_GLOBAL_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_EVALUATION_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EVALUATION_PLAN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXTERNAL_EVENT_PAYLOAD_CLI_BYTES: usize = 4 * 1024;
const PR_INTAKE_PLACEHOLDER_RUN_ID: &str = "pr-intake-producer-placeholder";
const RETIRED_AUTOPILOT_EXECUTION_MESSAGE: &str =
    "autopilot plan/run is retired; use literal instruction routing: mars <instruction>";

#[derive(Debug, Parser)]
#[command(about = "Multi-Agent Runtime System")]
#[command(
    after_help = "Start a run with mars <instruction>, or use mars run for a plan or goal file.\nUse mars -- <instruction> when the first word matches a subcommand or starts with '-'.\nExample: mars -- review the parser\nLiteral instructions use the normal account, model, and admission requirements."
)]
#[command(version = crate::build_identity::LONG_VERSION)]
#[command(long_version = crate::build_identity::LONG_VERSION)]
struct CliArgs {
    /// Select the registered Rust repository-state root (not Python workbench state).
    /// Selects registered external control state for isolated supervision.
    #[arg(long, global = true, value_name = "REGISTERED_REPOSITORY_STATE_ROOT")]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// Retain Clap's resolved arguments (including env values and nested options)
/// so repository-state admission uses the same config/repository as dispatch.
#[derive(Debug)]
pub struct Cli {
    state_dir: Option<PathBuf>,
    command: Command,
    matches: clap::ArgMatches,
}

impl CommandFactory for Cli {
    fn command() -> clap::Command {
        CliArgs::command()
    }
    fn command_for_update() -> clap::Command {
        CliArgs::command_for_update()
    }
}

impl clap::FromArgMatches for Cli {
    fn from_arg_matches(matches: &clap::ArgMatches) -> std::result::Result<Self, clap::Error> {
        let args = CliArgs::from_arg_matches(matches)?;
        Ok(Self {
            state_dir: args.state_dir,
            command: args.command,
            matches: matches.clone(),
        })
    }

    fn update_from_arg_matches(
        &mut self,
        matches: &clap::ArgMatches,
    ) -> std::result::Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Parser for Cli {}

/// Routes a bare instruction into the same execution entrypoint as an explicit run.
///
/// Explicit subcommand names and option-shaped first arguments retain Clap's
/// normal behavior. `--` can be used as the first argument to force an
/// instruction whose first word is an explicit subcommand name or looks like
/// an option. Routed words are joined with one ASCII space into one literal
/// goal. A `--runtime <value>` or `--runtime=<value>` pair is removed from
/// that goal and passed through as `--runtime`; every other option-shaped
/// word stays literal goal text. When no runtime pair is present, the
/// rewriter injects `--runtime codex`.
pub fn route_literal_instruction_args<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    // Keep the plan parser (and its admission checks) for the explicit dry run.
    // The WSL launcher forwards the global state selector before the command.
    let command_index = match args.get(1).and_then(|arg| arg.to_str()) {
        Some("--state-dir") => 3,
        Some(arg) if arg.starts_with("--state-dir=") => 2,
        _ => 1,
    };
    let dry_run = match args.get(command_index..) {
        Some([run, flag, ..]) if run == "run" && flag == "--dry-run" => Some(command_index + 1),
        Some([run, file, flag, ..])
            if run == "run" && !is_option_shaped(file) && flag == "--dry-run" =>
        {
            Some(command_index + 2)
        }
        _ => None,
    };
    if let Some(dry_run) = dry_run {
        args[command_index] = OsString::from("plan");
        args.remove(dry_run);
        return args;
    }
    let Some(first) = args.get(1) else {
        return args;
    };

    let instruction_start = if first == OsStr::new("--") {
        if args.len() == 2 {
            return args;
        }
        2
    } else {
        if is_option_shaped(first) || is_explicit_cli_subcommand(first) {
            return args;
        }
        1
    };

    let (instruction, runtime) = split_bare_runtime(&args[instruction_start..]);

    vec![
        args[0].clone(),
        OsString::from("run"),
        OsString::from("--literal-goal"),
        instruction,
        OsString::from("--runtime"),
        runtime,
    ]
}

/// Pulls `--runtime <value>` and `--runtime=<value>` out of a bare instruction.
///
/// The last well-formed pair wins and is omitted from the goal. A trailing
/// `--runtime` with no value, a following option-shaped word, and every other
/// option-shaped word stay in the goal. Goal words are joined with one ASCII
/// space. An absent runtime defaults to `codex`.
fn split_bare_runtime(words: &[OsString]) -> (OsString, OsString) {
    let mut goal_words: Vec<&OsStr> = Vec::new();
    let mut runtime = OsString::from("codex");
    let mut index = 0;
    while index < words.len() {
        let word = &words[index];
        if let Some(value) = bare_runtime_equals_value(word) {
            runtime = value;
            index += 1;
            continue;
        }
        if word == OsStr::new("--runtime") {
            if let Some(value) = words.get(index + 1) {
                if !is_option_shaped(value) {
                    runtime = value.clone();
                    index += 2;
                    continue;
                }
            }
        }
        goal_words.push(word.as_os_str());
        index += 1;
    }

    let mut goal = OsString::new();
    for (word_index, word) in goal_words.iter().enumerate() {
        if word_index != 0 {
            goal.push(" ");
        }
        goal.push(word);
    }
    (goal, runtime)
}

fn bare_runtime_equals_value(word: &OsStr) -> Option<OsString> {
    let text = word.to_str()?;
    let value = text.strip_prefix("--runtime=")?;
    Some(OsString::from(value))
}

fn is_option_shaped(argument: &OsStr) -> bool {
    argument.as_encoded_bytes().starts_with(b"-")
}

fn is_explicit_cli_subcommand(argument: &OsStr) -> bool {
    let Some(argument) = argument.to_str() else {
        return false;
    };
    argument == "help"
        || Cli::command().get_subcommands().any(|subcommand| {
            subcommand.get_name() == argument
                || subcommand.get_all_aliases().any(|alias| alias == argument)
        })
}

/// Pins `MARS_CAM_AUTHORITY_SOCKET` on this process when supervise run/resume supplies a
/// non-empty socket path via `--cam-authority-socket` or the same-named environment variable.
fn pin_cam_authority_socket(value: Option<&str>) -> Result<()> {
    let Some(raw) = value else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--cam-authority-socket must not be empty");
    }
    crate::account_authority::authority_socket_config::set_cam_authority_socket_value(trimmed);
    Ok(())
}

fn resolve_supervise_machine_global_binding(
    routed_literal: bool,
    config: Option<PathBuf>,
    runtime_root_id: Option<String>,
) -> Result<(PathBuf, String)> {
    match (config, runtime_root_id) {
        (Some(config), Some(runtime_root_id)) => Ok((config, runtime_root_id)),
        (None, None) if routed_literal => resolve_literal_machine_global_defaults().context(
            "failed to resolve default machine-global binding for routed literal instruction",
        ),
        (None, None) => bail!(
            "explicit supervise run requires --machine-global-config and \
             --machine-global-runtime-root-id"
        ),
        (None, Some(_)) => bail!(
            "missing --machine-global-config; supply --machine-global-config and \
             --machine-global-runtime-root-id together"
        ),
        (Some(_), None) => bail!(
            "missing --machine-global-runtime-root-id; supply --machine-global-config and \
             --machine-global-runtime-root-id together"
        ),
    }
}

#[cfg(target_os = "linux")]
fn physical_xdg_machine_global_config_path() -> Result<PathBuf> {
    crate::machine_global::repository_state_config_path()
}

#[cfg(any(target_os = "linux", test))]
fn select_literal_machine_global_runtime_root<'a>(
    config: &'a MachineGlobalConfig,
    trusted_runtime_root: &Path,
) -> Result<&'a str> {
    let mut candidates = config
        .roots
        .iter()
        .filter(|root| root.path.starts_with(trusted_runtime_root));
    let Some(selected) = candidates.next() else {
        bail!(
            "default machine-global config must declare exactly one reviewed root canonically inside the current user's runtime root"
        );
    };
    if candidates.next().is_some() {
        bail!(
            "default machine-global config must declare exactly one reviewed root canonically inside the current user's runtime root"
        );
    }
    Ok(selected.id.as_str())
}

#[cfg(target_os = "linux")]
fn resolve_literal_machine_global_defaults() -> Result<(PathBuf, String)> {
    let config_path = physical_xdg_machine_global_config_path()?;
    let binding_before = machine_global_config_content_binding(&config_path)
        .context("default machine-global config is not a safe physical file")?;
    let bytes =
        BoundedRegularReader::read_tree_no_follow(&config_path, MAX_MACHINE_GLOBAL_CONFIG_BYTES)
            .context("failed to read the default machine-global config without following links")?;
    let store = MachineGlobalStore::open_config(&config_path)
        .context("failed to authenticate the default machine-global config")?;
    let binding_after = machine_global_config_content_binding(&config_path)
        .context("default machine-global config changed after authentication")?;
    if binding_before != binding_after
        || binding_before.0 != crate::artifacts::state_auth::sha256_hex(&bytes)
    {
        bail!("default machine-global config changed while resolving runtime defaults");
    }
    let config: MachineGlobalConfig = serde_json::from_slice(&bytes)
        .context("authenticated default machine-global config is invalid JSON")?;
    let runtime_root = crate::process_runner::trusted_linux_runtime_root()
        .context("current user's runtime root is unavailable or unsafe")?;
    let selected = select_literal_machine_global_runtime_root(&config, &runtime_root)?;
    store
        .revalidate_root(selected)
        .context("selected default machine-global runtime root is no longer safe")?;
    let binding_final = machine_global_config_content_binding(&config_path)
        .context("default machine-global config changed after runtime-root selection")?;
    if binding_after != binding_final {
        bail!("default machine-global config changed while selecting the runtime root");
    }
    Ok((config_path, selected.to_string()))
}

#[cfg(not(target_os = "linux"))]
fn resolve_literal_machine_global_defaults() -> Result<(PathBuf, String)> {
    bail!("routed literal machine-global defaults require the strict Linux runtime")
}

impl Cli {
    pub fn run(self) -> Result<()> {
        crate::git_repository::configure_libgit2_repository_extensions()
            .context("failed to configure supported Git repository extensions")?;
        let state_dir = self.state_dir.as_deref();
        let plan_selection = gate_repository_state_selection(&self.matches, state_dir)?;
        let run_supervise =
            |command| run_supervise_command(command, state_dir, plan_selection.as_ref());

        match self.command {
            Command::Doctor(args) => crate::doctor::run(&args.repo, args.json),
            Command::RefreshCodexModels(args) => run_codex_model_refresh(args),
            Command::Init(args) => {
                let info = WorktreeManager::init_repository(args.repo, &args.initial_branch)?;
                print_repository_info(&info, args.json)
            }
            Command::Repo(command) => command.run(),
            Command::State(command) => command.run(),
            Command::Worktree(command) => command.run(),
            Command::Merge(command) => command.run(state_dir),
            Command::Live(command) => command.run(),
            Command::Pr(command) => command.run(),
            Command::Issue(command) => command.run(),
            Command::Sync(command) => command.run(),
            Command::MachineGlobal(command) => command.run(),
            Command::Peer(command) => command.run(),
            Command::Coord(command) => command.run(),
            Command::Orchestrate(command) => command.run(),
            Command::Run(args) => run_supervise(SuperviseSubcommand::Run(*args)),
            Command::Plan(args) => run_supervise(SuperviseSubcommand::Plan(args)),
            Command::Status(args) => run_supervise(SuperviseSubcommand::Status(args)),
            Command::Collect(args) => run_supervise(SuperviseSubcommand::Collect(args)),
            Command::Resume(args) => run_supervise(SuperviseSubcommand::Resume(args)),
            Command::Feedback(args) => run_supervise(SuperviseSubcommand::Feedback(args)),
            Command::Reaudit(args) => run_supervise(SuperviseSubcommand::Reaudit(args)),
            Command::Supervise(command) => run_supervise(command.command),
            Command::Consult(command) => command.run(),
            Command::Inbox(command) => command.run(),
            Command::Scope(command) => command.run(),
            Command::Autopilot(command) => command.run(),
            Command::Artifacts(command) => command.run(),
            Command::Review(command) => command.run(),
            Command::Agent(command) => command.run(),
            Command::Agents(command) => command.run(),
            Command::Llm(command) => command.run(),
            Command::Evaluation(command) => command.run(state_dir),
            Command::EvalHarness(command) => command.run(),
            Command::Optimizer(command) => command.run(),
            Command::Steer(command) => command.run(),
        }
    }
}

// Plan retains the admitted selection for placement preflight.
fn gate_repository_state_selection(
    matches: &clap::ArgMatches,
    requested: Option<&Path>,
) -> Result<Option<RepositoryStateSelection>> {
    let mut command = Vec::new();
    let mut leaf = matches;
    while let Some((name, args)) = leaf.subcommand() {
        command.push(name);
        leaf = args;
    }
    // These commands do not require runtime admission. Doctor validates state
    // through its own existing-only diagnostics. Help/version exit in Clap
    // before admission; retired autopilot commands retain their own diagnostic.
    if matches!(
        command.as_slice(),
        ["doctor"]
            | ["repo", "map"]
            | ["repo", "query", "symbol" | "path"]
            | ["llm", ..]
            | ["machine-global", ..]
            | ["peer", ..]
            | ["optimizer", ..]
            | ["orchestrate", "validate"]
            | ["eval-harness", ..]
            | ["evaluation", "run" | "rescore"]
            | ["supervise", "selection-preflight"]
            | ["autopilot", "plan" | "run"]
    ) {
        return Ok(None);
    }
    // Run, merge-arbitrate, and evaluation experiment run pure operand or
    // preflight validation before opening repository state; each enforces
    // repository-state admission before accessing repository or runner state.
    if matches!(
        command.as_slice(),
        ["run"] | ["supervise", "run"] | ["merge", "arbitrate"] | ["evaluation", "experiment"]
    ) {
        return Ok(None);
    }
    let path_arg = |id| {
        leaf.try_get_one::<PathBuf>(id)
            .ok()
            .flatten()
            .map(PathBuf::as_path)
    };
    let mut common_directories = Vec::new();
    let mut discover_repo = |path: &Path| -> Result<()> {
        if let Ok(repo) = crate::git_repository::discover(path) {
            common_directories.push(std::fs::canonicalize(repo.commondir())?);
        }
        Ok(())
    };
    if matches!(command.as_slice(), ["inbox", "workspace", ..]) {
        let config = path_arg("config").context("inbox workspace configuration is missing")?;
        for repo in inbox::load_workspace_repositories(config)? {
            if repo.enabled {
                discover_repo(&repo.path)?;
            }
        }
    } else if matches!(command.as_slice(), ["scope", "serve"]) {
        if let Some(workspace) = path_arg("workspace") {
            for repo in inbox::load_workspace_repositories(workspace)? {
                if repo.enabled {
                    discover_repo(&repo.path)?;
                }
            }
        }
        let repositories = leaf.try_get_many::<PathBuf>("repositories").ok().flatten();
        if let Some(repositories) = repositories {
            for repo in repositories {
                discover_repo(repo)?;
            }
        } else if path_arg("workspace").is_none() {
            discover_repo(Path::new("."))?;
        }
    } else if let Some(workspace) = path_arg("workspace") {
        for repository in crate::worktree::workspace_sweep_repositories(workspace)? {
            discover_repo(&repository)?;
        }
    } else if !matches!(command.as_slice(), ["init"]) {
        let hinted_repo = if matches!(command.as_slice(), ["orchestrate", "resume"]) {
            path_arg("checkpoint_file").and_then(checkpoint_repository_hint_for_admission)
        } else {
            None
        };
        discover_repo(
            path_arg("repo")
                .or(hinted_repo.as_deref())
                .or_else(|| path_arg("cwd"))
                .unwrap_or(Path::new(".")),
        )?;
        if let Some(source) = path_arg("source_repo") {
            discover_repo(source)?;
        }
    }
    // Only the default and explicit supervise family use migrated admission.
    let admission_command = match command.as_slice() {
        ["artifacts", "prune"]
            if matches!(
                leaf.get_one::<ArtifactRetentionFamilyArg>("family"),
                None | Some(ArtifactRetentionFamilyArg::Supervise)
            ) =>
        {
            &["supervise", "artifacts", "prune"][..]
        }
        path => path,
    };
    admit_repository_state_paths(
        admission_command,
        &common_directories,
        path_arg("machine_global_config"),
        path_arg("workspace"),
        !matches!(command.as_slice(), ["scope", "serve"]),
        requested,
    )
}

fn admit_single_repository_state(
    repo_path: &Path,
    machine_global_config: Option<&Path>,
    requested: Option<&Path>,
) -> Result<()> {
    let repo = crate::git_repository::discover(repo_path)
        .with_context(|| format!("failed to discover repository from {}", repo_path.display()))?;
    let common = std::fs::canonicalize(repo.commondir())?;
    admit_repository_state_paths(
        &["merge", "arbitrate"],
        &[common],
        machine_global_config,
        None,
        false,
        requested,
    )?;
    Ok(())
}

fn admit_evaluation_repository_state(
    repo_path: &Path,
    source_repo: Option<&Path>,
    machine_global_config: Option<&Path>,
    requested: Option<&Path>,
) -> Result<()> {
    let mut common_directories = Vec::new();
    for path in std::iter::once(repo_path).chain(source_repo) {
        if let Ok(repo) = crate::git_repository::discover(path) {
            common_directories.push(std::fs::canonicalize(repo.commondir())?);
        }
    }
    admit_repository_state_paths(
        &["evaluation", "experiment"],
        &common_directories,
        machine_global_config,
        None,
        false,
        requested,
    )?;
    Ok(())
}

fn admit_repository_state_paths(
    command: &[&str],
    common_directories: &[PathBuf],
    machine_global_config: Option<&Path>,
    workspace: Option<&Path>,
    check_workspace: bool,
    requested: Option<&Path>,
) -> Result<Option<RepositoryStateSelection>> {
    if matches!(command, ["run"] | ["supervise", "run"]) {
        // Run owns explicit configuration/runtime binding and parsed-plan
        // admission. Never route it through the legacy generic runtime gate,
        // including callers entering this helper without the outer Clap gate.
        return Ok(None);
    }
    let selection = match machine_global_config {
        Some(path) => crate::machine_global::repository_state_selection_for_config(path)?,
        None => crate::machine_global::default_repository_state_selection()?,
    };
    if matches!(command, ["state", "migrate"]) {
        // Migration owns its authenticated source preflight and pending-domain
        // recovery. Runtime admission would reject the very legacy tree it is
        // explicitly authorized to retire.
        require_repository_state_selection(selection.as_ref(), requested)?;
        return Ok(None);
    }
    if migrated_control_command(command) {
        let retain_plan_selection = matches!(command, ["plan"] | ["supervise", "plan"]);
        if common_directories.is_empty() {
            require_repository_state_selection(selection.as_ref(), requested)?;
            return Ok(selection.filter(|_| retain_plan_selection));
        }
        for common in common_directories {
            let repo = crate::git_repository::open(common)?;
            let effective = if machine_global_config.is_some() {
                selection.clone()
            } else {
                // A recorded explicit authority wins over the current default
                // config, including a default that selects legacy placement.
                crate::repository_state::control_selection(common)?
            };
            require_repository_state_selection(effective.as_ref(), requested)?;
            // Admission inspects only. Store writers establish a new binding;
            // queries must never initialize or recover an absent namespace.
            if effective
                .as_ref()
                .is_some_and(|selection| selection.root().is_some())
            {
                crate::repository_state::RepositoryStateContext::open_existing(
                    &repo,
                    effective.as_ref(),
                )?;
            } else {
                crate::repository_state::ensure_legacy_allowed(common, effective.as_ref())?;
            }
            // Plan has a single repository and uses this exact authority.
            if retain_plan_selection {
                return Ok(effective);
            }
        }
        return Ok(None);
    }
    require_repository_state_runtime(selection.as_ref(), requested)?;
    for common in common_directories {
        crate::repository_state::ensure_legacy_allowed(common, selection.as_ref())?;
    }
    if let Some(workspace) = workspace {
        if check_workspace {
            // Recheck the discovered scope after binding config, before dispatch.
            crate::repository_state::ensure_legacy_workspace_allowed(
                workspace,
                selection.as_ref(),
            )?;
        }
    }
    Ok(None)
}

fn require_repository_state_runtime(
    selection: Option<&RepositoryStateSelection>,
    requested: Option<&Path>,
) -> Result<()> {
    require_repository_state_selection(selection, requested)?;
    if selection.is_some_and(|s| s.root().is_some()) {
        crate::repository_state::ExecutionGate::UnsupportedUntilMigrationComplete
            .require_runtime()?;
    }
    Ok(())
}

fn migrated_control_command(command: &[&str]) -> bool {
    matches!(
        command,
        [
            "sync",
            "claim"
                | "release"
                | "release-agent"
                | "owner"
                | "status"
                | "liveness"
                | "heartbeat"
                | "sweep"
                | "takeover"
                | "history"
        ] | ["sync", "coordination", "status" | "observe"]
            | [
                "coord",
                "preview" | "claim" | "release" | "release-agent" | "status"
            ]
            | ["repo", "megafile", "seed" | "query"]
            | ["repo", "query", "risk"]
            | ["agents", "list"]
            | ["worktree", "list" | "pending"]
            // Plan inspects existing state before its read-only worktree preflight.
            | ["plan" | "status" | "collect"]
            | ["artifacts", "list" | "latest"]
            | ["supervise", "plan" | "status" | "collect"]
            | ["supervise", "artifacts", "list" | "latest" | "prune"]
    )
}

fn require_repository_state_selection(
    selection: Option<&RepositoryStateSelection>,
    requested: Option<&Path>,
) -> Result<()> {
    if requested.is_some() && !cfg!(target_os = "linux") {
        bail!("external repository-state binding requires Linux mount and owner validation");
    }
    if let Some(requested) = requested {
        selection.context("--state-dir requires an owner-controlled machine-global config with repository_state_root")?
            .require_registered_root(requested)?;
    }
    Ok(())
}

fn checkpoint_repository_hint_for_admission(path: &Path) -> Option<PathBuf> {
    // An untrusted locator is used only for read-only refusal. Resume retains
    // responsibility for authenticating the complete checkpoint envelope.
    let bytes = BoundedRegularReader::read_tree_no_follow(path, 64 * 1024).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let hint: crate::checkpoint_wire::LosslessPath =
        serde_json::from_value(value.get("repository_hint")?.clone()).ok()?;
    hint.to_path_buf().ok()
}

#[cfg(all(test, target_os = "linux"))]
mod repository_state_admission_tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    #[derive(Debug, PartialEq, Eq)]
    struct AdmissionInventoryEntry {
        path: PathBuf,
        device: u64,
        inode: u64,
        mode: u32,
        uid: u32,
        contents: Option<Vec<u8>>,
    }

    // Small fixture inventory: detect authority, lock, payload or Git mutation
    // without following links or recording access times changed by valid reads.
    fn admission_inventory(root: &Path) -> Result<Vec<AdmissionInventoryEntry>> {
        let mut pending = vec![root.to_path_buf()];
        let mut entries = Vec::new();
        let mut bytes = 0;
        while let Some(path) = pending.pop() {
            assert!(entries.len() < 256, "fixture inventory entry bound");
            let metadata = fs::symlink_metadata(&path)?;
            let contents = if metadata.is_dir() {
                for child in fs::read_dir(&path)? {
                    pending.push(child?.path());
                }
                None
            } else {
                assert!(
                    metadata.is_file(),
                    "fixture must have no links/special files"
                );
                let contents = BoundedRegularReader::read_tree_no_follow(&path, 1024 * 1024)?;
                bytes += contents.len();
                assert!(bytes <= 2 * 1024 * 1024, "fixture inventory byte bound");
                Some(contents)
            };
            entries.push(AdmissionInventoryEntry {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
                mode: metadata.mode(),
                uid: metadata.uid(),
                contents,
            });
        }
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(entries)
    }

    #[test]
    fn actual_read_only_cli_run_reaches_mocked_provider_catalog_after_pure_admission() -> Result<()>
    {
        use crate::machine_global::{
            with_test_repository_state_selection, DeclaredGlobalRootConfig,
            RepositoryStateSelection,
        };
        use crate::safe_state::SafeRoot;
        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return Ok(());
        };
        let Ok(trusted) = crate::process_runner::trusted_linux_runtime_root() else {
            eprintln!("SKIP: trusted /run/user/<uid> runtime is unavailable");
            return Ok(());
        };
        let runtime = tempfile::Builder::new()
            .prefix("mars-cli-state-test-")
            .tempdir_in(trusted)?;
        fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700))?;
        let base = fs::canonicalize(temp.path())?;
        let control = SafeRoot::open_or_create(base.join("control"))?;
        let durable = SafeRoot::open_or_create(base.join("machine-state"))?;
        let repo_path = base.join("repo");
        git2::Repository::init(&repo_path)?;
        fs::write(repo_path.join("source.rs"), "pub fn source() {}\n")?;
        let config = base.join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: durable.path().to_path_buf(),
                repository_state_root: Some(control.path().to_path_buf()),
                supervisor_worktree_root: None,
                roots: vec![DeclaredGlobalRootConfig {
                    id: "runtime".to_string(),
                    path: runtime.path().to_path_buf(),
                    protected_paths: Vec::new(),
                    quarantine_grace_seconds: 60,
                }],
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let registry = base.join("registrations");
        let selection =
            RepositoryStateSelection::load(&config)?.with_test_registry(registry.clone());
        let plan = base.join("readonly-plan.json");
        fs::write(
            &plan,
            serde_json::to_vec(&serde_json::json!({
                "version": 1, "task": "review source.rs", "max_depth": 2,
                "max_child_assignments": 1, "max_child_retries": 0, "child_timeout_seconds": 10,
                "assignments": [{"id": "research", "role": "researcher", "role_category": "read_only_researcher", "phase": "execution", "assigned_paths": ["source.rs"], "worker_assignments": []}]
            }))?,
        )?;
        let plan_operand = [plan.as_os_str().to_owned()];
        let missing_goal_operand = [
            OsString::from("--from-goal"),
            base.join("missing-goal.txt").into_os_string(),
        ];
        let invoke = |runtime_id: &str, operand: &[OsString], run_id: Option<&str>| -> Result<()> {
            let mut argv = vec![OsString::from("mars"), "supervise".into(), "run".into()];
            argv.extend_from_slice(operand);
            argv.extend([
                "--repo".into(),
                repo_path.as_os_str().to_owned(),
                "--machine-global-config".into(),
                config.as_os_str().to_owned(),
                "--machine-global-runtime-root-id".into(),
                runtime_id.into(),
                "--runtime".into(),
                "codex".into(),
                "--max-tokens".into(),
                "20".into(),
            ]);
            if let Some(run_id) = run_id {
                argv.extend([OsString::from("--run-id"), run_id.into()]);
            }
            Cli::try_parse_from(argv)?.run()
        };
        let refuse_without_writes = |runtime_id: &str,
                                     operand: &[OsString],
                                     run_id: Option<&str>|
         -> Result<anyhow::Error> {
            let before = (
                admission_inventory(&base)?,
                admission_inventory(runtime.path())?,
            );
            let (result, catalog_calls) = supervise::with_test_plan_file_catalog_refusal(|| {
                invoke(runtime_id, operand, run_id)
            });
            let error = result.expect_err("invalid input must refuse before authority writes");
            assert_eq!(catalog_calls, 0, "invalid input reached provider catalog");
            assert_eq!(
                before,
                (
                    admission_inventory(&base)?,
                    admission_inventory(runtime.path())?
                ),
                "invalid input changed repository, registry, durable/control or runtime inventory"
            );
            assert!(!registry.exists());
            assert!(control.direct_child_names_bounded(1)?.is_empty());
            assert!(durable.direct_child_names_bounded(1)?.is_empty());
            Ok(error)
        };
        with_test_repository_state_selection(selection.clone(), || -> Result<()> {
            let error = refuse_without_writes("typo", &plan_operand, None)?;
            assert!(format!("{error:#}").contains("not declared"));
            let error = refuse_without_writes("runtime", &missing_goal_operand, None)?;
            assert!(format!("{error:#}").contains("failed to read goal/spec"));
            let goal = base.join("goal.txt");
            let goal_operand = [OsString::from("--from-goal"), goal.as_os_str().to_owned()];
            for text in [
                String::new(),
                " \t\r\n\u{2003}".to_string(),
                "##\n# \n".to_string(),
                "x".repeat(16 * 1024 + 1),
                "- review source.rs\n".repeat(129),
            ] {
                let core_error = crate::planning::validate_task_spec_input("", &text)
                    .expect_err("core fragment validator rejects this exact operand")
                    .to_string();
                fs::write(&goal, &text)?;
                let error = refuse_without_writes("runtime", &goal_operand, None)?;
                assert!(format!("{error:#}").contains(&core_error), "{error:#}");
                let literal_operand = [OsString::from("--literal-goal"), OsString::from(&text)];
                let error = refuse_without_writes("runtime", &literal_operand, None)?;
                assert!(format!("{error:#}").contains(&core_error), "{error:#}");
            }
            fs::write(&goal, [0xff])?;
            let error = refuse_without_writes("runtime", &goal_operand, None)?;
            assert!(format!("{error:#}").contains("failed to read goal/spec"));
            let over_total_limit = "x".repeat(MAX_SUPERVISE_GOAL_FILE_BYTES as usize + 1);
            fs::write(&goal, &over_total_limit)?;
            let error = refuse_without_writes("runtime", &goal_operand, None)?;
            assert!(format!("{error:#}").contains("failed to read goal/spec"));
            let core_error = crate::planning::validate_task_spec_input("", &over_total_limit)
                .expect_err("literal exceeds core total byte bound")
                .to_string();
            let literal_operand = [OsString::from("--literal-goal"), over_total_limit.into()];
            let error = refuse_without_writes("runtime", &literal_operand, None)?;
            assert!(format!("{error:#}").contains(&core_error), "{error:#}");
            let roots = crate::repository_state::inspect_supervisor_runtime_selection(
                &selection, "runtime",
            )?
            .context("positive runtime binding")?;
            roots.revalidate()?;
            let error = refuse_without_writes("runtime", &plan_operand, Some("../invalid"))?;
            assert_eq!(
                error.to_string(),
                RunId::new("../invalid").unwrap_err().to_string()
            );
            let plan_bytes = fs::read(&plan)?;
            fs::write(&plan, b"{malformed plan")?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(error
                .chain()
                .any(|source| source.downcast_ref::<serde_json::Error>().is_some()));
            let mut semantic_invalid: Value = serde_json::from_slice(&plan_bytes)?;
            semantic_invalid["version"] = 99.into();
            fs::write(&plan, serde_json::to_vec(&semantic_invalid)?)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(format!("{error:#}").contains("version"), "{error:#}");
            fs::write(&plan, &plan_bytes)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(
                format!("{error:#}").contains("run_budget.role_token_reservations"),
                "{error:#}"
            );
            assert!(!format!("{error:#}").contains("unsupported until PR-B2"));
            assert!(
                !registry.exists(),
                "invalid composed budget must not permanently bind a repository"
            );
            assert!(!repo_path.join(".git/maco/state").exists());
            let mut writable: Value = serde_json::from_slice(&fs::read(&plan)?)?;
            writable["assignments"][0]["role"] = "child_orchestrator".into();
            writable["assignments"][0]["role_category"] = "delegating_coordinator".into();
            writable["run_budget"] = serde_json::json!({"role_token_reservations": {"child_orchestrator": 1, "auditor": 1}});
            fs::write(&plan, serde_json::to_vec(&writable)?)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(
                format!("{error:#}")
                    .contains("requires an explicit owner-private Linux supervisor_worktree_root"),
                "{error:#}"
            );
            let valid_text = "  Review source.rs without changing its public interface.\n";
            let before_pure = (
                admission_inventory(&base)?,
                admission_inventory(runtime.path())?,
            );
            crate::planning::validate_task_spec_input("", valid_text)?;
            assert_eq!(
                validate_supervise_goal_spec(valid_text.to_string())?,
                valid_text,
                "validation must retain the exact core-accepted input for later lowering"
            );
            assert_eq!(
                before_pure,
                (
                    admission_inventory(&base)?,
                    admission_inventory(runtime.path())?
                )
            );
            assert!(
                !registry.exists(),
                "pure validation cannot need registration"
            );
            fs::write(&goal, valid_text)?;
            let goal_primary_opt_in = [
                OsString::from("--from-goal"),
                goal.as_os_str().to_owned(),
                "--allow-primary-worktree".into(),
            ];
            let error = refuse_without_writes("runtime", &goal_primary_opt_in, None)?;
            assert_eq!(
                error.downcast_ref::<supervise::SupervisorExecutionTargetOptInError>(),
                Some(&supervise::SupervisorExecutionTargetOptInError::MissingPlanDeclaration)
            );
            for operand in [goal_operand, ["--literal-goal".into(), valid_text.into()]] {
                let error = refuse_without_writes("runtime", &operand, None)?;
                assert!(
                    format!("{error:#}").contains(
                        "requires an explicit owner-private Linux supervisor_worktree_root"
                    ),
                    "{error:#}"
                );
            }
            let mut readonly = writable;
            readonly["assignments"][0]["role"] = "researcher".into();
            readonly["assignments"][0]["role_category"] = "read_only_researcher".into();
            readonly["run_budget"] =
                serde_json::json!({"role_token_reservations": {"researcher": 1, "auditor": 1}});
            let mut zero_reservation = readonly.clone();
            zero_reservation["run_budget"]["role_token_reservations"]["researcher"] = 0.into();
            fs::write(&plan, serde_json::to_vec(&zero_reservation)?)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(
                format!("{error:#}").contains("greater than zero"),
                "{error:#}"
            );
            let mut effective_invalid = readonly.clone();
            effective_invalid["assignments"][0]["role"] = "worker".into();
            effective_invalid["assignments"][0]["role_category"] =
                "non_delegating_terminal_worker".into();
            effective_invalid["run_budget"] =
                serde_json::json!({"role_token_reservations": {"worker": 1, "auditor": 1}});
            fs::write(&plan, serde_json::to_vec(&effective_invalid)?)?;
            let invalid_override = [
                plan.as_os_str().to_owned(),
                "--role-category".into(),
                "read_only_researcher".into(),
            ];
            let error = refuse_without_writes("runtime", &invalid_override, None)?;
            assert!(
                format!("{error:#}").contains("direct worker assignment"),
                "{error:#}"
            );
            fs::write(&plan, serde_json::to_vec(&readonly)?)?;
            let mut duplicated_pricing = serde_json::to_vec(&readonly)?;
            assert_eq!(duplicated_pricing.pop(), Some(b'}'));
            duplicated_pricing.extend_from_slice(b",\"model_pricing\":{},\"model_pricing\":{}}");
            fs::write(&plan, duplicated_pricing)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(format!("{error:#}").contains("pricing fields"), "{error:#}");
            fs::write(&plan, serde_json::to_vec(&readonly)?)?;
            let primary_opt_in = [
                plan.as_os_str().to_owned(),
                OsString::from("--allow-primary-worktree"),
            ];
            let error = refuse_without_writes("runtime", &primary_opt_in, None)?;
            assert_eq!(
                error.downcast_ref::<supervise::SupervisorExecutionTargetOptInError>(),
                Some(&supervise::SupervisorExecutionTargetOptInError::MissingPlanDeclaration)
            );
            let (result, catalog_calls) = supervise::with_test_plan_file_catalog_refusal(|| {
                invoke(
                    "runtime",
                    &plan_operand,
                    Some("readonly-cli-provider-boundary"),
                )
            });
            let error = result.expect_err("bounded mock stops before catalog/provider processes");
            assert!(
                format!("{error:#}").contains("test mocked provider catalog boundary reached"),
                "{error:#}"
            );
            assert_eq!(catalog_calls, 1);
            assert!(registry.exists());
            let context = crate::repository_state::RepositoryStateContext::open_existing(
                &crate::git_repository::open(&repo_path)?,
                None,
            )?
            .context("valid public CLI pinned external authority")?;
            context.revalidate()?;
            assert!(matches!(
                context,
                crate::repository_state::RepositoryStateContext::External { .. }
            ));
            assert!(!repo_path.join(".git/maco/state").exists());
            let mut retained_a = readonly.clone();
            retained_a["task"] = "retained input A".into();
            retained_a["assignments"][0]["id"] = "retained-a".into();
            let retained_bytes = serde_json::to_vec(&retained_a)?;
            let expected = supervise::prepare_supervisor_plan_input(
                &retained_bytes,
                &repo_path,
                supervise::RunBudgetLimits {
                    hard_tokens: Some(20),
                    ..Default::default()
                },
                Some(supervise::SupervisorRuntime::Codex),
                false,
                None,
                |document| {
                    stamp_operator_role_category_override(
                        document,
                        OperatorRoleCategory::ReadOnlyResearcher,
                    )
                },
            )?
            .plan()
            .clone();
            let mut valid_b = readonly.clone();
            valid_b["task"] = "replacement input B".into();
            valid_b["assignments"][0]["id"] = "replacement-b".into();
            let mut invalid_budget_b = valid_b.clone();
            invalid_budget_b["run_budget"] = serde_json::json!({});
            let overridden_operand = [
                plan.as_os_str().to_owned(),
                "--role-category".into(),
                "read_only_researcher".into(),
            ];
            for (index, replacement) in [
                serde_json::to_vec(&valid_b)?,
                b"{malformed replacement B".to_vec(),
                serde_json::to_vec(&invalid_budget_b)?,
            ]
            .into_iter()
            .enumerate()
            {
                fs::write(&plan, &retained_bytes)?;
                let mutate_path = plan.clone();
                let mutate_bytes = replacement.clone();
                let run_id = format!("retained-input-{index}");
                let (result, inputs) = supervise::with_test_plan_catalog_inputs(|| {
                    with_before_prepared_supervisor_dispatch(
                        move || {
                            fs::write(&mutate_path, &mutate_bytes)
                                .expect("mutate original after final CLI checkpoint")
                        },
                        || invoke("runtime", &overridden_operand, Some(&run_id)),
                    )
                });
                let error = result.expect_err(
                    "bounded mock intercepts retained input at actual core catalog seam",
                );
                assert!(
                    format!("{error:#}").contains("test mocked provider catalog boundary reached"),
                    "{error:#}"
                );
                assert_eq!(
                    fs::read(&plan)?,
                    replacement,
                    "the original path really changed"
                );
                assert_eq!(
                    inputs,
                    vec![expected.clone()],
                    "actual cascade must consume only effective retained A"
                );
            }
            Ok(())
        })
    }

    #[test]
    fn plan_checks_admitted_external_worktree_placement() -> Result<()> {
        check_dry_run_worktree_placement(&["plan"])?;
        check_dry_run_worktree_placement(&["supervise", "plan"])
    }

    #[test]
    fn run_dry_run_checks_admitted_external_worktree_placement() -> Result<()> {
        check_dry_run_worktree_placement(&["run", "--dry-run"])?;
        check_dry_run_worktree_placement(&["run"])
    }

    fn check_dry_run_worktree_placement(command: &[&str]) -> Result<()> {
        use crate::machine_global::{
            with_test_repository_state_selection, DeclaredGlobalRootConfig,
        };
        use crate::safe_state::SafeRoot;

        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return Ok(());
        };
        let base = fs::canonicalize(temp.path())?;
        let repo_path = base.join("repo");
        let repo = git2::Repository::init(&repo_path)?;
        let mut git_config = git2::Config::open(&repo.commondir().join("config"))?;
        git_config.set_str("user.name", "Test User")?;
        git_config.set_str("user.email", "test@example.invalid")?;
        fs::write(repo_path.join("source.rs"), "pub fn source() {}\n")?;
        let control = SafeRoot::open_or_create(base.join("control"))?;
        let durable = SafeRoot::open_or_create(base.join("machine-state"))?;
        let durable_child = SafeRoot::open_or_create(durable.path().join("worktrees"))?;
        let other_runtime = SafeRoot::open_or_create(base.join("other-runtime"))?;
        let future_runtime_parent = SafeRoot::open_or_create(base.join("runtime-parent"))?;
        let unprovisioned_runtime = future_runtime_parent.path().join("unprovisioned-runtime");
        let placed = SafeRoot::open_or_create(base.join("worktrees"))?;
        let non_private = base.join("non-private");
        fs::create_dir(&non_private)?;
        fs::set_permissions(&non_private, fs::Permissions::from_mode(0o755))?;
        let config_dir = SafeRoot::open_or_create(base.join("config"))?;
        let registry = base.join("registrations");
        let write_config = |name,
                            root: Option<&Path>,
                            worktrees: Option<&Path>,
                            runtime_roots: &[(&str, &Path)]|
         -> Result<RepositoryStateSelection> {
            let path = config_dir.path().join(name);
            fs::write(
                &path,
                serde_json::to_vec(&MachineGlobalConfig {
                    version: 1,
                    state_root: durable.path().to_path_buf(),
                    repository_state_root: root.map(Path::to_path_buf),
                    supervisor_worktree_root: worktrees.map(Path::to_path_buf),
                    roots: runtime_roots
                        .iter()
                        .map(|(id, path)| DeclaredGlobalRootConfig {
                            id: id.to_string(),
                            path: path.to_path_buf(),
                            protected_paths: Vec::new(),
                            quarantine_grace_seconds: 60,
                        })
                        .collect(),
                })?,
            )?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            Ok(RepositoryStateSelection::load(&path)?.with_test_registry(registry.clone()))
        };
        let legacy = write_config("default.json", None, None, &[])?;
        let external = write_config(
            "external.json",
            Some(control.path()),
            None,
            &[
                ("other", other_runtime.path()),
                ("unprovisioned", &unprovisioned_runtime),
            ],
        )?;
        let recorded = write_config(
            "recorded.json",
            Some(control.path()),
            Some(control.path()),
            &[],
        )?;

        let mut plan = serde_json::json!({
            "version": 1, "task": "update source.rs", "max_depth": 2,
            "max_child_assignments": 1, "max_child_retries": 0, "child_timeout_seconds": 10,
            "assignments": [{"id": "placement", "role": "child_orchestrator", "role_category": "delegating_coordinator", "phase": "execution", "assigned_paths": ["source.rs"], "worker_assignments": []}]
        });
        let writable = base.join("writable.json");
        fs::write(&writable, serde_json::to_vec(&plan)?)?;
        plan["assignments"][0]["role"] = "researcher".into();
        plan["assignments"][0]["role_category"] = "read_only_researcher".into();
        let read_only = base.join("read-only.json");
        fs::write(&read_only, serde_json::to_vec(&plan)?)?;

        let invoke =
            |plan: &Path, options: &[(&str, &Path)], runtime_id: Option<&str>| -> Result<()> {
                let mut argv = vec![OsString::from("mars")];
                if let Some((flag, path)) = options.iter().find(|(flag, _)| *flag == "--state-dir")
                {
                    argv.extend([OsString::from(*flag), path.as_os_str().to_owned()]);
                }
                argv.extend(command.iter().copied().map(OsString::from));
                argv.push(plan.as_os_str().to_owned());
                if command == ["run"] {
                    argv.push("--dry-run".into());
                }
                argv.extend([
                    "--repo".into(),
                    repo_path.as_os_str().to_owned(),
                    "--json".into(),
                ]);
                for &(flag, path) in options.iter().filter(|(flag, _)| *flag != "--state-dir") {
                    argv.extend([OsString::from(flag), path.as_os_str().to_owned()]);
                }
                if let Some(runtime_id) = runtime_id {
                    argv.extend(["--machine-global-runtime-root-id".into(), runtime_id.into()]);
                }
                Cli::try_parse_from(route_literal_instruction_args(argv))?.run()
            };
        let missing_root = "requires an explicit owner-private Linux supervisor_worktree_root";
        let overlap =
            "external supervisor worktree root overlaps its repository or control authority";
        let durable_overlap =
            "external supervisor worktree root overlaps machine-global durable state";
        let runtime_overlap =
            "external supervisor worktree root overlaps the declared invocation runtime";
        let before = admission_inventory(&base)?;
        with_test_repository_state_selection(legacy.clone(), || invoke(&writable, &[], None))?;
        with_test_repository_state_selection(external.clone(), || -> Result<()> {
            let config = ("--machine-global-config", external.config_path());
            let state = ("--state-dir", control.path());
            invoke(&read_only, &[config, state], None)?;
            for (options, expected) in [
                (vec![config, state], missing_root),
                (
                    vec![config, state, ("--worktree-root", control.path())],
                    overlap,
                ),
                (
                    vec![config, state, ("--worktree-root", non_private.as_path())],
                    "repository-state metadata must be owner-private",
                ),
                (
                    vec![config, state, ("--worktree-root", durable_child.path())],
                    durable_overlap,
                ),
                (
                    vec![config, state, ("--worktree-root", other_runtime.path())],
                    runtime_overlap,
                ),
                (
                    vec![
                        config,
                        state,
                        ("--worktree-root", future_runtime_parent.path()),
                    ],
                    runtime_overlap,
                ),
            ] {
                let error = invoke(&writable, &options, None).expect_err("ineligible placement");
                assert!(format!("{error:#}").contains(expected), "{error:#}");
            }
            invoke(
                &writable,
                &[config, state, ("--worktree-root", placed.path())],
                None,
            )
        })?;
        assert_eq!(before, admission_inventory(&base)?);

        if let Ok(trusted) = crate::process_runner::trusted_linux_runtime_root() {
            let runtime = tempfile::Builder::new()
                .prefix("mars-plan-runtime-test-")
                .tempdir_in(trusted)?;
            fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700))?;
            let explicit = write_config(
                "selected.json",
                Some(control.path()),
                None,
                &[
                    ("selected", runtime.path()),
                    ("other", other_runtime.path()),
                ],
            )?;
            let config = ("--machine-global-config", explicit.config_path());
            let state = ("--state-dir", control.path());
            let before = (
                admission_inventory(&base)?,
                admission_inventory(runtime.path())?,
            );
            with_test_repository_state_selection(explicit.clone(), || -> Result<()> {
                for (root, expected) in [
                    (runtime.path(), runtime_overlap),
                    (durable.path(), durable_overlap),
                ] {
                    let error = invoke(
                        &writable,
                        &[config, state, ("--worktree-root", root)],
                        Some("selected"),
                    )
                    .expect_err("ineligible placement with selected runtime");
                    assert!(format!("{error:#}").contains(expected), "{error:#}");
                }
                let options = &[config, state, ("--worktree-root", other_runtime.path())];
                invoke(&writable, options, Some("selected"))?;
                let error =
                    invoke(&writable, options, Some("unknown")).expect_err("unknown runtime root");
                assert!(
                    format!("{error:#}").contains("supervisor runtime root is not declared"),
                    "{error:#}"
                );
                Ok(())
            })?;
            assert_eq!(
                before,
                (
                    admission_inventory(&base)?,
                    admission_inventory(runtime.path())?
                )
            );
        }

        crate::repository_state::establish_supervisor_state(&repo, Some(&recorded))?;
        let before = admission_inventory(&base)?;
        with_test_repository_state_selection(legacy, || -> Result<()> {
            // The default still selects in-repo state. The recorded config's
            // worktree root must be checked without an explicit config or state selector.
            let error = invoke(&writable, &[], None)
                .expect_err("recorded worktree root overlaps external control state");
            assert!(format!("{error:#}").contains(overlap), "{error:#}");
            invoke(&writable, &[("--worktree-root", placed.path())], None)
        })?;
        assert_eq!(before, admission_inventory(&base)?);
        Ok(())
    }

    #[test]
    fn public_supervise_commands_preserve_external_state_admission() -> Result<()> {
        use crate::machine_global::{
            with_test_repository_state_selection, RepositoryStateSelection,
        };
        use crate::safe_state::SafeRoot;

        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return Ok(());
        };
        let base = fs::canonicalize(temp.path())?;
        let repo = base.join("repo");
        git2::Repository::init(&repo)?;
        let state = SafeRoot::open_or_create(base.join("control"))?;
        let config = base.join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: base.join("machine-state"),
                repository_state_root: Some(state.path().to_path_buf()),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let selection =
            RepositoryStateSelection::load(&config)?.with_test_registry(base.join("registrations"));
        let admit = |args: &[&str], requested: &Path, explicit_config: bool| -> Result<()> {
            let mut argv = vec![
                OsString::from("mars"),
                "--state-dir".into(),
                requested.as_os_str().to_owned(),
            ];
            argv.extend(args.iter().copied().map(OsString::from));
            argv.extend([OsString::from("--repo"), repo.as_os_str().to_owned()]);
            if explicit_config {
                argv.extend([
                    OsString::from("--machine-global-config"),
                    config.as_os_str().to_owned(),
                ]);
            }
            let cli = Cli::try_parse_from(route_literal_instruction_args(argv))?;
            gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref()).map(|_| ())
        };

        let before = admission_inventory(&base)?;
        with_test_repository_state_selection(selection, || -> Result<()> {
            for prefix in [&[][..], &["supervise"][..]] {
                // Execution still defers to Run's own runtime and parsed-plan admission.
                let run = [
                    prefix,
                    &[
                        "run",
                        "plan.json",
                        "--machine-global-runtime-root-id",
                        "runtime",
                    ],
                ]
                .concat();
                admit(&run, state.path(), true)?;

                for args in [
                    &["status", "example"][..],
                    &["collect", "example"],
                    &["artifacts", "list"],
                    &["artifacts", "latest"],
                    &["artifacts", "prune", "--dry-run"],
                ] {
                    admit(&[prefix, args].concat(), state.path(), false)?;
                }

                for (args, explicit_config) in [
                    (&["resume", "example"][..], false),
                    (
                        &["feedback", "--run-id", "example", "--forge", "fake"],
                        false,
                    ),
                    (
                        &[
                            "re-audit",
                            "example",
                            "assignment",
                            "--machine-global-runtime-root-id",
                            "runtime",
                        ],
                        true,
                    ),
                ] {
                    let error = admit(&[prefix, args].concat(), state.path(), explicit_config)
                        .expect_err("unmigrated command admitted external state");
                    assert!(
                        error.to_string().contains("unsupported until PR-B2"),
                        "{error:#}"
                    );
                }
            }

            for (args, explicit_config) in [
                (&["run", "--dry-run", "plan.json"][..], true),
                (&["plan", "plan.json"], true),
                (&["supervise", "plan", "plan.json"], true),
                (
                    &["artifacts", "prune", "--family", "supervise", "--dry-run"],
                    false,
                ),
            ] {
                admit(args, state.path(), explicit_config)
                    .with_context(|| format!("admitting {args:?} with external state"))?;
                let error = admit(args, &base.join("unregistered"), explicit_config)
                    .expect_err("selector outside the configured root was admitted");
                assert!(
                    error.to_string().contains("must exactly match"),
                    "{error:#}"
                );
            }

            for family in ArtifactRetentionFamilyArg::value_variants() {
                if *family == ArtifactRetentionFamilyArg::Supervise {
                    continue;
                }
                let value = family
                    .to_possible_value()
                    .context("retention family value")?;
                let error = admit(
                    &[
                        "artifacts",
                        "prune",
                        "--family",
                        value.get_name(),
                        "--dry-run",
                    ],
                    state.path(),
                    false,
                )
                .expect_err("other retention family admitted external state");
                assert!(
                    error.to_string().contains("unsupported until PR-B2"),
                    "{error:#}"
                );
            }
            Ok(())
        })?;
        assert_eq!(before, admission_inventory(&base)?);
        Ok(())
    }

    #[test]
    fn unmigrated_explicit_machine_config_entrypoints_refuse_external_state_before_dispatch(
    ) -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let config = fs::canonicalize(temp.path())?.join("machine-global.json");
        let state = config.with_file_name("external");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: config.with_file_name("global"),
                repository_state_root: Some(state.clone()),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let repository = config.with_file_name("repository");
        git2::Repository::init(&repository)?;
        let workspace_config = config.with_file_name("workspace.json");
        fs::write(
            &workspace_config,
            serde_json::to_vec(&serde_json::json!({
                "repositories": [{ "id": "repository", "path": repository }]
            }))?,
        )?;
        let source_repo = config.with_file_name("source-repository");
        let source_git = git2::Repository::init(&source_repo)?;
        fs::write(source_repo.join("README.md"), "evaluated source tree\n")?;
        let commit_id = {
            let mut index = source_git.index()?;
            index.add_all(["*"], git2::IndexAddOption::DEFAULT, None)?;
            index.write()?;
            let tree_id = index.write_tree()?;
            let tree = source_git.find_tree(tree_id)?;
            let signature = git2::Signature::now("Test", "test@example.com")?;
            source_git.commit(Some("HEAD"), &signature, &signature, "init", &tree, &[])?
        };
        let base_commit = commit_id.to_string();
        let manifest_path = config.with_file_name("manifest.json");
        fs::copy(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/model_mix_evaluation/experiment-manifest-v1.json"),
            &manifest_path,
        )?;
        let plan_path = config.with_file_name("provider-plan.json");
        fs::write(
            &plan_path,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "task": "cli real-provider caller plan",
                "max_depth": 2,
                "max_child_assignments": 1,
                "max_child_retries": 0,
                "child_timeout_seconds": 10,
                "assignments": [{
                    "id": "docs-child",
                    "phase": "execution",
                    "assigned_paths": ["README.md"],
                    "worker_assignments": [{"id": "worker-a", "assigned_paths": ["README.md"]}]
                }]
            }))?,
        )?;
        let runtime_bin = config.with_file_name("runtime-bin");
        fs::write(&runtime_bin, b"#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&runtime_bin, fs::Permissions::from_mode(0o700))?;
        let cases = [
            vec![
                "supervise",
                "re-audit",
                "source",
                "assignment",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "run",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "watch",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "workspace",
                "run",
                "--config",
                "workspace.json",
                "--run-id",
                "run",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "workspace",
                "watch",
                "--config",
                "workspace.json",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec!["worktree", "gc"],
            vec!["worktree", "lifecycle"],
            vec![
                "merge",
                "arbitrate",
                "first",
                "second",
                "--arbiter-id",
                "arbiter",
                "--run-id",
                "run",
                "--validation-command",
                "true",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "evaluation",
                "experiment",
                "manifest.json",
                "--execute-held-out",
                "--execution",
                "real-provider",
                "--allow-real-provider",
                "--source-repo",
                "source-repo",
                "--base-commit",
                "base-commit",
                "--provider-plan",
                "provider-plan",
                "--runtime",
                "codex",
                "--runtime-bin",
                "runtime-bin",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
        ];
        for case in cases {
            let mut argv = vec![OsString::from("mars")];
            argv.extend(case.iter().map(|arg| match *arg {
                "workspace.json" => workspace_config.clone().into_os_string(),
                "manifest.json" => manifest_path.clone().into_os_string(),
                "source-repo" => source_repo.clone().into_os_string(),
                "base-commit" => OsString::from(base_commit.as_str()),
                "provider-plan" => plan_path.clone().into_os_string(),
                "runtime-bin" => runtime_bin.clone().into_os_string(),
                _ => OsString::from(*arg),
            }));
            if !case.starts_with(&["inbox", "workspace"]) {
                argv.push("--repo".into());
                argv.push(repository.clone().into_os_string());
            }
            argv.push("--machine-global-config".into());
            argv.push(config.clone().into_os_string());
            argv.push("--state-dir".into());
            argv.push(state.clone().into_os_string());
            let cli = Cli::try_parse_from(argv)?;
            let admission = gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref());
            let deferred = case.starts_with(&["supervise", "run"])
                || case.starts_with(&["merge", "arbitrate"])
                || case.starts_with(&["evaluation", "experiment"]);
            let result = if deferred {
                admission?;
                cli.run()
            } else {
                admission.map(|_| ())
            };
            let error = result
                .err()
                .context("external CLI entrypoint was admitted")?;
            assert!(
                error.to_string().contains("unsupported until PR-B2"),
                "{case:?}: {error:#}"
            );
            assert!(!state.exists());
            assert!(!repository.join(".mars").exists());
        }
        Ok(())
    }

    #[test]
    fn doctor_admission_does_not_load_configuration_or_open_state() -> Result<()> {
        let cli = Cli::try_parse_from(["mars", "doctor", "--state-dir", "/not-opened"])?;
        gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref()).map(|_| ())
    }

    #[test]
    fn supervise_missing_repository_precedes_explicit_config_errors() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let base = fs::canonicalize(temp.path())?;
        let cli = Cli::try_parse_from([
            OsString::from("mars"),
            OsString::from("supervise"),
            OsString::from("run"),
            OsString::from("--literal-goal"),
            OsString::from("task"),
            OsString::from("--repo"),
            base.join("missing-repository").into_os_string(),
            OsString::from("--machine-global-config"),
            base.join("missing-config.json").into_os_string(),
            OsString::from("--machine-global-runtime-root-id"),
            OsString::from("runtime"),
        ])?;
        let error = cli.run().err().context("missing repository was admitted")?;
        assert!(error.to_string().contains("failed to discover repository"));
        assert!(!base.join("missing-repository").exists());
        assert!(!base.join("missing-config.json").exists());
        Ok(())
    }

    #[test]
    fn sweep_missing_workspace_precedes_state_selection() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let base = fs::canonicalize(temp.path())?;
        let cli = Cli::try_parse_from([
            OsString::from("mars"),
            OsString::from("worktree"),
            OsString::from("sweep"),
            OsString::from("--workspace"),
            base.join("missing-workspace").into_os_string(),
            OsString::from("--state-dir"),
            base.join("unregistered-state").into_os_string(),
        ])?;
        let error = gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref())
            .err()
            .context("missing workspace was admitted")?;
        assert!(error.to_string().contains("failed to resolve workspace"));
        assert!(!base.join("missing-workspace").exists());
        Ok(())
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Report read-only host prerequisites and managed catalog metadata.
    Doctor(DoctorArgs),
    /// Explicit catalog-only refresh for a complete managed account; no model turn.
    RefreshCodexModels(CodexModelRefreshArgs),
    /// Initialize a Git repository for orchestrated agent work.
    Init(InitArgs),
    /// Inspect repository structure.
    Repo(RepoCommand),
    /// Inspect or explicitly migrate repository-local durable state.
    State(StateCommand),
    /// Manage linked Git worktrees for sub-agents.
    Worktree(WorktreeCommand),
    /// Collect and apply merge candidates from agent worktrees.
    Merge(MergeCommand),
    /// Inspect and update human-readable live claim files.
    Live(LiveCommand),
    /// Preview and publish agent pull requests through an explicit forge.
    Pr(PrCommand),
    /// Preview and create issues through an explicit forge.
    Issue(IssueCommand),
    /// Manage repository-local sync path claims.
    Sync(SyncCommand),
    /// Manage claims and recoverable retention under explicitly declared machine-global roots.
    MachineGlobal(MachineGlobalCommand),
    /// Manage explicit peer trust and query read-only host capacity on demand.
    Peer(PeerCapacityCommand),
    /// Manage repository-local semantic coordination intents.
    Coord(CoordCommand),
    /// Start a run from a plan or goal file.
    #[command(
        after_help = "Pass a plan file or --from-goal <FILE>. Use mars run --dry-run <FILE> to validate without starting a runtime. For a literal instruction, use mars <instruction>."
    )]
    Run(Box<RunSuperviseArgs>),
    /// Build a validated run plan from a task file or goal specification.
    Plan(PlanSuperviseArgs),
    /// Report durable run status.
    Status(StatusSuperviseArgs),
    /// Collect the durable final report for a run.
    Collect(CollectSuperviseArgs),
    /// Resume safe finalization from an authenticated checkpoint.
    Resume(ResumeSuperviseArgs),
    /// File a redacted defect issue for a failed run.
    Feedback(FeedbackSuperviseArgs),
    /// Re-run evidence and audit stages for a preserved assignment diff.
    #[command(name = "re-audit")]
    Reaudit(ReauditSuperviseArgs),
    /// Run local orchestration plans.
    #[command(hide = true)]
    Orchestrate(OrchestrateCommand),
    /// Run opt-in supervisor-of-orchestrators plans for supported runtimes.
    #[command(hide = true)]
    Supervise(Box<SuperviseCommand>),
    /// Ask a read-only cross-runtime consultant for advice.
    Consult(ConsultCommand),
    /// Scan and react to safe GitHub issue and pull request inbox items.
    Inbox(InboxCommand),
    /// Serve read-only real-time orchestration observability APIs.
    Scope(ScopeCommand),
    /// Inspect artifacts from retired autopilot runs.
    Autopilot(AutopilotCommand),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(RepositoryArtifactsCommand),
    /// Run independent review adapters.
    Review(ReviewCommand),
    /// Run a provider-backed agent in an isolated worktree.
    #[command(hide = true)]
    Agent(AgentCommand),
    /// Inspect and stop live MARS-launched agent processes.
    Agents(AgentsCommand),
    /// Inspect local LLM adapter boundaries without network calls.
    Llm(LlmCommand),
    /// Generate deterministic model-mix fixture results from a versioned manifest.
    Evaluation(EvaluationCommand),
    /// Run a local fake-provider-backed model-mix harness and record mix plus outcomes.
    EvalHarness(EvalHarnessCommand),
    /// Inspect the optimizer policy library, replay snapshots, and preference profiles.
    Optimizer(OptimizerCommand),
    /// Submit authenticated in-flight steering against registered assignments.
    Steer(SteerCommand),
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Git checkout to inspect.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CodexModelRefreshArgs {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long)]
    account_id: String,
    #[arg(long)]
    data_dir: Option<PathBuf>,
}

fn run_codex_model_refresh(args: CodexModelRefreshArgs) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        AgentRegistry::open(&args.repo)?.refuse_live_supervise_catalog_refresh()?;
        let mut setup_args = vec![
            "--repo".to_string(),
            args.repo
                .into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("repository must be UTF-8"))?,
        ];
        if let Some(data_dir) = args.data_dir {
            setup_args.push("--data-dir".to_string());
            setup_args.push(
                data_dir
                    .into_os_string()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("data directory must be UTF-8"))?,
            );
        }
        setup_args.extend(["refresh-models".to_string(), args.account_id]);
        let output =
            coding_agent_manager_lib::providers::codex_cli::device_setup::run_trusted(&setup_args)
                .map_err(|message| anyhow::anyhow!(message))?;
        print!("{output}");
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        bail!("managed catalog refresh requires Linux")
    }
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Repository path to initialize.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Initial branch name for a new repository.
    #[arg(long, default_value = "main")]
    initial_branch: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StateCommand {
    #[command(subcommand)]
    command: StateSubcommand,
}

impl StateCommand {
    fn run(self) -> Result<()> {
        match self.command {
            StateSubcommand::Migrate(args) => {
                let use_default_options = !args.acknowledge_unauthenticated_claims_v1
                    && args.expected_claims_v1_sha256.is_none()
                    && args.worker_inbox_bindings.is_empty();
                let options = state_migration::StateMigrationOptions {
                    acknowledge_unauthenticated_claims_v1: args
                        .acknowledge_unauthenticated_claims_v1,
                    expected_claims_v1_sha256: args.expected_claims_v1_sha256,
                    worker_inbox_bindings: args.worker_inbox_bindings,
                };
                let report = if use_default_options {
                    state_migration::migrate_repository_state(args.repo, args.apply)?
                } else {
                    state_migration::migrate_repository_state_with_options(
                        args.repo, args.apply, &options,
                    )?
                };
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum StateSubcommand {
    /// Validate legacy state, or apply its offline authenticated migration.
    Migrate(MigrateStateArgs),
}

#[derive(Debug, Args)]
struct MigrateStateArgs {
    /// Repository path. Dry-run is the default and never changes state.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Apply the validated migration; requires every known state lock to be idle.
    #[arg(long)]
    apply: bool,
    /// Attest that checksum-less claims-v1 provenance and exact bytes were independently verified.
    #[arg(long)]
    acknowledge_unauthenticated_claims_v1: bool,
    /// Independently computed lowercase SHA-256 of the exact checksum-less claims-v1 bytes.
    #[arg(long, value_name = "SHA256")]
    expected_claims_v1_sha256: Option<String>,
    /// Original binding JSON for a pre-locator worker inbox; repeat for multiple inboxes.
    /// The journal and tail anchor must authenticate with this exact binding.
    #[arg(long = "worker-inbox-binding", value_name = "PATH")]
    worker_inbox_bindings: Vec<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RepoCommand {
    #[command(subcommand)]
    command: RepoSubcommand,
}

impl RepoCommand {
    fn run(self) -> Result<()> {
        match self.command {
            RepoSubcommand::Map(args) => {
                if args.semantic {
                    let map = repo_semantic::scan_repository(args.repo)?;
                    print_semantic_repo_map(&map, args.json)
                } else if args.allow_incomplete {
                    let map = repo_map::scan_repository_allowing_incomplete(args.repo)?;
                    print_incomplete_repo_map(&map, args.json)
                } else {
                    let map = repo_map::scan_repository(args.repo)?;
                    print_repo_map(&map, args.json)
                }
            }
            RepoSubcommand::Query(command) => command.run(),
            RepoSubcommand::Megafile(command) => command.run(),
        }
    }
}

#[derive(Debug, Args)]
struct RepoMegafileCommand {
    #[command(subcommand)]
    command: RepoMegafileSubcommand,
}

impl RepoMegafileCommand {
    fn run(self) -> Result<()> {
        match self.command {
            RepoMegafileSubcommand::Seed(args) => {
                let samples = repo_map::scan_repository_file_samples(&args.repo)?;
                let seeded_samples = samples.len();
                let sampled_bytes = samples
                    .iter()
                    .try_fold(0_u64, |total, sample| total.checked_add(sample.bytes))
                    .context("sampled repository byte count overflowed")?;
                let store = args.thresholds.open_store(&args.repo)?;
                let assessments = store.record_file_samples(samples)?;
                let telemetry = store.report()?;
                let report = MegafileSeedReport {
                    seeded_samples,
                    sampled_bytes,
                    assessments,
                    telemetry,
                };
                print_query_report(&report, args.json)
            }
            RepoMegafileSubcommand::Query(args) => {
                let store = args.thresholds.open_existing_store(&args.repo)?;
                let initialized = store.is_some();
                if let Some(path) = args.path {
                    let assessment = store
                        .as_ref()
                        .map(|store| store.assess_path(&path))
                        .transpose()?
                        .flatten();
                    let report = MegafilePathQueryReport {
                        initialized,
                        path,
                        assessment,
                    };
                    print_query_report(&report, args.json)
                } else {
                    let telemetry = store.as_ref().map(MegafileStore::report).transpose()?;
                    let report = MegafileQueryReport {
                        initialized,
                        telemetry,
                    };
                    print_query_report(&report, args.json)
                }
            }
        }
    }
}

#[derive(Debug, Args)]
struct RepoQueryCommand {
    #[command(subcommand)]
    command: RepoQuerySubcommand,
}

impl RepoQueryCommand {
    fn run(self) -> Result<()> {
        match self.command {
            RepoQuerySubcommand::Symbol(args) => {
                let map = repo_semantic::scan_repository(args.repo)?;
                let report = SemanticSymbolQueryReport::from_map(&map, &args.name);
                print_query_report(&report, args.json)
            }
            RepoQuerySubcommand::Path(args) => {
                let map = repo_semantic::scan_repository(args.repo)?;
                let report = SemanticPathQueryReport::from_map(&map, &args.path);
                print_query_report(&report, args.json)
            }
            RepoQuerySubcommand::Risk(args) => {
                let map = repo_semantic::scan_repository(&args.repo)?;
                let semantic = repo_semantic::risk_report_for_paths(&map, args.paths);
                let store = args
                    .megafile_thresholds
                    .open_existing_store(&args.repo)
                    .context(
                        "authenticated megafile telemetry could not be opened for risk query",
                    )?;
                let megafile_hotspots = match store {
                    Some(store) => store
                        .report()
                        .context(
                            "authenticated megafile telemetry could not be read for risk query",
                        )?
                        .assessments
                        .into_iter()
                        .filter(|assessment| {
                            assessment.is_megafile
                                && semantic
                                    .changed_paths
                                    .binary_search(&assessment.path)
                                    .is_ok()
                        })
                        .collect(),
                    None => Vec::new(),
                };
                let report = SemanticRiskQueryReport {
                    semantic,
                    megafile_hotspots,
                };
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum RepoSubcommand {
    /// Print a read-only repository map.
    Map(MapRepoArgs),
    /// Query the semantic repository map.
    Query(RepoQueryCommand),
    /// Explicitly seed and query durable megafile telemetry.
    Megafile(RepoMegafileCommand),
}

#[derive(Debug, Subcommand)]
enum RepoMegafileSubcommand {
    /// Explicitly sample regular repository files and persist their byte/line telemetry.
    Seed(SeedMegafileArgs),
    /// Query the complete telemetry report or one repository-relative path.
    Query(QueryMegafileArgs),
}

#[derive(Debug, Args)]
struct SeedMegafileArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[command(flatten)]
    thresholds: MegafileThresholdArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct QueryMegafileArgs {
    /// Optional repository-relative path. Omit it for the complete bounded report.
    path: Option<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[command(flatten)]
    thresholds: MegafileThresholdArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args, Default)]
struct MegafileThresholdArgs {
    /// Configure the file-size warning threshold in bytes.
    #[arg(long)]
    file_bytes: Option<u64>,
    /// Configure the physical-line warning threshold.
    #[arg(long)]
    file_lines: Option<u64>,
    /// Configure the cross-sample byte-growth warning threshold.
    #[arg(long)]
    growth_bytes: Option<u64>,
    /// Configure the cross-sample line-growth warning threshold.
    #[arg(long)]
    growth_lines: Option<u64>,
    /// Configure the retained-window claim-frequency warning threshold.
    #[arg(long)]
    claim_count: Option<u64>,
    /// Configure the retained-window collision-frequency warning threshold.
    #[arg(long)]
    collision_count: Option<u64>,
    /// Configure how many retained records contribute to activity frequencies.
    #[arg(long)]
    activity_window_records: Option<usize>,
}

impl MegafileThresholdArgs {
    fn open_store(&self, repo: &Path) -> Result<MegafileStore> {
        let Some(thresholds) = self.configured_thresholds() else {
            return MegafileStore::open(repo);
        };
        MegafileStore::open_with_thresholds(repo, thresholds)
    }

    fn open_existing_store(&self, repo: &Path) -> Result<Option<MegafileStore>> {
        let Some(thresholds) = self.configured_thresholds() else {
            return MegafileStore::open_existing(repo);
        };
        MegafileStore::open_existing_with_thresholds(repo, thresholds)
    }

    fn configured_thresholds(&self) -> Option<MegafileThresholds> {
        if self.file_bytes.is_none()
            && self.file_lines.is_none()
            && self.growth_bytes.is_none()
            && self.growth_lines.is_none()
            && self.claim_count.is_none()
            && self.collision_count.is_none()
            && self.activity_window_records.is_none()
        {
            return None;
        }
        let mut thresholds = MegafileThresholds::provisional_bootstrap();
        thresholds.calibration = MegafileThresholdCalibration::Configured;
        if let Some(value) = self.file_bytes {
            thresholds.file_bytes = value;
        }
        if let Some(value) = self.file_lines {
            thresholds.file_lines = value;
        }
        if let Some(value) = self.growth_bytes {
            thresholds.growth_bytes = value;
        }
        if let Some(value) = self.growth_lines {
            thresholds.growth_lines = value;
        }
        if let Some(value) = self.claim_count {
            thresholds.claim_count = value;
        }
        if let Some(value) = self.collision_count {
            thresholds.collision_count = value;
        }
        if let Some(value) = self.activity_window_records {
            thresholds.activity_window_records = value;
        }
        Some(thresholds)
    }
}

#[derive(Debug, Serialize)]
struct MegafileSeedReport {
    seeded_samples: usize,
    sampled_bytes: u64,
    assessments: Vec<MegafileAssessment>,
    telemetry: MegafileReport,
}

#[derive(Debug, Serialize)]
struct MegafileQueryReport {
    initialized: bool,
    telemetry: Option<MegafileReport>,
}

#[derive(Debug, Serialize)]
struct MegafilePathQueryReport {
    initialized: bool,
    path: PathBuf,
    assessment: Option<MegafileAssessment>,
}

#[derive(Debug, Args)]
struct MapRepoArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Build a Rust semantic map instead of the coarse file map.
    #[arg(long)]
    semantic: bool,
    /// Report unreadable directories as warnings instead of failing.
    #[arg(long, conflicts_with = "semantic")]
    allow_incomplete: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum RepoQuerySubcommand {
    /// Find semantic symbols by short or qualified name.
    Symbol(QuerySymbolArgs),
    /// Find semantic map entries connected to a repository path.
    Path(QueryPathArgs),
    /// Report touched symbols and dependency impact for changed paths.
    Risk(QueryRiskArgs),
}

#[derive(Debug, Args)]
struct QuerySymbolArgs {
    /// Symbol short name or qualified path, for example `run` or `crate::api::run`.
    name: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct QueryPathArgs {
    /// Repository-relative path to inspect.
    path: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct QueryRiskArgs {
    /// Changed repository-relative path. Repeat to report multiple changed paths.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[command(flatten)]
    megafile_thresholds: MegafileThresholdArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct OrchestrateCommand {
    #[command(subcommand)]
    command: OrchestrateSubcommand,
}

impl OrchestrateCommand {
    fn run(self) -> Result<()> {
        match self.command {
            OrchestrateSubcommand::Run(args) => {
                let json = args.json;
                let reap_repo = args.repo.clone();
                let outcome = (|| {
                    let summary = orchestrator::run_plan_file_with_controls(
                        OrchestrationRunOptions {
                            repo: args.repo,
                            plan_file: args.plan_file,
                            keep_claims: args.keep_claims,
                            jobs: args.jobs,
                            patch_dir: args.patch_dir,
                        },
                        OrchestrationRunControls {
                            run_id: args.run_id.map(RunId::new).transpose()?,
                            checkpoint_dir: args.checkpoint_dir,
                            worktree_reuse_policy: args.reuse,
                            semantic_coordination: args.semantic_coordination,
                        },
                    )?;
                    print_orchestration_summary(&summary, json)?;
                    if !summary.success {
                        if let Some(agent_id) = summary.first_failed_agent() {
                            bail!("orchestration failed for agent '{agent_id}'");
                        }
                        bail!("orchestration failed");
                    }
                    Ok(())
                })();
                finish_with_merged_worktree_reap(&reap_repo, json, outcome)
            }
            OrchestrateSubcommand::Resume(args) => {
                let json = args.json;
                let mut reap_repo = args.repo.clone();
                let outcome = (|| {
                    let summary = orchestrator::resume_plan_file(OrchestrationResumeOptions {
                        checkpoint_file: args.checkpoint_file,
                        repo: args.repo,
                        plan_file: args.plan_file,
                        jobs: args.jobs,
                        patch_dir: args.patch_dir,
                    })?;
                    reap_repo = Some(summary.repo.clone());
                    print_orchestration_summary(&summary, json)?;
                    if !summary.success {
                        if let Some(agent_id) = summary.first_failed_agent() {
                            bail!("orchestration failed for agent '{agent_id}'");
                        }
                        bail!("orchestration failed");
                    }
                    Ok(())
                })();
                match reap_repo {
                    Some(reap_repo) => finish_with_merged_worktree_reap(&reap_repo, json, outcome),
                    None => outcome,
                }
            }
            OrchestrateSubcommand::Collect(args) => {
                let report = collect_orchestration_results(
                    &args.repo,
                    &args.summary_json,
                    merge::DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
                )?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Orchestration collection: {}", args.summary_json.display());
                    for candidate in &report.candidates {
                        println!(
                            "{}\tchanged={}\tunclaimed={}",
                            candidate.metadata.agent_id,
                            candidate.changed_paths.len(),
                            candidate.unclaimed_changed_paths.len()
                        );
                    }
                }
                Ok(())
            }
            OrchestrateSubcommand::Validate(args) => {
                let plan = orchestrator::load_plan(&args.plan_file)?;
                let report = PlanValidationReport {
                    plan_file: args.plan_file,
                    agent_count: plan.agents.len(),
                    path_claim_count: plan.agents.iter().map(|agent| agent.paths.len()).sum(),
                    dependency_count: plan.agents.iter().map(|agent| agent.depends_on.len()).sum(),
                };
                print_plan_validation_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum OrchestrateSubcommand {
    /// Run a local JSON orchestration plan.
    Run(RunOrchestrateArgs),
    /// Resume a local orchestration checkpoint.
    Resume(ResumeOrchestrateArgs),
    /// Collect merge candidates from a previous orchestration summary JSON.
    Collect(CollectOrchestrateArgs),
    /// Validate a local JSON orchestration plan without running commands.
    Validate(ValidateOrchestrateArgs),
}

#[derive(Debug, Args)]
struct RunOrchestrateArgs {
    /// JSON plan file to run.
    plan_file: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Keep acquired path claims after the run.
    #[arg(long)]
    keep_claims: bool,
    /// Maximum number of agents to run concurrently when dependencies allow it.
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Write per-agent git patches for changed worktrees.
    #[arg(long)]
    patch_dir: Option<PathBuf>,
    /// Worktree reuse policy for this run.
    #[arg(long, value_parser = parse_worktree_reuse_policy)]
    reuse: Option<WorktreeReusePolicy>,
    /// Stable run id used in summaries and checkpoints.
    #[arg(long)]
    run_id: Option<String>,
    /// Directory where run checkpoints should be written.
    #[arg(long)]
    checkpoint_dir: Option<PathBuf>,
    /// Semantic coordination mode for this run.
    #[arg(long, default_value = "off", value_parser = parse_semantic_coordination_mode)]
    semantic_coordination: SemanticCoordinationMode,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ResumeOrchestrateArgs {
    /// Checkpoint JSON file written by `mars orchestrate run --checkpoint-dir`.
    checkpoint_file: PathBuf,
    /// Repository path. Defaults to the repository recorded in the checkpoint.
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Plan file. Defaults to the plan recorded in the checkpoint.
    #[arg(long)]
    plan_file: Option<PathBuf>,
    /// Maximum number of pending agents to run concurrently when dependencies allow it.
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Write per-agent git patches for pending agents that change worktrees.
    #[arg(long)]
    patch_dir: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CollectOrchestrateArgs {
    /// JSON summary emitted by `mars orchestrate run --json`.
    summary_json: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateOrchestrateArgs {
    /// JSON plan file to validate.
    plan_file: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SuperviseCommand {
    #[command(subcommand)]
    command: SuperviseSubcommand,
}

fn emit_supervisor_plan_error(error: anyhow::Error, json: bool) -> Result<()> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&supervise::supervisor_plan_error_envelope(&error))?
        );
    }
    Err(error)
}

fn inspect_supervisor_plan_worktree_separation(
    selection: &RepositoryStateSelection,
    runtime_id: Option<&str>,
    worktree_root: &crate::safe_state::SafeRoot,
) -> Result<()> {
    if let Some(runtime_id) = runtime_id {
        let roots =
            crate::repository_state::inspect_supervisor_runtime_selection(selection, runtime_id)?
                .context("external runtime selection disappeared")?;
        return roots.verify_worktree_separation(worktree_root);
    }

    // An offline plan can omit the runtime ID and run before runtime directories
    // are provisioned. Compare the paths declared by the admitted config.
    let config_path = selection.config_path();
    let binding = machine_global_config_content_binding(config_path)?;
    selection.revalidate()?;
    let bytes =
        BoundedRegularReader::read_tree_no_follow(config_path, MAX_MACHINE_GLOBAL_CONFIG_BYTES)?;
    if binding.0 != crate::artifacts::state_auth::sha256_hex(&bytes)
        || binding != machine_global_config_content_binding(config_path)?
    {
        bail!("repository-state configuration authority changed");
    }
    let config: MachineGlobalConfig = serde_json::from_slice(&bytes)?;
    if config
        .roots
        .iter()
        .any(|root| crate::planning::paths_overlap(worktree_root.path(), &root.path))
    {
        bail!("external supervisor worktree root overlaps the declared invocation runtime");
    }
    if crate::planning::paths_overlap(worktree_root.path(), &config.state_root) {
        bail!("external supervisor worktree root overlaps machine-global durable state");
    }
    Ok(())
}

fn run_supervise_command(
    command: SuperviseSubcommand,
    state_dir: Option<&Path>,
    plan_selection: Option<&RepositoryStateSelection>,
) -> Result<()> {
    match command {
        SuperviseSubcommand::SelectionPreflight(args) => {
            let report = supervise::supervisor_selection_preflight_file(
                &args.plan_file,
                args.runtime,
                args.frozen_inputs.as_deref(),
            )?;
            print_query_report(&report, args.json)?;
            if !report.compatible {
                bail!("selection preflight refused: incompatible or unknown frozen inputs");
            }
            Ok(())
        }
        SuperviseSubcommand::JournalAppend(args) => {
            supervise::run_worker_execution_journal_command_with_clock(
                &args.journal,
                &crate::safe_state::FileIdentity {
                    device: args.device,
                    file: args.inode,
                },
                &supervise::WorkerExecutionJournalEntry {
                    command: args.command,
                    cwd: args.cwd,
                    start_timestamp: args.start_timestamp.unwrap_or_default(),
                    end_timestamp: args.end_timestamp.unwrap_or_default(),
                    changed_paths: args.changed_paths,
                    observation: None,
                },
                args.observe_changes,
                args.auto_timestamps,
            )
        }
        SuperviseSubcommand::Plan(args) => {
            let PlanSuperviseArgs {
                task_file,
                from_goal,
                repo,
                objective_profile,
                machine_global_config: _machine_global_config,
                machine_global_runtime_root_id,
                worktree_root,
                json,
            } = args;
            let (checked_plan, mut plan) = match (task_file, from_goal) {
                (Some(task_file), None) => {
                    match supervise::supervisor_plan_and_document_from_task_file(&repo, task_file) {
                        Ok(loaded) => loaded,
                        Err(error) => return emit_supervisor_plan_error(error, json),
                    }
                }
                (None, Some(goal_file)) => {
                    let goal_spec = read_supervise_goal_file(&goal_file)?;
                    match supervise::supervisor_plan_and_document_from_goal_spec(
                        &repo, "", &goal_spec,
                    ) {
                        Ok(loaded) => loaded,
                        Err(error) => return emit_supervisor_plan_error(error, json),
                    }
                }
                _ => bail!(
                    "supervise plan requires exactly one positional TASK_FILE or --from-goal <FILE>"
                ),
            };
            // Command entry only. Parse and validate stay independent of these
            // conditions so sniff, queue reopen, and other loaders do not.
            let discovered = match artifacts::discover_repo_root(&repo) {
                Ok(root) => root,
                Err(error) => return emit_supervisor_plan_error(error, json),
            };
            let check_worktree_root = || -> Result<()> {
                let repository = crate::git_repository::open(&discovered)?;
                let worktree_root = WorktreeManager::resolve_supervisor_root(
                    &repository,
                    plan_selection,
                    worktree_root.as_deref(),
                )?;
                if let Some(selection) =
                    plan_selection.filter(|selection| selection.root().is_some())
                {
                    let writable = supervise::supervisor_plan_has_writable_roles(&checked_plan);
                    crate::repository_state::inspect_supervisor_plan_selection(
                        &repository,
                        Some(selection),
                        writable,
                        worktree_root.as_ref(),
                    )?;
                    if let Some(worktree_root) = worktree_root.as_ref().filter(|_| writable) {
                        inspect_supervisor_plan_worktree_separation(
                            selection,
                            machine_global_runtime_root_id.as_deref(),
                            worktree_root,
                        )?;
                    }
                }
                Ok(())
            };
            if let Err(error) = check_worktree_root() {
                return emit_supervisor_plan_error(error, json);
            }
            if let Err(error) = supervise::refuse_writable_plan_static_repository_conditions(
                &checked_plan,
                &discovered,
            ) {
                return emit_supervisor_plan_error(error, json);
            }
            if let Some(objective_profile) = objective_profile {
                plan.as_object_mut()
                    .context("normalized supervisor plan must be a JSON object")?
                    .insert(
                        "objective_profile".to_string(),
                        serde_json::Value::String(objective_profile),
                    );
            }
            print_query_report(&plan, json)
        }
        SuperviseSubcommand::Run(args) => {
            // Bind before selection/execution can create a RunBudgetLedger;
            // keep the guard alive across the entire supervised cascade.
            // An explicit empty binding also prevents embedding-only ambient
            // configuration from changing CLI admission when this flag is absent.
            let _shared_account_binding = match args.shared_account_trust.as_deref() {
                Some(path) => crate::shared_quota_cli::bind_operator_shared_accounts(path)?,
                None => supervise::account_quota::bind_shared_account_routes(Vec::new())?,
            };
            #[cfg(target_os = "linux")]
            let _ssh_binding = args
                .ssh_trust
                .as_deref()
                .map(supervise::remote_cli::bind_operator_ssh)
                .transpose()?;
            #[cfg(not(target_os = "linux"))]
            if args.ssh_trust.is_some() {
                bail!("supervised SSH requires Linux");
            }
            validate_supervise_only_runtime(args.runtime, args.only_runtime)?;
            pin_cam_authority_socket(args.cam_authority_socket.as_deref())?;
            let routed_literal = args.literal_goal.is_some();
            let (machine_global_config, machine_global_runtime_root_id) =
                resolve_supervise_machine_global_binding(
                    routed_literal,
                    args.machine_global_config.clone(),
                    args.machine_global_runtime_root_id.clone(),
                )?;
            // Resolve the repository before loading explicit config contents,
            // preserving the command's original missing-repository error.
            let discovered_repo = artifacts::discover_repo_root(&args.repo)?;
            let selection = crate::machine_global::repository_state_selection_for_config(
                &machine_global_config,
            )?;
            require_repository_state_selection(selection.as_ref(), state_dir)?;
            let repository = crate::git_repository::open(&discovered_repo)?;
            let _worktree_root = supervise::bind_supervisor_worktree_root(
                &repository,
                selection.as_ref(),
                args.worktree_root.as_deref(),
            )?;
            let worktree_root =
                supervise::supervisor_worktree_root(&repository, selection.as_ref())?;
            let validated_run_id = args.run_id.as_deref().map(RunId::new).transpose()?;
            let quota_config = args.quota_config.clone();
            let prior_data = args.prior_data.clone();
            let rolling_quota = args.budget.rolling_quota();
            let budget_overrides = args.budget.limits();
            let budget_max_duration_seconds = args.budget.max_duration_seconds();
            let (plan_file, goal_spec) =
                match (args.supervisor_plan, args.from_goal, args.literal_goal) {
                (Some(plan_file), None, None) => (plan_file, None),
                (None, Some(goal_file), None) => {
                    let goal_spec = validate_supervise_goal_spec(read_supervise_goal_file(&goal_file)?)?;
                    (goal_file, Some(goal_spec))
                }
                (None, None, Some(goal_spec)) => {
                    let goal_spec = validate_supervise_goal_spec(goal_spec)?;
                    (PathBuf::from("<literal-instruction>"), Some(goal_spec))
                }
                _ => bail!(
                    "supervise run requires exactly one positional SUPERVISOR_PLAN, --from-goal <FILE>, or routed literal instruction"
                ),
            };
            // Pure goal validation above precedes even existing-only runtime
            // and durable-store inspection. Hold those bindings through dispatch.
            let runtime_roots = selection
                .as_ref()
                .map(|selection| {
                    crate::repository_state::inspect_supervisor_runtime_selection(
                        selection,
                        &machine_global_runtime_root_id,
                    )
                })
                .transpose()?
                .flatten();
            let role_category_override = args.role_category_override.role_category;
            let existing = if let Some(run_id) = &validated_run_id {
                let repo = artifacts::discover_repo_root(&args.repo)?;
                let run_id = run_id.clone();
                let run_dir = artifacts::run_dir(&repo, RunArtifactFamily::Supervise, &run_id);
                match std::fs::symlink_metadata(&run_dir) {
                    Ok(_) => Some((repo, run_id)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("failed to inspect supervise run {}", run_dir.display())
                        })
                    }
                }
            } else {
                None
            };
            if existing.is_some() && args.objective_profile.is_some() {
                bail!("--objective-profile cannot change an existing supervise run; resume uses its frozen objective profile");
            }
            if existing.is_some() && role_category_override.is_some() {
                bail!("--role-category cannot change an existing supervise run; resume uses its frozen role categories");
            }
            let inspect_storage = |writable| -> Result<()> {
                crate::repository_state::inspect_supervisor_plan_selection(
                    &repository,
                    selection.as_ref(),
                    writable,
                    worktree_root.as_ref(),
                )?;
                if let (Some(runtime), Some(worktree)) =
                    (runtime_roots.as_ref(), worktree_root.as_ref())
                {
                    runtime.verify_worktree_separation(worktree)?;
                }
                Ok(())
            };
            let prepared_plan = if goal_spec.is_none()
                && selection.as_ref().is_some_and(|s| s.root().is_some())
            {
                let contents = BoundedRegularReader::read_tree_no_follow(
                    &plan_file,
                    MAX_SUPERVISE_PLAN_PREFLIGHT_BYTES,
                )?;
                let prepared = supervise::prepare_supervisor_plan_input(
                    &contents,
                    &discovered_repo,
                    budget_overrides,
                    args.runtime,
                    args.allow_primary_worktree,
                    args.objective_profile.as_deref(),
                    |document| {
                        if let Some(category) = role_category_override {
                            stamp_operator_role_category_override(document, category)?;
                        }
                        Ok(())
                    },
                )?;
                if prepared.uses_primary_worktree() {
                    bail!("external repository state requires isolated writable execution; primary worktree execution is unsupported");
                }
                inspect_storage(supervise::supervisor_plan_has_writable_roles(
                    prepared.plan(),
                ))?;
                Some(prepared)
            } else {
                if goal_spec.is_some() {
                    // Core goal lowering creates isolated assignments, without
                    // an authored primary-worktree execution declaration.
                    supervise::validate_goal_execution_target_opt_in(args.allow_primary_worktree)?;
                    // Goal lowering can select writable roles. Check the
                    // isolated placement before registering or acquiring inventory.
                    inspect_storage(true)?;
                }
                None
            };
            if let Some(roots) = &runtime_roots {
                roots.revalidate()?;
            }
            // Pin only after pure operands and selectors are valid. All stores
            // and later status/collect processes recover this exact authority.
            let state_context = crate::repository_state::establish_supervisor_state(
                &repository,
                selection.as_ref(),
            )?;
            if let Some(roots) = &runtime_roots {
                roots.revalidate()?;
            }
            state_context.revalidate()?;
            let (resolved_repo, resolved_run_id, resume_existing) = match existing {
                Some((repo, run_id)) => (repo, run_id, true),
                None => {
                    let resolved = resolve_run_id_for_run(
                        &args.repo,
                        RunArtifactFamily::Supervise,
                        validated_run_id.as_ref().map(RunId::as_str),
                        args.json,
                    )?;
                    (resolved.repo, resolved.run_id, false)
                }
            };
            let admission_overrides = supervise::SupervisorAdmissionConfig {
                max_concurrent_children: args.max_concurrent_children.configured_limit(),
                provider_inflight_limit: args.provider_inflight_limit,
                host_memory_available_mib: args.host_memory_available_mib,
                host_memory_per_child_mib: args.host_memory_per_child_mib,
                host_fd_available: args.host_fd_available,
                host_fds_per_child: args.host_fds_per_child,
                host_disk_available_mib: args.host_disk_available_mib,
                host_disk_per_child_mib: args.host_disk_per_child_mib,
                host_fallback_children: args.host_fallback_children,
            };
            let mut normal_document = None;
            let runtime = match args.runtime {
                Some(runtime) => runtime,
                None if goal_spec.is_some() && !resume_existing => {
                    let (plan, mut document) =
                        supervise::supervisor_plan_and_document_from_goal_spec(
                            &resolved_repo,
                            "",
                            goal_spec
                                .as_deref()
                                .context("normal intake goal disappeared")?,
                        )?;
                    inspect_storage(supervise::supervisor_plan_has_writable_roles(&plan))?;
                    let frozen: crate::selection::routing_policy::FrozenRoutingPolicy =
                        serde_json::from_value(
                            document
                                .get("resolved_routing_policy")
                                .cloned()
                                .context("normal intake has no frozen routing policy")?,
                        )
                        .context("normal intake routing policy receipt is invalid")?;
                    let task_routing_assessment =
                        supervise::task_routing_assessment_from_plan_document(&plan, &document)?;
                    let (runtime, selected, decision) = supervise::select_normal_intake(
                        &resolved_repo,
                        &resolved_run_id,
                        &plan,
                        &frozen,
                        task_routing_assessment.as_ref(),
                        supervise::NormalIntakeConfig {
                            admission_overrides,
                            max_concurrent_children: args
                                .max_concurrent_children
                                .resolve(crate::process_runner::HostProcessCapacity::measured()),
                            objective_profile: args.objective_profile.as_deref(),
                            codex_bin: args.runtime_bin.as_deref().unwrap_or(&args.codex_bin),
                        },
                    )?;
                    let decision_sha256 =
                        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&decision)?);
                    let object = document
                        .as_object_mut()
                        .context("normal intake plan is not an object")?;
                    object.insert(
                        "normal_intake_selection".to_string(),
                        serde_json::to_value(selected)?,
                    );
                    object.insert(
                        "normal_intake_decision".to_string(),
                        serde_json::to_value(decision)?,
                    );
                    object.insert(
                        "normal_intake_decision_sha256".to_string(),
                        serde_json::Value::String(decision_sha256),
                    );
                    normal_document = Some(document);
                    runtime
                }
                None if prepared_plan.is_some() => prepared_plan
                    .as_ref()
                    .context("prepared plan disappeared")?
                    .runtime(),
                None => sniff_supervise_runtime_from_plan(&plan_file, &resolved_repo)?,
            };
            let json = args.json;
            let objective_profile_override = args.objective_profile.clone();
            if let (Some(document), Some(category)) = (&mut normal_document, role_category_override)
            {
                stamp_operator_role_category_override(document, category)?;
            }
            if resume_existing && objective_profile_override.is_some() {
                bail!(
                    "--objective-profile cannot change an existing supervise run; resume uses its frozen objective profile"
                );
            }
            if resume_existing && role_category_override.is_some() {
                bail!(
                    "--role-category cannot change an existing supervise run; resume uses its frozen role categories"
                );
            }
            let (plan_file, goal_spec) = if normal_document.is_some() || prepared_plan.is_some() {
                (plan_file, goal_spec)
            } else {
                materialize_launch_plan_for_operator_role_category(
                    plan_file,
                    goal_spec,
                    &resolved_repo,
                    resolved_run_id.as_str(),
                    role_category_override,
                )?
            };
            let reap_repo = resolved_repo.clone();
            let _rolling_guard = rolling_quota
                .map(|quota| {
                    crate::budget_ledger::bind_rolling_budget(
                        &resolved_repo,
                        quota,
                        resolved_run_id.as_str(),
                    )
                })
                .transpose()?;
            let _quota_config_guard = quota_config
                .as_deref()
                .map(|path| supervise::bind_operator_quota_config(&resolved_repo, path))
                .transpose()?;
            let _prior_data_guard = if resume_existing {
                supervise::bind_frozen_operator_prior_data_for_run(
                    &resolved_repo,
                    &resolved_run_id,
                    prior_data.as_deref(),
                )?
            } else {
                prior_data
                    .as_deref()
                    .map(|path| supervise::bind_operator_prior_data(&resolved_repo, path))
                    .transpose()?
            };
            let supplied_runtime_bin = args.runtime_bin.clone();
            let _grok_acp_qualification = if args.qualify_grok47_acp {
                if resume_existing || goal_spec.is_some() || normal_document.is_some() {
                    bail!("--qualify-grok47-acp requires a fresh explicit supervisor plan");
                }
                if crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(
                    supervise::SupervisorRuntime::Grok,
                )?
                .grok_interaction_protocol()
                    != crate::runtime_adapter::GrokInteractionProtocol::AcpStdio
                {
                    bail!("--qualify-grok47-acp requires MARS_GROK_INTERACTION_PROTOCOL=acp_stdio");
                }
                Some(supervise::grok_acp_qualification::bind_operator_run(
                    &resolved_repo,
                    resolved_run_id.as_str(),
                    runtime,
                )?)
            } else {
                None
            };
            let _deepseek_qualification = if args.qualify_deepseek_headless {
                if runtime != supervise::SupervisorRuntime::Codex || args.parent_node.is_some() {
                    bail!("--qualify-deepseek-headless requires a top-level --runtime codex run");
                }
                if resume_existing || goal_spec.is_some() || normal_document.is_some() {
                    bail!("--qualify-deepseek-headless requires a fresh explicit supervisor plan");
                }
                Some(supervise::deepseek_qualification::bind_operator_run(
                    &resolved_repo,
                    resolved_run_id.as_str(),
                )?)
            } else {
                None
            };
            let mut options = SupervisorRunOptions {
                repo: resolved_repo,
                plan_file,
                run_id: resolved_run_id.clone(),
                parent_node: args.parent_node.map(Into::into),
                codex_bin: args.runtime_bin.unwrap_or_else(|| {
                    if runtime.is_adapter_subprocess() {
                        PathBuf::from(runtime.default_binary())
                    } else {
                        args.codex_bin
                    }
                }),
                runtime,
                allow_dirty_primary: args.allow_dirty_primary,
                allow_live_run_collision: args.force_live_run,
                development_codex_network: args.development_codex_network,
                admission_overrides,
                budget_overrides,
                budget_max_duration_seconds,
                machine_global_retention: Some(MachineGlobalRetentionBinding {
                    config: machine_global_config,
                    root_id: machine_global_runtime_root_id,
                    owner: "mars-supervise".to_string(),
                    correction_correlation_id: resolved_run_id.as_str().to_string(),
                }),
            };
            let additional_runtime_bins = args
                .additional_runtime_bin
                .iter()
                .map(|binding| (binding.runtime, binding.executable.clone()))
                .collect::<Vec<_>>();
            let _runtime_executable_guard = if resume_existing {
                supervise::bind_frozen_runtime_executables_for_run(
                    &options.repo,
                    &options.run_id,
                    options.runtime,
                    supplied_runtime_bin.as_deref(),
                    &additional_runtime_bins,
                )?
                .map(|(guard, primary)| {
                    options.codex_bin = primary;
                    guard
                })
            } else if additional_runtime_bins.is_empty() && args.only_runtime.is_none() {
                None
            } else {
                let primary = supplied_runtime_bin
                    .as_deref()
                    .context("--additional-runtime-bin requires an explicit --runtime-bin")?;
                Some(supervise::bind_explicit_runtime_executables(
                    &options.repo,
                    &options.run_id,
                    options.runtime,
                    primary,
                    &additional_runtime_bins,
                )?)
            };
            if let Some(runtime) = args.only_runtime {
                supervise::require_only_runtime_binding(runtime)?;
            }
            let outcome = (|| {
                #[cfg(all(test, target_os = "linux"))]
                if prepared_plan.is_some() {
                    run_before_prepared_supervisor_dispatch_hook();
                }
                let report = if let Some(prepared) = prepared_plan {
                    supervise::run_prepared_supervisor_plan_cascade(
                        options,
                        prepared,
                        args.max_concurrent_children,
                        resume_existing,
                    )?
                } else if let Some(document) = normal_document {
                    supervise::run_supervisor_normal_document_cascade(
                        options,
                        document,
                        args.max_concurrent_children,
                        args.allow_primary_worktree,
                        objective_profile_override,
                    )?
                } else {
                    match (goal_spec, resume_existing) {
                    (Some(goal_spec), true) => {
                        supervise::resume_supervisor_goal_spec_cascade_with_concurrency_policy(
                            options,
                            "",
                            &goal_spec,
                            args.max_concurrent_children,
                        )?
                    }
                    (Some(goal_spec), false) => {
                        supervise::run_supervisor_goal_spec_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
                            options,
                            "",
                            &goal_spec,
                            args.max_concurrent_children,
                            args.allow_primary_worktree,
                            objective_profile_override,
                        )?
                    }
                    (None, true) => {
                        supervise::resume_supervisor_plan_file_cascade_with_concurrency_policy(
                            options,
                            args.max_concurrent_children,
                        )?
                    }
                    (None, false) => {
                        supervise::run_supervisor_plan_file_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
                            options,
                            args.max_concurrent_children,
                            args.allow_primary_worktree,
                            objective_profile_override,
                        )?
                    }
                }
                };
                print_query_report(&report, json)?;
                if !report.follow_up_cascade_success {
                    bail!("supervise run failed");
                }
                Ok(())
            })();
            finish_with_merged_worktree_reap(&reap_repo, json, outcome)
        }
        SuperviseSubcommand::Reaudit(args) => {
            let runtime = args
                .runtime
                .ok_or_else(|| anyhow::anyhow!(SUPERVISE_REAUDIT_RUNTIME_REQUIRED))?;
            let resolved = resolve_run_id_for_run(
                &args.repo,
                RunArtifactFamily::Supervise,
                args.run_id.as_deref(),
                args.json,
            )?;
            let report = supervise::reaudit_supervisor_assignment(
                supervise::SupervisorEvidenceOnlyReauditOptions {
                    repo: resolved.repo,
                    source_run_id: RunId::new(&args.source_run_id)?,
                    assignment_id: args.assignment_id,
                    run_id: resolved.run_id.clone(),
                    codex_bin: args.runtime_bin.unwrap_or_else(|| {
                        if runtime.is_adapter_subprocess() {
                            PathBuf::from(runtime.default_binary())
                        } else {
                            args.codex_bin
                        }
                    }),
                    runtime,
                    allow_dirty_primary: args.allow_dirty_primary,
                    machine_global_retention: Some(MachineGlobalRetentionBinding {
                        config: args.machine_global_config,
                        root_id: args.machine_global_runtime_root_id,
                        owner: "mars-supervise-reaudit".to_string(),
                        correction_correlation_id: resolved.run_id.as_str().to_string(),
                    }),
                },
            )?;
            print_query_report(&report, args.json)?;
            if !report.success {
                bail!("supervise evidence-only re-audit refused or rejected");
            }
            Ok(())
        }
        SuperviseSubcommand::Status(args) => {
            let report = supervise::supervisor_status(args.repo, RunId::new(&args.run_id)?)?;
            print_query_report(&report, args.json)
        }
        SuperviseSubcommand::Resume(args) => {
            pin_cam_authority_socket(args.cam_authority_socket.as_deref())?;
            let report = supervise::resume_supervisor_run(args.repo, RunId::new(&args.run_id)?)?;
            print_query_report(&report, args.json)?;
            if !report.success {
                bail!("supervise resume refused");
            }
            Ok(())
        }
        SuperviseSubcommand::Collect(args) => {
            let report = supervise::collect_supervisor_run(args.repo, RunId::new(&args.run_id)?)?;
            print_query_report(&report, args.json)?;
            if !report.success {
                bail!("supervise run failed");
            }
            Ok(())
        }
        SuperviseSubcommand::Feedback(args) => {
            let report = supervise::supervise_feedback(supervise::FeedbackOptions {
                repo: args.repo,
                run_id: args.run_id,
                forge: args.forge,
                dry_run: args.dry_run,
            })?;
            print_feedback_report(&report, args.json)
        }
        SuperviseSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Supervise),
    }
}

fn read_supervise_goal_file(goal_file: &Path) -> Result<String> {
    BoundedRegularReader::read_tree_no_follow_utf8(goal_file, MAX_SUPERVISE_GOAL_FILE_BYTES)
        .with_context(|| format!("failed to read goal/spec file {}", goal_file.display()))
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static BEFORE_PREPARED_SUPERVISOR_DISPATCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
fn with_before_prepared_supervisor_dispatch<T>(
    hook: impl FnOnce() + 'static,
    f: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<Box<dyn FnOnce()>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            BEFORE_PREPARED_SUPERVISOR_DISPATCH.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(
        BEFORE_PREPARED_SUPERVISOR_DISPATCH.with(|slot| slot.replace(Some(Box::new(hook)))),
    );
    f()
}

#[cfg(all(test, target_os = "linux"))]
fn run_before_prepared_supervisor_dispatch_hook() {
    let hook = BEFORE_PREPARED_SUPERVISOR_DISPATCH.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

fn validate_supervise_goal_spec(spec: String) -> Result<String> {
    // Only the exact core fragment grammar/bounds, with no repository/status,
    // inventory, runtime, store or provider access.
    // Keep the exact validated text for later lowering, without rereading the
    // operand or introducing a different CLI normalization/text policy.
    crate::planning::validate_task_spec_input("", &spec)
        .context("failed to decompose goal/spec into repository workstreams")?;
    Ok(spec)
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum SuperviseSubcommand {
    /// Execute a command or observe a native edit and append to the exact precreated Worker
    /// journal.
    #[command(hide = true)]
    JournalAppend(WorkerJournalAppendArgs),
    /// Build a validated plan from a goal/spec, task file, or JSON supervisor plan.
    Plan(PlanSuperviseArgs),
    /// Evaluate all reachable roles and custom lenses using frozen inputs, without dispatch.
    SelectionPreflight(SelectionPreflightArgs),
    /// Run a supervisor plan with child orchestrators for a selected runtime.
    Run(RunSuperviseArgs),
    /// Re-run only evidence/report and parent audit stages for a preserved assignment diff.
    #[command(name = "re-audit")]
    Reaudit(ReauditSuperviseArgs),
    /// Report durable run artifact status.
    Status(StatusSuperviseArgs),
    /// Resume safe finalization from an authenticated scheduler checkpoint.
    Resume(ResumeSuperviseArgs),
    /// Collect the durable supervisor final report.
    Collect(CollectSuperviseArgs),
    /// File a redacted defect issue for a finished run that did not succeed.
    Feedback(FeedbackSuperviseArgs),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct WorkerJournalAppendArgs {
    /// Exact delegated journal path.
    #[arg(long)]
    journal: PathBuf,
    /// Device and inode of the parent's precreated journal, not a new path lookup.
    #[arg(long)]
    device: u64,
    #[arg(long)]
    inode: u64,
    #[arg(long)]
    cwd: PathBuf,
    /// Record start/end UTC times inside the wrapper; no separate date command.
    #[arg(long, conflicts_with_all = ["start_timestamp", "end_timestamp"])]
    auto_timestamps: bool,
    #[arg(long, required_unless_present = "auto_timestamps")]
    start_timestamp: Option<String>,
    #[arg(long, required_unless_present = "auto_timestamps")]
    end_timestamp: Option<String>,
    /// Optional assertion of observed paths; a mismatch is journaled and rejected.
    #[arg(long = "changed-path")]
    changed_paths: Vec<PathBuf>,
    /// Observe a native tool edit since the last snapshot without executing argv.
    /// Use immediately after the edit; use `-- true` when no tool argv is recorded.
    #[arg(long)]
    observe_changes: bool,
    /// Command argv to execute, or native tool argv when --observe-changes is set.
    #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Args)]
struct PlanSuperviseArgs {
    /// Plain-text task/spec, JSON supervisor plan, or typed bounded_code_change request file.
    #[arg(
        value_name = "TASK_FILE",
        required_unless_present = "from_goal",
        conflicts_with = "from_goal"
    )]
    task_file: Option<PathBuf>,
    /// High-level goal/spec file to decompose, even when its contents are valid JSON.
    #[arg(long, value_name = "FILE", conflicts_with = "task_file")]
    from_goal: Option<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Named objective profile requested in the emitted supervisor plan.
    #[arg(long, value_name = "NAME")]
    objective_profile: Option<String>,
    /// Reviewed machine-global config for worktree placement preflight.
    #[arg(long, env = "MARS_MACHINE_GLOBAL_CONFIG", value_name = "FILE")]
    machine_global_config: Option<PathBuf>,
    /// Check the selected invocation runtime root. Omit to check all configured roots.
    #[arg(
        long,
        env = "MARS_MACHINE_GLOBAL_RUNTIME_ROOT_ID",
        requires = "machine_global_config"
    )]
    machine_global_runtime_root_id: Option<String>,
    /// Existing canonical directory for managed child worktrees.
    #[arg(long, value_name = "DIR")]
    worktree_root: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SelectionPreflightArgs {
    /// Supervisor plan to evaluate.
    plan_file: PathBuf,
    #[arg(long, value_enum, default_value = "codex")]
    runtime: supervise::SupervisorRuntime,
    /// FrozenSupervisorSelectionInputs JSON from a preflight report's frozen_inputs.
    /// Omission reports unknown live inputs without fetching them.
    #[arg(long, value_name = "FILE")]
    frozen_inputs: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, Default, Args)]
struct RunBudgetArgs {
    /// Hard ceiling for total provider tokens committed by this run.
    ///
    /// Tightens the plan `run_budget` by taking the minimum and is retained on
    /// the run budget ledger as `sources.cli` alongside the original plan values.
    #[arg(
        long = "max-tokens",
        visible_alias = "max-total-tokens",
        value_parser = parse_positive_usize
    )]
    max_tokens: Option<usize>,
    /// Hard ceiling for total provider cost committed by this run, in USD.
    ///
    /// Tightens the plan `run_budget` by taking the minimum and is retained on
    /// the run budget ledger as `sources.cli` alongside the original plan values.
    /// Placeholder catalog rates leave cost unavailable. Admission fails closed
    /// with `MissingCostEstimate` until an explicit versioned operator pricing
    /// contract applies. An explicit zero-price contract remains valid when its
    /// provenance is recorded. Omit this flag for token-only admission.
    #[arg(
        long = "max-cost-usd",
        visible_alias = "max-total-cost-usd",
        value_parser = parse_positive_finite_f64
    )]
    max_cost_usd: Option<f64>,
    /// Maximum elapsed duration for admitting new dispatches.
    ///
    /// Tightens `run_budget.max_duration_seconds` by taking the minimum and is
    /// retained on the run budget ledger as `sources.cli`.
    #[arg(
        long = "max-duration-seconds",
        visible_alias = "max-total-duration-seconds",
        value_parser = parse_positive_seconds
    )]
    max_duration_seconds: Option<u64>,
    /// Hard ceiling for provider tokens consumed across runs
    /// in the workspace rolling window (default 24h).
    #[arg(
        long = "max-rolling-tokens",
        value_parser = parse_positive_usize
    )]
    max_rolling_tokens: Option<usize>,
    /// Hard ceiling for provider cost consumed across runs
    /// in the workspace rolling window, in USD.
    ///
    /// Placeholder catalog rates leave that cost unavailable. Admission fails
    /// closed with `MissingCostEstimate` until an explicit versioned operator
    /// pricing contract applies. An explicit zero-price contract remains valid
    /// when its provenance is recorded. Omit this flag for token-only admission.
    #[arg(
        long = "max-rolling-cost-usd",
        value_parser = parse_positive_finite_f64
    )]
    max_rolling_cost_usd: Option<f64>,
    /// Rolling window used with `--max-rolling-tokens` / `--max-rolling-cost-usd`.
    /// Defaults to 86400 seconds (24 hours) when a rolling ceiling is set.
    #[arg(
        long = "rolling-window-seconds",
        value_parser = parse_positive_seconds
    )]
    rolling_window_seconds: Option<u64>,
}

impl RunBudgetArgs {
    fn limits(self) -> supervise::RunBudgetLimits {
        supervise::RunBudgetLimits {
            soft_tokens: None,
            hard_tokens: self.max_tokens,
            soft_cost_usd: None,
            hard_cost_usd: self.max_cost_usd,
        }
    }

    const fn max_duration_seconds(self) -> Option<u64> {
        self.max_duration_seconds
    }

    fn rolling_quota(self) -> Option<crate::budget_ledger::RollingBudgetQuota> {
        if self.max_rolling_tokens.is_none() && self.max_rolling_cost_usd.is_none() {
            return None;
        }
        Some(crate::budget_ledger::RollingBudgetQuota {
            max_tokens: self.max_rolling_tokens,
            max_cost_usd: self.max_rolling_cost_usd,
            window_seconds: self
                .rolling_window_seconds
                .unwrap_or(crate::budget_ledger::DEFAULT_ROLLING_WINDOW_SECONDS),
        })
    }
}

/// Recorded operator role-category override. Automatic selection stays the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperatorRoleCategory {
    DelegatingCoordinator,
    NonDelegatingTerminalWorker,
    ReadOnlyResearcher,
    ReadOnlyReviewAuditor,
}

impl OperatorRoleCategory {
    const fn as_str(self) -> &'static str {
        match self {
            Self::DelegatingCoordinator => "delegating_coordinator",
            Self::NonDelegatingTerminalWorker => "non_delegating_terminal_worker",
            Self::ReadOnlyResearcher => "read_only_researcher",
            Self::ReadOnlyReviewAuditor => "read_only_review_auditor",
        }
    }
}

fn parse_operator_role_category(value: &str) -> std::result::Result<OperatorRoleCategory, String> {
    match value {
        "delegating_coordinator" | "delegating-coordinator" => {
            Ok(OperatorRoleCategory::DelegatingCoordinator)
        }
        "non_delegating_terminal_worker" | "non-delegating-terminal-worker" => {
            Ok(OperatorRoleCategory::NonDelegatingTerminalWorker)
        }
        "read_only_researcher" | "read-only-researcher" => {
            Ok(OperatorRoleCategory::ReadOnlyResearcher)
        }
        "read_only_review_auditor" | "read-only-review-auditor" => {
            Ok(OperatorRoleCategory::ReadOnlyReviewAuditor)
        }
        other => Err(format!(
            "unknown role category '{other}'; expected delegating_coordinator, non_delegating_terminal_worker, read_only_researcher, or read_only_review_auditor"
        )),
    }
}

#[derive(Debug, Clone, Copy, Default, Args)]
struct OperatorRoleCategoryArgs {
    /// Operator role-category override recorded as `selection_source=operator_override`.
    ///
    /// Omitted keeps automatic selection derived from the plan role. This is the
    /// CLI launch flag; `maco/c26-wiring` `plan_api.rs` consumes the stamped
    /// assignment fields after merge.
    #[arg(
        long = "role-category",
        value_name = "CATEGORY",
        value_parser = parse_operator_role_category
    )]
    role_category: Option<OperatorRoleCategory>,
}

const OPERATOR_OVERRIDE_SELECTION_SOURCE: &str = "operator_override";

fn stamp_operator_role_category_override(
    plan: &mut Value,
    category: OperatorRoleCategory,
) -> Result<()> {
    let assignments = plan
        .get_mut("assignments")
        .and_then(Value::as_array_mut)
        .context("operator --role-category requires a JSON plan with an assignments array")?;
    for assignment in assignments {
        stamp_role_category_on_assignment(assignment, category)?;
    }
    Ok(())
}

fn stamp_role_category_on_assignment(
    assignment: &mut Value,
    category: OperatorRoleCategory,
) -> Result<()> {
    let object = assignment
        .as_object_mut()
        .context("operator --role-category assignment must be a JSON object")?;
    object.insert(
        "role_category".to_string(),
        Value::String(category.as_str().to_string()),
    );
    object.insert(
        "selection_source".to_string(),
        Value::String(OPERATOR_OVERRIDE_SELECTION_SOURCE.to_string()),
    );
    if let Some(workers) = object
        .get_mut("worker_assignments")
        .and_then(Value::as_array_mut)
    {
        for worker in workers {
            let worker_object = worker
                .as_object_mut()
                .context("operator --role-category worker assignment must be a JSON object")?;
            worker_object.insert(
                "role_category".to_string(),
                Value::String(category.as_str().to_string()),
            );
            worker_object.insert(
                "selection_source".to_string(),
                Value::String(OPERATOR_OVERRIDE_SELECTION_SOURCE.to_string()),
            );
        }
    }
    Ok(())
}

fn write_stamped_operator_role_category_plan(run_id: &str, plan: &Value) -> Result<PathBuf> {
    let output = std::env::temp_dir().join(format!("mars-operator-role-category-{run_id}.json"));
    std::fs::write(
        &output,
        serde_json::to_vec_pretty(plan)
            .context("failed to serialize stamped operator-override plan")?,
    )
    .with_context(|| {
        format!(
            "failed to write stamped operator-override plan {}",
            output.display()
        )
    })?;
    Ok(output)
}

fn materialize_operator_role_category_plan(
    source_plan: &Path,
    run_id: &str,
    category: OperatorRoleCategory,
) -> Result<PathBuf> {
    let bytes =
        BoundedRegularReader::read_tree_no_follow(source_plan, MAX_SUPERVISE_GOAL_FILE_BYTES)
            .with_context(|| {
                format!(
                    "failed to read supervisor plan {} for operator --role-category",
                    source_plan.display()
                )
            })?;
    let mut plan: Value = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "operator --role-category requires JSON plan {}",
            source_plan.display()
        )
    })?;
    stamp_operator_role_category_override(&mut plan, category)?;
    write_stamped_operator_role_category_plan(run_id, &plan)
}

fn materialize_launch_plan_for_operator_role_category(
    plan_file: PathBuf,
    goal_spec: Option<String>,
    repo: &Path,
    run_id: &str,
    category: Option<OperatorRoleCategory>,
) -> Result<(PathBuf, Option<String>)> {
    let Some(category) = category else {
        return Ok((plan_file, goal_spec));
    };
    let stamped = match goal_spec {
        Some(spec) => {
            let mut plan = supervise::supervisor_plan_document_from_goal_spec(repo, "", &spec)
                .context("failed to materialize supervisor plan for operator --role-category")?;
            stamp_operator_role_category_override(&mut plan, category)?;
            write_stamped_operator_role_category_plan(run_id, &plan)?
        }
        None => materialize_operator_role_category_plan(&plan_file, run_id, category)?,
    };
    Ok((stamped, None))
}

fn validate_supervise_only_runtime(
    runtime: Option<supervise::SupervisorRuntime>,
    only_runtime: Option<supervise::SupervisorRuntime>,
) -> Result<()> {
    if let Some(only) = only_runtime {
        if runtime != Some(only) {
            bail!("--only-runtime must match --runtime");
        }
        if only == supervise::SupervisorRuntime::Fake {
            bail!("--only-runtime requires a real runtime and an absolute --runtime-bin");
        }
    }
    Ok(())
}

#[derive(Debug, Args)]
struct RunSuperviseArgs {
    /// Existing canonical directory for managed child worktrees.
    #[arg(long, value_name = "DIR")]
    worktree_root: Option<PathBuf>,
    /// Explicit owner-private shared allowance authority/routes JSON (Unix).
    /// Dispatch units are allowance units, never tokens; omission keeps local admission.
    #[arg(long, value_name = "FILE")]
    shared_account_trust: Option<PathBuf>,
    /// Explicit operator trust file for candidate-only supervised SSH (Linux).
    #[arg(long)]
    ssh_trust: Option<PathBuf>,
    /// Qualification only: permit one bounded grok-4.7/xhigh ACP Worker under Codex control.
    /// Recorded in run evidence; does not bypass account, prior, containment or publication gates.
    #[arg(long, requires_all = ["runtime", "run_id"], conflicts_with_all = ["from_goal", "literal_goal", "allow_primary_worktree"])]
    qualify_grok47_acp: bool,
    /// Enable one bounded DeepSeek terminal Worker qualification candidate.
    /// Requires archived intent, managed confinement, journals and settled usage.
    /// Target release requires composed-profile and invocation-wide usage proof.
    /// This candidate never promotes `production_qualified`.
    #[arg(long, requires_all = ["runtime", "run_id"], conflicts_with_all = ["from_goal", "literal_goal", "allow_primary_worktree", "parent_node", "qualify_grok47_acp"])]
    qualify_deepseek_headless: bool,
    /// JSON supervisor plan file to run.
    #[arg(
        value_name = "SUPERVISOR_PLAN",
        required_unless_present_any = ["from_goal", "literal_goal"],
        conflicts_with_all = ["from_goal", "literal_goal"]
    )]
    supervisor_plan: Option<PathBuf>,
    /// High-level goal/spec file to decompose and run through the supervisor gates.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["supervisor_plan", "literal_goal"]
    )]
    from_goal: Option<PathBuf>,
    /// Internal argv-routing source for a bare literal instruction.
    #[arg(
        long,
        value_name = "TEXT",
        hide = true,
        allow_hyphen_values = true,
        conflicts_with_all = ["supervisor_plan", "from_goal"]
    )]
    literal_goal: Option<String>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for durable `.mars/o2/runs/<run-id>` artifacts. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// External orchestration node that directly spawned this supervisor run.
    #[arg(long, value_parser = parse_boxed_orchestration_node_id)]
    parent_node: Option<Box<str>>,
    /// Codex-compatible executable to invoke. Ignored by the deterministic Fake runtime.
    #[arg(long, default_value = "codex")]
    codex_bin: PathBuf,
    /// Selected runtime executable. Defaults to `--codex-bin` for Codex and the adapter default
    /// otherwise.
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Enable the Codex named profile's network for this development invocation and its children.
    /// Filesystem, approval, model, and delegation controls remain unchanged; omitted on resume
    /// means off.
    #[arg(long)]
    development_codex_network: bool,
    /// Additional canonical executable for a distinct non-Fake runtime on Linux.
    /// Requires a canonical absolute primary --runtime-bin; resume must match the frozen allowlist.
    #[arg(
        long = "additional-runtime-bin",
        value_name = "RUNTIME=ABSOLUTE_EXECUTABLE",
        value_parser = parse_additional_runtime_bin
    )]
    additional_runtime_bin: Vec<crate::evaluation::HeldOutAdditionalRuntimeBinding>,
    /// Runtime. Fake is deterministic in-process simulation and never executes Codex or publishes.
    #[arg(long, value_enum)]
    runtime: Option<supervise::SupervisorRuntime>,
    /// Restrict selection and dispatch to this runtime; requires matching --runtime and an absolute
    /// --runtime-bin.
    #[arg(
        long,
        value_enum,
        requires_all = ["runtime", "runtime_bin"],
        conflicts_with = "additional_runtime_bin"
    )]
    only_runtime: Option<supervise::SupervisorRuntime>,
    /// Named objective profile. Overrides the authored plan selection.
    #[arg(long, value_name = "NAME")]
    objective_profile: Option<String>,
    /// Allow execution when the primary worktree is dirty.
    #[arg(long)]
    allow_dirty_primary: bool,
    /// Launch even when another live run still targets this repository.
    /// Launch-only: grants no authority to kill, interrupt, revert, or discard another run.
    #[arg(long)]
    force_live_run: bool,
    /// Acknowledge an exact execution_target.kind=primary_worktree plan declaration.
    #[arg(long)]
    allow_primary_worktree: bool,
    /// Maximum concurrent child assignments: `auto` uses the conservative network-bound default.
    #[arg(long, default_value_t = supervise::SupervisorConcurrencyPolicy::Auto)]
    max_concurrent_children: supervise::SupervisorConcurrencyPolicy,
    /// Configured provider quota for simultaneous in-flight child requests (no live probing).
    #[arg(long, value_parser = parse_positive_usize)]
    provider_inflight_limit: Option<usize>,
    /// Repository-relative strict versioned quota entitlement config. No provider is probed.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    quota_config: Option<PathBuf>,
    /// Repository-relative strict versioned operator prior/capability snapshot.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Explicit host memory available to supervised children, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_memory_available_mib: Option<usize>,
    /// Conservative memory reservation per supervised child, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_memory_per_child_mib: Option<usize>,
    /// Explicit file-descriptor capacity available to supervised children.
    #[arg(long, value_parser = parse_positive_usize)]
    host_fd_available: Option<usize>,
    /// Conservative file-descriptor reservation per supervised child.
    #[arg(long, value_parser = parse_positive_usize)]
    host_fds_per_child: Option<usize>,
    /// Explicit disk capacity available to supervised children, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_disk_available_mib: Option<usize>,
    /// Conservative disk reservation per supervised child, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_disk_per_child_mib: Option<usize>,
    /// Fallback host bound if memory, file-descriptor, and disk observation all fail.
    #[arg(long, value_parser = parse_positive_usize)]
    host_fallback_children: Option<usize>,
    #[command(flatten)]
    budget: RunBudgetArgs,
    #[command(flatten)]
    role_category_override: OperatorRoleCategoryArgs,
    /// Exact reviewed config used to gate private runtime output-staging cleanup.
    #[arg(
        long,
        env = "MARS_MACHINE_GLOBAL_CONFIG",
        required_unless_present = "literal_goal",
        requires = "machine_global_runtime_root_id"
    )]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must be inside `/run/user/<uid>`.
    #[arg(
        long,
        env = "MARS_MACHINE_GLOBAL_RUNTIME_ROOT_ID",
        required_unless_present = "literal_goal",
        requires = "machine_global_config"
    )]
    machine_global_runtime_root_id: Option<String>,
    /// Unix socket path for the headless CAM authority service.
    #[arg(long, env = "MARS_CAM_AUTHORITY_SOCKET")]
    cam_authority_socket: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReauditSuperviseArgs {
    /// Authenticated finalized run containing the evidence-only rejection.
    source_run_id: String,
    /// Assignment whose preserved candidate should be re-audited.
    assignment_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for the new authenticated re-audit run. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// Codex-compatible executable to invoke. Ignored by the deterministic Fake runtime.
    #[arg(long, default_value = "codex")]
    codex_bin: PathBuf,
    /// Selected runtime executable. Defaults to `--codex-bin` for Codex and the adapter default
    /// otherwise.
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Runtime. Fake is deterministic in-process simulation and never publishes.
    #[arg(long, value_enum)]
    runtime: Option<supervise::SupervisorRuntime>,
    /// Allow the primary worktree to be dirty while preserving its exact captured state.
    #[arg(long)]
    allow_dirty_primary: bool,
    /// Exact reviewed config used to gate private runtime output-staging cleanup.
    #[arg(long, required = true)]
    machine_global_config: PathBuf,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, required = true)]
    machine_global_runtime_root_id: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusSuperviseArgs {
    /// Run id to inspect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ResumeSuperviseArgs {
    /// Interrupted run id to resume.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Unix socket path for the headless CAM authority service.
    #[arg(long, env = "MARS_CAM_AUTHORITY_SOCKET")]
    cam_authority_socket: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CollectSuperviseArgs {
    /// Run id to collect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct FeedbackSuperviseArgs {
    /// Finished run id.
    #[arg(long)]
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Issue forge. `fake` stays local; `github` uses the existing gh boundary.
    #[arg(long, value_parser = parse_feedback_forge)]
    forge: supervise::FeedbackForge,
    /// Print the redacted title, body, and fingerprint without contacting a forge.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ConsultCommand {
    #[command(subcommand)]
    command: ConsultSubcommand,
}

impl ConsultCommand {
    fn run(self) -> Result<()> {
        match self.command {
            ConsultSubcommand::Ask(args) => {
                let question = consult_question(&args)?;
                let resolved = resolve_run_id_for_run(
                    &args.repo,
                    RunArtifactFamily::Consult,
                    args.run_id.as_deref(),
                    args.json,
                )?;
                let gemini = args.gemini_inputs()?;
                let options = ConsultAskOptions {
                    repo: resolved.repo,
                    run_id: resolved.run_id,
                    runtime: args.runtime,
                    consultant_bin: args.consultant_bin,
                    question,
                    context_paths: args.context_path,
                    timeout_seconds: args.timeout_seconds,
                };
                let report = match gemini {
                    Some(inputs) => consult::ask_gemini_consultant(options, inputs)?,
                    None => consult::ask_consultant(options)?,
                };
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("consult ask failed");
                }
                Ok(())
            }
            ConsultSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Consult),
        }
    }
}

#[derive(Debug, Subcommand)]
enum ConsultSubcommand {
    /// Ask a read-only terminal consultant for advice.
    Ask(AskConsultArgs),
    /// List, inspect, or prune durable consult run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct AskConsultArgs {
    /// Question text to send to the consultant after redaction.
    #[arg(long)]
    question: Option<String>,
    /// File containing the question text.
    #[arg(long)]
    question_file: Option<PathBuf>,
    /// Consultant runtime to use. Real runtimes require --consultant-bin.
    #[arg(long, default_value = "fake")]
    runtime: ConsultantRuntime,
    /// Runtime executable for real consultant runtimes.
    #[arg(long)]
    consultant_bin: Option<PathBuf>,
    /// Explicit requested model for Gemini; never an observed model identity.
    #[arg(long)]
    model: Option<String>,
    /// Positive finite token ceiling required for Gemini consultation.
    #[arg(long)]
    token_budget: Option<usize>,
    /// Repo-relative existing path to mention as context. Contents are not inlined.
    #[arg(long = "context-path")]
    context_path: Vec<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for durable `.mars/consult/runs/<run-id>` artifacts. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// Seconds before a real consultant subprocess is terminated.
    #[arg(long, default_value_t = DEFAULT_CONSULT_TIMEOUT_SECONDS)]
    timeout_seconds: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

impl AskConsultArgs {
    fn gemini_inputs(&self) -> Result<Option<consult::GeminiConsultOptions>> {
        if self.runtime == ConsultantRuntime::Gemini {
            let inputs = consult::GeminiConsultOptions {
                model: self.model.clone().context("Gemini requires --model")?,
                token_budget: self
                    .token_budget
                    .context("Gemini requires --token-budget")?,
            };
            inputs.validate()?;
            Ok(Some(inputs))
        } else {
            if self.model.is_some() || self.token_budget.is_some() {
                bail!("--model and --token-budget on consult ask require --runtime gemini");
            }
            Ok(None)
        }
    }
}

#[cfg(test)]
mod gemini_consult_input_tests {
    use super::*;

    fn ask(flags: &[&str]) -> Result<AskConsultArgs> {
        let argv = [
            vec!["mars", "consult", "ask", "--question", "inspect"],
            flags.to_vec(),
        ]
        .concat();
        let parsed = Cli::try_parse_from(argv)?;
        let Command::Consult(ConsultCommand {
            command: ConsultSubcommand::Ask(args),
        }) = parsed.command
        else {
            bail!("expected consult ask");
        };
        Ok(args)
    }

    #[test]
    fn gemini_consult_cli_requires_explicit_model_and_budget_without_other_runtime_defaults(
    ) -> Result<()> {
        assert!(ask(&[])?.gemini_inputs()?.is_none());
        for flags in [
            vec!["--runtime", "gemini"],
            vec!["--runtime", "gemini", "--model", "gemini-2.5-pro"],
            vec!["--runtime", "gemini", "--token-budget", "10"],
            vec![
                "--runtime",
                "gemini",
                "--model",
                "gemini-2.5-pro",
                "--token-budget",
                "0",
            ],
            vec!["--runtime", "codex", "--token-budget", "10"],
            vec!["--runtime", "claude", "--model", "gemini-2.5-pro"],
        ] {
            assert!(ask(&flags)?.gemini_inputs().is_err(), "accepted {flags:?}");
        }
        let inputs = ask(&[
            "--runtime",
            "gemini",
            "--model",
            "gemini-2.5-pro",
            "--token-budget",
            "10",
        ])?
        .gemini_inputs()?
        .context("missing Gemini inputs")?;
        assert_eq!(inputs.model, "gemini-2.5-pro");
        assert_eq!(inputs.token_budget, 10);
        Ok(())
    }
}

fn consult_question(args: &AskConsultArgs) -> Result<String> {
    match (&args.question, &args.question_file) {
        (Some(_), Some(_)) => bail!("use only one of --question or --question-file"),
        (Some(question), None) => Ok(question.clone()),
        (None, Some(path)) => {
            BoundedRegularReader::read_tree_no_follow_utf8(path, MAX_CONSULT_QUESTION_FILE_BYTES)
                .with_context(|| format!("failed to read question file {}", path.display()))
        }
        (None, None) => bail!("one of --question or --question-file is required"),
    }
}

#[derive(Debug, Args)]
struct InboxCommand {
    #[command(subcommand)]
    command: InboxSubcommand,
}

impl InboxCommand {
    fn run(self) -> Result<()> {
        match self.command {
            InboxSubcommand::Scan(args) => {
                let report = inbox::scan_inbox(InboxScanOptions {
                    repo: args.repo,
                    github: args.github,
                    permission_mode: args.permission,
                    max_items: args.max_items,
                    action_policy_override: None,
                    review_policy_file: args.review_policy_file,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox scan refused");
                }
                Ok(())
            }
            InboxSubcommand::Run(args) => {
                let repo = args.repo.clone();
                let resolved = resolve_run_id_for_run(
                    &repo,
                    RunArtifactFamily::Inbox,
                    args.run_id.as_deref(),
                    args.json,
                )?;
                let report = inbox::run_inbox_with_rolling_budget(
                    InboxRunOptions {
                        repo: args.repo,
                        run_id: resolved.run_id,
                        github: args.github,
                        permission_mode: args.permission,
                        dry_run: args.dry_run,
                        max_items: args.max_items,
                        codex_bin: args.codex_bin,
                        machine_global: inbox_machine_global_input(
                            args.machine_global_config,
                            args.machine_global_runtime_root_id,
                        ),
                        review_policy_file: args.review_policy_file,
                    },
                    args.rolling_budget.quota(),
                )?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox run failed");
                }
                Ok(())
            }
            InboxSubcommand::Intake(args) => run_inbox_intake_controller(
                args,
                crate::pr_intake::produce_repository_pr_intake,
                print_query_report,
            ),
            InboxSubcommand::Status(args) => {
                let report = inbox::inbox_status(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)
            }
            InboxSubcommand::ResumeRepair(args) => {
                let report = inbox::resume_inbox_repair(inbox::InboxResumeRepairOptions {
                    repo: args.repo,
                    run_id: RunId::new(&args.run_id)?,
                    item_index: args.item_index,
                    grant_file: args.grant_file,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox resume-repair refused");
                }
                Ok(())
            }
            InboxSubcommand::Collect(args) => {
                let report = inbox::collect_inbox_run(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)?;
                if report
                    .get("success")
                    .and_then(Value::as_bool)
                    .is_some_and(|success| !success)
                {
                    bail!("inbox run failed");
                }
                Ok(())
            }
            InboxSubcommand::Watch(args) => {
                let report = inbox::watch_inbox(InboxWatchOptions {
                    repo: args.repo,
                    poll_seconds: args.poll_seconds,
                    once: args.once,
                    github: args.github,
                    permission_mode: args.permission,
                    dry_run: args.dry_run,
                    max_items: args.max_items,
                    codex_bin: args.codex_bin,
                    machine_global: inbox_machine_global_input(
                        args.machine_global_config,
                        args.machine_global_runtime_root_id,
                    ),
                    review_policy_file: args.review_policy_file,
                })?;
                print_query_report(&report, args.json)?;
                if report.runs.iter().any(|run| !run.success) {
                    bail!("inbox watch observed a failed run");
                }
                Ok(())
            }
            InboxSubcommand::Workspace(command) => command.run(),
            InboxSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Inbox),
        }
    }
}

fn inbox_intake_options(args: &IntakeInboxArgs) -> Result<InboxRunOptions> {
    Ok(InboxRunOptions {
        repo: args.repo.clone(),
        run_id: RunId::new(PR_INTAKE_PLACEHOLDER_RUN_ID)
            .context("invalid internal PR intake placeholder run id")?,
        github: true,
        permission_mode: Some(InboxPermissionMode::GithubFull),
        dry_run: false,
        max_items: None,
        codex_bin: args.codex_bin.clone(),
        machine_global: None,
        review_policy_file: None,
    })
}

fn run_inbox_intake_controller(
    args: IntakeInboxArgs,
    produce: impl FnOnce(InboxRunOptions, u64) -> crate::pr_intake::PrIntakeProducerReport,
    mut deliver_report: impl FnMut(&crate::pr_intake::PrIntakeProducerReport, bool) -> Result<()>,
) -> Result<()> {
    let options = inbox_intake_options(&args)?;
    let report = produce(options, args.pr);
    deliver_report(&report, args.json)?;
    if !report.success {
        bail!("authenticated PR intake failed");
    }
    Ok(())
}

fn inbox_machine_global_input(
    config: Option<PathBuf>,
    runtime_root_id: Option<String>,
) -> Option<InboxMachineGlobalInput> {
    match (config, runtime_root_id) {
        (Some(config), Some(runtime_root_id)) => Some(InboxMachineGlobalInput {
            config,
            runtime_root_id,
        }),
        _ => None,
    }
}

#[derive(Debug, Subcommand)]
enum InboxSubcommand {
    /// Scan safe issue and pull request candidates without launching work.
    Scan(ScanInboxArgs),
    /// Scan and process selected inbox items under a stable run id.
    Run(RunInboxArgs),
    /// Authenticate and process one exact provider-observed GitHub pull request.
    Intake(IntakeInboxArgs),
    /// Report durable inbox run artifact state.
    Status(StatusInboxArgs),
    /// Resume a two-phase inbox PR repair after operator grant (phase two).
    ResumeRepair(ResumeRepairInboxArgs),
    /// Collect the durable inbox final report.
    Collect(CollectInboxArgs),
    /// Poll for inbox items and react according to policy.
    Watch(WatchInboxArgs),
    /// Scan or run inbox supervision across multiple repositories.
    Workspace(WorkspaceInboxCommand),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct ResumeRepairInboxArgs {
    /// Repository that produced the authenticated inbox repair run.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Authenticated inbox run id from phase one.
    #[arg(long)]
    run_id: String,
    /// One-based inbox item index from the run report.
    #[arg(long)]
    item_index: usize,
    /// Absolute operator-owned grant JSON outside the repository.
    #[arg(long = "grant-file", alias = "grant")]
    grant_file: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WorkspaceInboxCommand {
    #[command(subcommand)]
    command: WorkspaceInboxSubcommand,
}

impl WorkspaceInboxCommand {
    fn run(self) -> Result<()> {
        match self.command {
            WorkspaceInboxSubcommand::Scan(args) => {
                let report = inbox::scan_workspace_inbox(InboxWorkspaceScanOptions {
                    config: args.config,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox workspace scan failed");
                }
                Ok(())
            }
            WorkspaceInboxSubcommand::Run(args) => {
                let report = inbox::run_workspace_inbox(InboxWorkspaceRunOptions {
                    config: args.config,
                    run_id: RunId::new(&args.run_id)?,
                    dry_run: args.dry_run,
                    codex_bin: args.codex_bin,
                    machine_global: inbox_machine_global_input(
                        args.machine_global_config,
                        args.machine_global_runtime_root_id,
                    ),
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox workspace run failed");
                }
                Ok(())
            }
            WorkspaceInboxSubcommand::Watch(args) => {
                let report = inbox::watch_workspace_inbox(InboxWorkspaceWatchOptions {
                    config: args.config,
                    poll_seconds: args.poll_seconds,
                    once: args.once,
                    dry_run: args.dry_run,
                    codex_bin: args.codex_bin,
                    machine_global: inbox_machine_global_input(
                        args.machine_global_config,
                        args.machine_global_runtime_root_id,
                    ),
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox workspace watch failed");
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum WorkspaceInboxSubcommand {
    /// Scan configured repositories without launching work.
    Scan(ScanWorkspaceInboxArgs),
    /// Run configured repositories under a workspace run id.
    Run(RunWorkspaceInboxArgs),
    /// Poll configured repositories and run workspace inbox supervision.
    Watch(WatchWorkspaceInboxArgs),
}

#[derive(Debug, Args)]
struct ScopeCommand {
    #[command(subcommand)]
    command: ScopeSubcommand,
}

impl ScopeCommand {
    fn run(self) -> Result<()> {
        match self.command {
            ScopeSubcommand::Serve(args) => scope::serve(ScopeServeOptions {
                repositories: args.repositories,
                workspace: args.workspace,
                bind: args.bind,
            }),
            ScopeSubcommand::Event(args) => {
                let payload = parse_external_event_payload(&args.payload)?;
                let event = append_external_orchestration_event(
                    args.repo,
                    RunId::new(&args.run)?,
                    &args.node,
                    args.parent.as_deref(),
                    args.role.into(),
                    args.kind.into(),
                    payload,
                )?;
                print_query_report(&event, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum ScopeSubcommand {
    /// Serve the localhost-only Scope observability backend.
    Serve(ScopeServeArgs),
    /// Append one disclosure-safe event for an external root or directly spawned child.
    Event(EmitScopeEventArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExternalEventRoleArg {
    Root,
    Orchestrator,
    Worker,
    Auditor,
}

impl From<ExternalEventRoleArg> for OrchestrationRole {
    fn from(value: ExternalEventRoleArg) -> Self {
        match value {
            ExternalEventRoleArg::Root => Self::Root,
            ExternalEventRoleArg::Orchestrator => Self::Orchestrator,
            ExternalEventRoleArg::Worker => Self::Worker,
            ExternalEventRoleArg::Auditor => Self::Auditor,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExternalEventKindArg {
    Spawn,
    Status,
    Journal,
}

impl From<ExternalEventKindArg> for OrchestrationEventKind {
    fn from(value: ExternalEventKindArg) -> Self {
        match value {
            ExternalEventKindArg::Spawn => Self::Spawn,
            ExternalEventKindArg::Status => Self::Status,
            ExternalEventKindArg::Journal => Self::Journal,
        }
    }
}

#[derive(Debug, Args)]
struct EmitScopeEventArgs {
    /// Repository whose external root-event stream receives this event.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// External driver run id under `.mars/o2-autopilot/runs`.
    #[arg(long)]
    run: String,
    /// Canonical id for the external root or directly spawned child.
    #[arg(long, value_parser = parse_orchestration_node_id)]
    node: String,
    /// Canonical parent node id. Omit it for the topmost external root.
    #[arg(long, value_parser = parse_orchestration_node_id)]
    parent: Option<String>,
    /// External role. The supervisor role is intentionally unavailable here.
    #[arg(long, value_enum)]
    role: ExternalEventRoleArg,
    /// External event kind. Gate and decision kinds are intentionally unavailable here.
    #[arg(long, value_enum)]
    kind: ExternalEventKindArg,
    /// Disclosure-safe JSON: runtime is required; optional status is a short token.
    #[arg(long)]
    payload: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn parse_orchestration_node_id(value: &str) -> Result<String, String> {
    normalize_orchestration_node_id(value).map_err(|error| format!("{error:#}"))
}

fn parse_boxed_orchestration_node_id(value: &str) -> Result<Box<str>, String> {
    parse_orchestration_node_id(value).map(String::into_boxed_str)
}

fn parse_external_event_payload(value: &str) -> Result<ExternalOrchestrationPayload> {
    if value.len() > MAX_EXTERNAL_EVENT_PAYLOAD_CLI_BYTES {
        bail!(
            "external orchestration payload exceeds its {MAX_EXTERNAL_EVENT_PAYLOAD_CLI_BYTES}-byte CLI limit"
        );
    }
    let payload = serde_json::from_str::<ExternalOrchestrationPayload>(value)
        .context("external orchestration payload must match the disclosure-safe schema")?;
    payload.validate()?;
    Ok(payload)
}

#[derive(Debug, Args)]
struct ScopeServeArgs {
    /// Repository path to watch. Repeat to watch multiple repositories.
    #[arg(long = "repo")]
    repositories: Vec<PathBuf>,
    /// Inbox-shaped workspace JSON listing repositories to watch.
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// Loopback address and port for the HTTP server.
    #[arg(long, default_value = "127.0.0.1:7878")]
    bind: String,
}

#[derive(Debug, Args)]
struct ScanWorkspaceInboxArgs {
    /// Workspace inbox JSON config path.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunWorkspaceInboxArgs {
    /// Workspace inbox JSON config path.
    #[arg(long)]
    config: PathBuf,
    /// Stable workspace run id for `.mars/inbox-workspace/runs/<run-id>` artifacts.
    #[arg(long)]
    run_id: String,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Codex-compatible executable to pass through to per-repository inbox runs.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WatchWorkspaceInboxArgs {
    /// Workspace inbox JSON config path.
    #[arg(long)]
    config: PathBuf,
    /// Seconds between poll iterations.
    #[arg(long, default_value_t = 60)]
    poll_seconds: u64,
    /// Run one poll iteration and return.
    #[arg(long)]
    once: bool,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Codex-compatible executable to pass through to per-repository inbox runs.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ScanInboxArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Maximum number of safe items selected for work.
    #[arg(long)]
    max_items: Option<usize>,
    /// Enable real GitHub API reads through the local gh CLI.
    #[arg(long)]
    github: bool,
    /// Select inbox capabilities: fake, github_read, github_local, github_git, github_pr, or
    /// github_full.
    #[arg(long, value_parser = parse_inbox_permission_mode)]
    permission: Option<InboxPermissionMode>,
    /// Absolute operator-owned GitHub review policy file outside the source repository.
    #[arg(long)]
    review_policy_file: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunInboxArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for durable `.mars/inbox/runs/<run-id>` artifacts. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Maximum number of safe items selected for work.
    #[arg(long)]
    max_items: Option<usize>,
    /// Enable real GitHub API reads/comments and GitHub publication through gh.
    #[arg(long)]
    github: bool,
    /// Select inbox capabilities: fake, github_read, github_local, github_git, github_pr, or
    /// github_full.
    #[arg(long, value_parser = parse_inbox_permission_mode)]
    permission: Option<InboxPermissionMode>,
    /// Absolute operator-owned GitHub review policy file outside the source repository.
    #[arg(long)]
    review_policy_file: Option<PathBuf>,
    /// Codex-compatible executable to invoke. Omit for deterministic local fake mode.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    #[command(flatten)]
    rolling_budget: InboxRollingBudgetArgs,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct IntakeInboxArgs {
    /// Exact GitHub pull request number to observe and authenticate.
    #[arg(long, value_parser = parse_positive_u64, allow_hyphen_values = true)]
    pr: u64,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Codex-compatible executable used for catalog loading and the independent audit.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, Default, Args)]
struct InboxRollingBudgetArgs {
    /// Hard ceiling for provider tokens consumed across inbox autopilot runs
    /// in the workspace rolling window (default 24h).
    #[arg(long = "max-rolling-tokens", value_parser = parse_positive_usize)]
    max_rolling_tokens: Option<usize>,
    /// Hard ceiling for provider cost consumed across inbox autopilot runs
    /// in the workspace rolling window, in USD.
    #[arg(
        long = "max-rolling-cost-usd",
        value_parser = parse_positive_finite_f64
    )]
    max_rolling_cost_usd: Option<f64>,
    /// Rolling window used with `--max-rolling-tokens` / `--max-rolling-cost-usd`.
    /// Defaults to 86400 seconds (24 hours) when a rolling ceiling is set.
    #[arg(
        long = "rolling-window-seconds",
        value_parser = parse_positive_seconds
    )]
    rolling_window_seconds: Option<u64>,
}

impl InboxRollingBudgetArgs {
    fn quota(self) -> Option<inbox::InboxRollingBudgetQuota> {
        if self.max_rolling_tokens.is_none() && self.max_rolling_cost_usd.is_none() {
            return None;
        }
        Some(inbox::InboxRollingBudgetQuota {
            max_tokens: self.max_rolling_tokens,
            max_cost_usd: self.max_rolling_cost_usd,
            window_seconds: self
                .rolling_window_seconds
                .unwrap_or(inbox::DEFAULT_ROLLING_WINDOW_SECONDS),
        })
    }
}

#[derive(Debug, Args)]
struct StatusInboxArgs {
    /// Run id to inspect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CollectInboxArgs {
    /// Run id to collect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WatchInboxArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Seconds between poll iterations.
    #[arg(long, default_value_t = 60)]
    poll_seconds: u64,
    /// Run one poll iteration and return.
    #[arg(long)]
    once: bool,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Maximum number of safe items selected for work.
    #[arg(long)]
    max_items: Option<usize>,
    /// Enable real GitHub API reads/comments and GitHub publication through gh.
    #[arg(long)]
    github: bool,
    /// Select inbox capabilities: fake, github_read, github_local, github_git, github_pr, or
    /// github_full.
    #[arg(long, value_parser = parse_inbox_permission_mode)]
    permission: Option<InboxPermissionMode>,
    /// Absolute operator-owned GitHub review policy file outside the source repository.
    #[arg(long)]
    review_policy_file: Option<PathBuf>,
    /// Codex-compatible executable to invoke. Omit for deterministic local fake mode.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AutopilotCommand {
    #[command(subcommand)]
    command: AutopilotSubcommand,
}

impl AutopilotCommand {
    fn run(self) -> Result<()> {
        match self.command {
            AutopilotSubcommand::Plan(_) | AutopilotSubcommand::Run(_) => {
                bail!(RETIRED_AUTOPILOT_EXECUTION_MESSAGE)
            }
            AutopilotSubcommand::Status(args) => {
                let report = autopilot::autopilot_status(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)
            }
            AutopilotSubcommand::Collect(args) => {
                let report =
                    autopilot::collect_autopilot_run(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)?;
                if report
                    .get("success")
                    .and_then(Value::as_bool)
                    .is_some_and(|success| !success)
                {
                    bail!("autopilot run failed");
                }
                Ok(())
            }
            AutopilotSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Autopilot),
        }
    }
}

#[derive(Debug, Subcommand)]
enum AutopilotSubcommand {
    /// Retired. Use `mars <instruction>`.
    #[command(hide = true)]
    Plan(RetiredAutopilotArgs),
    /// Retired. Use `mars <instruction>`.
    #[command(hide = true)]
    Run(RetiredAutopilotArgs),
    /// Report durable autopilot run artifact state.
    Status(StatusAutopilotArgs),
    /// Collect the durable autopilot final report.
    Collect(CollectAutopilotArgs),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct RetiredAutopilotArgs {
    /// Ignored legacy arguments. The command always returns the retirement message.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    _legacy_args: Vec<OsString>,
}

#[derive(Debug, Args)]
struct StatusAutopilotArgs {
    /// Run id to inspect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CollectAutopilotArgs {
    /// Run id to collect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ArtifactsCommand {
    #[command(subcommand)]
    command: ArtifactsSubcommand,
}

impl ArtifactsCommand {
    fn run(self, family: RunArtifactFamily) -> Result<()> {
        match self.command {
            ArtifactsSubcommand::List(args) => {
                let report = artifacts::list_runs(args.repo, family)?;
                print_query_report(&report, args.json)
            }
            ArtifactsSubcommand::Latest(args) => {
                let report = artifacts::latest_run(args.repo, family)?;
                print_query_report(&report, args.json)
            }
            ArtifactsSubcommand::Prune(args) => {
                let policy = args.retention_policy();
                let report =
                    artifacts::prune_runs_with_policy(args.repo, family, &policy, args.dry_run)?;
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum ArtifactsSubcommand {
    /// List run artifact directories newest first.
    List(ListArtifactsArgs),
    /// Show the latest run artifact directory.
    Latest(ListArtifactsArgs),
    /// Delete old run artifact directories under this command family's run root.
    Prune(PruneArtifactsArgs),
}

#[derive(Debug, Args)]
struct ListArtifactsArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct PruneArtifactsArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Keep the latest N run directories.
    #[arg(long, default_value_t = 10)]
    keep: usize,
    /// Reclaim artifacts at least this old even when they are within --keep.
    #[arg(long, value_name = "SECONDS")]
    max_age_seconds: Option<u64>,
    /// Retain at most this many apparent regular-file bytes, newest first.
    #[arg(long, value_name = "BYTES")]
    max_total_bytes: Option<u64>,
    /// Allow idle marker-missing or external artifacts to expire after this grace.
    #[arg(long, value_name = "SECONDS", default_value_t = 7 * 24 * 60 * 60)]
    unfinalized_grace_seconds: u64,
    /// Allow grace-based expiry when a present finalization marker is unverifiable.
    #[arg(long)]
    reclaim_unverifiable: bool,
    /// Confirm that non-cooperating program and legacy artifact writers are stopped.
    #[arg(long)]
    acknowledge_external_writers_stopped: bool,
    /// Report deletions without deleting.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

impl PruneArtifactsArgs {
    fn retention_policy(&self) -> ArtifactRetentionPolicy {
        ArtifactRetentionPolicy {
            max_count: self.keep,
            max_age: self.max_age_seconds.map(Duration::from_secs),
            max_total_bytes: self.max_total_bytes,
            unfinalized_grace: Some(Duration::from_secs(self.unfinalized_grace_seconds)),
            reclaim_unverifiable: self.reclaim_unverifiable,
            external_writers_stopped: self.acknowledge_external_writers_stopped,
        }
    }
}

#[derive(Debug, Args)]
struct RepositoryArtifactsCommand {
    #[command(subcommand)]
    command: RepositoryArtifactsSubcommand,
}

impl RepositoryArtifactsCommand {
    fn run(self) -> Result<()> {
        let command = match self.command {
            RepositoryArtifactsSubcommand::List(args) => ArtifactsSubcommand::List(args),
            RepositoryArtifactsSubcommand::Latest(args) => ArtifactsSubcommand::Latest(args),
            RepositoryArtifactsSubcommand::Prune(args) => {
                if let Some(family) = args.family {
                    let policy = args.policy.retention_policy();
                    let report = artifacts::prune_artifacts_with_policy(
                        args.policy.repo,
                        family.into(),
                        &policy,
                        args.policy.dry_run,
                    )?;
                    return print_query_report(&report, args.policy.json);
                }
                ArtifactsSubcommand::Prune(args.policy)
            }
        };
        ArtifactsCommand { command }.run(RunArtifactFamily::Supervise)
    }
}

#[derive(Debug, Subcommand)]
enum RepositoryArtifactsSubcommand {
    /// List run artifact directories newest first.
    List(ListArtifactsArgs),
    /// Show the latest run artifact directory.
    Latest(ListArtifactsArgs),
    /// Reclaim old run artifacts or artifacts from a specified family.
    Prune(RepositoryPruneArtifactsArgs),
}

#[derive(Debug, Args)]
struct RepositoryPruneArtifactsArgs {
    /// Override the default run artifact family.
    #[arg(long, value_enum)]
    family: Option<ArtifactRetentionFamilyArg>,
    #[command(flatten)]
    policy: PruneArtifactsArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ArtifactRetentionFamilyArg {
    Autopilot,
    Consult,
    Inbox,
    Supervise,
    O2Autopilot,
    InboxWorkspace,
    Program,
}

impl From<ArtifactRetentionFamilyArg> for ArtifactRetentionFamily {
    fn from(family: ArtifactRetentionFamilyArg) -> Self {
        match family {
            ArtifactRetentionFamilyArg::Autopilot => Self::Autopilot,
            ArtifactRetentionFamilyArg::Consult => Self::Consult,
            ArtifactRetentionFamilyArg::Inbox => Self::Inbox,
            ArtifactRetentionFamilyArg::Supervise => Self::Supervise,
            ArtifactRetentionFamilyArg::O2Autopilot => Self::O2Autopilot,
            ArtifactRetentionFamilyArg::InboxWorkspace => Self::InboxWorkspace,
            ArtifactRetentionFamilyArg::Program => Self::Program,
        }
    }
}

#[derive(Debug, Args)]
struct ReviewCommand {
    #[command(subcommand)]
    command: ReviewSubcommand,
}

impl ReviewCommand {
    fn run(self) -> Result<()> {
        match self.command {
            ReviewSubcommand::Pr(args) => {
                let target = review::target_from_pr_arg(&args.target)?;
                let reviewer = if let Some(program) = args.reviewer_program {
                    ReviewerConfig {
                        mode: ReviewerMode::ExternalCommand,
                        program: Some(program),
                        args: args.reviewer_args,
                        timeout_seconds: args.timeout_seconds,
                        ..ReviewerConfig::default()
                    }
                } else if let Some(command) = args.reviewer_command {
                    ReviewerConfig {
                        mode: ReviewerMode::ExternalCommand,
                        command: Some(command),
                        timeout_seconds: args.timeout_seconds,
                        ..ReviewerConfig::default()
                    }
                } else {
                    ReviewerConfig {
                        timeout_seconds: args.timeout_seconds,
                        ..ReviewerConfig::default()
                    }
                };
                let report = review::review_pr(ReviewPrOptions {
                    repo: review::repo_path_for_review(args.repo),
                    target,
                    reviewer,
                    attempt: 1,
                    changed_paths: Vec::new(),
                    diff_summary: None,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("review pr failed");
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum ReviewSubcommand {
    /// Review a pull request target with a fake or explicit external reviewer.
    Pr(ReviewPrArgs),
}

#[derive(Debug, Args)]
struct ReviewPrArgs {
    /// Pull request number or URL.
    target: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Direct external reviewer program. Omit for deterministic fake review mode.
    #[arg(long, conflicts_with = "reviewer_command")]
    reviewer_program: Option<PathBuf>,
    /// One literal external reviewer argument. Repeat for multiple arguments.
    #[arg(long = "reviewer-arg", requires = "reviewer_program")]
    reviewer_args: Vec<String>,
    /// Legacy shell-string input; retained only to return a fail-closed error.
    #[arg(long, conflicts_with = "reviewer_program")]
    reviewer_command: Option<String>,
    /// Timeout for the external reviewer program.
    #[arg(long)]
    timeout_seconds: Option<u64>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AgentCommand {
    #[command(subcommand)]
    command: AgentSubcommand,
}

impl AgentCommand {
    fn run(self) -> Result<()> {
        match self.command {
            AgentSubcommand::Run(args) => {
                let json = args.json;
                let reap_repo = args.repo.clone();
                let outcome = (|| {
                    if json {
                        let failure_context = AgentRunFailureContext::from_args(&args);
                        match run_agent_from_args(args) {
                            Ok(report) => {
                                print_agent_run_report(&report, true)?;
                                if !report.success {
                                    bail!(
                                        "{}",
                                        report.error.as_deref().unwrap_or("agent run failed")
                                    );
                                }
                            }
                            Err(error) => {
                                let report = failure_context.into_report(error.to_string());
                                print_agent_run_failure_report(&report)?;
                                bail!("{}", report.error);
                            }
                        }
                    } else {
                        let report = run_agent_from_args(args)?;
                        print_agent_run_report(&report, false)?;
                        if !report.success {
                            bail!("{}", report.error.as_deref().unwrap_or("agent run failed"));
                        }
                    }
                    Ok(())
                })();
                finish_with_merged_worktree_reap(&reap_repo, json, outcome)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum AgentSubcommand {
    /// Run a local provider-backed agent proposal in an isolated worktree.
    Run(RunAgentArgs),
}

#[derive(Debug, Args)]
struct RunAgentArgs {
    /// Task file to render into the provider-neutral prompt.
    task_file: PathBuf,
    /// Stable agent id for the run and linked worktree.
    #[arg(long)]
    agent_id: String,
    /// Repository-relative path to claim. Repeat for multiple paths.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Provider id. Only `fake` is available without explicit real-provider support.
    #[arg(long, default_value = "fake")]
    provider: String,
    /// Deterministic fake provider proposal JSON file.
    #[arg(long)]
    fake_proposal: Option<PathBuf>,
    /// Request id used to select the fake provider response.
    #[arg(long)]
    request_id: Option<String>,
    /// Model label recorded in the provider-neutral request.
    #[arg(long)]
    model: Option<String>,
    /// Validation shell command to run in the agent worktree after proposal execution.
    #[arg(long = "validation")]
    validation_commands: Vec<String>,
    /// Allow provider-proposed shell commands to run in the agent worktree.
    #[arg(long)]
    allow_provider_commands: bool,
    /// Timeout for each provider or validation command, in seconds.
    #[arg(long, default_value_t = 30, value_parser = parse_positive_seconds)]
    command_timeout_seconds: u64,
    /// Keep acquired path claims after the run.
    #[arg(long)]
    keep_claims: bool,
    /// Worktree reuse policy for this agent run.
    #[arg(long, default_value = "clean", value_parser = parse_agent_worktree_reuse_policy)]
    reuse: AgentWorktreeReusePolicy,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone)]
struct AgentRunFailureContext {
    repo: PathBuf,
    agent_id: String,
    provider_id: String,
    request_id: String,
}

impl AgentRunFailureContext {
    fn from_args(args: &RunAgentArgs) -> Self {
        Self {
            repo: args.repo.clone(),
            agent_id: args.agent_id.clone(),
            provider_id: args.provider.clone(),
            request_id: args
                .request_id
                .clone()
                .unwrap_or_else(|| agent::default_request_id(&args.agent_id)),
        }
    }

    fn into_report(self, error: String) -> AgentRunFailureReport {
        AgentRunFailureReport {
            success: false,
            status: "failed",
            repo: self.repo,
            agent_id: self.agent_id,
            provider_id: self.provider_id,
            request_id: self.request_id,
            error,
        }
    }
}

#[derive(Debug, Serialize)]
struct AgentRunFailureReport {
    success: bool,
    status: &'static str,
    repo: PathBuf,
    agent_id: String,
    provider_id: String,
    request_id: String,
    error: String,
}

#[derive(Debug, Args)]
struct AgentsCommand {
    #[command(subcommand)]
    command: AgentsSubcommand,
}

impl AgentsCommand {
    fn run(self) -> Result<()> {
        match self.command {
            AgentsSubcommand::List(args) => {
                let processes = AgentRegistry::query_list(
                    args.repo,
                    &AgentListFilter {
                        run_id: args.run_id,
                    },
                )?;
                print_agent_processes(&processes, args.json)
            }
            AgentsSubcommand::Stop(args) => {
                let registry = AgentRegistry::open(args.repo)?;
                let wait = Duration::from_secs(args.wait_seconds);
                let report = if args.all {
                    if args.selector.is_some() {
                        bail!("agents stop --all does not accept a selector");
                    }
                    let run_id = args
                        .run_id
                        .context("agents stop --all requires --run-id ID")?;
                    registry.stop_run(&run_id, wait)?
                } else {
                    if args.run_id.is_some() {
                        bail!("agents stop --run-id requires --all");
                    }
                    let selector = args
                        .selector
                        .context("agents stop requires a selector or --all --run-id ID")?;
                    registry.stop_selector(&selector, wait)?
                };
                print_agent_stop_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum AgentsSubcommand {
    /// List live registered agent processes without pruning their registries.
    List(ListAgentsArgs),
    /// Stop one unambiguous process, or every process in one explicitly selected run.
    Stop(StopAgentsArgs),
}

#[derive(Debug, Args)]
struct ListAgentsArgs {
    /// Repository whose agent registries should be inspected.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Include only processes belonging to this run id.
    #[arg(long)]
    run_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StopAgentsArgs {
    /// Run id, task/assignment id, or decimal PID. The selector must match exactly one process.
    selector: Option<String>,
    /// Stop every registered process in the run selected by --run-id.
    #[arg(long)]
    all: bool,
    /// Run id used with --all.
    #[arg(long)]
    run_id: Option<String>,
    /// Repository whose agent registries should be inspected.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Seconds to wait after SIGTERM before escalating to SIGKILL.
    #[arg(long, default_value_t = 3)]
    wait_seconds: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WorktreeCommand {
    #[command(subcommand)]
    command: WorktreeSubcommand,
}

impl WorktreeCommand {
    fn run(self) -> Result<()> {
        match self.command {
            WorktreeSubcommand::Create(args) => {
                let manager =
                    WorktreeManager::new(args.repo).with_relative_paths(args.relative_paths);
                let o2_default = args
                    .o2_launch_retention_defaults
                    .then(crate::worktree::o2_launch_worktree_retention_defaults);
                let retention = WorktreeRetentionPolicy {
                    max_age: args.gc_max_age_seconds.map(Duration::from_secs),
                    max_count: args
                        .gc_max_count
                        .or(o2_default.and_then(|policy| policy.max_count)),
                    max_total_bytes: args.gc_max_total_bytes,
                };
                // The cleanliness capability cannot cross a process boundary, so the
                // CLI derives it here: acquisition succeeds only when the primary
                // repository is observed clean through the bounded status boundary.
                let cleanliness = manager.acquire_repository_cleanliness().context(
                    "managed worktree creation requires a capability-bound repository \
                     cleanliness input",
                )?;
                let record = manager.create_with_repository_cleanliness_and_retention(
                    WorktreeCreateOptions {
                        agent_id: args.agent_id.clone(),
                        branch: args.branch,
                        base: args.base,
                        worktree_root: args.worktree_root.clone(),
                    },
                    retention,
                    &cleanliness,
                )?;
                if args.supersede_retry_predecessor {
                    let lifecycle = manager
                        .lifecycle(WorktreeLifecycleOptions {
                            apply: args.apply_retry_supersession,
                            retry_successor_agent_id: Some(record.name.clone()),
                            worktree_root: args.worktree_root,
                            ..WorktreeLifecycleOptions::default()
                        })
                        .with_context(|| {
                            format!(
                                "worktree '{}' was created, but retry supersession failed; do not blindly retry creation",
                                record.name
                            )
                        })?;
                    print_worktree_create_lifecycle_report(&record, &lifecycle, args.json)
                } else {
                    print_worktree_record(&record, args.json)
                }
            }
            WorktreeSubcommand::Guard(command) => match command.command {
                WorktreeGuardSubcommand::Install(args) => {
                    print_query_report(&install_primary_worktree_guard(args.repo)?, args.json)
                }
                WorktreeGuardSubcommand::Verify(args) => {
                    print_query_report(&verify_primary_worktree_guard(args.repo)?, args.json)
                }
                WorktreeGuardSubcommand::Uninstall(args) => {
                    print_query_report(&uninstall_primary_worktree_guard(args.repo)?, args.json)
                }
            },
            WorktreeSubcommand::Gc(args) => {
                let manager = WorktreeManager::new(args.repo);
                let machine_global_retention = match (
                    args.machine_global_config,
                    args.machine_global_worktree_root_id,
                    args.machine_global_correlation,
                ) {
                    (Some(config), Some(root_id), Some(correction_correlation_id)) => {
                        Some(MachineGlobalRetentionBinding {
                            config,
                            root_id,
                            owner: "mars-worktree-gc".to_string(),
                            correction_correlation_id,
                        })
                    }
                    (None, None, None) => None,
                    _ => bail!(
                        "--machine-global-config, --machine-global-worktree-root-id, and \
                         --machine-global-correlation must be supplied together"
                    ),
                };
                let report = manager.gc(WorktreeGcOptions {
                    worktree_root: args.worktree_root,
                    dry_run: args.dry_run,
                    remove_targets: !args.keep_targets,
                    targets_only: args.targets_only,
                    retention: WorktreeRetentionPolicy {
                        max_age: args.max_age_seconds.map(Duration::from_secs),
                        max_count: args.max_count,
                        max_total_bytes: args.max_total_bytes,
                    },
                    allowed_untracked_paths: args.allow_untracked_paths,
                    exclude_agent_id: None,
                    candidate_agent_ids: None,
                    merged_into_reference: None,
                    superseded_by_agent_id: std::collections::BTreeMap::new(),
                    machine_global_retention,
                })?;
                print_worktree_gc_report(&report, args.json)
            }
            WorktreeSubcommand::Sweep(args) => {
                let report = sweep_workspace_worktrees(WorktreeSweepOptions {
                    workspace: args.workspace,
                    apply: args.apply,
                    remove_targets: !args.keep_targets,
                    targets_only: args.targets_only,
                    retention: WorktreeRetentionPolicy {
                        max_age: args.max_age_seconds.map(Duration::from_secs),
                        max_count: args.max_count,
                        max_total_bytes: args.max_total_bytes,
                    },
                    allowed_untracked_paths: args.allow_untracked_paths,
                })?;
                print_worktree_sweep_report(&report, args.json)
            }
            WorktreeSubcommand::Lifecycle(args) => {
                let machine_global_retention = match (
                    args.machine_global_config,
                    args.machine_global_worktree_root_id,
                    args.machine_global_correlation,
                ) {
                    (Some(config), Some(root_id), Some(correction_correlation_id)) => {
                        Some(MachineGlobalRetentionBinding {
                            config,
                            root_id,
                            owner: "mars-worktree-lifecycle".to_string(),
                            correction_correlation_id,
                        })
                    }
                    (None, None, None) => None,
                    _ => bail!(
                        "--machine-global-config, --machine-global-worktree-root-id, and \
                         --machine-global-correlation must be supplied together"
                    ),
                };
                let mut options = if args.o2_launch_retention {
                    WorktreeLifecycleOptions::o2_launch_defaults()
                } else {
                    WorktreeLifecycleOptions::default()
                };
                options.apply = args.apply;
                options.auto_reap_merged = args.auto_reap_merged;
                options.merged_into_reference = args.trunk_ref;
                options.retry_successor_agent_id = args.retry_successor;
                options.startup_reconcile = args.startup_reconciliation;
                options.destructive_reconciliation = args.destructive_reconciliation;
                options.worktree_root = args.worktree_root;
                options.remove_targets = !args.keep_targets;
                options.allowed_untracked_paths = args.allow_untracked_paths;
                options.machine_global_retention = machine_global_retention;
                if let Some(max_age_seconds) = args.max_age_seconds {
                    options.worktree_retention.max_age = Some(Duration::from_secs(max_age_seconds));
                }
                if let Some(max_count) = args.max_count {
                    options.worktree_retention.max_count = Some(max_count);
                }
                if let Some(max_total_bytes) = args.max_total_bytes {
                    options.worktree_retention.max_total_bytes = Some(max_total_bytes);
                }
                if let Some(policy) = options.artifact_retention.as_mut() {
                    if let Some(keep) = args.artifact_keep {
                        policy.max_count = keep;
                    }
                    if let Some(max_age_seconds) = args.artifact_max_age_seconds {
                        policy.max_age = Some(Duration::from_secs(max_age_seconds));
                    }
                    if let Some(max_total_bytes) = args.artifact_max_total_bytes {
                        policy.max_total_bytes = Some(max_total_bytes);
                    }
                    if let Some(unfinalized_grace_seconds) = args.artifact_unfinalized_grace_seconds
                    {
                        policy.unfinalized_grace =
                            Some(Duration::from_secs(unfinalized_grace_seconds));
                    }
                    policy.reclaim_unverifiable = args.reclaim_unverifiable;
                    policy.external_writers_stopped = args.acknowledge_external_writers_stopped;
                }
                let report = WorktreeManager::new(args.repo).lifecycle(options)?;
                print_worktree_lifecycle_report(&report, args.json)
            }
            WorktreeSubcommand::Remove(args) => {
                let manager = WorktreeManager::new(args.repo);
                let record = manager.remove(&args.agent_id, args.force, args.delete_branch)?;
                print_worktree_record(&record, args.json)
            }
            WorktreeSubcommand::List(args) => {
                let manager = WorktreeManager::new(args.repo);
                let records = manager.query_list()?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&records)?);
                } else if records.is_empty() {
                    println!("No worktrees registered.");
                } else {
                    for record in records {
                        println!(
                            "{}\t{}\t{}",
                            record.name,
                            record.branch,
                            record.path.display()
                        );
                    }
                }
                Ok(())
            }
            WorktreeSubcommand::Pending(args) => {
                let manager = WorktreeManager::new(args.repo);
                let operations = manager.pending_operations()?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&operations)?);
                } else if operations.is_empty() {
                    println!("No pending worktree operations.");
                } else {
                    for operation in operations {
                        println!(
                            "{}\t{}\t{}\t{}\tforce={}",
                            operation.name,
                            operation.kind,
                            operation.phase,
                            operation.path.display(),
                            operation.force
                        );
                    }
                }
                Ok(())
            }
            WorktreeSubcommand::Diff(args) => {
                let claims = resolve_claims(&args.repo, &args.agent_id, args.claim)?;
                let candidate = merge::collect_agent_result(MergeCollectOptions {
                    repo: args.repo,
                    agent_id: args.agent_id,
                    claimed_paths: claims,
                    include_full_diff: args.full_diff,
                    diff_summary_char_limit: merge::DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
                    validations: Vec::new(),
                })?;
                print_merge_candidate(&candidate, args.json)
            }
        }
    }
}

#[derive(Debug, Args)]
struct SyncCommand {
    #[command(subcommand)]
    command: SyncSubcommand,
}

impl SyncCommand {
    fn run(self) -> Result<()> {
        match self.command {
            SyncSubcommand::Claim(args) => {
                let store = SyncStore::open(args.repo)?;
                let configured_thresholds = args.thresholds.configured_thresholds();
                let timing = args.timing.timing()?.unwrap_or_default();
                let outcome = match configured_thresholds {
                    Some(thresholds) => store.claim_paths_with_telemetry_thresholds_and_timing(
                        &args.agent_id,
                        args.paths,
                        thresholds,
                        timing,
                    )?,
                    None => store.claim_paths_with_timing(&args.agent_id, args.paths, timing)?,
                };
                print_claim_telemetry_outcome(&outcome, args.json)
            }
            SyncSubcommand::Release(args) => {
                let store = SyncStore::open(args.repo)?;
                let released = store.release(ClaimToken::from_u64(args.token))?;
                print_path_claim("Released", &released, args.json)
            }
            SyncSubcommand::ReleaseAgent(args) => {
                let store = SyncStore::open(args.repo)?;
                let released = store.release_by_agent(&args.agent_id)?;
                print_claims(&released, args.json, "No claims released.")
            }
            SyncSubcommand::Owner(args) => {
                let report = SyncStore::query_owner(args.repo, args.path)?;
                print_owner_report(&report, args.json)
            }
            SyncSubcommand::Status(args) => {
                let claims = SyncStore::query_status(args.repo)?;
                print_claim_statuses(&claims, args.json)
            }
            SyncSubcommand::Liveness(args) => {
                let claims = SyncStore::query_liveness(args.repo)?;
                print_claim_liveness(&claims, args.json)
            }
            SyncSubcommand::Heartbeat(args) => {
                let store = SyncStore::open(args.repo)?;
                let report = store.heartbeat(
                    ClaimToken::from_u64(args.token),
                    &args.agent_id,
                    args.timing.timing()?,
                )?;
                print_query_report(&report, args.json)
            }
            SyncSubcommand::Sweep(args) => {
                let store = SyncStore::open(args.repo)?;
                let report = store.sweep_stale()?;
                print_query_report(&report, args.json)
            }
            SyncSubcommand::Takeover(args) => {
                let store = SyncStore::open(args.repo)?;
                let report = store.takeover(
                    ClaimToken::from_u64(args.prior_token),
                    &args.agent_id,
                    args.timing.timing()?,
                )?;
                print_query_report(&report, args.json)
            }
            SyncSubcommand::TakeoverRemote(args) => {
                let predecessor = CoordinationOwnerIdentity::new(
                    &args.predecessor_run_identity,
                    &args.predecessor_activation_nonce,
                )
                .context("invalid predecessor remote owner identity")?;
                let paths = args
                    .paths
                    .iter()
                    .map(normalize_repo_relative_path)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .context("takeover-remote paths must be repository-relative")?;
                let store = SyncStore::open(args.repo)?;
                let outcome = store.takeover_remote(
                    predecessor,
                    &args.agent_id,
                    paths,
                    args.timing.timing()?,
                )?;
                print_claim_telemetry_outcome(&outcome, args.json)
            }
            SyncSubcommand::History(args) => {
                let history = SyncStore::query_history(args.repo)?;
                print_query_report(&history, args.json)
            }
            SyncSubcommand::Coordination(command) => command.run(),
        }
    }
}

#[derive(Debug, Args)]
struct SyncCoordinationCommand {
    #[command(subcommand)]
    command: SyncCoordinationSubcommand,
}

impl SyncCoordinationCommand {
    fn run(self) -> Result<()> {
        match self.command {
            SyncCoordinationSubcommand::Configure(args) => {
                let report = configure_remote_coordination(&args.repo, &args.config)?;
                print_query_report(&report, args.json)
            }
            SyncCoordinationSubcommand::Status(args) => {
                let report = remote_coordination_status(&args.repo)?;
                print_query_report(&report, args.json)
            }
            SyncCoordinationSubcommand::Observe(args) => {
                let report = remote_coordination_authority_observation(&args.repo)?;
                print_query_report(&report, args.json)
            }
            SyncCoordinationSubcommand::Disable(args) => {
                let report = disable_remote_coordination(&args.repo)?;
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum SyncCoordinationSubcommand {
    /// Validate and persist explicit remote GitHub CAS coordination selection.
    Configure(ConfigureRemoteCoordinationArgs),
    /// Report the authenticated remote coordination selection, if any.
    Status(RemoteCoordinationStatusArgs),
    /// Report trusted remote journal authority (active owners and timing); observation only.
    Observe(RemoteCoordinationStatusArgs),
    /// Clear an explicit remote coordination selection.
    Disable(RemoteCoordinationStatusArgs),
}

#[derive(Debug, Args)]
struct ConfigureRemoteCoordinationArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Repository-relative operator coordination config JSON.
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RemoteCoordinationStatusArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum SyncSubcommand {
    /// Record an exclusive claim for one or more repository-relative paths.
    Claim(ClaimSyncArgs),
    /// Release one claim by token.
    Release(ReleaseSyncArgs),
    /// Release every claim owned by an agent.
    ReleaseAgent(ReleaseAgentSyncArgs),
    /// Report the agent that currently owns a path.
    Owner(OwnerSyncArgs),
    /// List active path claims.
    Status(StatusSyncArgs),
    /// List bounded heartbeat and takeover state for active claims.
    Liveness(StatusSyncArgs),
    /// Refresh one exact-owner claim heartbeat.
    Heartbeat(HeartbeatSyncArgs),
    /// Mark stale claims takeover-eligible without releasing their paths.
    Sweep(SweepSyncArgs),
    /// Atomically replace one takeover-eligible claim with a successor.
    Takeover(TakeoverSyncArgs),
    /// Replace a stale remote owner using an explicitly observed predecessor identity.
    TakeoverRemote(TakeoverRemoteSyncArgs),
    /// List the bounded durable claim-supersession audit history.
    History(StatusSyncArgs),
    /// Configure explicit remote GitHub CAS coordination for sync claims.
    Coordination(SyncCoordinationCommand),
}

#[derive(Debug, Args)]
struct ClaimSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable agent id. Allowed characters: ASCII letters, digits, '.', '_' and '-'.
    agent_id: String,
    /// Repository-relative paths to claim.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[command(flatten)]
    thresholds: MegafileThresholdArgs,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Claim token to release.
    token: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseAgentSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable agent id whose claims should be released.
    agent_id: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct OwnerSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Repository-relative path to inspect.
    path: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args, Default)]
struct ClaimTimingArgs {
    /// Desired heartbeat interval in seconds. Must be paired with --stale-after-seconds.
    #[arg(long, requires = "stale_after_seconds")]
    heartbeat_interval_seconds: Option<u64>,
    /// Age in seconds at which a claim becomes stale. Must be paired with
    /// --heartbeat-interval-seconds.
    #[arg(long, requires = "heartbeat_interval_seconds")]
    stale_after_seconds: Option<u64>,
}

impl ClaimTimingArgs {
    fn timing(&self) -> Result<Option<ClaimTiming>> {
        match (self.heartbeat_interval_seconds, self.stale_after_seconds) {
            (None, None) => Ok(None),
            (Some(heartbeat), Some(stale)) => Ok(Some(ClaimTiming::new(heartbeat, stale)?)),
            _ => bail!("heartbeat interval and stale threshold must be configured together"),
        }
    }
}

#[derive(Debug, Args)]
struct HeartbeatSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Active claim token to refresh.
    token: u64,
    /// Exact stable agent id recorded on the claim.
    agent_id: String,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SweepSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct TakeoverSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact active predecessor token observed as takeover-eligible.
    prior_token: u64,
    /// Stable agent id for the successor claim.
    agent_id: String,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct TakeoverRemoteSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Observed predecessor coordination run identity (comparison input only).
    #[arg(long)]
    predecessor_run_identity: String,
    /// Observed predecessor activation nonce (comparison input only).
    #[arg(long)]
    predecessor_activation_nonce: String,
    /// Stable agent id for the successor claim / remote run identity.
    agent_id: String,
    /// Repository-relative scope paths that must exactly match the predecessor remote scopes.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalCommand {
    #[command(subcommand)]
    command: MachineGlobalSubcommand,
}

impl MachineGlobalCommand {
    fn run(self) -> Result<()> {
        match self.command {
            MachineGlobalSubcommand::Claim(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let targets = machine_global_declared_coordinates(&args.root_id, args.paths)?;
                let outcome = store.claim(&args.owner, &args.correlation, targets)?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
            MachineGlobalSubcommand::Release(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let released = store.release(&args.owner, args.token.clone())?;
                print_query_report(
                    &MachineGlobalReleaseReport {
                        owner: &args.owner,
                        released,
                    },
                    args.json,
                )
            }
            MachineGlobalSubcommand::Owner(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let target = DeclaredPathCoordinate::new(&args.root_id, &args.path)
                    .context("invalid machine-global owner coordinate")?;
                let claims = store.owner(&target)?;
                print_query_report(&MachineGlobalOwnerReport { target, claims }, args.json)
            }
            MachineGlobalSubcommand::Status(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                print_query_report(&store.status()?, args.json)
            }
            MachineGlobalSubcommand::Retention(command) => command.run(),
        }
    }
}

#[derive(Debug, Subcommand)]
enum MachineGlobalSubcommand {
    /// Claim one or more paths beneath one configured machine-global root.
    Claim(MachineGlobalClaimArgs),
    /// Release one machine-global claim by token.
    Release(MachineGlobalReleaseArgs),
    /// Report claims intersecting one configured machine-global path.
    Owner(MachineGlobalOwnerArgs),
    /// List privacy-safe machine-global claims and retention operations.
    Status(MachineGlobalStatusArgs),
    /// Quarantine, restore, or purge declared external directories.
    Retention(MachineGlobalRetentionCommand),
}

#[derive(Debug, Args)]
struct MachineGlobalClaimArgs {
    /// Stable owner id. Allowed characters: ASCII letters, digits, '.', '_' and '-'.
    owner: String,
    /// Reviewed root id from the explicit machine-global JSON config.
    #[arg(long)]
    root_id: String,
    /// Root-relative paths to claim. Absolute and non-canonical paths are rejected.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalReleaseArgs {
    /// Stable owner id recorded by the claim.
    owner: String,
    /// Claim token to release.
    token: MachineGlobalClaimToken,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalOwnerArgs {
    /// Reviewed root id from the explicit machine-global JSON config.
    #[arg(long)]
    root_id: String,
    /// Root-relative path to inspect.
    #[arg(long)]
    path: PathBuf,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalStatusArgs {
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalRetentionCommand {
    #[command(subcommand)]
    command: MachineGlobalRetentionSubcommand,
}

impl MachineGlobalRetentionCommand {
    fn run(self) -> Result<()> {
        match self.command {
            MachineGlobalRetentionSubcommand::Quarantine(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let targets = machine_global_destructive_targets(&args.root_id, args.paths)?;
                let outcome = store.quarantine(&args.owner, &args.correlation, targets)?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
            MachineGlobalRetentionSubcommand::Restore(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let outcome = store.restore(&args.owner, &args.correlation, args.operation_id)?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
            MachineGlobalRetentionSubcommand::Purge(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let outcome = store.purge(
                    &args.owner,
                    &args.correlation,
                    args.operation_id,
                    &args.token,
                )?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum MachineGlobalRetentionSubcommand {
    /// Atomically quarantine declared directories after a full target-set gate.
    Quarantine(MachineGlobalQuarantineArgs),
    /// Restore a quarantined operation before permanent purge.
    Restore(MachineGlobalRestoreArgs),
    /// Permanently remove a quarantined operation after its configured grace period.
    Purge(MachineGlobalPurgeArgs),
}

#[derive(Debug, Args)]
struct MachineGlobalQuarantineArgs {
    /// Stable destructive-operation owner id.
    owner: String,
    /// Reviewed root id from the explicit machine-global JSON config.
    #[arg(long)]
    root_id: String,
    /// Complete root-relative target set. Absolute values are refused through GateDenial.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalRestoreArgs {
    /// Stable destructive-operation owner id.
    owner: String,
    /// Retention operation to restore.
    operation_id: RetentionOperationId,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalPurgeArgs {
    /// Stable destructive-operation owner id.
    owner: String,
    /// Retention operation to purge.
    operation_id: RetentionOperationId,
    /// Secret bearer capability returned by the quarantine operation.
    #[arg(long)]
    token: RetentionOperationToken,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct MachineGlobalReleaseReport<'a> {
    owner: &'a str,
    released: bool,
}

#[derive(Debug, Serialize)]
struct MachineGlobalOwnerReport {
    target: DeclaredPathCoordinate,
    claims: Vec<MachineGlobalClaimSummary>,
}

fn machine_global_declared_coordinates(
    root_id: &str,
    paths: Vec<PathBuf>,
) -> Result<Vec<DeclaredPathCoordinate>> {
    paths
        .into_iter()
        .map(|path| {
            DeclaredPathCoordinate::new(root_id, &path).with_context(|| {
                format!(
                    "invalid machine-global coordinate {root_id}:{}",
                    path.display()
                )
            })
        })
        .collect()
}

fn machine_global_destructive_targets(
    root_id: &str,
    paths: Vec<PathBuf>,
) -> Result<Vec<DestructiveTargetInput>> {
    paths
        .into_iter()
        .map(|path| {
            if path.is_absolute() {
                Ok(DestructiveTargetInput::UndeclaredAbsolute(path))
            } else {
                DeclaredPathCoordinate::new(root_id, &path)
                    .map(DestructiveTargetInput::Declared)
                    .with_context(|| {
                        format!(
                            "invalid machine-global destructive target {root_id}:{}",
                            path.display()
                        )
                    })
            }
        })
        .collect()
}

fn print_machine_global_gate_outcome<T>(outcome: GateOutcome<T>, json: bool) -> Result<()>
where
    T: Serialize + std::fmt::Debug,
{
    match outcome {
        GateOutcome::Allowed(value) => print_query_report(&value, json),
        GateOutcome::Denied(denial) => {
            print_query_report(&denial, json)?;
            bail!("machine-global operation denied")
        }
    }
}

#[derive(Debug, Args)]
struct LiveCommand {
    #[command(subcommand)]
    command: LiveSubcommand,
}

impl LiveCommand {
    fn run(self) -> Result<()> {
        match self.command {
            LiveSubcommand::Status(args) => {
                let now = live_clock(args.now.as_deref())?;
                let report = live_claim::status(args.repo, &now)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Validate(args) => {
                let now = live_clock(args.now.as_deref())?;
                let report = live_claim::validate(args.repo, &now)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Apply(args) => {
                let report = live_claim::apply(args.repo, args.draft, &args.by)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Heartbeat(args) => {
                let report = live_claim::heartbeat(args.repo, &args.claim_id, &args.by)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::OverrideRelease(args) => {
                let report = live_claim::override_release(
                    args.repo,
                    &args.claim_id,
                    &args.by,
                    &args.reason,
                )?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Release(args) => {
                let report = live_claim::release(
                    args.repo,
                    &args.claim_id,
                    &args.by,
                    &args.status,
                    &args.reason,
                )?;
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum LiveSubcommand {
    /// List live claims and liveness state.
    Status(LiveStatusArgs),
    /// Validate live claim file fields.
    Validate(LiveValidateArgs),
    /// Atomically create a new claim from a fresh external Markdown draft.
    Apply(LiveApplyArgs),
    /// Refresh a claim heartbeat timestamp.
    Heartbeat(LiveHeartbeatArgs),
    /// Move a stale active claim to handoff by explicit override.
    OverrideRelease(LiveOverrideReleaseArgs),
    /// Let the exact owner release a claim as done or handoff.
    Release(LiveReleaseArgs),
}

#[derive(Debug, Args)]
struct LiveStatusArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Deterministic current timestamp for tests.
    #[arg(long)]
    now: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveValidateArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Deterministic current timestamp for tests.
    #[arg(long)]
    now: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveApplyArgs {
    /// Bounded no-follow Markdown draft outside the live claim board.
    draft: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact claim owner applying the draft.
    #[arg(long)]
    by: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveHeartbeatArgs {
    /// Claim id to refresh.
    claim_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Actor refreshing the claim.
    #[arg(long)]
    by: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveOverrideReleaseArgs {
    /// Claim id to move to handoff.
    claim_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Actor performing the override.
    #[arg(long)]
    by: String,
    /// Reason recorded in the audit log.
    #[arg(long)]
    reason: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveReleaseArgs {
    /// Claim id to release.
    claim_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact recorded owner releasing the claim.
    #[arg(long)]
    by: String,
    /// Terminal release status.
    #[arg(long, default_value = "done", value_parser = ["done", "handoff"])]
    status: String,
    /// Reason recorded in the bounded audit log.
    #[arg(long)]
    reason: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CoordCommand {
    #[command(subcommand)]
    command: CoordSubcommand,
}

impl CoordCommand {
    fn run(self) -> Result<()> {
        match self.command {
            CoordSubcommand::Preview(args) => {
                let json = args.json;
                let repo = args.repo.clone();
                let report = SemanticIntentStore::query_preview(repo, args.into_request())?;
                print_semantic_coordination_report(&report, json)
            }
            CoordSubcommand::Claim(args) => {
                let json = args.json;
                let store = SemanticIntentStore::open(&args.repo)?;
                let report = store.claim(args.into_request())?;
                print_semantic_coordination_report(&report, json)?;
                if report.has_blocking_conflicts {
                    bail!(
                        "semantic claim refused with {} blocking conflict(s)",
                        report.blocking_conflict_count
                    );
                }
                Ok(())
            }
            CoordSubcommand::Release(args) => {
                let store = SemanticIntentStore::open(args.repo)?;
                let released = store.release(SemanticIntentToken::from_u64(args.token))?;
                print_query_report(&released, args.json)
            }
            CoordSubcommand::ReleaseAgent(args) => {
                let store = SemanticIntentStore::open(args.repo)?;
                let released = store.release_by_agent(&args.agent_id)?;
                print_query_report(&released, args.json)
            }
            CoordSubcommand::Status(args) => {
                let intents = SemanticIntentStore::query_status(args.repo)?;
                print_query_report(&intents, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum CoordSubcommand {
    /// Preview semantic conflicts without persisting an intent.
    Preview(CoordIntentArgs),
    /// Claim a semantic intent if it has no blocking conflicts.
    Claim(CoordIntentArgs),
    /// Release one semantic intent by token.
    Release(ReleaseCoordArgs),
    /// Release every semantic intent owned by an agent.
    ReleaseAgent(ReleaseAgentCoordArgs),
    /// List active semantic intents.
    Status(StatusCoordArgs),
}

#[derive(Debug, Args)]
struct CoordIntentArgs {
    /// Stable agent id. Allowed characters: ASCII letters, digits, '.', '_' and '-'.
    agent_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Repository-relative path included in the semantic intent.
    #[arg(long = "path")]
    paths: Vec<PathBuf>,
    /// Rust symbol name, qualified path, or symbol id. Repeat for multiple symbols.
    #[arg(long = "symbol")]
    symbols: Vec<String>,
    /// Rust module path. Repeat for multiple modules.
    #[arg(long = "module")]
    modules: Vec<String>,
    /// Repository-relative task file summarized with the intent.
    #[arg(long = "task")]
    task_file: Option<PathBuf>,
    /// Note attached to the intent. Repeat for multiple notes.
    #[arg(long = "note")]
    notes: Vec<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

impl CoordIntentArgs {
    fn into_request(self) -> SemanticIntentRequest {
        SemanticIntentRequest {
            agent_id: self.agent_id,
            paths: self.paths,
            symbols: self.symbols,
            modules: self.modules,
            task_file: self.task_file,
            notes: self.notes,
        }
    }
}

#[derive(Debug, Args)]
struct ReleaseCoordArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Semantic intent token to release.
    token: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseAgentCoordArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable agent id whose semantic intents should be released.
    agent_id: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusCoordArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LlmCommand {
    #[command(subcommand)]
    command: LlmSubcommand,
}

impl LlmCommand {
    fn run(self) -> Result<()> {
        match self.command {
            LlmSubcommand::Providers(args) => {
                let providers = LlmProvidersReport {
                    providers: vec![LlmProviderInfo {
                        id: "fake".to_string(),
                        model: "deterministic-fake".to_string(),
                        kind: "local_fake".to_string(),
                        configured: true,
                        network_required: false,
                        notes:
                            "Deterministic test provider for prompt preview and agent run; no credentials or network required."
                                .to_string(),
                        capabilities: ProviderCapabilities::local_fake(),
                    }],
                    network_providers_required: false,
                    network_providers_configured: false,
                };
                print_query_report(&providers, args.json)
            }
            LlmSubcommand::PromptPreview(args) => {
                let json = args.json;
                let report = build_prompt_preview(args)?;
                print_query_report(&report, json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum LlmSubcommand {
    /// List configured provider boundaries without making network calls.
    Providers(LlmProvidersArgs),
    /// Render a provider-neutral prompt preview without calling a provider.
    PromptPreview(LlmPromptPreviewArgs),
}

#[derive(Debug, Args)]
struct LlmProvidersArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LlmPromptPreviewArgs {
    /// Task file to render into the prompt.
    task_file: PathBuf,
    /// Stable agent id for the prompt context.
    #[arg(long)]
    agent_id: String,
    /// Repository-relative path to include as a claimed path and excerpt.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct EvaluationCommand {
    #[command(subcommand)]
    command: EvaluationSubcommand,
}

impl EvaluationCommand {
    fn run(self, state_dir: Option<&Path>) -> Result<()> {
        match self.command {
            EvaluationSubcommand::Run(args) => run_evaluation_command(args),
            EvaluationSubcommand::Rescore(args) => run_evaluation_rescore_command(
                args.manifest,
                args.results,
                match args.family {
                    RescoreResultsFamily::Evaluation => StoredEvaluationResultsFamily::Evaluation,
                    RescoreResultsFamily::Experiment => StoredEvaluationResultsFamily::Experiment,
                },
                args.objective_profile,
                args.repo,
                args.json,
            ),
            EvaluationSubcommand::Experiment(args) => {
                run_evaluation_experiment_command(args, state_dir)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum EvaluationSubcommand {
    /// Generate deterministic fixture output for every manifest profile and repetition.
    Run(RunEvaluationArgs),
    /// Re-score validated stored results under a different named objective profile.
    Rescore(RescoreEvaluationArgs),
    /// Run the same goal/spec under multiple profiles through isolated Fake supervise.
    Experiment(RunExperimentArgs),
}

#[derive(Debug, Args)]
struct RunEvaluationArgs {
    /// Versioned evaluation manifest JSON.
    manifest: PathBuf,
    /// Hand-authored plan whose exact bytes are bound by the manifest.
    #[arg(long)]
    plan_file: PathBuf,
    /// Reserved source-repository path; unused by the current synthetic fixture runner.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Requested mode; the current runner supports deterministic-fake and refuses real-provider.
    #[arg(
        long,
        default_value = "deterministic-fake",
        value_parser = parse_evaluation_execution
    )]
    execution: crate::evaluation::EvaluationExecution,
    /// Acknowledge future real-provider execution; the current runner still refuses it.
    #[arg(long)]
    allow_real_provider: bool,
    /// Stable seed for deterministic fake evaluation fixtures.
    #[arg(
        long,
        default_value_t = crate::evaluation::COMMITTED_FIXTURE_FAKE_SEED
    )]
    fake_seed: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RescoreResultsFamily {
    /// Stored `EvaluationResults` schema v4 plus an `EvaluationManifest`.
    Evaluation,
    /// Stored `ExperimentResults` schema v2 plus an `ExperimentManifest`.
    Experiment,
}

#[derive(Debug, Args)]
struct RescoreEvaluationArgs {
    /// Versioned manifest matching the selected stored-result family.
    #[arg(value_name = "MANIFEST")]
    manifest: PathBuf,
    /// Validated stored evaluation results to re-score; the input is never overwritten.
    #[arg(long, value_name = "RESULTS")]
    results: PathBuf,
    /// Strict stored-result and manifest schema family.
    #[arg(long, value_enum)]
    family: RescoreResultsFamily,
    /// Named objective profile resolved from the repository override or built-ins.
    #[arg(long, value_name = "NAME")]
    objective_profile: String,
    /// Repository path used only to resolve the named objective profile.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunExperimentArgs {
    /// Versioned experiment manifest binding goal/spec, profiles, and repetitions.
    manifest: PathBuf,
    /// Validate manifest and caller-plan comparison bindings offline, without executing any cell.
    #[arg(long)]
    validate_only: bool,
    /// Owns retained artifacts with --execute-held-out; never the evaluated source repository.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Requested mode; deterministic-fake is the default. real-provider requires the full opt-in
    /// tuple.
    #[arg(
        long,
        default_value = "deterministic-fake",
        value_parser = parse_evaluation_execution
    )]
    execution: crate::evaluation::EvaluationExecution,
    /// Acknowledge real-provider execution; required with --execution real-provider and the rest of
    /// the tuple.
    #[arg(long)]
    allow_real_provider: bool,
    /// Explicitly execute declared local argv in contained candidate copies and retain bound
    /// observations.
    #[arg(long)]
    execute_held_out: bool,
    /// Evaluated Git repository for held-out baselines. Requires --execute-held-out and
    /// --base-commit.
    #[arg(long, value_name = "PATH")]
    source_repo: Option<PathBuf>,
    /// Full 40-character commit object name in --source-repo. Requires --execute-held-out and
    /// --source-repo.
    #[arg(long, value_name = "FULL_OID")]
    base_commit: Option<String>,
    /// Operator-owned supervisor plan outside the evaluated source repository. Required with
    /// real-provider.
    #[arg(long, value_name = "PATH")]
    provider_plan: Option<PathBuf>,
    /// Non-Fake runtime for real-provider held-out execution. Required with real-provider.
    #[arg(long, value_enum)]
    runtime: Option<supervise::SupervisorRuntime>,
    /// Explicit runtime executable. Required with real-provider; never inferred from --source-repo.
    #[arg(long, value_name = "PATH")]
    runtime_bin: Option<PathBuf>,
    /// Additional explicit runtime executable allowlist entries (`RUNTIME=ABSOLUTE_EXECUTABLE`).
    /// Real-provider only. Not a parent-runtime or plan-selection override.
    #[arg(
        long = "additional-runtime-bin",
        value_name = "RUNTIME=ABSOLUTE_EXECUTABLE",
        value_parser = parse_additional_runtime_bin
    )]
    additional_runtime_bin: Vec<crate::evaluation::HeldOutAdditionalRuntimeBinding>,
    /// Dated selection priors and capability evidence inside --source-repo. Real-provider only.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Exact reviewed machine-global config. Required with real-provider; never inferred from
    /// --source-repo.
    #[arg(long, value_name = "PATH")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed machine-global runtime root id. Required with real-provider; never inferred from
    /// --source-repo.
    #[arg(long)]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn parse_additional_runtime_bin(
    value: &str,
) -> std::result::Result<crate::evaluation::HeldOutAdditionalRuntimeBinding, String> {
    let Some((runtime_name, executable)) = value.split_once('=') else {
        return Err("expected RUNTIME=ABSOLUTE_EXECUTABLE".to_string());
    };
    if runtime_name.is_empty() {
        return Err("additional runtime must not be empty".to_string());
    }
    if executable.is_empty() {
        return Err("additional runtime executable must not be empty".to_string());
    }
    let runtime = supervise::SupervisorRuntime::from_str(runtime_name, false)
        .map_err(|_| format!("unknown additional runtime '{runtime_name}'"))?;
    Ok(crate::evaluation::HeldOutAdditionalRuntimeBinding {
        runtime,
        executable: PathBuf::from(executable),
    })
}

fn resolve_held_out_explicit_source_cli(
    execute_held_out: bool,
    source_repo: Option<PathBuf>,
    base_commit: Option<String>,
) -> Result<Option<crate::evaluation::HeldOutExplicitSourceBaseline>> {
    match (source_repo, base_commit) {
        (Some(source_repo), Some(base_commit)) => {
            if !execute_held_out {
                bail!("--source-repo and --base-commit are accepted only with --execute-held-out");
            }
            Ok(Some(crate::evaluation::HeldOutExplicitSourceBaseline {
                source_repo,
                base_commit,
            }))
        }
        (None, None) => Ok(None),
        _ => bail!("--source-repo and --base-commit must be provided together"),
    }
}

fn run_evaluation_experiment_command(
    args: RunExperimentArgs,
    state_dir: Option<&Path>,
) -> Result<()> {
    if args.validate_only {
        if args.execute_held_out
            || args.allow_real_provider
            || args.execution != crate::evaluation::EvaluationExecution::DeterministicFake
            || args.source_repo.is_some()
            || args.base_commit.is_some()
            || args.runtime.is_some()
            || args.runtime_bin.is_some()
            || !args.additional_runtime_bin.is_empty()
            || args.prior_data.is_some()
            || args.machine_global_config.is_some()
            || args.machine_global_runtime_root_id.is_some()
        {
            bail!("--validate-only refuses execution, source, runtime, prior-data and retention options");
        }
        let plan = args
            .provider_plan
            .as_deref()
            .context("--validate-only requires --provider-plan")?;
        let bytes = BoundedRegularReader::read_tree_no_follow(
            &args.manifest,
            MAX_EVALUATION_MANIFEST_BYTES,
        )?;
        let manifest = crate::evaluation::parse_observation_experiment_manifest(&bytes)?;
        let inputs = crate::evaluation::validate_held_out_comparison_inputs(&manifest, plan)?;
        return print_query_report(&inputs, args.json);
    }
    let held_out_explicit_source_baseline = resolve_held_out_explicit_source_cli(
        args.execute_held_out,
        args.source_repo.clone(),
        args.base_commit.clone(),
    )?;
    let real_provider =
        resolve_held_out_real_provider_cli(&args, held_out_explicit_source_baseline.as_ref())?;
    let manifest_bytes =
        BoundedRegularReader::read_tree_no_follow(&args.manifest, MAX_EVALUATION_MANIFEST_BYTES)
            .with_context(|| {
                format!(
                    "failed to read evaluation experiment manifest {}",
                    args.manifest.display()
                )
            })?;
    let manifest = if real_provider.is_some() {
        crate::evaluation::parse_observation_experiment_manifest(&manifest_bytes).with_context(
            || {
                format!(
                    "failed to parse evaluation observation manifest {}",
                    args.manifest.display()
                )
            },
        )?
    } else {
        crate::evaluation::parse_experiment_manifest(&manifest_bytes).with_context(|| {
            format!(
                "failed to parse evaluation experiment manifest {}",
                args.manifest.display()
            )
        })?
    };
    if let Some(request) = real_provider {
        let source_repo = request.source.source_repo.clone();
        let machine_global_config = request.machine_global_retention.config.clone();
        let results = crate::evaluation::run_held_out_real_provider_experiment_with_admission(
            &manifest,
            request,
            &args.repo,
            || {
                admit_evaluation_repository_state(
                    &args.repo,
                    Some(&source_repo),
                    Some(&machine_global_config),
                    state_dir,
                )
            },
        )?;
        return print_query_report(&results, args.json);
    }
    if args.execute_held_out {
        admit_evaluation_repository_state(
            &args.repo,
            held_out_explicit_source_baseline
                .as_ref()
                .map(|baseline| baseline.source_repo.as_path()),
            None,
            state_dir,
        )?;
        let results = crate::evaluation::run_experiment_with_held_out_and_source(
            &manifest,
            crate::evaluation::ExperimentRunRequest {
                execution: args.execution,
                allow_real_provider: args.allow_real_provider,
            },
            &args.repo,
            held_out_explicit_source_baseline.as_ref(),
        )?;
        return print_query_report(&results, args.json);
    }
    admit_evaluation_repository_state(&args.repo, None, None, state_dir)?;
    let results = crate::evaluation::run_fake_supervise_experiment(
        &manifest,
        crate::evaluation::ExperimentRunRequest {
            execution: args.execution,
            allow_real_provider: args.allow_real_provider,
        },
    )?;
    print_query_report(&results, args.json)
}

fn resolve_held_out_real_provider_cli(
    args: &RunExperimentArgs,
    explicit_source: Option<&crate::evaluation::HeldOutExplicitSourceBaseline>,
) -> Result<Option<crate::evaluation::HeldOutRealProviderExperimentRequest>> {
    if args.execution != crate::evaluation::EvaluationExecution::RealProvider {
        if args.provider_plan.is_some()
            || args.runtime.is_some()
            || args.runtime_bin.is_some()
            || !args.additional_runtime_bin.is_empty()
            || args.prior_data.is_some()
            || args.machine_global_config.is_some()
            || args.machine_global_runtime_root_id.is_some()
        {
            bail!(
                "provider plan, runtime, prior-data, and retention options require --execution real-provider"
            );
        }
        return Ok(None);
    }
    if !args.execute_held_out {
        bail!("real-provider held-out execution requires --execute-held-out and the complete opt-in tuple");
    }
    let Some(source) = explicit_source.cloned() else {
        bail!(
            "real-provider held-out execution requires --source-repo and --base-commit; refusing to infer evaluated source from --repo"
        );
    };
    let Some(provider_plan) = args.provider_plan.clone() else {
        bail!("real-provider held-out execution requires --provider-plan");
    };
    let Some(runtime) = args.runtime else {
        bail!("real-provider held-out execution requires --runtime");
    };
    let Some(runtime_bin) = args.runtime_bin.clone() else {
        bail!(
            "real-provider held-out execution requires --runtime-bin; refusing to infer the executable from the source repository"
        );
    };
    let (Some(machine_global_config), Some(machine_global_runtime_root_id)) = (
        args.machine_global_config.clone(),
        args.machine_global_runtime_root_id.clone(),
    ) else {
        bail!(
            "real-provider held-out execution requires --machine-global-config and --machine-global-runtime-root-id; refusing to infer retention roots from the source repository"
        );
    };
    Ok(Some(
        crate::evaluation::HeldOutRealProviderExperimentRequest {
            execution: args.execution,
            allow_real_provider: args.allow_real_provider,
            prior_data: args
                .prior_data
                .as_ref()
                .map(|path| {
                    crate::evaluation::HeldOutPriorDataInput::freeze(&source.source_repo, path)
                })
                .transpose()?,
            source,
            provider_plan,
            runtime,
            runtime_executable: runtime_bin,
            additional_runtime_executables: args.additional_runtime_bin.clone(),
            machine_global_retention: MachineGlobalRetentionBinding {
                config: machine_global_config,
                root_id: machine_global_runtime_root_id,
                owner: "mars-evaluation-experiment".to_string(),
                correction_correlation_id: "held-out-real-provider".to_string(),
            },
        },
    ))
}

#[derive(Debug, Args)]
struct EvalHarnessCommand {
    #[command(subcommand)]
    command: EvalHarnessSubcommand,
}

impl EvalHarnessCommand {
    fn run(self) -> Result<()> {
        match self.command {
            EvalHarnessSubcommand::Run(args) => run_eval_harness_command(args),
            EvalHarnessSubcommand::RunV2(args) => run_eval_harness_v2_from_args(args),
        }
    }
}

#[derive(Debug, Subcommand)]
enum EvalHarnessSubcommand {
    /// Complete each role in a mix through the local fake provider and record outcomes.
    ///
    /// Version 1 manifests run the v1 local-fake path. Version 2 manifests are
    /// routed to the #26 v2 operator path.
    Run(RunEvalHarnessArgs),
    /// Run the #26 eval-harness v2 local-fake operator path with machine-readable output.
    #[command(name = "run-v2")]
    RunV2(RunEvalHarnessArgs),
}

#[derive(Debug, Args)]
struct RunEvalHarnessArgs {
    /// Versioned eval-harness manifest JSON.
    manifest: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Deserialize)]
struct EvalHarnessManifestVersionProbe {
    version: u32,
}

fn eval_harness_manifest_version(bytes: &[u8]) -> Result<u32> {
    let probe = serde_json::from_slice::<EvalHarnessManifestVersionProbe>(bytes)
        .context("failed to parse eval harness manifest version")?;
    Ok(probe.version)
}

fn run_eval_harness_command(args: RunEvalHarnessArgs) -> Result<()> {
    let manifest_bytes = BoundedRegularReader::read_tree_no_follow(
        &args.manifest,
        crate::eval_harness::MAX_MANIFEST_BYTES,
    )
    .with_context(|| {
        format!(
            "failed to read eval harness manifest {}",
            args.manifest.display()
        )
    })?;
    match eval_harness_manifest_version(&manifest_bytes)? {
        crate::eval_harness::EVAL_HARNESS_MANIFEST_VERSION => {
            let manifest =
                crate::eval_harness::parse_manifest(&manifest_bytes).with_context(|| {
                    format!(
                        "failed to parse eval harness manifest {}",
                        args.manifest.display()
                    )
                })?;
            let results = crate::eval_harness::run_local_fake_harness(&manifest)?;
            print_query_report(&results, args.json)
        }
        crate::eval_harness::EVAL_HARNESS_MANIFEST_V2_VERSION => {
            run_eval_harness_v2_command(&args.manifest, &manifest_bytes, args.json)
        }
        found => bail!(
            "unsupported eval harness manifest version {found}; supported versions are {} and {}",
            crate::eval_harness::EVAL_HARNESS_MANIFEST_VERSION,
            crate::eval_harness::EVAL_HARNESS_MANIFEST_V2_VERSION
        ),
    }
}

fn run_eval_harness_v2_from_args(args: RunEvalHarnessArgs) -> Result<()> {
    let manifest_bytes = BoundedRegularReader::read_tree_no_follow(
        &args.manifest,
        crate::eval_harness::MAX_MANIFEST_BYTES,
    )
    .with_context(|| {
        format!(
            "failed to read eval harness v2 manifest {}",
            args.manifest.display()
        )
    })?;
    run_eval_harness_v2_command(&args.manifest, &manifest_bytes, args.json)
}

fn run_eval_harness_v2_command(path: &Path, manifest_bytes: &[u8], json: bool) -> Result<()> {
    let manifest = crate::eval_harness::parse_manifest_v2(manifest_bytes).with_context(|| {
        format!(
            "failed to parse eval harness v2 manifest {}",
            path.display()
        )
    })?;
    let results = execute_eval_harness_v2_operator_path(&manifest)?;
    print_query_report(&results, json)
}

/// Route the #26 v2 operator path through the comparable local-fake executor.
fn execute_eval_harness_v2_operator_path(
    manifest: &crate::eval_harness::EvalHarnessManifestV2,
) -> Result<Value> {
    let results =
        crate::eval_harness::execute_v2_local_fake(manifest).map_err(anyhow::Error::from)?;
    serde_json::to_value(results).context("failed to serialize eval-harness v2 result")
}

const SUPERVISE_SNIFF_RUNTIME_REQUIRED: &str =
    "supervise run has no loadable plan at sniff time; pass --runtime";
const SUPERVISE_REAUDIT_RUNTIME_REQUIRED: &str = "supervise re-audit requires --runtime";

/// Resolve the omitted `--runtime` default from a loadable supervisor plan.
///
/// A loaded assignment that omits `runtime` still defaults to Codex. Missing,
/// unparsable, `--from-goal`, and `--literal-goal` plans fail closed and require
/// an explicit `--runtime`. DecisionRef load errors stay DecisionRef errors.
fn sniff_supervise_runtime_from_plan(
    plan_file: &Path,
    repo: &Path,
) -> Result<supervise::SupervisorRuntime> {
    match supervise::load_supervisor_plan_file_in_repo(plan_file, repo) {
        Ok(plan) => Ok(plan
            .assignments
            .first()
            .and_then(|assignment| assignment.runtime)
            .unwrap_or(supervise::SupervisorRuntime::Codex)),
        Err(error) if decision_ref_error_in_chain(&error) => Err(error),
        Err(error) => Err(error.context(SUPERVISE_SNIFF_RUNTIME_REQUIRED)),
    }
}

fn decision_ref_error_in_chain(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<DecisionRefError>().is_some())
}

/// Add capacity alongside the existing registry commands without changing their
/// storage/verification semantics or their included implementation.
#[derive(Debug, Args)]
#[command(
    after_help = "Capacity is a read-only hint, never a reservation or placement authorization. Protected, busy, stale, uncertain or unqualified hosts advertise zero. Snapshot mode is offline inspection only. Pairing and rotation require prior out-of-band identity verification; verify checks supplied public metadata, not a network handshake."
)]
struct PeerCapacityCommand {
    #[arg(long, global = true, value_name = "PATH")]
    registry: Option<PathBuf>,
    #[arg(long, global = true, default_value = "local")]
    owner: String,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: PeerCapacitySubcommand,
}

#[derive(Debug, Subcommand)]
enum PeerCapacitySubcommand {
    /// Read local resources and fresh operator evidence; missing evidence means zero.
    Capacity(PeerCapacityArgs),
    #[command(flatten)]
    Registry(PeerSubcommand),
}

#[derive(Debug, Args)]
struct PeerCapacityArgs {
    /// Filesystem whose available space is sampled. No file is written.
    #[arg(long, default_value = ".", conflicts_with_all = ["snapshot", "ssh_target"])]
    disk_path: PathBuf,
    /// Explicit owner-private, host-bound activity and exact runtime/role evidence.
    #[arg(long, conflicts_with_all = ["snapshot", "ssh_target"])]
    evidence: Option<PathBuf>,
    /// Evaluate a captured snapshot offline; output is labelled snapshot, not authenticated.
    #[arg(long, conflicts_with = "ssh_target")]
    snapshot: Option<PathBuf>,
    /// Explicit paired/pinned target JSON. Requires --registry; never falls back locally.
    #[arg(long, value_name = "PATH")]
    ssh_target: Option<PathBuf>,
    /// Bound both advertisement lifetime and accepted observation age (1-300 seconds).
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
    ttl_secs: u64,
}

impl PeerCapacityCommand {
    fn run(self) -> Result<()> {
        let args = match self.command {
            PeerCapacitySubcommand::Capacity(args) => args,
            PeerCapacitySubcommand::Registry(command) => {
                return PeerCommand {
                    registry: self.registry,
                    owner: self.owner,
                    json: self.json,
                    command,
                }
                .run();
            }
        };
        use crate::peer_capacity::{self, PeerCapacityQueryInput};
        let result = (|| -> Result<()> {
            let input = PeerCapacityQueryInput {
                now_unix_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .context("capacity clock unavailable")?
                    .as_secs(),
                ttl_secs: args.ttl_secs,
            };
            let report = if let Some(path) = args.ssh_target {
                let registry = self
                    .registry
                    .context("remote capacity requires --registry; no ambient trust fallback")?;
                let store = crate::peer_registry::PeerRegistryStore::new(registry, &self.owner)?;
                let target = peer_capacity::read_capacity_json::<
                    peer_capacity::PairedSshCapacityTarget,
                >(&path)
                .map_err(|_| {
                    anyhow::anyhow!("invalid or unavailable bounded SSH capacity target")
                })?;
                peer_capacity::probe_paired_ssh_capacity(&store, &target, input).map_err(|_| {
                    anyhow::anyhow!("paired SSH capacity probe refused; no fallback was attempted")
                })?
            } else if let Some(path) = args.snapshot {
                let snapshot = peer_capacity::read_capacity_json::<
                    peer_capacity::PeerCapacitySnapshot,
                >(&path)
                .map_err(|_| anyhow::anyhow!("invalid or unavailable bounded capacity snapshot"))?;
                peer_capacity::CapacityReport::from_snapshot(snapshot, input)
            } else {
                peer_capacity::probe_local_capacity(
                    &args.disk_path,
                    args.evidence.as_deref(),
                    input,
                )
            };
            print_query_report(&report, self.json)
        })();
        if self.json && result.is_err() {
            eprintln!(
                "{}",
                serde_json::json!({"status":"refused", "code":"capacity_probe_refused", "reason":"capacity probe unavailable, invalid or untrusted; no fallback was attempted"})
            );
        }
        result
    }
}

#[cfg(test)]
mod peer_capacity_cli_tests {
    use super::*;

    #[test]
    fn capacity_routes_without_repository_or_pairing_for_local_probe() -> Result<()> {
        for binary in ["mars", "multi-agent-runtime-system"] {
            let routed = route_literal_instruction_args([binary, "peer", "capacity", "--json"]);
            let cli = Cli::try_parse_from(routed)?;
            gate_repository_state_selection(&cli.matches, None)?;
            assert!(matches!(
                cli.command,
                Command::Peer(PeerCapacityCommand {
                    command: PeerCapacitySubcommand::Capacity(_),
                    ..
                })
            ));
        }
        Ok(())
    }

    #[test]
    fn capacity_refuses_ambiguous_modes_and_unbounded_lifetimes() {
        for args in [
            vec!["--snapshot", "snapshot.json", "--ssh-target", "target.json"],
            vec!["--evidence", "evidence.json", "--snapshot", "snapshot.json"],
            vec!["--ttl-secs", "0"],
            vec!["--ttl-secs", "301"],
            vec!["--ssh-command", "ssh host"],
        ] {
            assert!(
                Cli::try_parse_from([vec!["mars", "peer", "capacity"], args].concat()).is_err()
            );
        }
    }
}

include!("cli/part2.rs");

mod steering_commands;
use steering_commands::SteerCommand;

#[cfg(test)]
fn expect_supervise_command(command: Command) -> SuperviseCommand {
    let Command::Supervise(supervise) = command else {
        panic!("expected supervise command");
    };
    *supervise
}

#[cfg(test)]
mod cli_integration_tests {
    use super::*;

    #[test]
    fn run_dry_run_routes_to_the_plan_parser() -> Result<()> {
        for prefix in [
            vec!["mars", "run"],
            vec!["mars", "--state-dir", "/srv/state", "run"],
            vec!["mars", "--state-dir=/srv/state", "run"],
        ] {
            let state_selected = prefix.len() > 2;
            let argv = prefix.into_iter().chain([
                "--dry-run",
                "--from-goal",
                "goal file.md",
                "--machine-global-config",
                "/srv/config.json",
            ]);
            let cli = Cli::try_parse_from(route_literal_instruction_args(argv))?;
            let Command::Plan(args) = cli.command else {
                panic!("dry run must use plan admission and dispatch");
            };
            assert_eq!(args.from_goal.as_deref(), Some(Path::new("goal file.md")));
            assert_eq!(
                cli.state_dir.as_deref(),
                state_selected.then_some(Path::new("/srv/state"))
            );
        }
        let argv = ["mars", "run", "--dry-run", "plan.json", "--runtime", "fake"];
        assert!(Cli::try_parse_from(route_literal_instruction_args(argv)).is_err());
        Ok(())
    }
    #[test]
    fn catalog_only_refresh_is_an_explicit_account_scoped_command() -> Result<()> {
        let parsed = Cli::try_parse_from(["mars", "refresh-codex-models", "--account-id", "work"])?;
        let Command::RefreshCodexModels(args) = parsed.command else {
            panic!("expected catalog-only refresh");
        };
        assert_eq!(args.account_id, "work");
        assert!(args.data_dir.is_none());
        assert_eq!(args.repo, Path::new("."));
        assert!(Cli::try_parse_from(["mars", "refresh-codex-models"]).is_err());
        assert!(Cli::try_parse_from([
            "mars",
            "refresh-codex-models",
            "--account-id",
            "work",
            "--model",
            "gpt-6.2-sol"
        ])
        .is_err());
        Ok(())
    }
    #[cfg(target_os = "linux")]
    use std::fs;

    #[cfg(target_os = "linux")]
    fn invoke_worker_journal_append(
        journal: &Path,
        identity: &crate::safe_state::FileIdentity,
        patch: &str,
        changed_path: &str,
    ) -> Result<()> {
        let args = vec![
            "mars".to_string(),
            "supervise".to_string(),
            "journal-append".to_string(),
            "--journal".to_string(),
            journal.to_str().unwrap().to_string(),
            "--device".to_string(),
            identity.device.to_string(),
            "--inode".to_string(),
            identity.file.to_string(),
            "--cwd".to_string(),
            journal
                .parent()
                .unwrap()
                .join("worktree")
                .to_str()
                .unwrap()
                .to_string(),
            "--start-timestamp".to_string(),
            "2026-09-30T00:00:00Z".to_string(),
            "--end-timestamp".to_string(),
            "2026-09-30T00:00:01Z".to_string(),
            "--changed-path".to_string(),
            changed_path.to_string(),
            "--observe-changes".to_string(),
            "--".to_string(),
            "apply_patch".to_string(),
            patch.to_string(),
        ];
        Cli::try_parse_from(args)?.run()
    }

    #[cfg(target_os = "linux")]
    fn precreated_journal(path: &Path) -> crate::safe_state::FileIdentity {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        let metadata = file.metadata().unwrap();
        git2::Repository::init(path.parent().unwrap().join("worktree")).unwrap();
        crate::safe_state::FileIdentity {
            device: metadata.dev(),
            file: metadata.ino(),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_preserves_quotes_backslashes_and_patch_newlines() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let patch = "*** Begin Patch\n*** Update File: src/duration.py\n@@\n-\"\"\"old\"\"\"\n+\"\"\"quoted \\\"text\\\" and \\path\"\"\"\n*** End Patch\n";
        fs::create_dir(root.join("worktree/src")).unwrap();
        fs::write(root.join("worktree/src/duration.py"), "first native edit").unwrap();
        invoke_worker_journal_append(&path, &identity, patch, "src/duration.py").unwrap();
        fs::write(root.join("worktree/src/duration.py"), "second native edit").unwrap();
        invoke_worker_journal_append(&path, &identity, patch, "src/duration.py").unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 2);
        assert_eq!(bytes.last(), Some(&b'\n'));
        for line in std::str::from_utf8(&bytes).unwrap().lines() {
            let record: supervise::WorkerExecutionJournalEntry =
                serde_json::from_str(line).unwrap();
            assert_eq!(record.command, vec!["apply_patch", patch]);
            assert_eq!(record.changed_paths, vec![PathBuf::from("src/duration.py")]);
            assert_eq!(record.cwd, root.join("worktree"));
            assert!(record.observation.is_some());
            assert_eq!(record.start_timestamp, "2026-09-30T00:00:00Z");
            assert_eq!(record.end_timestamp, "2026-09-30T00:00:01Z");
        }
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(
            (metadata.dev(), metadata.ino()),
            (identity.device, identity.file)
        );
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_executes_and_observes_without_changed_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let device = identity.device.to_string();
        let inode = identity.file.to_string();
        let cwd = root.join("worktree");
        Cli::try_parse_from([
            "mars",
            "supervise",
            "journal-append",
            "--journal",
            path.to_str().unwrap(),
            "--device",
            &device,
            "--inode",
            &inode,
            "--cwd",
            cwd.to_str().unwrap(),
            "--start-timestamp",
            "2026-10-16T00:00:00Z",
            "--end-timestamp",
            "2026-10-16T00:00:01Z",
            "--",
            "/bin/sh",
            "-c",
            "printf 'Hello from MARS\\n' > hello.txt",
        ])
        .unwrap()
        .run()
        .unwrap();
        let entries =
            supervise::parse_worker_execution_journal(&fs::read(&path).unwrap(), &path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].changed_paths, vec![PathBuf::from("hello.txt")]);
        assert_eq!(
            fs::read_to_string(cwd.join("hello.txt")).unwrap(),
            "Hello from MARS\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_duplicate_separator_rejects_before_launch_and_allows_correction(
    ) -> Result<()> {
        let _fallback =
            crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let device = identity.device.to_string();
        let inode = identity.file.to_string();
        let cwd = root.join("worktree");
        let prefix = vec![
            "mars",
            "supervise",
            "journal-append",
            "--journal",
            path.to_str().unwrap(),
            "--device",
            &device,
            "--inode",
            &inode,
            "--cwd",
            cwd.to_str().unwrap(),
            "--auto-timestamps",
        ];
        let mut baseline = prefix.clone();
        baseline.extend(["--observe-changes", "--", "true"]);
        Cli::try_parse_from(baseline)?.run()?;
        let bytes = fs::read(&path)?;
        let mut malformed = prefix.clone();
        malformed.extend([
            "--",
            "--",
            "bash",
            "-lc",
            "printf 'Hello from MARS\\n' >> README.md",
        ]);
        let error = Cli::try_parse_from(malformed)?.run().unwrap_err();
        assert!(error
            .to_string()
            .contains("WorkerJournalPrelaunchRejected: no command launched; journal unchanged"));
        assert!(error.to_string().contains("exactly one --"));
        assert_eq!(fs::read(&path)?, bytes);
        assert!(!cwd.join("README.md").exists());
        let mut corrected = prefix;
        corrected.extend([
            "--",
            "bash",
            "-lc",
            "printf 'Hello from MARS\\n' >> README.md",
        ]);
        Cli::try_parse_from(corrected)?.run()?;
        let records = supervise::parse_worker_execution_journal(&fs::read(&path)?, &path)?;
        assert_eq!(records.len(), 3);
        assert_eq!(
            records[1].command,
            ["bash", "-lc", "printf 'Hello from MARS\\n' >> README.md"]
        );
        assert_eq!(records[1].command, records[2].command);
        assert_eq!(records[2].changed_paths, [PathBuf::from("README.md")]);
        assert_eq!(records[2].cwd, cwd);
        assert_eq!(
            fs::read_to_string(cwd.join("README.md"))?,
            "Hello from MARS\n"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_auto_timestamps_bracket_execution_and_observe_native_edits() -> Result<()> {
        // Exercise the Linux syscall fallback used on this worker host too.
        let _fallback =
            crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let device = identity.device.to_string();
        let inode = identity.file.to_string();
        let cwd = root.join("worktree");
        let prefix = vec![
            "mars",
            "supervise",
            "journal-append",
            "--journal",
            path.to_str().unwrap(),
            "--device",
            &device,
            "--inode",
            &inode,
            "--cwd",
            cwd.to_str().unwrap(),
            "--auto-timestamps",
        ];
        let before = crate::orchestration_event::format_rfc3339_utc(std::time::SystemTime::now())?;
        let mut args = prefix.clone();
        args.extend([
            "--",
            "/bin/sh",
            "-c",
            "printf 'Hello from MARS\\n' > README.md",
        ]);
        Cli::try_parse_from(args)?.run()?;
        let after = crate::orchestration_event::format_rfc3339_utc(std::time::SystemTime::now())?;
        let entries = supervise::parse_worker_execution_journal(&fs::read(&path)?, &path)?;
        assert_eq!(entries.len(), 2);
        assert!(before <= entries[0].start_timestamp);
        assert_eq!(entries[0].start_timestamp, entries[0].end_timestamp);
        assert_eq!(entries[0].start_timestamp, entries[1].start_timestamp);
        assert!(entries[1].start_timestamp <= entries[1].end_timestamp);
        assert!(entries[1].end_timestamp <= after);
        assert_eq!(entries[1].changed_paths, [PathBuf::from("README.md")]);
        fs::write(cwd.join("README.md"), "Hello from MARS\nobserved edit\n")?;
        let mut args = prefix.clone();
        args.extend(["--observe-changes", "--", "true"]);
        Cli::try_parse_from(args)?.run()?;
        let entries = supervise::parse_worker_execution_journal(&fs::read(&path)?, &path)?;
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].changed_paths, [PathBuf::from("README.md")]);
        assert!(!entries[2].start_timestamp.is_empty());
        let mut conflicting = prefix;
        conflicting.extend(["--start-timestamp", "invented", "--", "true"]);
        assert!(Cli::try_parse_from(conflicting).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_enosys_executes_and_observes_attributed_edits() {
        use crate::safe_state::LinuxOpenat2Error;
        for statx_enosys in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let path = root.join("worker.jsonl");
            let identity = precreated_journal(&path);
            let cwd = root.join("worktree");
            let repo = git2::Repository::open(&cwd).unwrap();
            fs::write(cwd.join("README.md"), "original\n").unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new("README.md")).unwrap();
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let signature = git2::Signature::now("Fixture", "fixture@example.invalid").unwrap();
            repo.commit(Some("HEAD"), &signature, &signature, "fixture", &tree, &[])
                .unwrap();
            let mut error = LinuxOpenat2Error::force(libc::ENOSYS);
            if statx_enosys {
                error = error.with_statx_enosys();
            }
            let _error = error;
            let invoke = |observe: bool, command: &[&str]| -> Result<()> {
                let mut args = vec![
                    "mars".to_string(),
                    "supervise".into(),
                    "journal-append".into(),
                    "--journal".into(),
                    path.to_str().unwrap().into(),
                    "--device".into(),
                    identity.device.to_string(),
                    "--inode".into(),
                    identity.file.to_string(),
                    "--cwd".into(),
                    cwd.to_str().unwrap().into(),
                    "--start-timestamp".into(),
                    "2026-10-16T00:00:00Z".into(),
                    "--end-timestamp".into(),
                    "2026-10-16T00:00:01Z".into(),
                ];
                if observe {
                    args.push("--observe-changes".into());
                }
                args.push("--".into());
                args.extend(command.iter().map(|arg| (*arg).to_string()));
                Cli::try_parse_from(args)?.run()
            };
            let command = ["/bin/sh", "-c", "mkdir -p nested; printf 'Hello from MARS\\n' > nested/hello.txt; printf 'edited\\n' >> README.md; chmod +x nested/hello.txt"];
            invoke(false, &command).unwrap();
            fs::write(cwd.join("README.md"), "native edit\n").unwrap();
            let native = [
                "apply_patch",
                "native patch payload with \"quotes\" and \\paths\n",
            ];
            invoke(true, &native).unwrap();
            let entries =
                supervise::parse_worker_execution_journal(&fs::read(&path).unwrap(), &path)
                    .unwrap();
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[1].command, command);
            assert_eq!(
                entries[1].changed_paths,
                vec![
                    PathBuf::from("README.md"),
                    PathBuf::from("nested/hello.txt")
                ]
            );
            assert_eq!(entries[2].command, native);
            assert_eq!(entries[2].changed_paths, vec![PathBuf::from("README.md")]);
            let completed = serde_json::to_value(&entries[1]).unwrap();
            let observed = serde_json::to_value(&entries[2]).unwrap();
            assert_eq!(
                completed["observation"]["after"],
                observed["observation"]["before"]
            );
            assert_ne!(
                completed["observation"]["after"]["README.md"],
                observed["observation"]["after"]["README.md"]
            );
            assert_eq!(
                fs::read_to_string(cwd.join("nested/hello.txt")).unwrap(),
                "Hello from MARS\n"
            );

            // Refuse traversal declarations, journal aliases and observed symlinks.
            let bytes = fs::read(&path).unwrap();
            assert!(invoke_worker_journal_append(&path, &identity, "patch", "../escape").is_err());
            let alias = root.join("alias.jsonl");
            std::os::unix::fs::symlink(&path, &alias).unwrap();
            assert!(invoke_worker_journal_append(&alias, &identity, "patch", "README.md").is_err());
            let outside = root.join("outside");
            fs::write(&outside, "must not be read or changed").unwrap();
            fs::remove_file(cwd.join("README.md")).unwrap();
            std::os::unix::fs::symlink(&outside, cwd.join("README.md")).unwrap();
            assert!(invoke(true, &native).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(
                fs::read_to_string(outside).unwrap(),
                "must not be read or changed"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_refuses_wrong_missing_and_symlink_identity() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let other = root.join("other.jsonl");
        precreated_journal(&other);
        let patch = "*** Begin Patch\n*** Update File: p\n+x\n*** End Patch";
        assert!(invoke_worker_journal_append(&other, &identity, patch, "p").is_err());
        let missing = root.join("missing.jsonl");
        assert!(invoke_worker_journal_append(&missing, &identity, patch, "p").is_err());
        assert!(!missing.exists());
        let alias = root.join("alias.jsonl");
        symlink(&path, &alias).unwrap();
        assert!(invoke_worker_journal_append(&alias, &identity, patch, "p").is_err());
        let ancestor = root.join("alias-dir");
        symlink(&root, &ancestor).unwrap();
        assert!(invoke_worker_journal_append(
            &ancestor.join("worker.jsonl"),
            &identity,
            patch,
            "p"
        )
        .is_err());
        fs::hard_link(&path, root.join("hardlink.jsonl")).unwrap();
        assert!(invoke_worker_journal_append(&path, &identity, patch, "p").is_err());
        assert!(fs::read(&path).unwrap().is_empty());
        assert!(fs::read(&other).unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_preserves_validation_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("worker.jsonl");
        let identity = precreated_journal(&path);
        let error = invoke_worker_journal_append(&path, &identity, " \n ", "p").unwrap_err();
        assert!(error.to_string().contains("omitted the patch payload"));
        let error =
            invoke_worker_journal_append(&path, &identity, "patch", "../escape").unwrap_err();
        assert!(error.to_string().contains("invalid changed_paths"));
        assert!(fs::read(&path).unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_refuses_unsafe_mode_locked_file_and_capture_overflow() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("worker.jsonl");
        let identity = precreated_journal(&path);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(invoke_worker_journal_append(&path, &identity, "patch", "p").is_err());
        assert!(fs::read(&path).unwrap().is_empty());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let locked = fs::File::open(&path).unwrap();
        // SAFETY: the test owns a live descriptor and uses no pointer arguments.
        assert_eq!(
            unsafe { libc::flock(locked.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let error = invoke_worker_journal_append(&path, &identity, "patch", "p").unwrap_err();
        assert!(
            error.to_string().contains(
                "timed out after 30000 ms waiting for exclusive worker journal append lock"
            ),
            "{error:#}"
        );
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(fs::read(&path).unwrap().is_empty());
        drop(locked);
        let original = vec![b' '; 1024 * 1024];
        fs::write(&path, &original).unwrap();
        assert!(invoke_worker_journal_append(&path, &identity, "patch", "p").is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn held_out_provider_routing_preserves_legacy_fake_opt_in() {
        let parsed = Cli::try_parse_from([
            "mars",
            "evaluation",
            "experiment",
            "manifest.json",
            "--allow-real-provider",
        ])
        .expect("legacy arguments parse");
        let Command::Evaluation(EvaluationCommand {
            command: EvaluationSubcommand::Experiment(mut args),
        }) = parsed.command
        else {
            panic!("expected experiment");
        };
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect("bare legacy opt-in keeps Fake routing")
            .is_none());
        args.runtime = Some(supervise::SupervisorRuntime::Grok);
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("new provider options require explicit execution mode")
            .to_string()
            .contains("require --execution real-provider"));
        args.runtime = None;
        args.additional_runtime_bin = vec![crate::evaluation::HeldOutAdditionalRuntimeBinding {
            runtime: supervise::SupervisorRuntime::Grok,
            executable: PathBuf::from("/usr/bin/true"),
        }];
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("additional runtime bindings require explicit execution mode")
            .to_string()
            .contains("require --execution real-provider"));
        args.additional_runtime_bin.clear();
        args.prior_data = Some(PathBuf::from("priors.json"));
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("prior-data requires explicit execution mode")
            .to_string()
            .contains("require --execution real-provider"));
        args.prior_data = None;
        args.execution = crate::evaluation::EvaluationExecution::RealProvider;
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("real execution requires the complete tuple")
            .to_string()
            .contains("requires --execute-held-out"));
    }

    fn literal_default_config_with_roots(roots: &[(&str, &str)]) -> MachineGlobalConfig {
        MachineGlobalConfig {
            version: 1,
            state_root: PathBuf::from("/state"),
            repository_state_root: None,
            supervisor_worktree_root: None,
            roots: roots
                .iter()
                .map(
                    |(id, path)| crate::machine_global::DeclaredGlobalRootConfig {
                        id: (*id).to_string(),
                        path: PathBuf::from(path),
                        protected_paths: Vec::new(),
                        quarantine_grace_seconds: 60,
                    },
                )
                .collect(),
        }
    }

    #[test]
    fn literal_default_runtime_root_selector_accepts_one_descendant() {
        let config = literal_default_config_with_roots(&[
            ("elsewhere", "/srv/mars/runtime"),
            ("runtime", "/run/user/1000/mars/runtime"),
        ]);
        assert_eq!(
            select_literal_machine_global_runtime_root(&config, Path::new("/run/user/1000"))
                .expect("select the one reviewed descendant"),
            "runtime"
        );
    }

    #[test]
    fn literal_default_runtime_root_selector_refuses_outside_sibling_and_broad_ancestor() {
        for root in [
            "/srv/mars/runtime",
            "/run/user/1001/mars/runtime",
            "/run/user",
        ] {
            let config = literal_default_config_with_roots(&[("runtime", root)]);
            assert!(
                select_literal_machine_global_runtime_root(&config, Path::new("/run/user/1000"))
                    .is_err(),
                "must refuse {root}"
            );
        }
    }

    #[test]
    fn literal_default_runtime_root_selector_refuses_duplicate_and_overlapping_candidates() {
        for roots in [
            vec![
                ("runtime-a", "/run/user/1000/mars/runtime"),
                ("runtime-b", "/run/user/1000/mars/runtime"),
            ],
            vec![
                ("runtime-parent", "/run/user/1000/mars"),
                ("runtime-child", "/run/user/1000/mars/runtime"),
            ],
        ] {
            let config = literal_default_config_with_roots(&roots);
            assert!(
                select_literal_machine_global_runtime_root(&config, Path::new("/run/user/1000"))
                    .is_err(),
                "must refuse ambiguous roots {roots:?}"
            );
        }
    }

    fn resume_repair_args(argv: &[&str]) -> ResumeRepairInboxArgs {
        let parsed = Cli::try_parse_from(argv).expect("inbox resume-repair arguments should parse");
        let Command::Inbox(InboxCommand {
            command: InboxSubcommand::ResumeRepair(args),
        }) = parsed.command
        else {
            panic!("expected inbox resume-repair command");
        };
        args
    }

    #[test]
    fn inbox_resume_repair_parses_required_flags() {
        let args = resume_repair_args(&[
            "mars",
            "inbox",
            "resume-repair",
            "--run-id",
            "inbox-run-1",
            "--item-index",
            "2",
            "--grant",
            "/tmp/grant.json",
        ]);
        assert_eq!(args.run_id, "inbox-run-1");
        assert_eq!(args.item_index, 2);
        assert_eq!(args.grant_file, PathBuf::from("/tmp/grant.json"));
    }

    fn inbox_run_args(argv: &[&str]) -> RunInboxArgs {
        let parsed = Cli::try_parse_from(argv).expect("inbox run arguments should parse");
        let Command::Inbox(InboxCommand {
            command: InboxSubcommand::Run(args),
        }) = parsed.command
        else {
            panic!("expected inbox run command");
        };
        args
    }

    fn rescore_args(argv: &[&str]) -> RescoreEvaluationArgs {
        let parsed = Cli::try_parse_from(argv).expect("evaluation rescore arguments should parse");
        let Command::Evaluation(EvaluationCommand {
            command: EvaluationSubcommand::Rescore(args),
        }) = parsed.command
        else {
            panic!("expected evaluation rescore command");
        };
        args
    }

    #[test]
    fn inbox_run_rolling_quota_maps_default_and_explicit_windows() {
        let default_window = inbox_run_args(&[
            "mars",
            "inbox",
            "run",
            "--max-rolling-tokens",
            "42000",
            "--max-rolling-cost-usd",
            "12.5",
        ]);
        assert_eq!(
            default_window.rolling_budget.quota(),
            Some(inbox::InboxRollingBudgetQuota {
                max_tokens: Some(42_000),
                max_cost_usd: Some(12.5),
                window_seconds: inbox::DEFAULT_ROLLING_WINDOW_SECONDS,
            })
        );

        let explicit_window = inbox_run_args(&[
            "mars",
            "inbox",
            "run",
            "--max-rolling-cost-usd",
            "2.75",
            "--rolling-window-seconds",
            "3600",
        ]);
        assert_eq!(
            explicit_window.rolling_budget.quota(),
            Some(inbox::InboxRollingBudgetQuota {
                max_tokens: None,
                max_cost_usd: Some(2.75),
                window_seconds: 3_600,
            })
        );

        let window_only =
            inbox_run_args(&["mars", "inbox", "run", "--rolling-window-seconds", "3600"]);
        assert_eq!(window_only.rolling_budget.quota(), None);
    }

    #[test]
    fn inbox_run_rolling_quota_rejects_invalid_and_supervise_only_flags() {
        for argv in [
            vec!["mars", "inbox", "run", "--max-rolling-tokens", "0"],
            vec!["mars", "inbox", "run", "--max-rolling-cost-usd", "NaN"],
            vec!["mars", "inbox", "run", "--rolling-window-seconds", "0"],
            vec!["mars", "inbox", "run", "--max-tokens", "100"],
            vec!["mars", "inbox", "run", "--max-cost-usd", "1.0"],
            vec!["mars", "inbox", "run", "--max-duration-seconds", "60"],
        ] {
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "invalid or unrelated inbox budget flag must be rejected"
            );
        }
    }

    #[test]
    fn evaluation_rescore_parses_both_strict_result_families() {
        let evaluation = rescore_args(&[
            "mars",
            "evaluation",
            "rescore",
            "manifest.json",
            "--results",
            "results.json",
            "--family",
            "evaluation",
            "--objective-profile",
            "balanced-v1",
            "--repo",
            "repo",
            "--json",
        ]);
        assert_eq!(evaluation.manifest, PathBuf::from("manifest.json"));
        assert_eq!(evaluation.results, PathBuf::from("results.json"));
        assert_eq!(evaluation.family, RescoreResultsFamily::Evaluation);
        assert_eq!(evaluation.objective_profile, "balanced-v1");
        assert_eq!(evaluation.repo, PathBuf::from("repo"));
        assert!(evaluation.json);

        let experiment = rescore_args(&[
            "mars",
            "evaluation",
            "rescore",
            "experiment-manifest.json",
            "--results",
            "experiment-results.json",
            "--family",
            "experiment",
            "--objective-profile",
            "quality-first-v1",
        ]);
        assert_eq!(experiment.family, RescoreResultsFamily::Experiment);
        assert_eq!(experiment.repo, PathBuf::from("."));
        assert!(!experiment.json);
    }

    #[test]
    fn supervisor_plan_error_envelope_keeps_error_chain() {
        let error = anyhow::anyhow!("bounded-status rejects Git object alternates")
            .context("repository inventory failed");
        let envelope = supervise::supervisor_plan_error_envelope(&error);
        assert!(!envelope.success);
        assert_eq!(envelope.status, "error");
        assert!(envelope.error.contains("repository inventory failed"));
        assert!(envelope
            .causes
            .iter()
            .any(|cause| cause.contains("bounded-status rejects Git object alternates")));
        let value = serde_json::to_value(&envelope).expect("serialize envelope");
        assert_eq!(value["success"], false);
        assert_eq!(value["status"], "error");
        assert!(value["error"].as_str().is_some());
        assert!(value["causes"]
            .as_array()
            .is_some_and(|causes| !causes.is_empty()));
    }

    #[test]
    fn evaluation_rescore_requires_results_family_and_objective_profile() {
        for argv in [
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--family",
                "evaluation",
                "--objective-profile",
                "balanced-v1",
            ],
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--results",
                "results.json",
                "--objective-profile",
                "balanced-v1",
            ],
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--results",
                "results.json",
                "--family",
                "evaluation",
            ],
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--results",
                "results.json",
                "--family",
                "unknown",
                "--objective-profile",
                "balanced-v1",
            ],
        ] {
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "missing or invalid rescore arguments must be rejected"
            );
        }
    }

    fn supervise_run_args(argv: &[&str]) -> RunSuperviseArgs {
        let parsed = Cli::try_parse_from(argv).expect("supervise run arguments should parse");
        let supervise = expect_supervise_command(parsed.command);
        let SuperviseSubcommand::Run(args) = supervise.command else {
            panic!("expected supervise run command");
        };
        args
    }

    const LAUNCH_RETENTION: [&str; 4] = [
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ];

    #[test]
    fn supervise_shared_account_trust_is_explicit_for_plan_goal_and_literal_routes() {
        for source in [
            vec!["plan.json"],
            vec!["--from-goal", "goal.txt"],
            vec!["--literal-goal", "inspect parser"],
        ] {
            let mut argv = vec!["mars", "supervise", "run"];
            argv.extend(source);
            argv.extend(LAUNCH_RETENTION);
            assert!(supervise_run_args(&argv).shared_account_trust.is_none());
            argv.extend(["--shared-account-trust", "operator-trust.json"]);
            assert_eq!(
                supervise_run_args(&argv).shared_account_trust.as_deref(),
                Some(Path::new("operator-trust.json"))
            );
            argv.extend(["--shared-account-trust", "other.json"]);
            assert!(Cli::try_parse_from(argv).is_err());
        }
    }

    #[test]
    fn supervise_shared_account_trust_requires_a_file_argument() {
        let mut argv = vec!["mars", "supervise", "run", "plan.json"];
        argv.extend(LAUNCH_RETENTION);
        argv.push("--shared-account-trust");
        assert!(Cli::try_parse_from(argv).is_err());
    }

    #[test]
    fn supervise_grok47_acp_qualification_is_explicit_cli_only() {
        let mut argv = vec![
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--runtime",
            "codex",
            "--run-id",
            "qualification-01",
        ];
        argv.extend(LAUNCH_RETENTION);
        assert!(!supervise_run_args(&argv).qualify_grok47_acp);
        argv.push("--qualify-grok47-acp");
        assert!(supervise_run_args(&argv).qualify_grok47_acp);
        assert!(!supervise_run_args(&argv).qualify_deepseek_headless);
        argv.push("--qualify-deepseek-headless");
        assert!(Cli::try_parse_from(&argv).is_err());
    }

    #[test]
    fn supervise_deepseek_qualification_requires_explicit_top_level_intake() {
        let mut argv = vec![
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--runtime",
            "codex",
            "--run-id",
            "qualification-01",
        ];
        argv.extend(LAUNCH_RETENTION);
        assert!(!supervise_run_args(&argv).qualify_deepseek_headless);
        argv.push("--qualify-deepseek-headless");
        assert!(supervise_run_args(&argv).qualify_deepseek_headless);
        let no_run_id: Vec<_> = argv
            .iter()
            .copied()
            .filter(|arg| !matches!(*arg, "--run-id" | "qualification-01"))
            .collect();
        assert!(Cli::try_parse_from(no_run_id).is_err());
        let no_runtime: Vec<_> = argv
            .iter()
            .copied()
            .filter(|arg| !matches!(*arg, "--runtime" | "codex"))
            .collect();
        assert!(Cli::try_parse_from(no_runtime).is_err());
        for forbidden in [
            vec!["--parent-node", "parent"],
            vec!["--allow-primary-worktree"],
            vec!["--qualify-grok47-acp"],
        ] {
            let mut invalid = argv.clone();
            invalid.extend(forbidden);
            assert!(Cli::try_parse_from(invalid).is_err());
        }
    }

    #[test]
    fn supervise_run_parses_explicit_runtime_overrides_for_literal_and_goal_sources() {
        let literal = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "--literal-goal",
            "Update README.md",
            "--runtime",
            "fake",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(literal.runtime, Some(supervise::SupervisorRuntime::Fake));
        assert_eq!(literal.literal_goal.as_deref(), Some("Update README.md"));

        let from_goal = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "--from-goal",
            "goal.md",
            "--runtime",
            "grok",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(from_goal.runtime, Some(supervise::SupervisorRuntime::Grok));
        assert_eq!(from_goal.from_goal, Some(PathBuf::from("goal.md")));
    }

    #[test]
    fn supervise_run_parses_bounded_additional_runtime_bindings() {
        let args = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--runtime",
            "codex",
            "--runtime-bin",
            "/opt/codex",
            "--additional-runtime-bin",
            "grok=/opt/grok",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(args.additional_runtime_bin.len(), 1);
        assert_eq!(
            args.additional_runtime_bin[0].runtime,
            supervise::SupervisorRuntime::Grok
        );
        assert_eq!(
            args.additional_runtime_bin[0].executable,
            PathBuf::from("/opt/grok")
        );
        assert!(Cli::try_parse_from([
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--additional-runtime-bin",
            "unknown=/opt/agent",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ])
        .is_err());
    }

    #[test]
    fn supervise_role_category_override_defaults_to_automatic() {
        let supervise = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "plan.json",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(supervise.role_category_override.role_category, None);
    }

    #[test]
    fn supervise_role_category_override_parses_operator_values() {
        let supervise = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--role-category",
            "read_only_researcher",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(
            supervise.role_category_override.role_category,
            Some(OperatorRoleCategory::ReadOnlyResearcher)
        );
    }

    #[test]
    fn supervise_rejects_unknown_role_category() {
        let argv = [
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--role-category",
            "weak_model",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ];
        assert!(
            Cli::try_parse_from(argv).is_err(),
            "supervise must reject an unknown role category"
        );
    }

    #[test]
    fn operator_role_category_stamp_records_operator_override_and_keeps_automatic_default() {
        let mut plan = serde_json::json!({
            "assignments": [
                {
                    "id": "child-1",
                    "role": "child_orchestrator",
                    "worker_assignments": [
                        {"id": "worker-1", "role": "worker"}
                    ]
                }
            ]
        });
        stamp_operator_role_category_override(
            &mut plan,
            OperatorRoleCategory::ReadOnlyReviewAuditor,
        )
        .expect("stamp override");

        assert_eq!(
            plan["assignments"][0]["role_category"],
            "read_only_review_auditor"
        );
        assert_eq!(
            plan["assignments"][0]["selection_source"],
            OPERATOR_OVERRIDE_SELECTION_SOURCE
        );
        assert_eq!(
            plan["assignments"][0]["worker_assignments"][0]["role_category"],
            "read_only_review_auditor"
        );
        assert_eq!(
            plan["assignments"][0]["worker_assignments"][0]["selection_source"],
            "operator_override"
        );
        assert_eq!(
            serde_json::to_value(supervise::AssignmentSelectionSource::OperatorOverride)
                .expect("serialize selection source"),
            "operator_override"
        );
        assert_eq!(
            serde_json::to_value(supervise::AssignmentSelectionSource::Automatic)
                .expect("serialize automatic source"),
            "automatic"
        );
    }

    #[test]
    fn sync_coordination_configure_parses_repo_relative_config() {
        let parsed = Cli::try_parse_from([
            "mars",
            "sync",
            "coordination",
            "configure",
            "config/coordination.json",
            "--repo",
            ".",
            "--json",
        ])
        .expect("sync coordination configure should parse");
        let Command::Sync(SyncCommand {
            command:
                SyncSubcommand::Coordination(SyncCoordinationCommand {
                    command: SyncCoordinationSubcommand::Configure(args),
                }),
        }) = parsed.command
        else {
            panic!("expected sync coordination configure command");
        };
        assert_eq!(args.config, PathBuf::from("config/coordination.json"));
        assert!(args.json);
    }

    #[test]
    fn sync_coordination_observe_parses() {
        let parsed = Cli::try_parse_from([
            "mars",
            "sync",
            "coordination",
            "observe",
            "--repo",
            ".",
            "--json",
        ])
        .expect("sync coordination observe should parse");
        let Command::Sync(SyncCommand {
            command:
                SyncSubcommand::Coordination(SyncCoordinationCommand {
                    command: SyncCoordinationSubcommand::Observe(args),
                }),
        }) = parsed.command
        else {
            panic!("expected sync coordination observe command");
        };
        assert!(args.json);
    }

    #[test]
    fn sync_takeover_remote_parses() {
        let parsed = Cli::try_parse_from([
            "mars",
            "sync",
            "takeover-remote",
            "--predecessor-run-identity",
            "run-a",
            "--predecessor-activation-nonce",
            "nonce-a",
            "agent-b",
            "src/a.rs",
            "--json",
        ])
        .expect("sync takeover-remote should parse");
        let Command::Sync(SyncCommand {
            command: SyncSubcommand::TakeoverRemote(args),
        }) = parsed.command
        else {
            panic!("expected sync takeover-remote command");
        };
        assert_eq!(args.predecessor_run_identity, "run-a");
        assert_eq!(args.agent_id, "agent-b");
        assert_eq!(args.paths, vec![PathBuf::from("src/a.rs")]);
    }

    fn eval_harness_run_args(argv: &[&str]) -> RunEvalHarnessArgs {
        let parsed = Cli::try_parse_from(argv).expect("eval-harness arguments should parse");
        match parsed.command {
            Command::EvalHarness(EvalHarnessCommand {
                command: EvalHarnessSubcommand::Run(args) | EvalHarnessSubcommand::RunV2(args),
            }) => args,
            _ => panic!("expected eval-harness run command"),
        }
    }

    #[test]
    fn eval_harness_run_v2_subcommand_parses_manifest_and_json_flag() {
        let run = eval_harness_run_args(&[
            "mars",
            "eval-harness",
            "run-v2",
            "tests/fixtures/eval_harness/manifest-v2.json",
            "--json",
        ]);
        assert_eq!(
            run.manifest,
            PathBuf::from("tests/fixtures/eval_harness/manifest-v2.json")
        );
        assert!(run.json);

        let auto = eval_harness_run_args(&[
            "mars",
            "eval-harness",
            "run",
            "tests/fixtures/eval_harness/manifest-v2.json",
        ]);
        assert!(!auto.json);
    }

    #[test]
    fn eval_harness_v2_version_probe_distinguishes_v1_and_v2() {
        assert_eq!(
            eval_harness_manifest_version(br#"{"version":1,"experiment_id":"x"}"#).expect("v1"),
            1
        );
        assert_eq!(
            eval_harness_manifest_version(br#"{"version":2,"experiment_id":"x"}"#).expect("v2"),
            2
        );
        assert!(eval_harness_manifest_version(br#"{"experiment_id":"x"}"#).is_err());
    }
}

#[cfg(test)]
mod tests;
