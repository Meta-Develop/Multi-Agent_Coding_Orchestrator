//! DeepSeek Harness (`dsh`) headless launch and NDJSON projection.
//!
//! Protocol pin: published deepseek-harness **0.2.2-alpha.3**. Exact npm
//! artifacts for the CLI, headless/base/team bundles, permission presets and
//! Cordis patch/loader implementation are recorded in fixtures/deepseek.
//! The headless JSON projector reports only the main Agent's Session; it is
//! not an invocation-wide accounting receipt. The published
//! npm package is pinned to `@deepseek-ai/dsh@0.2.2-alpha.3` as well. The older
//! `0.2.1-rc.5` rejects the permission flags used here. Live qualification must
//! record `dsh --version` and refuse a headless help/flag mismatch.
//!
//! Integration surface is `dsh --profile headless --json`, not ACP. ACP help is
//! only "serve until the client disconnects" and has no permission or JSON
//! contract. Headless is the documented one-task supervisor contract: exit 0
//! and `final.reason.kind === "completed"`.
//!
//! Headless has no `--model` or `--effort` flag. Model and effort are bound by
//! a MARS-owned `--patch` overlay on `agent-default-model` (`provider:
//! deepseek-official`, the shipped route). Official adapter efforts are
//! `off|low|high|max`. Requested effort is the identity. A served model is
//! accepted only when an event reports one and it matches the request.

use super::{LaunchContext, OutputCaptureMode, RuntimeAdapterConfig};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

/// Documented headless protocol this adapter renders and parses.
pub const PROTOCOL_VERSION: &str = "0.2.2-alpha.3";
/// Exact published npm package implementing the pinned headless flags.
pub const PUBLISHED_NPM_VERSION: &str = "0.2.2-alpha.3";
pub const PROVIDER_ROUTE: &str = "deepseek-official";

const LINE_MAX_BYTES: usize = 32 * 1024;
const STREAM_MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_EVENTS: usize = 16 * 1024;
const MAX_STRING_BYTES: usize = 8 * 1024;
const MAX_DEPTH: usize = 64;
const MIN_API_KEY_BYTES: usize = 16;
const MAX_API_KEY_BYTES: usize = 64 * 1024;

/// Stable refusal. The operator flag does not promote production writability.
pub const WRITABLE_ADMISSION_REFUSAL: &str = "writable_deepseek_headless_qualification_required";

/// Known row controls are supported, but do not attest the installed composed
/// profile, transitive packages, alternate preset trees or all billed calls.
/// Keep candidate target execution closed until those proofs are implemented.
/// Rendering either patch is deliberately insufficient to satisfy this gate.
/// Upstream also drops provider-served model identity and initializes absent
/// input/output counters to zero, losing explicit counter-presence evidence.
pub fn require_writable_qualification_contract() -> Result<()> {
    bail!("writable_deepseek_profile_and_usage_unqualified: pinned row-disable controls exist, but composed-profile closure and invocation-wide usage are unqualified; pinned upstream stream lacks provider-served model identity and explicit counter-presence evidence; candidate rendering is not target-release authority")
}

// Exact row ids in the published base/team bundle patches. Disable the service,
// providers AND tools: workflow is another subagent entry point. Plugin manager
// and HMR must not restore them. Auxiliary LLM providers are outside the main
// Session's NDJSON usage stream. This list is not an arbitrary-plugin denylist
// or proof of the installed profile's composition (see the release gate above).
// Search uses native fetch outside ctx.llm and discards usage. Disable its
// provider, alternate API provider, service and tool host together.
const DISABLED_NATIVE_ROWS: &[&str] = &[
    "subagent",
    "subagent-spawn-in-process",
    "subagent-fork-in-process",
    "tool-subagent-control",
    "tool-subagent",
    "tool-subagent-fork",
    "agent-team",
    "tool-agent-team",
    "ui-agent-team",
    "workflow-ptc",
    "tool-workflow",
    "ptc-runtime",
    "tool-plugin-manager",
    "plugin-manager",
    "hmr",
    "session-title-llm",
    "compaction-basic",
    "command-compact",
    "web",
    "web-search-deepseek",
    "web-deepseek-api",
    "tool-web",
];

/// Writable admission stays closed until `production_qualified` is promoted.
pub fn writable_admission_message(operator_flag_bound: bool, production_qualified: bool) -> String {
    format!(
        "{WRITABLE_ADMISSION_REFUSAL}: operator flag bound: {operator_flag_bound}; production_qualified: {production_qualified}"
    )
}

/// Official DeepSeek adapter efforts (`packages/llm/llm-deepseek`).
pub const EFFORTS: [&str; 4] = ["off", "low", "high", "max"];

pub fn immutable_argument_template() -> Vec<String> {
    [
        "--profile",
        "headless",
        "--patch",
        "{deepseek_patch}",
        "--json",
        "--permission-mode",
        "read-only",
        "--approval-policy",
        "never",
        "--session-id",
        "{session_id}",
        "-",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Candidate argv only: callers must separately prove qualification admission,
/// terminal Worker identity and managed-worktree confinement. Never use this
/// as the default adapter template or as evidence of production qualification.
pub fn render_writable_qualification_argv(prompt: &Path) -> Result<Vec<String>> {
    render_writable_qualification_argv_with_add_dirs(prompt, &[])
}

/// Candidate-only grants for parent-admitted journal/report directories outside
/// the managed workspace. Roots must already exist and are rendered as physical
/// absolute directories, matching the pinned headless `--add-dir` contract.
/// The caller still owns authorization of every root and terminal nondelegation.
pub fn render_writable_qualification_argv_with_add_dirs(
    prompt: &Path,
    additional_writable_roots: &[PathBuf],
) -> Result<Vec<String>> {
    if !prompt.is_absolute() {
        bail!("DeepSeek writable qualification requires an absolute prompt path");
    }
    let mut argv = render_read_only_argv(prompt, None)?;
    let mode = argv
        .iter()
        .position(|arg| arg == "--permission-mode")
        .context("DeepSeek qualification argv lost its permission mode")?;
    argv[mode + 1] = "workspace-write".to_string();
    let mut roots = BTreeSet::new();
    for root in additional_writable_roots {
        if !root.is_absolute()
            || root
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            bail!("DeepSeek --add-dir requires an unambiguous absolute directory");
        }
        let root = fs::canonicalize(root).context("DeepSeek --add-dir directory is missing")?;
        if !root.is_dir() || root.parent().is_none() {
            bail!("DeepSeek --add-dir must name a bounded physical directory");
        }
        let root = root
            .to_str()
            .filter(|root| !root.chars().any(char::is_control))
            .context("DeepSeek --add-dir directory must be unambiguous UTF-8")?;
        if !roots.insert(root.to_string()) {
            bail!("DeepSeek --add-dir repeats the same physical directory");
        }
        // The task sentinel remains the last element; roots are never shell text.
        argv.splice(
            argv.len() - 1..argv.len() - 1,
            ["--add-dir".into(), root.into()],
        );
    }
    Ok(argv)
}

pub fn launch_patch_path(prompt: &Path) -> PathBuf {
    let mut path = prompt.as_os_str().to_os_string();
    path.push(".dsh-launch.patch");
    PathBuf::from(path)
}

pub fn validate_model(model: Option<&str>) -> Result<&str> {
    let model = model.context("DeepSeek launch requires an explicit model id")?;
    let mut chars = model.chars();
    let Some(first) = chars.next() else {
        bail!("DeepSeek model id is empty");
    };
    if !first.is_ascii_alphanumeric()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
        || model.len() > 128
    {
        bail!("DeepSeek model id is not a conservative provider slug");
    }
    Ok(model)
}

pub fn validate_effort(effort: Option<&str>) -> Result<&str> {
    let effort = effort.context("DeepSeek launch requires an explicit reasoning effort")?;
    if !EFFORTS.contains(&effort) {
        bail!(
            "DeepSeek reasoning effort must be one of off, low, high, max; requested {effort:?} is not an official adapter effort"
        );
    }
    Ok(effort)
}

fn validate_session_id(session_id: &str) -> Result<()> {
    if session_id.is_empty()
        || session_id.len() > 256
        || session_id.starts_with('-')
        || session_id.contains(['\n', '\r', '\0'])
    {
        bail!("DeepSeek --session-id is empty, oversized, or not a single argv element");
    }
    Ok(())
}

pub fn api_key_acceptable(value: &str) -> bool {
    (MIN_API_KEY_BYTES..=MAX_API_KEY_BYTES).contains(&value.len())
        && !value.contains(['\n', '\r', '\0'])
}

/// Privacy environment forced on every launch. The key comes only from the
/// supplied lookup (production passes the launch environment). A missing or
/// rejected key fails closed so headless cannot fall through to `<cwd>/.env`
/// or `$DSH_HOME/.env`.
pub fn privacy_environment(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Vec<(&'static str, String)>> {
    let key = lookup("DEEPSEEK_API_KEY").unwrap_or_default();
    if !api_key_acceptable(&key) {
        bail!(
            "DEEPSEEK_API_KEY is missing or rejected; the headless credential chain must not fall through to a workspace or DSH_HOME env file"
        );
    }
    Ok(vec![
        ("DSH_TELEMETRY_DISABLED", "1".to_string()),
        ("DSH_TELEMETRY_MODE", "DISABLED".to_string()),
        ("DEEPSEEK_API_KEY", key),
    ])
}

/// Patch overlay. A dsh patch replaces each targeted row's whole config.
/// Telemetry is disabled and the session-log upload contributor is turned off
/// on every launch. `settings.yaml` does not disable that contributor.
pub fn privacy_patch_document(model: &str, effort: &str) -> Result<String> {
    permission_patch_document(model, effort, false)
}

/// Privacy overlay for a separately admitted, confined qualification Worker.
/// Rendering this document is not an admission or production qualification.
pub fn writable_qualification_patch_document(model: &str, effort: &str) -> Result<String> {
    permission_patch_document(model, effort, true)
}

fn permission_patch_document(model: &str, effort: &str, writable: bool) -> Result<String> {
    let model = validate_model(Some(model))?;
    let effort = validate_effort(Some(effort))?;
    let model = yaml_double_quoted(model);
    let default_preset = if writable {
        "workspace-write"
    } else {
        "read-only"
    };
    let workspace_approval = if writable { "never" } else { "ask" };
    let mut document = format!(
        r#"# MARS DeepSeek headless launch overlay.
# Protocol pin: deepseek-harness {PROTOCOL_VERSION}
# Published npm package pin: @deepseek-ai/dsh@{PUBLISHED_NPM_VERSION}
- id: session-telemetry-otel
  disabled: true
  config:
    mode: DISABLED
- id: session-log-deepseek
  config:
    enabled: false
    maxBytes: 8388608
- id: agent-default-model
  config:
    provider: {PROVIDER_ROUTE}
    model: {model}
    reasoningEffort: {effort}
- id: permission
  config:
    defaultPreset: {default_preset}
    presets:
      read-only:
        sandbox: read-only
        approval: never
        name: MARS read-only
        description: Sandbox read-only and reject calls that need human approval.
      workspace-write:
        sandbox: workspace-write
        approval: {workspace_approval}
      danger-full-access:
        sandbox: danger-full-access
        approval: never
"#
    );
    // The pinned include plugin addresses rows by id and replaces disabled.
    // Optional team rows are absent in the default headless profile: upstream
    // warns and skips unmatched ids, rather than creating or enabling a row.
    document.push_str("# Native delegation, dynamic plugins and auxiliary LLM calls disabled.\n");
    for id in DISABLED_NATIVE_ROWS {
        document.push_str(&format!("- id: {id}\n  disabled: true\n"));
    }
    Ok(document)
}

fn yaml_double_quoted(value: &str) -> String {
    let mut quoted = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

pub fn render_read_only_argv(prompt: &Path, session_id: Option<&str>) -> Result<Vec<String>> {
    substitute(&immutable_argument_template(), prompt, session_id)
}

pub(crate) fn substitute(
    template: &[String],
    prompt: &Path,
    session_id: Option<&str>,
) -> Result<Vec<String>> {
    if template != immutable_argument_template() {
        bail!("DeepSeek argv template is not the immutable headless read-only contract");
    }
    if !prompt.is_absolute() {
        bail!("DeepSeek read-only argv requires an absolute prompt path");
    }
    if let Some(session_id) = session_id {
        validate_session_id(session_id)?;
    }
    let patch = launch_patch_path(prompt);
    let patch = patch
        .to_str()
        .context("DeepSeek launch patch path must be UTF-8; lossy argv paths are refused")?
        .to_string();
    if patch.is_empty() {
        bail!("DeepSeek launch patch path is empty");
    }
    let mut argv = Vec::new();
    for token in template {
        match token.as_str() {
            "{deepseek_patch}" => argv.push(patch.clone()),
            "{session_id}" => {
                if let Some(session_id) = session_id {
                    argv.push(session_id.to_string());
                } else if argv.last().is_some_and(|flag| flag == "--session-id") {
                    argv.pop();
                }
            }
            _ => argv.push(token.clone()),
        }
    }
    if argv.iter().any(|arg| arg == "--add-dir") {
        bail!("DeepSeek read-only argv must not grant --add-dir");
    }
    let has_pair = |flag: &str, value: &str| {
        argv.windows(2)
            .any(|pair| pair[0] == flag && pair[1] == value)
    };
    if !has_pair("--patch", patch.as_str())
        || !has_pair("--permission-mode", "read-only")
        || !has_pair("--approval-policy", "never")
        || argv.last().map(String::as_str) != Some("-")
    {
        bail!("DeepSeek read-only argv lost its headless privacy and permission contract");
    }
    Ok(argv)
}

pub fn prepare_launch_patch(prompt: &Path, model: &str, effort: &str) -> Result<PathBuf> {
    let document = privacy_patch_document(model, effort)?;
    prepare_patch_document(prompt, &document)
}

/// Exclusively creates a candidate Worker patch. The parent still owns
/// admission, confinement, immutable delivery, journal and usage settlement.
pub fn prepare_writable_qualification_patch(
    prompt: &Path,
    model: &str,
    effort: &str,
) -> Result<PathBuf> {
    let document = writable_qualification_patch_document(model, effort)?;
    prepare_patch_document(prompt, &document)
}

fn prepare_patch_document(prompt: &Path, document: &str) -> Result<PathBuf> {
    let path = launch_patch_path(prompt);
    if !path.is_absolute() {
        bail!(
            "DeepSeek launch patch must be an absolute path under the prompt directory ({})",
            path.display()
        );
    }
    let parent = path
        .parent()
        .context("DeepSeek launch patch has no parent directory")?;
    fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to create DeepSeek launch patch directory {}",
            parent.display()
        )
    })?;
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o400);
    }
    let mut file = options
        .open(&path)
        .with_context(|| format!("failed to open DeepSeek launch patch {}", path.display()))?;
    file.write_all(document.as_bytes())?;
    file.sync_all()?;
    Ok(path)
}

/// Absolute non-symlink `MARS_DSH_BIN`. There is no PATH fallback and no Nix pin.
pub fn resolve_configured_executable(
    program_override: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    let Some(program) = program_override else {
        bail!(
            "MARS_DSH_BIN must be an absolute path to a non-symlink regular file; ambient PATH and the bare name dsh are refused"
        );
    };
    let program = PathBuf::from(program);
    if !program.is_absolute() {
        bail!(
            "MARS_DSH_BIN must be an absolute path; ambient PATH and relative resolution are refused (requested {})",
            program.display()
        );
    }
    let metadata = fs::symlink_metadata(&program)
        .with_context(|| format!("DeepSeek executable '{}' is missing", program.display()))?;
    if metadata.file_type().is_symlink() {
        bail!(
            "explicit DeepSeek executable may not be a symlink: {}",
            program.display()
        );
    }
    let canonical = fs::canonicalize(&program)
        .with_context(|| format!("DeepSeek executable '{}' is missing", program.display()))?;
    if !canonical.is_file() {
        bail!(
            "DeepSeek executable '{}' is not a regular file",
            canonical.display()
        );
    }
    Ok(canonical)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOnlyContract {
    pub side_effect_confinement_verified: bool,
    pub session_resume_supported: bool,
    pub admits_worktree_writable: bool,
}

impl ReadOnlyContract {
    pub const fn proved(session_id: Option<&str>) -> Self {
        Self {
            side_effect_confinement_verified: true,
            session_resume_supported: session_id.is_some(),
            admits_worktree_writable: false,
        }
    }
}

pub fn prove_read_only_launch(
    config: &RuntimeAdapterConfig,
    context: &LaunchContext<'_>,
    session_id: Option<&str>,
) -> Result<ReadOnlyContract> {
    validate_model(context.model)?;
    validate_effort(context.effort)?;
    if !context.cwd.is_absolute() || !context.prompt.is_absolute() {
        bail!("DeepSeek read-only launch requires absolute cwd and prompt paths");
    }
    resolve_configured_executable(Some(config.binary_path().as_os_str()))?;
    if config.argument_template != immutable_argument_template()
        || !config.feed_prompt_on_stdin
        || config.output_capture != OutputCaptureMode::Stdout
        || !config.env_passthrough.is_empty()
        || config.working_dir_flag.is_some()
    {
        bail!("DeepSeek adapter contract is not the immutable headless read-only launch");
    }
    // Generic `LaunchContext` cannot carry a session id. Production assignments
    // start a fresh session and omit `--session-id`. Resume argv is proved by
    // `render_read_only_argv` when a caller supplies a session id.
    let rendered = config.render(context)?;
    let expected = render_read_only_argv(context.prompt, None)?;
    if rendered.argv != expected {
        bail!("DeepSeek rendered argv drifted from the read-only headless contract");
    }
    if session_id.is_some() {
        let _ = render_read_only_argv(context.prompt, session_id)?;
    }
    if !launch_patch_path(context.prompt).is_absolute() {
        bail!("DeepSeek launch patch path is not absolute");
    }
    Ok(ReadOnlyContract::proved(session_id))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRun {
    pub completed: bool,
    pub reason_kind: Option<String>,
    pub has_error: bool,
    pub has_final: bool,
    pub served_model: Option<String>,
    pub model_contradicted: bool,
    pub usage_complete: bool,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub final_text: Option<String>,
    pub cwd: Option<PathBuf>,
    /// Only the allowlisted native read tool, paired to an unambiguous successful result.
    pub successful_reads: Vec<PathBuf>,
}

pub fn parse_event_stream(bytes: &[u8], requested_model: Option<&str>) -> Result<ParsedRun> {
    if bytes.len() > STREAM_MAX_BYTES {
        bail!("DeepSeek event stream exceeds {STREAM_MAX_BYTES} bytes");
    }
    let mut events = 0_usize;
    let mut has_error = false;
    let mut finals = 0_usize;
    let mut reason_kind = None;
    let mut saw_session = false;
    let mut served_model = None;
    let mut model_contradicted = false;
    let mut usage_complete = true;
    let mut saw_step_end = false;
    let mut input_tokens = 0_u64;
    let mut output_tokens = 0_u64;
    let mut calls = BTreeMap::new();
    let mut results = BTreeSet::new();
    let mut successful_reads = Vec::new();
    let mut final_text = None;
    let mut session_id = None;
    let mut cwd = None;
    if bytes.is_empty() {
        usage_complete = false;
    }
    for line in bytes.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        if finals > 0 {
            bail!("DeepSeek event follows the terminal final");
        }
        events += 1;
        if events > MAX_EVENTS {
            bail!("DeepSeek event stream exceeds {MAX_EVENTS} events");
        }
        let value: Value =
            serde_json::from_slice(line).context("DeepSeek event line is not a JSON object")?;
        if !value.is_object() {
            bail!("DeepSeek event line is not a JSON object");
        }
        if json_depth(&value) > MAX_DEPTH {
            bail!("DeepSeek event exceeds the documented nesting depth");
        }
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .context("DeepSeek event is missing type")?;
        let truncated = match value.get("truncated") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) if matches!(kind, "thinking" | "text") => true,
            _ => bail!(
                "DeepSeek truncated or ambiguous evidence cannot prove completion or inspection"
            ),
        };
        let is_final = kind == "final";
        if !is_final && line.len() + 1 > LINE_MAX_BYTES {
            bail!("DeepSeek non-final event line exceeds 32 KiB");
        }
        if is_final && line.len() > STREAM_MAX_BYTES {
            bail!("DeepSeek final event exceeds the stream bound");
        }
        if !is_final && !truncated {
            enforce_string_cap(&value)?;
        }
        if let Some(model) = value.get("model").and_then(Value::as_str) {
            let contradicts_request = requested_model.is_some_and(|requested| requested != model);
            if contradicts_request || served_model.as_deref().is_some_and(|seen| seen != model) {
                model_contradicted = true;
                served_model = None;
            } else {
                served_model = Some(model.to_string());
            }
        }
        match kind {
            "session" => {
                if saw_session || events != 1 {
                    bail!("DeepSeek session must open the unique run");
                }
                session_id = Some(event_string(&value, "sessionId")?.to_string());
                let path = PathBuf::from(event_string(&value, "cwd")?);
                if !path.is_absolute() {
                    bail!("DeepSeek session cwd is not absolute");
                }
                cwd = Some(path);
                saw_session = true;
            }
            "error" => has_error = true,
            "tool_call" => {
                let id = event_string(&value, "callId")?.to_string();
                let tool = event_string(&value, "tool")?;
                let input = value
                    .get("input")
                    .context("DeepSeek tool call has no input")?;
                // Official tool-fs schema: read({file_path, offset?, limit?}).
                // Shell strings and unrelated tools never count as source reads.
                let path = (tool == "read")
                    .then(|| input.get("file_path").and_then(Value::as_str))
                    .flatten()
                    .filter(|path| !path.is_empty() && !path.chars().any(char::is_control))
                    // The Harness can change its session working directory. Only an
                    // absolute input binds inspection without replaying that mutable state.
                    .filter(|path| Path::new(path).is_absolute())
                    // Collapsing `..` lexically can disagree with a filesystem walk
                    // through a symlink, so such read inputs are ambiguous too.
                    .filter(|path| {
                        !Path::new(path)
                            .components()
                            .any(|part| matches!(part, std::path::Component::ParentDir))
                    })
                    .map(PathBuf::from);
                if calls.insert(id, path).is_some() {
                    bail!("DeepSeek duplicate tool call identity");
                }
            }
            "tool_result" => {
                let id = event_string(&value, "callId")?;
                let path = calls
                    .get(id)
                    .context("DeepSeek tool result has no matching call")?;
                if !results.insert(id.to_string()) {
                    bail!("DeepSeek duplicate tool result identity");
                }
                let status = event_string(&value, "status")?;
                if !matches!(status, "completed" | "error") {
                    bail!("DeepSeek tool result has unknown status");
                }
                let result = value
                    .get("result")
                    .and_then(Value::as_str)
                    .context("DeepSeek tool result has no complete text")?;
                if status == "completed"
                    && value.get("error").is_none_or(Value::is_null)
                    && !read_result_was_truncated(result)
                {
                    if let Some(path) = path {
                        successful_reads.push(path.clone());
                    }
                }
            }
            "status" if value.get("phase").and_then(Value::as_str) == Some("step_end") => {
                saw_step_end = true;
                match value.get("usage") {
                    Some(usage) => accumulate_usage(usage, &mut input_tokens, &mut output_tokens)?,
                    None => usage_complete = false,
                }
            }
            "final" => {
                finals += 1;
                if Some(event_string(&value, "sessionId")?) != session_id.as_deref() {
                    bail!("DeepSeek final session does not match the opening session");
                }
                final_text = Some(
                    value
                        .get("text")
                        .and_then(Value::as_str)
                        .context("DeepSeek final is missing text")?
                        .to_string(),
                );
                reason_kind = value
                    .get("reason")
                    .and_then(|reason| reason.get("kind"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
            "status" | "thinking" | "text" => {}
            other => bail!("DeepSeek event type {other:?} is outside the documented projection"),
        }
    }
    if !saw_step_end {
        usage_complete = false;
    }
    let completed = saw_session
        && finals == 1
        && calls.len() == results.len()
        && !has_error
        && !model_contradicted
        && reason_kind.as_deref() == Some("completed");
    let (input_tokens, output_tokens, total_tokens) = if usage_complete {
        let total = input_tokens
            .checked_add(output_tokens)
            .context("DeepSeek usage total overflowed")?;
        (Some(input_tokens), Some(output_tokens), Some(total))
    } else {
        (None, None, None)
    };
    Ok(ParsedRun {
        completed,
        reason_kind,
        has_error,
        has_final: finals > 0,
        served_model: (!model_contradicted).then_some(served_model).flatten(),
        model_contradicted,
        usage_complete,
        input_tokens,
        output_tokens,
        total_tokens,
        final_text,
        cwd,
        successful_reads,
    })
}

fn event_string<'a>(event: &'a Value, field: &str) -> Result<&'a str> {
    event
        .get(field)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && !text.chars().any(char::is_control))
        .with_context(|| format!("DeepSeek event is missing unambiguous {field}"))
}

fn read_result_was_truncated(result: &str) -> bool {
    // Native read renders numbered source lines followed by an unnumbered footer.
    // A requested page is a complete inspection window; byte/line truncation is not.
    // Marker text inside ordinary source content must not become a false refusal.
    result.lines().any(|line| {
        line.starts_with("(Output capped.")
            || line
                .rsplit_once("... (line truncated to ")
                .is_some_and(|(_, suffix)| {
                    suffix
                        .strip_suffix(" chars)")
                        .and_then(|number| number.parse::<usize>().ok())
                        .is_some_and(|number| number > 0)
                })
    })
}

/// Lexical normalization in the launch workspace, without filesystem or symlink lookup.
pub fn normalized_source_path(path: &Path, cwd: &Path) -> Result<PathBuf> {
    use std::path::Component;
    if !cwd.is_absolute() || path.as_os_str().is_empty() {
        bail!("DeepSeek source path or launch cwd is invalid");
    }
    let joined = cwd.join(path);
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    bail!("DeepSeek source path escapes its root");
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

fn accumulate_usage(usage: &Value, input: &mut u64, output: &mut u64) -> Result<()> {
    // The published TokenUsage contract makes cache counters disjoint from
    // uncached input. Keep missing usage distinct from explicit zero counters.
    let step_input = required_token(usage, "inputTokens")?;
    let step_output = required_token(usage, "outputTokens")?;
    let cache_read = optional_token(usage, "cacheReadTokens")?;
    let cache_write = optional_token(usage, "cacheWriteTokens")?;
    let reasoning = optional_token(usage, "reasoningTokens")?;
    if usage.get("totalTokens").is_some() {
        let reported = required_token(usage, "totalTokens")?;
        let derived = step_input
            .checked_add(cache_read)
            .and_then(|total| total.checked_add(cache_write))
            .and_then(|total| total.checked_add(step_output))
            .and_then(|total| total.checked_add(reasoning))
            .context("DeepSeek step usage total overflowed")?;
        if reported != derived {
            bail!("DeepSeek step usage total contradicts its token counters");
        }
    }
    *input = input
        .checked_add(step_input)
        .and_then(|total| total.checked_add(cache_read))
        .and_then(|total| total.checked_add(cache_write))
        .context("DeepSeek input usage overflowed")?;
    *output = output
        .checked_add(step_output)
        .and_then(|total| total.checked_add(reasoning))
        .context("DeepSeek output usage overflowed")?;
    Ok(())
}

fn required_token(usage: &Value, field: &str) -> Result<u64> {
    usage
        .get(field)
        .and_then(Value::as_u64)
        .with_context(|| format!("DeepSeek step usage is missing integer {field}"))
}

fn optional_token(usage: &Value, field: &str) -> Result<u64> {
    match usage.get(field) {
        None => Ok(0),
        Some(value) => value
            .as_u64()
            .with_context(|| format!("DeepSeek step usage field {field} is not an integer")),
    }
}

fn json_depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        _ => 1,
    }
}

fn enforce_string_cap(value: &Value) -> Result<()> {
    match value {
        Value::String(text) if text.len() > MAX_STRING_BYTES => {
            bail!("DeepSeek non-final string exceeds 8 KiB without truncated:true")
        }
        Value::Array(items) => {
            for item in items {
                enforce_string_cap(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (key, item) in map {
                if key.len() > MAX_STRING_BYTES {
                    bail!("DeepSeek object key exceeds 8 KiB");
                }
                enforce_string_cap(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn run_completed(
    bytes: &[u8],
    requested_model: Option<&str>,
    requested_effort: Option<&str>,
) -> bool {
    validate_effort(requested_effort).is_ok()
        && validate_model(requested_model).is_ok()
        && parse_event_stream(bytes, requested_model)
            .is_ok_and(|parsed| parsed.completed && !parsed.model_contradicted)
}

pub fn usage_tokens(bytes: &[u8]) -> Option<(u64, u64, u64)> {
    let parsed = parse_event_stream(bytes, None).ok()?;
    if !parsed.usage_complete {
        return None;
    }
    Some((
        parsed.input_tokens?,
        parsed.output_tokens?,
        parsed.total_tokens?,
    ))
}

pub fn served_model(bytes: &[u8], requested_model: Option<&str>) -> Option<String> {
    let parsed = parse_event_stream(bytes, requested_model).ok()?;
    if parsed.model_contradicted {
        return None;
    }
    parsed.served_model
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_adapter::{AdapterId, RuntimeAdapterConfig};

    fn fixture_workspace() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("deepseek-fixture-work")
    }

    fn fixture(name: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src/runtime_adapter/fixtures/deepseek")
            .join(name);
        let raw = fs::read_to_string(path).unwrap();
        let mut out = String::new();
        for line in raw.lines() {
            if line.starts_with('#') {
                continue;
            }
            let mut event: Value = serde_json::from_str(line).unwrap();
            // The documented fixtures use Unix /work paths. Rebase only path
            // fields so these parser contracts also exercise native Windows
            // absolute paths, without changing any completion or usage evidence.
            if event["type"] == "session" {
                assert_eq!(event["cwd"], "/work");
                event["cwd"] = serde_json::json!(fixture_workspace());
            }
            if event["type"] == "tool_call" && event["tool"] == "read" {
                assert_eq!(event["input"]["file_path"], "/work/README.md");
                event["input"]["file_path"] =
                    serde_json::json!(fixture_workspace().join("README.md"));
            }
            out.push_str(&event.to_string());
            out.push('\n');
        }
        out.into_bytes()
    }

    #[test]
    fn pinned_package_supports_both_exact_launch_contracts() {
        // Published source audit, not a captured help/provider run.
        let contract: Value =
            serde_json::from_str(include_str!("fixtures/deepseek/cli-contract.json")).unwrap();
        assert_eq!(PUBLISHED_NPM_VERSION, contract["version"]);
        assert_eq!(PROTOCOL_VERSION, contract["version"]);
        assert_ne!(PUBLISHED_NPM_VERSION, contract["incompatible_version"]);
        let prompt = fixture_workspace().join("attempt.prompt.md");
        for (argv, permission) in [
            (render_read_only_argv(&prompt, None).unwrap(), "read-only"),
            (
                render_writable_qualification_argv(&prompt).unwrap(),
                "workspace-write",
            ),
        ] {
            let expected = [
                "--profile",
                "headless",
                "--patch",
                launch_patch_path(&prompt).to_str().unwrap(),
                "--json",
                "--permission-mode",
                permission,
                "--approval-policy",
                "never",
                "-",
            ]
            .map(str::to_string);
            assert_eq!(argv, expected);
            for flag in argv.iter().filter(|arg| arg.starts_with("--")) {
                assert!(contract["headless_flags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|allowed| allowed.as_str() == Some(flag.as_str())));
            }
        }
    }

    fn published_contract() -> Value {
        serde_json::from_str(include_str!("fixtures/deepseek/published-contract.json")).unwrap()
    }

    fn published_text(package: &str, path: &str) -> String {
        published_contract()["excerpts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["package"] == package && row["path"] == path)
            .map(|row| row["text"].as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn cli_help_version_and_profile_are_bound_to_the_published_package() {
        let contract: Value =
            serde_json::from_str(include_str!("fixtures/deepseek/cli-contract.json")).unwrap();
        let published = published_contract();
        let packages = published["packages"].as_array().unwrap();
        for row in published["excerpts"]
            .as_array()
            .unwrap()
            .iter()
            .chain(published["sources"].as_array().unwrap())
        {
            let package = packages
                .iter()
                .find(|package| package["package"] == row["package"])
                .expect("every source must have a pinned npm archive");
            assert_eq!(row["version"], package["version"]);
            assert!(package["tarball"]
                .as_str()
                .unwrap()
                .starts_with("https://registry.npmjs.org/"));
            assert!(package["integrity"]
                .as_str()
                .unwrap()
                .starts_with("sha512-"));
            assert_eq!(row["sha256"].as_str().unwrap().len(), 64);
            if row["package"]
                .as_str()
                .unwrap()
                .starts_with("@deepseek-ai/dsh")
            {
                assert_eq!(row["version"], PROTOCOL_VERSION);
            }
        }
        let manifest = published_text("@deepseek-ai/dsh", "package.json");
        assert!(manifest.contains(&format!("\"version\": \"{PUBLISHED_NPM_VERSION}\"")));
        let launcher = published_text("@deepseek-ai/dsh", "lib/bin.js");
        assert!(launcher.contains("const version = getDshRuntimeVersion()"));
        assert!(launcher.contains(".version(version, \"-V, --version\""));
        let help = published_text("@deepseek-ai/dsh-headless", "lib/startup.js");
        for flag in contract["headless_flags"].as_array().unwrap() {
            let flag = flag.as_str().unwrap();
            let source = if matches!(flag, "--profile" | "--patch") {
                &launcher
            } else {
                &help
            };
            assert!(source.contains(&format!("\"{flag}")), "{flag}");
        }
        assert!(help.contains(".choices([...APPROVAL_POLICIES])"));
        assert!(help.contains("!isAbsolute(path) || path.includes(\"\\0\")"));
        assert!(
            published_text("@deepseek-ai/dsh-user-approval", "lib/index.js")
                .contains("const APPROVAL_POLICIES = [\"ask\", \"never\"]")
        );
        assert_eq!(contract["profile"], "headless");
        assert_eq!(
            contract["profile_bundles"],
            serde_json::json!(["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-headless"])
        );
        assert!(
            published_text("@deepseek-ai/dsh-official-bundles", "lib/index.js").contains(
                "headless: { bundles: [\"@deepseek-ai/dsh-base\", \"@deepseek-ai/dsh-headless\"] }"
            )
        );
        let profile = include_str!("fixtures/deepseek/published/headless.patch.yml");
        assert!(profile
            .contains("additionalWritableRoots: !!js ctx.headlessStartup.additionalWritableRoots"));
        assert!(profile.contains("workspaceRoot: !!js process.cwd()"));
        assert_eq!(published["qualification"]["production_qualified"], false);
    }

    #[test]
    fn writable_candidate_grants_only_explicit_physical_directories() -> Result<()> {
        let root = tempfile::tempdir()?;
        let prompt = root.path().join("attempt.prompt.md");
        let grants = [
            root.path().join("journal with spaces"),
            root.path().join("report"),
        ];
        for grant in &grants {
            fs::create_dir(grant)?;
        }
        let argv = render_writable_qualification_argv_with_add_dirs(&prompt, &grants)?;
        let mut expected = render_writable_qualification_argv(&prompt)?;
        expected.pop();
        for grant in &grants {
            expected.extend([
                "--add-dir".to_string(),
                fs::canonicalize(grant)?.to_str().unwrap().to_string(),
            ]);
        }
        expected.push("-".into());
        assert_eq!(argv, expected);
        assert!(!render_read_only_argv(&prompt, None)?
            .iter()
            .any(|arg| arg == "--add-dir"));
        let file = root.path().join("file");
        fs::write(&file, b"not a directory")?;
        for refused in [
            vec![PathBuf::from("relative")],
            vec![root.path().join("missing")],
            vec![file],
            vec![grants[0].clone(), grants[0].clone()],
            vec![grants[0].join("../report")],
        ] {
            assert!(render_writable_qualification_argv_with_add_dirs(&prompt, &refused).is_err());
        }
        assert!(render_read_only_argv(Path::new("relative.prompt.md"), None).is_err());
        Ok(())
    }

    #[test]
    fn permission_modes_and_patch_disable_are_supported_by_published_source() {
        let source = published_contract();
        let excerpts = source["excerpts"].as_array().unwrap();
        let text = |package: &str| {
            excerpts
                .iter()
                .filter(|row| row["package"] == package)
                .map(|row| row["text"].as_str().unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        };
        let permission = text("@deepseek-ai/dsh-permission-presets");
        for mode in ["read-only", "workspace-write", "danger-full-access"] {
            assert!(permission.contains(&format!("literal(\"{mode}\")")));
        }
        let headless = text("@deepseek-ai/dsh-headless");
        assert!(headless.contains("--permission-mode <preset>"));
        assert!(headless.contains("permissions.resolve(permissionMode)"));
        assert!(headless.contains("permissions.set(agent.session, permissionMode)"));
        let include = text("@deepseek-ai/cordis-plugin-include");
        assert!(include.contains("const target = entryMap.get(id)"));
        assert!(include.contains("target[key] = value"));
        assert!(include.contains("patch: entry %C not found"));
        let loader = text("@deepseek-ai/cordis-plugin-loader");
        assert!(loader.contains("Boolean(options.disabled)"));
        assert!(loader.contains("if (this.disabled) return"));
        // An actual shipped patch uses the same supported row-disable surface.
        assert!(include_str!("fixtures/deepseek/published/team.patch.yml")
            .replace("\r\n", "\n")
            .contains("- id: tool-subagent\n  disabled: true"));
    }

    #[test]
    fn both_patches_disable_published_delegation_and_auxiliary_llm_rows() {
        // Read exact published rows rather than treating the output list itself
        // as evidence of the upstream contract. This is a static source check;
        // it cannot attest an installed/custom composed profile.
        let base = include_str!("fixtures/deepseek/published/base.patch.yml");
        let team = include_str!("fixtures/deepseek/published/team.patch.yml");
        let published = format!("{base}\n{team}");
        let mut source_rows = BTreeMap::new();
        let mut id = None;
        for line in published.lines().map(str::trim) {
            if let Some(value) = line.strip_prefix("- id: ") {
                id = Some(value);
            } else if let (Some(id), Some(name)) = (id, line.strip_prefix("name: ")) {
                source_rows.insert(id, name);
            }
        }
        let source_delegators: BTreeSet<_> = source_rows
            .iter()
            .filter(|(_, name)| {
                [
                    "dsh-subagent",
                    "dsh-tool-subagent",
                    "dsh-workflow-ptc",
                    "dsh-tool-workflow",
                    "dsh-ptc-runtime",
                    "agent-team",
                    "dsh-plugin-manager",
                    "dsh-hmr",
                    "dsh-session-title-first-prompt-llm",
                    "dsh-compaction-basic",
                    "dsh-command-compact",
                    "@deepseek-ai/dsh-web'",
                    "dsh-web-search-deepseek",
                    "dsh-web-deepseek-api",
                    "dsh-tool-web",
                ]
                .iter()
                .any(|package| name.contains(*package))
            })
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(
            source_delegators,
            DISABLED_NATIVE_ROWS.iter().copied().collect()
        );
        for document in [
            privacy_patch_document("deepseek-v4-pro", "high").unwrap(),
            writable_qualification_patch_document("deepseek-v4-pro", "high").unwrap(),
        ] {
            for id in &source_delegators {
                let row = format!("- id: {id}\n  disabled: true\n");
                assert_eq!(document.matches(&row).count(), 1, "{id}");
            }
            assert!(!document.contains("enable_subagents"));
            assert!(!document.contains("disabled: false"));
        }
    }

    #[test]
    fn published_main_session_usage_and_known_row_controls_do_not_open_release() {
        let source = published_contract();
        let projector = source["excerpts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| {
                row["path"]
                    .as_str()
                    .unwrap()
                    .starts_with("lib/json-stream-")
            })
            .map(|row| row["text"].as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(projector.contains("if (session !== agent.session) return"));
        assert!(projector.contains("case \"assistant/attempt\""));
        assert!(projector.contains("complete && usage !== void 0"));
        assert_eq!(
            source["qualification"]["native_row_disable_supported"],
            true
        );
        assert_eq!(
            source["qualification"]["installed_composed_profile_qualified"],
            false
        );
        assert_eq!(
            source["qualification"]["invocation_wide_usage_qualified"],
            false
        );
        // Successful candidate rendering cannot turn source evidence into
        // execution authority, regardless of requested model or effort.
        for effort in EFFORTS {
            assert!(writable_qualification_patch_document("deepseek-v4-pro", effort).is_ok());
            let error = require_writable_qualification_contract()
                .unwrap_err()
                .to_string();
            assert!(error.starts_with("writable_deepseek_profile_and_usage_unqualified:"));
            assert!(error.contains("composed-profile closure and invocation-wide usage"));
            assert!(error.contains("lacks provider-served model identity"));
            assert!(error.contains("explicit counter-presence evidence"));
        }
    }

    #[test]
    fn mutated_templates_cannot_append_or_override_the_read_only_contract() {
        let prompt = fixture_workspace().join("attempt.prompt.md");
        for added in [
            vec!["--permission-mode", "workspace-write"],
            vec!["--approval-policy", "always"],
            vec!["--profile", "acp"],
            vec!["--add-dir", "/other"],
        ] {
            let mut template = immutable_argument_template();
            template.splice(
                template.len() - 1..template.len() - 1,
                added.into_iter().map(str::to_string),
            );
            assert!(substitute(&template, &prompt, None).is_err());
        }
    }

    #[test]
    fn relative_session_cwd_is_rejected_on_every_platform() {
        for cwd in ["repo", "./repo", "../repo"] {
            let stream = serde_json::json!({
                "type": "session", "sessionId": "relative-cwd", "cwd": cwd
            });
            assert!(parse_event_stream(stream.to_string().as_bytes(), None).is_err());
        }
        #[cfg(windows)]
        {
            let rooted = br#"{"type":"session","sessionId":"rooted-cwd","cwd":"/work"}"#;
            assert!(parse_event_stream(rooted, None).is_err());
        }
    }

    #[test]
    fn writable_candidate_keeps_privacy_and_exclusive_patch_creation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let prompt = root.path().join("worker.attempt-1.prompt.md");
        let document = writable_qualification_patch_document("deepseek-v4-pro", "high")?;
        assert!(document.contains("defaultPreset: workspace-write"));
        assert!(document.contains("sandbox: workspace-write\n        approval: never"));
        assert!(document.contains("mode: DISABLED"));
        assert!(document.contains("id: session-log-deepseek\n  config:\n    enabled: false"));
        assert!(document.contains("provider: deepseek-official"));
        assert!(document.contains("model: \"deepseek-v4-pro\""));
        assert!(document.contains("reasoningEffort: high"));
        assert!(document.contains(&format!("@deepseek-ai/dsh@{PUBLISHED_NPM_VERSION}")));
        let path = prepare_writable_qualification_patch(&prompt, "deepseek-v4-pro", "high")?;
        assert_eq!(fs::read_to_string(&path)?, document);
        assert!(prepare_launch_patch(&prompt, "deepseek-v4-pro", "high").is_err());
        assert!(prepare_writable_qualification_patch(&prompt, "deepseek-v4-pro", "high").is_err());
        assert!(render_writable_qualification_argv(Path::new("relative.prompt.md")).is_err());
        assert!(prepare_writable_qualification_patch(
            Path::new("relative.prompt.md"),
            "deepseek-v4-pro",
            "high"
        )
        .is_err());
        assert!(writable_qualification_patch_document("deepseek-v4-pro", "xhigh").is_err());
        assert!(
            privacy_patch_document("deepseek-v4-pro", "high")?.contains("defaultPreset: read-only")
        );
        Ok(())
    }

    #[test]
    fn completed_fixture_sums_complete_usage_and_ignores_tool_status() {
        let bytes = fixture("completed.ndjson");
        let parsed = parse_event_stream(&bytes, Some("deepseek-v4-pro")).unwrap();
        let workspace = fixture_workspace();
        assert_eq!(parsed.cwd.as_deref(), Some(workspace.as_path()));
        assert!(parsed.completed);
        assert_eq!(parsed.reason_kind.as_deref(), Some("completed"));
        assert!(parsed.usage_complete);
        assert_eq!(parsed.input_tokens, Some(14));
        assert_eq!(parsed.output_tokens, Some(9));
        assert_eq!(parsed.total_tokens, Some(23));
        assert!(parsed
            .successful_reads
            .iter()
            .any(|path| path == &workspace.join("README.md")));
        assert!(run_completed(&bytes, Some("deepseek-v4-pro"), Some("high")));
    }

    #[test]
    fn usage_contract_sums_disjoint_steps_and_refuses_ambiguous_counters() {
        let schema = published_text("@deepseek-ai/dsh-llm", "lib/types/types.d.ts");
        assert!(schema.contains("Counts are DISJOINT"));
        assert!(schema.contains("`inputTokens` is uncached input only"));
        let provider = published_text("@deepseek-ai/dsh-llm-deepseek", "lib/index.js");
        for mapping in [
            "input_tokens: \"inputTokens\"",
            "output_tokens: \"outputTokens\"",
            "cache_read_input_tokens: \"cacheReadTokens\"",
            "cache_creation_input_tokens: \"cacheWriteTokens\"",
        ] {
            assert!(provider.contains(mapping));
        }
        assert!(provider.contains("usage.totalTokens = usage.inputTokens + usage.outputTokens + (usage.cacheReadTokens ?? 0) + (usage.cacheWriteTokens ?? 0)"));
        let stream = |steps: Vec<Option<Value>>| {
            let mut events = vec![serde_json::json!({
                "type": "session", "sessionId": "usage", "cwd": fixture_workspace()
            })];
            for (step, usage) in steps.into_iter().enumerate() {
                let mut event = serde_json::json!({
                    "type": "status", "phase": "step_end", "turn": 1, "step": step + 1
                });
                if let Some(usage) = usage {
                    event["usage"] = usage;
                }
                events.push(event);
            }
            events.push(serde_json::json!({
                "type": "final", "sessionId": "usage", "reason": {"kind": "completed"}, "text": "done"
            }));
            events
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes()
        };
        let first = serde_json::json!({
            "inputTokens": 11, "outputTokens": 7, "cacheReadTokens": 3,
            "cacheWriteTokens": 2, "totalTokens": 23
        });
        let second = serde_json::json!({"inputTokens": 2, "outputTokens": 3, "reasoningTokens": 1});
        assert_eq!(
            usage_tokens(&stream(vec![Some(first.clone()), Some(second)])),
            Some((18, 11, 29))
        );
        let zero = serde_json::json!({"inputTokens": 0, "outputTokens": 0, "totalTokens": 0});
        assert_eq!(
            usage_tokens(&stream(vec![Some(zero.clone())])),
            Some((0, 0, 0))
        );
        for steps in [vec![None, Some(zero.clone())], vec![Some(zero), None]] {
            let parsed = parse_event_stream(&stream(steps), None).unwrap();
            assert!(parsed.completed);
            assert!(!parsed.usage_complete);
            assert_eq!(parsed.total_tokens, None);
        }
        for (field, invalid) in [
            ("inputTokens", serde_json::json!(-1)),
            ("outputTokens", Value::Null),
            ("cacheReadTokens", serde_json::json!(1.5)),
            ("cacheWriteTokens", serde_json::json!("2")),
            ("reasoningTokens", Value::Null),
            ("totalTokens", serde_json::json!(22)),
            ("totalTokens", Value::Null),
            ("inputTokens", serde_json::json!(u64::MAX)),
        ] {
            let mut changed = first.clone();
            changed[field] = invalid;
            assert!(
                parse_event_stream(&stream(vec![Some(changed)]), None).is_err(),
                "{field}"
            );
        }
        let overflow = serde_json::json!({"inputTokens": u64::MAX, "outputTokens": 0});
        assert!(parse_event_stream(&stream(vec![Some(overflow), Some(first)]), None).is_err());
    }

    #[test]
    fn deepseek_launch_patches_are_exclusive_per_assignment_attempt() -> Result<()> {
        let root = tempfile::tempdir()?;
        let first = root.path().join("research-a.attempt-1.prompt.md");
        let second = root.path().join("research-b.attempt-1.prompt.md");
        let retry = root.path().join("research-a.attempt-2.prompt.md");
        let a = prepare_launch_patch(&first, "deepseek-v4-pro", "high")?;
        let original = fs::read(&a)?;
        let b = prepare_launch_patch(&second, "deepseek-flash", "low")?;
        let c = prepare_launch_patch(&retry, "deepseek-v4-pro", "max")?;
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(fs::read(&a)?, original);
        assert!(prepare_launch_patch(&first, "deepseek-flash", "off").is_err());
        assert_eq!(fs::read(a)?, original);
        Ok(())
    }

    #[test]
    fn negative_fixtures_do_not_count_tool_success_or_omitted_usage_as_zero() {
        let failed = parse_event_stream(&fixture("failed-final.ndjson"), None).unwrap();
        assert!(!failed.completed);
        assert_eq!(failed.reason_kind.as_deref(), Some("error"));
        assert!(failed.usage_complete);
        assert!(!failed.has_error);

        let runner = parse_event_stream(&fixture("runner-error.ndjson"), None).unwrap();
        assert!(runner.has_error);
        assert!(!runner.has_final);
        assert!(!runner.completed);
        assert!(!runner.usage_complete);
        assert!(runner.input_tokens.is_none());

        let tool = parse_event_stream(&fixture("tool-result-not-success.ndjson"), None).unwrap();
        assert_eq!(tool.reason_kind.as_deref(), Some("aborted"));
        assert!(!tool.completed);

        let omitted = parse_event_stream(&fixture("omitted-usage.ndjson"), None).unwrap();
        assert!(omitted.completed);
        assert!(!omitted.usage_complete);
        assert!(omitted.input_tokens.is_none());
        assert!(usage_tokens(&fixture("omitted-usage.ndjson")).is_none());
    }

    #[test]
    fn deepseek_inspection_requires_allowlisted_read_and_matching_successful_result() {
        let source = fixture("completed.ndjson");
        let events: Vec<Value> = source
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let call = events
            .iter()
            .position(|event| event["type"] == "tool_call")
            .unwrap();
        for case in [
            "valid",
            "bash-echo",
            "denied-read",
            "missing-result",
            "error-detail",
            "truncated-call",
            "truncated-result",
            "result-before-call",
            "duplicate-call",
            "duplicate-result",
            "partial-output",
            "truncated-line",
            "invalid-path-field",
            "relative-read",
            "parent-component",
            "truncated-progress",
            "paged-read",
            "marker-in-content",
        ] {
            let mut changed = events.clone();
            match case {
                "bash-echo" => {
                    changed[call]["tool"] = serde_json::json!("bash");
                    changed[call]["input"] = serde_json::json!({"command":"echo /work/README.md"});
                    changed[call + 1]["status"] = serde_json::json!("error");
                }
                "denied-read" => changed[call + 1]["status"] = serde_json::json!("error"),
                "error-detail" => changed[call + 1]["error"] = serde_json::json!({"code":"DENIED"}),
                "missing-result" => {
                    changed.remove(call + 1);
                }
                "truncated-call" => changed[call]["truncated"] = serde_json::json!(true),
                "truncated-result" => changed[call + 1]["truncated"] = serde_json::json!(true),
                "result-before-call" => changed.swap(call, call + 1),
                "duplicate-call" => changed.insert(call, changed[call].clone()),
                "duplicate-result" => changed.insert(call + 1, changed[call + 1].clone()),
                "partial-output" => {
                    changed[call + 1]["result"] =
                        serde_json::json!("(Output capped. Showing lines 1-10. Use offset=11 to continue.)")
                }
                "truncated-line" => {
                    changed[call + 1]["result"] =
                        serde_json::json!("1: ... (line truncated to 2000 chars)")
                }
                "invalid-path-field" => {
                    changed[call]["input"] = serde_json::json!({"command":"/work/README.md"})
                }
                "relative-read" => {
                    changed[call]["input"] = serde_json::json!({"file_path":"README.md"})
                }
                "parent-component" => {
                    changed[call]["input"] = serde_json::json!({
                        "file_path": fixture_workspace().join("sub/../README.md")
                    })
                }
                "truncated-progress" => changed[call-1] = serde_json::json!({"type":"text","text":"bounded progress","truncated":true}),
                "paged-read" => changed[call+1]["result"] = serde_json::json!("(Showing lines 1-10 of 20. Use offset=11 to continue.)"),
                "marker-in-content" => changed[call+1]["result"] = serde_json::json!("1: a source line mentions (Output capped. and ... (line truncated to 2000 chars) in ordinary text\n\n(End of file - total 1 lines)\n</content>"),
                _ => {}
            }
            let bytes = changed
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            let parsed = parse_event_stream(bytes.as_bytes(), None);
            if matches!(
                case,
                "valid" | "truncated-progress" | "paged-read" | "marker-in-content"
            ) {
                assert_eq!(
                    parsed.unwrap().successful_reads,
                    [fixture_workspace().join("README.md")]
                );
            } else {
                assert!(
                    parsed.is_err() || parsed.unwrap().successful_reads.is_empty(),
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn deepseek_source_paths_compare_exactly_after_workspace_normalization() {
        let cwd = fixture_workspace();
        let expected = normalized_source_path(Path::new("README.md"), &cwd).unwrap();
        for same in [
            PathBuf::from("./README.md"),
            cwd.join("README.md"),
            PathBuf::from("sub/../README.md"),
        ] {
            assert_eq!(normalized_source_path(&same, &cwd).unwrap(), expected);
        }
        for other in [
            "not-README.md",
            "README.md.backup",
            "other/README.md",
            "../README.md",
        ] {
            assert_ne!(
                normalized_source_path(Path::new(other), &cwd).unwrap(),
                expected
            );
        }
        let root_escape = cwd.ancestors().last().unwrap().join("../../README.md");
        assert!(normalized_source_path(&root_escape, &cwd).is_err());
        assert!(normalized_source_path(Path::new("README.md"), Path::new("relative")).is_err());
    }

    #[test]
    fn served_model_must_match_the_request_when_the_stream_reports_one() {
        let bytes = fixture("served-model.ndjson");
        let matched = parse_event_stream(&bytes, Some("deepseek-v4-pro")).unwrap();
        assert!(matched.completed);
        assert_eq!(matched.served_model.as_deref(), Some("deepseek-v4-pro"));
        let contradicted = parse_event_stream(&bytes, Some("deepseek-flash")).unwrap();
        assert!(contradicted.model_contradicted);
        assert!(!contradicted.completed);
        assert!(contradicted.served_model.is_none());
        assert!(served_model(&bytes, Some("deepseek-flash")).is_none());
    }

    #[test]
    fn malformed_lines_and_oversized_non_final_events_fail_closed() {
        assert!(parse_event_stream(b"not-json\n", None).is_err());
        assert!(parse_event_stream(b"{\"type\":\"surprise\"}\n", None).is_err());
        let mut long = br#"{"type":"text","text":""#.to_vec();
        long.extend(std::iter::repeat_n(b'a', MAX_STRING_BYTES + 8));
        long.extend(br#""}"#);
        long.push(b'\n');
        assert!(parse_event_stream(&long, None).is_err());
    }

    #[test]
    fn read_only_argv_always_carries_privacy_patch_and_never_add_dir() {
        let cwd = fixture_workspace();
        let prompt = cwd.join("attempts/prompt.txt");
        let patch = launch_patch_path(&prompt);
        let argv = render_read_only_argv(&prompt, None).unwrap();
        assert_eq!(
            argv,
            vec![
                "--profile",
                "headless",
                "--patch",
                patch.to_str().unwrap(),
                "--json",
                "--permission-mode",
                "read-only",
                "--approval-policy",
                "never",
                "-",
            ]
        );
        let resumed = render_read_only_argv(&prompt, Some("session-documented")).unwrap();
        assert!(resumed.windows(2).any(|pair| {
            pair.len() == 2 && pair[0] == "--session-id" && pair[1] == "session-documented"
        }));
        assert_eq!(resumed.last().map(String::as_str), Some("-"));
        assert!(render_read_only_argv(&prompt, Some("-session")).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let invalid = Path::new(std::ffi::OsStr::from_bytes(b"/work/attempt-\xff.prompt.md"));
            assert!(render_read_only_argv(invalid, None).is_err());
        }
        let config = RuntimeAdapterConfig::defaults_for(AdapterId::DeepSeek);
        let rendered = config
            .render(&LaunchContext {
                prompt: &prompt,
                model: Some("deepseek-v4-pro"),
                effort: Some("high"),
                cwd: &cwd,
                output: &cwd.join("out.txt"),
            })
            .unwrap();
        assert_eq!(rendered.argv, argv);
        assert!(config.feed_prompt_on_stdin);
    }

    #[test]
    fn privacy_flags_are_unconditional_and_model_effort_are_bound_in_the_patch() {
        let missing = privacy_environment(|_| None);
        assert!(missing.is_err());
        let env =
            privacy_environment(|_| Some("deepseek-test-key-0123456789".to_string())).unwrap();
        assert!(env
            .iter()
            .any(|(key, value)| *key == "DSH_TELEMETRY_DISABLED" && value == "1"));
        assert!(env
            .iter()
            .any(|(key, value)| *key == "DSH_TELEMETRY_MODE" && value == "DISABLED"));
        assert!(env.iter().any(|(key, _)| *key == "DEEPSEEK_API_KEY"));
        let patch = privacy_patch_document("deepseek-v4-pro", "high").unwrap();
        assert!(patch.contains("mode: DISABLED"));
        assert!(patch.contains("disabled: true"));
        assert!(patch.contains("id: session-log-deepseek"));
        assert!(patch.contains("enabled: false"));
        assert!(patch.contains("provider: deepseek-official"));
        assert!(patch.contains("model: \"deepseek-v4-pro\""));
        assert!(patch.contains("reasoningEffort: high"));
        assert!(patch.contains("defaultPreset: read-only"));
        assert!(patch.contains("sandbox: read-only"));
        assert!(patch.contains("approval: never"));
        assert!(privacy_patch_document("deepseek-v4-pro", "medium").is_err());
        assert!(privacy_patch_document("deepseek-v4-pro", "xhigh").is_err());
        assert!(privacy_patch_document("has space", "low").is_err());
    }

    #[test]
    fn requested_effort_is_the_identity_and_aliases_are_refused() {
        for effort in EFFORTS {
            assert!(validate_effort(Some(effort)).is_ok());
        }
        for refused in ["none", "minimal", "medium", "xhigh", "ultra", "LOW", ""] {
            assert!(validate_effort(Some(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn executable_resolution_refuses_relative_paths_and_symlinks() {
        assert!(resolve_configured_executable(None).is_err());
        assert!(resolve_configured_executable(Some(std::ffi::OsStr::new("dsh"))).is_err());
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("dsh");
        fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
        let resolved = resolve_configured_executable(Some(binary.as_os_str())).unwrap();
        assert_eq!(resolved, fs::canonicalize(&binary).unwrap());
        #[cfg(unix)]
        {
            let link = dir.path().join("dsh-link");
            std::os::unix::fs::symlink(&binary, &link).unwrap();
            assert!(resolve_configured_executable(Some(link.as_os_str())).is_err());
        }
    }

    #[test]
    fn proved_read_only_contract_does_not_admit_worktree_writes() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("dsh");
        fs::write(&binary, b"bin").unwrap();
        let prompt = dir.path().join("prompt.txt");
        fs::write(&prompt, b"inspect").unwrap();
        let mut config = RuntimeAdapterConfig::defaults_for(AdapterId::DeepSeek);
        config.binary = Some(binary);
        let context = LaunchContext {
            prompt: &prompt,
            model: Some("deepseek-v4-pro"),
            effort: Some("max"),
            cwd: dir.path(),
            output: &dir.path().join("out.txt"),
        };
        let proved = prove_read_only_launch(&config, &context, None).unwrap();
        assert!(proved.side_effect_confinement_verified);
        assert!(!proved.session_resume_supported);
        assert!(!proved.admits_worktree_writable);
        let resumed = prove_read_only_launch(&config, &context, Some("session-1")).unwrap();
        assert!(resumed.session_resume_supported);
        assert!(!resumed.admits_worktree_writable);
        config.argument_template = vec!["--profile".into(), "acp".into()];
        assert!(prove_read_only_launch(&config, &context, None).is_err());
    }
}
