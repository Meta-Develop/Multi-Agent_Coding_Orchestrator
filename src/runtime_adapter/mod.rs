//! Runtime-neutral launch configuration for subprocess agent runtimes.
//!
//! The adapter deliberately owns only the portable launch contract and the
//! per-runtime capability matrix. Runtime-specific containment and event
//! protocols can be added behind this boundary without making the supervisor's
//! runtime selection a vendor enum again.

mod capabilities;
pub(crate) mod claude;
pub mod cursor;
#[cfg(target_os = "linux")]
#[path = "cursor/managed_parent.rs"]
pub(crate) mod cursor_managed_parent;
pub mod deepseek;
pub mod gemini;
pub mod grok;
pub(crate) mod grok_acp;
pub mod hosted_callback;
mod identity;
pub(crate) use identity::effort_matches_request;
pub use identity::{IdentityBasis, RuntimeIdentityObservation};
pub(crate) mod vibe;

/// Exact owned bootstrap selection. This is not a capability or identity claim.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(any(target_os = "linux", test))]
pub(crate) struct GeminiBootstrapDescriptor;

#[cfg(any(target_os = "linux", test))]
impl GeminiBootstrapDescriptor {
    #[cfg(target_os = "linux")]
    pub(crate) const NODE: &str =
        "/nix/store/6x6v11xjf0psckgqmyhfyhw9bdma0rn6-nodejs-22.22.2/bin/node";
    #[cfg(target_os = "linux")]
    pub(crate) const NODE_RESOLVED: &str =
        "/nix/store/vs03s8q30qg698zzpbszk08j4shb0gsl-nodejs-slim-22.22.2/bin/node";
    #[cfg(target_os = "linux")]
    pub(crate) const NODE_SHA256: &str =
        "ee614b3f5d9fb5aa59845aa18fb620e5b259a3cd907353b4fd43d904a76c5191";
    pub(crate) const GEMINI: &str =
        "/nix/store/xxd1smzi0a54ldwpc3l8d4v7k2bgjcpl-gemini-cli-0.41.2/bin/gemini";
    pub(crate) const BOOTSTRAP: &str = include_str!("gemini_managed_bootstrap.mjs");
    pub(crate) const WIRE: &str = include_str!("gemini_code_assist_wire.mjs");

    #[cfg(target_os = "linux")]
    pub(crate) fn select(config: &RuntimeAdapterConfig, program: &Path) -> Result<Self> {
        let mut expected = RuntimeAdapterConfig::defaults_for(AdapterId::GeminiCli);
        expected.binary = config.binary.clone();
        if config != &expected
            || std::fs::canonicalize(program)? != std::fs::canonicalize(Self::GEMINI)?
        {
            bail!(
                "Gemini managed bootstrap requires the exact pinned executable and default adapter arguments"
            );
        }
        Ok(Self)
    }
}

pub use capabilities::{
    parse_adapter_allowlist, registered_adapter_ids, AdapterId, AdapterTrustClass,
    BlockingPreActionCallback, CapabilityMatrix, CapabilityMatrixCell, CapabilityMatrixRow,
    MatrixStatus, ModelCatalogSource, PrivateRuntimeStateHome, RuntimeCapabilities, SessionResume,
    SideEffectConfinement, UsageReporting, WorkspaceWritability, WritableLaunchTarget,
};
pub use hosted_callback::{
    capabilities_with_hosted_callback, review_pretooluse, writable_leaf_launch_refusal_with_host,
    ClaudePreToolUseHost, HostedActionKind, HostedCallbackAttachment, HostedCallbackDecision,
    HostedCallbackFixtureRunner, HostedCallbackPolicy, HostedHookResult, HostedPreActionGate,
    ProposedHostedAction,
};

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Explicit Grok parent interaction protocol. Default remains headless streaming-json.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum GrokInteractionProtocol {
    #[default]
    HeadlessStreamingJson,
    AcpStdio,
}

/// Operator selector for [`RuntimeAdapterConfig::try_from_environment`].
const GROK_INTERACTION_PROTOCOL_ENV: &str = "MACO_GROK_INTERACTION_PROTOCOL";

fn grok_interaction_protocol_from_operator_env(
    lookup: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<GrokInteractionProtocol> {
    match lookup(GROK_INTERACTION_PROTOCOL_ENV) {
        Err(env::VarError::NotPresent) => Ok(GrokInteractionProtocol::HeadlessStreamingJson),
        Err(env::VarError::NotUnicode(_)) => {
            bail!(
                "unsupported {GROK_INTERACTION_PROTOCOL_ENV} value; expected exactly headless_streaming_json or acp_stdio"
            )
        }
        Ok(value) => match value.as_str() {
            "headless_streaming_json" => Ok(GrokInteractionProtocol::HeadlessStreamingJson),
            "acp_stdio" => Ok(GrokInteractionProtocol::AcpStdio),
            _ => bail!(
                "unsupported {GROK_INTERACTION_PROTOCOL_ENV} {value:?}; expected exactly headless_streaming_json or acp_stdio"
            ),
        },
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeId {
    #[default]
    Codex,
    Fake,
    Grok,
    Cursor,
    #[serde(rename = "claude-code")]
    ClaudeCode,
    #[serde(rename = "gemini-cli")]
    GeminiCli,
    #[serde(rename = "deepseek")]
    #[value(name = "deepseek", alias = "dsh")]
    DeepSeek,
    #[serde(rename = "vibe")]
    #[value(name = "vibe")]
    Vibe,
}

/// Common launch boundary implemented by every subprocess runtime adapter.
pub trait AgentRuntimeAdapter {
    fn adapter_id(&self) -> AdapterId;
    fn config(&self) -> &RuntimeAdapterConfig;

    fn capabilities(&self) -> RuntimeCapabilities {
        self.adapter_id().capabilities()
    }

    fn typed_runtime_contract(&self, context: &LaunchContext<'_>) -> Option<TypedRuntimeContract> {
        self.config()
            .typed_runtime_contract(self.adapter_id(), context)
    }

    fn capabilities_for_launch(&self, context: &LaunchContext<'_>) -> RuntimeCapabilities {
        self.typed_runtime_contract(context)
            .map(TypedRuntimeContract::capabilities)
            .unwrap_or_else(|| self.capabilities())
    }

    fn launch(&self, context: &LaunchContext<'_>) -> Result<LaunchSpec> {
        self.config().render(context)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrokAdapter {
    config: RuntimeAdapterConfig,
}

impl GrokAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_environment(RuntimeId::Grok),
        }
    }
}

impl AgentRuntimeAdapter for GrokAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::Grok
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorAdapter {
    config: RuntimeAdapterConfig,
}

impl CursorAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_environment(RuntimeId::Cursor),
        }
    }
}

impl AgentRuntimeAdapter for CursorAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::Cursor
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiAdapter {
    config: RuntimeAdapterConfig,
}

impl GeminiAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_adapter_environment(AdapterId::GeminiCli),
        }
    }
}

impl AgentRuntimeAdapter for GeminiAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::GeminiCli
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeCodeAdapter {
    config: RuntimeAdapterConfig,
    hosted_callback: Option<HostedCallbackAttachment>,
}

impl ClaudeCodeAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_adapter_environment(AdapterId::ClaudeCode),
            hosted_callback: None,
        }
    }

    pub fn attach_hosted_pretooluse(
        &mut self,
        root: impl AsRef<Path>,
    ) -> Result<&HostedCallbackAttachment> {
        let host = ClaudePreToolUseHost::attach(root.as_ref())?;
        self.hosted_callback = Some(host.into_attachment());
        self.hosted_callback
            .as_ref()
            .context("hosted PreToolUse attachment vanished after install")
    }

    pub fn hosted_callback(&self) -> Option<&HostedCallbackAttachment> {
        self.hosted_callback.as_ref()
    }

    pub fn require_writable_release(&self) -> Result<()> {
        if let Some(reason) = self.capabilities().writable_refusal() {
            bail!("writable Claude Code launch failed closed: {reason}");
        }
        Ok(())
    }
}

impl AgentRuntimeAdapter for ClaudeCodeAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::ClaudeCode
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        capabilities_with_hosted_callback(self.hosted_callback.as_ref())
    }

    fn launch(&self, context: &LaunchContext<'_>) -> Result<LaunchSpec> {
        let mut spec = self.config().render(context)?;
        if let Some(host) = &self.hosted_callback {
            if !host.covers_all_actions() {
                bail!(
                    "Claude Code launch failed closed: hosted PreToolUse callback does not cover every action"
                );
            }
            spec.env.insert(
                "CLAUDE_CONFIG_DIR".to_string(),
                host.claude_config_dir().display().to_string(),
            );
            spec.env.insert(
                "MACO_HOSTED_CALLBACK_DIR".to_string(),
                host.callback_dir().display().to_string(),
            );
            if !spec.argv.iter().any(|arg| arg == "--permission-mode") {
                spec.argv
                    .extend(["--permission-mode".to_string(), "dontAsk".to_string()]);
            }
        }
        Ok(spec)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexAdapter {
    config: RuntimeAdapterConfig,
}

impl CodexAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_adapter_environment(AdapterId::Codex),
        }
    }
}

impl AgentRuntimeAdapter for CodexAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::Codex
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeAdapter {
    config: RuntimeAdapterConfig,
}

impl FakeAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_adapter_environment(AdapterId::Fake),
        }
    }
}

impl AgentRuntimeAdapter for FakeAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::Fake
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }
}

/// Construct the adapter for a registered id. Codex keeps an empty launch
/// template so the existing execution path continues to own its argv.
pub fn adapter_for(id: AdapterId) -> Box<dyn AgentRuntimeAdapter> {
    match id {
        AdapterId::Codex => Box::new(CodexAdapter::from_environment()),
        AdapterId::Fake => Box::new(FakeAdapter::from_environment()),
        AdapterId::Grok => Box::new(GrokAdapter::from_environment()),
        AdapterId::Cursor => Box::new(CursorAdapter::from_environment()),
        AdapterId::ClaudeCode => Box::new(ClaudeCodeAdapter::from_environment()),
        AdapterId::GeminiCli => Box::new(GeminiAdapter::from_environment()),
        AdapterId::DeepSeek => Box::new(DeepSeekAdapter::from_environment()),
        AdapterId::Vibe => Box::new(VibeAdapter::from_environment()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepSeekAdapter {
    config: RuntimeAdapterConfig,
}

impl DeepSeekAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_adapter_environment(AdapterId::DeepSeek),
        }
    }
}

impl AgentRuntimeAdapter for DeepSeekAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::DeepSeek
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VibeAdapter {
    config: RuntimeAdapterConfig,
}

impl VibeAdapter {
    pub fn from_environment() -> Self {
        Self {
            config: RuntimeAdapterConfig::from_adapter_environment(AdapterId::Vibe),
        }
    }
}

impl AgentRuntimeAdapter for VibeAdapter {
    fn adapter_id(&self) -> AdapterId {
        AdapterId::Vibe
    }

    fn config(&self) -> &RuntimeAdapterConfig {
        &self.config
    }
}

impl RuntimeId {
    pub const fn as_str(self) -> &'static str {
        AdapterId::from_runtime(self).as_str()
    }

    pub const fn default_binary(self) -> &'static str {
        AdapterId::from_runtime(self).default_binary()
    }

    pub const fn is_subprocess(self) -> bool {
        AdapterId::from_runtime(self).is_subprocess()
    }

    pub const fn capabilities(self) -> RuntimeCapabilities {
        AdapterId::from_runtime(self).capabilities()
    }

    /// Non-Codex, non-Fake subprocess CLIs launched through the adapter boundary.
    pub const fn is_adapter_subprocess(self) -> bool {
        !matches!(self, Self::Codex | Self::Fake)
    }
}

/// CLI selection wins over an assignment selection; absent both, Codex remains the default.
pub const fn resolve_runtime(
    cli_override: Option<RuntimeId>,
    assignment_runtime: Option<RuntimeId>,
) -> RuntimeId {
    match cli_override {
        Some(runtime) => runtime,
        None => match assignment_runtime {
            Some(runtime) => runtime,
            None => RuntimeId::Codex,
        },
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputCaptureMode {
    #[default]
    OutputFile,
    Stdout,
    StdoutAndStderr,
}

/// Parent-owned evidence from one managed Cursor bridge operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorManagedParentEvidence {
    pub peer_verified: bool,
    pub shared_services_acks: u64,
    pub shared_services_refusals: u64,
    pub session_resource_acks: u64,
    pub admitted_attempts: u64,
    pub captured_events: u64,
    pub completed_attempts: u64,
    pub refused_actions: u64,
    pub filesystem_reads: u64,
    pub filesystem_writes: u64,
    pub offline_checks: u64,
    pub client_selected_model: Option<String>,
    pub client_selected_effort: Option<String>,
    pub actual_provider_model: Option<String>,
    pub actual_effort: Option<String>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub usage_attempts_covered: u64,
    pub usage_attempts_incomplete: u64,
    pub usage_is_incomplete: Option<bool>,
    pub usd: Option<String>,
}

#[cfg(test)]
const GROK_NO_SUBAGENTS_ARG: &str = "--no-subagents";
#[cfg(test)]
const GROK_ALWAYS_APPROVE_ARG: &str = "--always-approve";

/// A native protocol identity whose launch contract is known precisely.
///
/// This identity is not capability evidence by itself. Call
/// [`RuntimeAdapterConfig::typed_runtime_contract`] to obtain the opaque proof
/// that the rendered adapter contract still matches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TypedRuntime {
    /// Retained wire identity; live admission uses the protocol descriptor.
    #[serde(rename = "grok-4.6-xhigh")]
    Grok46Xhigh,
    /// Retained wire identity; live admission uses the protocol descriptor.
    #[serde(rename = "grok-4.7-xhigh")]
    Grok47Xhigh,
    GrokHeadlessStreamingJson,
    GrokAcpStdio,
}

impl TypedRuntime {
    pub const fn adapter_id(self) -> AdapterId {
        match self {
            Self::Grok46Xhigh
            | Self::Grok47Xhigh
            | Self::GrokHeadlessStreamingJson
            | Self::GrokAcpStdio => AdapterId::Grok,
        }
    }

    pub fn from_model(adapter: AdapterId, model: Option<&str>) -> Option<Self> {
        if adapter != AdapterId::Grok {
            return None;
        }
        let model = model?;
        grok::GrokModelCatalogEntry::new(model, model).ok()?;
        Some(Self::GrokHeadlessStreamingJson)
    }

    pub fn from_launch(
        adapter: AdapterId,
        model: Option<&str>,
        reasoning_effort: Option<&str>,
    ) -> Option<Self> {
        // These are native canonical spellings, not a preference or a per-model
        // support claim. Account access and the selected model's effort menu
        // remain separate admission inputs. Aliased option ids need an explicit
        // provider mapping before they reach this canonical boundary.
        if !matches!(
            reasoning_effort,
            Some("none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max")
        ) {
            return None;
        }
        Self::from_model(adapter, model)
    }
}

/// Opaque evidence that a rendered typed runtime retains MACO's bounded leaf
/// contract. It can only be constructed by checking the real adapter config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedRuntimeContract {
    runtime: TypedRuntime,
}

impl TypedRuntimeContract {
    pub const fn runtime(self) -> TypedRuntime {
        self.runtime
    }

    pub const fn has_bounded_cwd(self) -> bool {
        true
    }

    pub const fn has_bounded_output(self) -> bool {
        true
    }

    pub const fn subagents_disabled(self) -> bool {
        true
    }

    /// Capability elevation is available only after the adapter proof exists.
    pub const fn capabilities(self) -> RuntimeCapabilities {
        match self.runtime {
            TypedRuntime::GrokAcpStdio => RuntimeCapabilities::GROK_ACP,
            _ => RuntimeCapabilities::GROK_HEADLESS,
        }
    }

    /// Parse the output protocol selected by this proof. The Grok parser
    /// enforces byte, line, event-count, and terminal-event bounds.
    pub fn parse_output(self, bytes: &[u8]) -> Result<grok::GrokParsedEventStream> {
        if self.runtime == TypedRuntime::GrokAcpStdio {
            bail!("Grok ACP requires parent protocol evidence, not a headless event stream");
        }
        grok::parse_grok_event_stream(bytes)
    }

    /// Exact native Grok spend status for a bounded stream. Codex usage events
    /// are not accepted here.
    pub fn usage_status(self, bytes: &[u8]) -> Result<grok::GrokUsageStatus> {
        Ok(self.parse_output(bytes)?.usage_status())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAdapterConfig {
    #[serde(default)]
    pub binary: Option<PathBuf>,
    #[serde(default)]
    pub argument_template: Vec<String>,
    #[serde(default)]
    pub env_passthrough: Vec<String>,
    #[serde(default)]
    pub working_dir_flag: Option<String>,
    #[serde(default)]
    pub output_capture: OutputCaptureMode,
    /// When true, [`RuntimeAdapterConfig::execute`] writes the prompt file to stdin.
    /// Headless CLIs that take the prompt as a string can then keep the text off argv.
    #[serde(default)]
    pub feed_prompt_on_stdin: bool,
    /// Grok-only: selects headless NDJSON vs contained `agent stdio` ACP parent path.
    #[serde(default)]
    pub grok_interaction_protocol: GrokInteractionProtocol,
}

impl RuntimeAdapterConfig {
    pub fn defaults(runtime: RuntimeId) -> Self {
        Self::defaults_for(AdapterId::from_runtime(runtime))
    }

    pub fn defaults_for(adapter: AdapterId) -> Self {
        let (template, output_capture, feed_prompt_on_stdin) = match adapter {
            AdapterId::Grok => (
                grok::GROK_RUNTIME_DESCRIPTOR.immutable_argument_template(),
                // Grok emits bounded NDJSON on stdout; there is no --output file flag.
                OutputCaptureMode::Stdout,
                false,
            ),
            AdapterId::Cursor => (
                vec![
                    "-p".into(),
                    "--trust".into(),
                    "--model".into(),
                    "{model}".into(),
                    "--workspace".into(),
                    "{cwd}".into(),
                    "--output-format".into(),
                    "text".into(),
                ],
                // cursor-agent --print writes to stdout; there is no --output file flag
                // and no standalone --effort flag.
                OutputCaptureMode::Stdout,
                true,
            ),
            AdapterId::ClaudeCode => (
                claude::immutable_argument_template(),
                // The pinned fresh bare Worker emits raw stream-json on stdout.
                // Prompt text is fed on stdin and cwd remains process-owned.
                OutputCaptureMode::Stdout,
                true,
            ),
            AdapterId::GeminiCli => (
                vec![
                    "--prompt".into(),
                    "{prompt_text}".into(),
                    "--model".into(),
                    "{model}".into(),
                    "--output-format".into(),
                    "text".into(),
                ],
                OutputCaptureMode::Stdout,
                false,
            ),
            AdapterId::DeepSeek => (
                deepseek::immutable_argument_template(),
                // Headless `--json` writes NDJSON on stdout. The task is stdin (`-`).
                OutputCaptureMode::Stdout,
                true,
            ),
            AdapterId::Vibe => (
                vibe::immutable_argument_template(),
                // Vibe capture is stdout; the bounded result directory is
                // rendered only through the {vibe_output_dir} placeholder.
                OutputCaptureMode::Stdout,
                false,
            ),
            AdapterId::Codex | AdapterId::Fake => (Vec::new(), OutputCaptureMode::default(), false),
        };
        let binary = if adapter == AdapterId::ClaudeCode {
            claude::CLAUDE_NATIVE_EXECUTABLE
        } else {
            adapter.default_binary()
        };
        Self {
            binary: Some(PathBuf::from(binary)),
            argument_template: template,
            env_passthrough: Vec::new(),
            working_dir_flag: None,
            output_capture,
            feed_prompt_on_stdin,
            grok_interaction_protocol: GrokInteractionProtocol::default(),
        }
    }

    /// Load operator overrides from environment without requiring a code change.
    /// `MACO_<RUNTIME>_ARGS` is whitespace-separated and supports the same placeholders.
    /// Grok's protocol and safety argv are immutable; Grok operator overrides
    /// may select only the binary and screened environment passthrough.
    ///
    /// This infallible loader keeps the default Grok protocol. Supervisor
    /// construction uses [`Self::try_from_environment`], which refuses an
    /// unsupported `MACO_GROK_INTERACTION_PROTOCOL` instead of falling back.
    pub fn from_environment(runtime: RuntimeId) -> Self {
        Self::from_adapter_environment(AdapterId::from_runtime(runtime))
    }

    pub fn from_adapter_environment(adapter: AdapterId) -> Self {
        Self::load_adapter_environment(adapter, |name| env::var(name))
    }

    /// Checked operator environment load for supervisor worker/auditor construction.
    /// Grok accepts only `MACO_GROK_INTERACTION_PROTOCOL=headless_streaming_json`
    /// or `acp_stdio`. Absent keeps [`GrokInteractionProtocol::HeadlessStreamingJson`].
    /// Any other value, including empty or non-Unicode, is an error.
    pub fn try_from_environment(runtime: RuntimeId) -> Result<Self> {
        Self::try_from_adapter_environment(AdapterId::from_runtime(runtime))
    }

    pub fn try_from_adapter_environment(adapter: AdapterId) -> Result<Self> {
        Self::try_from_adapter_environment_lookup(adapter, |name| env::var(name))
    }

    fn try_from_adapter_environment_lookup(
        adapter: AdapterId,
        lookup: impl Fn(&str) -> Result<String, env::VarError>,
    ) -> Result<Self> {
        let mut config = Self::load_adapter_environment(adapter, &lookup);
        match adapter {
            AdapterId::Grok => {
                config.grok_interaction_protocol =
                    grok_interaction_protocol_from_operator_env(&lookup)?;
                config.restore_immutable_grok_descriptor();
            }
            AdapterId::ClaudeCode => config.restore_immutable_claude_descriptor(),
            AdapterId::DeepSeek => config.restore_immutable_deepseek_descriptor(),
            AdapterId::Vibe => config.restore_immutable_vibe_descriptor(),
            _ => {}
        }
        Ok(config)
    }

    fn load_adapter_environment(
        adapter: AdapterId,
        lookup: impl Fn(&str) -> Result<String, env::VarError>,
    ) -> Self {
        let mut config = Self::defaults_for(adapter);
        let Some(prefix) = adapter.env_prefix() else {
            return config;
        };
        if let Ok(binary) = lookup(&format!("{prefix}_BIN")) {
            config.binary = Some(PathBuf::from(binary));
        }
        if let Ok(args) = lookup(&format!("{prefix}_ARGS")) {
            config.replace_operator_argument_template(adapter, &args);
        }
        if let Ok(names) = lookup(&format!("{prefix}_ENV")) {
            // Drop denied names here so the live insert in external_agent.rs
            // cannot reinstate them. Remaining names are still refused at
            // render if a caller constructs the config directly.
            config.env_passthrough = env_passthrough_names_from_operator_list(&names);
        }
        if let Ok(flag) = lookup(&format!("{prefix}_CWD_FLAG")) {
            config.working_dir_flag = Some(flag);
        }
        if let Ok(mode) = lookup(&format!("{prefix}_OUTPUT_CAPTURE")) {
            config.output_capture = match mode.as_str() {
                "stdout" => OutputCaptureMode::Stdout,
                "stdout_and_stderr" => OutputCaptureMode::StdoutAndStderr,
                _ => OutputCaptureMode::OutputFile,
            };
        }
        if let Ok(stdin) = lookup(&format!("{prefix}_STDIN_PROMPT")) {
            config.feed_prompt_on_stdin = matches!(stdin.as_str(), "1" | "true" | "stdin");
        }
        match adapter {
            AdapterId::Grok => config.restore_immutable_grok_descriptor(),
            AdapterId::ClaudeCode => config.restore_immutable_claude_descriptor(),
            AdapterId::DeepSeek => config.restore_immutable_deepseek_descriptor(),
            AdapterId::Vibe => config.restore_immutable_vibe_descriptor(),
            _ => {}
        }
        config
    }

    fn restore_immutable_deepseek_descriptor(&mut self) {
        self.argument_template = deepseek::immutable_argument_template();
        self.env_passthrough.clear();
        self.working_dir_flag = None;
        self.output_capture = OutputCaptureMode::Stdout;
        self.feed_prompt_on_stdin = true;
    }

    fn restore_immutable_vibe_descriptor(&mut self) {
        self.argument_template = vibe::immutable_argument_template();
        self.env_passthrough.clear();
        self.working_dir_flag = None;
        self.output_capture = OutputCaptureMode::Stdout;
        self.feed_prompt_on_stdin = false;
    }

    fn replace_operator_argument_template(&mut self, adapter: AdapterId, args: &str) {
        if matches!(
            adapter,
            AdapterId::Grok | AdapterId::ClaudeCode | AdapterId::DeepSeek | AdapterId::Vibe
        ) {
            return;
        }
        self.argument_template = args.split_whitespace().map(str::to_string).collect();
    }

    fn restore_immutable_grok_descriptor(&mut self) {
        self.argument_template = match self.grok_interaction_protocol {
            GrokInteractionProtocol::AcpStdio => {
                grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template()
            }
            GrokInteractionProtocol::HeadlessStreamingJson => {
                grok::GROK_RUNTIME_DESCRIPTOR.immutable_argument_template()
            }
        };
        self.working_dir_flag = None;
        self.output_capture = OutputCaptureMode::Stdout;
        self.feed_prompt_on_stdin = false;
    }

    fn restore_immutable_claude_descriptor(&mut self) {
        self.binary = Some(PathBuf::from(claude::CLAUDE_NATIVE_EXECUTABLE));
        self.argument_template = claude::immutable_argument_template();
        self.env_passthrough.clear();
        self.working_dir_flag = None;
        self.output_capture = OutputCaptureMode::Stdout;
        self.feed_prompt_on_stdin = true;
    }

    /// Prove one exact fresh bare Claude managed-Worker invocation. This does
    /// not alter the static Claude capability row or admit primary writes.
    pub(crate) fn claude_managed_launch_contract(
        &self,
        context: &LaunchContext<'_>,
    ) -> Option<claude::ClaudeManagedLaunchContract> {
        claude::prove_managed_launch(self, context)
    }

    /// Prove the exact immutable Vibe launch contract for one concrete launch.
    ///
    /// The selected executable pathname is the only mutable part: the full
    /// config must equal the Vibe defaults with `self.binary` copied over.
    /// Operator template, environment passthrough, stdin prompt, cwd flag, and
    /// output-capture mutations are refused. The selected model must validate
    /// and the workspace must be absolute. Elevation is per-launch only; the
    /// static [`RuntimeCapabilities::VIBE`] row stays fail-closed.
    pub(crate) fn vibe_launch_contract(
        &self,
        context: &LaunchContext<'_>,
    ) -> Result<RuntimeCapabilities> {
        let mut expected = Self::defaults_for(AdapterId::Vibe);
        expected.binary = self.binary.clone();
        if self != &expected {
            bail!(
                "Vibe launch contract refused: only MACO_VIBE_BIN may override the adapter; \
                 argument template, environment passthrough, stdin prompt, cwd flag, and \
                 output capture must stay at the immutable Vibe defaults"
            );
        }
        vibe::validate_model(context.model)?;
        if !context.cwd.is_absolute() {
            bail!("Vibe launch contract refused: workspace must be an absolute path");
        }
        Ok(RuntimeCapabilities {
            side_effect_confinement: SideEffectConfinement::Verified,
            ..RuntimeCapabilities::VIBE
        })
    }

    pub const fn grok_interaction_protocol(&self) -> GrokInteractionProtocol {
        self.grok_interaction_protocol
    }

    #[cfg(test)]
    fn try_from_adapter_environment_vars(
        adapter: AdapterId,
        vars: &[(&str, &str)],
    ) -> Result<Self> {
        Self::try_from_adapter_environment_lookup(adapter, |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string())
                .ok_or(env::VarError::NotPresent)
        })
    }

    /// Prove a typed runtime from the fully rendered adapter contract.
    ///
    /// Grok capability elevation requires an absolute cwd, the selected
    /// executable, the exact immutable argv for the selected interaction
    /// protocol (headless launch uses inner profile `off` only under verified
    /// `ExternalGrok` outer containment; ACP `agent stdio` keeps
    /// `--sandbox strict`; tool approval, no subagents), stdout capture, and no
    /// operator environment or stdin alteration. A model/effort string without
    /// these checks remains on the fail-closed adapter-level capability row.
    pub fn typed_runtime_contract(
        &self,
        adapter: AdapterId,
        context: &LaunchContext<'_>,
    ) -> Option<TypedRuntimeContract> {
        self.typed_runtime_contract_with_output_schema(adapter, context, None)
    }

    /// Prove the exact Grok contract including its optional native structured
    /// output schema. Other adapters never call this schema-aware boundary.
    pub(crate) fn typed_runtime_contract_with_output_schema(
        &self,
        adapter: AdapterId,
        context: &LaunchContext<'_>,
        output_schema: Option<&Path>,
    ) -> Option<TypedRuntimeContract> {
        let runtime = TypedRuntime::from_launch(adapter, context.model, context.effort)?;
        match runtime {
            TypedRuntime::GrokHeadlessStreamingJson => {
                if !context.cwd.is_absolute()
                    || !self.env_passthrough.is_empty()
                    || self.feed_prompt_on_stdin
                    || self.working_dir_flag.is_some()
                {
                    return None;
                }
                // The operator may select an alternate executable pathname, but that is the
                // only mutable part of the Grok process contract. Compare against a canonical
                // descriptor carrying that same selected binary so argv, cwd, capture, stdin,
                // and environment checks remain exact without requiring Grok to be installed at
                // the default PATH location.
                let mut expected_config = Self::defaults_for(AdapterId::Grok);
                expected_config.binary = self.binary.clone();
                expected_config.grok_interaction_protocol = self.grok_interaction_protocol;
                expected_config.restore_immutable_grok_descriptor();
                match self.grok_interaction_protocol {
                    GrokInteractionProtocol::AcpStdio => {
                        // ACP uses different identity/output/permission evidence.
                        // A headless descriptor cannot qualify that protocol.
                        None
                    }
                    GrokInteractionProtocol::HeadlessStreamingJson => {
                        let actual = self
                            .render_grok_with_output_schema(context, output_schema)
                            .ok()?;
                        let expected = expected_config
                            .render_grok_with_output_schema(context, output_schema)
                            .ok()?;
                        if actual != expected {
                            return None;
                        }
                        Some(TypedRuntimeContract { runtime })
                    }
                }
            }
            TypedRuntime::Grok46Xhigh | TypedRuntime::Grok47Xhigh | TypedRuntime::GrokAcpStdio => {
                None
            }
        }
    }

    /// ACP proof is separate from the generic headless admission surface. The
    /// caller must deliver this forced environment to the contained process;
    /// `grok_acp_process_contract` rechecks the actual prepared launch.
    pub(crate) fn grok_acp_runtime_contract(
        &self,
        context: &LaunchContext<'_>,
        environment: &BTreeMap<String, String>,
    ) -> Option<TypedRuntimeContract> {
        TypedRuntime::from_launch(AdapterId::Grok, context.model, context.effort)?;
        if self.grok_interaction_protocol != GrokInteractionProtocol::AcpStdio
            || !context.cwd.is_absolute()
        {
            return None;
        }
        let mut expected = Self::defaults_for(AdapterId::Grok);
        expected.binary = self.binary.clone();
        expected.grok_interaction_protocol = GrokInteractionProtocol::AcpStdio;
        expected.restore_immutable_grok_descriptor();
        if self != &expected
            || grok::GROK_ACP_RUNTIME_DESCRIPTOR
                .required_environment()
                .iter()
                .any(|(key, value)| environment.get(key) != Some(value))
        {
            return None;
        }
        Some(TypedRuntimeContract {
            runtime: TypedRuntime::GrokAcpStdio,
        })
    }

    /// Executable identity, selected account and OS confinement are separately
    /// enforced by the external-agent launch gates. This proof binds the ACP
    /// descriptor, interactive transport, cwd and forced environment to the
    /// actual process about to enter that runner.
    pub(crate) fn grok_acp_process_contract(
        &self,
        context: &LaunchContext<'_>,
        process: &crate::process_runner::ProcessSpec,
    ) -> Option<TypedRuntimeContract> {
        use crate::process_runner::{EnvironmentMode, ProcessCommand, StdinMode};
        let EnvironmentMode::ClearAndSet(environment) = &process.environment else {
            return None;
        };
        let ProcessCommand::Direct { args, .. } = &process.command else {
            return None;
        };
        if process.current_dir != context.cwd
            || process.stdin != StdinMode::Interactive
            || *args != self.render_os_argv(context).ok()?
        {
            return None;
        }
        self.grok_acp_runtime_contract(context, environment)
    }

    /// Capabilities for one concrete launch. Static adapter capabilities remain
    /// the fallback so every non-proved runtime is unchanged and fail-closed.
    pub fn capabilities_for_launch(
        &self,
        adapter: AdapterId,
        context: &LaunchContext<'_>,
    ) -> RuntimeCapabilities {
        self.typed_runtime_contract(adapter, context)
            .map(TypedRuntimeContract::capabilities)
            .unwrap_or_else(|| adapter.capabilities())
    }

    pub fn binary_path(&self) -> &Path {
        self.binary.as_deref().unwrap_or_else(|| Path::new(""))
    }

    pub fn render(&self, context: &LaunchContext<'_>) -> Result<LaunchSpec> {
        let binary = self.binary_path();
        if binary.as_os_str().is_empty() {
            bail!("runtime adapter binary is not configured")
        }
        if self
            .argument_template
            .iter()
            .any(|token| token == "{deepseek_patch}" || token == "{session_id}")
        {
            let argv = deepseek::substitute(&self.argument_template, context.prompt, None)?;
            let env = collect_screened_passthrough_env(&self.env_passthrough)?;
            return Ok(LaunchSpec {
                program: binary.to_path_buf(),
                argv,
                cwd: context.cwd.to_path_buf(),
                env,
                output_capture: self.output_capture,
            });
        }
        let prompt_text = if self
            .argument_template
            .iter()
            .any(|token| token == "{prompt_text}")
        {
            read_prompt_text_for_argv(context.prompt)?
        } else {
            String::new()
        };
        // The Vibe result directory is parent-owned evidence. A descriptor that
        // renders it must first prove the exact immutable Vibe launch contract;
        // this check runs before any placeholder substitution.
        if self
            .argument_template
            .iter()
            .any(|token| token == "{vibe_output_dir}")
        {
            self.vibe_launch_contract(context)?;
        }
        let values = BTreeMap::from([
            ("prompt", context.prompt.display().to_string()),
            ("prompt_text", prompt_text),
            ("model", context.model.unwrap_or_default().to_string()),
            ("effort", context.effort.unwrap_or_default().to_string()),
            ("cwd", context.cwd.display().to_string()),
            ("output", context.output.display().to_string()),
            (
                "vibe_output_dir",
                vibe::export_directory(context.output).display().to_string(),
            ),
        ]);
        let mut argv = Vec::new();
        for token in &self.argument_template {
            let Some(name) = token.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
                argv.push(token.clone());
                continue;
            };
            let value = values
                .get(name)
                .cloned()
                .with_context(|| format!("unknown runtime adapter placeholder '{{{name}}}'"))?;
            if value.is_empty() {
                drop_empty_placeholder_pair(&mut argv);
                continue;
            }
            argv.push(value);
        }
        if let Some(flag) = &self.working_dir_flag {
            argv.extend([flag.clone(), context.cwd.display().to_string()]);
        }
        let env = collect_screened_passthrough_env(&self.env_passthrough)?;
        Ok(LaunchSpec {
            program: binary.to_path_buf(),
            argv,
            cwd: context.cwd.to_path_buf(),
            env,
            output_capture: self.output_capture,
        })
    }

    /// Render Grok's immutable headless argv, adding the native JSON Schema as
    /// one bounded JSON value immediately before the still-explicit
    /// `streaming-json` selection. Absence preserves the prior text contract.
    pub(crate) fn render_grok_with_output_schema(
        &self,
        context: &LaunchContext<'_>,
        output_schema: Option<&Path>,
    ) -> Result<LaunchSpec> {
        let mut launch = self.render(context)?;
        let Some(output_schema) = output_schema else {
            return Ok(launch);
        };
        if launch
            .argv
            .iter()
            .any(|argument| argument == "--json-schema")
        {
            bail!("Grok adapter argv may not supply an operator-controlled --json-schema");
        }
        let output_format_positions = launch
            .argv
            .windows(2)
            .enumerate()
            .filter_map(|(index, pair)| {
                (pair
                    == [
                        "--output-format",
                        grok::GROK_RUNTIME_DESCRIPTOR.output_format(),
                    ])
                .then_some(index)
            })
            .collect::<Vec<_>>();
        let [output_format_index] = output_format_positions.as_slice() else {
            bail!(
                "schema-bound Grok adapter argv must contain exactly one explicit streaming-json selection"
            );
        };
        let schema = grok::load_grok_output_schema_argv(output_schema)?;
        launch.argv.splice(
            *output_format_index..*output_format_index,
            ["--json-schema".to_string(), schema],
        );
        Ok(launch)
    }

    pub(crate) fn render_grok_os_argv(
        &self,
        context: &LaunchContext<'_>,
        output_schema: Option<&Path>,
    ) -> Result<Vec<OsString>> {
        if self.grok_interaction_protocol == GrokInteractionProtocol::AcpStdio {
            return Ok(self
                .render(context)?
                .argv
                .into_iter()
                .map(OsString::from)
                .collect());
        }
        Ok(self
            .render_grok_with_output_schema(context, output_schema)?
            .argv
            .into_iter()
            .map(OsString::from)
            .collect())
    }

    /// Render the only Cursor argv admitted by the managed bridge. Operator
    /// argv, environment, cwd-flag, capture, and stdin overrides are refused;
    /// the selected executable pathname remains the source-pin input.
    pub(crate) fn render_managed_cursor_argv(
        &self,
        context: &LaunchContext<'_>,
    ) -> Result<Vec<String>> {
        let mut expected = Self::defaults_for(AdapterId::Cursor);
        expected.binary = self.binary.clone();
        if self.env_passthrough != expected.env_passthrough
            || self.working_dir_flag != expected.working_dir_flag
            || self.output_capture != OutputCaptureMode::Stdout
            || !self.feed_prompt_on_stdin
            || self.grok_interaction_protocol != GrokInteractionProtocol::default()
            || self.argument_template != Self::defaults_for(AdapterId::Cursor).argument_template
        {
            bail!("managed Cursor refuses operator launch overrides");
        }
        if !context.cwd.is_absolute() {
            bail!("managed Cursor workspace must be absolute");
        }
        // The bound 414/357/361/156 chunk set belongs to Cursor's hidden ACP
        // command. Print mode loads a different, unbound constructor and is not
        // an admissible substitute. Model and effort travel in the parent ACP
        // session requests rather than on the vendor command line.
        Ok(vec!["acp".to_string()])
    }

    /// Fail-closed argv for a subprocess runtime. Callers must propagate the
    /// error: an empty vector is a successful Codex/empty-template render, not a
    /// substitute for a configuration failure.
    pub fn render_os_argv(&self, context: &LaunchContext<'_>) -> Result<Vec<OsString>> {
        Ok(self
            .render(context)?
            .argv
            .into_iter()
            .map(OsString::from)
            .collect())
    }

    /// Small scripted-transport seam used by adapter conformance tests and diagnostics.
    pub fn execute(&self, context: &LaunchContext<'_>) -> Result<AdapterRun> {
        let launch = self.render(context)?;
        let resolved = resolve_binary(&launch.program)?;
        if launch
            .argv
            .windows(2)
            .any(|args| args == ["--sandbox", "off"])
        {
            bail!("Grok inner sandbox off requires the verified ExternalGrok runner; uncontained adapter execution refused");
        }
        // A Vibe descriptor that renders the parent-owned result directory is
        // the production Vibe shape; its confinement proof is enforced by the
        // external production path, never by this generic in-process runner.
        if self
            .argument_template
            .iter()
            .any(|token| token == "{vibe_output_dir}")
        {
            bail!(
                "uncontained Vibe adapter execution refused; the exact immutable Vibe contract \
                 must be verified by the external production launch path"
            );
        }
        self.execute_rendered(context, launch, &resolved)
    }

    /// Explicit synthetic transport seam; absent from production builds.
    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn execute_scripted_fixture(
        &self,
        context: &LaunchContext<'_>,
    ) -> Result<AdapterRun> {
        let launch = self.render(context)?;
        let resolved = resolve_binary(&launch.program)?;
        self.execute_rendered(context, launch, &resolved)
    }

    fn execute_rendered(
        &self,
        context: &LaunchContext<'_>,
        launch: LaunchSpec,
        resolved: &Path,
    ) -> Result<AdapterRun> {
        let mut command = Command::new(resolved);
        command
            .args(&launch.argv)
            .current_dir(&launch.cwd)
            .envs(&launch.env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.feed_prompt_on_stdin {
            command.stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }
        let mut child = command.spawn().with_context(|| {
            format!(
                "failed to launch runtime binary {}",
                launch.program.display()
            )
        })?;
        if self.feed_prompt_on_stdin {
            let prompt = std::fs::read(context.prompt).with_context(|| {
                format!(
                    "failed to read prompt file {} for stdin",
                    context.prompt.display()
                )
            })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(&prompt).with_context(|| {
                    format!(
                        "failed to write prompt stdin for {}",
                        launch.program.display()
                    )
                })?;
            }
        }
        let output = child.wait_with_output().with_context(|| {
            format!(
                "failed to wait for runtime binary {}",
                launch.program.display()
            )
        })?;
        let captured = match launch.output_capture {
            OutputCaptureMode::OutputFile => std::fs::read(context.output).unwrap_or_default(),
            OutputCaptureMode::Stdout => output.stdout.clone(),
            OutputCaptureMode::StdoutAndStderr => {
                [output.stdout.clone(), output.stderr.clone()].concat()
            }
        };
        Ok(AdapterRun {
            argv: launch.argv,
            status: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
            captured,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchContext<'a> {
    pub prompt: &'a Path,
    pub model: Option<&'a str>,
    pub effort: Option<&'a str>,
    pub cwd: &'a Path,
    pub output: &'a Path,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: PathBuf,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub output_capture: OutputCaptureMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterRun {
    pub argv: Vec<String>,
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub captured: Vec<u8>,
}

/// Linux `MAX_ARG_STRLEN` is 32 pages (131072). Stay one byte under so a
/// `{prompt_text}` argv element cannot hit `E2BIG` on that cap.
const MAX_PROMPT_TEXT_ARGV_BYTES: u64 = 131_072 - 1;

fn read_prompt_text_for_argv(path: &Path) -> Result<String> {
    let text = crate::safe_state::BoundedRegularReader::read_utf8(path, MAX_PROMPT_TEXT_ARGV_BYTES)
        .with_context(|| {
            format!(
                "failed to read prompt file {} for {{prompt_text}}",
                path.display()
            )
        })?;
    if text.contains('\0') {
        bail!(
            "prompt file {} for {{prompt_text}} contains a NUL byte and cannot be passed as argv",
            path.display()
        );
    }
    Ok(text)
}

fn drop_empty_placeholder_pair(argv: &mut Vec<String>) {
    if argv
        .last()
        .is_some_and(|token| is_paired_option_flag(token))
    {
        argv.pop();
    }
}

fn is_paired_option_flag(token: &str) -> bool {
    token.starts_with('-') && token != "-" && token != "--" && !token.contains('=')
}

/// Operator `MACO_<RUNTIME>_ENV` lists are comma-separated. Empty names are
/// dropped; denied names are omitted so a live insert after `allowed_env`
/// cannot reinstate them.
fn env_passthrough_names_from_operator_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .filter(|name| denied_passthrough_env_reason(name).is_none())
        .map(str::to_string)
        .collect()
}

/// Parse a comma-separated passthrough list and refuse any denied name.
pub fn parse_env_passthrough_list(raw: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for name in raw
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        screen_env_passthrough_name(name)?;
        if !names.iter().any(|existing| existing == name) {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

/// Refuse a passthrough name that would undo worker environment hardening.
pub fn screen_env_passthrough_name(name: &str) -> Result<()> {
    if let Some(reason) = denied_passthrough_env_reason(name) {
        bail!("refused runtime adapter env passthrough '{name}': {reason}");
    }
    Ok(())
}

fn collect_screened_passthrough_env(names: &[String]) -> Result<BTreeMap<String, String>> {
    let mut environment = BTreeMap::new();
    for name in names {
        screen_env_passthrough_name(name)?;
        if let Ok(value) = env::var(name) {
            environment.insert(name.clone(), value);
        }
    }
    Ok(environment)
}

fn denied_passthrough_env_reason(name: &str) -> Option<&'static str> {
    if name.is_empty()
        || name.len() > 256
        || name.contains('=')
        || name.contains('\0')
        || name.bytes().any(|byte| byte.is_ascii_control())
    {
        return Some("malformed environment variable name");
    }
    let bytes = name.as_bytes();
    if bytes.starts_with(b"LD_") || bytes.starts_with(b"DYLD_") || bytes.starts_with(b"MALLOC_") {
        return Some("dynamic-loader or allocator hook");
    }
    match name {
        "BASH_ENV"
        | "ENV"
        | "SHELLOPTS"
        | "BASHOPTS"
        | "KSH_ENV"
        | "ZDOTDIR"
        | "PYTHONPATH"
        | "PYTHONHOME"
        | "PYTHONSTARTUP"
        | "PYTHONINSPECT"
        | "PYTHONUSERBASE"
        | "PERL5OPT"
        | "PERL5LIB"
        | "PERLLIB"
        | "PERL5DB"
        | "RUBYOPT"
        | "RUBYLIB"
        | "NODE_OPTIONS"
        | "NODE_PATH"
        | "GCONV_PATH"
        | "LOCPATH"
        | "JAVA_TOOL_OPTIONS"
        | "_JAVA_OPTIONS"
        | "JDK_JAVA_OPTIONS"
        | "CLASSPATH"
        | "LUA_PATH"
        | "LUA_CPATH"
        | "LUA_INIT"
        | "PHPRC"
        | "PHP_INI_SCAN_DIR"
        | "RUSTC_WRAPPER"
        | "RUSTC_WORKSPACE_WRAPPER"
        | "GIT_EXEC_PATH"
        | "GIT_TEMPLATE_DIR" => Some("shell-startup or interpreter code-loading hook"),
        "ANTHROPIC_API_KEY" | "OPENAI_API_KEY" | "CODEX_API_KEY" | "CODEX_ACCESS_TOKEN" => {
            Some("credential name tracked by the redactor")
        }
        _ => None,
    }
}

fn resolve_binary(binary: &Path) -> Result<PathBuf> {
    if binary.components().count() > 1 {
        if binary.is_file() {
            return Ok(binary.to_path_buf());
        }
        bail!("runtime binary '{}' is missing", binary.display());
    }
    env::var_os("PATH")
        .as_deref()
        .into_iter()
        .flat_map(env::split_paths)
        .map(|dir| dir.join(binary))
        .find(|candidate| candidate.is_file())
        .with_context(|| format!("runtime binary '{}' is missing", binary.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn grok_protocol_identity_preserves_legacy_wire_values_without_live_preference_gates(
    ) -> Result<()> {
        for (wire, legacy) in [
            ("grok-4.6-xhigh", TypedRuntime::Grok46Xhigh),
            ("grok-4.7-xhigh", TypedRuntime::Grok47Xhigh),
        ] {
            let encoded = serde_json::to_string(&legacy)?;
            assert_eq!(encoded, format!("\"{wire}\""));
            assert_eq!(serde_json::from_str::<TypedRuntime>(&encoded)?, legacy);
        }
        for (model, effort) in [
            ("grok-4.7", "high"),
            ("grok-4.7-build-fast", "low"),
            ("grok-4.5", "medium"),
            ("fixture-native-menu", "none"),
        ] {
            assert_eq!(
                TypedRuntime::from_launch(AdapterId::Grok, Some(model), Some(effort)),
                Some(TypedRuntime::GrokHeadlessStreamingJson)
            );
        }
        // An option id has no implicit mapping to a canonical effort value.
        assert!(
            TypedRuntime::from_launch(AdapterId::Grok, Some("grok-4.7"), Some("deep")).is_none()
        );
        Ok(())
    }

    #[test]
    fn grok_headless_proof_does_not_qualify_acp_by_model_name() -> Result<()> {
        let config = RuntimeAdapterConfig::try_from_adapter_environment_vars(
            AdapterId::Grok,
            &[("MACO_GROK_INTERACTION_PROTOCOL", "acp_stdio")],
        )?;
        for (model, effort) in [
            ("grok-4.6", "xhigh"),
            ("grok-4.7", "high"),
            ("grok-4.7-build-fast", "low"),
        ] {
            let context = launch_context(
                Path::new("prompt.txt"),
                Some(model),
                Some(effort),
                Path::new("/tmp/work"),
                Path::new("out.txt"),
            );
            let launch = config.render(&context)?;
            assert!(launch.argv.iter().any(|argument| argument == "stdio"));
            assert!(config
                .typed_runtime_contract(AdapterId::Grok, &context)
                .is_none());
            assert_eq!(
                config.capabilities_for_launch(AdapterId::Grok, &context),
                AdapterId::Grok.capabilities()
            );
        }
        Ok(())
    }

    #[test]
    fn grok_acp_proof_binds_actual_process_and_keeps_protocols_distinct() -> Result<()> {
        use crate::process_runner::{EnvironmentMode, ProcessCommand, ProcessSpec, StdinMode};
        let config = RuntimeAdapterConfig::try_from_adapter_environment_vars(
            AdapterId::Grok,
            &[("MACO_GROK_INTERACTION_PROTOCOL", "acp_stdio")],
        )?;
        let workspace = tempfile::tempdir()?;
        let context = launch_context(
            Path::new("prompt.txt"),
            Some("fixture-catalog-model"),
            Some("high"),
            workspace.path(),
            Path::new("out.txt"),
        );
        // Forced values replace conflicting enablement while preserving other
        // admitted environment values. They are delivered to the process, not
        // merely supplied to a proof-only predicate.
        let mut environment = BTreeMap::from([
            ("GROK_SUBAGENTS".to_string(), "1".to_string()),
            ("GROK_MEMORY".to_string(), "1".to_string()),
            ("OTHER".to_string(), "retained".to_string()),
        ]);
        grok::GROK_ACP_RUNTIME_DESCRIPTOR.apply_required_environment(&mut environment);
        assert_eq!(
            environment.get("OTHER").map(String::as_str),
            Some("retained")
        );
        let process = ProcessSpec::direct(
            "ACP proof fixture",
            config.binary_path(),
            config.render_os_argv(&context)?,
            context.cwd,
            1024,
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_stdin(StdinMode::Interactive);
        let proof = config
            .grok_acp_process_contract(&context, &process)
            .expect("immutable ACP process has a distinct bounded proof");
        assert_eq!(proof.runtime(), TypedRuntime::GrokAcpStdio);
        assert!(proof.subagents_disabled());
        assert_eq!(
            proof.capabilities().side_effect_confinement,
            SideEffectConfinement::Verified
        );
        assert_eq!(
            proof.capabilities().blocking_pre_action_callback,
            BlockingPreActionCallback::None
        );
        assert_eq!(
            proof.capabilities().session_resume,
            SessionResume::Unsupported
        );
        assert!(proof.parse_output(b"{\"type\":\"done\"}\n").is_err());
        assert!(proof.usage_status(b"{}").is_err());
        assert!(config
            .typed_runtime_contract(AdapterId::Grok, &context)
            .is_none());
        assert_eq!(
            config.capabilities_for_launch(AdapterId::Grok, &context),
            AdapterId::Grok.capabilities()
        );
        for key in ["GROK_SUBAGENTS", "GROK_MEMORY"] {
            for value in [None, Some("1")] {
                let mut changed = process.clone();
                let EnvironmentMode::ClearAndSet(environment) = &mut changed.environment else {
                    unreachable!();
                };
                match value {
                    Some(value) => {
                        environment.insert(key.to_string(), value.to_string());
                    }
                    None => {
                        environment.remove(key);
                    }
                }
                assert!(
                    config
                        .grok_acp_process_contract(&context, &changed)
                        .is_none(),
                    "{key}={value:?}"
                );
            }
        }
        let mut changed = process.clone();
        changed.environment = EnvironmentMode::Inherit;
        assert!(config
            .grok_acp_process_contract(&context, &changed)
            .is_none());
        changed = process.clone();
        changed.current_dir = workspace.path().join("elsewhere");
        assert!(config
            .grok_acp_process_contract(&context, &changed)
            .is_none());
        changed = process.clone();
        changed.stdin = StdinMode::Null;
        assert!(config
            .grok_acp_process_contract(&context, &changed)
            .is_none());
        changed = process.clone();
        let ProcessCommand::Direct { args, .. } = &mut changed.command else {
            unreachable!();
        };
        args.push("--leader".into());
        assert!(config
            .grok_acp_process_contract(&context, &changed)
            .is_none());
        let mut changed_config = config.clone();
        changed_config
            .env_passthrough
            .push("GROK_SUBAGENTS".to_string());
        assert!(changed_config
            .grok_acp_process_contract(&context, &process)
            .is_none());
        changed_config = config.clone();
        changed_config
            .argument_template
            .retain(|arg| arg != "--no-leader");
        assert!(changed_config
            .grok_acp_process_contract(&context, &process)
            .is_none());
        assert!(RuntimeAdapterConfig::defaults_for(AdapterId::Grok)
            .grok_acp_process_contract(&context, &process)
            .is_none());
        Ok(())
    }

    #[test]
    fn selection_precedence_is_cli_then_assignment_then_codex() {
        assert_eq!(resolve_runtime(None, None), RuntimeId::Codex);
        assert_eq!(
            resolve_runtime(None, Some(RuntimeId::Grok)),
            RuntimeId::Grok
        );
        assert_eq!(
            resolve_runtime(Some(RuntimeId::Cursor), Some(RuntimeId::Grok)),
            RuntimeId::Cursor
        );
    }

    fn launch_context<'a>(
        prompt: &'a Path,
        model: Option<&'a str>,
        effort: Option<&'a str>,
        cwd: &'a Path,
        output: &'a Path,
    ) -> LaunchContext<'a> {
        LaunchContext {
            prompt,
            model,
            effort,
            cwd,
            output,
        }
    }

    #[test]
    fn grok_defaults_match_real_cli_and_capture_stdout() -> Result<()> {
        let config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
        assert_eq!(config.binary_path(), Path::new("grok"));
        assert_eq!(config.output_capture, OutputCaptureMode::Stdout);
        assert!(!config.feed_prompt_on_stdin);
        assert_eq!(
            config.argument_template,
            [
                "--no-auto-update",
                "--prompt-file",
                "{prompt}",
                "--model",
                "{model}",
                "--reasoning-effort",
                "{effort}",
                "--cwd",
                "{cwd}",
                "--output-format",
                "streaming-json",
                "--sandbox",
                grok::GROK_INNER_SANDBOX_PROFILE,
                "--always-approve",
                "--disable-web-search",
                "--no-memory",
                "--no-subagents",
                "--no-leader",
            ]
        );

        let spec = config.render(&launch_context(
            Path::new("prompt.txt"),
            Some("grok-4.6"),
            Some("xhigh"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "--no-auto-update",
                "--prompt-file",
                "prompt.txt",
                "--model",
                "grok-4.6",
                "--reasoning-effort",
                "xhigh",
                "--cwd",
                "/tmp/work",
                "--output-format",
                "streaming-json",
                "--sandbox",
                grok::GROK_INNER_SANDBOX_PROFILE,
                "--always-approve",
                "--disable-web-search",
                "--no-memory",
                "--no-subagents",
                "--no-leader",
            ]
        );
        assert_eq!(spec.output_capture, OutputCaptureMode::Stdout);
        assert!(!spec.argv.iter().any(|arg| arg == "--output"));
        Ok(())
    }

    #[test]
    fn lower_grok_efforts_keep_exact_launch_and_containment_proof() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        for effort in ["low", "medium"] {
            let mut config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
            let context = launch_context(
                Path::new("prompt"),
                Some("grok-4.6"),
                Some(effort),
                workspace.path(),
                Path::new("report"),
            );
            let proof = config
                .typed_runtime_contract(AdapterId::Grok, &context)
                .expect("bounded lower-effort contract");
            assert!(
                proof.has_bounded_cwd() && proof.has_bounded_output() && proof.subagents_disabled()
            );
            let argv = config.render(&context)?.argv;
            assert!(argv
                .windows(2)
                .any(|pair| pair == ["--reasoning-effort", effort]));
            assert!(!argv.iter().any(|arg| arg == "xhigh"));
            config
                .argument_template
                .retain(|arg| arg != "--no-subagents");
            assert!(config
                .typed_runtime_contract(AdapterId::Grok, &context)
                .is_none());
        }
        Ok(())
    }

    #[test]
    fn grok_schema_argv_is_one_exact_value_and_keeps_streaming_safety_flags() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let schema = temp.path().join("worker-report.schema.json");
        fs::write(
            &schema,
            "{\n  \"type\": \"object\", \"required\": [\"accepted\"]\n}\n",
        )?;
        let mut config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
        let immutable = config.argument_template.clone();
        config.replace_operator_argument_template(
            AdapterId::Grok,
            "--json-schema {} --permission-mode dontAsk",
        );
        assert_eq!(config.argument_template, immutable);
        let context = launch_context(
            Path::new("prompt.txt"),
            Some("grok-4.6"),
            Some("xhigh"),
            temp.path(),
            Path::new("out.txt"),
        );
        let spec = config.render_grok_with_output_schema(&context, Some(&schema))?;
        assert_eq!(
            spec.argv,
            [
                "--no-auto-update",
                "--prompt-file",
                "prompt.txt",
                "--model",
                "grok-4.6",
                "--reasoning-effort",
                "xhigh",
                "--cwd",
                temp.path().to_string_lossy().as_ref(),
                "--json-schema",
                r#"{"required":["accepted"],"type":"object"}"#,
                "--output-format",
                "streaming-json",
                "--sandbox",
                grok::GROK_INNER_SANDBOX_PROFILE,
                "--always-approve",
                "--disable-web-search",
                "--no-memory",
                "--no-subagents",
                "--no-leader",
            ]
        );
        assert_eq!(
            spec.argv
                .iter()
                .filter(|argument| argument.as_str() == "--json-schema")
                .count(),
            1
        );
        assert!(config
            .typed_runtime_contract_with_output_schema(AdapterId::Grok, &context, Some(&schema),)
            .is_some());

        let mut injected = config;
        injected.argument_template.push("--json-schema".to_string());
        injected.argument_template.push("{prompt}".to_string());
        let error = injected
            .render_grok_with_output_schema(&context, Some(&schema))
            .expect_err("template-provided schema flag must fail closed")
            .to_string();
        assert!(
            error.contains("operator-controlled --json-schema"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn empty_model_drops_the_preceding_flag_instead_of_shifting_argv() -> Result<()> {
        let spec = RuntimeAdapterConfig::defaults(RuntimeId::Grok).render(&launch_context(
            Path::new("prompt.txt"),
            None,
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "--no-auto-update",
                "--prompt-file",
                "prompt.txt",
                "--reasoning-effort",
                "high",
                "--cwd",
                "/tmp/work",
                "--output-format",
                "streaming-json",
                "--sandbox",
                grok::GROK_INNER_SANDBOX_PROFILE,
                "--always-approve",
                "--disable-web-search",
                "--no-memory",
                "--no-subagents",
                "--no-leader",
            ]
        );
        Ok(())
    }

    #[test]
    fn empty_model_and_effort_drop_both_flag_pairs() -> Result<()> {
        let spec = RuntimeAdapterConfig::defaults(RuntimeId::Grok).render(&launch_context(
            Path::new("prompt.txt"),
            None,
            None,
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "--no-auto-update",
                "--prompt-file",
                "prompt.txt",
                "--cwd",
                "/tmp/work",
                "--output-format",
                "streaming-json",
                "--sandbox",
                grok::GROK_INNER_SANDBOX_PROFILE,
                "--always-approve",
                "--disable-web-search",
                "--no-memory",
                "--no-subagents",
                "--no-leader",
            ]
        );
        Ok(())
    }

    #[test]
    fn empty_cursor_model_drops_the_preceding_flag() -> Result<()> {
        let spec = RuntimeAdapterConfig::defaults(RuntimeId::Cursor).render(&launch_context(
            Path::new("prompt.txt"),
            None,
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "-p",
                "--trust",
                "--workspace",
                "/tmp/work",
                "--output-format",
                "text",
            ]
        );
        Ok(())
    }

    #[test]
    fn repeated_placeholders_render_the_same_value() -> Result<()> {
        let config = RuntimeAdapterConfig {
            argument_template: vec![
                "--model".into(),
                "{model}".into(),
                "--fallback-model".into(),
                "{model}".into(),
            ],
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let spec = config.render(&launch_context(
            Path::new("prompt.txt"),
            Some("grok-4.6"),
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            ["--model", "grok-4.6", "--fallback-model", "grok-4.6"]
        );
        Ok(())
    }

    #[test]
    fn prompt_text_refuses_an_argv_oversized_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let prompt = dir.path().join("prompt.txt");
        fs::write(
            &prompt,
            vec![b'a'; (MAX_PROMPT_TEXT_ARGV_BYTES as usize) + 1],
        )?;
        let config = RuntimeAdapterConfig::defaults_for(AdapterId::GeminiCli);
        let error = config
            .render(&launch_context(
                &prompt,
                Some("gemini-2.5-pro"),
                None,
                Path::new("/tmp/work"),
                Path::new("out.txt"),
            ))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("bounded read limit") || error.contains("{prompt_text}"),
            "unexpected render error: {error}"
        );
        Ok(())
    }

    #[test]
    fn grok_operator_argument_override_cannot_replace_the_immutable_descriptor() -> Result<()> {
        let mut config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
        let immutable = config.argument_template.clone();
        config.replace_operator_argument_template(AdapterId::Grok, "--prompt-file {prompt}");
        let spec = config.render(&launch_context(
            Path::new("prompt.txt"),
            Some("grok-4.6"),
            Some("xhigh"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(config.argument_template, immutable);
        assert_eq!(
            spec.argv,
            [
                "--no-auto-update",
                "--prompt-file",
                "prompt.txt",
                "--model",
                "grok-4.6",
                "--reasoning-effort",
                "xhigh",
                "--cwd",
                "/tmp/work",
                "--output-format",
                "streaming-json",
                "--sandbox",
                grok::GROK_INNER_SANDBOX_PROFILE,
                "--always-approve",
                "--disable-web-search",
                "--no-memory",
                "--no-subagents",
                "--no-leader",
            ]
        );
        assert_eq!(spec.output_capture, OutputCaptureMode::Stdout);

        config.replace_operator_argument_template(
            AdapterId::Grok,
            "--no-subagents --prompt-file {prompt} --no-subagents",
        );
        assert_eq!(config.argument_template, immutable);
        assert_eq!(
            config
                .argument_template
                .iter()
                .filter(|argument| argument.as_str() == GROK_NO_SUBAGENTS_ARG)
                .count(),
            1
        );
        assert_eq!(
            config.argument_template.last().map(String::as_str),
            Some("--no-leader")
        );

        let mut cursor = RuntimeAdapterConfig::defaults(RuntimeId::Cursor);
        cursor.replace_operator_argument_template(AdapterId::Cursor, "--prompt-file {prompt}");
        let cursor_spec = cursor.render(&launch_context(
            Path::new("prompt.txt"),
            Some("sonnet-4"),
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(cursor_spec.argv, ["--prompt-file", "prompt.txt"]);
        Ok(())
    }

    #[test]
    fn grok_headless_approval_is_immutable_across_restoration_and_overrides() -> Result<()> {
        let immutable = grok::GROK_RUNTIME_DESCRIPTOR.immutable_argument_template();
        assert_eq!(
            immutable
                .iter()
                .filter(|argument| argument.as_str() == GROK_ALWAYS_APPROVE_ARG)
                .count(),
            1
        );

        let mut restored = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
        restored
            .argument_template
            .retain(|argument| argument != GROK_ALWAYS_APPROVE_ARG);
        restored
            .argument_template
            .extend(["--permission-mode".to_string(), "dontAsk".to_string()]);
        restored.restore_immutable_grok_descriptor();
        assert_eq!(restored.argument_template, immutable);

        restored.replace_operator_argument_template(
            AdapterId::Grok,
            "--prompt-file {prompt} --permission-mode dontAsk",
        );
        assert_eq!(restored.argument_template, immutable);
        let workspace = tempfile::tempdir()?;
        let context = launch_context(
            Path::new("prompt.txt"),
            Some("grok-4.6"),
            Some("xhigh"),
            workspace.path(),
            Path::new("out.txt"),
        );
        let rendered = restored.render(&context)?;
        assert_eq!(
            rendered
                .argv
                .iter()
                .filter(|argument| argument.as_str() == GROK_ALWAYS_APPROVE_ARG)
                .count(),
            1
        );
        assert!(restored
            .typed_runtime_contract(AdapterId::Grok, &context)
            .is_some());

        let mut removed = restored.clone();
        removed
            .argument_template
            .retain(|argument| argument != GROK_ALWAYS_APPROVE_ARG);
        assert!(removed
            .typed_runtime_contract(AdapterId::Grok, &context)
            .is_none());

        let mut duplicated = restored;
        duplicated
            .argument_template
            .push(GROK_ALWAYS_APPROVE_ARG.to_string());
        assert!(duplicated
            .typed_runtime_contract(AdapterId::Grok, &context)
            .is_none());
        Ok(())
    }

    #[test]
    fn grok_from_environment_keeps_defaults_without_overrides() {
        // The real operator may export MACO_GROK_BIN while running tests.
        // Exercise an absent-override lookup without mutating process globals.
        let config = RuntimeAdapterConfig::load_adapter_environment(AdapterId::Grok, |_| {
            Err(env::VarError::NotPresent)
        });
        assert_eq!(config, RuntimeAdapterConfig::defaults(RuntimeId::Grok));
    }

    #[test]
    fn grok_checked_loader_defaults_and_refuses_invalid_protocol() -> Result<()> {
        let absent = RuntimeAdapterConfig::try_from_adapter_environment_vars(AdapterId::Grok, &[])?;
        assert_eq!(absent, RuntimeAdapterConfig::defaults(RuntimeId::Grok));
        assert_eq!(
            absent.grok_interaction_protocol(),
            GrokInteractionProtocol::HeadlessStreamingJson
        );

        let explicit_default = RuntimeAdapterConfig::try_from_adapter_environment_vars(
            AdapterId::Grok,
            &[("MACO_GROK_INTERACTION_PROTOCOL", "headless_streaming_json")],
        )?;
        assert_eq!(
            explicit_default.grok_interaction_protocol(),
            GrokInteractionProtocol::HeadlessStreamingJson
        );
        assert_eq!(
            explicit_default.argument_template,
            grok::GROK_RUNTIME_DESCRIPTOR.immutable_argument_template()
        );

        let error = RuntimeAdapterConfig::try_from_adapter_environment_vars(
            AdapterId::Grok,
            &[("MACO_GROK_INTERACTION_PROTOCOL", "native")],
        )
        .expect_err("unsupported protocol must fail closed");
        let message = error.to_string();
        assert!(
            message.contains("MACO_GROK_INTERACTION_PROTOCOL"),
            "{message}"
        );
        assert!(message.contains("native"), "{message}");

        let cursor = RuntimeAdapterConfig::try_from_adapter_environment_vars(
            AdapterId::Cursor,
            &[("MACO_GROK_INTERACTION_PROTOCOL", "native")],
        )?;
        assert_eq!(cursor, RuntimeAdapterConfig::defaults(RuntimeId::Cursor));
        Ok(())
    }

    #[test]
    fn deepseek_loader_keeps_the_headless_contract_despite_operator_overrides() -> Result<()> {
        let config = RuntimeAdapterConfig::try_from_adapter_environment_vars(
            AdapterId::DeepSeek,
            &[
                ("MACO_DSH_ARGS", "--profile acp --add-dir /tmp"),
                ("MACO_DSH_STDIN_PROMPT", "0"),
                ("MACO_DSH_OUTPUT_CAPTURE", "output_file"),
                ("MACO_DSH_CWD_FLAG", "--cwd"),
                (
                    "MACO_DSH_ENV",
                    "DSH_HOME,DSH_PERMISSION_MODE,DSH_TELEMETRY_OTLP_URL",
                ),
                ("MACO_DSH_BIN", "/opt/dsh"),
            ],
        )?;
        assert_eq!(
            config.argument_template,
            deepseek::immutable_argument_template()
        );
        assert!(config.feed_prompt_on_stdin);
        assert_eq!(config.output_capture, OutputCaptureMode::Stdout);
        assert!(config.working_dir_flag.is_none());
        assert!(config.env_passthrough.is_empty());
        assert_eq!(config.binary_path(), Path::new("/opt/dsh"));
        let workspace = tempfile::tempdir()?;
        let prompt = workspace.path().join("prompt.txt");
        let output = workspace.path().join("out.txt");
        let spec = config.render(&launch_context(
            &prompt,
            Some("deepseek-v4-pro"),
            Some("high"),
            workspace.path(),
            &output,
        ))?;
        assert_eq!(spec.argv, deepseek::render_read_only_argv(&prompt, None)?);
        assert!(!spec.argv.iter().any(|arg| arg == "--add-dir"));
        assert!(spec.env.is_empty());
        Ok(())
    }

    #[test]
    fn grok_checked_loader_selects_immutable_acp_argv_despite_operator_args() -> Result<()> {
        let config = RuntimeAdapterConfig::try_from_adapter_environment_vars(
            AdapterId::Grok,
            &[
                ("MACO_GROK_INTERACTION_PROTOCOL", "acp_stdio"),
                (
                    "MACO_GROK_ARGS",
                    "--prompt-file {prompt} --permission-mode dontAsk streaming-json",
                ),
            ],
        )?;
        assert_eq!(
            config.grok_interaction_protocol(),
            GrokInteractionProtocol::AcpStdio
        );
        assert_eq!(
            config.argument_template,
            grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template()
        );
        let spec = config.render(&launch_context(
            Path::new("prompt.txt"),
            Some("grok-4.6"),
            Some("xhigh"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "--no-auto-update",
                "--sandbox",
                grok::GROK_ACP_INNER_SANDBOX_PROFILE,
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
        assert!(!spec
            .argv
            .iter()
            .any(|argument| argument == "streaming-json"));
        assert!(!spec.argv.iter().any(|argument| argument == "--prompt-file"));
        Ok(())
    }

    #[test]
    fn cursor_defaults_match_print_mode_and_capture_stdout() -> Result<()> {
        let config = RuntimeAdapterConfig::defaults(RuntimeId::Cursor);
        assert_eq!(config.binary_path(), Path::new("cursor-agent"));
        assert_eq!(config.output_capture, OutputCaptureMode::Stdout);
        assert!(config.feed_prompt_on_stdin);
        assert_eq!(
            config.argument_template,
            [
                "-p",
                "--trust",
                "--model",
                "{model}",
                "--workspace",
                "{cwd}",
                "--output-format",
                "text",
            ]
        );
        assert!(!config
            .argument_template
            .iter()
            .any(|arg| arg == "--effort" || arg == "--output" || arg == "{output}"));

        let spec = config.render(&launch_context(
            Path::new("prompt.txt"),
            Some("sonnet-4"),
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "-p",
                "--trust",
                "--model",
                "sonnet-4",
                "--workspace",
                "/tmp/work",
                "--output-format",
                "text",
            ]
        );
        Ok(())
    }

    #[test]
    fn gemini_defaults_expand_prompt_text_and_capture_stdout() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let prompt = dir.path().join("prompt.txt");
        fs::write(&prompt, "list the workspace files")?;
        let adapter = GeminiAdapter::from_environment();
        assert_eq!(adapter.adapter_id(), AdapterId::GeminiCli);
        assert_eq!(adapter.capabilities(), RuntimeCapabilities::GEMINI_CLI);
        let config = adapter.config();
        assert_eq!(config.binary_path(), Path::new("gemini"));
        assert_eq!(config.output_capture, OutputCaptureMode::Stdout);
        assert_eq!(
            config.argument_template,
            [
                "--prompt",
                "{prompt_text}",
                "--model",
                "{model}",
                "--output-format",
                "text",
            ]
        );

        let spec = config.render(&launch_context(
            &prompt,
            Some("gemini-2.5-pro"),
            None,
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "--prompt",
                "list the workspace files",
                "--model",
                "gemini-2.5-pro",
                "--output-format",
                "text",
            ]
        );
        Ok(())
    }

    #[test]
    fn claude_defaults_match_contained_native_worker_and_feed_prompt_on_stdin() -> Result<()> {
        let adapter = ClaudeCodeAdapter::from_environment();
        assert_eq!(adapter.adapter_id(), AdapterId::ClaudeCode);
        assert_eq!(adapter.capabilities(), RuntimeCapabilities::CLAUDE_CODE);
        assert!(!adapter.capabilities().admits_writable_release());
        let config = adapter.config();
        assert_eq!(
            config.binary_path(),
            Path::new(claude::CLAUDE_NATIVE_EXECUTABLE)
        );
        assert_eq!(config.output_capture, OutputCaptureMode::Stdout);
        assert!(config.feed_prompt_on_stdin);
        assert_eq!(
            config.argument_template,
            claude::immutable_argument_template()
        );

        let spec = config.render(&launch_context(
            Path::new("prompt.txt"),
            Some("sonnet"),
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert_eq!(
            spec.argv,
            [
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--include-partial-messages",
                "--bare",
                "--setting-sources",
                "",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--tools",
                "Read,Glob,Grep,Edit,Write",
                "--allowedTools",
                "Read,Glob,Grep,Edit,Write",
                "--model",
                "sonnet",
                "--effort",
                "high",
            ]
        );
        assert!(!spec
            .argv
            .iter()
            .any(|arg| arg == "--output" || arg == "--cwd"));
        for forbidden in [
            "--resume",
            "--continue",
            "--add-dir",
            "--plugin-dir",
            "--permission-mode",
            "Agent",
            "Task",
            "Bash",
            "WebFetch",
            "WebSearch",
        ] {
            assert!(!spec.argv.iter().any(|argument| argument == forbidden));
        }
        assert!(config.env_passthrough.is_empty());
        Ok(())
    }

    #[test]
    fn attached_claude_launch_injects_hosted_pretooluse_env() -> Result<()> {
        let mut adapter = ClaudeCodeAdapter::from_environment();
        let unattached = adapter.launch(&launch_context(
            Path::new("prompt.txt"),
            Some("sonnet"),
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        assert!(!unattached.env.contains_key("CLAUDE_CONFIG_DIR"));
        assert!(!unattached.argv.iter().any(|arg| arg == "--permission-mode"));

        let temp = tempfile::tempdir()?;
        adapter.attach_hosted_pretooluse(temp.path())?;
        let spec = adapter.launch(&launch_context(
            Path::new("prompt.txt"),
            Some("sonnet"),
            Some("high"),
            Path::new("/tmp/work"),
            Path::new("out.txt"),
        ))?;
        let host = adapter.hosted_callback().expect("attached host");
        assert_eq!(
            spec.env.get("CLAUDE_CONFIG_DIR"),
            Some(&host.claude_config_dir().display().to_string())
        );
        assert_eq!(
            spec.env.get("MACO_HOSTED_CALLBACK_DIR"),
            Some(&host.callback_dir().display().to_string())
        );
        assert!(spec
            .argv
            .windows(2)
            .any(|pair| pair == ["--permission-mode", "dontAsk"]));
        assert!(adapter.capabilities().admits_writable_release());
        Ok(())
    }

    #[test]
    fn gemini_prompt_text_fails_closed_when_the_file_is_missing() {
        let config = RuntimeAdapterConfig::defaults_for(AdapterId::GeminiCli);
        let error = config
            .render(&launch_context(
                Path::new("maco-missing-gemini-prompt.txt"),
                None,
                None,
                Path::new("."),
                Path::new("o"),
            ))
            .unwrap_err();
        assert!(error.to_string().contains("maco-missing-gemini-prompt.txt"));
    }

    #[test]
    fn codex_defaults_stay_empty_so_the_existing_execution_path_is_untouched() {
        let config = RuntimeAdapterConfig::defaults(RuntimeId::Codex);
        assert_eq!(config.binary_path(), Path::new("codex"));
        assert!(config.argument_template.is_empty());
        assert_eq!(config.output_capture, OutputCaptureMode::OutputFile);
        assert!(!config.feed_prompt_on_stdin);
    }

    #[test]
    fn renders_placeholders_and_passthrough_environment() -> Result<()> {
        let config = RuntimeAdapterConfig {
            binary: Some("scripted".into()),
            argument_template: vec!["{prompt}".into(), "{model}".into(), "{effort}".into()],
            env_passthrough: vec!["PATH".into()],
            working_dir_flag: Some("--cwd".into()),
            output_capture: OutputCaptureMode::Stdout,
            feed_prompt_on_stdin: false,
            grok_interaction_protocol: GrokInteractionProtocol::default(),
        };
        let spec = config.render(&LaunchContext {
            prompt: Path::new("prompt.txt"),
            model: Some("grok-model"),
            effort: Some("high"),
            cwd: Path::new("/tmp/work"),
            output: Path::new("out.txt"),
        })?;
        assert_eq!(
            spec.argv,
            ["prompt.txt", "grok-model", "high", "--cwd", "/tmp/work"]
        );
        assert!(spec.env.contains_key("PATH"));
        Ok(())
    }

    #[test]
    fn operator_env_list_drops_shell_startup_and_loader_hooks() {
        assert_eq!(
            env_passthrough_names_from_operator_list(
                "PATH,BASH_ENV, ENV, LD_PRELOAD,,DYLD_INSERT_LIBRARIES"
            ),
            vec!["PATH".to_string()]
        );
        assert!(env_passthrough_names_from_operator_list("BASH_ENV,LD_LIBRARY_PATH").is_empty());
    }

    #[test]
    fn parse_env_passthrough_list_refuses_denied_names() {
        assert_eq!(parse_env_passthrough_list("PATH").unwrap(), vec!["PATH"]);
        let error = parse_env_passthrough_list("PATH,BASH_ENV")
            .unwrap_err()
            .to_string();
        assert!(error.contains("BASH_ENV"), "{error}");
        assert!(
            error.contains("refused runtime adapter env passthrough"),
            "{error}"
        );
        let preload = parse_env_passthrough_list("LD_PRELOAD")
            .unwrap_err()
            .to_string();
        assert!(preload.contains("LD_PRELOAD"), "{preload}");
        let dyld = parse_env_passthrough_list("DYLD_LIBRARY_PATH")
            .unwrap_err()
            .to_string();
        assert!(dyld.contains("DYLD_LIBRARY_PATH"), "{dyld}");
        let credential = parse_env_passthrough_list("OPENAI_API_KEY")
            .unwrap_err()
            .to_string();
        assert!(credential.contains("OPENAI_API_KEY"), "{credential}");
    }

    #[test]
    fn render_refuses_unscreened_passthrough_environment() {
        let config = RuntimeAdapterConfig {
            env_passthrough: vec!["BASH_ENV".into()],
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let error = config
            .render(&launch_context(
                Path::new("prompt.txt"),
                Some("grok-4.6"),
                Some("high"),
                Path::new("/tmp/work"),
                Path::new("out.txt"),
            ))
            .unwrap_err()
            .to_string();
        assert!(error.contains("BASH_ENV"), "{error}");
        assert!(
            error.contains("refused runtime adapter env passthrough"),
            "{error}"
        );
    }

    #[test]
    fn missing_binary_is_fail_closed() {
        let config = RuntimeAdapterConfig {
            binary: Some("maco-definitely-missing-runtime".into()),
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let error = config
            .execute(&LaunchContext {
                prompt: Path::new("p"),
                model: None,
                effort: None,
                cwd: Path::new("."),
                output: Path::new("o"),
            })
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("maco-definitely-missing-runtime"));
    }

    #[test]
    fn unconfigured_binary_render_is_an_error_not_an_empty_argv() {
        let config = RuntimeAdapterConfig {
            binary: Some(PathBuf::new()),
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let error = config
            .render_os_argv(&launch_context(
                Path::new("prompt.txt"),
                Some("grok-4.6"),
                Some("high"),
                Path::new("/tmp/work"),
                Path::new("out.txt"),
            ))
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("runtime adapter binary is not configured"));
    }

    #[test]
    fn unknown_placeholder_render_is_an_error_not_an_empty_argv() {
        let config = RuntimeAdapterConfig {
            argument_template: vec!["--flag".into(), "{unknown}".into()],
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let error = config
            .render_os_argv(&launch_context(
                Path::new("prompt.txt"),
                Some("grok-4.6"),
                Some("high"),
                Path::new("/tmp/work"),
                Path::new("out.txt"),
            ))
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("unknown runtime adapter placeholder '{unknown}'"));
    }

    #[test]
    fn missing_prompt_text_file_render_is_an_error_not_an_empty_argv() {
        let config = RuntimeAdapterConfig {
            argument_template: vec!["--prompt".into(), "{prompt_text}".into()],
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let error = config
            .render_os_argv(&launch_context(
                Path::new("maco-missing-adapter-prompt.txt"),
                Some("grok-4.6"),
                Some("high"),
                Path::new("/tmp/work"),
                Path::new("out.txt"),
            ))
            .unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("maco-missing-adapter-prompt.txt"),
            "unexpected render error: {message}"
        );
        assert!(
            message.contains("{prompt_text}") || message.contains("prompt"),
            "unexpected render error: {message}"
        );
    }

    #[test]
    fn successful_render_os_argv_preserves_the_template() -> Result<()> {
        let argv =
            RuntimeAdapterConfig::defaults(RuntimeId::Grok).render_os_argv(&launch_context(
                Path::new("prompt.txt"),
                Some("grok-4.6"),
                Some("high"),
                Path::new("/tmp/work"),
                Path::new("out.txt"),
            ))?;
        assert_eq!(
            argv,
            [
                OsString::from("--no-auto-update"),
                OsString::from("--prompt-file"),
                OsString::from("prompt.txt"),
                OsString::from("--model"),
                OsString::from("grok-4.6"),
                OsString::from("--reasoning-effort"),
                OsString::from("high"),
                OsString::from("--cwd"),
                OsString::from("/tmp/work"),
                OsString::from("--output-format"),
                OsString::from("streaming-json"),
                OsString::from("--sandbox"),
                OsString::from(grok::GROK_INNER_SANDBOX_PROFILE),
                OsString::from("--always-approve"),
                OsString::from("--disable-web-search"),
                OsString::from("--no-memory"),
                OsString::from("--no-subagents"),
                OsString::from("--no-leader"),
            ]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn grok_inner_sandbox_off_cannot_use_uncontained_transport() {
        let config = RuntimeAdapterConfig {
            binary: Some(PathBuf::from("/bin/true")),
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let error = config
            .execute(&LaunchContext {
                prompt: Path::new("prompt"),
                model: Some("grok-4.6"),
                effort: Some("xhigh"),
                cwd: Path::new("/tmp"),
                output: Path::new("output"),
            })
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("uncontained adapter execution refused"));
    }

    #[cfg(unix)]
    #[test]
    fn scripted_transport_captures_output_and_nonzero_exit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let script = dir.path().join("runtime");
        fs::write(&script, "#!/bin/sh\nprintf 'captured'\nexit 7\n")?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
        let config = RuntimeAdapterConfig {
            binary: Some(script),
            argument_template: Vec::new(),
            output_capture: OutputCaptureMode::Stdout,
            ..RuntimeAdapterConfig::defaults(RuntimeId::Grok)
        };
        let run = config.execute(&LaunchContext {
            prompt: Path::new("p"),
            model: None,
            effort: None,
            cwd: dir.path(),
            output: &dir.path().join("o"),
        })?;
        assert_eq!(run.status, Some(7));
        assert_eq!(run.captured, b"captured");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn scripted_transport_can_feed_prompt_on_stdin() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let script = dir.path().join("runtime");
        let prompt = dir.path().join("prompt");
        fs::write(&script, "#!/bin/sh\ncat\n")?;
        fs::write(&prompt, "stdin-prompt")?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
        let config = RuntimeAdapterConfig {
            binary: Some(script),
            argument_template: Vec::new(),
            output_capture: OutputCaptureMode::Stdout,
            feed_prompt_on_stdin: true,
            ..RuntimeAdapterConfig::defaults(RuntimeId::Cursor)
        };
        let run = config.execute(&LaunchContext {
            prompt: &prompt,
            model: None,
            effort: None,
            cwd: dir.path(),
            output: &dir.path().join("o"),
        })?;
        assert_eq!(run.status, Some(0));
        assert_eq!(run.captured, b"stdin-prompt");
        Ok(())
    }

    #[test]
    fn non_codex_adapters_do_not_hardcode_codex_launch_or_writable_gates() -> Result<()> {
        for id in AdapterId::ALL {
            if id == AdapterId::Codex {
                continue;
            }
            let config = RuntimeAdapterConfig::defaults_for(id);
            assert_ne!(
                config.binary_path(),
                Path::new("codex"),
                "{id} must not launch the Codex binary"
            );
            assert!(
                config
                    .argument_template
                    .iter()
                    .all(|token| !token.to_ascii_lowercase().contains("codex")),
                "{id} launch template still names Codex"
            );
            assert_eq!(
                id.capabilities().writable_refusal(),
                Some("blocking_pre_action_callback != All"),
                "{id} writable gate must be capability-derived, not vendor-named"
            );
            let expected = if id == AdapterId::Fake {
                "writable_workspace == unsupported"
            } else {
                "side_effect_confinement != verified"
            };
            assert_eq!(
                id.writable_leaf_launch_refusal(),
                Some(expected),
                "{id} must not advertise unverified worktree writability"
            );
        }
        // Codex remains the unresolved default by operator policy.
        assert_eq!(resolve_runtime(None, None), RuntimeId::Codex);
        Ok(())
    }

    #[test]
    fn grok_usage_is_native_or_unobserved_and_codex_fake_contracts_stay_put() -> Result<()> {
        assert_eq!(
            AdapterId::Codex.capabilities().usage_reporting,
            UsageReporting::PerTurn
        );
        assert!(AdapterId::Codex.capabilities().admits_worktree_writable());
        assert_eq!(
            AdapterId::Fake.capabilities().usage_reporting,
            UsageReporting::None
        );
        assert_eq!(
            AdapterId::Fake.capabilities().worktree_writable_refusal(),
            Some("writable_workspace == unsupported")
        );
        assert!(!AdapterId::Fake.capabilities().admits_writable_release());
        assert_eq!(
            AdapterId::Grok.capabilities().usage_reporting,
            UsageReporting::None
        );
        let workspace = tempfile::tempdir()?;
        let context = launch_context(
            Path::new("prompt.txt"),
            Some("grok-4.6"),
            Some("xhigh"),
            workspace.path(),
            Path::new("out.txt"),
        );
        let contract = RuntimeAdapterConfig::defaults(RuntimeId::Grok)
            .typed_runtime_contract(AdapterId::Grok, &context)
            .expect("canonical Grok 4.6/xhigh contract");
        assert_eq!(
            contract.capabilities().usage_reporting,
            UsageReporting::None
        );
        assert!(contract.capabilities().admits_worktree_writable());
        assert!(!contract.capabilities().admits_writable_release());
        assert_eq!(
            contract.usage_status(
                b"{\"type\":\"end\",\"stopReason\":\"end_turn\",\"sessionId\":\"s\",\"requestId\":\"r\"}\n"
            )?,
            grok::GrokUsageStatus::NotProcessObservable
        );
        let native = contract.usage_status(
            concat!(
                "{\"type\":\"end\",\"stopReason\":\"end_turn\",\"sessionId\":\"s\",\"requestId\":\"r\",",
                "\"usage\":{\"input_tokens\":2,\"output_tokens\":1}}\n",
            )
            .as_bytes(),
        )?;
        let grok::GrokUsageStatus::Native(usage) = native else {
            panic!("exact native end usage must be preserved");
        };
        assert_eq!(usage.input_tokens(), 2);
        assert_eq!(usage.output_tokens(), 1);
        Ok(())
    }

    #[test]
    fn registry_constructs_every_known_adapter_without_vendor_gates() -> Result<()> {
        for id in AdapterId::ALL {
            let adapter = adapter_for(id);
            assert_eq!(adapter.adapter_id(), id);
            assert_eq!(adapter.capabilities(), id.capabilities());
            assert_eq!(
                adapter.config().binary_path(),
                if id == AdapterId::ClaudeCode {
                    Path::new(claude::CLAUDE_NATIVE_EXECUTABLE)
                } else {
                    Path::new(id.default_binary())
                }
            );
            assert!(
                !adapter.capabilities().admits_writable_release(),
                "{id} writable admission must come from the capability descriptor"
            );
        }
        let codex = adapter_for(AdapterId::Codex);
        assert!(codex.config().argument_template.is_empty());
        assert_eq!(codex.config().output_capture, OutputCaptureMode::OutputFile);
        Ok(())
    }

    #[test]
    fn shared_conformance_suite_covers_every_known_adapter() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let prompt = workspace.path().join("prompt.txt");
        let output = workspace.path().join("out.txt");
        for adapter in AdapterId::ALL {
            let config = RuntimeAdapterConfig::defaults_for(adapter);
            assert_eq!(
                config.binary_path(),
                if adapter == AdapterId::ClaudeCode {
                    Path::new(claude::CLAUDE_NATIVE_EXECUTABLE)
                } else {
                    Path::new(adapter.default_binary())
                }
            );
            assert!(
                adapter.capabilities().writable_refusal().is_some(),
                "{adapter} must refuse primary-writable release until a hosted All-callback exists"
            );
            if adapter == AdapterId::Codex {
                assert!(
                    adapter.capabilities().admits_worktree_writable(),
                    "Codex must retain verified managed-worktree admission"
                );
            } else {
                assert!(
                    adapter.capabilities().worktree_writable_refusal().is_some(),
                    "{adapter} must not claim managed-worktree writability without verified confinement"
                );
            }
            let capabilities = adapter.capabilities();
            assert_eq!(
                capabilities,
                AdapterId::parse(adapter.as_str()).unwrap().capabilities()
            );
            if adapter == AdapterId::GeminiCli {
                continue;
            }
            let spec = config.render(&launch_context(
                &prompt,
                Some("model"),
                Some("high"),
                workspace.path(),
                &output,
            ))?;
            assert_eq!(
                spec.program,
                PathBuf::from(if adapter == AdapterId::ClaudeCode {
                    claude::CLAUDE_NATIVE_EXECUTABLE
                } else {
                    adapter.default_binary()
                })
            );
            assert_eq!(spec.cwd, workspace.path());
        }
        Ok(())
    }

    const VERIFY_INSTALLED_CLIS_ENV: &str = "MACO_VERIFY_INSTALLED_CLIS";

    fn installed_cli_verification_enabled() -> bool {
        matches!(
            env::var(VERIFY_INSTALLED_CLIS_ENV).as_deref(),
            Ok("1") | Ok("true") | Ok("yes")
        )
    }

    fn installed_cli_help(binary: &str) -> Option<String> {
        let output = Command::new(binary).arg("--help").output().ok()?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        if text.trim().is_empty() {
            None
        } else {
            Some(text)
        }
    }

    fn require_installed_cli_help(binary: &str) -> String {
        installed_cli_help(binary)
            .unwrap_or_else(|| panic!("{VERIFY_INSTALLED_CLIS_ENV}=1 requires `{binary}` on PATH"))
    }

    fn assert_help_contains(help: &str, flags: &[&str], label: &str) {
        for flag in flags {
            assert!(help.contains(flag), "{label} missing {flag}");
        }
    }

    fn assert_grok_help_contract(help: &str, label: &str) {
        // --no-leader is a hidden, supported flag (already pinned for ACP).
        // Its parseability was checked against installed 1.0.60; public help
        // deliberately omits it. Descriptor tests pin it for headless too.
        assert_help_contains(
            help,
            &[
                "--prompt-file",
                "--model",
                "--cwd",
                "--json-schema",
                "--output-format",
                "streaming-json",
                "--sandbox",
                "--disable-web-search",
                "--no-memory",
                "--no-subagents",
            ],
            label,
        );
        assert!(
            help.contains("--effort") || help.contains("--reasoning-effort"),
            "{label} missing effort flag"
        );
        assert!(
            help.contains("models"),
            "{label} missing models catalog command"
        );
    }

    fn assert_cursor_help_contract(help: &str, label: &str) {
        assert_help_contains(
            help,
            &[
                "--print",
                "--model",
                "--workspace",
                "--output-format",
                "--trust",
            ],
            label,
        );
        assert!(
            !help.contains("--effort <"),
            "{label} grew a standalone --effort flag; revisit the adapter template"
        );
    }

    fn assert_claude_help_contract(help: &str, label: &str) {
        assert_help_contains(
            help,
            &[
                "--print",
                "--output-format",
                "--verbose",
                "--include-partial-messages",
                "--bare",
                "--setting-sources",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--tools",
                "--allowedTools",
                "--model",
                "--effort",
                "--resume",
                "--permission-mode",
            ],
            label,
        );
    }

    fn assert_gemini_help_contract(help: &str, label: &str) {
        assert_help_contains(
            help,
            &["--prompt", "--model", "--output-format", "--resume"],
            label,
        );
    }

    #[test]
    fn grok_template_flags_are_present_in_the_pinned_help_fixture() {
        assert_grok_help_contract(
            include_str!("fixtures/grok-help.txt"),
            "pinned grok help fixture",
        );
    }

    #[test]
    fn cursor_template_flags_are_present_in_the_pinned_help_fixture() {
        assert_cursor_help_contract(
            include_str!("fixtures/cursor-agent-help.txt"),
            "pinned cursor-agent help fixture",
        );
    }

    #[test]
    fn claude_template_flags_are_present_in_the_pinned_help_fixture() {
        assert_claude_help_contract(
            include_str!("fixtures/claude-help.txt"),
            "pinned claude help fixture",
        );
    }

    #[test]
    fn gemini_template_flags_are_present_in_the_pinned_help_fixture() {
        assert_gemini_help_contract(
            include_str!("fixtures/gemini-help.txt"),
            "pinned gemini help fixture",
        );
    }

    #[test]
    fn grok_template_flags_are_present_on_the_installed_cli() {
        if !installed_cli_verification_enabled() {
            return;
        }
        let help = require_installed_cli_help("grok");
        assert_grok_help_contract(&help, "installed grok help");
        assert_help_contains(
            &help,
            &[grok::GROK_RUNTIME_DESCRIPTOR.headless_approval_flag()],
            "installed grok help",
        );
        assert!(
            help.contains("Auto-approve all tool executions"),
            "installed grok help no longer documents the immutable headless approval behavior"
        );
    }

    #[test]
    fn cursor_template_flags_are_present_on_the_installed_cli() {
        if !installed_cli_verification_enabled() {
            return;
        }
        assert_cursor_help_contract(
            &require_installed_cli_help("cursor-agent"),
            "installed cursor-agent help",
        );
    }

    #[test]
    fn claude_template_flags_are_present_on_the_installed_cli() {
        if !installed_cli_verification_enabled() {
            return;
        }
        assert_claude_help_contract(
            &require_installed_cli_help(claude::CLAUDE_NATIVE_EXECUTABLE),
            "installed claude help",
        );
    }

    #[test]
    fn gemini_template_flags_are_present_on_the_installed_cli() {
        if !installed_cli_verification_enabled() {
            return;
        }
        assert_gemini_help_contract(
            &require_installed_cli_help("gemini"),
            "installed gemini help",
        );
    }
}
