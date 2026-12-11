//! Central libgit2 repository opening and repository-format extension policy.
//!
//! libgit2 rejects repository-format extensions it does not understand. MARS
//! deliberately opts in to `extensions.relativeWorktrees` because libgit2 can
//! resolve the relative linked-worktree metadata once the extension is
//! accepted. No other caller-defined extension is enabled here, so libgit2
//! continues to reject genuinely unknown extensions.

use anyhow::{bail, Context};
use git2::{Config, ConfigLevel, Error, ErrorCode, Repository};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Once, OnceLock},
    time::Duration,
};

use crate::process_runner::{
    run_process, ContainmentPolicy, EnvironmentMode, ProcessSpec, ProcessTreeEvidence, StdinMode,
};

const SUPPORTED_REPOSITORY_EXTENSIONS: &[&str] = &["relativeworktrees"];
const RELATIVE_WORKTREES_MINIMUM_GIT: (u32, u32, u32) = (2, 48, 0);
const RELATIVE_WORKTREES_GIT_REQUIREMENT: &str =
    "relative worktrees require Git 2.48.0 or newer; install or upgrade Git and retry";
const GIT_VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const GIT_VERSION_CAPTURE_BYTES: usize = 4096;

static REGISTER_REPOSITORY_EXTENSIONS: Once = Once::new();
static REPOSITORY_EXTENSION_REGISTRATION_ERROR: OnceLock<String> = OnceLock::new();

/// Registers MARS's deliberately supported repository-format extensions.
///
/// `git2::opts::set_extensions` mutates libgit2 process-global state without
/// internal synchronization. The `Once` makes every MARS registration path
/// share one synchronized mutation. Package binaries call this before Tokio
/// starts; the repository-open functions below also call it so direct library
/// entrypoints cannot bypass the policy.
#[doc(hidden)]
pub fn configure_libgit2_repository_extensions() -> Result<(), Error> {
    REGISTER_REPOSITORY_EXTENSIONS.call_once(|| {
        // SAFETY: `REGISTER_REPOSITORY_EXTENSIONS` serializes and limits this
        // process-global libgit2 mutation to one call. Package binaries invoke
        // this before starting worker threads, and all MARS repository opens
        // pass through this module.
        if let Err(error) = unsafe { git2::opts::set_extensions(SUPPORTED_REPOSITORY_EXTENSIONS) } {
            let _ = REPOSITORY_EXTENSION_REGISTRATION_ERROR.set(format!(
                "failed to register supported Git repository extensions: {error}"
            ));
        }
    });

    match REPOSITORY_EXTENSION_REGISTRATION_ERROR.get() {
        Some(message) => Err(Error::from_str(message)),
        None => Ok(()),
    }
}

pub(crate) fn open(path: impl AsRef<Path>) -> Result<Repository, Error> {
    configure_libgit2_repository_extensions()?;
    Repository::open(path)
}

pub(crate) fn open_bare(path: impl AsRef<Path>) -> Result<Repository, Error> {
    configure_libgit2_repository_extensions()?;
    Repository::open_bare(path)
}

pub(crate) fn discover(path: impl AsRef<Path>) -> Result<Repository, Error> {
    configure_libgit2_repository_extensions()?;
    Repository::discover(path)
}

/// Parses the numeric release from `git --version`, including vendor suffixes.
pub(crate) fn parse_git_version(output: &str) -> Option<(u32, u32, u32)> {
    let output = output.trim();
    if output.contains(['\r', '\n']) {
        return None;
    }
    let mut words = output.split_whitespace();
    if words.next()? != "git" || words.next()? != "version" {
        return None;
    }
    let mut components = words.next()?.splitn(3, '.');
    let parse_component = |component: &str| {
        if component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        component.parse::<u32>().ok()
    };
    let major = parse_component(components.next()?)?;
    let minor = parse_component(components.next()?)?;
    let patch_and_suffix = components.next()?;
    let patch_end = patch_and_suffix
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    let patch = parse_component(&patch_and_suffix[..patch_end])?;
    let suffix = &patch_and_suffix[patch_end..];
    if !suffix.is_empty()
        && (!matches!(suffix.as_bytes()[0], b'.' | b'-' | b'+')
            || !suffix
                .as_bytes()
                .get(1)
                .is_some_and(u8::is_ascii_alphanumeric))
    {
        return None;
    }
    Some((major, minor, patch))
}

pub(crate) fn git_version_supports_relative_worktrees(version: (u32, u32, u32)) -> bool {
    version >= RELATIVE_WORKTREES_MINIMUM_GIT
}

fn verify_git_version_output(output: &str) -> anyhow::Result<()> {
    let version = parse_git_version(output).with_context(|| {
        format!("{RELATIVE_WORKTREES_GIT_REQUIREMENT}: could not parse git --version output")
    })?;
    if !git_version_supports_relative_worktrees(version) {
        bail!(
            "{RELATIVE_WORKTREES_GIT_REQUIREMENT} (found {}.{}.{})",
            version.0,
            version.1,
            version.2
        );
    }
    Ok(())
}

/// Checks the host Git before a repository is made incompatible with older Git.
pub(crate) fn verify_host_git_supports_relative_worktrees() -> anyhow::Result<()> {
    #[cfg(test)]
    if let Some(output) = TEST_GIT_VERSION.with(|version| version.borrow().clone()) {
        return verify_git_version_output(&output);
    }

    let output = host_git_version().context(RELATIVE_WORKTREES_GIT_REQUIREMENT)?;
    verify_git_version_output(&output)
}

fn host_git_version() -> anyhow::Result<String> {
    #[cfg(unix)]
    let git = crate::merge::resolve_trusted_executable("git")
        .context("failed to locate a trusted Git executable")?;
    // The fixed direct invocation uses the native Windows executable search. The shared runner
    // supplies hidden-window launch, a deadline, bounded capture, and process cleanup.
    #[cfg(not(unix))]
    let git = std::path::PathBuf::from("git");
    let mut environment = BTreeMap::new();
    #[cfg(windows)]
    for key in ["SystemRoot", "WINDIR", "PATH", "PATHEXT"] {
        if let Ok(value) = std::env::var(key) {
            environment.insert(key.to_string(), value);
        }
    }
    for (key, value) in [
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
    ] {
        environment.insert(key.to_string(), value.to_string());
    }
    let output = run_process(
        ProcessSpec::direct(
            "Git relative worktrees capability check",
            git,
            ["--version"],
            std::env::temp_dir(),
            GIT_VERSION_CAPTURE_BYTES,
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(GIT_VERSION_TIMEOUT))
        .with_active_session_low_load()
        .with_containment(ContainmentPolicy::TrustedBestEffort),
    )
    .context("failed to run git --version")?;
    if output.timed_out {
        bail!("git --version exceeded its five-second deadline");
    }
    if output.stdout.is_truncated() || output.stderr.is_truncated() {
        bail!("git --version exceeded its output bound");
    }
    if output.process_error.is_some()
        || output.stdin_error.is_some()
        || matches!(output.process_tree, ProcessTreeEvidence::Unverified(_))
    {
        bail!("git --version process cleanup was not verified");
    }
    if !output.status.is_some_and(|status| status.success()) {
        bail!("git --version failed; verify that Git is installed and executable");
    }
    String::from_utf8(output.stdout.as_bytes().to_vec())
        .context("git --version output was not valid UTF-8")
}

fn local_repository_config(repo: &Repository) -> anyhow::Result<Config> {
    repo.config()
        .context("failed to read repository configuration")?
        .open_level(ConfigLevel::Local)
        .context("failed to open local repository configuration")
}

fn repository_format_version(config: &Config) -> anyhow::Result<i64> {
    match config.get_i64("core.repositoryformatversion") {
        Ok(version) => Ok(version),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(0),
        Err(error) => Err(error).context("invalid local core.repositoryformatversion"),
    }
}

fn relative_worktrees_extension_enabled(config: &Config) -> anyhow::Result<bool> {
    match config.get_bool("extensions.relativeworktrees") {
        Ok(enabled) => Ok(enabled),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(false),
        Err(error) => Err(error).context("invalid local extensions.relativeworktrees"),
    }
}

pub(crate) fn repository_has_relative_worktrees_enabled(repo: &Repository) -> anyhow::Result<bool> {
    let config = local_repository_config(repo)?;
    Ok(repository_format_version(&config)? >= 1 && relative_worktrees_extension_enabled(&config)?)
}

pub(crate) fn ensure_relative_worktrees_extension_enabled(repo: &Repository) -> anyhow::Result<()> {
    verify_host_git_supports_relative_worktrees()?;
    let mut config = local_repository_config(repo)?;
    let version = repository_format_version(&config)?;
    if !(0..=1).contains(&version) {
        bail!(
            "cannot enable relative worktrees with local core.repositoryformatversion={version}; expected 0 or 1"
        );
    }
    // Read and validate both values before the first write.
    let enabled = relative_worktrees_extension_enabled(&config)?;
    if version == 0 {
        config
            .set_i64("core.repositoryformatversion", 1)
            .context("failed to set local core.repositoryformatversion=1")?;
    }
    if !enabled {
        config
            .set_bool("extensions.relativeworktrees", true)
            .context("failed to enable local extensions.relativeworktrees")?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static TEST_GIT_VERSION: std::cell::RefCell<Option<String>> = const {
        std::cell::RefCell::new(None)
    };
}

/// A thread-bound override that restores an outer override on drop.
#[cfg(test)]
pub(crate) struct GitVersionTestGuard {
    previous: Option<String>,
    thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(test)]
impl Drop for GitVersionTestGuard {
    fn drop(&mut self) {
        TEST_GIT_VERSION.with(|version| {
            version.replace(self.previous.take());
        });
    }
}

#[cfg(test)]
pub(crate) fn set_git_version_for_test(version: &str) -> GitVersionTestGuard {
    GitVersionTestGuard {
        previous: TEST_GIT_VERSION.with(|value| value.replace(Some(version.to_string()))),
        thread_bound: std::marker::PhantomData,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_git_versions_and_vendor_suffixes() {
        for (output, expected) in [
            ("git version 2.48.0\n", (2, 48, 0)),
            ("git version 2.49.1.windows.1", (2, 49, 1)),
            ("git version 2.39.5 (Apple Git-154)", (2, 39, 5)),
            ("git version 2.48.0-rc1", (2, 48, 0)),
            ("git version 3.0.0", (3, 0, 0)),
        ] {
            assert_eq!(parse_git_version(output), Some(expected), "{output}");
        }
    }

    #[test]
    fn rejects_malformed_git_versions() {
        for output in [
            "",
            "2.48.0",
            "git version unknown",
            "git version 2.48",
            "git version 2.x.0",
            "git version -2.48.0",
            "git version 2.48.-1",
            "git version 2.48.0garbage",
            "git version 2.48.0.",
            "git version 4294967296.48.0",
            "git version 2.48.0\nunexpected output",
        ] {
            assert_eq!(parse_git_version(output), None, "{output}");
        }
    }

    #[test]
    fn gates_relative_worktrees_at_git_2_48() {
        for version in [(1, 99, 99), (2, 47, 99), (2, 0, 0)] {
            assert!(!git_version_supports_relative_worktrees(version));
        }
        for version in [(2, 48, 0), (2, 48, 1), (2, 49, 0), (3, 0, 0)] {
            assert!(git_version_supports_relative_worktrees(version));
        }
    }

    #[test]
    fn required_git_versions_match_the_host_capability_gate() {
        for (output, expected_version, supported) in [
            ("git version 2.43.0", (2, 43, 0), false),
            ("git version 2.47.9", (2, 47, 9), false),
            ("git version 2.48.0", (2, 48, 0), true),
            ("git version 2.48.1.windows.1", (2, 48, 1), true),
            ("git version 2.56.1", (2, 56, 1), true),
        ] {
            assert_eq!(
                parse_git_version(output),
                Some(expected_version),
                "{output}"
            );
            assert_eq!(
                git_version_supports_relative_worktrees(expected_version),
                supported,
                "{output}"
            );
            let _override = set_git_version_for_test(output);
            assert_eq!(
                verify_host_git_supports_relative_worktrees().is_ok(),
                supported,
                "{output}"
            );
        }
    }

    #[test]
    fn version_override_is_nested_and_thread_local() {
        let _old = set_git_version_for_test("git version 2.47.9");
        assert!(verify_host_git_supports_relative_worktrees().is_err());
        {
            let _new = set_git_version_for_test("git version 2.48.0");
            assert!(verify_host_git_supports_relative_worktrees().is_ok());
            std::thread::spawn(|| {
                assert!(TEST_GIT_VERSION.with(|version| version.borrow().is_none()));
            })
            .join()
            .expect("override isolation thread");
        }
        assert!(verify_host_git_supports_relative_worktrees().is_err());
    }

    #[test]
    fn old_or_malformed_git_does_not_change_repository_config() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = Repository::init(temp.path())?;
        let config_path = repo.path().join("config");
        let original = std::fs::read(&config_path)?;
        for version in [
            "git version 2.43.0",
            "git version 2.47.9",
            "not a Git version",
            "",
        ] {
            let _override = set_git_version_for_test(version);
            let error = ensure_relative_worktrees_extension_enabled(&repo).unwrap_err();
            assert!(error.to_string().contains("Git 2.48.0"));
            assert_eq!(std::fs::read(&config_path)?, original);
        }
        local_repository_config(&repo)?.set_str("core.repositoryformatversion", "invalid")?;
        let original = std::fs::read(&config_path)?;
        let _override = set_git_version_for_test("git version 2.47.9");
        let error = ensure_relative_worktrees_extension_enabled(&repo).unwrap_err();
        assert!(error.to_string().contains("Git 2.48.0"));
        assert_eq!(std::fs::read(&config_path)?, original);
        Ok(())
    }

    #[test]
    fn invalid_repository_format_does_not_change_config() -> anyhow::Result<()> {
        let _override = set_git_version_for_test("git version 2.48.0");
        let temp = tempfile::tempdir()?;
        let repo = Repository::init(temp.path())?;
        let config_path = repo.path().join("config");
        for version in ["-1", "2", "invalid"] {
            local_repository_config(&repo)?.set_str("core.repositoryformatversion", version)?;
            let original = std::fs::read(&config_path)?;
            assert!(ensure_relative_worktrees_extension_enabled(&repo).is_err());
            assert_eq!(std::fs::read(&config_path)?, original);
        }
        Ok(())
    }

    #[test]
    fn enables_local_repository_format_and_extension() -> anyhow::Result<()> {
        let _override = set_git_version_for_test("git version 2.48.0");
        for original_version in [None, Some(0), Some(1)] {
            let temp = tempfile::tempdir()?;
            let repo = Repository::init(temp.path())?;
            let mut config = local_repository_config(&repo)?;
            match original_version {
                Some(version) => config.set_i64("core.repositoryformatversion", version)?,
                None => config.remove("core.repositoryformatversion")?,
            }
            assert!(!repository_has_relative_worktrees_enabled(&repo)?);
            ensure_relative_worktrees_extension_enabled(&repo)?;
            assert!(repository_has_relative_worktrees_enabled(&repo)?);
            let config = local_repository_config(&repo)?;
            assert_eq!(config.get_i64("core.repositoryformatversion")?, 1);
            assert!(config.get_bool("extensions.relativeworktrees")?);
            let config_path = repo.path().join("config");
            let enabled_config = std::fs::read(&config_path)?;
            ensure_relative_worktrees_extension_enabled(&repo)?;
            assert_eq!(std::fs::read(config_path)?, enabled_config);
        }
        Ok(())
    }

    #[test]
    fn extension_requires_a_local_format_version_of_at_least_one() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = Repository::init(temp.path())?;
        let mut config = local_repository_config(&repo)?;
        config.set_bool("extensions.relativeworktrees", true)?;
        assert!(!repository_has_relative_worktrees_enabled(&repo)?);
        config.set_i64("core.repositoryformatversion", 1)?;
        assert!(repository_has_relative_worktrees_enabled(&repo)?);
        config.set_bool("extensions.relativeworktrees", false)?;
        assert!(!repository_has_relative_worktrees_enabled(&repo)?);
        Ok(())
    }

    #[test]
    fn global_extension_setting_does_not_enable_local_repository() -> anyhow::Result<()> {
        let _override = set_git_version_for_test("git version 2.48.0");
        let temp = tempfile::tempdir()?;
        let repo = Repository::init(temp.path().join("repository"))?;
        local_repository_config(&repo)?.set_i64("core.repositoryformatversion", 1)?;
        let global_path = temp.path().join("global-config");
        let global_bytes = b"[extensions]\n\trelativeWorktrees = true\n";
        std::fs::write(&global_path, global_bytes)?;
        let mut config = Config::new()?;
        config.add_file(&global_path, ConfigLevel::Global, false)?;
        config.add_file(&repo.path().join("config"), ConfigLevel::Local, false)?;
        repo.set_config(&config)?;
        assert!(repo.config()?.get_bool("extensions.relativeworktrees")?);
        assert!(!repository_has_relative_worktrees_enabled(&repo)?);
        ensure_relative_worktrees_extension_enabled(&repo)?;
        assert!(repository_has_relative_worktrees_enabled(&repo)?);
        assert!(local_repository_config(&repo)?.get_bool("extensions.relativeworktrees")?);
        assert_eq!(std::fs::read(global_path)?, global_bytes);
        Ok(())
    }
}
