//! Verified Gemini execution binding to CAM `gemini-cli` selected-account authority.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::selected_launch::{LaunchAdmission, SelectedLaunch};
use anyhow::{anyhow, Context, Result};
use coding_agent_manager_lib::account_authority::{
    authority_id_for, SelectedAccountBinding, SelectedUseLease, StoredAccountRegistry,
};
use coding_agent_manager_lib::error::Error as CamError;
use coding_agent_manager_lib::paths::{project_dirs, stored_accounts_path};
use coding_agent_manager_lib::providers::gemini_cli::GeminiCliAdapter;
use coding_agent_manager_lib::providers::LaunchSpec;

pub(crate) use super::GEMINI_CLI_PROVIDER_ID;
use super::{
    require_carried_gemini_launch_binding, FrozenGeminiSelectedBinding,
    ManagedGeminiAccountSelectionEvidence,
};

const GOOGLE_GENAI_USE_GCA: &str = "GOOGLE_GENAI_USE_GCA";

/// Frozen CAM selection, active use lease, and validated managed Gemini home.
pub(crate) struct GeminiLaunchAuthority {
    registry: StoredAccountRegistry,
    binding: SelectedAccountBinding,
    authority_id: Option<String>,
    socket_path: Option<PathBuf>,
    _selected_use_lease: SelectedUseLease,
    pub(crate) launch: SelectedLaunch,
    managed_gemini_home: PathBuf,
    launch_env_removals: Vec<String>,
}

impl GeminiLaunchAuthority {
    pub(crate) fn selection_evidence(&self) -> ManagedGeminiAccountSelectionEvidence {
        ManagedGeminiAccountSelectionEvidence {
            provider_id: self.binding.provider_id.clone(),
            account_id: self.binding.account_id.clone(),
            account_incarnation: self.binding.account_incarnation.clone(),
            selection_revision: self.binding.selection_revision,
            authority_id: self.authority_id.clone(),
        }
    }

    pub(crate) fn managed_gemini_home(&self) -> &Path {
        &self.managed_gemini_home
    }

    pub(crate) fn apply_launch_environment(&self, environment: &mut BTreeMap<String, String>) {
        for name in &self.launch_env_removals {
            environment.remove(name);
        }
        environment.insert(GOOGLE_GENAI_USE_GCA.to_string(), "true".to_string());
    }

    /// Re-read both socket and registry identities immediately before child release.
    pub(crate) fn verify_binding_unchanged(&self) -> Result<()> {
        if super::cam_socket_for_frozen_selection(self.socket_path.as_deref())? != self.socket_path
        {
            return Err(anyhow!(
                "selected Gemini authority socket configuration changed"
            ));
        }
        if let Some(socket_path) = &self.socket_path {
            let authority_id = super::socket_client::authority_id_via_authority_socket(socket_path)
                .context("failed to revalidate Coding Agent Manager Gemini authority socket")?;
            if self
                .authority_id
                .as_ref()
                .is_some_and(|expected| expected != &authority_id)
            {
                return Err(anyhow!(
                    "Coding Agent Manager authority identity does not match the frozen Gemini authority"
                ));
            }
        }
        let account = self
            .registry
            .complete(GEMINI_CLI_PROVIDER_ID, &self.binding.account_id)
            .context("leased Coding Agent Manager Gemini account is no longer complete")?;
        if account.account_incarnation != self.binding.account_incarnation {
            return Err(anyhow!(
                "leased Coding Agent Manager Gemini account was replaced"
            ));
        }
        if let Some(expected) = &self.authority_id {
            if authority_id_for(self.registry.metadata_path()) != *expected {
                return Err(anyhow!(
                    "Coding Agent Manager execution authority does not match the frozen Gemini authority"
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn acquire_gemini_launch_authority(
    carried: Option<&FrozenGeminiSelectedBinding>,
    admission: Option<LaunchAdmission<'_>>,
) -> Result<GeminiLaunchAuthority> {
    let socket_path = super::cam_socket_for_frozen_selection(
        carried.and_then(|frozen| frozen.authority_socket.as_deref()),
    )?;
    let frozen = require_carried_gemini_launch_binding(carried, socket_path.is_some())?;
    if let Some(socket_path) = socket_path.as_ref() {
        let frozen = frozen.context(
            "no frozen Gemini selection binding from Coding Agent Manager authority socket observation",
        )?;
        revalidate_frozen_selection_via_socket(socket_path, frozen)?;
        return acquire_from_execution_registry(Some(frozen), Some(socket_path.clone()), admission);
    }
    acquire_from_execution_registry(frozen, socket_path, admission)
}

fn revalidate_frozen_selection_via_socket(
    socket_path: &Path,
    frozen: &FrozenGeminiSelectedBinding,
) -> Result<()> {
    let expected_authority = frozen.authority_id.as_deref().context(
        "frozen Gemini selection is missing authority identity for the configured CAM socket",
    )?;
    let live = super::selected_binding_via_authority_socket(socket_path, GEMINI_CLI_PROVIDER_ID)
        .context(
            "failed to revalidate Coding Agent Manager Gemini selection via authority socket",
        )?;
    let Some((authority_id, binding)) = live else {
        return Err(anyhow!(
            "no complete account is selected for Coding Agent Manager provider `{GEMINI_CLI_PROVIDER_ID}` via authority socket"
        ));
    };
    if authority_id != expected_authority {
        return Err(anyhow!(
            "Coding Agent Manager authority identity does not match the frozen Gemini authority"
        ));
    }
    if !frozen.matches_selected_binding(&binding) {
        return Err(map_binding_drift(&frozen.to_selected_binding(), &binding));
    }
    Ok(())
}

fn acquire_from_execution_registry(
    frozen: Option<&FrozenGeminiSelectedBinding>,
    socket_path: Option<PathBuf>,
    admission: Option<LaunchAdmission<'_>>,
) -> Result<GeminiLaunchAuthority> {
    let data_dir = project_dirs()
        .map(|dirs| dirs.data_dir().to_path_buf())
        .context(
            "Coding Agent Manager data directory is unavailable; install or configure the manager",
        )?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
    let current = registry
        .selected_binding(GEMINI_CLI_PROVIDER_ID)
        .context("failed to read Coding Agent Manager Gemini selection")?
        .ok_or_else(|| {
            anyhow!(
                "no complete account is selected for Coding Agent Manager provider `{GEMINI_CLI_PROVIDER_ID}`"
            )
        })?;
    let (binding, authority_id) = if let Some(frozen) = frozen {
        require_execution_matches_frozen(frozen, &registry, &current)?;
        (frozen.to_selected_binding(), frozen.authority_id.clone())
    } else {
        (current, None)
    };
    finish_gemini_launch_authority(
        &registry,
        &GeminiCliAdapter::default(),
        binding,
        authority_id,
        socket_path,
        admission,
    )
}

fn require_execution_matches_frozen(
    frozen: &FrozenGeminiSelectedBinding,
    registry: &StoredAccountRegistry,
    current: &SelectedAccountBinding,
) -> Result<()> {
    if let Some(expected) = &frozen.authority_id {
        if authority_id_for(registry.metadata_path()) != *expected {
            return Err(anyhow!(
                "Coding Agent Manager execution authority does not match the frozen Gemini authority"
            ));
        }
    }
    if !frozen.matches_selected_binding(current) {
        return Err(map_binding_drift(&frozen.to_selected_binding(), current));
    }
    Ok(())
}

fn finish_gemini_launch_authority(
    registry: &StoredAccountRegistry,
    adapter: &GeminiCliAdapter,
    binding: SelectedAccountBinding,
    authority_id: Option<String>,
    socket_path: Option<PathBuf>,
    admission: Option<LaunchAdmission<'_>>,
) -> Result<GeminiLaunchAuthority> {
    let selected_use_lease = registry
        .acquire_selected_use(&binding)
        .map_err(map_cam_error)?;
    let (launch, (managed_gemini_home, launch_env_removals)) =
        SelectedLaunch::prepare(registry, adapter, &binding, admission, |spec| {
            Ok((
                gemini_home_from_launch_spec(spec)?,
                spec.environment_removals(),
            ))
        })?;
    if launch_env_removals
        .iter()
        .any(|name| name == GOOGLE_GENAI_USE_GCA)
    {
        return Err(anyhow!(
            "Coding Agent Manager Gemini launch spec removed its required GCA binding"
        ));
    }
    Ok(GeminiLaunchAuthority {
        registry: StoredAccountRegistry::new(registry.metadata_path()),
        binding,
        authority_id,
        socket_path,
        _selected_use_lease: selected_use_lease,
        launch,
        managed_gemini_home,
        launch_env_removals,
    })
}

fn gemini_home_from_launch_spec(spec: &LaunchSpec) -> Result<PathBuf> {
    let plain_environment = spec.plain_environment();
    let homes = plain_environment
        .iter()
        .filter(|(name, _)| name == "GEMINI_CLI_HOME")
        .map(|(_, value)| PathBuf::from(value.as_os_str()))
        .collect::<Vec<_>>();
    let gca = plain_environment
        .iter()
        .filter(|(name, value)| {
            name == GOOGLE_GENAI_USE_GCA && value.as_os_str() == OsStr::new("true")
        })
        .count();
    match (plain_environment.len(), homes.as_slice(), gca) {
        (2, [home], 1) if home.is_absolute() => Ok(home.clone()),
        _ => Err(anyhow!(
            "Coding Agent Manager Gemini launch spec must declare exactly one absolute GEMINI_CLI_HOME and GOOGLE_GENAI_USE_GCA=true"
        )),
    }
}

fn map_binding_drift(
    expected: &SelectedAccountBinding,
    current: &SelectedAccountBinding,
) -> anyhow::Error {
    if current.selection_revision != expected.selection_revision {
        return anyhow!("Coding Agent Manager selection for `{GEMINI_CLI_PROVIDER_ID}` is stale");
    }
    if current.account_incarnation != expected.account_incarnation {
        return anyhow!(
            "Coding Agent Manager account `{}` no longer matches the requested incarnation",
            expected.account_id
        );
    }
    if current.account_id != expected.account_id {
        return anyhow!(
            "Coding Agent Manager account `{}` is not the selected account",
            expected.account_id
        );
    }
    anyhow!("Coding Agent Manager selection for `{GEMINI_CLI_PROVIDER_ID}` is stale")
}

fn map_cam_error(error: CamError) -> anyhow::Error {
    match error {
        CamError::NoSelectedAccount(provider) => anyhow!(
            "no complete account is selected for Coding Agent Manager provider `{provider}`"
        ),
        CamError::StaleSelection { provider } => {
            anyhow!("Coding Agent Manager selection for `{provider}` is stale")
        }
        CamError::StaleAccount { account_id } => anyhow!(
            "Coding Agent Manager account `{account_id}` no longer matches the requested incarnation"
        ),
        CamError::UnknownAccount(account_id) => {
            anyhow!("Coding Agent Manager account `{account_id}` is not registered")
        }
        CamError::AccountAuthorityUnavailable { state, .. } => {
            // Retain the bounded state, never the free-form private context.
            anyhow!("Coding Agent Manager account authority is unavailable ({state})")
        }
        CamError::AccountAuthorityBusy { reason } => {
            anyhow!("Coding Agent Manager account authority is busy: {reason}")
        }
        CamError::CredentialStoreUnavailable(reason) => {
            anyhow!("Coding Agent Manager credential store is unavailable: {reason}")
        }
        CamError::ConfigRead { provider, reason } => anyhow!(
            "Coding Agent Manager configuration for `{provider}` could not be read: {reason}"
        ),
        CamError::ConfigWrite { provider, reason } => anyhow!(
            "Coding Agent Manager configuration for `{provider}` could not be written: {reason}"
        ),
        CamError::UnknownProvider(provider) => {
            anyhow!("Coding Agent Manager provider `{provider}` is not registered")
        }
        CamError::ProviderNotInstalled { provider } => {
            anyhow!("Coding Agent Manager provider `{provider}` is not installed on this machine")
        }
        CamError::NotImplemented(feature) => {
            anyhow!("Coding Agent Manager does not implement `{feature}` yet")
        }
        CamError::Io(error) => error.into(),
        CamError::Serde(error) => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};

    #[test]
    fn mapped_unavailable_preserves_state_without_private_context() {
        let private_dir = "gemini-unavailable-private-context-7f3a";
        let private_file = "authority-connection-gemini-7f3a.json";
        let private_token = "FAKE-gemini-unavailable-token-7f3a";
        let reason = format!(r"failed D:\{private_dir}\{private_file} with {private_token}");
        for state in ["setup-required", "invalid-configuration", "unavailable"] {
            let error = map_cam_error(CamError::AccountAuthorityUnavailable {
                state,
                reason: reason.clone(),
            });
            let expected =
                format!("Coding Agent Manager account authority is unavailable ({state})");
            let display = error.to_string();
            let alternate_display = format!("{error:#}");
            assert_eq!(display, expected);
            assert_eq!(alternate_display, expected);
            for feedback in [display, alternate_display, format!("{error:?}")] {
                assert!(feedback.starts_with(&expected), "{feedback}");
                for private in [reason.as_str(), private_dir, private_file, private_token] {
                    assert!(!feedback.contains(private), "{feedback}");
                }
            }
        }
    }

    #[test]
    fn gemini_selected_lifecycle_covers_production_construction_and_exit() -> Result<()> {
        use super::super::selected_launch::tests::{exercise, SCENARIOS};
        let _socket =
            super::super::authority_socket_config::CamAuthoritySocketTestGuard::install(None);
        for scenario in SCENARIOS {
            let root = tempfile::tempdir()?;
            let registry = StoredAccountRegistry::new(stored_accounts_path(root.path()));
            add_complete(&registry, "work");
            let binding =
                registry.select_complete_revision(GEMINI_CLI_PROVIDER_ID, "work", None)?;
            let config = root
                .path()
                .join("accounts")
                .join(GEMINI_CLI_PROVIDER_ID)
                .join("work/.gemini");
            std::fs::create_dir_all(&config)?;
            std::fs::write(
                config.join("oauth_creds.json"),
                b"synthetic-lifecycle-material",
            )?;
            std::fs::write(
                config.join("settings.json"),
                r#"{"security":{"auth":{"selectedType":"oauth-personal"}}}"#,
            )?;
            let adapter = GeminiCliAdapter::with_test_context(
                root.path().join("user-home"),
                root.path().to_path_buf(),
                root.path().to_path_buf(),
                root.path().join("system-settings.json"),
                root.path().join("system-defaults.json"),
                None,
            );
            exercise(
                &registry,
                GEMINI_CLI_PROVIDER_ID,
                scenario,
                |admission| {
                    let authority = finish_gemini_launch_authority(
                        &registry,
                        &adapter,
                        binding.clone(),
                        None,
                        None,
                        Some(admission),
                    )?;
                    let material = authority.launch.construct(|| {
                        Ok(std::fs::read_to_string(
                            authority
                                .managed_gemini_home()
                                .join(".gemini/oauth_creds.json"),
                        )?)
                    })?;
                    Ok((authority, material))
                },
                |authority| &authority.launch,
            );
        }
        Ok(())
    }

    fn add_complete(registry: &StoredAccountRegistry, account_id: &str) {
        registry
            .begin_add(
                GEMINI_CLI_PROVIDER_ID,
                account_id,
                account_id,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin synthetic Gemini account");
        registry
            .complete_add(GEMINI_CLI_PROVIDER_ID, account_id)
            .expect("complete synthetic Gemini account");
    }

    #[test]
    fn gemini_launch_endpoint_changes_after_acquire_are_refused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let registry = StoredAccountRegistry::new(stored_accounts_path(root.path()));
        add_complete(&registry, "work");
        let binding = registry.select_complete_revision(GEMINI_CLI_PROVIDER_ID, "work", None)?;
        let home = root
            .path()
            .join("accounts")
            .join(GEMINI_CLI_PROVIDER_ID)
            .join("work");
        let config = home.join(".gemini");
        std::fs::create_dir_all(&config)?;
        std::fs::write(config.join("oauth_creds.json"), b"synthetic-gemini-auth")?;
        std::fs::write(
            config.join("settings.json"),
            r#"{"security":{"auth":{"selectedType":"oauth-personal"}}}"#,
        )?;
        let adapter = GeminiCliAdapter::with_test_context(
            root.path().join("user-home"),
            root.path().to_path_buf(),
            root.path().to_path_buf(),
            root.path().join("system-settings.json"),
            root.path().join("system-defaults.json"),
            None,
        );
        super::super::launch_endpoint_tests::assert_endpoint_changes_refused(
            |socket_path| {
                finish_gemini_launch_authority(
                    &registry,
                    &adapter,
                    binding.clone(),
                    None,
                    socket_path,
                    None,
                )
            },
            |authority| authority.verify_binding_unchanged(),
        )
    }

    #[test]
    fn gemini_launch_authority_retains_selected_use_lease_until_drop() {
        let _socket =
            super::super::authority_socket_config::CamAuthoritySocketTestGuard::install(None);
        let temp = tempfile::tempdir().expect("tempdir");
        let metadata = stored_accounts_path(temp.path());
        let registry = StoredAccountRegistry::new(&metadata);
        add_complete(&registry, "work");
        add_complete(&registry, "personal");
        let binding = registry
            .select_complete_revision(GEMINI_CLI_PROVIDER_ID, "work", None)
            .expect("select work");
        let lease = registry
            .acquire_selected_use(&binding)
            .expect("selected-use lease");
        let launch =
            SelectedLaunch::prepare_material(&registry, &binding, None, |_| Ok(((), Vec::new())))
                .unwrap()
                .0;
        let authority = GeminiLaunchAuthority {
            registry: StoredAccountRegistry::new(&metadata),
            binding,
            authority_id: None,
            socket_path: None,
            _selected_use_lease: lease,
            launch,
            managed_gemini_home: temp.path().join("managed-home"),
            launch_env_removals: vec!["GOOGLE_APPLICATION_CREDENTIALS".to_string()],
        };
        let mut environment = BTreeMap::from([
            (
                "GOOGLE_APPLICATION_CREDENTIALS".to_string(),
                "ambient".to_string(),
            ),
            ("HOME".to_string(), "/private".to_string()),
        ]);
        authority.apply_launch_environment(&mut environment);
        assert!(!environment.contains_key("GOOGLE_APPLICATION_CREDENTIALS"));
        assert_eq!(
            environment.get(GOOGLE_GENAI_USE_GCA).map(String::as_str),
            Some("true")
        );
        registry
            .select_complete_revision(GEMINI_CLI_PROVIDER_ID, "personal", None)
            .expect("future selection may change");
        authority.verify_binding_unchanged().unwrap();
        registry
            .begin_delete(GEMINI_CLI_PROVIDER_ID, "personal")
            .unwrap();
        registry
            .finish_delete(GEMINI_CLI_PROVIDER_ID, "personal")
            .unwrap();
        authority.verify_binding_unchanged().unwrap();
        assert!(matches!(
            registry.begin_delete(GEMINI_CLI_PROVIDER_ID, "work"),
            Err(CamError::AccountAuthorityBusy { .. })
        ));
        let original = std::fs::read(registry.metadata_path()).unwrap();
        for (field, value) in [
            ("accountIncarnation", "0".repeat(32)),
            ("state", "deleting".into()),
        ] {
            let mut document: serde_json::Value = serde_json::from_slice(&original).unwrap();
            document["accounts"][0][field] = value.into();
            std::fs::write(
                registry.metadata_path(),
                serde_json::to_vec(&document).unwrap(),
            )
            .unwrap();
            assert!(authority.verify_binding_unchanged().is_err(), "{field}");
        }
        std::fs::write(registry.metadata_path(), original).unwrap();
        authority.verify_binding_unchanged().unwrap();
        drop(authority);
        registry
            .begin_delete(GEMINI_CLI_PROVIDER_ID, "work")
            .expect("leased account may be deleted after authority drop");
    }

    #[test]
    fn gemini_launch_spec_requires_exact_home_and_gca_binding() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("managed-home");
        let missing_gca =
            LaunchSpec::new("gemini").set_plain_env("GEMINI_CLI_HOME", home.as_os_str());
        assert!(gemini_home_from_launch_spec(&missing_gca).is_err());

        let valid = LaunchSpec::new("gemini")
            .set_plain_env("GEMINI_CLI_HOME", home.as_os_str())
            .set_plain_env(GOOGLE_GENAI_USE_GCA, "true");
        assert_eq!(
            gemini_home_from_launch_spec(&valid).expect("exact OAuth launch environment"),
            home
        );

        let extra = LaunchSpec::new("gemini")
            .set_plain_env("GEMINI_CLI_HOME", home.as_os_str())
            .set_plain_env(GOOGLE_GENAI_USE_GCA, "true")
            .set_plain_env("UNEXPECTED", "value");
        assert!(gemini_home_from_launch_spec(&extra).is_err());
    }

    #[test]
    fn gemini_binding_drift_distinguishes_revision_incarnation_and_account() {
        let expected = SelectedAccountBinding {
            provider_id: GEMINI_CLI_PROVIDER_ID.to_string(),
            account_id: "work".to_string(),
            account_incarnation: "inc-work".to_string(),
            selection_revision: 7,
        };
        let mut current = expected.clone();
        current.selection_revision = 8;
        assert!(map_binding_drift(&expected, &current)
            .to_string()
            .contains("stale"));
        current = expected.clone();
        current.account_incarnation = "inc-replaced".to_string();
        assert!(map_binding_drift(&expected, &current)
            .to_string()
            .contains("incarnation"));
        current = expected.clone();
        current.account_id = "personal".to_string();
        assert!(map_binding_drift(&expected, &current)
            .to_string()
            .contains("not the selected account"));
    }
}
