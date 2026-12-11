//! Verified Grok execution binding to CAM `grok-cli` selected-account authority.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use coding_agent_manager_lib::account_authority::authority_id_for;
use coding_agent_manager_lib::account_authority::SelectedAccountBinding;
use coding_agent_manager_lib::account_authority::SelectedUseLease;
use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
use coding_agent_manager_lib::error::Error as CamError;
use coding_agent_manager_lib::paths::{project_dirs, stored_accounts_path};
use coding_agent_manager_lib::providers::grok_cli::GrokCliAdapter;
use coding_agent_manager_lib::providers::launch_lifecycle::{
    ExternalLaunchCustody, LaunchLifecycle, LaunchLifecycleHandle,
};
use coding_agent_manager_lib::providers::launch_spec_for;

pub(crate) use super::GROK_CLI_PROVIDER_ID;
use super::{
    configured_cam_authority_socket, require_carried_grok_launch_binding,
    FrozenGrokSelectedBinding, ManagedGrokAccountSelectionEvidence,
};

/// Frozen CAM selection, active use lease, and managed `GROK_HOME` for one Grok run.
pub(crate) struct GrokLaunchAuthority {
    registry: StoredAccountRegistry,
    binding: SelectedAccountBinding,
    authority_id: Option<String>,
    socket_path: Option<PathBuf>,
    // Held until this launch authority is dropped, including failed runs.
    _selected_use_lease: Option<SelectedUseLease>,
    launch_custody: Option<std::cell::RefCell<ExternalLaunchCustody>>,
    launch_lifecycle: Option<LaunchLifecycleHandle>,
    managed_grok_home: PathBuf,
    launch_env_removals: Vec<String>,
}

impl GrokLaunchAuthority {
    /// Open the credential capability only inside guarded construction.
    pub(crate) fn construct_material<T>(
        &self,
        construct: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        let custody = self
            .launch_custody()
            .context("Grok launch admission is missing")?;
        custody.construct(|| construct(&self.managed_grok_home))
    }

    pub(crate) fn launch_custody(&self) -> Option<std::cell::RefMut<'_, ExternalLaunchCustody>> {
        self.launch_custody
            .as_ref()
            .map(std::cell::RefCell::borrow_mut)
    }

    pub(crate) fn launch_lifecycle(&self) -> Option<LaunchLifecycleHandle> {
        self.launch_lifecycle.clone()
    }

    #[cfg(test)]
    pub(crate) fn binding(&self) -> &SelectedAccountBinding {
        &self.binding
    }

    pub(crate) fn selection_evidence(&self) -> ManagedGrokAccountSelectionEvidence {
        ManagedGrokAccountSelectionEvidence {
            provider_id: self.binding.provider_id.clone(),
            account_id: self.binding.account_id.clone(),
            account_incarnation: self.binding.account_incarnation.clone(),
            selection_revision: self.binding.selection_revision,
            // Report captured identity even for no-socket local observe-then-launch.
            // The socket path freezes the source without hiding the registry identity.
            authority_id: self.authority_id.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn managed_grok_home(&self) -> &Path {
        &self.managed_grok_home
    }

    pub(crate) fn apply_launch_environment(&self, environment: &mut BTreeMap<String, String>) {
        for name in &self.launch_env_removals {
            environment.remove(name);
        }
    }

    /// Re-read the chosen authority before releasing the target process.
    pub(crate) fn verify_binding_unchanged(&self) -> Result<()> {
        if super::cam_socket_for_frozen_selection(self.socket_path.as_deref())? != self.socket_path
        {
            return Err(anyhow!(
                "selected Grok authority socket configuration changed"
            ));
        }
        if let Some(socket_path) = &self.socket_path {
            let authority_id = super::socket_client::authority_id_via_authority_socket(socket_path)
                .context("failed to revalidate Coding Agent Manager Grok authority socket")?;
            if let Some(expected_authority) = &self.authority_id {
                if authority_id != *expected_authority {
                    return Err(anyhow!(
                        "Coding Agent Manager authority identity does not match the frozen selected authority"
                    ));
                }
            }
        }
        let account = self
            .registry
            .complete(GROK_CLI_PROVIDER_ID, &self.binding.account_id)
            .context("leased Coding Agent Manager Grok account is no longer complete")?;
        if account.account_incarnation != self.binding.account_incarnation {
            return Err(anyhow!(
                "leased Coding Agent Manager Grok account was replaced"
            ));
        }
        if let Some(expected_authority) = &self.authority_id {
            let actual = authority_id_for(self.registry.metadata_path());
            if actual != *expected_authority {
                return Err(anyhow!(
                    "Coding Agent Manager execution authority does not match the frozen selected authority"
                ));
            }
        }
        Ok(())
    }
}

/// Acquire the selected `grok-cli` binding using production CAM install paths.
///
/// The frozen binding must be the immutable contract carried for this run. Ambient
/// process observation state is not consulted at launch.
#[cfg(test)]
pub(crate) fn acquire_grok_launch_authority(
    carried: Option<&FrozenGrokSelectedBinding>,
) -> Result<GrokLaunchAuthority> {
    acquire_grok_launch_authority_inner(carried, None)
}

use super::selected_launch::LaunchAdmission as GrokLaunchAdmission;

pub(crate) fn acquire_guarded_grok_launch_authority(
    carried: Option<&FrozenGrokSelectedBinding>,
    run_id: &str,
    operation_id: &str,
    deadline: std::time::Instant,
    handle: &mut Option<LaunchLifecycleHandle>,
) -> Result<GrokLaunchAuthority> {
    acquire_grok_launch_authority_inner(
        carried,
        Some(&mut GrokLaunchAdmission {
            run_id,
            operation_id,
            deadline,
            handle,
        }),
    )
}

fn acquire_grok_launch_authority_inner(
    carried: Option<&FrozenGrokSelectedBinding>,
    admission: Option<&mut GrokLaunchAdmission<'_>>,
) -> Result<GrokLaunchAuthority> {
    let socket_path = super::cam_socket_for_frozen_selection(
        carried.and_then(|frozen| frozen.authority_socket.as_deref()),
    )?;
    let frozen = require_carried_grok_launch_binding(carried, socket_path.is_some())?;
    if let Some(socket_path) = socket_path.as_ref() {
        let frozen = frozen.ok_or_else(|| {
            anyhow!(
                "no frozen Grok selection binding from Coding Agent Manager authority socket observation"
            )
        })?;
        revalidate_frozen_selection_via_socket(socket_path, frozen)?;
        return acquire_from_execution_registry(Some(frozen), Some(socket_path.clone()), admission);
    }
    acquire_from_execution_registry(frozen, socket_path, admission)
}

/// Acquire a selected CAM account for optional live catalog discovery.
/// An absent selection is optional only to the caller; drift and registry errors fail closed.
#[cfg(test)]
pub(crate) fn acquire_optional_grok_catalog_authority() -> Result<Option<GrokLaunchAuthority>> {
    acquire_optional_grok_catalog_authority_with_admission(None)
}

pub(crate) fn acquire_optional_grok_catalog_authority_with_admission(
    admission: Option<&mut GrokLaunchAdmission<'_>>,
) -> Result<Option<GrokLaunchAuthority>> {
    let socket_path = configured_cam_authority_socket();
    if let Some(socket_path) = socket_path {
        let selected =
            super::selected_binding_via_authority_socket(&socket_path, GROK_CLI_PROVIDER_ID)
                .context(
                    "failed to observe Coding Agent Manager Grok selection for catalog discovery",
                )?;
        let Some((authority_id, binding)) = selected else {
            return Ok(None);
        };
        let mut frozen =
            FrozenGrokSelectedBinding::from_selected_binding(Some(authority_id), &binding);
        frozen.authority_socket = Some(socket_path);
        return acquire_grok_launch_authority_inner(Some(&frozen), admission).map(Some);
    }
    let data_dir = project_dirs().map(|dirs| dirs.data_dir().to_path_buf());
    #[cfg(test)]
    let data_dir = CAM_GROK_TEST_OVERRIDE
        .with(|cell| {
            cell.borrow()
                .as_ref()
                .map(|harness| harness.data_dir.clone())
        })
        .or(data_dir);
    let Some(data_dir) = data_dir else {
        return Ok(None);
    };
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
    let selected = registry
        .selected_binding(GROK_CLI_PROVIDER_ID)
        .context("failed to inspect Coding Agent Manager Grok selection for catalog discovery")?;
    let Some(binding) = selected else {
        return Ok(None);
    };
    let frozen = FrozenGrokSelectedBinding::from_selected_binding(
        Some(authority_id_for(registry.metadata_path())),
        &binding,
    );
    acquire_grok_launch_authority_inner(Some(&frozen), admission).map(Some)
}

fn revalidate_frozen_selection_via_socket(
    socket_path: &Path,
    frozen: &FrozenGrokSelectedBinding,
) -> Result<()> {
    let expected_authority = frozen.authority_id.as_deref().ok_or_else(|| {
        anyhow!("frozen Grok selection is missing authority identity for the configured CAM socket")
    })?;
    let live = super::selected_binding_via_authority_socket(socket_path, GROK_CLI_PROVIDER_ID)
        .context("failed to revalidate Coding Agent Manager Grok selection via authority socket")?;
    let Some((authority_id, binding)) = live else {
        return Err(anyhow!(
            "no complete account is selected for Coding Agent Manager provider `{GROK_CLI_PROVIDER_ID}` via authority socket"
        ));
    };
    if authority_id != expected_authority {
        return Err(anyhow!(
            "Coding Agent Manager authority identity does not match the frozen selected authority"
        ));
    }
    let expected = frozen.to_selected_binding();
    if binding != expected {
        return Err(map_binding_drift(&expected, &binding));
    }
    Ok(())
}

fn acquire_from_execution_registry(
    frozen: Option<&FrozenGrokSelectedBinding>,
    socket_path: Option<PathBuf>,
    admission: Option<&mut GrokLaunchAdmission<'_>>,
) -> Result<GrokLaunchAuthority> {
    #[cfg(test)]
    let mut admission = admission;
    #[cfg(test)]
    {
        let override_result = CAM_GROK_TEST_OVERRIDE.with(|cell| {
            cell.borrow().as_ref().map(|harness| {
                acquire_grok_launch_authority_from_bound(
                    &harness.registry,
                    &harness.adapter,
                    frozen,
                    socket_path.clone(),
                    admission.as_deref_mut(),
                )
            })
        });
        if let Some(result) = override_result {
            return result;
        }
    }
    let data_dir = project_dirs()
        .map(|dirs| dirs.data_dir().to_path_buf())
        .context(
            "Coding Agent Manager data directory is unavailable; install or configure the manager",
        )?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
    acquire_grok_launch_authority_from_bound(
        &registry,
        &GrokCliAdapter::default(),
        frozen,
        socket_path,
        admission,
    )
}

/// Parameterized acquisition for isolated registry/adapter pairs (unit tests).
#[cfg(test)]
pub(crate) fn acquire_grok_launch_authority_from(
    registry: &StoredAccountRegistry,
    adapter: &GrokCliAdapter,
) -> Result<GrokLaunchAuthority> {
    acquire_grok_launch_authority_from_bound(registry, adapter, None, None, None)
}

fn acquire_grok_launch_authority_from_bound(
    registry: &StoredAccountRegistry,
    adapter: &GrokCliAdapter,
    frozen: Option<&FrozenGrokSelectedBinding>,
    socket_path: Option<PathBuf>,
    admission: Option<&mut GrokLaunchAdmission<'_>>,
) -> Result<GrokLaunchAuthority> {
    let current = registry
        .selected_binding(GROK_CLI_PROVIDER_ID)
        .context("failed to read Coding Agent Manager Grok selection")?
        .ok_or_else(|| {
            anyhow!(
                "no complete account is selected for Coding Agent Manager provider `{GROK_CLI_PROVIDER_ID}`"
            )
        })?;
    let (binding, authority_id) = if let Some(frozen) = frozen {
        require_execution_matches_frozen(frozen, registry, &current)?;
        (frozen.to_selected_binding(), frozen.authority_id.clone())
    } else {
        (current, None)
    };
    finish_grok_launch_authority(
        registry,
        adapter,
        binding,
        authority_id,
        socket_path,
        admission,
    )
}

fn require_execution_matches_frozen(
    frozen: &FrozenGrokSelectedBinding,
    registry: &StoredAccountRegistry,
    current: &SelectedAccountBinding,
) -> Result<()> {
    if let Some(expected_authority) = &frozen.authority_id {
        let actual = authority_id_for(registry.metadata_path());
        if actual != *expected_authority {
            return Err(anyhow!(
                "Coding Agent Manager execution authority does not match the frozen selected authority"
            ));
        }
    }
    if !frozen.matches_selected_binding(current) {
        return Err(map_binding_drift(&frozen.to_selected_binding(), current));
    }
    Ok(())
}

fn finish_grok_launch_authority(
    registry: &StoredAccountRegistry,
    adapter: &GrokCliAdapter,
    binding: SelectedAccountBinding,
    authority_id: Option<String>,
    socket_path: Option<PathBuf>,
    admission: Option<&mut GrokLaunchAdmission<'_>>,
) -> Result<GrokLaunchAuthority> {
    let selected_use_lease = registry
        .acquire_selected_use(&binding)
        .map_err(map_cam_error)?;
    let (managed_grok_home, launch_env_removals, launch_custody, launch_lifecycle) =
        if let Some(admission) = admission {
            let guard = LaunchLifecycle::new(
                admission.run_id,
                admission.operation_id,
                binding.clone(),
                Some(admission.deadline),
            )?;
            let handle = guard.handle();
            *admission.handle = Some(handle.clone());
            let (custody, (home, removals)) =
                guard.prepare_external(registry, adapter, |spec| {
                    Ok::<_, anyhow::Error>((
                        grok_home_from_launch_spec(spec)?,
                        spec.environment_removals(),
                    ))
                })?;
            (
                home,
                removals,
                Some(std::cell::RefCell::new(custody)),
                Some(handle),
            )
        } else {
            let account = registry
                .complete(GROK_CLI_PROVIDER_ID, &binding.account_id)
                .map_err(map_cam_error)?;
            let spec = launch_spec_for(adapter, &account).map_err(map_cam_error)?;
            (
                grok_home_from_launch_spec(&spec)?,
                spec.environment_removals(),
                None,
                None,
            )
        };
    Ok(GrokLaunchAuthority {
        registry: StoredAccountRegistry::new(registry.metadata_path()),
        binding,
        authority_id,
        socket_path,
        _selected_use_lease: Some(selected_use_lease),
        launch_custody,
        launch_lifecycle,
        managed_grok_home,
        launch_env_removals,
    })
}

fn grok_home_from_launch_spec(
    spec: &coding_agent_manager_lib::providers::LaunchSpec,
) -> Result<PathBuf> {
    for (name, value) in spec.plain_environment() {
        if name == "GROK_HOME" {
            return Ok(PathBuf::from(value));
        }
    }
    Err(anyhow!(
        "Coding Agent Manager Grok launch spec did not set GROK_HOME"
    ))
}

fn map_binding_drift(
    expected: &SelectedAccountBinding,
    current: &SelectedAccountBinding,
) -> anyhow::Error {
    if current.selection_revision != expected.selection_revision {
        return anyhow!("Coding Agent Manager selection for `{GROK_CLI_PROVIDER_ID}` is stale");
    }
    if current.account_incarnation != expected.account_incarnation {
        return anyhow!(
            "Coding Agent Manager account `{expected_account}` no longer matches the requested incarnation",
            expected_account = expected.account_id
        );
    }
    if current.account_id != expected.account_id {
        return anyhow!(
            "Coding Agent Manager account `{expected_account}` is not the selected account",
            expected_account = expected.account_id
        );
    }
    anyhow!("Coding Agent Manager selection for `{GROK_CLI_PROVIDER_ID}` is stale")
}

fn map_cam_error(error: CamError) -> anyhow::Error {
    match error {
        CamError::NoSelectedAccount(provider) => {
            anyhow!(
                "no complete account is selected for Coding Agent Manager provider `{provider}`"
            )
        }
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
pub(crate) struct CamGrokTestHarness {
    pub(crate) _root: tempfile::TempDir,
    pub(crate) registry: StoredAccountRegistry,
    pub(crate) adapter: GrokCliAdapter,
    pub(crate) user_home: PathBuf,
    pub(crate) data_dir: PathBuf,
}

#[cfg(test)]
pub(crate) struct CamGrokTestGuard {
    previous: Option<CamGrokTestHarness>,
}

#[cfg(test)]
thread_local! {
    static CAM_GROK_TEST_OVERRIDE: std::cell::RefCell<Option<CamGrokTestHarness>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
const CAM_GROK_AUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/account-manager/core/tests/fixtures/grok/valid-auth.json"
);

#[cfg(test)]
pub(crate) fn build_cam_grok_test_harness(
    selected_account: &str,
) -> Result<(
    CamGrokTestHarness,
    PathBuf,
    super::ManagedGrokAccountSelectionEvidence,
)> {
    use std::io;

    use coding_agent_manager_lib::fsx;
    use coding_agent_manager_lib::providers::{add_managed_account, select_launch_account};

    fn fake_login(home: &Path) -> io::Result<i32> {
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
        add_managed_account(&registry, &adapter, account_id, account_id, None)
            .map_err(map_cam_error)?;
    }
    select_launch_account(&registry, &adapter, selected_account).map_err(map_cam_error)?;
    let binding = registry
        .selected_binding(GROK_CLI_PROVIDER_ID)
        .map_err(map_cam_error)?
        .expect("selected binding");
    let managed_home = data_dir
        .join("accounts")
        .join("grok-cli")
        .join(selected_account);
    let evidence = super::ManagedGrokAccountSelectionEvidence {
        provider_id: binding.provider_id,
        account_id: binding.account_id,
        account_incarnation: binding.account_incarnation,
        selection_revision: binding.selection_revision,
        authority_id: None,
    };
    Ok((
        CamGrokTestHarness {
            _root: root,
            registry,
            adapter,
            user_home,
            data_dir,
        },
        managed_home,
        evidence,
    ))
}

#[cfg(test)]
pub(crate) fn activate_cam_grok_test_harness(harness: CamGrokTestHarness) -> CamGrokTestGuard {
    let previous = CAM_GROK_TEST_OVERRIDE.with(|cell| cell.borrow_mut().replace(harness));
    CamGrokTestGuard { previous }
}

#[cfg(test)]
impl Drop for CamGrokTestGuard {
    fn drop(&mut self) {
        CAM_GROK_TEST_OVERRIDE.with(|cell| {
            cell.borrow_mut().take();
            *cell.borrow_mut() = self.previous.take();
        });
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::Path;

    use coding_agent_manager_lib::fsx;
    use coding_agent_manager_lib::providers::{
        add_managed_account, delete_managed_account, select_launch_account,
    };

    use super::*;

    #[test]
    fn mapped_unavailable_preserves_state_without_private_context() {
        let private_dir = "grok-unavailable-private-context-9c2e";
        let private_file = "authority-connection-grok-9c2e.json";
        let private_token = "FAKE-grok-unavailable-token-9c2e";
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

    fn create_owner_only_cam_data_dir(data_dir: &Path) {
        fsx::create_dir_all_private(data_dir).expect("owner-only CAM data directory");
    }

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("account-manager/core/tests/fixtures/grok")
            .join(name)
    }

    fn fake_login(home: &Path) -> io::Result<i32> {
        fs::copy(fixture_path("valid-auth.json"), home.join("auth.json"))?;
        Ok(0)
    }

    struct Fixture {
        _root: tempfile::TempDir,
        user_home: PathBuf,
        data_dir: PathBuf,
        registry: StoredAccountRegistry,
        adapter: GrokCliAdapter,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("tempdir");
            let user_home = root.path().join("user-home");
            let data_dir = root.path().join("data");
            fs::create_dir_all(user_home.join(".grok")).expect("default grok home");
            create_owner_only_cam_data_dir(&data_dir);
            let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
            let adapter = GrokCliAdapter::with_home(&user_home)
                .with_data_dir(&data_dir)
                .with_login_runner(fake_login);
            Self {
                _root: root,
                user_home,
                data_dir,
                registry,
                adapter,
            }
        }

        fn managed_home(&self, account_id: &str) -> PathBuf {
            self.data_dir
                .join("accounts")
                .join("grok-cli")
                .join(account_id)
        }

        fn activate(self) -> CamGrokTestGuard {
            activate_cam_grok_test_harness(CamGrokTestHarness {
                _root: self._root,
                registry: self.registry,
                adapter: self.adapter,
                user_home: self.user_home,
                data_dir: self.data_dir,
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn catalog_socket_fixture(parent_exists: bool) -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().expect("socket runtime");
        let socket = fs::canonicalize(root.path())
            .expect("canonical runtime")
            .join("mars/account-authority.sock");
        if parent_exists {
            fsx::create_dir_all_private(socket.parent().expect("mars parent"))
                .expect("private mars parent");
        }
        (root, socket)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_absent_default_returns_none_without_local_selection() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;

        let _registry = Fixture::new().activate();
        {
            let (_runtime, socket) = catalog_socket_fixture(false);
            let _socket = CamAuthoritySocketTestGuard::install_default(socket);
            assert!(acquire_optional_grok_catalog_authority()?.is_none());
        }
        // The runtime-directory resolver accepts absolute paths with `..`.
        let (runtime, _) = catalog_socket_fixture(false);
        fsx::create_dir_all_private(&runtime.path().join("alias"))?;
        let _socket = CamAuthoritySocketTestGuard::install_default(
            runtime.path().join("alias/../mars/account-authority.sock"),
        );
        assert!(acquire_optional_grok_catalog_authority()?.is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_absent_default_uses_selected_local_registry() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;

        let (harness, managed_home, _) = build_cam_grok_test_harness("account-a")?;
        let _registry = activate_cam_grok_test_harness(harness);
        let (_runtime, socket) = catalog_socket_fixture(false);
        let _socket = CamAuthoritySocketTestGuard::install_default(socket);
        let authority = acquire_optional_grok_catalog_authority()?.context("local selection")?;
        assert_eq!(authority.binding().account_id, "account-a");
        assert_eq!(authority.managed_grok_home(), managed_home);
        assert!(authority.socket_path.is_none());
        assert!(authority.selection_evidence().authority_id.is_some());
        authority.verify_binding_unchanged()?;
        Ok(())
    }

    #[test]
    fn optional_catalog_lifecycle_guards_material_and_finalizes_local_refusal() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;
        use crate::runtime_adapter::grok::{
            BoundGrokCatalogCommandRunner, GrokCatalogCommandRunner, GrokCatalogCommandSpec,
        };
        use coding_agent_manager_lib::providers::launch_lifecycle::{
            LaunchFinalization, LaunchPhase,
        };
        let (harness, _, _) = build_cam_grok_test_harness("account-a")?;
        let registry = StoredAccountRegistry::new(harness.registry.metadata_path());
        let _registry = activate_cam_grok_test_harness(harness);
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let mut handle = None;
        let authority = acquire_optional_grok_catalog_authority_with_admission(Some(
            &mut GrokLaunchAdmission {
                run_id: "synthetic-catalog-run",
                operation_id: "synthetic-catalog-operation",
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
                handle: &mut handle,
            },
        ))?
        .context("selected catalog authority")?;
        let runner = BoundGrokCatalogCommandRunner::with_authority(&authority)?;
        assert!(registry
            .begin_delete(GROK_CLI_PROVIDER_ID, "account-a")
            .is_err());
        assert!(runner
            .run(&GrokCatalogCommandSpec::new("/").with_program("/missing-synthetic-catalog"))
            .is_err());
        let handle = handle.context("catalog lifecycle handle")?;
        assert_eq!(handle.snapshot().phase, LaunchPhase::Constructing);
        handle.revoke_before_spawn()?;
        assert!(BoundGrokCatalogCommandRunner::with_authority(&authority).is_err());
        drop(runner);
        drop(authority);
        assert_eq!(
            handle.snapshot().phase,
            LaunchPhase::Finalized(LaunchFinalization::Refused)
        );
        registry.select_complete(GROK_CLI_PROVIDER_ID, "account-b")?;
        Ok(())
    }

    #[test]
    fn optional_catalog_run_settles_spawn_failure_and_retains_unknown_custody() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;
        use crate::process_runner::{
            ContainmentBackend, ProcessOutput, ProcessRunError, ProcessTreeEvidence,
            SideEffectConfinementEvidence, SideEffectConfinementProfileKind,
        };
        use crate::runtime_adapter::grok::{
            with_catalog_process_result_for_test, BoundGrokCatalogCommandRunner,
            GrokCatalogCommandRunner, GrokCatalogCommandSpec,
        };
        use coding_agent_manager_lib::providers::launch_lifecycle::{
            LaunchFinalization, LaunchPhase,
        };
        let _socket = CamAuthoritySocketTestGuard::install(None);
        for scenario in ["spawn", "unknown", "setup-timeout", "tee-conflict"] {
            let unknown = scenario == "unknown";
            let (harness, _, _) = build_cam_grok_test_harness("account-a")?;
            let registry = StoredAccountRegistry::new(harness.registry.metadata_path());
            let _registry = activate_cam_grok_test_harness(harness);
            let program_directory = tempfile::tempdir()?;
            let program = program_directory.path().join("synthetic-catalog");
            fs::write(
                &program,
                b"synthetic fixture; process result supplied by the test",
            )?;
            let mut handle = None;
            let authority = acquire_optional_grok_catalog_authority_with_admission(Some(
                &mut GrokLaunchAdmission {
                    run_id: "synthetic-catalog-result-run",
                    operation_id: "synthetic-catalog-result-operation",
                    deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
                    handle: &mut handle,
                },
            ))?
            .context("selected catalog authority")?;
            let runner = BoundGrokCatalogCommandRunner::with_authority(&authority)?;
            let process_result = if unknown {
                Ok(ProcessOutput {
                    status: None,
                    duration: std::time::Duration::ZERO,
                    timed_out: false,
                    stdout: Default::default(),
                    stderr: Default::default(),
                    process_error: None,
                    stdin_error: None,
                    process_tree: ProcessTreeEvidence::Unverified(ContainmentBackend::DirectChild),
                    side_effects: SideEffectConfinementEvidence::Unverified(
                        SideEffectConfinementProfileKind::ExternalGrok,
                    ),
                })
            } else if scenario == "setup-timeout" {
                Err(ProcessRunError::SetupTimeout {
                    label: "synthetic catalog".into(),
                    command: "synthetic catalog".into(),
                    phase: "pre-release setup",
                    source: std::io::Error::from(std::io::ErrorKind::TimedOut),
                }
                .mark_setup_timeout_before_spawn())
            } else if scenario == "tee-conflict" {
                Err(ProcessRunError::TeeConflict {
                    label: "synthetic catalog".into(),
                    stdout: "synthetic-tee".into(),
                    stderr: "synthetic-tee".into(),
                })
            } else {
                Err(ProcessRunError::Spawn {
                    label: "synthetic catalog".into(),
                    command: "synthetic catalog".into(),
                    current_dir: program_directory.path().to_path_buf(),
                    source: std::io::Error::from(std::io::ErrorKind::NotFound),
                })
            };
            registry.select_complete(GROK_CLI_PROVIDER_ID, "account-b")?;
            authority.verify_binding_unchanged()?;
            let result = with_catalog_process_result_for_test(process_result, || {
                runner.run(
                    &GrokCatalogCommandSpec::new(program_directory.path()).with_program(&program),
                )
            });
            assert_eq!(result.is_ok(), unknown);
            if matches!(scenario, "setup-timeout" | "tee-conflict") {
                let error = result.as_ref().unwrap_err();
                let evidence = error
                    .downcast_ref::<crate::process_runner::ProcessFailureEvidence>()
                    .context("catalog refusal lost its typed containment evidence")?;
                assert_eq!(
                    evidence.process_tree,
                    ProcessTreeEvidence::Unverified(ContainmentBackend::SystemdUserService)
                );
                assert_eq!(
                    evidence.side_effects,
                    SideEffectConfinementEvidence::Unverified(
                        SideEffectConfinementProfileKind::ExternalGrok
                    )
                );
                assert!(error.downcast_ref::<ProcessRunError>().is_some());
            }
            let handle = handle.context("catalog lifecycle handle")?;
            assert_eq!(
                handle.snapshot().phase,
                if unknown {
                    LaunchPhase::ExitUnknown
                } else if scenario == "spawn" {
                    LaunchPhase::Finalized(LaunchFinalization::SpawnFailed)
                } else {
                    LaunchPhase::Finalized(LaunchFinalization::Refused)
                }
            );
            assert!(registry
                .begin_delete(GROK_CLI_PROVIDER_ID, "account-a")
                .is_err());
            drop(runner);
            drop(authority);
            let replacement = registry.begin_delete(GROK_CLI_PROVIDER_ID, "account-a");
            assert_eq!(replacement.is_err(), unknown);
            if unknown {
                assert_eq!(handle.snapshot().phase, LaunchPhase::ExitUnknown);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_existing_default_parent_requires_socket() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;

        let _registry = Fixture::new().activate();
        let (_runtime, socket) = catalog_socket_fixture(true);
        let _socket = CamAuthoritySocketTestGuard::install_default(socket);
        assert!(acquire_optional_grok_catalog_authority().is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_explicit_absent_socket_fails_closed() -> Result<()> {
        let _registry = Fixture::new().activate();
        for parent_exists in [false, true] {
            let (_runtime, socket) = catalog_socket_fixture(parent_exists);
            let _socket = SocketEnvGuard::set(&socket);
            let error = acquire_optional_grok_catalog_authority()
                .err()
                .context("explicit missing socket must fail closed")?;
            assert!(format!("{error:#}").contains("catalog discovery"));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_default_symlink_fails_closed_even_with_missing_target() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;
        use std::os::unix::fs::symlink;

        let _registry = Fixture::new().activate();
        for target_exists in [false, true] {
            let (_runtime, socket) = catalog_socket_fixture(false);
            let runtime = socket.parent().unwrap().parent().unwrap();
            let target = runtime.join("target");
            if target_exists {
                fsx::create_dir_all_private(&target)?;
            }
            symlink(&target, socket.parent().unwrap())?;
            let _socket = CamAuthoritySocketTestGuard::install_default(socket);
            let error = acquire_optional_grok_catalog_authority()
                .err()
                .context("symlinked default ancestor must fail closed")?;
            assert!(format!("{error:#}").contains("symlink"));
        }
        let (_runtime, socket) = catalog_socket_fixture(true);
        symlink("missing.sock", &socket)?;
        let _socket = CamAuthoritySocketTestGuard::install_default(socket);
        let error = acquire_optional_grok_catalog_authority()
            .err()
            .context("dangling default socket symlink must fail closed")?;
        assert!(format!("{error:#}").contains("symlink"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_default_unsafe_ancestor_fails_closed_with_missing_socket() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;
        use std::os::unix::fs::PermissionsExt;

        let _registry = Fixture::new().activate();
        let (_runtime, socket) = catalog_socket_fixture(true);
        fs::set_permissions(socket.parent().unwrap(), fs::Permissions::from_mode(0o770))?;
        let _socket = CamAuthoritySocketTestGuard::install_default(socket);
        let error = acquire_optional_grok_catalog_authority()
            .err()
            .context("unsafe default ancestor must fail closed")?;
        assert!(format!("{error:#}").contains("writable"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_existing_default_connection_error_fails_closed() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;
        use std::os::unix::net::UnixListener;

        let _registry = Fixture::new().activate();
        let (_runtime, socket) = catalog_socket_fixture(true);
        drop(UnixListener::bind(&socket)?);
        let _socket = CamAuthoritySocketTestGuard::install_default(socket);
        let error = acquire_optional_grok_catalog_authority()
            .err()
            .context("existing default connection failure must fail closed")?;
        assert!(format!("{error:#}").contains("failed to connect"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_catalog_absent_default_does_not_hide_local_registry_error() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;

        let fixture = Fixture::new();
        fs::write(fixture.registry.metadata_path(), b"invalid registry")?;
        let _registry = fixture.activate();
        let (_runtime, socket) = catalog_socket_fixture(false);
        let _socket = CamAuthoritySocketTestGuard::install_default(socket);
        let error = acquire_optional_grok_catalog_authority()
            .err()
            .context("local registry errors must fail closed")?;
        assert!(
            format!("{error:#}").contains("failed to inspect Coding Agent Manager Grok selection")
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn grok_launch_absent_default_respects_frozen_source() -> Result<()> {
        use super::super::authority_socket_config::CamAuthoritySocketTestGuard;

        let (harness, _, _) = build_cam_grok_test_harness("account-a")?;
        let mut frozen = frozen_from_registry(&harness.registry, true);
        let _registry = activate_cam_grok_test_harness(harness);
        for parent_exists in [false, true] {
            let (_runtime, socket) = catalog_socket_fixture(parent_exists);
            let _socket = CamAuthoritySocketTestGuard::install_default(socket.clone());
            frozen.authority_socket = None;
            if !parent_exists {
                let authority = acquire_grok_launch_authority(Some(&frozen))?;
                assert!(authority.socket_path.is_none());
                authority.verify_binding_unchanged()?;
                drop(authority);
                assert!(acquire_grok_launch_authority(None).is_ok());
            }
            frozen.authority_socket = Some(socket);
            let error = acquire_grok_launch_authority(Some(&frozen))
                .err()
                .context("a socket-observed selection must still require the socket")?;
            let error = format!("{error:#}");
            assert!(
                error.contains("failed to revalidate") || error.contains("refusing local fallback")
            );
        }
        Ok(())
    }

    #[test]
    fn launch_spec_plain_environment_exposes_managed_grok_home() -> Result<()> {
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        let selected = fixture
            .registry
            .selected(GROK_CLI_PROVIDER_ID)
            .map_err(map_cam_error)?
            .expect("selected account");
        let spec = launch_spec_for(&fixture.adapter, &selected).map_err(map_cam_error)?;
        let home = grok_home_from_launch_spec(&spec)?;
        assert_eq!(home, fixture.managed_home("account-a"));
        assert!(spec
            .environment_removals()
            .contains(&"GROK_AUTH_PATH".to_string()));
        assert!(spec
            .environment_removals()
            .contains(&"XAI_API_KEY".to_string()));
        Ok(())
    }

    #[test]
    fn acquire_from_uses_selected_home_not_sibling_managed_home() -> Result<()> {
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        add_managed_account(&fixture.registry, &fixture.adapter, "account-b", "B", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        fs::write(
            fixture.managed_home("account-b").join("auth.json"),
            br#"{"marker":"sibling-must-not-win"}"#,
        )?;
        let authority = acquire_grok_launch_authority_from(&fixture.registry, &fixture.adapter)?;
        assert_eq!(
            authority.managed_grok_home(),
            fixture.managed_home("account-a")
        );
        assert_eq!(authority.binding().account_id, "account-a");
        Ok(())
    }

    #[test]
    fn active_use_lease_allows_future_selection_and_unrelated_delete() -> Result<()> {
        let _socket = SocketEnvGuard::unset();
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        add_managed_account(&fixture.registry, &fixture.adapter, "account-b", "B", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        let binding = fixture
            .registry
            .selected_binding(GROK_CLI_PROVIDER_ID)
            .map_err(map_cam_error)?
            .expect("binding");
        let authority = acquire_grok_launch_authority_from(&fixture.registry, &fixture.adapter)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-b")
            .map_err(map_cam_error)?;
        authority.verify_binding_unchanged()?;
        delete_managed_account(&fixture.registry, &fixture.adapter, "account-b", None)
            .map_err(map_cam_error)?;
        authority.verify_binding_unchanged()?;
        assert_eq!(authority.binding(), &binding);
        assert!(
            delete_managed_account(&fixture.registry, &fixture.adapter, "account-a", None).is_err()
        );
        let original = fs::read(fixture.registry.metadata_path())?;
        for (field, value) in [
            ("accountIncarnation", "0".repeat(32)),
            ("state", "deleting".into()),
        ] {
            let mut document: serde_json::Value = serde_json::from_slice(&original)?;
            document["accounts"][0][field] = value.into();
            fs::write(
                fixture.registry.metadata_path(),
                serde_json::to_vec(&document)?,
            )?;
            assert!(authority.verify_binding_unchanged().is_err(), "{field}");
        }
        fs::write(fixture.registry.metadata_path(), original)?;
        authority.verify_binding_unchanged()?;
        drop(authority);
        delete_managed_account(&fixture.registry, &fixture.adapter, "account-a", None)
            .map_err(map_cam_error)?;
        Ok(())
    }

    #[test]
    fn stale_selected_binding_refuses_use_acquisition() -> Result<()> {
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        add_managed_account(&fixture.registry, &fixture.adapter, "account-b", "B", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        let binding_a = fixture
            .registry
            .selected_binding(GROK_CLI_PROVIDER_ID)
            .map_err(map_cam_error)?
            .expect("binding");
        select_launch_account(&fixture.registry, &fixture.adapter, "account-b")
            .map_err(map_cam_error)?;
        assert!(fixture.registry.acquire_selected_use(&binding_a).is_err());
        Ok(())
    }

    #[test]
    fn unselected_complete_account_is_not_pending_and_refuses_acquisition() -> Result<()> {
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        assert!(acquire_grok_launch_authority_from(&fixture.registry, &fixture.adapter).is_err());
        Ok(())
    }

    #[test]
    fn pending_only_registry_refuses_authority_acquisition() -> Result<()> {
        use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};

        let fixture = Fixture::new();
        fixture
            .registry
            .begin_add(
                GROK_CLI_PROVIDER_ID,
                "pending-only",
                "pending-only",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .map_err(map_cam_error)?;
        assert!(fixture
            .registry
            .selected(GROK_CLI_PROVIDER_ID)
            .map_err(map_cam_error)?
            .is_none());
        assert!(acquire_grok_launch_authority_from(&fixture.registry, &fixture.adapter).is_err());
        Ok(())
    }

    #[test]
    fn nested_cam_grok_test_harness_restores_previous_override() -> Result<()> {
        let _no_socket = SocketEnvGuard::unset();
        let fixture_a = Fixture::new();
        add_managed_account(
            &fixture_a.registry,
            &fixture_a.adapter,
            "account-a",
            "A",
            None,
        )
        .map_err(map_cam_error)?;
        select_launch_account(&fixture_a.registry, &fixture_a.adapter, "account-a")
            .map_err(map_cam_error)?;

        let fixture_b = Fixture::new();
        add_managed_account(
            &fixture_b.registry,
            &fixture_b.adapter,
            "account-b",
            "B",
            None,
        )
        .map_err(map_cam_error)?;
        select_launch_account(&fixture_b.registry, &fixture_b.adapter, "account-b")
            .map_err(map_cam_error)?;

        let harness_a = CamGrokTestHarness {
            _root: fixture_a._root,
            registry: fixture_a.registry,
            adapter: fixture_a.adapter,
            user_home: fixture_a.user_home,
            data_dir: fixture_a.data_dir,
        };
        let harness_b = CamGrokTestHarness {
            _root: fixture_b._root,
            registry: fixture_b.registry,
            adapter: fixture_b.adapter,
            user_home: fixture_b.user_home,
            data_dir: fixture_b.data_dir,
        };
        let outer = activate_cam_grok_test_harness(harness_a);
        let inner = activate_cam_grok_test_harness(harness_b);
        assert_eq!(
            acquire_grok_launch_authority(None)?.binding().account_id,
            "account-b"
        );
        drop(inner);
        assert_eq!(
            acquire_grok_launch_authority(None)?.binding().account_id,
            "account-a"
        );
        drop(outer);
        Ok(())
    }

    #[test]
    fn thread_local_harness_does_not_leak_to_sibling_threads() -> Result<()> {
        let _no_socket = SocketEnvGuard::unset();
        let root = tempfile::tempdir()?;
        let user_home = root.path().join("user-home");
        let data_dir = root.path().join("data");
        fs::create_dir_all(user_home.join(".grok"))?;
        create_owner_only_cam_data_dir(&data_dir);
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
        let adapter = GrokCliAdapter::with_home(&user_home)
            .with_data_dir(&data_dir)
            .with_login_runner(fake_login);
        add_managed_account(&registry, &adapter, "account-a", "A", None).map_err(map_cam_error)?;
        select_launch_account(&registry, &adapter, "account-a").map_err(map_cam_error)?;
        let harness = CamGrokTestHarness {
            _root: root,
            registry,
            adapter,
            user_home,
            data_dir,
        };
        let guard = activate_cam_grok_test_harness(harness);
        let sibling = std::thread::spawn(|| {
            let _no_socket = SocketEnvGuard::unset();
            // Local CAM selection may legitimately exist without a socket.
            // Test override isolation directly, not ambient account availability.
            CAM_GROK_TEST_OVERRIDE.with(|cell| cell.borrow().is_none())
        })
        .join()
        .expect("join sibling");
        assert!(sibling);
        let authority = acquire_grok_launch_authority(None)?;
        assert_eq!(authority.binding().account_id, "account-a");
        drop(guard);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn serve_registry_on_socket(
        registry: StoredAccountRegistry,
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
        let listener =
            listen(path, AuthorityServerConfig::new(ctx).expect("config")).expect("listen");
        let socket_path = listener.path().to_path_buf();
        let handle = std::thread::spawn(move || while listener.accept_once().is_ok() {});
        (dir, socket_path, handle)
    }

    struct SocketEnvGuard {
        _inner: crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard,
    }

    impl SocketEnvGuard {
        fn set(path: &Path) -> Self {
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

    fn frozen_from_registry(
        registry: &StoredAccountRegistry,
        with_authority_id: bool,
    ) -> super::super::FrozenGrokSelectedBinding {
        use coding_agent_manager_lib::account_authority::authority_id_for;
        let binding = registry
            .selected_binding(GROK_CLI_PROVIDER_ID)
            .expect("read selection")
            .expect("selected");
        super::super::FrozenGrokSelectedBinding::from_selected_binding(
            with_authority_id.then(|| authority_id_for(registry.metadata_path())),
            &binding,
        )
    }

    #[test]
    fn socket_registry_a_and_local_registry_b_refuse_acquisition() -> Result<()> {
        let fixture_a = Fixture::new();
        add_managed_account(
            &fixture_a.registry,
            &fixture_a.adapter,
            "account-a",
            "A",
            None,
        )
        .map_err(map_cam_error)?;
        add_managed_account(
            &fixture_a.registry,
            &fixture_a.adapter,
            "account-b",
            "B",
            None,
        )
        .map_err(map_cam_error)?;
        select_launch_account(&fixture_a.registry, &fixture_a.adapter, "account-a")
            .map_err(map_cam_error)?;

        let fixture_b = Fixture::new();
        add_managed_account(
            &fixture_b.registry,
            &fixture_b.adapter,
            "account-a",
            "A",
            None,
        )
        .map_err(map_cam_error)?;
        add_managed_account(
            &fixture_b.registry,
            &fixture_b.adapter,
            "account-b",
            "B",
            None,
        )
        .map_err(map_cam_error)?;
        select_launch_account(&fixture_b.registry, &fixture_b.adapter, "account-b")
            .map_err(map_cam_error)?;

        let listen_registry = StoredAccountRegistry::new(fixture_a.registry.metadata_path());
        let (_socket_dir, socket_path, _server) = serve_registry_on_socket(listen_registry);
        let frozen = frozen_from_registry(&fixture_a.registry, true);
        let _socket_env = SocketEnvGuard::set(&socket_path);

        let harness_b = CamGrokTestHarness {
            _root: fixture_b._root,
            registry: fixture_b.registry,
            adapter: fixture_b.adapter,
            user_home: fixture_b.user_home,
            data_dir: fixture_b.data_dir,
        };
        let _local = activate_cam_grok_test_harness(harness_b);
        let error = acquire_grok_launch_authority(Some(&frozen))
            .err()
            .expect("unequal authorities must refuse");
        let message = format!("{error:#}");
        assert!(
            message.contains("does not match the frozen selected authority")
                || message.contains("is not the selected account")
                || message.contains("is stale"),
            "unexpected refusal: {message}"
        );
        Ok(())
    }

    #[test]
    fn grok_launch_endpoint_changes_after_acquire_are_refused() -> Result<()> {
        let (harness, _, _) = build_cam_grok_test_harness("account-a")?;
        super::super::launch_endpoint_tests::assert_endpoint_changes_refused(
            |socket_path| {
                acquire_grok_launch_authority_from_bound(
                    &harness.registry,
                    &harness.adapter,
                    None,
                    socket_path,
                    None,
                )
            },
            |authority| authority.verify_binding_unchanged(),
        )
    }

    #[test]
    fn matching_socket_and_local_authority_acquires_frozen_binding() -> Result<()> {
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        add_managed_account(&fixture.registry, &fixture.adapter, "account-b", "B", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;

        let listen_registry = StoredAccountRegistry::new(fixture.registry.metadata_path());
        let (_socket_dir, socket_path, _server) = serve_registry_on_socket(listen_registry);
        let frozen = frozen_from_registry(&fixture.registry, true);
        let expected_account = frozen.account_id.clone();
        let expected_authority = frozen.authority_id.clone();
        let _socket_env = SocketEnvGuard::set(&socket_path);

        let harness = CamGrokTestHarness {
            _root: fixture._root,
            registry: fixture.registry,
            adapter: fixture.adapter,
            user_home: fixture.user_home,
            data_dir: fixture.data_dir,
        };
        let _local = activate_cam_grok_test_harness(harness);
        let authority = acquire_grok_launch_authority(Some(&frozen))?;
        assert_eq!(authority.binding().account_id, expected_account);
        let evidence = authority.selection_evidence();
        assert_eq!(evidence.account_id, expected_account);
        assert_eq!(evidence.authority_id, expected_authority);
        authority.verify_binding_unchanged()?;
        authority
            .registry
            .select_complete_revision(GROK_CLI_PROVIDER_ID, "account-b", None)?;
        authority
            .registry
            .begin_delete(GROK_CLI_PROVIDER_ID, "account-b")?;
        authority
            .registry
            .finish_delete(GROK_CLI_PROVIDER_ID, "account-b")?;
        authority.verify_binding_unchanged()?;
        // Both endpoints serve exactly the same registry and binding. The path
        // itself remains part of the launch contract.
        let replacement_registry = StoredAccountRegistry::new(authority.registry.metadata_path());
        let (_replacement_dir, replacement, _replacement_server) =
            serve_registry_on_socket(replacement_registry);
        {
            let _changed = SocketEnvGuard::set(&replacement);
            let error = authority.verify_binding_unchanged().unwrap_err();
            assert!(format!("{error:#}").contains("socket configuration changed"));
        }
        authority.verify_binding_unchanged()?;
        Ok(())
    }

    #[test]
    fn selection_change_after_observation_refuses_acquisition() -> Result<()> {
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        add_managed_account(&fixture.registry, &fixture.adapter, "account-b", "B", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;

        let frozen = frozen_from_registry(&fixture.registry, true);
        select_launch_account(&fixture.registry, &fixture.adapter, "account-b")
            .map_err(map_cam_error)?;

        let listen_registry = StoredAccountRegistry::new(fixture.registry.metadata_path());
        let (_socket_dir, socket_path, _server) = serve_registry_on_socket(listen_registry);
        let _socket_env = SocketEnvGuard::set(&socket_path);

        let harness = CamGrokTestHarness {
            _root: fixture._root,
            registry: fixture.registry,
            adapter: fixture.adapter,
            user_home: fixture.user_home,
            data_dir: fixture.data_dir,
        };
        let _local = activate_cam_grok_test_harness(harness);
        let error = acquire_grok_launch_authority(Some(&frozen))
            .err()
            .expect("changed selection must refuse launch");
        let message = format!("{error:#}");
        assert!(
            message.contains("is stale")
                || message.contains("is not the selected account")
                || message.contains("does not match"),
            "unexpected refusal: {message}"
        );
        Ok(())
    }

    #[test]
    fn missing_frozen_binding_with_socket_configured_refuses_acquisition() -> Result<()> {
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        let sibling = frozen_from_registry(&fixture.registry, true);
        let listen_registry = StoredAccountRegistry::new(fixture.registry.metadata_path());
        let (_socket_dir, socket_path, _server) = serve_registry_on_socket(listen_registry);
        let _freeze = super::super::FrozenGrokSelectionGuard::pin(Some(sibling));
        let _socket_env = SocketEnvGuard::set(&socket_path);
        let harness = CamGrokTestHarness {
            _root: fixture._root,
            registry: fixture.registry,
            adapter: fixture.adapter,
            user_home: fixture.user_home,
            data_dir: fixture.data_dir,
        };
        let _local = activate_cam_grok_test_harness(harness);
        let error = acquire_grok_launch_authority(None)
            .err()
            .expect("missing freeze must refuse");
        assert!(
            error
                .to_string()
                .contains("no frozen Grok selection binding"),
            "unexpected refusal: {error:#}"
        );
        Ok(())
    }

    #[test]
    fn no_socket_keeps_local_registry_acquisition() -> Result<()> {
        let _no_socket = SocketEnvGuard::unset();
        let _freeze = super::super::FrozenGrokSelectionGuard::pin(None);
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        let harness = CamGrokTestHarness {
            _root: fixture._root,
            registry: fixture.registry,
            adapter: fixture.adapter,
            user_home: fixture.user_home,
            data_dir: fixture.data_dir,
        };
        let _local = activate_cam_grok_test_harness(harness);
        let authority = acquire_grok_launch_authority(None)?;
        assert_eq!(authority.binding().account_id, "account-a");
        assert!(authority.selection_evidence().authority_id.is_none());
        Ok(())
    }

    #[test]
    fn no_socket_observe_then_launch_acquires_matching_local_registry() -> Result<()> {
        let _no_socket = SocketEnvGuard::unset();
        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        let frozen = frozen_from_registry(&fixture.registry, true);
        let expected_account = frozen.account_id.clone();
        let expected_authority = frozen.authority_id.clone();
        assert!(
            expected_authority.is_some(),
            "local observation must freeze authority_id"
        );
        let harness = CamGrokTestHarness {
            _root: fixture._root,
            registry: fixture.registry,
            adapter: fixture.adapter,
            user_home: fixture.user_home,
            data_dir: fixture.data_dir,
        };
        let _local = activate_cam_grok_test_harness(harness);
        let authority = acquire_grok_launch_authority(Some(&frozen))?;
        assert_eq!(authority.binding().account_id, expected_account);
        let evidence = authority.selection_evidence();
        assert_eq!(evidence.account_id, expected_account);
        assert_eq!(evidence.authority_id, expected_authority);
        authority.verify_binding_unchanged()?;
        Ok(())
    }

    fn shared_path_harness(user_home: &Path, data_dir: &Path) -> CamGrokTestHarness {
        let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
        let adapter = GrokCliAdapter::with_home(user_home)
            .with_data_dir(data_dir)
            .with_login_runner(fake_login);
        CamGrokTestHarness {
            _root: tempfile::tempdir().expect("placeholder root for shared paths"),
            registry,
            adapter,
            user_home: user_home.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
        }
    }

    #[test]
    fn two_run_interleaving_cannot_launch_with_sibling_account_evidence() -> Result<()> {
        use std::sync::{Arc, Barrier};

        use super::super::{
            admit_grok_run_account_binding, freeze_observed_grok_selection,
            grok_run_account_binding,
        };
        use crate::account_authority::authority_socket_config::{
            cam_authority_socket_value, CamAuthoritySocketTestGuard,
        };

        const RUN_A: &str = "issue-601-acquire-run-a";
        const RUN_B: &str = "issue-601-acquire-run-b";

        let fixture = Fixture::new();
        add_managed_account(&fixture.registry, &fixture.adapter, "account-a", "A", None)
            .map_err(map_cam_error)?;
        add_managed_account(&fixture.registry, &fixture.adapter, "account-b", "B", None)
            .map_err(map_cam_error)?;
        select_launch_account(&fixture.registry, &fixture.adapter, "account-a")
            .map_err(map_cam_error)?;
        let frozen_a = frozen_from_registry(&fixture.registry, true);
        admit_grok_run_account_binding(RUN_A, Some(frozen_a.clone()));
        freeze_observed_grok_selection(Some(frozen_a.clone()));
        let carried_a = grok_run_account_binding(RUN_A).expect("run A must keep a carried binding");
        assert_eq!(
            grok_run_account_binding(RUN_A).as_ref(),
            Some(&carried_a),
            "multiple reads of run A must return the same admitted binding"
        );

        select_launch_account(&fixture.registry, &fixture.adapter, "account-b")
            .map_err(map_cam_error)?;
        let frozen_b = frozen_from_registry(&fixture.registry, true);
        let listen_registry = StoredAccountRegistry::new(fixture.registry.metadata_path());
        let (_socket_dir, socket_path, _server) = serve_registry_on_socket(listen_registry);
        let _socket_env = SocketEnvGuard::set(&socket_path);
        let captured_socket = cam_authority_socket_value();

        let user_home = fixture.user_home.clone();
        let data_dir = fixture.data_dir.clone();
        let ready = Arc::new(Barrier::new(2));
        let overwritten = Arc::new(Barrier::new(2));
        let frozen_b_for_a = frozen_b.clone();
        let (run_a, run_b) = std::thread::scope(|scope| {
            let ready_a = ready.clone();
            let overwritten_a = overwritten.clone();
            let carried_a = carried_a.clone();
            let user_home_a = user_home.clone();
            let data_dir_a = data_dir.clone();
            let captured_socket_a = captured_socket.clone();
            let run_a = scope.spawn(move || -> Result<()> {
                let _thread_socket =
                    CamAuthoritySocketTestGuard::install(captured_socket_a.as_deref());
                ready_a.wait();
                overwritten_a.wait();
                let first = grok_run_account_binding(RUN_A).expect("run A map");
                let second = grok_run_account_binding(RUN_A).expect("run A map");
                assert_eq!(first, carried_a);
                assert_eq!(second, first);
                let _ambient_b =
                    super::super::FrozenGrokSelectionGuard::pin(Some(frozen_b_for_a.clone()));
                let _local =
                    activate_cam_grok_test_harness(shared_path_harness(&user_home_a, &data_dir_a));
                let error = acquire_grok_launch_authority(Some(&carried_a))
                    .err()
                    .expect("run A must not launch using B's live evidence");
                let message = format!("{error:#}");
                assert!(
                    message.contains("is stale")
                        || message.contains("is not the selected account")
                        || message.contains("does not match"),
                    "unexpected refusal: {message}"
                );
                let missing = acquire_grok_launch_authority(None)
                    .err()
                    .expect("socket with no carried binding for this run must refuse");
                assert!(
                    missing
                        .to_string()
                        .contains("no frozen Grok selection binding"),
                    "acquire(None) must not pick ambient B: {missing:#}"
                );
                Ok(())
            });

            let run_b = scope.spawn(move || -> Result<()> {
                let _thread_socket =
                    CamAuthoritySocketTestGuard::install(captured_socket.as_deref());
                ready.wait();
                admit_grok_run_account_binding(RUN_B, Some(frozen_b.clone()));
                freeze_observed_grok_selection(Some(frozen_b.clone()));
                overwritten.wait();
                let _local =
                    activate_cam_grok_test_harness(shared_path_harness(&user_home, &data_dir));
                let authority = acquire_grok_launch_authority(Some(&frozen_b))?;
                assert_eq!(authority.binding().account_id, "account-b");
                Ok(())
            });
            (
                run_a.join().expect("join run A"),
                run_b.join().expect("join run B"),
            )
        });
        run_a?;
        run_b?;

        freeze_observed_grok_selection(None);
        admit_grok_run_account_binding(RUN_B, None);
        assert_eq!(
            grok_run_account_binding(RUN_A).as_ref(),
            Some(&carried_a),
            "clearing observation and run B cannot drop run A's evidence"
        );
        admit_grok_run_account_binding(RUN_A, None);
        drop(fixture);
        Ok(())
    }
}
