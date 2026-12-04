use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

const AUTH: &[u8] = br#"{"tokens":{"access_token":"FAKE-vendor-token"},"OPENAI_API_KEY":null}"#;

#[test]
fn standalone_and_shared_refresh_refuse_a_legacy_supervisor_between_children() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    fixture.seed_auth(&account);
    fixture.complete(&account).unwrap();
    let data = fixture.adapter.required_data_dir().unwrap();
    let repo = data.parent().unwrap();
    let lifecycle = crate::account_authority::catalog_fence::seed_live_registry(repo);
    let before = fixture.bytes();
    let lifecycle_before = fs::read(&lifecycle).unwrap();
    let home = fixture.adapter.managed_oauth_home(&account).unwrap();
    let cache = home.join("models_cache.json");
    fsx::write_atomic(&cache, b"FAKE-unchanged-cache").unwrap();

    // No account-use or new catalog lease is held by this legacy supervisor.
    assert!(matches!(
        refresh_managed_catalog(
            &fixture.adapter,
            &fixture.registry,
            "work",
            &data,
            repo,
            false
        ),
        Err(Error::AccountAuthorityBusy { .. })
    ));
    let args = vec![
        "--repo".into(),
        repo.to_str().unwrap().into(),
        "--data-dir".into(),
        data.to_str().unwrap().into(),
        "refresh-models".into(),
        "work".into(),
    ];
    assert_eq!(
        run(&args),
        Err("account authority is in use; no selection changed")
    );
    assert_eq!(
        run_trusted(&args),
        Err("account authority is in use; no selection changed")
    );
    assert_eq!(fixture.bytes(), before);
    assert_eq!(fs::read(lifecycle).unwrap(), lifecycle_before);
    assert_eq!(fs::read(cache).unwrap(), b"FAKE-unchanged-cache");
    assert!(!home.join("models_cache.json.backup").exists());
}

fn no_login(_: &Path) -> io::Result<i32> {
    panic!("setup must never run login")
}

struct Fixture {
    _root: tempfile::TempDir,
    adapter: CodexCliAdapter,
    registry: StoredAccountRegistry,
    ordinary_auth: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let user_home = root.path().join("user");
        let ordinary_auth = user_home.join(".codex/auth.json");
        fsx::create_dir_all_private(ordinary_auth.parent().unwrap()).unwrap();
        fs::write(
            &ordinary_auth,
            b"FAKE-default-home-must-not-be-read-or-copied",
        )
        .unwrap();
        let data = root.path().join("CAM 'data'");
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
        let adapter = CodexCliAdapter::with_home(user_home)
            .with_data_dir(data)
            .with_login_runner(no_login);
        Self {
            _root: root,
            adapter,
            registry,
            ordinary_auth,
        }
    }

    fn prepare(&self, id: &str) -> StoredAccountMetadata {
        execute(&self.adapter, Action::Prepare(id)).unwrap();
        self.registry.account(PROVIDER_ID, id).unwrap()
    }

    fn auth(&self, account: &StoredAccountMetadata) -> PathBuf {
        self.adapter
            .managed_oauth_home(account)
            .unwrap()
            .join("auth.json")
    }

    fn seed_auth(&self, account: &StoredAccountMetadata) {
        fsx::write_atomic(&self.auth(account), AUTH).unwrap();
    }

    fn complete(&self, account: &StoredAccountMetadata) -> Result<String> {
        execute(
            &self.adapter,
            Action::Complete {
                id: &account.id,
                incarnation: &account.account_incarnation,
            },
        )
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(self.registry.metadata_path()).unwrap()
    }
}

#[test]
fn prepare_is_pending_private_no_login_no_default_copy_and_only_owner_instruction() {
    let fixture = Fixture::new();
    let output = execute(&fixture.adapter, Action::Prepare("work")).unwrap();
    let account = fixture.registry.account(PROVIDER_ID, "work").unwrap();
    assert_eq!(account.state, StoredAccountState::Pending);
    assert_eq!(account.material, StoredAccountMaterial::VendorHome);
    assert_eq!(account.auth_kind, AuthKind::OAuth);
    assert!(!account.is_selected);
    let home = fixture.adapter.managed_oauth_home(&account).unwrap();
    assert!(fs::read_dir(&home).unwrap().next().is_none());
    assert_eq!(
        fs::metadata(&home).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let quote = format!("'{}'", home.to_str().unwrap().replace('\'', "'\"'\"'"));
    assert_eq!(output, format!("CODEX_HOME={quote}\nRun in your own terminal:\nenv -u OPENAI_API_KEY CODEX_HOME={quote} codex login --device-auth\n"));
    assert_eq!(
        fs::read(&fixture.ordinary_auth).unwrap(),
        b"FAKE-default-home-must-not-be-read-or-copied"
    );
}

#[test]
fn missing_auth_keeps_pending_and_previous_selection_unchanged() {
    let fixture = Fixture::new();
    let first = fixture.prepare("first");
    fixture.seed_auth(&first);
    fixture.complete(&first).unwrap();
    let next = fixture.prepare("next");
    let before = fixture.bytes();
    assert!(fixture.complete(&next).is_err());
    assert_eq!(fixture.bytes(), before);
    assert_eq!(
        fixture.registry.selected(PROVIDER_ID).unwrap().unwrap().id,
        "first"
    );
    assert!(!fixture.auth(&next).exists());
}

#[test]
fn valid_vendor_fixture_completes_and_selects_once_without_rewriting_auth() {
    let fixture = Fixture::new();
    let first = fixture.prepare("first");
    fixture.seed_auth(&first);
    fixture.complete(&first).unwrap();
    let next = fixture.prepare("next");
    fixture.seed_auth(&next);
    let revision = fixture.registry.selection_revision(PROVIDER_ID).unwrap();
    fixture.complete(&next).unwrap();
    let selected = fixture
        .registry
        .selected_binding(PROVIDER_ID)
        .unwrap()
        .unwrap();
    assert_eq!(selected.account_id, next.id);
    assert_eq!(selected.account_incarnation, next.account_incarnation);
    assert_eq!(selected.selection_revision, revision + 1);
    assert_eq!(
        fixture.registry.account(PROVIDER_ID, "next").unwrap().state,
        StoredAccountState::Complete
    );
    assert!(
        !fixture
            .registry
            .account(PROVIDER_ID, "first")
            .unwrap()
            .is_selected
    );
    let before = fixture.bytes();
    assert!(fixture.complete(&next).is_err());
    assert_eq!(fixture.bytes(), before);
    assert_eq!(fs::read(fixture.auth(&next)).unwrap(), AUTH);
    assert_eq!(fs::read(fixture.auth(&first)).unwrap(), AUTH);
}

#[test]
fn stale_incarnation_cannot_complete_recreated_same_id() {
    let fixture = Fixture::new();
    let old = fixture.prepare("work");
    fixture.seed_auth(&old);
    fixture.registry.begin_delete(PROVIDER_ID, "work").unwrap();
    fixture.registry.finish_delete(PROVIDER_ID, "work").unwrap();
    let replacement = fixture
        .registry
        .begin_add(
            PROVIDER_ID,
            "work",
            "work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    assert_ne!(old.account_incarnation, replacement.account_incarnation);
    let before = fixture.bytes();
    assert!(matches!(
        fixture.complete(&old),
        Err(Error::StaleAccount { .. })
    ));
    assert_eq!(fixture.bytes(), before);
    assert!(fixture.registry.selected(PROVIDER_ID).unwrap().is_none());
}

#[test]
fn duplicate_prepare_and_retained_home_are_not_adopted() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    let before = fixture.bytes();
    assert!(execute(&fixture.adapter, Action::Prepare("work")).is_err());
    assert_eq!(fixture.bytes(), before);
    fixture.seed_auth(&account);
    fixture.registry.begin_delete(PROVIDER_ID, "work").unwrap();
    fixture.registry.finish_delete(PROVIDER_ID, "work").unwrap();
    let deleted = fixture.bytes();
    assert!(execute(&fixture.adapter, Action::Prepare("work")).is_err());
    assert_eq!(fixture.bytes(), deleted);
    assert_eq!(fs::read(fixture.auth(&account)).unwrap(), AUTH);
}

#[test]
fn prepare_delete_interleaving_cannot_publish_a_new_incarnation_for_retained_empty_home() {
    let fixture = Fixture::new();
    let data = fixture.adapter.resolved_data_dir().unwrap();
    let home = managed_account_dir(&data, PROVIDER_ID, "work");
    // A pauses immediately after prepare's early absence check.
    assert_eq!(
        fs::symlink_metadata(&home).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    // B prepares the same ID and deletes its metadata, retaining an empty home.
    let old = fixture.prepare("work");
    assert!(fs::read_dir(&home).unwrap().next().is_none());
    let retained = fs::symlink_metadata(&home).unwrap();
    fixture.registry.begin_delete(PROVIDER_ID, "work").unwrap();
    fixture.registry.finish_delete(PROVIDER_ID, "work").unwrap();
    let before = fixture.bytes();
    // Resume A at the real production seam. Its exclusive mkdir must fail,
    // and it must not leave a new pending row pointing at B's retained home.
    assert!(prepare_after_absence_check(&fixture.adapter, &fixture.registry, "work").is_err());
    assert_eq!(fixture.bytes(), before);
    assert!(fixture.registry.load().unwrap().is_empty());
    use std::os::unix::fs::MetadataExt;
    let after = fs::symlink_metadata(&home).unwrap();
    assert_eq!((retained.dev(), retained.ino()), (after.dev(), after.ino()));
    assert!(fs::read_dir(&home).unwrap().next().is_none());
    // A late vendor write to B's old home still cannot complete either row.
    fixture.seed_auth(&old);
    assert!(fixture.complete(&old).is_err());
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn lease_ambiguous_ids_are_rejected_before_any_filesystem_mutation() {
    for id in [
        "a__b",
        "work_",
        "_",
        "__",
        "a___b",
        "_work_",
        "codex-cli-on-disk",
    ] {
        let fixture = Fixture::new();
        let data = fixture.adapter.resolved_data_dir().unwrap();
        for tail in [
            vec!["prepare", id],
            vec!["complete", id, "--incarnation", "FAKE-incarnation"],
        ] {
            let mut args = vec!["--data-dir".to_string(), data.to_str().unwrap().to_string()];
            args.extend(tail.into_iter().map(str::to_string));
            assert_eq!(run(&args), Err("invalid arguments; see --help"));
            assert!(
                !data.exists(),
                "rejected ID created data/metadata/lease files"
            );
        }
        assert!(execute(&fixture.adapter, Action::Prepare(id)).is_err());
        assert!(!data.exists());
    }
}

#[test]
fn lease_compatible_underscore_ids_allow_later_authority_mutations() {
    let fixture = Fixture::new();
    for id in ["work_account", "_work"] {
        let account = fixture.prepare(id);
        fixture.seed_auth(&account);
        fixture.complete(&account).unwrap();
        fixture.registry.begin_delete(PROVIDER_ID, id).unwrap();
        fixture.registry.finish_delete(PROVIDER_ID, id).unwrap();
    }
}

#[test]
fn shared_writable_ancestors_are_rejected_before_creating_data_directory() {
    for mode in [0o777, 0o770, 0o720] {
        let fixture = Fixture::new();
        let parent = fixture._root.path().join("shared");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
        let data = parent.join("new-cam-data");
        let adapter = CodexCliAdapter::with_home(fixture._root.path().join("unused-home"))
            .with_data_dir(&data)
            .with_login_runner(no_login);
        assert!(execute(&adapter, Action::Prepare("work")).is_err());
        assert!(!data.exists());
    }
}

#[test]
fn newly_writable_ancestor_blocks_existing_metadata_and_completion() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    fixture.seed_auth(&account);
    let before = fixture.bytes();
    fs::set_permissions(fixture._root.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(execute(&fixture.adapter, Action::Status).is_err());
    assert!(execute(&fixture.adapter, Action::Prepare("next")).is_err());
    assert!(fixture.complete(&account).is_err());
    assert_eq!(fixture.bytes(), before);
    fs::set_permissions(fixture._root.path(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn pending_login_blocks_completion_while_other_selected_use_allows_it() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    fixture.seed_auth(&account);
    let lease = fixture
        .registry
        .acquire_pending_login_lease(
            PROVIDER_ID,
            &account.id,
            &account.account_incarnation,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    let before = fixture.bytes();
    assert!(matches!(
        fixture.complete(&account),
        Err(Error::AccountAuthorityBusy { .. })
    ));
    assert_eq!(fixture.bytes(), before);
    drop(lease);
    fixture.complete(&account).unwrap();
    let next = fixture.prepare("next");
    fixture.seed_auth(&next);
    let binding = fixture
        .registry
        .selected_binding(PROVIDER_ID)
        .unwrap()
        .unwrap();
    let lease = fixture.registry.acquire_selected_use(&binding).unwrap();
    fixture.complete(&next).unwrap();
    assert_eq!(
        fixture.registry.selected(PROVIDER_ID).unwrap().unwrap().id,
        "next"
    );
    assert!(matches!(
        fixture.registry.begin_delete(PROVIDER_ID, &account.id),
        Err(Error::AccountAuthorityBusy { .. })
    ));
    drop(lease);
    fixture
        .registry
        .begin_delete(PROVIDER_ID, &account.id)
        .unwrap();
}

#[test]
fn malformed_symlink_auth_and_unsafe_home_fail_closed() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    let auth = fixture.auth(&account);
    let before = fixture.bytes();
    for invalid in [
        b"[]".as_slice(),
        b"FAKE-malformed-secret",
        br#""FAKE-secret""#,
    ] {
        fs::write(&auth, invalid).unwrap();
        assert!(fixture.complete(&account).is_err());
        assert_eq!(fixture.bytes(), before);
    }
    fs::remove_file(&auth).unwrap();
    symlink(&fixture.ordinary_auth, &auth).unwrap();
    assert!(fixture.complete(&account).is_err());
    assert_eq!(fixture.bytes(), before);
    fs::remove_file(&auth).unwrap();
    fixture.seed_auth(&account);
    fs::set_permissions(auth.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(fixture.complete(&account).is_err());
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn status_reads_metadata_only_even_with_unusable_auth() {
    let fixture = Fixture::new();
    assert_eq!(execute(&fixture.adapter, Action::Status).unwrap(), "[]\n");
    assert!(!fixture.adapter.resolved_data_dir().unwrap().exists());
    let account = fixture.prepare("work");
    symlink("/nonexistent/FAKE-must-not-open", fixture.auth(&account)).unwrap();
    let before = fixture.bytes();
    let output = execute(&fixture.adapter, Action::Status).unwrap();
    let rows: Vec<StoredAccountMetadata> = serde_json::from_str(&output).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].account_incarnation, account.account_incarnation);
    assert!(!output.contains("FAKE"));
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn foreign_provider_or_auth_material_cannot_complete() {
    for (provider, kind, material) in [
        ("codex", AuthKind::OAuth, StoredAccountMaterial::VendorHome),
        (
            PROVIDER_ID,
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome,
        ),
        (
            PROVIDER_ID,
            AuthKind::OAuth,
            StoredAccountMaterial::CredentialStore,
        ),
    ] {
        let fixture = Fixture::new();
        fsx::create_dir_all_private(&fixture.adapter.resolved_data_dir().unwrap()).unwrap();
        let account = fixture
            .registry
            .begin_add(provider, "work", "work", kind, material)
            .unwrap();
        let before = fixture.bytes();
        assert!(fixture.complete(&account).is_err());
        assert_eq!(fixture.bytes(), before);
    }
}

#[test]
fn unsafe_data_or_metadata_paths_are_rejected_before_registry_reads() {
    let fixture = Fixture::new();
    let data = fixture.adapter.resolved_data_dir().unwrap();
    symlink(fixture.ordinary_auth.parent().unwrap(), &data).unwrap();
    assert!(execute(&fixture.adapter, Action::Status).is_err());
    fs::remove_file(&data).unwrap();
    fsx::create_dir_all_private(&data).unwrap();
    symlink(&fixture.ordinary_auth, fixture.registry.metadata_path()).unwrap();
    assert!(execute(&fixture.adapter, Action::Status).is_err());
    assert_eq!(
        fs::read(&fixture.ordinary_auth).unwrap(),
        b"FAKE-default-home-must-not-be-read-or-copied"
    );
}

#[test]
fn cli_rejects_secret_flags_and_echoes_no_untrusted_diagnostics() {
    let fixture = Fixture::new();
    let data = fixture.adapter.resolved_data_dir().unwrap();
    let prefix = vec!["--data-dir".to_string(), data.to_str().unwrap().to_string()];
    for tail in [
        vec!["prepare", "work", "--token", "FAKE-token"],
        vec!["complete", "work"],
        vec!["prepare", "../bad"],
    ] {
        let mut args = prefix.clone();
        args.extend(tail.into_iter().map(str::to_string));
        assert_eq!(run(&args), Err("invalid arguments; see --help"));
    }
    assert!(!data.exists());
    let account = fixture.prepare("work");
    fs::write(fixture.auth(&account), b"FAKE-malformed-token").unwrap();
    let mut args = prefix;
    args.extend(
        [
            "complete",
            "work",
            "--incarnation",
            &account.account_incarnation,
        ]
        .into_iter()
        .map(str::to_string),
    );
    let error = run(&args).unwrap_err();
    assert!(!error.contains("FAKE"));
    assert!(!error.contains("token"));
}

#[test]
fn completion_preserves_vendor_file_mode_and_rejects_nonregular_or_oversized_auth() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    let auth = fixture.auth(&account);
    let before = fixture.bytes();
    fs::create_dir(&auth).unwrap();
    assert!(fixture.complete(&account).is_err());
    fs::remove_dir(&auth).unwrap();
    fs::write(&auth, vec![b' '; 1024 * 1024 + 1]).unwrap();
    assert!(fixture.complete(&account).is_err());
    assert_eq!(fixture.bytes(), before);
    fixture.seed_auth(&account);
    fs::set_permissions(&auth, fs::Permissions::from_mode(0o644)).unwrap();
    fixture.complete(&account).unwrap();
    assert_eq!(
        fs::metadata(&auth).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(fs::read(&auth).unwrap(), AUTH);
}

fn install_program(path: &std::path::Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn catalog_vendor_holds_the_account_use_lease() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    fixture.seed_auth(&account);
    fixture.complete(&account).unwrap();
    let before = fixture.bytes();
    let started = fixture._root.path().join("started");
    let release = fixture._root.path().join("release");
    let program = fixture._root.path().join("bin/codex");
    install_program(
        &program,
        &format!(
            "#!/bin/sh\n: > '{}'\nwhile [ ! -f '{}' ]; do sleep 0.05; done\nexit 0\n",
            started.display(),
            release.display()
        ),
    );
    let registry =
        crate::account_authority::StoredAccountRegistry::new(fixture.registry.metadata_path());
    let denied = std::thread::scope(|scope| {
        let started = started.clone();
        let release = release.clone();
        let waiter = scope.spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !started.exists() {
                assert!(deadline > std::time::Instant::now(), "vendor did not start");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let denied = registry.begin_delete(PROVIDER_ID, "work");
            fs::write(&release, b"go").unwrap();
            denied
        });
        let _guard = crate::providers::catalog_refresh::override_vendor_program_for_test(program);
        let output = execute(&fixture.adapter, Action::RefreshModels("work")).unwrap();
        assert!(output.contains("model metadata is still unobserved"));
        waiter.join().unwrap()
    });
    assert!(matches!(denied, Err(Error::AccountAuthorityBusy { .. })));
    assert_eq!(fixture.bytes(), before);
    assert_eq!(
        fixture.registry.account(PROVIDER_ID, "work").unwrap().state,
        StoredAccountState::Complete
    );
    fixture.registry.begin_delete(PROVIDER_ID, "work").unwrap();
}

#[test]
fn catalog_with_only_missing_efforts_warns_and_stays_complete() {
    let fixture = Fixture::new();
    let account = fixture.prepare("work");
    fixture.seed_auth(&account);
    fixture.complete(&account).unwrap();
    let program = fixture._root.path().join("bin/codex");
    install_program(
        &program,
        "#!/bin/sh\numask 077\ncat > \"$CODEX_HOME/models_cache.json\" <<'EOF'\n{\"models\":[{\"slug\":\"gpt-a\"},{\"slug\":\"gpt-b\"}]}\nEOF\nexit 0\n",
    );
    let _guard = crate::providers::catalog_refresh::override_vendor_program_for_test(program);
    let output = execute(&fixture.adapter, Action::RefreshModels("work")).unwrap();
    assert!(output.contains("model metadata is still unobserved"));
    assert!(output.contains("refresh-models work"));
    assert!(!output.contains("Observed "));
    let account = fixture.registry.account(PROVIDER_ID, "work").unwrap();
    assert_eq!(account.state, StoredAccountState::Complete);
    assert!(account.is_selected);
    let observation =
        crate::providers::ProviderAdapter::observe_models_for_account(&fixture.adapter, &account)
            .unwrap();
    assert_eq!(
        observation.outcome,
        crate::account_authority::ObservationOutcome::Observed
    );
    let models = observation.content.unwrap().models;
    assert_eq!(models.len(), 2);
    assert!(models.iter().all(|model| model.supported_efforts.is_none()));
}

const OLD_CACHE: &[u8] = br#"{"fetched_at":"2026-11-01T00:00:00Z","client_version":"0.162.0","models":[{"slug":"gpt-6.2-sol","supported_reasoning_levels":["high"]}]}"#;
const NEW_CACHE: &str = r#"{"fetched_at":"2026-12-03T00:00:00Z","client_version":"0.200.0","models":[{"slug":"gpt-6.2-sol","supported_reasoning_levels":["xhigh"]},{"slug":"gpt-6.2-astra","supported_reasoning_levels":["xhigh"]}]}"#;

fn complete_with_cache(fixture: &Fixture) -> PathBuf {
    let account = fixture.prepare("work");
    fixture.seed_auth(&account);
    fixture.complete(&account).unwrap();
    let home = fixture.adapter.managed_oauth_home(&account).unwrap();
    fsx::write_atomic(&home.join("models_cache.json"), OLD_CACHE).unwrap();
    home
}

#[test]
fn managed_catalog_observation_is_read_only_and_retains_cache_metadata() {
    let fixture = Fixture::new();
    let home = complete_with_cache(&fixture);
    let account = fixture.registry.account(PROVIDER_ID, "work").unwrap();
    let before = fixture.bytes();
    let cache = home.join("models_cache.json");
    let modified = fs::metadata(&cache).unwrap().modified().unwrap();
    let observation =
        crate::providers::ProviderAdapter::observe_models_for_account(&fixture.adapter, &account)
            .unwrap();
    let source = observation.content.unwrap().provenance.unwrap();
    assert_eq!(source.fetched_at.as_deref(), Some("2026-11-01T00:00:00Z"));
    assert_eq!(source.client_version.as_deref(), Some("0.162.0"));
    assert_eq!(fs::read(&cache).unwrap(), OLD_CACHE);
    assert_eq!(fs::metadata(cache).unwrap().modified().unwrap(), modified);
    assert!(!home.join("models_cache.json.backup").exists());
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), AUTH);
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn refresh_forces_catalog_only_fetch_and_retains_private_backup() {
    let fixture = Fixture::new();
    let home = complete_with_cache(&fixture);
    let before = fixture.bytes();
    let program = fixture._root.path().join("bin/codex");
    install_program(&program, &format!(
        "#!/bin/sh\n[ \"$1 $2\" = 'debug models' ] || exit 7\n[ ! -e \"$CODEX_HOME/models_cache.json\" ] || exit 8\numask 077\nprintf '%s' '{}' > \"$CODEX_HOME/models_cache.json\"\n",
        NEW_CACHE,
    ));
    let _guard = crate::providers::catalog_refresh::override_vendor_program_for_test(program);
    let output = execute(&fixture.adapter, Action::RefreshModels("work")).unwrap();
    assert!(output.contains("Observed 2 models."));
    assert_eq!(
        fs::read(home.join("models_cache.json")).unwrap(),
        NEW_CACHE.as_bytes()
    );
    assert_eq!(
        fs::read(home.join("models_cache.json.backup")).unwrap(),
        OLD_CACHE
    );
    assert_eq!(
        fs::metadata(home.join("models_cache.json.backup"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(fixture.bytes(), before);
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), AUTH);
}

#[test]
fn failed_or_invalid_refresh_restores_cache_auth_and_registry() {
    for body in [
        "printf broken > \"$CODEX_HOME/models_cache.json\"; exit 9",
        "printf broken > \"$CODEX_HOME/models_cache.json\"; exit 0",
        "printf '%s' '{\"client_version\":\"bad\",\"models\":[{\"slug\":\"gpt-6.2-sol\"}]}' > \"$CODEX_HOME/models_cache.json\"; exit 0",
        "exit 0",
    ] {
        let fixture = Fixture::new();
        let home = complete_with_cache(&fixture);
        fs::set_permissions(
            home.join("models_cache.json"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let before = fixture.bytes();
        let program = fixture._root.path().join("bin/codex");
        install_program(&program, &format!("#!/bin/sh\numask 077\n{body}\n"));
        let _guard = crate::providers::catalog_refresh::override_vendor_program_for_test(program);
        let output = execute(&fixture.adapter, Action::RefreshModels("work")).unwrap();
        assert!(output.contains("model metadata is still unobserved"));
        assert_eq!(fs::read(home.join("models_cache.json")).unwrap(), OLD_CACHE);
        assert_eq!(
            fs::metadata(home.join("models_cache.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert_eq!(
            fs::read(home.join("models_cache.json.backup")).unwrap(),
            OLD_CACHE
        );
        assert_eq!(fs::read(home.join("auth.json")).unwrap(), AUTH);
        assert_eq!(fixture.bytes(), before);
    }
}

#[test]
fn live_run_or_account_use_refuses_before_vendor_and_preserves_cache() {
    let fixture = Fixture::new();
    let home = complete_with_cache(&fixture);
    let data_dir = fixture.adapter.required_data_dir().unwrap();
    let run = crate::account_authority::ModelCatalogLease::for_supervise(&data_dir).unwrap();
    assert!(matches!(
        execute(&fixture.adapter, Action::RefreshModels("work")),
        Err(Error::AccountAuthorityBusy { .. })
    ));
    assert_eq!(fs::read(home.join("models_cache.json")).unwrap(), OLD_CACHE);
    assert!(!home.join("models_cache.json.backup").exists());
    drop(run);
    let (account_use, _) = fixture
        .registry
        .acquire_complete_account_use(PROVIDER_ID, "work")
        .unwrap();
    assert!(matches!(
        execute(&fixture.adapter, Action::RefreshModels("work")),
        Err(Error::AccountAuthorityBusy { .. })
    ));
    assert_eq!(fs::read(home.join("models_cache.json")).unwrap(), OLD_CACHE);
    drop(account_use);
}

#[test]
fn unsafe_cache_or_backup_is_refused_without_modifying_target() {
    for name in ["models_cache.json", "models_cache.json.backup"] {
        let fixture = Fixture::new();
        let home = complete_with_cache(&fixture);
        let path = home.join(name);
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        let target = fixture._root.path().join("external");
        fs::write(&target, OLD_CACHE).unwrap();
        symlink(&target, path).unwrap();
        assert!(execute(&fixture.adapter, Action::RefreshModels("work")).is_err());
        assert_eq!(fs::read(target).unwrap(), OLD_CACHE);
    }
}

#[test]
fn hard_linked_cache_is_refused_before_backup_or_vendor_mutation() {
    let fixture = Fixture::new();
    let home = complete_with_cache(&fixture);
    let external = fixture._root.path().join("external");
    fs::hard_link(home.join("models_cache.json"), &external).unwrap();
    assert!(execute(&fixture.adapter, Action::RefreshModels("work")).is_err());
    assert_eq!(fs::read(external).unwrap(), OLD_CACHE);
    assert!(!home.join("models_cache.json.backup").exists());
}

#[test]
fn missing_vendor_restores_existing_cache_and_preserves_auth() {
    let fixture = Fixture::new();
    let home = complete_with_cache(&fixture);
    let output = execute(&fixture.adapter, Action::RefreshModels("work")).unwrap();
    assert!(output.contains("model metadata is still unobserved"));
    assert_eq!(fs::read(home.join("models_cache.json")).unwrap(), OLD_CACHE);
    assert_eq!(
        fs::read(home.join("models_cache.json.backup")).unwrap(),
        OLD_CACHE
    );
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), AUTH);
}

#[test]
fn vendor_symlink_substitution_rolls_back_without_following_target() {
    let fixture = Fixture::new();
    let home = complete_with_cache(&fixture);
    let target = fixture._root.path().join("external");
    fs::write(&target, b"external remains untouched").unwrap();
    let program = fixture._root.path().join("bin/codex");
    install_program(
        &program,
        &format!(
            "#!/bin/sh\nln -s '{}' \"$CODEX_HOME/models_cache.json\"\nexit 0\n",
            target.display()
        ),
    );
    let _guard = crate::providers::catalog_refresh::override_vendor_program_for_test(program);
    execute(&fixture.adapter, Action::RefreshModels("work")).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"external remains untouched");
    assert!(!fs::symlink_metadata(home.join("models_cache.json"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(home.join("models_cache.json")).unwrap(), OLD_CACHE);
}

#[test]
fn rollback_failure_retains_verified_backup_and_account_state() {
    let fixture = Fixture::new();
    let home = complete_with_cache(&fixture);
    let before = fixture.bytes();
    let program = fixture._root.path().join("bin/codex");
    install_program(
        &program,
        "#!/bin/sh\nmkdir \"$CODEX_HOME/models_cache.json\"\nexit 9\n",
    );
    let _guard = crate::providers::catalog_refresh::override_vendor_program_for_test(program);
    assert!(execute(&fixture.adapter, Action::RefreshModels("work")).is_err());
    assert_eq!(
        fs::read(home.join("models_cache.json.backup")).unwrap(),
        OLD_CACHE
    );
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), AUTH);
    assert_eq!(fixture.bytes(), before);
}
