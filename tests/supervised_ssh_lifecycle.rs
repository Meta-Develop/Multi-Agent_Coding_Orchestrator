#![cfg(target_os = "linux")]
use multi_agent_runtime_system::{
    executor::ExecutorLimits,
    external_agent::executor::{
        lifecycle::{LifecycleSshClient, OperatorTrust},
        *,
    },
    process_runner::ProcessCancellation,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::TempDir;

fn skip_without_host_ownership(name: &str) -> bool {
    multi_agent_runtime_system::containment_probe::skip_if_host_ownership_unavailable(name).unwrap()
}

struct Fixture {
    temp: TempDir,
    trust_path: PathBuf,
    trust: Arc<OperatorTrust>,
    client: LifecycleSshClient,
    target: SshTargetConfig,
    program: PathBuf,
}

fn write(path: &Path, bytes: impl AsRef<[u8]>, mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn copy_candidate_directory(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap();
    fs::set_permissions(target, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_candidate_directory(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).unwrap();
        }
    }
}

impl Fixture {
    fn new(program: &str, loss: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("remote");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let helper = PathBuf::from(env!("CARGO_BIN_EXE_mars"));
        let target: SshTargetConfig = serde_json::from_value(serde_json::json!({
            "host_id":"offline", "endpoint":"offline.invalid", "user":"runner", "port":2222,
            "helper":helper, "root":root,
        }))
        .unwrap();
        let fake = temp.path().join("ssh");
        // All network execution is replaced by the real helper as a local process.
        let script = format!(
            r#"#!/bin/bash
set -eu
printf '%s\n' "$@" >> '{dir}/options'
if [ -e '{dir}/replace-trust-after-validation' ]; then
  printf changed > '{dir}/identity-placeholder'
  printf changed > '{dir}/known-placeholder'
fi
previous=
for value in "$@"; do
  if [ "$previous" = -i ]; then
    [ "$(cat -- "$value")" = 'offline metadata fixture' ]
  fi
  case "$value" in
    UserKnownHostsFile=*) [ "$(cat -- "${{value#UserKnownHostsFile=}}")" = 'offline metadata fixture' ] ;;
  esac
  previous=$value
done
while [ "$1" != -- ]; do shift; done
shift
shift
helper=$1; shift
request=$(mktemp '{dir}/request.XXXXXX')
reply=$(mktemp '{dir}/reply.XXXXXX')
cat > "$request"
if [ -e '{dir}/hold-cleanup' ] && grep -aq '"operation":"cleanup"' "$request"; then
  exit 255
fi
systemd-run --user --scope --quiet -p Delegate=yes "$helper" "$@" < "$request" > "$reply"
if [ -e '{dir}/hold-import-record' ] && grep -aq '"operation":"collect"' "$request"; then
  for record in '{dir}/coordinator/.git/maco/state/supervised-ssh-v1'/*/[0-9]*.json; do
    last=$record
  done
  sequence=${{last##*/}}
  sequence=${{sequence%.json}}
  # This small collection writes started, one chunk, committed, then before_import.
  blocked=$(printf '%s/%020d.json' "${{last%/*}}" "$((10#$sequence + 5))")
  touch -- "$blocked"
  printf '%s' "$blocked" > '{dir}/blocked-import-record'
fi
if grep -aq '"operation":"{loss}"' "$request" && [ ! -e '{dir}/lost' ]; then
  touch '{dir}/lost'
  exit 255
fi
cat "$reply"
"#,
            dir = temp.path().display(),
            loss = loss
        );
        write(&fake, script, 0o700);
        let identity = temp.path().join("identity-placeholder");
        let known = temp.path().join("known-placeholder");
        // Inert fixtures, not keys. The loader snapshots these synthetic bytes.
        write(&identity, "offline metadata fixture", 0o600);
        write(&known, "offline metadata fixture", 0o600);
        let limits = ExecutorLimits {
            max_workspace_entries: 1024,
            max_workspace_bytes: 16 * 1024 * 1024,
            max_file_bytes: 1024 * 1024,
            max_stdout_bytes: 1024 * 1024,
            max_stderr_bytes: 65536,
            max_event_count: 1024,
            max_event_bytes: 1024 * 1024,
            max_request_bytes: 16 * 1024 * 1024,
            max_receipt_bytes: 16 * 1024 * 1024,
            connect_timeout_millis: 1000,
            execution_timeout_millis: 5000,
            cancellation_grace_millis: 500,
            poll_interval_millis: 10,
        };
        let trust_path = temp.path().join("trust.json");
        write(&trust_path, serde_json::to_vec(&serde_json::json!({"version":1,"ssh_binary":fake,"targets":[{
            "target":target,"identity_file":identity,"known_hosts_file":known,"limits":limits
        }]})).unwrap(), 0o600);
        let trust = OperatorTrust::load(&trust_path).unwrap();
        let client = LifecycleSshClient::new(trust.clone(), &trust.targets()[0].1).unwrap();
        let executable = temp.path().join("workload");
        write(
            &executable,
            format!("#!/bin/bash\nset -eu\n{program}\n"),
            0o700,
        );
        Self {
            temp,
            trust_path,
            trust,
            client,
            target,
            program: executable,
        }
    }

    fn payload(&self) -> (InputManifest, LaunchSpec, OutputPolicy) {
        let logical = |s| LogicalPath::new(s).unwrap();
        let manifest = InputManifest::new(vec![
            ManifestEntry::input_file(
                logical("input/workload"),
                ManifestPurpose::Schema,
                fs::read(&self.program).unwrap(),
            )
            .unwrap(),
            ManifestEntry::input_file(
                logical("input/prompt"),
                ManifestPurpose::Prompt,
                b"edit".to_vec(),
            )
            .unwrap(),
            ManifestEntry::input_file(
                logical("workspace/a.txt"),
                ManifestPurpose::WorkspaceInput,
                b"old\n".to_vec(),
            )
            .unwrap(),
            ManifestEntry::output_path(
                logical("output/result"),
                ManifestPurpose::DeclaredOutput,
                1024,
            )
            .unwrap(),
        ])
        .unwrap();
        let launch = LaunchSpec::new(
            TypedArgv::new(vec![
                TypedArg::Literal(BoundedLiteral::new("bash").unwrap()),
                TypedArg::ManifestPath(logical("input/workload")),
                TypedArg::ManifestPath(logical("output/result")),
                TypedArg::FinalStdinMarker,
            ])
            .unwrap(),
            logical("input/prompt"),
            BoundedMillis::new(30_000).unwrap(),
        );
        let outputs = OutputPolicy::new(
            65536,
            8,
            vec![logical("workspace/a.txt")],
            vec![DeclaredOutput::new(logical("output/result"), "application/json", 1024).unwrap()],
            1024,
        )
        .unwrap();
        (manifest, launch, outputs)
    }

    fn executor(&self) -> SupervisedSshExecutor<LifecycleSshClient> {
        SupervisedSshExecutor::configure(
            &ExecutorSelection::ssh(self.target.clone()),
            Some(self.trust.targets()[0].1.clone()),
            |_| Ok(self.client.clone()),
        )
        .unwrap()
    }

    fn binding(&self) -> SupervisedAttemptId {
        SupervisedAttemptId {
            run_id: RunId::new("run").unwrap(),
            assignment_id: AssignmentId::new("assignment").unwrap(),
            attempt: 1.try_into().unwrap(),
            nonce: Nonce::new("nonce").unwrap(),
        }
    }

    fn diagnostics(&self) -> String {
        fs::read_dir(self.temp.path().join("remote"))
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| fs::read_to_string(e.path().join("runner-error.json")).ok())
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn count_requests(&self, operation: &str) -> usize {
        fs::read_dir(self.temp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("request."))
            .filter(|e| {
                fs::read(e.path())
                    .unwrap()
                    .windows(operation.len())
                    .any(|w| w == operation.as_bytes())
            })
            .count()
    }

    fn install_candidate_workload(&self) {
        let bin = self.temp.path().join("remote/bin");
        fs::create_dir(&bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        write(
            &bin.join("i717l-offline"),
            fs::read(&self.program).unwrap(),
            0o700,
        );
    }
}

const COMPLETE: &str = "printf 'new\\n' > a.txt; printf '{\"candidate\":true}' > \"$1\"";

#[test]
fn completion_and_exact_cleanup_over_real_local_helper() {
    if skip_without_host_ownership("completion_and_exact_cleanup_over_real_local_helper") {
        return;
    }
    let f = Fixture::new(COMPLETE, "none");
    let executor = f.executor();
    let (manifest, launch, outputs) = f.payload();
    let mut attempt = executor
        .prepare(
            f.binding(),
            manifest,
            launch,
            outputs,
            ProcessCancellation::new(),
            TerminationPolicy::new(
                BoundedMillis::new(200).unwrap(),
                BoundedMillis::new(200).unwrap(),
            ),
        )
        .unwrap();
    let start = Instant::now();
    let result = loop {
        assert!(start.elapsed() < Duration::from_secs(15));
        if let SupervisedEvent::Collected(Effect::Confirmed(result)) = attempt
            .advance()
            .unwrap_or_else(|e| panic!("{e:?}; {}", f.diagnostics()))
        {
            break result;
        }
    };
    assert!(result.is_candidate_evidence_only());
    assert_eq!(
        result.changed_paths(),
        &[LogicalPath::new("workspace/a.txt").unwrap()]
    );
    assert!(String::from_utf8_lossy(result.patch()).contains("+new"));
    // Simulate the embedding coordinator's durable import barrier, then explicit cleanup.
    write(
        &f.temp.path().join("persisted-patch"),
        result.patch(),
        0o600,
    );
    assert!(
        matches!(SshExecutor::new(f.target.clone(), f.client.clone()).cleanup(CleanupRequest::new(result.identity().clone())).unwrap(), Effect::Confirmed(r) if r.workspace_removed())
    );
    let args = fs::read_to_string(f.temp.path().join("options")).unwrap();
    for option in [
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ForwardAgent=no",
        "RequestTTY=no",
        "ProxyCommand=none",
        "UserKnownHostsFile=",
        "-i\n",
        "-F\n",
    ] {
        assert!(args.contains(option), "missing {option}");
    }
    assert!(args.contains("UserKnownHostsFile=/proc/"));
    assert!(args.contains("-i\n/proc/"));
    assert!(!args.contains("identity-placeholder"));
    assert!(!args.contains("known-placeholder"));
    assert_eq!(f.count_requests("\"operation\":\"launch\""), 1);
}

#[test]
fn confirmed_stage_discard_uses_the_exact_identity_without_inputs() {
    if skip_without_host_ownership("confirmed_stage_discard_uses_the_exact_identity_without_inputs")
    {
        return;
    }
    let f = Fixture::new("exit 0", "discard_confirmed_stage");
    let (manifest, launch, policy) = f.payload();
    let executor = f.executor();
    let mut attempt = executor
        .prepare(
            f.binding(),
            manifest,
            launch,
            policy,
            ProcessCancellation::new(),
            TerminationPolicy::new(
                BoundedMillis::new(200).unwrap(),
                BoundedMillis::new(200).unwrap(),
            ),
        )
        .unwrap();
    let SupervisedEvent::Staged(Effect::Confirmed(staged)) = attempt.advance().unwrap() else {
        panic!("expected confirmed stage");
    };
    let remote = f
        .temp
        .path()
        .join("remote")
        .join(staged.session_id().as_str());
    let discard = ConfirmedStageDiscardRequest {
        target: f.target.clone(),
        stage_key: attempt.stage_request().key().clone(),
        assignment: staged.assignment().clone(),
        session_id: staged.session_id().clone(),
        workspace_id: staged.workspace_id().clone(),
        launch_key: staged.launch_key().clone(),
    };
    assert!(remote.join("files").is_dir());
    assert!(matches!(
        f.client.discard_confirmed_stage(discard.clone()),
        TransportCall::LostResponse { .. }
    ));
    assert!(!remote.join("files").exists());
    assert!(matches!(
        f.client.discard_confirmed_stage(discard),
        TransportCall::Response(receipt) if receipt.workspace_removed
    ));
    assert!(remote.join("discard-stage.json").is_file());
    assert_eq!(f.count_requests("\"operation\":\"stage\""), 1);
    assert_eq!(f.count_requests("\"operation\":\"launch\""), 0);
}

#[test]
fn helper_replays_terminal_scope_rejection_and_cleans_only_the_exact_workspace() {
    if skip_without_host_ownership(
        "helper_replays_terminal_scope_rejection_and_cleans_only_the_exact_workspace",
    ) {
        return;
    }
    let f = Fixture::new("printf 'outside scope\\n' > unrelated.txt", "none");
    let (manifest, launch, policy) = f.payload();
    let executor = f.executor();
    let mut attempt = executor
        .prepare(
            f.binding(),
            manifest,
            launch,
            policy,
            ProcessCancellation::new(),
            TerminationPolicy::new(
                BoundedMillis::new(200).unwrap(),
                BoundedMillis::new(200).unwrap(),
            ),
        )
        .unwrap();
    let start = Instant::now();
    let rejection = loop {
        assert!(start.elapsed() < Duration::from_secs(15));
        match attempt.advance() {
            Err(ExecutorError::TerminalCollectionRejected(receipt)) => break receipt,
            Err(e) => panic!("{e:?}; {}", f.diagnostics()),
            Ok(SupervisedEvent::Collected(_)) => panic!("outside-scope candidate was returned"),
            Ok(_) => {}
        }
    };
    assert!(rejection.patch().bytes().is_empty());
    assert!(rejection.changed_paths().is_empty() && rejection.outputs().is_empty());
    let Err(ExecutorError::TerminalCollectionRejected(replayed)) = attempt.advance() else {
        panic!("expected retained terminal rejection");
    };
    assert_eq!(rejection, replayed);
    let remote = f
        .temp
        .path()
        .join("remote")
        .join(rejection.identity().session_id().as_str());
    let receipt_path = remote.join("collection.json");
    let persisted = fs::read(&receipt_path).unwrap();
    let mut mismatched: serde_json::Value = serde_json::from_slice(&persisted).unwrap();
    mismatched["manifest_digest"] = serde_json::json!("0".repeat(64));
    fs::write(&receipt_path, serde_json::to_vec(&mismatched).unwrap()).unwrap();
    let ssh = SshExecutor::new(f.target.clone(), f.client.clone());
    let cleanup = || ssh.cleanup(CleanupRequest::new(rejection.identity().clone()));
    assert!(matches!(cleanup().unwrap(), Effect::Uncertain(_)));
    assert!(remote.join("files/workspace/unrelated.txt").is_file());

    fs::write(&receipt_path, persisted).unwrap();
    for _ in 0..2 {
        assert!(matches!(cleanup().unwrap(), Effect::Confirmed(r) if r.workspace_removed()));
    }
    assert!(!remote.join("files").exists());
    assert!(remote.join("cleanup.json").is_file());
    assert_eq!(f.count_requests("\"operation\":\"launch\""), 1);
}

#[test]
fn failed_worker_returns_only_declared_journal_and_usage_bytes() {
    if skip_without_host_ownership("failed_worker_returns_only_declared_journal_and_usage_bytes") {
        return;
    }
    let f = Fixture::new(
        r#"
test "$(cat "$2")" = 'bound input'
if (printf changed > "$2") 2>/dev/null; then exit 90; fi
test -z "${OPENAI_API_KEY+x}"
test -z "${SSH_AUTH_SOCK+x}"
test ! -e "$HOME/.codex/auth.json"
printf '\377\000' > "$3"
printf ignored > ../output/undeclared
printf forged > ../output/events
printf '\376\000'
exit 7
"#,
        "none",
    );
    let (manifest, launch, policy) = f.payload();
    let input = LogicalPath::new("input/required").unwrap();
    let journal = LogicalPath::new("output/journals/worker").unwrap();
    let events = LogicalPath::new("output/events").unwrap();
    let mut entries = manifest.entries().to_vec();
    entries.push(
        ManifestEntry::input_file(
            input.clone(),
            ManifestPurpose::ReadOnlyInput,
            b"bound input".to_vec(),
        )
        .unwrap(),
    );
    let mut declared = policy.declared_outputs().to_vec();
    for path in [journal.clone(), events.clone()] {
        entries.push(
            ManifestEntry::output_path(path.clone(), ManifestPurpose::DeclaredOutput, 1024)
                .unwrap(),
        );
        declared.push(DeclaredOutput::new(path, "application/octet-stream", 1024).unwrap());
    }
    let mut args = launch.argv().arguments().to_vec();
    args.pop();
    args.extend([
        TypedArg::ManifestPath(input),
        TypedArg::ManifestPath(journal.clone()),
        TypedArg::FinalStdinMarker,
    ]);
    let launch = LaunchSpec::new(
        TypedArgv::new(args).unwrap(),
        launch.stdin().clone(),
        launch.deadline(),
    );
    let outputs = OutputPolicy::new(
        65536,
        8,
        policy.assignment_scopes().to_vec(),
        declared,
        3072,
    )
    .unwrap();
    let executor = f.executor();
    let mut attempt = executor
        .prepare(
            f.binding(),
            InputManifest::new(entries).unwrap(),
            launch,
            outputs,
            ProcessCancellation::new(),
            TerminationPolicy::new(
                BoundedMillis::new(200).unwrap(),
                BoundedMillis::new(200).unwrap(),
            ),
        )
        .unwrap();
    let start = Instant::now();
    let result = loop {
        assert!(start.elapsed() < Duration::from_secs(15));
        if let SupervisedEvent::Collected(Effect::Confirmed(result)) = attempt
            .advance()
            .unwrap_or_else(|e| panic!("{e:?}; {}", f.diagnostics()))
        {
            break result;
        }
    };
    assert!(result.is_candidate_evidence_only());
    assert_eq!(result.outputs().len(), 2);
    for (path, expected) in [(journal, [0xff, 0]), (events, [0xfe, 0])] {
        let output = result
            .outputs()
            .iter()
            .find(|entry| entry.path() == &path)
            .unwrap();
        assert_eq!(output.bytes(), expected);
    }
    assert_eq!(f.count_requests("\"operation\":\"cleanup\""), 0);
    write(&f.temp.path().join("persisted-journal"), [0xff, 0], 0o600);
    assert!(matches!(
        SshExecutor::new(f.target.clone(), f.client.clone())
            .cleanup(CleanupRequest::new(result.identity().clone())).unwrap(),
        Effect::Confirmed(receipt) if receipt.workspace_removed()
    ));
}

#[test]
fn lost_launch_and_collection_replies_reuse_identity_without_relaunch() {
    if skip_without_host_ownership(
        "lost_launch_and_collection_replies_reuse_identity_without_relaunch",
    ) {
        return;
    }
    for loss in ["launch", "collect"] {
        let f = Fixture::new(COMPLETE, loss);
        let executor = f.executor();
        let (manifest, launch, outputs) = f.payload();
        let mut attempt = executor
            .prepare(
                f.binding(),
                manifest,
                launch,
                outputs,
                ProcessCancellation::new(),
                TerminationPolicy::new(
                    BoundedMillis::new(200).unwrap(),
                    BoundedMillis::new(200).unwrap(),
                ),
            )
            .unwrap();
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(15));
            if matches!(
                attempt
                    .advance()
                    .unwrap_or_else(|e| panic!("{e:?}; {}", f.diagnostics())),
                SupervisedEvent::Collected(Effect::Confirmed(_))
            ) {
                break;
            }
        }
        assert_eq!(f.count_requests("\"operation\":\"launch\""), 1);
        if loss == "launch" {
            assert!(f.count_requests("\"operation\":\"status\"") >= 1);
        }
        if loss == "collect" {
            let requests: Vec<serde_json::Value> = fs::read_dir(f.temp.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with("request."))
                .filter_map(|e| {
                    let bytes = fs::read(e.path()).unwrap();
                    serde_json::from_slice(&bytes[16..]).ok()
                })
                .filter(|v: &serde_json::Value| v["operation"] == "collect")
                .collect();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0], requests[1]);
        }
    }
}

#[test]
fn cancellation_controls_owned_process_and_collects_terminal_evidence() {
    if skip_without_host_ownership(
        "cancellation_controls_owned_process_and_collects_terminal_evidence",
    ) {
        return;
    }
    let f = Fixture::new("touch ../output/ready; sleep 20", "none");
    let executor = f.executor();
    let (manifest, launch, outputs) = f.payload();
    let cancel = ProcessCancellation::new();
    let mut attempt = executor
        .prepare(
            f.binding(),
            manifest,
            launch,
            outputs,
            cancel.clone(),
            TerminationPolicy::new(
                BoundedMillis::new(500).unwrap(),
                BoundedMillis::new(500).unwrap(),
            ),
        )
        .unwrap();
    assert!(matches!(
        attempt
            .advance()
            .unwrap_or_else(|e| panic!("{e:?}; {}", f.diagnostics())),
        SupervisedEvent::Staged(_)
    ));
    assert!(matches!(
        attempt
            .advance()
            .unwrap_or_else(|e| panic!("{e:?}; {}", f.diagnostics())),
        SupervisedEvent::Launched(_)
    ));
    let ready = Instant::now();
    loop {
        let exists = fs::read_dir(f.temp.path().join("remote"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.path().join("files/output/ready").exists());
        if exists {
            break;
        }
        assert!(
            ready.elapsed() < Duration::from_secs(15),
            "{}",
            f.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    cancel.cancel();
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(15));
        if let SupervisedEvent::Collected(Effect::Confirmed(result)) = attempt
            .advance()
            .unwrap_or_else(|e| panic!("{e:?}; {}", f.diagnostics()))
        {
            assert!(result.outputs().is_empty());
            break;
        }
    }
    assert!(f.count_requests("\"operation\":\"control\"") > 0);
    assert_eq!(f.count_requests("\"operation\":\"launch\""), 1);
}

#[test]
fn trust_tamper_permissions_replacement_and_target_mismatch_refuse() {
    if skip_without_host_ownership(
        "trust_tamper_permissions_replacement_and_target_mismatch_refuse",
    ) {
        return;
    }
    use std::os::unix::fs::MetadataExt;

    let f = Fixture::new(COMPLETE, "none");
    let changed_at = || {
        let metadata = fs::metadata(&f.trust_path).unwrap();
        (metadata.ctime(), metadata.ctime_nsec())
    };
    let initial_change = changed_at();
    fs::set_permissions(&f.trust_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(OperatorTrust::load(&f.trust_path).is_err());
    // Both chmods can land in the original filesystem timestamp tick.
    let start = Instant::now();
    loop {
        fs::set_permissions(&f.trust_path, fs::Permissions::from_mode(0o600)).unwrap();
        if changed_at() != initial_change {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(f.trust.validate().is_err());
    let f = Fixture::new(COMPLETE, "none");
    let data = fs::read(&f.trust_path).unwrap();
    let replacement = f.temp.path().join("replacement-trust.json");
    write(&replacement, data, 0o600);
    fs::rename(replacement, &f.trust_path).unwrap();
    assert!(f.trust.validate().is_err());
    let f = Fixture::new(COMPLETE, "none");
    write(
        &f.temp.path().join("identity-placeholder"),
        "replacement",
        0o600,
    );
    assert!(f.trust.validate().is_err());
    let f = Fixture::new(COMPLETE, "none");
    let mut target = f.target.clone();
    target.host_id = HostId::new("different").unwrap();
    assert!(SupervisedSshExecutor::configure(
        &ExecutorSelection::ssh(target),
        Some(f.trust.targets()[0].1.clone()),
        |_| Ok(f.client.clone())
    )
    .is_err());
    assert!(SupervisedSshExecutor::<LifecycleSshClient>::configure(
        &ExecutorSelection::ssh(f.target.clone()),
        None,
        |_| panic!("plan data must not install transport")
    )
    .is_err());
    assert!(SupervisedSshExecutor::<LifecycleSshClient>::configure(
        &ExecutorSelection::default(),
        Some(f.trust.targets()[0].1.clone()),
        |_| panic!("local must not construct SSH")
    )
    .is_err());
}

#[test]
fn cli_configured_dispatch_persists_candidate_and_keeps_native_gate() {
    if skip_without_host_ownership(
        "cli_configured_dispatch_persists_candidate_and_keeps_native_gate",
    ) {
        return;
    }
    cli_dispatch_case(false);
}

#[test]
fn cli_requires_canonical_candidate_before_cleanup() {
    if skip_without_host_ownership("cli_requires_canonical_candidate_before_cleanup") {
        return;
    }
    cli_candidate_recovery(CandidateRecovery::BeforeCleanup);
}

#[test]
fn cli_refuses_new_environment_requirement_on_candidate_resume() {
    if skip_without_host_ownership("cli_refuses_new_environment_requirement_on_candidate_resume") {
        return;
    }
    cli_candidate_recovery(CandidateRecovery::EnvironmentBeforeImportRecord);
}

#[test]
fn cli_revalidates_canonical_candidate_before_import_is_durable() {
    if skip_without_host_ownership("cli_revalidates_canonical_candidate_before_import_is_durable") {
        return;
    }
    cli_candidate_recovery(CandidateRecovery::CanonicalBeforeImportRecord);
}

#[test]
fn cli_refuses_damaged_canonical_candidate_despite_valid_scratch_copy() {
    if skip_without_host_ownership(
        "cli_refuses_damaged_canonical_candidate_despite_valid_scratch_copy",
    ) {
        return;
    }
    cli_candidate_recovery(CandidateRecovery::CoexistingBeforeImportRecord);
}

#[derive(Clone, Copy)]
enum CandidateRecovery {
    BeforeCleanup,
    EnvironmentBeforeImportRecord,
    CanonicalBeforeImportRecord,
    CoexistingBeforeImportRecord,
}

fn cli_candidate_recovery(recovery: CandidateRecovery) {
    use multi_agent_runtime_system::{
        external_agent::{EnvironmentNetworkAccess, EnvironmentRequirement, ExternalAgentCommand},
        process_runner::WorkspaceAccess,
        runtime_adapter::WritableLaunchTarget,
        supervise::{remote_cli::operator_ssh_hosts, remote_execution::SshDispatchIdentity},
    };
    let interrupt_import = !matches!(recovery, CandidateRecovery::BeforeCleanup);
    let f = Fixture::new(
        r#"
test "$#" -eq 5
test "$1" = exec
test "$2" = --json
test "$3" = --output-last-message
test "$5" = -
printf 'new\n' > a.txt
printf '#!/bin/sh\nexit 0\n' > executable.sh
chmod 700 executable.sh
printf '{"candidate":true}' > "$4"
"#,
        "none",
    );
    f.install_candidate_workload();
    let repo_path = f.temp.path().join("coordinator");
    let repo = init_candidate_repo(&repo_path);
    let prompt = f.temp.path().join("prompt");
    write(&prompt, "edit a.txt", 0o600);
    let capture = f.temp.path().join("capture");
    let scratch_root = capture.join("ssh-candidates");
    fs::create_dir_all(&scratch_root).unwrap();
    fs::set_permissions(&scratch_root, fs::Permissions::from_mode(0o700)).unwrap();
    let seed_command = ExternalAgentCommand::codex(
        "i717l-offline",
        &repo_path,
        prompt,
        capture.join("events"),
        f.temp.path().join("result"),
        Duration::from_secs(30),
    );
    let primary_command = seed_command
        .clone()
        .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    let read_only_command = seed_command
        .clone()
        .with_workspace_access(WorkspaceAccess::ReadOnly);
    let environment_command =
        seed_command
            .clone()
            .with_environment_requirement(EnvironmentRequirement::network(
                EnvironmentNetworkAccess::Disabled,
            ));
    let hosts = operator_ssh_hosts(&f.trust_path).unwrap();
    let dispatch = |run_id: &str, command: &ExternalAgentCommand| {
        let error = hosts[0]
            .dispatch(
                &repo_path,
                SshDispatchIdentity {
                    run_id: run_id.into(),
                    assignment_id: "candidate".into(),
                    worker_id: None,
                    attempt: 1.try_into().unwrap(),
                },
                &[PathBuf::from("a.txt"), PathBuf::from("executable.sh")],
                command,
                &ProcessCancellation::new(),
            )
            .unwrap_err();
        format!("{error:#}")
    };
    for (run_id, command) in [
        ("new-primary", &primary_command),
        ("new-environment", &environment_command),
        ("new-read-only", &read_only_command),
    ] {
        let error = dispatch(run_id, command);
        assert!(
            error.contains("requires a Codex candidate command"),
            "{error}"
        );
    }
    assert_eq!(f.count_requests("\"operation\":\"stage\""), 0);
    assert!(!f.temp.path().join("options").exists());

    let run_id = "candidate-recovery";
    let hold = f.temp.path().join(if interrupt_import {
        "hold-import-record"
    } else {
        "hold-cleanup"
    });
    write(&hold, "", 0o600);
    let error = dispatch(run_id, &seed_command);
    if interrupt_import {
        let blocked = fs::read_to_string(f.temp.path().join("blocked-import-record")).unwrap();
        assert!(error.contains(&blocked), "{error}");
        fs::remove_file(blocked).unwrap();
    } else {
        assert!(error.contains("terminal cleanup uncertain"), "{error}");
    }
    assert!(ssh_journal_has_phase(repo.path(), "collection_committed"));
    assert!(ssh_journal_has_phase(repo.path(), "before_import"));
    assert_eq!(
        ssh_journal_has_phase(repo.path(), "candidate_imported"),
        !interrupt_import
    );
    assert!(!ssh_journal_has_phase(repo.path(), "cleanup_receipt"));
    let remote = fs::read_dir(f.temp.path().join("remote"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.join("files").is_dir())
        .unwrap();
    let imported = fs::read_dir(repo.path().join("maco/ssh-candidates"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .find(|entry| entry.file_type().unwrap().is_dir())
        .unwrap();
    fs::remove_file(hold).unwrap();
    let previous_cleanup_requests = if interrupt_import { 0 } else { 1 };
    let previous_collect_requests = f.count_requests("\"operation\":\"collect\"");
    let resume = || dispatch(run_id, &seed_command);
    let assert_remote_held = || {
        assert_eq!(
            ssh_journal_has_phase(repo.path(), "candidate_imported"),
            !interrupt_import
        );
        assert!(!ssh_journal_has_phase(repo.path(), "candidate_rejected"));
        assert!(!ssh_journal_has_phase(repo.path(), "cleanup_receipt"));
        assert_eq!(
            f.count_requests("\"operation\":\"cleanup\""),
            previous_cleanup_requests
        );
        assert!(remote.join("files").is_dir());
    };
    let candidate = imported.path();
    let scratch_candidate = scratch_root.join(imported.file_name());
    if matches!(recovery, CandidateRecovery::CanonicalBeforeImportRecord) {
        fs::remove_dir(&scratch_root).unwrap();
        std::os::unix::fs::symlink(capture.join("missing"), &scratch_root).unwrap();
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755)).unwrap();
        let error = resume();
        assert!(error.contains("expected 0700, observed 0755"), "{error}");
        assert_remote_held();
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).unwrap();
    } else {
        copy_candidate_directory(&candidate, &scratch_candidate);
        if matches!(recovery, CandidateRecovery::EnvironmentBeforeImportRecord) {
            let error = dispatch(run_id, &environment_command);
            assert!(
                error.contains("requires a Codex candidate command"),
                "{error}"
            );
            assert_remote_held();
        }
        if matches!(recovery, CandidateRecovery::BeforeCleanup) {
            let held = capture.join("held-candidate");
            fs::rename(&candidate, &held).unwrap();
            let error = resume();
            assert!(
                error.contains("persisted candidate revalidation refused"),
                "{error}"
            );
            assert!(!candidate.exists());
            assert_remote_held();

            fs::create_dir(&candidate).unwrap();
            fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).unwrap();
            write(&candidate.join("candidate.json"), b"{}", 0o600);
            let error = resume();
            assert!(
                error.contains("persisted candidate revalidation refused"),
                "{error}"
            );
            assert_remote_held();
            fs::remove_file(candidate.join("candidate.json")).unwrap();
            fs::remove_dir(&candidate).unwrap();
            fs::rename(held, &candidate).unwrap();
        }
        if matches!(recovery, CandidateRecovery::CoexistingBeforeImportRecord) {
            let receipt = fs::read(candidate.join("candidate.json")).unwrap();
            let config = candidate.join(".git/config");
            let original_config = fs::read(&config).unwrap();
            fs::write(candidate.join("workspace/a.txt"), b"tampered\n").unwrap();
            git2::Config::open(&config)
                .unwrap()
                .set_str("core.worktree", scratch_candidate.to_str().unwrap())
                .unwrap();
            let error = resume();
            assert!(
                error.contains("SSH candidate Git paths differ from the candidate directory"),
                "{error}"
            );
            assert_eq!(fs::read(candidate.join("candidate.json")).unwrap(), receipt);
            assert_remote_held();
            fs::write(config, original_config).unwrap();
            fs::write(candidate.join("workspace/a.txt"), b"new\n").unwrap();
        }
    }
    let receipt_path = candidate.join("candidate.json");
    let receipt = fs::read(&receipt_path).unwrap();
    let file = candidate.join("workspace/a.txt");
    let candidate_repo = git2::Repository::open(&candidate).unwrap();
    let mut index = candidate_repo.index().unwrap();
    let tracked_path = Path::new("workspace/a.txt");
    let mut entry = index.get_path(tracked_path, 0).unwrap();
    entry.flags |= (git2::IndexEntryFlag::VALID | git2::IndexEntryFlag::EXTENDED).bits();
    entry.flags_extended |= git2::IndexEntryExtendedFlag::SKIP_WORKTREE.bits();
    index.add(&entry).unwrap();
    index.write().unwrap();
    index.read(true).unwrap();
    let entry = index.get_path(tracked_path, 0).unwrap();
    assert!(git2::IndexEntryFlag::from_bits_retain(entry.flags).is_valid());
    assert!(
        git2::IndexEntryExtendedFlag::from_bits_retain(entry.flags_extended).is_skip_worktree()
    );

    fs::write(&file, "bad\n").unwrap();
    let error = resume();
    assert!(
        error.contains("persisted candidate revalidation refused")
            && error.contains("candidate worktree drifted"),
        "{error}"
    );
    assert_eq!(fs::read(&file).unwrap(), b"bad\n");
    assert_remote_held();

    write(&file, "new\n", 0o610);
    let error = resume();
    assert!(
        error.contains("persisted candidate revalidation refused")
            && error.contains("candidate executable mode drifted"),
        "{error}"
    );
    assert_remote_held();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();

    let executable = candidate.join("workspace/executable.sh");
    let executable_entry = index
        .get_path(Path::new("workspace/executable.sh"), 0)
        .unwrap();
    assert_eq!(executable_entry.mode, 0o100755);
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o610)).unwrap();
    let error = resume();
    assert!(
        error.contains("persisted candidate revalidation refused")
            && error.contains("candidate executable mode drifted"),
        "{error}"
    );
    assert_remote_held();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

    if matches!(recovery, CandidateRecovery::CanonicalBeforeImportRecord) {
        // The interrupted import can be rebuilt from the committed collection.
        // Leave the dangling scratch root in place throughout the retry.
        fs::rename(&candidate, capture.join("held-candidate")).unwrap();
    }
    let error = resume();
    assert!(
        error.contains("remote workspace removed; native acceptance refused"),
        "{error}"
    );
    for phase in ["candidate_imported", "candidate_held", "cleanup_receipt"] {
        assert!(ssh_journal_has_phase(repo.path(), phase), "missing {phase}");
    }
    assert!(!ssh_journal_has_phase(repo.path(), "candidate_recaptured"));
    assert_eq!(f.count_requests("\"operation\":\"stage\""), 1);
    assert_eq!(f.count_requests("\"operation\":\"launch\""), 1);
    assert_eq!(
        f.count_requests("\"operation\":\"collect\""),
        previous_collect_requests
    );
    assert_eq!(
        f.count_requests("\"operation\":\"cleanup\""),
        previous_cleanup_requests + 1
    );
    assert!(remote.join("cleanup.json").is_file());
    assert!(!remote.join("files").exists());
    assert_eq!(fs::read(&file).unwrap(), b"new\n");
    assert_eq!(fs::read(receipt_path).unwrap(), receipt);
    if matches!(recovery, CandidateRecovery::CanonicalBeforeImportRecord) {
        assert_eq!(
            fs::read_link(&scratch_root).unwrap(),
            capture.join("missing")
        );
    } else {
        assert_eq!(
            fs::read(scratch_candidate.join("workspace/a.txt")).unwrap(),
            b"new\n"
        );
        assert_eq!(
            fs::read(scratch_candidate.join("candidate.json")).unwrap(),
            receipt
        );
    }
    assert_eq!(fs::read(repo_path.join("a.txt")).unwrap(), b"old\n");
}

#[test]
fn dispatch_rejects_tampered_trust_document_before_repository_state() {
    use multi_agent_runtime_system::{
        external_agent::ExternalAgentCommand,
        supervise::{remote_cli::operator_ssh_hosts, remote_execution::SshDispatchIdentity},
    };
    let f = Fixture::new("exit 99", "none");
    let hosts = operator_ssh_hosts(&f.trust_path).unwrap();
    let missing_repo = f.temp.path().join("missing-repository");
    let non_repo = f.temp.path().join("non-repository");
    fs::create_dir(&non_repo).unwrap();
    let repo_path = f.temp.path().join("coordinator");
    let repo = init_candidate_repo(&repo_path);
    fs::write(&f.trust_path, b"{}").unwrap();

    for path in [&missing_repo, &non_repo, &repo_path] {
        let command = ExternalAgentCommand::codex(
            "i717l-offline",
            path,
            f.temp.path().join("prompt"),
            f.temp.path().join("events"),
            f.temp.path().join("result"),
            Duration::from_secs(30),
        );
        let error = hosts[0]
            .dispatch(
                path,
                SshDispatchIdentity {
                    run_id: "tampered-trust".into(),
                    assignment_id: "candidate".into(),
                    worker_id: None,
                    attempt: 1.try_into().unwrap(),
                },
                &[PathBuf::from("a.txt")],
                &command,
                &ProcessCancellation::new(),
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("operator SSH trust changed; reload required"),
            "{error:#}"
        );
    }
    assert!(!missing_repo.exists());
    assert_eq!(fs::read_dir(non_repo).unwrap().count(), 0);
    assert!(!repo.commondir().join("maco").exists());
    assert!(!f.temp.path().join("options").exists());
}

#[test]
fn review_absent_delegation_is_actionable_and_retryable() {
    if skip_without_host_ownership("review_absent_delegation_is_actionable_and_retryable") {
        return;
    }
    if std::env::var_os("MARS_I717L_DELEGATION_PROBE").is_none() {
        let status = std::process::Command::new("systemd-run")
            .args(["--user", "--scope", "--quiet", "-p", "Delegate=no"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "review_absent_delegation_is_actionable_and_retryable",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("MARS_I717L_DELEGATION_PROBE", "1")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "isolated delegation regression failed: {status}"
        );
        return;
    }
    cli_dispatch_case(true);
}

fn init_candidate_repo(repo_path: &Path) -> git2::Repository {
    let repo = git2::Repository::init(repo_path).unwrap();
    let mut local = git2::Config::open(&repo.commondir().join("config")).unwrap();
    local.set_str("user.name", "test").unwrap();
    local.set_str("user.email", "test@invalid").unwrap();
    write(&repo_path.join("a.txt"), "old\n", 0o600);
    let mut index = repo.index().unwrap();
    index.add_path(Path::new("a.txt")).unwrap();
    index.write().unwrap();
    let tree_id = index.write_tree().unwrap();
    let signature = git2::Signature::now("test", "test@invalid").unwrap();
    repo.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "base",
        &repo.find_tree(tree_id).unwrap(),
        &[],
    )
    .unwrap();
    repo
}

fn cli_dispatch_case(deny_delegation: bool) {
    use multi_agent_runtime_system::{
        external_agent::ExternalAgentCommand,
        runtime_adapter::{RuntimeAdapterConfig, RuntimeId},
        supervise::{remote_cli::operator_ssh_hosts, remote_execution::SshDispatchIdentity},
    };
    let f = Fixture::new(
        r#"
result=
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output-last-message ]; then shift; result=$1; fi
  shift
done
test -r ../input/schemas/worker-report.schema.json
printf 'new\n' > a.txt
printf '{"candidate":true}' > "$result"
"#,
        "none",
    );
    f.install_candidate_workload();
    let repo_path = f.temp.path().join("coordinator");
    let repo = init_candidate_repo(&repo_path);
    let prompt = f.temp.path().join("prompt");
    write(&prompt, "edit a.txt", 0o600);
    let capture = f.temp.path().join("capture");
    fs::create_dir(&capture).unwrap();
    fs::set_permissions(&capture, fs::Permissions::from_mode(0o700)).unwrap();
    let schema = f.temp.path().join("worker-report.schema.json");
    let output_schema = f.temp.path().join("worker-report.codex-output.schema.json");
    write(&schema, "{}", 0o600);
    write(&output_schema, "{}", 0o600);
    let journal_path = f.temp.path().join("worker-journal.jsonl");
    write(&journal_path, "coordinator journal fixture\n", 0o600);
    let mut command = ExternalAgentCommand::codex(
        "i717l-offline",
        &repo_path,
        prompt,
        capture.join("events"),
        f.temp.path().join("result"),
        Duration::from_secs(30),
    )
    .with_read_only_input_file(schema)
    .with_worker_journal_artifact("candidate", f.temp.path(), &journal_path);
    command.output_schema = Some(output_schema);
    command.runtime_adapter = Some(RuntimeAdapterConfig {
        binary: Some(command.program.clone()),
        ..RuntimeAdapterConfig::defaults(RuntimeId::Codex)
    });
    let hosts = operator_ssh_hosts(&f.trust_path).unwrap();
    if deny_delegation {
        // Change only this disposable subprocess scope, never the shared lane.
        struct RestorePermissions(PathBuf, fs::Permissions);
        impl Drop for RestorePermissions {
            fn drop(&mut self) {
                fs::set_permissions(&self.0, self.1.clone()).unwrap();
            }
        }
        let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
        let relative = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .unwrap();
        let cgroup = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
        let restore =
            RestorePermissions(cgroup.clone(), fs::metadata(&cgroup).unwrap().permissions());
        fs::set_permissions(&cgroup, fs::Permissions::from_mode(0o555)).unwrap();
        let (manifest, launch, policy) = f.payload();
        let stage = StageRequest::new(
            AssignmentIdentity::new(
                f.target.host_id.clone(),
                RunId::new("local-refusal").unwrap(),
                AssignmentId::new("local-refusal").unwrap(),
                Nonce::new("local-refusal").unwrap(),
            ),
            manifest,
            launch,
            policy,
        )
        .unwrap();
        let direct = f.client.stage(StageTransportRequest {
            target: f.target.clone(),
            stage,
        });
        assert!(
            matches!(direct, TransportCall::NotStarted(_)),
            "pre-spawn refusal must prove no effect: {direct:?}"
        );
        let error = hosts[0]
            .dispatch(
                &repo_path,
                SshDispatchIdentity {
                    run_id: "candidate-run".into(),
                    assignment_id: "candidate".into(),
                    worker_id: None,
                    attempt: 1.try_into().unwrap(),
                },
                &[PathBuf::from("a.txt")],
                &command,
                &ProcessCancellation::new(),
            )
            .unwrap_err();
        drop(restore);
        let detail = format!("{error:#}");
        assert!(
            detail.contains("delegated local cgroup") && detail.contains("Delegate=yes"),
            "operator-visible error must name the remedy: {detail}"
        );
        assert_eq!(f.count_requests("\"operation\":\"stage\""), 0);
        assert!(
            !f.temp.path().join("options").exists(),
            "no SSH process may start"
        );
        let journal = repo.path().join("maco/state/supervised-ssh-v1");
        if journal.exists() {
            for dir in fs::read_dir(journal)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.path().is_dir())
            {
                for file in fs::read_dir(dir.path()).unwrap().filter_map(Result::ok) {
                    if !file.file_name().to_string_lossy().starts_with('.') {
                        panic!(
                            "local prerequisite failure recorded stage intent: {:?}",
                            file.file_name()
                        );
                    }
                }
            }
        }
    }
    let error = hosts[0]
        .dispatch(
            &repo_path,
            SshDispatchIdentity {
                run_id: "candidate-run".into(),
                assignment_id: "candidate".into(),
                worker_id: None,
                attempt: 1.try_into().unwrap(),
            },
            &[PathBuf::from("a.txt")],
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("native acceptance refused"),
        "{error:#}"
    );
    assert_eq!(f.count_requests("\"operation\":\"launch\""), 1);
    assert_eq!(f.count_requests("\"operation\":\"cleanup\""), 1);
    fs::remove_dir_all(&capture).unwrap();
    assert_eq!(fs::read(repo_path.join("a.txt")).unwrap(), b"old\n");
    assert_eq!(
        fs::read(&journal_path).unwrap(),
        b"coordinator journal fixture\n"
    );
    let candidates = repo.path().join("maco/ssh-candidates");
    let imports = fs::read_dir(&candidates)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .collect::<Vec<_>>();
    assert_eq!(imports.len(), 1);
    let imported = imports[0].path();
    assert_eq!(
        fs::read(imported.join("workspace/a.txt")).unwrap(),
        b"new\n"
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(imported.join("candidate.json")).unwrap()).unwrap();
    assert_eq!(receipt["peer_id"], "offline");
    assert_eq!(
        receipt["collection_key"],
        imports[0].file_name().to_str().unwrap()
    );
    assert!(!receipt.to_string().contains("offline.invalid"));
    for private in [&repo.path().join("maco"), &candidates, &imported] {
        assert_eq!(
            fs::metadata(private).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    for session in fs::read_dir(f.temp.path().join("remote"))
        .unwrap()
        .filter_map(Result::ok)
    {
        if session.path().join("cleanup.json").exists() {
            assert!(!session.path().join("files").exists());
        }
    }
    // The identical attempt resumes its persisted candidate without relaunch or
    // another cleanup. No native runtime flags are manufactured on reentry.
    let retry = || {
        hosts[0]
            .dispatch(
                &repo_path,
                SshDispatchIdentity {
                    run_id: "candidate-run".into(),
                    assignment_id: "candidate".into(),
                    worker_id: None,
                    attempt: 1.try_into().unwrap(),
                },
                &[PathBuf::from("a.txt")],
                &command,
                &ProcessCancellation::new(),
            )
            .unwrap_err()
    };
    assert!(format!("{:#}", retry()).contains("native acceptance refused"));

    // A durable current-format import requires the candidate in canonical storage.
    let scratch = capture.join("ssh-candidates");
    fs::create_dir_all(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    let scratch_candidate = scratch.join(imports[0].file_name());
    fs::rename(&imported, &scratch_candidate).unwrap();
    let error = format!("{:#}", retry());
    assert!(
        error.contains("persisted candidate revalidation refused"),
        "{error}"
    );
    assert!(scratch_candidate.is_dir());
    assert!(!imported.exists());
    fs::rename(scratch_candidate, &imported).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o755)).unwrap();
    let error = format!("{:#}", retry());
    assert!(error.contains("native acceptance refused"), "{error}");
    assert!(
        error.contains("remote candidate bytes cannot create native runtime evidence"),
        "{error}"
    );
    assert!(imported.is_dir());
    assert_eq!(f.count_requests("\"operation\":\"launch\""), 1);
    assert_eq!(f.count_requests("\"operation\":\"cleanup\""), 1);
    assert!(
        ssh_journal_has_phase(repo.path(), "collection_committed"),
        "candidate must be durable before native acceptance refusal"
    );
    assert!(!ssh_journal_has_phase(repo.path(), "candidate_recaptured"));
}

fn ssh_journal_has_phase(git_dir: &Path, phase: &str) -> bool {
    let journal = git_dir.join("maco/state/supervised-ssh-v1");
    for dir in fs::read_dir(journal)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
    {
        for file in fs::read_dir(dir.path()).unwrap().filter_map(Result::ok) {
            if file.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(file.path()).unwrap()).unwrap();
            if value["phase"] == phase {
                return true;
            }
        }
    }
    false
}

#[test]
fn review_binary_same_second_rewrite_must_revoke_trust() {
    if skip_without_host_ownership("review_binary_same_second_rewrite_must_revoke_trust") {
        return;
    }
    use std::os::unix::fs::MetadataExt;
    let mut observed = false;
    for _ in 0..5 {
        let f = Fixture::new(COMPLETE, "none");
        let binary = f.temp.path().join("ssh");
        let before = fs::metadata(&binary).unwrap();
        let old = fs::read_to_string(&binary).unwrap();
        let changed = old.replacen("set -eu", "set +eu", 1);
        assert_ne!(old, changed);
        assert_eq!(old.len(), changed.len());
        fs::write(&binary, changed).unwrap();
        let after = fs::metadata(&binary).unwrap();
        if before.mtime() != after.mtime() || before.ctime() != after.ctime() {
            continue;
        }
        observed = true;
        assert!(
            f.trust.validate().is_err(),
            "same-second rewrite accepted: before ns {} / {}, after ns {} / {}",
            before.mtime_nsec(),
            before.ctime_nsec(),
            after.mtime_nsec(),
            after.ctime_nsec()
        );
        break;
    }
    assert!(observed, "could not schedule a same-second rewrite");
}

#[test]
fn review_ssh_binary_symlink_ancestor_must_refuse() {
    if skip_without_host_ownership("review_ssh_binary_symlink_ancestor_must_refuse") {
        return;
    }
    let f = Fixture::new(COMPLETE, "none");
    let real = f.temp.path().join("real-bin");
    fs::create_dir(&real).unwrap();
    fs::copy(f.temp.path().join("ssh"), real.join("ssh")).unwrap();
    let alias = f.temp.path().join("alias-bin");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&f.trust_path).unwrap()).unwrap();
    document["ssh_binary"] = serde_json::json!(alias.join("ssh"));
    write(&f.trust_path, serde_json::to_vec(&document).unwrap(), 0o600);
    assert!(
        OperatorTrust::load(&f.trust_path).is_err(),
        "SSH binary symlink ancestor accepted"
    );
}

fn review_pipe_probe(script: &str) -> Duration {
    pipe_probe(script, false)
}

fn pipe_probe(script: &str, large_input: bool) -> Duration {
    // A loaded runner can stop the fake ssh at the 200 ms deadline before it records its
    // descendant; such an attempt did not exercise the escaped pipe owner (#1046).
    for _ in 0..3 {
        if let Some(elapsed) = pipe_probe_attempt(script, large_input) {
            return elapsed;
        }
    }
    panic!("the pipe-holding descendant did not start in 3 attempts");
}

fn pipe_probe_attempt(script: &str, large_input: bool) -> Option<Duration> {
    let f = Fixture::new(COMPLETE, "none");
    let descendant = f.temp.path().join("descendant.pid");
    let script = script.replace(
        "sleep 2 &",
        &format!("sleep 2 &\nprintf '%s' \"$!\" > '{}'", descendant.display()),
    );
    write(&f.temp.path().join("ssh"), script, 0o700);
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&f.trust_path).unwrap()).unwrap();
    document["targets"][0]["limits"]["execution_timeout_millis"] = serde_json::json!(200);
    document["targets"][0]["limits"]["connect_timeout_millis"] = serde_json::json!(100);
    write(&f.trust_path, serde_json::to_vec(&document).unwrap(), 0o600);
    let trust = OperatorTrust::load(&f.trust_path).unwrap();
    let client = LifecycleSshClient::new(trust.clone(), &trust.targets()[0].1).unwrap();
    let (manifest, launch, outputs) = f.payload();
    let manifest = if large_input {
        InputManifest::new(
            manifest
                .entries()
                .iter()
                .map(|entry| {
                    if entry.purpose() == ManifestPurpose::Prompt {
                        ManifestEntry::input_file(
                            entry.path().clone(),
                            entry.purpose(),
                            vec![0; 64 * 1024],
                        )
                        .unwrap()
                    } else {
                        entry.clone()
                    }
                })
                .collect(),
        )
        .unwrap()
    } else {
        manifest
    };
    let stage = StageRequest::new(
        AssignmentIdentity::new(
            f.target.host_id.clone(),
            RunId::new("probe").unwrap(),
            AssignmentId::new("probe").unwrap(),
            Nonce::new("probe").unwrap(),
        ),
        manifest,
        launch,
        outputs,
    )
    .unwrap();
    let start = Instant::now();
    let result = client.stage(StageTransportRequest {
        target: f.target.clone(),
        stage,
    });
    assert!(matches!(result, TransportCall::LostResponse { .. }));
    let elapsed = start.elapsed();
    let Ok(pid) = fs::read_to_string(descendant) else {
        return None;
    };
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        assert_eq!(
            stat.rsplit_once(')').unwrap().1.split_whitespace().next(),
            Some("Z"),
            "pipe-holding descendant survived transport cleanup"
        );
    }
    Some(elapsed)
}

#[test]
fn review_transport_exit_must_not_disable_pipe_deadline() {
    if skip_without_host_ownership("review_transport_exit_must_not_disable_pipe_deadline") {
        return;
    }
    let elapsed = review_pipe_probe("#!/bin/bash\ncat >/dev/null\nsleep 2 &\nexit 0\n");
    assert!(
        elapsed < Duration::from_secs(1),
        "200 ms deadline took {elapsed:?} after transport exit"
    );
}

#[test]
fn review_transport_kill_must_not_block_on_escaped_pipe_owner() {
    if skip_without_host_ownership("review_transport_kill_must_not_block_on_escaped_pipe_owner") {
        return;
    }
    let elapsed = review_pipe_probe("#!/bin/bash\ncat >/dev/null\nsetsid sleep 2 &\nsleep 5\n");
    assert!(
        elapsed < Duration::from_secs(1),
        "200 ms deadline took {elapsed:?} after transport kill"
    );
}

#[test]
fn review_trust_must_reject_openssh_environment_expansion_paths() {
    if skip_without_host_ownership("review_trust_must_reject_openssh_environment_expansion_paths") {
        return;
    }
    let mut accepted = Vec::new();
    for field in ["identity_file", "known_hosts_file"] {
        for token in ["${REVIEW_VARIABLE}", "%h", "~"] {
            let f = Fixture::new(COMPLETE, "none");
            let literal = f.temp.path().join(format!("{token}-placeholder"));
            write(&literal, "inert metadata fixture", 0o600);
            let mut document: serde_json::Value =
                serde_json::from_slice(&fs::read(&f.trust_path).unwrap()).unwrap();
            document["targets"][0][field] = serde_json::json!(literal);
            write(&f.trust_path, serde_json::to_vec(&document).unwrap(), 0o600);
            if OperatorTrust::load(&f.trust_path).is_ok() {
                accepted.push(format!("{field}: {token}"));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "OpenSSH environment expansion accepted in {accepted:?}"
    );
}

#[test]
fn blocked_stdin_and_escaped_pipe_owner_share_one_deadline() {
    if skip_without_host_ownership("blocked_stdin_and_escaped_pipe_owner_share_one_deadline") {
        return;
    }
    let elapsed = pipe_probe("#!/bin/bash\nsetsid sleep 2 &\nexit 0\n", true);
    assert!(
        elapsed < Duration::from_secs(1),
        "blocked stdin exceeded the single deadline: {elapsed:?}"
    );
}

#[test]
fn consumer_reads_validated_trust_bytes_after_source_replacement() {
    if skip_without_host_ownership("consumer_reads_validated_trust_bytes_after_source_replacement")
    {
        return;
    }
    let f = Fixture::new(COMPLETE, "none");
    write(
        &f.temp.path().join("replace-trust-after-validation"),
        b"",
        0o600,
    );
    let (manifest, launch, policy) = f.payload();
    let stage = StageRequest::new(
        AssignmentIdentity::new(
            f.target.host_id.clone(),
            RunId::new("snapshot").unwrap(),
            AssignmentId::new("snapshot").unwrap(),
            Nonce::new("snapshot").unwrap(),
        ),
        manifest,
        launch,
        policy,
    )
    .unwrap();
    assert!(
        matches!(
            f.client.stage(StageTransportRequest {
                target: f.target.clone(),
                stage
            }),
            TransportCall::Response(_)
        ),
        "consumer must read the original snapshots"
    );
    assert_eq!(
        fs::read(f.temp.path().join("identity-placeholder")).unwrap(),
        b"changed"
    );
    assert_eq!(
        fs::read(f.temp.path().join("known-placeholder")).unwrap(),
        b"changed"
    );
    assert!(
        f.trust.validate().is_err(),
        "replacement revokes future calls"
    );
}

#[test]
fn trust_revocation_is_a_bounded_local_refusal() {
    if skip_without_host_ownership("trust_revocation_is_a_bounded_local_refusal") {
        return;
    }
    let f = Fixture::new(COMPLETE, "none");
    write(&f.temp.path().join("known-placeholder"), b"changed", 0o600);
    let error = f.client.preflight().unwrap_err();
    assert!(matches!(error, ExecutorError::NotStarted(_)));
    assert!(error.to_string().contains("reload required"));
    assert!(error.to_string().len() < 4200);
    assert!(!f.temp.path().join("options").exists());
}

#[test]
fn review_large_executable_validation_respects_deadline() {
    if skip_without_host_ownership("review_large_executable_validation_respects_deadline") {
        return;
    }
    let f = Fixture::new(COMPLETE, "none");
    let binary = f.temp.path().join("ssh");
    let mut image = fs::read(&binary).unwrap();
    image.extend_from_slice(b"\n#");
    image.resize(64 * 1024 * 1024, b'x');
    write(&binary, image, 0o700);
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&f.trust_path).unwrap()).unwrap();
    document["targets"][0]["limits"]["execution_timeout_millis"] = serde_json::json!(200);
    document["targets"][0]["limits"]["connect_timeout_millis"] = serde_json::json!(100);
    write(&f.trust_path, serde_json::to_vec(&document).unwrap(), 0o600);
    let trust = OperatorTrust::load(&f.trust_path).unwrap();
    let client = LifecycleSshClient::new(trust.clone(), &trust.targets()[0].1).unwrap();
    let (manifest, launch, outputs) = f.payload();
    let stage = StageRequest::new(
        AssignmentIdentity::new(
            f.target.host_id.clone(),
            RunId::new("hash-deadline").unwrap(),
            AssignmentId::new("hash-deadline").unwrap(),
            Nonce::new("hash-deadline").unwrap(),
        ),
        manifest,
        launch,
        outputs,
    )
    .unwrap();
    let start = Instant::now();
    let result = client.stage(StageTransportRequest {
        target: f.target.clone(),
        stage,
    });
    let elapsed = start.elapsed();
    eprintln!("200 ms timeout, 64 MiB executable validation: {elapsed:?}, {result:?}");
    assert!(matches!(result, TransportCall::NotStarted(_)));
    assert!(!f.temp.path().join("options").exists());
    assert!(
        elapsed < Duration::from_secs(1),
        "200 ms deadline took {elapsed:?} validating executable"
    );
    let start = Instant::now();
    let result = client.preflight();
    let elapsed = start.elapsed();
    eprintln!("200 ms preflight, 64 MiB executable validation: {elapsed:?}, {result:?}");
    assert!(matches!(result, Err(ExecutorError::NotStarted(_))));
    assert!(
        elapsed < Duration::from_secs(1),
        "preflight deadline took {elapsed:?}"
    );
    assert!(!f.temp.path().join("options").exists());
}
