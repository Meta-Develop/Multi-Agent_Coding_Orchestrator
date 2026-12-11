#[cfg(target_os = "linux")]
mod git_metadata_projection;
#[cfg(target_os = "linux")]
mod writable_git_projection;
#[cfg(target_os = "linux")]
pub(crate) use writable_git_projection::WritablePrivateGitProjection;
mod input_snapshot;
pub(crate) use input_snapshot::ReadOnlyInputSnapshot;
#[path = "active_session_gate/owned_tree.rs"]
mod owned_active_session;
#[cfg(target_os = "linux")]
use owned_active_session::OwnedTree;
use owned_active_session::{ActiveSessionAdmission, ActiveSessionClock, ActiveSessionMonitor};
#[cfg(target_os = "linux")]
mod claude;
#[cfg(target_os = "linux")]
pub(crate) use claude::CLAUDE_CHILD_LOOPBACK_BASE_URL;

pub(crate) fn maybe_run_claude_helper_from_args() -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        claude::maybe_run_helper_from_args()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(false)
    }
}

#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(any(target_os = "linux", test))]
use std::env;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
        Arc, OnceLock,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

#[cfg(all(test, target_os = "linux"))]
use crate::pinned_exec;
#[cfg(target_os = "linux")]
use crate::pinned_exec::PINNED_EXEC_DESCRIPTOR_NAME;

use crate::{
    active_session_gate::{coordinator::ActiveSessionWorker, ActiveSessionGateConfig},
    agent_lifecycle::{
        authorize_process_launch_before_spawn, AgentLaunchMetadata, AgentRegistry, MARS_RUN_ID_ENV,
        MARS_TASK_ID_ENV,
    },
    external_agent::EnvironmentFailure,
    mutation_taxonomy::ConsumedMechanicalExecutorProof,
    pinned_exec::PinnedDirectExecutable,
};

mod nested_usage;
pub use nested_usage::{
    encode_nested_usage_record, harvest_nested_usage_journal, parent_span_id,
    prepare_nested_usage_journal, reconcile_nested_usage, stamp_nested_usage_environment,
    NestedUsageCompleteness, NestedUsageObservation, NestedUsageReconciliation, NestedUsageRequest,
    NestedUsageRuntimeKind, NestedWorkerUsageRecord, MARS_NESTED_USAGE_JOURNAL_ENV,
    MARS_PARENT_SPAN_ID_ENV, NESTED_USAGE_SCHEMA_V1,
};

const PIPE_READ_CHUNK_SIZE: usize = 8 * 1024;
const PIPE_CHANNEL_CAPACITY: usize = 8;
const MAX_PIPE_EVENTS_PER_POLL: usize = PIPE_CHANNEL_CAPACITY * 2;
const DEFAULT_MAX_STDIN_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_TEE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_NETWORK_BOUND_CHILDREN: usize = 4;
const MAX_REQUIRED_STREAM_BYTES: usize = 64 * 1024 * 1024;
const MAX_PROCESS_ARGUMENTS: usize = 2048;
const MAX_PROCESS_ARGUMENT_BYTES: usize = 64 * 1024;
const MAX_PROCESS_ARGUMENT_TOTAL_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROCESS_ENVIRONMENT_ENTRIES: usize = 256;
const MAX_PROCESS_ENVIRONMENT_KEY_BYTES: usize = 256;
const MAX_PROCESS_ENVIRONMENT_VALUE_BYTES: usize = 1024 * 1024;
const MAX_PROCESS_ENVIRONMENT_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROCESS_LABEL_BYTES: usize = 4096;
const MAX_SHELL_COMMAND_BYTES: usize = 1024 * 1024;
const MAX_SANDBOX_PATHS_PER_CLASS: usize = 128;
const MAX_SANDBOX_TOTAL_PATHS: usize = 512;
const MAX_SANDBOX_PATH_BYTES: usize = 4096;
#[cfg(target_os = "linux")]
const MAX_SANDBOX_MOUNT_CHECKS: usize = 768;
#[cfg(target_os = "linux")]
const MAX_PRIVATE_RUNTIME_FILE_BYTES: usize = 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_PRIVATE_RUNTIME_FILES: usize = 32;
#[cfg(target_os = "linux")]
const MAX_SANDBOX_ENTRY_SCAN: usize = 200_000;
#[cfg(target_os = "linux")]
const MAX_SANDBOX_MOUNTINFO_BYTES: usize = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_SANDBOX_MOUNTINFO_ENTRIES: usize = 65_536;
#[cfg(target_os = "linux")]
const MAX_SANDBOX_MOUNTINFO_LINE_BYTES: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const THREAD_JOIN_GRACE: Duration = Duration::from_millis(500);
const IO_CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(1);
#[cfg(unix)]
const TERMINATE_GRACE: Duration = Duration::from_millis(100);
const EXIT_AND_DRAIN_GRACE: Duration = Duration::from_millis(500);
#[cfg(target_os = "linux")]
const SYSTEMD_OPERATION_GRACE: Duration = Duration::from_secs(3);
// Attachment alone may use this ceiling, always inside the original operation deadline.
#[cfg(target_os = "linux")]
const SYSTEMD_ATTACH_CEILING: Duration = Duration::from_secs(10);
#[cfg(target_os = "linux")]
const SYSTEMD_SLOT_WAIT: Duration = Duration::from_secs(30);
// Keep both supervise admission and strict containment deterministic in the unit-test binary.
// Slot zero remains reserved, so three child lanes produce four total systemd unit slots.
#[cfg(test)]
const TEST_HOST_PROCESS_PARALLELISM: usize = 3;
// These safety probes assert containment evidence rather than command latency. Allow the complete
// bounded slot wait plus setup without changing any production deadline.
#[cfg(all(target_os = "linux", test))]
const CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT: Duration = Duration::from_secs(40);
#[cfg(target_os = "linux")]
const EXPEDITED_SYSTEMD_SLOT_THRESHOLD: Duration = Duration::from_secs(1);
#[cfg(target_os = "linux")]
const RESERVED_EXPEDITED_SYSTEMD_SLOTS: usize = 1;
#[cfg(target_os = "linux")]
const SYSTEMD_RUNTIME_OVERHEAD: Duration = Duration::from_secs(30);
#[cfg(target_os = "linux")]
const SYSTEMD_ORPHAN_SAFETY_FUSE: Duration = Duration::from_secs(24 * 60 * 60);

/// CPU-aware process capacity used by strict containment, plus a separate conservative default
/// for the network-bound supervise scheduler.
///
/// Production uses `available_parallelism`, which reflects the runtime's effective CPU
/// quota/affinity where the standard library can observe it. A failed production measurement
/// degrades to one usable lane instead of removing the containment bound. Unit tests pin the
/// containment capacity. Supervise admission separately composes its configured provider quota
/// and measured memory, file-descriptor, and disk inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostProcessCapacity {
    parallelism: NonZeroUsize,
}

impl HostProcessCapacity {
    #[cfg(not(test))]
    pub(crate) fn measured() -> Self {
        Self::from_measurement(thread::available_parallelism())
    }

    #[cfg(test)]
    pub(crate) fn measured() -> Self {
        let parallelism = match NonZeroUsize::new(TEST_HOST_PROCESS_PARALLELISM) {
            Some(parallelism) => parallelism,
            None => NonZeroUsize::MIN,
        };
        Self { parallelism }
    }

    fn from_measurement(measurement: io::Result<NonZeroUsize>) -> Self {
        let parallelism = match measurement {
            Ok(parallelism) => parallelism,
            Err(_) => NonZeroUsize::MIN,
        };
        Self { parallelism }
    }

    #[cfg(test)]
    pub(crate) const fn from_parallelism(parallelism: NonZeroUsize) -> Self {
        Self { parallelism }
    }

    pub(crate) const fn supervisor_children(self) -> usize {
        DEFAULT_NETWORK_BOUND_CHILDREN
    }

    pub(crate) fn supervisor_resources(
        repo: &Path,
        inputs: HostResourceInputs,
    ) -> HostResourceCapacity {
        let memory_available_mib = inputs
            .memory_available_mib
            .or_else(measured_available_memory_mib);
        let fd_available = inputs.fd_available.or_else(measured_available_fds);
        let disk_available_mib = inputs
            .disk_available_mib
            .or_else(|| measured_available_disk_mib(repo));
        let memory_bound =
            memory_available_mib.map(|available| (available / inputs.memory_per_child_mib).max(1));
        let fd_bound = fd_available.map(|available| (available / inputs.fds_per_child).max(1));
        let disk_bound =
            disk_available_mib.map(|available| (available / inputs.disk_per_child_mib).max(1));
        let resolved_children = [memory_bound, fd_bound, disk_bound]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(inputs.fallback_children)
            .max(1);
        HostResourceCapacity {
            resolved_children,
            memory_available_mib,
            memory_per_child_mib: inputs.memory_per_child_mib,
            memory_bound,
            fd_available,
            fds_per_child: inputs.fds_per_child,
            fd_bound,
            disk_available_mib,
            disk_per_child_mib: inputs.disk_per_child_mib,
            disk_bound,
            fallback_children: inputs.fallback_children,
        }
    }

    #[cfg(target_os = "linux")]
    const fn systemd_unit_slots(self) -> usize {
        // Slot zero is reserved for expedited operations. Adding that control slot leaves the
        // complete measured capacity available to ordinary contained children.
        self.parallelism
            .get()
            .saturating_add(RESERVED_EXPEDITED_SYSTEMD_SLOTS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostResourceInputs {
    pub(crate) memory_available_mib: Option<usize>,
    pub(crate) memory_per_child_mib: usize,
    pub(crate) fd_available: Option<usize>,
    pub(crate) fds_per_child: usize,
    pub(crate) disk_available_mib: Option<usize>,
    pub(crate) disk_per_child_mib: usize,
    pub(crate) fallback_children: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostResourceCapacity {
    pub(crate) resolved_children: usize,
    pub(crate) memory_available_mib: Option<usize>,
    pub(crate) memory_per_child_mib: usize,
    pub(crate) memory_bound: Option<usize>,
    pub(crate) fd_available: Option<usize>,
    pub(crate) fds_per_child: usize,
    pub(crate) fd_bound: Option<usize>,
    pub(crate) disk_available_mib: Option<usize>,
    pub(crate) disk_per_child_mib: usize,
    pub(crate) disk_bound: Option<usize>,
    pub(crate) fallback_children: usize,
}

fn measured_available_memory_mib() -> Option<usize> {
    let contents = fs::read_to_string("/proc/meminfo").ok()?;
    let kib = contents.lines().find_map(|line| {
        let value = line.strip_prefix("MemAvailable:")?.trim();
        value.strip_suffix(" kB")?.trim().parse::<usize>().ok()
    })?;
    Some((kib / 1024).max(1))
}

#[cfg(unix)]
fn measured_available_fds() -> Option<usize> {
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: getrlimit initializes the provided rlimit on success.
    let status = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) };
    if status != 0 {
        return None;
    }
    // SAFETY: the successful getrlimit call initialized `limit`.
    let limit = unsafe { limit.assume_init() };
    let limit = usize::try_from(limit.rlim_cur).ok()?;
    let open = fs::read_dir("/proc/self/fd").ok()?.count();
    Some(limit.saturating_sub(open).max(1))
}

#[cfg(not(unix))]
fn measured_available_fds() -> Option<usize> {
    None
}

#[cfg(unix)]
fn measured_available_disk_mib(path: &Path) -> Option<usize> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut status = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: statvfs reads a valid NUL-terminated path and initializes `status` on success.
    let result = unsafe { libc::statvfs(path.as_ptr(), status.as_mut_ptr()) };
    if result != 0 {
        return None;
    }
    // SAFETY: the successful statvfs call initialized `status`.
    let status = unsafe { status.assume_init() };
    let bytes = u128::from(status.f_bavail).checked_mul(u128::from(status.f_frsize))?;
    usize::try_from(bytes / (1024 * 1024)).ok()
}

#[cfg(not(unix))]
fn measured_available_disk_mib(_path: &Path) -> Option<usize> {
    None
}

/// A run-scoped cancellation signal for independently contained child processes.
///
/// [`Clone`] shares the same scope: cancelling one clone cancels every clone of that scope, but
/// does **not** create a child scope. Use [`Self::child_scope`] when a nested assignment needs its
/// own cancellable scope that still observes parent cancellation without cancelling siblings.
///
/// Cancellation is cooperative at setup boundaries and in the process poll loop; once a child has
/// started, its own containment backend remains responsible for terminating and proving its
/// process tree empty.
#[derive(Debug, Clone, Default)]
pub struct ProcessCancellation {
    requested: Arc<AtomicBool>,
    inherited: Vec<Arc<AtomicBool>>,
    stop_checks: Vec<ProcessStopCheck>,
}

#[derive(Clone)]
struct ProcessStopCheck(Arc<dyn Fn() -> bool + Send + Sync>);

impl std::fmt::Debug for ProcessStopCheck {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ProcessStopCheck")
    }
}

impl ProcessCancellation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a child scope with its own [`Self::cancel`] target.
    ///
    /// The child observes cancellation on this scope and every ancestor scope, but cancelling the
    /// child does not affect this scope or any sibling child scopes.
    pub fn child_scope(&self) -> Self {
        let mut inherited = self.inherited.clone();
        inherited.push(Arc::clone(&self.requested));
        Self {
            requested: Arc::new(AtomicBool::new(false)),
            inherited,
            stop_checks: self.stop_checks.clone(),
        }
    }

    pub(crate) fn child_scope_with_stop_check(
        &self,
        stopped: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        let mut child = self.child_scope();
        child.stop_checks.push(ProcessStopCheck(Arc::new(stopped)));
        child
    }

    pub fn cancel(&self) {
        self.requested.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        if self.requested.load(Ordering::Acquire) {
            return true;
        }
        self.inherited
            .iter()
            .any(|flag| flag.load(Ordering::Acquire))
            || self.stop_checks.iter().any(|check| (check.0)())
    }

    pub fn combined(sources: &[ProcessCancellation]) -> Self {
        compose_process_cancellations(sources)
    }
}

/// Clones each source's own cancellation flag plus any flattened inherited flags.
/// `cancel()` on the result affects only this handle; sources are not mutated.
pub fn compose_process_cancellations(sources: &[ProcessCancellation]) -> ProcessCancellation {
    let mut inherited = Vec::new();
    let mut stop_checks = Vec::new();
    for source in sources {
        inherited.push(Arc::clone(&source.requested));
        inherited.extend(source.inherited.iter().cloned());
        stop_checks.extend(source.stop_checks.iter().cloned());
    }
    ProcessCancellation {
        requested: Arc::new(AtomicBool::new(false)),
        inherited,
        stop_checks,
    }
}
#[cfg(target_os = "linux")]
const SYSTEMD_SANDBOX_SHOW_PROPERTIES: &[&str] = &[
    "ProtectSystem",
    "ProtectHome",
    "NoNewPrivileges",
    "RestrictSUIDSGID",
    "LockPersonality",
    "PrivateTmp",
    "PrivateDevices",
    "PrivateUsers",
    "PrivateNetwork",
    "PrivateIPC",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectClock",
    "ProtectControlGroups",
    "ProtectProc",
    "ProcSubset",
    "SystemCallArchitectures",
    "SystemCallFilter",
    "SystemCallErrorNumber",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "RestrictRealtime",
    "RestrictNamespaces",
    "KeyringMode",
    "UMask",
    "RestrictAddressFamilies",
    "MemoryMax",
    "MemorySwapMax",
    "TasksMax",
    "CPUQuotaPerSecUSec",
    "LimitNOFILE",
    "LimitCORE",
    "LimitFSIZE",
    "OOMPolicy",
    "ReadOnlyPaths",
    "ReadWritePaths",
    "BindReadOnlyPaths",
    "BindPaths",
    "InaccessiblePaths",
    "TemporaryFileSystem",
    "RootDirectory",
    "MountAPIVFS",
];
#[cfg(target_os = "linux")]
const SYSTEMD_GUARDIAN_SCRIPT: &str = r#"
environment_file=$1
shift
ready=$1
shift
waiting=$1
shift
environment_fifo=$1
shift
start_fifo=$1
shift
target_pid_file=$1
shift
owner_fifo=$1
shift
fifo_waiting=$1
shift
sleep_program=$1
shift
sandbox_report=$1
shift
stat_program=$1
shift
findmnt_program=$1
shift
env_program=$1
shift
target_environment_mode=$1
shift
sandbox_check_count=$1
shift

child_running() {
    child_stat=
    [ -r "/proc/$1/stat" ] || return 1
    { IFS= read -r child_stat < "/proc/$1/stat"; } 2>/dev/null || return 1
    child_fields=${child_stat##*) }
    set -- $child_fields
    [ "$#" -ge 1 ] || return 1
    [ "$1" != Z ] && [ "$1" != X ]
}

fail_guardian() {
    printf 'mars containment guardian: %s\n' "$1" >&2
    exit 125
}

# Root rejection metadata never includes source, options, paths or arguments.
fail_isolated_root() {
    printf 'mars containment guardian root: results=%s shape=%s fstype=%s kernel_type=%s ro=%s\n' "$isolated_result_count" "$isolated_shape" "$isolated_fstype_metadata" "$isolated_kernel_metadata" "$isolated_read_only" >&2
    fail_guardian "$1"
}

validate_isolated_root_report() {
    isolated_result_count=0
    isolated_shape=valid
    isolated_source=
    isolated_fstype=
    isolated_options=
    isolated_fstype_metadata=other
    isolated_kernel_metadata=unknown
    isolated_read_only=false
    case "$isolated_kernel_type" in
        ''|*[!0-9a-f]*|?????????????????*) ;;
        *) isolated_kernel_metadata=$isolated_kernel_type ;;
    esac
    [ "$sandbox_path" = / ] || {
        isolated_shape=malformed
        fail_isolated_root "isolated root path was not exact root"
    }
    # Whitespace IFS accepts padding without glob expansion. A second observed row
    # is always refused, never a fallback selection; the observed count is capped at 2.
    while IFS=' 	' read -r root_source root_fstype root_options root_extra; do
        isolated_result_count=$((isolated_result_count + 1))
        [ "$isolated_result_count" -le 1 ] || break
        isolated_source=$root_source
        isolated_fstype=$root_fstype
        isolated_options=$root_options
        [ -n "$root_source" ] && [ -n "$root_fstype" ] && [ -n "$root_options" ] && [ -z "$root_extra" ] || isolated_shape=malformed
    done <<ROOT_REPORT
$isolated_root
ROOT_REPORT
    case "$isolated_fstype" in
        tmpfs|ext4|overlay|rootfs|9p|squashfs|proc|xfs|btrfs) isolated_fstype_metadata=$isolated_fstype ;;
    esac
    case ",$isolated_options," in *,ro,*) isolated_read_only=true ;; esac
    case ",$isolated_options," in *,rw,*) isolated_read_only=false ;; esac
    [ "$isolated_result_count" = 1 ] && [ "$isolated_shape" = valid ] || fail_isolated_root "isolated root mount report was malformed"
    [ "$isolated_fstype" = tmpfs ] || fail_isolated_root "isolated root was not backed by tmpfs"
    [ "$isolated_kernel_type" = 1021994 ] || fail_isolated_root "isolated root kernel type did not match tmpfs"
    [ "$isolated_read_only" = true ] || fail_isolated_root "isolated root was not read-only"
}

validate_sandbox_mount_options() {
    # VFS-OPTIONS must be exactly one option-list row from the unshadowed backing.
    # Never combine flags from older mounts or let embedded rows change report framing.
    case "$sandbox_options" in
        ''|*[!a-z0-9_,=.-]*|,*|*,|*,,*)
            fail_guardian "sandbox mount options were not one well-formed row" ;;
    esac
    sandbox_read_only=false
    sandbox_read_write=false
    case ",$sandbox_options," in *,ro,*) sandbox_read_only=true ;; esac
    case ",$sandbox_options," in *,rw,*) sandbox_read_write=true ;; esac
    case "$sandbox_mode:$sandbox_read_only:$sandbox_read_write" in
        ro:true:false|ro-mountpoint:true:false|rw:false:true|rw-mountpoint:false:true) ;;
        *) fail_guardian "sandbox mount options did not match the declared access" ;;
    esac
}
case "$target_environment_mode" in
    source|descriptor) ;;
    *) fail_guardian "invalid target environment mode" ;;
esac

guardian=$$
umask 077
: > "$fifo_waiting" || fail_guardian "could not publish FIFO-wait marker"
fifo_wait_count=0
while [ ! -p "$environment_fifo" ] || [ ! -p "$start_fifo" ] || [ ! -p "$owner_fifo" ]; do
    fifo_wait_count=$((fifo_wait_count + 1))
    [ "$fifo_wait_count" -le 300 ] || fail_guardian "runner did not publish gate FIFOs"
    "$sleep_program" 0.01 || fail_guardian "FIFO wait sleep failed"
done
exec 3<"$owner_fifo" || fail_guardian "could not open owner-liveness FIFO"
(
    IFS= read -r _ <&3
    kill -KILL "$guardian"
) &
: > "$sandbox_report" || fail_guardian "could not create sandbox report"
[ -c /dev/null ] || fail_guardian "private /dev/null was unavailable"
cap_inh=missing
cap_prm=missing
cap_eff=missing
cap_amb=missing
no_new_privs=missing
seccomp=missing
while IFS= read -r status_line; do
    case "$status_line" in
        CapInh:*0000000000000000) cap_inh=0000000000000000 ;;
        CapPrm:*0000000000000000) cap_prm=0000000000000000 ;;
        CapEff:*0000000000000000) cap_eff=0000000000000000 ;;
        CapAmb:*0000000000000000) cap_amb=0000000000000000 ;;
        NoNewPrivs:*1) no_new_privs=1 ;;
        Seccomp:*2) seccomp=2 ;;
    esac
done < /proc/self/status
[ "$cap_inh" = 0000000000000000 ] || fail_guardian "inheritable capabilities remained enabled"
[ "$cap_prm" = 0000000000000000 ] || fail_guardian "permitted capabilities remained enabled"
[ "$cap_eff" = 0000000000000000 ] || fail_guardian "effective capabilities remained enabled"
[ "$cap_amb" = 0000000000000000 ] || fail_guardian "ambient capabilities remained enabled"
[ "$no_new_privs" = 1 ] || fail_guardian "NoNewPrivileges was not active"
[ "$seccomp" = 2 ] || fail_guardian "seccomp filter mode was not active"
printf 'security %s %s %s %s %s %s\n' "$cap_inh" "$cap_prm" "$cap_eff" "$cap_amb" "$no_new_privs" "$seccomp" >> "$sandbox_report" || fail_guardian "could not write security report"
while [ "$sandbox_check_count" -gt 0 ]; do
    sandbox_mode=$1
    sandbox_path=$2
    shift 2
    if [ "$sandbox_mode" = isolated-root ]; then
        # libmount's --uniq drops shadowed mounts at the same exact mountpoint.
        isolated_root=$(
            "$findmnt_program" --raw --noheadings --uniq --output SOURCE,FSTYPE,VFS-OPTIONS --mountpoint "$sandbox_path"
        ) || fail_guardian "could not inspect isolated root mount"
        isolated_kernel_type=$("$stat_program" -f -c '%t' -- "$sandbox_path") || isolated_kernel_type=unknown
        validate_isolated_root_report
        isolated_identity=$("$stat_program" -L -c '%d %i' -- "$sandbox_path") || fail_guardian "could not stat isolated root"
        printf 'isolated-root %s %s %s %s\n' "$isolated_source" "$isolated_fstype" "$isolated_options" "$isolated_identity" >> "$sandbox_report" || fail_guardian "could not write isolated-root report"
        sandbox_check_count=$((sandbox_check_count - 1))
        continue
    fi
    if [ "$sandbox_mode" = inaccessible-required ] || [ "$sandbox_mode" = inaccessible-optional ]; then
        if "$stat_program" -L -c '%d %i' -- "$sandbox_path" >/dev/null 2>&1; then
            inaccessible_source=$("$findmnt_program" --raw --noheadings --output SOURCE --mountpoint "$sandbox_path") || fail_guardian "could not inspect inaccessible-path source: $sandbox_path"
            inaccessible_options=$("$findmnt_program" --raw --noheadings --output VFS-OPTIONS --mountpoint "$sandbox_path") || fail_guardian "could not inspect inaccessible-path mount options: $sandbox_path"
            inaccessible_mode=$("$stat_program" -L -c '%a' -- "$sandbox_path") || fail_guardian "could not inspect inaccessible-path mode: $sandbox_path"
            case "$inaccessible_source" in
                *'[/systemd/inaccessible/'*']') ;;
                *) fail_guardian "inaccessible path remained on a non-systemd mount: $sandbox_path" ;;
            esac
            [ "$inaccessible_mode" = 0 ] || fail_guardian "inaccessible path placeholder was not mode 000: $sandbox_path"
            inaccessible_read_only=false
            for inaccessible_option_line in $inaccessible_options; do
                case ",$inaccessible_option_line," in
                    *,ro,*) inaccessible_read_only=true ;;
                esac
            done
            [ "$inaccessible_read_only" = true ] || fail_guardian "inaccessible path placeholder was not read-only: $sandbox_path"
            printf 'inaccessible\n' >> "$sandbox_report" || fail_guardian "could not write inaccessible-path report"
        else
            [ "$sandbox_mode" = inaccessible-optional ] || fail_guardian "required inaccessible path was not mounted: $sandbox_path"
            printf 'inaccessible-missing\n' >> "$sandbox_report" || fail_guardian "could not write optional inaccessible-path report"
        fi
        sandbox_check_count=$((sandbox_check_count - 1))
        continue
    fi
    sandbox_identity=$("$stat_program" -L -c '%d %i' -- "$sandbox_path") || fail_guardian "could not stat sandbox path: $sandbox_path"
    case "$sandbox_mode" in
        ro|rw) sandbox_find_mode=--target ;;
        ro-mountpoint|rw-mountpoint) sandbox_find_mode=--mountpoint ;;
        *) fail_guardian "invalid sandbox mount-check mode: $sandbox_mode" ;;
    esac
    if [ "$sandbox_find_mode" = --mountpoint ]; then
        sandbox_options=$("$findmnt_program" --list --uniq --noheadings --output VFS-OPTIONS --mountpoint "$sandbox_path") || fail_guardian "could not inspect sandbox mount: $sandbox_path"
    else
        sandbox_options=$("$findmnt_program" --raw --noheadings --uniq --output VFS-OPTIONS --target "$sandbox_path") || fail_guardian "could not inspect sandbox mount: $sandbox_path"
    fi
    validate_sandbox_mount_options
    printf 'mounted %s %s\n' "$sandbox_identity" "$sandbox_options" >> "$sandbox_report" || fail_guardian "could not write mount report"
    sandbox_check_count=$((sandbox_check_count - 1))
done
: > "$waiting" || exit 125
IFS= read -r environment_token < "$environment_fifo" || exit 125
[ "$environment_token" = environment ] || exit 125

target_launcher() {
    if [ "$target_environment_mode" = descriptor ]; then
        : > "$2" || exit 125
        IFS= read -r start_token < "$3" || exit 125
        [ "$start_token" = start ] || exit 125
        shift 3
        exec "$env_program" -i "$@" || exit 125
    fi
    set -a
    . "$1" || exit 125
    set +a
    : > "$2" || exit 125
    IFS= read -r start_token < "$3" || exit 125
    [ "$start_token" = start ] || exit 125
    shift 3
    exec "$@"
}
exec 4<&0 || exit 125
target_launcher "$environment_file" "$ready" "$start_fifo" "$@" <&4 &
target=$!
printf '%s\n' "$target" > "$target_pid_file" || fail_guardian "could not publish target PID"
exec 4<&-
while child_running "$target"; do
    "$sleep_program" 0.01 || exit 125
done
wait "$target"
exit $?
"#;
static NEXT_TEE_BACKUP_ID: AtomicU64 = AtomicU64::new(1);
#[cfg(target_os = "linux")]
static NEXT_SYSTEMD_UNIT_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(all(test, target_os = "linux"))]
std::thread_local! {
    static TEST_SYSTEMD_UNIT_NAMES: std::cell::RefCell<Option<Vec<String>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
struct TestSystemdUnitNameCapture {
    active: bool,
}

#[cfg(all(test, target_os = "linux"))]
impl TestSystemdUnitNameCapture {
    fn start() -> Self {
        TEST_SYSTEMD_UNIT_NAMES.with(|names| {
            let mut names = names.borrow_mut();
            assert!(
                names.is_none(),
                "systemd unit-name captures cannot be nested"
            );
            *names = Some(Vec::new());
        });
        Self { active: true }
    }

    fn finish(mut self) -> Vec<String> {
        let names = TEST_SYSTEMD_UNIT_NAMES.with(|names| names.borrow_mut().take());
        self.active = false;
        names.unwrap_or_else(|| panic!("systemd unit-name capture was not active"))
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for TestSystemdUnitNameCapture {
    fn drop(&mut self) {
        if self.active {
            TEST_SYSTEMD_UNIT_NAMES.with(|names| {
                names.borrow_mut().take();
            });
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
fn record_systemd_unit_name_for_test(name: &str) {
    TEST_SYSTEMD_UNIT_NAMES.with(|names| {
        if let Some(names) = names.borrow_mut().as_mut() {
            names.push(name.to_owned());
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    UnixSh,
    WindowsCmd,
}

impl Shell {
    pub const fn for_current_platform() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::WindowsCmd
        }

        #[cfg(not(target_os = "windows"))]
        {
            Self::UnixSh
        }
    }

    fn command(self, command_text: &str) -> Command {
        match self {
            Self::UnixSh => {
                let mut command = Command::new("sh");
                command.arg("-c").arg(command_text);
                command
            }
            Self::WindowsCmd => {
                let mut command = Command::new("cmd");
                command.arg("/C").arg(command_text);
                command
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessCommand {
    Shell {
        shell: Shell,
        command: String,
    },
    Direct {
        program: PathBuf,
        args: Vec<OsString>,
    },
}

impl ProcessCommand {
    fn build(&self) -> Command {
        match self {
            Self::Shell { shell, command } => shell.command(command),
            Self::Direct { program, args } => {
                let mut command = Command::new(program);
                command.args(args);
                command
            }
        }
    }

    fn display(&self) -> String {
        match self {
            Self::Shell { shell, command } => match shell {
                Shell::UnixSh => format!("sh -c {command}"),
                Shell::WindowsCmd => format!("cmd /C {command}"),
            },
            Self::Direct { program, args } => {
                let mut parts = Vec::with_capacity(args.len() + 1);
                parts.push(program.display().to_string());
                parts.extend(
                    args.iter()
                        .map(|argument| argument.to_string_lossy().into_owned()),
                );
                parts.join(" ")
            }
        }
    }

    fn lifecycle_argv(&self) -> Vec<String> {
        match self {
            Self::Shell { shell, command } => match shell {
                Shell::UnixSh => {
                    vec!["sh".to_string(), "-c".to_string(), command.clone()]
                }
                Shell::WindowsCmd => {
                    vec!["cmd".to_string(), "/C".to_string(), command.clone()]
                }
            },
            Self::Direct { program, args } => {
                let mut argv = Vec::with_capacity(args.len().saturating_add(1));
                argv.push(program.to_string_lossy().into_owned());
                argv.extend(
                    args.iter()
                        .map(|argument| argument.to_string_lossy().into_owned()),
                );
                argv
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum EnvironmentMode {
    #[default]
    Inherit,
    InheritAndSet(BTreeMap<String, String>),
    ClearAndSet(BTreeMap<String, String>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StdinMode {
    #[default]
    Inherit,
    Null,
    Bytes(Vec<u8>),
    /// Reserve a bounded pipe for [`run_process_interactive`].
    ///
    /// Ordinary batch execution rejects this mode so a caller cannot accidentally leave an
    /// unowned stdin pipe open. The interactive runner keeps the raw handle private and exposes
    /// only a borrowed, deadline-aware line session to its crate-internal handler.
    Interactive,
}

/// Selects the ownership guarantee that must be established before a command executes.
///
/// A required run fails before releasing the requested command when the host cannot provide a
/// reviewed backend. The only reviewed writable-runtime profile is Linux user-systemd on cgroup
/// v2; macOS, Windows, and other Unix hosts refuse Required admission with a typed cause rather
/// than treating a process group, Job Object, or Git worktree as verified side-effect
/// confinement. TrustedBestEffort remains the explicit compatibility path for Fake/simulation
/// and other trusted commands: Unix process groups and Windows Job Objects never upgrade that
/// path to verified confinement. The Linux service also has an orphan-only runtime fuse: the
/// requested timeout plus 30 seconds, or 24 hours when no command timeout is requested. This
/// finite fuse is a last-resort cleanup boundary, not the command timeout reported by
/// [`ProcessOutput::timed_out`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ContainmentPolicy {
    /// Require a reviewed backend that places the child before execution and proves the complete
    /// subtree empty before success. Hosts without a reviewed profile fail closed before spawn.
    #[default]
    Required,
    /// Explicit compatibility mode for trusted commands. Unix process groups do not contain
    /// descendants that deliberately call `setsid` or move to another process group, and a
    /// Windows Job Object is not verified side-effect confinement.
    TrustedBestEffort,
}

/// Identifies the operating-system ownership mechanism used for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentBackend {
    SystemdUserService,
    WindowsJobObject,
    UnixProcessGroup,
    DirectChild,
}

/// Records whether the selected backend proved that no owned process remained at return.
///
/// Safety-sensitive callers must accept only [`ProcessTreeEvidence::VerifiedEmpty`]. A successful
/// exit status does not upgrade best-effort or failed verification evidence. This is deliberately
/// separate from [`SideEffectConfinementEvidence`]: an empty cgroup or Job Object does not prove
/// that the command avoided filesystem, socket, or network side effects while it was running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(tag = "status", content = "backend", rename_all = "snake_case")]
pub enum ProcessTreeEvidence {
    VerifiedEmpty(ContainmentBackend),
    TrustedBestEffort(ContainmentBackend),
    Unverified(ContainmentBackend),
}

impl ProcessTreeEvidence {
    pub const fn is_verified_empty(self) -> bool {
        matches!(self, Self::VerifiedEmpty(_))
    }
}

/// Backwards-compatible name for callers that have not migrated their diagnostics yet.
pub type ContainmentEvidence = ProcessTreeEvidence;

/// Names the side-effect policy that was requested for a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectConfinementProfileKind {
    StrictOfflineWorkspace,
    GeminiOfflineBridge,
    GeminiOnlineBridge,
    CursorProviderlessOfflineUds,
    TrustedFixedNetwork,
    ExternalCodex,
    ExternalClaude,
    ExternalGrok,
    ExternalCursor,
    TrustedCompatibility,
}

#[cfg(target_os = "linux")]
const fn is_gemini_bridge_kind(kind: SideEffectConfinementProfileKind) -> bool {
    matches!(
        kind,
        SideEffectConfinementProfileKind::GeminiOfflineBridge
            | SideEffectConfinementProfileKind::GeminiOnlineBridge
    )
}

/// Records whether the requested filesystem, socket, network, and resource policy was enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(tag = "status", content = "profile", rename_all = "snake_case")]
pub enum SideEffectConfinementEvidence {
    Verified(SideEffectConfinementProfileKind),
    TrustedBestEffort(SideEffectConfinementProfileKind),
    Unverified(SideEffectConfinementProfileKind),
}

impl SideEffectConfinementEvidence {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified(_))
    }

    pub const fn publishable(self) -> bool {
        self.is_verified()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceAccess {
    ReadOnly,
    ReadWrite,
}

/// Resource ceilings applied by the Linux systemd confinement backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessResourceLimits {
    pub memory_max_bytes: u64,
    pub tasks_max: u32,
    pub cpu_quota_percent: u32,
    pub open_files_max: u32,
    pub file_size_max_bytes: u64,
}

impl Default for ProcessResourceLimits {
    fn default() -> Self {
        Self {
            memory_max_bytes: 4 * 1024 * 1024 * 1024,
            tasks_max: 256,
            cpu_quota_percent: 400,
            open_files_max: 8 * 1024,
            file_size_max_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ExternalCodexWritableFileCapability {
    path: PathBuf,
    held_file: Arc<File>,
    identity: ExternalCodexWritableFileIdentity,
}

#[cfg(target_os = "linux")]
impl ExternalCodexWritableFileCapability {
    fn new(path: PathBuf, held_file: Arc<File>) -> std::io::Result<Self> {
        let identity = external_codex_writable_file_identity(&held_file.metadata()?)?;
        Ok(Self {
            path,
            held_file,
            identity,
        })
    }

    fn with_resolved_path(&self, path: PathBuf) -> Self {
        Self {
            path,
            held_file: Arc::clone(&self.held_file),
            identity: self.identity,
        }
    }

    fn verify_path(&self) -> std::io::Result<()> {
        let held_identity = external_codex_writable_file_identity(&self.held_file.metadata()?)?;
        let observed_identity =
            external_codex_writable_file_identity(&fs::symlink_metadata(&self.path)?)?;
        if held_identity != self.identity || observed_identity != self.identity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "ExternalCodex writable file capability identity changed: {}",
                    self.path.display()
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl fmt::Debug for ExternalCodexWritableFileCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalCodexWritableFileCapability")
            .field("path", &self.path)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for ExternalCodexWritableFileCapability {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.identity == other.identity
    }
}

#[cfg(target_os = "linux")]
impl Eq for ExternalCodexWritableFileCapability {}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ExternalManagedReadOnlyFileCapability {
    path: PathBuf,
    held_file: Arc<File>,
    identity: ExternalManagedReadOnlyFileIdentity,
    projection: ExternalManagedReadOnlyFileProjection,
}

#[cfg(target_os = "linux")]
impl ExternalManagedReadOnlyFileCapability {
    fn new(
        path: PathBuf,
        held_file: Arc<File>,
        projection: ExternalManagedReadOnlyFileProjection,
    ) -> std::io::Result<Self> {
        verify_external_managed_file_descriptor_is_read_only(&held_file)?;
        let identity = external_managed_read_only_file_identity(&held_file.metadata()?)?;
        let capability = Self {
            path,
            held_file,
            identity,
            projection,
        };
        capability.verify_path()?;
        Ok(capability)
    }

    fn with_resolved_path(&self, path: PathBuf) -> Self {
        Self {
            path,
            held_file: Arc::clone(&self.held_file),
            identity: self.identity,
            projection: self.projection.clone(),
        }
    }

    fn verify_path(&self) -> std::io::Result<()> {
        verify_external_managed_file_descriptor_is_read_only(&self.held_file)?;
        let held_identity = external_managed_read_only_file_identity(&self.held_file.metadata()?)?;
        let observed_identity =
            external_managed_read_only_file_identity(&fs::symlink_metadata(&self.path)?)?;
        if held_identity != self.identity || observed_identity != self.identity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "managed-provider read-only file capability identity changed: {}",
                    self.path.display()
                ),
            ));
        }
        Ok(())
    }

    fn private_home_target(&self, runtime_dir: &Path) -> Option<PathBuf> {
        match &self.projection {
            #[cfg(test)]
            ExternalManagedReadOnlyFileProjection::Direct => None,
            ExternalManagedReadOnlyFileProjection::PrivateGrokHome { file_name } => {
                Some(runtime_dir.join(file_name))
            }
            ExternalManagedReadOnlyFileProjection::PrivateCursorHome => {
                Some(runtime_dir.join(".cursor").join("auth.json"))
            }
        }
    }

    fn is_private_home_projection(&self) -> bool {
        matches!(
            &self.projection,
            ExternalManagedReadOnlyFileProjection::PrivateGrokHome { .. }
                | ExternalManagedReadOnlyFileProjection::PrivateCursorHome
        )
    }
}

#[cfg(target_os = "linux")]
impl fmt::Debug for ExternalManagedReadOnlyFileCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalManagedReadOnlyFileCapability")
            .field("path", &self.path)
            .field("identity", &self.identity)
            .field("projection", &self.projection)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for ExternalManagedReadOnlyFileCapability {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && self.identity == other.identity
            && self.projection == other.projection
    }
}

#[cfg(target_os = "linux")]
impl Eq for ExternalManagedReadOnlyFileCapability {}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct GeminiOnlineReadOnlyFileBinding {
    source: PathBuf,
    target: PathBuf,
    held_file: Arc<File>,
    identity: ExternalManagedReadOnlyFileIdentity,
}

#[cfg(target_os = "linux")]
impl GeminiOnlineReadOnlyFileBinding {
    fn resolver() -> std::io::Result<Self> {
        let target = PathBuf::from("/etc/resolv.conf");
        let source = fs::canonicalize(&target)?;
        Self::new(source, target)
    }

    fn new(source: PathBuf, target: PathBuf) -> std::io::Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        if target != Path::new("/etc/resolv.conf")
            || !source.is_absolute()
            || fs::canonicalize(&source)? != source
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Gemini online resolver projection is not source-bound",
            ));
        }
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let held_file = Arc::new(options.open(&source)?);
        verify_external_managed_file_descriptor_is_read_only(&held_file)?;
        let metadata = held_file.metadata()?;
        if metadata.uid() != 0
            || metadata.permissions().mode() & 0o022 != 0
            || metadata.nlink() != 1
        {
            #[cfg(test)]
            eprintln!(
                "Gemini online resolver trust failure: canonical_source={source:?}, uid={}, mode={:o}, nlink={}",
                metadata.uid(),
                metadata.permissions().mode(),
                metadata.nlink(),
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Gemini online resolver source is not a trusted root-owned file",
            ));
        }
        let identity = external_managed_read_only_file_identity(&metadata)?;
        let binding = Self {
            source,
            target,
            held_file,
            identity,
        };
        binding.verify_source()?;
        Ok(binding)
    }

    fn verify_source(&self) -> std::io::Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        verify_external_managed_file_descriptor_is_read_only(&self.held_file)?;
        let held = self.held_file.metadata()?;
        let named = fs::symlink_metadata(&self.source)?;
        let held_identity = external_managed_read_only_file_identity(&held)?;
        let named_identity = external_managed_read_only_file_identity(&named)?;
        if held.uid() != 0
            || held.permissions().mode() & 0o022 != 0
            || held.nlink() != 1
            || held_identity != self.identity
            || named_identity != self.identity
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Gemini online resolver source identity changed",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl fmt::Debug for GeminiOnlineReadOnlyFileBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeminiOnlineReadOnlyFileBinding")
            .field("source", &self.source)
            .field("target", &self.target)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for GeminiOnlineReadOnlyFileBinding {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
            && self.target == other.target
            && self.identity == other.identity
    }
}

#[cfg(target_os = "linux")]
impl Eq for GeminiOnlineReadOnlyFileBinding {}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExternalManagedReadOnlyFileProjection {
    #[cfg(test)]
    Direct,
    PrivateGrokHome {
        file_name: String,
    },
    PrivateCursorHome,
}

#[cfg(target_os = "linux")]
fn verify_external_managed_file_descriptor_is_read_only(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;

    // SAFETY: F_GETFL only reads status flags from this live descriptor.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "managed-provider read-only file capability requires a read-only held descriptor",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExternalManagedReadOnlyFileIdentity {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
    links: u64,
}

#[cfg(target_os = "linux")]
fn external_managed_read_only_file_identity(
    metadata: &fs::Metadata,
) -> std::io::Result<ExternalManagedReadOnlyFileIdentity> {
    use std::os::unix::fs::MetadataExt;

    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "managed-provider read-only file capability is not a regular file",
        ));
    }
    Ok(ExternalManagedReadOnlyFileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        owner: metadata.uid(),
        mode: metadata.mode(),
        links: metadata.nlink(),
    })
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExternalCodexWritableFileIdentity {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
    links: u64,
}

#[cfg(target_os = "linux")]
fn external_codex_writable_file_identity(
    metadata: &fs::Metadata,
) -> std::io::Result<ExternalCodexWritableFileIdentity> {
    use std::os::unix::fs::MetadataExt;

    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "ExternalCodex writable file capability is not a regular file",
        ));
    }
    Ok(ExternalCodexWritableFileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        owner: metadata.uid(),
        mode: metadata.mode(),
        links: metadata.nlink(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspaceSandboxConfig {
    #[cfg(target_os = "linux")]
    public_system_aliases: Vec<public_system_paths::VerifiedUsrMergeAlias>,
    workspace_root: PathBuf,
    workspace_access: WorkspaceAccess,
    visible_read_only_roots: Vec<PathBuf>,
    visible_read_only_files: Vec<PathBuf>,
    visible_read_write_roots: Vec<PathBuf>,
    visible_read_write_files: Vec<PathBuf>,
    #[cfg(target_os = "linux")]
    external_codex_writable_file_capabilities: Vec<ExternalCodexWritableFileCapability>,
    #[cfg(target_os = "linux")]
    external_managed_read_only_file_capabilities: Vec<ExternalManagedReadOnlyFileCapability>,
    #[cfg(target_os = "linux")]
    gemini_online_read_only_file_bindings: Vec<GeminiOnlineReadOnlyFileBinding>,
    #[cfg(target_os = "linux")]
    writable_private_git_projections: Vec<WritablePrivateGitProjection>,
    writable_artifact_roots: Vec<PathBuf>,
    hidden_roots: Vec<PathBuf>,
    isolated_host_view: bool,
    resource_limits: ProcessResourceLimits,
}

impl WorkspaceSandboxConfig {
    fn new(workspace_root: impl Into<PathBuf>, workspace_access: WorkspaceAccess) -> Self {
        Self {
            #[cfg(target_os = "linux")]
            public_system_aliases: Vec::new(),
            workspace_root: workspace_root.into(),
            workspace_access,
            visible_read_only_roots: Vec::new(),
            visible_read_only_files: Vec::new(),
            visible_read_write_roots: Vec::new(),
            visible_read_write_files: Vec::new(),
            #[cfg(target_os = "linux")]
            external_codex_writable_file_capabilities: Vec::new(),
            #[cfg(target_os = "linux")]
            external_managed_read_only_file_capabilities: Vec::new(),
            #[cfg(target_os = "linux")]
            gemini_online_read_only_file_bindings: Vec::new(),
            #[cfg(target_os = "linux")]
            writable_private_git_projections: Vec::new(),
            writable_artifact_roots: Vec::new(),
            hidden_roots: Vec::new(),
            isolated_host_view: false,
            resource_limits: ProcessResourceLimits::default(),
        }
    }

    fn with_writable_artifact_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.writable_artifact_roots.push(root.into());
        self
    }

    fn with_visible_read_only_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.visible_read_only_roots.push(root.into());
        self
    }

    fn with_visible_read_only_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.visible_read_only_files.push(file.into());
        self
    }

    fn with_visible_read_write_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.visible_read_write_roots.push(root.into());
        self
    }

    fn with_visible_read_write_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.visible_read_write_files.push(file.into());
        self
    }

    #[cfg(target_os = "linux")]
    fn with_external_codex_writable_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        let path = file.into();
        let capability = ExternalCodexWritableFileCapability::new(path.clone(), held_file)?;
        self.visible_read_write_files.push(path);
        self.external_codex_writable_file_capabilities
            .push(capability);
        Ok(self)
    }

    #[cfg(all(target_os = "linux", test))]
    fn with_external_grok_read_only_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        let path = file.into();
        let capability = ExternalManagedReadOnlyFileCapability::new(
            path.clone(),
            held_file,
            ExternalManagedReadOnlyFileProjection::Direct,
        )?;
        self.visible_read_only_files.push(path);
        self.external_managed_read_only_file_capabilities
            .push(capability);
        Ok(self)
    }

    #[cfg(target_os = "linux")]
    fn with_external_cursor_private_home_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        let path = file.into();
        let capability = ExternalManagedReadOnlyFileCapability::new(
            path.clone(),
            held_file,
            ExternalManagedReadOnlyFileProjection::PrivateCursorHome,
        )?;
        self.visible_read_only_files.push(path);
        self.external_managed_read_only_file_capabilities
            .push(capability);
        Ok(self)
    }

    #[cfg(target_os = "linux")]
    fn with_external_grok_private_home_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        file_name: impl Into<String>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        let path = file.into();
        let file_name = file_name.into();
        validate_private_runtime_file_name(&file_name)?;
        let capability = ExternalManagedReadOnlyFileCapability::new(
            path.clone(),
            held_file,
            ExternalManagedReadOnlyFileProjection::PrivateGrokHome { file_name },
        )?;
        self.visible_read_only_files.push(path);
        self.external_managed_read_only_file_capabilities
            .push(capability);
        Ok(self)
    }

    #[cfg(target_os = "linux")]
    fn with_gemini_online_resolver(mut self) -> std::io::Result<Self> {
        self.gemini_online_read_only_file_bindings
            .push(GeminiOnlineReadOnlyFileBinding::resolver()?);
        Ok(self)
    }

    fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.hidden_roots.push(root.into());
        self
    }

    fn with_isolated_host_view(mut self) -> Self {
        self.isolated_host_view = true;
        self
    }

    fn with_resource_limits(mut self, limits: ProcessResourceLimits) -> Self {
        self.resource_limits = limits;
        self
    }
}

/// Linux workspace profile for commands that must not use IPv4 or IPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictOfflineWorkspaceProfile {
    config: WorkspaceSandboxConfig,
}

impl StrictOfflineWorkspaceProfile {
    #[cfg(target_os = "linux")]
    pub(crate) fn with_writable_private_git_projection(
        mut self,
        projection: WritablePrivateGitProjection,
    ) -> Self {
        self.config
            .writable_private_git_projections
            .push(projection);
        self
    }

    /// First-party public OS inputs only. Alias destinations are fixed, verified
    /// usr-merge pairs, never caller-supplied paths or general symlink mounts.
    pub(crate) fn with_public_system_directories(self) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            public_system_paths::configure(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "public system view requires Linux",
            ))
        }
    }

    pub fn read_write(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadWrite),
        }
    }

    pub fn read_only(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadOnly),
        }
    }

    pub fn with_writable_artifact_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_writable_artifact_root(root);
        self
    }

    pub fn with_visible_read_only_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_root(root);
        self
    }

    pub fn with_visible_read_only_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_file(file);
        self
    }

    pub fn with_visible_read_write_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_root(root);
        self
    }

    pub fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }

    pub(crate) fn with_isolated_host_view(mut self) -> Self {
        self.config = self.config.with_isolated_host_view();
        self
    }

    pub fn with_resource_limits(mut self, limits: ProcessResourceLimits) -> Self {
        self.config = self.config.with_resource_limits(limits);
        self
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn visible_read_only_roots(&self) -> &[PathBuf] {
        &self.config.visible_read_only_roots
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn visible_read_write_roots(&self) -> &[PathBuf] {
        &self.config.visible_read_write_roots
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn hidden_roots(&self) -> &[PathBuf] {
        &self.config.hidden_roots
    }

    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) const fn isolated_host_view(&self) -> bool {
        self.config.isolated_host_view
    }

    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) const fn workspace_access(&self) -> WorkspaceAccess {
        self.config.workspace_access
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn writable_artifact_roots(&self) -> &[PathBuf] {
        &self.config.writable_artifact_roots
    }
}

/// Internal providerless Cursor qualification profile.
///
/// The contained process receives a private network namespace and may create only AF_UNIX client
/// sockets. Its host view is empty apart from the immutable Nix store, the exact workspace, and
/// the unit-owned private runtime directory containing the parent socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorProviderlessOfflineUdsProfile {
    config: WorkspaceSandboxConfig,
}

impl CursorProviderlessOfflineUdsProfile {
    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) fn read_write(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadWrite)
                .with_visible_read_only_root("/nix/store")
                .with_isolated_host_view(),
        }
    }

    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }
}

/// Linux profile for a fixed trusted command that needs parent-process network access.
///
/// This is an opaque capability: external callers can name it but cannot construct one.
///
/// ```compile_fail
/// use multi_agent_runtime_system::process_runner::TrustedFixedNetworkProfile;
/// let _profile = TrustedFixedNetworkProfile::read_write(".");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedFixedNetworkProfile {
    config: WorkspaceSandboxConfig,
}

impl TrustedFixedNetworkProfile {
    pub(crate) fn read_write(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadWrite),
        }
    }

    pub(crate) fn with_visible_read_only_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_root(root);
        self
    }

    pub(crate) fn with_visible_read_only_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_file(file);
        self
    }

    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }

    pub(crate) fn with_resource_limits(mut self, limits: ProcessResourceLimits) -> Self {
        self.config = self.config.with_resource_limits(limits);
        self
    }

    #[cfg(test)]
    pub(crate) fn visible_read_only_roots(&self) -> &[PathBuf] {
        &self.config.visible_read_only_roots
    }

    #[cfg(test)]
    pub(crate) fn visible_read_only_files(&self) -> &[PathBuf] {
        &self.config.visible_read_only_files
    }

    #[cfg(test)]
    pub(crate) fn hidden_roots(&self) -> &[PathBuf] {
        &self.config.hidden_roots
    }
}

/// Outer Linux profile for Codex. The parent CLI may reach its provider, while model-generated
/// commands must additionally use the custom Codex permission profile assembled by
/// `external_agent`.
///
/// This is an opaque capability. External callers cannot construct one directly; the crate's
/// validated external-Codex launch path is the only authority that may create it.
///
/// ```compile_fail
/// use multi_agent_runtime_system::process_runner::ExternalCodexProfile;
/// let _profile = ExternalCodexProfile::read_write(".");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCodexProfile {
    config: WorkspaceSandboxConfig,
}

/// Outer Linux profile for a managed Claude launch. The native CLI sees only its private
/// loopback namespace; a package-internal helper forwards that loopback to one parent-owned Unix
/// socket while retaining the ordinary workspace and policy-path boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaudeContainmentOwnerIdentity {
    pub(crate) unit: String,
    pub(crate) cgroup: String,
}

#[derive(Clone, Default)]
pub(crate) struct ClaudeContainmentOwnerBinding(Arc<OnceLock<ClaudeContainmentOwnerIdentity>>);

#[cfg(target_os = "linux")]
impl ClaudeContainmentOwnerBinding {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn bind(&self, identity: ClaudeContainmentOwnerIdentity) -> std::io::Result<()> {
        if let Some(current) = self.0.get() {
            return if current == &identity {
                Ok(())
            } else {
                Err(std::io::Error::other(
                    "Claude containment owner binding changed after preparation",
                ))
            };
        }
        self.0.set(identity).map_err(|_| {
            std::io::Error::other("Claude containment owner binding raced during preparation")
        })
    }

    pub(crate) fn identity(&self) -> Option<&ClaudeContainmentOwnerIdentity> {
        self.0.get()
    }
}

impl fmt::Debug for ClaudeContainmentOwnerBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClaudeContainmentOwnerBinding")
            .field("bound", &self.0.get().is_some())
            .finish()
    }
}

impl PartialEq for ClaudeContainmentOwnerBinding {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ClaudeContainmentOwnerBinding {}

#[derive(Clone, PartialEq, Eq)]
pub struct ExternalClaudeProfile {
    config: WorkspaceSandboxConfig,
    parent_relay_socket: PathBuf,
    deadline_unix_millis: u64,
    helper_registration_nonce: String,
    containment_owner: ClaudeContainmentOwnerBinding,
}

impl fmt::Debug for ExternalClaudeProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalClaudeProfile")
            .field("config", &self.config)
            .field("parent_relay_socket", &self.parent_relay_socket)
            .field("deadline_unix_millis", &self.deadline_unix_millis)
            .field("helper_registration_nonce", &"<redacted>")
            .finish()
    }
}

impl ExternalClaudeProfile {
    #[cfg(target_os = "linux")]
    pub(crate) fn with_writable_private_git_projection(
        mut self,
        projection: WritablePrivateGitProjection,
    ) -> Self {
        self.config
            .writable_private_git_projections
            .push(projection);
        self
    }

    pub(crate) fn read_only(
        workspace_root: impl Into<PathBuf>,
        parent_relay_socket: impl Into<PathBuf>,
        deadline_unix_millis: u64,
        helper_registration_nonce: impl Into<String>,
        containment_owner: ClaudeContainmentOwnerBinding,
    ) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadOnly),
            parent_relay_socket: parent_relay_socket.into(),
            deadline_unix_millis,
            helper_registration_nonce: helper_registration_nonce.into(),
            containment_owner,
        }
    }

    pub(crate) fn read_write(
        workspace_root: impl Into<PathBuf>,
        parent_relay_socket: impl Into<PathBuf>,
        deadline_unix_millis: u64,
        helper_registration_nonce: impl Into<String>,
        containment_owner: ClaudeContainmentOwnerBinding,
    ) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadWrite),
            parent_relay_socket: parent_relay_socket.into(),
            deadline_unix_millis,
            helper_registration_nonce: helper_registration_nonce.into(),
            containment_owner,
        }
    }

    pub(crate) fn with_writable_artifact_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_writable_artifact_root(root);
        self
    }

    pub(crate) fn with_resource_limits(mut self, limits: ProcessResourceLimits) -> Self {
        self.config = self.config.with_resource_limits(limits);
        self
    }

    pub(crate) fn with_visible_read_only_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_root(root);
        self
    }

    pub(crate) fn with_visible_read_only_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_file(file);
        self
    }

    pub(crate) fn with_visible_read_write_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_root(root);
        self
    }

    pub(crate) fn with_visible_read_write_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_file(file);
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_visible_read_write_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        self.config = self
            .config
            .with_external_codex_writable_file_capability(file, held_file)?;
        Ok(self)
    }

    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }

    #[cfg(target_os = "linux")]
    fn parent_relay_socket(&self) -> &Path {
        &self.parent_relay_socket
    }

    #[cfg(target_os = "linux")]
    const fn deadline_unix_millis(&self) -> u64 {
        self.deadline_unix_millis
    }

    #[cfg(target_os = "linux")]
    fn helper_registration_nonce(&self) -> &str {
        &self.helper_registration_nonce
    }

    #[cfg(target_os = "linux")]
    fn containment_owner(&self) -> &ClaudeContainmentOwnerBinding {
        &self.containment_owner
    }
}

impl ExternalCodexProfile {
    #[cfg(target_os = "linux")]
    pub(crate) fn with_writable_private_git_projection(
        mut self,
        projection: WritablePrivateGitProjection,
    ) -> Self {
        self.config
            .writable_private_git_projections
            .push(projection);
        self
    }

    pub(crate) fn read_write(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadWrite),
        }
    }

    pub(crate) fn read_only(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadOnly),
        }
    }

    pub(crate) fn with_writable_artifact_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_writable_artifact_root(root);
        self
    }

    pub(crate) fn with_resource_limits(mut self, limits: ProcessResourceLimits) -> Self {
        self.config = self.config.with_resource_limits(limits);
        self
    }

    pub(crate) fn with_visible_read_only_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_root(root);
        self
    }

    pub(crate) fn with_visible_read_only_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_file(file);
        self
    }

    pub(crate) fn with_visible_read_write_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_root(root);
        self
    }

    pub(crate) fn with_visible_read_write_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_file(file);
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_visible_read_write_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        self.config = self
            .config
            .with_external_codex_writable_file_capability(file, held_file)?;
        Ok(self)
    }

    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }

    pub(crate) fn writable_artifact_roots(&self) -> &[PathBuf] {
        &self.config.writable_artifact_roots
    }

    #[cfg(test)]
    pub(crate) fn workspace_access(&self) -> WorkspaceAccess {
        self.config.workspace_access
    }

    #[cfg(test)]
    pub(crate) fn visible_read_only_roots(&self) -> &[PathBuf] {
        &self.config.visible_read_only_roots
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn visible_read_only_files(&self) -> &[PathBuf] {
        &self.config.visible_read_only_files
    }

    #[cfg(test)]
    pub(crate) fn visible_read_write_roots(&self) -> &[PathBuf] {
        &self.config.visible_read_write_roots
    }

    #[cfg(test)]
    pub(crate) fn visible_read_write_files(&self) -> &[PathBuf] {
        &self.config.visible_read_write_files
    }
}

/// Outer Linux profile for an admitted Grok runtime. Grok may use local Unix streams while the
/// parent CLI reaches its provider, but it retains namespace and mount restrictions and the exact
/// workspace path boundary enforced for external-agent launches.
///
/// This is an opaque capability. External callers cannot construct one directly; the crate's
/// validated Grok launch path is the only authority that may create it.
///
/// ```compile_fail
/// use multi_agent_runtime_system::process_runner::ExternalGrokProfile;
/// let _profile = ExternalGrokProfile::read_write(".");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalGrokProfile {
    config: WorkspaceSandboxConfig,
}

/// Outer Linux profile for a managed Cursor ACP runtime. The networked vendor process receives
/// only the exact workspace and private runtime capabilities assembled by `external_agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCursorProfile {
    config: WorkspaceSandboxConfig,
}

impl ExternalCursorProfile {
    #[cfg(target_os = "linux")]
    pub(crate) fn with_writable_private_git_projection(
        mut self,
        projection: WritablePrivateGitProjection,
    ) -> Self {
        self.config
            .writable_private_git_projections
            .push(projection);
        self
    }

    pub(crate) fn read_only(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadOnly),
        }
    }

    pub(crate) fn read_write(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadWrite),
        }
    }

    pub(crate) fn with_resource_limits(mut self, limits: ProcessResourceLimits) -> Self {
        self.config = self.config.with_resource_limits(limits);
        self
    }

    pub(crate) fn with_visible_read_only_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_root(root);
        self
    }

    pub(crate) fn with_visible_read_only_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_file(file);
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_private_cursor_auth_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        self.config = self
            .config
            .with_external_cursor_private_home_file_capability(file, held_file)?;
        Ok(self)
    }

    pub(crate) fn with_visible_read_write_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_root(root);
        self
    }

    pub(crate) fn with_visible_read_write_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_file(file);
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_visible_read_write_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        self.config = self
            .config
            .with_external_codex_writable_file_capability(file, held_file)?;
        Ok(self)
    }

    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }
}

impl ExternalGrokProfile {
    #[cfg(target_os = "linux")]
    pub(crate) fn with_writable_private_git_projection(
        mut self,
        projection: WritablePrivateGitProjection,
    ) -> Self {
        self.config
            .writable_private_git_projections
            .push(projection);
        self
    }

    pub(crate) fn read_only(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadOnly),
        }
    }

    pub(crate) fn read_write(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace_root, WorkspaceAccess::ReadWrite),
        }
    }

    pub(crate) fn with_resource_limits(mut self, limits: ProcessResourceLimits) -> Self {
        self.config = self.config.with_resource_limits(limits);
        self
    }

    pub(crate) fn with_visible_read_only_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_root(root);
        self
    }

    pub(crate) fn with_visible_read_only_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_only_file(file);
        self
    }

    #[cfg(all(target_os = "linux", test))]
    pub(crate) fn with_visible_read_only_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        self.config = self
            .config
            .with_external_grok_read_only_file_capability(file, held_file)?;
        Ok(self)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_private_grok_home_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        file_name: impl Into<String>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        self.config = self
            .config
            .with_external_grok_private_home_file_capability(file, file_name, held_file)?;
        Ok(self)
    }

    pub(crate) fn with_visible_read_write_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_root(root);
        self
    }

    pub(crate) fn with_visible_read_write_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_visible_read_write_file(file);
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_visible_read_write_file_capability(
        mut self,
        file: impl Into<PathBuf>,
        held_file: Arc<File>,
    ) -> std::io::Result<Self> {
        self.config = self
            .config
            .with_external_codex_writable_file_capability(file, held_file)?;
        Ok(self)
    }

    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn writable_artifact_roots(&self) -> &[PathBuf] {
        &self.config.writable_artifact_roots
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn workspace_access(&self) -> WorkspaceAccess {
        self.config.workspace_access
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn visible_read_only_roots(&self) -> &[PathBuf] {
        &self.config.visible_read_only_roots
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn visible_read_only_files(&self) -> &[PathBuf] {
        &self.config.visible_read_only_files
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn visible_read_write_roots(&self) -> &[PathBuf] {
        &self.config.visible_read_write_roots
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn visible_read_write_files(&self) -> &[PathBuf] {
        &self.config.visible_read_write_files
    }
}

/// Only the owned Gemini launcher can construct this offline profile. It does
/// not confer provider-network or writable-workspace authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiOfflineBridgeProfile {
    config: WorkspaceSandboxConfig,
}

impl GeminiOfflineBridgeProfile {
    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) fn new(workspace: &Path, control: &Path, profile: &Path) -> Self {
        Self {
            config: WorkspaceSandboxConfig::new(workspace, WorkspaceAccess::ReadOnly)
                .with_isolated_host_view()
                .with_visible_read_only_root(Path::new("/nix/store"))
                .with_visible_read_only_root(control)
                .with_writable_artifact_root(profile),
        }
    }

    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }
}

/// Managed Gemini Worker profile with a private Unix control channel and bounded
/// provider network access. The candidate is the only writable workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiOnlineBridgeProfile {
    config: WorkspaceSandboxConfig,
}

#[cfg(target_os = "linux")]
impl GeminiOnlineBridgeProfile {
    pub(crate) fn new(
        workspace: &Path,
        workspace_access: WorkspaceAccess,
        control: &Path,
        profile: &Path,
    ) -> std::io::Result<Self> {
        let config = WorkspaceSandboxConfig::new(workspace, workspace_access)
            .with_isolated_host_view()
            .with_visible_read_only_root(Path::new("/nix/store"))
            .with_visible_read_only_root(control)
            .with_writable_artifact_root(profile);
        #[cfg(target_os = "linux")]
        let config = config.with_gemini_online_resolver()?;
        Ok(Self { config })
    }

    pub(crate) fn with_hidden_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_hidden_root(root);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SideEffectConfinementProfile {
    StrictOfflineWorkspace(StrictOfflineWorkspaceProfile),
    /// Source-bound Gemini bootstrap: offline, with one private Unix control channel.
    GeminiOfflineBridge(GeminiOfflineBridgeProfile),
    /// Selected-account Gemini Worker with verified online confinement.
    GeminiOnlineBridge(GeminiOnlineBridgeProfile),
    CursorProviderlessOfflineUds(CursorProviderlessOfflineUdsProfile),
    TrustedFixedNetwork(TrustedFixedNetworkProfile),
    ExternalCodex(ExternalCodexProfile),
    ExternalClaude(ExternalClaudeProfile),
    ExternalGrok(ExternalGrokProfile),
    ExternalCursor(ExternalCursorProfile),
    /// Explicit legacy compatibility. Results are never publishable.
    TrustedCompatibility,
}

impl SideEffectConfinementProfile {
    pub const fn kind(&self) -> SideEffectConfinementProfileKind {
        match self {
            Self::GeminiOfflineBridge(_) => SideEffectConfinementProfileKind::GeminiOfflineBridge,
            Self::GeminiOnlineBridge(_) => SideEffectConfinementProfileKind::GeminiOnlineBridge,
            Self::StrictOfflineWorkspace(_) => {
                SideEffectConfinementProfileKind::StrictOfflineWorkspace
            }
            Self::CursorProviderlessOfflineUds(_) => {
                SideEffectConfinementProfileKind::CursorProviderlessOfflineUds
            }
            Self::TrustedFixedNetwork(_) => SideEffectConfinementProfileKind::TrustedFixedNetwork,
            Self::ExternalCodex(_) => SideEffectConfinementProfileKind::ExternalCodex,
            Self::ExternalClaude(_) => SideEffectConfinementProfileKind::ExternalClaude,
            Self::ExternalGrok(_) => SideEffectConfinementProfileKind::ExternalGrok,
            Self::ExternalCursor(_) => SideEffectConfinementProfileKind::ExternalCursor,
            Self::TrustedCompatibility => SideEffectConfinementProfileKind::TrustedCompatibility,
        }
    }

    fn workspace_config(&self) -> Option<&WorkspaceSandboxConfig> {
        match self {
            Self::GeminiOfflineBridge(profile) => Some(&profile.config),
            Self::GeminiOnlineBridge(profile) => Some(&profile.config),
            Self::StrictOfflineWorkspace(profile) => Some(&profile.config),
            Self::CursorProviderlessOfflineUds(profile) => Some(&profile.config),
            Self::TrustedFixedNetwork(profile) => Some(&profile.config),
            Self::ExternalCodex(profile) => Some(&profile.config),
            Self::ExternalClaude(profile) => Some(&profile.config),
            Self::ExternalGrok(profile) => Some(&profile.config),
            Self::ExternalCursor(profile) => Some(&profile.config),
            Self::TrustedCompatibility => None,
        }
    }

    #[cfg(target_os = "linux")]
    fn external_claude(&self) -> Option<&ExternalClaudeProfile> {
        match self {
            Self::ExternalClaude(profile) => Some(profile),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCapture {
    pub max_bytes: usize,
    pub tee_path: Option<PathBuf>,
    pub max_tee_bytes: usize,
}

impl StreamCapture {
    pub const fn bounded(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            tee_path: None,
            max_tee_bytes: DEFAULT_MAX_TEE_BYTES,
        }
    }

    pub fn tee_to(mut self, path: impl Into<PathBuf>) -> Self {
        self.tee_path = Some(path.into());
        self
    }

    pub const fn with_tee_limit(mut self, max_tee_bytes: usize) -> Self {
        self.max_tee_bytes = max_tee_bytes;
        self
    }
}

/// Where the strict Linux backend publishes a private runtime file once the unit's guardian is
/// confirmed waiting for its environment.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivateRuntimeFileDestination {
    /// The owner-private systemd RuntimeDirectory that also carries the environment file.
    RuntimeDirectory,
    /// The parent-owned Codex home selected with [`ProcessSpec::with_staged_codex_home`].
    StagedCodexHome,
}

#[cfg(target_os = "linux")]
#[derive(Clone, PartialEq, Eq)]
struct PrivateRuntimeFile {
    name: String,
    bytes: Vec<u8>,
    destination: PrivateRuntimeFileDestination,
}

#[cfg(target_os = "linux")]
impl fmt::Debug for PrivateRuntimeFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateRuntimeFile")
            .field("name", &self.name)
            .field(
                "bytes",
                &format_args!("<redacted:{} bytes>", self.bytes.len()),
            )
            .field("destination", &self.destination)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    pub(crate) read_only_input_snapshots: Vec<ReadOnlyInputSnapshot>,
    pub label: String,
    pub command: ProcessCommand,
    pub current_dir: PathBuf,
    pub environment: EnvironmentMode,
    /// Explicit MARS lifecycle identity for a provider-backed agent process. When present, the
    /// shared runner stamps its run/task environment and registers the exact launched PID.
    pub agent_lifecycle: Option<AgentLaunchMetadata>,
    /// Required by default. Use [`ProcessSpec::with_containment`] to make a trusted compatibility
    /// decision explicit at the call site.
    pub containment: ContainmentPolicy,
    /// Filesystem, socket, network, and resource confinement is independent of process-tree
    /// ownership. Strict offline workspace confinement is the default.
    pub side_effects: SideEffectConfinementProfile,
    pub stdin: StdinMode,
    pub max_stdin_bytes: usize,
    /// Replace HOME and TMPDIR with this run's owner-private systemd RuntimeDirectory. This is
    /// available only with the strict Linux backend and avoids unmanaged temporary homes.
    pub private_runtime_home: bool,
    /// Point CODEX_HOME at the same owner-private RuntimeDirectory.
    pub private_runtime_codex_home: bool,
    /// Point GROK_HOME at the same owner-private RuntimeDirectory. Admitted host auth/config
    /// capabilities may be projected as read-only leaves below this otherwise writable home.
    pub private_runtime_grok_home: bool,
    /// One host-directed headless continuation inside the same contained unit/home.
    pub(crate) grok_worker_continuation: bool,
    /// Point HOME at the owner-private RuntimeDirectory, force Cursor's documented file credential
    /// store, and expose the unit-owned parent socket path. `ExternalCursor` may project its exact
    /// auth leaf read-only; the providerless offline-UDS profile leaves the private home empty.
    pub private_runtime_cursor_home: bool,
    /// Point CODEX_HOME at a parent-owned directory that outlives the transient unit so the
    /// parent can read Codex session evidence after exit. The caller must place it below a
    /// root the unit already binds read-write; the strict Linux backend fails closed otherwise.
    /// Mutually exclusive with `private_runtime_codex_home`.
    staged_codex_home: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    private_runtime_files: Vec<PrivateRuntimeFile>,
    pinned_direct: Option<PinnedDirectCommand>,
    /// Total operation deadline starting at [`run_process`] entry. It covers containment-slot
    /// acquisition, pre-start setup, start-gate release, and command execution. Bounded cleanup may
    /// extend the return past this deadline to prove that no owned process remains. On strict Linux
    /// runs this value also sizes the independent orphan-safety fuse. With active-session gating,
    /// holds do not consume the runner budget and the orphan fuse keeps a fixed wall-clock limit.
    pub timeout: Option<Duration>,
    /// An enclosing operation may already have spent part of its budget preparing this spec.
    absolute_deadline: Option<Instant>,
    active_session_wall_deadline: Option<Instant>,
    active_session_unix_deadline_millis: Option<u64>,
    active_session_low_load: bool,
    active_session_gate_config: Option<ActiveSessionGateConfig>,
    active_session_gate_run_dir: Option<PathBuf>,
    pub stdout: StreamCapture,
    pub stderr: StreamCapture,
    /// Optional nested-worker usage journal harvested after the child returns. When set, the
    /// runner stamps [`MARS_NESTED_USAGE_JOURNAL_ENV`] and [`MARS_PARENT_SPAN_ID_ENV`] so a nested
    /// Fake or CLI worker can emit role-tagged usage across the process boundary.
    pub nested_usage: Option<NestedUsageRequest>,
    /// Opaque consumed mechanical-executor proof. Public constructors cannot set
    /// this. Clone shares the consume slot so a second spawn cannot reuse it.
    mechanical_executor_proof: Option<ConsumedMechanicalExecutorProof>,
}

#[derive(Clone, PartialEq, Eq)]
struct PinnedDirectCommand {
    executable: PinnedDirectExecutable,
    program: PathBuf,
    arguments: Vec<OsString>,
}

impl fmt::Debug for PinnedDirectCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PinnedDirectCommand")
            .field("executable", &"<redacted capability>")
            .field("program", &"<redacted>")
            .field(
                "arguments",
                &format_args!("<redacted:{} entries>", self.arguments.len()),
            )
            .finish()
    }
}

impl PinnedDirectCommand {
    fn validate_command(&self, command: &ProcessCommand) -> io::Result<()> {
        let ProcessCommand::Direct { program, args } = command else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned executable capability requires a direct command",
            ));
        };
        if program != &self.program
            || args != &self.arguments
            || !self.executable.matches_program(program)?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct command changed after executable identity was pinned",
            ));
        }
        self.executable.validated_launch_helper_path().map(|_| ())
    }
}

impl ProcessSpec {
    pub fn shell(
        label: impl Into<String>,
        shell: Shell,
        command: impl Into<String>,
        current_dir: impl Into<PathBuf>,
        capture_limit_bytes: usize,
    ) -> Self {
        let current_dir = current_dir.into();
        Self {
            label: label.into(),
            command: ProcessCommand::Shell {
                shell,
                command: command.into(),
            },
            current_dir: current_dir.clone(),
            environment: EnvironmentMode::Inherit,
            agent_lifecycle: None,
            containment: ContainmentPolicy::Required,
            side_effects: SideEffectConfinementProfile::StrictOfflineWorkspace(
                StrictOfflineWorkspaceProfile::read_write(current_dir),
            ),
            stdin: StdinMode::Inherit,
            max_stdin_bytes: DEFAULT_MAX_STDIN_BYTES,
            private_runtime_home: false,
            private_runtime_codex_home: false,
            private_runtime_grok_home: false,
            grok_worker_continuation: false,
            private_runtime_cursor_home: false,
            staged_codex_home: None,
            #[cfg(target_os = "linux")]
            private_runtime_files: Vec::new(),
            read_only_input_snapshots: Vec::new(),
            pinned_direct: None,
            timeout: None,
            absolute_deadline: None,
            active_session_wall_deadline: None,
            active_session_unix_deadline_millis: None,
            active_session_low_load: false,
            active_session_gate_config: None,
            active_session_gate_run_dir: None,
            stdout: StreamCapture::bounded(capture_limit_bytes),
            stderr: StreamCapture::bounded(capture_limit_bytes),
            nested_usage: None,
            mechanical_executor_proof: None,
        }
    }

    pub fn direct(
        label: impl Into<String>,
        program: impl Into<PathBuf>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
        current_dir: impl Into<PathBuf>,
        capture_limit_bytes: usize,
    ) -> Self {
        let current_dir = current_dir.into();
        Self {
            label: label.into(),
            command: ProcessCommand::Direct {
                program: program.into(),
                args: args.into_iter().map(Into::into).collect(),
            },
            current_dir: current_dir.clone(),
            environment: EnvironmentMode::Inherit,
            agent_lifecycle: None,
            containment: ContainmentPolicy::Required,
            side_effects: SideEffectConfinementProfile::StrictOfflineWorkspace(
                StrictOfflineWorkspaceProfile::read_write(current_dir),
            ),
            stdin: StdinMode::Inherit,
            max_stdin_bytes: DEFAULT_MAX_STDIN_BYTES,
            private_runtime_home: false,
            private_runtime_codex_home: false,
            private_runtime_grok_home: false,
            grok_worker_continuation: false,
            private_runtime_cursor_home: false,
            staged_codex_home: None,
            #[cfg(target_os = "linux")]
            private_runtime_files: Vec::new(),
            read_only_input_snapshots: Vec::new(),
            pinned_direct: None,
            timeout: None,
            absolute_deadline: None,
            active_session_wall_deadline: None,
            active_session_unix_deadline_millis: None,
            active_session_low_load: false,
            active_session_gate_config: None,
            active_session_gate_run_dir: None,
            stdout: StreamCapture::bounded(capture_limit_bytes),
            stderr: StreamCapture::bounded(capture_limit_bytes),
            nested_usage: None,
            mechanical_executor_proof: None,
        }
    }

    pub fn with_environment(mut self, environment: EnvironmentMode) -> Self {
        self.environment = environment;
        self
    }

    /// Marks this spec as a MARS-managed agent launch.
    ///
    /// Environment stamping is applied both here for inspectable built-spec evidence and again at
    /// [`run_process`] entry so later builder calls cannot accidentally discard the identifiers.
    /// This does not copy, clear, or invent a mechanical-executor proof.
    pub fn with_agent_lifecycle(mut self, metadata: AgentLaunchMetadata) -> Self {
        stamp_agent_lifecycle_environment(&mut self.environment, &metadata);
        self.agent_lifecycle = Some(metadata);
        self
    }

    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) fn with_consumed_mechanical_executor_proof(
        mut self,
        proof: ConsumedMechanicalExecutorProof,
    ) -> Self {
        self.mechanical_executor_proof = Some(proof);
        self
    }

    pub(crate) fn attach_consumed_mechanical_executor_proof(
        &mut self,
        proof: ConsumedMechanicalExecutorProof,
    ) {
        self.mechanical_executor_proof = Some(proof);
    }

    fn take_mechanical_executor_proof(&mut self) -> Option<ConsumedMechanicalExecutorProof> {
        self.mechanical_executor_proof.take()
    }

    // This capability is intentionally crate-internal and is consumed only by callers that opt
    // into pathname-identity pinning.
    #[allow(dead_code)]
    pub(crate) fn with_pinned_direct_executable(
        mut self,
        executable: PinnedDirectExecutable,
    ) -> io::Result<Self> {
        let ProcessCommand::Direct { program, args } = &self.command else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned executable capability requires a direct command",
            ));
        };
        if !executable.matches_program(program)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned executable capability did not match the direct command",
            ));
        }
        self.pinned_direct = Some(PinnedDirectCommand {
            executable,
            program: program.clone(),
            arguments: args.clone(),
        });
        Ok(self)
    }

    fn command_display(&self) -> String {
        match &self.pinned_direct {
            Some(pinned) => format!(
                "<pinned direct executable; {} arguments redacted>",
                pinned.arguments.len()
            ),
            None => self.command.display(),
        }
    }

    pub fn with_containment(mut self, containment: ContainmentPolicy) -> Self {
        self.containment = containment;
        if containment == ContainmentPolicy::TrustedBestEffort {
            self.side_effects = SideEffectConfinementProfile::TrustedCompatibility;
        }
        self
    }

    pub fn with_side_effect_confinement(
        mut self,
        side_effects: SideEffectConfinementProfile,
    ) -> Self {
        self.side_effects = side_effects;
        self
    }

    pub fn with_stdin(mut self, stdin: StdinMode) -> Self {
        self.stdin = stdin;
        self
    }

    pub const fn with_stdin_limit(mut self, max_stdin_bytes: usize) -> Self {
        self.max_stdin_bytes = max_stdin_bytes;
        self
    }

    pub const fn with_private_runtime_home(mut self, enabled: bool) -> Self {
        self.private_runtime_home = enabled;
        self
    }

    pub const fn with_private_runtime_codex_home(mut self, enabled: bool) -> Self {
        self.private_runtime_codex_home = enabled;
        self
    }

    pub const fn with_private_runtime_grok_home(mut self, enabled: bool) -> Self {
        self.private_runtime_grok_home = enabled;
        self
    }

    pub const fn with_private_runtime_cursor_home(mut self, enabled: bool) -> Self {
        self.private_runtime_cursor_home = enabled;
        self
    }

    /// Points CODEX_HOME at a parent-owned directory that survives unit teardown.
    ///
    /// The strict Linux backend requires the directory to sit below a root the unit already
    /// binds read-write and refuses the launch otherwise. Other backends refuse it exactly like
    /// the RuntimeDirectory-backed private homes.
    pub(crate) fn with_staged_codex_home(mut self, home: impl Into<PathBuf>) -> Self {
        self.staged_codex_home = Some(home.into());
        self
    }

    #[cfg(test)]
    pub(crate) fn staged_codex_home(&self) -> Option<&Path> {
        self.staged_codex_home.as_deref()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_private_runtime_file(
        mut self,
        name: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        self.private_runtime_files.push(PrivateRuntimeFile {
            name: name.into(),
            bytes,
            destination: PrivateRuntimeFileDestination::RuntimeDirectory,
        });
        self
    }

    /// Publishes a private file below the staged Codex home with the same late-publication and
    /// post-exit removal lifecycle as [`ProcessSpec::with_private_runtime_file`].
    #[cfg(target_os = "linux")]
    pub(crate) fn with_staged_codex_home_file(
        mut self,
        name: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        self.private_runtime_files.push(PrivateRuntimeFile {
            name: name.into(),
            bytes,
            destination: PrivateRuntimeFileDestination::StagedCodexHome,
        });
        self
    }

    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    pub(crate) fn with_absolute_deadline(mut self, deadline: Instant) -> Self {
        self.absolute_deadline = Some(deadline);
        self
    }

    /// Enforces a fixed provider or transport cutoff even while the owned tree is held.
    pub fn with_active_session_wall_deadline(mut self, deadline: Instant) -> Self {
        self.active_session_wall_deadline = Some(
            self.active_session_wall_deadline
                .map_or(deadline, |previous| previous.min(deadline)),
        );
        self
    }

    /// Also checks the original Unix epoch cutoff against the current system clock.
    pub fn with_active_session_unix_deadline_millis(mut self, deadline: u64) -> Self {
        self.active_session_unix_deadline_millis = Some(
            self.active_session_unix_deadline_millis
                .map_or(deadline, |previous| previous.min(deadline)),
        );
        self
    }

    fn elapsed_deadline(&self, started: Instant) -> Result<Option<Instant>, ProcessRunError> {
        self.timeout
            .map(|timeout| {
                started.checked_add(timeout).ok_or_else(|| {
                    setup_timeout_error(
                        &self.label,
                        &self.command_display(),
                        "timeout validation",
                        "requested duration exceeds the platform Instant range",
                    )
                    .mark_setup_timeout_before_spawn()
                })
            })
            .transpose()
    }

    fn wall_deadline(&self) -> Option<Instant> {
        earliest_deadline(self.absolute_deadline, self.active_session_wall_deadline)
    }

    #[cfg(all(test, target_os = "linux"))]
    fn operation_deadline(&self, started: Instant) -> Result<Option<Instant>, ProcessRunError> {
        Ok(earliest_deadline(
            self.elapsed_deadline(started)?,
            self.wall_deadline(),
        ))
    }

    pub fn with_stdout(mut self, stdout: StreamCapture) -> Self {
        self.stdout = stdout;
        self
    }

    pub fn with_stderr(mut self, stderr: StreamCapture) -> Self {
        self.stderr = stderr;
        self
    }

    /// Exempts a bounded, internal read-only probe from the worker launch gate.
    pub(crate) fn with_active_session_low_load(mut self) -> Self {
        self.active_session_low_load = true;
        self
    }

    /// Sets the active-session detector for this launch, overriding the runner environment.
    /// Invalid configuration causes an error before spawn.
    pub fn with_active_session_gate_config(mut self, config: ActiveSessionGateConfig) -> Self {
        self.active_session_gate_config = Some(config);
        self
    }

    /// Places active-session receipts in an existing standalone run artifact directory.
    /// A bound supervisor records receipts through its own artifact writer.
    pub fn with_active_session_gate_run_dir(mut self, run_dir: impl Into<PathBuf>) -> Self {
        self.active_session_gate_run_dir = Some(run_dir.into());
        self
    }

    /// Observe nested-worker usage through a parent-owned journal after the child returns.
    pub fn with_nested_usage(mut self, request: NestedUsageRequest) -> Self {
        stamp_nested_usage_environment(&mut self.environment, &request);
        self.nested_usage = Some(request);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapturedBytes {
    bytes: Vec<u8>,
    truncated: bool,
}

impl CapturedBytes {
    /// Bounded bytes already validated/captured by a parent-owned protocol.
    pub(crate) fn from_bounded_protocol(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            truncated: false,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(bytes: impl Into<Vec<u8>>) -> Self {
        Self::from_bytes_with_truncation_for_test(bytes, false)
    }

    #[cfg(test)]
    pub(crate) fn from_bytes_with_truncation_for_test(
        bytes: impl Into<Vec<u8>>,
        truncated: bool,
    ) -> Self {
        Self {
            bytes: bytes.into(),
            truncated,
        }
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn summarize_chars(&self, max_chars: usize) -> CapturedText {
        let text = String::from_utf8_lossy(&self.bytes);
        let mut chars = text.chars();
        let value = chars.by_ref().take(max_chars).collect::<String>();
        CapturedText {
            text: value,
            truncated: self.truncated || chars.next().is_some(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapturedText {
    pub text: String,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct ProcessOutput {
    pub status: Option<ExitStatus>,
    pub duration: Duration,
    pub timed_out: bool,
    pub process_tree: ProcessTreeEvidence,
    pub side_effects: SideEffectConfinementEvidence,
    pub stdout: CapturedBytes,
    pub stderr: CapturedBytes,
    pub process_error: Option<String>,
    pub stdin_error: Option<String>,
}

/// In-memory proof only. No public constructor or wire representation exists.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReadOnlyFilesystemEvidence {
    #[cfg(target_os = "linux")]
    facts: Arc<AppliedReadOnlyFilesystem>,
    #[cfg(target_os = "linux")]
    native_entry: Option<Arc<crate::pinned_exec::PreparedNativeEntry>>,
    #[cfg(not(target_os = "linux"))]
    unavailable: std::convert::Infallible,
}

impl ReadOnlyFilesystemEvidence {
    /// Digest of the delivered pinned executable/argv/environment descriptor, if present.
    /// Available only through settled filesystem custody; not native-control/source authority.
    pub(crate) fn pinned_descriptor_digest(&self) -> Option<&str> {
        #[cfg(target_os = "linux")]
        {
            self.facts.pinned_descriptor_digest.as_deref()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
}

impl fmt::Debug for ReadOnlyFilesystemEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReadOnlyFilesystemEvidence(<redacted>)")
    }
}

/// Keeps submission credentials private until the exact submitting caller matches.
pub(crate) struct SettledProcessCapture {
    output: ProcessOutput,
    #[cfg(target_os = "linux")]
    read_only: Option<Box<SettledReadOnlyFilesystem>>,
}

impl SettledProcessCapture {
    pub(crate) fn into_output(self) -> ProcessOutput {
        self.output
    }

    pub(crate) fn into_parts_for_spec(
        self,
        submitted: &ProcessSpec,
    ) -> (ProcessOutput, Option<ReadOnlyFilesystemEvidence>) {
        #[cfg(target_os = "linux")]
        let evidence = self.read_only.and_then(|binding| {
            if binding.submitted.as_ref() != submitted {
                return None;
            }
            // Matching consumes both full specifications, including credential capabilities.
            let VerifiedReadOnlyFilesystem { prepared, evidence } = *binding.verified;
            drop(prepared);
            if evidence
                .native_entry
                .as_ref()
                .is_some_and(|entry| entry.revalidate().is_err())
            {
                return None;
            }
            Some(evidence)
        });
        #[cfg(not(target_os = "linux"))]
        let evidence = {
            let _ = submitted;
            None
        };
        (self.output, evidence)
    }
}

#[cfg(target_os = "linux")]
struct SettledReadOnlyFilesystem {
    submitted: Box<ProcessSpec>,
    verified: Box<VerifiedReadOnlyFilesystem>,
}

#[cfg(target_os = "linux")]
fn filesystem_capture_ready(output: &ProcessOutput, cancelled: bool) -> bool {
    output.status.is_some()
        && !output.timed_out
        && !cancelled
        && output.process_error.is_none()
        && output.stdin_error.is_none()
}

/// Result of one bounded interaction with a contained process.
///
/// Process ownership and confinement evidence are identical to [`ProcessOutput`]. The protocol
/// result is separate so a malformed or lost protocol cannot erase proof that the owned process
/// tree was cleaned up.
#[derive(Debug)]
pub(crate) struct InteractiveProcessOutput<T> {
    pub(crate) process: ProcessOutput,
    pub(crate) interaction: Result<T, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InteractiveProcessRead {
    Line,
    Timeout,
    Eof,
}

#[derive(Debug, Clone)]
pub struct ProcessFailureEvidence {
    pub stdout: CapturedBytes,
    pub stderr: CapturedBytes,
    pub process_tree: ProcessTreeEvidence,
    pub side_effects: SideEffectConfinementEvidence,
    pub process_error: Option<String>,
    pub stdin_error: Option<String>,
}

impl ProcessFailureEvidence {
    pub(crate) fn rollback_verified(&self) -> bool {
        self.process_rollback_verified() && self.side_effects.is_verified()
    }

    fn process_rollback_verified(&self) -> bool {
        self.process_tree.is_verified_empty()
            && self.process_error.is_none()
            && self.stdin_error.is_none()
    }
}

/// Live rollback evidence from the runner, never reconstructed from error text.
#[derive(Debug, Error)]
#[error("{message}")]
struct PreReleaseRollbackFailure {
    message: String,
    evidence: ProcessFailureEvidence,
}

#[derive(Debug, Error)]
#[error("{0}")]
struct PreSpawnSetupTimeout(#[source] io::Error);

impl fmt::Display for ProcessFailureEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stdout = self.stdout.summarize_chars(512);
        let stderr = self.stderr.summarize_chars(512);
        write!(
            formatter,
            "stdout={:?}{}; stderr={:?}{}",
            stdout.text,
            if stdout.truncated { " (truncated)" } else { "" },
            stderr.text,
            if stderr.truncated { " (truncated)" } else { "" }
        )?;
        write!(
            formatter,
            "; process_tree={:?}; side_effects={:?}",
            self.process_tree, self.side_effects
        )?;
        if let Some(error) = &self.process_error {
            write!(formatter, "; process cleanup: {error}")?;
        }
        if let Some(error) = &self.stdin_error {
            write!(formatter, "; stdin: {error}")?;
        }
        Ok(())
    }
}

impl ProcessOutput {
    pub fn duration_ms(&self) -> u64 {
        duration_millis(self.duration)
    }

    pub fn safety_evidence_verified(&self) -> bool {
        self.process_tree.is_verified_empty() && self.side_effects.is_verified()
    }

    pub fn safety_sensitive_succeeded(&self) -> bool {
        self.status.is_some_and(|status| status.success())
            && !self.timed_out
            && self.process_error.is_none()
            && self.stdin_error.is_none()
            && self.safety_evidence_verified()
    }
}

#[derive(Debug, Error)]
pub enum ProcessRunError {
    #[error("{label} ({command}) was cancelled during {phase}")]
    Cancelled {
        label: String,
        command: String,
        phase: &'static str,
        evidence: Option<Box<ProcessFailureEvidence>>,
    },
    #[error("failed to open {stream} tee for {label} at {path}: {source}")]
    OpenTee {
        label: String,
        stream: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "stdout and stderr tee paths for {label} refer to the same file: {stdout} and {stderr}"
    )]
    TeeConflict {
        label: String,
        stdout: PathBuf,
        stderr: PathBuf,
    },
    /// The runner has not successfully spawned a child when this is returned.
    #[error("failed to spawn {label} ({command}) in {current_dir}: {source}")]
    Spawn {
        label: String,
        command: String,
        current_dir: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("required process containment is unavailable for {label} ({command}): {source}")]
    ContainmentUnavailable {
        label: String,
        command: String,
        #[source]
        source: std::io::Error,
    },
    /// The total operation budget expired while the requested command was still behind its start
    /// gate. A spawned containment wrapper can carry verified or uncertain rollback evidence.
    #[error("{label} ({command}) timed out before command start during {phase}: {source}")]
    SetupTimeout {
        label: String,
        command: String,
        phase: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to query {label} ({command}) status: {source}; retained evidence: {evidence}")]
    Wait {
        label: String,
        command: String,
        evidence: Box<ProcessFailureEvidence>,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to establish process-tree ownership for {label} ({command}): {source}")]
    ProcessOwnership {
        label: String,
        command: String,
        #[source]
        source: std::io::Error,
    },
    #[error("sandbox environment is unavailable for {label} ({command}): {failure}")]
    EnvironmentFailure {
        label: String,
        command: String,
        failure: Box<EnvironmentFailure>,
        target_process_started: bool,
    },
    #[error("failed to prepare cancellable child I/O for {label} ({command}): {source}")]
    IoSetup {
        label: String,
        command: String,
        #[source]
        source: std::io::Error,
    },
    #[error("stdin for {label} exceeds the configured {limit} byte limit ({actual} bytes)")]
    StdinTooLarge {
        label: String,
        limit: usize,
        actual: usize,
    },
}

impl ProcessRunError {
    /// Containment was attempted before this refusal, without evidence of a live
    /// target. Keep it descriptive; it cannot confirm cleanup or grant custody.
    pub(crate) fn pre_release_refusal_evidence(
        &self,
        profile: SideEffectConfinementProfileKind,
    ) -> Option<ProcessFailureEvidence> {
        matches!(self, Self::SetupTimeout { .. } | Self::TeeConflict { .. }).then(|| {
            self.pre_release_rollback_evidence()
                .cloned()
                .unwrap_or_else(|| ProcessFailureEvidence {
                    stdout: CapturedBytes::default(),
                    stderr: CapturedBytes::default(),
                    process_tree: ProcessTreeEvidence::Unverified(
                        ContainmentBackend::SystemdUserService,
                    ),
                    side_effects: SideEffectConfinementEvidence::Unverified(profile),
                    process_error: None,
                    stdin_error: None,
                })
        })
    }

    pub(crate) fn agent_registration_failed(
        label: String,
        command: String,
        message: String,
        evidence: ProcessFailureEvidence,
    ) -> Self {
        Self::ProcessOwnership {
            label,
            command,
            source: std::io::Error::other(PreReleaseRollbackFailure { message, evidence }),
        }
    }

    pub(crate) fn pre_release_rollback_evidence(&self) -> Option<&ProcessFailureEvidence> {
        let source = match self {
            Self::ProcessOwnership { source, .. }
            | Self::IoSetup { source, .. }
            | Self::SetupTimeout { source, .. } => source,
            _ => return None,
        };
        source
            .get_ref()?
            .downcast_ref::<PreReleaseRollbackFailure>()
            .map(|failure| &failure.evidence)
    }

    pub(crate) fn setup_timeout_definitely_before_process_start(&self) -> bool {
        let Self::SetupTimeout { source, .. } = self else {
            return false;
        };
        if let Some(evidence) = self.pre_release_rollback_evidence() {
            // The gate had not released the target. Proving the wrapper is gone
            // does not require attesting to a sandbox the target never entered.
            return evidence.process_rollback_verified();
        }
        source
            .get_ref()
            .is_some_and(|source| source.is::<PreSpawnSetupTimeout>())
    }

    pub(crate) fn mark_setup_timeout_before_spawn(mut self) -> Self {
        if let Self::SetupTimeout { source, .. } = &mut self {
            let original = std::mem::replace(source, io::ErrorKind::TimedOut.into());
            *source = io::Error::new(original.kind(), PreSpawnSetupTimeout(original));
        }
        self
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn with_setup_timeout_rollback(mut self, child: &mut Child, cleanup: TreeCleanup) -> Self {
        if let Self::SetupTimeout {
            label,
            phase,
            source,
            ..
        } = &mut self
        {
            *source = io::Error::new(
                source.kind(),
                pre_release_rollback_failure(child, label, phase, source.to_string(), cleanup),
            );
        }
        self
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn pre_release_io_setup_for_test(evidence: ProcessFailureEvidence) -> Self {
        Self::IoSetup {
            label: "fixture target".to_string(),
            command: "fixture".to_string(),
            source: std::io::Error::other(PreReleaseRollbackFailure {
                message: "fixture pre-release refusal".to_string(),
                evidence,
            }),
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn pre_release_setup_timeout_for_test(evidence: ProcessFailureEvidence) -> Self {
        Self::SetupTimeout {
            label: "fixture target".to_string(),
            command: "fixture".to_string(),
            phase: "agent lifecycle PID capture",
            source: io::Error::other(PreReleaseRollbackFailure {
                message: "fixture PID capture timeout".to_string(),
                evidence,
            }),
        }
    }

    /// Typed pre-spawn failure when Required Linux containment cannot find a
    /// delegated systemd user manager.
    ///
    /// GitHub-hosted runners typically land in
    /// `/system.slice/hosted-compute-agent.service`. Callers that can honestly
    /// continue under [`ContainmentPolicy::TrustedBestEffort`] should branch on
    /// this instead of skipping the requested body.
    pub fn is_missing_delegated_user_manager(&self) -> bool {
        missing_delegated_user_manager_failure(self).is_some()
    }
}

pub fn run_process(spec: ProcessSpec) -> Result<ProcessOutput, ProcessRunError> {
    run_process_cancellable(spec, &ProcessCancellation::new())
}

pub fn run_process_cancellable(
    spec: ProcessSpec,
    cancellation: &ProcessCancellation,
) -> Result<ProcessOutput, ProcessRunError> {
    run_process_cancellable_with_filesystem_evidence(spec, cancellation)
        .map(SettledProcessCapture::into_output)
}

pub(crate) fn run_process_cancellable_with_filesystem_evidence(
    spec: ProcessSpec,
    cancellation: &ProcessCancellation,
) -> Result<SettledProcessCapture, ProcessRunError> {
    run_process_cancellable_with_interaction(
        spec,
        cancellation,
        None,
        ProcessStartGateCallbacks::default(),
    )
}

/// Runs one process after invoking a narrow owner callback while strict containment is attached
/// and its target remains blocked at the execution gate.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn run_process_cancellable_with_start_gate<F>(
    spec: ProcessSpec,
    cancellation: &ProcessCancellation,
    mut prepare: F,
) -> Result<ProcessOutput, ProcessRunError>
where
    F: FnMut(&ContainedProcessStartGate<'_>) -> Result<(), String>,
{
    run_process_cancellable_with_start_gate_and_filesystem_evidence(
        spec,
        cancellation,
        ProcessStartGateCallbacks {
            prepare: Some(&mut prepare),
            validate: None,
        },
    )
    .map(SettledProcessCapture::into_output)
}

#[cfg(target_os = "linux")]
pub(crate) fn run_process_cancellable_with_start_gate_and_filesystem_evidence(
    spec: ProcessSpec,
    cancellation: &ProcessCancellation,
    start_gate: ProcessStartGateCallbacks<'_>,
) -> Result<SettledProcessCapture, ProcessRunError> {
    run_process_cancellable_with_interaction(spec, cancellation, None, start_gate)
}

/// Runs one bounded interactive protocol inside the normal contained process lifecycle.
///
/// The handler is invoked synchronously after the exact same preflight, containment attachment,
/// lifecycle registration, tee validation, and start gate as [`run_process_cancellable`]. It can
/// neither obtain nor retain the child or its stdio handles. Returning from the handler closes
/// stdin and the normal runner loop then reaps the process, verifies the owned tree is empty, and
/// returns the ordinary confinement evidence.
pub(crate) fn run_process_interactive<T, F>(
    mut spec: ProcessSpec,
    cancellation: &ProcessCancellation,
    mut handler: F,
) -> Result<InteractiveProcessOutput<T>, ProcessRunError>
where
    F: FnMut(&mut ContainedProcessSession<'_>) -> Result<T, String>,
{
    spec.stdin = StdinMode::Interactive;
    let mut interaction = None;
    let mut adapter = |session: &mut ContainedProcessSession<'_>| {
        interaction = Some(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(session)))
                .unwrap_or_else(|_| {
                    Err("contained interactive handler panicked; details redacted".to_string())
                }),
        );
    };
    let process = run_process_cancellable_with_interaction(
        spec,
        cancellation,
        Some(&mut adapter),
        ProcessStartGateCallbacks::default(),
    )?
    .into_output();
    let interaction = interaction.ok_or_else(|| ProcessRunError::IoSetup {
        label: "interactive process".to_string(),
        command: "<redacted>".to_string(),
        source: std::io::Error::other(
            "contained interactive handler was not invoked after successful setup",
        ),
    })?;
    Ok(InteractiveProcessOutput {
        process,
        interaction,
    })
}

/// Runs one bounded interactive protocol after an owner callback has attached
/// launch-scoped state while the strictly contained child remains blocked.
#[cfg(target_os = "linux")]
pub(crate) fn run_process_interactive_with_start_gate<T, F>(
    mut spec: ProcessSpec,
    cancellation: &ProcessCancellation,
    start_gate: ProcessStartGateCallbacks<'_>,
    mut handler: F,
) -> Result<InteractiveProcessOutput<T>, ProcessRunError>
where
    F: FnMut(&mut ContainedProcessSession<'_>) -> Result<T, String>,
{
    spec.stdin = StdinMode::Interactive;
    let mut interaction = None;
    let mut adapter = |session: &mut ContainedProcessSession<'_>| {
        interaction = Some(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(session)))
                .unwrap_or_else(|_| {
                    Err("contained interactive handler panicked; details redacted".to_string())
                }),
        );
    };
    let process = run_process_cancellable_with_interaction(
        spec,
        cancellation,
        Some(&mut adapter),
        start_gate,
    )?
    .into_output();
    let interaction = interaction.ok_or_else(|| ProcessRunError::IoSetup {
        label: "interactive process".to_string(),
        command: "<redacted>".to_string(),
        source: std::io::Error::other(
            "contained interactive handler was not invoked after successful setup",
        ),
    })?;
    Ok(InteractiveProcessOutput {
        process,
        interaction,
    })
}

type ProcessStartGateCallback<'callback> =
    dyn for<'gate> FnMut(&ContainedProcessStartGate<'gate>) -> Result<(), String> + 'callback;

type ProcessReleaseValidation<'callback> = dyn FnMut() -> Result<(), String> + 'callback;

#[derive(Default)]
pub(crate) struct ProcessStartGateCallbacks<'callback> {
    /// One-time setup while the contained target waits for release.
    pub(crate) prepare: Option<&'callback mut ProcessStartGateCallback<'callback>>,
    /// Read-only authority validation, repeated if the release is held.
    pub(crate) validate: Option<&'callback mut ProcessReleaseValidation<'callback>>,
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static START_GATE_WAIT_UNPROVEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Withhold wait evidence while still reaping the exact owned fixture child.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn with_unproven_start_gate_wait_for_test<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            START_GATE_WAIT_UNPROVEN.with(|slot| slot.set(self.0));
        }
    }
    let _restore = Restore(START_GATE_WAIT_UNPROVEN.with(|slot| slot.replace(true)));
    run()
}

/// Bounded, static-label diagnostics only: no paths, arguments, environment or poll history.
pub(crate) struct PhaseTimings {
    started: Instant,
    phase_started: Instant,
    phase: &'static str,
    completed: [Option<(&'static str, Duration)>; 32],
    count: usize,
    deadline: Option<Instant>,
    budget: Duration,
    queue_wait: Duration,
    frozen: Option<String>,
}

impl PhaseTimings {
    pub(crate) fn new(
        started: Instant,
        deadline: Option<Instant>,
        budget: Duration,
        queue_wait: Duration,
        phase: &'static str,
    ) -> Self {
        Self {
            started,
            phase_started: started,
            phase,
            completed: [None; 32],
            count: 0,
            deadline,
            budget,
            queue_wait,
            frozen: None,
        }
    }

    pub(crate) fn enter(&mut self, phase: &'static str, now: Instant) {
        if self.phase == phase {
            return;
        }
        if let Some(slot) = self.completed.get_mut(self.count) {
            *slot = Some((
                self.phase,
                now.saturating_duration_since(self.phase_started),
            ));
            self.count += 1;
        }
        self.phase = phase;
        self.phase_started = now;
    }

    pub(crate) fn snapshot(&self, now: Instant) -> String {
        if let Some(snapshot) = &self.frozen {
            return snapshot.clone();
        }
        use std::fmt::Write as _;
        let elapsed = now.saturating_duration_since(self.phase_started);
        let mut largest = (self.phase, elapsed);
        let mut completed = String::new();
        for (label, duration) in self.completed.iter().flatten() {
            if *duration > largest.1 {
                largest = (label, *duration);
            }
            let _ = write!(completed, "{label}={}ms,", duration.as_millis());
        }
        format!(
            "phase={} phase_elapsed_ms={} admitted_elapsed_ms={} budget_ms={} remaining_ms={} queue_wait_ms={} completed=[{}] largest_phase={} largest_phase_ms={}",
            self.phase,
            elapsed.as_millis(),
            now.saturating_duration_since(self.started).as_millis(),
            self.budget.as_millis(),
            self.deadline.map(|d| d.saturating_duration_since(now).as_millis()).unwrap_or(u128::MAX),
            self.queue_wait.as_millis(),
            completed,
            largest.0,
            largest.1.as_millis(),
        )
    }

    pub(crate) fn freeze(&mut self, now: Instant) {
        self.frozen = Some(self.snapshot(now));
    }

    fn pre_spawn_timeout_context(&self, error: ProcessRunError) -> ProcessRunError {
        match error {
            ProcessRunError::SetupTimeout {
                label,
                command,
                phase,
                source,
            } => {
                let summary = self.snapshot(Instant::now());
                tracing::debug!(timings = %summary, "process setup deadline exhausted");
                ProcessRunError::SetupTimeout {
                    label,
                    command,
                    phase,
                    source: with_phase_diagnostics(source, summary),
                }
                .mark_setup_timeout_before_spawn()
            }
            other => other,
        }
    }
}

#[derive(Debug)]
struct PhaseDiagnosticSource {
    source: io::Error,
    diagnostics: String,
}

impl fmt::Display for PhaseDiagnosticSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}; {}", self.source, self.diagnostics)
    }
}

impl std::error::Error for PhaseDiagnosticSource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

fn with_phase_diagnostics(source: io::Error, diagnostics: String) -> io::Error {
    io::Error::new(
        source.kind(),
        PhaseDiagnosticSource {
            source,
            diagnostics,
        },
    )
}

fn run_process_cancellable_with_interaction(
    mut spec: ProcessSpec,
    cancellation: &ProcessCancellation,
    interaction: Option<&mut dyn FnMut(&mut ContainedProcessSession<'_>)>,
    mut start_gate: ProcessStartGateCallbacks<'_>,
) -> Result<SettledProcessCapture, ProcessRunError> {
    let started = Instant::now();
    #[cfg(target_os = "linux")]
    let submitted = Box::new(spec.clone());
    if interaction.is_some() != matches!(spec.stdin, StdinMode::Interactive) {
        return Err(ProcessRunError::IoSetup {
            label: spec.label.clone(),
            command: spec.command_display(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "interactive stdin requires the bounded interactive runner",
            ),
        });
    }
    if let Some(metadata) = &spec.agent_lifecycle {
        stamp_agent_lifecycle_environment(&mut spec.environment, metadata);
    }
    if let Some(request) = &spec.nested_usage {
        stamp_nested_usage_environment(&mut spec.environment, request);
    }
    let command_display = spec.command_display();
    validate_process_spec_bounds(&spec).map_err(|source| ProcessRunError::Spawn {
        label: spec.label.clone(),
        command: command_display.clone(),
        current_dir: spec.current_dir.clone(),
        source,
    })?;
    if let StdinMode::Bytes(bytes) = &spec.stdin {
        if bytes.len() > spec.max_stdin_bytes {
            return Err(ProcessRunError::StdinTooLarge {
                label: spec.label.clone(),
                limit: spec.max_stdin_bytes,
                actual: bytes.len(),
            });
        }
    }
    #[cfg(all(test, target_os = "linux"))]
    if start_gate_fixture_tests::enabled() {
        return start_gate_fixture_tests::run(&spec, start_gate);
    }
    let active_session =
        ActiveSessionAdmission::from_spec(&spec).map_err(|source| ProcessRunError::Spawn {
            label: spec.label.clone(),
            command: command_display.clone(),
            current_dir: spec.current_dir.clone(),
            source,
        })?;
    if active_session.is_some()
        && (!cfg!(target_os = "linux") || spec.containment != ContainmentPolicy::Required)
    {
        return Err(ProcessRunError::ContainmentUnavailable {
            label: spec.label.clone(),
            command: command_display,
            source: io::Error::new(
                io::ErrorKind::Unsupported,
                "active-session gating requires verified Linux systemd cgroup v2 containment",
            ),
        });
    }
    let mut deadlines = ProcessDeadlines::new(&spec, started)?;
    await_active_session_admission(
        active_session.as_ref(),
        cancellation,
        &spec,
        &command_display,
        &mut deadlines,
    )?;
    let reserved_mechanical_executor = match spec.take_mechanical_executor_proof() {
        Some(proof) => {
            Some(
                proof
                    .reserve_for_execution()
                    .map_err(|error| ProcessRunError::Spawn {
                        label: spec.label.clone(),
                        command: command_display.clone(),
                        current_dir: spec.current_dir.clone(),
                        source: std::io::Error::other(format!(
                            "mechanical executor proof reservation failed closed: {error}"
                        )),
                    })?,
            )
        }
        None => None,
    };
    if spec.agent_lifecycle.is_some() || reserved_mechanical_executor.is_some() {
        match spec.agent_lifecycle.as_ref() {
            Some(metadata) => {
                authorize_process_launch_before_spawn(
                    metadata,
                    &spec.command.lifecycle_argv(),
                    &spec.current_dir,
                    reserved_mechanical_executor.as_ref(),
                )
                .map_err(|error| ProcessRunError::Spawn {
                    label: spec.label.clone(),
                    command: command_display.clone(),
                    current_dir: spec.current_dir.clone(),
                    source: std::io::Error::other(format!(
                        "agent lifecycle launch refused before spawn: {error:#}"
                    )),
                })?;
            }
            None => {
                return Err(ProcessRunError::Spawn {
                    label: spec.label.clone(),
                    command: command_display.clone(),
                    current_dir: spec.current_dir.clone(),
                    source: std::io::Error::other(
                        "mechanical executor proof requires agent lifecycle identity",
                    ),
                });
            }
        }
    }
    ensure_not_cancelled(cancellation, &spec.label, &command_display, "initial setup")?;
    let operation_deadline = deadlines.setup();
    let mut timings = PhaseTimings::new(
        started,
        operation_deadline,
        operation_deadline
            .map(|d| d.saturating_duration_since(started))
            .unwrap_or(Duration::MAX),
        Duration::ZERO,
        "preflight",
    );
    preflight_direct_program(&spec.command).map_err(|source| ProcessRunError::Spawn {
        label: spec.label.clone(),
        command: command_display.clone(),
        current_dir: spec.current_dir.clone(),
        source: with_phase_diagnostics(source, timings.snapshot(Instant::now())),
    })?;
    ensure_not_cancelled(
        cancellation,
        &spec.label,
        &command_display,
        "executable preflight",
    )?;
    ensure_setup_budget(
        operation_deadline,
        &spec.label,
        &command_display,
        "preflight",
    )
    .map_err(|error| timings.pre_spawn_timeout_context(error))?;
    timings.enter("io_preparation", Instant::now());
    let prepared_tees = prepare_tees(
        &spec.label,
        &spec.stdout,
        &spec.stderr,
        spec.containment == ContainmentPolicy::Required,
        operation_deadline,
        &command_display,
    )
    .map_err(ProcessRunError::mark_setup_timeout_before_spawn)?;
    timings.enter("containment_preflight", Instant::now());
    let mut prepared_process_tree = PreparedProcessTree::prepare(
        spec.containment,
        &spec.side_effects,
        &spec.label,
        &command_display,
        operation_deadline,
        cancellation,
        &mut timings,
    )
    .map_err(ProcessRunError::mark_setup_timeout_before_spawn)?;
    timings.enter("native_preparation", Instant::now());
    if let Err(source) =
        prepared_process_tree.prepare_native_entry(&spec, operation_deadline, cancellation)
    {
        // Preserve the ordinary pre-spawn cancellation/deadline classification.
        ensure_not_cancelled(
            cancellation,
            &spec.label,
            &command_display,
            "sealed native preparation",
        )?;
        ensure_setup_budget(
            operation_deadline,
            &spec.label,
            &command_display,
            "sealed native preparation",
        )
        .map_err(|error| timings.pre_spawn_timeout_context(error))?;
        return Err(containment_setup_error(
            spec.label.clone(),
            command_display.clone(),
            with_phase_diagnostics(source, timings.snapshot(Instant::now())),
        ));
    }
    timings.enter("command_build", Instant::now());
    let command = if active_session.is_some() {
        prepared_process_tree.build_command_with_active_session(&spec)
    } else {
        prepared_process_tree.build_command(&spec)
    };
    let mut command = command.map_err(|source| {
        containment_setup_error(
            spec.label.clone(),
            command_display.clone(),
            with_phase_diagnostics(source, timings.snapshot(Instant::now())),
        )
    })?;
    ensure_setup_budget(
        operation_deadline,
        &spec.label,
        &command_display,
        "containment and I/O setup",
    )
    .map_err(|error| timings.pre_spawn_timeout_context(error))?;
    prepared_process_tree
        .configure_stdin(&mut command, &spec.stdin)
        .map_err(|source| {
            containment_setup_error(spec.label.clone(), command_display.clone(), source)
        })?;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    ensure_setup_budget(
        operation_deadline,
        &spec.label,
        &command_display,
        "stdin relay setup",
    )
    .map_err(|error| timings.pre_spawn_timeout_context(error))?;
    ensure_not_cancelled(
        cancellation,
        &spec.label,
        &command_display,
        "child spawn gate",
    )?;

    #[cfg(test)]
    if env::var_os("MARS_TEST_ABORT_BEFORE_CHILD_SPAWN").is_some() {
        std::process::abort();
    }
    #[cfg(test)]
    if env::var_os("MARS_TEST_FAIL_BEFORE_CHILD_SPAWN").is_some() {
        return Err(ProcessRunError::Spawn {
            label: spec.label.clone(),
            command: command_display.clone(),
            current_dir: spec.current_dir.clone(),
            source: std::io::Error::other("synthetic child spawn failure"),
        });
    }
    await_active_session_admission(
        active_session.as_ref(),
        cancellation,
        &spec,
        &command_display,
        &mut deadlines,
    )?;
    let operation_deadline = deadlines.setup();
    timings.deadline = operation_deadline;
    timings.enter("spawn", Instant::now());
    ensure_setup_budget(
        operation_deadline,
        &spec.label,
        &command_display,
        "child spawn gate",
    )
    .map_err(|error| timings.pre_spawn_timeout_context(error))?;
    deadlines
        .fixed
        .ensure_budget(&spec.label, &command_display, "child spawn gate")
        .map_err(|error| timings.pre_spawn_timeout_context(error))?;
    let mut child = command.spawn().map_err(|source| ProcessRunError::Spawn {
        label: spec.label.clone(),
        command: command_display.clone(),
        current_dir: spec.current_dir.clone(),
        source: with_phase_diagnostics(source, timings.snapshot(Instant::now())),
    })?;
    #[cfg(test)]
    if let Some(marker) = env::var_os("MARS_TEST_AFTER_CHILD_SPAWN_MARKER") {
        if let Err(source) = fs::write(marker, b"spawned") {
            let error = ProcessRunError::IoSetup {
                label: spec.label.clone(),
                command: command_display.clone(),
                source,
            };
            let cleanup = terminate_unowned_child(&mut child, &spec.label);
            return Err(append_process_run_error_cleanup(error, cleanup));
        }
        while env::var_os("MARS_TEST_HOLD_AFTER_CHILD_SPAWN").is_some() {
            thread::sleep(POLL_INTERVAL);
        }
    }
    let mut attached_process_tree = match prepared_process_tree.attach(
        &mut child,
        &spec.label,
        &command_display,
        operation_deadline,
        cancellation,
        &mut timings,
    ) {
        Ok(process_tree) => process_tree,
        Err(error @ ProcessRunError::SetupTimeout { .. })
            if error.pre_release_rollback_evidence().is_some() =>
        {
            return Err(error);
        }
        Err(error) => {
            let cleanup = terminate_unowned_child(&mut child, &spec.label);
            return Err(append_process_run_error_cleanup(error, cleanup));
        }
    };
    if cancellation.is_cancelled() {
        return Err(cancel_attached_process(
            &mut attached_process_tree,
            &mut child,
            &spec.label,
            &command_display,
            "containment attachment gate",
        ));
    }
    let prepared_io_result = {
        #[cfg(test)]
        if env::var_os("MARS_TEST_FAIL_PRE_RELEASE_IO_SETUP").is_some() {
            Err(std::io::Error::other(
                "synthetic pre-release child I/O setup failure",
            ))
        } else {
            PreparedChildIo::take(&mut child, &spec.stdin)
        }
        #[cfg(not(test))]
        PreparedChildIo::take(&mut child, &spec.stdin)
    };
    let prepared_io = match prepared_io_result {
        Ok(prepared_io) => prepared_io,
        Err(source) => {
            let cleanup = attached_process_tree.cleanup(
                &mut child,
                &spec.label,
                "pre-release I/O setup rollback",
            );
            let cleanup_error = append_error(
                cleanup.error,
                wait_for_child_cleanup(&mut child, &spec.label, "pre-release I/O setup rollback"),
            );
            let source = append_error(Some(source.to_string()), cleanup_error)
                .map(std::io::Error::other)
                .unwrap_or(source);
            return Err(ProcessRunError::IoSetup {
                label: spec.label.clone(),
                command: command_display,
                source,
            });
        }
    };
    if let Err(error) = prepared_tees.validate(&spec.label) {
        let cleanup = attached_process_tree.cleanup(
            &mut child,
            &spec.label,
            "tee transaction validation rollback",
        );
        let cleanup_error = append_error(
            cleanup.error,
            wait_for_child_cleanup(
                &mut child,
                &spec.label,
                "tee transaction validation rollback",
            ),
        );
        return Err(append_process_run_error_cleanup(error, cleanup_error));
    }
    if cancellation.is_cancelled() {
        return Err(cancel_attached_process(
            &mut attached_process_tree,
            &mut child,
            &spec.label,
            &command_display,
            "containment start gate",
        ));
    }
    if let Some(prepare) = start_gate.prepare.as_mut() {
        let Some(context) = attached_process_tree.start_gate_context() else {
            let cleanup = attached_process_tree.cleanup(
                &mut child,
                &spec.label,
                "unsupported pre-start owner callback rollback",
            );
            let error = ProcessRunError::IoSetup {
                label: spec.label.clone(),
                command: command_display.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "pre-start owner callback requires strict Linux systemd containment",
                ),
            };
            return Err(append_process_run_error_cleanup(
                error,
                append_error(
                    cleanup.error,
                    wait_for_child_cleanup(
                        &mut child,
                        &spec.label,
                        "unsupported pre-start owner callback rollback",
                    ),
                ),
            ));
        };
        if let Err(error) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prepare(&context)))
                .unwrap_or_else(|_| {
                    Err("pre-start owner callback panicked; details redacted".to_string())
                })
        {
            let cleanup = attached_process_tree.cleanup(
                &mut child,
                &spec.label,
                "pre-start owner callback rollback",
            );
            return Err(ProcessRunError::IoSetup {
                label: spec.label.clone(),
                command: command_display,
                source: pre_release_rollback_source(
                    &mut child,
                    &spec.label,
                    "pre-start owner callback rollback",
                    error,
                    cleanup,
                ),
            });
        }
    }
    let mut lifecycle_process = None;
    if let Some(metadata) = &spec.agent_lifecycle {
        let pid = match attached_process_tree.agent_lifecycle_pid(
            &mut child,
            operation_deadline,
            cancellation,
        ) {
            Ok(pid) => pid,
            Err(source) => {
                let timed_out_behind_gate = source.kind() == std::io::ErrorKind::TimedOut
                    && operation_deadline.is_some_and(|deadline| Instant::now() >= deadline)
                    && attached_process_tree.start_gate_context().is_some();
                let cleanup = attached_process_tree.cleanup(
                    &mut child,
                    &spec.label,
                    "agent lifecycle PID capture rollback",
                );
                if timed_out_behind_gate {
                    return Err(ProcessRunError::SetupTimeout {
                        label: spec.label.clone(),
                        command: command_display,
                        phase: "agent lifecycle PID capture",
                        source: pre_release_rollback_source(
                            &mut child,
                            &spec.label,
                            "agent lifecycle PID capture rollback",
                            source.to_string(),
                            cleanup,
                        ),
                    });
                }
                let cleanup_error = append_error(
                    cleanup.error,
                    wait_for_child_cleanup(
                        &mut child,
                        &spec.label,
                        "agent lifecycle PID capture rollback",
                    ),
                );
                let error = process_ownership_error(spec.label.clone(), command_display, source);
                return Err(append_process_run_error_cleanup(error, cleanup_error));
            }
        };
        let registration = AgentRegistry::open(metadata.repo()).and_then(|registry| {
            match reserved_mechanical_executor {
                Some(reserved) => registry.register_reserved_mechanical_executor(
                    metadata,
                    pid,
                    spec.command.lifecycle_argv(),
                    &spec.current_dir,
                    reserved,
                ),
                None => registry.register(metadata, pid, spec.command.lifecycle_argv()),
            }
        });
        if let Err(error) = &registration {
            let cleanup = attached_process_tree.cleanup(
                &mut child,
                &spec.label,
                "agent lifecycle registration rollback",
            );
            let cleanup_error = append_error(
                cleanup.error,
                wait_for_child_cleanup(
                    &mut child,
                    &spec.label,
                    "agent lifecycle registration rollback",
                ),
            );
            let message = append_error(
                Some(format!("failed to register launched agent: {error:#}")),
                cleanup_error.clone(),
            )
            .unwrap_or_else(|| "failed to register launched agent".to_string());
            return Err(ProcessRunError::agent_registration_failed(
                spec.label.clone(),
                command_display,
                message,
                ProcessFailureEvidence {
                    stdout: CapturedBytes::default(),
                    stderr: CapturedBytes::default(),
                    process_tree: cleanup.process_tree,
                    side_effects: cleanup.side_effects,
                    process_error: cleanup_error,
                    stdin_error: None,
                },
            ));
        }
        lifecycle_process = registration.ok();
    }
    #[cfg(target_os = "linux")]
    let private_peer_binding = if interaction.is_some()
        && is_gemini_bridge_kind(spec.side_effects.kind())
        && attached_process_tree.side_effects.is_verified()
    {
        let binding = match &mut attached_process_tree.backend {
            ProcessTreeBackend::Systemd(unit) => unit
                .target_pid(&mut child, operation_deadline, cancellation)
                .and_then(|pid| {
                    crate::agent_lifecycle::process_start_time(pid)
                        .map(|start| {
                            let watch =
                                PrivateTargetExitWatch::capture(pid, &start, &unit.cgroup_path);
                            ((pid, start, unit.cgroup_path.clone()), watch)
                        })
                        .map_err(|error| std::io::Error::other(error.to_string()))
                }),
            _ => Err(std::io::Error::other(
                "Gemini private peer requires verified systemd containment",
            )),
        };
        match binding {
            Ok(binding) => Some(binding),
            Err(source) => {
                let cleanup = attached_process_tree.cleanup(
                    &mut child,
                    &spec.label,
                    "private peer PID capture rollback",
                );
                let cleanup_error = append_error(
                    cleanup.error,
                    wait_for_child_cleanup(
                        &mut child,
                        &spec.label,
                        "private peer PID capture rollback",
                    ),
                );
                let error =
                    process_ownership_error(spec.label.clone(), command_display.clone(), source);
                return Err(append_process_run_error_cleanup(error, cleanup_error));
            }
        }
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    if let Some(admission) = active_session.as_ref() {
        let phase = "active-session start gate";
        let binding = admission
            .wait(cancellation, &spec.label, &command_display, &mut deadlines)
            .and_then(|_| {
                attached_process_tree
                    .bind_active_session_tree(&mut child, deadlines.setup(), cancellation)
                    .map_err(|source| {
                        process_ownership_error(spec.label.clone(), command_display.clone(), source)
                    })?;
                attached_process_tree.active_session_worker =
                    admission.register_worker().map_err(|source| {
                        process_ownership_error(spec.label.clone(), command_display.clone(), source)
                    })?;
                Ok(())
            });
        if let Err(error) = binding {
            if error.is_cancelled() || cancellation.is_cancelled() {
                return Err(cancel_attached_process(
                    &mut attached_process_tree,
                    &mut child,
                    &spec.label,
                    &command_display,
                    phase,
                ));
            }
            let cleanup = attached_process_tree.cleanup(&mut child, &spec.label, phase);
            if matches!(error, ProcessRunError::SetupTimeout { .. }) {
                return Err(error.with_setup_timeout_rollback(&mut child, cleanup));
            }
            return Err(append_process_run_error_cleanup(
                error,
                append_error(
                    cleanup.error,
                    wait_for_child_cleanup(&mut child, &spec.label, phase),
                ),
            ));
        }
    }
    let mut process_tree = match attached_process_tree.release(
        &mut child,
        &spec.label,
        &command_display,
        &mut deadlines,
        cancellation,
        active_session.as_ref(),
        start_gate.validate,
    ) {
        Ok(process_tree) => process_tree,
        Err(error @ ProcessRunError::SetupTimeout { .. })
            if error.pre_release_rollback_evidence().is_some() =>
        {
            return Err(error);
        }
        Err(error) => {
            let cleanup = terminate_unowned_child(&mut child, &spec.label);
            return Err(append_process_run_error_cleanup(error, cleanup));
        }
    };
    #[cfg(target_os = "linux")]
    if let Some(active_session) = active_session {
        if let Err(source) =
            process_tree.start_active_session_monitor(active_session, cancellation, deadlines.fixed)
        {
            let error =
                process_ownership_error(spec.label.clone(), command_display.clone(), source);
            let cleanup = process_tree.cleanup(
                &mut child,
                false,
                &spec.label,
                "active-session monitor startup rollback",
            );
            return Err(append_process_run_error_cleanup(
                error,
                append_error(
                    cleanup.error,
                    wait_for_child_cleanup(
                        &mut child,
                        &spec.label,
                        "active-session monitor startup rollback",
                    ),
                ),
            ));
        }
    }
    let active_session_clock = process_tree
        .active_session_monitor
        .as_ref()
        .map(|monitor| monitor.clock.clone());
    let (stdout_tee, stderr_tee) = prepared_tees.commit();
    let (mut input_writer, mut output_drainers) = match interaction {
        Some(handler) => {
            let interactive_cancellation = active_session_clock.as_ref().map(|clock| {
                let clock = clock.clone();
                cancellation.child_scope_with_stop_check(move || clock.cancelled())
            });
            let mut session = match prepared_io.start_interactive(
                &spec.label,
                interactive_cancellation.as_ref().unwrap_or(cancellation),
                deadlines.elapsed,
                spec.max_stdin_bytes,
                spec.stdout.max_bytes,
                spec.stderr.max_bytes,
                stdout_tee,
                stderr_tee,
            ) {
                Ok(session) => session,
                Err(source) => {
                    let phase = "interactive I/O setup rollback";
                    let cleanup = process_tree.cleanup(&mut child, false, &spec.label, phase);
                    let error = ProcessRunError::IoSetup {
                        label: spec.label.clone(),
                        command: command_display.clone(),
                        source,
                    };
                    return Err(append_process_run_error_cleanup(
                        error,
                        append_error(
                            cleanup.error,
                            wait_for_child_cleanup(&mut child, &spec.label, phase),
                        ),
                    ));
                }
            };
            session.lifecycle_process = lifecycle_process;
            session.active_session_clock = active_session_clock.clone();
            session.fixed_deadline = deadlines.fixed;
            #[cfg(target_os = "linux")]
            if matches!(
                spec.side_effects.kind(),
                SideEffectConfinementProfileKind::GeminiOfflineBridge
                    | SideEffectConfinementProfileKind::GeminiOnlineBridge
            ) && process_tree.side_effects.is_verified()
            {
                // Capture the guardian-published target identity while the target is still held
                // at the start gate. Waiting after release can consume the operation deadline
                // before the private-channel handler starts.
                if let Some((binding, watch)) = private_peer_binding {
                    session.peer_binding = Some(binding);
                    session.private_target = watch;
                }
            }
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(&mut session)))
                .is_err()
            {
                let _ = session.fail_io::<()>(
                    "contained interactive protocol adapter panicked; details redacted",
                );
            }
            session.into_runner_io()
        }
        None => prepared_io.start(
            &spec.label,
            spec.stdin,
            spec.stdout.max_bytes,
            spec.stderr.max_bytes,
            stdout_tee,
            stderr_tee,
        ),
    };
    let mut status = None;
    let mut timed_out = false;
    let mut process_error = None;
    let process_tree_evidence;
    let side_effect_evidence;
    #[cfg(target_os = "linux")]
    let mut settled_read_only = None;

    loop {
        let output_backlog = output_drainers.drain_ready();
        input_writer.drain_ready();

        #[cfg(test)]
        let test_observed_at = PROCESS_WAIT_TEST_HOOK
            .with(|hook| hook.borrow_mut().as_mut().map(|hook| hook(&mut child)));
        if status.is_none() {
            status = match child.try_wait() {
                Ok(status) => status,
                Err(source) => {
                    let evidence = cleanup_after_wait_error(
                        &mut child,
                        &mut process_tree,
                        &spec.label,
                        output_drainers,
                        input_writer,
                    );
                    return Err(ProcessRunError::Wait {
                        label: spec.label.clone(),
                        command: command_display.clone(),
                        evidence: Box::new(evidence),
                        source,
                    });
                }
            };
        }

        let observed_at = Instant::now();
        #[cfg(test)]
        let observed_at = test_observed_at.unwrap_or(observed_at);
        let wall_expired = deadlines.fixed.expired_at(observed_at);
        let cancelled_in_hold = active_session_clock
            .as_ref()
            .is_some_and(ActiveSessionClock::cancelled);
        if !wall_expired
            && active_session_clock
                .as_ref()
                .is_some_and(ActiveSessionClock::failed)
        {
            let evidence = cleanup_after_wait_error(
                &mut child,
                &mut process_tree,
                &spec.label,
                output_drainers,
                input_writer,
            );
            return Err(ProcessRunError::Wait {
                label: spec.label.clone(),
                command: command_display,
                evidence: Box::new(evidence),
                source: io::Error::other(
                    "active-session control lost verified containment or suspension",
                ),
            });
        }
        let observed_at = active_session_clock
            .as_ref()
            .map_or(observed_at, |clock| clock.observed_at(observed_at));
        // The monitor can terminate a held tree before the runner observes cancellation.
        let loop_decision = if cancelled_in_hold {
            ProcessLoopDecision::Cancel
        } else {
            process_loop_decision(
                status.is_some(),
                cancellation.is_cancelled(),
                deadlines.elapsed,
                observed_at,
            )
        };
        let loop_decision = if wall_expired && loop_decision != ProcessLoopDecision::Cancel {
            ProcessLoopDecision::Timeout
        } else {
            loop_decision
        };

        if loop_decision == ProcessLoopDecision::Cancel {
            let cleanup =
                process_tree.cleanup(&mut child, false, &spec.label, "cancellation termination");
            process_tree_evidence = cleanup.process_tree;
            side_effect_evidence = cleanup.side_effects;
            process_error = append_error(
                process_error,
                Some(format!(
                    "{} was cancelled by its run supervisor",
                    spec.label
                )),
            );
            process_error = append_error(process_error, cleanup.error);

            let exit_deadline = Instant::now() + EXIT_AND_DRAIN_GRACE;
            status = match wait_for_exit_until(&mut child, exit_deadline) {
                Ok(status) => status,
                Err(source) => {
                    let evidence = cleanup_after_wait_error(
                        &mut child,
                        &mut process_tree,
                        &spec.label,
                        output_drainers,
                        input_writer,
                    );
                    return Err(ProcessRunError::Wait {
                        label: spec.label.clone(),
                        command: command_display.clone(),
                        evidence: Box::new(evidence),
                        source,
                    });
                }
            };
            if status.is_none() {
                process_error = append_error(
                    process_error,
                    Some(format!(
                        "{} was cancelled and did not exit within {} ms after termination",
                        spec.label,
                        EXIT_AND_DRAIN_GRACE.as_millis()
                    )),
                );
                let (reaped_status, reap_error) =
                    kill_and_reap_child(&mut child, &spec.label, "cancellation fallback");
                status = Some(reaped_status);
                process_error = append_error(process_error, reap_error);
            }

            finish_child_io(
                &spec.label,
                "after cancellation termination",
                &mut output_drainers,
                &mut input_writer,
                &mut process_error,
            );
            break;
        }

        if loop_decision == ProcessLoopDecision::Timeout {
            timed_out = true;
            let cleanup = process_tree.cleanup(
                &mut child,
                status.is_some(),
                &spec.label,
                "timeout termination",
            );
            process_tree_evidence = cleanup.process_tree;
            side_effect_evidence = cleanup.side_effects;
            process_error = append_error(process_error, cleanup.error);

            let exit_deadline = Instant::now() + EXIT_AND_DRAIN_GRACE;
            if status.is_none() {
                status = match wait_for_exit_until(&mut child, exit_deadline) {
                    Ok(status) => status,
                    Err(source) => {
                        let evidence = cleanup_after_wait_error(
                            &mut child,
                            &mut process_tree,
                            &spec.label,
                            output_drainers,
                            input_writer,
                        );
                        return Err(ProcessRunError::Wait {
                            label: spec.label.clone(),
                            command: command_display.clone(),
                            evidence: Box::new(evidence),
                            source,
                        });
                    }
                };
                if status.is_none() {
                    process_error = append_error(
                        process_error,
                        Some(format!(
                            "{} timed out and did not exit within {} ms after termination",
                            spec.label,
                            EXIT_AND_DRAIN_GRACE.as_millis()
                        )),
                    );
                    let (reaped_status, reap_error) =
                        kill_and_reap_child(&mut child, &spec.label, "timeout fallback");
                    status = Some(reaped_status);
                    process_error = append_error(process_error, reap_error);
                }
            }

            finish_child_io(
                &spec.label,
                "after timeout termination",
                &mut output_drainers,
                &mut input_writer,
                &mut process_error,
            );
            break;
        }

        if loop_decision == ProcessLoopDecision::Complete {
            let cleanup = process_tree.cleanup(
                &mut child,
                true,
                &spec.label,
                "normal process-tree finalization",
            );
            #[cfg(target_os = "linux")]
            {
                settled_read_only = cleanup.read_only;
            }
            process_tree_evidence = cleanup.process_tree;
            side_effect_evidence = cleanup.side_effects;
            process_error = append_error(process_error, cleanup.error);
            finish_child_io(
                &spec.label,
                "after normal process exit",
                &mut output_drainers,
                &mut input_writer,
                &mut process_error,
            );
            break;
        }

        if !output_backlog {
            thread::sleep(POLL_INTERVAL);
        }
    }

    output_drainers.drain_ready();
    input_writer.drain_ready();
    let (stdout, stderr, output_error) = output_drainers.into_outputs();
    process_error = append_error(process_error, output_error);
    let (stdin_error, input_cleanup_error) = input_writer.into_result(&spec.label);
    process_error = append_error(process_error, input_cleanup_error);

    let output = ProcessOutput {
        status,
        duration: started.elapsed(),
        timed_out,
        process_tree: process_tree_evidence,
        side_effects: side_effect_evidence,
        stdout,
        stderr,
        process_error,
        stdin_error,
    };
    #[cfg(target_os = "linux")]
    let read_only = if filesystem_capture_ready(&output, cancellation.is_cancelled()) {
        settled_read_only.map(|verified| {
            Box::new(SettledReadOnlyFilesystem {
                submitted,
                verified,
            })
        })
    } else {
        None
    };
    Ok(SettledProcessCapture {
        output,
        #[cfg(target_os = "linux")]
        read_only,
    })
}

fn await_active_session_admission(
    admission: Option<&ActiveSessionAdmission>,
    cancellation: &ProcessCancellation,
    spec: &ProcessSpec,
    command: &str,
    deadlines: &mut ProcessDeadlines,
) -> Result<(), ProcessRunError> {
    if let Some(admission) = admission {
        admission
            .wait(cancellation, &spec.label, command, deadlines)
            .map_err(ProcessRunError::mark_setup_timeout_before_spawn)?;
    } else if deadlines.fixed.unix_millis.is_some() {
        deadlines
            .fixed
            .ensure_budget(&spec.label, command, "preflight")
            .map_err(ProcessRunError::mark_setup_timeout_before_spawn)?;
    }
    Ok(())
}

fn earliest_deadline(left: Option<Instant>, right: Option<Instant>) -> Option<Instant> {
    left.into_iter().chain(right).min()
}

struct ProcessDeadlines {
    elapsed: Option<Instant>,
    fixed: FixedProcessDeadline,
}

#[derive(Clone, Copy, Default)]
struct FixedProcessDeadline {
    monotonic: Option<Instant>,
    unix_millis: Option<u64>,
}

impl FixedProcessDeadline {
    fn is_set(self) -> bool {
        self.monotonic.is_some() || self.unix_millis.is_some()
    }

    fn remaining_at(self, now: Instant) -> Option<Duration> {
        let monotonic = self
            .monotonic
            .map(|cutoff| cutoff.saturating_duration_since(now));
        let wall = self.unix_millis.map(|cutoff| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(Duration::ZERO, |now| {
                    Duration::from_millis(cutoff).saturating_sub(now)
                })
        });
        monotonic.into_iter().chain(wall).min()
    }

    fn expired_at(self, now: Instant) -> bool {
        self.remaining_at(now)
            .is_some_and(|remaining| remaining.is_zero())
    }

    fn ensure_budget(
        self,
        label: &str,
        command: &str,
        phase: &'static str,
    ) -> Result<(), ProcessRunError> {
        if self.expired_at(Instant::now()) {
            return Err(setup_timeout_error(
                label,
                command,
                phase,
                "the fixed operation deadline was exhausted before command release",
            ));
        }
        Ok(())
    }
}

impl ProcessDeadlines {
    fn new(spec: &ProcessSpec, started: Instant) -> Result<Self, ProcessRunError> {
        Ok(Self {
            elapsed: spec.elapsed_deadline(started)?,
            fixed: FixedProcessDeadline {
                monotonic: spec.wall_deadline(),
                unix_millis: spec.active_session_unix_deadline_millis,
            },
        })
    }

    fn setup(&self) -> Option<Instant> {
        earliest_deadline(self.elapsed, self.fixed.monotonic)
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn setup_expired(&self) -> bool {
        let now = Instant::now();
        self.fixed.expired_at(now) || self.elapsed.is_some_and(|deadline| now >= deadline)
    }

    fn extend_for_hold(
        &mut self,
        held: Duration,
        label: &str,
        command: &str,
    ) -> Result<(), ProcessRunError> {
        if let Some(previous) = &mut self.elapsed {
            *previous = previous.checked_add(held).ok_or_else(|| {
                setup_timeout_error(
                    label,
                    command,
                    "active-session admission",
                    "admission hold exceeds the platform Instant range",
                )
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
type ProcessWaitTestHook = Box<dyn FnMut(&mut Child) -> Instant>;

#[cfg(test)]
thread_local! {
    static PROCESS_WAIT_TEST_HOOK: std::cell::RefCell<Option<ProcessWaitTestHook>> = const { std::cell::RefCell::new(None) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessLoopDecision {
    Cancel,
    Timeout,
    Complete,
    Continue,
}

fn process_loop_decision(
    status_observed: bool,
    cancelled: bool,
    operation_deadline: Option<Instant>,
    observed_at: Instant,
) -> ProcessLoopDecision {
    if !status_observed && cancelled {
        ProcessLoopDecision::Cancel
    } else if operation_deadline.is_some_and(|deadline| observed_at >= deadline) {
        // The deadline governs when completion is observed, not when the child happened to exit.
        // Keep this check ahead of `Complete` so a late first observation remains a timeout.
        ProcessLoopDecision::Timeout
    } else if status_observed {
        ProcessLoopDecision::Complete
    } else {
        ProcessLoopDecision::Continue
    }
}

impl ProcessRunError {
    pub fn cancellation_evidence(&self) -> Option<&ProcessFailureEvidence> {
        match self {
            Self::Cancelled {
                evidence: Some(evidence),
                ..
            } => Some(evidence),
            _ => None,
        }
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled { .. })
    }
}

fn ensure_not_cancelled(
    cancellation: &ProcessCancellation,
    label: &str,
    command: &str,
    phase: &'static str,
) -> Result<(), ProcessRunError> {
    if cancellation.is_cancelled() {
        return Err(ProcessRunError::Cancelled {
            label: label.to_string(),
            command: command.to_string(),
            phase,
            evidence: None,
        });
    }
    Ok(())
}

fn cancel_attached_process(
    process_tree: &mut AttachedProcessTree,
    child: &mut Child,
    label: &str,
    command: &str,
    phase: &'static str,
) -> ProcessRunError {
    let cleanup = process_tree.cleanup(child, label, "pre-release cancellation rollback");
    let process_error = append_error(
        Some(format!("{label} was cancelled by its run supervisor")),
        append_error(
            cleanup.error,
            wait_for_child_cleanup(child, label, "pre-release cancellation rollback"),
        ),
    );
    ProcessRunError::Cancelled {
        label: label.to_string(),
        command: command.to_string(),
        phase,
        evidence: Some(Box::new(ProcessFailureEvidence {
            stdout: CapturedBytes::default(),
            stderr: CapturedBytes::default(),
            process_tree: cleanup.process_tree,
            side_effects: cleanup.side_effects,
            process_error,
            stdin_error: None,
        })),
    }
}

fn validate_process_spec_bounds(spec: &ProcessSpec) -> std::io::Result<()> {
    if spec.grok_worker_continuation
        && (spec.containment != ContainmentPolicy::Required
            || spec.side_effects.kind() != SideEffectConfinementProfileKind::ExternalGrok
            || !spec.private_runtime_home
            || !spec.private_runtime_grok_home
            || !matches!(spec.stdin, StdinMode::Interactive)
            || !matches!(spec.command, ProcessCommand::Direct { .. })
            || spec.pinned_direct.is_some())
    {
        return Err(io::Error::other(
            "Grok continuation requires verified outer containment and the same private home",
        ));
    }
    if !spec.read_only_input_snapshots.is_empty()
        && (spec.containment != ContainmentPolicy::Required
            || spec.side_effects.kind() != SideEffectConfinementProfileKind::ExternalCodex)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source snapshots require verified ExternalCodex containment",
        ));
    }
    if spec.label.is_empty()
        || spec.label.len() > MAX_PROCESS_LABEL_BYTES
        || contains_ascii_control(spec.label.as_bytes())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "process label is empty or exceeds its safety bound",
        ));
    }
    if let Some(metadata) = &spec.agent_lifecycle {
        metadata
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    }
    if spec.private_runtime_grok_home
        && (!spec.private_runtime_home
            || spec.side_effects.kind() != SideEffectConfinementProfileKind::ExternalGrok
            || spec.containment != ContainmentPolicy::Required)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private runtime GROK_HOME requires private HOME and strict ExternalGrok confinement",
        ));
    }
    #[cfg(target_os = "linux")]
    if let Some(profile) = spec.side_effects.external_claude() {
        if spec.containment != ContainmentPolicy::Required || !spec.private_runtime_home {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalClaude requires private HOME and strict containment",
            ));
        }
        if profile.helper_registration_nonce().len() != 64
            || !profile
                .helper_registration_nonce()
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalClaude helper registration nonce is malformed",
            ));
        }
        let carries_relay_endpoint = match &spec.environment {
            EnvironmentMode::ClearAndSet(environment)
            | EnvironmentMode::InheritAndSet(environment) => {
                environment.contains_key("ANTHROPIC_BASE_URL")
            }
            EnvironmentMode::Inherit => false,
        };
        if carries_relay_endpoint && spec.pinned_direct.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalClaude provider relay requires a pinned direct executable",
            ));
        }
        validate_bounded_path(profile.parent_relay_socket(), "Claude parent relay socket")?;
        let parent = profile.parent_relay_socket().parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Claude parent relay socket has no parent directory",
            )
        })?;
        if !profile.parent_relay_socket().is_absolute()
            || !profile
                .config
                .visible_read_only_roots
                .iter()
                .any(|root| parent == root)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Claude parent relay socket is outside its exact read-only relay directory",
            ));
        }
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = fs::symlink_metadata(parent)?;
        // SAFETY: geteuid has no preconditions and does not access Rust memory.
        let effective_uid = unsafe { libc::geteuid() };
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != effective_uid
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Claude parent relay directory is not private to the launch owner",
            ));
        }
    }
    if spec.private_runtime_cursor_home
        && (!spec.private_runtime_home
            || !matches!(
                spec.side_effects.kind(),
                SideEffectConfinementProfileKind::ExternalCursor
                    | SideEffectConfinementProfileKind::CursorProviderlessOfflineUds
            )
            || spec.containment != ContainmentPolicy::Required)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private runtime Cursor HOME requires private HOME and ExternalCursor or providerless offline-UDS confinement",
        ));
    }
    if let Some(request) = &spec.nested_usage {
        if request.parent_span_id.is_empty()
            || request.parent_span_id.len() > MAX_PROCESS_LABEL_BYTES
            || contains_ascii_control(request.parent_span_id.as_bytes())
        {
            return Err(std::io::Error::new(
                io::ErrorKind::InvalidInput,
                "nested usage parent span is empty or exceeds its safety bound",
            ));
        }
        validate_bounded_path(&request.journal_path, "nested usage journal path")?;
        if !request.journal_path.is_absolute() {
            return Err(std::io::Error::new(
                io::ErrorKind::InvalidInput,
                "nested usage journal path must be absolute",
            ));
        }
    }
    let mut argument_count = 0usize;
    let mut argument_bytes = 0usize;
    match &spec.command {
        ProcessCommand::Shell { command, .. } => {
            if command.len() > MAX_SHELL_COMMAND_BYTES || command.as_bytes().contains(&0) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "shell command exceeds its safety bound",
                ));
            }
        }
        ProcessCommand::Direct { program, args } => {
            validate_bounded_os_str(
                program.as_os_str(),
                MAX_SANDBOX_PATH_BYTES,
                "direct executable path",
            )?;
            argument_count = args.len();
            for argument in args {
                let bytes = validate_bounded_os_str(
                    argument.as_os_str(),
                    MAX_PROCESS_ARGUMENT_BYTES,
                    "direct command argument",
                )?;
                argument_bytes = argument_bytes.checked_add(bytes).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "direct command argument size overflow",
                    )
                })?;
            }
        }
    }
    if argument_count > MAX_PROCESS_ARGUMENTS || argument_bytes > MAX_PROCESS_ARGUMENT_TOTAL_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "direct command argument vector exceeds its safety bound",
        ));
    }
    if let Some(pinned) = &spec.pinned_direct {
        if spec.containment != ContainmentPolicy::Required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned executable capability requires strict process containment",
            ));
        }
        if !matches!(spec.environment, EnvironmentMode::ClearAndSet(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned executable capability requires an explicit clear-and-set environment",
            ));
        }
        pinned.validate_command(&spec.command)?;
        let ProcessCommand::Direct { args, .. } = &spec.command else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned executable capability requires a direct command",
            ));
        };
        let EnvironmentMode::ClearAndSet(environment) = &spec.environment else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pinned executable capability requires an explicit clear-and-set environment",
            ));
        };
        let environment = environment
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect::<Vec<_>>();
        pinned.executable.encode_descriptor(args, &environment)?;
    }
    validate_environment_bounds(&spec.environment)?;
    for capture in [&spec.stdout, &spec.stderr] {
        if capture.max_bytes > MAX_REQUIRED_STREAM_BYTES
            || capture.max_tee_bytes > MAX_REQUIRED_STREAM_BYTES
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "process stream capture exceeds its safety bound",
            ));
        }
        if let Some(path) = capture.tee_path.as_ref() {
            validate_bounded_path(path, "process tee path")?;
        }
    }
    if spec.max_stdin_bytes > MAX_REQUIRED_STREAM_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "process stdin limit exceeds its safety bound",
        ));
    }
    validate_bounded_path(&spec.current_dir, "process working directory")?;
    if let Some(config) = spec.side_effects.workspace_config() {
        validate_workspace_config_bounds(config)?;
        #[cfg(target_os = "linux")]
        if config
            .external_managed_read_only_file_capabilities
            .iter()
            .any(|capability| {
                matches!(
                    &capability.projection,
                    ExternalManagedReadOnlyFileProjection::PrivateGrokHome { .. }
                )
            })
            && !spec.private_runtime_grok_home
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalGrok private home projections require a private runtime GROK_HOME",
            ));
        }
        #[cfg(target_os = "linux")]
        if config
            .external_managed_read_only_file_capabilities
            .iter()
            .any(|capability| {
                matches!(
                    &capability.projection,
                    ExternalManagedReadOnlyFileProjection::PrivateCursorHome
                )
            })
            && !spec.private_runtime_cursor_home
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalCursor auth projection requires a private runtime Cursor HOME",
            ));
        }
    }
    Ok(())
}

fn validate_environment_bounds(mode: &EnvironmentMode) -> std::io::Result<()> {
    let environment = match mode {
        EnvironmentMode::Inherit => return Ok(()),
        EnvironmentMode::InheritAndSet(environment) | EnvironmentMode::ClearAndSet(environment) => {
            environment
        }
    };
    if environment.len() > MAX_PROCESS_ENVIRONMENT_ENTRIES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "process environment exceeds its entry limit",
        ));
    }
    let mut total = 0usize;
    for (key, value) in environment {
        if key.is_empty()
            || key.len() > MAX_PROCESS_ENVIRONMENT_KEY_BYTES
            || value.len() > MAX_PROCESS_ENVIRONMENT_VALUE_BYTES
            || contains_ascii_control(key.as_bytes())
            || contains_ascii_control(value.as_bytes())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "process environment entry is empty, malformed, or oversized",
            ));
        }
        total = total
            .checked_add(key.len())
            .and_then(|total| total.checked_add(value.len()))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "process environment size overflow",
                )
            })?;
    }
    if total > MAX_PROCESS_ENVIRONMENT_TOTAL_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "process environment exceeds its aggregate size limit",
        ));
    }
    Ok(())
}

fn validate_workspace_config_bounds(config: &WorkspaceSandboxConfig) -> std::io::Result<()> {
    for (label, paths) in [
        ("visible read-only roots", &config.visible_read_only_roots),
        ("visible read-only files", &config.visible_read_only_files),
        ("visible read-write roots", &config.visible_read_write_roots),
        ("visible read-write files", &config.visible_read_write_files),
        ("writable artifact roots", &config.writable_artifact_roots),
        ("hidden roots", &config.hidden_roots),
    ] {
        if paths.len() > MAX_SANDBOX_PATHS_PER_CLASS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("sandbox {label} exceeds its vector limit"),
            ));
        }
        for path in paths {
            validate_bounded_path(path, label)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if config.writable_private_git_projections.len() > MAX_SANDBOX_PATHS_PER_CLASS {
            return Err(io::Error::other(
                "private Git projection vector exceeds its safety bound",
            ));
        }
        for projection in &config.writable_private_git_projections {
            validate_bounded_path(projection.source(), "private Git projection source")?;
            validate_bounded_path(projection.target(), "private Git projection target")?;
        }
        if config.external_codex_writable_file_capabilities.len() > MAX_SANDBOX_PATHS_PER_CLASS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalCodex writable file capabilities exceed their vector limit",
            ));
        }
        let mut capability_paths = BTreeSet::new();
        for capability in &config.external_codex_writable_file_capabilities {
            validate_bounded_path(&capability.path, "ExternalCodex writable file capability")?;
            if !config.visible_read_write_files.contains(&capability.path)
                || !capability_paths.insert(&capability.path)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "ExternalCodex writable file capability is duplicate or lacks an exact writable file",
                ));
            }
        }
        if config.external_managed_read_only_file_capabilities.len() > MAX_SANDBOX_PATHS_PER_CLASS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalGrok read-only file capabilities exceed their vector limit",
            ));
        }
        let mut grok_capability_paths = BTreeSet::new();
        let mut grok_projection_names = BTreeSet::new();
        for capability in &config.external_managed_read_only_file_capabilities {
            validate_bounded_path(&capability.path, "ExternalGrok read-only file capability")?;
            if !config.visible_read_only_files.contains(&capability.path)
                || !grok_capability_paths.insert(&capability.path)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "ExternalGrok read-only file capability is duplicate or lacks an exact read-only file",
                ));
            }
            match &capability.projection {
                #[cfg(test)]
                ExternalManagedReadOnlyFileProjection::Direct => {}
                ExternalManagedReadOnlyFileProjection::PrivateGrokHome { file_name } => {
                    validate_private_runtime_file_name(file_name)?;
                    if !grok_projection_names.insert(file_name) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "ExternalGrok private home file projection is duplicate",
                        ));
                    }
                }
                ExternalManagedReadOnlyFileProjection::PrivateCursorHome => {}
            }
        }
        if config.gemini_online_read_only_file_bindings.len() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Gemini online resolver projections exceed their exact bound",
            ));
        }
        for binding in &config.gemini_online_read_only_file_bindings {
            validate_bounded_path(&binding.source, "Gemini online resolver source")?;
            validate_bounded_path(&binding.target, "Gemini online resolver target")?;
            binding.verify_source()?;
        }
    }
    let total = 1usize
        .checked_add(config.visible_read_only_roots.len())
        .and_then(|total| total.checked_add(config.visible_read_only_files.len()))
        .and_then(|total| total.checked_add(config.visible_read_write_roots.len()))
        .and_then(|total| total.checked_add(config.visible_read_write_files.len()))
        .and_then(|total| total.checked_add(config.writable_artifact_roots.len()))
        .and_then(|total| total.checked_add(config.hidden_roots.len()));
    #[cfg(target_os = "linux")]
    let total = total
        .and_then(|total| total.checked_add(config.gemini_online_read_only_file_bindings.len()))
        .and_then(|total| {
            total.checked_add(
                config
                    .writable_private_git_projections
                    .len()
                    .checked_mul(3)?,
            )
        });
    let total = total.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sandbox path vector size overflow",
        )
    })?;
    if total > MAX_SANDBOX_TOTAL_PATHS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sandbox path vectors exceed their aggregate limit",
        ));
    }
    validate_bounded_path(&config.workspace_root, "workspace root")?;
    validate_resource_limits(config.resource_limits)
}

fn validate_bounded_path(path: &Path, label: &str) -> std::io::Result<()> {
    validate_bounded_os_str(path.as_os_str(), MAX_SANDBOX_PATH_BYTES, label).map(|_| ())
}

fn contains_ascii_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| byte.is_ascii_control())
}

#[cfg(unix)]
fn validate_bounded_os_str(value: &OsStr, max_bytes: usize, label: &str) -> std::io::Result<usize> {
    use std::os::unix::ffi::OsStrExt;

    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max_bytes || contains_ascii_control(bytes) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{label} is empty, malformed, or exceeds its encoded-length bound"),
        ));
    }
    Ok(bytes.len())
}

#[cfg(windows)]
fn validate_bounded_os_str(value: &OsStr, max_bytes: usize, label: &str) -> std::io::Result<usize> {
    use std::os::windows::ffi::OsStrExt;

    let mut encoded_units = 0usize;
    for unit in value.encode_wide() {
        if unit == 0 || unit <= 0x1f || unit == 0x7f {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{label} contains a control code unit"),
            ));
        }
        encoded_units = encoded_units.checked_add(1).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{label} encoded-length overflow"),
            )
        })?;
    }
    let encoded_bytes = encoded_units.checked_mul(2).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{label} encoded-length overflow"),
        )
    })?;
    if encoded_bytes == 0 || encoded_bytes > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{label} is empty or exceeds its encoded-length bound"),
        ));
    }
    Ok(encoded_bytes)
}

fn validate_resource_limits(limits: ProcessResourceLimits) -> std::io::Result<()> {
    if !(16 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&limits.memory_max_bytes)
        || !(1..=4096).contains(&limits.tasks_max)
        || !(1..=1600).contains(&limits.cpu_quota_percent)
        || !(16..=65_536).contains(&limits.open_files_max)
        || !(1..=16 * 1024 * 1024 * 1024).contains(&limits.file_size_max_bytes)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "process resource limits are zero or exceed their safety bounds",
        ));
    }
    Ok(())
}

fn preflight_direct_program(command: &ProcessCommand) -> std::io::Result<()> {
    let ProcessCommand::Direct { program, .. } = command else {
        return Ok(());
    };
    if program.is_absolute() || program.components().count() > 1 {
        fs::metadata(program).map(|_| ())?;
    }
    Ok(())
}

/// Reads a regular file without following a final symlink and rejects oversized inputs before
/// they can become unbounded process stdin or prompt context.
pub fn read_bounded_regular_file_nofollow(
    path: &Path,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        let (_, _, attributes) = windows_file_identity(&file)?;
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} may not be a reparse point", path.display()),
            ));
        }
    }
    if metadata.len() > max_bytes as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!(
                "{} exceeds the configured {max_bytes} byte limit",
                path.display()
            ),
        ));
    }
    let read_limit = max_bytes.saturating_add(1) as u64;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take(read_limit)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!(
                "{} grew beyond the configured {max_bytes} byte limit while being read",
                path.display()
            ),
        ));
    }
    Ok(bytes)
}

/// Resolves a repository-relative path while rejecting every symlink component.
pub fn resolve_existing_path_without_symlinks(
    root: &Path,
    relative: &Path,
) -> std::io::Result<PathBuf> {
    if relative.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path must be relative to its workspace root",
        ));
    }
    let canonical_root = fs::canonicalize(root)?;
    let mut current = canonical_root.clone();
    for component in relative.components() {
        let std::path::Component::Normal(component) = component else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsafe relative path component in {}", relative.display()),
            ));
        };
        current.push(component);
        if fs::symlink_metadata(&current)?.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "symlink path component is not allowed: {}",
                    current.display()
                ),
            ));
        }
    }
    let canonical = fs::canonicalize(&current)?;
    if !canonical.starts_with(&canonical_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} resolves outside workspace root {}",
                relative.display(),
                canonical_root.display()
            ),
        ));
    }
    Ok(canonical)
}

fn terminate_unowned_child(child: &mut Child, label: &str) -> Option<String> {
    let (_, error) = kill_and_reap_child(child, label, "unowned-child rollback");
    error
}

fn pre_release_rollback_source(
    child: &mut Child,
    label: &str,
    phase: &str,
    error: String,
    cleanup: TreeCleanup,
) -> std::io::Error {
    io::Error::other(pre_release_rollback_failure(
        child, label, phase, error, cleanup,
    ))
}

fn pre_release_rollback_failure(
    child: &mut Child,
    label: &str,
    phase: &str,
    error: String,
    cleanup: TreeCleanup,
) -> PreReleaseRollbackFailure {
    let wait_error = wait_for_child_cleanup(child, label, phase);
    let reaped = child.try_wait().ok().flatten().is_some();
    #[cfg(all(test, target_os = "linux"))]
    let reaped = reaped && !START_GATE_WAIT_UNPROVEN.with(std::cell::Cell::get);
    let process_tree = match (reaped, cleanup.process_tree) {
        (true, evidence) => evidence,
        (
            false,
            ProcessTreeEvidence::VerifiedEmpty(backend)
            | ProcessTreeEvidence::TrustedBestEffort(backend)
            | ProcessTreeEvidence::Unverified(backend),
        ) => ProcessTreeEvidence::Unverified(backend),
    };
    let cleanup_error = append_error(cleanup.error, wait_error);
    PreReleaseRollbackFailure {
        message: append_error(Some(error), cleanup_error.clone())
            .unwrap_or_else(|| format!("{phase} failed")),
        evidence: ProcessFailureEvidence {
            stdout: CapturedBytes::default(),
            stderr: CapturedBytes::default(),
            process_tree,
            side_effects: cleanup.side_effects,
            process_error: cleanup_error,
            stdin_error: None,
        },
    }
}

fn wait_for_child_cleanup(child: &mut Child, label: &str, context: &str) -> Option<String> {
    match wait_for_exit_until(child, Instant::now() + EXIT_AND_DRAIN_GRACE) {
        Ok(Some(_)) => None,
        Ok(None) => {
            let (_, cleanup) = kill_and_reap_child(child, label, context);
            append_error(
                Some(format!(
                    "{label} did not exit within {} ms during {context}",
                    EXIT_AND_DRAIN_GRACE.as_millis()
                )),
                cleanup,
            )
        }
        Err(error) => {
            let (_, cleanup) = kill_and_reap_child(child, label, context);
            append_error(
                Some(format!(
                    "failed to wait for {label} during {context}: {error}"
                )),
                cleanup,
            )
        }
    }
}

fn kill_and_reap_child(
    child: &mut Child,
    label: &str,
    context: &str,
) -> (ExitStatus, Option<String>) {
    let mut error = child
        .kill()
        .err()
        .map(|error| format!("failed to kill {label} during {context}: {error}"));
    for attempt in 1..=2 {
        match wait_for_exit_until(child, Instant::now() + EXIT_AND_DRAIN_GRACE) {
            Ok(Some(status)) => return (status, error),
            Ok(None) => {
                error = append_error(
                    error,
                    Some(format!(
                        "{label} remained live after bounded reap attempt {attempt} during {context}"
                    )),
                );
            }
            Err(wait_error) => {
                error = append_error(
                    error,
                    Some(format!(
                        "failed to wait for {label} on reap attempt {attempt} during {context}: {wait_error}"
                    )),
                );
            }
        }
        error = append_error(
            error,
            child
                .kill()
                .err()
                .map(|kill_error| format!("repeat kill failed for {label}: {kill_error}")),
        );
    }
    fail_closed_stuck_owner(&format!("{label} child during {context}"));
}

fn append_process_run_error_cleanup(
    error: ProcessRunError,
    cleanup: Option<String>,
) -> ProcessRunError {
    let Some(cleanup) = cleanup else {
        return error;
    };
    match error {
        ProcessRunError::OpenTee {
            label,
            stream,
            path,
            source,
        } => ProcessRunError::OpenTee {
            label,
            stream,
            path,
            source: std::io::Error::new(
                source.kind(),
                format!("{source}; cleanup failed: {cleanup}"),
            ),
        },
        ProcessRunError::ProcessOwnership {
            label,
            command,
            source,
        } => ProcessRunError::ProcessOwnership {
            label,
            command,
            source: std::io::Error::other(format!("{source}; cleanup failed: {cleanup}")),
        },
        ProcessRunError::EnvironmentFailure {
            label,
            command,
            mut failure,
            target_process_started,
        } => {
            failure.summary = format!("{}; cleanup failed: {cleanup}", failure.summary);
            ProcessRunError::EnvironmentFailure {
                label,
                command,
                failure,
                target_process_started,
            }
        }
        ProcessRunError::SetupTimeout {
            label,
            command,
            phase,
            source,
        } => ProcessRunError::SetupTimeout {
            label,
            command,
            phase,
            source: std::io::Error::other(format!("{source}; cleanup failed: {cleanup}")),
        },
        other => other,
    }
}

fn setup_timeout_error(
    label: &str,
    command: &str,
    phase: &'static str,
    detail: impl Into<String>,
) -> ProcessRunError {
    ProcessRunError::SetupTimeout {
        label: label.to_string(),
        command: command.to_string(),
        phase,
        source: std::io::Error::new(std::io::ErrorKind::TimedOut, detail.into()),
    }
}

fn containment_setup_error(
    label: String,
    command: String,
    source: std::io::Error,
) -> ProcessRunError {
    if let Some((failure, target_process_started)) = environment_failure_from_source(&source) {
        return ProcessRunError::EnvironmentFailure {
            label,
            command,
            failure: Box::new(failure),
            target_process_started,
        };
    }
    ProcessRunError::ContainmentUnavailable {
        label,
        command,
        source,
    }
}

fn process_ownership_error(
    label: String,
    command: String,
    source: std::io::Error,
) -> ProcessRunError {
    if let Some((failure, target_process_started)) = environment_failure_from_source(&source) {
        return ProcessRunError::EnvironmentFailure {
            label,
            command,
            failure: Box::new(failure),
            target_process_started,
        };
    }
    ProcessRunError::ProcessOwnership {
        label,
        command,
        source,
    }
}

fn environment_failure_from_source(source: &std::io::Error) -> Option<(EnvironmentFailure, bool)> {
    #[cfg(target_os = "linux")]
    {
        let mut current = source;
        let mut diagnostics = Vec::new();
        loop {
            let inner = current.get_ref()?;
            if let Some(failure) = inner.downcast_ref::<EnvironmentFailureSource>() {
                let mut value = failure.failure.clone();
                for context in diagnostics {
                    value.summary.push_str("; ");
                    value.summary.push_str(context);
                }
                return Some((value, failure.target_process_started));
            }
            let context = inner.downcast_ref::<PhaseDiagnosticSource>()?;
            diagnostics.push(context.diagnostics.as_str());
            current = &context.source;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = source;
        None
    }
}

#[cfg(test)]
pub(crate) fn is_verified_backend_unavailable(error: &ProcessRunError) -> bool {
    if missing_delegated_user_manager_failure(error).is_some() {
        return true;
    }
    match error {
        ProcessRunError::ProcessOwnership { .. } => {
            let message = error.to_string();
            [
                "inaccessible path remained",
                "inaccessible path placeholder",
                "could not inspect inaccessible-path",
            ]
            .iter()
            .any(|diagnostic| message.contains(diagnostic))
        }
        _ => false,
    }
}

fn missing_delegated_user_manager_failure(error: &ProcessRunError) -> Option<&EnvironmentFailure> {
    match error {
        ProcessRunError::EnvironmentFailure {
            failure,
            target_process_started: false,
            ..
        } if failure.category
            == crate::external_agent::EnvironmentFailureCategory::SandboxUnavailable
            && failure
                .summary
                .contains("is not inside a delegated systemd user manager") =>
        {
            Some(failure)
        }
        _ => None,
    }
}

fn ensure_setup_budget(
    deadline: Option<Instant>,
    label: &str,
    command: &str,
    phase: &'static str,
) -> Result<(), ProcessRunError> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(setup_timeout_error(
            label,
            command,
            phase,
            "the total operation deadline was exhausted before command release",
        ))
    } else {
        Ok(())
    }
}

fn cleanup_after_wait_error(
    child: &mut Child,
    process_tree: &mut ProcessTree,
    label: &str,
    mut output_drainers: OutputDrainers,
    mut input_writer: InputWriter,
) -> ProcessFailureEvidence {
    let cleanup = process_tree.cleanup(child, false, label, "wait-error cleanup");
    let process_tree = cleanup.process_tree;
    let side_effects = cleanup.side_effects;
    let mut process_error = cleanup.error;
    process_error = append_error(
        process_error,
        wait_for_child_cleanup(child, label, "error cleanup"),
    );
    finish_child_io(
        label,
        "during wait-error cleanup",
        &mut output_drainers,
        &mut input_writer,
        &mut process_error,
    );
    let (stdout, stderr, output_error) = output_drainers.into_outputs();
    process_error = append_error(process_error, output_error);
    let (stdin_error, input_cleanup_error) = input_writer.into_result(label);
    process_error = append_error(process_error, input_cleanup_error);
    ProcessFailureEvidence {
        stdout,
        stderr,
        process_tree,
        side_effects,
        process_error,
        stdin_error,
    }
}

fn finish_child_io(
    label: &str,
    context: &str,
    output_drainers: &mut OutputDrainers,
    input_writer: &mut InputWriter,
    process_error: &mut Option<String>,
) {
    #[cfg(test)]
    let clock = TestIoFinalizationClock::default();
    #[cfg(not(test))]
    let clock = RealIoThreadClock;

    let output_deadline = clock.deadline_after(EXIT_AND_DRAIN_GRACE);
    if !output_drainers.finish_with_clock(&clock, &output_deadline) {
        *process_error = append_error(
            process_error.take(),
            Some(format!(
                "{label} output pipes did not close within {} ms {context}",
                EXIT_AND_DRAIN_GRACE.as_millis()
            )),
        );
        *process_error = append_error(
            process_error.take(),
            output_drainers.cancel_incomplete(label),
        );
    }
    let input_deadline = clock.deadline_after(EXIT_AND_DRAIN_GRACE);
    if !input_writer.finish_with_clock(&clock, &input_deadline) {
        *process_error = append_error(
            process_error.take(),
            Some(format!(
                "{label} stdin writer did not finish within {} ms {context}",
                EXIT_AND_DRAIN_GRACE.as_millis()
            )),
        );
        *process_error = append_error(process_error.take(), input_writer.cancel_incomplete(label));
    }
}

#[cfg(target_os = "linux")]
fn finish_output_drainers_after_exit(
    output_drainers: &mut OutputDrainers,
    grace: Duration,
) -> bool {
    #[cfg(test)]
    let clock = TestIoFinalizationClock::default();
    #[cfg(not(test))]
    let clock = RealIoThreadClock;

    let deadline = clock.deadline_after(grace);
    output_drainers.finish_with_clock(&clock, &deadline)
}

fn prepare_tees(
    label: &str,
    stdout: &StreamCapture,
    stderr: &StreamCapture,
    reject_existing: bool,
    operation_deadline: Option<Instant>,
    command: &str,
) -> Result<PreparedTees, ProcessRunError> {
    ensure_setup_budget(operation_deadline, label, command, "tee preflight")?;
    let stdout_tee_limit = stdout.max_tee_bytes;
    let stderr_tee_limit = stderr.max_tee_bytes;
    if let (Some(stdout), Some(stderr)) = (&stdout.tee_path, &stderr.tee_path) {
        if stdout == stderr {
            return Err(ProcessRunError::TeeConflict {
                label: label.to_string(),
                stdout: stdout.clone(),
                stderr: stderr.clone(),
            });
        }
    }

    let mut stdout = match stdout.tee_path.as_ref() {
        Some(path) => Some(preflight_tee(label, "stdout", path, reject_existing)?),
        None => None,
    };
    let mut stderr = match stderr.tee_path.as_ref() {
        Some(path) => match preflight_tee(label, "stderr", path, reject_existing) {
            Ok(tee) => Some(tee),
            Err(error) => {
                rollback_created_tee(stdout.take());
                return Err(error);
            }
        },
        None => None,
    };
    ensure_setup_budget(operation_deadline, label, command, "tee preflight")?;

    if let (Some(stdout_tee), Some(stderr_tee)) = (&stdout, &stderr) {
        let same_file = match tee_files_are_same(stdout_tee, stderr_tee) {
            Ok(same_file) => same_file,
            Err(source) => {
                let path = stdout_tee.path.clone();
                rollback_created_tee(stdout.take());
                rollback_created_tee(stderr.take());
                return Err(ProcessRunError::OpenTee {
                    label: label.to_string(),
                    stream: "stdout/stderr",
                    path,
                    source,
                });
            }
        };
        if same_file {
            let stdout_path = stdout_tee.path.clone();
            let stderr_path = stderr_tee.path.clone();
            rollback_created_tee(stdout.take());
            rollback_created_tee(stderr.take());
            return Err(ProcessRunError::TeeConflict {
                label: label.to_string(),
                stdout: stdout_path,
                stderr: stderr_path,
            });
        }
    }

    let stdout = match stdout.take() {
        Some(tee) => {
            let path = tee.path.clone();
            Some(PreparedTee::new(tee, stdout_tee_limit).map_err(|source| {
                ProcessRunError::OpenTee {
                    label: label.to_string(),
                    stream: "stdout",
                    path,
                    source,
                }
            })?)
        }
        None => None,
    };
    let stderr = match stderr.take() {
        Some(tee) => {
            let path = tee.path.clone();
            match PreparedTee::new(tee, stderr_tee_limit) {
                Ok(tee) => Some(tee),
                Err(source) => {
                    let mut transaction = PreparedTees {
                        stdout,
                        stderr: None,
                        finished: false,
                    };
                    let rollback = transaction.rollback().err();
                    return Err(ProcessRunError::OpenTee {
                        label: label.to_string(),
                        stream: "stderr",
                        path,
                        source: combine_tee_rollback_error(source, rollback),
                    });
                }
            }
        }
        None => None,
    };
    let mut transaction = PreparedTees {
        stdout,
        stderr,
        finished: false,
    };
    if let Err((stream, path, source)) = transaction.initialize() {
        let rollback = transaction.rollback().err();
        return Err(ProcessRunError::OpenTee {
            label: label.to_string(),
            stream,
            path,
            source: combine_tee_rollback_error(source, rollback),
        });
    }
    if let Err(error) =
        ensure_setup_budget(operation_deadline, label, command, "tee initialization")
    {
        let rollback = transaction.rollback().err();
        return Err(append_process_run_error_cleanup(
            error,
            rollback.map(|error| error.to_string()),
        ));
    }
    #[cfg(all(test, unix))]
    if let Some(pid_path) = env::var_os("MARS_TEST_TEE_HELPER_PID_FILE") {
        let pids = [&transaction.stdout, &transaction.stderr]
            .into_iter()
            .flatten()
            .filter_map(|tee| tee.writer.as_ref())
            .map(|writer| writer.helper.child.id().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        if let Err(source) = fs::write(&pid_path, pids) {
            let rollback = transaction.rollback().err();
            return Err(ProcessRunError::OpenTee {
                label: label.to_string(),
                stream: "stdout/stderr",
                path: PathBuf::from(pid_path),
                source: combine_tee_rollback_error(source, rollback),
            });
        }
    }
    Ok(transaction)
}

fn combine_tee_rollback_error(
    source: std::io::Error,
    rollback: Option<std::io::Error>,
) -> std::io::Error {
    match rollback {
        Some(rollback) => std::io::Error::new(
            source.kind(),
            format!("{source}; tee transaction rollback failed: {rollback}"),
        ),
        None => source,
    }
}

struct TeePreflight {
    file: File,
    path: PathBuf,
    created: bool,
}

struct CreatedTeeGuard<'a> {
    file: &'a File,
    path: &'a Path,
    armed: bool,
}

impl CreatedTeeGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CreatedTeeGuard<'_> {
    fn drop(&mut self) {
        if self.armed && tee_path_matches_file(self.path, self.file).unwrap_or(false) {
            let _ = fs::remove_file(self.path);
        }
    }
}

struct PreparedTees {
    stdout: Option<PreparedTee>,
    stderr: Option<PreparedTee>,
    finished: bool,
}

impl PreparedTees {
    fn initialize(&mut self) -> Result<(), (&'static str, PathBuf, std::io::Error)> {
        for (stream, tee) in [
            ("stdout", self.stdout.as_mut()),
            ("stderr", self.stderr.as_mut()),
        ] {
            let Some(tee) = tee else {
                continue;
            };
            if let Err(source) = tee.start_helper(stream) {
                return Err((stream, tee.path.clone(), source));
            }
        }
        for (stream, tee) in [
            ("stdout", self.stdout.as_mut()),
            ("stderr", self.stderr.as_mut()),
        ] {
            let Some(tee) = tee else {
                continue;
            };
            if let Err(source) = tee.truncate(stream) {
                return Err((stream, tee.path.clone(), source));
            }
        }
        Ok(())
    }

    fn validate(&self, label: &str) -> Result<(), ProcessRunError> {
        for (stream, tee) in [
            ("stdout", self.stdout.as_ref()),
            ("stderr", self.stderr.as_ref()),
        ] {
            let Some(tee) = tee else {
                continue;
            };
            match tee.path_matches_file() {
                Ok(true) => {}
                Ok(false) => {
                    return Err(ProcessRunError::OpenTee {
                        label: label.to_string(),
                        stream,
                        path: tee.path.clone(),
                        source: std::io::Error::other(
                            "tee path identity changed before transaction commit",
                        ),
                    });
                }
                Err(source) => {
                    return Err(ProcessRunError::OpenTee {
                        label: label.to_string(),
                        stream,
                        path: tee.path.clone(),
                        source,
                    });
                }
            }
        }
        Ok(())
    }

    fn commit(mut self) -> (Option<TeeWriter>, Option<TeeWriter>) {
        self.finished = true;
        (
            self.stdout.as_mut().and_then(|tee| tee.writer.take()),
            self.stderr.as_mut().and_then(|tee| tee.writer.take()),
        )
    }

    fn rollback(&mut self) -> std::io::Result<()> {
        for tee in [&mut self.stdout, &mut self.stderr].into_iter().flatten() {
            drop(tee.writer.take());
        }
        let mut errors = Vec::new();
        for tee in [&mut self.stdout, &mut self.stderr].into_iter().flatten() {
            if let Err(error) = tee.rollback() {
                errors.push(format!("{}: {error}", tee.path.display()));
            }
        }
        self.finished = true;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(std::io::Error::other(errors.join("; ")))
        }
    }
}

impl Drop for PreparedTees {
    fn drop(&mut self) {
        if !self.finished {
            if let Err(error) = self.rollback() {
                fail_closed_stuck_owner(&format!("tee transaction rollback: {error}"));
            }
        }
    }
}

struct PreparedTee {
    startup_file: Option<File>,
    rollback_file: Option<File>,
    writer: Option<TeeWriter>,
    backup: Option<TeeBackup>,
    path: PathBuf,
    created: bool,
    modified: bool,
    max_bytes: usize,
}

impl PreparedTee {
    fn new(tee: TeePreflight, max_bytes: usize) -> std::io::Result<Self> {
        if tee.file.metadata()?.len() > max_bytes as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!(
                    "existing tee file exceeds the configured {max_bytes} byte transactional limit"
                ),
            ));
        }
        let backup = if tee.created {
            None
        } else {
            Some(TeeBackup::create(&tee.file, &tee.path)?)
        };
        let rollback_file = tee.file.try_clone()?;
        Ok(Self {
            startup_file: Some(tee.file),
            rollback_file: Some(rollback_file),
            writer: None,
            backup,
            path: tee.path,
            created: tee.created,
            modified: false,
            max_bytes,
        })
    }

    fn start_helper(&mut self, stream: &'static str) -> std::io::Result<()> {
        #[cfg(not(test))]
        let _ = stream;
        #[cfg(test)]
        if env::var_os("MARS_TEST_FAIL_TEE_HELPER_STREAM").as_deref() == Some(OsStr::new(stream)) {
            return Err(std::io::Error::other(format!(
                "synthetic {stream} tee helper startup failure"
            )));
        }
        if !self.path_matches_file()? {
            return Err(std::io::Error::other(
                "tee path identity changed before helper startup",
            ));
        }
        let file = self
            .startup_file
            .take()
            .ok_or_else(|| std::io::Error::other("tee helper file was already consumed"))?;
        self.writer = Some(TeeWriter::start(file, self.path.clone(), self.max_bytes)?);
        Ok(())
    }

    fn truncate(&mut self, stream: &'static str) -> std::io::Result<()> {
        #[cfg(not(test))]
        let _ = stream;
        #[cfg(test)]
        if env::var_os("MARS_TEST_FAIL_TEE_TRUNCATE_STREAM").as_deref() == Some(OsStr::new(stream))
        {
            return Err(std::io::Error::other(format!(
                "synthetic {stream} tee truncate failure"
            )));
        }
        if !self.path_matches_file()? {
            return Err(std::io::Error::other(
                "tee path identity changed before transactional truncate",
            ));
        }
        let file = self
            .rollback_file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("tee rollback file was already closed"))?;
        file.set_len(0)?;
        self.modified = true;
        file.seek(SeekFrom::Start(0)).map(|_| ())
    }

    fn path_matches_file(&self) -> std::io::Result<bool> {
        let file = self
            .rollback_file
            .as_ref()
            .ok_or_else(|| std::io::Error::other("tee rollback file was already closed"))?;
        tee_path_matches_file(&self.path, file)
    }

    fn rollback(&mut self) -> std::io::Result<()> {
        let Some(mut file) = self.rollback_file.take() else {
            return Ok(());
        };
        if self.created {
            let matches = tee_path_matches_file(&self.path, &file).unwrap_or(false);
            drop(file);
            if matches {
                match fs::remove_file(&self.path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            return Ok(());
        }
        if !self.modified {
            return Ok(());
        }
        let backup = self
            .backup
            .as_ref()
            .ok_or_else(|| std::io::Error::other("existing tee omitted rollback backup"))?;
        backup.restore(&mut file)
    }
}

#[cfg(target_os = "linux")]
mod public_system_paths;
include!("process_runner/part2.rs");
include!("process_runner/part3.rs");

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn cursor_providerless_offline_uds_systemd_properties_for_test(
    profile: CursorProviderlessOfflineUdsProfile,
    program: &Path,
    current_dir: &Path,
) -> io::Result<Vec<String>> {
    let spec = ProcessSpec::direct(
        "providerless Cursor offline UDS profile projection",
        program,
        std::iter::empty::<OsString>(),
        current_dir,
        8 * 1024,
    )
    .with_private_runtime_home(true)
    .with_private_runtime_cursor_home(true)
    .with_side_effect_confinement(SideEffectConfinementProfile::CursorProviderlessOfflineUds(
        profile,
    ));
    validate_process_spec_bounds(&spec)?;
    let sandbox = resolve_systemd_sandbox(&spec)?.ok_or_else(|| {
        io::Error::other("providerless Cursor test profile did not resolve a systemd sandbox")
    })?;
    let mut command = Command::new("systemd-run");
    let runtime_dir = Path::new("/run/user/1000/mars-test-runtime");
    apply_systemd_sandbox_properties(&mut command, &sandbox, runtime_dir);
    command
        .arg(systemd_path_property("BindPaths=", runtime_dir, false))
        .arg(systemd_path_property("ReadWritePaths=", runtime_dir, false));
    Ok(command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn verify_cursor_providerless_offline_uds_filter_for_test(
    value: &str,
) -> io::Result<()> {
    verify_effective_system_call_filter(
        SideEffectConfinementProfileKind::CursorProviderlessOfflineUds,
        value,
    )
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn verify_cursor_providerless_offline_uds_network_for_test(
    private_network: &str,
    address_families: &str,
) -> io::Result<()> {
    verify_systemd_network_properties(
        SideEffectConfinementProfileKind::CursorProviderlessOfflineUds,
        &BTreeMap::from([
            ("PrivateNetwork".to_string(), private_network.to_string()),
            (
                "RestrictAddressFamilies".to_string(),
                address_families.to_string(),
            ),
        ]),
    )
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn external_codex_systemd_properties_for_test(
    profile: ExternalCodexProfile,
    program: &Path,
    current_dir: &Path,
) -> io::Result<Vec<String>> {
    let spec = ProcessSpec::direct(
        "external Codex systemd profile projection",
        program,
        std::iter::empty::<OsString>(),
        current_dir,
        8 * 1024,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
    let sandbox = resolve_systemd_sandbox(&spec)?.ok_or_else(|| {
        io::Error::other("external Codex test profile did not resolve a systemd sandbox")
    })?;
    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(
        &mut command,
        &sandbox,
        Path::new("/run/user/1000/mars-test-runtime"),
    );
    Ok(command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn external_claude_systemd_properties_for_test(
    profile: ExternalClaudeProfile,
    program: &Path,
    current_dir: &Path,
) -> io::Result<Vec<String>> {
    let spec = ProcessSpec::direct(
        "external Claude systemd profile projection",
        program,
        std::iter::empty::<OsString>(),
        current_dir,
        8 * 1024,
    )
    .with_private_runtime_home(true)
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalClaude(profile));
    let sandbox = resolve_systemd_sandbox(&spec)?.ok_or_else(|| {
        io::Error::other("external Claude test profile did not resolve a systemd sandbox")
    })?;
    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(
        &mut command,
        &sandbox,
        Path::new("/run/user/1000/mars-test-runtime"),
    );
    Ok(command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn external_grok_systemd_properties_for_test(
    profile: ExternalGrokProfile,
    program: &Path,
    current_dir: &Path,
) -> io::Result<Vec<String>> {
    let spec = ProcessSpec::direct(
        "external Grok systemd profile projection",
        program,
        std::iter::empty::<OsString>(),
        current_dir,
        8 * 1024,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(profile));
    let sandbox = resolve_systemd_sandbox(&spec)?.ok_or_else(|| {
        io::Error::other("external Grok test profile did not resolve a systemd sandbox")
    })?;
    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(
        &mut command,
        &sandbox,
        Path::new("/run/user/1000/mars-test-runtime"),
    );
    Ok(command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn private_runtime_environment_for_test(
    spec: &ProcessSpec,
    runtime_dir: &Path,
) -> io::Result<EnvironmentMode> {
    environment_with_private_runtime_home(
        &spec.environment,
        runtime_dir,
        spec.private_runtime_home,
        spec.private_runtime_codex_home,
        spec.private_runtime_grok_home,
        spec.private_runtime_cursor_home,
        spec.staged_codex_home.as_deref(),
    )
}

#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod filesystem_capture_contract_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn output() -> ProcessOutput {
        ProcessOutput {
            status: Some(ExitStatus::from_raw(0)),
            duration: Duration::ZERO,
            timed_out: false,
            process_tree: ProcessTreeEvidence::VerifiedEmpty(
                ContainmentBackend::SystemdUserService,
            ),
            side_effects: SideEffectConfinementEvidence::Verified(
                SideEffectConfinementProfileKind::TrustedCompatibility,
            ),
            stdout: CapturedBytes::default(),
            stderr: CapturedBytes::default(),
            process_error: None,
            stdin_error: None,
        }
    }

    fn spec() -> ProcessSpec {
        ProcessSpec::shell("capture contract", Shell::UnixSh, "true", "/workspace", 32)
    }

    // Synthetic private state tests ownership and matching, never native sandbox verification.
    fn pending(spec: &ProcessSpec) -> Box<VerifiedReadOnlyFilesystem> {
        Box::new(VerifiedReadOnlyFilesystem {
            prepared: Box::new(spec.clone()),
            evidence: ReadOnlyFilesystemEvidence {
                native_entry: None,
                facts: Arc::new(AppliedReadOnlyFilesystem {
                    kind: SideEffectConfinementProfileKind::TrustedCompatibility,
                    access: WorkspaceAccess::ReadOnly,
                    current_dir: spec.current_dir.clone(),
                    workspace_root: spec.current_dir.clone(),
                    runtime_root: PathBuf::from("/private-runtime"),
                    pinned_descriptor_digest: None,
                    path_classes: vec![(2, PathBuf::from("/private-runtime"))],
                    mounts: Vec::new(),
                }),
            },
        })
    }

    fn capture(spec: &ProcessSpec) -> SettledProcessCapture {
        SettledProcessCapture {
            output: output(),
            read_only: Some(Box::new(SettledReadOnlyFilesystem {
                submitted: Box::new(spec.clone()),
                verified: pending(spec),
            })),
        }
    }

    #[test]
    fn identical_public_command_without_private_pin_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().expect("pin fixture directory");
        let program = temp.path().join("pin-fixture");
        let source = ["/usr/bin/true", "/bin/sh"]
            .into_iter()
            .find(|path| {
                let Ok(metadata) = fs::metadata(path) else {
                    return false;
                };
                if !metadata.is_file() || metadata.len() > 4 * 1024 * 1024 {
                    return false;
                }
                let Ok(mut file) = fs::File::open(path) else {
                    return false;
                };
                let mut magic = [0; 4];
                std::io::Read::read_exact(&mut file, &mut magic).is_ok() && magic == *b"\x7fELF"
            })
            .expect("a readable native ELF no larger than 4 MiB at /usr/bin/true or /bin/sh");
        fs::copy(source, &program).expect("copy small native executable fixture");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755))
            .expect("make fixture executable");
        let base = ProcessSpec::direct(
            "pin contract",
            &program,
            std::iter::empty::<OsString>(),
            program.parent().expect("executable parent"),
            32,
        );
        let executable = PinnedDirectExecutable::capture_for_test(&program)
            .expect("capture existing executable");
        let submitted = base
            .clone()
            .with_pinned_direct_executable(executable)
            .expect("bind matching executable");
        assert!(submitted.command == base.command);
        assert!(submitted.current_dir == base.current_dir);
        assert!(submitted != base);
        let mut without_pin = submitted.clone();
        without_pin.pinned_direct = None;
        assert!(without_pin == base);
        assert!(capture(&submitted)
            .into_parts_for_spec(&submitted)
            .1
            .is_some());
        let (output, evidence) = capture(&submitted).into_parts_for_spec(&base);
        assert!(output.status.is_some());
        assert!(evidence.is_none());
    }

    #[test]
    fn public_verified_flags_and_absent_pending_cannot_issue_private_proof() {
        let submitted = spec();
        let capture = SettledProcessCapture {
            output: output(),
            read_only: None,
        };
        let (output, evidence) = capture.into_parts_for_spec(&submitted);
        assert!(output.side_effects.is_verified());
        assert!(evidence.is_none());
        let mut absent = None;
        assert!(take_fresh_read_only_filesystem(&mut absent, false, true, true).is_none());
    }

    #[test]
    fn exact_submission_match_preserves_output_but_refuses_command_cwd_and_profile_drift() {
        let submitted = spec();
        assert!(capture(&submitted)
            .into_parts_for_spec(&submitted)
            .1
            .is_some());
        let mut changed = Vec::new();
        let mut command = submitted.clone();
        command.command = ProcessCommand::Direct {
            program: PathBuf::from("/different-executable"),
            args: vec![OsString::from("different-argument")],
        };
        changed.push(command);
        let mut cwd = submitted.clone();
        cwd.current_dir.push("different");
        changed.push(cwd);
        let mut profile = submitted.clone();
        profile.side_effects = SideEffectConfinementProfile::TrustedCompatibility;
        changed.push(profile);
        let mut environment = submitted.clone();
        environment.environment = EnvironmentMode::ClearAndSet(BTreeMap::new());
        changed.push(environment);
        for different in changed {
            let (output, evidence) = capture(&submitted).into_parts_for_spec(&different);
            assert!(output.status.is_some());
            assert!(evidence.is_none());
        }
    }

    #[test]
    fn fresh_owned_cleanup_transfers_once_and_refuses_missing_ownership_or_error() {
        let submitted = spec();
        for (cleaned, owned, succeeded) in [
            (true, true, true),
            (false, false, true),
            (false, true, false),
        ] {
            let mut value = Some(pending(&submitted));
            assert!(
                take_fresh_read_only_filesystem(&mut value, cleaned, owned, succeeded).is_none()
            );
            assert!(value.is_none());
        }
        let mut value = Some(pending(&submitted));
        assert!(take_fresh_read_only_filesystem(&mut value, false, true, true).is_some());
        assert!(take_fresh_read_only_filesystem(&mut value, false, true, true).is_none());
    }

    #[test]
    fn final_readiness_refuses_timeout_cancellation_and_io_errors_without_requiring_exit_zero() {
        assert!(filesystem_capture_ready(&output(), false));
        assert!(!filesystem_capture_ready(&output(), true));
        let mut timed_out = output();
        timed_out.timed_out = true;
        assert!(!filesystem_capture_ready(&timed_out, false));
        let mut io = output();
        io.process_error = Some("owned output did not settle".into());
        assert!(!filesystem_capture_ready(&io, false));
        let mut stdin = output();
        stdin.stdin_error = Some("stdin write failed".into());
        assert!(!filesystem_capture_ready(&stdin, false));
        let mut failed_root = output();
        failed_root.status = Some(ExitStatus::from_raw(7 << 8));
        assert!(filesystem_capture_ready(&failed_root, false));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod mechanical_executor_lifecycle_tests {
    use super::*;
    use crate::mutation_taxonomy::{
        admit_assignment_child_process_intent, AssignmentProcessLaunchKind,
        AssignmentProcessMechanicalBinding, SealedMechanicalExecutorDuty,
        SealedMechanicalExecutorPhase, SealedMechanicalExecutorRole, ASSIGNMENT_CHILD_PROCESS_DUTY,
    };
    use std::os::unix::fs::PermissionsExt;

    fn named_codex_counter_fixture(root: &Path) -> (PathBuf, PathBuf) {
        let program = root.join("codex");
        let counter = root.join("spawn-count");
        fs::write(
            &program,
            format!("#!/bin/sh\nprintf x >> '{}'\nexit 0\n", counter.display()),
        )
        .expect("write named codex fixture");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).expect("chmod fixture");
        (
            fs::canonicalize(&program).expect("canonical fixture"),
            counter,
        )
    }

    #[test]
    fn generic_process_spec_weak_mechanical_without_proof_is_refused_before_spawn() {
        let overlay = crate::supervise::install_test_fixture_models(&[(
            "fixture-weak-mechanical",
            crate::supervise::ModelCapabilityClass::WeakMechanical,
        )])
        .expect("overlay");
        let temp = tempfile::tempdir().expect("tempdir");
        git2::Repository::init(temp.path()).expect("init repository");
        let (program, counter) = named_codex_counter_fixture(temp.path());
        let metadata =
            AgentLaunchMetadata::new(temp.path(), "worker", "run-generic", "task-generic")
                .expect("lifecycle metadata");
        let spec = ProcessSpec::direct(
            "generic weak without proof",
            program,
            ["exec", "-m", "fixture-weak-mechanical"],
            temp.path(),
            128,
        )
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(Duration::from_secs(10)))
        .with_containment(ContainmentPolicy::TrustedBestEffort)
        .with_agent_lifecycle(metadata);
        let error = run_process(spec).expect_err("weak mechanical without proof must refuse");
        assert!(
            format!("{error:#}").contains("weak_mechanical launch requires consumed"),
            "{error:#}"
        );
        assert!(
            !counter.exists(),
            "generic ProcessSpec without proof must not spawn"
        );
        drop(overlay);
    }

    #[test]
    fn cloned_process_spec_mechanical_proof_cannot_spawn_twice() {
        let overlay = crate::supervise::install_test_fixture_models(&[(
            "fixture-weak-mechanical",
            crate::supervise::ModelCapabilityClass::WeakMechanical,
        )])
        .expect("overlay");
        let temp = tempfile::tempdir().expect("tempdir");
        git2::Repository::init(temp.path()).expect("init repository");
        let (program, counter) = named_codex_counter_fixture(temp.path());
        let cwd = temp.path();
        let staging = temp.path().join("last-message.raw");
        fs::write(&staging, b"").expect("staging");
        let args = ["exec", "-m", "fixture-weak-mechanical"];
        let grant = admit_assignment_child_process_intent(
            "run-clone-proof",
            "assignment-clone",
            1,
            Path::new("codex"),
            Some("fixture-weak-mechanical"),
            ASSIGNMENT_CHILD_PROCESS_DUTY,
        )
        .expect("admit")
        .seal_mechanical_executor(
            SealedMechanicalExecutorRole::Worker,
            SealedMechanicalExecutorPhase::MechanicalTerminal,
            SealedMechanicalExecutorDuty::RunPreselectedCommand,
        )
        .expect("seal mechanical")
        .seal_independently_verified_canonical_binding(&program, args, &staging, cwd)
        .expect("seal canonical");
        let proof = grant
            .consume_for_process_binding(
                &program,
                cwd,
                &args,
                &staging,
                "run-clone-proof",
                "assignment-clone",
                1,
                AssignmentProcessLaunchKind::AssignmentChild,
                Some("fixture-weak-mechanical"),
                ASSIGNMENT_CHILD_PROCESS_DUTY,
                Some(AssignmentProcessMechanicalBinding::worker(
                    SealedMechanicalExecutorDuty::RunPreselectedCommand,
                    SealedMechanicalExecutorRole::Worker.as_str(),
                )),
            )
            .expect("consume")
            .expect("proof");
        let metadata =
            AgentLaunchMetadata::new(temp.path(), "worker", "run-clone-proof", "assignment-clone")
                .expect("lifecycle metadata");
        let spec = ProcessSpec::direct("cloned mechanical proof", &program, args, cwd, 128)
            .with_stdin(StdinMode::Null)
            .with_timeout(Some(Duration::from_secs(10)))
            .with_containment(ContainmentPolicy::TrustedBestEffort)
            .with_agent_lifecycle(metadata)
            .with_consumed_mechanical_executor_proof(proof);
        let cloned = spec.clone();
        run_process(spec).expect("first execution must spawn");
        assert_eq!(fs::read_to_string(&counter).expect("count"), "x");
        let error = run_process(cloned).expect_err("cloned proof must refuse before second spawn");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("mechanical executor proof reservation failed closed")
                || rendered.contains("assignment_process_launch_grant_consumed"),
            "{rendered}"
        );
        assert_eq!(
            fs::read_to_string(&counter).expect("count after replay"),
            "x",
            "cloned ProcessSpec must not spawn a second target"
        );
        drop(overlay);
    }

    #[test]
    fn mechanical_proof_changed_cwd_is_refused_before_spawn() {
        let overlay = crate::supervise::install_test_fixture_models(&[(
            "fixture-weak-mechanical",
            crate::supervise::ModelCapabilityClass::WeakMechanical,
        )])
        .expect("overlay");
        let temp = tempfile::tempdir().expect("tempdir");
        git2::Repository::init(temp.path()).expect("init repository");
        let (program, counter) = named_codex_counter_fixture(temp.path());
        let cwd = temp.path();
        let changed_cwd = temp.path().join("other-cwd");
        fs::create_dir(&changed_cwd).expect("changed cwd");
        let staging = temp.path().join("last-message.raw");
        fs::write(&staging, b"").expect("staging");
        let args = ["exec", "-m", "fixture-weak-mechanical"];
        let grant = admit_assignment_child_process_intent(
            "run-cwd-proof",
            "assignment-cwd",
            1,
            Path::new("codex"),
            Some("fixture-weak-mechanical"),
            ASSIGNMENT_CHILD_PROCESS_DUTY,
        )
        .expect("admit")
        .seal_mechanical_executor(
            SealedMechanicalExecutorRole::Worker,
            SealedMechanicalExecutorPhase::MechanicalTerminal,
            SealedMechanicalExecutorDuty::RunPreselectedCommand,
        )
        .expect("seal mechanical")
        .seal_independently_verified_canonical_binding(&program, args, &staging, cwd)
        .expect("seal canonical");
        let proof = grant
            .consume_for_process_binding(
                &program,
                cwd,
                &args,
                &staging,
                "run-cwd-proof",
                "assignment-cwd",
                1,
                AssignmentProcessLaunchKind::AssignmentChild,
                Some("fixture-weak-mechanical"),
                ASSIGNMENT_CHILD_PROCESS_DUTY,
                Some(AssignmentProcessMechanicalBinding::worker(
                    SealedMechanicalExecutorDuty::RunPreselectedCommand,
                    SealedMechanicalExecutorRole::Worker.as_str(),
                )),
            )
            .expect("consume")
            .expect("proof");
        let metadata =
            AgentLaunchMetadata::new(temp.path(), "worker", "run-cwd-proof", "assignment-cwd")
                .expect("lifecycle metadata");
        let spec = ProcessSpec::direct(
            "changed cwd mechanical proof",
            &program,
            args,
            &changed_cwd,
            128,
        )
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(Duration::from_secs(10)))
        .with_containment(ContainmentPolicy::TrustedBestEffort)
        .with_agent_lifecycle(metadata)
        .with_consumed_mechanical_executor_proof(proof);
        let error = run_process(spec).expect_err("changed cwd must refuse before spawn");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("mechanical executor proof does not match launched cwd"),
            "{rendered}"
        );
        assert!(
            !counter.exists(),
            "changed cwd must not execute the named-codex fixture"
        );
        drop(overlay);
    }

    #[test]
    fn compose_process_cancellations_observes_sources_without_mutating_them() {
        let source = ProcessCancellation::new();
        let composed = compose_process_cancellations(std::slice::from_ref(&source));
        assert!(!composed.is_cancelled());
        source.cancel();
        assert!(composed.is_cancelled());
        composed.cancel();
        assert!(source.is_cancelled());
    }

    #[test]
    fn process_cancellation_combined_matches_compose_helper() {
        let a = ProcessCancellation::new();
        let b = ProcessCancellation::new();
        let via_combined = ProcessCancellation::combined(&[a.clone(), b.clone()]);
        b.cancel();
        assert!(via_combined.is_cancelled());
        assert!(!a.is_cancelled());
    }

    #[test]
    fn compose_process_cancellations_observes_child_scope_without_cancelling_parent() {
        let root = ProcessCancellation::new();
        let child = root.child_scope();
        let composed = compose_process_cancellations(std::slice::from_ref(&child));
        child.cancel();
        assert!(composed.is_cancelled());
        assert!(!root.is_cancelled());
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod start_gate_fixture_tests;
