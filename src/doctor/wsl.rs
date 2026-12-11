//! Windows-side observations only: never install, start a distro, log in, or qualify a launch.
//! Compiled for tests on every target; only the native transport is Windows-specific.

use super::{check, Check, Status};
use crate::build_identity::{ExecutableBuildIdentity, SourceState};
use serde::Deserialize;

const SETUP: &str = "run scripts/mars-wsl-setup.ps1 -Check -Distro <name>; use its explicit setup mode or mars-wsl-bootstrap.py to repair prerequisites";
const SELECT: &str = "prepare WSL2 with scripts/mars-wsl-setup.ps1; select it with MARS_WSL_DISTRO (otherwise the WSL default is used); start it explicitly, then rerun doctor";
const QUALIFY: &str = "run Linux mars doctor inside a delegated systemd user service, then launch supervised runs through the qualified WSL2 route";
const ROOT_BUDGET_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const INVENTORY_MAX_ENTRIES: u64 = 4096;
const INVENTORY_MAX_DEPTH: u64 = 6;
const INVENTORY_PATHS: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "~/agent-work",
    "~/mars-*",
    "~/maco-*",
    "~/.cache/mars-*",
    "~/.cache/maco-*",
];

/// The transport accepts only this closed set of read-only observations.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Observation {
    Distributions,
    Running,
    Guest(String),
}

impl Observation {
    fn arguments(&self) -> Vec<String> {
        match self {
            Self::Distributions => vec!["--list".into(), "--verbose".into()],
            Self::Running => vec!["--list".into(), "--running".into(), "--quiet".into()],
            Self::Guest(distro) => [
                "--distribution",
                distro,
                "--cd",
                "/",
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-B",
                "-c",
                GUEST_READ_ONLY,
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        }
    }
}

trait WslDoctorProbe {
    fn observe(&self, observation: &Observation) -> Result<String, String>;
}

fn decode_output(bytes: &[u8]) -> Result<String, String> {
    // Older WSL emits UTF-16LE lists, sometimes without a BOM; Python emits UTF-8.
    let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.contains(&0) {
        let bytes = bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes);
        if !bytes.len().is_multiple_of(2) {
            return Err("invalid UTF-16 WSL observation".into());
        }
        let units: Vec<_> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| "invalid UTF-16 WSL observation")?
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|_| "invalid UTF-8 WSL observation")?
    };
    if text.contains('\0') {
        return Err("NUL in WSL observation".into());
    }
    Ok(text.trim_start_matches('\u{feff}').to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Distribution {
    name: String,
    version: u8,
    default: bool,
}

/// State labels and the header are localized by WSL. Only the final numeric
/// version is interpreted here; running state comes from --running --quiet.
fn distributions(text: &str) -> Result<Vec<Distribution>, String> {
    let mut result = Vec::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let default = line.starts_with('*');
        let line = line.trim_start_matches('*').trim();
        let Some(version) = line
            .split_whitespace()
            .next_back()
            .and_then(|value| value.parse::<u8>().ok())
        else {
            // Only the initial table header may lack a numeric final column.
            if result.is_empty() && !default {
                continue;
            }
            return Err("unrecognized WSL distribution table".into());
        };
        // Columns have variable padding; split the remaining state column
        // from the name without assuming the name has no spaces.
        let prefix = line[..line.len() - version.to_string().len()].trim_end();
        let name_end = prefix
            .rfind(char::is_whitespace)
            .ok_or("WSL distribution state column is missing")?;
        let name = prefix[..name_end].trim_end();
        if name.is_empty() || name.chars().any(char::is_control) || version == 0 {
            return Err("invalid WSL distribution row".into());
        }
        result.push(Distribution {
            name: name.to_owned(),
            version,
            default,
        });
    }
    Ok(result)
}

#[derive(Debug, Clone, Deserialize)]
struct GuestBinary {
    path: String,
    version: Option<String>,
    source_revision: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GuestLogin {
    PrivateMarkerPresent,
    PrivateMarkerMissing,
    HomeMissing,
    #[serde(other)]
    Unverified,
}

#[cfg(test)]
const FIXTURE_REVISION: &str = "0123456789abcdef0123456789abcdef01234567";

#[cfg(test)]
fn fixture_build(version: &str) -> ExecutableBuildIdentity {
    crate::build_identity::resolve_recorded_identity(version, FIXTURE_REVISION, "clean")
}

#[derive(Debug, Clone, Deserialize)]
struct Guest {
    systemd: bool,
    cgroup_v2: bool,
    delegated_cgroup: bool,
    helpers_available: [bool; super::STRICT_CONTAINMENT_HELPERS.len()],
    runtime_directory: Option<String>,
    mars: Option<GuestBinary>,
    codex: Option<String>,
    codex_login: Option<GuestLogin>,
    // Keep older guest fixtures/observations readable. Absence is an explicit
    // warning, never evidence of storage readiness.
    storage: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct GuestMounts {
    mounts: Vec<GuestMount>,
    complete: bool,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GuestMount {
    mount_point: String,
    filesystem: String,
    mount_options: String,
    superblock_options: String,
}

#[derive(Debug, Deserialize)]
struct GuestRootBudget {
    total_bytes: u64,
    used_bytes: u64,
    available_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct GuestInventory {
    paths: Vec<String>,
    home: Option<String>,
    home_owned: bool,
    matched_roots: Vec<String>,
    count: u64,
    total_bytes: Option<u64>,
    observed_bytes_lower_bound: u64,
    complete: bool,
    max_entries: u64,
    max_depth: u64,
    symlinks_skipped: u64,
    excluded_entries: u64,
    errors: Vec<String>,
}

fn drvfs_mount_status(mount: &GuestMount) -> Status {
    if [
        &mount.mount_point,
        &mount.filesystem,
        &mount.mount_options,
        &mount.superblock_options,
    ]
    .iter()
    .any(|value| value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control))
        || mount
            .mount_point
            .split('/')
            .any(|part| matches!(part, "." | ".."))
    {
        return Status::Warn;
    }
    let tokens: Vec<_> = mount
        .mount_options
        .split([',', ';'])
        .chain(mount.superblock_options.split([',', ';']))
        .collect();
    if !(mount.mount_point.starts_with('/')
        && (mount.filesystem == "drvfs"
            || (mount.filesystem == "9p" && tokens.contains(&"aname=drvfs"))))
    {
        return Status::Warn;
    }
    let masks: Vec<_> = tokens
        .iter()
        .filter_map(|option| option.strip_prefix("umask="))
        .collect();
    if tokens
        .iter()
        .filter(|&&option| option == "metadata")
        .count()
        != 1
        || tokens.contains(&"nometadata")
        || tokens.contains(&"ro")
        || tokens
            .iter()
            .any(|option| option.starts_with("fmask=") || option.starts_with("dmask="))
        || masks.len() != 1
        || masks[0].is_empty()
        || !masks[0].bytes().all(|b| matches!(b, b'0'..=b'7'))
        || u32::from_str_radix(masks[0], 8) != Ok(0o077)
    {
        Status::Fail
    } else {
        Status::Pass
    }
}

fn guest_storage_checks(storage: &serde_json::Value) -> Vec<Check> {
    let mut checks = Vec::new();
    let mounts = serde_json::from_value::<GuestMounts>(storage["drvfs"].clone());
    let (status, reason) = match mounts {
        Ok(mounts) if mounts.mounts.len() <= 128 => {
            let statuses: Vec<_> = mounts.mounts.iter().map(drvfs_mount_status).collect();
            let status = if statuses.contains(&Status::Fail) {
                Status::Fail
            } else if mounts.complete
                && mounts.error.is_none()
                && !statuses.is_empty()
                && statuses.iter().all(|status| *status == Status::Pass)
            {
                Status::Pass
            } else {
                Status::Warn
            };
            (status, format!("DrvFs mount options require writable metadata,umask=077 without fmask/dmask overrides; complete={}; error={:?}; mounts={:?}; options observed across exposed drives; check the actual repository and worktree mounts in the guest", mounts.complete, mounts.error, mounts.mounts))
        }
        _ => (
            Status::Warn,
            "unknown: missing, malformed or unbounded guest DrvFs mount observation".into(),
        ),
    };
    checks.push(check("wsl_drvfs_mount_options", status, &reason,
        "configure Windows drive mounts with metadata,umask=077 without fmask/dmask overrides; keep canonical repositories/worktrees under /mnt/<drive>; qualify filesystem semantics separately"));
    let budget = serde_json::from_value::<GuestRootBudget>(storage["root_budget"].clone());
    let (status, reason) = match budget {
        Ok(budget) if budget.total_bytes > 0
            && budget.used_bytes <= budget.total_bytes
            && budget.available_bytes <= budget.total_bytes - budget.used_bytes
            && storage["root_budget"]["error"].is_null() => {
            let within_budget = budget.used_bytes < ROOT_BUDGET_BYTES;
            (if within_budget { Status::Pass } else { Status::Warn },
                format!("WSL root statvfs: used_bytes={}; total_bytes={}; available_bytes={}; required used_bytes < {ROOT_BUDGET_BYTES} (5 GiB); within_budget={within_budget}; filesystem usage, not VHD allocation", budget.used_bytes, budget.total_bytes, budget.available_bytes))
        }
        _ => (Status::Warn, format!("unknown: missing or invalid guest root statvfs observation; required used_bytes < {ROOT_BUDGET_BYTES} (5 GiB); observation={}", storage["root_budget"])),
    };
    checks.push(check("wsl_root_budget", status, &reason,
        "review WSL root usage and retention; preserve active runs, claims and WAL on persistent Linux state separate from the Windows repository; doctor never cleans files"));
    let inventory = serde_json::from_value::<GuestInventory>(storage["temp_inventory"].clone());
    let (status, reason) = match inventory {
        Ok(inventory)
            if inventory.paths == INVENTORY_PATHS
                && inventory.matched_roots.len() <= 128
                && inventory.home.as_deref().is_none_or(|home| {
                    inventory_root_allowed(&format!("{home}/agent-work"), Some(home))
                })
                && inventory
                    .matched_roots
                    .iter()
                    .all(|root| inventory_root_allowed(root, inventory.home.as_deref()))
                && inventory.count <= INVENTORY_MAX_ENTRIES
                && inventory.max_entries == INVENTORY_MAX_ENTRIES
                && inventory.max_depth == INVENTORY_MAX_DEPTH
                && inventory.symlinks_skipped <= inventory.count
                && inventory.excluded_entries <= inventory.count
                && inventory.errors.len() <= 8
                && (!inventory.complete
                    || (inventory.count < INVENTORY_MAX_ENTRIES
                        && inventory.home_owned
                        && inventory.home.is_some()
                        && inventory.excluded_entries == 0
                        && inventory.matched_roots.iter().any(|root| root == "/tmp")
                        && inventory
                            .matched_roots
                            .iter()
                            .any(|root| root == "/var/tmp")
                        && inventory.errors.is_empty()
                        && inventory.total_bytes
                            == Some(inventory.observed_bytes_lower_bound)))
                && (inventory.complete || inventory.total_bytes.is_none()) =>
        {
            let status = if inventory.complete && inventory.observed_bytes_lower_bound == 0 {
                Status::Pass
            } else {
                Status::Warn
            };
            (status, format!("bounded no-follow unreclaimed temp inventory: paths={:?}; home={:?}; home_owned={}; matched_roots={:?}; count={}; total_bytes={:?}; observed_bytes_lower_bound={}; complete={}; max_entries={}; max_depth={}; symlinks_skipped={}; excluded_entries={}; errors={:?}; regular-file logical bytes only; legacy repository .agents/temp/.worktrees are covered only within matched HOME roots; other repositories are not inventoried by this guest probe; contents may be active; no cleanup eligibility inferred", inventory.paths, inventory.home, inventory.home_owned, inventory.matched_roots, inventory.count, inventory.total_bytes, inventory.observed_bytes_lower_bound, inventory.complete, inventory.max_entries, inventory.max_depth, inventory.symlinks_skipped, inventory.excluded_entries, inventory.errors))
        }
        _ => (
            Status::Warn,
            "unknown: missing, malformed or inconsistent bounded guest temp inventory".into(),
        ),
    };
    checks.push(check("wsl_temp_inventory", status, &reason,
        "review residue and incomplete scans with the owner retention policy; doctor does not remove files or inspect private run state; /run/user/UID is transient runtime only"));
    checks
}

fn inventory_root_allowed(root: &str, home: Option<&str>) -> bool {
    if root == "/tmp" || root == "/var/tmp" {
        return true;
    }
    let Some(home) = home.filter(|home| {
        home.starts_with('/')
            && *home != "/"
            && !home.ends_with('/')
            && home.len() <= 4096
            && !home.chars().any(char::is_control)
            && !home
                .split('/')
                .any(|part| matches!(part, "." | ".." | ".mars" | ".maco"))
    }) else {
        return false;
    };
    let Some(relative) = root
        .strip_prefix(home)
        .and_then(|path| path.strip_prefix('/'))
    else {
        return false;
    };
    let name = relative.strip_prefix(".cache/").unwrap_or(relative);
    relative == "agent-work"
        || (!name.contains('/')
            && (name.starts_with("mars-") || name.starts_with("maco-"))
            && name.len() > 5
            && !name.chars().any(char::is_control))
}

struct WslSnapshot {
    distribution: Result<Distribution, String>,
    guest: Result<Guest, String>,
}

fn collect(probe: &impl WslDoctorProbe, selected: Option<&str>) -> WslSnapshot {
    let inspect = || {
        if selected.is_some_and(|name| {
            name.is_empty() || name.starts_with('-') || name.chars().any(char::is_control)
        }) {
            return Err("MARS_WSL_DISTRO must contain a nonempty distribution name".into());
        }
        let installed = distributions(&probe.observe(&Observation::Distributions)?)?;
        let mut selected_distributions = installed.into_iter().filter(|distro| match selected {
            Some(name) => distro.name == name,
            None => distro.default,
        });
        let distro = selected_distributions
            .next()
            .ok_or_else(|| "selected/default WSL distribution is unavailable".to_owned())?;
        if selected_distributions.next().is_some() {
            return Err("ambiguous WSL distribution selection; guest probe skipped".into());
        }
        if distro.version != 2 {
            return Err(format!(
                "{} uses WSL{}; WSL2 is required",
                distro.name, distro.version
            ));
        }
        // Do not wake a stopped distro just to inspect it. WSL has no atomic
        // attach-only exec: an external concurrent shutdown can still race
        // this immediately preceding read. No start/install/shutdown is issued.
        let running = probe.observe(&Observation::Running)?;
        if !running
            .trim_start_matches('\u{feff}')
            .lines()
            .any(|line| line.trim() == distro.name)
        {
            return Err(format!(
                "{} is stopped or its running state is unknown; guest probe skipped",
                distro.name
            ));
        }
        Ok(distro)
    };
    let distribution = inspect();
    let guest = match &distribution {
        Ok(distro) => probe
            .observe(&Observation::Guest(distro.name.clone()))
            .and_then(|json| {
                serde_json::from_str(&json).map_err(|_| "invalid WSL guest observation".into())
            }),
        Err(_) => Err("not checked: selected WSL2 distribution is unavailable or stopped".into()),
    };
    WslSnapshot {
        distribution,
        guest,
    }
}

fn evaluate_windows_wsl_route(
    snapshot: &WslSnapshot,
    native_build: &ExecutableBuildIdentity,
) -> crate::host_storage::WslRoute {
    let mut checks = vec![match &snapshot.distribution {
        Ok(distro) => check(
            "wsl_distribution",
            Status::Pass,
            &format!("{}: WSL2, running (read-only observation)", distro.name),
            SELECT,
        ),
        Err(error) => check("wsl_distribution", Status::Fail, error, SELECT),
    }];
    let guest = snapshot.guest.as_ref();
    for (id, readiness, description) in [
        (
            "wsl_cgroup_v2",
            guest.map(|g| g.cgroup_v2),
            "guest exposes the unified cgroup v2 hierarchy",
        ),
        (
            "wsl_systemd",
            guest.map(|g| g.systemd),
            "systemd is PID 1 in the guest",
        ),
        (
            "wsl_delegated_cgroup",
            guest.map(|g| g.delegated_cgroup),
            "guest user manager exposes delegated cgroup v2 controls",
        ),
    ] {
        checks.push(match readiness {
            Ok(ready) => check(
                id,
                if ready { Status::Pass } else { Status::Fail },
                &format!("{description}: {ready}"),
                SETUP,
            ),
            Err(error) => check(id, Status::Warn, error, SETUP),
        });
    }
    checks.push(match guest {
        Ok(guest) => {
            let missing = super::STRICT_CONTAINMENT_HELPERS
                .iter()
                .zip(guest.helpers_available)
                .filter_map(|((name, _), available)| (!available).then_some(*name))
                .collect::<Vec<_>>();
            check(
                "wsl_containment_helpers",
                if missing.is_empty() {
                    Status::Pass
                } else {
                    Status::Fail
                },
                &if missing.is_empty() {
                    "all seven guest fixed-path helpers satisfy file policy".to_owned()
                } else {
                    format!("missing trusted guest helpers: {}", missing.join(", "))
                },
                SETUP,
            )
        }
        Err(error) => check("wsl_containment_helpers", Status::Warn, error, SETUP),
    });
    checks.push(match guest {
        Ok(Guest {
            runtime_directory: Some(path),
            ..
        }) => check(
            "wsl_runtime_directory",
            Status::Pass,
            &format!("guest private runtime directory: {path}"),
            SETUP,
        ),
        Ok(_) => check(
            "wsl_runtime_directory",
            Status::Fail,
            "guest /run/user/UID is not a current-user-owned mode-0700 directory",
            "start a WSL2 user session providing a private /run/user/UID; rerun Linux mars doctor",
        ),
        Err(error) => check("wsl_runtime_directory", Status::Warn, error, SETUP),
    });
    let native_version = &native_build.package_version;
    let id = "wsl_mars_version";
    let build_remedy = "install matching clean Windows and Linux mars builds using scripts/mars-wsl-setup.ps1 for the guest; rerun doctor and qualify the guest launch";
    checks.push(match guest.map(|g| &g.mars) {
        _ if native_build.source_state != SourceState::Clean || native_build.source_revision.is_none() => check(
            id, Status::Fail,
            &format!("native version={native_version}; native mars does not have a known clean build identity; the launcher requires one"),
            build_remedy,
        ),
        Err(error) => check(id, Status::Warn, error, SETUP),
        Ok(None) => check(id, Status::Fail,
            &format!("Linux-side mars binary missing or fails system-file policy; native version={native_version}"), SETUP),
        Ok(Some(binary)) => {
            let version = binary.version.as_deref().unwrap_or("unknown");
            let guest_revision = binary.source_revision.as_deref().filter(|revision| {
                revision.len() == 40 && revision.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            });
            let (status, detail) = if version != native_version {
                (Status::Fail, "package versions differ or guest version is unknown")
            } else if guest_revision.is_none() {
                (Status::Fail, "Linux mars did not report a valid clean structured build identity")
            } else if guest_revision != native_build.source_revision.as_deref() {
                (Status::Fail, "clean source revisions differ")
            } else {
                (Status::Pass, "clean package versions and source revisions match")
            };
            check(id, status,
                &format!("{}: Linux mars version={version}; native version={native_version}; {detail}", binary.path),
                build_remedy)
        }
    });
    checks.push(match guest {
        Ok(Guest { codex: Some(path), .. }) => check("wsl_runtime_executable", Status::Pass,
            &format!("guest Codex executable: {path} (system-file policy observation only; not runtime qualification)"), SETUP),
        Ok(_) => check("wsl_runtime_executable", Status::Fail,
            "trusted guest Codex executable missing or fails system-file policy; native Windows Codex is separate", SETUP),
        Err(error) => check("wsl_runtime_executable", Status::Warn, error, SETUP),
    });
    if let Err(error) = guest {
        checks.push(check("wsl_guest_probe", Status::Fail, error, SETUP));
    }
    if let Ok(Guest {
        storage: Some(storage),
        ..
    }) = guest
    {
        checks.extend(guest_storage_checks(storage));
    }
    let login = match guest.ok().and_then(|guest| guest.codex_login.as_ref()) {
        Some(GuestLogin::PrivateMarkerPresent) => "Codex login file metadata is present in a private guest-local home",
        Some(GuestLogin::PrivateMarkerMissing) => "private guest-local Codex home has no file-based login marker; a keyring or CAM may be in use",
        Some(GuestLogin::HomeMissing) => "Codex home path is missing in the guest exec environment",
        Some(GuestLogin::Unverified) => "Codex home or login file could not be verified as private and guest-local; check CODEX_HOME placement and ownership",
        None => "guest Codex login metadata unavailable",
    };
    checks.push(check("wsl_authentication", Status::Warn,
        &format!("{login}; WSL guest login/account state is separate from native Windows; provider validity and delegated-service configuration are unverified"),
        "authenticate the selected provider separately inside the WSL2 guest; do not copy native login state"));
    let storage_warning = if guest.is_ok_and(|guest| guest.storage.is_none()) {
        "; storage not checked: guest storage observations missing (DrvFs options, root budget and temp inventory unknown)"
    } else {
        ""
    };
    checks.push(check("wsl_live_qualification", Status::Warn,
        &format!("not checked: observations do not qualify containment; wsl.exe exec may enter /init.scope rather than a delegated user service{storage_warning}"), QUALIFY));
    crate::host_storage::WslRoute {
        distro: snapshot.distribution.as_ref().ok().map(|d| d.name.clone()),
        version_parity: checks
            .iter()
            .find(|row| row.id == "wsl_mars_version")
            .unwrap()
            .clone(),
        systemd: guest.ok().map(|g| g.systemd),
        cgroup_v2: guest.ok().map(|g| g.cgroup_v2),
        guest_mars: guest
            .ok()
            .and_then(|g| g.mars.as_ref())
            .map(|binary| binary.path.clone()),
        guest_codex: guest.ok().and_then(|g| g.codex.clone()),
        login_separation: checks
            .iter()
            .find(|row| row.id == "wsl_authentication")
            .unwrap()
            .clone(),
        checks,
    }
}

/// Fixed isolated Python without profiles, bytecode, shell, PATH lookup, setup
/// or service starts. Binaries get --version; login files get a metadata-only
/// check with no content reads.
/// Temp inventory reads directory entries/metadata only, through no-follow fds.
const GUEST_READ_ONLY: &str = r#"
import json, os, pathlib, re, stat, subprocess, time

def trusted(name, executable=True, owners=(0,)):
    try:
        path = pathlib.Path(name)
        # Check every symlink and physical ancestor, not just the final target.
        pending, current, links = list(path.parts[1:]), pathlib.Path('/'), 0
        while True:
            info = current.lstat()
            if info.st_uid not in owners:
                return None
            if stat.S_ISLNK(info.st_mode):
                links += 1
                if links > 40:
                    return None
                target = pathlib.Path(os.readlink(current))
                target = target if target.is_absolute() else current.parent / target
                pending = list(target.parts[1:]) + pending
                current = pathlib.Path('/')
                continue
            root_sticky_directory = (info.st_uid == 0 and stat.S_ISDIR(info.st_mode)
                                     and info.st_mode & stat.S_ISVTX and not info.st_mode & 0o002)
            if info.st_mode & 0o022 and not root_sticky_directory:
                return None
            if not pending:
                if not stat.S_ISREG(info.st_mode) or (executable and not info.st_mode & 0o111) or info.st_mode & 0o6000:
                    return None
                if 'security.capability' in os.listxattr(current):
                    return None
                return str(current)
            if not stat.S_ISDIR(info.st_mode):
                return None
            current = current / pending.pop(0)
    except (OSError, ValueError):
        return None

uid = os.getuid()
env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
       'XDG_RUNTIME_DIR': '/run/user/' + str(uid),
       'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/' + str(uid) + '/bus'}

def read(path):
    try:
        with open(path, 'r') as source:
            return source.read(65536).strip()
    except OSError:
        return ''

def query(argv, trim=True):
    try:
        result = subprocess.run(argv, env=env, cwd='/', stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=3, check=True)
        output = result.stdout[:65536].decode('utf-8')
        return output.strip() if trim else output
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return ''

def binary(name):
    home = pathlib.Path.home()
    prefixes = (home / '.local/bin', home / '.nix-profile/bin',
                pathlib.Path('/usr/local/bin'), pathlib.Path('/usr/bin'),
                pathlib.Path('/run/current-system/sw/bin'),
                pathlib.Path('/nix/var/nix/profiles/default/bin'), pathlib.Path('/bin'))
    for prefix in prefixes:
        path = trusted(prefix / name, owners=(0, uid))
        if path:
            output = query([path, '--version'], trim=False)
            tokens = output.partition('\n')[0].split()
            version = tokens[1] if len(tokens) == 2 and tokens[0] in ('mars', 'multi-agent-runtime-system') else None
            revision = clean_revision(output, version)
            return {'path': path, 'version': version, 'source_revision': revision}
    return None

def clean_revision(output, version):
    # Match the launcher's structured version grammar and line-ending policy.
    semver = (r'[0-9]+\.[0-9]+\.[0-9]+'
              r'(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
              r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')
    if not 0 < len(output) <= 4096 or not version or not re.fullmatch(semver, version):
        return None
    lines = output.replace('\r\n', '\n').removesuffix('\n').split('\n')
    if (len(lines) == 4 and lines[0] == 'mars ' + version
            and lines[1] == 'package_version=' + version and lines[3] == 'source_state=clean'):
        revision = re.fullmatch(r'source_revision=([0-9a-f]{40})', lines[2])
        if revision:
            return revision[1]
    return None

def helper(name):
    prefixes = ('/bin', '/usr/bin') if name == 'sh' else ('/usr/bin', '/bin')
    for prefix in (*prefixes, '/run/current-system/sw/bin'):
        path = trusted(prefix + '/' + name)
        if path:
            return path
    return None

# Storage observations: fixed paths, no repository code or filesystem probes.
def drvfs_mounts(filesystems=None):
    result = {'mounts': [], 'complete': False, 'error': None}
    try:
        with open('/proc/self/mountinfo', 'rb') as source:
            raw = source.read(65537)
        if not raw or len(raw) > 65536:
            raise ValueError('mountinfo missing or exceeds 65536-byte limit')
        ids = set()
        for line in raw.decode('utf-8').splitlines():
            fields = line.split(' ')
            sep = fields.index('-')
            device = fields[2].split(':') if len(fields) > 2 else []
            if (len(line) > 4096 or sep < 6 or len(fields) != sep + 4
                    or not fields[0].isdigit() or int(fields[0]) == 0
                    or int(fields[0]) in ids or not fields[1].isdigit()
                    or len(device) != 2 or not all(part.isdigit() for part in device)
                    or not fields[3].startswith('/') or not fields[4].startswith('/')
                    or any(not part for part in fields)
                    or any(ord(char) < 32 or ord(char) == 127 for char in line)):
                raise ValueError('malformed mountinfo')
            for path in (fields[3], fields[4]):
                escaped = path.replace('\\040', '').replace('\\011', '').replace('\\012', '').replace('\\134', '')
                if '\\' in escaped or any(part in ('.', '..') for part in path.split('/')):
                    raise ValueError('invalid mountinfo path')
            ids.add(int(fields[0]))
            filesystem, options, super_options = fields[sep + 1], fields[5], fields[sep + 3]
            if filesystems is not None:
                filesystems[fields[0]] = filesystem
            tokens = (options + ',' + super_options).replace(';', ',').split(',')
            if filesystem == 'drvfs' or (filesystem == '9p' and 'aname=drvfs' in tokens):
                if len(result['mounts']) >= 128:
                    raise ValueError('DrvFs mount count exceeds 128')
                result['mounts'].append({'mount_point': fields[4], 'filesystem': filesystem,
                                         'mount_options': options, 'superblock_options': super_options})
        result['complete'] = True
    except (OSError, UnicodeError, ValueError) as error:
        result['error'] = str(error)[:256]
    return result

def held_directory(path, flags):
    parts = path.split('/')[1:]
    if (not path.startswith('/') or len(parts) > 32 or len(path) > 4096
            or any(not part or part in ('.', '..', '.mars', '.maco') for part in parts)
            or any(ord(char) < 32 or ord(char) == 127 for char in path)):
        raise ValueError('invalid bounded directory path')
    current = os.open('/', flags)
    try:
        for name in parts:
            child = os.open(name, flags, dir_fd=current)
            os.close(current)
            current = child
        return current
    except BaseException:
        os.close(current)
        raise

def codex_login_state(filesystems):
    # Inspect the exec environment only. Never print its values or open
    # auth.json. A keyring and CAM accounts can work without this file.
    owner = os.getuid()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        configured = os.environ.get('CODEX_HOME') or str(pathlib.Path.home() / '.codex')
        directory = held_directory(configured, flags)
    except FileNotFoundError:
        return 'home_missing'
    except (OSError, ValueError, RuntimeError):
        return 'unverified'
    try:
        home = os.fstat(directory)
        if owner == 0 or home.st_uid != owner or home.st_mode & 0o077:
            return 'unverified'
        mount_ids = [line.partition(':')[2].strip()
                     for line in read('/proc/self/fdinfo/' + str(directory)).splitlines()
                     if line.startswith('mnt_id:')]
        if len(mount_ids) != 1 or filesystems.get(mount_ids[0]) not in ('ext4', 'xfs', 'btrfs'):
            return 'unverified'
        try:
            marker = os.stat('auth.json', dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return 'private_marker_missing'
        if (stat.S_ISREG(marker.st_mode) and marker.st_dev == home.st_dev
                and marker.st_uid == owner and not marker.st_mode & 0o077):
            return 'private_marker_present'
        return 'unverified'
    except (OSError, ValueError):
        return 'unverified'
    finally:
        os.close(directory)

def root_budget():
    try:
        info = os.statvfs('/')
        fragment = info.f_frsize or info.f_bsize
        if (fragment <= 0 or info.f_blocks <= 0
                or not 0 <= info.f_bavail <= info.f_bfree <= info.f_blocks):
            raise ValueError('invalid statvfs blocks or sizes')
        return {'total_bytes': info.f_blocks * fragment,
                'used_bytes': (info.f_blocks - info.f_bfree) * fragment,
                'available_bytes': info.f_bavail * fragment, 'error': None}
    except (OSError, ValueError):
        return {'error': 'root statvfs unavailable or invalid'}

def temp_inventory():
    paths = ['/tmp', '/var/tmp', '~/agent-work', '~/mars-*', '~/maco-*',
             '~/.cache/mars-*', '~/.cache/maco-*']
    max_entries, max_depth = 4096, 6
    result = {'paths': paths, 'home': None, 'home_owned': False, 'matched_roots': [],
              'count': 0, 'total_bytes': None,
              'observed_bytes_lower_bound': 0, 'complete': True,
              'max_entries': max_entries, 'max_depth': max_depth,
              'symlinks_skipped': 0, 'excluded_entries': 0, 'errors': []}
    deadline = time.monotonic() + 1.0
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    owner_uid = os.getuid()
    runtime_dirs = {'.mars', '.maco'}
    excluded = runtime_dirs | {'.ssh', '.gnupg', '.codex', '.claude', '.aws', '.azure',
                               '.config', '.kube', '.git',
                               'auth.json', 'credentials', 'credentials.json',
                               'stored-accounts.json', '.env'}

    def incomplete(message):
        result['complete'] = False
        if len(result['errors']) < 8 and message not in result['errors']:
            result['errors'].append(message)

    def bounded():
        if result['count'] >= max_entries:
            incomplete('entry limit reached')
            return False
        if time.monotonic() >= deadline:
            incomplete('time limit reached')
            return False
        return True

    def visit(parent, name, depth, device, identity=None, owned=False, agent_metadata=False):
        if not bounded():
            return
        result['count'] += 1
        if name in excluded or name.startswith('.env.') or (agent_metadata and name != 'temp'):
            result['excluded_entries'] += 1
            incomplete('Git metadata/private state excluded' if name == '.git'
                       else 'credential or private-state entry excluded')
            return
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if identity is not None and (info.st_dev, info.st_ino) != identity:
                incomplete('temp root identity changed')
                return
            if stat.S_ISLNK(info.st_mode):
                result['symlinks_skipped'] += 1
                return
            if owned and info.st_uid != owner_uid:
                incomplete('HOME inventory entry is not current-user-owned')
                return
            if info.st_dev != device:
                incomplete('mount boundary skipped')
                return
            if stat.S_ISREG(info.st_mode):
                if info.st_size < 0:
                    incomplete('invalid file size')
                else:
                    result['observed_bytes_lower_bound'] += info.st_size
                return
            if not stat.S_ISDIR(info.st_mode):
                return
            child = os.open(name, flags, dir_fd=parent)
            try:
                opened = os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    incomplete('directory identity changed')
                    return
                if owned and opened.st_uid != owner_uid:
                    incomplete('opened HOME directory is not current-user-owned')
                    return
                with os.scandir(child) as entries:
                    while bounded():
                        entry = next(entries, None)
                        if entry is None:
                            break
                        if depth >= max_depth:
                            incomplete('depth limit reached')
                            break
                        visit(child, entry.name, depth + 1, device, owned=owned,
                              agent_metadata=(name == '.agents'))
            finally:
                os.close(child)
        except OSError:
            incomplete('metadata or directory unreadable/changed')

    def scan_root(parent, name, path, owned=False, optional=False, allow_file=False):
        if not bounded():
            return
        if len(result['matched_roots']) >= 128:
            incomplete('matched-root limit reached')
            return
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not (stat.S_ISDIR(info.st_mode) or (allow_file and stat.S_ISREG(info.st_mode))):
                incomplete('inventory root is not a no-follow directory')
                return
            if owned and info.st_uid != owner_uid:
                incomplete('HOME inventory root is not current-user-owned')
                return
            result['matched_roots'].append(path)
            visit(parent, name, 0, info.st_dev, (info.st_dev, info.st_ino), owned=owned)
        except FileNotFoundError:
            if not optional:
                incomplete('inventory root missing or changed')
        except OSError:
            incomplete('inventory root unreadable')

    def matching(parent, path):
        try:
            with os.scandir(parent) as entries:
                while bounded():
                    entry = next(entries, None)
                    if entry is None:
                        break
                    # Every inspected name consumes the shared limit. Unrelated
                    # HOME/cache entries are never statted, opened or descended.
                    result['count'] += 1
                    if entry.name.startswith(('mars-', 'maco-')) and len(entry.name) > 5:
                        scan_root(parent, entry.name, path + '/' + entry.name, owned=True, allow_file=True)
        except OSError:
            incomplete('HOME pattern enumeration unreadable')

    home_fd = None
    try:
        home = str(pathlib.Path.home())
        if (home == '/' or home.endswith('/') or len(home) > 4096
                or any(ord(char) < 32 or ord(char) == 127 for char in home)):
            raise ValueError('invalid HOME path')
        home_fd = held_directory(home, flags)
        if owner_uid == 0 or os.fstat(home_fd).st_uid != owner_uid:
            raise ValueError('HOME is not ordinary-current-user-owned')
        result['home'], result['home_owned'] = home, True
        scan_root(home_fd, 'agent-work', home + '/agent-work', owned=True, optional=True)
        matching(home_fd, home)
        if bounded():
            cache_fd = None
            try:
                cache_fd = os.open('.cache', flags, dir_fd=home_fd)
                if os.fstat(cache_fd).st_uid != owner_uid:
                    incomplete('HOME cache is not current-user-owned')
                else:
                    matching(cache_fd, home + '/.cache')
            except FileNotFoundError:
                pass
            except OSError:
                incomplete('HOME cache is symlinked or unreadable')
            finally:
                if cache_fd is not None:
                    os.close(cache_fd)
    except (OSError, ValueError, RuntimeError):
        incomplete('HOME unavailable, symlinked, invalid or not current-user-owned')
    finally:
        if home_fd is not None:
            os.close(home_fd)

    for path in ['/tmp', '/var/tmp']:
        if not bounded():
            break
        parent = None
        try:
            directory, name = path.rsplit('/', 1)
            parent = held_directory(directory, flags) if directory else os.open('/', flags)
            scan_root(parent, name, path)
        except (OSError, ValueError):
            incomplete('temp ancestor missing, symlinked or unreadable')
        finally:
            if parent is not None:
                os.close(parent)
    if result['complete']:
        result['total_bytes'] = result['observed_bytes_lower_bound']
    return result

# End storage observations.
helpers = [helper(name) for name in ('systemd-run', 'sh', 'systemctl', 'env', 'sleep', 'stat', 'findmnt')]
systemctl = helpers[2]
unit = 'user@' + str(uid) + '.service'
manager = query([systemctl, '--no-pager', 'show', unit, '--property=ControlGroup', '--value']) if systemctl else ''
delegated = query([systemctl, '--no-pager', 'show', unit, '--property=Delegate', '--value']) if systemctl else ''
cgroup = pathlib.Path('/sys/fs/cgroup') / manager.lstrip('/')
ready = (uid != 0 and manager.startswith('/user.slice/') and manager.endswith('/user@' + str(uid) + '.service')
         and '..' not in manager.split('/') and delegated == 'yes'
         and (cgroup / 'cgroup.controllers').is_file() and (cgroup / 'cgroup.kill').is_file()
         and os.access(cgroup / 'cgroup.procs', os.W_OK))
codex = None
pin = pathlib.Path('/etc/mars/trusted-codex')
if os.path.lexists(pin):
    try:
        # Pins may not be symlinks, including their directory ancestors.
        if not any(p.is_symlink() for p in (pin, *pin.parents)) and trusted(pin, executable=False):
            with open(pin, 'rb') as source:
                raw = source.read(4097)
            target = raw.decode('utf-8').removesuffix('\n')
            if (len(raw) <= 4096 and target and target == target.strip()
                    and not any(c in target for c in '\n\r\0') and target.startswith('/')):
                resolved = trusted(target)
                if resolved and pathlib.Path(resolved).name == 'codex':
                    codex = resolved
    except (OSError, UnicodeError, ValueError):
        pass
else:
    for candidate in ('/run/current-system/sw/bin/codex', '/usr/bin/codex', '/bin/codex'):
        if os.path.lexists(candidate):
            codex = trusted(candidate)
            break
runtime = pathlib.Path('/run/user/' + str(uid))
try:
    info = runtime.lstat()
    private_runtime = (stat.S_ISDIR(info.st_mode) and info.st_uid == uid
                       and stat.S_IMODE(info.st_mode) == 0o700)
except OSError:
    private_runtime = False
filesystems = {}
mounts = drvfs_mounts(filesystems)
print(json.dumps({'systemd': read('/proc/1/comm') == 'systemd',
                  'cgroup_v2': pathlib.Path('/sys/fs/cgroup/cgroup.controllers').is_file(),
                  'helpers_available': [bool(path) for path in helpers],
                  'runtime_directory': str(runtime) if private_runtime else None,
                  'delegated_cgroup': bool(ready), 'mars': binary('mars'),
                  'codex': codex,
                  'codex_login': codex_login_state(filesystems) if mounts['complete'] else 'unverified',
                  'storage': {'drvfs': mounts, 'root_budget': root_budget(),
                              'temp_inventory': temp_inventory()}}))
"#;

#[cfg(all(target_os = "windows", not(test)))]
mod native;

#[cfg(target_os = "windows")]
pub(super) fn collect_native() -> crate::host_storage::WslRoute {
    #[cfg(test)]
    let snapshot = WslSnapshot {
        distribution: Err("native WSL transport disabled in unit tests".into()),
        guest: Err("guest probe skipped in unit tests".into()),
    };
    #[cfg(not(test))]
    let snapshot = collect_native_snapshot();
    evaluate_windows_wsl_route(&snapshot, &ExecutableBuildIdentity::compiled())
}

#[cfg(all(target_os = "windows", not(test)))]
fn collect_native_snapshot() -> WslSnapshot {
    let selected = std::env::var("MARS_WSL_DISTRO");
    match selected {
        Ok(name) => collect(&native::NativeProbe, Some(&name)),
        Err(std::env::VarError::NotPresent) => collect(&native::NativeProbe, None),
        Err(_) => WslSnapshot {
            distribution: Err("MARS_WSL_DISTRO is not valid Unicode".into()),
            guest: Err("guest probe skipped: invalid distribution selection".into()),
        },
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod storage_tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::json!({
            "drvfs": {"mounts": [{"mount_point": "/mnt/c", "filesystem": "9p",
                "mount_options": "rw", "superblock_options": "rw,aname=drvfs;metadata;umask=077"}],
                "complete": true, "error": null},
            "root_budget": {"total_bytes": 16 * ROOT_BUDGET_BYTES,
                "used_bytes": ROOT_BUDGET_BYTES - 1, "available_bytes": 0, "error": null},
            "temp_inventory": {"paths": INVENTORY_PATHS, "count": 2,
                "home": "/home/fixture", "home_owned": true, "matched_roots": ["/tmp", "/var/tmp"], "excluded_entries": 0,
                "total_bytes": 0, "observed_bytes_lower_bound": 0, "complete": true,
                "max_entries": INVENTORY_MAX_ENTRIES, "max_depth": INVENTORY_MAX_DEPTH,
                "symlinks_skipped": 0, "errors": []}
        })
    }

    fn status(value: &serde_json::Value, id: &str) -> Status {
        guest_storage_checks(value)
            .into_iter()
            .find(|row| row.id == id)
            .unwrap()
            .status
    }

    #[test]
    fn drvfs_options_handle_both_option_columns_and_nested_9p_options() {
        for (filesystem, mount_options, superblock_options, expected) in [
            ("drvfs", "rw,metadata,umask=077", "rw", Status::Pass),
            ("drvfs", "rw", "metadata,umask=0077", Status::Pass),
            (
                "9p",
                "rw",
                "aname=drvfs;path=C:\\;metadata;umask=77",
                Status::Pass,
            ),
            ("9p", "metadata,umask=077", "aname=other", Status::Warn),
            ("drvfs", "rw,nometadata,umask=077", "rw", Status::Fail),
            ("drvfs", "metadata,umask=077", "nometadata", Status::Fail),
            ("drvfs", "ro,metadata,umask=077", "rw", Status::Fail),
            (
                "drvfs",
                "rw,metadata,umask=077",
                "rw,metadata",
                Status::Fail,
            ),
            ("drvfs", "metadata,fmask=077,dmask=077", "rw", Status::Fail),
            ("drvfs", "metadata,umask=077,umask=000", "rw", Status::Fail),
            ("drvfs", "metadata,umask=077", "umask=077", Status::Fail),
            ("drvfs", "metadata,umask=077,fmask=077", "rw", Status::Fail),
            ("drvfs", "metadata,umask=077", "dmask=000", Status::Fail),
            (
                "9p",
                "rw,fmask=000",
                "aname=drvfs;metadata;umask=077",
                Status::Fail,
            ),
            (
                "9p",
                "rw",
                "aname=drvfs;metadata;umask=077;dmask=077",
                Status::Fail,
            ),
            ("drvfs", "metadata,umask=077,fmask=bad", "rw", Status::Fail),
        ] {
            let mount = GuestMount {
                mount_point: "/mnt/c".into(),
                filesystem: filesystem.into(),
                mount_options: mount_options.into(),
                superblock_options: superblock_options.into(),
            };
            assert_eq!(drvfs_mount_status(&mount), expected, "{mount:?}");
        }
        for mask in ["", "078", "0o77", "-77", "+77", "777", "007", "000", "77x"] {
            let mut value = fixture();
            value["drvfs"]["mounts"][0]["superblock_options"] =
                format!("aname=drvfs;metadata;umask={mask}").into();
            assert_eq!(
                status(&value, "wsl_drvfs_mount_options"),
                Status::Fail,
                "{mask}"
            );
        }
    }

    #[test]
    fn root_budget_is_strict_and_unknown_or_inconsistent_values_never_pass() {
        for (used, expected) in [
            (ROOT_BUDGET_BYTES - 1, Status::Pass),
            (ROOT_BUDGET_BYTES, Status::Warn),
            (ROOT_BUDGET_BYTES + 1, Status::Warn),
        ] {
            let mut value = fixture();
            value["root_budget"]["used_bytes"] = used.into();
            assert_eq!(status(&value, "wsl_root_budget"), expected);
            assert!(guest_storage_checks(&value)[1]
                .reason
                .contains(&format!("used_bytes={used}")));
        }
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"used_bytes": -1}),
            serde_json::json!({"total_bytes": 1, "used_bytes": 2, "available_bytes": 0}),
            serde_json::json!({"total_bytes": 10, "used_bytes": 2, "available_bytes": 9}),
            serde_json::json!({"total_bytes": 10, "used_bytes": 2, "available_bytes": 0, "error": "unreadable"}),
            serde_json::json!({"total_bytes": 0, "used_bytes": 0, "available_bytes": 0}),
            serde_json::json!({"total_bytes": "overflow", "used_bytes": 0, "available_bytes": 0}),
        ] {
            let mut value = fixture();
            value["root_budget"] = bad;
            assert_eq!(status(&value, "wsl_root_budget"), Status::Warn);
        }
    }

    #[test]
    fn inventory_bounds_partial_scans_and_residue_are_explicit() {
        assert!(guest_storage_checks(&fixture())
            .iter()
            .all(|row| row.status == Status::Pass));
        for (field, bad) in [
            ("complete", false.into()),
            ("count", (INVENTORY_MAX_ENTRIES + 1).into()),
            ("count", INVENTORY_MAX_ENTRIES.into()),
            ("max_depth", 7.into()),
            ("max_entries", 8192.into()),
            ("total_bytes", serde_json::Value::Null),
            ("symlinks_skipped", 3.into()),
            ("paths", serde_json::json!(["/home"])),
            ("errors", serde_json::json!(["permission_denied"])),
            ("home_owned", false.into()),
            ("home", serde_json::json!("/home/../secrets")),
            ("matched_roots", serde_json::json!(["/home/fixture/.ssh"])),
            ("excluded_entries", 1.into()),
        ] {
            let mut value = fixture();
            value["temp_inventory"][field] = bad;
            assert_eq!(
                status(&value, "wsl_temp_inventory"),
                Status::Warn,
                "{field}"
            );
        }
        let mut partial = fixture();
        partial["temp_inventory"]["complete"] = false.into();
        partial["temp_inventory"]["total_bytes"] = serde_json::Value::Null;
        partial["temp_inventory"]["observed_bytes_lower_bound"] = 42.into();
        let rows = guest_storage_checks(&partial);
        assert_eq!(rows[2].status, Status::Warn);
        assert!(rows[2].reason.contains("observed_bytes_lower_bound=42"));
        assert!(rows[2].reason.contains("total_bytes=None"));
        partial["temp_inventory"]["complete"] = true.into();
        partial["temp_inventory"]["total_bytes"] = 42.into();
        assert_eq!(status(&partial, "wsl_temp_inventory"), Status::Warn);
        for (path, allowed) in [
            ("/home/fixture/agent-work", true),
            ("/home/fixture/mars-source", true),
            ("/home/fixture/.cache/mars-temp", true),
            ("/home/fixture/maco-source", true),
            ("/home/fixture/.cache/maco-temp", true),
            ("/home/fixture2/mars-source", false),
            ("/home/fixture/.ssh", false),
            ("/home/fixture/.cache/other", false),
            ("/home/fixture/mars-source/nested", false),
            ("/home/fixture/mars-", false),
        ] {
            assert_eq!(
                inventory_root_allowed(path, Some("/home/fixture")),
                allowed,
                "{path}"
            );
        }
    }

    #[test]
    fn missing_malformed_and_partial_mount_fields_are_unknown() {
        for bad in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!("unexpected"),
            serde_json::json!([]),
        ] {
            assert!(guest_storage_checks(&bad)
                .iter()
                .all(|row| row.status == Status::Warn));
        }
        for (field, bad) in [
            ("complete", false.into()),
            ("error", "truncated".into()),
            ("mounts", serde_json::json!([])),
            ("mounts", serde_json::json!([{}])),
            ("mounts", serde_json::Value::Null),
        ] {
            let mut value = fixture();
            value["drvfs"][field] = bad;
            assert_eq!(
                status(&value, "wsl_drvfs_mount_options"),
                Status::Warn,
                "{field}"
            );
        }
        let mut value = fixture();
        let mount = value["drvfs"]["mounts"][0].clone();
        value["drvfs"]["mounts"] = serde_json::Value::Array(vec![mount; 129]);
        assert_eq!(status(&value, "wsl_drvfs_mount_options"), Status::Warn);
    }

    fn guest_snapshot(storage: Option<serde_json::Value>) -> WslSnapshot {
        let mut snapshot = WslSnapshot {
            distribution: Ok(Distribution {
                name: "Fixture".into(),
                version: 2,
                default: true,
            }),
            guest: Ok(serde_json::from_value(serde_json::json!({
                "systemd": true, "cgroup_v2": true, "delegated_cgroup": true,
                "helpers_available": [true, true, true, true, true, true, true],
                "runtime_directory": "/run/user/1000", "codex": "/usr/bin/codex",
                "mars": {"path": "/usr/bin/mars", "version": "fixture", "source_revision": FIXTURE_REVISION}
            }))
            .unwrap()),
        };
        snapshot.guest.as_mut().unwrap().storage = storage;
        snapshot
    }

    #[test]
    fn storage_extension_keeps_legacy_route_contract_and_never_qualifies_launches() {
        let mut snapshot = guest_snapshot(None);
        let build = fixture_build("fixture");
        let legacy = evaluate_windows_wsl_route(&snapshot, &build);
        assert_eq!(legacy.checks.len(), 10);
        assert!(legacy
            .checks
            .iter()
            .any(|row| row.id == "wsl_live_qualification"
                && row.status == Status::Warn
                && row.reason.contains("storage observations missing")));
        snapshot.guest.as_mut().unwrap().storage = Some(fixture());
        let extended = evaluate_windows_wsl_route(&snapshot, &build);
        assert_eq!(extended.checks.len(), 13);
        assert!(extended
            .checks
            .iter()
            .any(|row| row.id == "wsl_live_qualification"
                && row.status == Status::Warn
                && row.reason.contains("/init.scope")));
        snapshot.guest.as_mut().unwrap().storage = Some(serde_json::json!({}));
        let malformed = evaluate_windows_wsl_route(&snapshot, &build);
        for id in [
            "wsl_drvfs_mount_options",
            "wsl_root_budget",
            "wsl_temp_inventory",
        ] {
            assert!(malformed
                .checks
                .iter()
                .any(|row| row.id == id && row.status == Status::Warn));
        }
    }

    #[test]
    fn windows_standard_storage_rows_render_actual_guest_details_in_text_and_json() {
        use super::super::{
            evaluate,
            tests::{assert_report_contract, healthy_doctor_snapshot},
            write_report,
        };
        let mut storage = fixture();
        storage["temp_inventory"]["total_bytes"] = 42.into();
        storage["temp_inventory"]["observed_bytes_lower_bound"] = 42.into();
        storage["temp_inventory"]["matched_roots"] =
            serde_json::json!(["/tmp", "/var/tmp", "/home/fixture/agent-work"]);
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.windows_wsl = Some(evaluate_windows_wsl_route(
            &guest_snapshot(Some(storage)),
            &fixture_build("fixture"),
        ));
        let report = evaluate(&snapshot);
        assert_report_contract(&report);
        assert_eq!(
            report.storage.checks.len(),
            crate::host_storage::STORAGE_IDS.len()
        );
        for (id, expected, detail) in [
            (
                "drvfs_permissions",
                Status::Pass,
                "aname=drvfs;metadata;umask=077",
            ),
            ("wsl_root_budget", Status::Pass, "used_bytes=5368709119"),
            (
                "lingering_footprints",
                Status::Warn,
                "/home/fixture/agent-work",
            ),
        ] {
            let row = report
                .storage
                .checks
                .iter()
                .find(|row| row.id == id)
                .unwrap();
            assert_eq!(row.status, expected);
            assert!(row.reason.contains(detail));
        }
        let mut text = Vec::new();
        write_report(&snapshot, false, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains("PASS drvfs_permissions: DrvFs mount options"));
        assert!(text.contains("PASS wsl_root_budget: WSL root statvfs: used_bytes=5368709119"));
        assert!(text
            .contains("WARN lingering_footprints: bounded no-follow unreclaimed temp inventory"));
        assert!(text.contains("observed_bytes_lower_bound=42"));
        let mut json = Vec::new();
        write_report(&snapshot, true, &mut json).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["has_failures"], false);
        assert_eq!(json["storage"]["checks"][3]["id"], "drvfs_permissions");
        assert!(json["storage"]["checks"][7]["reason"]
            .as_str()
            .unwrap()
            .contains("observed_bytes_lower_bound=42"));
    }

    #[test]
    fn windows_storage_failures_propagate_and_missing_observations_never_substitute_native_results()
    {
        use super::super::{
            evaluate,
            tests::{assert_report_contract, healthy_doctor_snapshot},
            write_report,
        };
        let mut bad = fixture();
        bad["drvfs"]["mounts"][0]["superblock_options"] = "aname=drvfs;umask=077".into();
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.windows_wsl = Some(evaluate_windows_wsl_route(
            &guest_snapshot(Some(bad)),
            &fixture_build("fixture"),
        ));
        let report = evaluate(&snapshot);
        assert_report_contract(&report);
        assert!(report.has_failures && report.storage.has_failures);
        assert_eq!(report.checks[0].status, Status::Fail);
        assert_eq!(report.storage.checks[3].status, Status::Fail);
        for json in [false, true] {
            assert!(write_report(&snapshot, json, &mut Vec::new()).is_err());
        }
        for guest in [
            Ok(guest_snapshot(None).guest.unwrap()),
            Err("guest unavailable".into()),
        ] {
            let mut absent = guest_snapshot(None);
            absent.guest = guest;
            snapshot.windows_wsl = Some(evaluate_windows_wsl_route(
                &absent,
                &fixture_build("fixture"),
            ));
            let report = evaluate(&snapshot);
            assert_report_contract(&report);
            for id in [
                "drvfs_permissions",
                "wsl_root_budget",
                "lingering_footprints",
            ] {
                let row = report
                    .storage
                    .checks
                    .iter()
                    .find(|row| row.id == id)
                    .unwrap();
                assert_eq!(row.status, Status::Warn);
                assert!(row.reason.contains("guest storage observation unavailable"));
            }
        }
    }

    const PYTHON_STORAGE_FIXTURE: &str = r#"
import io, pathlib, re, stat, sys, types
source = sys.argv[1].split('# Storage observations:', 1)[1].split('# End storage observations.', 1)[0]
source = source[source.index('\ndef drvfs_mounts('):]
namespace = {'stat': stat}
exec(source, namespace)
namespace['open'] = lambda *args: io.BytesIO(b'1 0 8:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /mnt/c rw - 9p C: rw,aname=drvfs;metadata;umask=077\n')
filesystems = {}
mounts = namespace['drvfs_mounts'](filesystems)
assert mounts['complete'] and len(mounts['mounts']) == 1, mounts
assert filesystems == {'1': 'ext4', '2': '9p'}
for raw in (b'', b'bad mountinfo', b'x' * 65537,
            b'1 0 broken / / rw - ext4 /dev/root rw\n',
            b'1 0 8:1 / /bad\\999 rw - drvfs C: metadata,umask=077\n',
            b'1 0 8:1 / / rw - ext4 /dev/root rw\n1 0 8:1 / /mnt/c rw - drvfs C: metadata,umask=077\n'):
    namespace['open'] = lambda *args: io.BytesIO(raw)
    assert not namespace['drvfs_mounts']()['complete']
raw = b''.join((str(number) + ' 0 0:2 / /mnt/c rw - drvfs C: metadata,umask=077\n').encode()
               for number in range(1, 130))
namespace['open'] = lambda *args: io.BytesIO(raw)
mounts = namespace['drvfs_mounts']()
assert not mounts['complete'] and len(mounts['mounts']) == 128

class Entries:
    def __init__(self, names): self.names = iter(names)
    def __enter__(self): return self.names
    def __exit__(self, *args): pass

class Filesystem:
    O_RDONLY, O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK, O_CLOEXEC = 0, 1, 2, 4, 8
    def __init__(self):
        self.nodes, self.fds, self.opened, self.scanned = {}, {}, [], []
        self.environ = {}
        self.next_fd, self.race = 1, None
        self.statted = []
        for path in ('/', '/tmp', '/var', '/var/tmp', '/home', '/home/fixture'):
            self.add(path, stat.S_IFDIR)
    def getuid(self): return 1000
    def add(self, path, kind=stat.S_IFREG, size=0, device=1, uid=1000):
        self.nodes[path] = types.SimpleNamespace(st_mode=kind | 0o700, st_size=size,
            st_dev=device, st_ino=len(self.nodes) + 1, st_uid=uid)
    def path(self, name, fd):
        return name if name.startswith('/') else self.fds[fd].rstrip('/') + '/' + name
    def stat(self, name, dir_fd=None, follow_symlinks=True):
        assert not follow_symlinks
        path = self.path(name, dir_fd)
        self.statted.append(path)
        if path not in self.nodes: raise FileNotFoundError(path)
        return self.nodes[path]
    def open(self, name, flags, dir_fd=None):
        assert flags & self.O_NOFOLLOW and flags & self.O_DIRECTORY
        path = self.path(name, dir_fd)
        info = self.stat(path, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode): raise OSError('not a no-follow directory')
        fd = self.next_fd
        self.next_fd += 1
        self.fds[fd] = path
        self.opened.append(path)
        return fd
    def fstat(self, fd):
        info = self.nodes[self.fds[fd]]
        if self.fds[fd] == self.race:
            return types.SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino + 1)
        return info
    def close(self, fd): del self.fds[fd]
    def scandir(self, fd):
        root = self.fds[fd]
        self.scanned.append(root)
        return Entries([types.SimpleNamespace(name=path.rsplit('/', 1)[1])
            for path in self.nodes if path != '/' and path.rsplit('/', 1)[0] == root])

def scan(fs, clock=None, home='/home/fixture'):
    namespace['os'] = fs
    namespace['pathlib'] = types.SimpleNamespace(Path=types.SimpleNamespace(home=lambda: home))
    namespace['time'] = types.SimpleNamespace(monotonic=clock or (lambda: 0))
    result = namespace['temp_inventory']()
    assert not fs.fds, fs.fds
    assert result['count'] <= 4096 and len(result['errors']) <= 8
    assert result['complete'] or result['total_bytes'] is None
    return result

# Login status inspects only private Linux home and file metadata.
login = namespace['codex_login_state']
fs = Filesystem()
namespace['os'] = fs
namespace['pathlib'] = types.SimpleNamespace(Path=types.SimpleNamespace(
    home=lambda: pathlib.PurePosixPath('/home/fixture')))
namespace['read'] = lambda path: 'mnt_id:\t1\n'
linux_mounts = {'1': 'ext4'}
assert login(linux_mounts) == 'home_missing'
fs.add('/home/fixture/.codex', stat.S_IFDIR)
assert login(linux_mounts) == 'private_marker_missing'
marker = '/home/fixture/.codex/auth.json'
fs.add(marker)
assert login(linux_mounts) == 'private_marker_present'
fs.add(marker, stat.S_IFLNK)
assert login(linux_mounts) == 'unverified'
fs.add(marker, uid=2000)
assert login(linux_mounts) == 'unverified'
fs.add(marker, device=2)
assert login(linux_mounts) == 'unverified'
fs.statted = []
for mount in ('9p', 'drvfs', 'tmpfs'):
    assert login({'1': mount}) == 'unverified'
assert marker not in fs.statted and marker not in fs.opened
fs.environ['CODEX_HOME'] = '/home/fixture/../fixture/.codex'
assert login(linux_mounts) == 'unverified'
fs.environ['CODEX_HOME'] = '/home/fixture/link'
fs.add('/home/fixture/link', stat.S_IFLNK)
assert login(linux_mounts) == 'unverified'
assert not fs.fds

parser = {'re': re}
code = sys.argv[1].split('\ndef clean_revision(', 1)[1].split('\ndef helper(', 1)[0]
exec('def clean_revision(' + code, parser)
clean_revision = parser['clean_revision']
version = '0.3.0-rc.1+build.2'
revision = '0123456789abcdef0123456789abcdef01234567'
lines = [f'mars {version}', f'package_version={version}', f'source_revision={revision}', 'source_state=clean']
for ending in ('\n', '\r\n'):
    output = ending.join(lines)
    assert clean_revision(output, version) == revision
    assert clean_revision(output + ending, version) == revision
    assert clean_revision(output + ending * 2, version) is None
assert clean_revision('\r'.join(lines), version) is None
for variant in (lines[:1], lines[:1] + ['package_version=0.3.1'] + lines[2:],
                lines[:3] + ['source_state=dirty'], lines[:3] + ['source_state=unknown'],
                lines[:2] + ['source_revision=' + revision.upper()] + lines[3:]):
    assert clean_revision('\n'.join(variant), version) is None
assert clean_revision('\n'.join(lines).replace(version, 'invalid'), 'invalid') is None

fs = Filesystem()
fs.add('/tmp/file', size=9)
fs.add('/tmp/link', stat.S_IFLNK)
fs.add('/private', stat.S_IFDIR)
fs.add('/private/secret', size=1000)
result = scan(fs)
assert result['complete'] and result['total_bytes'] == 9 and result['symlinks_skipped'] == 1, result
assert '/tmp/link' not in fs.opened and '/private' not in fs.opened
fs = Filesystem()
for path in ('/home/fixture/agent-work', '/home/fixture/mars-copy', '/home/fixture/.cache',
             '/home/fixture/.cache/mars-old', '/home/fixture/agent-work/repo',
             '/home/fixture/agent-work/repo/.agents', '/home/fixture/agent-work/repo/.agents/temp',
             '/home/fixture/agent-work/repo/.worktrees'):
    fs.add(path, stat.S_IFDIR)
for path, size in (('/home/fixture/agent-work/source', 11),
                   ('/home/fixture/mars-copy/source', 13),
                   ('/home/fixture/.cache/mars-old/temp', 17),
                   ('/home/fixture/agent-work/repo/.agents/temp/old', 19),
                   ('/home/fixture/agent-work/repo/.worktrees/old', 23)):
    fs.add(path, size=size)
for path in ('/home/fixture/.ssh', '/home/fixture/unrelated', '/home/fixture/.cache/unrelated'):
    fs.add(path, stat.S_IFDIR)
result = scan(fs)
assert result['complete'] and result['total_bytes'] == 83, result
assert set(result['matched_roots']) == {'/home/fixture/agent-work', '/home/fixture/mars-copy',
    '/home/fixture/.cache/mars-old', '/tmp', '/var/tmp'}, result
assert not any(path in fs.statted for path in ('/home/fixture/.ssh', '/home/fixture/unrelated',
    '/home/fixture/.cache/unrelated'))
fs.add('/home/fixture/agent-work/.codex', stat.S_IFDIR)
fs.add('/home/fixture/agent-work/.codex/auth.json', size=999)
fs.add('/home/fixture/agent-work/repo/.agents/storage', stat.S_IFDIR)
fs.add('/home/fixture/agent-work/repo/.agents/storage/secret', size=999)
fs.add('/home/fixture/agent-work/.env', size=999)
fs.add('/home/fixture/agent-work/auth.json', size=999)
fs.statted = []
result = scan(fs)
assert not result['complete'] and result['observed_bytes_lower_bound'] == 83, result
assert result['excluded_entries'] == 4, result
assert '/home/fixture/agent-work/.codex' not in fs.statted
assert '/home/fixture/agent-work/.env' not in fs.statted
assert '/home/fixture/agent-work/auth.json' not in fs.statted
assert '/home/fixture/agent-work/repo/.agents/storage' not in fs.statted
# R3: entire Git metadata is excluded before even statting the .git entry.
# Keep the earlier .agents/temp and .worktrees payloads in the lower bound.
for root in ('/home/fixture/mars-copy', '/home/fixture/agent-work/repo'):
    for suffix in ('/.git', '/.git/maco', '/.git/maco/state'):
        fs.add(root + suffix, stat.S_IFDIR)
    fs.add(root + '/.git/maco/state/repository-auth-key-v1', size=123)
fs.statted, fs.opened, fs.scanned = [], [], []
result = scan(fs)
assert not result['complete'] and result['total_bytes'] is None, result
assert result['observed_bytes_lower_bound'] == 83 and result['excluded_entries'] == 6, result
assert 'Git metadata/private state excluded' in result['errors'], result
for observed in (fs.statted, fs.opened, fs.scanned):
    assert not any('.git' in path.split('/') for path in observed), observed
assert '/home/fixture/agent-work/repo/.agents/temp/old' in fs.statted
assert '/home/fixture/agent-work/repo/.worktrees/old' in fs.statted
for root in ('/tmp', '/home/fixture/agent-work/repo'):
    for runtime_dir in ('.mars', '.maco'):
        fs.add(root + '/' + runtime_dir, stat.S_IFDIR)
        fs.add(root + '/' + runtime_dir + '/state', size=999)
fs.statted, fs.opened, fs.scanned = [], [], []
result = scan(fs)
assert not result['complete'] and result['total_bytes'] is None, result
assert result['observed_bytes_lower_bound'] == 83 and result['excluded_entries'] == 10, result
for observed in (fs.statted, fs.opened, fs.scanned):
    assert not any({'.mars', '.maco'}.intersection(path.split('/')) for path in observed), observed
for runtime_dir in ('.mars', '.maco'):
    fs = Filesystem()
    fs.add('/home/' + runtime_dir, stat.S_IFDIR)
    home = '/home/' + runtime_dir + '/guest'
    fs.add(home, stat.S_IFDIR)
    result = scan(fs, home=home)
    assert not result['complete'] and not result['home_owned'], result
    assert '/home/' + runtime_dir not in fs.statted
fs = Filesystem()
fs.add('/home/fixture/mars-link', stat.S_IFLNK)
assert not scan(fs)['complete'] and '/home/fixture/mars-link' not in fs.opened
fs = Filesystem()
fs.add('/home/fixture/agent-work', stat.S_IFDIR, uid=2000)
assert not scan(fs)['complete'] and '/home/fixture/agent-work' not in fs.opened
fs = Filesystem()
fs.add('/home/fixture', stat.S_IFDIR, uid=2000)
assert not scan(fs)['home_owned'] and '/home/fixture' not in fs.scanned
fs = Filesystem()
fs.add('/home/fixture/.cache', stat.S_IFLNK)
assert not scan(fs)['complete'] and '/home/fixture/.cache' not in fs.scanned
fs = Filesystem()
fs.add('/home/fixture/mars-archive.tar', size=29)
fs.add('/home/fixture/maco-archive.tar', size=31)
fs.add('/home/fixture/.cache', stat.S_IFDIR)
fs.add('/home/fixture/.cache/maco-archive.tar', size=37)
assert scan(fs)['total_bytes'] == 97
fs = Filesystem()
for number in range(129): fs.add('/home/fixture/mars-' + str(number), stat.S_IFDIR)
result = scan(fs)
assert not result['complete'] and len(result['matched_roots']) == 128, result
fs = Filesystem()
fs.add('/home/fixture/agent-work', stat.S_IFDIR)
fs.add('/home/fixture/agent-work/foreign', size=999, uid=2000)
result = scan(fs)
assert not result['complete'] and result['observed_bytes_lower_bound'] == 0
fs = Filesystem()
for number in range(4097): fs.add('/home/fixture/unrelated' + str(number))
result = scan(fs)
assert not result['complete'] and result['count'] == 4096
assert not any('unrelated' in path for path in fs.statted)
fs = Filesystem()
for number in range(4097): fs.add('/tmp/file' + str(number), size=1)
assert not scan(fs)['complete']
fs = Filesystem()
for depth in range(8): fs.add('/tmp/' + '/'.join(['deep'] * (depth + 1)), stat.S_IFDIR)
assert 'depth limit reached' in scan(fs)['errors']
fs = Filesystem()
fs.add('/var', stat.S_IFLNK)
assert not scan(fs)['complete'] and '/var/tmp' not in fs.scanned
fs = Filesystem()
fs.add('/tmp/mount', stat.S_IFDIR, device=2)
assert not scan(fs)['complete'] and '/tmp/mount' not in fs.scanned
fs = Filesystem()
fs.race = '/tmp'
assert 'directory identity changed' in scan(fs)['errors']
fs = Filesystem()
fs.stat = lambda *args, **kwargs: (_ for _ in ()).throw(PermissionError())
assert not scan(fs)['complete']
fs = Filesystem()
del fs.nodes['/var/tmp']
assert not scan(fs)['complete']
ticks = iter([0])
assert 'time limit reached' in scan(Filesystem(), lambda: next(ticks, 2))['errors']
namespace['os'] = types.SimpleNamespace(statvfs=lambda path: types.SimpleNamespace(
    f_blocks=10, f_bfree=4, f_bavail=3, f_frsize=0, f_bsize=1024))
assert namespace['root_budget']()['used_bytes'] == 6144
for blocks, free, available, fragment, block_size in (
    (10, 11, 3, 1024, 1024), (10, 4, 5, 1024, 1024),
    (10, 4, 3, 0, 0), (0, 0, 0, 1024, 1024), (10, -1, 0, 1024, 1024)):
    namespace['os'].statvfs = lambda path: types.SimpleNamespace(
        f_blocks=blocks, f_bfree=free, f_bavail=available, f_frsize=fragment, f_bsize=block_size)
    assert namespace['root_budget']().get('error'), (blocks, free, available, fragment, block_size)
for used in (5368709119, 5368709120, 5368709121):
    namespace['os'].statvfs = lambda path: types.SimpleNamespace(
        f_blocks=used + 2, f_bfree=2, f_bavail=1, f_frsize=1, f_bsize=1)
    assert namespace['root_budget']()['used_bytes'] == used
"#;

    #[test]
    fn guest_storage_collectors_are_bounded_read_only_and_no_follow_in_virtual_filesystem() {
        let mut command =
            std::process::Command::new(if cfg!(windows) { "python" } else { "python3" });
        command
            .args(["-I", "-B", "-c", PYTHON_STORAGE_FIXTURE, GUEST_READ_ONLY])
            .stdin(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        let output = command
            .output()
            .expect("Python 3 is required for offline storage fixtures");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
