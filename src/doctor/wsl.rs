//! Windows-side observations only: never install, start a distro, log in, or qualify a launch.
//! Compiled for tests on every target; only the native transport is Windows-specific.

#[cfg(test)]
use super::Check;
use super::{check, Status};
use serde::Deserialize;

const SETUP: &str = "run scripts/mars-wsl-setup.ps1 -Check -Distro <name>; use its explicit setup mode or mars-wsl-bootstrap.py to repair prerequisites";
const SELECT: &str = "prepare WSL2 with scripts/mars-wsl-setup.ps1; select it with MACO_WSL_DISTRO (otherwise the WSL default is used); start it explicitly, then rerun doctor";
const QUALIFY: &str = "run Linux mars doctor inside a delegated systemd user service, then launch supervised runs through the qualified WSL2 route";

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
}

#[derive(Debug, Clone, Deserialize)]
struct Guest {
    systemd: bool,
    cgroup_v2: bool,
    delegated_cgroup: bool,
    helpers_available: [bool; super::STRICT_CONTAINMENT_HELPERS.len()],
    runtime_directory: Option<String>,
    mars: Option<GuestBinary>,
    maco: Option<GuestBinary>,
    codex: Option<String>,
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
            return Err("MACO_WSL_DISTRO must contain a nonempty distribution name".into());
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
    native_version: &str,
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
    for (id, name, binary) in [
        ("wsl_mars_version", "mars", guest.map(|g| &g.mars)),
        ("wsl_maco_version", "maco", guest.map(|g| &g.maco)),
    ] {
        checks.push(match binary {
            Err(error) => check(id, Status::Warn, error, SETUP),
            Ok(None) if name == "maco" && guest.is_ok_and(|g| g.mars.is_some()) => check(id, Status::Warn,
                "optional legacy Linux maco binary is absent; use mars", "use the Linux mars executable for supervised runs"),
            Ok(None) => check(id, Status::Fail,
                &format!("Linux-side {name} binary missing or fails system-file policy; native version={native_version}"), SETUP),
            Ok(Some(binary)) => {
                let version = binary.version.as_deref().unwrap_or("unknown");
                check(id, if version == native_version { Status::Pass } else { Status::Fail },
                    &format!("{}: Linux {name} version={version}; native version={native_version}; package-version parity only", binary.path),
                    "install matching Linux mars/maco binaries using scripts/mars-wsl-setup.ps1; rerun doctor and qualify the guest launch")
            }
        });
    }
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
    checks.push(check("wsl_authentication", Status::Warn,
        "not checked: WSL guest login/account state is separate from native Windows; no credentials were read or copied",
        "authenticate the selected provider separately inside the WSL2 guest; do not copy native login state"));
    checks.push(check("wsl_live_qualification", Status::Warn,
        "not checked: observations do not qualify containment; wsl.exe exec may enter /init.scope rather than a delegated user service", QUALIFY));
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

/// Fixed isolated Python, no profiles, bytecode, shell, PATH lookup, account
/// files, setup, service starts, or repository access. Only fixed system-file
/// metadata, proc/sysfs and systemctl show are read; binaries get --version.
const GUEST_READ_ONLY: &str = r#"
import json, os, pathlib, stat, subprocess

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

def query(argv):
    try:
        result = subprocess.run(argv, env=env, cwd='/', stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=3, check=True)
        return result.stdout[:65536].decode('utf-8').strip()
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
            words = query([path, '--version']).splitlines()
            tokens = words[0].split() if words else []
            version = tokens[1] if len(tokens) == 2 and tokens[0] in ('mars', 'maco', 'multi-agent-runtime-system') else None
            return {'path': path, 'version': version}
    return None

def helper(name):
    prefixes = ('/bin', '/usr/bin') if name == 'sh' else ('/usr/bin', '/bin')
    for prefix in (*prefixes, '/run/current-system/sw/bin'):
        path = trusted(prefix + '/' + name)
        if path:
            return path
    return None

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
pin = pathlib.Path('/etc/maco/trusted-codex')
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
print(json.dumps({'systemd': read('/proc/1/comm') == 'systemd',
                  'cgroup_v2': pathlib.Path('/sys/fs/cgroup/cgroup.controllers').is_file(),
                  'helpers_available': [bool(path) for path in helpers],
                  'runtime_directory': str(runtime) if private_runtime else None,
                  'delegated_cgroup': bool(ready), 'mars': binary('mars'),
                  'maco': binary('maco'), 'codex': codex}))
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
    evaluate_windows_wsl_route(&snapshot, env!("CARGO_PKG_VERSION"))
}

#[cfg(all(target_os = "windows", not(test)))]
fn collect_native_snapshot() -> WslSnapshot {
    let selected = std::env::var("MACO_WSL_DISTRO");
    match selected {
        Ok(name) => collect(&native::NativeProbe, Some(&name)),
        Err(std::env::VarError::NotPresent) => collect(&native::NativeProbe, None),
        Err(_) => WslSnapshot {
            distribution: Err("MACO_WSL_DISTRO is not valid Unicode".into()),
            guest: Err("guest probe skipped: invalid distribution selection".into()),
        },
    }
}

#[cfg(test)]
mod tests;
