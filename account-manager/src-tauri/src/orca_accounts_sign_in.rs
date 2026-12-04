//! User-requested vendor UI handoff. Never pipe sign-in input or output to MACO.
use super::{Provider, Result};
use crate::workbench;
use serde::Serialize;
use std::path::{Path, PathBuf};

// Win32 requires environment entries sorted by variable NAME, not by the
// complete NAME=value string (ProgramFiles and ProgramFiles(x86) share a prefix).
#[cfg(any(windows, test))]
const ENVIRONMENT_KEYS: &[&str] = &[
    "APPDATA",
    "LOCALAPPDATA",
    "PATH",
    "PATHEXT",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "WINDIR",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConsoleProvider {
    Claude,
    Codex,
    Opencode,
    Devin,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Console(ConsoleProvider),
    OrcaApp,
}
impl Action {
    pub(super) fn for_provider(provider: Provider) -> Self {
        match provider {
            Provider::Claude => Self::Console(ConsoleProvider::Claude),
            Provider::Codex => Self::Console(ConsoleProvider::Codex),
            Provider::Opencode => Self::Console(ConsoleProvider::Opencode),
            Provider::Devin => Self::Console(ConsoleProvider::Devin),
            Provider::Antigravity => Self::OrcaApp,
        }
    }
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn args(self) -> Vec<&'static str> {
        match self {
            Self::Console(provider) => vec![
                "account",
                "add",
                "--agent",
                match provider {
                    ConsoleProvider::Claude => "claude",
                    ConsoleProvider::Codex => "codex",
                    ConsoleProvider::Opencode => "opencode",
                    ConsoleProvider::Devin => "devin",
                },
            ],
            // No external settings route exists in this pinned version. The user
            // opens Settings in the official app; do not invent orca://settings.
            Self::OrcaApp => vec![],
        }
    }
    pub(super) fn executable(self, cli: &Path) -> Result<PathBuf> {
        match self {
            Self::Console(_) => Ok(cli.to_owned()),
            Self::OrcaApp => cli
                .ancestors()
                .nth(3)
                .map(|root| root.join("Orca.exe"))
                .ok_or_else(unavailable),
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Opened {
    pub provider: Provider,
    pub destination: Destination,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Destination {
    NativeConsole,
    OrcaApp,
}
pub(super) trait Launcher: Send {
    fn open(&mut self, executable: &Path, action: Action) -> Result<()>;
}
#[derive(Default)]
pub(super) struct NativeLauncher {
    #[cfg(windows)]
    active_console: Option<std::os::windows::io::OwnedHandle>,
}
fn unavailable() -> workbench::WorkbenchError {
    workbench::error(
        "signInUnavailable",
        "Unable to open the official Orca sign-in UI. Check the local installation.",
    )
}

impl Launcher for NativeLauncher {
    fn open(&mut self, executable: &Path, action: Action) -> Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            if let Some(handle) = &self.active_console {
                // Only process liveness is observed; no exit/authentication result,
                // console contents, account files or credentials are read.
                if !windows::exited(handle.as_raw_handle())? {
                    return Err(workbench::error("signInActive", "An Orca sign-in console is already open. Complete or close it, then refresh accounts."));
                }
                self.active_console = None;
            }
            let child = windows::open(executable, action)?;
            if matches!(action, Action::Console(_)) {
                self.active_console = Some(child);
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (executable, action);
            Err(unavailable())
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{
        ffi::c_void,
        os::windows::{
            ffi::OsStrExt,
            io::{FromRawHandle, OwnedHandle, RawHandle},
        },
        ptr,
    };

    #[repr(C)]
    struct StartupInfo {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_chars: u32,
        y_chars: u32,
        fill: u32,
        flags: u32,
        show: u16,
        reserved_size: u16,
        reserved_bytes: *mut u8,
        stdin: RawHandle,
        stdout: RawHandle,
        stderr: RawHandle,
    }
    #[repr(C)]
    struct ProcessInfo {
        process: RawHandle,
        thread: RawHandle,
        process_id: u32,
        thread_id: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateProcessW(
            application: *const u16,
            command: *mut u16,
            process_attributes: *const c_void,
            thread_attributes: *const c_void,
            inherit_handles: i32,
            flags: u32,
            environment: *const c_void,
            directory: *const u16,
            startup: *const StartupInfo,
            info: *mut ProcessInfo,
        ) -> i32;
        fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;
    }
    pub(super) fn exited(handle: RawHandle) -> Result<bool> {
        // SAFETY: handle is owned by NativeLauncher and remains alive for the call.
        match unsafe { WaitForSingleObject(handle, 0) } {
            0 => Ok(true),
            258 => Ok(false),
            _ => Err(unavailable()),
        }
    }
    fn wide(value: &std::ffi::OsStr) -> Result<Vec<u16>> {
        let mut bytes: Vec<_> = value.encode_wide().collect();
        if bytes.contains(&0) {
            return Err(unavailable());
        }
        bytes.push(0);
        Ok(bytes)
    }
    pub(super) fn open(executable: &Path, action: Action) -> Result<OwnedHandle> {
        if !executable.is_file() {
            return Err(unavailable());
        }
        let application = wide(executable.as_os_str())?;
        // Windows paths cannot contain quotes. Only fixed literal argv follow it.
        if application.contains(&(b'"' as u16)) {
            return Err(unavailable());
        }
        let mut command = std::ffi::OsString::from("\"");
        command.push(executable);
        command.push("\"");
        for arg in action.args() {
            command.push(" ");
            command.push(arg);
        }
        let mut command = wide(&command)?;
        let directory = wide(executable.parent().ok_or_else(unavailable)?.as_os_str())?;
        // PATH is needed by Orca's own documented provider CLI resolver. No
        // credential, Node injection, profile, pairing, WSL or session overrides.
        let mut environment = Vec::<u16>::new();
        for &key in ENVIRONMENT_KEYS {
            if let Some(value) = std::env::var_os(key) {
                let mut entry = std::ffi::OsString::from(key);
                entry.push("=");
                entry.push(value);
                environment.extend(wide(&entry)?);
            }
        }
        if environment.is_empty() {
            environment.push(0);
        }
        environment.push(0);
        // SAFETY: both structures are plain Win32 C records with nullable fields.
        let mut startup: StartupInfo = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<StartupInfo>() as u32;
        let mut info: ProcessInfo = unsafe { std::mem::zeroed() };
        // Crucially no STARTF_USESTDHANDLES or inherited handles: Windows gives
        // the console child its own CONIN$/CONOUT$. Stdio::null()/pipes would
        // break device-code prompts or bring sign-in output into MACO.
        let flags = 0x00000400
            | if matches!(action, Action::Console(_)) {
                0x00000010
            } else {
                0
            };
        // SAFETY: all pointers reference live, terminated buffers; CreateProcessW
        // may mutate only command. No handles or caller-provided argv are inherited.
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                flags,
                environment.as_ptr().cast(),
                directory.as_ptr(),
                &startup,
                &mut info,
            )
        };
        if ok == 0 {
            return Err(unavailable());
        }
        // SAFETY: successful CreateProcessW transfers two distinct owned handles.
        let process = unsafe { OwnedHandle::from_raw_handle(info.process) };
        drop(unsafe { OwnedHandle::from_raw_handle(info.thread) });
        // Dropping the process handle never kills the vendor-owned sign-in flow.
        Ok(process)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_is_sorted_by_name_and_contains_only_explicit_os_locations() {
        let names: Vec<_> = ENVIRONMENT_KEYS
            .iter()
            .map(|key| key.to_ascii_uppercase())
            .collect();
        assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(
            names,
            [
                "APPDATA",
                "LOCALAPPDATA",
                "PATH",
                "PATHEXT",
                "PROGRAMFILES",
                "PROGRAMFILES(X86)",
                "PROGRAMW6432",
                "SYSTEMROOT",
                "TEMP",
                "TMP",
                "USERPROFILE",
                "WINDIR"
            ]
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_platform_never_falls_back_to_a_shell_or_url_opener() {
        let mut launcher = NativeLauncher::default();
        for provider in [
            Provider::Claude,
            Provider::Codex,
            Provider::Opencode,
            Provider::Devin,
            Provider::Antigravity,
        ] {
            assert_eq!(
                launcher
                    .open(
                        Path::new("fixture-orca.exe"),
                        Action::for_provider(provider)
                    )
                    .unwrap_err(),
                unavailable()
            );
        }
    }
}
