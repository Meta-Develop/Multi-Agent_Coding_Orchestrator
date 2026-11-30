//! Native handles bind every ownership decision to a particular process lifetime.
use super::{
    interpreter_ownership, process_sequence_identity, InterpreterIdentity, InterpreterOwnership,
    ProcessIdentity,
};
use std::{
    io,
    mem::size_of,
    os::windows::{io::AsRawHandle, process::CommandExt},
    process::{Child, Command},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        },
        Threading::{
            GetProcessId, OpenProcess, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP,
            CREATE_NO_WINDOW, CREATE_SUSPENDED, PROCESS_BASIC_INFORMATION,
            PROCESS_QUERY_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        },
    },
};

#[cfg(not(test))]
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    },
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: handles are owned, non-inheritable, and closed exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub(super) struct Job {
    handle: Handle,
    explicit_open: bool,
    launcher: Option<ProcessIdentity>,
    // Unit tests must never enumerate host processes. They provide only PIDs
    // published by their private launcher/interpreter fixture.
    #[cfg(test)]
    pub(super) candidate_source: Option<Box<dyn Fn() -> io::Result<Vec<u32>>>>,
    #[cfg(test)]
    pub(super) candidate_identity: Option<CandidateIdentitySource>,
}
#[cfg(test)]
type CandidateIdentitySource = Box<dyn Fn(HANDLE) -> io::Result<InterpreterIdentity>>;
impl Job {
    pub(super) fn prepare(command: &mut Command, explicit_open: bool) -> io::Result<Self> {
        // Prevent descendants escaping between spawn and job assignment.
        command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED);
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self {
            handle: Handle(raw),
            explicit_open,
            launcher: None,
            #[cfg(test)]
            candidate_source: None,
            #[cfg(test)]
            candidate_identity: None,
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if explicit_open {
            // Pinned 1.4.282 launch.js: open's sole spawn is the intentional
            // desktop (detached:true, stdio:ignore). libuv's detached spawn does
            // not request CREATE_BREAKAWAY_FROM_JOB. Let that NEW GUI survive
            // even when open times out. Never attach/reassign existing Orca.
            // Other operations have no breakaway permission at all.
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        }
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                ptr::from_ref(&limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(super) fn attach_and_resume(&mut self, child: &Child) -> io::Result<()> {
        let process = child.as_raw_handle().cast();
        if self.explicit_open {
            // Require the sequence query before allowing any breakaway child.
            // Unsupported hosts fail while our direct child is still suspended;
            // ordinary commands only require their default job containment.
            let identity = process_identity(process)?;
            if identity.pid != child.id() {
                return Err(io::Error::other("launcher handle identity mismatch"));
            }
            self.launcher = Some(identity);
        }
        if unsafe { AssignProcessToJobObject(self.handle.0, process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Command retains its native process handle but exposes no primary
        // thread handle. Resume through that owned handle rather than finding
        // a thread by reusable ID in a host-wide thread snapshot. This child
        // was created suspended and has never executed user code.
        if unsafe { NtResumeProcess(process) } < 0 {
            return Err(io::Error::other("owned launcher resume failed"));
        }
        Ok(())
    }
    pub(super) fn terminate(&self) -> io::Result<()> {
        // Only the unnamed job created for this invocation is targeted.
        if unsafe { TerminateJobObject(self.handle.0, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub(super) fn begin_cleanup(&self) -> io::Result<()> {
        // For Open, stop/reap the launcher first, collect its interpreter into
        // the still-usable job, then terminate that job. GUI stays outside.
        if self.explicit_open {
            Ok(())
        } else {
            self.terminate()
        }
    }

    pub(super) fn collect_open_interpreter(
        &self,
        launcher: &Child,
        deadline: std::time::Instant,
    ) -> io::Result<()> {
        if !self.explicit_open {
            return Ok(());
        }
        let collected = self.collect_candidates(launcher, deadline);
        // Even incomplete discovery must dispose of already adopted children.
        // Unproven candidates remain outside the job and are never targeted.
        let terminated = self.terminate();
        collected.and(terminated)
    }

    fn collect_candidates(&self, launcher: &Child, deadline: std::time::Instant) -> io::Result<()> {
        let expected = self
            .launcher
            .ok_or_else(|| io::Error::other("missing launcher identity"))?;
        let launcher_identity = process_identity(launcher.as_raw_handle().cast())?;
        if expected != launcher_identity || expected.pid != launcher.id() {
            return Err(io::Error::other("launcher handle identity mismatch"));
        }
        if running(launcher.as_raw_handle().cast())? {
            return Err(io::Error::other("launcher has not stopped"));
        }
        // Root has stopped and its handle remains open throughout discovery,
        // adoption, termination and the caller's empty-job polling. No child
        // can be spawned now and its PID cannot be recycled during cleanup.
        self.visit_candidates(expected.pid, deadline, |pid| {
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::other("interpreter cleanup deadline"));
            }
            let raw = unsafe {
                OpenProcess(
                    PROCESS_QUERY_INFORMATION
                        | PROCESS_SET_QUOTA
                        | PROCESS_TERMINATE
                        | PROCESS_SYNCHRONIZE,
                    0,
                    pid,
                )
            };
            if raw.is_null() {
                let failure = io::Error::last_os_error();
                // A vanished snapshot candidate needs no cleanup. Access or
                // identity failures never grant authority over a process.
                return if failure.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                    Ok(())
                } else {
                    Err(failure)
                };
            }
            let process = Handle(raw);
            #[cfg(not(test))]
            let identity = interpreter_identity(process.0)?;
            #[cfg(test)]
            let identity = match &self.candidate_identity {
                Some(query) => query(process.0)?,
                None => interpreter_identity(process.0)?,
            };
            match interpreter_ownership(expected, Some(launcher_identity), pid, Some(identity)) {
                InterpreterOwnership::Unrelated => return Ok(()),
                InterpreterOwnership::Unresolved => {
                    return Err(io::Error::other("unresolved interpreter ownership"));
                }
                InterpreterOwnership::Owned => {}
            }
            if running(process.0)? {
                // Adopt only the proven NEW direct CLI child, through the
                // exact same handle used for identity. Never reopen its PID.
                // The detached GUI is a grandchild and stays outside this job.
                if unsafe { AssignProcessToJobObject(self.handle.0, process.0) } == 0 {
                    let failure = io::Error::last_os_error();
                    if running(process.0)? {
                        return Err(failure);
                    }
                }
            }
            Ok(())
        })
    }

    #[cfg(not(test))]
    fn visit_candidates(
        &self,
        launcher_pid: u32,
        deadline: std::time::Instant,
        mut visit: impl FnMut(u32) -> io::Result<()>,
    ) -> io::Result<()> {
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = Handle(raw);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::other("interpreter discovery deadline"));
            }
            if entry.th32ParentProcessID == launcher_pid {
                visit(entry.th32ProcessID)?;
            }
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32NextW(snapshot.0, &mut entry) } != 0 {
                continue;
            }
            let failure = io::Error::last_os_error();
            return if failure.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                Ok(())
            } else {
                Err(failure)
            };
        }
    }

    #[cfg(test)]
    fn visit_candidates(
        &self,
        _: u32,
        _: std::time::Instant,
        mut visit: impl FnMut(u32) -> io::Result<()>,
    ) -> io::Result<()> {
        let source = self
            .candidate_source
            .as_ref()
            .ok_or_else(|| io::Error::other("test must supply owned candidate PIDs"))?;
        for pid in source()? {
            visit(pid)?;
        }
        Ok(())
    }

    pub(super) fn empty(&self) -> io::Result<bool> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        if unsafe {
            QueryInformationJobObject(
                self.handle.0,
                JobObjectBasicAccountingInformation,
                ptr::from_mut(&mut info).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses == 0)
    }
}

pub(super) fn process_identity(process: HANDLE) -> io::Result<ProcessIdentity> {
    let pid = unsafe { GetProcessId(process) };
    if pid == 0 {
        return Err(io::Error::last_os_error());
    }
    // ProcessSequenceNumber (92), ULONGLONG, Windows 10 RS4 and later.
    // phnt's ntpsapi.h defines the handle query; its ntexapi.h documents the
    // kernel sequence as unique and monotonically increasing at creation.
    // See WORKBENCH.md for sources and the child-only native qualification.
    // Do not fall back to UTC GetProcessTimes or parent PID on any failure.
    let mut sequence = 0u64;
    let mut returned = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            92,
            ptr::from_mut(&mut sequence).cast(),
            size_of::<u64>() as u32,
            &mut returned,
        )
    };
    process_sequence_identity(pid, status, returned, sequence)
}

pub(super) fn interpreter_identity(process: HANDLE) -> io::Result<InterpreterIdentity> {
    let identity = process_identity(process)?;
    let mut info = PROCESS_BASIC_INFORMATION::default();
    let mut returned = 0;
    if unsafe {
        NtQueryInformationProcess(
            process,
            0,
            ptr::from_mut(&mut info).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut returned,
        )
    } != 0
        || returned != size_of::<PROCESS_BASIC_INFORMATION>() as u32
    {
        return Err(io::Error::other("cannot verify owned interpreter parent"));
    }
    let parent_pid = u32::try_from(info.InheritedFromUniqueProcessId)
        .map_err(|_| io::Error::other("invalid interpreter parent"))?;
    if info.UniqueProcessId != identity.pid as usize {
        return Err(io::Error::other("interpreter handle identity mismatch"));
    }
    Ok(InterpreterIdentity {
        process: identity,
        parent_pid,
    })
}

fn running(process: HANDLE) -> io::Result<bool> {
    // Exit code 259 is also a legal exit status; a handle wait is unambiguous.
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_TIMEOUT => Ok(true),
        WAIT_OBJECT_0 => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

// These NT calls act only on retained native process handles. No thread-ID
// lookup, remote memory, command-line query, or resume of a discovered process.
#[link(name = "ntdll")]
extern "system" {
    fn NtResumeProcess(process: HANDLE) -> i32;
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        information: *mut std::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}
