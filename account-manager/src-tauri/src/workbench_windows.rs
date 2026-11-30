//! Same owned-job / suspended-primary-thread pattern as process_runner.
use std::{
    io,
    mem::size_of,
    os::windows::{io::AsRawHandle, process::CommandExt},
    process::{Child, Command},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        },
        Threading::{
            OpenThread, ResumeThread, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            THREAD_SUSPEND_RESUME,
        },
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
}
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

    pub(super) fn attach_and_resume(&self, child: &Child) -> io::Result<()> {
        if unsafe { AssignProcessToJobObject(self.handle.0, child.as_raw_handle().cast()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // std::process owns the process handle, but not an exposed primary
        // thread handle. Locate only the unique thread of our suspended child.
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = Handle(raw);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        if unsafe { Thread32First(snapshot.0, &mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut thread_id = None;
        loop {
            if entry.th32OwnerProcessID == child.id()
                && thread_id.replace(entry.th32ThreadID).is_some()
            {
                return Err(io::Error::other("suspended child has multiple threads"));
            }
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            if unsafe { Thread32Next(snapshot.0, &mut entry) } != 0 {
                continue;
            }
            let failure = io::Error::last_os_error();
            if failure.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(failure);
            }
            break;
        }
        let thread_id = thread_id.ok_or_else(|| io::Error::other("missing primary thread"))?;
        let raw = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let primary = Handle(raw);
        if unsafe { ResumeThread(primary.0) } != 1 {
            return Err(io::Error::other("primary thread resume failed"));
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
        use windows_sys::Win32::System::{
            Diagnostics::ToolHelp::{
                Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
            },
            Threading::{
                GetExitCodeProcess, OpenProcess, PROCESS_BASIC_INFORMATION,
                PROCESS_QUERY_INFORMATION, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
            },
        };
        // The installed native launcher spawns one CLI interpreter and waits
        // for it. Open's silent breakaway must not leave that interpreter alive
        // on failure. The launcher's process handle pins its PID even after
        // wait; it is never confused with an existing Orca process.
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
                return Err(io::Error::other("interpreter cleanup deadline"));
            }
            if entry.th32ParentProcessID == launcher.id() {
                let raw = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA | PROCESS_TERMINATE,
                        0,
                        entry.th32ProcessID,
                    )
                };
                if !raw.is_null() {
                    let process = Handle(raw);
                    let mut info = PROCESS_BASIC_INFORMATION::default();
                    // Check the parent AGAIN through the pinned process handle;
                    // snapshot PIDs can exit and be reused before OpenProcess.
                    let queried = unsafe {
                        NtQueryInformationProcess(
                            process.0,
                            0,
                            ptr::from_mut(&mut info).cast(),
                            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                            ptr::null_mut(),
                        )
                    };
                    if queried < 0 {
                        return Err(io::Error::other("cannot verify owned interpreter parent"));
                    }
                    if info.InheritedFromUniqueProcessId == launcher.id() as usize {
                        let mut code = 0;
                        if unsafe { GetExitCodeProcess(process.0, &mut code) } == 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if code == 259 {
                            // Only the launcher's NEW direct CLI child is
                            // adopted. Its intentional GUI child remains free.
                            if unsafe { AssignProcessToJobObject(self.handle.0, process.0) } == 0 {
                                // A concurrent interpreter exit needs no kill.
                                if unsafe { GetExitCodeProcess(process.0, &mut code) } == 0
                                    || code == 259
                                {
                                    return Err(io::Error::last_os_error());
                                }
                            }
                        }
                    }
                } else if io::Error::last_os_error().raw_os_error() != Some(87) {
                    return Err(io::Error::last_os_error());
                }
            }
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32NextW(snapshot.0, &mut entry) } != 0 {
                continue;
            }
            let failure = io::Error::last_os_error();
            if failure.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(failure);
            }
            break;
        }
        self.terminate()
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

// ProcessBasicInformation is queried only on a locally owned process handle to
// verify its parent after a ToolHelp snapshot. No remote memory or command line.
#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        information: *mut std::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}
