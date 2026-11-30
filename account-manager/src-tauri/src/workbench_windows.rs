//! Win32 creation handles and kernel job admission are the only authority.
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
        process::ExitStatusExt,
    },
    process::{Command, ExitStatus},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, JobObjectBasicAccountingInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        Pipes::CreatePipe,
        Threading::{
            CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
            InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
            WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
            CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
            LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
        },
    },
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub(super) struct OwnedChild {
    process: Handle,
    pub(super) stdout: Option<File>,
    #[cfg(test)]
    id: u32,
}
impl OwnedChild {
    #[cfg(test)]
    pub(super) fn id(&self) -> u32 {
        self.id
    }
    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match unsafe { WaitForSingleObject(self.process.0, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(self.process.0, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::from_raw(code)))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
    pub(super) fn kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_none() && unsafe { TerminateProcess(self.process.0, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

pub(super) struct Job {
    handle: Handle,
    #[cfg(test)]
    pub(super) fail_verification: bool,
}
impl Job {
    pub(super) fn new() -> io::Result<Self> {
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self {
            handle: Handle(raw),
            #[cfg(test)]
            fail_verification: false,
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // No breakaway exception, including for an accidentally routed Open.
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                ptr::from_ref(&limits).cast(),
                size_of_val(&limits) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(super) fn spawn(&self, command: &Command) -> io::Result<OwnedChild> {
        // Atomically admit the newly created root before it can execute. This
        // supported Windows 10+ attribute avoids suspended-process NT calls and
        // avoids the spawn/assign race entirely. No process lookup or adoption.
        let mut read = ptr::null_mut();
        let mut write = ptr::null_mut();
        if unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let read = Handle(read);
        let write = Handle(write);
        let writer = inheritable(write.0)?;
        let null = OpenOptions::new().read(true).write(true).open("NUL")?;
        let null = inheritable(null.as_raw_handle().cast())?;
        let mut child = create_child(
            command,
            writer.0,
            null.0,
            Some(self.handle.0),
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        )?;
        // The parent must retain no writer while reading through EOF.
        drop(writer);
        drop(write);
        let stdout = unsafe { File::from_raw_handle(read.0.cast()) };
        std::mem::forget(read);
        child.stdout = Some(stdout);
        Ok(child)
    }

    pub(super) fn terminate(&self) -> io::Result<()> {
        if unsafe { TerminateJobObject(self.handle.0, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub(super) fn empty(&self) -> io::Result<bool> {
        #[cfg(test)]
        if self.fail_verification {
            return Err(io::Error::other("injected job verification failure"));
        }
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        if unsafe {
            QueryInformationJobObject(
                self.handle.0,
                JobObjectBasicAccountingInformation,
                ptr::from_mut(&mut info).cast(),
                size_of_val(&info) as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses == 0)
    }
}

// Both creation paths restrict inheritance. Stdio::null on std::Command alone
// still inherits other inheritable handles, including a concurrent CLI writer.
fn create_child(
    command: &Command,
    writer: HANDLE,
    null: HANDLE,
    job: Option<HANDLE>,
    flags: u32,
) -> io::Result<OwnedChild> {
    let handles = [writer, null];
    let jobs = [job.unwrap_or(ptr::null_mut())];
    let mut attributes = Attributes::new(if job.is_some() { 2 } else { 1 })?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        &handles[..if writer == null { 1 } else { 2 }],
    )?;
    if job.is_some() {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of_val(&startup) as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = null;
    startup.StartupInfo.hStdOutput = writer;
    startup.StartupInfo.hStdError = null;
    startup.lpAttributeList = attributes.raw();
    let program = wide(command.get_program())?;
    let mut argv = quote(command.get_program())?;
    for argument in command.get_args() {
        argv.push(b' ' as u16);
        argv.extend(quote(argument)?);
    }
    argv.push(0);
    // Commands are built privately with an explicit, cleared environment.
    // Do not re-import PATH, Node/Electron flags, profile or launch overrides.
    let mut environment = Vec::new();
    for (key, value) in command.get_envs() {
        if let Some(value) = value {
            environment.extend(wide(key)?.into_iter().filter(|c| *c != 0));
            environment.push(b'=' as u16);
            environment.extend(wide(value)?);
        }
    }
    environment.push(0);
    if environment.len() == 1 {
        environment.push(0);
    }
    let directory = command
        .get_current_dir()
        .map(|p| wide(p.as_os_str()))
        .transpose()?;
    let mut info = PROCESS_INFORMATION::default();
    if unsafe {
        CreateProcessW(
            program.as_ptr(),
            argv.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            flags | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ref().map_or(ptr::null(), |p| p.as_ptr()),
            &startup.StartupInfo,
            &mut info,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let process = Handle(info.hProcess);
    drop(Handle(info.hThread));
    Ok(OwnedChild {
        process,
        stdout: None,
        #[cfg(test)]
        id: info.dwProcessId,
    })
}

// Separate from CLI jobs: ordinary first-party desktop launch, no custom
// arguments, inherited pipes or claims about the desktop's process tree.
// Production supplies only the verified installation-paired Orca.exe command.
pub(super) fn launch_desktop(command: &mut Command) -> io::Result<OwnedChild> {
    let null = OpenOptions::new().read(true).write(true).open("NUL")?;
    let null = inheritable(null.as_raw_handle().cast())?;
    create_child(
        command,
        null.0,
        null.0,
        None,
        CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS,
    )
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut value: Vec<u16> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err(io::Error::other("embedded NUL"));
    }
    value.push(0);
    Ok(value)
}
// Windows CRT argv escaping; no shell is involved. Quote even empty arguments.
fn quote(value: &OsStr) -> io::Result<Vec<u16>> {
    let value = wide(value)?;
    let mut result = vec![b'"' as u16];
    let mut slashes = 0;
    for &c in &value[..value.len() - 1] {
        if c == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        if c == b'"' as u16 {
            result.extend(std::iter::repeat_n(b'\\' as u16, 2 * slashes + 1));
        } else {
            result.extend(std::iter::repeat_n(b'\\' as u16, slashes));
        }
        result.push(c);
        slashes = 0;
    }
    result.extend(std::iter::repeat_n(b'\\' as u16, 2 * slashes));
    result.push(b'"' as u16);
    Ok(result)
}
fn inheritable(handle: HANDLE) -> io::Result<Handle> {
    let mut result = ptr::null_mut();
    let current = unsafe { GetCurrentProcess() };
    if unsafe {
        DuplicateHandle(
            current,
            handle,
            current,
            &mut result,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(result))
}
struct Attributes(Vec<usize>);
impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut bytes);
        }
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut bytes)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(storage))
    }
    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
    fn set<T: ?Sized>(&mut self, key: u32, value: &T) -> io::Result<()> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.raw(),
                0,
                key as usize,
                ptr::from_ref(value).cast(),
                size_of_val(value),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.raw());
        }
    }
}
