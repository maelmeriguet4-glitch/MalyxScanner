use std::ffi::{OsStr, OsString, c_void};
use std::fs::File;
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    DuplicateHandle, ERROR_ALREADY_EXISTS, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation,
    WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{FreeSid, PSID, SECURITY_CAPABILITIES};
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateMutexW, CreateProcessW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ReleaseMutex, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::core::{PCWSTR, w};

use super::{check, wide};
use crate::{Isolation, WORKER_MEMORY_LIMIT};

/// Time given to a worker to end by itself.
const END_MS: u32 = 2_000;

/// The restrictions put in place by [`WorkerProcess::spawn`].
pub(super) fn isolation() -> Isolation {
    Isolation {
        active: vec![
            "AppContainer without any permission".into(),
            "no other program can be started".into(),
            format!("memory limit of {} MB", WORKER_MEMORY_LIMIT / (1024 * 1024)),
        ],
        missing: vec![],
    }
}

/// The worker process, seen from the program that starts it.
#[derive(Debug)]
pub struct WorkerProcess {
    process: OwnedHandle,
    /// Closing it ends the worker, so the worker cannot outlive this program.
    job: OwnedHandle,
    requests: PipeWriter,
    answers: PipeReader,
}

impl WorkerProcess {
    /// Starts `program` in a container without any permission: no file of the
    /// user, no network, no other program.
    pub fn spawn(program: &Path, argument: &str) -> io::Result<Self> {
        Self::spawn_in(CONTAINER, program, argument)
    }

    fn spawn_in(container: PCWSTR, program: &Path, argument: &str) -> io::Result<Self> {
        let (their_input, requests) = io::pipe()?;
        let (answers, their_output) = io::pipe()?;
        let their_input = inheritable(their_input.into())?;
        let their_output = inheritable(their_output.into())?;
        let job = limited_job()?;
        let container = ContainerId::new(container)?;

        // The lists below hold addresses: these variables must stay in place
        // until the process is created.
        let inherited = [raw(&their_input), raw(&their_output)];
        let jobs = [raw(&job)];
        let permissions = SECURITY_CAPABILITIES {
            AppContainerSid: container.0,
            Capabilities: ptr::null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        let mut attributes = Attributes::new(3)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &permissions)?;

        let process = create(program, argument, &inherited, &attributes)?;
        Ok(Self {
            process,
            job,
            requests,
            answers,
        })
    }

    /// Where the answers of the worker arrive.
    pub fn reader(&self) -> io::Result<impl Read + Send + 'static> {
        self.answers.try_clone()
    }

    /// Where requests are written.
    pub fn writer(&self) -> impl Write {
        &self.requests
    }

    /// Lets the worker read an open file, and nothing else about it.
    #[allow(unsafe_code)]
    pub fn send_file(&self, file: &File) -> io::Result<()> {
        let mut theirs: HANDLE = ptr::null_mut();
        // SAFETY: the three handles are open, and `theirs` is a valid place to
        // write the new one, which belongs to the worker.
        check(unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                file.as_raw_handle(),
                raw(&self.process),
                &mut theirs,
                FILE_GENERIC_READ,
                0,
                0,
            )
        })?;
        (&self.requests).write_all(&(theirs as u64).to_le_bytes())
    }

    /// Stops the worker and tells how it ended.
    ///
    /// Without `kill`, it gets a short time to end by itself.
    #[allow(unsafe_code)]
    pub fn end(self, kill: bool) -> String {
        let mut code = 0;
        // SAFETY: both handles are open, and `code` is a valid place to write.
        let known = unsafe {
            if kill {
                TerminateJobObject(raw(&self.job), 1);
            }
            WaitForSingleObject(raw(&self.process), END_MS) == WAIT_OBJECT_0
                && GetExitCodeProcess(raw(&self.process), &mut code) != 0
        };
        if known {
            format!("exit code {code:#x}")
        } else {
            "it did not end by itself".into()
        }
    }
}

/// The program that started this worker, seen from the worker.
#[derive(Debug)]
pub struct Channel {
    requests: File,
    answers: File,
}

impl Channel {
    /// Connects to the program that started this process.
    pub fn to_parent() -> io::Result<Self> {
        Ok(Self {
            requests: io::stdin().as_handle().try_clone_to_owned()?.into(),
            answers: io::stdout().as_handle().try_clone_to_owned()?.into(),
        })
    }

    /// Receives an open file.
    #[allow(unsafe_code)]
    pub fn receive_file(&mut self) -> io::Result<File> {
        let mut handle = [0; 8];
        self.requests.read_exact(&mut handle)?;
        // SAFETY: the parent has just created this handle for this process and
        // gives it only once.
        Ok(unsafe { File::from_raw_handle(u64::from_le_bytes(handle) as RawHandle) })
    }
}

impl Read for Channel {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.requests.read(buffer)
    }
}

impl Write for Channel {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.answers.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.answers.flush()
    }
}

#[allow(unsafe_code)]
fn create(
    program: &Path,
    argument: &str,
    [input, output]: &[HANDLE; 2],
    attributes: &Attributes,
) -> io::Result<OwnedHandle> {
    let system = system_folder();
    let environment = environment(&system);
    // The container has no access to the current folder of the user.
    let folder = wide(Path::new(&system).join("System32"));
    let mut command = OsString::from("\"");
    command.push(program);
    command.push("\" ");
    command.push(argument);
    let mut command = wide(command);
    let program = wide(program);

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = *input;
    startup.StartupInfo.hStdOutput = *output;
    startup.lpAttributeList = attributes.pointer();
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: every text ends with a zero, every pointer refers to a variable
    // that lives until the end of this function, and `cb` announces the
    // extended structure that EXTENDED_STARTUPINFO_PRESENT promises.
    check(unsafe {
        CreateProcessW(
            program.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS,
            environment.as_ptr().cast(),
            folder.as_ptr(),
            &raw const startup.StartupInfo,
            &mut created,
        )
    })?;
    // SAFETY: the call succeeded, so both handles are open and ours.
    unsafe {
        drop(owned(created.hThread));
        Ok(owned(created.hProcess))
    }
}

fn system_folder() -> OsString {
    std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())
}

/// The variables given to the worker, in the form that Windows expects.
///
/// Windows replaces the three folders below by those of the container, but
/// refuses to start a process without them. Everything else, which can hold
/// secrets, is left out.
fn environment(system: &OsStr) -> Vec<u16> {
    let folder = |name| std::env::var_os(name).unwrap_or_else(|| system.to_owned());
    // In alphabetical order, as Windows asks.
    let variables = [
        ("LOCALAPPDATA", folder("LOCALAPPDATA")),
        ("SystemRoot", system.to_owned()),
        ("TEMP", folder("TEMP")),
        ("TMP", folder("TMP")),
    ];
    let mut list = Vec::new();
    for (name, value) in variables {
        let mut variable = OsString::from(name);
        variable.push("=");
        variable.push(value);
        list.extend(wide(variable));
    }
    list.push(0);
    list
}

/// A group that ends with this program, holds one process and limits its
/// memory.
#[allow(unsafe_code)]
fn limited_job() -> io::Result<OwnedHandle> {
    // SAFETY: both arguments are optional.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created.
    let job = unsafe { owned(job) };

    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = WORKER_MEMORY_LIMIT;
    // SAFETY: the pointer and the size describe the same local variable, of
    // the type that this information class expects.
    check(unsafe {
        SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )
    })?;
    Ok(job)
}

/// Name of the container, in the list that Windows keeps for each user.
const CONTAINER: PCWSTR = w!("Malyx.Worker");

/// Removes what [`WorkerProcess::start`] added to the account of the user.
#[allow(unsafe_code)]
pub fn forget_container() -> io::Result<()> {
    // SAFETY: the name is a text that ends with a zero.
    let result = unsafe { DeleteAppContainerProfile(CONTAINER) };
    match result {
        0.. => Ok(()),
        _ => Err(io::Error::from_raw_os_error(result)),
    }
}

/// Identity of the container.
struct ContainerId(PSID);

impl ContainerId {
    /// Windows refuses to start a process in a container that it does not
    /// know. Declaring it adds an empty profile to the account of the user,
    /// and later calls find it again.
    #[allow(unsafe_code)]
    fn new(container: PCWSTR) -> io::Result<Self> {
        // Windows says that a container exists before it is ready to be used.
        // When two programs start at the same time, the second one waits for
        // the first one.
        let _turn = Turn::wait()?;
        let mut id: PSID = ptr::null_mut();
        let name = w!("Malyx analysis process");
        // SAFETY: the texts end with a zero, there is no permission to list,
        // and `id` is a valid place to write.
        let mut result =
            unsafe { CreateAppContainerProfile(container, name, name, ptr::null(), 0, &mut id) };
        if result == hresult(ERROR_ALREADY_EXISTS) {
            // SAFETY: same as above.
            result = unsafe { DeriveAppContainerSidFromAppContainerName(container, &mut id) };
        }
        if result < 0 {
            return Err(io::Error::from_raw_os_error(result));
        }
        Ok(Self(id))
    }
}

/// Time given to another program to declare the container.
const TURN_MS: u32 = 10_000;

/// Held by the only program that declares the container, for this user session.
struct Turn(OwnedHandle);

impl Turn {
    #[allow(unsafe_code)]
    fn wait() -> io::Result<Self> {
        // SAFETY: the first argument is optional, and the text ends with a zero.
        let mutex = unsafe { CreateMutexW(ptr::null(), 0, w!("Local\\Malyx.Container")) };
        if mutex.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just created.
        let mutex = unsafe { owned(mutex) };
        // SAFETY: the handle is open.
        match unsafe { WaitForSingleObject(raw(&mutex), TURN_MS) } {
            // "Abandoned" is said when the previous program stopped suddenly.
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(mutex)),
            WAIT_TIMEOUT => Err(io::Error::from(io::ErrorKind::TimedOut)),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Drop for Turn {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the handle is open, and this thread got its turn in `wait`.
        unsafe { ReleaseMutex(raw(&self.0)) };
    }
}

/// The form that some functions of Windows give to its error codes.
fn hresult(code: u32) -> i32 {
    (0x8007_0000 | code) as i32
}

impl Drop for ContainerId {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: allocated by the system in `new`, and freed only here.
        unsafe { FreeSid(self.0) };
    }
}

/// Options given to the creation of a process.
struct Attributes {
    /// `usize` gives the alignment that the system needs.
    memory: Vec<usize>,
}

impl Attributes {
    #[allow(unsafe_code)]
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: without a list, this only computes the size, and "fails".
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size) };
        let mut memory = vec![0_usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: the memory has the size that was just asked for.
        check(unsafe {
            InitializeProcThreadAttributeList(memory.as_mut_ptr().cast(), count, 0, &mut size)
        })?;
        Ok(Self { memory })
    }

    /// `value` must stay in place until the process is created.
    #[allow(unsafe_code)]
    fn set<T>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        // SAFETY: the list was initialised in `new`, and the pointer and the
        // size describe the same variable.
        check(unsafe {
            UpdateProcThreadAttribute(
                self.pointer(),
                0,
                attribute as usize,
                ptr::from_ref(value).cast(),
                size_of::<T>(),
                ptr::null_mut(),
                ptr::null(),
            )
        })
    }

    fn pointer(&self) -> *mut c_void {
        self.memory.as_ptr().cast_mut().cast()
    }
}

impl Drop for Attributes {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: initialised in `new`, and deleted only here.
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

/// Lets a new process receive this handle.
#[allow(unsafe_code)]
fn inheritable(handle: OwnedHandle) -> io::Result<OwnedHandle> {
    // SAFETY: the handle is open.
    check(unsafe { SetHandleInformation(raw(&handle), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    Ok(handle)
}

pub(super) fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

/// # Safety
///
/// `handle` must be open, and nothing else may close it.
#[allow(unsafe_code)]
pub(super) unsafe fn owned(handle: HANDLE) -> OwnedHandle {
    // SAFETY: promised by the caller.
    unsafe { OwnedHandle::from_raw_handle(handle) }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use super::*;

    /// On a computer where Malyx never ran.
    #[test]
    fn several_first_starts_at_the_same_time_all_work() {
        const STARTS: usize = 8;
        let program = Path::new(&system_folder()).join("System32\\cmd.exe");
        for round in 0..5 {
            // A name that Windows does not know yet.
            let container = wide(format!("Malyx.Test.{}.{round}", std::process::id()));
            let together = Barrier::new(STARTS);
            let start = || {
                together.wait();
                WorkerProcess::spawn_in(container.as_ptr(), &program, "/c exit 7")
                    .map_or_else(|error| error.to_string(), |worker| worker.end(false))
            };
            let ends: Vec<_> = thread::scope(|scope| {
                let starts: Vec<_> = (0..STARTS).map(|_| scope.spawn(start)).collect();
                starts.into_iter().map(|one| one.join().unwrap()).collect()
            });
            forget(&container);
            assert_eq!(ends, ["exit code 0x7"; STARTS]);
        }
    }

    #[allow(unsafe_code)]
    fn forget(container: &[u16]) {
        // SAFETY: the text ends with a zero.
        unsafe { DeleteAppContainerProfile(container.as_ptr()) };
    }
}
