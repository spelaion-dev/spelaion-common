//! A program we start and every process it starts in turn, stopped together: a secret's command
//! runs through a shell, so killing only what we started would leave the rest running.
//!
//! On Unix the program leads its own process group; on Windows it is put in a job object, with
//! `taskkill /T` as the fallback when Windows refuses a job. Both through safe APIs.

use std::io;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// How long [`ProcessTree::stop`] waits for the processes to be gone once they are killed.
pub(crate) const STOP_WAIT: Duration = Duration::from_secs(5);

/// How often it looks.
const POLL: Duration = Duration::from_millis(10);

/// A started program and every process it starts. Dropping it leaves them running, as a program
/// that finishes leaves what it started; only [`ProcessTree::stop`] ends them.
pub(crate) struct ProcessTree {
    /// The program's id, to stop it by when Windows refused a job.
    #[cfg(windows)]
    pid: u32,
    /// The program leads its own process group: every process it starts is in it unless it
    /// leaves on purpose, and the group exists while any of them does.
    #[cfg(unix)]
    group: Option<rustix::process::Pid>,
    /// A job the program is put in as soon as it starts, so what it starts later is in it too.
    /// `None` if Windows refused one (a parent job that forbids it).
    #[cfg(windows)]
    job: Option<win32job::Job>,
}

impl ProcessTree {
    /// Starts `command` at the head of a tree of its own.
    pub(crate) fn spawn(command: &mut Command) -> io::Result<(Child, ProcessTree)> {
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(command, 0);
        let child = command.spawn()?;
        #[cfg(unix)]
        let tree = ProcessTree {
            // The group's id is its leader's.
            group: i32::try_from(child.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw),
        };
        #[cfg(windows)]
        let tree = ProcessTree {
            pid: child.id(),
            job: win32job::Job::create().ok().filter(|job| {
                let handle = std::os::windows::io::AsRawHandle::as_raw_handle(&child);
                // A handle is an address-sized value; the job only passes it to Windows.
                job.assign_process(handle as isize).is_ok()
            }),
        };
        Ok((child, tree))
    }

    /// Whether any process of the tree is still there.
    pub(crate) fn alive(&self) -> bool {
        #[cfg(unix)]
        {
            self.group
                .is_some_and(|group| rustix::process::test_kill_process_group(group).is_ok())
        }
        #[cfg(windows)]
        {
            self.job.as_ref().is_some_and(|job| {
                job.query_basic_and_io_accounting_info()
                    .is_ok_and(|info| info.active_processes > 0)
            })
        }
    }

    /// Stops the program, which is reaped, and everything it started, and waits until all are
    /// gone (at most [`STOP_WAIT`]). Never touches the program's outputs.
    pub(crate) fn stop(&self, child: &mut Child) {
        self.kill();
        let _ = child.kill();
        let deadline = Instant::now() + STOP_WAIT;
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        // What it started while it was being killed.
        self.kill();
        while self.alive() && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
    }

    fn kill(&self) {
        #[cfg(unix)]
        if let Some(group) = self.group
            && self.alive()
        {
            // A group with a process in it keeps its id: it cannot be someone else's.
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        #[cfg(windows)]
        match &self.job {
            Some(job) => {
                // Closing the job, when the tree is dropped, now ends whatever is still in it.
                let mut limits = win32job::ExtendedLimitInfo::new();
                limits.limit_kill_on_job_close();
                let _ = job.set_extended_limit_info(&limits);
                // Every process in the job, so one whose parent is gone is reached too.
                let ids: Vec<u32> = job
                    .query_process_id_list()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|id| u32::try_from(id).ok())
                    .collect();
                taskkill(&ids);
            }
            // The child is not reaped yet the first time, so its id is still its own.
            None => taskkill(&[self.pid]),
        }
    }
}

/// `taskkill /F /T` on these processes and everything they started.
#[cfg(windows)]
fn taskkill(ids: &[u32]) {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if ids.is_empty() {
        return;
    }
    let system = std::env::var_os("SystemRoot").map_or_else(
        || std::path::PathBuf::from(r"C:\Windows"),
        std::path::PathBuf::from,
    );
    let mut command = Command::new(system.join("System32").join("taskkill.exe"));
    for id in ids {
        command.args(["/PID", &id.to_string()]);
    }
    let _ = command
        .args(["/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}
