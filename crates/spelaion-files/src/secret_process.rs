//! A program we start and every process it starts in turn, stopped together: a secret's command
//! runs through a shell, so killing only what we started would leave the rest running.
//!
//! On Unix the program leads its own process group. On Windows it starts suspended, is put in a job
//! object and only then runs: one that ran before could start a child that no stop would reach.
//! Closing the job ends what is in it, and nothing else; a job does not count a process that is
//! still ending, so a stop waits for each one. Both through safe APIs.
//!
//! **Nothing is stopped by an id that may be another program's by then.** On Windows the ids of the
//! processes in a job are nobody's to keep: the console Windows starts for each program ends with
//! it, and `taskkill` ended whoever had been given its id since (SpelaionDB's SDB-807). When
//! Windows refuses a job, only the program itself is stopped, through its handle. What it started
//! is left running: the only ways to it are its id and its parent's, and neither is safe.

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
    /// The program leads its own process group: every process it starts is in it unless it
    /// leaves on purpose, and the group exists while any of them does.
    #[cfg(unix)]
    group: Option<rustix::process::Pid>,
    /// `None` if Windows refused them (a parent job that forbids it).
    #[cfg(windows)]
    jobs: Option<Jobs>,
}

/// The jobs the program is put in before it runs, so whatever it starts is in them too.
#[cfg(windows)]
struct Jobs {
    /// Says whether any process of the tree is left, also once the other one is closed.
    all: win32job::Job,
    /// What was in the jobs as they were closed, only to wait for it: `all` leaves out a process
    /// as soon as it begins to end, when it still holds its ports and files.
    ending: Vec<winsafe::guard::CloseHandleGuard<winsafe::HPROCESS>>,
    /// Nested in `all`. Closing it ends whatever is still in it, but only once
    /// [`ProcessTree::kill`] asked it to: until then, closing it ends nothing. `None` once killed.
    ends: Option<win32job::Job>,
}

#[cfg(windows)]
impl Jobs {
    fn of(child: &Child) -> Result<Jobs, win32job::JobError> {
        // A handle is an address-sized value; the job only passes it to Windows.
        let program = std::os::windows::io::AsRawHandle::as_raw_handle(child) as isize;
        let (all, ends) = (win32job::Job::create()?, win32job::Job::create()?);
        all.assign_process(program)?;
        ends.assign_process(program)?;
        Ok(Jobs {
            all,
            ending: Vec::new(),
            ends: Some(ends),
        })
    }

    /// Opens what is in the jobs, to wait for it once they are closed.
    fn note_ending(&mut self) {
        let mut noted = Vec::new();
        // Again for what one of them started meanwhile, but not for ever.
        for _ in 0..3 {
            // On an error the job's count is all there is.
            let mut ids = self.all.query_process_id_list().unwrap_or_default();
            ids.retain(|id| !noted.contains(id));
            if ids.is_empty() {
                return;
            }
            // One that cannot be opened has ended. Were its id another program's by now, that one
            // is only waited for, as long as a stop waits at most.
            self.ending.extend(ids.iter().filter_map(|&id| {
                let id = u32::try_from(id).ok()?;
                winsafe::HPROCESS::OpenProcess(winsafe::co::PROCESS::SYNCHRONIZE, false, id).ok()
            }));
            noted.append(&mut ids);
        }
    }

    fn alive(&self) -> bool {
        self.all
            .query_basic_and_io_accounting_info()
            .is_ok_and(|info| info.active_processes > 0)
            || self.ending.iter().any(|process| {
                process.WaitForSingleObject(Some(0)) == Ok(winsafe::co::WAIT::TIMEOUT)
            })
    }
}

impl ProcessTree {
    /// Starts `command` at the head of a tree of its own.
    pub(crate) fn spawn(command: &mut Command) -> io::Result<(Child, ProcessTree)> {
        let mut child = ProcessTree::start(command)?;
        match ProcessTree::holding(&child) {
            Ok(tree) => Ok((child, tree)),
            Err(error) => {
                // It never ran, and `std` does not end a child that is dropped.
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    /// On Windows it does not run yet: [`ProcessTree::holding`] lets it.
    fn start(command: &mut Command) -> io::Result<Child> {
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(command, 0);
        #[cfg(windows)]
        {
            // No console window flashes up when a desktop app, which has none, runs it.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const CREATE_SUSPENDED: u32 = 0x0000_0004;
            std::os::windows::process::CommandExt::creation_flags(
                command,
                CREATE_NO_WINDOW | CREATE_SUSPENDED,
            );
        }
        command.spawn()
    }

    #[cfg(unix)]
    fn holding(child: &Child) -> io::Result<ProcessTree> {
        Ok(ProcessTree {
            // The group's id is its leader's.
            group: i32::try_from(child.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw),
        })
    }

    #[cfg(windows)]
    fn holding(child: &Child) -> io::Result<ProcessTree> {
        let jobs = Jobs::of(child).ok();
        process_wrap::std::resume_process(std::os::windows::io::AsHandle::as_handle(child))?;
        Ok(ProcessTree { jobs })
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
            self.jobs.as_ref().is_some_and(Jobs::alive)
        }
    }

    /// Whether the program has ended, which does not reap it. An error once it was reaped.
    #[cfg(unix)]
    fn ended(&self) -> io::Result<bool> {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        let program = self.group.ok_or(io::ErrorKind::NotFound)?;
        let look = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        // macOS also answers with a program that is only suspended, which was not asked for.
        Ok(waitid(WaitId::Pid(program), look)?
            .is_some_and(|found| found.exited() || found.killed() || found.dumped()))
    }

    /// Stops the program, which is reaped, and everything it started, and waits until all are
    /// gone (at most [`STOP_WAIT`]). Never touches the program's outputs. Says whether all are gone:
    /// never when Windows refused the jobs, since what it started is not looked for then.
    ///
    /// On Unix the program must not have been reaped before, or what it left is not stopped.
    pub(crate) fn stop(&mut self, child: &mut Child) -> bool {
        self.kill();
        let _ = child.kill();
        let deadline = Instant::now() + STOP_WAIT;
        #[cfg(unix)]
        while matches!(self.ended(), Ok(false)) && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        // What it started while it was being killed. Before it is reaped, while its id is its own.
        self.kill();
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        while self.alive() && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        #[cfg(windows)]
        if self.jobs.is_none() {
            return false;
        }
        !self.alive()
    }

    fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(group) = self.group
            && self.ended().is_ok()
        {
            // The program is not reaped, so its id, its group's, cannot be someone else's.
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        #[cfg(windows)]
        if let Some(jobs) = &mut self.jobs
            && jobs.ends.is_some()
        {
            jobs.note_ending();
            let mut limits = win32job::ExtendedLimitInfo::new();
            limits.limit_kill_on_job_close();
            let job = jobs
                .ends
                .take_if(|job| job.set_extended_limit_info(&limits).is_ok());
            // Closed, it ends every process in it, also one whose parent is gone.
            drop(job);
        }
    }
}

#[cfg(all(test, windows))]
impl ProcessTree {
    /// As if Windows had refused its jobs. The program is still in them, and they end nothing.
    pub(crate) fn with_no_job(self) -> ProcessTree {
        ProcessTree { jobs: None }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Stdio;

    use super::*;

    /// How long something that must happen is waited for, on a busy machine.
    const ENOUGH: Duration = Duration::from_secs(20);

    /// What a program starts: it writes `started` at once and `late` some seconds after, so
    /// `late` says whether it was let live, without asking for it by its id.
    #[cfg(windows)]
    const STARTED: &str =
        "@echo started>started\r\n@ping -n 4 127.0.0.1 >nul\r\n@echo late>late\r\n";
    #[cfg(unix)]
    const STARTED: &str = "echo started >started; sleep 3; echo late >late";
    /// Longer than what is started takes to write `late`.
    #[cfg(windows)]
    const LATE: Duration = Duration::from_secs(6);

    /// A program, in `dir`, that starts another and waits for it, or `leaves` it running and ends.
    fn starts_another(dir: &Path, leaves: bool) -> Command {
        #[cfg(windows)]
        let mut command = {
            std::fs::write(dir.join("other.cmd"), STARTED).unwrap();
            let mut command = Command::new("cmd");
            command.args(["/d", "/c"]);
            if leaves {
                command.args(["start", "/b"]);
            }
            command.args(["cmd", "/d", "/c", r".\other.cmd"]);
            command
        };
        #[cfg(unix)]
        let mut command = {
            std::fs::write(dir.join("other.sh"), STARTED).unwrap();
            let mut command = Command::new("sh");
            // `; true` keeps the shell waiting for the other instead of becoming it.
            let line = if leaves {
                "sh other.sh &"
            } else {
                "sh other.sh; true"
            };
            command.args(["-c", line]);
            command
        };
        command
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    /// Whether `file` is there within `limit`.
    fn appears(file: &Path, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while !file.exists() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(POLL);
        }
        true
    }

    /// `gpg-agent`, a CLI's session daemon.
    #[test]
    fn a_program_that_finishes_leaves_running_what_it_started() {
        let dir = tempfile::tempdir().unwrap();
        {
            let (mut child, _tree) =
                ProcessTree::spawn(&mut starts_another(dir.path(), true)).unwrap();
            assert!(child.wait().unwrap().success());
            assert!(appears(&dir.path().join("started"), ENOUGH));
        }
        // The tree was dropped.
        assert!(appears(&dir.path().join("late"), ENOUGH), "it was stopped");
    }

    /// Once the program is reaped its id, its group's, may be another program's: whoever has it is
    /// let live. Here it is what the program left, which says so by writing `late`.
    #[cfg(unix)]
    #[test]
    fn nothing_is_stopped_by_the_id_of_a_program_already_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut tree) =
            ProcessTree::spawn(&mut starts_another(dir.path(), true)).unwrap();
        assert!(appears(&dir.path().join("started"), ENOUGH));
        child.wait().unwrap();
        tree.kill();
        assert!(appears(&dir.path().join("late"), ENOUGH), "it was stopped");
    }

    /// The state `ps` gives a process, which does not go through `waitid`: `T` is suspended, `Z`
    /// ended and not reaped.
    #[cfg(unix)]
    fn state(child: &Child) -> String {
        let id = child.id().to_string();
        let ps = Command::new("ps")
            .args(["-o", "state=", "-p", &id])
            .output()
            .unwrap();
        String::from_utf8(ps.stdout).unwrap().trim().to_owned()
    }

    /// What `ended` says of a program in the state `expected`, looked at several times.
    #[cfg(unix)]
    fn looks(tree: &ProcessTree, child: &Child, expected: &[char]) -> Vec<Option<bool>> {
        let deadline = Instant::now() + ENOUGH;
        while !state(child).starts_with(expected) && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        let mut said = Vec::new();
        for _ in 0..20 {
            said.push(tree.ended().ok());
            std::thread::sleep(POLL);
        }
        let state = state(child);
        assert!(state.starts_with(expected), "{state}, not {expected:?}");
        said
    }

    /// macOS's `waitid` answers with a suspended program too, which Linux's does not.
    #[cfg(unix)]
    #[test]
    fn a_suspended_program_does_not_count_as_ended() {
        use rustix::process::{Signal, kill_process};
        let mut command = Command::new("sleep");
        command.arg("120").stdin(Stdio::null());
        command.stdout(Stdio::null()).stderr(Stdio::null());
        let (mut child, mut tree) = ProcessTree::spawn(&mut command).unwrap();
        let program = tree.group.unwrap();
        let not_ended = vec![Some(false); 20];

        assert_eq!(looks(&tree, &child, &['S', 'I', 'R']), not_ended, "running");
        kill_process(program, Signal::STOP).unwrap();
        assert_eq!(looks(&tree, &child, &['T']), not_ended, "suspended");
        kill_process(program, Signal::CONT).unwrap();
        assert_eq!(looks(&tree, &child, &['S', 'I', 'R']), not_ended, "resumed");

        kill_process(program, Signal::STOP).unwrap();
        assert_eq!(looks(&tree, &child, &['T']), not_ended, "suspended again");
        let start = Instant::now();
        assert!(tree.stop(&mut child), "something was left");
        assert!(start.elapsed() < STOP_WAIT);
    }

    #[cfg(unix)]
    #[test]
    fn looking_at_a_program_that_ended_does_not_reap_it() {
        let mut command = Command::new("sh");
        command.args(["-c", "exit 7"]).stdin(Stdio::null());
        let (mut child, tree) = ProcessTree::spawn(&mut command).unwrap();
        assert_eq!(looks(&tree, &child, &['Z']), vec![Some(true); 20]);
        assert_eq!(child.wait().unwrap().code(), Some(7));
        assert!(tree.ended().is_err(), "it was reaped");
    }

    /// `taskkill` ends a process with the code 1, and a job that is closed, with 0. By their ids,
    /// `taskkill` ended other programs that had been given them since (SDB-807).
    #[cfg(windows)]
    #[test]
    fn a_program_is_stopped_through_its_job_and_not_by_the_ids_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut tree) =
            ProcessTree::spawn(&mut starts_another(dir.path(), false)).unwrap();
        assert!(appears(&dir.path().join("started"), ENOUGH));
        tree.kill();
        assert_eq!(child.wait().unwrap().code(), Some(0));
        tree.stop(&mut child);
        assert!(!tree.alive(), "a process of the tree outlived the stop");
        assert!(!appears(&dir.path().join("late"), LATE), "what it started");
    }

    /// Windows refused the job: only the program is stopped, which is ours by its handle. What it
    /// started could be found only by ids, which may be another program's.
    #[cfg(windows)]
    #[test]
    fn with_no_job_nothing_is_stopped_by_an_id() {
        let dir = tempfile::tempdir().unwrap();
        let (mut child, tree) = ProcessTree::spawn(&mut starts_another(dir.path(), false)).unwrap();
        let mut tree = tree.with_no_job();
        assert!(appears(&dir.path().join("started"), ENOUGH));
        let started = Instant::now();
        tree.stop(&mut child);
        assert!(started.elapsed() < STOP_WAIT, "{:?}", started.elapsed());
        assert!(matches!(child.try_wait(), Ok(Some(_))), "it was stopped");
        assert!(
            appears(&dir.path().join("late"), ENOUGH),
            "looked for by id"
        );
    }

    /// However late the program is put in its jobs, what it starts is in them too.
    #[cfg(windows)]
    #[test]
    fn what_a_program_starts_at_once_does_not_escape_its_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = ProcessTree::start(&mut starts_another(dir.path(), false)).unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let mut tree = ProcessTree::holding(&child).unwrap();
        assert!(appears(&dir.path().join("started"), ENOUGH), "it runs");
        tree.stop(&mut child);
        assert!(!tree.alive(), "a process of the tree outlived the stop");
        assert!(!appears(&dir.path().join("late"), LATE), "one escaped");
    }
    /// A job counts no process that is ending, which still holds its ports and files for a moment:
    /// a stop waits until each one has ended. The program is gone here, so nothing else takes the
    /// time that hides it.
    #[cfg(windows)]
    #[test]
    fn a_stop_waits_until_the_last_process_has_ended_and_not_only_left_its_job() {
        use std::io::Read as _;
        use winsafe::{HPROCESS, co};
        for _ in 0..10 {
            let mut command = Command::new("cmd");
            command
                .args(["/d", "/c", "start", "/b", "ping", "-n", "15", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped());
            let (mut child, mut tree) = ProcessTree::spawn(&mut command).unwrap();
            // What it started writes: it runs.
            let mut written = child.stdout.take().unwrap();
            written.read_exact(&mut [0]).unwrap();
            child.wait().unwrap();
            let left = tree.jobs.as_ref().unwrap().all.query_process_id_list();
            let left: Vec<_> = left
                .unwrap()
                .into_iter()
                .filter_map(|id| u32::try_from(id).ok())
                .filter_map(|id| HPROCESS::OpenProcess(co::PROCESS::SYNCHRONIZE, false, id).ok())
                .collect();
            assert!(!left.is_empty(), "it goes on without its parent");
            tree.stop(&mut child);
            for process in left {
                let ended = process.WaitForSingleObject(Some(0));
                assert_eq!(ended, Ok(co::WAIT::OBJECT_0), "it was still ending");
            }
        }
    }
}
