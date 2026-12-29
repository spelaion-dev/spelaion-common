//! The programs a secret may come from (`op://`, `cmd:`), run with a time limit.
//!
//! A reference names one only in the person's own file, or in a team folder's when the caller
//! says so ([`crate::reference::TeamPrograms`]).

use std::fmt;
use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::Secret;
use crate::secret_process::ProcessTree;

/// How long a secret's program may run before it and everything it started are stopped: one that
/// waits for input, a browser or a network that does not answer would hang the connection. A
/// cloud's command that refreshes its token, or a 1Password approval, takes a few seconds.
pub const SECRET_PROGRAM_LIMIT: Duration = Duration::from_secs(30);

/// The longest part of a program's error output that is kept, in characters.
pub const ERROR_OUTPUT_KEPT: usize = 300;

/// How often a running program is looked at.
const POLL: Duration = Duration::from_millis(10);

/// How a program gave no secret. It holds nothing the program printed, nor its command line,
/// which a password may have been written into by mistake.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProgramHow {
    #[error("`{program}` could not be run: {detail}")]
    NotRun { program: String, detail: String },
    #[error("`{program}` ended with {status}")]
    Exited { program: String, status: String },
    #[error("`{program}` did not finish within {} seconds and was stopped", limit.as_secs())]
    TimedOut { program: String, limit: Duration },
    /// As [`ProgramHow::TimedOut`], but it, or something it started, was not stopped, or that
    /// cannot be told: it runs as another user (`sudo`), it did not end in time, or Windows
    /// refused to hold them together.
    #[error(
        "`{program}` did not finish within {} seconds, and it or something it started may still \
         be running",
        limit.as_secs()
    )]
    PartlyStopped { program: String, limit: Duration },
    #[error("`{program}` printed something that is not text")]
    NotText { program: String },
    #[error("it printed nothing")]
    NoSecret,
}

/// Why a program gave no secret: how, and the start of its error output, kept apart because a
/// script may write a secret there (`set -x`).
#[derive(Clone, PartialEq, Eq)]
pub struct ProgramFailure {
    pub how: ProgramHow,
    /// At most [`ERROR_OUTPUT_KEPT`] characters (`not signed in`). **For the person's own window
    /// only**: never an agent's answer, a log or the audit.
    pub error_output: Option<String>,
}

impl ProgramFailure {
    /// A failure with no error output.
    pub fn new(how: ProgramHow) -> Self {
        Self {
            how,
            error_output: None,
        }
    }
}

/// The error output's size, never its text: a failure may be printed with `{:?}`.
impl fmt::Debug for ProgramFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let size = self
            .error_output
            .as_ref()
            .map(|output| format!("{} characters", output.chars().count()));
        f.debug_struct("ProgramFailure")
            .field("how", &self.how)
            .field("error_output", &size)
            .finish()
    }
}

/// Runs the programs: the system's ([`SystemPrograms`]), or a test's.
pub trait Programs: Send + Sync {
    /// Runs `program` with `args`: its standard output without its last line end.
    fn run(&self, program: &str, args: &[&str]) -> Result<Secret, ProgramFailure>;
    /// Runs `command` in the system's shell (`sh -c`, `cmd /C`), as [`Programs::run`] does.
    fn run_shell(&self, command: &str) -> Result<Secret, ProgramFailure>;
}

/// The system's programs and shell, each stopped once `limit` passes. A program has no input,
/// and no window.
#[derive(Debug, Clone, Copy)]
pub struct SystemPrograms {
    pub limit: Duration,
}

impl Default for SystemPrograms {
    fn default() -> Self {
        Self {
            limit: SECRET_PROGRAM_LIMIT,
        }
    }
}

impl Programs for SystemPrograms {
    fn run(&self, program: &str, args: &[&str]) -> Result<Secret, ProgramFailure> {
        let mut command = Command::new(program);
        command.args(args);
        capture(program, command, self.limit).0
    }

    fn run_shell(&self, command: &str) -> Result<Secret, ProgramFailure> {
        let (program, process) = shell(command);
        capture(program, process, self.limit).0
    }
}

/// `cmd /C` on Windows, `sh -c` elsewhere, and the name its errors give it.
fn shell(command: &str) -> (&'static str, Command) {
    // On Windows the command is passed as it is: Rust escapes quotes as `\"`, which `cmd.exe`
    // does not understand.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut process = Command::new("cmd");
        process.arg("/C").raw_arg(command);
        ("cmd", process)
    }
    #[cfg(not(windows))]
    {
        let mut process = Command::new("sh");
        process.args(["-c", command]);
        ("sh", process)
    }
}

/// Which of the program's outputs a thread read.
enum Stream {
    Out,
    Err,
}

type Output = Zeroizing<Vec<u8>>;

/// Runs `command`; also returns its process tree, for tests to see that nothing of it is left.
/// Only what ran out of time is stopped: a program that finishes leaves what it started
/// (`gpg-agent`, a CLI's session daemon) running.
fn capture(
    program: &str,
    mut command: Command,
    limit: Duration,
) -> (Result<Secret, ProgramFailure>, Option<ProcessTree>) {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let deadline = Instant::now() + limit;
    match ProcessTree::spawn(&mut command) {
        Ok((child, mut tree)) => {
            let result = read(program, child, &mut tree, limit, deadline);
            (result, Some(tree))
        }
        Err(error) => (Err(not_run(program, &error)), None),
    }
}

/// What a started program gives, or its end once `deadline` passes.
fn read(
    program: &str,
    mut child: Child,
    tree: &mut ProcessTree,
    limit: Duration,
    deadline: Instant,
) -> Result<Secret, ProgramFailure> {
    // Both outputs are read on threads of their own, so the wait has a bound: a process the
    // program started may hold a pipe open after the program ended (on Windows a grandchild
    // inherits it), and reading to its end would wait as long as that process lives. A thread
    // still reading when the program is given up ends when the pipe closes, and what it read is
    // dropped with it.
    let (sender, outputs) = mpsc::channel();
    let readers = [
        child
            .stdout
            .take()
            .map(|pipe| read_apart(pipe, Stream::Out, sender.clone())),
        child
            .stderr
            .take()
            .map(|pipe| read_apart(pipe, Stream::Err, sender.clone())),
    ];
    drop(sender);
    if let Some(Err(error)) = readers.into_iter().flatten().find(Result::is_err) {
        tree.stop(child);
        return Err(not_run(program, &error));
    }
    let (mut stdout, mut stderr, mut status) = (None, None, None);
    loop {
        // Not before both outputs were read: seeing that it ended reaps it, and on Unix its id,
        // its group's, could be another program's by the time what it left is stopped.
        if status.is_none() && stdout.is_some() && stderr.is_some() {
            match child.try_wait() {
                Ok(exited) => status = exited,
                Err(error) => {
                    tree.stop(child);
                    return Err(not_run(program, &error));
                }
            }
        }
        // Done once it ended and both outputs were read to their end.
        match (status, stdout, stderr) {
            (Some(status), Some(out), Some(err)) => {
                return finish(program, status, out, err);
            }
            (s, out, err) => (status, stdout, stderr) = (s, out, err),
        }
        let now = Instant::now();
        if now >= deadline {
            let program = program.to_owned();
            return Err(ProgramFailure::new(if tree.stop(child) {
                ProgramHow::TimedOut { program, limit }
            } else {
                ProgramHow::PartlyStopped { program, limit }
            }));
        }
        match outputs.recv_timeout(POLL.min(deadline - now)) {
            Ok((Stream::Out, read)) => stdout = Some(read),
            Ok((Stream::Err, read)) => stderr = Some(read),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // Both outputs were read: only the exit is waited for.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(POLL.min(deadline.saturating_duration_since(now)));
            }
        }
    }
}

fn not_run(program: &str, error: &std::io::Error) -> ProgramFailure {
    ProgramFailure::new(ProgramHow::NotRun {
        program: program.to_owned(),
        detail: error.to_string(),
    })
}

/// What a program that ended gave.
fn finish(
    program: &str,
    status: ExitStatus,
    stdout: std::io::Result<Output>,
    stderr: std::io::Result<Output>,
) -> Result<Secret, ProgramFailure> {
    let stdout = stdout.map_err(|error| not_run(program, &error))?;
    let stderr = stderr.map_err(|error| not_run(program, &error))?;
    if !status.success() {
        let error_output: String = String::from_utf8_lossy(&stderr)
            .trim()
            .chars()
            .take(ERROR_OUTPUT_KEPT)
            .collect();
        return Err(ProgramFailure {
            how: ProgramHow::Exited {
                program: program.to_owned(),
                status: status.to_string(),
            },
            error_output: (!error_output.is_empty()).then_some(error_output),
        });
    }
    match std::str::from_utf8(&stdout) {
        Ok(text) => Ok(Secret::new(text.trim_end_matches(['\r', '\n']))),
        Err(_) => Err(ProgramFailure::new(ProgramHow::NotText {
            program: program.to_owned(),
        })),
    }
}

/// Reads `pipe` to its end on a thread of its own and sends what it read.
fn read_apart(
    mut pipe: impl Read + Send + 'static,
    stream: Stream,
    sender: mpsc::Sender<(Stream, std::io::Result<Output>)>,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("secret-program-output".into())
        .spawn(move || {
            let mut bytes = Output::default();
            let read = pipe.read_to_end(&mut bytes).map(|_| bytes);
            // Nobody listens any more once the program was given up.
            let _ = sender.send((stream, read));
        })
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_process::STOP_WAIT;

    /// Runs `command` in the shell, within `limit`, and how long it took.
    fn shell_within(
        command: &str,
        limit: Duration,
    ) -> (Result<Secret, ProgramFailure>, ProcessTree, Duration) {
        let started = Instant::now();
        let (program, process) = shell(command);
        let (result, tree) = capture(program, process, limit);
        let tree = tree.expect("the command started");
        (result, tree, started.elapsed())
    }

    /// What a command that ran out of time must have left: an error that says so, in about the
    /// limit, and no process at all.
    fn assert_stopped(result: &Result<Secret, ProgramFailure>, tree: &ProcessTree, took: Duration) {
        let Err(ProgramFailure {
            how: ProgramHow::TimedOut { limit, .. },
            error_output: None,
        }) = result
        else {
            panic!("it ran out of time: {result:?}");
        };
        assert_eq!(*limit, LIMIT);
        assert!(took >= LIMIT, "it ran its time: {took:?}");
        assert!(
            took < LIMIT + STOP_WAIT,
            "it stopped soon after the limit: {took:?}"
        );
        assert!(!tree.alive(), "a process of the command is still running");
    }

    /// Long enough for `cmd` or `sh` to start and print a line on a busy machine; the commands
    /// that must run out of it run for a minute.
    const LIMIT: Duration = Duration::from_secs(2);
    const ENOUGH: Duration = Duration::from_secs(20);

    #[cfg(windows)]
    const HANG: &str = "ping -n 60 127.0.0.1 >nul";
    // `; true` keeps the shell waiting for `sleep` instead of becoming it.
    #[cfg(unix)]
    const HANG: &str = "sleep 60; true";

    #[test]
    fn a_program_that_finishes_gives_what_it_printed() {
        let (result, tree, _) = shell_within("echo fake-s3cret", ENOUGH);
        assert_eq!(result, Ok(Secret::new("fake-s3cret")));
        // Nothing stopped it, so what is left is waited for: on Windows its process may still be
        // counted for a moment after it ended.
        let deadline = Instant::now() + STOP_WAIT;
        while tree.alive() && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        assert!(!tree.alive(), "a process of the command is still running");
        // Only the last line end goes.
        #[cfg(windows)]
        let (two_lines, expected) = ("echo one& echo two", "one\r\ntwo");
        #[cfg(unix)]
        let (two_lines, expected) = ("printf 'one\\ntwo\\n\\n'", "one\ntwo");
        assert_eq!(shell_within(two_lines, ENOUGH).0, Ok(Secret::new(expected)));
    }

    #[test]
    fn a_failure_keeps_the_error_output_apart_and_never_the_standard_one() {
        #[cfg(windows)]
        let failing = "echo fake-s3cret& echo no such entry 1>&2& exit 3";
        #[cfg(unix)]
        let failing = "echo fake-s3cret; echo no such entry >&2; exit 3";
        let failure = shell_within(failing, ENOUGH).0.unwrap_err();
        let program = if cfg!(windows) { "cmd" } else { "sh" };
        let how = failure.how.to_string();
        assert!(how.starts_with(&format!("`{program}` ended with")), "{how}");
        assert_eq!(failure.error_output.as_deref(), Some("no such entry"));
        let shown = format!("{how} {failure:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(!shown.contains("no such entry"), "{shown}");

        let failure = SystemPrograms::default()
            .run("spelaion-no-such-program", &["fake-s3cret"])
            .unwrap_err();
        assert!(matches!(failure.how, ProgramHow::NotRun { .. }));
        assert!(!format!("{failure:?} {}", failure.how).contains("s3cret"));
    }

    /// The shell waits for a program it started: both are stopped.
    #[test]
    fn a_program_past_its_limit_is_stopped_with_what_it_started() {
        let (result, tree, took) = shell_within(HANG, LIMIT);
        assert_stopped(&result, &tree, took);
        let how = result.unwrap_err().how.to_string();
        assert!(
            how.ends_with("did not finish within 2 seconds and was stopped"),
            "{how}"
        );
    }

    /// What it printed before it hung is part of the secret: none of it is told.
    #[test]
    fn a_program_that_prints_part_of_its_secret_and_hangs_shows_none_of_it() {
        #[cfg(windows)]
        let command = format!("echo fake-s3cret-part& {HANG}");
        #[cfg(unix)]
        let command = format!("printf fake-s3cret-part; {HANG}");
        let (result, tree, took) = shell_within(&command, LIMIT);
        assert_stopped(&result, &tree, took);
        let failure = result.unwrap_err();
        let shown = format!("{} {failure:?}", failure.how);
        assert!(!shown.contains("s3cret"), "{shown}");
    }

    /// The shell ends at once, but a program it left in the background still holds its output:
    /// the limit stops it too.
    #[test]
    fn a_program_left_holding_the_output_is_stopped_at_the_limit() {
        #[cfg(windows)]
        let command = "start /b ping -n 60 127.0.0.1& echo fake-s3cret";
        #[cfg(unix)]
        let command = "sleep 60 & echo fake-s3cret";
        let (result, tree, took) = shell_within(command, LIMIT);
        assert_stopped(&result, &tree, took);
    }

    /// Windows refused the job: the shell is stopped, the tool it ran is not, and the error does
    /// not say that it was.
    #[cfg(windows)]
    #[test]
    fn with_no_job_the_error_says_that_what_it_started_may_be_left() {
        let (program, mut command) = shell("ping -n 5 127.0.0.1 >nul");
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let (child, tree) = ProcessTree::spawn(&mut command).unwrap();
        let deadline = Instant::now() + LIMIT;
        let failure = read(program, child, &mut tree.with_no_job(), LIMIT, deadline).unwrap_err();
        assert_eq!(
            failure.how.to_string(),
            "`cmd` did not finish within 2 seconds, and it or something it started may still be \
             running"
        );
    }

    /// As a `sudo`, which is another user's: it goes on, holding its output open. It is not waited
    /// for beyond the limits, it is not said to be stopped, and the half of the secret it printed
    /// is neither given nor told.
    #[test]
    fn a_program_that_could_not_be_stopped_is_not_said_to_be() {
        #[cfg(windows)]
        let command = format!("echo fake-s3cret-part& {HANG}");
        #[cfg(unix)]
        let command = format!("printf fake-s3cret-part; {HANG}");
        let (result, mut tree, took) = ProcessTree::refusing(|| shell_within(&command, LIMIT));
        assert!(tree.alive(), "nothing ended it");
        tree.clean_up();
        assert!(!tree.alive(), "the test left it running");

        let failure = result.unwrap_err();
        let program = if cfg!(windows) { "cmd" } else { "sh" };
        assert_eq!(
            failure.how.to_string(),
            format!(
                "`{program}` did not finish within 2 seconds, and it or something it started may \
                 still be running"
            )
        );
        assert!(took < LIMIT + STOP_WAIT * 2, "it was waited for: {took:?}");
        let shown = format!("{failure:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
    }

    /// On Unix what is left is stopped by the program's id, its group's. While its output is
    /// waited for, a program that ended is not reaped, so nobody else can be given that id.
    #[cfg(unix)]
    #[test]
    fn a_program_that_ended_keeps_its_id_until_it_is_given_up() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("id");
        let command = format!("sleep 60 & echo $$ >'{}'; echo fake-s3cret", file.display());
        let run = std::thread::spawn(move || shell_within(&command, LIMIT));
        let id = loop {
            let written = std::fs::read_to_string(&file).unwrap_or_default();
            if written.ends_with('\n') {
                break written.trim().parse().unwrap();
            }
            std::thread::sleep(POLL);
        };
        // It has ended by now, and its limit is not over.
        std::thread::sleep(LIMIT / 4);
        let id = rustix::process::Pid::from_raw(id).unwrap();
        let kept = rustix::process::test_kill_process(id);
        let (result, tree, took) = run.join().unwrap();
        assert_stopped(&result, &tree, took);
        assert_eq!(kept, Ok(()), "its id was free to be another program's");
    }
}
