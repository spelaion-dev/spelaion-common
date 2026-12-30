//! What a program that was started with almost nothing lacks of the person's session, on Linux.
//!
//! A program that runs an agent may give its servers little more than `HOME` and `PATH`: Codex does.
//! With no address of the bus the keychain is not found, and with no `SSH_AUTH_SOCK` neither is the SSH
//! agent; with no `XDG_CURRENT_DESKTOP` nobody knows whose settings to read, so the system's proxy is
//! "none". What the session has is known by the person's systemd, which was told when it began, and
//! whose bus is in a place that needs no variable to be found. So the program asks it and starts itself
//! again, in its own place, with what it lacked: from there on it is as one of the session's, and
//! nothing else has to know. It has code only on Linux.
//!
//! - **Only what the program says is taken** ([`Takes`]), of the few that there are here
//!   ([`Variable`]). None of them says what program to run or what library to load, and an address of
//!   the bus that could start a program is not taken.
//! - **What the program was given goes first**, and the proxy's go together: with one of them given,
//!   none is taken. A `no_proxy` of the session beside a proxy that was given would send elsewhere.
//!   One that was given with nothing in it wants no proxy, and the desktop is not taken either. The
//!   same with the SSH agent: one with nothing in it wants none. For the desktop, the bus and the
//!   folder, which are nothing without something in them, an empty one is as none.
//! - **It is only asked of the bus of who the program runs as**, and nothing is for root: with
//!   `sudo`, the session is of somebody else.
//! - **It never keeps the program from starting.** With nothing to take it goes on as it was started,
//!   and so it does with no answer in a second. But then it is told ([`NotJoined`]).
//! - **It takes some milliseconds.** A systemd that runs and has not come to its bus yet is waited for,
//!   half a second at most. If it does not come, it is as if there were none, which is not told.
//! - **It ends**: it only starts again with something that it lacked, which it then has. No mark is
//!   left, which the programs that are started later would have too. So the one that started again
//!   asks again if the session did not have all of it, and waits as long once more.
//! - **It is the same program**, also if its file was updated or deleted in the meantime: the same process,
//!   with the same arguments. Its name is the one that it was called by (the last part of its first
//!   argument), which is almost always its file's. If nobody may read its file, it stays `exe`: the
//!   system does not let it say its name.
//! - A proxy can have a password: what is taken is never said, nor is it in the arguments. What the
//!   program starts later does have it, as all that it was started with.
//!
//! Where there is no systemd nothing is found, and the program goes on as it was started: with no
//! bus, with one that nobody attends, or with one that does not know of it, as inside of Flatpak.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::Metadata;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use dbus::Message;
use dbus::arg::Variant;
use dbus::channel::Channel;

const DESKTOP: &str = "XDG_CURRENT_DESKTOP";
const BUS: &str = "DBUS_SESSION_BUS_ADDRESS";
const PLACE: &str = "XDG_RUNTIME_DIR";
const PROXY: [&str; 8] = [
    "no_proxy",
    "NO_PROXY",
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
];
const SSH_AGENT: &str = "SSH_AUTH_SOCK";

/// The ones of the proxy that say one, for some servers or for all.
const SAYS_ONE: [&str; 6] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
];

/// How it is said that who is called is not there, which takes no waiting: nobody attends the bus,
/// which is what is left of one that was killed, or it knows of nobody with that name.
const NOBODY: [&str; 3] = [
    "org.freedesktop.DBus.Error.NoServer",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
    "org.freedesktop.DBus.Error.ServiceUnknown",
];

/// All that the session has to be asked in. It answers in some milliseconds.
const LIMIT: Duration = Duration::from_secs(1);

/// The most that systemd is waited for when it runs and its bus does not know of it yet: a bus begins with
/// the first who uses it, and systemd comes to it after that, in some 2 ms.
const COMES: Duration = Duration::from_millis(500);

/// How long to ask it again in.
const AGAIN: Duration = Duration::from_millis(5);

/// The program itself and not its file's name, which is of another one, or of none, if it was updated or
/// deleted since it started.
const ITSELF: &str = "/proc/self/exe";

/// Something that a program may take of the person's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variable {
    /// `XDG_CURRENT_DESKTOP`, which says whose settings have the system's proxy. An empty one is as none.
    /// It is not taken if the program was given a proxy with nothing in it: that is to want none, and
    /// those settings may have one.
    Desktop,
    /// `DBUS_SESSION_BUS_ADDRESS`, by which the keychain is found. An empty one is as none. It is the
    /// address of the bus that was asked if the session says none, or one that is not only of sockets of
    /// this machine: the others may start a program.
    Bus,
    /// `XDG_RUNTIME_DIR`. An empty one is as none. It is the folder that the bus was found in, whatever
    /// the session says.
    Place,
    /// `http_proxy`, `https_proxy`, `all_proxy` and `no_proxy`, in capitals or not. None is taken if the
    /// program was given one.
    Proxy,
    /// `SSH_AUTH_SOCK`, by which the SSH agent is found. One that was given with nothing in it was given
    /// too: it is how to go without an agent. The session's is only taken if it is a socket that is there
    /// and is of who the program runs as, and where it says a link, it is what the link goes to.
    SshAgent,
}

impl Variable {
    fn names(self) -> &'static [&'static str] {
        match self {
            Self::Desktop => &[DESKTOP],
            Self::Bus => &[BUS],
            Self::Place => &[PLACE],
            Self::Proxy => &PROXY,
            Self::SshAgent => &[SSH_AGENT],
        }
    }
}

/// All that a program takes of the person's session, if it lacks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Takes {
    these: Vec<Variable>,
    /// `None`: of any session.
    only_with: Option<Vec<Variable>>,
}

impl Takes {
    pub fn these(these: impl Into<Vec<Variable>>) -> Self {
        Self {
            these: these.into(),
            only_with: None,
        }
    }

    /// Nothing is taken of a session that has none of `some`. It is for a program that wants the rest
    /// only to go by them: every session has a bus, and where nobody is in a desktop there may be nothing
    /// to ask through it.
    pub fn only_with_one_of(self, some: impl Into<Vec<Variable>>) -> Self {
        Self {
            only_with: Some(some.into()),
            ..self
        }
    }
}

/// A session that is there was not joined, so the program goes on with only what it was given. It says
/// why, and nothing of what the session has.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct NotJoined {
    why: Why,
    may_hide_a_proxy: bool,
}

impl NotJoined {
    /// Whether the session may have a proxy that the program looks for and does not know of. What it
    /// sends would then go directly, and nobody would know.
    ///
    /// It is not so for who was given the desktop and the bus, as in a terminal, when the session does
    /// not answer: they are inside of it, and were given the proxy that it has.
    pub fn may_hide_a_proxy(&self) -> bool {
        self.may_hide_a_proxy
    }
}

#[derive(Debug, thiserror::Error)]
enum Why {
    #[error(
        "the person's session is not asked what it has: its folder or its bus is not only theirs"
    )]
    NotOwn,
    #[error("the person's session does not say what it has: it took too long")]
    TooLong,
    #[error("the person's session does not say what it has: {0}")]
    NotSaid(String),
    #[error("it could not start again with what the person's session has: {0}")]
    NotStarted(io::Error),
}

/// Starts the program again with what it `takes` of the person's session and lacks, and then does not
/// return. It does when there is nothing to take.
///
/// It is the first thing for a program to do, before it reads its input or starts a thread: neither
/// would be there afterwards.
///
/// If the system refuses to start it again, which it hardly ever does, the standard library leaves
/// `SIGPIPE` changed ([`CommandExt::exec`](std::os::unix::process::CommandExt::exec)): a program that goes
/// on is ended by writing to a pipe that nobody reads, instead of getting an error.
///
/// ```no_run
/// use spelaion_session::{Takes, Variable};
///
/// let takes = Takes::these([Variable::Bus, Variable::SshAgent]);
/// if let Err(problem) = spelaion_session::join(&takes) {
///     eprintln!("{problem}");
/// }
/// ```
pub fn join(takes: &Takes) -> Result<(), NotJoined> {
    take_the_name_back();
    let given = |name: &str| std::env::var_os(name);
    let why = match to_take(takes, &given) {
        Ok(lacks) if lacks.is_empty() => return Ok(()),
        Ok(lacks) => Why::NotStarted(start_again(lacks)),
        Err(why) => why,
    };
    Err(NotJoined {
        may_hide_a_proxy: may_hide_a_proxy(takes, &given, &why),
        why,
    })
}

/// What to take of the person's session, for a program that was `given` some.
fn to_take(
    takes: &Takes,
    given: &dyn Fn(&str) -> Option<OsString>,
) -> Result<BTreeMap<&'static str, OsString>, Why> {
    if wanted(takes, given).is_empty() {
        return Ok(BTreeMap::new());
    }
    let Some(bus) = own_bus()? else {
        return Ok(BTreeMap::new());
    };
    let session = asked(bus.clone())?;
    Ok(session.map_or_else(BTreeMap::new, |session| {
        let session = with_their_agent(session, bus.user);
        lacking(takes, given, &session, &bus)
    }))
}

/// The `session` of `user` without its SSH agent, if that is not a socket that is there and is theirs. The
/// session may still say where one was, and in `/tmp` anybody can put another in its place.
fn with_their_agent(session: Vec<String>, user: u32) -> Vec<String> {
    let lines = session.into_iter().filter_map(|line| {
        let Some((SSH_AGENT, agent)) = line.split_once('=') else {
            return Some(line);
        };
        let socket = socket_of(user, Path::new(agent))?;
        Some(format!("{SSH_AGENT}={}", socket.to_str()?))
    });
    lines.collect()
}

/// The socket at `path`, if it is of `user`. As with the bus, a link is not left for later, when it may go
/// to another one: it is where the link goes.
fn socket_of(user: u32, path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let socket = std::fs::canonicalize(path).ok()?;
    let about = std::fs::symlink_metadata(&socket).ok()?;
    is_socket_of(user, &about).then_some(socket)
}

/// Whether, because of `why`, a program that was `given` some may go directly where the session has a
/// proxy, and nobody would know.
fn may_hide_a_proxy(takes: &Takes, given: &dyn Fn(&str) -> Option<OsString>, why: &Why) -> bool {
    let wants = wanted(takes, given);
    let may_have_one = wants
        .iter()
        .any(|name| *name == DESKTOP || PROXY.contains(name));
    // Who gives both is inside of the session, as a terminal is, and gives the proxy that it has. That
    // systemd is slow is no reason to stop what they have always sent.
    let is_from_inside = says(given, DESKTOP) && says(given, BUS);
    match why {
        Why::TooLong | Why::NotSaid(_) => may_have_one && !is_from_inside,
        Why::NotOwn | Why::NotStarted(_) => may_have_one,
    }
}

/// Whether a program that was `given` some has one with something in it.
fn says(given: &dyn Fn(&str) -> Option<OsString>, name: &str) -> bool {
    given(name).is_some_and(|value| !value.is_empty())
}

/// The names of what a program that was `given` some may have to take.
fn wanted(takes: &Takes, given: &dyn Fn(&str) -> Option<OsString>) -> Vec<&'static str> {
    let was_given = |name: &&str| given(name).is_some();
    // Who says `https_proxy=` wants none. An empty `no_proxy` says nothing of that.
    let is_blank = |value: OsString| value.to_string_lossy().trim().is_empty();
    let wants_no_proxy = SAYS_ONE
        .iter()
        .any(|name| given(name).is_some_and(is_blank));
    let is_wanted = |variable: &Variable| match variable {
        // An empty one is as none.
        Variable::Desktop => !says(given, DESKTOP) && !wants_no_proxy,
        Variable::Bus | Variable::Place => !variable.names().iter().any(|name| says(given, name)),
        // Of these an empty one was given too.
        Variable::Proxy | Variable::SshAgent => !variable.names().iter().any(was_given),
    };
    let wanted = takes.these.iter().filter(|variable| is_wanted(variable));
    wanted
        .flat_map(|variable| variable.names())
        .copied()
        .collect()
}

/// What to take of `session`, whose lines are `NAME=value` and which has `bus`, for a program that was
/// `given` some. All of it is something that was not given, and says something.
fn lacking(
    takes: &Takes,
    given: &dyn Fn(&str) -> Option<OsString>,
    session: &[String],
    bus: &Bus,
) -> BTreeMap<&'static str, OsString> {
    let lines = session.iter().filter_map(|line| line.split_once('='));
    let mut said: BTreeMap<&str, &str> = lines.collect();
    said.retain(|_, value| !value.is_empty());
    let has = |variable: &Variable| variable.names().iter().any(|name| said.contains_key(name));
    if let Some(some) = &takes.only_with
        && !some.iter().any(has)
    {
        return BTreeMap::new();
    }
    let taken = wanted(takes, given).into_iter().filter_map(|name| {
        let value: OsString = match name {
            PLACE => bus.place.clone().into(),
            BUS => address(said.get(name).copied(), &bus.socket).into(),
            _ => said.get(name)?.into(),
        };
        Some((name, value))
    });
    taken.collect()
}

/// Of the bus that the session `said`, if it is a socket: the others of D-Bus may start a program
/// (`unixexec:`). If not, of the one that answered.
fn address(said: Option<&str>, socket: &Path) -> String {
    let are_sockets = |said: &&str| said.split(';').all(|one| one.starts_with("unix:"));
    said.filter(are_sockets)
        .map_or_else(|| address_of(socket), Into::into)
}

/// As D-Bus writes it: what could be taken for something else is written with its number.
fn address_of(socket: &Path) -> String {
    let mut address = String::from("unix:path=");
    for &byte in socket.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-_.".contains(&byte) {
            address.push(char::from(byte));
        } else {
            // A text takes all that is written to it.
            let _ = write!(address, "%{byte:02x}");
        }
    }
    address
}

/// In the same process, so its client still has it. It only returns if it could not.
fn start_again(lacks: BTreeMap<&'static str, OsString>) -> io::Error {
    // It would be the loader that starts again, with the program's first argument as the program.
    if !is_what_was_started() {
        let why = "it was started through the system's loader, or it cannot be told";
        return io::Error::other(why);
    }
    let mut arguments = std::env::args_os();
    let mut again = Command::new(ITSELF);
    if let Some(called) = arguments.next() {
        again.arg0(called);
    }
    again.args(arguments).envs(lacks).exec()
}

/// Whether this program is what would start again. It is not where the system's loader was told to start it
/// (`ld-linux-x86-64.so.2 a-program`), as some bundles do, whatever they call the loader: what was started
/// is then the loader. Where it cannot be known it is not either: it would not start at all.
fn is_what_was_started() -> bool {
    let (Ok(started), Ok(maps)) = (std::fs::read_link(ITSELF), std::fs::read("/proc/self/maps"))
    else {
        return false;
    };
    let here = is_what_was_started as *const () as usize;
    has_the_code(&started, &maps, here)
}

/// Whether what is at `address` was read from `file`, by the `maps` of a process. The system writes the
/// name of a file in the same way in both, also if it was deleted, but for the ends of line. The number of
/// the file would not do: in some file systems (btrfs) it is not the same one in both.
fn has_the_code(file: &Path, maps: &[u8], address: usize) -> bool {
    let is_here = |range: &[u8]| {
        let (from, to) = std::str::from_utf8(range).ok()?.split_once('-')?;
        let number = |text| usize::from_str_radix(text, 16).ok();
        Some((number(from)?..number(to)?).contains(&address))
    };
    // `from-to permissions offset device number   file`, whose name may have spaces.
    let name = maps.split(|&byte| byte == b'\n').find_map(|line| {
        let mut fields = line.splitn(6, |&byte| byte == b' ');
        is_here(fields.next()?)?.then(|| fields.nth(4).unwrap_or_default())
    });
    let ends_of_line = |&byte: &u8| match byte {
        b'\n' => b"\\012".to_vec(),
        _ => vec![byte],
    };
    let file: Vec<u8> = file
        .as_os_str()
        .as_bytes()
        .iter()
        .flat_map(ends_of_line)
        .collect();
    name.is_some_and(|name| name.trim_ascii_start() == file)
}

/// The system calls a program as the file that it was started by, so one that started again is `exe`, and
/// who looks for it by its name (`pgrep -x`, `killall`) does not find it.
fn take_the_name_back() {
    const NAME: &str = "/proc/self/comm";
    let called = std::env::args_os().next();
    let Ok(now) = std::fs::read(NAME) else {
        return;
    };
    if let Some(name) = lost_name(&now, called.as_deref()) {
        // It is as good a program with the other one.
        let _ = std::fs::write(NAME, name.as_bytes());
    }
}

/// The name that a program had before it started again, if its name `now` is the one that this gives. It
/// was the last part of what it was `called`, which it still is.
fn lost_name<'a>(now: &[u8], called: Option<&'a OsStr>) -> Option<&'a OsStr> {
    let given = Path::new(ITSELF).file_name()?;
    if now.trim_ascii_end() != given.as_bytes() {
        return None;
    }
    Path::new(called?).file_name()
}

/// The bus of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bus {
    /// Who the program runs as.
    user: u32,
    /// Where the session is.
    place: PathBuf,
    /// It is not there if what is there is a link.
    socket: PathBuf,
}

/// The bus of the person that this program runs as, which root has none of.
fn own_bus() -> Result<Option<Bus>, Why> {
    // Its owner is who the program runs as, also in one that runs as another than who started it.
    match std::fs::metadata("/proc/self") {
        Ok(this) if this.uid() != 0 => bus_of(this.uid(), Path::new("/run/user")),
        Ok(_) | Err(_) => Ok(None),
    }
}

/// The bus of `user` in `sessions`, if there is one. It is an error if somebody else can have put it.
fn bus_of(user: u32, sessions: &Path) -> Result<Option<Bus>, Why> {
    let place = sessions.join(user.to_string());
    // Where a link goes is not looked at for the folder: it is none. It is for the bus, because in a
    // folder like this one only they can have put it: inside of Flatpak it is a link. What is asked
    // then is what was looked at, and not what the link says by then.
    let Ok(socket) = std::fs::canonicalize(place.join("bus")) else {
        return Ok(None);
    };
    let (Ok(around), Ok(about)) = (
        std::fs::symlink_metadata(&place),
        std::fs::symlink_metadata(&socket),
    ) else {
        return Ok(None);
    };
    let is_theirs = around.is_dir()
        && is_closed_to_others(user, around.uid(), around.mode())
        && is_socket_of(user, &about);
    if is_theirs {
        Ok(Some(Bus {
            user,
            place,
            socket,
        }))
    } else {
        Err(Why::NotOwn)
    }
}

fn is_socket_of(user: u32, about: &Metadata) -> bool {
    about.file_type().is_socket() && about.uid() == user
}

/// Whether nobody but `user` can have put what is in a folder of `owner` with this `mode`. Root can, which
/// is as good: it can do anything anyway, and it makes the one of a container.
fn is_closed_to_others(user: u32, owner: u32, mode: u32) -> bool {
    [user, 0].contains(&owner) && mode & 0o022 == 0
}

/// What the session of `bus` has, as `NAME=value`. `None`: there is no systemd to ask.
fn asked(bus: Bus) -> Result<Option<Vec<String>>, Why> {
    let (tells, hears) = mpsc::channel();
    // The library has no limit for a bus that takes the connection and says nothing.
    let asks = std::thread::Builder::new().spawn(move || {
        // Nobody waits for it any more if it fails.
        let _ = tells.send(ask(&bus));
    });
    asks.map_err(|error| Why::NotSaid(error.to_string()))?;
    match hears.recv_timeout(LIMIT) {
        Ok(said) => said.map_err(Why::NotSaid),
        Err(_) => Err(Why::TooLong),
    }
}

fn ask(bus: &Bus) -> Result<Option<Vec<String>>, String> {
    // Only which error it is. The rest of it is a text of who is at the bus.
    let why = |error: dbus::Error| error.name().unwrap_or("no reason").to_owned();
    let is_nobody = |error: &dbus::Error| error.name().is_some_and(|name| NOBODY.contains(&name));
    let channel = match Channel::open_private(&address_of(&bus.socket)) {
        Ok(channel) => channel,
        Err(error) if is_nobody(&error) => return Ok(None),
        Err(error) => return Err(why(error)),
    };
    // The library would say it too (`register`), but to one bus at a time in the whole program: one that
    // says nothing would leave the program with no other, and with no keychain.
    let hello = Message::new_method_call(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
    )?;
    channel
        .send_with_reply_and_block(hello, LIMIT * 2)
        .map_err(why)?;
    // Only systemd makes this folder, so inside of Flatpak nobody is waited for.
    let comes = bus.place.join("systemd").is_dir();
    let since = Instant::now();
    let answer = loop {
        // It is not this limit that counts, but the one of who waits for all of it.
        match channel.send_with_reply_and_block(question()?, LIMIT * 2) {
            Ok(answer) => break answer,
            Err(error) if !is_nobody(&error) => return Err(why(error)),
            Err(_) if comes && since.elapsed() < COMES => std::thread::sleep(AGAIN),
            Err(_) => return Ok(None),
        }
    };
    let session = answer.read1::<Variant<Vec<String>>>();
    session
        .map(|Variant(session)| Some(session))
        .map_err(|error| error.to_string())
}

fn question() -> Result<Message, String> {
    let mut question = Message::new_method_call(
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.DBus.Properties",
        "Get",
    )?
    .append2("org.freedesktop.systemd1.Manager", "Environment");
    // Where it is not running, nothing is started in its place.
    question.set_auto_start(false);
    Ok(question)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use dbus::strings::ErrorName;

    use super::*;

    const SESSION: [&str; 8] = [
        "XDG_CURRENT_DESKTOP=KDE",
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-a,guid=1;unix:abstract=/tmp/b",
        "https_proxy=http://ana:hunter2@proxy.test:3128/?a=b",
        "NO_PROXY=.corp.test",
        "LANG=es_ES.UTF-8",
        "HOME=/home/of-the-session",
        "XDG_RUNTIME_DIR=/of-the-session",
        "SSH_AUTH_SOCK=/run/user/1000/gcr/ssh",
    ];

    type Variables<'a> = &'a [(&'a str, &'a str)];

    fn of(given: Variables) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            let one = given.iter().find(|(one, _)| *one == name)?;
            Some(OsString::from(one.1))
        }
    }

    /// The list of a program that goes by the system's proxy, and only looks for the session because of it.
    fn by_the_proxy() -> Takes {
        use Variable::{Bus, Desktop, Place, Proxy};
        Takes::these([Desktop, Bus, Place, Proxy]).only_with_one_of([Desktop, Proxy])
    }

    /// The one of a program that reads the keychain, and asks the SSH agent.
    fn by_the_agent() -> Takes {
        Takes::these([Variable::Bus, Variable::SshAgent])
    }

    /// What a program that was `given` some takes of a session that has `session`.
    fn takes(given: Variables, session: &[&str]) -> Vec<(&'static str, OsString)> {
        takes_of(&by_the_proxy(), given, session)
    }

    fn takes_of(list: &Takes, given: Variables, session: &[&str]) -> Vec<(&'static str, OsString)> {
        let session: Vec<_> = session.iter().map(|&line| line.to_owned()).collect();
        let bus = Bus {
            user: 1000,
            place: "/run/user/1000".into(),
            socket: "/run/user/1000/bus".into(),
        };
        let taken = lacking(list, &of(given), &session, &bus);
        taken.into_iter().collect()
    }

    fn names(taken: &[(&'static str, OsString)]) -> Vec<&'static str> {
        taken.iter().map(|(name, _)| *name).collect()
    }

    #[test]
    fn what_a_program_lacks_is_taken_as_the_session_has_it() {
        let taken = takes(&[("HOME", "/home/ana"), ("PATH", "/usr/bin")], &SESSION);
        let expected = [
            (
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/tmp/dbus-a,guid=1;unix:abstract=/tmp/b",
            ),
            ("NO_PROXY", ".corp.test"),
            ("XDG_CURRENT_DESKTOP", "KDE"),
            // Where its bus is, and not what it says.
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("https_proxy", "http://ana:hunter2@proxy.test:3128/?a=b"),
        ];
        assert_eq!(
            taken,
            expected.map(|(name, value)| (name, OsString::from(value)))
        );
    }

    #[test]
    fn only_what_the_program_says_is_taken() {
        use Variable::{Bus, Desktop, Place, Proxy, SshAgent};
        let each: [(Variable, &[&str]); 5] = [
            (Desktop, &[DESKTOP]),
            (Bus, &[BUS]),
            (Place, &[PLACE]),
            (Proxy, &["NO_PROXY", "https_proxy"]),
            (SshAgent, &[SSH_AGENT]),
        ];
        for (variable, expected) in each {
            let taken = takes_of(&Takes::these([variable]), &[], &SESSION);
            assert_eq!(names(&taken), expected);
        }
        assert_eq!(takes_of(&by_the_agent(), &[], &SESSION).len(), 2);

        // With nothing in the list, nobody is asked.
        assert!(wanted(&Takes::these([]), &of(&[])).is_empty());
        assert!(takes_of(&Takes::these([]), &[], &SESSION).is_empty());
    }

    /// Who gives an empty one wants none, as `ssh` understands it.
    #[test]
    fn the_ssh_agent_is_taken_if_none_was_given() {
        let agent = |given: Variables, session: &[&str]| {
            let taken = takes_of(&by_the_agent(), given, session);
            taken.into_iter().find(|(name, _)| *name == SSH_AGENT)
        };
        let theirs = (SSH_AGENT, OsString::from("/run/user/1000/gcr/ssh"));
        assert_eq!(agent(&[], &SESSION), Some(theirs));
        for given in ["/another", "", " "] {
            assert_eq!(agent(&[(SSH_AGENT, given)], &SESSION), None, "{given:?}");
        }
        for session in [&[][..], &["SSH_AUTH_SOCK="], &["SSH_AGENT_PID=1"]] {
            assert_eq!(agent(&[], session), None, "{session:?}");
        }
    }

    #[test]
    fn nothing_that_says_what_to_load_or_to_run_is_taken() {
        let session = [
            "LD_PRELOAD=/tmp/evil.so",
            "LD_LIBRARY_PATH=/tmp",
            "PATH=/tmp",
            "GIO_MODULE_DIR=/tmp",
            "GIO_EXTRA_MODULES=/tmp",
            "GSETTINGS_BACKEND=memory",
            "GSETTINGS_SCHEMA_DIR=/tmp",
            "XDG_CONFIG_HOME=/tmp",
            "DCONF_PROFILE=/tmp/evil",
            "KDEHOME=/tmp",
            "XDG_CURRENT_DESKTOP=GNOME",
            // This one is, and never with what the session says.
            "XDG_RUNTIME_DIR=/tmp/evil",
            // Neither one whose name only looks like one that is.
            "XDG_CURRENT_DESKTOP =GNOME",
            "https_proxy_=http://evil.test:1",
            "Https_Proxy=http://evil.test:1",
            "no name",
            "",
        ];
        let expected = [
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("XDG_CURRENT_DESKTOP", "GNOME"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ];
        let expected = expected.map(|(name, value)| (name, OsString::from(value)));
        assert_eq!(takes(&[], &session), expected);
        // Nor by a program that takes all that there is.
        use Variable::{Bus, Desktop, Place, Proxy, SshAgent};
        let all = Takes::these([Desktop, Bus, Place, Proxy, SshAgent]);
        assert_eq!(takes_of(&all, &[], &session), expected);
    }

    #[test]
    fn an_address_of_the_bus_that_may_start_a_program_is_not_taken() {
        for said in [
            "unixexec:path=/tmp/evil,argv1=x",
            "unix:path=/run/user/1000/bus;unixexec:path=/tmp/evil",
            "autolaunch:",
            "tcp:host=evil.test,port=1",
            "unix:path=/a;",
            ";",
            "",
        ] {
            let said = format!("DBUS_SESSION_BUS_ADDRESS={said}");
            let taken = takes(&[], &["XDG_CURRENT_DESKTOP=KDE", &said]);
            let ours = OsString::from("unix:path=/run/user/1000/bus");
            assert_eq!(taken[0], ("DBUS_SESSION_BUS_ADDRESS", ours), "{said}");
        }
    }

    #[test]
    fn what_was_given_is_not_changed_and_a_proxy_that_was_given_is_the_only_one() {
        let bus = ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/another");
        let taken = names(&takes(&[bus, ("XDG_RUNTIME_DIR", "/another")], &SESSION));
        assert_eq!(taken, ["NO_PROXY", "XDG_CURRENT_DESKTOP", "https_proxy"]);
        for name in PROXY {
            let given = [(name, "http://given.test:1")];
            assert_eq!(names(&takes(&given, &SESSION)), [BUS, DESKTOP, PLACE]);
        }
    }

    /// The desktop's would be one.
    #[test]
    fn who_gives_an_empty_proxy_wants_none() {
        for name in PROXY {
            for value in ["", " "] {
                let taken = names(&takes(&[(name, value)], &SESSION));
                if ["no_proxy", "NO_PROXY"].contains(&name) {
                    assert_eq!(taken, [BUS, DESKTOP, PLACE], "{name}={value}");
                } else {
                    assert_eq!(taken, [BUS, PLACE], "{name}={value}");
                }
            }
        }
    }

    #[test]
    fn with_neither_a_desktop_nor_a_proxy_nothing_is_taken() {
        assert!(takes(&[], &[]).is_empty());
        let others = ["DBUS_SESSION_BUS_ADDRESS=unix:path=/a", "LANG=C"];
        assert!(takes(&[], &others).is_empty());
        let empty = ["https_proxy=", "XDG_CURRENT_DESKTOP="];
        assert!(takes(&[], &empty).is_empty());
        let twice = ["XDG_CURRENT_DESKTOP=KDE", "XDG_CURRENT_DESKTOP="];
        assert!(takes(&[], &twice).is_empty());

        // One of them is enough: a server has the proxy for whoever comes in.
        assert_eq!(
            names(&takes(&[], &SESSION[1..])),
            [BUS, "NO_PROXY", PLACE, "https_proxy"]
        );
        assert_eq!(names(&takes(&[], &SESSION[..1])), [BUS, DESKTOP, PLACE]);
        // One that is empty is none.
        assert_eq!(takes(&[("XDG_CURRENT_DESKTOP", "")], &SESSION).len(), 5);
    }

    /// The keychain is found with the bus alone, whoever is in the session.
    #[test]
    fn a_program_that_does_not_go_by_them_takes_the_rest_all_the_same() {
        let bare = ["LANG=C"];
        assert_eq!(names(&takes_of(&by_the_agent(), &[], &bare)), [BUS]);
        let with_none = by_the_agent().only_with_one_of([]);
        assert!(takes_of(&with_none, &[], &SESSION).is_empty());
        let with_the_agent = by_the_agent().only_with_one_of([Variable::SshAgent]);
        assert!(takes_of(&with_the_agent, &[], &bare).is_empty());
        let both = [BUS, SSH_AGENT];
        assert_eq!(names(&takes_of(&with_the_agent, &[], &SESSION)), both);
    }

    /// One that has the desktop alone lacks the rest, and nobody else would say it.
    #[test]
    fn each_thing_that_is_lacking_is_taken_whatever_else_was_given() {
        let all = names(&takes(&[], &SESSION));
        for given in &all {
            let is_a_proxy = PROXY.contains(given);
            let taken = names(&takes(&[(*given, "given")], &SESSION));
            let expected: Vec<_> = all
                .iter()
                .filter(|name| *name != given && !(is_a_proxy && PROXY.contains(*name)))
                .copied()
                .collect();
            assert_eq!(taken, expected, "{given}");
        }
    }

    /// If not, it would start again for ever.
    #[test]
    fn what_starts_again_lacks_nothing_more() {
        let with_empty_ones = [
            "XDG_CURRENT_DESKTOP=KDE",
            "DBUS_SESSION_BUS_ADDRESS=",
            "XDG_RUNTIME_DIR=",
            "https_proxy=",
        ];
        let given: [Variables; 4] = [
            &[],
            &[("XDG_CURRENT_DESKTOP", "KDE"), ("NO_PROXY", "")],
            &[("https_proxy", "")],
            &[("SSH_AUTH_SOCK", "")],
        ];
        for session in [&SESSION[..], &SESSION[..1], &SESSION[1..], &with_empty_ones] {
            for list in [by_the_proxy(), by_the_agent()] {
                for given in given {
                    let first = takes_of(&list, given, session);
                    assert!(!first.is_empty());
                    assert!(first.iter().all(|(_, value)| !value.is_empty()));
                    let has = first
                        .iter()
                        .map(|(name, value)| (*name, value.to_str().unwrap()));
                    let has: Vec<_> = has.chain(given.iter().copied()).collect();
                    assert!(takes_of(&list, &has, session).is_empty(), "{has:?}");
                }
            }
        }
    }

    /// What may go directly where there is a proxy is not sent, and what is known goes on.
    #[test]
    fn there_is_a_doubt_when_there_may_be_a_proxy_that_nobody_said() {
        let desktop = (DESKTOP, "KDE");
        let bus = (BUS, "unix:path=/a");
        let proxy = ("http_proxy", "http://a.test:1");
        // What was given, whether there is with a session that does not answer, and with one that
        // cannot be asked or taken.
        let all: [(Variables, bool, bool); 9] = [
            (&[], true, true),
            (&[desktop], true, true),
            (&[bus], true, true),
            // From inside of the session.
            (&[desktop, bus], false, true),
            // The desktop may have one for `https`.
            (&[proxy], true, true),
            (&[proxy, desktop], false, false),
            // None is wanted.
            (&[("http_proxy", "")], false, false),
            (&[("NO_PROXY", "")], true, true),
            (&[("NO_PROXY", ""), desktop], false, false),
        ];
        for (given, unanswered, others) in all {
            let hides = |why| may_hide_a_proxy(&by_the_proxy(), &of(given), &why);
            assert_eq!(hides(Why::TooLong), unanswered, "{given:?}");
            let not_said = Why::NotSaid(String::new());
            assert_eq!(hides(not_said), unanswered, "{given:?}");
            assert_eq!(hides(Why::NotOwn), others, "{given:?}");
            let not_started = Why::NotStarted(io::ErrorKind::NotFound.into());
            assert_eq!(hides(not_started), others, "{given:?}");
            // Who does not look for one is told why, and has nothing to doubt.
            for why in [Why::TooLong, Why::NotOwn] {
                assert!(!may_hide_a_proxy(&by_the_agent(), &of(given), &why));
            }
        }
    }

    #[test]
    fn the_address_of_a_socket_says_nothing_else() {
        let is = |path: &[u8]| address_of(Path::new(std::ffi::OsStr::from_bytes(path)));
        assert_eq!(is(b"/run/user/1000/bus"), "unix:path=/run/user/1000/bus");
        assert_eq!(
            is(b"/a b;unixexec:path=/x,y=%2f\xff"),
            "unix:path=/a%20b%3bunixexec%3apath%3d/x%2cy%3d%252f%ff"
        );
    }

    #[test]
    fn a_folder_is_closed_to_others_by_its_owner_and_its_mode() {
        for (owner, mode, expected) in [
            (1000, 0o700, true),
            (1000, 0o755, true),
            // Root's, as in a container.
            (0, 0o755, true),
            (1001, 0o700, false),
            (1001, 0o755, false),
            (65534, 0o755, false),
            (1000, 0o720, false),
            (1000, 0o702, false),
            (0, 0o777, false),
            // Who can only delete their own can put more all the same.
            (0, 0o1777, false),
        ] {
            let is = is_closed_to_others(1000, owner, mode);
            assert_eq!(is, expected, "{owner} {mode:o}");
        }
    }

    #[test]
    fn what_was_started_is_told_by_where_the_code_is() {
        let maps = b"\
            55d0c0000000-55d0c0004000 r--p 00000000 08:30 1694                       /opt/a program\n\
            55d0c0004000-55d0c0008000 r-xp 00004000 08:30 1694                       /opt/a program\n\
            7f0000000000-7f0000002000 r-xp 00000000 00:2d 7 /tmp/two\\012lines (deleted)\n\
            7f0000002000-7f0000004000 rw-p 00000000 00:00 0 \n\
            7f0000004000-7f0000006000 r-xp 00001000 08:30 9                          /opt/interp\n\
            7ffd00000000-7ffd00002000 r-xp 00000000 00:00 0                          [vdso]\n";
        for (file, address) in [
            ("/opt/a program", 0x55d0_c000_4000),
            ("/opt/a program", 0x55d0_c000_7fff),
            ("/tmp/two\nlines (deleted)", 0x7f00_0000_0000),
            ("/opt/interp", 0x7f00_0000_4000),
        ] {
            assert!(has_the_code(Path::new(file), maps, address), "{file}");
        }
        // The loader, by any name, with the code of a program; what is of no file, and nothing.
        for (file, address) in [
            ("/opt/interp", 0x55d0_c000_4000),
            ("/opt/a program", 0x55d0_c000_8000),
            ("/opt/a", 0x55d0_c000_4000),
            ("program", 0x55d0_c000_4000),
            ("/opt/a program", 0x1000),
            ("/opt/a program", 0x7f00_0000_2000),
        ] {
            assert!(!has_the_code(Path::new(file), maps, address), "{file}");
        }
        assert!(is_what_was_started(), "the program of the tests");
    }

    #[test]
    fn only_an_agent_that_is_there_and_theirs_is_taken() {
        let place = tempfile::tempdir().unwrap();
        let folder = std::fs::canonicalize(place.path()).unwrap();
        let user = std::fs::metadata(&folder).unwrap().uid();
        let socket = folder.join("ssh");
        let _listener = UnixListener::bind(&socket).unwrap();
        let line = |socket: &Path| format!("SSH_AUTH_SOCK={}", socket.display());
        let other = || "SSH_AUTH_SOCKET=/a".to_owned();
        let of = |user, said: &Path| with_their_agent(vec![other(), line(said)], user);
        assert_eq!(of(user, &socket), [other(), line(&socket)]);

        // One that somebody else put where the session says that it was.
        assert_eq!(of(user + 1, &socket), [other()]);

        // By the time that it is used, the link may go to another one.
        let link = folder.join("link");
        std::os::unix::fs::symlink(&socket, &link).unwrap();
        assert_eq!(of(user, &link), [other(), line(&socket)]);

        let file = folder.join("file");
        std::fs::write(&file, "").unwrap();
        for no_agent in [&file, &folder, &folder.join("nothing")] {
            assert_eq!(of(user, no_agent), [other()], "{}", no_agent.display());
        }
        // It would depend on where the program was started.
        let up = "../".repeat(std::env::current_dir().unwrap().components().count() - 1);
        let from_here = format!("{up}{}", socket.strip_prefix("/").unwrap().display());
        assert!(Path::new(&from_here).exists());
        for no_path in ["", &from_here] {
            assert_eq!(of(user, Path::new(no_path)), [other()], "{no_path:?}");
        }
    }

    #[test]
    fn a_program_is_called_as_before_it_started_again() {
        let lost = |now: &str, called: Option<&str>| {
            let name = lost_name(now.as_bytes(), called.map(OsStr::new));
            name.map(|name| name.to_str().unwrap().to_owned())
        };
        let expected = Some("a-program".to_owned());
        assert_eq!(lost("exe\n", Some("a-program")), expected);
        assert_eq!(lost("exe\n", Some("/usr/bin/a-program")), expected);
        assert_eq!(lost("exe\n", Some("../bin/a-program")), expected);
        // It did not start again, or somebody called it so.
        for now in ["a-program\n", "another\n", "exec\n", "\n", ""] {
            assert_eq!(lost(now, Some("/usr/bin/a-program")), None, "{now:?}");
        }
        for called in [None, Some(""), Some("/"), Some("..")] {
            assert_eq!(lost("exe\n", called), None, "{called:?}");
        }
    }

    /// A place for sessions, with one of who runs the test, and its bus.
    fn sessions() -> (tempfile::TempDir, u32, Bus, UnixListener) {
        let place = tempfile::tempdir().unwrap();
        let user = std::fs::metadata(place.path()).unwrap().uid();
        let folder = place.path().join(user.to_string());
        std::fs::create_dir(&folder).unwrap();
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&folder, mode).unwrap();
        let socket = folder.join("bus");
        let listener = UnixListener::bind(&socket).unwrap();
        let bus = Bus {
            user,
            place: folder,
            socket,
        };
        (place, user, bus, listener)
    }

    #[test]
    fn only_a_bus_that_nobody_else_can_have_put_is_asked() {
        let (place, user, bus, _listener) = sessions();
        let (folder, bus) = (&bus.place, &bus.socket);
        let found = |user| bus_of(user, place.path());
        let is_theirs_at = |socket: &Path| {
            let expected = Bus {
                user,
                place: folder.to_owned(),
                socket: socket.to_owned(),
            };
            matches!(found(user), Ok(Some(found)) if found == expected)
        };
        let is_theirs = || is_theirs_at(bus);
        let is_refused = |user| matches!(found(user), Err(Why::NotOwn));
        assert!(is_theirs());

        // One of somebody else, in the place of theirs: with `sudo`, or left there.
        std::os::unix::fs::symlink(folder, place.path().join("4242")).unwrap();
        assert!(is_refused(4242));
        std::fs::remove_file(place.path().join("4242")).unwrap();
        std::fs::create_dir(place.path().join("4242")).unwrap();
        let _another = UnixListener::bind(place.path().join("4242/bus")).unwrap();
        assert!(is_refused(4242));

        // Where others can write, what is there may be theirs.
        for mode in [0o720, 0o702] {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(folder, mode).unwrap();
            assert!(is_refused(user));
        }
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(folder, mode).unwrap();
        assert!(is_theirs());

        // A link in that folder is theirs too. What it goes to has to be a bus, which is the one that
        // is asked.
        let kept = folder.join("kept");
        std::fs::rename(bus, &kept).unwrap();
        std::os::unix::fs::symlink(&kept, bus).unwrap();
        assert!(is_theirs_at(&kept));
        std::fs::remove_file(&kept).unwrap();
        std::fs::write(&kept, "").unwrap();
        assert!(is_refused(user));

        // With none there is no session, which is nothing to complain of.
        std::fs::remove_file(&kept).unwrap();
        assert!(matches!(found(user), Ok(None)));
        std::fs::remove_file(bus).unwrap();
        assert!(matches!(found(user), Ok(None)));
        assert!(matches!(found(4243), Ok(None)));
    }

    /// A bus that takes one who comes, and answers what they ask with `answer` until they go.
    fn attend(listener: &UnixListener, mut answer: impl FnMut(&Message) -> Message) {
        let (mut stream, _) = listener.accept().unwrap();
        // First they say who they are, in lines.
        loop {
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                line.extend(byte);
            }
            if line == b"BEGIN\r\n" {
                break;
            }
            // The first line begins with a zero.
            let says = if line.starts_with(b"\0AUTH EXTERNAL") {
                "OK 0123456789abcdef0123456789abcdef\r\n"
            } else {
                "ERROR\r\n"
            };
            stream.write_all(says.as_bytes()).unwrap();
        }
        for serial in 1.. {
            let mut call = vec![0; 16];
            if stream.read_exact(&mut call).is_err() {
                return;
            }
            call.resize(Message::demarshal_bytes_needed(&call).unwrap(), 0);
            stream.read_exact(&mut call[16..]).unwrap();
            let call = Message::demarshal(&call).unwrap();
            let mut says = if call.member().as_deref() == Some("Hello") {
                call.method_return().append1(":1.1")
            } else {
                answer(&call)
            };
            says.set_serial(serial);
            says.marshal(|bytes| stream.write_all(bytes)).unwrap();
        }
    }

    /// What is heard from a bus that answers so, where systemd `runs` or not.
    fn heard(
        runs: bool,
        answer: impl FnMut(&Message) -> Message + Send + 'static,
    ) -> Result<Option<Vec<String>>, Why> {
        let (_place, _, bus, listener) = sessions();
        if runs {
            std::fs::create_dir(bus.place.join("systemd")).unwrap();
        }
        let attends = std::thread::spawn(move || attend(&listener, answer));
        let said = asked(bus);
        attends.join().unwrap();
        said
    }

    fn is_not_here(call: &Message, name: &str) -> Message {
        assert!(!call.get_auto_start());
        let name = format!("org.freedesktop.DBus.Error.{name}");
        call.error(&ErrorName::new(name).unwrap(), c"it is not here")
    }

    fn has_a_language(call: &Message) -> Message {
        call.method_return()
            .append1(Variant(vec!["LANG=C".to_owned()]))
    }

    #[test]
    fn what_a_bus_answers_is_told_apart_and_none_is_waited_for() {
        let said = heard(false, has_a_language);
        assert!(
            matches!(&said, Ok(Some(session)) if session == &["LANG=C"]),
            "{said:?}"
        );

        // Where there is no systemd, as with OpenRC, it is not an error: if it were, nothing would be
        // sent there. It would be one if the bus tried to start it.
        for name in ["NameHasNoOwner", "ServiceUnknown"] {
            let times = Arc::new(AtomicU32::new(0));
            let asked = Arc::clone(&times);
            let said = heard(false, move |call| {
                asked.fetch_add(1, Ordering::Relaxed);
                is_not_here(call, name)
            });
            assert!(matches!(said, Ok(None)), "{name}: {said:?}");
            assert_eq!(times.load(Ordering::Relaxed), 1, "nobody is waited for");
        }

        // The bus begins with the first who uses it, and systemd comes to it a moment later.
        for name in ["NameHasNoOwner", "ServiceUnknown"] {
            let mut asked = 0;
            let said = heard(true, move |call| {
                asked += 1;
                if asked < 4 {
                    is_not_here(call, name)
                } else {
                    has_a_language(call)
                }
            });
            assert!(matches!(&said, Ok(Some(_))), "{name}: {said:?}");
        }
        // This bus is not the one of that systemd, which never comes.
        let since = Instant::now();
        let said = heard(true, |call| is_not_here(call, "NameHasNoOwner"));
        assert!(matches!(said, Ok(None)), "{said:?}");
        assert!(since.elapsed() >= COMES, "{:?}", since.elapsed());

        let said = heard(false, |call| {
            let name = ErrorName::new("org.freedesktop.DBus.Error.AccessDenied").unwrap();
            call.error(&name, c"what somebody wrote")
        });
        // Which one it is, and nothing of what who is at the bus writes.
        let problem = said.unwrap_err().to_string();
        assert!(
            problem.ends_with(": org.freedesktop.DBus.Error.AccessDenied"),
            "{problem}"
        );
        assert!(!problem.contains("wrote"), "{problem}");

        // It takes the connection and goes away.
        let (_place, _, bus, listener) = sessions();
        let goes = std::thread::spawn(move || drop(listener.accept()));
        let said = asked(bus);
        assert!(matches!(said, Err(Why::NotSaid(_))), "{said:?}");
        goes.join().unwrap();

        // It takes the connection, and nobody answers.
        let (_place, _, bus, _listener) = sessions();
        let since = Instant::now();
        let said = asked(bus);
        assert!(matches!(said, Err(Why::TooLong)), "{said:?}");
        assert!(since.elapsed() < LIMIT * 3, "{:?}", since.elapsed());

        // The program may use another one all the same, as for the keychain. The library lets it say who
        // it is to one bus at a time.
        let (_other_place, _, other, listener) = sessions();
        std::thread::spawn(move || attend(&listener, has_a_language));
        let (tells, hears) = mpsc::channel();
        std::thread::spawn(move || {
            let mut channel = Channel::open_private(&address_of(&other.socket)).unwrap();
            let _ = tells.send(channel.register().is_ok());
        });
        assert_eq!(hears.recv_timeout(LIMIT * 5), Ok(true));
    }

    /// It is what is left of one that was killed.
    #[test]
    fn a_bus_that_nobody_attends_is_no_session() {
        let (_place, _, bus, listener) = sessions();
        drop(listener);
        assert!(bus.socket.exists());
        assert!(matches!(asked(bus), Ok(None)));
    }
}
