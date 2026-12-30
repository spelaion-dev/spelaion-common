//! All of it, with the real session of who runs it: a program that is started with almost nothing, as
//! one that runs an agent does, and what it has once it has joined. The program is this same file.
//!
//! **It changes the session of who runs it, and leaves it changed**: what their systemd gives to what
//! it starts is not given back, their bus begins again and, with `sudo`, is of others for a while, and
//! root gets a session of its own. So it only runs where `SPELAION_TEST_SESSION` is `1`, on a machine
//! that is thrown away, as those of CI.

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use spelaion_session::{Takes, Variable};

    /// The first argument of the program that is tried.
    const PROGRAM: &str = "be-the-program";
    const BY_THE_AGENT: &str = "by-the-agent";
    const BY_THE_PROXY: &str = "by-the-proxy";
    /// The arguments that come after. None may be lost nor split.
    const MORE: [&str; 3] = ["with a space", "", "--and=$this"];

    const BUS: &str = "DBUS_SESSION_BUS_ADDRESS";
    const DESKTOP: &str = "XDG_CURRENT_DESKTOP";
    const PLACE: &str = "XDG_RUNTIME_DIR";
    const SSH_AGENT: &str = "SSH_AUTH_SOCK";
    const PROXY: &str = "http_proxy";
    /// What the session is told that it has, and is taken away at the end.
    const OF_THE_SESSION: [&str; 4] = [DESKTOP, SSH_AGENT, PROXY, "LD_PRELOAD"];

    const THEIR_AGENT: &str = "/tmp/spelaion-session-test/ssh";
    const THEIR_PROXY: &str = "http://ana:hunter2@proxy.test:3128";
    const WHAT_THE_CLIENT_SAYS: &str = "what the client says";

    /// Beside the name of the variable, so that nobody sets it only because it is asked for.
    const WARNING: &str = "It is not for your own machine: with it, this test changes the session of who \
                           runs it, stops their bus and leaves it all changed. It is for one that is \
                           thrown away (testing/docker/README.md).";

    type Variables<'a> = &'a [(&'a str, &'a str)];

    pub fn main() {
        let mut arguments = std::env::args_os().skip(1);
        if arguments.next().is_some_and(|first| first == PROGRAM) {
            return be_the_program(&arguments.next().unwrap());
        }
        if !may_run(
            std::env::var_os("SPELAION_TEST_SESSION").as_deref(),
            std::env::var_os("SPELAION_TEST_REQUIRE").as_deref(),
        ) {
            eprintln!("SKIPPED: SPELAION_TEST_SESSION is not 1. {WARNING} Skipped is not tested.");
            return;
        }
        let person = std::fs::metadata("/proc/self").unwrap().uid();
        assert_ne!(
            person, 0,
            "the session has to be of a person, and not of root"
        );
        let place = format!("/run/user/{person}");
        let folder = Path::new(THEIR_AGENT).parent().unwrap();
        let _ = std::fs::remove_dir_all(folder);
        std::fs::create_dir(folder).unwrap();
        let _agent = UnixListener::bind(THEIR_AGENT).unwrap();

        for (what, tries) in [
            ("it takes what it lacks", takes_what_it_lacks as fn(&str)),
            ("one that is the first to use the bus", is_the_first),
            ("what was given is kept", keeps_what_was_given),
            ("an SSH agent that is not theirs", is_not_their_agent),
            ("one that goes by the proxy", goes_by_the_proxy),
            ("one that was deleted", is_deleted),
            ("one that the loader starts", is_started_by_the_loader),
            ("a systemd that does not answer", is_not_answered),
            ("a bus of somebody else", is_not_theirs),
            ("with sudo", is_somebody_else),
        ] {
            eprintln!("{what}");
            session(&place, &[]);
            tries(&place);
        }
        session(&place, &[]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Only by its exact value: nobody is to have their session changed by a variable that they emptied.
    fn may_run(session: Option<&OsStr>, require: Option<&OsStr>) -> bool {
        let may = session.is_some_and(|value| value == "1");
        // As `spelaion_testing` reads it.
        let has_to = require.is_some_and(|value| !value.is_empty() && value != "0");
        assert!(
            may || !has_to,
            "SPELAION_TEST_SESSION is not 1, and SPELAION_TEST_REQUIRE says every test must run. {WARNING}"
        );
        may
    }

    /// It joins, and tells what it has.
    fn be_the_program(list: &OsStr) {
        use Variable::{Bus, Desktop, Place, Proxy, SshAgent};
        let takes = if list == BY_THE_AGENT {
            Takes::these([Bus, SshAgent])
        } else {
            Takes::these([Desktop, Bus, Place, Proxy]).only_with_one_of([Desktop, Proxy])
        };
        let joined = spelaion_session::join(&takes);
        let input = std::io::read_to_string(std::io::stdin()).unwrap();
        println!("input={input}");
        println!("id={}", std::process::id());
        let name = std::fs::read_to_string("/proc/self/comm").unwrap();
        println!("name={}", name.trim_end());
        let arguments: Vec<_> = std::env::args_os().skip(1).collect();
        println!("arguments={arguments:?}");
        if let Err(problem) = joined {
            println!("problem={problem}");
            println!("hides={}", problem.may_hide_a_proxy());
        }
        for (name, value) in std::env::vars_os() {
            println!("has {}={}", name.display(), value.display());
        }
    }

    /// What the program told.
    struct Told {
        /// Of the process that was started.
        id: u32,
        says: BTreeMap<String, String>,
        took: Duration,
    }

    impl Told {
        fn says(&self, what: &str) -> Option<&str> {
            self.says.get(what).map(String::as_str)
        }

        fn has(&self, name: &str) -> Option<&str> {
            self.says(&format!("has {name}"))
        }

        /// What it has and was not given.
        fn took_these(&self, given: Variables) -> BTreeSet<&str> {
            let all = self.says.keys().filter_map(|key| key.strip_prefix("has "));
            all.filter(|name| given.iter().all(|(one, _)| one != name))
                .collect()
        }

        /// It is as it was started, and its client did not notice.
        fn is_the_same(&self) {
            assert_eq!(self.says("input"), Some(WHAT_THE_CLIENT_SAYS));
            assert_eq!(self.says("id"), Some(self.id.to_string().as_str()));
            let list = self.says("arguments").unwrap();
            assert!(list.ends_with(&format!("{:?}", MORE)[1..]), "{list}");
            assert!(!list.contains("hunter2") && !list.contains(THEIR_AGENT));
        }
    }

    /// What a program gives to its servers when it gives almost nothing.
    fn little() -> Vec<(&'static str, &'static str)> {
        vec![("HOME", "/nowhere"), ("PATH", "/usr/bin:/bin")]
    }

    fn with<'a>(more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        little().into_iter().chain(more.iter().copied()).collect()
    }

    fn starts(list: &str, given: Variables) -> Told {
        let mut program = Command::new(std::env::current_exe().unwrap());
        tells(program.env_clear().envs(given.iter().copied()), list)
    }

    fn tells(program: &mut Command, list: &str) -> Told {
        let since = Instant::now();
        let arguments = program.arg(PROGRAM).arg(list).args(MORE);
        let pipes = arguments.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = pipes.spawn().unwrap();
        let id = child.id();
        // It is there before it starts again, and has to be afterwards.
        let mut client = child.stdin.take().unwrap();
        client.write_all(WHAT_THE_CLIENT_SAYS.as_bytes()).unwrap();
        drop(client);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", output.status);
        let told = String::from_utf8(output.stdout).unwrap();
        let lines = told.lines().filter_map(|line| line.split_once('='));
        Told {
            id,
            says: lines.map(|(a, b)| (a.to_owned(), b.to_owned())).collect(),
            took: since.elapsed(),
        }
    }

    fn run(command: &str, arguments: &[&str]) {
        let status = Command::new(command).args(arguments).status().unwrap();
        assert!(status.success(), "{command} {arguments:?}: {status}");
    }

    /// Has the person's systemd say that the session has these, and nothing else of ours.
    fn session(place: &str, has: Variables) {
        let bus = format!("unix:path={place}/bus");
        let tells = |what: &str, these: &[String]| {
            let mut asks = Command::new("systemctl");
            asks.args(["--user", what]).args(these);
            let status = asks.env(PLACE, place).env(BUS, &bus).status().unwrap();
            assert!(status.success(), "systemctl --user {what}: {status}");
        };
        tells("unset-environment", &OF_THE_SESSION.map(str::to_owned));
        let has: Vec<_> = has
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        if !has.is_empty() {
            tells("set-environment", &has);
        }
    }

    /// Does it when it goes, also if a check fails.
    struct Afterwards<F: Fn()>(F);

    impl<F: Fn()> Drop for Afterwards<F> {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    const ALL_OF_IT: Variables = &[
        (DESKTOP, "ubuntu:GNOME"),
        (SSH_AGENT, THEIR_AGENT),
        (PROXY, THEIR_PROXY),
        ("LD_PRELOAD", "/nowhere.so"),
    ];

    fn takes_what_it_lacks(place: &str) {
        session(place, ALL_OF_IT);
        let told = starts(BY_THE_AGENT, &little());
        told.is_the_same();
        assert_eq!(told.took_these(&little()), BTreeSet::from([BUS, SSH_AGENT]));
        let bus = format!("unix:path={place}/bus");
        assert_eq!(told.has(BUS), Some(bus.as_str()));
        assert_eq!(told.has(SSH_AGENT), Some(THEIR_AGENT));
        assert_eq!(told.says("problem"), None);

        // One that lacks nothing does not start again, so its name is the one that the system gave it.
        let all = with(&[(BUS, "unix:path=/a"), (SSH_AGENT, "/a")]);
        let whole = starts(BY_THE_AGENT, &all);
        assert!(whole.took_these(&all).is_empty());
        assert_ne!(whole.says("name"), Some("exe"));
        assert_eq!(told.says("name"), whole.says("name"));
    }

    /// The bus begins with it, and systemd is not in it yet.
    fn is_the_first(place: &str) {
        session(place, ALL_OF_IT);
        let bus = format!("unix:path={place}/bus");
        for _ in 0..5 {
            // Systemd starts one five times in ten seconds, and no more unless it is told to forget it.
            for (what, unit) in [
                ("stop", "dbus.service"),
                ("reset-failed", "dbus.service"),
                ("start", "dbus.socket"),
            ] {
                let mut asks = Command::new("systemctl");
                asks.args(["--user", what, unit]);
                let status = asks.env(PLACE, place).env(BUS, &bus).status().unwrap();
                assert!(status.success(), "systemctl --user {what} {unit}: {status}");
            }
            let told = starts(BY_THE_AGENT, &little());
            assert_eq!(told.says("problem"), None);
            assert_eq!(told.took_these(&little()), BTreeSet::from([BUS, SSH_AGENT]));
        }
    }

    fn keeps_what_was_given(place: &str) {
        session(place, ALL_OF_IT);
        // One with nothing in it is to go without an agent.
        for agent in ["/another", ""] {
            let given = with(&[(SSH_AGENT, agent)]);
            let told = starts(BY_THE_AGENT, &given);
            assert_eq!(told.took_these(&given), BTreeSet::from([BUS]));
            assert_eq!(told.has(SSH_AGENT), Some(agent));
        }
        let given = with(&[(BUS, "unix:path=/another")]);
        let told = starts(BY_THE_AGENT, &given);
        assert_eq!(told.took_these(&given), BTreeSet::from([SSH_AGENT]));
        assert_eq!(told.has(BUS), Some("unix:path=/another"));
    }

    fn goes_by_the_proxy(place: &str) {
        session(place, &[(SSH_AGENT, THEIR_AGENT)]);
        let told = starts(BY_THE_PROXY, &little());
        assert!(told.took_these(&little()).is_empty(), "nobody is in it");
        assert_eq!(told.says("problem"), None);

        session(place, ALL_OF_IT);
        let told = starts(BY_THE_PROXY, &little());
        told.is_the_same();
        let expected = BTreeSet::from([DESKTOP, BUS, PLACE, PROXY]);
        assert_eq!(told.took_these(&little()), expected);
        assert_eq!(told.has(PROXY), Some(THEIR_PROXY));
        assert_eq!(told.has(PLACE), Some(place));
    }

    /// As an update does while it starts. The system then gives it the name of another file.
    fn is_deleted(place: &str) {
        session(place, ALL_OF_IT);
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("a-program");
        std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        let ran = folder.path().join("ran");
        let beside = folder.path().join("a-program (deleted)");
        std::fs::write(&beside, format!("#!/bin/sh\ntouch {}\n", ran.display())).unwrap();
        std::fs::set_permissions(&beside, std::fs::Permissions::from_mode(0o755)).unwrap();

        let deletes = "exec 3< \"$0\"; rm \"$0\"; exec /proc/self/fd/3 \"$@\"";
        let mut shell = Command::new("/bin/sh");
        shell.env_clear().envs(little()).arg("-c").arg(deletes);
        let told = tells(shell.arg(&program), BY_THE_AGENT);
        told.is_the_same();
        assert_eq!(told.has(SSH_AGENT), Some(THEIR_AGENT));
        assert_eq!(told.says("name"), Some("3"), "as the shell started it");
        assert!(!program.exists() && !ran.exists());
    }

    /// What the session says may be of another day.
    fn is_not_their_agent(place: &str) {
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
        let _theirs = UnixListener::bind(at("theirs")).unwrap();
        let _another = UnixListener::bind(at("another")).unwrap();
        std::os::unix::fs::symlink(at("theirs"), at("link")).unwrap();
        run("sudo", &["chown", "nobody", &at("another")]);
        for (said, taken) in [
            ("theirs", Some("theirs")),
            ("link", Some("theirs")),
            ("another", None),
            ("nothing", None),
        ] {
            session(place, &[(SSH_AGENT, &at(said))]);
            let told = starts(BY_THE_AGENT, &little());
            told.is_the_same();
            assert_eq!(told.has(SSH_AGENT), taken.map(at).as_deref(), "{said}");
            assert!(told.has(BUS).is_some(), "{said}");
        }
    }

    /// What would start again is the loader, and not the program.
    fn is_started_by_the_loader(place: &str) {
        session(place, ALL_OF_IT);
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let files = maps
            .lines()
            .filter_map(|line| line.split_whitespace().nth(5));
        let is_loader = |file: &&str| file.rsplit('/').next().unwrap().starts_with("ld-");
        let loader = files.into_iter().find(is_loader).unwrap();
        // Some bundles bring their own, with the name that they like.
        let folder = tempfile::tempdir().unwrap();
        let of_a_bundle = folder.path().join("interp");
        std::fs::copy(loader, &of_a_bundle).unwrap();
        for loader in [Path::new(loader), &of_a_bundle] {
            let mut starts = Command::new(loader);
            starts.env_clear().envs(little());
            let told = tells(starts.arg(std::env::current_exe().unwrap()), BY_THE_AGENT);
            told.is_the_same();
            assert!(told.took_these(&little()).is_empty());
            let problem = told.says("problem").unwrap_or_default();
            assert!(problem.contains("the system's loader"), "{problem}");
        }
    }

    fn is_not_answered(place: &str) {
        session(place, ALL_OF_IT);
        let person = std::fs::metadata("/proc/self").unwrap().uid().to_string();
        let mut finds = Command::new("pgrep");
        finds.args(["-u", &person, "-x", "systemd"]);
        let found = String::from_utf8(finds.output().unwrap().stdout).unwrap();
        let all: Vec<&str> = found.split_whitespace().collect();
        assert!(!all.is_empty());
        let signals = |signal| run("kill", &[&[signal][..], &all].concat());
        let _goes_on = Afterwards(|| signals("-CONT"));
        signals("-STOP");
        for (list, hides) in [(BY_THE_AGENT, "false"), (BY_THE_PROXY, "true")] {
            let told = starts(list, &little());
            told.is_the_same();
            assert!(told.took_these(&little()).is_empty(), "{list}");
            let problem = told.says("problem").unwrap();
            assert!(problem.contains("took too long"), "{list}: {problem}");
            assert_eq!(told.says("hides"), Some(hides), "{list}");
            let limits = Duration::from_secs(1)..Duration::from_secs(4);
            assert!(limits.contains(&told.took), "{list}: {:?}", told.took);
        }
    }

    /// Who can put a bus there can say what they like.
    fn is_not_theirs(place: &str) {
        session(place, ALL_OF_IT);
        let person = std::fs::metadata("/proc/self").unwrap().uid().to_string();
        let bus = format!("{place}/bus");
        let _as_it_was = Afterwards(|| {
            run("sudo", &["chown", &person, place, &bus]);
            run("sudo", &["chmod", "700", place]);
        });
        let is_refused = |what: &str| {
            let told = starts(BY_THE_AGENT, &little());
            told.is_the_same();
            assert!(told.took_these(&little()).is_empty(), "{what}");
            let problem = told.says("problem").unwrap_or_default();
            assert!(problem.contains("not only theirs"), "{what}: {problem}");
        };
        run("sudo", &["chown", "root", &bus]);
        is_refused("a bus of root's");
        run("sudo", &["chown", &person, &bus]);

        // The bus is theirs, and they can go into the folder. Who it is of can put another one there.
        run("sudo", &["chmod", "755", place]);
        run("sudo", &["chown", "nobody", place]);
        is_refused("a folder of somebody else");

        // As that of a container which is only given the bus.
        run("sudo", &["chown", "root", place]);
        let told = starts(BY_THE_AGENT, &little());
        assert_eq!(told.has(SSH_AGENT), Some(THEIR_AGENT));
    }

    /// Neither the session of who asks for it, nor root's own.
    fn is_somebody_else(place: &str) {
        session(place, ALL_OF_IT);
        run("sudo", &["loginctl", "enable-linger", "root"]);
        let theirs = format!("{SSH_AGENT}={THEIR_AGENT}");
        let has_it = || {
            let of_root = ["env", "XDG_RUNTIME_DIR=/run/user/0", "systemctl", "--user"];
            let mut tells = Command::new("sudo");
            tells.args(of_root).args(["set-environment", &theirs]);
            let _ = tells.stderr(Stdio::null()).status();
            // As the program would ask it.
            let mut asks = Command::new("sudo");
            asks.args(["busctl", "--address=unix:path=/run/user/0/bus"]);
            asks.args(["get-property", "org.freedesktop.systemd1"]);
            asks.args([
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
            ]);
            let said = asks.arg("Environment").output().unwrap().stdout;
            String::from_utf8_lossy(&said).contains(&theirs)
        };
        // Until then there is nothing that it could take.
        let waits = (0..50).any(|_| {
            let has_it = has_it();
            if !has_it {
                std::thread::sleep(Duration::from_millis(200));
            }
            has_it
        });
        assert!(waits, "root has no session of its own");

        // Nobody else can go into the home of who runs this.
        let folder = tempfile::tempdir().unwrap();
        let open = || std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(folder.path(), open()).unwrap();
        let program = folder.path().join("a-program");
        std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        std::fs::set_permissions(&program, open()).unwrap();
        for user in ["root", "nobody"] {
            let told = as_user(user, &program);
            assert_eq!(told.has("HOME"), Some("/nowhere"));
            assert!(told.took_these(&little()).is_empty(), "{user}");
            assert_eq!(told.says("problem"), None, "{user}");
        }
    }

    fn as_user(user: &str, program: &Path) -> Told {
        let mut sudo = Command::new("sudo");
        sudo.args(["-u", user, "env", "-i"]);
        let given = little();
        sudo.args(given.iter().map(|(name, value)| format!("{name}={value}")));
        tells(sudo.arg(program), BY_THE_AGENT)
    }
}
