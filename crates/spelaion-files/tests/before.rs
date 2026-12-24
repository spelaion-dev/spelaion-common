//! The program a network profile runs before its route opens (`[before]`): what a file may say,
//! that an edit keeps it, that a review sees it, and that nobody opens the route as if it were not
//! there. The last two are barriers: the tests try to get around them as a repository could.

use std::fs;
use std::path::Path;

use spelaion_files::before::{BeforeNotRun, BeforeProblem, BeforeText, ProfileBefore};
use spelaion_files::edit::SaveError;
use spelaion_files::profiles::{
    ProfileFile, ProfileHop, ProfileWay, find_profiles, parse_profile, save_profile,
};
use spelaion_files::trust::{SnapshotStyle, changes, snapshot_of};
use spelaion_files::{FileOf, ProblemKind};

const BEFORE: &str = "\n[before]\nprogram = \"tailscale\"\nargs = [\"up\", \"--operator=${user.me}\"]\ntimeout = 60\n";
const HOP: &str = "\n[[hops]]\nhost = \"bastion\"\nuser = \"ops\"\n";
/// Every way a profile can lead through, and none: a direct route.
const WAYS: [&str; 5] = [
    "",
    HOP,
    "\n[proxy]\ntype = \"http\"\nhost = \"proxy\"\nport = 3128\n",
    "\n[ssm]\ntarget = \"i-0123456789abcdef0\"\n",
    "\n[kubernetes]\nresource = \"svc/db\"\n",
];

fn parse(rest: &str) -> ProfileFile {
    let text = format!("schema_version = 1\n{rest}");
    parse_profile(Path::new("vpn.toml"), &text).unwrap_or_else(|problem| panic!("{problem}"))
}

fn refused(rest: &str) -> String {
    let text = format!("schema_version = 1\n{rest}");
    let problem = parse_profile(Path::new("vpn.toml"), &text).expect_err(rest);
    assert_eq!(problem.kind, ProblemKind::Invalid, "{rest}");
    problem.message
}

fn before(program: &str, args: &[&str]) -> ProfileBefore {
    ProfileBefore {
        program: program.into(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        timeout: None,
    }
}

// What a file may say.

#[test]
fn it_loads_alone_and_with_every_way() {
    for way in WAYS {
        let profile = parse(&format!("{BEFORE}{way}"));
        assert_eq!(
            profile.before,
            Some(ProfileBefore {
                program: "tailscale".into(),
                args: vec!["up".into(), "--operator=${user.me}".into()],
                timeout: Some(60),
            }),
            "{way}"
        );
    }
    // Only its program is needed.
    let profile = parse("[before]\nprogram = \"vpn\"\n");
    assert_eq!(profile.before, Some(before("vpn", &[])));
}

#[test]
fn a_program_is_a_name_an_absolute_path_or_one_under_home() {
    for good in [
        "tailscale",
        "wg-quick",
        "/usr/bin/tailscale",
        r"C:\Program Files\Tailscale\tailscale.exe",
        "C:/tools/vpn.exe",
        r"\\server\tools\vpn.exe",
        "~/bin/vpn",
        r"~\bin\vpn",
        "${user.vpn}",
        "${user.folder}/vpn",
    ] {
        assert_eq!(before(good, &[]).check(), Ok(()), "{good}");
    }
    for (bad, why) in [
        ("", BeforeProblem::NoProgram),
        ("  ", BeforeProblem::NoProgram),
        (" tailscale", BeforeProblem::SpacesAround),
        ("tailscale ", BeforeProblem::SpacesAround),
        ("./vpn.sh", BeforeProblem::Relative),
        ("scripts/vpn.sh", BeforeProblem::Relative),
        (r"scripts\vpn.bat", BeforeProblem::Relative),
        ("../vpn", BeforeProblem::Relative),
        (".", BeforeProblem::Relative),
        ("..", BeforeProblem::Relative),
        ("C:vpn.exe", BeforeProblem::Relative),
        ("~ana/vpn", BeforeProblem::Relative),
        ("scripts/${user.vpn}", BeforeProblem::Relative),
    ] {
        assert_eq!(before(bad, &[]).check(), Err(why), "{bad:?}");
    }
}

#[test]
fn only_user_variables_plain_text_and_bounded_values_are_taken() {
    use BeforeText::{Args, Program};
    for good in [
        "--as=${user.name}",
        "$${env:X}",
        "",
        " ",
        "$",
        "${user.a}${user.b}",
        "a b; rm",
        // Said when it is expanded, as an unclosed one of any other text.
        "${user.a",
    ] {
        assert_eq!(before("vpn", &[good]).check(), Ok(()), "{good:?}");
    }
    for bad in [
        "${env:HOME}",
        "a${host}",
        "${user.a}${env:B}",
        "$$${env:X}",
        "${}",
        "${ user.a}",
    ] {
        assert_eq!(
            before("vpn", &["fine", bad]).check(),
            Err(BeforeProblem::OtherVariable { text: Args }),
            "{bad:?}"
        );
    }
    assert_eq!(
        before("${env:SHELL}", &[]).check(),
        Err(BeforeProblem::OtherVariable { text: Program })
    );
    for hidden in [
        "one\ntwo",
        "a\tb",
        "\u{0}",
        "\u{1b}[2J",
        "\u{200B}",
        "\u{202E}",
        "\u{FEFF}",
    ] {
        assert_eq!(
            before("vpn", &[hidden]).check(),
            Err(BeforeProblem::HiddenCharacters { text: Args }),
            "{hidden:?}"
        );
        assert_eq!(
            before(&format!("v{hidden}n"), &[]).check(),
            Err(BeforeProblem::HiddenCharacters { text: Program }),
            "{hidden:?}"
        );
    }

    // Counted in characters, not in bytes.
    let longest = "ñ".repeat(4_000);
    assert_eq!(before(&longest, &[&longest]).check(), Ok(()));
    let longer = format!("{longest}ñ");
    for (one, text) in [
        (before(&longer, &[]), Program),
        (before("vpn", &[&longer]), Args),
    ] {
        assert_eq!(
            one.check(),
            Err(BeforeProblem::TooLong { text, max: 4_000 })
        );
    }
    assert_eq!(before("vpn", &["x"; 100]).check(), Ok(()));
    assert_eq!(
        before("vpn", &["x"; 101]).check(),
        Err(BeforeProblem::TooManyArguments { max: 100 })
    );
    for (seconds, good) in [(0, false), (1, true), (600, true), (601, false)] {
        let timed = ProfileBefore {
            timeout: Some(seconds),
            ..before("vpn", &[])
        };
        let expected = if good {
            Ok(())
        } else {
            Err(BeforeProblem::Timeout { max: 600 })
        };
        assert_eq!(timed.check(), expected, "{seconds}");
    }
}

/// The same files SpelaionDB's own test refuses, for the same reasons, whatever the way.
#[test]
fn a_file_that_says_anything_else_does_not_load() {
    for (says, why) in [
        ("program = \"\"", "empty"),
        ("args = [\"up\"]", "program"),
        ("program = \"./vpn.sh\"", "relative"),
        ("program = \"scripts/vpn.sh\"", "relative"),
        ("program = \"vpn\"\nargs = \"up --all\"", "sequence"),
        (
            "program = \"vpn\"\nargs = [\"${env:AWS_SECRET_ACCESS_KEY}\"]",
            "${user.",
        ),
        ("program = \"${env:SHELL}\"", "${user."),
        ("program = \"vpn\"\nargs = [\"a\\nb\"]", "hidden"),
        ("program = \"vpn\"\ntimeout = 0", "timeout"),
        ("program = \"vpn\"\ntimeout = 601", "timeout"),
        ("program = \"vpn\"\nwait = false", "wait"),
    ] {
        for way in WAYS {
            let message = refused(&format!("[before]\n{says}\n{way}"));
            assert!(message.contains(why), "{says}{way}: {message}");
        }
    }
    assert!(refused("").contains("or [before]"));
}

/// An argument can hold a password by mistake: no error repeats one.
#[test]
fn no_refusal_repeats_what_was_written() {
    for says in [
        "before = \"vpn --password=hunter2\"",
        "before = [\"vpn\", \"hunter2\"]",
        "[before]\nprogram = [\"hunter2\"]",
        "[before]\nprogram = \"vpn\"\nargs = \"hunter2\"",
        "[before]\nprogram = \"vpn\"\nargs = [{ hunter2 = 1 }]",
        "[before]\nprogram = \"vpn\"\nargs = [48151623]",
        "[before]\nprogram = \"vpn\"\ntimeout = \"hunter2\"",
        "[before]\nprogram = \"vpn\"\ntimeout = -48151623",
        "[before]\nprogram = \"vpn\"\nargs = [\"--password=hunter2\\n\"]",
        "[before]\nprogram = \"vpn\"\nargs = [\"--password=${hunter2}\"]",
        "[before]\nprogram = \"vpn\"\nargs = [\"--password=${env:hunter2}\"]",
        "[before]\nprogram = \"./hunter2\"",
        "[before]\nprogram = \" hunter2\"",
    ] {
        let text = format!("schema_version = 1\n{says}\n");
        let problem = parse_profile(Path::new("x.toml"), &text).expect_err(says);
        let shown = format!("{problem} {problem:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("48151623"),
            "{says}: {shown}"
        );
    }
}

// Editing.

#[test]
fn an_edit_of_the_rest_keeps_it_as_it_was_written() {
    let dir = tempfile::tempdir().unwrap();
    let original = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/shared/tunnels/vpn-then-bastion.toml"),
    )
    .unwrap();
    let file = dir.path().join("eu.toml");
    fs::write(&file, &original).unwrap();
    let mut profile = parse_profile(&file, &original).unwrap();
    let mut way = profile.way_as_written();
    way.hops[0].host = "bastion2".into();
    profile.set_way(way);
    save_profile(&file, &profile, FileOf::Team).unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        original.replace("host = \"bastion\"", "host = \"bastion2\"") + "auth = [\"agent\"]\n"
    );
}

#[test]
fn it_is_written_changed_and_taken_away() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("vpn.toml");
    let read = || fs::read_to_string(&file).unwrap();
    let mut profile = ProfileFile::new(ProfileWay::default());
    profile.before = Some(before("tailscale", &["up", "--name=a b"]));
    save_profile(&file, &profile, FileOf::Person).unwrap();
    assert_eq!(
        read(),
        "schema_version = 1\n\n[before]\nprogram = \"tailscale\"\nargs = [\"up\", \"--name=a b\"]\n"
    );
    fs::write(
        &file,
        read().replace("program =", "# the team's network\nprogram ="),
    )
    .unwrap();

    profile.before = Some(ProfileBefore {
        timeout: Some(90),
        ..before("tailscale", &[])
    });
    save_profile(&file, &profile, FileOf::Person).unwrap();
    assert_eq!(
        read(),
        "schema_version = 1\n\n[before]\n# the team's network\nprogram = \"tailscale\"\ntimeout = 90\n"
    );

    // One added to a file that had none, and taken away from it.
    let with_a_hop = format!("schema_version = 1\n{HOP}auth = [\"agent\"]\n");
    fs::write(&file, &with_a_hop).unwrap();
    let without = parse_profile(&file, &with_a_hop).unwrap();
    let mut with = without.clone();
    with.before = profile.before.clone();
    save_profile(&file, &with, FileOf::Person).unwrap();
    assert_eq!(parse_profile(&file, &read()).unwrap(), with);
    save_profile(&file, &without, FileOf::Person).unwrap();
    assert_eq!(read(), with_a_hop);
}

#[test]
fn one_that_would_not_load_is_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("vpn.toml");
    let mut profile = ProfileFile::new(ProfileWay::default());
    for wrong in [
        before("./vpn", &[]),
        before("vpn", &["a\nb"]),
        before("", &[]),
    ] {
        profile.before = Some(wrong);
        assert!(matches!(
            save_profile(&file, &profile, FileOf::Person),
            Err(SaveError::Invalid(_))
        ));
        assert!(!file.exists());
    }
}

// Trust.

#[test]
fn it_is_the_first_of_the_programs_a_profile_names() {
    assert_eq!(parse(BEFORE).programs(), ["before.program"]);
    assert_eq!(
        parse(&format!("{BEFORE}{HOP}command = \"nc %h %p\"\n")).programs(),
        ["before.program", "hops.1.command"]
    );
    assert_eq!(
        parse(&format!("{BEFORE}\n[kubernetes]\nkubectl = \"k\"\n")).programs(),
        ["before.program", "kubernetes.kubectl"]
    );
}

/// Added, changed in any part or taken away by a pull: in both ways of writing a snapshot, with
/// every way, it is a change to review.
#[test]
fn a_pull_cannot_add_or_change_it_unseen() {
    for style in [SnapshotStyle::Toml, SnapshotStyle::Plain] {
        let snapshot = |rest: &str| snapshot_of(&parse(rest), &["schema_version"], style).unwrap();
        for way in WAYS {
            let trusted = format!("{BEFORE}{way}");
            for (field, from, to) in [
                ("before.program", "\"tailscale\"", "\"curl\""),
                ("before.program", "\"tailscale\"", "\"/usr/bin/tailscale\""),
                ("before.program", "\"tailscale\"", "\"Tailscale\""),
                ("before.args", "\"up\"", "\"down\""),
                ("before.args", "\"up\", ", ""),
                ("before.args", "\"up\", ", "\"up\", \"\", "),
                // The same words, cut in another way.
                ("before.args", "\"up\", \"--operator", "\"up --operator"),
                (
                    "before.args",
                    "[\"up\", \"--operator=${user.me}\"]",
                    "[\"--operator=${user.me}\", \"up\"]",
                ),
                (
                    "before.args",
                    "args = [\"up\", \"--operator=${user.me}\"]\n",
                    "",
                ),
                ("before.timeout", "60", "600"),
                ("before.timeout", "timeout = 60\n", ""),
                ("before.", BEFORE, "\n[before]\nprogram = \"x\"\n"),
            ] {
                let pulled = trusted.replacen(from, to, 1);
                assert_ne!(pulled, trusted);
                let found = changes("vpn", Some(&snapshot(&trusted)), Some(&snapshot(&pulled)));
                assert!(
                    !found.is_empty()
                        && found
                            .iter()
                            .all(|change| change.field.starts_with(&format!("vpn: {field}"))),
                    "{field} {to:?} in {style:?}: {found:?}"
                );
            }
            if way.is_empty() {
                continue;
            }
            // One that had none.
            let found = changes("vpn", Some(&snapshot(way)), Some(&snapshot(&trusted)));
            assert!(
                found.iter().any(|change| {
                    change.field == "vpn: before.program"
                        && change.before.is_none()
                        && change
                            .after
                            .as_ref()
                            .is_some_and(|now| now.contains("tailscale"))
                }),
                "{found:?}"
            );
            // And one that has none any more: it would open without it.
            assert!(!changes("vpn", Some(&snapshot(&trusted)), Some(&snapshot(way))).is_empty());
        }
    }
}

/// Another way of writing the same table says the same: no way of writing hides it.
#[test]
fn every_way_of_writing_it_is_the_same_profile() {
    let one = parse(&format!("{BEFORE}{HOP}"));
    for other in [
        format!(
            "before = {{ program = \"tailscale\", args = [\"up\", \"--operator=${{user.me}}\"], timeout = 60 }}\n{HOP}"
        ),
        format!(
            "before.program = 'tailscale'\nbefore.args = ['up', '--operator=${{user.me}}']\nbefore.timeout = 0x3c\n{HOP}"
        ),
        format!("{HOP}{BEFORE}"),
        // A list of its values, in order, is read as the table.
        format!("before = [\"tailscale\", [\"up\", \"--operator=${{user.me}}\"], 60]\n{HOP}"),
        format!(
            "\"\\u0062efore\" = {{ timeout = 60, args = [\"up\", \"--operator=${{user.me}}\"], program = \"tailscale\" }}\n{HOP}"
        ),
    ] {
        let read = parse(&other);
        assert_eq!(read, one, "{other}");
        assert!(read.way_to_open().is_err(), "{other}");
    }
    // One that is nearly it is refused, never left aside.
    for near in ["Before", "before ", "befоre", "_before", "BEFORE"] {
        let message = refused(&format!("[\"{near}\"]\nprogram = \"vpn\"\n{HOP}"));
        assert!(message.contains("unknown field"), "{near}: {message}");
    }
}

// Opening.

/// Whatever the way, one with a program is not opened as if it had none: not even one with nothing
/// else, whose route would be a direct one.
#[test]
fn the_way_of_one_with_a_program_is_not_given_to_open() {
    for way in WAYS {
        let profile = parse(&format!("{BEFORE}{way}"));
        assert_eq!(
            profile.way_to_open(),
            Err(BeforeNotRun {
                program: "tailscale".into()
            }),
            "{way}"
        );
        // It can still be shown, checked and edited.
        assert_eq!(
            profile.way_as_written() == ProfileWay::default(),
            way.is_empty()
        );
        if !way.is_empty() {
            let without = parse(way);
            assert_eq!(without.way_to_open(), Ok(profile.way_as_written()));
        }
    }
}

/// What may change around it does not take it away: another way, a copy, a save and a read.
#[test]
fn nothing_done_to_a_profile_loses_its_program() {
    let dir = tempfile::tempdir().unwrap();
    let mut profile = parse(&format!("{BEFORE}{HOP}"));
    let other_way = ProfileWay {
        hops: vec![ProfileHop {
            host: "other".into(),
            ..profile.way_as_written().hops[0].clone()
        }],
        ..ProfileWay::default()
    };
    profile.set_way(other_way.clone());
    assert_eq!(profile.way_as_written(), other_way);
    assert!(profile.way_to_open().is_err());
    profile.set_way(ProfileWay::default());
    assert!(profile.way_to_open().is_err());

    for name in ["vpn.toml", "again.toml"] {
        save_profile(&dir.path().join(name), &profile, FileOf::Team).unwrap();
    }
    let (found, problems) = find_profiles(dir.path());
    assert_eq!((found.len(), problems.len()), (2, 0));
    for one in found {
        let read = one.state.unwrap();
        assert_eq!(read, profile);
        assert!(read.way_to_open().is_err());
    }
}

/// The error names the program and never its arguments, which may hold what is nobody else's.
#[test]
fn the_error_says_what_is_missing() {
    let profile = parse("[before]\nprogram = \"tailscale\"\nargs = [\"--authkey=hunter2\"]\n");
    let error = profile.way_to_open().unwrap_err();
    assert_eq!(
        error.to_string(),
        "this network profile needs the program `tailscale` to run before its route opens \
         ([before]), and this version does not run it: nothing was opened"
    );
    assert!(!format!("{error} {error:?}").contains("hunter2"));
}

#[test]
fn the_schema_holds_it_and_refuses_anything_else_in_it() {
    let schema = serde_json::to_value(spelaion_files::schemas::profile()).unwrap();
    assert!(schema["properties"]["before"].is_object());
    let before = &schema["$defs"]["ProfileBefore"];
    assert_eq!(before["additionalProperties"], false);
    assert_eq!(before["required"], serde_json::json!(["program"]));
    for field in ["program", "args", "timeout"] {
        assert!(
            before["properties"][field]["description"].is_string(),
            "{field}"
        );
    }
}
