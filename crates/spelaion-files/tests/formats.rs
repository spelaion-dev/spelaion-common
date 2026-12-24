//! The shared files, whole: what each product writes loads, is saved again without a change, and
//! an edit touches only its lines.

use std::fs;
use std::path::{Path, PathBuf};

use spelaion_files::edit::SaveError;
use spelaion_files::profiles::{
    AuthMethod, PasswordRef, ProfileProxyKind, find_profiles, parse_profile, save_profile,
};
use spelaion_files::types::{Tone, TypeConfig, parse_types, save_types};
use spelaion_files::user::{PortRangeError, parse_user};
use spelaion_files::{FileOf, ProblemKind, ProblemReason, schemas};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shared")
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let file = dir.join(name);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, text).unwrap();
    file
}

#[test]
fn every_profile_loads_and_is_saved_without_a_change() {
    let (found, problems) = find_profiles(&fixtures().join("tunnels"));
    assert_eq!(problems, []);
    let names: Vec<&str> = found.iter().map(|profile| profile.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "cluster",
            "command",
            "every-field",
            "jump",
            "socks4",
            "ssh-over-ssm",
            "ssm",
            "vpn",
            "vpn-then-bastion",
            "with-variable"
        ]
    );
    let dir = tempfile::tempdir().unwrap();
    for profile in found {
        let name = profile.name;
        let read = profile.state.unwrap_or_else(|problem| panic!("{problem}"));
        let text = fs::read_to_string(&profile.file).unwrap();
        let copy = write(dir.path(), &format!("{name}.toml"), &text);
        save_profile(&copy, &read, FileOf::Team).unwrap();
        let saved = fs::read_to_string(&copy).unwrap();
        // The one line saving may add is `auth`, which is always written.
        let without_auth = |text: &str| {
            text.lines()
                .filter(|line| !line.starts_with("auth = "))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(without_auth(&saved), without_auth(&text), "{name}");
        // And a new file of it reads the same.
        let new = dir.path().join("new").join(format!("{name}.toml"));
        save_profile(&new, &read, FileOf::Person).unwrap();
        let text = fs::read_to_string(&new).unwrap();
        assert_eq!(parse_profile(&new, &text).unwrap(), read, "{text}");
    }
}

#[test]
fn an_edited_profile_changes_only_its_lines() {
    let dir = tempfile::tempdir().unwrap();
    let original = fs::read_to_string(fixtures().join("tunnels/every-field.toml")).unwrap();
    let file = write(dir.path(), "eu.toml", &original);
    let mut profile = parse_profile(&file, &original).unwrap();
    let mut way = profile.way_as_written();
    way.hops[0].host = "bastion3.example.com".into();
    way.hops[1].auth = vec![AuthMethod::Password];
    way.hops[1].password = Some(PasswordRef::new("prompt"));
    profile.set_way(way);
    profile.connect_timeout = Some(30);
    save_profile(&file, &profile, FileOf::Team).unwrap();
    let after = fs::read_to_string(&file).unwrap();
    assert_eq!(
        after,
        original
            .replace("bastion1.example.com", "bastion3.example.com")
            .replace("connect_timeout = 20", "connect_timeout = 30")
            + "auth = [\"password\"]\npassword = { secret = \"prompt\" }\n"
    );
    assert_eq!(parse_profile(&file, &after).unwrap(), profile);
}

#[test]
fn a_file_that_does_not_load_or_is_newer_is_never_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    let profile = parse_profile(
        Path::new("x"),
        "schema_version = 1\n[[hops]]\nhost = \"h\"\nuser = \"u\"\n",
    )
    .unwrap();
    for text in [
        "schema_version = 1\n[[hops]\n",
        "schema_version = 2\nfuture = true\n[[hops]]\nhost = \"h\"\nuser = \"u\"\n",
        "schema_version = 1\nfuture = true\n[[hops]]\nhost = \"h\"\nuser = \"u\"\n",
    ] {
        let file = write(dir.path(), "x.toml", text);
        assert!(matches!(
            save_profile(&file, &profile, FileOf::Team),
            Err(SaveError::Refused(_))
        ));
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
    }
    // Nor is one written that would not load.
    for version in [0, 2] {
        let mut newer = profile.clone();
        newer.schema_version = version;
        let file = dir.path().join("new.toml");
        assert!(matches!(
            save_profile(&file, &newer, FileOf::Team),
            Err(SaveError::Invalid(_))
        ));
        assert!(!file.exists());
    }
}

#[test]
fn every_refusal_of_a_profile_says_why_and_never_repeats_a_password() {
    const HOP: &str = "[[hops]]\nhost = \"h\"\nuser = \"u\"\n";
    for (rest, expected) in [
        (
            format!("{HOP}forward_agent = true\n"),
            "unknown field `forward_agent`",
        ),
        (String::new(), "at least one hop"),
        (
            "[proxy]\ntype = \"http\"\nhost = \"p\"\nport = 3128\npassword = { secret = \"keychain\" }\n".into(),
            "goes with a user",
        ),
        (
            "[proxy]\ntype = \"socks4\"\nhost = \"p\"\nport = 1080\nuser = \"u\"\npassword = { secret = \"keychain\" }\n".into(),
            "a SOCKS4 proxy has no password",
        ),
        (
            "[proxy]\ntype = \"socks5\"\nhost = \" \"\nport = 1080\n".into(),
            "the proxy needs a host",
        ),
        (
            "[proxy]\ntype = \"socks5\"\nhost = \"p\"\nport = 0\n".into(),
            "from 1 to 65535",
        ),
        (
            format!("[proxy]\ntype = \"socks5\"\nhost = \"p\"\nport = 1080\n{HOP}command = \"ssh -W %h:%p jump\"\n"),
            "cannot go through the proxy",
        ),
        (
            format!("[ssm]\ntarget = \"i-1\"\n{HOP}command = \"nc %h %p\"\n"),
            "cannot go through AWS SSM",
        ),
        (format!("connect_timeout = 0\n{HOP}"), "connect_timeout"),
        (format!("connect_timeout = 601\n{HOP}"), "connect_timeout"),
        (
            format!("keepalive_interval = 86401\n{HOP}"),
            "keepalive_interval",
        ),
        (format!("keepalive_count = 1001\n{HOP}"), "keepalive_count"),
        (
            format!("{HOP}[kubernetes]\nresource = \"svc/orders\"\n"),
            "Kubernetes profile",
        ),
        (
            "connect_timeout = 3\n[kubernetes]\n".into(),
            "SSH settings",
        ),
        (
            "[kubernetes]\nresource = \"secret/orders\"\n".into(),
            "svc/<name>",
        ),
        (
            "[kubernetes]\nresource = \"svc/--all\\u001b[2J\"\n".into(),
            "hidden characters",
        ),
        ("[ssm]\ntarget = \"\"\n".into(), "ssm.target"),
        (
            "[ssm]\ntarget = \"i-1\"\n[proxy]\ntype = \"socks5\"\nhost = \"p\"\nport = 1080\n".into(),
            "AWS SSM and a [proxy]",
        ),
        (
            format!("{HOP}password = \"hunter2\"\n"),
            "never written in a file",
        ),
        (
            format!("{HOP}password = {{ secret = \"keychain\", value = \"hunter2\" }}\n"),
            "holds only `secret`",
        ),
        (
            format!("{HOP}password = {{ hunter2 = 1 }}\n"),
            "holds only `secret`",
        ),
    ] {
        let text = format!("schema_version = 1\n{rest}");
        let problem = parse_profile(Path::new("x.toml"), &text).unwrap_err();
        assert!(problem.message.contains(expected), "{text}: {problem}");
        let shown = format!("{problem} {problem:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}

/// A password in the wrong place: whatever the error says, in words or typed, it is not there.
#[test]
fn a_value_in_the_wrong_place_is_never_repeated() {
    const HOP: &str = "[[hops]]\nhost = \"h\"\nuser = \"u\"\n";
    let profiles = [
        "proxy = \"http://me:hunter2@p:3128\"\n".to_owned(),
        "hops = [\"u:hunter2@h\"]\n".into(),
        "hops = \"u:hunter2@h\"\n".into(),
        "ssm = \"hunter2\"\n".into(),
        "kubernetes = \"hunter2\"\n".into(),
        "[proxy]\ntype = \"hunter2\"\nhost = \"p\"\nport = 1\n".into(),
        "[proxy]\ntype = \"http\"\nhost = \"p\"\nport = \"hunter2\"\n".into(),
        "[proxy]\ntype = \"http\"\nhost = \"p\"\nport = 48151623\n".into(),
        "[proxy]\ntype = \"http\"\nhost = 48151623\nport = 1\n".into(),
        "[proxy]\ntype = \"http\"\nhost = 48151623.5\nport = 1\n".into(),
        "[proxy]\ntype = { hunter2 = 1 }\nhost = \"p\"\nport = 1\n".into(),
        "connect_timeout = \"hunter2, expected hunter2\"\n".into(),
        format!("{HOP}auth = [\"hunter2\"]\n"),
        format!("{HOP}auth = \"hunter2\"\n"),
        format!("{HOP}password = [\"hunter2\"]\n"),
        // Not TOML at all.
        format!("{HOP}password = hunter2\n"),
        format!("{HOP}password hunter2\n"),
        format!("{HOP}password = \"hunter2\n"),
        format!("{HOP}password = \"a\" hunter2\n"),
        format!("{HOP}password = \"\\hunter2\"\n"),
        format!("{HOP}password = 48151623hunter2\n"),
    ];
    let parsed = profiles.iter().map(|rest| {
        let text = format!("schema_version = 1\n{rest}");
        let problem = parse_profile(Path::new("x.toml"), &text).unwrap_err();
        (text, problem)
    });
    let users = [
        "[vars]\npin = 48151623\n",
        "vars = \"hunter2\"\n",
        "[vars]\nx = [\"hunter2\"]\n",
        "[tunnels]\nport_min = \"hunter2\"\n",
        "[masking]\nalways = \"hunter2\"\n",
    ]
    .map(|text| {
        let problem = parse_user(Path::new("x.toml"), text).unwrap_err();
        (text.to_owned(), problem)
    });
    let types = [
        "types = \"hunter2\"\n",
        "[types.prod]\ntone = \"hunter2\"\n",
        "[types.prod]\nconfirm_execution = \"hunter2\"\n",
        "[types.prod]\nclose_idle_after = -48151623\n",
    ]
    .map(|text| {
        let problem = parse_types(Path::new("x.toml"), text, FileOf::Team).unwrap_err();
        (text.to_owned(), problem)
    });
    for (text, problem) in parsed.chain(users).chain(types) {
        // Both the words and the typed reason, which a product may show or log on its own.
        let shown = format!("{problem} {problem:?} {}", problem.message);
        assert!(
            !shown.contains("hunter2") && !shown.contains("48151623"),
            "{text}: {shown}"
        );
        assert!(problem.line.is_some(), "it says where: {text}");
    }
    // What is left still tells the person what to do.
    let problem = parse_profile(
        Path::new("x.toml"),
        "schema_version = 1\n[proxy]\ntype = \"hunter2\"\nhost = \"p\"\nport = 1\n",
    )
    .unwrap_err();
    assert!(problem.message.contains("`socks5`"), "{problem}");
}

#[test]
fn a_version_is_read_before_anything_else() {
    let parse = |text: &str| parse_profile(Path::new("x.toml"), text).unwrap_err();
    let newer = parse("schema_version = 2\nfuture = 1\n");
    assert_eq!(newer.kind, ProblemKind::NewerVersion { found: 2 });
    assert_eq!((newer.line, newer.column), (Some(1), Some(18)));
    assert_eq!(
        *parse("connect_timeout = 1\n").reason,
        ProblemReason::MissingSchemaVersion { expected: 1 }
    );
    for (text, found) in [
        ("schema_version = 0\n", Some(0)),
        ("schema_version = \"1\"\n", None),
    ] {
        assert_eq!(
            *parse(text).reason,
            ProblemReason::WrongSchemaVersion { expected: 1, found }
        );
    }
}

#[test]
fn a_profile_says_which_programs_its_file_names() {
    let programs = |text: &str| {
        parse_profile(Path::new("x"), &format!("schema_version = 1\n{text}"))
            .unwrap()
            .programs()
    };
    assert_eq!(
        programs("[[hops]]\nhost = \"h\"\nuser = \"u\"\npassword = { secret = \"keychain\" }\n"),
        Vec::<String>::new()
    );
    assert_eq!(
        programs(
            "[[hops]]\nhost = \"h\"\nuser = \"u\"\ncommand = \"nc %h %p\"\n[[hops]]\nhost = \"h\"\nuser = \"u\"\npassword = { secret = \" cmd:whoami\" }\n"
        ),
        ["hops.1.command", "hops.2.password"]
    );
    assert_eq!(
        programs(
            "[proxy]\ntype = \"http\"\nhost = \"p\"\nport = 1\nuser = \"u\"\npassword = { secret = \"op://a/b/c\" }\n"
        ),
        ["proxy.password"]
    );
    assert_eq!(
        programs("[ssm]\ntarget = \"i-1\"\naws = \"./aws\"\n"),
        ["ssm.aws"]
    );
    assert_eq!(
        programs("[kubernetes]\nkubectl = \"./k\"\nkubeconfig = \"./c\"\n"),
        ["kubernetes.kubectl", "kubernetes.kubeconfig"]
    );
}

#[test]
fn one_profile_that_does_not_load_hides_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let good = "schema_version = 1\n[[hops]]\nhost = \"h\"\nuser = \"u\"\n";
    write(dir.path(), "eu/good.toml", good);
    write(dir.path(), "bad.toml", "schema_version = 1\nhops = 3\n");
    write(dir.path(), ".git/skipped.toml", good);
    write(dir.path(), "notes.txt", "not a profile");
    let (found, problems) = find_profiles(dir.path());
    assert_eq!(problems, []);
    let states: Vec<(&str, bool)> = found
        .iter()
        .map(|profile| (profile.name.as_str(), profile.state.is_ok()))
        .collect();
    assert_eq!(states, [("bad", false), ("eu/good", true)]);
    // No folder is no profile, and no problem.
    let (found, problems) = find_profiles(&dir.path().join("missing"));
    assert!(found.is_empty() && problems.is_empty());
}

#[test]
fn every_types_file_loads_and_is_saved_without_a_change() {
    let dir = tempfile::tempdir().unwrap();
    for (name, of) in [
        ("personal-connection-types.toml", FileOf::Person),
        ("team-connection-types.toml", FileOf::Team),
        ("every-field-types.toml", FileOf::Person),
    ] {
        let text = fs::read_to_string(fixtures().join(name)).unwrap();
        let types =
            parse_types(Path::new(name), &text, of).unwrap_or_else(|problem| panic!("{problem}"));
        let copy = write(dir.path(), name, &text);
        save_types(&copy, &types, of).unwrap();
        let saved = fs::read_to_string(&copy).unwrap();
        // `false` says the same as nothing, and is not written.
        assert_eq!(saved, text.replace("smart_commit = false\n", ""), "{name}");
        let new = dir.path().join("new").join(name);
        save_types(&new, &types, of).unwrap();
        let text = fs::read_to_string(&new).unwrap();
        assert!(!text.contains("[types]"), "{text}");
        assert_eq!(parse_types(&new, &text, of).unwrap(), types);
    }
}

#[test]
fn every_safeguard_of_a_type_is_read() {
    let text = fs::read_to_string(fixtures().join("every-field-types.toml")).unwrap();
    let types = parse_types(Path::new("x"), &text, FileOf::Person).unwrap();
    assert_eq!(
        types.types["prod"],
        TypeConfig {
            name: Some("Live".into()),
            tone: Some(Tone::Red),
            description: Some("Money moves here".into()),
            confirm_execution: true,
            confirm_data_changes: true,
            close_idle_after: Some(600),
            close_idle_transaction_after: Some(120),
            manual_commit: true,
            smart_commit: true,
            confirm_agent_writes: true,
            mask_columns: vec!["*.iban".into(), "customers.email".into()],
            waive_confirm_data_changes: true,
            waive_confirm_execution: true,
            waive_smart_commit: true,
        }
    );
}

#[test]
fn an_edited_type_keeps_the_comments_and_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let original = "# Ours.\n[types.prod]\nname = \"Live\"   # the badge\n\n# For the bank.\n[types.ledger]\nconfirm_execution = true\n";
    let file = write(dir.path(), "connection-types.toml", original);
    let mut types = parse_types(&file, original, FileOf::Team).unwrap();
    types.types.get_mut("prod").unwrap().name = Some("Prod".into());
    types.types.insert("qa".into(), TypeConfig::default());
    save_types(&file, &types, FileOf::Team).unwrap();
    let after = fs::read_to_string(&file).unwrap();
    for kept in [
        "# Ours.\n",
        "name = \"Prod\"   # the badge\n",
        "# For the bank.\n[types.ledger]\nconfirm_execution = true\n",
        "[types.qa]\n",
    ] {
        assert!(after.contains(kept), "{kept:?} in:\n{after}");
    }
}

#[test]
fn a_users_file_loads_whole() {
    let text = fs::read_to_string(fixtures().join("every-field-user.toml")).unwrap();
    let user = parse_user(Path::new("user.toml"), &text).unwrap();
    assert_eq!(user.vars["db_user"], "pablo");
    assert_eq!(user.tunnels.range(), Ok(Some((40000, 40100))));
    assert_eq!(user.masking.always, ["*.email", "*.ssn"]);
    // A wrong range is the product's to tell: the file loads.
    let half = parse_user(Path::new("x"), "[tunnels]\nport_min = 1\n").unwrap();
    assert_eq!(half.tunnels.range(), Err(PortRangeError::Half));
    let backwards = parse_user(Path::new("x"), "[tunnels]\nport_min = 9\nport_max = 8\n").unwrap();
    assert_eq!(backwards.tunnels.range(), Err(PortRangeError::NotARange));
    for text in [
        "[masking]\nalways = [\"\"]\n",
        "colour = 1\n",
        "schema_version = 2\n",
    ] {
        assert!(parse_user(Path::new("x"), text).is_err(), "{text}");
    }
}

/// The schemas name every field the types read, and refuse any other.
#[test]
fn the_schemas_hold_every_field() {
    let schema = |schema: schemars::Schema| serde_json::to_value(schema).unwrap();
    let profile = schema(schemas::profile());
    assert_eq!(profile["additionalProperties"], false);
    for field in ["proxy", "ssm", "kubernetes", "hops", "connect_timeout"] {
        assert!(profile["properties"][field].is_object(), "{field}");
    }
    let password = &profile["$defs"]["PasswordRef"];
    assert_eq!(password["additionalProperties"], false);
    assert!(password["properties"]["secret"].is_object());
    assert!(profile.to_string().contains("socks4"));
    let types = schema(schemas::types());
    for field in ["confirm_agent_writes", "waive_smart_commit", "mask_columns"] {
        assert!(
            types["$defs"]["TypeConfig"]["properties"][field].is_object(),
            "{field}"
        );
    }
    let user = schema(schemas::user());
    for field in ["vars", "tunnels", "masking"] {
        assert!(user["properties"][field].is_object(), "{field}");
    }
}

#[test]
fn a_socks4_proxy_loads() {
    let text = fs::read_to_string(fixtures().join("tunnels/socks4.toml")).unwrap();
    let profile = parse_profile(Path::new("x"), &text).unwrap();
    let way = profile.way_to_open().unwrap();
    assert_eq!(way.proxy.unwrap().kind, ProfileProxyKind::Socks4);
}
