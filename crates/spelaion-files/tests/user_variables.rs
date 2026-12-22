//! Editing `[vars]` of the personal `user.toml`: only its lines change, and a setting of another
//! product never stops anyone from reading them.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use spelaion_files::user::{
    USER_FILE, UserFileError, load_user_variables, parse_user, remove_user_variable,
    set_user_variables,
};

const USER: &str = include_str!("fixtures/shared/every-field-user.toml");

fn write(dir: &Path, text: &str) -> PathBuf {
    let file = dir.join(USER_FILE);
    fs::write(&file, text).unwrap();
    file
}

fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn setting_a_value_changes_only_its_line() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(dir.path(), USER);

    // A changed value: that line, its comment kept.
    let new = values(&[("db_user", " ana ")]);
    assert_eq!(set_user_variables(dir.path(), &new).unwrap(), file);
    let after = fs::read_to_string(&file).unwrap();
    assert_eq!(
        after,
        USER.replace("db_user = \"pablo\"", "db_user = \"ana\"")
    );
    assert_eq!(parse_user(&file, &after).unwrap().vars["db_user"], "ana");

    // A new value: one line more, in `[vars]`, the rest as it was.
    let new = values(&[("name", "ana")]);
    set_user_variables(dir.path(), &new).unwrap();
    let added = fs::read_to_string(&file).unwrap();
    let before: Vec<&str> = after.lines().collect();
    let mut lines: Vec<&str> = added.lines().collect();
    let at = lines.iter().position(|l| *l == "name = \"ana\"").unwrap();
    assert!(at < lines.iter().position(|l| *l == "[tunnels]").unwrap());
    lines.remove(at);
    assert_eq!(lines, before);
    let loaded = parse_user(&file, &added).unwrap();
    assert_eq!(loaded.vars.len(), 3);

    // The same value again: the file is not touched.
    set_user_variables(dir.path(), &new).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), added);

    // And this program reads what it wrote.
    assert_eq!(load_user_variables(dir.path()).unwrap()["name"], "ana");
}

#[test]
fn a_new_user_toml_loads() {
    let dir = tempfile::tempdir().unwrap();
    let personal_dir = dir.path().join("spelaion");
    let values = BTreeMap::from([
        ("name".to_owned(), "ana".to_owned()),
        ("deploy_key".to_owned(), "~/.ssh/deploy_ed25519".to_owned()),
    ]);
    let file = set_user_variables(&personal_dir, &values).unwrap();
    let text = fs::read_to_string(&file).unwrap();
    assert_eq!(
        text,
        "schema_version = 1\n\n[vars]\ndeploy_key = \"~/.ssh/deploy_ed25519\"\nname = \"ana\"\n"
    );
    let loaded = parse_user(&file, &text).unwrap();
    assert_eq!(loaded.schema_version, 1);
    assert_eq!(loaded.vars, values);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn an_inline_vars_table_is_edited_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(
        dir.path(),
        "vars = { name = \"pablo\" }\n\n[tunnels]\nport_min = 1\nport_max = 2\n",
    );
    let new = values(&[("region", "eu")]);
    set_user_variables(dir.path(), &new).unwrap();
    let text = fs::read_to_string(&file).unwrap();
    assert!(
        text.starts_with("vars = { name = \"pablo\", region = \"eu\" }\n"),
        "{text}"
    );
    parse_user(&file, &text).unwrap();
}

#[test]
fn a_name_or_value_that_cannot_be_written_is_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(dir.path(), USER);
    for (name, value) in [
        ("bad name", "x"),
        ("a/b", "x"),
        ("", "x"),
        ("ñame", "x"),
        ("name", ""),
        ("name", "   "),
    ] {
        let new = values(&[(name, value)]);
        let error = set_user_variables(dir.path(), &new).unwrap_err();
        assert!(
            matches!(
                error,
                UserFileError::InvalidName { .. } | UserFileError::EmptyValue { .. }
            ),
            "{name:?} = {value:?}: {error}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), USER);
    }
}

#[test]
fn removing_a_value_keeps_everything_else() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(dir.path(), USER);
    remove_user_variable(dir.path(), "region").unwrap();
    let after = fs::read_to_string(&file).unwrap();
    assert_eq!(after, USER.replace("region = \"eu\"\n", ""));
    // One that is not there changes nothing, nor makes a file.
    remove_user_variable(dir.path(), "region").unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), after);
    let empty = tempfile::tempdir().unwrap();
    remove_user_variable(empty.path(), "region").unwrap();
    assert!(!empty.path().join(USER_FILE).exists());
}

#[test]
fn another_products_setting_never_stops_the_values_from_being_read() {
    let dir = tempfile::tempdir().unwrap();
    assert!(load_user_variables(dir.path()).unwrap().is_empty());
    let text = "[vars]\nname = \"ana\"\nempty = \"\"\n[of_the_future]\nx = 1\n";
    let file = write(dir.path(), text);
    assert!(parse_user(&file, text).is_err());
    assert_eq!(
        load_user_variables(dir.path()).unwrap(),
        values(&[("name", "ana"), ("empty", "")])
    );
    // And what is not read is kept.
    set_user_variables(dir.path(), &values(&[("empty", "x")])).unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        text.replace("empty = \"\"", "empty = \"x\"")
    );
}

#[test]
fn a_file_whose_values_do_not_load_is_never_rewritten_and_no_value_is_told() {
    let dir = tempfile::tempdir().unwrap();
    for text in [
        "[vars]\nname = hunter2\n",
        "[vars]\npin = 48151623\n",
        "vars = \"hunter2\"\n",
        "schema_version = 2\n[vars]\nname = \"hunter2\"\n",
        "schema_version = 0\n",
    ] {
        let file = write(dir.path(), text);
        let problem = load_user_variables(dir.path()).unwrap_err();
        let shown = format!("{problem} {problem:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("48151623"),
            "{shown}"
        );
        for refused in [
            set_user_variables(dir.path(), &values(&[("a", "b")])),
            remove_user_variable(dir.path(), "name"),
        ] {
            assert!(matches!(refused, Err(UserFileError::Refused(_))), "{text}");
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
    }
}
