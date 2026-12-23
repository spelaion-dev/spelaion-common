# The shared files

`crates/spelaion-files`: the files a team shares in `.spelaion/`, and the person's own
`connection-types.toml`, `user.toml` and `tunnels/` in their folder. It knows nothing of
connections, servers or requests, and nothing here asks the person anything.

| Module | Holds |
|---|---|
| `profiles` | `tunnels/<name>.toml`: read, checked, listed, saved |
| `types` | `connection-types.toml`: read, checked, saved |
| `user` | `user.toml`: whole, or only its `[vars]`, which it also edits |
| `schemas` | Each file's JSON Schema |
| `vars` | `${user.<name>}`, `${env:<NAME>}` and `$$` |
| `reference` | What `password = { secret = "…" }` names, and where that is read |
| `keychain_names` | The name of each entry in the system keychain |
| `keychain`\* | The system keychain, behind a trait |
| `secret_programs`\* | `op` and `cmd:`, with a time limit |
| `secret_reading`\* | A secret, read from where its reference says |
| `trust` | Snapshots of an item, compared field by field |
| `known_hosts` | The same for a team's `known_hosts`, entry by entry |
| `atomic`, `edit` | Replacing a file whole; keeping its comments and order |

\* Only with the feature `secrets`, off unless it is asked for: a crate that only reads the files
cannot read a secret nor run a program. Cargo turns a feature on for every crate of one build, so a
product that relies on this builds that crate alone in its CI (`cargo check -p …`), where using
one of these modules is an error.

## What a caller must do
- **Say whether a team folder may run a program** (`TeamPrograms`). There is no default.
  `ProfileFile::programs` lists the rest of what a profile runs: a hop's `command`, `ssm.aws`,
  `kubernetes.kubectl`, and a `kubeconfig`, whose credential plugins run.
- **Decide trust before using anything of a team folder.** Here a snapshot is taken and compared;
  what is an item, and the file of trust, are the product's. An empty table leaves nothing in a
  snapshot, so environment types need one each (`snapshot_of` says why).
- **Refuse a secret reference that is not one before taking a snapshot**, when a file has them
  under another name than `password`. Only there does a snapshot hide the text: anywhere else
  `secret` may be a key that a person chose, and hiding what it says would hide a change.
- **Forget a secret with the same names it is read with** (`forget`, `read_or_move`, and `look`,
  which moves nothing), or an older entry brings it back.
- **Give an old name only if no other folder can have written it.** `older_name` says so for the
  shared one; for a name a product gave on its own, `only_this_folder` is the same rule. The
  names a product used are the product's to know.
- **Keep a folder's root as `FolderRoot::of` gave it.** `FolderRoot::known` takes it back without
  looking at the disk, so a folder that is gone can still have its entries forgotten.
- **Expand variables only in text**, never in a secret reference or a command.
- **Show `ProgramFailure::error_output` only in the person's own window.** A script may write a
  secret there. It is not in the error's message nor in its `{:?}`.
- **Read secrets off the async runtime**: the calls block, a program for up to 30 seconds.

## Where the two products differed
The code is SpelaionSSH's, checked against SpelaionDB's, which writes these files. Where they
said different things:

| What | SpelaionSSH | SpelaionDB | Here |
|---|---|---|---|
| `confirm_agent_writes`, `waive_smart_commit` in a type | Refused the file | Reads them | Read; the waiver is refused in a team's file |
| `type = "socks4"` in a profile's proxy | Refused the file | Reads it, with no password | As SpelaionDB |
| `kubernetes.resource`, `mask_columns`, `masking.always` | Any text | Checked | Checked |
| A team folder's keychain entries | `repo:<root>/…` | `repo:<root>//…` (its ADR-113) | As SpelaionDB. `older_name` gives the old one when only that folder can have written it |
| `${env:ProgramFiles(x86)}` | Refused: not a valid name | Reads it | Read: any name the system can have |
| `${user.a b}` | Refused | Reads it if `[vars]` has it | Refused, as its own editor does |
| A value left empty in `[vars]` | As if missing | Empty text | Given as it is: the product decides |
| `cmd:` and `op://` past a time limit | Waited for ever | Stopped at 30 seconds, with all they started | As SpelaionDB |
| A program's error output | Kept apart | In the message | Kept apart |
| Snapshots | From 1, values as TOML | From 0, plain text | Both: `SnapshotStyle`. A product keeps its own |
| Folders starting with `.` under `tunnels/`, and links to folders | Skipped | Read | Skipped |
| A folder's path that is not valid text | Written with `�` | The same | Refused: two folders could share a name |

A product that moves here checks the rows where its column and the last one differ.
