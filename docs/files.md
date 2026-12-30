# The shared files

`crates/spelaion-files`: the files a team shares in `.spelaion/`, and the person's own
`connection-types.toml`, `user.toml` and `tunnels/` in their folder. It knows nothing of
connections, servers or requests, and nothing here asks the person anything.

| Module | Holds |
|---|---|
| `profiles` | `tunnels/<name>.toml`: read, checked, listed, saved |
| `before` | A profile's `[before]`: the program to run before its route opens. Read and checked, never run |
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
  `ProfileFile::programs` lists the rest of what a profile runs: `before.program`, a hop's
  `command`, `ssm.aws`, `kubernetes.kubectl`, and a `kubeconfig`, whose credential plugins run.
- **Open a route only with `ProfileFile::way_to_open`.** A profile with a `[before]` needs a program
  to run first, and nothing here runs it: this gives the typed error `BeforeNotRun`, which the
  product words, instead of the way. The hops, the proxy, `[ssm]` and `[kubernetes]` are not public
  fields, so no route is opened past it by not knowing. `way_as_written` is for showing, checking
  and editing; a route opened with it goes where the profile says not to go yet. One with only a
  `[before]` has an empty way: a direct route, which would reach the target outside the network
  the program prepares.
- **Decide trust before using anything of a team folder.** Here a snapshot is taken and compared;
  what is an item, and the file of trust, are the product's. An empty table leaves nothing in a
  snapshot, so environment types need one each (`snapshot_of` says why).
- **Refuse a secret reference that is not one before taking a snapshot**, when a file has them
  under another name than `password`. Only there does a snapshot hide the text: anywhere else
  `secret` may be a key that a person chose, and hiding what it says would hide a change.
- **Forget a secret with the same names it is read with** (`forget`, `read_or_move`, and `look`,
  which moves nothing), or an older entry brings it back.
- **Delete a secret with `forget`, never with `Keychain::delete`, and say `NotForgotten`.** While
  another program uses Windows' keychain, a deletion can be answered as done and the entry be there
  again a moment later, for good. `forget` looks again and deletes it again; `NotForgotten` is a
  secret that is still there, and the person has to know.
- **`forget` waits on Windows**, and blocks its thread: 0.3 s if the entry was there, and up to 8 s
  if this program wrote it less than 8 s before. No time if it was not there. So:
  - **For several entries call `forget_all`**, which waits once: 30 entries take 0.3 s, and 9 s one
    at a time. Never call `forget` in a loop.
  - **Never call either with a lock held**, nor on an async runtime's thread.
  - What this program saves in the entry meanwhile stays. What another program saves in it in that
    time is deleted: it cannot be told from an older value that came back.
- **On Windows a call to the keychain that does not answer makes every other of the program wait**,
  as there is one at a time. Where the person waits for one, give the wait a limit of its own.
- **A `Keychain` that wraps `SystemKeychain` passes on all of its methods**, also those the trait
  gives: with the trait's, `forget` would trust the first answer.
- **Give an old name only if no other folder can have written it.** `older_name` says so for the
  shared one; for a name a product gave on its own, `only_this_folder` is the same rule. The
  names a product used are the product's to know.
- **Keep a folder's root as `FolderRoot::of` gave it.** `FolderRoot::known` takes it back without
  looking at the disk, so a folder that is gone can still have its entries forgotten.
- **Expand variables only in text**, never in a secret reference or a command.
- **Show `ProgramFailure::error_output` only in the person's own window.** A script may write a
  secret there. It is not in the error's message nor in its `{:?}`.
- **Read secrets off the async runtime**: the calls block, a program for up to 30 seconds.
- **Stopped at its limit, a program ends with all it started**, through its process group or its
  job object, and nothing is stopped by an id that may be another program's. The failure is
  `ProgramHow::TimedOut` only when nothing of it is left. One that runs as another user (`sudo`)
  is not ours to stop, and if Windows refuses the job only the program itself is: the failure is
  then `ProgramHow::PartlyStopped`. Say that it, or something it started, may still be running.
  One that ends on its own leaves what it started.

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

## `[before]`: a program before the route
```toml
[before]
program = "tailscale"   # a name on the PATH, an absolute path or `~/…`
args = ["up", "--accept-routes"]
timeout = 60            # seconds, from 1 to 600; 30 when absent
```

The format and its load rules are SpelaionDB's (its ADR-076), which runs it: the same file is
accepted or refused for the same reasons in every product. It goes with any way, or alone. It is in
the snapshot like every other field, so a pull that adds or changes it is reviewed.

Here it is read, checked, kept when the file is edited, and shown. **Whoever comes to run it** also
owes what cannot be known when the file loads, as that ADR says: `${user.…}` replaced inside each
argument and the program judged again after that; never a file inside the team's repository, whose
content no snapshot holds; an argument list, never a shell; the time limit, for it and all it
started; and its output never logged nor given to an agent.
