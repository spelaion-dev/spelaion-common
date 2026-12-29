# Transport

This is SpelaionSSH's guide to the crate, moved with it. In it, and in the crate's comments, an
`ADR-n`, an `SSH-n` and `docs/contracts.md` with no product's name are SpelaionSSH's
([its decisions](https://github.com/spelaion-dev/spelaionssh/tree/dev/docs/adr),
[its contracts](https://github.com/spelaion-dev/spelaionssh/blob/dev/docs/contracts.md)), and
"the core" is the product that calls the crate.

`crates/spelaion-transport`: a route in, an authenticated SSH connection to its last hop out,
or a byte stream to a target (ADR-003, ADR-006, ADR-007). It knows nothing of the
configuration, the core or Tauri, so another product can use it.

## State
The types of `src/lib.rs` and `Secret`, and SpelaionDB's code under them (SSH-107, from its
`crates/spelaion-ssh` at a named commit; the crate's `README.md` says what came, what was left
out and what changed): `Route::connect` opens a chain of hops (or a proxy alone) with every
authentication method and the host-key checks, and `Route::stream` gives a byte stream to a
target behind it. On it (SSH-14, `src/connection.rs`), the contract's `connect` and
`Connection`: `open_session` gives a `SessionChannel` (a PTY, a shell, a command or a
subsystem, its output as `ChannelEvent`s, or the channel as a `ByteStream` for SFTP, with a
`ProgramEnd` that tells its exit status, `src/program_end.rs`), and
`open_direct_tcpip` a `ByteStream`; and `open_stream` (SSH-25, `src/stream.rs`), Telnet's:
from the last hop, through the proxy alone, or a plain TCP connection, knocked first when the
route says so, the opened `Route` kept by the stream (`ByteStream::keeping`). `known_hosts`
is our own parser (SSH-117): the cases phase 0 found, `@revoked` in every file, and host
certificates from a trusted `@cert-authority`. Then SSH-15 and SSH-16 (authentication),
SSH-28 (hops), SSH-29 (proxies), SSH-30 (a hop as a command) and SSH-31
(keyboard-interactive, certificates) review and finish what came.

Port knocking (SSH-121, `src/knock.rs`): `RouteSpec::knock`, knocked by
`Route::connect_observed` at the first hop before connecting (`knock_first_hop` in `route.rs`),
refused with a proxy or a first hop that is a command; `knock(host, sequence)` for a caller
that connects on its own (Telnet's `open_stream`, with no hops). Ours alone, not SpelaionDB's.

**Several copies.** `README.md` says which products still hold one: a fix here is a fix to take
there. The crate's README maps SpelaionDB's files to ours.

## Contract
`docs/contracts.md`, "Transport → core": `connect` and `open_stream`, and a `Connection` that
opens session channels and `direct-tcpip` channels. The types are SpelaionDB's with three
renames, so what SSH-107 brings fits them; its README must name the commit it came from and
what was changed.

## Rules
- `russh` on the `ring` backend: `aws-lc-rs`, its default, needs CMake and NASM on Windows.
- Since russh 0.66 every algorithm past Ed25519, Curve25519 and ChaCha20-Poly1305 is a crate
  feature (`kex-mlkem`, `kex-sntrup`, `cipher-3des`, `key-rsa`…): `Cargo.toml` names each one
  `route.rs` offers. One left out stops the build (russh then has no constant for its name),
  and `a_hop_offers_exactly_these_names` pins every name offered, in order.
- What a hop offers (`route.rs`, `KEX_ORDER`): every post-quantum key exchange russh has,
  first and never behind a switch (AUTH-10), `mlkem768x25519-sha256`,
  `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `mlkem768nistp256-sha256`,
  `mlkem1024nistp384-sha384`; then the classical ones, unchanged. `is_post_quantum` is the one
  place that says whether a name is post-quantum. `tests/key_exchange.rs`: testing/docker's
  target agrees ML-KEM, its sntrup-only listener sntrup761 and its classical-only listener
  `curve25519-sha256`; the names OpenSSH lacks (the NIST hybrids, sntrup's older name) against
  a russh server of the test's own that offers only that one.
- Each direction's cipher is agreed on its own (russh 0.66): `Algorithms::cipher` is what this
  app sends, `server_cipher` what the server sends, and `legacy()` names a legacy one in
  either. So is each direction's MAC (`mac`, `server_mac`), but a cipher that authenticates
  itself (AES-GCM, ChaCha20-Poly1305) uses none, whatever name is there: look at the cipher
  before showing it. The `Negotiated` event of the connection log gives them for each hop as it
  logs in, before the route is open and even if it then fails.
- Only `direct-tcpip` is asked of a hop that is not the last, never a shell.
- **A first hop reached at another address** (`connect_at`): its route says who the hop is, and
  `first_hop_at` only where to connect, for a caller whose own program already leads there (a
  tunnel's local end, such as `127.0.0.1:50122`). The key is looked up, asked about, learned and
  refused under the hop's own host and port, **never under the address**: a key pinned for the
  address does not make the hop known, and an address that changes each time asks nothing again.
  Errors, `HostInfo` and `RouteStage` name the hop; the connection log says both. In `route.rs`,
  `hop_spec` is the identity and `reached` is the address, which goes to whatever leads there: a
  TCP connection, the proxy, a command's `%h` and `%p`, the knock. The hops after the first do
  not change. It gives a `Connection`; a route with only a proxy has no hop to name.
  `tests/first_hop_address.rs` tries to pass one for the other.
- `open_stream_logged` is `open_stream` telling the connection log, as `connect_logged` does
  (SSH-156).
- Every hop's key is checked, not only the server's. A changed key is
  `TransportError::HostKeyChanged` with the file and line of the old one; there is no path
  that accepts it. Known hosts: the team folders' reviewed files first (a key any of them
  pins differently blocks), then the user's and the app's own. A team's file is
  `KnownHosts::team_files` as its text (`TeamFile`), given by the caller as the person
  trusted it: the transport never reads a team's file from disk.
- The known hosts page (`src/known_hosts_page.rs`, SSH-132): `KnownHosts::listing` reads every
  file line by line (`read_lines`: its number, kind, hosts or "hashed", type and fingerprint);
  `forget_line` removes one line of the app's own file only if it still says what the page
  showed, keeping every other byte, written beside it and renamed over it; `trust_authority`
  appends one `@cert-authority` line. Both refuse when the app's file is the person's own, and
  take no path: nothing can name another file. Every write of the app's file, `learn`
  included, holds one lock (`writing`, not re-entrant: `append_pin` is for a caller that has
  it), so a key learned during a removal is not lost.
- A key marked `@revoked` for the host in **any** of those files is
  `TransportError::HostKeyRevoked` (file and line), whatever the others trust: every file is
  read before any decides. A host certificate is trusted when an authority a file trusts for
  the host (`@cert-authority`) signed it and it is valid for the host now; one from another
  authority counts as the plain key in it. Certificates are asked for only when some file
  trusts an authority for the host. Only the app's own file is written, by our code.
- Everything that needs a person goes through `Interaction`. `NonInteractive` answers no.
- A password asked for (`ask_password`) may be remembered: only when `password_kept(hop)`
  says the interaction keeps that hop's, the person asked, and the server **accepted** it
  (`remember_password`, SSH-34). A wrong one is never handed back to be kept.
- A password typed for another connection of the same hop (ADR-025): `with_password` asks
  `Interaction::typed_password(&PasswordHop)` before the person, tells
  `typed_password_accepted` what the server accepted (typed now or kept) and
  `forget_typed_password` when it refused the kept one, and then asks the person once. A route's
  own password (`HopSpec::password`) and keyboard-interactive answers never reach those
  methods. Every wrapper forwards them (`Timed`); their defaults keep nothing.
- `Connection::when_ended` is `ended` with no handle in the future: whoever waits on it does
  not hold the connection open. `Connection::state_changes` is the state's receiver, for whoever
  must ask more than once without holding the connection (the core's SFTP sessions, to tell a
  lost connection from a closed channel).
- A key's passphrase is asked at most three times per key file (after a remembered one that
  no longer works, if any); a key is encrypted when `russh` says so, or when its header does
  (PuTTY's `Encryption`, PKCS#8's `BEGIN ENCRYPTED PRIVATE KEY`). A PEM cipher `russh` cannot
  read is an error that says how to rewrite the key, never a question. A rejected
  authentication names each key file it tried.
- With an agent and an `identity_file`, only that key is offered: offering them all hits a
  server's `MaxAuthTries`. If that key's public key cannot be read (no `.pub`, and a key file
  that does not hold it unencrypted), no agent key is offered, never all of them. Agents: on
  Unix `$SSH_AUTH_SOCK`; on Windows the OpenSSH agent's pipe, then Pageant.
- A `ConnectionState` only moves forward. Nothing is reopened or re-run.
- Input to a command that may end before reading it all (an upload) goes through
  `SessionChannel::send`, never `write` (SSH-228). russh's `data()` waits for room in the
  channel's window, and a channel whose command has ended never gives any (0.66: `ChannelTx`
  waits on the window's notification, which a close does not send), so a write larger than the
  window to a command that stopped reading waited forever. `send` races the write with the
  channel's own messages and returns `Sent::FarEnded` on an exit status, a signal or the close,
  keeping what arrived for `next`. Tested in `tests/connection.rs`: 8 MiB to
  `head -c 100 > /dev/null`, and the same to `wc -c`.
- **A signal to a running command** (`Signal`: `INT`, `TERM` or `KILL`):
  `SessionChannel::signal`, or `ProgramEnd::signal` once the channel is a stream. It reaches the
  command of that channel and no other. SSH answers nothing to it, so `Ok` is "sent": what tells
  that the command ended is its end (`ChannelEvent::ExitSignal` or `ExitStatus`,
  `ProgramEnd::exit_status`), under a limit of the caller's. OpenSSH delivers signals since 7.9;
  a server that does not says nothing. For a command that ended it does nothing. It needs no room
  in the input's window, but **somebody must go on reading the output**: while a channel's output
  is full and unread, russh sends nothing on that connection, a signal included. Send it once
  `exec` answered: before, there is no command to get it. `tests/signals.rs` has a server that
  hands over what it is sent; `tests/connection.rs` tries it on real programs.
- A `SessionChannel` closes on the server however it ends: `close`, or dropped (its close is
  sent from a task). A `Connection` is a handle: the route closes on `close`, or when every
  handle **and every channel or stream opened on it** is dropped; a channel keeps its
  connection alive. A session channel the server refuses is `SessionRefused`, never a failure
  of the connection, and says how many were open (`Connection::sessions_open()`). The
  transport never opens a second connection: the core asks first through
  `Interaction::confirm_another_connection`, whose default (and `NonInteractive`) is no, and
  every wrapper of an `Interaction` forwards it (ADR-021).
- **Open a session channel only through `Connection::open_session`** (SSH-335). russh sends the
  opening and waits with no limit, and when that wait is dropped it leaves the channel the server
  confirms later open there. `Route::answer`, a task of its own, always takes the answer and
  makes it a `SessionChannel`, which closes when nobody receives it; the caller waits
  `connect_timeout` and gets `Timeout`. The task holds the last hop's session but not the
  `Route`: it ends when the route does, so an unanswered opening does not keep a dropped
  connection up.
- **Whatever else asks the server for something goes through `Route::answer` too** (SSH-337),
  giving a value that hands it back when dropped: `direct-tcpip` channels (a `ByteStream`) and
  remote forwards (a `RemoteForward`: russh drops a late success, and the server would go on
  listening). A forward's channel has no limit, as OpenSSH's has none (its `ConnectTimeout` is
  for the connection alone); a Telnet stream and `probe` do (`Route::stream_within`). What a
  `SessionChannel` asks is answered in order and carries no name, so at the limit the channel is
  closed: a late answer would be taken for the next request's. `exec` has no limit there: its
  callers put one around it, or use `exec_answered`, which has it (SSH-341). A remote forward
  whose cancel is not answered in time stays in the route, closed: the server may be listening
  still, and what it announces is refused, not handed to the port's other forward
  (`tests/remote_forwards.rs`). `tests/unanswered.rs` has a server that answers when the test
  says.
- The `legacy_algorithms` switch (ADR-019) offers the route's **last hop alone** the legacy
  key exchanges and ciphers (`route.rs`, `LEGACY_KEX`, `LEGACY_CIPHERS`), after every modern
  one; a jump server never gets them. All seven work on `ring` (SSH-130, ADR-019's evidence;
  `3des-cbc` needs russh's `cipher-3des` feature, `des` before 0.66). A handshake with
  nothing in common names both sides' lists and, when the server offers what the switch adds,
  says so.
  `Connection::algorithms()` is what the last key exchange agreed (a rekey updates it).
- Which key exchanges are post-quantum is said in one place (AUTH-10): `POST_QUANTUM_KEX`
  and `is_post_quantum` in `route.rs`, read through `Algorithms::post_quantum_key_exchange`.
  It lists every hybrid name OpenSSH or russh knows, though `KEX_ORDER` offers only
  `mlkem768x25519-sha256` today; a new one offered is added to both. Each hop is a
  connection of its own: `Connection::hop_algorithms()` gives what every hop agreed, first
  hop first, and the connection log's line for a key exchange says whether it is
  post-quantum. It is about the key exchange only; the host key and the login are
  `Connection::hop_keys()` (below).
- **What each hop's keys prove** (AUTH-10, ADR-029, SSH-221): `Connection::hop_keys()` gives,
  per hop, a `HopKeys { host_key: HostKeyProof, login: Login }`. `hostkeys::verify` returns
  the `HostKeyProof` of an accepted key (`proof`, from every file read for the host): a
  certificate counts only when an authority trusted for the host signed it (else it is said
  as its plain key), it is post-quantum only when its key and its authority's are hybrid, and
  any classical `@cert-authority` for the host in any file read makes a hybrid key
  `ClassicalAuthorityTrusted`: conservative, since that authority could vouch for any key.
  The handler keeps the last proof (a rekey checks the key again). `auth::authenticate`
  returns the `Login`: each step the server took (`partial_success` included) is kept, and
  `Login::of_steps` says the first classical key, else the last key, else the last step.
  `tests/hop_keys.rs` runs a russh server of its own with a hybrid host key for the person's
  hybrid key and certificates (testing/docker takes no hybrid user key yet), and the hybrid
  server for host keys and certificates.
- **Post-quantum hybrid host keys** (ADR-029, SSH-218): russh's `key-mldsa` is on, and
  `hostkeys::is_hybrid` (`ssh-mldsa44-ed25519` alone) and `hostkeys::reads` (every type but
  `ssh-mldsa87-p384`, in no OpenSSH release yet) say which types count. What a hop asks is
  `route::host_key_order`:
  - **the deciding file pins a hybrid key** (`HostKeyTypes::hybrid`, its first hybrid line):
    that type alone, and its `-cert` form when a file trusts an authority. A server without
    it finds no type in common, which is `TransportError::HybridHostKeyMissing` (the hybrid
    line's file and line, blocking like a changed key, `FailureKind::HybridHostKeyMissing` in
    the core). `check_contents` refuses a non-hybrid key (`HostFile::HybridMissing`) from a
    file that pins a hybrid one even when a classical line there pins it, or a classical
    authority signed its certificate: the negotiation is not the only barrier. The pin may
    be OpenSSH's, in the user's file;
  - **a known classical host**: the classical types, pinned first, exactly as before;
  - **a new host** (nothing pinned): the hybrid type first, the classical ones after
    (SSH-283), so it is confirmed with its hybrid key and pinned by it. `learn` writes the same
    three fields as for any key, `host key-type key`: SpelaionDB reads the app's file, hybrid
    lines since its 0.21.0 (ADR-029 point 2), so add nothing to that line. russh asks for
    certificates ahead of every plain key, so a host known only by its `@cert-authority` still
    shows a classical certificate before a plain hybrid key it gained. A connection with nobody
    to ask (an agent's) stores nothing. A known classical host does not gain a hybrid key here:
    that is SSH-219.
  `HostInfo::post_quantum` tells the first-use question to say "post-quantum hybrid".
  `tests/hybrid_host_keys.rs` runs against testing/docker's `hybrid` server (OpenSSH 10.6).
- **A known host gains a hybrid key only by proving it** (ADR-029, SSH-219,
  `src/gained_host_key.rs`). `HopHandler::openssh_ext_host_keys_announced` passes the first
  hybrid key announced to a task of the hop's (`gained_host_key::ask`), started once the hop
  has logged in and ended with the route; awaiting the proof in the handler would wait for
  itself. The task asks for that key alone, once: russh answers `Ok` to an empty list without
  asking the server, and one bad signature fails a whole list. Only it makes a
  `ProvenHostKey` (no public constructor), which `Connection::proven_host_keys()` gives and
  whose `add()`, the person's click, is the only way to the app's file.
  - `hostkeys::place_to_gain` says whether a host may gain the key and where, from the files
    read at that moment: before the proof is asked, after it, and again in `add()` under the
    lock every write of the file holds. The deciding file must pin the very key the connection
    was accepted with (an authority's certificate alone is not enough), no file may pin a
    hybrid key already or revoke either key. The person's own file deciding offers nothing.
  - Nobody to offer it to (`Interaction::gains_host_keys`, no by default: an agent's, the
    MCP server's, the command line's), and the server is not even asked. **Forward that method in
    every wrapper of an `Interaction`** (`Timed`, the core's `KeychainInteraction` and
    `ServingTyped`), or the person is never offered one.
  - russh calls `check_server_key` in the first key exchange only, so the connection that
    gained the key goes on through its later ones, which still show the classical key.
  - An announcement before the login ends the connection: russh takes no global request then.
  - A byte stream's route (Telnet, `open_stream`) proves keys too, and nothing shows them.
  - `tests/gained_host_keys.rs` has an SSH server of its own (`Liar`: curve25519, AES-GCM, any
    login), since russh's server cannot answer `hostkeys-prove`: each forged, replayed or
    missing proof leaves the files as they were. The honest way runs against OpenSSH 10.6.
- **A `known_hosts` line of a key type this build does not read** (SSH-240): `ssh-mldsa87-p384`
  today, or a future type. `Entry::of_unread_type` tells such a line, written well, from a
  broken one: the type it names is none this build reads, and its key decodes to that name
  followed by SSH strings that end with it. As a pin it pins the host and never trusts the
  key presented, so beside the pinned classical key the host connects, and alone it is a
  changed key. As `@revoked` or `@cert-authority` it checks nothing. Every other line that
  does not parse still refuses. Before SSH-218 it is how OpenSSH 10.6's `ssh-mldsa44-ed25519`
  lines were read; they are read as keys now (ssh-key's fixture
  `tests/fixtures/openssh/mldsa44_ed25519_1.pub`).
- A hop's command never runs through a shell (SSH-30): `command_words` splits it,
  `substitute` puts `%h`/`%p` into each argument on its own, a host beginning with `-` is
  refused, and `HopProcess` kills it with everything it started (process group / job object).
  On Windows it starts suspended and runs once it is in its job, or a process it started at once
  would outlive the route. Nothing is stopped by an id that may be another program's.
- The connection log (`src/log.rs`, `connect_logged`) is told from the transport's own
  decisions, never packets: no type of it has a field that could hold a secret, and a key is
  its path and public fingerprint. A new event is a new variant there, and a test that tries
  to get a secret into it.
- A knock waits for no answer and its failure is not an error; the connection after it says
  what happened. Knocks go only from this machine to an address it connects to itself.
- No message of `TransportError` holds a secret. Hops are counted from 1 in messages and from
  0 in fields.

## What phase 0 found (ADR-003's evidence)
- A shell with a PTY, SFTP and a forward share one connection through two hops, all busy at
  once. One more channel on a live connection takes 2 to 6 ms.
- **A dropped `russh` `Channel` is not closed**; only a `ChannelStream` closes on drop. An
  unclosed channel keeps its session on the server. Close explicitly, or wrap it so drop does.
- **OpenSSH's `MaxSessions`** (10 by default, some servers 1) counts shells, SFTP and
  commands of a connection together. One more is refused as
  `ChannelOpenFailure(ConnectFailed)` and the connection stays usable; `direct-tcpip`
  channels are not counted. Report it as its own error (`SessionRefused`). What to do then
  is ADR-021: the core asks the person before a second connection of the same route. The
  transport never opens one on its own, and `NonInteractive` answers no.
- **A session channel's first output took about 45 ms** through a hop, and so did the first
  channel right after authenticating: Nagle's algorithm on a server's socket waiting for a
  delayed ACK, which nothing of ours carried (SSH-110, ADR-003's evidence). What carries it:
  `SessionChannel::nudge`, the terminal's size again (`window-change`, no reply) after a
  shell's or command's reply through a jump server, and a keepalive in
  `HopHandler::openssh_ext_host_keys_announced`. Keep both. **Never send a keepalive with
  `want_reply = false`**: `russh` 0.65.4 queues it as awaiting a reply, and the next real
  global reply (a remote forward's) is then taken for it and ends the connection. Through jump
  servers the first channel still takes about 45 ms. `tests/first_output.rs` measures it with
  `SPELAION_TEST_TIMING=1`.
- A key with a passphrase loaded without one fails as `KeyIsEncrypted`, with a wrong one as
  `SshKey(Crypto)`: that is how to know to ask, and to ask again.
- **Do not rely on `russh`'s `known_hosts` helpers** (read in 0.65.4 for ADR-011's
  experiment, which used them). `check_known_hosts_path` does not count comment lines in the
  line it reports with `KeyChanged`, so "the file and line of the old key" can be wrong; it
  ignores `@revoked` and `@cert-authority` lines (a revoked key looks unknown, not refused);
  it splits fields on single spaces. `learn_known_hosts_path` begins a new file with an empty
  line. The transport needs its own parser (SpelaionDB's, if what SSH-107 brings has one),
  with a test for each of these. **Done** (SSH-117): SpelaionDB's parser came with SSH-107;
  SSH-117 added what it lacked (`@revoked` across files, host certificates, its own writer)
  and the tests.
- **About one P-256 key in 512 did not load in `ssh-key` 0.7.0-rc.12** (SSH-162): OpenSSH
  writes the private scalar as the shortest `mpint`, 31 bytes or fewer for those keys, and
  `ssh-key` refuses any P-256 scalar under 32 bytes (`SshKey: length invalid`; `MIN_SIZE` in
  its `private/ecdsa.rs`). A reader of our own (`src/short_key.rs`) read them until `ssh-key`
  0.7.0-rc.13 (russh 0.66) did; it is gone (SSH-203). Every read of a private key still goes
  through `auth::decode_key`, and `a_p256_key_with_a_short_scalar_loads` keeps checking the
  case with and without a passphrase.

## Tests
Against the containers of `testing/docker` (its README has the servers, ports, users and
keys): a target behind two bastions, the same target directly and without SFTP, a SOCKS5 and
an HTTP proxy, and a Telnet server. Addresses come from environment variables, read through
the `spelaion-testing` dev-dependency; without them the tests say they were skipped, and
skipped is not tested. Its `known_hosts` pins every server's host key, for the host-key tests. Every security rule above has a test that tries to
get around it: a changed key, an unknown key refused, a hop that fails in each position.
Agents on Windows (OpenSSH's and Pageant) are tried by hand; say which were.
`tests/chains.rs` is the chain itself (ROUTE-1, ROUTE-5, AUTH-3): each hop with its own
method, four hops, and a failure at each hop in turn named by that hop.
`tests/agent.rs` runs with `SPELAION_TEST_SSH_AGENT` (any value on Unix, where CI's servers job
starts an `ssh-agent`; `openssh` or `pageant` on Windows) and puts its own keys into that agent.
It also loads a key file with a passphrase through `add_key_file` (SSH-135) and checks the agent
lists it by the fingerprint `key_file` gives.

`src/keygen.rs` (SSH-136, SSH-265, AUTH-9): `generate` makes a `NewKey` — a `KeyKind`
(Ed25519; ECDSA on `KeyCurve` P-256/P-384/P-521; RSA of `RSA_SIZES` only, 2048/3072/4096, so
nothing under 2048 and no DSA; `MlDsa44Ed25519`, the post-quantum hybrid key of ADR-029,
SSH-220), a comment (`default_comment` proposes `user@host`), the
`KeyFormats` to write (OpenSSH at the path, PuTTY v3 at `<path>.ppk`, `<path>.pub`,
`<path>.rfc4716.pub`) and their KDF settings (`OpensshKdf` bcrypt rounds, 16 by default;
`PpkKdf` Argon2id memory/passes/parallelism, PuTTY's defaults, passes `None` timed to 100 ms as
`puttygen` does). It checks first that none of the files exists, writes each new
(`create_new`), reads each back (the key, its comment, its passphrase) and, if one fails,
removes it and the files this call wrote before. `load_key` reads OpenSSH, PuTTY, PEM or PKCS#8 into a
`LoadedKey` (`KeyDescription`: `KeyType` "Ed25519"/"ECDSA P-384"/"RSA 3072", SHA-256 and
`MD5:` fingerprints, randomart titled as `ssh-keygen` titles it, cut as it cuts it to 16
characters (`[MLDSA44-ED25519`), public line, comment).
A hybrid key (`is_hybrid_key`, `KeyType::is_hybrid`) is never written as PuTTY's: `generate`
with `.ppk` and `save_as_ppk` refuse it first (`KeyFileError::NotForPutty`), since PuTTY has no
such key. `agents::add_key_file` never sends one to Pageant (`AgentKind::holds_hybrid_keys`,
`AgentError::CannotHoldHybrid`), checked on the file's public part before Pageant is reached or
a passphrase asked, and on the key once loaded; an OpenSSH agent answers for itself.
`KeyFile::Read::hybrid` tells the keys page. `auth::DEFAULT_KEYS` ends with
`id_mldsa44_ed25519`, as OpenSSH 10.6 tries it. `tests/fixtures/mldsa44_ed25519` is a public
key OpenSSH 10.6 made with what its `ssh-keygen -lv` prints, which the description must match;
`ssh-keygen -y` checks a hybrid file only where it is 10.6 or later (SKIPPED otherwise: CI's is
older), and the core's `tests/hybrid_user_key.rs` logs in with one.
`change_passphrase` and `change_comment` keep the file's format and settings (a `.pub` beside
it holding the same key gets the new comment); `save_as_openssh` and `save_as_ppk` convert into
a new file, encrypted only if the source was; `save_public_key` writes a public line as
OpenSSH or RFC 4716. A file changed in place is written beside (`.spelaion-new`), read back,
then renamed over it; nothing is deleted but that new file when a step fails (the key is
read-only or open in another program), since it is a private key too; a private file is `0600` on
Unix. Keys come from
`russh::keys::key::safe_rng()`. A passphrase is a `Secret` everywhere: errors carry paths,
never it (a test checks every error's `Display` and `Debug`).
`src/ppk.rs` writes PuTTY's v3 format by its spec: Argon2id over the passphrase gives the
AES-256-CBC key, IV and HMAC-SHA-256 key; the private blob is padded with random bytes; the MAC
covers algorithm, encryption, comment, public and private blobs (an empty key without a
passphrase). Reading `.ppk` stays ssh-key's. `src/rfc4716.rs` writes and parses RFC 4716 public
keys (`Comment:` quoted and continued past 72 bytes, base64 at 70 columns).
The tests make every type and size with and without a passphrase in every format and read each
back; `ssh-keygen -y` checks every OpenSSH file when it is on the `PATH` (it says SKIPPED when
not), and `puttygen` every `.ppk` (Linux's `putty-tools`, installed by CI; skipped on Windows,
where `puttygen` is PuTTY's window). The dev profile builds rsa, crypto-bigint, crypto-primes,
argon2, blake2, bcrypt-pbkdf and blowfish optimized, or RSA 4096 and Argon2 take minutes.

Remote forwards (SSH-67): `Connection::forward_remote` sends `tcpip-forward` to the last hop
and adds it to the route's `Forwards` (`forwards.rs`) by address and port, since two may share
the port; `HopHandler` accepts a `forwarded-tcpip` channel only for one of them (others are
refused) and hands its stream over. A server that names the address in another way than it was
asked still reaches the port's only forward. Dropping the `RemoteForward` cancels it on the
server; until that is confirmed its late connections are refused, never another forward's.

A session's options (SSH-71): `SessionChannel::set_env` and `forward_agent` answer `false` when
the server refuses, never an error. `forward_agent` first sets the route's `AgentForwarding`
flag, then asks; `HopHandler::server_channel_open_agent_forward` accepts an
`auth-agent@openssh.com` channel only when `accepts_server_channel(last_hop, asked)`, and joins
it to the system's agent (`agents::local_agent_stream`: `$SSH_AUTH_SOCK`, else the OpenSSH
pipe, then Pageant) with `copy_bidirectional`. The same rule now guards `forwarded-tcpip`
channels: a jump server never gets one, whatever port it names. Once a session asked, every
session of that connection shares the forwarded agent, as with OpenSSH's multiplexing.

X11 (SSH-72, `src/x11.rs`): `X11Display::parse` reads `DISPLAY`. On Windows, `:n` is TCP
`127.0.0.1:6000+n` (VcXsrv, Xming); elsewhere it is `/tmp/.X11-unix/Xn`, or macOS's
`/path:n`. `SessionChannel::request_x11` takes the route's `X11Forwarding`, one per
connection so earlier sessions' cookies stay valid: 16 random bytes from `ring` as the
made-up cookie, and the display's own from `$XAUTHORITY` or `~/.Xauthority`, kept as a
`Secret`. `HopHandler::server_channel_open_x11` follows `accepts_server_channel`, and
`X11Forwarding::serve` reads the X11 setup packet (at most 1 KiB of authentication). It drops
the channel unless the cookie is the made-up one, exactly, and writes the setup to the display
with the real cookie or none (`rewrite_setup`, unit-tested in both byte orders).

`src/agents.rs` (SSH-135, AUTH-9): the keys page's agents. `agent_state` asks each agent of the
system (`AgentKind::on_this_system`) for its keys, as algorithm, public fingerprint and comment;
`key_file` reads a key file's public part as authentication does (`.pub`, the OpenSSH or PuTTY
key's own public lines, or the key when it has no passphrase); `add_key_file` loads a key into
an agent, reaching the agent before it asks for the passphrase (`load_key_with`, the same loader
as a login). Nothing starts or installs an agent.

`tests/connection.rs` writes each test's own `known_hosts` from `keys/hostkeys/<server>/`
under the address it reaches the server by, so it does not depend on the published ports. To
see whether the server still holds a connection's session, a command on it prints `$PPID` (the
connection's `sshd-session` process) and a second connection looks for it in `/proc`; to see
that a channel was closed on the server, fill the target's `MaxSessions` (10) and watch one
come back.

**OpenSSH 9.8+ penalises a source that drops connections before authenticating**
(`PerSourcePenalties`, `noauth`, 1 s each; past 15 s accrued it refuses that address for a
while, and the client sees `Disconnected` during the handshake). Every refused or changed host
key, and every banner check, is such a connection, and all of the host's tests share one
source address. testing/docker's servers turn it off (`PerSourcePenalties no`), so the tests
can run back to back against the same containers; a server of the product's users keeps it,
and `Disconnected` before authentication can be that.
