# spelaion-transport

A route in (an optional SOCKS or HTTP proxy, then SSH hops, each with its own user,
authentication and host key), an authenticated SSH connection to its last hop, or a byte stream
to a target behind it, out. It depends on no product. How to work in it is in
[`docs/transport.md`](../../docs/transport.md).

It came whole from SpelaionSSH, at the commit the repository's README names. What follows is its
history until then: "ours" is SpelaionSSH's, and an `ADR-n` or `SSH-n` with no product's name is
SpelaionSSH's too.

## What is ours alone

Not from SpelaionDB, so not in the table below: nothing to take back there.

- **`src/connection.rs`** (SSH-14): the contract's `connect` and `Connection` on top of
  `Route`, `SessionChannel` and `ChannelEvent`. A session channel is closed on the server when
  it is dropped, and one the server refuses (`MaxSessions`) is `TransportError::SessionRefused`,
  also new. `ByteStream` can keep its connection alive (`route.rs`), and `Route` lends
  `connection.rs` its last session. SSH-146 (ADR-021): `Connection::sessions_open()` counts
  the session channels open (a channel until it is closed, by either side, or dropped; a
  stream made from one until it is dropped), `SessionRefused` carries that count (`open`),
  `Connection::another_connection(limit)` gives the `AnotherConnection` to ask about, and
  `Interaction::confirm_another_connection` (default no; `route.rs`'s `Timed` forwards it) is
  how the core asks before it opens a second connection. The transport never opens one.
- **The `legacy_algorithms` switch** (SSH-130, ADR-019): `RouteSpec::legacy_algorithms`,
  `Algorithms` and `Connection::algorithms()` (`lib.rs`, `connection.rs`); in `route.rs` the
  legacy lists, `preferred`'s switch for the last hop alone, `HopHandler::kex_done` (what was
  agreed) and `handshake_failed` (nothing in common: both sides' lists, and when the switch
  would help). Russh's `cipher-3des` feature (`des` before 0.66) for `3des-cbc`.
  **`tests/legacy.rs`**: testing/docker's legacy-only listeners. The message for nothing in
  common changed for every hop: a fix to take to SpelaionDB's copy too, where russh's own
  words were shown.
- **Every post-quantum key exchange, on russh 0.66** (SSH-190, AUTH-10): `KEX_ORDER` offers
  `mlkem768x25519-sha256`, both sntrup761 names and the two NIST hybrids first, then the
  classical ones as SpelaionDB's ADR-097 left them; `Cargo.toml` names each russh feature the
  orders need. What 0.66 changed in the API, for SpelaionDB's copy when it updates: each
  direction's cipher is agreed on its own (`Algorithms::server_cipher`, `kex_done`), and a
  certificate is offered with the RSA hash the server announces (`auth.rs`).
  **`tests/key_exchange.rs`**: which exchange each kind of server agrees.
- **The connection log** (SSH-124, TERM-12): `src/log.rs` (`LogEvent` and the types it is
  made of, its one-line `Display`), `connect_logged` (`connection.rs`), and where the events
  are told: `route.rs` (each hop reached, the key exchange in `kex_done`, the hop up or failed),
  `hostkeys.rs` (`verify`'s verdict with the file and line that trusted or blocked the key),
  `auth.rs` (each method tried and how it ended, with what the server offers), `connection.rs`
  (channels opened). **`tests/connection_log.rs`**: a failed login through two hops, and a
  password, a passphrase and a keyboard-interactive answer (against a russh server of the
  test's own) kept out of the log and its file.
- **Certificates and keyboard-interactive** (SSH-31): `HopSpec::certificate` (the server
  file's `certificate`), offered with the key in `auth.rs`'s `certificate_for` before the plain
  key, else `<key>-cert.pub` beside the key as before; a named certificate that cannot be read
  or is another key's is an error with its file. **`tests/kbdint_certificates.rs`**: a key in
  no `authorized_keys` logging in with its certificate beside it and named (testing/docker's
  `user_ca`), and a two-question keyboard-interactive exchange against a russh server of the
  test's own.
- **SOCKS4 and SOCKS4a** (SSH-126, ROUTE-8): `ProxyKind::Socks4` and `proxy.rs`'s `socks4`
  (an IPv4 address as SOCKS4, a name as SOCKS4a; a user id, never a password, so nothing is
  asked and a password given is refused). An IPv6 address, and a name or user id over 255
  bytes, are refused before anything is sent, as SpelaionDB's copy does. **`tests/socks4.rs`**:
  testing/docker's SOCKS4 proxy alone, to a name and to an address, and before one hop and two.
- **A typed password for the hop's other connections** (SSH-186, ADR-025): `PasswordHop` and
  `Interaction::typed_password`, `typed_password_accepted` and `forget_typed_password`
  (`lib.rs`, default none and nothing kept; `route.rs`'s `Timed` forwards them), and
  `auth.rs`'s `with_password`, which tries a kept one before asking and asks once after it is
  refused. `Connection::when_ended` (`connection.rs`). The core keeps and serves the password.
- **What SpelaionDB's tunnel needs** (SDB-784, its ADR-119): `connect_at` (`connection.rs`), the
  first hop reached at an address that is not its own and checked under its name (theirs is the
  SSM session's local end, which only an SSM route could give); `Signal`, `SessionChannel::signal`
  and `ProgramEnd::signal` (theirs is `RemoteSignals::interrupt`); and `Algorithms::server_mac`.
  **`tests/first_hop_address.rs`** and **`tests/signals.rs`**, with servers of their own.
- **No MAC where none is used** (SSH-413): `mac_used` (`route.rs`), from SpelaionDB's
  `authenticates_itself`. `Algorithms::mac` and `server_mac` are `None` where that direction's
  cipher authenticates itself, as `PacketMac::InCipher` says there, and the connection log says
  nothing of a MAC for it. **`tests/key_exchange.rs`**: each cipher, with a server of its own.
- **`src/knock.rs`** (SSH-121): port knocking, `RouteSpec::knock` (a field SpelaionDB's
  `TunnelSpec` does not have) and `knock`, called by `Route::connect_observed` through
  `knock_first_hop` before the first hop is connected to. **`tests/knock.rs`**: the order and
  pauses against local listeners, the routes refused, and testing/docker's knock host.
- **`tests/agent.rs`** (SSH-16): with the agent the transport reaches (Unix: `$SSH_AUTH_SOCK`,
  CI starts one; Windows: the OpenSSH agent or Pageant, by hand), seven refused keys put into
  it before the right one: the named key alone is offered and logs in, from its `.pub` or
  from the key file; a named key the agent lacks, or whose public key cannot be read, offers
  nothing and says so; with no key named the agent's keys are offered. The test adds and
  removes its keys through the agent protocol.
- **`tests/auth.rs`** (SSH-15): every key format against testing/docker's target (OpenSSH
  Ed25519, RSA, ECDSA and encrypted; PKCS#1 encrypted, SEC1, PKCS#8 encrypted and not; PuTTY v2
  and v3), a wrong passphrase asked three times, a wrong password stored or asked, nobody to
  ask, and a refused key named in the error; no error holds a secret.
- **`tests/chains.rs`** (SSH-28): host → bastion1 → bastion2 → target with a key, a key with a
  passphrase and the password (and the agent, where one is set up), one per hop, a command run
  on the target; four hops, to target-nosftp; and a refused user and an unreachable hop at each
  hop in turn, each named by its number and host.
- **`tests/proxies.rs`** (SSH-29): each of testing/docker's four proxies (SOCKS5 and HTTP, with
  a password and without), alone to the target, as the way to the target, and before two hops;
  a missing password asked once, refused with nobody to ask, and a proxy that wants
  credentials refusing a route without them, saying so.
- **`tests/connection.rs`**: the host keys of a direct connection (known, new and accepted,
  new and refused, changed, and the ways around a changed key; revoked, and host certificates
  against testing/docker's target, SSH-117), channels, `MaxSessions`, and closing or dropping
  a connection, checked on the server.

## Where the code came from

Both projects are Apache-2.0. The code was copied from SpelaionDB:

- **Repository** `spelaion-dev/spelaiondb`, branch `dev`, **commit
  `8b0c3d4287b32f0a75d62278f5a6c50ec0762af1`** (2026-12-02), folder `crates/spelaion-ssh`. The
  last change to that folder there is `6bca240474bb7b2cb6f6a19db79def68be9d91e4` (SpelaionDB's
  ADR-097: what a hop offers its server).
- The public types in `src/lib.rs` came first, from commit `ae1858964253bebd10ad850754a3e323868db78e`
  (SSH-114); that file did not change there between the two commits. `src/lib.rs` says how
  they were renamed.

Until SpelaionDB decides whether to depend on this crate, there are two copies of this code
(ADR-003): **a fix found in one must be taken to the other.** The table below says which file
of ours each of theirs became, so a diff between the two finds the place.

| SpelaionDB, `crates/spelaion-ssh/` | Here, `crates/spelaion-transport/` |
|---|---|
| `src/lib.rs` | `src/lib.rs` (types only, from SSH-114) |
| `src/auth.rs` | `src/auth.rs` |
| `src/hostkeys.rs` | `src/hostkeys.rs` |
| `src/proxy.rs` | `src/proxy.rs` |
| `src/tunnel.rs` | `src/route.rs` |
| `tests/tunnel.rs` | `tests/route.rs` |
| `tests/fixtures/ppk/*` | `tests/fixtures/ppk/*`, byte for byte |
| `spelaion-driver-api/src/secret.rs` | `spelaion-secret`'s `src/lib.rs` (from SSH-114) |

## What was left out

- **The local-port tunnel**: `Tunnel::open`, `forward`, `forward_on`, `local_addr`, `LocalPort`,
  the listener and the task that copied each local connection to a channel. What each of those
  connections got is now handed to the caller: `Route::stream` (below).
- **AWS SSM** (`src/ssm.rs`, `SsmSpec`, `SsmFailure`, the SSM parts of `tunnel.rs`, its stand-in
  AWS CLI `tests/support/fake_aws.rs`, `tests/ssm.rs`, and its `rustix` and `win32job`
  dependencies).
- **Kubernetes**: nothing of it was in this crate besides a mention in a comment.
- **The dependency on the driver API** (`spelaion-driver-api`): `Secret` is `spelaion-secret`'s.
- **`Tunnel::exec`** with `RemoteExec` and `RemoteSignals`: a command on the last hop for
  SpelaionDB's SQLite over SSH. It is none of what SSH-107 brings (hops, proxies,
  authentication, host keys), and the contract's `Connection::open_session` (SSH-14) replaces
  it.
- The test dependencies on SpelaionDB's core, configuration and PostgreSQL driver.

## What was changed

Everywhere: `SshError` is `TransportError`, `TunnelSpec` `RouteSpec`, `TunnelOptions`
`ConnectOptions` and `TunnelStage` `RouteStage`, as in `src/lib.rs`. References to SpelaionDB's
ADRs read "SpelaionDB's ADR-n", since this repository's ADRs have other numbers; its issue
numbers (`SDB-n`) are kept as they are.

- **`src/route.rs`** (was `src/tunnel.rs`):
  - `Tunnel` is `Route`; `Tunnel::connect` and `connect_observed` keep their code, without the
    AWS SSM branches.
  - **Its state is the contract's `ConnectionState`** (up, down, closed) instead of
    `TunnelState` (opening, up, down, closed). A route being opened is up until a part of it is
    lost, and `connect` returns it only if it still is: that is what `TunnelState::open`
    checked. Its transitions (`lose`, `close`) are methods of `ConnectionState`, in one place.
    `TunnelState::Opening` could only be seen by the local-port forwards, which are gone.
  - `Loss` was an enum of a hop's loss and an SSM session's end; it is the hop's alone, a
    struct.
  - **`Route::stream(target)` is new**: a `direct-tcpip` channel of the last session, or a
    connection through the proxy alone, as a `ByteStream` (`AsyncRead + AsyncWrite`). It is the
    body of the old forward's per-connection task returned instead of copied to a socket. The
    channel's originator port is 0, as the channels between hops already used. A channel that
    the last hop cannot open is `TransportError::Target`.
  - `Route::probe` keeps its code without its SSM branch.
  - Messages say "route" where they said "tunnel"; their meaning is the same.
- **`src/lib.rs`**: declares the modules and exports `Route`, `ByteStream` and `KnownHosts`. The
  `Timeout` error formats its duration with `route::seconds`, as SpelaionDB's did (`1.5 s`);
  SSH-114's copy printed whole seconds only.
- **`src/hostkeys.rs`**: comments say "the app's own file" for SpelaionDB's, and "team
  folders" for its `.spelaion/known_hosts`. SSH-117 then changed its code; **these are fixes to
  take to SpelaionDB's copy**:
  - **A revoked key is refused whichever file revokes it.** Every file (the teams', the
    user's, the app's) is read before any decides, and a `@revoked` line for the host with the
    key presented is `TransportError::HostKeyRevoked { file, line }` (new), blocking like a
    changed key. Before, a revocation counted only in the file that decided: a team's pin, or
    a user's file that pinned the key, let a key the app's own file revoked through. A file
    that cannot be read now stops the connection even when an earlier file trusts the key
    (fail closed), where before it was never read.
  - **`@cert-authority` is honoured.** A host certificate signed by an authority a file
    trusts for the host is trusted, whatever that file pins; one from a trusted authority that
    is not valid (expired, not yet valid, not a host certificate, a signature that does not
    verify, critical options, or no principal that matches the host) blocks, naming the
    authority's line. A certificate no trusted authority signed counts as the key in it:
    pinned, changed or unknown, as a plain key (OpenSSH's rule); that plain key is what is
    learned. A certificate that names no host is refused (OpenSSH accepts it for every host).
    A revoked authority, or a revoked key inside a certificate, refuses the certificate.
    Before, an authority line made the host "refused, no supported host key is pinned", and
    certificates were checked as their plain key only.
  - **Host certificates are asked for** (`route.rs`, `Preferred::host_key_certificates`, in
    the order of the key types) only when some file trusts an authority for the host;
    otherwise no server is shown a request for one, as before. `pinned_algorithms` is
    `host_key_types`, which also says that.
  - A `@revoked` line for another key, or an authority line, no longer makes the host
    "named" with nothing pinned (which refused it): the host is unknown in that file, as in
    OpenSSH. A `@revoked` line that cannot be read (a broken hash, a key that does not parse)
    still refuses.
  - **The app's own file is written by our code**, not `russh`'s `learn_known_hosts_path`,
    which began a new file with an empty line: a new file begins with its line, a last line
    with no end gets one first, and the line is one append.
  - The tests the item asked for: comments, blank lines and Windows line endings before the
    old key (the line reported is the file's), tabs and repeated spaces in every field,
    `@revoked` by name, port, wildcard and hashed name, `@cert-authority` (valid, every way
    to be invalid, another authority), and hashed names.
- **`src/proxy.rs`**: imports and comments only. No code changed.
- **The hop's command** (`route.rs`, SSH-30, the owner's decision): SpelaionDB substituted
  `%h` and `%p` into the text and ran it as `sh -c` / `cmd /C`, so a host name became part of a
  shell line; and only the command was killed, not what it started. Now `command_words` splits
  it with no shell, `substitute` puts the host and port into each word on its own (a host that
  begins with `-` is refused), and `HopProcess` kills the command with everything it started
  (its own process group on Unix, `rustix`; a job object on Windows, `win32job`) when the route
  closes or is dropped. **A fix to take to SpelaionDB's copy.** `tests/hop_command.rs`: `ssh -W`
  as the hop, run directly and by a shell, leaving no process after close or drop, and host
  names that try to inject a command or an option.
- **`src/auth.rs`**: imports and comments when it came. SSH-15 then changed its code; **fixes
  to take to SpelaionDB's copy**:
  - **An encrypted PKCS#8 key asks for its passphrase.** `russh` reads one without a
    passphrase as a malformed key, not `KeyIsEncrypted`, so it used to fail with "reading …"
    and never ask; its `BEGIN ENCRYPTED PRIVATE KEY` header now says a passphrase is needed,
    as a PuTTY key's `Encryption` header already did.
  - **A PEM key encrypted with a cipher `russh` cannot read** (it reads AES-128-CBC only;
    `DES-EDE3-CBC`, `AES-256-CBC`… it takes for an unencrypted key that then does not parse)
    is not asked for a passphrase that could never work: the error names the cipher and says
    that `ssh-keygen -p -f <file>` rewrites it.
  - **`TransportError::Auth`'s `tried` names each key file** (`key <path>`), or says that none
    of the default ones exists, where it said `key`: a rejection says which key was refused.
  - Three wrong passphrases say `wrong passphrase for <file> (asked 3 times)`.
  - SSH-16, agents: **a named key whose public key cannot be read offers no agent key**,
    where it offered every key the agent held (the filter was `None`, so nothing was
    filtered): that spent the server's `MaxAuthTries` on keys it refuses, which is what
    naming a key prevents (AUTH-2). The public key is now also read from an OpenSSH key's own
    public part, which is stored unencrypted, so a key with a passphrase and no `.pub` is still
    told apart without asking.
  - **`tried` says what each agent did**: `agent (ssh-agent: SSH_AUTH_SOCK is not set)`,
    `agent (OpenSSH agent: none of its 3 keys is <file>; Pageant: not running)`,
    `agent (Pageant: 2 keys refused)`…, where it said `agent`. An agent that cannot list its
    keys says so instead of being skipped in silence.
- **`Secret`** (now in `spelaion-secret`): a test that it does not implement `Serialize` (serde
  is a dev-dependency for it only).
- **`tests/fixtures/ppk/.gitattributes`** keeps the `.ppk` files byte for byte: two of them
  have Windows line endings, which this repository's `* text=auto eol=lf` would rewrite.
  SpelaionDB has the same rule in its root `.gitattributes`.

### The tests

The unit tests in `src/` came as they were, with these changes in `src/route.rs`: the
`TunnelState` test is `ConnectionState`'s plus one for a route lost while it opened, and the
case where an SSM session's end gave way to a later hop's error is a first hop's loss.

`tests/route.rs` runs against `testing/docker` (its README has the variables), read through the
`spelaion-testing` dev-dependency, which depends on nothing. SpelaionDB's chain was host →
bastion1 → bastion2 → PostgreSQL, reached through a local port with its PostgreSQL driver;
ours is host → bastion1 → bastion2 → target, and a test reads what comes through a
`ByteStream`: an SSH server's greeting (`SSH-2.0`), or the targets' echo service. So:

- Every test that queried PostgreSQL reads the target's SSH greeting instead, through the same
  route. PostgreSQL's own cancellation (a second connection) became two streams at once.
- `closing_marks_down_and_frees_the_port` is `closing_marks_closed_and_ends_its_streams`: an
  open stream ends instead of hanging, and a closed route opens no more.
- `keepalives_notice_a_session_a_firewall_dropped` checks that the open stream ends and that a
  route that is down opens no more, where it checked that a query failed.
- `a_remembered_passphrase_opens_the_tunnel_without_asking` uses testing/docker's OpenSSH key
  with a passphrase instead of an encrypted PuTTY key, which our bastions did not let in when it
  was brought; the path it tests (a remembered passphrase through the route's timed interaction) is the same.
- The agent test uses `id_agent`, the key testing/docker keeps for agents.
- `first_hop_can_be_an_external_command` copies the key to a file only its owner can read,
  since OpenSSH's client refuses testing/docker's on Windows.
- Left out with the local port: `a_fixed_local_port_is_used_shared_and_refused_when_taken`,
  `concurrent_fixed_port_requests_share_one_forward`,
  `forwards_take_the_first_free_port_of_a_range`.
- What SpelaionDB's testing/docker had and ours got for these tests (SSH-118): the PuTTY keys in
  `authorized_keys` (`putty_keys_log_in_and_ask_for_their_passphrase`), a bastion1 with ECDSA
  and RSA host keys (`a_host_pinned_with_one_key_type_is_verified_without_a_dialog`, and the
  second half of `a_pinned_type_with_another_key_still_blocks`, now
  `of_two_pinned_types_the_one_the_server_shows_must_match`), and bastion2's old-server
  listeners on 2200 and 2201 (`a_server_that_offers_only_sha1_macs_is_reached`,
  `a_server_with_no_mac_in_common_names_both_sides`). Loading and decrypting the PuTTY keys is
  also tested, without a server, in `src/auth.rs`.
- **New**, for rules this repository states: `a_changed_key_at_a_later_hop_blocks_too` (every
  hop's key is checked, not only the first's), `a_route_that_skips_a_hop_fails_there`,
  `three_hops_carry_bytes_both_ways` (64 KiB through the echo service, compared byte for byte)
  and `probing_says_whether_the_target_is_reached`. The authentication and proxy failures also
  check that the password is not in the error.
