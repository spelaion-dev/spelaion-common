# spelaion-common

The code that the three Spelaion products share:
[SpelaionDB](https://github.com/spelaion-dev/spelaiondb),
[SpelaionSSH](https://github.com/spelaion-dev/spelaionssh) and
[SpelaionAPI](https://github.com/spelaion-dev/spelaionapi). It depends on none of them.

| Crate | Holds | State |
|---|---|---|
| `spelaion-transport` | A route through a proxy and SSH hops: authentication, host keys, the authenticated connection and the byte stream | Here |
| `spelaion-secret` | `Secret`, the type of a password in both: never printed nor serialized, wiped when dropped. Each gives it as its own, so a product names neither this crate nor its version | Here |
| `spelaion-files` | The files a team shares in `.spelaion/`: formats, variables, secret references, trust snapshots, atomic writes | Here: [`docs/files.md`](docs/files.md) |
| `spelaion-macos-pac` | What the automatic proxy file (PAC) of macOS says for one server, asked of the system. It has code only on macOS, and is the only crate with `unsafe` | Here |
| `spelaion-session` | What a program that was started with almost nothing, as an agent's program does, lacks of the person's session. It has code only on Linux | Here |

What goes in each crate, what stays in the products and why:
[ADR-001 of SpelaionAPI](https://github.com/spelaion-dev/spelaionapi/blob/dev/docs/adr/0001-shared-code.md).

## Using it
By tag, never by branch. Nothing is published on crates.io.

```toml
[dependencies]
spelaion-transport = { git = "https://github.com/spelaion-dev/spelaion-common", tag = "v0.4.0" }
spelaion-files = { git = "https://github.com/spelaion-dev/spelaion-common", tag = "v0.4.0" }
```

A crate that reads secrets asks for them: `features = ["secrets"]` in `spelaion-files`
([`docs/files.md`](docs/files.md)). `v0.1.0` had no such feature, and always read them.

The product's `deny.toml` allows this one address:

```toml
[sources]
unknown-git = "deny"
required-git-spec = "tag"
allow-git = ["https://github.com/spelaion-dev/spelaion-common"]
```

Checked with cargo-deny 0.22.2 on 2026-12-22: a tag passes; a branch, or another address, is an
error. A `rev` passes too, because cargo-deny counts a commit as stricter than a tag.

**Versions.** One for the whole repository. Before 1.0, a change that breaks a caller raises the
minor. A tag is never moved or deleted.

## Where the code came from
Every product's copy was Apache-2.0. Each row is added by the pull request that brings the code.

| Here | From | Commit |
|---|---|---|
| `crates/spelaion-transport` | SpelaionSSH, `crates/spelaion-transport` | `a854f14ca4d1128aed6a4d640e5314732667dd73` |
| `docs/transport.md` | SpelaionSSH, `docs/agent-map/transport.md` | the same |
| `testing/support`, `testing/docker` | SpelaionSSH, the same folders | the same |
| `crates/spelaion-files`: `profiles`, `types`, `user`, `vars`, `reference`, `trust`, `known_hosts`, `problem`, `atomic`, `edit` | SpelaionSSH, `crates/spelaionssh-config`: `profiles`, `types`, `vars`, `references`, `trust`, `problem`, `atomic`, and parts of `save`, `model` and `invalid` | `a854f14ca4d1128aed6a4d640e5314732667dd73` |
| `crates/spelaion-files`: `keychain`, `secret_reading`, parts of `secret_programs` | SpelaionSSH, `crates/spelaionssh-core/src/secrets.rs` | the same |
| `crates/spelaion-secret` | SpelaionSSH, `crates/spelaion-transport/src/secret.rs` | the same |
| `crates/spelaion-files`: `keychain_names`, the time limit of `secret_programs` | SpelaionDB, `crates/spelaion-config`: `accounts`, `identity`, `secrets` | `1057086ca86bec64d7edc53d44bd63c728a996fb` |
| `crates/spelaion-files`: `secret_process` | SpelaionDB, `crates/spelaion-ssh/src/process_tree.rs` | the same |
| `crates/spelaion-files`: the load rules of `before` | SpelaionDB, `crates/spelaion-config`: `before`, `model` | `73dc4d56363239aa2d92e1177decfbf94c3cd877` |
| `crates/spelaion-session` | SpelaionAPI, `crates/spelaionapi-mcp/src/session.rs` | `a7919d9ef56e1d5d783fce6cd679282ce81416fd` |
| `crates/spelaion-files/tests/fixtures/shared` | SpelaionDB's files, through SpelaionSSH's `tests/fixtures/spelaiondb` | its `README.md` says |

The transport's code came unchanged; only comments that pointed at SpelaionSSH's documents and the
name of the tests' support crate (`spelaion-testing`, was `spelaionssh-testing`) differ. The test
servers came without the hosts for containers and Kubernetes, which only SpelaionSSH's core uses.
`Cargo.lock` started from SpelaionSSH's, so the versions are the ones its tests passed with.

The shared files were separated from the products' own models, so their code did change:
[`docs/files.md`](docs/files.md) says what was decided where the two products differed.

## Which products still hold a copy
From the first tag, shared code changes here, and the old copies receive fixes only.

| Product | Transport | Shared files | The session on Linux |
|---|---|---|---|
| SpelaionSSH | `crates/spelaion-transport` | `crates/spelaionssh-config` | none |
| SpelaionDB | `crates/spelaion-ssh` | `crates/spelaion-config` | none |
| SpelaionAPI | none | none | `crates/spelaionapi-mcp/src/session.rs` |

## Contributing
See [`CONTRIBUTING.md`](CONTRIBUTING.md). Security problems: [`SECURITY.md`](SECURITY.md).

## License
[Apache License 2.0](LICENSE).
