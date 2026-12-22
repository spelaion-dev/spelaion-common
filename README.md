# spelaion-common

The code that the three Spelaion products share:
[SpelaionDB](https://github.com/spelaion-dev/spelaiondb),
[SpelaionSSH](https://github.com/spelaion-dev/spelaionssh) and
[SpelaionAPI](https://github.com/spelaion-dev/spelaionapi). It depends on none of them.

| Crate | Holds | State |
|---|---|---|
| `spelaion-transport` | A route through a proxy and SSH hops: authentication, host keys, the authenticated connection and the byte stream | Here |
| `spelaion-files` | The files a team shares in `.spelaion/`: formats, variables, secret references, trust snapshots, atomic writes | Not here yet |

What goes in each crate, what stays in the products and why:
[ADR-001 of SpelaionAPI](https://github.com/spelaion-dev/spelaionapi/blob/dev/docs/adr/0001-shared-code.md).

## Using it
By tag, never by branch. Nothing is published on crates.io.

```toml
[dependencies]
spelaion-transport = { git = "https://github.com/spelaion-dev/spelaion-common", tag = "vX.Y.Z" }
```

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

The transport's code is unchanged; only comments that pointed at SpelaionSSH's documents and the
name of the tests' support crate (`spelaion-testing`, was `spelaionssh-testing`) differ. The test
servers came without the hosts for containers and Kubernetes, which only SpelaionSSH's core uses.
`Cargo.lock` started from SpelaionSSH's, so the versions are the ones its tests passed with.

## Which products still hold a copy
From the first tag, shared code changes here, and the old copies receive fixes only.

| Product | Transport | Shared files |
|---|---|---|
| SpelaionSSH | `crates/spelaion-transport` | `crates/spelaionssh-config` |
| SpelaionDB | `crates/spelaion-ssh` | `crates/spelaion-config` |
| SpelaionAPI | none | none |

## Contributing
See [`CONTRIBUTING.md`](CONTRIBUTING.md). Security problems: [`SECURITY.md`](SECURITY.md).

## License
[Apache License 2.0](LICENSE).
