# Contributing to spelaion-common

Thanks for wanting to help. This repository holds what three applications share, so most bugs are
found in one of them: report it there if you are not sure where it belongs.

## Before you start
- **Read [`AGENTS.md`](AGENTS.md).** It holds the project's rules. It is written for AI coding
  agents, which write most of this code, and it applies to people just the same.
- **Big changes:** open an issue first. A change here has to suit three products.

## Building and testing
With a stable Rust toolchain, the checks a pull request must pass:

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

```bash
cargo test --workspace
```

```bash
cargo deny check
```

The transport's tests need the servers of [`testing/docker`](testing/docker/README.md), and say
SKIPPED without them.

CI runs them on Windows and Linux for every pull request, and on macOS too for each push to
`dev` and `main`. The tests against the servers run on Linux.

## Pull requests
- Pull requests target `dev`, one change each, with tests that would fail without it.
- **Sign off every commit** (`git commit -s`): the `Signed-off-by` line certifies the
  [Developer Certificate of Origin](https://developercertificate.org/), that you have the right
  to submit the change under the project's license. There is no CLA.
- One that touches a security file (`.github/CODEOWNERS`) also needs a maintainer's approval.

## Reporting problems
- **Bugs and ideas:** [open an issue](https://github.com/spelaion-dev/spelaion-common/issues/new).
- **Security problems:** never in a public issue. See [`SECURITY.md`](SECURITY.md).

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE).
