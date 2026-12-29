# spelaion-common — rules for agents

The crates that SpelaionDB, SpelaionSSH and SpelaionAPI share (Apache-2.0). **All the code is
written by an agent and nobody reviews it line by line**: the compiler, the tests and CI are the
only reviewer. A mistake here reaches three products.

## Before touching anything
- Read [ADR-001 of SpelaionAPI](https://github.com/spelaion-dev/spelaionapi/blob/dev/docs/adr/0001-shared-code.md):
  what belongs here, what stays in each product, versions and who approves. ADRs rule: if a
  change contradicts it, do not make it; propose an ADR that supersedes it.
- `README.md` says where each file came from and which products still hold a copy.
- For the transport, read `docs/transport.md`; for the shared files, `docs/files.md`.
- Everything in the repository is in English: code, comments, docs, tests and commit messages.

## Branches
Several people and agents work at the same time: nobody pushes to `dev` or `main`.
- Pull requests target `dev`; `main` receives versions from `dev`.
- **One task, one short branch**, named after who works on it and what, from an up-to-date
  `dev`. Never work on someone else's branch, and never stack one pull request on another.
- **Fetch before starting and before pushing**, and rebase on `origin/dev`. Never force-push a
  branch someone else uses.
- **Sign off every commit** (`git commit -s`): it certifies the Developer Certificate of Origin.
- Keep a work item's identifier out of commit subjects: it goes in the pull request.
- **Merging** goes through `dev`'s merge queue, once "CI passed" is green. Never merge with
  `--admin` or bypass the protection in any other way.
- **Security files need a person:** a pull request that touches a file listed in
  `.github/CODEOWNERS` waits for an owner who is not its author.

## Versions
- A version is a pull request `dev` → `main`, merged with a merge commit, and then a tag
  `vX.Y.Z` on `main` that equals `version` in `Cargo.toml`. **An owner says when to tag.**
- Before 1.0, a change that breaks a caller raises the minor. A tag is never moved or deleted: a
  mistake is a new version.

## A fix
- Open an item in each product that still holds a copy, and link it from the pull request.
- **A security fix** is merged in every product that has the code before it is made public:
  prepare it in a private advisory, not in a public pull request.

## Non-negotiable rules
- **No dependency on a product**, and no name of one in a public interface.
- **What a setting means is the product's.** Here it is read, validated and written.
- **The file formats do not change.** A setting another product writes is never an error, and
  is kept when the file is edited. A new field is read by a released version of all three
  products before any of them writes it.
- **Whether a team folder may run a program is said by the caller.** There is no default.
- **Asking the person stays in the product**, behind a trait.
- **Secrets are never written** to files, logs or errors.
- **A changed SSH host key is a blocking error**, never a warning.
- **Nothing is sent again on its own.**

## Rust style
- No `unsafe`: the workspace forbids it. The one exception is `spelaion-macos-pac`, in one file
  (`cfnetwork.rs`), each use with its reason; it grows only for what macOS says of its proxies.
- Errors with `thiserror`; a message names what failed in the person's terms.
- No lifetimes in public APIs; use owned types. Do not hold `Mutex` guards across `.await`.
- Exhaustive `match` over our own enums: no `_ =>` that hides new variants.

## Before calling something done
- `cargo fmt --all --check` and `cargo clippy --workspace --all-targets -- -D warnings`.
- `cargo test --workspace`, with `testing/docker` up and its variables loaded (its README). A
  test that was skipped does **not** count as tested.
- `cargo deny check` if dependencies change.
- A change to a security barrier has tests that try to get around it.
- If something could not be tested, say so in the pull request.
- Several sessions may build at once: use `CARGO_BUILD_JOBS=4`.
