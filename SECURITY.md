# Security

This code logs in to people's servers, reads their secrets and decides whether a team's folder
changed since it was trusted. This page says how to report a weakness and what the code promises.

## Reporting a vulnerability
**Do not open a public issue.** Report it privately through GitHub: the repository's
**Security** tab, then **Report a vulnerability**
([direct link](https://github.com/spelaion-dev/spelaion-common/security/advisories/new)). Only
the maintainers see it.

Say what an attacker can do, how to reproduce it, and the version or commit you tried. If you
want to be credited in the advisory, say so.

A fix is merged in every product that has the code before it is made public.

## Supported versions
There is no version yet. Once there is, fixes go into the latest one and `dev`.

## What is in scope
A way around any of these is a vulnerability. Each arrives with the code it protects:

- a changed or revoked SSH host key accepted without a blocking error;
- a password, a passphrase or a secret written to a file, a log or an error;
- a credential offered to a hop or a proxy it was not meant for;
- a host name or a file's value that becomes a command or an option;
- a program run from a team folder when the caller did not allow it;
- a change to a team folder that its trust snapshot does not see;
- a secret reference of one folder that reads another folder's keychain entry.
