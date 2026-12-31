# Reporting a problem {#ch:reporting}

## Reporting a problem {#sec:se-reporting-a-problem}

The repository is public, but only its owner can open issues or pull requests or comment there,
so there is no public issue tracker. Report a problem to the owner, Andy van Wezel, directly. Give what is needed to understand and reproduce it (the system, the
version, the command, a file that shows it), and leave out anything that is a real secret. If a
flaw would put people's files at risk before it is fixed, say first only that you have a report
and what it concerns, and agree on how to hand it over.

GroovyChaCha is a one-person project with no independent review. Expect a reply, not a service level.

## What is supported {#sec:se-what-is-supported}

Release 1.3.0 and `main`, on Linux, macOS and Windows, each on x86-64 and on arm64. `main` reads and writes file
format 1.4.0: three ChaCha20 streams on 512-bit blocks, HMAC-SHA-512 and a 512-bit key, with three 256-bit keys per
segment of 2^n blocks: 256 blocks at the level `medium`, the default, 32 at `high` and one at `max`. Release 1.3.0
reads and writes the file formats up to its own; @sec:rd-1-files-of-earlier-releases says how their files are kept
and how a fix for them would come. The format does not change: a change to the bytes of a file or to their meaning
is a format with a name and magic bytes of its own, added next to this one and announced in the changelog of the
project (@ch:release-history), so a security fix that needs one will say so.
