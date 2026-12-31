# Security policy

## Reporting a problem

The repository is public, but only its owner can open issues or pull requests or comment there,
so there is no public issue tracker. Report a problem to the owner, Andy van Wezel, directly. Give what is needed to understand and reproduce it (the system, the
version, the command, a file that shows it), and leave out anything that is a real secret. If a
flaw would put people's files at risk before it is fixed, say first only that you have a report
and what it concerns, and agree on how to hand it over.

GroovyChaCha is a one-person project with no independent review. Expect a reply, not a service level.

## What is supported

Release 1.3.0 and `main`, on Linux, macOS and Windows, each on x86-64 and on arm64. Release 1.3.0 reads and writes
three file formats, 1.3.0, 1.2.0 and 1.0.0, and writes format 1.3.0 when nothing asks. `main` writes format 1.4.0, and
reads it and formats 1.3.0, 1.2.0 and 1.0.0. Formats 1.4.0 and 1.3.0 are three ChaCha20 streams on 512-bit blocks,
HMAC-SHA-512 and a 512-bit key, with three 256-bit keys per block in format 1.3.0 and per segment of 2^n blocks in
format 1.4.0: 256 blocks at the level `medium`, the default, 32 at `high` and one at `max`. Formats 1.2.0 and 1.0.0 are
one ChaCha20 layer on 256-bit blocks with a 256-bit tweak per block as its key, HMAC-SHA-256 and a 256-bit key; in
format 1.2.0 the tweak of a block is also made from the salt of the file. No format changes: a change to the bytes of a file or to their meaning is a format with a
name and magic bytes of its own, added next to these and announced in the [changelog](CHANGELOG.md), so a security fix
that needs one will say so.

## What GroovyChaCha is meant to protect

A file at rest, against someone who gets the encrypted file and has no key. In formats 1.4.0 and 1.3.0:
512-bit blocks, each XORed with three ChaCha20 keystream blocks under three secret 256-bit keys of its
segment (format 1.4.0) or of its own (format 1.3.0), with three random nonces per file, and HMAC-SHA-512
over everything. In formats 1.2.0 and 1.0.0: 256-bit
blocks, each XORed with ChaCha20 keystream under its own secret 256-bit tweak as the key, with a random
nonce per file, and HMAC-SHA-256 over everything. The tag is checked before anything is decrypted, and
in phrase mode the key comes from Argon2i (or Argon2id on request) with 2 GiB of memory and a random
salt. [ANALYSIS.md](ANALYSIS.md) gives the reasoning. **The construction has not been reviewed by
others, and it is not a standard.**

HMAC-SHA-512 with a 512-bit key in formats 1.4.0 and 1.3.0, and HMAC-SHA-256 with a 256-bit key in
the others, makes the keys of the segments or the blocks and the authentication key of every file from
all key bits and a random salt, and in formats 1.4.0 and 1.3.0 the keys of the segments or the blocks
from the three nonces as well, in format 1.4.0 with n; with the random nonces, every segment, and in
the older formats every block, has instances of the cipher of its own.

The strength rests on two things: HMAC-SHA-256 with a 256-bit key, or HMAC-SHA-512 with a 512-bit key
in formats 1.4.0 and 1.3.0, as a pseudorandom function, and ChaCha20 turning the key of a block into
keystream that cannot be told from random, with every ChaCha20 key used for one block only, or in
format 1.4.0 for the 2^n blocks of one segment. With a key file of random keys a key search takes about
2^256 guesses, about 2^128 on a quantum computer, with one file and negligible memory; in formats 1.4.0
and 1.3.0 about 2^512 guesses, about 2^256 on a quantum computer.
Someone who knows the plaintext of a block sees 32 bytes of ChaCha20 keystream, half of one
keystream block, under a key that is used for that block alone; he never sees a tweak. In format
1.3.0 the same knowledge shows the XOR of three whole keystream blocks under three keys that are
used for that block alone, and about 2^256 sets of three keys fit any block, so a known block does
not give its keys away; that takes ChaCha20 not to be a group. In format 1.4.0 the three keys serve the
2^n blocks of a segment, and from n = 1 on two known blocks of one segment fix them: a meet-in-the-middle
finds them with about 2^512 steps and memory for 2^256 keystream blocks, the level of the key search,
and they open that segment of that file alone, 16 KiB at `medium`. The published attacks on ChaCha reach
7.5 of its 20 rounds and need many keystream blocks of one key, 2^27 at the least; a key of format
1.4.0 makes 256 at `medium` and 32 at `high`. **The strength figures are estimates.**

In formats 1.2.0 and 1.0.0, if the rule of one instance per block is ever broken, ChaCha20 remains as it is normally used. A
tweak used twice needs two files of one key file with the same random salt, a chance of about
2^-65 for 2^32 files. The nonces then differ, and the blocks concerned are protected by ChaCha20
under one key with two nonces, its standard use: about 2^256 work, about 2^128 on a quantum
computer, the figures of the key search, with a known block of one of the two files and negligible
memory. The same random nonce as well, a chance of 2^-224 for a pair of files, about 2^-161 for
2^32 files, would XOR the two files with the same keystream and leave the XOR of their plaintexts
open: a key and a nonce used twice, which no use of ChaCha20 withstands. In formats 1.4.0 and 1.3.0 a
salt used twice, a chance of about 2^-193 for 2^32 files, gives two files one MAC key and nothing else,
since the tweak key takes the three nonces as well. The salt and all three nonces used twice, a chance
of about 2^-544 for a pair of files and an even chance near 2^272 files, would XOR the two files with
the same keystream; in format 1.4.0 only at the same level, since the tweak key takes n as well.

A flipped ciphertext bit flips the same plaintext bit, as in any stream cipher; the tag check
before decryption is what refuses a changed file. The program draws the salt and the nonces itself
for every file and has no option to fix them; code that reuses the cipher without the tweak, or
with a fixed salt or nonce, is outside what is described here.

If you need a reviewed construction, use ChaCha20-Poly1305 or AES-256-GCM from a reviewed library.
GroovyChaCha has ChaCha20 at its core, and that does not make it one: the construction around
ChaCha20 is GroovyChaCha's own. [ANALYSIS.md](ANALYSIS.md), section 11.1, puts the attacks on
ChaCha20-Poly1305 beside those on formats 1.2.0, 1.3.0 and 1.4.0, each with its work, data and memory.

## What it does not protect against

- **A guessable phrase.** The phrase is chosen by a person: every guess costs the attacker one
  Argon2 run with 2 GiB of memory, on one file, and no more.
  The cipher cannot be stronger than the phrase, and a sentence that a person can remember carries
  1 to 1.5 bits per character, far below the 512 bits of a key file of eight keys, or the 256 bits
  of one of four. Use a random string from a password manager, or a key file with eight random keys
  (README, section 7).
- **A key file of eight keys in a release before 1.3.0.** Releases 1.0.0 to 1.2.3 read the first four
  keys of a key file of eight and encrypt with those as a key of 256 bits. A file made that way puts
  half of the 512-bit key behind a search of 2^256, and the files of formats 1.3.0 and 1.4.0 of that
  key file behind a search of 2^256 more. The same holds for a key file of eight keys made by adding four keys
  to a key file of four that was used. The program refuses a key file of eight keys for formats 1.2.0
  and 1.0.0 (error 5); an older release cannot (README, section 7).
- **Someone who can run code as you, or as root or an administrator.** That person can read the process's memory, the
  file you typed the phrase into, the plaintext before and after. The measures against debuggers
  and dumps (README, section 8) are mitigations, not boundaries.
- **Swap and hibernation.** Keys and the phrase are locked in RAM as far as the system allows, but
  the 2 GiB table and your data usually cannot be, and a hibernation file holds all of RAM. Use
  encrypted swap or an encrypted disk, and do not hibernate while you work with secrets. On Linux, where
  the limit allows 2 GiB, the table is a `memfd_secret` mapping, which is never swapped and blocks
  hibernation while it exists; macOS and Windows have no such mapping, so there the table can be
  paged out unless it is locked; `requirelock` on the command line, or `GROOVYCHACHA_REQUIRE_LOCK=1`,
  makes the program stop (error 15) when it cannot lock the table.
- **Timing and cache observation on a shared machine.** ChaCha20 (the portable code and the
  vector code, AVX2 and NEON), SHA-256, SHA-512 and HMAC, BLAKE2b, the key derivation, the cipher
  of every format, the padding, the MAC compare, the key file decoding, Argon2i and the canonical form of a phrase (the
  UTF-8 check, the Unicode normalisation, the count of its characters) are free of
  secret-dependent branches and addresses (checked with Valgrind, a disassembly report and a
  timing test; measured, not proved). Of a phrase such an observer can learn the length of the
  line it is typed as, the length of its canonical form and whether it is refused, and nothing
  about its characters. The removal of the padding after authentication depends on the length of
  the data, which is public. Argon2id reads memory at data-dependent addresses in its second half,
  by design (RFC 9106). A local observer on the same machine could use that to test phrase guesses
  offline. Argon2i addresses memory independently of the phrase, and it is what the program
  derives the key of a phrase with unless `argon2id` on the command line or `GROOVYCHACHA_ARGON2ID=1`
  asks for Argon2id. If other, untrusted code runs on the processor you encrypt on (a shared
  server, a virtual machine on shared hardware), encrypt without those. What the terminal and the
  keyboard driver do with a phrase while it is typed is outside the program. Argon2i takes about
  four times as long as Argon2id, and it is no defence against a host that can read the process's
  memory. Opening a file needs no option: its header says which of the two derivations made its
  key, and the program runs that one. It runs no other: a header that asks for less memory, or for
  other passes or lanes than encryption writes, is error 13 before the phrase is used, so a file
  cannot choose a cheap derivation for your phrase. A file can name either of the two, so a file
  made with `argon2id` is opened with Argon2id; open a file that someone else gave you on a machine
  where no untrusted code runs if this is your concern.
- **Look-alike phrases.** Different characters that look alike (straight and curly quotes, a Latin
  and a Cyrillic letter) give different keys, and a shell that changes the encoding of a phrase
  before the program sees it gives the key of another phrase, with no error (Windows PowerShell 5.1
  pipes ASCII unless told otherwise, README section 7). A random ASCII phrase
  avoids both.
- **Deletion.** The original file stays where it is.

## What has not been verified

No part of GroovyChaCha has been reviewed by anyone outside the project: the ChaCha20 code (portable,
and the vector code for AVX2 and NEON), SHA-256 and HMAC-SHA-256, SHA-512 and HMAC-SHA-512 (copied from
SillyDES, a program by the same author), the tweak per block, the three streams, the segments, the key
derivation and the four formats themselves are this project's own work. The tests check the primitives against the
vectors of their standards, the two ChaCha20 implementations against each other, and the keys, the
tweaks, the cipher and the files of every format against known answers computed by an independent
implementation; they do not show that the construction is sound.

The strength figures come from proofs in [ANALYSIS.md](ANALYSIS.md) that rest on assumptions about
the two primitives, as the proofs of the standard modes do; the quantum figures, 2^128 and 2^256 in
formats 1.3.0 and 1.4.0, are counts of Grover's algorithm, not proofs. What the proofs assume is not proved: that
HMAC-SHA-256 and HMAC-SHA-512 give keys and tweaks that are independent, and that one ChaCha20 block
function under a key used once gives 32 bytes, or in format 1.3.0 a whole block, and that the 2^n
blocks of a key of format 1.4.0 at counters that follow each other cannot be told from random either
(the published analysis of ChaCha20 is of one key that makes many keystream blocks, and it
reaches 7.5 of the 20 rounds). ANALYSIS.md, section 3.1, derives the confidentiality and the integrity of a file
from these two assumptions, for a key file, in formats 1.2.0 and 1.0.0. Section 3.2 derives them for each of the two
with no loss in the number of keys, from HMAC-SHA-256 as a PRF for many keys at once and the
permutation of ChaCha20 taken as a random permutation, the model of the analysis of ChaCha20-Poly1305
for many users; with the salt in the message of every tweak, the bound of format 1.2.0 reaches 1 at a
work of about 2^254, that of format 1.0.0 at about 2^250, if HMAC-SHA-256 under many keys at once
gives no more than the key search, which no published result bounds. Section 3.3 derives them for the
files of formats 1.2.0 and 1.0.0 of any number of key files, with no factor of their number, in a model that takes
HMAC-SHA-256 for a keyed random function and the permutation of ChaCha20 for a random permutation,
which neither of them is, against an attacker without a quantum computer; its bound reaches 1 at about
2^256 evaluations of the two up to 2^44 files in all, and at 2^254.9 for 2^64 files, for format 1.2.0,
and at about 2^255 up to 2^44 files for format 1.0.0. Section 3.4 gives format 1.3.0 a
reduction like that of section 3.1, for a key file, to HMAC-SHA-512 as a PRF and to one of the three
streams of a block, and a bound like that of section 3.3, for any number of key files, with HMAC-SHA-512
in the place of HMAC-SHA-256. That bound reaches 1 at about 2^512 evaluations of HMAC-SHA-512 and at
about 2^257.3 calls of the permutation of ChaCha20, a term that counts an event of the derivation and
not an attack. Section 3.5 carries the reduction and the bound to format 1.4.0, with the keys of a
segment in the place of those of a block; there the term of the calls is reached by a search for the
keys of a segment with two known blocks, about 2^258.6 calls in a work of about 2^512. Nobody else has
checked these derivations. The figures for ChaCha20 are those of the papers that ANALYSIS.md names, some of them
known from their abstracts only, and this project has made no cryptanalysis of ChaCha20 of its own.

Named, because the test machines cannot show them (details in [TESTING.md](TESTING.md)):

- the program on arm64 CPUs other than those of GitHub's arm64 runners: there the tests run
  natively (`build.yml`), and so do the constant-time checks with Valgrind, the disassembly report
  and the timing test (`constant-time.yml`, when the code they check changes). Locally the arm64
  build is cross-built on x86-64 and its tests run under QEMU user mode, where Valgrind does not run
  and a timing test means nothing; the disassembly report covers arm64 there too;
- on arm64: that the data-independent timing mode (DIT) is switched on by a CPU that has it, that
  BTI is enforced where the file carries the marker (QEMU enforces it, as an arm64 CPU with BTI
  does; whether the kernel maps the program `PROT_BTI` is not observed). The marker is in the file
  when every part of the program has BTI: in a build with a C library built for BTI, and not in the
  release binary, whose static C library (that of Ubuntu 22.04) has none, and the `memfd_secret` mapping, which QEMU does not provide;
- error 7 under a limit on the address space on arm64: QEMU does not hold the guest to such a
  limit, so that test is skipped there;
- the `memfd_secret` mapping of the 2 GiB table itself: the test machine has a lock limit far below
  2 GiB, so only the fallback and a mapping of 2 MiB are exercised;
- the program on an x86-64 CPU without AVX2: every test machine has it. The portable ChaCha20 code
  is tested in every build, and a build without the vector code (`-DGROOVYCHACHA_SIMD=OFF`) runs the
  whole suite on it; that a normal build finds no AVX2 on such a CPU and takes the portable code has
  not been seen;
- the Windows build on the test machine: it is compiled and linked there with MinGW-w64, and its tests
  (the console, PowerShell and `cmd.exe`, the residue scan, the hardening of the process) run on GitHub's
  Windows runners only, x86-64 and arm64;
- the macOS build on the test machine: it is compiled, signed and tested on GitHub's macOS runners only,
  Apple silicon and Intel;
- that `PT_DENY_ATTACH` stops a debugger on macOS: the runners refuse every debugger, so there is
  nothing to compare with;
- error 7 on macOS under a memory limit (`setrlimit` refuses a limit on the address space below what is
  mapped already), and the macOS estimate of the free memory on a loaded Mac;
- your own terminal emulator and shell profile.

## Verifying a download

Every release carries `SHA256SUMS`, a CycloneDX SBOM for each binary, and two attestations for each
binary, made by the release workflow in a job of its own, from the binary that the build job built and
tested: its build provenance (which workflow and commit made it, on a runner hosted by GitHub) and its
SBOM. `SHA256SUMS` lies in the release next to the binaries: it shows that a download is undamaged, and
whoever can replace a binary there can replace the sums with it. That a binary is the one the workflow
built from the tagged commit is what the attestations show. With the GitHub CLI (2.49 or newer):

```sh
sha256sum -c SHA256SUMS
gh attestation verify groovychacha-X.Y.Z-linux-x86_64 --repo avw1ein/groovychacha
gh attestation verify groovychacha-X.Y.Z-linux-x86_64 --repo avw1ein/groovychacha --predicate-type https://cyclonedx.org/bom
```

The same for `groovychacha-X.Y.Z-linux-arm64`, `groovychacha-X.Y.Z-macos-universal` (a release built without
macOS has none, and its notes say so), `groovychacha-X.Y.Z-windows-x86_64.exe` and
`groovychacha-X.Y.Z-windows-arm64.exe`. On macOS without
`sha256sum`, `shasum -a 256 -c SHA256SUMS` does the same. On Windows without `sha256sum`, PowerShell gives the hash:
`Get-FileHash groovychacha-X.Y.Z-windows-x86_64.exe` (compare it with the line in `SHA256SUMS`). The binaries are
not signed with a key of their own, the Windows binaries carry no Authenticode signature and the macOS
binary is signed ad hoc and not notarized, so SmartScreen and Gatekeeper may warn about a downloaded copy; the attestations are what ties them to the tagged commit and
the workflow that built them.

Every release from 1.3.0 on also carries the book, `groovychacha-V-book.pdf`. It is in `SHA256SUMS` as well and has one
attestation, its build provenance:
`gh attestation verify groovychacha-V-book.pdf --repo avw1ein/groovychacha`. V is the release whose workflow built
it from the tagged commit; a release made without a new book carries the book of an earlier release,
unchanged, with the attestation of that release, and its notes say so.

## Verifying a build

A binary you build yourself from the repository (README, section 1) is checked the same way:

```sh
cmake --build --preset ci --target sbom      # writes build/ci/groovychacha.cdx.json
sha256sum build/ci/groovychacha
```

The SBOM is CycloneDX 1.5 JSON. It names the binary with its SHA-256, the shared libraries it
loads (or the archives of the C and C++ runtime of a static build), the Unicode data compiled into
it, and the compiler that built it. `--preset arm64` does the same for
the arm64 build, in `build/arm64/groovychacha.cdx.json`, and on a Mac `--preset ci` or `--preset universal`
for the build of that preset (with `shasum -a 256` for the hash). On Windows, in Git Bash:
`bash tools/gen_sbom.sh build/Release/groovychacha.exe > groovychacha.cdx.json`, with `SBOM_COMPILER_NAME` and
`SBOM_COMPILER_VERSION` set to the compiler (MSVC cannot be asked for its version that way). The SHA-256 in the SBOM and the output of
`sha256sum` name the same file; compare them with the figures of whoever gave you a binary.

## Supply chain

On Linux GroovyChaCha links no library other than the C and C++ runtime of the system, and with
`-DGROOVYCHACHA_STATIC=ON` it links that in as well (a static PIE). On macOS it loads the C and C++ runtime
of the system (`libSystem`, `libc++`) and nothing else. On Windows the C and C++ runtime of the
compiler is linked in (MSVC `/MT`, with the Universal C Runtime of the Windows SDK; MinGW `-static`), and the
program loads only libraries of the system (`kernel32`, `advapi32`, `bcrypt`). Every algorithm is implemented in
this repository from its published standard: ChaCha20, SHA-256, SHA-512, HMAC, BLAKE2b, Argon2i,
Argon2id and CRC-32. The code of SHA-512 and HMAC-SHA-512 is copied from SillyDES, a program by the same
author. One piece of outside material is bundled, as a source file:

- The Unicode tables in `src/unicode_tables.h`, generated from the Unicode Character Database
  18.0.0, under the Unicode License v3 ([LICENSE.Unicode](LICENSE.Unicode)). `tools/fetch_ucd.sh`
  checks the data files against stored SHA-256 sums, the generated tables are pinned by a SHA-256
  over them, and `-DGROOVYCHACHA_REGENERATE_UNICODE` with the target `check_unicode` compares a fresh
  generation with the committed header.

The build and the tests run locally and need nothing from the network; only `tools/fetch_ucd.sh`
downloads, when the Unicode tables are generated again.
