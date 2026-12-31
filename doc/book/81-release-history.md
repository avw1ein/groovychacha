# Release history {#ch:release-history}

[]{#sec:cl-lead}All notable changes to GroovyChaCha, newest first. Every release says whether the **file format**
changed, because that decides whether files written by one release can be read by another.
A format is named after the release that introduced it. The program writes format GroovyChaCha 1.4.0, and
reads it and formats GroovyChaCha 1.3.0, GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0; see @sec:rd-1.

Maintainers: add the entry for a release here before tagging it. The section of the tag's version is
the text of the GitHub Release (the skill make-release, `.github/skills/make-release/SKILL.md`).

## Unreleased {#sec:cl-unreleased}

**Format GroovyChaCha 1.4.0 is added**, and encryption writes it alone, at one of three levels. Formats
1.3.0, 1.2.0 and 1.0.0 are unchanged and still read; no word writes them. Releases 1.0.0 to 1.3.0 cannot read
files of format 1.4.0: error 13, and error 8 for an e-mail message. A file for someone else needs release
1.4.0 or later on both sides.

### Added {-}

- **File format GroovyChaCha 1.4.0.** Format 1.3.0 with three keys for every *segment* of 2^n blocks of 64
  bytes, where format 1.3.0 has three for every block. n is a byte of the header, after the KDF bytes, from 0
  to 16, and goes into the message of the tweak key: HMAC-SHA-512 under K of `"GroovyChaCha 1.4.0 tweak"`, n,
  the salt and the three nonces. HMAC-SHA-512 under the tweak key of `"GroovyChaCha 1.4.0 segment AB"`, the
  salt and the number of a segment gives keys A and B of the segment, and of `"GroovyChaCha 1.4.0 segment C"`,
  the salt and half the number key C of two segments. Each stream runs at the number of the block as its
  counter, so within a segment it is ChaCha20 in its standard use, one key and one nonce at counters that
  follow each other. The header has 77 bytes (`G`, `C`, 1, 0x40, the KDF bytes, n, the salt and the three
  nonces) and the smallest file 205 bytes. Decryption takes n from the file; an n above 16 is error 13 before
  any key is derived. A search for K takes 2^512 guesses, about 2^256 with Grover. From n = 1 on, two known
  blocks of a segment fix its three keys, and a meet-in-the-middle finds them with about 2^512 operations and
  a table of 2^256 keystream blocks; they open the 2^n blocks of that segment
  ([@sec:an-3-5; @sec:an-7-8]).
- **The levels `medium`, `high` and `max`**: n = 8, 5 and 0, so 256, 32 and one block of 64 bytes under three
  keys; `medium` when nothing asks. At `max` every block has keys of its own, as in format 1.3.0. The word
  `level=medium`, `level=high` or `level=max` chooses one, and without it the variable `GROOVYCHACHA_LEVEL`
  with the name of a level; names may be in capitals. A value that names no level is error 4, and `level=`
  twice error 9, before a phrase is asked; decryption needs no word. On one core 16 MiB encrypt at about
  212 MB/s at `medium`, 195 MB/s at `high` and 48 MB/s at `max` (@sec:an-13).
- **Fixtures of format 1.4.0.** `test/format-1.4.0/` holds a binary file of the text of `hello.gcha` made
  with `sample512.key` at `medium`, three e-mail texts made with phrases (the ASCII and the non-ASCII phrase
  with Argon2i, the ASCII phrase with Argon2id), and `segments.txt`, 300 blocks of text, encrypted at the
  three levels and at n = 1. They are written once and never regenerated. The file at n = 1 comes from an
  implementation of the format that shares no code with the program, and that implementation opens all
  nine files.
- **Tests of format 1.4.0.** Known answers of the tweak key at several n, the keys of segments, runs of
  blocks across the ends of segments and across the wrap of the counter, and three containers, from that
  implementation; the segment of every block for every n from 0 to 16; the round trips at every level and
  around the segments of `high` and `medium`, the block tests, the levels on the command line, the residue
  scan, the constant-time checks, the fuzzer, which seals in all four formats and at n from 0 to 12, and the
  interop between the builds: fourteen cases, all of format 1.4.0, at the three levels.
- **`test/seal_frozen.cpp`** makes the files of formats 1.3.0, 1.2.0 and 1.0.0 for the tests, the fuzzer and
  the constant-time checks. No code of the program writes those formats.

### Changed {-}

- **Encryption writes format 1.4.0 alone**, with a key file of eight keys or a phrase, at `medium` when
  nothing asks. A key file of four keys opens files of formats 1.2.0 and 1.0.0 and encrypts nothing: error
  5, as in `ERROR#5: Faulty keyfile: four.key (format 1.4.0 needs eight keys)`.
- **The word `format=` is unknown to the program**, error 4 as any word that it does not know, and the
  variable `GROOVYCHACHA_FORMAT` is not read.
- **The vector code of ChaCha20 is chosen once per run**: `chacha20_vector_available` asks the CPU at its
  first call and keeps the answer. The older formats decrypt faster with it: on one core 16 MiB of format
  1.3.0 in 0.341 s, of format 1.2.0 in 0.317 s and of format 1.0.0 in 0.328 s, where release 1.3.0 takes
  0.441 s, 0.382 s and 0.398 s.

### Documentation {-}

- **[@Part:program; @part:scheme; @part:implementation; @part:verification] and @ch:threat-model** describe
  format 1.4.0, its levels and the four formats that the program reads: @sec:rd-1 has the word `level=` and
  the variable `GROOVYCHACHA_LEVEL`, @sec:rd-2-5 the cost of each level, and @sec:rd-4 the keys of a segment.
  @Sec:vi-9 draws format 1.4.0: the container with the byte n, the messages of the keys of a segment, a
  segment through three streams and the work at each level.
- **The analysis** (@part:security) gives format 1.4.0 next to the others: the argument, a reduction and the
  bound for many key files in @sec:an-3-5, the meet-in-the-middle over the three keys of a segment and its
  quantum form in @sec:an-7-8, the data that a key gives beside the published attacks and beside
  ChaCha20-Poly1305 in @sec:an-11-1, and the counts and the speed of every level in @sec:an-13.
- **tools/bound_figures.py** checks the figures of [@sec:an-3-5; @sec:an-7-8; @sec:an-11-1; @sec:an-13], and
  **tools/toy_format.py** runs the last step of @sec:an-3-5 with segments of two and of four blocks, and the
  meet-in-the-middle over the keys of a segment, at toy sizes.
- **The skill make-release** adds a format that the program writes alone, with the sealing of the older
  formats in the tests, and its recipe of the fixtures names those of `test/format-1.4.0/`.

## Version 1.3.0 (2026-12-27) {#sec:cl-1-3-0}

**Format GroovyChaCha 1.3.0 is added**, and encryption writes it when nothing asks. Formats 1.2.0 and 1.0.0
are unchanged and still read and written (`format=1.2.0`, `format=1.0.0`). Releases 1.0.0 to 1.2.3 cannot
read files of format 1.3.0: error 13, and error 8 for an e-mail message. Format 1.3.0 takes a key file of
eight keys; never give one to a release before 1.3.0, which reads its first four keys and ignores the rest.

### Added {-}

- **File format GroovyChaCha 1.3.0.** Its key K has 512 bits: the eight keys of a key file, or 64 bytes of
  Argon2 output for a phrase (Argon2i or Argon2id with 2 GiB, as in the other formats). HMAC-SHA-512 under K
  of `"GroovyChaCha 1.3.0 tweak"`, the salt of 32 bytes and the three nonces gives the tweak key, and of
  `"GroovyChaCha 1.3.0 mac"` and `"GroovyChaCha 1.3.0 pad"` with the salt the MAC key and the mask of the
  length byte. Every block of 64 bytes is XORed with three whole ChaCha20 keystream blocks, of three streams
  A, B and C with nonces of their own, each under a key of its own for that block: HMAC-SHA-512 under the
  tweak key of `"GroovyChaCha 1.3.0 block AB"`, the salt and the block number gives keys A and B of a block,
  and of `"GroovyChaCha 1.3.0 block C"`, the salt and half the block number key C of two blocks. The header
  has 76 bytes (`G`, `C`, 1, 0x30, the KDF bytes, the salt and the three nonces), the tag is 64 bytes of
  HMAC-SHA-512, the padding 1 to 64 bytes, and the smallest file 204 bytes. A search for K takes 2^512
  guesses, about 2^256 with Grover. A known block has about 2^256 triples of keys that fit it, and a
  meet-in-the-middle that finds one costs about 2^257 block functions. The analysis takes ChaCha20 to be no
  group, so that the XOR of three blocks under three keys is no block under one key ([@sec:an-3-4; @sec:an-5-7; @sec:an-7-7]).
  Encryption runs at about 37 MB/s on one core, where formats 1.2.0 and 1.0.0 run at about 41 MB/s.
- **SHA-512 and HMAC-SHA-512** (`src/sha512.cpp`), copied from SillyDES 5.3.7, a program of the same author,
  and checked against the examples of FIPS 180-4 and test cases 2 and 6 of RFC 4231.
- **`sample512.key`**, a key file of eight keys for format 1.3.0 next to `sample.key`, and like it for the
  examples and the tests only.
- **The word `format=1.3.0`** and the value `1.3.0` of `GROOVYCHACHA_FORMAT`.
- **Fixtures of format 1.3.0.** `test/format-1.3.0/` holds a binary file made with `sample512.key` and three
  e-mail texts made with phrases (the ASCII and the non-ASCII phrase with Argon2i, the ASCII phrase with
  Argon2id), written once from the text of `hello.gcha` and never regenerated. An implementation of the
  format that shares no code with the program (Python's `hmac` and `hashlib`, the ChaCha20 of its
  `cryptography` library and the Argon2 of OpenSSL) opens all four.
- **Tests of format 1.3.0.** Known answers of the keys, the keys of the blocks, ten blocks, six blocks across
  the wrap of the counter, a phrase through Argon2i and through Argon2id and a whole container, from that
  implementation; the round trips, the block tests (with a changed salt, nonce and tag), the residue scan,
  the constant-time checks, the fuzzer, whose first byte chooses among the three formats, and the interop
  between the builds (thirteen cases, three more of them made with `format=1.2.0`), in every format.
- **The book.** Everything that the documents say, as one PDF that stands alone and reads from start to
  end: the program, the scheme, its analysis, the code and the tests. Its text is a manuscript of its own in
  `doc/book`, a chapter to a file, set with pandoc and LuaLaTeX by `doc/book/build.sh`; with
  `-DGROOVYCHACHA_BOOK=ON` the targets `book` and `book_check` run it. `doc/book/build.sh check` lists the
  sections of the documents that changed since they were carried into the book. `doc/README.md` describes
  the manuscript and its build.
- **Every release carries the book.** With the repository variable `CI_BOOK` unset or `true`, the release
  workflow checks that the book is in step with the documents, builds it from the tagged commit and attaches
  it as `groovychacha-X.Y.Z-book.pdf`, with its SHA-256 in `SHA256SUMS` and an attestation of its build
  provenance. With `CI_BOOK` false, the release carries the book of the latest earlier release that has one,
  unchanged, and its notes say so.
- **The workflow `book.yml`** checks that the book is in step with the documents and builds it on a push of a
  branch that changes the documents, the manuscript or the version, when `CI_BOOK` is not `false`; the PDF is
  the artifact `book` of the run.

### Changed {-}

- **Encryption writes format 1.3.0 when nothing asks**, with a key file of eight keys or a phrase. For
  someone who runs release 1.2.3 or before, write `format=1.2.0` or `format=1.0.0`, with a key file of four
  keys or a phrase.
- **A key file must fit the format** (error 5): four keys for formats 1.2.0 and 1.0.0, eight for format
  1.3.0. The message names the file and what the format needs, as in
  `ERROR#5: Faulty keyfile: four.key (format 1.3.0 needs eight keys)`. After the fourth key, the next line
  that is neither empty nor a comment decides: a key makes the file one of eight keys. A phrase opens every
  format.
- **Error 14** also stops `seal` when two of the three nonces of format 1.3.0 are equal.
- **The control of the fuzzer** (`fuzz_parsers_detects_a_fault`) has ten minutes to find its fault, for a
  busy machine; it ends at its first find, a second or two on an idle one. `fuzz_parsers` keeps its minute.

### Documentation {-}

- **[@Part:program; @part:scheme; @part:implementation; @part:verification]** describe the three formats.
  @Sec:rd-7 has the command that makes a key file of eight keys, the lengths of a phrase for 512 bits, and the
  warning not to give a key file of eight keys to a release before 1.3.0; @sec:vi-8 draws format
  1.3.0.
- **The analysis** (@part:security) gives format 1.3.0 next to the others: the scheme, the cost of an attack, a reduction and a
  bound in @sec:an-3-4 (it reaches 1 at about 2^512 evaluations of HMAC-SHA-512, and its term of the
  permutation of ChaCha20 at about 2^257.3 calls, an event of the derivation and not an attack), the choice
  of HMAC-SHA-512 in @sec:an-5-7, the three streams in @sec:an-7-7, and the speed.
- **@Sec:an-11-1**: the attacks on ChaCha20-Poly1305 beside those on formats 1.2.0 and 1.3.0,
  each with its work, data and memory, XChaCha20-Poly1305 as a key for every file, and the bound for many
  users of Degabriele, Govinden, Günther and Paterson beside those of [@sec:an-3-3; @sec:an-3-4]. [@Sec:rd-2-1; @sec:se-what-groovychacha-is-meant-to-protect]
  point to it.
- **tools/bound_figures.py** checks the figures of [@sec:an-3-4; @sec:an-11-1], and **tools/toy_format.py** runs
  three streams at toy sizes: the keys that fit a block with one, two and three streams, and the distance of
  a block from uniform.
- **The skill make-release** adds a format with a key file of its own size, and its recipe of the fixtures is
  the one that made `test/format-1.3.0/`.

## Version 1.2.3 (2026-12-25) {#sec:cl-1-2-3}

**The file formats are unchanged**: GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0, both read and written,
format 1.2.0 when nothing asks.

### Added {-}

- **A warning about a key file that other users can read**, on Linux and macOS: the program names the file on
  stderr and goes on, with the same exit code. On Windows the access list of the file is not examined and
  there is no warning.
- **A fuzzer for the parsers**, `test/fuzz_parsers.cpp`, with `-DGROOVYCHACHA_FUZZ=ON` (Clang on Linux): libFuzzer
  with both sanitizers over the e-mail text, the container and the phrase, in both formats.
  `tools/check_local.sh` runs it for a minute as its build `fuzz`.

### Changed {-}

- **The output is flushed to the disk before it replaces the target**, on Linux and macOS with the directory
  after it, so that a power failure right after a run does not leave an empty or partial file under the name of
  the output. An output that cannot be flushed is error 2, and the target stays as it is. A device or a FIFO as
  output is written to as it is.

### Documentation {-}

- **@Sec:rd-7**: a command that makes a key file with four random keys on Linux and macOS.
- **@Sec:an-3-3**: the bound covers files of format 1.0.0 made, of any number of key files.
  Every file of that format puts the same messages to its tweak key, so the value of HMAC-SHA-256 under
  one guess of a tweak key serves a call of the permutation of ChaCha20 for every file, and a call counts
  the factor $\omega$: 2, which an attack gains, and a count of the attacker's evaluations at one message
  that give one value. The bound reaches 1 at about 2^255 evaluations up to 2^44 files in all, where
  format 1.2.0 has 2^256.
- **@Sec:an-3-2**: the bounds of both formats count the files that share a salt, at the term
  of a salt and a nonce drawn twice, 2^-161 for 2^32 files.
- **tools/bound_figures.py** checks the values of $\omega$ and the levels of format 1.0.0, and
  **tools/toy_format.py** runs the last step of @sec:an-3-3 for files of format 1.0.0 at toy sizes, with
  an attack that gains the 2 of $\omega$.

## Version 1.2.2 (2026-12-22) {#sec:cl-1-2-2}

**The file formats are unchanged**: GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0, both read and written,
format 1.2.0 when nothing asks. The program is unchanged.

### Documentation {-}

- **@Sec:an-3-3**: the bound for the files of format 1.2.0 of many key files, in a model that
  takes HMAC-SHA-256 for a keyed random function and the permutation of ChaCha20 for a random
  permutation, with no factor of the number of key files: the terms of the attacker's evaluations of the
  two reach 1 at about 2^256 evaluations up to 2^44 files in all, at 2^254.9 for 2^64 files and at
  2^251.2 for 2^96. Its two factors bound the expected largest number of key files that make files with
  one salt and the expected largest number of blocks at one input of ChaCha20, which files that draw one
  nonce share; a search at the nonce of the most files gains the second, and no attack known here gains
  the first. It counts the files that share a salt, within a key file and between key files, and files
  of format 1.0.0 submitted. The other sections that name the bounds or the search for many keys at once
  give its figures.
- **tools/bound_figures.py** checks the figures of [@sec:an-2-1; @sec:an-3-1; @sec:an-3-2; @sec:an-3-3], and the union bounds of
  @sec:an-3-3 against the exact distribution of the largest number of equal draws.
- **tools/toy_format.py** runs format 1.2.0 at toy sizes: the worlds of the derivation of @sec:an-3-3 run
  alike in every run without an event of their lists, and four attacks on the salts and the nonces stay
  within the terms of the bound.

## Version 1.2.1 (2026-12-21) {#sec:cl-1-2-1}

**The file formats are unchanged**: GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0, both read and written,
format 1.2.0 when nothing asks. The program is unchanged. The release is a CI test run: it takes the
release workflow through its builds, tests, interop, attestations and publication on the Linux, macOS and
Windows runners.

### Documentation {-}

- **@Sec:rd-2**: the strength figures are those of the best attacks known.
- **@Ch:threat-model**: the strength figures come from the proofs of @sec:an-3, and it says what
  those proofs assume.

## Version 1.2.0 (2026-12-20) {#sec:cl-1-2-0}

**Format GroovyChaCha 1.2.0 is added**, and encryption writes it when nothing asks. Format 1.0.0 is
unchanged and still read and written (`format=1.0.0`). Releases 1.0.0 to 1.1.1 cannot read files of
format 1.2.0: error 13, and error 8 for an e-mail message.

### Added {-}

- **File format GroovyChaCha 1.2.0.** It is format 1.0.0 with one more input to every tweak: the tweak of
  block i is HMAC-SHA-256 under the tweak key of `"GroovyChaCha 1.2.0 block"`, the salt of the file and i,
  so the salt is in the message of every tweak as well as in the tweak key. The labels and the e-mail tag
  lines carry the name `GroovyChaCha 1.2.0`, and a binary file starts with `G`, `C`, 1, 0x20; the header,
  the sizes, the key derivation, the padding, the tag and the e-mail encoding are those of format 1.0.0.
  With the salt in every message, the tweaks of all files can be replaced by random values at once, whatever
  key made them, and the bound of @sec:an-3-2 for many keys at once comes to about
  4t/2^256 for work t, reaching 1 at about 2^254, where format 1.0.0 reaches 1 at about 2^250. The message
  of a tweak is 48 bytes, which fits one block of SHA-256 as the 32 bytes of format 1.0.0 do: a tweak is
  two compressions in both formats, and the speed is the same.
- **The word `format=` and the variable `GROOVYCHACHA_FORMAT`.** `format=1.0.0` or `format=1.2.0` chooses
  the format that encryption writes; the variable does the same when the word is not given. A value that
  names no format is error 4 (for the variable when encrypting without the word), and `format=` twice is
  error 9, all before a phrase is asked for. A run takes four to seven arguments. Decryption takes the
  format from the magic of a container or from the tag lines of an e-mail text, which must name the
  format of the container between them (error 13); a BEGIN line of one format with the END line of the
  other is error 11.
- **Fixtures of format 1.2.0.** `test/format-1.2.0/` holds a binary file made with `sample.key` and three
  e-mail texts made with phrases (the ASCII and the non-ASCII phrase with Argon2i, the ASCII phrase with
  Argon2id), written once from the text of `hello.gcha` and never regenerated. An implementation of both
  formats that shares no code with the program opens all four.
- **Tests of both formats.** Known answers of the keys, the tweaks and the blocks of format 1.2.0 from that
  implementation, next to those of format 1.0.0; the round trips, the block tests, the residue scan, the
  KDF bytes of a file, the constant-time checks and the interop between the builds (three more cases, made
  with `format=1.0.0`) in both formats; and the function `formats` of `test_e2e` for the word, the variable
  and the files of one format under the magic or the tag lines of the other.

### Changed {-}

- **Encryption writes format 1.2.0 when nothing asks.** Write `format=1.0.0` for someone who runs release
  1.1.1 or before. The same key file and the same phrase open both formats.
- **The documents** describe both formats, among them the analysis, which gives the bound of format 1.2.0 next to that of format 1.0.0. The skill make-release
  adds a format next to the others.

## Version 1.1.1 (2026-12-19) {#sec:cl-1-1-1}

The file format GroovyChaCha 1.0.0 is unchanged. The program is unchanged; the release changes the
workflows, the instructions for the assistants and the documents.

### Changed {-}

- **One CI run for one piece of code.** `build.yml` and `constant-time.yml` run on a push of a branch
  (not on pull requests), `build.yml` only when the push changes more than documents, and a tag starts only
  `release.yml`. A run whose jobs all pass leaves a record named after the fingerprint of the code
  (`tools/ci_record.sh`: every file but the documents); a later run for the same code, as after the merge of
  a branch that passed, skips its jobs. `release.yml` publishes only code that `build.yml` passed. A newer
  push of a branch cancels the run of the one before.
- **The jobs of the workflows.** `build.yml` builds the universal macOS binary on the arm64 and the Intel
  Mac (the preset `universal`, as released), and its static Linux builds run on Ubuntu 22.04 with the
  commands of `release.yml`, so a release dry run is needed only when `release.yml` or a build command of
  the release changes. The macOS sanitizers run in `constant-time.yml`, when the code it checks changes.

### Added {-}

- **A switch for the macOS jobs of the workflows.** The repository variable `CI_MACOS` decides whether
  `build.yml`, `constant-time.yml` and `release.yml` run their macOS jobs: unset or anything but `false`,
  they run; `false`, they are left out. The input `macos` of a run started by hand overrides it. The first
  job of each run decides once, so a rerun keeps the decision. A run without macOS leaves the record
  `build-nomacos` or `constant-time-nomacos`; a later run without macOS accepts either record, a run with
  macOS only that of a run with macOS. A release with macOS needs the record of a run of `build.yml` with
  macOS; a release without macOS has four binaries and four SBOMs, and its notes say that it has no macOS
  binary.
- **Instructions for Claude Code.** `CLAUDE.md` imports `.github/copilot-instructions.md`, and
  `.claude/skills/` links to the skills in `.github/skills/`, so GitHub Copilot and Claude Code read the
  same files.

## Version 1.1.0 (2026-12-17) {#sec:cl-1-1-0}

The file format GroovyChaCha 1.0.0 is unchanged.

### Added {-}

- **macOS on arm64 and x86-64.** The platform layer has a macOS branch (`__APPLE__` in
  `platform_posix.cpp`): `memset_s` for wiping, `getentropy` for random bytes, the free, inactive and
  purgeable pages for the memory check of a phrase, `PT_DENY_ATTACH` against a debugger, and DIT on Apple
  silicon where `sysctl` says the CPU has it. The output carries its temporary name from the start, as
  macOS has no files without a name. The program needs macOS 11 or later.
- **A signed macOS program.** The build signs the program with the hardened runtime and without
  entitlements, ad hoc unless `GROOVYCHACHA_CODESIGN_IDENTITY` names a certificate
  (`GROOVYCHACHA_CODESIGN=OFF` leaves it unsigned); it is compiled with `-fstack-protector-strong` and
  `_FORTIFY_SOURCE=2`. The `hardening` test reads the Mach-O file: every architecture a PIE with the
  stack protector, the architectures asked for, a valid signature with the hardened runtime and no
  `get-task-allow`.
- **The preset `universal`**: one file for arm64 and x86-64 (deployment target 11.0), with the AVX2 code
  for the x86-64 half and the NEON code for the arm64 half.
- **A release binary for macOS**, `groovychacha-X.Y.Z-macos-universal`, signed ad hoc with the hardened
  runtime and not notarized, with its SBOM and attestations; `tools/gen_sbom.sh` describes a Mach-O file
  and its libraries.
- **Workflows on macOS:** `build.yml` builds and tests the presets `ci` and `universal` on `macos-26`
  (arm64) and `macos-15-intel`, runs the sanitizers on `macos-26` and opens the files of every build on
  both Macs; `constant-time.yml` runs the timing test on both; `release.yml` builds the universal binary on
  `macos-26` and opens the files of every release binary with it on both Macs.

## Version 1.0.1 (2026-12-13) {#sec:cl-1-0-1}

The file format GroovyChaCha 1.0.0 is unchanged.

### Changed {-}

- **Linux: the output has no name while it is written.** The file is made without a name in the
  directory of the output (`O_TMPFILE`), gets the name `.groovychacha.tmp.XXXXXX` when it is complete and
  replaces the output right after, so a run that is ended while it writes, by `kill -9` as well, leaves no
  file with plaintext behind. On a file system without such files, or without `/proc`, the temporary file
  has its name from the start and a signal that ends the run removes it. A test kills the program at the
  moment it starts to write.
- **`tools/gen_sbom.sh`** leaves a user name and a token in the URL of the remote out of the SBOM.
- **`tools/fetch_ucd.sh`** gives a downloaded file its name only when its SHA-256 is right.
- **`tools/check_local.sh`** runs from a checkout whose path has spaces or other characters of the shell.

## Version 1.0.0 (2026-12-12) {#sec:cl-1-0-0}

The first release, and file format GroovyChaCha 1.0.0.

### Added {-}

- **Format GroovyChaCha 1.0.0.** One layer of ChaCha20 (RFC 8439) on 256-bit blocks, with a secret 256-bit
  tweak for every block that is the ChaCha20 key of that block, so that every block of every file is
  encrypted by its own instance of the cipher. A block is XORed with the first 32 bytes of the ChaCha20
  keystream block under its tweak, the nonce of the file and the block number as the counter; decryption
  is the same operation. The tweak key, the MAC key and the mask of the length byte are HMAC-SHA-256 under
  the 256-bit key of a labelled message with the random salt of the file, and the tweak of a block is
  HMAC-SHA-256 under the tweak key of a label and the block number. A file is a 36-byte header (magic
  `G C 1 0x00`, the four KDF bytes, a 16-byte salt and a 12-byte nonce), the ciphertext in blocks of 32 bytes
  and a 32-byte HMAC-SHA-256 tag, which is checked before anything is decrypted; the smallest file is
  100 bytes.
- **The key is 256 bits**, as long as the ChaCha20 key of a block: a key file of four
  keys of 16 hexadecimal digits, or a phrase of 20 to 1000 characters through Argon2i (2 GiB, 6 passes,
  4 lanes; the default) or Argon2id (`argon2id`: 2 GiB, 1 pass, 4 lanes). One phrase gives the same keys
  on every system however it was typed (its canonical form, Unicode 18.0.0 NFKC).
- **E-mail style** (`act=em`, `act=dm`) with a CRC-32 over the text between `*BEGIN GroovyChaCha 1.0.0 message`
  and `*END GroovyChaCha 1.0.0 message` lines.
- **The command line** `groovychacha act=e|d|em|dm in=infile out=outfile phrase|key=keyfile [argon2i|argon2id]
  [requirelock]`, the variables `GROOVYCHACHA_ARGON2I`, `GROOVYCHACHA_ARGON2ID` and `GROOVYCHACHA_REQUIRE_LOCK`, and
  error levels 1 to 15.
- **Everything from the standards, in the repository:** ChaCha20 (RFC 8439) as portable constant-time code
  and as vector code (AVX2 on x86-64, eight blocks at once; NEON on arm64, four blocks at once), with the
  same bytes as the result, the vector code chosen when the CPU has it; SHA-256 and HMAC-SHA-256
  (FIPS 180-4, RFC 2104), BLAKE2b, Argon2i and Argon2id (RFC 9106) and CRC-32. No cryptographic library is
  linked. `-DGROOVYCHACHA_SIMD=OFF` builds the portable code only.
- **Linux and Windows on x86-64 and arm64.** A platform layer for each: on Windows the arguments as UTF-16
  (`wmain`), the phrase read from the console without echo and turned into UTF-8 in constant time, Ctrl+Z as
  the end of the input, `BCryptGenRandom`, output through a temporary file that the system deletes if the run
  is ended, locked and wiped memory (`VirtualLock`), no crash dumps of secrets, an access list that keeps
  debuggers of the same user out, mitigation policies against injected code, and DIT on arm64. Files made on
  one system open on every other.
- **Hardening:** keys, phrases and plaintext in wiped and, for secrets, locked memory; no core dumps and no
  debugger of the same user; data-independent timing on arm64 where the CPU has it; an output that replaces
  its target through a temporary file. On Linux stack protector, fortified sources, full RELRO and a
  non-executable stack, with IBT and shadow stack on x86-64 and PAC on arm64 (BTI where every part of the
  program has it); a static PIE with `-DGROOVYCHACHA_STATIC=ON`. On Windows `/GS /sdl /guard:cf /Qspectre`,
  ASLR with high entropy, DEP and CET compatibility on x86-64.
- **Tests, run locally and on the Linux and Windows runners of both architectures:** ChaCha20 against the
  vectors of RFC 8439 on the portable and the vector code, and the two codes against each other; known
  answers for every other primitive and for the keys, tweaks and blocks of the format (computed by an
  implementation outside the program); end-to-end tests of the binary, the memory residue scan, the phrase
  typed into a terminal, and on Windows into a console and through PowerShell 5.1, PowerShell 7 and
  `cmd.exe`; the constant-time checks (Valgrind Memcheck, the disassembly gate and a statistical timing
  test); the hardening of the binary and of the process; the Unicode tables against the Unicode data.
  @Sec:te-1 has the list.
- **Local checks in parallel:** `tools/check_local.sh` runs every build of the local check list at once,
  within the threads and the free memory of the machine, the timing test last and alone. Presets for
  `arm64` (under QEMU), `s390x` (a big-endian test build under QEMU that runs the unit tests and opens files
  with the x86-64 build) and `mingw-x86_64` (the Windows code compiled and linked with MinGW-w64).
- **Workflows:** `build.yml` builds and tests Linux and Windows on x86-64 and arm64 (GCC, Clang, MSVC,
  MinGW, static, portable ChaCha20, sanitizers) and opens the files of each build with every other;
  `constant-time.yml` (Valgrind and the disassembly gate on Linux, the timing test on Linux and Windows) and
  `unicode.yml` run when the code they check changes; `release.yml` builds, tests and publishes a tag.
- **A CycloneDX SBOM** of a built binary: `cmake --build --preset ci --target sbom`.
- **Release binaries** for Linux and Windows on x86-64 and arm64: static PIEs for Linux, and binaries built
  with MSVC with the C++ runtime linked in for Windows 10 and later (not signed with Authenticode, so
  SmartScreen may warn about a downloaded copy). They are built and tested on GitHub's runners of each
  system and architecture, the files of every binary are opened with every other before anything is
  published, and each comes with `SHA256SUMS`, an SBOM and attestations of its build provenance and its SBOM
  (`gh attestation verify`; @sec:se-verifying-a-download).

There is no macOS binary and no macOS runner.
