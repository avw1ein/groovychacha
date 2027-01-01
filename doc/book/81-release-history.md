# Release history {#ch:release-history}

[]{#sec:cl-lead}All notable changes to GroovyChaCha, newest first. Every release says whether the **file format**
changed, because that decides whether files written by one release can be read by another.
A format is named after the release that introduced it. The program reads and writes format
GroovyChaCha 1.4.0; see @sec:rd-1.

The notes of releases 1.0.0 to 1.3.0 are on their GitHub release pages, and in the changelog of the repository
at their tags (`git show v1.3.0:CHANGELOG.md`).

Maintainers: add the entry for a release here before tagging it. The section of the tag's version is
the text of the GitHub Release (the skill make-release, `.github/skills/make-release/SKILL.md`).

## Unreleased {#sec:cl-unreleased}

## Version 1.5.0 (2027-01-01) {#sec:cl-1-5-0}

**The file format does not change**: the program reads and writes format GroovyChaCha 1.4.0, and releases 1.4.0,
1.4.1 and this one open each other's files.

### Added {-}

- **SHA-512 uses the SHA-512 instructions of the CPU** where it has them: on x86-64 (Linux and Windows) and on
  arm64 (Linux, macOS on Apple silicon, and Windows). The program asks the CPU when it runs; on a CPU without them
  it uses the portable code, as release 1.4.1 does, and the files are the same. On one core of an Intel Core
  Ultra 7 265, 16 MiB encrypt at about 317 MB/s at `medium`, 240 MB/s at `high` and 133 MB/s at `max`, where
  the portable SHA-512 gives about 212, 132 and 63 MB/s (@sec:an-13).
- **The CMake options `GROOVYCHACHA_SHA512` and `GROOVYCHACHA_SHA512_REQUIRED`**: the first set to OFF builds the
  portable SHA-512 only, the second stops a build whose compiler cannot make the code for the instructions.
- **Tests of both codes of SHA-512**: against each other on random states and blocks, in the constant-time tests,
  on CPUs without the instructions that QEMU presents, and a check that the program holds the instructions in
  that code only.

### Changed {-}

- **The Linux binaries are built with GCC 14 on Ubuntu 24.04**, and carry its C library, glibc 2.39. GCC 14 and the
  assembler of that system know the SHA-512 instructions of x86-64. Building from source takes any C++11
  compiler; one without the instructions builds the portable SHA-512.

## Version 1.4.1 (2026-12-31) {#sec:cl-1-4-1}

**The file format does not change**: the program reads and writes format GroovyChaCha 1.4.0, and release 1.4.0 and
this one open each other's files.

### Changed {-}

- **SHA-512 writes its padding in one step.** `Sha512::final` fills the end of the last block at once instead of
  byte by byte. The hashes and the files are the same, on every CPU. The keys of the segments are hashes of short
  messages, so the levels with many segments gain: on one core 16 MiB encrypt at about 131 MB/s at `high`, where
  release 1.4.0 has 115 MB/s, and at about 62 MB/s at `max`, where it has 48 MB/s; `medium` takes as long as
  in release 1.4.0 (@sec:an-13).

### Added {-}

- **A known answer for the padding of SHA-512**: the messages of 0 to 256 bytes, against Python's `hashlib`.

## Version 1.4.0 (2026-12-31) {#sec:cl-1-4-0}

**Format GroovyChaCha 1.4.0 is added, and it is the one format that this release reads and writes**, at one
of three levels. Files of releases 1.0.0 to 1.3.0, of formats 1.0.0, 1.2.0 and 1.3.0, open with release 1.3.0
and not with this one (@sec:rd-1-files-of-earlier-releases). Releases 1.0.0 to 1.3.0 cannot read files of
format 1.4.0: error 13, and error 8 for an e-mail message. A file for someone else needs release 1.4.0 or later
on both sides.

### Added {-}

- **File format GroovyChaCha 1.4.0.** Blocks of 64 bytes, each XORed with three whole ChaCha20 keystream
  blocks, one of each of three streams with nonces of their own; the blocks of a *segment* of 2^n blocks share
  three keys, one for each stream. n is a byte of the header, after the KDF bytes, from 0 to 16, and goes into
  the message of the tweak key: HMAC-SHA-512 under K, the 512 bits of a key file of eight keys or of Argon2, of
  `"GroovyChaCha 1.4.0 tweak"`, n, the salt and the three nonces. HMAC-SHA-512 under the tweak key of
  `"GroovyChaCha 1.4.0 segment AB"`, the salt and the number of a segment gives keys A and B of the segment,
  and of `"GroovyChaCha 1.4.0 segment C"`, the salt and half the number key C of two segments. Each stream
  runs at the number of the block as its counter, so within a segment it is ChaCha20 in its standard use, one
  key and one nonce at counters that follow each other. The header has 77 bytes (`G`, `C`, 1, 0x40, the KDF
  bytes, n, the salt and the three nonces), the tag 64 bytes of HMAC-SHA-512, and the smallest file 205
  bytes. Decryption takes n from the file; an n above 16 is error 13 before any key is derived. A search for
  K takes 2^512 guesses, about 2^256 with Grover. From n = 1 on, two known blocks of a segment fix its three
  keys, and a meet-in-the-middle finds them with about 2^512 operations and a table of 2^256 keystream blocks;
  they open the 2^n blocks of that segment ([@sec:an-3; @sec:an-7-8]).
- **The levels `medium`, `high` and `max`**: n = 8, 2 and 0, so 256, 4 and one block of 64 bytes under three
  keys; `medium` when nothing asks. At `max` every block has keys of its own. The word `level=medium`,
  `level=high` or `level=max` chooses one, and without it the variable `GROOVYCHACHA_LEVEL` with the name of a
  level; names may be in capitals. A value that names no level is error 4, and `level=` twice error 9, before
  a phrase is asked; decryption needs no word. On one core 16 MiB encrypt at about 212 MB/s at `medium`,
  115 MB/s at `high` and 48 MB/s at `max` (@sec:an-13).
- **Fixtures of format 1.4.0.** `test/format-1.4.0/` holds `hello.bin`, a message of 152 bytes made with
  `sample.key` at `medium`, three e-mail texts made with phrases (the ASCII and the non-ASCII phrase with
  Argon2i, the ASCII phrase with Argon2id), and `segments.txt`, 300 blocks of text, encrypted at
  n = 0, 1, 5 and 8. `hello.gcha`, the file of the first run (@sec:rd-1-first-run), is the e-mail form of
  `hello.bin`. They are written once and never regenerated. The file at n = 1 comes from an implementation of
  the format that shares no code with the program, and that implementation opens all of them.
- **Tests of format 1.4.0.** Known answers of the tweak key at several n, the keys of segments, runs of
  blocks across the ends of segments and across the wrap of the counter, and three containers, from that
  implementation; the segment of every block for every n from 0 to 16; the round trips at every level and
  around the segments of `high` and `medium`, the block tests, the levels on the command line, the residue
  scan, the constant-time checks, the fuzzer, which seals at n from 0 to 16, and the interop between the
  builds: fourteen cases at the three levels.

### Changed {-}

- **Encryption writes format 1.4.0**, with a key file of eight keys or a phrase, at `medium` when nothing
  asks, and decryption reads format 1.4.0 alone. A binary file of format 1.0.0, 1.2.0 or 1.3.0 is error 13,
  as any data that is not of format 1.4.0, and the e-mail text of one is error 8.
- **A key file has eight keys**, when encrypting and when decrypting. A key file of four keys is error 5, as
  in `ERROR#5: Faulty keyfile: four.key (eight keys of 16 hexadecimal digits needed)`. `sample512.key` is
  renamed `sample.key`, and the sample key file of four keys is removed.
- **The CRC of the e-mail form is eight hexadecimal digits** in the place of a signed decimal number, as in
  `*END GroovyChaCha 1.4.0 message, CRC: C000E5B5`, read in either case; a CRC that is not eight hexadecimal
  digits is error 12, as one that does not match.
- **The word `format=` is unknown to the program**, error 4 as any word that it does not know, and the
  variable `GROOVYCHACHA_FORMAT` is not read.
- **SHA-256 and HMAC-SHA-256 are removed**: every key and the tag come from HMAC-SHA-512.
- **The vector code of ChaCha20 is chosen once per run**: `chacha20_vector_available` asks the CPU at its
  first call and keeps the answer.

### Documentation {-}

- **[@Part:program; @part:scheme; @part:implementation; @part:verification] and @ch:threat-model** describe
  format 1.4.0 alone. @Sec:rd-1 has the word `level=` and the variable `GROOVYCHACHA_LEVEL`, @sec:rd-2-5 the
  cost of each level, @sec:rd-4 the keys of a segment, and @sec:rd-1-files-of-earlier-releases the files of
  earlier releases. @Ch:pictures draws one block of format 1.4.0 from the key file or the phrase to the
  ciphertext: the container with the byte n, the messages of the keys of a segment, a segment through three
  streams and the work at each level.
- **The analysis** (@part:security) gives the argument for format 1.4.0 and a reduction in @sec:an-3, the
  bound for many key files in @sec:an-3-2, the meet-in-the-middle over the three keys of a segment and its
  quantum form in @sec:an-7-8, the data that a key gives beside the published attacks and beside
  ChaCha20-Poly1305 in @sec:an-11-1, and the counts and the speed of every level in @sec:an-13.
- **tools/bound_figures.py** checks the figures of the bounds and of
  [@sec:an-7-7; @sec:an-7-8; @sec:an-11-1; @sec:an-13], and **tools/toy_format.py** runs the format at toy
  sizes: the steps of the bound of @sec:an-3-2, and the counts of the keys that fit a block and the
  meet-in-the-middle over the keys of a segment of [@sec:an-7-7; @sec:an-7-8].
- **The skill make-release** describes the one format, and how a later format is added next to it; its recipe
  of the fixtures names those of `test/format-1.4.0/`.
