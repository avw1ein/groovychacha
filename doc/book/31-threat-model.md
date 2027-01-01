# Threat model {#ch:threat-model}

## What GroovyChaCha is meant to protect {#sec:se-what-groovychacha-is-meant-to-protect}

A file at rest, against someone who gets the encrypted file and has no key: 512-bit blocks, each XORed
with three ChaCha20 keystream blocks under three secret 256-bit keys of its segment, with three random
nonces per file, and HMAC-SHA-512 over everything. The tag is checked before anything is decrypted, and
in phrase mode the key comes from Argon2i (or Argon2id on request) with 2 GiB of memory and a random
salt. @Part:security gives the reasoning. **The construction has not been reviewed by
others, and it is not a standard.**

HMAC-SHA-512 with a 512-bit key makes the keys of the segments and the authentication key of every
file from all key bits and a random salt, and the keys of the segments from the three nonces and n as
well; with the random nonces, every segment has instances of the cipher of its own.

The strength rests on two things: HMAC-SHA-512 with a 512-bit key as a pseudorandom function, and
ChaCha20 turning the keys of a segment into keystream that cannot be told from random, with every
ChaCha20 key used for the 2^n blocks of one segment only. With a key file of random keys a key search
takes about 2^512 guesses, about 2^256 on a quantum computer, with one file and negligible memory.
Someone who knows the plaintext of a block sees the XOR of three whole keystream blocks under the three
keys of its segment. At `max` those keys serve that block alone, and about 2^256 sets of three keys fit
any block, so a known block does not give its keys away; that takes ChaCha20 not to be a group. At
`medium` and `high` the three keys serve the 2^n blocks of a segment, and two known blocks of one segment
fix them: a meet-in-the-middle finds them with about 2^512 steps and memory for 2^256 keystream blocks,
the level of the key search, and they open that segment of that file alone, 16 KiB at `medium`. The
published attacks on ChaCha reach 7.5 of its 20 rounds and need many keystream blocks of one key, 2^27
at the least; a key makes 256 at `medium` and 4 at `high`. **The strength figures are estimates.**

A salt used twice, a chance of about 2^-193 for 2^32 files, gives two files one MAC key and nothing
else, since the tweak key, which makes the keys of the segments, takes the three nonces and n as well.
The salt and all three nonces used twice at the same level, a chance of about 2^-544 for a pair of files
and an even chance near 2^272 files, would XOR the two files with the same keystream and leave the XOR
of their plaintexts open: a key and a nonce used twice, which no use of ChaCha20 withstands.

A flipped ciphertext bit flips the same plaintext bit, as in any stream cipher; the tag check
before decryption is what refuses a changed file. The program draws the salt and the nonces itself
for every file and has no option to fix them; code that reuses the cipher with keys of its own, or
with a fixed salt or nonce, is outside what is described here.

If you need a reviewed construction, use ChaCha20-Poly1305 or AES-256-GCM from a reviewed library.
GroovyChaCha has ChaCha20 at its core, and that does not make it one: the construction around
ChaCha20 is GroovyChaCha's own. @Sec:an-11-1 puts the attacks on
ChaCha20-Poly1305 beside those on GroovyChaCha at its three levels, each with its work, data and memory.

## What it does not protect against {#sec:se-what-it-does-not-protect-against}

- **A guessable phrase.** The phrase is chosen by a person: every guess costs the attacker one
  Argon2 run with 2 GiB of memory, on one file, and no more.
  The cipher cannot be stronger than the phrase, and a sentence that a person can remember carries
  1 to 1.5 bits per character, far below the 512 bits of a key file. Use a random string from a password manager, or a key file with eight random keys
  (@sec:rd-7).
- **A key file in a release before 1.3.0.** Releases 1.0.0 to 1.2.3 read the first four keys of a key
  file of eight and encrypt with those as a key of 256 bits. A file made that way puts half of the key
  behind a search of 2^256, and every other file of that key file behind a search of 2^256 more. The
  same holds for a key file of eight keys made by adding four keys to a key file of four that was used
  (@sec:rd-1-files-of-earlier-releases).
- **Someone who can run code as you, or as root or an administrator.** That person can read the process's memory, the
  file you typed the phrase into, the plaintext before and after. The measures against debuggers
  and dumps (@sec:rd-8) are mitigations, not boundaries.
- **Swap and hibernation.** Keys and the phrase are locked in RAM as far as the system allows, but
  the 2 GiB table and your data usually cannot be, and a hibernation file holds all of RAM. Use
  encrypted swap or an encrypted disk, and do not hibernate while you work with secrets. On Linux, where
  the limit allows 2 GiB, the table is a `memfd_secret` mapping, which is never swapped and blocks
  hibernation while it exists; macOS and Windows have no such mapping, so there the table can be
  paged out unless it is locked; `requirelock` on the command line, or `GROOVYCHACHA_REQUIRE_LOCK=1`,
  makes the program stop (error 15) when it cannot lock the table.
- **Timing and cache observation on a shared machine.** ChaCha20 (the portable code and the
  vector code, AVX2 and NEON), SHA-512 (the portable code and the SHA-512 instructions) and HMAC, BLAKE2b, the key derivation, the cipher
  at every level, the padding, the MAC compare, the key file decoding, Argon2i and the canonical form of a phrase (the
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
  pipes ASCII unless told otherwise, @sec:rd-7). A random ASCII phrase
  avoids both.
- **Deletion.** The original file stays where it is.

## What has not been verified {#sec:se-what-has-not-been-verified}

No part of GroovyChaCha has been reviewed by anyone outside the project: the ChaCha20 code (portable,
and the vector code for AVX2 and NEON), SHA-512 and HMAC-SHA-512 (the portable code copied from SillyDES, a program by the
same author, and the code with the SHA-512 instructions of x86-64 and arm64), the three streams, the segments, the key derivation and the format itself are this
project's own work. The tests check the primitives against the vectors of their standards, the two
implementations of ChaCha20 and of SHA-512 against each other, and the keys, the cipher and the files at every level
against known answers computed by an independent implementation; they do not show that the
construction is sound.

The strength figures come from proofs in @part:security that rest on assumptions about
the two primitives, as the proofs of the standard modes do; the quantum figure, 2^256, is a count of
Grover's algorithm, not a proof. What the proofs assume is not proved: that HMAC-SHA-512 gives keys that
are independent, and that the 2^n blocks of the three keys of a segment at counters that follow each
other cannot be told from random (the published analysis of ChaCha20 is of one key that makes many
keystream blocks, and it reaches 7.5 of the 20 rounds). @Sec:an-3-1 derives the
confidentiality and the integrity of a file from these two assumptions, for a key file; its bound
loses a factor of the number of keys that it replaces, and for the blocks that one core encrypts in a
year it reaches 1 at a work of about 2^217.4 at `medium`, if the search for a key is the best attack on
each key. @Sec:an-3-2 bounds the files of any number of key files, with no factor of their number, in a
model that takes HMAC-SHA-512 for a keyed random function and the permutation of ChaCha20 for a random
permutation, which neither of them is, against an attacker without a quantum computer. Its terms reach
1 at about 2^512 evaluations of HMAC-SHA-512 and at about 2^257.3 calls of the permutation up to 2^44
files in all. At `max` the term of the calls counts an event of the derivation and not an attack; at
`medium` and `high` it is reached by a search for the keys of a segment with two known blocks, about
2^258.6 calls in a work of about 2^512. Nobody else has checked these derivations. The figures for
ChaCha20 are those of the papers that @sec:an-10 names, some of them known from their abstracts only,
and this project has made no cryptanalysis of ChaCha20 of its own.

Named, because the test machines cannot show them (details in @part:verification):

- the program on arm64 CPUs other than those of GitHub's arm64 runners: there the tests run
  natively (`build.yml`), and so do the constant-time checks with Valgrind, the disassembly report
  and the timing test (`constant-time.yml`, when the code they check changes). Locally the arm64
  build is cross-built on x86-64 and its tests run under QEMU user mode, where Valgrind does not run
  and a timing test means nothing; the disassembly report covers arm64 there too;
- on arm64: that the data-independent timing mode (DIT) is switched on by a CPU that has it, that
  BTI is enforced where the file carries the marker (QEMU enforces it, as an arm64 CPU with BTI
  does; whether the kernel maps the program `PROT_BTI` is not observed). The marker is in the file
  when every part of the program has BTI: in a build with a C library built for BTI, and not in the
  release binary, whose static C library (that of Ubuntu 24.04) has none, and the `memfd_secret` mapping, which QEMU does not provide;
- error 7 under a limit on the address space on arm64: QEMU does not hold the guest to such a
  limit, so that test is skipped there;
- the `memfd_secret` mapping of the 2 GiB table itself: the test machine has a lock limit far below
  2 GiB, so only the fallback and a mapping of 2 MiB are exercised;
- the program on a real x86-64 CPU without AVX2: every test machine has it. That a normal build takes the
  portable code of ChaCha20 and SHA-512 on a CPU without AVX2 or without the SHA-512 instructions is seen on
  CPUs that QEMU presents, and a build without the other code (`-DGROOVYCHACHA_SIMD=OFF
  -DGROOVYCHACHA_SHA512=OFF`) runs the whole suite on the portable code;
- the SHA-512 instructions of x86-64 under Valgrind, which does not know them: that this code has no branch
  and no address that depends on a secret rests on its source, on the disassembly report, in which its only
  branches count rounds and blocks, and on the timing test on a CPU that has the instructions;
- the SHA-512 instructions of x86-64 under Windows: the code is compiled there, and whether it runs depends on
  the CPU of the runner, which the output of the unit tests says;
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
