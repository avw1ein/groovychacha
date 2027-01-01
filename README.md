# GroovyChaCha 1.5.0

Copyright (C) by Andy van Wezel, 2026-2027.
Released under the MIT License (see [LICENSE](LICENSE)).

## Contents

- [Introduction](#introduction)

1. [Quick start](#1-quick-start)
2. [Why use GroovyChaCha?](#2-why-use-groovychacha)
3. [How does it work?](#3-how-does-it-work)
4. [The encryption scheme](#4-the-encryption-scheme)
5. [How to use GroovyChaCha with e-mail software](#5-how-to-use-groovychacha-with-e-mail-software)
6. [How to use GroovyChaCha normal style](#6-how-to-use-groovychacha-normal-style)
7. [Keys](#7-keys)
8. [Intramural security](#8-intramural-security)
9. [Error levels](#9-error-levels)
10. [Disclaimer](#10-disclaimer)

What each release contains is in [CHANGELOG.md](CHANGELOG.md). See also [VISUALIZATION.md](VISUALIZATION.md) for diagrams of one block going through the cipher, [STRUCTURE.md](STRUCTURE.md) for the code layout, [TESTING.md](TESTING.md) for the tests and how to run them, and [SECURITY.md](SECURITY.md) for the threat model and how to report a problem. All of it is also one book, a PDF that stands alone, reads from start to end and comes with every release after 1.2.3; [doc/README.md](doc/README.md) says how it is made.

The security reasoning is in [ANALYSIS.md](ANALYSIS.md): the costs of the attacks in work, data and memory, the key derivation, the phrase, the three streams and the keys of a segment, ChaCha20, and the choice of the key length and of the hash function. The analysis was done by AI models from the published literature, with Claude Opus 5.5, which took over from Claude Mythos 5.2 because of recently introduced cryptanalysis content blocks. It is not an independent review.

---

## Introduction

**THIS IS A HOBBY PROJECT**

GroovyChaCha gives you a way to protect your data, whether you keep it at home or send it throughout the world. The program provides two sorts of output, High-ASCII and Low-ASCII. You can use the first for security at home. The second one is aimed at e-mail.

It runs on Linux, macOS and Windows, each on x86-64 and arm64, and a file made on one of them opens on every other, with a key file or with a phrase typed in any language: the same phrase gives the same keys on every system. Section 1 shows how to get it or build it.

The program writes and reads file format 1.4.0, which is built on ChaCha20, the stream cipher of RFC 8439. It is a 512-bit cipher under a 512-bit key: every 512-bit block is XORed with three ChaCha20 keystream blocks, made with three secret 256-bit keys and a nonce for each, and the file is authenticated with HMAC-SHA-512. Three keys serve a *segment* of 2^n blocks, and the *level* of an encryption sets n: 256 blocks at `medium`, the default, 4 at `high` and one at `max`, where every block has keys of its own. See section 2 for the reasoning behind these choices.

Every cryptographic algorithm in GroovyChaCha is implemented in this repository from its published standard; the program links no cryptographic library. ChaCha20 follows RFC 8439, SHA-512 FIPS 180-4, HMAC RFC 2104, BLAKE2b RFC 7693, Argon2i and Argon2id RFC 9106, and the CRC-32 is the IEEE 802.3 polynomial used by zlib. Each implementation is checked against the test vectors of its standard by the tests (`ctest`). ChaCha20 is implemented twice, with the same bytes as the result: as portable code that runs on every CPU, and as vector code (AVX2 on x86-64, eight blocks at once; NEON on arm64, four blocks at once), which the program uses when the CPU it runs on can run it. So is SHA-512: as portable code, and with the SHA-512 instructions of x86-64 and arm64 where the CPU has them. The one piece of outside material is data: the Unicode tables behind the canonical form of a phrase (section 7), generated from the Unicode Character Database into a source file; the normalisation itself is implemented here too, from Unicode Standard Annex #15, and passes the complete conformance file of that standard. The SHA-512 code is copied from SillyDES, a program by the same author. Only the composition of these pieces is GroovyChaCha's own: the three streams around ChaCha20, the segments and the way the keys of a file are made, all described in section 4.

Features:

- Three ChaCha20 streams on a 512-bit block, each with a secret 256-bit key and a nonce of its own; three keys serve a segment of 256 blocks (`level=medium`, the default), 4 blocks (`level=high`) or one block (`level=max`), and every segment of every file has keys of its own.
- A 512-bit key: a key file of eight 64-bit keys, or 512 bits derived from a phrase.
- HMAC-SHA-512 authentication (512-bit key and tag), checked before decryption.
- CRC-32 check on e-mail output.
- Key phrase (Argon2i, or Argon2id on request, 2 GiB of memory, salted) or key file.
- One phrase gives the same keys on every system, however it is typed (Unicode NFKC).
- Constant-time ChaCha20: only additions, XORs and fixed rotations, no key- or data-dependent memory access or branch. The same holds for the phrase on its way to the key derivation.
- Linux, macOS and Windows on x86-64 and arm64, the same file format: files made on one open on every other.
- Self-contained: ChaCha20, SHA-512, HMAC, BLAKE2b, Argon2i, Argon2id and CRC-32 are implemented from their standards, with no external cryptographic library.
- Easy to use.
- Expensive to guess: every guess at a phrase costs 2 GiB of memory and about 7.7 seconds, or about 1.8 seconds for a file made with Argon2id. Encryption runs at about 317 MB/s at `medium`, 240 MB/s at `high` and 133 MB/s at `max` on a CPU with SHA-512 instructions, and about 212, 132 and 63 MB/s with the portable SHA-512 that a CPU without them runs (section 2.5).

---

## 1. Quick start

GroovyChaCha has no dependencies. It needs only a C++11 compiler and CMake; it uses nothing beyond the C++ standard library and the system headers. It is for 64-bit Linux, macOS (11 or later) and Windows on x86-64 and arm64.

### Get the program

**Download.** The [releases](https://github.com/avw1ein/groovychacha/releases) carry a binary for each system, `groovychacha-X.Y.Z-linux-x86_64`, `groovychacha-X.Y.Z-linux-arm64`, `groovychacha-X.Y.Z-macos-universal`, `groovychacha-X.Y.Z-windows-x86_64.exe` and `groovychacha-X.Y.Z-windows-arm64.exe`, with `SHA256SUMS`, an SBOM and two attestations for each. The Linux binaries are static: they run on any 64-bit Linux, whatever its C library; make one executable (`chmod +x`) and copy it to a directory in your `PATH` as `groovychacha`. The macOS binary is one file for Apple silicon and Intel Macs with macOS 11 or later, signed ad hoc with the hardened runtime and not notarized: make it executable, copy it to a directory in your `PATH` as `groovychacha`, and since Gatekeeper refuses a downloaded copy that is not notarized, remove the quarantine mark once you have checked it (`xattr -d com.apple.quarantine groovychacha`). The Windows binaries run on Windows 10 and 11 and carry their C++ runtime, so they need nothing else; copy one to a folder in your `PATH` as `groovychacha.exe` and run it from PowerShell, Windows Terminal or `cmd.exe`. A release built without macOS has no macOS binary, and its notes say so: on a Mac, take the binary of an earlier release or build it yourself. Every release from 1.3.0 on also carries the book, `groovychacha-V-book.pdf`: everything that these documents say, as one PDF, with its SHA-256 in `SHA256SUMS` and an attestation of its build provenance. V is the release whose workflow built it; a release made without a new book carries the book of an earlier release, unchanged, and its notes say so. No binary is signed with a key of its own, the Windows binaries carry no Authenticode signature and the macOS binary is not notarized, so SmartScreen and Gatekeeper may warn about a downloaded copy; [SECURITY.md](SECURITY.md) says how to check a download. Or build it yourself.

**Build.** The repository is public: clone it (`git clone https://github.com/avw1ein/groovychacha.git`) and build the program from source. The steps are three: configure, build, test (the tests need 2 GiB of free memory).

```sh
# needs g++ or clang++ and cmake (3.21 or newer for the presets); use your distribution's packages
cmake --preset ci
cmake --build --preset ci
ctest --preset ci
```

The program is `build/ci/groovychacha`. The preset `ci` treats every compiler warning as an error; `default` builds the same program without that. The program uses the C and C++ libraries of your system; add `-DGROOVYCHACHA_STATIC=ON` to the first command to link them in (a static PIE that needs nothing from the system; it needs the static C and C++ libraries, which the compiler packages usually bring). Copy it to a directory in your `PATH`, or run it as `./build/ci/groovychacha`.

*arm64*

On an arm64 Linux machine the commands above build and test the program natively. On x86-64 the preset `arm64` cross-builds it, and its tests run under QEMU user mode:

```sh
# needs g++-aarch64-linux-gnu, qemu-user and qemu-user-binfmt
cmake --preset arm64
cmake --build --preset arm64
ctest --preset arm64
```

The program is `build/arm64/groovychacha`. The test preset sets `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu`; to run the cross-built program yourself under QEMU, set it too.

*macOS*

On a Mac the build needs Apple clang (the Command Line Tools) and CMake; the presets use Ninja:

```sh
xcode-select --install                 # Apple clang, once
brew install cmake ninja               # or the installers from cmake.org and ninja-build.org
cmake --preset ci                      # for this Mac only
cmake --preset universal               # instead: one file for Apple silicon and Intel (macOS 11 or later)
cmake --build --preset ci              # or: --preset universal
ctest --preset ci                      # or: --preset universal
```

The program is `build/ci/groovychacha` (or `build/universal/groovychacha`), signed ad hoc with the hardened runtime as part of the build; `-DGROOVYCHACHA_CODESIGN_IDENTITY="Developer ID Application: ..."` signs it with a certificate of your own instead, and `-DGROOVYCHACHA_CODESIGN=OFF` leaves it unsigned. A universal program runs the slice of the Mac it is on, so `ctest` tests that slice.

*Windows*

On Windows the build needs Visual Studio (2022 or later, with the C++ workload) or its Build Tools, and CMake; run the commands in a Developer PowerShell or Developer Command Prompt (`ctest` needs 2 GiB of free memory as well):

```powershell
cmake -S . -B build -DGROOVYCHACHA_WERROR=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The program is `build\Release\groovychacha.exe`, with the C++ runtime linked in. MinGW-w64 GCC builds it too (MSYS2 UCRT64: `cmake -S . -B build -G Ninja`). On Linux, the preset `mingw-x86_64` compiles and links the Windows program with MinGW-w64 (`g++-mingw-w64-x86-64`) without running it.

*Vector code*

The build holds two implementations of ChaCha20: portable code for every CPU, and vector code (AVX2 on x86-64, eight blocks at once; NEON on arm64, four blocks at once). The program decides when it runs: on x86-64 it uses the vector code when the CPU has AVX2 and the system has enabled it, and the portable code otherwise; every arm64 CPU has NEON. The files are the same either way. SHA-512 has two implementations as well: portable code for every CPU, and code with the SHA-512 instructions that newer CPUs have (on x86-64 Intel's Arrow Lake and Lunar Lake, for example, and no Mac with an Intel CPU; on arm64 Apple silicon and many server CPUs). The program asks the CPU when it runs and uses the portable code where the instructions are not there. To build the code for x86-64 takes GCC 14, Clang 17 or a Visual Studio that has the intrinsics; with an older compiler the build has the portable SHA-512 only, and says so when it is configured. Add `-DGROOVYCHACHA_SIMD=OFF` to the configure command to build the portable ChaCha20 only, and `-DGROOVYCHACHA_SHA512=OFF` for the portable SHA-512 only.

**Verifying a build.** `cmake --build --preset ci --target sbom` writes `build/ci/groovychacha.cdx.json`, a CycloneDX SBOM of the program with its SHA-256; [SECURITY.md](SECURITY.md) says more, and how to verify a download.

**Systems and tests.** The tests run locally first: the unit tests, the end-to-end tests with the real program (a phrase typed into a terminal included), a search of the exited process's memory for secrets, and a check that files made by the x86-64 build, the arm64 build and a big-endian s390x build open in the others. The arm64 and s390x builds are tested under QEMU user mode unless they are built on such a machine, and the Windows code is compiled and linked. GitHub's Linux, macOS and Windows runners, x86-64 and arm64, then run the tests natively on every push of code to a branch, the Windows ones with a phrase typed into a console and piped by PowerShell and `cmd.exe`, and open the files of every build with every other; the release binaries are built and tested there. The macOS code is compiled and run on those runners only. What depends on your setup (your terminal, your shell profile, a machine with less than 2 GiB free) is not covered. [TESTING.md](TESTING.md) says what is tested and what is not.

### First run

For a quick e-mail-style demonstration:

```sh
./groovychacha act=dm in=hello.gcha out=hello.txt key=sample.key
cat hello.txt
```

On Windows, in PowerShell (in `cmd.exe` the program is `groovychacha.exe` and `type` shows a file):

```powershell
.\groovychacha.exe act=dm in=hello.gcha out=hello.txt key=sample.key
Get-Content hello.txt
```

`hello.txt`, `hello.gcha` and `sample.key` are ASCII files. `hello.gcha` is a message in e-mail style, made with the eight keys of `sample.key` at the level `medium`; a file says its level, so decryption needs no word for it. The examples in this README are written for a Unix shell (Linux, macOS); on Windows the program is `groovychacha.exe`, and the arguments are the same. On Linux and macOS a run with `sample.key` usually prints `WARNING: other users can read the key file: sample.key`: the file is public and has the mode of any other file of a checkout (section 7).

For a quick demonstration in normal style, encrypt and decrypt a file:

```sh
./groovychacha act=e in=myfile out=myfile.gcha key=sample.key
./groovychacha act=d in=myfile.gcha out=myfile.out key=sample.key
```

To see how to make a key file:

```sh
cat sample.key
```

To get help:

```sh
./groovychacha
```

### The command line

```
groovychacha act=e|d|em|dm in=infile out=outfile phrase|key=keyfile
         [level=medium|high|max] [argon2i|argon2id] [requirelock]
```

Every run needs the first four: what to do (`act=e` encrypts, `act=d` decrypts, `act=em` and `act=dm` do the same in e-mail style, sections 5 and 6), the input file, the output file, and `phrase` or `key=` with a key file (section 7). The other three are optional words. The arguments may stand in any order, and each may be given once; a run takes four to seven arguments, and fewer or more is error 3.

| Word | Variable in the environment | Used when | What it does |
|---|---|---|---|
| `level=medium`, `level=high`, `level=max` | `GROOVYCHACHA_LEVEL=medium`, `GROOVYCHACHA_LEVEL=high`, `GROOVYCHACHA_LEVEL=max` | encrypting | Sets how many 512-bit blocks share their three ChaCha20 keys: 256 (`medium`), 4 (`high`) or 1 (`max`). Without the word or the variable the level is `medium` (see "The file format" below and section 2.5). |
| `argon2i` | `GROOVYCHACHA_ARGON2I=1` | encrypting with `phrase` | Derives the key from the phrase with Argon2i (2 GiB, 6 passes, 4 lanes). This is also what happens without a word (section 7). |
| `argon2id` | `GROOVYCHACHA_ARGON2ID=1` | encrypting with `phrase` | Derives the key with Argon2id (2 GiB, 1 pass, 4 lanes), which is about four times faster (section 7). |
| `requirelock` | `GROOVYCHACHA_REQUIRE_LOCK=1` | with `phrase`, both ways | Stops with error 15 if the 2 GiB of the phrase derivation cannot be locked in RAM (section 8). |

- A variable counts when its value is exactly `1`; `GROOVYCHACHA_LEVEL` counts when it is set and not empty, and its value must then name a level, `medium`, `high` or `max`, or encryption stops with error 4 before the phrase is asked for. The name of a level may be written in capitals, in the word and in the variable.
- A word goes before a variable: `argon2id` gives Argon2id when `GROOVYCHACHA_ARGON2I=1` is set, and `level=max` gives `max` when `GROOVYCHACHA_LEVEL=high` is set. When both `GROOVYCHACHA_ARGON2I=1` and `GROOVYCHACHA_ARGON2ID=1` are set and no word is given, Argon2i is used.
- For `requirelock` the word or the variable is enough.
- `argon2i` together with `argon2id` is error 9.
- `phrase` together with `key=` is error 9: the key comes from the phrase or from the key file, and a key file next to a phrase would not be used.
- `argon2i` or `argon2id` when encrypting with `key=` is error 10: there is no phrase. The two variables are ignored with `key=`.
- `level=` with a value that names no level is error 4, when encrypting and when decrypting; `level=` twice is error 9.
- There is no word for a format: the program writes format 1.4.0. `format=`, as every word that the program does not know, is error 4, and `GROOVYCHACHA_FORMAT` is not read.
- A key file holds eight keys (section 7). One that does not is error 5, when encrypting and when decrypting.
- Decryption needs none of the words. The file says its level, and for a phrase which Argon2 variant made its key; `level=`, `argon2i` and `argon2id` given when decrypting change nothing, and `GROOVYCHACHA_LEVEL` is not read.

Section 9 lists the error levels.

### The file format

A file format has its own version, which is separate from the program's. A format is named after the release that introduced it, and later releases that read it keep that name. The program writes and reads format 1.4.0. A binary file of it starts with the bytes `G`, `C`, 1, 0x40 (the major version of the format, then minor times 16 plus patch), and an e-mail message with the line `*BEGIN GroovyChaCha 1.4.0 message`.

| | Format 1.4.0 |
|---|---|
| Cipher | three ChaCha20 streams on a 512-bit block, with three 256-bit keys per segment of 2^n blocks, made from the salt and the segment number, and a nonce for each stream |
| Key | 512 bits: a key file of eight keys, or Argon2 output from a phrase |
| Authentication | HMAC-SHA-512, 512-bit key and tag |
| n | written as 8 (`medium`, the default), 2 (`high`) or 0 (`max`); read from the header of the file, from 0 to 16 |
| Read by | release 1.4.0 and later |
| Smallest file | 205 bytes |

The format is frozen: a change to the bytes of a file or to their meaning is a format with a name and magic bytes of its own, added next to this one. Which values of n the program writes is not part of the format: a file holds its n, and a release that reads the format reads every n from 0 to 16.

The rules that turn a typed phrase into a key (section 7) are part of the format. They make a phrase give the same key on every system, and they stay as they are for as long as the format is read.

### Files of earlier releases

The file formats GroovyChaCha 1.0.0, 1.2.0 and 1.3.0 are supported up to release 1.3.0, which reads all three; this release reads none of them, and stops at such a file with error 13 and at its e-mail text with error 8. To keep such a file, decrypt it with release 1.3.0 and encrypt the plain text again with this release. Should a security problem be found that concerns them, a fix can come as a release from a branch of release 1.3.0. Never give a key file of eight keys to a release before 1.3.0: it reads only the first four keys, and a file made that way is protected by those 256 bits alone. For the same reason, never make a key file of eight keys by adding four keys to a key file of four that has been used: make a new one (section 7).

---

## 2. Why use GroovyChaCha?

### 2.1 In short

What you get, with a key file of random keys:

- **A 512-bit key.** Every guess at the key is checked on the authentication tag of a file. The best approach known is to try every key: about 2^512 guesses, or about 2^256 steps on a quantum computer (Grover's algorithm), each checked on one file, with negligible memory. These are the figures of a 512-bit key. A block is encrypted under three ChaCha20 keys of 256 bits at once, and at `max`, where every block has keys of its own, about 2^256 sets of three keys fit any block, so a known block does not give its keys away. At `medium` and `high` the keys of a segment serve its 2^n blocks, and two known blocks of one segment fix them: the search for them takes about 2^512 steps and memory for 2^256 keystream blocks, the level of the key search, and opens that segment alone (section 2.3).
- **Authentication.** A file that is changed, damaged or opened with the wrong key is refused before anything is decrypted.
- **Expensive guessing of a phrase.** One guess at a phrase takes 2 GiB of memory and about 7.7 seconds, or about 1.8 seconds when the file is made with Argon2id (section 2.5).

What you pay:

- **Review.** GroovyChaCha is a hobby project, and no person has reviewed the construction. The figures above are those of the best attacks known: no attack on the scheme is known that does better than trying every key. How far they are proven, and from which assumptions, is in [ANALYSIS.md](ANALYSIS.md), section 3, an analysis done by AI models, its latest update with Claude Opus 5.5. They hold for a key file of random keys; with a phrase, the phrase sets the strength (section 7). The bounds of section 3 of the analysis reach about 2^512 evaluations of HMAC-SHA-512 but only about 2^257 calls of ChaCha20. At `max` the second figure counts an event of the proof, not an attack; at `medium` and `high` the search for the keys of a segment makes about 2^258.6 such calls, in a work of about 2^512. The best attack known is the key search of 2^512 at every level.

If you need a standard, reviewed construction, use ChaCha20-Poly1305 or AES-256-GCM from a reviewed library. GroovyChaCha has ChaCha20 at its core, and that does not make it a standard mode: the three streams around ChaCha20, the keys of a segment and the key derivation are GroovyChaCha's own. [ANALYSIS.md](ANALYSIS.md), section 11.1, puts the attacks on ChaCha20-Poly1305 beside those on GroovyChaCha at its three levels, each with its work, data and memory.

### 2.2 Where the strength comes from

Two things carry it:

- **HMAC under all key bits.** From the 64 key bytes and the random salt of a file, HMAC-SHA-512 makes the key of the authentication tag and the mask of the length byte, and with the three random nonces of the file and n the key of the keys of the segments as well. Each of them depends on every key bit, and a guess at the key is checked on the tag. So no part of the key can be tested on its own: a guess needs all 512 bits. That is where the figure 2^512 comes from: the key length of HMAC-SHA-512 as the program uses it.
- **Cipher instances of their own for every segment.** Every segment of 2^n blocks has three ChaCha20 keys of its own, one for each stream, and every stream a random nonce of its own, so every segment of every file is encrypted by ChaCha20 instances of its own. The program draws the salt and the nonces for every encryption, and no option switches that randomness off (section 4). An attacker therefore gets little of any instance: no keystream of a single key is seen at all, only the XOR of the three keystream blocks of a block, and a key makes 2^n keystream blocks at counters that follow each other, 256 at `medium`, where the published attacks on reduced-round ChaCha need 2^27 or more of one key. This is a limit on data, not on computing, and it is the one that no budget moves. An attacker can add machines to try more keys. Keystream of an instance is made by your machine only, and it makes no more than that. The stated strength depends on this rule.

### 2.3 Why ChaCha20

GroovyChaCha uses ChaCha20 as RFC 8439 specifies it: a 256-bit key, a 96-bit nonce and a 32-bit block counter, giving 64 bytes of keystream per block function. Every block of 64 bytes takes all 64 bytes of three block functions, one under each key of its segment. ChaCha20 runs as portable code on every CPU, or as vector code (AVX2 on x86-64, NEON on arm64), with the same bytes as the result. Both use only additions, XORs and fixed rotations: there are no table lookups, and no memory access and no branch depends on the key or the data.

ChaCha20 is the stream cipher of Daniel J. Bernstein (2008) that RFC 8439 specifies for IETF protocols; it is one of the ciphers of TLS, SSH and WireGuard, and it has had public analysis since 2008. The published attacks reach 7.5 of its 20 rounds, and each of them needs many keystream blocks of one key at inputs that the attacker chooses, 2^27 at the least. A key of GroovyChaCha makes 2^n keystream blocks at counters that follow each other, 256 at `medium`, 4 at `high` and one at `max`, 2^19 and 2^25 times fewer than the fewest of those attacks at `medium` and `high`, and none of them is seen alone. For the 20 rounds nothing cheaper than trying every key is known: about 2^256 work, about 2^128 on a quantum computer.

The key K has 512 bits, twice the key of ChaCha20, and every block of 64 bytes is under three ChaCha20 keys. With one key on such a block, a known block would test a guess of that key: about 2^256 work. With two keys, 512 bits of key on 512 bits of block, a known block fixes both up to about two candidates, and a meet-in-the-middle finds them with about 2^257 block functions and memory for 2^256 keystream blocks. With three keys, 768 bits of key on 512 bits of block, about 2^256 sets of three keys fit any block: at `max`, where a segment is one block, the same search finds a set that fits, and it is the set of the block with a chance of about 2^-256. What is left is the search for K, or for the tweak key of the file, from which the keys of its segments are made (section 4.1): about 2^512 work either way, about 2^256 on a quantum computer. This takes ChaCha20 not to be a group: no single key gives the XOR of the keystream blocks of three keys. HMAC-SHA-512 is the hash function that fits a key of 512 bits: RFC 2104 asks for an HMAC key at least as long as the output of the hash, one output of 64 bytes is keys A and B of one segment, one more output gives key C to two segments, and the tag is 512 bits. [ANALYSIS.md](ANALYSIS.md), sections 5 and 7.7, gives the reasoning and the counts.

At `medium` and `high` the three keys of a segment serve each of its 2^n blocks. From n = 1 on, two known blocks of one segment, 1024 bits, fix its 768 bits of key, and the meet-in-the-middle above finds them: about 2^512 steps, with 3 × 2^256 block functions and memory for 2^256 keystream blocks, or about 2^256 steps on a quantum computer with a memory that it addresses with a quantum state, and about 2^384 without one. That is the level of the search for K, and the keys it finds open the 2^n blocks of that segment of that file and nothing else: 16 KiB at `medium` and 256 bytes at `high`. [ANALYSIS.md](ANALYSIS.md), sections 3.2 and 7.8, gives the reasoning and the counts.

ChaCha20 is specified in RFC 8439, an informational RFC of the IRTF; the construction around it has had no outside review.

### 2.4 What the ChaCha20 layer does

A guess at the key is checked on the tag; the cipher is not run for it. The ChaCha20 layer is the only step between a plaintext block and its ciphertext block: the block is XORed with keystream made under the three keys of its segment. The keys of the segments are never written to a file; each one is used only as a ChaCha20 key of the blocks of its segment. The one HMAC value that a file holds is the tag at its end, and every file has its own MAC key.

The 2^512 of a key search comes from HMAC-SHA-512. The ChaCha20 layer does two things:

- **It is necessary.** HMAC output XORed onto the data before and after a keystream would cancel, and XORed onto the data alone it would be laid onto the plaintext. The output of HMAC has to go through the cipher, and it does so as its keys.
- **It keeps the HMAC values out of sight.** Someone who knows the plaintext sees the XOR of three keystream blocks and never a key of a segment, so an attack on HMAC-SHA-512 that needs its outputs has nothing to start from. Guessing a tag succeeds with a chance of 2^-512 per try; the generic forgery by an internal collision needs about 2^256 tagged messages under one MAC key, and a MAC key makes one tag. The tag carries all of the integrity: the cipher does not mix the bits of a block, so someone who knows a plaintext block and could make a changed file pass the tag could put a text of his choice in its place.

The salt has 256 bits, and two files of one key file share it with a chance of about 2^-193 for 2^32 files. They then share the MAC key and nothing else: the tweak key takes the three nonces and n as well, so the keys of their segments still differ. Two files share the keys of their segments only with the same salt, the same three nonces and the same level, a chance of about 2^-544 for a pair of files and an even chance near 2^272 files; their blocks would then have the same keystream, and the XOR of their plaintexts could be read without any work.

The counter of ChaCha20 is the number of the block, and it wraps after 2^32 blocks (256 GiB); every segment has its own keys and never crosses the wrap, so that no key meets one counter twice. Files are made by the owner's machine only.

Two segments of one file get the same key of one stream with an even chance only after about 2^128 segments, and even then their counters differ. After the wrap of the counter two blocks run ChaCha20 at the same nonce and counter under different keys, so no keystream repeats there either. The quantum attacks on tweaked constructions that find a hidden period (Simon's algorithm) need a secret value XORed onto an input that the attacker chooses, and the encryption to be run on a superposition of inputs. GroovyChaCha has no such value, because the keys of a segment are ChaCha20 keys and the message never enters the cipher, and there is no such access.

### 2.5 What "slow" means

| | Cost | Who pays |
|---|---|---|
| Encrypting and decrypting | about 317 MB/s with a key file at `medium`, 240 MB/s at `high` and 133 MB/s at `max`, on a CPU with SHA-512 instructions, and about 212, 132 and 63 MB/s with the portable SHA-512 that a CPU without them runs | you. An attacker who guesses the key does not run the cipher, because a guess is checked on the tag |
| One guess at a key file | the tag check of the smallest file: 9 SHA-512 compressions (4 for the MAC key, 5 for the tag) | the attacker |
| One guess at a phrase | Argon2 with 2 GiB of memory, for every guess: about 7.7 seconds with Argon2i, which is the default, and about 1.8 seconds with Argon2id | the attacker. It is what protects a phrase (section 7) |

Measured on an Intel Core Ultra 7 265 under Linux, on one core (`taskset`), as the `ci` preset builds the program (AVX2 and the SHA-512 instructions), best of seven, on 2027-01-01:

| | `medium` (n = 8) | `high` (n = 2) | `max` (n = 0) |
|---|---|---|---|
| 1 MiB with a key file | 0.007 s to encrypt, 0.006 s to decrypt | 0.008 s to encrypt, 0.008 s to decrypt | 0.012 s to encrypt, 0.012 s to decrypt |
| 16 MiB with a key file | 0.053 s to encrypt and 0.046 s to decrypt, about 317 MB/s | 0.070 s and 0.063 s, about 240 MB/s | 0.126 s and 0.118 s, about 133 MB/s |
| 16 MiB with the portable SHA-512 code only (`-DGROOVYCHACHA_SHA512=OFF`), as on a CPU without the instructions | 0.079 s and 0.068 s, about 212 MB/s | 0.127 s and 0.118 s, about 132 MB/s | 0.268 s and 0.259 s, about 63 MB/s |
| 16 MiB with the portable ChaCha20 code only (`-DGROOVYCHACHA_SIMD=OFF`) | 0.112 s and 0.106 s, about 150 MB/s | 0.131 s and 0.122 s, about 128 MB/s | 0.185 s and 0.177 s, about 91 MB/s |
| 16 MiB with the portable code of both | 0.137 s and 0.129 s, about 122 MB/s | 0.185 s and 0.178 s, about 91 MB/s | 0.326 s and 0.319 s, about 51 MB/s |

| What | Figure |
|---|---|
| ChaCha20 keystream alone, into memory | 667 MB/s with the portable code, 3011 MB/s with AVX2 (the info line of `test_primitives`) |
| The compression of SHA-512 alone | about 645 MB/s with the portable code, about 5600 MB/s with the SHA-512 instructions (the info line of `test_primitives`) |
| A phrase, default (Argon2i, 2 GiB, 6 passes, 4 lanes) | adds about 7.7 s |
| A phrase with `argon2id` (2 GiB, 1 pass, 4 lanes) | adds about 1.8 s |
| Peak memory with a phrase | 2.0 GiB |
| File for a message of 1 byte | 205 bytes = 77 header + 64 block + 64 tag |

At `max` every block of 64 bytes takes three SHA-512 compressions for its keys and three ChaCha20 block functions, and the keys take more than half of the time. At `medium` the keys take three compressions for a segment, 3/256 of one for a block, and what is left sets the speed: the three block functions of every block, the half compression of SHA-512 that the tag takes for every block, and the reading and writing of the file. So there the vector code of ChaCha20 makes the program about 2.1 times faster and the SHA-512 instructions about 1.5 times. At `high` the keys take 3/4 of a compression for a block, more than the tag, and the two make the program about 1.9 and 1.8 times faster; at `max` about 1.5 and 2.1 times.

The program flushes the output to the disk before the run ends. That is not in these times and depends on the drive: on this machine, with ext4 on an NVMe drive, it adds about 9 ms to a run on 1 MiB and about 13 ms to one on 16 MiB.

---

## 3. How does it work?

Encryption works on blocks of 512 bits, 64 bytes. The blocks of a file are grouped in *segments* of 2^n blocks, the last of which may have fewer, and every block is XORed with three blocks of 64 bytes of ChaCha20 keystream, one under each of the three *keys of its segment*, each with a random nonce of the file of its own and the number of the block as the counter. The level sets n. The blocks are not chained: each one is encrypted on its own, and decryption is the same operation.

| Level | n | Blocks of a segment | Data of a segment |
|---|---|---|---|
| `max` | 0 | 1 | 64 bytes |
| `high` | 2 | 4 | 256 bytes |
| `medium`, the default | 8 | 256 | 16 KiB |

The key K is 512 bits, the eight lines of a key file or 64 bytes that Argon2 makes from the phrase. HMAC-SHA-512 makes the key of the authentication tag and the mask of the length byte from all bits of K and the random salt of the file, and the *tweak key*, the key of the keys of the segments, from the three nonces and n as well. So every bit of the key influences every step, and two files encrypted with the same key file share no key.

Every segment gets three keys of its own, made with HMAC-SHA-512 under the tweak key: keys A and B are the two halves of one output for the segment, and key C is half of an output for a pair of segments. So every segment, within one file or across files, is encrypted by ChaCha20 instances of its own; the blocks of a segment differ in the counter. No two blocks share a keystream, so equal plaintext blocks give unrelated ciphertext blocks and a large file shows no pattern. An attacker sees only the XOR of the three keystream blocks of a block, which is what the strength of the cipher depends on (section 2). The whole output is protected by an HMAC-SHA-512 tag, which is checked before anything is decrypted, so a changed file is rejected rather than decrypted to garbage.

On completion of encryption, the result can be translated into Low-ASCII (e-mail style) using the following characters:

```
0123456789:; ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
```

This makes the output file about 133% of the size of the input file. Very small files will grow more. Start and end lines are added, and also a newline (LF) after every 60th character.

---

## 4. The encryption scheme

Section 4.1 gives the keys of a file, section 4.2 the steps that one block goes through, and section 4.3 what is written to the file.

### 4.1 The keys of a file

Every key of a file is made with HMAC-SHA-512 under K from a label and the salt. Each label starts with the name of the format, `GroovyChaCha 1.4.0`.

K is 64 bytes: the eight keys of the key file in their order, or 64 bytes that Argon2 makes from the phrase and the salt. The salt has 32 bytes, the file has three nonces of 12 bytes, nonce A, nonce B and nonce C, and n is the byte of the header that the level sets. Block j lies in segment s = floor(j / 2^n):

| Key | How it is made |
|---|---|
| Tweak key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 tweak`, the byte n, the salt and the three nonces |
| MAC key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 pad` and the salt |
| Keys A and B of segment s, 32 bytes each | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.4.0 segment AB`, the salt, and the number s as 8 bytes, most significant first: the first 32 bytes of the output are key A, the last 32 key B; the first segment is number 0 |
| Key C of segment s, 32 bytes | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.4.0 segment C`, the salt, and the number floor(s / 2) as 8 bytes, most significant first: the first 32 bytes of the output for an even s, the last 32 for an odd s |

There is no cipher key of the file and no label for one: the three keys of a segment are its ChaCha20 keys. So every bit of K and every bit of the salt matters to every key, and two files made with the same key file share none of them. The tweak key takes the three nonces and n as well, so two files with the same salt still have keys of their own in every segment, also when their nonces are equal and their levels differ. Every message fits in one block of SHA-512, so an output costs two compressions: three for every segment, since keys A and B take one output and an output for key C serves two.

### 4.2 One block

Encryption is performed in four steps:

```
Step  0: Rounding the file size up to a multiple of 64 bytes.
         The missing bytes (1 to 64) are filled up with random
         information from the system random generator; the last
         byte holds the masked length.
Step  1: The three 256-bit keys A, B and C of segment
         s = floor(j / 2^n), made with the tweak key from the
         labels, the salt and the segment number. They serve the
         2^n blocks of the segment.
Step  2: The ChaCha20 block function (RFC 8439) three times: with
         key A and nonce A, key B and nonce B, and key C and
         nonce C, each with counter j mod 2^32. Each gives 64
         bytes of keystream; all of them are used.
Step  3: XOR of the plaintext block with the three keystream
         blocks. The result is the ciphertext block.
```

In one line, for block j of segment s with plaintext P_j, keys A_s, B_s and C_s and the nonces N_A, N_B and N_C: the ciphertext block is P_j XOR ChaCha20(A_s, N_A, j mod 2^32) XOR ChaCha20(B_s, N_B, j mod 2^32) XOR ChaCha20(C_s, N_C, j mod 2^32), with all 64 bytes of each. Decryption is the same operation. Within a segment each stream is ChaCha20 as it is normally used, one key and one nonce at counters that follow each other. The counter wraps after 2^32 blocks (256 GiB); 2^n divides 2^32, so a segment never crosses the wrap, and every segment has its own keys. The last byte of the padding holds the number of data bytes in the last block (0 to 63) in its low six bits and two random bits above them, XORed with the mask of the length byte. [VISUALIZATION.md](VISUALIZATION.md) draws these steps and the way from the key file or the phrase to the keys.

### 4.3 The file

The output consists of: a 4-byte header (G, C, 1, 0x40: the file format's major version, then minor times 16 plus patch), the phrase hashing parameters (4 bytes: log2 of the memory in KiB, the passes, the lanes, and which Argon2 variant, 0 for Argon2id and 1 for Argon2i), the byte n, the salt (32 bytes), the three nonces of 12 bytes, nonce A, nonce B and nonce C, the encrypted blocks, and a tag of 64 bytes of HMAC-SHA-512 over all of it. The MAC key is as long as K, made from the same key as the tweak key. Decryption stops with error 13 if the first four bytes are not those of format 1.4.0 or if n is above 16, and with error 5 if the key file does not hold eight keys. It checks the tag before it decrypts anything and stops with error 13 if the tag does not match.

| Part | Size |
|---|---|
| Before the encrypted blocks | 77 bytes = 4 + 4 + 1 + 32 + 3 × 12 |
| Block | 64 bytes |
| Padding | 1 to 64 bytes |
| Tag | 64 bytes |
| File for a message of 1 byte | 205 bytes |

A message of b bytes gives a file of 77 + 64 × (floor(b / 64) + 1) + 64 bytes.

The byte n is 8, 2 or 0 in a file that the program writes, for `medium`, `high` and `max`. Decryption takes any n from 0 to 16 from the file; the tag covers it, and the tweak key is made from it, so a file whose n is changed does not open.

With a key file no phrase is hashed, and the four parameter bytes are 21, 1, 4, 0; nothing reads them, but the tag covers them. With a phrase they are 21, 6, 4, 1 for Argon2i and 21, 1, 4, 0 for Argon2id.

The salt and the nonces come from the system random generator on every encryption; there is no option to choose or repeat them, and the program stops with error 14 if the generator fails or gives a salt or a nonce of zeros only, or two equal nonces. Encrypting the same file twice therefore gives two unrelated outputs. This is deliberate: it gives every file its own keys and its own nonces, so that every segment, in one file or across files, has cipher instances of its own.

---

## 5. How to use GroovyChaCha with e-mail software

Encrypt whatever you like to transmit, using the `act=em` option. Copy the result into a message, and send the message. The recipient must export the message into a file, and decrypt that file using the `act=dm` option. GroovyChaCha can search for the code in the file, since the code is encapsulated by identification lines.

```sh
./groovychacha act=em in=letter.txt out=letter.gcha key=my.key
./groovychacha act=dm in=letter.gcha out=letter.txt key=my.key
./groovychacha act=em in=letter.txt out=letter.gcha key=my.key level=max   # every block with keys of its own
```

On Windows: `.\groovychacha.exe act=em in=letter.txt out=letter.gcha key=my.key` in PowerShell, and the same without `.\` in `cmd.exe` when the program is in a folder of the `PATH`.

`my.key` is a key file of eight keys (section 7). The identification lines name the format, `*BEGIN GroovyChaCha 1.4.0 message, valid char: ...` and `*END GroovyChaCha 1.4.0 message, CRC: ...`, and they must each start a line. A text without the first line is error 8, one without the last line error 11, and data between them that is not a file of format 1.4.0 is error 13. The CRC-32 on the last line, eight hexadecimal digits such as `A25D6C80`, catches damage in transmission: a CRC that does not match, or one that is not eight hexadecimal digits, is error 12. The program writes the digits in capitals and reads them in either case. The HMAC tag is what authenticates the message. With `phrase` in the place of `key=`, the words `argon2i` and `argon2id` work as in normal style (section 7).

GroovyChaCha always writes the message with LF line endings. It reads it back however a mail program or an editor saved it: with CR LF or CR line endings, with a byte order mark, as UTF-16 (with its byte order mark), with the damage that quoting in a reply does to it, and with other text before and after it.

---

## 6. How to use GroovyChaCha normal style

Encrypt using the `act=e` option, and decrypt using the `act=d` option. `act=d` needs no word: the header of the file says its level and how its key is made.

```sh
./groovychacha act=e in=myfile out=myfile.gcha key=my.key              # a key file of eight keys, medium
./groovychacha act=e in=myfile out=myfile.gcha key=my.key level=high   # 4 blocks to a segment
./groovychacha act=e in=myfile out=myfile.gcha key=my.key level=max    # every block with keys of its own
./groovychacha act=e in=myfile out=myfile.gcha phrase                  # a phrase, through Argon2i
./groovychacha act=e in=myfile out=myfile.gcha phrase argon2id         # a phrase, through Argon2id
./groovychacha act=d in=myfile.gcha out=myfile.out key=my.key          # any level
./groovychacha act=d in=myfile.gcha out=myfile.out phrase              # a phrase, either Argon2 variant, any level
```

The output file contains High-ASCII and should be treated as binary data. Your own data is never translated either: a text file with CR LF line endings decrypts to exactly that file. File names are given to the system as they are, never normalised; a name may hold any character the system allows. On Windows the program takes its arguments as Unicode from the system, so a file name in any script works in PowerShell and `cmd.exe` alike; a backslash or a forward slash both separate folders there.

---

## 7. Keys

There are two sorts of keys: a key file with eight random keys, or a phrase from which the key is derived. Everything that matters about choosing and handling them is in this section.

### Key file

```sh
key=sample.key
```

Examine the file `sample.key` to see how to construct a key file. It's an ASCII file with eight 64-bit keys in hexadecimal: eight lines of 16 hexadecimal digits, 64 bytes in all, which make the 512-bit key K. Every bit counts. A key is the first word of its line; what follows it on the line is a comment. Empty lines and lines that start with `;` are skipped, and spaces and tabs before a key are allowed. The first eight lines that are neither empty nor a comment must start with a key each, and what follows the eighth key is not read, as the text after the keys of `sample.key` is not. The lines may end in LF, CR LF or CR, and the file may start with a byte order mark or be UTF-16 with one, as some editors write it. A key file written by Windows PowerShell 5.1 with `>` is UTF-16 with a byte order mark, which the program reads; so is one from PowerShell 7 (UTF-8) or a Windows editor. Anything else is error 5, and the message names the file, never its contents. The program reads the key file into memory that is locked in RAM where the system allows it and wiped after use (section 8).

A key file with fewer than eight keys, or with a key that is not 16 hexadecimal digits, is error 5, when encrypting and when decrypting, before any key is used, and the message names the file and what it needs, for example `ERROR#5: Faulty keyfile: four.key (eight keys of 16 hexadecimal digits needed)`. The program never makes a key of 512 bits from fewer keys.

Fill it with random values; eight random keys give the key its full 512 bits, and keys typed by hand have far fewer. On Linux and macOS this command makes a key file of eight keys from `/dev/urandom`:

```sh
(umask 077; od -An -v -tx1 -N64 /dev/urandom | tr -d ' \n' | fold -w16 | tr a-f A-F > my.key)
```

`od` reads 64 random bytes and prints them as 128 hexadecimal digits, `tr -d` takes the spaces and line ends out, `fold` cuts the digits into eight lines of 16, and the last `tr` makes the letters capitals (the program takes both). `umask 077` gives the new file mode 0600, so that only you can read it, and the parentheses keep the mask of your shell as it is. The file has this form (an example of the form, not a key to use):

```text
EEEF123E1E098D0E
0D70EF4FED52530A
2231B11A32354D37
7DBAA4EBEBA8CD6B
C85C5FEDAD42D76C
AEE3347B7782D3DC
D03E19D97D5A9C54
FCD6DF7AF0CEC049
```

Give every key file a name of its own: the command replaces a file `my.key` that is already there, and the files encrypted with the old keys cannot be opened after that; a file that is replaced also keeps its old mode. On Windows, take 128 random hexadecimal digits from a password manager and write them as eight lines of 16.

**Never give a key file to a release before 1.3.0** (section 1, "Files of earlier releases"): such a release reads the first four keys, and whoever finds those 256 bits needs a search of only 2^256 more for the other half, and then opens every file of the key.

Keep the key file where only you can read it, and keep a copy in a safe place: without it the files cannot be opened.

On Linux and macOS the program warns when the mode of the key file lets other users read it (the read bit of the group or of all others):

```text
WARNING: other users can read the key file: my.key
```

It is a warning on the error stream, not an error: the run goes on and the level at its end is the same. `chmod 600 my.key` makes the file yours alone; if others may have read it, make a new key file and encrypt with that. The warning follows the mode that the system reports for the file, not that of its folder, and a file system without such modes (FAT, some network mounts) can report a file as readable by all whatever you do. On Windows, who may read a file is in its access list, which the program does not examine, so there is no warning.

**NEVER use `sample.key` for real data.** It is published together with this program, so anyone can decrypt what you encrypt with it. It is meant for the demonstration in section 1 only.

### Phrase

Put `phrase` on the command line instead of `key=` (and, if you want the program to refuse to run when the 2 GiB table could be swapped out, `requirelock` after it; section 8). The program prompts for a phrase of 20 to 1000 characters. The key is derived with Argon2 (RFC 9106), a slow function that needs 2 GiB of memory, and a random salt, so the same phrase gives different keys for every file and every guess costs an attacker that memory as well. Argon2 gives the key K of the file, 64 bytes. If the machine cannot provide 2 GiB, the program stops with error 7 rather than running with less (section 9 says how that is decided). The time that the derivation takes passes again when a file is opened.

**Argon2i and Argon2id.** The program has two variants of Argon2, and a file says in its header which one made its key:

- **Argon2i** with 2 GiB of memory, 6 passes and 4 lanes. It is the default. The word `argon2i` on the command line when you encrypt, or `GROOVYCHACHA_ARGON2I=1` in the environment, asks for it by name.
- **Argon2id** with 2 GiB of memory, 1 pass and 4 lanes, the first recommendation of RFC 9106. It is about four times faster. To use it, put the word `argon2id` on the command line when you encrypt, or set `GROOVYCHACHA_ARGON2ID=1` in the environment (exactly `1`).

A word goes before a variable, and when both variables are set and no word is given, Argon2i is used. `argon2i` together with `argon2id` is error 9.

Deriving the key takes about 7.7 seconds with Argon2i and about 1.8 seconds with Argon2id on Linux x86-64 (section 2.5).

Argon2id reads memory at places that depend on the phrase during most of its run, and on a machine where other, untrusted code runs at the same time on the same processor (a shared server, a virtual machine on shared hardware, a workstation with other users) such a program can watch the processor cache and use what it sees to test guesses of the phrase. Argon2i addresses memory independently of the phrase from beginning to end, so there is nothing to watch; the price is the longer run, and less resistance to attacks that trade time for memory, which the extra passes make up for (RFC 9106 section 7). Argon2id is what RFC 9106 recommends, and on a machine that only you use, where no such program runs, `argon2id` saves the time. Argon2i does not help against whoever controls the machine itself (the administrator, the hypervisor), who can read the phrase and the table from memory. Before Argon2 the phrase is brought into its canonical form (below), and that is done in the same steps and with the same memory accesses for every phrase of one length, whatever its characters: such a program can learn how long the phrase is and nothing else about it ([ANALYSIS.md](ANALYSIS.md)).

Which variant a file uses is written in its header and is checked with the rest of it, so opening a file takes no word and no variable (a word or a variable given when decrypting is ignored). The header is read before the file can be checked, so the program runs a phrase only through the two derivations above, the ones that encryption writes: a file whose header asks for anything else (less memory, other passes or lanes) is error 13, and the phrase is not used for it. A file cannot choose a cheap derivation for whoever opens it. It can name either of the two, and a file made with `argon2id` is opened with Argon2id. With `key=` there is no phrase to derive a key from: `argon2i` and `argon2id` are error 10 when encrypting, the variables are ignored.

On a terminal the phrase is read with the echo off and, when encrypting, asked twice; from a pipe or a file it is read as it comes. If the echo of the terminal cannot be switched off, the program reads nothing and stops with error 10. The program also stops with error 10 when the input ends before a phrase is typed.

Before the key is derived, the phrase is brought into one canonical form, so that the same phrase gives the same key whatever system, keyboard, terminal or pipe it comes from:

- The line ending (LF or CR LF) and trailing spaces are not part of the phrase. Leading spaces are.
- The phrase must be valid UTF-8 and must not hold a control character, such as a tab or what an arrow key sends. Otherwise it is refused, for encryption and for decryption alike, before anything is derived: on a terminal the program asks again, otherwise it stops with error 10.
- Characters that can be entered in more than one way become one (Unicode normalisation form NFKC, Unicode 18.0.0): an accented letter typed as one character or as a letter followed by its accent, full-width and half-width forms, no-break and other spaces, ligatures.
- Invisible characters are removed: zero width spaces and joiners, soft hyphens, direction marks, variation selectors, a byte order mark.
- The phrase must hold at least 20 and at most 1000 characters, counted after all this, as characters and not as bytes. A phrase with fewer or with more is refused in the same way as one that is not valid UTF-8. So is a line of more than 16000 bytes, whatever it holds: that is 16 bytes for every character a phrase may have.

What stays different: upper and lower case, and characters that only look alike, such as straight and curly quotes, a hyphen and a dash, or a Latin and a Cyrillic letter. When a phrase is piped in, the pipe must carry UTF-8. A shell that converts the phrase to another character set before GroovyChaCha sees it gives another phrase, and GroovyChaCha cannot tell. A phrase of random printable ASCII characters avoids all of this. Per system:

- **Linux and macOS:** a UTF-8 terminal and shell pipe UTF-8, which is what the program wants.
- **Windows PowerShell 5.1** (`powershell.exe`) pipes ASCII to a program by default, so every other character becomes a `?` and the program derives the key of another phrase, with no error. Such a file does not open with the real phrase. Set `$OutputEncoding = New-Object System.Text.UTF8Encoding $false` first, or use PowerShell 7 (`pwsh`), which pipes UTF-8. Typing the phrase at the prompt avoids the problem, and so does a phrase of ASCII only.
- **Windows `cmd.exe`** pipes in the code page of the console: run `chcp 65001` first. Under another code page the bytes are not valid UTF-8 and the program refuses the phrase with error 10, so there is no wrong key, only an error.
- **Windows terminals:** the console is supported (the tests type through a pseudo-console, which Windows Terminal uses as well); the program reads the phrase from the console as UTF-16 and turns it into UTF-8. A terminal that presents standard input as a plain pipe (for example mintty without a pseudo-console) shows the phrase as it is typed and does not ask twice; the key is still right.
- In a Windows console, Ctrl+Z at the start of a line ends the input, as Ctrl+D does in a Linux or macOS terminal; either gives error 10 when no phrase was typed.

Characters assigned in Unicode after version 18.0.0 are not folded, and the folding stays as it is for as long as the format is read (section 1).

**The phrase is the guessable part of the system, because a person chooses it.** A phrase a person can remember follows the patterns of a language, which is exactly what a guessing program tries first. The cipher cannot be stronger than the phrase: ordinary text carries only 1 to 1.5 bits per character, so a 20-character sentence is worth 20 to 30 bits and even a long one stays far below the 512 bits of the key. Every guess costs the attacker one Argon2 run with 2 GiB of memory, on one file. Typing errors, reuse of a phrase from elsewhere, and writing it down where it can be found are the other usual ways a phrase fails, and no cipher fixes them.

**So: let a password manager generate a random string, store it there, and use that as the phrase.** How long the string must be depends on the characters it draws from:

| Target | Printable ASCII (95 characters) | Letters and digits (62) | Hexadecimal (16) | Diceware words (7776) |
|---|---|---|---|---|
| 128 bits | 20 | 22 | 32 | 10 |
| 256 bits | 39 | 43 | 64 | 20 |
| 512 bits (the key K) | 78 | 86 | 128 | 40 |

The 20-character minimum is sized for such random input: 20 random printable ASCII characters carry about 131 bits. The 1000 characters that a phrase may hold are many times what any row of this table asks for.

Against a quantum computer the effective strength of a phrase halves (Grover's algorithm): for 128 bits of post-quantum security, the level of a 256-bit key, take the 256-bit row, and for 256 bits, the level of the 512-bit key K, the 512-bit row.

Details are in [ANALYSIS.md](ANALYSIS.md). If you must rely on memory alone, use a long sentence that exists nowhere else, and treat it as the lesser option it is.

### Handling

- Don't send keys or phrases through insecure channels.
- Don't use the same key or phrase for everything.
- Don't write your keys on your keyboard, and don't pipe a phrase in from a shell command line that ends up in your history.
- Don't share your keys with others, unless they need them.

---

## 8. Intramural security

This kind of security is not trivial because, for example, original files won't be destroyed. If you work on a computer connected to a LAN or WAN, it's also possible for someone else to peek at your computer. GroovyChaCha keeps your data in a single buffer that is encrypted or decrypted in place and wiped after writing, and erases keys and the phrase from memory when it is done with them, also when it stops with an error. It reads the phrase and the key file without stdio, so no library buffer keeps a copy. It asks the system to keep the keys, the text of the key file, the phrase and the working variables of the cipher in RAM, and the 2 GiB of the phrase derivation as well when the system allows it. Your data is not locked, because it can be as large as the file, and without enough locked memory the system can still swap any of this to disk; encrypted swap is the remedy, and hibernation (suspend to disk) writes all of RAM to disk whatever a program locked, so do not hibernate while you work with secrets, or encrypt the disk. ChaCha20 runs as portable code or as vector code (AVX2, NEON), both with only additions, XORs and fixed rotations, so its running time and memory access pattern do not depend on the key or the data; the Argon2id phrase derivation reads memory at data-dependent addresses after its first half pass, which Argon2i, the default, does not; see [ANALYSIS.md](ANALYSIS.md).

All of the following is best effort: a failing call is ignored and the program carries on, and none of it is a boundary against root or an administrator, who can read any process.

| | Linux | macOS | Windows |
|---|---|---|---|
| Core and crash dumps | `RLIMIT_CORE` is 0; the process is marked non-dumpable; blocks of 64 KiB and more are excluded from dumps | `RLIMIT_CORE` is 0 | the error dialog of a crash is switched off; the 2 GiB table, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps (not verified: no call reads that back) |
| A debugger of the same user | refused (non-dumpable) | refused (`PT_DENY_ATTACH`; not verified, see below), and the program is signed with the hardened runtime and without `get-task-allow` | refused: the access list of the process gives its owner only the right to query, wait for and end it, none to read or write its memory; an administrator, and any process that has the debug privilege enabled, still gets in |
| Code from outside | - | the hardened runtime refuses injected libraries and code that is not signed | the process allows no code generated at run time, no extension points (hooks, AppInit DLLs), no images from network shares and no child process |
| The CPU | on arm64 the data-independent timing mode (DIT) is switched on where the CPU has it | the same, on Apple silicon | the same, on arm64 |
| The 2 GiB table (phrase mode) | a `memfd_secret` mapping (Linux 5.14 and later) when `RLIMIT_MEMLOCK` is at least 2 GiB or the process has `CAP_IPC_LOCK`: never swapped, no hibernation while it exists, and out of the kernel's own view of memory, so that not even root can read it through `/proc/<pid>/mem` or `ptrace`; otherwise `mlock`, as far as the limit allows, and swappable when it does not | `mlock`, as far as the system allows; swappable when it does not | `VirtualLock`, after raising the working set when needed; pageable when that fails |
| Keys and phrase kept in RAM | `mlock`, as far as `RLIMIT_MEMLOCK` (`ulimit -l`) allows | `mlock`, as far as the system allows | `VirtualLock`, after raising the working set when needed |
| Key file that others can read | a warning when the mode of the file lets the group or all others read it; the run goes on | as on Linux | no warning: the access list of the file is not examined |
| Files written | written to a file in the directory of the output that has no name while it is written (mode 0600), gets the name `.groovychacha.tmp.XXXXXX` when it is complete and its data is flushed to the disk, and replaces the output right after: a failed write leaves an existing output unchanged, and an existing file's mode, owner and hard links are not kept; a run that ends while it writes, whatever ends it (Ctrl+C, a closed terminal, `kill -9`), leaves no file behind; on a file system that has no files without a name, or without `/proc`, the temporary file carries its name from the start: a run that a signal ends while it writes (Ctrl+C, a closed terminal, a limit on the size of a file or on CPU time) takes it with it, and `kill -9` leaves it; a symbolic link as output is refused (error 2); a device such as `/dev/null` or a FIFO as output is written to directly, and the FIFO must be yours or root's (error 2 otherwise); the input file or the key file as output, also through a link, is error 6 | there are no files without a name: the temporary file carries its name `.groovychacha.tmp.XXXXXX` (mode 0600) from the start, a run that a signal ends while it writes takes it with it and `kill -9` leaves it; its data is flushed through the cache of the drive as well (`F_FULLFSYNC`), where the file system has that, before it replaces the output; the rest as on Linux | written to a temporary file next to the output and moved over it when it is complete and its data is flushed to the disk; until then the temporary file is marked to be deleted with its last handle, so that a run that is ended while it writes (Ctrl+C, a closed console) leaves none (not verified: no test ends the program at that moment); a new file, a decrypted one as well, inherits the access list of its folder (deliberately: an encrypted file is made to be shared, and a list of the owner alone would also keep out the backup and virus scanners that run as the system), so whoever may read the folder may read what is decrypted into it; for files that only you may read, restrict the output folder once, for example `icacls <folder> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`, and every new file in it inherits that; a link as output is refused; the input file or the key file as output is error 6 |

The word `requirelock` on the command line (in any position, at most once), or `GROOVYCHACHA_REQUIRE_LOCK=1` in the environment, turns a table that could not be locked in RAM into an error; it concerns phrase mode only, which is where the 2 GiB table is, and either one is enough: the program stops with level 15 before it writes anything. Without it a table that cannot be locked is used anyway, and encrypted swap is the remedy. On Linux an ordinary user has an `ulimit -l` far below 2 GiB, so the setting is mostly for machines where the limit is raised on purpose (`ulimit -l unlimited` as root, `LimitMEMLOCK=infinity` in a service, `setcap cap_ipc_lock+ep` on the program). On macOS it asks for `mlock` to succeed. On Windows there is no such limit to raise: the program asks the system for a working set large enough to lock the table (`SetProcessWorkingSetSize`), and the system grants it or not depending on the memory that is free, so `requirelock` decides there from run to run.

The program itself is built with the hardening of the compiler and the linker. On Linux: stack protection, `_FORTIFY_SOURCE=3`, a position-independent executable with read-only relocations and a stack that cannot be executed, and control-flow protection (IBT and shadow stack on x86-64, PAC on arm64, and BTI where every part of the program has it, which the static release binary does not, since its C library has no BTI). On macOS: stack protection, `_FORTIFY_SOURCE=2`, a position-independent executable, and a signature with the hardened runtime and no entitlements (ad hoc; the release binary is not notarized). On Windows: stack protection (`/GS`, `/sdl`), the Spectre mitigation of the compiler, control flow guard, ASLR with high entropy, DEP, and CET shadow stack compatibility on x86-64. The build checks the result. The tests read the access list and the mitigation policies back from the running Windows process, the limits on Linux and macOS, and the signature with the hardened runtime on macOS. That a debugger cannot attach on macOS is not verified: the test machines refuse every debugger, so there is nothing to compare with. Security software may slow the 2 GiB derivation on Windows. Nothing here protects against malware that runs as you.

---

## 9. Error levels

The program ends with one of sixteen levels: 0 when all went well, and 1 to 15 for an error. You can use these in a shell script or in a parent program.

| Level | Meaning |
|------:|---------|
| 0 | Normal program termination. |
| 1 | Unable to read from a certain file. |
| 2 | Unable to write to a certain file; also a symbolic link as output (on Windows any link or junction), and a FIFO as output that belongs to another user (Linux, macOS). |
| 3 | Wrong number of parameters: fewer than four or more than seven; also when the program is run without arguments, after the help text. |
| 4 | Invalid option, also a word that the program does not know, `format=` among them, `level=` with a value that names no level, and `GROOVYCHACHA_LEVEL` with such a value when encrypting without the word; on Windows also an argument that is not valid Unicode (an unpaired surrogate). |
| 5 | Faulty key file: fewer than eight keys, or a key that is not 16 hexadecimal digits, when encrypting and when decrypting (section 7). |
| 6 | Input file and output file must differ; so must the key file and the output file, also through a link. |
| 7 | Not enough memory; phrase mode needs 2 GiB free (see below). |
| 8 | Can't find beginning of code; also the e-mail text of a file of an earlier release (section 1). |
| 9 | Duplicate argument on command line (also `level=` twice); also `argon2i` together with `argon2id`, and `phrase` together with `key=`. |
| 10 | Argument missing on command line (also `argon2i` or `argon2id` when encrypting with `key=`, where there is no phrase), or no usable phrase (too short, too long, not valid UTF-8, or with a control character, when it does not come from a terminal; also when the input ends before a phrase is typed, with Ctrl+D on Linux and macOS or Ctrl+Z and Enter in a Windows console, and when the echo of the terminal or console cannot be switched off). |
| 11 | Can't find end of code. |
| 12 | CRC error, e-mail style only: a CRC that does not match, or one that is not eight hexadecimal digits. |
| 13 | Authentication failed: wrong key, or data damaged or altered, or not a file of format 1.4.0 (a file of an earlier release among them, section 1), or one with an n above 16; also a file whose header asks for another phrase derivation than the two that encryption writes. |
| 14 | System random generator failed. |
| 15 | The 2 GiB table could not be locked in RAM, and `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` is given (section 8). |

**Level 7** is decided before the memory is taken, from what is free and from the limits set on the process: on Linux the `MemAvailable` of the kernel, the cgroup limits and the `ulimit -v` and `-d` limits; on macOS the free, inactive and purgeable pages and the `ulimit -v` and `-d` limits, which is an estimate (a heavily loaded Mac may report too little although macOS would have swapped; then error 7 is a false alarm, and closing something helps); on Windows the free physical memory, the free commit limit and the memory limit of a job object the process runs in. The program never runs with less and never lets the system kill it for lack of memory.

---

## 10. Disclaimer

GroovyChaCha encrypts and decrypts text files or executables in format 1.4.0: three ChaCha20 streams on 512-bit blocks under a 512-bit key, authenticated with HMAC-SHA-512, where three 256-bit keys of their own serve every segment of 2^n blocks, with n from the level. Intramural security is not trivial.

ChaCha20 is a stream cipher by Daniel J. Bernstein; the form that GroovyChaCha uses, with a 96-bit nonce and a 32-bit block counter, is specified in RFC 8439 of the Internet Research Task Force.

GroovyChaCha is free of charge, and provided as is. Andy van Wezel makes no claims and offers no warranties of any sort with GroovyChaCha. Andy van Wezel also assumes no responsibility for any sort of damage resulting from apparent or actual use of GroovyChaCha. The user accepts all responsibility for the use and distribution of the program. In some countries there are laws concerning encryption.

GroovyChaCha is released under the MIT License; see the [LICENSE](LICENSE) file for the full terms. You may use, copy, modify, merge, publish, distribute, sublicense and sell copies of it, provided the copyright and permission notice are kept in all copies or substantial portions of the software.

The tables in `src/unicode_tables.h`, which the program uses to bring a phrase into its canonical form, are derived from the Unicode Character Database and come under the Unicode License v3; see [LICENSE.Unicode](LICENSE.Unicode).
