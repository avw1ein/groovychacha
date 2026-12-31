# Quick start {#sec:rd-1}

GroovyChaCha has no dependencies. It needs only a C++11 compiler and CMake; it uses nothing beyond the C++ standard library and the system headers. It is for 64-bit Linux, macOS (11 or later) and Windows on x86-64 and arm64.

## Get the program {#sec:rd-1-get-the-program}

**Download.** The releases (<https://github.com/avw1ein/groovychacha/releases>) carry a binary for each system, `groovychacha-X.Y.Z-linux-x86_64`, `groovychacha-X.Y.Z-linux-arm64`, `groovychacha-X.Y.Z-macos-universal`, `groovychacha-X.Y.Z-windows-x86_64.exe` and `groovychacha-X.Y.Z-windows-arm64.exe`, with `SHA256SUMS`, an SBOM and two attestations for each. The Linux binaries are static: they run on any 64-bit Linux, whatever its C library; make one executable (`chmod +x`) and copy it to a directory in your `PATH` as `groovychacha`. The macOS binary is one file for Apple silicon and Intel Macs with macOS 11 or later, signed ad hoc with the hardened runtime and not notarized: make it executable, copy it to a directory in your `PATH` as `groovychacha`, and since Gatekeeper refuses a downloaded copy that is not notarized, remove the quarantine mark once you have checked it (`xattr -d com.apple.quarantine groovychacha`). The Windows binaries run on Windows 10 and 11 and carry their C++ runtime, so they need nothing else; copy one to a folder in your `PATH` as `groovychacha.exe` and run it from PowerShell, Windows Terminal or `cmd.exe`. A release built without macOS has no macOS binary, and its notes say so: on a Mac, take the binary of an earlier release or build it yourself. Every release from 1.3.0 on also carries the book, `groovychacha-V-book.pdf`: this book, as a PDF, with its SHA-256 in `SHA256SUMS` and an attestation of its build provenance. V is the release whose workflow built it; a release made without a new book carries the book of an earlier release, unchanged, and its notes say so. No binary is signed with a key of its own, the Windows binaries carry no Authenticode signature and the macOS binary is not notarized, so SmartScreen and Gatekeeper may warn about a downloaded copy; @Sec:se-verifying-a-download says how to check a download. Or build it yourself.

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

The build holds two implementations of ChaCha20: portable code for every CPU, and vector code (AVX2 on x86-64, eight blocks at once; NEON on arm64, four blocks at once). The program decides when it runs: on x86-64 it uses the vector code when the CPU has AVX2 and the system has enabled it, and the portable code otherwise; every arm64 CPU has NEON. The files are the same either way. Add `-DGROOVYCHACHA_SIMD=OFF` to the configure command to build the portable code only.

**Verifying a build.** `cmake --build --preset ci --target sbom` writes `build/ci/groovychacha.cdx.json`, a CycloneDX SBOM of the program with its SHA-256; @Sec:se-verifying-a-build says more, and @sec:se-verifying-a-download how to verify a download.

**Systems and tests.** The tests run locally first: the unit tests, the end-to-end tests with the real program (a phrase typed into a terminal included), a search of the exited process's memory for secrets, and a check that files made by the x86-64 build, the arm64 build and a big-endian s390x build open in the others. The arm64 and s390x builds are tested under QEMU user mode unless they are built on such a machine, and the Windows code is compiled and linked. GitHub's Linux, macOS and Windows runners, x86-64 and arm64, then run the tests natively on every push of code to a branch, the Windows ones with a phrase typed into a console and piped by PowerShell and `cmd.exe`, and open the files of every build with every other; the release binaries are built and tested there. The macOS code is compiled and run on those runners only. What depends on your setup (your terminal, your shell profile, a machine with less than 2 GiB free) is not covered. @Part:verification says what is tested and what is not.

## First run {#sec:rd-1-first-run}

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

`hello.txt`, `hello.gcha`, `sample.key` and `sample512.key` are ASCII files. `hello.gcha` is a file of format 1.0.0, made with the four keys of `sample.key`; a file says which format it is, so decryption needs no word for it. The examples in this book are written for a Unix shell (Linux, macOS); on Windows the program is `groovychacha.exe`, and the arguments are the same. On Linux and macOS a run with `sample.key` or `sample512.key` usually prints `WARNING: other users can read the key file: sample.key`: the file is public and has the mode of any other file of a checkout (@sec:rd-7).

For a quick demonstration in normal style, encrypt and decrypt a file:

```sh
./groovychacha act=e in=myfile out=myfile.gcha key=sample512.key
./groovychacha act=d in=myfile.gcha out=myfile.out key=sample512.key
```

Encryption writes format 1.4.0, which takes a key file of eight keys such as `sample512.key`. A key file of four keys, such as `sample.key`, opens files of formats 1.2.0 and 1.0.0 and encrypts nothing.

To see how to make a key file:

```sh
cat sample512.key
```

To get help:

```sh
./groovychacha
```

## The command line {#sec:rd-1-the-command-line}

```
groovychacha act=e|d|em|dm in=infile out=outfile phrase|key=keyfile
         [level=medium|high|max] [argon2i|argon2id] [requirelock]
```

Every run needs the first four: what to do (`act=e` encrypts, `act=d` decrypts, `act=em` and `act=dm` do the same in e-mail style, [@sec:rd-5; @sec:rd-6]), the input file, the output file, and `phrase` or `key=` with a key file (@sec:rd-7). The other three are optional words. The arguments may stand in any order, and each may be given once; a run takes four to seven arguments, and fewer or more is error 3.

| Word | Variable in the environment | Used when | What it does |
|---|---|---|---|
| `level=medium`, `level=high`, `level=max` | `GROOVYCHACHA_LEVEL=medium`, `GROOVYCHACHA_LEVEL=high`, `GROOVYCHACHA_LEVEL=max` | encrypting | Sets how many 512-bit blocks share their three ChaCha20 keys: 256 (`medium`), 32 (`high`) or 1 (`max`). Without the word or the variable the level is `medium` ([@sec:rd-1-the-file-formats; @sec:rd-2-5]). |
| `argon2i` | `GROOVYCHACHA_ARGON2I=1` | encrypting with `phrase` | Derives the key from the phrase with Argon2i (2 GiB, 6 passes, 4 lanes). This is also what happens without a word (@sec:rd-7). |
| `argon2id` | `GROOVYCHACHA_ARGON2ID=1` | encrypting with `phrase` | Derives the key with Argon2id (2 GiB, 1 pass, 4 lanes), which is about four times faster (@sec:rd-7). |
| `requirelock` | `GROOVYCHACHA_REQUIRE_LOCK=1` | with `phrase`, both ways | Stops with error 15 if the 2 GiB of the phrase derivation cannot be locked in RAM (@sec:rd-8). |

- A variable counts when its value is exactly `1`; `GROOVYCHACHA_LEVEL` counts when it is set and not empty, and its value must then name a level, `medium`, `high` or `max`, or encryption stops with error 4 before the phrase is asked for. The name of a level may be written in capitals, in the word and in the variable.
- A word goes before a variable: `argon2id` gives Argon2id when `GROOVYCHACHA_ARGON2I=1` is set, and `level=max` gives `max` when `GROOVYCHACHA_LEVEL=high` is set. When both `GROOVYCHACHA_ARGON2I=1` and `GROOVYCHACHA_ARGON2ID=1` are set and no word is given, Argon2i is used.
- For `requirelock` the word or the variable is enough.
- `argon2i` together with `argon2id` is error 9.
- `phrase` together with `key=` is error 9: the key comes from the phrase or from the key file, and a key file next to a phrase would not be used.
- `argon2i` or `argon2id` when encrypting with `key=` is error 10: there is no phrase. The two variables are ignored with `key=`.
- `level=` with a value that names no level is error 4, when encrypting and when decrypting; `level=` twice is error 9.
- There is no word for a format: encryption writes format 1.4.0. `format=`, as every word that the program does not know, is error 4, and `GROOVYCHACHA_FORMAT` is not read.
- A key file must fit the format: eight keys for formats 1.4.0 and 1.3.0, four for formats 1.2.0 and 1.0.0 (@sec:rd-7). One that does not is error 5, when encrypting and when decrypting, so encrypting takes a key file of eight keys or a phrase. A phrase fits every format.
- Decryption needs none of the words. The file says which format it is, its level, and for a phrase which Argon2 variant made its key; `level=`, `argon2i` and `argon2id` given when decrypting change nothing, and `GROOVYCHACHA_LEVEL` is not read.

@Sec:rd-9 lists the error levels.

## The file formats {#sec:rd-1-the-file-formats}

A file format has its own version, which is separate from the program's. A format is named after the release that introduced it, and later releases that read it keep that name. That is why an e-mail message starts with `*BEGIN GroovyChaCha 1.4.0 message`, `*BEGIN GroovyChaCha 1.3.0 message`, `*BEGIN GroovyChaCha 1.2.0 message` or `*BEGIN GroovyChaCha 1.0.0 message`, and a binary file with the bytes `G`, `C`, 1, 0x40, the bytes `G`, `C`, 1, 0x30, the bytes `G`, `C`, 1, 0x20 or the bytes `G`, `C`, 1, 0 (the major version of the format, then minor times 16 plus patch).

| | Format 1.4.0 | Format 1.3.0 | Format 1.2.0 | Format 1.0.0 |
|---|---|---|---|---|
| Cipher | three ChaCha20 streams on a 512-bit block, with three 256-bit keys per segment of 2^n blocks, made from the salt and the segment number, and a nonce for each stream | the same as format 1.4.0, with three keys per block, made from the salt and the block number | one ChaCha20 layer on a 256-bit block, with a 256-bit tweak per block as its ChaCha20 key, made from the salt and the block number | the same as format 1.2.0, with the tweak made from the block number |
| Key | 512 bits: a key file of eight keys, or Argon2 output from a phrase | the same as format 1.4.0 | 256 bits: a key file of four keys, or Argon2 output from a phrase | the same as format 1.2.0 |
| Authentication | HMAC-SHA-512, 512-bit key and tag | the same as format 1.4.0 | HMAC-SHA-256, 256-bit key and tag | the same as format 1.2.0 |
| Written | always, with n = 8 (`medium`, the default), 5 (`high`) or 0 (`max`) | no | no | no |
| Read | always: decryption takes the format from the file, and n, from 0 to 16, from its header | always | always | always |
| A binary file starts with | the bytes `G`, `C`, 1, 0x40 | the bytes `G`, `C`, 1, 0x30 | the bytes `G`, `C`, 1, 0x20 | the bytes `G`, `C`, 1, 0 |
| An e-mail message starts with | `*BEGIN GroovyChaCha 1.4.0 message` | `*BEGIN GroovyChaCha 1.3.0 message` | `*BEGIN GroovyChaCha 1.2.0 message` | `*BEGIN GroovyChaCha 1.0.0 message` |
| Read by | release 1.4.0 and later | release 1.3.0 and later | release 1.2.0 and later | every release |
| Smallest file | 205 bytes | 204 bytes | 100 bytes | 100 bytes |

Release 1.3.0 reads formats 1.0.0 to 1.3.0, releases 1.2.0 to 1.2.3 formats 1.0.0 and 1.2.0, and releases 1.0.0 to 1.1.1 format 1.0.0 only: a file of a later format stops them with error 13, and its e-mail text with error 8. A file for someone else is of format 1.4.0, so both sides need release 1.4.0 or later. A key file of four keys opens formats 1.2.0 and 1.0.0, one of eight keys formats 1.4.0 and 1.3.0, and a phrase opens all four. Never give a key file of eight keys to a release before 1.3.0 (@sec:rd-7).

The four formats are frozen: a change to the bytes of a file or to their meaning is a format with a name and magic bytes of its own, added next to these. Which values of n the program writes is not part of the format: a file of format 1.4.0 holds its n, and a release that reads the format reads every n from 0 to 16.

The rules that turn a typed phrase into a key (@sec:rd-7) are part of every format. They make a phrase give the same key on every system, and they stay as they are for as long as a format that uses them is read.
