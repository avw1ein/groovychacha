# Constant time, interop and the limits of the tests {#ch:verification}

## Constant-time verification {#sec:te-5}

What is checked and how is in the table in @sec:te-1; the design is in @sec:st-12, and the results are in @sec:an-8-3. Things to
know:

- **Valgrind with secrets marked uninitialised** (`VALGRIND_MAKE_MEM_UNDEFINED`): Memcheck reports every
  conditional jump and every memory address that depends on them, and `--error-exitcode=99` turns a report
  into a failure. Whatever is meant to be public, a ciphertext, a tag, the outcome of a comparison, is
  declassified before the program looks at it. `ct_valgrind_detects_a_leak` runs the same program with
  `--leak`, a branch on a secret, and must fail (`WILL_FAIL`): the control.
- **In scope of `ct_valgrind`:** ChaCha20 with secret keys, sixteen blocks: the portable code always, and the
  vector code where the build and the CPU have it (two calls of AVX2, four of NEON); every key is that of
  RFC 8439 section 2.3.2, with its nonce and counter, so the answer is checked too. SHA-512, HMAC-SHA-512
  and BLAKE2b over secret input, HMAC-SHA-512 with a secret key. The MAC compare with a secret on either
  side. `hex_digit` for every byte value. `derive_keys` from a secret key file of eight keys, the tweak key
  of n, the salt and the three nonces, `pad64` with the secret mask, the cipher with keys A, B and C over
  secret plaintext (the salt, the nonces and n are public), and what `unseal` does with the ciphertext: the
  same keys, the tag compare, the decryption; at n of 0, 1, 2, 8 and 16: the keys of segments of either
  parity, also as the first, and a run from block 31 to 70 that starts in an odd segment at n = 0 and
  inside a segment at the others, and crosses segments at n of 1 and 2. The whole `seal` at the three
  levels, with a secret key file and secret plaintext. `derive_keys` from a secret phrase through Argon2i
  with a table of 1 MiB, compared with a run without secrets. `utf16_to_utf8` over a secret line of a
  Windows console with pairs and halves of pairs.
- **Out of scope by design:** Argon2id (its second half pass addresses memory by data), and `unpad64`,
  which runs after authentication and branches on the length of the last block, which is public
  then. `unseal` as
  a whole branches on its tag check, so its pieces are run instead.
- **The canonical form of a phrase in `ct_valgrind`.** `canonical_phrase` branches on what may be known, the
  fault and the length of the canonical form, so the test runs `phrase_scan`, which is all of it but those
  branches, and makes public only the faults, the length and the output. Eight lines, each secret from its
  first byte to its last: ASCII; Latin, Greek, Japanese and a character outside the BMP; marks out of their
  order, a blocked mark, U+FDFA, Hangul as syllables and as jamo, full-width and half-width forms, invisible
  characters, spaces and a CR at the end; a line that is not UTF-8; one with a control character; a short
  one; one of 1001 characters; and one with the compositions of the stored cases. The answer is compared
  with that of a run without secrets.
- **What the compiler makes of a mask.** gcc at `-O2` makes a conditional jump of a choice between two 64-bit
  values whose 32-bit mask is narrowed to one bit and widened again, which Valgrind reports; the mask is
  widened by a shift (`sel64` in `src/text.cpp`). gcc at `-O2` can also compute a public address
  from two values that both depend on the secret and cancel, which Valgrind reports as well: a loop counter
  compared with a secret length is therefore a mask that is gathered while the table is read. Run
  `ctest -L constant-time` with the three compilers at `-DGROOVYCHACHA_OPT_LEVEL=0`, `2` and `3` (@sec:te-1) before a
  change to that file is committed.
- **A division by two can be a division instruction.** clang for arm64 without optimisation can make `udiv`
  of a halving; the branch report allows no division in the code for a phrase, so the sort halves with a
  shift and Hangul divides by multiplication. The report of the arm64 build comes with the preset `arm64`,
  which runs `ct_branches` with `aarch64-linux-gnu-objdump`; for the three levels:
  `cmake --preset arm64 -B build/ct-arm64-O0 -DGROOVYCHACHA_OPT_LEVEL=0 && cmake --build build/ct-arm64-O0 && ctest --test-dir build/ct-arm64-O0 -L constant-time --output-on-failure -V`,
  and the same with `2` and `3`. By hand: `OBJDUMP=aarch64-linux-gnu-objdump tools/ct_branches.sh build/arm64/groovychacha`.
- **The branch report.** `tools/ct_branches.sh` cannot tell a loop over a public length from a
  branch on a secret, so only `hex_digit` is enforced. It lists the functions whose names hold `chacha20`,
  `Sha512`, `Hmac512`, `Blake2b`, `blake2b_long`, `ct_equal`, `hex_digit`, `GroovyChaChaCipher`, `pad64` or
  `derive_keys`, and the functions of the phrase normaliser; a
  function with secrets that is added under another name has to be added to that list. For the functions of the normaliser (the list `NO_DIVISION`
  of the script) a division instruction is a failure: a division takes a time that depends on its operands
  on many CPUs, and Valgrind does not see that. The control is the rest of the binary, in which the script
  must see a division. Read the report when a compiler changes.
- **`ct_timing`.** Two classes of input are timed in random order and compared with Welch's t-test, after
  dropping the slowest 5 %. A test passes if |t| < 10 in any of 3 rounds (noise passes in some round; a leak
  does not), and the early-exit compare of the control must show |t| > 10 in its first round. The classes:
  a MAC that differs at its first or at its last byte (the compare, and a whole `unseal` with a wrong tag);
  digits against non-digits; zero keys against random ones (`chacha20_blocks` with eight blocks, with the
  portable code and with the vector code where the build and the CPU have it; `sha512_compress` with eight blocks,
  portable and with the instructions, a zero state and message against random ones; `derive_keys` with eight keys
  at the three levels; HMAC-SHA-512); zero against random data (eight blocks through the cipher with keys
  A, B and C at the three levels; HMAC-SHA-512); and
  three lines of 24 bytes through `phrase_scan`: ASCII, eight characters of other scripts, and eight times
  U+FDFA, which becomes 144 code points; and 24 UTF-16 code units of ASCII against 12 surrogate pairs
  through `utf16_to_utf8`. Valgrind does not see the time that an instruction takes; this test is
  what measures it. Run it at scale 10 on an otherwise idle machine; a busy machine gives noise,
  and a leak shows as a |t| that grows with the number of samples.
- **The SHA-512 instructions.** `ct_valgrind` runs the compression with a secret state and secret blocks on the portable
  code, and on the instructions where the CPU that Valgrind presents has them; an `info:` line says which. That is
  the case on arm64 with Valgrind 3.26 or later (the job on `ubuntu-26.04-arm`), and never on x86-64, where the
  report of `ct_branches` and `ct_timing` on a CPU with the instructions are the checks. `ct_branches` also fails
  when one of the instructions stands outside the functions whose name has `sha512_` in it, where a CPU without
  them would come to it, and when a build that has the code holds none.
- **Native only.** Valgrind does not run under QEMU user mode, and timings under emulation say nothing about
  a real CPU: on arm64, `ct_valgrind` and `ct_timing` need a native arm64 machine, where the preset `ci` and
  the timing build of @sec:te-1 run them as on x86-64. The workflow
  `.github/workflows/constant-time.yml` does that on the runners when the code it checks
  changes: `ct_valgrind` and `ct_branches` on Linux x86-64 and arm64 with `g++-14` and `clang++` at the three levels,
  and `ct_timing` at scale 10 on Linux, macOS and Windows, x86-64 and arm64, each in a job of its own. macOS
  and Windows have only the timing test (Valgrind does not run on current macOS). Argon2's multiplications (BlaMka, 32 by 32 to 64 bits)
  are covered by neither test: Valgrind does not see the time of a multiplication, and `ct_timing` does not
  run Argon2.

## Interop between the builds {#sec:te-6}

`test_e2e <binary> <source root> --interop-make <dir> <label>` writes files with this build;
`--interop-check <dir> <label>,<label>,...` opens every file in `<dir>` and compares it with the text it
holds, failing on a file that does not open, a file that is not in the format of its case, a name it
does not know and a missing file. `tools/check_local.sh` runs the local interop (its build `interop`); by
hand, from the root of the repository, after the `ci` and `arm64` builds:

```sh
build/ci/test_e2e build/ci/groovychacha . --interop-make /tmp/interop linux-x64
QEMU_LD_PREFIX=/usr/aarch64-linux-gnu build/arm64/test_e2e build/arm64/groovychacha . --interop-make /tmp/interop linux-arm64
build/ci/test_e2e build/ci/groovychacha . --interop-check /tmp/interop linux-x64,linux-arm64
QEMU_LD_PREFIX=/usr/aarch64-linux-gnu build/arm64/test_e2e build/arm64/groovychacha . --interop-check /tmp/interop linux-x64,linux-arm64
```

The arm64 programs run through `binfmt_misc` (`qemu-user-binfmt`); `QEMU_LD_PREFIX` tells QEMU where the arm64
C library is. On a native arm64 machine the same two arm64 commands run without it, with the files of the
x86-64 build copied over. Every file name is `<label>.<case>.gcha`; the directory may hold the files of any
number of builds, and every label named to `--interop-check` must have all the cases.

Cases, fourteen for every build, all of them in format 1.4.0. Seven are made without a word, and so at `medium`: binary and armored, each with the key file `sample.key`, the ASCII phrase
(`The quick brown fox jumps over the lazy dog, again and again.`) and the non-ASCII phrase of the fixtures
(`build/ci/test_e2e --nfc-phrase` prints it), and armored with the same text typed another way (a byte order
mark, decomposed accents, a no-break space, the ohm and micro signs, full-width and half-width forms, a zero
width space, a soft hyphen, a trailing ideographic space; it must open with the NFC form). Three more are made with `level=max` and three with `level=high`:
`max-binary-keyfile`, `max-armored-keyfile` and `max-binary-nfc-phrase`, and the same names with `high`; and one with
`level=medium`, `medium-binary-keyfile`. The check insists on the format and the level of every file before it
opens it: a binary file must begin with the magic `G C 01 40` and hold the n of the level of its case, and
an armored one must hold the BEGIN line of format 1.4.0. The phrase files are made with `argon2id`, which takes
a quarter of the time, except `binary-ascii-phrase`, which is made with what the program does when nothing
asks, Argon2i; decryption follows the header. The text has all 256 byte values and all three line endings
(70001 bytes, then CR LF, CR and LF). The time of every file is logged in milliseconds, made and opened.

Windows adds five cases, which a label that begins with `windows` must have: a key file written by Windows
PowerShell 5.1 with `>` (UTF-16 with a byte order mark), the phrase piped by Windows PowerShell 5.1 with a
UTF-8 `$OutputEncoding`, a key file written by PowerShell 7, and the phrase piped by PowerShell 7 and by
`cmd.exe` after `chcp 65001`. A Windows checkout may turn `sample.key` into CR LF: that is a test too.

On the runners. `.github/workflows/build.yml` makes the files in each build job and uploads them
with the binaries, then opens all of them in one job per build: Linux x86-64 and arm64, macOS arm64 and
Intel (the `ci` builds, labels `macos-arm64` and `macos-x64`), Windows MSVC on x86-64 and arm64, and MinGW,
so all 7 x 7 combinations are opened. The MinGW files are made in a `pwsh` step:
the MSYS2 shell has no PowerShell 7 in its search path. `.github/workflows/release.yml` does the
same with the five release binaries (labels `linux-x86_64`, `linux-arm64`, `macos-universal`,
`windows-x86_64`, `windows-arm64`) before anything is attested or published; the universal macOS binary
opens every file on `macos-26` and on `macos-15-intel`, so both of its slices do.

Big endian. The preset `s390x` builds the program for s390x and runs, under QEMU, the unit tests and the test
`interop` (`cmake/interop_test.cmake`): the s390x build and the `ci` build
(`GROOVYCHACHA_INTEROP_PEER`) each make the fourteen files (labels `s390x` and `linux-x64`), and each opens all 28.
The s390x build has the portable ChaCha20 and SHA-512 only (`GROOVYCHACHA_SIMD` and `GROOVYCHACHA_SHA512` are forced OFF). `test_e2e` is not run there as a whole: QEMU does not limit the
address space of a child, and the residue scan looks for the little-endian form of some marks.

## Reading and using the local and runner results {#sec:te-7}

Every result is a local one first. The workflows run the tests once more on the runners, with the same
lines in their logs: `.github/workflows/build.yml` on every push of code to a branch, and the
release workflow on the binaries it publishes. A run of `build.yml` or `constant-time.yml` for code that
passed before (the record of `tools/ci_record.sh`) has its jobs skipped and no logs to
read: the logs of the run that passed are those of that code. Windows and macOS code has runner results only.

The macOS jobs (in `build.yml` the macOS builds and their interop, in `constant-time.yml` the timing test on
both Macs and the sanitizers on `macos-26`, in `release.yml` the macOS binary) run when the
repository variable `CI_MACOS` is unset or anything but `false`; the input `macos` of a run started by hand
overrides it, and the summary of the first job of a run says which it was. A run without macOS leaves the
record `build-nomacos` or `constant-time-nomacos`, so its logs say nothing about macOS: macOS code
(`__APPLE__`, the platform layer, the presets `universal` and `ci` on a Mac) needs a run with macOS, and so
does a release with a macOS binary, which asks for the record of such a run.

The book (`book.yml`, and the job `book` of `release.yml`) is built when the repository variable `CI_BOOK` is
unset or anything but `false`; a run started by hand follows it too. The summary of the run says which, and
gives the title and the number of pages of the PDF, which the run keeps as its artifact `book`. Its build
stops on a manuscript that is not in step with the documents, a reference without a target, a link to a
file or a diagram without its figure; it runs no test of the program. What to look at:

- **The `ok:`, `info:` and `skipped:` lines.** `ctest -V` (the presets do it) keeps them in the output, and
  `ctest --output-on-failure` shows the output of a failed test. A single test runs with
  `ctest --preset ci -R e2e`, and `test_e2e` can be run by hand:
  `build/ci/test_e2e build/ci/groovychacha . --scan-exe build/ci/groovychacha_scan --scan-lib build/ci/residue_scan.so`.
- **The skips that belong to a build.** A skip that is not in this table is a fault of the machine or of the
  test, and is looked into before a commit:

| Build | Expected `skipped:` lines and left-out tests |
|---|---|
| `ci`, native | the same file in another case, on a case-sensitive file system (the default on Linux); otherwise none, unless the lock limit is below 1 MiB (memory locking tests), the kernel has no `memfd_secret` or refuses it (`secret_map`), the account cannot give a file to another user (a FIFO of another user), the build or the CPU has no vector code (the comparison of the portable and the vector ChaCha20), or none of the SHA-512 instructions (the comparison of the two codes of SHA-512) |
| portable | the comparison of the portable and the vector ChaCha20, and that of the two codes of SHA-512 |
| static | the preloaded scan is left out (the scan binary scans) |
| sanitizers | the residue scan, error 7 with too little memory, the stack scrub test and the locking tests; `ct_valgrind` is not built |
| fuzzer | only `fuzz_parsers` and `fuzz_parsers_detects_a_fault` are built and run |
| `arm64` under QEMU | error 7 with too little memory, `secret_map`, a kill while the output is written (QEMU has no seccomp filter); the preloaded scan, `ct_valgrind` and `ct_timing` are left out |
| `s390x` under QEMU | `secret_map`, the comparison of the portable and the vector ChaCha20 and that of the two codes of SHA-512 (the build has the portable code only); only `primitives` and `interop` run |
| `mingw-x86_64` | nothing runs: the Windows code is compiled and linked, and its hardening is read |
| Windows runners (MSVC, MinGW) | `secret_map` (Windows has no such mapping), a FIFO as output (no FIFO in the file system), the warning about a key file that others can read (no file modes), a signal while the output is written (the size of a file cannot be limited) and a kill at that moment (no filter that ends the program there); the symbolic link cases run (the runners allow them), and PowerShell and `cmd.exe` are there; on a machine without them those cases are skipped. The preloaded scan, `ct_valgrind` and `ct_branches` are left out |
| macOS runners (`universal`; the sanitizer build of `ci` has those of sanitizers as well) | `secret_map` (macOS has no such mapping), error 7 with too little memory (`setrlimit` refuses a limit on the address space below what is mapped already, so no child can be limited), a kill while the output is written (no seccomp filter, and no file without a name); the same file in another case runs on the case-insensitive file system of the runners. The preloaded scan, `ct_valgrind` and `ct_branches` are left out |
| Runners whose CPU has no SHA-512 instructions, MinGW and the Intel Mac among them | the comparison of the two codes of SHA-512 |
| Linux runners of `build.yml` and the release | those of `ci`, native (and of static for the static builds); the release runners have no Valgrind, so `ct_valgrind` is not built there |

- **The `info:` lines of `primitives`.** How fast the compression of SHA-512 runs and the ChaCha20 keystream goes into memory (MB/s, the portable
  code next to the SHA-512 instructions or the vector code where both are there) and which code the program uses on this machine; what `available_memory()` reports; and that the process hardening is in force
  (`RLIMIT_CORE is 0 and the process is not dumpable`).
- **CPU-dependent results.** Which code of ChaCha20 and SHA-512 runs and what a residue scan can see depend on the CPU. Note the
  CPU with a result, compare the variants on one machine (`ci` against the portable build), and repeat the
  residue test several times after a change near `scrub_stack` (@sec:te-3).
- **Runner labels.** Every label is pinned, never `*-latest` for a build: `ubuntu-24.04`, `ubuntu-24.04-arm`,
  `macos-26` (arm64), `macos-15-intel`, `windows-2025-vs2026` and `windows-11-arm` for `build.yml` and
  `constant-time.yml`, `ubuntu-24.04` for `unicode.yml` and the book, and the same six labels for the release
  builds, whose static Linux binaries carry the glibc of Ubuntu 24.04; `ubuntu-26.04-arm` for the one job of
  `constant-time.yml` whose Valgrind knows the SHA-512 instructions of arm64; `ubuntu-latest` for the jobs that build nothing.
  The Linux jobs name their compiler: `g++-14`, which those images have next to their default GCC 13, and
  `clang++`. The macOS
  runners are slow and scarce, so a run waits longer for them. The images behind a label are rebuilt weekly with newer tools; a push is what shows such a
  change. An arm64 or macOS job that no runner takes is cancelled by GitHub after 15 to 17 minutes ("not acquired by
  Runner of type hosted"); the runner monitor restarts it (the skill runner-driven-development).
- **Results under QEMU.** A pass of the `arm64` preset shows that the arm64 code computes the right bytes and
  that the program behaves on arm64 as on x86-64. It shows nothing about the time of anything on a real arm64
  CPU, and the NEON code runs as QEMU emulates it (@sec:te-8).
- **Measured on the macOS runners** (`build` and `constant-time` on commit 193d5e8): `available_memory()`
  reports 1.7 to 2.9 GiB on `macos-26` (arm64), read while other tests of the build run beside it, and
  about 8 GiB on `macos-15-intel`; the phrase tests pass on both. The interop step takes 31.8 s on arm64 and
  18.5 s on Intel for a file made with Argon2i, and 1.9 to 4.8 s, and once 11.2 s, for one with Argon2id;
  these are virtual machines that other jobs share, so the times move from run to run. `ct_timing` at
  scale 10 gives a largest |t| of 1.94 on arm64 and 2.18 on Intel outside the control, which is detected
  at |t| = 245 on arm64 and 5071 on Intel.
- **The timing test.** Read the |t| of every line, not only the verdict: a |t| that grows from scale 1 to
  scale 10 is a leak; one that jumps between runs is a busy machine.
- **Measured on the local machine** (Intel Core Ultra 7 265, Linux, one core, the build of the `ci` preset,
  which uses AVX2 and the SHA-512 instructions, best of seven). The program, on one core (`taskset`), on 2027-01-01: with a key file 16 MiB takes 0.053 s to encrypt and 0.046 s to decrypt at `medium`, about
  317 MB/s, 0.070 s and 0.063 s at `high`, about 240 MB/s, and 0.126 s and 0.118 s at `max`, about 133 MB/s;
  1 MiB takes 0.007 s and 0.006 s at `medium`, 0.008 s each way at `high`, and 0.012 s each way at `max`. With
  `-DGROOVYCHACHA_SHA512=OFF`, as on a CPU without the instructions, 16 MiB takes 0.079 s and 0.068 s at `medium`,
  about 212 MB/s, 0.127 s and 0.118 s at `high`, about 132 MB/s, and 0.268 s and 0.259 s at `max`, about 63 MB/s. With
  `-DGROOVYCHACHA_SIMD=OFF` it takes 0.112 s and 0.106 s at `medium`, about 150 MB/s, 0.131 s and
  0.122 s at `high`, about 128 MB/s, and 0.185 s and 0.177 s at `max`, about 91 MB/s: at `medium` the keys
  take three SHA-512 compressions for a whole segment, and the three ChaCha20 blocks and the tag of every
  block set the speed, so there the vector code makes the program faster; at `high` the keys take three
  compressions for every four blocks, more than the tag. The
  ChaCha20 keystream alone (the `info:` line of `primitives`) runs at 667 MB/s with the portable code and
  3011 MB/s with AVX2, and the compression of SHA-512 at about 645 MB/s with the portable code and about 5600 MB/s
  with the instructions. A phrase adds about 7.7 s with Argon2i (2 GiB, 6 passes, 4 lanes) and about 1.8 s
  with Argon2id (2 GiB, 1 pass, 4 lanes); the peak memory with a phrase is 2.0 GiB. The flush of the output
  to the disk is not in these times: it adds about 9 ms to a run on 1 MiB and about 13 ms to one on 16 MiB,
  on ext4 on an NVMe drive (the medians of 9
  runs, with and without the flush). The interop step logs the time of every file.

## What the tests cannot show {#sec:te-8}

- that the construction is secure: the tests show that the code computes the format as it is written down
  and keeps its secrets; the strength of the format is the subject of @part:security, and nobody
  else has reviewed the construction;
- that no input breaks a parser: `fuzz_parsers` runs for a minute on inputs of at most 4096 bytes, and its
  inputs do not go through the Argon2 of a phrase;
- that the output survives a power failure: no test cuts the power. That the data is flushed before the file
  gets its name and replaces the target is seen by hand, with `strace -e trace=fsync,linkat,rename`;
- that the program stops with error 10 when the echo of a terminal cannot be switched off: the
  pseudo-terminals of the tests never refuse it;
- that `mlock` of the 2 GiB table succeeds on a small machine: it fails silently, and the `requirelock` test
  accepts error 15 and a whole round trip alike, whichever the machine gives;
- that `memfd_secret` keeps the table out of the kernel's direct map: `test_primitives` shows a zero-filled,
  writable mapping and no crash past the lock limit, and nothing more;
- the choice of the portable code on a real CPU without AVX2 or without the SHA-512 instructions: the build
  `old-cpu` of the local check shows it on CPUs that QEMU presents (Nehalem, Haswell and Cortex-A72), and a
  runner without the instructions shows it for SHA-512;
- a crash or a leak of the SHA-512 instructions of x86-64 on a system where no machine of the checks has them: the
  local machine runs them under Linux, and the `info:` line of `primitives` says whether a runner does;
- the data-independent timing mode (DIT) on an arm64 Linux CPU or a Mac: the program switches it on where
  `HWCAP` (Linux) or `hw.optional.arm.FEAT_DIT` (macOS) says the CPU has it, but no test on Linux or macOS
  reads the bit back, and under QEMU the answer is that of the emulated
  CPU (on Windows arm64 the hardening check reads it back, @sec:te-1);
- arm64 under emulation: the NEON code and the SHA-512 instructions on a real arm64 CPU, the time of anything, Valgrind on arm64,
  the preloaded residue scan, error 7 under an address-space limit and `memfd_secret`. They run on a native arm64
  machine: the arm64 runners of `build.yml` and `constant-time.yml`, or one with the preset `ci` and the
  timing build;
- what other compilers and other versions make of the masks of the phrase normaliser and of the code of
  ChaCha20: Valgrind and the branch report see what g++ and clang++ of the local machine and of the Linux runners
  make of them; what MSVC and Apple clang make of them is seen by the timing test on the Windows and macOS
  runners only;
- the Windows build on the local machine: it is compiled and linked there, and runs on the Windows runners
  only; the macOS build is compiled and run on the macOS runners only;
- that `PT_DENY_ATTACH` stops a debugger on macOS: the runners refuse every debugger, so there is nothing to
  compare with;
- error 7 on macOS (see the table of @sec:te-7), and the macOS estimate of the free memory (free, inactive
  and purgeable pages) on a loaded Mac;
- macOS Gatekeeper and notarization on a user's machine: the release binary is signed ad hoc and not
  notarized;
- the time of Argon2's multiplications on a CPU whose multiplier is not constant-time (@sec:te-5);
- that hibernation, swap of what could not be locked, or root and a process with `CAP_SYS_PTRACE` leave the
  secrets alone: the hardening is a mitigation, not a boundary (@ch:threat-model);
- a user's terminal emulator and shell: the tests type into a pseudo-terminal or a pseudo-console and pipe
  from a C++ program, and on Windows from PowerShell and `cmd.exe` as the runners have them.
