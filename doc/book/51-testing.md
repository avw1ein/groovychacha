# Testing {#ch:testing}

[]{#sec:te-lead}What is tested, how, why each test is built the way it is, and what the tests cannot show. For the
code layout see @part:implementation; for the cryptographic reasoning, @part:security;
for what the program promises, @ch:threat-model and @part:program. Everything is built
and tested on the local machine first: Linux on x86-64 natively, Linux on arm64 and on s390x (big endian) as
cross builds under QEMU user mode, and the Windows code compiled and linked with MinGW-w64;
`tools/check_local.sh` runs all of it at once. Then the GitHub workflows run it on Linux,
macOS and Windows runners of both architectures: `.github/workflows/build.yml` on every push of
code to a branch, `.github/workflows/constant-time.yml` and `.github/workflows/unicode.yml` when
a push of a branch changes their files, `.github/workflows/book.yml`, which checks that this book is in step with the
documents and builds it (`doc/README.md`), and `.github/workflows/release.yml`, which builds the five release binaries
natively, runs the whole `ctest` on them and opens the files of each with every other before it publishes
them (@sec:te-7 has the runners). Windows and macOS code runs only there; the macOS code is compiled there
too, since the local machine has no macOS SDK. The *Rules* of
@sec:te-2 are the part to read before changing a test, a platform file or the build.

## What runs {#sec:te-1}

```sh
tools/check_local.sh                                                            # every build below, at once
cmake --preset ci && cmake --build --preset ci && ctest --preset ci             # Linux x86-64
cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64    # Linux arm64: cross build, tests under QEMU
cmake --preset s390x && cmake --build --preset s390x && ctest --preset s390x    # big endian: after ci, tests under QEMU
cmake --preset mingw-x86_64 && cmake --build --preset mingw-x86_64              # Windows x86-64: compiled and linked only
cmake --preset universal && cmake --build --preset universal && ctest --preset universal   # on a Mac: arm64 and x86-64 in one file
```

The presets build with Ninja on every thread of the machine. The arm64 preset needs the cross compiler and
QEMU user mode (Debian and Ubuntu: `g++-aarch64-linux-gnu`, `qemu-user` and `qemu-user-binfmt`); its test
preset sets `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu`. On an arm64 Linux machine the preset `ci` builds and
tests natively, with everything that x86-64 has. The s390x preset needs `g++-s390x-linux-gnu` and the same
QEMU, and the `ci` build, whose program it exchanges files with (`GROOVYCHACHA_INTEROP_PEER`). The MinGW preset
needs `g++-mingw-w64-x86-64`; nothing of it runs here (there is no Wine in the check), so the Windows tests
run on the runners only. On a Mac the presets `ci` (that Mac's architecture) and `universal` (both, as
released; `ctest` tests the slice of that Mac) build and test natively, with Apple clang, CMake and Ninja;
the macOS runners run `universal` on an arm64 and on an Intel Mac, and the sanitizer build of `ci` on the
arm64 Mac when the code of `constant-time.yml` changes. The phrase tests need 2 GiB of free memory and a little more for the rest of the
process, since every phrase run takes the 2 GiB of Argon2. The test presets run with `verbose`, so every
`ok:`, `info:` and `skipped:` line is in the output.

| Test | Source | What it proves |
|---|---|---|
| `primitives` | `test/test_primitives.cpp` | Known answers of every algorithm: BLAKE2b and $H'$ (RFC 7693), SHA-256 (the FIPS 180-4 examples: empty, `"abc"`, the two-block message, one million `a`), HMAC-SHA-256 (RFC 4231 test cases 2 and 6), SHA-512 (the FIPS 180-4 examples: empty, `"abc"`, the two-block message of SHA-512, one million `a`), HMAC-SHA-512 (RFC 4231 test cases 2 and 6), Argon2i and Argon2id (RFC 9106 and the reference implementation's vectors), ChaCha20 (RFC 8439: the quarter round of section 2.1.1, the block function of section 2.3.2 and the five vectors of appendix A.1, the encryption of section 2.4.2 and the three vectors of appendix A.2, on the portable code and on the vector code, every vector run as 16 blocks so that the vector code runs), CRC-32; the portable ChaCha20 against the vector code on 1000 random cases (keys, nonces, 1 to 40 blocks, counters that run over 2^32), where the build and the CPU have the vector code; a changed key bit changes 192 to 320 of the 512 bits of a keystream block |
| `primitives`, formats 1.2.0 and 1.0.0 | `test/test_primitives.cpp` | Known answers of the tweak key, the MAC key, the mask of the length byte, the tweaks of blocks 0 and 259, ten blocks (one call of the vector code and two blocks more) and six blocks from block 2^32 - 3 (the counter wrap), which come from an independent implementation (@sec:te-2); that a phrase gives the keys of a key file with its 32 bytes of Argon2 output |
| `primitives`, format 1.3.0 | `test/test_primitives.cpp` | Known answers of the tweak key, the MAC key and the mask, of the same from a phrase through Argon2i and through Argon2id, of keys A and B of blocks 0, 1 and 259 and key C of blocks 0 and 1 and of blocks 258 and 259, of ten blocks and of six blocks from block 2^32 - 3, whose first block is odd, from the same implementation, and a container that it sealed, which must open |
| `primitives`, format 1.4.0 | `test/test_primitives.cpp` | With the inputs of format 1.3.0: known answers of the tweak key at n of 0, 1, 5, 8 and 16, the MAC key and the mask, of the same from a phrase through Argon2i and through Argon2id, of keys A and B of segments 0, 1 and 259 and key C of segments 0 and 1 and of segments 258 and 259 at n = 8, of runs of blocks across the ends of segments at n of 0, 1, 5 and 8 and of six blocks from block 2^32 - 3 at n of 0, 5 and 8, from the same implementation, and containers that it sealed at n of 8, 1 and 16, which must open |
| `primitives`, every format | `test/test_primitives.cpp` | The table of the formats, which format a magic names, and the levels and their names; that the keys and the tweaks of the formats differ, also those of format 1.3.0 and of format 1.4.0 at n = 0, that a bit of the salt changes a tweak of format 1.2.0 and none of format 1.0.0, that a bit of a nonce of formats 1.3.0 and 1.4.0 changes its tweak key and neither its MAC key nor its mask, and that n does the same in format 1.4.0; `pad32`, `unpad32`, `pad64` and `unpad64`; the container with a key file and with a phrase, in every format; error 13 with nothing decrypted for a changed byte, another key, another magic, the magic or the tag lines of another format, a cut container, KDF bytes out of range and KDF bytes that encryption does not write (a table of 1 MiB); in format 1.4.0 every n from 0 to 16 in the header, a changed n (error 13 by the tag) and an n above 16 (error 13 before any key is derived, also with a key file of four keys, and refused by `seal`); the cipher with random keys in every format (1000 blocks there and back, equal plaintext blocks, bits of the tweak key, of the nonces and in formats 1.3.0 and 1.4.0 of the salt, the tweak or the keys per block index, in format 1.4.0 that every block has the keys of its segment on both sides of the ends of segments for every n from 0 to 16, a run from a later block against that part of a whole run); that a changed bit of the key or of the salt changes every derived key; that a key file fits its format only (error 5, with the number of keys the format needs); what the destructors of `GroovyChaChaCipher`, `GroovyChaChaCipher130`, `GroovyChaChaCipher140`, `KeyMaterial` and `KeyMaterial130` leave; a fresh salt and nonce for every container, three nonces that differ from each other in formats 1.3.0 and 1.4.0, and no plaintext left in a sealed buffer |
| `primitives`, limits, text and platform | `test/test_primitives.cpp` | The KDF bounds and the two sets of KDF bytes that a file may carry, errors as exceptions, `ct_equal`, the key file parser (four keys and eight, and what makes a file one of eight), the e-mail text (in every format, with a known answer of each; tag lines of two formats are error 11), size arithmetic, buffer growth, memory locking, `secret_map`, `scrub_stack`, `decode_text` and the phrase canonical form (also the hash of the Unicode tables), the normaliser of the program against the plain one of the tests (`test/text_reference.cpp`), every Hangul syllable, the UTF-8 of a line of a Windows console (`utf16_to_utf8`) against the plain conversion of the tests, the sort of the normaliser and the bounds of its layout, the longest phrase and the longest line, `available_memory`, and, last, `harden_process` read back from the system (on Windows arm64 also DIT, which must be set with `GROOVYCHACHA_EXPECT_DIT=1`) |
| `e2e` | `test/test_e2e.cpp` | The real binary: the fixtures (`hello.gcha` and `test/format-1.0.0/` of format 1.0.0, `test/format-1.2.0/` of format 1.2.0, `test/format-1.3.0/` of format 1.3.0, `test/format-1.4.0/` of format 1.4.0, with the 300 blocks of `segments.txt` at n of 0, 1, 5 and 8), round trips in all four modes with sizes around the block (0 to 5000 bytes) in every format and at every level, and in format 1.4.0 around the segments of `high` and `medium`, the files of the older formats sealed by the test, the word `level=` and the variable `GROOVYCHACHA_LEVEL` (the n of each level, `medium` when nothing asks, what goes before what, names in any case, values that name no level, error 4 and 9 before the phrase is asked, a file of every format opened with any word or variable of a level), `format=` (error 4 before the phrase is asked) and `GROOVYCHACHA_FORMAT` (not read), a container under the magic or between the tag lines of another format, key files that do not fit the format (four keys for formats 1.3.0 and 1.4.0, eight for formats 1.2.0 and 1.0.0, five for any: error 5, with the name of the file and what the format needs) |
| `e2e`, phrase, words and variables | `test/test_e2e.cpp` | Phrase mode, `requirelock` and `GROOVYCHACHA_REQUIRE_LOCK=1` (error 15 or a whole round trip), error 7 under an address-space limit of 1.5 GB, the words and variables that choose the phrase KDF (what is written when nothing asks, what goes before what, which combinations are an error), `phrase` together with `key=`, a file whose KDF bytes are not those that encryption writes, seven arguments as the most (an eighth is error 3) and the usage text (no arguments, error 3) |
| `e2e`, refused and changed files | `test/test_e2e.cpp` | Wrong keys, a key that differs in the lowest bit of any of its keys (in a key file of four keys and in one of eight), a wrong phrase, tampering (a block, the header, the salt, each nonce, the tag), truncation, repeated blocks, a fresh salt, files of another version, each in every format; a changed character in the body of an e-mail text (error 12) |
| `e2e`, text, file names and output | `test/test_e2e.cpp` | Key files and e-mail text in other encodings, phrases piped and typed another way, refused phrases, bytes that are not translated, file names outside ASCII, the same file under other spellings and through links, the warning about a key file that other users can read (modes 0644 and 0640, and none for 0600), the output through a temporary file (links, a failed run, a run that a signal ends while it writes, a run that is killed when it starts to write) and into a FIFO (the user's own, and one of another user), a message with a file name outside ASCII, the ASCII-and-LF rule for the sources, a phrase typed into a terminal (a pseudo-console on Windows), on Windows what PowerShell 5.1, PowerShell 7 and `cmd.exe` hand to the program (@sec:te-4), and the memory residue scan |
| `hardening` | `cmake/check_hardening.cmake` | The finished binary carries its build hardening: an ELF PIE, a stack that is not executable, RELRO, BIND_NOW, the stack protector, and the IBT and SHSTK markers (x86-64) or `bti` landing pads and `paciasp` in the code and the BTI marker exactly when a probe linked by the same toolchain gets it, `GROOVYCHACHA_BTI` (arm64: a marker over a C library without BTI stops the program on a CPU with BTI); a static build has no interpreter and needs no library. A Windows binary (PE): ASLR, high-entropy ASLR, DEP and, built with MSVC, control flow guard. A macOS binary (Mach-O, thin or universal): every architecture position independent and with the stack protector, the architectures that `CMAKE_OSX_ARCHITECTURES` asks for, and a valid signature with the hardened runtime and without `get-task-allow` |
| `ct_valgrind`, `ct_valgrind_detects_a_leak` | `test/ct_valgrind.cpp` | Native builds, needs `valgrind` and `valgrind/memcheck.h`; label `constant-time`: with secrets marked uninitialised, no branch and no memory address depends on them in ChaCha20 (the portable code and the vector code), SHA-256, SHA-512, HMAC, BLAKE2b, the MAC compare, `hex_digit`, key derivation from a key file and from a phrase through Argon2i, the cipher with its tweaks or with the keys of its blocks or segments (format 1.4.0 at n of 0, 1, 5, 8 and 16), padding, what `unseal` does before the plaintext is public, and `seal` at the three levels and the sealing of the older formats, in every format; nor on the phrase in its canonical form (`phrase_scan`) and in the UTF-8 of a line of a Windows console (`utf16_to_utf8`); a deliberate leak must be caught (@sec:te-5) |
| `ct_branches` | `tools/ct_branches.sh` | Label `constant-time`: the conditional branches and divisions per function of the binary, as a report (the functions of ChaCha20, the hashes, `ct_equal`, `hex_digit`, `GroovyChaChaCipher` and `GroovyChaChaCipher512`, `pad64` and `unpad64`, `derive_keys`, `derive_keys_130` and `derive_keys_140`, the phrase normaliser); `hex_digit` must have no branch, and no function of the phrase normaliser may hold a division instruction. x86-64 and arm64; a cross build reads the arm64 binary with the objdump of the target |
| `ct_timing` | `test/ct_timing.cpp` | Option `-DGROOVYCHACHA_TIMING_TESTS=ON`, label `constant-time`: a dudect-style Welch t-test of the MAC compare, the hex decoder, ChaCha20 (`chacha20_blocks` with zero or random keys, the portable code and the vector code), the cipher of every format on zero or random data and its key derivation (format 1.4.0 at its three levels), HMAC-SHA-256 and HMAC-SHA-512, the canonical form of a phrase, the UTF-8 of a line of a Windows console, and `unseal` of a container whose tag is wrong in the first or in the last byte, in every format; a deliberate early-exit compare must be detected. `RUN_SERIAL`: nothing else of its build runs beside it |
| `unicode_check` | `test/unicode_conformance.cpp` | Option `-DGROOVYCHACHA_REGENERATE_UNICODE=<dir>` after `tools/fetch_ucd.sh <dir>`: the committed tables are what the generator makes of the data files, and the complete `NormalizationTest.txt` passes through the program's own normaliser, with every result equal to that of the plain normaliser of the tests, for the file, for every code point and for 20000 random strings and 20000 random lines |
| `fuzz_parsers`, `fuzz_parsers_detects_a_fault` | `test/fuzz_parsers.cpp` | Option `-DGROOVYCHACHA_FUZZ=ON`, Clang on Linux: libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer runs for 60 seconds over the code that reads what others made: `low2high`, `unseal` and `canonical_phrase` on random bytes, and the round trips in every format through `high2low` and `low2high` and through `seal` and `unseal`, which must give the data back; the first byte of an input chooses the case and the format. It starts from `hello.gcha` and the files of `test/format-1.0.0/`, `test/format-1.2.0/`, `test/format-1.3.0/` and `test/format-1.4.0/`, each behind a first byte that gives the cases that read it a key of the size its format needs, and seven short texts, and keeps the inputs that reach new code in the build directory for the next run. The control, the same with a read one byte past the data, must be found within ten minutes: it ends at its first find, a second or two on an idle machine, and the limit is for a busy one |
| interop | `test_e2e --interop-make/--interop-check` | Files made by each build open with every other build: locally x86-64 and arm64, and s390x and x86-64 (the test `interop` of the preset `s390x`, `cmake/interop_test.cmake`); on the runners Linux, macOS and Windows on both architectures (@sec:te-6) |

The local check list. Each line is one build in a directory of its own under `build/`; all of them must
pass before a commit that touches the code, the build or the tests, and before a release. A skipped part
must be one that @sec:te-7 names as skipped for that build.

`tools/check_local.sh` runs the whole list at once, as one pipeline per build
(configure, build, test), and prints one line per build with its result, its time and its log
(`build/check/<build>.log`); its exit code is 0 only if every build passed. The compile jobs are shared out
over the threads of the machine (`--jobs`). A run of `e2e`, of the QEMU builds and of the interop derives keys
from phrases, 2 GiB of Argon2 each, so such a test run waits for a memory token: there are as many as the
free memory holds at 2.5 GiB each (`--mem-gib`). The timing test runs last and alone. `--only ci,arm64`
runs some builds, `--list` names them, `--no-timing` leaves the timing test out. Measured on the local
machine (Intel Core Ultra 7 265, x86-64, 20 threads, 23 GiB free, the program that writes three formats, release 1.3.0): the
19 builds in 583 s, whose own times add up to 4263 s; the `arm64` build under QEMU (561 s) sets the time, and
the timing test adds 22 s at the end. A build directory that an older
CMake run made with another generator is deleted once (`rm -rf build/<dir>`): the presets use Ninja.

| Build | Commands | What it adds |
|---|---|---|
| `ci`, g++ | `cmake --preset ci && cmake --build --preset ci && ctest --preset ci` | the whole suite, warnings are errors |
| `ci`, clang++ | `cmake --preset ci -B build/clang -DCMAKE_CXX_COMPILER=clang++ && cmake --build build/clang && ctest --test-dir build/clang --output-on-failure -V` | the other compiler |
| portable | `cmake --preset ci -B build/portable -DGROOVYCHACHA_SIMD=OFF && cmake --build build/portable && ctest --test-dir build/portable --output-on-failure -V` | the build without the vector code of ChaCha20: the portable ChaCha20 runs the whole suite, end to end and under the residue scan |
| static, x86-64 | `cmake --preset ci -B build/static -DGROOVYCHACHA_STATIC=ON && cmake --build build/static && ctest --test-dir build/static --output-on-failure -V` | the program as it is released, a static PIE; the preloaded scan is left out |
| static, arm64 | `cmake --preset arm64 -B build/arm64-static -DGROOVYCHACHA_STATIC=ON && cmake --build build/arm64-static && QEMU_LD_PREFIX=/usr/aarch64-linux-gnu ctest --test-dir build/arm64-static --output-on-failure -V` | the arm64 release binary |
| sanitizers | `cmake --preset ci -B build/sanitize -DGROOVYCHACHA_SANITIZE=ON && cmake --build build/sanitize && ctest --test-dir build/sanitize --output-on-failure -V` | AddressSanitizer and UndefinedBehaviorSanitizer over the whole `e2e`, without the residue scan and the address-space limit; Valgrind does not run a sanitized binary, so `ct_valgrind` is not built |
| fuzzer | `cmake --preset ci -B build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DGROOVYCHACHA_FUZZ=ON -DGROOVYCHACHA_BUILD_TESTS=OFF && cmake --build build/fuzz && ctest --test-dir build/fuzz -R fuzz_parsers --output-on-failure -V` | `fuzz_parsers` and its control; no workflow runs it |
| `debug` | `cmake --preset debug && cmake --build --preset debug && ctest --preset debug` | the Debug build: no optimisation, warnings are errors, no `_FORTIFY_SOURCE` |
| constant time | `for cxx in g++ clang++; do for o in 0 2 3; do d=build/ct-$cxx-O$o; cmake --preset ci -B $d -DCMAKE_CXX_COMPILER=$cxx -DGROOVYCHACHA_OPT_LEVEL=$o && cmake --build $d && ctest --test-dir $d -L constant-time --output-on-failure -V; done; done` | `ct_valgrind` and `ct_branches` with both compilers at `-O0`, `-O2` and `-O3` (@sec:te-5) |
| Unicode | `tools/fetch_ucd.sh build/ucd && cmake --preset ci -B build/unicode -DGROOVYCHACHA_REGENERATE_UNICODE=$PWD/build/ucd && cmake --build build/unicode && ctest --test-dir build/unicode -R unicode_check --output-on-failure` | `check_unicode`: needs the network once, for the files of unicode.org |
| timing | `cmake --preset ci -B build/timing -DGROOVYCHACHA_TIMING_TESTS=ON -DGROOVYCHACHA_TIMING_SCALE=10 && cmake --build build/timing && ctest --test-dir build/timing -R ct_timing --output-on-failure -V` | `ct_timing` at scale 10, on an otherwise idle machine |
| `arm64` | `cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64` | the arm64 build under QEMU user mode |
| `s390x` | `cmake --preset s390x && cmake --build --preset s390x && ctest --preset s390x` (after `ci`) | big endian under QEMU user mode: the unit tests, and the files of the s390x and the x86-64 build open with both (@sec:te-6) |
| `mingw-x86_64` | `cmake --preset mingw-x86_64 && cmake --build --preset mingw-x86_64 && cmake -DBINARY=build/mingw-x86_64/groovychacha.exe -DCOMPILER_ID=GNU -P cmake/check_hardening.cmake` | the Windows code (the platform layer, the test harness, the PowerShell and console tests), compiled and linked with warnings as errors, and the PE hardening of the result; nothing runs |
| interop | @sec:te-6 | files of each build open with the other |

`cmake --build --preset ci --target sbom` writes `build/ci/groovychacha.cdx.json`, the CycloneDX 1.5 SBOM of the
binary (`tools/gen_sbom.sh`); `cmake --build --preset arm64 --target sbom` does the same for
the arm64 build. Both must still generate before a release.

## Rules for writing a test {#sec:te-2}

- **A skip is never silent.** A part that cannot run prints `skipped: <why>`; the test presets run with
  `verbose`, so the line is in the output. A test must also fail loudly when its precondition is missing,
  not pass.
- **Every detector has a control.** A scanner or a harness is shown something it must find before its
  silence is believed: the residue scanner finds a mark that is there (a shell that holds it, a plain
  copy on the heap, one in the dead stack), `ct_valgrind` must catch a deliberate leak, `ct_timing` an
  early-exit compare, the fuzzer a read past the end of its input, `ct_branches` must see a division somewhere
  in the binary, the terminal harness must get the usage text back, the comparison with the plain
  normaliser must see a difference where there is one.
- **Test sources are ASCII.** Non-ASCII text is built from code points (`utf8({...})`, `B({...})`), and
  `test_e2e` checks that `src`, `tools`, `test`, `cmake` and the build files are ASCII with LF line endings,
  so that every compiler and every checkout sees the same bytes (labels in them are hashed into keys).
- **Bytes come from C++.** Byte-exact inputs (a phrase with a byte order mark and CR LF, data with CR, LF,
  0x1A and NUL, a key file as UTF-16) are written by `test_e2e.cpp` or are committed fixtures.
  `.gitattributes` keeps the fixtures and `*.gcha` untouched.
- **Take expected values from an independent source** (Python's `unicodedata`, the RFCs and FIPS
  documents, the reference implementation of Argon2), never from the code under test. The known answers of
  the formats (keys, tweaks, blocks, and in formats 1.3.0 and 1.4.0 whole containers) are computed by an implementation
  of the formats as they are written down (@sec:st-5) that shares no code with
  the program: Python's `hmac` and `hashlib` and the ChaCha20 of its `cryptography` library, and for the
  phrases of formats 1.3.0 and 1.4.0 the Argon2 of OpenSSL (`openssl kdf`). The canonical form of a phrase has two sources: the
  conformance file of Unicode and Python's `unicodedata` for the cases with a stored answer, and for every
  other input the plain normaliser in `test/text_reference.cpp`, which computes the
  canonical form with binary searches, an insertion sort and branches, shares no code with
  `src/text.cpp` and is itself run against the conformance file. A convenient "fix" such as
  stripping a trailing CR is a format change.
- **A known answer of a format pins the format.** The stored answers and the files in
  `test/format-1.0.0/`, `test/format-1.2.0/`, `test/format-1.3.0/`, `test/format-1.4.0/` and `hello.gcha` are never updated to make a test pass: a
  failure there means that a format has changed (@sec:st-10).
- **A phrase test that is not about the KDF asks for `argon2id`.** Argon2i, which a phrase goes through when
  nothing asks, takes about four times as long, and every run is 2 GiB.
- **Tamper by XOR**, so that the byte always changes; a test that writes a constant sometimes writes what
  is already there.
- **Timing tests read one shared buffer.** Both classes must see the same memory layout: two arrays differ
  in alignment and aliasing, and that alone can give a large |t|. Prepare the class's input untimed, in one
  buffer, and time only the call.
- **Do not hard-code what the compiler decides.** The `scrub_stack` test depends on the frame layout: it
  first shows that the pattern is there (and skips where the frames do not line up), then allows 16 bytes
  (the alignment padding of the live frame). Any change to `scrub_stack` or the frames above it must be
  followed by that test, and by the residue test several times (@sec:te-3).
- **Pin every downloaded input by hash** (`tools/fetch_ucd.sh`), and keep unversioned
  inputs (the Unicode licence text) in the repository. `writefile` makes files with mode 0600: set 0644 on
  a fixture before committing it.
- **Sanitizers turn `mlock` into a no-op and reserve address space**, so the locking tests, the stack
  layout test, the address-space limit and the residue scan are skipped under them. They also report a
  `memcmp` of zero bytes through a null pointer, which an empty buffer hands over: test the length first.
- **What a destructor leaves is tested on two objects.** Two objects made with different keys are built in
  static room with placement `new`, must differ, and must be the same bytes after their destructors have
  run. A destructor wipes with `wipe()`: the compiler drops a plain store to an object whose life ends
  there, and this test is what shows it (the mask of the length byte in `KeyMaterial`).
- **Derived secrets are shown to be the right ones before a scan may find none.** What the program derives
  for one file depends on the salt of that file, so a mark for the residue scan is derived by the test from
  the container, with the code of the program, and must open the container (its tag, its first block)
  before the scan runs (@sec:te-3).
- **A container with a small table is for the code of the program, not for the program.** The program opens
  a file only when its KDF bytes are one of the two sets that encryption writes, both with 2 GiB. A test that
  seals with a table of 1 MiB opens the container in its own process with `KeyInput::any_kdf`, and a test
  that runs the program on a phrase file lets the program make the file.
- **A FIFO in a test has its reader first.** Opening a FIFO for writing waits for a reader, so the test opens
  the reading end without blocking before it runs the program (`make_fifo`), and reads what arrived
  afterwards. The owner of a file can be changed only by root: `give_to_other_user` tries it directly and
  then through `sudo -n`, and the test says so when neither works.
- **What emulation cannot do is a skip, not a pass.** A test that QEMU user mode cannot run (an
  address-space limit on a child, a preload into the binary with a native shell as control, `memfd_secret`)
  says so with a `skipped:` line or is left out of the cross build by `CMakeLists.txt`;
  Valgrind and the timing test are not run under emulation at all.
- **Give a new experiment a timeout and diagnostics on stderr.** A hung test holds the check list, and ctest
  loses what the test had on stdout when it kills it: use `ctest --timeout 240` while the experiment is new,
  and `fprintf(stderr, ...)`. Remove both when it works.
- **Both compilers, warnings as errors.** g++ and clang++ warn about different things, and the check list
  builds with both under `-Werror`.
- **A CMake custom command that carries a list needs `VERBATIM`**, or the shell cuts it at the semicolons.

## The memory residue scan {#sec:te-3}

Question: after the program has ended, does a key, the phrase or the plaintext survive anywhere in its
memory? `test/residue_core.cpp` searches every writable region of the process that
`/proc/self/maps` lists at the moment it exits (on macOS every readable and writable region that
`mach_vm_region` reports, on Windows the committed private memory that `VirtualQuery` reports). The marks are XOR-masked in the environment (with 0x5a) and
parsed at start-up in a static initialiser, so the scan does not disturb the dead stack and does not find
its own marks in the environment. It is run after encryption, after decryption and after a failed
authentication.

What is looked for (`residue_with` in `test/test_e2e.cpp`; a run of the scanner takes at most
16 marks):

| Marks | Runs |
|---|---|
| The first and the last key of the key file in use, as text and as bytes (of the other key file the first key); the plaintext | encryption, decryption, decryption with another key file of the same size (error 13), in each format |
| What the program derives for one container (below), in each format; the first 16 bytes of K from the key file, and in formats 1.3.0 and 1.4.0 its last 16 bytes as well; the plaintext | decryption with the key file; decryption of the same container with its tag changed (error 13: the keys are derived before the tag is looked at) |
| What the program derives for one container; the first and the last half of K that Argon2 makes of the phrase (16 of 32 bytes in format 1.2.0, 32 of 64 in formats 1.3.0 and 1.4.0); the start of the phrase; the plaintext | decryption with a phrase, in formats 1.2.0, 1.3.0 and 1.4.0 |
| 16 bytes from the start, from the ASCII half and from the other half of a random phrase of 1000 characters, half of them of four bytes; four ASCII characters of it as the normalisation holds them (in the slots of their bytes, as cells of the first sort, of the composition and of the bytes); two characters of four bytes in their slots; the plaintext | encryption, decryption, decryption with a wrong phrase |
| The Japanese part of the non-ASCII phrase as UTF-8 and its first two characters in the slots of their first bytes; the plaintext | encryption with the phrase typed another way, decryption with its NFC form |

A key file or a phrase is known before the program runs. What the program makes of it for one file is not,
because the salt is in every key. Those marks are therefore made for decryption. The test reads the salt
from the container and derives, with the code of the program (`derive_keys`, `Hmac256`, `chacha20_blocks`):
the tweak key and the inner HMAC state keyed with it, the MAC key, the tweak of block 0 (its ChaCha20 key)
and the two halves of its keystream block. The test builds the message of that tweak itself, as the format
of the container says: `GroovyChaCha 1.2.0 block`, the salt and eight zero bytes in format 1.2.0,
`GroovyChaCha 1.0.0 block` and eight zero bytes in format 1.0.0. In formats 1.3.0 and 1.4.0 the test reads
the salt and the three nonces, and in format 1.4.0 n, and derives, with `derive_keys_130` or
`derive_keys_140`, `Hmac512` and `chacha20_blocks`: both halves of the tweak key and of the MAC key, the
inner HMAC state keyed with the tweak key, keys A, B and C of block 0, from the messages
`GroovyChaCha 1.3.0 block AB` and `GroovyChaCha 1.3.0 block C`, or of segment 0, from
`GroovyChaCha 1.4.0 segment AB` and `GroovyChaCha 1.4.0 segment C`, each with the salt and eight zero bytes,
and the first half of each of the three keystream blocks of block 0. Before the scan may find
none of them the test shows that they are the keys of that container: its tag must be the HMAC under the MAC
key, and its first block must open to the plaintext with the keystream of ChaCha20 under the tweak, with the
nonce of the header and counter 0, and in formats 1.3.0 and 1.4.0 with the three keystreams, each under its
key, with the nonce of its stream and counter 0. The containers are made by the program in format 1.4.0 and
sealed by the test (`seal_frozen`) in the others; the phrase case, with `argon2id`, is in formats 1.2.0,
1.3.0 and 1.4.0; the test derives the 32 or 64 bytes that Argon2 makes of the
phrase and the salt once, with the 2 GiB that the program takes, and from them the keys as from the bytes of
a key file. Format 1.0.0 derives its keys with the code of format 1.2.0.

Two ways in, sharing the same core:

- the **scan binary** `groovychacha_scan` (every build that is not sanitized, the cross build and the static
  builds included): the program's sources built with `GROOVYCHACHA_RESIDUE_SCAN`, whose `exit_process` calls
  `residue_scan_at_exit()` first, so the search runs exactly where the program would end, after
  `scrub_stack`. That `#ifdef` is the only test hook in the program, and it is absent from the real binary;
- the **preloaded library** `residue_scan.so` (native, dynamic builds): `LD_PRELOAD` into the real binary,
  hooking only `_exit` and a constructor. A native dynamic build runs both, which ties the one scanner to the
  other. A static build has no loader to preload into, and a cross build has no native shell for the control
  of the library, so there only the scan binary runs.

Controls (the test fails unless they are found): the preload scanner is shown a shell that holds the mark;
the scan binary keeps a plain copy of the mark on the heap (`SCAN_CONTROL=heap`) and in the frame of the scan
function in the dead stack (`SCAN_CONTROL=stack`; the pointer is `volatile` so it is not optimised away).

**The scanner runs on the very stack it inspects.** It moves its own frames 96 KiB down (`alloca`), ignores
hits inside its own zone (shown separately with `SCAN_VERBOSE`), and copies the bytes around a hit before
printing, or it would report its own data as residue. Check any change to a scanner against an injected leak
(a build that keeps a plain heap or stack copy of a secret: the scan must name it) before believing green or
red. A copy that nothing reads is removed by the compiler, so the copy of such a build is kept through a
`volatile` pointer.

The normalisation holds a phrase in forms that are not its bytes: its code points in the slots of their
first bytes, the cells of the first sort, the cells after the composition and the cells of the bytes
(`src/text.cpp`; @sec:st-7-1). The test computes the marks of these
forms from the phrase and from the layout of a cell, so they change when the layout does.

What a scan can and cannot see:

- **Vector registers keep plaintext, and code that runs after the wipe can save them on the stack.** glibc's
  `memmove` copies through the vector registers, and on a CPU with AVX-512 through registers that
  `vzeroupper` does not clear; the dynamic linker's resolver for a lazily bound symbol saves all vector
  registers on the stack. That is why `exit_process` is `_exit`, straight after the scrub; the binary is
  also linked with `-z now`, so none of its own symbols is resolved lazily. Whatever runs after the scrub (a signal handler, a loader) may spill
  registers; expect NEON and AVX to hold secrets in the same way.
- A scan can only show such a spill on a CPU that has the wide registers and runs the code paths that use
  them. Note the CPU of the machine with a result, and **run the residue test several times** after any
  change near `scrub_stack`, `exit_process`, the allocators or the vector-heavy code.
- Failures that alternate on one commit mean the harness first (the test reads one number from the
  scanner's output, and the scanner must not print its own data).

## The terminal, PowerShell and cmd tests {#sec:te-4}

`run_on_terminal` in `test/test_os.h` runs the program with a terminal for standard input and
output, as a person would: on Linux and macOS (`test/test_os_posix.cpp`) a pseudo-terminal,
`posix_openpt`, `setsid` plus `TIOCSCTTY` in the child, and typing only once the echo is off
(`wait_for_echo_off`); on Windows (`test/test_os_win32.cpp`) ConPTY
(`CreatePseudoConsole`, looked up at run time); with a timeout of 90 seconds for a run. `test_e2e`
(`terminal_tests`):

- checks the harness first: the program's usage text must come back through the terminal;
- types the non-ASCII phrase of the fixtures (Latin, Greek, Japanese and U+1D11E, a character outside the
  BMP) twice for an encryption with `argon2id` and checks the exit code, that nothing of the phrase is
  echoed, that the file opens with the same phrase piped, and that a decryption with the phrase typed once
  gives the plaintext;
- types a phrase that is too short, one of 1001 characters, a phrase whose repetition differs and then a good
  pair, and checks the three messages (`too short`, `too long`, `differ`) and that the file opens with the
  good phrase;
- types Ctrl+D (Linux, macOS) or Ctrl+Z and Enter (Windows) at the prompt: error 10, and no output file.

The prompts are matched on their first words (`Enter key phrase`, `Repeat`), and Enter is sent as CR, which
the terminal turns into LF as a keyboard would.

ConPTY pitfalls: start the child with `STARTF_USESTDHANDLES` and three `INVALID_HANDLE_VALUE`, or it keeps
the runner's redirected handles and sees no console (standard input reads nothing, exit code 10); answer the
console's cursor position query (`ESC [ 6 n`, with `ESC [ 1;1 R`); match prompts on one word, since the
console renders spaces its own way.

What the Windows shells hand over (`powershell_tests`, asserted only where @sec:rd-7-phrase promises it):

- Windows PowerShell 5.1 pipes ASCII, so every other character is `?` and the keys are those of another
  phrase, with no error (reported). With `$OutputEncoding = New-Object System.Text.UTF8Encoding $false` it is
  right (asserted); PowerShell 7 is right by default (asserted).
- `>` in 5.1 writes a key file as UTF-16 with a byte order mark; the program reads it (asserted, also for
  PowerShell 7, which writes UTF-8).
- `cmd.exe` pipes in the code page of the console: with `chcp 65001` the phrase arrives as UTF-8 and the file
  opens with it; after `chcp 437` the program refuses the phrase with error 10, so there is no wrong key
  (both reported). `cmd` scripts need backslash paths (`/` starts an option).
- mintty without ConPTY presents standard input as a pipe: the phrase is echoed and not confirmed. Not
  testable on a runner.
