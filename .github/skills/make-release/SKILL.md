---
name: make-release
description: Make a GroovyChaCha release. Use when asked to make, cut, publish or tag a release, bump the version, or "release X.Y.Z". Knows the two separate versions (program version vs file format version; the program reads and writes format 1.4.0, at three levels), the files each one touches, how a new format is added next to it, the local checks, the release commit on a branch whose build workflow must pass before the merge, the tag-triggered release workflow on the Linux, macOS and Windows runners (x86-64 and arm64) with its interop check, SBOMs, attestations and checksums, the book (a new one, or that of an earlier release: CI_BOOK), and what to do when something fails.
---

# Making a GroovyChaCha release

A release is a **version tag** `vX.Y.Z` on `main`. Pushing the tag runs
[release.yml](../../workflows/release.yml) on five runners: it builds and tests
`groovychacha-X.Y.Z-linux-x86_64` on `ubuntu-22.04` and `groovychacha-X.Y.Z-linux-arm64` on `ubuntu-22.04-arm` (both
static PIEs), `groovychacha-X.Y.Z-macos-universal` on `macos-26` (arm64 and x86-64 in one file, macOS 11 or
later, ad hoc signed with the hardened runtime, not notarized), and `groovychacha-X.Y.Z-windows-x86_64.exe` on
`windows-2025-vs2026` and `groovychacha-X.Y.Z-windows-arm64.exe` on `windows-11-arm` (MSVC, the C++ runtime
linked in, not signed); opens the files of every binary with every other (`interop`, the macOS binary on
`macos-26` and on `macos-15-intel`, so both of its slices); makes a CycloneDX SBOM (`.cdx.json`) for each,
attests the build provenance and the SBOM of each binary, and creates the GitHub Release in the public
repository `avw1ein/groovychacha` with the five binaries, the five SBOMs, the book and `SHA256SUMS`. With the
repository variable `CI_MACOS` set to `false` the macOS binary is left out: four binaries and four SBOMs, and
the notes say so. The book is `groovychacha-X.Y.Z-book.pdf`, built from the tagged commit and attested, when the
repository variable `CI_BOOK` is not `false`; with `CI_BOOK` false the release carries the book of the latest
earlier release that has one, unchanged and under its own name, and the notes say so.

Every check before the push runs on the local machine (`tools/check_local.sh`). The release commit goes on a
branch; its push runs [build.yml](../../workflows/build.yml) (and `constant-time.yml` and `unicode.yml` when
it touches their files), which must pass before the branch is merged into `main`. A run that passes leaves
a record of the code it tested (`tools/ci_record.sh`), so the push of `main` after the merge skips the jobs
of the code that passed, and `release.yml` refuses to publish code without that record. Everything before
the tag is yours to do and verify; the tag is the point of no return.

Pushing, starting and watching runs is the work of the runner monitor, a subagent on a small model
(Claude Haiku): the runner-driven-development skill
([../runner-driven-development/SKILL.md](../runner-driven-development/SKILL.md)) has its rules, its commands
and the text of the brief. You commit locally, hand over, do not wait, and read its report once. Do not run
`git push`, `gh workflow run` or `gh run watch` yourself. Without a small model at hand, push nothing and give
the owner the commands.

## Two versions, never mix them up

[src/version.h](../../../src/version.h) holds the program version and the name and magic of the file format:

| | Program version | File format version |
|---|---|---|
| Constant | `PACKAGE_VERSION` | `FORMAT_NAME` (`"GroovyChaCha 1.4.0"`) and `MAGIC` (`'G','C', major, minor*16+patch`) |
| Meaning | The release you are making | The on-disk container of the format, its e-mail tags, its key labels, the messages of the keys of its segments, the size of its key file, the values of a field of its header that it accepts (n, 0 to 16), and the rules that turn a phrase into bytes (with their Unicode tables) |
| Changes | Every release | Never. The format stays as it is; a release can add a new format next to it |
| Named after | The release | The release that *introduced* the format; later releases keep that name |
| Git tag | `vX.Y.Z` | none |

The program reads and writes one format, 1.4.0: three ChaCha20 streams on blocks of 64 bytes with a key of
512 bits, HMAC-SHA-512 and a key file of eight keys, with three keys for every segment of $2^n$ blocks and n
in the header. Encryption writes it at the level that the word `level=` or the variable `GROOVYCHACHA_LEVEL`
names: `medium` (n = 8, `DEFAULT_LEVEL` in [src/common.h](../../../src/common.h)) when neither asks, `high`
(n = 5) or `max` (n = 0). There is no word for a format. Decryption checks the magic or the tag lines of the
e-mail text, and takes n from the header, any n from 0 to 16. Files of earlier releases open with release
1.3.0, and a fix for them can come as a release from a branch of release 1.3.0 (README.md, section 1, "Files
of earlier releases"); this skill has no steps for such a release: they are written when one is needed.

- **The format is frozen.** `hello.gcha` and `test/format-1.4.0/` are never regenerated; a release that does
  not add a format leaves the format name and magic, the labels, the range of n and the fixtures alone. Which
  n a level writes is not part of the format; a change to it is the owner's decision. If `test_e2e` fails on
  a fixture, or a stored known answer of `test_primitives` fails, the format *was* changed by accident: stop
  and tell the owner; do not regenerate a fixture or update an answer to make the test pass.
- **A new format is added next to format 1.4.0, which stays readable.** Nothing that changes the bytes of a
  file is done under the name of a format that exists. Which format encryption writes is the owner's
  decision. A phrase opens a file of the format; a key file must have eight keys (`sample.key` is the
  sample).
- The name of the format is hashed into its keys. Changing it makes every existing file of the format
  unreadable.
- Byte 3 of a magic is `minor*16+patch`, so minor and patch of a format number must each be 0-15.
- Example: program 1.4.0 writes e-mail messages that start with `*BEGIN GroovyChaCha 1.4.0 message` at every
  level, and so will a later 1.4.1 or 1.5.0 that adds no format. That is correct, not a stale string.
- **A format can be added ahead of its release.** Compare the format name in the tree with the last release
  (`git diff vPREV -- src/version.h`): a format name that the last release does not have means that the
  release you are making introduces that format. Its version must then equal the format's number, the work of
  the appendix is already done (check it: fixtures in `test/format-N/`, `ctest --preset ci`), and what is
  left is section 3, with release notes that start by saying that format N is added, which formats the
  release reads and writes, and which releases cannot read its files. Format 1.4.0 was prepared this way
  before its release.

## 1. Find out what you need (ask what is missing)

1. **New program version `X.Y.Z`**, higher than the current `PACKAGE_VERSION` and than every tag
   (`git tag --list 'v*'`).
2. **Does the release add a file format?** Ask if not stated. If yes, follow the appendix first. Which
   format encryption writes, and whether it still writes an older one, is a question of its own, and also
   the owner's decision.
3. **Source:** a branch `release/X.Y.Z` from the current `origin/main`, or the branch of the last change
   when it is not merged yet; clean (`git status`, `git log -1`).
4. **Release notes:** the `## [X.Y.Z] - YYYY-MM-DD` section of `CHANGELOG.md`. Ask what goes in if it is
   not clear from the commits since the last tag.
5. **With or without macOS?** Ask the owner for the branch run and again for the tag: the repository
   variable `CI_MACOS` may still say `false` from other work. A release with a macOS binary needs a run of
   `build.yml` with macOS for its code; a release without one has four binaries and four SBOMs, and its
   notes say that it has no macOS binary (the runner-driven-development skill, "With or without macOS").
   Each brief carries the answer as its line `macOS: yes | no`, and the monitor sets the variable.
6. **With or without a new book?** Ask together with the question about macOS, for the branch run and for
   the tag. A new book (`CI_BOOK` unset or `true`) is built by `book.yml` on the push of the branch and by
   the release from the tagged commit; without one, `book.yml` does nothing and the release carries the book
   of the latest earlier release (and stops if there is none). Each brief carries the answer as its line
   `Book: yes | no`, and the monitor sets `CI_BOOK` (the skill update-book has the book).
7. **Go-ahead for the irreversible part** (section 5). If the request already says to publish, that is it.

## 2. Pre-flight checks (stop and report on any failure)

- `git status --porcelain` is empty, the release branch is checked out and holds `origin/main`
  (`git merge-base --is-ancestor origin/main HEAD`), `gh auth status` works.
- The tag is new: `git fetch origin --tags`, then `git tag -l vX.Y.Z` and `git ls-remote --tags origin vX.Y.Z`
  are both empty.
- The tools: g++ and clang++, cmake 3.21 or newer, ninja, valgrind (with `valgrind/memcheck.h`),
  g++-aarch64-linux-gnu, g++-s390x-linux-gnu, g++-mingw-w64-x86-64, qemu-user with qemu-user-binfmt, binutils
  for aarch64 (objdump), pandoc and LuaLaTeX for the book (doc/README.md), and free memory for the phrase tests: 2.5 GiB for each that runs at once
  (`tools/check_local.sh` shares out what there is).

## 3. Prepare the release commit (no format added)

1. In `src/version.h` set `PACKAGE_VERSION "X.Y.Z"`. Nothing else in that file.
2. Update the program version in the document titles (line 1 of README.md, STRUCTURE.md, TESTING.md,
   ANALYSIS.md, VISUALIZATION.md) and in the first line of the section *What is supported* of SECURITY.md
   (`Release X.Y.Z and main`); when the release adds a format, that section says what the release reads
   and writes, as it says it of `main` before. Leave every `1.4.0` that names the *format* alone
   (`GroovyChaCha 1.4.0` in labels, tag lines and messages, `test/format-1.4.0`, the magic), and the releases
   and formats that the section "Files of earlier releases" of README.md, the lead of CHANGELOG.md and the
   sections of released versions name. A program version that is also the number of a format (1.4.0) cannot
   be told from it by a pattern: read each hit of
   `grep -rn "1\.[0-9]\.[0-9]" --include='*.md' --include='*.h' --include='*.cpp' . | grep -v '^./.git/'`.
3. Add the `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` below `## [Unreleased]` (move what is there),
   beginning with a bold line on the file format: unchanged, or which format is added (then also which
   formats the release reads and writes, and which earlier releases cannot read the files of the added one).
4. Nothing else carries the version: the usage banner, the test of the usage text, the SBOM and the title
   page of the book read `PACKAGE_VERSION`.
5. Bring the book in step (the skill update-book has the steps). The new section of `CHANGELOG.md` goes into
   `doc/book/81-release-history.md` as the first section after `Unreleased`,
   `## Version X.Y.Z (YYYY-MM-DD) {#sec:cl-X-Y-Z}`, with its subsections as `### Documentation {-}` and its
   text in the terms of the book (`@sec:` references, no names of Markdown documents in running text).
   `doc/book/build.sh check` lists it and everything else that the documents changed since the book was
   last brought in step; then `doc/book/build.sh sync`, after which `check` must report that the book is
   in step, and `doc/book/build.sh pdf`. Look at the title page:

   ```sh
   pdftotext -l 1 build/book/GroovyChaCha.pdf - | grep -E 'Version X\.Y\.Z'
   ```

   The release workflow builds the book again from the tagged commit when `CI_BOOK` says so, and stops when
   it is not in step with the documents.
6. Run the whole local check list of TESTING.md section 1 from a clean tree (`rm -rf build`, then
   `tools/check_local.sh`; it runs every build at once, the interop between the x86-64 and arm64 builds and
   the s390x build among them, and the timing test last). Every build must pass; a skipped part must be one
   that TESTING.md names as skipped on this machine.
7. Commit only the intended files (the chapters and `doc/book/sources.tsv` among them), on the branch, with a message such as `Release X.Y.Z` and the co-author
   trailer. Not on `main`: a release commit there is code that no run has passed, and it costs a whole run
   of `build.yml` of its own.

## 4. Push the branch, let it pass, and merge it into main

The brief for the runner monitor, as its `Do:` line, with `build` and `book` (and `constant-time` and
`unicode` when the branch changes their files) as the workflows to expect and a time budget of 90 minutes;
with `Book: no`, `book` runs and does nothing:

```text
Push the branch <branch> (git push origin <branch>) and watch the runs that the push starts (build and
book, and constant-time or unicode if they start). When all of them have succeeded, merge the branch into main
without a merge commit (git push origin <branch>:main; it is refused if main has moved: then report that
and stop) and watch the runs that this push starts. The jobs of build and constant-time should be skipped
(the summary of their job gate says that this code passed before); report for each run whether they were.
Report the lines Title and Pages of the summary of the book run.
```

After the report, bring the local `main` up to date (`git checkout main && git merge --ff-only origin/main`).
Fix a failure forward with a normal commit on the branch and a new hand-off. Do not tag until `build.yml` has
passed the code of the release commit, and, with a new book, `book.yml` its documents.

A release dry run is needed only when `release.yml`, or a build command of the release, changed since the
last release: the five release builds are in `build.yml` with the same commands. Then the monitor starts it on
the branch after `build.yml` passed (`gh workflow run release.yml --ref <branch>`, `release (dry run)` as the
workflow to expect), downloads its artifacts into a new temporary directory and reports the file names, the
output of `file` for each binary, the banner line of the x86-64 Linux binary, the result of decrypting
hello.gcha with each Linux binary (the arm64 one under QEMU on a CPU with BTI), the hardening check of each
Windows binary, and the SHA-256 sums of the files:

```text
  chmod +x <dir>/release-*/groovychacha-*-linux-x86_64 <dir>/release-*/groovychacha-*-linux-arm64
  <x86-64 binary> act=dm in=hello.gcha out=<dir>/x.txt key=sample.key
  qemu-aarch64 -cpu max <arm64 binary> act=dm in=hello.gcha out=<dir>/a.txt key=sample.key
  cmp <dir>/x.txt <dir>/a.txt && head -n 1 <dir>/x.txt
  for w in <dir>/release-*/groovychacha-*-windows-*.exe; do cmake -DBINARY=$w -DCOMPILER_ID=MSVC -P cmake/check_hardening.cmake; done
```

The arm64 runner's CPU may have no BTI, so a binary that a CPU with BTI stops can pass every test there;
`qemu-aarch64 -cpu max` enforces BTI (on the published binary in section 6). The Windows and macOS binaries do not run on the local machine:
their tests (on macOS also the check of the signature and the hardened runtime) and the jobs `interop` of
`build.yml` and of the release are what shows that they work.

## 5. Tag and publish (the irreversible step: this is where the go-ahead is needed)

```
git tag -a vX.Y.Z -m "GroovyChaCha X.Y.Z"
```

You make the tag locally, after the owner's go-ahead. The runner monitor pushes it and watches the release,
with this `Do:` line, `release` as the workflow to expect and a time budget of 90 minutes:

```text
The owner has given the go-ahead for release X.Y.Z. Push the tag vX.Y.Z (git push origin vX.Y.Z) and
watch the release run of the tag (the lines macOS: and Book: of the brief say what CI_MACOS and CI_BOOK
must be before the push). When it has succeeded, run the commands of section 6 of
.github/skills/make-release/SKILL.md and report the names of the assets, the result of sha256sum -c, the
result of each gh attestation verify, the banner line, and the decryption of hello.gcha by both binaries. If the run fails, report the tail of its log,
and do nothing else: delete no tag and no release.
```

When the push of the tag is refused to the monitor (a permission check of the tool), it reports that and
pushes nothing else; the owner pushes the tag (`git push origin vX.Y.Z`), and a new brief has the monitor
watch the run that exists and verify the release.

The workflow then: reads `CI_MACOS` and `CI_BOOK` once (the summary of `prepare` names the choices, and the
book that the release carries); checks that the tagged
commit is on `main`, that `build.yml` passed its code (the record of `tools/ci_record.sh`: `build`, or
without macOS also `build-nomacos`), that the tag is `v` + `PACKAGE_VERSION` and that `CHANGELOG.md` has a section for the
version (`prepare`); builds natively on each runner (`build`):
Linux with the preset `ci` and `-DGROOVYCHACHA_STATIC=ON`, checking that the binary is static, macOS with
the preset `universal` (signed ad hoc with the hardened runtime as part of the build), Windows with
MSVC (`-DGROOVYCHACHA_WERROR=ON`, with `GROOVYCHACHA_EXPECT_DIT=1` on arm64); runs the whole `ctest`, checks that the
banner names the version, makes the interop files and the SBOM with `tools/gen_sbom.sh`; opens the interop
files of all five binaries on each runner, the macOS binary on an arm64 and an Intel Mac (`interop`; without
macOS four binaries on four runners); attests the build provenance and the SBOM of each
binary (`attest`, one job per file, `actions/attest` without and with `sbom-path`); with a new book checks
that it is in step with the documents, builds it on `ubuntu-24.04`, checks that its PDF title and its title
page name the version (`book`) and attests its build provenance (`attest-book`), and without a new book
downloads the book of the earlier release and checks its attestation (`book`); and, when all of that
succeeded, verifies the attestations, writes `SHA256SUMS` over the binaries, the SBOMs and the book and runs
`gh release create --verify-tag --notes-file` with the changelog section (`publish`).

## 6. Verify the release

The runner monitor runs these as part of its brief of section 5; you read the output in its report.

```sh
gh release view vX.Y.Z --json url,assets --jq '.url, (.assets[].name)'   # 12 assets: 5 binaries, 5 SBOMs, the book, SHA256SUMS; without macOS 10
d=$(mktemp -d) && gh release download vX.Y.Z --dir "$d" && (cd "$d" && sha256sum -c SHA256SUMS)
for f in linux-x86_64 linux-arm64 macos-universal windows-x86_64.exe windows-arm64.exe; do   # without macOS, leave out macos-universal
  gh attestation verify "$d/groovychacha-X.Y.Z-$f" --repo avw1ein/groovychacha                                              # build provenance
  gh attestation verify "$d/groovychacha-X.Y.Z-$f" --repo avw1ein/groovychacha --predicate-type https://cyclonedx.org/bom   # SBOM
done
b=$(cd "$d" && ls groovychacha-*-book.pdf)                                       # groovychacha-X.Y.Z-book.pdf, or the book of an earlier release
gh attestation verify "$d/$b" --repo avw1ein/groovychacha && pdfinfo "$d/$b" | grep '^Title'   # build provenance; GroovyChaCha X.Y.Z for a new book
for a in x86_64 arm64; do cmake -DBINARY="$d/groovychacha-X.Y.Z-windows-$a.exe" -DCOMPILER_ID=MSVC -P cmake/check_hardening.cmake; done
chmod +x "$d"/groovychacha-X.Y.Z-linux-* && "$d/groovychacha-X.Y.Z-linux-x86_64" 2>&1 | head -n 1                  # GroovyChaCha X.Y.Z
"$d/groovychacha-X.Y.Z-linux-x86_64" act=dm in=hello.gcha out="$d/hello.txt" key=sample.key && head -n 3 "$d/hello.txt"
qemu-aarch64 -cpu max "$d/groovychacha-X.Y.Z-linux-arm64" act=dm in=hello.gcha out="$d/hello-arm64.txt" key=sample.key && cmp "$d/hello.txt" "$d/hello-arm64.txt"
```

`hello.gcha` is in the e-mail style, hence `act=dm`; `qemu-aarch64 -cpu max` enforces BTI. `file` says static-pie for both Linux binaries, a Mach-O universal binary with x86_64 and arm64 for the macOS binary, and PE32+ for both Windows binaries (x86-64 and Aarch64), and each SBOM names its platform and the hash of its binary.
`gh attestation` needs gh 2.49 or newer. Clean up the temp directory.

## 7. When something goes wrong

- **The run fails before the release is created** (the `publish` job creates it; `attest` may already have
  attested files of a release that never appears, which is harmless): nothing is published. If the cause is
  the commit, delete the tag (`git push origin :refs/tags/vX.Y.Z && git tag -d vX.Y.Z`, by a brief for the
  monitor), fix it with a normal commit on a branch and start again at section 3, step 6. A job that no runner took is
  restarted by the monitor by its rule for runners that do not come.
- **The release exists** (even a bad one): never move or reuse the tag; users may have the files. Fix the
  notes with `gh release edit vX.Y.Z --notes-file <section>`. A wrong binary gets a new patch release.
- A tag whose name is not `v<number>.<number>.<number>` does not start the workflow.

## Appendix: a release that adds a file format

Only on explicit instruction. A format that exists is never changed: its files stay readable, its labels, the
messages of its keys and its magic stay as they are, and its fixtures are never regenerated. What cannot be
done under the name of a format that exists, and so needs a format of its own: a change to the cipher, the
key derivation, the messages of the keys, the padding, the header layout, what the MAC covers, the meaning of
the KDF parameter bytes or of n, the Argon2 construction, the labels, the e-mail encoding, or which bytes a
phrase becomes (`canonical_phrase`, the Unicode tables).

Let `N` be the number of the new format (normally the release version). Format 1.4.0 was added this way, next
to the formats before it; the commits of the branch `format-1.4.0` show every step: the format in the program
next to the others, its known answers and unit tests, the levels on the command line with the formats before
it read only and their sealing moved to the tests (`test/seal_frozen.cpp`), the fixtures, and the documents.

1. `src/version.h`: set `PACKAGE_VERSION`, and add the name and magic of format N next to those of format
   1.4.0; with two formats each name and magic carries the number of its format (`FORMAT_NAME_140` and
   `MAGIC_140`, `FORMAT_NAME_N` and `MAGIC_N = { 'G', 'C', major, (minor << 4) | patch }`; 1.4.0 is
   `{ 'G','C', 1, 0x40 }`). Every name has 18 characters, which the label buffers of `src/keys.cpp` and
   `src/groovychacha_cipher.cpp` assume (a `static_assert` says so). `tools/gen_sbom.sh` reads every
   `FORMAT_NAME` and `FORMAT_NAME_*` from `version.h` by itself.
2. The program, next to what is there. Format 1.4.0 has one cipher, `GroovyChaChaCipher`, one `derive_keys`,
   and `seal` and `unseal` in `src/container.cpp`. A format that changes only labels or messages can be a
   parameter of that code; one that changes sizes or the cipher gets code of its own next to it:
   - Which format a file is: `unseal` by the magic of a binary file, `low2high` in `src/armor.cpp` by the
     BEGIN line of an e-mail text, and the message of error 13 names the formats that are read.
   - What the format changes, in every implementation of what it touches: for ChaCha20 both the portable
     code and the vector code (`src/chacha20.cpp`, `src/chacha20_x86.cpp`, `src/chacha20_arm.cpp`). The key
     file of eight keys and the Argon2 output of 64 bytes stay as they are unless the change is to them; a
     key file must fit its format (`readkeyfile` in `src/keys.cpp`, error 5), and a new size of key file
     comes with a sample key file of that size.
   - `src/main.cpp`: the formats in the usage text, and the words of the command line that the format
     needs, as `level=` came with format 1.4.0.
   - Which format `seal` writes changes only if the owner decides that encryption writes the new format. The
     code that wrote format 1.4.0 then goes to the tests, so that they can still make its files. It changes
     no file that exists.
3. Known answers for the keys and the blocks of the new format in `test/test_primitives.cpp`, next to those
   of format 1.4.0, with the same inputs. Take them from an implementation that shares no code with the
   program (Python's `hmac` and `hashlib` with the ChaCha20 of the `cryptography` library, and `openssl kdf`
   for Argon2), never from the failure message of a test. The stored answers of format 1.4.0 do not change;
   one that does means that a format that exists was changed.
4. The constant-time checks: the new code in `test/ct_valgrind.cpp` and `test/ct_timing.cpp`, its function
   names in the report of `tools/ct_branches.sh`, its files in both path lists of
   `.github/workflows/constant-time.yml` (TESTING.md sections 3 and 5).
5. The owner calls the format frozen. Then, and only then, the fixtures of the new format: written once
   with the build that has the final format, and never again. The files of format 1.4.0 are not touched:
   `git status` and `git diff vPREV -- hello.gcha test/format-1.4.0` must show nothing. This is the recipe
   that made `test/format-1.4.0/`, from the text of the `hello.gcha` before it (`test_e2e` expects it to
   start with `Hello,`):
   ```sh
   P="The quick brown fox jumps over the lazy dog, again and again."
   G=build/ci/groovychacha   # the build that has the format
   $G act=dm in=hello.gcha out=/tmp/hello.txt key=sample.key   # hello.gcha is a file of format 1.4.0 and stays one
   mkdir test/format-N
   $G act=e  in=/tmp/hello.txt out=test/format-N/hello.bin key=sample.key   # a key file of the size of the format
   echo "$P" | $G act=em in=/tmp/hello.txt out=test/format-N/hello-phrase.gcha phrase                 # Argon2i, the default
   U=$(build/ci/test_e2e --nfc-phrase)   # the non-ASCII phrase of the tests
   printf '%s\n' "$U" | $G act=em in=/tmp/hello.txt out=test/format-N/hello-utf8-phrase.gcha phrase   # Argon2i, the default
   echo "$P" | $G act=em in=/tmp/hello.txt out=test/format-N/hello-argon2id-phrase.gcha phrase argon2id
   chmod 644 test/format-N/*   # the program writes its output with mode 0600
   rm /tmp/hello.txt
   ```
   No line has a format word: the recipe takes the format that the build writes when nothing asks.
   `test/format-1.4.0/` was made this way at the level `medium`, and has beside it the 300 blocks of text of
   `segments.txt`, encrypted with `sample.key` at the three levels (`segments-medium.bin`,
   `segments-high.bin`, `segments-max.bin`, with `level=`) and at n = 1, which no level writes, by an
   implementation that shares no code with the program (`segments-n1.bin`); `hello.gcha` is the e-mail form
   of its `hello.bin`, made by the `high2low` of the program. Check the result: each binary file starts with
   the magic, each e-mail text with `*BEGIN GroovyChaCha N message`, header bytes 4 to 7 are `15 01 04 00`
   for the key file and the Argon2id file and `15 06 04 01` for the two Argon2i files, and the implementation
   of item 3 opens every file to its text.
6. `test/test_e2e.cpp`: `golden_files` decrypts the files of `test/format-N/` next to those of format 1.4.0; a
   `Shape` for the format (name, magic, sizes, key file) next to `WRITTEN`, with `round_trips` and
   `block_tests`, and in `encrypt_in` the way its files are made; `levels` and `the_format` for the words and
   the variables of the command line, what is written when nothing asks, and the files with the magic or the
   tag lines of another format; `marks_of` for the keys of the format in the residue scan; the interop cases,
   so that files of every format travel; the cases and the seeds of the fuzzer (`test/fuzz_parsers.cpp` and
   the seeds in `CMakeLists.txt`). The tests of format 1.4.0 stay.
7. The Unicode tables stay as they are: format 1.4.0 uses them, and other tables give other keys for some
   phrases. Do not run `regenerate_unicode`.
8. Docs: every document that names the format, the cipher or the sizes (README, SECURITY, STRUCTURE,
   TESTING, ANALYSIS, VISUALIZATION), this skill (the table of versions, the fixtures, the recipe), the
   frozen formats and their fixtures in `.github/copilot-instructions.md` and in STRUCTURE.md section 10,
   and CHANGELOG. Every document says what is known now (`.github/copilot-instructions.md`).
9. Then sections 3 to 6. State in the release notes that format N is added, which formats the release reads
   and writes, and which earlier releases cannot read the files of format N.
