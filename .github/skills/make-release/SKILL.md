---
name: make-release
description: Make a GroovyChaCha release. Use when asked to make, cut, publish or tag a release, bump the version, or "release X.Y.Z". Knows the two separate versions (program version vs file format version), the files each one touches, the local checks, the build workflow that must be green first, the tag-triggered release workflow on the Linux, macOS and Windows runners (x86-64 and arm64) with its interop check, SBOMs, attestations and checksums, and what to do when something fails.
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
repository `avw1ein/groovychacha` with the five binaries, the five SBOMs and `SHA256SUMS`.

Every check before the push runs on the local machine (`tools/check_local.sh`); the push of `main` runs
[build.yml](../../workflows/build.yml) (and `constant-time.yml` and `unicode.yml` when it touches their files),
which must be green on the release commit before the tag. Everything before the tag is yours to do and
verify; the tag is the point of no return.

Pushing, starting and watching runs is the work of the runner monitor, a subagent on a small model
(Claude Haiku): the runner-driven-development skill
([../runner-driven-development/SKILL.md](../runner-driven-development/SKILL.md)) has its rules, its commands
and the text of the brief. You commit locally, hand over, do not wait, and read its report once. Do not run
`git push`, `gh workflow run` or `gh run watch` yourself. Without a small model at hand, push nothing and give
the owner the commands.

## Two versions, never mix them up

[src/version.h](../../../src/version.h) holds both:

| | Program version | File format version |
|---|---|---|
| Constant | `PACKAGE_VERSION` | `FORMAT_NAME` (`"GroovyChaCha 1.0.0"`) with `MAGIC` (`'G','C', major, minor*16+patch`) |
| Meaning | The release you are making | The on-disk container, its e-mail tags, its key labels, and the rules that turn a phrase into bytes (with their Unicode tables) |
| Changes | Every release | Only with a new format, which replaces the one before |
| Named after | The release | The release that *introduced* the format |
| Git tag | `vX.Y.Z` | none |

- **The format is frozen.** `hello.gcha` and `test/format-1.0.0/` are never regenerated; a release that does
  not add a format leaves `FORMAT_NAME`, `MAGIC`, the labels and the fixtures alone.
- **A new format replaces the old one.** GroovyChaCha reads and writes one format. A release with a new format
  (the appendix) does not read the files of the one before; key files and phrases stay valid unless the new
  format changes how they become the key.

## 1. Find out what you need (ask what is missing)

1. **New program version `X.Y.Z`**, higher than the current `PACKAGE_VERSION` and than every tag
   (`git tag --list 'v*'`).
2. **Does the release add a file format?** Ask if not stated. If yes, follow the appendix first.
3. **Source:** the default branch `main`, clean and up to date (`git status`, `git log -1`).
4. **Release notes:** the `## [X.Y.Z] - YYYY-MM-DD` section of `CHANGELOG.md`. Ask what goes in if it is
   not clear from the commits since the last tag.
5. **Go-ahead for the irreversible part** (section 5). If the request already says to publish, that is it.

## 2. Pre-flight checks (stop and report on any failure)

- `git status --porcelain` is empty, `main` is checked out, `gh auth status` works.
- The tag is new: `git fetch origin --tags`, then `git tag -l vX.Y.Z` and `git ls-remote --tags origin vX.Y.Z`
  are both empty.
- The tools: g++ and clang++, cmake 3.21 or newer, ninja, valgrind (with `valgrind/memcheck.h`),
  g++-aarch64-linux-gnu, g++-s390x-linux-gnu, g++-mingw-w64-x86-64, qemu-user with qemu-user-binfmt, binutils
  for aarch64 (objdump), and free memory for the phrase tests: 2.5 GiB for each that runs at once
  (`tools/check_local.sh` shares out what there is).

## 3. Prepare the release commit (no format added)

1. In `src/version.h` set `PACKAGE_VERSION "X.Y.Z"`. Nothing else in that file.
2. Update the program version in the document titles (line 1 of README.md, STRUCTURE.md, TESTING.md,
   ANALYSIS.md, VISUALIZATION.md). Leave every `1.0.0` that names the *format* alone (`GroovyChaCha 1.0.0` in
   labels, tag lines, `test/format-1.0.0`, the magic).
3. Add the `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` below `## [Unreleased]` (move what is there),
   with a line that says the file format is unchanged.
4. Nothing else carries the version: the usage banner, the test of the usage text and the SBOM read
   `PACKAGE_VERSION`.
5. Run the whole local check list of TESTING.md section 1 from a clean tree (`rm -rf build`, then
   `tools/check_local.sh`; it runs every build at once, the interop between the x86-64 and arm64 builds and
   the s390x build among them, and the timing test last). Every build must pass; a skipped part must be one
   that TESTING.md names as skipped on this machine.
6. Commit only the intended files with a message such as `Release X.Y.Z` and the co-author trailer.

## 4. Push the commit, wait for the build workflow, and try the release workflow

The brief for the runner monitor, as its `Do:` line, with `build`, then `release (dry run)` as the workflows
to expect and a time budget of 90 minutes:

```text
Push main (git push origin main) and watch the runs that the push starts (build, and constant-time or
unicode if they start). When all of them have succeeded, start the release workflow on main as a dry run
(gh workflow run release.yml --ref main) and watch it. When it has succeeded, download its artifacts into
a new temporary directory and report the file names, the output of `file` for each binary, the banner line
of the x86-64 Linux binary run without arguments, the result of decrypting hello.gcha with each Linux binary
(the arm64 one under QEMU on a CPU with BTI), the hardening check of each Windows binary, the output of
`file` for the macOS binary, and the SHA-256 sums of the files:
  chmod +x <dir>/release-*/groovychacha-*-linux-x86_64 <dir>/release-*/groovychacha-*-linux-arm64
  <x86-64 binary> act=dm in=hello.gcha out=<dir>/x.txt key=sample.key
  qemu-aarch64 -cpu max <arm64 binary> act=dm in=hello.gcha out=<dir>/a.txt key=sample.key
  cmp <dir>/x.txt <dir>/a.txt && head -n 1 <dir>/x.txt
  for w in <dir>/release-*/groovychacha-*-windows-*.exe; do cmake -DBINARY=$w -DCOMPILER_ID=MSVC -P cmake/check_hardening.cmake; done
```

The arm64 runner's CPU may have no BTI, so a binary that a CPU with BTI stops can pass every test there;
`qemu-aarch64 -cpu max` enforces BTI. The Windows and macOS binaries do not run on the local machine: their
tests (on macOS also the check of the signature and the hardened runtime) and the interop job of the dry
run are what shows that they work.

The dry run does everything but attest and publish, and a failure on one of the runners (a new compiler
warning on Ubuntu 22.04, in Apple clang or in MSVC, a runner label that went away, a skip that the local machine does not
have) is better found before the tag. Fix forward with a normal commit and a new hand-off. Do not tag until
`build.yml` and the dry run of the release commit have passed.

## 5. Tag and publish (the irreversible step: this is where the go-ahead is needed)

```
git tag -a vX.Y.Z -m "GroovyChaCha X.Y.Z"
```

You make the tag locally, after the owner's go-ahead. The runner monitor pushes it and watches the release,
with this `Do:` line, `release` as the workflow to expect and a time budget of 90 minutes:

```text
The owner has given the go-ahead for release X.Y.Z. Push the tag vX.Y.Z (git push origin vX.Y.Z) and
watch the release run of the tag. When it has succeeded, run the commands of section 6 of
.github/skills/make-release/SKILL.md and report the names of the assets, the result of sha256sum -c, the
result of each gh attestation verify, the banner line, and the decryption of hello.gcha by both binaries. If the run fails, report the tail of its log,
and do nothing else: delete no tag and no release.
```

The workflow then: checks that the tagged commit is on `main`, that the tag is `v` + `PACKAGE_VERSION` and
that `CHANGELOG.md` has a section for the version (`prepare`); builds natively on each runner (`build`):
Linux with the preset `ci` and `-DGROOVYCHACHA_STATIC=ON`, checking that the binary is static, macOS with
the preset `universal` (signed ad hoc with the hardened runtime as part of the build), Windows with
MSVC (`-DGROOVYCHACHA_WERROR=ON`, with `GROOVYCHACHA_EXPECT_DIT=1` on arm64); runs the whole `ctest`, checks that the
banner names the version, makes the interop files and the SBOM with `tools/gen_sbom.sh`; opens the interop
files of all five binaries on each runner, the macOS binary on an arm64 and an Intel Mac (`interop`); attests the build provenance and the SBOM of each
binary (`attest`, one job per file, `actions/attest` without and with `sbom-path`); and, when all of that
succeeded, verifies the attestations, writes `SHA256SUMS` over the binaries and the SBOMs and runs
`gh release create --verify-tag --notes-file` with the changelog section (`publish`).

## 6. Verify the release

The runner monitor runs these as part of its brief of section 5; you read the output in its report.

```sh
gh release view vX.Y.Z --json url,assets --jq '.url, (.assets[].name)'   # 11 assets: 5 binaries, 5 SBOMs, SHA256SUMS
d=$(mktemp -d) && gh release download vX.Y.Z --dir "$d" && (cd "$d" && sha256sum -c SHA256SUMS)
for f in linux-x86_64 linux-arm64 macos-universal windows-x86_64.exe windows-arm64.exe; do
  gh attestation verify "$d/groovychacha-X.Y.Z-$f" --repo avw1ein/groovychacha                                              # build provenance
  gh attestation verify "$d/groovychacha-X.Y.Z-$f" --repo avw1ein/groovychacha --predicate-type https://cyclonedx.org/bom   # SBOM
done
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
  monitor), fix it with a normal commit and start again at section 3, step 5. A job that no runner took is
  restarted by the monitor by its rule for runners that do not come.
- **The release exists** (even a bad one): never move or reuse the tag; users may have the files. Fix the
  notes with `gh release edit vX.Y.Z --notes-file <section>`. A wrong binary gets a new patch release.
- A tag whose name is not `v<number>.<number>.<number>` does not start the workflow.

## Appendix: a release with a new file format

1. `src/version.h`: set `PACKAGE_VERSION`, set `FORMAT_NAME` to `"GroovyChaCha N"` (N = the release) and `MAGIC`
   to its version. The labels, the e-mail tags and the error message of error 13 follow `FORMAT_NAME`.
2. The change itself, in every implementation of what it touches: for ChaCha20 both the portable code and
   the vector code (`src/chacha20.cpp`, `src/chacha20_x86.cpp`, `src/chacha20_arm.cpp`). The key file
   (four keys) and the 32 bytes of Argon2 output stay as they are unless the change is to them.
3. Replace `hello.gcha` and `test/format-1.0.0/` by the files of the new format, written once with the final
   build (the same plaintext, sample.key, the ASCII phrase and the phrase of `test_e2e --nfc-phrase`, Argon2i
   for the two phrase files without a KDF name and Argon2id for the third), and point `golden_files` in
   `test/test_e2e.cpp` at the new directory.
4. `test/test_primitives.cpp`: the magic and the sizes, and new known answers for the keys, the tweaks and
   the blocks, computed by an implementation outside the program (Python hmac and hashlib, and the ChaCha20
   of the cryptography library).
5. Docs: every document that names the format, the cipher or the sizes; CHANGELOG states that files of the
   format before are not read.
6. Then sections 3 to 6.
