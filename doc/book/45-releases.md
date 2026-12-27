# Releases and the supply chain {#ch:releases}

## Verifying a download {#sec:se-verifying-a-download}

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

## Verifying a build {#sec:se-verifying-a-build}

A binary you build yourself from the repository (@sec:rd-1) is checked the same way:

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

## Supply chain {#sec:se-supply-chain}

On Linux GroovyChaCha links no library other than the C and C++ runtime of the system, and with
`-DGROOVYCHACHA_STATIC=ON` it links that in as well (a static PIE). On macOS it loads the C and C++ runtime
of the system (`libSystem`, `libc++`) and nothing else. On Windows the C and C++ runtime of the
compiler is linked in (MSVC `/MT`, with the Universal C Runtime of the Windows SDK; MinGW `-static`), and the
program loads only libraries of the system (`kernel32`, `advapi32`, `bcrypt`). Every algorithm is implemented in
this repository from its published standard: ChaCha20, SHA-256, SHA-512, HMAC, BLAKE2b, Argon2i,
Argon2id and CRC-32. The code of SHA-512 and HMAC-SHA-512 is copied from SillyDES, a program by the same
author. One piece of outside material is bundled, as a source file:

- The Unicode tables in `src/unicode_tables.h`, generated from the Unicode Character Database
  18.0.0, under the Unicode License v3 (`LICENSE.Unicode`). `tools/fetch_ucd.sh`
  checks the data files against stored SHA-256 sums, the generated tables are pinned by a SHA-256
  over them, and `-DGROOVYCHACHA_REGENERATE_UNICODE` with the target `check_unicode` compares a fresh
  generation with the committed header.

The build and the tests run locally and need nothing from the network; only `tools/fetch_ucd.sh`
downloads, when the Unicode tables are generated again.
