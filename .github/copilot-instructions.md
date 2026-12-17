# Instructions for AI assistants working on GroovyChaCha

## The documents say what is known now

Every document says what is known now: README.md, SECURITY.md, STRUCTURE.md, TESTING.md, ANALYSIS.md,
VISUALIZATION.md, every section of CHANGELOG.md, and the comments in the code. Do not refer to, correct or
argue with what an earlier text said.

- Do not write "earlier revisions said", "was given as", "is now", "no longer", "corrected",
  "superseded", "withdrawn", "reassessed", "contrary to" or "than stated", and do not add a section or a list
  that says how the conclusions changed.
- When a figure or a finding changes, replace it in place in every document that names it, the sections of
  released versions in CHANGELOG.md included. The text must read as if it had always said so. Search all
  documents for the old figure before you finish.
- The changelog says what a release contains and what it changes in the program and its files. It does not
  say what a document claimed before.
- Where a measurement comes from (which release, which tool, which machine) is a fact, not history. It
  stays, in the section of ANALYSIS.md that says where the figures come from.
- Do not describe the cipher, the core or the scheme as "weak"; state the figure or the comparison.
- In your answers to the user you may say what you changed. In the files you may not.

The same rule for maintainers is in STRUCTURE.md, section 10. Keep the two in step.

## Checks run locally first; workflows on Linux, macOS and Windows runners

The repository is public; only its owner, avw1ein, can push, open issues or pull requests, or comment. It
has four workflows, on Linux, macOS and Windows runners of both architectures (`ubuntu-24.04`,
`ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm`; the release builds
on `ubuntu-22.04` and `ubuntu-22.04-arm`):

- `build.yml`, on every push and pull request and by hand: the builds and tests of Linux, macOS and
  Windows, and the interop between them.
- `constant-time.yml` and `unicode.yml`, on a push or pull request that changes the files they check, and
  by hand.
- `release.yml`, on a tag `vX.Y.Z`: builds, tests, attests and publishes the Linux, macOS (one universal
  binary) and Windows binaries; started by hand it is a dry run.

GitHub's macOS runners are slow and scarce, and every run has macOS jobs, so runs take longer (the time
budget is in the skill runner-driven-development). Every check runs on the local machine first, as
parallel as the machine allows:

- `tools/check_local.sh`: every build of the local check list at once (TESTING.md, section 1); `--only`
  runs some of them.
- One build by hand: `cmake --preset ci && cmake --build --preset ci && ctest --preset ci`, and the same with
  the presets `arm64` (under QEMU) and `s390x` (big endian under QEMU, after `ci`); the preset
  `mingw-x86_64` compiles and links the Windows code (configure and build only). Windows code runs only on
  the Windows runners; macOS code (`__APPLE__`, the preset `universal`) compiles and runs only on the
  macOS runners.

A push of a branch or of `main` starts `build.yml` (and the other two when their files change); a tag starts
the release. Push, tag or start a run only when the owner asks for it, and then not yourself:

- All of that is the work of the runner monitor, a subagent on a small model: the `task` tool with
  `agent_type: general-purpose`, `model: claude-haiku-4.5` and `mode: background`. This instruction is the
  one that names the model. Give the monitor a complete brief, do not wait for it, and read its report once,
  when its notification arrives.
- Before the first hand-off, load the skill runner-driven-development
  ([skills/runner-driven-development/SKILL.md](skills/runner-driven-development/SKILL.md)): it has the
  brief, the rules and the commands of the monitor, the time budget, and the rule for runners that do
  not come. A release goes the same way, by the make-release skill.
- Without a small model at hand, nothing is pushed and no run is started: say so and give the owner the
  commands.

## The file format is frozen

Format GroovyChaCha 1.0.0 is frozen: its container, its labels, its key derivation and the Unicode tables of the
phrase rules do not change. The files in `hello.gcha` and `test/format-1.0.0/` are never regenerated. A change
to the bytes on disk or their meaning is a new format with a new name and magic (src/version.h). The skill make-release ([skills/make-release/SKILL.md](skills/make-release/SKILL.md))
has the steps of a release.
