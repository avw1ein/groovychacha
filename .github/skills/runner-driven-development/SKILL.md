---
name: runner-driven-development
description: Push to GitHub and start, watch and read runs of the GroovyChaCha workflows (build, constant-time, unicode, book, release) on their Linux, macOS and Windows runners (x86-64 and arm64). Use before any git push, any tag, any run of a workflow in .github/workflows (a push that starts build.yml, a release dry run or a release), when editing a workflow, when macOS or Windows code has to be verified, or when a run fails. Gives the split between the model that writes the code and the runner monitor (a subagent on a small model such as Claude Haiku that alone pushes, starts and watches runs and reports the result), the cost rules, the brief, the rules and commands of the monitor, and which documents to update.
---

# Working with the runners

GroovyChaCha has five workflows, on Linux, macOS and Windows runners of both architectures, with pinned labels:

| Workflow | Starts on | Jobs | Runners |
|---|---|---|---|
| [build.yml](../../workflows/build.yml) | a push of a branch that changes more than documents; by hand | 21: gate, Linux gcc and clang, arm64, static (2, with GCC 14 as in the release), portable ChaCha20 and SHA-512, sanitizers, macOS universal (arm64 and Intel), Windows MSVC (x86-64, arm64), MinGW, interop (7 runners, 7 x 7 builds), record; without macOS (`CI_MACOS`) 17, interop 5 x 5 | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm` |
| [constant-time.yml](../../workflows/constant-time.yml) | a push of a branch that changes the code it checks; by hand | 22: gate, Valgrind (2 architectures x 2 compilers x 3 levels, Linux, and one on Ubuntu 26.04 arm64 for the SHA-512 instructions), timing (6), sanitizers on macOS arm64, record; without macOS 19 | `ubuntu-24.04`, `ubuntu-24.04-arm`, `ubuntu-26.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm` |
| [unicode.yml](../../workflows/unicode.yml) | a push of a branch that changes the text code or its tables; by hand | 1 | `ubuntu-24.04` |
| [book.yml](../../workflows/book.yml) | a push of a branch that changes a document, `doc/`, `src/version.h` or the licences; by hand | 1: the check that the book is in step and its build, or nothing when `CI_BOOK` is `false` | `ubuntu-24.04` |
| [release.yml](../../workflows/release.yml) | a tag `vX.Y.Z` (the release); by hand (a dry run that publishes nothing) | prepare, build (5), interop (6: the universal macOS binary on both Macs), book, attest (5), attest-book, publish; without macOS 4, 4 and 4 | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm` |

What starts what:

| Push | Runs |
|---|---|
| documents only (`*.md`, `doc/`, `.github/skills/`, `.claude/`, `LICENSE`) | `book.yml` when it changes a document, `doc/` or the licences; otherwise nothing |
| code on a branch | `build.yml`, and `constant-time.yml` and `unicode.yml` when it changes their files, and `book.yml` when it changes a document or `src/version.h` |
| a merge into `main` of a branch that passed | the job gate of `build.yml` and `constant-time.yml`, which skips the rest (the code passed before); `unicode.yml` when the merge changes its files |
| a tag `vX.Y.Z` | `release.yml` only, which publishes only code that `build.yml` passed |

The skip is the record of `tools/ci_record.sh`: a run of `build.yml` or `constant-time.yml` whose jobs all
pass leaves an artifact `ci-pass-<workflow>-<fingerprint>` (kept 90 days), the fingerprint being the
SHA-256 of every file of the commit but the documents and `doc/` (`src/version.h` and the workflows included). The job
gate of a later run looks for it; a run started by hand runs everything. So code goes to a branch first
and is merged when it passed; a commit made on `main` is code that no run has passed, and costs a whole run.

**With or without macOS.** The repository variable `CI_MACOS` switches the macOS jobs of all three
workflows: in `build.yml` the macOS builds and their two interop runners (the interop is then 5 x 5), in
`constant-time.yml` the timing test on both Macs and `sanitize-macos`, in `release.yml` the macOS binary
(the release then has four binaries and four SBOMs, and its notes say so). Unset or anything but `false`:
with macOS. The input `macos` of a run started by hand (`gh workflow run <workflow> -f macos=false`)
overrides it. The gate decides once, and a rerun keeps its decision. A run without macOS leaves the record
`<workflow>-nomacos`; a run without macOS accepts either record, a run with macOS and a release with macOS
only the record of a run with macOS. Before every hand-off of a push or a tag, ask the owner "with or
without macOS?": code that touches macOS (`__APPLE__`, the platform layer, the presets `universal` and
`ci` on a Mac, the macOS parts of the workflows) goes with macOS, and so does a release that is to have a
macOS binary. The brief carries the answer, and the monitor sets the variable before it pushes.

**With or without a new book.** The repository variable `CI_BOOK` switches the book: in `book.yml` its
check and build (without a new book the run does nothing), in `release.yml` whether the release builds a
new book from the tagged commit or carries the book of the latest earlier release that has one, unchanged
(a release without an earlier book then stops). Unset or anything but `false`: a new book. There is no
input that overrides it: a run started by hand follows the variable too. Before every hand-off of a push
that changes a document, `doc/` or `src/version.h`, and of a tag, ask the owner "with or without a new
book?" together with the question about macOS. The brief carries the answer, and the monitor sets the
variable before it pushes. The skill update-book ([../update-book/SKILL.md](../update-book/SKILL.md)) has
the book itself.

macOS code runs and compiles only on the macOS runners: the local machine has no macOS SDK. Windows code
runs only on the Windows runners; on the local machine the preset `mingw-x86_64` compiles and links it, and
that is all. Every other check runs on the local machine first: [TESTING.md](../../../TESTING.md) section 1
has the list, `tools/check_local.sh` runs it in parallel, and it passes before anything goes to a runner.
The release itself is the make-release skill ([../make-release/SKILL.md](../make-release/SKILL.md)).

## Who does what

Waiting for a runner is the expensive part of this work when the model that writes the code does it:
every look at a queue is a turn of that model. So the work is split. The split holds in every session,
also when this skill is not loaded: [.github/copilot-instructions.md](../../copilot-instructions.md), which
GitHub Copilot reads and Claude Code imports through `CLAUDE.md`, has the same rule. Keep the two in step.

- **The model that writes the code** changes files, runs the local checks, commits locally, writes the
  brief for the monitor, and reads the monitor's report. It does not run `git push`, `gh workflow run`,
  `gh run watch`, `gh run list`, `gh run view`, `gh run rerun` or `gh run cancel`, and it does not wait:
  after the hand-off it does other local work or ends its turn, and reads the report once, when the
  notification of the monitor arrives. One look at a run that has finished is not waiting and needs no
  monitor.
- **The runner monitor** is a subagent on a small model. It alone pushes, starts, watches, restarts and
  cancels runs, and it returns a short report. In GitHub Copilot it is the `task` tool with
  `agent_type: general-purpose`, `model: claude-haiku-4.5` and `mode: background`; in Claude Code the
  `Agent` tool with `subagent_type: general-purpose` and `model: haiku`, which runs in the background; in
  another tool, the cheapest model that can run shell commands. This skill is the instruction to name that
  model.
- **No small model at hand:** nothing is pushed and no run is started. Say so, and give the owner the
  commands of the monitor section to run.

## Cost rules

- A push or a run happens only when the owner has asked for it: a push of a branch (which starts
  `build.yml`, and `constant-time.yml` and `unicode.yml` when it changes their files), a merge into `main`,
  a dry run of the release workflow, or a release.
- Code goes to a branch, and to `main` by a merge after the branch passed: `git push origin <branch>:main`
  (a fast-forward; refused when `main` has moved, and then the branch takes `main` in and runs again). The
  push of `main` then finds the record of the branch run and skips the jobs. Documents may go to `main`
  directly: they start nothing but `book.yml`, one Linux job.
- One push for one batch. Every push of code costs the 21 jobs of `build.yml`, four of them on macOS and
  six on Windows, and up to 22 more of `constant-time.yml`, three of them on macOS: the local check list
  (`tools/check_local.sh`) passes first, and code, tests and documents go in the same push. A second push
  is for a failure the report shows, not for a tidy-up. A newer push of a branch cancels the run of the one
  before.
- Windows and macOS code that cannot be run locally goes up in a branch `port/<topic>` first, one change of
  the platform layer at a time; Windows code is compiled with the preset `mingw-x86_64` before the push.
  macOS code (`__APPLE__`) is first compiled on a runner, so keep it small and copy what HappyAES has
  proven where it fits.
- One run for one commit. A dry run is started once; a run that a tag starts can appear minutes after the
  push, and a run started by hand in that time is a second run of the same jobs.
- A whole run is repeated only for a result that depends on the CPU or on timing (the residue scan, the
  vector code of ChaCha20 on the runner's CPU, the timing test).
- Every hand-off has a time budget, and the monitor stops at it and reports what it has. The macOS runners
  are slow and scarce, and every run of `build.yml` and the release, and of `constant-time.yml` when it
  runs, has macOS jobs: give such a hand-off 90 minutes.

## The loop

1. **Check locally** what TESTING.md section 1 lists, from a clean tree: `tools/check_local.sh`, which also
   runs the interop of section 6 and compiles the Windows code.
2. **Commit locally and hand the commit to the runner monitor** (next section). The brief names the
   branch, the commit, what to do and the lines of the logs that matter. Then stop waiting.
3. **Read the report once and fix forward** with one commit for what it shows. A test that passes on the
   local machine and fails on a runner is read in the log of the runner (`ok:`, `info:`, `skipped:`).
   Which run to read: a test of Linux, macOS or Windows in `build.yml` (the macOS sanitizers in
   `constant-time.yml`); files that do not open on another system in
   its job `interop` (or that of `release.yml` for the release binaries); a branch or address that depends
   on a secret, or a timing, in `constant-time.yml`; the Unicode tables in `unicode.yml`. The release
   runners have no Valgrind, so `ct_valgrind` is not built there (TESTING.md section 7).
4. **Document** (section below) in the same commit as the change.
5. Commits carry the trailer of the tool that wrote them: `Co-authored-by: Copilot
   <223556219+Copilot@users.noreply.github.com>` from GitHub Copilot, the `Co-Authored-By: Claude …`
   trailer that Claude Code gives for its model from Claude Code.

## The runner monitor

### The brief

The monitor knows nothing of the conversation, so the brief is complete. Fill in this text and give it
to the subagent together with the rules and the commands below it:

```text
You are the runner monitor for the repository avw1ein/groovychacha, in <path of the working tree>.
Branch: <branch>. Commit: <full hash>, committed locally.
Do: <push <branch> | push <branch>, and when its runs passed merge it (git push origin <branch>:main) |
     push main (documents only) | watch the run that exists | what the make-release skill gives for a
     release>.
macOS: <yes | no>. Before the first push, set the variable: gh variable set CI_MACOS --body <true | false>
     --repo avw1ein/groovychacha, and check it with gh variable get CI_MACOS --repo avw1ein/groovychacha.
Book: <yes | no>. Before the first push, set the variable: gh variable set CI_BOOK --body <true | false>
     --repo avw1ein/groovychacha, and check it with gh variable get CI_BOOK --repo avw1ein/groovychacha.
Expect these workflows for the commit: <build | build, constant-time, unicode, book | book | release (dry run) | release>.
Watch them with the loop of rule 3: ref <branch | main | vX.Y.Z>, event <push | workflow_dispatch>, want <n>.
Attempts of the whole run: <1 | 2>.
In the logs, report every line that matches: FAIL|error|skipped:|info:<|more patterns>.
Time budget: <60> minutes from now. Follow the rules of the monitor. Change no file and make no commit.
```

### The rules of the monitor

1. Change no file, make no commit, create no tag, and push only what the brief names. Set `CI_MACOS` and
   `CI_BOOK` only to the values of the brief, before the push, and not while a run of the brief is queued
   or running. A workflow is
   started by hand only when the brief asks for it (`gh workflow run release.yml --ref <branch>` for the
   dry run); the runs that a push starts are not started again by hand.
   A tag is pushed only in a release, when the brief names the tag and says that the owner has given
   the go-ahead (the make-release skill, section 5).
2. After a push, a dry run or a tag, look for the runs of the expected workflows with the loop of rule 3
   (a run that a tag or a dry run starts can take a few minutes to appear; give up after ten minutes). If a second run of one workflow for the commit appears, cancel the later one. One run
   of a workflow for one commit. Watch all expected runs together, to their end.
3. Wait with the loop below, which watches every expected run at once and ends as soon as all of them are
   `completed`. Run it as an ordinary shell call in the foreground: never as a background command, and
   never with a `sleep` of its own beside it. One call lasts at most two minutes, because a tool may move a
   longer call into the background, and the monitor then waits for a notice that can come long after the
   runs ended. Make no other call while it runs. When it prints `ALL COMPLETED`, go on with rules 6 and 7
   at once; when it ends without that, call it again at once with the `idle` it printed. Do not pause
   between the steps of a brief either: the loop is the only waiting.
4. **Runners that do not come.** (The loop of rule 3 says `IDLE` for the runs it watches; each run that is
   not completed then counts as waiting.) The arm64 runners (`ubuntu-*-arm`, `windows-11-arm`, and above all the
   macOS runners `macos-26` and `macos-15-intel`) can be short, and GitHub cancels a job that no runner
   took after fifteen to seventeen minutes ("The job was not acquired by Runner of type hosted even after
   multiple attempts"). Together the two cases restart one run at most twice:
   - **The run waits.** When the loop reports `IDLE` (the run has had no job in progress for ten
     minutes), cancel the run, wait until it is `completed`, and restart what did not run:
     `gh run rerun <id> --failed`. A run in which a job is in progress is left alone.
   - **GitHub cancelled the job.** When a run is `completed` without success, look at every job that did
     not succeed. If each of them is `cancelled`, ran no step and carries the annotation "The job was not
     acquired by Runner of type hosted", restart them with `gh run rerun <id> --failed` and go back to the
     loop. A job with the conclusion `failure`, or a cancelled job that ran steps, is a result: it is not
     restarted, and rule 6 reads it.
5. Stop at the time budget, whatever the state, and leave the run as it is.
6. When a run is `completed`, read the logs: for every job the lines that match the patterns of the
   brief, and for every failed job the last 60 lines of `--log-failed`.
7. Report and end. The report is the conclusion of each run and attempt, one line for each job that did
   not succeed (with its annotation when rule 4 read it), the matched lines grouped by job with equal lines
   counted, the tails of the failed jobs, the restarts made and why, and what was still queued or running at
   the end. No advice and no fixes.

### The commands of the monitor

```sh
git push origin <branch>                               # a branch
git push origin <branch>:main                          # the merge of a branch that passed (a fast-forward)
gh workflow run release.yml --ref main                 # the dry run, only when the brief asks for it
gh workflow run release.yml --ref main -f macos=false  # the same without macOS, when the brief says macOS: no
gh variable set CI_MACOS --body false --repo avw1ein/groovychacha   # macOS: no (true for yes), before the push
gh variable get CI_MACOS --repo avw1ein/groovychacha
gh variable set CI_BOOK --body false --repo avw1ein/groovychacha    # Book: no (true for yes), before the push
gh variable get CI_BOOK --repo avw1ein/groovychacha
sha=$(git rev-parse HEAD)
gh run list --commit "$sha" --limit 20 --json databaseId,workflowName,event,status \
  --jq '.[] | "\(.databaseId) \(.workflowName) \(.event) \(.status)"'""

# The waiting loop, in the foreground (rule 3). It watches every run of the commit that the push, the dry
# run or the tag started (ref: the branch, main or the tag; event: push, or workflow_dispatch for a dry
# run), prints the state when it changes, and ends with ALL COMPLETED when the expected number of runs is
# there and all are completed, after two minutes (call it again), or with IDLE when no job of them has been
# in progress for ten minutes. idle: the time (seconds since 1970) since which no job has been in progress;
# 0 in the first call, then the value that the last call printed.
sha=<full hash>; ref=<branch, main or tag>; event=<push | workflow_dispatch>; want=<number of expected runs>
idle=<0, or the value of the last call>; last=""
for i in 1 2; do
  runs=$(gh run list --commit "$sha" --branch "$ref" --event "$event" --limit 20 \
    --json databaseId,workflowName,status,conclusion --jq '.[] | "\(.workflowName) \(.databaseId) \(.status) \(.conclusion)"' | sort)
  if [ "$runs" != "$last" ]; then date -u +%H:%M:%SZ; echo "$runs"; last=$runs; fi
  open=$(echo "$runs" | awk 'NF && $3 != "completed" { print $2 }')
  if [ -z "$open" ] && [ "$(echo "$runs" | grep -c .)" -ge "$want" ]; then echo "ALL COMPLETED"; break; fi
  busy=0
  for id in $open; do
    busy=$((busy + $(gh run view "$id" --json jobs --jq '[.jobs[] | select(.status == "in_progress")] | length')))
  done
  if [ "$busy" -gt 0 ]; then idle=0; elif [ "$idle" = 0 ]; then idle=$(date +%s); fi
  if [ "$idle" != 0 ] && [ $(( $(date +%s) - idle )) -ge 600 ]; then echo "IDLE"; break; fi
  [ "$i" = 2 ] || sleep 60
done
echo "idle=$idle"

# Runners that do not come (rule 4), the run waits.
gh run cancel <id>
gh run view <id> --json status --jq .status          # repeat once a minute until it says completed
gh run rerun <id> --failed

# Runners that do not come (rule 4), the run is completed without success: was each job that did not
# succeed cancelled before a runner took it? Then steps=0 and the annotation says "not acquired".
for j in $(gh api "repos/avw1ein/groovychacha/actions/runs/<id>/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | .id'); do
  gh api repos/avw1ein/groovychacha/actions/jobs/$j --jq '"\(.id) \(.conclusion) \(.name) steps=\(.steps | length)"'
  gh api repos/avw1ein/groovychacha/check-runs/$j/annotations --jq '.[].message'
done
gh run rerun <id> --failed                           # only when every one of them is such a job

# The result. A log can be read when the run is completed.
gh run view <id> --json jobs --jq '.jobs[] | "\(.conclusion) \(.name) \(.databaseId)"'
gh api repos/avw1ein/groovychacha/actions/runs/<id>/attempts/<n> --jq .conclusion   # `gh run view` shows a stale attempt right after a rerun
gh api repos/avw1ein/groovychacha/actions/jobs/<jobid>/logs --allow-escape-sequences | tr -d '\033' \
  | grep -E "FAIL|error|skipped:|info:" | sed 's/^[0-9T:.-]*Z //' | sort | uniq -c
gh run view <id> --log-failed | tail -n 60
gh run download <id> --dir <directory outside the working tree>               # the artifacts of a dry run or of book.yml
```

## Changes to the workflows

- Actions are pinned to commit hashes, with the version in a comment.
- The labels are pinned, never `*-latest` for a build: `ubuntu-24.04` and `ubuntu-24.04-arm` for the Linux
  jobs of `build.yml`, `constant-time.yml`, `unicode.yml` and the release (the static binaries carry the
  glibc of Ubuntu 24.04), which build with `g++-14` and `clang++`, named in the workflow, `ubuntu-26.04-arm` for the one Valgrind job that checks the SHA-512 instructions of arm64, `ubuntu-24.04` for the book (`book.yml` and the job book of `release.yml`), `macos-26` (arm64) and `macos-15-intel` for macOS (never `macos-latest`),
  `windows-2025-vs2026` and `windows-11-arm` for Windows, `ubuntu-latest` for the jobs that build nothing
  (gate, record, and those of `release.yml`).
- The Linux builds are those of the local check list (the presets, Ninja, `ctest --parallel`); the macOS
  builds are the preset `universal` with Apple clang, and the preset `ci` for the sanitizers (Ninja from
  Homebrew when the image lacks it); the Windows builds are MSVC (`cmake -S . -B build -DGROOVYCHACHA_WERROR=ON`,
  `--config Release`) and, in `build.yml`, MinGW in MSYS2 UCRT64. No other workflow is added without the owner.
- The five builds of the release are in `build.yml` with the commands of `release.yml`; a change to one is
  made in both.
- Every job of `build.yml` and `constant-time.yml` but the gate needs the gate and runs only when it says
  so, and the job record needs every job. A macOS job runs only when the output `macos` of the gate (of
  `prepare` in `release.yml`) is `true`; a job that needs a macOS job checks the results of its needs and
  counts a skipped macOS job as passed only when that output is `false`. The runner lists that depend on
  macOS (interop, timing, the release targets) are made by the gate as JSON. The paths-ignore of `build.yml` and the documents of
  `tools/ci_record.sh` are the same list.
- The book is built with the same commands in `book.yml` and in the job book of `release.yml` (pandoc of a
  pinned release, checked against its SHA-256; the packages of [doc/README.md](../../../doc/README.md)); a
  change to one is made in both.
- A change to `release.yml` is tried with its dry run before the next tag; a change to the others with the
  run that their next push starts.

## Documents to update with a change

- The make-release skill and STRUCTURE.md section 10 ("Making a release"), which say what the workflow does.
- README.md section 1 and SECURITY.md ("Verifying a download") when the files of a release or their
  attestations change.
- TESTING.md sections 1 and 7 when what runs on the runners or what they skip changes, and the table at the
  head of this skill.
- CHANGELOG.md: under `[Unreleased]`, when a release carries other files.
- [doc/README.md](../../../doc/README.md) and the skill update-book when what the workflows do with the
  book changes.
