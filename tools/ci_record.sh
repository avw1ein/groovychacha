#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The record of a passed run of a workflow (TESTING.md section 7). A run of build.yml or
# constant-time.yml that passes leaves an artifact named after the workflow and the fingerprint of the
# code it tested; a later run for the same code (a merge of a branch that passed, a commit that changes
# only documents) finds it and skips its jobs, and release.yml publishes only code that build.yml passed.
#
# The fingerprint is the SHA-256 of the list of the files of the commit with their contents (git
# ls-tree), without the documents: every *.md, doc/ (the manuscript of the book), .github/skills/,
# .claude/ and LICENSE. Those are the paths-ignore of build.yml; keep the two in step. Every other file
# counts, src/version.h included.
#
#   tools/ci_record.sh fingerprint [<commit>]     the fingerprint of the code of the commit (HEAD)
#   tools/ci_record.sh name <workflow> [<commit>] the name of the artifact that records a pass of <workflow>
#   tools/ci_record.sh passed <workflow> [<commit>]
#                                                 exit 0 if the repository has that artifact and it has not
#                                                 expired; needs gh, GH_TOKEN and GITHUB_REPOSITORY
#   tools/ci_record.sh macos <input> <variable>   true or false: whether a run has its macOS jobs. The
#                                                 input macos of a run started by hand (true or false)
#                                                 wins; otherwise the repository variable CI_MACOS;
#                                                 unset or anything but false is true
#   tools/ci_record.sh book <variable>            true or false: whether a run builds a new book (book.yml,
#                                                 release.yml), from the repository variable CI_BOOK;
#                                                 unset or anything but false is true. A run started by
#                                                 hand follows the variable too
#
# A run with its macOS jobs records the workflow by its name (build, constant-time); a run without them
# records <workflow>-nomacos. release.yml with macOS asks for the record build, without macOS for either.
set -eu
cd "$(dirname "$0")/.."

fingerprint() {
  git ls-tree -r --full-tree "${1:-HEAD}" |
    awk -F '\t' '$2 !~ /\.md$/ && $2 !~ /^doc\// && $2 !~ /^\.github\/skills\// && $2 !~ /^\.claude\// && $2 != "LICENSE"' |
    sha256sum | cut -c1-64
}

case "${1:-}" in
  fingerprint)
    fingerprint "${2:-HEAD}" ;;
  name)
    [ -n "${2:-}" ] || { echo "ci_record: name needs a workflow" >&2; exit 2; }
    echo "ci-pass-$2-$(fingerprint "${3:-HEAD}")" ;;
  passed)
    [ -n "${2:-}" ] || { echo "ci_record: passed needs a workflow" >&2; exit 2; }
    name="ci-pass-$2-$(fingerprint "${3:-HEAD}")"
    count=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=$name&per_page=100" \
      --jq '[.artifacts[] | select(.expired | not)] | length')
    echo "ci_record: $name: $count"
    [ "$count" -gt 0 ] ;;
  macos)
    choice=${2:-}
    case "$choice" in true|false) ;; *) choice=${3:-true} ;; esac
    [ "$choice" = false ] && echo false || echo true ;;
  book)
    [ "${2:-true}" = false ] && echo false || echo true ;;
  *)
    echo "ci_record: fingerprint | name <workflow> | passed <workflow> | macos <input> <variable> | book <variable> (see the head of $0)" >&2
    exit 2 ;;
esac
