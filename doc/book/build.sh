#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Builds the GroovyChaCha book and checks it against the Markdown documents it was written from.
#
#   build.sh pdf       chapters -> body.tex -> build/book/GroovyChaCha.pdf
#   build.sh tex       the first stage only: build/book/body.tex, the whole text as LaTeX
#   build.sh draft FILE...   only these chapters, to build/book/draft.pdf; references to other
#                      chapters stay open
#   build.sh figures   render the Mermaid diagrams that have no figure yet (needs mmdc)
#   build.sh check     list the sections of the documents that changed since the book was written
#   build.sh sync [id ...]   record the present text of the documents (or of some sections) as ported
#   build.sh sections  list the sections of the documents with their ids
#
# The build directory is build/book, or BOOK_BUILD. Needs pandoc, lualatex and latexmk; check and
# sync need only git, awk and sha256sum.
set -euo pipefail

book=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$book/../.." && pwd)
build=${BOOK_BUILD:-$root/build/book}
sources=$book/sources.tsv
# A mermaid-cli (and a Node.js) installed into build/book/tools is used when it is there.
tools=$root/build/book/tools
PATH=$tools/node_modules/.bin:$tools/node/bin:$PATH

# The documents the book is written from, each with the key that starts the labels of its sections.
documents=(
  rd:README.md se:SECURITY.md st:STRUCTURE.md te:TESTING.md
  an:ANALYSIS.md vi:VISUALIZATION.md cl:CHANGELOG.md
)

die() { echo "build.sh: $*" >&2; exit 1; }

# The date of the book: that of the last commit, or today (at midnight UTC, so that two builds of
# one day give the same PDF) while the tree has changes that are not committed.
epoch() {
  if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then echo "$SOURCE_DATE_EPOCH"; return; fi
  if git -C "$root" rev-parse HEAD > /dev/null 2>&1 &&
     [ -z "$(git -C "$root" status --porcelain 2>/dev/null)" ]; then
    git -C "$root" log -1 --format=%ct
  else
    date -u -d "$(date -u +%F)" +%s
  fi
}

scratch() { tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; }

chapters() { find "$book" -maxdepth 1 -name '[0-9][0-9]-*.md' | LC_ALL=C sort; }

# Prints "id <tab> file <tab> line <tab> title" for every section of every document, and with a
# directory as argument writes the text of each section to a file named after its id. A section is
# a heading with the text up to the next heading. Its id is the key of the document and the number
# of the heading (rd-2-3), or for a heading without a number its words (rd-history), after the
# number of the section it belongs to (rd-1-first-run). The text before the first section is "lead",
# without the title of the document.
sections() {
  local out=${1:-} entry key file
  for entry in "${documents[@]}"; do
    key=${entry%%:*} file=${entry#*:}
    awk -v key="$key" -v file="$file" -v out="$out" '
      function slug(s) {
        s = tolower(s); gsub(/[^a-z0-9]+/, "-", s); gsub(/^-|-$/, "", s); return s
      }
      function start(id, title) {
        if (out != "") { if (target != "") close(target); target = out "/" id }
        if (id in seen) { print "build.sh: " file ":" NR ": second section with id " id > "/dev/stderr"; bad = 1 }
        seen[id] = 1
        print id "\t" file "\t" NR "\t" title
      }
      BEGIN { start(key "-lead", "(text before the first section)") }
      NR == 1 && /^# / { next }   # the title: it carries the version of the program
      /^(```|~~~)/ { fence = !fence }
      !fence && /^##+ / {
        level = index($0, " ") - 1
        title = substr($0, level + 2)
        if (match(title, /^[0-9]+(\.[0-9]+)*\.? /)) {
          number = substr(title, 1, RLENGTH - 1); sub(/\.$/, "", number); gsub(/\./, "-", number)
          id = number
        } else if (match(title, /^\[[^]]+\]/)) {
          id = slug(substr(title, 2, RLENGTH - 2))
        } else {
          id = slug(title)
        }
        if (level == 2) parent = id; else if (id !~ /^[0-9]/) id = parent "-" id
        start(key "-" id, title)
      }
      /^\[[^]]+\]: https?:/ { next }   # the link definitions at the end of the changelog
      out != "" { print > target }
      END { exit bad }
    ' "$root/$file"
  done
}

hashes() {
  local dir=$1
  sections "$dir" > "$dir.list"
  (cd "$dir" && sha256sum -- * | awk '{ print $2 "\t" substr($1, 1, 16) }' | LC_ALL=C sort) > "$dir.sha"
}

# Labels of the manuscript: {#sec:id} on a heading or []{#sec:id} in the text, and those of chapters.
labels() {
  chapters | xargs grep -ho '#[a-z]*:[A-Za-z0-9-]*' | sed 's/^#//' | LC_ALL=C sort -u
}

# sources.tsv has, for every section of the documents: its id, the hash of its text when it was
# carried into the book, the label of the place in the book that holds it (or "omit"), and the commit
# at that time.
cmd_check() {
  [ -f "$sources" ] || die "no $sources: run 'build.sh sync' once the book has every section"
  scratch
  mkdir "$tmp/now"; hashes "$tmp/now"
  labels > "$tmp/labels"
  awk -F'\t' -v labels="$tmp/labels" -v list="$tmp/now.list" '
    FILENAME == labels { label[$1] = 1; next }
    FILENAME == list { where[$1] = $2 ":" $3; title[$1] = $4; file[$1] = $2; next }
    FILENAME == ARGV[3] { now[$1] = $2; next }
    /^#/ || NF < 3 { next }
    { known[$1] = 1; place[$1] = $3
      if (!($1 in now)) { gone[++g] = $1; next }
      if (now[$1] != $2) { changed[++c] = $1; rev[$1] = $4 } }
    END {
      for (i = 1; i <= c; i++) {
        id = changed[i]
        printf "changed:  %-26s %s  %s\n", id, where[id], title[id]
        printf "          in the book: %s;  see: git diff %s -- %s\n", (place[id] == "omit" ? "left out" : place[id]), rev[id], file[id]
      }
      for (i = 1; i <= g; i++) printf "removed from its document:  %s  (in the book: %s)\n", gone[i], place[gone[i]]
      for (id in now) if (!(id in known)) { printf "new section:  %-22s %s  %s\n", id, where[id], title[id]; n++ }
      for (id in now) if (id in known && place[id] != "omit" && !(place[id] in label)) {
        printf "label missing in the book:  %s, for %s  %s  %s\n", place[id], id, where[id], title[id]; n++ }
      if (c + g + n > 0) {
        print "\nBring the chapters in step with the documents, then run: build.sh sync"
        exit 1
      }
      print "The book is in step with the documents."
    }
  ' "$tmp/labels" "$tmp/now.list" "$tmp/now.sha" "$sources"
}

cmd_sync() {
  local rev
  scratch
  mkdir "$tmp/now"; hashes "$tmp/now"
  rev=$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo none)
  labels > "$tmp/labels"
  printf '%s\n' "$@" > "$tmp/only"
  [ -f "$sources" ] || : > "$sources"
  {
    echo "# Sections of the documents as the book has them: id, hash of the text, the label of the place"
    echo "# in the book that holds the text (or omit), and the commit at which it was carried over."
    echo "# Written by 'build.sh sync'. The third column may be set by hand; sync keeps it."
    awk -F'\t' -v OFS='\t' -v rev="$rev" -v only="$tmp/only" -v labels="$tmp/labels" -v some="$#" '
      FILENAME == only { if ($1 != "") pick[$1] = 1; next }
      FILENAME == labels { label[$1] = 1; next }
      FILENAME == ARGV[3] { now[$1] = $2; order[++n] = $1; next }
      /^#/ || NF < 3 { next }
      { hash[$1] = $2; place[$1] = $3; at[$1] = $4 }
      # A section without a label of its own is held by the section above it.
      function home(id,   p) {
        p = id
        while (1) {
          if (("sec:" p) in label) return "sec:" p
          if (!sub(/-[^-]*$/, "", p)) return "omit"
        }
      }
      END {
        for (i = 1; i <= n; i++) {
          id = order[i]
          if (!(id in place) || (place[id] != "omit" && !(place[id] in label))) place[id] = home(id)
          if (!(id in hash) || some == 0 || id in pick) {
            if (hash[id] != now[id]) at[id] = rev
            hash[id] = now[id]
          }
          print id, hash[id], place[id], at[id]
        }
      }
    ' "$tmp/only" "$tmp/labels" "$tmp/now.sha" "$sources"
  } > "$tmp/sources"
  mv "$tmp/sources" "$sources"
  echo "recorded $(grep -vc '^#' "$sources") sections in ${sources#"$root"/}"
}

cmd_tex() {
  command -v pandoc > /dev/null || die "pandoc not found"
  mkdir -p "$build/mermaid"
  local version epoch
  version=$(sed -n 's/^#define PACKAGE_VERSION "\(.*\)"/\1/p' "$root/src/version.h")
  [ -n "$version" ] || die "no PACKAGE_VERSION in src/version.h"
  epoch=$(epoch)
  {
    echo "\\newcommand{\\groovychachaversion}{$version}"
    echo "\\newcommand{\\groovychachadate}{$(LC_ALL=C date -u -d "@$epoch" '+%-d %B %Y')}"
  } > "$build/version.tex"
  local files=("$@")
  [ ${#files[@]} -gt 0 ] || mapfile -t files < <(chapters)
  [ ${#files[@]} -gt 0 ] || die "no chapters in $book"
  BOOK_BUILD=$build BOOK_DRAFT=${BOOK_DRAFT:-} pandoc --from=markdown-auto_identifiers-blank_before_header+lists_without_preceding_blankline --to=latex --top-level-division=chapter \
    --wrap=preserve --lua-filter="$book/filter.lua" --output="$build/body.raw.tex" "${files[@]}"
  # Every part of a table that runs over pages closes with a rule, as its end does. Without it the
  # end is taller than the room that is kept for it, and a page can start with the head of a table
  # and nothing under it.
  awk 'NR > 1 { if ($0 == "\\endlastfoot") { print prev; print "\\endfoot" }; print prev }
       { prev = $0 } END { print prev }' "$build/body.raw.tex" > "$build/body.tex"
  echo "wrote ${build#"$root"/}/body.tex from ${#files[@]} chapters"
}

missing_figures() {
  local hash
  while read -r hash; do
    [ -f "$book/figures/$hash.pdf" ] || echo "$hash"
  done < "$build/mermaid/used.txt"
}

# Renders the diagrams that have no figure. Called with "all" it also removes the figures that no
# chapter uses any more, which only a build of the whole book can know.
cmd_figures() {
  local scope=${1:-all} todo hash file mmdc=${MMDC:-mmdc}
  [ -f "$build/mermaid/used.txt" ] || cmd_tex
  mapfile -t todo < <(missing_figures)
  rendered=${#todo[@]}
  if [ ${#todo[@]} -gt 0 ]; then
    command -v "$mmdc" > /dev/null || die "${#todo[@]} diagram(s) have no figure and mmdc was not found: \
install the npm package @mermaid-js/mermaid-cli and put mmdc on the PATH or its path in MMDC"
    for hash in "${todo[@]}"; do
      echo "rendering figures/$hash.pdf"
      "$mmdc" --quiet --input "$build/mermaid/$hash.mmd" --output "$build/mermaid/$hash.pdf" \
        --configFile "$book/mermaid.json" --puppeteerConfigFile "$book/puppeteer.json"
      mv "$build/mermaid/$hash.pdf" "$book/figures/$hash.pdf"
    done
  fi
  if [ "$scope" = all ]; then
    for file in "$book"/figures/*.pdf; do
      [ -e "$file" ] || continue
      grep -qx "$(basename "$file" .pdf)" "$build/mermaid/used.txt" || { echo "removing ${file#"$root"/}"; rm "$file"; }
    done
  fi
}

run_latex() {
  local job=$1 log=$build/$1.log
  SOURCE_DATE_EPOCH=$(epoch); export SOURCE_DATE_EPOCH
  export FORCE_SOURCE_DATE=1
  if ! (cd "$build" && TEXINPUTS="$book:" latexmk -lualatex -silent -interaction=nonstopmode -halt-on-error \
        -file-line-error -jobname="$job" "$book/book.tex" > "$build/latexmk.out" 2>&1); then
    grep -n -A6 -E '^[^ ]+:[0-9]+: |^! ' "$log" | head -n 60 >&2 || tail -n 30 "$build/latexmk.out" >&2
    die "LaTeX stopped; the full log is ${log#"$root"/}"
  fi
}

cmd_draft() {
  [ $# -gt 0 ] || die "draft: name the chapter files"
  BOOK_DRAFT=1 cmd_tex "$@"
  cmd_figures used
  [ "$rendered" -eq 0 ] || BOOK_DRAFT=1 cmd_tex "$@"   # the filter lays a diagram out by its size
  run_latex draft
  echo "wrote ${build#"$root"/}/draft.pdf ($(grep -c 'Overfull \\hbox' "$build/draft.log" || true) lines too wide, \
$(grep -c 'Reference .* undefined' "$build/draft.log" || true) references to other chapters open)"
}

cmd_pdf() {
  command -v latexmk > /dev/null || die "latexmk not found"
  cmd_tex
  cmd_figures all
  [ "$rendered" -eq 0 ] || cmd_tex   # the filter lays a diagram out by its size
  run_latex GroovyChaCha
  local log=$build/GroovyChaCha.log
  if grep -E 'Reference .* undefined|multiply defined|Label .* multiply' "$log" | LC_ALL=C sort -u | head -n 40 | grep .; then
    die "the book has references without a target or labels used twice"
  fi
  if grep -q 'There were undefined references' "$log"; then   # a range from a chapter to a section: "??"
    die "a reference is printed as ??: the two ends of a range must both be chapters or both be sections"
  fi
  if grep -A3 'Overfull \\vbox' "$log" | head -n 20 | grep .; then
    die "something is taller than its page (a table that is kept whole, a diagram): see ${log#"$root"/}"
  fi
  echo "wrote ${build#"$root"/}/GroovyChaCha.pdf ($(grep -c 'Overfull \\hbox' "$log" || true) lines too wide, see ${log#"$root"/})"
}

case ${1:-} in
  pdf) cmd_pdf ;;
  tex) shift; cmd_tex "$@" ;;
  draft) shift; cmd_draft "$@" ;;
  figures) cmd_figures all ;;
  check) cmd_check ;;
  sync) shift; cmd_sync "$@" ;;
  sections) sections ;;
  *) sed -n '7,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
