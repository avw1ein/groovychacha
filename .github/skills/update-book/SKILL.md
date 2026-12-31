---
name: update-book
description: Bring the GroovyChaCha book (the PDF that every release carries, manuscript in doc/book) in step with the Markdown documents, or edit a chapter of it. Use after any change to README.md, SECURITY.md, STRUCTURE.md, TESTING.md, ANALYSIS.md, VISUALIZATION.md or CHANGELOG.md, when asked to update, rebuild or check the book or the PDF, when editing doc/book/*.md, book.tex, filter.lua or build.sh, when the switch CI_BOOK comes up, and as part of a release. Gives the check that lists what changed, how a section of a document maps to a label in the book, the conventions of the manuscript, the build and its tools, the switch CI_BOOK of the workflows, and what to verify before committing.
---

# Keeping the book in step

The book is everything the Markdown documents of the repository say, as one PDF that stands alone: its
reader has only the PDF. Its text is a manuscript of its own, `doc/book/NN-name.md`, a chapter to a file,
written for reading from start to end. The Markdown documents stay the place where a change is made first;
the book follows. [doc/README.md](../../../doc/README.md) describes the same for maintainers; keep the two
in step.

The PDF is not committed. `doc/book/build.sh pdf` writes `build/book/GroovyChaCha.pdf` to look at; the
workflows build the book for a push and for a release when the repository variable `CI_BOOK` says so
(the last section).

## The loop

1. **See what changed.**

   ```sh
   doc/book/build.sh check
   ```

   It needs only git, awk and sha256sum. For every section of a document whose text differs from
   what was last carried into the book it prints the label of the place in the book, the document
   with the line, and the `git diff` that shows the change:

   ```
   changed:  an-3-2                     ANALYSIS.md:277  3.2 More than one key file
             in the book: sec:an-3-2;  see: git diff 868e0cc -- ANALYSIS.md
   new section:  te-9                   TESTING.md:520  9. ...
   ```

   "The book is in step with the documents." means that there is nothing to do but build.

2. **Find the place.** `grep -n 'sec:an-3-2' doc/book/*.md` gives the chapter and the heading (or
   the paragraph that starts with `[]{#sec:...}`). The id of a section is the key of its document and
   its number: `rd` README, `se` SECURITY, `st` STRUCTURE, `te` TESTING, `an` ANALYSIS, `vi`
   VISUALIZATION, `cl` CHANGELOG; a heading without a number has its words (`se-supply-chain`,
   `rd-7-phrase`, `cl-1-2-3-documentation`), and the text before the first section of a document is
   `-lead`. `doc/book/build.sh sections` lists all. The check prints the label of the place for each
   section; it is the third column of `doc/book/sources.tsv`, and a section without a label of its own
   is held by the section or chapter named there.

3. **Make the same change in the chapter.** Read the diff of the document and change the chapter so
   that it says the same. The chapter is not a copy: its sentences may differ, references are `@sec:`
   labels, and talk of documents is talk of chapters and parts. So port the change, do not paste the
   section over the chapter.
   - A figure or a finding that changed is replaced in every chapter that names it:
     `grep -n '<old figure>' doc/book/*.md` before you finish. The book follows the rule of the
     documents: it says what is known now and nothing about what a text said before.
   - A new section gets a place where it reads well and a heading with its label,
     `## Title {#sec:<id>}`. A new release in the changelog becomes the first section after
     `Unreleased` in `81-release-history.md`, `## Version X.Y.Z (date) {#sec:cl-X-Y-Z}`, with its
     subsections as `### Added {-}`.
   - A section that was removed from a document is removed from the chapter, with its label, after
     checking that nothing refers to it (`grep -n '@[Ss]ec:<id>' doc/book/*.md`).
   - A new section that the book leaves out on purpose (a table of contents, a lead that only names
     the other documents) gets `omit` in the third column of `doc/book/sources.tsv` after the sync.

4. **Record and build.**

   ```sh
   doc/book/build.sh sync     # records the documents as carried over; check must then report nothing
   doc/book/build.sh pdf      # both stages; writes build/book/GroovyChaCha.pdf
   ```

   `build.sh draft doc/book/<chapter>.md` sets one chapter to `build/book/draft.pdf` in a few
   seconds and is the way to look at a change; references to other chapters stay open in it.

5. **Commit together** the document, the chapters, `doc/book/sources.tsv` and new or removed files in
   `doc/book/figures/`. A push of them starts `book.yml` when `CI_BOOK` is not `false` (and no build of
   the code: `doc/` counts as documents). A push is the work of the runner monitor, and only when the
   owner asked for it.

## What the build needs

- pandoc 3 and LuaLaTeX with latexmk ([doc/README.md](../../../doc/README.md) has the packages). Without
  them, do steps 1 to 3 and `sync`, and tell the user that the PDF was not built and how to build it.
- A Mermaid diagram that is new or changed is rendered by `mmdc` (npm package
  `@mermaid-js/mermaid-cli`, with a headless Chrome), looked for on the `PATH`, in `MMDC` and in
  `build/book/tools` (with a Node.js of its own in `build/book/tools/node`). All other diagrams come
  from `doc/book/figures/`, and so do those of the workflows, which have no `mmdc`. If a diagram
  changed and `mmdc` is not there, say so; do not leave the old figure in place of the new diagram.

## The manuscript

- **The book stands alone.** No name of a Markdown document in running text, no link to a file.
  "ANALYSIS.md, section 3.2" in a document is `@sec:an-3-2` in the book; "see ANALYSIS.md" is
  `@part:security`, "see TESTING.md" `@part:verification`, and so on. A file of the repository may be
  named in code (`src/keys.cpp`) where the text is about that file. The filter stops the build
  otherwise, and on a reference without a target.
- **References:** `@sec:id` gives "section 10.2"; `[@sec:a; @sec:b]` "sections 10.1 and 12.2.5";
  `[@sec:a; to @sec:b]` "sections 10.1 to 10.3", with two chapters or two
  sections as its ends (a mixed range prints `??`, and the build stops); `@Sec:id` starts a sentence. Chapters are `@ch:...`,
  parts `@part:...`, figures `@fig:...`. No number is written by hand, in a heading or in a reference.
- **Headings:** `#` chapter, `##` section, `###` subsection, each with its label after the title.
- **Literature:** entries in `84-references.md` with `<a id="ref-name"></a>`; cited as
  `[Name](#ref-name)`.
- **Diagrams:** a `mermaid` block is a diagram. The build says when a diagram is too small to read at
  the size of the page: split it or lay it out another way, keeping every node and edge (a decision as
  a hexagon, `{{"..."}}`, is as tall as a box). The spacing settings of Mermaid do not change the
  layout; the shape of the diagram does. A code block without a language is a text diagram: never
  wrapped, on one page, reaching into the margins when it is wider than the text. One with a language
  (`sh`, `powershell`, `text`) is wrapped.
- **Formulas** as in the documents; a display formula wider than the page is broken with `aligned`.
- **Tables** are pipe tables; a row cannot be broken over two pages. A table that is to stay on one
  page stands between a line `::: whole` and a line `:::`, with an empty line on both sides.
- **A heading stays with what it introduces:** followed by a table or a diagram, directly or after a
  paragraph of at most six lines, it goes to the next page with it when they do not fit on the rest
  of the page; on a turned page it stands above the diagram. A paragraph that is only bold text
  counts as a heading. `filter.lua` and `book.tex` do this; the manuscript needs nothing for it.
- **A web address is printed**: `<https://...>`, or a DOI link whose text is the DOI. The build stops
  on a link that hides its address.
- **A picture names no section by its number**: it names the subject, and the text next to it gives
  the `@sec:` reference.
- **Wording:** as in the documents. What is known now; no "weak" about the cipher, the core or the
  scheme, the figure or the comparison instead; British spelling.

## The book in the workflows: CI_BOOK

The repository variable `CI_BOOK` (unset or anything but `false`: a new book) is read by
[book.yml](../../workflows/book.yml) and [release.yml](../../workflows/release.yml); a run started by
hand follows it too.

- **A push** of a branch that changes a document, `doc/`, `src/version.h`, the licences or `book.yml`
  starts `book.yml`. With a new book it checks that the book is in step (`build.sh check`), builds it and
  keeps it as the artifact `book`; with `CI_BOOK` false it does nothing.
- **A release** always carries a book. With a new book the job `book` checks that it is in step, builds
  it from the tagged commit and checks that it names the version, `attest-book` attests it, and it is
  `groovychacha-X.Y.Z-book.pdf` in the release and in `SHA256SUMS`. With `CI_BOOK` false the release
  carries the book of the latest earlier release that has one, unchanged and under its own name, after
  checking its attestation; with no earlier book the release stops.
- Before each hand-off of a push or a tag, ask the owner "with or without a new book?" together with
  "with or without macOS?". The brief carries the answer as its line `Book: yes | no`, and the monitor
  sets `CI_BOOK` (the skill runner-driven-development). A push that changes no document needs no
  answer for the book: `book.yml` does not start.

## Before you finish

- `doc/book/build.sh check` reports that the book is in step.
- `doc/book/build.sh pdf` ends with "wrote build/book/GroovyChaCha.pdf" and reports no diagram too small.
- Look at the pages you changed (`pdftoppm -r 70 -f N -l N -png build/book/GroovyChaCha.pdf /tmp/page`): a
  table that lost a column to the margin, a formula that runs out of the line and a diagram that
  cannot be read are visible only there.
- The first page has the version of `src/version.h`.
