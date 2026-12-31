# The GroovyChaCha book

The book is the whole of GroovyChaCha in one document: the program, the scheme, its analysis, the code and
the tests. It stands alone. It names no other document, and a reader needs nothing but the PDF.

The book says what the Markdown documents in the root of the repository say, in an order made for
reading from start to end. Its text is a manuscript of its own, in [book/](book/). The Markdown
documents remain what GitHub shows and what the code refers to; the manuscript follows them.

Every release carries the book as `groovychacha-V-book.pdf`. The PDF is not committed: the workflows build
it, and the repository variable `CI_BOOK` says whether they do (below).

## What is here

| File | What it is |
|---|---|
| [book/NN-name.md](book/) | The manuscript: one file for each chapter, in the order of their numbers. Files that hold only a part title or `\appendix` set the structure |
| [book/book.tex](book/book.tex) | The layout: page, fonts, title page, contents |
| [book/filter.lua](book/filter.lua) | Turns the manuscript into LaTeX: references, diagrams, the widths of the table columns, and the checks that keep the book free of links to files |
| [book/build.sh](book/build.sh) | Builds the book and checks it against the documents |
| [book/figures/](book/figures/) | The Mermaid diagrams as PDF, one file for each diagram, named after a hash of its text |
| [book/sources.tsv](book/sources.tsv) | For every section of the documents: the hash of its text when it was last carried into the book, and the label of the place in the book that holds it |
| [book/mermaid.json](book/mermaid.json), [book/puppeteer.json](book/puppeteer.json) | The settings with which the diagrams are rendered |

## Building

The build has two stages. The first turns the chapters into one LaTeX file, `build/book/body.tex`,
which holds the whole text. The second sets that file with LuaLaTeX.

```sh
doc/book/build.sh pdf      # both stages; writes build/book/GroovyChaCha.pdf
```

or with CMake: `cmake -S . -B build/book-cmake -DGROOVYCHACHA_BOOK=ON`, then
`cmake --build build/book-cmake --target book`, which writes `book/GroovyChaCha.pdf` in that build
directory. The first stage alone is `doc/book/build.sh tex`, and
`doc/book/build.sh draft doc/book/33-argument.md` sets one chapter or a few, to `build/book/draft.pdf`,
which is the quick way to look at a change; references to other chapters stay open in a draft. The
whole book takes about twenty seconds.

It needs pandoc (3.0 or newer; the workflows install 3.7.0.2), LuaLaTeX with latexmk and the
KOMA-Script classes, and the fonts Latin Modern and DejaVu. On Debian and Ubuntu:

```sh
sudo apt install pandoc texlive-luatex texlive-latex-recommended texlive-latex-extra latexmk \
     lmodern fonts-lmodern fonts-dejavu poppler-utils
```

The diagrams need nothing more as long as they do not change: their figures are in the repository.
A diagram that is new or changed is rendered by `mmdc`, the command of the npm package
`@mermaid-js/mermaid-cli`, which brings a headless Chrome. The build looks for it on the `PATH`, in
`MMDC`, and in `build/book/tools`, where it can be installed without touching the system, with a
Node.js of its own in `build/book/tools/node` when the system has none:

```sh
npm install --prefix build/book/tools @mermaid-js/mermaid-cli
```

The build stops when the manuscript has a link to a file, names a Markdown document in its text,
hides a web address behind the words of a link, refers to a label that does not exist, uses a label
twice, or holds something that is taller than its page. It reports a diagram that is too small to be
read at the size of the page.

The date on the title page is the date of the last commit, or of today while the tree has changes
that are not committed, and the version is `PACKAGE_VERSION` in `src/version.h`. With `BOOK_DEBUG=1`
in the environment the first stage prints how it measured the columns of every table.

## The book in the workflows: CI_BOOK

The repository variable `CI_BOOK` decides whether the workflows build a new book. Unset or anything
but `false`, they do; a run started by hand follows the variable as well.

| `CI_BOOK` | A push | A release |
|---|---|---|
| unset or `true` | [book.yml](../.github/workflows/book.yml) checks that the book is in step with the documents, builds it and keeps it as the artifact `book` of the run | [release.yml](../.github/workflows/release.yml) checks the same, builds the book from the tagged commit, attaches it as `groovychacha-X.Y.Z-book.pdf` with its SHA-256 in `SHA256SUMS` and an attestation of its build provenance, and stops when the PDF title or the title page does not name the version |
| `false` | `book.yml` builds nothing and says so in its summary | the release carries the book of the latest earlier release that has one, unchanged and under its own name (`groovychacha-A.B.C-book.pdf`), after checking its attestation, and its notes say so; a release stops when no earlier release has a book |

`book.yml` runs on a push of a branch that changes a Markdown document, anything in `doc/`,
`src/version.h`, the licences or the workflow itself. `doc/` counts as documents for `build.yml` and
for the record of `tools/ci_record.sh`, so a change to the book starts no build of the code. Before
each push or tag the owner is asked "with or without a new book?", and the runner monitor sets
`CI_BOOK` to the answer, as it sets `CI_MACOS` (the skill runner-driven-development).

## Keeping the book in step with the documents

Every section of a document has an id: the key of the document and the number of the section, `an-3-2`
for section 3.2 of ANALYSIS.md, or its words where it has no number, `se-supply-chain`; the text before
the first section of a document is `-lead`. The place in the book that holds the text of a section
carries the label `sec:` and that id, so the labels say where every section went. `build.sh sections`
lists all ids, and the third column of `sources.tsv` has the label for each: a section without a
label of its own (a subsection of a release in the changelog) is held by the section or the chapter
named there.

| Key | Document | Key | Document |
|---|---|---|---|
| `rd` | README.md | `an` | ANALYSIS.md |
| `se` | SECURITY.md | `vi` | VISUALIZATION.md |
| `st` | STRUCTURE.md | `cl` | CHANGELOG.md |
| `te` | TESTING.md | | |

After a change to the documents:

1. `doc/book/build.sh check` (or the target `book_check`) lists the sections that changed since they
   were carried into the book, with the place of each in the book and the `git diff` that shows the
   change. It also lists a section that is new and a label that went missing.
2. Make the same change in the chapter. A changed figure is replaced where the book names it; a new
   section gets a place and its label.
3. `doc/book/build.sh sync` records the documents as carried over, and `doc/book/build.sh pdf` builds
   the PDF to look at. Commit the chapters, `sources.tsv` and the figures together with the documents.

A section that the book leaves out on purpose (a table of contents, a lead that only names the other
documents) has `omit` in the third column of `sources.tsv`. That column may be set by hand, and `sync`
keeps it; a change to a section that is left out is still listed, so that it can be judged.

## How the manuscript is written

The chapters are pandoc Markdown. Formulas are written as in the documents, `$...$` and `$$...$$`.

- **The book stands alone.** Its text names no Markdown document and has no link to a file. Where a
  document says "ANALYSIS.md, section 3.2", the book refers to its own section. A file of the
  repository is named in code, `src/keys.cpp`, where the text is about that file.
- **References** are written with the label: `@sec:an-3-2` gives "section 10.2", `[@sec:an-3-1; @sec:an-7-5]`
  gives "sections 10.1 and 12.2.5", and `[@sec:an-10-1; to @sec:an-10-3]` gives "sections 14.1 to 14.3"; the two
  ends of a range are both chapters or both sections, and the build stops otherwise. With
  a capital, `@Sec:an-3-2`, the word starts a sentence. Chapters have labels that start with `ch:`,
  parts with `part:`, figures with `fig:`; a section of a document that became a chapter keeps its
  `sec:` label, and the reference then says "chapter". The numbers come from LaTeX, so no heading and
  no reference carries a number in the manuscript.
- **Headings.** `#` is a chapter, `##` a section, `###` a subsection. The label follows the title:
  `## The reduction {#sec:an-3-1}`. A place that holds the text of a section without a heading of its
  own takes its label as `[]{#sec:id}` at the start of the paragraph.
- **A web address is printed.** A link shows its address, `<https://...>`, or the DOI that the
  address ends with, `[doi:10.1007/...](https://doi.org/10.1007/...)`, so that the book works on
  paper. The build stops on a link that hides its address behind other words.
- **The literature** is in the last appendix. An entry has an anchor, `<a id="ref-rfc-2104"></a>` or
  `[]{#ref-rfc-2104}`, and the text cites it with a link to that anchor, `[RFC 2104](#ref-rfc-2104)`.
- **Diagrams.** A block with the language `mermaid` is a diagram, set at about two thirds of its
  size and smaller when the page asks for it. Without a caption it stands where it is written; when
  it does not fit on the rest of the page it is set a little smaller if that keeps it there, and
  otherwise starts the next page. With `{.mermaid #fig:name caption="..."}` it gets a number and a
  caption and may move. A diagram that is too tall for a page is split, or laid out another way,
  keeping every node and edge: a decision drawn as a hexagon, `{{"..."}}`, takes the height of a box,
  where a diamond with two lines of text takes three.
- **Text diagrams.** A code block without a language is a text diagram. It is set as large as the
  page allows, is never wrapped, so its lines stay as they are, and stays on one page. One that is
  wider than the text reaches into both margins. A code block with a language (`sh`, `powershell`,
  `text`) holds commands or the contents of a file and is wrapped when a line is too long.
- **Tables** are pipe tables. The filter gives the columns their widths from the text in them. A row
  cannot be broken over two pages. A table that shows a format and is to stay on one page stands
  between a line `::: whole` and a line `:::`, with an empty line on both sides of the table.
- **A heading stays with what it introduces.** A heading that is followed by a table, a text diagram
  or a diagram, directly or after a paragraph of at most six lines, is not left at the foot of a page
  with what it introduces on the next one: when they do not fit on the rest of the page, the heading
  goes to the next page with them, and that page ends early. Headings that follow one another count
  as one. A paragraph that is only bold text, such as `**Where the two stand level.**`, counts as a
  heading. A diagram may be set smaller to stay with its heading, as far as it may to stay on a page.
  A diagram on a turned page has the heading and the paragraph above it on that page. The filter and
  `book.tex` do this; the manuscript needs nothing for it.
- **A picture names no section by its number.** The numbers of the book come from LaTeX, and a
  picture cannot hold a reference: it names the subject, and the text next to it gives the
  reference.
- **A formula on a line of its own** that is wider than the page is written with `aligned` and broken
  where it reads well.
- **The text says what is known now**, as in every document of the project (STRUCTURE.md,
  section 10): no account of what an earlier text said.
