-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 Andy van Wezel
--
-- Pandoc filter of the GroovyChaCha book: turns the chapter files into the LaTeX that book.tex expects.
--
--   @sec:label, [@sec:a; @sec:b]   a reference by number: "section 9.4", "sections 9.4 and 12"
--   [@sec:a; to @sec:b]            a range: "sections 3.1 to 3.3"
--   @Sec:label                     the same with a capital, for the start of a sentence
--   ```mermaid                     a diagram, set from figures/<hash>.pdf (build.sh figures makes it);
--                                  with a caption it has a number and may move to the next page
--   ``` without a language         a text diagram, set as large as the page allows, never wrapped
--   ``` with a language            commands and file contents, wrapped when a line is too long
--   tables                         column widths from the text in the columns
--   ::: whole ... :::              the table inside is not broken over two pages
--   # Title {#ch:x tables="whole"} no table of this chapter is broken over two pages
--
-- The book stands alone, so the filter stops the build on a link to a file, on the name of a
-- Markdown document and on anything else that would not reach the page.

local utils = pandoc.utils
local problems = {}
local function problem(msg) problems[#problems + 1] = msg end

local build_dir = os.getenv('BOOK_BUILD')
local used_figures = {}

local REF_PREFIXES = { sec = true, ch = true, part = true, fig = true, tab = true }

-- References -------------------------------------------------------------------------------------

local function Cite(el)
  local keys, capital = {}, false
  for _, c in ipairs(el.citations) do
    local id = c.id
    local first = id:sub(1, 1)
    if first:match('%u') then
      capital = true
      id = first:lower() .. id:sub(2)
    end
    if not REF_PREFIXES[id:match('^(%a+):') or ''] then
      problem('"@' .. c.id .. '" is not a reference to a label (write \\@ for an at sign in text)')
    end
    keys[#keys + 1] = id
  end
  if #keys == 2 and utils.stringify(el.citations[2].prefix) == 'to' then
    return pandoc.RawInline('latex', (capital and '\\Crefrange{' or '\\crefrange{') .. keys[1] .. '}{' .. keys[2] .. '}')
  end
  return pandoc.RawInline('latex', (capital and '\\Cref{' or '\\cref{') .. table.concat(keys, ',') .. '}')
end

-- A web address is printed, so that the book works on paper: the text of a link is the address
-- itself, or the DOI that the address ends with.
local function Link(el)
  local t = el.target
  if t:match('^#') or t:match('^mailto:') then return nil end
  if t:match('^https?://') then
    local text = utils.stringify(el.content)
    local doi = text:match('^doi:(.+)$')
    if text == t or (doi and t:sub(-#doi) == doi) then return nil end
    problem('the link "' .. text .. '" hides its address ' .. t .. '; write the address in the text, as <' .. t .. '>')
    return nil
  end
  problem('link to "' .. t .. '": the book has no links to files; name the file as code, or use @sec:...')
end

-- A file of the repository may be named, in code. Running text does not send the reader to a
-- Markdown document, and a reference that the port could not resolve does not get through.
local function Str(el)
  local s = el.text
  if s:find('\u{27E6}', 1, true) or s:find('\u{27E7}', 1, true) then
    problem('"' .. s .. '": an open reference, to be replaced by @sec:...')
  elseif s:find('%.md%f[%W]') then
    problem('"' .. s .. '" names a Markdown document; refer to the chapter or section of the book')
  end
end

-- Code in running text. A long name may be broken after an underscore, a slash, a dot and the like,
-- and between the words of a camel-case name, so that it does not stick out of a narrow column.
local TEX_ESCAPE = {
  ['\\'] = '\\textbackslash{}', ['{'] = '\\{', ['}'] = '\\}', ['$'] = '\\$', ['&'] = '\\&', ['#'] = '\\#',
  ['^'] = '\\textasciicircum{}', ['_'] = '\\_', ['~'] = '\\textasciitilde{}', ['%'] = '\\%',
  ['-'] = '-{}', ["'"] = '\\textquotesingle{}', ['"'] = '\\textquotedbl{}', ['`'] = '\\textasciigrave{}',
}
-- The pieces of a word of code between the places where it may be broken.
local function code_pieces(token)
  if (utf8.len(token) or #token) <= 14 then return { token } end
  local pieces, start = {}, 1
  for i = 1, #token - 1 do
    local c, nxt = token:sub(i, i), token:sub(i + 1, i + 1)
    if (c:match('[_/.:(,=%-]') and nxt:match('[%w<"]')) or (c:match('%l') and nxt:match('%u')) then
      pieces[#pieces + 1] = token:sub(start, i)
      start = i + 1
    end
  end
  pieces[#pieces + 1] = token:sub(start)
  return pieces
end

local function Code(el)
  local out = {}
  for token, space in el.text:gmatch('(%S*)(%s*)') do
    for k, piece in ipairs(code_pieces(token)) do
      if k > 1 then out[#out + 1] = '\\allowbreak{}' end
      out[#out + 1] = piece:gsub('.', TEX_ESCAPE)
    end
    if space ~= '' then out[#out + 1] = ' ' end
  end
  return pandoc.RawInline('latex', '\\texttt{' .. table.concat(out) .. '}')
end

local function RawInline(el)
  if el.format == 'tex' or el.format == 'latex' then
    problem('"' .. el.text .. '" is read as LaTeX; write a backslash in text as \\\\ or put it in code')
    return nil
  end
  if el.format ~= 'html' then return nil end
  local t = el.text
  if t:match('^<br%s*/?>$') then return pandoc.LineBreak() end
  local id = t:match('^<a%s+id="([^"]+)"%s*>$')
  if id then return pandoc.Span({}, pandoc.Attr(id)) end
  if t == '</a>' then return {} end
  problem('HTML "' .. t .. '" does not reach the page; write it in Markdown')
  return {}
end

local function RawBlock(el)
  if el.format ~= 'html' then return nil end
  if el.text:match('^<!%-%-') then return {} end
  problem('HTML block "' .. el.text:sub(1, 60) .. '" does not reach the page')
  return {}
end

-- Diagrams and code ------------------------------------------------------------------------------

local TEXT_WIDTH_PT = 425      -- 150 mm
local TEXT_HEIGHT_PT = 640     -- the long side of the type area, for a diagram on a turned page
local MONO_ADVANCE = 0.602 * 0.80
local ART_MAX_PT = 10.5
local ART_MIN_PT = 7.5
local PAGE_WIDTH_PT = 545      -- the page without 9 mm at either side, for a diagram wider than the type area

local function longest_line(text)
  local n = 0
  for line in (text .. '\n'):gmatch('(.-)\n') do
    local len = utf8.len(line) or #line
    if len > n then n = len end
  end
  return n
end

local function verbatim(env, options, text)
  return pandoc.RawBlock('latex',
    '\\begin{' .. env .. '}' .. options .. '\n' .. text .. '\n\\end{' .. env .. '}')
end

-- A text diagram that fits on a page is set as one box, so that it is not broken over two pages.
-- A diagram that is too wide for the type area is centred on the page and reaches into both
-- margins: `wide` is then its width in points.
local function art(size, text, room, wide)
  local _, lines = text:gsub('\n', '\n')
  local options = string.format('[fontsize=\\fontsize{%.2fpt}{%.2fpt}\\selectfont,baselinestretch=1]',
    size, size * 0.936)
  local block = '\\begin{BookArt}' .. options .. '\n' .. text .. '\n\\end{BookArt}'
  local skip = '\\par\\addvspace{\\medskipamount}'
  local keep = string.format('%%book-keep box %.0f\n', (lines + 1) * size * 0.936 + 12)
  if wide then
    block = keep .. skip .. string.format('\\begin{lrbox}{\\bookartbox}\\begin{minipage}{%.1fpt}\n', wide) .. block
      .. '\n\\end{minipage}\\end{lrbox}\\noindent\\makebox[\\linewidth][c]{\\usebox{\\bookartbox}}' .. skip
  elseif (lines + 1) * size * 0.936 <= room then
    block = keep .. skip .. '\\noindent\\begin{minipage}{\\linewidth}\n' .. block .. '\n\\end{minipage}' .. skip
  end
  return pandoc.RawBlock('latex', block)
end

-- The size of a figure in points, from its PDF; nil while the figure has not been rendered.
local book_dir = PANDOC_SCRIPT_FILE:match('^(.*)/[^/]*$') or '.'
local function figure_size(hash)
  local f = io.open(book_dir .. '/figures/' .. hash .. '.pdf', 'rb')
  if not f then return nil end
  local data = f:read('a')
  f:close()
  local w, h = data:match('/MediaBox%s*%[%s*[%d.]+%s+[%d.]+%s+([%d.]+)%s+([%d.]+)%s*%]')
  return tonumber(w), tonumber(h)
end

local FIGURE_SCALE = 0.68       -- the text of a diagram comes out at about 8 pt
local FIGURE_MIN = 0.5          -- below this it cannot be read
local too_small = {}

local function mermaid(el)
  local hash = utils.sha1(el.text):sub(1, 16)
  used_figures[#used_figures + 1] = hash
  if build_dir then
    local f = assert(io.open(build_dir .. '/mermaid/' .. hash .. '.mmd', 'w'))
    f:write(el.text, '\n')
    f:close()
  end
  local scale = tonumber(el.attributes.scale) or FIGURE_SCALE
  local caption = el.attributes.caption
  -- A diagram that is too wide for the page is turned onto a page of its own when it is larger there.
  local turned = false
  local least = 1
  local height = nil
  local w, h = figure_size(hash)
  if w and h then
    local room = caption and 30 or 0
    local upright = math.min(scale, TEXT_WIDTH_PT / w, (0.86 * TEXT_HEIGHT_PT - room) / h)
    local sideways = math.min(scale, TEXT_HEIGHT_PT / w, (0.92 * TEXT_WIDTH_PT - room) / h)
    turned = upright < FIGURE_MIN and sideways > 1.2 * upright
    local set = turned and sideways or upright
    least = math.max(0.78, math.min(1, FIGURE_MIN / set))
    height = math.min(set * h, 0.84 * TEXT_HEIGHT_PT) * least
    if set < FIGURE_MIN then
      too_small[#too_small + 1] = string.format('%d%% (%d x %d pt): %s', math.floor(set * 100 + 0.5), math.floor(w), math.floor(h),
        (el.text:gsub('%s+', ' ')):sub(1, 70))
    end
  end
  -- A diagram with a caption has a number and floats: when it does not fit on the rest of its
  -- page it goes to the top of the next one, and the text goes on. A diagram without a caption
  -- stays where it is; when it does not fit it is set smaller, down to `least` of its size, if
  -- that keeps it on the page (\BookFit in book.tex).
  local graphic = string.format('\\adjustbox{scale=%.2f,max width=\\linewidth,max totalheight=0.84\\textheight}'
    .. '{\\includegraphics{figures/%s.pdf}}', scale, hash)
  local fit = ''
  if not turned and not caption then
    fit = string.format('\\BookFit{%.2f}{figures/%s.pdf}{%dpt}{%.2f}\n', scale, hash, caption and 40 or 0, least)
    graphic = string.format('\\BookGraphic{figures/%s.pdf}', hash)
  end
  local open = turned and '\\begin{landscape}\n\\vspace*{\\fill}\n' or fit
  local close = turned and '\n\\vspace*{\\fill}\n\\end{landscape}' or ''
  if not caption then
    local keep = (height and not turned) and string.format('%%book-keep figure %.0f\n', height + 20) or ''
    return pandoc.RawBlock('latex', keep .. open .. '\\begin{center}\n' .. graphic .. '\n\\end{center}' .. close)
  end
  local inlines = utils.blocks_to_inlines(pandoc.read(caption, 'markdown').blocks)
  local cap = { pandoc.RawInline('latex', '\\caption{') }
  for _, i in ipairs(inlines) do cap[#cap + 1] = i end
  cap[#cap + 1] = pandoc.RawInline('latex', '}'
    .. (el.identifier ~= '' and ('\\label{' .. el.identifier .. '}') or ''))
  return {
    pandoc.RawBlock('latex', (turned and (open .. '\\begin{figure}[H]') or '\\begin{figure}[htbp]') .. '\n\\centering\n' .. graphic),
    pandoc.Plain(cap),
    pandoc.RawBlock('latex', '\\end{figure}' .. close),
  }
end

local function CodeBlock(el)
  if el.classes:includes('mermaid') then return mermaid(el) end
  if #el.classes > 0 then return verbatim('BookCode', '', el.text) end
  local n = math.max(longest_line(el.text), 1)
  local size = math.min(ART_MAX_PT, TEXT_WIDTH_PT / (MONO_ADVANCE * n))
  if size >= ART_MIN_PT then return art(size, el.text, 0.92 * TEXT_HEIGHT_PT) end
  size = PAGE_WIDTH_PT / (MONO_ADVANCE * n)
  local _, lines = el.text:gsub('\n', '\n')
  if size >= ART_MIN_PT and (lines + 1) * size * 0.936 <= 0.92 * TEXT_HEIGHT_PT then
    return art(size, el.text, 0, MONO_ADVANCE * n * size + 1)
  end
  size = math.min(ART_MAX_PT, TEXT_HEIGHT_PT / (MONO_ADVANCE * n))
  return {
    pandoc.RawBlock('latex', '\\begin{landscape}\n\\vspace*{\\fill}'),
    art(size, el.text, 0.92 * TEXT_WIDTH_PT),
    pandoc.RawBlock('latex', '\\vspace*{\\fill}\n\\end{landscape}'),
  }
end

-- Tables -----------------------------------------------------------------------------------------

-- Width of a cell in characters of running text: the longest line, the longest piece that cannot
-- be broken, and the whole text.
local function measure(blocks)
  local line, longest, unit, word, total, broken, breaks = 0, 0, 0, 0, 0, false, 0
  local function end_word()
    if word > unit then unit = word end
    word = 0
  end
  local function end_line()
    end_word()
    if line > longest then longest = line end
    line = 0
    broken = true
    breaks = breaks + 1
  end
  local function add(n, breakable)
    line = line + n
    total = total + n
    if breakable then end_word() else word = word + n end
  end
  -- Bold text is wider than the text around it.
  local doc = pandoc.Div(blocks):walk({
    Strong = function(b)
      return b:walk({ Str = function(x) return pandoc.Str(x.text .. ('x'):rep(math.ceil(#x.text * 0.2))) end })
    end,
  })
  doc:walk({
    traverse = 'topdown',
    Str = function(s)
      for piece in s.text:gmatch('[^-/]*[-/]?') do
        if piece ~= '' then
          add(utf8.len(piece) or #piece, false)
          if piece:match('[-/]$') then end_word() end
        end
      end
    end,
    Space = function() add(1, true) end,
    SoftBreak = function() add(1, true) end,
    LineBreak = function() end_line() end,
    Math = function(m)
      end_word()
      add(math.ceil(#m.text * 0.5), false)
      end_word()
    end,
    Code = function(c)
      for token in c.text:gmatch('%S+') do
        end_word()
        for _, piece in ipairs(code_pieces(token)) do
          add(math.ceil((utf8.len(piece) or #piece) * 1.12), false)
          end_word()
        end
        add(1, true)
      end
    end,
    Para = function() if line > 0 then end_line() end end,
    Plain = function() if line > 0 then end_line() end end,
  })
  local multi = broken and line > 0
  end_word()
  if line > longest then longest = line end
  return { nat = longest, unit = unit, total = total, multi = multi, breaks = breaks }
end

local SIZES = {
  { cmd = nil, chars = 88 },
  { cmd = '\\footnotesize', chars = 98 },
  { cmd = '\\scriptsize', chars = 111 },
}
local PAD = 2.0

-- A table inside ::: whole, or in a chapter with tables="whole", is kept on one page: no row of it may be followed by a
-- page break. A table that is longer than a page cannot be kept whole and is reported.
local LINE_PT, ROW_PT = 12.5, 15.5
local too_long = {}

local function unbroken(el, height)
  if height > 0.88 * TEXT_HEIGHT_PT then
    too_long[#too_long + 1] = utils.stringify(el.head):sub(1, 60)
    return el
  end
  local tex = pandoc.write(pandoc.Pandoc({ el:walk({ Code = Code }) }), 'latex')
  return pandoc.RawBlock('latex', string.format('%%book-keep table %.0f\n', height) .. (tex:gsub('\\\\\n', '\\\\*\n')))
end

local function Table(el)
  local n = #el.colspecs
  local whole = el.attributes.whole == '1'
  el.attributes.whole = nil
  local nat, unit, total, multi = {}, {}, {}, false
  local cells = {}
  for j = 1, n do nat[j], unit[j], total[j] = 1, 1, 1 end
  local function rows(list)
    for _, row in ipairs(list) do
      local sizes = {}
      cells[#cells + 1] = sizes
      for j, cell in ipairs(row.cells) do
        if j <= n then
          local m = measure(cell.contents)
          sizes[j] = m
          if m.nat > nat[j] then nat[j] = m.nat end
          if m.unit > unit[j] then unit[j] = m.unit end
          total[j] = total[j] + m.total
          multi = multi or m.multi
        end
      end
    end
  end
  rows(el.head.rows)
  for _, body in ipairs(el.bodies) do
    rows(body.head)
    rows(body.body)
  end
  rows(el.foot.rows)

  local sum_nat, sum_unit = 0, 0
  for j = 1, n do
    sum_nat = sum_nat + nat[j]
    sum_unit = sum_unit + math.min(unit[j], nat[j])
  end

  if not multi and sum_nat + PAD * n <= SIZES[1].chars then
    for j = 1, n do el.colspecs[j] = { el.colspecs[j][1], nil } end
    if whole then return unbroken(el, #cells * ROW_PT + 30) end
    return el
  end

  local size = SIZES[#SIZES]
  for _, s in ipairs(SIZES) do
    if sum_unit + PAD * n <= s.chars then size = s break end
  end
  local avail = size.chars - PAD * n

  -- Every column starts with what it cannot do without; the rest goes to the columns that
  -- still wrap, by the root of their text, and no column gets more than its longest line.
  local w, open = {}, {}
  local used = 0
  for j = 1, n do
    w[j] = math.min(unit[j] + 1, nat[j])
    used = used + w[j]
    open[j] = w[j] < nat[j]
  end
  local rest = avail - used
  while rest > 0.5 do
    local weight = 0
    for j = 1, n do if open[j] then weight = weight + math.sqrt(total[j]) end end
    if weight == 0 then break end
    local given = 0
    for j = 1, n do
      if open[j] then
        local share = rest * math.sqrt(total[j]) / weight
        local room = nat[j] - w[j]
        if share >= room then
          share = room
          open[j] = false
        end
        w[j] = w[j] + share
        given = given + share
      end
    end
    rest = rest - given
    if given < 0.01 then break end
  end

  if os.getenv('BOOK_DEBUG') then
    for j = 1, n do
      io.stderr:write(string.format('table column %d: unit %d, longest line %d, text %d, width %.1f of %d\n',
        j, unit[j], nat[j], total[j], w[j], avail))
    end
  end
  local sum_w = 0
  for j = 1, n do sum_w = sum_w + w[j] end
  local span = math.min(1, (sum_w + PAD * n) / size.chars)
  if span > 0.9 then span = 1 end
  for j = 1, n do
    el.colspecs[j] = { el.colspecs[j][1], span * w[j] / sum_w }
  end
  local out = el
  if whole then
    -- The height of the table: every row has the lines of its fullest cell.
    local height = 30
    for _, sizes in ipairs(cells) do
      local lines = 1
      for j = 1, n do
        local m = sizes[j]
        if m then
          local l = math.ceil(1.12 * m.total / (span * w[j] * avail / sum_w)) + m.breaks
          if l > lines then lines = l end
        end
      end
      height = height + lines * LINE_PT + (ROW_PT - LINE_PT)
    end
    out = unbroken(el, height)
  end
  if not size.cmd then return out end
  return {
    pandoc.RawBlock('latex', '\\begingroup\\AtBeginEnvironment{longtable}{' .. size.cmd .. '}'),
    out,
    pandoc.RawBlock('latex', '\\endgroup'),
  }
end

-- ------------------------------------------------------------------------------------------------

local function mark_tables(doc)
  local whole = false
  local function mark(t)
    t.attributes.whole = '1'
    return t
  end
  -- ::: whole ... ::: around a table keeps that one table on a page.
  doc = doc:walk({
    Div = function(d)
      if d.classes:includes('whole') then return d.content:walk({ Table = mark }) end
    end,
  })
  for i, b in ipairs(doc.blocks) do
    if b.t == 'Header' and b.level == 1 then
      whole = b.attributes.tables == 'whole'
      b.attributes.tables = nil
    elseif whole then
      doc.blocks[i] = b.t == 'Table' and mark(b) or b:walk({ Table = mark })
    end
  end
  return doc
end

-- A heading stays with what it introduces ------------------------------------------------------

-- A heading that is followed by a table, a text diagram or a diagram, directly or after one short
-- paragraph, is not left at the foot of a page with what it introduces on the next one. Headings
-- that follow one another count as one. A paragraph that is only bold text, as
-- **Where the two stand level.**, counts as a heading.
--  * A table or a text diagram: no page may break between them, so that the heading goes to the
--    next page with the table (\BookKeepTable in book.tex). A table that may run over pages needs
--    only its head and first row beside the heading. Nothing is kept together that would be taller
--    than a page.
--  * A diagram: \BookKeepFrom before the heading notes how full the page is, and \BookFit measures
--    whether the heading, the paragraph and the diagram fit on this page or on the next, where the
--    diagram may be set smaller, down to its share `least`; only then are they kept.
--  * A diagram on a turned page: the heading and the paragraph go onto that page, above it.
local HEADING_PT, TEXT_LINE_PT, TEXT_LINE_CHARS, SHORT_LINES = 48, 14.2, 92, 6
local TURNED = '^\\begin{landscape}\n\\vspace%*{\\fill}\n\\begin{center}\n\\adjustbox{'

local function marker(b)
  if b and b.t == 'RawBlock' and b.format == 'latex' then
    local kind, h = b.text:match('^%%book%-keep (%a+) (%d+)\n')
    if kind then return kind, tonumber(h) end
  end
end

-- What a block needs beside the heading: its kind and its height, or nil for a block that may break.
local function kept(b, after)
  if not b then return nil end
  if b.t == 'Table' then return 'table', 3 * ROW_PT + 30 end
  local kind, h = marker(b)
  if kind then return kind, h end
  if b.t == 'RawBlock' and b.text:match('^\\begingroup\\AtBeginEnvironment{longtable}') then
    if after and after.t == 'Table' then return 'table', 3 * ROW_PT + 30 end
    return marker(after)
  end
end

-- A heading of level 2 or more, or a paragraph of bold text alone (with anchors and spaces).
local function heading(b)
  if not b then return false end
  if b.t == 'Header' then return b.level >= 2 end
  if b.t ~= 'Para' then return false end
  local strong = 0
  for _, x in ipairs(b.content) do
    if x.t == 'Strong' then
      strong = strong + 1
    elseif not (x.t == 'Space' or x.t == 'SoftBreak' or (x.t == 'Span' and #x.content == 0)) then
      return false
    end
  end
  return strong == 1
end

local function keep_headings(doc)
  local b, out, i = doc.blocks, pandoc.Blocks({}), 1
  while i <= #b do
    local done = false
    if heading(b[i]) then
      local j = i
      while heading(b[j + 1]) do j = j + 1 end
      local k, para, extra = j + 1, nil, (j - i) * HEADING_PT
      if b[k] and (b[k].t == 'Para' or b[k].t == 'Plain') then
        local text = utils.stringify(b[k])
        local lines = math.ceil((utf8.len(text) or #text) / TEXT_LINE_CHARS)
        if lines <= SHORT_LINES then
          para, extra, k = b[k], extra + lines * TEXT_LINE_PT + 6, k + 1
        end
      end
      local function headings()
        for x = i, j do out:insert(b[x]) end
      end
      local kind, h = kept(b[k], b[k + 1])
      if b[k] and b[k].t == 'RawBlock' and b[k].text:match(TURNED) then
        -- the diagram takes the room that the headings leave on the turned page
        out:insert(pandoc.RawBlock('latex', '\\begin{landscape}'))
        headings()
        if para then out:insert(para) end
        out:insert(pandoc.RawBlock('latex', (b[k].text:sub(#'\\begin{landscape}\n' + 1)
          :gsub('\\begin{center}', '\\BookTurnedRoom\n\\begin{center}', 1)
          :gsub('max totalheight=0%.84\\textheight', 'max totalheight=\\bookroom', 1))))
        done, i = true, k + 1
      elseif kind == 'figure' then
        -- a paragraph in bold has no space of its own above it
        local level = b[i].t == 'Header'
          and (({ 'section', 'subsection', 'subsubsection' })[b[i].level - 1] or 'paragraph') or ''
        out:insert(pandoc.RawBlock('latex', '\\BookKeepFrom{' .. level .. '}'))
        headings()
        if para then
          out:insert(pandoc.RawBlock('latex', '{\\interlinepenalty=10000\\relax'))
          out:insert(para)
          out:insert(pandoc.RawBlock('latex', '\\par}'))
        end
        -- the list of the centre environment may break the page before the diagram
        out:insert(pandoc.RawBlock('latex', (b[k].text:gsub('\\begin{center}',
          '\\begingroup\\csname @beginparpenalty\\endcsname=10000\\relax\\begin{center}', 1)
          :gsub('\\end{center}', '\\end{center}\\endgroup', 1))))
        done, i = true, k + 1
      elseif kind and kind ~= 'figure' and HEADING_PT + extra + h <= 0.9 * TEXT_HEIGHT_PT then
        local keep = kind == 'table' and '\\BookKeepTable' or '\\nopagebreak'
        headings()
        if para then
          out:insert(pandoc.RawBlock('latex', '{\\interlinepenalty=10000\\relax'))
          out:insert(para)
          out:insert(pandoc.RawBlock('latex', '\\par}' .. keep))
        else
          out:insert(pandoc.RawBlock('latex', keep))
        end
        done, i = true, k
      end
    end
    if not done then
      out:insert(b[i])
      i = i + 1
    end
  end
  doc.blocks = out
  return doc
end

local function Pandoc(doc)
  doc = keep_headings(doc)
  if build_dir then
    local f = assert(io.open(build_dir .. '/mermaid/used.txt', 'w'))
    for _, hash in ipairs(used_figures) do f:write(hash, '\n') end
    f:close()
  end
  for _, t in ipairs(too_small) do
    io.stderr:write('filter.lua: diagram too small to read, split it or lay it out another way: ' .. t .. '\n')
  end
  for _, t in ipairs(too_long) do
    io.stderr:write('filter.lua: table too long to stay on one page, divide it: ' .. t .. '\n')
  end
  if #problems > 0 then
    io.stderr:write('filter.lua: ' .. #problems .. ' problem(s) in the manuscript:\n')
    for _, p in ipairs(problems) do io.stderr:write('  ' .. p .. '\n') end
    if not os.getenv('BOOK_DRAFT') then os.exit(1) end
  end
  return doc
end

return {
  { Cite = Cite, Link = Link, Str = Str, RawInline = RawInline, RawBlock = RawBlock },
  { Pandoc = mark_tables },
  { CodeBlock = CodeBlock, Table = Table },
  { Code = Code },
  { Pandoc = Pandoc },
}
