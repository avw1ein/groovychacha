// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Checks the normalisation in src/text.cpp and the tables in src/unicode_tables.h against the
// conformance file of the Unicode Character Database:
//
//   test/unicode_conformance DIRECTORY/NormalizationTest.txt [N]  (or: the CMake target check_unicode)
//
// The file is not part of the repository, so this is not part of the CTest tests; run it whenever the
// tables or the normalisation change. It checks that
//   - every line of the file gives its NFKC column, from each of its five columns;
//   - every code point that part 1 of the file does not list is left alone by NFKC;
//   - the folding of a phrase (NFKC without the default-ignorable code points) gives one result for
//     the five columns of a line, holds no ignorable code point, and does nothing when it is
//     applied a second time, for every line and for every single code point;
//   - the normaliser of the program, which works in constant time, gives what the plain one in
//     test/text_reference.cpp gives: in every call above, for the canonical form of a phrase made of
//     the first and the third column of every line, and for N random strings of code points and N
//     random lines with wrong bytes, cuts and control characters (N is 20000 unless it is given);
//   - the canonical form of a phrase that can be used is the same when it is taken a second time.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "text.h"
#include "text_reference.h"
#include "unicode_tables.h"

namespace {

typedef std::vector<uint32_t> Seq;

long fails;

void fail(const char *what, const Seq &in)
{
  if (fails++ < 20) {
    printf("FAIL: %s:", what);
    for (uint32_t c : in) printf(" %04X", c);
    printf("\n");
  }
}

long compared;

Seq fold(const Seq &in, bool drop)
{
  static CodePoints work, plain;
  work.assign(in.begin(), in.end());
  plain = work;
  normalize(work, drop);
  reference::normalize(plain, drop);
  compared++;
  if (work != plain) fail("the normaliser and the reference differ", in);
  return Seq(work.begin(), work.end());
}

void append_utf8(std::string &s, uint32_t c)
{
  if (c < 0x80) s += (char)c;
  else if (c < 0x800) { s += (char)(0xC0 | (c >> 6)); s += (char)(0x80 | (c & 0x3F)); }
  else if (c < 0x10000) { s += (char)(0xE0 | (c >> 12)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
  else { s += (char)(0xF0 | (c >> 18)); s += (char)(0x80 | ((c >> 12) & 0x3F)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
}

// The canonical form of a line by the program and by the reference: the fault, and the bytes of a
// phrase that can be used.
void check_phrase(const std::string &line, const Seq &shown)
{
  SecretBuf got(line.begin(), line.end()), want(line.begin(), line.end());
  const PhraseFault f = canonical_phrase(got), w = reference::canonical_phrase(want);
  compared++;
  if (f != w || (f == PHRASE_OK && got != want)) fail("the canonical form of a phrase differs from the reference", shown);
  if (f == PHRASE_OK) {
    SecretBuf again = got;
    if (canonical_phrase(again) != PHRASE_OK || again != got) fail("the canonical form of a phrase changes when it is taken again", shown);
  }
}

uint64_t random_state = 0x5EED5EED5EED5EEDull;
uint64_t random64()
{
  random_state ^= random_state >> 12;
  random_state ^= random_state << 25;
  random_state ^= random_state >> 27;
  return random_state * 0x2545F4914F6CDD1Dull;
}

// A code point that the normalisation has something to do with, or any other.
uint32_t random_code_point()
{
  const uint64_t r = random64();
  const uint32_t pick = (uint32_t)(r >> 32);
  switch (r % 12) {
    case 0: return UNI_DECOMP[pick % (sizeof UNI_DECOMP / sizeof UNI_DECOMP[0])].cp;
    case 1: { const UniClass &c = UNI_CCC[pick % (sizeof UNI_CCC / sizeof UNI_CCC[0])]; return c.first + (pick >> 12) % (c.last - c.first + 1); }
    case 2: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].first;
    case 3: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].second;
    case 4: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].composed;
    case 5: return 0xAC00 + pick % 11172;
    case 6: return 0x1100 + pick % 0x100;
    case 7: { const UniRange &g = UNI_IGNORABLE[pick % (sizeof UNI_IGNORABLE / sizeof UNI_IGNORABLE[0])]; return g.first + (pick >> 12) % (g.last - g.first + 1); }
    case 8: return 0x20;
    case 9: return 0x21 + pick % 0x5E;
    case 10: { const uint32_t c = pick % 0x110000; return c >= 0xD800 && c < 0xE000 ? 0x41 : c; }
    default: return 0x300 + pick % 0x70;
  }
}

bool is_ignorable(uint32_t c)
{
  for (const UniRange &r : UNI_IGNORABLE)
    if (c >= r.first && c <= r.last) return true;
  return false;
}

void check_fold(const Seq &in, const Seq *same_as)
{
  Seq f = fold(in, true);
  if (fold(f, true) != f) fail("folding twice differs from folding once", in);
  for (uint32_t c : f)
    if (is_ignorable(c)) { fail("an ignorable code point is left", in); break; }
  if (same_as && f != *same_as) fail("the columns of a line fold differently", in);
}

}  // namespace

int main(int argc, char *argv[])
{
  if (argc != 2 && argc != 3) { fprintf(stderr, "usage: unicode_conformance NormalizationTest.txt [number of random inputs]\n"); return 2; }
  const long random_inputs = argc == 3 ? atol(argv[2]) : 20000;
  std::ifstream file(argv[1]);
  if (!file) { fprintf(stderr, "unicode_conformance: cannot read %s\n", argv[1]); return 2; }

  std::string line;
  std::getline(file, line);
  const std::string want = "# NormalizationTest-" UNICODE_VERSION ".txt";
  if (line.compare(0, want.size(), want) != 0) {
    fprintf(stderr, "unicode_conformance: %s is not the file of Unicode " UNICODE_VERSION ", which the tables are made of\n", argv[1]);
    return 2;
  }

  std::vector<bool> listed(0x110000, false);
  bool part1 = false;
  long cases = 0;
  while (std::getline(file, line)) {
    if (line.empty() || line[0] == '#') continue;
    if (line[0] == '@') { part1 = line.compare(0, 6, "@Part1") == 0; continue; }
    Seq col[5];
    const char *p = line.c_str();
    for (int k = 0; k < 5; k++) {
      while (*p && *p != ';') {
        char *end;
        col[k].push_back((uint32_t)strtoul(p, &end, 16));
        if (end == p) { fprintf(stderr, "unicode_conformance: cannot parse: %s\n", line.c_str()); return 2; }
        p = end;
        while (*p == ' ') p++;
      }
      if (*p != ';') { fprintf(stderr, "unicode_conformance: cannot parse: %s\n", line.c_str()); return 2; }
      p++;
    }
    cases++;
    if (part1 && col[0].size() == 1) listed[col[0][0]] = true;
    for (int k = 0; k < 5; k++)
      if (fold(col[k], false) != col[3]) fail("NFKC of a column is not column 4", col[k]);
    const Seq folded = fold(col[0], true);
    for (int k = 0; k < 5; k++) check_fold(col[k], &folded);
    for (int k = 0; k < 5; k += 2) {  // as it is typed, and taken apart
      std::string line = "twenty characters, or more: ";
      for (uint32_t c : col[k]) append_utf8(line, c);
      check_phrase(line, col[k]);
    }
  }
  if (cases < 15000) { printf("FAIL: only %ld cases read\n", cases); fails++; }

  long alone = 0;
  for (uint32_t c = 0; c < 0x110000; c++) {
    if (c >= 0xD800 && c <= 0xDFFF) continue;
    const Seq one(1, c);
    if (!listed[c]) {
      alone++;
      if (fold(one, false) != one) fail("NFKC changes a code point that part 1 does not list", one);
    }
    check_fold(one, nullptr);
  }

  for (long i = 0; i < random_inputs; i++) {
    Seq v(random64() % 24);
    for (uint32_t &c : v) c = random_code_point();
    fold(v, false);
    fold(v, true);
  }
  for (long i = 0; i < random_inputs; i++) {
    Seq shown;
    std::string line;
    const bool plain = random64() % 4 == 0;
    for (uint64_t k = random64() % 40; k > 0; k--) {
      shown.push_back(plain ? 0x20 + (uint32_t)(random64() % 0x5F) : random_code_point());
      append_utf8(line, shown.back());
    }
    for (uint64_t k = random64() % 4; k > 0; k--) line += ' ';
    switch (random64() % 10) {
      case 0: if (!line.empty()) line[random64() % line.size()] = (char)random64(); break;                      // a wrong byte
      case 1: if (!line.empty()) line.resize(random64() % line.size()); break;                                   // cut anywhere
      case 2: if (!line.empty()) line.insert(random64() % line.size(), 1, (char)(random64() % 0x20)); break;     // a control character
      case 3: line.insert(line.empty() ? 0 : random64() % line.size(), 1, (char)(0x80 + random64() % 0x80)); break;
      default: break;
    }
    if (random64() % 3 == 0) line += '\r';
    check_phrase(line, shown);
  }

  // The control: the comparison with the reference sees a difference where there is one.
  {
    CodePoints kept = { 0x65, 0x200D, 0x301 }, folded = kept;
    normalize(kept, false);
    reference::normalize(folded, true);
    if (kept == folded) { printf("FAIL: the comparison with the reference sees no difference\n"); fails++; }
  }

  if (fails) { printf("%ld failure(s)\n", fails); return 1; }
  printf("ok: Unicode " UNICODE_VERSION ": %ld conformance cases; %ld other code points unchanged by NFKC; "
         "phrase folding consistent, free of ignorable code points and stable; "
         "%ld results equal to those of the reference, %ld random strings and %ld random lines among them\n",
         cases, alone, compared, random_inputs, random_inputs);
  return 0;
}
