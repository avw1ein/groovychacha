// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "text.h"

#include "unicode_tables.h"

// The canonical form of a phrase is computed in constant time (STRUCTURE.md sections 7.1 and 12): no
// branch, no memory address and no division depends on the characters of the phrase. Every loop runs
// to a bound that follows from the number of bytes of the line, every table is read from its first
// entry to its last for every character, a choice is made with a mask, and what has to change places
// goes through a sort whose comparisons are the same for every input. What may be known is the
// length of the line, the length of the canonical form and whether the phrase was refused.
//
// Rules for a change (STRUCTURE.md section 10): no `if`, `?:`, `&&`, `||` or array index on
// a value that comes from the phrase, and no `/` or `%` at all; test/ct_valgrind.cpp runs this code
// with a secret phrase, and tools/ct_branches.sh fails on a division instruction in it.

namespace {

// Hangul syllables are decomposed and composed by arithmetic (Unicode Standard, section 3.12).
const uint32_t S_BASE = 0xAC00, L_BASE = 0x1100, V_BASE = 0x1161, T_BASE = 0x11A7;
const uint32_t L_COUNT = 19, V_COUNT = 21, T_COUNT = 28, S_COUNT = L_COUNT * V_COUNT * T_COUNT;

const uint32_t NONE = 0xFFFFFFFF;  // where there is no code point and no byte
const size_t LONGEST = 18;         // code points of the longest decomposition in the tables (U+FDFA)
// Cells for every byte of UTF-8. A decomposition of a code point of b bytes is at most 6 b code
// points long: 18 from the three bytes of U+FDFA, at most 3 from two bytes and from four.
const size_t BYTE_STRIDE = 6;

// A cell is one code point on its way through the normalisation, with what orders it above it. First
// the number of the starter before it, its combining class and its place; after the composition
// only its place in the result. A cell of all ones holds nothing and sorts behind every other.
const int CP_BITS = 21, PLACE_BITS = 17;
const int PLACE_SHIFT = CP_BITS, CLASS_SHIFT = PLACE_SHIFT + PLACE_BITS, STARTER_SHIFT = CLASS_SHIFT + 8;
const uint32_t CP_MASK = (1u << CP_BITS) - 1;
const uint64_t NO_CELL = ~(uint64_t)0;
const size_t MAX_CELLS = (size_t)1 << PLACE_BITS;
typedef std::vector<uint64_t, LockedAllocator<uint64_t>> Cells;

// 1 or 0, for all values of a and b.
inline uint32_t lt(uint32_t a, uint32_t b) { return (uint32_t)(((uint64_t)a - (uint64_t)b) >> 63); }
inline uint32_t eq(uint32_t a, uint32_t b) { uint32_t x = a ^ b; return 1u ^ ((x | (0u - x)) >> 31); }
// All ones for 1 and zero for 0. The barrier keeps the compiler from making a branch of the choice.
inline uint32_t mask(uint32_t bit) { return 0u - value_barrier(bit); }
// Counting is done by subtracting a mask (all ones is minus one), not by adding one bit of it: a
// mask narrowed to a bit tells the compiler that it is a truth value, which it may branch on.
// a where the mask is set, b where it is not.
inline uint32_t sel(uint32_t m, uint32_t a, uint32_t b) { return b ^ ((a ^ b) & m); }
// The mask is widened by a shift: narrowed to one bit first, it tells the compiler that this is a
// choice between two values, and gcc then makes a conditional jump of it.
inline uint64_t sel64(uint32_t m, uint64_t a, uint64_t b) { return b ^ ((a ^ b) & ((uint64_t)m << 32 | m)); }

// s / 588 and s / 28 for s below S_COUNT, by a multiplication: a division takes a time that depends
// on its operands on many CPUs.
inline uint32_t div588(uint32_t s) { return (uint32_t)(((uint64_t)s * 7304369u) >> 32); }
inline uint32_t div28(uint32_t s) { return (uint32_t)(((uint64_t)s * 153391690u) >> 32); }

template <class T, size_t N> size_t count_of(const T (&)[N]) { return N; }

// The decomposition of c in out[0..LONGEST): c itself if it has none, NONE where there is nothing.
void decompose(uint32_t c, uint32_t out[LONGEST])
{
  uint32_t part[LONGEST], use[LONGEST];
  for (size_t j = 0; j < LONGEST; j++) part[j] = use[j] = 0;
  uint32_t found = 0;
  for (size_t k = 0; k < count_of(UNI_DECOMP); k++) {
    const UniDecomp &e = UNI_DECOMP[k];
    const uint32_t m = mask(eq(e.cp, c));
    const uint32_t *pool = UNI_DECOMP_POOL + e.pos;
    found |= m;
    for (size_t j = 0; j < e.len; j++) {  // e.len is a constant of the table
      part[j] |= pool[j] & m;
      use[j] |= m;
    }
  }
  uint32_t s = c - S_BASE;
  const uint32_t hangul = mask(lt(s, S_COUNT));
  s &= hangul;
  const uint32_t l = div588(s), rest = s - l * (V_COUNT * T_COUNT), v = div28(rest), t = rest - v * T_COUNT;
  const uint32_t has_t = mask(1u ^ eq(t, 0));
  for (size_t j = 0; j < LONGEST; j++) {
    uint32_t x = sel(use[j], part[j], NONE);
    if (j == 0) x = sel(found, x, c);
    const uint32_t syllable = j == 0 ? L_BASE + l : j == 1 ? V_BASE + v : j == 2 ? sel(has_t, T_BASE + t, NONE) : NONE;
    out[j] = sel(hangul, syllable, x);
  }
  wipe(part, sizeof part);
  wipe(use, sizeof use);
}

uint32_t combining_class(uint32_t c)
{
  uint32_t r = 0;
  for (size_t k = 0; k < count_of(UNI_CCC); k++)
    r |= UNI_CCC[k].ccc & mask((1u ^ lt(c, UNI_CCC[k].first)) & (1u ^ lt(UNI_CCC[k].last, c)));
  return r;
}

// All ones if c has the property Default_Ignorable_Code_Point.
uint32_t ignorable(uint32_t c)
{
  uint32_t r = 0;
  for (size_t k = 0; k < count_of(UNI_IGNORABLE); k++)
    r |= mask((1u ^ lt(c, UNI_IGNORABLE[k].first)) & (1u ^ lt(UNI_IGNORABLE[k].last, c)));
  return r;
}

// The code point that a and b compose into, or 0.
uint32_t compose(uint32_t a, uint32_t b)
{
  uint32_t r = 0;
  for (size_t k = 0; k < count_of(UNI_COMPOSE); k++)
    r |= UNI_COMPOSE[k].composed & mask(eq(UNI_COMPOSE[k].first, a) & eq(UNI_COMPOSE[k].second, b));
  uint32_t s = a - S_BASE;
  const uint32_t syllable = lt(s, S_COUNT);
  s &= mask(syllable);
  const uint32_t lvt = mask(syllable & eq(s - div28(s) * T_COUNT, 0) & lt(b - T_BASE - 1, T_COUNT - 1));
  r = sel(lvt, a + (b - T_BASE), r);
  const uint32_t lv = mask(lt(a - L_BASE, L_COUNT) & lt(b - V_BASE, V_COUNT));
  return sel(lv, S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT, r);
}

// All ones if a comes before b.
inline uint32_t before(uint32_t a, uint32_t b) { return mask(lt(a, b)); }
inline uint64_t before(uint64_t a, uint64_t b) { return (uint64_t)0 - (uint64_t)value_barrier((uint32_t)(((~a & b) | (~(a ^ b) & (a - b))) >> 63)); }

// Merge exchange (Knuth, The Art of Computer Programming, volume 3, algorithm 5.2.2M). Which pairs
// are compared depends on n alone, and a pair changes places through a mask. The steps are halved
// with a shift: they depend on n alone, but clang for arm64 makes a division instruction of `/ 2`
// without optimisation, and tools/ct_branches.sh allows none in this file's code for a phrase.
template <class T> void merge_exchange(T *v, size_t n)
{
  if (n < 2) return;
  size_t top = 1;
  while (top < n - top) top *= 2;
  for (size_t p = top; p > 0; p >>= 1) {
    size_t q = top, r = 0, d = p;
    for (;;) {
      for (size_t i = 0; i + d < n; i++) {
        if ((i & p) != r) continue;
        const T a = v[i], b = v[i + d];
        const T t = (a ^ b) & (T)before(b, a);
        v[i] = a ^ t;
        v[i + d] = b ^ t;
      }
      if (q == p) break;
      d = q - p;
      q >>= 1;
      r = p;
    }
  }
}

// UAX #15 on the code points in slot[0..n), of which some may be NONE. The decomposition of slot i
// goes to the cells from stride * i on; the caller sees to it that it is no longer than the cells
// up to the next slot that holds a code point. On return cell holds n * stride + 1 cells in no
// order: the code points of the normal form, each with its place in it, and cells of nothing.
void fold(const uint32_t *slot, size_t n, size_t stride, bool drop_ignorable, Cells &cell)
{
  const size_t m = checked_mul(n, stride);
  if (m >= MAX_CELLS) throw std::bad_alloc();
  cell.assign(m + 1, NO_CELL);

  // Compatibility decomposition.
  uint32_t part[LONGEST];
  for (size_t i = 0; i < n; i++) {
    decompose(slot[i], part);
    for (size_t j = 0; j < LONGEST && stride * i + j < m; j++) {
      const uint32_t have = mask(1u ^ eq(part[j], NONE));
      cell[stride * i + j] = sel64(have, part[j], cell[stride * i + j]);
    }
  }
  wipe(part, sizeof part);

  // Canonical ordering: a stable sort of every run of combining marks by class, as one sort of all
  // cells by the starter they follow, their class and their place.
  const uint32_t drop = drop_ignorable ? ~0u : 0u;
  uint32_t starters = 0;
  for (size_t i = 0; i < m; i++) {
    uint32_t c = (uint32_t)cell[i];
    c = sel(drop & ignorable(c), NONE, c);
    const uint32_t have = mask(1u ^ eq(c, NONE)), cls = combining_class(c);
    starters -= mask(eq(cls, 0)) & have;
    const uint64_t key = (uint64_t)starters << STARTER_SHIFT | (uint64_t)cls << CLASS_SHIFT | (uint64_t)i << PLACE_SHIFT | (c & CP_MASK);
    cell[i] = sel64(have, key, NO_CELL);
  }
  merge_exchange(cell.data(), m);

  // Canonical composition: a mark joins the last starter unless a mark of the same or a higher
  // class, or another starter, stands in between. The starter is kept apart while marks may still
  // join it, and is written when the next one comes, with the place where it stood.
  uint32_t starter = NONE, starter_place = 0, last = 0, begun = 0;
  for (size_t i = 0; i < m; i++) {
    const uint64_t k = cell[i];
    const uint32_t valid = mask(1u ^ (uint32_t)(k >> 63));
    const uint32_t c = (uint32_t)k & CP_MASK, cls = (uint32_t)(k >> CLASS_SHIFT) & 0xFF;
    const uint32_t first = valid & ~begun;
    const uint32_t joined = compose(starter, c);
    const uint32_t join = valid & begun & mask(1u ^ eq(joined, 0)) & (mask(lt(last, cls)) | mask(eq(last, 0)));
    const uint32_t next = valid & begun & ~join & mask(eq(cls, 0));
    const uint32_t keep = valid & begun & ~join & ~next;

    const uint64_t written = (uint64_t)starter_place << PLACE_SHIFT | (starter & CP_MASK);
    const uint64_t kept = (uint64_t)i << PLACE_SHIFT | c;
    cell[i] = sel64(next, written, sel64(keep, kept, NO_CELL));

    starter = sel(join, joined, starter);
    starter = sel(next | first, c, starter);
    starter_place = sel(next | first, (uint32_t)i, starter_place);
    last = sel(first, sel(mask(eq(cls, 0)), 0, 256), last);  // the text begins with a mark: nothing composes with it
    last = sel(next, 0, last);
    last = sel(keep, cls, last);
    begun |= valid;
  }
  cell[m] = sel64(begun, (uint64_t)starter_place << PLACE_SHIFT | (starter & CP_MASK), NO_CELL);
}

// The UTF-8 of c in four cells of one byte each, ordered by `place` and by the byte's number; cells
// of nothing where UTF-8 has fewer bytes, and everywhere if `valid` is not set.
void encode(uint32_t c, uint32_t valid, uint32_t place, uint32_t *cell)
{
  const uint32_t one = mask(lt(c, 0x80)), two = mask(lt(c, 0x800)) & ~one, three = mask(lt(c, 0x10000)) & ~one & ~two;
  const uint32_t four = ~(one | two | three);
  const uint32_t tail = 0x80 | (c & 0x3F), tail2 = 0x80 | ((c >> 6) & 0x3F), tail3 = 0x80 | ((c >> 12) & 0x3F);
  const uint32_t first = sel(one, c, sel(two, 0xC0 | (c >> 6), sel(three, 0xE0 | (c >> 12), 0xF0 | ((c >> 18) & 0x07))));
  const uint32_t at = place * 4 << 8;
  cell[0] = sel(valid, at | (first & 0xFF), NONE);
  cell[1] = sel(valid & ~one, (at + (1u << 8)) | sel(two, tail, sel(three, tail2, tail3)), NONE);
  cell[2] = sel(valid & (three | four), (at + (2u << 8)) | sel(three, tail, tail2), NONE);
  cell[3] = sel(valid & four, (at + (3u << 8)) | tail, NONE);
}

// Sorts the byte cells, so that the bytes stand together in their order, and gives them out as
// bytes: out gets as many as there are cells. Returns how many of them are the text.
uint32_t gather(CodePoints &cell, SecretBuf &out)
{
  merge_exchange(cell.data(), cell.size());
  out.resize(cell.size());
  uint32_t len = 0;
  for (size_t i = 0; i < cell.size(); i++) {
    len -= mask(1u ^ eq(cell[i], NONE));
    out[i] = (uint8_t)cell[i];
  }
  return len;
}

}  // namespace

size_t decode_text(uint8_t *p, size_t n)
{
  if (n >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) {
    for (size_t i = 3; i < n; i++) p[i - 3] = p[i];
    return n - 3;
  }
  bool le = n >= 2 && p[0] == 0xFF && p[1] == 0xFE, be = n >= 2 && p[0] == 0xFE && p[1] == 0xFF;
  if (!le && !be) return n;
  size_t out = 0;
  for (size_t i = 2; i + 1 < n; i += 2) {
    uint8_t hi = le ? p[i + 1] : p[i], lo = le ? p[i] : p[i + 1];
    p[out++] = hi == 0 && lo < 0x80 ? lo : (uint8_t)'?';
  }
  return out;
}

void ct_sort(uint64_t *v, size_t n) { merge_exchange(v, n); }
void ct_sort(uint32_t *v, size_t n) { merge_exchange(v, n); }

void normalize(CodePoints &cp, bool drop_ignorable)
{
  Cells cell;
  fold(cp.data(), cp.size(), LONGEST, drop_ignorable, cell);
  merge_exchange(cell.data(), cell.size());
  uint32_t count = 0;
  for (uint64_t k : cell) count -= mask(1u ^ (uint32_t)(k >> 63));
  cp.resize(count);
  for (size_t i = 0; i < count; i++) cp[i] = (uint32_t)cell[i] & CP_MASK;
}

void phrase_scan(const uint8_t *p, size_t n, SecretBuf &out, PhraseScan &r)
{
  // One trailing CR is no part of the phrase, and what remains must be well-formed UTF-8 (Unicode
  // Standard, table 3-7): shortest form, no surrogates, at most U+10FFFF. A code point stands in the
  // slot of its first byte, so that its decomposition has the cells of all its bytes.
  CodePoints slot(n, NONE);
  const uint32_t cr = n ? mask(eq(p[n - 1], '\r')) : 0;
  uint32_t more = 0, bad = 0, control = 0;
  for (size_t i = 0; i < n; i++) {
    const uint32_t live = i == n - 1 ? ~cr : ~0u;
    const uint32_t b0 = p[i], b1 = i + 1 < n ? p[i + 1] : 0, b2 = i + 2 < n ? p[i + 2] : 0, b3 = i + 3 < n ? p[i + 3] : 0;
    const uint32_t inside = 1u ^ eq(more, 0), continuation = eq(b0 & 0xC0, 0x80);
    const uint32_t one = lt(b0, 0x80), two = (1u ^ lt(b0, 0xC2)) & lt(b0, 0xE0), three = eq(b0 & 0xF0, 0xE0);
    const uint32_t four = (1u ^ lt(b0, 0xF0)) & lt(b0, 0xF5), lead = one | two | three | four;
    const uint32_t c2 = (b0 & 0x1F) << 6 | (b1 & 0x3F);
    const uint32_t c3 = (b0 & 0x0F) << 12 | (b1 & 0x3F) << 6 | (b2 & 0x3F);
    const uint32_t c4 = (b0 & 0x07) << 18 | (b1 & 0x3F) << 12 | (b2 & 0x3F) << 6 | (b3 & 0x3F);
    const uint32_t c = sel(mask(one), b0, sel(mask(two), c2, sel(mask(three), c3, c4)));
    const uint32_t range = (three & (lt(c3, 0x800) | ((1u ^ lt(c3, 0xD800)) & lt(c3, 0xE000)))) | (four & (lt(c4, 0x10000) | lt(0x10FFFF, c4)));
    const uint32_t wrong = (inside & (1u ^ continuation)) | ((1u ^ inside) & ((1u ^ lead) | range));
    const uint32_t start = mask((1u ^ inside) & lead) & live;
    bad |= mask(wrong) & live;
    slot[i] = sel(start, c, NONE);
    control |= start & mask(lt(c, 0x20) | ((1u ^ lt(c, 0x7F)) & lt(c, 0xA0)));
    more = sel(live, sel(mask(inside), more - 1, two + three * 2 + four * 3), more);
  }
  bad |= mask(1u ^ eq(more, 0));

  // NFKC without the invisible characters.
  Cells cell;
  fold(slot.data(), n, BYTE_STRIDE, true, cell);

  // UTF-8 again: four cells for every code point, which the sort brings together.
  CodePoints byte(checked_mul(cell.size(), 4));
  for (size_t i = 0; i < cell.size(); i++) {
    const uint64_t k = cell[i];
    encode((uint32_t)k & CP_MASK, mask(1u ^ (uint32_t)(k >> 63)), (uint32_t)(k >> PLACE_SHIFT) & (uint32_t)(MAX_CELLS - 1), &byte[4 * i]);
  }
  gather(byte, out);

  // Trailing spaces go, and what is left is counted in bytes and in code points.
  uint32_t trailing = ~0u, len = 0, points = 0;
  for (size_t i = byte.size(); i-- > 0;) {
    const uint32_t none = mask(eq(byte[i], NONE)), space = mask(eq(byte[i] & 0xFF, ' ')) & ~none;
    const uint32_t have = ~none & ~(trailing & space);
    trailing &= none | space;
    len -= have;
    points -= have & mask(1u ^ eq(byte[i] & 0xC0, 0x80));
  }
  r.not_utf8 = bad & 1u;
  r.control = control & 1u;
  r.too_short = lt(points, PHRASE_MIN);
  r.too_long = lt(PHRASE_MAX, points);
  r.line_too_long = n > PHRASE_LINE_MAX ? ~cr & 1u : 0;
  r.len = len;
}

PhraseFault canonical_phrase(SecretBuf &s)
{
  if (s.size() > PHRASE_LINE_MAX + 1) return PHRASE_LONG;  // also with a CR at its end
  SecretBuf out;
  PhraseScan r;
  phrase_scan(s.data(), s.size(), out, r);
  // From here on the program branches on the phrase: on whether it can be used, and on the length
  // of its canonical form, which is the length of what Argon2 is given.
  if (r.line_too_long) return PHRASE_LONG;
  if (r.not_utf8) return PHRASE_NOT_UTF8;
  if (r.control) return PHRASE_CONTROL;
  if (r.too_long) return PHRASE_LONG;
  // The phrase gets a buffer of its own size: the one of the reader and the one of the scan, which
  // are larger and locked, are released (and wiped) here and not when the keys have been derived.
  SecretBuf form(out.begin(), out.begin() + (ptrdiff_t)r.len);
  s.swap(form);
  return r.too_short ? PHRASE_SHORT : PHRASE_OK;
}

size_t utf16_to_utf8(const uint16_t *w, size_t n, SecretBuf &out)
{
  if (n >= MAX_CELLS) throw std::bad_alloc();
  CodePoints byte(checked_mul(n, 4));
  uint32_t taken = 0;  // this unit is the second half of a pair
  for (size_t i = 0; i < n; i++) {
    const uint32_t u = w[i], after = i + 1 < n ? w[i + 1] : 0;
    const uint32_t pair = mask(eq(u & 0xFC00, 0xD800) & eq(after & 0xFC00, 0xDC00)) & ~taken;
    const uint32_t c = sel(pair, 0x10000 + ((u & 0x3FF) << 10) + (after & 0x3FF), u);
    encode(c, ~taken, (uint32_t)i, &byte[4 * i]);
    taken = pair;
  }
  return gather(byte, out);
}
