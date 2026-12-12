// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"

// Text that the program reads comes from other systems and other editors. This unit makes it the
// same bytes wherever it was made: the key file and the e-mail text by undoing their encoding, the
// phrase by a canonical form that is part of the file format.

// Key file and e-mail text only, never data: removes a UTF-8 byte order mark, and turns UTF-16
// with a byte order mark into bytes (a code unit above 0x7F becomes '?'). Works in place on the
// n bytes at p and returns the new length.
size_t decode_text(uint8_t *p, size_t n);

enum PhraseFault { PHRASE_OK, PHRASE_NOT_UTF8, PHRASE_CONTROL, PHRASE_SHORT, PHRASE_LONG };

// Brings one line of input into the canonical form of the file format, in place:
//   1. one trailing CR is removed;
//   2. it must be well-formed UTF-8;
//   3. it must hold no control character (U+0000-001F, U+007F-009F);
//   4. NFKC without invisible characters: compatibility decomposition, removal of the
//      default-ignorable code points, canonical ordering, composition;
//   5. trailing spaces are removed;
//   6. at least PHRASE_MIN and at most PHRASE_MAX characters (code points) must be left.
// What two systems deliver for the same typed phrase then gives the same bytes, and so the same
// keys. Anything but PHRASE_OK means that the phrase cannot be used; s is then unspecified. A line
// of more than PHRASE_LINE_MAX bytes, a CR at its end not counted, is refused as too long without
// being looked at.
//
// Constant time: no branch, no memory address and no division depends on the characters of the
// phrase. Time and memory follow from the number of bytes of the line; that number, the number of
// bytes of the canonical form and the fault are what an observer of either can learn.
PhraseFault canonical_phrase(SecretBuf &s);

// The parts of canonical_phrase, for the tests.

// Steps 1 to 6 on the n bytes at p, without a branch on what they find: out gets 24 n + 4 bytes of
// which the first r.len are the canonical form, and each fault is 1 or 0. test/ct_valgrind.cpp runs
// this with a secret phrase; canonical_phrase is this and the branches on r. n is at most
// PHRASE_LINE_MAX + 1.
struct PhraseScan { uint32_t not_utf8, control, too_short, too_long, line_too_long; size_t len; };
void phrase_scan(const uint8_t *p, size_t n, SecretBuf &out, PhraseScan &r);

// Step 4 on its own, on at most 7281 code points. With drop_ignorable false this is plain NFKC.
typedef std::vector<uint32_t, LockedAllocator<uint32_t>> CodePoints;
void normalize(CodePoints &cp, bool drop_ignorable);

// The sort of steps 4 and 5: which elements are compared depends on n alone.
void ct_sort(uint64_t *v, size_t n);
void ct_sort(uint32_t *v, size_t n);

// The UTF-8 of the n UTF-16 code units at w, as a Windows console delivers a line; an unpaired
// surrogate becomes the three bytes of its number, which canonical_phrase refuses. In constant time
// as canonical_phrase is: out gets 4 n bytes, and the return value says how many of them are the
// text, which is the length of the line and what the caller cuts out to.
size_t utf16_to_utf8(const uint16_t *w, size_t n, SecretBuf &out);
