// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "text.h"

// The oracle of the tests for src/text.cpp: see text_reference.cpp.
namespace reference {

// The canonical form of a phrase without the limit on its length: PHRASE_LONG is never returned.
PhraseFault canonical_phrase(SecretBuf &s);
// NFKC, with drop_ignorable without the default-ignorable code points.
void normalize(CodePoints &cp, bool drop_ignorable);
// The UTF-8 of n UTF-16 code units; an unpaired surrogate becomes the three bytes of its number.
void utf16_to_utf8(const uint16_t *w, size_t n, SecretBuf &s);

}  // namespace reference
