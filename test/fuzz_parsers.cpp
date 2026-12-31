// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// libFuzzer entry for the code that reads what others made: the e-mail text, the container, the phrase
// (TESTING.md section 1). The first byte b chooses the case, b % 5, and the format, b / 5 % 4: the one the
// cases that write write, and the one whose number of keys the cases that read are given; in format 1.4.0
// the seal takes n = b / 20, 0 to 12. The program writes format 1.4.0 alone, and the other formats are
// sealed as the tests seal them (test/seal_frozen.cpp).
// AddressSanitizer and UndefinedBehaviorSanitizer watch every run, and a round trip that gives other
// data is a trap.
//
// Built with GROOVYCHACHA_FUZZ_CONTROL it reads one byte past the data when that starts with a b: the
// fuzzer must find that, or its silence on the real build means nothing.

#include <cstring>
#include <new>

#include "armor.h"
#include "container.h"
#include "keys.h"
#include "seal_frozen.h"
#include "text.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
  if (n < 1) return 0;
  const uint8_t sel = d[0];
  d++;
  n--;
#ifdef GROOVYCHACHA_FUZZ_CONTROL
  if (n >= 1 && d[0] == 'b') {
    Buf in(d, d + n);
    const volatile uint8_t *p = in.data();
    (void)p[n];
  }
#endif
  static const Format formats[] = { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 };
  const Format format = formats[sel / 5 % 4];
  const unsigned level = sel / 20;
  const int keys = format_info(format).keys;
  try {
    switch (sel % 5) {
      case 0: {
        Buf in(d, d + n);
        Format tagged;
        Buf o = low2high(in, "x", &tagged);
        KeyInput k;
        k.nkeys = keys;
        unseal(o, k, &tagged);
        break;
      }
      case 1: {
        Buf in(d, d + n);
        KeyInput k;
        k.nkeys = keys;
        unseal(in, k);
        break;
      }
      case 2: {
        SecretBuf s(d, d + n);
        canonical_phrase(s);
        break;
      }
      case 3: {
        Buf in(d, d + n);
        Buf a = high2low(in, format);
        Format tagged;
        Buf b = low2high(a, "x", &tagged);
        if (b != in || tagged != format) __builtin_trap();
        break;
      }
      case 4: {
        Buf in(d, d + n), c(in);
        KeyInput k;
        k.nkeys = keys;
        memset(k.key, 7, sizeof k.key);
        seal_format(c, k, format, KEYFILE_KDF, level);
        unseal(c, k);
        if (c != in) __builtin_trap();
        break;
      }
    }
  } catch (const ExitError &) {
  } catch (const std::bad_alloc &) {
  }
  return 0;
}
