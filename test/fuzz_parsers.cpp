// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// libFuzzer entry for the code that reads what others made: the e-mail text, the container, the phrase
// (TESTING.md section 1). The first byte b chooses the case, b % 5, and the seal takes n = b / 5 % 17, 0 to 16.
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
  const unsigned level = sel / 5 % (N_MAX + 1);
  try {
    switch (sel % 5) {
      case 0: {
        Buf in(d, d + n);
        Buf o = low2high(in, "x");
        KeyInput k;
        unseal(o, k);
        break;
      }
      case 1: {
        Buf in(d, d + n);
        KeyInput k;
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
        Buf a = high2low(in);
        Buf b = low2high(a, "x");
        if (b != in) __builtin_trap();
        break;
      }
      case 4: {
        Buf in(d, d + n), c(in);
        KeyInput k;
        memset(k.key, 7, sizeof k.key);
        seal(c, k, level, KEYFILE_KDF);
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
