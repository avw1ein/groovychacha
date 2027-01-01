// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The compression of SHA-512 with the SHA-512 instructions of x86-64 (VSHA512RNDS2, VSHA512MSG1 and
// VSHA512MSG2), for sha512_compress (sha512.h) only; call it only on a CPU of which cpu_has_sha512()
// (platform.h) says that it has them. The build compiles this file, and no other, with the compiler flags
// for them. It includes no header of the program with inline functions, so that no function compiled here
// with these flags can be taken by the linker for a call from elsewhere.

#include "sha512_simd.h"

// common.h, declared here for the reason above.
void wipe(void *p, size_t n);

#if defined(__x86_64__) || defined(_M_X64)

#include <immintrin.h>

namespace {

// Four rounds, with w the four words of the message schedule and k their constants.
inline void sha512_rounds4(__m256i &abef, __m256i &cdgh, __m256i w, const uint64_t *k)
{
  const __m256i wk = _mm256_add_epi64(w, _mm256_loadu_si256((const __m256i *)k));
  cdgh = _mm256_sha512rnds2_epi64(cdgh, abef, _mm256_castsi256_si128(wk));
  abef = _mm256_sha512rnds2_epi64(abef, cdgh, _mm256_extracti128_si256(wk, 1));
}

// Words t to t + 3 of the schedule, from the sixteen before them: a has t - 16 to t - 13, d has t - 4 to t - 1.
inline __m256i sha512_schedule4(__m256i a, __m256i b, __m256i c, __m256i d)
{
  const __m256i w7 = _mm256_permute4x64_epi64(_mm256_blend_epi32(c, d, 0x03), 0x39);  // t - 7 to t - 4
  a = _mm256_sha512msg1_epi64(a, _mm256_castsi256_si128(b));
  return _mm256_sha512msg2_epi64(_mm256_add_epi64(a, w7), d);
}

}  // namespace

void sha512_compress_x86(uint64_t h[8], const uint8_t *p, size_t blocks, const uint64_t k[80])
{
  // The words of a block are big-endian (FIPS 180-4, section 3.1).
  const __m256i swap = _mm256_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8,
                                        7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
  // The instructions take the state as two registers, from the low word up: f e b a and h g d c.
  const __m256i dcba = _mm256_permute4x64_epi64(_mm256_loadu_si256((const __m256i *)h), 0x1B);
  const __m256i hgfe = _mm256_permute4x64_epi64(_mm256_loadu_si256((const __m256i *)(h + 4)), 0x1B);
  __m256i abef = _mm256_permute2x128_si256(hgfe, dcba, 0x31);
  __m256i cdgh = _mm256_permute2x128_si256(hgfe, dcba, 0x20);
  __m256i w[4];
  for (; blocks > 0; blocks--, p += 128) {
    const __m256i abef0 = abef, cdgh0 = cdgh;
    for (int i = 0; i < 4; i++) {
      w[i] = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 32 * i)), swap);
      sha512_rounds4(abef, cdgh, w[i], k + 4 * i);
    }
    for (int t = 16; t < 80; t += 16) {
      w[0] = sha512_schedule4(w[0], w[1], w[2], w[3]); sha512_rounds4(abef, cdgh, w[0], k + t);
      w[1] = sha512_schedule4(w[1], w[2], w[3], w[0]); sha512_rounds4(abef, cdgh, w[1], k + t + 4);
      w[2] = sha512_schedule4(w[2], w[3], w[0], w[1]); sha512_rounds4(abef, cdgh, w[2], k + t + 8);
      w[3] = sha512_schedule4(w[3], w[0], w[1], w[2]); sha512_rounds4(abef, cdgh, w[3], k + t + 12);
    }
    abef = _mm256_add_epi64(abef, abef0);
    cdgh = _mm256_add_epi64(cdgh, cdgh0);
  }
  _mm256_storeu_si256((__m256i *)h, _mm256_permute4x64_epi64(_mm256_permute2x128_si256(cdgh, abef, 0x31), 0x1B));
  _mm256_storeu_si256((__m256i *)(h + 4), _mm256_permute4x64_epi64(_mm256_permute2x128_si256(cdgh, abef, 0x20), 0x1B));
  wipe(w, sizeof w);  // the first block of an HMAC is the key pad
}

#endif
