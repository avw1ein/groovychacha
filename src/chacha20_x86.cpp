// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// ChaCha20 with AVX2, for x86-64 (chacha20_simd.h): 8 blocks at once, one in each 32-bit lane of the
// 256-bit registers, each with its own key and counter. The build compiles this file, and no other, with
// the compiler flag for AVX2. It includes no header of the program with inline functions, so that no
// function compiled here with AVX2 can be taken by the linker for a call from elsewhere.

#include "chacha20_simd.h"

#include <cstddef>
#include <cstring>

// common.h, declared here for the reason above.
void wipe(void *p, size_t n);

#if defined(__x86_64__) || defined(_M_X64)

#include <immintrin.h>

namespace {

inline __m256i rotl16(__m256i v)
{
  return _mm256_shuffle_epi8(v, _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
                                                 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13));
}

inline __m256i rotl8(__m256i v)
{
  return _mm256_shuffle_epi8(v, _mm256_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
                                                 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14));
}

inline __m256i rotl12(__m256i v) { return _mm256_or_si256(_mm256_slli_epi32(v, 12), _mm256_srli_epi32(v, 20)); }
inline __m256i rotl7(__m256i v) { return _mm256_or_si256(_mm256_slli_epi32(v, 7), _mm256_srli_epi32(v, 25)); }

inline void quarter_round(__m256i &a, __m256i &b, __m256i &c, __m256i &d)
{
  a = _mm256_add_epi32(a, b); d = rotl16(_mm256_xor_si256(d, a));
  c = _mm256_add_epi32(c, d); b = rotl12(_mm256_xor_si256(b, c));
  a = _mm256_add_epi32(a, b); d = rotl8(_mm256_xor_si256(d, a));
  c = _mm256_add_epi32(c, d); b = rotl7(_mm256_xor_si256(b, c));
}

}  // namespace

void chacha20_avx2(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out)
{
  enum { L = CHACHA20_AVX2_BLOCKS };
  static const uint32_t SIGMA[4] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
  // w[i][k] is word i of the state of block k; x86-64 is little-endian, as the words of RFC 8439 are.
  uint32_t w[16][L];
  for (int k = 0; k < L; k++) {
    for (int i = 0; i < 4; i++) w[i][k] = SIGMA[i];
    for (int i = 0; i < 8; i++) memcpy(&w[4 + i][k], keys + 32 * k + 4 * i, 4);
    w[12][k] = counter + (uint32_t)k;
    for (int i = 0; i < 3; i++) memcpy(&w[13 + i][k], nonce + 4 * i, 4);
  }
  __m256i s[16], x[16];
  for (int i = 0; i < 16; i++) x[i] = s[i] = _mm256_loadu_si256((const __m256i *)w[i]);
  for (int r = 0; r < 10; r++) {
    quarter_round(x[0], x[4], x[8], x[12]);
    quarter_round(x[1], x[5], x[9], x[13]);
    quarter_round(x[2], x[6], x[10], x[14]);
    quarter_round(x[3], x[7], x[11], x[15]);
    quarter_round(x[0], x[5], x[10], x[15]);
    quarter_round(x[1], x[6], x[11], x[12]);
    quarter_round(x[2], x[7], x[8], x[13]);
    quarter_round(x[3], x[4], x[9], x[14]);
  }
  for (int i = 0; i < 16; i++) _mm256_storeu_si256((__m256i *)w[i], _mm256_add_epi32(x[i], s[i]));
  for (int k = 0; k < L; k++)
    for (int i = 0; i < 16; i++) memcpy(out + 64 * k + 4 * i, &w[i][k], 4);
  // The keys in the state, the round states and the keystream.
  wipe(w, sizeof w);
  wipe(s, sizeof s);
  wipe(x, sizeof x);
}

#endif
