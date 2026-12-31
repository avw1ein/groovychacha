// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "chacha20.h"

#include "chacha20_simd.h"
#include "common.h"
#include "platform.h"

// The vector code exists for these two architectures, in a build that asks for it.
#if defined(GROOVYCHACHA_SIMD) && (defined(__x86_64__) || defined(_M_X64))
#define CHACHA20_AVX2 1
#elif defined(GROOVYCHACHA_SIMD) && (defined(__aarch64__) || defined(_M_ARM64))
#define CHACHA20_NEON 1
#endif

namespace {

// Words are little-endian (RFC 8439 section 2.3), whatever the byte order of the machine.
inline uint32_t load32(const uint8_t *p)
{
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

inline void store32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

// RFC 8439 section 2.3: the state of constants, key, counter and nonce, ten double rounds (a column round
// and a diagonal round each), then the state added to the result word by word.
void block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
  uint32_t s[16], x[16];
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (int i = 0; i < 8; i++) s[4 + i] = load32(key + 4 * i);
  s[12] = counter;
  for (int i = 0; i < 3; i++) s[13 + i] = load32(nonce + 4 * i);
  for (int i = 0; i < 16; i++) x[i] = s[i];
  for (int r = 0; r < 10; r++) {
    chacha20_quarter_round(x[0], x[4], x[8], x[12]);
    chacha20_quarter_round(x[1], x[5], x[9], x[13]);
    chacha20_quarter_round(x[2], x[6], x[10], x[14]);
    chacha20_quarter_round(x[3], x[7], x[11], x[15]);
    chacha20_quarter_round(x[0], x[5], x[10], x[15]);
    chacha20_quarter_round(x[1], x[6], x[11], x[12]);
    chacha20_quarter_round(x[2], x[7], x[8], x[13]);
    chacha20_quarter_round(x[3], x[4], x[9], x[14]);
  }
  for (int i = 0; i < 16; i++) store32(out + 4 * i, x[i] + s[i]);
  // The key in the state, and the round states on the way through.
  wipe(s, sizeof s);
  wipe(x, sizeof x);
}

}  // namespace

// The CPU is asked once, on the first call: CPUID and XGETBV cost more than a batch of blocks.
bool chacha20_vector_available()
{
#if defined(CHACHA20_AVX2)
  static const bool avx2 = cpu_has_avx2();
  return avx2;
#elif defined(CHACHA20_NEON)
  return true;
#else
  return false;
#endif
}

void chacha20_blocks(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out, size_t n)
{
  chacha20_blocks(keys, counter, nonce, out, n, chacha20_vector_available());
}

void chacha20_blocks(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out, size_t n, bool vector)
{
  size_t k = 0;
#if defined(CHACHA20_AVX2)
  if (vector)
    for (; n - k >= CHACHA20_AVX2_BLOCKS; k += CHACHA20_AVX2_BLOCKS)
      chacha20_avx2(keys + 32 * k, counter + (uint32_t)k, nonce, out + 64 * k);
#elif defined(CHACHA20_NEON)
  if (vector)
    for (; n - k >= CHACHA20_NEON_BLOCKS; k += CHACHA20_NEON_BLOCKS)
      chacha20_neon(keys + 32 * k, counter + (uint32_t)k, nonce, out + 64 * k);
#else
  (void)vector;
#endif
  for (; k < n; k++) block(keys + 32 * k, counter + (uint32_t)k, nonce, out + 64 * k);
}
