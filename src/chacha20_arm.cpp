// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// ChaCha20 with NEON, for arm64 (chacha20_simd.h): 4 blocks at once, one in each 32-bit lane of the
// 128-bit registers, each with its own key and counter. NEON is part of every arm64 CPU, so this file
// needs no compiler flag of its own.

#include "chacha20_simd.h"

#include <cstddef>
#include <cstring>

// common.h; declared here so that this file, like chacha20_x86.cpp, includes no inline function.
void wipe(void *p, size_t n);

#if (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN)

#include <arm_neon.h>

namespace {

inline uint32x4_t rotl16(uint32x4_t v) { return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v))); }
inline uint32x4_t rotl12(uint32x4_t v) { return vorrq_u32(vshlq_n_u32(v, 12), vshrq_n_u32(v, 20)); }
inline uint32x4_t rotl8(uint32x4_t v) { return vorrq_u32(vshlq_n_u32(v, 8), vshrq_n_u32(v, 24)); }
inline uint32x4_t rotl7(uint32x4_t v) { return vorrq_u32(vshlq_n_u32(v, 7), vshrq_n_u32(v, 25)); }

inline void quarter_round(uint32x4_t &a, uint32x4_t &b, uint32x4_t &c, uint32x4_t &d)
{
  a = vaddq_u32(a, b); d = rotl16(veorq_u32(d, a));
  c = vaddq_u32(c, d); b = rotl12(veorq_u32(b, c));
  a = vaddq_u32(a, b); d = rotl8(veorq_u32(d, a));
  c = vaddq_u32(c, d); b = rotl7(veorq_u32(b, c));
}

}  // namespace

void chacha20_neon(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out)
{
  enum { L = CHACHA20_NEON_BLOCKS };
  static const uint32_t SIGMA[4] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
  // w[i][k] is word i of the state of block k; arm64 runs little-endian, as the words of RFC 8439 are.
  uint32_t w[16][L];
  for (int k = 0; k < L; k++) {
    for (int i = 0; i < 4; i++) w[i][k] = SIGMA[i];
    for (int i = 0; i < 8; i++) memcpy(&w[4 + i][k], keys + 32 * k + 4 * i, 4);
    w[12][k] = counter + (uint32_t)k;
    for (int i = 0; i < 3; i++) memcpy(&w[13 + i][k], nonce + 4 * i, 4);
  }
  uint32x4_t s[16], x[16];
  for (int i = 0; i < 16; i++) x[i] = s[i] = vld1q_u32(w[i]);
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
  for (int i = 0; i < 16; i++) vst1q_u32(w[i], vaddq_u32(x[i], s[i]));
  for (int k = 0; k < L; k++)
    for (int i = 0; i < 16; i++) memcpy(out + 64 * k + 4 * i, &w[i][k], 4);
  // The keys in the state, the round states and the keystream.
  wipe(w, sizeof w);
  wipe(s, sizeof s);
  wipe(x, sizeof x);
}

#endif
