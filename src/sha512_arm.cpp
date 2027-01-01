// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The compression of SHA-512 with the SHA-512 instructions of arm64 (SHA512H, SHA512H2, SHA512SU0 and
// SHA512SU1, ARMv8.2), for sha512_compress (sha512.h) only; call it only on a CPU of which cpu_has_sha512()
// (platform.h) says that it has them. The build compiles this file, and no other, with the compiler flag for
// them. It includes no header of the program with inline functions, so that no function compiled here with
// that flag can be taken by the linker for a call from elsewhere.

#include "sha512_simd.h"

// common.h, declared here for the reason above.
void wipe(void *p, size_t n);

#if (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN)

#include <arm_neon.h>

namespace {

// Two rounds, with w two words of the message schedule and k their constants. The state is a b, c d, e f and
// g h, a register for each pair, the first of the two in the low half. The new a b comes out in gh and the
// new e f in cd, so the next two rounds take the registers one place further on.
inline void sha512_rounds2(uint64x2_t ab, uint64x2_t &cd, uint64x2_t ef, uint64x2_t &gh, uint64x2_t w, const uint64_t *k)
{
  const uint64x2_t wk = vaddq_u64(w, vld1q_u64(k));
  const uint64x2_t sum = vaddq_u64(vextq_u64(wk, wk, 1), gh);
  const uint64x2_t t = vsha512hq_u64(sum, vextq_u64(ef, gh, 1), vextq_u64(cd, ef, 1));
  gh = vsha512h2q_u64(t, cd, ab);
  cd = vaddq_u64(cd, t);
}

}  // namespace

void sha512_compress_arm(uint64_t h[8], const uint8_t *p, size_t blocks, const uint64_t k[80])
{
  uint64x2_t ab = vld1q_u64(h), cd = vld1q_u64(h + 2), ef = vld1q_u64(h + 4), gh = vld1q_u64(h + 6);
  uint64x2_t w[8];
  for (; blocks > 0; blocks--, p += 128) {
    const uint64x2_t ab0 = ab, cd0 = cd, ef0 = ef, gh0 = gh;
    // The words of a block are big-endian (FIPS 180-4, section 3.1).
    for (int i = 0; i < 8; i++) w[i] = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 16 * i)));
    for (int t = 0; t < 80; t += 16) {
      if (t > 0) {  // words t to t + 15 of the schedule, from the sixteen before them
        for (int i = 0; i < 8; i++)
          w[i] = vsha512su1q_u64(vsha512su0q_u64(w[i], w[(i + 1) & 7]), w[(i + 7) & 7], vextq_u64(w[(i + 4) & 7], w[(i + 5) & 7], 1));
      }
      for (int i = 0; i < 8; i += 4) {
        const uint64_t *q = k + t + 2 * i;
        sha512_rounds2(ab, cd, ef, gh, w[i], q);
        sha512_rounds2(gh, ab, cd, ef, w[i + 1], q + 2);
        sha512_rounds2(ef, gh, ab, cd, w[i + 2], q + 4);
        sha512_rounds2(cd, ef, gh, ab, w[i + 3], q + 6);
      }
    }
    ab = vaddq_u64(ab, ab0);
    cd = vaddq_u64(cd, cd0);
    ef = vaddq_u64(ef, ef0);
    gh = vaddq_u64(gh, gh0);
  }
  vst1q_u64(h, ab);
  vst1q_u64(h + 2, cd);
  vst1q_u64(h + 4, ef);
  vst1q_u64(h + 6, gh);
  wipe(w, sizeof w);  // the first block of an HMAC is the key pad
}

#endif
