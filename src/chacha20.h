// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include <cstddef>
#include <cstdint>

// ChaCha20 (RFC 8439: a 256-bit key, a 32-bit block counter, a 96-bit nonce, 20 rounds). Only additions,
// XORs and rotations by fixed amounts: no memory access or branch depends on key or data.
//
// The block function runs on many blocks at once, each with a key of its own: block k of a call has the
// key at keys + 32k, the counter (counter + k) mod 2^32 and the nonce, and its 64 bytes of keystream go
// to out + 64k. Two implementations give the same bytes: portable code, one block at a time, and vector
// code, where the build has it (the CMake option GROOVYCHACHA_SIMD) and the CPU can run it: AVX2 on
// x86-64, 8 blocks at once, and NEON on arm64, 4 blocks at once.
void chacha20_blocks(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out, size_t n);
// The same with the choice made by the caller: vector false is the portable code on every CPU, true is
// only for a CPU of which chacha20_vector_available() says that it can run the vector code. For tests.
void chacha20_blocks(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out, size_t n, bool vector);

// True if this build has the vector code and the CPU can run it.
bool chacha20_vector_available();

// The quarter round of RFC 8439 section 2.1. Public for the test of section 2.1.1.
inline void chacha20_quarter_round(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d)
{
  a += b; d ^= a; d = (d << 16) | (d >> 16);
  c += d; b ^= c; b = (b << 12) | (b >> 20);
  a += b; d ^= a; d = (d << 8) | (d >> 24);
  c += d; b ^= c; b = (b << 7) | (b >> 25);
}
