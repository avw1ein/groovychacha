// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include <cstddef>
#include <cstdint>

// The compression function of SHA-512 on blocks of 128 bytes, one after the other, into the state h. Two
// implementations give the same state: portable code for every CPU, and code with the SHA-512 instructions
// of x86-64 or arm64, where the build has it (the CMake option GROOVYCHACHA_SHA512) and the CPU can run it.
void sha512_compress(uint64_t h[8], const uint8_t *p, size_t blocks);
// The same with the choice made by the caller: instructions false is the portable code on every CPU, true
// is only for a CPU of which sha512_instructions_available() says that it can run them. For tests.
void sha512_compress(uint64_t h[8], const uint8_t *p, size_t blocks, bool instructions);

// True if this build has the code with the SHA-512 instructions and the CPU can run it.
bool sha512_instructions_available();

// SHA-512 of FIPS 180-4.
struct Sha512 {
  uint64_t h[8] = { 0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
                    0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull };
  uint8_t buf[128];
  uint64_t total = 0;
  size_t fill = 0;

  void update(const uint8_t *p, size_t n);
  void final(uint8_t out[64]);
  ~Sha512();
};

// HMAC-SHA-512 of RFC 2104 (FIPS 198-1).
struct Hmac512 {
  Sha512 inner, outer;

  Hmac512(const uint8_t *key, size_t klen);
  void mac(const uint8_t *msg, size_t n, uint8_t out[64]) const;
};
