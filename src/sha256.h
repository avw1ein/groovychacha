// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include <cstddef>
#include <cstdint>

// SHA-256 of FIPS 180-4.
struct Sha256 {
  uint32_t h[8] = { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u };
  uint8_t buf[64];
  uint64_t total = 0;
  size_t fill = 0;

  void update(const uint8_t *p, size_t n);
  void final(uint8_t out[32]);
  ~Sha256();

private:
  void block(const uint8_t *p);
};

// HMAC-SHA-256 of RFC 2104 (FIPS 198-1).
struct Hmac256 {
  Sha256 inner, outer;

  Hmac256(const uint8_t *key, size_t klen);
  void mac(const uint8_t *msg, size_t n, uint8_t out[32]) const;
};
