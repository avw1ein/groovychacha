// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"
#include "sha512.h"

// The cipher: blocks of 512 bits, and block j is XORed with three whole ChaCha20 keystream blocks (RFC 8439), one
// of each stream, with the three keys of its segment, the nonce of the stream and the counter j mod 2^32. Block j
// lies in segment s = floor(j / 2^n), with n from the file, 0 to N_MAX. Keys A and B of a segment are the two
// halves of one HMAC-SHA-512 output under the tweak key, and key C is half of another, which serves two segments.
// The tweak key depends on every key bit, on the salt, on n and on the three nonces (keys.h), so every segment of
// every file has three ChaCha20 keys of its own, and the XOR of the three keystream blocks stays secret as long as
// one of them does. Within a segment each stream is ChaCha20 under one key at counters that follow each other;
// 2^n divides 2^32, so no segment crosses the wrap of the counter. Encryption and decryption are the same
// operation.
class GroovyChaChaCipher {
public:
  // nonces: the STREAMS nonces of the header, one after the other, for streams A, B and C; n at most N_MAX.
  GroovyChaChaCipher(const uint8_t tweakkey[64], const uint8_t *nonces, const uint8_t salt[SALT_LEN], unsigned n);
  ~GroovyChaChaCipher();

  // Keys A and B of segment s: HMAC-SHA-512 under the tweak key of "GroovyChaCha 1.4.0 segment AB", the salt and
  // s as 8 bytes, most significant first, 69 bytes in all. Key A is the first 32 bytes of the output, key B the
  // last 32.
  void keys_ab(uint64_t s, uint8_t out[64]) const;
  // U_k: HMAC-SHA-512 under the tweak key of "GroovyChaCha 1.4.0 segment C", the salt and k as 8 bytes, most
  // significant first, 68 bytes in all. Key C of segment 2k is the first 32 bytes of U_k, of segment 2k + 1 the
  // last 32. Each message is one SHA-512 block with its padding.
  void keys_c(uint64_t k, uint8_t out[64]) const;

  // In place; n must be a multiple of 64. The first block at p is block number first of the file.
  void crypt(uint8_t *p, size_t n, uint64_t first = 0) const;

private:
  Hmac512 tweakmac_;  // keyed once; pad states are reused for every segment
  uint8_t nonce_[STREAMS][NONCE_LEN];
  uint8_t head_ab_[29 + SALT_LEN];  // the message of keys A and B without s: the name, " segment AB", the salt
  uint8_t head_c_[28 + SALT_LEN];   // the message of key C without k: the name, " segment C", the salt
  unsigned n_;  // a segment holds 2^n_ blocks
};

// In place, for blocks of 64 bytes. Random fill plus a masked length byte, always at least one byte of padding;
// unpad64 wipes the bytes it removes.
void pad64(Buf &b, uint8_t lenmask);
void unpad64(Buf &b, uint8_t lenmask);
