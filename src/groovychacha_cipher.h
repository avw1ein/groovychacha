// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"
#include "sha256.h"
#include "sha512.h"

// The cipher of formats 1.0.0 and 1.2.0: blocks of 256 bits, and block i is XORed with the first 32 bytes of the
// ChaCha20 keystream block (RFC 8439) with the key T_i, the nonce of the file and the counter i mod 2^32.
// The tweak T_i is HMAC-SHA-256 under the tweak key, which depends on every key bit and on the salt
// (keys.h), so every block of every file is encrypted by its own instance of the cipher. Encryption and
// decryption are the same operation. The formats differ in the message of a tweak only.
class GroovyChaChaCipher {
public:
  GroovyChaChaCipher(const uint8_t tweakkey[32], const uint8_t nonce[NONCE_LEN], Format format, const uint8_t salt[SALT_LEN]);
  ~GroovyChaChaCipher();

  // The tweak of block i: HMAC-SHA-256 under the tweak key of a message that ends in i as 8 bytes, most
  // significant first; the whole output, which is the ChaCha20 key of the block. The message is
  // "GroovyChaCha 1.0.0 block" | i in format 1.0.0, 32 bytes, and "GroovyChaCha 1.2.0 block" | salt | i
  // in format 1.2.0, 48 bytes: with the salt in it, the tweak keys of two files never get the same
  // message (ANALYSIS.md section 3.2). Either message is one SHA-256 block with its padding.
  void tweak(uint64_t i, uint8_t out[32]) const;

  // In place; n must be a multiple of 32. The first block at p is block number first of the file.
  void crypt(uint8_t *p, size_t n, uint64_t first = 0) const;

private:
  Hmac256 tweakmac_;  // keyed once; pad states are reused for every block
  uint8_t nonce_[NONCE_LEN];
  uint8_t head_[24 + SALT_LEN];  // the message of a tweak without i
  size_t head_len_;
};

// The cipher of format 1.3.0: blocks of 512 bits, and block j is XORed with three whole ChaCha20 keystream
// blocks (RFC 8439), one of each stream, with the keys T_j^A, T_j^B and T_j^C of the block, the nonce of
// the stream and the counter j mod 2^32. Keys A and B are the two halves of one HMAC-SHA-512 output under
// the tweak key, and key C is half of another, which serves two blocks. The tweak key depends on every key
// bit, on the salt and on the three nonces (keys.h), so every block of every file has three ChaCha20 keys
// of its own, and the XOR of the three keystream blocks stays secret as long as one of them does.
// Encryption and decryption are the same operation.
class GroovyChaChaCipher130 {
public:
  // nonces: the STREAMS_130 nonces of the header, one after the other, for streams A, B and C.
  GroovyChaChaCipher130(const uint8_t tweakkey[64], const uint8_t *nonces, const uint8_t salt[SALT_LEN_130]);
  ~GroovyChaChaCipher130();

  // Keys A and B of block j: HMAC-SHA-512 under the tweak key of "GroovyChaCha 1.3.0 block AB" | salt | j,
  // 67 bytes, with j as 8 bytes, most significant first. Key A is the first 32 bytes of the output, key B
  // the last 32.
  void keys_ab(uint64_t j, uint8_t out[64]) const;
  // U_k: HMAC-SHA-512 under the tweak key of "GroovyChaCha 1.3.0 block C" | salt | k, 66 bytes, with k as
  // 8 bytes, most significant first. Key C of block 2k is the first 32 bytes of U_k, of block 2k + 1 the
  // last 32. Either message is one SHA-512 block with its padding.
  void keys_c(uint64_t k, uint8_t out[64]) const;

  // In place; n must be a multiple of 64. The first block at p is block number first of the file.
  void crypt(uint8_t *p, size_t n, uint64_t first = 0) const;

private:
  Hmac512 tweakmac_;  // keyed once; pad states are reused for every block
  uint8_t nonce_[STREAMS_130][NONCE_LEN];
  uint8_t head_ab_[27 + SALT_LEN_130];  // the message of keys A and B without j
  uint8_t head_c_[26 + SALT_LEN_130];   // the message of key C without k
};

// In place, for blocks of 32 bytes (formats 1.0.0 and 1.2.0) and of 64 (format 1.3.0). Random fill plus a
// masked length byte, always at least one byte of padding; unpad wipes the bytes it removes.
void pad32(Buf &b, uint8_t lenmask);
void unpad32(Buf &b, uint8_t lenmask);
void pad64(Buf &b, uint8_t lenmask);
void unpad64(Buf &b, uint8_t lenmask);
