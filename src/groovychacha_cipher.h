// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"
#include "sha256.h"

// The cipher of both formats: blocks of 256 bits, and block i is XORed with the first 32 bytes of the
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

// In place. Random fill plus a masked length byte, always at least one byte of padding; unpad
// wipes the bytes it removes.
void pad32(Buf &b, uint8_t lenmask);
void unpad32(Buf &b, uint8_t lenmask);
