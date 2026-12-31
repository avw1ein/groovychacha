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

// The cipher of formats 1.3.0 and 1.4.0: blocks of 512 bits, and block j is XORed with three whole ChaCha20
// keystream blocks (RFC 8439), one of each stream, with the three keys of its segment, the nonce of the stream
// and the counter j mod 2^32. Block j lies in segment s = floor(j / 2^n): in format 1.3.0 n is 0 and a segment
// is one block, in format 1.4.0 the file gives n, from 0 to N_MAX_140. Keys A and B of a segment are the two
// halves of one HMAC-SHA-512 output under the tweak key, and key C is half of another, which serves two
// segments. The tweak key depends on every key bit, on the salt and on the three nonces, and in format 1.4.0
// on n (keys.h), so every segment of every file has three ChaCha20 keys of its own, and the XOR of the three
// keystream blocks stays secret as long as one of them does. Within a segment each stream is ChaCha20 under
// one key at counters that follow each other; 2^n divides 2^32, so no segment crosses the wrap of the counter.
// Encryption and decryption are the same operation.
class GroovyChaChaCipher512 {
public:
  // Keys A and B of segment s: HMAC-SHA-512 under the tweak key of a label, the salt and s as 8 bytes, most
  // significant first. Key A is the first 32 bytes of the output, key B the last 32. The label is
  // "GroovyChaCha 1.3.0 block AB" in format 1.3.0, 67 bytes in all, and "GroovyChaCha 1.4.0 segment AB" in
  // format 1.4.0, 69 bytes.
  void keys_ab(uint64_t s, uint8_t out[64]) const;
  // U_k: HMAC-SHA-512 under the tweak key of a label, the salt and k as 8 bytes, most significant first. Key C
  // of segment 2k is the first 32 bytes of U_k, of segment 2k + 1 the last 32. The label is
  // "GroovyChaCha 1.3.0 block C" in format 1.3.0, 66 bytes in all, and "GroovyChaCha 1.4.0 segment C" in format
  // 1.4.0, 68 bytes. Every message is one SHA-512 block with its padding.
  void keys_c(uint64_t k, uint8_t out[64]) const;

  // In place; n must be a multiple of 64. The first block at p is block number first of the file.
  void crypt(uint8_t *p, size_t n, uint64_t first = 0) const;

protected:
  // nonces: the STREAMS_130 nonces of the header, one after the other, for streams A, B and C. format is
  // FORMAT_130, with n 0, or FORMAT_140, with n at most N_MAX_140.
  GroovyChaChaCipher512(const uint8_t tweakkey[64], const uint8_t *nonces, const uint8_t salt[SALT_LEN_130], Format format, unsigned n);
  ~GroovyChaChaCipher512();

private:
  Hmac512 tweakmac_;  // keyed once; pad states are reused for every segment
  uint8_t nonce_[STREAMS_130][NONCE_LEN];
  uint8_t head_ab_[29 + SALT_LEN_130];  // the message of keys A and B without s
  uint8_t head_c_[28 + SALT_LEN_130];   // the message of key C without k
  size_t head_ab_len_, head_c_len_;
  unsigned n_;  // a segment holds 2^n_ blocks
};

// Format 1.3.0: every block has three keys of its own.
class GroovyChaChaCipher130 : public GroovyChaChaCipher512 {
public:
  GroovyChaChaCipher130(const uint8_t tweakkey[64], const uint8_t *nonces, const uint8_t salt[SALT_LEN_130])
    : GroovyChaChaCipher512(tweakkey, nonces, salt, FORMAT_130, 0) {}
};

// Format 1.4.0: segments of 2^n blocks, n from 0 to N_MAX_140.
class GroovyChaChaCipher140 : public GroovyChaChaCipher512 {
public:
  GroovyChaChaCipher140(const uint8_t tweakkey[64], const uint8_t *nonces, const uint8_t salt[SALT_LEN_130], unsigned n)
    : GroovyChaChaCipher512(tweakkey, nonces, salt, FORMAT_140, n) {}
};

// In place, for blocks of 32 bytes (formats 1.0.0 and 1.2.0) and of 64 (formats 1.3.0 and 1.4.0). Random fill plus a
// masked length byte, always at least one byte of padding; unpad wipes the bytes it removes. The program
// writes format 1.4.0 alone, so pad32 is with the sealing of the other formats in test/seal_frozen.cpp.
void unpad32(Buf &b, uint8_t lenmask);
void pad64(Buf &b, uint8_t lenmask);
void unpad64(Buf &b, uint8_t lenmask);
