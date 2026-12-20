// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "groovychacha_cipher.h"

#include <cstring>

#include "chacha20.h"

namespace {

// Blocks per call of chacha20_blocks: as many as the widest vector code takes at once.
enum { BATCH = 8 };

}  // namespace

GroovyChaChaCipher::GroovyChaChaCipher(const uint8_t tweakkey[32], const uint8_t nonce[NONCE_LEN], Format format, const uint8_t salt[SALT_LEN])
  : tweakmac_(tweakkey, 32)
{
  memcpy(nonce_, nonce, NONCE_LEN);
  // The name of the format and " block", then the salt in format 1.2.0.
  const FormatInfo &f = format_info(format);
  const size_t name_len = strlen(f.name);
  static_assert(sizeof FORMAT_NAME_100 == 19 && sizeof FORMAT_NAME_120 == 19, "the label is a name of 18 characters and \" block\"");
  memcpy(head_, f.name, name_len);
  memcpy(head_ + name_len, " block", 6);
  head_len_ = name_len + 6;
  if (f.salt_in_tweak) {
    memcpy(head_ + head_len_, salt, SALT_LEN);
    head_len_ += SALT_LEN;
  }
}

GroovyChaChaCipher::~GroovyChaChaCipher()
{
  wipe(nonce_, sizeof nonce_);
  wipe(head_, sizeof head_);
}

void GroovyChaChaCipher::tweak(uint64_t i, uint8_t out[32]) const
{
  uint8_t msg[sizeof head_ + 8];
  memcpy(msg, head_, head_len_);
  for (int k = 0; k < 8; k++) msg[head_len_ + k] = (uint8_t)(i >> (56 - 8 * k));
  tweakmac_.mac(msg, head_len_ + 8, out);
}

// Every block has its own ChaCha20 key, so no keystream is ever used twice; the counter is the block
// number, so no two blocks of a file run ChaCha20 at the same input either.
void GroovyChaChaCipher::crypt(uint8_t *p, size_t n, uint64_t first) const
{
  uint8_t keys[BATCH * 32], ks[BATCH * 64];
  const size_t blocks = n / BLOCK_LEN;
  for (size_t b = 0; b < blocks; b += BATCH) {
    const size_t m = blocks - b < (size_t)BATCH ? blocks - b : (size_t)BATCH;
    for (size_t k = 0; k < m; k++) tweak(first + b + k, keys + 32 * k);
    chacha20_blocks(keys, (uint32_t)(first + b), nonce_, ks, m);
    for (size_t k = 0; k < m; k++)
      for (int j = 0; j < BLOCK_LEN; j++) p[BLOCK_LEN * (b + k) + j] ^= ks[64 * k + j];
  }
  wipe(keys, sizeof keys);
  wipe(ks, sizeof ks);
}

// The last byte holds the number of data bytes in the last block, 0 to 31, in its low five bits and
// random bits above them, XORed with the mask; the bytes between the data and it are random.
void pad32(Buf &b, uint8_t lenmask)
{
  size_t cnt = b.size() % BLOCK_LEN, len = b.size();
  const size_t padded = checked_add(len - cnt, BLOCK_LEN);
  b.reserve(padded);
  b.resize(padded);
  randbytes(&b[len], BLOCK_LEN - cnt);
  b[b.size() - 1] = (uint8_t)(((b[b.size() - 1] & 0xE0) | cnt) ^ lenmask);
}

void unpad32(Buf &b, uint8_t lenmask)
{
  size_t cnt = (uint8_t)(b[b.size() - 1] ^ lenmask) & (BLOCK_LEN - 1);
  size_t len = b.size() - BLOCK_LEN + cnt;
  wipe(b.data() + len, b.size() - len);
  b.resize(len);
}
