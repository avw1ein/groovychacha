// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "groovychacha_cipher.h"

#include <cstring>

#include "chacha20.h"

namespace {

// Blocks per call of chacha20_blocks: as many as the widest vector code takes at once.
enum { BATCH = 8 };

// p ^= ks for n bytes, n a multiple of 8, by words of 64 bits; memcpy keeps it free of alignment and aliasing
// rules, and the byte order of the machine does not change an XOR.
void xor_words(uint8_t *p, const uint8_t *ks, size_t n)
{
  for (size_t i = 0; i < n; i += 8) {
    uint64_t a, b;
    memcpy(&a, p + i, 8);
    memcpy(&b, ks + i, 8);
    a ^= b;
    memcpy(p + i, &a, 8);
  }
}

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

namespace {

// HMAC-SHA-512 under mac of the head and i as 8 bytes, most significant first.
void numbered(const Hmac512 &mac, const uint8_t *head, size_t head_len, uint64_t i, uint8_t out[64])
{
  uint8_t msg[29 + SALT_LEN_130 + 8];
  memcpy(msg, head, head_len);
  for (int k = 0; k < 8; k++) msg[head_len + k] = (uint8_t)(i >> (56 - 8 * k));
  mac.mac(msg, head_len + 8, out);
}

}  // namespace

GroovyChaChaCipher512::GroovyChaChaCipher512(const uint8_t tweakkey[64], const uint8_t *nonces, const uint8_t salt[SALT_LEN_130], Format format,
                                             unsigned n)
  : tweakmac_(tweakkey, 64), n_(n)
{
  memcpy(nonce_, nonces, sizeof nonce_);
  // The name of the format and " block AB" or " block C" in format 1.3.0, " segment AB" or " segment C" in
  // format 1.4.0, then the salt.
  static_assert(sizeof FORMAT_NAME_130 == 19 && sizeof FORMAT_NAME_140 == 19, "the labels of the keys of a segment start with a name of 18 characters");
  const char *name = format_info(format).name;
  const char *ab = format == FORMAT_130 ? " block AB" : " segment AB", *c = format == FORMAT_130 ? " block C" : " segment C";
  const size_t name_len = strlen(name), ab_len = strlen(ab), c_len = strlen(c);
  memcpy(head_ab_, name, name_len);
  memcpy(head_ab_ + name_len, ab, ab_len);
  memcpy(head_ab_ + name_len + ab_len, salt, SALT_LEN_130);
  head_ab_len_ = name_len + ab_len + SALT_LEN_130;
  memcpy(head_c_, name, name_len);
  memcpy(head_c_ + name_len, c, c_len);
  memcpy(head_c_ + name_len + c_len, salt, SALT_LEN_130);
  head_c_len_ = name_len + c_len + SALT_LEN_130;
}

GroovyChaChaCipher512::~GroovyChaChaCipher512()
{
  wipe(nonce_, sizeof nonce_);
  wipe(head_ab_, sizeof head_ab_);
  wipe(head_c_, sizeof head_c_);
}

void GroovyChaChaCipher512::keys_ab(uint64_t s, uint8_t out[64]) const
{
  numbered(tweakmac_, head_ab_, head_ab_len_, s, out);
}

void GroovyChaChaCipher512::keys_c(uint64_t k, uint8_t out[64]) const
{
  numbered(tweakmac_, head_c_, head_c_len_, k, out);
}

// Every segment has three ChaCha20 keys of its own, and the counter is the block number, so no keystream is
// ever used twice, and no two blocks of a stream run ChaCha20 at the same input either. The keys of a
// segment are computed when the first of its blocks comes, and those of key C when the first block of its
// pair of segments comes, so each output is computed once; a batch may hold blocks of several segments.
void GroovyChaChaCipher512::crypt(uint8_t *p, size_t n, uint64_t first) const
{
  uint8_t keys[STREAMS_130][BATCH * 32], ab[64], u[64], ks[BATCH * 64];
  const size_t blocks = n / BLOCK_LEN_130;
  uint64_t seg_ab = 0, pair = 0;
  bool have = false;
  for (size_t b = 0; b < blocks;) {
    const size_t m = blocks - b < (size_t)BATCH ? blocks - b : (size_t)BATCH;
    for (size_t k = 0; k < m; k++) {
      const uint64_t s = (first + b + k) >> n_;
      if (!have || s != seg_ab) { keys_ab(s, ab); seg_ab = s; }
      if (!have || s >> 1 != pair) { keys_c(s >> 1, u); pair = s >> 1; }
      have = true;
      memcpy(keys[0] + 32 * k, ab, 32);
      memcpy(keys[1] + 32 * k, ab + 32, 32);
      memcpy(keys[2] + 32 * k, u + 32 * (s & 1), 32);
    }
    for (int st = 0; st < STREAMS_130; st++) {
      chacha20_blocks(keys[st], (uint32_t)(first + b), nonce_[st], ks, m);
      xor_words(p + BLOCK_LEN_130 * b, ks, BLOCK_LEN_130 * m);
    }
    b += m;
  }
  wipe(keys, sizeof keys);
  wipe(ab, sizeof ab);
  wipe(u, sizeof u);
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

// The same for blocks of 64 bytes: the number of data bytes in the last block, 0 to 63, in the low six bits.
void pad64(Buf &b, uint8_t lenmask)
{
  size_t cnt = b.size() % BLOCK_LEN_130, len = b.size();
  const size_t padded = checked_add(len - cnt, BLOCK_LEN_130);
  b.reserve(padded);
  b.resize(padded);
  randbytes(&b[len], BLOCK_LEN_130 - cnt);
  b[b.size() - 1] = (uint8_t)(((b[b.size() - 1] & 0xC0) | cnt) ^ lenmask);
}

void unpad64(Buf &b, uint8_t lenmask)
{
  size_t cnt = (uint8_t)(b[b.size() - 1] ^ lenmask) & (BLOCK_LEN_130 - 1);
  size_t len = b.size() - BLOCK_LEN_130 + cnt;
  wipe(b.data() + len, b.size() - len);
  b.resize(len);
}
