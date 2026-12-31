// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The sealing of the frozen formats 1.0.0, 1.2.0 and 1.3.0, for the tests (seal_frozen.h). It is that of
// the core for format 1.4.0 (container.cpp), with the header, the padding, the keys and the cipher of
// each of these formats.

#include "seal_frozen.h"

#include <cstring>

#include "container.h"
#include "groovychacha_cipher.h"
#include "sha256.h"
#include "sha512.h"

namespace {

bool all_zero(const uint8_t *p, size_t n)
{
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++) acc |= p[i];
  return acc == 0;
}

// Format 1.3.0: the tweak key takes the nonces as well as the salt. A salt or a nonce of zeros, or two equal
// nonces, means that the random generator failed.
void seal_130(Buf &data, const KeyInput &keys, const KdfParams &kdf)
{
  uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
  randbytes(salt, sizeof salt);
  randbytes(nonces, sizeof nonces);
  bool failed = all_zero(salt, sizeof salt);
  for (int a = 0; a < STREAMS_130; a++) {
    failed |= all_zero(nonces + NONCE_LEN * a, NONCE_LEN);
    for (int b = a + 1; b < STREAMS_130; b++)
      failed |= memcmp(nonces + NONCE_LEN * a, nonces + NONCE_LEN * b, NONCE_LEN) == 0;
  }
  if (failed) errorexit(14);
  KeyMaterial130 km = derive_keys_130(keys, salt, nonces, kdf);

  data.reserve(checked_add(checked_add(checked_add(HDR_LEN_130, data.size()), BLOCK_LEN_130), TAG_LEN_130));
  pad64(data, km.lenmask);
  GroovyChaChaCipher130(km.tweakkey, nonces, salt).crypt(data.data(), data.size());

  uint8_t hdr[HDR_LEN_130];
  memcpy(hdr, MAGIC_130, 4);
  hdr[4] = (uint8_t)kdf.logm; hdr[5] = (uint8_t)kdf.t; hdr[6] = (uint8_t)kdf.p; hdr[7] = (uint8_t)kdf.variant;
  memcpy(hdr + 8, salt, SALT_LEN_130);
  memcpy(hdr + 8 + SALT_LEN_130, nonces, sizeof nonces);
  data.insert(data.begin(), hdr, hdr + HDR_LEN_130);
  uint8_t tag[TAG_LEN_130];
  Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
  data.insert(data.end(), tag, tag + TAG_LEN_130);
}

}  // namespace

void seal_frozen(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf)
{
  if (format == FORMAT_130) {
    seal_130(data, keys, kdf);
    return;
  }
  if (format != FORMAT_100 && format != FORMAT_120) errorexit(13);
  uint8_t nonce[NONCE_LEN], salt[SALT_LEN];
  randbytes(salt, SALT_LEN);
  randbytes(nonce, NONCE_LEN);
  if (all_zero(salt, SALT_LEN) || all_zero(nonce, NONCE_LEN)) errorexit(14);
  KeyMaterial km = derive_keys(keys, salt, kdf, format);

  // One allocation for the whole container, so the plaintext is never copied.
  data.reserve(checked_add(checked_add(checked_add(HDR_LEN, data.size()), BLOCK_LEN), TAG_LEN));
  {
    GroovyChaChaCipher cipher(km.tweakkey, nonce, format, salt);
    pad32(data, km.lenmask);
    cipher.crypt(data.data(), data.size());
  }

  uint8_t hdr[HDR_LEN];
  memcpy(hdr, format_info(format).magic, 4);
  hdr[4] = (uint8_t)kdf.logm; hdr[5] = (uint8_t)kdf.t; hdr[6] = (uint8_t)kdf.p; hdr[7] = (uint8_t)kdf.variant;
  memcpy(hdr + 8, salt, SALT_LEN);
  memcpy(hdr + 8 + SALT_LEN, nonce, NONCE_LEN);
  data.insert(data.begin(), hdr, hdr + HDR_LEN);
  uint8_t tag[TAG_LEN];
  Hmac256(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
  data.insert(data.end(), tag, tag + TAG_LEN);
}

void seal_format(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf, unsigned n)
{
  if (format == FORMAT_140)
    seal(data, keys, n, kdf);
  else
    seal_frozen(data, keys, format, kdf);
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
