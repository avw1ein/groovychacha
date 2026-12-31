// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "container.h"

#include <cstring>

#include "groovychacha_cipher.h"
#include "sha512.h"

namespace {

bool all_zero(const uint8_t *p, size_t n)
{
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++) acc |= p[i];
  return acc == 0;
}

// Slides the plaintext down over the header of hdr_len bytes; wipes the stale tail and the tag.
void strip(Buf &d, size_t hdr_len, size_t body)
{
  memmove(d.data(), d.data() + hdr_len, body);
  wipe(d.data() + body, d.size() - body);
  d.resize(body);
}

}  // namespace

// Salt and nonces are always drawn here; no caller can supply them. The nonces go into the tweak key with
// the salt, so even a fixed salt would give every file keys of its own. A salt or a nonce of zeros, or two
// equal nonces, means that the random generator failed.
void seal(Buf &data, const KeyInput &keys, unsigned n, const KdfParams &kdf)
{
  if (n > N_MAX) errorexit(13);  // no file holds it
  uint8_t salt[SALT_LEN], nonces[STREAMS * NONCE_LEN];
  randbytes(salt, sizeof salt);
  randbytes(nonces, sizeof nonces);
  bool failed = all_zero(salt, sizeof salt);
  for (int a = 0; a < STREAMS; a++) {
    failed |= all_zero(nonces + NONCE_LEN * a, NONCE_LEN);
    for (int b = a + 1; b < STREAMS; b++)
      failed |= memcmp(nonces + NONCE_LEN * a, nonces + NONCE_LEN * b, NONCE_LEN) == 0;
  }
  if (failed) errorexit(14);
  KeyMaterial km = derive_keys(keys, salt, n, nonces, kdf);

  // One allocation for the whole container, so the plaintext is never copied.
  data.reserve(checked_add(checked_add(checked_add(HDR_LEN, data.size()), BLOCK_LEN), TAG_LEN));
  pad64(data, km.lenmask);
  GroovyChaChaCipher(km.tweakkey, nonces, salt, n).crypt(data.data(), data.size());

  uint8_t hdr[HDR_LEN];
  memcpy(hdr, MAGIC, 4);
  hdr[4] = (uint8_t)kdf.logm; hdr[5] = (uint8_t)kdf.t; hdr[6] = (uint8_t)kdf.p; hdr[7] = (uint8_t)kdf.variant;
  hdr[8] = (uint8_t)n;
  memcpy(hdr + 9, salt, SALT_LEN);
  memcpy(hdr + 9 + SALT_LEN, nonces, sizeof nonces);
  data.insert(data.begin(), hdr, hdr + HDR_LEN);
  uint8_t tag[TAG_LEN];
  Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
  data.insert(data.end(), tag, tag + TAG_LEN);
}

// The magic, the size, the KDF bytes and n are checked before any key is derived; the tag before anything is
// decrypted.
void unseal(Buf &d, const KeyInput &keys)
{
  if (d.size() < 4 || memcmp(d.data(), MAGIC, 4) != 0) errorexit(13);
  const size_t body = d.size() >= HDR_LEN + TAG_LEN ? d.size() - HDR_LEN - TAG_LEN : 0;
  if (body < BLOCK_LEN || body % BLOCK_LEN != 0) errorexit(13);
  const KdfParams kdf = { d[4], d[5], d[6], d[7] };
  if (!(keys.any_kdf ? kdf_ok(kdf) : kdf_written(kdf))) errorexit(13);
  const unsigned n = d[8];
  if (n > N_MAX) errorexit(13);
  uint8_t salt[SALT_LEN], nonces[STREAMS * NONCE_LEN];
  memcpy(salt, &d[9], SALT_LEN);
  memcpy(nonces, &d[9 + SALT_LEN], sizeof nonces);
  KeyMaterial km = derive_keys(keys, salt, n, nonces, kdf);

  uint8_t tag[TAG_LEN];
  Hmac512(km.mackey, sizeof km.mackey).mac(d.data(), d.size() - TAG_LEN, tag);
  if (!ct_equal(tag, d.data() + d.size() - TAG_LEN, TAG_LEN)) errorexit(13);

  GroovyChaChaCipher(km.tweakkey, nonces, salt, n).crypt(d.data() + HDR_LEN, body);
  strip(d, HDR_LEN, body);
  unpad64(d, km.lenmask);
}
