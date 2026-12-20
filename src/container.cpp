// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "container.h"

#include <cstring>

#include "groovychacha_cipher.h"
#include "sha256.h"

namespace {

bool all_zero(const uint8_t *p, size_t n)
{
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++) acc |= p[i];
  return acc == 0;
}

}  // namespace

// Salt and nonce are always drawn here; no caller can supply them. A fixed salt would let two files
// share the tweaks of their blocks, and with them the ChaCha20 keys; the nonce then still differs.
void seal(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf)
{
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

void unseal(Buf &d, const KeyInput &keys, const Format *tagged)
{
  Format format;
  if (d.size() < 4 || !format_of_magic(d.data(), &format) || (tagged && *tagged != format)) errorexit(13);
  size_t body = d.size() >= HDR_LEN + TAG_LEN ? d.size() - HDR_LEN - TAG_LEN : 0;
  if (body < BLOCK_LEN || body % BLOCK_LEN != 0) errorexit(13);
  KdfParams kdf = { d[4], d[5], d[6], d[7] };
  if (!(keys.any_kdf ? kdf_ok(kdf) : kdf_written(kdf))) errorexit(13);
  uint8_t nonce[NONCE_LEN], salt[SALT_LEN];
  memcpy(salt, &d[8], SALT_LEN);
  memcpy(nonce, &d[8 + SALT_LEN], NONCE_LEN);
  KeyMaterial km = derive_keys(keys, salt, kdf, format);

  uint8_t tag[TAG_LEN];
  Hmac256(km.mackey, sizeof km.mackey).mac(d.data(), d.size() - TAG_LEN, tag);
  if (!ct_equal(tag, d.data() + d.size() - TAG_LEN, TAG_LEN)) errorexit(13);

  GroovyChaChaCipher(km.tweakkey, nonce, format, salt).crypt(d.data() + HDR_LEN, body);
  // Slide the plaintext down over the header; wipe the stale tail and the tag, then unpad.
  memmove(d.data(), d.data() + HDR_LEN, body);
  wipe(d.data() + body, d.size() - body);
  d.resize(body);
  unpad32(d, km.lenmask);
}
