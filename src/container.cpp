// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "container.h"

#include <cstring>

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

// Slides the plaintext down over the header of hdr_len bytes; wipes the stale tail and the tag.
void strip(Buf &d, size_t hdr_len, size_t body)
{
  memmove(d.data(), d.data() + hdr_len, body);
  wipe(d.data() + body, d.size() - body);
  d.resize(body);
}

// Format 1.3.0. The tweak key takes the nonces as well as the salt, so both are drawn before the keys are
// derived. A salt or a nonce of zeros, or two equal nonces, means that the random generator failed.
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
  {
    GroovyChaChaCipher130 cipher(km.tweakkey, nonces, salt);
    pad64(data, km.lenmask);
    cipher.crypt(data.data(), data.size());
  }

  uint8_t hdr[HDR_LEN_130];
  memcpy(hdr, format_info(FORMAT_130).magic, 4);
  hdr[4] = (uint8_t)kdf.logm; hdr[5] = (uint8_t)kdf.t; hdr[6] = (uint8_t)kdf.p; hdr[7] = (uint8_t)kdf.variant;
  memcpy(hdr + 8, salt, SALT_LEN_130);
  memcpy(hdr + 8 + SALT_LEN_130, nonces, sizeof nonces);
  data.insert(data.begin(), hdr, hdr + HDR_LEN_130);
  uint8_t tag[TAG_LEN_130];
  Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
  data.insert(data.end(), tag, tag + TAG_LEN_130);
}

// Format 1.3.0, once unseal has checked the magic, the size and the KDF bytes.
void open_130(Buf &d, const KeyInput &keys, const KdfParams &kdf, size_t body)
{
  uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
  memcpy(salt, &d[8], SALT_LEN_130);
  memcpy(nonces, &d[8 + SALT_LEN_130], sizeof nonces);
  KeyMaterial130 km = derive_keys_130(keys, salt, nonces, kdf);

  uint8_t tag[TAG_LEN_130];
  Hmac512(km.mackey, sizeof km.mackey).mac(d.data(), d.size() - TAG_LEN_130, tag);
  if (!ct_equal(tag, d.data() + d.size() - TAG_LEN_130, TAG_LEN_130)) errorexit(13);

  GroovyChaChaCipher130(km.tweakkey, nonces, salt).crypt(d.data() + HDR_LEN_130, body);
  strip(d, HDR_LEN_130, body);
  unpad64(d, km.lenmask);
}

}  // namespace

// Salt and nonce are always drawn here; no caller can supply them. A fixed salt would let two files
// share the tweaks of their blocks, and with them the ChaCha20 keys; the nonce then still differs.
// In format 1.3.0 the nonces go into the tweak key, so even a fixed salt would give every file keys of its own.
void seal(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf)
{
  if (format == FORMAT_130) {
    seal_130(data, keys, kdf);
    return;
  }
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
  const FormatInfo &f = format_info(format);
  size_t body = d.size() >= f.hdr_len + f.tag_len ? d.size() - f.hdr_len - f.tag_len : 0;
  if (body < f.block_len || body % f.block_len != 0) errorexit(13);
  KdfParams kdf = { d[4], d[5], d[6], d[7] };
  if (!(keys.any_kdf ? kdf_ok(kdf) : kdf_written(kdf))) errorexit(13);
  if (format == FORMAT_130) {
    open_130(d, keys, kdf, body);
    return;
  }
  uint8_t nonce[NONCE_LEN], salt[SALT_LEN];
  memcpy(salt, &d[8], SALT_LEN);
  memcpy(nonce, &d[8 + SALT_LEN], NONCE_LEN);
  KeyMaterial km = derive_keys(keys, salt, kdf, format);

  uint8_t tag[TAG_LEN];
  Hmac256(km.mackey, sizeof km.mackey).mac(d.data(), d.size() - TAG_LEN, tag);
  if (!ct_equal(tag, d.data() + d.size() - TAG_LEN, TAG_LEN)) errorexit(13);

  GroovyChaChaCipher(km.tweakkey, nonce, format, salt).crypt(d.data() + HDR_LEN, body);
  strip(d, HDR_LEN, body);
  unpad32(d, km.lenmask);
}
