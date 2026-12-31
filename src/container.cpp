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

// Formats 1.3.0 and 1.4.0. The tweak key takes the nonces as well as the salt, and in format 1.4.0 n, so all of
// them are known before the keys are derived. A salt or a nonce of zeros, or two equal nonces, means that the
// random generator failed.
KeyMaterial130 keys_512(const KeyInput &keys, Format format, unsigned n, const uint8_t *salt, const uint8_t *nonces, const KdfParams &kdf)
{
  return format == FORMAT_130 ? derive_keys_130(keys, salt, nonces, kdf) : derive_keys_140(keys, salt, n, nonces, kdf);
}

void crypt_512(uint8_t *p, size_t len, const KeyMaterial130 &km, Format format, unsigned n, const uint8_t *nonces, const uint8_t *salt)
{
  if (format == FORMAT_130)
    GroovyChaChaCipher130(km.tweakkey, nonces, salt).crypt(p, len);
  else
    GroovyChaChaCipher140(km.tweakkey, nonces, salt, n).crypt(p, len);
}

void seal_512(Buf &data, const KeyInput &keys, Format format, unsigned n, const KdfParams &kdf)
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
  KeyMaterial130 km = keys_512(keys, format, n, salt, nonces, kdf);

  const FormatInfo &f = format_info(format);
  data.reserve(checked_add(checked_add(checked_add(f.hdr_len, data.size()), BLOCK_LEN_130), TAG_LEN_130));
  pad64(data, km.lenmask);
  crypt_512(data.data(), data.size(), km, format, n, nonces, salt);

  uint8_t hdr[HDR_LEN_140];
  memcpy(hdr, f.magic, 4);
  hdr[4] = (uint8_t)kdf.logm; hdr[5] = (uint8_t)kdf.t; hdr[6] = (uint8_t)kdf.p; hdr[7] = (uint8_t)kdf.variant;
  size_t at = 8;
  if (format == FORMAT_140) hdr[at++] = (uint8_t)n;
  memcpy(hdr + at, salt, SALT_LEN_130);
  memcpy(hdr + at + SALT_LEN_130, nonces, sizeof nonces);
  data.insert(data.begin(), hdr, hdr + f.hdr_len);
  uint8_t tag[TAG_LEN_130];
  Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
  data.insert(data.end(), tag, tag + TAG_LEN_130);
}

// Formats 1.3.0 and 1.4.0, once unseal has checked the magic, the size, the KDF bytes and n.
void open_512(Buf &d, const KeyInput &keys, Format format, unsigned n, const KdfParams &kdf, size_t body)
{
  const FormatInfo &f = format_info(format);
  const size_t at = format == FORMAT_140 ? 9 : 8;
  uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
  memcpy(salt, &d[at], SALT_LEN_130);
  memcpy(nonces, &d[at + SALT_LEN_130], sizeof nonces);
  KeyMaterial130 km = keys_512(keys, format, n, salt, nonces, kdf);

  uint8_t tag[TAG_LEN_130];
  Hmac512(km.mackey, sizeof km.mackey).mac(d.data(), d.size() - TAG_LEN_130, tag);
  if (!ct_equal(tag, d.data() + d.size() - TAG_LEN_130, TAG_LEN_130)) errorexit(13);

  crypt_512(d.data() + f.hdr_len, body, km, format, n, nonces, salt);
  strip(d, f.hdr_len, body);
  unpad64(d, km.lenmask);
}

}  // namespace

// Salt and nonce are always drawn here; no caller can supply them. A fixed salt would let two files
// share the tweaks of their blocks, and with them the ChaCha20 keys; the nonce then still differs.
// In formats 1.3.0 and 1.4.0 the nonces go into the tweak key, so even a fixed salt would give every file keys
// of its own.
void seal(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf, unsigned n)
{
  if (format == FORMAT_130 || format == FORMAT_140) {
    seal_512(data, keys, format, n, kdf);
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
  // n is checked with the other bytes of the header, before any key is derived.
  const unsigned n = format == FORMAT_140 ? d[8] : 0;
  if (n > N_MAX_140) errorexit(13);
  if (format == FORMAT_130 || format == FORMAT_140) {
    open_512(d, keys, format, n, kdf, body);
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
