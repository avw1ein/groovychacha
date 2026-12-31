// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "keys.h"

#include <cstring>

#include "kdf.h"
#include "platform.h"
#include "sha256.h"
#include "sha512.h"
#include "text.h"

namespace {

// All ones if a < b (unsigned, the whole range), else zero.
uint32_t below(uint32_t a, uint32_t b)
{
  return 0u - (((~a & b) | (~(a ^ b) & (a - b))) >> 31);
}

}  // namespace

// The value of a hexadecimal digit, with bit 8 set if c is none. Key digits are secret, so there is
// no branch and no table index on c (STRUCTURE.md section 12).
uint32_t hex_digit(uint8_t c)
{
  uint32_t x = c;
  uint32_t is_digit = below(x - '0', 10);           // '0'-'9' (below '0' the difference wraps and is large)
  uint32_t is_letter = below((x | 0x20) - 'a', 6);  // 'a'-'f' and 'A'-'F'
  uint32_t v = ((x - '0') & is_digit) | ((((x | 0x20) - 'a') + 10) & is_letter);
  return value_barrier(v | (~(is_digit | is_letter) & 0x100));
}

KeyInput::~KeyInput()
{
  wipe(key, sizeof key);
}

KeyMaterial::~KeyMaterial()
{
  wipe(tweakkey, sizeof tweakkey);
  wipe(mackey, sizeof mackey);
  wipe(&lenmask, sizeof lenmask);  // not a plain store: the compiler drops one to an object that ends here
}

KeyMaterial130::~KeyMaterial130()
{
  wipe(tweakkey, sizeof tweakkey);
  wipe(mackey, sizeof mackey);
  wipe(&lenmask, sizeof lenmask);
}

// The file is read through readsecretfile, so no stdio buffer holds a copy of the key text, and the
// SecretBuf keeps it in locked memory and wipes it on every path out of here, errors included. Lines
// may end in LF, CR LF or CR. A key file of four keys may go on with any text, as sample.key does: only
// a fifth line that is a key makes it a key file of eight.
int readkeyfile(const std::string &name, uint8_t key[NL_130][8])
{
  SecretBuf f = readsecretfile(name);
  f.resize(decode_text(f.data(), f.size()));
  const size_t size = f.size();
  size_t pos = 0;
  int n = 0;
  for (; n < NL_130; n++) {
    size_t tok = 0, len = 0;
    while (pos < size) {
      size_t end = pos;
      while (end < size && f[end] != '\n' && f[end] != '\r') end++;
      size_t s = pos;
      while (s < end && (f[s] == ' ' || f[s] == '\t')) s++;
      size_t t = s;
      while (t < end && f[t] != ' ' && f[t] != '\t') t++;
      pos = end < size ? end + 1 : end;
      if (t > s && f[s] != ';') { tok = s; len = t - s; break; }
    }
    errarg = name;  // never echo key material
    uint32_t bad = 0x100;
    if (len == 16) {
      bad = 0;
      for (int i = 0; i < 16; i += 2) {
        uint32_t hi = hex_digit(f[tok + i]), lo = hex_digit(f[tok + i + 1]);
        bad |= hi | lo;
        key[n][i / 2] = (uint8_t)((hi << 4) | lo);
      }
    }
    if (bad & 0x100) {
      if (n != NL) errorexit(5);
      wipe(key[NL], (NL_130 - NL) * sizeof key[0]);  // what was decoded of a line that is no key
      break;
    }
  }
  return n;
}

namespace {

// What to tell the user about a phrase that cannot be used.
const char *fault_text(PhraseFault f)
{
  switch (f) {
    case PHRASE_NOT_UTF8: return "Phrase is not valid UTF-8 text.\n";
    case PHRASE_CONTROL:  return "Phrase holds a control character (a tab or an arrow key, for example).\n";
    case PHRASE_SHORT:    return "Phrase too short.\n";
    case PHRASE_LONG:     return "Phrase too long.\n";
    default:              return nullptr;
  }
}

}  // namespace

SecretBuf getphrase(bool confirm)
{
  SecretBuf s, again;
  bool tty = stdin_is_terminal();
  for (;;) {
    if (!read_secret_line("Enter key phrase (20 to 1000 characters): ", s)) { errarg = "phrase"; errorexit(10); }
    if (const char *fault = fault_text(canonical_phrase(s))) {
      write_message(MSG_ERR, fault);
      if (!tty) { errarg = "phrase"; errorexit(10); }
      continue;
    }
    if (confirm && tty) {
      if (!read_secret_line("Repeat key phrase: ", again)) { errarg = "phrase"; errorexit(10); }
      // The length of a canonical form is public; where two of one length differ is not.
      if (canonical_phrase(again) != PHRASE_OK || again.size() != s.size() || !ct_equal(again.data(), s.data(), s.size())) {
        write_message(MSG_ERR, "Phrases differ.\n");
        continue;
      }
    }
    break;
  }
  return s;
}

bool kdf_ok(const KdfParams &k)
{
  if (k.logm < 10 || k.logm > 21 || k.p < 1 || k.p > 8) return false;
  // Argon2i needs more passes than Argon2id for the same resistance, so a header cannot ask it for fewer than 3.
  if (k.variant == KDF_ARGON2ID) { if (k.t < 1 || k.t > 4) return false; }
  else if (k.variant == KDF_ARGON2I) { if (k.t < 3 || k.t > 8) return false; }
  else return false;
  return (1024ull << k.logm) <= MAX_KDF_BYTES;
}

bool kdf_written(const KdfParams &k)
{
  for (const KdfParams &w : { ARGON2ID_KDF, ARGON2I_KDF })
    if (k.logm == w.logm && k.t == w.t && k.p == w.p && k.variant == w.variant) return true;
  return false;
}

namespace {

// HMAC-SHA-256 under K of the label and the salt.
void labelled(const Hmac256 &prf, const char *label, size_t label_len, const uint8_t *salt, uint8_t out[32])
{
  uint8_t msg[32 + SALT_LEN];
  memcpy(msg, label, label_len);
  memcpy(msg + label_len, salt, SALT_LEN);
  prf.mac(msg, label_len + SALT_LEN, out);
}

// HMAC-SHA-512 under K of the label, the salt of formats 1.3.0 and 1.4.0 and the extra bytes.
void labelled_130(const Hmac512 &prf, const char *label, size_t label_len, const uint8_t *salt, const uint8_t *extra, size_t extra_len,
                  uint8_t out[64])
{
  uint8_t msg[32 + SALT_LEN_130 + STREAMS_130 * NONCE_LEN];
  memcpy(msg, label, label_len);
  memcpy(msg + label_len, salt, SALT_LEN_130);
  if (extra_len) memcpy(msg + label_len + SALT_LEN_130, extra, extra_len);
  prf.mac(msg, label_len + SALT_LEN_130 + extra_len, out);
}

// Error 5 unless the key fits the format: a phrase fits every format, a key file only those of its size.
void check_keys(const KeyInput &in, Format format)
{
  const FormatInfo &f = format_info(format);
  if (in.usephrase || in.nkeys == f.keys) return;
  errarg = in.keyfile + " (format " + f.version + " needs " + (f.keys == NL_130 ? "eight" : "four") + " keys)";
  errorexit(5);
}

}  // namespace

// The labels are the name of the format and a word, so the keys are outputs of one PRF under K at
// different inputs: the tweak key is HMAC(K, "GroovyChaCha N tweak" | salt), the MAC key
// HMAC(K, "GroovyChaCha N mac" | salt), and the mask of the length byte the first byte of
// HMAC(K, "GroovyChaCha N pad" | salt), with N the format, 1.0.0 or 1.2.0. There is no cipher key: the
// tweak of a block is its ChaCha20 key (groovychacha_cipher.h). A phrase gives K as 32 bytes of Argon2 output.
KeyMaterial derive_keys(const KeyInput &in, const uint8_t *salt, const KdfParams &kdf, Format format)
{
  check_keys(in, format);
  const char *name = format_info(format).name;
  const size_t name_len = strlen(name);
  static_assert(sizeof FORMAT_NAME_100 == 19 && sizeof FORMAT_NAME_120 == 19, "a label is a name of 18 characters and a word");
  char tweak[24], mac[24], pad[24];
  memcpy(tweak, name, name_len); memcpy(tweak + name_len, " tweak", 6);
  memcpy(mac, name, name_len); memcpy(mac + name_len, " mac", 4);
  memcpy(pad, name, name_len); memcpy(pad + name_len, " pad", 4);
  KeyMaterial km;
  uint8_t K[KEY_LEN], out[32];
  if (in.usephrase) {
    SecretBuf dk = argon2(kdf.variant, in.phrase.data(), in.phrase.size(), salt, SALT_LEN, 1u << kdf.logm, kdf.t, kdf.p, sizeof K,
                          nullptr, 0, nullptr, 0, in.require_lock);
    memcpy(K, dk.data(), sizeof K);
    wipe(dk.data(), dk.size());
  } else {
    memcpy(K, in.key, sizeof K);
  }
  {
    const Hmac256 prf(K, sizeof K);
    labelled(prf, tweak, name_len + 6, salt, km.tweakkey);
    labelled(prf, mac, name_len + 4, salt, km.mackey);
    labelled(prf, pad, name_len + 4, salt, out);
    km.lenmask = out[0];
  }
  wipe(K, sizeof K);
  wipe(out, sizeof out);
  return km;
}

namespace {

// The keys of formats 1.3.0 and 1.4.0. The label of the tweak key is the name of the format and " tweak", and in
// format 1.4.0 the byte n after it; those of the MAC key and the mask are the name and " mac" or " pad".
KeyMaterial130 derive_keys_512(const KeyInput &in, Format format, unsigned n, const uint8_t *salt, const uint8_t *nonces, const KdfParams &kdf)
{
  check_keys(in, format);
  const char *name = format_info(format).name;
  const size_t name_len = strlen(name);
  static_assert(sizeof FORMAT_NAME_130 == 19 && sizeof FORMAT_NAME_140 == 19, "a label is a name of 18 characters and a word");
  char tweak[25], mac[22], pad[22];
  memcpy(tweak, name, name_len); memcpy(tweak + name_len, " tweak", 6);
  size_t tweak_len = name_len + 6;
  if (format == FORMAT_140) tweak[tweak_len++] = (char)n;
  memcpy(mac, name, name_len); memcpy(mac + name_len, " mac", 4);
  memcpy(pad, name, name_len); memcpy(pad + name_len, " pad", 4);
  KeyMaterial130 km;
  uint8_t K[KEY_LEN_130], out[64];
  if (in.usephrase) {
    SecretBuf dk = argon2(kdf.variant, in.phrase.data(), in.phrase.size(), salt, SALT_LEN_130, 1u << kdf.logm, kdf.t, kdf.p, sizeof K,
                          nullptr, 0, nullptr, 0, in.require_lock);
    memcpy(K, dk.data(), sizeof K);
    wipe(dk.data(), dk.size());
  } else {
    static_assert(sizeof K == sizeof in.key, "K is the eight keys of a key file");
    memcpy(K, in.key, sizeof K);
  }
  {
    const Hmac512 prf(K, sizeof K);
    labelled_130(prf, tweak, tweak_len, salt, nonces, STREAMS_130 * NONCE_LEN, km.tweakkey);
    labelled_130(prf, mac, name_len + 4, salt, nullptr, 0, km.mackey);
    labelled_130(prf, pad, name_len + 4, salt, nullptr, 0, out);
    km.lenmask = out[0];
  }
  wipe(K, sizeof K);
  wipe(out, sizeof out);
  return km;
}

}  // namespace

// The keys of format 1.3.0 are made as those of the other formats, with HMAC-SHA-512 for HMAC-SHA-256: the
// tweak key is HMAC(K, "GroovyChaCha 1.3.0 tweak" | salt | nonce A | nonce B | nonce C), the MAC key
// HMAC(K, "GroovyChaCha 1.3.0 mac" | salt), and the mask of the length byte the first byte of
// HMAC(K, "GroovyChaCha 1.3.0 pad" | salt). Every message is one SHA-512 block with its padding. A phrase
// gives K as 64 bytes of Argon2 output, with the settings of the other formats and the salt of the file
// as the salt of Argon2.
KeyMaterial130 derive_keys_130(const KeyInput &in, const uint8_t *salt, const uint8_t *nonces, const KdfParams &kdf)
{
  return derive_keys_512(in, FORMAT_130, 0, salt, nonces, kdf);
}

// Format 1.4.0 makes them as format 1.3.0 does, with its own name and n in the tweak key:
// HMAC(K, "GroovyChaCha 1.4.0 tweak" | n | salt | nonce A | nonce B | nonce C), n as one byte.
KeyMaterial130 derive_keys_140(const KeyInput &in, const uint8_t *salt, unsigned n, const uint8_t *nonces, const KdfParams &kdf)
{
  return derive_keys_512(in, FORMAT_140, n, salt, nonces, kdf);
}
