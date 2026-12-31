// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "keys.h"

#include <cstring>

#include "kdf.h"
#include "platform.h"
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

// The file is read through readsecretfile, so no stdio buffer holds a copy of the key text, and the
// SecretBuf keeps it in locked memory and wipes it on every path out of here, errors included. Lines
// may end in LF, CR LF or CR. What follows the eighth key is not read.
void readkeyfile(const std::string &name, uint8_t key[NL][8])
{
  SecretBuf f = readsecretfile(name);
  f.resize(decode_text(f.data(), f.size()));
  const size_t size = f.size();
  size_t pos = 0;
  for (int n = 0; n < NL; n++) {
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
      errarg = name + " (eight keys of 16 hexadecimal digits needed)";  // never echo key material
      errorexit(5);
    }
  }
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

// HMAC-SHA-512 under K of the label, the salt and the extra bytes.
void labelled(const Hmac512 &prf, const char *label, size_t label_len, const uint8_t *salt, const uint8_t *extra, size_t extra_len, uint8_t out[64])
{
  uint8_t msg[32 + SALT_LEN + STREAMS * NONCE_LEN];
  memcpy(msg, label, label_len);
  memcpy(msg + label_len, salt, SALT_LEN);
  if (extra_len) memcpy(msg + label_len + SALT_LEN, extra, extra_len);
  prf.mac(msg, label_len + SALT_LEN + extra_len, out);
}

}  // namespace

// The labels are the name of the format and a word, so the keys are outputs of one PRF under K at different
// inputs: the tweak key is HMAC(K, "GroovyChaCha 1.4.0 tweak" | n | salt | nonce A | nonce B | nonce C), with n as
// one byte, the MAC key HMAC(K, "GroovyChaCha 1.4.0 mac" | salt), and the mask of the length byte the first byte of
// HMAC(K, "GroovyChaCha 1.4.0 pad" | salt). Every message is one SHA-512 block with its padding. There is no
// cipher key: the keys of the segments come from the tweak key (groovychacha_cipher.h). A phrase gives K as 64
// bytes of Argon2 output, with the salt of the file as the salt of Argon2.
KeyMaterial derive_keys(const KeyInput &in, const uint8_t *salt, unsigned n, const uint8_t *nonces, const KdfParams &kdf)
{
  static_assert(sizeof FORMAT_NAME == 19, "a label is a name of 18 characters and a word");
  const size_t name_len = sizeof FORMAT_NAME - 1;
  char tweak[25], mac[22], pad[22];
  memcpy(tweak, FORMAT_NAME, name_len); memcpy(tweak + name_len, " tweak", 6);
  tweak[name_len + 6] = (char)n;
  memcpy(mac, FORMAT_NAME, name_len); memcpy(mac + name_len, " mac", 4);
  memcpy(pad, FORMAT_NAME, name_len); memcpy(pad + name_len, " pad", 4);
  KeyMaterial km;
  uint8_t K[KEY_LEN], out[64];
  if (in.usephrase) {
    SecretBuf dk = argon2(kdf.variant, in.phrase.data(), in.phrase.size(), salt, SALT_LEN, 1u << kdf.logm, kdf.t, kdf.p, sizeof K,
                          nullptr, 0, nullptr, 0, in.require_lock);
    memcpy(K, dk.data(), sizeof K);
    wipe(dk.data(), dk.size());
  } else {
    static_assert(sizeof K == sizeof in.key, "K is the eight keys of a key file");
    memcpy(K, in.key, sizeof K);
  }
  {
    const Hmac512 prf(K, sizeof K);
    labelled(prf, tweak, sizeof tweak, salt, nonces, STREAMS * NONCE_LEN, km.tweakkey);
    labelled(prf, mac, sizeof mac, salt, nullptr, 0, km.mackey);
    labelled(prf, pad, sizeof pad, salt, nullptr, 0, out);
    km.lenmask = out[0];
  }
  wipe(K, sizeof K);
  wipe(out, sizeof out);
  return km;
}
