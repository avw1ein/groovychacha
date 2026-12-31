// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Constant-time check in the style of ctgrind (TESTING.md section 5): the secret inputs are marked
// as uninitialised for Valgrind's Memcheck, which reports every conditional jump and every memory
// address that depends on them. Run under Valgrind with --error-exitcode, any report fails the test:
//
//   valgrind --error-exitcode=99 ./ct_valgrind
//
// Run alone the program only exercises the same code and prints ok.
//
// In scope: ChaCha20 (the portable code, and the vector code where the build and the CPU have it),
// SHA-256, SHA-512, HMAC, BLAKE2b, the MAC compare, the hex decoding of key files, the key derivation from a key
// file and from a phrase through Argon2i, the cipher with its tweaks or its keys of the blocks or the segments,
// padding, and seal, the key file parts in the four formats (1.0.0; 1.2.0, whose tweaks also hold the salt, which is
// public; 1.3.0, whose keys of the blocks hold the salt and whose tweak key the nonces, both public; 1.4.0, as 1.3.0
// with keys of segments and n, public, in the tweak key), at every level of 1.4.0. The canonical form of a phrase (the
// UTF-8 check, the normalisation, the count of its characters), with the phrase secret: only whether the
// phrase can be used and how long its canonical form is are made public.
// Out of scope, by design (STRUCTURE.md section 12): Argon2id in phrase mode (data-dependent addressing),
// and what runs after authentication (unpad32 and unpad64 branch on the length, which is public).
//
// Plaintext and keys are marked undefined; whatever is meant to be public, a ciphertext, a tag, the
// outcome of a comparison, is declassified before the program looks at it.

#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <valgrind/memcheck.h>

#include "blake2b.h"
#include "chacha20.h"
#include "common.h"
#include "container.h"
#include "keys.h"
#include "sha256.h"
#include "sha512.h"
#include "groovychacha_cipher.h"
#include "seal_frozen.h"
#include "text.h"

static int fails;

static void secret(void *p, size_t n) { VALGRIND_MAKE_MEM_UNDEFINED(p, n); }
static void declassify(void *p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
  for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 37u);
}

static void expect(bool ok, const char *what)
{
  if (!ok) { printf("FAIL: %s\n", what); fails++; }
}

// Test sources are ASCII: text outside it is made of code points.
static void append_utf8(SecretBuf &s, std::initializer_list<uint32_t> cps)
{
  for (uint32_t c : cps) {
    if (c < 0x80) s.push_back((uint8_t)c);
    else if (c < 0x800) { s.push_back((uint8_t)(0xC0 | (c >> 6))); s.push_back((uint8_t)(0x80 | (c & 0x3F))); }
    else if (c < 0x10000) { s.push_back((uint8_t)(0xE0 | (c >> 12))); s.push_back((uint8_t)(0x80 | ((c >> 6) & 0x3F))); s.push_back((uint8_t)(0x80 | (c & 0x3F))); }
    else { s.push_back((uint8_t)(0xF0 | (c >> 18))); s.push_back((uint8_t)(0x80 | ((c >> 12) & 0x3F))); s.push_back((uint8_t)(0x80 | ((c >> 6) & 0x3F))); s.push_back((uint8_t)(0x80 | (c & 0x3F))); }
  }
}

static void append_text(SecretBuf &s, const char *text) { s.insert(s.end(), text, text + strlen(text)); }

// The control: a branch and a table index on a secret. Valgrind must report both; the test
// ct_valgrind_detects_a_leak expects this run to fail, so that a silent harness cannot pass.
static int leak()
{
  static const uint8_t table[256] = { 1 };
  volatile uint8_t byte = 7;
  secret((void *)&byte, 1);
  int n = 0;
  if (byte == 7) n++;
  n += table[byte];
  return n;
}

int main(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "--leak") == 0) return leak() > 100;
  // ChaCha20: sixteen blocks with secret keys, both in the portable code and in the vector code where the
  // build and the CPU have it (sixteen blocks are two calls of AVX2 and four of NEON). Every key is that
  // of RFC 8439 section 2.3.2, with its nonce and counter, so the first block is known.
  for (int vector = 0; vector < (chacha20_vector_available() ? 2 : 1); vector++) {
    uint8_t keys[16 * 32], out[16 * 64];
    for (int i = 0; i < 16 * 32; i++) keys[i] = (uint8_t)(i % 32);
    static const uint8_t nonce[12] = { 0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0 };
    static const uint8_t answer[16] = { 0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4 };
    secret(keys, sizeof keys);
    chacha20_blocks(keys, 1, nonce, out, 16, vector == 1);
    declassify(out, sizeof out);
    declassify(keys, sizeof keys);
    expect(memcmp(out, answer, 16) == 0, vector ? "ChaCha20, vector code" : "ChaCha20, portable");
  }

  // SHA-256, HMAC and BLAKE2b over secret input; HMAC with a secret key.
  {
    uint8_t msg[300], key[32], out[64];
    fill(msg, sizeof msg, 3);
    fill(key, sizeof key, 5);
    secret(msg, sizeof msg);
    secret(key, sizeof key);
    Sha256 s;
    s.update(msg, sizeof msg);
    s.final(out);
    declassify(out, 32);
    Hmac256(key, sizeof key).mac(msg, sizeof msg, out);
    declassify(out, sizeof out);
    Blake2b b(64);
    b.update(msg, sizeof msg);
    b.final(out);
    declassify(out, sizeof out);
    uint8_t longout[200];
    blake2b_long(longout, sizeof longout, msg, 100);
    declassify(longout, sizeof longout);
  }

  // SHA-512 and HMAC-SHA-512 over secret input; HMAC with a secret key of 64 bytes.
  {
    uint8_t msg[300], key[64], out[64];
    fill(msg, sizeof msg, 3);
    fill(key, sizeof key, 5);
    secret(msg, sizeof msg);
    secret(key, sizeof key);
    Sha512 s;
    s.update(msg, sizeof msg);
    s.final(out);
    declassify(out, sizeof out);
    Hmac512(key, sizeof key).mac(msg, sizeof msg, out);
    declassify(out, sizeof out);
  }

  // The MAC compare: a secret on either side; the outcome is the one thing that may become public.
  {
    uint8_t a[64], b[64];
    fill(a, sizeof a, 7);
    memcpy(b, a, sizeof b);
    secret(a, sizeof a);
    volatile bool eq = ct_equal(a, b, sizeof a);
    declassify((void *)&eq, sizeof eq);
    expect(eq, "ct_equal of equal arrays");
    b[63] ^= 1;
    secret(b, sizeof b);
    declassify(a, sizeof a);
    volatile bool ne = ct_equal(a, b, sizeof a);
    declassify((void *)&ne, sizeof ne);
    expect(!ne, "ct_equal of different arrays");
  }

  // The hex decoding of a key file, every byte value with the byte secret.
  for (int c = 0; c < 256; c++) {
    uint8_t byte = (uint8_t)c;
    secret(&byte, 1);
    volatile uint32_t v = hex_digit(byte);
    declassify((void *)&v, sizeof v);
    bool digit = c >= '0' && c <= '9', lower = c >= 'a' && c <= 'f', upper = c >= 'A' && c <= 'F';
    uint32_t want = digit ? c - '0' : lower ? c - 'a' + 10 : upper ? c - 'A' + 10 : 0x100;
    if (!digit && !lower && !upper) {
      if (!(v & 0x100)) { printf("FAIL: hex_digit(0x%02X)\n", c); fails++; }
    } else if (v != want) {
      printf("FAIL: hex_digit(0x%02X)\n", c);
      fails++;
    }
  }

  // Key derivation from a secret key file and the tweak key made of the result, then plaintext and
  // padding through the cipher, and what unseal does with the ciphertext: the same keys, the tag
  // compare, the decryption; in both formats.
  for (Format format : { FORMAT_100, FORMAT_120 }) {
    KeyInput in;
    in.usephrase = false;
    for (int n = 0; n < NL; n++) fill(in.key[n], 8, (uint8_t)(13 * n + 3));
    uint8_t salt[SALT_LEN], nonce[NONCE_LEN];
    fill(salt, sizeof salt, 23);
    fill(nonce, sizeof nonce, 24);
    secret(in.key, sizeof in.key);
    KeyMaterial km = derive_keys(in, salt, KEYFILE_KDF, format);

    GroovyChaChaCipher c(km.tweakkey, nonce, format, salt);
    Buf plain(200);
    fill(plain.data(), plain.size(), 35);
    Buf data = plain;
    pad32(data, km.lenmask);  // the length byte is masked with a secret
    secret(data.data(), data.size());
    c.crypt(data.data(), data.size());
    uint8_t tw[32];
    c.tweak(5, tw);
    declassify(tw, sizeof tw);
    declassify(data.data(), data.size());  // a ciphertext is public
    uint8_t tag[TAG_LEN], again[TAG_LEN];
    Hmac256(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
    declassify(tag, sizeof tag);

    Hmac256(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), again);
    volatile bool same = ct_equal(tag, again, TAG_LEN);
    declassify((void *)&same, sizeof same);
    expect(same, "tag compare");
    Buf back = data;
    c.crypt(back.data(), back.size());
    declassify(back.data(), back.size());
    declassify(&km.lenmask, 1);
    unpad32(back, km.lenmask);
    expect(back == plain, "key file round trip");
    declassify(in.key, sizeof in.key);
    declassify(km.tweakkey, sizeof km.tweakkey);
    declassify(km.mackey, sizeof km.mackey);
  }

  // The same in format 1.3.0: eight secret key lines, the tweak key of the salt and the three nonces,
  // keys A and B and key C of the blocks (from a block of either parity, also as the first), pad64, the
  // tag of HMAC-SHA-512 and its compare, the decryption.
  {
    KeyInput in;
    in.usephrase = false;
    in.nkeys = NL_130;
    for (int n = 0; n < NL_130; n++) fill(in.key[n], 8, (uint8_t)(13 * n + 3));
    uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
    fill(salt, sizeof salt, 23);
    fill(nonces, sizeof nonces, 24);
    secret(in.key, sizeof in.key);
    KeyMaterial130 km = derive_keys_130(in, salt, nonces, KEYFILE_KDF);

    GroovyChaChaCipher130 c(km.tweakkey, nonces, salt);
    Buf plain(1000);  // sixteen blocks after padding: two batches
    fill(plain.data(), plain.size(), 35);
    Buf data = plain;
    pad64(data, km.lenmask);  // the length byte is masked with a secret
    secret(data.data(), data.size());
    c.crypt(data.data(), data.size());
    uint8_t ab[64], u[64];
    c.keys_ab(5, ab);
    c.keys_c(2, u);
    declassify(ab, sizeof ab);
    declassify(u, sizeof u);
    declassify(data.data(), data.size());  // a ciphertext is public
    uint8_t odd[3 * BLOCK_LEN_130];  // blocks 1 to 3: the first takes key C from the second half
    fill(odd, sizeof odd, 36);
    secret(odd, sizeof odd);
    c.crypt(odd, sizeof odd, 1);
    declassify(odd, sizeof odd);
    uint8_t tag[TAG_LEN_130], again[TAG_LEN_130];
    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
    declassify(tag, sizeof tag);

    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), again);
    volatile bool same = ct_equal(tag, again, TAG_LEN_130);
    declassify((void *)&same, sizeof same);
    expect(same, "tag compare, format 1.3.0");
    Buf back = data;
    c.crypt(back.data(), back.size());
    declassify(back.data(), back.size());
    declassify(&km.lenmask, 1);
    unpad64(back, km.lenmask);
    expect(back == plain, "key file round trip, format 1.3.0");
    declassify(in.key, sizeof in.key);
    declassify(km.tweakkey, sizeof km.tweakkey);
    declassify(km.mackey, sizeof km.mackey);
  }

  // The same in format 1.4.0, at each level and at n = 1 and 16: the tweak key of n, the salt and the three
  // nonces; keys A and B and key C of the segments (of either parity, also as the first); a run from block
  // 30 to 69, which starts inside a segment and crosses segments at n = 1 and 5; pad64, the tag of
  // HMAC-SHA-512 and its compare, the decryption.
  for (unsigned n : { (unsigned)LEVEL_MAX, 1u, (unsigned)LEVEL_HIGH, (unsigned)LEVEL_MEDIUM, (unsigned)N_MAX_140 }) {
    KeyInput in;
    in.usephrase = false;
    in.nkeys = NL_130;
    for (int k = 0; k < NL_130; k++) fill(in.key[k], 8, (uint8_t)(13 * k + 3));
    uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
    fill(salt, sizeof salt, 23);
    fill(nonces, sizeof nonces, 24);
    secret(in.key, sizeof in.key);
    KeyMaterial130 km = derive_keys_140(in, salt, n, nonces, KEYFILE_KDF);

    GroovyChaChaCipher140 c(km.tweakkey, nonces, salt, n);
    Buf plain(1000);  // sixteen blocks after padding: two batches
    fill(plain.data(), plain.size(), 35);
    Buf data = plain;
    pad64(data, km.lenmask);  // the length byte is masked with a secret
    secret(data.data(), data.size());
    c.crypt(data.data(), data.size());
    uint8_t ab[64], u[64];
    c.keys_ab(5, ab);
    c.keys_c(2, u);
    declassify(ab, sizeof ab);
    declassify(u, sizeof u);
    declassify(data.data(), data.size());  // a ciphertext is public
    uint8_t run[40 * BLOCK_LEN_130];
    fill(run, sizeof run, 36);
    secret(run, sizeof run);
    c.crypt(run, sizeof run, 30);
    declassify(run, sizeof run);
    uint8_t tag[TAG_LEN_130], again[TAG_LEN_130];
    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
    declassify(tag, sizeof tag);

    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), again);
    volatile bool same = ct_equal(tag, again, TAG_LEN_130);
    declassify((void *)&same, sizeof same);
    expect(same, "tag compare, format 1.4.0");
    Buf back = data;
    c.crypt(back.data(), back.size());
    declassify(back.data(), back.size());
    declassify(&km.lenmask, 1);
    unpad64(back, km.lenmask);
    expect(back == plain, "key file round trip, format 1.4.0");
    declassify(in.key, sizeof in.key);
    declassify(km.tweakkey, sizeof km.tweakkey);
    declassify(km.mackey, sizeof km.mackey);
  }

  // The whole seal with a secret key file and secret plaintext (no Argon2id: key file mode), in the four
  // formats, each with the key file of its size, and format 1.4.0 at its three levels: seal for 1.4.0, the
  // sealing of test/seal_frozen.cpp for the others.
  struct Sealed { Format format; unsigned n; };
  for (const Sealed &s : { Sealed{ FORMAT_100, 0 }, Sealed{ FORMAT_120, 0 }, Sealed{ FORMAT_130, 0 }, Sealed{ FORMAT_140, LEVEL_MAX },
                           Sealed{ FORMAT_140, LEVEL_HIGH }, Sealed{ FORMAT_140, LEVEL_MEDIUM } }) {
    const Format format = s.format;
    const FormatInfo &f = format_info(format);
    KeyInput in;
    in.usephrase = false;
    in.nkeys = f.keys;
    for (int n = 0; n < in.nkeys; n++) fill(in.key[n], 8, (uint8_t)(7 * n + 4));
    secret(in.key, sizeof in.key);
    Buf d(1000);
    fill(d.data(), d.size(), 45);
    secret(d.data(), d.size());
    seal_format(d, in, format, KEYFILE_KDF, s.n);
    declassify(d.data(), d.size());
    declassify(in.key, sizeof in.key);
    expect(d.size() == f.hdr_len + 1024 + f.tag_len, "sealed size");
  }

  // Argon2i in phrase mode (a small table, so that Valgrind stays quick): with a secret phrase no branch and no
  // memory address depends on it, which is the reason for the mode. The result is compared with a run that
  // has no secrets. Argon2id is not in this test: its second half pass is data-dependent by design.
  {
    const uint8_t phrase[] = "a secret phrase of twenty+ characters";
    uint8_t salt[SALT_LEN];
    fill(salt, sizeof salt, 55);
    const KdfParams small = { 10, 3, 2, KDF_ARGON2I };
    KeyInput open;
    open.usephrase = true;
    open.phrase.assign(phrase, phrase + sizeof phrase - 1);
    KeyMaterial want = derive_keys(open, salt, small, FORMAT_100);

    KeyInput in;
    in.usephrase = true;
    in.phrase.assign(phrase, phrase + sizeof phrase - 1);
    secret(in.phrase.data(), in.phrase.size());
    KeyMaterial km = derive_keys(in, salt, small, FORMAT_100);
    declassify(km.tweakkey, sizeof km.tweakkey);
    declassify(km.mackey, sizeof km.mackey);
    declassify(&km.lenmask, 1);
    declassify(in.phrase.data(), in.phrase.size());
    expect(memcmp(km.tweakkey, want.tweakkey, 32) == 0 &&
           memcmp(km.mackey, want.mackey, 32) == 0 && km.lenmask == want.lenmask, "Argon2i key derivation");
  }
  // The same in formats 1.3.0 and 1.4.0: 64 bytes of Argon2i output, the 32-byte salt and the nonces, and n in
  // format 1.4.0.
  for (Format format : { FORMAT_130, FORMAT_140 }) {
    const uint8_t phrase[] = "a secret phrase of twenty+ characters";
    uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
    fill(salt, sizeof salt, 55);
    fill(nonces, sizeof nonces, 56);
    const KdfParams small = { 10, 3, 2, KDF_ARGON2I };
    auto derive = [&](const KeyInput &k) {
      return format == FORMAT_130 ? derive_keys_130(k, salt, nonces, small) : derive_keys_140(k, salt, DEFAULT_LEVEL, nonces, small);
    };
    KeyInput open;
    open.usephrase = true;
    open.phrase.assign(phrase, phrase + sizeof phrase - 1);
    KeyMaterial130 want = derive(open);

    KeyInput in;
    in.usephrase = true;
    in.phrase.assign(phrase, phrase + sizeof phrase - 1);
    secret(in.phrase.data(), in.phrase.size());
    KeyMaterial130 km = derive(in);
    declassify(km.tweakkey, sizeof km.tweakkey);
    declassify(km.mackey, sizeof km.mackey);
    declassify(&km.lenmask, 1);
    declassify(in.phrase.data(), in.phrase.size());
    expect(memcmp(km.tweakkey, want.tweakkey, sizeof km.tweakkey) == 0 &&
           memcmp(km.mackey, want.mackey, sizeof km.mackey) == 0 && km.lenmask == want.lenmask,
           format == FORMAT_130 ? "Argon2i key derivation, format 1.3.0" : "Argon2i key derivation, format 1.4.0");
  }

  // The canonical form of a phrase, with the line secret. phrase_scan is all of canonical_phrase but
  // its branches on what may be public: whether the phrase can be used, and the length of its
  // canonical form. The answer is compared with the one of a run that has no secrets.
  {
    SecretBuf lines[8];
    append_text(lines[0], "correct horse battery staple, twenty and more");
    append_text(lines[1], "Stra");  // Latin, Greek, Japanese, and a character outside the BMP
    append_utf8(lines[1], { 0xDF, 'e', ' ', 0x3A9, 0x3BC, 0x3AD, 0x3B3, 0x3B1, ' ', 0x65E5, 0x672C, 0x8A9E, 0x306E, 0x30C6, 0x30B9, 0x30C8, ' ', 0x1D11E });
    append_text(lines[1], " and twenty more");
    // Marks out of their order, a mark that is blocked, the longest decomposition, Hangul as syllables
    // and as jamo, full-width and half-width forms, invisible characters, spaces and a CR at the end.
    append_utf8(lines[2], { 'a', 0x315, 0x300, 0x5AE, 'b', ' ', 'e', 0x301, 0x301, ' ', 0xFDFA, ' ', 0xD55C, 0xAE00, ' ', 0x1112, 0x1161, 0x11AB, ' ',
                            0xFF21, 0xFF76, 0xFF9E, 0x200B, 0xAD, 'x', 0x200D, 0x301, 0xA0, 0x3000, ' ', ' ', '\r' });
    append_text(lines[3], "not UTF-8 \xC3\x28 in a phrase of some length");
    append_text(lines[4], "a control \x09 character in a phrase of some length");
    append_utf8(lines[5], { 's', 'h', 'o', 'r', 't', ' ', 0xE9 });
    for (int i = 0; i <= PHRASE_MAX; i++) lines[6].push_back((uint8_t)('a' + i % 26));  // one character too many
    append_utf8(lines[7], { 0xD55C, 0x11A8, ' ', 0xAC00, 0x11A8, ' ', 0x1100, 0x1161, ' ', 0x9C7, 0x9BE, ' ', 0x1E9B, 0x323, ' ', 0x301, 'A', 0x30A, ' ', 0x958, 0x344 });
    append_text(lines[7], " and enough to make twenty");
    const PhraseFault want_fault[8] = { PHRASE_OK, PHRASE_OK, PHRASE_OK, PHRASE_NOT_UTF8, PHRASE_CONTROL, PHRASE_SHORT, PHRASE_LONG, PHRASE_OK };
    for (int k = 0; k < 8; k++) {
      SecretBuf want = lines[k], out;
      const PhraseFault fault = canonical_phrase(want);
      expect(fault == want_fault[k], "canonical form of a phrase: what is refused");
      PhraseScan r;
      secret(lines[k].data(), lines[k].size());
      phrase_scan(lines[k].data(), lines[k].size(), out, r);
      declassify(&r, sizeof r);
      declassify(out.data(), out.size());
      declassify(lines[k].data(), lines[k].size());
      const PhraseFault got = r.line_too_long ? PHRASE_LONG : r.not_utf8 ? PHRASE_NOT_UTF8 : r.control ? PHRASE_CONTROL : r.too_long ? PHRASE_LONG : r.too_short ? PHRASE_SHORT : PHRASE_OK;
      expect(got == fault, "canonical form of a secret phrase: the fault");
      if (got == PHRASE_OK) expect(r.len == want.size() && memcmp(out.data(), want.data(), r.len) == 0, "canonical form of a secret phrase");
    }
  }

  // A line of a Windows console, UTF-16 with pairs and halves of pairs, becomes UTF-8.
  {
    uint16_t line[] = { 'p', 'h', 'r', 0xE9, 0x3A9, 0x65E5, 0xD834, 0xDD1E, 0xD800, 'x', 0xDC00, 0xDC00, 0xD834, 0xD834, 0xDD1E, 0x7FF, 0x800, 0xFFFF, 0xDBFF, 0xDFFF, 0xD800 };
    const size_t n = sizeof line / sizeof line[0];
    SecretBuf want, got;
    const size_t want_len = utf16_to_utf8(line, n, want);
    secret(line, sizeof line);
    size_t len = utf16_to_utf8(line, n, got);
    declassify(&len, sizeof len);
    declassify(got.data(), got.size());
    declassify(line, sizeof line);
    expect(len == want_len && len == 46 && memcmp(got.data(), want.data(), len) == 0, "UTF-16 to UTF-8 of a secret line");
  }

  if (fails) return 1;
  puts("ok: no branch or address depends on a secret in ChaCha20, SHA-256, SHA-512, HMAC, BLAKE2b, ct_equal, the hex decoder, key derivation (key file, and a phrase through Argon2i), the cipher and seal in the three formats; "
       "nor on the phrase in its canonical form and in the UTF-8 of a console line");
  return 0;
}
