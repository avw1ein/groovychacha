// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Unit tests for the hash primitives, the cipher and the handling of text from outside.
#define _CRT_SECURE_NO_WARNINGS  // getenv is fine here
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
#include <algorithm>

#include "armor.h"
#include "blake2b.h"
#include "chacha20.h"
#include "common.h"
#include "container.h"
#include "crc32.h"
#include "kdf.h"
#include "keys.h"
#include "platform.h"
#include "groovychacha_cipher.h"
#include "sha512.h"
#include "test_os.h"
#include "text.h"
#include "text_reference.h"
#include "unicode_tables.h"

static std::string hex(const uint8_t *p, size_t n)
{
  static const char d[] = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
  return s;
}

static void unhex(const char *s, uint8_t *out, size_t n)
{
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    for (int k = 0; k < 2; k++) {
      char c = s[2 * i + k];
      v = v * 16 + (unsigned)(c >= 'a' ? c - 'a' + 10 : c >= 'A' ? c - 'A' + 10 : c - '0');
    }
    out[i] = (uint8_t)v;
  }
}

static int fails;

// MB/s of ChaCha20 keystream into memory, 64 blocks per call, measured for a tenth of a second.
static double chacha20_speed(bool vector)
{
  Buf keys(64 * 32), out(64 * 64);
  uint8_t nonce[12];
  randbytes(keys.data(), keys.size());
  randbytes(nonce, sizeof nonce);
  const auto t0 = std::chrono::steady_clock::now();
  double seconds = 0;
  size_t bytes = 0;
  uint32_t counter = 0;
  while (seconds < 0.1) {
    for (int i = 0; i < 16; i++, counter += 64) chacha20_blocks(keys.data(), counter, nonce, out.data(), 64, vector);
    bytes += 16 * out.size();
    seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  }
  return (double)bytes / 1e6 / seconds;
}

// Megabytes a second of the compression of SHA-512, over 0.1 s.
static double sha512_speed(bool instructions)
{
  Buf m(64 * 128);
  uint64_t h[8] = {0};
  randbytes(m.data(), m.size());
  const auto t0 = std::chrono::steady_clock::now();
  double seconds = 0;
  size_t bytes = 0;
  while (seconds < 0.1) {
    for (int i = 0; i < 16; i++) sha512_compress(h, m.data(), 64, instructions);
    bytes += 16 * m.size();
    seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  }
  return (double)bytes / 1e6 / seconds;
}

// ChaCha20 under one key from the counter on, as RFC 8439 section 2.4 runs it: every block of the call
// gets the same key. Sixteen blocks are run whatever n is, so the vector code (8 or 4 blocks at once)
// runs too; the first n bytes of keystream are XORed into p, or written there when p holds zeros.
static void chacha20_stream(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t *p, size_t n, bool vector)
{
  uint8_t keys[16 * 32], ks[16 * 64];
  for (int k = 0; k < 16; k++) memcpy(keys + 32 * k, key, 32);
  chacha20_blocks(keys, counter, nonce, ks, 16, vector);
  for (size_t i = 0; i < n && i < sizeof ks; i++) p[i] ^= ks[i];
}

static int diffbits(const uint8_t *a, const uint8_t *b, int n)
{
  int c = 0;
  for (int i = 0; i < n; i++)
    for (unsigned x = a[i] ^ b[i]; x; x >>= 1) c += x & 1;
  return c;
}

static void check(const char *name, const std::string &got, const char *want)
{
  if (got != want) { printf("FAIL: %s\n  got  %s\n  want %s\n", name, got.c_str(), want); fails++; }
}

static std::string blake2b(const std::string &m, size_t n)
{
  Blake2b b(n);
  uint8_t o[64];
  b.update((const uint8_t *)m.data(), m.size());
  b.final(o);
  return hex(o, n);
}

static std::string sha512(const std::string &m)
{
  Sha512 s;
  uint8_t o[64];
  s.update((const uint8_t *)m.data(), m.size());
  s.final(o);
  return hex(o, 64);
}

static std::string a2(const char *pw, const char *salt, uint32_t m, uint32_t t, uint32_t p, uint32_t variant = KDF_ARGON2ID)
{
  SecretBuf b = argon2(variant, (const uint8_t *)pw, strlen(pw), (const uint8_t *)salt, strlen(salt), m, t, p, 32);
  return hex(b.data(), b.size());
}

// Error messages go to stderr; the tests that provoke them keep the output readable.
struct QuietStderr {
  intptr_t saved;
  QuietStderr() : saved(silence_stderr()) {}
  ~QuietStderr() { restore_stderr(saved); }
};

// The ExitError code that fn() throws, or -1 if it returns.
template <class F>
static int exit_code(F fn)
{
  QuietStderr q;
  try { fn(); } catch (const ExitError &e) { return e.code; }
  return -1;
}

// The sanitizers replace mlock by a call that succeeds and locks nothing.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define SANITIZED 1
#endif
#endif

#ifdef _WIN32
const size_t STACK_LEFT_MAX = 80;
#else
const size_t STACK_LEFT_MAX = 16;
#endif

// Leaves a pattern in a large stack frame, and counts how much of it a frame of the same size
// finds in uninitialised memory at the same place.
GROOVYCHACHA_NOINLINE static void leave_pattern()
{
  volatile uint8_t junk[30000];
  for (size_t i = 0; i < sizeof junk; i++) junk[i] = 0xA7;
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#endif
GROOVYCHACHA_NOINLINE static size_t find_pattern()
{
  volatile uint8_t probe[30000];  // read on purpose before it is written
  size_t n = 0;
  for (size_t i = 0; i < sizeof probe; i++) n += probe[i] == 0xA7;
  return n;
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

static std::string write_temp(const std::string &text)
{
  std::string name = temp_file_name();
  FileHandle f = open_output(name);
  if (f != NO_FILE) {
    write_output(f, (const uint8_t *)text.data(), text.size());
    close_file(f);
  }
  return name;
}

// UTF-8 of a list of code points; the tests name every character by its number, so that this
// file stays ASCII.
static std::string utf8(std::initializer_list<uint32_t> cps)
{
  std::string s;
  for (uint32_t c : cps) {
    if (c < 0x80) s += (char)c;
    else if (c < 0x800) { s += (char)(0xC0 | (c >> 6)); s += (char)(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) { s += (char)(0xE0 | (c >> 12)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
    else { s += (char)(0xF0 | (c >> 18)); s += (char)(0x80 | ((c >> 12) & 0x3F)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
  }
  return s;
}

// ASCII text as UTF-16 with a byte order mark.
static std::string utf16(const std::string &ascii, bool little_endian)
{
  std::string s = little_endian ? "\xFF\xFE" : "\xFE\xFF";
  for (char c : ascii) {
    if (!little_endian) s += '\0';
    s += c;
    if (little_endian) s += '\0';
  }
  return s;
}

static std::string replace_all(std::string s, const std::string &from, const std::string &to)
{
  for (size_t pos = 0; (pos = s.find(from, pos)) != std::string::npos; pos += to.size()) s.replace(pos, from.size(), to);
  return s;
}

// canonical_phrase on a copy of `in`: the fault, and in `out` the canonical bytes.
static PhraseFault canon(const std::string &in, std::string &out)
{
  SecretBuf s(in.begin(), in.end());
  PhraseFault f = canonical_phrase(s);
  out.assign(s.begin(), s.end());
  return f;
}

// A generator for test inputs: the same numbers on every system.
static uint64_t test_random(uint64_t &state)
{
  state ^= state >> 12;
  state ^= state << 25;
  state ^= state >> 27;
  return state * 0x2545F4914F6CDD1Dull;
}

// A code point that the normalisation has something to do with, or any other.
static uint32_t test_code_point(uint64_t &state)
{
  const uint64_t r = test_random(state);
  const uint32_t pick = (uint32_t)(r >> 32);
  switch (r % 12) {
    case 0: return UNI_DECOMP[pick % (sizeof UNI_DECOMP / sizeof UNI_DECOMP[0])].cp;
    case 1: { const UniClass &c = UNI_CCC[pick % (sizeof UNI_CCC / sizeof UNI_CCC[0])]; return c.first + (pick >> 12) % (c.last - c.first + 1); }
    case 2: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].first;
    case 3: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].second;
    case 4: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].composed;
    case 5: return 0xAC00 + pick % 11172;
    case 6: return 0x1100 + pick % 0x100;
    case 7: { const UniRange &g = UNI_IGNORABLE[pick % (sizeof UNI_IGNORABLE / sizeof UNI_IGNORABLE[0])]; return g.first + (pick >> 12) % (g.last - g.first + 1); }
    case 8: return 0x20;
    case 9: return 0x21 + pick % 0x5E;
    case 10: { const uint32_t c = pick % 0x110000; return c >= 0xD800 && c < 0xE000 ? 0x41 : c; }
    default: return 0x300 + pick % 0x70;
  }
}

static std::string utf8_of(uint32_t c) { return utf8({ c }); }

// The program's normaliser and the plain one of the tests on the same code points, both ways.
static bool same_normal_form(const std::vector<uint32_t> &in)
{
  for (int drop = 0; drop < 2; drop++) {
    CodePoints got(in.begin(), in.end()), want(in.begin(), in.end());
    normalize(got, drop != 0);
    reference::normalize(want, drop != 0);
    if (got != want) return false;
  }
  return true;
}

// The same for the canonical form of a phrase: the fault, and the bytes of a phrase that can be used.
static bool same_canonical_form(const std::string &in)
{
  SecretBuf got(in.begin(), in.end()), want(in.begin(), in.end());
  const PhraseFault f = canonical_phrase(got), w = reference::canonical_phrase(want);
  return f == w && (f != PHRASE_OK || got == want);
}

static void hash32(Sha512 &h, uint32_t v)
{
  const uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
  h.update(b, 4);
}

int main()
{
  check("blake2b abc", blake2b("abc", 64),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
  check("blake2b empty", blake2b("", 64),
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
  check("blake2b abc 20 bytes", blake2b("abc", 20), "384264f676f39536840523f284921cdc68b6846b");
  {
    std::string m;
    for (int i = 0; i < 300; i++) m += (char)i;
    check("blake2b three blocks", blake2b(m, 64),
          "d9cf5983dc6b34c0fa1f0226926855ad3eccd2bcdcd8f8053b9a80664d33b5afcc32fd21c70ea14f4ef50ca97c3203c4d1803159f0e01bb6cb1d1c83db52b63c");
    check("blake2b exactly one block", blake2b(m.substr(0, 128), 64),
          "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115");
    uint8_t l[100];
    blake2b_long(l, 100, (const uint8_t *)"abc", 3);
    check("argon2 H' 100 bytes", hex(l, 100),
          "4c9ba23bcafae5e571a5d41673bb8084a4a1de2688416ed390f669d33d364f3d4d9bfa7fe762680c6b2362711c4ce5b2c60ddcd14c1277ec1369c79f44c28966"
          "98a2b0773a3ce2e410532fa7c72f0bb61ccca0c24c362f337555cbf2998f2d3601be70d1");
  }

  // SHA-512: the examples of FIPS 180-4 (one block, two blocks) and the empty message, one million times "a",
  // and HMAC-SHA-512 with the test cases 2 and 6 of RFC 4231.
  check("sha512 empty", sha512(""),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
  check("sha512 abc", sha512("abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  check("sha512 two blocks", sha512("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
  check("sha512 a million a", sha512(std::string(1000000, 'a')),
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");

  // The padding at every fill of the last block: the hash of the hashes of 257 messages of 0 to 256 bytes, byte i
  // of the message of n bytes being 7i + n mod 256. The value is that of Python's hashlib.
  {
    std::string all;
    for (int n = 0; n <= 256; n++) {
      Sha512 s;
      uint8_t m[256], o[64];
      for (int i = 0; i < n; i++) m[i] = (uint8_t)(7 * i + n);
      s.update(m, (size_t)n);
      s.final(o);
      all.append((const char *)o, sizeof o);
    }
    check("sha512 of 0 to 256 bytes", sha512(all),
          "3138757684caea1cb7fd3c1c5b41d9346c262bcdc8de8a6959c1c3c667cd19a3fca271650ba06211ff63294e86545242edf2f737cb3ec0a2fe6afbd97512efd8");
  }

  // The two implementations of the compression give the same state, for random states and blocks.
  const bool sha_ins = sha512_instructions_available();
  if (sha_ins) {
    for (int t = 0; t < 10000; t++) {
      uint64_t x[8], y[8];
      uint8_t m[8 * 128], r;
      randbytes((uint8_t *)x, sizeof x);
      randbytes(m, sizeof m);
      randbytes(&r, 1);
      memcpy(y, x, sizeof y);
      const size_t blocks = 1 + r % 8;
      sha512_compress(x, m, blocks, false);
      sha512_compress(y, m, blocks, true);
      if (memcmp(x, y, sizeof x)) { printf("FAIL: sha512: portable code and SHA-512 instructions differ (%zu blocks)\n", blocks); fails++; break; }
    }
  } else {
    puts("skipped: SHA-512 portable code against the SHA-512 instructions (the build or the CPU has none)");
    // The fallback to the portable code is silent, so a runner whose CPU has the instructions says so.
    const char *expected = getenv("GROOVYCHACHA_EXPECT_SHA512");
    if (expected && strcmp(expected, "1") == 0) { puts("FAIL: GROOVYCHACHA_EXPECT_SHA512=1 says that this CPU has the SHA-512 instructions, and the program does not use them"); fails++; }
  }
  printf("info: SHA-512 compression: portable code %.0f MB/s", sha512_speed(false));
  if (sha_ins) printf(", SHA-512 instructions %.0f MB/s (what the program uses here)\n", sha512_speed(true));
  else puts(" (what the program uses here: the build or the CPU has no SHA-512 instructions)");

  uint8_t mac512[64];
  const std::string msg = "what do ya want for nothing?";
  Hmac512((const uint8_t *)"Jefe", 4).mac((const uint8_t *)msg.data(), msg.size(), mac512);
  check("hmac-sha512 rfc4231 #2", hex(mac512, 64),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
  const std::string longmsg = "Test Using Larger Than Block-Size Key - Hash Key First";
  Hmac512(Buf(131, 0xaa).data(), 131).mac((const uint8_t *)longmsg.data(), longmsg.size(), mac512);
  check("hmac-sha512 rfc4231 #6", hex(mac512, 64),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");

  // Argon2id: the RFC 9106 vector (with secret and associated data) and the reference
  // implementation's test vectors (phc-winner-argon2, src/test.c, version 0x13).
  {
    std::string pw(32, '\x01');
    uint8_t salt[16], sec[8], ad[12];
    memset(salt, 2, sizeof salt); memset(sec, 3, sizeof sec); memset(ad, 4, sizeof ad);
    SecretBuf o = argon2id((const uint8_t *)pw.data(), pw.size(), salt, sizeof salt, 32, 3, 4, 32, sec, sizeof sec, ad, sizeof ad);
    check("argon2id rfc9106", hex(o.data(), o.size()), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
  }
  check("argon2id m=256 t=2 p=1", a2("password", "somesalt", 256, 2, 1), "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe");
  check("argon2id m=256 t=2 p=2", a2("password", "somesalt", 256, 2, 2), "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037");
  check("argon2id m=64 MiB t=1 p=1", a2("password", "somesalt", 65536, 1, 1), "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98");
  check("argon2id m=64 MiB t=2 p=1", a2("password", "somesalt", 65536, 2, 1), "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
  check("argon2id m=64 MiB t=4 p=1", a2("password", "somesalt", 65536, 4, 1), "9025d48e68ef7395cca9079da4c4ec3affb3c8911fe4f86d1a2520856f63172c");
  check("argon2id other password", a2("differentpassword", "somesalt", 65536, 2, 1), "0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde");
  check("argon2id other salt", a2("password", "diffsalt", 65536, 2, 1), "bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c");

  // Argon2i: the RFC 9106 section 5.2 vector, the reference implementation's m=64 MiB t=2 vector and two
  // more computed with argon2-cffi (the reference C library), one of them with the passes and lanes
  // shape of our mode. The same input under the other variant must give another result.
  {
    std::string pw(32, '\x01');
    uint8_t salt[16], sec[8], ad[12];
    memset(salt, 2, sizeof salt); memset(sec, 3, sizeof sec); memset(ad, 4, sizeof ad);
    SecretBuf o = argon2(KDF_ARGON2I, (const uint8_t *)pw.data(), pw.size(), salt, sizeof salt, 32, 3, 4, 32, sec, sizeof sec, ad, sizeof ad);
    check("argon2i rfc9106", hex(o.data(), o.size()), "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");
  }
  check("argon2i m=256 t=2 p=1", a2("password", "somesalt", 256, 2, 1, KDF_ARGON2I), "89e9029f4637b295beb027056a7336c414fadd43f6b208645281cb214a56452f");
  check("argon2i m=64 MiB t=2 p=1", a2("password", "somesalt", 65536, 2, 1, KDF_ARGON2I), "c1628832147d9720c5bd1cfd61367078729f6dfb6f8fea9ff98158e0d7816ed0");
  check("argon2i m=1024 t=3 p=4", a2("password", "somesalt", 1024, 3, 4, KDF_ARGON2I), "3380af9ea4088a6568f235dd5ae23afbfff0ac7ad166df91186d50ddc244e200");
  check("argon2i m=1024 t=6 p=2", a2("differentpassword", "somesalt", 1024, 6, 2, KDF_ARGON2I), "d0af9446f1bc8628ddbb3102b01068cc305ec600489fab446ee65bff3c969ad9");
  if (a2("password", "somesalt", 256, 2, 1, KDF_ARGON2I) == a2("password", "somesalt", 256, 2, 1)) { puts("FAIL: argon2i equals argon2id"); fails++; }

  // Header bounds: the default passes, and each limit is enforced on its own.
  {
    if (!kdf_ok(DEFAULT_KDF)) { puts("FAIL: default KDF parameters rejected"); fails++; }
    if (!kdf_ok(ARGON2I_KDF)) { puts("FAIL: Argon2i KDF parameters rejected"); fails++; }
    if (!kdf_ok(ARGON2ID_KDF) || !kdf_ok(KEYFILE_KDF)) { puts("FAIL: Argon2id KDF parameters rejected"); fails++; }
    // A phrase goes through Argon2i with six passes unless something asks for Argon2id with one, both
    // with 2 GiB and four lanes; a key file container carries the Argon2id bytes.
    auto is = [](const KdfParams &k, uint32_t t, uint32_t variant) { return k.logm == 21 && k.t == t && k.p == 4 && k.variant == variant; };
    if (!is(DEFAULT_KDF, 6, KDF_ARGON2I) || !is(ARGON2I_KDF, 6, KDF_ARGON2I) || !is(ARGON2ID_KDF, 1, KDF_ARGON2ID) || !is(KEYFILE_KDF, 1, KDF_ARGON2ID))
      { puts("FAIL: the KDF parameters of the program"); fails++; }
    KdfParams bad[] = { { 9, 1, 1, 0 }, { 22, 1, 1, 0 }, { 21, 0, 1, 0 }, { 21, 5, 1, 0 }, { 21, 1, 0, 0 }, { 21, 1, 9, 0 },
                        { 21, 2, 4, 1 }, { 21, 9, 4, 1 }, { 9, 6, 4, 1 }, { 22, 6, 4, 1 }, { 21, 6, 0, 1 }, { 21, 6, 9, 1 },  // Argon2i
                        { 21, 1, 4, 2 }, { 21, 6, 4, 255 } };                                                                  // unknown variant
    for (auto &k : bad)
      if (kdf_ok(k)) { printf("FAIL: KDF parameters %u %u %u %u accepted\n", k.logm, k.t, k.p, k.variant); fails++; }
    KdfParams good[] = { { 10, 1, 1, 0 }, { 11, 4, 8, 0 }, { 21, 4, 8, 0 }, { 10, 3, 1, 1 }, { 11, 8, 8, 1 }, { 21, 8, 8, 1 } };
    for (auto &k : good)
      if (!kdf_ok(k)) { printf("FAIL: KDF parameters %u %u %u %u rejected\n", k.logm, k.t, k.p, k.variant); fails++; }
    // What a container may carry when it is read is narrower: the two sets that encryption writes, and
    // nothing that differs from one of them in a single byte.
    if (!kdf_written(ARGON2I_KDF) || !kdf_written(ARGON2ID_KDF) || !kdf_written(DEFAULT_KDF) || !kdf_written(KEYFILE_KDF)) { puts("FAIL: KDF parameters that encryption writes are not taken back"); fails++; }
    KdfParams unwritten[] = { { 20, 1, 4, 0 }, { 21, 2, 4, 0 }, { 21, 1, 3, 0 }, { 21, 1, 4, 1 }, { 20, 6, 4, 1 }, { 21, 5, 4, 1 }, { 21, 6, 5, 1 }, { 21, 6, 4, 0 } };
    for (auto &k : good)
      if (kdf_written(k)) { printf("FAIL: KDF parameters %u %u %u %u count as written\n", k.logm, k.t, k.p, k.variant); fails++; }
    for (auto &k : unwritten)
      if (kdf_written(k)) { printf("FAIL: KDF parameters %u %u %u %u count as written\n", k.logm, k.t, k.p, k.variant); fails++; }
  }

  // CRC-32 (IEEE 802.3, as in zlib): the standard check value for "123456789" is 0xCBF43926 after the
  // final inversion, which the class leaves to the armor code.
  {
    Crc32 crc;
    for (const char *p = "123456789"; *p; p++) crc.update((uint8_t)*p);
    char got[9];
    snprintf(got, sizeof got, "%08x", crc.value() ^ 0xFFFFFFFFu);
    check("crc32 check value", got, "cbf43926");
  }

  // ChaCha20 against RFC 8439: the quarter round of section 2.1.1, the block function of section 2.3.2
  // and the five vectors of appendix A.1, the encryption of section 2.4.2 and the three vectors of
  // appendix A.2. The portable code always, and the vector code where the build and the CPU have it.
  {
    uint32_t a = 0x11111111, b = 0x01020304, c = 0x9b8d6f43, d = 0x01234567;
    chacha20_quarter_round(a, b, c, d);
    if (a != 0xea2a92f4 || b != 0xcb1cf8ce || c != 0x4581472e || d != 0x5881c4bb) { puts("FAIL: chacha20 quarter round"); fails++; }

    const bool vec = chacha20_vector_available();
    // A plain text of nullptr is a block of keystream: 64 zero bytes in.
    struct { const char *name, *key, *nonce; uint32_t counter; const char *plain, *cipher; } v[] = {
      { "section 2.3.2", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "000000090000004a00000000", 1,
        nullptr,
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2"
        "b5129cd1de164eb9cbd083e8a2503c4e" },
      { "section 2.4.2", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "000000000000004a00000000", 1,
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20496620492063"
        "6f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e",
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357"
        "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d" },
      { "A.1 #1", "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 0,
        nullptr,
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a37"
        "6a43b8f41518a11cc387b669b2ee6586" },
      { "A.1 #2", "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 1,
        nullptr,
        "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed29b721769ce64e43d57133b074d839d5"
        "31ed1f28510afb45ace10a1f4b794d6f" },
      { "A.1 #3", "0000000000000000000000000000000000000000000000000000000000000001", "000000000000000000000000", 1,
        nullptr,
        "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a8eca00bbb4a73bdad192b5c42f73f2fd"
        "4e273644c8b36125a64addeb006c13a0" },
      { "A.1 #4", "00ff000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 2,
        nullptr,
        "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca13b25aa26cb4a648cb9b9d1be65b2c09"
        "24a66c54d545ec1b7374f4872e99f096" },
      { "A.1 #5", "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000002", 0,
        nullptr,
        "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c78a970e0e955c14f3a88e741b97c286f7"
        "5f8fc299e8148362fa198a39531bed6d" },
      { "A.2 #1", "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 0,
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000",
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a37"
        "6a43b8f41518a11cc387b669b2ee6586" },
      { "A.2 #2", "0000000000000000000000000000000000000000000000000000000000000001", "000000000000000000000002", 1,
        "416e79207375626d697373696f6e20746f20746865204945544620696e74656e6465642062792074686520436f6e7472"
        "696275746f7220666f72207075626c69636174696f6e20617320616c6c206f722070617274206f6620616e2049455446"
        "20496e7465726e65742d4472616674206f722052464320616e6420616e792073746174656d656e74206d616465207769"
        "7468696e2074686520636f6e74657874206f6620616e204945544620616374697669747920697320636f6e7369646572"
        "656420616e20224945544620436f6e747269627574696f6e222e20537563682073746174656d656e747320696e636c75"
        "6465206f72616c2073746174656d656e747320696e20494554462073657373696f6e732c2061732077656c6c20617320"
        "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e69636174696f6e73206d61646520617420616e"
        "792074696d65206f7220706c6163652c207768696368206172652061646472657373656420746f",
        "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec2a97948bd3722915c8f3d337f7d37005"
        "0e9e96d647b7c39f56e031ca5eb6250d4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950"
        "42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85ad00f8449ed8f72d0d662ab052691ca66"
        "424bc86d2df80ea41f43abf937d3259dc4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b"
        "0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6ccc3aaf9f3979c92b3720fc88dc95ed84"
        "a1be059c6499b9fda236e7e818b04b0bc39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f"
        "5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e698ced759c3ff9b6477338f3da4f9cd85"
        "14ea9982ccafb341b2384dd902f3d1ab7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221" },
      { "A.2 #3", "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", "000000000000000000000002", 42,
        "2754776173206272696c6c69672c20616e642074686520736c6974687920746f7665730a446964206779726520616e64"
        "2067696d626c6520696e2074686520776162653a0a416c6c206d696d737920776572652074686520626f726f676f7665"
        "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
        "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf166d3df2d721caf9b21e5fb14c616871"
        "fd84c54f9d65b283196c7fe4f60553ebf39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77"
        "04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1" },
    };
    for (int path = 0; path < (vec ? 2 : 1); path++) {
      const bool vector = path == 1;
      for (auto &t : v) {
        uint8_t k[32], n[12];
        unhex(t.key, k, 32);
        unhex(t.nonce, n, 12);
        const size_t len = strlen(t.cipher) / 2;
        Buf x(len, 0);
        if (t.plain) unhex(t.plain, x.data(), len);
        chacha20_stream(k, n, t.counter, x.data(), len, vector);
        check((std::string("chacha20 ") + (vector ? "(vector) " : "(portable) ") + t.name).c_str(), hex(x.data(), len), t.cipher);
      }
    }

    // The two implementations give the same bytes, for random keys, nonces and lengths, and counters
    // that run over 2^32 within a call.
    if (vec) {
      for (int t = 0; t < 1000; t++) {
        uint8_t keys[40 * 32], nonce[12], x[40 * 64], y[40 * 64], r[5];
        randbytes(keys, sizeof keys);
        randbytes(nonce, sizeof nonce);
        randbytes(r, sizeof r);
        const size_t n = 1 + r[0] % 40;
        uint32_t counter = (uint32_t)r[1] | (uint32_t)r[2] << 8 | (uint32_t)r[3] << 16 | (uint32_t)r[4] << 24;
        if (t % 4 == 0) counter = 0xFFFFFFFFu - r[1] % 40;
        chacha20_blocks(keys, counter, nonce, x, n, false);
        chacha20_blocks(keys, counter, nonce, y, n, true);
        if (memcmp(x, y, 64 * n)) { printf("FAIL: chacha20: portable and vector code differ (%zu blocks from counter %08x)\n", n, counter); fails++; break; }
      }
    } else {
      puts("skipped: ChaCha20 portable code against the vector code (the build or the CPU has none)");
    }

    // A changed bit of the key changes about half of the keystream block.
    {
      uint8_t key[32], alt[32], nonce[12], base[64], x[64];
      randbytes(key, sizeof key);
      randbytes(nonce, sizeof nonce);
      chacha20_blocks(key, 7, nonce, base, 1);
      for (int bit = 0; bit < 256; bit += 5) {
        memcpy(alt, key, sizeof alt);
        alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
        chacha20_blocks(alt, 7, nonce, x, 1);
        const int bits = diffbits(base, x, 64);
        if (bits < 192 || bits > 320) { printf("FAIL: chacha20 key bit %d changes %d of 512 keystream bits\n", bit, bits); fails++; }
      }
    }

    printf("info: ChaCha20 keystream into memory: portable code %.0f MB/s", chacha20_speed(false));
    if (vec) printf(", vector code %.0f MB/s (what the program uses here)\n", chacha20_speed(true));
    else puts(" (what the program uses here: the build or the CPU has no vector code)");
  }

  uint8_t key[NL][8];
  randbytes(&key[0][0], KEY_LEN);

  // The container must draw a fresh salt and fresh nonces every time: equal input never yields a shared
  // cipher instance, which is what keeps every segment a single use of its three keys.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf f1 = msg, f2 = msg;
    seal(f1, ki, DEFAULT_LEVEL, KEYFILE_KDF);
    seal(f2, ki, DEFAULT_LEVEL, KEYFILE_KDF);
    size_t want = HDR_LEN + BLOCK_LEN * (msg.size() / BLOCK_LEN + 1) + TAG_LEN;
    if (f1.size() != want || memcmp(f1.data(), MAGIC, 4) != 0 || f1[7] != 0) { puts("FAIL: container format"); fails++; }
    if (!memcmp(&f1[9], &f2[9], SALT_LEN)) { puts("FAIL: salt repeated"); fails++; }
    if (diffbits(&f1[9 + SALT_LEN], &f2[9 + SALT_LEN], NONCE_LEN) < 20) { puts("FAIL: nonce repeated"); fails++; }
    if (diffbits(&f1[HDR_LEN], &f2[HDR_LEN], BLOCK_LEN) < 160) { puts("FAIL: first blocks related across encryptions"); fails++; }
    // In-place sealing must leave no plaintext in the buffer: search the whole container for a
    // 16-byte window of the message (a random message cannot occur in ciphertext by chance).
    for (size_t i = 0; i + 16 <= f1.size(); i++)
      if (!memcmp(&f1[i], msg.data(), 16) || !memcmp(&f1[i], msg.data() + msg.size() - 16, 16)) { puts("FAIL: plaintext left in sealed buffer"); fails++; break; }
    unseal(f1, ki);
    unseal(f2, ki);
    if (f1 != msg || f2 != msg) { puts("FAIL: seal/unseal round trip"); fails++; }
  }

  // Phrase mode through the container with small KDF parameters: the header carries them. unseal
  // refuses them (error 13, nothing touched), because no encryption writes them; with any_kdf, which
  // is for tests like this one, it runs what the header says.
  {
    KeyInput ki;
    ki.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    ki.phrase.assign(phr, phr + strlen(phr));
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    Buf f = msg;
    KdfParams small = { 10, 1, 1, KDF_ARGON2ID };
    seal(f, ki, DEFAULT_LEVEL, small);
    if (f[4] != 10 || f[5] != 1 || f[6] != 1 || f[7] != 0) { puts("FAIL: KDF parameters not in header"); fails++; }
    Buf refused = f;
    if (exit_code([&] { unseal(refused, ki); }) != 13 || refused != f) { puts("FAIL: a container with a 1 MiB table is not refused"); fails++; }
    ki.any_kdf = true;
    unseal(f, ki);
    if (f != msg) { puts("FAIL: phrase seal/unseal round trip"); fails++; }

    // Argon2i: the variant is in the header, unseal needs nothing else, and flipping the byte (to the
    // other variant, or to an unknown one) is error 13 and never a decryption.
    Buf fi = msg;
    KdfParams small_i = { 10, 3, 1, KDF_ARGON2I };
    seal(fi, ki, DEFAULT_LEVEL, small_i);
    if (fi[4] != 10 || fi[5] != 3 || fi[6] != 1 || fi[7] != 1) { puts("FAIL: Argon2i parameters not in header"); fails++; }
    Buf tampered = fi;
    for (uint8_t v : { (uint8_t)0, (uint8_t)2 }) {
      tampered[7] = v;
      Buf t = tampered;
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: variant byte %u accepted\n", v); fails++; }
    }
    unseal(fi, ki);
    if (fi != msg) { puts("FAIL: Argon2i seal/unseal round trip"); fails++; }
  }

  // Errors are exceptions, so the destructors on the way out wipe the keys and the data.
  {
    Buf junk(HDR_LEN + BLOCK_LEN + TAG_LEN, 0x42);
    memcpy(junk.data(), MAGIC, 4);
    junk[4] = 21; junk[5] = 1; junk[6] = 4; junk[7] = 0; junk[8] = LEVEL_MEDIUM;
    KeyInput ki;
    memcpy(ki.key, key, sizeof key);
    if (exit_code([&] { unseal(junk, ki); }) != 13) { puts("FAIL: unseal of garbage does not throw ExitError 13"); fails++; }
    if (exit_code([] { errorexit(14); }) != 14) { puts("FAIL: errorexit does not throw its code"); fails++; }
  }

  // The format: what its containers look like, and its magic. The levels: which n each name gives, in any case,
  // and none for anything else.
  {
    bool ok = BLOCK_LEN == 64 && SALT_LEN == 32 && STREAMS == 3 && NONCE_LEN == 12 && TAG_LEN == 64 && KEY_LEN == 64 &&
              NL == 8 && HDR_LEN == 77 && !memcmp(MAGIC, "GC\x01\x40", 4) && !strcmp(FORMAT_NAME, "GroovyChaCha 1.4.0") &&
              LEVEL_MAX == 0 && LEVEL_HIGH == 2 && LEVEL_MEDIUM == 8 && DEFAULT_LEVEL == LEVEL_MEDIUM && N_MAX == 16;
    if (!ok) { puts("FAIL: the format, its magic and its levels"); fails++; }
    const struct { const char *name; unsigned n; } levels[] = {
      { "medium", LEVEL_MEDIUM }, { "high", LEVEL_HIGH }, { "max", LEVEL_MAX }, { "MEDIUM", LEVEL_MEDIUM }, { "High", LEVEL_HIGH }, { "mAX", LEVEL_MAX } };
    for (const auto &l : levels) {
      unsigned n = 99;
      if (!level_of_name(l.name, &n) || n != l.n) { printf("FAIL: level_of_name of %s\n", l.name); fails++; }
    }
    for (const char *v : { "", "med", "mediu", "medium ", " high", "max2", "min", "low", "0", "5", "8", "1.4.0", "level=max", "maximum", "h\xc3\xafgh" }) {
      unsigned n = 99;
      if (level_of_name(v, &n) || n != 99) { printf("FAIL: level_of_name takes \"%s\"\n", v); fails++; }
    }
  }

  // unseal takes only the magic of the format. Error 13, with nothing decrypted: another magic, and a
  // container cut short.
  {
    KeyInput ki;
    randbytes(&ki.key[0][0], KEY_LEN);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal(sealed, ki, DEFAULT_LEVEL, KEYFILE_KDF);
    Buf t;
    for (int at = 0; at < 4; at++)
      for (int flip : { 0x01, 0x10, 0x20, 0x30, 0x80 }) {
        t = sealed;
        t[at] ^= (uint8_t)flip;
        if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[4], &sealed[4], sealed.size() - 4) != 0) { printf("FAIL: magic byte %d changed by %02x is not error 13\n", at, flip); fails++; }
      }
    for (size_t n : { (size_t)0, (size_t)3, (size_t)4, (size_t)HDR_LEN, (size_t)(HDR_LEN + TAG_LEN), (size_t)(HDR_LEN + BLOCK_LEN - 1 + TAG_LEN),
                      sealed.size() - 1, sealed.size() - BLOCK_LEN }) {
      t.assign(sealed.begin(), sealed.begin() + n);
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: a container cut to %zu bytes is not error 13\n", n); fails++; }
    }
    // Bytes of the size of a container under the magic, with KDF bytes that encryption writes.
    Buf other(HDR_LEN + BLOCK_LEN + TAG_LEN, 0x42);
    memcpy(other.data(), MAGIC, 4);
    other[4] = 21; other[5] = 1; other[6] = 4; other[7] = 0; other[8] = LEVEL_MEDIUM;
    t = other;
    if (exit_code([&] { unseal(t, ki); }) != 13 || t != other) { puts("FAIL: bytes under the magic are not error 13"); fails++; }
  }

  // Known answers, from an implementation that shares no code with the program (Python's hmac
  // and hashlib, the ChaCha20 of the cryptography package and OpenSSL's Argon2), with the key bytes 0 .. 63,
  // the salt a0 .. bf and the nonces 40 .. 4b, 50 .. 5b and 60 .. 6b of streams A, B and C. n enters the
  // tweak key, and the keys of a segment depend on n through the tweak key only.
  {
    KeyInput ki;
    for (int i = 0; i < KEY_LEN; i++) ki.key[i / 8][i % 8] = (uint8_t)i;
    uint8_t s[SALT_LEN], nonces[STREAMS * NONCE_LEN];
    for (int i = 0; i < SALT_LEN; i++) s[i] = (uint8_t)(0xa0 + i);
    for (int n = 0; n < STREAMS; n++)
      for (int i = 0; i < NONCE_LEN; i++) nonces[NONCE_LEN * n + i] = (uint8_t)(0x40 + 0x10 * n + i);
    static const struct { unsigned n; const char *tweakkey; } tweaks[] = {
      { 0, "6bfd08e92df3b80293edfd34eaf653a79278561d62f8196757a4624c37ce000f07ebf67efbad63f30459d7836dbc3ff1"
        "ce1292c81e432e457ac6d1af4925db59" },
      { 1, "090a412de02851a4e42b18b0fe38bbd5fdc41b2e36e8ceed88af4548a56aafe50e2ab7ae11182f55be2fc5d678c5da20"
        "430bb6ff187feafbb18a6273d47d27a5" },
      { 5, "9242710114626d2e5f333c0f8321ad94c2d4ed3a2859090e93c07c73c0e392a030aa4a2122b04557c84799759e00cb62"
        "c3b89a0e1ca9fc0e3a4cf80f8ba72977" },
      { 8, "dedf7d209ed84f87dbc9ffe8bc074035991e7170b9de4a34ac48f6cae01311d3ff6ea7543db1620a37c3075c2d2a37f4"
        "9a2dc59888b7a267d915ba1ef8243798" },
      { 16, "410c2611e4e267d90a3c98202fc3f32e4f967213a66bbe7fa75bb8c06276056dfb98c0577cbfdb39bfddf052d9a100a3"
        "b06ca348405ffb4ee3d69c6ef3a8ee36" },
    };
    for (const auto &t : tweaks) {
      const KeyMaterial km = derive_keys(ki, s, t.n, nonces, KEYFILE_KDF);
      check(("tweak key, n = " + std::to_string(t.n)).c_str(), hex(km.tweakkey, 64), t.tweakkey);
      check(("MAC key, n = " + std::to_string(t.n)).c_str(), hex(km.mackey, 64),
            "5f6fcc64da02be563f9d1542058099c2634eccc22d5ef4248b5a451252b6bb7288d15b9500508ca0e963882b251e431a"
            "1dc4afd66d5fe6de061fe9dcf08dabd9");
      if (km.lenmask != 0xaa) { printf("FAIL: mask of the length byte, n = %u\n", t.n); fails++; }
    }

    // The keys of segments 0, 1 and 259 under the tweak key of n = 8: A and B of each, the output for key C of
    // segments 0 and 1, and that of segment 259, which is its last half.
    const KeyMaterial km = derive_keys(ki, s, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
    const GroovyChaChaCipher c(km.tweakkey, nonces, s, LEVEL_MEDIUM);
    uint8_t t[64];
    c.keys_ab(0, t);
    check("keys A and B of segment 0", hex(t, 64),
          "4e63168ef3cab0653dd2168c47a01c9078454fcf663f303dc59b4da8fcd8e7a5c38fd466090df62ec1f65776316eb7ce"
          "d3fdb09bb02adcb5a27ab0110bbb28d7");
    c.keys_ab(1, t);
    check("keys A and B of segment 1", hex(t, 64),
          "2d7b431a027dc0fc919f6d7ec55cb41b29ee4580552aba9529c6daacc989b2cba312e039da78b8f346b597936ebed8d7"
          "92471fdcefa7060200409ac421466390");
    c.keys_c(0, t);
    check("key C of segments 0 and 1", hex(t, 64),
          "d2a8871dd62812a936053cd02994349559313aed50ab39ceb23d8cde5fb1b21e233f760d35aeac43ecbff7294e28ae05"
          "a2b7ee4c2960264cbca2377f76ca6f27");
    c.keys_ab(259, t);
    check("keys A and B of segment 259", hex(t, 64),
          "2bb344e3c09ed5d5c4724748682677a9e618230408816082c856b39460315a97e6ef059422f97ea5e790a1f440b717cd"
          "b481ab046c332fb096347244261680eb");
    c.keys_c(129, t);
    check("key C of segments 258 and 259", hex(t, 64),
          "fde0f4e87bb2e2c1de4913eb59d02c692363984f99b94862ed33fb358de01d5524c8c1b965c4568de5d9153cd99e87f5"
          "6bd8fcb1623fd15bcb10254b9bb100c9");

    // Runs of blocks, and back: ten blocks of n = 0 (a call of the vector code and two blocks more); blocks 1
    // to 6 of n = 1, four segments, the odd ones with key C from the last half of its output; blocks 28 to 35 of
    // n = 5 and 252 to 259 of n = 8, across the end of segment 0; and six blocks from block 2^32 - 3, where the
    // counter wraps around, in n = 0, 5 and 8.
    Buf data(640);
    for (size_t i = 0; i < data.size(); i++) data[i] = (uint8_t)(7 * i + 3);
    static const struct { unsigned n; uint64_t first; size_t len; const char *want; } runs[] = {
      { 0, 0, 640,
        "c7ab0f5ce56b4da8d52f6261519dc78a35995cd881fac63186e2dee992cb3a06d4c125a4bd53ca3505354cd0622887ed"
        "e7ab7750d0d2d68438c51560c18ca74d60309299639cdaf83d4f22a8638085c00dd01746e6cd3cf4cf864f317a007527"
        "2eac0a47e6b735b728001f8b622368de313d8ba9a2b83d3c2c6a6e2ed429a41331bcc1884ecb93135959c2eca1c9dd36"
        "cbd22db6114c4dee23f8bfb59f03db1b46ef52d6889626aa90f40eef78381391985c03d8c25d24395770ccd6bae29b1f"
        "33486ec15e184f80f3adc2c565c02f7a71ee3df528a39b1a8339514998954ab49ffed7b7085f6d2c121062b6b02f9d5f"
        "1cd8e54132d572530b0b4e1fff8f233e99c6ad05d40e85eb4f63a52d2056d321a5613bad937fc79ca97cc1e66bfa1da1"
        "3cbbb0d303c699424921bec2a7d968fbaf6b277753cb86863942c9ff08a0f976da943ba9fe62bcef24ef441ee221c18a"
        "f2e639d93bdf2f0946dfafaafbcd6bbdfc0792712e18c14b8bec8d2c72b008531d9378431a26435199832a7d4e7f1907"
        "1e3f244ddf86671f48b74996fc1c456529e8453d32141b683c7c96a1441593b6bfa41fd0cead8ea13673e75dbe41b1dd"
        "98725b5bd3d113ea8916cdf3859a3d0cb170899d3092a3a989013d8797888099df3d5ee8268d081fa4f47c6debcfa037"
        "d6006df7817ac6a1a5579c76b346a4f4fd389c73635a84c2982464d4d343e0fff5d6883e82e25a0ad3726312b58f45f4"
        "f3b66e291d8a8c6d8c8cbcbc5f592c0a5823a992990297f0518e1664c1de36fa3857eaa91b3d4f3593b8ae0484f2d24b"
        "d566870c78a0edfff5df33fd27f231f2c49192c7a4aaf4dd612e6acf7543ba186c7bd6042c7a89c5f652870b63bb74ce"
        "38fad41e64cab60041eaf0d82a86e73c" },
      { 1, 1, 384,
        "19f120975222d5b346e2f8a6b9e8386045f83add2b44e2a4af105ed4f8bdb70a5f393a58c4af333468e24eadbbacfd6b"
        "0afc048ed1940d68faecb780ade70ba54567453541a97e294200cc33f2ed8bd73725a3746e8fb0749a7659b9cc1ce3d8"
        "195a0831a386d0b34582b323a8766e8cbaa1d10f1701de8dffaf1636d4af63935f7444df84cfe5496ea3943c0b65b32d"
        "af1813371f3c29aa92c967f45a701d883813baf16a43d7ddd6b3bbcf9589f71d3f3e4bf73b36d363e612cb50232b023a"
        "619f14ad840820446f2beb4aeb4e597110a93c7381b7e38b6342ec7848bcad9a8a1ce3c1485bde58d5eded9b77a9996b"
        "a47a6f8810f3545fe8b3ca54c0f8f3261a39a82f0e1b020c6f6531cfa5ffd880d71767f61e8cd1d1f9dfde697085a593"
        "87ec002217c75a844034c5707a4877686aa01e3ca29fcd3b9e747c73c9d2faee71910aade82c7953a0b394099a0b2086"
        "2aa94b375284b838e74aeff255207075733890515278eda3d21d8c9fe23b6c0ff03a82d3b60d87d4a22a1b785d82cce2" },
      { 5, 28, 512,
        "0b76800d47a414bf34e93569421f23bc9d33d9f5c9c93d0b628f1343f2f2f066093ec3f63bdd8d71597a34bc46cc75b9"
        "023d01a1da4b4781e7697c25f3707bf30f061f5aa722e22312d6f68f9deb3712285ee26f0b9a3915087d08c61d5e7db6"
        "8538ee5a12977929c5de5d4260006b7ea1662f0f52212e149539fae197e55be9edde59e3e8f2227bd9eda091b5fa91e4"
        "b5eb9c1a90756a08c021ae81374dbc90846fc724e7c60bc33d3bd04c5965815447b358aaaccfe2ee3de7ee8b1ad87e29"
        "abcc6cee2b581cd1efdacef44c0e0c1de2e6d04b7795921b47fea2caf26ca868b551880f15c45804f48eb62c4b24d65d"
        "cedbb4b1ae2b0fbb4aead13937c54afe14da2bf7392b6c87d3fed01449e374a9425d1cdc14d955ac1e2f45f90ddb9cf8"
        "4424fbda8bce7b39aa9dc1f4a37dc42b78877733da2c8b46a07c5004e8bc6aa58160035acf258b04be72692daa22fae4"
        "c8e7b39d3ea700f89d30d0e6345ed823c06dced40f02648b6961ec6a1acd1662d02f55479c76446ac19a2d870373967e"
        "bcc6034188b064c2d7872431bb05e65e0eace8558d8f759a1d1df5fb043334d0c53aca38b273c14d782a3d15abb1034b"
        "5b5c018d2f5d04ab1ad86d9a89f3c20ca0f354aa39bac2f3b84a7124757aaa4ebbc5bef8b7edbdf0693fec5337789466"
        "7a98ea9f767a46a2592b752363aaf9a9f081bc303a1822c70e4d9eb5c782e69b" },
      { 8, 252, 512,
        "3083787218ad355708c1de04e687dc586c826cc7ded5ea57b54ec90f509c59c3eecb398e4e0f5f6e1722826a2ef104a9"
        "9d50469e19abfa864fdecac5da21d54e42007daee57bc9f456f0a90e11c95fb8663d109c9bc0b65e539ac91be56b13b0"
        "f874fbe2e972fe177cc2e1d97e2093dd03e2bd14cde347917663570f90f0dd1770cf03705f76deff6ea560130e22fac6"
        "b864662b7ea5bbb1a04830fc4067120b6c3879e3929d082d21c2993374b7cf8d51d85aeb3e41f59ba0062cb7ab862638"
        "f97a97fecbef8a14ed1f4c361c193142ddbc29e29aa63a021427decfaf0ef998c15b99c1d4961a7d2521e6390570236c"
        "a7f5895e2434fef72b3cb7678ab2ba8fc131b1f3b3e4ac822136d168cec2306be1d0af3ab0ad1fe6221b5b4a53d88d30"
        "5bb324221e8a9a15a8378efb8889ce367da6509c64cdf70a4027f8a919689b6444ee640a38db8c3e0e4b8556b9b1d746"
        "e7fed926542c9de7a9279c7c45f5ef471c6d89f55cdaacc571f91f3c3e927833cd5c874ed07e2d284c79d059814f04a0"
        "a1cb3d4b616b5832ca2062f403b686c52b289f07fdbecf611cbed2a35c09e09f712af6e0dea70e80140a081cc8a85918"
        "d613993e73316cfcb3e0e9e9c19437e22148c4ed17c8bf1051dfcfd8d0e6fa24c383dc02415965e0371ce3f8aaee057b"
        "f8b9587d8d1bc9260180bdf40f58b01c814cd1c47ef71319ae5b3101145c5708" },
      { 0, (1ull << 32) - 3, 384,
        "54c004b2ab6be731b048bf6a941cc1e87918fd5850df66b88b0110a0ea7260a905cf08ff47747d10f3a3eb9865574361"
        "b76a9750b6b9aa393dfe928047e2228b40ed1a4eea5e9415c7fbf6f5abecd94c6ab2f58f21b79366010b7fb677d5bc87"
        "6b2142c11be1f9dd76c354b694fed23c7f85a89876bdd385dfa299cb68264afa01679129be7f46a265177ae70277390e"
        "7592ba36c6a5c179b5c4a855024c5d88c4689f7085d358486fe675843ec36ef1616a77782743022b2543d1e4075f2e39"
        "6f743d5ebe6c74cf16de197e6bbf9be24b64787a3789e93aa5e071a625d64ac3247e0500f4f8d3aa998f141d3faa122a"
        "64c2508a9f74d5425cb76a08783578b0808776f9c43c3d076dc456aafbe3d4128c9ce2184d07db10ef2c2f527dd37bfd"
        "40e722016e39e476c61a3335ac9768c492689e52a86cc4e9eda4e48ecd28ced0c550232468d2977cc707365221b62556"
        "31b123457903f0a28f98e3ecbdae3ebcdeeb72968d243dc1467a7a1c7227231b9fbdb6549c846204af4f5ab83e0fca4b" },
      { 5, (1ull << 32) - 3, 384,
        "c35f43e710afaf3a9a25f4b9761554571d09db2aa8798f2a3e73309c81162003d6d168745a3df3af550602dc3db007fd"
        "e0f183e2d5616304943cd5e17383a08bf314ddb6218ae437fc8114a9cefe2efef297e6927ee98470f991c7e1ea45d2e4"
        "5d40aa17a7fc3d4900414b3a3e2ce70bd88a611962b12af874c78137758c78911304854eb02ce539d96877e7504251d9"
        "5034cd58145c5061c591e058f5fa0699c30d37bb12f2179567733fe2e53a2d8096a258a2c82f999b5589fee69a6def36"
        "34155b975125f88f2c88c32ecd5084fe9d18d6d2d63b394221db965b0e89d820a924607b5693f86ec3e4c94f0c01c41d"
        "1969d92e04345446656ea87a54d1ccc948100f4c5a6dbd5d36df6af19d13c3ddd35c89509e43d60df0de7212bd88e56b"
        "cd2ca2bf5013f420d2c14e0eacd6db184b48d27da7f8081000ab913a055a91ea1b1affbe1be921a09dbd865a96971d00"
        "ed08ca0a6ad4629e0fee4b7c081600923487be8aca34f4b247cab6c94ce82d7a385db33c0dbd0d2dd28ca3ba413e75e2" },
      { 8, (1ull << 32) - 3, 384,
        "c493759cead6a1e200e54315c7d361fb0d202d673327c79fc03bdbd79869f3dd55b16e22d7542493c8c24990a41e59f3"
        "ff34c3f50910d16d8d0d6217d365e653db907710223d14255656f3264aaa99dc7ac3176aa30ee23b414f0b53d3375619"
        "02ceead937ca7dc3c46356d5aee2d6bb24ab789df61c913dd11f140e84d270ce1b2620574bbdea8f2da5e52314e06740"
        "c60d92b4f7fa91d5b4637243e5a3831bd77bc232fcf1faa3fa69d34485eb82c4660d5c66c02f0dfa500ee8263a458b06"
        "488eb4ea83f497b5a0741ca6862e84ea7e4ec272ec9003f712e5c53b575b33d7f56be568da0d2bd4c529c94218199479"
        "bb020d510f2e8ae34dc7c7e462e130c828e67fe6b99fb9438f8a13765f860e0a9f3ae067e4704d6725147c7dffeb511b"
        "fac0437419a4f52fb97d51bd768a0ff25a0008b71420bf993252df3ea87f53b9722e03d493ca3c5af8b1e4884cdd5bcd"
        "3349957c619f28221cfd421a9bff9e3e3b11ccf37c4207a1dc9b38d9daac3ae8c7a3734a09a0f452f76bfa1f7bc2e50e" },
    };
    for (const auto &r : runs) {
      const KeyMaterial k = derive_keys(ki, s, r.n, nonces, KEYFILE_KDF);
      const GroovyChaChaCipher cr(k.tweakkey, nonces, s, r.n);
      Buf run(data.begin(), data.begin() + r.len);
      cr.crypt(run.data(), run.size(), r.first);
      const std::string what = "blocks " + std::to_string(r.first) + " to " + std::to_string(r.first + r.len / 64 - 1) + ", n = " + std::to_string(r.n);
      check(("known answer of " + what).c_str(), hex(run.data(), run.size()), r.want);
      cr.crypt(run.data(), run.size(), r.first);
      if (!std::equal(run.begin(), run.end(), data.begin())) { printf("FAIL: round trip of %s\n", what.c_str()); fails++; }
    }

    // A phrase: K is 64 bytes of Argon2 output, with the salt of the file as the salt of Argon2.
    KeyInput phrase;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    const struct { const char *name; KdfParams kdf; const char *tweakkey, *mackey; uint8_t lenmask; } phrased[] = {
      { "Argon2i", { 10, 3, 1, KDF_ARGON2I },
        "87fbba4bbb46b4af02b91fd5e443b31c168077bb93e5768194206ad157617f1ede42996cfbb3b10d878a88c97531ec7f"
        "88bc6e7db20f9ffdad21e793dcdb3b9a",
        "28296cecf9012139dd494eb56578e79d4c07776ecc62faf09b315cd6c953d38e2e89c386f0f96340686c74fdef9b0950"
        "f7820ef0ed0c49d8b00c947ba296952b", 0x72 },
      { "Argon2id", { 10, 1, 1, KDF_ARGON2ID },
        "dff5d5c7e5429e55e9f33806dc0b77b1dedaf3f940eadc5247ad0bd4128fd07b5ac021bfc50773398ae55c340f2b0de7"
        "35575166741beab8ddea07076d56911a",
        "ed6a544e2d287f628f1bc959b8ee49e27ca7814b9383228073ec88a7de2a1d4910a5cfd32babb39c49834a4339ca65b2"
        "ee6959f405a0e733c71653bf7a009794", 0x43 },
    };
    for (const auto &p : phrased) {
      const KeyMaterial k = derive_keys(phrase, s, LEVEL_MEDIUM, nonces, p.kdf);
      check((std::string("tweak key of a phrase with ") + p.name + "").c_str(), hex(k.tweakkey, 64), p.tweakkey);
      check((std::string("MAC key of a phrase with ") + p.name + "").c_str(), hex(k.mackey, 64), p.mackey);
      if (k.lenmask != p.lenmask) { printf("FAIL: mask of the length byte of a phrase with %s\n", p.name); fails++; }
    }

    // Whole containers that the other implementation sealed, with the KDF bytes of a key file and the padding
    // bytes ee: 100 bytes at n = 8, the default, and 300 bytes at n = 1 and 100 at n = 16, which the program
    // reads and does not write.
    static const struct { unsigned n; size_t len; unsigned mul, add; const char *hex; } containers[] = {
      { 8, 100, 5, 1,
        "474301401501040008a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf40414243444546"
        "4748494a4b505152535455565758595a5b606162636465666768696a6b79d7122a6aaaad1e31e2d8fdeca3bb535c3889"
        "cfa537c1dd587292f6e083825b8b49a37f47ad55d72a7a592f48fd5b7e3cd3b0e096070ed9852dea33b8405910e88e8e"
        "531e14c06abffaebf683b70897e5fc2bdc61075dc738fcfa7890a986230d5e4e7e43ae679682b4238bbf52e5d8431160"
        "3db1047373a8e8b17845659c26d805640c1a3fe263ad354a5c7f4c422f2cfd066188042bac1be60383def4bbc484e3e2"
        "786d3db71922e138871c962e038b27698b5bb0411df26567fe9357730a" },
      { 1, 300, 3, 2,
        "474301401501040001a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf40414243444546"
        "4748494a4b505152535455565758595a5b606162636465666768696a6bd777a7280fedd702ae069b67c19bdf9bd7d6b4"
        "c7d6871c1eeb7868c7640ab7fd78dd591fe8f01e9ff03eb969ae30b0f54adb7f3698995d34fdc42ca19a356f40d83ef9"
        "4483d52c50a77d5115085fb1e3c47743ae5ad37b070eaff707296a7ec99ef6e38b15980a1749fd27decadbf4680bf33d"
        "bde083148b1b135e537c30c26604281c6610de074a239f6580435a0254b6aa5a879f1829d73bc9f0ea9d4baa9b581551"
        "62f2b1e990649d5ad05981678fbbaee83c2616c7ee9ed07f6585f82ad09ebb9d0c55381caa8f3c3d8fbad23aae2e976a"
        "446eabb0093376ce278ba7d44bf9dc6322bb74eefef7acd2bce4fefe1e3e3172c40a21ca8007ed2283f2fccbf920d04d"
        "fed57f59270eb442f95af9d0f29126c58070207a28c2fd452b19ebe4d9cb53ba92196ce77bf4f20468ee39f209d90e20"
        "ce51ab0775cd8ffd5ac9f8e89c9a3a94636395e5274d780f30e38d6db5578e029140c48a74057779c44e8991b00e742b"
        "895a24dd576cde86828f6155cfaf2e62f2816bb3c315dd538d281a2974" },
      { 16, 100, 5, 1,
        "474301401501040010a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf40414243444546"
        "4748494a4b505152535455565758595a5b606162636465666768696a6bd5fa87afa854ca530c2a660e97e0c81246f2e2"
        "890c7efb2ce47cb39c3e72f9fb59d48276295e5529bc2c69110d4596280f9b7190086cf4b92c7e1281d4082ff33f4df0"
        "bb12d1d92f5c1bc4eccfa251a4f227c44c2afbb3e8f0df6fa7dbd3cdc84b77ea7b24ba3106b87dff18ed55864444a0a3"
        "07444287d9ca440028df1f721a659f0669bf748e566968fb164b7acc2547fa4a9a8def88b68ee7e482f90fd3c1cb9e00"
        "9c2bd96e3e3cd8c490daec7b3b25b4285d260ef6b4854024944fc5786b" },
    };
    for (const auto &k : containers) {
      Buf opened(strlen(k.hex) / 2), msg(k.len);
      unhex(k.hex, opened.data(), opened.size());
      for (size_t i = 0; i < msg.size(); i++) msg[i] = (uint8_t)(k.mul * i + k.add);
      if (opened[8] != k.n || exit_code([&] { unseal(opened, ki); }) != -1 || opened != msg) { printf("FAIL: a container with n = %u from the other implementation\n", k.n); fails++; }
    }
  }


  // The container with a key file and with a phrase: the size and the magic, a fresh salt and fresh nonces for
  // every container, three nonces that differ from each other, and error 13 with nothing decrypted for a
  // changed byte and for the other key.
  {
    KeyInput k, wrong;
    randbytes(&k.key[0][0], KEY_LEN);
    memcpy(wrong.key, k.key, sizeof wrong.key);
    wrong.key[NL - 1][7] ^= 1;
    const size_t nonce_at = HDR_LEN - NONCE_LEN * STREAMS, salt_at = nonce_at - SALT_LEN;
    for (size_t n : { 0, 1, 31, 32, 63, 64, 300 }) {
      Buf msg(n);
      randbytes(msg.data(), n);
      Buf f = msg, g = msg;
      seal(f, k, DEFAULT_LEVEL, KEYFILE_KDF);
      seal(g, k, DEFAULT_LEVEL, KEYFILE_KDF);
      if (f.size() != HDR_LEN + BLOCK_LEN * (n / BLOCK_LEN + 1) + TAG_LEN || memcmp(f.data(), MAGIC, 4) != 0) { printf("FAIL: container of %zu bytes\n", n); fails++; }
      if (f[8] != DEFAULT_LEVEL) { printf("FAIL: a container sealed at the default level holds n = %u\n", f[8]); fails++; }
      if (!memcmp(&f[salt_at], &g[salt_at], SALT_LEN) || !memcmp(&f[HDR_LEN], &g[HDR_LEN], BLOCK_LEN)) { puts("FAIL: salt or first block repeat"); fails++; }
      for (size_t a = 0; a < STREAMS; a++) {
        if (diffbits(&f[nonce_at + NONCE_LEN * a], &g[nonce_at + NONCE_LEN * a], NONCE_LEN) < 20) { printf("FAIL: nonce %zu repeated\n", a); fails++; }
        for (size_t b = a + 1; b < STREAMS; b++)
          if (diffbits(&f[nonce_at + NONCE_LEN * a], &f[nonce_at + NONCE_LEN * b], NONCE_LEN) < 20) { printf("FAIL: nonces %zu and %zu of a container are related\n", a, b); fails++; }
      }
      Buf t = f;
      if (exit_code([&] { unseal(t, wrong); }) != 13 || t != f) { puts("FAIL: a container opens with another key"); fails++; }
      for (size_t at : { (size_t)4, (size_t)8, nonce_at, nonce_at + NONCE_LEN, (size_t)HDR_LEN - 1, (size_t)HDR_LEN, f.size() - TAG_LEN - 1, f.size() - 1 }) {
        t = f;
        t[at] ^= 0x01;
        if (exit_code([&] { unseal(t, k); }) != 13) { printf("FAIL: a container with byte %zu changed is not error 13\n", at); fails++; }
      }
      unseal(f, k);
      unseal(g, k);
      if (f != msg || g != msg) { printf("FAIL: seal and unseal of %zu bytes\n", n); fails++; }
    }
    KeyInput phrase;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    for (const KdfParams &small : { KdfParams{ 10, 1, 1, KDF_ARGON2ID }, KdfParams{ 10, 3, 1, KDF_ARGON2I } }) {
      Buf f = msg;
      seal(f, phrase, DEFAULT_LEVEL, small);
      if (f[4] != small.logm || f[5] != small.t || f[6] != small.p || f[7] != small.variant) { puts("FAIL: KDF parameters not in header"); fails++; }
      Buf refused = f;
      phrase.any_kdf = false;
      if (exit_code([&] { unseal(refused, phrase); }) != 13 || refused != f) { puts("FAIL: a container with a 1 MiB table is not refused"); fails++; }
      phrase.any_kdf = true;
      unseal(f, phrase);
      if (f != msg) { puts("FAIL: phrase seal and unseal"); fails++; }
    }
  }

  // The cipher with random keys. Block j has the keys of segment j >> n: for every n from 0 to
  // 16, the blocks on both sides of segment boundaries, and blocks far into a file, are the XOR of the three
  // keystream blocks that keys_ab and keys_c give for their segment. A run from any block gives the bytes of
  // the whole, wherever the calls of the vector code and the segments fall; twice is the identity; a bit of
  // the tweak key, of a nonce or of the salt changes a block.
  {
    uint8_t tweakkey[64], nonces[STREAMS * NONCE_LEN], salt[SALT_LEN];
    randbytes(tweakkey, sizeof tweakkey);
    randbytes(nonces, sizeof nonces);
    randbytes(salt, sizeof salt);
    uint64_t state = 0x140;
    for (unsigned n = 0; n <= N_MAX; n++) {
      const GroovyChaChaCipher c(tweakkey, nonces, salt, n);
      std::vector<uint64_t> blocks = { 0, 1, 2, 3, 7, 8, 9, (1ull << 32) - 1, 1ull << 32, test_random(state) >> 8 };
      for (uint64_t k : { 1ull, 2ull, 3ull, 1000ull })
        for (int d : { -1, 0 }) blocks.push_back((k << n) + d);
      for (uint64_t j : blocks) {
        const uint64_t s = j >> n;
        uint8_t ab[64], u[64], ks[3][64], want[64], got[64] = {};
        c.keys_ab(s, ab);
        c.keys_c(s >> 1, u);
        chacha20_blocks(ab, (uint32_t)j, nonces, ks[0], 1);
        chacha20_blocks(ab + 32, (uint32_t)j, nonces + NONCE_LEN, ks[1], 1);
        chacha20_blocks(u + 32 * (s & 1), (uint32_t)j, nonces + 2 * NONCE_LEN, ks[2], 1);
        for (int i = 0; i < 64; i++) want[i] = (uint8_t)(ks[0][i] ^ ks[1][i] ^ ks[2][i]);
        c.crypt(got, 64, j);
        if (memcmp(got, want, 64) != 0) { printf("FAIL: block %llu, n = %u, has not the keys of segment %llu\n", (unsigned long long)j, n, (unsigned long long)s); fails++; }
      }
    }
    auto enc = [](const GroovyChaChaCipher &with, Buf x) { with.crypt(x.data(), x.size()); return x; };
    Buf part(64 * 70);
    randbytes(part.data(), part.size());
    for (unsigned n : { 0u, 1u, 2u, 3u, 5u, 8u, 16u }) {
      const GroovyChaChaCipher c(tweakkey, nonces, salt, n);
      const Buf whole = enc(c, part);
      if (enc(c, whole) != part) { printf("FAIL: crypt round trip, n = %u\n", n); fails++; }
      for (size_t split : { 1, 2, 3, 5, 7, 8, 9, 13, 31, 32, 33, 64 }) {
        Buf x = part;
        c.crypt(x.data(), 64 * split);
        c.crypt(x.data() + 64 * split, x.size() - 64 * split, split);
        if (x != whole) { printf("FAIL: a run, n = %u, from block %zu differs from the whole\n", n, split); fails++; }
      }
    }
    // Equal blocks in one segment and in two give unrelated ciphertext; n changes every block but none of
    // segment 0 at n = 0 and 1, which differ in the tweak key only (the program never shares a tweak key
    // between two n: keys.h).
    Buf one(64);
    randbytes(one.data(), 64);
    Buf same;
    for (int i = 0; i < 40; i++) same.insert(same.end(), one.begin(), one.end());
    const GroovyChaChaCipher c5(tweakkey, nonces, salt, 5);
    const Buf sealed = enc(c5, same);
    for (size_t b : { 1, 31, 32, 39 })
      if (diffbits(&sealed[0], &sealed[64 * b], 64) < 160) { printf("FAIL: equal blocks 0 and %zu give related ciphertext\n", b); fails++; }
    const Buf base = enc(c5, one);
    for (int bit : { 0, 255, 256, 511 }) {
      uint8_t alt[64];
      memcpy(alt, tweakkey, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher(alt, nonces, salt, 5), one).data(), 64) < 160) { printf("FAIL: tweak key bit %d has no effect\n", bit); fails++; }
    }
    for (int bit = 0; bit < STREAMS * NONCE_LEN * 8; bit += 13) {
      uint8_t alt[STREAMS * NONCE_LEN];
      memcpy(alt, nonces, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher(tweakkey, alt, salt, 5), one).data(), 64) < 160) { printf("FAIL: bit %d of the nonces has no effect\n", bit); fails++; }
    }
    for (int bit : { 0, 127, 128, 255 }) {
      uint8_t alt[SALT_LEN];
      memcpy(alt, salt, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher(tweakkey, nonces, alt, 5), one).data(), 64) < 160) { printf("FAIL: salt bit %d has no effect on a block\n", bit); fails++; }
    }
    {
      Buf many(64 * 1000, 0x33);
      if (enc(c5, enc(c5, many)) != many) { puts("FAIL: crypt round trip of 1000 blocks"); fails++; }
    }

    // The keys differ per segment in every byte of the segment number, and those of key C per pair in every
    // byte of the pair number; the outputs for keys A and B and for key C are unrelated.
    {
      uint8_t t0[64], t1[64], u0[64], u1[64];
      c5.keys_ab(0, t0);
      c5.keys_c(0, u0);
      if (diffbits(t0, u0, 64) < 160) { puts("FAIL: the outputs for keys A and B and for key C are related"); fails++; }
      for (int byte = 0; byte < 8; byte++) {
        c5.keys_ab((uint64_t)1 << (8 * byte), t1);
        c5.keys_c((uint64_t)1 << (8 * byte), u1);
        if (diffbits(t0, t1, 64) < 160 || diffbits(u0, u1, 64) < 160) { printf("FAIL: keys related (number byte %d)\n", byte); fails++; }
      }
    }

    // What the destructor leaves does not depend on the keys.
    alignas(GroovyChaChaCipher) static uint8_t room[2][sizeof(GroovyChaChaCipher)];
    uint8_t tweakkey2[64], nonces2[STREAMS * NONCE_LEN], salt2[SALT_LEN];
    randbytes(tweakkey2, sizeof tweakkey2);
    randbytes(nonces2, sizeof nonces2);
    randbytes(salt2, sizeof salt2);
    GroovyChaChaCipher *r[2] = { new (room[0]) GroovyChaChaCipher(tweakkey, nonces, salt, 5),
                                    new (room[1]) GroovyChaChaCipher(tweakkey2, nonces2, salt2, 5) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~GroovyChaChaCipher();
    r[1]->~GroovyChaChaCipher();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the cipher"); fails++; }
  }

  // pad64 fills up to the next block and always adds a byte; unpad64 takes it off again, whatever the two
  // random bits above the length are.
  for (size_t n : { 0, 1, 63, 64, 65, 300 }) {
    Buf p(n), q;
    randbytes(p.data(), n);
    for (int mask : { 0x00, 0x5a, 0xff }) {
      q = p;
      pad64(q, (uint8_t)mask);
      if (q.size() != (n / 64 + 1) * 64 || (n && memcmp(q.data(), p.data(), n) != 0)) { printf("FAIL: pad64 of %zu bytes\n", n); fails++; }
      q[q.size() - 1] ^= 0xC0;
      unpad64(q, (uint8_t)mask);
      if (q != p) { printf("FAIL: pad64 round trip of %zu bytes\n", n); fails++; }
    }
  }

  // The keys, with random keys: a bit of the key or of the salt changes every key; n and a bit of
  // a nonce change the tweak key and leave the MAC key and the mask as they were; the mask changes with the salt;
  // the tweak key and the MAC key are unrelated; and the destructor leaves none of them.
  {
    KeyInput ki;
    randbytes(&ki.key[0][0], KEY_LEN);
    uint8_t salt[SALT_LEN], nonces[STREAMS * NONCE_LEN];
    randbytes(salt, sizeof salt);
    randbytes(nonces, sizeof nonces);
    const KeyMaterial base = derive_keys(ki, salt, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
    for (unsigned n = 0; n <= N_MAX; n++) {
      if (n == LEVEL_MEDIUM) continue;
      const KeyMaterial o = derive_keys(ki, salt, n, nonces, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160) { printf("FAIL: n = %u leaves the tweak key as it was\n", n); fails++; }
      if (memcmp(o.mackey, base.mackey, 64) != 0 || o.lenmask != base.lenmask) { printf("FAIL: n = %u changes the MAC key or the mask\n", n); fails++; }
    }
    for (int bit = 0; bit < KEY_LEN * 8; bit += 11) {
      KeyInput alt;
      memcpy(alt.key, ki.key, sizeof alt.key);
      alt.key[bit / 64][bit / 8 % 8] ^= (uint8_t)(0x80 >> (bit % 8));
      const KeyMaterial o = derive_keys(alt, salt, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160 || diffbits(o.mackey, base.mackey, 64) < 160) { printf("FAIL: key bit %d leaves a key as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < SALT_LEN * 8; bit += 17) {
      uint8_t s2[SALT_LEN];
      memcpy(s2, salt, sizeof s2);
      s2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      const KeyMaterial o = derive_keys(ki, s2, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160 || diffbits(o.mackey, base.mackey, 64) < 160) { printf("FAIL: salt bit %d leaves a key as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < STREAMS * NONCE_LEN * 8; bit += 7) {
      uint8_t n2[STREAMS * NONCE_LEN];
      memcpy(n2, nonces, sizeof n2);
      n2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      const KeyMaterial o = derive_keys(ki, salt, LEVEL_MEDIUM, n2, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160) { printf("FAIL: nonce bit %d leaves the tweak key as it was\n", bit); fails++; }
      if (memcmp(o.mackey, base.mackey, 64) != 0 || o.lenmask != base.lenmask) { printf("FAIL: nonce bit %d changes the MAC key or the mask\n", bit); fails++; }
    }
    // The mask is one byte: of 16 salts, at least two give different masks (all equal by chance: 2^-120).
    bool mask_moves = false;
    for (int i = 0; i < 16 && !mask_moves; i++) {
      uint8_t s2[SALT_LEN];
      randbytes(s2, sizeof s2);
      mask_moves = derive_keys(ki, s2, LEVEL_MEDIUM, nonces, KEYFILE_KDF).lenmask != base.lenmask;
    }
    if (!mask_moves) { puts("FAIL: the mask does not change with the salt"); fails++; }
    if (diffbits(base.tweakkey, base.mackey, 64) < 160) { puts("FAIL: the tweak key and the MAC key are related"); fails++; }

    // What the destructor leaves does not depend on the keys.
    alignas(KeyMaterial) static uint8_t room[2][sizeof(KeyMaterial)];
    uint8_t s2[SALT_LEN];
    randbytes(s2, sizeof s2);
    KeyMaterial *r[2] = { new (room[0]) KeyMaterial(derive_keys(ki, salt, LEVEL_MEDIUM, nonces, KEYFILE_KDF)),
                             new (room[1]) KeyMaterial(derive_keys(ki, s2, LEVEL_MEDIUM, nonces, KEYFILE_KDF)) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~KeyMaterial();
    r[1]->~KeyMaterial();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the key material"); fails++; }
  }

  // A container whose KDF bytes are out of range is error 13, and sealing in place leaves no 16 bytes of
  // the message anywhere in the container.
  {
    KeyInput ki;
    randbytes(&ki.key[0][0], KEY_LEN);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal(sealed, ki, DEFAULT_LEVEL, KEYFILE_KDF);
    for (size_t i = 0; i + 16 <= sealed.size(); i++)
      if (!memcmp(&sealed[i], msg.data(), 16) || !memcmp(&sealed[i], msg.data() + msg.size() - 16, 16)) { puts("FAIL: plaintext left in a sealed buffer"); fails++; break; }
    Buf t;
    const struct { size_t at; uint8_t value; } bad[] = { { 4, 22 }, { 4, 9 }, { 5, 0 }, { 5, 5 }, { 6, 0 }, { 6, 9 }, { 7, 2 } };
    for (const auto &b : bad) {
      t = sealed;
      t[b.at] = b.value;
      if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[8], &sealed[8], sealed.size() - 8) != 0) { printf("FAIL: a container with KDF byte %zu set to %u is not error 13\n", b.at, b.value); fails++; }
    }
    unseal(sealed, ki);
    if (sealed != msg) { puts("FAIL: seal and unseal after the refusals"); fails++; }
  }

  // n in the header: every n from 0 to 16 seals and opens, with the n in its header; a header whose n was
  // changed is error 13 (the tag); and an n from 17 to 255 is error 13 with nothing decrypted. seal takes no n
  // above 16 either: error 13, with the data as it was.
  {
    KeyInput ki;
    randbytes(&ki.key[0][0], KEY_LEN);
    Buf msg(64 * 70 + 5);
    randbytes(msg.data(), msg.size());
    for (unsigned n = 0; n <= N_MAX; n++) {
      Buf f = msg;
      seal(f, ki, n, KEYFILE_KDF);
      if (f[8] != n) { printf("FAIL: a container sealed with n = %u holds %u\n", n, f[8]); fails++; }
      for (unsigned other : { n ^ 1u, (n + 8) % 17 }) {
        Buf t = f;
        t[8] = (uint8_t)other;
        if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[9], &f[9], f.size() - 9) != 0) { printf("FAIL: a container with n %u changed to %u is not error 13\n", n, other); fails++; }
      }
      unseal(f, ki);
      if (f != msg) { printf("FAIL: seal and unseal with n = %u\n", n); fails++; }
    }
    Buf f = msg;
    seal(f, ki, DEFAULT_LEVEL, KEYFILE_KDF);
    for (unsigned bad = N_MAX + 1; bad < 256; bad++) {
      Buf t = f;
      t[8] = (uint8_t)bad;
      const Buf u = t;
      if (exit_code([&] { unseal(t, ki); }) != 13 || t != u) { printf("FAIL: a container with n = %u is not error 13\n", bad); fails++; }
    }
    for (unsigned bad : { N_MAX + 1u, 255u, 256u, 0xFFFFFFFFu }) {
      Buf t = msg;
      if (exit_code([&] { seal(t, ki, bad, KEYFILE_KDF); }) != 13 || t != msg) { printf("FAIL: seal takes n = %u\n", bad); fails++; }
    }
  }

  // ct_equal: a difference at any place, in any bit, is seen; equal is equal; nothing is equal to nothing.
  {
    uint8_t a[64], b[64];
    for (int i = 0; i < 64; i++) a[i] = b[i] = (uint8_t)(i * 7 + 1);
    bool ok = ct_equal(a, b, 64) && ct_equal(a, b, 0) && ct_equal(a, a, 64);
    for (int i = 0; i < 64; i++)
      for (int bit = 0; bit < 8; bit++) {
        b[i] ^= (uint8_t)(1 << bit);
        if (ct_equal(a, b, 64)) ok = false;
        b[i] ^= (uint8_t)(1 << bit);
      }
    if (!ok) { puts("FAIL: ct_equal"); fails++; }
  }

  // The key file parser: comments, blank lines, tabs, words after a key and a missing final newline are fine;
  // anything else that is not eight 16-digit hexadecimal keys is error 5, whose message names the file and what
  // it needs.
  {
    std::string good = "; comment\n\n";
    for (int i = 0; i < NL; i++) {
      char line[17];
      for (int b = 0; b < 8; b++) snprintf(line + 2 * b, 3, "%02X", 8 * i + b);
      good += std::string(i == 1 ? "\t" : i == 2 ? "  " : "") + line + (i == 0 ? " trailing words" : "") +
              (i == 4 ? "\n; a comment between keys\n\n" : i == NL - 1 ? "" : "\n");
    }
    std::string f = write_temp(good);
    uint8_t k[NL][8];
    memset(k, 0xAA, sizeof k);
    bool ok = exit_code([&] { readkeyfile(f, k); }) == -1;
    for (int i = 0; ok && i < NL; i++)
      for (int b = 0; b < 8; b++) ok = ok && k[i][b] == 8 * i + b;
    if (!ok) { puts("FAIL: key file parsed wrongly"); fails++; }
    remove_file(f);

    // What follows the eighth key is not read; fewer keys, or a line that is no key before the eighth, is error
    // 5. line_of(i) is the line of a key whose eight bytes are i, from 1 to 9.
    auto line_of = [](int i) { std::string s; for (int b = 0; b < 8; b++) { s += '0'; s += (char)('0' + i); } return s + "\n"; };
    std::string four, eight;
    for (int i = 1; i <= 4; i++) four += line_of(i);
    eight = four;
    for (int i = 5; i <= 8; i++) eight += (i == 6 ? "; the sixth key\n\n" : "") + line_of(i);
    const struct { std::string text; bool good; } counts[] = {
      { eight, true },
      { eight + line_of(9) + "anything at all\n", true },
      { four, false },
      { four + "Text after four keys is no key.\n" + line_of(5) + line_of(6) + line_of(7) + line_of(8), false },
      { four + "0505050505050505x\n" + line_of(6) + line_of(7) + line_of(8) + line_of(9), false },  // 17 characters
      { four + "050505050505050G\n" + line_of(6) + line_of(7) + line_of(8) + line_of(9), false },   // a digit that is none
      { four + line_of(5), false },
      { four + line_of(5) + line_of(6) + line_of(7), false },
      { four + line_of(5) + "the sixth key\n" + line_of(7) + line_of(8), false },
      { four + line_of(5) + line_of(6) + line_of(7) + "070707070707070\n", false },
    };
    for (size_t i = 0; i < sizeof counts / sizeof counts[0]; i++) {
      f = write_temp(counts[i].text);
      uint8_t kk[NL][8];
      memset(kk, 0xAA, sizeof kk);
      errarg.clear();
      const int rc = exit_code([&] { readkeyfile(f, kk); });
      remove_file(f);
      ok = counts[i].good ? rc == -1 : rc == 5 && errarg == f + " (eight keys of 16 hexadecimal digits needed)";
      for (int n = 0; ok && rc == -1 && n < NL; n++)
        for (int b = 0; b < 8; b++) ok = ok && kk[n][b] == n + 1;
      if (!ok) { printf("FAIL: key file %zu of the counts, exit code %d\n", i, rc); fails++; }
    }
    const struct { const char *first; int more; } bad[] = {
      { "0001020304050607\n", 6 },  // seven keys
      { "000102030405060\n", 7 },   // 15 digits
      { "000102030405060G\n", 7 },  // not hexadecimal
      { "00010203040506070\n", 7 }  // 17 digits
    };
    for (const auto &c : bad) {
      std::string text = c.first;
      for (int i = 0; i < c.more; i++) text += "0001020304050607\n";
      f = write_temp(text);
      uint8_t kk[NL][8];
      if (exit_code([&] { readkeyfile(f, kk); }) != 5) { puts("FAIL: faulty key file accepted"); fails++; }
      remove_file(f);
    }
    // Every byte value in a digit place: only 0-9, a-f and A-F are accepted, with the right value. The
    // decoder works without branches, so this covers the whole table, the neighbours of each range included.
    for (int c = 0; c < 256; c++) {
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;  // they split lines and tokens
      std::string text = "0";
      text += (char)c;
      text += std::string(14, '0') + "\n";
      for (int i = 1; i < NL; i++) text += "0001020304050607\n";
      f = write_temp(text);
      uint8_t kk[NL][8] = {};
      int rc = exit_code([&] { readkeyfile(f, kk); });
      remove_file(f);
      int want = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
      if (want < 0 ? rc != 5 : (rc != -1 || kk[0][0] != want)) { printf("FAIL: key file digit 0x%02X\n", c); fails++; }
    }
    uint8_t kk[NL][8];
    if (exit_code([&] { readkeyfile("/nonexistent/groovychacha.key", kk); }) != 1) { puts("FAIL: missing key file is not error 1"); fails++; }
  }

  // Text made on another system. decode_text undoes the encoding that an editor or a shell gave a
  // key file or an e-mail text: a byte order mark, or UTF-16.
  {
    const struct { std::string in, want; } cases[] = {
      { "abc\n", "abc\n" },
      { "", "" },
      { "\xEF\xBB\xBF" "abc", "abc" },
      { "\xEF\xBB\xBF", "" },
      { utf16("ab\r\n", true), "ab\r\n" },
      { utf16("ab\r\n", false), "ab\r\n" },
      { std::string("\xFF\xFE\xE9\x00" "a\x00\x3D\xD8", 8), "?a?" },  // e acute, a, half of a surrogate pair
      { std::string("\xFE\xFF\x00" "a\x01\x00", 6), "a?" },
      { std::string("\xFF\xFE" "a\x00" "b", 5), "a" }                   // an odd last byte is dropped
    };
    for (const auto &c : cases) {
      std::string t = c.in;
      t.resize(decode_text((uint8_t *)&t[0], t.size()));
      if (t != c.want) { printf("FAIL: decode_text of %s\n", hex((const uint8_t *)c.in.data(), c.in.size()).c_str()); fails++; }
    }
  }

  // One key file, as the editors and shells of other systems write it, must give the same keys.
  {
    const std::string lf = "; a comment\n0001020304050607 first key\n\n\t08090A0B0C0D0E0F\n1011121314151617\n1819202122232425\n"
                           "2021222324252627\n28292A2B2C2D2E2F\n3031323334353637\n38393A3B3C3D3E3F\n";
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf, "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false) };
    uint8_t first[NL][8];
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      std::string f = write_temp(variants[i]);
      uint8_t k[NL][8] = {};
      int rc = exit_code([&] { readkeyfile(f, k); });
      remove_file(f);
      if (i == 0) memcpy(first, k, sizeof first);
      if (rc != -1 || memcmp(first, k, sizeof k) != 0 || k[3][7] != 0x25 || k[7][7] != 0x3F) { printf("FAIL: key file variant %zu\n", i); fails++; }
    }
  }

  // E-mail text is written with LF only, the same bytes on every system, and is read back with
  // any line ending, with a byte order mark, as UTF-16 and inside a message.
  {
    check("armor known answer", [] { Buf a = high2low(Buf{ 'S', 'i', 'l', 'l', 'y', 'D', 'E', 'S' }); return std::string(a.begin(), a.end()); }().c_str(),
          "\n*BEGIN " FORMAT_NAME " message, valid char: 12\n\nIqZgP7Z4FJDz\n\n*END " FORMAT_NAME " message, CRC: 84DC2727\n\n");
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf arm = high2low(msg);
    const std::string lf(arm.begin(), arm.end());
    check("armor of three lines", lf,
          "\n*BEGIN " FORMAT_NAME " message, valid char: 135\n\n2n1JSdz4uEsnK7qWlykFBZi0dQfj53ZSUuXBwVQwMMOfoDIODqG9fhDs7I9b\n"
          "X;7Kym15OcyoqTsXG6qGhxk19YhkZPfT12ZCQtWxsUQgILOPkCI:;pFtbgDc\n3H9LT:76ul0pKjw\n\n*END " FORMAT_NAME " message, CRC: E23A945F\n\n");
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf.substr(1), "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false),
                                     "Subject: a message\r\n\r\nSee below.\r\n" + crlf + "-- \r\nsent from somewhere\r\n" };
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      Buf out;
      int rc = exit_code([&] { out = low2high(Buf(variants[i].begin(), variants[i].end()), "test"); });
      if (rc != -1 || out != msg) { printf("FAIL: e-mail text variant %zu (error %d)\n", i, rc); fails++; }
    }
    for (const char *name : { "GroovyChaCha 2.0.0", "GroovyChaCha 1.1.0", "GroovyChaCha 1.2.1", "GroovyChaCha 1.3.1", "GroovyChaCha 1.4.1", "GroovyChaCha 1.5.0" }) {
      const std::string other = replace_all(lf, FORMAT_NAME, name);
      if (exit_code([&] { low2high(Buf(other.begin(), other.end()), "test"); }) != 8) { printf("FAIL: e-mail text of %s accepted\n", name); fails++; }
    }

    // The counts are 64-bit numbers: a count of 2^32 + n is not n, and a count too large for 64 bits is only damage.
    // The CRC is eight hexadecimal digits, the first word after the tag, in upper or lower case; anything else is
    // damage, the same 32 bits in decimal among it.
    const struct { const char *name; const char *from, *to; int want; } damaged[] = {
      { "character count above 2^32", "valid char: 135", "valid char: 4294967431", 11 },
      { "character count above 2^64", "valid char: 135", "valid char: 99999999999999999999999", 11 },
      { "CRC in lower case", "CRC: E23A945F", "CRC: e23a945f", -1 },
      { "CRC in mixed case", "CRC: E23A945F", "CRC: e23A945f", -1 },
      { "CRC after a tab", "CRC: E23A945F", "CRC:\tE23A945F", -1 },
      { "CRC followed by a word", "CRC: E23A945F", "CRC: E23A945F and more", -1 },
      { "CRC in signed decimal", "CRC: E23A945F", "CRC: -499477409", 12 },
      { "CRC in unsigned decimal", "CRC: E23A945F", "CRC: 3795489887", 12 },
      { "CRC of seven digits", "CRC: E23A945F", "CRC: E23A945", 12 },
      { "CRC of seven digits with a leading zero", "CRC: E23A945F", "CRC: 0E23A945", 12 },
      { "CRC of nine digits", "CRC: E23A945F", "CRC: 0E23A945F", 12 },
      { "CRC with a sign", "CRC: E23A945F", "CRC: +E23A945F", 12 },
      { "CRC with a letter past F", "CRC: E23A945F", "CRC: E23A945G", 12 },
      { "CRC with 0x", "CRC: E23A945F", "CRC: 0xE23A945F", 12 },
      { "CRC with a character after it", "CRC: E23A945F", "CRC: E23A945F.", 12 },
      { "CRC off by one", "CRC: E23A945F", "CRC: E23A945E", 12 },
      { "CRC on the next line", "CRC: E23A945F", "CRC:\nE23A945F", 12 },
      { "no CRC", "CRC: E23A945F", "CRC:", 12 },
    };
    for (const auto &d : damaged) {
      const std::string t = replace_all(lf, d.from, d.to);
      Buf out;
      const int rc = exit_code([&] { out = low2high(Buf(t.begin(), t.end()), "test"); });
      if (t == lf || rc != d.want || (rc == -1 && out != msg)) { printf("FAIL: e-mail text with a %s\n", d.name); fails++; }
    }
  }

  // A CRC below 2^28 is written with its leading zeros, and read back.
  {
    bool found = false;
    for (int a = 0; a < 256 && !found; a++)
      for (int b = 0; b < 256 && !found; b++) {
        const Buf msg{ (uint8_t)a, (uint8_t)b };
        const Buf arm = high2low(msg);
        const std::string text(arm.begin(), arm.end());
        const size_t at = text.find("CRC: ");
        if (at == std::string::npos || text[at + 5] != '0') continue;
        found = true;
        Buf out;
        const bool eight = text.size() > at + 13 && text.compare(at + 13, 2, "\n\n") == 0 &&
                           text.substr(at + 5, 8).find_first_not_of("0123456789ABCDEF") == std::string::npos;
        if (!eight || exit_code([&] { out = low2high(arm, "test"); }) != -1 || out != msg) { printf("FAIL: e-mail text with the CRC %s\n", text.substr(at + 5, 8).c_str()); fails++; }
      }
    if (!found) { puts("FAIL: no message of two bytes with a CRC below 2^28"); fails++; }
  }

  // E-mail text inside a message with CR LF, two texts one after the other (the first counts), and an END
  // line of another format, which is no END line (error 11).
  {
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf arm = high2low(msg);
    const std::string t(arm.begin(), arm.end());
    Buf msg2 = msg;
    msg2[0] ^= 1;
    const Buf arm2 = high2low(msg2);
    const std::string t2(arm2.begin(), arm2.end());
    const struct { const char *name; std::string text; int want; const Buf *out; } cases[] = {
      { "with CR LF inside a message", "Subject: a message\r\n\r\n" + replace_all(t, "\n", "\r\n") + "-- \r\n", -1, &msg },
      { "followed by another", t + t2, -1, &msg },
      { "with the END line of another format", replace_all(t, "*END " FORMAT_NAME, "*END GroovyChaCha 2.0.0"), 11, &msg },
    };
    for (const auto &c : cases) {
      Buf out;
      int rc = exit_code([&] { out = low2high(Buf(c.text.begin(), c.text.end()), "test"); });
      if (rc != c.want || (rc == -1 && out != *c.out)) { printf("FAIL: e-mail text: %s (error %d)\n", c.name, rc); fails++; }
    }
  }

  // Size arithmetic stops at the largest size instead of wrapping around.
  {
    bool ok = checked_add(SIZE_MAX - 1, 1) == SIZE_MAX && checked_mul(SIZE_MAX / 2, 2) == SIZE_MAX - 1 && checked_mul(0, SIZE_MAX) == 0;
    int thrown = 0;
    try { checked_add(SIZE_MAX, 1); } catch (const std::bad_alloc &) { thrown++; }
    try { checked_mul(SIZE_MAX / 2 + 1, 2); } catch (const std::bad_alloc &) { thrown++; }
    if (!ok || thrown != 2) { puts("FAIL: checked_add or checked_mul"); fails++; }
  }

  // Normalisation (NFKC) on cases whose answers come from the Unicode conformance file and from
  // Python's unicodedata; the complete file is run by the CMake target check_unicode.
  {
    typedef std::initializer_list<uint32_t> L;
    const struct { const char *name; L in, want; } cases[] = {
      { "composition", { 0x41, 0x30A }, { 0xC5 } },
      { "singleton", { 0x212B }, { 0xC5 } },
      { "canonical ordering", { 0x61, 0x315, 0x300, 0x5AE, 0x62 }, { 0xE0, 0x5AE, 0x315, 0x62 } },
      { "blocked by an equal class", { 0x61, 0x301, 0x301 }, { 0xE1, 0x301 } },
      { "not blocked by a lower class", { 0x61, 0x5AE, 0x300 }, { 0xE0, 0x5AE } },
      { "composition exclusion", { 0x958 }, { 0x915, 0x93C } },
      { "excluded mark", { 0x344 }, { 0x308, 0x301 } },
      { "decompose, reorder, compose", { 0x1E9B, 0x323 }, { 0x1E69 } },
      { "two starters", { 0x9C7, 0x9BE }, { 0x9CB } },
      { "text starting with a mark", { 0x301, 0x41, 0x30A }, { 0x301, 0xC5 } },
      { "full-width letter", { 0xFF21 }, { 0x41 } },
      { "half-width katakana", { 0xFF76, 0xFF9E }, { 0x30AC } },
      { "ligature", { 0xFB01 }, { 0x66, 0x69 } },
      { "superscript", { 0xB2 }, { 0x32 } },
      { "no-break space", { 0xA0 }, { 0x20 } },
      { "ideographic space", { 0x3000 }, { 0x20 } },
      { "spacing diaeresis", { 0xA8 }, { 0x20, 0x308 } },
      { "ohm sign", { 0x2126 }, { 0x3A9 } },
      { "outside the BMP, folded", { 0x1D400 }, { 0x41 } },
      { "outside the BMP, kept", { 0x1D11E }, { 0x1D11E } },
      { "Hangul jamo", { 0x1100, 0x1161, 0x11A8 }, { 0xAC01 } },
      { "Hangul LV and T", { 0xAC00, 0x11A8 }, { 0xAC01 } },
      { "Hangul LVT and T", { 0xAC01, 0x11A8 }, { 0xAC01, 0x11A8 } },
      { "longest decomposition", { 0xFDFA }, { 0x635, 0x644, 0x649, 0x20, 0x627, 0x644, 0x644, 0x647, 0x20, 0x639, 0x644, 0x64A, 0x647, 0x20, 0x648, 0x633, 0x644, 0x645 } },
      { "joiner kept by NFKC", { 0x65, 0x200D, 0x301 }, { 0x65, 0x200D, 0x301 } }
    };
    for (const auto &c : cases) {
      CodePoints cp(c.in), want(c.want), oracle(c.in);
      normalize(cp, false);
      if (cp != want) { printf("FAIL: normalisation: %s\n", c.name); fails++; }
      reference::normalize(oracle, false);  // what the normaliser is compared with below knows these answers too
      if (oracle != want) { printf("FAIL: normalisation by the reference: %s\n", c.name); fails++; }
      normalize(cp, false);
      if (cp != want) { printf("FAIL: normalisation not stable: %s\n", c.name); fails++; }
    }
    // Without the invisible characters, as a phrase is folded: what they kept apart now composes.
    const struct { const char *name; L in, want; } folded[] = {
      { "joiner between letter and mark", { 0x65, 0x200D, 0x301 }, { 0xE9 } },
      { "grapheme joiner between letter and mark", { 0x65, 0x34F, 0x301 }, { 0xE9 } },
      { "byte order mark", { 0xFEFF, 0x41 }, { 0x41 } },
      { "soft hyphen and zero width space", { 0x61, 0xAD, 0x62, 0x200B, 0x63 }, { 0x61, 0x62, 0x63 } },
      { "variation selector", { 0x2764, 0xFE0F }, { 0x2764 } },
      { "half-width Hangul filler", { 0x61, 0xFFA0, 0x62 }, { 0x61, 0x62 } },
      { "only invisible characters", { 0x200B, 0xFEFF }, {} }
    };
    for (const auto &c : folded) {
      CodePoints cp(c.in), want(c.want), oracle(c.in);
      normalize(cp, true);
      if (cp != want) { printf("FAIL: folding: %s\n", c.name); fails++; }
      reference::normalize(oracle, true);
      if (oracle != want) { printf("FAIL: folding by the reference: %s\n", c.name); fails++; }
    }
  }

  // The canonical form of a phrase: what is refused, and what is the same phrase.
  {
    const std::string base = "correct horse battery staple";
    std::string out;
    const struct { const char *name; std::string in; PhraseFault want; } faults[] = {
      { "tab", "correct horse\tbattery staple", PHRASE_CONTROL },
      { "arrow key", base + "\x1B[D", PHRASE_CONTROL },
      { "NUL", std::string("correct horse\0battery staple", 28), PHRASE_CONTROL },
      { "DEL", base + "\x7F", PHRASE_CONTROL },
      { "two CR", base + "\r\r", PHRASE_CONTROL },
      { "C1 control", base + utf8({ 0x85 }), PHRASE_CONTROL },
      { "control in a short phrase", "short\t", PHRASE_CONTROL },
      { "Latin-1", "cr\xE8me br\xFBl\xE9" "e \xE0 la carte", PHRASE_NOT_UTF8 },
      { "UTF-16", utf16(base, true), PHRASE_NOT_UTF8 },
      { "overlong, two bytes", base + "\xC0\x80", PHRASE_NOT_UTF8 },
      { "overlong, three bytes", base + "\xE0\x80\x80", PHRASE_NOT_UTF8 },
      { "overlong, four bytes", base + "\xF0\x80\x80\x80", PHRASE_NOT_UTF8 },
      { "surrogate", base + "\xED\xA0\x80", PHRASE_NOT_UTF8 },
      { "above U+10FFFF", base + "\xF4\x90\x80\x80", PHRASE_NOT_UTF8 },
      { "five-byte form", base + "\xF8\x88\x80\x80\x80", PHRASE_NOT_UTF8 },
      { "cut off", base + "\xC3", PHRASE_NOT_UTF8 },
      { "lone continuation byte", base + "\x80", PHRASE_NOT_UTF8 },
      { "19 characters", "nineteen characters", PHRASE_SHORT },
      { "19 characters and spaces", "nineteen characters      ", PHRASE_SHORT },
      { "19 characters of three bytes", utf8({ 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E,
                                               0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5 }), PHRASE_SHORT },
      { "only invisible characters", utf8({ 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B,
                                            0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B }), PHRASE_SHORT },
      { "empty", "", PHRASE_SHORT }
    };
    for (const auto &c : faults)
      if (canon(c.in, out) != c.want) { printf("FAIL: phrase with %s is not refused as expected\n", c.name); fails++; }

    // Each of these is the phrase on the right, typed, piped or pasted in another way.
    const std::string creme = utf8({ 'c', 'r', 0xE8, 'm', 'e', ' ', 'b', 'r', 0xFB, 'l', 0xE9, 'e', ' ', 0xE0, ' ', 'l', 'a', ' ', 'c', 'a', 'r', 't', 'e' });
    const std::string twenty = "exactly 20 character";
    const std::string kanji20 = utf8({ 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E,
                                       0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C });
    const struct { const char *name; std::string in, want; } same[] = {
      { "plain ASCII", base, base },
      { "CR", base + "\r", base },
      { "trailing spaces", base + "   ", base },
      { "trailing spaces and CR", base + "  \r", base },
      { "leading spaces are kept", "  " + base, "  " + base },
      { "exactly 20 characters", twenty, twenty },
      { "20 characters of three bytes", kanji20, kanji20 },
      { "NFC", creme, creme },
      { "NFD", utf8({ 'c', 'r', 'e', 0x300, 'm', 'e', ' ', 'b', 'r', 'u', 0x302, 'l', 'e', 0x301, 'e', ' ', 'a', 0x300, ' ', 'l', 'a', ' ', 'c', 'a', 'r', 't', 'e' }), creme },
      { "byte order mark and CR", "\xEF\xBB\xBF" + creme + "\r", creme },
      { "no-break spaces", replace_all(creme, " ", utf8({ 0xA0 })), creme },
      { "trailing ideographic space", creme + utf8({ 0x3000 }), creme },
      { "invisible characters", replace_all(creme, "br", utf8({ 'b', 0x200B, 0xAD, 'r', 0x200E })), creme },
      { "full-width letters", utf8({ 0xFF43, 0xFF52, 0xE8, 0xFF4D, 0xFF45, 0x3000, 'b', 'r', 0xFB, 'l', 0xE9, 'e', ' ', 0xE0, ' ', 'l', 'a', ' ', 0xFF43, 0xFF41, 0xFF52, 0xFF54, 0xFF45 }), creme },
      { "outside the BMP", base + utf8({ ' ', 0x1D11E }), base + utf8({ ' ', 0x1D11E }) },
      { "mathematical letters", utf8({ 0x1D41C, 0x1D428, 0x1D42B, 0x1D42B, 0x1D41E, 0x1D41C, 0x1D42D }) + base.substr(7), base }
    };
    for (const auto &c : same) {
      std::string again;
      if (canon(c.in, out) != PHRASE_OK || out != c.want) { printf("FAIL: phrase canonical form: %s\n", c.name); fails++; }
      if (canon(out, again) != PHRASE_OK || again != out) { printf("FAIL: phrase canonical form not stable: %s\n", c.name); fails++; }
    }
    // What stays different: case, and look-alikes that Unicode keeps apart.
    std::string a, b;
    canon(base, a);
    canon("Correct horse battery staple", b);
    if (a == b) { puts("FAIL: phrase folding ignores case"); fails++; }
    canon(replace_all(base, "c", utf8({ 0x441 })), b);  // Cyrillic es
    if (a == b) { puts("FAIL: phrase folding confuses Latin and Cyrillic"); fails++; }
  }

  // The canonical form is computed in constant time by src/text.cpp and in the plain way by
  // test/text_reference.cpp. Both must give the same for every phrase, or a phrase gives other keys:
  // every code point that a table names, strings of such code points, and lines with wrong bytes.
  {
    long differ = 0, done = 0;
    for (const UniDecomp &d : UNI_DECOMP) { differ += !same_normal_form({ d.cp }); done++; }
    for (const UniPair &c : UNI_COMPOSE) {
      differ += !same_normal_form({ c.first, c.second }) + !same_normal_form({ c.composed }) + !same_normal_form({ c.second, c.first });
      done += 3;
    }
    for (const UniClass &c : UNI_CCC) { differ += !same_normal_form({ 0x61, c.last, 0x301, c.first }); done++; }
    for (const UniRange &g : UNI_IGNORABLE) { differ += !same_normal_form({ 0x65, g.first, 0x301, g.last }); done++; }
    uint64_t state = 0x5EED5EED5EED5EEDull;
    for (int i = 0; i < 600; i++) {
      std::vector<uint32_t> v(test_random(state) % 20);
      for (uint32_t &c : v) c = test_code_point(state);
      differ += !same_normal_form(v);
      done++;
    }
    for (int i = 0; i < 800; i++) {
      std::string line;
      const bool plain = test_random(state) % 4 == 0;
      for (uint64_t k = test_random(state) % 36; k > 0; k--) line += utf8_of(plain ? 0x20 + (uint32_t)(test_random(state) % 0x5F) : test_code_point(state));
      for (uint64_t k = test_random(state) % 4; k > 0; k--) line += ' ';
      switch (test_random(state) % 10) {
        case 0: if (!line.empty()) line[test_random(state) % line.size()] = (char)test_random(state); break;  // a wrong byte
        case 1: if (!line.empty()) line.resize(test_random(state) % line.size()); break;                      // cut anywhere
        case 2: if (!line.empty()) line.insert(test_random(state) % line.size(), 1, (char)(test_random(state) % 0x20)); break;  // a control character
        case 3: line.insert(line.empty() ? 0 : test_random(state) % line.size(), 1, (char)(0x80 + test_random(state) % 0x80)); break;
        default: break;
      }
      if (test_random(state) % 3 == 0) line += '\r';
      if (test_random(state) % 40 == 0) line += '\r';
      differ += !same_canonical_form(line);
      done++;
    }
    // Every start of a sequence of two bytes or more, well-formed or not, in front of a phrase.
    for (uint32_t a = 0x80; a < 0x100; a++)
      for (uint32_t b : { 0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xFF }) {
        std::string line = { (char)a, (char)b };
        if (a >= 0xE0) line += (char)(0x80 + test_random(state) % 0x48);
        if (a >= 0xF0) line += (char)(0x80 + test_random(state) % 0x48);
        differ += !same_canonical_form(line + "nineteen characters");
        done++;
      }
    if (differ) { printf("FAIL: the normaliser differs from the reference on %ld of %ld inputs\n", differ, done); fails++; }
    // The control: the comparison sees a difference where there is one.
    {
      CodePoints kept = { 0x65, 0x200D, 0x301 }, folded = kept;
      normalize(kept, false);
      reference::normalize(folded, true);
      if (kept == folded) { puts("FAIL: the comparison with the reference sees no difference"); fails++; }
    }
  }

  // Hangul is computed, with multiplications where the definition divides. Every syllable stays
  // what it is, which it does only if it is taken apart and put together rightly; every syllable
  // takes a final consonant if it has none and keeps it apart if it has one; and a sample of the
  // syllables is put together from conjoining jamo.
  {
    long wrong = 0;
    for (uint32_t s = 0; s < 11172; s++) {
      const uint32_t final = 0x11A8 + s % 27;
      CodePoints one = { 0xAC00 + s }, two = { 0xAC00 + s, final };
      normalize(one, false);
      normalize(two, false);
      wrong += one != CodePoints({ 0xAC00 + s });
      wrong += two != (s % 28 ? CodePoints({ 0xAC00 + s, final }) : CodePoints({ 0xAC00 + s + (final - 0x11A7) }));
      if (s % 7 == 0) {
        CodePoints jamo = { 0x1100 + s / 588, 0x1161 + s % 588 / 28 };
        if (s % 28) jamo.push_back(0x11A7 + s % 28);
        normalize(jamo, false);
        wrong += jamo != one;
      }
    }
    if (wrong) { printf("FAIL: Hangul syllables: %ld wrong\n", wrong); fails++; }
  }

  // What the layout of the normaliser rests on: the longest decomposition has 18 code points, a
  // decomposition is at most 6 code points long for every byte of UTF-8 of what it replaces, and a
  // code point of the canonical form needs at most 16 bytes when it is typed in its parts.
  {
    size_t longest = 0;
    bool fits = true;
    for (const UniDecomp &d : UNI_DECOMP) {
      longest = std::max(longest, (size_t)d.len);
      fits = fits && d.cp >= 0xA0 && d.len <= 6 * utf8_of(d.cp).size();
    }
    // The bytes of a composed code point typed as its parts; a part that is composed is opened too.
    std::vector<size_t> typed(sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0], 0);
    size_t most = 9;  // a Hangul syllable as three conjoining jamo
    for (int pass = 0; pass < 8; pass++)
      for (size_t i = 0; i < typed.size(); i++) {
        size_t bytes = 0;
        for (uint32_t part : { UNI_COMPOSE[i].first, UNI_COMPOSE[i].second }) {
          size_t b = utf8_of(part).size();
          for (size_t k = 0; k < typed.size(); k++)
            if (UNI_COMPOSE[k].composed == part) b = std::max(b, typed[k]);
          bytes += b;
        }
        typed[i] = bytes;
        most = std::max(most, bytes);
      }
    if (longest != 18 || !fits || most * PHRASE_MAX > PHRASE_LINE_MAX) { printf("FAIL: the bounds of the normaliser: longest %zu, a code point in %zu bytes\n", longest, most); fails++; }
  }

  // The sort of the normaliser: every input of zeros and ones up to 12 elements (a network that sorts
  // these sorts everything), and random inputs of other lengths, in both widths.
  {
    bool ok = true;
    for (size_t n = 0; n <= 12; n++)
      for (uint32_t bits = 0; bits < (1u << n); bits++) {
        uint64_t wide[12];
        uint32_t narrow[12];
        size_t ones = 0;
        for (size_t i = 0; i < n; i++) { wide[i] = narrow[i] = (bits >> i) & 1; ones += (bits >> i) & 1; }
        ct_sort(wide, n);
        ct_sort(narrow, n);
        for (size_t i = 0; i < n; i++) ok = ok && wide[i] == (i >= n - ones ? 1u : 0u) && narrow[i] == wide[i];
      }
    uint64_t state = 0x1234567887654321ull;
    for (size_t n : { 13, 17, 31, 32, 33, 100, 257, 1000, 4097 }) {
      std::vector<uint64_t> wide(n), want;
      std::vector<uint32_t> narrow(n), want32;
      for (size_t i = 0; i < n; i++) {
        wide[i] = test_random(state) >> (test_random(state) % 64);  // also values that differ in the top bit only
        narrow[i] = (uint32_t)test_random(state) >> (test_random(state) % 32);
      }
      wide[n / 2] = ~(uint64_t)0;
      narrow[n / 2] = ~0u;
      want = wide;
      want32 = narrow;
      std::sort(want.begin(), want.end());
      std::sort(want32.begin(), want32.end());
      ct_sort(wide.data(), n);
      ct_sort(narrow.data(), n);
      ok = ok && wide == want && narrow == want32;
    }
    if (!ok) { puts("FAIL: the sort of the normaliser"); fails++; }
  }

  // A line of a Windows console becomes the same UTF-8 as with the plain conversion of the tests:
  // pairs, halves of pairs in every place, and what has one, two and three bytes.
  {
    uint64_t state = 0x0123456789ABCDEFull;
    long differ = 0;
    for (int i = 0; i < 2000; i++) {
      std::vector<uint16_t> w(i < 4 ? (size_t)i : test_random(state) % 40);
      for (uint16_t &u : w) {
        const uint64_t r = test_random(state);
        switch (r % 6) {
          case 0: u = (uint16_t)(0xD800 + (r >> 8) % 0x400); break;
          case 1: u = (uint16_t)(0xDC00 + (r >> 8) % 0x400); break;
          case 2: u = (uint16_t)(0x20 + (r >> 8) % 0x5F); break;
          case 3: u = (uint16_t)(0x80 + (r >> 8) % 0x780); break;
          default: u = (uint16_t)(r >> 8); break;
        }
      }
      SecretBuf got, want;
      const size_t len = utf16_to_utf8(w.data(), w.size(), got);
      if (got.size() != 4 * w.size() || len > got.size()) { differ++; continue; }
      got.resize(len);
      reference::utf16_to_utf8(w.data(), w.size(), want);
      differ += got != want;
    }
    if (differ) { printf("FAIL: UTF-16 to UTF-8: %ld lines differ from the reference\n", differ); fails++; }
  }

  // A phrase holds at most 1000 code points, counted as the 20 are, and comes from a line of at most
  // 16000 bytes.
  {
    const std::string e_acute = utf8({ 0x65, 0x301 }), invisible = utf8({ 0x200B });
    std::string ascii, kanji, music, typed_in_parts, out;
    for (int i = 0; i < PHRASE_MAX; i++) {
      ascii += (char)('a' + i % 26);
      kanji += utf8({ 0x65E5 + (uint32_t)(i % 7) });
      music += utf8({ 0x1D11E });
      typed_in_parts += e_acute;
    }
    std::string filled = "twenty-two characters.";
    while (filled.size() < PHRASE_LINE_MAX) filled += invisible;
    const struct { const char *name; std::string in; PhraseFault want; size_t bytes; } cases[] = {
      { "1000 characters of one byte", ascii, PHRASE_OK, 1000 },
      { "1001 characters of one byte", ascii + "x", PHRASE_LONG, 0 },
      { "1000 characters of three bytes", kanji, PHRASE_OK, 3000 },
      { "1001 characters of three bytes", kanji + utf8({ 0x65E5 }), PHRASE_LONG, 0 },
      { "1000 characters of four bytes", music, PHRASE_OK, 4000 },
      { "1001 characters of four bytes", music + utf8({ 0x1D11E }), PHRASE_LONG, 0 },
      { "1000 characters typed as 2000, with spaces and a CR behind them", typed_in_parts + "   \r", PHRASE_OK, 2000 },
      { "1001 characters typed as 2002", typed_in_parts + e_acute, PHRASE_LONG, 0 },
      { "1000 characters and invisible ones", ascii.substr(0, 500) + invisible + invisible + ascii.substr(500), PHRASE_OK, 1000 },
      { "a line of 16000 bytes", filled, PHRASE_OK, 22 },
      { "a line of 16000 bytes and a CR", filled + "\r", PHRASE_OK, 22 },
      { "a line of 16001 bytes", filled + " ", PHRASE_LONG, 0 },
      { "a line of 16001 bytes and a CR", filled + " \r", PHRASE_LONG, 0 },
      { "a line of 40000 bytes", filled + filled + filled, PHRASE_LONG, 0 },
      { "too long and not UTF-8", ascii + "x\xFF", PHRASE_NOT_UTF8, 0 },
      { "too long with a control character", ascii + "\tx", PHRASE_CONTROL, 0 },
    };
    for (const auto &c : cases) {
      const PhraseFault f = canon(c.in, out);
      if (f != c.want || (f == PHRASE_OK && out.size() != c.bytes)) { printf("FAIL: the longest phrase: %s\n", c.name); fails++; }
      // The reference has no limit: what it makes of a phrase that can be used is the same bytes.
      SecretBuf plain(c.in.begin(), c.in.end());
      if (f == PHRASE_OK && (reference::canonical_phrase(plain) != PHRASE_OK || std::string(plain.begin(), plain.end()) != out)) { printf("FAIL: the longest phrase differs from the reference: %s\n", c.name); fails++; }
    }
  }

  // The Unicode tables are part of the file format: other tables give other keys for some phrases.
  // If this fails, the tables were regenerated; that needs a new format (see version.h).
  {
    Sha512 h;
    h.update((const uint8_t *)UNICODE_VERSION, sizeof UNICODE_VERSION);
    for (uint32_t v : UNI_DECOMP_POOL) hash32(h, v);
    for (const UniDecomp &d : UNI_DECOMP) { hash32(h, d.cp); hash32(h, d.pos); hash32(h, d.len); }
    for (const UniClass &c : UNI_CCC) { hash32(h, c.first); hash32(h, c.last); hash32(h, c.ccc); }
    for (const UniPair &p : UNI_COMPOSE) { hash32(h, p.first); hash32(h, p.second); hash32(h, p.composed); }
    for (const UniRange &r : UNI_IGNORABLE) { hash32(h, r.first); hash32(h, r.last); }
    uint8_t o[64];
    h.final(o);
    check("Unicode tables of the format", hex(o, 64),
          "443ae981d8ff0cced092ab53044bd7b53f5e083055c5f254f0178b32d0e359e535ba846ec793940295b4cecf1b8204709bc166067da0bac77bfb7f73ebe0c6f1");
  }

  // Both secret buffer types keep their contents while they grow, across the page and the
  // 64 KiB mapping thresholds.
  {
    Buf a;
    SecretBuf b;
    for (size_t i = 0; i < 200000; i++) { a.push_back((uint8_t)(i * 7)); b.push_back((uint8_t)(i * 13)); }
    bool ok = true;
    for (size_t i = 0; i < 200000; i++) ok = ok && a[i] == (uint8_t)(i * 7) && b[i] == (uint8_t)(i * 13);
    Buf c = a;
    ok = ok && c == a;
    if (!ok) { puts("FAIL: secret buffers lose data when they grow"); fails++; }
  }

  // scrub_stack must remove what finished functions left on the stack. The control first shows that
  // the pattern is there, since under a sanitizer or another optimiser the frames may not line up.
  {
    leave_pattern();
#ifdef SANITIZED
    // The sanitizers move locals into red zones and fake stacks of their own: no layout to compare.
    if (true) {
#else
    if (find_pattern() < 1000) {
#endif
      puts("skipped: stack scrub test (the stack frames do not line up in this build)");
    } else {
      // scrub_stack cannot wipe its own frame, which is live while it works; its alignment padding
      // may keep a word, so a few bytes are allowed.
      scrub_stack();
      size_t left = find_pattern();
      if (left > STACK_LEFT_MAX) { printf("FAIL: scrub_stack left %zu bytes of the pattern on the stack\n", left); fails++; }
    }
  }

  // Locking is best effort, so these run only when RLIMIT_MEMLOCK leaves room for them.
  {
    long limit_kb = memlock_limit_kb();
    long before = locked_kb();
#ifdef SANITIZED
    before = -1;
#endif
    if (before < 0 || limit_kb < 1024) {
      puts("skipped: memory locking tests (the lock limit is below 1 MiB, the OS does not report locked memory, or a sanitizer build)");
    } else {
      lock_stack();
      long after_stack = locked_kb();
      if (after_stack <= before) { puts("FAIL: lock_stack locked nothing"); fails++; }
      {
        SecretBuf s(100);
        if (locked_kb() < after_stack + 4) { puts("FAIL: SecretBuf is not locked"); fails++; }
      }
      if (locked_kb() != after_stack) { puts("FAIL: SecretBuf stays locked after it is freed"); fails++; }
      if (limit_kb < (512L << 10)) {
        size_t big = (size_t)(limit_kb + (64 << 10)) * 1024;  // 64 MiB over the limit
        void *p = secure_alloc(big);
        if (lock_memory(p, big) || locked_kb() != after_stack) { puts("FAIL: lock_memory past the limit"); fails++; }
        secure_free(p, big);
      }
    }
  }

  // A secret mapping exists only where the OS has one (Linux with memfd_secret) and is limited by
  // RLIMIT_MEMLOCK like mlock; it must be zero-filled and writable, and must refuse, not crash, past the limit.
  {
    const size_t n = 2 << 20;
    uint8_t *p = (uint8_t *)secret_map(n);
    if (!p) {
      puts("skipped: secret_map (this OS has no memfd_secret, the kernel or a filter refuses it, or the lock limit is below 2 MiB)");
    } else {
      bool zero = true;
      for (size_t i = 0; i < n; i += 4096) zero = zero && p[i] == 0;
      if (!zero) { puts("FAIL: secret_map is not zero-filled"); fails++; }
      memset(p, 0xA5, n);
      secure_free(p, n);
      puts("ok: secret_map gave a zero-filled mapping");
    }
    long limit_kb = memlock_limit_kb();
    if (limit_kb < (1L << 20)) {
      // The caller may hold CAP_IPC_LOCK, so a mapping past the limit is not wrong; a crash is.
      size_t big = (size_t)(limit_kb + (64 << 10)) * 1024;
      void *q = secret_map(big);
      if (q) secure_free(q, big);
      puts("ok: secret_map past the lock limit did not crash");
    }
  }

  // What the OS says is free decides error 7. It must be a real figure on every OS (UINT64_MAX is
  // "unknown", which the other systems must not need), and below what any machine has.
  {
    uint64_t avail = available_memory();
    printf("info: available_memory() reports %llu MiB\n", (unsigned long long)(avail >> 20));
    if (avail == 0) { puts("FAIL: available_memory reports nothing"); fails++; }
#if defined(_WIN32) || defined(__APPLE__)
    if (avail == UINT64_MAX) { puts("FAIL: available_memory does not know"); fails++; }
#endif
    if (avail != UINT64_MAX && avail > ((uint64_t)1 << 50)) { puts("FAIL: available_memory is beyond any machine"); fails++; }
  }

  // harden_process, last because it changes the process for good (no dumps, no debugger of the same user, and on
  // Windows no new code and no child process): the OS is asked what is in force.
  {
    harden_process();
    std::string detail;
    int state = check_hardening(detail);
    if (state > 0) { printf("FAIL: process hardening: %s\n", detail.c_str()); fails++; }
    else printf("info: process hardening: %s%s\n", state == 0 ? "" : "cannot be read back: ", detail.c_str());
  }

  if (fails) return 1;
  puts("ok: BLAKE2b, SHA-512, HMAC-SHA-512, Argon2id, Argon2i, ChaCha20 and CRC-32 known answers; KDF bounds; "
       "ChaCha20 portable code and vector code agree; keys, segment keys and block known answers of the format, the counter wrap, containers "
       "from another implementation; the segments for every n, and n in its header; padding; container; key, "
       "salt, n, tweak key, nonce and segment dependence; ChaCha20 key diffusion; "
       "what the destructors leave; fresh salt and nonces per container; the format, its magic and e-mail text; the names of the levels; "
       "seal at every n and no other; errors as exceptions; key file parser of eight keys; secret buffers; "
       "key files and e-mail text in other line endings and encodings; the CRC of the e-mail text in hexadecimal; normalisation; "
       "phrase canonical form; the normaliser against its reference, its sort and its bounds; Hangul; the longest phrase; Unicode tables");
  return 0;
}
