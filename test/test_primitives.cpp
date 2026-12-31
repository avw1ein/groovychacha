// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Unit tests for the hash primitives, the cipher and the handling of text from outside.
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
#include "seal_frozen.h"
#include "sha256.h"
#include "sha512.h"
#include "test_os.h"
#include "text.h"
#include "text_reference.h"
#include "unicode_tables.h"

// The salt of a cipher in format 1.0.0, whose tweaks do not hold it.
static const uint8_t NO_SALT[SALT_LEN] = {};
// The format that the tag lines of the last text that low2high read named.
static Format armor_format;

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

static std::string sha256(const std::string &m)
{
  Sha256 s;
  uint8_t o[32];
  s.update((const uint8_t *)m.data(), m.size());
  s.final(o);
  return hex(o, 32);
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

static void hash32(Sha256 &h, uint32_t v)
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

  // SHA-256: the examples of FIPS 180-4 (one block, two blocks) and the empty message, one million
  // times "a", and HMAC-SHA-256 with the test cases 2 and 6 of RFC 4231.
  check("sha256 empty", sha256(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  check("sha256 abc", sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  check("sha256 two blocks", sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  check("sha256 a million a", sha256(std::string(1000000, 'a')), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

  uint8_t mac256[32];
  const std::string msg = "what do ya want for nothing?";
  Hmac256((const uint8_t *)"Jefe", 4).mac((const uint8_t *)msg.data(), msg.size(), mac256);
  check("hmac-sha256 rfc4231 #2", hex(mac256, 32), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  const std::string longmsg = "Test Using Larger Than Block-Size Key - Hash Key First";
  Hmac256(Buf(131, 0xaa).data(), 131).mac((const uint8_t *)longmsg.data(), longmsg.size(), mac256);
  check("hmac-sha256 rfc4231 #6", hex(mac256, 32), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

  // SHA-512 (format 1.3.0): the same tests, with the two-block example of FIPS 180-4 for SHA-512.
  check("sha512 empty", sha512(""),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
  check("sha512 abc", sha512("abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  check("sha512 two blocks", sha512("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
  check("sha512 a million a", sha512(std::string(1000000, 'a')),
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");

  uint8_t mac512[64];
  Hmac512((const uint8_t *)"Jefe", 4).mac((const uint8_t *)msg.data(), msg.size(), mac512);
  check("hmac-sha512 rfc4231 #2", hex(mac512, 64),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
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
  randbytes(&key[0][0], NL * 8);

  // The container must draw a fresh salt and nonce every time: equal input never yields a shared
  // cipher instance, which is what keeps every block a single use of its own ChaCha20 key.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf f1 = msg, f2 = msg;
    seal_frozen(f1, ki, FORMAT_100, KEYFILE_KDF);
    seal_frozen(f2, ki, FORMAT_100, KEYFILE_KDF);
    size_t want = HDR_LEN + BLOCK_LEN * (msg.size() / BLOCK_LEN + 1) + TAG_LEN;
    if (f1.size() != want || memcmp(f1.data(), MAGIC_100, 4) != 0 || f1[7] != 0) { puts("FAIL: container format"); fails++; }
    if (!memcmp(&f1[8], &f2[8], SALT_LEN)) { puts("FAIL: salt repeated"); fails++; }
    if (diffbits(&f1[8 + SALT_LEN], &f2[8 + SALT_LEN], NONCE_LEN) < 20) { puts("FAIL: nonce repeated"); fails++; }
    if (diffbits(&f1[HDR_LEN], &f2[HDR_LEN], BLOCK_LEN) < 80) { puts("FAIL: first blocks related across encryptions"); fails++; }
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
    seal_frozen(f, ki, FORMAT_100, small);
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
    seal_frozen(fi, ki, FORMAT_100, small_i);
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
    memcpy(junk.data(), MAGIC_100, 4);
    junk[4] = 21; junk[5] = 1; junk[6] = 4; junk[7] = 0;
    KeyInput ki;
    memcpy(ki.key, key, sizeof key);
    if (exit_code([&] { unseal(junk, ki); }) != 13) { puts("FAIL: unseal of garbage does not throw ExitError 13"); fails++; }
    if (exit_code([] { errorexit(14); }) != 14) { puts("FAIL: errorexit does not throw its code"); fails++; }
  }

  // The formats: what their containers look like, and their magics.
  {
    bool ok = BLOCK_LEN == 32 && NONCE_LEN == 12 && HDR_LEN == 36 && TAG_LEN == 32 && KEY_LEN == 32 && !memcmp(MAGIC_100, "GC\x01\x00", 4) &&
              !strcmp(FORMAT_NAME_100, "GroovyChaCha 1.0.0") && !memcmp(MAGIC_120, "GC\x01\x20", 4) && !strcmp(FORMAT_NAME_120, "GroovyChaCha 1.2.0");
    if (!ok) { puts("FAIL: the format and its magic"); fails++; }
    ok = BLOCK_LEN_130 == 64 && SALT_LEN_130 == 32 && STREAMS_130 == 3 && HDR_LEN_130 == 76 && TAG_LEN_130 == 64 && KEY_LEN_130 == 64 && NL_130 == 8 &&
         !memcmp(MAGIC_130, "GC\x01\x30", 4) && !strcmp(FORMAT_NAME_130, "GroovyChaCha 1.3.0");
    if (!ok) { puts("FAIL: format 1.3.0 and its magic"); fails++; }
    ok = HDR_LEN_140 == 77 && !memcmp(MAGIC_140, "GC\x01\x40", 4) && !strcmp(FORMAT_NAME_140, "GroovyChaCha 1.4.0") && LEVEL_MAX == 0 &&
         LEVEL_HIGH == 5 && LEVEL_MEDIUM == 8 && DEFAULT_LEVEL == LEVEL_MEDIUM && N_MAX_140 == 16;
    if (!ok) { puts("FAIL: format 1.4.0, its magic and its levels"); fails++; }
  }

  // The four formats: their names, versions, magics, tweak messages and sizes, which format a magic names,
  // and none for anything else. The levels: which n each name gives, in any case, and none for anything else.
  {
    const FormatInfo &a = format_info(FORMAT_100), &b = format_info(FORMAT_120), &c = format_info(FORMAT_130), &d = format_info(FORMAT_140);
    bool ok = !strcmp(a.name, FORMAT_NAME_100) && !strcmp(a.version, "1.0.0") && !memcmp(a.magic, MAGIC_100, 4) && !a.salt_in_tweak &&
              !strcmp(b.name, FORMAT_NAME_120) && !strcmp(b.version, "1.2.0") && !memcmp(b.magic, MAGIC_120, 4) && b.salt_in_tweak &&
              !strcmp(c.name, FORMAT_NAME_130) && !strcmp(c.version, "1.3.0") && !memcmp(c.magic, MAGIC_130, 4) && c.salt_in_tweak &&
              !strcmp(d.name, FORMAT_NAME_140) && !strcmp(d.version, "1.4.0") && !memcmp(d.magic, MAGIC_140, 4) && d.salt_in_tweak;
    for (const FormatInfo *f : { &a, &b })
      ok = ok && f->keys == NL && f->salt_len == SALT_LEN && f->nonces == 1 && f->block_len == BLOCK_LEN && f->hdr_len == HDR_LEN && f->tag_len == TAG_LEN;
    ok = ok && c.keys == NL_130 && c.salt_len == SALT_LEN_130 && c.nonces == STREAMS_130 && c.block_len == BLOCK_LEN_130 && c.hdr_len == HDR_LEN_130 &&
         c.tag_len == TAG_LEN_130;
    ok = ok && d.keys == NL_130 && d.salt_len == SALT_LEN_130 && d.nonces == STREAMS_130 && d.block_len == BLOCK_LEN_130 && d.hdr_len == HDR_LEN_140 &&
         d.tag_len == TAG_LEN_130;
    if (!ok) { puts("FAIL: the table of formats"); fails++; }
    Format f = FORMAT_120;
    for (Format want : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 }) {
      f = want == FORMAT_100 ? FORMAT_130 : FORMAT_100;
      if (!format_of_magic((const uint8_t *)format_info(want).magic, &f) || f != want) { printf("FAIL: format_of_magic of %s\n", format_info(want).name); fails++; }
    }
    for (const char *m : { "GC\x01\x10", "GC\x01\x21", "GC\x01\x31", "GC\x01\x41", "GC\x01\x50", "GC\x02\x00", "gc\x01\x00", "\0\0\0\0" })
      if (format_of_magic((const uint8_t *)m, &f)) { printf("FAIL: format_of_magic takes %02x %02x %02x %02x\n", m[0] & 0xff, m[1] & 0xff, m[2] & 0xff, m[3] & 0xff); fails++; }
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
  // container cut short; in every format, with a key file that fits it.
  for (Format fmt : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 }) {
    const FormatInfo &fi = format_info(fmt);
    KeyInput ki;
    if (fi.keys == NL_130) {
      ki.nkeys = NL_130;
      randbytes(&ki.key[0][0], KEY_LEN_130);
    } else {
      memcpy(ki.key, key, sizeof key);
    }
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal_format(sealed, ki, fmt, KEYFILE_KDF);
    Buf t;
    for (int at = 0; at < 4; at++)
      for (int flip : { 0x01, 0x10, 0x20, 0x30, 0x80 }) {
        t = sealed;
        t[at] ^= (uint8_t)flip;
        if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[4], &sealed[4], sealed.size() - 4) != 0) { printf("FAIL: magic byte %d of %s changed by %02x is not error 13\n", at, fi.name, flip); fails++; }
      }
    for (size_t n : { (size_t)0, (size_t)3, (size_t)4, fi.hdr_len, fi.hdr_len + fi.tag_len, fi.hdr_len + fi.block_len - 1 + fi.tag_len, sealed.size() - 1, sealed.size() - fi.block_len }) {
      t.assign(sealed.begin(), sealed.begin() + n);
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: a container of %s cut to %zu bytes is not error 13\n", fi.name, n); fails++; }
    }
    // Bytes of the size of a container under the magic, with KDF bytes that encryption writes.
    Buf other(fi.hdr_len + fi.block_len + fi.tag_len, 0x42);
    memcpy(other.data(), fi.magic, 4);
    other[4] = 21; other[5] = 1; other[6] = 4; other[7] = 0;
    if (fmt == FORMAT_140) other[8] = LEVEL_MEDIUM;
    t = other;
    if (exit_code([&] { unseal(t, ki); }) != 13 || t != other) { printf("FAIL: bytes under the magic of %s are not error 13\n", fi.name); fails++; }
  }

  // Known answers. The expected bytes come from another implementation of the format as it is written
  // down: Python's hmac and hashlib for HMAC-SHA-256 and the ChaCha20 of its cryptography library, with
  // the key bytes 0 .. 31, the salt a0 .. af and the nonce 40 .. 4b.
  {
    KeyInput ki;
    for (int i = 0; i < KEY_LEN; i++) ki.key[i / 8][i % 8] = (uint8_t)i;
    uint8_t s[SALT_LEN];
    for (int i = 0; i < SALT_LEN; i++) s[i] = (uint8_t)(0xa0 + i);
    const KeyMaterial km = derive_keys(ki, s, KEYFILE_KDF, FORMAT_100);
    check("tweak key", hex(km.tweakkey, 32), "5fff992b35b25cf425828b0263cbdf39440c5ade94f41dc062d655cba3ac9b83");
    check("MAC key", hex(km.mackey, 32), "889e8ced9f2ec5bfcb0bd388c73ab614d1b9f25b883ff870494035b1f804105f");
    if (km.lenmask != 0x6b) { puts("FAIL: mask of the length byte"); fails++; }

    // The tweaks, which are the ChaCha20 keys of the blocks.
    uint8_t nonce[NONCE_LEN], t[32];
    for (int i = 0; i < NONCE_LEN; i++) nonce[i] = (uint8_t)(0x40 + i);
    const GroovyChaChaCipher c(km.tweakkey, nonce, FORMAT_100, NO_SALT);
    c.tweak(0, t);
    check("tweak of block 0", hex(t, 32), "ef6d46302ea3dfdf66db631ceda5a5e98eaabc708fc43e67fe49ace364ef7cc5");
    c.tweak(259, t);
    check("tweak of block 259", hex(t, 32), "7574f29673c2f0ed50f7c57dadc0fb1464ec5e91daec9fef6b4013e7a5540404");

    // Ten blocks (one call of the vector code and two blocks more), and back; six blocks from block
    // 2^32 - 3, where the counter wraps around.
    Buf data(320);
    for (size_t i = 0; i < data.size(); i++) data[i] = (uint8_t)(7 * i + 3);
    Buf ct = data;
    c.crypt(ct.data(), ct.size());
    check("ten blocks known answer", hex(ct.data(), ct.size()),
          "e81df92ae495fedbc5faf69e57e87a80b4c3b03c89b768b174c0eaea795e6903345667aaeaad4911b9cf8a3126879ad3"
          "a1017de909314e3a81104144eaf016d25e81b55a577824fadccf74e80d964c1634813e3942fb5a21bbaeee0872ac3b0b"
          "092e92d2286397a2bead55496b982d55d2bf7848f5f9b7b34b97ea35323b2a8020d468f666e1a461ed8303311d6eb660"
          "23c1ec3013d36eed657542930d1320b13026bfa58e059e8023ddd1efa939c5a623df2d4d9cfba46393c72a70ccabc3cd"
          "ae22972c57c91e860625c66bbce5d0d79342fc759516c654063d0471b2e17d5998e32be4e26c6f16ec677119bf72d22f"
          "ea993fe7975412434c8b0da857e0b6443f8c0de754345bbbaef129a5b1d37ea2d8056cd6191fe57aee49e9ecb1a6919d"
          "5ea3d02a72a7b1c229027fabf650c360c28bc8df472411cff0abf69ef170d209");
    c.crypt(ct.data(), ct.size());
    if (ct != data) { puts("FAIL: ten blocks round trip"); fails++; }
    Buf wrap(data.begin(), data.begin() + 192);
    c.crypt(wrap.data(), wrap.size(), (1ull << 32) - 3);
    check("six blocks across the counter wrap", hex(wrap.data(), wrap.size()),
          "e3d0ff26363dc1d0a758f2828af96593fd6f91263d2cee38189b5fc7073e8f535498bcf6879de5deaa9c9e7cae1ad2c3"
          "4d633c1d159fd758c52dcc00f50762269cbf567c8903a8ce14ce068f8d81a3bb786acebc340180309c0d3cd0731a291a"
          "d88303797ab72382805fa4a88ef2cd736d14bc5bf74de111c2848cdd34ba4f1db349cfb7ad989f0456a97958eb4fa9bd"
          "39991c4b7d5b07378449f5df0c0855aaa45b4464040177b803b4a83a858c2a2a64b2a0130b9af8182c9374db50450c2d");

    // A phrase gives the 32 key bytes as Argon2 output, and from there the keys of a key file with those bytes.
    KeyInput phrase, same;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    const KdfParams small = { 10, 3, 1, KDF_ARGON2I };
    SecretBuf k = argon2(small.variant, (const uint8_t *)phr, strlen(phr), s, SALT_LEN, 1u << small.logm, small.t, small.p, KEY_LEN, nullptr, 0, nullptr, 0, false);
    memcpy(same.key, k.data(), KEY_LEN);
    const KeyMaterial from_phrase = derive_keys(phrase, s, small, FORMAT_100), from_bytes = derive_keys(same, s, small, FORMAT_100);
    if (memcmp(from_phrase.tweakkey, from_bytes.tweakkey, 32) ||
        memcmp(from_phrase.mackey, from_bytes.mackey, 32) || from_phrase.lenmask != from_bytes.lenmask || !memcmp(from_phrase.mackey, km.mackey, 32))
      { puts("FAIL: keys of a phrase"); fails++; }
  }

  // Known answers of format 1.2.0, from the same implementation and with the same inputs. The salt is in
  // the message of every tweak.
  {
    KeyInput ki;
    for (int i = 0; i < KEY_LEN; i++) ki.key[i / 8][i % 8] = (uint8_t)i;
    uint8_t s[SALT_LEN];
    for (int i = 0; i < SALT_LEN; i++) s[i] = (uint8_t)(0xa0 + i);
    const KeyMaterial km = derive_keys(ki, s, KEYFILE_KDF, FORMAT_120);
    check("tweak key of 1.2.0", hex(km.tweakkey, 32), "5fcc3369b5b6760edf909f05688a61fb355fa85755811dd9592263165cbbdc7a");
    check("MAC key of 1.2.0", hex(km.mackey, 32), "2c6963f9d92c88788340c93181e552fc5d0af99c7a388083c69f26ec3e675267");
    if (km.lenmask != 0x4e) { puts("FAIL: mask of the length byte of 1.2.0"); fails++; }

    uint8_t nonce[NONCE_LEN], t[32];
    for (int i = 0; i < NONCE_LEN; i++) nonce[i] = (uint8_t)(0x40 + i);
    const GroovyChaChaCipher c(km.tweakkey, nonce, FORMAT_120, s);
    c.tweak(0, t);
    check("tweak of block 0 of 1.2.0", hex(t, 32), "a900cc6b5dfbc9c1bffddf881a916d2dcccff48d01eb709799da8977bab51b9b");
    c.tweak(259, t);
    check("tweak of block 259 of 1.2.0", hex(t, 32), "857eb3415aaedc031a2ec7c05a6b54363809c2717bf8151dc1e074a59b563437");

    Buf data(320);
    for (size_t i = 0; i < data.size(); i++) data[i] = (uint8_t)(7 * i + 3);
    Buf ct = data;
    c.crypt(ct.data(), ct.size());
    check("ten blocks known answer of 1.2.0", hex(ct.data(), ct.size()),
          "94a6a2d0d401c7ec8c8563ab09ff92f934988ecf6964526a7789c8245ba449edc41914436592ae96a31684a9f5fa5479"
          "3f19d6d65c710ab84cba0a4045c2339b036a411fb6db2c5636b59251fbe495a94a6aecafc9211c5efa328a5af4b7c68e"
          "5c045c5b55560d3d8ad38f80c1e07d17971de24bf571d6370b6b13fda3e53e20cad7e0692f0cd5e7b96d9d43126016bf"
          "0486edb86cd5431292bb3f89b1ef61d34593ae1d06e3c56b891715f7209d6bbcb716ff9d67a20f67ed383bbe92569978"
          "805caec1a6b8cc608c08ed0359de58e0ca642a51672e5973247d08a2ba9909758ba884fcb69802eeabf2208a3675dd82"
          "0fc82152702342c4050c52e63e73fc71380b2d6b9971332bdf78355a96748c9d9efbecbad58802f3a0dd254f4f370285"
          "57bdddd49fb6d7ccdf6caac53db313b51afa06e8f91855c7b0f4e974c00eec51");
    c.crypt(ct.data(), ct.size());
    if (ct != data) { puts("FAIL: ten blocks round trip of 1.2.0"); fails++; }
    Buf wrap(data.begin(), data.begin() + 192);
    c.crypt(wrap.data(), wrap.size(), (1ull << 32) - 3);
    check("six blocks across the counter wrap of 1.2.0", hex(wrap.data(), wrap.size()),
          "c9fd1c090631ea17d503e273b04c31e7456460c6cf5f39c8efba8852da557b4d848fd6adcdae45c49be0603081c26228"
          "fa719fe11b7de5447e5116baea114d71d4f3af0f980e7e5bc5c0a52701f51b2abec2be1723a1cfe13f63a1490793626a"
          "8da111382670386eef211c7a416666935b095cc98c2cdb096447e4ddc91e6757b19610ee1881c5506af545246c713b68"
          "9253b1b44fe9bc3185f5cc97b0e79d8f783eea9d4a7ab2d718efb82b39ff870aaf18af4c1e408d664e15dcb21501d4d3");

    // A phrase gives the keys of a key file with its 32 bytes of Argon2 output, as in format 1.0.0.
    KeyInput phrase, same;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    const KdfParams small = { 10, 3, 1, KDF_ARGON2I };
    SecretBuf k = argon2(small.variant, (const uint8_t *)phr, strlen(phr), s, SALT_LEN, 1u << small.logm, small.t, small.p, KEY_LEN, nullptr, 0, nullptr, 0, false);
    memcpy(same.key, k.data(), KEY_LEN);
    const KeyMaterial from_phrase = derive_keys(phrase, s, small, FORMAT_120), from_bytes = derive_keys(same, s, small, FORMAT_120);
    if (memcmp(from_phrase.tweakkey, from_bytes.tweakkey, 32) ||
        memcmp(from_phrase.mackey, from_bytes.mackey, 32) || from_phrase.lenmask != from_bytes.lenmask || !memcmp(from_phrase.mackey, km.mackey, 32))
      { puts("FAIL: keys of a phrase in 1.2.0"); fails++; }
  }

  // Known answers of format 1.3.0, from the same implementation with HMAC-SHA-512 for HMAC-SHA-256 and
  // OpenSSL's Argon2 (openssl kdf), and the inputs of the other formats carried to the sizes of 1.3.0: the
  // key bytes 0 .. 63, the salt a0 .. bf and the nonces 40 .. 4b, 50 .. 5b and 60 .. 6b of streams A, B and C.
  {
    KeyInput ki;
    ki.nkeys = NL_130;
    for (int i = 0; i < KEY_LEN_130; i++) ki.key[i / 8][i % 8] = (uint8_t)i;
    uint8_t s[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
    for (int i = 0; i < SALT_LEN_130; i++) s[i] = (uint8_t)(0xa0 + i);
    for (int n = 0; n < STREAMS_130; n++)
      for (int i = 0; i < NONCE_LEN; i++) nonces[NONCE_LEN * n + i] = (uint8_t)(0x40 + 0x10 * n + i);
    const KeyMaterial130 km = derive_keys_130(ki, s, nonces, KEYFILE_KDF);
    check("tweak key of 1.3.0", hex(km.tweakkey, 64),
          "754e75225158bd4f7b59c12efe32f7d86afcf3324359f06462d26f48119ba89b6b16dcc27cbfeacceaa78364c945290d"
          "de3ab9048a717e9a9b084ab26df2b92b");
    check("MAC key of 1.3.0", hex(km.mackey, 64),
          "5a0ee4393a895a7de71f69dd42cc6a42bb42c88774d1a4e39a3c1d087942a89c96eddf3fe50ac3e04c5f9ccbfba40486"
          "3ff63f1d4283e9a3c00179fe4b3a1b6e");
    if (km.lenmask != 0xd2) { puts("FAIL: mask of the length byte of 1.3.0"); fails++; }

    // The keys of the blocks: A and B of blocks 0, 1 and 259; the output for key C of blocks 0 and 1, and that
    // of block 259, which is its last half.
    const GroovyChaChaCipher130 c(km.tweakkey, nonces, s);
    uint8_t t[64];
    c.keys_ab(0, t);
    check("keys A and B of block 0 of 1.3.0", hex(t, 64),
          "06b1ca9b6a95f02cca88d0b0a9ef9726b13bc07612fcfbd8cfbdc0168cc308caf740430bb56434c98e664e27ae02010b"
          "b3bc55b6bf769ae5d8276ecb520b00ef");
    c.keys_ab(1, t);
    check("keys A and B of block 1 of 1.3.0", hex(t, 64),
          "b76fbfa1aa6dfd63ceb0ba5e03594a8abf204b9e1efaacf7f92b54a122c6efd30558a933397c4fcff57bfb70cf3510bc"
          "edf95a0c9fd1e70b502b4a595e8ca063");
    c.keys_c(0, t);
    check("key C of blocks 0 and 1 of 1.3.0", hex(t, 64),
          "92fb9a7fab5d009f2526848318cfad158408a9c643471129d1cd112f8d4baf37895648f43aa806fca401930a2484770d"
          "672f460511e7c243f4e2af400e66630a");
    c.keys_ab(259, t);
    check("keys A and B of block 259 of 1.3.0", hex(t, 64),
          "61734e4fdd7012acd82e9a2f1c5408a85e2e03eeb3da3be39dd17e641a385e8e4e27c4d2b08999d0af99a6992d6f0f53"
          "f6fa72e38c2b0c486072c94819020a5c");
    c.keys_c(129, t);
    check("key C of blocks 258 and 259 of 1.3.0", hex(t, 64),
          "b26ee010023a8ca78b853802ee2ec0b43d15124701623603e7f314f50d20098c093fda4a0cc1c6ad1893870fd77b1a08"
          "2faecc0bcb2834f29430d7531b6465c6");

    // Ten blocks (one call of the vector code and two blocks more), and back; six blocks from block 2^32 - 3,
    // an odd block, where the counter wraps around.
    Buf data(640);
    for (size_t i = 0; i < data.size(); i++) data[i] = (uint8_t)(7 * i + 3);
    Buf ct = data;
    c.crypt(ct.data(), ct.size());
    check("ten blocks known answer of 1.3.0", hex(ct.data(), ct.size()),
          "53ba5afefab47fcdc72adc23d363e890188831f53dabf1f968540fbf5ea974cede54725826b09a80527a86254f9e53c6"
          "bf56dac0554503721d91723700df027cf934a057e47d54524320f8b3bbdf49916b03045e92dfcf97214f0640fa4403df"
          "ab1a75c1e4b8aa8dafb54faa88057ebdc21f7eef84b70d4012001afe92108e80158aa6f733fe3c876578a57c8afbbc0b"
          "120227c651b70dba9911d416fe93f93224fa640b557c4e505882ed9e31968b86cd0c6345f6f1727c36e0f050240b39b1"
          "436b4b0212f1c7bacfbe90d078e5964141d12438342a00442fb3908d22bdf564a4e3069998f9ab58ebac1aa97f137b91"
          "c0e9410a4dfc53151e2fee225cde2a5bd653095ac8c6978b7b5be5cf7cd4ab864fa58327f07aa8d21164b4a2935a034d"
          "1467051779bb3823a11bd77c22f602f9d07bb2716f6e430259b0452e96f635b05bc7c59b9725553e713a2e801494b727"
          "b908c98f5251e6cef5205147a8d9b14222beadc60853ef5d2d0229994ac6b24f041543bbffcfae102fdd17f8d8b898c1"
          "ceb13b224e848e87084b54659faf5e6e7e40ead533a1f5873d803210cdbf622e7344d45395da07d15c4a04fa78a6dc1f"
          "6ab94013a14fcd400b31860d20fa68243940a40138b91a023055cf6f8736700ff86d75235f11af2d1f46e62911943e8f"
          "fc2748a96c2a1521a802d8253137195944867668b272f2f5d74bcb9af0e7a0d9d7ede489109f4d096b8423e8c4b6a2d5"
          "4aaa5ddb3c09fc473bb986b74cafdeddb246d7613de1a37df6ffadc49e071793e16806d6605e651cd54772b156a6a91f"
          "c3bb4be4e6c912257c90695ac21aa778bcb8ca31117a6d6e6039a1fa772d52bf3e67f39fde3d851c3ddfcdffb7f12adc"
          "f853ff9978eebfba5815e7402c071f52");
    c.crypt(ct.data(), ct.size());
    if (ct != data) { puts("FAIL: ten blocks round trip of 1.3.0"); fails++; }
    Buf wrap(data.begin(), data.begin() + 384);
    c.crypt(wrap.data(), wrap.size(), (1ull << 32) - 3);
    check("six blocks across the counter wrap of 1.3.0", hex(wrap.data(), wrap.size()),
          "f2399363efa4f7907e2bf077894eda61311ee59951385e54a820cd5b21e777461b362ab4ed2aaa0cd711d7463b2bd3c2"
          "e6d433b41fb652603a1513d3bd176186703ed6d532486b70aac66d0688692a8a9b67a209bf4e8241ce8b363ffdfdd5ea"
          "891c303987b1145c845c13bf0258ba896f619b29ecb8fee68854bb16e651b6ab5129fec0e8c27cbd7d1970431581fb3c"
          "7f38bc1ad9797ab30075ba21de5fd4cfb6288d9e7a4cf74b767eed4a007dbee8afc16029dcf00a8a5b58c6431995066d"
          "991346feccc07976d04aab5fa1189d2635f0f06b24dc95c946984e9f0e26438114442385062e2e9954978e6a9c6e3da6"
          "400ba08405fa1f863421bc7b1e22060ad13fa6dafc7b6e5b2727983fc8a616bbc09478a26de2ce68dcf103f3f5776bc0"
          "4d590576a3dc92655e72ce5b492af42b13a88415b56f8591df437b3ed8fe8568e951fac1c196e5ad3f6005ee672960af"
          "6c398379c4a4a405e4b57d423989f5ea4ec7dd0788510717b1a2baca91a3a9413736cffe382c62e9d443f20f71e823d5");

    // A phrase: K is 64 bytes of Argon2 output, with the salt of the file as the salt of Argon2.
    KeyInput phrase;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    const struct { const char *name; KdfParams kdf; const char *tweakkey, *mackey; uint8_t lenmask; } phrased[] = {
      { "Argon2i", { 10, 3, 1, KDF_ARGON2I },
        "a9793655b6187fd14cd20d9233b2da808e0c542fd6687742da767ca6116e7a42636f3b2b249deffe2977f99740625e19"
        "ace90a34c1a685c1d564c43510b9816d",
        "536ddfe1582c18905e7a6c85a80812d553671b3b2d4a2882a10e2fe84c715c1f51b5b05d475b2ba9a482349cff082d4a"
        "fb468383f99eb852ed4d4a47f9af45d4", 0x8e },
      { "Argon2id", { 10, 1, 1, KDF_ARGON2ID },
        "987196cd0630277d8cdc41ef1d4ed4c7d95e67b3b320842ad4cca7a7ff1799e00dfc20329cf5f11bb5198351b30505a7"
        "9473336457720d94cd14ff51710a8358",
        "f7ebb8bfbd55a26ff00d6218083e6b3a2e17c12cb5528dd9314a21ea98a0c68abc1a91e34504f0767fad0ffb66fc22a6"
        "a8d79039de969103254e244f101c3333", 0xf5 },
    };
    for (const auto &p : phrased) {
      const KeyMaterial130 k = derive_keys_130(phrase, s, nonces, p.kdf);
      check((std::string("tweak key of a phrase with ") + p.name + " in 1.3.0").c_str(), hex(k.tweakkey, 64), p.tweakkey);
      check((std::string("MAC key of a phrase with ") + p.name + " in 1.3.0").c_str(), hex(k.mackey, 64), p.mackey);
      if (k.lenmask != p.lenmask) { printf("FAIL: mask of the length byte of a phrase with %s in 1.3.0\n", p.name); fails++; }
    }

    // A whole container that the other implementation sealed, with the KDF bytes of a key file and the
    // padding bytes ee, opens to its 100 bytes.
    static const char sealed_hex[] =
      "4743013015010400a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf4041424344454647"
      "48494a4b505152535455565758595a5b606162636465666768696a6b51b640f6f0884dddd546a64bb97fcab03aa4eb1d"
      "d7570329ba9835f714f5368e9c1828106c0c285080967ccda542f1661dfa40a83f3971e28f1dc8bf8a4380fc7bb83adf"
      "6ec1e6c2d14c82dbd143eb31c9afdeb678233d47f383bc08b018419fe9562f89b59089b79ab948b49115955f3febb129"
      "456fdeeab7bcad701b9015cae8d794d4ec3f126939c427f1ec8f0fc225b99057e0b0db7ddadef668021235d27259d2b1"
      "c71a6f19ca85b7cf49560af3cd864de6ab749ed0a1c602cbebb2ae2d";
    Buf opened((sizeof sealed_hex - 1) / 2), msg(100);
    unhex(sealed_hex, opened.data(), opened.size());
    for (size_t i = 0; i < msg.size(); i++) msg[i] = (uint8_t)(5 * i + 1);
    if (exit_code([&] { unseal(opened, ki); }) != -1 || opened != msg) { puts("FAIL: a container of 1.3.0 from the other implementation"); fails++; }
  }

  // Known answers of format 1.4.0, from an implementation that shares no code with the program (Python's hmac
  // and hashlib, the ChaCha20 of the cryptography package and OpenSSL's Argon2), with the inputs of format
  // 1.3.0. n enters the tweak key, and the keys of a segment depend on n through the tweak key only.
  {
    KeyInput ki;
    ki.nkeys = NL_130;
    for (int i = 0; i < KEY_LEN_130; i++) ki.key[i / 8][i % 8] = (uint8_t)i;
    uint8_t s[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
    for (int i = 0; i < SALT_LEN_130; i++) s[i] = (uint8_t)(0xa0 + i);
    for (int n = 0; n < STREAMS_130; n++)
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
      const KeyMaterial130 km = derive_keys_140(ki, s, t.n, nonces, KEYFILE_KDF);
      check(("tweak key of 1.4.0, n = " + std::to_string(t.n)).c_str(), hex(km.tweakkey, 64), t.tweakkey);
      check(("MAC key of 1.4.0, n = " + std::to_string(t.n)).c_str(), hex(km.mackey, 64),
            "5f6fcc64da02be563f9d1542058099c2634eccc22d5ef4248b5a451252b6bb7288d15b9500508ca0e963882b251e431a"
            "1dc4afd66d5fe6de061fe9dcf08dabd9");
      if (km.lenmask != 0xaa) { printf("FAIL: mask of the length byte of 1.4.0, n = %u\n", t.n); fails++; }
    }

    // The keys of segments 0, 1 and 259 under the tweak key of n = 8: A and B of each, the output for key C of
    // segments 0 and 1, and that of segment 259, which is its last half.
    const KeyMaterial130 km = derive_keys_140(ki, s, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
    const GroovyChaChaCipher140 c(km.tweakkey, nonces, s, LEVEL_MEDIUM);
    uint8_t t[64];
    c.keys_ab(0, t);
    check("keys A and B of segment 0 of 1.4.0", hex(t, 64),
          "4e63168ef3cab0653dd2168c47a01c9078454fcf663f303dc59b4da8fcd8e7a5c38fd466090df62ec1f65776316eb7ce"
          "d3fdb09bb02adcb5a27ab0110bbb28d7");
    c.keys_ab(1, t);
    check("keys A and B of segment 1 of 1.4.0", hex(t, 64),
          "2d7b431a027dc0fc919f6d7ec55cb41b29ee4580552aba9529c6daacc989b2cba312e039da78b8f346b597936ebed8d7"
          "92471fdcefa7060200409ac421466390");
    c.keys_c(0, t);
    check("key C of segments 0 and 1 of 1.4.0", hex(t, 64),
          "d2a8871dd62812a936053cd02994349559313aed50ab39ceb23d8cde5fb1b21e233f760d35aeac43ecbff7294e28ae05"
          "a2b7ee4c2960264cbca2377f76ca6f27");
    c.keys_ab(259, t);
    check("keys A and B of segment 259 of 1.4.0", hex(t, 64),
          "2bb344e3c09ed5d5c4724748682677a9e618230408816082c856b39460315a97e6ef059422f97ea5e790a1f440b717cd"
          "b481ab046c332fb096347244261680eb");
    c.keys_c(129, t);
    check("key C of segments 258 and 259 of 1.4.0", hex(t, 64),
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
      const KeyMaterial130 k = derive_keys_140(ki, s, r.n, nonces, KEYFILE_KDF);
      const GroovyChaChaCipher140 cr(k.tweakkey, nonces, s, r.n);
      Buf run(data.begin(), data.begin() + r.len);
      cr.crypt(run.data(), run.size(), r.first);
      const std::string what = "blocks " + std::to_string(r.first) + " to " + std::to_string(r.first + r.len / 64 - 1) + " of 1.4.0, n = " + std::to_string(r.n);
      check(("known answer of " + what).c_str(), hex(run.data(), run.size()), r.want);
      cr.crypt(run.data(), run.size(), r.first);
      if (!std::equal(run.begin(), run.end(), data.begin())) { printf("FAIL: round trip of %s\n", what.c_str()); fails++; }
    }

    // A phrase: K is 64 bytes of Argon2 output, with the salt of the file as the salt of Argon2, as in 1.3.0.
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
      const KeyMaterial130 k = derive_keys_140(phrase, s, LEVEL_MEDIUM, nonces, p.kdf);
      check((std::string("tweak key of a phrase with ") + p.name + " in 1.4.0").c_str(), hex(k.tweakkey, 64), p.tweakkey);
      check((std::string("MAC key of a phrase with ") + p.name + " in 1.4.0").c_str(), hex(k.mackey, 64), p.mackey);
      if (k.lenmask != p.lenmask) { printf("FAIL: mask of the length byte of a phrase with %s in 1.4.0\n", p.name); fails++; }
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
      if (opened[8] != k.n || exit_code([&] { unseal(opened, ki); }) != -1 || opened != msg) { printf("FAIL: a container of 1.4.0 with n = %u from the other implementation\n", k.n); fails++; }
    }
  }


  // The two formats apart: for the same key and salt the three keys differ; under the same tweak key the
  // tweaks differ; and a bit of the salt changes a tweak of 1.2.0 and not one of 1.0.0, because in 1.2.0
  // the salt is in the message of the tweak.
  {
    KeyInput ki;
    randbytes(&ki.key[0][0], KEY_LEN);
    uint8_t s[SALT_LEN], nonce[NONCE_LEN];
    randbytes(s, sizeof s);
    randbytes(nonce, sizeof nonce);
    const KeyMaterial a = derive_keys(ki, s, KEYFILE_KDF, FORMAT_100), b = derive_keys(ki, s, KEYFILE_KDF, FORMAT_120);
    if (diffbits(a.tweakkey, b.tweakkey, 32) < 80 || diffbits(a.mackey, b.mackey, 32) < 80) { puts("FAIL: the keys of 1.2.0 are related to those of 1.0.0"); fails++; }
    uint8_t ta[32], tb[32], tc[32];
    for (uint64_t i : { (uint64_t)0, (uint64_t)1, (uint64_t)259, (uint64_t)1 << 40 }) {
      GroovyChaChaCipher(a.tweakkey, nonce, FORMAT_100, s).tweak(i, ta);
      GroovyChaChaCipher(a.tweakkey, nonce, FORMAT_120, s).tweak(i, tb);
      if (diffbits(ta, tb, 32) < 80) { printf("FAIL: the tweak of block %llu of 1.2.0 is related to that of 1.0.0\n", (unsigned long long)i); fails++; }
    }
    for (int bit : { 0, 63, 64, 127 }) {
      uint8_t alt[SALT_LEN];
      memcpy(alt, s, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      GroovyChaChaCipher(a.tweakkey, nonce, FORMAT_120, s).tweak(5, tb);
      GroovyChaChaCipher(a.tweakkey, nonce, FORMAT_120, alt).tweak(5, tc);
      if (diffbits(tb, tc, 32) < 80) { printf("FAIL: salt bit %d has no effect on a tweak of 1.2.0\n", bit); fails++; }
      GroovyChaChaCipher(a.tweakkey, nonce, FORMAT_100, s).tweak(5, ta);
      GroovyChaChaCipher(a.tweakkey, nonce, FORMAT_100, alt).tweak(5, tc);
      if (memcmp(ta, tc, 32) != 0) { printf("FAIL: salt bit %d changes a tweak of 1.0.0\n", bit); fails++; }
    }
  }

  // pad32 fills up to the next block and always adds a byte; unpad32 takes it off again, whatever the three
  // random bits above the length are.
  for (size_t n : { 0, 1, 31, 32, 33, 200 }) {
    Buf p(n), q;
    randbytes(p.data(), n);
    for (int mask : { 0x00, 0x5a, 0xff }) {
      q = p;
      pad32(q, (uint8_t)mask);
      if (q.size() != (n / 32 + 1) * 32 || (n && memcmp(q.data(), p.data(), n) != 0)) { printf("FAIL: pad32 of %zu bytes\n", n); fails++; }
      q[q.size() - 1] ^= 0xE0;
      unpad32(q, (uint8_t)mask);
      if (q != p) { printf("FAIL: pad32 round trip of %zu bytes\n", n); fails++; }
    }
  }

  // The container with a key file and with a phrase, in every format: the size and the magic, a fresh salt
  // and fresh nonces for every container, three nonces that differ from each other in formats 1.3.0 and
  // 1.4.0, and error 13 with nothing decrypted for a changed byte, for the other key, and under the magic or
  // the tag lines of another format.
  {
    KeyInput ki, other, ki8, other8;
    memcpy(ki.key, key, sizeof key);
    memcpy(other.key, key, sizeof key);
    other.key[NL - 1][7] ^= 1;
    ki8.nkeys = other8.nkeys = NL_130;
    randbytes(&ki8.key[0][0], KEY_LEN_130);
    memcpy(other8.key, ki8.key, sizeof other8.key);
    other8.key[NL_130 - 1][7] ^= 1;
    for (Format fmt : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 })
    for (size_t n : { 0, 1, 31, 32, 63, 64, 300 }) {
      const FormatInfo &fi = format_info(fmt);
      const KeyInput &k = fi.keys == NL_130 ? ki8 : ki, &wrong = fi.keys == NL_130 ? other8 : other;
      Buf msg(n);
      randbytes(msg.data(), n);
      Buf f = msg, g = msg;
      seal_format(f, k, fmt, KEYFILE_KDF);
      seal_format(g, k, fmt, KEYFILE_KDF);
      const size_t nonce_at = fi.hdr_len - NONCE_LEN * fi.nonces, salt_at = nonce_at - fi.salt_len;
      if (f.size() != fi.hdr_len + fi.block_len * (n / fi.block_len + 1) + fi.tag_len || memcmp(f.data(), fi.magic, 4) != 0) { printf("FAIL: container of %zu bytes in %s\n", n, fi.name); fails++; }
      if (fmt == FORMAT_140 && f[8] != DEFAULT_LEVEL) { printf("FAIL: a container of %s without n holds %u\n", fi.name, f[8]); fails++; }
      if (!memcmp(&f[salt_at], &g[salt_at], fi.salt_len) || !memcmp(&f[fi.hdr_len], &g[fi.hdr_len], fi.block_len)) { printf("FAIL: salt or first block repeat in %s\n", fi.name); fails++; }
      for (size_t a = 0; a < fi.nonces; a++) {
        if (diffbits(&f[nonce_at + NONCE_LEN * a], &g[nonce_at + NONCE_LEN * a], NONCE_LEN) < 20) { printf("FAIL: nonce %zu repeated in %s\n", a, fi.name); fails++; }
        for (size_t b = a + 1; b < fi.nonces; b++)
          if (diffbits(&f[nonce_at + NONCE_LEN * a], &f[nonce_at + NONCE_LEN * b], NONCE_LEN) < 20) { printf("FAIL: nonces %zu and %zu of a container of %s are related\n", a, b, fi.name); fails++; }
      }
      Buf t = f;
      if (exit_code([&] { unseal(t, wrong); }) != 13 || t != f) { printf("FAIL: a container of %s opens with another key\n", fi.name); fails++; }
      for (size_t at : { (size_t)4, (size_t)8, nonce_at, nonce_at + NONCE_LEN * (fi.nonces / 2), fi.hdr_len - 1, fi.hdr_len, f.size() - fi.tag_len - 1, f.size() - 1 }) {
        t = f;
        t[at] ^= 0x01;
        if (exit_code([&] { unseal(t, k); }) != 13) { printf("FAIL: a container of %s with byte %zu changed is not error 13\n", fi.name, at); fails++; }
      }
      // Under the magic of another format, or tagged as another format, it is error 13.
      for (Format oth : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 }) {
        if (oth == fmt) continue;
        t = f;
        memcpy(t.data(), format_info(oth).magic, 4);
        if (exit_code([&] { unseal(t, k); }) != 13) { printf("FAIL: a container of %s under the magic of %s is not error 13\n", fi.name, format_info(oth).name); fails++; }
        t = f;
        if (exit_code([&] { unseal(t, k, &oth); }) != 13 || t != f) { printf("FAIL: a container of %s tagged as %s is not error 13\n", fi.name, format_info(oth).name); fails++; }
      }
      t = f;
      unseal(t, k, &fmt);
      if (t != msg) { printf("FAIL: a container of %s tagged as its own\n", fi.name); fails++; }
      unseal(f, k);
      unseal(g, k);
      if (f != msg || g != msg) { printf("FAIL: seal and unseal of %zu bytes in %s\n", n, fi.name); fails++; }
    }
    KeyInput phrase;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    for (Format fmt : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 })
    for (const KdfParams &small : { KdfParams{ 10, 1, 1, KDF_ARGON2ID }, KdfParams{ 10, 3, 1, KDF_ARGON2I } }) {
      Buf f = msg;
      seal_format(f, phrase, fmt, small);
      if (f[4] != small.logm || f[5] != small.t || f[6] != small.p || f[7] != small.variant) { puts("FAIL: KDF parameters not in header"); fails++; }
      Buf refused = f;
      phrase.any_kdf = false;
      if (exit_code([&] { unseal(refused, phrase); }) != 13 || refused != f) { puts("FAIL: a container with a 1 MiB table is not refused"); fails++; }
      phrase.any_kdf = true;
      unseal(f, phrase);
      if (f != msg) { puts("FAIL: phrase seal and unseal"); fails++; }
    }
  }

  // The cipher with random keys: twice is the identity, equal plaintext blocks, the tweak key and the
  // nonce, the tweak per block, and a run that starts at a later block; in both formats.
  for (Format fmt : { FORMAT_100, FORMAT_120 }) {
    uint8_t tweakkey[32], nonce[NONCE_LEN], salt[SALT_LEN];
    randbytes(tweakkey, sizeof tweakkey);
    randbytes(nonce, sizeof nonce);
    randbytes(salt, sizeof salt);
    const GroovyChaChaCipher c(tweakkey, nonce, fmt, salt);
    auto enc = [](const GroovyChaChaCipher &with, Buf x) { with.crypt(x.data(), x.size()); return x; };
    Buf one(32), other(32);
    randbytes(one.data(), 32);
    randbytes(other.data(), 32);
    Buf three = one;
    three.insert(three.end(), other.begin(), other.end());
    three.insert(three.end(), one.begin(), one.end());
    const Buf sealed = enc(c, three);
    if (enc(c, sealed) != three) { puts("FAIL: crypt round trip"); fails++; }
    if (diffbits(&sealed[0], &sealed[64], 32) < 80) { puts("FAIL: equal blocks give related ciphertext"); fails++; }
    {
      Buf many(32 * 1000, 0x33);
      if (enc(c, enc(c, many)) != many) { puts("FAIL: crypt round trip of 1000 blocks"); fails++; }
      // Blocks are numbered from the start of the file: a run from block `first` on gives the same
      // bytes as those blocks of a run from block 0, wherever the calls of the vector code fall.
      const Buf part(many.begin(), many.begin() + 32 * 20), whole = enc(c, part);
      for (size_t split : { 1, 7, 8, 9, 13 }) {
        Buf x = part;
        c.crypt(x.data(), 32 * split);
        c.crypt(x.data() + 32 * split, x.size() - 32 * split, split);
        if (x != whole) { printf("FAIL: a run from block %zu differs from the whole\n", split); fails++; }
      }
    }

    const Buf base = enc(c, one);
    for (int bit : { 0, 127, 255 }) {
      uint8_t alt[32];
      memcpy(alt, tweakkey, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher(alt, nonce, fmt, salt), one).data(), 32) < 80) { printf("FAIL: tweak key bit %d has no effect in %s\n", bit, format_info(fmt).name); fails++; }
    }
    for (int bit : { 0, 47, 95 }) {
      uint8_t alt[NONCE_LEN];
      memcpy(alt, nonce, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher(tweakkey, alt, fmt, salt), one).data(), 32) < 80) { printf("FAIL: nonce bit %d has no effect in %s\n", bit, format_info(fmt).name); fails++; }
    }

    // The tweak differs per block index, in every byte of the index: equal blocks at different places
    // get unrelated keystream.
    {
      const Buf zeros = enc(c, Buf(64, 0));
      if (diffbits(&zeros[0], &zeros[32], 32) < 80) { puts("FAIL: the keystream of block 1 is related to that of block 0"); fails++; }
      uint8_t t0[32], t1[32];
      c.tweak(0, t0);
      for (int byte = 0; byte < 8; byte++) {
        c.tweak((uint64_t)1 << (8 * byte), t1);
        if (diffbits(t0, t1, 32) < 80) { printf("FAIL: tweak values related (index byte %d)\n", byte); fails++; }
      }
    }

    // What the destructor leaves does not depend on the keys: two ciphers that differ in the tweak key,
    // the nonce and the salt are the same bytes afterwards (the keyed HMAC states, the nonce and the
    // message head with the salt of format 1.2.0 are gone).
    alignas(GroovyChaChaCipher) static uint8_t room[2][sizeof(GroovyChaChaCipher)];
    uint8_t tweakkey2[32], nonce2[NONCE_LEN], salt2[SALT_LEN];
    randbytes(tweakkey2, sizeof tweakkey2);
    randbytes(nonce2, sizeof nonce2);
    randbytes(salt2, sizeof salt2);
    GroovyChaChaCipher *r[2] = { new (room[0]) GroovyChaChaCipher(tweakkey, nonce, fmt, salt), new (room[1]) GroovyChaChaCipher(tweakkey2, nonce2, fmt, salt2) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~GroovyChaChaCipher();
    r[1]->~GroovyChaChaCipher();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the cipher"); fails++; }
  }

  // The cipher of format 1.3.0 with random keys: twice is the identity, equal plaintext blocks, the tweak
  // key and each of the three nonces, the keys per block and per pair of blocks, and a run that starts at a
  // later block, an odd one included. The thresholds are those of the 256-bit blocks scaled to 512 bits.
  {
    uint8_t tweakkey[64], nonces[STREAMS_130 * NONCE_LEN], salt[SALT_LEN_130];
    randbytes(tweakkey, sizeof tweakkey);
    randbytes(nonces, sizeof nonces);
    randbytes(salt, sizeof salt);
    const GroovyChaChaCipher130 c(tweakkey, nonces, salt);
    auto enc = [](const GroovyChaChaCipher130 &with, Buf x) { with.crypt(x.data(), x.size()); return x; };
    Buf one(64), other(64);
    randbytes(one.data(), 64);
    randbytes(other.data(), 64);
    Buf three = one;
    three.insert(three.end(), other.begin(), other.end());
    three.insert(three.end(), one.begin(), one.end());
    const Buf sealed = enc(c, three);
    if (enc(c, sealed) != three) { puts("FAIL: crypt round trip of 1.3.0"); fails++; }
    if (diffbits(&sealed[0], &sealed[128], 64) < 160) { puts("FAIL: equal blocks give related ciphertext in 1.3.0"); fails++; }
    {
      Buf many(64 * 1000, 0x33);
      if (enc(c, enc(c, many)) != many) { puts("FAIL: crypt round trip of 1000 blocks of 1.3.0"); fails++; }
      // Blocks are numbered from the start of the file: a run from block `first` on gives the same bytes as
      // those blocks of a run from block 0, wherever the calls of the vector code fall and whether the run
      // starts at an even or an odd block.
      const Buf part(many.begin(), many.begin() + 64 * 20), whole = enc(c, part);
      for (size_t split : { 1, 2, 7, 8, 9, 13 }) {
        Buf x = part;
        c.crypt(x.data(), 64 * split);
        c.crypt(x.data() + 64 * split, x.size() - 64 * split, split);
        if (x != whole) { printf("FAIL: a run of 1.3.0 from block %zu differs from the whole\n", split); fails++; }
      }
    }

    const Buf base = enc(c, one);
    for (int bit : { 0, 255, 256, 511 }) {
      uint8_t alt[64];
      memcpy(alt, tweakkey, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher130(alt, nonces, salt), one).data(), 64) < 160) { printf("FAIL: tweak key bit %d has no effect in 1.3.0\n", bit); fails++; }
    }
    for (int bit = 0; bit < STREAMS_130 * NONCE_LEN * 8; bit += 13) {
      uint8_t alt[STREAMS_130 * NONCE_LEN];
      memcpy(alt, nonces, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher130(tweakkey, alt, salt), one).data(), 64) < 160) { printf("FAIL: bit %d of the nonces has no effect in 1.3.0\n", bit); fails++; }
    }
    for (int bit : { 0, 127, 128, 255 }) {
      uint8_t alt[SALT_LEN_130];
      memcpy(alt, salt, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher130(tweakkey, nonces, alt), one).data(), 64) < 160) { printf("FAIL: salt bit %d has no effect on a block of 1.3.0\n", bit); fails++; }
    }
    // Format 1.3.0 is format 1.4.0 at n = 0 with labels of its own: no block of the two is the same.
    Buf at0 = one;
    GroovyChaChaCipher140(tweakkey, nonces, salt, 0).crypt(at0.data(), at0.size());
    if (diffbits(base.data(), at0.data(), 64) < 160) { puts("FAIL: a block of 1.3.0 is related to one of 1.4.0"); fails++; }

    // The keys differ per block in every byte of the block number, and those of key C per pair in every
    // byte of the pair number; equal blocks at different places get unrelated keystream.
    {
      const Buf zeros = enc(c, Buf(128, 0));
      if (diffbits(&zeros[0], &zeros[64], 64) < 160) { puts("FAIL: the keystream of block 1 is related to that of block 0 in 1.3.0"); fails++; }
      uint8_t t0[64], t1[64], u0[64], u1[64];
      c.keys_ab(0, t0);
      c.keys_c(0, u0);
      if (diffbits(t0, u0, 64) < 160) { puts("FAIL: the outputs for keys A and B and for key C are related"); fails++; }
      for (int byte = 0; byte < 8; byte++) {
        c.keys_ab((uint64_t)1 << (8 * byte), t1);
        c.keys_c((uint64_t)1 << (8 * byte), u1);
        if (diffbits(t0, t1, 64) < 160 || diffbits(u0, u1, 64) < 160) { printf("FAIL: keys of 1.3.0 related (number byte %d)\n", byte); fails++; }
      }
    }

    // What the destructor leaves does not depend on the keys: two ciphers that differ in the tweak key, the
    // nonces and the salt are the same bytes afterwards.
    alignas(GroovyChaChaCipher130) static uint8_t room[2][sizeof(GroovyChaChaCipher130)];
    uint8_t tweakkey2[64], nonces2[STREAMS_130 * NONCE_LEN], salt2[SALT_LEN_130];
    randbytes(tweakkey2, sizeof tweakkey2);
    randbytes(nonces2, sizeof nonces2);
    randbytes(salt2, sizeof salt2);
    GroovyChaChaCipher130 *r[2] = { new (room[0]) GroovyChaChaCipher130(tweakkey, nonces, salt), new (room[1]) GroovyChaChaCipher130(tweakkey2, nonces2, salt2) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~GroovyChaChaCipher130();
    r[1]->~GroovyChaChaCipher130();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the cipher of 1.3.0"); fails++; }
  }

  // The cipher of format 1.4.0 with random keys. Block j has the keys of segment j >> n: for every n from 0 to
  // 16, the blocks on both sides of segment boundaries, and blocks far into a file, are the XOR of the three
  // keystream blocks that keys_ab and keys_c give for their segment. A run from any block gives the bytes of
  // the whole, wherever the calls of the vector code and the segments fall; twice is the identity; a bit of
  // the tweak key, of a nonce or of the salt changes a block.
  {
    uint8_t tweakkey[64], nonces[STREAMS_130 * NONCE_LEN], salt[SALT_LEN_130];
    randbytes(tweakkey, sizeof tweakkey);
    randbytes(nonces, sizeof nonces);
    randbytes(salt, sizeof salt);
    uint64_t state = 0x140;
    for (unsigned n = 0; n <= N_MAX_140; n++) {
      const GroovyChaChaCipher140 c(tweakkey, nonces, salt, n);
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
        if (memcmp(got, want, 64) != 0) { printf("FAIL: block %llu of 1.4.0, n = %u, has not the keys of segment %llu\n", (unsigned long long)j, n, (unsigned long long)s); fails++; }
      }
    }
    auto enc = [](const GroovyChaChaCipher140 &with, Buf x) { with.crypt(x.data(), x.size()); return x; };
    Buf part(64 * 70);
    randbytes(part.data(), part.size());
    for (unsigned n : { 0u, 1u, 2u, 3u, 5u, 8u, 16u }) {
      const GroovyChaChaCipher140 c(tweakkey, nonces, salt, n);
      const Buf whole = enc(c, part);
      if (enc(c, whole) != part) { printf("FAIL: crypt round trip of 1.4.0, n = %u\n", n); fails++; }
      for (size_t split : { 1, 2, 3, 5, 7, 8, 9, 13, 31, 32, 33, 64 }) {
        Buf x = part;
        c.crypt(x.data(), 64 * split);
        c.crypt(x.data() + 64 * split, x.size() - 64 * split, split);
        if (x != whole) { printf("FAIL: a run of 1.4.0, n = %u, from block %zu differs from the whole\n", n, split); fails++; }
      }
    }
    // Equal blocks in one segment and in two give unrelated ciphertext; n changes every block but none of
    // segment 0 at n = 0 and 1, which differ in the tweak key only (the program never shares a tweak key
    // between two n: keys.h).
    Buf one(64);
    randbytes(one.data(), 64);
    Buf same;
    for (int i = 0; i < 40; i++) same.insert(same.end(), one.begin(), one.end());
    const GroovyChaChaCipher140 c5(tweakkey, nonces, salt, LEVEL_HIGH);
    const Buf sealed = enc(c5, same);
    for (size_t b : { 1, 31, 32, 39 })
      if (diffbits(&sealed[0], &sealed[64 * b], 64) < 160) { printf("FAIL: equal blocks 0 and %zu give related ciphertext in 1.4.0\n", b); fails++; }
    const Buf base = enc(c5, one);
    for (int bit : { 0, 255, 256, 511 }) {
      uint8_t alt[64];
      memcpy(alt, tweakkey, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher140(alt, nonces, salt, LEVEL_HIGH), one).data(), 64) < 160) { printf("FAIL: tweak key bit %d has no effect in 1.4.0\n", bit); fails++; }
    }
    for (int bit = 0; bit < STREAMS_130 * NONCE_LEN * 8; bit += 13) {
      uint8_t alt[STREAMS_130 * NONCE_LEN];
      memcpy(alt, nonces, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher140(tweakkey, alt, salt, LEVEL_HIGH), one).data(), 64) < 160) { printf("FAIL: bit %d of the nonces has no effect in 1.4.0\n", bit); fails++; }
    }
    for (int bit : { 0, 127, 128, 255 }) {
      uint8_t alt[SALT_LEN_130];
      memcpy(alt, salt, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(GroovyChaChaCipher140(tweakkey, nonces, alt, LEVEL_HIGH), one).data(), 64) < 160) { printf("FAIL: salt bit %d has no effect on a block of 1.4.0\n", bit); fails++; }
    }

    // What the destructor leaves does not depend on the keys.
    alignas(GroovyChaChaCipher140) static uint8_t room[2][sizeof(GroovyChaChaCipher140)];
    uint8_t tweakkey2[64], nonces2[STREAMS_130 * NONCE_LEN], salt2[SALT_LEN_130];
    randbytes(tweakkey2, sizeof tweakkey2);
    randbytes(nonces2, sizeof nonces2);
    randbytes(salt2, sizeof salt2);
    GroovyChaChaCipher140 *r[2] = { new (room[0]) GroovyChaChaCipher140(tweakkey, nonces, salt, LEVEL_HIGH),
                                    new (room[1]) GroovyChaChaCipher140(tweakkey2, nonces2, salt2, LEVEL_HIGH) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~GroovyChaChaCipher140();
    r[1]->~GroovyChaChaCipher140();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the cipher of 1.4.0"); fails++; }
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

  // The keys: a changed bit of the 32 key bytes or of the salt changes every key, the two keys differ
  // from each other, and the destructor leaves none of them.
  {
    uint8_t salt[SALT_LEN];
    randbytes(salt, SALT_LEN);
    KeyInput ki;
    memcpy(ki.key, key, sizeof key);
    const KeyMaterial base = derive_keys(ki, salt, KEYFILE_KDF, FORMAT_100);
    auto shares_a_key = [&](const KeyMaterial &o) {
      return !memcmp(o.tweakkey, base.tweakkey, 32) || !memcmp(o.mackey, base.mackey, 32);
    };
    for (int bit = 0; bit < KEY_LEN * 8; bit += 3) {
      KeyInput alt;
      memcpy(alt.key, key, sizeof key);
      alt.key[bit / 64][bit / 8 % 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys(alt, salt, KEYFILE_KDF, FORMAT_100))) { printf("FAIL: key bit %d leaves a key as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < SALT_LEN * 8; bit += 5) {
      uint8_t s2[SALT_LEN];
      memcpy(s2, salt, SALT_LEN);
      s2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys(ki, s2, KEYFILE_KDF, FORMAT_100))) { printf("FAIL: salt bit %d leaves a key as it was\n", bit); fails++; }
    }
    if (!memcmp(base.tweakkey, base.mackey, 32)) { puts("FAIL: keys that should differ are equal"); fails++; }

    alignas(KeyMaterial) static uint8_t room[2][sizeof(KeyMaterial)];
    uint8_t s2[SALT_LEN];
    randbytes(s2, sizeof s2);
    KeyMaterial *r[2] = { new (room[0]) KeyMaterial(derive_keys(ki, salt, KEYFILE_KDF, FORMAT_100)), new (room[1]) KeyMaterial(derive_keys(ki, s2, KEYFILE_KDF, FORMAT_100)) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~KeyMaterial();
    r[1]->~KeyMaterial();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the key material"); fails++; }
  }

  // Format 1.3.0 apart from the others, with random keys: a changed bit of the 64 key bytes or of the salt
  // changes every key, a changed bit of a nonce changes the tweak key and leaves the MAC key and the mask as
  // they were, the mask changes with the salt, and the keys of 1.3.0 are unrelated to those of 1.2.0 and
  // 1.0.0 with the same first 32 key bytes. The thresholds are those of the 256-bit keys scaled to 512 bits.
  {
    KeyInput ki;
    ki.nkeys = NL_130;
    randbytes(&ki.key[0][0], KEY_LEN_130);
    uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
    randbytes(salt, sizeof salt);
    randbytes(nonces, sizeof nonces);
    const KeyMaterial130 base = derive_keys_130(ki, salt, nonces, KEYFILE_KDF);
    auto shares_a_key = [&](const KeyMaterial130 &o) {
      return diffbits(o.tweakkey, base.tweakkey, 64) < 160 || diffbits(o.mackey, base.mackey, 64) < 160;
    };
    for (int bit = 0; bit < KEY_LEN_130 * 8; bit += 3) {
      KeyInput alt;
      alt.nkeys = NL_130;
      memcpy(alt.key, ki.key, sizeof alt.key);
      alt.key[bit / 64][bit / 8 % 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys_130(alt, salt, nonces, KEYFILE_KDF))) { printf("FAIL: key bit %d leaves a key of 1.3.0 as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < SALT_LEN_130 * 8; bit += 5) {
      uint8_t s2[SALT_LEN_130];
      memcpy(s2, salt, sizeof s2);
      s2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys_130(ki, s2, nonces, KEYFILE_KDF))) { printf("FAIL: salt bit %d leaves a key of 1.3.0 as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < STREAMS_130 * NONCE_LEN * 8; bit += 7) {
      uint8_t n2[STREAMS_130 * NONCE_LEN];
      memcpy(n2, nonces, sizeof n2);
      n2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      const KeyMaterial130 o = derive_keys_130(ki, salt, n2, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160) { printf("FAIL: nonce bit %d leaves the tweak key of 1.3.0 as it was\n", bit); fails++; }
      if (memcmp(o.mackey, base.mackey, 64) != 0 || o.lenmask != base.lenmask) { printf("FAIL: nonce bit %d changes the MAC key or the mask of 1.3.0\n", bit); fails++; }
    }
    // The mask is one byte: of 16 salts, at least two give different masks (all equal by chance: 2^-120).
    bool mask_moves = false;
    for (int i = 0; i < 16 && !mask_moves; i++) {
      uint8_t s2[SALT_LEN_130];
      randbytes(s2, sizeof s2);
      mask_moves = derive_keys_130(ki, s2, nonces, KEYFILE_KDF).lenmask != base.lenmask;
    }
    if (!mask_moves) { puts("FAIL: the mask of 1.3.0 does not change with the salt"); fails++; }
    if (diffbits(base.tweakkey, base.mackey, 64) < 160) { puts("FAIL: the tweak key and the MAC key of 1.3.0 are related"); fails++; }
    KeyInput four;
    memcpy(four.key, ki.key, KEY_LEN);
    for (Format fmt : { FORMAT_100, FORMAT_120 }) {
      const KeyMaterial k = derive_keys(four, salt, KEYFILE_KDF, fmt);
      if (diffbits(k.tweakkey, base.tweakkey, 32) < 80 || diffbits(k.mackey, base.mackey, 32) < 80) { printf("FAIL: the keys of 1.3.0 are related to those of %s\n", format_info(fmt).name); fails++; }
    }

    // What the destructor leaves does not depend on the keys.
    alignas(KeyMaterial130) static uint8_t room[2][sizeof(KeyMaterial130)];
    uint8_t s2[SALT_LEN_130];
    randbytes(s2, sizeof s2);
    KeyMaterial130 *r[2] = { new (room[0]) KeyMaterial130(derive_keys_130(ki, salt, nonces, KEYFILE_KDF)),
                             new (room[1]) KeyMaterial130(derive_keys_130(ki, s2, nonces, KEYFILE_KDF)) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~KeyMaterial130();
    r[1]->~KeyMaterial130();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the key material of 1.3.0"); fails++; }
  }

  // The keys of format 1.4.0, with random keys: n, a bit of the salt and a bit of a nonce change the tweak key;
  // n and the nonces leave the MAC key and the mask as they were; and the keys of 1.4.0 are unrelated to those
  // of 1.3.0 with the same key, salt and nonces.
  {
    KeyInput ki;
    ki.nkeys = NL_130;
    randbytes(&ki.key[0][0], KEY_LEN_130);
    uint8_t salt[SALT_LEN_130], nonces[STREAMS_130 * NONCE_LEN];
    randbytes(salt, sizeof salt);
    randbytes(nonces, sizeof nonces);
    const KeyMaterial130 base = derive_keys_140(ki, salt, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
    for (unsigned n = 0; n <= N_MAX_140; n++) {
      if (n == LEVEL_MEDIUM) continue;
      const KeyMaterial130 o = derive_keys_140(ki, salt, n, nonces, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160) { printf("FAIL: n = %u leaves the tweak key of 1.4.0 as it was\n", n); fails++; }
      if (memcmp(o.mackey, base.mackey, 64) != 0 || o.lenmask != base.lenmask) { printf("FAIL: n = %u changes the MAC key or the mask of 1.4.0\n", n); fails++; }
    }
    for (int bit = 0; bit < KEY_LEN_130 * 8; bit += 11) {
      KeyInput alt;
      alt.nkeys = NL_130;
      memcpy(alt.key, ki.key, sizeof alt.key);
      alt.key[bit / 64][bit / 8 % 8] ^= (uint8_t)(0x80 >> (bit % 8));
      const KeyMaterial130 o = derive_keys_140(alt, salt, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160 || diffbits(o.mackey, base.mackey, 64) < 160) { printf("FAIL: key bit %d leaves a key of 1.4.0 as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < SALT_LEN_130 * 8; bit += 17) {
      uint8_t s2[SALT_LEN_130];
      memcpy(s2, salt, sizeof s2);
      s2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      const KeyMaterial130 o = derive_keys_140(ki, s2, LEVEL_MEDIUM, nonces, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160 || diffbits(o.mackey, base.mackey, 64) < 160) { printf("FAIL: salt bit %d leaves a key of 1.4.0 as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < STREAMS_130 * NONCE_LEN * 8; bit += 7) {
      uint8_t n2[STREAMS_130 * NONCE_LEN];
      memcpy(n2, nonces, sizeof n2);
      n2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      const KeyMaterial130 o = derive_keys_140(ki, salt, LEVEL_MEDIUM, n2, KEYFILE_KDF);
      if (diffbits(o.tweakkey, base.tweakkey, 64) < 160) { printf("FAIL: nonce bit %d leaves the tweak key of 1.4.0 as it was\n", bit); fails++; }
      if (memcmp(o.mackey, base.mackey, 64) != 0 || o.lenmask != base.lenmask) { printf("FAIL: nonce bit %d changes the MAC key or the mask of 1.4.0\n", bit); fails++; }
    }
    const KeyMaterial130 k130 = derive_keys_130(ki, salt, nonces, KEYFILE_KDF);
    if (diffbits(k130.tweakkey, base.tweakkey, 64) < 160 || diffbits(k130.mackey, base.mackey, 64) < 160) { puts("FAIL: the keys of 1.4.0 are related to those of 1.3.0"); fails++; }
    if (diffbits(base.tweakkey, base.mackey, 64) < 160) { puts("FAIL: the tweak key and the MAC key of 1.4.0 are related"); fails++; }
  }

  // A key file fits its formats only: eight keys for 1.3.0 and 1.4.0 and four for 1.0.0 and 1.2.0, else error 5 with
  // nothing sealed or opened, and the message names the key file and what the format needs. A phrase fits
  // every format.
  {
    KeyInput four, eight;
    randbytes(&four.key[0][0], KEY_LEN);
    eight.nkeys = NL_130;
    randbytes(&eight.key[0][0], KEY_LEN_130);
    four.keyfile = "four.key";
    eight.keyfile = "eight.key";
    uint8_t salt[SALT_LEN_130] = { 1 }, nonces[STREAMS_130 * NONCE_LEN] = { 2 };
    if (exit_code([&] { derive_keys_130(four, salt, nonces, KEYFILE_KDF); }) != 5 || errarg != "four.key (format 1.3.0 needs eight keys)") { puts("FAIL: four keys for 1.3.0"); fails++; }
    if (exit_code([&] { derive_keys_140(four, salt, LEVEL_MEDIUM, nonces, KEYFILE_KDF); }) != 5 || errarg != "four.key (format 1.4.0 needs eight keys)") { puts("FAIL: four keys for 1.4.0"); fails++; }
    for (Format fmt : { FORMAT_100, FORMAT_120 }) {
      const std::string want = std::string("eight.key (format ") + format_info(fmt).version + " needs four keys)";
      if (exit_code([&] { derive_keys(eight, salt, KEYFILE_KDF, fmt); }) != 5 || errarg != want) { printf("FAIL: eight keys for %s\n", format_info(fmt).name); fails++; }
    }
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    for (Format fmt : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 }) {
      const KeyInput &fits = format_info(fmt).keys == NL_130 ? eight : four, &misfit = format_info(fmt).keys == NL_130 ? four : eight;
      Buf t = msg;
      if (exit_code([&] { seal_format(t, misfit, fmt, KEYFILE_KDF); }) != 5 || t != msg) { printf("FAIL: %s seals with a key file that does not fit\n", format_info(fmt).name); fails++; }
      Buf sealed = msg;
      seal_format(sealed, fits, fmt, KEYFILE_KDF);
      t = sealed;
      if (exit_code([&] { unseal(t, misfit); }) != 5 || t != sealed) { printf("FAIL: %s opens with a key file that does not fit\n", format_info(fmt).name); fails++; }
      unseal(sealed, fits);
      if (sealed != msg) { printf("FAIL: %s with a key file that fits\n", format_info(fmt).name); fails++; }
    }
  }

  // A container whose KDF bytes are out of range is error 13, and sealing in place leaves no 16 bytes of
  // the message anywhere in the container; in format 1.0.0, and in formats 1.3.0 and 1.4.0, which seal on a
  // path of their own.
  for (Format fmt : { FORMAT_100, FORMAT_130, FORMAT_140 }) {
    KeyInput ki;
    if (format_info(fmt).keys == NL_130) {
      ki.nkeys = NL_130;
      randbytes(&ki.key[0][0], KEY_LEN_130);
    } else {
      memcpy(ki.key, key, sizeof key);
    }
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal_format(sealed, ki, fmt, KEYFILE_KDF);
    for (size_t i = 0; i + 16 <= sealed.size(); i++)
      if (!memcmp(&sealed[i], msg.data(), 16) || !memcmp(&sealed[i], msg.data() + msg.size() - 16, 16)) { printf("FAIL: plaintext left in a sealed buffer of %s\n", format_info(fmt).name); fails++; break; }
    Buf t;
    const struct { size_t at; uint8_t value; } bad[] = { { 4, 22 }, { 4, 9 }, { 5, 0 }, { 5, 5 }, { 6, 0 }, { 6, 9 }, { 7, 2 } };
    for (const auto &b : bad) {
      t = sealed;
      t[b.at] = b.value;
      if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[8], &sealed[8], sealed.size() - 8) != 0) { printf("FAIL: a container of %s with KDF byte %zu set to %u is not error 13\n", format_info(fmt).name, b.at, b.value); fails++; }
    }
    unseal(sealed, ki);
    if (sealed != msg) { printf("FAIL: seal and unseal of %s after the refusals\n", format_info(fmt).name); fails++; }
  }

  // n in the header of format 1.4.0: every n from 0 to 16 seals and opens, with the n in its header; a header
  // whose n was changed is error 13 (the tag); and an n from 17 to 255 is error 13 before any key is derived,
  // so also with a key file of four keys, which would be error 5, and with nothing decrypted. seal takes no n
  // above 16 either: error 13, with the data as it was.
  {
    KeyInput ki, four;
    ki.nkeys = NL_130;
    randbytes(&ki.key[0][0], KEY_LEN_130);
    randbytes(&four.key[0][0], KEY_LEN);
    Buf msg(64 * 70 + 5);
    randbytes(msg.data(), msg.size());
    for (unsigned n = 0; n <= N_MAX_140; n++) {
      Buf f = msg;
      seal(f, ki, n, KEYFILE_KDF);
      if (f[8] != n) { printf("FAIL: a container of 1.4.0 sealed with n = %u holds %u\n", n, f[8]); fails++; }
      for (unsigned other : { n ^ 1u, (n + 8) % 17 }) {
        Buf t = f;
        t[8] = (uint8_t)other;
        if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[9], &f[9], f.size() - 9) != 0) { printf("FAIL: a container of 1.4.0 with n %u changed to %u is not error 13\n", n, other); fails++; }
      }
      unseal(f, ki);
      if (f != msg) { printf("FAIL: seal and unseal of 1.4.0 with n = %u\n", n); fails++; }
    }
    Buf f = msg;
    seal(f, ki, DEFAULT_LEVEL, KEYFILE_KDF);
    for (unsigned bad = N_MAX_140 + 1; bad < 256; bad++) {
      Buf t = f;
      t[8] = (uint8_t)bad;
      Buf u = t;
      if (exit_code([&] { unseal(t, ki); }) != 13 || t != u || exit_code([&] { unseal(u, four); }) != 13 || u != t) { printf("FAIL: a container of 1.4.0 with n = %u is not error 13 before the keys\n", bad); fails++; }
    }
    for (unsigned bad : { N_MAX_140 + 1u, 255u, 256u, 0xFFFFFFFFu }) {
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

  // The key file parser: comments, blank lines, tabs and a missing final newline are fine;
  // anything else that is not four or eight 16-digit hexadecimal keys is error 5.
  {
    const char *good = "; comment\n\n  0001020304050607 trailing words\n\t08090A0B0C0D0E0F\n"
                       "1011121314151617\n; no newline after the last key\n1819202122232425";
    std::string f = write_temp(good);
    uint8_t k[NL_130][8];
    if (readkeyfile(f, k) != NL || k[0][0] != 0x00 || k[0][7] != 0x07 || k[1][0] != 0x08 || k[1][7] != 0x0F || k[3][0] != 0x18 || k[3][7] != 0x25)
      { puts("FAIL: key file parsed wrongly"); fails++; }
    remove_file(f);

    // Eight keys: a fifth line that is a key makes the file one of eight, which must all be there. Text that
    // is no key after the fourth key ends the file there, as in sample.key, and what follows the eighth key is
    // not read. line_of(i) is the line of a key whose eight bytes are i, from 1 to 9; the rows after the last key
    // read are zero.
    auto line_of = [](int i) { std::string s; for (int b = 0; b < 8; b++) { s += '0'; s += (char)('0' + i); } return s + "\n"; };
    std::string four, eight;
    for (int i = 1; i <= 4; i++) four += line_of(i);
    eight = four;
    for (int i = 5; i <= 8; i++) eight += (i == 6 ? "; the sixth key\n\n" : "") + line_of(i);
    const struct { std::string text; int want; } counts[] = {  // want: the keys read, or 0 for error 5
      { four, NL },
      { eight, NL_130 },
      { eight + line_of(9) + "anything at all\n", NL_130 },
      { four + "After GroovyChaCha has read the four keys, it doesn't matter what else is in\nthe keyfile.\n" + line_of(5), NL },
      { four + "0505050505050505x\n", NL },                // 17 characters: no key
      { four + "050505050505050G\n" + line_of(6), NL },    // a digit that is none: no key
      { four + line_of(5), 0 },
      { four + line_of(5) + line_of(6) + line_of(7), 0 },
      { four + line_of(5) + "the sixth key\n" + line_of(7) + line_of(8), 0 },
      { four + line_of(5) + line_of(6) + line_of(7) + "070707070707070\n", 0 },
    };
    for (size_t i = 0; i < sizeof counts / sizeof counts[0]; i++) {
      f = write_temp(counts[i].text);
      uint8_t kk[NL_130][8];
      memset(kk, 0xAA, sizeof kk);
      int got = -1;
      const int rc = exit_code([&] { got = readkeyfile(f, kk); });
      remove_file(f);
      bool ok = counts[i].want == 0 ? rc == 5 : rc == -1 && got == counts[i].want;
      for (int n = 0; ok && rc == -1 && n < NL_130; n++)
        for (int b = 0; b < 8; b++) ok = ok && kk[n][b] == (n < got ? n + 1 : 0);
      if (!ok) { printf("FAIL: key file %zu of the counts gives %d keys, exit code %d\n", i, got, rc); fails++; }
    }
    const struct { const char *first; int more; } bad[] = {
      { "0001020304050607\n", 2 },  // three keys
      { "000102030405060\n", 3 },   // 15 digits
      { "000102030405060G\n", 3 },  // not hexadecimal
      { "00010203040506070\n", 3 }  // 17 digits
    };
    for (const auto &c : bad) {
      std::string text = c.first;
      for (int i = 0; i < c.more; i++) text += "0001020304050607\n";
      f = write_temp(text);
      uint8_t kk[NL_130][8];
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
      uint8_t kk[NL_130][8] = {};
      int rc = exit_code([&] { readkeyfile(f, kk); });
      remove_file(f);
      int want = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
      if (want < 0 ? rc != 5 : (rc != -1 || kk[0][0] != want)) { printf("FAIL: key file digit 0x%02X\n", c); fails++; }
    }
    uint8_t kk[NL_130][8];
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
    const std::string lf = "; a comment\n0001020304050607 first key\n\n\t08090A0B0C0D0E0F\n1011121314151617\n1819202122232425\n";
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf, "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false) };
    uint8_t first[NL_130][8];
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      std::string f = write_temp(variants[i]);
      uint8_t k[NL_130][8] = {};
      int rc = exit_code([&] { readkeyfile(f, k); });
      remove_file(f);
      if (i == 0) memcpy(first, k, sizeof first);
      if (rc != -1 || memcmp(first, k, sizeof k) != 0 || k[3][7] != 0x25) { printf("FAIL: key file variant %zu\n", i); fails++; }
    }
  }

  // E-mail text is written with LF only, the same bytes on every system, and is read back with
  // any line ending, with a byte order mark, as UTF-16 and inside a message.
  {
    check("armor known answer", [] { Buf a = high2low(Buf{ 'S', 'i', 'l', 'l', 'y', 'D', 'E', 'S' }, FORMAT_100); return std::string(a.begin(), a.end()); }().c_str(),
          "\n*BEGIN " FORMAT_NAME_100 " message, valid char: 12\n\nIqZgP7Z4FJDz\n\n*END " FORMAT_NAME_100 " message, CRC: -2065946841\n\n");
    check("armor known answer of 1.2.0", [] { Buf a = high2low(Buf{ 'S', 'i', 'l', 'l', 'y', 'D', 'E', 'S' }, FORMAT_120); return std::string(a.begin(), a.end()); }().c_str(),
          "\n*BEGIN " FORMAT_NAME_120 " message, valid char: 12\n\nIqZgP7Z4FJDz\n\n*END " FORMAT_NAME_120 " message, CRC: -2065946841\n\n");
    check("armor known answer of 1.3.0", [] { Buf a = high2low(Buf{ 'S', 'i', 'l', 'l', 'y', 'D', 'E', 'S' }, FORMAT_130); return std::string(a.begin(), a.end()); }().c_str(),
          "\n*BEGIN " FORMAT_NAME_130 " message, valid char: 12\n\nIqZgP7Z4FJDz\n\n*END " FORMAT_NAME_130 " message, CRC: -2065946841\n\n");
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf arm = high2low(msg, FORMAT_100);
    const std::string lf(arm.begin(), arm.end());
    check("armor of three lines", lf,
          "\n*BEGIN " FORMAT_NAME_100 " message, valid char: 135\n\n2n1JSdz4uEsnK7qWlykFBZi0dQfj53ZSUuXBwVQwMMOfoDIODqG9fhDs7I9b\n"
          "X;7Kym15OcyoqTsXG6qGhxk19YhkZPfT12ZCQtWxsUQgILOPkCI:;pFtbgDc\n3H9LT:76ul0pKjw\n\n*END " FORMAT_NAME_100 " message, CRC: -499477409\n\n");
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf.substr(1), "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false),
                                     "Subject: a message\r\n\r\nSee below.\r\n" + crlf + "-- \r\nsent from somewhere\r\n" };
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      Buf out;
      int rc = exit_code([&] { out = low2high(Buf(variants[i].begin(), variants[i].end()), "test", &armor_format); });
      if (rc != -1 || out != msg) { printf("FAIL: e-mail text variant %zu (error %d)\n", i, rc); fails++; }
    }
    if (armor_format != FORMAT_100) { puts("FAIL: e-mail text of 1.0.0 read as another format"); fails++; }
    {
      // The same text in formats 1.2.0 and 1.3.0: the name in both tag lines, the same lines and CRC between them.
      const Format formats[] = { FORMAT_100, FORMAT_120, FORMAT_130 };
      std::string texts[3];
      for (int i = 0; i < 3; i++) {
        const char *name = format_info(formats[i]).name;
        const Buf arm2 = high2low(msg, formats[i]);
        texts[i].assign(arm2.begin(), arm2.end());
        if (texts[i] != replace_all(lf, FORMAT_NAME_100, name)) { printf("FAIL: e-mail text of %s is not that of 1.0.0 with the name replaced\n", name); fails++; }
        Buf out;
        armor_format = formats[(i + 1) % 3];
        int rc = exit_code([&] { out = low2high(Buf(texts[i].begin(), texts[i].end()), "test", &armor_format); });
        if (rc != -1 || out != msg || armor_format != formats[i]) { printf("FAIL: e-mail text of %s (error %d)\n", name, rc); fails++; }
      }
      // A BEGIN line of one format with the END line of another is error 11.
      for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++) {
          if (i == j) continue;
          const std::string m = texts[i].substr(0, texts[i].find("*END ")) + texts[j].substr(texts[j].find("*END "));
          if (exit_code([&] { low2high(Buf(m.begin(), m.end()), "test", &armor_format); }) != 11) { printf("FAIL: e-mail text with the tag lines of %s and %s is not error 11\n", format_info(formats[i]).name, format_info(formats[j]).name); fails++; }
        }
    }
    for (const char *name : { "GroovyChaCha 2.0.0", "GroovyChaCha 1.1.0", "GroovyChaCha 1.2.1", "GroovyChaCha 1.3.1", "GroovyChaCha 1.4.1", "GroovyChaCha 1.5.0" }) {
      const std::string other = replace_all(lf, FORMAT_NAME_100, name);
      if (exit_code([&] { low2high(Buf(other.begin(), other.end()), "test", &armor_format); }) != 8) { printf("FAIL: e-mail text of %s accepted\n", name); fails++; }
    }

    // The counts are 64-bit numbers: a count of 2^32 + n is not n, a count too large for 64 bits is only damage, and so is a CRC
    // that is not a 32-bit number.
    const struct { const char *name; const char *from, *to; int want; } damaged[] = {
      { "character count above 2^32", "valid char: 135", "valid char: 4294967431", 11 },
      { "character count above 2^64", "valid char: 135", "valid char: 99999999999999999999999", 11 },
      { "CRC above 2^32", "CRC: -499477409", "CRC: 3795489887", 12 },
    };
    for (const auto &d : damaged) {
      const std::string t = replace_all(lf, d.from, d.to);
      if (t == lf || exit_code([&] { low2high(Buf(t.begin(), t.end()), "test", &armor_format); }) != d.want) { printf("FAIL: e-mail text with a %s\n", d.name); fails++; }
    }
  }

  // E-mail text inside a message with CR LF, two texts one after the other (the first counts), and an END
  // line of another format, which is no END line (error 11).
  {
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf arm = high2low(msg, FORMAT_100);
    const std::string t(arm.begin(), arm.end());
    Buf msg2 = msg;
    msg2[0] ^= 1;
    const Buf arm2 = high2low(msg2, FORMAT_100);
    const std::string t2(arm2.begin(), arm2.end());
    const struct { const char *name; std::string text; int want; const Buf *out; } cases[] = {
      { "with CR LF inside a message", "Subject: a message\r\n\r\n" + replace_all(t, "\n", "\r\n") + "-- \r\n", -1, &msg },
      { "followed by another", t + t2, -1, &msg },
      { "with the END line of another format", replace_all(t, "*END " FORMAT_NAME_100, "*END GroovyChaCha 2.0.0"), 11, &msg },
    };
    for (const auto &c : cases) {
      Buf out;
      int rc = exit_code([&] { out = low2high(Buf(c.text.begin(), c.text.end()), "test", &armor_format); });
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
    Sha256 h;
    h.update((const uint8_t *)UNICODE_VERSION, sizeof UNICODE_VERSION);
    for (uint32_t v : UNI_DECOMP_POOL) hash32(h, v);
    for (const UniDecomp &d : UNI_DECOMP) { hash32(h, d.cp); hash32(h, d.pos); hash32(h, d.len); }
    for (const UniClass &c : UNI_CCC) { hash32(h, c.first); hash32(h, c.last); hash32(h, c.ccc); }
    for (const UniPair &p : UNI_COMPOSE) { hash32(h, p.first); hash32(h, p.second); hash32(h, p.composed); }
    for (const UniRange &r : UNI_IGNORABLE) { hash32(h, r.first); hash32(h, r.last); }
    uint8_t o[32];
    h.final(o);
    check("Unicode tables of format " FORMAT_NAME_100, hex(o, 32), "a1f2c91d611f738ad4113758e6f4bc3e4d623cb456fc3fae2ddadd5a2ea95f00");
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
  puts("ok: BLAKE2b, SHA-256, HMAC-SHA-256, SHA-512, HMAC-SHA-512, Argon2id, Argon2i, ChaCha20 and CRC-32 known answers; KDF bounds; "
       "ChaCha20 portable code and vector code agree; keys, tweak and block known answers of the four formats, the counter wrap, containers "
       "of 1.3.0 and 1.4.0 from another implementation; the segments of 1.4.0 for every n, and n in its header; padding; container; key, "
       "salt, n, tweak key, nonce and tweak dependence; ChaCha20 key diffusion; "
       "what the destructors leave; fresh salt and nonces per container; the four formats, their magics and e-mail text; the names of the levels; seal of 1.4.0 at every n and no other; a key file of the "
       "size of its format; errors as exceptions; key file parser of four and eight keys; secret buffers; "
       "key files and e-mail text in other line endings and encodings; normalisation; phrase canonical form; "
       "the normaliser against its reference, its sort and its bounds; Hangul; the longest phrase; Unicode tables");
  return 0;
}
