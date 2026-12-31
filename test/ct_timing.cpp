// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Timing check in the style of dudect (TESTING.md section 5): two classes of input are
// timed in random order and compared with Welch's t-test. For code that runs in constant time the
// two distributions are the same, and |t| stays small however long one measures; a leak shows as a
// |t| that grows with the number of measurements.
//
// Classes: differences of a MAC at its first byte and at its last (the compare and a whole unseal),
// digits against non-digits (the hex decoder), fixed against random data (the cipher of each format, with its tweaks
// or with keys A, B and C of blocks or of segments, and HMAC), a zero key against a random one (ChaCha20, HMAC and the
// key derivation), a line of
// ASCII against one of other scripts and against one that grows the most when it is normalised (the
// canonical form of a phrase). The program exits 1 if some test has |t| above 10 in every one of 3
// rounds: noise on a shared machine passes in some round, a leak does not.
//
// Not a proof, and not a replacement for test/ct_valgrind.cpp, which sees every branch but not what
// the CPU does with them. Not constant-time on purpose and not
// tested: Argon2id in phrase mode.

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <random>
#include <string>
#include <vector>

#include "chacha20.h"
#include "common.h"
#include "container.h"
#include "keys.h"
#include "sha256.h"
#include "sha512.h"
#include "groovychacha_cipher.h"
#include "seal_frozen.h"
#include "test_os.h"
#include "text.h"

namespace {

typedef std::chrono::steady_clock Clock;

struct Welch {
  double n[2] = { 0, 0 }, mean[2] = { 0, 0 }, m2[2] = { 0, 0 };
  void add(int cls, double x)
  {
    n[cls] += 1;
    double d = x - mean[cls];
    mean[cls] += d / n[cls];
    m2[cls] += d * (x - mean[cls]);
  }
  double t() const
  {
    if (n[0] < 2 || n[1] < 2) return 0;
    double v0 = m2[0] / (n[0] - 1), v1 = m2[1] / (n[1] - 1);
    double se = std::sqrt(v0 / n[0] + v1 / n[1]);
    return se > 0 ? (mean[0] - mean[1]) / se : 0;
  }
};

struct Sample { int cls; double ns; };

// One round: `samples` timings of `run()` after `prepare(cls)`, classes in random order, the slowest 5 % dropped
// (interrupts and cache misses of the machine, not of the code). Both classes must read the same
// buffer: an input in another place is a timing difference of its own (alignment, caches), and one
// the test would report as a leak.
double round_t(const std::function<void(int)> &prepare, const std::function<void()> &run, int samples, std::mt19937 &rng)
{
  std::vector<Sample> all;
  all.reserve((size_t)samples);
  for (int i = 0; i < 50; i++) { prepare(i & 1); run(); }  // warm up
  for (int i = 0; i < samples; i++) {
    int cls = (int)(rng() & 1);
    prepare(cls);  // not timed: puts the class's input into the one buffer that run() reads
    Clock::time_point a = Clock::now();
    run();
    Clock::time_point b = Clock::now();
    all.push_back({ cls, (double)std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count() });
  }
  std::vector<double> sorted;
  for (const Sample &s : all) sorted.push_back(s.ns);
  std::sort(sorted.begin(), sorted.end());
  double cut = sorted[sorted.size() * 95 / 100];
  Welch w;
  for (const Sample &s : all)
    if (s.ns <= cut) w.add(s.cls, s.ns);
  return w.t();
}

int failures;

void check(const char *name, const std::function<void(int)> &prepare, const std::function<void()> &run, int samples)
{
  std::mt19937 rng(12345);
  double t[3] = { 0, 0, 0 };
  bool ok = false;
  for (int r = 0; r < 3 && !ok; r++) {
    t[r] = round_t(prepare, run, samples, rng);
    ok = std::fabs(t[r]) < 10;
  }
  printf("%-62s t = %7.2f%s\n", name, t[0], ok ? "" : "   (not below 10 in every round)");
  if (!ok) failures++;
}

// The control: the test must see a leak where there is one. Detected if |t| is above 10 in the first round.
void check_detects(const char *name, const std::function<void(int)> &prepare, const std::function<void()> &run, int samples)
{
  std::mt19937 rng(54321);
  double t = round_t(prepare, run, samples, rng);
  bool seen = std::fabs(t) > 10;
  printf("%-62s t = %7.2f%s\n", name, t, seen ? "   (detected, as it must be)" : "   (NOT detected: the test is blind)");
  if (!seen) failures++;
}

volatile uint64_t sink;
int scale = 1;  // argument 1: more samples for a more sensitive run

}  // namespace

int main(int argc, char **argv)
{
  if (argc > 1) scale = std::max(1, atoi(argv[1]));
  std::mt19937 rng(777);
  auto random_bytes = [&](uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rng(); };

  // The MAC compare: one array differs from the other at the first byte, or at the last.
  uint8_t cmp_a[64], cmp_b[64], cmp_first[64], cmp_last[64];
  random_bytes(cmp_a, 64);
  memcpy(cmp_first, cmp_a, 64); cmp_first[0] ^= 0x55;
  memcpy(cmp_last, cmp_a, 64); cmp_last[63] ^= 0x55;
  auto prepare_cmp = [&](int cls) { memcpy(cmp_b, cls ? cmp_last : cmp_first, 64); };
  check("ct_equal, difference first or last byte", prepare_cmp, [&] {
    uint64_t acc = 0;
    for (int i = 0; i < 2000; i++) acc += ct_equal(cmp_a, cmp_b, 64);
    sink = acc;
  }, 3000 * scale);

  // The control: a comparison that stops at the first difference. It must be detected.
  check_detects("control: early-exit compare", prepare_cmp, [&] {
    uint64_t acc = 0;
    for (int i = 0; i < 2000; i++) {
      bool eq = true;
      for (int k = 0; k < 64; k++) {
        if (cmp_a[k] != cmp_b[k]) { eq = false; break; }
      }
      acc += eq;
    }
    sink = acc;
  }, 3000 * scale);

  // Hex decoding: 256 digits or 256 bytes that are none.
  {
    uint8_t digits[256], others[256], work[256];
    for (int i = 0; i < 256; i++) { digits[i] = (uint8_t)"0123456789abcdefABCDEF"[i % 22]; others[i] = (uint8_t)"ghijklmnopqrstuvwxyz!?"[i % 22]; }
    check("hex_digit, digits or other bytes", [&](int cls) { memcpy(work, cls ? others : digits, 256); }, [&] {
      uint32_t acc = 0;
      for (int rep = 0; rep < 8; rep++)
        for (int i = 0; i < 256; i++) acc += hex_digit(work[i]);
      sink = acc;
    }, 3000 * scale);
  }

  // ChaCha20: eight blocks under zero keys or random keys. The portable code, and the vector code where
  // the build and the CPU have it.
  for (int vector = 0; vector < (chacha20_vector_available() ? 2 : 1); vector++) {
    const bool vec = vector == 1;
    uint8_t zero[8 * 32] = {}, rnd[8 * 32], keys[8 * 32], nonce[12], out[8 * 64];
    random_bytes(rnd, sizeof rnd);
    random_bytes(nonce, sizeof nonce);
    check(vec ? "chacha20_blocks vector, zero or random keys" : "chacha20_blocks portable, zero or random keys", [&](int cls) { memcpy(keys, cls ? rnd : zero, sizeof keys); }, [&] {
      for (int i = 0; i < (vec ? 40 : 10); i++) chacha20_blocks(keys, (uint32_t)i, nonce, out, 8, vec);
      sink = out[0];
    }, 2000 * scale);
  }

  // Eight blocks of zeros or of random data through the cipher with its tweaks, and the keys of a zero
  // key file or a random one; in both formats.
  for (Format format : { FORMAT_100, FORMAT_120 }) {
    const std::string in_format = std::string(", format ") + format_info(format).version;
    uint8_t tweakkey[32], nonce[NONCE_LEN], salt[SALT_LEN];
    random_bytes(tweakkey, sizeof tweakkey);
    random_bytes(nonce, sizeof nonce);
    random_bytes(salt, sizeof salt);
    const GroovyChaChaCipher c(tweakkey, nonce, format, salt);
    std::vector<uint8_t> zdata(256, 0), rdata(256), input(256), work(256);
    random_bytes(rdata.data(), 256);
    check(("GroovyChaChaCipher, zero or random data" + in_format).c_str(), [&](int cls) { input = cls ? rdata : zdata; }, [&] {
      for (int i = 0; i < 4; i++) {
        memcpy(work.data(), input.data(), 256);
        c.crypt(work.data(), 256);
      }
      sink = work[0];
    }, 2000 * scale);

    KeyInput in;
    in.usephrase = false;
    uint8_t zkey[NL * 8] = {}, rkey[NL * 8];
    random_bytes(rkey, sizeof rkey);
    check(("derive_keys, zero or random key file" + in_format).c_str(), [&](int cls) { memcpy(in.key, cls ? rkey : zkey, sizeof zkey); }, [&] {
      for (int i = 0; i < 5; i++) {
        const KeyMaterial km = derive_keys(in, salt, KEYFILE_KDF, format);
        sink = km.lenmask;
      }
    }, 2000 * scale);
  }

  // The same in format 1.3.0: eight blocks of 64 bytes through the three streams and their keys, and the
  // keys of a zero key file of eight keys or a random one.
  {
    uint8_t tweakkey[64], nonces[STREAMS_130 * NONCE_LEN], salt[SALT_LEN_130];
    random_bytes(tweakkey, sizeof tweakkey);
    random_bytes(nonces, sizeof nonces);
    random_bytes(salt, sizeof salt);
    const GroovyChaChaCipher130 c(tweakkey, nonces, salt);
    std::vector<uint8_t> zdata(512, 0), rdata(512), input(512), work(512);
    random_bytes(rdata.data(), 512);
    check("GroovyChaChaCipher130, zero or random data, format 1.3.0", [&](int cls) { input = cls ? rdata : zdata; }, [&] {
      for (int i = 0; i < 2; i++) {
        memcpy(work.data(), input.data(), 512);
        c.crypt(work.data(), 512);
      }
      sink = work[0];
    }, 2000 * scale);

    KeyInput in;
    in.usephrase = false;
    in.nkeys = NL_130;
    uint8_t zkey[NL_130 * 8] = {}, rkey[NL_130 * 8];
    random_bytes(rkey, sizeof rkey);
    check("derive_keys_130, zero or random key file, format 1.3.0", [&](int cls) { memcpy(in.key, cls ? rkey : zkey, sizeof zkey); }, [&] {
      for (int i = 0; i < 5; i++) {
        const KeyMaterial130 km = derive_keys_130(in, salt, nonces, KEYFILE_KDF);
        sink = km.lenmask;
      }
    }, 2000 * scale);
  }

  // The same in format 1.4.0 at its three levels: sixteen blocks of 64 bytes, from block 30, through the three
  // streams and the keys of their segments (at n = 5 the run crosses a segment boundary), and the keys of a
  // zero key file of eight keys or a random one.
  for (unsigned n : { (unsigned)LEVEL_MAX, (unsigned)LEVEL_HIGH, (unsigned)LEVEL_MEDIUM }) {
    const std::string at_n = ", format 1.4.0, n = " + std::to_string(n);
    uint8_t tweakkey[64], nonces[STREAMS_130 * NONCE_LEN], salt[SALT_LEN_130];
    random_bytes(tweakkey, sizeof tweakkey);
    random_bytes(nonces, sizeof nonces);
    random_bytes(salt, sizeof salt);
    const GroovyChaChaCipher140 c(tweakkey, nonces, salt, n);
    std::vector<uint8_t> zdata(1024, 0), rdata(1024), input(1024), work(1024);
    random_bytes(rdata.data(), 1024);
    check(("GroovyChaChaCipher140, zero or random data" + at_n).c_str(), [&](int cls) { input = cls ? rdata : zdata; }, [&] {
      memcpy(work.data(), input.data(), 1024);
      c.crypt(work.data(), 1024, 30);
      sink = work[0];
    }, 2000 * scale);

    KeyInput in;
    in.usephrase = false;
    in.nkeys = NL_130;
    uint8_t zkey[NL_130 * 8] = {}, rkey[NL_130 * 8];
    random_bytes(rkey, sizeof rkey);
    check(("derive_keys_140, zero or random key file" + at_n).c_str(), [&](int cls) { memcpy(in.key, cls ? rkey : zkey, sizeof zkey); }, [&] {
      for (int i = 0; i < 5; i++) {
        const KeyMaterial130 km = derive_keys_140(in, salt, n, nonces, KEYFILE_KDF);
        sink = km.lenmask;
      }
    }, 2000 * scale);
  }

  // HMAC-SHA-256: zero or random message, zero or random key.
  {
    uint8_t zkey[32] = {}, rkey[32], key[32], out[32];
    random_bytes(rkey, 32);
    std::vector<uint8_t> zmsg(512, 0), rmsg(512), msg(512);
    random_bytes(rmsg.data(), 512);
    memcpy(key, rkey, 32);
    check("Hmac256, zero or random message", [&](int cls) { msg = cls ? rmsg : zmsg; }, [&] {
      for (int i = 0; i < 20; i++) Hmac256(key, 32).mac(msg.data(), 512, out);
      sink = out[0];
    }, 2000 * scale);
    msg = rmsg;
    check("Hmac256, zero key or random key", [&](int cls) { memcpy(key, cls ? rkey : zkey, 32); }, [&] {
      for (int i = 0; i < 20; i++) Hmac256(key, 32).mac(msg.data(), 512, out);
      sink = out[0];
    }, 2000 * scale);
  }

  // HMAC-SHA-512: zero or random message, zero or random key.
  {
    uint8_t zkey[64] = {}, rkey[64], key[64], out[64];
    random_bytes(rkey, 64);
    std::vector<uint8_t> zmsg(512, 0), rmsg(512), msg(512);
    random_bytes(rmsg.data(), 512);
    memcpy(key, rkey, 64);
    check("Hmac512, zero or random message", [&](int cls) { msg = cls ? rmsg : zmsg; }, [&] {
      for (int i = 0; i < 20; i++) Hmac512(key, 64).mac(msg.data(), 512, out);
      sink = out[0];
    }, 2000 * scale);
    msg = rmsg;
    check("Hmac512, zero key or random key", [&](int cls) { memcpy(key, cls ? rkey : zkey, 64); }, [&] {
      for (int i = 0; i < 20; i++) Hmac512(key, 64).mac(msg.data(), 512, out);
      sink = out[0];
    }, 2000 * scale);
  }

  // The canonical form of a phrase: three lines of 24 bytes. ASCII, which the normalisation leaves as
  // it is; other scripts, with an accent typed apart, Hangul, a full-width letter, an invisible
  // character and one outside the BMP; and eight times U+FDFA, which becomes 144 code points.
  {
    const uint8_t ascii[] = "twenty-four characters..";
    const uint8_t mixed[] = { 0xC3, 0xA9, 0xCE, 0xA9, 0xE6, 0x97, 0xA5, 0xED, 0x95, 0x9C, 0xF0, 0x9D, 0x84, 0x9E, 'e', 0xCC, 0x81,
                              0xEF, 0xBC, 0xA1, 0xE2, 0x80, 0x8B, 'x' };
    uint8_t longest[24], line[24];
    for (int i = 0; i < 24; i += 3) { longest[i] = 0xEF; longest[i + 1] = 0xB7; longest[i + 2] = 0xBA; }
    SecretBuf out;
    PhraseScan r;
    phrase_scan(mixed, 24, out, r);
    const bool mixed_ok = !r.not_utf8 && !r.control && !r.too_long && r.len == 18;
    phrase_scan(longest, 24, out, r);
    if (!mixed_ok || r.not_utf8 || r.control || r.too_long || r.len != 264) { puts("FAIL: the phrases of the timing test are not what they are meant to be"); failures++; }
    check("phrase_scan, ASCII or other scripts", [&](int cls) { memcpy(line, cls ? mixed : ascii, 24); }, [&] {
      phrase_scan(line, 24, out, r);
      sink = r.len;
    }, 600 * scale);
    check("phrase_scan, ASCII or the longest result", [&](int cls) { memcpy(line, cls ? longest : ascii, 24); }, [&] {
      phrase_scan(line, 24, out, r);
      sink = r.len;
    }, 600 * scale);
    // A line of a Windows console: 24 code units of ASCII, or 12 pairs.
    uint16_t plain[24], pairs[24], units[24];
    for (int i = 0; i < 24; i++) { plain[i] = (uint16_t)('a' + i); pairs[i] = (uint16_t)(i % 2 ? 0xDD1E : 0xD834); }
    check("utf16_to_utf8, ASCII or pairs", [&](int cls) { memcpy(units, cls ? pairs : plain, sizeof units); }, [&] {
      uint64_t acc = 0;
      for (int i = 0; i < 20; i++) acc += utf16_to_utf8(units, 24, out);
      sink = acc;
    }, 2000 * scale);
  }

  // Unseal of a container whose tag is wrong in the first or in the last byte: the time to the
  // error must not say where the tags differ (key file mode, no Argon2id); in the four formats, each with
  // the key file of its size.
  for (Format format : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 }) {
    KeyInput in;
    in.usephrase = false;
    in.nkeys = format_info(format).keys;
    for (int n = 0; n < in.nkeys; n++) random_bytes(in.key[n], 8);
    Buf sealed(300);
    random_bytes(sealed.data(), sealed.size());
    seal_format(sealed, in, format, KEYFILE_KDF);
    Buf d;
    d.reserve(sealed.size());
    intptr_t saved = silence_stderr();  // errorexit reports to stderr
    check((std::string("unseal, tag wrong in first or last byte, format ") + format_info(format).version).c_str(), [&](int cls) {
      d = sealed;  // the same buffer for both classes; the capacity is already there
      d[cls ? d.size() - 1 : d.size() - format_info(format).tag_len] ^= 0x55;
    }, [&] {
      for (int i = 0; i < 1; i++) {
        try { unseal(d, in); } catch (const ExitError &) {}
      }
    }, 4000 * scale);
    restore_stderr(saved);
  }

  if (failures) { printf("FAIL: %d timing tests\n", failures); return 1; }
  puts("ok: no timing difference found between the input classes");
  return 0;
}
