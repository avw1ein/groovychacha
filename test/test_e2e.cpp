// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// End-to-end tests: runs the real binary. The operating system comes in through test_os.h only.
//
//   test_e2e <groovychacha binary> <source root> [--scan-lib <residue_scan.so>] [--scan-exe <groovychacha_scan>]
//            [--no-address-limit]
//   test_e2e --nfc-phrase       prints the non-ASCII phrase of the fixtures (for the release skill)
//   test_e2e <groovychacha binary> <source root> --interop-make <directory> <label>
//   test_e2e <groovychacha binary> <source root> --interop-check <directory> <label>,<label>...
//            files made by one build for the others, and files of all builds opened by this one (TESTING.md section 6)
//
// The residue scan (does a secret survive in the memory of the exited process?) searches the process
// as it ends, in one of two ways: a library that is preloaded into the real binary, or the scan
// binary, which is the program built so that it scans itself at the end. Both use
// the same search code (residue_core.cpp). Where a part cannot run, the test says so and why, so that
// a skip is never silent.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "chacha20.h"
#include "common.h"
#include "container.h"
#include "kdf.h"
#include "keys.h"
#include "platform.h"
#include "sha256.h"
#include "sha512.h"
#include "groovychacha_cipher.h"
#include "test_os.h"
#include "version.h"

namespace {

std::string exe, root, tmp, scan_log;

// One way to scan: a library for LD_PRELOAD, or another binary in place of the program.
struct Scanner {
  std::string name, lib, program;
};
std::vector<Scanner> scanners;
Scanner current;
bool use_limit = true;  // limit the address space of a child where the OS can (not under a sanitizer, which reserves a lot, nor under emulation)

bool limit_possible() { return use_limit && can_limit_address_space(); }

[[noreturn]] void die(const std::string &what)
{
  printf("FAIL: %s\n", what.c_str());
  if (!scan_log.empty()) printf("%s\n", scan_log.c_str());
  fflush(stdout);
  exit(1);
}

void need(bool ok, const std::string &what)
{
  if (!ok) die(what);
}

void passed(const char *what) { printf("ok: %s\n", what); }
void skipped(const std::string &why) { printf("skipped: %s\n", why.c_str()); }

std::string T(const std::string &name) { return tmp + "/" + name; }
std::string R(const std::string &name) { return root + "/" + name; }

// ---- bytes and text. The sources are ASCII: every non-ASCII character is named by its number.

std::string B(std::initializer_list<int> bytes)
{
  std::string s;
  for (int b : bytes) s += (char)b;
  return s;
}

std::string utf8(std::initializer_list<uint32_t> cps)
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

std::string cat(const std::string &a, const std::string &b) { return a + b; }

// Latin, Greek, Japanese and one character outside the BMP: what the fixture hello-utf8-phrase.gcha was made with.
std::string nfc_phrase()
{
  return utf8({ 'C', 'r', 0xE8, 'm', 'e', ' ', 'b', 'r', 0xFB, 'l', 0xE9, 'e', ',', ' ', 0x3A9, 0x3BC, 0x3AD, 0x3B3, 0x3B1, ',', ' ',
                0x65E5, 0x672C, 0x8A9E, 0x306E, 0x30C6, 0x30B9, 0x30C8, ',', ' ', 0x1D11E, ' ', 'c', 'l', 'e', 'f' });
}

// The same text typed another way: a byte order mark, decomposed accents, a no-break space, the ohm and
// micro signs, a full-width comma and letters, half-width katakana, a zero width space, a soft hyphen,
// a trailing ideographic space.
std::string other_phrase()
{
  return utf8({ 0xFEFF, 'C', 'r', 'e', 0x300, 'm', 'e', 0xA0, 'b', 'r', 'u', 0x302, 'l', 'e', 0x301, 'e', ',', ' ', 0x2126, 0xB5, 0x3B5, 0x301,
                0x3B3, 0x3B1, 0xFF0C, ' ', 0x65E5, 0x672C, 0x200B, 0x8A9E, 0x306E, 0xFF83, 0xFF7D, 0xFF84, ',', ' ', 0x1D11E, ' ', 0xFF43, 0xFF4C, 0xAD,
                0xFF45, 0xFF46, 0x3000 });
}

std::string replace_all(std::string s, const std::string &from, const std::string &to)
{
  for (size_t at = 0; (at = s.find(from, at)) != std::string::npos; at += to.size()) s.replace(at, from.size(), to);
  return s;
}

std::string crlf(const std::string &s) { return replace_all(s, "\n", "\r\n"); }
std::string cr_only(const std::string &s) { return replace_all(s, "\n", "\r"); }
std::string with_bom(const std::string &s) { return B({ 0xEF, 0xBB, 0xBF }) + s; }
std::string utf16le(const std::string &s)  // ASCII text as UTF-16 with a byte order mark
{
  std::string o = B({ 0xFF, 0xFE });
  for (char c : s) { o += c; o += '\0'; }
  return o;
}

std::vector<std::string> lines_of(const std::string &s)
{
  std::vector<std::string> v;
  size_t at = 0;
  while (at < s.size()) {
    size_t nl = s.find('\n', at);
    if (nl == std::string::npos) nl = s.size();
    v.push_back(s.substr(at, nl - at));
    at = nl + 1;
  }
  return v;
}

// ---- files

bool slurp(const std::string &name, std::string &data)
{
  uint64_t size = 0;
  FileHandle f = open_input(name, &size);
  if (f == NO_FILE) return false;
  data.clear();
  uint8_t buf[65536];
  for (;;) {
    int64_t k = read_input(f, buf, sizeof buf);
    if (k <= 0) break;
    data.append((const char *)buf, (size_t)k);
  }
  close_file(f);
  return true;
}

std::string get(const std::string &name)
{
  std::string d;
  need(slurp(name, d), "cannot read " + name);
  return d;
}

void put(const std::string &name, const std::string &data)
{
  FileHandle f = open_output(name);
  need(f != NO_FILE, "cannot write " + name);
  need(write_output(f, (const uint8_t *)data.data(), data.size()), "cannot write " + name);
  close_file(f);
}

// ---- running the program

RunResult sd(const std::vector<std::string> &args, const RunOptions &opt = RunOptions())
{
  RunResult r = run_program(exe, args, opt);
  need(r.started, "cannot start " + exe);
  return r;
}

RunOptions with_stdin(const std::string &s)
{
  RunOptions o;
  o.stdin_data = s;
  return o;
}

std::string str(int n) { return std::to_string(n); }

// Expects the program to end with this exit code.
RunResult sd_rc(int want, const std::vector<std::string> &args, const RunOptions &opt, const std::string &what)
{
  RunResult r = sd(args, opt);
  if (r.code != want) die(what + " (exit code " + str(r.code) + ", wanted " + str(want) + "): " + r.err);
  return r;
}

void sd_ok(const std::vector<std::string> &args, const std::string &what, const RunOptions &opt = RunOptions())
{
  sd_rc(0, args, opt, what);
}

std::vector<std::string> act(const char *a, const std::string &in, const std::string &out, const std::string &key)
{
  std::vector<std::string> v = { std::string("act=") + a, "in=" + in, "out=" + out };
  v.push_back(key == "phrase" ? key : "key=" + key);
  return v;
}

// The same command with one more word. A phrase test that is not about the KDF asks for Argon2id, one pass
// instead of the six of Argon2i.
std::vector<std::string> with(std::vector<std::string> args, const std::string &word)
{
  args.push_back(word);
  return args;
}

std::mt19937 rng(20260521);
std::string random_bytes(size_t n)
{
  std::string s(n, '\0');
  for (char &c : s) c = (char)rng();
  return s;
}

size_t differing_bytes(const std::string &a, const std::string &b)
{
  size_t n = 0;
  for (size_t i = 0; i < a.size() && i < b.size(); i++) n += a[i] != b[i];
  return n;
}

// ---- the tests

// Each format: the word that asks for it, its name in the tag lines of an e-mail text, its magic, what its
// container looks like from outside (the header of magic, parameters, salt and nonces, the block and the
// tag; the salt starts at byte 8), and the sample key file of its size.
struct Shape { const char *word, *name; std::string magic; size_t hdr, block, tag, salt; const char *key; };
const Shape F100 = { "format=1.0.0", "GroovyChaCha 1.0.0", B({ 'G', 'C', 1, 0x00 }), 36, 32, 32, 16, "sample.key" };
const Shape F120 = { "format=1.2.0", "GroovyChaCha 1.2.0", B({ 'G', 'C', 1, 0x20 }), 36, 32, 32, 16, "sample.key" };
const Shape F130 = { "format=1.3.0", "GroovyChaCha 1.3.0", B({ 'G', 'C', 1, 0x30 }), 76, 64, 64, 32, "sample512.key" };
const Shape *const SHAPES[] = { &F100, &F120, &F130 };
// The format that the program writes when nothing asks for one.
const Shape &UNASKED = F130;
// The size of a container of n bytes in the format.
size_t container_size(const Shape &f, size_t n) { return f.hdr + f.block * (n / f.block + 1) + f.tag; }
// A command in a format: with its word, but for the format written when nothing asks, which gets none.
std::vector<std::string> in_format(std::vector<std::string> args, const Shape &f)
{
  if (&f != &UNASKED) args.push_back(f.word);
  return args;
}

std::string hello_txt;  // what hello.gcha holds

void golden_files(const std::string &phrase, const std::string &utf8_phrase)
{
  sd_ok(act("dm", R("hello.gcha"), T("hello.txt"), R("sample.key")), "hello.gcha does not decrypt");
  hello_txt = get(T("hello.txt"));
  need(hello_txt.compare(0, 6, "Hello,") == 0, "hello.gcha decrypts to something else");
  passed("hello.gcha decrypts");

  // Written when format 1.0.0 was frozen and never regenerated: these fail as soon as the file format
  // changes, and the phrase rules are part of it. The two phrase files without a name for the KDF were
  // made with what the program does when nothing is asked, Argon2i.
  sd_ok(act("d", R("test/format-1.0.0/hello.bin"), T("g1.txt"), R("sample.key")), "binary fixture does not decrypt");
  need(get(T("g1.txt")) == hello_txt, "binary fixture decrypts to something else");
  sd_ok(act("dm", R("test/format-1.0.0/hello-phrase.gcha"), T("g2.txt"), "phrase"), "phrase fixture does not decrypt", with_stdin(phrase + "\n"));
  need(get(T("g2.txt")) == hello_txt, "phrase fixture decrypts to something else");
  sd_ok(act("dm", R("test/format-1.0.0/hello-utf8-phrase.gcha"), T("g3.txt"), "phrase"), "non-ASCII phrase fixture does not decrypt",
        with_stdin(utf8_phrase + "\n"));
  need(get(T("g3.txt")) == hello_txt, "non-ASCII phrase fixture decrypts to something else");
  sd_ok(act("dm", R("test/format-1.0.0/hello-argon2id-phrase.gcha"), T("g4.txt"), "phrase"), "Argon2id phrase fixture does not decrypt",
        with_stdin(phrase + "\n"));
  need(get(T("g4.txt")) == hello_txt, "Argon2id phrase fixture decrypts to something else");
  passed("files of format 1.0.0 decrypt (binary, and e-mail style with an ASCII and a non-ASCII phrase and with Argon2id)");

  // Written when format 1.2.0 was frozen and never regenerated, from the text of hello.gcha, in the same
  // way: the two phrase files without a name for the KDF hold Argon2i.
  sd_ok(act("d", R("test/format-1.2.0/hello.bin"), T("h1.txt"), R("sample.key")), "binary fixture of 1.2.0 does not decrypt");
  need(get(T("h1.txt")) == hello_txt, "binary fixture of 1.2.0 decrypts to something else");
  sd_ok(act("dm", R("test/format-1.2.0/hello-phrase.gcha"), T("h2.txt"), "phrase"), "phrase fixture of 1.2.0 does not decrypt", with_stdin(phrase + "\n"));
  need(get(T("h2.txt")) == hello_txt, "phrase fixture of 1.2.0 decrypts to something else");
  sd_ok(act("dm", R("test/format-1.2.0/hello-utf8-phrase.gcha"), T("h3.txt"), "phrase"), "non-ASCII phrase fixture of 1.2.0 does not decrypt",
        with_stdin(utf8_phrase + "\n"));
  need(get(T("h3.txt")) == hello_txt, "non-ASCII phrase fixture of 1.2.0 decrypts to something else");
  sd_ok(act("dm", R("test/format-1.2.0/hello-argon2id-phrase.gcha"), T("h4.txt"), "phrase"), "Argon2id phrase fixture of 1.2.0 does not decrypt",
        with_stdin(phrase + "\n"));
  need(get(T("h4.txt")) == hello_txt, "Argon2id phrase fixture of 1.2.0 decrypts to something else");
  passed("files of format 1.2.0 decrypt (binary, and e-mail style with an ASCII and a non-ASCII phrase and with Argon2id)");

  // Written when format 1.3.0 was frozen and never regenerated, from the text of hello.gcha, in the same
  // way, the binary file with the key file of eight keys: the two phrase files without a name for the KDF
  // hold Argon2i.
  sd_ok(act("d", R("test/format-1.3.0/hello.bin"), T("i1.txt"), R("sample512.key")), "binary fixture of 1.3.0 does not decrypt");
  need(get(T("i1.txt")) == hello_txt, "binary fixture of 1.3.0 decrypts to something else");
  sd_ok(act("dm", R("test/format-1.3.0/hello-phrase.gcha"), T("i2.txt"), "phrase"), "phrase fixture of 1.3.0 does not decrypt", with_stdin(phrase + "\n"));
  need(get(T("i2.txt")) == hello_txt, "phrase fixture of 1.3.0 decrypts to something else");
  sd_ok(act("dm", R("test/format-1.3.0/hello-utf8-phrase.gcha"), T("i3.txt"), "phrase"), "non-ASCII phrase fixture of 1.3.0 does not decrypt",
        with_stdin(utf8_phrase + "\n"));
  need(get(T("i3.txt")) == hello_txt, "non-ASCII phrase fixture of 1.3.0 decrypts to something else");
  sd_ok(act("dm", R("test/format-1.3.0/hello-argon2id-phrase.gcha"), T("i4.txt"), "phrase"), "Argon2id phrase fixture of 1.3.0 does not decrypt",
        with_stdin(phrase + "\n"));
  need(get(T("i4.txt")) == hello_txt, "Argon2id phrase fixture of 1.3.0 decrypts to something else");
  passed("files of format 1.3.0 decrypt (binary with the key file of eight keys, and e-mail style with an ASCII and a non-ASCII phrase and with Argon2id)");
}

void round_trips(const Shape &f)
{
  // The sizes are around the block.
  const size_t b = f.block;
  for (size_t size : { (size_t)0, (size_t)1, b - 1, b, b + 1, 8 * b - 1, 8 * b, 8 * b + 1, (size_t)1000, (size_t)5000 }) {
    const std::string what = str((int)size) + " bytes in " + f.name;
    std::string data = random_bytes(size);
    put(T("in.bin"), data);
    sd_ok(in_format(act("e", T("in.bin"), T("e.bin"), R(f.key)), f), "encryption of " + what);
    need(get(T("e.bin")).compare(0, 4, f.magic) == 0, "encryption of " + what + " wrote another format");
    need(get(T("e.bin")).size() == container_size(f, size), "encryption of " + what + " wrote a container of another size");
    sd_ok(act("d", T("e.bin"), T("d.bin"), R(f.key)), "decryption of " + what);
    need(get(T("d.bin")) == data, "binary round trip of " + what);
    sd_ok(in_format(act("em", T("in.bin"), T("e.txt"), R(f.key)), f), "e-mail encryption of " + what);
    sd_ok(act("dm", T("e.txt"), T("d2.bin"), R(f.key)), "e-mail decryption of " + what);
    need(get(T("d2.bin")) == data, "e-mail round trip of " + what);
  }
  passed((std::string("round trips (binary and e-mail style) in ") + f.name).c_str());

  put(T("in.bin"), random_bytes(1));
  sd_ok(in_format(act("e", T("in.bin"), T("e.bin"), R(f.key)), f), "encryption of one byte");
  need(get(T("e.bin")).size() == f.hdr + f.block + f.tag, "unexpected container size");
  passed((std::string("a container is header + one block + tag in ") + f.name + ": " + str((int)f.hdr) + " + " + str((int)f.block) + " + " +
          str((int)f.tag) + " bytes").c_str());
}

void phrases(const std::string &phrase)
{
  sd_ok(with(act("em", R("hello.gcha"), T("p.txt"), "phrase"), "argon2id"), "phrase encryption", with_stdin(phrase + "\n"));
  sd_ok(act("dm", T("p.txt"), T("p.out"), "phrase"), "phrase decryption", with_stdin(phrase + "\n"));
  need(get(T("p.out")) == get(R("hello.gcha")), "phrase round trip mismatch");
  passed("phrase round trip");

  sd_rc(10, act("e", R("hello.gcha"), T("short"), "phrase"), with_stdin("nineteen chars 123\n"), "short phrase accepted");
  need(!file_exists(T("short")), "short phrase left an output file");
  if (limit_possible()) {
    RunOptions o = with_stdin(phrase + "\n");
    o.address_space_limit_kb = 1500000;
    sd_rc(7, act("e", R("hello.gcha"), T("nomem"), "phrase"), o, "phrase mode without 2 GiB did not stop with error 7");
    need(!file_exists(T("nomem")), "error 7 left an output file");
    passed("short phrase and missing memory are refused");
  } else {
    passed("short phrase is refused");
    skipped("error 7 with too little memory (the address space of a child cannot be limited on this OS, under a sanitizer or under emulation)");
  }

  // requirelock and GROOVYCHACHA_REQUIRE_LOCK=1: the 2 GiB must be locked or the program stops with
  // error 15 before it writes anything. Whether the lock succeeds depends on the machine (limit,
  // CAP_IPC_LOCK, OS), so both outcomes are allowed, but each must be a whole one.
  for (int by_option = 0; by_option < 2; by_option++) {
    const std::string tag = by_option ? "strict_o" : "strict";
    const std::string what = by_option ? "requirelock" : "GROOVYCHACHA_REQUIRE_LOCK";
    RunOptions o = with_stdin(phrase + "\n");
    std::vector<std::string> args = with(act("e", R("hello.gcha"), T(tag), "phrase"), "argon2id");
    if (by_option) args.push_back("requirelock");
    else o.env.push_back("GROOVYCHACHA_REQUIRE_LOCK=1");
    RunResult r = sd(args, o);
    if (r.code == 15) {
      need(!file_exists(T(tag)), "error 15 left an output file");
      need(r.err.find("ERROR#15") != std::string::npos, "error 15 without its message: " + r.err);
      passed((what + ": the 2 GiB could not be locked, error 15 and no output").c_str());
    } else {
      need(r.code == 0, what + " gave exit code " + str(r.code) + ": " + r.err);
      sd_ok(act("d", T(tag), T(tag + ".out"), "phrase"), "decrypting what strict mode wrote", with_stdin(phrase + "\n"));
      need(get(T(tag + ".out")) == get(R("hello.gcha")), what + " round trip mismatch");
      passed((what + ": the 2 GiB were locked, round trip").c_str());
    }
  }
  {
    std::vector<std::string> twice = act("e", R("hello.gcha"), T("strict2"), "phrase");
    twice.push_back("requirelock");
    twice.push_back("requirelock");
    sd_rc(9, twice, with_stdin(phrase + "\n"), "second requirelock");
    twice.push_back("requirelock");
    sd_rc(9, twice, with_stdin(phrase + "\n"), "third requirelock");
    twice.push_back("requirelock");
    sd_rc(3, twice, with_stdin(phrase + "\n"), "eight arguments");
    std::vector<std::string> dup = act("e", R("hello.gcha"), T("strict2"), "phrase");
    dup[2] = "requirelock";  // in the place of out=
    dup.push_back("requirelock");
    sd_rc(9, dup, with_stdin(phrase + "\n"), "requirelock in the place of out= and again at the end");
    need(!file_exists(T("strict2")), "a refused command line left an output file");
    passed("requirelock: a second requirelock is error 9, also as the sixth or seventh argument; an eighth argument is error 3");
  }
}

// The phrase KDF: chosen when encrypting, by a word or a variable, and recorded in header bytes 4 to 7.
// Argon2i (2 GiB, six passes, four lanes) unless Argon2id (one pass) is asked for; a word goes before a
// variable, and of the two variables GROOVYCHACHA_ARGON2I goes first.
void kdf_choice(const std::string &phrase)
{
  const std::string hello = get(R("hello.gcha"));
  put(T("a2.in"), hello);
  const std::string argon2i = B({ 21, 6, 4, 1 }), argon2id = B({ 21, 1, 4, 0 });
  // Binary output, so that the header can be looked at.
  auto kdf_of = [&](const std::string &file) { const std::string f = get(T(file)); return f.size() > 8 ? f.substr(4, 4) : std::string(); };
  auto encrypt = [&](const std::string &out, const std::vector<std::string> &words, const std::vector<std::string> &env, const std::string &what) {
    std::vector<std::string> args = act("e", T("a2.in"), T(out), "phrase");
    for (const std::string &w : words) args.push_back(w);
    RunOptions o = with_stdin(phrase + "\n");
    o.env = env;
    sd_ok(args, what, o);
    return kdf_of(out);
  };

  need(encrypt("a2.default", {}, {}, "encryption without a KDF word") == argon2i, "the default is not Argon2i with 2^21 KiB, 6 passes, 4 lanes");
  need(encrypt("a2.word", { "argon2i" }, { "GROOVYCHACHA_ARGON2ID=1" }, "encryption with the word argon2i and GROOVYCHACHA_ARGON2ID=1") == argon2i,
       "the word argon2i did not go before GROOVYCHACHA_ARGON2ID=1");
  need(encrypt("a2.both", {}, { "GROOVYCHACHA_ARGON2ID=1", "GROOVYCHACHA_ARGON2I=1" }, "encryption with both KDF variables") == argon2i,
       "GROOVYCHACHA_ARGON2I=1 did not go before GROOVYCHACHA_ARGON2ID=1");
  // Only exactly "1" counts, as for GROOVYCHACHA_REQUIRE_LOCK.
  need(encrypt("a2.no", {}, { "GROOVYCHACHA_ARGON2ID=yes" }, "encryption with GROOVYCHACHA_ARGON2ID=yes") == argon2i, "GROOVYCHACHA_ARGON2ID=yes gave Argon2id");
  need(encrypt("a2.id", { "argon2id" }, {}, "encryption with the word argon2id") == argon2id, "the word argon2id did not write 2^21 KiB, 1 pass, 4 lanes, variant 0");
  need(encrypt("a2.idword", { "argon2id" }, { "GROOVYCHACHA_ARGON2I=1" }, "encryption with the word argon2id and GROOVYCHACHA_ARGON2I=1") == argon2id,
       "the word argon2id did not go before GROOVYCHACHA_ARGON2I=1");
  need(encrypt("a2.env", {}, { "GROOVYCHACHA_ARGON2ID=1" }, "encryption with GROOVYCHACHA_ARGON2ID=1") == argon2id, "GROOVYCHACHA_ARGON2ID=1 did not give Argon2id");
  need(encrypt("a2.env2", {}, { "GROOVYCHACHA_ARGON2ID=1", "GROOVYCHACHA_ARGON2I=yes" }, "encryption with GROOVYCHACHA_ARGON2I=yes") == argon2id, "GROOVYCHACHA_ARGON2I=yes gave Argon2i");
  passed("the phrase KDF: Argon2i unless the word argon2id or GROOVYCHACHA_ARGON2ID=1 asks for Argon2id; a word goes before a variable, GROOVYCHACHA_ARGON2I before GROOVYCHACHA_ARGON2ID");

  // Decryption needs neither. With a word or a variable present it still follows the header.
  sd_ok(act("d", T("a2.default"), T("a2.out"), "phrase"), "decryption of an Argon2i file", with_stdin(phrase + "\n"));
  need(get(T("a2.out")) == hello, "Argon2i round trip mismatch");
  RunOptions denv = with_stdin(phrase + "\n");
  denv.env.push_back("GROOVYCHACHA_ARGON2I=1");
  sd_ok(with(act("d", T("a2.id"), T("a2.out2"), "phrase"), "argon2i"), "decryption of an Argon2id file with the word argon2i", denv);
  need(get(T("a2.out2")) == hello, "an Argon2id file did not decrypt when Argon2i was named");
  sd_ok(with(act("d", T("a2.env"), T("a2.out3"), "phrase"), "argon2id"), "decryption of an Argon2id file with the word argon2id", with_stdin(phrase + "\n"));
  need(get(T("a2.out3")) == hello, "an Argon2id file did not decrypt when Argon2id was named");
  passed("decryption of both variants without a word, and with a word that names the other");

  // Header byte 7 is authenticated: the keys of the other variant differ, so the flip is error 13.
  std::string flipped = get(T("a2.word"));
  flipped[7] = 0;
  put(T("a2.flip"), flipped);
  sd_rc(13, act("d", T("a2.flip"), T("x"), "phrase"), with_stdin(phrase + "\n"), "an Argon2i file with byte 7 set to Argon2id was accepted");
  need(!file_exists(T("x")), "a refused file left an output file");

  // A key file has no KDF: either word is an error when encrypting (before anything is asked or written), the
  // variables are ignored, and its container carries the Argon2id bytes.
  for (const char *word : { "argon2i", "argon2id" }) {
    sd_rc(10, with(act("e", T("a2.in"), T("a2.k"), R(UNASKED.key)), word), RunOptions(), std::string("the word ") + word + " with a key file was accepted");
    need(!file_exists(T("a2.k")), std::string("the word ") + word + " with a key file left an output file");
  }
  for (const char *variable : { "GROOVYCHACHA_ARGON2I=1", "GROOVYCHACHA_ARGON2ID=1" }) {
    RunOptions kenv;
    kenv.env.push_back(variable);
    sd_ok(act("e", T("a2.in"), T("a2.k"), R(UNASKED.key)), std::string("key file encryption with ") + variable, kenv);
    need(kdf_of("a2.k") == argon2id, std::string(variable) + " changed a key file container");
    for (const char *word : { "argon2i", "argon2id" }) {
      sd_ok(with(act("d", T("a2.k"), T("a2.kout"), R(UNASKED.key)), word), std::string("key file decryption with the word ") + word, kenv);
      need(get(T("a2.kout")) == hello, std::string("key file round trip with the word ") + word + " mismatch");
    }
  }

  // The words are like requirelock: each at most once; and the two together ask for two things, in any
  // order and also when decrypting. All of it before the phrase is asked.
  const std::vector<std::vector<std::string>> twice = { { "argon2i", "argon2i" }, { "argon2id", "argon2id" }, { "argon2i", "argon2id" }, { "argon2id", "argon2i" } };
  for (const char *a : { "e", "d" })
    for (const std::vector<std::string> &words : twice) {
      RunResult r = sd(with(with(act(a, T("a2.id"), T("a2.two"), "phrase"), words[0]), words[1]), with_stdin(phrase + "\n"));
      need(r.code == 9 && r.err.find("ERROR#9") != std::string::npos && r.err.find("argon2i") != std::string::npos && r.err.find("Enter key phrase") == std::string::npos,
           words[0] + " with " + words[1] + " gave exit code " + str(r.code) + ": " + r.err);
    }
  need(!file_exists(T("a2.two")), "a refused command line left an output file");
  passed("argon2i and argon2id: a key file refuses them when encrypting and ignores them otherwise, a second KDF word is error 9");

  // The keys come from the phrase or from the key file. Both together is refused before the phrase is
  // asked, in either order and also when decrypting: the key file would not be used.
  for (const char *a : { "e", "d" })
    for (int key_first = 0; key_first < 2; key_first++) {
      std::vector<std::string> args = { std::string("act=") + a, "in=" + T("a2.id"), "out=" + T("a2.pk") };
      args.push_back(key_first ? "key=" + R("sample.key") : "phrase");
      args.push_back(key_first ? "phrase" : "key=" + R("sample.key"));
      RunResult r = sd(args, with_stdin(phrase + "\n"));
      need(r.code == 9 && r.err.find("ERROR#9") != std::string::npos && r.err.find("phrase;key=") != std::string::npos && r.err.find("Enter key phrase") == std::string::npos,
           std::string("phrase together with key= (act=") + a + ") gave exit code " + str(r.code) + ": " + r.err);
    }
  need(!file_exists(T("a2.pk")), "phrase together with key= left an output file");
  passed("phrase together with key= is error 9");
}

// The format that is written, the words of the command line and what is too many of them.
void command_line()
{
  const std::string hello = get(R("hello.gcha"));
  put(T("f.in"), hello);
  const std::string phrase = "The quick brown fox jumps over the lazy dog, again and again.";

  // The magic and the tag lines of the format written when nothing asks, with a key file and with a phrase.
  const size_t size = container_size(UNASKED, hello.size());
  const std::string unasked = UNASKED.name;
  sd_ok(act("e", T("f.in"), T("f.key"), R(UNASKED.key)), "encryption with a key file");
  need(get(T("f.key")).compare(0, 4, UNASKED.magic) == 0 && get(T("f.key")).size() == size, "the program did not write a container of " + unasked);
  sd_ok(act("em", T("f.in"), T("f.txt"), R(UNASKED.key)), "e-mail encryption with a key file");
  const std::string text = get(T("f.txt"));
  need(text.find("*BEGIN " + unasked + " message") != std::string::npos && text.find("*END " + unasked + " message") != std::string::npos,
       "the program did not write the tag lines of " + unasked);
  sd_ok(with(act("e", T("f.in"), T("f.ph"), "phrase"), "argon2id"), "phrase encryption", with_stdin(phrase + "\n"));
  need(get(T("f.ph")).compare(0, 4, UNASKED.magic) == 0, "the program did not write " + unasked + " with a phrase");
  const struct { const char *a, *file, *key; } opens[] = { { "d", "f.key", "key" }, { "dm", "f.txt", "key" }, { "d", "f.ph", "phrase" } };
  for (const auto &o : opens) {
    sd_ok(act(o.a, T(o.file), T("f.out"), strcmp(o.key, "phrase") == 0 ? "phrase" : R(UNASKED.key)), std::string("decryption of ") + o.file,
          with_stdin(phrase + "\n"));
    need(get(T("f.out")) == hello, std::string("decryption of ") + o.file + " gives something else");
  }
  passed("the format written when nothing asks comes with a key file and a phrase, binary and e-mail, and opens again");

  // The most that a command line can hold is seven arguments, one word of each kind among them; an eighth is error 3.
  std::vector<std::string> full = { "act=e", "in=" + T("f.in"), "out=" + T("f.full"), "phrase", "format=1.0.0", "argon2id", "requirelock" };
  RunResult r = sd(full, with_stdin(phrase + "\n"));
  need(r.code == 0 || r.code == 15, "a command line with one word of each kind gave exit code " + str(r.code) + ": " + r.err);
  need((r.code == 0) == file_exists(T("f.full")), "a command line with one word of each kind: exit code and output file do not agree");
  full.push_back("key=" + R("sample.key"));
  sd_rc(3, full, with_stdin(phrase + "\n"), "eight arguments");
  passed("seven arguments are the most; an eighth is error 3");

  // The usage text names the release, every word and every variable.
  r = sd({});
  need(r.code == 3, "the usage text came with exit code " + str(r.code));
  for (const std::string &word : { std::string("GroovyChaCha " PACKAGE_VERSION), std::string("Usage:"), std::string("[format=1.0.0|1.2.0|1.3.0]"),
                                   std::string("[argon2i|argon2id]"), std::string("[requirelock]"), std::string("GROOVYCHACHA_FORMAT=1.0.0"),
                                   std::string("GROOVYCHACHA_ARGON2I=1"), std::string("GROOVYCHACHA_ARGON2ID=1"), std::string("format 1.3.0, 1.2.0 or 1.0.0"),
                                   "Without the word or the variable: " + unasked.substr(13) + "." })
    need(r.out.find(word) != std::string::npos, "the usage text does not have " + word + ": " + r.out);
  passed("the usage text names the release, the words, the variables, every format and the one written when nothing asks");
}

// The three formats: the word and the variable that ask for one, which goes first, what a file of each
// format looks like, how it opens, and what is refused before the phrase is asked for.
void formats()
{
  const std::string hello = get(R("hello.gcha"));
  put(T("fm.in"), hello);
  const std::string phrase = "The quick brown fox jumps over the lazy dog, again and again.";
  auto is_binary_of = [&](const std::string &file, const Shape &f) {
    const std::string c = get(file);
    return c.size() == container_size(f, hello.size()) && c.compare(0, 4, f.magic) == 0;
  };
  // An e-mail text of the format names only that one.
  auto is_text_of = [&](const std::string &file, const Shape &f) {
    const std::string t = get(file);
    bool ok = t.find(std::string("*BEGIN ") + f.name + " message") != std::string::npos && t.find(std::string("*END ") + f.name + " message") != std::string::npos;
    for (const Shape *o : SHAPES)
      if (o != &f) ok = ok && t.find(std::string(o->word).substr(7)) == std::string::npos;
    return ok;
  };
  auto env = [](const std::string &value) {
    RunOptions o;
    o.env.push_back("GROOVYCHACHA_FORMAT=" + value);
    return o;
  };

  // The word and the variable each write their format, binary and e-mail; the word goes before the variable.
  for (const Shape *f : SHAPES) {
    const std::string v = std::string(f->word).substr(7), what = std::string(f->name), key = R(f->key);
    sd_ok(with(act("e", T("fm.in"), T("fm.w.bin"), key), f->word), "encryption with " + std::string(f->word));
    need(is_binary_of(T("fm.w.bin"), *f), std::string(f->word) + " did not write a container of " + what);
    sd_ok(with(act("em", T("fm.in"), T("fm.w.txt"), key), f->word), "e-mail encryption with " + std::string(f->word));
    need(is_text_of(T("fm.w.txt"), *f), std::string(f->word) + " did not write the tag lines of " + what);
    sd_ok(act("e", T("fm.in"), T("fm.v.bin"), key), "encryption with GROOVYCHACHA_FORMAT=" + v, env(v));
    need(is_binary_of(T("fm.v.bin"), *f), "GROOVYCHACHA_FORMAT=" + v + " did not write a container of " + what);
    sd_ok(act("em", T("fm.in"), T("fm.v.txt"), key), "e-mail encryption with GROOVYCHACHA_FORMAT=" + v, env(v));
    need(is_text_of(T("fm.v.txt"), *f), "GROOVYCHACHA_FORMAT=" + v + " did not write the tag lines of " + what);
    const Shape &o = f == &F100 ? F120 : F100;
    sd_ok(with(act("e", T("fm.in"), T("fm.wv.bin"), key), f->word), "encryption with a word and the variable", env(std::string(o.word).substr(7)));
    need(is_binary_of(T("fm.wv.bin"), *f), std::string(f->word) + " did not go before GROOVYCHACHA_FORMAT=" + std::string(o.word).substr(7));
    sd_ok(with(act("e", T("fm.in"), T("fm.wb.bin"), key), f->word), "encryption with a word and a variable that names no format", env("2.0.0"));
    need(is_binary_of(T("fm.wb.bin"), *f), "with " + std::string(f->word) + " a variable that names no format was not ignored");
    sd_ok(with(with(act("e", T("fm.in"), T("fm.ph"), "phrase"), f->word), "argon2id"), "phrase encryption with " + std::string(f->word), with_stdin(phrase + "\n"));
    need(is_binary_of(T("fm.ph"), *f), std::string(f->word) + " did not write " + what + " with a phrase");

    // Each file opens without a word, with any word and with any variable.
    for (const char *file : { "fm.w.bin", "fm.w.txt", "fm.v.bin", "fm.wv.bin" }) {
      const char *a = strstr(file, ".txt") ? "dm" : "d";
      for (const char *word : { "", "format=1.0.0", "format=1.2.0", "format=1.3.0" }) {
        std::vector<std::string> args = act(a, T(file), T("fm.out"), key);
        if (*word) args.push_back(word);
        sd_ok(args, std::string("decryption of ") + file + " of " + what + " " + word, env("2.0.0"));
        need(get(T("fm.out")) == hello, std::string("decryption of ") + file + " of " + what + " gives something else");
      }
    }
    sd_ok(act("d", T("fm.ph"), T("fm.out"), "phrase"), "phrase decryption of " + what, with_stdin(phrase + "\n"));
    need(get(T("fm.out")) == hello, "phrase decryption of " + what + " gives something else");
  }
  passed("format= and GROOVYCHACHA_FORMAT write each format, binary and e-mail; the word goes first; each file opens with any word");

  // Without the word or the variable the program writes 1.3.0; the word or the variable of 1.0.0 or 1.2.0
  // writes that format.
  sd_ok(act("e", T("fm.in"), T("fm.d.bin"), R(UNASKED.key)), "encryption without a word");
  need(is_binary_of(T("fm.d.bin"), UNASKED), "without a word the program did not write a container of " + std::string(UNASKED.name));
  sd_ok(act("em", T("fm.in"), T("fm.d.txt"), R(UNASKED.key)), "e-mail encryption without a word");
  need(is_text_of(T("fm.d.txt"), UNASKED), "without a word the program did not write an e-mail text of " + std::string(UNASKED.name) + " alone");
  for (const Shape *f : { &F100, &F120 })
    for (int by_word = 0; by_word < 2; by_word++) {
      const std::string v = std::string(f->word).substr(7);
      const RunOptions o = by_word ? RunOptions() : env(v);
      const std::string how = by_word ? f->word : "GROOVYCHACHA_FORMAT=" + v;
      std::vector<std::string> b = act("e", T("fm.in"), T("fm.o.bin"), R(f->key)), m = act("em", T("fm.in"), T("fm.o.txt"), R(f->key));
      if (by_word) { b.push_back(f->word); m.push_back(f->word); }
      sd_ok(b, "encryption with " + how, o);
      need(is_binary_of(T("fm.o.bin"), *f), how + " did not write a container of " + f->name);
      sd_ok(m, "e-mail encryption with " + how, o);
      need(is_text_of(T("fm.o.txt"), *f), how + " did not write an e-mail text of " + f->name + " alone");
    }
  passed("without the word or the variable the program writes 1.3.0; the word or the variable of 1.0.0 or 1.2.0 writes that format");

  // Refusals, each before the phrase is asked for and with no output file: a word that names no format,
  // in both directions; a variable that names no format, when encrypting without the word; format= twice.
  const std::string key = R(F120.key);
  sd_ok(with(act("e", T("fm.in"), T("fm.c.bin"), key), "format=1.2.0"), "encryption in 1.2.0");
  sd_ok(with(act("em", T("fm.in"), T("fm.c.txt"), key), "format=1.2.0"), "e-mail encryption in 1.2.0");
  auto refused = [&](int want, const std::vector<std::string> &args, const RunOptions &opt, const std::string &what) {
    remove_file(T("fm.no"));
    RunResult r = sd_rc(want, args, opt, what);
    need(r.err.find("ERROR#" + str(want)) != std::string::npos && r.err.find("Enter key phrase") == std::string::npos, what + ": " + r.err);
    need(!file_exists(T("fm.no")), what + " left an output file");
  };
  for (const char *a : { "e", "em", "d", "dm" }) {
    const bool enc = a[0] == 'e';
    const std::string in = enc ? T("fm.in") : a[1] ? T("fm.c.txt") : T("fm.c.bin");
    for (const char *bad : { "format=1.1.0", "format=", "format=1.2", "format=2.0.0", "format=1.2.0 ", "format=1.3", "format=1.3.1" }) {
      RunOptions o = with_stdin(phrase + "\n");
      refused(4, with(act(a, in, T("fm.no"), "phrase"), bad), o, std::string("act=") + a + " with " + bad);
    }
    RunOptions twice = with_stdin(phrase + "\n");
    refused(9, with(with(act(a, in, T("fm.no"), "phrase"), "format=1.2.0"), "format=1.2.0"), twice, std::string("act=") + a + " with format= twice");
    refused(9, with(with(act(a, in, T("fm.no"), "phrase"), "format=1.0.0"), "format=1.2.0"), twice, std::string("act=") + a + " with two formats");
    refused(9, with(with(act(a, in, T("fm.no"), "phrase"), "format=1.3.0"), "format=1.2.0"), twice, std::string("act=") + a + " with 1.3.0 and another format");
    for (const char *bad : { "1.1.0", "1.2", "x", "1.2.0 ", "1.3.1" }) {
      RunOptions o = env(bad);
      o.stdin_data = phrase + "\n";
      if (enc) {
        remove_file(T("fm.no"));
        RunResult r = sd_rc(4, act(a, in, T("fm.no"), "phrase"), o, std::string("act=") + a + " with GROOVYCHACHA_FORMAT=" + bad);
        need(r.err.find("GROOVYCHACHA_FORMAT") != std::string::npos && r.err.find("Enter key phrase") == std::string::npos && !file_exists(T("fm.no")),
             std::string("GROOVYCHACHA_FORMAT=") + bad + ": " + r.err);
      } else {
        sd_ok(act(a, in, T("fm.out"), key), std::string("act=") + a + " with GROOVYCHACHA_FORMAT=" + bad, o);
        need(get(T("fm.out")) == hello, std::string("decryption with GROOVYCHACHA_FORMAT=") + bad + " gives something else");
      }
    }
  }
  // An empty variable asks for nothing.
  sd_ok(act("e", T("fm.in"), T("fm.empty"), R(UNASKED.key)), "encryption with GROOVYCHACHA_FORMAT empty", env(""));
  need(is_binary_of(T("fm.empty"), UNASKED), "an empty GROOVYCHACHA_FORMAT did not write " + std::string(UNASKED.name));
  passed("a word or variable that names no format is error 4 and format= twice error 9, before the phrase and with no output");

  // A file of one format under the magic or between the tag lines of another is error 13, also with the key
  // file of that other format; a BEGIN line of one format with the END line of another is error 11.
  for (const Shape *f : SHAPES) {
    sd_ok(with(act("e", T("fm.in"), T("fm.x.bin"), R(f->key)), f->word), "encryption");
    sd_ok(with(act("em", T("fm.in"), T("fm.x.txt"), R(f->key)), f->word), "e-mail encryption");
    const std::string c = get(T("fm.x.bin")), t = get(T("fm.x.txt"));
    for (const Shape *o : SHAPES) {
      if (o == f) continue;
      const std::string what = std::string("a container of ") + f->name + " under the magic of " + o->name;
      put(T("fm.x2.bin"), o->magic + c.substr(4));
      remove_file(T("fm.no"));
      sd_rc(13, act("d", T("fm.x2.bin"), T("fm.no"), R(o->key)), RunOptions(), what);
      need(!file_exists(T("fm.no")), what + " left an output file");
      put(T("fm.x2.txt"), replace_all(t, f->name, o->name));
      sd_rc(13, act("dm", T("fm.x2.txt"), T("fm.no"), R(o->key)), RunOptions(), std::string("a container of ") + f->name + " between the tag lines of " + o->name);
      const size_t at = t.find("*END ");
      put(T("fm.x3.txt"), t.substr(0, at) + replace_all(t.substr(at), f->name, o->name));
      sd_rc(11, act("dm", T("fm.x3.txt"), T("fm.no"), R(o->key)), RunOptions(), std::string("a BEGIN line of ") + f->name + " with the END line of " + o->name);
      need(!file_exists(T("fm.no")), "a refused e-mail text left an output file");
    }
  }
  passed("a container under the magic or the tag lines of another format is error 13, mixed tag lines error 11");
}

void wrong_keys()
{
  // Key files of the size of each format: hello.gcha is of format 1.0.0, p.txt (a phrase file) and f.key of
  // the format written when nothing asks.
  put(T("otherkey"), "0123456789abcdef\nfedcba9876543210\n13579bdf02468ace\na1b2c3d4e5f60718\n");
  put(T("otherkey8"), "0123456789abcdef\nfedcba9876543210\n13579bdf02468ace\na1b2c3d4e5f60718\n"
                      "8899aabbccddeeff\n0f1e2d3c4b5a6978\nfdb97531eca86420\n1029384756afbecd\n");
  sd_rc(13, act("dm", R("hello.gcha"), T("bad"), T("otherkey")), RunOptions(), "wrong key accepted");
  sd_rc(13, act("dm", T("p.txt"), T("bad"), T("otherkey8")), RunOptions(), "wrong key accepted for a phrase file");
  sd_rc(13, act("d", T("f.key"), T("bad"), T("otherkey8")), RunOptions(), "wrong key accepted for a binary file");
  passed("wrong key fails authentication");

  // The lowest bit of a key byte, which DES would ignore, is a bit of the key here like any other: in each
  // key of the key file of four keys and of the one of eight.
  const char *const hex = "0123456789ABCDEF";
  const struct { const Shape *f; std::string file; const char *a; size_t keys; } keyed[] = {
    { &F100, R("hello.gcha"), "dm", 4 }, { &UNASKED, T("f.key"), "d", 8 } };
  for (const auto &k : keyed) {
    const std::vector<std::string> lines = lines_of(get(R(k.f->key)));
    size_t n = 0;
    for (size_t i = 0; i < lines.size(); i++) {
      if (lines[i].size() < 16 || lines[i].find_first_not_of(hex) < 16) continue;
      std::vector<std::string> onebit = lines;
      onebit[i][15] = hex[(strchr(hex, onebit[i][15]) - hex) ^ 1];  // the last digit with its lowest bit flipped
      std::string text;
      for (const std::string &l : onebit) text += l + "\n";
      put(T("onebitkey"), text);
      sd_rc(13, act(k.a, k.file, T("bad"), T("onebitkey")), RunOptions(), "a key differing in the lowest bit of key " + str((int)++n) + " of " + k.f->key + " accepted");
    }
    need(n == k.keys, std::string(k.f->key) + " has changed: the test needs its " + str((int)k.keys) + " keys of upper-case digits");
  }
  need(!file_exists(T("bad")), "a wrong key left an output file");
  passed("every key bit matters, in each key of a key file of four and of eight");

  std::string three;
  int n = 0;
  for (const std::string &l : lines_of(get(R("sample.key")))) {
    bool is_hex = l.size() >= 16;
    for (size_t i = 0; is_hex && i < 16; i++) is_hex = (l[i] >= '0' && l[i] <= '9') || (l[i] >= 'A' && l[i] <= 'F');
    if (is_hex && n < 3) { three += l.substr(0, 16) + "\n"; n++; }
  }
  put(T("threekeys"), three);
  sd_rc(5, act("dm", R("hello.gcha"), T("bad"), T("threekeys")), RunOptions(), "key file with too few keys accepted");

  // A key file of four keys or of eight that does not fit the format is error 5 with the name of the file
  // and what the format needs, before anything is written; five keys fit no format and are error 5 of the
  // key file alone.
  auto refused_key = [&](const std::vector<std::string> &args, const std::string &message, const std::string &what) {
    remove_file(T("bad"));
    RunResult r = sd_rc(5, args, RunOptions(), what);
    need(r.err.find(message) != std::string::npos, what + ": " + r.err);
    need(!file_exists(T("bad")), what + " left an output file");
  };
  const std::string four = R(F100.key), eight = R(F130.key);
  refused_key(act("d", T("f.key"), T("bad"), four), "ERROR#5: Faulty keyfile: " + four + " (format 1.3.0 needs eight keys)\n", "four keys for a file of 1.3.0");
  refused_key(act("e", R("hello.gcha"), T("bad"), four), "ERROR#5: Faulty keyfile: " + four + " (format 1.3.0 needs eight keys)\n", "four keys for encryption in 1.3.0");
  refused_key(act("dm", R("hello.gcha"), T("bad"), eight), "ERROR#5: Faulty keyfile: " + eight + " (format 1.0.0 needs four keys)\n", "eight keys for a file of 1.0.0");
  refused_key(with(act("em", R("hello.gcha"), T("bad"), eight), "format=1.2.0"), "ERROR#5: Faulty keyfile: " + eight + " (format 1.2.0 needs four keys)\n",
              "eight keys for encryption in 1.2.0");
  std::string five;
  n = 0;
  for (const std::string &l : lines_of(get(eight)))
    if (l.size() >= 16 && l.find_first_not_of(hex) >= 16 && n < 5) { five += l.substr(0, 16) + "\n"; n++; }
  put(T("fivekeys"), five + "and some text\n");
  refused_key(act("d", T("f.key"), T("bad"), T("fivekeys")), "ERROR#5: Faulty keyfile: " + T("fivekeys") + "\n", "a key file of five keys");
  passed("a key file needs four keys or eight, as the format asks: error 5 names the file and what the format needs");

  // A changed character in the body of an e-mail text is a CRC error.
  std::string corrupt;
  for (const std::string &l : lines_of(get(T("p.txt")))) {
    std::string c = l;
    if (c.size() >= 21 && c[0] != '*') c[20] = c[20] == 'A' ? 'B' : 'A';
    corrupt += c + "\n";
  }
  need(corrupt != get(T("p.txt")), "corrupted e-mail text not built");
  put(T("corrupt.txt"), corrupt);
  RunResult r = sd(act("dm", T("corrupt.txt"), T("bad2"), R(UNASKED.key)));
  need(r.code == 12 && r.err.find("ERROR#12") != std::string::npos, "corruption not detected by the CRC: exit code " + str(r.code) + ": " + r.err);
  need(!file_exists(T("bad2")), "a CRC error left an output file");
  passed("corruption detected (CRC)");
}

// Inside a container: repeated plaintext leaves no pattern, two encryptions share nothing, and a file
// that was changed or is of another version is refused.
void block_tests(const Shape &f)
{
  const std::string in_f = std::string(" in ") + f.name, key = R(f.key);
  const size_t bl = f.block;  // the length of a block
  std::string blk = random_bytes(bl), rep;
  for (int i = 0; i < 9; i++) rep += blk;
  put(T("rep.bin"), rep);
  sd_ok(in_format(act("e", T("rep.bin"), T("rep.enc"), key), f), "encryption of repeated blocks");
  std::string enc = get(T("rep.enc"));
  need(enc.size() == f.hdr + 10 * bl + f.tag, "nine blocks did not make a container of ten");
  auto block = [&](const std::string &file, int i) { return file.substr(f.hdr + bl * (size_t)i, bl); };
  std::set<std::string> distinct;
  for (int i = 0; i < 9; i++) distinct.insert(block(enc, i));
  need(enc.compare(0, 4, f.magic) == 0, "the repeated blocks are not a container of " + std::string(f.name));
  need(distinct.size() == 9, "repeated plaintext blocks give equal ciphertext blocks");
  passed(("repeated plaintext blocks leave no pattern" + in_f).c_str());

  sd_ok(in_format(act("e", T("rep.bin"), T("rep2.enc"), key), f), "second encryption of repeated blocks");
  std::string enc2 = get(T("rep2.enc"));
  for (int i = 0; i < 9; i++) need(differing_bytes(block(enc, i), block(enc2, i)) > bl * 25 / 32, "the same block is nearly equal in two encryptions");
  passed(("random salt and nonce make every block differ between runs" + in_f).c_str());

  // value -1: truncate by one block; -2: flip bits (the byte may happen to have the value, so a flip, not an assignment)
  struct Tamper { std::string name; size_t at; int value; };
  std::vector<Tamper> tampers = { { "bit flip in a block", f.hdr + bl + 11, -2 }, { "truncation", 0, -1 }, { "header byte 7", 7, 0x01 },
                                  { "unknown KDF variant", 7, 0x02 },
                                  { "KDF memory parameter too large", 4, 0x1e }, { "KDF time parameter zero", 5, 0x00 },
                                  { "bit flip in the salt", 8 + f.salt - 1, -2 }, { "bit flip in the tag", enc.size() - 1, -2 } };
  for (size_t at = 8 + f.salt; at < f.hdr; at += 12) tampers.push_back({ "bit flip in the nonce at byte " + str((int)at), at + 5, -2 });
  for (const Tamper &t : tampers) {
    std::string bad = enc;
    if (t.value == -1) bad.resize(bad.size() - bl);
    else if (t.value == -2) bad[t.at] = (char)(bad[t.at] ^ 0x55);
    else bad[t.at] = (char)t.value;
    put(T("tampered"), bad);
    sd_rc(13, act("d", T("tampered"), T("x"), key), RunOptions(), t.name + " not rejected");
  }
  passed(("bit flip, truncation, a change of the header, the salt, a nonce or the tag, and out-of-range KDF parameters fail" + in_f).c_str());

  // The magic and the e-mail tags of another format.
  std::string other = enc;
  other[3] = 0x10;
  put(T("t5"), other);
  sd_rc(13, act("d", T("t5"), T("x"), key), RunOptions(), "magic of another version accepted");
  sd_ok(in_format(act("em", T("rep.bin"), T("rep.txt"), key), f), "e-mail encryption of repeated blocks");
  std::string armor = replace_all(get(T("rep.txt")), f.name, "GroovyChaCha 2.0.0");
  need(armor != get(T("rep.txt")), "e-mail text of another version not built");
  put(T("other.txt"), armor);
  sd_rc(8, act("dm", T("other.txt"), T("x"), key), RunOptions(), "e-mail tags of another version accepted");
  need(!file_exists(T("x")), "a refused file left an output file");
  passed(("files of another version are rejected" + in_f).c_str());

  need(differing_bytes(enc.substr(8, f.salt), enc2.substr(8, f.salt)) > f.salt / 2, "salt repeated");
  passed(("fresh salt for every encryption" + in_f).c_str());
}

void wrong_phrase()
{
  const std::string w = "A completely different phrase that is long enough to be accepted.";
  sd_rc(13, act("dm", T("p.txt"), T("x"), "phrase"), with_stdin(w + "\n"), "wrong phrase accepted");
  sd_rc(13, act("d", T("f.ph"), T("x"), "phrase"), with_stdin(w + "\n"), "wrong phrase accepted for a binary file");
  passed("wrong phrase fails authentication");
}

// Text from other systems: a key file, an e-mail text or a phrase that was made, saved or piped on
// another system must work as it is.
void text_interchange(const std::string &phrase, const std::string &nfc, const std::string &other)
{
  const std::string key = get(R("sample.key")), hello = get(R("hello.gcha"));
  const std::string key_variants[] = { crlf(key), cr_only(key), with_bom(key), utf16le(crlf(key)) };
  const char *key_names[] = { "CR LF", "CR", "byte order mark", "UTF-16" };
  for (int i = 0; i < 4; i++) {
    put(T("kv"), key_variants[i]);
    sd_ok(act("dm", R("hello.gcha"), T("ti.out"), T("kv")), std::string("key file with ") + key_names[i]);
    need(get(T("ti.out")) == hello_txt, std::string("key file with ") + key_names[i] + " gives other keys");
  }
  // The same for the key file of eight keys, on f.key, a file of 1.3.0 that holds hello.gcha.
  const std::string key8 = get(R(F130.key));
  const std::string key8_variants[] = { crlf(key8), cr_only(key8), with_bom(key8), utf16le(crlf(key8)) };
  for (int i = 0; i < 4; i++) {
    put(T("kv"), key8_variants[i]);
    sd_ok(act("d", T("f.key"), T("ti.out"), T("kv")), std::string("key file of eight keys with ") + key_names[i]);
    need(get(T("ti.out")) == hello, std::string("key file of eight keys with ") + key_names[i] + " gives other keys");
  }
  size_t nl = hello.find('\n');
  const std::string msg_variants[] = { crlf(hello), cr_only(hello), with_bom(hello.substr(nl + 1)), utf16le(crlf(hello)) };
  for (int i = 0; i < 4; i++) {
    put(T("mv"), msg_variants[i]);
    sd_ok(act("dm", T("mv"), T("ti.out"), R("sample.key")), std::string("e-mail text with ") + key_names[i]);
    need(get(T("ti.out")) == hello_txt, std::string("e-mail text with ") + key_names[i] + " decrypts to something else");
  }
  put(T("mv"), msg_variants[3]);
  put(T("kv"), key_variants[3]);
  sd_ok(act("dm", T("mv"), T("ti.out"), T("kv")), "UTF-16 e-mail text with a UTF-16 key file");
  need(get(T("ti.out")) == hello_txt, "UTF-16 e-mail text with a UTF-16 key file decrypts to something else");
  need(hello.find('\r') == std::string::npos && get(T("p.txt")).find('\r') == std::string::npos, "e-mail text is written with CR");
  passed("key files of four and of eight keys and e-mail text with CR LF, CR, a byte order mark and as UTF-16 are read");

  // The same phrase from a pipe of another system: a byte order mark, trailing spaces and CR LF.
  sd_ok(act("dm", R("test/format-1.0.0/hello-phrase.gcha"), T("ti.out"), "phrase"), "phrase with a byte order mark, spaces and CR LF",
        with_stdin(with_bom(phrase + "   \r\n")));
  need(get(T("ti.out")) == hello_txt, "phrase with a byte order mark, spaces and CR LF gives other keys");
  sd_ok(act("dm", R("test/format-1.0.0/hello-utf8-phrase.gcha"), T("ti.out"), "phrase"), "phrase typed another way",
        with_stdin(other + "\r\n"));
  need(get(T("ti.out")) == hello_txt, "phrase typed another way gives other keys");
  need(other != nfc, "the other phrase is the same bytes");
  passed("a phrase piped or typed in another way gives the same keys");
}

// A phrase that no other system could reproduce is refused, for encryption and for decryption, and
// before the key derivation (where the address space can be limited, that would end in error 7).
void refused_phrases()
{
  struct Case { std::string stdin_data; const char *act; std::string in; const char *message; const char *what; };
  std::string utf16_phrase = B({ 0xFF, 0xFE });
  for (char c : std::string("correct horse battery")) { utf16_phrase += c; utf16_phrase += '\0'; }
  utf16_phrase += B({ '\n', 0 });
  const std::string latin1 = cat(cat(B({ 'c', 'r', 0xE8 }), "me br"), cat(B({ 0xFB }), cat("l", cat(B({ 0xE9 }), cat("e ", cat(B({ 0xE0 }), " la carte, please\n"))))));
  const std::string nine = utf8({ 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E }) + "\n";
  // One character more than a phrase may hold, and a phrase that may be used at the start of a line
  // that is one byte longer than a line may be.
  const std::string longer(PHRASE_MAX + 1, 'a');
  const std::string spaced = "correct horse battery staple" + std::string(PHRASE_LINE_MAX + 1 - 28, ' ');
  const Case cases[] = {
    { latin1, "e", R("hello.gcha"), "not valid UTF-8", "Latin-1 phrase accepted" },
    { utf16_phrase, "e", R("hello.gcha"), "not valid UTF-8", "UTF-16 phrase accepted" },
    { "correct horse\tbattery staple\n", "e", R("hello.gcha"), "control character", "phrase with a tab accepted" },
    { "correct horse battery staple\x1b[D\n", "e", R("hello.gcha"), "control character", "phrase with an arrow key accepted" },
    { "correct horse\tbattery staple\n", "dm", T("p.txt"), "control character", "phrase with a tab accepted for decryption" },
    { nine, "e", R("hello.gcha"), "too short", "phrase of nine characters in 27 bytes accepted" },
    { longer + "\n", "e", R("hello.gcha"), "too long", "phrase of 1001 characters accepted" },
    { longer + "\r\n", "dm", T("p.txt"), "too long", "phrase of 1001 characters accepted for decryption" },
    { spaced + "\n", "e", R("hello.gcha"), "too long", "a line of more than 16000 bytes accepted" },
    { std::string(100000, 'a') + "\n" + "correct horse battery staple\n", "e", R("hello.gcha"), "too long", "a line of 100000 bytes accepted, or what follows it taken for the phrase" },
  };
  for (const Case &c : cases) {
    RunOptions o = with_stdin(c.stdin_data);
    if (limit_possible()) o.address_space_limit_kb = 1500000;
    RunResult r = sd(act(c.act, c.in, T("refused"), "phrase"), o);
    need(r.code == 10 && !file_exists(T("refused")) && r.err.find(c.message) != std::string::npos, c.what);
  }
  passed("phrases that are not UTF-8, hold a control character, are too short or too long are refused before the key derivation");
}

void data_is_bytes()
{
  // Data is never translated: line endings, a DOS end-of-file mark and a NUL come back as they went in.
  const std::string dos = std::string("one\r\ntwo\nthree\r\x1a", 16) + std::string("\0four\r\n\x1a", 8);
  put(T("dos.in"), dos);
  sd_ok(act("e", T("dos.in"), T("dos.enc"), R(UNASKED.key)), "encryption of data with CR, LF, 0x1A and NUL");
  sd_ok(act("d", T("dos.enc"), T("dos.out"), R(UNASKED.key)), "decryption of data with CR, LF, 0x1A and NUL");
  need(get(T("dos.out")) == dos, "binary data is translated");
  sd_ok(act("em", T("dos.in"), T("dos.txt"), R(UNASKED.key)), "e-mail encryption of data with CR, LF, 0x1A and NUL");
  sd_ok(act("dm", T("dos.txt"), T("dos.out"), R(UNASKED.key)), "e-mail decryption of data with CR, LF, 0x1A and NUL");
  need(get(T("dos.out")) == dos, "e-mail data is translated");

  // File names are UTF-8, in composed and in decomposed form.
  const std::string n1 = utf8({ 'c', 'r', 0xE8, 'm', 'e', '-', 0x65E5, 0x672C }), n2 = utf8({ 'c', 'r', 'e', 0x300, 'm', 'e', '-', 0x1D11E });
  put(T(n1 + ".key"), get(R(UNASKED.key)));
  sd_ok(act("e", T("dos.in"), T(n1 + ".enc"), T(n1 + ".key")), "encryption with non-ASCII file names");
  sd_ok(act("d", T(n1 + ".enc"), T(n2 + ".out"), T(n1 + ".key")), "decryption with non-ASCII file names");
  need(get(T(n2 + ".out")) == dos, "data with non-ASCII file names comes back changed");
  passed("data with CR, LF, 0x1A and NUL is not translated; file names outside ASCII work");
}

void same_file()
{
  // The same file under another spelling, through a hard link or through a symbolic link is still the
  // same file: the output would destroy the input, so every one of them is error 6.
  const std::string hello = get(R("hello.gcha"));
  put(T("same.in"), hello);
  std::vector<std::string> outs = { T("./same.in") };
  need(make_dir(T("sub")), "cannot make a directory");
  outs.push_back(T("sub/../same.in"));
  if (make_hard_link(T("same.in"), T("same.hard"))) outs.push_back(T("same.hard"));
  else skipped("same file through a hard link (the file system or the account does not allow it)");
  if (make_symlink("same.in", T("same.sym"))) outs.push_back(T("same.sym"));
  else skipped("same file through a symbolic link (the file system or the account does not allow it)");
  // On a case-insensitive file system another case is the same file too.
  std::string upper = T("SAME.IN");
  if (file_exists(upper) && upper != T("same.in")) outs.push_back(upper);
  else skipped("same file in another case (case-sensitive file system)");
  for (const std::string &out : outs) {
    RunResult r = sd(act("dm", T("same.in"), out, R("sample.key")));
    need(r.code == 6, "input and output are one file (" + out + ") but the exit code is " + str(r.code));
  }
  put(T("same.key"), get(R("sample.key")));
  RunResult key_out = sd(act("em", T("same.in"), T("same.key"), T("same.key")));
  need(key_out.code == 6, "key file and output are one file but the exit code is " + str(key_out.code));
  need(get(T("same.key")) == get(R("sample.key")), "a refused output destroyed the key file");
  need(get(T("same.in")) == hello, "a refused output destroyed the input");
  passed("input and output that are one file are refused, also through links and other spellings");
}

// A key file whose mode lets other users read it gives a warning that names it, for encryption and for
// decryption, and the run goes on; a key file of the user alone gives none.
void key_file_mode()
{
  const std::string key = T("mode.key"), warning = "WARNING: other users can read the key file: " + key + "\n";
  put(key, get(R(UNASKED.key)));
  put(T("mode.in"), "mode of a key file");
  auto both = [&](const std::string &wanted, const std::string &what) {
    RunResult e = sd_rc(0, act("e", T("mode.in"), T("mode.enc"), key), RunOptions(), "encryption with " + what);
    RunResult d = sd_rc(0, act("d", T("mode.enc"), T("mode.out"), key), RunOptions(), "decryption with " + what);
    need(e.err == wanted && d.err == wanted, what + " gave these messages: " + e.err + d.err);
    need(get(T("mode.out")) == "mode of a key file", what + " gave other data");
  };
  if (!set_file_mode(key, 0644)) {
    both("", "a key file on a system without file modes");
    skipped("the warning about a key file that others can read (this OS or file system has no file modes)");
    return;
  }
  both(warning, "a key file of mode 0644");
  need(set_file_mode(key, 0640), "cannot set the mode of a file");
  both(warning, "a key file of mode 0640");
  need(set_file_mode(key, 0600), "cannot set the mode of a file");
  both("", "a key file of mode 0600");
  passed("a key file that other users can read gives a warning, one of mode 0600 gives none");
}

void output_replacement()
{
  // The output is written to a new file that replaces the target: the old content never receives
  // the plaintext, a hard link to the old file keeps its content, a symbolic link is refused (error 2),
  // and a run that fails leaves the old target alone and no temporary file next to it.
  put(T("rep.out"), "old content");
  sd_ok(act("dm", R("hello.gcha"), T("rep.out"), R("sample.key")), "decryption over an existing output");
  need(get(T("rep.out")) == hello_txt, "an existing output does not hold the plaintext");

  put(T("rep.target"), "linked content");
  if (make_hard_link(T("rep.target"), T("rep.hard"))) {
    sd_ok(act("dm", R("hello.gcha"), T("rep.hard"), R("sample.key")), "decryption over a hard link");
    need(get(T("rep.target")) == "linked content", "plaintext was written through a hard link");
  } else {
    skipped("output through a hard link (the file system or the account does not allow it)");
  }

  if (make_symlink("rep.elsewhere", T("rep.sym"))) {
    sd_rc(2, act("dm", R("hello.gcha"), T("rep.sym"), R("sample.key")), RunOptions(), "a symbolic link as output");
    need(!file_exists(T("rep.elsewhere")), "a symbolic link as output was followed");
  } else {
    skipped("a symbolic link as output (the file system or the account does not allow it)");
  }

  put(T("rep.keep"), "kept content");
  put(T("rep.bad"), "not a container");
  sd_rc(13, act("d", T("rep.bad"), T("rep.keep"), R("sample.key")), RunOptions(), "a file that does not authenticate");
  need(get(T("rep.keep")) == "kept content", "a failed run changed the existing output");

  // A signal that ends the program while it writes takes the temporary file with it. The limit on the
  // size of a file sends one at the first write past it, and the plaintext is three times the limit.
  if (can_limit_file_size()) {
    put(T("rep.big"), random_bytes(3 << 20));
    sd_ok(act("e", T("rep.big"), T("rep.bigenc"), R(UNASKED.key)), "encryption of 3 MiB");
    RunOptions limit;
    limit.file_size_limit_kb = 1024;
    RunResult r = sd(act("d", T("rep.bigenc"), T("rep.bigout"), R(UNASKED.key)), limit);
    need(r.code > 128, "a write past the limit on the size of a file did not end the program with a signal (exit code " + str(r.code) + "): " + r.err);
    need(!file_exists(T("rep.bigout")), "a run that a signal ended left an output file");

    // What no handler sees must leave no plaintext either: the output has no name until it is complete.
    // The program is killed at the moment it starts to write the 3 MiB.
    if (can_kill_at_write() && has_unnamed_files(tmp)) {
      RunOptions kill;
      kill.kill_at_write_kb = 1024;
      r = sd(act("d", T("rep.bigenc"), T("rep.killed"), R(UNASKED.key)), kill);
      need(r.code > 128, "the program was not killed when it started to write (exit code " + str(r.code) + "): " + r.err);
      need(!file_exists(T("rep.killed")), "a run that was killed left an output file");
    } else {
      skipped("a kill while the output is written (no seccomp filter, or no file without a name in the test directory)");
    }
  } else {
    skipped("a signal while the output is written (the size of a file cannot be limited on this OS)");
  }

  std::vector<std::string> names;
  need(list_dir(tmp, names), "cannot list the test directory");
  for (const std::string &n : names)
    need(n.find(".groovychacha.") == std::string::npos, "a temporary file was left behind: " + n);
  passed("an output replaces the target through a temporary file: no write through links, none left behind");

  // A FIFO is written to as it is. The user's own takes the plaintext; the same thing owned by someone
  // else, which everyone may write to, is refused (error 2) with nothing written into it.
  intptr_t own = make_fifo(T("rep.fifo")), foreign = make_fifo(T("rep.fifo2"));
  if (own == -1 || foreign == -1) {
    skipped("a FIFO as output (this OS has none in the file system)");
  } else {
    sd_ok(act("dm", R("hello.gcha"), T("rep.fifo"), R("sample.key")), "decryption into a FIFO of the user's own");
    need(read_fifo(own) == hello_txt, "a FIFO of the user's own did not get the plaintext");
    if (give_to_other_user(T("rep.fifo2"))) {
      sd_rc(2, act("dm", R("hello.gcha"), T("rep.fifo2"), R("sample.key")), RunOptions(), "a FIFO of another user as output");
      need(read_fifo(foreign).empty(), "plaintext was written into a FIFO of another user");
      passed("a FIFO as output: the user's own is written to, another user's is refused");
    } else {
      read_fifo(foreign);
      passed("a FIFO of the user's own as output is written to");
      skipped("a FIFO of another user as output (this account cannot give a file away: it is not root and sudo asks a password)");
    }
  }
}

void sources_are_ascii()
{
  // The sources stay ASCII with LF line endings, so that every compiler and every checkout sees the same
  // bytes (the labels in them are hashed into the keys).
  struct Dir { const char *dir; std::vector<std::string> suffixes; };
  const Dir dirs[] = { { "src", { ".cpp", ".h" } }, { "tools", { ".cpp", ".sh" } }, { "test", { ".cpp", ".h", ".sh" } }, { "cmake", { "" } } };
  std::vector<std::string> files = { "CMakeLists.txt", "CMakePresets.json" };
  for (const Dir &d : dirs) {
    std::vector<std::string> names;
    need(list_dir(R(d.dir), names), std::string("cannot read the directory ") + d.dir);
    for (const std::string &n : names) {
      if (is_directory(R(std::string(d.dir) + "/" + n))) continue;
      for (const std::string &suffix : d.suffixes)
        if (n.size() >= suffix.size() && n.compare(n.size() - suffix.size(), suffix.size(), suffix) == 0) { files.push_back(std::string(d.dir) + "/" + n); break; }
    }
  }
  for (const std::string &f : files) {
    const std::string data = get(R(f));
    for (char c : data)
      if (!(c == '\n' || c == '\t' || (c >= ' ' && c <= '~'))) die(f + " holds a CR or a character outside ASCII");
  }
  passed("the sources are ASCII with LF line endings");
}

// ---- messages

// A message with a file name outside ASCII, redirected, holds the name as UTF-8.
void messages_are_utf8()
{
  const std::string name = T("missing-") + utf8({ 0xE9, 0x65E5, 0x672C, 0x1D11E });
  RunResult r = sd(act("e", name, T("never"), R("sample.key")), RunOptions());
  need(r.code == 1, "a missing input file is not error 1");
  need(r.err.find(name) != std::string::npos, "the message about a missing file does not hold the name as UTF-8: " + r.err);
  need(!file_exists(T("never")), "an output file for a missing input file");
  passed("a message with a file name outside ASCII is UTF-8 when redirected");
}

// ---- a phrase typed into a terminal

void terminal_tests(const std::string &nfc)
{
  if (!can_run_on_terminal()) {
    skipped("phrase typed into a terminal (this OS has no pseudo-terminal that a test can use)");
    return;
  }
  put(T("t.txt"), "typed phrase test\n");
  // Pieces of the phrase that would show if the program echoed what is typed.
  const std::string probe1 = utf8({ 0x3A9, 0x3BC, 0x3AD, 0x3B3, 0x3B1 }), probe2 = utf8({ 'C', 'r', 0xE8, 'm', 'e' });
  auto silent = [&](const TerminalResult &t) { return t.output.find(probe1) == std::string::npos && t.output.find(probe2) == std::string::npos; };
  auto ran = [&](const TerminalResult &t, int code, const std::string &what) {
    need(t.started, what + ": the program did not start");
    need(!t.timed_out, what + ": the program waited for input that did not come; it showed: " + t.output);
    need(t.code == code, what + ": exit code " + str(t.code) + ", wanted " + str(code) + "; it showed: " + t.output);
  };
  const std::string enter = "\r";

  // The harness first: what the program writes to its terminal must come back, and the usage text is
  // the shortest thing to show it.
  TerminalResult t = run_on_terminal(exe, {}, {});
  need(t.started && !t.timed_out && t.output.find("Usage:") != std::string::npos,
       "the output of a program in a terminal does not come back (exit code " + str(t.code) + "): " + t.output);

  // Encryption asks twice. The phrase has Latin, Greek and Japanese text and a character outside the
  // BMP, and must be the same keys as the same text through a pipe.
  t = run_on_terminal(exe, with(act("e", T("t.txt"), T("t.bin"), "phrase"), "argon2id"), { { "Enter key phrase", nfc + enter }, { "Repeat", nfc + enter } });
  ran(t, 0, "encryption with a typed phrase");
  need(silent(t), "the typed phrase was echoed");
  sd_ok(act("d", T("t.bin"), T("t.out"), "phrase"), "decryption through a pipe of a file made with a typed phrase", with_stdin(nfc + "\n"));
  need(get(T("t.out")) == get(T("t.txt")), "typed phrase and piped phrase give different keys");
  t = run_on_terminal(exe, act("d", T("t.bin"), T("t.out2"), "phrase"), { { "Enter key phrase", nfc + enter } });
  ran(t, 0, "decryption with a typed phrase");
  need(silent(t), "the typed phrase was echoed on decryption");
  need(get(T("t.out2")) == get(T("t.txt")), "typed decryption mismatch");
  passed("a phrase typed into a terminal, with a character outside the BMP, is not echoed and gives the keys of the same phrase piped");

  // A phrase that is too short, one that is too long, then one that does not match its repetition,
  // then a good pair.
  t = run_on_terminal(exe, with(act("e", T("t.txt"), T("t2.bin"), "phrase"), "argon2id"),
                      { { "Enter key phrase", "too short" + enter }, { "Enter key phrase", std::string(PHRASE_MAX + 1, 'a') + enter },
                        { "Enter key phrase", nfc + enter }, { "Repeat", nfc + "x" + enter },
                        { "Enter key phrase", nfc + enter }, { "Repeat", nfc + enter } });
  ran(t, 0, "retries at the prompt");
  need(t.output.find("too short") != std::string::npos, "no message for a short phrase: " + t.output);
  need(t.output.find("too long") != std::string::npos, "no message for a long phrase: " + t.output);
  need(t.output.find("differ") != std::string::npos, "no message for phrases that differ: " + t.output);
  sd_ok(act("d", T("t2.bin"), T("t2.out"), "phrase"), "decryption after retries", with_stdin(nfc + "\n"));
  need(get(T("t2.out")) == get(T("t.txt")), "the pair accepted after the retries is not the phrase");
  passed("a short phrase, a long phrase and a repetition that differs are asked again");

  // The end of input: Ctrl+D on a Unix terminal, Ctrl+Z on Windows.
#ifdef _WIN32
  const std::string eof = "\x1a" + enter;
#else
  const std::string eof = "\x04";
#endif
  t = run_on_terminal(exe, act("e", T("t.txt"), T("t3.bin"), "phrase"), { { "Enter key phrase", eof } });
  ran(t, 10, "the end of input at the prompt");
  need(!file_exists(T("t3.bin")), "an output file after the end of input");
  passed("the end of input at the phrase prompt is error 10");
}


#ifdef _WIN32
// ---- PowerShell: what its pipe and its redirection hand to the program (README)

// Runs a PowerShell script and returns what it exited with.
RunResult powershell(const std::string &shell, const std::string &script)
{
  return run_program(shell, { "-NoProfile", "-NonInteractive", "-Command", script }, RunOptions());
}

void powershell_tests(const std::string &nfc)
{
  const std::string ps5 = find_program("powershell.exe"), ps7 = find_program("pwsh.exe");
  if (ps5.empty() && ps7.empty()) {
    skipped("PowerShell (not installed)");
    return;
  }
  put(T("ps.txt"), "powershell test\n");
  const std::string q = "'";
  auto encrypt = [&](const std::string &shell, const std::string &prefix, const std::string &out) {
    // The phrase is a literal of the script, which arrives as UTF-16; only the pipe to the program is in question.
    const std::string script = prefix + q + nfc + q + " | & " + q + exe + q + " act=e in=" + q + T("ps.txt") + q + " out=" + q + out + q +
                               " phrase argon2id; exit $LASTEXITCODE";
    return powershell(shell, script);
  };
  auto decrypts = [&](const std::string &file) {
    RunResult r = sd(act("d", file, T("ps.out"), "phrase"), with_stdin(nfc + "\n"));
    return r.code == 0 && get(T("ps.out")) == get(T("ps.txt"));
  };
  // cmd.exe: echo writes in the code page of the console, which chcp 65001 turns into UTF-8 (the runners
  // start with 65001, so 437 is set to see the other case). Reported, not required: this is what the
  // README can say about it.
  const std::string cmd = find_program("cmd.exe");
  if (!cmd.empty()) printf("info: the code page of cmd.exe here: %s", run_program(cmd, { "/c", "chcp" }, RunOptions()).out.c_str());
  for (int i = 0; i < 2 && !cmd.empty(); i++) {
    const std::string out = T(i ? "cmd65001.bin" : "cmd.bin");
    // cmd takes a / for the start of an option: the paths need backslashes.
    auto bs = [](const std::string &path) { return replace_all(path, "/", "\\"); };
    const std::string script = std::string(i ? "chcp 65001>nul & " : "chcp 437>nul & ") + "echo " + nfc + "| " + bs(exe) + " act=e in=" + bs(T("ps.txt")) + " out=" + bs(out) + " phrase argon2id";
    RunResult r = run_program(cmd, { "/c", script }, RunOptions());
    printf("info: cmd.exe%s piped the phrase: encryption exit code %d, a file that %s with the phrase as UTF-8\n", i ? " after chcp 65001" : " after chcp 437 (the default of many installations)", r.code,
           r.code == 0 && decrypts(out) ? "decrypts" : "does not decrypt");
  }
  if (!ps5.empty()) {
    // The default of Windows PowerShell 5.1 is ASCII for what it pipes to a program: every other character is a ?.
    RunResult r = encrypt(ps5, "", T("ps5.bin"));
    printf("info: Windows PowerShell 5.1 piped the phrase as ASCII: encryption exit code %d, a file that %s with the phrase as UTF-8\n", r.code,
           r.code == 0 && decrypts(T("ps5.bin")) ? "decrypts" : "does not decrypt");
    // The advice of the README.
    r = encrypt(ps5, "$OutputEncoding = New-Object System.Text.UTF8Encoding $false; ", T("ps5u.bin"));
    need(r.code == 0, "Windows PowerShell 5.1 with a UTF-8 $OutputEncoding: encryption failed: " + r.err + r.out);
    need(decrypts(T("ps5u.bin")), "Windows PowerShell 5.1 with a UTF-8 $OutputEncoding does not give the keys of the UTF-8 phrase");
    // > writes UTF-16 with a byte order mark; the key file must still be read.
    const std::string redirect = "Get-Content -Raw " + q + R("sample.key") + q + " > " + q + T("ps5.key") + q;
    powershell(ps5, redirect);
    need(get(T("ps5.key")).compare(0, 2, B({ 0xFF, 0xFE })) == 0, "Windows PowerShell 5.1 did not write UTF-16 with >");
    sd_ok(act("dm", R("hello.gcha"), T("ps5.hello"), T("ps5.key")), "decryption with a key file written by Windows PowerShell 5.1");
    need(get(T("ps5.hello")).compare(0, 6, "Hello,") == 0, "a key file written by Windows PowerShell 5.1 decrypts to something else");
  }
  if (!ps7.empty()) {
    RunResult r = encrypt(ps7, "", T("ps7.bin"));
    need(r.code == 0, "PowerShell 7: encryption failed: " + r.err + r.out);
    need(decrypts(T("ps7.bin")), "PowerShell 7 does not pipe the phrase as UTF-8");
    powershell(ps7, "Get-Content -Raw " + q + R("sample.key") + q + " > " + q + T("ps7.key") + q);
    sd_ok(act("dm", R("hello.gcha"), T("ps7.hello"), T("ps7.key")), "decryption with a key file written by PowerShell 7");
    need(get(T("ps7.hello")).compare(0, 6, "Hello,") == 0, "a key file written by PowerShell 7 decrypts to something else");
  }
  passed("PowerShell: the pipe with a UTF-8 $OutputEncoding (and PowerShell 7 by default) gives the keys of the UTF-8 phrase; a key file written with > is read");
}
#endif

// ---- memory residue (a preloaded library or the scan binary searches the exited process)

// The low n bytes of v, the lowest first, as hexadecimal digits: how a little-endian CPU holds it.
std::string little_endian(uint64_t v, int n)
{
  std::string hex;
  char buf[4];
  for (int i = 0; i < n; i++) { snprintf(buf, sizeof buf, "%02x", (unsigned)(v >> (8 * i) & 0xFF)); hex += buf; }
  return hex;
}

std::string mask(const std::string &s)
{
  std::string hex;
  char buf[4];
  for (char c : s) { snprintf(buf, sizeof buf, "%02x", (unsigned)((unsigned char)c ^ 0x5a)); hex += buf; }
  return hex;
}

std::string maskhex(const std::string &hex)
{
  std::string o;
  char buf[4];
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    unsigned v = (unsigned)strtoul(hex.substr(i, 2).c_str(), nullptr, 16);
    snprintf(buf, sizeof buf, "%02x", v ^ 0x5au);
    o += buf;
  }
  return o;
}

// The number of marks still in the memory of the program when it exits; -1 if the scanner said nothing.
// The program is run as the current scanner says: the binary under test is replaced by the scan binary.
int scan_run(const std::string &program, const std::vector<std::string> &args, std::vector<std::string> env, const std::string &stdin_data)
{
  RunOptions o = with_stdin(stdin_data);
  env.push_back("SCAN_VERBOSE=1");
  if (!current.lib.empty()) env.push_back("LD_PRELOAD=" + current.lib);
  o.env = env;
  RunResult r = run_program(program == exe && !current.program.empty() ? current.program : program, args, o);
  size_t at = r.err.rfind("RESIDUE-SCAN: ");
  int n = at == std::string::npos ? -1 : atoi(r.err.c_str() + at + 14);
  scan_log.clear();
  if (n != 0) {
    for (char &c : r.err) if ((unsigned char)c < 32 && c != '\n') c = '.';
    scan_log = r.err.substr(0, 3000);
  }
  return n;
}

int hits(const std::string &marks, const std::string &program, const std::vector<std::string> &args, const std::string &stdin_data = std::string())
{
  return scan_run(program, args, { "SCAN_MARKS=" + marks }, stdin_data);
}

// A process that holds the mark must be found: the scan binary keeps a copy on the heap, and one on the
// stack, when it is told to; a preloaded library is shown a shell with the mark in a variable. The
// smaller of the counts is returned.
int control_hits(const std::string &marks)
{
  if (current.program.empty()) return hits(marks, "/bin/sh", { "-c", "v=SecretMarker42; :" });
  int heap = scan_run(exe, {}, { "SCAN_MARKS=" + marks, "SCAN_CONTROL=heap" }, std::string());
  int stack = scan_run(exe, {}, { "SCAN_MARKS=" + marks, "SCAN_CONTROL=stack" }, std::string());
  return heap < stack ? heap : stack;
}

// ---- the keys that the program derives, as marks for the scan
//
// A key file or a phrase is known before the program runs; what the program makes of it for one file
// is not, because the salt is in every key. So these marks are for decryption: the salt is read from
// the container, the keys are derived here with the code of the program, and they are shown to be the
// keys of that container before the scan may say that none of them is left.

std::string mask(const uint8_t *p, size_t n) { return mask(std::string((const char *)p, n)); }

// Runs code of the program that ends in an exception when it fails.
template <class F>
void core(const std::string &what, F f)
{
  try {
    f();
  } catch (const ExitError &e) {
    die(what + ": error " + str(e.code));
  }
}

// The KDF bytes of a file are read before its tag can be checked, so the program runs a phrase only
// through what encryption writes. A container sealed here with a table of 1 MiB and the right phrase is
// error 13 in the program, and opens in the code of the program when that is told to take any KDF bytes:
// so it is the KDF bytes that the program refuses.
void kdf_bytes_of_a_file(const std::string &phrase)
{
  const std::string hello = get(R("hello.gcha"));
  for (Format format : { FORMAT_100, FORMAT_120, FORMAT_130 })
  for (const KdfParams &small : { KdfParams{ 10, 1, 1, KDF_ARGON2ID }, KdfParams{ 10, 3, 1, KDF_ARGON2I } }) {
    const std::string what = " (variant " + str((int)small.variant) + ", " + format_info(format).name + ")";
    KeyInput keys;
    keys.usephrase = true;
    keys.phrase.assign(phrase.begin(), phrase.end());
    Buf sealed(hello.begin(), hello.end());
    core("sealing with a small table", [&] { seal(sealed, keys, format, small); });
    put(T("small.bin"), std::string(sealed.begin(), sealed.end()));
    sd_rc(13, act("d", T("small.bin"), T("small.out"), "phrase"), with_stdin(phrase + "\n"), "a file with a table of 1 MiB was not refused" + what);
    need(!file_exists(T("small.out")), "a refused file left an output file" + what);
    keys.any_kdf = true;
    core("opening the container with a small table", [&] { unseal(sealed, keys); });
    need(std::string(sealed.begin(), sealed.end()) == hello, "the container with a small table is not one that opens" + what);
  }
  passed("a file whose KDF bytes are not those that encryption writes is error 13, in both variants and every format");
}

// The marks of a container that holds `plain`: the tweak key and its keyed HMAC state, the MAC key, the
// keys of the first block and its keystream. In formats 1.0.0 and 1.2.0 the tweak of the block is its
// ChaCha20 key, and both halves of its keystream block are marks (6 marks); in format 1.3.0 both halves of
// the tweak key and of the MAC key, keys A, B and C of block 0 and the first half of each of its three
// keystream blocks (11 marks).
std::vector<std::string> marks_of(const std::string &file, const KeyInput &keys, const std::string &plain)
{
  const std::string f = get(file);
  Format format = FORMAT_100;
  need(f.size() >= 4 && format_of_magic((const uint8_t *)f.data(), &format), file + " is not a container");
  const FormatInfo &fi = format_info(format);
  need(f.size() >= fi.hdr_len + fi.block_len + fi.tag_len && plain.size() >= fi.block_len, file + " is not a container with a block of text");
  const uint8_t *d = (const uint8_t *)f.data(), *salt = d + 8, *nonce = d + 8 + fi.salt_len, *body = d + fi.hdr_len;
  const KdfParams kdf = { d[4], d[5], d[6], d[7] };
  std::vector<std::string> marks;
  if (format == FORMAT_130) {
    core("the keys of " + file, [&] {
      const KeyMaterial130 km = derive_keys_130(keys, salt, nonce, kdf);
      const Hmac512 tweakmac(km.tweakkey, 64);
      // The keys of block 0, built here as the format says: under the tweak key, the name and " block AB",
      // the salt and the number 0 in 8 bytes give key A and key B; the name and " block C", the salt and 0
      // give U_0, whose first half is key C of block 0.
      const std::string s = std::string((const char *)salt, SALT_LEN_130) + std::string(8, '\0');
      const std::string ab_msg = FORMAT_NAME_130 " block AB" + s, c_msg = FORMAT_NAME_130 " block C" + s;
      uint8_t ab[64], u[64], tag[TAG_LEN_130], ks[STREAMS_130][64];
      tweakmac.mac((const uint8_t *)ab_msg.data(), ab_msg.size(), ab);
      tweakmac.mac((const uint8_t *)c_msg.data(), c_msg.size(), u);

      // These are the keys of the container: its tag is the HMAC under the MAC key, and the first block
      // opens with the three keystreams of ChaCha20 under keys A, B and C, each with its nonce and counter 0.
      Hmac512(km.mackey, 64).mac(d, f.size() - TAG_LEN_130, tag);
      need(memcmp(tag, d + f.size() - TAG_LEN_130, TAG_LEN_130) == 0, "the test does not have the MAC key of " + file);
      const uint8_t *const key_of[STREAMS_130] = { ab, ab + 32, u };
      for (int i = 0; i < STREAMS_130; i++) chacha20_blocks(key_of[i], 0, nonce + NONCE_LEN * i, ks[i], 1);
      uint8_t b[BLOCK_LEN_130];
      for (int i = 0; i < BLOCK_LEN_130; i++) b[i] = (uint8_t)(body[i] ^ ks[0][i] ^ ks[1][i] ^ ks[2][i]);
      need(memcmp(b, plain.data(), BLOCK_LEN_130) == 0, "the test does not have the keys and the keystreams of " + file);

      marks.push_back(mask(km.tweakkey, 32));
      marks.push_back(mask(km.tweakkey + 32, 32));
      marks.push_back(mask((const uint8_t *)tweakmac.inner.h, 32));
      marks.push_back(mask(km.mackey, 32));
      marks.push_back(mask(km.mackey + 32, 32));
      for (int i = 0; i < STREAMS_130; i++) marks.push_back(mask(key_of[i], 32));
      for (int i = 0; i < STREAMS_130; i++) marks.push_back(mask(ks[i], 32));
    });
    return marks;
  }
  core("the keys of " + file, [&] {
    const KeyMaterial km = derive_keys(keys, salt, kdf, format);
    const Hmac256 tweakmac(km.tweakkey, 32);
    uint8_t tweak[32], tag[TAG_LEN], ks[64];
    // The message of the tweak of block 0, built here as the format says: the name and " block", in
    // format 1.2.0 the salt, then the number 0 in 8 bytes.
    std::string label = std::string(fi.name) + " block";
    if (format == FORMAT_120) label += std::string((const char *)salt, SALT_LEN);
    label += std::string(8, '\0');
    tweakmac.mac((const uint8_t *)label.data(), label.size(), tweak);

    // These are the keys of the container: its tag is the HMAC under the MAC key, and the first block
    // opens with the keystream of ChaCha20 under the tweak, with the nonce and counter 0.
    Hmac256(km.mackey, 32).mac(d, f.size() - TAG_LEN, tag);
    need(memcmp(tag, d + f.size() - TAG_LEN, TAG_LEN) == 0, "the test does not have the MAC key of " + file);
    chacha20_blocks(tweak, 0, nonce, ks, 1);
    uint8_t b[BLOCK_LEN];
    for (int i = 0; i < BLOCK_LEN; i++) b[i] = (uint8_t)(body[i] ^ ks[i]);
    need(memcmp(b, plain.data(), BLOCK_LEN) == 0, "the test does not have the tweak and the keystream of " + file);

    marks.push_back(mask(km.tweakkey, 32));
    marks.push_back(mask((const uint8_t *)tweakmac.inner.h, 32));
    marks.push_back(mask(km.mackey, 32));
    marks.push_back(mask(tweak, 32));
    marks.push_back(mask(ks, 32));
    marks.push_back(mask(ks + 32, 32));
  });
  return marks;
}

std::string joined(const std::vector<std::string> &marks)
{
  need(marks.size() <= 16, "more marks than the scanner takes");
  std::string all;
  for (const std::string &m : marks) all += (all.empty() ? "" : ",") + m;
  return all;
}

void residue_with(const Scanner &sc, const std::string &nfc, const std::string &other)
{
  current = sc;
  const std::string PT = "PLAINTEXT-MARKER-XYZZY-0123456789";
  std::string rin;
  for (int i = 0; i < 10; i++) rin += PT + "\n";
  put(T("rin.txt"), rin);
  need(control_hits(mask("SecretMarker42")) > 0, "residue scanner finds nothing in a process that holds the mark (" + sc.name + ")");

  // The first and the last key of the key file of each format, as text and as bytes, and the plaintext;
  // the wrong key file has the size of the format, and its first key is the mark.
  auto key_lines = [](const std::string &file) {
    std::vector<std::string> k;
    for (const std::string &l : lines_of(get(file)))
      if (l.size() >= 16 && l.find_first_not_of("0123456789ABCDEF") >= 16) k.push_back(l.substr(0, 16));
    need(k.size() == 4 || k.size() == 8, "no four or eight keys in " + file);
    return k;
  };
  put(T("scankey"), "a5c3e1f0d2b49687\n1122334455667788\n99aabbccddeeff00\n0011223344556677\n");
  put(T("scankey8"), "a5c3e1f0d2b49687\n1122334455667788\n99aabbccddeeff00\n0011223344556677\n"
                     "8877665544332211\n00ffeeddccbbaa99\n7766554433221100\nf0e1d2c3b4a59687\n");
  const std::string wmarks = mask("a5c3e1f0d2b49687") + "," + maskhex("a5c3e1f0d2b49687") + "," + mask(PT);
  for (const Shape *f : SHAPES) {
    const std::string key = R(f->key), wrong = T(f == &F130 ? "scankey8" : "scankey");
    const std::vector<std::string> k = key_lines(key);
    const std::string kmarks = mask(k.front()) + "," + maskhex(k.front()) + "," + mask(k.back()) + "," + maskhex(k.back()) + "," + mask(PT);
    need(hits(kmarks, exe, in_format(act("e", T("rin.txt"), T("r.bin"), key), *f)) == 0, "key or plaintext left in memory after key file encryption in " + std::string(f->name));
    need(get(T("r.bin")).compare(0, 4, f->magic) == 0, "the residue test did not write " + std::string(f->name));
    need(hits(kmarks, exe, act("d", T("r.bin"), T("r.out"), key)) == 0, "key or plaintext left in memory after key file decryption in " + std::string(f->name));
    need(get(T("r.out")) == rin, "residue test round trip");
    need(hits(wmarks, exe, act("d", T("r.bin"), T("x"), wrong)) == 0, "key left in memory after authentication failure in " + std::string(f->name));
  }
  passed("no key or plaintext left in memory, also after an error, in every format");

  // What the program derives for one container, when that container is opened with its key file and
  // when its tag is wrong (the keys are derived before the tag is looked at); in every format.
  for (const Shape *f : SHAPES) {
    const std::string key = R(f->key);
    sd_ok(in_format(act("e", T("rin.txt"), T("k5.bin"), key), *f), "encryption for the scan of the derived keys");
    need(get(T("k5.bin")).compare(0, 4, f->magic) == 0, "the scan of the derived keys did not write " + std::string(f->name));
    KeyInput keys;
    core(std::string("reading ") + f->key, [&] { keys.nkeys = readkeyfile(key, keys.key); });
    std::vector<std::string> marks = marks_of(T("k5.bin"), keys, rin);
    marks.push_back(mask(&keys.key[0][0], 16));
    if (keys.nkeys == NL_130) marks.push_back(mask(&keys.key[NL_130 - 2][0], 16));
    marks.push_back(mask(PT));
    need(hits(joined(marks), exe, act("d", T("k5.bin"), T("k5.out"), key)) == 0, "a derived key left in memory after key file decryption in " + std::string(f->name));
    need(get(T("k5.out")) == rin, "residue test of the derived keys: round trip");
    std::string bad = get(T("k5.bin"));
    bad[bad.size() - 1] = (char)(bad[bad.size() - 1] ^ 0x55);
    put(T("k5.bad"), bad);
    need(hits(joined(marks), exe, act("d", T("k5.bad"), T("x"), key)) == 0, "a derived key left in memory after authentication failure in " + std::string(f->name));
    need(!file_exists(T("x")), "a container with a wrong tag left an output file");
  }
  // The same with a phrase, whose key bytes, 32 in format 1.2.0 and 64 in 1.3.0, are what Argon2 makes of
  // it and the salt. They are derived here once per format, with the 2 GiB that the program takes, and are
  // to the keys of the container what the bytes of a key file are. Format 1.0.0 derives its keys with the
  // code of 1.2.0.
  for (const Shape *f : { &F120, &F130 }) {
    const std::string phrase = "A phrase for the scan of what Argon2 makes of it.";
    sd_ok(with(in_format(act("e", T("rin.txt"), T("p5.bin"), "phrase"), *f), "argon2id"), "encryption for the scan of the derived keys of a phrase", with_stdin(phrase + "\n"));
    const std::string sealed = get(T("p5.bin"));
    need(sealed.size() > 8 + f->salt && sealed.compare(0, 4, f->magic) == 0 && sealed.substr(4, 4) == B({ 21, 1, 4, 0 }),
         "p5.bin is not a container of " + std::string(f->name) + " with the KDF bytes of Argon2id");
    const size_t klen = f == &F130 ? (size_t)KEY_LEN_130 : (size_t)KEY_LEN;
    KeyInput keys;
    keys.nkeys = f == &F130 ? (int)NL_130 : (int)NL;
    std::vector<std::string> marks;
    core("the key bytes of the phrase", [&] {
      const SecretBuf k = argon2(KDF_ARGON2ID, (const uint8_t *)phrase.data(), phrase.size(), (const uint8_t *)sealed.data() + 8, f->salt,
                                 1u << ARGON2ID_KDF.logm, ARGON2ID_KDF.t, ARGON2ID_KDF.p, klen, nullptr, 0, nullptr, 0, false);
      memcpy(keys.key, k.data(), klen);
    });
    marks = marks_of(T("p5.bin"), keys, rin);
    marks.push_back(mask(&keys.key[0][0], klen / 2));
    marks.push_back(mask(&keys.key[0][0] + klen / 2, klen / 2));
    marks.push_back(mask(phrase.substr(0, 16)));
    marks.push_back(mask(PT));
    need(hits(joined(marks), exe, act("d", T("p5.bin"), T("p5.out"), "phrase"), phrase + "\n") == 0, "a derived key left in memory after phrase decryption in " + std::string(f->name));
    need(get(T("p5.out")) == rin, "residue test of the derived keys with a phrase: round trip");
  }
  passed("no key that the program derives left in memory: tweak key, MAC key, the keys and the keystream of a block (every format), the key bytes of a phrase");

  // The longest phrase: 1000 characters, 500 of ASCII and 500 of four bytes, all random, so that a
  // stale copy is recognisable by a few of them. The normalisation holds a phrase in other forms than
  // its bytes (src/text.cpp), and each is a mark, for the ASCII characters 100 and after: the code
  // points as 32-bit values in the slots of their bytes, the cells of the first sort (the number of
  // the starter, the place, the code point), the cells after the composition (the place, the code
  // point) and the cells of the bytes (the place, the byte). For two of the characters of four bytes
  // the slots, with nothing in the slots of the bytes that follow the first.
  const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string lng, slots, sorted, composed, bytes, wide;
  for (int i = 0; i < PHRASE_MAX / 2; i++) lng += alphabet[rng() % alphabet.size()];
  for (int i = 0; i < PHRASE_MAX / 2; i++) {
    const uint32_t c = 0x20000 + (uint32_t)(rng() % 0xA000);  // CJK unified ideographs, extension B
    lng += utf8({ c });
    if (i == 100 || i == 101) wide += little_endian(c, 4) + (i == 100 ? std::string(24, 'f') : "");
  }
  for (uint64_t k = 100; k < 104; k++) {
    const uint64_t c = (unsigned char)lng[(size_t)k];
    slots += little_endian(c, 4);
    bytes += little_endian(k * 4 << 8 | c, 4);
    if (k < 102) {
      sorted += little_endian((k + 1) << 46 | (k * 6) << 21 | c, 8);
      composed += little_endian(k << 21 | c, 8);
    }
  }
  const std::string pmarks = mask(lng.substr(0, 16)) + "," + mask(lng.substr(250, 16)) + "," + mask(lng.substr(500 + 4 * 100, 16)) + "," + maskhex(slots) + "," +
                             maskhex(sorted) + "," + maskhex(composed) + "," + maskhex(bytes) + "," + maskhex(wide) + "," + mask(PT);
  need(hits(pmarks, exe, with(act("e", T("rin.txt"), T("lp.bin"), "phrase"), "argon2id"), lng + "\n") == 0, "phrase or plaintext left in memory after encryption");
  need(hits(pmarks, exe, act("d", T("lp.bin"), T("lp.out"), "phrase"), lng + "\n") == 0, "phrase or plaintext left in memory after decryption");
  need(get(T("lp.out")) == rin, "residue test phrase round trip");
  need(hits(pmarks, exe, act("d", T("lp.bin"), T("x"), "phrase"), lng.substr(0, lng.size() - 4) + "\n") == 0, "phrase left in memory after authentication failure");
  passed("no phrase left in memory in any of its forms, also after an error; a phrase of 1000 characters round-trips");

  // A phrase outside ASCII, typed in two ways. The marks: the Japanese part of the phrase as UTF-8, and
  // its first two characters as the normalisation holds them however the phrase is typed, 32-bit
  // values in the slots of their first bytes with nothing in the slots of the two bytes that follow.
  const std::string umarks = maskhex("e697a5e69cace8aa9ee381aee38386e382b9e38388") + "," +
                             maskhex("e5650000ffffffffffffffff2c670000") + "," + mask(PT);
  need(hits(umarks, exe, with(act("e", T("rin.txt"), T("up.bin"), "phrase"), "argon2id"), other + "\r\n") == 0, "non-ASCII phrase or plaintext left in memory after encryption");
  need(hits(umarks, exe, act("d", T("up.bin"), T("up.out"), "phrase"), nfc + "\n") == 0, "non-ASCII phrase or plaintext left in memory after decryption");
  need(get(T("up.out")) == rin, "residue test non-ASCII round trip");
  passed(("no phrase left in memory after its normalisation (" + sc.name + ")").c_str());
}

void residue(const std::string &nfc, const std::string &other)
{
  if (scanners.empty()) {
    skipped("memory residue scan (no scanner given: a sanitizer build, or a system without one)");
    return;
  }
  for (const Scanner &sc : scanners) residue_with(sc, nfc, other);
}

// ---- files and phrases that travel between operating systems
//
// Every build (x86-64 and arm64) makes files with its own program, and every build opens the files of
// all of them, which is what "interchange" means: --interop-make writes them into a directory and
// --interop-check opens everything there (TESTING.md section 6). The text has every byte value and all
// three line endings, so that nothing along the way may touch it.

std::string interop_plain()
{
  std::string s;
  for (int i = 0; i < 70001; i++) s += (char)((i * 7 + i / 256) & 0xFF);
  return s + "\r\nline\rline\n";
}

enum InteropKey { KEY_FILE, ASCII_PHRASE, NFC_PHRASE };
struct InteropCase {
  const char *name;
  bool armored;
  InteropKey key;
  bool shell;  // made through PowerShell or cmd.exe: Windows only
  const Shape *format;  // made with the word of this format; none: made without one, in the format written when nothing asks
  const Shape &shape() const { return format ? *format : UNASKED; }
};
// The phrase files are made with Argon2id, which takes a quarter of the time, but for the one named
// here, which is made with what the program does when nothing is asked: Argon2i.
const char *const interop_default_kdf = "binary-ascii-phrase";
const InteropCase interop_cases[] = {
  { "binary-keyfile", false, KEY_FILE, false, nullptr },
  { "armored-keyfile", true, KEY_FILE, false, nullptr },
  { "binary-ascii-phrase", false, ASCII_PHRASE, false, nullptr },
  { "armored-ascii-phrase", true, ASCII_PHRASE, false, nullptr },
  { "binary-nfc-phrase", false, NFC_PHRASE, false, nullptr },
  { "armored-nfc-phrase", true, NFC_PHRASE, false, nullptr },
  { "armored-other-phrase", true, NFC_PHRASE, false, nullptr },  // made with the same text typed another way, read with the NFC form
  { "ps51-keyfile", false, KEY_FILE, true, nullptr },              // the key file written by Windows PowerShell 5.1 with >: UTF-16
  { "ps51-utf8-phrase", false, NFC_PHRASE, true, nullptr },
  { "ps7-keyfile", false, KEY_FILE, true, nullptr },
  { "ps7-phrase", false, NFC_PHRASE, true, nullptr },
  { "cmd-phrase", false, NFC_PHRASE, true, nullptr },
  { "f100-binary-keyfile", false, KEY_FILE, false, &F100 },
  { "f100-armored-keyfile", true, KEY_FILE, false, &F100 },
  { "f100-armored-nfc-phrase", true, NFC_PHRASE, false, &F100 },
  { "f120-binary-keyfile", false, KEY_FILE, false, &F120 },
  { "f120-armored-keyfile", true, KEY_FILE, false, &F120 },
  { "f120-armored-nfc-phrase", true, NFC_PHRASE, false, &F120 },
};
const std::string interop_ascii_phrase = "The quick brown fox jumps over the lazy dog, again and again.";

long long milliseconds_since(std::chrono::steady_clock::time_point t0)
{
  return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
}

void interop_make(const std::string &dir, const std::string &label)
{
  need(make_dir(dir) || is_directory(dir), "cannot make the directory " + dir);
  tmp = make_temp_dir();
  need(!tmp.empty(), "cannot make a temporary directory");
  const std::string plain = interop_plain();
  put(T("plain.bin"), plain);
  auto out_of = [&](const InteropCase &c) { return dir + "/" + label + "." + c.name + ".gcha"; };
  auto made = [&](const InteropCase &c, long long ms) { printf("ok: %s %s (%lld ms)\n", label.c_str(), c.name, ms); };
  for (const InteropCase &c : interop_cases) {
    if (c.shell) continue;
    const std::string phrase = c.key == ASCII_PHRASE ? interop_ascii_phrase : strcmp(c.name, "armored-other-phrase") == 0 ? other_phrase() : nfc_phrase();
    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::string> args = in_format(act(c.armored ? "em" : "e", T("plain.bin"), out_of(c), c.key == KEY_FILE ? R(c.shape().key) : "phrase"), c.shape());
    if (c.key != KEY_FILE && strcmp(c.name, interop_default_kdf) != 0) args.push_back("argon2id");
    sd_ok(args, label + " " + c.name, with_stdin(c.key == KEY_FILE ? std::string() : phrase + "\n"));
    made(c, milliseconds_since(t0));
  }
#ifdef _WIN32
  const std::string ps5 = find_program("powershell.exe"), ps7 = find_program("pwsh.exe"), cmd = find_program("cmd.exe");
  const std::string q = "'";
  auto shell_case = [&](const char *name, const std::string &shell, const std::string &script) {
    for (const InteropCase &c : interop_cases) {
      if (strcmp(c.name, name) != 0) continue;
      auto t0 = std::chrono::steady_clock::now();
      RunResult r = run_program(shell, { "-NoProfile", "-NonInteractive", "-Command", script }, RunOptions());
      need(r.code == 0, label + " " + name + ": " + r.err + r.out);
      need(file_exists(out_of(c)), label + " " + name + ": no file");
      made(c, milliseconds_since(t0));
    }
  };
  // The key file of the format written when nothing asks, written by the shell with >.
  auto key_file_case = [&](const char *name, const std::string &shell, const std::string &key) {
    run_program(shell, { "-NoProfile", "-NonInteractive", "-Command", "Get-Content -Raw " + q + R(UNASKED.key) + q + " > " + q + key + q }, RunOptions());
    for (const InteropCase &c : interop_cases) {
      if (strcmp(c.name, name) != 0) continue;
      auto t0 = std::chrono::steady_clock::now();
      sd_ok(act("e", T("plain.bin"), out_of(c), key), label + " " + name);
      made(c, milliseconds_since(t0));
    }
  };
  auto piped = [&](const std::string &prefix, const std::string &out) {
    return prefix + q + nfc_phrase() + q + " | & " + q + exe + q + " act=e in=" + q + T("plain.bin") + q + " out=" + q + out + q + " phrase argon2id; exit $LASTEXITCODE";
  };
  auto path_of = [&](const char *name) {
    for (const InteropCase &c : interop_cases)
      if (strcmp(c.name, name) == 0) return out_of(c);
    return std::string();
  };
  if (!ps5.empty()) {
    key_file_case("ps51-keyfile", ps5, T("ps5.key"));
    shell_case("ps51-utf8-phrase", ps5, piped("$OutputEncoding = New-Object System.Text.UTF8Encoding $false; ", path_of("ps51-utf8-phrase")));
  } else skipped(label + ": Windows PowerShell 5.1 is not installed");
  if (!ps7.empty()) {
    key_file_case("ps7-keyfile", ps7, T("ps7.key"));
    shell_case("ps7-phrase", ps7, piped("", path_of("ps7-phrase")));
  } else skipped(label + ": PowerShell 7 is not installed");
  if (!cmd.empty()) {
    auto bs = [](const std::string &path) { return replace_all(path, "/", "\\"); };
    auto t0 = std::chrono::steady_clock::now();
    const std::string script = "chcp 65001>nul & echo " + nfc_phrase() + "| " + bs(exe) + " act=e in=" + bs(T("plain.bin")) + " out=" + bs(path_of("cmd-phrase")) + " phrase argon2id";
    RunResult r = run_program(cmd, { "/c", script }, RunOptions());
    need(r.code == 0 && file_exists(path_of("cmd-phrase")), label + " cmd-phrase: " + r.err + r.out);
    for (const InteropCase &c : interop_cases)
      if (strcmp(c.name, "cmd-phrase") == 0) made(c, milliseconds_since(t0));
  } else skipped(label + ": cmd.exe not found");
#endif
  remove_tree(tmp);
}

// Opens every file in `dir` (named <label>.<case>.gcha) and compares it with the text it was made from;
// every label in `labels` must have all the portable cases, and the Windows ones also those of the shells.
void interop_check(const std::string &dir, const std::string &labels)
{
  tmp = make_temp_dir();
  need(!tmp.empty(), "cannot make a temporary directory");
  const std::string plain = interop_plain();
  std::vector<std::string> names;
  need(list_dir(dir, names), "cannot read the directory " + dir);
  std::set<std::string> seen;
  int failures = 0;
  for (const std::string &file : names) {
    const std::string tail = ".gcha";
    if (file.size() <= tail.size() || file.compare(file.size() - tail.size(), tail.size(), tail) != 0) continue;
    const size_t dot = file.find('.');
    const std::string label = file.substr(0, dot), name = file.substr(dot + 1, file.size() - tail.size() - dot - 1);
    const InteropCase *found = nullptr;
    for (const InteropCase &c : interop_cases)
      if (name == c.name) found = &c;
    if (!found) {
      printf("FAIL: %s: not a case that is known\n", file.c_str());
      failures++;
      continue;
    }
    seen.insert(file);
    std::string made;
    const Shape &f = found->shape();
    const bool right_format = slurp(dir + "/" + file, made) &&
      (found->armored ? made.find("*BEGIN " + std::string(f.name) + " message") != std::string::npos : made.compare(0, 4, f.magic) == 0);
    if (!right_format) {
      printf("FAIL: %s is not a file of %s\n", file.c_str(), f.name);
      failures++;
      continue;
    }
    const std::string phrase = found->key == ASCII_PHRASE ? interop_ascii_phrase : nfc_phrase();
    auto t0 = std::chrono::steady_clock::now();
    RunResult r = sd(act(found->armored ? "dm" : "d", dir + "/" + file, T("out.bin"), found->key == KEY_FILE ? R(f.key) : "phrase"),
                     with_stdin(found->key == KEY_FILE ? std::string() : phrase + "\n"));
    std::string got;
    if (r.code == 0 && slurp(T("out.bin"), got) && got == plain) printf("ok: %s (%lld ms)\n", file.c_str(), milliseconds_since(t0));
    else {
      printf("FAIL: %s (exit code %d, %zu bytes): %s\n", file.c_str(), r.code, got.size(), r.err.c_str());
      failures++;
    }
    remove_file(T("out.bin"));
  }
  for (size_t at = 0; at < labels.size();) {
    size_t comma = labels.find(',', at);
    if (comma == std::string::npos) comma = labels.size();
    const std::string label = labels.substr(at, comma - at);
    at = comma + 1;
    for (const InteropCase &c : interop_cases) {
      if (c.shell && label.compare(0, 7, "windows") != 0) continue;
      if (!seen.count(label + "." + c.name + ".gcha")) {
        printf("FAIL: the file %s.%s.gcha is missing\n", label.c_str(), c.name);
        failures++;
      }
    }
  }
  remove_tree(tmp);
  need(failures == 0, std::to_string(failures) + " files of the builds do not open here");
  printf("ok: %zu files of the builds open here\n", seen.size());
}

}  // namespace

int main(int argc, char **argv)
{
  if (argc == 2 && strcmp(argv[1], "--nfc-phrase") == 0) {
    fputs(nfc_phrase().c_str(), stdout);
    return 0;
  }
  if (argc < 3) {
    fprintf(stderr, "usage: test_e2e <groovychacha binary> <source root> [--scan-lib <residue_scan.so>] [--scan-exe <groovychacha_scan>] [--no-address-limit]\n");
    return 2;
  }
  exe = argv[1];
  root = argv[2];
  if (argc == 6 && strcmp(argv[3], "--interop-make") == 0) {
    interop_make(argv[4], argv[5]);
    return 0;
  }
  if (argc == 6 && strcmp(argv[3], "--interop-check") == 0) {
    interop_check(argv[4], argv[5]);
    return 0;
  }
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--no-address-limit") == 0) use_limit = false;
    else if (strcmp(argv[i], "--scan-lib") == 0 && i + 1 < argc) scanners.push_back({ "preloaded library", argv[++i], std::string() });
    else if (strcmp(argv[i], "--scan-exe") == 0 && i + 1 < argc) scanners.push_back({ "scan binary", std::string(), argv[++i] });
    else {
      fprintf(stderr, "unknown argument %s\n", argv[i]);
      return 2;
    }
  }
  tmp = make_temp_dir();
  need(!tmp.empty(), "cannot make a temporary directory");

  const std::string phrase = "The quick brown fox jumps over the lazy dog, again and again.";
  const std::string nfc = nfc_phrase(), other = other_phrase();
  golden_files(phrase, nfc);
  round_trips(F130);
  round_trips(F120);
  round_trips(F100);
  phrases(phrase);
  kdf_choice(phrase);
  kdf_bytes_of_a_file(phrase);
  command_line();
  formats();
  wrong_keys();
  block_tests(F130);
  block_tests(F120);
  block_tests(F100);
  wrong_phrase();
  text_interchange(phrase, nfc, other);
  refused_phrases();
  data_is_bytes();
  same_file();
  key_file_mode();
  output_replacement();
  sources_are_ascii();
  messages_are_utf8();
  terminal_tests(nfc);
#ifdef _WIN32
  powershell_tests(nfc);
#endif
  residue(nfc, other);

  remove_tree(tmp);
  puts("all tests passed");
  return 0;
}
