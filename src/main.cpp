// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// GroovyChaCha - file encryption with ChaCha20 and a tweak per block, for Linux and Windows on x86-64 and arm64.
//
// Build: cmake --preset default && cmake --build --preset default

#include <cctype>
#include <new>
#include <string>
#include <vector>

#include "armor.h"
#include "common.h"
#include "container.h"
#include "keys.h"
#include "platform.h"

namespace {

struct Args {
  bool encrypt = true;
  bool binary = true;  // false: e-mail (armored) text
  bool usephrase = false;
  bool requirelock = false;
  bool argon2i = false, argon2id = false;  // the phrase KDF; neither: the variables, else DEFAULT_KDF
  bool level_given = false;  // level= names the level to write; else GROOVYCHACHA_LEVEL, else DEFAULT_LEVEL
  unsigned level = DEFAULT_LEVEL;  // n of format 1.4.0: segments of 2^n blocks
  std::string in, out, keyfile;
};

void usage()
{
  write_message(MSG_OUT,
    "GroovyChaCha " PACKAGE_VERSION " Copyright (C) by Andy van Wezel 2026\n\n"
    "Usage: groovychacha act=e|d|em|dm in=infile out=outfile phrase|key=keyfile\n"
    "                [level=medium|high|max] [argon2i|argon2id] [requirelock]\n"
    " e            Encryption.\n"
    " d            Decryption.\n"
    " em           Encryption to e-mail message.\n"
    " dm           Decryption from e-mail message.\n"
    " infile       Data to be en/decrypted.\n"
    " outfile      Result of en/decryption.\n"
    " keyfile      Contains the keys: eight for formats 1.4.0 and 1.3.0, four for formats 1.2.0\n"
    "              and 1.0.0.\n"
    " phrase       Prompt for a phrase (20 to 1000 characters, 2 GiB of memory).\n"
    " level=medium, level=high, level=max\n"
    "              Optional, when encrypting: how many 512-bit blocks share their three ChaCha20\n"
    "              keys, 256 (medium), 32 (high) or 1 (max), or GROOVYCHACHA_LEVEL=medium, =high or\n"
    "              =max. Without the word or the variable: medium. A word goes before the variable.\n"
    "              Decryption needs no word: the file says which level it is.\n"
    " argon2i, argon2id\n"
    "              Optional, when encrypting with phrase: how the phrase becomes keys. Argon2i\n"
    "              (the default; GROOVYCHACHA_ARGON2I=1) is for a machine shared with untrusted code,\n"
    "              Argon2id (GROOVYCHACHA_ARGON2ID=1) is about four times faster. A word goes before\n"
    "              a variable. Decryption needs no word.\n"
    " requirelock  Optional, with phrase: stop (error 15) if the 2 GiB cannot be locked in RAM.\n\n"
    "*GroovyChaCha encrypts textfiles or executables in format 1.4.0 and decrypts formats\n"
    " 1.4.0, 1.3.0, 1.2.0 and 1.0.0. Release 1.3.0 reads formats 1.0.0 to 1.3.0, releases\n"
    " 1.2.0 to 1.2.3 formats 1.0.0 and 1.2.0, releases 1.0.0 to 1.1.1 format 1.0.0 only.\n"
    " Formats 1.4.0 and 1.3.0: three ChaCha20 streams on 512-bit blocks under a 512-bit key;\n"
    " three 256-bit keys of their own serve every segment of 2^n blocks in format 1.4.0, with\n"
    " n from the level, and every block in format 1.3.0. Output is authenticated\n"
    " (HMAC-SHA-512).\n"
    " Formats 1.2.0 and 1.0.0: ChaCha20 on 256-bit blocks, every block with its own 256-bit\n"
    " tweak as its key, under a 256-bit key; in format 1.2.0 the message of every tweak also\n"
    " holds the salt of the file. Output is authenticated (HMAC-SHA-256).\n"
    "*GroovyChaCha is free software released under the MIT License (see the LICENSE file),\n"
    " and provided as is. Andy van Wezel makes no claims and offers no warranties\n"
    " of any sort with GroovyChaCha.\n"
    "*The Unicode tables that bring a phrase into its canonical form are derived from\n"
    " the Unicode Character Database, Copyright (c) 1991-2026 Unicode, Inc., and are\n"
    " released under the Unicode License v3 (see the LICENSE.Unicode file).\n");
}

// argv[0] is the program name; the arguments are UTF-8 (the platform's entry point converts them).
Args parse_args(const std::vector<std::string> &argv)
{
  Args a;
  int bewerking = -1;  // 1 = encrypt, 2 = decrypt, 0 = invalid

  // The program, the four that every run needs, and at most one word of each of the three optional kinds.
  if (argv.size() < 5 || argv.size() > 8) errorexit(3);

  for (size_t i = 1; i < argv.size(); i++) {
    const std::string &arg = argv[i];
    size_t eq = arg.find('=');
    std::string name = arg.substr(0, eq == std::string::npos ? arg.size() : eq + 1);
    std::string val = eq == std::string::npos ? "" : arg.substr(eq + 1);
    for (char &c : name) c = (char)tolower((unsigned char)c);

    if (name == "act=") {
      if (bewerking != -1) { errarg = "act="; errorexit(9); }
      for (char &c : val) c = (char)tolower((unsigned char)c);
      bewerking = 0;
      if (val == "e")  { bewerking = 1; a.binary = true; }
      if (val == "d")  { bewerking = 2; a.binary = true; }
      if (val == "em") { bewerking = 1; a.binary = false; }
      if (val == "dm") { bewerking = 2; a.binary = false; }
    } else if (name == "in=") {
      if (!a.in.empty()) { errarg = "in="; errorexit(9); }
      a.in = val;
    } else if (name == "out=") {
      if (!a.out.empty()) { errarg = "out="; errorexit(9); }
      a.out = val;
    } else if (name == "key=") {
      if (!a.keyfile.empty()) { errarg = "key="; errorexit(9); }
      a.keyfile = val;
    } else if (name == "requirelock") {
      if (a.requirelock) { errarg = "requirelock"; errorexit(9); }
      a.requirelock = true;
    } else if (name == "argon2i") {
      if (a.argon2i) { errarg = "argon2i"; errorexit(9); }
      a.argon2i = true;
    } else if (name == "argon2id") {
      if (a.argon2id) { errarg = "argon2id"; errorexit(9); }
      a.argon2id = true;
    } else if (name == "level=") {
      if (a.level_given) { errarg = "level="; errorexit(9); }
      // The value must name a level, also when decrypting, where it changes nothing.
      if (!level_of_name(val, &a.level)) { errarg = arg; errorexit(4); }
      a.level_given = true;
    } else if (name == "phrase") {
      if (a.usephrase) { errarg = "phrase"; errorexit(9); }
      a.usephrase = true;
    } else {
      errarg = arg;
      errorexit(4);
    }
  }

  if (bewerking == -1) { errarg = "act="; errorexit(10); }
  if (bewerking == 0)  { errarg = "act="; errorexit(4); }
  if (a.in.empty())    { errarg = "in="; errorexit(10); }
  if (a.out.empty())   { errarg = "out="; errorexit(10); }
  if (a.keyfile.empty() && !a.usephrase) { errarg = "phrase;key="; errorexit(10); }
  // The keys come from the phrase or from the key file, never from both: with both given only the phrase
  // would be used, and the key file would look like a second factor that it is not.
  if (!a.keyfile.empty() && a.usephrase) { errarg = "phrase;key="; errorexit(9); }
  a.encrypt = bewerking == 1;
  // Two words that ask for different things: the phrase KDF is given twice.
  if (a.argon2i && a.argon2id) { errarg = "argon2i;argon2id"; errorexit(9); }
  // Argon2i and Argon2id are ways to derive keys from a phrase; asked for on encryption without one it is a mistake, not a no-op.
  if (a.encrypt && (a.argon2i || a.argon2id) && !a.usephrase) { errarg = "phrase"; errorexit(10); }
  return a;
}

// Not inlined into main: everything run() keeps on the stack (and what its callees were inlined
// into it) must lie below main's frame, because scrub_stack wipes below main and cannot reach main's own frame.
GROOVYCHACHA_NOINLINE int run(const std::vector<std::string> &argv)
{
  if (argv.size() == 1) { usage(); return 3; }
  Args args = parse_args(argv);

  // What encryption writes: format 1.4.0 at a level. A word goes before a variable, and of the two KDF
  // variables Argon2i goes first. Decryption follows the file: its magic or its tag lines for the format,
  // its header for the level and the KDF. All of it is settled before a phrase is asked for.
  unsigned level = args.level;
  if (args.encrypt && !args.level_given) {
    const std::string v = level_requested();
    if (!v.empty() && !level_of_name(v, &level)) { errarg = "GROOVYCHACHA_LEVEL"; errorexit(4); }
  }
  KdfParams kdf = KEYFILE_KDF;
  if (args.usephrase)
    kdf = args.argon2i ? ARGON2I_KDF : args.argon2id ? ARGON2ID_KDF : argon2i_requested() ? ARGON2I_KDF : argon2id_requested() ? ARGON2ID_KDF : DEFAULT_KDF;

  KeyInput keys;
  keys.usephrase = args.usephrase;
  keys.require_lock = args.requirelock || lock_required();
  if (args.usephrase) keys.phrase = getphrase(args.encrypt);

  if (args.in == args.out || same_file(args.in, args.out) ||
      (!args.keyfile.empty() && same_file(args.keyfile, args.out))) errorexit(6);

  if (!args.keyfile.empty()) {
    keys.nkeys = readkeyfile(args.keyfile, keys.key);
    keys.keyfile = args.keyfile;
    // A warning, not an error: the keys are read and the run goes on.
    if (readable_by_others(args.keyfile))
      write_message(MSG_ERR, "WARNING: other users can read the key file: " + args.keyfile + "\n");
  }

  Buf d = readfile(args.in);
  if (args.encrypt) {
    seal(d, keys, level, kdf);
    if (!args.binary) d = high2low(d, FORMAT_140);
  } else if (args.binary) {
    unseal(d, keys);
  } else {
    // The tag lines of an e-mail text name a format, and the container inside must be of that format.
    Format tagged = FORMAT_100;
    d = low2high(d, args.in, &tagged);
    unseal(d, keys, &tagged);
  }
  writefile(args.out, d);
  return 0;
}

}  // namespace

// Every failure is an exception that ends up here, so the destructors of the keys, the cipher and
// the data buffer have run and wiped before the process exits. Windows has no UTF-8 arguments:
// wmain gets UTF-16, which utf8_args converts, and then calls run() the same way.
#ifdef _WIN32
int wmain(int argc, wchar_t *argv[])
#else
int main(int argc, char *argv[])
#endif
{
  harden_process();
  lock_stack();
  int rc;
  try {
#ifdef _WIN32
    std::vector<std::string> args;
    if (!utf8_args(argc, argv, args)) { errarg = "argument"; errorexit(4); }
    rc = run(args);
#else
    rc = run(std::vector<std::string>(argv, argv + argc));
#endif
  } catch (const ExitError &e) {
    rc = e.code;
  } catch (const std::bad_alloc &) {
    report_error(7);
    rc = 7;
  } catch (...) {
    report_error(7);
    rc = 7;
  }
  scrub_stack();
  exit_process(rc);
}
