// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"

// Where the key comes from: the eight 64-bit lines of a key file, or a phrase run through Argon2i or Argon2id.
struct KeyInput {
  bool usephrase = false;
  bool require_lock = false;  // error 15 if the table of the phrase KDF cannot be locked in RAM
  bool any_kdf = false;  // tests only: unseal takes every set of KDF bytes within kdf_ok, not only the two that encryption writes
  SecretBuf phrase;  // wiped by its allocator, also when it grows
  uint8_t key[NL][8] = {};  // only meaningful when !usephrase

  ~KeyInput();
};

// Everything the cipher and the container need once the salt, n and the three nonces are known. K is the 64
// bytes of the key file or of the phrase run through Argon2, and every key here is HMAC-SHA-512 under K of a label
// of its own and the salt. The tweak key takes n and the nonces as well, so two files that share a salt still
// have tweak keys of their own.
struct KeyMaterial {
  uint8_t tweakkey[64];  // keys the keys of the segments
  uint8_t mackey[64];    // keys the tag
  uint8_t lenmask;       // masks the length byte in the padding

  ~KeyMaterial();
};

// Reads the eight keys of a key file: the first eight lines that are neither empty nor comments must each start
// with a key of 16 hexadecimal digits, and what follows the eighth key is not read. Error 5 otherwise, with the
// name of the file and never its contents.
void readkeyfile(const std::string &name, uint8_t key[NL][8]);

// Reads a phrase (no echo on a terminal); asks twice on a terminal when confirm is set. Reads
// stdin with read(2) a byte at a time, so no stdio buffer ever holds a copy. The line is brought
// into the canonical form of the file format (canonical_phrase in text.h); a phrase that has
// none is asked again on a terminal and is error 10 otherwise.
SecretBuf getphrase(bool confirm);

// The bounds within which argon2 is run at all: 1 MiB to 2 GiB of memory, 1 to 8 lanes, 1 to 4 passes of
// Argon2id or 3 to 8 of Argon2i.
bool kdf_ok(const KdfParams &k);
// True for the two sets that encryption writes, ARGON2ID_KDF and ARGON2I_KDF. unseal refuses a container
// with other KDF bytes (error 13): the header is read before the tag can be checked, so without this a
// file could choose a small table or a single pass for the phrase of whoever opens it.
bool kdf_written(const KdfParams &k);

// The keys of a file: salt has SALT_LEN bytes, n is the log2 of the blocks of a segment, and nonces are the
// STREAMS nonces of the header, one after the other.
KeyMaterial derive_keys(const KeyInput &in, const uint8_t *salt, unsigned n, const uint8_t *nonces, const KdfParams &kdf);

// The value of a hexadecimal digit, with bit 8 set if c is none, computed without a branch or a table
// index on c (key digits are secret). Public for test/ct_valgrind.cpp.
uint32_t hex_digit(uint8_t c);
