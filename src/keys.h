// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"

// Where the key comes from: four 64-bit lines of a key file, or a phrase run through Argon2i or Argon2id.
struct KeyInput {
  bool usephrase = false;
  bool require_lock = false;  // error 15 if the table of the phrase KDF cannot be locked in RAM
  bool any_kdf = false;  // tests only: unseal takes every set of KDF bytes within kdf_ok, not only the two that encryption writes
  SecretBuf phrase;  // wiped by its allocator, also when it grows
  uint8_t key[NL][8] = {};  // only meaningful when !usephrase

  ~KeyInput();
};

// Everything the cipher and the container need once the salt is known. K is the 32 bytes of the key
// file or of the phrase run through Argon2, and every key here is HMAC-SHA-256 under K of a label of its
// own and the salt, so no two of them, and no two files, share one.
struct KeyMaterial {
  uint8_t tweakkey[32];  // keys the tweaks
  uint8_t mackey[32];    // keys the tag
  uint8_t lenmask;       // masks the length byte in the padding

  ~KeyMaterial();
};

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

KeyMaterial derive_keys(const KeyInput &in, const uint8_t *salt, const KdfParams &kdf, Format format);

// The value of a hexadecimal digit, with bit 8 set if c is none, computed without a branch or a table
// index on c (key digits are secret). Public for test/ct_valgrind.cpp.
uint32_t hex_digit(uint8_t c);
