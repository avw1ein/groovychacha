// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"

// Where the key comes from: four or eight 64-bit lines of a key file, or a phrase run through Argon2i or
// Argon2id.
struct KeyInput {
  bool usephrase = false;
  bool require_lock = false;  // error 15 if the table of the phrase KDF cannot be locked in RAM
  bool any_kdf = false;  // tests only: unseal takes every set of KDF bytes within kdf_ok, not only the two that encryption writes
  SecretBuf phrase;  // wiped by its allocator, also when it grows
  uint8_t key[NL_130][8] = {};  // only meaningful when !usephrase: the first nkeys of them
  int nkeys = NL;  // NL or NL_130, as readkeyfile found them
  std::string keyfile;  // the name of the key file, for the message of error 5

  ~KeyInput();
};

// Everything the cipher and the container of format 1.0.0 or 1.2.0 need once the salt is known. K is the
// 32 bytes of the key file or of the phrase run through Argon2, and every key here is HMAC-SHA-256 under K
// of a label of its own and the salt, so no two of them, and no two files, share one.
struct KeyMaterial {
  uint8_t tweakkey[32];  // keys the tweaks
  uint8_t mackey[32];    // keys the tag
  uint8_t lenmask;       // masks the length byte in the padding

  ~KeyMaterial();
};

// The same for formats 1.3.0 and 1.4.0, once the salt and the three nonces, and in format 1.4.0 n, are known.
// K is the 64 bytes of the key file or of the phrase run through Argon2, and every key here is HMAC-SHA-512
// under K of a label of its own and the salt. The tweak key takes the nonces as well, so two files that share
// a salt still have tweak keys of their own.
struct KeyMaterial130 {
  uint8_t tweakkey[64];  // keys the keys of the blocks
  uint8_t mackey[64];    // keys the tag
  uint8_t lenmask;       // masks the length byte in the padding

  ~KeyMaterial130();
};

// Reads four or eight keys and returns how many. A fifth line that is a key, 16 hexadecimal digits, makes
// it eight, and then all eight must be there (error 5); what follows the fourth key when it is none, and
// what follows the eighth, is not read.
int readkeyfile(const std::string &name, uint8_t key[NL_130][8]);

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

// The keys of a file. A phrase fits every format, a key file only the formats of its size: error 5 for a
// key file of eight keys in formats 1.0.0 and 1.2.0 and of four in formats 1.3.0 and 1.4.0, so that no format
// takes half of a key or stretches one.
// Formats 1.0.0 and 1.2.0: the salt has SALT_LEN bytes.
KeyMaterial derive_keys(const KeyInput &in, const uint8_t *salt, const KdfParams &kdf, Format format);
// Format 1.3.0: the salt has SALT_LEN_130 bytes, and nonces are the STREAMS_130 nonces of the header, one
// after the other.
KeyMaterial130 derive_keys_130(const KeyInput &in, const uint8_t *salt, const uint8_t *nonces, const KdfParams &kdf);
// Format 1.4.0: as format 1.3.0, with n, the log2 of the blocks of a segment, in the tweak key.
KeyMaterial130 derive_keys_140(const KeyInput &in, const uint8_t *salt, unsigned n, const uint8_t *nonces, const KdfParams &kdf);

// The value of a hexadecimal digit, with bit 8 set if c is none, computed without a branch or a table
// index on c (key digits are secret). Public for test/ct_valgrind.cpp.
uint32_t hex_digit(uint8_t c);
