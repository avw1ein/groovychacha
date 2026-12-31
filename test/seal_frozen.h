// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The sealing of the frozen formats 1.0.0, 1.2.0 and 1.3.0 (seal_frozen.cpp). The program reads these
// formats and writes format 1.4.0 alone; the tests make their files with this code.

#pragma once

#include "common.h"
#include "keys.h"

// Pads, encrypts and authenticates `data` in place into a complete container of format 1.0.0, 1.2.0 or
// 1.3.0, as seal (container.h) does for format 1.4.0, with the same errors.
void seal_frozen(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf);

// A container of any format: format 1.4.0 through seal, with segments of 2^n blocks, the others through
// seal_frozen, which take no n.
void seal_format(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf, unsigned n = DEFAULT_LEVEL);

// The padding of formats 1.0.0 and 1.2.0, for blocks of 32 bytes; its inverse unpad32 is in
// groovychacha_cipher.h.
void pad32(Buf &b, uint8_t lenmask);
