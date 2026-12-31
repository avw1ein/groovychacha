// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"
#include "keys.h"

// Pads, encrypts and authenticates `data` in place into a complete container of the given format. Exits
// with error 5 when a key file does not fit the format (derive_keys in keys.h). n, at most N_MAX_140, is the
// log2 of the blocks of a segment in format 1.4.0, and the other formats do not use it.
void seal(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf, unsigned n = DEFAULT_LEVEL);

// Verifies and decrypts a container in place; its magic says which format it is. Exits with error 13 on
// any mismatch: the magic of no format, or of another format than `tagged`, which is the format that the
// tag lines of an e-mail text named (null for a container that did not come out of one), a size that does
// not fit, KDF bytes that encryption does not write, an n above N_MAX_140 in format 1.4.0, or a tag that does
// not verify. Exits with error 5 when a key file does not fit the format of the container.
void unseal(Buf &data, const KeyInput &keys, const Format *tagged = nullptr);
