// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"
#include "keys.h"

// Pads, encrypts and authenticates `data` in place into a complete container, with segments of 2^n blocks: n is
// LEVEL_MEDIUM, LEVEL_HIGH or LEVEL_MAX, and any value up to N_MAX is a valid file (above it: error 13). Exits
// with error 14 when the random generator fails.
void seal(Buf &data, const KeyInput &keys, unsigned n, const KdfParams &kdf);

// Verifies and decrypts a container in place. Exits with error 13 on any mismatch: another magic, a size that
// does not fit, KDF bytes that encryption does not write, an n above N_MAX, or a tag that does not verify.
void unseal(Buf &data, const KeyInput &keys);
