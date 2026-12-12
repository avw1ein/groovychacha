// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"
#include "keys.h"

// Pads, encrypts and authenticates `data` in place into a complete container.
void seal(Buf &data, const KeyInput &keys, const KdfParams &kdf);

// Verifies and decrypts a container in place. Exits with error 13 on any mismatch: a size that does
// not fit, another magic, KDF bytes that encryption does not write, or a tag that does not verify.
void unseal(Buf &data, const KeyInput &keys);
