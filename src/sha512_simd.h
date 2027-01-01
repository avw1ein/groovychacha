// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The compression of SHA-512 with the SHA-512 instructions of the CPU, for sha512_compress (sha512.h) only.
// sha512_x86.cpp has the code for x86-64 and sha512_arm.cpp that for arm64. Neither set of instructions is
// in the baseline of its architecture, so the build compiles each of the two files, and no other, with the
// compiler flag for them; call them only on a CPU of which cpu_has_sha512() (platform.h) says that it has
// them. k are the 80 constants of FIPS 180-4, section 4.2.3.

#pragma once

#include <cstddef>
#include <cstdint>

void sha512_compress_x86(uint64_t h[8], const uint8_t *p, size_t blocks, const uint64_t k[80]);
void sha512_compress_arm(uint64_t h[8], const uint8_t *p, size_t blocks, const uint64_t k[80]);
