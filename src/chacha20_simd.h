// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// ChaCha20 with the vector registers of the CPU, for chacha20_blocks (chacha20.h) only. chacha20_x86.cpp
// has the AVX2 code for x86-64 and is the one file that the build compiles with the compiler flag for
// AVX2, so that nothing else can come to hold an instruction that a CPU may lack; call it only on a CPU
// of which cpu_has_avx2() (platform.h) says that it has AVX2. chacha20_arm.cpp has the NEON code for
// arm64, which every arm64 CPU can run. Both take the arguments of chacha20_blocks for a fixed number of
// blocks.

#pragma once

#include <cstdint>

enum { CHACHA20_AVX2_BLOCKS = 8, CHACHA20_NEON_BLOCKS = 4 };

void chacha20_avx2(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out);
void chacha20_neon(const uint8_t *keys, uint32_t counter, const uint8_t nonce[12], uint8_t *out);
