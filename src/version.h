// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

// The program. Changes with every release.
#define PACKAGE_VERSION "1.3.0"

// The file formats, each named after the release that introduced it. The name of a format is hashed
// into its keys and written in its e-mail tags, and its magic starts every container, so changing
// either one makes the existing files of that format unreadable. Change the two together, and only
// when the bytes on disk or their meaning change; the files in test/format-* must keep decrypting
// until then. The rules that turn a typed phrase into bytes (canonical_phrase in text.h, with the
// tables in unicode_tables.h) are part of every format too: they decide which keys a phrase gives.
// A magic is 'G' 'C', then the major version of the format and its minor*16+patch.
//
// Format 1.0.0: one ChaCha20 layer on a 256-bit block, with a 256-bit tweak per block as its ChaCha20 key.
#define FORMAT_NAME_100 "GroovyChaCha 1.0.0"
static const char MAGIC_100[4] = { 'G', 'C', 1, 0x00 };
// Format 1.2.0: format 1.0.0 with the salt in the message of every tweak.
#define FORMAT_NAME_120 "GroovyChaCha 1.2.0"
static const char MAGIC_120[4] = { 'G', 'C', 1, 0x20 };
// Format 1.3.0: three ChaCha20 streams on a 512-bit block, each with a 256-bit key per block and a nonce of
// its own, under a 512-bit key, with HMAC-SHA-512 for every key and the tag.
#define FORMAT_NAME_130 "GroovyChaCha 1.3.0"
static const char MAGIC_130[4] = { 'G', 'C', 1, 0x30 };
// Format 1.4.0: the three streams of format 1.3.0 on segments of 2^n blocks, every segment with three keys of
// its own; n is in the header and in the tweak key.
#define FORMAT_NAME_140 "GroovyChaCha 1.4.0"
static const char MAGIC_140[4] = { 'G', 'C', 1, 0x40 };
