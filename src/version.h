// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

// The program. Changes with every release.
#define PACKAGE_VERSION "1.4.0"

// The file format, named after the release that introduced it. Its name is hashed into its keys and written in
// its e-mail tags, and its magic starts every container, so changing either one makes the existing files
// unreadable. A change to the bytes on disk or to their meaning is a new format with a name and a magic of its
// own; until then the files in test/format-1.4.0 and hello.gcha must keep decrypting. The rules that turn a typed
// phrase into bytes (canonical_phrase in text.h, with the tables in unicode_tables.h) are part of the format too:
// they decide which keys a phrase gives. A magic is 'G' 'C', then the major version of the format and its
// minor*16+patch.
//
// Format 1.4.0: three ChaCha20 streams on 512-bit blocks under a 512-bit key, with HMAC-SHA-512 for every key and
// the tag. The blocks go in segments of 2^n blocks, and every segment has three 256-bit keys of its own; n is in
// the header and in the tweak key.
#define FORMAT_NAME "GroovyChaCha 1.4.0"
static const char MAGIC[4] = { 'G', 'C', 1, 0x40 };
