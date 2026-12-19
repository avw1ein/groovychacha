// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

// The program. Changes with every release.
#define PACKAGE_VERSION "1.1.1"

// The file format, named after the release that introduced it. The name is hashed into the keys and
// written in the e-mail tags, and the magic starts every container, so changing either one makes the
// existing files unreadable. Change the two together, and only when the bytes on disk or their meaning
// change; the files in test/format-1.0.0 must keep decrypting until then. The rules that turn a typed
// phrase into bytes (canonical_phrase in text.h, with the tables in unicode_tables.h) are part of the
// format too: they decide which keys a phrase gives. The magic is 'G' 'C', then the major version of
// the format and its minor*16+patch.
//
// Format 1.0.0: one ChaCha20 layer on a 256-bit block, with a 256-bit tweak per block as its ChaCha20 key.
#define FORMAT_NAME "GroovyChaCha 1.0.0"
static const char MAGIC[4] = { 'G', 'C', 1, 0x00 };
