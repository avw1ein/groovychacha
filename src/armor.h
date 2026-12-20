// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"

// Binary to "e-mail" text: base-64-like body between BEGIN/END lines, protected by a CRC-32. The lines
// name the format, which is that of the container in `in`.
Buf high2low(const Buf &in, Format format);

// Inverse of high2low for a text of either format; *format is the one that its BEGIN and END lines
// name. `name` is only used in error messages.
Buf low2high(const Buf &in, const std::string &name, Format *format);
