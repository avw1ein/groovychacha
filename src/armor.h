// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "common.h"

// Binary to "e-mail" text: base-64-like body between BEGIN/END lines, which name the format, protected by a
// CRC-32 that the END line holds as eight hexadecimal digits.
Buf high2low(const Buf &in);

// Inverse of high2low. `name` is only used in error messages.
Buf low2high(const Buf &in, const std::string &name);
