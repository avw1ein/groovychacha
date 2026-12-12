# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Cross build for Windows on x86-64 with MinGW-w64 GCC (Debian and Ubuntu: g++-mingw-w64-x86-64), the
# local compile check of the Windows code (TESTING.md section 1): it compiles and links the program and
# the tests with warnings as errors, and nothing runs. Used by the preset mingw-x86_64
# (CMakePresets.json). The released Windows binaries are built with MSVC on the Windows runners.

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR AMD64)
# The POSIX thread model: std::thread and std::mutex of the C++ library need it with GCC before 13.
find_program(GROOVYCHACHA_MINGW_CXX NAMES x86_64-w64-mingw32-g++-posix x86_64-w64-mingw32-g++ REQUIRED)
set(CMAKE_CXX_COMPILER ${GROOVYCHACHA_MINGW_CXX})
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
